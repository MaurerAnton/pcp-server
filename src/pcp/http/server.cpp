#include "pcp/http/server.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/util/canonical_json.hpp"

#include <algorithm>
#include <array>
#include <fstream>
#include <sstream>
#include <stdexcept>

namespace pcp::http {

namespace {

bool is_ascii_alpha(unsigned char ch) noexcept {
  return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z');
}

bool is_ascii_digit(unsigned char ch) noexcept {
  return ch >= '0' && ch <= '9';
}

bool is_python_ident_char(unsigned char ch, bool first) noexcept {
  if (is_ascii_alpha(ch) || ch == '_') {
    return true;
  }
  return !first && is_ascii_digit(ch);
}

// Разбирает Python regex-строку: преобразует `(?P<name>...)` в обычные группы `(...)`
// и фиксирует точный 1-based индекс каждой именованной группы для std::smatch.
std::pair<std::string, std::vector<std::pair<std::size_t, std::string>>>
compile_python_named_groups(std::string_view pattern) {
  std::string out;
  out.reserve(pattern.size());
  std::vector<std::pair<std::size_t, std::string>> named_groups;

  bool escaped = false;
  bool in_char_class = false;
  std::size_t char_class_start = 0;
  std::size_t group_index = 0;

  for (std::size_t i = 0; i < pattern.size(); ++i) {
    const char ch = pattern[i];
    if (escaped) {
      out.push_back(ch);
      escaped = false;
      continue;
    }
    if (ch == '\\') {
      out.push_back(ch);
      escaped = true;
      continue;
    }
    if (in_char_class) {
      out.push_back(ch);
      const bool is_literal_bracket =
          (i == char_class_start + 1) ||
          (i == char_class_start + 2 && pattern[char_class_start + 1] == '^');
      if (ch == ']' && !is_literal_bracket) {
        in_char_class = false;
      }
      continue;
    }
    if (ch == '[') {
      out.push_back(ch);
      in_char_class = true;
      char_class_start = i;
      continue;
    }
    if (ch == '(') {
      // Проверяем именованную группу Python `(?P<name>...)`.
      if (i + 4 < pattern.size() && pattern[i + 1] == '?' &&
          pattern[i + 2] == 'P' && pattern[i + 3] == '<') {
        const auto close_pos = pattern.find('>', i + 4);
        if (close_pos != std::string_view::npos && close_pos > i + 4) {
          bool valid_name = true;
          for (std::size_t k = i + 4; k < close_pos; ++k) {
            if (!is_python_ident_char(static_cast<unsigned char>(pattern[k]),
                                      k == i + 4)) {
              valid_name = false;
              break;
            }
          }
          if (valid_name) {
            ++group_index;
            named_groups.emplace_back(
                group_index, std::string(pattern.substr(i + 4, close_pos - (i + 4))));
            out.push_back('(');
            i = close_pos;
            continue;
          }
        }
      }

      // Незахватывающие группы `(?:...)`, `(?=...)`, `(?!...)` не увеличивают group_index.
      if (i + 1 < pattern.size() && pattern[i + 1] == '?') {
        out.push_back(ch);
        continue;
      }

      // Обычная захватывающая группа `(...)`.
      ++group_index;
      out.push_back(ch);
      continue;
    }

    out.push_back(ch);
  }

  return {std::move(out), std::move(named_groups)};
}

// Заменяет все вхождения подстроки `from` на `to`.
std::string replace_all(std::string_view input,
                        std::string_view from,
                        std::string_view to) {
  if (from.empty()) {
    return std::string(input);
  }
  std::string out;
  out.reserve(input.size());
  std::size_t pos = 0;
  while (true) {
    const std::size_t found = input.find(from, pos);
    if (found == std::string_view::npos) {
      out.append(input.substr(pos));
      break;
    }
    out.append(input.substr(pos, found - pos));
    out.append(to);
    pos = found + from.size();
  }
  return out;
}

// Определяет MIME-тип статического файла по расширению.
std::string_view guess_content_type(const std::filesystem::path& file_path) {
  std::string ext = file_path.extension().string();
  std::transform(ext.begin(), ext.end(), ext.begin(), [](unsigned char c) {
    return static_cast<char>(std::tolower(c));
  });
  if (ext == ".html" || ext == ".htm") return "text/html; charset=utf-8";
  if (ext == ".css") return "text/css; charset=utf-8";
  if (ext == ".js" || ext == ".mjs") return "application/javascript; charset=utf-8";
  if (ext == ".json") return "application/json";
  if (ext == ".xml") return "application/xml";
  if (ext == ".txt") return "text/plain; charset=utf-8";
  if (ext == ".svg") return "image/svg+xml";
  if (ext == ".png") return "image/png";
  if (ext == ".jpg" || ext == ".jpeg") return "image/jpeg";
  if (ext == ".gif") return "image/gif";
  if (ext == ".webp") return "image/webp";
  if (ext == ".ico") return "image/x-icon";
  if (ext == ".woff") return "font/woff";
  if (ext == ".woff2") return "font/woff2";
  if (ext == ".wasm") return "application/wasm";
  return "application/octet-stream";
}

// Листовой синглтон нераспознанного ресурса (перевод _LeafUnrecognisedRequestResource).
class LeafUnrecognizedRequestResource final : public UnrecognizedRequestResource {
 public:
  [[nodiscard]] bool is_leaf() const noexcept override { return true; }

  void put_child(std::string /*segment*/,
                 std::shared_ptr<HttpResource> /*child*/) override {
    throw std::runtime_error(
        "_LeafUnrecognisedRequestResource does not accept children");
  }
};

std::shared_ptr<HttpResource> blank_leaf_unrecognized_resource() {
  static auto instance = std::make_shared<LeafUnrecognizedRequestResource>();
  return instance;
}

}  // namespace

// ============================================================================
// CompiledRoutePattern
// ============================================================================

CompiledRoutePattern::CompiledRoutePattern(std::string pattern)
    : pattern_str(std::move(pattern)) {
  auto [ecmascript, groups] = compile_python_named_groups(pattern_str);
  ecmascript_pattern = std::move(ecmascript);
  named_groups = std::move(groups);
  regex = std::regex(ecmascript_pattern, std::regex::ECMAScript);
}

CompiledRoutePattern::CompiledRoutePattern(std::string_view pattern)
    : CompiledRoutePattern(std::string(pattern)) {}

CompiledRoutePattern::CompiledRoutePattern(const char* pattern)
    : CompiledRoutePattern(std::string(pattern != nullptr ? pattern : "")) {}

CompiledRoutePattern::CompiledRoutePattern(std::regex compiled_regex,
                                           std::string pattern_label)
    : pattern_str(std::move(pattern_label)),
      ecmascript_pattern(pattern_str),
      regex(std::move(compiled_regex)) {}

bool CompiledRoutePattern::match(
    const std::string& path,
    std::map<std::string, std::string>& named_out,
    std::vector<std::string>& positional_out) const {
  std::smatch m;
  // match_continuous воспроизводит семантику Python re.match (якорение от начала строки).
  if (!std::regex_search(path, m, regex, std::regex_constants::match_continuous)) {
    return false;
  }

  named_out.clear();
  positional_out.clear();
  if (m.size() > 1) {
    positional_out.reserve(m.size() - 1);
    for (std::size_t i = 1; i < m.size(); ++i) {
      if (m[i].matched) {
        positional_out.push_back(url_unquote(m[i].str()));
      } else {
        positional_out.emplace_back();
      }
    }
  }

  for (const auto& [idx, group_name] : named_groups) {
    if (idx < m.size() && m[idx].matched) {
      named_out[group_name] = url_unquote(m[idx].str());
    } else {
      named_out[group_name] = "";
    }
  }

  return true;
}

// ============================================================================
// ServletMethodNotHandledError и HttpServer
// ============================================================================

ServletMethodNotHandledError::ServletMethodNotHandledError(std::string_view msg)
    : pcp::api::UnrecognizedRequestError(
          msg, pcp::api::HttpStatus::METHOD_NOT_ALLOWED) {}

void HttpServer::register_paths(std::string_view method,
                                const std::vector<std::string>& path_patterns,
                                ServletCallback callback,
                                std::string servlet_classname,
                                bool cancellable) {
  std::vector<CompiledRoutePattern> compiled;
  compiled.reserve(path_patterns.size());
  for (const auto& pat : path_patterns) {
    compiled.emplace_back(pat);
  }
  register_paths(method, compiled, std::move(callback),
                 std::move(servlet_classname), cancellable);
}

void HttpServer::register_paths(std::string_view method,
                                const std::vector<std::regex>& path_patterns,
                                ServletCallback callback,
                                std::string servlet_classname,
                                bool cancellable) {
  std::vector<CompiledRoutePattern> compiled;
  compiled.reserve(path_patterns.size());
  for (const auto& re : path_patterns) {
    // Оставляем pattern_str пустым, чтобы разные анонимные std::regex не сливались в один RouteGroup.
    compiled.emplace_back(re, "");
  }
  register_paths(method, compiled, std::move(callback),
                 std::move(servlet_classname), cancellable);
}

void HttpServer::register_paths(
    std::string_view method,
    const std::vector<CompiledRoutePattern>& path_patterns,
    SimpleServletCallback callback,
    std::string servlet_classname,
    bool cancellable) {
  ServletCallback wrapped =
      [cb = std::move(callback)](SynapseRequest& req,
                                 const PathCaptures& /*captures*/) -> ServletResult {
    return cb(req);
  };
  register_paths(method, path_patterns, std::move(wrapped),
                 std::move(servlet_classname), cancellable);
}

void HttpServer::register_paths(std::string_view method,
                                const std::vector<std::string>& path_patterns,
                                SimpleServletCallback callback,
                                std::string servlet_classname,
                                bool cancellable) {
  ServletCallback wrapped =
      [cb = std::move(callback)](SynapseRequest& req,
                                 const PathCaptures& /*captures*/) -> ServletResult {
    return cb(req);
  };
  register_paths(method, path_patterns, std::move(wrapped),
                 std::move(servlet_classname), cancellable);
}

void HttpServer::register_paths(std::string_view method,
                                const std::vector<std::regex>& path_patterns,
                                SimpleServletCallback callback,
                                std::string servlet_classname,
                                bool cancellable) {
  ServletCallback wrapped =
      [cb = std::move(callback)](SynapseRequest& req,
                                 const PathCaptures& /*captures*/) -> ServletResult {
    return cb(req);
  };
  register_paths(method, path_patterns, std::move(wrapped),
                 std::move(servlet_classname), cancellable);
}

// ============================================================================
// Функции формирования ответов и заголовков (synapse/http/server.py)
// ============================================================================

std::string html_escape(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (const char ch : input) {
    switch (ch) {
      case '&':
        out.append("&amp;");
        break;
      case '<':
        out.append("&lt;");
        break;
      case '>':
        out.append("&gt;");
        break;
      case '"':
        out.append("&quot;");
        break;
      case '\'':
        out.append("&#x27;");
        break;
      default:
        out.push_back(ch);
        break;
    }
  }
  return out;
}

void set_cors_headers(SynapseResponse& response,
                      std::string_view request_path) {
  response.set_header("Access-Control-Allow-Origin", "*");
  response.set_header("Access-Control-Allow-Methods",
                      "GET, HEAD, POST, PUT, DELETE, OPTIONS");
  if (request_path == "/_matrix/client/unstable/org.matrix.msc4108/rendezvous" ||
      request_path.starts_with("/_synapse/client/rendezvous")) {
    response.set_header("Access-Control-Allow-Headers",
                        "Content-Type, If-Match, If-None-Match");
    response.set_header("Access-Control-Expose-Headers",
                        "Synapse-Trace-Id, Server, ETag, Retry-After");
  } else {
    response.set_header("Access-Control-Allow-Headers",
                        "X-Requested-With, Content-Type, Authorization, Date");
    response.set_header("Access-Control-Expose-Headers",
                        "Synapse-Trace-Id, Server, Retry-After");
  }
}

void set_cors_headers(SynapseRequest& request) {
  set_cors_headers(request.response, request.path);
}

void set_corp_headers(SynapseResponse& response) {
  response.set_header("Cross-Origin-Resource-Policy", "cross-origin");
}

void set_corp_headers(SynapseRequest& request) {
  set_corp_headers(request.response);
}

void set_clickjacking_protection_headers(SynapseResponse& response) {
  response.set_header("X-Frame-Options", "DENY");
  response.set_header("Content-Security-Policy", "frame-ancestors 'none';");
}

void set_clickjacking_protection_headers(SynapseRequest& request) {
  set_clickjacking_protection_headers(request.response);
}

void finish_request(SynapseRequest& request) {
  try {
    request.finish();
  } catch (const std::runtime_error& e) {
    pcp::logging::get_logger("synapse.http.server")
        ->infof("Connection disconnected before response was written: %s",
                e.what());
  }
}

void respond_with_json(SynapseRequest& request,
                       int code,
                       const pcp::Json& json_object,
                       bool send_cors,
                       bool canonical_json) {
  request.set_response_code(code);

  if (request.disconnected) {
    pcp::logging::get_logger("synapse.http.server")
        ->warningf("Not sending response to request %s, already disconnected.",
                   request.repr().c_str());
    return;
  }

  std::string encoded;
  if (canonical_json) {
    encoded = pcp::util::encode_canonical_json(json_object);
  } else {
    encoded = pcp::util::encode_json(json_object);
  }

  respond_with_json_bytes(request, code, std::string_view(encoded), send_cors);
}

void respond_with_json_bytes(SynapseRequest& request,
                             int code,
                             std::span<const std::uint8_t> json_bytes,
                             bool send_cors) {
  request.set_response_code(code);

  if (request.disconnected) {
    pcp::logging::get_logger("synapse.http.server")
        ->warningf("Not sending response to request %s, already disconnected.",
                   request.repr().c_str());
    return;
  }

  request.set_response_header("Content-Type", "application/json");
  request.set_response_header("Content-Length",
                              std::to_string(json_bytes.size()));

  if (!request.response.has_header("Cache-Control")) {
    request.set_response_header("Cache-Control",
                                "no-cache, no-store, must-revalidate");
  }

  if (send_cors) {
    set_cors_headers(request);
  }

  request.response.body.assign(json_bytes.begin(), json_bytes.end());
  request.response.started_writing = true;
  finish_request(request);
}

void respond_with_json_bytes(SynapseRequest& request,
                             int code,
                             std::string_view json_bytes,
                             bool send_cors) {
  const auto* ptr = reinterpret_cast<const std::uint8_t*>(json_bytes.data());
  respond_with_json_bytes(request, code,
                          std::span<const std::uint8_t>(ptr, json_bytes.size()),
                          send_cors);
}

void respond_with_html(SynapseRequest& request,
                       int code,
                       std::string_view html_str) {
  const auto* ptr = reinterpret_cast<const std::uint8_t*>(html_str.data());
  respond_with_html_bytes(request, code,
                          std::span<const std::uint8_t>(ptr, html_str.size()));
}

void respond_with_html_bytes(SynapseRequest& request,
                             int code,
                             std::span<const std::uint8_t> html_bytes) {
  request.set_response_code(code);

  if (request.disconnected) {
    pcp::logging::get_logger("synapse.http.server")
        ->warningf("Not sending response to request %s, already disconnected.",
                   request.repr().c_str());
    return;
  }

  request.set_response_header("Content-Type", "text/html; charset=utf-8");
  request.set_response_header("Content-Length",
                              std::to_string(html_bytes.size()));
  set_clickjacking_protection_headers(request);

  request.response.body.assign(html_bytes.begin(), html_bytes.end());
  request.response.started_writing = true;
  finish_request(request);
}

void respond_with_redirect(SynapseRequest& request,
                           std::string_view url,
                           int status_code,
                           bool cors) {
  pcp::logging::get_logger("synapse.http.server")
      ->debugf("Redirect to %s", std::string(url).c_str());

  if (cors) {
    set_cors_headers(request);
  }

  request.set_response_code(status_code);
  request.set_response_header("Location", std::string(url));
  request.set_response_header("Content-Length", "0");
  request.response.body.clear();
  finish_request(request);
}

void return_json_error(const std::exception_ptr& error,
                       SynapseRequest& request,
                       const pcp::config::HomeServerConfig* config) {
  auto log = pcp::logging::get_logger("synapse.http.server");
  int error_code = pcp::api::HttpStatus::INTERNAL_SERVER_ERROR;
  pcp::Json error_dict = pcp::Json::object();

  pcp::api::ErrorFormatOptions format_opts;
  if (config != nullptr) {
    format_opts.msc3848_enabled = config->experimental.msc3848_enabled;
  }

  try {
    if (error) {
      std::rethrow_exception(error);
    }
    error_dict = pcp::api::cs_error("Internal server error",
                                    pcp::api::Codes::UNKNOWN);
  } catch (const pcp::api::SynapseError& exc) {
    error_code = exc.code;
    error_dict = exc.error_dict(format_opts);
    if (exc.headers.has_value()) {
      for (const auto& [header, value] : *exc.headers) {
        request.set_response_header(header, value);
      }
    }
    const auto error_ctx = exc.debug_context();
    if (error_ctx.has_value() && !error_ctx->empty()) {
      log->infof("%s SynapseError: %d - %s (%s)", request.repr().c_str(),
                 error_code, exc.msg.c_str(), error_ctx->c_str());
    } else {
      log->infof("%s SynapseError: %d - %s", request.repr().c_str(), error_code,
                 exc.msg.c_str());
    }
  } catch (const RequestCancelledError&) {
    error_code = HTTP_STATUS_REQUEST_CANCELLED;
    error_dict = pcp::api::cs_error("Request cancelled",
                                    pcp::api::Codes::UNKNOWN);
    if (!request.disconnected) {
      log->errorf("Got cancellation before client disconnection from %s: %s",
                  request.request_metrics.name.c_str(),
                  request.repr().c_str());
    }
  } catch (const std::exception& exc) {
    error_code = pcp::api::HttpStatus::INTERNAL_SERVER_ERROR;
    error_dict = pcp::api::cs_error("Internal server error",
                                    pcp::api::Codes::UNKNOWN);
    log->errorf("Failed handle request via %s: %s (%s)",
                request.request_metrics.name.c_str(), request.repr().c_str(),
                exc.what());
  } catch (...) {
    error_code = pcp::api::HttpStatus::INTERNAL_SERVER_ERROR;
    error_dict = pcp::api::cs_error("Internal server error",
                                    pcp::api::Codes::UNKNOWN);
    log->errorf("Failed handle request via %s: %s (unknown exception)",
                request.request_metrics.name.c_str(), request.repr().c_str());
  }

  // Если запись ответа уже началась, прерываем соединение вместо искажения тела.
  if (request.response.started_writing) {
    request.response.abort_connection = true;
    return;
  }

  try {
    respond_with_json(request, error_code, error_dict, /*send_cors=*/true,
                      /*canonical_json=*/true);
  } catch (const pcp::util::CanonicalJsonError&) {
    // Запасной путь на случай, если error_dict содержит не-канонические числа.
    respond_with_json(request, error_code, error_dict, /*send_cors=*/true,
                      /*canonical_json=*/false);
  }
}

void return_html_error(const std::exception_ptr& error,
                       SynapseRequest& request,
                       std::string_view error_template) {
  auto log = pcp::logging::get_logger("synapse.http.server");
  int code = pcp::api::HttpStatus::INTERNAL_SERVER_ERROR;
  std::string msg = "Internal server error";

  try {
    if (error) {
      std::rethrow_exception(error);
    }
  } catch (const pcp::api::RedirectException& redir) {
    code = redir.code;
    msg = redir.msg;
    if (redir.headers.has_value()) {
      for (const auto& [header, value] : *redir.headers) {
        request.set_response_header(header, value);
      }
    }
    log->infof("%s redirect to %s", request.repr().c_str(),
               redir.location.c_str());
    request.set_response_header("Location", redir.location);
    request.response.cookies.insert(request.response.cookies.end(),
                                    redir.cookies.begin(), redir.cookies.end());
  } catch (const pcp::api::SynapseError& exc) {
    code = exc.code;
    msg = exc.msg;
    if (exc.headers.has_value()) {
      for (const auto& [header, value] : *exc.headers) {
        request.set_response_header(header, value);
      }
    }
    log->infof("%s SynapseError: %d - %s", request.repr().c_str(), code,
               msg.c_str());
  } catch (const pcp::api::CodeMessageException& cme) {
    code = cme.code;
    msg = cme.msg;
    if (cme.headers.has_value()) {
      for (const auto& [header, value] : *cme.headers) {
        request.set_response_header(header, value);
      }
    }
    log->errorf("Failed handle request %s: %s", request.repr().c_str(),
                cme.what());
  } catch (const RequestCancelledError&) {
    code = HTTP_STATUS_REQUEST_CANCELLED;
    msg = "Request cancelled";
    if (!request.disconnected) {
      log->errorf(
          "Got cancellation before client disconnection when handling request %s",
          request.repr().c_str());
    }
  } catch (const std::exception& exc) {
    code = pcp::api::HttpStatus::INTERNAL_SERVER_ERROR;
    msg = "Internal server error";
    log->errorf("Failed handle request %s: %s", request.repr().c_str(),
                exc.what());
  } catch (...) {
    code = pcp::api::HttpStatus::INTERNAL_SERVER_ERROR;
    msg = "Internal server error";
    log->errorf("Failed handle request %s (unknown exception)",
                request.repr().c_str());
  }

  std::string body =
      replace_all(error_template, "{code}", std::to_string(code));
  body = replace_all(body, "{msg}", html_escape(msg));
  respond_with_html(request, code, body);
}

// ============================================================================
// AsyncResource
// ============================================================================

AsyncResource::AsyncResource(pcp::util::Clock* clock, bool extract_context)
    : clock_(clock), extract_context_(extract_context) {}

SynapseResponse AsyncResource::render(SynapseRequest& request) {
  auto proc_guard = request.processing();
  try {
    request.request_metrics.name = resource_name();

    // Подготавливаем OpenTracing-область сервлета.
    pcp::logging::RawHeaderDict trace_resp_headers;
    pcp::logging::ServletTraceInfo trace_info;
    trace_info.request_id = request.get_request_id();
    trace_info.method = request.method;
    trace_info.redacted_uri = request.get_redacted_uri();
    trace_info.client_ip = request.get_client_ip_if_available();
    trace_info.request_name = request.request_metrics.name;
    if (pcp::logging::is_tracing_enabled()) {
      trace_info.request_headers = request.headers.to_raw_header_dict();
    }
    trace_info.response_headers = &trace_resp_headers;
    trace_info.on_span_created = [&request](std::shared_ptr<pcp::logging::Span> sp) {
      request.set_opentracing_span(std::move(sp));
    };
    trace_info.get_final_operation_name = [&request]() {
      return request.request_metrics.name;
    };
    trace_info.get_final_request_tag = [&request]() {
      return (request.logcontext && request.logcontext->tag.has_value())
                 ? *request.logcontext->tag
                 : std::string{};
    };

    auto trace_scope =
        pcp::logging::trace_servlet(std::move(trace_info), extract_context_);

    // Копируем заголовки трассировки (например, Synapse-Trace-Id) в ответ запроса.
    for (const auto& [k, vals] : trace_resp_headers) {
      request.response.headers.set_raw_headers(k, vals);
    }

    ServletResult callback_return;
    try {
      callback_return = async_render(request);
    } catch (const pcp::api::LimitExceededError& e) {
      if (e.pause.has_value() && *e.pause > 0.0 && clock_ != nullptr) {
        clock_->sleep(*e.pause);
      }
      throw;
    }

    if (callback_return.has_value()) {
      send_response(request, callback_return->first, callback_return->second);
    }
  } catch (...) {
    send_error_response(std::current_exception(), request);
  }
  return request.response;
}

ServletResult AsyncResource::async_render(SynapseRequest& request) {
  std::string_view m = request.method;
  if (m == "HEAD") {
    m = "GET";
  }

  if (m == "GET") {
    return async_render_GET(request);
  }
  if (m == "POST") {
    return async_render_POST(request);
  }
  if (m == "PUT") {
    return async_render_PUT(request);
  }
  if (m == "DELETE") {
    return async_render_DELETE(request);
  }
  if (m == "OPTIONS") {
    return async_render_OPTIONS(request);
  }

  throw pcp::api::UnrecognizedRequestError(
      "Unrecognized request", pcp::api::HttpStatus::METHOD_NOT_ALLOWED);
}

ServletResult AsyncResource::async_render_GET(SynapseRequest& /*request*/) {
  throw pcp::api::UnrecognizedRequestError(
      "Unrecognized request", pcp::api::HttpStatus::METHOD_NOT_ALLOWED);
}

ServletResult AsyncResource::async_render_POST(SynapseRequest& /*request*/) {
  throw pcp::api::UnrecognizedRequestError(
      "Unrecognized request", pcp::api::HttpStatus::METHOD_NOT_ALLOWED);
}

ServletResult AsyncResource::async_render_PUT(SynapseRequest& /*request*/) {
  throw pcp::api::UnrecognizedRequestError(
      "Unrecognized request", pcp::api::HttpStatus::METHOD_NOT_ALLOWED);
}

ServletResult AsyncResource::async_render_DELETE(SynapseRequest& /*request*/) {
  throw pcp::api::UnrecognizedRequestError(
      "Unrecognized request", pcp::api::HttpStatus::METHOD_NOT_ALLOWED);
}

ServletResult AsyncResource::async_render_OPTIONS(SynapseRequest& /*request*/) {
  throw pcp::api::UnrecognizedRequestError(
      "Unrecognized request", pcp::api::HttpStatus::METHOD_NOT_ALLOWED);
}

// ============================================================================
// DirectServeJsonResource
// ============================================================================

DirectServeJsonResource::DirectServeJsonResource(bool canonical_json,
                                                 bool extract_context,
                                                 pcp::util::Clock* clock)
    : AsyncResource(clock, extract_context), canonical_json_(canonical_json) {}

void DirectServeJsonResource::send_response(SynapseRequest& request,
                                            int code,
                                            const pcp::Json& response_object) {
  respond_with_json(request, code, response_object, /*send_cors=*/true,
                    canonical_json_);
}

void DirectServeJsonResource::send_error_response(
    const std::exception_ptr& error, SynapseRequest& request) {
  return_json_error(error, request, nullptr);
}

// ============================================================================
// JsonResource
// ============================================================================

JsonResource::JsonResource(pcp::util::Clock* clock,
                           const pcp::config::HomeServerConfig* config,
                           bool canonical_json,
                           bool extract_context)
    : DirectServeJsonResource(canonical_json, extract_context, clock),
      config_(config) {}

void JsonResource::register_paths(
    std::string_view method,
    const std::vector<CompiledRoutePattern>& path_patterns,
    ServletCallback callback,
    std::string servlet_classname,
    bool cancellable) {
  auto log = pcp::logging::get_logger("synapse.http.server");
  const std::string method_str(method);

  std::unique_lock<std::shared_mutex> lock(routes_mutex_);
  for (const auto& pat : path_patterns) {
    if (log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
      log->debugf("Registering for %s %s", method_str.c_str(),
                  pat.pattern_str.c_str());
    }

    RouteGroup* target_group = nullptr;
    if (!pat.pattern_str.empty()) {
      for (auto& group : routes_) {
        if (group.pattern.pattern_str == pat.pattern_str) {
          target_group = &group;
          break;
        }
      }
    }
    if (target_group == nullptr) {
      routes_.push_back(RouteGroup{pat, {}});
      target_group = &routes_.back();
    }

    target_group->methods[method_str].push_back(
        PathEntry{callback, servlet_classname, cancellable});
  }
}

std::size_t JsonResource::route_count() const {
  std::shared_lock<std::shared_mutex> lock(routes_mutex_);
  return routes_.size();
}

ServletResult JsonResource::async_render(SynapseRequest& request) {
  std::string lookup_method = request.method;
  if (lookup_method == "HEAD") {
    lookup_method = "GET";
  }

  std::vector<PathEntry> matched_entries;
  PathCaptures matched_named;
  std::vector<std::string> matched_positional;
  bool path_matched = false;

  {
    std::shared_lock<std::shared_mutex> lock(routes_mutex_);
    for (const auto& group : routes_) {
      PathCaptures named;
      std::vector<std::string> positional;
      if (group.pattern.match(request.path, named, positional)) {
        path_matched = true;
        matched_named = std::move(named);
        matched_positional = std::move(positional);
        const auto it = group.methods.find(lookup_method);
        if (it != group.methods.end() && !it->second.empty()) {
          matched_entries = it->second;
        }
        break;
      }
    }
  }

  // CORS preflight OPTIONS: если явный OPTIONS-обработчик не зарегистрирован,
  // отдаём 204 No Content с CORS-заголовками (совместимо с OptionsResource).
  if (lookup_method == "OPTIONS" && matched_entries.empty() &&
      handle_options_preflight_) {
    request.set_response_code(pcp::api::HttpStatus::NO_CONTENT);
    request.set_response_header("Content-Length", "0");
    set_cors_headers(request);
    request.response.body.clear();
    finish_request(request);
    return std::nullopt;
  }

  if (!path_matched) {
    throw pcp::api::UnrecognizedRequestError("Unrecognized request",
                                             pcp::api::HttpStatus::NOT_FOUND);
  }

  if (matched_entries.empty()) {
    throw pcp::api::UnrecognizedRequestError(
        "Unrecognized request", pcp::api::HttpStatus::METHOD_NOT_ALLOWED);
  }

  request.path_captures = matched_named;
  request.positional_captures = std::move(matched_positional);

  // Пробуем зарегистрированные обработчики от последнего к первому,
  // откатываясь только на внутренний сентинел ServletMethodNotHandledError.
  for (auto it = matched_entries.rbegin(); it != matched_entries.rend(); ++it) {
    request.is_render_cancellable = it->cancellable;
    request.request_metrics.name = it->servlet_classname;
    try {
      return it->callback(request, request.path_captures);
    } catch (const ServletMethodNotHandledError&) {
      continue;
    }
  }

  throw pcp::api::UnrecognizedRequestError(
      "Unrecognized request", pcp::api::HttpStatus::METHOD_NOT_ALLOWED);
}

void JsonResource::send_error_response(const std::exception_ptr& error,
                                       SynapseRequest& request) {
  return_json_error(error, request, config_);
}

// ============================================================================
// DirectServeHtmlResource
// ============================================================================

DirectServeHtmlResource::DirectServeHtmlResource(bool extract_context,
                                                 pcp::util::Clock* clock,
                                                 std::string error_template)
    : AsyncResource(clock, extract_context),
      error_template_(std::move(error_template)) {}

void DirectServeHtmlResource::send_response(SynapseRequest& request,
                                            int code,
                                            const pcp::Json& response_object) {
  if (response_object.is_string()) {
    respond_with_html(request, code, response_object.get<std::string>());
  } else {
    respond_with_html(request, code, response_object.dump());
  }
}

void DirectServeHtmlResource::send_error_response(
    const std::exception_ptr& error, SynapseRequest& request) {
  return_html_error(error, request, error_template_);
}

// ============================================================================
// StaticResource
// ============================================================================

StaticResource::StaticResource(std::filesystem::path root_directory)
    : root_directory_(std::move(root_directory)) {}

SynapseResponse StaticResource::render(SynapseRequest& request) {
  if (request.method != "GET" && request.method != "HEAD") {
    const pcp::api::UnrecognizedRequestError err(
        "Unrecognized request", pcp::api::HttpStatus::METHOD_NOT_ALLOWED);
    return_json_error(std::make_exception_ptr(err), request, nullptr);
    return request.response;
  }

  set_clickjacking_protection_headers(request);

  std::string rel = url_unquote(request.path);
  if (rel.find('\0') != std::string::npos) {
    const pcp::api::NotFoundError err("Not found");
    return_json_error(std::make_exception_ptr(err), request, nullptr);
    return request.response;
  }
  while (!rel.empty() && rel.front() == '/') {
    rel.erase(0, 1);
  }

  std::error_code ec;
  const auto canonical_root = std::filesystem::weakly_canonical(root_directory_, ec);
  if (ec) {
    const pcp::api::NotFoundError err("Not found");
    return_json_error(std::make_exception_ptr(err), request, nullptr);
    return request.response;
  }

  const auto target =
      std::filesystem::weakly_canonical(canonical_root / rel, ec);
  if (ec) {
    const pcp::api::NotFoundError err("Not found");
    return_json_error(std::make_exception_ptr(err), request, nullptr);
    return request.response;
  }

  // Защита от path traversal за пределы root_directory_.
  const std::string root_str = canonical_root.string();
  const std::string target_str = target.string();
  const bool inside_root =
      (target_str == root_str) ||
      (target_str.size() > root_str.size() &&
       target_str.compare(0, root_str.size(), root_str) == 0 &&
       (root_str.back() == '/' || target_str[root_str.size()] == '/'));

  // Листинг каталогов запрещён (directoryListing() -> notFound()).
  if (!inside_root || !std::filesystem::exists(target, ec) ||
      std::filesystem::is_directory(target, ec)) {
    const pcp::api::NotFoundError err("Not found");
    return_json_error(std::make_exception_ptr(err), request, nullptr);
    return request.response;
  }

  std::ifstream file(target, std::ios::binary | std::ios::ate);
  if (!file.is_open()) {
    const pcp::api::NotFoundError err("Not found");
    return_json_error(std::make_exception_ptr(err), request, nullptr);
    return request.response;
  }

  const std::streamsize size = file.tellg();
  file.seekg(0, std::ios::beg);

  std::vector<std::uint8_t> data(static_cast<std::size_t>(std::max<std::streamsize>(0, size)));
  if (size > 0 &&
      !file.read(reinterpret_cast<char*>(data.data()), size)) {
    const pcp::api::SynapseError err(
        pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
        "Failed to read static file");
    return_json_error(std::make_exception_ptr(err), request, nullptr);
    return request.response;
  }

  request.set_response_code(pcp::api::HttpStatus::OK);
  request.set_response_header("Content-Type",
                              std::string(guess_content_type(target)));
  request.set_response_header("Content-Length", std::to_string(data.size()));
  request.response.body = std::move(data);
  request.response.started_writing = true;
  finish_request(request);
  return request.response;
}

// ============================================================================
// UnrecognizedRequestResource, RootRedirect, OptionsResource, RootOptionsRedirectResource
// ============================================================================

SynapseResponse UnrecognizedRequestResource::render(SynapseRequest& request) {
  const auto err = pcp::api::UnrecognizedRequestError(
      "Unrecognized request", pcp::api::HttpStatus::NOT_FOUND);
  return_json_error(std::make_exception_ptr(err), request, nullptr);
  return request.response;
}

std::shared_ptr<HttpResource> UnrecognizedRequestResource::get_child(
    std::string_view /*segment*/, SynapseRequest& /*request*/) {
  return blank_leaf_unrecognized_resource();
}

RootRedirect::RootRedirect(std::string target_url)
    : target_url_(std::move(target_url)) {}

SynapseResponse RootRedirect::render(SynapseRequest& request) {
  if (request.method != "GET" && request.method != "HEAD") {
    const pcp::api::UnrecognizedRequestError err(
        "Unrecognized request", pcp::api::HttpStatus::METHOD_NOT_ALLOWED);
    return_json_error(std::make_exception_ptr(err), request, nullptr);
    return request.response;
  }
  respond_with_redirect(request, target_url_, pcp::api::HttpStatus::FOUND,
                        false);
  return request.response;
}

std::shared_ptr<HttpResource> RootRedirect::get_child(
    std::string_view segment, SynapseRequest& request) {
  if (segment.empty()) {
    return shared_from_this();
  }
  return HttpResource::get_child(segment, request);
}

SynapseResponse OptionsResource::render(SynapseRequest& request) {
  if (request.method == "OPTIONS") {
    request.set_response_code(pcp::api::HttpStatus::NO_CONTENT);
    request.set_response_header("Content-Length", "0");
    set_cors_headers(request);
    request.response.body.clear();
    finish_request(request);
    return request.response;
  }
  return HttpResource::render(request);
}

std::shared_ptr<HttpResource> OptionsResource::get_child_with_default(
    std::string_view segment, SynapseRequest& request) {
  if (request.method == "OPTIONS") {
    return shared_from_this();
  }
  return HttpResource::get_child_with_default(segment, request);
}

RootOptionsRedirectResource::RootOptionsRedirectResource(std::string target_url)
    : target_url_(std::move(target_url)) {}

SynapseResponse RootOptionsRedirectResource::render(SynapseRequest& request) {
  if (request.method == "OPTIONS") {
    return OptionsResource::render(request);
  }
  if (request.method != "GET" && request.method != "HEAD") {
    const pcp::api::UnrecognizedRequestError err(
        "Unrecognized request", pcp::api::HttpStatus::METHOD_NOT_ALLOWED);
    return_json_error(std::make_exception_ptr(err), request, nullptr);
    return request.response;
  }
  respond_with_redirect(request, target_url_, pcp::api::HttpStatus::FOUND,
                        false);
  return request.response;
}

std::shared_ptr<HttpResource> RootOptionsRedirectResource::get_child(
    std::string_view segment, SynapseRequest& request) {
  if (segment.empty()) {
    return shared_from_this();
  }
  return OptionsResource::get_child(segment, request);
}

// ============================================================================
// AdditionalResource (synapse/http/additional_resource.py)
// ============================================================================

AdditionalResource::AdditionalResource(SimpleServletCallback handler,
                                       pcp::util::Clock* clock)
    : DirectServeJsonResource(false, false, clock),
      handler_(std::move(handler)) {}

ServletResult AdditionalResource::async_render(SynapseRequest& request) {
  if (!handler_) {
    throw pcp::api::UnrecognizedRequestError("Unrecognized request",
                                             pcp::api::HttpStatus::NOT_FOUND);
  }
  return handler_(request);
}

// ============================================================================
// ClientRestResource (synapse/rest/__init__.py)
// ============================================================================

ClientRestResource::ClientRestResource(
    pcp::util::Clock* clock,
    const pcp::config::HomeServerConfig* config,
    std::optional<std::vector<std::string>> servlet_groups)
    : JsonResource(clock, config, /*canonical_json=*/false,
                   /*extract_context=*/false) {
  // Инициализируем базовую группу "client" (наполняется из слоя rest/client).
  servlet_groups_.try_emplace("client");
  if (config != nullptr && config->media.can_load_media_repo) {
    servlet_groups_.try_emplace("media");
  }
  if (servlet_groups.has_value()) {
    register_servlet_groups(*this, servlet_groups);
  }
}

void ClientRestResource::define_servlet_group(
    std::string group_name,
    std::vector<ClientServletRegistration> registrars) {
  servlet_groups_[std::move(group_name)] = std::move(registrars);
}

bool ClientRestResource::is_main_process_only_servlet(
    std::string_view servlet_module_name) noexcept {
  static constexpr std::array<std::string_view, 13> kMainOnly = {
      "pusher",
      "logout",
      "auth",
      "tokenrefresh",
      "reporting",
      "openid",
      "thirdparty",
      "room_upgrade_rest_servlet",
      "account_validity",
      "admin",
      "mutual_rooms",
      "login_token_request",
      "rendezvous",
  };
  return std::find(kMainOnly.begin(), kMainOnly.end(), servlet_module_name) !=
         kMainOnly.end();
}

void ClientRestResource::register_servlet_groups(
    HttpServer& target_server,
    const std::optional<std::vector<std::string>>& servlet_groups) const {
  const bool is_main_process =
      (config_ == nullptr) || !config_->worker.worker_app.has_value();

  std::vector<std::string> groups_to_register;
  if (servlet_groups.has_value() && !servlet_groups->empty()) {
    groups_to_register = *servlet_groups;
  } else {
    groups_to_register.reserve(servlet_groups_.size());
    for (const auto& [name, _] : servlet_groups_) {
      groups_to_register.push_back(name);
    }
  }

  auto log = pcp::logging::get_logger("synapse.rest");
  for (const auto& group_name : groups_to_register) {
    const auto it = servlet_groups_.find(group_name);
    if (it == servlet_groups_.end()) {
      if (group_name == "media") {
        log->warning(
            "media.can_load_media_repo needs to be configured for the media "
            "servlet to be available");
      }
      throw std::runtime_error(
          "Attempting to register unknown client servlet: '" + group_name +
          "'");
    }

    for (const auto& reg : it->second) {
      if (!is_main_process &&
          (reg.main_process_only || is_main_process_only_servlet(reg.name))) {
        continue;
      }
      if (reg.register_fn) {
        reg.register_fn(target_server);
      }
    }
  }
}

}  // namespace pcp::http
