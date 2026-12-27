#include "pcp/http/servlet.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/util/stringutils.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <sstream>
#include <stdexcept>

namespace pcp::http {

namespace {

std::string_view trim_ascii_ws(std::string_view sv) noexcept {
  while (!sv.empty() &&
         std::isspace(static_cast<unsigned char>(sv.front())) != 0) {
    sv.remove_prefix(1);
  }
  while (!sv.empty() &&
         std::isspace(static_cast<unsigned char>(sv.back())) != 0) {
    sv.remove_suffix(1);
  }
  return sv;
}

bool iequals_ascii(std::string_view a, std::string_view b) noexcept {
  if (a.size() != b.size()) {
    return false;
  }
  for (std::size_t i = 0; i < a.size(); ++i) {
    const auto ca = static_cast<unsigned char>(a[i]);
    const auto cb = static_cast<unsigned char>(b[i]);
    if (std::tolower(ca) != std::tolower(cb)) {
      return false;
    }
  }
  return true;
}

// Форматирует строку в стиле Python repr (одинарные кавычки).
std::string python_repr_str(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 2);
  out.push_back('\'');
  for (const char ch : s) {
    if (ch == '\'' || ch == '\\') {
      out.push_back('\\');
    }
    out.push_back(ch);
  }
  out.push_back('\'');
  return out;
}

// Проверяет кодировку значения query-параметра и вхождение в allowed_values
// (перевод _parse_string_value из synapse/http/servlet.py:604).
std::string parse_string_value(
    const std::string& raw_value,
    const std::optional<std::vector<std::string>>& allowed_values,
    std::string_view name,
    std::string_view encoding) {
  if (iequals_ascii(encoding, "ascii")) {
    if (!pcp::util::is_ascii(raw_value)) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Query parameter " + python_repr_str(name) + " must be " +
              std::string(encoding));
    }
  } else if (iequals_ascii(encoding, "utf-8") ||
             iequals_ascii(encoding, "utf8")) {
    if (!pcp::util::is_valid_utf8(raw_value)) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Query parameter " + python_repr_str(name) + " must be " +
              std::string(encoding));
    }
  }

  if (allowed_values.has_value()) {
    const auto it = std::find(allowed_values->begin(), allowed_values->end(),
                              raw_value);
    if (it == allowed_values->end()) {
      std::ostringstream oss;
      oss << "Query parameter " << python_repr_str(name) << " must be one of [";
      for (std::size_t i = 0; i < allowed_values->size(); ++i) {
        if (i > 0) {
          oss << ", ";
        }
        oss << python_repr_str((*allowed_values)[i]);
      }
      oss << ']';
      throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                   oss.str(), pcp::api::Codes::INVALID_PARAM);
    }
  }

  return raw_value;
}

}  // namespace

// ============================================================================
// Парсеры целочисленных query-параметров
// ============================================================================

std::optional<std::int64_t> parse_integer_from_args(
    const QueryArgsMap& args,
    std::string_view name,
    std::optional<std::int64_t> default_val,
    bool required,
    bool negative) {
  const auto it = args.find(std::string(name));
  if (it == args.end() || it->second.empty()) {
    if (!required) {
      return default_val;
    }
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Missing required integer query parameter " + std::string(name),
        pcp::api::Codes::MISSING_PARAM);
  }

  const std::string_view raw = trim_ascii_ws(it->second.front());
  std::string_view digits = raw;
  bool is_plus = false;
  if (!digits.empty() && digits.front() == '+') {
    is_plus = true;
    digits.remove_prefix(1);
  }

  std::int64_t integer = 0;
  bool ok = !digits.empty();
  if (ok) {
    // std::from_chars не принимает ведущий '+', поэтому обрабатываем его отдельно
    // (сохраняя запрет двойных знаков вроде "+-1").
    if (is_plus && (digits.front() == '-' || digits.front() == '+')) {
      ok = false;
    } else {
      const auto res = std::from_chars(
          digits.data(), digits.data() + digits.size(), integer, 10);
      ok = (res.ec == std::errc{} &&
            res.ptr == digits.data() + digits.size());
    }
  }

  if (!ok) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Query parameter " + std::string(name) + " must be an integer",
        pcp::api::Codes::INVALID_PARAM);
  }

  if (!negative && integer < 0) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Query parameter " + std::string(name) +
            " must be a positive integer.",
        pcp::api::Codes::INVALID_PARAM);
  }

  return integer;
}

std::optional<std::int64_t> parse_integer(
    const SynapseRequest& request,
    std::string_view name,
    std::optional<std::int64_t> default_val,
    bool required,
    bool negative) {
  return parse_integer_from_args(request.query_params, name, default_val,
                                 required, negative);
}

std::int64_t parse_integer_required(const SynapseRequest& request,
                                    std::string_view name,
                                    bool negative) {
  return *parse_integer_from_args(request.query_params, name, std::nullopt,
                                  /*required=*/true, negative);
}

std::int64_t parse_integer_or(const SynapseRequest& request,
                              std::string_view name,
                              std::int64_t default_val,
                              bool negative) {
  return *parse_integer_from_args(request.query_params, name, default_val,
                                  /*required=*/false, negative);
}

// ============================================================================
// Парсеры булевых query-параметров
// ============================================================================

std::optional<bool> parse_boolean_from_args(const QueryArgsMap& args,
                                            std::string_view name,
                                            std::optional<bool> default_val,
                                            bool required) {
  const auto it = args.find(std::string(name));
  if (it != args.end() && !it->second.empty()) {
    const std::string& raw = it->second.front();
    if (raw == "true") {
      return true;
    }
    if (raw == "false") {
      return false;
    }
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Boolean query parameter " + python_repr_str(name) +
            " must be one of ['true', 'false']",
        pcp::api::Codes::INVALID_PARAM);
  }

  if (required) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Missing boolean query parameter " + python_repr_str(name),
        pcp::api::Codes::MISSING_PARAM);
  }
  return default_val;
}

std::optional<bool> parse_boolean(const SynapseRequest& request,
                                  std::string_view name,
                                  std::optional<bool> default_val,
                                  bool required) {
  return parse_boolean_from_args(request.query_params, name, default_val,
                                 required);
}

bool parse_boolean_required(const SynapseRequest& request,
                            std::string_view name) {
  return *parse_boolean_from_args(request.query_params, name, std::nullopt,
                                  /*required=*/true);
}

bool parse_boolean_or(const SynapseRequest& request,
                      std::string_view name,
                      bool default_val) {
  return *parse_boolean_from_args(request.query_params, name, default_val,
                                  /*required=*/false);
}

// ============================================================================
// Парсеры байтовых и строковых query-параметров
// ============================================================================

std::optional<std::vector<std::uint8_t>> parse_bytes_from_args(
    const QueryArgsMap& args,
    std::string_view name,
    std::optional<std::vector<std::uint8_t>> default_val,
    bool required) {
  const auto it = args.find(std::string(name));
  if (it != args.end() && !it->second.empty()) {
    const std::string& raw = it->second.front();
    return std::vector<std::uint8_t>(raw.begin(), raw.end());
  }
  if (required) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Missing string query parameter " + std::string(name),
        pcp::api::Codes::MISSING_PARAM);
  }
  return default_val;
}

std::optional<std::vector<std::uint8_t>> parse_bytes(
    const SynapseRequest& request,
    std::string_view name,
    std::optional<std::vector<std::uint8_t>> default_val,
    bool required) {
  return parse_bytes_from_args(request.query_params, name,
                               std::move(default_val), required);
}

std::optional<std::vector<std::string>> parse_strings_from_args(
    const QueryArgsMap& args,
    std::string_view name,
    std::optional<std::vector<std::string>> default_val,
    bool required,
    const std::optional<std::vector<std::string>>& allowed_values,
    std::string_view encoding) {
  const auto it = args.find(std::string(name));
  if (it != args.end() && !it->second.empty()) {
    std::vector<std::string> out;
    out.reserve(it->second.size());
    for (const auto& val : it->second) {
      out.push_back(parse_string_value(val, allowed_values, name, encoding));
    }
    return out;
  }

  if (required) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Missing string query parameter " + python_repr_str(name),
        pcp::api::Codes::MISSING_PARAM);
  }
  return default_val;
}

std::optional<std::string> parse_string_from_args(
    const QueryArgsMap& args,
    std::string_view name,
    std::optional<std::string> default_val,
    bool required,
    const std::optional<std::vector<std::string>>& allowed_values,
    std::string_view encoding) {
  std::optional<std::vector<std::string>> default_vec;
  if (default_val.has_value()) {
    default_vec = std::vector<std::string>{std::move(*default_val)};
  }
  auto strings = parse_strings_from_args(args, name, std::move(default_vec),
                                         required, allowed_values, encoding);
  if (!strings.has_value() || strings->empty()) {
    return std::nullopt;
  }
  return std::move(strings->front());
}

std::optional<std::string> parse_string(
    const SynapseRequest& request,
    std::string_view name,
    std::optional<std::string> default_val,
    bool required,
    const std::optional<std::vector<std::string>>& allowed_values,
    std::string_view encoding) {
  return parse_string_from_args(request.query_params, name,
                                std::move(default_val), required,
                                allowed_values, encoding);
}

std::string parse_string_required(
    const SynapseRequest& request,
    std::string_view name,
    const std::optional<std::vector<std::string>>& allowed_values,
    std::string_view encoding) {
  return *parse_string_from_args(request.query_params, name, std::nullopt,
                                 /*required=*/true, allowed_values, encoding);
}

std::string parse_string_or(
    const SynapseRequest& request,
    std::string_view name,
    std::string default_val,
    const std::optional<std::vector<std::string>>& allowed_values,
    std::string_view encoding) {
  return *parse_string_from_args(request.query_params, name,
                                 std::move(default_val), /*required=*/false,
                                 allowed_values, encoding);
}

// ============================================================================
// Парсеры JSON query-параметров и тела запроса
// ============================================================================

std::optional<pcp::Json> parse_json_from_args(const QueryArgsMap& args,
                                              std::string_view name,
                                              std::optional<pcp::Json> default_val,
                                              bool required,
                                              std::string_view encoding) {
  const auto it = args.find(std::string(name));
  if (it == args.end() || it->second.empty()) {
    if (!required) {
      return default_val;
    }
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Missing required JSON query parameter " + std::string(name),
        pcp::api::Codes::MISSING_PARAM);
  }

  const auto json_str = parse_string_from_args(
      args, name, std::nullopt, /*required=*/true, std::nullopt, encoding);
  try {
    return pcp::util::decode_json(url_unquote(*json_str));
  } catch (const std::exception&) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Query parameter " + std::string(name) + " must be a valid JSON object",
        pcp::api::Codes::NOT_JSON);
  }
}

std::optional<pcp::Json> parse_json(const SynapseRequest& request,
                                    std::string_view name,
                                    std::optional<pcp::Json> default_val,
                                    bool required,
                                    std::string_view encoding) {
  return parse_json_from_args(request.query_params, name, std::move(default_val),
                              required, encoding);
}

std::optional<pcp::Json> parse_json_value_from_request(
    const SynapseRequest& request, bool allow_empty_body) {
  if (request.body.empty()) {
    if (allow_empty_body) {
      return std::nullopt;
    }
    if (request.parsed_json_cache.has_value()) {
      return *request.parsed_json_cache;
    }
  } else if (request.parsed_json_cache.has_value()) {
    return *request.parsed_json_cache;
  }

  const std::string content_str = request.body_as_string();
  if (!pcp::util::is_valid_utf8(content_str)) {
    pcp::logging::get_logger("synapse.http.servlet")
        ->warningf("Unable to parse JSON from %s %s request: invalid UTF-8",
                   request.method.c_str(), request.get_redacted_uri().c_str());
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "Content not JSON.",
                                 pcp::api::Codes::NOT_JSON);
  }

  try {
    pcp::Json parsed = pcp::util::decode_json(content_str);
    request.parsed_json_cache = parsed;
    return parsed;
  } catch (const std::exception& e) {
    pcp::logging::get_logger("synapse.http.servlet")
        ->warningf("Unable to parse JSON from %s %s response: %s",
                   request.method.c_str(), request.get_redacted_uri().c_str(),
                   e.what());
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "Content not JSON.",
                                 pcp::api::Codes::NOT_JSON);
  }
}

pcp::Json parse_json_object_from_request(const SynapseRequest& request,
                                         bool allow_empty_body) {
  auto content = parse_json_value_from_request(request, allow_empty_body);
  if (allow_empty_body && !content.has_value()) {
    return pcp::Json::object();
  }
  if (!content.has_value() || !content->is_object()) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "Content must be a JSON object.",
                                 pcp::api::Codes::BAD_JSON);
  }
  return std::move(*content);
}

void validate_canonicaljson(const pcp::Json& value,
                            pcp::util::CanonicalizationOptions options) {
  try {
    pcp::util::validate_canonical_json(value, options);
  } catch (const pcp::util::CanonicalJsonError& e) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 std::string("Invalid canonical JSON: ") +
                                     e.what(),
                                 pcp::api::Codes::BAD_JSON);
  }
}

pcp::Json parse_canonical_json_object_from_request(
    const SynapseRequest& request,
    bool allow_empty_body,
    pcp::util::CanonicalizationOptions options) {
  pcp::Json obj = parse_json_object_from_request(request, allow_empty_body);
  validate_canonicaljson(obj, options);
  return obj;
}

void assert_params_in_dict(const pcp::Json& body,
                           const std::vector<std::string>& required) {
  if (!body.is_object()) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "Content must be a JSON object.",
                                 pcp::api::Codes::BAD_JSON);
  }

  std::vector<std::string> absent;
  for (const auto& k : required) {
    if (!body.contains(k)) {
      absent.push_back(k);
    }
  }

  if (!absent.empty()) {
    std::ostringstream oss;
    oss << "Missing params: [";
    for (std::size_t i = 0; i < absent.size(); ++i) {
      if (i > 0) {
        oss << ", ";
      }
      oss << python_repr_str(absent[i]);
    }
    oss << ']';
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST, oss.str(),
                                 pcp::api::Codes::MISSING_PARAM);
  }
}

void assert_params_in_dict(const pcp::Json& body,
                           std::initializer_list<std::string_view> required) {
  std::vector<std::string> keys;
  keys.reserve(required.size());
  for (const std::string_view k : required) {
    keys.emplace_back(k);
  }
  assert_params_in_dict(body, keys);
}

// ============================================================================
// RestServlet (synapse/http/servlet.py:1012)
// ============================================================================

ServletResult RestServlet::on_GET(SynapseRequest& /*request*/) {
  throw ServletMethodNotHandledError();
}

ServletResult RestServlet::on_POST(SynapseRequest& /*request*/) {
  throw ServletMethodNotHandledError();
}

ServletResult RestServlet::on_PUT(SynapseRequest& /*request*/) {
  throw ServletMethodNotHandledError();
}

ServletResult RestServlet::on_DELETE(SynapseRequest& /*request*/) {
  throw ServletMethodNotHandledError();
}

ServletResult RestServlet::on_OPTIONS(SynapseRequest& request) {
  request.set_response_code(pcp::api::HttpStatus::NO_CONTENT);
  request.set_response_header("Content-Length", "0");
  set_cors_headers(request);
  request.response.body.clear();
  finish_request(request);
  return std::nullopt;
}

void RestServlet::register_servlet(HttpServer& http_server) {
  const auto route_patterns = patterns();
  if (route_patterns.empty()) {
    throw std::logic_error("RestServlet must register something.");
  }

  std::vector<std::string> methods = supported_methods();
  if (methods.empty()) {
    methods = {"GET", "PUT", "POST", "DELETE"};
  }

  const std::string name = servlet_name();
  // Захватываем shared_ptr, если сервлет управляется через std::shared_ptr,
  // иначе используем невладеющий указатель (для стековых/unique_ptr сервлетов).
  std::shared_ptr<RestServlet> self_shared = weak_from_this().lock();
  RestServlet* self_raw = this;

  for (const auto& method : methods) {
    const bool cancellable = is_cancellable(method);
    ServletCallback cb;

    if (method == "GET") {
      cb = [self_shared, self_raw](SynapseRequest& req,
                                   const PathCaptures&) -> ServletResult {
        RestServlet* target = self_shared ? self_shared.get() : self_raw;
        return target->on_GET(req);
      };
    } else if (method == "POST") {
      cb = [self_shared, self_raw](SynapseRequest& req,
                                   const PathCaptures&) -> ServletResult {
        RestServlet* target = self_shared ? self_shared.get() : self_raw;
        return target->on_POST(req);
      };
    } else if (method == "PUT") {
      cb = [self_shared, self_raw](SynapseRequest& req,
                                   const PathCaptures&) -> ServletResult {
        RestServlet* target = self_shared ? self_shared.get() : self_raw;
        return target->on_PUT(req);
      };
    } else if (method == "DELETE") {
      cb = [self_shared, self_raw](SynapseRequest& req,
                                   const PathCaptures&) -> ServletResult {
        RestServlet* target = self_shared ? self_shared.get() : self_raw;
        return target->on_DELETE(req);
      };
    } else if (method == "OPTIONS") {
      cb = [self_shared, self_raw](SynapseRequest& req,
                                   const PathCaptures&) -> ServletResult {
        RestServlet* target = self_shared ? self_shared.get() : self_raw;
        return target->on_OPTIONS(req);
      };
    } else {
      continue;
    }

    http_server.register_paths(method, route_patterns, std::move(cb), name,
                               cancellable);
  }
}

void RestServlet::register_servlets(
    HttpServer& http_server,
    const std::vector<std::shared_ptr<RestServlet>>& servlets) {
  for (const auto& servlet : servlets) {
    if (servlet) {
      servlet->register_servlet(http_server);
    }
  }
}

void register_servlets(
    HttpServer& http_server,
    const std::vector<std::shared_ptr<RestServlet>>& servlets) {
  RestServlet::register_servlets(http_server, servlets);
}

// ============================================================================
// ResolveRoomIdMixin (synapse/http/servlet.py:1050)
// ============================================================================

ResolveRoomIdMixin::ResolveRoomIdMixin(LookupRoomAliasFn lookup_fn)
    : lookup_room_alias_fn_(std::move(lookup_fn)) {}

std::pair<std::string, std::optional<std::vector<std::string>>>
ResolveRoomIdMixin::resolve_room_id(
    std::string_view room_identifier,
    std::optional<std::vector<std::string>> remote_room_hosts) const {
  std::string resolved_room_id;

  if (pcp::types::RoomID::is_valid(room_identifier)) {
    resolved_room_id = std::string(room_identifier);
  } else if (pcp::types::RoomAlias::is_valid(room_identifier)) {
    if (!lookup_room_alias_fn_) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
          "Room alias lookup handler not configured");
    }
    const auto room_alias = pcp::types::RoomAlias::from_string(room_identifier);
    auto [room_id, hosts] = lookup_room_alias_fn_(room_alias);
    resolved_room_id = room_id.to_string();
    remote_room_hosts = std::move(hosts);
  } else {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        std::string(room_identifier) + " was not legal room ID or room alias");
  }

  if (resolved_room_id.empty()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Unknown room ID or room alias " + std::string(room_identifier));
  }

  return {std::move(resolved_room_id), std::move(remote_room_hosts)};
}

}  // namespace pcp::http
