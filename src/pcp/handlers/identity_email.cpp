// Реализация IdentityHandler (3PID валидация, привязка/отвязка, поиск,
// сторонние приглашения) и SendEmailHandler (MIME multipart/alternative + ESMTP/STARTTLS/SMTPS).
//
// Полный перевод на C++23 модулей Matrix Synapse v1.167.1:
// - synapse/handlers/identity.py (815 строк)
// - synapse/handlers/send_email.py (212 строк)

#include "pcp/handlers/identity_email.hpp"

#include "pcp/api/urls.hpp"
#include "pcp/config/push_email.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/storage/databases/main/registration.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/hash.hpp"
#include "pcp/util/stringutils.hpp"
#include "pcp/util/threepids.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <sstream>

namespace pcp::handlers {

namespace {

std::shared_ptr<pcp::logging::Logger> identity_logger() {
  return pcp::logging::get_logger("synapse.handlers.identity");
}

std::shared_ptr<pcp::logging::Logger> email_logger() {
  return pcp::logging::get_logger("synapse.handlers.send_email");
}

std::string to_lower_ascii(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (const unsigned char c : s) {
    out.push_back(static_cast<char>(std::tolower(c)));
  }
  return out;
}

std::string to_upper_ascii(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (const unsigned char c : s) {
    out.push_back(static_cast<char>(std::toupper(c)));
  }
  return out;
}

std::string strip_trailing_slashes(std::string_view s) {
  while (!s.empty() && s.back() == '/') {
    s.remove_suffix(1);
  }
  return std::string(s);
}

std::string join_url_path(std::string_view base, std::string_view path) {
  std::string out = strip_trailing_slashes(base);
  if (!path.empty() && path.front() != '/') {
    out.push_back('/');
  }
  out.append(path);
  return out;
}

// Добавляет query-параметр к URL с сохранением существующих параметров и фрагмента.
std::string append_single_query_param(
    std::string_view url,
    std::string_view key,
    std::string_view value) {
  std::string_view base_and_query = url;
  std::string_view fragment;
  const auto hash_pos = url.find('#');
  if (hash_pos != std::string_view::npos) {
    base_and_query = url.substr(0, hash_pos);
    fragment = url.substr(hash_pos);
  }

  const std::string encoded =
      pcp::api::url_encode_query({{std::string(key), std::string(value)}});
  std::string result(base_and_query);
  const auto q_pos = base_and_query.find('?');
  if (q_pos == std::string_view::npos) {
    result.push_back('?');
  } else if (!base_and_query.empty() &&
             base_and_query.back() != '?' &&
             base_and_query.back() != '&') {
    result.push_back('&');
  }
  result.append(encoded);
  result.append(fragment);
  return result;
}

// Проверяет корректность id_server и выбрасывает SynapseError(400) при нарушении.
void assert_valid_id_server(std::string_view id_server) {
  if (!pcp::util::valid_id_server_location(id_server)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "id_server must be a valid hostname with optional port and path components",
        pcp::api::Codes::INVALID_PARAM);
  }
}

// Стандартный Base64 с выравниванием '='.
std::string b64encode_padded(std::string_view data) {
  std::string out = pcp::util::b64encode_unpadded(data);
  while (out.size() % 4 != 0) {
    out.push_back('=');
  }
  return out;
}

// Base64 с разбивкой на строки длиной 76 символов CRLF (RFC 2045 §6.8).
std::string b64encode_mime_wrapped(std::string_view data) {
  const std::string b64 = b64encode_padded(data);
  std::string wrapped;
  wrapped.reserve(b64.size() + (b64.size() / 76) * 2 + 2);
  for (std::size_t i = 0; i < b64.size(); i += 76) {
    wrapped.append(b64, i, std::min<std::size_t>(76, b64.size() - i));
    wrapped.append("\r\n");
  }
  return wrapped;
}

// Проверяет, содержит ли строка не-ASCII символы или управляющие символы.
bool needs_rfc2047_encoding(std::string_view s) noexcept {
  for (const unsigned char c : s) {
    if (c < 0x20 || c >= 0x7F) {
      return true;
    }
  }
  return false;
}

// Кодирует значение заголовка в RFC 2047 UTF-8 Base64, если присутствуют не-ASCII байты.
std::string encode_rfc2047_if_needed(std::string_view value) {
  if (!needs_rfc2047_encoding(value)) {
    return std::string(value);
  }
  return "=?utf-8?b?" + b64encode_padded(value) + "?=";
}

// Защита от CRLF header injection в заголовках электронной почты.
void assert_no_crlf(std::string_view value, std::string_view field_name) {
  if (value.find('\r') != std::string_view::npos ||
      value.find('\n') != std::string_view::npos) {
    throw std::invalid_argument(
        "Email header '" + std::string(field_name) +
        "' must not contain CR or LF characters");
  }
}

// Подставляет все вхождения `%(app)s` в шаблоне строки From (как `from_str % {"app": app_name}`).
std::string interpolate_app_name(std::string_view tmpl, std::string_view app_name) {
  std::string out;
  out.reserve(tmpl.size() + app_name.size());
  constexpr std::string_view kPlaceholder = "%(app)s";
  std::size_t pos = 0;
  while (pos < tmpl.size()) {
    const auto found = tmpl.find(kPlaceholder, pos);
    if (found == std::string_view::npos) {
      out.append(tmpl.substr(pos));
      break;
    }
    out.append(tmpl.substr(pos, found - pos));
    out.append(app_name);
    pos = found + kPlaceholder.size();
  }
  return out;
}

// Форматирует дату RFC 2822 UTC (например, "Sun, 27 Dec 2026 09:50:00 +0000").
std::string format_rfc2822_date(std::int64_t epoch_sec) {
  static constexpr std::array<const char*, 7> kDays = {
      "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
  static constexpr std::array<const char*, 12> kMonths = {
      "Jan", "Feb", "Mar", "Apr", "May", "Jun",
      "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};

  const std::time_t tt = static_cast<std::time_t>(epoch_sec);
  std::tm utc_tm{};
  gmtime_r(&tt, &utc_tm);

  char buf[64] = {};
  std::snprintf(
      buf,
      sizeof(buf),
      "%s, %02d %s %04d %02d:%02d:%02d +0000",
      kDays[static_cast<std::size_t>(utc_tm.tm_wday % 7)],
      utc_tm.tm_mday,
      kMonths[static_cast<std::size_t>(utc_tm.tm_mon % 12)],
      utc_tm.tm_year + 1900,
      utc_tm.tm_hour,
      utc_tm.tm_min,
      utc_tm.tm_sec);
  return std::string(buf);
}

// Форматирует заголовок From по RFC 2822: `Display Name <addr@example.com>` или `addr@example.com`.
std::string format_rfc2822_address(
    std::string_view realname,
    std::string_view addr_spec) {
  if (realname.empty()) {
    return std::string(addr_spec);
  }
  if (needs_rfc2047_encoding(realname)) {
    return encode_rfc2047_if_needed(realname) + " <" + std::string(addr_spec) + ">";
  }
  // Если в имени есть специальные символы RFC 2822, заключаем его в кавычки с экранированием.
  bool needs_quotes = false;
  for (const char c : realname) {
    if (c == '"' || c == '\\' || c == '(' || c == ')' || c == '<' || c == '>' ||
        c == '@' || c == ',' || c == ';' || c == ':' || c == '.' || c == '[' || c == ']') {
      needs_quotes = true;
      break;
    }
  }
  if (!needs_quotes) {
    return std::string(realname) + " <" + std::string(addr_spec) + ">";
  }
  std::string escaped;
  escaped.push_back('"');
  for (const char c : realname) {
    if (c == '"' || c == '\\') {
      escaped.push_back('\\');
    }
    escaped.push_back(c);
  }
  escaped.push_back('"');
  escaped.append(" <");
  escaped.append(addr_spec);
  escaped.push_back('>');
  return escaped;
}

// Нормализует переводы строк к CRLF и применяет RFC 5321 §4.5.2 dot-stuffing для SMTP DATA.
std::string dot_stuff_smtp_data(std::string_view raw) {
  std::string out;
  out.reserve(raw.size() + raw.size() / 32 + 8);
  bool at_line_start = true;
  for (std::size_t i = 0; i < raw.size(); ++i) {
    const char c = raw[i];
    if (at_line_start && c == '.') {
      out.push_back('.');
    }
    if (c == '\r') {
      out.append("\r\n");
      if (i + 1 < raw.size() && raw[i + 1] == '\n') {
        ++i;
      }
      at_line_start = true;
    } else if (c == '\n') {
      out.append("\r\n");
      at_line_start = true;
    } else {
      out.push_back(c);
      at_line_start = false;
    }
  }
  if (!at_line_start) {
    out.append("\r\n");
  }
  out.append(".\r\n");
  return out;
}

// ============================================================================
// Построчный ридер SMTP-ответов (многострочные ответы `XYZ-...` / `XYZ ...`)
// ============================================================================

struct SmtpReply {
  int code = 0;
  std::vector<std::string> lines;
  std::string full_text;
};

class SmtpLineReader {
 public:
  SmtpLineReader(pcp::http::TransportConnection& conn,
                 std::chrono::steady_clock::time_point deadline)
      : conn_(conn), deadline_(deadline) {}

  std::string read_line() {
    while (true) {
      const auto lf = buffer_.find('\n');
      if (lf != std::string::npos) {
        std::string line = buffer_.substr(0, lf);
        buffer_.erase(0, lf + 1);
        if (!line.empty() && line.back() == '\r') {
          line.pop_back();
        }
        return line;
      }
      char chunk[1024];
      const std::size_t n = conn_.read_some(chunk, sizeof(chunk), deadline_);
      if (n == 0) {
        throw SmtpError("Unexpected EOF from SMTP server");
      }
      buffer_.append(chunk, n);
      if (buffer_.size() > 65536) {
        throw SmtpError("SMTP server reply line exceeded maximum size");
      }
    }
  }

  SmtpReply read_reply() {
    SmtpReply reply;
    while (true) {
      const std::string line = read_line();
      if (line.size() < 3 ||
          !std::isdigit(static_cast<unsigned char>(line[0])) ||
          !std::isdigit(static_cast<unsigned char>(line[1])) ||
          !std::isdigit(static_cast<unsigned char>(line[2]))) {
        throw SmtpError("Malformed SMTP reply line: " + line);
      }
      const int code = (line[0] - '0') * 100 + (line[1] - '0') * 10 + (line[2] - '0');
      if (reply.code == 0) {
        reply.code = code;
      }
      const std::string text = line.size() > 4 ? line.substr(4) : "";
      reply.lines.push_back(text);
      if (!reply.full_text.empty()) {
        reply.full_text.push_back('\n');
      }
      reply.full_text.append(line);

      // Продолжение многострочного ответа отмечается дефисом на 4-й позиции (`250-...`).
      if (line.size() >= 4 && line[3] == '-') {
        continue;
      }
      break;
    }
    return reply;
  }

  void clear_buffer() noexcept { buffer_.clear(); }

 private:
  pcp::http::TransportConnection& conn_;
  std::chrono::steady_clock::time_point deadline_;
  std::string buffer_;
};

}  // namespace

// ============================================================================
// Свободные функции IdentityHandler
// ============================================================================

std::string_view lookup_algorithm_to_string(LookupAlgorithm alg) noexcept {
  switch (alg) {
    case LookupAlgorithm::SHA256:
      return "sha256";
    case LookupAlgorithm::NONE:
      return "none";
  }
  return "sha256";
}

std::optional<LookupAlgorithm> lookup_algorithm_from_string(
    std::string_view s) noexcept {
  if (s == "sha256") {
    return LookupAlgorithm::SHA256;
  }
  if (s == "none") {
    return LookupAlgorithm::NONE;
  }
  return std::nullopt;
}

pcp::http::RawHeaders create_id_access_token_header(
    std::string_view id_access_token) {
  pcp::http::RawHeaders headers;
  headers["Authorization"] = {"Bearer " + std::string(id_access_token)};
  return headers;
}

// ============================================================================
// IdentityHandler (перевод synapse/handlers/identity.py)
// ============================================================================

namespace {

IdentityHandlerDependencies validate_identity_deps(
    IdentityHandlerDependencies deps) {
  if (deps.config == nullptr) {
    throw std::invalid_argument(
        "IdentityHandler requires non-null HomeServerConfig");
  }
  if (deps.clock == nullptr) {
    throw std::invalid_argument("IdentityHandler requires non-null Clock");
  }
  return deps;
}

}  // namespace

IdentityHandler::IdentityHandler(IdentityHandlerDependencies deps)
    : deps_(validate_identity_deps(std::move(deps))),
      request_token_ip_ratelimiter_(
          deps_.ratelimit_store,
          *deps_.clock,
          deps_.config->ratelimiting.rc_3pid_validation,
          deps_.ratelimit_callbacks),
      request_token_address_ratelimiter_(
          deps_.ratelimit_store,
          *deps_.clock,
          deps_.config->ratelimiting.rc_3pid_validation,
          deps_.ratelimit_callbacks) {}

pcp::http::BaseHttpClient& IdentityHandler::require_external_http_client() const {
  if (!deps_.http_client) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
        "External HTTP client is not configured for IdentityHandler");
  }
  return *deps_.http_client;
}

pcp::http::BaseHttpClient& IdentityHandler::require_trusted_http_client() const {
  if (deps_.trusted_http_client) {
    return *deps_.trusted_http_client;
  }
  return require_external_http_client();
}

void IdentityHandler::ratelimit_request_token_requests(
    const std::string& ip_address,
    const std::string& medium,
    const std::string& address) {
  // Ограничиваем частоту запросов как по паре (medium, ip), так и по (medium, address)
  // (точное поведение IdentityHandler.ratelimit_request_token_requests в identity.py).
  const std::string ip_key = medium + ":" + ip_address;
  const std::string addr_key = medium + ":" + address;

  request_token_ip_ratelimiter_.ratelimit(ip_key);
  request_token_address_ratelimiter_.ratelimit(addr_key);
}

std::optional<pcp::Json> IdentityHandler::threepid_from_creds(
    const std::string& id_server,
    const pcp::Json& creds,
    const std::optional<std::string>& id_access_token) {
  assert_valid_id_server(id_server);

  if (!creds.is_object() ||
      !creds.contains("sid") || !creds["sid"].is_string() ||
      !creds.contains("client_secret") || !creds["client_secret"].is_string()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Missing 'sid' or 'client_secret' in threepid credentials",
        pcp::api::Codes::MISSING_PARAM);
  }

  const std::string sid = creds["sid"].get<std::string>();
  const std::string client_secret = creds["client_secret"].get<std::string>();

  try {
    pcp::util::assert_valid_client_secret(client_secret);
  } catch (const std::invalid_argument& e) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        e.what(),
        pcp::api::Codes::INVALID_PARAM);
  }

  const std::string api_prefix =
      id_access_token.has_value() ? "/_matrix/identity/v2"
                                  : "/_matrix/identity/api/v1";
  const std::string url =
      "https://" + strip_trailing_slashes(id_server) + api_prefix +
      "/3pid/getValidated3pid";

  pcp::http::QueryParams args;
  args["sid"] = {sid};
  args["client_secret"] = {client_secret};

  std::optional<pcp::http::RawHeaders> headers;
  if (id_access_token.has_value()) {
    headers = create_id_access_token_header(*id_access_token);
  }

  pcp::Json data;
  try {
    data = require_external_http_client().get_json(url, args, headers);
  } catch (const pcp::api::HttpResponseException& e) {
    identity_logger()->infof(
        "getValidated3pid against %s returned HTTP %d: %s",
        id_server.c_str(),
        e.code,
        e.msg.c_str());
    if (e.code == pcp::api::HttpStatus::UNAUTHORIZED ||
        e.code == pcp::api::HttpStatus::FORBIDDEN ||
        e.code == pcp::api::HttpStatus::BAD_REQUEST ||
        e.code == pcp::api::HttpStatus::NOT_FOUND) {
      return std::nullopt;
    }
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_GATEWAY,
        "Failed to contact identity server");
  } catch (const std::exception& e) {
    identity_logger()->warningf(
        "Failed to query getValidated3pid on %s: %s",
        id_server.c_str(),
        e.what());
    return std::nullopt;
  }

  if (!data.is_object() ||
      !data.contains("medium") || !data["medium"].is_string() ||
      !data.contains("address") || !data["address"].is_string() ||
      !data.contains("validated_at")) {
    identity_logger()->warningf(
        "Invalid response from getValidated3pid on %s", id_server.c_str());
    return std::nullopt;
  }

  return data;
}

pcp::Json IdentityHandler::bind_threepid(
    const std::string& client_secret,
    const std::string& sid,
    const std::string& mxid,
    const std::string& id_server,
    const std::optional<std::string>& id_access_token) {
  assert_valid_id_server(id_server);

  try {
    pcp::util::assert_valid_client_secret(client_secret);
  } catch (const std::invalid_argument& e) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        e.what(),
        pcp::api::Codes::INVALID_PARAM);
  }

  identity_logger()->debugf(
      "Proxying bind_threepid for %s on identity server %s",
      mxid.c_str(),
      id_server.c_str());

  pcp::Json response;
  try {
    if (id_access_token.has_value()) {
      const std::string url =
          "https://" + strip_trailing_slashes(id_server) +
          "/_matrix/identity/v2/3pid/bind";
      const pcp::Json payload = {
          {"sid", sid},
          {"client_secret", client_secret},
          {"mxid", mxid},
      };
      response = require_external_http_client().post_json_get_json(
          url, payload, create_id_access_token_header(*id_access_token));
    } else {
      const std::string url =
          "https://" + strip_trailing_slashes(id_server) +
          "/_matrix/identity/api/v1/3pid/bind";
      pcp::http::QueryParams args;
      args["sid"] = {sid};
      args["client_secret"] = {client_secret};
      args["mxid"] = {mxid};
      response = require_external_http_client().post_urlencoded_get_json(
          url, args, std::nullopt);
    }
  } catch (const pcp::api::HttpResponseException& e) {
    throw e.to_synapse_error();
  } catch (const std::exception& e) {
    identity_logger()->warningf(
        "bind_threepid failed on %s: %s", id_server.c_str(), e.what());
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_GATEWAY,
        "Unable to bind 3PID on identity server");
  }

  // Сохраняем привязку (user_id, medium, address, id_server) в основной БД.
  if (deps_.store && deps_.store->registration &&
      response.is_object() &&
      response.contains("medium") && response["medium"].is_string() &&
      response.contains("address") && response["address"].is_string()) {
    deps_.store->registration->add_user_bound_threepid(
        mxid,
        response["medium"].get<std::string>(),
        response["address"].get<std::string>(),
        id_server);
  }

  return response;
}

bool IdentityHandler::try_unbind_threepid(
    const std::string& mxid,
    const pcp::Json& threepid) {
  if (!threepid.is_object() ||
      !threepid.contains("medium") || !threepid["medium"].is_string() ||
      !threepid.contains("address") || !threepid["address"].is_string()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Missing 'medium' or 'address' in threepid",
        pcp::api::Codes::MISSING_PARAM);
  }

  const std::string medium = threepid["medium"].get<std::string>();
  const std::string address = threepid["address"].get<std::string>();

  if (!deps_.store || !deps_.store->registration) {
    return true;
  }

  const std::vector<std::string> id_servers =
      deps_.store->registration->get_id_servers_user_bound(mxid, medium, address);

  bool all_succeeded = true;
  for (const auto& id_server : id_servers) {
    const bool ok = try_unbind_threepid_with_id_server(mxid, threepid, id_server);
    if (!ok) {
      all_succeeded = false;
    }
  }
  return all_succeeded;
}

bool IdentityHandler::try_unbind_threepid_with_id_server(
    const std::string& mxid,
    const pcp::Json& threepid,
    const std::string& id_server) {
  if (!pcp::util::valid_id_server_location(id_server)) {
    identity_logger()->warningf(
        "Skipping unbind for invalid id_server '%s'", id_server.c_str());
    return false;
  }

  const std::string medium = threepid.value("medium", "");
  const std::string address = threepid.value("address", "");
  const std::string url_path = "/_matrix/identity/v2/3pid/unbind";
  const std::string url =
      "https://" + strip_trailing_slashes(id_server) + url_path;

  const pcp::Json content = {
      {"mxid", mxid},
      {"threepid",
       {
           {"medium", medium},
           {"address", address},
       }},
  };

  pcp::http::RawHeaders headers;
  if (deps_.federation_client) {
    const std::vector<std::string> auth_headers =
        deps_.federation_client->build_auth_headers(
            /*destination=*/std::nullopt,
            "POST",
            url_path,
            std::optional<pcp::Json>(content),
            /*destination_is=*/id_server);
    if (!auth_headers.empty()) {
      headers["Authorization"] = auth_headers;
    }
  }

  bool unbind_succeeded = false;
  try {
    (void)require_external_http_client().post_json_get_json(url, content, headers);
    unbind_succeeded = true;
  } catch (const pcp::api::HttpResponseException& e) {
    if (e.code == pcp::api::HttpStatus::FORBIDDEN ||
        e.code == pcp::api::HttpStatus::NOT_FOUND) {
      // Сервер идентификации не поддерживает unbind по X-Matrix или не знает о привязке.
      identity_logger()->infof(
          "Identity server %s rejected unbind for %s with HTTP %d",
          id_server.c_str(),
          mxid.c_str(),
          e.code);
      return false;
    }
    identity_logger()->warningf(
        "Failed to unbind 3PID (%s, %s) for %s on %s (HTTP %d): %s",
        medium.c_str(),
        address.c_str(),
        mxid.c_str(),
        id_server.c_str(),
        e.code,
        e.msg.c_str());
    return false;
  } catch (const std::exception& e) {
    identity_logger()->warningf(
        "Failed to unbind 3PID for %s on %s: %s",
        mxid.c_str(),
        id_server.c_str(),
        e.what());
    return false;
  }

  if (unbind_succeeded && deps_.store && deps_.store->registration) {
    deps_.store->registration->remove_user_bound_threepid(
        mxid, medium, address, id_server);
  }
  return unbind_succeeded;
}

std::string IdentityHandler::send_threepid_validation(
    const std::string& email_address,
    const std::string& client_secret,
    std::int64_t send_attempt,
    const SendValidationEmailFn& send_email_fn,
    const std::optional<std::string>& next_link) {
  if (!deps_.store || !deps_.store->registration) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
        "Registration store is not available");
  }

  try {
    pcp::util::assert_valid_client_secret(client_secret);
  } catch (const std::invalid_argument& e) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        e.what(),
        pcp::api::Codes::INVALID_PARAM);
  }

  std::string canonical_email;
  try {
    canonical_email = pcp::util::canonicalise_email(email_address);
  } catch (const std::invalid_argument&) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Invalid email address",
        pcp::api::Codes::INVALID_PARAM);
  }

  // Проверяем, существует ли уже сессия для (email, client_secret, address).
  const auto existing_session =
      deps_.store->registration->get_threepid_validation_session(
          std::string("email"),
          client_secret,
          canonical_email,
          std::nullopt,
          std::nullopt);

  std::string sid;
  if (existing_session.has_value()) {
    sid = existing_session->session_id;
    // Если send_attempt не больше уже отправленного — не переотправляем письмо (идемпотентность).
    if (existing_session->last_send_attempt >= send_attempt) {
      identity_logger()->infof(
          "Not resending email validation for %s (send_attempt=%lld <= last=%lld)",
          canonical_email.c_str(),
          static_cast<long long>(send_attempt),
          static_cast<long long>(existing_session->last_send_attempt));
      return sid;
    }
  } else {
    sid = pcp::util::random_string(THREEPID_SID_LENGTH);
  }

  // При наличии next_link добавляем к нему query-параметр `sid` (сохраняя фрагмент).
  std::optional<std::string> modified_next_link;
  if (next_link.has_value() && !next_link->empty()) {
    modified_next_link = append_single_query_param(*next_link, "sid", sid);
  }

  const std::string token = pcp::util::random_string(THREEPID_TOKEN_LENGTH);
  const std::int64_t token_expires =
      deps_.clock->time_msec() + deps_.config->email.email_validation_token_lifetime;

  deps_.store->registration->start_or_continue_validation_session(
      "email",
      canonical_email,
      sid,
      client_secret,
      send_attempt,
      modified_next_link,
      token,
      token_expires);

  if (send_email_fn) {
    send_email_fn(canonical_email, token, client_secret, sid);
  }

  return sid;
}

pcp::Json IdentityHandler::requestMsisdnToken(
    const std::string& country,
    const std::string& phone_number,
    const std::string& client_secret,
    std::int64_t send_attempt,
    const std::optional<std::string>& next_link) {
  if (!deps_.config->registration.account_threepid_delegate_msisdn.has_value() ||
      deps_.config->registration.account_threepid_delegate_msisdn->empty()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Phone number verification has been disabled on this server",
        pcp::api::Codes::THREEPID_MEDIUM_NOT_SUPPORTED);
  }

  try {
    pcp::util::assert_valid_client_secret(client_secret);
  } catch (const std::invalid_argument& e) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        e.what(),
        pcp::api::Codes::INVALID_PARAM);
  }

  const std::string& delegate =
      *deps_.config->registration.account_threepid_delegate_msisdn;
  const std::string url =
      join_url_path(delegate, "/_matrix/identity/api/v1/validate/msisdn/requestToken");

  pcp::Json body = {
      {"country", country},
      {"phone_number", phone_number},
      {"client_secret", client_secret},
      {"send_attempt", send_attempt},
  };
  if (next_link.has_value() && !next_link->empty()) {
    body["next_link"] = *next_link;
  }

  pcp::Json response;
  try {
    response = require_trusted_http_client().post_json_get_json(url, body);
  } catch (const pcp::api::HttpResponseException& e) {
    throw e.to_synapse_error();
  } catch (const std::exception& e) {
    identity_logger()->warningf(
        "MSISDN requestToken proxy failed: %s", e.what());
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_GATEWAY,
        "Failed to contact MSISDN verification delegate");
  }

  if (!response.is_object()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_GATEWAY,
        "Invalid JSON response from MSISDN delegate");
  }

  // Переписываем submit_url на локальный прокси-эндпоинт домашнего сервера
  // (точное поведение IdentityHandler.requestMsisdnToken в identity.py).
  response["submit_url"] =
      join_url_path(deps_.config->server.public_baseurl, MSISDN_SUBMIT_TOKEN_PATH);
  return response;
}

pcp::Json IdentityHandler::validate_threepid_session(
    const std::string& client_secret,
    const std::string& sid) {
  try {
    pcp::util::assert_valid_client_secret(client_secret);
  } catch (const std::invalid_argument& e) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        e.what(),
        pcp::api::Codes::INVALID_PARAM);
  }

  // Шаг 1: проверяем локальное хранилище подтверждения email.
  if (deps_.store && deps_.store->registration) {
    const auto session =
        deps_.store->registration->get_threepid_validation_session(
            /*medium=*/std::nullopt,
            client_secret,
            /*address=*/std::nullopt,
            sid,
            /*validated=*/true);
    if (session.has_value() && session->validated_at.has_value()) {
      return pcp::Json{
          {"medium", session->medium},
          {"address", session->address},
          {"validated_at", *session->validated_at},
      };
    }
  }

  // Шаг 2: если настроен делегат MSISDN, опрашиваем getValidated3pid на нём.
  if (deps_.config->registration.account_threepid_delegate_msisdn.has_value() &&
      !deps_.config->registration.account_threepid_delegate_msisdn->empty()) {
    const std::string& delegate =
        *deps_.config->registration.account_threepid_delegate_msisdn;
    const std::string url =
        join_url_path(delegate, "/_matrix/identity/api/v1/3pid/getValidated3pid");

    pcp::http::QueryParams args;
    args["sid"] = {sid};
    args["client_secret"] = {client_secret};

    try {
      const pcp::Json data = require_trusted_http_client().get_json(url, args);
      if (data.is_object() &&
          data.contains("medium") && data["medium"].is_string() &&
          data.contains("address") && data["address"].is_string() &&
          data.contains("validated_at")) {
        return data;
      }
    } catch (const pcp::api::HttpResponseException& e) {
      identity_logger()->infof(
          "MSISDN delegate getValidated3pid returned HTTP %d: %s",
          e.code,
          e.msg.c_str());
    } catch (const std::exception& e) {
      identity_logger()->warningf(
          "MSISDN delegate getValidated3pid error: %s", e.what());
    }
  }

  throw pcp::api::SynapseError(
      pcp::api::HttpStatus::BAD_REQUEST,
      "Session not validated",
      pcp::api::Codes::THREEPID_AUTH_FAILED);
}

pcp::Json IdentityHandler::proxy_msisdn_submit_token(
    const std::string& sid,
    const std::string& client_secret,
    const std::string& token) {
  if (!deps_.config->registration.account_threepid_delegate_msisdn.has_value() ||
      deps_.config->registration.account_threepid_delegate_msisdn->empty()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Phone number verification has been disabled on this server",
        pcp::api::Codes::THREEPID_MEDIUM_NOT_SUPPORTED);
  }

  try {
    pcp::util::assert_valid_client_secret(client_secret);
  } catch (const std::invalid_argument& e) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        e.what(),
        pcp::api::Codes::INVALID_PARAM);
  }

  const std::string& delegate =
      *deps_.config->registration.account_threepid_delegate_msisdn;
  const std::string url =
      join_url_path(delegate, "/_matrix/identity/api/v1/validate/msisdn/submitToken");

  pcp::http::QueryParams form_args;
  form_args["sid"] = {sid};
  form_args["client_secret"] = {client_secret};
  form_args["token"] = {token};

  try {
    return require_trusted_http_client().post_urlencoded_get_json(url, form_args);
  } catch (const pcp::api::HttpResponseException& e) {
    throw e.to_synapse_error();
  } catch (const std::exception& e) {
    identity_logger()->warningf(
        "MSISDN submitToken proxy failed: %s", e.what());
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_GATEWAY,
        "Failed to submit MSISDN token to delegate");
  }
}

pcp::Json IdentityHandler::proxy_msisdn_submit_token(const pcp::Json& body) {
  if (!body.is_object() ||
      !body.contains("sid") || !body["sid"].is_string() ||
      !body.contains("client_secret") || !body["client_secret"].is_string() ||
      !body.contains("token") || !body["token"].is_string()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Missing required parameters: sid, client_secret, token",
        pcp::api::Codes::MISSING_PARAM);
  }
  return proxy_msisdn_submit_token(
      body["sid"].get<std::string>(),
      body["client_secret"].get<std::string>(),
      body["token"].get<std::string>());
}

std::optional<std::string> IdentityHandler::lookup_3pid(
    const std::string& id_server,
    const std::string& medium,
    const std::string& address,
    const std::optional<std::string>& id_access_token) {
  assert_valid_id_server(id_server);

  if (id_access_token.has_value()) {
    return lookup_3pid_v2(id_server, *id_access_token, medium, address);
  }

  // Legacy Identity API v1 lookup.
  const std::string url =
      "https://" + strip_trailing_slashes(id_server) +
      "/_matrix/identity/api/v1/lookup";
  pcp::http::QueryParams args;
  args["medium"] = {medium};
  args["address"] = {address};

  try {
    const pcp::Json data = require_external_http_client().get_json(url, args);
    if (data.is_object() && data.contains("mxid") && data["mxid"].is_string()) {
      return data["mxid"].get<std::string>();
    }
    return std::nullopt;
  } catch (const std::exception& e) {
    identity_logger()->warningf(
        "Error looking up 3PID via v1 on %s: %s", id_server.c_str(), e.what());
    return std::nullopt;
  }
}

std::optional<std::string> IdentityHandler::lookup_3pid_v2(
    const std::string& id_server,
    const std::string& id_access_token,
    const std::string& medium,
    const std::string& address) {
  const std::string base = "https://" + strip_trailing_slashes(id_server);
  const pcp::http::RawHeaders headers =
      create_id_access_token_header(id_access_token);

  // Шаг 1: получаем поддерживаемые алгоритмы хеширования и lookup_pepper.
  pcp::Json hash_details;
  try {
    hash_details = require_external_http_client().get_json(
        base + "/_matrix/identity/v2/hash_details", std::nullopt, headers);
  } catch (const pcp::api::HttpResponseException& e) {
    identity_logger()->warningf(
        "Failed to fetch hash_details from %s (HTTP %d): %s",
        id_server.c_str(),
        e.code,
        e.msg.c_str());
    return std::nullopt;
  } catch (const std::exception& e) {
    identity_logger()->warningf(
        "Failed to fetch hash_details from %s: %s", id_server.c_str(), e.what());
    return std::nullopt;
  }

  if (!hash_details.is_object() ||
      !hash_details.contains("algorithms") ||
      !hash_details["algorithms"].is_array() ||
      !hash_details.contains("lookup_pepper") ||
      !hash_details["lookup_pepper"].is_string()) {
    identity_logger()->warningf(
        "Invalid hash_details response from %s", id_server.c_str());
    return std::nullopt;
  }

  const std::string pepper = hash_details["lookup_pepper"].get<std::string>();
  bool supports_sha256 = false;
  bool supports_none = false;
  for (const auto& alg_item : hash_details["algorithms"]) {
    if (!alg_item.is_string()) {
      continue;
    }
    const auto parsed = lookup_algorithm_from_string(alg_item.get<std::string>());
    if (parsed == LookupAlgorithm::SHA256) {
      supports_sha256 = true;
    } else if (parsed == LookupAlgorithm::NONE) {
      supports_none = true;
    }
  }

  LookupAlgorithm chosen_alg = LookupAlgorithm::SHA256;
  std::string lookup_key;
  if (supports_sha256) {
    chosen_alg = LookupAlgorithm::SHA256;
    // Спецификация Matrix Identity Service v2: SHA-256(address + " " + medium + " " + pepper) -> URL-safe Base64 unpadded.
    lookup_key = pcp::util::sha256_and_url_safe_base64(
        address + " " + medium + " " + pepper);
  } else if (supports_none) {
    chosen_alg = LookupAlgorithm::NONE;
    lookup_key = address + " " + medium;
  } else {
    identity_logger()->warningf(
        "Identity server %s supports neither sha256 nor none lookup algorithms",
        id_server.c_str());
    return std::nullopt;
  }

  // Шаг 2: выполняем POST /_matrix/identity/v2/lookup.
  const pcp::Json lookup_body = {
      {"addresses", pcp::Json::array({lookup_key})},
      {"algorithm", std::string(lookup_algorithm_to_string(chosen_alg))},
      {"pepper", pepper},
  };

  try {
    const pcp::Json result = require_external_http_client().post_json_get_json(
        base + "/_matrix/identity/v2/lookup", lookup_body, headers);
    if (!result.is_object() || !result.contains("mappings") ||
        !result["mappings"].is_object()) {
      return std::nullopt;
    }
    const auto& mappings = result["mappings"];
    if (mappings.contains(lookup_key) && mappings[lookup_key].is_string()) {
      return mappings[lookup_key].get<std::string>();
    }
    return std::nullopt;
  } catch (const std::exception& e) {
    identity_logger()->warningf(
        "Error looking up 3PID via v2 on %s: %s", id_server.c_str(), e.what());
    return std::nullopt;
  }
}

ThirdPartyInviteResult IdentityHandler::ask_id_server_for_third_party_invite(
    const std::string& /*requester_user_id*/,
    const std::string& medium,
    const std::string& address,
    const std::string& room_id,
    const std::string& inviter_user_id,
    const std::optional<std::string>& room_alias,
    const std::optional<std::string>& room_avatar_url,
    const std::optional<std::string>& room_join_rules,
    const std::optional<std::string>& room_name,
    const std::optional<std::string>& room_type,
    const std::optional<std::string>& inviter_display_name,
    const std::optional<std::string>& inviter_avatar_url,
    const std::string& id_server,
    const std::optional<std::string>& id_access_token) {
  assert_valid_id_server(id_server);

  pcp::Json payload = {
      {"medium", medium},
      {"address", address},
      {"room_id", room_id},
      {"sender", inviter_user_id},
  };

  auto set_if = [&payload](const char* key, const std::optional<std::string>& val) {
    if (val.has_value() && !val->empty()) {
      payload[key] = *val;
    }
  };
  set_if("room_alias", room_alias);
  set_if("room_avatar_url", room_avatar_url);
  set_if("room_join_rules", room_join_rules);
  set_if("room_name", room_name);
  set_if("org.matrix.room.type", room_type);
  set_if("sender_display_name", inviter_display_name);
  set_if("sender_avatar_url", inviter_avatar_url);
  if (deps_.config->email.invite_client_location.has_value() &&
      !deps_.config->email.invite_client_location->empty()) {
    payload["org.matrix.invite_client_location"] =
        *deps_.config->email.invite_client_location;
  }

  pcp::Json data;
  try {
    if (id_access_token.has_value()) {
      const std::string url =
          "https://" + strip_trailing_slashes(id_server) +
          "/_matrix/identity/v2/store-invite";
      data = require_external_http_client().post_json_get_json(
          url, payload, create_id_access_token_header(*id_access_token));
    } else {
      const std::string url =
          "https://" + strip_trailing_slashes(id_server) +
          "/_matrix/identity/api/v1/store-invite";
      pcp::http::QueryParams args;
      for (const auto& [k, v] : payload.items()) {
        if (v.is_string()) {
          args[k] = {v.get<std::string>()};
        }
      }
      data = require_external_http_client().post_urlencoded_get_json(url, args);
    }
  } catch (const pcp::api::HttpResponseException& e) {
    throw e.to_synapse_error();
  } catch (const std::exception& e) {
    identity_logger()->warningf(
        "store-invite request to %s failed: %s", id_server.c_str(), e.what());
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_GATEWAY,
        "Failed to contact identity server for third-party invite");
  }

  if (!data.is_object() ||
      !data.contains("token") || !data["token"].is_string() ||
      !data.contains("public_key") || !data["public_key"].is_string() ||
      !data.contains("display_name") || !data["display_name"].is_string()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_GATEWAY,
        "Invalid response from identity server store-invite endpoint");
  }

  ThirdPartyInviteResult result;
  result.token = data["token"].get<std::string>();
  result.fallback_public_key = data["public_key"].get<std::string>();
  result.display_name = data["display_name"].get<std::string>();

  if (data.contains("public_keys") && data["public_keys"].is_array()) {
    for (const auto& key_obj : data["public_keys"]) {
      if (!key_obj.is_object() ||
          !key_obj.contains("public_key") || !key_obj["public_key"].is_string()) {
        continue;
      }
      std::optional<std::string> validity_url;
      if (key_obj.contains("key_validity_url") &&
          key_obj["key_validity_url"].is_string()) {
        validity_url = key_obj["key_validity_url"].get<std::string>();
      }
      result.public_keys.emplace_back(
          key_obj["public_key"].get<std::string>(), std::move(validity_url));
    }
  } else {
    // Совместимость со старыми серверами, возвращающими только одиночный public_key.
    result.public_keys.emplace_back(result.fallback_public_key, std::nullopt);
  }

  return result;
}

// ============================================================================
// Клиент ESMTP / STARTTLS / SMTPS и SendEmailHandler (send_email.py)
// ============================================================================

void send_mail_smtp(
    const SmtpSendParams& params,
    const pcp::crypto::ClientTLSOptionsFactory* tls_factory) {
  if (params.smtp_host.empty()) {
    throw SmtpError("SMTP host must not be empty");
  }
  if (params.smtp_port <= 0 || params.smtp_port > 65535) {
    throw SmtpError("Invalid SMTP port: " + std::to_string(params.smtp_port));
  }

  const auto deadline =
      std::chrono::steady_clock::now() +
      std::chrono::duration_cast<std::chrono::steady_clock::duration>(
          std::chrono::duration<double>(
              params.timeout_sec > 0.0 ? params.timeout_sec
                                       : DEFAULT_SMTP_TIMEOUT_SEC));

  // Для SMTP используем резолвер без IP-блоклиста (почтовый сервер часто находится в локальной сети).
  pcp::http::BlocklistingDnsResolver resolver;
  std::unique_ptr<pcp::http::TransportConnection> conn =
      pcp::http::transport::connect_tcp_host(
          params.smtp_host,
          static_cast<std::uint16_t>(params.smtp_port),
          resolver,
          params.timeout_sec > 0.0 ? params.timeout_sec : DEFAULT_SMTP_TIMEOUT_SEC);

  const std::string tls_target_host =
      params.tlsname.has_value() && !params.tlsname->empty()
          ? *params.tlsname
          : params.smtp_host;

  pcp::crypto::RegularPolicyForHTTPS default_tls_policy(/*use_insecure=*/false);
  const pcp::crypto::ClientTLSOptionsFactory& effective_tls_factory =
      tls_factory != nullptr ? *tls_factory : default_tls_policy;

  // Если включён force_tls (SMTPS / implicit TLS, обычно порт 465),
  // выполняем TLS-рукопожатие сразу после установки TCP-соединения.
  if (params.force_tls) {
    const auto tls_creator = effective_tls_factory.get_options(tls_target_host);
    conn->upgrade_to_tls(tls_creator, deadline);
  }

  SmtpLineReader reader(*conn, deadline);

  auto send_cmd = [&](const std::string& cmd) -> SmtpReply {
    conn->write_all(cmd + "\r\n", deadline);
    return reader.read_reply();
  };

  // 1. Приветствие сервера (220).
  const SmtpReply banner = reader.read_reply();
  if (banner.code != 220) {
    throw SmtpError("SMTP server rejected connection: " + banner.full_text,
                    banner.code);
  }

  // 2. EHLO (с откатом к HELO при 500/502) и разбор расширений ESMTP.
  const std::string ehlo_host =
      !params.from_addr.empty() && params.from_addr.find('@') != std::string::npos
          ? params.from_addr.substr(params.from_addr.find('@') + 1)
          : "localhost";

  bool supports_starttls = false;
  bool supports_auth_plain = false;
  bool supports_auth_login = false;

  auto parse_ehlo_caps = [&](const SmtpReply& reply) {
    supports_starttls = false;
    supports_auth_plain = false;
    supports_auth_login = false;
    for (std::size_t i = 1; i < reply.lines.size(); ++i) {
      const std::string upper = to_upper_ascii(reply.lines[i]);
      if (upper == "STARTTLS" || upper.rfind("STARTTLS ", 0) == 0) {
        supports_starttls = true;
      } else if (upper.rfind("AUTH ", 0) == 0 || upper.rfind("AUTH=", 0) == 0) {
        if (upper.find("PLAIN") != std::string::npos) {
          supports_auth_plain = true;
        }
        if (upper.find("LOGIN") != std::string::npos) {
          supports_auth_login = true;
        }
      }
    }
  };

  SmtpReply ehlo_reply = send_cmd("EHLO " + ehlo_host);
  if (ehlo_reply.code == 250) {
    parse_ehlo_caps(ehlo_reply);
  } else if (ehlo_reply.code == 500 || ehlo_reply.code == 502) {
    const SmtpReply helo_reply = send_cmd("HELO " + ehlo_host);
    if (helo_reply.code != 250) {
      throw SmtpError("SMTP HELO failed: " + helo_reply.full_text, helo_reply.code);
    }
  } else {
    throw SmtpError("SMTP EHLO failed: " + ehlo_reply.full_text, ehlo_reply.code);
  }

  // 3. STARTTLS (RFC 3207), если не используется implicit TLS.
  if (!params.force_tls && params.enable_tls && supports_starttls) {
    const SmtpReply starttls_reply = send_cmd("STARTTLS");
    if (starttls_reply.code != 220) {
      if (params.require_transport_security) {
        throw SmtpError("SMTP STARTTLS failed: " + starttls_reply.full_text,
                        starttls_reply.code);
      }
    } else {
      reader.clear_buffer();
      const auto tls_creator = effective_tls_factory.get_options(tls_target_host);
      conn->upgrade_to_tls(tls_creator, deadline);

      // После STARTTLS по RFC 3207 §4.2 необходимо повторить EHLO.
      ehlo_reply = send_cmd("EHLO " + ehlo_host);
      if (ehlo_reply.code != 250) {
        throw SmtpError("SMTP post-STARTTLS EHLO failed: " + ehlo_reply.full_text,
                        ehlo_reply.code);
      }
      parse_ehlo_caps(ehlo_reply);
    }
  }

  if (params.require_transport_security && !conn->is_tls()) {
    throw SmtpError(
        "SMTP transport security (TLS) is required by configuration, "
        "but TLS could not be negotiated");
  }

  // 4. SMTP AUTH (PLAIN или LOGIN), если заданы учётные данные.
  if (params.smtp_user.has_value() && !params.smtp_user->empty()) {
    const std::string& user = *params.smtp_user;
    const std::string pass = params.smtp_pass.value_or("");

    if (supports_auth_plain || !supports_auth_login) {
      std::string plain_payload;
      plain_payload.push_back('\0');
      plain_payload.append(user);
      plain_payload.push_back('\0');
      plain_payload.append(pass);
      const SmtpReply auth_reply =
          send_cmd("AUTH PLAIN " + b64encode_padded(plain_payload));
      if (auth_reply.code != 235) {
        throw SmtpError("SMTP AUTH PLAIN failed: " + auth_reply.full_text,
                        auth_reply.code);
      }
    } else {
      const SmtpReply login_init = send_cmd("AUTH LOGIN");
      if (login_init.code != 334) {
        throw SmtpError("SMTP AUTH LOGIN rejected: " + login_init.full_text,
                        login_init.code);
      }
      const SmtpReply user_reply = send_cmd(b64encode_padded(user));
      if (user_reply.code != 334) {
        throw SmtpError("SMTP AUTH LOGIN username rejected: " + user_reply.full_text,
                        user_reply.code);
      }
      const SmtpReply pass_reply = send_cmd(b64encode_padded(pass));
      if (pass_reply.code != 235) {
        throw SmtpError("SMTP AUTH LOGIN password rejected: " + pass_reply.full_text,
                        pass_reply.code);
      }
    }
  }

  // 5. MAIL FROM / RCPT TO / DATA.
  const SmtpReply mail_from_reply = send_cmd("MAIL FROM:<" + params.from_addr + ">");
  if (mail_from_reply.code != 250) {
    throw SmtpError("SMTP MAIL FROM failed: " + mail_from_reply.full_text,
                    mail_from_reply.code);
  }

  const SmtpReply rcpt_to_reply = send_cmd("RCPT TO:<" + params.to_addr + ">");
  if (rcpt_to_reply.code != 250 && rcpt_to_reply.code != 251) {
    throw SmtpError("SMTP RCPT TO failed: " + rcpt_to_reply.full_text,
                    rcpt_to_reply.code);
  }

  const SmtpReply data_reply = send_cmd("DATA");
  if (data_reply.code != 354) {
    throw SmtpError("SMTP DATA command failed: " + data_reply.full_text,
                    data_reply.code);
  }

  const std::string stuffed_body = dot_stuff_smtp_data(params.raw_message);
  conn->write_all(stuffed_body, deadline);

  const SmtpReply finish_data_reply = reader.read_reply();
  if (finish_data_reply.code != 250) {
    throw SmtpError("SMTP message delivery failed: " + finish_data_reply.full_text,
                    finish_data_reply.code);
  }

  // 6. Корректное завершение сессии QUIT (ошибки на QUIT игнорируем после успешной доставки).
  try {
    (void)send_cmd("QUIT");
  } catch (const std::exception&) {
  }
  conn->close();
}

// --- SendEmailHandler ---

SendEmailHandler::SendEmailHandler(
    const pcp::config::HomeServerConfig& config,
    pcp::util::Clock& clock,
    SendMailFn custom_send_fn,
    std::shared_ptr<pcp::crypto::ClientTLSOptionsFactory> tls_factory)
    : config_(&config),
      clock_(&clock),
      send_fn_(std::move(custom_send_fn)),
      tls_factory_(std::move(tls_factory)) {}

std::pair<std::string, std::string> SendEmailHandler::build_mime_message(
    const std::string& email_address,
    const std::string& subject,
    const std::string& html,
    const std::string& text,
    const std::map<std::string, std::string>& additional_headers) const {
  assert_no_crlf(email_address, "To");
  assert_no_crlf(subject, "Subject");

  const std::string from_template = config_->email.email_notif_from.value_or(
      config_->email.email_app_name + " <noreply@" + config_->server.server_name + ">");
  const std::string from_interpolated =
      interpolate_app_name(from_template, config_->email.email_app_name);
  assert_no_crlf(from_interpolated, "From");

  const auto [from_name, raw_from] =
      pcp::config::parse_email_addr(from_interpolated);
  if (raw_from.empty()) {
    throw std::runtime_error("Configured email_notif_from has no valid email address");
  }

  const auto [to_name, raw_to] = pcp::config::parse_email_addr(email_address);
  if (raw_to.empty()) {
    throw std::invalid_argument("Invalid recipient email address: " + email_address);
  }

  // Выделяем домен из raw_from для заголовка Message-ID (как в synapse/handlers/send_email.py).
  std::string from_domain = config_->server.server_name;
  if (const auto at = raw_from.find('@');
      at != std::string::npos && at + 1 < raw_from.size()) {
    from_domain = raw_from.substr(at + 1);
  }

  const std::int64_t now_ms = clock_->time_msec();
  const std::string message_id =
      "<" + std::to_string(now_ms) + pcp::util::random_string(16) + "@" +
      from_domain + ">";
  const std::string boundary =
      "===============" + pcp::util::random_string(24) + "==";

  std::ostringstream mime;
  mime << "From: " << format_rfc2822_address(from_name, raw_from) << "\r\n"
       << "To: " << format_rfc2822_address(to_name, raw_to) << "\r\n"
       << "Subject: " << encode_rfc2047_if_needed(subject) << "\r\n"
       << "Date: " << format_rfc2822_date(now_ms / 1000) << "\r\n"
       << "Message-ID: " << message_id << "\r\n"
       // Заголовки RFC 3834 и подавление автоответчиков (synapse/handlers/send_email.py).
       << "Auto-Submitted: auto-generated\r\n"
       << "X-Auto-Response-Suppress: All\r\n";

  for (const auto& [hdr_name, hdr_val] : additional_headers) {
    assert_no_crlf(hdr_name, hdr_name);
    assert_no_crlf(hdr_val, hdr_name);
    mime << hdr_name << ": " << encode_rfc2047_if_needed(hdr_val) << "\r\n";
  }

  mime << "MIME-Version: 1.0\r\n"
       << "Content-Type: multipart/alternative; boundary=\"" << boundary << "\"\r\n"
       << "\r\n"
       // Текстовая часть (text/plain; charset=utf-8).
       << "--" << boundary << "\r\n"
       << "Content-Type: text/plain; charset=\"utf-8\"\r\n"
       << "Content-Transfer-Encoding: base64\r\n"
       << "\r\n"
       << b64encode_mime_wrapped(text)
       // HTML-часть (text/html; charset=utf-8).
       << "--" << boundary << "\r\n"
       << "Content-Type: text/html; charset=\"utf-8\"\r\n"
       << "Content-Transfer-Encoding: base64\r\n"
       << "\r\n"
       << b64encode_mime_wrapped(html)
       << "--" << boundary << "--\r\n";

  return {raw_from, mime.str()};
}

void SendEmailHandler::send_email(
    const std::string& email_address,
    const std::string& subject,
    const std::string& html,
    const std::string& text,
    const std::map<std::string, std::string>& additional_headers) const {
  const auto [raw_from, raw_mime] =
      build_mime_message(email_address, subject, html, text, additional_headers);
  const auto [to_name, raw_to] = pcp::config::parse_email_addr(email_address);
  (void)to_name;

  SmtpSendParams params;
  params.smtp_host = config_->email.email_smtp_host;
  params.smtp_port = config_->email.email_smtp_port;
  params.from_addr = raw_from;
  params.to_addr = raw_to;
  params.raw_message = raw_mime;
  params.smtp_user = config_->email.email_smtp_user;
  params.smtp_pass = config_->email.email_smtp_pass;
  params.require_transport_security = config_->email.require_transport_security;
  params.enable_tls = config_->email.enable_smtp_tls;
  params.force_tls = config_->email.force_tls;
  params.tlsname = config_->email.email_tlsname;
  params.timeout_sec = DEFAULT_SMTP_TIMEOUT_SEC;

  email_logger()->infof(
      "Sending email to %s via %s:%d",
      raw_to.c_str(),
      params.smtp_host.c_str(),
      params.smtp_port);

  if (send_fn_) {
    send_fn_(params);
  } else {
    send_mail_smtp(params, tls_factory_.get());
  }
}

}  // namespace pcp::handlers
