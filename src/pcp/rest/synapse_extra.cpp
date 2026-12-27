// Реализация дополнительных REST-сервлетов PCP Server (Matrix Synapse v1.167.1):
// well-known, health, metrics, consent, /_synapse/client/* и /_synapse/mas/*.

#include "pcp/rest/synapse_extra.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/urls.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/handlers/auth.hpp"
#include "pcp/handlers/device.hpp"
#include "pcp/handlers/external_auth.hpp"
#include "pcp/handlers/identity_email.hpp"
#include "pcp/handlers/profile_account_data.hpp"
#include "pcp/handlers/register_account.hpp"
#include "pcp/handlers/sso.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/notifier.hpp"
#include "pcp/push/pushers.hpp"
#include "pcp/server.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/devices.hpp"
#include "pcp/storage/databases/main/end_to_end_keys.hpp"
#include "pcp/storage/databases/main/profile_filtering_tags.hpp"
#include "pcp/storage/databases/main/registration.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"
#include "pcp/util/macaroons.hpp"
#include "pcp/util/stringutils.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cstdio>
#include <ctime>
#include <exception>
#include <filesystem>
#include <set>
#include <sstream>
#include <stdexcept>
#include <utility>
#include <variant>

namespace pcp::rest {

namespace {

std::shared_ptr<pcp::logging::Logger> extra_rest_logger() {
  return pcp::logging::get_logger("synapse.rest.synapse");
}

std::string to_lower_ascii(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (const unsigned char c : input) {
    out.push_back(static_cast<char>(std::tolower(c)));
  }
  return out;
}

std::string trim_ascii(std::string_view input) {
  std::size_t start = 0;
  while (start < input.size() &&
         std::isspace(static_cast<unsigned char>(input[start]))) {
    ++start;
  }
  std::size_t end = input.size();
  while (end > start &&
         std::isspace(static_cast<unsigned char>(input[end - 1]))) {
    --end;
  }
  return std::string(input.substr(start, end - start));
}

bool starts_with_icase(std::string_view str, std::string_view prefix) noexcept {
  if (str.size() < prefix.size()) {
    return false;
  }
  for (std::size_t i = 0; i < prefix.size(); ++i) {
    if (std::tolower(static_cast<unsigned char>(str[i])) !=
        std::tolower(static_cast<unsigned char>(prefix[i]))) {
      return false;
    }
  }
  return true;
}

// Проверяет, что Content-Type запроса является application/x-www-form-urlencoded.
bool is_form_urlencoded_request(const pcp::http::SynapseRequest& request) {
  const auto ctype = request.get_header("Content-Type");
  if (!ctype.has_value()) {
    return false;
  }
  const std::string lower = to_lower_ascii(*ctype);
  const std::size_t semi = lower.find(';');
  const std::string base =
      trim_ascii(semi == std::string::npos ? std::string_view(lower)
                                           : std::string_view(lower).substr(0, semi));
  return base == "application/x-www-form-urlencoded";
}

// Объединяет query_params URL и поля тела application/x-www-form-urlencoded
// (эмулирует поведение Twisted Request.args для POST-форм).
pcp::http::QueryArgsMap merged_request_args(
    const pcp::http::SynapseRequest& request) {
  pcp::http::QueryArgsMap merged = request.query_params;
  if (!request.body.empty() &&
      (is_form_urlencoded_request(request) ||
       (request.method == "POST" && !request.has_header("Content-Type")))) {
    const auto form_args = pcp::http::parse_query_string(request.body_as_string());
    for (const auto& [key, values] : form_args) {
      auto& dst = merged[key];
      dst.insert(dst.end(), values.begin(), values.end());
    }
  }
  return merged;
}

// Вливает поля тела application/x-www-form-urlencoded непосредственно в request.query_params
// для обработчиков, читающих параметры через request.get_arg().
void merge_form_body_into_query_params(pcp::http::SynapseRequest& request) {
  if (request.body.empty() || !is_form_urlencoded_request(request)) {
    return;
  }
  const auto form_args = pcp::http::parse_query_string(request.body_as_string());
  for (const auto& [key, values] : form_args) {
    auto& dst = request.query_params[key];
    dst.insert(dst.end(), values.begin(), values.end());
  }
}

// Формирует TemplateRenderer для шаблонов SSO с приоритетом каталогов Synapse.
pcp::util::TemplateRenderer make_sso_template_renderer(
    const pcp::config::HomeServerConfig& config) {
  std::vector<std::string> dirs;
  if (config.server.custom_template_directory.has_value() &&
      !config.server.custom_template_directory->empty()) {
    dirs.push_back(*config.server.custom_template_directory);
  }
  if (config.sso.sso_template_dir.has_value() &&
      !config.sso.sso_template_dir->empty()) {
    dirs.push_back(*config.sso.sso_template_dir);
  }
  pcp::util::TemplateConfig tmpl_cfg;
  tmpl_cfg.server_name = config.server.server_name;
  tmpl_cfg.public_baseurl = config.server.public_baseurl;
  return pcp::util::TemplateRenderer::build_env(dirs, tmpl_cfg);
}

// Проверяет, допустим ли клиентский redirectUrl в /_synapse/client/pick_idp
// (аналог synapse.handlers.sso.is_allowed_sso_client_redirect_url без списка whitelist).
bool is_valid_sso_redirect_url(std::string_view url) noexcept {
  if (url.empty()) {
    return false;
  }
  for (const unsigned char c : url) {
    if (c < 0x20 || c == 0x7F) {
      return false;
    }
  }
  const std::size_t colon = url.find(':');
  if (colon == std::string_view::npos || colon == 0) {
    return false;
  }
  const std::string_view scheme = url.substr(0, colon);
  if (!std::isalpha(static_cast<unsigned char>(scheme[0]))) {
    return false;
  }
  for (const unsigned char c : scheme) {
    if (!std::isalnum(c) && c != '+' && c != '-' && c != '.') {
      return false;
    }
  }
  const std::string lower_scheme = to_lower_ascii(scheme);
  if (lower_scheme == "javascript" || lower_scheme == "data" ||
      lower_scheme == "vbscript" || lower_scheme == "file") {
    return false;
  }
  return true;
}

// Форматирует временную метку (мс эпохи Unix) как HTTP-дату RFC 7231 IMF-fixdate (GMT).
std::string format_http_date_ms(std::int64_t ts_ms) {
  static constexpr std::array<const char*, 7> kWeekdays = {
      "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
  static constexpr std::array<const char*, 12> kMonths = {
      "Jan", "Feb", "Mar", "Apr", "May", "Jun",
      "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};

  const std::time_t secs = static_cast<std::time_t>(ts_ms / 1000);
  std::tm gmt{};
  gmtime_r(&secs, &gmt);

  char buf[64];
  std::snprintf(
      buf,
      sizeof(buf),
      "%s, %02d %s %04d %02d:%02d:%02d GMT",
      kWeekdays[static_cast<std::size_t>(gmt.tm_wday % 7)],
      gmt.tm_mday,
      kMonths[static_cast<std::size_t>(gmt.tm_mon % 12)],
      gmt.tm_year + 1900,
      gmt.tm_hour,
      gmt.tm_min,
      gmt.tm_sec);
  return std::string(buf);
}

// Выполняет разбор списка entity-tag из заголовков If-Match / If-None-Match (RFC 9110 §13.1).
// При weak_comparison == true допускает слабое сравнение (`W/"..."`), иначе строгое.
bool etag_header_matches(std::string_view header_value,
                         std::string_view current_etag,
                         bool weak_comparison) {
  const std::string trimmed = trim_ascii(header_value);
  if (trimmed == "*") {
    return true;
  }

  auto strip_weak_prefix = [](std::string_view tag) -> std::string_view {
    if (tag.size() >= 2 && tag[0] == 'W' && tag[1] == '/') {
      return tag.substr(2);
    }
    return tag;
  };

  std::size_t pos = 0;
  while (pos < trimmed.size()) {
    while (pos < trimmed.size() &&
           (trimmed[pos] == ',' ||
            std::isspace(static_cast<unsigned char>(trimmed[pos])))) {
      ++pos;
    }
    if (pos >= trimmed.size()) {
      break;
    }

    const std::size_t start = pos;
    bool in_quotes = false;
    while (pos < trimmed.size()) {
      const char ch = trimmed[pos];
      if (ch == '"') {
        in_quotes = !in_quotes;
      } else if (ch == ',' && !in_quotes) {
        break;
      }
      ++pos;
    }

    const std::string candidate =
        trim_ascii(std::string_view(trimmed).substr(start, pos - start));
    if (candidate.empty()) {
      continue;
    }

    if (weak_comparison) {
      if (strip_weak_prefix(candidate) == strip_weak_prefix(current_etag)) {
        return true;
      }
    } else {
      // Строгое сравнение: оба тега должны быть strong (без префикса W/) и равны побайтово.
      if (!(candidate.size() >= 2 && candidate[0] == 'W' && candidate[1] == '/') &&
          candidate == current_etag) {
        return true;
      }
    }
  }
  return false;
}

// Проверяет, что JSON-значение является строгим типом string.
std::string require_strict_string(const pcp::Json& obj,
                                  std::string_view field_name) {
  const std::string key(field_name);
  const auto it = obj.find(key);
  if (it == obj.end() || !it->is_string()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Field '" + key + "' must be a string",
        pcp::api::Codes::BAD_JSON);
  }
  return it->get<std::string>();
}

// Проверяет, что JSON-значение является строгим типом bool.
bool require_strict_bool(const pcp::Json& obj, std::string_view field_name) {
  const std::string key(field_name);
  const auto it = obj.find(key);
  if (it == obj.end() || !it->is_boolean()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Field '" + key + "' must be a boolean",
        pcp::api::Codes::BAD_JSON);
  }
  return it->get<bool>();
}

// Извлекает опциональное строгое поле string (null или отсутствует -> std::nullopt).
std::optional<std::string> optional_strict_string(const pcp::Json& obj,
                                                  std::string_view field_name) {
  const std::string key(field_name);
  const auto it = obj.find(key);
  if (it == obj.end() || it->is_null()) {
    return std::nullopt;
  }
  if (!it->is_string()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Field '" + key + "' must be a string or null",
        pcp::api::Codes::BAD_JSON);
  }
  return it->get<std::string>();
}

// Извлекает опциональное строгое поле bool (null или отсутствует -> std::nullopt).
std::optional<bool> optional_strict_bool(const pcp::Json& obj,
                                         std::string_view field_name) {
  const std::string key(field_name);
  const auto it = obj.find(key);
  if (it == obj.end() || it->is_null()) {
    return std::nullopt;
  }
  if (!it->is_boolean()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Field '" + key + "' must be a boolean or null",
        pcp::api::Codes::BAD_JSON);
  }
  return it->get<bool>();
}

// Извлекает опциональный массив строгих строк (null или отсутствует -> std::nullopt).
std::optional<std::vector<std::string>> optional_strict_string_list(
    const pcp::Json& obj,
    std::string_view field_name) {
  const std::string key(field_name);
  const auto it = obj.find(key);
  if (it == obj.end() || it->is_null()) {
    return std::nullopt;
  }
  if (!it->is_array()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Field '" + key + "' must be a list of strings",
        pcp::api::Codes::BAD_JSON);
  }
  std::vector<std::string> out;
  out.reserve(it->size());
  for (const auto& elem : *it) {
    if (!elem.is_string()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Elements of '" + key + "' must be strings",
          pcp::api::Codes::BAD_JSON);
    }
    out.push_back(elem.get<std::string>());
  }
  return out;
}

// Преобразует байты в hex-строку в нижнем регистре.
std::string bytes_to_hex_lower(const std::uint8_t* data, std::size_t len) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(len * 2);
  for (std::size_t i = 0; i < len; ++i) {
    out.push_back(kHex[(data[i] >> 4) & 0x0F]);
    out.push_back(kHex[data[i] & 0x0F]);
  }
  return out;
}

// Безопасно преобразует исключение внутри HTML-сервлета в HTML-страницу ошибки или редирект.
void handle_html_servlet_exception(pcp::http::SynapseRequest& request) {
  try {
    std::rethrow_exception(std::current_exception());
  } catch (const pcp::api::RedirectException& redir) {
    for (const auto& cookie : redir.cookies) {
      request.response.cookies.push_back(cookie);
    }
    pcp::http::respond_with_redirect(request, redir.location, redir.code);
  } catch (...) {
    pcp::http::return_html_error(std::current_exception(), request);
  }
}

}  // namespace

// ============================================================================
// Часть 1: Well-Known (synapse/rest/well_known.py + /.well-known/matrix/support)
// ============================================================================

WellKnownBuilder::WellKnownBuilder(pcp::HomeServer& hs) : hs_(&hs) {}

std::optional<pcp::Json> WellKnownBuilder::get_well_known() const {
  const auto& cfg = hs_->get_config();
  if (!cfg.server.serve_client_wellknown) {
    return std::nullopt;
  }

  pcp::Json result = {
      {"m.homeserver", {{"base_url", cfg.server.public_baseurl}}},
  };

  if (cfg.registration.default_identity_server.has_value() &&
      !cfg.registration.default_identity_server->empty()) {
    result["m.identity_server"] = {
        {"base_url", *cfg.registration.default_identity_server},
    };
  }

  if (cfg.server.extra_well_known_client_content.is_object()) {
    for (const auto& [key, value] :
         cfg.server.extra_well_known_client_content.items()) {
      if (!result.contains(key)) {
        result[key] = value;
      }
    }
  }

  return result;
}

std::optional<pcp::Json> WellKnownBuilder::get_server_well_known() const {
  const auto& cfg = hs_->get_config();
  if (!cfg.server.serve_server_wellknown) {
    return std::nullopt;
  }

  auto [host, port] = pcp::util::parse_server_name(cfg.server.server_name);
  const int resolved_port = port.value_or(443);
  return pcp::Json{
      {"m.server", host + ":" + std::to_string(resolved_port)},
  };
}

std::optional<pcp::Json> WellKnownBuilder::get_support_well_known() const {
  const auto& cfg = hs_->get_config();
  if (!cfg.server.admin_contact.has_value() ||
      cfg.server.admin_contact->empty()) {
    return std::nullopt;
  }

  const std::string& contact = *cfg.server.admin_contact;
  pcp::Json result = pcp::Json::object();

  if (starts_with_icase(contact, "http://") ||
      starts_with_icase(contact, "https://")) {
    result["support_page"] = contact;
  } else if (starts_with_icase(contact, "mailto:")) {
    result["contacts"] = pcp::Json::array({
        pcp::Json{
            {"email_address", contact.substr(7)},
            {"role", "m.role.admin"},
        },
    });
  } else if (!contact.empty() && contact[0] == '@') {
    result["contacts"] = pcp::Json::array({
        pcp::Json{
            {"matrix_id", contact},
            {"role", "m.role.admin"},
        },
    });
  } else if (contact.find('@') != std::string::npos) {
    result["contacts"] = pcp::Json::array({
        pcp::Json{
            {"email_address", contact},
            {"role", "m.role.admin"},
        },
    });
  } else {
    result["support_page"] = contact;
  }

  return result;
}

ClientWellKnownResource::ClientWellKnownResource(pcp::HomeServer& hs)
    : well_known_builder_(hs) {
  PATTERN = {
      pcp::http::CompiledRoutePattern("^/\\.well-known/matrix/client$"),
  };
}

pcp::http::ServletResult ClientWellKnownResource::on_GET(
    pcp::http::SynapseRequest& request) {
  const auto r = well_known_builder_.get_well_known();
  if (!r.has_value()) {
    throw pcp::api::NotFoundError(".well-known not available");
  }

  pcp::http::respond_with_json(
      request, pcp::api::HttpStatus::OK, *r, /*send_cors=*/true);
  return std::nullopt;
}

ServerWellKnownResource::ServerWellKnownResource(pcp::HomeServer& hs)
    : serve_server_wellknown_(hs.get_config().server.serve_server_wellknown) {
  auto [host, port] =
      pcp::util::parse_server_name(hs.get_config().server.server_name);
  const int resolved_port = port.value_or(443);
  const pcp::Json payload = {
      {"m.server", host + ":" + std::to_string(resolved_port)},
  };
  response_bytes_ = payload.dump();

  PATTERN = {
      pcp::http::CompiledRoutePattern("^/\\.well-known/matrix/server$"),
  };
}

pcp::http::ServletResult ServerWellKnownResource::on_GET(
    pcp::http::SynapseRequest& request) {
  if (!serve_server_wellknown_) {
    request.set_response_code(pcp::api::HttpStatus::NOT_FOUND);
    request.set_response_header("Content-Type", "text/plain");
    request.write("404. Is anything ever truly *well* known?\n");
    request.finish();
    return std::nullopt;
  }

  request.set_response_code(pcp::api::HttpStatus::OK);
  request.set_response_header("Content-Type", "application/json");
  request.write(response_bytes_);
  request.finish();
  return std::nullopt;
}

SupportWellKnownResource::SupportWellKnownResource(pcp::HomeServer& hs)
    : well_known_builder_(hs) {
  PATTERN = {
      pcp::http::CompiledRoutePattern("^/\\.well-known/matrix/support$"),
  };
}

pcp::http::ServletResult SupportWellKnownResource::on_GET(
    pcp::http::SynapseRequest& request) {
  const auto r = well_known_builder_.get_support_well_known();
  if (!r.has_value()) {
    throw pcp::api::NotFoundError(".well-known support not available");
  }

  pcp::http::respond_with_json(
      request, pcp::api::HttpStatus::OK, *r, /*send_cors=*/true);
  return std::nullopt;
}

// ============================================================================
// Часть 2: Health и Prometheus Metrics
// ============================================================================

HealthResource::HealthResource() {
  PATTERN = {
      pcp::http::CompiledRoutePattern("^/health$"),
  };
}

pcp::http::ServletResult HealthResource::on_GET(
    pcp::http::SynapseRequest& request) {
  if (request.path != "/health") {
    const std::string body =
        std::string("{\"errcode\":\"") + std::string(pcp::api::Codes::UNRECOGNIZED) +
        "\",\"error\":\"Unrecognized request\"}";
    request.set_response_code(pcp::api::HttpStatus::NOT_FOUND);
    request.set_response_header("Content-Type", "application/json");
    request.write(body);
    request.finish();
    return std::nullopt;
  }

  request.set_response_code(pcp::api::HttpStatus::OK);
  request.set_response_header("Content-Type", "text/plain");
  request.write("OK");
  request.finish();
  return std::nullopt;
}

MetricsServlet::MetricsServlet(pcp::HomeServer& hs)
    : metrics_resource_(hs.get_metrics_resource()) {
  PATTERN = {
      pcp::http::CompiledRoutePattern("^/_matrix/metrics$"),
      pcp::http::CompiledRoutePattern("^/_synapse/metrics$"),
  };
}

pcp::http::ServletResult MetricsServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  if (!metrics_resource_) {
    throw pcp::api::NotFoundError("Metrics resource is not available");
  }

  const auto rendered = metrics_resource_->render_get();
  request.set_response_code(rendered.status_code);
  request.set_response_header("Content-Type", rendered.content_type);
  request.write(rendered.body);
  request.finish();
  return std::nullopt;
}

// ============================================================================
// Часть 3: ConsentResource (/_matrix/consent)
// ============================================================================

ConsentResource::ConsentResource(pcp::HomeServer& hs)
    : hs_(&hs),
      hostname_(hs.get_hostname()),
      store_(hs.get_datastore()),
      registration_handler_(hs.get_registration_handler()) {
  const auto& cfg = hs.get_config();
  if (!cfg.consent.user_consent_version.has_value() ||
      !cfg.consent.user_consent_template_dir.has_value()) {
    throw pcp::config::ConfigError(
        "Consent resource is enabled but user_consent section is "
        "missing in config file.");
  }
  if (!cfg.key.form_secret.has_value()) {
    throw pcp::config::ConfigError(
        "Consent resource is enabled but form_secret is not set in "
        "config file. It should be set to an arbitrary secret string.");
  }

  default_consent_version_ = *cfg.consent.user_consent_version;
  hmac_secret_ = *cfg.key.form_secret;

  pcp::util::TemplateConfig tmpl_cfg;
  tmpl_cfg.server_name = cfg.server.server_name;
  tmpl_cfg.public_baseurl = cfg.server.public_baseurl;
  template_renderer_ = pcp::util::TemplateRenderer::build_env(
      {*cfg.consent.user_consent_template_dir}, tmpl_cfg);

  PATTERN = {
      pcp::http::CompiledRoutePattern("^/_matrix/consent$"),
  };
}

void ConsentResource::check_hash(std::string_view userid,
                                 std::string_view userhmac) const {
  unsigned char digest[EVP_MAX_MD_SIZE];
  unsigned int digest_len = 0;

  if (HMAC(EVP_sha256(),
           hmac_secret_.data(),
           static_cast<int>(hmac_secret_.size()),
           reinterpret_cast<const unsigned char*>(userid.data()),
           userid.size(),
           digest,
           &digest_len) == nullptr) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
        "Failed to compute consent HMAC");
  }

  const std::string want_mac = bytes_to_hex_lower(digest, digest_len);
  if (want_mac.size() != userhmac.size() ||
      CRYPTO_memcmp(want_mac.data(), userhmac.data(), want_mac.size()) != 0) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN, "HMAC incorrect");
  }
}

void ConsentResource::render_template(pcp::http::SynapseRequest& request,
                                      const std::string& template_name,
                                      const pcp::Json& context) const {
  // Защита от обхода каталогов в имени версии политики.
  if (template_name.find("..") != std::string::npos ||
      template_name.find('/') != std::string::npos ||
      template_name.find('\\') != std::string::npos) {
    throw pcp::api::NotFoundError("Unknown policy version");
  }

  const std::string rel_path =
      std::string(TEMPLATE_LANGUAGE) + "/" + template_name;
  const std::string html = template_renderer_.render_template(rel_path, context);
  pcp::http::respond_with_html(request, pcp::api::HttpStatus::OK, html);
}

pcp::http::ServletResult ConsentResource::on_GET(
    pcp::http::SynapseRequest& request) {
  try {
    const std::string version =
        pcp::http::parse_string_or(request, "v", default_consent_version_);
    const std::string username = pcp::http::parse_string_or(request, "u", "");

    pcp::Json userhmac_json = nullptr;
    bool has_consented = false;
    const bool public_version = username.empty();

    if (!public_version) {
      const auto userhmac_bytes = pcp::http::parse_bytes_from_args(
          request.query_params, "h", std::nullopt, /*required=*/true);
      const std::string userhmac_str(
          reinterpret_cast<const char*>(userhmac_bytes->data()),
          userhmac_bytes->size());
      check_hash(username, userhmac_str);

      const std::string qualified_user_id =
          (!username.empty() && username[0] == '@')
              ? username
              : pcp::types::UserID(username, hostname_).to_string();

      const auto user = store_->registration->get_user_by_id(qualified_user_id);
      if (!user.has_value()) {
        throw pcp::api::NotFoundError("Unknown user");
      }

      has_consented =
          user->consent_version.has_value() && *user->consent_version == version;
      userhmac_json = userhmac_str;
    }

    const pcp::Json context = {
        {"user", username},
        {"userhmac", userhmac_json},
        {"version", version},
        {"has_consented", has_consented},
        {"public_version", public_version},
    };

    try {
      render_template(request, version + ".html", context);
    } catch (const pcp::api::NotFoundError&) {
      throw;
    } catch (const std::exception&) {
      throw pcp::api::NotFoundError("Unknown policy version");
    }
  } catch (...) {
    handle_html_servlet_exception(request);
  }
  return std::nullopt;
}

pcp::http::ServletResult ConsentResource::on_POST(
    pcp::http::SynapseRequest& request) {
  try {
    const auto args = merged_request_args(request);

    const auto version = pcp::http::parse_string_from_args(
        args, "v", std::nullopt, /*required=*/true);
    const auto username = pcp::http::parse_string_from_args(
        args, "u", std::nullopt, /*required=*/true);
    const auto userhmac_bytes = pcp::http::parse_bytes_from_args(
        args, "h", std::nullopt, /*required=*/true);

    const std::string userhmac_str(
        reinterpret_cast<const char*>(userhmac_bytes->data()),
        userhmac_bytes->size());
    check_hash(*username, userhmac_str);

    const std::string qualified_user_id =
        (!username->empty() && (*username)[0] == '@')
            ? *username
            : pcp::types::UserID(*username, hostname_).to_string();

    try {
      store_->registration->user_set_consent_version(qualified_user_id, *version);
    } catch (const pcp::api::StoreError& e) {
      if (e.code != pcp::api::HttpStatus::NOT_FOUND) {
        throw;
      }
      throw pcp::api::NotFoundError("Unknown user");
    }

    registration_handler_->post_consent_actions(qualified_user_id);

    try {
      render_template(request, "success.html", pcp::Json::object());
    } catch (const std::exception&) {
      throw pcp::api::NotFoundError("success.html not found");
    }
  } catch (...) {
    handle_html_servlet_exception(request);
  }
  return std::nullopt;
}

// ============================================================================
// Часть 4: Клиентские эндпоинты Synapse (/_synapse/client/*)
// ============================================================================

// --- FederationWhitelistResource ---

FederationWhitelistResource::FederationWhitelistResource(pcp::HomeServer& hs)
    : hs_(&hs), auth_(hs.get_auth()) {
  PATTERN = {
      pcp::http::CompiledRoutePattern(
          "^/_synapse/client/v1/config/federation_whitelist$"),
  };
}

pcp::http::ServletResult FederationWhitelistResource::on_GET(
    pcp::http::SynapseRequest& request) {
  auto auth_req = request.to_auth_http_request();
  (void)auth_->get_user_by_req(auth_req);

  const auto& whitelist_opt =
      hs_->get_config().federation.federation_domain_whitelist;

  pcp::Json whitelist = pcp::Json::array();
  if (whitelist_opt.has_value()) {
    for (const auto& domain : *whitelist_opt) {
      whitelist.push_back(domain);
    }
  }

  return std::make_pair(
      pcp::api::HttpStatus::OK,
      pcp::Json{
          {"whitelist_enabled", whitelist_opt.has_value()},
          {"whitelist", std::move(whitelist)},
      });
}

// --- MediaUploadLimitExceededResource ---

MediaUploadLimitExceededResource::MediaUploadLimitExceededResource(
    pcp::HomeServer& hs)
    : template_(hs.get_config().media.media_upload_limit_exceeded_template) {
  PATTERN = {
      pcp::http::CompiledRoutePattern(
          "^/_synapse/client/media_upload_limit_exceeded$"),
  };
}

pcp::http::ServletResult MediaUploadLimitExceededResource::on_GET(
    pcp::http::SynapseRequest& request) {
  std::string html;
  if (template_.renderer && !template_.source.empty()) {
    html = template_.render(pcp::Json::object());
  } else {
    html = "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
           "<title>Media upload limit exceeded</title></head><body>"
           "<h1>Media upload limit exceeded</h1>"
           "<p>You have exceeded your media upload limit.</p>"
           "</body></html>";
  }
  pcp::http::respond_with_html(request, pcp::api::HttpStatus::OK, html);
  return std::nullopt;
}

// --- PickIdpResource ---

PickIdpResource::PickIdpResource(pcp::HomeServer& hs)
    : hs_(&hs),
      sso_handler_(hs.get_sso_handler()),
      server_name_(hs.get_hostname()),
      public_baseurl_(hs.get_config().server.public_baseurl) {
  PATTERN = {
      pcp::http::CompiledRoutePattern("^/_synapse/client/pick_idp$"),
  };
}

pcp::http::ServletResult PickIdpResource::on_GET(
    pcp::http::SynapseRequest& request) {
  try {
    const std::string client_redirect_url = pcp::http::parse_string_required(
        request, "redirectUrl", std::nullopt, "utf-8");

    if (!is_valid_sso_redirect_url(client_redirect_url)) {
      extra_rest_logger()->infof(
          "Invalid client redirect URL '%s'", client_redirect_url.c_str());
      sso_handler_->render_error(
          request,
          "invalid_redirect_url",
          "Invalid redirectUrl parameter",
          pcp::api::HttpStatus::BAD_REQUEST);
      return std::nullopt;
    }

    const auto idp = pcp::http::parse_string(request, "idp");
    const auto action = pcp::http::parse_string(request, "action");

    if (!idp.has_value() || idp->empty()) {
      sso_handler_->render_idp_picker(request, client_redirect_url, action);
      return std::nullopt;
    }

    const auto providers = sso_handler_->get_identity_providers();
    if (!providers.contains(*idp)) {
      extra_rest_logger()->infof("Unknown idp '%s'", idp->c_str());
      sso_handler_->render_error(
          request,
          "unknown_idp",
          "Unknown identity provider ID",
          pcp::api::HttpStatus::BAD_REQUEST);
      return std::nullopt;
    }

    pcp::api::LoginSSORedirectURIBuilder uri_builder(public_baseurl_);
    std::string sso_login_redirect_url =
        uri_builder.build_login_sso_redirect_uri(*idp, client_redirect_url);
    if (action.has_value() && !action->empty()) {
      sso_login_redirect_url = pcp::handlers::add_query_param_to_url(
          sso_login_redirect_url, "action", *action);
    }

    extra_rest_logger()->infof(
        "Redirecting to %s", sso_login_redirect_url.c_str());
    pcp::http::respond_with_redirect(request, sso_login_redirect_url);
  } catch (...) {
    handle_html_servlet_exception(request);
  }
  return std::nullopt;
}

// --- AvailabilityCheckResource ---

AvailabilityCheckResource::AvailabilityCheckResource(pcp::HomeServer& hs)
    : sso_handler_(hs.get_sso_handler()) {
  PATTERN = {
      pcp::http::CompiledRoutePattern(
          "^/_synapse/client/pick_username/check$"),
  };
}

pcp::http::ServletResult AvailabilityCheckResource::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string localpart =
      pcp::http::parse_string_required(request, "username");

  // Проверяем наличие валидной cookie сессии выбора имени (как в pick_username.py).
  const auto session_id =
      pcp::handlers::get_username_mapping_session_cookie_from_request(request);
  if (!session_id.has_value() || session_id->empty()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Missing username mapping session cookie",
        pcp::api::Codes::MISSING_PARAM);
  }
  (void)sso_handler_->get_mapping_session(*session_id);

  const bool is_available = sso_handler_->check_username_availability(localpart);
  return std::make_pair(
      pcp::api::HttpStatus::OK,
      pcp::Json{{"available", is_available}});
}

// --- AccountDetailsResource ---

AccountDetailsResource::AccountDetailsResource(pcp::HomeServer& hs)
    : hs_(&hs),
      sso_handler_(hs.get_sso_handler()),
      template_renderer_(make_sso_template_renderer(hs.get_config())) {
  PATTERN = {
      pcp::http::CompiledRoutePattern(
          "^/_synapse/client/pick_username/account_details$"),
  };
}

pcp::http::ServletResult AccountDetailsResource::on_GET(
    pcp::http::SynapseRequest& request) {
  pcp::handlers::UsernameMappingSession session;
  try {
    session = sso_handler_->get_mapping_session_from_request(request);
  } catch (const pcp::api::SynapseError& e) {
    extra_rest_logger()->warningf("Error fetching session: %s", e.what());
    sso_handler_->render_error(request, "bad_session", e.msg, e.code);
    return std::nullopt;
  }

  const std::string localpart =
      session.user_attributes.localpart.value_or(
          session.suggested_localpart.value_or(""));

  pcp::Json idp_json = pcp::Json::object();
  if (const auto idp =
          sso_handler_->find_identity_provider(session.auth_provider_id)) {
    idp_json = idp->to_login_flow_idp_json();
  }

  pcp::Json emails_json = pcp::Json::array();
  for (const auto& email : session.user_attributes.emails) {
    emails_json.push_back(email);
  }

  const pcp::Json template_params = {
      {"idp", std::move(idp_json)},
      {"user_attributes",
       {
           {"display_name",
            session.user_attributes.display_name.has_value()
                ? pcp::Json(*session.user_attributes.display_name)
                : pcp::Json(nullptr)},
           {"emails", std::move(emails_json)},
           {"localpart", localpart},
           {"avatar_url",
            session.user_attributes.picture.has_value()
                ? pcp::Json(*session.user_attributes.picture)
                : pcp::Json(nullptr)},
       }},
  };

  try {
    const std::string html = template_renderer_.render_template(
        "sso_auth_account_details.html", template_params);
    pcp::http::respond_with_html(request, pcp::api::HttpStatus::OK, html);
  } catch (const std::exception&) {
    // Встроенный HTML-фоллбэк, если каталог шаблонов на диске не настроен.
    sso_handler_->render_username_picker(request, session);
  }
  return std::nullopt;
}

pcp::http::ServletResult AccountDetailsResource::on_POST(
    pcp::http::SynapseRequest& request) {
  std::string session_id;
  try {
    const auto cookie =
        pcp::handlers::get_username_mapping_session_cookie_from_request(request);
    if (!cookie.has_value() || cookie->empty()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Missing username mapping session cookie",
          pcp::api::Codes::MISSING_PARAM);
    }
    session_id = *cookie;
  } catch (const pcp::api::SynapseError& e) {
    extra_rest_logger()->warningf("Error fetching session cookie: %s", e.what());
    sso_handler_->render_error(request, "bad_session", e.msg, e.code);
    return std::nullopt;
  }

  const auto args = merged_request_args(request);

  std::string localpart;
  bool use_display_name = false;
  try {
    localpart = *pcp::http::parse_string_from_args(
        args, "username", std::nullopt, /*required=*/true);
    use_display_name =
        pcp::http::parse_boolean_from_args(args, "use_display_name", false)
            .value_or(false);
    (void)pcp::http::parse_boolean_from_args(args, "use_avatar", false);

    if (const auto it = args.find("use_email"); it != args.end()) {
      for (const auto& email_val : it->second) {
        if (!pcp::util::is_valid_utf8(email_val)) {
          throw pcp::api::SynapseError(
              pcp::api::HttpStatus::BAD_REQUEST,
              "Query parameter use_email must be utf-8");
        }
      }
    }
  } catch (const pcp::api::SynapseError& e) {
    extra_rest_logger()->warningf(
        "[session %s] bad param: %s", session_id.c_str(), e.what());
    sso_handler_->render_error(request, "bad_param", e.msg, e.code);
    return std::nullopt;
  }

  try {
    const auto session = sso_handler_->get_mapping_session(session_id);
    if (session.require_terms_acceptance && !session.terms_accepted) {
      pcp::http::respond_with_redirect(
          request,
          pcp::api::url_join(
              hs_->get_config().server.public_baseurl,
              "_synapse/client/new_user_consent"));
      return std::nullopt;
    }

    (void)sso_handler_->handle_submit_username_request(
        request, session_id, localpart, use_display_name);
  } catch (const pcp::api::SynapseError& e) {
    sso_handler_->render_error(request, "registration_error", e.msg, e.code);
  } catch (...) {
    handle_html_servlet_exception(request);
  }
  return std::nullopt;
}

// --- NewUserConsentResource ---

NewUserConsentResource::NewUserConsentResource(pcp::HomeServer& hs)
    : hs_(&hs),
      sso_handler_(hs.get_sso_handler()),
      server_name_(hs.get_hostname()),
      consent_version_(hs.get_config().consent.user_consent_version),
      template_renderer_(make_sso_template_renderer(hs.get_config())) {
  PATTERN = {
      pcp::http::CompiledRoutePattern("^/_synapse/client/new_user_consent$"),
  };
}

pcp::http::ServletResult NewUserConsentResource::on_GET(
    pcp::http::SynapseRequest& request) {
  pcp::handlers::UsernameMappingSession session;
  try {
    session = sso_handler_->get_mapping_session_from_request(request);
  } catch (const pcp::api::SynapseError& e) {
    extra_rest_logger()->warningf("Error fetching session: %s", e.what());
    sso_handler_->render_error(request, "bad_session", e.msg, e.code);
    return std::nullopt;
  }

  const std::optional<std::string> chosen_localpart =
      session.user_attributes.localpart.has_value()
          ? session.user_attributes.localpart
          : session.suggested_localpart;

  if (!chosen_localpart.has_value() || chosen_localpart->empty()) {
    extra_rest_logger()->warningf("Session has no user name selected");
    sso_handler_->render_error(
        request,
        "no_user",
        "No user name has been selected.",
        pcp::api::HttpStatus::BAD_REQUEST);
    return std::nullopt;
  }

  const pcp::types::UserID user_id(*chosen_localpart, server_name_);
  const std::string version_str = consent_version_.value_or("");
  const std::string terms_url =
      "/_matrix/consent?v=" + pcp::api::url_quote(version_str, "");

  const pcp::Json template_params = {
      {"user_id", user_id.to_string()},
      {"user_profile",
       {
           {"display_name",
            session.user_attributes.display_name.has_value()
                ? pcp::Json(*session.user_attributes.display_name)
                : pcp::Json(nullptr)},
       }},
      {"consent_version",
       consent_version_.has_value() ? pcp::Json(*consent_version_)
                                    : pcp::Json(nullptr)},
      {"terms_url", terms_url},
  };

  try {
    const std::string html = template_renderer_.render_template(
        "sso_new_user_consent.html", template_params);
    pcp::http::respond_with_html(request, pcp::api::HttpStatus::OK, html);
  } catch (const std::exception&) {
    std::ostringstream oss;
    oss << "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        << "<title>Terms and Conditions</title></head><body>"
        << "<h1>Accept terms for " << pcp::http::html_escape(user_id.to_string())
        << "</h1>"
        << "<p><a href=\"" << pcp::http::html_escape(terms_url)
        << "\">Read privacy policy</a></p>"
        << "<form method=\"POST\">"
        << "<input type=\"hidden\" name=\"accepted_version\" value=\""
        << pcp::http::html_escape(version_str) << "\">"
        << "<button type=\"submit\">Accept</button>"
        << "</form></body></html>";
    pcp::http::respond_with_html(request, pcp::api::HttpStatus::OK, oss.str());
  }
  return std::nullopt;
}

pcp::http::ServletResult NewUserConsentResource::on_POST(
    pcp::http::SynapseRequest& request) {
  std::string session_id;
  try {
    const auto cookie =
        pcp::handlers::get_username_mapping_session_cookie_from_request(request);
    if (!cookie.has_value() || cookie->empty()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Missing username mapping session cookie",
          pcp::api::Codes::MISSING_PARAM);
    }
    session_id = *cookie;
  } catch (const pcp::api::SynapseError& e) {
    extra_rest_logger()->warningf("Error fetching session cookie: %s", e.what());
    sso_handler_->render_error(request, "bad_session", e.msg, e.code);
    return std::nullopt;
  }

  const auto args = merged_request_args(request);

  std::string accepted_version;
  try {
    accepted_version = *pcp::http::parse_string_from_args(
        args, "accepted_version", std::nullopt, /*required=*/true);
  } catch (const pcp::api::SynapseError& e) {
    sso_handler_->render_error(request, "bad_param", e.msg, e.code);
    return std::nullopt;
  }

  if (consent_version_.has_value() && accepted_version != *consent_version_) {
    sso_handler_->render_error(
        request,
        "invalid_version",
        "Accepted consent version does not match current policy version",
        pcp::api::HttpStatus::BAD_REQUEST);
    return std::nullopt;
  }

  try {
    sso_handler_->handle_terms_accepted(session_id);
    pcp::http::respond_with_redirect(
        request,
        pcp::api::url_join(
            hs_->get_config().server.public_baseurl,
            "_synapse/client/sso_register"));
  } catch (const pcp::api::SynapseError& e) {
    sso_handler_->render_error(request, "bad_session", e.msg, e.code);
  } catch (...) {
    handle_html_servlet_exception(request);
  }
  return std::nullopt;
}

// --- SsoRegisterResource ---

SsoRegisterResource::SsoRegisterResource(pcp::HomeServer& hs)
    : hs_(&hs), sso_handler_(hs.get_sso_handler()) {
  PATTERN = {
      pcp::http::CompiledRoutePattern("^/_synapse/client/sso_register$"),
  };
}

pcp::http::ServletResult SsoRegisterResource::on_GET(
    pcp::http::SynapseRequest& request) {
  std::string session_id;
  try {
    const auto cookie =
        pcp::handlers::get_username_mapping_session_cookie_from_request(request);
    if (!cookie.has_value() || cookie->empty()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Missing username mapping session cookie",
          pcp::api::Codes::MISSING_PARAM);
    }
    session_id = *cookie;
  } catch (const pcp::api::SynapseError& e) {
    extra_rest_logger()->warningf("Error fetching session cookie: %s", e.what());
    sso_handler_->render_error(request, "bad_session", e.msg, e.code);
    return std::nullopt;
  }

  try {
    const auto session = sso_handler_->get_mapping_session(session_id);
    if (session.require_terms_acceptance && !session.terms_accepted) {
      pcp::http::respond_with_redirect(
          request,
          pcp::api::url_join(
              hs_->get_config().server.public_baseurl,
              "_synapse/client/new_user_consent"));
      return std::nullopt;
    }

    const std::optional<std::string> localpart =
        session.user_attributes.localpart.has_value()
            ? session.user_attributes.localpart
            : session.suggested_localpart;
    if (!localpart.has_value() || localpart->empty()) {
      pcp::http::respond_with_redirect(
          request,
          pcp::api::url_join(
              hs_->get_config().server.public_baseurl,
              "_synapse/client/pick_username/account_details"));
      return std::nullopt;
    }

    (void)sso_handler_->handle_submit_username_request(
        request, session_id, *localpart, /*use_display_name=*/true);
  } catch (const pcp::api::SynapseError& e) {
    sso_handler_->render_error(request, "registration_error", e.msg, e.code);
  } catch (...) {
    handle_html_servlet_exception(request);
  }
  return std::nullopt;
}

// --- PasswordResetSubmitTokenResource ---

PasswordResetSubmitTokenResource::PasswordResetSubmitTokenResource(
    pcp::HomeServer& hs)
    : hs_(&hs),
      clock_(&hs.get_clock()),
      store_(hs.get_datastore()),
      confirmation_template_(
          hs.get_config().email.email_password_reset_template_confirmation_html),
      success_html_content_(
          hs.get_config().email.email_password_reset_template_success_html_content),
      failure_template_(
          hs.get_config().email.email_password_reset_template_failure_html) {
  if (!hs.get_config().email.can_verify_email) {
    throw pcp::config::ConfigError(
        "PasswordResetSubmitTokenResource requires email verification to be enabled");
  }

  PATTERN = {
      pcp::http::CompiledRoutePattern(
          "^/_synapse/client/password_reset/email/submit_token$"),
  };
}

pcp::http::ServletResult PasswordResetSubmitTokenResource::on_GET(
    pcp::http::SynapseRequest& request) {
  try {
    const std::string sid = pcp::http::parse_string_required(request, "sid");
    const std::string token = pcp::http::parse_string_required(request, "token");
    const std::string client_secret =
        pcp::http::parse_string_required(request, "client_secret");

    try {
      pcp::util::assert_valid_client_secret(client_secret);
    } catch (const std::invalid_argument& e) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          e.what(),
          pcp::api::Codes::INVALID_PARAM);
    }

    const pcp::Json template_vars = {
        {"sid", sid},
        {"token", token},
        {"client_secret", client_secret},
    };

    std::string html;
    if (confirmation_template_.has_value() &&
        confirmation_template_->renderer &&
        !confirmation_template_->source.empty()) {
      html = confirmation_template_->render(template_vars);
    } else {
      std::ostringstream oss;
      oss << "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
          << "<title>Confirm password reset</title></head><body>"
          << "<form method=\"POST\">"
          << "<input type=\"hidden\" name=\"sid\" value=\""
          << pcp::http::html_escape(sid) << "\">"
          << "<input type=\"hidden\" name=\"token\" value=\""
          << pcp::http::html_escape(token) << "\">"
          << "<input type=\"hidden\" name=\"client_secret\" value=\""
          << pcp::http::html_escape(client_secret) << "\">"
          << "<button type=\"submit\">Confirm password reset</button>"
          << "</form></body></html>";
      html = oss.str();
    }

    pcp::http::respond_with_html(request, pcp::api::HttpStatus::OK, html);
  } catch (...) {
    handle_html_servlet_exception(request);
  }
  return std::nullopt;
}

pcp::http::ServletResult PasswordResetSubmitTokenResource::on_POST(
    pcp::http::SynapseRequest& request) {
  try {
    const auto args = merged_request_args(request);

    const std::string sid = *pcp::http::parse_string_from_args(
        args, "sid", std::nullopt, /*required=*/true);
    const std::string token = *pcp::http::parse_string_from_args(
        args, "token", std::nullopt, /*required=*/true);
    const std::string client_secret = *pcp::http::parse_string_from_args(
        args, "client_secret", std::nullopt, /*required=*/true);

    try {
      const auto next_link = store_->registration->validate_threepid_session(
          sid, client_secret, token, clock_->time_msec());

      if (next_link.has_value() && !next_link->empty()) {
        if (next_link->starts_with("file:///")) {
          extra_rest_logger()->warningf(
              "Not redirecting to next_link as it is a local file: address");
        } else {
          request.set_response_header("Location", *next_link);
          const std::string escaped = pcp::http::html_escape(*next_link);
          const std::string redirect_html =
              "You are being redirected to <a href=\"" + escaped + "\">" +
              escaped + "</a>.";
          pcp::http::respond_with_html(
              request, pcp::api::HttpStatus::FOUND, redirect_html);
          return std::nullopt;
        }
      }

      const std::string html =
          success_html_content_.value_or(
              "<!DOCTYPE html><html lang=\"en\"><body>"
              "<p>Your email address has been validated.</p></body></html>");
      pcp::http::respond_with_html(request, pcp::api::HttpStatus::OK, html);
    } catch (const pcp::api::ThreepidValidationError& e) {
      std::string html;
      if (failure_template_.has_value() && failure_template_->renderer &&
          !failure_template_->source.empty()) {
        html = failure_template_->render(pcp::Json{{"failure_reason", e.msg}});
      } else {
        html = "<!DOCTYPE html><html lang=\"en\"><body><p>" +
               pcp::http::html_escape(e.msg) + "</p></body></html>";
      }
      pcp::http::respond_with_html(request, e.code, html);
    }
  } catch (...) {
    handle_html_servlet_exception(request);
  }
  return std::nullopt;
}

// --- UnsubscribeResource ---

UnsubscribeResource::UnsubscribeResource(pcp::HomeServer& hs)
    : notifier_(hs.get_notifier()),
      pusher_pool_(hs.get_pusherpool()),
      macaroon_generator_(hs.get_macaroon_generator()) {
  PATTERN = {
      pcp::http::CompiledRoutePattern("^/_synapse/client/unsubscribe$"),
  };
}

pcp::http::ServletResult UnsubscribeResource::on_GET(
    pcp::http::SynapseRequest& request) {
  try {
    const std::string token =
        pcp::http::parse_string_required(request, "access_token");
    const std::string app_id =
        pcp::http::parse_string_required(request, "app_id");
    const std::string pushkey =
        pcp::http::parse_string_required(request, "pushkey");

    std::string user_id;
    try {
      user_id = macaroon_generator_->verify_delete_pusher_token(
          token, app_id, pushkey);
    } catch (const std::exception& e) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          std::string("Invalid unsubscribe token: ") + e.what(),
          pcp::api::Codes::INVALID_PARAM);
    }

    try {
      pusher_pool_->remove_pusher(app_id, pushkey, user_id);
    } catch (const pcp::api::StoreError& se) {
      if (se.code != pcp::api::HttpStatus::NOT_FOUND) {
        throw;
      }
      // Пользователь уже отписан — считаем операцию успешной.
    }

    if (notifier_) {
      notifier_->on_new_replication_data();
    }

    pcp::http::respond_with_html(
        request, pcp::api::HttpStatus::OK, SUCCESS_HTML);
  } catch (...) {
    handle_html_servlet_exception(request);
  }
  return std::nullopt;
}

pcp::http::ServletResult UnsubscribeResource::on_POST(
    pcp::http::SynapseRequest& request) {
  // RFC 8058 One-Click Unsubscribe (List-Unsubscribe-Post: List-Unsubscribe=One-Click).
  return on_GET(request);
}

// --- OIDCCallbackResource ---

OIDCCallbackResource::OIDCCallbackResource(pcp::HomeServer& hs)
    : oidc_handler_(hs.get_oidc_handler()) {
  PATTERN = {
      pcp::http::CompiledRoutePattern("^/_synapse/client/oidc/callback$"),
  };
}

pcp::http::ServletResult OIDCCallbackResource::on_GET(
    pcp::http::SynapseRequest& request) {
  try {
    (void)oidc_handler_->handle_oidc_callback(request);
  } catch (...) {
    handle_html_servlet_exception(request);
  }
  return std::nullopt;
}

pcp::http::ServletResult OIDCCallbackResource::on_POST(
    pcp::http::SynapseRequest& request) {
  try {
    // OAuth 2.0 Form Post Response Mode (application/x-www-form-urlencoded).
    merge_form_body_into_query_params(request);
    (void)oidc_handler_->handle_oidc_callback(request);
  } catch (...) {
    handle_html_servlet_exception(request);
  }
  return std::nullopt;
}

// --- OIDCBackchannelLogoutResource ---

OIDCBackchannelLogoutResource::OIDCBackchannelLogoutResource(pcp::HomeServer& hs)
    : oidc_handler_(hs.get_oidc_handler()) {
  PATTERN = {
      pcp::http::CompiledRoutePattern(
          "^/_synapse/client/oidc/backchannel_logout(?:/(?P<idp_id>[^/]+))?$"),
  };
}

pcp::http::ServletResult OIDCBackchannelLogoutResource::on_POST(
    pcp::http::SynapseRequest& request) {
  std::optional<std::string> idp_id;
  if (const auto it = request.path_captures.find("idp_id");
      it != request.path_captures.end() && !it->second.empty()) {
    idp_id = it->second;
  }

  oidc_handler_->handle_backchannel_logout(request, idp_id);

  // OpenID Connect Back-Channel Logout 1.0 §2.8: 200 OK с Cache-Control: no-store.
  request.set_response_header("Cache-Control", "no-store");
  pcp::http::respond_with_json(
      request, pcp::api::HttpStatus::OK, pcp::Json::object(), /*send_cors=*/false);
  return std::nullopt;
}

// --- SAML2MetadataResource ---

SAML2MetadataResource::SAML2MetadataResource(pcp::HomeServer& hs)
    : saml_handler_(hs.get_saml_handler()) {
  PATTERN = {
      pcp::http::CompiledRoutePattern(
          "^/_synapse/client/saml2/metadata(?:\\.xml)?$"),
      pcp::http::CompiledRoutePattern("^/_matrix/saml2/metadata\\.xml$"),
  };
}

pcp::http::ServletResult SAML2MetadataResource::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string metadata_xml = saml_handler_->get_metadata_xml();
  request.set_response_code(pcp::api::HttpStatus::OK);
  request.set_response_header("Content-Type", "text/xml; charset=utf-8");
  request.write(metadata_xml);
  request.finish();
  return std::nullopt;
}

// --- SAML2ResponseResource ---

SAML2ResponseResource::SAML2ResponseResource(pcp::HomeServer& hs)
    : saml_handler_(hs.get_saml_handler()),
      sso_handler_(hs.get_sso_handler()) {
  PATTERN = {
      pcp::http::CompiledRoutePattern("^/_synapse/client/saml2/authn_response$"),
      pcp::http::CompiledRoutePattern("^/_matrix/saml2/authn_response$"),
  };
}

pcp::http::ServletResult SAML2ResponseResource::on_GET(
    pcp::http::SynapseRequest& request) {
  sso_handler_->render_error(
      request,
      "unexpected_get",
      "Unexpected GET request on /saml2/authn_response",
      pcp::api::HttpStatus::BAD_REQUEST);
  return std::nullopt;
}

pcp::http::ServletResult SAML2ResponseResource::on_POST(
    pcp::http::SynapseRequest& request) {
  try {
    merge_form_body_into_query_params(request);
    const auto args = merged_request_args(request);
    const auto saml_response = pcp::http::parse_string_from_args(
        args, "SAMLResponse", std::nullopt, /*required=*/false, std::nullopt,
        "utf-8");
    if (!saml_response.has_value() || saml_response->empty()) {
      sso_handler_->render_error(
          request,
          "missing_saml_response",
          "Missing SAMLResponse parameter",
          pcp::api::HttpStatus::BAD_REQUEST);
      return std::nullopt;
    }

    (void)saml_handler_->handle_saml_response(request, *saml_response);
  } catch (...) {
    handle_html_servlet_exception(request);
  }
  return std::nullopt;
}

// --- CasTicketResource ---

CasTicketResource::CasTicketResource(pcp::HomeServer& hs)
    : cas_handler_(hs.get_cas_handler()),
      sso_handler_(hs.get_sso_handler()) {
  PATTERN = {
      pcp::http::CompiledRoutePattern("^/_synapse/client/cas/ticket$"),
  };
}

pcp::http::ServletResult CasTicketResource::on_GET(
    pcp::http::SynapseRequest& request) {
  try {
    const auto ticket = pcp::http::parse_string(request, "ticket");
    if (!ticket.has_value() || ticket->empty()) {
      sso_handler_->render_error(
          request,
          "missing_ticket",
          "Missing CAS ticket parameter",
          pcp::api::HttpStatus::BAD_REQUEST);
      return std::nullopt;
    }

    const auto redirect_url =
        pcp::http::parse_string(request, "redirectUrl", std::nullopt, false,
                                std::nullopt, "utf-8");
    const auto ui_auth_session_id = pcp::http::parse_string(request, "session");

    (void)cas_handler_->handle_ticket(
        request, *ticket, redirect_url, ui_auth_session_id);
  } catch (...) {
    handle_html_servlet_exception(request);
  }
  return std::nullopt;
}

// ============================================================================
// Часть 5: MSC4108 Rendezvous (rust/src/rendezvous/*)
// ============================================================================

std::string MSC4108RendezvousHandler::Session::etag() const {
  const std::string encoded = pcp::util::b64encode_urlsafe_unpadded(
      sha256_hash.data(), sha256_hash.size());
  return "\"" + encoded + "\"";
}

std::string MSC4108RendezvousHandler::Session::last_modified_http_date() const {
  return format_http_date_ms(last_modified_ms);
}

std::string MSC4108RendezvousHandler::Session::expires_http_date() const {
  return format_http_date_ms(expires_ms);
}

MSC4108RendezvousHandler::MSC4108RendezvousHandler(
    pcp::HomeServer& hs,
    std::size_t capacity,
    std::uint64_t max_content_length,
    std::int64_t eviction_interval_ms,
    std::int64_t ttl_ms)
    : clock_(&hs.get_clock()),
      capacity_(capacity),
      max_content_length_(max_content_length),
      ttl_ms_(ttl_ms),
      alive_flag_(std::make_shared<std::atomic<bool>>(true)) {
  std::string base = hs.get_config().server.public_baseurl;
  if (!base.empty() && base.back() != '/') {
    base.push_back('/');
  }
  base_uri_ = base + "_synapse/client/rendezvous";

  if (eviction_interval_ms > 0 && clock_ != nullptr) {
    auto alive = alive_flag_;
    eviction_loop_ = clock_->looping_call(
        [this, alive]() {
          if (alive->load(std::memory_order_acquire)) {
            this->evict_now();
          }
        },
        static_cast<double>(eviction_interval_ms));
  }
}

MSC4108RendezvousHandler::~MSC4108RendezvousHandler() { shutdown(); }

void MSC4108RendezvousHandler::shutdown() {
  if (alive_flag_) {
    alive_flag_->store(false, std::memory_order_release);
  }
  if (eviction_loop_) {
    eviction_loop_->stop();
    eviction_loop_.reset();
  }
}

void MSC4108RendezvousHandler::evict_now() {
  const std::int64_t now_ms = clock_->time_msec();
  std::lock_guard<std::mutex> lock(mutex_);
  evict_locked(now_ms);
}

std::size_t MSC4108RendezvousHandler::active_session_count() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return sessions_.size();
}

std::array<std::uint8_t, 32> MSC4108RendezvousHandler::compute_sha256(
    const std::vector<std::uint8_t>& data) {
  std::array<std::uint8_t, 32> digest{};
  unsigned int out_len = 0;
  const unsigned char* ptr =
      data.empty() ? reinterpret_cast<const unsigned char*>("")
                   : reinterpret_cast<const unsigned char*>(data.data());
  if (EVP_Digest(ptr, data.size(), digest.data(), &out_len,
                 EVP_sha256(), nullptr) != 1 ||
      out_len != digest.size()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
        "Failed to compute SHA-256 digest");
  }
  return digest;
}

std::string MSC4108RendezvousHandler::generate_ulid(std::int64_t now_ms) {
  static constexpr char kCrockford[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

  const std::uint64_t ts =
      now_ms > 0 ? static_cast<std::uint64_t>(now_ms) : 0ULL;
  std::array<std::uint8_t, 10> rand_bytes{};
  if (RAND_bytes(rand_bytes.data(), static_cast<int>(rand_bytes.size())) != 1) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
        "Failed to generate secure random bytes for ULID");
  }

  std::array<std::uint8_t, 16> raw{};
  raw[0] = static_cast<std::uint8_t>((ts >> 40) & 0xFFU);
  raw[1] = static_cast<std::uint8_t>((ts >> 32) & 0xFFU);
  raw[2] = static_cast<std::uint8_t>((ts >> 24) & 0xFFU);
  raw[3] = static_cast<std::uint8_t>((ts >> 16) & 0xFFU);
  raw[4] = static_cast<std::uint8_t>((ts >> 8) & 0xFFU);
  raw[5] = static_cast<std::uint8_t>(ts & 0xFFU);
  std::copy(rand_bytes.begin(), rand_bytes.end(), raw.begin() + 6);

  // Кодируем 128 бит (с двумя ведущими нулевыми битами -> 130 бит) в 26 символов Crockford Base32.
  std::string out(26, '0');
  out[0] = kCrockford[(raw[0] & 0xE0U) >> 5];
  out[1] = kCrockford[raw[0] & 0x1FU];
  out[2] = kCrockford[(raw[1] & 0xF8U) >> 3];
  out[3] = kCrockford[((raw[1] & 0x07U) << 2) | ((raw[2] & 0xC0U) >> 6)];
  out[4] = kCrockford[(raw[2] & 0x3EU) >> 1];
  out[5] = kCrockford[((raw[2] & 0x01U) << 4) | ((raw[3] & 0xF0U) >> 4)];
  out[6] = kCrockford[((raw[3] & 0x0FU) << 1) | ((raw[4] & 0x80U) >> 7)];
  out[7] = kCrockford[(raw[4] & 0x7CU) >> 2];
  out[8] = kCrockford[((raw[4] & 0x03U) << 3) | ((raw[5] & 0xE0U) >> 5)];
  out[9] = kCrockford[raw[5] & 0x1FU];

  out[10] = kCrockford[(raw[6] & 0xF8U) >> 3];
  out[11] = kCrockford[((raw[6] & 0x07U) << 2) | ((raw[7] & 0xC0U) >> 6)];
  out[12] = kCrockford[(raw[7] & 0x3EU) >> 1];
  out[13] = kCrockford[((raw[7] & 0x01U) << 4) | ((raw[8] & 0xF0U) >> 4)];
  out[14] = kCrockford[((raw[8] & 0x0FU) << 1) | ((raw[9] & 0x80U) >> 7)];
  out[15] = kCrockford[(raw[9] & 0x7CU) >> 2];
  out[16] = kCrockford[((raw[9] & 0x03U) << 3) | ((raw[10] & 0xE0U) >> 5)];
  out[17] = kCrockford[raw[10] & 0x1FU];

  out[18] = kCrockford[(raw[11] & 0xF8U) >> 3];
  out[19] = kCrockford[((raw[11] & 0x07U) << 2) | ((raw[12] & 0xC0U) >> 6)];
  out[20] = kCrockford[(raw[12] & 0x3EU) >> 1];
  out[21] = kCrockford[((raw[12] & 0x01U) << 4) | ((raw[13] & 0xF0U) >> 4)];
  out[22] = kCrockford[((raw[13] & 0x0FU) << 1) | ((raw[14] & 0x80U) >> 7)];
  out[23] = kCrockford[(raw[14] & 0x7CU) >> 2];
  out[24] = kCrockford[((raw[14] & 0x03U) << 3) | ((raw[15] & 0xE0U) >> 5)];
  out[25] = kCrockford[raw[15] & 0x1FU];

  return out;
}

bool MSC4108RendezvousHandler::is_valid_ulid(std::string_view id) noexcept {
  if (id.size() != 26) {
    return false;
  }
  const unsigned char first = static_cast<unsigned char>(id[0]);
  if (first < '0' || first > '7') {
    return false;
  }
  for (const unsigned char ch : id) {
    const char up = static_cast<char>(std::toupper(ch));
    const bool valid =
        (up >= '0' && up <= '9') ||
        (up >= 'A' && up <= 'Z' && up != 'I' && up != 'L' && up != 'O' &&
         up != 'U');
    if (!valid) {
      return false;
    }
  }
  return true;
}

std::string MSC4108RendezvousHandler::check_input_headers(
    const pcp::http::SynapseRequest& request) const {
  const auto raw_cl = request.get_header("Content-Length");
  if (!raw_cl.has_value()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Missing Content-Length header",
        pcp::api::Codes::MISSING_PARAM);
  }

  std::uint64_t content_length = 0;
  const std::string trimmed_cl = trim_ascii(*raw_cl);
  const auto [ptr, ec] = std::from_chars(
      trimmed_cl.data(), trimmed_cl.data() + trimmed_cl.size(), content_length);
  if (ec != std::errc{} || ptr != trimmed_cl.data() + trimmed_cl.size()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Invalid Content-Length header",
        pcp::api::Codes::INVALID_PARAM);
  }

  if (content_length > max_content_length_ ||
      request.body.size() > max_content_length_) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::PAYLOAD_TOO_LARGE,
        "Payload too large",
        pcp::api::Codes::TOO_LARGE);
  }

  const auto raw_ct = request.get_header("Content-Type");
  if (!raw_ct.has_value()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Missing Content-Type header",
        pcp::api::Codes::MISSING_PARAM);
  }

  const std::string lower_ct = to_lower_ascii(*raw_ct);
  const std::size_t semi = lower_ct.find(';');
  const std::string base_ct = trim_ascii(
      semi == std::string::npos ? std::string_view(lower_ct)
                                : std::string_view(lower_ct).substr(0, semi));
  if (base_ct != "text/plain") {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Content-Type must be text/plain",
        pcp::api::Codes::INVALID_PARAM);
  }

  return "text/plain";
}

void MSC4108RendezvousHandler::evict_locked(std::int64_t now_ms) {
  for (auto it = sessions_.begin(); it != sessions_.end();) {
    if (it->second.expired(now_ms)) {
      it = sessions_.erase(it);
    } else {
      ++it;
    }
  }
  while (sessions_.size() > capacity_) {
    sessions_.erase(sessions_.begin());
  }
}

void MSC4108RendezvousHandler::prepare_headers(
    pcp::http::SynapseRequest& request,
    const Session& session) {
  request.set_response_header("Access-Control-Allow-Origin", "*");
  request.set_response_header("Access-Control-Expose-Headers", "etag");
  request.set_response_header("Pragma", "no-cache");
  request.set_response_header("Cache-Control", "no-store, no-transform");
  request.set_response_header("ETag", session.etag());
  request.set_response_header("Expires", session.expires_http_date());
  request.set_response_header("Last-Modified", session.last_modified_http_date());
}

pcp::api::HttpHeaders MSC4108RendezvousHandler::build_session_error_headers(
    const Session& session) {
  pcp::api::HttpHeaders headers;
  headers["Access-Control-Allow-Origin"] = "*";
  headers["Access-Control-Expose-Headers"] = "etag";
  headers["Pragma"] = "no-cache";
  headers["Cache-Control"] = "no-store, no-transform";
  headers["ETag"] = session.etag();
  headers["Expires"] = session.expires_http_date();
  headers["Last-Modified"] = session.last_modified_http_date();
  return headers;
}

void MSC4108RendezvousHandler::handle_post(pcp::http::SynapseRequest& request) {
  const std::string content_type = check_input_headers(request);
  const std::int64_t now_ms = clock_->time_msec();

  Session session;
  session.sha256_hash = compute_sha256(request.body);
  session.data = request.body;
  session.content_type = content_type;
  session.last_modified_ms = now_ms;
  session.expires_ms = now_ms + ttl_ms_;

  std::string id;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (sessions_.size() >= capacity_ * 2) {
      evict_locked(now_ms);
    }
    id = generate_ulid(now_ms);
    sessions_.emplace(id, session);
  }

  const std::string uri = base_uri_ + "/" + id;
  const std::string response_str = pcp::Json{{"url", uri}}.dump();

  request.set_response_code(pcp::api::HttpStatus::CREATED);
  request.set_response_header("Content-Type", "application/json");
  request.set_response_header("Content-Length",
                              std::to_string(response_str.size()));
  prepare_headers(request, session);
  request.write(response_str);
  request.finish();
}

void MSC4108RendezvousHandler::handle_get(pcp::http::SynapseRequest& request,
                                          const std::string& session_id) {
  if (!is_valid_ulid(session_id)) {
    throw pcp::api::NotFoundError();
  }

  std::string canonical_id = session_id;
  for (char& ch : canonical_id) {
    ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
  }

  const std::int64_t now_ms = clock_->time_msec();
  Session session_copy;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = sessions_.find(canonical_id);
    if (it == sessions_.end() || it->second.expired(now_ms)) {
      throw pcp::api::NotFoundError();
    }
    session_copy = it->second;
  }

  if (const auto if_none_match = request.get_header("If-None-Match");
      if_none_match.has_value() &&
      etag_header_matches(*if_none_match, session_copy.etag(),
                          /*weak_comparison=*/true)) {
    request.set_response_code(pcp::api::HttpStatus::NOT_MODIFIED);
    prepare_headers(request, session_copy);
    request.finish();
    return;
  }

  request.set_response_code(pcp::api::HttpStatus::OK);
  prepare_headers(request, session_copy);
  request.set_response_header("Content-Type", session_copy.content_type);
  request.set_response_header("Content-Length",
                              std::to_string(session_copy.data.size()));
  request.write(session_copy.data);
  request.finish();
}

void MSC4108RendezvousHandler::handle_put(pcp::http::SynapseRequest& request,
                                          const std::string& session_id) {
  const std::string content_type = check_input_headers(request);

  const auto if_match = request.get_header("If-Match");
  if (!if_match.has_value() || if_match->empty()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Missing If-Match header",
        pcp::api::Codes::MISSING_PARAM);
  }

  if (!is_valid_ulid(session_id)) {
    throw pcp::api::NotFoundError();
  }

  std::string canonical_id = session_id;
  for (char& ch : canonical_id) {
    ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
  }

  const std::int64_t now_ms = clock_->time_msec();
  const auto new_hash = compute_sha256(request.body);

  Session updated_session;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = sessions_.find(canonical_id);
    if (it == sessions_.end() || it->second.expired(now_ms)) {
      throw pcp::api::NotFoundError();
    }

    if (!etag_header_matches(*if_match, it->second.etag(),
                             /*weak_comparison=*/false)) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::PRECONDITION_FAILED,
          "ETag does not match",
          pcp::api::Codes::UNKNOWN,
          pcp::Json{{"org.matrix.msc4108.errcode", "M_CONCURRENT_WRITE"}},
          build_session_error_headers(it->second));
    }

    it->second.sha256_hash = new_hash;
    it->second.data = request.body;
    it->second.content_type = content_type;
    it->second.last_modified_ms = now_ms;
    updated_session = it->second;
  }

  request.set_response_code(pcp::api::HttpStatus::ACCEPTED);
  prepare_headers(request, updated_session);
  // Явно выставляем Content-Type даже при пустом теле, чтобы reverse proxy не срезали ETag.
  request.set_response_header("Content-Type", "text/plain");
  request.set_response_header("Content-Length", "0");
  request.finish();
}

void MSC4108RendezvousHandler::handle_delete(pcp::http::SynapseRequest& request,
                                             const std::string& session_id) {
  if (!is_valid_ulid(session_id)) {
    throw pcp::api::NotFoundError();
  }

  std::string canonical_id = session_id;
  for (char& ch : canonical_id) {
    ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
  }

  {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = sessions_.find(canonical_id);
    if (it == sessions_.end()) {
      throw pcp::api::NotFoundError();
    }
    sessions_.erase(it);
  }

  request.set_response_code(pcp::api::HttpStatus::NO_CONTENT);
  request.set_response_header("Access-Control-Allow-Origin", "*");
  request.set_response_header("Content-Length", "0");
  request.finish();
}

// --- MSC4108DelegationRendezvousServlet ---

MSC4108DelegationRendezvousServlet::MSC4108DelegationRendezvousServlet(
    pcp::HomeServer& hs) {
  const auto& target = hs.get_config().experimental.msc4108_delegation_endpoint;
  if (!target.has_value() || target->empty()) {
    throw pcp::config::ConfigError(
        "MSC4108DelegationRendezvousServlet requires msc4108_delegation_endpoint");
  }
  endpoint_ = *target;
  PATTERN = {
      pcp::http::CompiledRoutePattern(
          "^/_matrix/client/unstable/org\\.matrix\\.msc4108/rendezvous$"),
  };
}

pcp::http::ServletResult MSC4108DelegationRendezvousServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  pcp::http::respond_with_redirect(
      request,
      endpoint_,
      pcp::api::HttpStatus::TEMPORARY_REDIRECT,
      /*cors=*/true);
  return std::nullopt;
}

// --- MSC4108RendezvousServlet ---

MSC4108RendezvousServlet::MSC4108RendezvousServlet(
    pcp::HomeServer& hs,
    std::shared_ptr<MSC4108RendezvousHandler> handler)
    : handler_(std::move(handler)),
      create_ratelimiter_(std::make_unique<pcp::api::Ratelimiter>(
          nullptr,
          hs.get_clock(),
          hs.get_config().experimental.msc4108_rc_create)) {
  PATTERN = {
      pcp::http::CompiledRoutePattern(
          "^/_matrix/client/unstable/org\\.matrix\\.msc4108/rendezvous$"),
  };
}

pcp::http::ServletResult MSC4108RendezvousServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  create_ratelimiter_->ratelimit(std::nullopt, request.get_client_ip());
  handler_->handle_post(request);
  return std::nullopt;
}

// --- MSC4108RendezvousSessionResource ---

MSC4108RendezvousSessionResource::MSC4108RendezvousSessionResource(
    pcp::HomeServer& hs,
    std::shared_ptr<MSC4108RendezvousHandler> handler)
    : handler_(std::move(handler)),
      requests_ratelimiter_(std::make_unique<pcp::api::Ratelimiter>(
          nullptr,
          hs.get_clock(),
          hs.get_config().experimental.msc4108_rc_requests)) {
  PATTERN = {
      pcp::http::CompiledRoutePattern(
          "^/_synapse/client/rendezvous/(?P<session_id>[^/]+)$"),
  };
}

std::string MSC4108RendezvousSessionResource::prepare_request(
    pcp::http::SynapseRequest& request) {
  requests_ratelimiter_->ratelimit(std::nullopt, request.get_client_ip());
  const auto it = request.path_captures.find("session_id");
  if (it == request.path_captures.end() || it->second.empty() ||
      !pcp::util::is_ascii(it->second)) {
    throw pcp::api::UnrecognizedRequestError();
  }
  return it->second;
}

pcp::http::ServletResult MSC4108RendezvousSessionResource::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string session_id = prepare_request(request);
  handler_->handle_get(request, session_id);
  return std::nullopt;
}

pcp::http::ServletResult MSC4108RendezvousSessionResource::on_PUT(
    pcp::http::SynapseRequest& request) {
  const std::string session_id = prepare_request(request);
  handler_->handle_put(request, session_id);
  return std::nullopt;
}

pcp::http::ServletResult MSC4108RendezvousSessionResource::on_DELETE(
    pcp::http::SynapseRequest& request) {
  const std::string session_id = prepare_request(request);
  handler_->handle_delete(request, session_id);
  return std::nullopt;
}

// ============================================================================
// Часть 6: Matrix Authentication Service API (/_synapse/mas/*)
// ============================================================================

MasBaseResource::MasBaseResource(pcp::HomeServer& hs)
    : hs_(&hs),
      auth_(hs.get_auth()),
      mas_auth_(dynamic_cast<const pcp::api::MasAuth*>(auth_.get())),
      store_(hs.get_datastore()),
      hostname_(hs.get_hostname()) {}

void MasBaseResource::assert_request_is_from_mas(
    const pcp::http::SynapseRequest& request) const {
  if (mas_auth_ == nullptr) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "This endpoint must only be called by MAS");
  }
  const auto auth_req = request.to_auth_http_request();
  if (!mas_auth_->is_request_using_the_shared_secret(auth_req)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "This endpoint must only be called by MAS");
  }
}

// --- MasQueryUserResource ---

MasQueryUserResource::MasQueryUserResource(pcp::HomeServer& hs)
    : MasBaseResource(hs) {
  PATTERN = {
      pcp::http::CompiledRoutePattern("^/_synapse/mas/query_user$"),
  };
}

pcp::http::ServletResult MasQueryUserResource::on_GET(
    pcp::http::SynapseRequest& request) {
  assert_request_is_from_mas(request);

  const std::string localpart =
      pcp::http::parse_string_required(request, "localpart");
  const pcp::types::UserID user_id(localpart, hostname_);

  const auto user = store_->registration->get_user_by_id(user_id.to_string());
  if (!user.has_value()) {
    throw pcp::api::NotFoundError("User not found");
  }

  const auto profile = store_->profile->get_profileinfo(user_id);

  pcp::Json response = {
      {"user_id", user_id.to_string()},
      {"display_name",
       profile.display_name.has_value() ? pcp::Json(*profile.display_name)
                                        : pcp::Json(nullptr)},
      {"avatar_url",
       profile.avatar_url.has_value() ? pcp::Json(*profile.avatar_url)
                                      : pcp::Json(nullptr)},
      {"is_suspended", user->suspended},
      {"is_deactivated", user->is_deactivated},
  };

  return std::make_pair(pcp::api::HttpStatus::OK, std::move(response));
}

// --- MasProvisionUserResource ---

MasProvisionUserResource::MasProvisionUserResource(pcp::HomeServer& hs)
    : MasBaseResource(hs),
      registration_handler_(hs.get_registration_handler()),
      identity_handler_(hs.get_identity_handler()),
      auth_handler_(hs.get_auth_handler()),
      profile_handler_(hs.get_profile_handler()),
      clock_(&hs.get_clock()) {
  PATTERN = {
      pcp::http::CompiledRoutePattern("^/_synapse/mas/provision_user$"),
  };
}

pcp::http::ServletResult MasProvisionUserResource::on_POST(
    pcp::http::SynapseRequest& request) {
  assert_request_is_from_mas(request);

  const pcp::Json body = pcp::http::parse_json_object_from_request(request);

  // Проверка взаимоисключающих пар полей (как @model_validator в users.py).
  if (body.contains("unset_displayname") && body.contains("set_displayname")) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Cannot specify both unset_displayname and set_displayname",
        pcp::api::Codes::BAD_JSON);
  }
  if (body.contains("unset_avatar_url") && body.contains("set_avatar_url")) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Cannot specify both unset_avatar_url and set_avatar_url",
        pcp::api::Codes::BAD_JSON);
  }
  if (body.contains("unset_emails") && body.contains("set_emails")) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Cannot specify both unset_emails and set_emails",
        pcp::api::Codes::BAD_JSON);
  }

  const std::string localpart = require_strict_string(body, "localpart");
  const bool unset_displayname =
      optional_strict_bool(body, "unset_displayname").value_or(false);
  const auto set_displayname = optional_strict_string(body, "set_displayname");
  const bool unset_avatar_url =
      optional_strict_bool(body, "unset_avatar_url").value_or(false);
  const auto set_avatar_url = optional_strict_string(body, "set_avatar_url");
  const bool unset_emails =
      optional_strict_bool(body, "unset_emails").value_or(false);
  const auto set_emails = optional_strict_string_list(body, "set_emails");
  const auto locked = optional_strict_bool(body, "locked");

  const pcp::types::UserID user_id(localpart, hostname_);
  const std::string user_id_str = user_id.to_string();
  const pcp::types::Requester requester = pcp::types::create_requester(user_id);

  const auto existing_user = store_->registration->get_user_by_id(user_id_str);
  bool created = false;

  if (!existing_user.has_value()) {
    created = true;
    pcp::handlers::RegisterUserOptions opts;
    opts.localpart = localpart;
    opts.default_display_name = set_displayname;
    if (set_emails.has_value()) {
      opts.bind_emails = *set_emails;
    }
    opts.by_admin = true;
    (void)registration_handler_->register_user(opts);
  } else {
    created = false;

    std::optional<std::string> new_displayname;
    if (unset_displayname) {
      new_displayname = "";
    } else if (set_displayname.has_value()) {
      new_displayname = *set_displayname;
    }

    if (new_displayname.has_value()) {
      profile_handler_->dispatch_set_profile_field(
          user_id,
          requester,
          std::string(pcp::api::ProfileFields::DISPLAYNAME),
          pcp::Json(*new_displayname),
          /*by_admin=*/true);
    }

    std::optional<std::set<std::string>> new_email_set;
    if (unset_emails) {
      new_email_set = std::set<std::string>{};
    } else if (set_emails.has_value()) {
      new_email_set = std::set<std::string>(set_emails->begin(), set_emails->end());
    }

    if (new_email_set.has_value()) {
      const std::string medium = "email";
      const auto current_threepids =
          store_->registration->user_get_threepids(user_id_str);

      std::set<std::string> current_emails;
      for (const auto& t : current_threepids) {
        if (t.medium == medium) {
          current_emails.insert(t.address);
        }
      }

      for (const auto& address : current_emails) {
        if (!new_email_set->contains(address)) {
          (void)identity_handler_->try_unbind_threepid(
              user_id_str,
              pcp::Json{{"medium", medium}, {"address", address}});
          auth_handler_->delete_local_threepid(user_id_str, medium, address);
        }
      }

      const std::int64_t current_time = clock_->time_msec();
      for (const auto& address : *new_email_set) {
        if (!current_emails.contains(address)) {
          auth_handler_->add_threepid(user_id_str, medium, address, current_time);
        }
      }
    }
  }

  if (locked.has_value()) {
    store_->registration->set_user_locked_status(user_id_str, *locked);
  }

  std::optional<std::string> new_avatar_url;
  if (unset_avatar_url) {
    new_avatar_url = "";
  } else if (set_avatar_url.has_value()) {
    new_avatar_url = *set_avatar_url;
  }

  if (new_avatar_url.has_value()) {
    profile_handler_->dispatch_set_profile_field(
        user_id,
        requester,
        std::string(pcp::api::ProfileFields::AVATAR_URL),
        pcp::Json(*new_avatar_url),
        /*by_admin=*/true);
  }

  return std::make_pair(
      created ? pcp::api::HttpStatus::CREATED : pcp::api::HttpStatus::OK,
      pcp::Json::object());
}

// --- MasIsLocalpartAvailableResource ---

MasIsLocalpartAvailableResource::MasIsLocalpartAvailableResource(
    pcp::HomeServer& hs)
    : MasBaseResource(hs),
      registration_handler_(hs.get_registration_handler()) {
  PATTERN = {
      pcp::http::CompiledRoutePattern(
          "^/_synapse/mas/is_localpart_available$"),
  };
}

pcp::http::ServletResult MasIsLocalpartAvailableResource::on_GET(
    pcp::http::SynapseRequest& request) {
  assert_request_is_from_mas(request);

  const auto localpart = pcp::http::parse_string(request, "localpart");
  if (!localpart.has_value()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST, "Missing localpart");
  }

  (void)registration_handler_->check_username(*localpart);
  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
}

// --- MasDeleteUserResource ---

MasDeleteUserResource::MasDeleteUserResource(pcp::HomeServer& hs)
    : MasBaseResource(hs),
      deactivate_account_handler_(hs.get_deactivate_account_handler()) {
  PATTERN = {
      pcp::http::CompiledRoutePattern("^/_synapse/mas/delete_user$"),
  };
}

pcp::http::ServletResult MasDeleteUserResource::on_POST(
    pcp::http::SynapseRequest& request) {
  assert_request_is_from_mas(request);

  const pcp::Json body = pcp::http::parse_json_object_from_request(request);
  const std::string localpart = require_strict_string(body, "localpart");
  const bool erase = require_strict_bool(body, "erase");

  const pcp::types::UserID user_id(localpart, hostname_);
  const std::string user_id_str = user_id.to_string();

  const auto user = store_->registration->get_user_by_id(user_id_str);
  if (!user.has_value()) {
    throw pcp::api::NotFoundError("User not found");
  }

  (void)deactivate_account_handler_->deactivate_account(
      user_id_str, erase, pcp::types::create_requester(user_id));

  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
}

// --- MasReactivateUserResource ---

MasReactivateUserResource::MasReactivateUserResource(pcp::HomeServer& hs)
    : MasBaseResource(hs),
      deactivate_account_handler_(hs.get_deactivate_account_handler()) {
  PATTERN = {
      pcp::http::CompiledRoutePattern("^/_synapse/mas/reactivate_user$"),
  };
}

pcp::http::ServletResult MasReactivateUserResource::on_POST(
    pcp::http::SynapseRequest& request) {
  assert_request_is_from_mas(request);

  const pcp::Json body = pcp::http::parse_json_object_from_request(request);
  const std::string localpart = require_strict_string(body, "localpart");

  const pcp::types::UserID user_id(localpart, hostname_);
  const std::string user_id_str = user_id.to_string();

  const auto user = store_->registration->get_user_by_id(user_id_str);
  if (!user.has_value()) {
    throw pcp::api::NotFoundError("User not found");
  }

  deactivate_account_handler_->activate_account(user_id_str);
  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
}

// --- MasSetDisplayNameResource ---

MasSetDisplayNameResource::MasSetDisplayNameResource(pcp::HomeServer& hs)
    : MasBaseResource(hs), profile_handler_(hs.get_profile_handler()) {
  PATTERN = {
      pcp::http::CompiledRoutePattern("^/_synapse/mas/set_displayname$"),
  };
}

pcp::http::ServletResult MasSetDisplayNameResource::on_POST(
    pcp::http::SynapseRequest& request) {
  assert_request_is_from_mas(request);

  const pcp::Json body = pcp::http::parse_json_object_from_request(request);
  const std::string localpart = require_strict_string(body, "localpart");
  const std::string displayname = require_strict_string(body, "displayname");

  const pcp::types::UserID user_id(localpart, hostname_);
  const auto user = store_->registration->get_user_by_id(user_id.to_string());
  if (!user.has_value()) {
    throw pcp::api::NotFoundError("User not found");
  }

  const pcp::types::Requester requester = pcp::types::create_requester(user_id);
  profile_handler_->dispatch_set_profile_field(
      user_id,
      requester,
      std::string(pcp::api::ProfileFields::DISPLAYNAME),
      pcp::Json(displayname),
      /*by_admin=*/true);

  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
}

// --- MasUnsetDisplayNameResource ---

MasUnsetDisplayNameResource::MasUnsetDisplayNameResource(pcp::HomeServer& hs)
    : MasBaseResource(hs), profile_handler_(hs.get_profile_handler()) {
  PATTERN = {
      pcp::http::CompiledRoutePattern("^/_synapse/mas/unset_displayname$"),
  };
}

pcp::http::ServletResult MasUnsetDisplayNameResource::on_POST(
    pcp::http::SynapseRequest& request) {
  assert_request_is_from_mas(request);

  const pcp::Json body = pcp::http::parse_json_object_from_request(request);
  const std::string localpart = require_strict_string(body, "localpart");

  const pcp::types::UserID user_id(localpart, hostname_);
  const auto user = store_->registration->get_user_by_id(user_id.to_string());
  if (!user.has_value()) {
    throw pcp::api::NotFoundError("User not found");
  }

  const pcp::types::Requester requester = pcp::types::create_requester(user_id);
  profile_handler_->dispatch_set_profile_field(
      user_id,
      requester,
      std::string(pcp::api::ProfileFields::DISPLAYNAME),
      pcp::Json(""),
      /*by_admin=*/true);

  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
}

// --- MasAllowCrossSigningResetResource ---

MasAllowCrossSigningResetResource::MasAllowCrossSigningResetResource(
    pcp::HomeServer& hs)
    : MasBaseResource(hs) {
  PATTERN = {
      pcp::http::CompiledRoutePattern(
          "^/_synapse/mas/allow_cross_signing_reset$"),
  };
}

pcp::http::ServletResult MasAllowCrossSigningResetResource::on_POST(
    pcp::http::SynapseRequest& request) {
  assert_request_is_from_mas(request);

  const pcp::Json body = pcp::http::parse_json_object_from_request(request);
  const std::string localpart = require_strict_string(body, "localpart");

  const pcp::types::UserID user_id(localpart, hostname_);
  const std::string user_id_str = user_id.to_string();

  const auto user = store_->registration->get_user_by_id(user_id_str);
  if (!user.has_value()) {
    throw pcp::api::NotFoundError("User not found");
  }

  const auto timestamp =
      store_->e2e_keys->allow_master_cross_signing_key_replacement_without_uia(
          user_id_str, REPLACEMENT_PERIOD_MS);
  if (!timestamp.has_value()) {
    extra_rest_logger()->warningf(
        "User %s has no master cross-signing key", user_id_str.c_str());
  }

  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
}

// --- MasUpsertDeviceResource ---

MasUpsertDeviceResource::MasUpsertDeviceResource(pcp::HomeServer& hs)
    : MasBaseResource(hs), device_handler_(hs.get_device_handler()) {
  PATTERN = {
      pcp::http::CompiledRoutePattern("^/_synapse/mas/upsert_device$"),
  };
}

pcp::http::ServletResult MasUpsertDeviceResource::on_POST(
    pcp::http::SynapseRequest& request) {
  assert_request_is_from_mas(request);

  const pcp::Json body = pcp::http::parse_json_object_from_request(request);
  const std::string localpart = require_strict_string(body, "localpart");
  const std::string device_id = require_strict_string(body, "device_id");
  const auto display_name = optional_strict_string(body, "display_name");

  const pcp::types::UserID user_id(localpart, hostname_);
  const std::string user_id_str = user_id.to_string();

  const auto user = store_->registration->get_user_by_id(user_id_str);
  if (!user.has_value()) {
    throw pcp::api::NotFoundError("User not found");
  }

  const bool inserted =
      device_handler_->upsert_device(user_id_str, device_id, display_name);
  return std::make_pair(
      inserted ? pcp::api::HttpStatus::CREATED : pcp::api::HttpStatus::OK,
      pcp::Json::object());
}

// --- MasDeleteDeviceResource ---

MasDeleteDeviceResource::MasDeleteDeviceResource(pcp::HomeServer& hs)
    : MasBaseResource(hs), device_handler_(hs.get_device_handler()) {
  PATTERN = {
      pcp::http::CompiledRoutePattern("^/_synapse/mas/delete_device$"),
  };
}

pcp::http::ServletResult MasDeleteDeviceResource::on_POST(
    pcp::http::SynapseRequest& request) {
  assert_request_is_from_mas(request);

  const pcp::Json body = pcp::http::parse_json_object_from_request(request);
  const std::string localpart = require_strict_string(body, "localpart");
  const std::string device_id = require_strict_string(body, "device_id");

  const pcp::types::UserID user_id(localpart, hostname_);
  const std::string user_id_str = user_id.to_string();

  const auto user = store_->registration->get_user_by_id(user_id_str);
  if (!user.has_value()) {
    throw pcp::api::NotFoundError("User not found");
  }

  device_handler_->delete_devices(user_id_str, {device_id});
  return std::make_pair(pcp::api::HttpStatus::NO_CONTENT, pcp::Json::object());
}

// --- MasUpdateDeviceDisplayNameResource ---

MasUpdateDeviceDisplayNameResource::MasUpdateDeviceDisplayNameResource(
    pcp::HomeServer& hs)
    : MasBaseResource(hs), device_handler_(hs.get_device_handler()) {
  PATTERN = {
      pcp::http::CompiledRoutePattern(
          "^/_synapse/mas/update_device_display_name$"),
  };
}

pcp::http::ServletResult MasUpdateDeviceDisplayNameResource::on_POST(
    pcp::http::SynapseRequest& request) {
  assert_request_is_from_mas(request);

  const pcp::Json body = pcp::http::parse_json_object_from_request(request);
  const std::string localpart = require_strict_string(body, "localpart");
  const std::string device_id = require_strict_string(body, "device_id");
  const std::string display_name = require_strict_string(body, "display_name");

  const pcp::types::UserID user_id(localpart, hostname_);
  const std::string user_id_str = user_id.to_string();

  const auto user = store_->registration->get_user_by_id(user_id_str);
  if (!user.has_value()) {
    throw pcp::api::NotFoundError("User not found");
  }

  device_handler_->update_device(
      user_id_str, device_id, pcp::Json{{"display_name", display_name}});
  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
}

// --- MasSyncDevicesResource ---

MasSyncDevicesResource::MasSyncDevicesResource(pcp::HomeServer& hs)
    : MasBaseResource(hs), device_handler_(hs.get_device_handler()) {
  PATTERN = {
      pcp::http::CompiledRoutePattern("^/_synapse/mas/sync_devices$"),
  };
}

pcp::http::ServletResult MasSyncDevicesResource::on_POST(
    pcp::http::SynapseRequest& request) {
  assert_request_is_from_mas(request);

  const pcp::Json body = pcp::http::parse_json_object_from_request(request);
  const std::string localpart = require_strict_string(body, "localpart");
  const auto devices_opt = optional_strict_string_list(body, "devices");
  if (!devices_opt.has_value() || !body.contains("devices") ||
      !body["devices"].is_array()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Field 'devices' must be a list of strings",
        pcp::api::Codes::BAD_JSON);
  }

  const pcp::types::UserID user_id(localpart, hostname_);
  const std::string user_id_str = user_id.to_string();

  const auto user = store_->registration->get_user_by_id(user_id_str);
  if (!user.has_value()) {
    throw pcp::api::NotFoundError("User not found");
  }

  const auto current_devices = store_->devices->get_devices_by_user(user_id_str);
  std::set<std::string> current_device_ids;
  for (const auto& [dev_id, _record] : current_devices) {
    (void)_record;
    current_device_ids.insert(dev_id);
  }

  const std::set<std::string> target_device_ids(
      devices_opt->begin(), devices_opt->end());

  // Исключаем dehydrated device (MSC3814): у него нет сессии в MAS,
  // поэтому MAS не включает его в целевой список устройств.
  if (const auto dehydrated = device_handler_->get_dehydrated_device(user_id_str);
      dehydrated.has_value()) {
    current_device_ids.erase(dehydrated->first);
  }

  std::vector<std::string> to_add;
  for (const auto& dev_id : target_device_ids) {
    if (!current_device_ids.contains(dev_id)) {
      to_add.push_back(dev_id);
    }
  }

  std::vector<std::string> to_delete;
  for (const auto& dev_id : current_device_ids) {
    if (!target_device_ids.contains(dev_id)) {
      to_delete.push_back(dev_id);
    }
  }

  if (!to_add.empty() && !to_delete.empty()) {
    extra_rest_logger()->infof(
        "Syncing %zu devices for user %s will add %zu devices and delete %zu devices",
        target_device_ids.size(),
        user_id_str.c_str(),
        to_add.size(),
        to_delete.size());
  } else if (!to_add.empty()) {
    extra_rest_logger()->infof(
        "Syncing %zu devices for user %s will add %zu devices",
        target_device_ids.size(),
        user_id_str.c_str(),
        to_add.size());
  } else if (!to_delete.empty()) {
    extra_rest_logger()->infof(
        "Syncing %zu devices for user %s will delete %zu devices",
        target_device_ids.size(),
        user_id_str.c_str(),
        to_delete.size());
  }

  if (!to_delete.empty()) {
    device_handler_->delete_devices(user_id_str, to_delete);
  }

  for (const auto& dev_id : to_add) {
    (void)device_handler_->upsert_device(user_id_str, dev_id);
  }

  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
}

// ============================================================================
// Регистрация всех дополнительных сервлетов Synapse
// ============================================================================

void register_extra_servlets(pcp::HomeServer& hs,
                             pcp::http::HttpServer& http_server) {
  const auto& cfg = hs.get_config();

  // Well-known (/.well-known/matrix/{client,server,support})
  std::make_shared<ClientWellKnownResource>(hs)->register_servlet(http_server);
  std::make_shared<ServerWellKnownResource>(hs)->register_servlet(http_server);
  std::make_shared<SupportWellKnownResource>(hs)->register_servlet(http_server);

  // Health и Prometheus metrics
  std::make_shared<HealthResource>()->register_servlet(http_server);
  std::make_shared<MetricsServlet>(hs)->register_servlet(http_server);

  // Consent (/_matrix/consent) — регистрируется при настроенной политике конфиденциальности.
  if (cfg.consent.user_consent_version.has_value() &&
      cfg.consent.user_consent_template_dir.has_value() &&
      cfg.key.form_secret.has_value()) {
    std::make_shared<ConsentResource>(hs)->register_servlet(http_server);
  }

  // /_synapse/client/* — базовые и SSO-эндпоинты
  std::make_shared<MediaUploadLimitExceededResource>(hs)->register_servlet(
      http_server);
  std::make_shared<UnsubscribeResource>(hs)->register_servlet(http_server);
  std::make_shared<PickIdpResource>(hs)->register_servlet(http_server);
  std::make_shared<AvailabilityCheckResource>(hs)->register_servlet(
      http_server);
  std::make_shared<AccountDetailsResource>(hs)->register_servlet(http_server);
  std::make_shared<NewUserConsentResource>(hs)->register_servlet(http_server);
  std::make_shared<SsoRegisterResource>(hs)->register_servlet(http_server);

  if (cfg.federation.federation_whitelist_endpoint_enabled) {
    std::make_shared<FederationWhitelistResource>(hs)->register_servlet(
        http_server);
  }

  if (cfg.email.can_verify_email) {
    std::make_shared<PasswordResetSubmitTokenResource>(hs)->register_servlet(
        http_server);
  }

  if (cfg.oidc.oidc_enabled()) {
    std::make_shared<OIDCCallbackResource>(hs)->register_servlet(http_server);
    std::make_shared<OIDCBackchannelLogoutResource>(hs)->register_servlet(
        http_server);
  }

  if (cfg.saml2.saml2_enabled) {
    std::make_shared<SAML2MetadataResource>(hs)->register_servlet(http_server);
    std::make_shared<SAML2ResponseResource>(hs)->register_servlet(http_server);
  }

  if (cfg.cas.cas_enabled) {
    std::make_shared<CasTicketResource>(hs)->register_servlet(http_server);
  }

  // MSC4108 Rendezvous
  if (cfg.experimental.msc4108_delegation_endpoint.has_value() &&
      !cfg.experimental.msc4108_delegation_endpoint->empty()) {
    std::make_shared<MSC4108DelegationRendezvousServlet>(hs)->register_servlet(
        http_server);
  } else if (cfg.experimental.msc4108_enabled) {
    auto rendezvous_handler = std::make_shared<MSC4108RendezvousHandler>(
        hs,
        static_cast<std::size_t>(
            std::max<std::int64_t>(1, cfg.experimental.msc4108_session_capacity)),
        MSC4108RendezvousHandler::DEFAULT_MAX_CONTENT_LENGTH,
        MSC4108RendezvousHandler::DEFAULT_EVICTION_INTERVAL_MS,
        cfg.experimental.msc4108_session_ttl_ms);
    std::make_shared<MSC4108RendezvousServlet>(hs, rendezvous_handler)
        ->register_servlet(http_server);
    std::make_shared<MSC4108RendezvousSessionResource>(hs, rendezvous_handler)
        ->register_servlet(http_server);
  }

  // Matrix Authentication Service (/_synapse/mas/*)
  if (cfg.mas.enabled) {
    std::make_shared<MasQueryUserResource>(hs)->register_servlet(http_server);
    std::make_shared<MasProvisionUserResource>(hs)->register_servlet(
        http_server);
    std::make_shared<MasIsLocalpartAvailableResource>(hs)->register_servlet(
        http_server);
    std::make_shared<MasDeleteUserResource>(hs)->register_servlet(http_server);
    std::make_shared<MasReactivateUserResource>(hs)->register_servlet(
        http_server);
    std::make_shared<MasSetDisplayNameResource>(hs)->register_servlet(
        http_server);
    std::make_shared<MasUnsetDisplayNameResource>(hs)->register_servlet(
        http_server);
    std::make_shared<MasAllowCrossSigningResetResource>(hs)->register_servlet(
        http_server);
    std::make_shared<MasUpsertDeviceResource>(hs)->register_servlet(
        http_server);
    std::make_shared<MasDeleteDeviceResource>(hs)->register_servlet(
        http_server);
    std::make_shared<MasUpdateDeviceDisplayNameResource>(hs)->register_servlet(
        http_server);
    std::make_shared<MasSyncDevicesResource>(hs)->register_servlet(http_server);
  }
}

void register_extra_servlets(pcp::HomeServer& hs,
                             pcp::http::JsonResource& http_server) {
  register_extra_servlets(hs, static_cast<pcp::http::HttpServer&>(http_server));
}

}  // namespace pcp::rest
