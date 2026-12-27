// Реализация обработчика единого входа (SSO) PCP Server.
// Перевод synapse/handlers/sso.py (1340 строк) и вспомогательных методов SSO
// из synapse/handlers/auth.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/handlers/sso.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/storage/databases/main/deviceinbox.hpp"
#include "pcp/storage/databases/main/devices.hpp"
#include "pcp/storage/databases/main/media_repository.hpp"
#include "pcp/storage/databases/main/profile_filtering_tags.hpp"
#include "pcp/storage/databases/main/registration.hpp"
#include "pcp/util/hash.hpp"
#include "pcp/util/runtime_helpers.hpp"
#include "pcp/util/stringutils.hpp"
#include "pcp/util/threepids.hpp"

#include <algorithm>
#include <cctype>
#include <sstream>

namespace pcp::handlers {

namespace {

std::shared_ptr<pcp::logging::Logger> sso_logger() {
  return pcp::logging::get_logger("synapse.handlers.sso");
}

// Удаляет начальные и конечные ASCII-пробелы/табуляции.
std::string_view trim_ascii_ws(std::string_view s) noexcept {
  while (!s.empty() &&
         (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n')) {
    s.remove_prefix(1);
  }
  while (!s.empty() &&
         (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
    s.remove_suffix(1);
  }
  return s;
}

// Приводит ASCII-строку к нижнему регистру.
std::string to_lower_ascii(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (const unsigned char c : s) {
    out.push_back(static_cast<char>(std::tolower(c)));
  }
  return out;
}

// Проверяет, начинается ли строка с префикса без учёта регистра ASCII.
bool starts_with_icase(std::string_view s, std::string_view prefix) noexcept {
  if (s.size() < prefix.size()) {
    return false;
  }
  for (std::size_t i = 0; i < prefix.size(); ++i) {
    if (std::tolower(static_cast<unsigned char>(s[i])) !=
        std::tolower(static_cast<unsigned char>(prefix[i]))) {
      return false;
    }
  }
  return true;
}

// Возвращает public_baseurl без дублирования завершающего '/' при конкатенации с путём, начинающимся на '/'.
std::string join_baseurl_and_path(std::string_view baseurl, std::string_view path) {
  std::string base(baseurl);
  while (!base.empty() && base.back() == '/') {
    base.pop_back();
  }
  if (!path.empty() && path.front() != '/') {
    base.push_back('/');
  }
  base.append(path);
  return base;
}

// Извлекает базовый MIME-тип до первой точки с запятой (например, "image/png; charset=utf-8" -> "image/png").
std::string extract_mime_essence(std::string_view content_type) {
  const auto semi = content_type.find(';');
  const std::string_view essence =
      semi == std::string_view::npos ? content_type : content_type.substr(0, semi);
  return to_lower_ascii(trim_ascii_ws(essence));
}

// Встроенный резервный HTML-шаблон выбора имени пользователя (если пользовательский шаблон не загружен).
std::string build_fallback_username_picker_html(
    const std::string& server_name,
    const std::string& idp_name,
    const UsernameMappingSession& session,
    const std::optional<std::string>& error) {
  std::ostringstream oss;
  oss << "<!DOCTYPE html>\n"
      << "<html lang=\"en\">\n"
      << "<head><meta charset=\"utf-8\"><title>Choose your username - "
      << pcp::http::html_escape(server_name) << "</title></head>\n"
      << "<body>\n"
      << "<h1>Complete your registration on " << pcp::http::html_escape(server_name) << "</h1>\n"
      << "<p>Signed in via " << pcp::http::html_escape(idp_name) << ".</p>\n";
  if (error.has_value() && !error->empty()) {
    oss << "<p class=\"error\">" << pcp::http::html_escape(*error) << "</p>\n";
  }
  oss << "<form method=\"post\">\n"
      << "  <label for=\"username\">Username:</label>\n"
      << "  <input id=\"username\" name=\"username\" type=\"text\" value=\""
      << pcp::http::html_escape(session.suggested_localpart.value_or(""))
      << "\" required>\n";
  if (session.require_terms_acceptance && !session.terms_accepted) {
    oss << "  <label><input type=\"checkbox\" name=\"accept_terms\" value=\"true\" required> "
        << "I accept the terms and conditions</label>\n";
  }
  oss << "  <button type=\"submit\">Continue</button>\n"
      << "</form>\n"
      << "</body>\n"
      << "</html>\n";
  return oss.str();
}

// Безопасный рендер LoadedTemplate с резервным HTML, если шаблон пуст.
std::string render_template_or_fallback(
    const pcp::config::LoadedTemplate& tmpl,
    const pcp::Json& context,
    const std::function<std::string()>& fallback_fn) {
  if (!tmpl.source.empty()) {
    return tmpl.render(context);
  }
  return fallback_fn();
}

}  // namespace

// ============================================================================
// Метрики Prometheus SSO
// ============================================================================

pcp::metrics::Counter& sso_registration_counter() {
  static pcp::metrics::Counter counter(
      "synapse_handlers_sso_registrations",
      "Number of user registrations completed via SSO auth providers",
      {"auth_provider"});
  return counter;
}

pcp::metrics::Counter& sso_login_counter() {
  static pcp::metrics::Counter counter(
      "synapse_handlers_sso_logins",
      "Number of user logins completed via SSO auth providers",
      {"auth_provider"});
  return counter;
}

void init_counters_for_auth_provider(const std::string& auth_provider_id) {
  // Инициализация временных рядов с нулевым значением для детерминированного экспорта Prometheus.
  (void)sso_registration_counter().labels(pcp::metrics::LabelValues{auth_provider_id});
  (void)sso_login_counter().labels(pcp::metrics::LabelValues{auth_provider_id});
}

// ============================================================================
// Вспомогательные функции Cookie, URL и проверки атрибутов
// ============================================================================

std::map<std::string, std::string> parse_request_cookies(
    const pcp::http::SynapseRequest& request) {
  std::map<std::string, std::string> cookies;
  const auto cookie_headers = request.get_raw_headers("Cookie");
  for (const auto& header_val : cookie_headers) {
    std::size_t pos = 0;
    while (pos < header_val.size()) {
      const auto semi = header_val.find(';', pos);
      const std::string_view part =
          semi == std::string::npos
              ? std::string_view(header_val).substr(pos)
              : std::string_view(header_val).substr(pos, semi - pos);
      const auto eq = part.find('=');
      if (eq != std::string_view::npos) {
        const std::string_view key = trim_ascii_ws(part.substr(0, eq));
        std::string_view val = trim_ascii_ws(part.substr(eq + 1));
        // RFC 6265 §4.1.1: допускаются обрамляющие двойные кавычки.
        if (val.size() >= 2 && val.front() == '"' && val.back() == '"') {
          val.remove_prefix(1);
          val.remove_suffix(1);
        }
        if (!key.empty()) {
          cookies[std::string(key)] = std::string(val);
        }
      }
      if (semi == std::string::npos) {
        break;
      }
      pos = semi + 1;
    }
  }
  return cookies;
}

std::optional<std::string> get_request_cookie(
    const pcp::http::SynapseRequest& request,
    std::string_view cookie_name) {
  const auto cookies = parse_request_cookies(request);
  const auto it = cookies.find(std::string(cookie_name));
  if (it == cookies.end()) {
    return std::nullopt;
  }
  return it->second;
}

void add_response_cookie(
    pcp::http::SynapseRequest& request,
    std::string_view name,
    std::string_view value,
    const CookieOptions& options) {
  std::ostringstream oss;
  oss << name << '=' << value;
  if (!options.path.empty()) {
    oss << "; Path=" << options.path;
  }
  if (options.domain.has_value() && !options.domain->empty()) {
    oss << "; Domain=" << *options.domain;
  }
  if (options.max_age_sec.has_value()) {
    oss << "; Max-Age=" << *options.max_age_sec;
  }
  if (options.expires.has_value() && !options.expires->empty()) {
    oss << "; Expires=" << *options.expires;
  }
  if (options.secure) {
    oss << "; Secure";
  }
  if (options.http_only) {
    oss << "; HttpOnly";
  }
  if (options.same_site.has_value() && !options.same_site->empty()) {
    oss << "; SameSite=" << *options.same_site;
  }
  const std::string cookie_header = oss.str();
  request.response.cookies.push_back(cookie_header);
  request.add_response_header("Set-Cookie", cookie_header);
}

void delete_response_cookie(
    pcp::http::SynapseRequest& request,
    std::string_view name,
    std::string_view path,
    bool secure,
    const std::optional<std::string>& same_site) {
  CookieOptions opts;
  opts.path = std::string(path);
  opts.max_age_sec = 0;
  opts.expires = "Thu, 01 Jan 1970 00:00:00 GMT";
  opts.secure = secure;
  opts.http_only = true;
  opts.same_site = same_site;
  add_response_cookie(request, name, "", opts);
}

std::optional<std::string> get_username_mapping_session_cookie_from_request(
    const pcp::http::SynapseRequest& request) {
  return get_request_cookie(request, USERNAME_MAPPING_SESSION_COOKIE_NAME);
}

std::string add_query_param_to_url(
    std::string_view url,
    std::string_view key,
    std::string_view value) {
  // Сохраняем фрагмент (#...), если он присутствует в URL.
  std::string_view base_and_query = url;
  std::string_view fragment;
  const auto hash_pos = url.find('#');
  if (hash_pos != std::string_view::npos) {
    base_and_query = url.substr(0, hash_pos);
    fragment = url.substr(hash_pos);
  }

  const std::string encoded_pair = pcp::api::url_encode_query(
      {{std::string(key), std::string(value)}});

  std::string result(base_and_query);
  const auto q_pos = base_and_query.find('?');
  if (q_pos == std::string_view::npos) {
    result.push_back('?');
  } else if (!base_and_query.empty() &&
             base_and_query.back() != '?' &&
             base_and_query.back() != '&') {
    result.push_back('&');
  }
  result.append(encoded_pair);
  result.append(fragment);
  return result;
}

bool is_allowed_sso_client_redirect_url(
    std::string_view redirect_url,
    const std::vector<std::string>& whitelist) {
  if (whitelist.empty()) {
    return false;
  }

  pcp::http::ParsedUri parsed_redirect;
  try {
    parsed_redirect = pcp::http::parse_uri(redirect_url);
  } catch (const std::exception&) {
    return false;
  }

  const std::string redirect_scheme = to_lower_ascii(parsed_redirect.scheme);
  const std::string redirect_netloc = to_lower_ascii(parsed_redirect.netloc);

  for (const auto& entry : whitelist) {
    pcp::http::ParsedUri parsed_allowed;
    try {
      parsed_allowed = pcp::http::parse_uri(entry);
    } catch (const std::exception&) {
      continue;
    }

    // В Synapse сравниваются схема и netloc (плюс префикс пути, если задан в белом списке).
    if (to_lower_ascii(parsed_allowed.scheme) != redirect_scheme) {
      continue;
    }
    if (to_lower_ascii(parsed_allowed.netloc) != redirect_netloc) {
      continue;
    }
    if (!parsed_allowed.path.empty() && parsed_allowed.path != "/") {
      if (parsed_redirect.path.size() < parsed_allowed.path.size() ||
          parsed_redirect.path.compare(
              0, parsed_allowed.path.size(), parsed_allowed.path) != 0) {
        continue;
      }
    }
    return true;
  }

  return false;
}

bool check_required_attributes(
    const std::vector<pcp::config::SsoAttributeRequirement>& requirements,
    const std::map<std::string, std::vector<std::string>>& attributes) {
  for (const auto& req : requirements) {
    const auto it = attributes.find(req.attribute);
    if (it == attributes.end()) {
      return false;
    }
    if (!req.matches(it->second)) {
      return false;
    }
  }
  return true;
}

// ============================================================================
// Сериализация моделей SSO
// ============================================================================

pcp::Json UserAttributes::to_json() const {
  pcp::Json j = pcp::Json::object();
  if (localpart.has_value()) {
    j["localpart"] = *localpart;
  } else {
    j["localpart"] = nullptr;
  }
  if (display_name.has_value()) {
    j["display_name"] = *display_name;
  } else {
    j["display_name"] = nullptr;
  }
  j["emails"] = emails;
  if (picture.has_value()) {
    j["picture"] = *picture;
  } else {
    j["picture"] = nullptr;
  }
  j["extra_attributes"] = extra_attributes;
  j["confirm_localpart"] = confirm_localpart;
  return j;
}

pcp::Json UsernameMappingSession::to_json() const {
  pcp::Json j = pcp::Json::object();
  j["session_id"] = session_id;
  j["auth_provider_id"] = auth_provider_id;
  j["remote_user_id"] = remote_user_id;
  if (auth_provider_session_id.has_value()) {
    j["auth_provider_session_id"] = *auth_provider_session_id;
  }
  j["client_redirect_url"] = client_redirect_url;
  j["user_attributes"] = user_attributes.to_json();
  if (suggested_localpart.has_value()) {
    j["suggested_localpart"] = *suggested_localpart;
  }
  j["require_terms_acceptance"] = require_terms_acceptance;
  j["terms_accepted"] = terms_accepted;
  j["created_ts_ms"] = created_ts_ms;
  j["expires_ts_ms"] = expires_ts_ms;
  return j;
}

pcp::Json SsoIdentityProvider::to_login_flow_idp_json() const {
  pcp::Json j = {
      {"id", idp_id()},
      {"name", idp_name()},
  };
  if (const auto icon = idp_icon(); icon.has_value() && !icon->empty()) {
    j["icon"] = *icon;
  }
  if (const auto brand = idp_brand(); brand.has_value() && !brand->empty()) {
    j["brand"] = *brand;
  }
  return j;
}

// ============================================================================
// SsoHandler — конструктор, деструктор и управление IdP
// ============================================================================

SsoHandler::SsoHandler(SsoHandlerDependencies deps)
    : deps_(std::move(deps)),
      sso_linearizer_("sso_user_registration", deps_.clock),
      alive_flag_(std::make_shared<std::atomic<bool>>(true)) {
  if (deps_.config == nullptr) {
    throw SsoSetupError("SsoHandler requires non-null HomeServerConfig");
  }
  if (deps_.clock == nullptr) {
    throw SsoSetupError("SsoHandler requires non-null Clock");
  }

  server_name_ = deps_.config->server.server_name;
  public_baseurl_ = deps_.config->server.public_baseurl;
  public_baseurl_is_https_ = starts_with_icase(public_baseurl_, "https://");

  if (deps_.start_background_tasks && !deps_.clock->is_shutdown()) {
    std::weak_ptr<std::atomic<bool>> weak_alive = alive_flag_;
    expire_loop_ = deps_.clock->looping_call(
        [this, weak_alive]() {
          const auto alive = weak_alive.lock();
          if (!alive || !alive->load(std::memory_order_acquire)) {
            return;
          }
          expire_sessions();
        },
        SSO_SESSION_EXPIRE_INTERVAL_SEC);
  }
}

SsoHandler::~SsoHandler() {
  shutdown();
}

void SsoHandler::shutdown() {
  if (alive_flag_) {
    alive_flag_->store(false, std::memory_order_release);
  }
  if (expire_loop_) {
    expire_loop_->stop();
    expire_loop_.reset();
  }
}

void SsoHandler::register_identity_provider(
    std::shared_ptr<SsoIdentityProvider> idp) {
  if (!idp) {
    throw SsoSetupError("Cannot register null SsoIdentityProvider");
  }
  const std::string id = idp->idp_id();
  if (id.empty()) {
    throw SsoSetupError("SsoIdentityProvider idp_id must not be empty");
  }

  {
    std::lock_guard<std::mutex> lock(idps_mutex_);
    if (identity_providers_.contains(id)) {
      throw SsoSetupError("Duplicate SSO identity provider id: " + id);
    }
    identity_providers_.emplace(id, std::move(idp));
  }

  init_counters_for_auth_provider(id);
}

std::map<std::string, std::shared_ptr<SsoIdentityProvider>>
SsoHandler::get_identity_providers() const {
  std::lock_guard<std::mutex> lock(idps_mutex_);
  return identity_providers_;
}

std::shared_ptr<SsoIdentityProvider> SsoHandler::find_identity_provider(
    const std::string& idp_id) const {
  std::lock_guard<std::mutex> lock(idps_mutex_);
  const auto it = identity_providers_.find(idp_id);
  if (it == identity_providers_.end()) {
    return nullptr;
  }
  return it->second;
}

std::shared_ptr<SsoIdentityProvider> SsoHandler::get_identity_provider(
    const std::string& idp_id) const {
  auto idp = find_identity_provider(idp_id);
  if (!idp) {
    throw pcp::api::NotFoundError("Unknown identity provider: " + idp_id);
  }
  return idp;
}

pcp::Json SsoHandler::get_login_flow_identity_providers() const {
  pcp::Json result = pcp::Json::array();
  const auto idps = get_identity_providers();
  for (const auto& [id, idp] : idps) {
    (void)id;
    result.push_back(idp->to_login_flow_idp_json());
  }
  return result;
}

// ============================================================================
// Перенаправление входа и рендеринг HTML-шаблонов SSO
// ============================================================================

void SsoHandler::handle_sso_login_redirect(
    pcp::http::SynapseRequest& request,
    const std::optional<std::string>& idp_id,
    const std::string& client_redirect_url,
    const std::optional<std::string>& action) {
  const auto idps = get_identity_providers();
  if (idps.empty()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "SSO is not configured on this homeserver",
        pcp::api::Codes::UNRECOGNIZED);
  }

  std::shared_ptr<SsoIdentityProvider> selected_idp;
  if (idp_id.has_value() && !idp_id->empty()) {
    const auto it = idps.find(*idp_id);
    if (it == idps.end()) {
      throw pcp::api::NotFoundError("Unknown identity provider: " + *idp_id);
    }
    selected_idp = it->second;
  } else if (idps.size() == 1) {
    selected_idp = idps.begin()->second;
  } else {
    // Настроено несколько провайдеров IdP — показываем страницу выбора.
    render_idp_picker(request, client_redirect_url, action);
    return;
  }

  const std::string target_url = selected_idp->handle_redirect_request(
      request, client_redirect_url, std::nullopt);
  pcp::http::respond_with_redirect(request, target_url);
}

void SsoHandler::render_idp_picker(
    pcp::http::SynapseRequest& request,
    const std::string& client_redirect_url,
    const std::optional<std::string>& action) {
  const auto idps = get_identity_providers();
  pcp::api::LoginSSORedirectURIBuilder uri_builder(public_baseurl_);

  pcp::Json idp_list = pcp::Json::array();
  for (const auto& [id, idp] : idps) {
    std::string redirect_uri =
        uri_builder.build_login_sso_redirect_uri(id, client_redirect_url);
    if (action.has_value() && !action->empty()) {
      redirect_uri = add_query_param_to_url(redirect_uri, "action", *action);
    }
    pcp::Json entry = idp->to_login_flow_idp_json();
    entry["redirect_url"] = redirect_uri;
    idp_list.push_back(std::move(entry));
  }

  pcp::Json context = {
      {"server_name", server_name_},
      {"redirect_url", client_redirect_url},
      {"idps", std::move(idp_list)},
  };
  if (action.has_value()) {
    context["action"] = *action;
  }

  const std::string html = render_template_or_fallback(
      deps_.config->sso.sso_login_idp_picker_template,
      context,
      [&]() {
        std::ostringstream oss;
        oss << "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
            << "<title>Sign in to " << pcp::http::html_escape(server_name_)
            << "</title></head><body>\n<h1>Choose an identity provider</h1>\n<ul>\n";
        for (const auto& entry : context["idps"]) {
          oss << "<li><a href=\""
              << pcp::http::html_escape(entry.value("redirect_url", ""))
              << "\">"
              << pcp::http::html_escape(entry.value("name", entry.value("id", "")))
              << "</a></li>\n";
        }
        oss << "</ul>\n</body></html>\n";
        return oss.str();
      });

  pcp::http::respond_with_html(request, pcp::api::HttpStatus::OK, html);
}

void SsoHandler::render_auth_confirmation(
    pcp::http::SynapseRequest& request,
    const std::string& session_id,
    const std::optional<std::string>& idp_id) {
  if (!deps_.store || !deps_.store->ui_auth) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
        "UI auth store is not available");
  }

  pcp::storage::main::UIAuthSessionData session;
  try {
    session = deps_.store->ui_auth->get_ui_auth_session(session_id);
  } catch (const pcp::api::StoreError&) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Unknown session ID",
        pcp::api::Codes::INVALID_PARAM);
  }

  const auto idps = get_identity_providers();
  if (idps.empty()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "SSO is not configured on this homeserver",
        pcp::api::Codes::UNRECOGNIZED);
  }

  std::shared_ptr<SsoIdentityProvider> selected_idp;
  if (idp_id.has_value() && !idp_id->empty()) {
    const auto it = idps.find(*idp_id);
    if (it == idps.end()) {
      throw pcp::api::NotFoundError("Unknown identity provider: " + *idp_id);
    }
    selected_idp = it->second;
  } else {
    // Если IdP не указан явно, пробуем подобрать провайдер по external_ids пользователя.
    const pcp::Json req_user_json = deps_.store->ui_auth->get_ui_auth_session_data(
        session_id, std::string(UI_AUTH_REQUEST_USER_ID_KEY), nullptr);
    if (req_user_json.is_string() && deps_.store->registration) {
      const auto ext_ids = deps_.store->registration->get_external_ids_by_user(
          req_user_json.get<std::string>());
      for (const auto& [provider_id, ext_id] : ext_ids) {
        (void)ext_id;
        const auto it = idps.find(provider_id);
        if (it != idps.end()) {
          selected_idp = it->second;
          break;
        }
      }
    }
    if (!selected_idp) {
      selected_idp = idps.begin()->second;
    }
  }

  const std::string redirect_url = selected_idp->handle_redirect_request(
      request, std::nullopt, session_id);

  pcp::Json context = {
      {"description", session.description},
      {"redirect_url", redirect_url},
      {"server_name", server_name_},
      {"idp", selected_idp->to_login_flow_idp_json()},
  };

  const std::string html = render_template_or_fallback(
      deps_.config->sso.sso_auth_confirm_template,
      context,
      [&]() {
        std::ostringstream oss;
        oss << "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
            << "<title>Confirm authentication</title></head><body>\n"
            << "<h1>Confirm your identity</h1>\n"
            << "<p>To " << pcp::http::html_escape(session.description)
            << ", please re-authenticate with "
            << pcp::http::html_escape(selected_idp->idp_name()) << ".</p>\n"
            << "<p><a href=\"" << pcp::http::html_escape(redirect_url)
            << "\">Continue</a></p>\n</body></html>\n";
        return oss.str();
      });

  pcp::http::respond_with_html(request, pcp::api::HttpStatus::OK, html);
}

bool SsoHandler::render_redirect_confirmation(
    pcp::http::SynapseRequest& request,
    const std::string& redirect_url,
    const std::string& login_token) {
  const std::string redirect_url_with_token =
      add_query_param_to_url(redirect_url, "loginToken", login_token);

  // Если клиентский URL в белом списке — перенаправляем без промежуточной страницы.
  if (is_allowed_sso_client_redirect_url(
          redirect_url, deps_.config->sso.sso_client_whitelist)) {
    pcp::http::respond_with_redirect(request, redirect_url_with_token);
    return false;
  }

  // Формируем безопасный отображаемый URL (схема + хост) без query/token.
  std::string display_url = redirect_url;
  try {
    const auto parsed = pcp::http::parse_uri(redirect_url);
    if (!parsed.scheme.empty() && !parsed.netloc.empty()) {
      display_url = parsed.scheme + "://" + parsed.netloc;
    }
  } catch (const std::exception&) {
    // Оставляем исходную строку (она будет HTML-экранирована при рендеринге).
  }

  pcp::Json context = {
      {"display_url", display_url},
      {"redirect_url", redirect_url_with_token},
      {"server_name", server_name_},
  };

  const std::string html = render_template_or_fallback(
      deps_.config->sso.sso_redirect_confirm_template,
      context,
      [&]() {
        std::ostringstream oss;
        oss << "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
            << "<title>Continue to your client</title></head><body>\n"
            << "<h1>Sign in to " << pcp::http::html_escape(display_url) << "</h1>\n"
            << "<p>You have authenticated with " << pcp::http::html_escape(server_name_)
            << ". Continue to your client:</p>\n"
            << "<p><a href=\"" << pcp::http::html_escape(redirect_url_with_token)
            << "\">Continue to " << pcp::http::html_escape(display_url)
            << "</a></p>\n</body></html>\n";
        return oss.str();
      });

  pcp::http::respond_with_html(request, pcp::api::HttpStatus::OK, html);
  return true;
}

void SsoHandler::render_username_picker(
    pcp::http::SynapseRequest& request,
    const UsernameMappingSession& session,
    const std::optional<std::string>& error,
    int status_code) {
  std::string idp_name = session.auth_provider_id;
  if (const auto idp = find_identity_provider(session.auth_provider_id)) {
    idp_name = idp->idp_name();
  }

  const std::string html =
      build_fallback_username_picker_html(server_name_, idp_name, session, error);
  pcp::http::respond_with_html(request, status_code, html);
}

void SsoHandler::render_error(
    pcp::http::SynapseRequest& request,
    const std::string& error,
    const std::optional<std::string>& error_description,
    int status_code) {
  pcp::Json context = {
      {"error", error},
      {"error_description", error_description.value_or("")},
      {"server_name", server_name_},
  };

  const std::string html = render_template_or_fallback(
      deps_.config->sso.sso_error_template,
      context,
      [&]() {
        std::ostringstream oss;
        oss << "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
            << "<title>SSO Error</title></head><body>\n"
            << "<h1>Authentication Error: " << pcp::http::html_escape(error) << "</h1>\n";
        if (error_description.has_value() && !error_description->empty()) {
          oss << "<p>" << pcp::http::html_escape(*error_description) << "</p>\n";
        }
        oss << "</body></html>\n";
        return oss.str();
      });

  pcp::http::respond_with_html(request, status_code, html);
}

void SsoHandler::render_account_deactivated(pcp::http::SynapseRequest& request) {
  const std::string& html = deps_.config->sso.sso_account_deactivated_template;
  if (!html.empty()) {
    pcp::http::respond_with_html(request, pcp::api::HttpStatus::FORBIDDEN, html);
    return;
  }
  pcp::http::respond_with_html(
      request,
      pcp::api::HttpStatus::FORBIDDEN,
      "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
      "<title>Account deactivated</title></head><body>"
      "<h1>Your account has been deactivated</h1></body></html>\n");
}

void SsoHandler::render_auth_success(pcp::http::SynapseRequest& request) {
  const std::string& html = deps_.config->sso.sso_auth_success_template;
  if (!html.empty()) {
    pcp::http::respond_with_html(request, pcp::api::HttpStatus::OK, html);
    return;
  }
  pcp::http::respond_with_html(
      request,
      pcp::api::HttpStatus::OK,
      "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
      "<title>Authentication successful</title></head><body>"
      "<h1>Authentication successful</h1>"
      "<p>You may now close this window and return to your client.</p></body></html>\n");
}

void SsoHandler::render_auth_bad_user(
    pcp::http::SynapseRequest& request,
    const std::string& expected_user_id,
    const std::string& actual_user_id) {
  pcp::Json context = {
      {"expected_user_id", expected_user_id},
      {"actual_user_id", actual_user_id},
      {"server_name", server_name_},
  };
  const std::string html = render_template_or_fallback(
      deps_.config->sso.sso_auth_bad_user_template,
      context,
      [&]() {
        std::ostringstream oss;
        oss << "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
            << "<title>Authentication failed</title></head><body>\n"
            << "<h1>Wrong user authenticated</h1>\n"
            << "<p>Expected " << pcp::http::html_escape(expected_user_id)
            << ", but authenticated as " << pcp::http::html_escape(actual_user_id)
            << ".</p>\n</body></html>\n";
        return oss.str();
      });
  pcp::http::respond_with_html(request, pcp::api::HttpStatus::FORBIDDEN, html);
}

// ============================================================================
// Основные потоки завершения SSO: handle_sso_callback, login и UIA
// ============================================================================

std::optional<SsoLoginCompletionResult> SsoHandler::handle_sso_callback(
    pcp::http::SynapseRequest& request,
    const std::string& auth_provider_id,
    const std::string& remote_user_id,
    const std::optional<std::string>& client_redirect_url,
    const std::optional<std::string>& ui_auth_session_id,
    const UserAttributesFactory& user_attributes_fn,
    bool enable_registration,
    const std::optional<std::string>& auth_provider_session_id,
    const GrandfatherUserFn& grandfather_user_fn) {
  if (ui_auth_session_id.has_value() && !ui_auth_session_id->empty()) {
    (void)complete_sso_ui_auth_request(
        request,
        auth_provider_id,
        remote_user_id,
        *ui_auth_session_id,
        grandfather_user_fn);
    return std::nullopt;
  }

  if (!client_redirect_url.has_value() || client_redirect_url->empty()) {
    render_error(
        request,
        "missing_redirect_url",
        "Neither client_redirect_url nor ui_auth_session_id was provided",
        pcp::api::HttpStatus::BAD_REQUEST);
    return std::nullopt;
  }

  return complete_sso_login_request(
      request,
      auth_provider_id,
      remote_user_id,
      *client_redirect_url,
      user_attributes_fn,
      enable_registration,
      auth_provider_session_id,
      grandfather_user_fn);
}

std::optional<SsoLoginCompletionResult> SsoHandler::complete_sso_login_request(
    pcp::http::SynapseRequest& request,
    const std::string& auth_provider_id,
    const std::string& remote_user_id,
    const std::string& client_redirect_url,
    const UserAttributesFactory& user_attributes_fn,
    bool enable_registration,
    const std::optional<std::string>& auth_provider_session_id,
    const GrandfatherUserFn& grandfather_user_fn) {
  if (!deps_.store || !deps_.store->registration) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
        "Registration store is not available");
  }

  // Сериализуем конкурентные попытки входа одного внешнего пользователя через один IdP.
  const std::string linearizer_key = auth_provider_id + ":" + remote_user_id;
  auto lock_guard = sso_linearizer_.queue(linearizer_key);

  std::optional<std::string> previously_registered_user_id =
      deps_.store->registration->get_user_by_external_id(
          auth_provider_id, remote_user_id);

  // Попытка привязки ранее существовавшей учётной записи (grandfathering / allow_existing_users).
  if (!previously_registered_user_id.has_value() && grandfather_user_fn) {
    try {
      const auto grandfathered = grandfather_user_fn();
      if (grandfathered.has_value() && !grandfathered->empty()) {
        const auto existing_canonical = check_user_exists(*grandfathered);
        if (existing_canonical.has_value()) {
          sso_logger()->infof(
              "Grandfathering existing user %s for SSO provider %s (remote_user_id=%s)",
              existing_canonical->c_str(),
              auth_provider_id.c_str(),
              remote_user_id.c_str());
          deps_.store->registration->record_user_external_id(
              auth_provider_id, remote_user_id, *existing_canonical);
          previously_registered_user_id = *existing_canonical;
        }
      }
    } catch (const MappingException& e) {
      sso_logger()->warningf(
          "Grandfathering mapping failed for provider %s: %s",
          auth_provider_id.c_str(),
          e.what());
    }
  }

  // Вычисляем атрибуты пользователя из IdP (для обновления профиля или новой регистрации).
  UserAttributes initial_attrs;
  bool have_initial_attrs = false;
  if (user_attributes_fn &&
      (!previously_registered_user_id.has_value() ||
       deps_.config->sso.sso_update_profile_information)) {
    try {
      initial_attrs = user_attributes_fn(0);
      have_initial_attrs = true;
    } catch (const MappingException& e) {
      sso_logger()->warningf(
          "Could not map user attributes for provider %s: %s",
          auth_provider_id.c_str(),
          e.what());
      render_error(
          request,
          "mapping",
          e.what(),
          pcp::api::HttpStatus::INTERNAL_SERVER_ERROR);
      return std::nullopt;
    }
  }

  // --- Ветка существующего пользователя ---
  if (previously_registered_user_id.has_value()) {
    const std::string& user_id = *previously_registered_user_id;

    // Проверка деактивации учётной записи.
    if (deps_.store->registration->get_user_deactivated_status(user_id)) {
      sso_logger()->infof(
          "SSO login rejected for deactivated user %s via %s",
          user_id.c_str(),
          auth_provider_id.c_str());
      render_account_deactivated(request);
      return std::nullopt;
    }

    // Проверка блокировки по лимитам MAU или отключению сервера.
    if (deps_.auth_blocking != nullptr) {
      try {
        deps_.auth_blocking->check_auth_blocking(user_id);
      } catch (const pcp::api::ResourceLimitError& e) {
        render_error(
            request,
            e.errcode,
            e.msg,
            e.code);
        return std::nullopt;
      }
    }

    // При включённой опции sso_update_profile_information синхронизируем профиль.
    if (deps_.config->sso.sso_update_profile_information && have_initial_attrs) {
      maybe_update_user_profile(user_id, initial_attrs);
    }

    return complete_sso_login(
        user_id,
        auth_provider_id,
        request,
        client_redirect_url,
        /*new_user=*/false,
        auth_provider_session_id,
        have_initial_attrs ? initial_attrs.extra_attributes : pcp::Json::object());
  }

  // --- Ветка регистрации нового пользователя ---
  if (!enable_registration) {
    sso_logger()->infof(
        "SSO registration disabled for provider %s (remote_user_id=%s)",
        auth_provider_id.c_str(),
        remote_user_id.c_str());
    render_error(
        request,
        "registration_disabled",
        "Registration has been disabled on this homeserver.",
        pcp::api::HttpStatus::FORBIDDEN);
    return std::nullopt;
  }

  // Проверка лимитов MAU для нового пользователя (с учётом зарезервированных 3PID).
  if (deps_.auth_blocking != nullptr) {
    std::optional<pcp::api::ReservedThreepid> reserved_3pid;
    if (have_initial_attrs && !initial_attrs.emails.empty()) {
      reserved_3pid = pcp::api::ReservedThreepid{"email", initial_attrs.emails.front()};
    }
    try {
      deps_.auth_blocking->check_auth_blocking(std::nullopt, reserved_3pid);
    } catch (const pcp::api::ResourceLimitError& e) {
      render_error(request, e.errcode, e.msg, e.code);
      return std::nullopt;
    }
  }

  // Поиск свободного localpart с поддержкой итеративных попыток маппинга (failures = 0..999).
  UserAttributes mapped_attrs = initial_attrs;
  std::optional<std::string> candidate_localpart;
  bool needs_username_picker = false;

  if (!have_initial_attrs) {
    needs_username_picker = true;
  } else if (mapped_attrs.confirm_localpart ||
             !mapped_attrs.localpart.has_value() ||
             mapped_attrs.localpart->empty()) {
    // Провайдер явно потребовал подтверждения localpart или не предложил его.
    needs_username_picker = true;
    if (mapped_attrs.localpart.has_value() && !mapped_attrs.localpart->empty()) {
      candidate_localpart = mapped_attrs.localpart;
    }
  } else {
    // Пытаемся подобрать незанятый и валидный localpart автоматически.
    for (int attempt = 0; attempt < SSO_MAX_USERNAME_ATTEMPTS; ++attempt) {
      if (attempt > 0) {
        if (!user_attributes_fn) {
          break;
        }
        try {
          mapped_attrs = user_attributes_fn(attempt);
        } catch (const MappingException& e) {
          render_error(
              request,
              "mapping",
              e.what(),
              pcp::api::HttpStatus::INTERNAL_SERVER_ERROR);
          return std::nullopt;
        }
      }

      if (!mapped_attrs.localpart.has_value() || mapped_attrs.localpart->empty()) {
        needs_username_picker = true;
        break;
      }

      std::string proposed = *mapped_attrs.localpart;
      // Если провайдер на повторной попытке вернул ту же строку, сами добавляем числовой суффикс.
      if (attempt > 0 && candidate_localpart.has_value() &&
          proposed == *candidate_localpart) {
        proposed = *initial_attrs.localpart + std::to_string(attempt);
      } else if (attempt == 0) {
        candidate_localpart = proposed;
      }

      if (check_username_availability(proposed)) {
        candidate_localpart = std::move(proposed);
        mapped_attrs.localpart = candidate_localpart;
        break;
      }

      if (attempt + 1 == SSO_MAX_USERNAME_ATTEMPTS) {
        render_error(
            request,
            "mapping",
            "Unable to generate a unique username after maximum attempts",
            pcp::api::HttpStatus::INTERNAL_SERVER_ERROR);
        return std::nullopt;
      }
    }
  }

  // Проверка антиспам-модуля при регистрации нового пользователя через SSO.
  bool shadow_banned = false;
  if (deps_.check_registration_spam_fn) {
    std::optional<std::pair<std::string, std::string>> email_threepid;
    if (!mapped_attrs.emails.empty()) {
      email_threepid = std::make_pair(std::string("email"), mapped_attrs.emails.front());
    }
    const std::vector<std::pair<std::string, std::string>> req_info = {
        {request.get_client_ip(), request.get_user_agent()},
    };
    const auto behaviour = deps_.check_registration_spam_fn(
        email_threepid,
        candidate_localpart.value_or(""),
        req_info,
        {auth_provider_id, remote_user_id});

    if (behaviour == pcp::module_api::RegistrationBehaviour::DENY) {
      sso_logger()->warningf(
          "SSO registration denied by spam checker for provider %s",
          auth_provider_id.c_str());
      render_error(
          request,
          "forbidden",
          "Registration has been denied.",
          pcp::api::HttpStatus::FORBIDDEN);
      return std::nullopt;
    }
    if (behaviour == pcp::module_api::RegistrationBehaviour::SHADOW_BAN) {
      shadow_banned = true;
    }
  }

  const bool require_terms = should_require_terms_acceptance();

  // Если нужен выбор/подтверждение имени пользователя или принятие условий — создаём mapping_session.
  if (needs_username_picker || require_terms || !candidate_localpart.has_value()) {
    const auto session = create_mapping_session(
        request,
        auth_provider_id,
        remote_user_id,
        auth_provider_session_id,
        client_redirect_url,
        mapped_attrs,
        candidate_localpart,
        require_terms);

    sso_logger()->debugf(
        "Created username mapping session %s for SSO provider %s",
        session.session_id.c_str(),
        auth_provider_id.c_str());

    const std::string picker_url =
        join_baseurl_and_path(public_baseurl_, PICK_USERNAME_PATH);
    pcp::http::respond_with_redirect(request, picker_url);
    return std::nullopt;
  }

  // Немедленная автоматическая регистрация нового SSO-пользователя.
  const std::string new_user_id = register_sso_user(
      *candidate_localpart,
      auth_provider_id,
      remote_user_id,
      mapped_attrs,
      shadow_banned,
      /*accepted_terms=*/false);

  return complete_sso_login(
      new_user_id,
      auth_provider_id,
      request,
      client_redirect_url,
      /*new_user=*/true,
      auth_provider_session_id,
      mapped_attrs.extra_attributes);
}

SsoLoginCompletionResult SsoHandler::complete_sso_login(
    const std::string& registered_user_id,
    const std::string& auth_provider_id,
    pcp::http::SynapseRequest& request,
    const std::string& client_redirect_url,
    bool new_user,
    const std::optional<std::string>& auth_provider_session_id,
    const pcp::Json& extra_attributes) {
  if (!deps_.store || !deps_.store->registration) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
        "Registration store is not available");
  }

  const std::int64_t now_ms = deps_.clock->time_msec();
  const std::int64_t expiry_ts = now_ms + SHORT_TERM_LOGIN_TOKEN_LIFETIME_MS;
  const std::string login_token = pcp::util::random_string(32);

  deps_.store->registration->add_login_token_to_user(
      registered_user_id,
      login_token,
      expiry_ts,
      auth_provider_id,
      auth_provider_session_id);

  if (extra_attributes.is_object() && !extra_attributes.empty()) {
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    sso_login_extra_attributes_[login_token] = SsoLoginExtraAttributes{
        extra_attributes,
        now_ms + SSO_LOGIN_EXTRA_ATTRIBUTES_LIFETIME_MS,
    };
  }

  if (new_user) {
    sso_registration_counter().labels(pcp::metrics::LabelValues{auth_provider_id}).inc();
  } else {
    sso_login_counter().labels(pcp::metrics::LabelValues{auth_provider_id}).inc();
  }

  if (deps_.on_sso_login_complete_fn) {
    deps_.on_sso_login_complete_fn(registered_user_id, auth_provider_id, new_user);
  }

  const bool confirmation_rendered = render_redirect_confirmation(
      request, client_redirect_url, login_token);

  SsoLoginCompletionResult result;
  result.user_id = registered_user_id;
  result.login_token = login_token;
  result.redirect_url =
      add_query_param_to_url(client_redirect_url, "loginToken", login_token);
  result.confirmation_rendered = confirmation_rendered;
  result.new_user = new_user;
  return result;
}

bool SsoHandler::complete_sso_ui_auth_request(
    pcp::http::SynapseRequest& request,
    const std::string& auth_provider_id,
    const std::string& remote_user_id,
    const std::string& ui_auth_session_id,
    const GrandfatherUserFn& grandfather_user_fn) {
  if (!deps_.store || !deps_.store->ui_auth || !deps_.store->registration) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
        "Required stores are not available for SSO UI auth");
  }

  try {
    (void)deps_.store->ui_auth->get_ui_auth_session(ui_auth_session_id);
  } catch (const pcp::api::StoreError&) {
    render_error(
        request,
        "unknown_session",
        "Unknown UI authentication session.",
        pcp::api::HttpStatus::BAD_REQUEST);
    return false;
  }

  const pcp::Json expected_user_json =
      deps_.store->ui_auth->get_ui_auth_session_data(
          ui_auth_session_id, std::string(UI_AUTH_REQUEST_USER_ID_KEY), nullptr);
  if (!expected_user_json.is_string() || expected_user_json.get<std::string>().empty()) {
    render_error(
        request,
        "missing_user",
        "UI authentication session has no associated user.",
        pcp::api::HttpStatus::BAD_REQUEST);
    return false;
  }
  const std::string expected_user_id = expected_user_json.get<std::string>();

  std::optional<std::string> mapped_user_id =
      deps_.store->registration->get_user_by_external_id(
          auth_provider_id, remote_user_id);

  if (!mapped_user_id.has_value() && grandfather_user_fn) {
    try {
      const auto grandfathered = grandfather_user_fn();
      if (grandfathered.has_value() && *grandfathered == expected_user_id) {
        deps_.store->registration->record_user_external_id(
            auth_provider_id, remote_user_id, expected_user_id);
        mapped_user_id = expected_user_id;
      }
    } catch (const MappingException& e) {
      sso_logger()->warningf(
          "UIA grandfathering failed for provider %s: %s",
          auth_provider_id.c_str(),
          e.what());
    }
  }

  if (!mapped_user_id.has_value()) {
    sso_logger()->warningf(
        "SSO UI auth failed: remote user %s from %s is not mapped to any local user (expected %s)",
        remote_user_id.c_str(),
        auth_provider_id.c_str(),
        expected_user_id.c_str());
    render_auth_bad_user(request, expected_user_id, remote_user_id);
    return false;
  }

  if (*mapped_user_id != expected_user_id) {
    sso_logger()->warningf(
        "SSO UI auth failed: expected %s but authenticated as %s via %s",
        expected_user_id.c_str(),
        mapped_user_id->c_str(),
        auth_provider_id.c_str());
    render_auth_bad_user(request, expected_user_id, *mapped_user_id);
    return false;
  }

  deps_.store->ui_auth->mark_ui_auth_stage_complete(
      ui_auth_session_id,
      std::string(pcp::api::LoginType::SSO),
      pcp::Json(true));
  render_auth_success(request);
  return true;
}

// ============================================================================
// Сессии выбора имени пользователя (mapping_session) и регистрация SSO
// ============================================================================

std::optional<UsernameMappingSession> SsoHandler::mapping_session(
    const std::string& session_id) const {
  const std::int64_t now_ms = deps_.clock->time_msec();
  std::lock_guard<std::mutex> lock(sessions_mutex_);
  const auto it = username_mapping_sessions_.find(session_id);
  if (it == username_mapping_sessions_.end()) {
    return std::nullopt;
  }
  if (it->second.is_expired(now_ms)) {
    return std::nullopt;
  }
  return it->second;
}

UsernameMappingSession SsoHandler::get_mapping_session(
    const std::string& session_id) const {
  const auto sess = mapping_session(session_id);
  if (!sess.has_value()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Unknown or expired username mapping session",
        pcp::api::Codes::INVALID_PARAM);
  }
  return *sess;
}

UsernameMappingSession SsoHandler::get_mapping_session_from_request(
    const pcp::http::SynapseRequest& request) const {
  const auto cookie = get_username_mapping_session_cookie_from_request(request);
  if (!cookie.has_value() || cookie->empty()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Missing username mapping session cookie",
        pcp::api::Codes::MISSING_PARAM);
  }
  return get_mapping_session(*cookie);
}

bool SsoHandler::check_username_availability(const std::string& localpart) const {
  try {
    validate_username_localpart(localpart);
  } catch (const pcp::api::SynapseError&) {
    return false;
  }

  const std::string user_id = pcp::types::UserID(localpart, server_name_).to_string();
  return !check_user_exists(user_id).has_value();
}

SsoLoginCompletionResult SsoHandler::handle_submit_username_request(
    pcp::http::SynapseRequest& request,
    const std::string& session_id,
    const std::string& localpart,
    bool use_display_name) {
  const UsernameMappingSession session = get_mapping_session(session_id);

  if (session.require_terms_acceptance && !session.terms_accepted) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Terms and conditions must be accepted before registration",
        pcp::api::Codes::CONSENT_NOT_GIVEN);
  }

  validate_username_localpart(localpart);

  // Линеаризуем по внешнему пользователю, чтобы исключить двойную регистрацию.
  const std::string linearizer_key =
      session.auth_provider_id + ":" + session.remote_user_id;
  auto lock_guard = sso_linearizer_.queue(linearizer_key);

  const std::string candidate_user_id =
      pcp::types::UserID(localpart, server_name_).to_string();
  if (check_user_exists(candidate_user_id).has_value()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "User ID already taken.",
        pcp::api::Codes::USER_IN_USE);
  }

  // Повторно проверяем, не успел ли пользователь зарегистрироваться параллельно.
  if (deps_.store && deps_.store->registration) {
    if (const auto existing = deps_.store->registration->get_user_by_external_id(
            session.auth_provider_id, session.remote_user_id);
        existing.has_value()) {
      clear_mapping_session(request, session_id);
      return complete_sso_login(
          *existing,
          session.auth_provider_id,
          request,
          session.client_redirect_url,
          /*new_user=*/false,
          session.auth_provider_session_id,
          session.user_attributes.extra_attributes);
    }
  }

  UserAttributes final_attrs = session.user_attributes;
  final_attrs.localpart = localpart;
  if (!use_display_name) {
    final_attrs.display_name = std::nullopt;
  }

  const std::string registered_user_id = register_sso_user(
      localpart,
      session.auth_provider_id,
      session.remote_user_id,
      final_attrs,
      /*shadow_banned=*/false,
      session.terms_accepted);

  clear_mapping_session(request, session_id);

  return complete_sso_login(
      registered_user_id,
      session.auth_provider_id,
      request,
      session.client_redirect_url,
      /*new_user=*/true,
      session.auth_provider_session_id,
      final_attrs.extra_attributes);
}

void SsoHandler::handle_terms_accepted(const std::string& session_id) {
  const std::int64_t now_ms = deps_.clock->time_msec();
  std::lock_guard<std::mutex> lock(sessions_mutex_);
  const auto it = username_mapping_sessions_.find(session_id);
  if (it == username_mapping_sessions_.end() || it->second.is_expired(now_ms)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Unknown or expired username mapping session",
        pcp::api::Codes::INVALID_PARAM);
  }
  it->second.terms_accepted = true;
}

std::string SsoHandler::register_sso_user(
    const std::string& localpart,
    const std::string& auth_provider_id,
    const std::string& remote_user_id,
    const UserAttributes& user_attributes,
    bool shadow_banned,
    bool accepted_terms) {
  validate_username_localpart(localpart);

  std::vector<std::pair<std::string, std::string>> threepids;
  threepids.reserve(user_attributes.emails.size());
  for (const auto& raw_email : user_attributes.emails) {
    try {
      const std::string canonical = pcp::util::canonicalise_email(raw_email);
      threepids.emplace_back("email", canonical);
    } catch (const std::invalid_argument&) {
      sso_logger()->warningf(
          "Ignoring invalid email attribute '%s' from SSO provider %s",
          raw_email.c_str(),
          auth_provider_id.c_str());
    }
  }

  const std::vector<std::pair<std::string, std::string>> external_ids = {
      {auth_provider_id, remote_user_id},
  };

  std::optional<std::string> consent_version;
  if (accepted_terms && deps_.config->consent.user_consent_version.has_value()) {
    consent_version = deps_.config->consent.user_consent_version;
  }

  std::string user_id;
  if (deps_.register_user_fn) {
    user_id = deps_.register_user_fn(
        localpart,
        threepids,
        user_attributes.display_name,
        external_ids,
        consent_version,
        /*approved=*/true,
        shadow_banned);
  } else {
    if (!deps_.store || !deps_.store->registration) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
          "Registration store is not available");
    }

    const pcp::types::UserID mxid(localpart, server_name_);
    user_id = mxid.to_string();

    deps_.store->registration->register_user(
        user_id,
        /*password_hash=*/std::nullopt,
        /*was_guest=*/false,
        /*make_guest=*/false,
        /*appservice_id=*/std::nullopt,
        /*create_profile_with_displayname=*/user_attributes.display_name,
        /*admin=*/false,
        /*user_type=*/std::nullopt,
        shadow_banned,
        /*approved=*/true);

    for (const auto& [provider, ext_id] : external_ids) {
      deps_.store->registration->record_user_external_id(provider, ext_id, user_id);
    }

    const std::int64_t now_ms = deps_.clock->time_msec();
    for (const auto& [medium, address] : threepids) {
      deps_.store->registration->user_add_threepid(
          user_id, medium, address, now_ms, now_ms);
    }

    if (consent_version.has_value()) {
      deps_.store->registration->user_set_consent_version(user_id, *consent_version);
    }

    if (deps_.store->profile) {
      deps_.store->profile->create_profile(mxid);
      if (user_attributes.display_name.has_value()) {
        (void)deps_.store->profile->set_profile_displayname(
            mxid, user_attributes.display_name);
      }
    }
  }

  if (user_attributes.picture.has_value() && !user_attributes.picture->empty()) {
    try {
      set_avatar(user_id, *user_attributes.picture);
    } catch (const std::exception& e) {
      // Сбой загрузки аватара не должен срывать регистрацию пользователя.
      sso_logger()->warningf(
          "Failed to set SSO avatar for newly registered user %s: %s",
          user_id.c_str(),
          e.what());
    }
  }

  return user_id;
}

void SsoHandler::set_avatar(
    const std::string& user_id,
    const std::string& picture_url) {
  if (picture_url.empty()) {
    return;
  }

  const pcp::types::UserID user = pcp::types::UserID::from_string(user_id);
  const pcp::types::Requester requester = pcp::types::create_requester(user);

  // Если picture_url уже является MXC URI, проверяем формат и устанавливаем напрямую.
  if (starts_with_icase(picture_url, "mxc://")) {
    (void)pcp::util::parse_and_validate_mxc_uri(picture_url);
    if (deps_.set_avatar_url_fn) {
      deps_.set_avatar_url_fn(user, requester, picture_url, /*by_admin=*/true);
    } else if (deps_.store && deps_.store->profile) {
      (void)deps_.store->profile->set_profile_avatar_url(user, picture_url);
    }
    return;
  }

  if (!deps_.http_client || !deps_.media_repo) {
    sso_logger()->debugf(
        "Skipping remote SSO avatar download for %s: http_client or media_repo not configured",
        user_id.c_str());
    return;
  }

  std::optional<std::size_t> max_size;
  if (deps_.config->server.max_avatar_size.has_value() &&
      *deps_.config->server.max_avatar_size > 0) {
    max_size = static_cast<std::size_t>(*deps_.config->server.max_avatar_size);
  } else if (deps_.config->media.max_upload_size > 0) {
    max_size = static_cast<std::size_t>(deps_.config->media.max_upload_size);
  }

  std::ostringstream buffer(std::ios::binary);
  pcp::http::GetFileResult downloaded;
  try {
    downloaded = deps_.http_client->get_file(
        picture_url,
        buffer,
        max_size,
        std::nullopt,
        [this](const std::string& ct) { return is_allowed_avatar_mimetype(ct); });
  } catch (const std::exception& e) {
    sso_logger()->warningf(
        "Failed to download SSO avatar from %s for %s: %s",
        picture_url.c_str(),
        user_id.c_str(),
        e.what());
    return;
  }

  // Извлекаем Content-Type из заголовков ответа.
  std::string content_type = "application/octet-stream";
  for (const auto& [hdr_name, hdr_vals] : downloaded.headers) {
    if (to_lower_ascii(hdr_name) == "content-type" && !hdr_vals.empty()) {
      content_type = extract_mime_essence(hdr_vals.front());
      break;
    }
  }
  if (!is_allowed_avatar_mimetype(content_type)) {
    sso_logger()->warningf(
        "Disallowed SSO avatar MIME type '%s' for %s",
        content_type.c_str(),
        user_id.c_str());
    return;
  }

  const std::string bytes = buffer.str();
  const std::string upload_name =
      std::string(SSO_AVATAR_UPLOAD_NAME_PREFIX) + pcp::util::sha256_hex(bytes);

  // Дедупликация: если текущий аватар пользователя уже имеет тот же upload_name (SHA-256),
  // повторно загружать и обновлять профиль не требуется (точное поведение sso.py).
  if (deps_.store && deps_.store->profile && deps_.media_repo->store()) {
    try {
      const auto current_profile = deps_.store->profile->get_profileinfo(user);
      if (current_profile.avatar_url.has_value() &&
          starts_with_icase(*current_profile.avatar_url, "mxc://")) {
        const auto [mxc_host, mxc_port, mxc_media_id] =
            pcp::util::parse_and_validate_mxc_uri(*current_profile.avatar_url);
        std::string mxc_server = mxc_host;
        if (mxc_port.has_value()) {
          mxc_server += ":" + std::to_string(*mxc_port);
        }
        if (mxc_server == server_name_) {
          const auto local_media =
              deps_.media_repo->store()->get_local_media(mxc_media_id);
          if (local_media.has_value() &&
              local_media->upload_name.has_value() &&
              *local_media->upload_name == upload_name) {
            return;
          }
        }
      }
    } catch (const std::exception&) {
      // Игнорируем ошибку разбора старого аватара и продолжаем загрузку нового.
    }
  }

  std::istringstream input_stream(bytes, std::ios::binary);
  const std::string mxc_uri = deps_.media_repo->create_or_update_content(
      content_type,
      upload_name,
      input_stream,
      static_cast<std::int64_t>(bytes.size()),
      user);

  if (deps_.set_avatar_url_fn) {
    deps_.set_avatar_url_fn(user, requester, mxc_uri, /*by_admin=*/true);
  } else if (deps_.store && deps_.store->profile) {
    (void)deps_.store->profile->set_profile_avatar_url(user, mxc_uri);
  }
}

void SsoHandler::revoke_sessions_for_provider_session_id(
    const std::string& auth_provider_id,
    const std::string& auth_provider_session_id) {
  if (!deps_.store) {
    return;
  }

  if (deps_.store->registration) {
    deps_.store->registration->invalidate_login_tokens_by_session_id(
        auth_provider_id, auth_provider_session_id);
  }

  if (!deps_.store->devices) {
    return;
  }

  const auto user_devices =
      deps_.store->devices->get_devices_by_auth_provider_session_id(
          auth_provider_id, auth_provider_session_id);

  std::map<std::string, std::vector<std::string>> devices_by_user;
  for (const auto& [user_id, device_id] : user_devices) {
    devices_by_user[user_id].push_back(device_id);
  }

  for (const auto& [user_id, device_ids] : devices_by_user) {
    sso_logger()->infof(
        "Revoking %zu device(s) for user %s (auth_provider_id=%s, session_id=%s)",
        device_ids.size(),
        user_id.c_str(),
        auth_provider_id.c_str(),
        auth_provider_session_id.c_str());
    if (deps_.delete_devices_fn) {
      deps_.delete_devices_fn(user_id, device_ids);
    } else {
      if (deps_.store->registration) {
        (void)deps_.store->registration->user_delete_access_tokens_for_devices(
            user_id, device_ids);
      }
      deps_.store->devices->delete_devices(user_id, device_ids);
    }
  }
}

std::optional<pcp::Json> SsoHandler::get_sso_extra_attributes(
    const std::string& login_token) const {
  const std::int64_t now_ms = deps_.clock->time_msec();
  std::lock_guard<std::mutex> lock(sessions_mutex_);
  const auto it = sso_login_extra_attributes_.find(login_token);
  if (it == sso_login_extra_attributes_.end() || now_ms >= it->second.expires_ts_ms) {
    return std::nullopt;
  }
  return std::optional<pcp::Json>(it->second.attributes);
}

std::optional<pcp::Json> SsoHandler::consume_sso_extra_attributes(
    const std::string& login_token) {
  const std::int64_t now_ms = deps_.clock->time_msec();
  std::lock_guard<std::mutex> lock(sessions_mutex_);
  const auto it = sso_login_extra_attributes_.find(login_token);
  if (it == sso_login_extra_attributes_.end()) {
    return std::nullopt;
  }
  std::optional<pcp::Json> attrs;
  if (now_ms < it->second.expires_ts_ms) {
    attrs = std::move(it->second.attributes);
  }
  sso_login_extra_attributes_.erase(it);
  return attrs;
}

void SsoHandler::expire_sessions() {
  const std::int64_t now_ms = deps_.clock->time_msec();
  std::lock_guard<std::mutex> lock(sessions_mutex_);

  for (auto it = username_mapping_sessions_.begin();
       it != username_mapping_sessions_.end();) {
    if (it->second.is_expired(now_ms)) {
      it = username_mapping_sessions_.erase(it);
    } else {
      ++it;
    }
  }

  for (auto it = sso_login_extra_attributes_.begin();
       it != sso_login_extra_attributes_.end();) {
    if (now_ms >= it->second.expires_ts_ms) {
      it = sso_login_extra_attributes_.erase(it);
    } else {
      ++it;
    }
  }
}

// ============================================================================
// Внутренние хелперы SsoHandler
// ============================================================================

std::optional<std::string> SsoHandler::check_user_exists(
    const std::string& user_id) const {
  if (deps_.check_user_exists_fn) {
    return deps_.check_user_exists_fn(user_id);
  }
  if (!deps_.store || !deps_.store->registration) {
    return std::nullopt;
  }
  const auto users =
      deps_.store->registration->get_users_by_id_case_insensitive(user_id);
  if (users.empty()) {
    return std::nullopt;
  }
  // При наличии точного совпадения предпочитаем его, иначе первый найденный регистронезависимо.
  const auto exact = users.find(user_id);
  if (exact != users.end()) {
    return exact->first;
  }
  return users.begin()->first;
}

void SsoHandler::validate_username_localpart(const std::string& localpart) const {
  if (deps_.validate_username_fn) {
    deps_.validate_username_fn(localpart);
    return;
  }

  if (localpart.empty()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "User ID cannot be empty",
        pcp::api::Codes::INVALID_USERNAME);
  }

  if (pcp::types::contains_invalid_mxid_characters(localpart)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "User ID can only contain characters a-z, 0-9, or '=_-./+'",
        pcp::api::Codes::INVALID_USERNAME);
  }

  if (localpart.front() == '_' &&
      !deps_.config->registration.allow_underscore_prefixed_localpart) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "User ID may not begin with _",
        pcp::api::Codes::INVALID_USERNAME);
  }

  if (pcp::types::is_guest_user_id_localpart(localpart)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Numeric user IDs are reserved for guest users.",
        pcp::api::Codes::INVALID_USERNAME);
  }

  const std::string full_id = pcp::types::UserID(localpart, server_name_).to_string();
  if (full_id.size() > pcp::api::MAX_USERID_LENGTH) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "User ID may not be longer than 255 characters",
        pcp::api::Codes::INVALID_USERNAME);
  }
}

void SsoHandler::maybe_update_user_profile(
    const std::string& user_id,
    const UserAttributes& user_attributes) {
  const pcp::types::UserID user = pcp::types::UserID::from_string(user_id);
  const pcp::types::Requester requester = pcp::types::create_requester(user);

  if (user_attributes.display_name.has_value() &&
      !user_attributes.display_name->empty()) {
    try {
      bool should_update = true;
      if (deps_.store && deps_.store->profile) {
        try {
          const auto current = deps_.store->profile->get_profileinfo(user);
          if (current.display_name == user_attributes.display_name) {
            should_update = false;
          }
        } catch (const std::exception&) {
          // Профиль может отсутствовать — тогда обновляем.
        }
      }
      if (should_update) {
        if (deps_.set_displayname_fn) {
          deps_.set_displayname_fn(
              user, requester, *user_attributes.display_name, /*by_admin=*/true);
        } else if (deps_.store && deps_.store->profile) {
          (void)deps_.store->profile->set_profile_displayname(
              user, user_attributes.display_name);
        }
      }
    } catch (const std::exception& e) {
      sso_logger()->warningf(
          "Failed to update SSO display name for %s: %s",
          user_id.c_str(),
          e.what());
    }
  }

  if (user_attributes.picture.has_value() && !user_attributes.picture->empty()) {
    try {
      set_avatar(user_id, *user_attributes.picture);
    } catch (const std::exception& e) {
      sso_logger()->warningf(
          "Failed to update SSO avatar for %s: %s",
          user_id.c_str(),
          e.what());
    }
  }
}

UsernameMappingSession SsoHandler::create_mapping_session(
    pcp::http::SynapseRequest& request,
    const std::string& auth_provider_id,
    const std::string& remote_user_id,
    const std::optional<std::string>& auth_provider_session_id,
    const std::string& client_redirect_url,
    const UserAttributes& user_attributes,
    const std::optional<std::string>& suggested_localpart,
    bool require_terms_acceptance) {
  const std::int64_t now_ms = deps_.clock->time_msec();
  UsernameMappingSession session;
  session.session_id = pcp::util::random_string(32);
  session.auth_provider_id = auth_provider_id;
  session.remote_user_id = remote_user_id;
  session.auth_provider_session_id = auth_provider_session_id;
  session.client_redirect_url = client_redirect_url;
  session.user_attributes = user_attributes;
  session.suggested_localpart = suggested_localpart;
  session.require_terms_acceptance = require_terms_acceptance;
  session.terms_accepted = false;
  session.created_ts_ms = now_ms;
  session.expires_ts_ms = now_ms + USERNAME_MAPPING_SESSION_LIFETIME_MS;

  {
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    username_mapping_sessions_[session.session_id] = session;
  }

  CookieOptions opts;
  opts.path = "/";
  opts.max_age_sec = USERNAME_MAPPING_SESSION_COOKIE_MAX_AGE_SEC;
  opts.secure = public_baseurl_is_https_;
  opts.http_only = true;
  opts.same_site = "Lax";
  add_response_cookie(
      request, USERNAME_MAPPING_SESSION_COOKIE_NAME, session.session_id, opts);

  return session;
}

void SsoHandler::clear_mapping_session(
    pcp::http::SynapseRequest& request,
    const std::string& session_id) {
  {
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    username_mapping_sessions_.erase(session_id);
  }
  delete_response_cookie(
      request,
      USERNAME_MAPPING_SESSION_COOKIE_NAME,
      "/",
      public_baseurl_is_https_,
      std::string("Lax"));
}

bool SsoHandler::is_allowed_avatar_mimetype(
    const std::string& content_type) const {
  const std::string essence = extract_mime_essence(content_type);
  if (deps_.config->server.allowed_avatar_mimetypes.has_value()) {
    for (const auto& allowed : *deps_.config->server.allowed_avatar_mimetypes) {
      if (to_lower_ascii(allowed) == essence) {
        return true;
      }
    }
    return false;
  }
  // По умолчанию допускаем стандартные растровые изображения аватаров.
  return essence == "image/jpeg" || essence == "image/png" ||
         essence == "image/gif" || essence == "image/webp";
}

bool SsoHandler::should_require_terms_acceptance() const noexcept {
  return deps_.config->consent.user_consent_at_registration &&
         deps_.config->consent.user_consent_version.has_value() &&
         !deps_.config->consent.user_consent_version->empty();
}

}  // namespace pcp::handlers
