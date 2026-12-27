// Реализация клиентских REST-сервлетов аутентификации, регистрации, учётных
// записей, версий, возможностей сервера, 3PID, срока действия аккаунтов,
// политики паролей, OAuth-метаданных и OpenID (PCP Server).
//
// Полный перевод на C++23 модулей Matrix Synapse v1.167.1:
// - synapse/rest/client/_base.py
// - synapse/rest/client/versions.py + rust/src/handlers/versions.rs
// - synapse/rest/client/capabilities.py
// - synapse/rest/client/login.py (+ synapse/rest/well_known.py:WellKnownBuilder)
// - synapse/rest/client/logout.py
// - synapse/rest/client/register.py
// - synapse/rest/client/account.py
// - synapse/rest/client/account_validity.py
// - synapse/rest/client/auth.py
// - synapse/rest/client/auth_metadata.py
// - synapse/rest/client/password_policy.py
// - synapse/rest/client/tokenrefresh.py
// - synapse/rest/client/login_token_request.py
// - synapse/rest/client/openid.py

#include "pcp/rest/client/auth_account.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/config/base.hpp"
#include "pcp/handlers/device.hpp"
#include "pcp/http/client.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/module_api/module_api.hpp"
#include "pcp/server.hpp"
#include "pcp/storage/databases/main/admin_misc_stores.hpp"
#include "pcp/storage/databases/main/appservice_ips_lock.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/deviceinbox.hpp"
#include "pcp/storage/databases/main/keys.hpp"
#include "pcp/storage/databases/main/registration.hpp"
#include "pcp/storage/databases/main/stats_mau_metrics.hpp"
#include "pcp/types/rest_types.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"
#include "pcp/util/macaroons.hpp"
#include "pcp/util/stringutils.hpp"
#include "pcp/util/threepids.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <random>
#include <stdexcept>
#include <tuple>

namespace pcp::rest::client {

namespace {

// Логгеры, соответствующие именам модулей upstream Matrix Synapse.
std::shared_ptr<pcp::logging::Logger> versions_logger() {
  static auto logger = pcp::logging::get_logger("synapse.rest.client.versions");
  return logger;
}

std::shared_ptr<pcp::logging::Logger> login_logger() {
  static auto logger = pcp::logging::get_logger("synapse.rest.client.login");
  return logger;
}

std::shared_ptr<pcp::logging::Logger> register_logger() {
  static auto logger = pcp::logging::get_logger("synapse.rest.client.register");
  return logger;
}

std::shared_ptr<pcp::logging::Logger> account_logger() {
  static auto logger = pcp::logging::get_logger("synapse.rest.client.account");
  return logger;
}

std::shared_ptr<pcp::logging::Logger> auth_logger() {
  static auto logger = pcp::logging::get_logger("synapse.rest.client.auth");
  return logger;
}

// Преобразует ASCII-строку в нижний регистр.
std::string to_lower_ascii(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (const unsigned char ch : input) {
    out.push_back(static_cast<char>(std::tolower(ch)));
  }
  return out;
}

// Подсчитывает число кодовых точек UTF-8 (аналог Python len(str)).
std::size_t utf8_codepoint_length(std::string_view text) noexcept {
  std::size_t count = 0;
  for (const unsigned char ch : text) {
    if ((ch & 0xC0u) != 0x80u) {
      ++count;
    }
  }
  return count;
}

// Конвертирует pcp::api::AuthRequester в pcp::types::Requester.
pcp::types::Requester to_types_requester(const pcp::api::AuthRequester& ar) {
  pcp::types::StrCollection scope(ar.scope.begin(), ar.scope.end());
  return pcp::types::create_requester(
      ar.user_id,
      ar.access_token_id,
      ar.is_guest,
      scope,
      ar.shadow_banned,
      ar.device_id,
      ar.app_service_id,
      ar.authenticated_entity.empty()
          ? std::optional<std::string>(ar.user_id)
          : std::optional<std::string>(ar.authenticated_entity));
}

// Выполняет аутентификацию запроса через BaseAuth и привязывает Requester к SynapseRequest.
pcp::types::Requester authenticate_request(
    pcp::api::BaseAuth& auth,
    pcp::http::SynapseRequest& request,
    bool allow_guest = false,
    bool allow_expired = false,
    bool allow_locked = false) {
  pcp::api::AuthHttpRequest auth_req = request.to_auth_http_request();
  const pcp::api::AuthRequester ar =
      auth.get_user_by_req(auth_req, allow_guest, allow_expired, allow_locked);
  pcp::types::Requester req = to_types_requester(ar);
  if (std::holds_alternative<std::monostate>(request.get_requester())) {
    request.set_requester(req);
  }
  return req;
}

bool request_has_access_token(const pcp::http::SynapseRequest& request) {
  const pcp::api::AuthHttpRequest auth_req = request.to_auth_http_request();
  return pcp::api::BaseAuth::has_access_token(auth_req);
}

std::string get_access_token_from_synapse_request(
    const pcp::http::SynapseRequest& request) {
  const pcp::api::AuthHttpRequest auth_req = request.to_auth_http_request();
  return pcp::api::BaseAuth::get_access_token_from_request(auth_req);
}

// Извлекает client_ip и user_agent как optional<string> для передачи в AuthHandler::check_ui_auth.
std::optional<std::string> optional_client_ip(
    const pcp::http::SynapseRequest& request) {
  const std::string ip = request.get_client_ip();
  if (ip.empty()) {
    return std::nullopt;
  }
  return ip;
}

std::optional<std::string> optional_user_agent(
    const pcp::http::SynapseRequest& request) {
  const std::string ua = request.get_user_agent();
  if (ua.empty()) {
    return std::nullopt;
  }
  return ua;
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
      (semi == std::string::npos ? lower : lower.substr(0, semi));
  const auto first = base.find_first_not_of(" \t\r\n");
  const auto last = base.find_last_not_of(" \t\r\n");
  if (first == std::string::npos || last == std::string::npos) {
    return false;
  }
  return base.substr(first, last - first + 1) ==
         "application/x-www-form-urlencoded";
}

// Объединяет query_params URL и поля тела application/x-www-form-urlencoded
// (эмулирует поведение Twisted Request.args для POST-форм fallback UIAA).
pcp::http::QueryArgsMap merged_request_args(
    const pcp::http::SynapseRequest& request) {
  pcp::http::QueryArgsMap merged = request.query_params;
  if (!request.body.empty() &&
      (is_form_urlencoded_request(request) ||
       (request.method == "POST" && !request.has_header("Content-Type")))) {
    const auto form_args =
        pcp::http::parse_query_string(request.body_as_string());
    for (const auto& [key, values] : form_args) {
      auto& dst = merged[key];
      dst.insert(dst.end(), values.begin(), values.end());
    }
  }
  return merged;
}

// Извлекает существующий session_id из поля body["auth"]["session"] без создания новой сессии.
std::optional<std::string> extract_ui_auth_session_id(const pcp::Json& body) {
  if (!body.is_object() || !body.contains("auth") || !body["auth"].is_object()) {
    return std::nullopt;
  }
  const auto& auth_obj = body["auth"];
  if (!auth_obj.contains("session") || !auth_obj["session"].is_string()) {
    return std::nullopt;
  }
  const std::string sid = auth_obj["session"].get<std::string>();
  if (sid.empty()) {
    return std::nullopt;
  }
  return sid;
}

// Извлекает словарь auth из тела запроса (или пустой объект, если отсутствует/null).
pcp::Json extract_auth_dict(const pcp::Json& body) {
  if (body.is_object() && body.contains("auth") && body["auth"].is_object()) {
    return body["auth"];
  }
  return pcp::Json::object();
}

// Выполняет случайную задержку 100..1000 мс для сокрытия ошибок существования 3PID
// (request_token_inhibit_3pid_errors).
void sleep_random_inhibit_delay(pcp::util::Clock& clock) {
  thread_local std::mt19937_64 rng{std::random_device{}()};
  std::uniform_int_distribution<int> dist(100, 1000);
  clock.sleep(std::chrono::milliseconds(dist(rng)));
}

// Валидирует client_secret и преобразует std::invalid_argument в SynapseError(400).
void validate_client_secret_or_throw(std::string_view client_secret) {
  try {
    pcp::util::assert_valid_client_secret(client_secret);
  } catch (const std::invalid_argument& e) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        e.what(),
        pcp::api::Codes::INVALID_PARAM);
  }
}

// Строго извлекает строковое значение из JSON (без неявных преобразований).
std::string require_strict_string_field(const pcp::Json& obj,
                                        std::string_view key) {
  const std::string key_str(key);
  if (!obj.contains(key_str)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Missing required parameter: '" + key_str + "'",
        pcp::api::Codes::MISSING_PARAM);
  }
  const auto& val = obj.at(key_str);
  if (!val.is_string()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Parameter '" + key_str + "' must be a string",
        pcp::api::Codes::INVALID_PARAM);
  }
  return val.get<std::string>();
}

// Проверяет необязательное поле на строгое булево значение (если присутствует и не null).
bool parse_strict_bool_field(const pcp::Json& obj,
                             std::string_view key,
                             bool default_val) {
  const std::string key_str(key);
  if (!obj.contains(key_str)) {
    return default_val;
  }
  const auto& val = obj.at(key_str);
  if (!val.is_boolean()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Parameter '" + key_str + "' must be a boolean",
        pcp::api::Codes::INVALID_PARAM);
  }
  return val.get<bool>();
}

// Проверяет необязательное строковое поле (может отсутствовать или быть null).
std::optional<std::string> parse_optional_strict_string_field(
    const pcp::Json& obj,
    std::string_view key,
    std::optional<std::size_t> max_length = std::nullopt) {
  const std::string key_str(key);
  if (!obj.contains(key_str) || obj.at(key_str).is_null()) {
    return std::nullopt;
  }
  const auto& val = obj.at(key_str);
  if (!val.is_string()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Parameter '" + key_str + "' must be a string",
        pcp::api::Codes::INVALID_PARAM);
  }
  std::string out = val.get<std::string>();
  if (max_length.has_value() && utf8_codepoint_length(out) > *max_length) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Parameter '" + key_str + "' exceeds maximum length of " +
            std::to_string(*max_length),
        pcp::api::Codes::INVALID_PARAM);
  }
  return out;
}

// Строго проверяет обязательное строковое поле client_secret.
std::string require_valid_client_secret_field(const pcp::Json& obj) {
  const std::string secret = require_strict_string_field(obj, "client_secret");
  validate_client_secret_or_throw(secret);
  return secret;
}

// Преобразует описание провайдера SSO в элемент массива `identity_providers` ответа GET /login.
pcp::Json get_auth_flow_dict_for_idp(
    const pcp::handlers::SsoIdentityProvider& idp) {
  pcp::Json entry = {
      {"id", idp.idp_id()},
      {"name", idp.idp_name()},
  };
  if (const auto icon = idp.idp_icon(); icon.has_value() && !icon->empty()) {
    entry["icon"] = *icon;
  }
  if (const auto brand = idp.idp_brand(); brand.has_value() && !brand->empty()) {
    entry["brand"] = *brand;
  }
  return entry;
}

// Конструирует Mailer для отправки писем подтверждения 3PID (без зависимости от PusherStore).
std::unique_ptr<pcp::push::Mailer> make_verification_mailer(
    HomeServer& hs,
    const std::optional<pcp::config::LoadedTemplate>& template_html,
    const std::optional<pcp::config::LoadedTemplate>& template_text) {
  const auto& config = hs.get_config();
  return std::make_unique<pcp::push::Mailer>(
      config,
      config.email.email_app_name,
      template_html,
      template_text,
      /*store=*/nullptr,
      hs.get_push_send_email_handler(),
      hs.get_macaroon_generator());
}

// Извлекает именованную группу захвата пути или возвращает пустую строку.
std::string get_path_capture_or_empty(const pcp::http::SynapseRequest& request,
                                      std::string_view key) {
  const auto it = request.path_captures.find(std::string(key));
  if (it == request.path_captures.end()) {
    return {};
  }
  return it->second;
}

// Безопасный вызов phone_number_to_msisdn с преобразованием std::invalid_argument в 400.
std::string parse_phone_number_to_msisdn_or_throw(std::string_view country,
                                                  std::string_view phone_number) {
  try {
    return pcp::util::phone_number_to_msisdn(country, phone_number);
  } catch (const std::invalid_argument& e) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        e.what(),
        pcp::api::Codes::INVALID_PARAM);
  }
}

// Рендерит шаблон с резервным HTML-сообщением, если шаблон не был загружен.
std::string render_template_or_default(
    const std::optional<pcp::config::LoadedTemplate>& tmpl,
    const pcp::Json& ctx,
    std::string_view fallback_html) {
  if (tmpl.has_value() && !tmpl->source.empty()) {
    return tmpl->render(ctx);
  }
  return std::string(fallback_html);
}

std::string render_loaded_template_or_default(
    const pcp::config::LoadedTemplate& tmpl,
    const pcp::Json& ctx,
    std::string_view fallback_html) {
  if (!tmpl.source.empty()) {
    return tmpl.render(ctx);
  }
  return std::string(fallback_html);
}

// Формирует словарь `unstable_features` ответа GET /_matrix/client/versions
// (перевод UnstableFeatureMap и synapse_config_to_global_unstable_feature_map из versions.rs).
pcp::Json build_unstable_feature_map(
    const pcp::config::HomeServerConfig& config,
    bool msc3881_enabled,
    bool msc3575_enabled) {
  const auto& presets = config.room.encryption_enabled_by_default_for_room_presets;
  const bool e2ee_forced_public =
      presets.contains(std::string(pcp::api::RoomCreationPreset::PUBLIC_CHAT));
  const bool e2ee_forced_private =
      presets.contains(std::string(pcp::api::RoomCreationPreset::PRIVATE_CHAT));
  const bool e2ee_forced_trusted_private = presets.contains(
      std::string(pcp::api::RoomCreationPreset::TRUSTED_PRIVATE_CHAT));

  return pcp::Json{
      // Поддержка фильтрации по меткам (MSC2326).
      {"org.matrix.label_based_filtering", true},
      // Поддержка кросс-подписи (MSC1756).
      {"org.matrix.e2e_cross_signing", true},
      // Дополнительные эндпоинты MSC2432.
      {"org.matrix.msc2432", true},
      // Запрос общих комнат MSC2666.
      {"uk.half-shot.msc2666.query_mutual_rooms.stable", true},
      // Состояние присутствия busy (MSC3026).
      {"org.matrix.msc3026.busy_presence", config.experimental.msc3026_enabled},
      // Приватные квитанции прочтения (MSC2285).
      {"org.matrix.msc2285.stable", true},
      // Фильтрация /publicRooms по типу комнаты (MSC3827).
      {"org.matrix.msc3827.stable", true},
      // Поддержка связей тредов (MSC3440).
      {"org.matrix.msc3440.stable", true},
      // Квитанции прочтения и счётчики уведомлений тредов (MSC3771/MSC3773).
      {"org.matrix.msc3771", true},
      {"org.matrix.msc3773", config.experimental.msc3773_enabled},
      // Просмотр модераторами содержимого отредактированных событий (MSC2815).
      {"fi.mau.msc2815", config.experimental.msc2815_enabled},
      // Ping-эндпоинт сервисов приложений (MSC2659).
      {"fi.mau.msc2659.stable", true},
      // Вход через существующую сессию (MSC3882).
      {"org.matrix.msc3882", config.auth.login_via_existing_enabled},
      // Удалённое переключение пушеров (MSC3881, поддерживает per-user флаг).
      {"org.matrix.msc3881", msc3881_enabled},
      // Фильтрация /messages по связям (MSC3874).
      {"org.matrix.msc3874", config.experimental.msc3874_enabled},
      // Редакция событий по связям (MSC3912).
      {"org.matrix.msc3912", config.experimental.msc3912_enabled},
      // Рекурсивное получение связей (MSC3981).
      {"org.matrix.msc3981", true},
      // Удаление account_data (MSC3391).
      {"org.matrix.msc3391", config.experimental.msc3391_enabled},
      // Запрет распространения обновлений профиля (MSC4069).
      {"org.matrix.msc4069", config.experimental.msc4069_profile_inhibit_propagation},
      // Push-уведомления для зашифрованных событий (MSC4028).
      {"org.matrix.msc4028", config.experimental.msc4028_push_encrypted_events},
      // OIDC-вход и настройка E2EE по QR-коду (MSC4108).
      {"org.matrix.msc4108",
       config.experimental.msc4108_enabled ||
           config.experimental.msc4108_delegation_endpoint.has_value()},
      // Отложенные события (MSC4140).
      {"org.matrix.msc4140", config.server.msc4140_enabled},
      // Упрощённый Sliding Sync (MSC3575, поддерживает per-user флаг).
      {"org.matrix.simplified_msc3575", msc3575_enabled},
      // Произвольные поля профиля (MSC4133).
      {"uk.tcpip.msc4133", config.experimental.msc4133_enabled},
      {"uk.tcpip.msc4133.stable", true},
      // Фильтрация приглашений (MSC4155).
      {"org.matrix.msc4155", config.experimental.msc4155_enabled},
      // Подписки на треды (MSC4306).
      {"org.matrix.msc4306", config.experimental.msc4306_enabled},
      // Обратно совместимая отправка редакций через /send (MSC4169).
      {"com.beeper.msc4169", config.experimental.msc4169_enabled},
      // Обновления профиля в упрощённом Sliding Sync (MSC4262).
      {"org.matrix.msc4262", config.server.include_profile_updates_in_sync},
      // Закреплённые события (MSC4354).
      {"org.matrix.msc4354", config.experimental.msc4354_enabled},
      // Блокировка приглашений (MSC4380).
      {"org.matrix.msc4380.stable", true},
      // Обновления профиля в классическом /sync (MSC4429).
      {"org.matrix.msc4429", config.server.include_profile_updates_in_sync},
      // Топологический порядок таймлайна в initial /sync (MSC4445).
      {"org.matrix.msc4445.initial_sync_timeline_topological_ordering", true},
      // Причины приглашения при создании комнаты (MSC4491).
      {"uk.timedout.msc4491.create_room_invite_reasons",
       config.experimental.msc4491_enabled},
      // Транспорты MatrixRTC (MSC4143) и LiveKit-транспорт (MSC4195).
      {"org.matrix.msc4143", config.experimental.msc4143_enabled},
      {"org.matrix.msc4143.stable", true},
      {"org.matrix.msc4195.stable", config.matrix_rtc.advertise_msc4195_stable()},
      // Сдвиг маркера fully_read назад (MSC4446).
      {"com.beeper.msc4446", config.experimental.msc4446_enabled},
      // Целевые и неограниченные запросы участников комнаты (MSC4502).
      {"io.element.msc4502", config.experimental.msc4502_enabled},
      // Дополнительные эндпоинты получения профилей пользователей (MSC4536).
      {"org.matrix.msc4536", config.experimental.msc4536_enabled},
      // Принудительное шифрование новых комнат по пресетам.
      {"io.element.e2ee_forced.public", e2ee_forced_public},
      {"io.element.e2ee_forced.private", e2ee_forced_private},
      {"io.element.e2ee_forced.trusted_private", e2ee_forced_trusted_private},
  };
}

}  // namespace

// ============================================================================
// Базовые утилиты клиентского REST API (_base.py, account.py, register.py, login.py)
// ============================================================================

std::vector<pcp::http::CompiledRoutePattern> client_patterns(
    std::string_view path_regex,
    const std::vector<std::string_view>& releases,
    bool unstable,
    bool v1) {
  std::string pattern_str =
      pcp::api::client_pattern_string(path_regex, releases, unstable, v1);
  return {pcp::http::CompiledRoutePattern(std::move(pattern_str))};
}

void set_timeline_upper_limit(pcp::Json& filter_json,
                              std::int64_t filter_timeline_limit) {
  if (filter_timeline_limit < 0 || !filter_json.is_object()) {
    return;
  }
  auto room_it = filter_json.find("room");
  if (room_it == filter_json.end() || !room_it->is_object()) {
    return;
  }
  auto timeline_it = room_it->find("timeline");
  if (timeline_it == room_it->end() || !timeline_it->is_object()) {
    return;
  }
  auto limit_it = timeline_it->find("limit");
  if (limit_it != timeline_it->end() && limit_it->is_number_integer()) {
    const std::int64_t cur = limit_it->get<std::int64_t>();
    *limit_it = std::min(cur, filter_timeline_limit);
  }
}

bool check_3pid_allowed(HomeServer& hs,
                        const std::string& medium,
                        const std::string& address,
                        bool registration) {
  const auto& config = hs.get_config();
  if (!pcp::util::check_3pid_allowed_constraints(
          medium, address, config.registration.allowed_local_3pids)) {
    return false;
  }
  const auto password_auth_provider = hs.get_password_auth_provider();
  if (password_auth_provider &&
      !password_auth_provider->is_3pid_allowed(medium, address, registration)) {
    return false;
  }
  return true;
}

void assert_valid_next_link(const HomeServer& hs, std::string_view next_link) {
  bool valid = true;

  std::string scheme;
  std::optional<std::string> hostname;

  // Извлекаем схему напрямую (аналог urllib.parse.urlparse), чтобы корректно
  // обрабатывать file:///... и нестандартные URI.
  const std::size_t colon_pos = next_link.find(':');
  if (colon_pos != std::string_view::npos && colon_pos > 0) {
    bool valid_scheme_chars =
        std::isalpha(static_cast<unsigned char>(next_link[0])) != 0;
    for (std::size_t i = 1; i < colon_pos && valid_scheme_chars; ++i) {
      const unsigned char ch = static_cast<unsigned char>(next_link[i]);
      if (!std::isalnum(ch) && ch != '+' && ch != '-' && ch != '.') {
        valid_scheme_chars = false;
      }
    }
    if (valid_scheme_chars) {
      scheme = to_lower_ascii(next_link.substr(0, colon_pos));
    }
  }

  try {
    const pcp::http::ParsedUri parsed = pcp::http::parse_uri(next_link);
    if (!parsed.scheme.empty()) {
      scheme = to_lower_ascii(parsed.scheme);
    }
    if (!parsed.host.empty()) {
      hostname = to_lower_ascii(parsed.host);
    }
  } catch (const std::exception&) {
    // Если parse_uri не смог разобрать нестандартный URI, оставляем scheme из префикса,
    // а hostname = std::nullopt (как при urlparse без netloc).
  }

  // Схема не должна указывать на локальную файловую систему.
  if (scheme == "file") {
    valid = false;
  }

  // Если задан белый список доменов, имя хоста должно входить в него.
  const auto& whitelist = hs.get_config().server.next_link_domain_whitelist;
  if (valid && whitelist.has_value()) {
    if (!hostname.has_value() || !whitelist->contains(*hostname)) {
      valid = false;
    }
  }

  if (!valid) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "'next_link' domain not included in whitelist, or not http(s)",
        pcp::api::Codes::INVALID_PARAM);
  }
}

std::vector<std::vector<std::string>> calculate_registration_flows(
    const pcp::config::HomeServerConfig& config,
    const pcp::handlers::AuthHandler& auth_handler) {
  const auto& req_3pids = config.registration.registrations_require_3pid;
  bool require_email =
      std::find(req_3pids.begin(), req_3pids.end(), "email") != req_3pids.end();
  bool require_msisdn =
      std::find(req_3pids.begin(), req_3pids.end(), "msisdn") != req_3pids.end();

  bool show_msisdn = true;
  bool show_email = true;

  if (config.registration.disable_msisdn_registration) {
    show_msisdn = false;
    require_msisdn = false;
  }

  const std::set<std::string> enabled_auth_types =
      auth_handler.get_enabled_auth_types();

  const std::string email_stage(pcp::api::LoginType::EMAIL_IDENTITY);
  const std::string msisdn_stage(pcp::api::LoginType::MSISDN);
  const std::string dummy_stage(pcp::api::LoginType::DUMMY);
  const std::string terms_stage(pcp::api::LoginType::TERMS);
  const std::string recaptcha_stage(pcp::api::LoginType::RECAPTCHA);
  const std::string reg_token_stage(pcp::api::LoginType::REGISTRATION_TOKEN);

  if (!enabled_auth_types.contains(email_stage)) {
    show_email = false;
    if (require_email) {
      throw pcp::config::ConfigError(
          "Configuration requires email address at registration, but email "
          "validation is not configured");
    }
  }

  if (!enabled_auth_types.contains(msisdn_stage)) {
    show_msisdn = false;
    if (require_msisdn) {
      throw pcp::config::ConfigError(
          "Configuration requires msisdn at registration, but msisdn "
          "validation is not configured");
    }
  }

  std::vector<std::vector<std::string>> flows;

  // Разрешаем регистрацию без 3PID, только если ни один 3PID не обязателен.
  if (!require_email && !require_msisdn) {
    flows.push_back({dummy_stage});
  }

  // Поток только с email допустим, если msisdn не является обязательным.
  if (show_email && !require_msisdn) {
    flows.push_back({email_stage});
  }

  // Поток только с msisdn допустим, если email не является обязательным.
  if (show_msisdn && !require_email) {
    flows.push_back({msisdn_stage});
  }

  if (show_email && show_msisdn) {
    flows.push_back({msisdn_stage, email_stage});
  }

  // Поток обхода 3PID при наличии токена регистрации.
  if (config.registration.enable_registration_token_3pid_bypass) {
    flows.push_back({reg_token_stage});
  }

  // Добавляем этап m.login.terms в начало всех потоков при обязательном согласии.
  if (config.consent.user_consent_at_registration) {
    for (auto& flow : flows) {
      flow.insert(flow.begin(), terms_stage);
    }
  }

  // Добавляем этап m.login.recaptcha в начало всех потоков при включённой капче.
  if (config.captcha.enable_registration_captcha) {
    for (auto& flow : flows) {
      flow.insert(flow.begin(), recaptcha_stage);
    }
  }

  // Добавляем этап m.login.registration_token в начало всех потоков при обязательном токене.
  if (config.registration.registration_requires_token) {
    for (auto& flow : flows) {
      if (std::find(flow.begin(), flow.end(), reg_token_stage) == flow.end()) {
        flow.insert(flow.begin(), reg_token_stage);
      }
    }
  }

  return flows;
}

void load_sso_handlers(HomeServer& hs) {
  const auto& config = hs.get_config();
  if (config.cas.cas_enabled) {
    (void)hs.get_cas_handler();
  }
  if (config.saml2.saml2_enabled) {
    (void)hs.get_saml_handler();
  }
  if (config.oidc.oidc_enabled()) {
    (void)hs.get_oidc_handler();
  }
}

// ============================================================================
// WellKnownBuilder (synapse/rest/well_known.py)
// ============================================================================

WellKnownBuilder::WellKnownBuilder(const HomeServer& hs)
    : config_(&hs.get_config()) {}

WellKnownBuilder::WellKnownBuilder(const pcp::config::HomeServerConfig& config)
    : config_(&config) {}

std::optional<pcp::Json> WellKnownBuilder::get_well_known() const {
  if (!config_ || !config_->server.serve_client_wellknown) {
    return std::nullopt;
  }

  pcp::Json result = {
      {"m.homeserver", {{"base_url", config_->server.public_baseurl}}},
  };

  if (config_->registration.default_identity_server.has_value() &&
      !config_->registration.default_identity_server->empty()) {
    result["m.identity_server"] = {
        {"base_url", *config_->registration.default_identity_server},
    };
  }

  if (config_->server.extra_well_known_client_content.is_object()) {
    for (auto it = config_->server.extra_well_known_client_content.begin();
         it != config_->server.extra_well_known_client_content.end();
         ++it) {
      if (!result.contains(it.key())) {
        result[it.key()] = it.value();
      }
    }
  }

  return result;
}

// ============================================================================
// 1. VersionsRestServlet (versions.py + rust/src/handlers/versions.rs)
// ============================================================================

VersionsRestServlet::VersionsRestServlet(HomeServer& hs)
    : config_(&hs.get_config()),
      auth_(hs.get_auth()),
      store_(hs.get_datastore()) {
  PATTERN = {pcp::http::CompiledRoutePattern("^/_matrix/client/versions$")};
}

pcp::Json VersionsRestServlet::build_versions_response(
    const std::optional<std::string>& user_id) const {
  bool msc3881_enabled = config_->experimental.msc3881_enabled;
  if (user_id.has_value() && !msc3881_enabled && store_ &&
      store_->experimental_features) {
    msc3881_enabled = store_->experimental_features->is_feature_enabled(
        *user_id, pcp::storage::main::ExperimentalFeature::MSC3881);
  }

  bool msc3575_enabled = config_->experimental.msc3575_enabled;
  if (user_id.has_value() && !msc3575_enabled && store_ &&
      store_->experimental_features) {
    msc3575_enabled = store_->experimental_features->is_feature_enabled(
        *user_id, pcp::storage::main::ExperimentalFeature::MSC3575);
  }

  pcp::Json versions = pcp::Json::array({
      "r0.0.1", "r0.1.0", "r0.2.0", "r0.3.0", "r0.4.0", "r0.5.0",
      "r0.6.0", "r0.6.1", "v1.1",   "v1.2",   "v1.3",   "v1.4",
      "v1.5",   "v1.6",   "v1.7",   "v1.8",   "v1.9",   "v1.10",
      "v1.11",  "v1.12",  "v1.13",  "v1.14",  "v1.15",  "v1.16",
      "v1.17",
  });

  return pcp::Json{
      {"versions", std::move(versions)},
      {"unstable_features",
       build_unstable_feature_map(*config_, msc3881_enabled, msc3575_enabled)},
  };
}

pcp::http::ServletResult VersionsRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  std::optional<std::string> user_id;
  if (request_has_access_token(request)) {
    const auto requester = authenticate_request(
        *auth_,
        request,
        /*allow_guest=*/true,
        /*allow_expired=*/true,
        /*allow_locked=*/true);
    user_id = requester.user_id;
  } else {
    // Разрешаем кэширование неаутентифицированных ответов, поскольку они
    // зависят только от конфигурации сервера.
    request.set_response_header(
        "Cache-Control",
        "public, max-age=600, s-maxage=3600, stale-while-revalidate=600");
  }

  // Указываем кэшам учитывать заголовок Authorization, чтобы аутентифицированные
  // ответы не отдавались из публичного кэша.
  request.set_response_header("Vary", "Authorization");

  versions_logger()->debug("Serving /_matrix/client/versions");
  return std::make_pair(pcp::api::HttpStatus::OK,
                        build_versions_response(user_id));
}

// ============================================================================
// 2. CapabilitiesRestServlet (capabilities.py)
// ============================================================================

CapabilitiesRestServlet::CapabilitiesRestServlet(HomeServer& hs)
    : config_(&hs.get_config()),
      auth_(hs.get_auth()),
      auth_handler_(hs.get_auth_handler()) {
  PATTERN = client_patterns("/capabilities$");
}

pcp::http::ServletResult CapabilitiesRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  (void)authenticate_request(*auth_, request, /*allow_guest=*/true);
  const bool change_password = auth_handler_->can_change_password();

  pcp::Json available_room_versions = pcp::Json::object();
  for (const auto& rv : pcp::api::known_room_versions().values()) {
    available_room_versions[std::string(rv.identifier)] =
        std::string(rv.disposition);
  }

  pcp::Json capabilities = {
      {"m.room_versions",
       {
           {"default", std::string(config_->server.default_room_version.identifier)},
           {"available", std::move(available_room_versions)},
       }},
      {"m.change_password", {{"enabled", change_password}}},
      {"m.set_displayname",
       {{"enabled", config_->registration.enable_set_displayname}}},
      {"m.set_avatar_url",
       {{"enabled", config_->registration.enable_set_avatar_url}}},
      {"m.3pid_changes", {{"enabled", config_->registration.enable_3pid_changes}}},
      {"m.get_login_token",
       {{"enabled", config_->auth.login_via_existing_enabled}}},
      {"m.preview_url", {{"enabled", config_->media.url_preview_enabled}}},
  };

  if (config_->experimental.msc4452_enabled) {
    capabilities["io.element.msc4452.preview_url"] = {
        {"enabled", config_->media.url_preview_enabled},
    };
  }

  if (config_->experimental.msc3720_enabled) {
    capabilities["org.matrix.msc3720.account_status"] = {
        {"enabled", true},
    };
  }

  if (config_->experimental.msc3664_enabled) {
    capabilities["im.nheko.msc3664.related_event_match"] = {
        {"enabled", config_->experimental.msc3664_enabled},
    };
  }

  pcp::Json disallowed_profile_fields = pcp::Json::array();
  pcp::Json profile_fields = {{"enabled", true}};
  if (!config_->registration.enable_set_displayname) {
    disallowed_profile_fields.push_back("displayname");
  }
  if (!config_->registration.enable_set_avatar_url) {
    disallowed_profile_fields.push_back("avatar_url");
  }
  if (!disallowed_profile_fields.empty()) {
    profile_fields["disallowed"] = std::move(disallowed_profile_fields);
  }
  capabilities["m.profile_fields"] = profile_fields;

  if (config_->experimental.msc4133_enabled) {
    capabilities["uk.tcpip.msc4133.profile_fields"] = profile_fields;
  }

  capabilities["org.matrix.msc4140.delayed_events"] = {
      {"max_delay_ms", config_->server.max_event_delay_duration.as_millis()},
      {"max_scheduled", config_->server.max_delayed_events_per_user},
  };

  if (config_->experimental.msc4267_enabled) {
    capabilities["org.matrix.msc4267.forget_forced_upon_leave"] = {
        {"enabled", config_->room.forget_on_leave},
    };
  }

  return std::make_pair(pcp::api::HttpStatus::OK,
                        pcp::Json{{"capabilities", std::move(capabilities)}});
}

// ============================================================================
// 3. LoginRestServlet, RefreshTokenServlet, SsoRedirectServlet, CasTicketServlet
//    (synapse/rest/client/login.py)
// ============================================================================

LoginRestServlet::LoginRestServlet(HomeServer& hs)
    : hs_(&hs),
      main_store_(hs.get_datastore()),
      jwt_enabled_(hs.get_config().jwt.jwt_enabled),
      saml2_enabled_(hs.get_config().saml2.saml2_enabled),
      cas_enabled_(hs.get_config().cas.cas_enabled),
      oidc_enabled_(hs.get_config().oidc.oidc_enabled()),
      refresh_tokens_enabled_(
          hs.get_config().registration.refreshable_access_token_lifetime.has_value()),
      require_approval_(
          hs.get_config().experimental.msc3866.enabled &&
          hs.get_config().experimental.msc3866.require_approval_for_new_accounts),
      get_login_token_enabled_(hs.get_config().auth.login_via_existing_enabled),
      auth_(hs.get_auth()),
      clock_(&hs.get_clock()),
      auth_handler_(hs.get_auth_handler()),
      registration_handler_(hs.get_registration_handler()),
      sso_handler_(hs.get_sso_handler()),
      spam_checker_(&hs.get_module_api_callbacks()->spam_checker),
      account_validity_handler_(hs.get_account_validity_handler()),
      well_known_builder_(hs),
      ratelimit_store_(
          std::make_unique<pcp::handlers::AuthRatelimitStoreAdapter>(main_store_)) {
  PATTERN = client_patterns("/login$", {"r0", "v3"}, /*unstable=*/true, /*v1=*/true);

  const auto& rl_cfg = hs.get_config().ratelimiting;
  auto* rl_callbacks = &hs.get_module_api_callbacks()->ratelimit;
  address_ratelimiter_ = std::make_unique<pcp::api::Ratelimiter>(
      ratelimit_store_.get(), *clock_, rl_cfg.rc_login_address, rl_callbacks);
  account_ratelimiter_ = std::make_unique<pcp::api::Ratelimiter>(
      ratelimit_store_.get(), *clock_, rl_cfg.rc_login_account, rl_callbacks);

  // Гарантируем, что включённые обработчики CAS/SAML/OIDC загружены и
  // зарегистрированы в SsoHandler (инициализация Prometheus-счётчиков IdP).
  load_sso_handlers(hs);
}

pcp::http::ServletResult LoginRestServlet::on_GET(
    pcp::http::SynapseRequest& /*request*/) {
  pcp::Json flows = pcp::Json::array();

  if (jwt_enabled_) {
    flows.push_back(pcp::Json{{"type", std::string(JWT_TYPE)}});
  }

  if (cas_enabled_) {
    // Объявляем m.login.cas для обратной совместимости (MSC1721 переименовал в SSO).
    flows.push_back(pcp::Json{{"type", std::string(CAS_TYPE)}});
  }

  bool support_login_token_flow = get_login_token_enabled_;

  if (cas_enabled_ || saml2_enabled_ || oidc_enabled_) {
    pcp::Json idp_list = pcp::Json::array();
    for (const auto& [idp_id, idp] : sso_handler_->get_identity_providers()) {
      (void)idp_id;
      if (idp) {
        idp_list.push_back(get_auth_flow_dict_for_idp(*idp));
      }
    }
    flows.push_back(pcp::Json{
        {"type", std::string(SSO_TYPE)},
        {"identity_providers", std::move(idp_list)},
    });
    support_login_token_flow = true;
  }

  if (support_login_token_flow) {
    pcp::Json token_flow = {{"type", std::string(TOKEN_TYPE)}};
    if (get_login_token_enabled_) {
      token_flow["get_login_token"] = true;
    }
    flows.push_back(std::move(token_flow));
  }

  for (const auto& [login_type, fields] :
       auth_handler_->get_supported_login_types()) {
    (void)fields;
    flows.push_back(pcp::Json{{"type", login_type}});
  }

  flows.push_back(pcp::Json{{"type", std::string(APPSERVICE_TYPE)}});

  return std::make_pair(pcp::api::HttpStatus::OK,
                        pcp::Json{{"flows", std::move(flows)}});
}

pcp::http::ServletResult LoginRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const pcp::Json login_submission =
      pcp::http::parse_json_object_from_request(request);

  // Проверяем флаг refresh_token.
  bool client_requested_refresh_token = false;
  if (login_submission.contains(std::string(REFRESH_TOKEN_PARAM))) {
    const auto& rt_val = login_submission.at(std::string(REFRESH_TOKEN_PARAM));
    if (!rt_val.is_boolean()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "`refresh_token` should be true or false.");
    }
    client_requested_refresh_token = rt_val.get<bool>();
  }

  const bool should_issue_refresh_token =
      refresh_tokens_enabled_ && client_requested_refresh_token;
  const pcp::http::RequestInfo request_info = request.request_info();

  if (!login_submission.contains("type")) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST, "Missing JSON keys.");
  }

  const auto& type_json = login_submission.at("type");
  const std::string login_type =
      type_json.is_string() ? type_json.get<std::string>() : std::string();

  pcp::Json result;
  if (login_type == APPSERVICE_TYPE) {
    const auto requester = authenticate_request(*auth_, request);
    std::optional<pcp::config::ApplicationService> appservice;
    if (requester.app_service_id.has_value() && main_store_ &&
        main_store_->appservice) {
      appservice = main_store_->appservice->get_app_service_by_id(
          *requester.app_service_id);
    }

    if (!appservice.has_value()) {
      throw pcp::api::InvalidClientTokenError(
          "This login method is only valid for application services");
    }

    if (appservice->msc4190_device_management) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "This appservice has MSC4190 enabled, so appservice login cannot be used.",
          pcp::api::Codes::APPSERVICE_LOGIN_UNSUPPORTED);
    }

    if (appservice->is_rate_limited()) {
      address_ratelimiter_->ratelimit(request.get_client_ip());
    }

    result = do_appservice_login(
        login_submission, *appservice, should_issue_refresh_token, request_info);
  } else if (jwt_enabled_ && login_type == JWT_TYPE) {
    address_ratelimiter_->ratelimit(request.get_client_ip());
    result = do_jwt_login(
        login_submission, should_issue_refresh_token, request_info);
  } else if (login_type == TOKEN_TYPE) {
    address_ratelimiter_->ratelimit(request.get_client_ip());
    result = do_token_login(
        login_submission, should_issue_refresh_token, request_info);
  } else {
    address_ratelimiter_->ratelimit(request.get_client_ip());
    result = do_other_login(
        login_submission, should_issue_refresh_token, request_info);
  }

  if (require_approval_ && result.contains("user_id") &&
      result["user_id"].is_string()) {
    const bool approved =
        auth_handler_->is_user_approved(result["user_id"].get<std::string>());
    if (!approved) {
      throw pcp::api::NotApprovedError(
          "This account is pending approval by a server administrator.",
          pcp::api::ApprovalNoticeMedium::NONE);
    }
  }

  if (const auto well_known_data = well_known_builder_.get_well_known();
      well_known_data.has_value()) {
    result["well_known"] = *well_known_data;
  }

  return std::make_pair(pcp::api::HttpStatus::OK, std::move(result));
}

pcp::Json LoginRestServlet::do_appservice_login(
    const pcp::Json& login_submission,
    const pcp::config::ApplicationService& appservice,
    bool should_issue_refresh_token,
    const pcp::http::RequestInfo& request_info) {
  if (!login_submission.contains("identifier") ||
      !login_submission.at("identifier").is_object()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Invalid identifier in login submission",
        pcp::api::Codes::INVALID_PARAM);
  }
  const auto& identifier = login_submission.at("identifier");
  login_logger()->infof("Got appservice login request with identifier: %s",
                        identifier.dump().c_str());

  if (!identifier.contains("type") || !identifier.at("type").is_string() ||
      identifier.at("type").get<std::string>() != "m.id.user") {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Unknown login identifier type",
        pcp::api::Codes::INVALID_PARAM);
  }

  if (!identifier.contains("user") || !identifier.at("user").is_string()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Invalid user in identifier",
        pcp::api::Codes::INVALID_PARAM);
  }
  const std::string user = identifier.at("user").get<std::string>();

  std::string qualified_user_id;
  if (!user.empty() && user.front() == '@') {
    qualified_user_id = user;
  } else {
    qualified_user_id =
        pcp::types::UserID(user, hs_->get_hostname()).to_string();
  }

  if (!appservice.is_interested_in_user(qualified_user_id)) {
    throw pcp::api::LoginError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Invalid access_token",
        pcp::api::Codes::FORBIDDEN);
  }

  const bool should_check_deactivated_or_locked =
      qualified_user_id != appservice.sender.to_string();

  return complete_login(
      std::move(qualified_user_id),
      login_submission,
      /*callback=*/{},
      /*create_non_existent_users=*/false,
      /*default_display_name=*/std::nullopt,
      /*ratelimit=*/appservice.is_rate_limited(),
      /*auth_provider_id=*/std::nullopt,
      should_issue_refresh_token,
      /*auth_provider_session_id=*/std::nullopt,
      should_check_deactivated_or_locked,
      request_info);
}

pcp::Json LoginRestServlet::do_other_login(
    const pcp::Json& login_submission,
    bool should_issue_refresh_token,
    const pcp::http::RequestInfo& request_info) {
  // Логируем только поля идентификатора, чтобы случайно не записать пароль в логи.
  login_logger()->infof(
      "Got login request with identifier: %s, medium: %s, address: %s, user: %s",
      login_submission.contains("identifier")
          ? login_submission.at("identifier").dump().c_str()
          : "null",
      login_submission.contains("medium")
          ? login_submission.at("medium").dump().c_str()
          : "null",
      login_submission.contains("address")
          ? login_submission.at("address").dump().c_str()
          : "null",
      login_submission.contains("user")
          ? login_submission.at("user").dump().c_str()
          : "null");

  const std::optional<std::string> client_ip_opt =
      request_info.ip.empty()
          ? std::nullopt
          : std::optional<std::string>(request_info.ip);

  auto [canonical_user_id, callback] = auth_handler_->validate_login(
      login_submission, /*ratelimit=*/true, /*is_reauth=*/false, client_ip_opt);

  return complete_login(
      std::move(canonical_user_id),
      login_submission,
      callback,
      /*create_non_existent_users=*/false,
      /*default_display_name=*/std::nullopt,
      /*ratelimit=*/true,
      /*auth_provider_id=*/std::nullopt,
      should_issue_refresh_token,
      /*auth_provider_session_id=*/std::nullopt,
      /*should_check_deactivated_or_locked=*/true,
      request_info);
}

pcp::Json LoginRestServlet::do_token_login(
    const pcp::Json& login_submission,
    bool should_issue_refresh_token,
    const pcp::http::RequestInfo& request_info) {
  if (!login_submission.contains("token") ||
      !login_submission.at("token").is_string()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST, "Missing JSON keys.");
  }

  const std::string token = login_submission.at("token").get<std::string>();
  const pcp::handlers::ValidatedLoginToken res =
      auth_handler_->consume_login_token(token);

  pcp::handlers::LoginCallback sso_cb = [this, token](pcp::Json& login_resp) {
    auth_handler_->sso_login_callback(token, login_resp);
  };

  return complete_login(
      res.user_id,
      login_submission,
      sso_cb,
      /*create_non_existent_users=*/false,
      /*default_display_name=*/std::nullopt,
      /*ratelimit=*/true,
      res.auth_provider_id,
      should_issue_refresh_token,
      res.auth_provider_session_id,
      /*should_check_deactivated_or_locked=*/true,
      request_info);
}

pcp::Json LoginRestServlet::do_jwt_login(
    const pcp::Json& login_submission,
    bool should_issue_refresh_token,
    const pcp::http::RequestInfo& request_info) {
  const pcp::handlers::JwtLoginResult jwt_res =
      hs_->get_jwt_handler()->validate_login(login_submission);

  return complete_login(
      jwt_res.user_id,
      login_submission,
      /*callback=*/{},
      /*create_non_existent_users=*/true,
      jwt_res.display_name,
      /*ratelimit=*/true,
      /*auth_provider_id=*/std::nullopt,
      should_issue_refresh_token,
      /*auth_provider_session_id=*/std::nullopt,
      /*should_check_deactivated_or_locked=*/true,
      request_info);
}

pcp::Json LoginRestServlet::complete_login(
    std::string user_id,
    const pcp::Json& login_submission,
    const pcp::handlers::LoginCallback& callback,
    bool create_non_existent_users,
    const std::optional<std::string>& default_display_name,
    bool ratelimit,
    const std::optional<std::string>& auth_provider_id,
    bool should_issue_refresh_token,
    const std::optional<std::string>& auth_provider_session_id,
    bool should_check_deactivated_or_locked,
    const pcp::http::RequestInfo& request_info) {
  if (ratelimit) {
    account_ratelimiter_->ratelimit(pcp::util::unicode_lowercase_utf8(user_id));
  }

  if (create_non_existent_users) {
    std::optional<std::string> canonical_uid =
        auth_handler_->check_user_exists(user_id);
    if (!canonical_uid.has_value()) {
      pcp::handlers::RegisterUserOptions opts;
      opts.localpart = pcp::types::UserID::from_string(user_id).localpart;
      opts.default_display_name = default_display_name;
      canonical_uid = registration_handler_->register_user(opts);
    }
    user_id = *canonical_uid;
  }

  if (should_check_deactivated_or_locked && main_store_ &&
      main_store_->registration) {
    if (main_store_->registration->get_user_deactivated_status(user_id)) {
      throw pcp::api::UserDeactivatedError("This account has been deactivated");
    }
    if (main_store_->registration->get_user_locked_status(user_id)) {
      throw pcp::api::UserLockedError();
    }
  }

  std::optional<std::string> device_id;
  if (login_submission.contains("device_id") &&
      !login_submission.at("device_id").is_null()) {
    if (!login_submission.at("device_id").is_string()) {
      throw pcp::api::LoginError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Invalid device_id",
          pcp::api::Codes::INVALID_PARAM);
    }
    device_id = login_submission.at("device_id").get<std::string>();
    if (utf8_codepoint_length(*device_id) > 512) {
      throw pcp::api::LoginError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "device_id cannot be longer than 512 characters.",
          pcp::api::Codes::INVALID_PARAM);
    }
  }

  if (require_approval_) {
    const bool approved = auth_handler_->is_user_approved(user_id);
    if (!approved) {
      // Не создаём устройство и токен доступа для неодобренного пользователя.
      return pcp::Json{
          {"user_id", user_id},
          {"home_server", hs_->get_hostname()},
      };
    }
  }

  std::optional<std::string> initial_display_name;
  if (login_submission.contains("initial_device_display_name") &&
      login_submission.at("initial_device_display_name").is_string()) {
    initial_display_name =
        login_submission.at("initial_device_display_name").get<std::string>();
  }

  if (spam_checker_) {
    const std::vector<std::pair<std::optional<std::string>, std::string>>
        req_info_vec = {{request_info.user_agent, request_info.ip}};
    const auto spam_check = spam_checker_->check_login_for_spam(
        user_id, device_id, initial_display_name, req_info_vec, auth_provider_id);
    if (pcp::module_api::is_spam(spam_check)) {
      login_logger()->info("Blocking login due to spam checker");
      const auto& [errcode, extra_fields] =
          std::get<pcp::module_api::SpamErrorPair>(spam_check);
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::FORBIDDEN,
          "Login was blocked by the server",
          errcode,
          extra_fields);
    }
  }

  const pcp::handlers::DeviceAuthResult device_res =
      registration_handler_->register_device(
          user_id,
          device_id,
          initial_display_name,
          /*is_guest=*/false,
          should_issue_refresh_token,
          auth_provider_id,
          auth_provider_session_id);

  pcp::Json result = {
      {"user_id", user_id},
      {"access_token", device_res.access_token},
      {"home_server", hs_->get_hostname()},
      {"device_id", device_res.device_id},
  };

  std::optional<std::string> auth_provider_type;
  if (login_submission.contains("type") && login_submission.at("type").is_string()) {
    auth_provider_type = login_submission.at("type").get<std::string>();
  }
  if (account_validity_handler_) {
    account_validity_handler_->on_user_login(
        user_id, auth_provider_type, auth_provider_id);
  }

  if (device_res.access_token_expiration_ms.has_value()) {
    result["expires_in_ms"] =
        *device_res.access_token_expiration_ms - clock_->time_msec();
  }

  if (device_res.refresh_token.has_value()) {
    result["refresh_token"] = *device_res.refresh_token;
  }

  if (callback) {
    callback(result);
  }

  return result;
}

// --- RefreshTokenServlet ---

RefreshTokenServlet::RefreshTokenServlet(HomeServer& hs)
    : auth_handler_(hs.get_auth_handler()),
      clock_(&hs.get_clock()) {
  PATTERN = client_patterns("/refresh$");
}

pcp::http::ServletResult RefreshTokenServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const pcp::Json refresh_submission =
      pcp::http::parse_json_object_from_request(request);

  pcp::http::assert_params_in_dict(refresh_submission, {"refresh_token"});
  const auto& token_json = refresh_submission.at("refresh_token");
  if (!token_json.is_string()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Invalid param: refresh_token",
        pcp::api::Codes::INVALID_PARAM);
  }

  const std::string token = token_json.get<std::string>();
  const std::int64_t now = clock_->time_msec();

  const pcp::handlers::RefreshTokenResult refreshed =
      auth_handler_->refresh_token(token);

  pcp::Json response = {
      {"access_token", refreshed.access_token},
  };
  if (refreshed.refresh_token.has_value()) {
    response["refresh_token"] = *refreshed.refresh_token;
  }
  if (refreshed.access_token_expiry_ms.has_value()) {
    response["expires_in_ms"] = *refreshed.access_token_expiry_ms - now;
  }

  return std::make_pair(pcp::api::HttpStatus::OK, std::move(response));
}

// --- SsoRedirectServlet ---

SsoRedirectServlet::SsoRedirectServlet(HomeServer& hs)
    : sso_handler_(hs.get_sso_handler()),
      public_baseurl_(hs.get_config().server.public_baseurl) {
  load_sso_handlers(hs);
  PATTERN = client_patterns(
      "/login/(cas|sso)/redirect$", {"r0", "v3"}, /*unstable=*/true, /*v1=*/true);
  PATTERN.emplace_back(
      std::string("^") + std::string(pcp::api::CLIENT_API_PREFIX) +
      "/(r0|v3)/login/sso/redirect/(?P<idp_id>[A-Za-z0-9_.~-]+)$");
}

pcp::http::ServletResult SsoRedirectServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  if (public_baseurl_.empty()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST, "SSO requires a valid public_baseurl");
  }

  // Если запрос пришёл не на канонический public_baseurl, перенаправляем туда,
  // чтобы браузер корректно вернул cookie.
  const std::string requested_uri = pcp::http::get_request_uri(request);
  if (!requested_uri.starts_with(public_baseurl_)) {
    const std::size_t idx = requested_uri.find("/_matrix");
    if (idx != std::string::npos) {
      std::string base = public_baseurl_;
      if (!base.empty() && base.back() == '/') {
        base.pop_back();
      }
      const std::string new_uri = base + requested_uri.substr(idx);
      login_logger()->infof(
          "Requested URI %s is not canonical: redirecting to %s",
          requested_uri.c_str(),
          new_uri.c_str());
      pcp::http::respond_with_redirect(request, new_uri);
      return std::nullopt;
    }
  }

  const std::string client_redirect_url = pcp::http::parse_string_required(
      request, "redirectUrl", std::nullopt, "utf-8");

  if (!pcp::handlers::AuthHandler::is_allowed_sso_redirect_scheme(
          client_redirect_url)) {
    login_logger()->infof(
        "Invalid client redirect URL %s", client_redirect_url.c_str());
    sso_handler_->render_error(
        request,
        "invalid_redirect_url",
        std::string("Invalid redirectUrl parameter"));
    return std::nullopt;
  }

  std::optional<std::string> idp_id;
  if (const std::string captured = get_path_capture_or_empty(request, "idp_id");
      !captured.empty()) {
    idp_id = captured;
  }

  const std::optional<std::string> action =
      pcp::http::parse_string(request, "action");

  try {
    sso_handler_->handle_sso_login_redirect(
        request, idp_id, client_redirect_url, action);
  } catch (const pcp::handlers::SsoSetupError& e) {
    login_logger()->errorf(
        "Login redirect failed because SSO/identity provider %s unavailable: %s",
        idp_id.value_or("<default>").c_str(),
        e.what());
    sso_handler_->render_error(
        request,
        "provider_unavailable",
        std::string("This login provider is currently unavailable on this homeserver."),
        pcp::api::HttpStatus::SERVICE_UNAVAILABLE);
  }

  return std::nullopt;
}

// --- CasTicketServlet ---

CasTicketServlet::CasTicketServlet(HomeServer& hs)
    : cas_handler_(hs.get_cas_handler()) {
  PATTERN = client_patterns(
      "/login/cas/ticket$", {"r0", "v3"}, /*unstable=*/true, /*v1=*/true);
}

pcp::http::ServletResult CasTicketServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::optional<std::string> client_redirect_url =
      pcp::http::parse_string(request, "redirectUrl");
  const std::string ticket =
      pcp::http::parse_string_required(request, "ticket");
  const std::optional<std::string> session =
      pcp::http::parse_string(request, "session");

  if ((!client_redirect_url.has_value() || client_redirect_url->empty()) &&
      (!session.has_value() || session->empty())) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Missing string query parameter redirectUrl or session",
        pcp::api::Codes::MISSING_PARAM);
  }

  (void)cas_handler_->handle_ticket(
      request, ticket, client_redirect_url, session);
  return std::nullopt;
}

// ============================================================================
// 4. LogoutRestServlet и LogoutAllRestServlet (synapse/rest/client/logout.py)
// ============================================================================

LogoutRestServlet::LogoutRestServlet(HomeServer& hs)
    : auth_(hs.get_auth()),
      auth_handler_(hs.get_auth_handler()),
      device_handler_(hs.get_device_handler()) {
  PATTERN = client_patterns(
      "/logout$", {"r0", "v3"}, /*unstable=*/true, /*v1=*/true);
}

pcp::http::ServletResult LogoutRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const auto requester = authenticate_request(
      *auth_,
      request,
      /*allow_guest=*/false,
      /*allow_expired=*/true,
      /*allow_locked=*/true);

  if (!requester.device_id.has_value()) {
    // Токен доступа не был привязан к устройству — удаляем только токен.
    const std::string access_token =
        get_access_token_from_synapse_request(request);
    auth_handler_->delete_access_token(access_token);
  } else {
    device_handler_->delete_devices(
        requester.user_id, std::vector<std::string>{*requester.device_id});
  }

  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
}

LogoutAllRestServlet::LogoutAllRestServlet(HomeServer& hs)
    : auth_(hs.get_auth()),
      auth_handler_(hs.get_auth_handler()),
      device_handler_(hs.get_device_handler()) {
  PATTERN = client_patterns(
      "/logout/all$", {"r0", "v3"}, /*unstable=*/true, /*v1=*/true);
}

pcp::http::ServletResult LogoutAllRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const auto requester = authenticate_request(
      *auth_,
      request,
      /*allow_guest=*/false,
      /*allow_expired=*/true,
      /*allow_locked=*/true);
  const std::string& user_id = requester.user_id;

  // Сначала удаляем все устройства пользователя.
  device_handler_->delete_all_devices_for_user(user_id);

  // Затем отзываем оставшиеся токены доступа, не привязанные к устройствам.
  auth_handler_->delete_access_tokens_for_user(user_id);

  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
}

// ============================================================================
// 5. Сервлеты регистрации (synapse/rest/client/register.py)
// ============================================================================

EmailRegisterRequestTokenRestServlet::EmailRegisterRequestTokenRestServlet(
    HomeServer& hs)
    : hs_(&hs),
      server_name_(hs.get_hostname()),
      config_(&hs.get_config()),
      identity_handler_(hs.get_identity_handler()),
      store_(hs.get_datastore()),
      registration_enabled_(hs.get_config().registration.enable_registration) {
  PATTERN = client_patterns("/register/email/requestToken$");

  if (config_->email.can_verify_email) {
    registration_mailer_ = make_verification_mailer(
        hs,
        config_->email.email_registration_template_html,
        config_->email.email_registration_template_text);
    already_in_use_mailer_ = make_verification_mailer(
        hs,
        config_->email.email_already_in_use_template_html,
        config_->email.email_already_in_use_template_text);
  }
}

pcp::http::ServletResult EmailRegisterRequestTokenRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  if (!config_->email.can_verify_email) {
    register_logger()->warning(
        "Email registration has been disabled due to lack of email config");
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Email-based registration has been disabled on this server");
  }

  if (!registration_enabled_) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Registration is disabled on this homeserver",
        pcp::api::Codes::FORBIDDEN);
  }

  const pcp::Json body = pcp::http::parse_json_object_from_request(request);
  pcp::http::assert_params_in_dict(
      body, {"client_secret", "email", "send_attempt"});

  const std::string client_secret = require_valid_client_secret_field(body);

  const std::string raw_email = require_strict_string_field(body, "email");
  std::string email;
  try {
    email = pcp::util::validate_email(raw_email);
  } catch (const std::invalid_argument& e) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST, e.what());
  }

  const auto& send_attempt_json = body.at("send_attempt");
  if (!send_attempt_json.is_number_integer() || send_attempt_json.is_boolean()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Parameter 'send_attempt' must be an integer",
        pcp::api::Codes::INVALID_PARAM);
  }
  const std::int64_t send_attempt = send_attempt_json.get<std::int64_t>();
  const std::optional<std::string> next_link =
      parse_optional_strict_string_field(body, "next_link");

  if (!check_3pid_allowed(*hs_, "email", email, /*registration=*/true)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Your email domain is not authorized to register on this server",
        pcp::api::Codes::THREEPID_DENIED);
  }

  identity_handler_->ratelimit_request_token_requests(
      request.get_client_ip(), "email", email);

  const auto existing_user_id =
      store_->registration->get_user_id_by_threepid("email", email);

  if (existing_user_id.has_value()) {
    if (config_->server.request_token_inhibit_3pid_errors) {
      if (already_in_use_mailer_) {
        already_in_use_mailer_->send_already_in_use_mail(email);
      }
      sleep_random_inhibit_delay(hs_->get_clock());
      return std::make_pair(
          pcp::api::HttpStatus::OK,
          pcp::Json{{"sid", pcp::util::random_string(16)}});
    }

    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Email is already in use",
        pcp::api::Codes::THREEPID_IN_USE);
  }

  const std::string sid = identity_handler_->send_threepid_validation(
      email,
      client_secret,
      send_attempt,
      [this](const std::string& addr,
             const std::string& token,
             const std::string& secret,
             const std::string& session_id) {
        if (registration_mailer_) {
          registration_mailer_->send_registration_mail(
              addr, token, secret, session_id);
        }
      },
      next_link);

  pcp::metrics::threepid_send_requests()
      .labels(pcp::metrics::LabelMap{
          {"type", "email"},
          {"reason", "register"},
          {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name_},
      })
      .observe(static_cast<double>(send_attempt));

  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json{{"sid", sid}});
}

// --- MsisdnRegisterRequestTokenRestServlet ---

MsisdnRegisterRequestTokenRestServlet::MsisdnRegisterRequestTokenRestServlet(
    HomeServer& hs)
    : hs_(&hs),
      server_name_(hs.get_hostname()),
      config_(&hs.get_config()),
      identity_handler_(hs.get_identity_handler()),
      store_(hs.get_datastore()) {
  PATTERN = client_patterns("/register/msisdn/requestToken$");
}

pcp::http::ServletResult MsisdnRegisterRequestTokenRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const pcp::Json body = pcp::http::parse_json_object_from_request(request);
  pcp::http::assert_params_in_dict(
      body, {"client_secret", "country", "phone_number", "send_attempt"});

  const std::string client_secret = require_valid_client_secret_field(body);
  const std::string country = require_strict_string_field(body, "country");
  const std::string phone_number =
      require_strict_string_field(body, "phone_number");

  const auto& send_attempt_json = body.at("send_attempt");
  if (!send_attempt_json.is_number_integer() || send_attempt_json.is_boolean()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Parameter 'send_attempt' must be an integer",
        pcp::api::Codes::INVALID_PARAM);
  }
  const std::int64_t send_attempt = send_attempt_json.get<std::int64_t>();
  const std::optional<std::string> next_link =
      parse_optional_strict_string_field(body, "next_link");

  const std::string msisdn =
      parse_phone_number_to_msisdn_or_throw(country, phone_number);

  if (!check_3pid_allowed(*hs_, "msisdn", msisdn, /*registration=*/true)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Phone numbers are not authorized to register on this server",
        pcp::api::Codes::THREEPID_DENIED);
  }

  identity_handler_->ratelimit_request_token_requests(
      request.get_client_ip(), "msisdn", msisdn);

  const auto existing_user_id =
      store_->registration->get_user_id_by_threepid("msisdn", msisdn);

  if (existing_user_id.has_value()) {
    if (config_->server.request_token_inhibit_3pid_errors) {
      sleep_random_inhibit_delay(hs_->get_clock());
      return std::make_pair(
          pcp::api::HttpStatus::OK,
          pcp::Json{{"sid", pcp::util::random_string(16)}});
    }

    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Phone number is already in use",
        pcp::api::Codes::THREEPID_IN_USE);
  }

  if (!config_->registration.account_threepid_delegate_msisdn.has_value() ||
      config_->registration.account_threepid_delegate_msisdn->empty()) {
    register_logger()->warning(
        "No upstream msisdn account_threepid_delegate configured on the server "
        "to handle this request");
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Registration by phone number is not supported on this homeserver");
  }

  const pcp::Json ret = identity_handler_->requestMsisdnToken(
      country, phone_number, client_secret, send_attempt, next_link);

  pcp::metrics::threepid_send_requests()
      .labels(pcp::metrics::LabelMap{
          {"type", "msisdn"},
          {"reason", "register"},
          {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name_},
      })
      .observe(static_cast<double>(send_attempt));

  return std::make_pair(pcp::api::HttpStatus::OK, ret);
}

// --- RegistrationSubmitTokenServlet ---

RegistrationSubmitTokenServlet::RegistrationSubmitTokenServlet(HomeServer& hs)
    : config_(&hs.get_config()),
      clock_(&hs.get_clock()),
      store_(hs.get_datastore()) {
  PATTERN = client_patterns(
      "/registration/(?P<medium>[^/]*)/submit_token$",
      /*releases=*/{},
      /*unstable=*/true);

  if (config_->email.can_verify_email) {
    failure_email_template_ =
        config_->email.email_registration_template_failure_html;
  }
}

pcp::http::ServletResult RegistrationSubmitTokenServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string medium = get_path_capture_or_empty(request, "medium");
  if (medium != "email") {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "This medium is currently not supported for registration");
  }

  if (!config_->email.can_verify_email) {
    register_logger()->warning(
        "User registration via email has been disabled due to lack of email config");
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Email-based registration is disabled on this server");
  }

  const std::string sid = pcp::http::parse_string_required(request, "sid");
  const std::string client_secret =
      pcp::http::parse_string_required(request, "client_secret");
  validate_client_secret_or_throw(client_secret);
  const std::string token = pcp::http::parse_string_required(request, "token");

  int status_code = pcp::api::HttpStatus::OK;
  std::string html;

  try {
    const std::optional<std::string> next_link =
        store_->registration->validate_threepid_session(
            sid, client_secret, token, clock_->time_msec());

    if (next_link.has_value() && !next_link->empty()) {
      if (next_link->starts_with("file:///")) {
        register_logger()->warning(
            "Not redirecting to next_link as it is a local file: address");
      } else {
        pcp::http::respond_with_redirect(
            request, *next_link, pcp::api::HttpStatus::FOUND);
        return std::nullopt;
      }
    }

    html = config_->email.email_registration_template_success_html_content
               .value_or(
                   "<!DOCTYPE html><html><body>"
                   "<p>Your email address has been validated.</p>"
                   "</body></html>");
    status_code = pcp::api::HttpStatus::OK;
  } catch (const pcp::api::ThreepidValidationError& e) {
    status_code = e.code;
    const pcp::Json template_vars = {{"failure_reason", e.msg}};
    html = render_template_or_default(
        failure_email_template_,
        template_vars,
        "<!DOCTYPE html><html><body><p>" + pcp::http::html_escape(e.msg) +
            "</p></body></html>");
  }

  pcp::http::respond_with_html(request, status_code, html);
  return std::nullopt;
}

// --- UsernameAvailabilityRestServlet ---

UsernameAvailabilityRestServlet::UsernameAvailabilityRestServlet(HomeServer& hs)
    : config_(&hs.get_config()),
      server_name_(hs.get_hostname()),
      registration_handler_(hs.get_registration_handler()),
      inhibit_user_in_use_error_(
          hs.get_config().registration.inhibit_user_in_use_error) {
  PATTERN = client_patterns("/register/available$");

  pcp::util::FederationRateLimitConfig rl_cfg;
  rl_cfg.window_size = 2000;
  rl_cfg.sleep_limit = 1;
  rl_cfg.sleep_delay = 1000;
  rl_cfg.reject_limit = 1;
  rl_cfg.concurrent = 1;

  ratelimiter_ = std::make_unique<pcp::util::FederationRateLimiter>(
      server_name_, hs.get_clock(), rl_cfg);
}

pcp::http::ServletResult UsernameAvailabilityRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  if (!config_->registration.enable_registration) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Registration has been disabled",
        pcp::api::Codes::FORBIDDEN);
  }

  if (inhibit_user_in_use_error_) {
    return std::make_pair(pcp::api::HttpStatus::OK,
                          pcp::Json{{"available", true}});
  }

  const std::string ip = request.get_client_ip();
  pcp::util::RateLimitGuard guard;
  try {
    guard = ratelimiter_->ratelimit(ip);
    guard.wait();
  } catch (const pcp::util::RateLimitExceededError& e) {
    throw pcp::api::LimitExceededError(
        e.limiter_name(),
        pcp::api::HttpStatus::TOO_MANY_REQUESTS,
        e.retry_after_ms());
  }

  const std::string username =
      pcp::http::parse_string_required(request, "username");
  (void)registration_handler_->check_username(username);

  return std::make_pair(pcp::api::HttpStatus::OK,
                        pcp::Json{{"available", true}});
}

// --- RegistrationTokenValidityRestServlet ---

RegistrationTokenValidityRestServlet::RegistrationTokenValidityRestServlet(
    HomeServer& hs)
    : config_(&hs.get_config()),
      store_(hs.get_datastore()),
      ratelimit_store_(
          std::make_unique<pcp::handlers::AuthRatelimitStoreAdapter>(store_)) {
  PATTERN = client_patterns(
      "/register/m\\.login\\.registration_token/validity$",
      /*releases=*/{"v1"},
      /*unstable=*/true);

  ratelimiter_ = std::make_unique<pcp::api::Ratelimiter>(
      ratelimit_store_.get(),
      hs.get_clock(),
      config_->ratelimiting.rc_registration_token_validity,
      &hs.get_module_api_callbacks()->ratelimit);
}

pcp::http::ServletResult RegistrationTokenValidityRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  ratelimiter_->ratelimit(request.get_client_ip());

  if (!config_->registration.enable_registration) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Registration has been disabled",
        pcp::api::Codes::FORBIDDEN);
  }

  const std::string token = pcp::http::parse_string_required(request, "token");
  const bool valid = store_->registration->registration_token_is_valid(token);

  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json{{"valid", valid}});
}

// --- RegisterRestServlet ---

RegisterRestServlet::RegisterRestServlet(HomeServer& hs)
    : hs_(&hs),
      config_(&hs.get_config()),
      store_(hs.get_datastore()),
      auth_handler_(hs.get_auth_handler()),
      registration_handler_(hs.get_registration_handler()),
      ratelimiter_(hs.get_registration_ratelimiter()),
      password_policy_handler_(hs.get_password_policy_handler()),
      clock_(&hs.get_clock()),
      password_auth_provider_(hs.get_password_auth_provider()),
      registration_enabled_(hs.get_config().registration.enable_registration),
      refresh_tokens_enabled_(
          hs.get_config().registration.refreshable_access_token_lifetime.has_value()),
      inhibit_user_in_use_error_(
          hs.get_config().registration.inhibit_user_in_use_error),
      require_approval_(
          hs.get_config().experimental.msc3866.enabled &&
          hs.get_config().experimental.msc3866.require_approval_for_new_accounts),
      registration_flows_(
          calculate_registration_flows(hs.get_config(), *auth_handler_)) {
  PATTERN = client_patterns("/register$");
}

pcp::http::ServletResult RegisterRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  return interactive_auth_handler([&]() -> pcp::http::ServletResult {
    pcp::Json body = pcp::http::parse_json_object_from_request(request);
    // Проверяем структуру поля `auth` через UserInteractiveAuthBody, сохраняя исходное тело.
    (void)pcp::http::validate_json_object<pcp::types::UserInteractiveAuthBody>(
        body);

    const std::string client_addr = request.get_client_ip();

    ratelimiter_->ratelimit(
        /*requester=*/std::nullopt,
        client_addr,
        /*rate_hz=*/std::nullopt,
        /*burst_count=*/std::nullopt,
        /*update=*/false);

    const std::string kind =
        pcp::http::parse_string_or(request, "kind", "user");

    if (kind == "guest") {
      return do_guest_registration(body, client_addr);
    }
    if (kind != "user") {
      throw pcp::api::UnrecognizedRequestError(
          "Do not understand membership kind: " + kind);
    }

    // Проверяем флаг refresh_token.
    bool client_requested_refresh_tokens = false;
    if (body.contains("refresh_token")) {
      if (!body.at("refresh_token").is_boolean()) {
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::BAD_REQUEST,
            "`refresh_token` should be true or false.");
      }
      client_requested_refresh_tokens = body.at("refresh_token").get<bool>();
    }
    const bool should_issue_refresh_token =
        refresh_tokens_enabled_ && client_requested_refresh_tokens;

    // Базовая проверка username до сохранения тела в сессии UIAA.
    std::optional<std::string> desired_username;
    if (body.contains("username")) {
      if (!body.at("username").is_string() ||
          utf8_codepoint_length(body.at("username").get<std::string>()) > 512) {
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::BAD_REQUEST, "Invalid username");
      }
      desired_username = body.at("username").get<std::string>();
    }

    // == Регистрация пользователя сервисом приложений (Application Service) ==
    const bool is_as_registration =
        body.contains("type") && body.at("type").is_string() &&
        body.at("type").get<std::string>() ==
            pcp::api::APP_SERVICE_REGISTRATION_TYPE;

    if (is_as_registration) {
      if (!request_has_access_token(request)) {
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::BAD_REQUEST,
            "Appservice token must be provided when using a type of "
            "m.login.application_service");
      }

      const std::string access_token =
          get_access_token_from_synapse_request(request);

      if (!desired_username.has_value()) {
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::BAD_REQUEST,
            "Desired Username is missing or not a string");
      }

      pcp::Json result = do_appservice_registration(
          *desired_username, access_token, body, should_issue_refresh_token);
      return std::make_pair(pcp::api::HttpStatus::OK, std::move(result));
    }

    if (request_has_access_token(request)) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "An access token should not be provided on requests to /register "
          "(except if type is m.login.application_service)");
    }

    // == Обычная регистрация пользователя ==
    if (!registration_enabled_) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::FORBIDDEN,
          "Registration has been disabled",
          pcp::api::Codes::FORBIDDEN);
    }

    if (desired_username.has_value()) {
      desired_username = pcp::util::unicode_lowercase_utf8(*desired_username);
    }

    std::optional<std::string> guest_access_token;
    if (body.contains("guest_access_token") &&
        body.at("guest_access_token").is_string()) {
      guest_access_token = body.at("guest_access_token").get<std::string>();
    }

    // Извлекаем и удаляем открытый пароль из тела до сохранения clientdict в сессии UIAA.
    std::optional<std::string> password;
    if (body.contains("password")) {
      const pcp::Json pwd_val = body.at("password");
      body.erase("password");
      if (!pwd_val.is_null()) {
        if (!pwd_val.is_string() ||
            utf8_codepoint_length(pwd_val.get<std::string>()) > 512) {
          throw pcp::api::SynapseError(
              pcp::api::HttpStatus::BAD_REQUEST, "Invalid password");
        }
        password = pwd_val.get<std::string>();
        password_policy_handler_->validate_password(*password);
      }
    }

    if (body.contains("initial_device_display_name") && !password.has_value()) {
      // Обход клиентской ошибки, когда клиент присылает только initial_device_display_name
      // без пароля и перезаписывает исходные параметры регистрации.
      register_logger()->warning(
          "Ignoring initial_device_display_name without password");
      body.erase("initial_device_display_name");
    }

    std::optional<std::string> session_id = extract_ui_auth_session_id(body);
    std::optional<std::string> registered_user_id;
    std::optional<std::string> password_hash;
    if (session_id.has_value()) {
      const pcp::Json reg_uid_json = auth_handler_->get_session_data(
          *session_id,
          std::string(pcp::handlers::UIAuthSessionDataConstants::REGISTERED_USER_ID),
          nullptr);
      if (reg_uid_json.is_string() && !reg_uid_json.get<std::string>().empty()) {
        registered_user_id = reg_uid_json.get<std::string>();
      }

      const pcp::Json pwd_hash_json = auth_handler_->get_session_data(
          *session_id,
          std::string(pcp::handlers::UIAuthSessionDataConstants::PASSWORD_HASH),
          nullptr);
      if (pwd_hash_json.is_string() && !pwd_hash_json.get<std::string>().empty()) {
        password_hash = pwd_hash_json.get<std::string>();
      }
    }

    if (desired_username.has_value()) {
      (void)registration_handler_->check_username(
          *desired_username,
          guest_access_token,
          registered_user_id,
          inhibit_user_in_use_error_);
    }

    const pcp::Json authdict = extract_auth_dict(body);
    pcp::Json clientdict = body;
    clientdict.erase("auth");

    std::map<std::string, pcp::Json> auth_result;
    pcp::Json params;
    std::string completed_session_id;
    try {
      std::tie(auth_result, params, completed_session_id) =
          auth_handler_->check_ui_auth(
              registration_flows_,
              optional_client_ip(request),
              authdict,
              clientdict,
              request.raw_uri,
              request.method,
              "register a new account",
              optional_user_agent(request));
    } catch (const pcp::api::InteractiveAuthIncompleteError& e) {
      // Хешируем и сохраняем пароль в сессии UIAA, чтобы клиенту не пришлось
      // передавать его повторно на следующих шагах.
      if (!password_hash.has_value() && password.has_value() &&
          !password->empty()) {
        password_hash = auth_handler_->hash(*password);
        auth_handler_->set_session_data(
            e.session_id,
            std::string(pcp::handlers::UIAuthSessionDataConstants::PASSWORD_HASH),
            pcp::Json(*password_hash));
      }
      throw;
    }

    // Проверяем, что подтверждённые 3PID разрешены на этом сервере.
    const std::array<std::string_view, 2> threepid_login_types = {
        pcp::api::LoginType::EMAIL_IDENTITY,
        pcp::api::LoginType::MSISDN,
    };
    for (const std::string_view login_type : threepid_login_types) {
      const auto it = auth_result.find(std::string(login_type));
      if (it != auth_result.end() && it->second.is_object()) {
        const std::string medium = it->second.value("medium", "");
        const std::string address = it->second.value("address", "");
        if (!check_3pid_allowed(*hs_, medium, address, /*registration=*/true)) {
          throw pcp::api::SynapseError(
              pcp::api::HttpStatus::FORBIDDEN,
              "Third party identifiers (email/phone numbers) are not authorized "
              "on this server",
              pcp::api::Codes::THREEPID_DENIED);
        }
      }
    }

    bool registered = false;
    if (registered_user_id.has_value()) {
      register_logger()->infof(
          "Already registered user ID %s for this session",
          registered_user_id->c_str());
      registered = false;
    } else {
      // Если передан открытый пароль в текущем запросе — используем его;
      // иначе применяем ранее вычисленный password_hash из сессии UIAA.
      const bool has_plaintext_password =
          password.has_value() && !password->empty();
      if (!has_plaintext_password &&
          (!password_hash.has_value() || password_hash->empty())) {
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::BAD_REQUEST,
            "Missing params: password",
            pcp::api::Codes::MISSING_PARAM);
      }

      std::optional<std::string> resolved_username =
          password_auth_provider_->get_username_for_registration(
              auth_result, params);

      if (!resolved_username.has_value() && params.is_object() &&
          params.contains("username") && params.at("username").is_string()) {
        resolved_username = params.at("username").get<std::string>();
      }

      if (params.is_object() && params.contains("guest_access_token") &&
          params.at("guest_access_token").is_string()) {
        guest_access_token = params.at("guest_access_token").get<std::string>();
      } else {
        guest_access_token = std::nullopt;
      }

      if (resolved_username.has_value()) {
        resolved_username =
            pcp::util::unicode_lowercase_utf8(*resolved_username);
      }

      std::optional<pcp::Json> threepid;
      if (!auth_result.empty()) {
        if (const auto email_it = auth_result.find(
                std::string(pcp::api::LoginType::EMAIL_IDENTITY));
            email_it != auth_result.end() && email_it->second.is_object()) {
          threepid = email_it->second;
        }

        // Повторная проверка, что 3PID не занят другой учётной записью.
        for (const std::string_view login_type : threepid_login_types) {
          const auto it = auth_result.find(std::string(login_type));
          if (it != auth_result.end() && it->second.is_object()) {
            const std::string medium = it->second.value("medium", "");
            std::string address = it->second.value("address", "");
            if (medium == "email") {
              try {
                address = pcp::util::canonicalise_email(address);
              } catch (const std::invalid_argument& e) {
                throw pcp::api::SynapseError(
                    pcp::api::HttpStatus::BAD_REQUEST, e.what());
              }
            }
            const auto existing =
                store_->registration->get_user_id_by_threepid(medium, address);
            if (existing.has_value()) {
              throw pcp::api::SynapseError(
                  pcp::api::HttpStatus::BAD_REQUEST,
                  medium + " is already in use",
                  pcp::api::Codes::THREEPID_IN_USE);
            }
          }
        }
      }

      const auto entries =
          store_->ui_auth->get_user_agents_ips_to_ui_auth_session(
              completed_session_id);

      const std::optional<std::string> display_name =
          password_auth_provider_->get_displayname_for_registration(
              auth_result, params);

      pcp::handlers::RegisterUserOptions reg_opts;
      reg_opts.localpart = resolved_username;
      // Передаём открытый пароль только если он пришёл в этом запросе;
      // при наличии предвычисленного хеша из сессии UIAA записываем его
      // напрямую после регистрации, чтобы избежать двойного хеширования.
      if (has_plaintext_password) {
        reg_opts.password = password;
      }
      reg_opts.guest_access_token = guest_access_token;
      reg_opts.threepid = threepid;
      reg_opts.default_display_name = display_name;
      reg_opts.address = client_addr;
      reg_opts.user_agent_ips = entries;

      registered_user_id = registration_handler_->register_user(reg_opts);

      if (!has_plaintext_password && password_hash.has_value()) {
        store_->registration->user_set_password_hash(
            *registered_user_id, password_hash);
      }

      // Для зарезервированных 3PID добавляем пользователя в MAU до записи 3PID.
      if (threepid.has_value() &&
          pcp::config::is_threepid_reserved(
              config_->server.mau_limits_reserved_threepids, *threepid) &&
          store_->mau) {
        store_->mau->upsert_monthly_active_user(*registered_user_id);
      }

      auth_handler_->set_session_data(
          completed_session_id,
          std::string(pcp::handlers::UIAuthSessionDataConstants::REGISTERED_USER_ID),
          pcp::Json(*registered_user_id));

      registered = true;
    }

    pcp::Json return_dict = create_registration_details(
        *registered_user_id,
        params,
        /*is_appservice_ghost=*/false,
        should_issue_refresh_token);

    if (registered) {
      const pcp::Json reg_token_json = auth_handler_->get_session_data(
          completed_session_id,
          std::string(pcp::handlers::UIAuthSessionDataConstants::REGISTRATION_TOKEN),
          nullptr);
      if (reg_token_json.is_string() && !reg_token_json.get<std::string>().empty()) {
        const std::string reg_token = reg_token_json.get<std::string>();
        store_->registration->use_registration_token(reg_token);
        store_->ui_auth->mark_ui_auth_stage_complete(
            completed_session_id,
            std::string(pcp::api::LoginType::REGISTRATION_TOKEN),
            pcp::Json(true));
      }

      std::optional<std::string> access_token;
      if (return_dict.contains("access_token") &&
          return_dict.at("access_token").is_string()) {
        access_token = return_dict.at("access_token").get<std::string>();
      }

      registration_handler_->post_registration_actions(
          *registered_user_id, auth_result, access_token);

      if (require_approval_) {
        throw pcp::api::NotApprovedError(
            "This account needs to be approved by an administrator before it can "
            "be used.",
            pcp::api::ApprovalNoticeMedium::NONE);
      }
    }

    return std::make_pair(pcp::api::HttpStatus::OK, std::move(return_dict));
  });
}

pcp::Json RegisterRestServlet::do_appservice_registration(
    const std::string& username,
    const std::string& as_token,
    const pcp::Json& body,
    bool should_issue_refresh_token) {
  const std::string user_id =
      registration_handler_->appservice_register(username, as_token);

  const std::optional<pcp::config::ApplicationService> appservice =
      store_->appservice ? store_->appservice->get_app_service_by_token(as_token)
                         : std::nullopt;

  const bool inhibit_login =
      body.contains("inhibit_login") && body.at("inhibit_login").is_boolean() &&
      body.at("inhibit_login").get<bool>();

  if (appservice.has_value() && appservice->msc4190_device_management &&
      !inhibit_login) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "This appservice has MSC4190 enabled, so the inhibit_login parameter "
        "must be set to true.",
        pcp::api::Codes::APPSERVICE_LOGIN_UNSUPPORTED);
  }

  return create_registration_details(
      user_id, body, /*is_appservice_ghost=*/true, should_issue_refresh_token);
}

pcp::Json RegisterRestServlet::create_registration_details(
    const std::string& user_id,
    const pcp::Json& params,
    bool /*is_appservice_ghost*/,
    bool should_issue_refresh_token) {
  pcp::Json result = {
      {"user_id", user_id},
      {"home_server", hs_->get_hostname()},
  };

  const bool inhibit_login =
      params.is_object() && params.contains("inhibit_login") &&
      params.at("inhibit_login").is_boolean() &&
      params.at("inhibit_login").get<bool>();

  if (!inhibit_login && !require_approval_) {
    std::optional<std::string> device_id;
    if (params.is_object() && params.contains("device_id") &&
        params.at("device_id").is_string()) {
      device_id = params.at("device_id").get<std::string>();
    }
    std::optional<std::string> initial_display_name;
    if (params.is_object() && params.contains("initial_device_display_name") &&
        params.at("initial_device_display_name").is_string()) {
      initial_display_name =
          params.at("initial_device_display_name").get<std::string>();
    }

    const pcp::handlers::DeviceAuthResult device_res =
        registration_handler_->register_device(
            user_id,
            device_id,
            initial_display_name,
            /*is_guest=*/false,
            should_issue_refresh_token);

    result["access_token"] = device_res.access_token;
    result["device_id"] = device_res.device_id;

    if (device_res.access_token_expiration_ms.has_value()) {
      result["expires_in_ms"] =
          *device_res.access_token_expiration_ms - clock_->time_msec();
    }

    if (device_res.refresh_token.has_value()) {
      result["refresh_token"] = *device_res.refresh_token;
    }
  }

  return result;
}

std::pair<int, pcp::Json> RegisterRestServlet::do_guest_registration(
    const pcp::Json& params,
    const std::optional<std::string>& address) {
  if (!config_->registration.allow_guest_access) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN, "Guest access is disabled");
  }

  pcp::handlers::RegisterUserOptions opts;
  opts.make_guest = true;
  opts.address = address;
  const std::string user_id = registration_handler_->register_user(opts);

  // Гостям не разрешается указывать собственный device_id.
  const std::string guest_device_id(pcp::api::GUEST_DEVICE_ID);
  std::optional<std::string> initial_display_name;
  if (params.is_object() && params.contains("initial_device_display_name") &&
      params.at("initial_device_display_name").is_string()) {
    initial_display_name =
        params.at("initial_device_display_name").get<std::string>();
  }

  const pcp::handlers::DeviceAuthResult device_res =
      registration_handler_->register_device(
          user_id, guest_device_id, initial_display_name, /*is_guest=*/true);

  pcp::Json result = {
      {"user_id", user_id},
      {"device_id", device_res.device_id},
      {"access_token", device_res.access_token},
      {"home_server", hs_->get_hostname()},
  };

  if (device_res.access_token_expiration_ms.has_value()) {
    result["expires_in_ms"] =
        *device_res.access_token_expiration_ms - clock_->time_msec();
  }

  if (device_res.refresh_token.has_value()) {
    result["refresh_token"] = *device_res.refresh_token;
  }

  return std::make_pair(pcp::api::HttpStatus::OK, std::move(result));
}

// --- RegisterAppServiceOnlyRestServlet ---

RegisterAppServiceOnlyRestServlet::RegisterAppServiceOnlyRestServlet(
    HomeServer& hs)
    : registration_handler_(hs.get_registration_handler()),
      ratelimiter_(hs.get_registration_ratelimiter()) {
  PATTERN = client_patterns("/register$");
}

pcp::http::ServletResult RegisterAppServiceOnlyRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  return interactive_auth_handler([&]() -> pcp::http::ServletResult {
    const pcp::Json body = pcp::http::parse_json_object_from_request(request);

    const std::string client_addr = request.get_client_ip();
    ratelimiter_->ratelimit(
        /*requester=*/std::nullopt,
        client_addr,
        /*rate_hz=*/std::nullopt,
        /*burst_count=*/std::nullopt,
        /*update=*/false);

    const bool is_as_registration =
        body.contains("type") && body.at("type").is_string() &&
        body.at("type").get<std::string>() ==
            pcp::api::APP_SERVICE_REGISTRATION_TYPE;

    if (!is_as_registration) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::FORBIDDEN,
          "Registration has been disabled. Only m.login.application_service "
          "registrations are allowed.",
          pcp::api::Codes::FORBIDDEN);
    }

    const bool inhibit_login =
        body.contains("inhibit_login") &&
        body.at("inhibit_login").is_boolean() &&
        body.at("inhibit_login").get<bool>();
    if (!inhibit_login) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "This server uses OAuth2, so the inhibit_login parameter must be set "
          "to true for appservice registrations.",
          pcp::api::Codes::APPSERVICE_LOGIN_UNSUPPORTED);
    }

    const std::string kind =
        pcp::http::parse_string_or(request, "kind", "user");

    if (kind == "guest") {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::FORBIDDEN, "Guest access is disabled");
    }
    if (kind != "user") {
      throw pcp::api::UnrecognizedRequestError(
          "Do not understand membership kind: " + kind);
    }

    if (!body.contains("username") || !body.at("username").is_string() ||
        utf8_codepoint_length(body.at("username").get<std::string>()) > 512) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST, "Invalid username");
    }
    const std::string desired_username = body.at("username").get<std::string>();

    if (!request_has_access_token(request)) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Appservice token must be provided when using a type of "
          "m.login.application_service");
    }

    const std::string as_token = get_access_token_from_synapse_request(request);
    const std::string user_id =
        registration_handler_->appservice_register(desired_username, as_token);

    return std::make_pair(pcp::api::HttpStatus::OK,
                          pcp::Json{{"user_id", user_id}});
  });
}

// ============================================================================
// 6. Сервлеты учётной записи, пароля, 3PID, whoami и статуса (account.py)
// ============================================================================

EmailPasswordRequestTokenRestServlet::EmailPasswordRequestTokenRestServlet(
    HomeServer& hs)
    : hs_(&hs),
      server_name_(hs.get_hostname()),
      config_(&hs.get_config()),
      datastore_(hs.get_datastore()),
      identity_handler_(hs.get_identity_handler()) {
  PATTERN = client_patterns("/account/password/email/requestToken$");

  if (config_->email.can_verify_email) {
    mailer_ = make_verification_mailer(
        hs,
        config_->email.email_password_reset_template_html,
        config_->email.email_password_reset_template_text);
  }
}

pcp::http::ServletResult EmailPasswordRequestTokenRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  if (!config_->email.can_verify_email) {
    account_logger()->warning(
        "User password resets have been disabled due to lack of email config");
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Email-based password resets have been disabled on this server");
  }

  const auto body =
      pcp::http::parse_and_validate_json_object_from_request<
          pcp::types::EmailRequestTokenBody>(request);

  if (body.next_link.has_value() && !body.next_link->empty()) {
    assert_valid_next_link(*hs_, *body.next_link);
  }

  identity_handler_->ratelimit_request_token_requests(
      request.get_client_ip(), "email", body.email);

  const auto existing_user_id =
      datastore_->registration->get_user_id_by_threepid("email", body.email);

  if (!existing_user_id.has_value()) {
    if (config_->server.request_token_inhibit_3pid_errors) {
      sleep_random_inhibit_delay(hs_->get_clock());
      return std::make_pair(
          pcp::api::HttpStatus::OK,
          pcp::Json{{"sid", pcp::util::random_string(16)}});
    }

    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Email not found",
        pcp::api::Codes::THREEPID_NOT_FOUND);
  }

  const std::string sid = identity_handler_->send_threepid_validation(
      body.email,
      body.client_secret,
      body.send_attempt,
      [this](const std::string& addr,
             const std::string& token,
             const std::string& secret,
             const std::string& session_id) {
        if (mailer_) {
          mailer_->send_password_reset_mail(addr, token, secret, session_id);
        }
      },
      body.next_link);

  pcp::metrics::threepid_send_requests()
      .labels(pcp::metrics::LabelMap{
          {"type", "email"},
          {"reason", "password_reset"},
          {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name_},
      })
      .observe(static_cast<double>(body.send_attempt));

  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json{{"sid", sid}});
}

// --- PasswordRestServlet ---

PasswordRestServlet::PasswordRestServlet(HomeServer& hs)
    : auth_(hs.get_auth()),
      auth_handler_(hs.get_auth_handler()),
      datastore_(hs.get_datastore()),
      password_policy_handler_(hs.get_password_policy_handler()),
      set_password_handler_(hs.get_set_password_handler()) {
  PATTERN = client_patterns("/account/password$");
}

pcp::http::ServletResult PasswordRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  return interactive_auth_handler([&]() -> pcp::http::ServletResult {
    const pcp::Json raw_body =
        pcp::http::parse_json_object_from_request(request);

    // Валидируем PostBody: auth (optional AuthenticationData), logout_devices (StrictBool = true),
    // new_password (optional StrictStr, max_length = 512).
    std::optional<pcp::types::AuthenticationData> auth_data;
    if (raw_body.contains("auth") && !raw_body.at("auth").is_null()) {
      auth_data = pcp::types::AuthenticationData::from_json(raw_body.at("auth"));
    }

    const bool has_logout_devices = raw_body.contains("logout_devices");
    const bool parsed_logout_devices =
        parse_strict_bool_field(raw_body, "logout_devices", true);

    const std::optional<std::string> new_password =
        parse_optional_strict_string_field(raw_body, "new_password", 512);

    if (new_password.has_value()) {
      password_policy_handler_->validate_password(*new_password);
    }

    // Формируем словарь тела запроса для UIAA (exclude_unset=True, exclude={"new_password"}).
    pcp::Json uia_body = pcp::Json::object();
    if (raw_body.contains("auth")) {
      uia_body["auth"] =
          auth_data.has_value() ? auth_data->to_json() : pcp::Json(nullptr);
    }
    if (has_logout_devices) {
      uia_body["logout_devices"] = parsed_logout_devices;
    }

    std::optional<pcp::types::Requester> requester;
    std::string user_id;
    pcp::Json params = pcp::Json::object();
    std::optional<std::string> session_id;

    try {
      if (request_has_access_token(request)) {
        requester = authenticate_request(*auth_, request);
        user_id = requester->user_id;

        auto [completed, resolved_params] =
            auth_handler_->validate_user_via_ui_auth(
                *requester,
                request,
                uia_body,
                "modify your account password");
        (void)completed;
        params = std::move(resolved_params);
        if (auth_data.has_value() && auth_data->session.has_value() &&
            !auth_data->session->empty()) {
          session_id = auth_data->session;
        }
      } else {
        const pcp::Json authdict = extract_auth_dict(uia_body);
        pcp::Json clientdict = uia_body;
        clientdict.erase("auth");

        auto [result, resolved_params, resolved_session_id] =
            auth_handler_->check_ui_auth(
                {{std::string(pcp::api::LoginType::EMAIL_IDENTITY)}},
                optional_client_ip(request),
                authdict,
                clientdict,
                request.raw_uri,
                request.method,
                "modify your account password",
                optional_user_agent(request));
        params = std::move(resolved_params);
        session_id = std::move(resolved_session_id);

        const auto email_it =
            result.find(std::string(pcp::api::LoginType::EMAIL_IDENTITY));
        if (email_it != result.end() && email_it->second.is_object()) {
          pcp::Json threepid = email_it->second;
          if (!threepid.contains("medium") || !threepid.contains("address") ||
              !threepid.at("medium").is_string() ||
              !threepid.at("address").is_string()) {
            throw pcp::api::SynapseError(
                pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
                "Malformed threepid");
          }
          const std::string medium = threepid.at("medium").get<std::string>();
          std::string address = threepid.at("address").get<std::string>();
          if (medium == "email") {
            try {
              address = pcp::util::validate_email(address);
            } catch (const std::invalid_argument& e) {
              throw pcp::api::SynapseError(
                  pcp::api::HttpStatus::BAD_REQUEST, e.what());
            }
          }
          const auto threepid_user_id =
              datastore_->registration->get_user_id_by_threepid(medium, address);
          if (!threepid_user_id.has_value()) {
            throw pcp::api::SynapseError(
                pcp::api::HttpStatus::NOT_FOUND,
                "Email address not found",
                pcp::api::Codes::NOT_FOUND);
          }
          user_id = *threepid_user_id;
        } else {
          account_logger()->error("Auth succeeded but no known type!");
          throw pcp::api::SynapseError(
              pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
              "",
              pcp::api::Codes::UNKNOWN);
        }
      }
    } catch (const pcp::api::InteractiveAuthIncompleteError& e) {
      if (!new_password.has_value() || new_password->empty()) {
        throw;
      }

      const pcp::Json existing_hash = auth_handler_->get_session_data(
          e.session_id,
          std::string(pcp::handlers::UIAuthSessionDataConstants::PASSWORD_HASH),
          nullptr);
      if (existing_hash.is_string() && !existing_hash.get<std::string>().empty()) {
        throw;
      }

      const std::string new_password_hash = auth_handler_->hash(*new_password);
      auth_handler_->set_session_data(
          e.session_id,
          std::string(pcp::handlers::UIAuthSessionDataConstants::PASSWORD_HASH),
          pcp::Json(new_password_hash));
      throw;
    }

    // Если в текущем запросе передан новый пароль — используем его; иначе берём
    // ранее сохранённый хеш пароля из сессии UIAA.
    std::optional<std::string> password_hash;
    if (new_password.has_value() && !new_password->empty()) {
      password_hash = auth_handler_->hash(*new_password);
    } else if (session_id.has_value()) {
      const pcp::Json stored_hash = auth_handler_->get_session_data(
          *session_id,
          std::string(pcp::handlers::UIAuthSessionDataConstants::PASSWORD_HASH),
          nullptr);
      if (stored_hash.is_string() && !stored_hash.get<std::string>().empty()) {
        password_hash = stored_hash.get<std::string>();
      }
    }

    if (!password_hash.has_value() || password_hash->empty()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Missing params: password",
          pcp::api::Codes::MISSING_PARAM);
    }

    bool logout_devices = true;
    if (params.is_object() && params.contains("logout_devices") &&
        params.at("logout_devices").is_boolean()) {
      logout_devices = params.at("logout_devices").get<bool>();
    }

    set_password_handler_->set_password(
        user_id, password_hash, logout_devices, requester);

    return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
  });
}

// --- DeactivateAccountRestServlet ---

DeactivateAccountRestServlet::DeactivateAccountRestServlet(HomeServer& hs)
    : auth_(hs.get_auth()),
      auth_handler_(hs.get_auth_handler()),
      deactivate_account_handler_(hs.get_deactivate_account_handler()) {
  PATTERN = client_patterns("/account/deactivate$");
}

pcp::http::ServletResult DeactivateAccountRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  return interactive_auth_handler([&]() -> pcp::http::ServletResult {
    const pcp::Json raw_body =
        pcp::http::parse_json_object_from_request(request);

    std::optional<pcp::types::AuthenticationData> auth_data;
    if (raw_body.contains("auth") && !raw_body.at("auth").is_null()) {
      auth_data = pcp::types::AuthenticationData::from_json(raw_body.at("auth"));
    }
    const std::optional<std::string> id_server =
        parse_optional_strict_string_field(raw_body, "id_server");
    const bool has_erase = raw_body.contains("erase");
    const bool erase = parse_strict_bool_field(raw_body, "erase", false);

    const auto requester = authenticate_request(*auth_, request);

    // Сервисам приложений разрешается деактивировать собственных пользователей без UIAA.
    if (!requester.app_service_id.has_value()) {
      pcp::Json uia_body = pcp::Json::object();
      if (raw_body.contains("auth")) {
        uia_body["auth"] =
            auth_data.has_value() ? auth_data->to_json() : pcp::Json(nullptr);
      }
      if (raw_body.contains("id_server")) {
        uia_body["id_server"] =
            id_server.has_value() ? pcp::Json(*id_server) : pcp::Json(nullptr);
      }
      if (has_erase) {
        uia_body["erase"] = erase;
      }

      (void)auth_handler_->validate_user_via_ui_auth(
          requester, request, uia_body, "deactivate your account");
    }

    const std::string id_server_unbind_result =
        deactivate_account_handler_->deactivate_account(
            requester.user_id, erase, requester, id_server,
            /*by_admin=*/false);

    return std::make_pair(
        pcp::api::HttpStatus::OK,
        pcp::Json{{"id_server_unbind_result", id_server_unbind_result}});
  });
}

// --- EmailThreepidRequestTokenRestServlet ---

EmailThreepidRequestTokenRestServlet::EmailThreepidRequestTokenRestServlet(
    HomeServer& hs)
    : hs_(&hs),
      server_name_(hs.get_hostname()),
      config_(&hs.get_config()),
      identity_handler_(hs.get_identity_handler()),
      store_(hs.get_datastore()) {
  PATTERN = client_patterns("/account/3pid/email/requestToken$");

  if (config_->email.can_verify_email) {
    mailer_ = make_verification_mailer(
        hs,
        config_->email.email_add_threepid_template_html,
        config_->email.email_add_threepid_template_text);
  }
}

pcp::http::ServletResult EmailThreepidRequestTokenRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  if (!config_->registration.enable_3pid_changes) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "3PID changes are disabled on this server",
        pcp::api::Codes::FORBIDDEN);
  }

  if (!config_->email.can_verify_email) {
    account_logger()->warning(
        "Adding emails have been disabled due to lack of an email config");
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Adding an email to your account is disabled on this server",
        pcp::api::Codes::THREEPID_MEDIUM_NOT_SUPPORTED);
  }

  const auto body =
      pcp::http::parse_and_validate_json_object_from_request<
          pcp::types::EmailRequestTokenBody>(request);

  if (!check_3pid_allowed(*hs_, "email", body.email, /*registration=*/false)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Your email domain is not authorized on this server",
        pcp::api::Codes::THREEPID_DENIED);
  }

  identity_handler_->ratelimit_request_token_requests(
      request.get_client_ip(), "email", body.email);

  if (body.next_link.has_value() && !body.next_link->empty()) {
    assert_valid_next_link(*hs_, *body.next_link);
  }

  const auto existing_user_id =
      store_->registration->get_user_id_by_threepid("email", body.email);

  if (existing_user_id.has_value()) {
    if (config_->server.request_token_inhibit_3pid_errors) {
      sleep_random_inhibit_delay(hs_->get_clock());
      return std::make_pair(
          pcp::api::HttpStatus::OK,
          pcp::Json{{"sid", pcp::util::random_string(16)}});
    }

    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Email is already in use",
        pcp::api::Codes::THREEPID_IN_USE);
  }

  const std::string sid = identity_handler_->send_threepid_validation(
      body.email,
      body.client_secret,
      body.send_attempt,
      [this](const std::string& addr,
             const std::string& token,
             const std::string& secret,
             const std::string& session_id) {
        if (mailer_) {
          mailer_->send_add_threepid_mail(addr, token, secret, session_id);
        }
      },
      body.next_link);

  pcp::metrics::threepid_send_requests()
      .labels(pcp::metrics::LabelMap{
          {"type", "email"},
          {"reason", "add_threepid"},
          {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name_},
      })
      .observe(static_cast<double>(body.send_attempt));

  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json{{"sid", sid}});
}

// --- MsisdnThreepidRequestTokenRestServlet ---

MsisdnThreepidRequestTokenRestServlet::MsisdnThreepidRequestTokenRestServlet(
    HomeServer& hs)
    : hs_(&hs),
      server_name_(hs.get_hostname()),
      config_(&hs.get_config()),
      store_(hs.get_datastore()),
      identity_handler_(hs.get_identity_handler()) {
  PATTERN = client_patterns("/account/3pid/msisdn/requestToken$");
}

pcp::http::ServletResult MsisdnThreepidRequestTokenRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  if (!config_->registration.account_threepid_delegate_msisdn.has_value() ||
      config_->registration.account_threepid_delegate_msisdn->empty()) {
    account_logger()->warning(
        "No upstream msisdn account_threepid_delegate configured on the server "
        "to handle this request");
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Adding phone numbers to user account is not supported by this homeserver",
        pcp::api::Codes::THREEPID_MEDIUM_NOT_SUPPORTED);
  }

  const auto body =
      pcp::http::parse_and_validate_json_object_from_request<
          pcp::types::MsisdnRequestTokenBody>(request);

  const std::string msisdn =
      parse_phone_number_to_msisdn_or_throw(body.country, body.phone_number);
  account_logger()->infof("Request #%lld to verify ownership of %s",
                          static_cast<long long>(body.send_attempt),
                          msisdn.c_str());

  if (!check_3pid_allowed(*hs_, "msisdn", msisdn, /*registration=*/false)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Account phone numbers are not authorized on this server",
        pcp::api::Codes::THREEPID_DENIED);
  }

  identity_handler_->ratelimit_request_token_requests(
      request.get_client_ip(), "msisdn", msisdn);

  if (body.next_link.has_value() && !body.next_link->empty()) {
    assert_valid_next_link(*hs_, *body.next_link);
  }

  const auto existing_user_id =
      store_->registration->get_user_id_by_threepid("msisdn", msisdn);

  if (existing_user_id.has_value()) {
    if (config_->server.request_token_inhibit_3pid_errors) {
      sleep_random_inhibit_delay(hs_->get_clock());
      return std::make_pair(
          pcp::api::HttpStatus::OK,
          pcp::Json{{"sid", pcp::util::random_string(16)}});
    }

    account_logger()->infof("MSISDN %s is already in use by %s",
                            msisdn.c_str(),
                            existing_user_id->c_str());
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "MSISDN is already in use",
        pcp::api::Codes::THREEPID_IN_USE);
  }

  const pcp::Json ret = identity_handler_->requestMsisdnToken(
      body.country,
      body.phone_number,
      body.client_secret,
      body.send_attempt,
      body.next_link);

  pcp::metrics::threepid_send_requests()
      .labels(pcp::metrics::LabelMap{
          {"type", "msisdn"},
          {"reason", "add_threepid"},
          {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name_},
      })
      .observe(static_cast<double>(body.send_attempt));
  account_logger()->infof("MSISDN %s: got response from identity server: %s",
                          msisdn.c_str(),
                          ret.dump().c_str());

  return std::make_pair(pcp::api::HttpStatus::OK, ret);
}

// --- AddThreepidEmailSubmitTokenServlet ---

AddThreepidEmailSubmitTokenServlet::AddThreepidEmailSubmitTokenServlet(
    HomeServer& hs)
    : config_(&hs.get_config()),
      clock_(&hs.get_clock()),
      store_(hs.get_datastore()) {
  PATTERN = client_patterns(
      "/add_threepid/email/submit_token$", /*releases=*/{}, /*unstable=*/true);

  if (config_->email.can_verify_email) {
    failure_email_template_ =
        config_->email.email_add_threepid_template_failure_html;
  }
}

pcp::http::ServletResult AddThreepidEmailSubmitTokenServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  if (!config_->email.can_verify_email) {
    account_logger()->warning(
        "Adding emails have been disabled due to lack of an email config");
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Adding an email to your account is disabled on this server",
        pcp::api::Codes::THREEPID_MEDIUM_NOT_SUPPORTED);
  }

  const std::string sid = pcp::http::parse_string_required(request, "sid");
  const std::string token = pcp::http::parse_string_required(request, "token");
  const std::string client_secret =
      pcp::http::parse_string_required(request, "client_secret");
  validate_client_secret_or_throw(client_secret);

  int status_code = pcp::api::HttpStatus::OK;
  std::string html;

  try {
    const std::optional<std::string> next_link =
        store_->registration->validate_threepid_session(
            sid, client_secret, token, clock_->time_msec());

    if (next_link.has_value() && !next_link->empty()) {
      pcp::http::respond_with_redirect(
          request, *next_link, pcp::api::HttpStatus::FOUND);
      return std::nullopt;
    }

    html = config_->email.email_add_threepid_template_success_html_content
               .value_or(
                   "<!DOCTYPE html><html><body>"
                   "<p>Your email address has been validated.</p>"
                   "</body></html>");
    status_code = pcp::api::HttpStatus::OK;
  } catch (const pcp::api::ThreepidValidationError& e) {
    status_code = e.code;
    const pcp::Json template_vars = {{"failure_reason", e.msg}};
    html = render_template_or_default(
        failure_email_template_,
        template_vars,
        "<!DOCTYPE html><html><body><p>" + pcp::http::html_escape(e.msg) +
            "</p></body></html>");
  }

  pcp::http::respond_with_html(request, status_code, html);
  return std::nullopt;
}

// --- AddThreepidMsisdnSubmitTokenServlet ---

AddThreepidMsisdnSubmitTokenServlet::AddThreepidMsisdnSubmitTokenServlet(
    HomeServer& hs)
    : config_(&hs.get_config()),
      identity_handler_(hs.get_identity_handler()) {
  PATTERN = client_patterns(
      "/add_threepid/msisdn/submit_token$", /*releases=*/{}, /*unstable=*/true);
}

pcp::http::ServletResult AddThreepidMsisdnSubmitTokenServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  if (!config_->registration.account_threepid_delegate_msisdn.has_value() ||
      config_->registration.account_threepid_delegate_msisdn->empty()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "This homeserver is not validating phone numbers. Use an identity "
        "server instead.");
  }

  const pcp::Json body = pcp::http::parse_json_object_from_request(request);
  const std::string client_secret = require_valid_client_secret_field(body);
  const std::string sid = require_strict_string_field(body, "sid");
  const std::string token = require_strict_string_field(body, "token");

  // Порядок аргументов IdentityHandler::proxy_msisdn_submit_token: (sid, client_secret, token).
  const pcp::Json response =
      identity_handler_->proxy_msisdn_submit_token(sid, client_secret, token);
  return std::make_pair(pcp::api::HttpStatus::OK, response);
}

// --- ThreepidRestServlet ---

ThreepidRestServlet::ThreepidRestServlet(HomeServer& hs)
    : config_(&hs.get_config()),
      identity_handler_(hs.get_identity_handler()),
      auth_(hs.get_auth()),
      auth_handler_(hs.get_auth_handler()),
      datastore_(hs.get_datastore()) {
  PATTERN = client_patterns("/account/3pid$");
}

pcp::http::ServletResult ThreepidRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const auto requester = authenticate_request(*auth_, request);
  const auto threepids =
      datastore_->registration->user_get_threepids(requester.user_id);

  pcp::Json arr = pcp::Json::array();
  for (const auto& t : threepids) {
    arr.push_back(pcp::Json{
        {"medium", t.medium},
        {"address", t.address},
        {"validated_at", t.validated_at},
        {"added_at", t.added_at},
    });
  }

  return std::make_pair(pcp::api::HttpStatus::OK,
                        pcp::Json{{"threepids", std::move(arr)}});
}

pcp::http::ServletResult ThreepidRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  if (config_->mas.enabled) {
    throw pcp::api::NotFoundError("Not found", pcp::api::Codes::UNRECOGNIZED);
  }

  if (!config_->registration.enable_3pid_changes) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "3PID changes are disabled on this server",
        pcp::api::Codes::FORBIDDEN);
  }

  const auto requester = authenticate_request(*auth_, request);
  const std::string& user_id = requester.user_id;
  const pcp::Json body = pcp::http::parse_json_object_from_request(request);

  pcp::Json threepid_creds;
  if (body.contains("threePidCreds") && !body.at("threePidCreds").is_null()) {
    threepid_creds = body.at("threePidCreds");
  } else if (body.contains("three_pid_creds") &&
             !body.at("three_pid_creds").is_null()) {
    threepid_creds = body.at("three_pid_creds");
  } else {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Missing param three_pid_creds",
        pcp::api::Codes::MISSING_PARAM);
  }

  if (!threepid_creds.is_object()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Param three_pid_creds must be a JSON object",
        pcp::api::Codes::INVALID_PARAM);
  }

  pcp::http::assert_params_in_dict(threepid_creds, {"client_secret", "sid"});
  const std::string sid = require_strict_string_field(threepid_creds, "sid");
  const std::string client_secret =
      require_valid_client_secret_field(threepid_creds);

  const pcp::Json validation_session =
      identity_handler_->validate_threepid_session(client_secret, sid);

  if (validation_session.is_object() &&
      validation_session.contains("medium") &&
      validation_session.contains("address") &&
      validation_session.contains("validated_at")) {
    auth_handler_->add_threepid(
        user_id,
        validation_session.at("medium").get<std::string>(),
        validation_session.at("address").get<std::string>(),
        validation_session.at("validated_at").get<std::int64_t>());
    return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
  }

  throw pcp::api::SynapseError(
      pcp::api::HttpStatus::BAD_REQUEST,
      "No validated 3pid session found",
      pcp::api::Codes::THREEPID_AUTH_FAILED);
}

// --- ThreepidAddRestServlet ---

ThreepidAddRestServlet::ThreepidAddRestServlet(HomeServer& hs)
    : config_(&hs.get_config()),
      identity_handler_(hs.get_identity_handler()),
      auth_(hs.get_auth()),
      auth_handler_(hs.get_auth_handler()) {
  PATTERN = client_patterns("/account/3pid/add$");
}

pcp::http::ServletResult ThreepidAddRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  return interactive_auth_handler([&]() -> pcp::http::ServletResult {
    if (!config_->registration.enable_3pid_changes) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "3PID changes are disabled on this server",
          pcp::api::Codes::FORBIDDEN);
    }

    const auto requester = authenticate_request(*auth_, request);
    const std::string& user_id = requester.user_id;
    const pcp::Json raw_body =
        pcp::http::parse_json_object_from_request(request);

    std::optional<pcp::types::AuthenticationData> auth_data;
    if (raw_body.contains("auth") && !raw_body.at("auth").is_null()) {
      auth_data = pcp::types::AuthenticationData::from_json(raw_body.at("auth"));
    }
    const std::string client_secret =
        require_valid_client_secret_field(raw_body);
    const std::string sid = require_strict_string_field(raw_body, "sid");

    pcp::Json uia_body = {
        {"client_secret", client_secret},
        {"sid", sid},
    };
    if (raw_body.contains("auth")) {
      uia_body["auth"] =
          auth_data.has_value() ? auth_data->to_json() : pcp::Json(nullptr);
    }

    (void)auth_handler_->validate_user_via_ui_auth(
        requester,
        request,
        uia_body,
        "add a third-party identifier to your account");

    const pcp::Json validation_session =
        identity_handler_->validate_threepid_session(client_secret, sid);

    if (validation_session.is_object() &&
        validation_session.contains("medium") &&
        validation_session.contains("address") &&
        validation_session.contains("validated_at")) {
      auth_handler_->add_threepid(
          user_id,
          validation_session.at("medium").get<std::string>(),
          validation_session.at("address").get<std::string>(),
          validation_session.at("validated_at").get<std::int64_t>());
      return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
    }

    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "No validated 3pid session found",
        pcp::api::Codes::THREEPID_AUTH_FAILED);
  });
}

// --- ThreepidBindRestServlet ---

ThreepidBindRestServlet::ThreepidBindRestServlet(HomeServer& hs)
    : identity_handler_(hs.get_identity_handler()), auth_(hs.get_auth()) {
  PATTERN = client_patterns("/account/3pid/bind$");
}

pcp::http::ServletResult ThreepidBindRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const pcp::Json body = pcp::http::parse_json_object_from_request(request);

  const std::string client_secret = require_valid_client_secret_field(body);
  const std::string id_access_token =
      require_strict_string_field(body, "id_access_token");
  const std::string id_server = require_strict_string_field(body, "id_server");
  const std::string sid = require_strict_string_field(body, "sid");

  const auto requester = authenticate_request(*auth_, request);
  const std::string& user_id = requester.user_id;

  (void)identity_handler_->bind_threepid(
      client_secret, sid, user_id, id_server, id_access_token);

  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
}

// --- ThreepidUnbindRestServlet ---

ThreepidUnbindRestServlet::ThreepidUnbindRestServlet(HomeServer& hs)
    : identity_handler_(hs.get_identity_handler()), auth_(hs.get_auth()) {
  PATTERN = client_patterns("/account/3pid/unbind$");
}

pcp::http::ServletResult ThreepidUnbindRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const auto requester = authenticate_request(*auth_, request);
  const pcp::Json body = pcp::http::parse_json_object_from_request(request);

  const std::string address = require_strict_string_field(body, "address");
  const std::string medium = require_strict_string_field(body, "medium");
  if (medium != "email" && medium != "msisdn") {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Parameter 'medium' must be 'email' or 'msisdn'",
        pcp::api::Codes::INVALID_PARAM);
  }
  const std::optional<std::string> id_server =
      parse_optional_strict_string_field(body, "id_server");

  const pcp::Json threepid = {
      {"medium", medium},
      {"address", address},
  };

  bool result = false;
  if (id_server.has_value() && !id_server->empty()) {
    result = identity_handler_->try_unbind_threepid_with_id_server(
        requester.user_id, threepid, *id_server);
  } else {
    result = identity_handler_->try_unbind_threepid(requester.user_id, threepid);
  }

  return std::make_pair(
      pcp::api::HttpStatus::OK,
      pcp::Json{{"id_server_unbind_result", result ? "success" : "no-support"}});
}

// --- ThreepidDeleteRestServlet ---

ThreepidDeleteRestServlet::ThreepidDeleteRestServlet(HomeServer& hs)
    : config_(&hs.get_config()),
      auth_(hs.get_auth()),
      auth_handler_(hs.get_auth_handler()),
      identity_handler_(hs.get_identity_handler()) {
  PATTERN = client_patterns("/account/3pid/delete$");
}

pcp::http::ServletResult ThreepidDeleteRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  if (!config_->registration.enable_3pid_changes) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "3PID changes are disabled on this server",
        pcp::api::Codes::FORBIDDEN);
  }

  const pcp::Json body = pcp::http::parse_json_object_from_request(request);
  const std::string address = require_strict_string_field(body, "address");
  const std::string medium = require_strict_string_field(body, "medium");
  if (medium != "email" && medium != "msisdn") {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Parameter 'medium' must be 'email' or 'msisdn'",
        pcp::api::Codes::INVALID_PARAM);
  }
  const std::optional<std::string> id_server =
      parse_optional_strict_string_field(body, "id_server");

  const auto requester = authenticate_request(*auth_, request);
  const std::string& user_id = requester.user_id;

  const pcp::Json threepid = {
      {"medium", medium},
      {"address", address},
  };

  bool unbind_ok = false;
  try {
    if (id_server.has_value() && !id_server->empty()) {
      unbind_ok = identity_handler_->try_unbind_threepid_with_id_server(
          user_id, threepid, *id_server);
    } else {
      unbind_ok = identity_handler_->try_unbind_threepid(user_id, threepid);
    }
  } catch (const std::exception& e) {
    account_logger()->errorf("Failed to remove threepid: %s", e.what());
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
        "Failed to remove threepid");
  }

  auth_handler_->delete_local_threepid(user_id, medium, address);

  return std::make_pair(
      pcp::api::HttpStatus::OK,
      pcp::Json{{"id_server_unbind_result",
                 unbind_ok ? "success" : "no-support"}});
}

// --- WhoamiRestServlet ---

WhoamiRestServlet::WhoamiRestServlet(HomeServer& hs) : auth_(hs.get_auth()) {
  PATTERN = client_patterns("/account/whoami$");
}

pcp::http::ServletResult WhoamiRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);

  pcp::Json response = {
      {"user_id", requester.user_id},
      {"is_guest", requester.is_guest},
  };

  // Сервисы приложений и аналогичные аккаунты не имеют device_id.
  if (requester.device_id.has_value()) {
    response["device_id"] = *requester.device_id;
  }

  return std::make_pair(pcp::api::HttpStatus::OK, std::move(response));
}

// --- AccountStatusRestServlet ---

AccountStatusRestServlet::AccountStatusRestServlet(HomeServer& hs)
    : auth_(hs.get_auth()), account_handler_(hs.get_account_handler()) {
  PATTERN = client_patterns(
      "/org\\.matrix\\.msc3720/account_status$",
      /*releases=*/{},
      /*unstable=*/true);
}

pcp::http::ServletResult AccountStatusRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  (void)authenticate_request(*auth_, request);

  const pcp::Json body = pcp::http::parse_json_object_from_request(request);
  if (!body.contains("user_ids") || !body.at("user_ids").is_array()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Parameter 'user_ids' must be a list of strings",
        body.contains("user_ids") ? pcp::api::Codes::INVALID_PARAM
                                  : pcp::api::Codes::MISSING_PARAM);
  }

  std::vector<std::string> user_ids;
  user_ids.reserve(body.at("user_ids").size());
  for (const auto& item : body.at("user_ids")) {
    if (!item.is_string()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Each element of 'user_ids' must be a string",
          pcp::api::Codes::INVALID_PARAM);
    }
    user_ids.push_back(item.get<std::string>());
  }

  auto [statuses, failures] =
      account_handler_->get_account_statuses(user_ids, /*allow_remote=*/true);

  return std::make_pair(
      pcp::api::HttpStatus::OK,
      pcp::Json{
          {"account_statuses", std::move(statuses)},
          {"failures", std::move(failures)},
      });
}

// ============================================================================
// 7. Срок действия учётных записей (synapse/rest/client/account_validity.py)
// ============================================================================

AccountValidityRenewServlet::AccountValidityRenewServlet(HomeServer& hs)
    : account_activity_handler_(hs.get_account_validity_handler()),
      account_renewed_template_(
          hs.get_config()
              .account_validity.account_validity_account_renewed_template),
      account_previously_renewed_template_(
          hs.get_config()
              .account_validity
              .account_validity_account_previously_renewed_template),
      invalid_token_template_(
          hs.get_config()
              .account_validity.account_validity_invalid_token_template) {
  PATTERN = client_patterns("/account_validity/renew$");
}

pcp::http::ServletResult AccountValidityRenewServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string renewal_token =
      pcp::http::parse_string_required(request, "token");

  const auto [token_valid, token_stale, expiration_ts] =
      account_activity_handler_->renew_account(renewal_token);

  const pcp::Json ctx = {{"expiration_ts", expiration_ts}};
  int status_code = pcp::api::HttpStatus::OK;
  std::string response;

  if (token_valid) {
    status_code = pcp::api::HttpStatus::OK;
    response = render_loaded_template_or_default(
        account_renewed_template_,
        ctx,
        "<!DOCTYPE html><html><body><p>Your account has been renewed.</p></body></html>");
  } else if (token_stale) {
    status_code = pcp::api::HttpStatus::OK;
    response = render_loaded_template_or_default(
        account_previously_renewed_template_,
        ctx,
        "<!DOCTYPE html><html><body><p>Your account has already been renewed.</p></body></html>");
  } else {
    status_code = pcp::api::HttpStatus::NOT_FOUND;
    response = render_loaded_template_or_default(
        invalid_token_template_,
        ctx,
        "<!DOCTYPE html><html><body><p>Invalid renewal token.</p></body></html>");
  }

  pcp::http::respond_with_html(request, status_code, response);
  return std::nullopt;
}

AccountValiditySendMailServlet::AccountValiditySendMailServlet(HomeServer& hs)
    : account_activity_handler_(hs.get_account_validity_handler()),
      auth_(hs.get_auth()) {
  PATTERN = client_patterns("/account_validity/send_mail$");
}

pcp::http::ServletResult AccountValiditySendMailServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const auto requester = authenticate_request(
      *auth_,
      request,
      /*allow_guest=*/false,
      /*allow_expired=*/true,
      /*allow_locked=*/false);

  account_activity_handler_->send_renewal_email_to_user(requester.user_id);

  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
}

// ============================================================================
// 8. Веб-fallback интерактивной аутентификации (synapse/rest/client/auth.py)
// ============================================================================

AuthRestServlet::AuthRestServlet(HomeServer& hs)
    : config_(&hs.get_config()),
      auth_(hs.get_auth()),
      auth_handler_(hs.get_auth_handler()),
      recaptcha_template_(hs.get_config().captcha.recaptcha_template),
      terms_template_(hs.get_config().consent.terms_template),
      registration_token_template_(
          hs.get_config().registration.registration_token_template),
      success_template_(hs.get_config().registration.fallback_success_template),
      msc4450_enabled_(hs.get_config().experimental.msc4450_enabled) {
  PATTERN = client_patterns(R"(/auth/(?P<stagetype>[\w\.]*)/fallback/web$)");
}

pcp::http::ServletResult AuthRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string stagetype = get_path_capture_or_empty(request, "stagetype");
  const std::optional<std::string> session =
      pcp::http::parse_string(request, "session");
  if (!session.has_value() || session->empty()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST, "No session supplied");
  }

  // MSC4450: query-параметр io.element.idp_id для выбора IdP при SSO UIAA.
  std::optional<std::string> idp_id;
  if (msc4450_enabled_) {
    idp_id = pcp::http::parse_string(request, "io.element.idp_id");
    if (idp_id.has_value() && stagetype != pcp::api::LoginType::SSO) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "idp_id can only be specified for the `m.login.sso` auth type",
          pcp::api::Codes::INVALID_PARAM);
    }
  }

  // Поддерживаем как стабильное имя стадии `m.oauth`, так и нестабильное
  // `org.matrix.cross_signing_reset` (MSC4312) при делегации аутентификации MAS.
  if (stagetype == "m.oauth" || stagetype == "org.matrix.cross_signing_reset") {
    if (config_->mas.enabled) {
      auto* mas_auth = dynamic_cast<pcp::api::MasAuth*>(auth_.get());
      if (mas_auth == nullptr) {
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
            "MAS auth is enabled but BaseAuth is not MasAuth");
      }
      const std::string url = mas_auth->account_management_url() +
                              "?action=org.matrix.cross_signing_reset";
      pcp::http::respond_with_redirect(request, url);
      return std::nullopt;
    }
  }

  std::string html;
  if (stagetype == pcp::api::LoginType::RECAPTCHA) {
    const std::string myurl = std::string(pcp::api::CLIENT_API_PREFIX) +
                              "/v3/auth/" +
                              std::string(pcp::api::LoginType::RECAPTCHA) +
                              "/fallback/web";
    pcp::Json ctx = {
        {"session", *session},
        {"myurl", myurl},
        {"sitekey",
         config_->captcha.recaptcha_public_key.has_value()
             ? pcp::Json(*config_->captcha.recaptcha_public_key)
             : pcp::Json(nullptr)},
    };
    html = render_loaded_template_or_default(
        recaptcha_template_,
        ctx,
        "<!DOCTYPE html><html><body><p>reCAPTCHA verification required.</p></body></html>");
  } else if (stagetype == pcp::api::LoginType::TERMS) {
    const std::string terms_url =
        config_->server.public_baseurl + "_matrix/consent?v=" +
        config_->consent.user_consent_version.value_or("");
    const std::string myurl = std::string(pcp::api::CLIENT_API_PREFIX) +
                              "/v3/auth/" +
                              std::string(pcp::api::LoginType::TERMS) +
                              "/fallback/web";
    pcp::Json ctx = {
        {"session", *session},
        {"terms_url", terms_url},
        {"myurl", myurl},
    };
    html = render_loaded_template_or_default(
        terms_template_,
        ctx,
        "<!DOCTYPE html><html><body><p>Please accept the terms.</p></body></html>");
  } else if (stagetype == pcp::api::LoginType::SSO) {
    // AuthHandler::start_sso_ui_auth читает query-параметр `idp_id` и сам
    // отправляет HTML-страницу подтверждения через respond_with_html.
    if (idp_id.has_value() && !request.has_arg("idp_id")) {
      request.query_params["idp_id"] = {*idp_id};
    }
    auth_handler_->start_sso_ui_auth(request, *session);
    return std::nullopt;
  } else if (stagetype == pcp::api::LoginType::REGISTRATION_TOKEN) {
    const std::string myurl =
        std::string(pcp::api::CLIENT_API_PREFIX) + "/r0/auth/" +
        std::string(pcp::api::LoginType::REGISTRATION_TOKEN) + "/fallback/web";
    pcp::Json ctx = {
        {"session", *session},
        {"myurl", myurl},
    };
    html = render_loaded_template_or_default(
        registration_token_template_,
        ctx,
        "<!DOCTYPE html><html><body><p>Registration token required.</p></body></html>");
  } else {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::NOT_FOUND, "Unknown auth stage type");
  }

  pcp::http::respond_with_html(request, pcp::api::HttpStatus::OK, html);
  return std::nullopt;
}

pcp::http::ServletResult AuthRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const std::string stagetype = get_path_capture_or_empty(request, "stagetype");
  const pcp::http::QueryArgsMap args = merged_request_args(request);
  const std::optional<std::string> session =
      pcp::http::parse_string_from_args(args, "session");
  if (!session.has_value() || session->empty()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST, "No session supplied");
  }

  std::string html;
  if (stagetype == pcp::api::LoginType::RECAPTCHA) {
    const std::optional<std::string> response =
        pcp::http::parse_string_from_args(args, "g-recaptcha-response");
    if (!response.has_value() || response->empty()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST, "No captcha response supplied");
    }

    // Включаем поле "type", чтобы AuthHandler::add_oob_auth выполнил проверку через RecaptchaChecker.
    const pcp::Json authdict = {
        {"type", std::string(pcp::api::LoginType::RECAPTCHA)},
        {"response", *response},
        {"session", *session},
    };

    try {
      auth_handler_->add_oob_auth(
          *session, std::string(pcp::api::LoginType::RECAPTCHA), authdict);
      html = render_loaded_template_or_default(
          success_template_,
          pcp::Json::object(),
          "<!DOCTYPE html><html><body><p>Authentication successful.</p></body></html>");
    } catch (const pcp::api::LoginError& e) {
      const std::string myurl = std::string(pcp::api::CLIENT_API_PREFIX) +
                                "/v3/auth/" +
                                std::string(pcp::api::LoginType::RECAPTCHA) +
                                "/fallback/web";
      const pcp::Json ctx = {
          {"session", *session},
          {"myurl", myurl},
          {"sitekey",
           config_->captcha.recaptcha_public_key.has_value()
               ? pcp::Json(*config_->captcha.recaptcha_public_key)
               : pcp::Json(nullptr)},
          {"error", e.msg},
      };
      html = render_loaded_template_or_default(
          recaptcha_template_,
          ctx,
          "<!DOCTYPE html><html><body><p>" + pcp::http::html_escape(e.msg) +
              "</p></body></html>");
    }
  } else if (stagetype == pcp::api::LoginType::TERMS) {
    const pcp::Json authdict = {
        {"type", std::string(pcp::api::LoginType::TERMS)},
        {"session", *session},
    };

    try {
      auth_handler_->add_oob_auth(
          *session, std::string(pcp::api::LoginType::TERMS), authdict);
      html = render_loaded_template_or_default(
          success_template_,
          pcp::Json::object(),
          "<!DOCTYPE html><html><body><p>Authentication successful.</p></body></html>");
    } catch (const pcp::api::LoginError& e) {
      const std::string terms_url =
          config_->server.public_baseurl + "_matrix/consent?v=" +
          config_->consent.user_consent_version.value_or("");
      const std::string myurl = std::string(pcp::api::CLIENT_API_PREFIX) +
                                "/v3/auth/" +
                                std::string(pcp::api::LoginType::TERMS) +
                                "/fallback/web";
      const pcp::Json ctx = {
          {"session", *session},
          {"terms_url", terms_url},
          {"myurl", myurl},
          {"error", e.msg},
      };
      html = render_loaded_template_or_default(
          terms_template_,
          ctx,
          "<!DOCTYPE html><html><body><p>" + pcp::http::html_escape(e.msg) +
              "</p></body></html>");
    }
  } else if (stagetype == pcp::api::LoginType::SSO) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::NOT_FOUND,
        "Fallback SSO auth does not support POST requests.");
  } else if (stagetype == pcp::api::LoginType::REGISTRATION_TOKEN) {
    const auto token_vals = pcp::http::parse_strings_from_args(
        args, "token", std::nullopt, /*required=*/true);
    const std::string token =
        (token_vals.has_value() && !token_vals->empty()) ? token_vals->front()
                                                         : std::string();
    const pcp::Json authdict = {
        {"type", std::string(pcp::api::LoginType::REGISTRATION_TOKEN)},
        {"session", *session},
        {"token", token},
    };

    try {
      auth_handler_->add_oob_auth(
          *session,
          std::string(pcp::api::LoginType::REGISTRATION_TOKEN),
          authdict);
      html = render_loaded_template_or_default(
          success_template_,
          pcp::Json::object(),
          "<!DOCTYPE html><html><body><p>Authentication successful.</p></body></html>");
    } catch (const pcp::api::LoginError& e) {
      const std::string myurl =
          std::string(pcp::api::CLIENT_API_PREFIX) + "/r0/auth/" +
          std::string(pcp::api::LoginType::REGISTRATION_TOKEN) +
          "/fallback/web";
      const pcp::Json ctx = {
          {"session", *session},
          {"myurl", myurl},
          {"error", e.msg},
      };
      html = render_loaded_template_or_default(
          registration_token_template_,
          ctx,
          "<!DOCTYPE html><html><body><p>" + pcp::http::html_escape(e.msg) +
              "</p></body></html>");
    }
  } else {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::NOT_FOUND, "Unknown auth stage type");
  }

  auth_logger()->debugf("Rendered fallback POST response for stage %s",
                        stagetype.c_str());
  pcp::http::respond_with_html(request, pcp::api::HttpStatus::OK, html);
  return std::nullopt;
}

// ============================================================================
// 9. AuthMetadataServlet (synapse/rest/client/auth_metadata.py)
// ============================================================================

AuthMetadataServlet::AuthMetadataServlet(HomeServer& hs)
    : config_(&hs.get_config()), auth_(hs.get_auth()) {
  PATTERN = client_patterns("/auth_metadata$", {"v1"}, /*unstable=*/false);
  auto unstable_patterns = client_patterns(
      "/org\\.matrix\\.msc2965/auth_metadata$",
      /*releases=*/{},
      /*unstable=*/true);
  PATTERN.insert(PATTERN.end(),
                 std::make_move_iterator(unstable_patterns.begin()),
                 std::make_move_iterator(unstable_patterns.end()));
}

pcp::http::ServletResult AuthMetadataServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  request.set_response_header(
      "Cache-Control",
      "public, max-age=600, s-maxage=3600, stale-while-revalidate=600");

  if (config_->mas.enabled) {
    auto* mas_auth = dynamic_cast<pcp::api::MasAuth*>(auth_.get());
    if (mas_auth == nullptr) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
          "MAS auth is enabled but BaseAuth is not MasAuth");
    }
    return std::make_pair(pcp::api::HttpStatus::OK, mas_auth->auth_metadata());
  }

  throw pcp::api::SynapseError(
      pcp::api::HttpStatus::NOT_FOUND,
      "OIDC discovery has not been configured on this homeserver",
      pcp::api::Codes::NOT_FOUND);
}

// ============================================================================
// 10. PasswordPolicyServlet (synapse/rest/client/password_policy.py)
// ============================================================================

PasswordPolicyServlet::PasswordPolicyServlet(HomeServer& hs)
    : policy_(hs.get_config().auth.password_policy),
      enabled_(hs.get_config().auth.password_policy_enabled) {
  PATTERN = client_patterns("/password_policy$");
}

pcp::http::ServletResult PasswordPolicyServlet::on_GET(
    pcp::http::SynapseRequest& /*request*/) {
  if (!enabled_ || !policy_.is_object() || policy_.empty()) {
    return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
  }

  static constexpr std::array<std::string_view, 5> kPolicyParams = {
      "minimum_length",
      "require_digit",
      "require_symbol",
      "require_lowercase",
      "require_uppercase",
  };

  pcp::Json policy = pcp::Json::object();
  for (const std::string_view param : kPolicyParams) {
    const std::string key(param);
    if (policy_.contains(key)) {
      policy["m." + key] = policy_.at(key);
    }
  }

  return std::make_pair(pcp::api::HttpStatus::OK, std::move(policy));
}

// ============================================================================
// 11. TokenRefreshRestServlet (synapse/rest/client/tokenrefresh.py)
// ============================================================================

TokenRefreshRestServlet::TokenRefreshRestServlet(HomeServer& /*hs*/) {
  PATTERN = client_patterns("/tokenrefresh$");
}

pcp::http::ServletResult TokenRefreshRestServlet::on_POST(
    pcp::http::SynapseRequest& /*request*/) {
  throw pcp::api::AuthError(
      pcp::api::HttpStatus::FORBIDDEN, "tokenrefresh is no longer supported.");
}

// ============================================================================
// 12. LoginTokenRequestServlet (synapse/rest/client/login_token_request.py)
// ============================================================================

LoginTokenRequestServlet::LoginTokenRequestServlet(HomeServer& hs)
    : auth_(hs.get_auth()),
      auth_handler_(hs.get_auth_handler()),
      token_timeout_ms_(hs.get_config().auth.login_via_existing_token_timeout),
      require_ui_auth_(hs.get_config().auth.login_via_existing_require_ui_auth),
      ratelimit_store_(std::make_unique<pcp::handlers::AuthRatelimitStoreAdapter>(
          hs.get_datastore())) {
  PATTERN = client_patterns("/login/get_token$", {"v1"}, /*unstable=*/false);
  auto unstable_patterns = client_patterns(
      "/org\\.matrix\\.msc3882/login/token$",
      /*releases=*/{},
      /*unstable=*/true);
  PATTERN.insert(PATTERN.end(),
                 std::make_move_iterator(unstable_patterns.begin()),
                 std::make_move_iterator(unstable_patterns.end()));

  // Жёсткий rate-limit: максимум 1 запрос в минуту на пользователя.
  pcp::api::RatelimitSettings cfg;
  cfg.key = "<login token request>";
  cfg.per_second = 1.0 / 60.0;
  cfg.burst_count = 1;

  ratelimiter_ = std::make_unique<pcp::api::Ratelimiter>(
      ratelimit_store_.get(),
      hs.get_clock(),
      cfg,
      &hs.get_module_api_callbacks()->ratelimit);
}

pcp::http::ServletResult LoginTokenRequestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  return interactive_auth_handler([&]() -> pcp::http::ServletResult {
    const auto requester = authenticate_request(*auth_, request);
    const pcp::Json body = pcp::http::parse_json_object_from_request(request);
    (void)pcp::http::validate_json_object<pcp::types::UserInteractiveAuthBody>(
        body);

    if (require_ui_auth_) {
      (void)auth_handler_->validate_user_via_ui_auth(
          requester,
          request,
          body,
          "issue a new access token for your account",
          /*can_skip_ui_auth=*/false);
    }

    // Применяем rate-limit строго после успешного прохождения UIAA.
    ratelimiter_->ratelimit(pcp::util::unicode_lowercase_utf8(requester.user_id));

    const std::string login_token =
        auth_handler_->create_login_token_for_user_id(
            requester.user_id, token_timeout_ms_);

    return std::make_pair(
        pcp::api::HttpStatus::OK,
        pcp::Json{
            {"login_token", login_token},
            {"expires_in", token_timeout_ms_ / 1000},
            {"expires_in_ms", token_timeout_ms_},
        });
  });
}

// ============================================================================
// 13. IdTokenServlet (synapse/rest/client/openid.py)
// ============================================================================

IdTokenServlet::IdTokenServlet(HomeServer& hs)
    : auth_(hs.get_auth()),
      store_(hs.get_datastore()),
      clock_(&hs.get_clock()),
      server_name_(hs.get_config().server.server_name) {
  PATTERN = client_patterns("/user/(?P<user_id>[^/]*)/openid/request_token$");
}

pcp::http::ServletResult IdTokenServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const std::string user_id = get_path_capture_or_empty(request, "user_id");
  const auto requester = authenticate_request(*auth_, request);

  if (user_id != requester.user_id) {
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Cannot request tokens for other users.");
  }

  // Проверяем, что тело запроса является корректным JSON-объектом.
  (void)pcp::http::parse_json_object_from_request(request);

  const std::string token = pcp::util::random_string(24);
  const std::int64_t ts_valid_until_ms = clock_->time_msec() + EXPIRES_MS;

  store_->openid->insert_open_id_token(token, ts_valid_until_ms, user_id);

  return std::make_pair(
      pcp::api::HttpStatus::OK,
      pcp::Json{
          {"access_token", token},
          {"token_type", "Bearer"},
          {"matrix_server_name", server_name_},
          {"expires_in", EXPIRES_MS / 1000},
      });
}

// ============================================================================
// Регистрация всех 14 модулей клиентских REST-сервлетов аутентификации и аккаунта
// ============================================================================

void register_auth_account_servlets(HomeServer& hs,
                                    pcp::http::HttpServer& http_server) {
  const auto& config = hs.get_config();
  const bool auth_delegated = config.mas.enabled;
  const bool is_main_process = !config.worker.worker_app.has_value();

  // 1. versions.py
  std::make_shared<VersionsRestServlet>(hs)->register_servlet(http_server);

  // 2. capabilities.py
  std::make_shared<CapabilitiesRestServlet>(hs)->register_servlet(http_server);

  // 3. login.py
  if (!auth_delegated) {
    std::make_shared<LoginRestServlet>(hs)->register_servlet(http_server);
    if (is_main_process &&
        config.registration.refreshable_access_token_lifetime.has_value()) {
      std::make_shared<RefreshTokenServlet>(hs)->register_servlet(http_server);
    }
    if (config.cas.cas_enabled || config.saml2.saml2_enabled ||
        config.oidc.oidc_enabled()) {
      std::make_shared<SsoRedirectServlet>(hs)->register_servlet(http_server);
    }
    if (config.cas.cas_enabled) {
      std::make_shared<CasTicketServlet>(hs)->register_servlet(http_server);
    }
  }

  // 4. logout.py
  if (!auth_delegated) {
    std::make_shared<LogoutRestServlet>(hs)->register_servlet(http_server);
    std::make_shared<LogoutAllRestServlet>(hs)->register_servlet(http_server);
  }

  // 5. register.py
  if (auth_delegated) {
    std::make_shared<RegisterAppServiceOnlyRestServlet>(hs)->register_servlet(
        http_server);
  } else {
    if (is_main_process) {
      std::make_shared<EmailRegisterRequestTokenRestServlet>(hs)
          ->register_servlet(http_server);
      std::make_shared<MsisdnRegisterRequestTokenRestServlet>(hs)
          ->register_servlet(http_server);
      std::make_shared<RegistrationSubmitTokenServlet>(hs)->register_servlet(
          http_server);
    }
    std::make_shared<UsernameAvailabilityRestServlet>(hs)->register_servlet(
        http_server);
    std::make_shared<RegistrationTokenValidityRestServlet>(hs)
        ->register_servlet(http_server);
    std::make_shared<RegisterRestServlet>(hs)->register_servlet(http_server);
  }

  // 6. account.py
  std::make_shared<ThreepidRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<WhoamiRestServlet>(hs)->register_servlet(http_server);

  if (!auth_delegated) {
    std::make_shared<DeactivateAccountRestServlet>(hs)->register_servlet(
        http_server);
  }

  if (is_main_process) {
    std::make_shared<ThreepidBindRestServlet>(hs)->register_servlet(http_server);
    std::make_shared<ThreepidUnbindRestServlet>(hs)->register_servlet(
        http_server);

    if (!auth_delegated) {
      std::make_shared<EmailPasswordRequestTokenRestServlet>(hs)
          ->register_servlet(http_server);
      std::make_shared<PasswordRestServlet>(hs)->register_servlet(http_server);
      std::make_shared<EmailThreepidRequestTokenRestServlet>(hs)
          ->register_servlet(http_server);
      std::make_shared<MsisdnThreepidRequestTokenRestServlet>(hs)
          ->register_servlet(http_server);
      std::make_shared<AddThreepidEmailSubmitTokenServlet>(hs)
          ->register_servlet(http_server);
      std::make_shared<AddThreepidMsisdnSubmitTokenServlet>(hs)
          ->register_servlet(http_server);
      std::make_shared<ThreepidAddRestServlet>(hs)->register_servlet(http_server);
      std::make_shared<ThreepidDeleteRestServlet>(hs)->register_servlet(
          http_server);
    }
  }

  if (config.experimental.msc3720_enabled) {
    std::make_shared<AccountStatusRestServlet>(hs)->register_servlet(http_server);
  }

  // 7. account_validity.py
  std::make_shared<AccountValidityRenewServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<AccountValiditySendMailServlet>(hs)->register_servlet(
      http_server);

  // 8. auth.py
  std::make_shared<AuthRestServlet>(hs)->register_servlet(http_server);

  // 9. auth_metadata.py
  if (auth_delegated) {
    std::make_shared<AuthMetadataServlet>(hs)->register_servlet(http_server);
  }

  // 10. password_policy.py
  std::make_shared<PasswordPolicyServlet>(hs)->register_servlet(http_server);

  // 11. tokenrefresh.py
  std::make_shared<TokenRefreshRestServlet>(hs)->register_servlet(http_server);

  // 12. login_token_request.py
  if (config.auth.login_via_existing_enabled) {
    std::make_shared<LoginTokenRequestServlet>(hs)->register_servlet(
        http_server);
  }

  // 13. openid.py
  std::make_shared<IdTokenServlet>(hs)->register_servlet(http_server);
}

void register_auth_account_servlets(HomeServer& hs,
                                    pcp::http::JsonResource& http_server) {
  register_auth_account_servlets(
      hs, static_cast<pcp::http::HttpServer&>(http_server));
}

void register_servlets(HomeServer& hs, pcp::http::JsonResource& http_server) {
  register_auth_account_servlets(hs, http_server);
}

}  // namespace pcp::rest::client
