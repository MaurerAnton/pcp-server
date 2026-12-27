#pragma once

// Обработчик единого входа (SSO), реестр провайдеров идентификации (IdP),
// сопоставление атрибутов пользователей, сессии выбора имени пользователя,
// загрузка аватаров SSO, подтверждение UIA/редиректа и отзыв сессий.
// Перевод synapse/handlers/sso.py (1340 строк) и вспомогательных методов SSO
// из synapse/handlers/auth.py, synapse/rest/synapse/client/{pick_idp,pick_username}.py
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/auth_blocking.hpp"
#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/urls.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/config/sso_oidc_saml.hpp"
#include "pcp/http/client.hpp"
#include "pcp/http/server.hpp"
#include "pcp/http/site.hpp"
#include "pcp/media/media_repository.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/module_api/module_api.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/async_helpers.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/macaroons.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp {
class HomeServer;
}  // namespace pcp

namespace pcp::handlers {

// ============================================================================
// Константы и метрики SSO (synapse/handlers/sso.py, auth.py, ui_auth/__init__.py)
// ============================================================================

// Имя cookie сессии сопоставления имени пользователя (username picker).
inline constexpr std::string_view USERNAME_MAPPING_SESSION_COOKIE_NAME =
    "synapse_username_mapping_session";

// Время жизни сессии выбора имени пользователя (15 минут в мс и секундах).
inline constexpr std::int64_t USERNAME_MAPPING_SESSION_LIFETIME_MS =
    15LL * 60LL * 1000LL;
inline constexpr std::int64_t USERNAME_MAPPING_SESSION_COOKIE_MAX_AGE_SEC =
    15LL * 60LL;

// Время жизни кэшированных дополнительных атрибутов SSO login_token (5 минут).
inline constexpr std::int64_t SSO_LOGIN_EXTRA_ATTRIBUTES_LIFETIME_MS =
    5LL * 60LL * 1000LL;

// Время жизни краткоживущего SSO login_token (2 минуты).
inline constexpr std::int64_t SHORT_TERM_LOGIN_TOKEN_LIFETIME_MS =
    2LL * 60LL * 1000LL;

// Периодичность очистки истёкших SSO-сессий в памяти (60 секунд).
inline constexpr double SSO_SESSION_EXPIRE_INTERVAL_SEC = 60.0;

// Максимальное число попыток дедупликации localpart при коллизиях (synapse/handlers/sso.py).
inline constexpr int SSO_MAX_USERNAME_ATTEMPTS = 1000;

// Ключ ожидаемого user_id в UIA-сессии (UIAuthSessionDataConstants.REQUEST_USER_ID).
inline constexpr std::string_view UI_AUTH_REQUEST_USER_ID_KEY = "request_user_id";

// Путь эндпоинта интерактивного выбора имени пользователя.
inline constexpr std::string_view PICK_USERNAME_PATH =
    "/_synapse/client/pick_username/";

// Путь эндпоинта выбора провайдера идентификации.
inline constexpr std::string_view PICK_IDP_PATH =
    "/_synapse/client/pick_idp";

// Префикс upload_name для дедупликации аватаров, загруженных через SSO.
inline constexpr std::string_view SSO_AVATAR_UPLOAD_NAME_PREFIX = "sso_avatar_";

// Счётчики Prometheus регистраций и входов через провайдеров SSO.
[[nodiscard]] pcp::metrics::Counter& sso_registration_counter();
[[nodiscard]] pcp::metrics::Counter& sso_login_counter();

// Инициализирует метки Prometheus для указанного auth_provider_id нулевыми значениями.
void init_counters_for_auth_provider(const std::string& auth_provider_id);

// ============================================================================
// Исключения SSO (synapse/handlers/sso.py)
// ============================================================================

// Ошибка сопоставления атрибутов внешнего пользователя в локальный профиль Matrix.
class MappingException : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// Ошибка конфигурации или инициализации подсистемы SSO / провайдера IdP.
class SsoSetupError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// ============================================================================
// Вспомогательные функции работы с Cookie, URL и требованиями атрибутов SSO
// ============================================================================

// Параметры заголовка Set-Cookie (RFC 6265).
struct CookieOptions {
  std::string path = "/";
  std::optional<std::int64_t> max_age_sec;
  std::optional<std::string> expires;
  std::optional<std::string> domain;
  bool secure = false;
  bool http_only = true;
  std::optional<std::string> same_site;
};

// Разбирает заголовок Cookie входящего HTTP-запроса в словарь (имя -> значение).
[[nodiscard]] std::map<std::string, std::string> parse_request_cookies(
    const pcp::http::SynapseRequest& request);

// Возвращает значение указанной cookie из входящего запроса (или std::nullopt).
[[nodiscard]] std::optional<std::string> get_request_cookie(
    const pcp::http::SynapseRequest& request,
    std::string_view cookie_name);

// Форматирует строку заголовка Set-Cookie и добавляет её в request.response.cookies.
void add_response_cookie(
    pcp::http::SynapseRequest& request,
    std::string_view name,
    std::string_view value,
    const CookieOptions& options = {});

// Удаляет cookie на клиенте (устанавливает пустое значение и Max-Age=0 / истёкший Expires).
void delete_response_cookie(
    pcp::http::SynapseRequest& request,
    std::string_view name,
    std::string_view path = "/",
    bool secure = false,
    const std::optional<std::string>& same_site = std::nullopt);

// Извлекает идентификатор сессии сопоставления имени пользователя из cookie запроса.
[[nodiscard]] std::optional<std::string>
get_username_mapping_session_cookie_from_request(
    const pcp::http::SynapseRequest& request);

// Добавляет query-параметр к URL с сохранением существующих параметров и фрагмента.
[[nodiscard]] std::string add_query_param_to_url(
    std::string_view url,
    std::string_view key,
    std::string_view value);

// Проверяет, разрешён ли клиентский URL перенаправления SSO по белому списку
// sso_client_whitelist (точное сравнение схемы и netloc, как в synapse/handlers/sso.py).
[[nodiscard]] bool is_allowed_sso_client_redirect_url(
    std::string_view redirect_url,
    const std::vector<std::string>& whitelist);

// Проверяет, соответствует ли набор атрибутов пользователя всем требованиям
// attribute_requirements провайдера (OIDC / SAML2 / CAS).
[[nodiscard]] bool check_required_attributes(
    const std::vector<pcp::config::SsoAttributeRequirement>& requirements,
    const std::map<std::string, std::vector<std::string>>& attributes);

// ============================================================================
// Модели данных SSO: UserAttributes, UsernameMappingSession, SsoLoginExtraAttributes
// ============================================================================

// Атрибуты пользователя Matrix, извлечённые MappingProvider из ответа внешнего IdP.
struct UserAttributes {
  std::optional<std::string> localpart;
  std::optional<std::string> display_name;
  std::vector<std::string> emails;
  // URL или MXC URI аватара пользователя (например, из OIDC userinfo.picture).
  std::optional<std::string> picture;
  // Произвольные дополнительные атрибуты, передаваемые клиенту/модулям после входа.
  pcp::Json extra_attributes = pcp::Json::object();
  // Признак необходимости интерактивного подтверждения/выбора localpart пользователем.
  bool confirm_localpart = false;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] bool operator==(const UserAttributes&) const = default;
};

// Сессия интерактивного выбора имени пользователя и принятия условий (mapping_session).
struct UsernameMappingSession {
  std::string session_id;
  std::string auth_provider_id;
  std::string remote_user_id;
  std::optional<std::string> auth_provider_session_id;
  std::string client_redirect_url;
  UserAttributes user_attributes;
  std::optional<std::string> suggested_localpart;
  bool require_terms_acceptance = false;
  bool terms_accepted = false;
  std::int64_t created_ts_ms = 0;
  std::int64_t expires_ts_ms = 0;

  [[nodiscard]] bool is_expired(std::int64_t now_ms) const noexcept {
    return now_ms >= expires_ts_ms;
  }

  [[nodiscard]] pcp::Json to_json() const;
};

// Временная запись дополнительных атрибутов SSO, привязанная к login_token.
struct SsoLoginExtraAttributes {
  pcp::Json attributes = pcp::Json::object();
  std::int64_t expires_ts_ms = 0;
};

// Результат успешного завершения SSO-логина.
struct SsoLoginCompletionResult {
  std::string user_id;
  std::string login_token;
  std::string redirect_url;
  bool confirmation_rendered = false;
  bool new_user = false;
};

// ============================================================================
// Абстрактные интерфейсы MappingProvider и SsoIdentityProvider (IdentityProvider)
// ============================================================================

// Обобщённый интерфейс провайдера сопоставления атрибутов внешнего IdP.
class MappingProvider {
 public:
  virtual ~MappingProvider() = default;

  // Извлекает стабильный внешний идентификатор пользователя из сырого ответа IdP.
  [[nodiscard]] virtual std::string get_remote_user_id(
      const pcp::Json& raw_user_info) const = 0;

  // Отображает атрибуты внешнего пользователя в UserAttributes (с учётом счётчика коллизий).
  [[nodiscard]] virtual UserAttributes map_user_attributes(
      const pcp::Json& raw_user_info,
      int failures = 0) const = 0;
};

// Абстрактный интерфейс провайдера идентификации SSO (перевод SsoIdentityProvider).
class SsoIdentityProvider {
 public:
  virtual ~SsoIdentityProvider() = default;

  // Уникальный идентификатор провайдера (например, "oidc", "oidc-google", "saml", "cas").
  [[nodiscard]] virtual std::string idp_id() const = 0;

  // Человекочитаемое имя провайдера для отображения на странице выбора IdP и в /login.
  [[nodiscard]] virtual std::string idp_name() const = 0;

  // Опциональный MXC URI иконки провайдера (MSC2858).
  [[nodiscard]] virtual std::optional<std::string> idp_icon() const {
    return std::nullopt;
  }

  // Опциональный идентификатор бренда провайдера (например, "org.matrix.apple").
  [[nodiscard]] virtual std::optional<std::string> idp_brand() const {
    return std::nullopt;
  }

  // Обрабатывает запрос начала SSO-потока и возвращает URL перенаправления на внешний IdP.
  // При необходимости устанавливает cookie состояния в `request`.
  [[nodiscard]] virtual std::string handle_redirect_request(
      pcp::http::SynapseRequest& request,
      const std::optional<std::string>& client_redirect_url,
      const std::optional<std::string>& ui_auth_session_id = std::nullopt) = 0;

  // Формирует JSON-описание провайдера для массива `identity_providers` ответа GET /_matrix/client/v3/login.
  [[nodiscard]] virtual pcp::Json to_login_flow_idp_json() const;
};

// Псевдоним с кратким именем интерфейса IdP.
using IdentityProvider = SsoIdentityProvider;

// ============================================================================
// Внедряемые зависимости SsoHandler (без циклических заголовков)
// ============================================================================

struct SsoHandlerDependencies {
  // Обязательные базовые зависимости.
  const pcp::config::HomeServerConfig* config = nullptr;
  pcp::util::Clock* clock = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store;

  // Опциональные инфраструктурные компоненты.
  std::shared_ptr<pcp::http::BaseHttpClient> http_client;
  std::shared_ptr<pcp::media::MediaRepository> media_repo;
  pcp::util::MacaroonGenerator* macaroon_generator = nullptr;
  pcp::api::AuthBlocking* auth_blocking = nullptr;
  pcp::HomeServer* homeserver = nullptr;

  // Опциональные хуки соседних обработчиков (при отсутствии используются встроенные реализации поверх DataStore).

  // Регистрация нового пользователя:
  // (localpart, threepids(medium, address), default_display_name, external_ids(provider, ext_id),
  //  consent_version, approved, shadow_banned) -> user_id.
  using RegisterUserFn = std::function<std::string(
      const std::string& localpart,
      const std::vector<std::pair<std::string, std::string>>& threepids,
      const std::optional<std::string>& default_display_name,
      const std::vector<std::pair<std::string, std::string>>& external_ids,
      const std::optional<std::string>& consent_version,
      bool approved,
      bool shadow_banned)>;

  // Проверка существования пользователя без учёта регистра (возвращает канонический user_id или nullopt).
  using CheckUserExistsFn = std::function<std::optional<std::string>(
      const std::string& user_id)>;

  // Валидация синтаксиса и эксклюзивных пространств имён нового localpart.
  using ValidateUsernameFn = std::function<void(const std::string& localpart)>;

  // Удаление списка устройств пользователя вместе с токенами доступа и уведомлением федерации.
  using DeleteDevicesFn = std::function<void(
      const std::string& user_id,
      const std::vector<std::string>& device_ids)>;

  // Обновление отображаемого имени пользователя в профиле и комнатах.
  using SetDisplaynameFn = std::function<void(
      const pcp::types::UserID& target_user,
      const pcp::types::Requester& requester,
      const std::string& displayname,
      bool by_admin)>;

  // Обновление URL аватара пользователя в профиле и комнатах.
  using SetAvatarUrlFn = std::function<void(
      const pcp::types::UserID& target_user,
      const pcp::types::Requester& requester,
      const std::string& avatar_url,
      bool by_admin)>;

  // Проверка регистрации модулем антиспама (SpamChecker.check_registration_for_spam).
  using CheckRegistrationSpamFn = std::function<pcp::module_api::RegistrationBehaviour(
      const std::optional<std::pair<std::string, std::string>>& email_threepid,
      const std::string& username,
      const std::vector<std::pair<std::string, std::string>>& request_info,
      const std::pair<std::string, std::string>& auth_provider_id)>;

  // Хук уведомления о завершении входа / регистрации через SSO.
  using OnSsoLoginCompleteFn = std::function<void(
      const std::string& user_id,
      const std::string& auth_provider_id,
      bool new_user)>;

  RegisterUserFn register_user_fn;
  CheckUserExistsFn check_user_exists_fn;
  ValidateUsernameFn validate_username_fn;
  DeleteDevicesFn delete_devices_fn;
  SetDisplaynameFn set_displayname_fn;
  SetAvatarUrlFn set_avatar_url_fn;
  CheckRegistrationSpamFn check_registration_spam_fn;
  OnSsoLoginCompleteFn on_sso_login_complete_fn;

  // Запускать ли фоновый таймер очистки истёкших SSO-сессий.
  bool start_background_tasks = true;
};

// ============================================================================
// SsoHandler (перевод synapse/handlers/sso.py)
// ============================================================================

class SsoHandler {
 public:
  // Фабрика атрибутов пользователя, вызываемая при регистрации с номером попытки failures.
  using UserAttributesFactory = std::function<UserAttributes(int failures)>;

  // Колбэк поиска «унаследованного» (grandfathered) существующего пользователя
  // по внешним данным при первом входе через SSO (возвращает MXID или std::nullopt).
  using GrandfatherUserFn = std::function<std::optional<std::string>()>;

  explicit SsoHandler(SsoHandlerDependencies deps);
  ~SsoHandler();

  SsoHandler(const SsoHandler&) = delete;
  SsoHandler& operator=(const SsoHandler&) = delete;

  // Корректно останавливает фоновые задачи очистки.
  void shutdown();

  // --- Реестр провайдеров идентификации (IdP) ---

  // Регистрирует провайдер SSO; выбрасывает SsoSetupError при дублировании idp_id.
  void register_identity_provider(std::shared_ptr<SsoIdentityProvider> idp);

  // Возвращает карту всех зарегистрированных провайдеров (idp_id -> IdP).
  [[nodiscard]] std::map<std::string, std::shared_ptr<SsoIdentityProvider>>
  get_identity_providers() const;

  // Возвращает провайдер по idp_id или nullptr, если не найден.
  [[nodiscard]] std::shared_ptr<SsoIdentityProvider> find_identity_provider(
      const std::string& idp_id) const;

  // Возвращает провайдер по idp_id или выбрасывает NotFoundError(404).
  [[nodiscard]] std::shared_ptr<SsoIdentityProvider> get_identity_provider(
      const std::string& idp_id) const;

  // Возвращает JSON-массив identity_providers для потока m.login.sso в GET /login.
  [[nodiscard]] pcp::Json get_login_flow_identity_providers() const;

  // --- Перенаправление входа и рендеринг HTML-страниц SSO ---

  // Обрабатывает GET /_matrix/client/v3/login/sso/redirect[/{idpId}].
  // При нескольких IdP без указанного idp_id рендерит страницу выбора IdP;
  // иначе перенаправляет на внешний IdP.
  void handle_sso_login_redirect(
      pcp::http::SynapseRequest& request,
      const std::optional<std::string>& idp_id,
      const std::string& client_redirect_url,
      const std::optional<std::string>& action = std::nullopt);

  // Рендерит страницу выбора провайдера идентификации (sso_login_idp_picker.html).
  void render_idp_picker(
      pcp::http::SynapseRequest& request,
      const std::string& client_redirect_url,
      const std::optional<std::string>& action = std::nullopt);

  // Рендерит страницу подтверждения повторной аутентификации UIA (sso_auth_confirm.html).
  void render_auth_confirmation(
      pcp::http::SynapseRequest& request,
      const std::string& session_id,
      const std::optional<std::string>& idp_id = std::nullopt);

  // Рендерит страницу подтверждения перенаправления на клиентский URL (sso_redirect_confirm.html)
  // либо выполняет немедленный редирект, если URL входит в sso_client_whitelist.
  bool render_redirect_confirmation(
      pcp::http::SynapseRequest& request,
      const std::string& redirect_url,
      const std::string& login_token);

  // Рендерит страницу интерактивного выбора имени пользователя и согласия с условиями.
  void render_username_picker(
      pcp::http::SynapseRequest& request,
      const UsernameMappingSession& session,
      const std::optional<std::string>& error = std::nullopt,
      int status_code = pcp::api::HttpStatus::OK);

  // Рендерит HTML-страницу ошибки SSO (sso_error.html).
  void render_error(
      pcp::http::SynapseRequest& request,
      const std::string& error,
      const std::optional<std::string>& error_description = std::nullopt,
      int status_code = pcp::api::HttpStatus::BAD_REQUEST);

  // Рендерит HTML-страницу деактивированной учётной записи (HTTP 403).
  void render_account_deactivated(pcp::http::SynapseRequest& request);

  // Рендерит HTML-страницу успешного завершения UIA через SSO (HTTP 200).
  void render_auth_success(pcp::http::SynapseRequest& request);

  // Рендерит HTML-страницу несовпадения пользователя при UIA через SSO (HTTP 403).
  void render_auth_bad_user(
      pcp::http::SynapseRequest& request,
      const std::string& expected_user_id,
      const std::string& actual_user_id);

  // --- Завершение SSO-входа и UIA ---

  // Обрабатывает возврат от внешнего IdP после успешной аутентификации:
  // маршрутизирует в UIA или login-поток в зависимости от наличия ui_auth_session_id.
  std::optional<SsoLoginCompletionResult> handle_sso_callback(
      pcp::http::SynapseRequest& request,
      const std::string& auth_provider_id,
      const std::string& remote_user_id,
      const std::optional<std::string>& client_redirect_url,
      const std::optional<std::string>& ui_auth_session_id,
      const UserAttributesFactory& user_attributes_fn,
      bool enable_registration = true,
      const std::optional<std::string>& auth_provider_session_id = std::nullopt,
      const GrandfatherUserFn& grandfather_user_fn = {});

  // Полный поток завершения SSO-входа: поиск существующего пользователя, grandfathering,
  // обновление профиля при sso_update_profile_information, создание mapping_session либо
  // немедленная регистрация и выдача login_token.
  std::optional<SsoLoginCompletionResult> complete_sso_login_request(
      pcp::http::SynapseRequest& request,
      const std::string& auth_provider_id,
      const std::string& remote_user_id,
      const std::string& client_redirect_url,
      const UserAttributesFactory& user_attributes_fn,
      bool enable_registration = true,
      const std::optional<std::string>& auth_provider_session_id = std::nullopt,
      const GrandfatherUserFn& grandfather_user_fn = {});

  // Выдаёт login_token, сохраняет extra_attributes, обновляет метрики и перенаправляет
  // клиента (либо рендерит страницу подтверждения редиректа).
  SsoLoginCompletionResult complete_sso_login(
      const std::string& registered_user_id,
      const std::string& auth_provider_id,
      pcp::http::SynapseRequest& request,
      const std::string& client_redirect_url,
      bool new_user = false,
      const std::optional<std::string>& auth_provider_session_id = std::nullopt,
      const pcp::Json& extra_attributes = pcp::Json::object());

  // Завершает этап User-Interactive Authentication (UIA) через SSO.
  bool complete_sso_ui_auth_request(
      pcp::http::SynapseRequest& request,
      const std::string& auth_provider_id,
      const std::string& remote_user_id,
      const std::string& ui_auth_session_id,
      const GrandfatherUserFn& grandfather_user_fn = {});

  // Псевдоним в стиле задания.
  bool complete_sso_ui_auth(
      pcp::http::SynapseRequest& request,
      const std::string& auth_provider_id,
      const std::string& remote_user_id,
      const std::string& ui_auth_session_id,
      const GrandfatherUserFn& grandfather_user_fn = {}) {
    return complete_sso_ui_auth_request(
        request,
        auth_provider_id,
        remote_user_id,
        ui_auth_session_id,
        grandfather_user_fn);
  }

  // --- Сессии выбора имени пользователя (mapping_session) и регистрация SSO ---

  // Возвращает активную (не истёкшую) сессию сопоставления по session_id (или std::nullopt).
  [[nodiscard]] std::optional<UsernameMappingSession> mapping_session(
      const std::string& session_id) const;

  // Возвращает активную сессию по session_id либо выбрасывает SynapseError(400/404).
  [[nodiscard]] UsernameMappingSession get_mapping_session(
      const std::string& session_id) const;

  // Извлекает активную сессию сопоставления по cookie входящего HTTP-запроса.
  [[nodiscard]] UsernameMappingSession get_mapping_session_from_request(
      const pcp::http::SynapseRequest& request) const;

  // Проверяет корректность и доступность localpart (без учёта регистра).
  [[nodiscard]] bool check_username_availability(
      const std::string& localpart) const;

  // Обрабатывает отправку выбранного имени пользователя из UI выбора localpart.
  SsoLoginCompletionResult handle_submit_username_request(
      pcp::http::SynapseRequest& request,
      const std::string& session_id,
      const std::string& localpart,
      bool use_display_name = true);

  // Фиксирует принятие условий использования в активной сессии сопоставления.
  void handle_terms_accepted(const std::string& session_id);

  // Регистрирует нового пользователя SSO с привязкой external_id, 3PID и аватаром.
  [[nodiscard]] std::string register_sso_user(
      const std::string& localpart,
      const std::string& auth_provider_id,
      const std::string& remote_user_id,
      const UserAttributes& user_attributes,
      bool shadow_banned = false,
      bool accepted_terms = false);

  // Скачивает внешний аватар по URL с проверкой размера и MIME-типа,
  // дедуплицирует по SHA-256 через MediaRepository и обновляет профиль пользователя.
  void set_avatar(const std::string& user_id, const std::string& picture_url);

  // Отзывает login-токены и удаляет все устройства, привязанные к (auth_provider_id, session_id).
  // Используется, в частности, при OIDC Back-Channel Logout.
  void revoke_sessions_for_provider_session_id(
      const std::string& auth_provider_id,
      const std::string& auth_provider_session_id);

  // Получает и/или изымает дополнительные атрибуты SSO, связанные с login_token.
  [[nodiscard]] std::optional<pcp::Json> get_sso_extra_attributes(
      const std::string& login_token) const;
  [[nodiscard]] std::optional<pcp::Json> consume_sso_extra_attributes(
      const std::string& login_token);

  // Принудительно очищает истёкшие mapping-сессии и кэш extra_attributes.
  void expire_sessions();

  // Геттеры конфигурации и зависимостей.
  [[nodiscard]] const pcp::config::HomeServerConfig& config() const noexcept {
    return *deps_.config;
  }
  [[nodiscard]] pcp::util::Clock& clock() const noexcept { return *deps_.clock; }
  [[nodiscard]] const std::shared_ptr<pcp::storage::main::DataStore>& store()
      const noexcept {
    return deps_.store;
  }

 private:
  // Проверяет, существует ли пользователь (с учётом внедрённого хука или DataStore).
  [[nodiscard]] std::optional<std::string> check_user_exists(
      const std::string& user_id) const;

  // Валидирует синтаксис localpart (хук или стандартная проверка Matrix).
  void validate_username_localpart(const std::string& localpart) const;

  // Обновляет профиль существующего пользователя при sso_update_profile_information == true.
  void maybe_update_user_profile(const std::string& user_id,
                                 const UserAttributes& user_attributes);

  // Создаёт и сохраняет UsernameMappingSession, устанавливая HttpOnly cookie на request.
  UsernameMappingSession create_mapping_session(
      pcp::http::SynapseRequest& request,
      const std::string& auth_provider_id,
      const std::string& remote_user_id,
      const std::optional<std::string>& auth_provider_session_id,
      const std::string& client_redirect_url,
      const UserAttributes& user_attributes,
      const std::optional<std::string>& suggested_localpart,
      bool require_terms_acceptance);

  // Удаляет mapping_session из памяти и отправляет cookie удаления в ответе.
  void clear_mapping_session(pcp::http::SynapseRequest& request,
                             const std::string& session_id);

  // Проверяет, допустим ли MIME-тип загружаемого аватара согласно конфигурации.
  [[nodiscard]] bool is_allowed_avatar_mimetype(
      const std::string& content_type) const;

  // Проверяет, должен ли пользователь принять условия использования при регистрации.
  [[nodiscard]] bool should_require_terms_acceptance() const noexcept;

  SsoHandlerDependencies deps_;
  std::string server_name_;
  std::string public_baseurl_;
  bool public_baseurl_is_https_ = false;

  // Линеаризатор по ключу "<auth_provider_id>:<remote_user_id>" для защиты от гонок регистрации.
  pcp::util::Linearizer sso_linearizer_;

  mutable std::mutex idps_mutex_;
  std::map<std::string, std::shared_ptr<SsoIdentityProvider>> identity_providers_;

  mutable std::mutex sessions_mutex_;
  std::map<std::string, UsernameMappingSession> username_mapping_sessions_;
  std::map<std::string, SsoLoginExtraAttributes> sso_login_extra_attributes_;

  std::shared_ptr<std::atomic<bool>> alive_flag_;
  std::shared_ptr<pcp::util::LoopingCall> expire_loop_;
};

}  // namespace pcp::handlers
