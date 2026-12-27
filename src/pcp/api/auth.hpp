#pragma once

// Аутентификация и авторизация запросов Client-Server API, сервисов приложений
// и делегированной OAuth2-аутентификации MAS
// (перевод synapse/api/auth/__init__.py, base.py, internal.py, mas.py
// из Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"
#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/util/clock.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pcp::api {

// ============================================================================
// Константы и метрики аутентификации (synapse/api/auth/__init__.py и mas.py)
// ============================================================================

// Гостевые пользователи всегда получают этот device_id.
inline constexpr std::string_view GUEST_DEVICE_ID = "guest_device";

// OAuth2 scopes по MSC2967.
inline constexpr std::string_view UNSTABLE_SCOPE_MATRIX_API =
    "urn:matrix:org.matrix.msc2967.client:api:*";
inline constexpr std::string_view UNSTABLE_SCOPE_MATRIX_DEVICE_PREFIX =
    "urn:matrix:org.matrix.msc2967.client:device:";
inline constexpr std::string_view STABLE_SCOPE_MATRIX_API =
    "urn:matrix:client:api:*";
inline constexpr std::string_view STABLE_SCOPE_MATRIX_DEVICE_PREFIX =
    "urn:matrix:client:device:";

// OAuth2 scope администратора Synapse (MAS).
inline constexpr std::string_view SYNAPSE_ADMIN_SCOPE = "urn:synapse:admin:*";

// Известные расширенные scope сервисов приложений (synapse.appservice.Scopes).
struct AppServiceScopes {
  static constexpr std::string_view QUERY_ROOM_MEMBERSHIP =
      "urn:matrix:client:io.element.msc4502:rooms:is_joined";
};

// Гистограмма времени ответа эндпоинта интроспекции MAS.
pcp::metrics::Histogram& introspection_response_timer();

// Ошибка проверки гостевого macaroon-токена.
class MacaroonError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// ============================================================================
// Значения и DTO без циклической зависимости от pcp/types, pcp/http, storage/
// ============================================================================

// Инициатор аутентифицированного запроса (автономный аналог synapse.types.Requester).
struct AuthRequester {
  std::string user_id;
  std::optional<std::int64_t> access_token_id;
  bool is_guest = false;
  std::unordered_set<std::string> scope;
  bool shadow_banned = false;
  std::optional<std::string> device_id;
  std::optional<std::string> app_service_id;
  // Сущность, прошедшая аутентификацию (отличается от user_id при puppeting).
  std::string authenticated_entity;

  [[nodiscard]] const std::string& effective_authenticated_entity()
      const noexcept {
    return authenticated_entity.empty() ? user_id : authenticated_entity;
  }

  bool operator==(const AuthRequester&) const = default;
};

// Фабричная функция (перевод synapse.types.create_requester).
[[nodiscard]] AuthRequester create_auth_requester(
    std::string user_id,
    std::optional<std::int64_t> access_token_id = std::nullopt,
    bool is_guest = false,
    std::unordered_set<std::string> scope = {},
    bool shadow_banned = false,
    std::optional<std::string> device_id = std::nullopt,
    std::optional<std::string> app_service_id = std::nullopt,
    std::optional<std::string> authenticated_entity = std::nullopt);

// Представление входящего HTTP-запроса для слоя аутентификации (аналог SynapseRequest).
struct AuthHttpRequest {
  std::unordered_map<std::string, std::vector<std::string>> query_args;
  std::unordered_map<std::string, std::vector<std::string>> headers;
  std::optional<std::string> client_ip;
  std::optional<AuthRequester> requester;

  // Регистронезависимый поиск сырых значений HTTP-заголовка.
  [[nodiscard]] std::vector<std::string> get_raw_headers(
      std::string_view header_name) const;

  // Возвращает первое значение query-параметра или std::nullopt.
  [[nodiscard]] std::optional<std::string> get_query_param(
      std::string_view param_name) const;

  // Проверяет наличие ключа query-параметра (даже если список значений пуст).
  [[nodiscard]] bool has_query_param(std::string_view param_name) const;

  // Возвращает значение заголовка User-Agent (или пустую строку).
  [[nodiscard]] std::string get_user_agent() const;
};

// Описание сервиса приложений (автономный аналог synapse.appservice.ApplicationService).
struct AppServiceRecord {
  std::string id;
  std::string sender;
  std::string token;
  bool rate_limited = true;
  // Белый список IP-адресов и CIDR-подсетей (IPv4/IPv6). Пустой список — без ограничений.
  std::vector<std::string> ip_range_whitelist;
  // Регулярные выражения пространств имён пользователей (namespaces.users).
  std::vector<std::string> user_namespace_regexes;
  // Назначенные сервису приложений расширенные scope.
  std::unordered_set<std::string> scopes;
  // Опциональный пользовательский предикат проверки принадлежности MXID пространству имён AS.
  std::function<bool(std::string_view)> custom_user_matcher;

  [[nodiscard]] bool is_interested_in_user(std::string_view user_id) const;
  [[nodiscard]] bool has_scope(std::string_view scope) const;
  [[nodiscard]] bool is_ip_whitelisted(std::string_view ip_address) const;
};

// Результат поиска opaque access token в хранилище.
struct AccessTokenUserInfo {
  std::string user_id;
  std::optional<std::int64_t> token_id;
  bool is_guest = false;
  bool shadow_banned = false;
  std::optional<std::string> device_id;
  std::optional<std::int64_t> valid_until_ms;
  std::optional<std::string> token_owner;
};

// Сведения о зарегистрированном пользователе в хранилище.
struct StoredUserInfo {
  std::string user_id;
  bool is_guest = false;
  bool is_deactivated = false;
  bool is_locked = false;
  bool is_shadow_banned = false;
};

// Легковесное описание события комнаты для проверок членства, видимости истории и прав.
struct AuthEventSummary {
  std::string event_id;
  std::string type;
  std::string sender;
  std::optional<std::string> state_key;
  pcp::Json content = pcp::Json::object();
  std::string room_version = "10";
  bool is_outlier = false;
  bool is_out_of_band_membership = false;
};

// Описание экспериментальной функции для get_user_by_req_experimental_feature.
struct ExperimentalFeatureDescriptor {
  std::string internal_name;
  bool globally_enabled = false;
};

// ============================================================================
// Абстрактные интерфейсы зависимостей (нулевая циклическая зависимость от storage/ и http/)
// ============================================================================

class AuthStoreInterface {
 public:
  virtual ~AuthStoreInterface() = default;

  // Возвращает (membership, member_event_id) для локального пользователя в комнате.
  virtual std::pair<std::optional<std::string>, std::optional<std::string>>
  get_local_current_membership_for_user_in_room(
      const std::string& user_id, const std::string& room_id) = 0;

  // Проверяет, «забыл» ли пользователь комнату (/forget).
  virtual bool did_forget(
      const std::string& user_id, const std::string& room_id) = 0;

  // Загружает метаданные события по event_id.
  virtual std::optional<AuthEventSummary> get_event(
      const std::string& event_id) = 0;

  // Возвращает текущее событие состояния комнаты по (event_type, state_key).
  virtual std::optional<AuthEventSummary> get_current_state_event(
      const std::string& room_id,
      std::string_view event_type,
      std::string_view state_key) = 0;

  // Возвращает множество идентификаторов комнат объявлений сервера.
  virtual std::unordered_set<std::string> get_server_announcement_room_ids() = 0;

  // Загружает сведения о пользователе по MXID.
  virtual std::optional<StoredUserInfo> get_user_by_id(
      const std::string& user_id) = 0;

  // Поиск сервиса приложений по его as_token или идентификатору.
  virtual std::optional<AppServiceRecord> get_app_service_by_token(
      const std::string& token) = 0;
  virtual std::optional<AppServiceRecord> get_app_service_by_id(
      const std::string& as_id) = 0;

  // Проверяет существование устройства пользователя.
  virtual bool device_exists(
      const std::string& user_id, const std::string& device_id) = 0;

  // Записывает факт клиентского запроса (таблицы user_ips / monthly_active_users).
  virtual void insert_client_ip(
      const std::string& user_id,
      const std::string& access_token,
      const std::string& ip,
      const std::string& user_agent,
      const std::optional<std::string>& device_id) = 0;

  // Ищет opaque access token в базе данных.
  virtual std::optional<AccessTokenUserInfo> get_user_by_access_token(
      const std::string& token) = 0;

  // Отмечает токен использованным (для ротации refresh-токенов).
  virtual void mark_access_token_as_used(std::int64_t token_id) = 0;

  // Проверяет, заблокирована ли учётная запись пользователя.
  virtual bool get_user_locked_status(const std::string& user_id) = 0;

  // Проверяет, является ли пользователь локальным администратором сервера.
  virtual bool is_server_admin(const std::string& user_id) = 0;

  // Проверяет, включена ли экспериментальная функция для пользователя.
  virtual bool is_feature_enabled(
      const std::string& user_id, const std::string& feature_name) = 0;
};

// Абстрактный интерфейс проверки срока действия учётной записи (account_validity).
class AccountValidityInterface {
 public:
  virtual ~AccountValidityInterface() = default;
  virtual bool is_user_expired(const std::string& user_id) = 0;
};

// Абстрактный интерфейс проверки гостевых macaroon-токенов.
class MacaroonVerifierInterface {
 public:
  virtual ~MacaroonVerifierInterface() = default;
  // Возвращает MXID гостя; при невалидном токене выбрасывает MacaroonError.
  virtual std::string verify_guest_token(const std::string& token) = 0;
};

// Абстрактный HTTP-клиент для взаимодействия MasAuth с Matrix Authentication Service.
class MasHttpClientInterface {
 public:
  virtual ~MasHttpClientInterface() = default;

  // Выполняет GET-запрос и возвращает разобранный JSON-объект (для OpenID metadata).
  virtual pcp::Json get_json(const std::string& url) = 0;

  // Выполняет POST-запрос (application/x-www-form-urlencoded) и возвращает тело ответа.
  // При HTTP-статусе вне 2xx должен выбрасывать HttpResponseException.
  virtual std::string post_form(
      const std::string& url,
      const std::unordered_map<std::string, std::string>& headers,
      const std::string& body,
      std::size_t response_limit) = 0;
};

// Общие настройки слоя аутентификации (synapse/api/auth/base.py).
struct BaseAuthConfig {
  bool track_appservice_user_ips = false;
  bool track_puppeted_user_ips = false;
  std::unordered_set<std::string> force_tracing_for_users;
};

// ============================================================================
// BaseAuth — общий базовый класс провайдеров аутентификации (auth/base.py)
// ============================================================================

class BaseAuth {
 public:
  explicit BaseAuth(
      AuthStoreInterface* store, BaseAuthConfig config = {});
  virtual ~BaseAuth() = default;

  BaseAuth(const BaseAuth&) = delete;
  BaseAuth& operator=(const BaseAuth&) = delete;

  // Проверяет, состоит ли пользователь в комнате (или состоял ранее при allow_departed_users).
  // Возвращает пару (membership, member_event_id); иначе выбрасывает UnstableSpecAuthError (403).
  [[nodiscard]] std::pair<std::string, std::optional<std::string>>
  check_user_in_room(
      const std::string& room_id,
      const AuthRequester& requester,
      bool allow_departed_users = false) const;

  // Проверяет членство пользователя в комнате либо режим history_visibility=world_readable.
  [[nodiscard]] std::pair<std::string, std::optional<std::string>>
  check_user_in_room_or_world_readable(
      const std::string& room_id,
      const AuthRequester& requester,
      bool allow_departed_users = false) const;

  // Проверяет, имеет ли сервис приложений право действовать от имени user_id.
  void validate_appservice_can_control_user_id(
      const AppServiceRecord& app_service, const std::string& user_id) const;

  // Псевдоним для validate_appservice_can_control_user_id.
  void validate_appservice_can_control_user(
      const AppServiceRecord& app_service, const std::string& user_id) const {
    validate_appservice_can_control_user_id(app_service, user_id);
  }

  // Проверяет право пользователя редактировать публикацию комнаты в каталоге.
  [[nodiscard]] bool check_can_change_room_list(
      const std::string& room_id, const AuthRequester& requester) const;

  // Проверяет наличие access_token в query-параметрах или заголовке Authorization.
  [[nodiscard]] static bool has_access_token(const AuthHttpRequest& request);

  // Извлекает access_token из Authorization: Bearer <token> или query-параметра access_token.
  // Выбрасывает MissingClientTokenError при отсутствии, смешивании или невалидном формате.
  [[nodiscard]] static std::string get_access_token_from_request(
      const AuthHttpRequest& request);

  // Определяет, выполнен ли запрос сервисом приложений (с проверкой IP whitelist,
  // user_id masquerading и существования device_id).
  [[nodiscard]] std::optional<AuthRequester> get_appservice_user(
      const AuthHttpRequest& request, const std::string& access_token) const;

  // Извлекает токен из запроса и возвращает AuthRequester сервиса приложений (или std::nullopt).
  [[nodiscard]] std::optional<AuthRequester> get_appservice_by_req(
      const AuthHttpRequest& request) const;

  // Проверяет, обладает ли инициатор указанным scope напрямую или через сервис приложений.
  void assert_requester_has_scope(
      const AuthRequester& requester, std::string_view scope) const;

  // Как get_user_by_req, но возвращает std::nullopt при полном отсутствии токена.
  [[nodiscard]] std::optional<AuthRequester> get_optional_user_by_req(
      AuthHttpRequest& request,
      bool allow_guest = false,
      bool allow_expired = false,
      bool allow_locked = false);

  // Чисто виртуальные методы, реализуемые InternalAuth и MasAuth.
  [[nodiscard]] virtual bool is_server_admin(
      const AuthRequester& requester) const = 0;

  virtual AuthRequester get_user_by_req(
      AuthHttpRequest& request,
      bool allow_guest = false,
      bool allow_expired = false,
      bool allow_locked = false) = 0;

  virtual AuthRequester get_user_by_access_token(
      const std::string& token, bool allow_expired = false) = 0;

  virtual AuthRequester get_user_by_req_experimental_feature(
      AuthHttpRequest& request,
      const ExperimentalFeatureDescriptor& feature,
      bool allow_guest = false,
      bool allow_expired = false,
      bool allow_locked = false) = 0;

  [[nodiscard]] AuthStoreInterface* store() const noexcept { return store_; }
  [[nodiscard]] const BaseAuthConfig& config() const noexcept {
    return config_;
  }

 protected:
  [[nodiscard]] bool is_world_readable(const std::string& room_id) const;
  [[nodiscard]] bool is_server_announcement_room(
      const std::string& room_id) const;

  // Фиксирует IP и User-Agent клиента в хранилище (включая puppeting и appservice).
  void record_request(
      const AuthHttpRequest& request, const AuthRequester& requester) const;

  // Выставляет теги OpenTracing и при необходимости включает force_tracing.
  void apply_tracing_tags(const AuthRequester& requester) const;

  AuthStoreInterface* store_ = nullptr;
  BaseAuthConfig config_{};
};

// ============================================================================
// InternalAuth — встроенная аутентификация Synapse (synapse/api/auth/internal.py)
// ============================================================================

class InternalAuth : public BaseAuth {
 public:
  InternalAuth(
      AuthStoreInterface* store,
      pcp::util::Clock& clock,
      AccountValidityInterface* account_validity = nullptr,
      MacaroonVerifierInterface* macaroon_verifier = nullptr,
      BaseAuthConfig config = {});

  AuthRequester get_user_by_req(
      AuthHttpRequest& request,
      bool allow_guest = false,
      bool allow_expired = false,
      bool allow_locked = false) override;

  AuthRequester get_user_by_req_experimental_feature(
      AuthHttpRequest& request,
      const ExperimentalFeatureDescriptor& feature,
      bool allow_guest = false,
      bool allow_expired = false,
      bool allow_locked = false) override;

  AuthRequester get_user_by_access_token(
      const std::string& token, bool allow_expired = false) override;

  // Проверяет гостевой macaroon-токен и подтверждает, что учётная запись является гостем.
  [[nodiscard]] AuthRequester get_guest_user_from_access_token(
      const std::string& token) const;

  [[nodiscard]] bool is_server_admin(
      const AuthRequester& requester) const override;

 private:
  AuthRequester wrapped_get_user_by_req(
      AuthHttpRequest& request,
      bool allow_guest,
      bool allow_expired,
      bool allow_locked);

  pcp::util::Clock* clock_ = nullptr;
  AccountValidityInterface* account_validity_ = nullptr;
  MacaroonVerifierInterface* macaroon_verifier_ = nullptr;
};

// ============================================================================
// MasAuth — делегированная OAuth2-аутентификация через MAS (synapse/api/auth/mas.py)
// ============================================================================

// Конфигурация подключения к Matrix Authentication Service (MAS).
struct MasConfig {
  std::string endpoint;
  std::string shared_secret;
  bool force_http2 = false;
  // Время жизни кэша интроспекции токенов (по умолчанию 2 минуты, как в Synapse).
  std::int64_t introspection_cache_ttl_ms = 120000;
};

// Метаданные OpenID Provider из /.well-known/openid-configuration.
struct ServerMetadata {
  std::string account_management_uri;
  pcp::Json raw_metadata = pcp::Json::object();

  [[nodiscard]] static ServerMetadata from_json(const pcp::Json& j);
  [[nodiscard]] pcp::Json to_dict() const;
};

// Ответ эндпоинта OAuth2 Token Introspection (/oauth2/introspect).
struct IntrospectionResponse {
  std::int64_t retrieved_at_ms = 0;
  bool active = false;
  std::optional<std::string> scope;
  std::optional<std::string> username;
  std::optional<std::string> sub;
  std::optional<std::string> device_id;
  std::optional<std::int64_t> expires_in;
  pcp::Json extra = pcp::Json::object();

  // Разбирает строку scope, разделённую пробелами, в множество токенов.
  [[nodiscard]] std::unordered_set<std::string> get_scope_set() const;

  // Проверяет активность токена на момент now_ms с учётом expires_in и retrieved_at_ms.
  [[nodiscard]] bool is_active(std::int64_t now_ms) const noexcept;

  // Строгий разбор JSON (аналог Pydantic StrictBool / StrictInt / StrictStr).
  [[nodiscard]] static IntrospectionResponse from_json(
      const pcp::Json& j, std::int64_t retrieved_at_ms);
  [[nodiscard]] pcp::Json to_dict() const;
};

// Кодирует пары ключ-значение в application/x-www-form-urlencoded.
[[nodiscard]] std::string form_urlencode(
    const std::vector<std::pair<std::string, std::string>>& params);

class MasAuth : public BaseAuth {
 public:
  MasAuth(
      AuthStoreInterface* store,
      pcp::util::Clock& clock,
      std::string server_name,
      MasConfig mas_config,
      MasHttpClientInterface* http_client,
      BaseAuthConfig base_config = {});

  [[nodiscard]] std::string metadata_url() const;
  [[nodiscard]] std::string introspection_endpoint() const;

  [[nodiscard]] std::string account_management_url();
  [[nodiscard]] pcp::Json auth_metadata();

  // Проверяет, использует ли запрос общий секрет MAS (сравнение за постоянное время).
  [[nodiscard]] bool is_request_using_the_shared_secret(
      const AuthHttpRequest& request) const;

  [[nodiscard]] bool is_server_admin(
      const AuthRequester& requester) const override;

  AuthRequester get_user_by_req(
      AuthHttpRequest& request,
      bool allow_guest = false,
      bool allow_expired = false,
      bool allow_locked = false) override;

  AuthRequester get_user_by_access_token(
      const std::string& token, bool allow_expired = false) override;

  AuthRequester get_user_by_req_experimental_feature(
      AuthHttpRequest& request,
      const ExperimentalFeatureDescriptor& feature,
      bool allow_guest = false,
      bool allow_expired = false,
      bool allow_locked = false) override;

  // Управление кэшем интроспекции и метаданных MAS.
  void invalidate_cached_token(const std::string& token);
  void clear_introspection_cache();
  void clear_metadata_cache();
  [[nodiscard]] std::size_t cached_introspection_count() const;

 private:
  struct CachedIntrospectionEntry {
    IntrospectionResponse response;
    std::int64_t expires_at_ms = 0;
  };

  ServerMetadata get_or_load_metadata();
  IntrospectionResponse introspect_token_cached(const std::string& token);
  IntrospectionResponse introspect_token_network(
      const std::string& token, bool& should_cache);

  std::string server_name_;
  pcp::util::Clock* clock_ = nullptr;
  MasConfig mas_config_;
  MasHttpClientInterface* http_client_ = nullptr;

  mutable std::mutex metadata_mutex_;
  std::optional<ServerMetadata> cached_metadata_;

  mutable std::mutex cache_mutex_;
  std::unordered_map<std::string, CachedIntrospectionEntry>
      introspection_cache_;
};

// Псевдоним для прямого соответствия имени класса MasDelegatedAuth в synapse/api/auth/mas.py.
using MasDelegatedAuth = MasAuth;

}  // namespace pcp::api
