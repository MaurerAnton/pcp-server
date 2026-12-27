#pragma once

// Обработчики аутентификации, UIAA (User-Interactive Authentication),
// управления токенами доступа/обновления/входа, хеширования паролей
// (OpenSSL PBKDF2/scrypt + совместимый bcrypt), сторонних провайдеров
// парольной аутентификации и macaroon-аутентификации PCP Server.
// Перевод synapse/handlers/auth.py (2508 строк) и synapse/handlers/ui_auth/__init__.py
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/auth.hpp"
#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/ratelimiting.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/http/site.hpp"
#include "pcp/metrics/metrics.hpp"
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
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

// Предварительные объявления смежных подсистем (исключают циклические зависимости).
namespace pcp {
class HomeServer;
class Notifier;
}  // namespace pcp

namespace pcp::api {
class AuthBlocking;
}  // namespace pcp::api

namespace pcp::module_api {
class RatelimitModuleApiCallbacks;
class SpamCheckerModuleApiCallbacks;
class ThirdPartyEventRulesModuleApiCallbacks;
}  // namespace pcp::module_api

namespace pcp::push {
class PusherPool;
}  // namespace pcp::push

namespace pcp::storage::main {
class DataStore;
struct LoginTokenLookupResult;
}  // namespace pcp::storage::main

namespace pcp::handlers {

// Предварительные объявления соседних обработчиков.
class AccountValidityHandler;
class RegistrationHandler;

// ============================================================================
// Константы данных сессии UIAA (synapse/handlers/ui_auth/__init__.py)
// ============================================================================

struct UIAuthSessionDataConstants {
  // Хеш пароля, вычисленный на этапе регистрации (используется повторно при повторах UIAA).
  static constexpr std::string_view PASSWORD_HASH = "password_hash";

  // Зарегистрированный MXID пользователя (используется при повторной отправке /register).
  static constexpr std::string_view REGISTERED_USER_ID = "registered_user_id";

  // MXID пользователя, инициировавшего защищённый UIAA-запрос (для SSO и парольной реаутентификации).
  static constexpr std::string_view REQUEST_USER_ID = "request_user_id";

  // Регистрационный токен, проверенный на этапе m.login.registration_token.
  static constexpr std::string_view REGISTRATION_TOKEN = "registration_token";
};

// ============================================================================
// Базовый интерфейс проверщика этапа UIAA (UserInteractiveAuthChecker)
// ============================================================================

class UserInteractiveAuthChecker {
 public:
  virtual ~UserInteractiveAuthChecker() = default;

  // Возвращает Matrix-тип этапа UIAA (например, "m.login.dummy", "m.login.recaptcha").
  [[nodiscard]] virtual std::string_view auth_type() const noexcept = 0;

  // Возвращает true, если данный этап включён текущей конфигурацией сервера.
  [[nodiscard]] virtual bool is_enabled() const = 0;

  // Проверяет словарь `auth` конкретного этапа UIAA.
  // Возвращает JSON-результат этапа (или std::nullopt при неуспехе), либо выбрасывает
  // LoginError / SynapseError / LimitExceededError.
  [[nodiscard]] virtual std::optional<pcp::Json> check_auth(
      const pcp::Json& authdict,
      const std::optional<std::string>& clientip) = 0;
};

// ============================================================================
// Адаптер DataStore -> RatelimitStoreInterface и вспомогательные функции
// ============================================================================

// Адаптер хранилища основной БД для pcp::api::Ratelimiter (разрывает циклическую зависимость).
class AuthRatelimitStoreAdapter final : public pcp::api::RatelimitStoreInterface {
 public:
  explicit AuthRatelimitStoreAdapter(
      std::shared_ptr<pcp::storage::main::DataStore> store) noexcept;
  ~AuthRatelimitStoreAdapter() override = default;

  std::optional<pcp::api::RatelimitAppServiceInfo> get_app_service_by_id(
      const std::string& as_id) override;

  std::optional<pcp::api::RatelimitAppServiceInfo> get_app_service_by_user_id(
      const std::string& user_id) override;

  std::optional<pcp::api::UserRatelimitOverride> get_ratelimit_for_user(
      const std::string& user_id) override;

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// Преобразует pcp::types::Requester в облегчённый pcp::api::RatelimitRequester.
[[nodiscard]] pcp::api::RatelimitRequester make_auth_ratelimit_requester(
    const pcp::types::Requester& requester);

// Вычисляет стандартную контрольную сумму IEEE 802.3 CRC32 (аналог binascii.crc32).
[[nodiscard]] std::uint32_t crc32_ieee(std::string_view data) noexcept;

// Преобразует устаревшие поля `user` / `medium` / `address` запроса входа в объект `identifier`
// (перевод convert_client_dict_legacy_fields_to_identifier из auth.py).
[[nodiscard]] pcp::Json convert_client_dict_legacy_fields_to_identifier(
    const pcp::Json& submission);

// Преобразует идентификатор `m.id.phone` в `m.id.thirdparty` с `medium = "msisdn"`
// (перевод login_id_phone_to_thirdparty из auth.py).
[[nodiscard]] pcp::Json login_id_phone_to_thirdparty(const pcp::Json& identifier);

// ============================================================================
// Хеширование и проверка паролей (OpenSSL PBKDF2/scrypt + bcrypt-compat)
// ============================================================================

enum class PasswordHashAlgorithm : std::uint8_t {
  Bcrypt,
  Pbkdf2Sha256,
  Pbkdf2Sha512,
  Scrypt,
};

// Выполняет нормализацию пароля по NFKC (для совместимости с Synapse) и добавляет pepper.
[[nodiscard]] std::string normalize_password_nfkc(std::string_view password);

// Вычисляет bcrypt-хеш ($2b$<rounds>$...) с криптостойкой солью (OpenSSL RAND_bytes).
[[nodiscard]] std::string hash_password_bcrypt(
    std::string_view password,
    std::string_view pepper = "",
    int rounds = 12);

// Вычисляет PBKDF2-HMAC-SHA256 или PBKDF2-HMAC-SHA512 хеш через OpenSSL PKCS5_PBKDF2_HMAC.
// Формат: $pbkdf2-sha256$<iterations>$<salt_b64>$<hash_b64> или $pbkdf2-sha512$...
[[nodiscard]] std::string hash_password_pbkdf2(
    std::string_view password,
    std::string_view pepper = "",
    int iterations = 600000,
    bool use_sha512 = false);

// Вычисляет scrypt-хеш через OpenSSL EVP_PBE_scrypt.
// Формат: $scrypt$ln=<log2_n>,r=<r>,p=<p>$<salt_b64>$<hash_b64>
[[nodiscard]] std::string hash_password_scrypt(
    std::string_view password,
    std::string_view pepper = "",
    int log2_n = 15,
    int r = 8,
    int p = 1);

// Проверяет пароль по сохранённому хешу (поддерживает $2a$/$2b$/$2y$, $pbkdf2-sha256$,
// $pbkdf2-sha512$ и $scrypt$) с постоянным временем сравнения CRYPTO_memcmp.
[[nodiscard]] bool verify_password_hash(
    std::string_view password,
    std::string_view stored_hash,
    std::string_view pepper = "");

// ============================================================================
// Метрика невалидных login-токенов (synapse/handlers/auth.py)
// ============================================================================

[[nodiscard]] pcp::metrics::Counter& invalid_login_token_counter();

// ============================================================================
// Структуры входа, обратных вызовов и сторонних провайдеров парольной аутентификации
// ============================================================================

// Колбэк, вызываемый после успешного входа для дополнения JSON-ответа `/login`.
using LoginCallback = std::function<void(pcp::Json& login_response)>;

// Результат проверки учётных данных: (user_id, необязательный LoginCallback).
using AuthCheckResult = std::pair<std::string, LoginCallback>;

// Результат успешного входа / регистрации устройства.
struct DeviceAuthResult {
  std::string device_id;
  std::string access_token;
  std::optional<std::int64_t> access_token_expiration_ms;
  std::optional<std::string> refresh_token;
};

// Результат обновления токена через `/refresh`.
struct RefreshTokenResult {
  std::string access_token;
  std::optional<std::string> refresh_token;
  std::optional<std::int64_t> access_token_expiry_ms;
};

// Результат проверки краткоживущего login-токена (БД или legacy macaroon).
struct ValidatedLoginToken {
  std::string user_id;
  std::optional<std::string> auth_provider_id;
  std::optional<std::string> auth_provider_session_id;

  [[nodiscard]] bool operator==(const ValidatedLoginToken&) const = default;
};

// Описание провайдера идентификации SSO для UIAA / IdP picker.
struct SsoIdentityProviderInfo {
  std::string idp_id;
  std::string idp_name;
  std::optional<std::string> idp_icon;
  std::optional<std::string> idp_brand;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] bool operator==(const SsoIdentityProviderInfo&) const = default;
};

// Временное хранилище дополнительных атрибутов SSO для ответа `/login`.
struct AuthSsoExtraAttributes {
  std::int64_t creation_time_ms = 0;
  pcp::Json extra_attributes = pcp::Json::object();
};

// Типы колбэков провайдера парольной аутентификации (PasswordAuthProvider).
using PasswordAuthCheckCallback = std::function<std::optional<AuthCheckResult>(
    const std::string& username,
    const std::string& login_type,
    const pcp::Json& login_dict)>;

using PasswordAuthCheck3pidCallback = std::function<std::optional<AuthCheckResult>(
    const std::string& medium,
    const std::string& address,
    const std::string& password)>;

using PasswordAuthOnLoggedOutCallback = std::function<void(
    const std::string& user_id,
    const std::optional<std::string>& device_id,
    const std::string& access_token)>;

using PasswordAuthGetUsernameCallback = std::function<std::optional<std::string>(
    const pcp::Json& threepid_creds,
    const pcp::Json& medium_address_dict)>;

using PasswordAuthGetDisplaynameCallback = std::function<std::optional<std::string>(
    const pcp::Json& threepid_creds,
    const pcp::Json& medium_address_dict)>;

using PasswordAuthIs3pidAllowedCallback = std::function<bool(
    const std::string& medium,
    const std::string& address,
    bool registration)>;

// Конфигурация регистрации колбэков PasswordAuthProvider.
struct PasswordAuthProviderCallbacks {
  // Карта: login_type -> (набор обязательных полей login_dict, колбэк проверки).
  std::map<std::string, std::pair<std::set<std::string>, PasswordAuthCheckCallback>>
      auth_checkers;
  PasswordAuthCheck3pidCallback check_3pid_auth;
  PasswordAuthOnLoggedOutCallback on_logged_out;
  PasswordAuthGetUsernameCallback get_username_for_registration;
  PasswordAuthGetDisplaynameCallback get_displayname_for_registration;
  PasswordAuthIs3pidAllowedCallback is_3pid_allowed;
};

// Интерфейс устаревшего password_auth_provider для обратной совместимости
// (перевод _load_single_legacy_password_auth_provider из synapse/handlers/auth.py).
class LegacyPasswordAuthProviderInterface {
 public:
  virtual ~LegacyPasswordAuthProviderInterface() = default;

  [[nodiscard]] virtual std::string name() const { return "LegacyPasswordAuthProvider"; }

  [[nodiscard]] virtual std::map<std::string, std::set<std::string>>
  get_supported_login_types() const {
    return {{std::string(pcp::api::LoginType::PASSWORD), {"password"}}};
  }

  // Возвращает true/user_id (и опциональный колбэк) при успешной аутентификации.
  virtual std::optional<AuthCheckResult> check_password(
      const std::string& /*user_id*/, const std::string& /*password*/) {
    return std::nullopt;
  }

  virtual std::optional<AuthCheckResult> check_auth(
      const std::string& /*username*/,
      const std::string& /*login_type*/,
      const pcp::Json& /*login_dict*/) {
    return std::nullopt;
  }

  virtual std::optional<AuthCheckResult> check_3pid_auth(
      const std::string& /*medium*/,
      const std::string& /*address*/,
      const std::string& /*password*/) {
    return std::nullopt;
  }

  virtual void on_logged_out(const std::string& /*user_id*/,
                             const std::optional<std::string>& /*device_id*/,
                             const std::string& /*access_token*/) {}

  virtual std::optional<std::string> get_username_for_registration(
      const pcp::Json& /*threepid_creds*/,
      const pcp::Json& /*medium_address_dict*/) {
    return std::nullopt;
  }

  virtual std::optional<std::string> get_displayname_for_registration(
      const pcp::Json& /*threepid_creds*/,
      const pcp::Json& /*medium_address_dict*/) {
    return std::nullopt;
  }

  virtual std::optional<bool> is_3pid_allowed(const std::string& /*medium*/,
                                              const std::string& /*address*/,
                                              bool /*registration*/) {
    return std::nullopt;
  }
};

// Диспетчер сторонних провайдеров парольной и кастомной аутентификации
// (перевод PasswordAuthProvider из synapse/handlers/auth.py).
class PasswordAuthProvider {
 public:
  PasswordAuthProvider() = default;
  ~PasswordAuthProvider() = default;

  void register_password_auth_provider_callbacks(
      PasswordAuthProviderCallbacks callbacks);

  void load_single_legacy_password_auth_provider(
      std::shared_ptr<LegacyPasswordAuthProviderInterface> provider);

  void load_legacy_password_auth_providers(
      const std::vector<std::shared_ptr<LegacyPasswordAuthProviderInterface>>& providers);

  // Возвращает карту поддерживаемых типов входа и объединённых наборов требуемых полей.
  [[nodiscard]] std::map<std::string, std::set<std::string>>
  get_supported_login_types() const;

  // Проверяет вход через зарегистрированные auth_checkers для указанного login_type.
  [[nodiscard]] std::optional<AuthCheckResult> check_auth(
      const std::string& username,
      const std::string& login_type,
      const pcp::Json& login_dict) const;

  // Проверяет 3PID-вход через зарегистрированные check_3pid_auth колбэки.
  [[nodiscard]] std::optional<AuthCheckResult> check_3pid_auth(
      const std::string& medium,
      const std::string& address,
      const std::string& password) const;

  // Уведомляет провайдеров о выходе пользователя/удалении токена.
  void on_logged_out(const std::string& user_id,
                     const std::optional<std::string>& device_id,
                     const std::string& access_token) const;

  // Запрашивает предложенный localpart для регистрации по 3PID.
  [[nodiscard]] std::optional<std::string> get_username_for_registration(
      const pcp::Json& threepid_creds,
      const pcp::Json& medium_address_dict) const;

  // Запрашивает предложенное отображаемое имя для регистрации по 3PID.
  [[nodiscard]] std::optional<std::string> get_displayname_for_registration(
      const pcp::Json& threepid_creds,
      const pcp::Json& medium_address_dict) const;

  // Проверяет разрешение 3PID всеми зарегистрированными провайдерами.
  [[nodiscard]] bool is_3pid_allowed(const std::string& medium,
                                     const std::string& address,
                                     bool registration) const;

  [[nodiscard]] bool has_auth_checkers() const;
  [[nodiscard]] bool has_3pid_checkers() const;

 private:
  struct RegisteredChecker {
    std::set<std::string> required_fields;
    PasswordAuthCheckCallback callback;
  };

  mutable std::mutex mutex_;
  std::map<std::string, std::vector<RegisteredChecker>> auth_checkers_;
  std::vector<PasswordAuthCheck3pidCallback> check_3pid_auth_callbacks_;
  std::vector<PasswordAuthOnLoggedOutCallback> on_logged_out_callbacks_;
  std::vector<PasswordAuthGetUsernameCallback> get_username_callbacks_;
  std::vector<PasswordAuthGetDisplaynameCallback> get_displayname_callbacks_;
  std::vector<PasswordAuthIs3pidAllowedCallback> is_3pid_allowed_callbacks_;
};

// ============================================================================
// MacaroonAuthHandler — управление и верификация macaroon-токенов аутентификации
// ============================================================================

class MacaroonAuthHandler : public pcp::api::MacaroonVerifierInterface {
 public:
  MacaroonAuthHandler(
      const pcp::config::HomeServerConfig& config,
      pcp::util::Clock& clock,
      std::shared_ptr<pcp::storage::main::DataStore> store,
      std::shared_ptr<pcp::util::MacaroonGenerator> macaroon_gen = nullptr);

  ~MacaroonAuthHandler() override = default;

  MacaroonAuthHandler(const MacaroonAuthHandler&) = delete;
  MacaroonAuthHandler& operator=(const MacaroonAuthHandler&) = delete;

  // Генерирует подписанный macaroon-токен доступа (для совместимости и модулей).
  [[nodiscard]] std::string generate_access_token(
      const std::string& user_id,
      const std::vector<std::string>& extra_caveats = {},
      std::optional<std::int64_t> duration_in_ms = std::nullopt) const;

  // Проверяет macaroon-токен доступа и возвращает user_id.
  [[nodiscard]] std::string verify_access_token(
      std::string_view token, bool allow_guest = true) const;

  // Проверяет macaroon-токен доступа с возвратом извлечённых метаданных.
  [[nodiscard]] pcp::util::VerifiedAccessToken verify_access_token_details(
      std::string_view token, bool allow_guest = true) const;

  // Генерирует гостевой macaroon-токен доступа.
  [[nodiscard]] std::string generate_guest_access_token(
      const std::string& user_id) const;

  // Реализация MacaroonVerifierInterface: проверяет гостевой macaroon-токен.
  // При ошибке выбрасывает pcp::api::MacaroonError.
  [[nodiscard]] std::string verify_guest_token(const std::string& token) override;

  // Генерирует краткоживущий macaroon-токен входа (legacy m.login.token).
  [[nodiscard]] std::string generate_short_term_login_token(
      const std::string& user_id,
      std::int64_t duration_in_ms =
          pcp::util::MacaroonGenerator::DEFAULT_SHORT_TERM_LOGIN_DURATION_MS,
      const std::optional<std::string>& auth_provider_id = std::nullopt,
      const std::optional<std::string>& auth_provider_session_id =
          std::nullopt) const;

  // Проверяет краткоживущий macaroon-токен входа (подпись, срок жизни, тип, caveats),
  // подтверждает существование и активный статус пользователя в БД.
  // Выбрасывает pcp::api::AuthError(403) при любой ошибке проверки.
  [[nodiscard]] ValidatedLoginToken validate_short_term_login_token(
      std::string_view login_token) const;

  // Генерирует и проверяет подписанный токен отписки от email-уведомлений (delete_pusher).
  [[nodiscard]] std::string generate_delete_pusher_token(
      const std::string& user_id,
      const std::string& app_id,
      const std::string& pushkey) const;

  [[nodiscard]] std::string verify_delete_pusher_token(
      std::string_view token,
      const std::string& app_id,
      const std::string& pushkey) const;

  // Генерирует и проверяет подписанный регистрационный токен-макарун.
  [[nodiscard]] std::string generate_registration_token(
      const std::string& user_id = "",
      std::optional<std::int64_t> duration_in_ms = std::nullopt,
      const std::vector<std::string>& extra_caveats = {}) const;

  [[nodiscard]] std::string verify_registration_token(std::string_view token) const;

  // Генерирует и проверяет подписанный cookie-токен OIDC-сессии.
  [[nodiscard]] std::string generate_oidc_session_token(
      const std::string& state,
      const pcp::util::OidcSessionData& session_data,
      std::int64_t duration_in_ms =
          pcp::util::MacaroonGenerator::DEFAULT_OIDC_SESSION_DURATION_MS) const;

  [[nodiscard]] pcp::util::OidcSessionData verify_oidc_session_token(
      std::string_view session, const std::string& state) const;

  [[nodiscard]] const std::shared_ptr<pcp::util::MacaroonGenerator>&
  macaroon_generator() const noexcept {
    return macaroon_gen_;
  }

 private:
  const pcp::config::HomeServerConfig* config_ = nullptr;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::util::MacaroonGenerator> macaroon_gen_;
};

// ============================================================================
// Хуки и зависимости AuthHandler (нулевые циклические зависимости с соседними handlers)
// ============================================================================

struct AuthHandlerHooks {
  // Предикаты принадлежности MXID и домена локальному домашнему серверу.
  std::function<bool(std::string_view)> is_mine_id;
  std::function<bool(std::string_view)> is_mine_server_name;

  // Уведомление AccountValidityHandler о входе пользователя.
  std::function<void(const std::string& user_id,
                     const std::optional<std::string>& auth_provider_type,
                     const std::optional<std::string>& auth_provider_id)>
      on_user_login_account_validity;

  // Получение настроенных SSO IdP (всех или привязанных к конкретному пользователю).
  std::function<std::vector<SsoIdentityProviderInfo>()> get_sso_identity_providers;
  std::function<std::vector<SsoIdentityProviderInfo>(const std::string& user_id)>
      get_sso_identity_providers_for_user;

  // Отрисовка страницы ошибки SSO через SsoHandler.
  std::function<void(pcp::http::SynapseRequest& request,
                     const std::string& error,
                     const std::optional<std::string>& error_description,
                     int code)>
      render_sso_error;

  // Удаление устройств пользователя через DeviceHandler (используется при компрометации refresh-токена).
  std::function<void(const std::string& user_id,
                     const std::vector<std::string>& device_ids)>
      delete_devices;

  // Регистрация устройства и выпуск токенов через RegistrationHandler (для complete_login).
  std::function<DeviceAuthResult(
      const std::string& user_id,
      const std::optional<std::string>& device_id,
      const std::optional<std::string>& initial_display_name,
      bool is_guest,
      bool should_issue_refresh_token,
      const std::optional<std::string>& auth_provider_id,
      const std::optional<std::string>& auth_provider_session_id)>
      register_device;

  // Отвязка 3PID на удалённом сервере идентификации (IdentityHandler).
  // Возвращает true, если сервер идентификации поддержал unbind.
  std::function<bool(const std::string& user_id,
                     const std::string& medium,
                     const std::string& address,
                     const std::string& id_server)>
      unbind_threepid_on_identity_server;

  // Обновление метрики входов (login_counter из RegistrationHandler).
  std::function<void(const std::string& auth_provider_type,
                     const std::string& auth_provider_id)>
      record_login_metric;
};

struct AuthHandlerDependencies {
  const pcp::config::HomeServerConfig* config = nullptr;
  pcp::util::Clock* clock = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  pcp::api::BaseAuth* auth = nullptr;
  std::shared_ptr<pcp::api::AuthBlocking> auth_blocking;
  std::shared_ptr<MacaroonAuthHandler> macaroon_auth_handler;
  std::shared_ptr<pcp::push::PusherPool> pusher_pool;
  std::shared_ptr<pcp::module_api::SpamCheckerModuleApiCallbacks> spam_checker;
  std::shared_ptr<pcp::module_api::ThirdPartyEventRulesModuleApiCallbacks>
      third_party_rules;
  std::shared_ptr<pcp::module_api::RatelimitModuleApiCallbacks>
      ratelimit_callbacks;
  std::shared_ptr<PasswordAuthProvider> password_auth_provider;
  AuthHandlerHooks hooks;
  // Необязательная невладеющая ссылка на HomeServer для расширений.
  pcp::HomeServer* hs = nullptr;
};

// ============================================================================
// AuthHandler (полный перевод synapse/handlers/auth.py)
// ============================================================================

class AuthHandler {
 public:
  // Время жизни сессии UIAA в БД (48 часов в миллисекундах).
  static constexpr std::int64_t SESSION_EXPIRE_MS = 48LL * 60LL * 60LL * 1000LL;

  // Время жизни временных дополнительных атрибутов SSO-входа (10 минут в мс).
  static constexpr std::int64_t SSO_EXTRA_ATTRIBUTES_EXPIRY_MS =
      10LL * 60LL * 1000LL;

  // Время жизни краткоживущего токена входа по умолчанию (2 минуты в мс).
  static constexpr std::int64_t DEFAULT_LOGIN_TOKEN_DURATION_MS =
      2LL * 60LL * 1000LL;

  // Длина случайных частей токенов syt_ / syr_ / syl_.
  static constexpr std::size_t LOGIN_TOKEN_LENGTH = 32;
  static constexpr std::size_t ACCESS_TOKEN_RANDOM_LENGTH = 32;
  static constexpr std::size_t REFRESH_TOKEN_RANDOM_LENGTH = 32;

  explicit AuthHandler(AuthHandlerDependencies deps);
  ~AuthHandler();

  AuthHandler(const AuthHandler&) = delete;
  AuthHandler& operator=(const AuthHandler&) = delete;

  // Корректно останавливает фоновые периодические задачи очистки сессий.
  void shutdown();

  // --- Регистрация и доступ к проверщикам UIAA и хукам ---

  void register_checker(std::shared_ptr<UserInteractiveAuthChecker> checker);
  void set_hooks(AuthHandlerHooks hooks) { hooks_ = std::move(hooks); }
  [[nodiscard]] AuthHandlerHooks& hooks() noexcept { return hooks_; }

  [[nodiscard]] std::set<std::string> get_enabled_auth_types() const;
  [[nodiscard]] const std::shared_ptr<PasswordAuthProvider>&
  password_auth_provider() const noexcept {
    return password_auth_provider_;
  }
  [[nodiscard]] const std::shared_ptr<MacaroonAuthHandler>&
  macaroon_auth_handler() const noexcept {
    return macaroon_auth_handler_;
  }

  // --- Интерактивная аутентификация пользователя (UIAA) ---

  // Проверяет пользователя через UIAA (используется в /account/password, /account/deactivate,
  // /devices, /keys/device_signing/upload и т.п.).
  // Возвращает пару (результаты_этапов, обновлённый_clientdict).
  // Выбрасывает InteractiveAuthIncompleteError (HTTP 401), если требуется продолжить UIAA.
  [[nodiscard]] std::pair<std::map<std::string, pcp::Json>, pcp::Json>
  validate_user_via_ui_auth(
      const pcp::types::Requester& requester,
      const pcp::http::SynapseRequest& request,
      const pcp::Json& request_body,
      const std::string& description,
      bool can_skip_ui_auth = false,
      bool check_user_matches = true);

  // Определяет доступные пользователю типы этапов UIAA (пароль / SSO / провайдеры).
  [[nodiscard]] std::vector<std::vector<std::string>> get_available_ui_auth_types(
      const std::string& user_id) const;

  // Основная машина состояний UIAA: проверяет/создаёт сессию, валидирует текущий шаг,
  // фиксирует завершённые этапы и проверяет завершение одного из допустимых потоков `flows`.
  // Возвращает кортеж (completed_stages, clientdict, session_id).
  // При незавершённой аутентификации выбрасывает InteractiveAuthIncompleteError.
  [[nodiscard]] std::tuple<std::map<std::string, pcp::Json>, pcp::Json, std::string>
  check_ui_auth(
      const std::vector<std::vector<std::string>>& flows,
      const std::optional<std::string>& clientip,
      const pcp::Json& authdict,
      const pcp::Json& clientdict,
      const std::string& uri,
      const std::string& method,
      const std::string& description,
      const std::optional<std::string>& user_agent = std::nullopt,
      const std::map<std::string, pcp::Json>& append_session_data = {});

  // Отмечает внеполосное (out-of-band) завершение этапа UIAA (например, SSO или fallback-форма).
  void add_oob_auth(const std::string& session_id,
                    const std::string& auth_type,
                    const pcp::Json& result = true);

  // Регистрирует завершение этапа fallback-аутентификации для существующей сессии UIAA.
  void add_fallback_login_session(const std::string& session_id,
                                  const std::string& auth_type,
                                  const pcp::Json& result = true);

  // Создаёт новую сессию UIAA в БД и возвращает её session_id.
  [[nodiscard]] std::string get_session_id(
      const pcp::Json& clientdict,
      const std::string& uri,
      const std::string& method,
      const std::string& description);

  // Сохраняет произвольное значение в таблице ui_auth_sessions_credentials/data сессии UIAA.
  void set_session_data(const std::string& session_id,
                        const std::string& key,
                        const pcp::Json& value);

  // Читает сохранённое значение из данных сессии UIAA (или default_value при отсутствии).
  [[nodiscard]] pcp::Json get_session_data(
      const std::string& session_id,
      const std::string& key,
      const pcp::Json& default_value = nullptr) const;

  // Удаляет устаревшие сессии UIAA (старше SESSION_EXPIRE_MS).
  void expire_old_sessions();

  // --- Обновление токенов (MSC2918 /refresh) и выпуск токенов ---

  // Выполняет ротацию refresh_token -> (new_access_token, new_refresh_token, expiry_ms)
  // с защитой от повторного использования скомпрометированных токенов.
  [[nodiscard]] RefreshTokenResult refresh_token(const std::string& refresh_token_str);

  // Проверяет формат и контрольную сумму CRC32 токена обновления `syr_...`.
  [[nodiscard]] static bool verify_refresh_token(std::string_view token) noexcept;

  // Проверяет формат и контрольную сумму CRC32 токена входа `syl_...`.
  [[nodiscard]] static bool verify_login_token_format(std::string_view token) noexcept;

  // Проверяет формат и контрольную сумму CRC32 токена доступа `syt_...`.
  [[nodiscard]] static bool verify_access_token_format(std::string_view token) noexcept;

  // Создаёт и сохраняет в БД краткоживущий токен входа (`syl_...`).
  [[nodiscard]] std::string create_login_token_for_user_id(
      const std::string& user_id,
      std::int64_t duration_ms = DEFAULT_LOGIN_TOKEN_DURATION_MS,
      const std::optional<std::string>& auth_provider_id = std::nullopt,
      const std::optional<std::string>& auth_provider_session_id = std::nullopt);

  // Однократно погашает краткоживущий токен входа в БД (инкрементирует метрику при ошибке).
  [[nodiscard]] ValidatedLoginToken consume_login_token(const std::string& token);

  // Валидирует краткоживущий токен входа (поддерживает как токены в БД `syl_...`,
  // так и устаревшие подписанные macaroon-токены).
  [[nodiscard]] ValidatedLoginToken validate_short_term_login_token(
      const std::string& login_token);

  // Создаёт и сохраняет refresh_token в БД; возвращает (token_string, token_id).
  [[nodiscard]] std::pair<std::string, std::int64_t>
  create_refresh_token_for_user_id(
      const std::string& user_id,
      const std::optional<std::string>& device_id,
      std::optional<std::int64_t> ultimate_session_expiry_ts = std::nullopt);

  // Создаёт и сохраняет access_token в БД.
  [[nodiscard]] std::string create_access_token_for_user_id(
      const std::string& user_id,
      const std::optional<std::string>& device_id,
      std::optional<std::int64_t> valid_until_ms = std::nullopt,
      const std::optional<std::string>& puppets_user_id = std::nullopt,
      std::optional<std::int64_t> refresh_token_id = std::nullopt);

  // Прямой метод создания/получения токена доступа для пользователя (эквивалент upstream).
  [[nodiscard]] std::string get_access_token_for_user_id(
      const std::string& user_id,
      const std::optional<std::string>& device_id,
      std::optional<std::int64_t> valid_until_ms = std::nullopt,
      const std::optional<std::string>& puppets_user_id = std::nullopt,
      std::optional<std::int64_t> refresh_token_id = std::nullopt);

  // Генераторы токенов Synapse с Base64 localpart и CRC32/Base62 контрольной суммой.
  [[nodiscard]] std::string generate_login_token() const;
  [[nodiscard]] std::string generate_access_token(
      const pcp::types::UserID& user_id) const;
  [[nodiscard]] std::string generate_refresh_token(
      const pcp::types::UserID& user_id) const;

  // --- Поиск пользователей, проверка паролей и вход в систему ---

  // Проверяет существование локального пользователя (точное или однозначное регистронезависимое).
  // Возвращает канонический user_id или std::nullopt.
  [[nodiscard]] std::optional<std::string> check_user_exists(
      const std::string& user_id) const;

  // Проверяет, одобрена ли учётная запись (MSC3866).
  [[nodiscard]] bool is_user_approved(const std::string& user_id) const;

  // Находит канонический user_id и password_hash (учитывая регистронезависимый поиск).
  [[nodiscard]] std::optional<std::pair<std::string, std::optional<std::string>>>
  find_user_id_and_pwd_hash(const std::string& user_id) const;

  // Возвращает true, если пользователям разрешено менять локальный пароль.
  [[nodiscard]] bool can_change_password() const noexcept;

  // Возвращает поддерживаемые типы входа и наборы обязательных полей.
  [[nodiscard]] std::map<std::string, std::set<std::string>>
  get_supported_login_types() const;

  // Проверяет учётные данные запроса `/login` или парольного этапа UIAA.
  // Возвращает пару (canonical_user_id, optional_login_callback).
  [[nodiscard]] AuthCheckResult validate_login(
      const pcp::Json& login_submission,
      bool ratelimit = true,
      bool is_reauth = false,
      const std::optional<std::string>& client_ip = std::nullopt);

  // Завершает вход: проверяет блокировки/спам, регистрирует устройство, выпускает токены,
  // обновляет метрики и account_validity, применяет callback и возвращает JSON-ответ `/login`.
  [[nodiscard]] pcp::Json complete_login(
      const std::string& user_id,
      const std::optional<std::string>& device_id = std::nullopt,
      const std::optional<std::string>& initial_device_display_name = std::nullopt,
      bool should_issue_refresh_token = false,
      const std::optional<std::string>& auth_provider_type = std::nullopt,
      const std::optional<std::string>& auth_provider_id = std::nullopt,
      const LoginCallback& login_callback = {},
      const std::vector<std::pair<std::optional<std::string>, std::string>>&
          request_info = {});

  // Проверяет локальный пароль пользователя по хешу в БД.
  [[nodiscard]] std::optional<std::string> check_local_password(
      const std::string& user_id,
      const std::string& password,
      bool allow_deactivated = false);

  // Проверяет 3PID-учётные данные через сторонние PasswordAuthProvider.
  [[nodiscard]] std::optional<AuthCheckResult> check_password_provider_3pid(
      const std::string& medium,
      const std::string& address,
      const std::string& password);

  // --- Отзыв токенов доступа ---

  void delete_access_token(const std::string& access_token);

  void delete_access_tokens_for_user(
      const std::string& user_id,
      std::optional<std::int64_t> except_token_id = std::nullopt,
      const std::optional<std::string>& device_id = std::nullopt);

  void delete_access_tokens_for_devices(
      const std::string& user_id,
      const std::vector<std::string>& device_ids);

  // --- Управление сторонними идентификаторами (3PID) ---

  void add_threepid(const std::string& user_id,
                    const std::string& medium,
                    const std::string& address,
                    std::int64_t validated_at);

  void delete_local_threepid(const std::string& user_id,
                             const std::string& medium,
                             const std::string& address);

  // Отвязывает 3PID от сервера идентификации (если поддерживается) и удаляет локально.
  // Возвращает "success" или "no-support" в соответствии со спецификацией Matrix.
  [[nodiscard]] std::string delete_threepid(
      const std::string& user_id,
      const std::string& medium,
      const std::string& address,
      const std::optional<std::string>& id_server = std::nullopt);

  // --- Хеширование и проверка паролей с параметрами конфигурации ---

  [[nodiscard]] std::string hash(std::string_view password) const;

  [[nodiscard]] std::string hash_password(
      std::string_view password,
      PasswordHashAlgorithm algorithm = PasswordHashAlgorithm::Bcrypt) const;

  [[nodiscard]] bool validate_hash(std::string_view password,
                                   std::string_view stored_hash) const;

  // --- SSO UIAA и завершение SSO-входа ---

  // Обрабатывает fallback-запрос SSO UIAA (`/_matrix/client/v3/auth/m.login.sso/fallback/web`).
  void start_sso_ui_auth(pcp::http::SynapseRequest& request,
                         const std::string& session_id);

  // Завершает SSO-вход: проверяет redirect URL, статус аккаунта и лимиты, выпускает
  // краткоживущий login_token и отправляет редирект либо страницу подтверждения.
  void complete_sso_login(
      const std::string& registered_user_id,
      const std::string& auth_provider_id,
      pcp::http::SynapseRequest& request,
      const std::string& client_redirect_url,
      const std::optional<pcp::Json>& extra_attributes = std::nullopt,
      bool new_user = false,
      const std::optional<std::string>& auth_provider_session_id = std::nullopt);

  // Дополняет JSON-ответ `/login` атрибутами, сохранёнными при SSO-входе.
  void sso_login_callback(const std::string& login_token, pcp::Json& login_response);

  // Очищает просроченные записи AuthSsoExtraAttributes.
  void expire_sso_extra_attributes();

  // Проверяет допустимость схемы URI перенаправления клиента SSO (RFC 3986 / RFC 8252 §8.4).
  [[nodiscard]] static bool is_allowed_sso_redirect_scheme(
      std::string_view url) noexcept;

  // Добавляет query-параметр к URL, сохраняя существующие параметры и фрагмент
  // (перевод статического метода AuthHandler.add_query_param_to_url).
  [[nodiscard]] static std::string add_query_param_to_url(
      std::string_view url,
      std::string_view key,
      std::string_view value);

 private:
  [[nodiscard]] bool is_mine_id(std::string_view user_id) const noexcept;
  [[nodiscard]] bool is_mine_server_name(std::string_view server_name) const noexcept;

  // Проверяет объект `auth` одного этапа UIAA с помощью соответствующего проверщика.
  [[nodiscard]] std::optional<pcp::Json> check_auth_dict(
      const pcp::Json& authdict,
      const std::optional<std::string>& clientip,
      const std::string& session_id);

  // Получает существующую сессию UIAA из authdict либо создаёт новую.
  [[nodiscard]] std::string get_session_from_authdict(
      const pcp::Json& authdict,
      const pcp::Json& clientdict,
      const std::string& uri,
      const std::string& method,
      const std::string& description);

  // Формирует JSON-параметры этапов UIAA (`params`) для 401-ответа клиенту.
  [[nodiscard]] pcp::Json build_ui_auth_params(
      const std::vector<std::vector<std::string>>& flows,
      const std::string& session_id) const;

  // Проверяет, завершены ли все этапы хотя бы одного потока в `flows`.
  [[nodiscard]] static bool is_any_flow_completed(
      const std::vector<std::vector<std::string>>& flows,
      const std::map<std::string, pcp::Json>& completed_stages);

  // Выполняет проверки деактивации, блокировки и ожидания одобрения для пользователя.
  void check_user_account_login_status(const std::string& user_id,
                                       bool is_reauth) const;

  // Вычисляет абсолютную отметку истечения нового access-токена.
  [[nodiscard]] std::optional<std::int64_t> compute_access_token_expiry_ms(
      bool refreshable,
      std::optional<std::int64_t> ultimate_session_expiry_ts) const;

  const pcp::config::HomeServerConfig* config_ = nullptr;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  pcp::api::BaseAuth* auth_ = nullptr;
  std::shared_ptr<pcp::api::AuthBlocking> auth_blocking_;
  std::shared_ptr<MacaroonAuthHandler> macaroon_auth_handler_;
  std::shared_ptr<pcp::push::PusherPool> pusher_pool_;
  std::shared_ptr<pcp::module_api::SpamCheckerModuleApiCallbacks> spam_checker_;
  std::shared_ptr<pcp::module_api::ThirdPartyEventRulesModuleApiCallbacks>
      third_party_rules_;
  std::shared_ptr<pcp::module_api::RatelimitModuleApiCallbacks>
      ratelimit_callbacks_;
  std::shared_ptr<PasswordAuthProvider> password_auth_provider_;
  AuthHandlerHooks hooks_;
  pcp::HomeServer* hs_ = nullptr;

  std::unique_ptr<AuthRatelimitStoreAdapter> ratelimit_store_adapter_;
  std::unique_ptr<pcp::api::Ratelimiter> address_ratelimiter_;
  std::unique_ptr<pcp::api::Ratelimiter> account_ratelimiter_;
  std::unique_ptr<pcp::api::Ratelimiter> failed_attempts_ratelimiter_;

  mutable std::mutex checkers_mutex_;
  std::map<std::string, std::shared_ptr<UserInteractiveAuthChecker>> checkers_;

  mutable std::mutex sso_attrs_mutex_;
  std::unordered_map<std::string, AuthSsoExtraAttributes>
      sso_login_extra_attributes_;

  pcp::util::Linearizer refresh_token_lock_;
  std::shared_ptr<std::atomic<bool>> alive_flag_;
  std::shared_ptr<pcp::util::LoopingCall> expire_sessions_loop_;
  std::shared_ptr<pcp::util::LoopingCall> expire_sso_attrs_loop_;
};

}  // namespace pcp::handlers
