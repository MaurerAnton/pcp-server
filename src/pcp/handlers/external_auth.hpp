#pragma once

// Обработчики внешней аутентификации PCP Server:
// - OpenID Connect (OidcHandler, OidcProvider, OpenID Discovery, PKCE S256,
//   JWKS/JWT верификация через OpenSSL 3, Back-Channel Logout, JwtClientSecret,
//   JinjaOidcMappingProvider);
// - SAML 2.0 (SamlHandler, DefaultSamlMappingProvider, AuthnRequest DEFLATE+Base64,
//   разбор SAMLResponse/Assertion и проверка XMLDSig через OpenSSL 3);
// - CAS v2/v3 (CasHandler, /proxyValidate и /p3/proxyValidate);
// - JWT Login (JwtHandler, HS256/RS256/ES256 и др. через OpenSSL 3).
//
// Полный перевод на C++23 модулей Matrix Synapse v1.167.1:
// - synapse/handlers/oidc.py (1859 строк)
// - synapse/handlers/saml.py (524 строки)
// - synapse/handlers/cas.py (413 строк)
// - synapse/handlers/jwt.py (120 строк)

#include "pcp/pch.hpp"

#include "pcp/api/errors.hpp"
#include "pcp/config/auth.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/config/sso_oidc_saml.hpp"
#include "pcp/handlers/sso.hpp"
#include "pcp/http/client.hpp"
#include "pcp/http/site.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/caches/deferred_cache.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/macaroons.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::handlers {

// ============================================================================
// Константы протоколов внешней аутентификации (oidc.py, saml.py, cas.py, jwt.py)
// ============================================================================

inline constexpr std::string_view OIDC_SESSION_COOKIE_NAME = "oidc_session";
inline constexpr std::string_view OIDC_SESSION_NO_SAMESITE_COOKIE_NAME =
    "oidc_session_no_samesite";
inline constexpr std::int64_t OIDC_SESSION_COOKIE_LIFETIME_MS =
    60LL * 60LL * 1000LL;
inline constexpr std::int64_t OIDC_SESSION_COOKIE_MAX_AGE_SEC = 60LL * 60LL;
inline constexpr std::string_view OIDC_CALLBACK_PATH =
    "/_synapse/client/oidc/callback";
inline constexpr std::string_view OIDC_BACKCHANNEL_LOGOUT_PATH =
    "/_synapse/client/oidc/backchannel_logout";
inline constexpr std::string_view OIDC_BACKCHANNEL_LOGOUT_EVENT =
    "http://schemas.openid.net/event/backchannel-logout";

// Минимальный интервал между принудительными перезагрузками JWKS (защита от DoS).
inline constexpr std::int64_t OIDC_JWKS_MIN_RELOAD_INTERVAL_MS = 30LL * 1000LL;

// Время жизни JWT client_secret по умолчанию (5 минут) и запас обновления (30 секунд).
inline constexpr std::int64_t OIDC_JWT_CLIENT_SECRET_LIFETIME_SEC = 300;
inline constexpr std::int64_t OIDC_JWT_CLIENT_SECRET_REFRESH_MARGIN_SEC = 30;

inline constexpr std::string_view SAML_IDP_ID = "saml";
inline constexpr std::string_view SAML_CALLBACK_PATH =
    "/_synapse/client/saml2/authn_response";
inline constexpr std::string_view SAML_METADATA_PATH =
    "/_synapse/client/saml2/metadata";
inline constexpr std::string_view SAML_STATUS_SUCCESS =
    "urn:oasis:names:tc:SAML:2.0:status:Success";

inline constexpr std::string_view CAS_IDP_ID = "cas";
inline constexpr std::string_view CAS_TICKET_PATH =
    "/_synapse/client/cas/ticket";

inline constexpr std::string_view JWT_LOGIN_TYPE = "org.matrix.login.jwt";
inline constexpr std::int64_t JWT_DEFAULT_LEEWAY_SEC = 120;

// ============================================================================
// Движок JWT / JWS / JWKS на базе OpenSSL 3 (HS*/RS*/PS*/ES*/EdDSA)
// ============================================================================

// Базовое исключение разбора или проверки JWT/JWS.
class JwtVerificationError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// Исключение истечения срока действия JWT (claim `exp`).
class JwtExpiredError : public JwtVerificationError {
 public:
  using JwtVerificationError::JwtVerificationError;
};

// Исключение неверной криптографической подписи JWT.
class JwtSignatureError : public JwtVerificationError {
 public:
  using JwtVerificationError::JwtVerificationError;
};

// Исключение несовпадения claims JWT (`iss`, `aud`, `nbf`, `nonce`, `at_hash`).
class JwtClaimError : public JwtVerificationError {
 public:
  using JwtVerificationError::JwtVerificationError;
};

// Разобранная структура компактной JWS-сериализации `header.payload.signature`.
struct DecodedJwt {
  pcp::Json header = pcp::Json::object();
  pcp::Json payload = pcp::Json::object();
  std::string signing_input;
  std::vector<std::uint8_t> signature;
  std::string algorithm;
  std::optional<std::string> kid;
};

// Параметры проверки JWT (подпись + стандартные claims RFC 7519).
struct JwtVerifyOptions {
  std::vector<std::string> allowed_algorithms;
  std::optional<std::string> expected_issuer;
  std::optional<std::vector<std::string>> expected_audiences;
  // Если true и expected_audiences не заданы, наличие claim `aud` отклоняется (поведение PyJWT).
  bool reject_unexpected_audience = false;
  std::int64_t leeway_seconds = JWT_DEFAULT_LEEWAY_SEC;
  // Текущее время Unix (секунды); при std::nullopt используется системное время.
  std::optional<std::int64_t> now_seconds;
  bool verify_exp = true;
  bool verify_nbf = true;
  bool require_exp = false;
  bool require_iat = false;
};

// Разбирает компактный JWT без проверки подписи.
[[nodiscard]] DecodedJwt parse_jwt_unverified(std::string_view token);

// Проверяет подпись JWT по симметричному секрету или PEM-ключу/сертификату
// и валидирует claims согласно options. Возвращает JSON payload.
[[nodiscard]] pcp::Json verify_jwt_with_key(
    std::string_view token,
    std::string_view secret_or_pem_key,
    const JwtVerifyOptions& options);

// Проверяет подпись JWT по набору ключей JWKS (RFC 7517, JSON `{"keys": [...]}`)
// с подбором ключа по `kid`, `kty`, `alg`, `use` и валидирует claims.
[[nodiscard]] pcp::Json verify_jwt_with_jwks(
    std::string_view token,
    const pcp::Json& jwks,
    const JwtVerifyOptions& options);

// Подписывает JWT алгоритмом HS256/384/512, RS256/384/512, PS256/384/512,
// ES256/384/512 или EdDSA (через OpenSSL 3 EVP) и возвращает компактную строку JWS.
[[nodiscard]] std::string sign_jwt(
    const pcp::Json& header,
    const pcp::Json& payload,
    std::string_view secret_or_pem_private_key);

// Вычисляет значение `at_hash` по OpenID Connect Core §3.1.3.8 для заданного алгоритма JWS.
[[nodiscard]] std::string compute_oidc_at_hash(
    std::string_view access_token,
    std::string_view jws_alg);

// ============================================================================
// Часть 1: OpenID Connect (перевод synapse/handlers/oidc.py)
// ============================================================================

// Базовая ошибка обработки OpenID Connect.
class OidcError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// Ошибка загрузки OIDC Discovery (`.well-known/openid-configuration`).
class OidcDiscoveryError : public OidcError {
 public:
  using OidcError::OidcError;
};

// Ошибка валидации метаданных OIDC-провайдера.
class OidcMetadataError : public OidcError {
 public:
  using OidcError::OidcError;
};

// Ошибка, возвращённая провайдером OIDC на callback (error + error_description).
class OidcCallbackError : public OidcError {
 public:
  OidcCallbackError(std::string error_code,
                    std::optional<std::string> error_description = std::nullopt);

  std::string error;
  std::optional<std::string> error_description;
};

// Разобранные метаданные OpenID Provider (OIDC Discovery / статическая конфигурация).
struct OidcProviderMetadata {
  std::string issuer;
  std::string authorization_endpoint;
  std::string token_endpoint;
  std::optional<std::string> userinfo_endpoint;
  std::optional<std::string> jwks_uri;
  std::vector<std::string> id_token_signing_alg_values_supported;
  std::vector<std::string> code_challenge_methods_supported;
  std::vector<std::string> token_endpoint_auth_methods_supported;
  bool backchannel_logout_supported = false;
  bool backchannel_logout_session_supported = false;
  pcp::Json raw_json = pcp::Json::object();

  // Разбирает и проверяет метаданные из ответа discovery.
  [[nodiscard]] static OidcProviderMetadata from_discovery_json(
      const pcp::Json& j,
      const std::string& expected_issuer,
      bool skip_verification = false);

  // Формирует метаданные из статических полей OidcProviderConfig (при discover == false).
  [[nodiscard]] static OidcProviderMetadata from_static_config(
      const pcp::config::OidcProviderConfig& config);
};

// Результат обмена authorization code на токены OIDC.
struct OidcToken {
  std::string access_token;
  std::string token_type = "Bearer";
  std::optional<std::string> id_token;
  std::optional<std::string> refresh_token;
  std::optional<std::int64_t> expires_in;
  std::optional<std::string> scope;
  // Проверенные claims из id_token (если присутствовал и прошёл верификацию).
  pcp::Json id_token_claims = pcp::Json::object();
  pcp::Json raw_response = pcp::Json::object();
};

// Проверенный Back-Channel Logout Token (OpenID Connect Back-Channel Logout 1.0).
struct LogoutToken {
  std::string iss;
  std::optional<std::string> sub;
  std::optional<std::string> sid;
  std::optional<std::string> jti;
  std::int64_t iat = 0;
  pcp::Json raw_claims = pcp::Json::object();
};

// Генератор подписанного JWT в качестве client_secret (RFC 7523 / Apple Sign-In).
class JwtClientSecret {
 public:
  JwtClientSecret(
      pcp::config::OidcProviderClientSecretJwtKey key_config,
      std::string client_id,
      std::string issuer,
      pcp::util::Clock& clock);

  // Возвращает действующий подписанный JWT client_secret (перегенерирует перед истечением).
  [[nodiscard]] std::string get_secret();

 private:
  pcp::config::OidcProviderClientSecretJwtKey key_config_;
  std::string client_id_;
  std::string issuer_;
  pcp::util::Clock* clock_ = nullptr;

  mutable std::mutex mutex_;
  std::string cached_jwt_;
  std::int64_t cached_expiry_sec_ = 0;
};

// Абстрактный провайдер отображения атрибутов пользователя OIDC.
class OidcMappingProvider {
 public:
  virtual ~OidcMappingProvider() = default;

  // Извлекает стабильный remote_user_id (обычно `sub`) из объединённого userinfo.
  [[nodiscard]] virtual std::string get_remote_user_id(
      const pcp::Json& userinfo) const = 0;

  // Преобразует объединённые claims/userinfo и OidcToken в UserAttributes Matrix.
  [[nodiscard]] virtual UserAttributes map_user_attributes(
      const pcp::Json& userinfo,
      const OidcToken& token,
      int failures = 0) const = 0;

  // Извлекает атрибуты для проверки attribute_requirements (имя -> список строковых значений).
  [[nodiscard]] virtual std::map<std::string, std::vector<std::string>>
  extract_attributes_for_requirements(const pcp::Json& userinfo) const;
};

// Встроенный провайдер отображения OIDC на шаблонах Jinja2 (перевод JinjaOidcMappingProvider).
class JinjaOidcMappingProvider final : public OidcMappingProvider {
 public:
  explicit JinjaOidcMappingProvider(
      const pcp::config::JinjaOidcMappingConfig& config);

  [[nodiscard]] std::string get_remote_user_id(
      const pcp::Json& userinfo) const override;

  [[nodiscard]] UserAttributes map_user_attributes(
      const pcp::Json& userinfo,
      const OidcToken& token,
      int failures = 0) const override;

  [[nodiscard]] const pcp::config::JinjaOidcMappingConfig& config() const noexcept {
    return config_;
  }

 private:
  [[nodiscard]] std::string render_expr(
      const std::string& tmpl_source,
      const pcp::Json& context) const;

  pcp::config::JinjaOidcMappingConfig config_;
  pcp::util::TemplateRenderer renderer_;
};

// Конкретный провайдер OpenID Connect (перевод OidcProvider из synapse/handlers/oidc.py).
class OidcProvider final : public SsoIdentityProvider {
 public:
  OidcProvider(
      const pcp::config::HomeServerConfig& hs_config,
      pcp::config::OidcProviderConfig provider_config,
      pcp::util::Clock& clock,
      std::shared_ptr<pcp::http::BaseHttpClient> http_client,
      pcp::util::MacaroonGenerator& macaroon_generator,
      SsoHandler& sso_handler,
      std::shared_ptr<OidcMappingProvider> custom_mapping_provider = nullptr);

  // --- Интерфейс SsoIdentityProvider ---
  [[nodiscard]] std::string idp_id() const override { return config_.idp_id; }
  [[nodiscard]] std::string idp_name() const override { return config_.idp_name; }
  [[nodiscard]] std::optional<std::string> idp_icon() const override {
    return config_.idp_icon;
  }
  [[nodiscard]] std::optional<std::string> idp_brand() const override {
    return config_.idp_brand;
  }

  [[nodiscard]] std::string handle_redirect_request(
      pcp::http::SynapseRequest& request,
      const std::optional<std::string>& client_redirect_url,
      const std::optional<std::string>& ui_auth_session_id = std::nullopt) override;

  // --- OpenID Discovery и JWKS ---

  // Загружает и кэширует метаданные OIDC (с повтором при ошибке через RetryOnExceptionCachedCall).
  [[nodiscard]] OidcProviderMetadata load_metadata();

  // Загружает и кэширует набор ключей JWKS (поддерживает принудительное обновление при смене ключей).
  [[nodiscard]] pcp::Json load_jwks(bool force_reload = false);

  // Проверяет, следует ли использовать PKCE (S256) для данного провайдера.
  [[nodiscard]] bool uses_pkce(const OidcProviderMetadata& metadata) const;

  // --- Callback, обмен токенов, проверка ID Token, userinfo и Back-Channel Logout ---

  // Обрабатывает OIDC authorization callback для уже проверенной сессии.
  std::optional<SsoLoginCompletionResult> handle_oidc_callback(
      pcp::http::SynapseRequest& request,
      const std::string& state,
      const pcp::util::OidcSessionData& session_data);

  // Обменивает authorization code на токены (с поддержкой client_secret_basic/post/none,
  // JwtClientSecret и PKCE code_verifier) и проверяет id_token.
  [[nodiscard]] OidcToken exchange_code_for_token(
      const OidcProviderMetadata& metadata,
      const std::string& code,
      const std::string& nonce,
      const std::string& code_verifier);

  // Проверяет ID Token JWT (подпись по JWKS с однократной перезагрузкой, iss/aud/azp/nonce/exp/at_hash).
  [[nodiscard]] pcp::Json verify_id_token(
      const OidcProviderMetadata& metadata,
      const std::string& id_token_str,
      const std::string& expected_nonce,
      const std::optional<std::string>& access_token);

  // Запрашивает профиль пользователя с userinfo_endpoint и сливает его с claims id_token.
  [[nodiscard]] pcp::Json load_userinfo(
      const OidcProviderMetadata& metadata,
      const OidcToken& token);

  // Проверяет Back-Channel Logout Token и отзывает соответствующие сессии/устройства.
  void handle_backchannel_logout(const std::string& logout_token_str);

  // Валидирует LogoutToken JWT (подпись по JWKS, events, запрет nonce, наличие sub или sid).
  [[nodiscard]] LogoutToken verify_logout_token(
      const OidcProviderMetadata& metadata,
      const std::string& logout_token_str);

  [[nodiscard]] const pcp::config::OidcProviderConfig& provider_config()
      const noexcept {
    return config_;
  }
  [[nodiscard]] const std::string& redirect_uri() const noexcept {
    return redirect_uri_;
  }

 private:
  [[nodiscard]] OidcProviderMetadata fetch_metadata_uncached();
  [[nodiscard]] std::optional<std::string> resolve_client_secret();
  [[nodiscard]] std::vector<std::string> allowed_id_token_algs(
      const OidcProviderMetadata& metadata) const;
  [[nodiscard]] pcp::Json verify_jwt_against_provider_jwks(
      const OidcProviderMetadata& metadata,
      std::string_view jwt,
      const JwtVerifyOptions& options);

  const pcp::config::HomeServerConfig* hs_config_ = nullptr;
  pcp::config::OidcProviderConfig config_;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::http::BaseHttpClient> http_client_;
  pcp::util::MacaroonGenerator* macaroon_generator_ = nullptr;
  SsoHandler* sso_handler_ = nullptr;
  std::shared_ptr<OidcMappingProvider> mapping_provider_;
  std::unique_ptr<JwtClientSecret> jwt_client_secret_;

  std::string redirect_uri_;
  bool callback_is_https_ = false;

  std::unique_ptr<pcp::util::caches::RetryOnExceptionCachedCall<OidcProviderMetadata>>
      metadata_cache_;

  mutable std::mutex jwks_mutex_;
  std::optional<pcp::Json> cached_jwks_;
  std::int64_t jwks_last_loaded_ms_ = 0;
};

// Координатор всех настроенных провайдеров OIDC (перевод OidcHandler из oidc.py).
class OidcHandler {
 public:
  OidcHandler(
      const pcp::config::HomeServerConfig& config,
      pcp::util::Clock& clock,
      std::shared_ptr<pcp::http::BaseHttpClient> http_client,
      pcp::util::MacaroonGenerator& macaroon_generator,
      SsoHandler& sso_handler,
      bool register_with_sso = true);

  // Асинхронная/предварительная загрузка OIDC Discovery для всех провайдеров.
  void preload_metadata();

  // Регистрирует дополнительный OidcProvider (удобно для модулей и тестов).
  void add_provider(std::shared_ptr<OidcProvider> provider,
                    bool register_with_sso = true);

  [[nodiscard]] std::shared_ptr<OidcProvider> get_provider(
      const std::string& idp_id) const;

  [[nodiscard]] const std::map<std::string, std::shared_ptr<OidcProvider>>&
  providers() const noexcept {
    return providers_;
  }

  // Точка входа GET /_synapse/client/oidc/callback: проверяет cookie-макарун и
  // делегирует обработку нужному OidcProvider.
  std::optional<SsoLoginCompletionResult> handle_oidc_callback(
      pcp::http::SynapseRequest& request);

  // Точка входа POST /_synapse/client/oidc/backchannel_logout[/{idpId}].
  void handle_backchannel_logout(
      pcp::http::SynapseRequest& request,
      const std::optional<std::string>& idp_id = std::nullopt);

  [[nodiscard]] const pcp::config::HomeServerConfig& config() const noexcept {
    return *config_;
  }
  [[nodiscard]] pcp::util::Clock& clock() const noexcept { return *clock_; }

 private:
  const pcp::config::HomeServerConfig* config_ = nullptr;
  pcp::util::Clock* clock_ = nullptr;
  pcp::util::MacaroonGenerator* macaroon_generator_ = nullptr;
  SsoHandler* sso_handler_ = nullptr;
  bool callback_is_https_ = false;
  std::map<std::string, std::shared_ptr<OidcProvider>> providers_;
};

// ============================================================================
// Часть 2: SAML 2.0 (перевод synapse/handlers/saml.py)
// ============================================================================

// Заменяет '@' на '.' и переводит в допустимый MXID localpart (saml.py:dot_replace_for_mxid).
[[nodiscard]] std::string dot_replace_for_mxid(std::string_view source);

// Данные активного SAML 2.0 AuthnRequest, ожидающего ответ IdP.
struct Saml2SessionData {
  std::optional<std::string> client_redirect_url;
  std::optional<std::string> ui_auth_session_id;
  std::int64_t expiry_ts_ms = 0;
};

// Разобранный ответ SAML 2.0 AuthnResponse / Assertion.
struct SamlAuthnResponse {
  std::string response_id;
  std::optional<std::string> in_response_to;
  std::string issuer;
  std::string status_code;
  std::optional<std::string> status_message;
  std::optional<std::string> name_id;
  std::optional<std::string> session_index;
  std::optional<std::string> not_before;
  std::optional<std::string> not_on_or_after;
  std::optional<std::string> audience;
  // Карта атрибутов утверждения (индексирована по FriendlyName и по Name).
  std::map<std::string, std::vector<std::string>> attributes;
  bool signature_present = false;
  bool signature_verified = false;
  std::string raw_xml;
};

// Абстрактный провайдер отображения атрибутов SAML 2.0 (saml.py).
class SamlMappingProvider {
 public:
  virtual ~SamlMappingProvider() = default;

  [[nodiscard]] virtual std::string get_remote_user_id(
      const SamlAuthnResponse& saml_response,
      const std::optional<std::string>& client_redirect_url) const = 0;

  [[nodiscard]] virtual UserAttributes saml_response_to_user_attributes(
      const SamlAuthnResponse& saml_response,
      int failures = 0,
      const std::optional<std::string>& client_redirect_url = std::nullopt) const = 0;
};

// Встроенный провайдер отображения SAML 2.0 (перевод DefaultSamlMappingProvider).
class DefaultSamlMappingProvider final : public SamlMappingProvider {
 public:
  explicit DefaultSamlMappingProvider(pcp::config::SamlMappingConfig config = {});

  [[nodiscard]] std::string get_remote_user_id(
      const SamlAuthnResponse& saml_response,
      const std::optional<std::string>& client_redirect_url) const override;

  [[nodiscard]] UserAttributes saml_response_to_user_attributes(
      const SamlAuthnResponse& saml_response,
      int failures = 0,
      const std::optional<std::string>& client_redirect_url =
          std::nullopt) const override;

 private:
  pcp::config::SamlMappingConfig config_;
};

// Обработчик аутентификации SAML 2.0 (перевод SamlHandler из synapse/handlers/saml.py).
class SamlHandler final : public SsoIdentityProvider {
 public:
  SamlHandler(
      const pcp::config::HomeServerConfig& config,
      pcp::util::Clock& clock,
      SsoHandler& sso_handler,
      std::shared_ptr<SamlMappingProvider> custom_mapping_provider = nullptr,
      bool register_with_sso = true,
      bool start_background_tasks = true);

  // Фабрика создания shared_ptr<SamlHandler> с автоматической регистрацией в SsoHandler.
  [[nodiscard]] static std::shared_ptr<SamlHandler> create(
      const pcp::config::HomeServerConfig& config,
      pcp::util::Clock& clock,
      SsoHandler& sso_handler,
      std::shared_ptr<SamlMappingProvider> custom_mapping_provider = nullptr,
      bool register_with_sso = true,
      bool start_background_tasks = true);

  ~SamlHandler() override;

  SamlHandler(const SamlHandler&) = delete;
  SamlHandler& operator=(const SamlHandler&) = delete;

  void shutdown();

  // --- Интерфейс SsoIdentityProvider ---
  [[nodiscard]] std::string idp_id() const override {
    return std::string(SAML_IDP_ID);
  }
  [[nodiscard]] std::string idp_name() const override {
    return config_->saml2.idp_name;
  }
  [[nodiscard]] std::optional<std::string> idp_icon() const override {
    return config_->saml2.idp_icon;
  }
  [[nodiscard]] std::optional<std::string> idp_brand() const override {
    return config_->saml2.idp_brand;
  }

  // Генерирует SAML 2.0 AuthnRequest (DEFLATE + Base64 + URL-encoding) и возвращает URL IdP.
  [[nodiscard]] std::string handle_redirect_request(
      pcp::http::SynapseRequest& request,
      const std::optional<std::string>& client_redirect_url,
      const std::optional<std::string>& ui_auth_session_id = std::nullopt) override;

  // Разбирает и проверяет Base64-кодированный SAMLResponse (HTTP-POST binding),
  // включая статус, временные границы, Audience, InResponseTo и XMLDSig.
  [[nodiscard]] SamlAuthnResponse parse_and_validate_saml_response(
      const std::string& saml_response_b64) const;

  // Обрабатывает POST /_synapse/client/saml2/authn_response.
  std::optional<SsoLoginCompletionResult> handle_saml_response(
      pcp::http::SynapseRequest& request,
      const std::string& saml_response_b64);

  // Генерирует XML метаданных Service Provider (/_synapse/client/saml2/metadata).
  [[nodiscard]] std::string get_metadata_xml() const;

  // Очищает истёкшие записи ожидающих SAML AuthnRequest.
  void expire_sessions();

  // Возвращает число активных незавершённых SAML-запросов (для диагностики и тестов).
  [[nodiscard]] std::size_t outstanding_request_count() const;

 private:
  [[nodiscard]] std::string resolve_idp_sso_url() const;
  [[nodiscard]] std::string resolve_sp_entity_id() const;
  [[nodiscard]] std::string resolve_acs_url() const;
  [[nodiscard]] std::optional<std::string> resolve_idp_cert_pem() const;

  const pcp::config::HomeServerConfig* config_ = nullptr;
  pcp::util::Clock* clock_ = nullptr;
  SsoHandler* sso_handler_ = nullptr;
  std::shared_ptr<SamlMappingProvider> mapping_provider_;

  mutable std::mutex sessions_mutex_;
  std::map<std::string, Saml2SessionData> outstanding_requests_;

  std::shared_ptr<std::atomic<bool>> alive_flag_;
  std::shared_ptr<pcp::util::LoopingCall> expire_loop_;
};

// ============================================================================
// Часть 3: CAS v2/v3 (перевод synapse/handlers/cas.py)
// ============================================================================

// Ошибка валидации билета CAS или разбора ответа сервера CAS.
class CasError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// Разобранный успешный XML-ответ CAS (`<cas:authenticationSuccess>`).
struct CasResponse {
  std::string username;
  std::map<std::string, std::vector<std::string>> attributes;

  [[nodiscard]] bool operator==(const CasResponse&) const = default;
};

// Обработчик аутентификации Central Authentication Service (CAS v2 / v3).
class CasHandler final : public SsoIdentityProvider {
 public:
  CasHandler(
      const pcp::config::HomeServerConfig& config,
      std::shared_ptr<pcp::http::BaseHttpClient> http_client,
      SsoHandler& sso_handler,
      bool register_with_sso = true);

  // Фабрика создания shared_ptr<CasHandler> с автоматической регистрацией в SsoHandler.
  [[nodiscard]] static std::shared_ptr<CasHandler> create(
      const pcp::config::HomeServerConfig& config,
      std::shared_ptr<pcp::http::BaseHttpClient> http_client,
      SsoHandler& sso_handler,
      bool register_with_sso = true);

  // --- Интерфейс SsoIdentityProvider ---
  [[nodiscard]] std::string idp_id() const override {
    return std::string(CAS_IDP_ID);
  }
  [[nodiscard]] std::string idp_name() const override {
    return config_->cas.idp_name;
  }
  [[nodiscard]] std::optional<std::string> idp_icon() const override {
    return config_->cas.idp_icon;
  }
  [[nodiscard]] std::optional<std::string> idp_brand() const override {
    return config_->cas.idp_brand;
  }

  // Возвращает URL перенаправления на `<cas_server_url>/login?service=...`.
  [[nodiscard]] std::string handle_redirect_request(
      pcp::http::SynapseRequest& request,
      const std::optional<std::string>& client_redirect_url,
      const std::optional<std::string>& ui_auth_session_id = std::nullopt) override;

  // Обрабатывает возврат с CAS-тикетом GET /_synapse/client/cas/ticket.
  std::optional<SsoLoginCompletionResult> handle_ticket(
      pcp::http::SynapseRequest& request,
      const std::string& ticket,
      const std::optional<std::string>& client_redirect_url,
      const std::optional<std::string>& ui_auth_session_id = std::nullopt);

  // Проверяет тикет на CAS-сервере (/proxyValidate для v2 или /p3/proxyValidate для v3).
  [[nodiscard]] CasResponse validate_ticket(
      const std::string& ticket,
      const std::string& service_url) const;

  // Разбирает XML-ответ `<serviceResponse>` сервера CAS (v2/v3).
  [[nodiscard]] static CasResponse parse_cas_xml_response(
      std::string_view xml_body);

 private:
  [[nodiscard]] std::string build_service_url(
      const std::optional<std::string>& client_redirect_url,
      const std::optional<std::string>& ui_auth_session_id) const;

  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::shared_ptr<pcp::http::BaseHttpClient> http_client_;
  SsoHandler* sso_handler_ = nullptr;
  std::string cas_server_url_;
  std::string cas_service_url_;
  std::int64_t cas_protocol_version_ = 2;
};

// ============================================================================
// Часть 4: JWT Login (перевод synapse/handlers/jwt.py)
// ============================================================================

// Зависимости обработчика входа по JWT (без циклических заголовков).
struct JwtHandlerDependencies {
  const pcp::config::HomeServerConfig* config = nullptr;
  pcp::util::Clock* clock = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store;

  // Опциональный хук регистрации нового пользователя по JWT.
  // (localpart, display_name) -> user_id.
  using RegisterUserFn = std::function<std::string(
      const std::string& localpart,
      const std::optional<std::string>& display_name)>;

  // Опциональный хук проверки существования пользователя без учёта регистра.
  using CheckUserExistsFn = std::function<std::optional<std::string>(
      const std::string& user_id)>;

  RegisterUserFn register_user_fn;
  CheckUserExistsFn check_user_exists_fn;
};

// Результат проверки входа по JWT (org.matrix.login.jwt).
struct JwtLoginResult {
  std::string user_id;
  std::optional<std::string> display_name;
  bool newly_registered = false;
};

// Обработчик входа по JSON Web Token (перевод JwtHandler из synapse/handlers/jwt.py).
class JwtHandler {
 public:
  explicit JwtHandler(JwtHandlerDependencies deps);

  // Проверяет объект запроса POST /login с type == "org.matrix.login.jwt".
  // При невалидном, просроченном или отсутствующем токене выбрасывает
  // pcp::api::LoginError(403, ..., Codes::FORBIDDEN).
  // При необходимости автоматически регистрирует пользователя на локальном сервере.
  [[nodiscard]] JwtLoginResult validate_login(const pcp::Json& login_submission);

  // Возвращает true, если JWT-аутентификация включена в конфигурации.
  [[nodiscard]] bool enabled() const noexcept { return jwt_enabled_; }

 private:
  JwtHandlerDependencies deps_;
  std::string server_name_;
  bool jwt_enabled_ = false;
  std::string jwt_secret_;
  std::string jwt_algorithm_ = "HS256";
  std::string jwt_subject_claim_ = "sub";
  std::optional<std::string> jwt_display_name_claim_;
  std::optional<std::string> jwt_issuer_;
  std::optional<std::vector<std::string>> jwt_audiences_;
};

}  // namespace pcp::handlers
