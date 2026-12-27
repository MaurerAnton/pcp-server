#pragma once

// Конфигурация SSO, OpenID Connect (OIDC), SAML 2.0 и CAS
// (перевод synapse/config/sso.py, synapse/config/oidc.py, synapse/config/saml2.py
// и synapse/config/cas.py Matrix Synapse v1.167.1).

#include "pcp/config/base.hpp"
#include "pcp/pch.hpp"

#include <yaml-cpp/yaml.h>

#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::config {

// ============================================================================
// Константы SSO / OIDC / SAML2 (sso.py, oidc.py, saml2.py)
// ============================================================================

inline constexpr std::string_view SSO_LEGACY_TEMPLATE_DIR_WARNING =
    "\n"
    "This server's configuration file is using the deprecated 'template_dir' setting in the\n"
    "'sso' section. Support for this setting has been deprecated and will be removed in a\n"
    "future version of Synapse. Server admins should instead use the new\n"
    "'custom_template_directory' setting documented here:\n"
    "https://element-hq.github.io/synapse/latest/templates.html\n"
    "---------------------------------------------------------------------------------------";

inline constexpr std::string_view DEFAULT_OIDC_USER_MAPPING_PROVIDER =
    "synapse.handlers.oidc.JinjaOidcMappingProvider";
inline constexpr std::string_view LEGACY_OIDC_USER_MAPPING_PROVIDER =
    "synapse.handlers.oidc_handler.JinjaOidcMappingProvider";

inline constexpr std::string_view DEFAULT_SAML_USER_MAPPING_PROVIDER =
    "synapse.handlers.saml.DefaultSamlMappingProvider";
inline constexpr std::string_view LEGACY_SAML_USER_MAPPING_PROVIDER =
    "synapse.handlers.saml_handler.DefaultSamlMappingProvider";

// Идентификатор привязки SAML 2.0 HTTP-POST (эквивалент saml2.BINDING_HTTP_POST).
inline constexpr std::string_view SAML2_BINDING_HTTP_POST =
    "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";

// ============================================================================
// SsoAttributeRequirement и SSOConfig (synapse/config/sso.py)
// ============================================================================

// Требование к наличию и/или значению атрибута SSO (attribute_requirements).
struct SsoAttributeRequirement {
  std::string attribute;
  // Если не заданы ни value, ни one_of, атрибут должен просто присутствовать.
  std::optional<std::string> value;
  std::optional<std::vector<std::string>> one_of;

  [[nodiscard]] static const pcp::Json& json_schema();
  [[nodiscard]] static SsoAttributeRequirement from_json(const pcp::Json& j);
  [[nodiscard]] pcp::Json to_json() const;

  // Проверяет, удовлетворяет ли набор значений атрибута данному требованию.
  [[nodiscard]] bool matches(const std::vector<std::string>& values) const;

  [[nodiscard]] bool operator==(const SsoAttributeRequirement&) const = default;
};

// Общая секция конфигурации SSO (шаблоны, белый список клиентов, обновление профиля).
class SSOConfig : public Config {
 public:
  explicit SSOConfig(RootConfig* root_config = nullptr);
  ~SSOConfig() override = default;

  [[nodiscard]] std::string_view section() const noexcept override { return "sso"; }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;
  [[nodiscard]] std::string generate_config_section(
      const std::string& data_dir_path,
      const std::string& server_name) const override;
  void reset() override;

  std::optional<std::string> sso_template_dir;

  LoadedTemplate sso_login_idp_picker_template;
  LoadedTemplate sso_redirect_confirm_template;
  LoadedTemplate sso_auth_confirm_template;
  LoadedTemplate sso_error_template;
  // Шаблоны без подстановок рендерятся один раз при загрузке конфигурации (sso.py).
  std::string sso_account_deactivated_template;
  std::string sso_auth_success_template;
  LoadedTemplate sso_auth_bad_user_template;

  std::vector<std::string> sso_client_whitelist;
  bool sso_update_profile_information = false;
};

using SsoConfig = SSOConfig;

// ============================================================================
// OidcProviderClientSecretJwtKey, JinjaOidcMappingConfig, OidcProviderConfig, OidcConfig
// (synapse/config/oidc.py)
// ============================================================================

// JSON-схемы валидации OIDC (точное соответствие OIDC_*_SCHEMA из synapse/config/oidc.py).
[[nodiscard]] const pcp::Json& oidc_provider_config_schema();
[[nodiscard]] const pcp::Json& oidc_provider_config_with_id_schema();
[[nodiscard]] const pcp::Json& oidc_provider_list_schema();
[[nodiscard]] const pcp::Json& oidc_config_schema();
[[nodiscard]] const pcp::Json& oidc_main_config_schema();

// Ключ подписи JWT, используемый в качестве client_secret (client_secret_jwt_key).
struct OidcProviderClientSecretJwtKey {
  // PEM-кодированный ключ подписи.
  std::string key;
  // Заголовки JWT (обязательно содержит "alg").
  std::map<std::string, std::string> jwt_header;
  // Дополнительные поля полезной нагрузки JWT.
  std::map<std::string, std::string> jwt_payload;

  [[nodiscard]] bool operator==(const OidcProviderClientSecretJwtKey&) const = default;
};

// Разобранная конфигурация встроенного JinjaOidcMappingProvider (synapse/handlers/oidc.py).
struct JinjaOidcMappingConfig {
  std::string subject_template = "{{ user.sub }}";
  std::string picture_template = "{{ user.picture }}";
  std::optional<std::string> localpart_template;
  std::optional<std::string> display_name_template;
  std::optional<std::string> email_template;
  std::map<std::string, std::string> extra_attributes;
  bool confirm_localpart = false;

  [[nodiscard]] static JinjaOidcMappingConfig parse_config(const pcp::Json& config);
  [[nodiscard]] pcp::Json to_json() const;

  [[nodiscard]] bool operator==(const JinjaOidcMappingConfig&) const = default;
};

// Конфигурация одного провайдера идентификации OpenID Connect (OidcProviderConfig).
struct OidcProviderConfig {
  // Уникальный идентификатор IdP ("oidc" или "oidc-<idp_id>").
  std::string idp_id;
  // Отображаемое имя IdP для клиентов Matrix.
  std::string idp_name = "OIDC";
  // Опциональный MXC URI иконки IdP (MSC2858).
  std::optional<std::string> idp_icon;
  // Опциональный идентификатор бренда IdP.
  std::optional<std::string> idp_brand;

  // Использовать ли OIDC Discovery (/.well-known/openid-configuration).
  bool discover = true;
  // Issuer URL провайдера OIDC.
  std::string issuer;
  // OAuth2 client_id.
  std::string client_id;
  // OAuth2 client_secret (если не задан, может использоваться client_secret_jwt_key или "none").
  std::optional<std::string> client_secret;
  // Ключ генерации JWT для аутентификации клиента.
  std::optional<OidcProviderClientSecretJwtKey> client_secret_jwt_key;
  // Метод аутентификации клиента: "client_secret_basic", "client_secret_post" или "none".
  std::string client_auth_method = "client_secret_basic";
  // Режим PKCE: "auto", "always" или "never".
  std::string pkce_method = "auto";

  // Поддерживаемые алгоритмы подписи JWS для id_token (по умолчанию downstream RS256).
  std::optional<std::vector<std::string>> id_token_signing_alg_values_supported;
  // Запрашиваемые OAuth2 scopes (по умолчанию ["openid"]).
  std::vector<std::string> scopes = {"openid"};

  // Явные эндпоинты (требуются при discover == false).
  std::optional<std::string> authorization_endpoint;
  std::optional<std::string> token_endpoint;
  std::optional<std::string> userinfo_endpoint;
  std::optional<std::string> jwks_uri;

  // Настройки Back-Channel Logout.
  bool backchannel_logout_enabled = false;
  bool backchannel_logout_ignore_sub = false;
  // Пропускать ли валидацию метаданных discovery.
  bool skip_verification = false;
  // Способ получения профиля пользователя: "auto" или "userinfo_endpoint".
  std::string user_profile_method = "auto";
  // Опциональная замена стандартного redirect_uri.
  std::optional<std::string> redirect_uri;
  // Разрешать ли привязку OIDC-входа к существующей учётной записи.
  bool allow_existing_users = false;

  // Класс и разобранная конфигурация модуля отображения атрибутов пользователя.
  std::string user_mapping_provider_class = std::string(DEFAULT_OIDC_USER_MAPPING_PROVIDER);
  pcp::Json user_mapping_provider_config = pcp::Json::object();
  std::optional<JinjaOidcMappingConfig> parsed_jinja_mapping_config;

  // Требуемые атрибуты userinfo для разрешения входа/регистрации.
  std::vector<SsoAttributeRequirement> attribute_requirements;
  // Разрешена ли автоматическая регистрация новых пользователей через OIDC.
  bool enable_registration = true;

  // Дополнительные статические и пробрасываемые параметры запроса авторизации.
  std::map<std::string, std::string> additional_authorization_parameters;
  std::vector<std::string> passthrough_authorization_parameters;

  // Разбирает один словарь провайдера OIDC с проверками и нормализацией idp_id.
  [[nodiscard]] static OidcProviderConfig parse_dict(
      const pcp::Json& oidc_config,
      const std::vector<std::string>& config_path);

  [[nodiscard]] bool operator==(const OidcProviderConfig&) const = default;
};

// Секция конфигурации OpenID Connect (synapse/config/oidc.py).
class OidcConfig : public Config {
 public:
  explicit OidcConfig(RootConfig* root_config = nullptr);
  ~OidcConfig() override = default;

  [[nodiscard]] std::string_view section() const noexcept override { return "oidc"; }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;
  [[nodiscard]] std::string generate_config_section(
      const std::string& data_dir_path,
      const std::string& server_name) const override;
  void reset() override;

  // OIDC включён, если настроен хотя бы один провайдер.
  [[nodiscard]] bool oidc_enabled() const noexcept { return !oidc_providers.empty(); }

  std::vector<OidcProviderConfig> oidc_providers;
  std::string oidc_callback_url;
};

// Псевдоним с точным именем класса из synapse/config/oidc.py.
using OIDCConfig = OidcConfig;

// ============================================================================
// SAML2Config (synapse/config/saml2.py)
// ============================================================================

// JSON-схема списка attribute_requirements для SAML2.
[[nodiscard]] const pcp::Json& saml2_attribute_requirements_schema();

// Рекурсивное глубокое слияние двух JSON-словарей (перевод _dict_merge из saml2.py).
void saml2_dict_merge(const pcp::Json& merge_dict, pcp::Json& into_dict);

// Разобранная конфигурация встроенного DefaultSamlMappingProvider (synapse/handlers/saml.py).
struct SamlMappingConfig {
  std::string mxid_source_attribute = "uid";
  std::string mxid_mapping = "hexencode";

  [[nodiscard]] static SamlMappingConfig parse_config(const pcp::Json& config);
  [[nodiscard]] static std::pair<std::set<std::string>, std::set<std::string>>
  get_saml_attributes(const SamlMappingConfig& config);

  // Преобразует значение исходного атрибута SAML в допустимый MXID localpart.
  [[nodiscard]] std::string map_mxid(std::string_view source) const;

  [[nodiscard]] pcp::Json to_json() const;

  [[nodiscard]] bool operator==(const SamlMappingConfig&) const = default;
};

// Секция конфигурации SAML 2.0 (synapse/config/saml2.py).
class SAML2Config : public Config {
 public:
  // Время жизни SAML-сессии по умолчанию ("15m" = 900000 мс).
  static constexpr std::int64_t DEFAULT_SAML_SESSION_LIFETIME_MS = 15LL * 60LL * 1000LL;

  explicit SAML2Config(RootConfig* root_config = nullptr);
  ~SAML2Config() override = default;

  [[nodiscard]] std::string_view section() const noexcept override { return "saml2"; }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;
  [[nodiscard]] std::string generate_config_section(
      const std::string& data_dir_path,
      const std::string& server_name) const override;
  void reset() override;

  // Формирует базовый словарь конфигурации SAML2 SP (entityid, endpoints, required/optional).
  [[nodiscard]] pcp::Json default_saml_config_dict(
      const std::set<std::string>& required_attributes,
      std::set<std::string> optional_attributes,
      std::string_view public_baseurl) const;

  bool saml2_enabled = false;
  std::vector<SsoAttributeRequirement> attribute_requirements;
  std::string saml2_grandfathered_mxid_source_attribute = "uid";
  std::optional<std::string> saml2_idp_entityid;

  std::string idp_name = "SAML";
  std::optional<std::string> idp_icon;
  std::optional<std::string> idp_brand;

  std::string saml2_user_mapping_provider_class =
      std::string(DEFAULT_SAML_USER_MAPPING_PROVIDER);
  pcp::Json saml2_user_mapping_provider_config = pcp::Json::object();
  std::optional<SamlMappingConfig> parsed_default_mapping_config;

  // Итоговая объединённая конфигурация SAML2 Service Provider (SPConfig).
  pcp::Json saml2_sp_config = pcp::Json::object();
  std::optional<std::string> saml2_config_path;

  // Время жизни SAML2-сессии в миллисекундах.
  std::int64_t saml2_session_lifetime = DEFAULT_SAML_SESSION_LIFETIME_MS;
};

using Saml2Config = SAML2Config;

// ============================================================================
// CasConfig (synapse/config/cas.py)
// ============================================================================

// JSON-схема отображения required_attributes для CAS.
[[nodiscard]] const pcp::Json& cas_required_attributes_schema();

// Секция конфигурации Central Authentication Service (CAS) (synapse/config/cas.py).
class CasConfig : public Config {
 public:
  explicit CasConfig(RootConfig* root_config = nullptr);
  ~CasConfig() override = default;

  [[nodiscard]] std::string_view section() const noexcept override { return "cas"; }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;
  [[nodiscard]] std::string generate_config_section(
      const std::string& data_dir_path,
      const std::string& server_name) const override;
  void reset() override;

  bool cas_enabled = false;
  std::optional<std::string> cas_server_url;
  std::optional<std::string> cas_service_url;
  std::optional<std::int64_t> cas_protocol_version;
  std::optional<std::string> cas_displayname_attribute;
  std::vector<SsoAttributeRequirement> cas_required_attributes;
  bool cas_enable_registration = false;
  std::optional<bool> cas_allow_numeric_ids = false;
  std::optional<std::string> cas_numeric_ids_prefix = std::string("u");

  std::string idp_name = "CAS";
  std::optional<std::string> idp_icon;
  std::optional<std::string> idp_brand;
};

using CASConfig = CasConfig;

}  // namespace pcp::config
