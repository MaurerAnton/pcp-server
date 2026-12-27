#pragma once

// Конфигурация аутентификации, паролей, сторонних провайдеров, JWT и MAS
// (перевод synapse/config/auth.py, synapse/config/password_auth_providers.py,
// synapse/config/jwt.py, synapse/config/mas.py и read_secret_from_file_once
// из synapse/config/experimental.py Matrix Synapse v1.167.1).

#include "pcp/config/base.hpp"
#include "pcp/pch.hpp"
#include "pcp/util/runtime_helpers.hpp"

#include <yaml-cpp/yaml.h>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace pcp::config {

// ============================================================================
// Константы провайдеров парольной аутентификации (password_auth_providers.py)
// ============================================================================

inline constexpr std::string_view LDAP_PROVIDER = "ldap_auth_provider.LdapAuthProvider";
inline constexpr std::string_view LEGACY_LDAP_PROVIDER =
    "synapse.util.ldap_auth_provider.LdapAuthProvider";

// ============================================================================
// PasswordConfig и AuthConfig (synapse/config/auth.py)
// ============================================================================

// Режим работы парольной аутентификации (true / false / "only_for_reauth").
enum class PasswordEnabledMode : std::uint8_t {
  Disabled,
  Enabled,
  OnlyForReauth,
};

[[nodiscard]] std::string_view to_string(PasswordEnabledMode mode) noexcept;

// Настройки блока password_config (synapse/config/auth.py + password_policy.py).
struct PasswordConfig {
  PasswordEnabledMode enabled_mode = PasswordEnabledMode::Enabled;
  bool enabled_for_login = true;
  bool enabled_for_reauth = true;
  bool localdb_enabled = true;
  std::string pepper;
  pcp::Json policy = pcp::Json::object();
  bool policy_enabled = false;
  std::optional<std::int64_t> policy_minimum_length;
  bool policy_require_digit = false;
  bool policy_require_symbol = false;
  bool policy_require_lowercase = false;
  bool policy_require_uppercase = false;

  // Разбирает YAML-узел password_config с учётом флага делегирования аутентификации (MAS).
  [[nodiscard]] static PasswordConfig parse(const YAML::Node& password_node,
                                            bool auth_delegated = false);

  // Формирует клиентский JSON ответа /_matrix/client/v3/password_policy (m.* поля).
  [[nodiscard]] pcp::Json to_client_policy_json() const;

  // Сериализует настройки PasswordConfig в JSON.
  [[nodiscard]] pcp::Json to_json() const;

  [[nodiscard]] bool operator==(const PasswordConfig&) const = default;
};

// Секция конфигурации аутентификации и входа по паролю/существующей сессии (auth.py).
class AuthConfig : public Config {
 public:
  explicit AuthConfig(RootConfig* root_config = nullptr);
  ~AuthConfig() override = default;

  [[nodiscard]] std::string_view section() const noexcept override { return "auth"; }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;
  [[nodiscard]] std::string generate_config_section(
      const std::string& data_dir_path,
      const std::string& server_name) const override;
  void reset() override;

  // Структурированные настройки блока password_config (синхронизированы с плоскими полями).
  PasswordConfig password_config;

  // Плоские поля, полностью совместимые с synapse.config.auth.AuthConfig.
  bool password_enabled_for_login = true;
  bool password_enabled_for_reauth = true;
  bool password_localdb_enabled = true;
  std::string password_pepper;
  pcp::Json password_policy = pcp::Json::object();
  bool password_policy_enabled = false;

  // Параметры user-interactive authentication (ui_auth).
  std::int64_t ui_auth_session_timeout = 0;

  // Параметры входа через существующую сессию (login_via_existing_session).
  bool login_via_existing_enabled = false;
  bool login_via_existing_require_ui_auth = true;
  std::int64_t login_via_existing_token_timeout = 5LL * 60LL * 1000LL;
};

// ============================================================================
// PasswordAuthProviderConfig (synapse/config/password_auth_providers.py)
// ============================================================================

// Загруженный устаревший провайдер парольной аутентификации (модуль + разобранный конфиг).
struct PasswordAuthProviderEntry {
  std::string module_name;
  pcp::util::ModuleProvider provider;
  pcp::Json config = pcp::Json::object();
};

// Секция конфигурации устаревших password_providers и ldap_config (password_auth_providers.py).
class PasswordAuthProviderConfig : public Config {
 public:
  explicit PasswordAuthProviderConfig(RootConfig* root_config = nullptr);
  ~PasswordAuthProviderConfig() override = default;

  [[nodiscard]] std::string_view section() const noexcept override {
    return "authproviders";
  }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;
  [[nodiscard]] std::string generate_config_section(
      const std::string& data_dir_path,
      const std::string& server_name) const override;
  void reset() override;

  // Список загруженных провайдеров (аналог list[tuple[type, Any]] в Synapse).
  std::vector<PasswordAuthProviderEntry> password_providers;
};

// ============================================================================
// JwtConfig (synapse/config/jwt.py)
// ============================================================================

// Секция конфигурации аутентификации по JSON Web Token (jwt.py).
class JwtConfig : public Config {
 public:
  explicit JwtConfig(RootConfig* root_config = nullptr);
  ~JwtConfig() override = default;

  [[nodiscard]] std::string_view section() const noexcept override { return "jwt"; }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;
  [[nodiscard]] std::string generate_config_section(
      const std::string& data_dir_path,
      const std::string& server_name) const override;
  void reset() override;

  bool jwt_enabled = false;
  std::optional<std::string> jwt_secret;
  std::optional<std::string> jwt_algorithm;
  std::optional<std::string> jwt_subject_claim;
  std::optional<std::string> jwt_display_name_claim;
  std::optional<std::string> jwt_issuer;
  std::optional<std::vector<std::string>> jwt_audiences;
};

// Псевдоним с точным именем класса из synapse/config/jwt.py.
using JWTConfig = JwtConfig;

// ============================================================================
// Хелпер мемоизированного чтения секретов и MasConfig (synapse/config/mas.py)
// ============================================================================

// Считывает секрет из файла с обрезкой пробельных символов и кеширует результат в памяти
// (перевод read_secret_from_file_once из synapse/config/experimental.py).
[[nodiscard]] std::string read_secret_from_file_once(
    const std::string& file_path,
    const std::vector<std::string>& config_path = {});

// Очищает внутренний кеш read_secret_from_file_once (для модульных тестов).
void clear_secret_file_cache();

// Строго валидируемая модель параметров matrix_authentication_service (MasConfigModel).
struct MasConfigModel {
  bool enabled = false;
  std::string endpoint = "http://localhost:8080";
  bool force_http2 = false;
  std::optional<std::string> secret;
  std::optional<std::string> secret_path;

  // Валидирует и разбирает YAML-отображение matrix_authentication_service.
  [[nodiscard]] static MasConfigModel parse(const YAML::Node& mas_node);

  // Проверяет взаимную исключительность и обязательность secret / secret_path.
  void verify_secret() const;

  [[nodiscard]] bool operator==(const MasConfigModel&) const = default;
};

// Секция интеграции с Matrix Authentication Service / OAuth delegation (mas.py).
class MasConfig : public Config {
 public:
  explicit MasConfig(RootConfig* root_config = nullptr);
  ~MasConfig() override = default;

  [[nodiscard]] std::string_view section() const noexcept override { return "mas"; }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;
  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path,
                   bool allow_secrets_in_config);
  [[nodiscard]] std::string generate_config_section(
      const std::string& data_dir_path,
      const std::string& server_name) const override;
  void validate_section() const override;
  void reset() override;

  // Проверяет конфликты с остальными секциями RootConfig при включённой делегации OAuth.
  void check_config_conflicts(const RootConfig& root) const;

  // Возвращает общий секрет MAS (inline или лениво/кешированно считанный из secret_path).
  [[nodiscard]] std::string secret() const;

  [[nodiscard]] bool has_secret() const noexcept {
    return secret_.has_value() || secret_path_.has_value();
  }
  [[nodiscard]] const std::optional<std::string>& secret_path() const noexcept {
    return secret_path_;
  }

  bool enabled = false;
  std::string endpoint = "http://localhost:8080";
  bool force_http2 = false;

 private:
  std::optional<std::string> secret_;
  std::optional<std::string> secret_path_;
};

}  // namespace pcp::config
