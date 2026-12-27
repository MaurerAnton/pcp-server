#pragma once

// Конфигурация регистрации, времени жизни сессий/токенов, CAPTCHA, согласия с политикой
// конфиденциальности и срока действия учётных записей (перевод synapse/config/registration.py,
// synapse/config/captcha.py, synapse/config/consent.py и synapse/config/account_validity.py
// Matrix Synapse v1.167.1).

#include "pcp/api/constants.hpp"
#include "pcp/config/base.hpp"
#include "pcp/pch.hpp"
#include "pcp/util/threepids.hpp"

#include <yaml-cpp/yaml.h>

#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace pcp::config {

// ============================================================================
// Диагностические сообщения и предупреждения (registration.py, captcha.py, account_validity.py)
// ============================================================================

inline constexpr std::string_view NO_EMAIL_DELEGATE_ERROR =
    "Delegation of email verification to an identity server is no longer supported. To\n"
    "continue to allow users to add email addresses to their accounts, and use them for\n"
    "password resets, configure Synapse with an SMTP server via the `email` setting, and\n"
    "remove `account_threepid_delegates.email`.\n";

inline constexpr std::string_view CONFLICTING_SHARED_SECRET_OPTS_ERROR =
    "You have configured both `registration_shared_secret` and\n"
    "`registration_shared_secret_path`. These are mutually incompatible.\n";

inline constexpr std::string_view CONFLICTING_RECAPTCHA_PRIVATE_KEY_OPTS_ERROR =
    "You have configured both `recaptcha_private_key` and\n"
    "`recaptcha_private_key_path`. These are mutually incompatible.\n";

inline constexpr std::string_view CONFLICTING_RECAPTCHA_PUBLIC_KEY_OPTS_ERROR =
    "You have configured both `recaptcha_public_key` and `recaptcha_public_key_path`.\n"
    "These are mutually incompatible.\n";

inline constexpr std::string_view ACCOUNT_VALIDITY_LEGACY_TEMPLATE_DIR_WARNING =
    "\n"
    "This server's configuration file is using the deprecated 'template_dir' setting in the\n"
    "'account_validity' section. Support for this setting has been deprecated and will be\n"
    "removed in a future version of Synapse. Server admins should instead use the new\n"
    "'custom_template_directory' setting documented here:\n"
    "https://element-hq.github.io/synapse/latest/templates.html\n"
    "---------------------------------------------------------------------------------------";

// Псевдоним ограничения allowed_local_3pids из pcp::util.
using AllowedLocal3PidConstraint = pcp::util::AllowedLocal3PidConstraint;

// ============================================================================
// SessionConfig (время жизни сессий и токенов доступа из registration.py)
// ============================================================================

// Настройки длительности сессий, обновляемых и необновляемых токенов доступа (MSC2918).
struct SessionConfig {
  // Значение refreshable_access_token_lifetime по умолчанию ("5m" = 300000 мс).
  static constexpr std::int64_t DEFAULT_REFRESHABLE_ACCESS_TOKEN_LIFETIME_MS =
      5LL * 60LL * 1000LL;

  std::optional<std::int64_t> session_lifetime;
  std::optional<std::int64_t> refreshable_access_token_lifetime =
      DEFAULT_REFRESHABLE_ACCESS_TOKEN_LIFETIME_MS;
  std::optional<std::int64_t> nonrefreshable_access_token_lifetime;
  std::optional<std::int64_t> refresh_token_lifetime;

  // Разбирает и проверяет согласованность параметров времени жизни из YAML-конфигурации.
  [[nodiscard]] static SessionConfig parse(const YAML::Node& config);

  // Проверяет, что времена жизни токенов не превышают session_lifetime.
  void validate(bool refreshable_explicitly_configured = true) const;

  [[nodiscard]] pcp::Json to_json() const;

  [[nodiscard]] bool operator==(const SessionConfig&) const = default;
};

// ============================================================================
// RegistrationConfig (synapse/config/registration.py)
// ============================================================================

// Секция конфигурации регистрации пользователей, 3PID, авто-входа в комнаты и сессий.
class RegistrationConfig : public Config {
 public:
  explicit RegistrationConfig(RootConfig* root_config = nullptr);
  ~RegistrationConfig() override = default;

  [[nodiscard]] std::string_view section() const noexcept override {
    return "registration";
  }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;
  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path,
                   bool allow_secrets_in_config);

  [[nodiscard]] std::string generate_config_section(
      const std::string& data_dir_path,
      const std::string& server_name) const override;
  [[nodiscard]] std::string generate_config_section_with_options(
      const GenerateConfigOptions& opts) const override;
  [[nodiscard]] std::string generate_config_section(bool generate_secrets) const;

  void generate_files(const YAML::Node& config,
                      const std::string& config_dir_path) override;
  void read_arguments(const ConfigCliArgs& args) override;
  void validate_section() const override;
  void reset() override;

  bool enable_registration = false;
  bool enable_registration_without_verification = false;

  std::vector<std::string> registrations_require_3pid;
  std::vector<AllowedLocal3PidConstraint> allowed_local_3pids;
  bool enable_3pid_lookup = true;
  bool registration_requires_token = false;
  bool enable_registration_token_3pid_bypass = false;

  std::optional<std::string> registration_shared_secret;
  std::int64_t bcrypt_rounds = 12;

  std::optional<std::string> account_threepid_delegate_msisdn;
  std::optional<std::string> default_identity_server;
  bool allow_guest_access = false;

  std::vector<std::string> auto_join_rooms;
  bool autocreate_auto_join_rooms = true;
  bool autocreate_auto_join_rooms_federated = true;
  std::string autocreate_auto_join_room_preset =
      std::string(pcp::api::RoomCreationPreset::PUBLIC_CHAT);
  bool auto_join_room_requires_invite = false;
  std::optional<std::string> auto_join_user_id;
  bool auto_join_rooms_for_guests = true;

  bool enable_set_displayname = true;
  bool enable_set_avatar_url = true;
  bool enable_3pid_changes = true;
  bool disable_msisdn_registration = false;
  bool allow_underscore_prefixed_localpart = false;

  // Время жизни сессий и токенов (плоские поля + сгруппированная структура SessionConfig).
  std::optional<std::int64_t> session_lifetime;
  std::optional<std::int64_t> refreshable_access_token_lifetime =
      SessionConfig::DEFAULT_REFRESHABLE_ACCESS_TOKEN_LIFETIME_MS;
  std::optional<std::int64_t> nonrefreshable_access_token_lifetime;
  std::optional<std::int64_t> refresh_token_lifetime;
  SessionConfig session_config;

  // Шаблоны fallback-аутентификации при регистрации.
  LoadedTemplate registration_token_template;
  LoadedTemplate fallback_success_template;

  bool inhibit_user_in_use_error = false;
  std::set<std::string> dont_notify_new_devices_for;
};

// ============================================================================
// CaptchaConfig (synapse/config/captcha.py)
// ============================================================================

// Секция конфигурации Google reCAPTCHA при регистрации.
class CaptchaConfig : public Config {
 public:
  inline static constexpr std::string_view DEFAULT_RECAPTCHA_SITEVERIFY_API =
      "https://www.recaptcha.net/recaptcha/api/siteverify";

  explicit CaptchaConfig(RootConfig* root_config = nullptr);
  ~CaptchaConfig() override = default;

  [[nodiscard]] std::string_view section() const noexcept override { return "captcha"; }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;
  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path,
                   bool allow_secrets_in_config);
  [[nodiscard]] std::string generate_config_section(
      const std::string& data_dir_path,
      const std::string& server_name) const override;
  void reset() override;

  std::optional<std::string> recaptcha_private_key;
  std::optional<std::string> recaptcha_public_key;
  bool enable_registration_captcha = false;
  std::string recaptcha_siteverify_api = std::string(DEFAULT_RECAPTCHA_SITEVERIFY_API);
  LoadedTemplate recaptcha_template;
};

// ============================================================================
// ConsentConfig (synapse/config/consent.py)
// ============================================================================

// Секция конфигурации пользовательского согласия (Privacy Policy / Terms of Service).
class ConsentConfig : public Config {
 public:
  explicit ConsentConfig(RootConfig* root_config = nullptr);
  ~ConsentConfig() override = default;

  [[nodiscard]] std::string_view section() const noexcept override { return "consent"; }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;
  [[nodiscard]] std::string generate_config_section(
      const std::string& data_dir_path,
      const std::string& server_name) const override;
  void reset() override;

  std::optional<std::string> user_consent_version;
  std::optional<std::string> user_consent_template_dir;
  std::optional<pcp::Json> user_consent_server_notice_content;
  bool user_consent_server_notice_to_guests = false;
  std::optional<std::string> block_events_without_consent_error;
  bool user_consent_at_registration = false;
  std::string user_consent_policy_name = "Privacy Policy";
  LoadedTemplate terms_template;
};

// ============================================================================
// AccountValidityConfig (synapse/config/account_validity.py)
// ============================================================================

// Секция конфигурации срока действия учётных записей и продления по email.
class AccountValidityConfig : public Config {
 public:
  inline static constexpr std::string_view DEFAULT_RENEW_EMAIL_SUBJECT =
      "Renew your %(app)s account";

  explicit AccountValidityConfig(RootConfig* root_config = nullptr);
  ~AccountValidityConfig() override = default;

  [[nodiscard]] std::string_view section() const noexcept override {
    return "account_validity";
  }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;
  [[nodiscard]] std::string generate_config_section(
      const std::string& data_dir_path,
      const std::string& server_name) const override;
  void reset() override;

  bool account_validity_enabled = false;
  bool account_validity_renew_by_email_enabled = false;
  std::int64_t account_validity_period = 0;
  std::optional<std::int64_t> account_validity_renew_at;
  std::string account_validity_renew_email_subject =
      std::string(DEFAULT_RENEW_EMAIL_SUBJECT);
  double account_validity_startup_job_max_delta = 0.0;

  LoadedTemplate account_validity_account_renewed_template;
  LoadedTemplate account_validity_account_previously_renewed_template;
  LoadedTemplate account_validity_invalid_token_template;
};

}  // namespace pcp::config
