#pragma once

// Конфигурация push-уведомлений, ограничений push-правил и электронной почты
// (перевод synapse/config/push.py, synapse/config/push_rules.py и
// synapse/config/emailconfig.py Matrix Synapse v1.167.1).

#include "pcp/config/base.hpp"

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::config {

// ============================================================================
// Хелпер разбора RFC 2822 адреса электронной почты (аналог email.utils.parseaddr)
// ============================================================================

// Разбирает заголовок адреса вида "Display Name <user@example.com>" или "user@example.com"
// в пару (realname, addr_spec). При невалидном или пустом адресе возвращает {"", ""} или {name, ""}.
[[nodiscard]] std::pair<std::string, std::string> parse_email_addr(
    std::string_view input);

// ============================================================================
// PushConfig (synapse/config/push.py)
// ============================================================================

class PushConfig final : public Config {
 public:
  static constexpr std::string_view kSection = "push";

  explicit PushConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override { return kSection; }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  void reset() override;

  bool push_include_content = true;
  bool enable_push = true;
  bool push_group_unread_count_by_room = true;
  std::optional<std::int64_t> push_jitter_delay_ms;
};

// ============================================================================
// PushRulesLimitsConfig, PushRulesConfigModel, PushRulesConfig
// (synapse/config/push_rules.py)
// ============================================================================

// Ограничения на пользовательские push-правила (перевод PushRulesLimitsConfig).
struct PushRulesLimitsConfig {
  static constexpr std::int64_t kDefaultRuleCount = 10000;
  static constexpr std::int64_t kDefaultRuleIdLength = 300;
  static constexpr std::int64_t kDefaultRuleSize = 1024;

  // Максимальное число push-правил у пользователя (StrictInt >= 0).
  std::int64_t rule_count = kDefaultRuleCount;

  // Максимальная длина rule_id в байтах (StrictInt >= 1).
  std::int64_t rule_id_length = kDefaultRuleIdLength;

  // Максимальный размер push-правила в байтах (ConfigByteSize >= 1).
  std::int64_t rule_size = kDefaultRuleSize;

  [[nodiscard]] static PushRulesLimitsConfig parse(
      const YAML::Node& node,
      const std::vector<std::string>& config_path = {"push_rules"});

  [[nodiscard]] bool operator==(const PushRulesLimitsConfig&) const = default;
};

// Модель секции push_rules (перевод PushRulesConfigModel, extra="ignore", strict=True).
struct PushRulesConfigModel {
  PushRulesLimitsConfig limits;

  [[nodiscard]] static PushRulesConfigModel parse(
      const YAML::Node& node,
      const std::vector<std::string>& config_path = {"push_rules"});

  [[nodiscard]] bool operator==(const PushRulesConfigModel&) const = default;
};

class PushRulesConfig final : public Config {
 public:
  static constexpr std::string_view kSection = "push_rules";

  explicit PushRulesConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override { return kSection; }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  void reset() override;

  PushRulesLimitsConfig limits;
};

// ============================================================================
// EmailSubjectConfig и EmailConfig (synapse/config/emailconfig.py)
// ============================================================================

// Темы электронных писем (перевод EmailSubjectConfig из synapse/config/emailconfig.py).
struct EmailSubjectConfig {
  std::string message_from_person_in_room =
      "[%(app)s] You have a message on %(app)s from %(person)s in the %(room)s room...";
  std::string message_from_person =
      "[%(app)s] You have a message on %(app)s from %(person)s...";
  std::string messages_from_person =
      "[%(app)s] You have messages on %(app)s from %(person)s...";
  std::string messages_in_room =
      "[%(app)s] You have messages on %(app)s in the %(room)s room...";
  std::string messages_in_room_and_others =
      "[%(app)s] You have messages on %(app)s in the %(room)s room and others...";
  std::string messages_from_person_and_others =
      "[%(app)s] You have messages on %(app)s from %(person)s and others...";
  std::string invite_from_person =
      "[%(app)s] %(person)s has invited you to chat on %(app)s...";
  std::string invite_from_person_to_room =
      "[%(app)s] %(person)s has invited you to join the %(room)s room on %(app)s...";
  std::string invite_from_person_to_space =
      "[%(app)s] %(person)s has invited you to join the %(space)s space on %(app)s...";
  std::string password_reset = "[%(server_name)s] Password reset";
  std::string email_validation = "[%(server_name)s] Validate your email";
  std::string email_already_in_use = "[%(server_name)s] Email already in use";

  [[nodiscard]] static EmailSubjectConfig defaults() { return EmailSubjectConfig{}; }

  [[nodiscard]] bool operator==(const EmailSubjectConfig&) const = default;
};

class EmailConfig final : public Config {
 public:
  static constexpr std::string_view kSection = "email";

  static constexpr int kDefaultSmtpPort = 25;
  static constexpr int kDefaultSmtpTlsPort = 465;
  static constexpr std::int64_t kDefaultValidationTokenLifetimeMs = 60LL * 60 * 1000;
  static constexpr std::int64_t kDefaultNotifDelayBeforeMailMs = 10LL * 60 * 1000;

  static constexpr std::string_view MISSING_PASSWORD_RESET_CONFIG_ERROR =
      "Password reset emails are enabled on this homeserver due to a partial\n"
      "'email' block. However, the following required keys are missing:\n"
      "    %s\n";

  static constexpr std::string_view LEGACY_TEMPLATE_DIR_WARNING =
      "\n"
      "This server's configuration file is using the deprecated 'template_dir' setting in the\n"
      "'email' section. Support for this setting has been deprecated and will be removed in a\n"
      "future version of Synapse. Server admins should instead use the new\n"
      "'custom_template_directory' setting documented here:\n"
      "https://element-hq.github.io/synapse/latest/templates.html\n"
      "---------------------------------------------------------------------------------------";

  // Словарь стандартных тем писем (аналог DEFAULT_SUBJECTS в synapse/config/emailconfig.py).
  [[nodiscard]] static const std::map<std::string, std::string>& default_subjects();

  explicit EmailConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override { return kSection; }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  void reset() override;

  // Базовые параметры SMTP и TLS.
  bool email_enable_notifs = false;
  bool force_tls = false;
  std::string email_smtp_host = "localhost";
  int email_smtp_port = kDefaultSmtpPort;
  std::optional<std::string> email_smtp_user;
  std::optional<std::string> email_smtp_pass;
  bool require_transport_security = false;
  bool enable_smtp_tls = true;
  std::optional<std::string> email_tlsname;
  std::string email_app_name = "Matrix";
  std::optional<std::string> email_notif_from;
  std::optional<std::string> email_template_dir;

  // Признак возможности отправки писем подтверждения email (непустая секция email).
  bool can_verify_email = false;

  // Время жизни токена подтверждения email в миллисекундах (по умолчанию 1h).
  std::int64_t email_validation_token_lifetime = kDefaultValidationTokenLifetimeMs;

  // Шаблоны писем и страниц подтверждения/ошибки, загружаемые при can_verify_email == true.
  std::optional<LoadedTemplate> email_password_reset_template_html;
  std::optional<LoadedTemplate> email_password_reset_template_text;
  std::optional<LoadedTemplate> email_registration_template_html;
  std::optional<LoadedTemplate> email_registration_template_text;
  std::optional<LoadedTemplate> email_already_in_use_template_html;
  std::optional<LoadedTemplate> email_already_in_use_template_text;
  std::optional<LoadedTemplate> email_add_threepid_template_html;
  std::optional<LoadedTemplate> email_add_threepid_template_text;
  std::optional<LoadedTemplate> email_password_reset_template_confirmation_html;
  std::optional<LoadedTemplate> email_password_reset_template_failure_html;
  std::optional<LoadedTemplate> email_registration_template_failure_html;
  std::optional<LoadedTemplate> email_add_threepid_template_failure_html;

  // Предварительно отрендеренные HTML-страницы успеха (без переменных-плейсхолдеров).
  std::optional<std::string> email_password_reset_template_success_html_content;
  std::optional<std::string> email_registration_template_success_html_content;
  std::optional<std::string> email_add_threepid_template_success_html_content;

  // Параметры и шаблоны email-уведомлений (при email_enable_notifs == true).
  std::optional<LoadedTemplate> email_notif_template_html;
  std::optional<LoadedTemplate> email_notif_template_text;
  bool email_notif_for_new_users = true;
  std::optional<std::string> email_riot_base_url;
  std::int64_t notif_delay_before_mail_ms = kDefaultNotifDelayBeforeMailMs;

  // Шаблоны писем продления срока действия учётной записи (account_validity.renew_at).
  std::optional<LoadedTemplate> account_validity_template_html;
  std::optional<LoadedTemplate> account_validity_template_text;

  // Темы писем и URL клиентского приложения для приглашений по email.
  EmailSubjectConfig email_subjects;
  std::optional<std::string> invite_client_location;
};

}  // namespace pcp::config
