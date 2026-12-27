#pragma once

// Конфигурация федерации, комнат, каталога комнат, каталога пользователей,
// политик хранения сообщений, автопринятия приглашений и типов пользователей
// (перевод synapse/config/federation.py, room.py, room_directory.py,
// user_directory.py, retention.py, auto_accept_invites.py и user_types.py
// Matrix Synapse v1.167.1).

#include "pcp/config/base.hpp"
#include "pcp/util/stringutils.hpp"

#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace pcp::config {

// ============================================================================
// FederationConfig (synapse/config/federation.py)
// ============================================================================

class FederationConfig final : public Config {
 public:
  static constexpr std::string_view kSection = "federation";

  // Жёсткий верхний предел интервала повторных попыток для защиты столбца БД от переполнения (2^62 мс).
  static constexpr std::int64_t kMaxDestinationRetryIntervalHardLimitMs =
      std::int64_t{1} << 62;

  static constexpr std::int64_t kDefaultClientTimeoutMs = 60LL * 1000;
  static constexpr std::int64_t kDefaultMaxLongRetryDelayMs = 60LL * 1000;
  static constexpr std::int64_t kDefaultMaxShortRetryDelayMs = 2LL * 1000;
  static constexpr std::int64_t kDefaultMaxLongRetries = 10;
  static constexpr std::int64_t kDefaultMaxShortRetries = 3;
  static constexpr std::int64_t kDefaultDestinationMinRetryIntervalMs = 10LL * 60 * 1000;
  static constexpr double kDefaultDestinationRetryMultiplier = 2.0;
  static constexpr std::int64_t kDefaultDestinationMaxRetryIntervalMs =
      7LL * 24 * 60 * 60 * 1000;

  explicit FederationConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override { return kSection; }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  void reset() override;

  // Проверяет, разрешён ли домен согласно белому списку федерации.
  // Если federation_domain_whitelist не задан (std::nullopt), разрешены все домены.
  [[nodiscard]] bool is_domain_allowed_according_to_federation_whitelist(
      std::string_view domain) const;

  // Белый список доменов федерации (std::nullopt — федерация открыта для всех доменов;
  // пустое множество — федерация запрещена со всеми доменами).
  std::optional<std::set<std::string>> federation_domain_whitelist;

  bool federation_whitelist_endpoint_enabled = false;
  std::set<std::string> federation_metrics_domains;
  bool allow_profile_lookup_over_federation = true;
  bool allow_device_name_lookup_over_federation = false;

  // Параметры таймаутов и повторных попыток HTTP-клиента федерации.
  std::int64_t client_timeout_ms = kDefaultClientTimeoutMs;
  std::int64_t max_long_retry_delay_ms = kDefaultMaxLongRetryDelayMs;
  std::int64_t max_short_retry_delay_ms = kDefaultMaxShortRetryDelayMs;
  std::int64_t max_long_retries = kDefaultMaxLongRetries;
  std::int64_t max_short_retries = kDefaultMaxShortRetries;

  // Параметры алгоритма экспоненциального backoff для недоступных серверов назначения.
  std::int64_t destination_min_retry_interval_ms = kDefaultDestinationMinRetryIntervalMs;
  double destination_retry_multiplier = kDefaultDestinationRetryMultiplier;
  std::int64_t destination_max_retry_interval_ms = kDefaultDestinationMaxRetryIntervalMs;
};

// ============================================================================
// RoomDefaultEncryptionTypes и RoomConfig (synapse/config/room.py)
// ============================================================================

// Допустимые значения опции encryption_enabled_by_default_for_room_type.
struct RoomDefaultEncryptionTypes {
  static constexpr std::string_view ALL = "all";
  static constexpr std::string_view INVITE = "invite";
  static constexpr std::string_view OFF = "off";
};

class RoomConfig final : public Config {
 public:
  static constexpr std::string_view kSection = "room";

  explicit RoomConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override { return kSection; }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  void reset() override;

  // Проверяет, включено ли шифрование по умолчанию для заданного пресета комнаты.
  [[nodiscard]] bool is_encryption_enabled_by_default_for_preset(
      std::string_view preset) const;
  [[nodiscard]] bool is_encryption_enabled_by_default_for_preset(
      RoomCreationPreset preset) const;

  // Преобразует множество строковых пресетов в множество значений enum RoomCreationPreset
  // (для совместимости с SynapseHomeServerConfig::RoomConfig из base.hpp).
  [[nodiscard]] std::set<RoomCreationPreset> encryption_enabled_presets_enum() const;

  // Множество строковых имён пресетов (pcp::api::RoomCreationPreset::*), для которых
  // включается сквозное шифрование при создании новых локальных комнат.
  std::set<std::string> encryption_enabled_by_default_for_room_presets;

  // Переопределения содержимого m.room.power_levels по пресетам создания комнат.
  std::optional<std::map<std::string, pcp::Json>> default_power_level_content_override;

  // Автоматическое «забывание» комнат при выходе, кике или бане (forget_rooms_on_leave).
  bool forget_on_leave = false;

  // Запрещает локальным пользователям включать шифрование в новых и существующих комнатах.
  bool prevent_room_encryption_setup = false;
};

// ============================================================================
// RoomDirectoryRule и RoomDirectoryConfig (synapse/config/room_directory.py)
// ============================================================================

// Правило ACL для создания псевдонимов комнат или публикации комнат в каталоге.
class RoomDirectoryRule {
 public:
  // Конструирует правило из YAML-словаря конфигурации (проверяет action и компилирует glob-шаблоны).
  RoomDirectoryRule(std::string_view option_name, const YAML::Node& rule);

  // Конструирует правило из явных строковых параметров.
  RoomDirectoryRule(std::string_view option_name,
                    std::string action_in,
                    std::string user_id_glob = "*",
                    std::string room_id_glob = "*",
                    std::string alias_glob = "*");

  // Проверяет, соответствует ли правило заданным user_id, room_id и списку псевдонимов комнаты.
  [[nodiscard]] bool matches(std::string_view user_id,
                             std::string_view room_id,
                             const std::vector<std::string>& aliases) const;
  [[nodiscard]] bool matches(std::string_view user_id,
                             std::string_view room_id,
                             std::span<const std::string_view> aliases) const;

  std::string action;

 private:
  bool alias_matches_all_ = true;
  pcp::util::GlobMatcher user_id_matcher_;
  pcp::util::GlobMatcher alias_matcher_;
  pcp::util::GlobMatcher room_id_matcher_;
};

class RoomDirectoryConfig final : public Config {
 public:
  static constexpr std::string_view kSection = "roomdirectory";

  explicit RoomDirectoryConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override { return kSection; }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  void reset() override;

  // Проверяет, разрешено ли пользователю создать указанный псевдоним для комнаты.
  [[nodiscard]] bool is_alias_creation_allowed(std::string_view user_id,
                                               std::string_view room_id,
                                               std::string_view alias) const;

  // Проверяет, разрешено ли пользователю опубликовать комнату в каталоге публичных комнат.
  [[nodiscard]] bool is_publishing_room_allowed(
      std::string_view user_id,
      std::string_view room_id,
      const std::vector<std::string>& aliases) const;
  [[nodiscard]] bool is_publishing_room_allowed(
      std::string_view user_id,
      std::string_view room_id,
      std::span<const std::string_view> aliases) const;

  [[nodiscard]] const std::vector<RoomDirectoryRule>& alias_creation_rules()
      const noexcept {
    return alias_creation_rules_;
  }

  [[nodiscard]] const std::vector<RoomDirectoryRule>& room_list_publication_rules()
      const noexcept {
    return room_list_publication_rules_;
  }

  bool enable_room_list_search = true;

 private:
  std::vector<RoomDirectoryRule> alias_creation_rules_;
  std::vector<RoomDirectoryRule> room_list_publication_rules_;
};

// ============================================================================
// UserDirectoryConfig (synapse/config/user_directory.py)
// ============================================================================

class UserDirectoryConfig final : public Config {
 public:
  static constexpr std::string_view kSection = "userdirectory";

  explicit UserDirectoryConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override { return kSection; }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  void reset() override;

  bool user_directory_search_enabled = true;
  bool user_directory_search_all_users = false;
  bool user_directory_exclude_remote_users = false;
  bool user_directory_search_prefer_local_users = false;
  bool show_locked_users = false;
};

// ============================================================================
// RetentionPurgeJob и RetentionConfig (synapse/config/retention.py)
// ============================================================================

// Описание периодической задачи очистки устаревших событий по политике хранения.
struct RetentionPurgeJob {
  std::int64_t interval = 0;
  std::optional<std::int64_t> shortest_max_lifetime;
  std::optional<std::int64_t> longest_max_lifetime;

  [[nodiscard]] bool operator==(const RetentionPurgeJob&) const = default;
};

class RetentionConfig final : public Config {
 public:
  static constexpr std::string_view kSection = "retention";
  static constexpr std::int64_t kDefaultPurgeIntervalMs = 24LL * 60 * 60 * 1000;

  explicit RetentionConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override { return kSection; }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  void reset() override;

  bool retention_enabled = false;
  std::optional<std::int64_t> retention_default_min_lifetime;
  std::optional<std::int64_t> retention_default_max_lifetime;
  std::optional<std::int64_t> retention_allowed_lifetime_min;
  std::optional<std::int64_t> retention_allowed_lifetime_max;
  std::vector<RetentionPurgeJob> retention_purge_jobs;
};

// ============================================================================
// AutoAcceptInvitesConfig (synapse/config/auto_accept_invites.py)
// ============================================================================

class AutoAcceptInvitesConfig final : public Config {
 public:
  static constexpr std::string_view kSection = "auto_accept_invites";

  explicit AutoAcceptInvitesConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override { return kSection; }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  void reset() override;

  bool enabled = false;
  bool accept_invites_only_for_direct_messages = false;
  bool accept_invites_only_from_local_users = false;
  std::optional<std::string> worker_to_run_on;
};

// ============================================================================
// UserTypesConfig (synapse/config/user_types.py)
// ============================================================================

class UserTypesConfig final : public Config {
 public:
  static constexpr std::string_view kSection = "user_types";

  explicit UserTypesConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override { return kSection; }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  void reset() override;

  std::optional<std::string> default_user_type;
  std::vector<std::string> extra_user_types;
  std::vector<std::string> all_user_types;
};

}  // namespace pcp::config
