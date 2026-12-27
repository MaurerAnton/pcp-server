#include "pcp/config/federation_rooms.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/logging/logger.hpp"

#include <algorithm>
#include <array>
#include <sstream>

namespace pcp::config {

namespace {

// JSON Schema для параметра federation_metrics_domains (synapse/config/federation.py).
const pcp::Json& metrics_for_domains_schema() {
  static const pcp::Json kSchema = {
      {"type", "array"},
      {"items", {{"type", "string"}}},
  };
  return kSchema;
}

// Форматирует optional<int64_t> аналогично Python (число или "None") для лога RetentionConfig.
std::string format_optional_i64(const std::optional<std::int64_t>& value) {
  if (!value.has_value()) {
    return "None";
  }
  return std::to_string(*value);
}

// Форматирует вектор строк в стиле Python-списка ['a', 'b'] для диагностических сообщений.
std::string format_python_string_list(const std::vector<std::string>& items) {
  std::ostringstream oss;
  oss << '[';
  for (std::size_t i = 0; i < items.size(); ++i) {
    if (i > 0) {
      oss << ", ";
    }
    oss << '\'' << items[i] << '\'';
  }
  oss << ']';
  return oss.str();
}

// Возвращает дочерний YAML-узел отображения либо пустое отображение при отсутствии/null.
// Если значение задано и не является отображением, выбрасывает ConfigError.
YAML::Node get_optional_map_section(const YAML::Node& parent,
                                    std::string_view key,
                                    const std::vector<std::string>& parent_path = {}) {
  if (!yaml_has_key(parent, key)) {
    return YAML::Node(YAML::NodeType::Map);
  }
  const YAML::Node child = parent[std::string(key)];
  if (yaml_is_null(child)) {
    return YAML::Node(YAML::NodeType::Map);
  }
  if (!child.IsMap()) {
    std::vector<std::string> full_path = parent_path;
    full_path.emplace_back(key);
    throw ConfigError(
        "Config option '" + std::string(key) + "' must be a mapping",
        std::move(full_path));
  }
  return child;
}

// Строит GlobMatcher в регистрозависимом режиме (как matrix_common.regex.glob_to_regex)
// и оборачивает любую ошибку компиляции в ConfigError.
pcp::util::GlobMatcher compile_room_directory_glob(std::string_view glob) {
  try {
    return pcp::util::GlobMatcher(
        glob, pcp::util::GlobMatchType::Whole, /*case_insensitive=*/false);
  } catch (const std::exception& e) {
    throw ConfigError("Failed to parse glob into regex", {}, e);
  }
}

// Проверяет action правила каталога комнат ('allow' или 'deny').
std::string validate_room_directory_action(std::string_view option_name,
                                           std::string action) {
  if (action == "allow" || action == "deny") {
    return action;
  }
  throw ConfigError(
      std::string(option_name) + " rules can only have action of 'allow' or 'deny'");
}

// Извлекает строковое поле правила из YAML-отображения с валидацией типа.
std::string extract_rule_string_field(const YAML::Node& rule,
                                      std::string_view key,
                                      std::string_view default_val,
                                      std::string_view option_name) {
  if (!yaml_has_key(rule, key)) {
    return std::string(default_val);
  }
  const YAML::Node val = rule[std::string(key)];
  if (yaml_is_null(val)) {
    return std::string(default_val);
  }
  if (!yaml_is_string(val)) {
    throw ConfigError(
        "Config option '" + std::string(key) + "' must be a string",
        {std::string(option_name), std::string(key)});
  }
  return val.Scalar();
}

// Извлекает обязательное поле action из YAML-правила каталога комнат.
std::string extract_rule_action(const YAML::Node& rule, std::string_view option_name) {
  if (!rule.IsDefined() || !rule.IsMap()) {
    throw ConfigError(
        std::string(option_name) + " rules must be mappings",
        {std::string(option_name)});
  }
  if (!yaml_has_key(rule, "action")) {
    throw ConfigError(
        std::string(option_name) + " rules can only have action of 'allow' or 'deny'");
  }
  const YAML::Node action_node = rule["action"];
  if (!yaml_is_string(action_node)) {
    throw ConfigError(
        std::string(option_name) + " rules can only have action of 'allow' or 'deny'");
  }
  return validate_room_directory_action(option_name, action_node.Scalar());
}

// Формирует список встроенных типов пользователей по умолчанию (support, bot).
std::vector<std::string> builtin_user_types_list() {
  std::vector<std::string> types;
  types.reserve(pcp::api::UserTypes::ALL_BUILTIN_USER_TYPES.size());
  for (const auto builtin : pcp::api::UserTypes::ALL_BUILTIN_USER_TYPES) {
    types.emplace_back(builtin);
  }
  return types;
}

}  // namespace

// ============================================================================
// FederationConfig (synapse/config/federation.py)
// ============================================================================

FederationConfig::FederationConfig(RootConfig* root_config) : Config(root_config) {
  reset();
}

void FederationConfig::reset() {
  federation_domain_whitelist.reset();
  federation_whitelist_endpoint_enabled = false;
  federation_metrics_domains.clear();
  allow_profile_lookup_over_federation = true;
  allow_device_name_lookup_over_federation = false;
  client_timeout_ms = kDefaultClientTimeoutMs;
  max_long_retry_delay_ms = kDefaultMaxLongRetryDelayMs;
  max_short_retry_delay_ms = kDefaultMaxShortRetryDelayMs;
  max_long_retries = kDefaultMaxLongRetries;
  max_short_retries = kDefaultMaxShortRetries;
  destination_min_retry_interval_ms = kDefaultDestinationMinRetryIntervalMs;
  destination_retry_multiplier = kDefaultDestinationRetryMultiplier;
  destination_max_retry_interval_ms = kDefaultDestinationMaxRetryIntervalMs;
}

void FederationConfig::read_config(const YAML::Node& config,
                                   const std::string& /*config_dir_path*/) {
  reset();

  const YAML::Node federation_config = get_optional_map_section(config, "federation");

  // Белый список доменов федерации: std::nullopt означает отсутствие ограничений,
  // а заданный (даже пустой) список включает строгую фильтрацию по доменам.
  if (yaml_has_key(config, "federation_domain_whitelist")) {
    const YAML::Node wl_node = config["federation_domain_whitelist"];
    if (!yaml_is_null(wl_node)) {
      std::set<std::string> domains;
      if (wl_node.IsSequence()) {
        std::size_t idx = 0;
        for (const auto& elem : wl_node) {
          if (!elem.IsScalar() || yaml_is_null(elem) || yaml_is_bool(elem)) {
            throw ConfigError(
                "Expected a domain string in federation_domain_whitelist",
                {"federation_domain_whitelist", "<item " + std::to_string(idx) + ">"});
          }
          domains.insert(elem.Scalar());
          ++idx;
        }
      } else if (wl_node.IsMap()) {
        for (const auto& kv : wl_node) {
          if (!kv.first.IsScalar() || yaml_is_null(kv.first)) {
            throw ConfigError(
                "Expected domain string keys in federation_domain_whitelist",
                {"federation_domain_whitelist"});
          }
          domains.insert(kv.first.Scalar());
        }
      } else {
        throw ConfigError(
            "Config option 'federation_domain_whitelist' must be a list of strings",
            {"federation_domain_whitelist"});
      }
      federation_domain_whitelist = std::move(domains);
    }
  }

  federation_whitelist_endpoint_enabled =
      yaml_get_bool(config, "federation_whitelist_endpoint_enabled", false);

  // Валидируем federation_metrics_domains по JSON Schema _METRICS_FOR_DOMAINS_SCHEMA.
  pcp::Json metrics_domains_json = pcp::Json::array();
  if (yaml_has_key(config, "federation_metrics_domains")) {
    const pcp::Json raw = yaml_to_json(config["federation_metrics_domains"]);
    // В Python `config.get("federation_metrics_domains") or []` трактует null/false/"" как [].
    if (!raw.is_null() && !(raw.is_boolean() && !raw.get<bool>()) &&
        !(raw.is_string() && raw.get_ref<const std::string&>().empty())) {
      metrics_domains_json = raw;
    }
  }
  validate_config(
      metrics_for_domains_schema(),
      metrics_domains_json,
      {"federation_metrics_domains"});
  for (const auto& domain : metrics_domains_json) {
    federation_metrics_domains.insert(domain.get<std::string>());
  }

  allow_profile_lookup_over_federation =
      yaml_get_bool(config, "allow_profile_lookup_over_federation", true);
  allow_device_name_lookup_over_federation =
      yaml_get_bool(config, "allow_device_name_lookup_over_federation", false);

  // Таймаут, количество повторов и задержки HTTP-клиента федерации.
  const std::vector<std::string> fed_path = {"federation"};
  client_timeout_ms =
      yaml_get_duration(federation_config, "client_timeout", parse_duration("60s"), fed_path);
  max_long_retry_delay_ms = yaml_get_duration(
      federation_config, "max_long_retry_delay", parse_duration("60s"), fed_path);
  max_short_retry_delay_ms = yaml_get_duration(
      federation_config, "max_short_retry_delay", parse_duration("2s"), fed_path);
  max_long_retries =
      yaml_get_int(federation_config, "max_long_retries", kDefaultMaxLongRetries, fed_path);
  max_short_retries =
      yaml_get_int(federation_config, "max_short_retries", kDefaultMaxShortRetries, fed_path);

  // Параметры экспоненциального backoff при недоступности удалённых серверов.
  destination_min_retry_interval_ms = yaml_get_duration(
      federation_config, "destination_min_retry_interval", parse_duration("10m"), fed_path);
  destination_retry_multiplier = yaml_get_double(
      federation_config,
      "destination_retry_multiplier",
      kDefaultDestinationRetryMultiplier,
      fed_path);
  const std::int64_t parsed_max_retry_interval = yaml_get_duration(
      federation_config, "destination_max_retry_interval", parse_duration("7d"), fed_path);
  destination_max_retry_interval_ms =
      std::min(parsed_max_retry_interval, kMaxDestinationRetryIntervalHardLimitMs);
}

bool FederationConfig::is_domain_allowed_according_to_federation_whitelist(
    std::string_view domain) const {
  if (!federation_domain_whitelist.has_value()) {
    return true;
  }
  return federation_domain_whitelist->contains(std::string(domain));
}

// ============================================================================
// RoomConfig (synapse/config/room.py)
// ============================================================================

RoomConfig::RoomConfig(RootConfig* root_config) : Config(root_config) {
  reset();
}

void RoomConfig::reset() {
  encryption_enabled_by_default_for_room_presets.clear();
  default_power_level_content_override.reset();
  forget_on_leave = false;
  prevent_room_encryption_setup = false;
}

void RoomConfig::read_config(const YAML::Node& config,
                             const std::string& /*config_dir_path*/) {
  reset();

  // Определяем, для каких пресетов комнат по умолчанию включается шифрование.
  if (yaml_has_key(config, "encryption_enabled_by_default_for_room_type")) {
    const pcp::Json enc_val =
        yaml_to_json(config["encryption_enabled_by_default_for_room_type"]);
    if (enc_val.is_string()) {
      const std::string& enc_str = enc_val.get_ref<const std::string&>();
      if (enc_str == RoomDefaultEncryptionTypes::ALL) {
        encryption_enabled_by_default_for_room_presets = {
            std::string(pcp::api::RoomCreationPreset::PRIVATE_CHAT),
            std::string(pcp::api::RoomCreationPreset::TRUSTED_PRIVATE_CHAT),
            std::string(pcp::api::RoomCreationPreset::PUBLIC_CHAT),
        };
      } else if (enc_str == RoomDefaultEncryptionTypes::INVITE) {
        encryption_enabled_by_default_for_room_presets = {
            std::string(pcp::api::RoomCreationPreset::PRIVATE_CHAT),
            std::string(pcp::api::RoomCreationPreset::TRUSTED_PRIVATE_CHAT),
        };
      } else if (enc_str == RoomDefaultEncryptionTypes::OFF) {
        encryption_enabled_by_default_for_room_presets.clear();
      } else {
        throw ConfigError(
            "Invalid value for encryption_enabled_by_default_for_room_type");
      }
    } else if (enc_val.is_boolean() && !enc_val.get<bool>()) {
      // PyYAML преобразует незакавыченное `off` в булево False — поддерживаем это поведение.
      encryption_enabled_by_default_for_room_presets.clear();
    } else {
      throw ConfigError(
          "Invalid value for encryption_enabled_by_default_for_room_type");
    }
  } else {
    encryption_enabled_by_default_for_room_presets.clear();
  }

  // Переопределения содержимого m.room.power_levels по пресетам создания комнат.
  if (yaml_has_key(config, "default_power_level_content_override")) {
    const YAML::Node override_node = config["default_power_level_content_override"];
    if (!yaml_is_null(override_node)) {
      if (!override_node.IsMap()) {
        throw ConfigError(
            "Config option 'default_power_level_content_override' must be a mapping",
            {"default_power_level_content_override"});
      }
      std::map<std::string, pcp::Json> overrides;
      for (const auto& kv : override_node) {
        if (!kv.first.IsScalar() || yaml_is_null(kv.first)) {
          throw ConfigError(
              "Unrecognised room preset in default_power_level_content_override");
        }
        const std::string preset = kv.first.Scalar();
        if (!pcp::api::RoomCreationPreset::is_valid(preset)) {
          throw ConfigError(
              "Unrecognised room preset " + preset +
              " in default_power_level_content_override");
        }
        // Сами значения переопределений валидируются в момент применения (как в Synapse).
        overrides.emplace(preset, yaml_to_json(kv.second));
      }
      default_power_level_content_override = std::move(overrides);
    }
  }

  forget_on_leave = yaml_get_bool(config, "forget_rooms_on_leave", false);
  prevent_room_encryption_setup =
      yaml_get_bool(config, "prevent_room_encryption_setup", false);

  if (prevent_room_encryption_setup &&
      !encryption_enabled_by_default_for_room_presets.empty()) {
    throw ConfigError(
        "`prevent_room_encryption_setup` and "
        "`encryption_enabled_by_default_for_room_type` can't be enabled together "
        "as it would cause every new room to fail to be created.");
  }
}

bool RoomConfig::is_encryption_enabled_by_default_for_preset(
    std::string_view preset) const {
  return encryption_enabled_by_default_for_room_presets.contains(std::string(preset));
}

bool RoomConfig::is_encryption_enabled_by_default_for_preset(
    RoomCreationPreset preset) const {
  return is_encryption_enabled_by_default_for_preset(to_string(preset));
}

std::set<RoomCreationPreset> RoomConfig::encryption_enabled_presets_enum() const {
  std::set<RoomCreationPreset> result;
  for (const auto& preset_str : encryption_enabled_by_default_for_room_presets) {
    if (auto parsed = try_parse_room_creation_preset(preset_str); parsed.has_value()) {
      result.insert(*parsed);
    }
  }
  return result;
}

// ============================================================================
// RoomDirectoryRule и RoomDirectoryConfig (synapse/config/room_directory.py)
// ============================================================================

RoomDirectoryRule::RoomDirectoryRule(std::string_view option_name, const YAML::Node& rule)
    : RoomDirectoryRule(
          option_name,
          extract_rule_action(rule, option_name),
          extract_rule_string_field(rule, "user_id", "*", option_name),
          extract_rule_string_field(rule, "room_id", "*", option_name),
          extract_rule_string_field(rule, "alias", "*", option_name)) {}

RoomDirectoryRule::RoomDirectoryRule(std::string_view option_name,
                                     std::string action_in,
                                     std::string user_id_glob,
                                     std::string room_id_glob,
                                     std::string alias_glob)
    : action(validate_room_directory_action(option_name, std::move(action_in))),
      alias_matches_all_(alias_glob == "*"),
      user_id_matcher_(compile_room_directory_glob(user_id_glob)),
      alias_matcher_(compile_room_directory_glob(alias_glob)),
      room_id_matcher_(compile_room_directory_glob(room_id_glob)) {}

bool RoomDirectoryRule::matches(std::string_view user_id,
                                std::string_view room_id,
                                const std::vector<std::string>& aliases) const {
  if (!user_id_matcher_.is_match(user_id)) {
    return false;
  }
  if (!room_id_matcher_.is_match(room_id)) {
    return false;
  }
  if (alias_matches_all_) {
    return true;
  }
  if (aliases.empty()) {
    return false;
  }
  for (const auto& alias : aliases) {
    if (alias_matcher_.is_match(alias)) {
      return true;
    }
  }
  return false;
}

bool RoomDirectoryRule::matches(std::string_view user_id,
                                std::string_view room_id,
                                std::span<const std::string_view> aliases) const {
  if (!user_id_matcher_.is_match(user_id)) {
    return false;
  }
  if (!room_id_matcher_.is_match(room_id)) {
    return false;
  }
  if (alias_matches_all_) {
    return true;
  }
  if (aliases.empty()) {
    return false;
  }
  for (const auto alias : aliases) {
    if (alias_matcher_.is_match(alias)) {
      return true;
    }
  }
  return false;
}

RoomDirectoryConfig::RoomDirectoryConfig(RootConfig* root_config) : Config(root_config) {
  reset();
}

void RoomDirectoryConfig::reset() {
  enable_room_list_search = true;
  alias_creation_rules_.clear();
  alias_creation_rules_.emplace_back("alias_creation_rules", "allow");
  room_list_publication_rules_.clear();
}

void RoomDirectoryConfig::read_config(const YAML::Node& config,
                                      const std::string& /*config_dir_path*/) {
  reset();

  enable_room_list_search = yaml_get_bool(config, "enable_room_list_search", true);

  if (yaml_has_key(config, "alias_creation_rules")) {
    const YAML::Node rules_node = config["alias_creation_rules"];
    if (!yaml_is_null(rules_node)) {
      if (!rules_node.IsSequence()) {
        throw ConfigError(
            "Config option 'alias_creation_rules' must be a list",
            {"alias_creation_rules"});
      }
      alias_creation_rules_.clear();
      alias_creation_rules_.reserve(rules_node.size());
      for (const auto& rule : rules_node) {
        alias_creation_rules_.emplace_back("alias_creation_rules", rule);
      }
    }
  }

  if (yaml_has_key(config, "room_list_publication_rules")) {
    const YAML::Node rules_node = config["room_list_publication_rules"];
    if (!yaml_is_null(rules_node)) {
      if (!rules_node.IsSequence()) {
        throw ConfigError(
            "Config option 'room_list_publication_rules' must be a list",
            {"room_list_publication_rules"});
      }
      room_list_publication_rules_.clear();
      room_list_publication_rules_.reserve(rules_node.size());
      for (const auto& rule : rules_node) {
        room_list_publication_rules_.emplace_back("room_list_publication_rules", rule);
      }
    }
  }
}

bool RoomDirectoryConfig::is_alias_creation_allowed(std::string_view user_id,
                                                    std::string_view room_id,
                                                    std::string_view alias) const {
  const std::array<std::string_view, 1> single_alias = {alias};
  for (const auto& rule : alias_creation_rules_) {
    if (rule.matches(user_id, room_id, single_alias)) {
      return rule.action == "allow";
    }
  }
  return false;
}

bool RoomDirectoryConfig::is_publishing_room_allowed(
    std::string_view user_id,
    std::string_view room_id,
    const std::vector<std::string>& aliases) const {
  for (const auto& rule : room_list_publication_rules_) {
    if (rule.matches(user_id, room_id, aliases)) {
      return rule.action == "allow";
    }
  }
  return false;
}

bool RoomDirectoryConfig::is_publishing_room_allowed(
    std::string_view user_id,
    std::string_view room_id,
    std::span<const std::string_view> aliases) const {
  for (const auto& rule : room_list_publication_rules_) {
    if (rule.matches(user_id, room_id, aliases)) {
      return rule.action == "allow";
    }
  }
  return false;
}

// ============================================================================
// UserDirectoryConfig (synapse/config/user_directory.py)
// ============================================================================

UserDirectoryConfig::UserDirectoryConfig(RootConfig* root_config) : Config(root_config) {
  reset();
}

void UserDirectoryConfig::reset() {
  user_directory_search_enabled = true;
  user_directory_search_all_users = false;
  user_directory_exclude_remote_users = false;
  user_directory_search_prefer_local_users = false;
  show_locked_users = false;
}

void UserDirectoryConfig::read_config(const YAML::Node& config,
                                      const std::string& /*config_dir_path*/) {
  reset();

  const YAML::Node ud_config = get_optional_map_section(config, "user_directory");
  const std::vector<std::string> ud_path = {"user_directory"};

  user_directory_search_enabled = yaml_get_bool(ud_config, "enabled", true, ud_path);
  user_directory_search_all_users =
      yaml_get_bool(ud_config, "search_all_users", false, ud_path);
  user_directory_exclude_remote_users =
      yaml_get_bool(ud_config, "exclude_remote_users", false, ud_path);
  user_directory_search_prefer_local_users =
      yaml_get_bool(ud_config, "prefer_local_users", false, ud_path);
  show_locked_users = yaml_get_bool(ud_config, "show_locked_users", false, ud_path);
}

// ============================================================================
// RetentionConfig (synapse/config/retention.py)
// ============================================================================

RetentionConfig::RetentionConfig(RootConfig* root_config) : Config(root_config) {
  reset();
}

void RetentionConfig::reset() {
  retention_enabled = false;
  retention_default_min_lifetime.reset();
  retention_default_max_lifetime.reset();
  retention_allowed_lifetime_min.reset();
  retention_allowed_lifetime_max.reset();
  retention_purge_jobs.clear();
  retention_purge_jobs.push_back(
      RetentionPurgeJob{kDefaultPurgeIntervalMs, std::nullopt, std::nullopt});
}

void RetentionConfig::read_config(const YAML::Node& config,
                                  const std::string& /*config_dir_path*/) {
  reset();

  const YAML::Node retention_config = get_optional_map_section(config, "retention");
  const std::vector<std::string> ret_path = {"retention"};

  retention_enabled = yaml_get_bool(retention_config, "enabled", false, ret_path);

  if (yaml_has_key(retention_config, "default_policy") &&
      !yaml_is_null(retention_config["default_policy"])) {
    const YAML::Node default_policy =
        get_optional_map_section(retention_config, "default_policy", ret_path);

    if (yaml_has_key(default_policy, "min_lifetime") &&
        !yaml_is_null(default_policy["min_lifetime"])) {
      retention_default_min_lifetime = parse_duration(default_policy["min_lifetime"]);
    }

    if (yaml_has_key(default_policy, "max_lifetime") &&
        !yaml_is_null(default_policy["max_lifetime"])) {
      retention_default_max_lifetime = parse_duration(default_policy["max_lifetime"]);
    }

    if (retention_default_min_lifetime.has_value() &&
        retention_default_max_lifetime.has_value() &&
        *retention_default_min_lifetime > *retention_default_max_lifetime) {
      throw ConfigError(
          "The default retention policy's 'min_lifetime' can not be greater"
          " than its 'max_lifetime'");
    }
  } else {
    retention_default_min_lifetime.reset();
    retention_default_max_lifetime.reset();
  }

  if (retention_enabled) {
    auto log = pcp::logging::get_logger("pcp.config.retention");
    log->info(
        "Message retention policies support enabled with the following default"
        " policy: min_lifetime = " +
        format_optional_i64(retention_default_min_lifetime) +
        " ; max_lifetime = " +
        format_optional_i64(retention_default_max_lifetime));
  }

  if (yaml_has_key(retention_config, "allowed_lifetime_min") &&
      !yaml_is_null(retention_config["allowed_lifetime_min"])) {
    retention_allowed_lifetime_min =
        parse_duration(retention_config["allowed_lifetime_min"]);
  }

  if (yaml_has_key(retention_config, "allowed_lifetime_max") &&
      !yaml_is_null(retention_config["allowed_lifetime_max"])) {
    retention_allowed_lifetime_max =
        parse_duration(retention_config["allowed_lifetime_max"]);
  }

  if (retention_allowed_lifetime_min.has_value() &&
      retention_allowed_lifetime_max.has_value() &&
      *retention_allowed_lifetime_min > *retention_allowed_lifetime_max) {
    throw ConfigError(
        "Invalid retention policy limits: 'allowed_lifetime_min' can not be"
        " greater than 'allowed_lifetime_max'");
  }

  retention_purge_jobs.clear();
  if (yaml_has_key(retention_config, "purge_jobs") &&
      !yaml_is_null(retention_config["purge_jobs"])) {
    const YAML::Node purge_jobs_node = retention_config["purge_jobs"];
    if (!purge_jobs_node.IsSequence()) {
      throw ConfigError(
          "Config option 'purge_jobs' must be a list",
          {"retention", "purge_jobs"});
    }

    std::size_t job_idx = 0;
    for (const auto& purge_job_config : purge_jobs_node) {
      if (!purge_job_config.IsMap()) {
        throw ConfigError(
            "Retention purge job configuration must be a mapping",
            {"retention", "purge_jobs", "<item " + std::to_string(job_idx) + ">"});
      }

      if (!yaml_has_key(purge_job_config, "interval") ||
          yaml_is_null(purge_job_config["interval"])) {
        throw ConfigError(
            "A retention policy's purge jobs configuration must have the"
            " 'interval' key set.");
      }

      const std::int64_t interval = parse_duration(purge_job_config["interval"]);

      std::optional<std::int64_t> shortest_max_lifetime;
      if (yaml_has_key(purge_job_config, "shortest_max_lifetime") &&
          !yaml_is_null(purge_job_config["shortest_max_lifetime"])) {
        shortest_max_lifetime =
            parse_duration(purge_job_config["shortest_max_lifetime"]);
      }

      std::optional<std::int64_t> longest_max_lifetime;
      if (yaml_has_key(purge_job_config, "longest_max_lifetime") &&
          !yaml_is_null(purge_job_config["longest_max_lifetime"])) {
        longest_max_lifetime =
            parse_duration(purge_job_config["longest_max_lifetime"]);
      }

      if (shortest_max_lifetime.has_value() && longest_max_lifetime.has_value() &&
          *shortest_max_lifetime > *longest_max_lifetime) {
        throw ConfigError(
            "A retention policy's purge jobs configuration's"
            " 'shortest_max_lifetime' value can not be greater than its"
            " 'longest_max_lifetime' value.");
      }

      retention_purge_jobs.push_back(
          RetentionPurgeJob{interval, shortest_max_lifetime, longest_max_lifetime});
      ++job_idx;
    }
  }

  if (retention_purge_jobs.empty()) {
    retention_purge_jobs.push_back(
        RetentionPurgeJob{parse_duration("1d"), std::nullopt, std::nullopt});
  }
}

// ============================================================================
// AutoAcceptInvitesConfig (synapse/config/auto_accept_invites.py)
// ============================================================================

AutoAcceptInvitesConfig::AutoAcceptInvitesConfig(RootConfig* root_config)
    : Config(root_config) {
  reset();
}

void AutoAcceptInvitesConfig::reset() {
  enabled = false;
  accept_invites_only_for_direct_messages = false;
  accept_invites_only_from_local_users = false;
  worker_to_run_on.reset();
}

void AutoAcceptInvitesConfig::read_config(const YAML::Node& config,
                                          const std::string& /*config_dir_path*/) {
  reset();

  const YAML::Node auto_accept_config =
      get_optional_map_section(config, "auto_accept_invites");
  const std::vector<std::string> cfg_path = {"auto_accept_invites"};

  enabled = yaml_get_bool(auto_accept_config, "enabled", false, cfg_path);
  accept_invites_only_for_direct_messages =
      yaml_get_bool(auto_accept_config, "only_for_direct_messages", false, cfg_path);
  accept_invites_only_from_local_users =
      yaml_get_bool(auto_accept_config, "only_from_local_users", false, cfg_path);
  worker_to_run_on =
      yaml_get_optional_string(auto_accept_config, "worker_to_run_on", cfg_path);
}

// ============================================================================
// UserTypesConfig (synapse/config/user_types.py)
// ============================================================================

UserTypesConfig::UserTypesConfig(RootConfig* root_config) : Config(root_config) {
  reset();
}

void UserTypesConfig::reset() {
  default_user_type.reset();
  extra_user_types.clear();
  all_user_types = builtin_user_types_list();
}

void UserTypesConfig::read_config(const YAML::Node& config,
                                  const std::string& /*config_dir_path*/) {
  reset();

  const YAML::Node user_types_node = get_optional_map_section(config, "user_types");
  const std::vector<std::string> ut_path = {"user_types"};

  default_user_type =
      yaml_get_optional_string(user_types_node, "default_user_type", ut_path);
  extra_user_types =
      yaml_get_string_list(user_types_node, "extra_user_types", {}, ut_path);

  all_user_types = builtin_user_types_list();
  all_user_types.insert(
      all_user_types.end(), extra_user_types.begin(), extra_user_types.end());

  if (default_user_type.has_value()) {
    const bool found =
        std::find(all_user_types.begin(), all_user_types.end(), *default_user_type) !=
        all_user_types.end();
    if (!found) {
      throw ConfigError(
          "Default user type " + *default_user_type +
          " is not in the list of all user types: " +
          format_python_string_list(all_user_types));
    }
  }
}

}  // namespace pcp::config
