#include "pcp/config/cache_redis.hpp"

#include "pcp/logging/logger.hpp"

#include <cctype>
#include <cerrno>
#include <cmath>
#include <cstdlib>
#include <limits>
#include <vector>

#ifdef __APPLE__
#include <crt_externs.h>
#else
extern char** environ;
#endif

namespace pcp::config {

namespace {

// Возвращает массив переменных окружения текущего процесса переносимо для Linux и macOS.
char** process_environ() noexcept {
#ifdef __APPLE__
  char*** envp = _NSGetEnviron();
  return envp != nullptr ? *envp : nullptr;
#else
  return environ;
#endif
}

// Удаляет ведущие и завершающие пробельные символы (аналог Python str.strip()).
std::string strip_whitespace(std::string_view s) {
  std::size_t start = 0;
  while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start])) != 0) {
    ++start;
  }
  std::size_t end = s.size();
  while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1])) != 0) {
    --end;
  }
  return std::string(s.substr(start, end - start));
}

// Строго разбирает число YAML (int или float, но не bool/string/null).
std::optional<double> try_parse_strict_number(const YAML::Node& node) {
  if (!node.IsDefined() || yaml_is_null(node) || !node.IsScalar() ||
      yaml_is_bool(node)) {
    return std::nullopt;
  }
  if (!yaml_is_int(node) && !yaml_is_float(node)) {
    return std::nullopt;
  }
  const pcp::Json j = yaml_to_json(node);
  if (j.is_number()) {
    const double val = j.get<double>();
    if (std::isfinite(val)) {
      return val;
    }
  }
  return std::nullopt;
}

// Строго разбирает целое число YAML в диапазоне int (отклоняет bool/float/string).
std::optional<int> try_parse_strict_int(const YAML::Node& node) {
  if (!yaml_is_int(node)) {
    return std::nullopt;
  }
  const pcp::Json j = yaml_to_json(node);
  if (j.is_number_integer()) {
    const auto v = j.get<std::int64_t>();
    if (v >= std::numeric_limits<int>::min() && v <= std::numeric_limits<int>::max()) {
      return static_cast<int>(v);
    }
  } else if (j.is_number_unsigned()) {
    const auto v = j.get<std::uint64_t>();
    if (v <= static_cast<std::uint64_t>(std::numeric_limits<int>::max())) {
      return static_cast<int>(v);
    }
  }
  return std::nullopt;
}

// Строго разбирает вещественное число из строкового значения переменной окружения.
double parse_env_float(std::string_view key, std::string_view raw_val) {
  const std::string trimmed = strip_whitespace(raw_val);
  if (trimmed.empty()) {
    throw ConfigError(
        "Environment variable '" + std::string(key) + "' must be a number");
  }
  char* endptr = nullptr;
  errno = 0;
  const double val = std::strtod(trimmed.c_str(), &endptr);
  if (errno == ERANGE || endptr != trimmed.c_str() + trimmed.size() ||
      !std::isfinite(val)) {
    throw ConfigError(
        "Environment variable '" + std::string(key) +
        "' must be a valid number, got '" + std::string(raw_val) + "'");
  }
  return val;
}

// Проверяет истинность узла YAML в стиле Python bool(val).
bool yaml_is_truthy(const YAML::Node& node) {
  if (!node.IsDefined() || yaml_is_null(node)) {
    return false;
  }
  if (yaml_is_bool(node)) {
    return yaml_to_json(node).get<bool>();
  }
  if (yaml_is_int(node)) {
    const pcp::Json j = yaml_to_json(node);
    if (j.is_number_integer()) {
      return j.get<std::int64_t>() != 0;
    }
    if (j.is_number_unsigned()) {
      return j.get<std::uint64_t>() != 0;
    }
  }
  if (yaml_is_float(node)) {
    return yaml_to_json(node).get<double>() != 0.0;
  }
  if (node.IsScalar()) {
    return !node.Scalar().empty();
  }
  if (node.IsSequence() || node.IsMap()) {
    return node.size() > 0;
  }
  return false;
}

}  // namespace

// ============================================================================
// Хелперы кэшей и CacheProperties
// ============================================================================

std::string canonicalise_cache_name(std::string_view cache_name) {
  return pcp::util::caches::canonicalise_cache_name(cache_name);
}

void add_resizable_cache(const std::string& cache_name,
                         std::weak_ptr<ResizableCache> cache) {
  pcp::util::caches::add_resizable_cache(cache_name, std::move(cache));
}

double CacheProperties::default_factor_size() noexcept {
  return pcp::util::caches::get_default_cache_factor();
}

void CacheProperties::set_default_factor_size(double factor) noexcept {
  pcp::util::caches::set_default_cache_factor(factor);
}

void CacheProperties::reset() {
  pcp::util::caches::reset_cache_properties_for_testing();
}

pcp::util::caches::CacheAutotuneConfig CacheAutotuningConfig::to_runtime_config()
    const noexcept {
  pcp::util::caches::CacheAutotuneConfig out;
  out.max_cache_memory_usage =
      max_cache_memory_usage > 0 ? static_cast<std::size_t>(max_cache_memory_usage) : 0U;
  out.target_cache_memory_usage =
      target_cache_memory_usage > 0
          ? static_cast<std::size_t>(target_cache_memory_usage)
          : 0U;
  out.min_cache_ttl_ms = min_cache_ttl;
  return out;
}

pcp::Json CacheAutotuningConfig::to_json() const {
  return pcp::Json{
      {"max_cache_memory_usage", max_cache_memory_usage},
      {"target_cache_memory_usage", target_cache_memory_usage},
      {"min_cache_ttl", min_cache_ttl},
  };
}

// ============================================================================
// CacheConfig (synapse/config/cache.py)
// ============================================================================

CacheConfig::CacheConfig(RootConfig* root_config) : Config(root_config) {}

void CacheConfig::reset_global_cache_state() {
  pcp::util::caches::reset_cache_properties_for_testing();
}

void CacheConfig::reset() {
  event_cache_size = parse_size(DEFAULT_EVENT_CACHE_SIZE);
  cache_factors.clear();
  global_factor = DEFAULT_CACHE_FACTOR_SIZE;
  track_memory_usage = false;
  expiry_time_msec = parse_duration(std::string_view("30m"));
  cache_autotuning = std::nullopt;
  sync_response_cache_duration = pcp::util::Duration::from_minutes(2);
  environ_override = std::nullopt;
  reset_global_cache_state();
}

void CacheConfig::read_config(const YAML::Node& config,
                              const std::string& /*config_dir_path*/) {
  auto logger = pcp::logging::get_logger("synapse.config.cache");

  // Верхнеуровневый параметр event_cache_size (по умолчанию "10K").
  if (yaml_has_key(config, "event_cache_size")) {
    const YAML::Node ecs = config["event_cache_size"];
    if (yaml_is_null(ecs)) {
      throw ConfigError("Bad byte size (expected int or string)", {"event_cache_size"});
    }
    try {
      event_cache_size = parse_size(ecs);
    } catch (const ConfigError& e) {
      throw ConfigError(e.msg, {"event_cache_size"});
    }
  } else {
    event_cache_size = parse_size(DEFAULT_EVENT_CACHE_SIZE);
  }

  cache_factors.clear();

  YAML::Node cache_config(YAML::NodeType::Map);
  if (yaml_has_key(config, "caches")) {
    const YAML::Node node = config["caches"];
    if (!yaml_is_null(node)) {
      if (!node.IsMap()) {
        throw ConfigError("caches must be a dictionary", {"caches"});
      }
      cache_config = node;
    }
  }

  // Глобальный коэффициент размера кэшей (по умолчанию 0.5).
  if (yaml_has_key(cache_config, "global_factor")) {
    const auto parsed = try_parse_strict_number(cache_config["global_factor"]);
    if (!parsed.has_value()) {
      throw ConfigError("caches.global_factor must be a number.");
    }
    global_factor = *parsed;
  } else {
    global_factor = DEFAULT_CACHE_FACTOR_SIZE;
  }

  // Индивидуальные коэффициенты из YAML (с канонизацией имён ДО применения env).
  std::unordered_map<std::string, double> individual_factors;
  if (yaml_has_key(cache_config, "per_cache_factors")) {
    const YAML::Node factors_node = cache_config["per_cache_factors"];
    if (!yaml_is_null(factors_node)) {
      if (!factors_node.IsMap()) {
        throw ConfigError("caches.per_cache_factors must be a dictionary");
      }
      for (const auto& kv : factors_node) {
        if (!kv.first.IsScalar()) {
          throw ConfigError("caches.per_cache_factors keys must be strings");
        }
        const std::string canonical = canonicalise_cache_name(kv.first.Scalar());
        const auto parsed = try_parse_strict_number(kv.second);
        if (!parsed.has_value()) {
          throw ConfigError(
              "caches.per_cache_factors." + canonical + " must be a number");
        }
        individual_factors[canonical] = *parsed;
      }
    }
  }

  // Переопределение индивидуальных коэффициентов из переменных окружения
  // SYNAPSE_CACHE_FACTOR_<NAME> (переменные окружения имеют приоритет над YAML).
  const std::string env_prefix = std::string(CACHE_ENV_PREFIX) + "_";
  if (environ_override.has_value()) {
    for (const auto& [key, val] : *environ_override) {
      if (key.starts_with(env_prefix)) {
        const std::string canonical =
            canonicalise_cache_name(std::string_view(key).substr(env_prefix.size()));
        individual_factors[canonical] = parse_env_float(key, val);
      }
    }
  } else if (char** envp = process_environ(); envp != nullptr) {
    for (char** env = envp; *env != nullptr; ++env) {
      const std::string_view entry(*env);
      const std::size_t eq = entry.find('=');
      if (eq == std::string_view::npos) {
        continue;
      }
      const std::string_view key = entry.substr(0, eq);
      if (!key.starts_with(env_prefix)) {
        continue;
      }
      const std::string_view val = entry.substr(eq + 1);
      const std::string canonical =
          canonicalise_cache_name(key.substr(env_prefix.size()));
      individual_factors[canonical] = parse_env_float(key, val);
    }
  }

  cache_factors = std::move(individual_factors);

  // Оценка потребления памяти кэшами (в C++23 встроена в pcp::util::caches).
  track_memory_usage =
      yaml_get_bool(cache_config, "track_memory_usage", false, {"caches"});

  const bool expire_caches =
      yaml_get_bool(cache_config, "expire_caches", true, {"caches"});

  if (expire_caches) {
    expiry_time_msec = yaml_get_duration(
        cache_config,
        "cache_entry_ttl",
        parse_duration(std::string_view("30m")),
        {"caches"});
  } else {
    expiry_time_msec = std::nullopt;
  }

  // Обратная совместимость с устаревшим параметром expiry_time.
  if (yaml_has_key(cache_config, "expiry_time") &&
      yaml_is_truthy(cache_config["expiry_time"])) {
    if (expire_caches) {
      logger->warning(
          "You have set two incompatible options, expiry_time and expire_caches. "
          "Please only use the expire_caches and cache_entry_ttl options and delete "
          "the expiry_time option as it is deprecated.");
    }
    logger->warning(
        "Expiry_time is a deprecated option, please use the expire_caches and "
        "cache_entry_ttl options instead.");
    try {
      expiry_time_msec = parse_duration(cache_config["expiry_time"]);
    } catch (const ConfigError& e) {
      throw ConfigError(e.msg, {"caches", "expiry_time"});
    }
  }

  // Автонастройка кэшей по памяти (cache_autotuning).
  cache_autotuning = std::nullopt;
  if (yaml_has_key(cache_config, "cache_autotuning")) {
    const YAML::Node auto_node = cache_config["cache_autotuning"];
    if (!yaml_is_null(auto_node)) {
      if (!auto_node.IsMap()) {
        throw ConfigError(
            "caches.cache_autotuning must be a dictionary",
            {"caches", "cache_autotuning"});
      }
      if (auto_node.size() > 0) {
        CacheAutotuningConfig autotune;
        try {
          autotune.max_cache_memory_usage =
              parse_size(auto_node["max_cache_memory_usage"]);
        } catch (const ConfigError& e) {
          throw ConfigError(
              e.msg, {"caches", "cache_autotuning", "max_cache_memory_usage"});
        }
        try {
          autotune.target_cache_memory_usage =
              parse_size(auto_node["target_cache_memory_usage"]);
        } catch (const ConfigError& e) {
          throw ConfigError(
              e.msg, {"caches", "cache_autotuning", "target_cache_memory_usage"});
        }
        try {
          autotune.min_cache_ttl = parse_duration(auto_node["min_cache_ttl"]);
        } catch (const ConfigError& e) {
          throw ConfigError(
              e.msg, {"caches", "cache_autotuning", "min_cache_ttl"});
        }
        cache_autotuning = autotune;
      }
    }
  }

  const std::int64_t sync_response_cache_duration_ms = yaml_get_duration(
      cache_config,
      "sync_response_cache_duration",
      parse_duration(std::string_view("2m")),
      {"caches"});
  sync_response_cache_duration =
      pcp::util::Duration::from_milliseconds(sync_response_cache_duration_ms);
}

void CacheConfig::resize_all_caches() const {
  pcp::util::caches::set_track_memory_usage(track_memory_usage);
  pcp::util::caches::resize_all_caches(global_factor, cache_factors);
}

double CacheConfig::get_cache_factor(std::string_view cache_name) const {
  const std::string canonical = canonicalise_cache_name(cache_name);
  const auto it = cache_factors.find(canonical);
  if (it != cache_factors.end()) {
    return it->second;
  }
  return global_factor;
}

// ============================================================================
// RedisConfig (synapse/config/redis.py)
// ============================================================================

RedisConfig::RedisConfig(RootConfig* root_config) : Config(root_config) {}

void RedisConfig::reset() {
  redis_enabled = false;
  redis_host = "localhost";
  redis_port = 6379;
  redis_path = std::nullopt;
  redis_dbid = std::nullopt;
  redis_username = std::nullopt;
  redis_password = std::nullopt;
  redis_use_tls = false;
  redis_certificate = std::nullopt;
  redis_private_key = std::nullopt;
  redis_ca_file = std::nullopt;
  redis_ca_path = std::nullopt;
}

void RedisConfig::read_config(const YAML::Node& config,
                              const std::string& config_dir_path) {
  const bool allow_secrets =
      (root_ != nullptr) ? root_->allow_secrets_in_config : true;
  read_config(config, config_dir_path, allow_secrets);
}

void RedisConfig::read_config(const YAML::Node& config,
                              const std::string& /*config_dir_path*/,
                              bool allow_secrets_in_config) {
  YAML::Node redis_config(YAML::NodeType::Map);
  if (yaml_has_key(config, "redis")) {
    const YAML::Node node = config["redis"];
    if (!yaml_is_null(node)) {
      if (!node.IsMap()) {
        throw ConfigError("'redis' must be a mapping", {"redis"});
      }
      redis_config = node;
    }
  }

  redis_enabled = yaml_get_bool(redis_config, "enabled", false, {"redis"});
  if (!redis_enabled) {
    return;
  }

  redis_host = yaml_get_string(redis_config, "host", "localhost", {"redis"});

  if (yaml_has_key(redis_config, "port") && !yaml_is_null(redis_config["port"])) {
    const auto parsed_port = try_parse_strict_int(redis_config["port"]);
    if (!parsed_port.has_value()) {
      throw ConfigError("Config option 'port' must be an integer", {"redis", "port"});
    }
    redis_port = *parsed_port;
  } else {
    redis_port = 6379;
  }

  redis_path = yaml_get_optional_string(redis_config, "path", {"redis"});

  if (yaml_has_key(redis_config, "dbid") && !yaml_is_null(redis_config["dbid"])) {
    const auto parsed_dbid = try_parse_strict_int(redis_config["dbid"]);
    if (!parsed_dbid.has_value()) {
      throw ConfigError("Config option 'dbid' must be an integer", {"redis", "dbid"});
    }
    redis_dbid = *parsed_dbid;
  } else {
    redis_dbid = std::nullopt;
  }

  redis_username = yaml_get_optional_string(redis_config, "username", {"redis"});

  // Различаем незаданный пароль (std::nullopt) и явно пустую строку ("") для ACL nopass.
  redis_password = yaml_get_optional_string(redis_config, "password", {"redis"});
  if (redis_password.has_value() && !redis_password->empty() &&
      !allow_secrets_in_config) {
    throw ConfigError(
        "Config options that expect an in-line secret as value are disabled",
        {"redis", "password"});
  }

  const bool has_password_path = yaml_has_key(redis_config, "password_path");
  const YAML::Node password_path_node =
      has_password_path ? redis_config["password_path"] : YAML::Node();
  if (has_password_path && yaml_is_truthy(password_path_node)) {
    if (redis_password.has_value() && !redis_password->empty()) {
      throw ConfigError(std::string(CONFLICTING_PASSWORD_OPTS_ERROR));
    }
    if (!yaml_is_string(password_path_node)) {
      throw ConfigError(
          yaml_to_json(password_path_node).dump() + " is not a string",
          {"redis", "password_path"});
    }
    redis_password = strip_whitespace(
        read_file(password_path_node, {"redis", "password_path"}));
  }

  // Пустой пароль допустим (ACL nopass), но отсутствие пароля при заданном username — ошибка.
  if (redis_username.has_value() && !redis_username->empty() &&
      !redis_password.has_value()) {
    throw ConfigError(
        "`redis.username` was set without `redis.password` (or "
        "`redis.password_path`). Redis username authentication requires "
        "a password to also be configured.",
        {"redis", "username"});
  }

  redis_use_tls = yaml_get_bool(redis_config, "use_tls", false, {"redis"});
  redis_certificate =
      yaml_get_optional_string(redis_config, "certificate_file", {"redis"});
  redis_private_key =
      yaml_get_optional_string(redis_config, "private_key_file", {"redis"});
  redis_ca_file = yaml_get_optional_string(redis_config, "ca_file", {"redis"});
  redis_ca_path = yaml_get_optional_string(redis_config, "ca_path", {"redis"});
}

}  // namespace pcp::config
