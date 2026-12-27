#pragma once

// Конфигурация кэшей и Redis
// (перевод synapse/config/cache.py и synapse/config/redis.py Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"
#include "pcp/config/base.hpp"
#include "pcp/util/caches/lrucache.hpp"
#include "pcp/util/duration.hpp"

#include <yaml-cpp/yaml.h>

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>

namespace pcp::config {

// ============================================================================
// Константы и хелперы кэшей (synapse/config/cache.py)
// ============================================================================

// Префикс переменных окружения для переопределения коэффициентов размеров кэшей.
inline constexpr std::string_view CACHE_ENV_PREFIX = "SYNAPSE_CACHE_FACTOR";

// Коэффициент размера кэшей по умолчанию (0.5).
inline constexpr double DEFAULT_CACHE_FACTOR_SIZE =
    pcp::util::caches::DEFAULT_CACHE_FACTOR;

// Размер кэша событий по умолчанию ("10K" = 10240).
inline constexpr std::string_view DEFAULT_EVENT_CACHE_SIZE = "10K";

// Интерфейс кэша с динамическим изменением коэффициента размера.
using ResizableCache = pcp::util::caches::ResizableCache;

// Канонизирует имя кэша: оставляет [A-Za-z_1-9] и переводит в нижний регистр.
[[nodiscard]] std::string canonicalise_cache_name(std::string_view cache_name);

// Регистрирует слабую ссылку на изменяемый кэш в глобальном реестре кэшей.
void add_resizable_cache(const std::string& cache_name,
                         std::weak_ptr<ResizableCache> cache);

// Глобальные свойства кэшей (фасад над реестром pcp::util::caches).
struct CacheProperties {
  [[nodiscard]] static double default_factor_size() noexcept;
  static void set_default_factor_size(double factor) noexcept;
  static void reset();
};

// Настройки автоматической подстройки кэшей по потреблению памяти (cache_autotuning).
struct CacheAutotuningConfig {
  std::int64_t max_cache_memory_usage = 0;
  std::int64_t target_cache_memory_usage = 0;
  std::int64_t min_cache_ttl = 0;

  // Конвертирует в runtime-структуру pcp::util::caches::CacheAutotuneConfig.
  [[nodiscard]] pcp::util::caches::CacheAutotuneConfig to_runtime_config()
      const noexcept;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] bool operator==(const CacheAutotuningConfig&) const = default;
};

// ============================================================================
// CacheConfig (synapse/config/cache.py)
// ============================================================================

class CacheConfig final : public Config {
 public:
  explicit CacheConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override {
    return "caches";
  }

  // Разбирает конфигурацию кэшей без немедленного изменения размеров существующих кэшей.
  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  // Применяет глобальный и индивидуальные коэффициенты ко всем зарегистрированным кэшам.
  void resize_all_caches() const;

  // Возвращает коэффициент для указанного имени кэша (канонизирует имя).
  [[nodiscard]] double get_cache_factor(std::string_view cache_name) const;

  // Сбрасывает поля экземпляра и глобальное состояние реестра кэшей (для тестов).
  void reset() override;

  // Статический сброс глобального состояния кэшей (аналог CacheConfig.reset()).
  static void reset_global_cache_state();

  // Поля конфигурации (1:1 с synapse.config.cache.CacheConfig).
  std::int64_t event_cache_size = 10LL * 1024;
  std::unordered_map<std::string, double> cache_factors;
  double global_factor = DEFAULT_CACHE_FACTOR_SIZE;
  bool track_memory_usage = false;
  std::optional<std::int64_t> expiry_time_msec = 30LL * 60 * 1000;
  std::optional<CacheAutotuningConfig> cache_autotuning;
  pcp::util::Duration sync_response_cache_duration =
      pcp::util::Duration::from_minutes(2);

  // Опциональное переопределение переменных окружения (аналог CacheConfig._environ в тестах).
  std::optional<std::map<std::string, std::string>> environ_override;
};

// ============================================================================
// RedisConfig (synapse/config/redis.py)
// ============================================================================

inline constexpr std::string_view CONFLICTING_PASSWORD_OPTS_ERROR =
    "You have configured both `redis.password` and `redis.password_path`.\n"
    "These are mutually incompatible.\n";

class RedisConfig final : public Config {
 public:
  explicit RedisConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override {
    return "redis";
  }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  // Перегрузка с явным управлением allow_secrets_in_config.
  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path,
                   bool allow_secrets_in_config);

  void reset() override;

  // Поля конфигурации (1:1 с synapse.config.redis.RedisConfig).
  bool redis_enabled = false;
  std::string redis_host = "localhost";
  int redis_port = 6379;
  std::optional<std::string> redis_path;
  std::optional<int> redis_dbid;
  std::optional<std::string> redis_username;
  std::optional<std::string> redis_password;
  bool redis_use_tls = false;
  std::optional<std::string> redis_certificate;
  std::optional<std::string> redis_private_key;
  std::optional<std::string> redis_ca_file;
  std::optional<std::string> redis_ca_path;
};

}  // namespace pcp::config
