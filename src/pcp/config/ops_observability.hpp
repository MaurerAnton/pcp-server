#pragma once

// Конфигурация TLS, логирования, метрик, трассировки, статистики, фоновых обновлений
// и планировщика задач (перевод synapse/config/tls.py, logger.py, metrics.py,
// tracer.py, stats.py, background_updates.py и task_scheduler.py Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"
#include "pcp/config/base.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/util/task_scheduler.hpp"

#include <yaml-cpp/yaml.h>

#include <cstdint>
#include <memory>
#include <optional>
#include <regex>
#include <set>
#include <string>
#include <string_view>
#include <vector>

// Предварительные объявления типов OpenSSL для облегчения заголовочного файла.
struct x509_st;
struct evp_pkey_st;
struct x509_store_st;

namespace pcp::config {

// ============================================================================
// Часть 1: TlsConfig (перевод synapse/config/tls.py)
// ============================================================================

// Загруженный X.509 сертификат (PEM + RAII-дескриптор OpenSSL X509).
struct TlsCertificate {
  std::string pem;
  std::shared_ptr<::x509_st> x509;

  [[nodiscard]] bool valid() const noexcept { return x509 != nullptr; }
};

// Загруженный закрытый ключ TLS (PEM + RAII-дескриптор OpenSSL EVP_PKEY).
struct TlsPrivateKey {
  std::string pem;
  std::shared_ptr<::evp_pkey_st> pkey;

  [[nodiscard]] bool valid() const noexcept { return pkey != nullptr; }
};

// Пользовательское хранилище доверенных CA-сертификатов (OpenSSL X509_STORE).
struct CustomCaTrustRoot {
  std::vector<TlsCertificate> certificates;
  std::shared_ptr<::x509_store_st> store;

  [[nodiscard]] bool empty() const noexcept { return certificates.empty(); }
};

// Конфигурация TLS для входящих слушателей и исходящей федерации (TlsConfig).
class TlsConfig final : public Config {
 public:
  explicit TlsConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override {
    return "tls";
  }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  // Перегрузка с явным флагом наличия TLS-слушателей (аналог self.root.server.has_tls_listener()).
  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path,
                   bool has_tls_listener);

  // Считывает закрытый ключ и сертификат TLS с диска в tls_private_key / tls_certificate.
  void read_certificate_from_disk();

  // Читает и разбирает PEM-сертификат OpenSSL из tls_certificate_file.
  [[nodiscard]] TlsCertificate read_tls_certificate() const;

  // Читает и разбирает PEM закрытый ключ OpenSSL из tls_private_key_file.
  [[nodiscard]] TlsPrivateKey read_tls_private_key() const;

  [[nodiscard]] std::string generate_config_section(
      const std::string& data_dir_path,
      const std::string& server_name) const override;

  [[nodiscard]] std::string generate_config_section_with_options(
      const GenerateConfigOptions& opts) const override;

  // Генерация секции TLS по явным путям tls_certificate_path / tls_private_key_path (tls.py).
  [[nodiscard]] std::string generate_tls_config_section(
      const std::optional<std::string>& tls_certificate_path,
      const std::optional<std::string>& tls_private_key_path) const;

  // Проверяет, попадает ли домен в белый список пропуска проверки сертификатов федерации.
  [[nodiscard]] bool is_domain_whitelisted_for_cert_verification(
      std::string_view domain) const;

  // Проверяет поддержку TLS 1.3 в текущей сборке OpenSSL (учитывает тестовое переопределение).
  [[nodiscard]] bool supports_tls_1_3() const noexcept;

  void reset() override;

  // Поля конфигурации (1:1 с synapse.config.tls.TlsConfig).
  std::optional<std::string> tls_certificate_file;
  std::optional<std::string> tls_private_key_file;
  bool federation_verify_certificates = true;
  std::string federation_client_minimum_tls_version = "1";
  std::vector<std::string> federation_certificate_verification_whitelist_patterns;
  std::vector<std::regex> federation_certificate_verification_whitelist;
  std::optional<CustomCaTrustRoot> federation_ca_trust_root;
  bool use_insecure_ssl_client_just_for_testing_do_not_use = false;
  std::optional<TlsCertificate> tls_certificate;
  std::optional<TlsPrivateKey> tls_private_key;

  // Опциональные переопределения для модульных тестов (аналог FakeServer / патча SSL.OP_NO_TLSv1_3).
  std::optional<bool> has_tls_listener_override;
  std::optional<bool> tls13_supported_override;
};

// ============================================================================
// Часть 2: LoggingConfig и настройка логирования (перевод synapse/config/logger.py)
// ============================================================================

inline constexpr std::string_view DEFAULT_LOG_CONFIG_TEMPLATE =
    "# Log configuration for Synapse.\n"
    "#\n"
    "# This is a YAML file containing a standard Python logging configuration\n"
    "# dictionary. See [1] for details on the valid settings.\n"
    "#\n"
    "# Synapse also supports structured logging for machine readable logs which can\n"
    "# be ingested by ELK stacks. See [2] for details.\n"
    "#\n"
    "# [1]: https://docs.python.org/3/library/logging.config.html#configuration-dictionary-schema\n"
    "# [2]: https://element-hq.github.io/synapse/latest/structured_logging.html\n"
    "\n"
    "version: 1\n"
    "\n"
    "formatters:\n"
    "    precise:\n"
    "        format: '%(asctime)s - %(name)s - %(lineno)d - %(levelname)s - "
    "%(request)s - %(message)s'\n"
    "\n"
    "handlers:\n"
    "    file:\n"
    "        class: logging.handlers.TimedRotatingFileHandler\n"
    "        formatter: precise\n"
    "        filename: ${log_file}\n"
    "        when: midnight\n"
    "        backupCount: 3  # Does not include the current log file.\n"
    "        encoding: utf8\n"
    "\n"
    "    # Default to buffering writes to log file for efficiency.\n"
    "    # WARNING/ERROR logs will still be flushed immediately, but there will be a\n"
    "    # delay (of up to `period` seconds, or until the buffer is full with\n"
    "    # `capacity` messages) before INFO/DEBUG logs get written.\n"
    "    buffer:\n"
    "        class: synapse.logging.handlers.PeriodicallyFlushingMemoryHandler\n"
    "        target: file\n"
    "\n"
    "        # The capacity is the maximum number of log lines that are buffered\n"
    "        # before being written to disk. Increasing this will lead to better\n"
    "        # performance, at the expensive of it taking longer for log lines to\n"
    "        # be written to disk.\n"
    "        # This parameter is required.\n"
    "        capacity: 10\n"
    "\n"
    "        # Logs with a level at or above the flush level will cause the buffer to\n"
    "        # be flushed immediately.\n"
    "        # Default value: 40 (ERROR)\n"
    "        # Other values: 50 (CRITICAL), 30 (WARNING), 20 (INFO), 10 (DEBUG)\n"
    "        flushLevel: 30  # Flush immediately for WARNING logs and higher\n"
    "\n"
    "        # The period of time, in seconds, between forced flushes.\n"
    "        # Messages will not be delayed for longer than this time.\n"
    "        # Default value: 5 seconds\n"
    "        period: 5\n"
    "\n"
    "    # A handler that writes logs to stderr. Unused by default, but can be used\n"
    "    # instead of \"buffer\" and \"file\" in the logger handlers.\n"
    "    console:\n"
    "        class: logging.StreamHandler\n"
    "        formatter: precise\n"
    "\n"
    "loggers:\n"
    "    synapse.storage.SQL:\n"
    "        # beware: increasing this to DEBUG will make synapse log sensitive\n"
    "        # information such as access tokens.\n"
    "        level: INFO\n"
    "\n"
    "root:\n"
    "    level: INFO\n"
    "\n"
    "    # Write logs to the `buffer` handler, which will buffer them together in memory,\n"
    "    # then write them to a file.\n"
    "    #\n"
    "    # Replace \"buffer\" with \"console\" to log to stderr instead.\n"
    "    #\n"
    "    handlers: [buffer]\n"
    "\n"
    "disable_existing_loggers: false\n";

inline constexpr std::string_view LOG_FILE_ERROR =
    "Support for the log_file configuration option and --log-file command-line option was\n"
    "removed in Synapse 1.3.0. You should instead set up a separate log configuration file.\n";

inline constexpr std::string_view STRUCTURED_ERROR =
    "Support for the structured configuration option was removed in Synapse 1.54.0.\n"
    "You should instead use the standard logging configuration. See\n"
    "https://element-hq.github.io/synapse/v1.54/structured_logging.html\n";

// Подставляет путь файла логов в DEFAULT_LOG_CONFIG_TEMPLATE.
[[nodiscard]] std::string render_default_log_config(std::string_view log_file);

class LoggingConfig final : public Config {
 public:
  explicit LoggingConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override {
    return "logging";
  }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  [[nodiscard]] std::string generate_config_section(
      const std::string& data_dir_path,
      const std::string& server_name) const override;

  [[nodiscard]] std::string generate_config_section_with_options(
      const GenerateConfigOptions& opts) const override;

  void read_arguments(const ConfigCliArgs& args) override;

  void generate_files(const YAML::Node& config,
                      const std::string& config_dir_path) override;

  void reset() override;

  // Поля конфигурации (1:1 с synapse.config.logger.LoggingConfig).
  std::optional<std::string> log_config;
  bool no_redirect_stdio = false;
};

// Однократная инициализация подсистемы логирования процесса (LoggingContextFilter).
void one_time_logging_setup();
void reset_one_time_logging_setup_for_testing() noexcept;

// Загружает YAML-файл конфигурации логирования в pcp::logging::LogManager.
void load_logging_config(const std::string& log_config_path);

// Перезагружает файл конфигурации логирования (например, по сигналу SIGHUP).
void reload_logging_config(const std::optional<std::string>& log_config_path);

// Метаданные сервера для setup_logging (перевод setup_logging из synapse/config/logger.py).
struct LoggingSetupParams {
  std::optional<std::string> log_config_path;
  std::optional<std::string> worker_log_config_path;
  std::string server_name;
  std::optional<std::string> public_baseurl;
  std::string instance_name = "master";
  std::string argv0 = "pcp-server";
  std::string reactor_name = "pcp::EventLoop";
  bool use_worker_options = false;
};

void setup_logging(const LoggingSetupParams& params);

// ============================================================================
// Часть 3: MetricsFlags и MetricsConfig (перевод synapse/config/metrics.py)
// ============================================================================

struct MetricsFlags {
  bool known_servers = false;

  [[nodiscard]] static MetricsFlags all_off() noexcept {
    return MetricsFlags{.known_servers = false};
  }

  [[nodiscard]] static MetricsFlags parse(
      const YAML::Node& node,
      const std::vector<std::string>& config_path = {"metrics_flags"});

  [[nodiscard]] bool operator==(const MetricsFlags&) const = default;
};

class MetricsConfig final : public Config {
 public:
  explicit MetricsConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override {
    return "metrics";
  }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  [[nodiscard]] std::string generate_config_section(
      const std::string& data_dir_path,
      const std::string& server_name) const override;

  [[nodiscard]] std::string generate_config_section_with_options(
      const GenerateConfigOptions& opts) const override;

  [[nodiscard]] std::string generate_metrics_config_section(
      std::optional<bool> report_stats_opt,
      bool enable_metrics_opt = false) const;

  void reset() override;

  // Поля конфигурации (1:1 с synapse.config.metrics.MetricsConfig).
  bool enable_metrics = false;
  std::optional<bool> report_stats;
  std::string report_stats_endpoint =
      "https://matrix.org/report-usage-stats/push";
  std::optional<int> metrics_port;
  std::string metrics_bind_host = "127.0.0.1";
  MetricsFlags metrics_flags = MetricsFlags::all_off();
  bool sentry_enabled = false;
  std::optional<std::string> sentry_dsn;
  std::optional<std::string> sentry_environment;
};

// ============================================================================
// Часть 4: TracerConfig (перевод synapse/config/tracer.py)
// ============================================================================

class TracerConfig final : public Config {
 public:
  explicit TracerConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override {
    return "tracing";
  }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  void reset() override;

  // Конвертирует конфигурацию секции в runtime-структуру pcp::logging::TracerConfig.
  [[nodiscard]] pcp::logging::TracerConfig to_logging_tracer_config(
      std::string server_name = "",
      std::string instance_name = "master") const;

  // Поля конфигурации (1:1 с synapse.config.tracer.TracerConfig).
  bool opentracer_enabled = false;
  pcp::Json jaeger_config = pcp::Json{
      {"sampler", {{"type", "const"}, {"param", 1}}},
      {"logging", false},
  };
  std::set<std::string> force_tracing_for_users;
  std::vector<std::string> opentracer_whitelist;
};

// ============================================================================
// Часть 5: StatsConfig (перевод synapse/config/stats.py)
// ============================================================================

inline constexpr std::string_view ROOM_STATS_DISABLED_WARN =
    "WARNING: room/user statistics have been disabled via the stats.enabled\n"
    "configuration setting. This means that certain features (such as the room\n"
    "directory) will not operate correctly. Future versions of Synapse may ignore\n"
    "this setting.\n"
    "\n"
    "To fix this warning, remove the stats.enabled setting from your configuration\n"
    "file.\n"
    "--------------------------------------------------------------------------------";

class StatsConfig final : public Config {
 public:
  explicit StatsConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override {
    return "stats";
  }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  void reset() override;

  // Поля конфигурации (1:1 с synapse.config.stats.StatsConfig).
  bool stats_enabled = true;
};

// ============================================================================
// Часть 6: BackgroundUpdateConfig (перевод synapse/config/background_updates.py)
// ============================================================================

class BackgroundUpdateConfig final : public Config {
 public:
  explicit BackgroundUpdateConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override {
    return "background_updates";
  }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  void reset() override;

  // Поля конфигурации (1:1 с synapse.config.background_updates.BackgroundUpdateConfig).
  std::int64_t update_duration_ms = 100;
  bool sleep_enabled = true;
  std::int64_t sleep_duration_ms = 1000;
  std::int64_t min_batch_size = 1;
  std::int64_t default_batch_size = 100;
};

// ============================================================================
// Часть 7: TaskSchedulerConfig (перевод synapse/config/task_scheduler.py)
// ============================================================================

inline constexpr std::int64_t DEFAULT_MAX_CONCURRENT_TASKS = 5;

class TaskSchedulerConfig final : public Config {
 public:
  explicit TaskSchedulerConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override {
    return "task_scheduler";
  }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  void reset() override;

  // Конвертирует в runtime-конфигурацию pcp::util::TaskSchedulerConfig.
  [[nodiscard]] pcp::util::TaskSchedulerConfig to_util_config(
      std::string server_name = "localhost",
      std::string instance_id = "master",
      bool run_background_tasks = true,
      bool auto_start_loops = true) const;

  // Поля конфигурации (1:1 с synapse.config.task_scheduler.TaskSchedulerConfig).
  std::int64_t max_concurrent_tasks = DEFAULT_MAX_CONCURRENT_TASKS;
};

}  // namespace pcp::config
