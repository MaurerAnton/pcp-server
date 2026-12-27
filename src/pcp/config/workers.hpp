#pragma once

// Конфигурация воркеров, репликации и распределения потоков записи
// (перевод synapse/config/workers.py Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"
#include "pcp/config/base.hpp"

#include <yaml-cpp/yaml.h>

#include <array>
#include <cstddef>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace pcp::config {

// ============================================================================
// Константы и диагностические сообщения (synapse/config/workers.py)
// ============================================================================

// Имя главного процесса в системе репликации и потоковых писателей.
inline constexpr std::string_view MAIN_PROCESS_INSTANCE_NAME = "master";

// Имя главного процесса в словаре instance_map в YAML-конфигурации.
inline constexpr std::string_view MAIN_PROCESS_INSTANCE_MAP_NAME = "main";

inline constexpr std::string_view WORKER_DIRECT_TCP_ERROR =
    "\nUsing direct TCP replication for workers is no longer supported.\n\n"
    "Please see https://element-hq.github.io/synapse/latest/upgrade.html"
    "#direct-tcp-replication-is-no-longer-supported-migrate-to-redis\n";

inline constexpr std::string_view DEPRECATED_WORKER_DUTY_OPTION_USED =
    "\nThe '%s' configuration option is deprecated and will be removed in a future\n"
    "Synapse version. Please use ``%s: name_of_worker`` instead.\n";

inline constexpr std::string_view MISSING_MAIN_PROCESS_INSTANCE_MAP_DATA =
    "\nMissing data for a worker to connect to main process. Please include '%s' in the\n"
    "`instance_map` declared in your shared yaml configuration as defined in configuration\n"
    "documentation here:\n"
    "`https://element-hq.github.io/synapse/latest/usage/configuration/config_documentation.html#instance_map`\n";

inline constexpr std::string_view WORKER_REPLICATION_SETTING_DEPRECATED_MESSAGE =
    "\n'%s' is no longer a supported worker setting, please place '%s' onto your shared\n"
    "configuration under `main` inside the `instance_map`. See workers documentation here:\n"
    "`https://element-hq.github.io/synapse/latest/workers.html#worker-configuration`\n";

inline constexpr std::string_view CONFLICTING_WORKER_REPLICATION_SECRET_OPTS_ERROR =
    "Conflicting options 'worker_replication_secret' and\n"
    "'worker_replication_secret_path' are both defined in config file.\n";

// ============================================================================
// Конфигурация слушателей воркера (worker_listeners / worker_manhole)
// ============================================================================

// Конфигурация HTTP-ресурсов слушателя воркера (аналог HttpResourceConfig).
struct WorkerHttpResourceConfig {
  std::vector<std::string> names;
  bool compress = false;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] bool operator==(const WorkerHttpResourceConfig&) const = default;
};

// HTTP-специфичные параметры слушателя воркера (аналог HttpListenerConfig).
struct WorkerHttpListenerConfig {
  bool x_forwarded = false;
  std::vector<WorkerHttpResourceConfig> resources;
  std::map<std::string, pcp::Json> additional_resources;
  std::optional<std::string> tag;
  std::optional<std::string> request_id_header;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] bool operator==(const WorkerHttpListenerConfig&) const = default;
};

// Конфигурация TCP-слушателя воркера (аналог TCPListenerConfig).
struct WorkerTcpListenerConfig {
  int port = 0;
  std::vector<std::string> bind_addresses;
  std::string type;
  bool tls = false;
  std::optional<WorkerHttpListenerConfig> http_options;

  [[nodiscard]] std::string get_site_tag() const;
  [[nodiscard]] bool is_tls() const noexcept { return tls; }
  [[nodiscard]] pcp::Json to_json() const;

  [[nodiscard]] bool operator==(const WorkerTcpListenerConfig&) const = default;
};

// Конфигурация UNIX-сокет слушателя воркера (аналог UnixListenerConfig).
struct WorkerUnixListenerConfig {
  std::string path;
  int mode = 0666;
  std::string type;
  std::optional<WorkerHttpListenerConfig> http_options;

  [[nodiscard]] std::string get_site_tag() const { return "unix"; }
  [[nodiscard]] bool is_tls() const noexcept { return false; }
  [[nodiscard]] pcp::Json to_json() const;

  [[nodiscard]] bool operator==(const WorkerUnixListenerConfig&) const = default;
};

// Обобщённая конфигурация слушателя воркера (TCP или UNIX-сокет).
struct WorkerListenerConfig {
  using Variant = std::variant<WorkerTcpListenerConfig, WorkerUnixListenerConfig>;
  Variant listener;

  WorkerListenerConfig() = default;
  WorkerListenerConfig(WorkerTcpListenerConfig tcp) : listener(std::move(tcp)) {}
  WorkerListenerConfig(WorkerUnixListenerConfig unix_sock)
      : listener(std::move(unix_sock)) {}

  [[nodiscard]] bool is_tcp() const noexcept {
    return std::holds_alternative<WorkerTcpListenerConfig>(listener);
  }
  [[nodiscard]] bool is_unix() const noexcept {
    return std::holds_alternative<WorkerUnixListenerConfig>(listener);
  }

  [[nodiscard]] const WorkerTcpListenerConfig& as_tcp() const;
  [[nodiscard]] const WorkerUnixListenerConfig& as_unix() const;

  [[nodiscard]] std::string get_site_tag() const;
  [[nodiscard]] bool is_tls() const noexcept;
  [[nodiscard]] const std::string& type() const noexcept;
  [[nodiscard]] pcp::Json to_json() const;

  [[nodiscard]] bool operator==(const WorkerListenerConfig&) const = default;
};

// Разбирает описание одного слушателя из worker_listeners (перевод parse_listener_def).
[[nodiscard]] WorkerListenerConfig parse_worker_listener_def(
    std::size_t num, const YAML::Node& listener);

// ============================================================================
// Адреса инстансов HTTP-репликации (InstanceLocationConfig)
// ============================================================================

// Хост и порт инстанса для HTTP-репликации (InstanceTcpLocationConfig).
struct InstanceTcpLocationConfig {
  std::string host;
  int port = 0;
  bool tls = false;

  // Возвращает схему ("https" или "http") в зависимости от флага tls.
  [[nodiscard]] std::string scheme() const { return tls ? "https" : "http"; }

  // Возвращает сетевое расположение "<host>:<port>".
  [[nodiscard]] std::string netloc() const {
    return host + ":" + std::to_string(port);
  }

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] bool operator==(const InstanceTcpLocationConfig&) const = default;
};

// Путь к UNIX-сокету инстанса для HTTP-репликации (InstanceUnixLocationConfig).
struct InstanceUnixLocationConfig {
  std::string path;

  // Возвращает схему "unix".
  [[nodiscard]] std::string scheme() const { return "unix"; }

  // Возвращает путь к UNIX-сокету.
  [[nodiscard]] std::string netloc() const { return path; }

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] bool operator==(const InstanceUnixLocationConfig&) const = default;
};

// Расположение инстанса для HTTP-репликации: TCP или UNIX-сокет (InstanceLocationConfig).
struct InstanceLocationConfig {
  using Variant = std::variant<InstanceTcpLocationConfig, InstanceUnixLocationConfig>;
  Variant location;

  InstanceLocationConfig() = default;
  InstanceLocationConfig(InstanceTcpLocationConfig tcp)
      : location(std::move(tcp)) {}
  InstanceLocationConfig(InstanceUnixLocationConfig unix_sock)
      : location(std::move(unix_sock)) {}

  [[nodiscard]] bool is_tcp() const noexcept {
    return std::holds_alternative<InstanceTcpLocationConfig>(location);
  }
  [[nodiscard]] bool is_unix() const noexcept {
    return std::holds_alternative<InstanceUnixLocationConfig>(location);
  }

  [[nodiscard]] const InstanceTcpLocationConfig& as_tcp() const;
  [[nodiscard]] const InstanceUnixLocationConfig& as_unix() const;

  [[nodiscard]] std::string scheme() const;
  [[nodiscard]] std::string netloc() const;
  [[nodiscard]] pcp::Json to_json() const;

  // Строгий разбор из YAML (совместим с Pydantic ParseModel: strict=True, extra="ignore").
  [[nodiscard]] static InstanceLocationConfig parse(
      const YAML::Node& node,
      const std::vector<std::string>& config_path = {});

  [[nodiscard]] static InstanceLocationConfig parse_json(
      const pcp::Json& value,
      const std::vector<std::string>& config_path = {});

  [[nodiscard]] bool operator==(const InstanceLocationConfig&) const = default;
};

// ============================================================================
// Назначение писателей потоков (WriterLocations / StreamWriters)
// ============================================================================

// Список инстансов, записывающих в каждый из потоков репликации Synapse.
struct WriterLocations {
  static constexpr std::array<std::string_view, 10> STREAM_NAMES = {
      "events",
      "typing",
      "to_device",
      "account_data",
      "receipts",
      "presence",
      "push_rules",
      "device_lists",
      "thread_subscriptions",
      "quarantined_media_changes",
  };

  std::vector<std::string> events{std::string(MAIN_PROCESS_INSTANCE_NAME)};
  std::vector<std::string> typing{std::string(MAIN_PROCESS_INSTANCE_NAME)};
  std::vector<std::string> to_device{std::string(MAIN_PROCESS_INSTANCE_NAME)};
  std::vector<std::string> account_data{std::string(MAIN_PROCESS_INSTANCE_NAME)};
  std::vector<std::string> receipts{std::string(MAIN_PROCESS_INSTANCE_NAME)};
  std::vector<std::string> presence{std::string(MAIN_PROCESS_INSTANCE_NAME)};
  std::vector<std::string> push_rules{std::string(MAIN_PROCESS_INSTANCE_NAME)};
  std::vector<std::string> device_lists{std::string(MAIN_PROCESS_INSTANCE_NAME)};
  std::vector<std::string> thread_subscriptions{
      std::string(MAIN_PROCESS_INSTANCE_NAME)};
  std::vector<std::string> quarantined_media_changes{
      std::string(MAIN_PROCESS_INSTANCE_NAME)};

  // Преобразует строку или список строк в вектор имён инстансов (_instance_to_list_converter).
  [[nodiscard]] static std::vector<std::string> instance_to_list(
      const YAML::Node& node,
      const std::vector<std::string>& config_path = {});

  // Разбирает секцию stream_writers из YAML.
  [[nodiscard]] static WriterLocations parse(const YAML::Node& writers_node);

  // Возвращает список инстансов-писателей для указанного имени потока.
  [[nodiscard]] const std::vector<std::string>& writers_for_stream(
      std::string_view stream_name) const;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] bool operator==(const WriterLocations&) const = default;
};

// Псевдоним для конфигурации писателей потоков (StreamWriters == WriterLocations).
using StreamWriters = WriterLocations;

// ============================================================================
// Ограничение исходящей федерации (OutboundFederationRestrictedTo)
// ============================================================================

// Ограничивает исходящие запросы федерации заданным набором инстансов воркеров.
struct OutboundFederationRestrictedTo {
  // std::nullopt означает отсутствие ограничений (любой инстанс может делать запросы).
  std::optional<std::vector<std::string>> instances;
  // Расположения инстансов для проксирования запросов федерации.
  std::vector<InstanceLocationConfig> locations;

  // Проверяет, разрешено ли данному инстансу отправлять запросы федерации (__contains__).
  [[nodiscard]] bool contains(std::string_view instance) const noexcept;

  [[nodiscard]] bool operator==(
      const OutboundFederationRestrictedTo&) const = default;
};

// ============================================================================
// Конфигурация воркеров (WorkerConfig)
// ============================================================================

class WorkerConfig final : public Config {
 public:
  explicit WorkerConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override {
    return "worker";
  }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  // Перегрузка с явным флагом allow_secrets_in_config (как в upstream read_config).
  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path,
                   bool allow_secrets_in_config);

  void read_arguments(const ConfigCliArgs& args) override;
  void reset() override;

  // Определяет, должен ли данный процесс выполнять обязанность с учётом legacy/new опций
  // (перевод _should_this_worker_perform_duty).
  [[nodiscard]] bool should_this_worker_perform_duty(
      const YAML::Node& config,
      std::string_view legacy_master_option_name,
      std::string_view legacy_worker_app_name,
      std::string_view new_option_name) const;

  // Возвращает список воркеров, выполняющих шардируемую обязанность
  // (перевод _worker_names_performing_this_duty).
  [[nodiscard]] std::vector<std::string> worker_names_performing_this_duty(
      const YAML::Node& config,
      std::string_view legacy_option_name,
      std::string_view legacy_app_name,
      std::string_view modern_instance_list_name) const;

  // Вспомогательные предикаты состояния воркера.
  [[nodiscard]] bool is_main_process() const noexcept {
    return instance_name == MAIN_PROCESS_INSTANCE_NAME;
  }
  [[nodiscard]] bool should_run_bg_updates() const noexcept {
    return run_background_tasks;
  }
  [[nodiscard]] const StreamWriters& stream_writers() const noexcept {
    return writers;
  }

  // Поля конфигурации воркера (1:1 с synapse.config.workers.WorkerConfig).
  std::optional<std::string> worker_app;
  std::vector<WorkerListenerConfig> worker_listeners;
  bool worker_daemonize = false;
  std::optional<std::string> worker_pid_file;
  std::optional<std::string> worker_log_config;
  std::optional<std::string> worker_replication_secret;
  std::optional<std::string> worker_name;
  std::string instance_name = std::string(MAIN_PROCESS_INSTANCE_NAME);
  std::optional<std::string> worker_main_http_uri;
  std::optional<int> worker_manhole;

  bool send_federation = true;
  ShardedWorkerHandlingConfig federation_shard_config{
      {std::string(MAIN_PROCESS_INSTANCE_NAME)}};

  std::map<std::string, InstanceLocationConfig> instance_map;
  WriterLocations writers;
  RoutableShardedWorkerHandlingConfig events_shard_config{
      {std::string(MAIN_PROCESS_INSTANCE_NAME)}};

  bool start_pushers = true;
  ShardedWorkerHandlingConfig pusher_shard_config{
      {std::string(MAIN_PROCESS_INSTANCE_NAME)}};

  bool run_background_tasks = true;
  bool should_notify_appservices = true;
  bool should_update_user_directory = true;
  OutboundFederationRestrictedTo outbound_federation_restricted_to;
};

// ============================================================================
// Свободные вспомогательные функции разбора и проверки обязанностей воркера
// ============================================================================

// Создаёт и разбирает WorkerConfig из YAML-узла конфигурации.
[[nodiscard]] WorkerConfig parse_worker_config(
    const YAML::Node& config,
    const std::string& config_dir_path = "",
    bool allow_secrets_in_config = true,
    RootConfig* root_config = nullptr);

// Предикаты обязанностей текущего процесса воркера.
[[nodiscard]] bool should_notify_appservices(const WorkerConfig& config) noexcept;
[[nodiscard]] bool should_update_user_directory(const WorkerConfig& config) noexcept;
[[nodiscard]] bool should_run_bg_updates(const WorkerConfig& config) noexcept;

}  // namespace pcp::config
