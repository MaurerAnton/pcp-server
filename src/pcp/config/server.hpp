#pragma once

// Конфигурация сервера PCP Server (перевод synapse/config/server.py
// Matrix Synapse v1.167.1).

#include "pcp/api/room_versions.hpp"
#include "pcp/config/base.hpp"
#include "pcp/util/duration.hpp"
#include "pcp/util/runtime_helpers.hpp"

#include <yaml-cpp/yaml.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <variant>
#include <vector>

namespace pcp::config {

// ============================================================================
// Константы секции server (synapse/config/server.py)
// ============================================================================

inline constexpr std::string_view DIRECT_TCP_ERROR =
    "\nUsing direct TCP replication for workers is no longer supported.\n"
    "\n"
    "Please see https://element-hq.github.io/synapse/latest/upgrade.html#direct-tcp-replication-is-no-longer-supported-migrate-to-redis\n";

// По умолчанию слушаем на '::' и '0.0.0.0' (для совместимости с bindv6only).
inline constexpr std::array<std::string_view, 2> DEFAULT_BIND_ADDRESSES = {
    "::",
    "0.0.0.0",
};

inline constexpr std::string_view DEFAULT_ROOM_VERSION = "12";

// Таймеры конечного автомата presence по умолчанию (в миллисекундах).
inline constexpr std::int64_t DEFAULT_LAST_ACTIVE_GRANULARITY = 60LL * 1000LL;
inline constexpr std::int64_t DEFAULT_SYNC_ONLINE_TIMEOUT = 30LL * 1000LL;
inline constexpr std::int64_t DEFAULT_IDLE_TIMER = 5LL * 60LL * 1000LL;

// Значение max_upload_size по умолчанию (50 MiB).
inline constexpr std::int64_t DEFAULT_MAX_UPLOAD_SIZE = 50LL * 1024LL * 1024LL;

inline constexpr std::string_view ROOM_COMPLEXITY_TOO_GREAT =
    "Your homeserver is unable to join rooms this large or complex. "
    "Please speak to your server administrator, or upgrade your instance "
    "to join this room.";

inline constexpr std::string_view METRICS_PORT_WARNING =
    "The metrics_port configuration option is deprecated in Synapse 0.31 in favour of\n"
    "a listener. Please see\n"
    "https://element-hq.github.io/synapse/latest/metrics-howto.html\n"
    "on how to configure the new listener.\n"
    "--------------------------------------------------------------------------------";

inline constexpr std::array<std::string_view, 3> KNOWN_LISTENER_TYPES = {
    "http",
    "metrics",
    "manhole",
};

inline constexpr std::array<std::string_view, 10> KNOWN_RESOURCES = {
    "client",
    "consent",
    "federation",
    "health",
    "keys",
    "media",
    "metrics",
    "openid",
    "replication",
    "static",
};

[[nodiscard]] bool is_known_listener_type(std::string_view listener_type) noexcept;
[[nodiscard]] bool is_known_resource(std::string_view resource_name) noexcept;

// Проверяет, что YAML/JSON-значение является списком строк (аналог is_str_list).
[[nodiscard]] bool is_str_list(const YAML::Node& val, bool allow_empty);
[[nodiscard]] bool is_str_list(const pcp::Json& val, bool allow_empty) noexcept;

// ============================================================================
// Структуры конфигурации слушателей, manhole, лимитов комнат и прокси
// ============================================================================

// Конфигурация набора HTTP-ресурсов слушателя (HttpResourceConfig).
struct HttpResourceConfig {
  std::vector<std::string> names;
  bool compress = false;

  // Валидирует имена ресурсов относительно KNOWN_RESOURCES.
  void validate() const;

  [[nodiscard]] static HttpResourceConfig from_yaml(const YAML::Node& node);

  [[nodiscard]] bool operator==(const HttpResourceConfig&) const = default;
};

// HTTP-параметры слушателя (HttpListenerConfig).
struct HttpListenerConfig {
  bool x_forwarded = false;
  std::vector<HttpResourceConfig> resources;
  std::map<std::string, pcp::Json> additional_resources;
  std::optional<std::string> tag;
  std::optional<std::string> request_id_header;

  [[nodiscard]] bool operator==(const HttpListenerConfig&) const = default;
};

// Устаревшая структура прямой TCP-репликации (удалена в Synapse;
// parse_listener_def отклоняет type == "replication" с DIRECT_TCP_ERROR).
struct DirectTcpReplicationConfig {
  int port = 0;
  std::vector<std::string> bind_addresses;
  bool tls = false;

  [[nodiscard]] bool operator==(const DirectTcpReplicationConfig&) const = default;
};

// Конфигурация TCP-слушателя (TCPListenerConfig).
struct TCPListenerConfig {
  int port = 0;
  std::vector<std::string> bind_addresses;
  std::string type = "http";
  bool tls = false;
  // Заполняется только при type == "http".
  std::optional<HttpListenerConfig> http_options;

  // Возвращает http_options.tag, если задан, иначе строковый номер порта.
  [[nodiscard]] std::string get_site_tag() const;

  [[nodiscard]] bool is_tls() const noexcept { return tls; }

  [[nodiscard]] bool operator==(const TCPListenerConfig&) const = default;
};

// Конфигурация слушателя на UNIX-сокете (UnixListenerConfig).
struct UnixListenerConfig {
  // UNIX-сокеты не поддерживают TLS и работают за reverse proxy.
  std::string path;
  // Права доступа по умолчанию 0666 задаются в parse_listener_def().
  int mode = 0666;
  std::string type = "http";
  // Заполняется только при type == "http".
  std::optional<HttpListenerConfig> http_options;

  [[nodiscard]] std::string get_site_tag() const { return "unix"; }

  [[nodiscard]] bool is_tls() const noexcept { return false; }

  [[nodiscard]] bool operator==(const UnixListenerConfig&) const = default;
};

// Объединённый тип слушателя (TCPListenerConfig | UnixListenerConfig).
using ListenerConfig = std::variant<TCPListenerConfig, UnixListenerConfig>;

[[nodiscard]] bool listener_is_tls(const ListenerConfig& listener) noexcept;
[[nodiscard]] std::string listener_get_site_tag(const ListenerConfig& listener);
[[nodiscard]] const std::string& listener_type(const ListenerConfig& listener) noexcept;
[[nodiscard]] const std::optional<HttpListenerConfig>& listener_http_options(
    const ListenerConfig& listener) noexcept;

// Конфигурация отладочной консоли manhole (ManholeConfig).
struct ManholeConfig {
  std::string username = "matrix";
  std::string password = "rabbithole";
  // Содержимое загруженного закрытого и открытого SSH-ключа (или std::nullopt).
  std::optional<std::string> priv_key;
  std::optional<std::string> pub_key;
  std::optional<std::string> ssh_priv_key_path;
  std::optional<std::string> ssh_pub_key_path;

  [[nodiscard]] bool operator==(const ManholeConfig&) const = default;
};

// Ограничение входа в сложные удалённые комнаты (LimitRemoteRoomsConfig).
struct LimitRemoteRoomsConfig {
  bool enabled = false;
  double complexity = 1.0;
  std::string complexity_error = std::string(ROOM_COMPLEXITY_TOO_GREAT);
  bool admins_can_join = false;

  [[nodiscard]] static LimitRemoteRoomsConfig from_yaml(
      const YAML::Node& node,
      const std::vector<std::string>& config_path = {"limit_remote_rooms"});

  [[nodiscard]] bool operator==(const LimitRemoteRoomsConfig&) const = default;
};

// Словарь прокси-настроек (аналог ProxyConfigDictionary для urllib.request).
struct ProxyConfigDictionary {
  std::optional<std::string> http;
  std::optional<std::string> https;
  std::string no;

  [[nodiscard]] pcp::Json to_json() const;

  [[nodiscard]] bool operator==(const ProxyConfigDictionary&) const = default;
};

// Конфигурация исходящего HTTP/HTTPS-прокси (ProxyConfig).
struct ProxyConfig {
  std::optional<std::string> http_proxy;
  std::optional<std::string> https_proxy;
  std::optional<std::vector<std::string>> no_proxy_hosts;

  [[nodiscard]] ProxyConfigDictionary get_proxies_dictionary() const;

  [[nodiscard]] bool operator==(const ProxyConfig&) const = default;
};

// Описание зарезервированного 3PID для лимитов MAU.
struct ReservedThreepid {
  std::string medium;
  std::string address;

  [[nodiscard]] bool operator==(const ReservedThreepid&) const = default;
};

// ============================================================================
// Свободные функции разбора и валидации (synapse/config/server.py)
// ============================================================================

// Разбирает настройки исходящего прокси с приоритетом файла конфигурации над переменными окружения.
[[nodiscard]] ProxyConfig parse_proxy_config(const YAML::Node& config);

// Перегрузка для детерминированного тестирования с явной картой переменных окружения.
[[nodiscard]] ProxyConfig parse_proxy_config(
    const YAML::Node& config,
    const std::map<std::string, std::string>& env_override);

// Проверяет, входит ли 3PID (medium + address) в список зарезервированных 3PID.
[[nodiscard]] bool is_threepid_reserved(
    const std::vector<pcp::Json>& reserved_threepids,
    const pcp::Json& threepid);

[[nodiscard]] bool is_threepid_reserved(
    const std::vector<ReservedThreepid>& reserved_threepids,
    std::string_view medium,
    std::string_view address) noexcept;

[[nodiscard]] bool is_threepid_reserved(
    const std::vector<ReservedThreepid>& reserved_threepids,
    const ReservedThreepid& threepid) noexcept;

// Разбирает три целочисленных порога сборщика мусора (gc_thresholds).
[[nodiscard]] std::optional<std::tuple<int, int, int>> read_gc_thresholds(
    const YAML::Node& thresholds);

// Разбирает описание одного слушателя из списка listeners.
[[nodiscard]] ListenerConfig parse_listener_def(
    std::size_t num,
    const YAML::Node& listener);

// JSON Schema для секции manhole_settings (_MANHOLE_SETTINGS_SCHEMA).
[[nodiscard]] const pcp::Json& manhole_settings_schema();

// ============================================================================
// ServerConfig — основная секция конфигурации домашнего сервера
// ============================================================================

class ServerConfig : public Config {
 public:
  explicit ServerConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override { return "server"; }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  [[nodiscard]] std::string generate_config_section(
      const std::string& data_dir_path,
      const std::string& server_name) const override;

  [[nodiscard]] std::string generate_config_section_with_options(
      const GenerateConfigOptions& opts) const override;

  void read_arguments(const ConfigCliArgs& args) override;

  void reset() override;

  // Возвращает true, если среди слушателей есть хотя бы один TLS-слушатель.
  [[nodiscard]] bool has_tls_listener() const noexcept;

  // Формирует проекцию для подсистем, переведённых из Rust (SynapseHomeServerConfig).
  [[nodiscard]] SynapseHomeServerConfig::ServerConfig to_rust_config() const;

  // Разбирает три длительности минимальных интервалов GC в секундах (gc_min_interval).
  [[nodiscard]] static std::optional<std::tuple<double, double, double>> read_gc_intervals(
      const YAML::Node& durations);

  // --- Базовые параметры сервера ---
  std::string server_name;
  std::optional<std::string> server_context;
  std::optional<std::string> pid_file;
  std::int64_t soft_file_limit = 0;
  bool daemonize = false;
  bool print_pidfile = false;
  std::optional<std::string> user_agent_suffix;
  bool use_frozen_dicts = false;
  bool serve_server_wellknown = false;
  bool serve_client_wellknown = false;
  std::string public_baseurl;
  pcp::Json extra_well_known_client_content = pcp::Json::object();

  // --- Параметры presence ---
  bool presence_enabled = true;
  bool track_presence = true;
  bool presence_include_offline_users_on_sync = false;
  std::int64_t presence_last_active_granularity = DEFAULT_LAST_ACTIVE_GRANULARITY;
  std::int64_t presence_sync_online_timeout = DEFAULT_SYNC_ONLINE_TIMEOUT;
  std::int64_t presence_idle_timeout = DEFAULT_IDLE_TIMER;
  std::optional<pcp::util::LoadedModule> presence_router_module;
  std::optional<std::string> presence_router_module_class;
  pcp::Json presence_router_config = nullptr;

  // --- Профили и каталог публичных комнат ---
  bool require_auth_for_profile_requests = false;
  bool limit_profile_requests_to_users_who_share_rooms = false;
  bool include_profile_data_on_invite = true;
  bool include_profile_updates_in_sync = false;
  bool allow_public_rooms_without_auth = false;
  bool allow_public_rooms_over_federation = false;

  // --- Версии комнат, поиск, фильтры, приглашения ---
  pcp::api::RoomVersion default_room_version = pcp::api::RoomVersions::V12;
  bool enable_search = true;
  std::int64_t filter_timeline_limit = 100;
  bool block_non_admin_invites = false;

  // --- Ограничения MAU ---
  bool limit_usage_by_mau = false;
  std::int64_t max_mau_value = 0;
  bool mau_stats_only = false;
  std::vector<pcp::Json> mau_limits_reserved_threepids;
  std::int64_t mau_trial_days = 0;
  std::map<std::string, std::int64_t> mau_appservice_trial_days;
  bool mau_limit_alerting = true;

  // --- Сроки хранения и удаления данных ---
  std::optional<std::int64_t> redaction_retention_period;
  std::optional<std::int64_t> redaction_allowed_period;
  std::optional<std::int64_t> forgotten_room_retention_period;
  std::optional<std::int64_t> user_ips_max_age;

  // --- Отключение домашнего сервера и контакт администратора ---
  bool hs_disabled = false;
  std::string hs_disabled_message;
  std::optional<std::string> admin_contact;

  // --- Списки фильтрации IP-диапазонов ---
  IpSet ip_range_blocklist;
  IpSet ip_range_allowlist;
  IpSet federation_ip_range_blocklist;
  std::optional<IpSet> federation_ip_range_allowlist;

  // --- Отладка репликации, псевдонимы, профили комнат, аватары ---
  std::optional<std::int64_t> replication_torture_level;
  bool require_membership_for_aliases = true;
  bool allow_per_room_profiles = true;
  std::optional<std::int64_t> max_avatar_size;
  std::optional<std::vector<std::string>> allowed_avatar_mimetypes;

  // --- Слушатели, веб-клиент, GC, лимиты комнат, manhole, прокси ---
  std::vector<ListenerConfig> listeners;
  std::optional<std::string> web_client_location;
  std::optional<std::tuple<int, int, int>> gc_thresholds;
  std::optional<std::tuple<double, double, double>> gc_seconds;
  // Синхронизированный псевдоним для ключа конфигурации gc_min_interval.
  std::optional<std::tuple<double, double, double>> gc_min_interval;
  LimitRemoteRoomsConfig limit_remote_rooms;
  std::optional<int> manhole;
  ManholeConfig manhole_settings;
  ProxyConfig proxy_config;

  // --- Очистка extremities, эфемерные сообщения, 3PID, шаблоны ---
  bool cleanup_extremities_with_dummy_events = true;
  std::int64_t dummy_events_threshold = 10;
  bool enable_ephemeral_messages = false;
  bool request_token_inhibit_3pid_errors = true;
  std::optional<std::set<std::string>> next_link_domain_whitelist;
  std::optional<std::string> custom_template_directory;
  bool use_account_validity_in_account_status = false;
  std::vector<std::string> rooms_to_exclude_from_sync;
  std::vector<std::string> rooms_to_exclude_from_presence;
  std::optional<std::int64_t> delete_stale_devices_after;

  // --- Отложенные события (MSC4140) ---
  pcp::util::Duration max_event_delay_duration;
  std::int64_t max_delayed_events_per_user = 100;
  bool msc4140_enabled = false;

  // --- Сопутствующие поля верхнего уровня (дублируются с repository/room для удобства доступа) ---
  std::int64_t max_upload_size = DEFAULT_MAX_UPLOAD_SIZE;
  bool forget_rooms_on_leave = false;
  bool enable_authenticated_media = true;
};

}  // namespace pcp::config
