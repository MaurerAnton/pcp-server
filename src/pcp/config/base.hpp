#pragma once

// Базовая инфраструктура конфигурации PCP Server (перевод synapse/config/_base.py,
// synapse/config/_util.py, rust/src/config/mod.rs, rust/src/config/types.rs и
// хелперов IP-диапазонов из synapse/config/server.py Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"
#include "pcp/util/runtime_helpers.hpp"

#include <yaml-cpp/yaml.h>

#include <array>
#include <compare>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace pcp::config {

// Потокобезопасное мемоизированное чтение секрета из файла (synapse/config/experimental.py).
[[nodiscard]] std::string read_secret_from_file_once(
    const std::string& file_path,
    const std::vector<std::string>& config_path = {});
void clear_secret_file_cache();

// ============================================================================
// Псевдонимы сетевых типов для фильтрации CIDR IPv4/IPv6
// ============================================================================

using IpVersion = pcp::util::IpVersion;
using IpAddress = pcp::util::IpAddress;
using IpNetwork = pcp::util::IpNetwork;
using IpSet = pcp::util::IpSet;

// ============================================================================
// Константы и диагностические сообщения (synapse/config/_base.py, server.py)
// ============================================================================

// Сообщения об отсутствии обязательных параметров server_name / report_stats.
inline constexpr std::string_view MISSING_REPORT_STATS_CONFIG_INSTRUCTIONS =
    "Please opt in or out of reporting homeserver usage statistics, by setting\n"
    "the `report_stats` key in your config file to either True or False.\n";

inline constexpr std::string_view MISSING_REPORT_STATS_SPIEL =
    "We would really appreciate it if you could help our project out by reporting\n"
    "homeserver usage statistics from your homeserver. Your homeserver's server name,\n"
    "along with very basic aggregate data (e.g. number of users) will be reported. But\n"
    "it helps us to track the growth of the Matrix community, and helps us to make Matrix\n"
    "a success, as well as to convince other networks that they should peer with us.\n"
    "\n"
    "Thank you.\n";

inline constexpr std::string_view MISSING_SERVER_NAME =
    "Missing mandatory `server_name` config option.\n";

inline constexpr std::string_view CONFIG_FILE_HEADER =
    "# Configuration file for Synapse.\n"
    "#\n"
    "# This is a YAML file: see [1] for a quick introduction. Note in particular\n"
    "# that *indentation is important*: all the elements of a list or dictionary\n"
    "# should have the same indentation.\n"
    "#\n"
    "# [1] https://docs.ansible.com/ansible/latest/reference_appendices/YAMLSyntax.html\n"
    "#\n"
    "# For more information on how to configure Synapse, including a complete accounting of\n"
    "# each option, go to docs/usage/configuration/config_documentation.md or\n"
    "# https://element-hq.github.io/synapse/latest/usage/configuration/config_documentation.html\n";

// Стандартный список приватных/зарезервированных IP-диапазонов (synapse/config/server.py).
inline constexpr std::array<std::string_view, 19> DEFAULT_IP_RANGE_BLACKLIST = {
    // Localhost
    "127.0.0.0/8",
    // Private networks.
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    // Carrier grade NAT.
    "100.64.0.0/10",
    // Address registry.
    "192.0.0.0/24",
    // Link-local networks.
    "169.254.0.0/16",
    // Formerly used for 6to4 relay.
    "192.88.99.0/24",
    // Testing networks.
    "198.18.0.0/15",
    "192.0.2.0/24",
    "198.51.100.0/24",
    "203.0.113.0/24",
    // Multicast.
    "224.0.0.0/4",
    // Localhost
    "::1/128",
    // Link-local addresses.
    "fe80::/10",
    // Unique local addresses.
    "fc00::/7",
    // Testing networks.
    "2001:db8::/32",
    // Multicast.
    "ff00::/8",
    // Site-local addresses.
    "fec0::/10",
};

// Псевдоним в актуальной терминологии Synapse v1.167.1 (DEFAULT_IP_RANGE_BLOCKLIST).
inline constexpr const std::array<std::string_view, 19>& DEFAULT_IP_RANGE_BLOCKLIST =
    DEFAULT_IP_RANGE_BLACKLIST;

// ============================================================================
// Типы Rust-конфигурации (rust/src/config/types.rs и rust/src/config/mod.rs)
// ============================================================================

// Пресеты создания комнаты Matrix по спецификации Client-Server API (rust/src/config/types.rs).
enum class RoomCreationPreset : std::uint8_t {
  PrivateChat,
  PublicChat,
  TrustedPrivateChat,
};

[[nodiscard]] std::string_view to_string(RoomCreationPreset preset) noexcept;
[[nodiscard]] std::optional<RoomCreationPreset> try_parse_room_creation_preset(
    std::string_view s) noexcept;
[[nodiscard]] RoomCreationPreset room_creation_preset_from_string(std::string_view s);

void to_json(pcp::Json& j, RoomCreationPreset preset);
void from_json(const pcp::Json& j, RoomCreationPreset& preset);

// Проекция HomeServerConfig для подсистем, переведённых из Rust (rust/src/config/mod.rs).
// Вложенные структуры не конфликтуют с полными классами секций pcp::config::*Config.
struct SynapseHomeServerConfig {
  struct RoomConfig {
    std::set<RoomCreationPreset> encryption_enabled_by_default_for_room_presets;

    [[nodiscard]] bool operator==(const RoomConfig&) const = default;
  };

  struct AuthConfig {
    bool login_via_existing_enabled = false;

    [[nodiscard]] bool operator==(const AuthConfig&) const = default;
  };

  struct ServerConfig {
    bool msc4140_enabled = false;
    std::string public_baseurl;
    bool include_profile_updates_in_sync = true;

    [[nodiscard]] bool operator==(const ServerConfig&) const = default;
  };

  struct MatrixRtcConfig {
    bool advertise_msc4195_stable = false;

    [[nodiscard]] bool operator==(const MatrixRtcConfig&) const = default;
  };

  struct ExperimentalConfig {
    bool msc3026_enabled = false;
    bool msc3773_enabled = false;
    bool msc2815_enabled = false;
    bool msc3881_enabled = false;
    bool msc3874_enabled = false;
    bool msc3912_enabled = false;
    bool msc3391_enabled = false;
    bool msc4069_profile_inhibit_propagation = false;
    bool msc4028_push_encrypted_events = false;
    bool msc4108_enabled = false;
    std::optional<std::string> msc4108_delegation_endpoint;
    bool msc3575_enabled = false;
    bool msc4133_enabled = false;
    bool msc4155_enabled = false;
    bool msc4306_enabled = false;
    bool msc4169_enabled = false;
    bool msc4354_enabled = false;
    bool msc4491_enabled = false;
    bool msc4143_enabled = false;
    bool msc4446_enabled = false;
    bool msc4502_enabled = false;
    bool msc4536_enabled = false;

    [[nodiscard]] bool operator==(const ExperimentalConfig&) const = default;
  };

  RoomConfig room;
  AuthConfig auth;
  ServerConfig server;
  MatrixRtcConfig matrix_rtc;
  ExperimentalConfig experimental;

  [[nodiscard]] bool operator==(const SynapseHomeServerConfig&) const = default;
};

// ============================================================================
// Исключение ConfigError и форматирование ошибок (synapse/config/_base.py)
// ============================================================================

// Ошибка разбора или валидации конфигурации с путём до ключа и цепочкой причин.
class ConfigError : public std::runtime_error {
 public:
  explicit ConfigError(std::string msg_in,
                       std::vector<std::string> path_in = {});

  ConfigError(std::string msg_in,
              std::vector<std::string> path_in,
              std::string cause_in);

  ConfigError(std::string msg_in,
              std::vector<std::string> path_in,
              const ConfigError& cause);

  ConfigError(std::string msg_in,
              std::vector<std::string> path_in,
              const std::exception& cause);

  explicit ConfigError(const pcp::util::ConfigError& util_err);

  // Создаёт ConfigError с явной цепочкой вложенных причин (аналог __cause__).
  [[nodiscard]] static ConfigError with_causes(
      std::string msg_in,
      std::vector<std::string> path_in,
      std::vector<std::string> causes_in);

  // Поля совместимы с synapse.config._base.ConfigError.
  std::string msg;
  std::vector<std::string> path;
  std::vector<std::string> causes;

  // Возвращает полностью отформатированное многострочное сообщение об ошибке.
  [[nodiscard]] std::string format() const;

 private:
  ConfigError(std::string msg_in,
              std::vector<std::string> path_in,
              std::vector<std::string> causes_in,
              int /*tag*/);
};

// Возвращает фрагменты отформатированной ошибки (перевод format_config_error из _base.py).
[[nodiscard]] std::vector<std::string> format_config_error_parts(const ConfigError& e);

// Возвращает итоговую отформатированную строку ошибки конфигурации.
[[nodiscard]] std::string format_config_error(const ConfigError& e);

// Оборачивает вложенную ConfigError с добавлением префикса пути конфигурации.
[[nodiscard]] ConfigError wrap_config_error(
    std::string msg,
    const std::vector<std::string>& prefix,
    const ConfigError& cause);

// Преобразует ошибку валидации JSON Schema с путём элементов в ConfigError
// (перевод json_error_to_config_error из synapse/config/_util.py).
using SchemaPathElement = std::variant<std::string, std::int64_t>;

[[nodiscard]] ConfigError json_error_to_config_error(
    std::string_view message,
    const std::vector<SchemaPathElement>& absolute_path,
    const std::vector<std::string>& config_path = {});

// ============================================================================
// Хелперы YAML <-> JSON, чтения YAML и валидации JSON Schema (_util.py)
// ============================================================================

// Конвертирует YAML::Node в pcp::Json с сохранением явных строковых тегов ("!").
[[nodiscard]] pcp::Json yaml_to_json(const YAML::Node& node);

// Конвертирует pcp::Json в YAML::Node (помечает неоднозначные строки тегом "!").
[[nodiscard]] YAML::Node json_to_yaml(const pcp::Json& value);

// Читает и парсит YAML-файл с диска (выбрасывает ConfigError при ошибке I/O или синтаксиса).
[[nodiscard]] YAML::Node read_yaml_file(const std::string& file_path);

// Парсит YAML из строки (выбрасывает ConfigError при синтаксической ошибке).
[[nodiscard]] YAML::Node parse_yaml_string(std::string_view content,
                                           std::string_view source_name = "<string>");

// Валидирует JSON-конфигурацию по JSON Schema (Draft 4/7); выбрасывает ConfigError при нарушении.
void validate_config_schema(const pcp::Json& json_schema,
                            const pcp::Json& config,
                            const std::vector<std::string>& config_path = {});

// Перегрузка для прямой валидации YAML::Node по JSON Schema.
void validate_config_schema(const pcp::Json& json_schema,
                            const YAML::Node& config,
                            const std::vector<std::string>& config_path = {});

// Псевдонимы, совпадающие по имени с synapse.config._util.validate_config.
inline void validate_config(const pcp::Json& json_schema,
                            const pcp::Json& config,
                            const std::vector<std::string>& config_path = {}) {
  validate_config_schema(json_schema, config, config_path);
}

inline void validate_config(const pcp::Json& json_schema,
                            const YAML::Node& config,
                            const std::vector<std::string>& config_path = {}) {
  validate_config_schema(json_schema, config, config_path);
}

// Проверяет, что значение YAML является отображением string -> Model, применяя validator к каждому значению
// (перевод parse_and_validate_mapping из synapse/config/_util.py).
// Поддерживает валидаторы сигнатуры Model(const YAML::Node&, const std::vector<std::string>&)
// и Model(const YAML::Node&).
template <typename Validator>
  requires (std::invocable<Validator&, const YAML::Node&, const std::vector<std::string>&> ||
            std::invocable<Validator&, const YAML::Node&>)
auto parse_and_validate_mapping(
    const YAML::Node& config,
    Validator&& validator,
    const std::vector<std::string>& config_path = {}) {
  constexpr bool kTakesPath =
      std::invocable<Validator&, const YAML::Node&, const std::vector<std::string>&>;
  using Model = std::decay_t<typename std::conditional_t<
      kTakesPath,
      std::invoke_result<Validator&, const YAML::Node&, const std::vector<std::string>&>,
      std::invoke_result<Validator&, const YAML::Node&>>::type>;
  if (!config.IsDefined() || !config.IsMap()) {
    throw ConfigError("Expected a mapping", config_path);
  }
  std::map<std::string, Model> result;
  for (const auto& kv : config) {
    if (!kv.first.IsScalar()) {
      throw ConfigError("Mapping keys must be strings", config_path);
    }
    const std::string key = kv.first.Scalar();
    std::vector<std::string> item_path = config_path;
    item_path.push_back(key);
    try {
      if constexpr (kTakesPath) {
        result.emplace(key, std::invoke(validator, kv.second, item_path));
      } else {
        result.emplace(key, std::invoke(validator, kv.second));
      }
    } catch (const ConfigError&) {
      throw;
    } catch (const std::exception& e) {
      throw ConfigError(e.what(), item_path, e);
    }
  }
  return result;
}

template <typename Validator>
  requires (std::invocable<Validator&, const pcp::Json&, const std::vector<std::string>&> ||
            std::invocable<Validator&, const pcp::Json&>)
auto parse_and_validate_mapping(
    const pcp::Json& config,
    Validator&& validator,
    const std::vector<std::string>& config_path = {}) {
  constexpr bool kTakesPath =
      std::invocable<Validator&, const pcp::Json&, const std::vector<std::string>&>;
  using Model = std::decay_t<typename std::conditional_t<
      kTakesPath,
      std::invoke_result<Validator&, const pcp::Json&, const std::vector<std::string>&>,
      std::invoke_result<Validator&, const pcp::Json&>>::type>;
  if (!config.is_object()) {
    throw ConfigError("Expected a mapping", config_path);
  }
  std::map<std::string, Model> result;
  for (auto it = config.begin(); it != config.end(); ++it) {
    std::vector<std::string> item_path = config_path;
    item_path.push_back(it.key());
    try {
      if constexpr (kTakesPath) {
        result.emplace(it.key(), std::invoke(validator, it.value(), item_path));
      } else {
        result.emplace(it.key(), std::invoke(validator, it.value()));
      }
    } catch (const ConfigError&) {
      throw;
    } catch (const std::exception& e) {
      throw ConfigError(e.what(), item_path, e);
    }
  }
  return result;
}

// ============================================================================
// Хелперы строгого разбора YAML-узлов
// ============================================================================

[[nodiscard]] bool yaml_has_key(const YAML::Node& map_node, std::string_view key);
[[nodiscard]] bool yaml_is_null(const YAML::Node& node);
[[nodiscard]] bool yaml_is_bool(const YAML::Node& node);
[[nodiscard]] bool yaml_is_int(const YAML::Node& node);
[[nodiscard]] bool yaml_is_float(const YAML::Node& node);
[[nodiscard]] bool yaml_is_string(const YAML::Node& node);

[[nodiscard]] std::string yaml_get_string(
    const YAML::Node& map_node,
    std::string_view key,
    std::string_view default_val = "",
    const std::vector<std::string>& config_path = {});

[[nodiscard]] std::optional<std::string> yaml_get_optional_string(
    const YAML::Node& map_node,
    std::string_view key,
    const std::vector<std::string>& config_path = {});

[[nodiscard]] bool yaml_get_bool(
    const YAML::Node& map_node,
    std::string_view key,
    bool default_val = false,
    const std::vector<std::string>& config_path = {});

[[nodiscard]] std::int64_t yaml_get_int(
    const YAML::Node& map_node,
    std::string_view key,
    std::int64_t default_val = 0,
    const std::vector<std::string>& config_path = {});

[[nodiscard]] std::optional<std::int64_t> yaml_get_optional_int(
    const YAML::Node& map_node,
    std::string_view key,
    const std::vector<std::string>& config_path = {});

[[nodiscard]] double yaml_get_double(
    const YAML::Node& map_node,
    std::string_view key,
    double default_val = 0.0,
    const std::vector<std::string>& config_path = {});

[[nodiscard]] std::vector<std::string> yaml_get_string_list(
    const YAML::Node& map_node,
    std::string_view key,
    const std::vector<std::string>& default_val = {},
    const std::vector<std::string>& config_path = {});

[[nodiscard]] std::int64_t yaml_get_duration(
    const YAML::Node& map_node,
    std::string_view key,
    std::int64_t default_ms,
    const std::vector<std::string>& config_path = {});

[[nodiscard]] std::int64_t yaml_get_size(
    const YAML::Node& map_node,
    std::string_view key,
    std::int64_t default_bytes,
    const std::vector<std::string>& config_path = {});

// ============================================================================
// Парсинг длительностей и размеров (synapse/config/_base.py, _util.py)
// ============================================================================

// Разбирает длительность в миллисекунды (суффиксы: ms, s, m, h, d, w, y или без суффикса = мс).
[[nodiscard]] std::int64_t parse_duration(const YAML::Node& value);
[[nodiscard]] std::int64_t parse_duration(std::string_view value);
[[nodiscard]] std::int64_t parse_duration(std::int64_t value);
[[nodiscard]] std::int64_t parse_duration_json(const pcp::Json& value);

template <typename T>
  requires std::same_as<std::remove_cvref_t<T>, pcp::Json>
[[nodiscard]] inline std::int64_t parse_duration(const T& value) {
  return parse_duration_json(value);
}

template <typename T>
  requires std::same_as<std::remove_cvref_t<T>, bool>
std::int64_t parse_duration(T) = delete;

// Разбирает размер в байтах (суффиксы: K, M, G, T, P, а также B/KiB/MiB/GiB/TiB/PiB/KB..PB или без суффикса).
[[nodiscard]] std::int64_t parse_size(const YAML::Node& value);
[[nodiscard]] std::int64_t parse_size(std::string_view value);
[[nodiscard]] std::int64_t parse_size(std::int64_t value);
[[nodiscard]] std::int64_t parse_size_json(const pcp::Json& value);

template <typename T>
  requires std::same_as<std::remove_cvref_t<T>, pcp::Json>
[[nodiscard]] inline std::int64_t parse_size(const T& value) {
  return parse_size_json(value);
}

template <typename T>
  requires std::same_as<std::remove_cvref_t<T>, bool>
std::int64_t parse_size(T) = delete;

// Неотрицательный размер в байтах (перевод ConfigByteSize из synapse/config/_util.py).
struct ConfigByteSize {
  std::int64_t bytes = 0;

  [[nodiscard]] static ConfigByteSize parse(
      const YAML::Node& value,
      const std::vector<std::string>& config_path = {});
  [[nodiscard]] static ConfigByteSize parse(
      std::string_view value,
      const std::vector<std::string>& config_path = {});
  [[nodiscard]] static ConfigByteSize parse(
      std::int64_t value,
      const std::vector<std::string>& config_path = {});
  [[nodiscard]] static ConfigByteSize parse_json(
      const pcp::Json& value,
      const std::vector<std::string>& config_path = {});

  [[nodiscard]] constexpr bool operator==(const ConfigByteSize&) const noexcept = default;
  [[nodiscard]] constexpr auto operator<=>(const ConfigByteSize&) const noexcept = default;
};

// ============================================================================
// Работа с файлами, каталогами, форматированием и наборами IP/CIDR
// ============================================================================

// Проверяет существование файла через stat() (пробрасывает системную ошибку, кроме ENOENT).
[[nodiscard]] bool path_exists(const std::string& file_path);

// Возвращает нормализованный абсолютный путь (пустая строка остаётся пустой).
[[nodiscard]] std::string abspath(const std::string& file_path);

// Проверяет наличие и доступность файла конфигурации, возвращая абсолютный путь.
[[nodiscard]] std::string check_filepath(
    const std::optional<std::string>& file_path,
    const std::string& config_name);

// Создаёт каталог при необходимости, проверяет что это каталог, и возвращает абсолютный путь.
[[nodiscard]] std::string ensure_directory(const std::string& dir_path);

// Проверяет существование файла и считывает его целиком в строку (выбрасывает ConfigError при ошибке).
[[nodiscard]] std::string read_file(
    const std::string& file_path,
    const std::vector<std::string>& config_path = {});
[[nodiscard]] std::string read_file(
    const YAML::Node& file_path_node,
    const std::vector<std::string>& config_path = {});

template <typename S>
  requires (std::same_as<std::remove_cvref_t<S>, std::string> ||
            std::same_as<std::remove_cvref_t<S>, std::string_view> ||
            std::same_as<std::decay_t<S>, const char*>)
[[nodiscard]] inline std::string read_file(const std::string& file_path, S&& config_name) {
  return read_file(
      file_path,
      std::vector<std::string>{std::string(std::forward<S>(config_name))});
}

// Удаляет общий ведущий отступ строк (аналог Python textwrap.dedent).
[[nodiscard]] std::string dedent_text(std::string_view text);

// Схлопывает подряд идущие пустые строки (2+ '\n' -> '\n', как в RootConfig.generate_config).
[[nodiscard]] std::string collapse_blank_lines(std::string_view text);

// Форматирует YAML/JSON-конфигурацию в читаемый YAML-текст.
[[nodiscard]] std::string format_config(const YAML::Node& config);
[[nodiscard]] std::string format_config_json(const pcp::Json& config);

template <typename T>
  requires std::same_as<std::remove_cvref_t<T>, pcp::Json>
[[nodiscard]] inline std::string format_config(const T& config) {
  return format_config_json(config);
}

// Форматирует сырую секцию шаблона YAML (dedent + схлопывание пустых строк).
[[nodiscard]] std::string format_config_text(std::string_view raw_text);

// Ищет файлы конфигурации по списку путей (каталоги разворачиваются в отсортированный список *.yaml).
[[nodiscard]] std::vector<std::string> find_config_files(
    const std::vector<std::string>& search_paths);

// Читает и поверхностно объединяет YAML-файлы конфигурации (перевод read_config_files из _base.py).
// При require_mandatory_keys == true проверяет наличие server_name и report_stats.
[[nodiscard]] YAML::Node load_config_files(
    const std::vector<std::string>& config_files,
    bool require_mandatory_keys = true);

// Псевдоним, совпадающий по имени с synapse.config._base.read_config_files.
[[nodiscard]] inline YAML::Node read_config_files(
    const std::vector<std::string>& config_files,
    bool require_mandatory_keys = true) {
  return load_config_files(config_files, require_mandatory_keys);
}

[[nodiscard]] pcp::Json load_config_files_json(
    const std::vector<std::string>& config_files,
    bool require_mandatory_keys = true);

// Преобразования IPv4-сети в эквивалентные IPv6-представления (RFC 4291 / RFC 3056).
[[nodiscard]] IpNetwork ipv4_to_6to4(const IpNetwork& network);
[[nodiscard]] IpNetwork ipv4_to_ipv6_compatible(const IpNetwork& network);
[[nodiscard]] IpNetwork ipv4_to_ipv6_mapped(const IpNetwork& network);

// Разбирает и валидирует список IP-адресов/CIDR (IPv4/IPv6) в IpSet.
// Для каждой IPv4-сети автоматически добавляет IPv4-compatible, IPv4-mapped и 6to4 IPv6-сети
// (точное поведение generate_ip_set из synapse/config/server.py).
[[nodiscard]] IpSet parse_and_validate_ip_set(
    const std::vector<std::string>& ip_addresses,
    const std::vector<std::string>& extra_addresses = {},
    const std::vector<std::string>& config_path = {});

[[nodiscard]] IpSet parse_and_validate_ip_set(
    std::span<const std::string_view> ip_addresses,
    const std::vector<std::string>& extra_addresses = {},
    const std::vector<std::string>& config_path = {});

[[nodiscard]] IpSet parse_and_validate_ip_set(
    const YAML::Node& ip_addresses_node,
    const std::vector<std::string>& extra_addresses = {},
    const std::vector<std::string>& config_path = {});

[[nodiscard]] IpSet parse_and_validate_ip_set_json(
    const pcp::Json& ip_addresses_json,
    const std::vector<std::string>& extra_addresses = {},
    const std::vector<std::string>& config_path = {});

template <typename T>
  requires std::same_as<std::remove_cvref_t<T>, pcp::Json>
[[nodiscard]] inline IpSet parse_and_validate_ip_set(
    const T& ip_addresses_json,
    const std::vector<std::string>& extra_addresses = {},
    const std::vector<std::string>& config_path = {}) {
  return parse_and_validate_ip_set_json(ip_addresses_json, extra_addresses, config_path);
}

// Псевдоним generate_ip_set из synapse/config/server.py.
template <typename... Args>
[[nodiscard]] inline IpSet generate_ip_set(Args&&... args) {
  return parse_and_validate_ip_set(std::forward<Args>(args)...);
}

// ============================================================================
// Загруженный шаблон Jinja2 (для Config::read_template / read_templates)
// ============================================================================

struct LoadedTemplate {
  std::string name;
  std::string source;
  std::shared_ptr<pcp::util::TemplateRenderer> renderer;

  [[nodiscard]] std::string render(
      const pcp::Json& context = pcp::Json::object()) const;
};

// ============================================================================
// Шардирование работы между воркерами (synapse/config/_base.py)
// ============================================================================

// Алгоритм выбора воркера для шардированной нагрузки через SHA-256 (little-endian) mod N.
class ShardedWorkerHandlingConfig {
 public:
  std::vector<std::string> instances;

  ShardedWorkerHandlingConfig() = default;
  explicit ShardedWorkerHandlingConfig(std::vector<std::string> instances_in)
      : instances(std::move(instances_in)) {}
  virtual ~ShardedWorkerHandlingConfig() = default;

  // Проверяет, отвечает ли данный инстанс воркера за обработку ключа.
  [[nodiscard]] bool should_handle(std::string_view instance_name,
                                   std::string_view key) const;

  [[nodiscard]] bool operator==(const ShardedWorkerHandlingConfig&) const = default;

 protected:
  [[nodiscard]] const std::string& get_instance_internal(std::string_view key) const;
};

// Вариант ShardedWorkerHandlingConfig с непустым списком инстансов и открытым get_instance().
class RoutableShardedWorkerHandlingConfig : public ShardedWorkerHandlingConfig {
 public:
  RoutableShardedWorkerHandlingConfig() = default;
  explicit RoutableShardedWorkerHandlingConfig(std::vector<std::string> instances_in);

  [[nodiscard]] const std::string& get_instance(std::string_view key) const;
};

// ============================================================================
// Режимы генерации и аргументы командной строки (synapse/config/_base.py)
// ============================================================================

enum class ConfigGenerateMode : std::uint8_t {
  GENERATE_MISSING_AND_RUN,
  GENERATE_MISSING_AND_EXIT,
  GENERATE_EVERYTHING_AND_EXIT,
};

// Параметры генерации файла конфигурации (аргументы RootConfig.generate_config).
struct GenerateConfigOptions {
  std::string config_dir_path;
  std::string data_dir_path;
  std::string server_name;
  bool generate_secrets = false;
  std::optional<bool> report_stats = std::nullopt;
  bool open_private_ports = false;
  bool enable_metrics = false;
  std::optional<std::vector<pcp::Json>> listeners = std::nullopt;
  std::optional<std::string> tls_certificate_path = std::nullopt;
  std::optional<std::string> tls_private_key_path = std::nullopt;
};

// Разобранные параметры командной строки загрузки/генерации конфигурации.
struct ConfigCliArgs {
  std::vector<std::string> config_paths;
  std::optional<std::string> config_directory;
  std::optional<std::string> data_directory;
  bool allow_secrets_in_config = true;
  ConfigGenerateMode generate_mode = ConfigGenerateMode::GENERATE_MISSING_AND_RUN;
  std::optional<std::string> server_name;
  std::optional<bool> report_stats;
  bool open_private_ports = false;
  bool enable_metrics = false;
  std::map<std::string, std::string> extra_args;
  std::set<std::string> extra_flags;

  // Разбирает аргументы командной строки (аналог sys.argv[1:]).
  [[nodiscard]] static ConfigCliArgs parse(
      const std::vector<std::string>& argv_options,
      bool allow_generate_options = true);
};

// ============================================================================
// Абстрактный базовый класс Config и корневой интерфейс RootConfig
// ============================================================================

class RootConfig;

// Абстрактный базовый класс секции конфигурации (перевод Config из synapse/config/_base.py).
class Config {
 public:
  explicit Config(RootConfig* root_config = nullptr);
  virtual ~Config() = default;

  Config(const Config&) = default;
  Config(Config&&) noexcept = default;
  Config& operator=(const Config&) = default;
  Config& operator=(Config&&) noexcept = default;

  // Имя секции конфигурации (например, "server", "tls", "database", "logging").
  [[nodiscard]] virtual std::string_view section() const noexcept = 0;

  // Считывает и валидирует параметры секции из объединённого YAML-документа.
  virtual void read_config(const YAML::Node& config,
                           const std::string& config_dir_path) = 0;

  // Генерирует YAML-фрагмент секции конфигурации по умолчанию.
  [[nodiscard]] virtual std::string generate_config_section(
      const std::string& data_dir_path,
      const std::string& server_name) const;

  // Расширенная генерация секции с полным набором параметров RootConfig::generate_config.
  [[nodiscard]] virtual std::string generate_config_section_with_options(
      const GenerateConfigOptions& opts) const;

  // Создаёт недостающие вспомогательные файлы (ключи подписи, конфиг логгера и т.п.).
  virtual void generate_files(const YAML::Node& config,
                              const std::string& config_dir_path);

  // Применяет переопределения из аргументов командной строки.
  virtual void read_arguments(const ConfigCliArgs& args);

  // Дополнительная валидация секции после разбора всех разделов.
  virtual void validate_section() const;

  // Сброс состояния секции перед повторной загрузкой конфигурации.
  virtual void reset();

  // Доступ к корневому объекту RootConfig.
  [[nodiscard]] RootConfig* root() const noexcept { return root_; }
  void set_root(RootConfig* root_config) noexcept { root_ = root_config; }

  // Каталог встроенных шаблонов Synapse/PCP по умолчанию.
  std::string default_template_dir;

  // Статические хелперы секции (зеркалят методы synapse.config._base.Config).
  [[nodiscard]] static std::int64_t parse_size(const YAML::Node& value);
  [[nodiscard]] static std::int64_t parse_size(std::string_view value);
  [[nodiscard]] static std::int64_t parse_size(std::int64_t value);

  template <typename T>
    requires std::same_as<std::remove_cvref_t<T>, pcp::Json>
  [[nodiscard]] static std::int64_t parse_size(const T& value) {
    return pcp::config::parse_size_json(value);
  }

  template <typename T>
    requires std::same_as<std::remove_cvref_t<T>, bool>
  static std::int64_t parse_size(T) = delete;

  [[nodiscard]] static std::int64_t parse_duration(const YAML::Node& value);
  [[nodiscard]] static std::int64_t parse_duration(std::string_view value);
  [[nodiscard]] static std::int64_t parse_duration(std::int64_t value);

  template <typename T>
    requires std::same_as<std::remove_cvref_t<T>, pcp::Json>
  [[nodiscard]] static std::int64_t parse_duration(const T& value) {
    return pcp::config::parse_duration_json(value);
  }

  template <typename T>
    requires std::same_as<std::remove_cvref_t<T>, bool>
  static std::int64_t parse_duration(T) = delete;

  [[nodiscard]] static std::string abspath(const std::string& file_path);
  [[nodiscard]] static bool path_exists(const std::string& file_path);
  [[nodiscard]] static std::string check_file(
      const std::optional<std::string>& file_path,
      const std::string& config_name);
  [[nodiscard]] static std::string check_filepath(
      const std::optional<std::string>& file_path,
      const std::string& config_name);
  [[nodiscard]] static std::string ensure_directory(const std::string& dir_path);
  [[nodiscard]] static std::string read_file(
      const std::string& file_path,
      const std::vector<std::string>& config_path = {});
  [[nodiscard]] static std::string read_file(
      const YAML::Node& file_path_node,
      const std::vector<std::string>& config_path = {});

  template <typename S>
    requires (std::same_as<std::remove_cvref_t<S>, std::string> ||
              std::same_as<std::remove_cvref_t<S>, std::string_view> ||
              std::same_as<std::decay_t<S>, const char*>)
  [[nodiscard]] static std::string read_file(
      const std::string& file_path,
      S&& config_name) {
    return pcp::config::read_file(
        file_path,
        std::vector<std::string>{std::string(std::forward<S>(config_name))});
  }

  // Загружает один или несколько шаблонов с поддержкой пользовательских каталогов поиска
  // и фильтров format_ts / mxc_to_http (перевод Config.read_template / read_templates).
  [[nodiscard]] LoadedTemplate read_template(const std::string& filename) const;
  [[nodiscard]] std::vector<LoadedTemplate> read_templates(
      const std::vector<std::string>& filenames,
      const std::optional<std::vector<std::string>>& custom_template_directories =
          std::nullopt) const;

 protected:
  RootConfig* root_ = nullptr;
};

// Корневой держатель всех секций конфигурации (перевод RootConfig из synapse/config/_base.py).
class RootConfig {
 public:
  using SectionFactory = std::function<std::shared_ptr<Config>(RootConfig*)>;

  explicit RootConfig(const std::vector<std::string>& config_files_in = {});
  virtual ~RootConfig() = default;

  RootConfig(const RootConfig&) = delete;
  RootConfig& operator=(const RootConfig&) = delete;

  // Базовые атрибуты корневой конфигурации, доступные всем секциям Config.
  std::vector<std::string> config_files;
  std::string config_dir_path;
  std::string data_dir_path;
  std::string server_name;
  bool report_stats = false;
  bool allow_secrets_in_config = true;
  std::optional<std::string> public_baseurl;
  std::string worker_app;
  std::string worker_name;
  YAML::Node raw_config;

  // Регистрирует секцию (не владеющий указатель на поле-член подкласса RootConfig).
  void register_section(Config* section_config);

  // Регистрирует владеемую секцию конфигурации (поддерживает перезагрузку с заменой).
  void register_owned_section(std::shared_ptr<Config> section_config);

  // Регистрирует фабрику секции для полной пересборки в reload_config_section().
  void register_section_factory(std::string section_name, SectionFactory factory);

  [[nodiscard]] Config* get_section(std::string_view section_name) const noexcept;
  [[nodiscard]] bool has_section(std::string_view section_name) const noexcept;
  [[nodiscard]] const std::vector<Config*>& sections() const noexcept {
    return section_order_;
  }

  // Вызывает произвольную операцию на всех зарегистрированных секциях в порядке регистрации.
  template <typename Fn>
  void invoke_all(Fn&& fn) {
    for (Config* section : section_order_) {
      std::invoke(fn, *section);
    }
  }

  template <typename Fn>
  void invoke_all(Fn&& fn) const {
    for (const Config* section : section_order_) {
      std::invoke(fn, *section);
    }
  }

  // Генерирует итоговый YAML-файл конфигурации по умолчанию (перевод RootConfig.generate_config).
  [[nodiscard]] std::string generate_config(const GenerateConfigOptions& opts) const;

  [[nodiscard]] std::string generate_config(
      const std::string& config_dir_path_in,
      const std::string& data_dir_path_in,
      const std::string& server_name_in,
      bool generate_secrets = false,
      std::optional<bool> report_stats_in = std::nullopt,
      bool open_private_ports = false,
      bool enable_metrics = false,
      std::optional<std::vector<pcp::Json>> listeners = std::nullopt,
      std::optional<std::string> tls_certificate_path = std::nullopt,
      std::optional<std::string> tls_private_key_path = std::nullopt) const;

  // Считывает объединённый YAML-словарь во все зарегистрированные секции.
  void parse_config_dict(const YAML::Node& config_dict,
                         const std::string& config_dir_path_in,
                         const std::string& data_dir_path_in,
                         bool allow_secrets_in_config_in = true);

  template <typename T>
    requires std::same_as<std::remove_cvref_t<T>, pcp::Json>
  void parse_config_dict(const T& config_dict,
                         const std::string& config_dir_path_in,
                         const std::string& data_dir_path_in,
                         bool allow_secrets_in_config_in = true) {
    parse_config_dict(
        json_to_yaml(config_dict),
        config_dir_path_in,
        data_dir_path_in,
        allow_secrets_in_config_in);
  }

  // Вызывает generate_files на всех зарегистрированных секциях.
  void generate_missing_files(const YAML::Node& config_dict,
                              const std::string& config_dir_path_in);

  // Перезагружает одну секцию из config_files (перевод RootConfig.reload_config_section).
  // Возвращает предыдущий владеемый объект секции (если секция была владеемой с фабрикой)
  // или nullptr при перезагрузке не-владеемой секции на месте.
  std::shared_ptr<Config> reload_config_section(const std::string& section_name);

  // Кросс-секционная валидация конфигурации после загрузки всех разделов.
  virtual void validate_config() const;

  // Загружает конфигурацию из списка файлов/каталогов.
  void load_from_files(
      const std::vector<std::string>& search_paths,
      const std::optional<std::string>& config_directory = std::nullopt,
      const std::optional<std::string>& data_directory = std::nullopt,
      bool allow_secrets_in_config_in = true);

  // Разбирает аргументы командной строки и загружает конфигурацию (без генерации).
  void load_config_from_argv(const std::vector<std::string>& argv_options);

  // Разбирает аргументы командной строки, поддерживает --generate-config / --generate-keys.
  // Возвращает true, если сервер должен запускаться, и false, если генерация завершена и нужно выйти.
  [[nodiscard]] bool load_or_generate_from_argv(
      const std::vector<std::string>& argv_options);

 protected:
  std::vector<Config*> section_order_;
  std::map<std::string, Config*, std::less<>> sections_by_name_;
  std::map<std::string, std::shared_ptr<Config>, std::less<>> owned_sections_;
  std::map<std::string, SectionFactory, std::less<>> section_factories_;
};

}  // namespace pcp::config
