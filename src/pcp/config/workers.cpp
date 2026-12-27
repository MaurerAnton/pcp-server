#include "pcp/config/workers.hpp"

#include "pcp/logging/logger.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <limits>
#include <set>

namespace pcp::config {

namespace {

// Известные типы слушателей (synapse/config/server.py: KNOWN_LISTENER_TYPES).
const std::set<std::string_view>& known_listener_types() {
  static const std::set<std::string_view> kTypes = {
      "http",
      "metrics",
      "manhole",
  };
  return kTypes;
}

// Известные HTTP-ресурсы слушателей (synapse/config/server.py: KNOWN_RESOURCES).
const std::set<std::string_view>& known_http_resources() {
  static const std::set<std::string_view> kResources = {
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
  return kResources;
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

// Проверяет, что YAML-узел является строгим целым числом в диапазоне int.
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

// Возвращает истинность значения в стиле Python bool(val) для проверки legacy-опций.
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

// Форматирует сообщение с одним/двумя подстановочными "%s".
std::string format_two_args(std::string_view tmpl,
                            std::string_view arg1,
                            std::string_view arg2 = "") {
  std::string out(tmpl);
  if (const std::size_t pos1 = out.find("%s"); pos1 != std::string::npos) {
    out.replace(pos1, 2, arg1);
  }
  if (const std::size_t pos2 = out.find("%s"); pos2 != std::string::npos) {
    out.replace(pos2, 2, arg2);
  }
  return out;
}

// Форматирует значение YAML-узла для диагностических сообщений об устаревших опциях.
std::string yaml_node_display(const YAML::Node& node) {
  if (!node.IsDefined() || yaml_is_null(node)) {
    return "None";
  }
  if (node.IsScalar()) {
    return node.Scalar();
  }
  return yaml_to_json(node).dump();
}

// Строго извлекает опциональную строку (отклоняет числа и булевы значения).
std::optional<std::string> get_strict_optional_string(
    const YAML::Node& map_node,
    std::string_view key,
    const std::string& error_msg,
    const std::vector<std::string>& error_path = {}) {
  if (!yaml_has_key(map_node, key)) {
    return std::nullopt;
  }
  const YAML::Node val = map_node[std::string(key)];
  if (yaml_is_null(val)) {
    return std::nullopt;
  }
  if (!yaml_is_string(val)) {
    throw ConfigError(error_msg, error_path);
  }
  return val.Scalar();
}

// Проверяет, содержит ли вектор строк данное значение.
bool vector_contains(const std::vector<std::string>& items, std::string_view target) {
  return std::find(items.begin(), items.end(), target) != items.end();
}

// Строгий парсинг целого числа из аргумента CLI.
std::optional<int> parse_cli_int(std::string_view text) {
  if (text.empty()) {
    return std::nullopt;
  }
  int val = 0;
  const auto res = std::from_chars(text.data(), text.data() + text.size(), val, 10);
  if (res.ec != std::errc{} || res.ptr != text.data() + text.size()) {
    return std::nullopt;
  }
  return val;
}

}  // namespace

// ============================================================================
// WorkerHttpResourceConfig / WorkerHttpListenerConfig / WorkerListenerConfig
// ============================================================================

pcp::Json WorkerHttpResourceConfig::to_json() const {
  return pcp::Json{
      {"names", names},
      {"compress", compress},
  };
}

pcp::Json WorkerHttpListenerConfig::to_json() const {
  pcp::Json res_arr = pcp::Json::array();
  for (const auto& r : resources) {
    res_arr.push_back(r.to_json());
  }
  pcp::Json add_obj = pcp::Json::object();
  for (const auto& [k, v] : additional_resources) {
    add_obj[k] = v;
  }
  pcp::Json out{
      {"x_forwarded", x_forwarded},
      {"resources", std::move(res_arr)},
      {"additional_resources", std::move(add_obj)},
  };
  if (tag.has_value()) {
    out["tag"] = *tag;
  }
  if (request_id_header.has_value()) {
    out["request_id_header"] = *request_id_header;
  }
  return out;
}

std::string WorkerTcpListenerConfig::get_site_tag() const {
  if (http_options.has_value() && http_options->tag.has_value()) {
    return *http_options->tag;
  }
  return std::to_string(port);
}

pcp::Json WorkerTcpListenerConfig::to_json() const {
  pcp::Json out{
      {"port", port},
      {"bind_addresses", bind_addresses},
      {"type", type},
      {"tls", tls},
  };
  if (http_options.has_value()) {
    out["http_options"] = http_options->to_json();
  }
  return out;
}

pcp::Json WorkerUnixListenerConfig::to_json() const {
  pcp::Json out{
      {"path", path},
      {"mode", mode},
      {"type", type},
  };
  if (http_options.has_value()) {
    out["http_options"] = http_options->to_json();
  }
  return out;
}

const WorkerTcpListenerConfig& WorkerListenerConfig::as_tcp() const {
  return std::get<WorkerTcpListenerConfig>(listener);
}

const WorkerUnixListenerConfig& WorkerListenerConfig::as_unix() const {
  return std::get<WorkerUnixListenerConfig>(listener);
}

std::string WorkerListenerConfig::get_site_tag() const {
  return std::visit([](const auto& l) { return l.get_site_tag(); }, listener);
}

bool WorkerListenerConfig::is_tls() const noexcept {
  return std::visit([](const auto& l) noexcept { return l.is_tls(); }, listener);
}

const std::string& WorkerListenerConfig::type() const noexcept {
  return std::visit(
      [](const auto& l) noexcept -> const std::string& { return l.type; },
      listener);
}

pcp::Json WorkerListenerConfig::to_json() const {
  return std::visit([](const auto& l) { return l.to_json(); }, listener);
}

WorkerListenerConfig parse_worker_listener_def(std::size_t num,
                                               const YAML::Node& listener) {
  const std::string num_str = std::to_string(num);
  if (!listener.IsDefined() || !listener.IsMap()) {
    throw ConfigError("Expected a dictionary", {"listeners", num_str});
  }

  if (!yaml_has_key(listener, "type")) {
    throw ConfigError(
        "Listener configuration is lacking a valid 'type' option",
        {"listeners", num_str, "type"});
  }
  const YAML::Node type_node = listener["type"];
  if (!yaml_is_string(type_node)) {
    throw ConfigError(
        "Listener configuration is lacking a valid 'type' option",
        {"listeners", num_str, "type"});
  }
  const std::string listener_type = type_node.Scalar();

  // Явная ошибка при попытке использовать удалённую прямую TCP-репликацию.
  if (listener_type == "replication") {
    throw ConfigError(
        std::string(WORKER_DIRECT_TCP_ERROR), {"listeners", num_str, "type"});
  }

  if (!known_listener_types().contains(listener_type)) {
    throw ConfigError(
        "Unknown listener type '" + listener_type + "'",
        {"listeners", num_str, "type"});
  }

  std::optional<int> port;
  if (yaml_has_key(listener, "port")) {
    const YAML::Node port_node = listener["port"];
    if (!yaml_is_null(port_node)) {
      port = try_parse_strict_int(port_node);
      if (!port.has_value()) {
        throw ConfigError("Listener configuration is lacking a valid 'port' option");
      }
    }
  }

  std::optional<std::string> socket_path;
  if (yaml_has_key(listener, "path")) {
    const YAML::Node path_node = listener["path"];
    if (!yaml_is_null(path_node)) {
      if (!yaml_is_string(path_node)) {
        throw ConfigError("Listener configuration is lacking a valid 'path' option");
      }
      socket_path = path_node.Scalar();
    }
  }

  const bool has_truthy_port = port.has_value() && *port != 0;
  const bool has_truthy_path = socket_path.has_value() && !socket_path->empty();

  if (has_truthy_port && has_truthy_path) {
    throw ConfigError(
        "Can not have both a UNIX socket and an IP/port declared for the same "
        "resource!");
  }
  if (!port.has_value() && !socket_path.has_value()) {
    throw ConfigError(
        "Must have either a UNIX socket or an IP/port declared for a given "
        "resource!");
  }

  const bool tls = yaml_get_bool(listener, "tls", false, {"listeners", num_str});

  std::optional<WorkerHttpListenerConfig> http_config;
  if (listener_type == "http") {
    WorkerHttpListenerConfig http_opts;
    http_opts.x_forwarded = yaml_get_bool(
        listener, "x_forwarded", has_truthy_path, {"listeners", num_str});

    if (yaml_has_key(listener, "resources")) {
      const YAML::Node res_list = listener["resources"];
      if (!yaml_is_null(res_list)) {
        if (!res_list.IsSequence()) {
          throw ConfigError(
              "Expected a list", {"listeners", num_str, "resources"});
        }
        for (const auto& res_node : res_list) {
          if (!res_node.IsMap()) {
            throw ConfigError("Unknown listener resource");
          }
          WorkerHttpResourceConfig res_cfg;
          for (const auto& kv : res_node) {
            if (!kv.first.IsScalar()) {
              throw ConfigError("Unknown listener resource");
            }
            const std::string k = kv.first.Scalar();
            if (k == "names") {
              if (!kv.second.IsSequence()) {
                throw ConfigError("Unknown listener resource");
              }
              for (const auto& name_node : kv.second) {
                if (!yaml_is_string(name_node) ||
                    !known_http_resources().contains(name_node.Scalar())) {
                  throw ConfigError("Unknown listener resource");
                }
                res_cfg.names.push_back(name_node.Scalar());
              }
            } else if (k == "compress") {
              if (!yaml_is_null(kv.second)) {
                if (!yaml_is_bool(kv.second)) {
                  throw ConfigError(
                      "Listener resource 'compress' must be a boolean",
                      {"listeners", num_str, "resources"});
                }
                res_cfg.compress = yaml_to_json(kv.second).get<bool>();
              }
            } else {
              throw ConfigError("Unknown listener resource");
            }
          }
          http_opts.resources.push_back(std::move(res_cfg));
        }
      }
    }

    if (yaml_has_key(listener, "additional_resources")) {
      const YAML::Node add_node = listener["additional_resources"];
      if (!yaml_is_null(add_node)) {
        if (!add_node.IsMap()) {
          throw ConfigError(
              "Expected a mapping",
              {"listeners", num_str, "additional_resources"});
        }
        for (const auto& kv : add_node) {
          if (!kv.first.IsScalar()) {
            throw ConfigError(
                "Mapping keys must be strings",
                {"listeners", num_str, "additional_resources"});
          }
          http_opts.additional_resources.emplace(
              kv.first.Scalar(), yaml_to_json(kv.second));
        }
      }
    }

    http_opts.tag = yaml_get_optional_string(
        listener, "tag", {"listeners", num_str});
    http_opts.request_id_header = yaml_get_optional_string(
        listener, "request_id_header", {"listeners", num_str});
    http_config = std::move(http_opts);
  }

  if (has_truthy_path) {
    int socket_mode = 0666;
    if (yaml_has_key(listener, "mode")) {
      const YAML::Node mode_node = listener["mode"];
      if (!yaml_is_null(mode_node)) {
        auto parsed_mode = try_parse_strict_int(mode_node);
        if (!parsed_mode.has_value()) {
          throw ConfigError(
              "Listener 'mode' must be an integer", {"listeners", num_str, "mode"});
        }
        socket_mode = *parsed_mode;
      }
    }
    return WorkerUnixListenerConfig{
        .path = *socket_path,
        .mode = socket_mode,
        .type = listener_type,
        .http_options = std::move(http_config),
    };
  }

  if (!port.has_value()) {
    throw ConfigError("Listener configuration is lacking a valid 'port' option");
  }

  std::vector<std::string> bind_addresses = yaml_get_string_list(
      listener, "bind_addresses", {}, {"listeners", num_str});

  const auto bind_address = yaml_get_optional_string(
      listener, "bind_address", {"listeners", num_str});
  if (bind_address.has_value() && !bind_address->empty()) {
    bind_addresses.push_back(*bind_address);
  }

  if (bind_addresses.empty()) {
    if (listener_type == "metrics") {
      bind_addresses.emplace_back("0.0.0.0");
    } else {
      bind_addresses.emplace_back("::");
      bind_addresses.emplace_back("0.0.0.0");
    }
  }

  return WorkerTcpListenerConfig{
      .port = *port,
      .bind_addresses = std::move(bind_addresses),
      .type = listener_type,
      .tls = tls,
      .http_options = std::move(http_config),
  };
}

// ============================================================================
// InstanceTcpLocationConfig / InstanceUnixLocationConfig / InstanceLocationConfig
// ============================================================================

pcp::Json InstanceTcpLocationConfig::to_json() const {
  return pcp::Json{
      {"host", host},
      {"port", port},
      {"tls", tls},
  };
}

pcp::Json InstanceUnixLocationConfig::to_json() const {
  return pcp::Json{
      {"path", path},
  };
}

const InstanceTcpLocationConfig& InstanceLocationConfig::as_tcp() const {
  return std::get<InstanceTcpLocationConfig>(location);
}

const InstanceUnixLocationConfig& InstanceLocationConfig::as_unix() const {
  return std::get<InstanceUnixLocationConfig>(location);
}

std::string InstanceLocationConfig::scheme() const {
  return std::visit([](const auto& loc) { return loc.scheme(); }, location);
}

std::string InstanceLocationConfig::netloc() const {
  return std::visit([](const auto& loc) { return loc.netloc(); }, location);
}

pcp::Json InstanceLocationConfig::to_json() const {
  return std::visit([](const auto& loc) { return loc.to_json(); }, location);
}

InstanceLocationConfig InstanceLocationConfig::parse(
    const YAML::Node& node, const std::vector<std::string>& config_path) {
  if (!node.IsDefined() || !node.IsMap()) {
    throw ConfigError("Expected a mapping", config_path);
  }

  const bool has_host = yaml_has_key(node, "host");
  const bool has_port = yaml_has_key(node, "port");
  const bool has_path = yaml_has_key(node, "path");

  // Сначала пробуем разобрать как InstanceTcpLocationConfig (как в Union[TCP, Unix]).
  if (has_host && has_port) {
    const YAML::Node host_node = node["host"];
    const YAML::Node port_node = node["port"];

    auto make_field_path = [&](std::string_view field) {
      std::vector<std::string> p = config_path;
      p.emplace_back(field);
      return p;
    };

    if (!yaml_is_string(host_node)) {
      throw ConfigError("Input should be a valid string", make_field_path("host"));
    }
    const auto parsed_port = try_parse_strict_int(port_node);
    if (!parsed_port.has_value()) {
      throw ConfigError("Input should be a valid integer", make_field_path("port"));
    }

    bool tls = false;
    if (yaml_has_key(node, "tls")) {
      const YAML::Node tls_node = node["tls"];
      if (!yaml_is_bool(tls_node)) {
        throw ConfigError("Input should be a valid boolean", make_field_path("tls"));
      }
      tls = yaml_to_json(tls_node).get<bool>();
    }

    return InstanceTcpLocationConfig{
        .host = host_node.Scalar(),
        .port = *parsed_port,
        .tls = tls,
    };
  }

  // Иначе пробуем разобрать как InstanceUnixLocationConfig.
  if (has_path) {
    const YAML::Node path_node = node["path"];
    if (!yaml_is_string(path_node)) {
      std::vector<std::string> p = config_path;
      p.emplace_back("path");
      throw ConfigError("Input should be a valid string", std::move(p));
    }
    return InstanceUnixLocationConfig{
        .path = path_node.Scalar(),
    };
  }

  throw ConfigError(
      "Instance location must specify either ('host' and 'port') or 'path'",
      config_path);
}

InstanceLocationConfig InstanceLocationConfig::parse_json(
    const pcp::Json& value, const std::vector<std::string>& config_path) {
  return parse(json_to_yaml(value), config_path);
}

// ============================================================================
// WriterLocations (StreamWriters)
// ============================================================================

std::vector<std::string> WriterLocations::instance_to_list(
    const YAML::Node& node, const std::vector<std::string>& config_path) {
  if (!node.IsDefined() || yaml_is_null(node)) {
    return {std::string(MAIN_PROCESS_INSTANCE_NAME)};
  }
  if (yaml_is_string(node)) {
    return {node.Scalar()};
  }
  if (node.IsSequence()) {
    std::vector<std::string> result;
    result.reserve(node.size());
    std::size_t idx = 0;
    for (const auto& elem : node) {
      if (!yaml_is_string(elem)) {
        std::vector<std::string> item_path = config_path;
        item_path.push_back("<item " + std::to_string(idx) + ">");
        throw ConfigError("Expected a string instance name", std::move(item_path));
      }
      result.push_back(elem.Scalar());
      ++idx;
    }
    return result;
  }
  throw ConfigError("Expected a string or list of strings", config_path);
}

WriterLocations WriterLocations::parse(const YAML::Node& writers_node) {
  WriterLocations result;
  if (!writers_node.IsDefined() || yaml_is_null(writers_node)) {
    return result;
  }
  if (!writers_node.IsMap()) {
    throw ConfigError("Expected a mapping", {"stream_writers"});
  }

  for (const auto& kv : writers_node) {
    if (!kv.first.IsScalar()) {
      throw ConfigError("Mapping keys must be strings", {"stream_writers"});
    }
    const std::string key = kv.first.Scalar();
    const std::vector<std::string> field_path = {"stream_writers", key};

    if (key == "events") {
      result.events = instance_to_list(kv.second, field_path);
    } else if (key == "typing") {
      result.typing = instance_to_list(kv.second, field_path);
    } else if (key == "to_device") {
      result.to_device = instance_to_list(kv.second, field_path);
    } else if (key == "account_data") {
      result.account_data = instance_to_list(kv.second, field_path);
    } else if (key == "receipts") {
      result.receipts = instance_to_list(kv.second, field_path);
    } else if (key == "presence") {
      result.presence = instance_to_list(kv.second, field_path);
    } else if (key == "push_rules") {
      result.push_rules = instance_to_list(kv.second, field_path);
    } else if (key == "device_lists") {
      result.device_lists = instance_to_list(kv.second, field_path);
    } else if (key == "thread_subscriptions") {
      result.thread_subscriptions = instance_to_list(kv.second, field_path);
    } else if (key == "quarantined_media_changes") {
      result.quarantined_media_changes = instance_to_list(kv.second, field_path);
    } else {
      throw ConfigError(
          "Unknown stream writer '" + key + "'", std::move(field_path));
    }
  }

  return result;
}

const std::vector<std::string>& WriterLocations::writers_for_stream(
    std::string_view stream_name) const {
  if (stream_name == "events") {
    return events;
  }
  if (stream_name == "typing") {
    return typing;
  }
  if (stream_name == "to_device") {
    return to_device;
  }
  if (stream_name == "account_data") {
    return account_data;
  }
  if (stream_name == "receipts") {
    return receipts;
  }
  if (stream_name == "presence") {
    return presence;
  }
  if (stream_name == "push_rules") {
    return push_rules;
  }
  if (stream_name == "device_lists") {
    return device_lists;
  }
  if (stream_name == "thread_subscriptions") {
    return thread_subscriptions;
  }
  if (stream_name == "quarantined_media_changes") {
    return quarantined_media_changes;
  }
  throw std::invalid_argument("Unknown stream name: " + std::string(stream_name));
}

pcp::Json WriterLocations::to_json() const {
  return pcp::Json{
      {"events", events},
      {"typing", typing},
      {"to_device", to_device},
      {"account_data", account_data},
      {"receipts", receipts},
      {"presence", presence},
      {"push_rules", push_rules},
      {"device_lists", device_lists},
      {"thread_subscriptions", thread_subscriptions},
      {"quarantined_media_changes", quarantined_media_changes},
  };
}

// ============================================================================
// OutboundFederationRestrictedTo
// ============================================================================

bool OutboundFederationRestrictedTo::contains(
    std::string_view instance) const noexcept {
  if (!instances.has_value()) {
    return true;
  }
  return vector_contains(*instances, instance);
}

// ============================================================================
// WorkerConfig
// ============================================================================

WorkerConfig::WorkerConfig(RootConfig* root_config) : Config(root_config) {}

void WorkerConfig::reset() {
  worker_app = std::nullopt;
  worker_listeners.clear();
  worker_daemonize = false;
  worker_pid_file = std::nullopt;
  worker_log_config = std::nullopt;
  worker_replication_secret = std::nullopt;
  worker_name = std::nullopt;
  instance_name = std::string(MAIN_PROCESS_INSTANCE_NAME);
  worker_main_http_uri = std::nullopt;
  worker_manhole = std::nullopt;
  send_federation = true;
  federation_shard_config =
      ShardedWorkerHandlingConfig({std::string(MAIN_PROCESS_INSTANCE_NAME)});
  instance_map.clear();
  writers = WriterLocations{};
  events_shard_config = RoutableShardedWorkerHandlingConfig(
      {std::string(MAIN_PROCESS_INSTANCE_NAME)});
  start_pushers = true;
  pusher_shard_config =
      ShardedWorkerHandlingConfig({std::string(MAIN_PROCESS_INSTANCE_NAME)});
  run_background_tasks = true;
  should_notify_appservices = true;
  should_update_user_directory = true;
  outbound_federation_restricted_to = OutboundFederationRestrictedTo{};
}

void WorkerConfig::read_config(const YAML::Node& config,
                               const std::string& config_dir_path) {
  const bool allow_secrets =
      (root_ != nullptr) ? root_->allow_secrets_in_config : true;
  read_config(config, config_dir_path, allow_secrets);
}

void WorkerConfig::read_config(const YAML::Node& config,
                               const std::string& /*config_dir_path*/,
                               bool allow_secrets_in_config) {
  auto logger = pcp::logging::get_logger("synapse.config.workers");

  worker_app = yaml_get_optional_string(config, "worker_app");
  // Канонизация worker_app: главный процесс всегда имеет std::nullopt.
  if (worker_app.has_value() && *worker_app == "synapse.app.homeserver") {
    worker_app = std::nullopt;
  }

  worker_listeners.clear();
  if (yaml_has_key(config, "worker_listeners")) {
    const YAML::Node listeners_node = config["worker_listeners"];
    if (!yaml_is_null(listeners_node)) {
      if (!listeners_node.IsSequence()) {
        throw ConfigError("Expected a list", {"worker_listeners"});
      }
      worker_listeners.reserve(listeners_node.size());
      std::size_t idx = 0;
      for (const auto& listener_node : listeners_node) {
        worker_listeners.push_back(parse_worker_listener_def(idx, listener_node));
        ++idx;
      }
    }
  }

  worker_daemonize = yaml_has_key(config, "worker_daemonize") &&
                     yaml_is_truthy(config["worker_daemonize"]);
  worker_pid_file = yaml_get_optional_string(config, "worker_pid_file");

  worker_log_config = get_strict_optional_string(
      config, "worker_log_config", "worker_log_config must be a string");

  // Прямой TCP-порт репликации больше не поддерживается.
  if (yaml_has_key(config, "worker_replication_port")) {
    throw ConfigError(
        std::string(WORKER_DIRECT_TCP_ERROR), {"worker_replication_port"});
  }

  // Общий секрет аутентификации репликации (inline или из файла).
  const bool has_inline_secret = yaml_has_key(config, "worker_replication_secret");
  const YAML::Node inline_secret_node =
      has_inline_secret ? config["worker_replication_secret"] : YAML::Node();
  const bool inline_secret_truthy = has_inline_secret && yaml_is_truthy(inline_secret_node);

  if (inline_secret_truthy && !allow_secrets_in_config) {
    throw ConfigError(
        "Config options that expect an in-line secret as value are disabled",
        {"worker_replication_secret"});
  }

  const bool has_secret_path = yaml_has_key(config, "worker_replication_secret_path");
  const YAML::Node secret_path_node =
      has_secret_path ? config["worker_replication_secret_path"] : YAML::Node();
  if (has_secret_path && yaml_is_truthy(secret_path_node)) {
    if (inline_secret_truthy) {
      throw ConfigError(std::string(CONFLICTING_WORKER_REPLICATION_SECRET_OPTS_ERROR));
    }
    if (!yaml_is_string(secret_path_node)) {
      throw ConfigError(
          yaml_to_json(secret_path_node).dump() + " is not a string",
          {"worker_replication_secret_path"});
    }
    worker_replication_secret = strip_whitespace(
        read_file(secret_path_node, {"worker_replication_secret_path"}));
  } else {
    if (has_inline_secret && !yaml_is_null(inline_secret_node)) {
      if (!yaml_is_string(inline_secret_node)) {
        throw ConfigError(
            "Config option must be a string", {"worker_replication_secret"});
      }
      worker_replication_secret = inline_secret_node.Scalar();
    } else {
      worker_replication_secret = std::nullopt;
    }
  }

  // Имя воркера: по умолчанию worker_app, если ключ worker_name не задан.
  if (yaml_has_key(config, "worker_name")) {
    worker_name = yaml_get_optional_string(config, "worker_name");
  } else {
    worker_name = worker_app;
  }

  instance_name =
      (worker_name.has_value() && !worker_name->empty())
          ? *worker_name
          : std::string(MAIN_PROCESS_INSTANCE_NAME);

  worker_main_http_uri = yaml_get_optional_string(config, "worker_main_http_uri");
  if (worker_main_http_uri.has_value()) {
    logger->warning(
        "The config option worker_main_http_uri is unused since Synapse 1.73. "
        "It can be safely removed from your configuration.");
  }

  // Поддержка worker_manhole (используется флагом --manhole).
  worker_manhole = std::nullopt;
  if (yaml_has_key(config, "worker_manhole")) {
    const YAML::Node manhole_node = config["worker_manhole"];
    if (!yaml_is_null(manhole_node)) {
      auto port = try_parse_strict_int(manhole_node);
      if (!port.has_value()) {
        throw ConfigError("Config option 'worker_manhole' must be an integer",
                          {"worker_manhole"});
      }
      worker_manhole = *port;
      if (*port != 0) {
        worker_listeners.push_back(WorkerTcpListenerConfig{
            .port = *port,
            .bind_addresses = {"127.0.0.1"},
            .type = "manhole",
            .tls = false,
            .http_options = std::nullopt,
        });
      }
    }
  }

  // Шардирование отправки федерации.
  const std::vector<std::string> federation_sender_instances =
      worker_names_performing_this_duty(
          config,
          "send_federation",
          "synapse.app.federation_sender",
          "federation_sender_instances");
  send_federation = vector_contains(federation_sender_instances, instance_name);
  federation_shard_config = ShardedWorkerHandlingConfig(federation_sender_instances);

  // Карта расположений инстансов HTTP-репликации (instance_map).
  YAML::Node raw_instance_map(YAML::NodeType::Map);
  if (yaml_has_key(config, "instance_map")) {
    const YAML::Node imap_node = config["instance_map"];
    if (!yaml_is_null(imap_node)) {
      if (!imap_node.IsMap()) {
        throw ConfigError("Expected a mapping", {"instance_map"});
      }
      for (const auto& kv : imap_node) {
        if (!kv.first.IsScalar()) {
          throw ConfigError("Mapping keys must be strings", {"instance_map"});
        }
        raw_instance_map[kv.first.Scalar()] = YAML::Clone(kv.second);
      }
    }
  }

  if (instance_name != MAIN_PROCESS_INSTANCE_NAME) {
    // Проверяем устаревшие параметры подключения воркера к главному процессу.
    if (yaml_has_key(config, "worker_replication_host") &&
        yaml_is_truthy(config["worker_replication_host"])) {
      throw ConfigError(format_two_args(
          WORKER_REPLICATION_SETTING_DEPRECATED_MESSAGE,
          "worker_replication_host",
          yaml_node_display(config["worker_replication_host"])));
    }

    if (yaml_has_key(config, "worker_replication_http_port") &&
        yaml_is_truthy(config["worker_replication_http_port"])) {
      throw ConfigError(format_two_args(
          WORKER_REPLICATION_SETTING_DEPRECATED_MESSAGE,
          "worker_replication_http_port",
          yaml_node_display(config["worker_replication_http_port"])));
    }

    if (yaml_has_key(config, "worker_replication_http_tls") &&
        yaml_is_truthy(config["worker_replication_http_tls"])) {
      throw ConfigError(format_two_args(
          WORKER_REPLICATION_SETTING_DEPRECATED_MESSAGE,
          "worker_replication_http_tls",
          yaml_node_display(config["worker_replication_http_tls"])));
    }

    // Принимаем ключ 'main' в YAML instance_map и переносим его в 'master'.
    const std::string main_map_key(MAIN_PROCESS_INSTANCE_MAP_NAME);
    if (yaml_has_key(raw_instance_map, main_map_key)) {
      raw_instance_map[std::string(MAIN_PROCESS_INSTANCE_NAME)] =
          YAML::Clone(raw_instance_map[main_map_key]);
      raw_instance_map.remove(main_map_key);
    } else {
      throw ConfigError(format_two_args(
          MISSING_MAIN_PROCESS_INSTANCE_MAP_DATA,
          MAIN_PROCESS_INSTANCE_MAP_NAME));
    }
  }

  instance_map = parse_and_validate_mapping(
      raw_instance_map,
      [](const YAML::Node& item, const std::vector<std::string>& path) {
        return InstanceLocationConfig::parse(item, path);
      },
      {"instance_map"});

  // Разбор и валидация stream_writers.
  writers = yaml_has_key(config, "stream_writers")
                ? WriterLocations::parse(config["stream_writers"])
                : WriterLocations{};

  // Все настроенные писатели (кроме master) должны присутствовать в instance_map.
  for (const std::string_view stream : WriterLocations::STREAM_NAMES) {
    const auto& instances = writers.writers_for_stream(stream);
    for (const auto& instance : instances) {
      if (instance != MAIN_PROCESS_INSTANCE_NAME &&
          !instance_map.contains(instance)) {
        throw ConfigError(
            "Instance '" + instance + "' is configured to write " +
            std::string(stream) +
            " but does not appear in `instance_map` config.");
      }
    }
  }

  // Проверка ограничений кратности писателей для каждого потока.
  if (writers.typing.size() != 1) {
    throw ConfigError(
        "Must only specify one instance to handle `typing` messages.");
  }
  if (writers.to_device.size() != 1) {
    throw ConfigError(
        "Must only specify one instance to handle `to_device` messages.");
  }
  if (writers.account_data.size() != 1) {
    throw ConfigError(
        "Must only specify one instance to handle `account_data` messages.");
  }
  if (writers.receipts.empty()) {
    throw ConfigError(
        "Must specify at least one instance to handle `receipts` messages.");
  }
  if (writers.events.empty()) {
    throw ConfigError(
        "Must specify at least one instance to handle `events`.");
  }
  if (writers.presence.size() != 1) {
    throw ConfigError(
        "Must only specify one instance to handle `presence` messages.");
  }
  if (writers.push_rules.size() != 1) {
    throw ConfigError(
        "Must only specify one instance to handle `push` messages.");
  }
  if (writers.device_lists.empty()) {
    throw ConfigError(
        "Must specify at least one instance to handle `device_lists` messages.");
  }
  if (writers.thread_subscriptions.empty()) {
    throw ConfigError(
        "Must specify at least one instance to handle `thread_subscriptions` messages.");
  }
  if (writers.quarantined_media_changes.empty()) {
    throw ConfigError(
        "Must specify at least one instance to handle `quarantined_media_changes` messages.");
  }

  events_shard_config = RoutableShardedWorkerHandlingConfig(writers.events);

  // Шардирование пушеров (pushers).
  const std::vector<std::string> pusher_instances =
      worker_names_performing_this_duty(
          config,
          "start_pushers",
          "synapse.app.pusher",
          "pusher_instances");
  start_pushers = vector_contains(pusher_instances, instance_name);
  pusher_shard_config = ShardedWorkerHandlingConfig(pusher_instances);

  // Определение инстанса для выполнения фоновых задач.
  const auto bg_opt = yaml_get_optional_string(config, "run_background_tasks_on");
  const std::string background_tasks_instance =
      (bg_opt.has_value() && !bg_opt->empty())
          ? *bg_opt
          : std::string(MAIN_PROCESS_INSTANCE_NAME);

  run_background_tasks =
      (!worker_name.has_value() &&
       background_tasks_instance == MAIN_PROCESS_INSTANCE_NAME) ||
      (worker_name.has_value() && *worker_name == background_tasks_instance);

  should_notify_appservices = should_this_worker_perform_duty(
      config,
      "notify_appservices",
      "synapse.app.appservice",
      "notify_appservices_from_worker");

  should_update_user_directory = should_this_worker_perform_duty(
      config,
      "update_user_directory",
      "synapse.app.user_dir",
      "update_user_directory_from_worker");

  // Ограничение исходящей федерации определённым набором инстансов.
  outbound_federation_restricted_to = OutboundFederationRestrictedTo{};
  if (yaml_has_key(config, "outbound_federation_restricted_to")) {
    const YAML::Node restricted_node = config["outbound_federation_restricted_to"];
    if (!yaml_is_null(restricted_node)) {
      if (!restricted_node.IsSequence()) {
        throw ConfigError(
            "Expected a list of strings", {"outbound_federation_restricted_to"});
      }
      std::vector<std::string> restricted_list;
      restricted_list.reserve(restricted_node.size());
      std::size_t idx = 0;
      for (const auto& elem : restricted_node) {
        if (!yaml_is_string(elem)) {
          throw ConfigError(
              "Expected a string instance name",
              {"outbound_federation_restricted_to",
               "<item " + std::to_string(idx) + ">"});
        }
        restricted_list.push_back(elem.Scalar());
        ++idx;
      }

      outbound_federation_restricted_to.instances = restricted_list;

      if (!restricted_list.empty()) {
        if (!worker_replication_secret.has_value() ||
            worker_replication_secret->empty()) {
          throw ConfigError(
              "`worker_replication_secret` must be configured when using "
              "`outbound_federation_restricted_to`.");
        }
        for (const auto& inst : restricted_list) {
          const auto it = instance_map.find(inst);
          if (it == instance_map.end()) {
            throw ConfigError(
                "Instance '" + inst +
                "' is configured in 'outbound_federation_restricted_to' but "
                "does not appear in `instance_map` config.");
          }
          outbound_federation_restricted_to.locations.push_back(it->second);
        }
      }
    }
  }
}

bool WorkerConfig::should_this_worker_perform_duty(
    const YAML::Node& config,
    std::string_view legacy_master_option_name,
    std::string_view legacy_worker_app_name,
    std::string_view new_option_name) const {
  auto logger = pcp::logging::get_logger("synapse.config.workers");

  std::optional<bool> new_option_should_run_here;
  if (yaml_has_key(config, new_option_name)) {
    const auto designated_opt = yaml_get_optional_string(config, new_option_name);
    const std::string designated_worker =
        (designated_opt.has_value() && !designated_opt->empty())
            ? *designated_opt
            : std::string(MAIN_PROCESS_INSTANCE_NAME);

    new_option_should_run_here =
        (designated_worker == MAIN_PROCESS_INSTANCE_NAME && !worker_name.has_value()) ||
        (worker_name.has_value() && designated_worker == *worker_name);
  }

  std::optional<bool> legacy_option_should_run_here;
  if (yaml_has_key(config, legacy_master_option_name)) {
    const bool run_on_master =
        yaml_is_truthy(config[std::string(legacy_master_option_name)]);

    legacy_option_should_run_here =
        (!worker_name.has_value() && run_on_master) ||
        (worker_app.has_value() && *worker_app == legacy_worker_app_name &&
         !run_on_master);

    logger->warning(format_two_args(
        DEPRECATED_WORKER_DUTY_OPTION_USED,
        legacy_master_option_name,
        new_option_name));
  }

  const bool legacy_master_enabled =
      yaml_has_key(config, legacy_master_option_name)
          ? yaml_is_truthy(config[std::string(legacy_master_option_name)])
          : true;

  if (worker_app.has_value() && *worker_app == legacy_worker_app_name &&
      legacy_master_enabled) {
    throw ConfigError(
        "Cannot use deprecated worker app type '" +
        std::string(legacy_worker_app_name) +
        "' whilst deprecated option '" +
        std::string(legacy_master_option_name) +
        "' is not set to false.\n"
        "Consider setting `worker_app: synapse.app.generic_worker` and using the '" +
        std::string(new_option_name) +
        "' option instead.\n"
        "The '" +
        std::string(new_option_name) + "' option replaces '" +
        std::string(legacy_master_option_name) + "'.");
  }

  if (!new_option_should_run_here.has_value() &&
      !legacy_option_should_run_here.has_value()) {
    return !worker_name.has_value();
  }

  if (new_option_should_run_here.has_value() &&
      legacy_option_should_run_here.has_value()) {
    if (*new_option_should_run_here != *legacy_option_should_run_here) {
      const std::string update_worker_type =
          (worker_app.has_value() && *worker_app == legacy_worker_app_name)
              ? " and set worker_app: synapse.app.generic_worker"
              : "";
      throw ConfigError(
          "Conflicting configuration options: " +
          std::string(legacy_master_option_name) + " (legacy), " +
          std::string(new_option_name) + " (new).\nSuggestion: remove " +
          std::string(legacy_master_option_name) + update_worker_type + ".\n");
    }
  }

  return new_option_should_run_here.value_or(false) ||
         legacy_option_should_run_here.value_or(false);
}

std::vector<std::string> WorkerConfig::worker_names_performing_this_duty(
    const YAML::Node& config,
    std::string_view legacy_option_name,
    std::string_view legacy_app_name,
    std::string_view modern_instance_list_name) const {
  const bool legacy_option =
      yaml_has_key(config, legacy_option_name)
          ? yaml_is_truthy(config[std::string(legacy_option_name)])
          : true;

  const bool has_modern_list =
      yaml_has_key(config, modern_instance_list_name) &&
      !yaml_is_null(config[std::string(modern_instance_list_name)]);

  if (!has_modern_list) {
    std::vector<std::string> worker_instances;
    if (legacy_option) {
      worker_instances.emplace_back(MAIN_PROCESS_INSTANCE_NAME);
    }

    if (worker_app.has_value() && *worker_app == legacy_app_name) {
      if (legacy_option) {
        throw ConfigError(
            "The '" + std::string(legacy_option_name) +
            "' config option must be disabled in the main synapse process "
            "before they can be run in a separate worker.\n"
            "Please add `" +
            std::string(legacy_option_name) + ": false` to the main config.\n");
      }
      worker_instances = {worker_name.value_or(instance_name)};
    }
    return worker_instances;
  }

  return yaml_get_string_list(config, modern_instance_list_name);
}

void WorkerConfig::read_arguments(const ConfigCliArgs& args) {
  if (args.extra_flags.contains("-D") || args.extra_flags.contains("--daemonize")) {
    worker_daemonize = true;
  } else if (const auto it = args.extra_args.find("--daemonize");
             it != args.extra_args.end()) {
    worker_daemonize = (it->second == "true" || it->second == "1" || it->second == "yes");
  }

  if (const auto it = args.extra_args.find("--worker-manhole");
      it != args.extra_args.end()) {
    if (const auto port = parse_cli_int(it->second); port.has_value()) {
      worker_manhole = *port;
    } else {
      throw ConfigError("Invalid integer for --worker-manhole: '" + it->second + "'");
    }
  } else if (const auto it_m = args.extra_args.find("--manhole");
             it_m != args.extra_args.end()) {
    if (const auto port = parse_cli_int(it_m->second); port.has_value()) {
      worker_manhole = *port;
    } else {
      throw ConfigError("Invalid integer for --manhole: '" + it_m->second + "'");
    }
  }
}

// ============================================================================
// Свободные вспомогательные функции
// ============================================================================

WorkerConfig parse_worker_config(const YAML::Node& config,
                                 const std::string& config_dir_path,
                                 bool allow_secrets_in_config,
                                 RootConfig* root_config) {
  WorkerConfig cfg(root_config);
  cfg.read_config(config, config_dir_path, allow_secrets_in_config);
  return cfg;
}

bool should_notify_appservices(const WorkerConfig& config) noexcept {
  return config.should_notify_appservices;
}

bool should_update_user_directory(const WorkerConfig& config) noexcept {
  return config.should_update_user_directory;
}

bool should_run_bg_updates(const WorkerConfig& config) noexcept {
  return config.run_background_tasks;
}

}  // namespace pcp::config
