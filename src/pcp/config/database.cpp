#include "pcp/config/database.hpp"

#include "pcp/logging/logger.hpp"

#include <filesystem>
#include <limits>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::config {

namespace {

// Экранирует значение параметра для строки подключения libpq conninfo.
std::string escape_libpq_value(std::string_view value) {
  std::string out;
  out.reserve(value.size() + 2);
  out.push_back('\'');
  for (const char ch : value) {
    if (ch == '\\' || ch == '\'') {
      out.push_back('\\');
    }
    out.push_back(ch);
  }
  out.push_back('\'');
  return out;
}

std::optional<int> extract_positive_int_arg(
    const pcp::Json& args,
    std::string_view key,
    const std::string& db_label) {
  const std::string key_str(key);
  if (!args.contains(key_str) || args[key_str].is_null()) {
    return std::nullopt;
  }
  const auto& val = args[key_str];
  if (val.is_boolean() || (!val.is_number_integer() && !val.is_number_unsigned())) {
    throw ConfigError(
        "Database option '" + key_str + "' must be an integer",
        {"database", db_label, "args", key_str});
  }
  const std::int64_t num = val.get<std::int64_t>();
  if (num < 1 || num > std::numeric_limits<int>::max()) {
    throw ConfigError(
        "Database option '" + key_str + "' must be a positive integer",
        {"database", db_label, "args", key_str});
  }
  return static_cast<int>(num);
}

}  // namespace

// ============================================================================
// DatabaseConnectionConfig
// ============================================================================

DatabaseConnectionConfig::DatabaseConnectionConfig(
    std::string name_in,
    const YAML::Node& db_config_node)
    : name(std::move(name_in)) {
  if (!db_config_node.IsDefined() || !db_config_node.IsMap()) {
    throw ConfigError(
        "Database configuration for '" + name + "' must be a mapping",
        {"database", name});
  }
  init_from_json(yaml_to_json(db_config_node));
}

DatabaseConnectionConfig::DatabaseConnectionConfig(
    std::string name_in,
    pcp::Json db_config_json)
    : name(std::move(name_in)) {
  if (!db_config_json.is_object()) {
    throw ConfigError(
        "Database configuration for '" + name + "' must be a mapping",
        {"database", name});
  }
  init_from_json(std::move(db_config_json));
}

void DatabaseConnectionConfig::init_from_json(pcp::Json db_config) {
  std::string db_engine = "sqlite3";
  if (db_config.contains("name") && !db_config["name"].is_null()) {
    if (!db_config["name"].is_string()) {
      throw ConfigError(
          "Database 'name' must be a string",
          {"database", name, "name"});
    }
    db_engine = db_config["name"].get<std::string>();
  } else {
    db_config["name"] = db_engine;
  }

  if (db_engine != "sqlite3" && db_engine != "psycopg2" && db_engine != "postgresql") {
    throw ConfigError("Unsupported database type '" + db_engine + "'");
  }
  engine = db_engine;

  // Убеждаемся, что секция args является объектом JSON.
  if (!db_config.contains("args") || db_config["args"].is_null()) {
    db_config["args"] = pcp::Json::object();
  } else if (!db_config["args"].is_object()) {
    throw ConfigError(
        "Database 'args' must be a mapping",
        {"database", name, "args"});
  }

  auto& args = db_config["args"];

  if (is_sqlite()) {
    // Для sqlite3 принудительно выставляем однопоточный пул и check_same_thread=false.
    args["cp_min"] = 1;
    args["cp_max"] = 1;
    args["check_same_thread"] = false;
    cp_min = 1;
    cp_max = 1;
    check_same_thread = false;
    allow_unsafe_locale = false;
    idle_in_transaction_session_timeout.reset();
  } else {
    // Параметры пула и проверки локали для PostgreSQL (psycopg2 / postgresql).
    cp_min = extract_positive_int_arg(args, "cp_min", name).value_or(DEFAULT_PG_CP_MIN);
    cp_max = extract_positive_int_arg(args, "cp_max", name).value_or(DEFAULT_PG_CP_MAX);
    if (cp_min > cp_max) {
      throw ConfigError(
          "Database 'cp_min' (" + std::to_string(cp_min) +
              ") cannot exceed 'cp_max' (" + std::to_string(cp_max) + ")",
          {"database", name, "args"});
    }
    check_same_thread = false;

    if (db_config.contains("allow_unsafe_locale") &&
        !db_config["allow_unsafe_locale"].is_null()) {
      if (!db_config["allow_unsafe_locale"].is_boolean()) {
        throw ConfigError(
            "'allow_unsafe_locale' must be a boolean",
            {"database", name, "allow_unsafe_locale"});
      }
      allow_unsafe_locale = db_config["allow_unsafe_locale"].get<bool>();
    } else {
      allow_unsafe_locale = false;
    }

    if (!db_config.contains("idle_in_transaction_session_timeout")) {
      idle_in_transaction_session_timeout =
          DEFAULT_IDLE_IN_TRANSACTION_SESSION_TIMEOUT_MS;
    } else if (db_config["idle_in_transaction_session_timeout"].is_null()) {
      idle_in_transaction_session_timeout.reset();
    } else {
      idle_in_transaction_session_timeout =
          parse_duration_json(db_config["idle_in_transaction_session_timeout"]);
    }
  }

  // Разбираем список data_stores (по умолчанию ["main", "state"]).
  std::vector<std::string> parsed_stores;
  if (!db_config.contains("data_stores") || db_config["data_stores"].is_null()) {
    parsed_stores = {"main", "state"};
  } else {
    const auto& ds = db_config["data_stores"];
    if (!ds.is_array()) {
      throw ConfigError(
          "'data_stores' must be a list of strings",
          {"database", name, "data_stores"});
    }
    parsed_stores.reserve(ds.size());
    for (const auto& item : ds) {
      if (!item.is_string()) {
        throw ConfigError(
            "'data_stores' entries must be strings",
            {"database", name, "data_stores"});
      }
      parsed_stores.push_back(item.get<std::string>());
    }
  }

  // Извлекаем типовые строковые/числовые аргументы подключения.
  auto read_opt_str = [&](std::string_view key) -> std::optional<std::string> {
    const std::string k(key);
    if (args.contains(k) && args[k].is_string()) {
      return args[k].get<std::string>();
    }
    return std::nullopt;
  };

  database = read_opt_str("database");
  if (!database.has_value()) {
    database = read_opt_str("dbname");
  }
  user = read_opt_str("user");
  password = read_opt_str("password");
  host = read_opt_str("host");
  sslmode = read_opt_str("sslmode");

  port.reset();
  if (args.contains("port") && !args["port"].is_null()) {
    if (args["port"].is_number_integer() || args["port"].is_number_unsigned()) {
      const auto p = args["port"].get<std::int64_t>();
      if (p >= 1 && p <= 65535) {
        port = static_cast<int>(p);
      }
    }
  }

  config = std::move(db_config);
  databases = parsed_stores;
  data_stores = std::move(parsed_stores);
}

std::optional<std::string> DatabaseConnectionConfig::database_path() const {
  if (config.is_object() && config.contains("args") && config["args"].is_object()) {
    const auto& args = config["args"];
    if (args.contains("database") && args["database"].is_string()) {
      return args["database"].get<std::string>();
    }
    if (args.contains("dbname") && args["dbname"].is_string()) {
      return args["dbname"].get<std::string>();
    }
  }
  return database;
}

std::string DatabaseConnectionConfig::get_arg_string(
    std::string_view key,
    std::string_view default_val) const {
  if (config.is_object() && config.contains("args") && config["args"].is_object()) {
    const std::string k(key);
    const auto& args = config["args"];
    if (args.contains(k) && !args[k].is_null()) {
      if (args[k].is_string()) {
        return args[k].get<std::string>();
      }
      return args[k].dump();
    }
  }
  return std::string(default_val);
}

std::optional<std::int64_t> DatabaseConnectionConfig::get_arg_int(
    std::string_view key) const {
  if (config.is_object() && config.contains("args") && config["args"].is_object()) {
    const std::string k(key);
    const auto& args = config["args"];
    if (args.contains(k) && !args[k].is_null() && !args[k].is_boolean() &&
        (args[k].is_number_integer() || args[k].is_number_unsigned())) {
      return args[k].get<std::int64_t>();
    }
  }
  return std::nullopt;
}

std::string DatabaseConnectionConfig::build_postgres_conninfo() const {
  if (!config.is_object() || !config.contains("args") || !config["args"].is_object()) {
    return {};
  }
  const auto& args = config["args"];
  std::ostringstream oss;
  bool first = true;

  auto append_kv = [&](std::string_view pg_key, std::string_view val) {
    if (!first) {
      oss << ' ';
    }
    first = false;
    oss << pg_key << '=' << escape_libpq_value(val);
  };

  for (auto it = args.begin(); it != args.end(); ++it) {
    const std::string& key = it.key();
    // Параметры пула Twisted/Synapse не передаются в libpq.
    if (key == "cp_min" || key == "cp_max" || key == "cp_reconnect" ||
        key == "cp_openfun" || key == "cp_noisy" || key == "check_same_thread") {
      continue;
    }
    if (it.value().is_null()) {
      continue;
    }
    const std::string_view pg_key = (key == "database") ? std::string_view("dbname") : std::string_view(key);
    if (it.value().is_string()) {
      append_kv(pg_key, it.value().get_ref<const std::string&>());
    } else if (it.value().is_boolean()) {
      append_kv(pg_key, it.value().get<bool>() ? "true" : "false");
    } else if (it.value().is_number_integer() || it.value().is_number_unsigned()) {
      append_kv(pg_key, std::to_string(it.value().get<std::int64_t>()));
    } else if (it.value().is_number_float()) {
      append_kv(pg_key, it.value().dump());
    }
  }

  return oss.str();
}

// ============================================================================
// DatabaseConfig
// ============================================================================

DatabaseConfig::DatabaseConfig(RootConfig* root_config)
    : Config(root_config) {}

void DatabaseConfig::reset() {
  databases.clear();
}

void DatabaseConfig::read_config(const YAML::Node& config,
                                 const std::string& /*config_dir_path*/) {
  auto log = pcp::logging::get_logger("pcp.config.database");

  if (!config.IsDefined() || !config.IsMap()) {
    throw ConfigError("Configuration must be a YAML mapping");
  }

  databases.clear();

  const bool has_multi =
      yaml_has_key(config, "databases") && !yaml_is_null(config["databases"]) &&
      (!config["databases"].IsMap() || config["databases"].size() > 0);
  const bool has_single =
      yaml_has_key(config, "database") && !yaml_is_null(config["database"]) &&
      (!config["database"].IsMap() || config["database"].size() > 0);
  const auto database_path = yaml_get_optional_string(config, "database_path");
  const bool has_db_path = database_path.has_value() && !database_path->empty();

  if (has_multi && has_single) {
    throw ConfigError("Can't specify both 'database' and 'databases' in config");
  }

  if (has_multi) {
    if (has_db_path) {
      throw ConfigError("Can't specify 'database_path' with 'databases'");
    }
    const YAML::Node multi_node = config["databases"];
    if (!multi_node.IsMap()) {
      throw ConfigError("'databases' must be a mapping", {"databases"});
    }
    databases.reserve(multi_node.size());
    for (const auto& kv : multi_node) {
      if (!kv.first.IsScalar()) {
        throw ConfigError("Database labels must be strings", {"databases"});
      }
      databases.emplace_back(kv.first.Scalar(), kv.second);
    }
  }

  if (has_single) {
    const YAML::Node single_node = config["database"];
    if (!single_node.IsMap()) {
      throw ConfigError("'database' must be a mapping", {"database"});
    }
    databases.emplace_back("master", single_node);
  }

  if (has_db_path) {
    if (!databases.empty() && !databases[0].is_sqlite()) {
      log->warning(std::string(NON_SQLITE_DATABASE_PATH_WARNING));
      return;
    }

    pcp::Json sqlite_cfg{
        {"name", "sqlite3"},
        {"args", pcp::Json::object()},
    };
    databases.clear();
    databases.emplace_back("master", std::move(sqlite_cfg));
    set_databasepath(*database_path);
  }
}

std::string DatabaseConfig::generate_config_section(
    const std::string& data_dir_path,
    const std::string& /*server_name*/) const {
  const std::string db_path =
      data_dir_path.empty()
          ? "homeserver.db"
          : (std::filesystem::path(data_dir_path) / "homeserver.db").string();

  std::ostringstream oss;
  oss << "database:\n"
      << "  name: sqlite3\n"
      << "  args:\n"
      << "    database: " << db_path << "\n";
  return oss.str();
}

void DatabaseConfig::read_arguments(const ConfigCliArgs& args) {
  auto log = pcp::logging::get_logger("pcp.config.database");

  std::optional<std::string> cli_db_path;
  if (auto it = args.extra_args.find("--database-path"); it != args.extra_args.end()) {
    cli_db_path = it->second;
  } else if (auto it_short = args.extra_args.find("-d"); it_short != args.extra_args.end()) {
    cli_db_path = it_short->second;
  }

  if (!cli_db_path.has_value()) {
    if (databases.empty()) {
      throw ConfigError("No database config provided");
    }
    return;
  }

  if (databases.empty()) {
    pcp::Json sqlite_cfg{
        {"name", "sqlite3"},
        {"args", pcp::Json::object()},
    };
    databases.emplace_back("master", std::move(sqlite_cfg));
    set_databasepath(*cli_db_path);
    return;
  }

  DatabaseConnectionConfig& single = get_single_database();
  if (single.is_sqlite()) {
    set_databasepath(*cli_db_path);
  } else {
    log->warning(std::string(NON_SQLITE_DATABASE_PATH_WARNING));
  }
}

void DatabaseConfig::set_databasepath(const std::string& database_path) {
  if (databases.empty()) {
    throw ConfigError("No database config provided");
  }
  const std::string resolved =
      (database_path == ":memory:") ? database_path : abspath(database_path);
  if (!databases[0].config.is_object()) {
    databases[0].config = pcp::Json::object();
  }
  if (!databases[0].config.contains("args") || !databases[0].config["args"].is_object()) {
    databases[0].config["args"] = pcp::Json::object();
  }
  databases[0].config["args"]["database"] = resolved;
  databases[0].database = resolved;
}

DatabaseConnectionConfig& DatabaseConfig::get_single_database() {
  if (databases.empty()) {
    throw ConfigError("No database config provided");
  }
  if (databases.size() > 1) {
    throw ConfigError("More than one database exists");
  }
  return databases[0];
}

const DatabaseConnectionConfig& DatabaseConfig::get_single_database() const {
  if (databases.empty()) {
    throw ConfigError("No database config provided");
  }
  if (databases.size() > 1) {
    throw ConfigError("More than one database exists");
  }
  return databases[0];
}

}  // namespace pcp::config
