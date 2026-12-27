// Главная CLI-точка входа PCP Server (C++23 трансляция Matrix Synapse v1.167.1).
//
// Поддерживаемые режимы запуска и флаги:
//   --config / -c / --config-path <file> : запуск главного процесса homeserver
//   --generate-config                    : генерация homeserver.yaml и ключей
//   --generate-keys                      : генерация недостающих/новых ключей подписи
//   --worker                             : запуск универсального воркера (generic_worker)
//   --admin-cmd                          : выполнение одноразовых админ-команд (export-data)
//   --register-user                      : регистрация пользователя через Admin API
//   --hash-password                      : вычисление bcrypt-хеша пароля
//   --export-signing-key                 : экспорт публичных ключей подписи
//   --update-database                    : миграция схемы и фоновые обновления БД
//   --port-db                            : перенос базы данных из SQLite в PostgreSQL
//   --review-signups                     : просмотр недавно зарегистрированных пользователей
//   -v / --version                       : вывод версии PCP Server / Matrix Synapse
//   -h / --help                          : справка по использованию

#include "pcp/pch.hpp"

#include "pcp/app/admin_cmd.hpp"
#include "pcp/app/generic_worker.hpp"
#include "pcp/app/homeserver.hpp"
#include "pcp/config/base.hpp"
#include "pcp/config/database.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/scripts/export_signing_key.hpp"
#include "pcp/scripts/generate_config.hpp"
#include "pcp/scripts/generate_signing_key.hpp"
#include "pcp/scripts/hash_password.hpp"
#include "pcp/scripts/register_new_matrix_user.hpp"
#include "pcp/server.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/databases/databases.hpp"
#include "pcp/storage/prepare_database.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/version.hpp"

#include <yaml-cpp/yaml.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace {

void print_help(std::ostream& out) {
  out << "PCP Server " << pcp::PCP_VERSION << " (Matrix Synapse "
      << pcp::SYNAPSE_VERSION << ")\n\n"
      << "Usage:\n"
      << "  pcp-server -c <homeserver.yaml> [homeserver options...]\n"
      << "  pcp-server --config <homeserver.yaml> [homeserver options...]\n"
      << "  pcp-server --generate-config -H <server_name> -c <homeserver.yaml> "
         "--report-stats=<yes|no>\n"
      << "  pcp-server --generate-keys [-c <homeserver.yaml> | -o <keyfile>]\n"
      << "  pcp-server --worker -c <homeserver.yaml> -c <worker.yaml>\n"
      << "  pcp-server --admin-cmd -c <homeserver.yaml> export-data <user_id> "
         "[--output-directory <dir>]\n"
      << "  pcp-server --register-user [register_new_matrix_user options...]\n"
      << "  pcp-server --hash-password [hash_password options...]\n"
      << "  pcp-server --export-signing-key [export_signing_key options...]\n"
      << "  pcp-server --update-database --database-config <file> "
         "[--run-background-updates] [-v]\n"
      << "  pcp-server --port-db --sqlite-database <file> "
         "--postgres-config <file> [--batch-size N] [-v]\n"
      << "  pcp-server --review-signups -c <homeserver.yaml> "
         "[-s <duration>] [-e] [-u] [-a]\n"
      << "  pcp-server -v | --version\n"
      << "  pcp-server -h | --help\n";
}

void print_version(std::ostream& out) {
  out << "pcp-server " << pcp::PCP_VERSION << " (Matrix Synapse "
      << pcp::SYNAPSE_VERSION << "; " << pcp::get_version_string() << ")\n";
}

// Нормализует псевдоним `--config` в стандартный флаг Synapse `-c`.
std::vector<std::string> normalize_config_flags(
    const std::vector<std::string>& args) {
  std::vector<std::string> out;
  out.reserve(args.size());
  for (std::size_t i = 0; i < args.size(); ++i) {
    const std::string& arg = args[i];
    if (arg == "--config") {
      out.emplace_back("-c");
    } else if (arg.rfind("--config=", 0) == 0) {
      out.emplace_back("-c");
      out.push_back(arg.substr(std::strlen("--config=")));
    } else {
      out.push_back(arg);
    }
  }
  return out;
}

bool has_any_flag(const std::vector<std::string>& args,
                  std::initializer_list<std::string_view> flags) {
  for (const auto& arg : args) {
    for (const auto flag : flags) {
      if (arg == flag) {
        return true;
      }
      if (flag.size() > 2 && flag.starts_with("--") &&
          arg.size() > flag.size() && arg.compare(0, flag.size(), flag) == 0 &&
          arg[flag.size()] == '=') {
        return true;
      }
    }
  }
  return false;
}

std::vector<std::string> strip_flag(const std::vector<std::string>& args,
                                    std::string_view flag_to_strip) {
  std::vector<std::string> out;
  out.reserve(args.size());
  bool stripped = false;
  for (const auto& arg : args) {
    if (!stripped && arg == flag_to_strip) {
      stripped = true;
      continue;
    }
    out.push_back(arg);
  }
  return out;
}

// ============================================================================
// --update-database (перевод synapse/_scripts/update_synapse_database.py)
// ============================================================================

int run_update_database_cli(const std::vector<std::string>& args,
                            std::ostream& out,
                            std::ostream& err) {
  bool verbose = false;
  bool run_bg_updates = false;
  std::string database_config_path;

  for (std::size_t i = 0; i < args.size(); ++i) {
    const std::string& arg = args[i];
    if (arg == "-h" || arg == "--help") {
      out << "Usage: pcp-server --update-database --database-config <file> "
             "[--run-background-updates] [-v]\n";
      return 0;
    }
    if (arg == "-v" || arg == "--verbose") {
      verbose = true;
    } else if (arg == "--run-background-updates") {
      run_bg_updates = true;
    } else if (arg == "--database-config" || arg == "-c" ||
               arg == "--config" || arg == "--config-path") {
      if (i + 1 >= args.size()) {
        err << "Missing file path for " << arg << "\n";
        return 2;
      }
      database_config_path = args[++i];
    } else if (arg.rfind("--database-config=", 0) == 0) {
      database_config_path = arg.substr(std::strlen("--database-config="));
    } else if (arg.rfind("--config-path=", 0) == 0) {
      database_config_path = arg.substr(std::strlen("--config-path="));
    } else if (arg.rfind("--config=", 0) == 0) {
      database_config_path = arg.substr(std::strlen("--config="));
    } else {
      err << "Unrecognized option for --update-database: " << arg << "\n";
      return 2;
    }
  }

  if (database_config_path.empty()) {
    err << "--update-database requires --database-config <file>\n";
    return 2;
  }

  auto log = pcp::logging::get_logger("update_database");
  log->set_level(verbose ? pcp::logging::LogLevel::DEBUG
                         : pcp::logging::LogLevel::INFO);

  try {
    const YAML::Node hs_yaml = YAML::LoadFile(database_config_path);
    auto cfg = std::make_shared<pcp::config::HomeServerConfig>();
    cfg->parse_config_dict(hs_yaml, "", "");

    pcp::HomeServer hs(cfg);
    hs.setup();

    // Инициализируем контроллеры хранилища для регистрации всех обработчиков
    // фоновых обновлений БД.
    (void)hs.get_storage_controllers();

    if (run_bg_updates) {
      if (auto datastores = hs.get_datastores()) {
        if (datastores->main_updates) {
          datastores->main_updates->run_background_updates(/*sleep=*/false);
        }
        if (datastores->state_updates &&
            datastores->state_updates != datastores->main_updates) {
          datastores->state_updates->run_background_updates(/*sleep=*/false);
        }
        for (const auto& [name, updater] : datastores->database_updaters) {
          (void)name;
          if (updater && updater != datastores->main_updates &&
              updater != datastores->state_updates) {
            updater->run_background_updates(/*sleep=*/false);
          }
        }
      }
    }

    hs.shutdown();
    return 0;
  } catch (const std::exception& e) {
    err << "Failed to update database: " << e.what() << "\n";
    return 1;
  }
}

// ============================================================================
// --port-db (перевод synapse/_scripts/synapse_port_db.py: SQLite -> PostgreSQL)
// ============================================================================

// Список логических столбцов (SQLite хранит их как 0/1, PostgreSQL — как BOOLEAN).
const std::unordered_map<std::string, std::unordered_set<std::string>>&
port_db_boolean_columns() {
  static const std::unordered_map<std::string, std::unordered_set<std::string>>
      kBoolCols = {
          {"access_tokens", {"used"}},
          {"account_validity", {"email_sent"}},
          {"delayed_events", {"is_processed"}},
          {"device_lists_changes_in_room", {"converted_to_destinations"}},
          {"device_lists_outbound_pokes", {"sent"}},
          {"devices", {"hidden"}},
          {"e2e_fallback_keys_json", {"used"}},
          {"e2e_room_keys", {"is_verified"}},
          {"event_edges", {"is_state"}},
          {"events", {"processed", "outlier", "contains_url"}},
          {"local_media_repository",
           {"safe_from_quarantine", "authenticated"}},
          {"per_user_experimental_features", {"enabled"}},
          {"pushers", {"enabled"}},
          {"remote_media_cache", {"quarantined_by"}},
          {"room_aliases", {"is_public"}},
          {"rooms", {"is_public", "has_auth_chain_index"}},
          {"users",
           {"admin", "is_guest", "deactivated", "shadow_banned", "erased",
            "approved", "locked"}},
      };
  return kBoolCols;
}

int run_port_db_cli(const std::vector<std::string>& args,
                    std::ostream& out,
                    std::ostream& err) {
  bool verbose = false;
  bool curses_mode = false;
  std::string sqlite_database;
  std::string postgres_config_path;
  std::int64_t batch_size = 1000;

  for (std::size_t i = 0; i < args.size(); ++i) {
    const std::string& arg = args[i];
    if (arg == "-h" || arg == "--help") {
      out << "Usage: pcp-server --port-db --sqlite-database <sqlite.db> "
             "--postgres-config <homeserver.yaml> [--batch-size N] [-v]\n";
      return 0;
    }
    if (arg == "-v" || arg == "--verbose") {
      verbose = true;
    } else if (arg == "--curses") {
      curses_mode = true;
    } else if (arg == "--sqlite-database") {
      if (i + 1 >= args.size()) {
        err << "--sqlite-database requires a path\n";
        return 2;
      }
      sqlite_database = args[++i];
    } else if (arg.rfind("--sqlite-database=", 0) == 0) {
      sqlite_database = arg.substr(std::strlen("--sqlite-database="));
    } else if (arg == "--postgres-config") {
      if (i + 1 >= args.size()) {
        err << "--postgres-config requires a file path\n";
        return 2;
      }
      postgres_config_path = args[++i];
    } else if (arg.rfind("--postgres-config=", 0) == 0) {
      postgres_config_path = arg.substr(std::strlen("--postgres-config="));
    } else if (arg == "--batch-size") {
      if (i + 1 >= args.size()) {
        err << "--batch-size requires an integer\n";
        return 2;
      }
      batch_size = std::stoll(args[++i]);
    } else if (arg.rfind("--batch-size=", 0) == 0) {
      batch_size = std::stoll(arg.substr(std::strlen("--batch-size=")));
    } else {
      err << "Unrecognized option for --port-db: " << arg << "\n";
      return 2;
    }
  }

  (void)curses_mode;
  if (sqlite_database.empty() || postgres_config_path.empty()) {
    err << "--port-db requires both --sqlite-database and --postgres-config\n";
    return 2;
  }
  if (batch_size <= 0) {
    err << "--batch-size must be a positive integer\n";
    return 2;
  }

  auto log = pcp::logging::get_logger("synapse_port_db");
  log->set_level(verbose ? pcp::logging::LogLevel::DEBUG
                         : pcp::logging::LogLevel::INFO);

  if (!std::filesystem::is_regular_file(sqlite_database)) {
    err << "The sqlite database you specified does not exist, please check "
           "that you have the correct path.\n";
    return 1;
  }

  try {
    YAML::Node hs_yaml = YAML::LoadFile(postgres_config_path);
    if (!hs_yaml.IsMap() || !hs_yaml["database"]) {
      err << "The configuration file must have a 'database' section.\n";
      return 4;
    }

    const YAML::Node pg_node = hs_yaml["database"];
    if (!pg_node.IsMap() || !pg_node["name"]) {
      err << "Malformed database config: no 'name'\n";
      return 2;
    }
    const std::string pg_name = pg_node["name"].as<std::string>();
    if (pg_name != "psycopg2" && pg_name != "postgresql") {
      err << "Database must use the 'psycopg2' connector.\n";
      return 3;
    }

    // Отключаем фоновые задачи при переносе данных.
    hs_yaml["run_background_tasks_on"] = "some_other_process";

    pcp::config::HomeServerConfig cfg;
    cfg.parse_config_dict(hs_yaml, "", "");

    const pcp::Json sqlite_json = {
        {"name", "sqlite3"},
        {"args",
         {
             {"database", sqlite_database},
             {"cp_min", 1},
             {"cp_max", 1},
             {"check_same_thread", false},
         }},
    };
    const pcp::config::DatabaseConnectionConfig sqlite_db_cfg("sqlite_source",
                                                              sqlite_json);
    const pcp::config::DatabaseConnectionConfig pg_db_cfg("postgres_target",
                                                          pg_node);

    auto sqlite_engine = pcp::storage::create_engine(sqlite_db_cfg);
    auto pg_engine = pcp::storage::create_engine(pg_db_cfg);

    auto sqlite_conn = pcp::storage::make_conn(
        sqlite_db_cfg, *sqlite_engine, "port_db_sqlite", cfg.server.server_name);
    auto pg_conn = pcp::storage::make_conn(
        pg_db_cfg, *pg_engine, "port_db_postgres", cfg.server.server_name);

    out << "Preparing PostgreSQL schema...\n";
    pcp::storage::prepare_database(*pg_conn, *pg_engine, &cfg,
                                   {"main", "state"});

    out << "Enumerating SQLite tables...\n";
    std::vector<std::string> tables;
    {
      auto cur = sqlite_conn->logging_cursor("list_sqlite_tables");
      cur->execute(
          "SELECT name FROM sqlite_master "
          "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' "
          "ORDER BY name");
      while (auto row = cur->fetchone()) {
        if (!row->empty()) {
          const std::string tbl = pcp::storage::sql_as_str((*row)[0]);
          if (pcp::storage::is_valid_sql_identifier(tbl)) {
            tables.push_back(tbl);
          }
        }
      }
    }

    const auto& bool_columns_map = port_db_boolean_columns();
    for (const auto& table : tables) {
      // Пропускаем служебные таблицы схемы, уже заполненные prepare_database.
      if (table == "schema_version" || table == "schema_compat_version" ||
          table == "applied_schema_deltas") {
        continue;
      }

      // Проверяем наличие целевой таблицы в PostgreSQL.
      bool exists_in_pg = false;
      {
        auto pg_cur = pg_conn->logging_cursor("check_pg_table");
        pg_cur->execute(
            "SELECT 1 FROM information_schema.tables "
            "WHERE table_schema = 'public' AND table_name = ?",
            pcp::storage::SqlParams{table});
        exists_in_pg = pg_cur->fetchone().has_value();
      }
      if (!exists_in_pg) {
        continue;
      }

      // Получаем список столбцов таблицы SQLite.
      std::vector<std::string> columns;
      {
        auto cur = sqlite_conn->logging_cursor("pragma_table_info");
        cur->execute("PRAGMA table_info(\"" + table + "\")");
        while (auto row = cur->fetchone()) {
          if (row->size() >= 2) {
            const std::string col = pcp::storage::sql_as_str((*row)[1]);
            if (pcp::storage::is_valid_sql_identifier(col)) {
              columns.push_back(col);
            }
          }
        }
      }
      if (columns.empty()) {
        continue;
      }

      // Считаем общее число строк для отображения прогресса.
      std::int64_t total_rows = 0;
      {
        auto cur = sqlite_conn->logging_cursor("count_rows");
        cur->execute("SELECT COUNT(*) FROM \"" + table + "\"");
        if (auto row = cur->fetchone(); row.has_value() && !row->empty()) {
          total_rows = pcp::storage::sql_as_int((*row)[0], 0);
        }
      }
      if (total_rows == 0) {
        out << table << ": 100% (0/0)\n";
        continue;
      }

      std::ostringstream cols_sql;
      std::ostringstream placeholders_sql;
      for (std::size_t idx = 0; idx < columns.size(); ++idx) {
        if (idx > 0) {
          cols_sql << ", ";
          placeholders_sql << ", ";
        }
        cols_sql << "\"" << columns[idx] << "\"";
        placeholders_sql << "?";
      }

      const std::string select_sql = "SELECT " + cols_sql.str() + " FROM \"" +
                                     table + "\" LIMIT ? OFFSET ?";
      const std::string insert_sql = "INSERT INTO \"" + table + "\" (" +
                                     cols_sql.str() + ") VALUES (" +
                                     placeholders_sql.str() +
                                     ") ON CONFLICT DO NOTHING";

      const auto bool_it = bool_columns_map.find(table);
      std::vector<bool> is_bool_col(columns.size(), false);
      if (bool_it != bool_columns_map.end()) {
        for (std::size_t idx = 0; idx < columns.size(); ++idx) {
          is_bool_col[idx] = bool_it->second.contains(columns[idx]);
        }
      }

      std::int64_t copied = 0;
      for (std::int64_t offset = 0; offset < total_rows; offset += batch_size) {
        std::vector<pcp::storage::SqlParams> batch;
        batch.reserve(static_cast<std::size_t>(batch_size));

        {
          auto cur = sqlite_conn->logging_cursor("select_batch");
          cur->execute(select_sql,
                       pcp::storage::SqlParams{batch_size, offset});
          while (auto row = cur->fetchone()) {
            pcp::storage::SqlParams params = std::move(*row);
            for (std::size_t c = 0;
                 c < params.size() && c < is_bool_col.size(); ++c) {
              if (is_bool_col[c] && !pcp::storage::sql_is_null(params[c])) {
                params[c] = pcp::storage::sql_as_bool(params[c], false);
              }
            }
            batch.push_back(std::move(params));
          }
        }

        if (batch.empty()) {
          break;
        }

        {
          auto pg_cur = pg_conn->logging_cursor("insert_batch");
          pg_cur->executemany(insert_sql, batch);
        }
        pg_conn->commit();

        copied += static_cast<std::int64_t>(batch.size());
        const int pct = static_cast<int>((copied * 100) / total_rows);
        out << table << ": " << pct << "% (" << copied << "/" << total_rows
            << ")\n";
      }
    }

    pg_conn->close();
    sqlite_conn->close();
    out << "Done!\n";
    return 0;
  } catch (const std::exception& e) {
    err << "Failed to port database: " << e.what() << "\n";
    return 5;
  }
}

// ============================================================================
// --review-signups (перевод synapse/_scripts/review_recent_signups.py)
// ============================================================================

struct SignupUserInfo {
  std::string user_id;
  std::int64_t creation_ts = 0;
  std::vector<std::string> emails;
  std::vector<std::string> private_rooms;
  std::vector<std::string> public_rooms;
  std::vector<std::string> ips;
};

std::string join_strings(const std::vector<std::string>& items,
                         std::string_view sep) {
  std::string out;
  for (std::size_t i = 0; i < items.size(); ++i) {
    if (i > 0) {
      out.append(sep);
    }
    out.append(items[i]);
  }
  return out;
}

std::string format_unix_timestamp_local(std::int64_t ts_sec) {
  const std::time_t t = static_cast<std::time_t>(ts_sec);
  std::tm tm_buf{};
  ::localtime_r(&t, &tm_buf);
  std::ostringstream oss;
  oss << std::put_time(&tm_buf, "%Y-%m-%d %H:%M:%S");
  return oss.str();
}

int run_review_signups_cli(const std::vector<std::string>& args,
                           std::ostream& out,
                           std::ostream& err) {
  std::vector<std::string> config_paths;
  std::string since_str = "7d";
  bool exclude_emails = false;
  bool only_users = false;
  bool exclude_app_service = false;

  for (std::size_t i = 0; i < args.size(); ++i) {
    const std::string& arg = args[i];
    if (arg == "-h" || arg == "--help") {
      out << "Usage: pcp-server --review-signups -c <homeserver.yaml> "
             "[-s <duration>] [-e|--exclude-emails] [-u|--only-users] "
             "[-a|--exclude-app-service]\n";
      return 0;
    }
    if (arg == "-c" || arg == "--config-path" || arg == "--config") {
      if (i + 1 >= args.size()) {
        err << "Missing config file path for " << arg << "\n";
        return 2;
      }
      config_paths.push_back(args[++i]);
    } else if (arg.rfind("--config-path=", 0) == 0) {
      config_paths.push_back(arg.substr(std::strlen("--config-path=")));
    } else if (arg.rfind("--config=", 0) == 0) {
      config_paths.push_back(arg.substr(std::strlen("--config=")));
    } else if (arg == "-s" || arg == "--since") {
      if (i + 1 >= args.size()) {
        err << "Missing duration value for " << arg << "\n";
        return 2;
      }
      since_str = args[++i];
    } else if (arg.rfind("--since=", 0) == 0) {
      since_str = arg.substr(std::strlen("--since="));
    } else if (arg == "-e" || arg == "--exclude-emails") {
      exclude_emails = true;
    } else if (arg == "-u" || arg == "--only-users") {
      only_users = true;
    } else if (arg == "-a" || arg == "--exclude-app-service") {
      exclude_app_service = true;
    } else {
      err << "Unrecognized option for --review-signups: " << arg << "\n";
      return 2;
    }
  }

  if (config_paths.empty()) {
    err << "--review-signups requires at least one -c/--config-path file\n";
    return 2;
  }

  try {
    const auto found_files = pcp::config::find_config_files(config_paths);
    if (found_files.empty()) {
      err << "No config files found.\n";
      return 1;
    }
    const YAML::Node config_dict =
        pcp::config::load_config_files(found_files,
                                       /*require_mandatory_keys=*/false);

    pcp::config::HomeServerConfig cfg;
    cfg.parse_config_dict(config_dict, "", "");

    const std::string& server_name = cfg.server.server_name;
    if (server_name.empty()) {
      throw pcp::config::ConfigError("server_name must be a non-empty string",
                                     {"server_name"});
    }

    const auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::system_clock::now().time_since_epoch())
                            .count();
    const std::int64_t duration_ms =
        pcp::config::Config::parse_duration(std::string_view(since_str));
    const std::int64_t since_sec = (now_ms - duration_ms) / 1000;

    const pcp::config::DatabaseConnectionConfig* main_db_cfg = nullptr;
    for (const auto& db_cfg : cfg.database.databases) {
      if (std::find(db_cfg.databases.begin(), db_cfg.databases.end(), "main") !=
          db_cfg.databases.end()) {
        main_db_cfg = &db_cfg;
        break;
      }
    }
    if (main_db_cfg == nullptr) {
      throw pcp::config::ConfigError("No 'main' database configured");
    }

    auto engine = pcp::storage::create_engine(*main_db_cfg);
    auto db_conn = pcp::storage::make_conn(
        *main_db_cfg, *engine, "review_recent_signups", server_name);
    auto txn = db_conn->logging_cursor("review_recent_signups");

    std::string users_sql =
        "SELECT name, creation_ts FROM users "
        "WHERE ? <= creation_ts AND deactivated = 0";
    if (exclude_app_service) {
      users_sql += " AND appservice_id IS NULL";
    }
    txn->execute(users_sql, pcp::storage::SqlParams{since_sec});

    std::vector<SignupUserInfo> user_infos;
    while (auto row = txn->fetchone()) {
      if (row->size() >= 2) {
        SignupUserInfo info;
        info.user_id = pcp::storage::sql_as_str((*row)[0]);
        info.creation_ts = pcp::storage::sql_as_int((*row)[1], 0);
        user_infos.push_back(std::move(info));
      }
    }

    for (auto& info : user_infos) {
      const auto email_vals = pcp::storage::DatabasePool::simple_select_onecol_txn(
          *txn,
          "user_threepids",
          pcp::storage::SqlKeyValues{
              {"user_id", info.user_id},
              {"medium", std::string("email")},
          },
          "address");
      for (const auto& v : email_vals) {
        if (!pcp::storage::sql_is_null(v)) {
          info.emails.push_back(pcp::storage::sql_as_str(v));
        }
      }

      txn->execute(
          "SELECT room_id, canonical_alias, name, join_rules "
          "FROM local_current_membership "
          "INNER JOIN room_stats_state USING (room_id) "
          "WHERE user_id = ? AND membership = 'join'",
          pcp::storage::SqlParams{info.user_id});
      while (auto row = txn->fetchone()) {
        if (row->size() >= 4) {
          const std::string room_id = pcp::storage::sql_as_str((*row)[0]);
          const std::string canonical_alias =
              pcp::storage::sql_as_str((*row)[1]);
          const std::string room_name = pcp::storage::sql_as_str((*row)[2]);
          const std::string join_rules = pcp::storage::sql_as_str((*row)[3]);
          const std::string display = !canonical_alias.empty()
                                          ? canonical_alias
                                          : (!room_name.empty() ? room_name
                                                                : room_id);
          if (join_rules == "public") {
            info.public_rooms.push_back(display);
          } else {
            info.private_rooms.push_back(display);
          }
        }
      }

      const auto ip_vals = pcp::storage::DatabasePool::simple_select_onecol_txn(
          *txn,
          "user_ips",
          pcp::storage::SqlKeyValues{{"user_id", info.user_id}},
          "ip");
      for (const auto& v : ip_vals) {
        if (!pcp::storage::sql_is_null(v)) {
          info.ips.push_back(pcp::storage::sql_as_str(v));
        }
      }
    }

    db_conn->close();

    const bool include_context = !only_users;
    for (const auto& info : user_infos) {
      if (exclude_emails && !info.emails.empty()) {
        continue;
      }

      if (include_context) {
        std::string pub_rooms_summary;
        if (!info.public_rooms.empty()) {
          pub_rooms_summary = "(";
          const std::size_t shown = std::min<std::size_t>(3, info.public_rooms.size());
          for (std::size_t i = 0; i < shown; ++i) {
            if (i > 0) {
              pub_rooms_summary += ", ";
            }
            pub_rooms_summary += info.public_rooms[i];
          }
          if (info.public_rooms.size() > 3) {
            pub_rooms_summary += ", ...";
          }
          pub_rooms_summary += ")";
        }

        out << "# Created: " << format_unix_timestamp_local(info.creation_ts)
            << "\n";
        out << "# Email: "
            << (info.emails.empty() ? std::string("None")
                                    : join_strings(info.emails, ", "))
            << "\n";
        out << "# IPs: " << join_strings(info.ips, ", ") << "\n";
        out << "# Number joined public rooms: " << info.public_rooms.size();
        if (!pub_rooms_summary.empty()) {
          out << " " << pub_rooms_summary;
        }
        out << "\n";
        out << "# Number joined private rooms: " << info.private_rooms.size()
            << "\n";
        out << "#\n";
      }

      out << info.user_id << "\n";

      if (include_context) {
        out << "\n";
      }
    }

    return 0;
  } catch (const std::exception& e) {
    err << "Failed to review signups: " << e.what() << "\n";
    return 1;
  }
}

}  // namespace

int main(int argc, char* argv[]) {
  std::vector<std::string> args;
  if (argc > 1 && argv != nullptr) {
    args.reserve(static_cast<std::size_t>(argc - 1));
    for (int i = 1; i < argc; ++i) {
      args.emplace_back(argv[i] != nullptr ? argv[i] : "");
    }
  }

  if (args.empty()) {
    print_help(std::cout);
    return 0;
  }

  const std::string& first = args.front();

  // Справка и версия верхнего уровня.
  if (first == "-h" || first == "--help") {
    print_help(std::cout);
    return 0;
  }
  if (first == "-v" || first == "--version") {
    print_version(std::cout);
    return 0;
  }

  // Явные CLI-подрежимы утилит и воркеров.
  if (first == "--worker" || has_any_flag(args, {"--worker"})) {
    const auto worker_args = normalize_config_flags(strip_flag(args, "--worker"));
    return pcp::app::generic_worker_main(worker_args);
  }

  if (first == "--admin-cmd" || has_any_flag(args, {"--admin-cmd"})) {
    const auto admin_args =
        normalize_config_flags(strip_flag(args, "--admin-cmd"));
    return pcp::app::admin_cmd_main(admin_args);
  }

  if (first == "--register-user") {
    return pcp::scripts::register_new_matrix_user_main(
        strip_flag(args, "--register-user"));
  }

  if (first == "--hash-password") {
    return pcp::scripts::hash_password_main(strip_flag(args, "--hash-password"));
  }

  if (first == "--export-signing-key") {
    return pcp::scripts::export_signing_key_main(
        strip_flag(args, "--export-signing-key"));
  }

  if (first == "--update-database") {
    return run_update_database_cli(
        strip_flag(args, "--update-database"), std::cout, std::cerr);
  }

  if (first == "--port-db") {
    return run_port_db_cli(strip_flag(args, "--port-db"), std::cout, std::cerr);
  }

  if (first == "--review-signups") {
    return run_review_signups_cli(
        strip_flag(args, "--review-signups"), std::cout, std::cerr);
  }

  // Генерация ключей:
  // - если передан файл конфигурации (-c/--config/--config-path), делегируем
  //   в homeserver_main (load_or_generate_config --generate-keys);
  // - иначе делегируем в автономный генератор ключа подписи generate_signing_key_main.
  if (has_any_flag(args, {"--generate-keys"})) {
    if (has_any_flag(args, {"-c", "--config", "--config-path"})) {
      return pcp::app::homeserver_main(normalize_config_flags(args));
    }
    return pcp::scripts::generate_signing_key_main(
        strip_flag(args, "--generate-keys"));
  }

  // Генерация конфигурации:
  // - стандартный вызов homeserver (`--generate-config -H <host> -c <file>`)
  //   идёт через homeserver_main (load_or_generate_config);
  // - автономный вызов генератора (`--generate-config -s <host> -o <file> ...`)
  //   идёт через generate_config_main.
  if (has_any_flag(args, {"--generate-config"})) {
    if (has_any_flag(args, {"-H", "--server-name", "--config-path", "--config"})) {
      return pcp::app::homeserver_main(normalize_config_flags(args));
    }
    if (has_any_flag(args, {"-s", "-o", "--output-file", "--header-file",
                            "--generate-secrets", "--config-dir",
                            "--data-dir"})) {
      return pcp::scripts::generate_config_main(
          strip_flag(args, "--generate-config"));
    }
    return pcp::app::homeserver_main(normalize_config_flags(args));
  }

  // Основной режим: запуск домашнего сервера (поддерживает -c/--config/--config-path).
  return pcp::app::homeserver_main(normalize_config_flags(args));
}
