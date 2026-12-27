#pragma once

// Конфигурация базы данных PCP Server (перевод synapse/config/database.py и
// параметров движков из synapse/storage/engines/{sqlite,postgres}.py
// Matrix Synapse v1.167.1).

#include "pcp/config/base.hpp"

#include <yaml-cpp/yaml.h>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace pcp::config {

// ============================================================================
// Константы секции database (synapse/config/database.py)
// ============================================================================

inline constexpr std::string_view NON_SQLITE_DATABASE_PATH_WARNING =
    "Ignoring 'database_path' setting: not using a sqlite3 database.\n"
    "--------------------------------------------------------------------------------\n";

inline constexpr std::string_view DEFAULT_DATABASE_CONFIG_TEMPLATE =
    "database:\n"
    "  name: sqlite3\n"
    "  args:\n"
    "    database: %(database_path)s\n";

// Параметры пула подключений PostgreSQL по умолчанию (docs/postgres.md, postgres.py).
inline constexpr int DEFAULT_PG_CP_MIN = 5;
inline constexpr int DEFAULT_PG_CP_MAX = 10;
inline constexpr std::int64_t DEFAULT_IDLE_IN_TRANSACTION_SESSION_TIMEOUT_MS =
    30LL * 60LL * 1000LL;

// ============================================================================
// DatabaseConnectionConfig — параметры подключения к одной базе данных
// ============================================================================

// Описание подключения к конкретной БД (sqlite3 или psycopg2/postgresql)
// и списка хранилищ (data_stores), размещаемых в ней.
class DatabaseConnectionConfig {
 public:
  DatabaseConnectionConfig() = default;

  // Создаёт конфигурацию подключения из YAML-узла секции `database` или элемента `databases`.
  DatabaseConnectionConfig(std::string name_in, const YAML::Node& db_config_node);

  // Создаёт конфигурацию подключения из JSON-объекта (аналог dict в Python).
  DatabaseConnectionConfig(std::string name_in, pcp::Json db_config_json);

  // Проверяет тип движка базы данных.
  [[nodiscard]] bool is_sqlite() const noexcept { return engine == "sqlite3"; }
  [[nodiscard]] bool is_postgres() const noexcept {
    return engine == "psycopg2" || engine == "postgresql";
  }

  // Возвращает путь к файлу SQLite (или имя базы PostgreSQL) из args["database"].
  [[nodiscard]] std::optional<std::string> database_path() const;

  // Возвращает строковый аргумент из config["args"] или default_val.
  [[nodiscard]] std::string get_arg_string(
      std::string_view key,
      std::string_view default_val = "") const;

  // Возвращает целочисленный аргумент из config["args"], если задан.
  [[nodiscard]] std::optional<std::int64_t> get_arg_int(std::string_view key) const;

  // Формирует строку подключения libpq (conninfo) из config["args"] для PostgreSQL.
  [[nodiscard]] std::string build_postgres_conninfo() const;

  // Метка подключения для логов (например, "master", "state").
  std::string name = "master";

  // Имя движка ("sqlite3", "psycopg2" или "postgresql").
  std::string engine = "sqlite3";

  // Полный словарь конфигурации БД (name, args, data_stores, allow_unsafe_locale и т.д.).
  pcp::Json config = pcp::Json::object();

  // Список хранилищ данных на этой БД (по умолчанию {"main", "state"}).
  // Соответствует self.databases в synapse/config/database.py.
  std::vector<std::string> databases = {"main", "state"};

  // Синхронизированная копия списка data_stores (ключ YAML data_stores).
  std::vector<std::string> data_stores = {"main", "state"};

  // Параметры подключения и пула (cp_min / cp_max / allow_unsafe_locale).
  int cp_min = 1;
  int cp_max = 1;
  bool check_same_thread = false;
  bool allow_unsafe_locale = false;
  std::optional<std::int64_t> idle_in_transaction_session_timeout;

  // Разобранные основные поля из args (для быстрого доступа без поиска по JSON).
  std::optional<std::string> database;
  std::optional<std::string> user;
  std::optional<std::string> password;
  std::optional<std::string> host;
  std::optional<int> port;
  std::optional<std::string> sslmode;

  [[nodiscard]] bool operator==(const DatabaseConnectionConfig&) const = default;

 private:
  void init_from_json(pcp::Json db_config);
};

// ============================================================================
// DatabaseConfig — секция конфигурации баз данных (database / databases)
// ============================================================================

class DatabaseConfig : public Config {
 public:
  explicit DatabaseConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override { return "database"; }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  [[nodiscard]] std::string generate_config_section(
      const std::string& data_dir_path,
      const std::string& server_name) const override;

  void read_arguments(const ConfigCliArgs& args) override;

  void reset() override;

  // Устанавливает путь к файлу SQLite-БД (поддерживает ":memory:" без abspath).
  void set_databasepath(const std::string& database_path);

  // Возвращает единственное настроенное подключение БД (бросает ConfigError, если их != 1).
  [[nodiscard]] DatabaseConnectionConfig& get_single_database();
  [[nodiscard]] const DatabaseConnectionConfig& get_single_database() const;

  // Список сконфигурированных подключений к базам данных.
  std::vector<DatabaseConnectionConfig> databases;
};

}  // namespace pcp::config
