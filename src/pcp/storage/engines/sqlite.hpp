#pragma once

// Реализация движка базы данных SQLite3 для PCP Server.
// Перевод synapse/storage/engines/sqlite.py Matrix Synapse v1.167.1
// с нативной интеграцией <sqlite3.h> (при сборке с PCP_HAS_SQLITE).

#include "pcp/pch.hpp"
#include "pcp/storage/types.hpp"

#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#ifdef PCP_HAS_SQLITE
#include <sqlite3.h>
#endif

namespace pcp::storage::engines {

// Минимальная поддерживаемая версия SQLite в Synapse v1.167.1 (3.40.0).
inline constexpr int MIN_SQLITE_VERSION_NUMBER = 3040000;

// Таймаут ожидания снятия блокировки SQLite по умолчанию (30 секунд).
inline constexpr int DEFAULT_SQLITE_BUSY_TIMEOUT_MS = 30000;

// ============================================================================
// Вспомогательные функции FTS-ранжирования и пользовательских предикатов SQLite
// (synapse/storage/engines/sqlite.py:_parse_match_info, _rank)
// ============================================================================

// Декодирует бинарный буфер matchinfo() SQLite FTS3/FTS4 в массив uint32_t
// в нативном порядке байтов (аналог struct.unpack("@I", ...) из peewee/Synapse).
[[nodiscard]] std::vector<uint32_t> parse_match_info(
    std::span<const uint8_t> buf);

// Вычисляет FTS-оценку релевантности по буферу matchinfo(tbl) с аргументами 'pcx'
// по алгоритму из http://sqlite.org/fts3.html#appendix_a.
[[nodiscard]] double compute_fts_rank(std::span<const uint8_t> raw_match_info);

// Реализация скалярной функции SQLite `match(pattern, text)` для обычных таблиц.
[[nodiscard]] bool sqlite_match_text(std::string_view pattern,
                                     std::string_view text);

// Реализация скалярной функции SQLite `regexp(pattern, text)` (оператор REGEXP)
// с потокобезопасным thread-local кэшем скомпилированных выражений.
[[nodiscard]] bool sqlite_regexp_match(std::string_view pattern,
                                       std::string_view text);

// ============================================================================
// Sqlite3Connection и Sqlite3Cursor
// ============================================================================

class Sqlite3Connection;

// Курсор SQLite3 с поддержкой подготовленных выражений, всех типов SqlValue,
// потокового чтения строк и многострочных SQL-скриптов.
class Sqlite3Cursor final : public Cursor {
 public:
  explicit Sqlite3Cursor(Sqlite3Connection& conn);
  ~Sqlite3Cursor() override;

  Sqlite3Cursor(const Sqlite3Cursor&) = delete;
  Sqlite3Cursor& operator=(const Sqlite3Cursor&) = delete;

  void execute(std::string_view sql, const SqlParams& params = {}) override;
  void executemany(std::string_view sql,
                   const std::vector<SqlParams>& param_sets) override;
  void executescript(std::string_view script) override;

  [[nodiscard]] std::optional<SqlRow> fetchone() override;
  [[nodiscard]] std::vector<SqlRow> fetchmany(std::size_t size = 1) override;
  [[nodiscard]] std::vector<SqlRow> fetchall() override;

  [[nodiscard]] const std::vector<ColumnDescription>& description()
      const noexcept override {
    return description_;
  }

  [[nodiscard]] int64_t rowcount() const noexcept override { return rowcount_; }
  [[nodiscard]] int64_t lastrowid() const noexcept override { return lastrowid_; }

  void close() override;
  [[nodiscard]] bool is_closed() const noexcept override { return closed_; }

 private:
  void ensure_open() const;
  void reset_result_state();

#ifdef PCP_HAS_SQLITE
  void finalize_stmt() noexcept;
  [[nodiscard]] SqlRow read_current_row(sqlite3_stmt* stmt) const;
  void bind_parameters(sqlite3_stmt* stmt, const SqlParams& params) const;
  void begin_implicit_txn_if_needed(std::string_view sql,
                                    sqlite3_stmt* stmt) const;

  sqlite3_stmt* stmt_ = nullptr;
  bool has_pending_row_ = false;
  SqlRow pending_row_;
#endif

  Sqlite3Connection& conn_;
  std::vector<ColumnDescription> description_;
  int64_t rowcount_ = -1;
  int64_t lastrowid_ = 0;
  bool closed_ = false;
};

// Соединение SQLite3, владеющее дескриптором sqlite3*.
class Sqlite3Connection final : public Connection {
 public:
  explicit Sqlite3Connection(const std::string& database_path = ":memory:",
                             int busy_timeout_ms = DEFAULT_SQLITE_BUSY_TIMEOUT_MS);
  ~Sqlite3Connection() override;

  Sqlite3Connection(const Sqlite3Connection&) = delete;
  Sqlite3Connection& operator=(const Sqlite3Connection&) = delete;

  [[nodiscard]] std::unique_ptr<Cursor> cursor() override;
  void close() override;
  void commit() override;
  void rollback() override;

  [[nodiscard]] bool in_transaction() const noexcept override;
  [[nodiscard]] bool is_closed() const noexcept override;

  void set_autocommit(bool autocommit) override;
  [[nodiscard]] bool autocommit() const noexcept override { return autocommit_; }

  void set_isolation_level(std::optional<IsolationLevel> level) override;

  [[nodiscard]] int server_version_num() const noexcept override;

  // Устанавливает sqlite3_busy_timeout в миллисекундах.
  void set_busy_timeout(int timeout_ms);

  // Отключает SQLITE_DBCONFIG_DEFENSIVE для миграций, модифицирующих схему.
  void disable_defensive_mode();

  // Регистрирует пользовательские функции `rank`, `match` и `regexp`.
  void register_custom_functions();

  // Копирует содержимое данной БД в целевое соединение через SQLite Online Backup API
  // (аналог self._prepped_conn.backup(db_conn.conn) из sqlite.py).
  void backup_to(Sqlite3Connection& destination) const;

  [[nodiscard]] const std::string& database_path() const noexcept {
    return database_path_;
  }

#ifdef PCP_HAS_SQLITE
  [[nodiscard]] sqlite3* raw_handle() const noexcept { return db_; }
#endif

 private:
  void ensure_open() const;

#ifdef PCP_HAS_SQLITE
  void exec_simple_sql(const char* sql) const;

  sqlite3* db_ = nullptr;
#endif

  std::string database_path_;
  int busy_timeout_ms_ = DEFAULT_SQLITE_BUSY_TIMEOUT_MS;
  bool autocommit_ = false;
  bool closed_ = true;
};

// ============================================================================
// Sqlite3Engine (перевод synapse/storage/engines/sqlite.py:Sqlite3Engine)
// ============================================================================

class Sqlite3Engine final : public DatabaseEngine {
 public:
  // Опциональный колбэк инициализации чистой in-memory БД (вместо циклического
  // импорта prepare_database из sqlite.py).
  using InMemoryPrepareCallback =
      std::function<void(Connection&, const Sqlite3Engine&)>;

  explicit Sqlite3Engine(const config::DatabaseConnectionConfig& database_config);
  ~Sqlite3Engine() override = default;

  [[nodiscard]] std::string_view module_name() const noexcept override {
    return "sqlite3";
  }

  [[nodiscard]] bool single_threaded() const noexcept override { return true; }
  [[nodiscard]] bool can_native_upsert() const noexcept override { return true; }
  [[nodiscard]] bool supports_using_any_list() const noexcept override {
    return false;
  }
  [[nodiscard]] bool supports_returning() const noexcept override { return true; }
  [[nodiscard]] bool is_sqlite() const noexcept override { return true; }

  [[nodiscard]] bool is_deadlock(
      const std::exception& error) const noexcept override;
  [[nodiscard]] bool is_connection_closed(
      const Connection& conn) const noexcept override;

  [[nodiscard]] std::string convert_param_style(
      std::string_view sql) const override;
  void lock_table(Cursor& txn, std::string_view table) const override;

  [[nodiscard]] bool in_transaction(
      const Connection& conn) const noexcept override;
  void attempt_to_set_autocommit(Connection& conn,
                                 bool autocommit) const override;
  void attempt_to_set_isolation_level(
      Connection& conn,
      std::optional<IsolationLevel> isolation_level) const override;

  void execute_script(Cursor& cursor, std::string_view script) const override;

  void check_database(Connection& db_conn,
                      bool allow_outdated_version = false) const override;
  void check_new_database(Cursor& txn) const override;
  void on_new_connection(Connection& db_conn) const override;

  [[nodiscard]] std::string server_version() const override;
  [[nodiscard]] std::string_view row_id_name() const noexcept override {
    return "rowid";
  }
  [[nodiscard]] std::string_view auto_increment_primary_key_sql()
      const noexcept override {
    return "INTEGER PRIMARY KEY AUTOINCREMENT";
  }

  [[nodiscard]] std::unique_ptr<Connection> open_connection(
      bool init_connection = true) const override;

  // Признак in-memory базы данных (путь не задан или равен ":memory:").
  [[nodiscard]] bool is_in_memory() const noexcept { return is_in_memory_; }

  // Путь к файлу SQLite или ":memory:".
  [[nodiscard]] const std::string& database_path() const noexcept {
    return database_path_;
  }

  // Настроенный busy_timeout в миллисекундах.
  [[nodiscard]] int busy_timeout_ms() const noexcept { return busy_timeout_ms_; }

  // Поддержка заранее подготовленного соединения для ускорения тестов с :memory:
  // (аналог _TEST_PREPPED_CONN из sqlite.py).
  void set_prepped_connection(Sqlite3Connection* prepped_conn) noexcept {
    prepped_conn_ = prepped_conn;
  }

  // Регистрирует колбэк подготовки новой in-memory БД (вызывается в on_new_connection).
  void set_in_memory_prepare_callback(InMemoryPrepareCallback cb) {
    in_memory_prepare_callback_ = std::move(cb);
  }

  // Потокобезопасный кэш максимального state_group_id (аналог _current_state_group_id
  // и _current_state_group_id_lock в synapse/storage/engines/sqlite.py).
  [[nodiscard]] std::optional<int64_t> current_state_group_id() const;
  void set_current_state_group_id(std::optional<int64_t> group_id);
  [[nodiscard]] std::mutex& current_state_group_id_lock() const noexcept {
    return current_state_group_id_lock_;
  }

 private:
  std::string database_path_ = ":memory:";
  bool is_in_memory_ = true;
  int busy_timeout_ms_ = DEFAULT_SQLITE_BUSY_TIMEOUT_MS;
  Sqlite3Connection* prepped_conn_ = nullptr;
  InMemoryPrepareCallback in_memory_prepare_callback_;

  std::optional<int64_t> current_state_group_id_;
  mutable std::mutex current_state_group_id_lock_;
};

}  // namespace pcp::storage::engines

namespace pcp::storage {
using engines::Sqlite3Connection;
using engines::Sqlite3Cursor;
using engines::Sqlite3Engine;
}  // namespace pcp::storage
