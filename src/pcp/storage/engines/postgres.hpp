#pragma once

// Реализация движка и диалекта PostgreSQL для PCP Server.
// Перевод synapse/storage/engines/postgres.py,
// rust/src/database/postgres/{value.rs,errors.rs,helpers.rs} Matrix Synapse v1.167.1
// с нативной интеграцией libpq (<libpq-fe.h>) при сборке с PCP_HAS_POSTGRES.

#include "pcp/pch.hpp"
#include "pcp/storage/types.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <future>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#ifdef PCP_HAS_POSTGRES
#include <libpq-fe.h>
#endif

namespace pcp::storage::engines {

// Минимальная поддерживаемая версия PostgreSQL в Synapse v1.167.1 (14.0).
inline constexpr int MIN_POSTGRES_VERSION_NUMBER = 140000;

// Таймаут выполнения одного SQL-запроса по умолчанию (10 минут, postgres.py:66).
inline constexpr int64_t DEFAULT_PG_STATEMENT_TIMEOUT_MS = 10LL * 60LL * 1000LL;

// Таймаут простоя внутри открытой транзакции по умолчанию (30 минут, postgres.py:84).
inline constexpr int64_t DEFAULT_PG_IDLE_IN_TRANSACTION_SESSION_TIMEOUT_MS =
    30LL * 60LL * 1000LL;

// ============================================================================
// Константы OID типов PostgreSQL (pg_type.h / rust/src/database/postgres/value.rs)
// ============================================================================

struct PgOid {
  static constexpr uint32_t UNSPECIFIED = 0;
  static constexpr uint32_t BOOL = 16;
  static constexpr uint32_t BYTEA = 17;
  static constexpr uint32_t CHAR = 18;
  static constexpr uint32_t NAME = 19;
  static constexpr uint32_t INT8 = 20;
  static constexpr uint32_t INT2 = 21;
  static constexpr uint32_t INT4 = 23;
  static constexpr uint32_t TEXT = 25;
  static constexpr uint32_t OID = 26;
  static constexpr uint32_t JSON = 114;
  static constexpr uint32_t FLOAT4 = 700;
  static constexpr uint32_t FLOAT8 = 701;
  static constexpr uint32_t UNKNOWN = 705;
  static constexpr uint32_t INT2_ARRAY = 1005;
  static constexpr uint32_t INT4_ARRAY = 1007;
  static constexpr uint32_t TEXT_ARRAY = 1009;
  static constexpr uint32_t INT8_ARRAY = 1016;
  static constexpr uint32_t BPCHAR = 1042;
  static constexpr uint32_t VARCHAR = 1043;
  static constexpr uint32_t NUMERIC = 1700;
  static constexpr uint32_t JSONB = 3802;
};

// ============================================================================
// Классификация SQLSTATE-ошибок PostgreSQL (rust/src/database/postgres/errors.rs)
// ============================================================================

enum class PgErrorKind {
  DatabaseError,
  DataError,
  OperationalError,
  IntegrityError,
  InternalError,
  ProgrammingError,
  NotSupportedError,
};

// Определяет класс исключения PEP-249 по 5-символьному коду SQLSTATE и флагу обрыва соединения.
[[nodiscard]] PgErrorKind classify_pg_sqlstate(
    std::optional<std::string_view> sqlstate,
    bool connection_closed = false) noexcept;

// Выбрасывает соответствующее исключение (IntegrityError, OperationalError,
// ProgrammingError, DataError, InternalError, NotSupportedError или DatabaseError)
// с заполненным полем `pgcode`.
[[noreturn]] void throw_pg_error(std::optional<std::string_view> sqlstate,
                                 bool connection_closed,
                                 const std::string& message);

// Проверяет, соответствует ли SQLSTATE конфликту сериализации (40001) или deadlock (40P01).
[[nodiscard]] bool is_pg_deadlock_sqlstate(std::string_view sqlstate) noexcept;

// ============================================================================
// Кодирование и декодирование значений wire-протокола PostgreSQL
// (перевод rust/src/database/postgres/value.rs)
// ============================================================================

enum class PgWireFormat : int {
  Text = 0,
  Binary = 1,
};

// Подготовленный параметр для передачи в PostgreSQL (PQexecParams).
struct PgEncodedParam {
  uint32_t oid = PgOid::UNSPECIFIED;
  PgWireFormat format = PgWireFormat::Text;
  bool is_null = false;
  std::vector<uint8_t> bytes;
};

// Выбирает OID типа параметра PostgreSQL для заданного SqlValue
// (аналог PgValue::pg_type в rust/src/database/postgres/value.rs).
[[nodiscard]] uint32_t pg_type_oid_for_value(const SqlValue& value) noexcept;

// Сериализует SqlValue в формат параметра PostgreSQL (binary для bool/int4/int8/bytea,
// text для string/double(NUMERIC)).
[[nodiscard]] PgEncodedParam encode_pg_value(const SqlValue& value);

// Проверяет, поддерживается ли декодирование указанного OID в бинарном формате
// (аналог PythonPgFromSql::accepts в value.rs).
[[nodiscard]] bool pg_binary_type_accepted(uint32_t oid) noexcept;

// Преобразует бинарное представление PostgreSQL NUMERIC (`numeric_send`) в точную
// десятичную строку (перевод numeric_to_string из rust/src/database/postgres/value.rs).
[[nodiscard]] std::string numeric_binary_to_string(std::span<const uint8_t> raw);

// Декодирует текстовое представление BYTEA PostgreSQL (как hex `\x...`, так и escape `\ooo`).
[[nodiscard]] std::vector<uint8_t> decode_pg_bytea_text(std::string_view raw);

// Декодирует не-NULL значение столбца PostgreSQL из текстового формата libpq в SqlValue.
[[nodiscard]] SqlValue decode_pg_text_value(uint32_t oid, std::string_view raw);

// Декодирует не-NULL значение столбца PostgreSQL из бинарного wire-формата в SqlValue.
[[nodiscard]] SqlValue decode_pg_binary_value(uint32_t oid,
                                              std::span<const uint8_t> raw);

// Форматирует вектор SqlValue в строковый литерал массива PostgreSQL (`{...}`)
// для безопасной передачи в параметризованный запрос `col = ANY(?)`.
[[nodiscard]] std::string format_pg_array_literal(
    const std::vector<SqlValue>& values);

// ============================================================================
// Хелперы SQL-диалекта PostgreSQL (компилируются всегда, даже без libpq)
// ============================================================================

// Переписывает позиционные заполнители `?` -> `$1, $2, ..., $N` строго вне
// строковых литералов (`'...'`, `E'...'`), идентификаторов (`"..."`),
// dollar-quoted блоков (`$$...$$`, `$tag$...$tag$`) и комментариев (`--`, `/*...*/`).
[[nodiscard]] std::string rewrite_qmark_to_dollar(std::string_view sql);

// Переписывает позиционные заполнители `?` -> `%s` строго вне строковых литералов,
// идентификаторов, dollar-quoted блоков и комментариев.
[[nodiscard]] std::string rewrite_qmark_to_percent_s(std::string_view sql);

// Формирует валидированную команду `LOCK TABLE <table> IN <mode> MODE`.
[[nodiscard]] std::string build_lock_table_sql(
    std::string_view table,
    std::string_view mode = "EXCLUSIVE");

// Формирует предикат `col = ANY(<placeholder>)` (или `col != ALL(<placeholder>)`
// при negative == true). По умолчанию используется заполнитель `?` (или `%s`/`$1`).
[[nodiscard]] std::string build_any_list_clause(
    std::string_view column,
    bool negative = false,
    std::string_view placeholder = "?");

// Формирует параметризованный запрос PostgreSQL UPSERT:
// `INSERT INTO <table> (...) VALUES (?, ...) ON CONFLICT (<keys>) DO UPDATE SET ...`
// (или `DO NOTHING`, если update_columns пуст), с опциональными `WHERE` и `RETURNING`.
[[nodiscard]] std::string build_upsert_sql(
    std::string_view table,
    const std::vector<std::string>& key_columns,
    const std::vector<std::string>& update_columns,
    const std::vector<std::string>& insertion_columns = {},
    std::string_view where_clause = "",
    const std::vector<std::string>& returning_columns = {});

// Форматирует числовую версию сервера PostgreSQL (PQserverVersion) в строку
// (например, 160004 -> "16.4", 90605 -> "9.6.5"; перевод postgres.py:246-250).
[[nodiscard]] std::string format_pg_server_version(int numver);

// ============================================================================
// Хелпер синхронного ожидания std::future (аналог rust/src/database/postgres/helpers.rs)
// ============================================================================

// Ожидает завершения std::future<T> с быстрой проверкой готовности без лишней блокировки.
template <typename T>
T block_on_future(std::future<T>& fut) {
  if (fut.wait_for(std::chrono::seconds(0)) == std::future_status::ready) {
    return fut.get();
  }
  return fut.get();
}

// ============================================================================
// PostgresConnection и PostgresCursor (libpq при сборке с PCP_HAS_POSTGRES)
// ============================================================================

class PostgresConnection;

// Курсор PostgreSQL, выполняющий параметризованные запросы через libpq PQexecParams.
class PostgresCursor final : public Cursor {
 public:
  explicit PostgresCursor(PostgresConnection& conn);
  ~PostgresCursor() override;

  PostgresCursor(const PostgresCursor&) = delete;
  PostgresCursor& operator=(const PostgresCursor&) = delete;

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

  void close() override;
  [[nodiscard]] bool is_closed() const noexcept override { return closed_; }

 private:
  void ensure_open() const;
  void reset_result_state();

#ifdef PCP_HAS_POSTGRES
  void execute_rewritten(const std::string& pg_sql,
                         const SqlParams& params,
                         bool ensure_txn);
#endif

  PostgresConnection& conn_;
  std::vector<ColumnDescription> description_;
  std::vector<SqlRow> rows_;
  std::size_t row_pos_ = 0;
  int64_t rowcount_ = -1;
  bool closed_ = false;
};

// Соединение PostgreSQL, владеющее дескриптором PGconn* (libpq).
class PostgresConnection final : public Connection {
 public:
  explicit PostgresConnection(const std::string& conninfo);
  ~PostgresConnection() override;

  PostgresConnection(const PostgresConnection&) = delete;
  PostgresConnection& operator=(const PostgresConnection&) = delete;

  [[nodiscard]] std::unique_ptr<Cursor> cursor() override;
  void close() override;
  void commit() override;
  void rollback() override;

  [[nodiscard]] bool in_transaction() const noexcept override;
  [[nodiscard]] bool is_closed() const noexcept override;

  void set_autocommit(bool autocommit) override;
  [[nodiscard]] bool autocommit() const noexcept override { return autocommit_; }

  void set_isolation_level(std::optional<IsolationLevel> level) override;
  [[nodiscard]] IsolationLevel isolation_level() const noexcept {
    return isolation_level_;
  }

  [[nodiscard]] int server_version_num() const noexcept override;

  // Запускает явную транзакцию с текущим уровнем изоляции, если соединение
  // не в режиме autocommit и сейчас не находится в транзакции.
  void ensure_transaction_started();

#ifdef PCP_HAS_POSTGRES
  [[nodiscard]] PGconn* raw_handle() const noexcept { return conn_; }
#endif

 private:
  void ensure_open() const;

#ifdef PCP_HAS_POSTGRES
  void exec_control_command(const char* sql);

  PGconn* conn_ = nullptr;
#endif

  bool autocommit_ = false;
  IsolationLevel isolation_level_ = IsolationLevel::REPEATABLE_READ;
  bool closed_ = true;
};

// ============================================================================
// PostgresEngine (перевод synapse/storage/engines/postgres.py:PostgresEngine)
// ============================================================================

class PostgresEngine final : public DatabaseEngine {
 public:
  explicit PostgresEngine(
      const config::DatabaseConnectionConfig& database_config);
  ~PostgresEngine() override = default;

  [[nodiscard]] std::string_view module_name() const noexcept override {
    return "psycopg2";
  }

  [[nodiscard]] bool single_threaded() const noexcept override { return false; }
  [[nodiscard]] bool can_native_upsert() const noexcept override { return true; }
  [[nodiscard]] bool supports_using_any_list() const noexcept override {
    return true;
  }
  [[nodiscard]] bool supports_returning() const noexcept override { return true; }
  [[nodiscard]] bool is_postgres() const noexcept override { return true; }

  [[nodiscard]] bool is_deadlock(
      const std::exception& error) const noexcept override;
  [[nodiscard]] bool is_connection_closed(
      const Connection& conn) const noexcept override;

  // Переводит `?` в `$1, $2, ...` вне строковых литералов и комментариев.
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

  // Запрашивает (datcollate, datctype) текущей БД из pg_database.
  [[nodiscard]] std::pair<std::string, std::string> get_db_locale(
      Cursor& txn) const;

  void check_database(Connection& db_conn,
                      bool allow_outdated_version = false) const override;
  void check_new_database(Cursor& txn) const override;
  void on_new_connection(Connection& db_conn) const override;

  [[nodiscard]] std::string server_version() const override;
  [[nodiscard]] std::string_view row_id_name() const noexcept override {
    return "ctid";
  }
  [[nodiscard]] std::string_view auto_increment_primary_key_sql()
      const noexcept override {
    return "BIGINT PRIMARY KEY GENERATED ALWAYS AS IDENTITY";
  }

  [[nodiscard]] std::unique_ptr<Connection> open_connection(
      bool init_connection = true) const override;

  // Геттеры конфигурации движка PostgreSQL.
  [[nodiscard]] bool synchronous_commit() const noexcept {
    return synchronous_commit_;
  }
  [[nodiscard]] std::optional<int64_t> statement_timeout_ms() const noexcept {
    return statement_timeout_ms_;
  }
  [[nodiscard]] std::optional<int64_t> idle_in_transaction_session_timeout_ms()
      const noexcept {
    return idle_in_transaction_session_timeout_ms_;
  }
  [[nodiscard]] bool allow_unsafe_locale() const noexcept {
    return allow_unsafe_locale_;
  }
  [[nodiscard]] IsolationLevel default_isolation_level() const noexcept {
    return default_isolation_level_;
  }
  [[nodiscard]] std::optional<int> cached_server_version_num() const noexcept {
    const int v = version_.load(std::memory_order_acquire);
    return (v > 0) ? std::optional<int>(v) : std::nullopt;
  }

 private:
  bool synchronous_commit_ = true;
  std::optional<int64_t> statement_timeout_ms_ = DEFAULT_PG_STATEMENT_TIMEOUT_MS;
  std::optional<int64_t> idle_in_transaction_session_timeout_ms_ =
      DEFAULT_PG_IDLE_IN_TRANSACTION_SESSION_TIMEOUT_MS;
  bool allow_unsafe_locale_ = false;
  IsolationLevel default_isolation_level_ = IsolationLevel::REPEATABLE_READ;
  mutable std::atomic<int> version_{0};
};

}  // namespace pcp::storage::engines

namespace pcp::storage {
using engines::PostgresConnection;
using engines::PostgresCursor;
using engines::PostgresEngine;
}  // namespace pcp::storage
