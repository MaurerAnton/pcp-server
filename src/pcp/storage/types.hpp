#pragma once

// Базовые типы, интерфейсы курсора/соединения, иерархия исключений DB-API2
// и абстрактный базовый класс движка базы данных PCP Server.
// Перевод synapse/storage/types.py, synapse/storage/engines/_base.py и
// synapse/storage/engines/__init__.py Matrix Synapse v1.167.1.

#include "pcp/config/database.hpp"
#include "pcp/pch.hpp"

#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <variant>
#include <vector>

namespace pcp::storage {

// ============================================================================
// Константы и перечисления (synapse/storage/engines/_base.py)
// ============================================================================

// Заполнитель первичного ключа с автоинкрементом, заменяемый движком БД при
// выполнении SQL-скриптов миграции схемы.
inline constexpr std::string_view AUTO_INCREMENT_PRIMARY_KEYPLACEHOLDER =
    "$%AUTO_INCREMENT_PRIMARY_KEY%$";

// Уровни изоляции транзакций БД (synapse/storage/engines/_base.py).
enum class IsolationLevel : int {
  READ_COMMITTED = 1,
  REPEATABLE_READ = 2,
  SERIALIZABLE = 3,
};

// ============================================================================
// Типы значений и строк SQL (параметризованные запросы и результаты)
// ============================================================================

// Типизированное значение SQL-параметра или ячейки результата.
using SqlValue = std::variant<
    std::monostate,
    int64_t,
    double,
    std::string,
    std::vector<uint8_t>,
    bool>;

// Позиционная строка результата SQL-запроса.
using SqlRow = std::vector<SqlValue>;

// Именованная строка результата SQL-запроса (имя столбца -> значение).
using SqlNamedRow = std::unordered_map<std::string, SqlValue>;

// Позиционные параметры SQL-запроса (`?` на SQLite и автоматически `$1..$N` на PostgreSQL).
using SqlParams = std::vector<SqlValue>;

// Именованные параметры SQL-запроса (`:name` или `%(name)s`).
using SqlNamedParams = std::unordered_map<std::string, SqlValue>;

// Константа SQL NULL для явной передачи в списки параметров.
inline constexpr std::monostate SQL_NULL{};

// ============================================================================
// Вспомогательные функции извлечения и преобразования SqlValue
// ============================================================================

// Проверяет, содержит ли SqlValue значение SQL NULL (std::monostate).
[[nodiscard]] bool sql_is_null(const SqlValue& value) noexcept;

// Извлекает целое 64-битное значение из SqlValue (NULL -> default_val).
[[nodiscard]] int64_t sql_as_int(const SqlValue& value, int64_t default_val = 0);

// Извлекает число с плавающей точкой из SqlValue (NULL -> default_val).
[[nodiscard]] double sql_as_double(const SqlValue& value, double default_val = 0.0);

// Извлекает строковое представление из SqlValue (NULL -> default_val).
[[nodiscard]] std::string sql_as_str(const SqlValue& value,
                                     std::string_view default_val = "");

// Извлекает логическое значение из SqlValue (NULL -> default_val).
[[nodiscard]] bool sql_as_bool(const SqlValue& value, bool default_val = false);

// Извлекает бинарный буфер из SqlValue (NULL -> пустой вектор).
[[nodiscard]] std::vector<uint8_t> sql_as_bytes(const SqlValue& value);

// Опциональные геттеры: возвращают std::nullopt для SQL NULL.
[[nodiscard]] std::optional<int64_t> sql_as_opt_int(const SqlValue& value);
[[nodiscard]] std::optional<double> sql_as_opt_double(const SqlValue& value);
[[nodiscard]] std::optional<std::string> sql_as_opt_str(const SqlValue& value);
[[nodiscard]] std::optional<bool> sql_as_opt_bool(const SqlValue& value);
[[nodiscard]] std::optional<std::vector<uint8_t>> sql_as_opt_bytes(
    const SqlValue& value);

// Преобразует SqlValue в pcp::Json.
[[nodiscard]] pcp::Json sql_to_json(const SqlValue& value);

// Преобразует pcp::Json в SqlValue (объекты и массивы сериализуются в JSON-строку).
[[nodiscard]] SqlValue sql_from_json(const pcp::Json& json);

// Форматирует SqlValue для отладочного логирования с ограничением длины.
[[nodiscard]] std::string sql_value_debug_str(const SqlValue& value,
                                              std::size_t max_len = 1000);

// ============================================================================
// Валидация SQL-идентификаторов и разбор именованных параметров
// ============================================================================

// Проверяет простой SQL-идентификатор: ^[A-Za-z_][A-Za-z0-9_]{0,127}$.
[[nodiscard]] bool is_valid_sql_identifier(std::string_view ident) noexcept;

// Проверяет составной SQL-идентификатор вида `ident` или `schema.ident`.
[[nodiscard]] bool is_valid_sql_qualified_identifier(
    std::string_view ident) noexcept;

// Проверяет идентификатор и выбрасывает ProgrammingError при нарушении.
void validate_sql_identifier(std::string_view ident,
                             std::string_view kind = "identifier",
                             bool allow_qualified = false);

// Преобразует запрос с именованными параметрами (`:name` или `%(name)s`) вне
// строковых литералов и комментариев в запрос с позиционными `?` и вектор SqlParams.
[[nodiscard]] std::pair<std::string, SqlParams> rewrite_named_params_to_positional(
    std::string_view sql,
    const SqlNamedParams& named_params);

// ============================================================================
// Иерархия исключений DB-API2 (PEP-249, synapse/storage/types.py,
// rust/src/database/postgres/errors.rs, synapse/storage/engines/_base.py)
// ============================================================================

// Предупреждение базы данных (PEP-249 Warning).
class DatabaseWarning : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// Базовый класс всех ошибок работы с базой данных (PEP-249 Error).
class DbError : public std::runtime_error {
 public:
  explicit DbError(const std::string& msg,
                   std::optional<std::string> pgcode_in = std::nullopt,
                   int sqlite_code_in = 0,
                   int sqlite_extended_code_in = 0);

  [[nodiscard]] const std::optional<std::string>& sqlstate() const noexcept {
    return pgcode;
  }

  // 5-символьный SQLSTATE PostgreSQL (если ошибка поступила от сервера PostgreSQL).
  std::optional<std::string> pgcode;
  // Первичный и расширенный коды ошибок SQLite3 (если ошибка от SQLite3).
  int sqlite_code = 0;
  int sqlite_extended_code = 0;
};

// Ошибка драйвера БД без участия сервера (закрытое соединение, неверный DSN и т.п.).
class InterfaceError : public DbError {
 public:
  using DbError::DbError;
};

// Ошибка на стороне СУБД (PEP-249 DatabaseError).
class DatabaseError : public DbError {
 public:
  using DbError::DbError;
};

// Ошибка некорректных данных (переполнение, неверный формат даты, NUL в строке).
class DataError : public DatabaseError {
 public:
  using DatabaseError::DatabaseError;
};

// Операционная ошибка, как правило допускающая повтор (обрыв соединения, deadlock,
// serialization failure 40001/40P01, SQLITE_BUSY/LOCKED, нехватка ресурсов).
class OperationalError : public DatabaseError {
 public:
  using DatabaseError::DatabaseError;
};

// Нарушение ограничений целостности (UNIQUE, FOREIGN KEY, CHECK, NOT NULL).
class IntegrityError : public DatabaseError {
 public:
  using DatabaseError::DatabaseError;
};

// Внутренняя ошибка СУБД.
class InternalError : public DatabaseError {
 public:
  using DatabaseError::DatabaseError;
};

// Ошибка в SQL-запросе или схеме (синтаксис, дубликат таблицы/индекса, нет прав).
class ProgrammingError : public DatabaseError {
 public:
  using DatabaseError::DatabaseError;
};

// Запрошенная операция не поддерживается данным движком или сборкой.
class NotSupportedError : public DatabaseError {
 public:
  using DatabaseError::DatabaseError;
};

// Ошибка некорректной настройки базы данных (кодировка, локаль/collation и т.д.).
class IncorrectDatabaseSetup : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// ============================================================================
// Описание столбца и абстрактные интерфейсы Cursor / Connection (PEP-249)
// ============================================================================

// Метаданные одного столбца результата (аналог элемента Cursor.description).
struct ColumnDescription {
  std::string name;
  int type_code = 0;
  bool nullable = true;
};

// Абстрактный интерфейс курсора БД (перевод synapse.storage.types.Cursor).
class Cursor {
 public:
  virtual ~Cursor() = default;

  // Выполняет один SQL-запрос с позиционными параметрами (`?`).
  virtual void execute(std::string_view sql, const SqlParams& params = {}) = 0;

  // Выполняет один SQL-запрос с именованными параметрами (`:name` / `%(name)s`).
  virtual void execute_named(std::string_view sql, const SqlNamedParams& params);

  // Выполняет один SQL-запрос последовательно для каждого набора параметров.
  virtual void executemany(std::string_view sql,
                           const std::vector<SqlParams>& param_sets);

  // Выполняет SQL-скрипт, содержащий несколько инструкций, разделённых `;`.
  virtual void executescript(std::string_view script) = 0;

  // Возвращает следующую строку результата или std::nullopt при достижении конца.
  [[nodiscard]] virtual std::optional<SqlRow> fetchone() = 0;

  // Возвращает до `size` следующих строк результата.
  [[nodiscard]] virtual std::vector<SqlRow> fetchmany(std::size_t size = 1) = 0;

  // Возвращает все оставшиеся строки результата.
  [[nodiscard]] virtual std::vector<SqlRow> fetchall() = 0;

  // Возвращает следующую строку в виде словаря (имя столбца -> SqlValue).
  [[nodiscard]] virtual std::optional<SqlNamedRow> fetchone_named();

  // Возвращает все оставшиеся строки в виде словарей (имя столбца -> SqlValue).
  [[nodiscard]] virtual std::vector<SqlNamedRow> fetchall_named();

  // Описание столбцов последнего результата (пустой вектор, если строк не было).
  [[nodiscard]] virtual const std::vector<ColumnDescription>& description()
      const noexcept = 0;

  // Количество строк, затронутых последним запросом (-1 если не определено).
  [[nodiscard]] virtual int64_t rowcount() const noexcept = 0;

  // Идентификатор последней вставленной строки (rowid для SQLite; 0 если неприменимо).
  [[nodiscard]] virtual int64_t lastrowid() const noexcept { return 0; }

  // Закрывает курсор и освобождает подготовленные выражения/результаты.
  virtual void close() = 0;

  // Возвращает true, если курсор был закрыт.
  [[nodiscard]] virtual bool is_closed() const noexcept = 0;
};

// Абстрактный интерфейс соединения с БД (перевод synapse.storage.types.Connection).
class Connection {
 public:
  virtual ~Connection() = default;

  // Создаёт новый курсор на данном соединении.
  [[nodiscard]] virtual std::unique_ptr<Cursor> cursor() = 0;

  // Закрывает соединение с базой данных.
  virtual void close() = 0;

  // Фиксирует текущую транзакцию (безопасный no-op, если транзакция не открыта).
  virtual void commit() = 0;

  // Откатывает текущую транзакцию (безопасный no-op, если транзакция не открыта).
  virtual void rollback() = 0;

  // Возвращает true, если соединение находится внутри открытой транзакции.
  [[nodiscard]] virtual bool in_transaction() const noexcept = 0;

  // Возвращает true, если соединение закрыто или потеряно.
  [[nodiscard]] virtual bool is_closed() const noexcept = 0;

  // Переключает режим autocommit (для SQLite является no-op).
  virtual void set_autocommit(bool autocommit) = 0;
  [[nodiscard]] virtual bool autocommit() const noexcept = 0;

  // Устанавливает уровень изоляции транзакций (std::nullopt — по умолчанию).
  virtual void set_isolation_level(std::optional<IsolationLevel> level) = 0;

  // Управление точками сохранения (SAVEPOINT / RELEASE / ROLLBACK TO).
  virtual void savepoint(std::string_view name);
  virtual void release_savepoint(std::string_view name);
  virtual void rollback_to_savepoint(std::string_view name);

  // Удобный метод выполнения одиночного SQL-запроса (как sqlite3.Connection.execute).
  void execute(std::string_view sql, const SqlParams& params = {});

  // Удобный метод выполнения многострочного SQL-скрипта.
  virtual void executescript(std::string_view script);

  // Возвращает числовую версию сервера БД (например, 160004 или 3045001).
  [[nodiscard]] virtual int server_version_num() const noexcept = 0;
};

// RAII-охранник транзакции соединения (аналог `with conn:` из PEP-249).
// Фиксирует транзакцию при нормальном выходе и откатывает при исключении.
class ScopedTransaction {
 public:
  explicit ScopedTransaction(Connection& conn) noexcept;
  ~ScopedTransaction() noexcept;

  ScopedTransaction(const ScopedTransaction&) = delete;
  ScopedTransaction& operator=(const ScopedTransaction&) = delete;

  void commit();
  void rollback();

 private:
  Connection& conn_;
  int initial_uncaught_exceptions_ = 0;
  bool finished_ = false;
};

// RAII-охранник точки сохранения SAVEPOINT.
class ScopedSavepoint {
 public:
  ScopedSavepoint(Connection& conn, std::string name);
  ~ScopedSavepoint() noexcept;

  ScopedSavepoint(const ScopedSavepoint&) = delete;
  ScopedSavepoint& operator=(const ScopedSavepoint&) = delete;

  void release();
  void rollback();

 private:
  Connection& conn_;
  std::string name_;
  int initial_uncaught_exceptions_ = 0;
  bool finished_ = false;
};

// ============================================================================
// DatabaseEngine — абстрактный базовый класс движка БД
// (перевод synapse/storage/engines/_base.py и __init__.py)
// ============================================================================

class DatabaseEngine {
 public:
  explicit DatabaseEngine(config::DatabaseConnectionConfig database_config);
  virtual ~DatabaseEngine() = default;

  DatabaseEngine(const DatabaseEngine&) = delete;
  DatabaseEngine& operator=(const DatabaseEngine&) = delete;

  // Имя модуля драйвера ("sqlite3" или "psycopg2").
  [[nodiscard]] virtual std::string_view module_name() const noexcept = 0;

  // Требует ли движок однопоточного доступа (true для SQLite3, false для PostgreSQL).
  [[nodiscard]] virtual bool single_threaded() const noexcept = 0;

  // Поддерживает ли движок нативный UPSERT (`INSERT ... ON CONFLICT DO UPDATE`).
  [[nodiscard]] virtual bool can_native_upsert() const noexcept = 0;

  // Поддерживает ли движок конструкцию `col = ANY(?)` со списком/массивом.
  [[nodiscard]] virtual bool supports_using_any_list() const noexcept = 0;

  // Поддерживает ли движок предложение `RETURNING` в INSERT/UPDATE/DELETE.
  [[nodiscard]] virtual bool supports_returning() const noexcept = 0;

  // Быстрая проверка конкретного семейства СУБД без RTTI.
  [[nodiscard]] virtual bool is_sqlite() const noexcept { return false; }
  [[nodiscard]] virtual bool is_postgres() const noexcept { return false; }

  // Проверяет, является ли исключение взаимоблокировкой или конфликтом сериализации.
  [[nodiscard]] virtual bool is_deadlock(
      const std::exception& error) const noexcept = 0;

  // Проверяет, закрыто или разорвано ли соединение с БД.
  [[nodiscard]] virtual bool is_connection_closed(
      const Connection& conn) const noexcept = 0;

  // Преобразует заполнители параметров SQL (`?` -> `$1..$N` для PostgreSQL).
  [[nodiscard]] virtual std::string convert_param_style(
      std::string_view sql) const = 0;

  // Блокирует таблицу в эксклюзивном режиме внутри транзакции (no-op для SQLite3).
  virtual void lock_table(Cursor& txn, std::string_view table) const = 0;

  // Проверяет, находится ли соединение внутри транзакции.
  [[nodiscard]] virtual bool in_transaction(
      const Connection& conn) const noexcept = 0;

  // Пытается переключить режим autocommit соединения (no-op для SQLite3).
  virtual void attempt_to_set_autocommit(Connection& conn,
                                         bool autocommit) const = 0;

  // Пытается установить уровень изоляции транзакций соединения (no-op для SQLite3).
  virtual void attempt_to_set_isolation_level(
      Connection& conn,
      std::optional<IsolationLevel> isolation_level) const = 0;

  // Выполняет многострочный SQL-скрипт с подстановкой AUTO_INCREMENT-заполнителя.
  // Текущая транзакция фиксируется до запуска скрипта; новая транзакция скрипта
  // остаётся открытой на ответственности вызывающей стороны.
  virtual void execute_script(Cursor& cursor, std::string_view script) const = 0;

  // Псевдоним в стиле upstream Python (`BaseDatabaseEngine.executescript`).
  void executescript(Cursor& cursor, std::string_view script) const {
    execute_script(cursor, script);
  }

  // Читает SQL-скрипт из файла и выполняет его через execute_script().
  void execute_script_file(Cursor& cursor,
                           const std::filesystem::path& filepath) const;

  // Проверяет версию сервера, кодировку и локаль существующей или новой БД.
  virtual void check_database(Connection& db_conn,
                              bool allow_outdated_version = false) const = 0;

  // Выполняет строгие проверки для вновь инициализируемой базы данных.
  virtual void check_new_database(Cursor& txn) const = 0;

  // Настраивает новое соединение после открытия (PRAGMA/функции/таймауты/изоляция).
  virtual void on_new_connection(Connection& db_conn) const = 0;

  // Возвращает строку версии сервера БД (например, "3.45.1" или "16.4").
  [[nodiscard]] virtual std::string server_version() const = 0;

  // Возвращает имя системного идентификатора строки ("rowid" или "ctid").
  [[nodiscard]] virtual std::string_view row_id_name() const noexcept = 0;

  // Возвращает DDL-выражение автоинкрементного первичного ключа для данного движка.
  [[nodiscard]] virtual std::string_view auto_increment_primary_key_sql()
      const noexcept = 0;

  // Открывает новое нативное соединение с базой данных по конфигурации движка.
  // При init_connection == true автоматически вызывает on_new_connection().
  [[nodiscard]] virtual std::unique_ptr<Connection> open_connection(
      bool init_connection = true) const = 0;

  // Возвращает конфигурацию подключения, связанную с движком.
  [[nodiscard]] const config::DatabaseConnectionConfig& config() const noexcept {
    return config_;
  }

 protected:
  // Заменяет все вхождения AUTO_INCREMENT_PRIMARY_KEYPLACEHOLDER в скрипте.
  [[nodiscard]] static std::string replace_auto_increment_placeholder(
      std::string_view script,
      std::string_view replacement);

  config::DatabaseConnectionConfig config_;
};

// Псевдоним для совместимости с именем класса в upstream Synapse.
using BaseDatabaseEngine = DatabaseEngine;

// Фабрика создания движка БД по конфигурации подключения
// (перевод synapse/storage/engines/__init__.py:create_engine).
[[nodiscard]] std::unique_ptr<DatabaseEngine> create_engine(
    const config::DatabaseConnectionConfig& database_config);

// Реэкспорт базовых символов движков в пространство имён pcp::storage::engines.
namespace engines {
using pcp::storage::AUTO_INCREMENT_PRIMARY_KEYPLACEHOLDER;
using pcp::storage::BaseDatabaseEngine;
using pcp::storage::create_engine;
using pcp::storage::DatabaseEngine;
using pcp::storage::IncorrectDatabaseSetup;
using pcp::storage::IsolationLevel;
}  // namespace engines

}  // namespace pcp::storage
