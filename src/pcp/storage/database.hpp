#pragma once

// Слой транзакций, пула соединений и вспомогательных SQL-операций PCP Server.
// Перевод synapse/storage/database.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/errors.hpp"
#include "pcp/config/database.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/logging/context.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/iterutils.hpp"

#include <atomic>
#include <chrono>
#include <concepts>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <ios>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pcp::storage {

// ============================================================================
// Константы и метрики Prometheus (synapse/storage/database.py)
// ============================================================================

// Максимальный идентификатор транзакции до сброса счётчика (2^63 - 1).
inline constexpr std::int64_t MAX_TXN_ID = std::numeric_limits<std::int64_t>::max();

// Максимальная длина отладочного представления параметров SQL в DEBUG-логах.
inline constexpr std::size_t MAX_SQL_VALUE_LOG_LENGTH = 1000;

// Максимальное число повторных попыток транзакции при OperationalError/deadlock.
inline constexpr int MAX_TRANSACTION_ATTEMPTS = 5;

// Таблицы, для которых уникальный индекс добавляется фоновым обновлением:
// имя таблицы -> имя фонового обновления (UNIQUE_INDEX_BACKGROUND_UPDATES).
[[nodiscard]] const std::unordered_map<std::string, std::string>&
unique_index_background_updates();

// Глобальные метрики Prometheus подсистемы хранилища (без SIOF).
[[nodiscard]] pcp::metrics::Histogram& sql_scheduling_timer();
[[nodiscard]] pcp::metrics::Histogram& sql_query_timer();
[[nodiscard]] pcp::metrics::Counter& sql_txn_count();
[[nodiscard]] pcp::metrics::Counter& sql_txn_duration();

// Упорядоченный словарь «имя столбца -> SqlValue» для методов simple_*.
using SqlKeyValues = std::map<std::string, SqlValue>;

// Список обратных вызовов после успешного завершения или ошибки транзакции.
using TxnCallback = std::function<void()>;
using TxnCallbackList = std::vector<TxnCallback>;

// ============================================================================
// Свободные хелперы построения параметризованных SQL-предикатов
// ============================================================================

// Строит параметризованный предикат `column IN (?, ...)` (SQLite) или
// `column = ANY(?)` / `column != ALL(?)` (PostgreSQL).
// Для пустого списка возвращает ("FALSE", {}) или ("TRUE", {}) при negative == true.
[[nodiscard]] std::pair<std::string, SqlParams> make_in_list_sql_clause(
    const DatabaseEngine& database_engine,
    std::string_view column,
    const SqlParams& values,
    bool negative = false);

// Типизированная перегрузка для векторов std::string, std::string_view, int/int64_t и др.
template <typename T>
  requires(!std::same_as<std::remove_cvref_t<T>, SqlValue> &&
           (std::constructible_from<SqlValue, const T&> ||
            std::integral<std::remove_cvref_t<T>> ||
            std::same_as<std::remove_cvref_t<T>, std::string_view>))
[[nodiscard]] std::pair<std::string, SqlParams> make_in_list_sql_clause(
    const DatabaseEngine& database_engine,
    std::string_view column,
    const std::vector<T>& values,
    bool negative = false) {
  SqlParams converted;
  converted.reserve(values.size());
  for (const auto& item : values) {
    if constexpr (std::same_as<std::remove_cvref_t<T>, bool>) {
      converted.emplace_back(static_cast<bool>(item));
    } else if constexpr (std::integral<std::remove_cvref_t<T>>) {
      converted.emplace_back(static_cast<int64_t>(item));
    } else if constexpr (std::same_as<std::remove_cvref_t<T>, std::string_view>) {
      converted.emplace_back(std::string(item));
    } else {
      converted.emplace_back(item);
    }
  }
  return make_in_list_sql_clause(database_engine, column, converted, negative);
}

// Строит предикат проверки вхождения кортежа столбцов в набор кортежей:
// для 0 столбцов — "TRUE"/"FALSE", для 1 столбца — делегирует make_in_list_sql_clause,
// для >= 2 столбцов — `(c1,c2) IN (VALUES (?,?),...)` (совместимо с SQLite и PostgreSQL).
[[nodiscard]] std::pair<std::string, SqlParams> make_tuple_in_list_sql_clause(
    const DatabaseEngine& database_engine,
    const std::vector<std::string>& columns,
    const std::vector<SqlRow>& tuples);

// Строит кортежное сравнение вида `(a, b) > (?, ?)` с позиционными параметрами.
[[nodiscard]] std::pair<std::string, SqlParams> make_tuple_comparison_clause(
    const std::vector<std::pair<std::string, SqlValue>>& keys);

// Возвращает LIKE-шаблон для локальных пользователей хоумсервера (`@%:<server_name>`).
[[nodiscard]] std::string user_is_local_like_pattern(std::string_view server_name);
[[nodiscard]] std::string user_is_local_like_pattern(
    const config::HomeServerConfig& config);

// ============================================================================
// LoggingTransaction — прокси-курсор транзакции с логированием, трассировкой,
// метриками, колбэками и всеми simple_*_txn операциями
// ============================================================================

class LoggingTransaction final : public Cursor {
 public:
  using UnsafeUpsertPredicate = std::function<bool(std::string_view)>;

  LoggingTransaction(
      std::unique_ptr<Cursor> txn,
      std::string name,
      std::string server_name,
      const DatabaseEngine& database_engine,
      TxnCallbackList* after_callbacks = nullptr,
      TxnCallbackList* async_after_callbacks = nullptr,
      TxnCallbackList* exception_callbacks = nullptr,
      UnsafeUpsertPredicate is_unsafe_to_upsert = nullptr);

  ~LoggingTransaction() override;

  LoggingTransaction(const LoggingTransaction&) = delete;
  LoggingTransaction& operator=(const LoggingTransaction&) = delete;

  // --- Регистрация пост-транзакционных колбэков ---

  // Регистрирует синхронный колбэк, вызываемый после успешного commit().
  void call_after(TxnCallback callback);

  template <typename F, typename... Args>
    requires(sizeof...(Args) > 0 && std::invocable<F, Args...>)
  void call_after(F&& callback, Args&&... args) {
    call_after([fn = std::forward<F>(callback),
                tup = std::make_tuple(std::forward<Args>(args)...)]() mutable {
      std::apply(std::move(fn), std::move(tup));
    });
  }

  // Регистрирует колбэк внешней инвалидации, выполняемый до call_after() после commit().
  void async_call_after(TxnCallback callback);

  template <typename F, typename... Args>
    requires(sizeof...(Args) > 0 && std::invocable<F, Args...>)
  void async_call_after(F&& callback, Args&&... args) {
    async_call_after([fn = std::forward<F>(callback),
                      tup = std::make_tuple(std::forward<Args>(args)...)]() mutable {
      std::apply(std::move(fn), std::move(tup));
    });
  }

  // Регистрирует колбэк, вызываемый при окончательной ошибке транзакции.
  void call_on_exception(TxnCallback callback);

  template <typename F, typename... Args>
    requires(sizeof...(Args) > 0 && std::invocable<F, Args...>)
  void call_on_exception(F&& callback, Args&&... args) {
    call_on_exception([fn = std::forward<F>(callback),
                       tup = std::make_tuple(std::forward<Args>(args)...)]() mutable {
      std::apply(std::move(fn), std::move(tup));
    });
  }

  // --- Интерфейс Cursor (PEP-249) ---

  void execute(std::string_view sql, const SqlParams& params = {}) override;
  void execute_named(std::string_view sql, const SqlNamedParams& params) override;
  void executemany(std::string_view sql,
                   const std::vector<SqlParams>& param_sets) override;
  void executescript(std::string_view script) override;

  // Пакетное выполнение запроса для набора параметров (аналог psycopg2.extras.execute_batch).
  void execute_batch(std::string_view sql,
                     const std::vector<SqlParams>& param_sets);

  // Параметризованное пакетное расширение `VALUES ?` в многострочные кортежи
  // (аналог psycopg2.extras.execute_values с разбиением на страницы page_size).
  std::vector<SqlRow> execute_values(
      std::string_view sql,
      const std::vector<SqlParams>& values,
      const std::optional<std::string>& template_str = std::nullopt,
      bool fetch = true,
      std::size_t page_size = 100);

  [[nodiscard]] std::optional<SqlRow> fetchone() override;
  [[nodiscard]] std::vector<SqlRow> fetchmany(std::size_t size = 1) override;
  [[nodiscard]] std::vector<SqlRow> fetchall() override;
  [[nodiscard]] std::optional<SqlNamedRow> fetchone_named() override;
  [[nodiscard]] std::vector<SqlNamedRow> fetchall_named() override;

  [[nodiscard]] const std::vector<ColumnDescription>& description()
      const noexcept override;
  [[nodiscard]] int64_t rowcount() const noexcept override;
  [[nodiscard]] int64_t lastrowid() const noexcept override;

  void close() override;
  [[nodiscard]] bool is_closed() const noexcept override;

  // --- Свойства транзакции ---

  [[nodiscard]] const std::string& name() const noexcept { return name_; }
  [[nodiscard]] const std::string& server_name() const noexcept {
    return server_name_;
  }
  [[nodiscard]] const DatabaseEngine& database_engine() const noexcept {
    return database_engine_;
  }
  [[nodiscard]] Cursor& raw_cursor() noexcept { return *txn_; }

  // --- Методы построения IN-предикатов на базе движка транзакции ---

  [[nodiscard]] std::pair<std::string, SqlParams> make_in_list_sql_clause(
      std::string_view column,
      const SqlParams& values,
      bool negative = false) const;

  template <typename T>
    requires(!std::same_as<std::remove_cvref_t<T>, SqlValue> &&
             (std::constructible_from<SqlValue, const T&> ||
              std::integral<std::remove_cvref_t<T>> ||
              std::same_as<std::remove_cvref_t<T>, std::string_view>))
  [[nodiscard]] std::pair<std::string, SqlParams> make_in_list_sql_clause(
      std::string_view column,
      const std::vector<T>& values,
      bool negative = false) const {
    return pcp::storage::make_in_list_sql_clause(
        database_engine_, column, values, negative);
  }

  [[nodiscard]] std::pair<std::string, SqlParams> make_tuple_in_list_sql_clause(
      const std::vector<std::string>& columns,
      const std::vector<SqlRow>& tuples) const;

  // --- Все транзакционные simple_*_txn операции ---

  [[nodiscard]] std::optional<SqlRow> simple_select_one_txn(
      std::string_view table,
      const SqlKeyValues& keyvalues,
      const std::vector<std::string>& retcols,
      bool allow_none = false);

  [[nodiscard]] std::optional<SqlValue> simple_select_one_onecol_txn(
      std::string_view table,
      const SqlKeyValues& keyvalues,
      std::string_view retcol,
      bool allow_none = false);

  [[nodiscard]] std::vector<SqlValue> simple_select_onecol_txn(
      std::string_view table,
      const SqlKeyValues& keyvalues,
      std::string_view retcol);

  [[nodiscard]] std::vector<SqlRow> simple_select_list_txn(
      std::string_view table,
      const SqlKeyValues& keyvalues,
      const std::vector<std::string>& retcols);

  [[nodiscard]] std::vector<SqlRow> simple_select_list_paginate_txn(
      std::string_view table,
      std::string_view orderby,
      int64_t start,
      int64_t limit,
      const std::vector<std::string>& retcols,
      const SqlKeyValues& filters = {},
      const SqlKeyValues& keyvalues = {},
      const SqlKeyValues& exclude_keyvalues = {},
      std::string_view order_direction = "ASC");

  [[nodiscard]] std::vector<SqlRow> simple_select_many_txn(
      std::string_view table,
      std::string_view column,
      const SqlParams& values,
      const SqlKeyValues& keyvalues,
      const std::vector<std::string>& retcols);

  [[nodiscard]] std::vector<SqlRow> simple_select_many_batch_txn(
      std::string_view table,
      std::string_view column,
      const SqlParams& values,
      const std::vector<std::string>& retcols,
      const SqlKeyValues& keyvalues = {},
      std::size_t batch_size = 100);

  [[nodiscard]] std::vector<SqlRow> simple_search_list_txn(
      std::string_view table,
      const SqlKeyValues& filters,
      const std::vector<std::string>& retcols,
      const SqlKeyValues& keyvalues = {},
      std::string_view orderby = "",
      std::string_view order_direction = "ASC",
      std::optional<int64_t> limit = std::nullopt,
      std::optional<int64_t> offset = std::nullopt);

  [[nodiscard]] std::vector<SqlRow> simple_search_list_txn(
      std::string_view table,
      std::string_view column,
      std::string_view pattern,
      const std::vector<std::string>& retcols,
      const SqlKeyValues& keyvalues = {},
      std::optional<int64_t> limit = std::nullopt);

  void simple_insert_txn(std::string_view table, const SqlKeyValues& values);

  [[nodiscard]] SqlRow simple_insert_returning_txn(
      std::string_view table,
      const SqlKeyValues& values,
      const std::vector<std::string>& returning);

  void simple_insert_many_txn(std::string_view table,
                              const std::vector<std::string>& keys,
                              const std::vector<SqlParams>& values);

  int64_t simple_update_txn(std::string_view table,
                            const SqlKeyValues& keyvalues,
                            const SqlKeyValues& updatevalues);

  void simple_update_many_txn(std::string_view table,
                              const std::vector<std::string>& key_names,
                              const std::vector<SqlParams>& key_values,
                              const std::vector<std::string>& value_names,
                              const std::vector<SqlParams>& value_values);

  void simple_update_one_txn(std::string_view table,
                             const SqlKeyValues& keyvalues,
                             const SqlKeyValues& updatevalues);

  bool simple_upsert_txn(std::string_view table,
                         const SqlKeyValues& keyvalues,
                         const SqlKeyValues& values,
                         const SqlKeyValues& insertion_values = {},
                         std::string_view where_clause = "");

  bool simple_upsert_txn_native_upsert(
      std::string_view table,
      const SqlKeyValues& keyvalues,
      const SqlKeyValues& values,
      const SqlKeyValues& insertion_values = {},
      std::string_view where_clause = "");

  bool simple_upsert_txn_emulated(std::string_view table,
                                  const SqlKeyValues& keyvalues,
                                  const SqlKeyValues& values,
                                  const SqlKeyValues& insertion_values = {},
                                  std::string_view where_clause = "",
                                  bool lock = true);

  void simple_upsert_many_txn(std::string_view table,
                              const std::vector<std::string>& key_names,
                              const std::vector<SqlParams>& key_values,
                              const std::vector<std::string>& value_names,
                              const std::vector<SqlParams>& value_values);

  void simple_upsert_many_txn_native_upsert(
      std::string_view table,
      const std::vector<std::string>& key_names,
      const std::vector<SqlParams>& key_values,
      const std::vector<std::string>& value_names,
      const std::vector<SqlParams>& value_values);

  void simple_upsert_many_txn_emulated(
      std::string_view table,
      const std::vector<std::string>& key_names,
      const std::vector<SqlParams>& key_values,
      const std::vector<std::string>& value_names,
      const std::vector<SqlParams>& value_values);

  int64_t simple_delete_txn(std::string_view table,
                            const SqlKeyValues& keyvalues);

  void simple_delete_one_txn(std::string_view table,
                             const SqlKeyValues& keyvalues);

  int64_t simple_delete_many_txn(std::string_view table,
                                 std::string_view column,
                                 const SqlParams& values,
                                 const SqlKeyValues& keyvalues = {});

  void simple_delete_many_batch_txn(std::string_view table,
                                    const std::vector<std::string>& keys,
                                    const std::vector<SqlParams>& values);

  // Формирует однострочное представление SQL для логирования и трассировки.
  [[nodiscard]] static std::string make_sql_one_line(std::string_view sql);

 private:
  [[nodiscard]] bool table_is_unsafe_to_upsert(std::string_view table) const;

  template <typename Fn>
  decltype(auto) do_execute(std::string_view sql,
                            bool convert_params,
                            const std::string* debug_values,
                            Fn&& fn);

  std::unique_ptr<Cursor> txn_;
  std::string name_;
  std::string server_name_;
  const DatabaseEngine& database_engine_;
  TxnCallbackList* after_callbacks_ = nullptr;
  TxnCallbackList* async_after_callbacks_ = nullptr;
  TxnCallbackList* exception_callbacks_ = nullptr;
  UnsafeUpsertPredicate is_unsafe_to_upsert_;
};

// ============================================================================
// LoggingDatabaseConnection — обёртка соединения, возвращающая LoggingTransaction
// ============================================================================

class LoggingDatabaseConnection final : public Connection {
 public:
  // Колбэк переподключения заёмного соединения: возвращает указатель на новое
  // нативное соединение (обновляя conn_ внутри LoggingDatabaseConnection).
  using ReconnectCallback = std::function<Connection*()>;

  // Владеющий конструктор (используется make_conn).
  LoggingDatabaseConnection(
      std::unique_ptr<Connection> owned_conn,
      const DatabaseEngine& engine,
      std::string default_txn_name,
      std::string server_name,
      LoggingTransaction::UnsafeUpsertPredicate is_unsafe_to_upsert = nullptr);

  // Невладеющий конструктор (используется пулом и prepare_database).
  LoggingDatabaseConnection(
      Connection& borrowed_conn,
      const DatabaseEngine& engine,
      std::string default_txn_name,
      std::string server_name,
      ReconnectCallback reconnect_cb = nullptr,
      LoggingTransaction::UnsafeUpsertPredicate is_unsafe_to_upsert = nullptr);

  ~LoggingDatabaseConnection() override = default;

  LoggingDatabaseConnection(const LoggingDatabaseConnection&) = delete;
  LoggingDatabaseConnection& operator=(const LoggingDatabaseConnection&) = delete;

  // Создаёт LoggingTransaction (виртуальный интерфейс Connection).
  [[nodiscard]] std::unique_ptr<Cursor> cursor() override;

  // Создаёт типизированный LoggingTransaction с явным именем и списками колбэков.
  [[nodiscard]] std::unique_ptr<LoggingTransaction> logging_cursor(
      std::string txn_name = "",
      TxnCallbackList* after_callbacks = nullptr,
      TxnCallbackList* async_after_callbacks = nullptr,
      TxnCallbackList* exception_callbacks = nullptr);

  void close() override;
  void commit() override;
  void rollback() override;

  [[nodiscard]] bool in_transaction() const noexcept override;
  [[nodiscard]] bool is_closed() const noexcept override;

  void set_autocommit(bool autocommit) override;
  [[nodiscard]] bool autocommit() const noexcept override;

  void set_isolation_level(std::optional<IsolationLevel> level) override;
  [[nodiscard]] int server_version_num() const noexcept override;

  // Переустанавливает соединение с БД (аналог _PoolConnection.reconnect).
  void reconnect();

  [[nodiscard]] Connection& raw_connection() noexcept { return *conn_; }
  [[nodiscard]] const Connection& raw_connection() const noexcept { return *conn_; }
  [[nodiscard]] const DatabaseEngine& engine() const noexcept { return engine_; }
  [[nodiscard]] const std::string& default_txn_name() const noexcept {
    return default_txn_name_;
  }
  [[nodiscard]] const std::string& server_name() const noexcept {
    return server_name_;
  }

 private:
  std::unique_ptr<Connection> owned_conn_;
  Connection* conn_ = nullptr;
  const DatabaseEngine& engine_;
  std::string default_txn_name_;
  std::string server_name_;
  ReconnectCallback reconnect_cb_;
  LoggingTransaction::UnsafeUpsertPredicate is_unsafe_to_upsert_;
};

// Открывает новое соединение с БД, выполняет engine.on_new_connection() и
// оборачивает его в LoggingDatabaseConnection (перевод make_conn из database.py).
[[nodiscard]] std::unique_ptr<LoggingDatabaseConnection> make_conn(
    const config::DatabaseConnectionConfig& db_config,
    const DatabaseEngine& engine,
    std::string default_txn_name,
    std::string server_name);

// ============================================================================
// PerformanceCounters — счётчики профилирования транзакций БД
// ============================================================================

class PerformanceCounters {
 public:
  PerformanceCounters() = default;

  void update(const std::string& key, double duration_secs);

  // Возвращает топ-N транзакций по доле времени за интервал в формате Synapse:
  // "name(count): pct%, ...".
  [[nodiscard]] std::string interval(double interval_duration_secs,
                                     std::size_t limit = 3);

 private:
  mutable std::mutex mutex_;
  std::unordered_map<std::string, std::pair<int64_t, double>> current_counters_;
  std::unordered_map<std::string, std::pair<int64_t, double>> previous_counters_;
};

// ============================================================================
// DatabasePool — потокобезопасный пул соединений к одной физической БД
// (перевод synapse/storage/database.py:DatabasePool)
// ============================================================================

class DatabasePool {
 public:
  // Создаёт пул с явным server_name, часами, конфигурацией и движком БД.
  DatabasePool(std::string server_name,
               pcp::util::Clock& clock,
               config::DatabaseConnectionConfig database_config,
               std::shared_ptr<DatabaseEngine> engine,
               bool auto_check_safe_to_upsert = false);

  DatabasePool(std::string server_name,
               pcp::util::Clock& clock,
               config::DatabaseConnectionConfig database_config,
               std::unique_ptr<DatabaseEngine> engine,
               bool auto_check_safe_to_upsert = false);

  // Создаёт пул по корневой конфигурации HomeServerConfig.
  DatabasePool(const config::HomeServerConfig& hs_config,
               pcp::util::Clock& clock,
               config::DatabaseConnectionConfig database_config,
               std::shared_ptr<DatabaseEngine> engine,
               bool auto_check_safe_to_upsert = false);

  DatabasePool(const config::HomeServerConfig& hs_config,
               pcp::util::Clock& clock,
               config::DatabaseConnectionConfig database_config,
               std::unique_ptr<DatabaseEngine> engine,
               bool auto_check_safe_to_upsert = false);

  ~DatabasePool();

  DatabasePool(const DatabasePool&) = delete;
  DatabasePool& operator=(const DatabasePool&) = delete;

  // --- Управление жизненным циклом и метаданные ---

  [[nodiscard]] const std::string& name() const noexcept {
    return database_config_.name;
  }
  [[nodiscard]] const std::string& server_name() const noexcept {
    return server_name_;
  }
  [[nodiscard]] const config::DatabaseConnectionConfig& database_config()
      const noexcept {
    return database_config_;
  }
  [[nodiscard]] const DatabaseEngine& db_engine() const noexcept {
    return *engine_;
  }
  [[nodiscard]] DatabaseEngine& db_engine() noexcept { return *engine_; }
  [[nodiscard]] const DatabaseEngine& engine() const noexcept { return *engine_; }
  [[nodiscard]] std::shared_ptr<DatabaseEngine> engine_ptr() const noexcept {
    return engine_;
  }
  [[nodiscard]] bool is_running() const noexcept {
    return running_.load(std::memory_order_acquire);
  }

  // Передаёт уже открытое/подготовленное соединение (например, SQLite :memory:)
  // под управление пула.
  void adopt_connection(std::unique_ptr<Connection> conn);

  // Запускает периодическое профилирование времени транзакций (каждые 10 секунд).
  void start_profiling();

  // Запускает проверку безопасности нативного UPSERT по таблице background_updates.
  void check_safe_to_upsert();
  void schedule_upsert_safety_check(double delay_sec = 0.0);

  // Проверка и ручное управление списком таблиц, небезопасных для нативного UPSERT.
  [[nodiscard]] bool is_table_unsafe_to_upsert(std::string_view table) const;
  void mark_table_safe_to_upsert(std::string_view table);
  void mark_table_unsafe_to_upsert(std::string_view table);

  // Останавливает фоновые задачи и закрывает пул соединений.
  void stop_background_updates();
  void close();

  // Текущие метрики пула соединений.
  [[nodiscard]] std::size_t active_connections() const noexcept;
  [[nodiscard]] std::size_t idle_connections() const noexcept;
  [[nodiscard]] std::size_t total_connections() const noexcept;
  [[nodiscard]] std::size_t min_connections() const noexcept {
    return min_connections_;
  }
  [[nodiscard]] std::size_t max_connections() const noexcept {
    return max_connections_;
  }

  // --- Выполнение транзакций и операций с соединением ---

  // Выполняет пользовательскую функцию с выделенным из пула LoggingDatabaseConnection.
  template <typename Func>
    requires std::invocable<Func, LoggingDatabaseConnection&>
  auto run_with_connection(
      Func&& func,
      bool db_autocommit = false,
      std::optional<IsolationLevel> isolation_level = std::nullopt)
      -> std::invoke_result_t<Func, LoggingDatabaseConnection&>;

  // Псевдоним в стиле upstream Python (`DatabasePool.runWithConnection`).
  template <typename Func>
    requires std::invocable<Func, LoggingDatabaseConnection&>
  auto runWithConnection(
      Func&& func,
      bool db_autocommit = false,
      std::optional<IsolationLevel> isolation_level = std::nullopt)
      -> std::invoke_result_t<Func, LoggingDatabaseConnection&> {
    return run_with_connection(
        std::forward<Func>(func), db_autocommit, isolation_level);
  }

  // Запускает транзакцию на переданном соединении с повторами при OperationalError/deadlock.
  template <typename Func>
    requires std::invocable<Func, LoggingTransaction&>
  auto new_transaction(
      LoggingDatabaseConnection& conn,
      const std::string& desc,
      TxnCallbackList& after_callbacks,
      TxnCallbackList& async_after_callbacks,
      TxnCallbackList& exception_callbacks,
      Func&& func) -> std::invoke_result_t<Func, LoggingTransaction&>;

  // Выделяет соединение, запускает транзакцию с ретраями и выполняет колбэки
  // async_after_callbacks -> after_callbacks (или exception_callbacks при ошибке).
  template <typename Func>
    requires std::invocable<Func, LoggingTransaction&>
  auto run_interaction(
      const std::string& desc,
      Func&& func,
      bool db_autocommit = false,
      std::optional<IsolationLevel> isolation_level = std::nullopt)
      -> std::invoke_result_t<Func, LoggingTransaction&>;

  // Псевдоним в стиле upstream Python (`DatabasePool.runInteraction`).
  template <typename Func>
    requires std::invocable<Func, LoggingTransaction&>
  auto runInteraction(
      const std::string& desc,
      Func&& func,
      bool db_autocommit = false,
      std::optional<IsolationLevel> isolation_level = std::nullopt)
      -> std::invoke_result_t<Func, LoggingTransaction&> {
    return run_interaction(
        desc, std::forward<Func>(func), db_autocommit, isolation_level);
  }

  // Выполняет одиночный параметризованный запрос и возвращает все строки результата.
  [[nodiscard]] std::vector<SqlRow> execute(const std::string& desc,
                                            std::string_view query,
                                            const SqlParams& params = {});

  // --- Удобные методы simple_* (выполняют транзакцию через run_interaction) ---

  void simple_insert(std::string_view table,
                     const SqlKeyValues& values,
                     const std::string& desc = "simple_insert");

  [[nodiscard]] SqlRow simple_insert_returning(
      std::string_view table,
      const SqlKeyValues& values,
      const std::vector<std::string>& returning,
      const std::string& desc = "simple_insert_returning");

  void simple_insert_many(std::string_view table,
                          const std::vector<std::string>& keys,
                          const std::vector<SqlParams>& values,
                          const std::string& desc = "simple_insert_many");

  bool simple_upsert(std::string_view table,
                     const SqlKeyValues& keyvalues,
                     const SqlKeyValues& values,
                     const SqlKeyValues& insertion_values = {},
                     std::string_view where_clause = "",
                     const std::string& desc = "simple_upsert");

  void simple_upsert_many(std::string_view table,
                          const std::vector<std::string>& key_names,
                          const std::vector<SqlParams>& key_values,
                          const std::vector<std::string>& value_names,
                          const std::vector<SqlParams>& value_values,
                          const std::string& desc = "simple_upsert_many");

  [[nodiscard]] std::optional<SqlRow> simple_select_one(
      std::string_view table,
      const SqlKeyValues& keyvalues,
      const std::vector<std::string>& retcols,
      bool allow_none = false,
      const std::string& desc = "simple_select_one");

  [[nodiscard]] std::optional<SqlValue> simple_select_one_onecol(
      std::string_view table,
      const SqlKeyValues& keyvalues,
      std::string_view retcol,
      bool allow_none = false,
      const std::string& desc = "simple_select_one_onecol");

  [[nodiscard]] std::vector<SqlValue> simple_select_onecol(
      std::string_view table,
      const SqlKeyValues& keyvalues,
      std::string_view retcol,
      const std::string& desc = "simple_select_onecol");

  [[nodiscard]] std::vector<SqlRow> simple_select_list(
      std::string_view table,
      const SqlKeyValues& keyvalues,
      const std::vector<std::string>& retcols,
      const std::string& desc = "simple_select_list");

  [[nodiscard]] std::vector<SqlRow> simple_select_list_paginate(
      std::string_view table,
      std::string_view orderby,
      int64_t start,
      int64_t limit,
      const std::vector<std::string>& retcols,
      const SqlKeyValues& filters = {},
      const SqlKeyValues& keyvalues = {},
      const SqlKeyValues& exclude_keyvalues = {},
      std::string_view order_direction = "ASC",
      const std::string& desc = "simple_select_list_paginate");

  [[nodiscard]] std::vector<SqlRow> simple_select_many_batch(
      std::string_view table,
      std::string_view column,
      const SqlParams& values,
      const std::vector<std::string>& retcols,
      const SqlKeyValues& keyvalues = {},
      const std::string& desc = "simple_select_many_batch",
      std::size_t batch_size = 100);

  [[nodiscard]] std::vector<SqlRow> simple_search_list(
      std::string_view table,
      const SqlKeyValues& filters,
      const std::vector<std::string>& retcols,
      const SqlKeyValues& keyvalues = {},
      std::string_view orderby = "",
      std::string_view order_direction = "ASC",
      std::optional<int64_t> limit = std::nullopt,
      std::optional<int64_t> offset = std::nullopt,
      const std::string& desc = "simple_search_list");

  [[nodiscard]] std::vector<SqlRow> simple_search_list(
      std::string_view table,
      std::string_view column,
      std::string_view pattern,
      const std::vector<std::string>& retcols,
      const SqlKeyValues& keyvalues = {},
      std::optional<int64_t> limit = std::nullopt,
      const std::string& desc = "simple_search_list");

  int64_t simple_update(std::string_view table,
                        const SqlKeyValues& keyvalues,
                        const SqlKeyValues& updatevalues,
                        const std::string& desc = "simple_update");

  void simple_update_many(std::string_view table,
                          const std::vector<std::string>& key_names,
                          const std::vector<SqlParams>& key_values,
                          const std::vector<std::string>& value_names,
                          const std::vector<SqlParams>& value_values,
                          const std::string& desc = "simple_update_many");

  void simple_update_one(std::string_view table,
                         const SqlKeyValues& keyvalues,
                         const SqlKeyValues& updatevalues,
                         const std::string& desc = "simple_update_one");

  void simple_delete_one(std::string_view table,
                         const SqlKeyValues& keyvalues,
                         const std::string& desc = "simple_delete_one");

  int64_t simple_delete(std::string_view table,
                        const SqlKeyValues& keyvalues,
                        const std::string& desc = "simple_delete");

  int64_t simple_delete_many(std::string_view table,
                             std::string_view column,
                             const SqlParams& values,
                             const SqlKeyValues& keyvalues = {},
                             const std::string& desc = "simple_delete_many");

  void simple_delete_many_batch(
      std::string_view table,
      const std::vector<std::string>& keys,
      const std::vector<SqlParams>& values,
      const std::string& desc = "simple_delete_many_batch");

  // --- Статические/экземплярные методы simple_*_txn (зеркало upstream DatabasePool) ---

  static void simple_insert_txn(LoggingTransaction& txn,
                                std::string_view table,
                                const SqlKeyValues& values);

  [[nodiscard]] static SqlRow simple_insert_returning_txn(
      LoggingTransaction& txn,
      std::string_view table,
      const SqlKeyValues& values,
      const std::vector<std::string>& returning);

  static void simple_insert_many_txn(LoggingTransaction& txn,
                                     std::string_view table,
                                     const std::vector<std::string>& keys,
                                     const std::vector<SqlParams>& values);

  bool simple_upsert_txn(LoggingTransaction& txn,
                         std::string_view table,
                         const SqlKeyValues& keyvalues,
                         const SqlKeyValues& values,
                         const SqlKeyValues& insertion_values = {},
                         std::string_view where_clause = "") const;

  static bool simple_upsert_txn_native_upsert(
      LoggingTransaction& txn,
      std::string_view table,
      const SqlKeyValues& keyvalues,
      const SqlKeyValues& values,
      const SqlKeyValues& insertion_values = {},
      std::string_view where_clause = "");

  static bool simple_upsert_txn_emulated(
      LoggingTransaction& txn,
      std::string_view table,
      const SqlKeyValues& keyvalues,
      const SqlKeyValues& values,
      const SqlKeyValues& insertion_values = {},
      std::string_view where_clause = "",
      bool lock = true);

  void simple_upsert_many_txn(LoggingTransaction& txn,
                              std::string_view table,
                              const std::vector<std::string>& key_names,
                              const std::vector<SqlParams>& key_values,
                              const std::vector<std::string>& value_names,
                              const std::vector<SqlParams>& value_values) const;

  static void simple_upsert_many_txn_native_upsert(
      LoggingTransaction& txn,
      std::string_view table,
      const std::vector<std::string>& key_names,
      const std::vector<SqlParams>& key_values,
      const std::vector<std::string>& value_names,
      const std::vector<SqlParams>& value_values);

  static void simple_upsert_many_txn_emulated(
      LoggingTransaction& txn,
      std::string_view table,
      const std::vector<std::string>& key_names,
      const std::vector<SqlParams>& key_values,
      const std::vector<std::string>& value_names,
      const std::vector<SqlParams>& value_values);

  [[nodiscard]] static std::optional<SqlRow> simple_select_one_txn(
      LoggingTransaction& txn,
      std::string_view table,
      const SqlKeyValues& keyvalues,
      const std::vector<std::string>& retcols,
      bool allow_none = false);

  [[nodiscard]] static std::optional<SqlValue> simple_select_one_onecol_txn(
      LoggingTransaction& txn,
      std::string_view table,
      const SqlKeyValues& keyvalues,
      std::string_view retcol,
      bool allow_none = false);

  [[nodiscard]] static std::vector<SqlValue> simple_select_onecol_txn(
      LoggingTransaction& txn,
      std::string_view table,
      const SqlKeyValues& keyvalues,
      std::string_view retcol);

  [[nodiscard]] static std::vector<SqlRow> simple_select_list_txn(
      LoggingTransaction& txn,
      std::string_view table,
      const SqlKeyValues& keyvalues,
      const std::vector<std::string>& retcols);

  [[nodiscard]] static std::vector<SqlRow> simple_select_list_paginate_txn(
      LoggingTransaction& txn,
      std::string_view table,
      std::string_view orderby,
      int64_t start,
      int64_t limit,
      const std::vector<std::string>& retcols,
      const SqlKeyValues& filters = {},
      const SqlKeyValues& keyvalues = {},
      const SqlKeyValues& exclude_keyvalues = {},
      std::string_view order_direction = "ASC");

  [[nodiscard]] static std::vector<SqlRow> simple_select_many_txn(
      LoggingTransaction& txn,
      std::string_view table,
      std::string_view column,
      const SqlParams& values,
      const SqlKeyValues& keyvalues,
      const std::vector<std::string>& retcols);

  [[nodiscard]] static std::vector<SqlRow> simple_select_many_batch_txn(
      LoggingTransaction& txn,
      std::string_view table,
      std::string_view column,
      const SqlParams& values,
      const std::vector<std::string>& retcols,
      const SqlKeyValues& keyvalues = {},
      std::size_t batch_size = 100);

  [[nodiscard]] static std::vector<SqlRow> simple_search_list_txn(
      LoggingTransaction& txn,
      std::string_view table,
      const SqlKeyValues& filters,
      const std::vector<std::string>& retcols,
      const SqlKeyValues& keyvalues = {},
      std::string_view orderby = "",
      std::string_view order_direction = "ASC",
      std::optional<int64_t> limit = std::nullopt,
      std::optional<int64_t> offset = std::nullopt);

  [[nodiscard]] static std::vector<SqlRow> simple_search_list_txn(
      LoggingTransaction& txn,
      std::string_view table,
      std::string_view column,
      std::string_view pattern,
      const std::vector<std::string>& retcols,
      const SqlKeyValues& keyvalues = {},
      std::optional<int64_t> limit = std::nullopt);

  static int64_t simple_update_txn(LoggingTransaction& txn,
                                   std::string_view table,
                                   const SqlKeyValues& keyvalues,
                                   const SqlKeyValues& updatevalues);

  static void simple_update_many_txn(
      LoggingTransaction& txn,
      std::string_view table,
      const std::vector<std::string>& key_names,
      const std::vector<SqlParams>& key_values,
      const std::vector<std::string>& value_names,
      const std::vector<SqlParams>& value_values);

  static void simple_update_one_txn(LoggingTransaction& txn,
                                    std::string_view table,
                                    const SqlKeyValues& keyvalues,
                                    const SqlKeyValues& updatevalues);

  static void simple_delete_one_txn(LoggingTransaction& txn,
                                    std::string_view table,
                                    const SqlKeyValues& keyvalues);

  static int64_t simple_delete_txn(LoggingTransaction& txn,
                                   std::string_view table,
                                   const SqlKeyValues& keyvalues);

  static int64_t simple_delete_many_txn(LoggingTransaction& txn,
                                        std::string_view table,
                                        std::string_view column,
                                        const SqlParams& values,
                                        const SqlKeyValues& keyvalues = {});

  static void simple_delete_many_batch_txn(
      LoggingTransaction& txn,
      std::string_view table,
      const std::vector<std::string>& keys,
      const std::vector<SqlParams>& values);

  // Загружает последние `limit` изменений из потоковой таблицы в словарь
  // entity -> максимальный stream_id, а также возвращает минимальный stream_id.
  [[nodiscard]] std::pair<std::unordered_map<std::string, int64_t>, int64_t>
  get_cache_dict(LoggingDatabaseConnection& db_conn,
                 std::string_view table,
                 std::string_view entity_column,
                 std::string_view stream_column,
                 int64_t max_value,
                 int64_t limit = 100000) const;

  // Вариант get_cache_dict с сохранением исходного типа ключа SqlValue.
  [[nodiscard]] std::pair<std::map<SqlValue, int64_t>, int64_t>
  get_cache_dict_raw(LoggingDatabaseConnection& db_conn,
                     std::string_view table,
                     std::string_view entity_column,
                     std::string_view stream_column,
                     int64_t max_value,
                     int64_t limit = 100000) const;

 private:
  struct PooledSlot {
    std::unique_ptr<Connection> conn;
    int64_t txn_count = 0;
  };

  struct PoolMetricsState {
    std::atomic<std::size_t> total{0};
    std::atomic<std::size_t> working{0};
  };

  void init_pool(bool auto_check_safe_to_upsert);
  [[nodiscard]] std::unique_ptr<Connection> open_new_native_connection() const;
  [[nodiscard]] PooledSlot acquire_slot();
  void release_slot(PooledSlot&& slot) noexcept;
  void reconnect_slot(PooledSlot& slot);
  [[nodiscard]] bool is_sqlite_in_memory() const noexcept;
  void record_transaction_metrics(const std::string& desc, double duration_sec);

  std::string server_name_;
  pcp::util::Clock* clock_ = nullptr;
  config::DatabaseConnectionConfig database_config_;
  std::shared_ptr<DatabaseEngine> engine_;

  int64_t txn_limit_ = 0;
  std::size_t min_connections_ = 1;
  std::size_t max_connections_ = 1;

  mutable std::mutex pool_mutex_;
  std::condition_variable pool_cv_;
  std::deque<PooledSlot> idle_slots_;
  std::size_t total_connections_ = 0;
  std::size_t active_connections_ = 0;
  std::atomic<bool> running_{true};

  std::shared_ptr<PoolMetricsState> metrics_state_;
  std::shared_ptr<std::atomic<bool>> alive_flag_;

  std::atomic<int64_t> next_txn_id_{0};
  std::atomic<double> current_txn_total_time_{0.0};
  mutable std::mutex profiling_mutex_;
  double previous_txn_total_time_ = 0.0;
  double previous_loop_ts_ = 0.0;
  PerformanceCounters txn_perf_counters_;

  mutable std::shared_mutex unsafe_tables_mutex_;
  std::unordered_set<std::string> unsafe_to_upsert_tables_;

  mutable std::mutex timers_mutex_;
  std::shared_ptr<pcp::util::LoopingCall> profiling_loop_;
  std::shared_ptr<pcp::util::DelayedCall> upsert_check_call_;
};

// ============================================================================
// Реализация шаблонных методов DatabasePool
// ============================================================================

template <typename Func>
  requires std::invocable<Func, LoggingDatabaseConnection&>
auto DatabasePool::run_with_connection(
    Func&& func,
    bool db_autocommit,
    std::optional<IsolationLevel> isolation_level)
    -> std::invoke_result_t<Func, LoggingDatabaseConnection&> {
  using Result = std::invoke_result_t<Func, LoggingDatabaseConnection&>;

  auto curr_context = pcp::logging::current_context();
  std::shared_ptr<pcp::logging::LoggingContext> parent_context;
  if (curr_context->is_sentinel()) {
    pcp::logging::get_logger("synapse.storage.database")
        ->warning(
            "Starting db connection from sentinel context: metrics will be lost");
  } else {
    parent_context = curr_context;
  }

  const auto start_tp = std::chrono::steady_clock::now();
  PooledSlot slot = acquire_slot();

  struct SlotGuard {
    DatabasePool* pool = nullptr;
    PooledSlot* slot_ptr = nullptr;
    ~SlotGuard() noexcept {
      if (pool != nullptr && slot_ptr != nullptr) {
        pool->release_slot(std::move(*slot_ptr));
      }
    }
  } slot_guard{this, &slot};

  pcp::logging::LoggingContextGuard ctx_guard(
      curr_context->to_string(), server_name_, std::move(parent_context));

  pcp::logging::Scope conn_span;
  if (pcp::logging::is_tracing_enabled()) {
    conn_span = pcp::logging::start_active_span("db.connection");
  }

  const double sched_duration_sec =
      std::chrono::duration<double>(std::chrono::steady_clock::now() - start_tp)
          .count();
  sql_scheduling_timer()
      .labels(pcp::metrics::LabelValues{server_name_})
      .observe(sched_duration_sec);
  if (ctx_guard.context()) {
    ctx_guard.context()->add_database_scheduled(sched_duration_sec);
  }

  if (engine_->in_transaction(*slot.conn)) {
    pcp::logging::get_logger("synapse.storage.database")
        ->warning("Pooled database connection was unexpectedly in a transaction; rolling back");
    try {
      slot.conn->rollback();
    } catch (...) {
    }
  }

  if (txn_limit_ > 0 && !is_sqlite_in_memory()) {
    ++slot.txn_count;
    if (slot.txn_count > txn_limit_) {
      pcp::logging::get_logger("synapse.storage.database")
          ->debug("Reconnecting database connection over transaction limit");
      reconnect_slot(slot);
      if (pcp::logging::is_tracing_enabled()) {
        pcp::logging::log_kv({{"message", "reconnected due to txn limit"}});
      }
      slot.txn_count = 1;
    }
  }

  if (engine_->is_connection_closed(*slot.conn)) {
    pcp::logging::get_logger("synapse.storage.database")
        ->debug("Reconnecting closed database connection");
    reconnect_slot(slot);
    if (pcp::logging::is_tracing_enabled()) {
      pcp::logging::log_kv({{"message", "reconnected"}});
    }
    if (txn_limit_ > 0) {
      slot.txn_count = 1;
    }
  }

  struct ConnModeGuard {
    const DatabaseEngine* eng = nullptr;
    PooledSlot* slot_ptr = nullptr;
    bool reset_autocommit = false;
    bool reset_isolation = false;
    ~ConnModeGuard() noexcept {
      if (eng == nullptr || slot_ptr == nullptr || !slot_ptr->conn ||
          eng->is_connection_closed(*slot_ptr->conn)) {
        return;
      }
      if (eng->in_transaction(*slot_ptr->conn)) {
        try {
          slot_ptr->conn->rollback();
        } catch (...) {
        }
      }
      if (reset_autocommit) {
        try {
          eng->attempt_to_set_autocommit(*slot_ptr->conn, false);
        } catch (...) {
        }
      }
      if (reset_isolation) {
        try {
          eng->attempt_to_set_isolation_level(*slot_ptr->conn, std::nullopt);
        } catch (...) {
        }
      }
    }
  } mode_guard{engine_.get(), &slot, false, false};

  if (db_autocommit) {
    engine_->attempt_to_set_autocommit(*slot.conn, true);
    mode_guard.reset_autocommit = true;
  }
  if (isolation_level.has_value()) {
    engine_->attempt_to_set_isolation_level(*slot.conn, isolation_level);
    mode_guard.reset_isolation = true;
  }

  LoggingDatabaseConnection db_conn(
      *slot.conn,
      *engine_,
      "runWithConnection",
      server_name_,
      [this, &slot, db_autocommit, isolation_level]() -> Connection* {
        reconnect_slot(slot);
        if (db_autocommit) {
          engine_->attempt_to_set_autocommit(*slot.conn, true);
        }
        if (isolation_level.has_value()) {
          engine_->attempt_to_set_isolation_level(*slot.conn, isolation_level);
        }
        return slot.conn.get();
      },
      [this](std::string_view tbl) { return is_table_unsafe_to_upsert(tbl); });

  if constexpr (std::is_void_v<Result>) {
    std::invoke(std::forward<Func>(func), db_conn);
    return;
  } else {
    return std::invoke(std::forward<Func>(func), db_conn);
  }
}

template <typename Func>
  requires std::invocable<Func, LoggingTransaction&>
auto DatabasePool::new_transaction(
    LoggingDatabaseConnection& conn,
    const std::string& desc,
    TxnCallbackList& after_callbacks,
    TxnCallbackList& async_after_callbacks,
    TxnCallbackList& exception_callbacks,
    Func&& func) -> std::invoke_result_t<Func, LoggingTransaction&> {
  using Result = std::invoke_result_t<Func, LoggingTransaction&>;

  const auto start_tp = std::chrono::steady_clock::now();
  const int64_t txn_id =
      next_txn_id_.fetch_add(1, std::memory_order_relaxed) % MAX_TXN_ID;

  std::ostringstream name_oss;
  name_oss << desc << '-' << std::hex << txn_id;
  const std::string txn_name = name_oss.str();

  auto txn_log = pcp::logging::get_logger("synapse.storage.txn");
  txn_log->debugf("[TXN START] {%s}", txn_name.c_str());

  struct TxnMetricsGuard {
    DatabasePool* pool = nullptr;
    const std::string* desc_ptr = nullptr;
    const std::string* name_ptr = nullptr;
    std::chrono::steady_clock::time_point start_time;
    ~TxnMetricsGuard() noexcept {
      const double duration = std::chrono::duration<double>(
                                  std::chrono::steady_clock::now() - start_time)
                                  .count();
      try {
        pcp::logging::current_context()->add_database_transaction(duration);
        pcp::logging::get_logger("synapse.storage.txn")
            ->debugf("[TXN END] {%s} %f sec", name_ptr->c_str(), duration);
        pool->record_transaction_metrics(*desc_ptr, duration);
      } catch (...) {
      }
    }
  } metrics_guard{this, &desc, &txn_name, start_tp};

  const std::size_t orig_after_size = after_callbacks.size();
  const std::size_t orig_async_after_size = async_after_callbacks.size();
  const std::size_t orig_exception_size = exception_callbacks.size();

  try {
    for (int attempt = 1; attempt <= MAX_TRANSACTION_ATTEMPTS; ++attempt) {
      std::unique_ptr<LoggingTransaction> cursor;

      struct CursorCloseGuard {
        std::unique_ptr<LoggingTransaction>* cur_ptr = nullptr;
        ~CursorCloseGuard() noexcept {
          if (cur_ptr != nullptr && *cur_ptr) {
            try {
              (*cur_ptr)->close();
            } catch (...) {
            }
          }
        }
      } cursor_guard{&cursor};

      try {
        if (attempt > 1 && engine_->is_connection_closed(conn)) {
          conn.reconnect();
        }
        cursor = conn.logging_cursor(txn_name,
                                     &after_callbacks,
                                     &async_after_callbacks,
                                     &exception_callbacks);

        pcp::logging::Scope txn_span;
        if (pcp::logging::is_tracing_enabled()) {
          txn_span = pcp::logging::start_active_span(
              "db.txn",
              std::nullopt,
              {},
              {
                  {std::string(pcp::logging::SynapseTags::DB_TXN_DESC), desc},
                  {std::string(pcp::logging::SynapseTags::DB_TXN_ID), txn_name},
              });
        }

        if constexpr (std::is_void_v<Result>) {
          std::invoke(func, *cursor);
          if (pcp::logging::is_tracing_enabled()) {
            pcp::logging::log_kv({{"message", "commit"}});
          }
          conn.commit();
          return;
        } else {
          Result res = std::invoke(func, *cursor);
          if (pcp::logging::is_tracing_enabled()) {
            pcp::logging::log_kv({{"message", "commit"}});
          }
          conn.commit();
          return res;
        }
      } catch (const OperationalError& e) {
        txn_log->warningf("[TXN OPERROR] {%s} %s %d/%d",
                          txn_name.c_str(),
                          e.what(),
                          attempt,
                          MAX_TRANSACTION_ATTEMPTS);
        try {
          pcp::logging::Scope rb_span;
          if (pcp::logging::is_tracing_enabled()) {
            rb_span = pcp::logging::start_active_span("db.rollback");
          }
          if (!conn.is_closed()) {
            conn.rollback();
          }
        } catch (const DbError& e1) {
          txn_log->warningf("[TXN EROLL] {%s} %s", txn_name.c_str(), e1.what());
        }

        if (attempt < MAX_TRANSACTION_ATTEMPTS) {
          after_callbacks.resize(orig_after_size);
          async_after_callbacks.resize(orig_async_after_size);
          exception_callbacks.resize(orig_exception_size);
          if (engine_->is_connection_closed(conn)) {
            try {
              conn.reconnect();
            } catch (const DbError& re) {
              txn_log->warningf(
                  "[TXN RECONNECT] {%s} %s", txn_name.c_str(), re.what());
            }
          }
          continue;
        }
        throw;
      } catch (const DatabaseError& e) {
        if (engine_->is_deadlock(e)) {
          txn_log->warningf("[TXN DEADLOCK] {%s} %d/%d",
                            txn_name.c_str(),
                            attempt,
                            MAX_TRANSACTION_ATTEMPTS);
          try {
            pcp::logging::Scope rb_span;
            if (pcp::logging::is_tracing_enabled()) {
              rb_span = pcp::logging::start_active_span("db.rollback");
            }
            if (!conn.is_closed()) {
              conn.rollback();
            }
          } catch (const DbError& e1) {
            txn_log->warningf("[TXN EROLL] {%s} %s", txn_name.c_str(), e1.what());
          }
          if (attempt < MAX_TRANSACTION_ATTEMPTS) {
            after_callbacks.resize(orig_after_size);
            async_after_callbacks.resize(orig_async_after_size);
            exception_callbacks.resize(orig_exception_size);
            continue;
          }
        }
        throw;
      }
    }

    throw std::logic_error(
        "Unreachable state in DatabasePool::new_transaction retry loop");
  } catch (const std::exception& e) {
    txn_log->debugf("[TXN FAIL] {%s} %s", txn_name.c_str(), e.what());
    throw;
  }
}

template <typename Func>
  requires std::invocable<Func, LoggingTransaction&>
auto DatabasePool::run_interaction(
    const std::string& desc,
    Func&& func,
    bool db_autocommit,
    std::optional<IsolationLevel> isolation_level)
    -> std::invoke_result_t<Func, LoggingTransaction&> {
  using Result = std::invoke_result_t<Func, LoggingTransaction&>;

  TxnCallbackList after_callbacks;
  TxnCallbackList async_after_callbacks;
  TxnCallbackList exception_callbacks;

  if (pcp::logging::current_context()->is_sentinel()) {
    pcp::logging::get_logger("synapse.storage.database")
        ->warningf("Starting db txn '%s' from sentinel context", desc.c_str());
  }

  try {
    pcp::logging::Scope desc_span;
    if (pcp::logging::is_tracing_enabled()) {
      desc_span = pcp::logging::start_active_span("db." + desc);
    }

    if constexpr (std::is_void_v<Result>) {
      run_with_connection(
          [&](LoggingDatabaseConnection& conn) {
            new_transaction(conn,
                            desc,
                            after_callbacks,
                            async_after_callbacks,
                            exception_callbacks,
                            func);
          },
          db_autocommit,
          isolation_level);

      for (const auto& cb : async_after_callbacks) {
        if (cb) {
          cb();
        }
      }
      for (const auto& cb : after_callbacks) {
        if (cb) {
          cb();
        }
      }
      return;
    } else {
      Result result = run_with_connection(
          [&](LoggingDatabaseConnection& conn) -> Result {
            return new_transaction(conn,
                                   desc,
                                   after_callbacks,
                                   async_after_callbacks,
                                   exception_callbacks,
                                   func);
          },
          db_autocommit,
          isolation_level);

      for (const auto& cb : async_after_callbacks) {
        if (cb) {
          cb();
        }
      }
      for (const auto& cb : after_callbacks) {
        if (cb) {
          cb();
        }
      }
      return result;
    }
  } catch (...) {
    for (const auto& cb : exception_callbacks) {
      if (cb) {
        cb();
      }
    }
    throw;
  }
}

}  // namespace pcp::storage
