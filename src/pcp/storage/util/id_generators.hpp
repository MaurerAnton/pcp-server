#pragma once

// Генераторы потоковых и монотонных идентификаторов с отслеживанием
// незавершённых транзакций (in-flight IDs) и поддержкой нескольких писателей.
// Перевод synapse/storage/util/id_generators.py Matrix Synapse v1.167.1
// (включая IdGenerator, StreamIdGenerator, ChainedIdGenerator,
// MultiWriterIdGenerator, BackwardsMultiWriterIdGenerator и RAII-охранники).

#include "pcp/pch.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/storage/util/sequence.hpp"
#include "pcp/types/types.hpp"

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <queue>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pcp {
// Предварительное объявление нотификатора репликации (pcp/notifier.hpp).
class ReplicationNotifier;
}  // namespace pcp

namespace pcp::storage::util {

// ============================================================================
// Глобальная метрика Prometheus и вспомогательные типы
// ============================================================================

// Метрика текущей видимой позиции потока (всегда неотрицательная, даже для
// обратных потоков backfill — аналог stream_current_position_gauge в id_generators.py).
[[nodiscard]] pcp::metrics::Gauge& stream_current_position_gauge();

// Колбэк уведомления подсистемы репликации о завершении записи в поток.
using NotifyReplicationCallback = std::function<void()>;

// Адаптирует указатель на ReplicationNotifier (или любой объект с notify_replication())
// к NotifyReplicationCallback. Для nullptr возвращает пустой колбэк.
[[nodiscard]] inline NotifyReplicationCallback adapt_replication_notifier(
    std::nullptr_t) noexcept {
  return {};
}

template <typename NotifierT>
[[nodiscard]] NotifyReplicationCallback adapt_replication_notifier(
    NotifierT* notifier) {
  if (notifier == nullptr) {
    return {};
  }
  return [notifier]() { notifier->notify_replication(); };
}

// Загружает текущий максимальный (при step > 0) или минимальный (при step < 0)
// идентификатор из указанной таблицы и столбца (перевод _load_current_id).
[[nodiscard]] int64_t load_current_id(Connection& db_conn,
                                      std::string_view table,
                                      std::string_view column,
                                      int64_t step = 1);

// ============================================================================
// TransactionHooks — интерфейс колбэков завершения транзакции (аналог LoggingTransaction)
// ============================================================================

// Абстрактный контекст активной транзакции с хуками call_after / call_on_exception.
// Позволяет get_next_txn() работать как с LoggingTransaction из database.hpp,
// так и напрямую с Cursor через ScopedTransactionHooks.
class TransactionHooks {
 public:
  virtual ~TransactionHooks() = default;

  [[nodiscard]] virtual Cursor& cursor() = 0;
  virtual void call_after(std::function<void()> callback) = 0;
  virtual void call_on_exception(std::function<void()> callback) = 0;
};

// Конкретная RAII-реализация TransactionHooks поверх обычного Cursor&.
// При вызове run_after_callbacks() выполняются хуки успешного коммита;
// при вызове run_exception_callbacks() или разрушении без коммита выполняются
// хуки отката, чтобы in-flight ID никогда не «зависали».
class ScopedTransactionHooks final : public TransactionHooks {
 public:
  explicit ScopedTransactionHooks(Cursor& cur) noexcept;
  ~ScopedTransactionHooks() noexcept override;

  ScopedTransactionHooks(const ScopedTransactionHooks&) = delete;
  ScopedTransactionHooks& operator=(const ScopedTransactionHooks&) = delete;

  [[nodiscard]] Cursor& cursor() override { return cursor_; }
  void call_after(std::function<void()> callback) override;
  void call_on_exception(std::function<void()> callback) override;

  // Выполняет все зарегистрированные call_after колбэки и помечает транзакцию завершённой.
  void run_after_callbacks();

  // Выполняет все зарегистрированные call_on_exception колбэки (безопасно для noexcept).
  void run_exception_callbacks() noexcept;

  [[nodiscard]] bool finalized() const noexcept { return finalized_; }

 private:
  Cursor& cursor_;
  std::vector<std::function<void()>> after_callbacks_;
  std::vector<std::function<void()>> exception_callbacks_;
  bool finalized_ = false;
};

namespace detail {

// Временный адаптер для любого объекта транзакции (например, LoggingTransaction),
// предоставляющего call_after() и call_on_exception().
template <typename TxnT>
class TransactionHooksAdapter final : public TransactionHooks {
 public:
  explicit TransactionHooksAdapter(TxnT& txn) noexcept : txn_(txn) {}

  [[nodiscard]] Cursor& cursor() override {
    return pcp::storage::detail::extract_cursor_ref(txn_);
  }

  void call_after(std::function<void()> callback) override {
    txn_.call_after(std::move(callback));
  }

  void call_on_exception(std::function<void()> callback) override {
    txn_.call_on_exception(std::move(callback));
  }

 private:
  TxnT& txn_;
};

}  // namespace detail

// ============================================================================
// RAII-охранники жизненного цикла выданных потоковых ID
// (перевод контекстных менеджеров _MultiWriterCtxManager / StreamIdGenerator)
// ============================================================================

// Move-only RAII-охранник одного выданного потокового ID.
// Пока охранник активен, ID числится в unfinished_ids_, не позволяя /sync
// перепрыгнуть через ещё не зафиксированную (out-of-order) транзакцию.
// При выходе из области видимости автоматически помечает ID завершённым:
// - при нормальном выходе (std::uncaught_exceptions() не выросло) — как commit;
// - при раскрутке стека по исключению — как rollback (без обновления stream_positions).
class StreamIdGeneratorGuard {
 public:
  using ExitCallback = std::function<void(bool succeeded)>;

  StreamIdGeneratorGuard() noexcept = default;
  StreamIdGeneratorGuard(int64_t stream_id, ExitCallback on_exit) noexcept;
  ~StreamIdGeneratorGuard() noexcept;

  StreamIdGeneratorGuard(const StreamIdGeneratorGuard&) = delete;
  StreamIdGeneratorGuard& operator=(const StreamIdGeneratorGuard&) = delete;
  StreamIdGeneratorGuard(StreamIdGeneratorGuard&& other) noexcept;
  StreamIdGeneratorGuard& operator=(StreamIdGeneratorGuard&& other) noexcept;

  [[nodiscard]] int64_t id() const noexcept { return stream_id_; }
  [[nodiscard]] int64_t stream_id() const noexcept { return stream_id_; }
  [[nodiscard]] int64_t value() const noexcept { return stream_id_; }
  [[nodiscard]] bool active() const noexcept { return active_; }
  [[nodiscard]] explicit operator bool() const noexcept { return active_; }

  // Явно завершает охранник (succeeded == true: успех, false: откат/ошибка).
  void finish(bool succeeded = true);
  void commit() { finish(true); }
  void rollback() noexcept;

 private:
  int64_t stream_id_ = 0;
  ExitCallback on_exit_;
  int initial_uncaught_exceptions_ = 0;
  bool active_ = false;
};

// Move-only RAII-охранник пакета выданных потоковых ID (для get_next_mult).
class MultiStreamIdGeneratorGuard {
 public:
  using ExitCallback = std::function<void(bool succeeded)>;

  MultiStreamIdGeneratorGuard() noexcept = default;
  MultiStreamIdGeneratorGuard(std::vector<int64_t> stream_ids,
                              ExitCallback on_exit) noexcept;
  ~MultiStreamIdGeneratorGuard() noexcept;

  MultiStreamIdGeneratorGuard(const MultiStreamIdGeneratorGuard&) = delete;
  MultiStreamIdGeneratorGuard& operator=(const MultiStreamIdGeneratorGuard&) = delete;
  MultiStreamIdGeneratorGuard(MultiStreamIdGeneratorGuard&& other) noexcept;
  MultiStreamIdGeneratorGuard& operator=(MultiStreamIdGeneratorGuard&& other) noexcept;

  [[nodiscard]] const std::vector<int64_t>& ids() const noexcept {
    return stream_ids_;
  }
  [[nodiscard]] const std::vector<int64_t>& stream_ids() const noexcept {
    return stream_ids_;
  }
  [[nodiscard]] std::size_t size() const noexcept { return stream_ids_.size(); }
  [[nodiscard]] bool empty() const noexcept { return stream_ids_.empty(); }
  [[nodiscard]] int64_t operator[](std::size_t idx) const noexcept {
    return stream_ids_[idx];
  }
  [[nodiscard]] auto begin() const noexcept { return stream_ids_.begin(); }
  [[nodiscard]] auto end() const noexcept { return stream_ids_.end(); }

  [[nodiscard]] bool active() const noexcept { return active_; }
  [[nodiscard]] explicit operator bool() const noexcept { return active_; }

  // Явно завершает охранник (succeeded == true: успех, false: откат/ошибка).
  void finish(bool succeeded = true);
  void commit() { finish(true); }
  void rollback() noexcept;

 private:
  std::vector<int64_t> stream_ids_;
  ExitCallback on_exit_;
  int initial_uncaught_exceptions_ = 0;
  bool active_ = false;
};

// ============================================================================
// IdGenerator — простой потокобезопасный генератор монотонных ID
// ============================================================================

class IdGenerator {
 public:
  IdGenerator(Connection& db_conn,
              std::string_view table,
              std::string_view column);

  explicit IdGenerator(int64_t initial_id) noexcept;

  // Перегрузка конструктора для интеграции с forward-declared DatabasePool*.
  template <typename PoolT>
    requires std::same_as<std::remove_cv_t<PoolT>, DatabasePool>
  IdGenerator(PoolT* db_pool, std::string_view table, std::string_view column) {
    auto exec = adapt_database_pool(db_pool);
    int64_t loaded = 1;
    if (exec.run_with_connection) {
      exec.run_with_connection([&](Connection& conn) {
        loaded = load_current_id(conn, table, column, 1);
      });
    } else if (exec.run_interaction) {
      validate_sql_identifier(table, "table name", /*allow_qualified=*/true);
      validate_sql_identifier(column, "column name", /*allow_qualified=*/false);
      exec.run_interaction(
          "_load_current_id",
          [&](Cursor& cur) {
            cur.execute("SELECT MAX(" + std::string(column) + ") FROM " +
                        std::string(table));
            const auto row = cur.fetchone();
            if (row.has_value() && !row->empty() && !sql_is_null((*row)[0])) {
              const int64_t v = sql_as_int((*row)[0]);
              if (v != 0) {
                loaded = std::max<int64_t>(v, 1);
              }
            }
          },
          false);
    }
    next_id_ = loaded;
  }

  IdGenerator(const IdGenerator&) = delete;
  IdGenerator& operator=(const IdGenerator&) = delete;

  [[nodiscard]] int64_t get_next();
  [[nodiscard]] int64_t current_id() const;

 private:
  mutable std::mutex lock_;
  int64_t next_id_ = 1;
};

// ============================================================================
// AbstractStreamIdGenerator — базовый интерфейс генераторов потоковых ID
// ============================================================================

class AbstractStreamIdGenerator {
 public:
  virtual ~AbstractStreamIdGenerator() = default;

  // Продвигает позицию указанного писателя до new_id, если она больше текущей.
  virtual void advance(std::string_view instance_name, int64_t new_id) = 0;

  // Возвращает максимальный stream_id, для которого все меньшие или равные ID
  // гарантированно завершены (зафиксированы или откачены).
  [[nodiscard]] virtual int64_t get_current_token() const = 0;

  // Возвращает текущую позицию указанного писателя.
  [[nodiscard]] virtual int64_t get_current_token_for_writer(
      std::string_view instance_name) const = 0;

  // Возвращает минимальный локальный текущий токен данного инстанса.
  [[nodiscard]] virtual int64_t get_minimal_local_current_token() const = 0;

  // Возвращает копию карты позиций всех известных писателей (для RoomStreamToken /
  // MultiWriterStreamToken::from_generator).
  [[nodiscard]] virtual std::map<std::string, int64_t> get_positions() const = 0;

  // Выделяет один потоковый ID под управлением RAII-охранника.
  [[nodiscard]] virtual StreamIdGeneratorGuard get_next() = 0;

  // Выделяет `n` потоковых ID под управлением RAII-охранника.
  [[nodiscard]] virtual MultiStreamIdGeneratorGuard get_next_mult(
      std::size_t n) = 0;

  // Выделяет один потоковый ID внутри активной транзакции; завершение привязывается
  // к call_after / call_on_exception транзакции.
  [[nodiscard]] virtual int64_t get_next_txn(TransactionHooks& txn) = 0;

  // Выделяет `n` потоковых ID внутри активной транзакции.
  [[nodiscard]] virtual std::vector<int64_t> get_next_mult_txn(
      TransactionHooks& txn, std::size_t n) = 0;

  // Шаблонная перегрузка get_next_txn для LoggingTransaction и совместимых типов.
  template <typename TxnT>
    requires(!std::derived_from<std::remove_cvref_t<TxnT>, TransactionHooks>) &&
            requires(TxnT& t, std::function<void()> cb) {
              t.call_after(cb);
              t.call_on_exception(cb);
            }
  [[nodiscard]] int64_t get_next_txn(TxnT& txn) {
    detail::TransactionHooksAdapter<TxnT> adapter(txn);
    return get_next_txn(adapter);
  }

  // Шаблонная перегрузка get_next_mult_txn для LoggingTransaction и совместимых типов.
  template <typename TxnT>
    requires(!std::derived_from<std::remove_cvref_t<TxnT>, TransactionHooks>) &&
            requires(TxnT& t, std::function<void()> cb) {
              t.call_after(cb);
              t.call_on_exception(cb);
            }
  [[nodiscard]] std::vector<int64_t> get_next_mult_txn(TxnT& txn,
                                                       std::size_t n) {
    detail::TransactionHooksAdapter<TxnT> adapter(txn);
    return get_next_mult_txn(adapter, n);
  }
};

// ============================================================================
// StreamIdGenerator — однописательский генератор с отслеживанием in-flight ID
// ============================================================================

class StreamIdGenerator : public AbstractStreamIdGenerator {
 public:
  StreamIdGenerator(
      Connection& db_conn,
      std::string_view table,
      std::string_view column,
      std::vector<std::pair<std::string, std::string>> extra_tables = {},
      int64_t step = 1,
      std::string instance_name = "master",
      NotifyReplicationCallback notify_replication = {});

  explicit StreamIdGenerator(int64_t initial_id,
                             int64_t step = 1,
                             std::string instance_name = "master",
                             NotifyReplicationCallback notify_replication = {});

  // Перегрузка конструктора для интеграции с forward-declared DatabasePool*.
  template <typename PoolT>
    requires std::same_as<std::remove_cv_t<PoolT>, DatabasePool>
  StreamIdGenerator(
      PoolT* db_pool,
      std::string_view table,
      std::string_view column,
      std::vector<std::pair<std::string, std::string>> extra_tables = {},
      int64_t step = 1,
      std::string instance_name = "master",
      NotifyReplicationCallback notify_replication = {})
      : StreamIdGenerator(
            load_initial_id_from_pool(db_pool, table, column, extra_tables, step),
            step,
            std::move(instance_name),
            std::move(notify_replication)) {}

  StreamIdGenerator(const StreamIdGenerator&) = delete;
  StreamIdGenerator& operator=(const StreamIdGenerator&) = delete;

  void advance(std::string_view instance_name, int64_t new_id) override;
  [[nodiscard]] int64_t get_current_token() const override;
  [[nodiscard]] int64_t get_current_token_for_writer(
      std::string_view instance_name) const override;
  [[nodiscard]] int64_t get_minimal_local_current_token() const override;
  [[nodiscard]] std::map<std::string, int64_t> get_positions() const override;

  [[nodiscard]] StreamIdGeneratorGuard get_next() override;
  [[nodiscard]] MultiStreamIdGeneratorGuard get_next_mult(
      std::size_t n) override;
  [[nodiscard]] int64_t get_next_txn(TransactionHooks& txn) override;
  [[nodiscard]] std::vector<int64_t> get_next_mult_txn(
      TransactionHooks& txn, std::size_t n) override;

  using AbstractStreamIdGenerator::get_next_mult_txn;
  using AbstractStreamIdGenerator::get_next_txn;

  [[nodiscard]] int64_t step() const noexcept { return step_; }
  [[nodiscard]] const std::string& instance_name() const noexcept {
    return instance_name_;
  }
  [[nodiscard]] std::size_t unfinished_count() const;

 protected:
  struct InFlightEntry {
    int64_t id = 0;
    bool finished = false;
  };

  void mark_id_finished(int64_t id);
  void mark_ids_finished(const std::vector<int64_t>& ids);
  void notify_replication() const;

  static int64_t load_initial_id(
      Connection& db_conn,
      std::string_view table,
      std::string_view column,
      const std::vector<std::pair<std::string, std::string>>& extra_tables,
      int64_t step);

  template <typename PoolT>
  static int64_t load_initial_id_from_pool(
      PoolT* db_pool,
      std::string_view table,
      std::string_view column,
      const std::vector<std::pair<std::string, std::string>>& extra_tables,
      int64_t step) {
    auto exec = adapt_database_pool(db_pool);
    int64_t loaded = step;
    if (exec.run_with_connection) {
      exec.run_with_connection([&](Connection& conn) {
        loaded = load_initial_id(conn, table, column, extra_tables, step);
      });
      return loaded;
    }
    throw std::logic_error(
        "DatabasePool does not support run_with_connection for StreamIdGenerator");
  }

  mutable std::mutex lock_;
  int64_t step_ = 1;
  int64_t current_max_ = 1;
  int64_t next_id_ = 1;
  std::deque<InFlightEntry> unfinished_ids_;
  std::string instance_name_ = "master";
  NotifyReplicationCallback notify_replication_;
};

// ============================================================================
// ChainedIdGenerator — генератор, связанный с вышестоящим потоковым генератором
// ============================================================================

// Генерирует собственные потоковые ID и одновременно фиксирует текущую позицию
// связанного (chained) генератора при выдаче токена, гарантируя согласованное
// продвижение пары (own_id, chained_id) при завершении out-of-order транзакций.
class ChainedIdGenerator final : public StreamIdGenerator {
 public:
  ChainedIdGenerator(
      AbstractStreamIdGenerator& chained_generator,
      Connection& db_conn,
      std::string_view table,
      std::string_view column,
      std::vector<std::pair<std::string, std::string>> extra_tables = {},
      int64_t step = 1,
      std::string instance_name = "master",
      NotifyReplicationCallback notify_replication = {});

  ChainedIdGenerator(AbstractStreamIdGenerator& chained_generator,
                     int64_t initial_id,
                     int64_t step = 1,
                     std::string instance_name = "master",
                     NotifyReplicationCallback notify_replication = {});

  template <typename PoolT>
    requires std::same_as<std::remove_cv_t<PoolT>, DatabasePool>
  ChainedIdGenerator(
      AbstractStreamIdGenerator& chained_generator,
      PoolT* db_pool,
      std::string_view table,
      std::string_view column,
      std::vector<std::pair<std::string, std::string>> extra_tables = {},
      int64_t step = 1,
      std::string instance_name = "master",
      NotifyReplicationCallback notify_replication = {})
      : StreamIdGenerator(db_pool,
                          table,
                          column,
                          std::move(extra_tables),
                          step,
                          std::move(instance_name),
                          std::move(notify_replication)),
        chained_generator_(&chained_generator),
        current_chained_max_(chained_generator.get_current_token()) {}

  void advance(std::string_view instance_name, int64_t new_id) override;
  void advance_pair(std::string_view instance_name,
                    int64_t new_id,
                    int64_t new_chained_id);

  // Возвращает текущую согласованную пару (own_stream_id, chained_stream_id).
  [[nodiscard]] std::pair<int64_t, int64_t> get_current_token_pair() const;

  // Возвращает текущую согласованную позицию связанного генератора.
  [[nodiscard]] int64_t get_current_chained_token() const;

  [[nodiscard]] StreamIdGeneratorGuard get_next() override;
  [[nodiscard]] MultiStreamIdGeneratorGuard get_next_mult(
      std::size_t n) override;
  [[nodiscard]] int64_t get_next_txn(TransactionHooks& txn) override;
  [[nodiscard]] std::vector<int64_t> get_next_mult_txn(
      TransactionHooks& txn, std::size_t n) override;

  using AbstractStreamIdGenerator::get_next_mult_txn;
  using AbstractStreamIdGenerator::get_next_txn;

 private:
  struct ChainedInFlightEntry {
    int64_t own_id = 0;
    int64_t chained_id = 0;
    bool finished = false;
  };

  void mark_chained_ids_finished(const std::vector<int64_t>& ids);

  AbstractStreamIdGenerator* chained_generator_ = nullptr;
  int64_t current_chained_max_ = 0;
  std::deque<ChainedInFlightEntry> unfinished_chained_;
};

// ============================================================================
// MultiWriterIdGenerator и BackwardsMultiWriterIdGenerator
// (точный перевод synapse/storage/util/id_generators.py)
// ============================================================================

// Описание таблицы, связанной с многописательским потоком:
// (имя таблицы, столбец имени инстанса-писателя, столбец stream_id).
struct StreamTableSpec {
  std::string table;
  std::string instance_column;
  std::string id_column;
};

// Параметры инициализации MultiWriterIdGenerator.
struct MultiWriterIdGeneratorOptions {
  std::string stream_name;
  std::string server_name = "localhost";
  std::string instance_name = "master";
  std::vector<StreamTableSpec> tables;
  std::string sequence_name;
  std::vector<std::string> writers;
  bool positive = true;
  NotifyReplicationCallback notify_replication{};
};

// Генерирует и отслеживает потоковые ID для потоков с несколькими писателями.
// На PostgreSQL координирует выдачу ID через последовательность SEQUENCE,
// на SQLite использует локальный SequenceGenerator. Позиции удалённых писателей
// обновляются через advance() по репликации.
//
// ВАЖНО: Потоки с этим генератором начинают выдачу с ID 2 (ID 1 считается уже
// виденным), в точности повторяя поведение upstream Synapse v1.167.1.
class MultiWriterIdGenerator : public AbstractStreamIdGenerator {
 public:
  MultiWriterIdGenerator(Connection& db_conn,
                         DbExecutor db,
                         MultiWriterIdGeneratorOptions options);

  MultiWriterIdGenerator(Connection& db_conn,
                         const DatabaseEngine& engine,
                         MultiWriterIdGeneratorOptions options);

  // Перегрузка конструктора для прямой интеграции с forward-declared DatabasePool*.
  template <typename PoolT>
    requires std::same_as<std::remove_cv_t<PoolT>, DatabasePool>
  MultiWriterIdGenerator(Connection& db_conn,
                         PoolT* db_pool,
                         MultiWriterIdGeneratorOptions options)
      : MultiWriterIdGenerator(
            db_conn, adapt_database_pool(db_pool), std::move(options)) {}

  // Перегрузка с явным ReplicationNotifier* (или nullptr) и DatabasePool*.
  template <typename PoolT, typename NotifierPtr>
    requires std::same_as<std::remove_cv_t<PoolT>, DatabasePool> &&
             (std::is_pointer_v<std::remove_cvref_t<NotifierPtr>> ||
              std::same_as<std::remove_cvref_t<NotifierPtr>, std::nullptr_t>)
  MultiWriterIdGenerator(Connection& db_conn,
                         PoolT* db_pool,
                         NotifierPtr notifier,
                         std::string stream_name,
                         std::string server_name,
                         std::string instance_name,
                         std::vector<StreamTableSpec> tables,
                         std::string sequence_name,
                         std::vector<std::string> writers,
                         bool positive = true)
      : MultiWriterIdGenerator(
            db_conn,
            adapt_database_pool(db_pool),
            MultiWriterIdGeneratorOptions{
                .stream_name = std::move(stream_name),
                .server_name = std::move(server_name),
                .instance_name = std::move(instance_name),
                .tables = std::move(tables),
                .sequence_name = std::move(sequence_name),
                .writers = std::move(writers),
                .positive = positive,
                .notify_replication = adapt_replication_notifier(notifier),
            }) {}

  MultiWriterIdGenerator(const MultiWriterIdGenerator&) = delete;
  MultiWriterIdGenerator& operator=(const MultiWriterIdGenerator&) = delete;

  void advance(std::string_view instance_name, int64_t new_id) override;
  [[nodiscard]] int64_t get_current_token() const override;
  [[nodiscard]] int64_t get_current_token_for_writer(
      std::string_view instance_name) const override;
  [[nodiscard]] int64_t get_minimal_local_current_token() const override;
  [[nodiscard]] std::map<std::string, int64_t> get_positions() const override;

  [[nodiscard]] StreamIdGeneratorGuard get_next() override;
  [[nodiscard]] MultiStreamIdGeneratorGuard get_next_mult(
      std::size_t n) override;
  [[nodiscard]] int64_t get_next_txn(TransactionHooks& txn) override;
  [[nodiscard]] std::vector<int64_t> get_next_mult_txn(
      TransactionHooks& txn, std::size_t n) override;

  using AbstractStreamIdGenerator::get_next_mult_txn;
  using AbstractStreamIdGenerator::get_next_txn;

  // Возвращает максимальную позицию, до которой все предшествующие позиции
  // гарантированно сохранены в БД (с учётом всех писателей и непрерывных серий).
  [[nodiscard]] int64_t get_persisted_upto_position() const;

  // Возвращает максимальный ID, выданный базовым SequenceGenerator.
  [[nodiscard]] int64_t get_max_allocated_token();

  [[nodiscard]] const std::string& stream_name() const noexcept {
    return stream_name_;
  }
  [[nodiscard]] const std::string& server_name() const noexcept {
    return server_name_;
  }
  [[nodiscard]] const std::string& instance_name() const noexcept {
    return instance_name_;
  }
  [[nodiscard]] bool positive() const noexcept { return positive_; }
  [[nodiscard]] const std::vector<std::string>& writers() const noexcept {
    return writers_;
  }

 private:
  void ensure_is_writer() const;
  void report_current_position_locked();
  void load_current_ids(Connection& db_conn,
                        const std::vector<StreamTableSpec>& tables,
                        std::string_view sequence_name);
  [[nodiscard]] int64_t load_next_id_txn(Cursor& txn);
  [[nodiscard]] std::vector<int64_t> load_next_mult_id_txn(Cursor& txn,
                                                           std::size_t n);
  void mark_ids_as_finished(const std::vector<int64_t>& next_ids);
  void add_persisted_position_locked(int64_t new_id);
  void update_stream_positions_table_txn(Cursor& txn);
  void notify_replication() const;

  DbExecutor db_;
  NotifyReplicationCallback notifier_;
  std::string stream_name_;
  std::string server_name_;
  std::string instance_name_;
  bool positive_ = true;
  std::vector<std::string> writers_;
  std::unordered_set<std::string> writers_set_;
  int64_t return_factor_ = 1;

  pcp::metrics::GaugeChild* current_position_gauge_ = nullptr;

  mutable std::mutex lock_;

  // Внутренне все позиции хранятся как положительные числа; при возврате
  // наружу умножаются на return_factor_ (1 или -1).
  std::map<std::string, int64_t> current_positions_;

  // Отсортированное множество локальных ID, находящихся в обработке.
  std::set<int64_t> unfinished_ids_;

  // Отсортированный мультисет максимальных известных ID на момент запроса
  // новых значений из последовательности (предотвращает гонку при чтении sequence).
  std::multiset<int64_t> in_flight_fetches_;

  // Множество завершённых локальных ID, которые больше текущей позиции из-за
  // наличия меньших незавершённых ID.
  std::unordered_set<int64_t> finished_ids_;

  // Максимальная позиция, до которой все меньшие позиции гарантированно записаны.
  int64_t persisted_upto_position_ = 1;

  // Min-heap известных сохранённых позиций для пропуска непрерывных серий без дыр.
  std::priority_queue<int64_t, std::vector<int64_t>, std::greater<int64_t>>
      known_persisted_positions_;

  // Максимальный stream_id, виденный выделенным у любого писателя.
  int64_t max_seen_allocated_stream_id_ = 1;

  // Максимальная позиция локального инстанса (может опережать stream_positions,
  // когда нет активных записей).
  int64_t max_position_of_local_instance_ = 1;

  std::unique_ptr<SequenceGenerator> sequence_gen_;
};

// Специализация MultiWriterIdGenerator для обратных потоков (backfill),
// генерирующая отрицательные идентификаторы (-2, -3, -4, ...).
class BackwardsMultiWriterIdGenerator final : public MultiWriterIdGenerator {
 public:
  BackwardsMultiWriterIdGenerator(Connection& db_conn,
                                  DbExecutor db,
                                  MultiWriterIdGeneratorOptions options);

  BackwardsMultiWriterIdGenerator(Connection& db_conn,
                                  const DatabaseEngine& engine,
                                  MultiWriterIdGeneratorOptions options);

  template <typename PoolT>
    requires std::same_as<std::remove_cv_t<PoolT>, DatabasePool>
  BackwardsMultiWriterIdGenerator(Connection& db_conn,
                                  PoolT* db_pool,
                                  MultiWriterIdGeneratorOptions options)
      : BackwardsMultiWriterIdGenerator(
            db_conn, adapt_database_pool(db_pool), std::move(options)) {}

 private:
  static MultiWriterIdGeneratorOptions force_negative(
      MultiWriterIdGeneratorOptions options) noexcept;
};

// ============================================================================
// Хелперы SQL-границ и частичного чтения для шардированных MultiWriterStreamToken
// (перевод make_multiwriter_sharded_token_bounds_sql и
// advance_multiwriter_sharded_token_after_partial_read из id_generators.py)
// ============================================================================

// Строит параметризованное SQL-условие `from_token_exclusive < row <= to_token_inclusive`
// с учётом диалекта движка БД (IS на SQLite, IS NOT DISTINCT FROM на PostgreSQL).
[[nodiscard]] std::pair<std::string, SqlParams>
make_multiwriter_sharded_token_bounds_sql(
    const DatabaseEngine& db_engine,
    std::string_view stream_id_column,
    std::string_view instance_name_column,
    const pcp::types::MultiWriterStreamToken& from_token_exclusive,
    const pcp::types::MultiWriterStreamToken& to_token_inclusive);

// Вычисляет новый нижний токен после частичного чтения строк, упорядоченных по stream_id.
[[nodiscard]] pcp::types::MultiWriterStreamToken
advance_multiwriter_sharded_token_after_partial_read(
    const pcp::types::MultiWriterStreamToken& from_token_exclusive,
    const pcp::types::MultiWriterStreamToken& to_token_inclusive,
    int64_t last_read_stream_id);

}  // namespace pcp::storage::util
