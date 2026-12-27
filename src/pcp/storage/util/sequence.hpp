#pragma once

// Генераторы последовательностей БД (PostgreSQL SEQUENCE / локальная блокировка)
// и трекеры ожидания завершения частичного состояния комнат/событий.
// Перевод synapse/storage/util/sequence.py и
// synapse/storage/util/partial_state_events_tracker.py Matrix Synapse v1.167.1.

#include "pcp/pch.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/util/async_helpers.hpp"
#include "pcp/util/system_utils.hpp"

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

namespace pcp::storage {

// Предварительные объявления типов пула соединений (определяются в pcp/storage/database.hpp).
class DatabasePool;
class LoggingDatabaseConnection;
class LoggingTransaction;

// ============================================================================
// DbExecutor — легковесный интерфейс выполнения транзакций и операций с БД
// ============================================================================

// Позволяет компонентам хранения (BackgroundUpdater, MultiWriterIdGenerator,
// PartialStateEventsTracker и др.) работать как напрямую поверх DatabaseEngine/Connection,
// так и через DatabasePool без жёсткой зависимости заголовочных файлов.
struct DbExecutor {
  // Имя логического подключения к БД (например, "master", "state").
  std::string database_name = "master";

  // Указатель на движок БД (SQLite3Engine / PostgresEngine); может быть nullptr.
  const DatabaseEngine* engine = nullptr;

  // Необязательная невладеющая ссылка на DatabasePool (для интеграции и диагностики).
  DatabasePool* db_pool = nullptr;

  // Выполняет транзакцию БД (аналог DatabasePool.runInteraction).
  // Параметры: (desc, fn, db_autocommit).
  std::function<void(std::string_view desc,
                     const std::function<void(Cursor&)>& fn,
                     bool db_autocommit)>
      run_interaction;

  // Выполняет операцию напрямую с соединением БД (аналог DatabasePool.runWithConnection).
  std::function<void(const std::function<void(Connection&)>& fn)>
      run_with_connection;

  [[nodiscard]] bool valid() const noexcept {
    return static_cast<bool>(run_interaction) ||
           static_cast<bool>(run_with_connection);
  }
};

// Создаёт потокобезопасный DbExecutor поверх существующего Connection и DatabaseEngine.
// Все вызовы сериализуются внутренним мьютексом (безопасно для SQLite и тестов).
[[nodiscard]] DbExecutor make_connection_executor(
    Connection& conn,
    const DatabaseEngine& engine,
    std::string database_name = "master");

// Создаёт DbExecutor, открывающий соединение из DatabaseEngine::open_connection() на каждый вызов.
[[nodiscard]] DbExecutor make_engine_executor(
    const DatabaseEngine& engine,
    std::string database_name = "master");

namespace detail {

// Извлекает ссылку на Cursor из объекта транзакции (Cursor или LoggingTransaction).
template <typename TxnT>
Cursor& extract_cursor_ref(TxnT& txn) {
  if constexpr (std::derived_from<std::remove_cvref_t<TxnT>, Cursor>) {
    return static_cast<Cursor&>(txn);
  } else if constexpr (requires { txn.cursor(); }) {
    auto&& c = txn.cursor();
    if constexpr (requires { *c; }) {
      return *c;
    } else {
      return c;
    }
  } else if constexpr (requires { txn.txn(); }) {
    auto&& c = txn.txn();
    if constexpr (requires { *c; }) {
      return *c;
    } else {
      return c;
    }
  } else {
    static_assert(std::derived_from<std::remove_cvref_t<TxnT>, Cursor>,
                  "Transaction type must derive from Cursor or expose cursor()/txn()");
  }
}

// Извлекает ссылку на Connection из объекта соединения (Connection или LoggingDatabaseConnection).
template <typename ConnT>
Connection& extract_connection_ref(ConnT& conn) {
  if constexpr (std::derived_from<std::remove_cvref_t<ConnT>, Connection>) {
    return static_cast<Connection&>(conn);
  } else if constexpr (requires { conn.conn(); }) {
    auto&& c = conn.conn();
    if constexpr (requires { *c; }) {
      return *c;
    } else {
      return c;
    }
  } else if constexpr (requires { conn.connection(); }) {
    auto&& c = conn.connection();
    if constexpr (requires { *c; }) {
      return *c;
    } else {
      return c;
    }
  } else {
    static_assert(std::derived_from<std::remove_cvref_t<ConnT>, Connection>,
                  "Connection type must derive from Connection or expose conn()/connection()");
  }
}

// Выполняет функцию в транзакции или режиме autocommit на указанном соединении.
void run_interaction_on_connection(Connection& conn,
                                   const DatabaseEngine* engine,
                                   const std::function<void(Cursor&)>& fn,
                                   bool db_autocommit);

}  // namespace detail

// Адаптирует произвольный DatabasePool (включая pcp::storage::DatabasePool при его
// видимом определении на стороне вызывающего кода) к интерфейсу DbExecutor.
template <typename PoolT>
[[nodiscard]] DbExecutor adapt_database_pool(PoolT* pool) {
  if (pool == nullptr) {
    throw std::invalid_argument("DatabasePool pointer cannot be null");
  }

  DbExecutor exec;
  if constexpr (std::same_as<std::remove_cv_t<PoolT>, DatabasePool>) {
    exec.db_pool = const_cast<DatabasePool*>(pool);
  }

  if constexpr (requires { pool->name(); }) {
    exec.database_name = std::string(pool->name());
  } else if constexpr (requires { pool->database_name(); }) {
    exec.database_name = std::string(pool->database_name());
  }

  if constexpr (requires { pool->engine(); }) {
    decltype(auto) eng = pool->engine();
    if constexpr (std::is_pointer_v<std::remove_cvref_t<decltype(eng)>>) {
      exec.engine = eng;
    } else {
      exec.engine = &eng;
    }
  } else if constexpr (requires { pool->database_engine(); }) {
    decltype(auto) eng = pool->database_engine();
    if constexpr (std::is_pointer_v<std::remove_cvref_t<decltype(eng)>>) {
      exec.engine = eng;
    } else {
      exec.engine = &eng;
    }
  }

  const DatabaseEngine* captured_engine = exec.engine;

  // Адаптация run_with_connection / runWithConnection.
  if constexpr (requires(const std::function<void(Connection&)>& f) {
                  pool->run_with_connection(f);
                }) {
    exec.run_with_connection = [pool](const std::function<void(Connection&)>& fn) {
      static_cast<void>(pool->run_with_connection(fn));
    };
  } else if constexpr (requires {
                         pool->run_with_connection([](auto&) {});
                       }) {
    exec.run_with_connection = [pool](const std::function<void(Connection&)>& fn) {
      static_cast<void>(pool->run_with_connection([&fn](auto& raw_conn) {
        fn(detail::extract_connection_ref(raw_conn));
      }));
    };
  } else if constexpr (requires(const std::function<void(Connection&)>& f) {
                         pool->runWithConnection(f);
                       }) {
    exec.run_with_connection = [pool](const std::function<void(Connection&)>& fn) {
      static_cast<void>(pool->runWithConnection(fn));
    };
  } else if constexpr (requires {
                         pool->runWithConnection([](auto&) {});
                       }) {
    exec.run_with_connection = [pool](const std::function<void(Connection&)>& fn) {
      static_cast<void>(pool->runWithConnection([&fn](auto& raw_conn) {
        fn(detail::extract_connection_ref(raw_conn));
      }));
    };
  } else if constexpr (requires { pool->open_connection(); }) {
    exec.run_with_connection = [pool](const std::function<void(Connection&)>& fn) {
      auto conn = pool->open_connection();
      fn(*conn);
    };
  } else if (captured_engine != nullptr) {
    exec.run_with_connection = [captured_engine](const std::function<void(Connection&)>& fn) {
      auto conn = captured_engine->open_connection(true);
      fn(*conn);
    };
  }

  // Адаптация run_interaction / runInteraction (совместима с const std::string& и std::string_view).
  if constexpr (requires(const std::string& d,
                         const std::function<void(Cursor&)>& f,
                         bool ac) {
                  pool->run_interaction(d, f, ac);
                }) {
    exec.run_interaction = [pool](std::string_view desc,
                                  const std::function<void(Cursor&)>& fn,
                                  bool db_autocommit) {
      static_cast<void>(
          pool->run_interaction(std::string(desc), fn, db_autocommit));
    };
  } else if constexpr (requires(const std::string& d, bool ac) {
                         pool->run_interaction(d, [](auto&) {}, ac);
                       }) {
    exec.run_interaction = [pool](std::string_view desc,
                                  const std::function<void(Cursor&)>& fn,
                                  bool db_autocommit) {
      static_cast<void>(pool->run_interaction(
          std::string(desc),
          [&fn](auto& txn) { fn(detail::extract_cursor_ref(txn)); },
          db_autocommit));
    };
  } else if constexpr (requires(const std::string& d,
                                const std::function<void(Cursor&)>& f) {
                         pool->run_interaction(d, f);
                       }) {
    exec.run_interaction = [pool, run_conn = exec.run_with_connection,
                            captured_engine](
                               std::string_view desc,
                               const std::function<void(Cursor&)>& fn,
                               bool db_autocommit) {
      if (db_autocommit && run_conn) {
        run_conn([captured_engine, &fn](Connection& conn) {
          detail::run_interaction_on_connection(conn, captured_engine, fn, true);
        });
        return;
      }
      static_cast<void>(pool->run_interaction(std::string(desc), fn));
    };
  } else if constexpr (requires(const std::string& d) {
                         pool->run_interaction(d, [](auto&) {});
                       }) {
    exec.run_interaction = [pool, run_conn = exec.run_with_connection,
                            captured_engine](
                               std::string_view desc,
                               const std::function<void(Cursor&)>& fn,
                               bool db_autocommit) {
      if (db_autocommit && run_conn) {
        run_conn([captured_engine, &fn](Connection& conn) {
          detail::run_interaction_on_connection(conn, captured_engine, fn, true);
        });
        return;
      }
      static_cast<void>(
          pool->run_interaction(std::string(desc), [&fn](auto& txn) {
            fn(detail::extract_cursor_ref(txn));
          }));
    };
  } else if constexpr (requires(const std::string& d,
                                const std::function<void(Cursor&)>& f,
                                bool ac) {
                         pool->runInteraction(d, f, ac);
                       }) {
    exec.run_interaction = [pool](std::string_view desc,
                                  const std::function<void(Cursor&)>& fn,
                                  bool db_autocommit) {
      static_cast<void>(
          pool->runInteraction(std::string(desc), fn, db_autocommit));
    };
  } else if constexpr (requires(const std::string& d, bool ac) {
                         pool->runInteraction(d, [](auto&) {}, ac);
                       }) {
    exec.run_interaction = [pool](std::string_view desc,
                                  const std::function<void(Cursor&)>& fn,
                                  bool db_autocommit) {
      static_cast<void>(pool->runInteraction(
          std::string(desc),
          [&fn](auto& txn) { fn(detail::extract_cursor_ref(txn)); },
          db_autocommit));
    };
  } else if constexpr (requires(const std::string& d,
                                const std::function<void(Cursor&)>& f) {
                         pool->runInteraction(d, f);
                       }) {
    exec.run_interaction = [pool, run_conn = exec.run_with_connection,
                            captured_engine](
                               std::string_view desc,
                               const std::function<void(Cursor&)>& fn,
                               bool db_autocommit) {
      if (db_autocommit && run_conn) {
        run_conn([captured_engine, &fn](Connection& conn) {
          detail::run_interaction_on_connection(conn, captured_engine, fn, true);
        });
        return;
      }
      static_cast<void>(pool->runInteraction(std::string(desc), fn));
    };
  } else if constexpr (requires(const std::string& d) {
                         pool->runInteraction(d, [](auto&) {});
                       }) {
    exec.run_interaction = [pool, run_conn = exec.run_with_connection,
                            captured_engine](
                               std::string_view desc,
                               const std::function<void(Cursor&)>& fn,
                               bool db_autocommit) {
      if (db_autocommit && run_conn) {
        run_conn([captured_engine, &fn](Connection& conn) {
          detail::run_interaction_on_connection(conn, captured_engine, fn, true);
        });
        return;
      }
      static_cast<void>(
          pool->runInteraction(std::string(desc), [&fn](auto& txn) {
            fn(detail::extract_cursor_ref(txn));
          }));
    };
  } else if (exec.run_with_connection) {
    exec.run_interaction = [run_conn = exec.run_with_connection, captured_engine](
                               std::string_view /*desc*/,
                               const std::function<void(Cursor&)>& fn,
                               bool db_autocommit) {
      run_conn([captured_engine, &fn, db_autocommit](Connection& conn) {
        detail::run_interaction_on_connection(
            conn, captured_engine, fn, db_autocommit);
      });
    };
  }

  return exec;
}

namespace util {

// ============================================================================
// Вспомогательная функция формирования SQL-предиката IN / ANY
// ============================================================================

// Строит параметризованный SQL-предикат проверки принадлежности столбца списку:
// - при пустом списке возвращает "FALSE" (или "TRUE" при negative == true);
// - на PostgreSQL (supports_using_any_list) формирует `col = ANY(?)` / `col != ALL(?)`
//   с литералом массива PostgreSQL;
// - на SQLite формирует `col IN (?, ?, ...)` / `col NOT IN (?, ?, ...)`.
[[nodiscard]] std::pair<std::string, SqlParams> build_in_list_sql_clause(
    const DatabaseEngine* engine,
    std::string_view column,
    const SqlParams& values,
    bool negative = false);

[[nodiscard]] std::pair<std::string, SqlParams> build_in_list_sql_clause(
    const DatabaseEngine* engine,
    std::string_view column,
    const std::vector<std::string>& values,
    bool negative = false);

// ============================================================================
// Часть 1: SequenceGenerator, PostgresSequenceGenerator, LocalSequenceGenerator
// (перевод synapse/storage/util/sequence.py)
// ============================================================================

// Формирует сообщение об ошибке несогласованности последовательности PostgreSQL
// и таблицы stream_positions (аналог _INCONSISTENT_STREAM_ERROR в sequence.py).
[[nodiscard]] std::string format_inconsistent_stream_error(
    std::string_view sequence_name,
    std::string_view stream_name);

// Колбэк ленивого получения начального максимального ID для LocalSequenceGenerator.
using GetFirstCallbackType = std::function<int64_t(Cursor&)>;

// Абстрактный базовый класс генератора уникальной последовательности целых чисел.
class SequenceGenerator {
 public:
  virtual ~SequenceGenerator() = default;

  // Возвращает следующий ID в последовательности внутри текущей транзакции.
  [[nodiscard]] virtual int64_t get_next_id_txn(Cursor& txn) = 0;

  // Возвращает следующие `n` ID в последовательности внутри текущей транзакции.
  [[nodiscard]] virtual std::vector<int64_t> get_next_mult_txn(
      Cursor& txn, std::size_t n) = 0;

  // Вызывается при запуске сервера для проверки, что текущее значение
  // последовательности >= максимального ID в таблице (и >= stream_positions).
  // При отставании последовательности PostgreSQL обновляет её через setval(),
  // а при расхождении со stream_positions выбрасывает IncorrectDatabaseSetup.
  virtual void check_consistency(
      Connection& db_conn,
      std::string_view table,
      std::string_view id_column,
      std::optional<std::string_view> stream_name = std::nullopt,
      bool positive = true) = 0;

  // Возвращает максимальный выданный генератором идентификатор.
  [[nodiscard]] virtual int64_t get_max_allocated(Cursor& txn) = 0;
};

// Реализация SequenceGenerator на основе последовательности PostgreSQL (SEQUENCE).
class PostgresSequenceGenerator final : public SequenceGenerator {
 public:
  explicit PostgresSequenceGenerator(std::string sequence_name);

  [[nodiscard]] const std::string& sequence_name() const noexcept {
    return sequence_name_;
  }

  [[nodiscard]] int64_t get_next_id_txn(Cursor& txn) override;

  [[nodiscard]] std::vector<int64_t> get_next_mult_txn(
      Cursor& txn, std::size_t n) override;

  void check_consistency(
      Connection& db_conn,
      std::string_view table,
      std::string_view id_column,
      std::optional<std::string_view> stream_name = std::nullopt,
      bool positive = true) override;

  [[nodiscard]] int64_t get_max_allocated(Cursor& txn) override;

 private:
  std::string sequence_name_;
};

// Реализация SequenceGenerator на основе локального мьютекса в памяти процесса
// (используется на SQLite в монолитном режиме).
class LocalSequenceGenerator final : public SequenceGenerator {
 public:
  explicit LocalSequenceGenerator(GetFirstCallbackType get_first_callback);

  [[nodiscard]] int64_t get_next_id_txn(Cursor& txn) override;

  [[nodiscard]] std::vector<int64_t> get_next_mult_txn(
      Cursor& txn, std::size_t n) override;

  void check_consistency(
      Connection& db_conn,
      std::string_view table,
      std::string_view id_column,
      std::optional<std::string_view> stream_name = std::nullopt,
      bool positive = true) override;

  [[nodiscard]] int64_t get_max_allocated(Cursor& txn) override;

 private:
  void ensure_initialized_locked(Cursor& txn);

  // Колбэк очищается после первого вызова (аналог self._callback = None в sequence.py).
  GetFirstCallbackType callback_;
  std::optional<int64_t> current_max_id_;
  mutable std::mutex lock_;
};

// Фабрика создания оптимального SequenceGenerator:
// PostgresSequenceGenerator для PostgreSQL и LocalSequenceGenerator для SQLite.
// При заданном `table` дополнительно вызывает check_consistency().
[[nodiscard]] std::unique_ptr<SequenceGenerator> build_sequence_generator(
    Connection& db_conn,
    const DatabaseEngine& database_engine,
    GetFirstCallbackType get_first_callback,
    std::string_view sequence_name,
    std::optional<std::string_view> table = std::nullopt,
    std::optional<std::string_view> id_column = std::nullopt,
    std::optional<std::string_view> stream_name = std::nullopt,
    bool positive = true);

// ============================================================================
// Часть 2: PartialStateEventsTracker и PartialCurrentStateTracker
// (перевод synapse/storage/util/partial_state_events_tracker.py)
// ============================================================================

// Отслеживает события с частичным состоянием (после partial-state join) и позволяет
// ожидать их полной ресинхронизации состояния без гонок между проверкой БД и уведомлением.
class PartialStateEventsTracker {
 public:
  // Колбэк проверки partial_state_events: event_ids -> (event_id -> is_partial).
  using GetPartialStateEventsCallback =
      std::function<std::unordered_map<std::string, bool>(
          const std::vector<std::string>&)>;

  explicit PartialStateEventsTracker(
      GetPartialStateEventsCallback get_partial_state_events);

  // Создаёт трекер, опрашивающий таблицу `partial_state_events` напрямую через DbExecutor.
  explicit PartialStateEventsTracker(DbExecutor db);

  // Создаёт трекер поверх прямого Connection и DatabaseEngine.
  PartialStateEventsTracker(Connection& conn, const DatabaseEngine& engine);

  // Создаёт трекер поверх forward-declared DatabasePool*.
  template <typename PoolT>
    requires std::same_as<std::remove_cv_t<PoolT>, DatabasePool>
  explicit PartialStateEventsTracker(PoolT* db_pool)
      : PartialStateEventsTracker(adapt_database_pool(db_pool)) {}

  // Создаёт трекер поверх любого хранилища с методом get_partial_state_events(event_ids)
  // (например, EventsWorkerStore).
  template <typename StoreT>
    requires(!std::same_as<std::remove_cvref_t<StoreT>, PartialStateEventsTracker>) &&
            (!std::same_as<std::remove_cvref_t<StoreT>, DbExecutor>) &&
            (!std::is_pointer_v<std::remove_cvref_t<StoreT>>) &&
            requires(StoreT& s, const std::vector<std::string>& ids) {
              { s.get_partial_state_events(ids) };
            }
  explicit PartialStateEventsTracker(StoreT& store)
      : PartialStateEventsTracker(
            [&store](const std::vector<std::string>& event_ids)
                -> std::unordered_map<std::string, bool> {
              auto raw = store.get_partial_state_events(event_ids);
              std::unordered_map<std::string, bool> out;
              out.reserve(raw.size());
              for (const auto& [k, v] : raw) {
                out.emplace(k, static_cast<bool>(v));
              }
              return out;
            }) {}

  PartialStateEventsTracker(const PartialStateEventsTracker&) = delete;
  PartialStateEventsTracker& operator=(const PartialStateEventsTracker&) = delete;

  // Уведомляет всех ожидающих, что событие `event_id` теперь имеет полное состояние.
  void notify_un_partial_stated(std::string_view event_id);

  // Блокирующее ожидание полной ресинхронизации состояния всех указанных событий
  // с поддержкой отмены через CancellationToken (аналог @cancellable await_full_state).
  void await_full_state(const std::vector<std::string>& event_ids,
                        const pcp::util::CancellationToken& cancel = {});

  // Неблокирующий вариант ожидания, возвращающий Deferred<void>.
  [[nodiscard]] pcp::util::Deferred<void> await_full_state_deferred(
      const std::vector<std::string>& event_ids);

  // Диагностические счётчики ожидающих событий и наблюдателей.
  [[nodiscard]] std::size_t pending_event_count() const;
  [[nodiscard]] std::size_t pending_observer_count() const;

 private:
  void remove_observer(const std::string& event_id, uint64_t observer_id);

  GetPartialStateEventsCallback get_partial_state_events_;
  mutable std::mutex mutex_;
  std::unordered_map<std::string,
                     std::unordered_map<uint64_t, pcp::util::Deferred<void>>>
      observers_;
  uint64_t next_observer_id_ = 1;
};

// Отслеживает комнаты с частичным текущим состоянием (после partial-state join)
// и позволяет ожидать их полной ресинхронизации.
class PartialCurrentStateTracker {
 public:
  // Колбэк проверки partial_state_rooms: room_id -> is_partial.
  using IsPartialStateRoomCallback = std::function<bool(const std::string&)>;

  explicit PartialCurrentStateTracker(
      IsPartialStateRoomCallback is_partial_state_room);

  // Создаёт трекер, опрашивающий таблицу `partial_state_rooms` напрямую через DbExecutor.
  explicit PartialCurrentStateTracker(DbExecutor db);

  // Создаёт трекер поверх прямого Connection и DatabaseEngine.
  PartialCurrentStateTracker(Connection& conn, const DatabaseEngine& engine);

  // Создаёт трекер поверх forward-declared DatabasePool*.
  template <typename PoolT>
    requires std::same_as<std::remove_cv_t<PoolT>, DatabasePool>
  explicit PartialCurrentStateTracker(PoolT* db_pool)
      : PartialCurrentStateTracker(adapt_database_pool(db_pool)) {}

  // Создаёт трекер поверх любого хранилища с методом is_partial_state_room(room_id)
  // (например, RoomWorkerStore).
  template <typename StoreT>
    requires(!std::same_as<std::remove_cvref_t<StoreT>, PartialCurrentStateTracker>) &&
            (!std::same_as<std::remove_cvref_t<StoreT>, DbExecutor>) &&
            (!std::is_pointer_v<std::remove_cvref_t<StoreT>>) &&
            requires(StoreT& s, const std::string& room_id) {
              { s.is_partial_state_room(room_id) } -> std::convertible_to<bool>;
            }
  explicit PartialCurrentStateTracker(StoreT& store)
      : PartialCurrentStateTracker([&store](const std::string& room_id) -> bool {
          return static_cast<bool>(store.is_partial_state_room(room_id));
        }) {}

  PartialCurrentStateTracker(const PartialCurrentStateTracker&) = delete;
  PartialCurrentStateTracker& operator=(const PartialCurrentStateTracker&) = delete;

  // Уведомляет всех ожидающих, что комната `room_id` теперь имеет полное текущее состояние.
  void notify_un_partial_stated(std::string_view room_id);

  // Блокирующее ожидание полного текущего состояния комнаты с поддержкой отмены.
  void await_full_state(const std::string& room_id,
                        const pcp::util::CancellationToken& cancel = {});

  // Неблокирующий вариант ожидания, возвращающий Deferred<void>.
  [[nodiscard]] pcp::util::Deferred<void> await_full_state_deferred(
      const std::string& room_id);

  // Диагностические счётчики ожидающих комнат и наблюдателей.
  [[nodiscard]] std::size_t pending_room_count() const;
  [[nodiscard]] std::size_t pending_observer_count() const;

 private:
  void remove_observer(const std::string& room_id, uint64_t observer_id);

  IsPartialStateRoomCallback is_partial_state_room_;
  mutable std::mutex mutex_;
  std::unordered_map<std::string,
                     std::unordered_map<uint64_t, pcp::util::Deferred<void>>>
      observers_;
  uint64_t next_observer_id_ = 1;
};

}  // namespace util
}  // namespace pcp::storage
