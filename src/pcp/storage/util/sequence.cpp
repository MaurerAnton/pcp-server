#include "pcp/storage/util/sequence.hpp"

#include "pcp/logging/context.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/storage/engines/postgres.hpp"
#include "pcp/util/iterutils.hpp"

#include <atomic>
#include <exception>
#include <sstream>
#include <stdexcept>
#include <unordered_set>

namespace pcp::storage {

namespace detail {

void run_interaction_on_connection(Connection& conn,
                                   const DatabaseEngine* engine,
                                   const std::function<void(Cursor&)>& fn,
                                   bool db_autocommit) {
  if (db_autocommit) {
    if (engine != nullptr) {
      if (engine->in_transaction(conn)) {
        conn.rollback();
      }
      engine->attempt_to_set_autocommit(conn, true);
    } else {
      if (conn.in_transaction()) {
        conn.rollback();
      }
      conn.set_autocommit(true);
    }

    struct AutocommitRestoreGuard {
      Connection& c;
      const DatabaseEngine* eng;
      ~AutocommitRestoreGuard() noexcept {
        try {
          if (eng != nullptr) {
            eng->attempt_to_set_autocommit(c, false);
          } else {
            c.set_autocommit(false);
          }
        } catch (...) {
        }
      }
    } restore_guard{conn, engine};

    auto cur = conn.cursor();
    fn(*cur);
    cur->close();
    return;
  }

  ScopedTransaction txn(conn);
  auto cur = conn.cursor();
  fn(*cur);
  cur->close();
  txn.commit();
}

}  // namespace detail

DbExecutor make_connection_executor(Connection& conn,
                                    const DatabaseEngine& engine,
                                    std::string database_name) {
  auto conn_mutex = std::make_shared<std::mutex>();

  DbExecutor exec;
  exec.database_name = std::move(database_name);
  exec.engine = &engine;
  exec.db_pool = nullptr;

  exec.run_interaction = [&conn, &engine, conn_mutex](
                             std::string_view /*desc*/,
                             const std::function<void(Cursor&)>& fn,
                             bool db_autocommit) {
    std::lock_guard<std::mutex> lock(*conn_mutex);
    detail::run_interaction_on_connection(conn, &engine, fn, db_autocommit);
  };

  exec.run_with_connection =
      [&conn, conn_mutex](const std::function<void(Connection&)>& fn) {
        std::lock_guard<std::mutex> lock(*conn_mutex);
        fn(conn);
      };

  return exec;
}

DbExecutor make_engine_executor(const DatabaseEngine& engine,
                                std::string database_name) {
  DbExecutor exec;
  exec.database_name = std::move(database_name);
  exec.engine = &engine;
  exec.db_pool = nullptr;

  exec.run_interaction = [&engine](std::string_view /*desc*/,
                                   const std::function<void(Cursor&)>& fn,
                                   bool db_autocommit) {
    auto conn = engine.open_connection(true);
    detail::run_interaction_on_connection(*conn, &engine, fn, db_autocommit);
  };

  exec.run_with_connection = [&engine](const std::function<void(Connection&)>& fn) {
    auto conn = engine.open_connection(true);
    fn(*conn);
  };

  return exec;
}

namespace util {

namespace {

std::shared_ptr<pcp::logging::Logger> sequence_logger() {
  return pcp::logging::get_logger("synapse.storage.util.sequence");
}

std::shared_ptr<pcp::logging::Logger> partial_state_logger() {
  return pcp::logging::get_logger(
      "synapse.storage.util.partial_state_events_tracker");
}

std::string format_string_list(const std::vector<std::string>& items) {
  std::ostringstream oss;
  oss << "[";
  for (std::size_t i = 0; i < items.size(); ++i) {
    if (i > 0) {
      oss << ", ";
    }
    oss << "'" << items[i] << "'";
  }
  oss << "]";
  return oss.str();
}

}  // namespace

// ============================================================================
// Вспомогательные функции IN / ANY
// ============================================================================

std::pair<std::string, SqlParams> build_in_list_sql_clause(
    const DatabaseEngine* engine,
    std::string_view column,
    const SqlParams& values,
    bool negative) {
  validate_sql_identifier(column, "column name", /*allow_qualified=*/true);

  if (values.empty()) {
    return {negative ? "TRUE" : "FALSE", {}};
  }

  if (engine != nullptr && engine->supports_using_any_list()) {
    std::string clause = engines::build_any_list_clause(column, negative, "?");
    SqlParams params;
    params.emplace_back(engines::format_pg_array_literal(values));
    return {std::move(clause), std::move(params)};
  }

  std::string clause;
  clause.reserve(column.size() + 12 + values.size() * 2);
  clause.append(column);
  clause.append(negative ? " NOT IN (" : " IN (");
  for (std::size_t i = 0; i < values.size(); ++i) {
    if (i > 0) {
      clause.push_back(',');
    }
    clause.push_back('?');
  }
  clause.push_back(')');
  return {std::move(clause), values};
}

std::pair<std::string, SqlParams> build_in_list_sql_clause(
    const DatabaseEngine* engine,
    std::string_view column,
    const std::vector<std::string>& values,
    bool negative) {
  SqlParams sql_values;
  sql_values.reserve(values.size());
  for (const auto& s : values) {
    sql_values.emplace_back(s);
  }
  return build_in_list_sql_clause(engine, column, sql_values, negative);
}

// ============================================================================
// Часть 1: SequenceGenerator / PostgresSequenceGenerator / LocalSequenceGenerator
// ============================================================================

std::string format_inconsistent_stream_error(std::string_view sequence_name,
                                             std::string_view stream_name) {
  std::ostringstream oss;
  oss << "\nPostgres sequence '" << sequence_name
      << "' is inconsistent with associated stream position\n"
      << "of '" << stream_name << "' in the 'stream_positions' table.\n"
      << "\nThis is likely a programming error and should be reported at\n"
      << "https://github.com/element-hq/synapse.\n"
      << "\nA temporary workaround to fix this error is to shut down Synapse (including\n"
      << "any and all workers) and run the following SQL:\n"
      << "\n    DELETE FROM stream_positions WHERE stream_name = '"
      << stream_name << "';\n"
      << "\nThis will need to be done every time the server is restarted.\n";
  return oss.str();
}

PostgresSequenceGenerator::PostgresSequenceGenerator(std::string sequence_name)
    : sequence_name_(std::move(sequence_name)) {
  validate_sql_identifier(
      sequence_name_, "sequence name", /*allow_qualified=*/true);
}

int64_t PostgresSequenceGenerator::get_next_id_txn(Cursor& txn) {
  txn.execute("SELECT nextval(?)", {SqlValue(sequence_name_)});
  const auto fetch_res = txn.fetchone();
  if (!fetch_res.has_value() || fetch_res->empty()) {
    throw InternalError("PostgreSQL nextval() returned no rows for sequence '" +
                        sequence_name_ + "'");
  }
  return sql_as_int((*fetch_res)[0]);
}

std::vector<int64_t> PostgresSequenceGenerator::get_next_mult_txn(
    Cursor& txn, std::size_t n) {
  if (n == 0) {
    return {};
  }

  txn.execute(
      "SELECT nextval(?) FROM generate_series(1, ?)",
      {SqlValue(sequence_name_), SqlValue(static_cast<int64_t>(n))});

  const auto rows = txn.fetchall();
  std::vector<int64_t> ids;
  ids.reserve(rows.size());
  for (const auto& row : rows) {
    if (!row.empty()) {
      ids.push_back(sql_as_int(row[0]));
    }
  }
  return ids;
}

void PostgresSequenceGenerator::check_consistency(
    Connection& db_conn,
    std::string_view table,
    std::string_view id_column,
    std::optional<std::string_view> stream_name,
    bool positive) {
  validate_sql_identifier(table, "table name", /*allow_qualified=*/true);
  validate_sql_identifier(id_column, "id column", /*allow_qualified=*/false);

  auto txn = db_conn.cursor();

  // 1. Получаем текущий максимальный ID из таблицы.
  const std::string_view agg = positive ? "MAX" : "-MIN";
  const std::string table_sql = "SELECT GREATEST(" + std::string(agg) + "(" +
                                std::string(id_column) + "), 0) FROM " +
                                std::string(table);

  txn->execute(table_sql);
  auto row = txn->fetchone();
  if (!row.has_value() || row->empty()) {
    // Таблица пуста — проверять нечего.
    txn->close();
    return;
  }

  const int64_t max_stream_id = sql_as_int((*row)[0], 0);

  // 2. Получаем текущее состояние последовательности PostgreSQL.
  txn->execute("SELECT last_value, is_called FROM " + sequence_name_);
  const auto fetch_res = txn->fetchone();
  if (!fetch_res.has_value() || fetch_res->size() < 2) {
    txn->close();
    throw InternalError("Failed to read state of PostgreSQL sequence '" +
                        sequence_name_ + "'");
  }

  int64_t last_value = sql_as_int((*fetch_res)[0]);
  const bool is_called = sql_as_bool((*fetch_res)[1]);

  // 3. При указанном имени потока проверяем таблицу stream_positions.
  std::optional<int64_t> max_in_stream_positions;
  if (stream_name.has_value() && !stream_name->empty()) {
    txn->execute(
        "SELECT MAX(stream_id) FROM stream_positions WHERE stream_name = ?",
        {SqlValue(std::string(*stream_name))});
    auto sp_row = txn->fetchone();
    if (sp_row.has_value() && !sp_row->empty() && !sql_is_null((*sp_row)[0])) {
      max_in_stream_positions = sql_as_int((*sp_row)[0]);
    }
  }

  // Если is_called == false, то last_value — это значение, которое будет выдано
  // следующим, поэтому уменьшаем его на 1 для получения фактического последнего ID.
  if (!is_called) {
    last_value -= 1;
  }

  if (max_stream_id > last_value) {
    // Последовательность отстаёт от таблицы (например, после отката и повторного
    // обновления версии сервера). Синхронизируем последовательность через setval().
    sequence_logger()->warningf(
        "Postgres sequence %s is behind table %s: %lld < %lld. Updating sequence.",
        sequence_name_.c_str(),
        std::string(table).c_str(),
        static_cast<long long>(last_value),
        static_cast<long long>(max_stream_id));

    const std::string setval_sql =
        "SELECT setval(?, GREATEST((SELECT last_value FROM " + sequence_name_ +
        "), (" + table_sql + ")));";
    txn->execute(setval_sql, {SqlValue(sequence_name_)});
  }

  txn->close();

  // Если в stream_positions есть значения, они не должны превышать last_value.
  if (max_in_stream_positions.has_value() && *max_in_stream_positions != 0 &&
      *max_in_stream_positions > last_value) {
    throw IncorrectDatabaseSetup(format_inconsistent_stream_error(
        sequence_name_, stream_name.value_or("")));
  }
}

int64_t PostgresSequenceGenerator::get_max_allocated(Cursor& txn) {
  txn.execute("SELECT last_value, is_called FROM " + sequence_name_);
  const auto row = txn.fetchone();
  if (!row.has_value() || row->size() < 2) {
    throw InternalError("Failed to read max allocated value from sequence '" +
                        sequence_name_ + "'");
  }

  int64_t last_value = sql_as_int((*row)[0]);
  const bool is_called = sql_as_bool((*row)[1]);
  if (!is_called) {
    last_value -= 1;
  }
  return last_value;
}

LocalSequenceGenerator::LocalSequenceGenerator(
    GetFirstCallbackType get_first_callback)
    : callback_(std::move(get_first_callback)) {
  if (!callback_) {
    throw std::invalid_argument(
        "LocalSequenceGenerator requires a non-empty get_first_callback");
  }
}

void LocalSequenceGenerator::ensure_initialized_locked(Cursor& txn) {
  if (!current_max_id_.has_value()) {
    if (!callback_) {
      throw std::logic_error(
          "LocalSequenceGenerator callback missing before initialization");
    }
    current_max_id_ = callback_(txn);
    // Освобождаем колбэк после первого вызова, чтобы не удерживать лишние ссылки.
    callback_ = nullptr;
  }
}

int64_t LocalSequenceGenerator::get_next_id_txn(Cursor& txn) {
  // На SQLite используется однопроцессный режим, поэтому достаточно локального мьютекса.
  std::lock_guard<std::mutex> guard(lock_);
  ensure_initialized_locked(txn);
  *current_max_id_ += 1;
  return *current_max_id_;
}

std::vector<int64_t> LocalSequenceGenerator::get_next_mult_txn(
    Cursor& txn, std::size_t n) {
  std::lock_guard<std::mutex> guard(lock_);
  ensure_initialized_locked(txn);

  std::vector<int64_t> ids;
  if (n == 0) {
    return ids;
  }

  const int64_t first_id = *current_max_id_ + 1;
  *current_max_id_ += static_cast<int64_t>(n);

  ids.reserve(n);
  for (std::size_t i = 0; i < n; ++i) {
    ids.push_back(first_id + static_cast<int64_t>(i));
  }
  return ids;
}

void LocalSequenceGenerator::check_consistency(
    Connection& /*db_conn*/,
    std::string_view /*table*/,
    std::string_view /*id_column*/,
    std::optional<std::string_view> /*stream_name*/,
    bool /*positive*/) {
  // Для последовательностей в памяти проверка согласованности не требуется.
}

int64_t LocalSequenceGenerator::get_max_allocated(Cursor& txn) {
  std::lock_guard<std::mutex> guard(lock_);
  ensure_initialized_locked(txn);
  return *current_max_id_;
}

std::unique_ptr<SequenceGenerator> build_sequence_generator(
    Connection& db_conn,
    const DatabaseEngine& database_engine,
    GetFirstCallbackType get_first_callback,
    std::string_view sequence_name,
    std::optional<std::string_view> table,
    std::optional<std::string_view> id_column,
    std::optional<std::string_view> stream_name,
    bool positive) {
  std::unique_ptr<SequenceGenerator> seq;
  if (database_engine.is_postgres()) {
    seq = std::make_unique<PostgresSequenceGenerator>(std::string(sequence_name));
  } else {
    seq = std::make_unique<LocalSequenceGenerator>(std::move(get_first_callback));
  }

  if (table.has_value() && !table->empty()) {
    if (!id_column.has_value() || id_column->empty()) {
      throw std::invalid_argument(
          "id_column must be provided when table is set in build_sequence_generator");
    }
    seq->check_consistency(db_conn, *table, *id_column, stream_name, positive);
  }

  return seq;
}

// ============================================================================
// Часть 2: PartialStateEventsTracker и PartialCurrentStateTracker
// ============================================================================

PartialStateEventsTracker::PartialStateEventsTracker(
    GetPartialStateEventsCallback get_partial_state_events)
    : get_partial_state_events_(std::move(get_partial_state_events)) {
  if (!get_partial_state_events_) {
    throw std::invalid_argument(
        "PartialStateEventsTracker requires a valid get_partial_state_events callback");
  }
}

PartialStateEventsTracker::PartialStateEventsTracker(DbExecutor db)
    : PartialStateEventsTracker(
          [db = std::move(db)](const std::vector<std::string>& event_ids)
              -> std::unordered_map<std::string, bool> {
            std::unordered_map<std::string, bool> result;
            result.reserve(event_ids.size());
            if (event_ids.empty()) {
              return result;
            }
            if (!db.run_interaction) {
              throw std::logic_error(
                  "PartialStateEventsTracker DbExecutor has no run_interaction");
            }

            std::unordered_set<std::string> partial_set;
            const auto batches = pcp::util::batch_iter(event_ids, 100);
            for (const auto& batch : batches) {
              auto [clause, params] =
                  build_in_list_sql_clause(db.engine, "event_id", batch, false);
              const std::string sql =
                  "SELECT event_id FROM partial_state_events WHERE " + clause;
              db.run_interaction(
                  "get_partial_state_events",
                  [&sql, &params, &partial_set](Cursor& txn) {
                    txn.execute(sql, params);
                    for (const auto& row : txn.fetchall()) {
                      if (!row.empty()) {
                        partial_set.insert(sql_as_str(row[0]));
                      }
                    }
                  },
                  false);
            }

            for (const auto& ev_id : event_ids) {
              result[ev_id] = partial_set.contains(ev_id);
            }
            return result;
          }) {}

PartialStateEventsTracker::PartialStateEventsTracker(
    Connection& conn, const DatabaseEngine& engine)
    : PartialStateEventsTracker(make_connection_executor(conn, engine)) {}

void PartialStateEventsTracker::notify_un_partial_stated(
    std::string_view event_id) {
  std::unordered_map<uint64_t, pcp::util::Deferred<void>> observers;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = observers_.find(std::string(event_id));
    if (it == observers_.end() || it->second.empty()) {
      return;
    }
    observers = std::move(it->second);
    observers_.erase(it);
  }

  partial_state_logger()->infof(
      "Notifying %zu things waiting for un-partial-stating of event %s",
      observers.size(),
      std::string(event_id).c_str());

  pcp::logging::PreserveLoggingContext preserve;
  for (auto& [id, deferred] : observers) {
    (void)id;
    deferred.try_callback();
  }
}

void PartialStateEventsTracker::remove_observer(const std::string& event_id,
                                                uint64_t observer_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  const auto it = observers_.find(event_id);
  if (it == observers_.end()) {
    return;
  }
  it->second.erase(observer_id);
  if (it->second.empty()) {
    observers_.erase(it);
  }
}

void PartialStateEventsTracker::await_full_state(
    const std::vector<std::string>& event_ids,
    const pcp::util::CancellationToken& cancel) {
  auto span_scope = pcp::logging::start_active_span(
      "PartialStateEventsTracker.await_full_state");

  if (event_ids.empty()) {
    return;
  }

  // Быстрый путь: если среди переданных событий нет событий с частичным состоянием,
  // выходим немедленно без регистрации наблюдателей.
  const auto initial_partial_map = get_partial_state_events_(event_ids);
  std::vector<std::string> partial_state_event_ids;
  std::unordered_set<std::string> seen;
  for (const auto& [ev_id, is_partial] : initial_partial_map) {
    if (is_partial && seen.insert(ev_id).second) {
      partial_state_event_ids.push_back(ev_id);
    }
  }

  if (partial_state_event_ids.empty()) {
    return;
  }

  cancel.throw_if_cancelled();

  partial_state_logger()->info(
      "Awaiting un-partial-stating of events " +
      format_string_list(partial_state_event_ids));

  // Регистрируем наблюдателя для каждого события с частичным состоянием.
  struct RegisteredObserver {
    std::string event_id;
    uint64_t observer_id = 0;
    pcp::util::Deferred<void> deferred;
  };
  std::vector<RegisteredObserver> local_observers;
  local_observers.reserve(partial_state_event_ids.size());

  {
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& event_id : partial_state_event_ids) {
      const uint64_t obs_id = next_observer_id_++;
      pcp::util::Deferred<void> d;
      observers_[event_id].emplace(obs_id, d);
      local_observers.push_back(RegisteredObserver{event_id, obs_id, std::move(d)});
    }
  }

  // Гарантированная очистка наблюдателей (аналог блока finally в upstream):
  // покрывает ранний выход по исключению/отмене и снятие partial-state до регистрации.
  struct CleanupGuard {
    PartialStateEventsTracker* self;
    const std::vector<RegisteredObserver>& entries;
    ~CleanupGuard() noexcept {
      try {
        for (const auto& entry : entries) {
          self->remove_observer(entry.event_id, entry.observer_id);
        }
      } catch (...) {
      }
    }
  } cleanup_guard{this, local_observers};

  // Привязываем токен отмены ко всем зарегистрированным Deferred.
  auto cancel_guard = cancel.on_cancel_scoped([&local_observers, cancel]() {
    const auto err =
        std::make_exception_ptr(pcp::util::CancelledError(cancel.reason()));
    for (auto& entry : local_observers) {
      entry.deferred.try_errback(err);
    }
  });

  // Повторная проверка БД: часть событий могла получить полное состояние
  // в окне между первой проверкой и регистрацией наблюдателей.
  const auto recheck_partial_map =
      get_partial_state_events_(partial_state_event_ids);
  for (auto& entry : local_observers) {
    const auto it = recheck_partial_map.find(entry.event_id);
    const bool is_partial = (it != recheck_partial_map.end()) && it->second;
    if (!is_partial) {
      entry.deferred.try_callback();
    }
  }

  // Ожидаем завершения всех наблюдателей (с освобождением logcontext на время ожидания).
  pcp::logging::yield_context_around([&local_observers]() {
    for (const auto& entry : local_observers) {
      entry.deferred.wait();
    }
  });

  partial_state_logger()->info(
      "Events " + format_string_list(partial_state_event_ids) +
      " all un-partial-stated");
}

pcp::util::Deferred<void> PartialStateEventsTracker::await_full_state_deferred(
    const std::vector<std::string>& event_ids) {
  if (event_ids.empty()) {
    return pcp::util::Deferred<void>::succeed();
  }

  const auto initial_partial_map = get_partial_state_events_(event_ids);
  std::vector<std::string> partial_state_event_ids;
  std::unordered_set<std::string> seen;
  for (const auto& [ev_id, is_partial] : initial_partial_map) {
    if (is_partial && seen.insert(ev_id).second) {
      partial_state_event_ids.push_back(ev_id);
    }
  }

  if (partial_state_event_ids.empty()) {
    return pcp::util::Deferred<void>::succeed();
  }

  struct SharedWaitState {
    PartialStateEventsTracker* tracker = nullptr;
    std::vector<std::pair<std::string, uint64_t>> registrations;
    std::vector<pcp::util::Deferred<void>> child_deferreds;
    std::atomic<std::size_t> remaining{0};
    std::atomic<bool> cleaned{false};

    void cleanup() {
      if (cleaned.exchange(true, std::memory_order_acq_rel)) {
        return;
      }
      for (const auto& [ev_id, obs_id] : registrations) {
        tracker->remove_observer(ev_id, obs_id);
      }
    }
  };

  auto wait_state = std::make_shared<SharedWaitState>();
  wait_state->tracker = this;
  wait_state->remaining.store(
      partial_state_event_ids.size(), std::memory_order_release);

  pcp::util::Deferred<void> combined([wait_state](pcp::util::Deferred<void>&) {
    wait_state->cleanup();
    const auto err = std::make_exception_ptr(
        pcp::util::CancelledError("PartialStateEventsTracker wait cancelled"));
    for (auto& child : wait_state->child_deferreds) {
      child.try_errback(err);
    }
  });

  {
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& event_id : partial_state_event_ids) {
      const uint64_t obs_id = next_observer_id_++;
      pcp::util::Deferred<void> child;
      observers_[event_id].emplace(obs_id, child);
      wait_state->registrations.emplace_back(event_id, obs_id);
      wait_state->child_deferreds.push_back(child);

      child.add_callbacks(
          [wait_state, combined]() mutable {
            if (wait_state->remaining.fetch_sub(1, std::memory_order_acq_rel) ==
                1) {
              wait_state->cleanup();
              combined.try_callback();
            }
          },
          [wait_state, combined](std::exception_ptr ex) mutable {
            wait_state->cleanup();
            combined.try_errback(std::move(ex));
          });
    }
  }

  try {
    const auto recheck_partial_map =
        get_partial_state_events_(partial_state_event_ids);
    for (std::size_t i = 0; i < partial_state_event_ids.size(); ++i) {
      const auto it = recheck_partial_map.find(partial_state_event_ids[i]);
      const bool is_partial = (it != recheck_partial_map.end()) && it->second;
      if (!is_partial) {
        wait_state->child_deferreds[i].try_callback();
      }
    }
  } catch (...) {
    wait_state->cleanup();
    throw;
  }

  return combined;
}

std::size_t PartialStateEventsTracker::pending_event_count() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return observers_.size();
}

std::size_t PartialStateEventsTracker::pending_observer_count() const {
  std::lock_guard<std::mutex> lock(mutex_);
  std::size_t total = 0;
  for (const auto& [ev_id, obs_map] : observers_) {
    (void)ev_id;
    total += obs_map.size();
  }
  return total;
}

PartialCurrentStateTracker::PartialCurrentStateTracker(
    IsPartialStateRoomCallback is_partial_state_room)
    : is_partial_state_room_(std::move(is_partial_state_room)) {
  if (!is_partial_state_room_) {
    throw std::invalid_argument(
        "PartialCurrentStateTracker requires a valid is_partial_state_room callback");
  }
}

PartialCurrentStateTracker::PartialCurrentStateTracker(DbExecutor db)
    : PartialCurrentStateTracker(
          [db = std::move(db)](const std::string& room_id) -> bool {
            if (!db.run_interaction) {
              throw std::logic_error(
                  "PartialCurrentStateTracker DbExecutor has no run_interaction");
            }
            bool is_partial = false;
            db.run_interaction(
                "is_partial_state_room",
                [&room_id, &is_partial](Cursor& txn) {
                  txn.execute(
                      "SELECT 1 FROM partial_state_rooms WHERE room_id = ?",
                      {SqlValue(room_id)});
                  is_partial = txn.fetchone().has_value();
                },
                false);
            return is_partial;
          }) {}

PartialCurrentStateTracker::PartialCurrentStateTracker(
    Connection& conn, const DatabaseEngine& engine)
    : PartialCurrentStateTracker(make_connection_executor(conn, engine)) {}

void PartialCurrentStateTracker::notify_un_partial_stated(
    std::string_view room_id) {
  std::unordered_map<uint64_t, pcp::util::Deferred<void>> observers;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = observers_.find(std::string(room_id));
    if (it == observers_.end() || it->second.empty()) {
      return;
    }
    observers = std::move(it->second);
    observers_.erase(it);
  }

  partial_state_logger()->infof(
      "Notifying %zu things waiting for un-partial-stating of room %s",
      observers.size(),
      std::string(room_id).c_str());

  pcp::logging::PreserveLoggingContext preserve;
  for (auto& [id, deferred] : observers) {
    (void)id;
    deferred.try_callback();
  }
}

void PartialCurrentStateTracker::remove_observer(const std::string& room_id,
                                                 uint64_t observer_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  const auto it = observers_.find(room_id);
  if (it == observers_.end()) {
    return;
  }
  it->second.erase(observer_id);
  if (it->second.empty()) {
    observers_.erase(it);
  }
}

void PartialCurrentStateTracker::await_full_state(
    const std::string& room_id,
    const pcp::util::CancellationToken& cancel) {
  auto span_scope = pcp::logging::start_active_span(
      "PartialCurrentStateTracker.await_full_state");

  cancel.throw_if_cancelled();

  // Регистрируем наблюдателя ДО запроса в БД, чтобы исключить гонку с
  // notify_un_partial_stated() во время проверки partial_state_rooms.
  pcp::util::Deferred<void> d;
  uint64_t obs_id = 0;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    obs_id = next_observer_id_++;
    observers_[room_id].emplace(obs_id, d);
  }

  struct CleanupGuard {
    PartialCurrentStateTracker* self;
    const std::string& room;
    uint64_t id;
    ~CleanupGuard() noexcept {
      try {
        self->remove_observer(room, id);
      } catch (...) {
      }
    }
  } cleanup_guard{this, room_id, obs_id};

  const bool has_partial_state = is_partial_state_room_(room_id);
  if (!has_partial_state) {
    return;
  }

  partial_state_logger()->info(
      "Awaiting un-partial-stating of room " + room_id);

  auto cancel_guard = cancel.on_cancel_scoped([d, cancel]() mutable {
    d.try_errback(
        std::make_exception_ptr(pcp::util::CancelledError(cancel.reason())));
  });

  pcp::logging::yield_context_around([&d]() { d.wait(); });

  partial_state_logger()->info("Room has un-partial-stated");
}

pcp::util::Deferred<void> PartialCurrentStateTracker::await_full_state_deferred(
    const std::string& room_id) {
  // Создаём разделяемый идентификатор для безопасной отмены после присвоения obs_id.
  uint64_t obs_id = 0;
  auto shared_id = std::make_shared<std::atomic<uint64_t>>(0);
  pcp::util::Deferred<void> result(
      [this, room_id, shared_id](pcp::util::Deferred<void>&) {
        const uint64_t id = shared_id->load(std::memory_order_acquire);
        if (id != 0) {
          this->remove_observer(room_id, id);
        }
      });

  {
    std::lock_guard<std::mutex> lock(mutex_);
    obs_id = next_observer_id_++;
    shared_id->store(obs_id, std::memory_order_release);
    observers_[room_id].emplace(obs_id, result);
  }

  try {
    if (!is_partial_state_room_(room_id)) {
      remove_observer(room_id, obs_id);
      result.try_callback();
    }
  } catch (...) {
    remove_observer(room_id, obs_id);
    throw;
  }

  return result;
}

std::size_t PartialCurrentStateTracker::pending_room_count() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return observers_.size();
}

std::size_t PartialCurrentStateTracker::pending_observer_count() const {
  std::lock_guard<std::mutex> lock(mutex_);
  std::size_t total = 0;
  for (const auto& [r_id, obs_map] : observers_) {
    (void)r_id;
    total += obs_map.size();
  }
  return total;
}

}  // namespace util
}  // namespace pcp::storage
