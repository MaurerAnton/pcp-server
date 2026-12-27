#include "pcp/storage/databases/main/event_push_actions.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/canonical_json.hpp"

#include <algorithm>
#include <set>
#include <tuple>
#include <unordered_set>

namespace pcp::storage::main {

namespace {

// Потокобезопасная обёртка get-or-compute для TreeDeferredCache с дедупликацией in-flight.
template <typename V, typename ComputeFn>
V epa_tree_cache_get_or_compute(
    pcp::util::caches::TreeDeferredCache<V, std::string>& cache,
    const std::vector<std::string>& key,
    ComputeFn&& compute_fn) {
  if (auto existing = cache.try_get(key); existing.has_value()) {
    return existing->get();
  }
  auto deferred =
      pcp::util::caches::ObservableDeferred<V>::create(/*consume_errors=*/true);
  auto observer = cache.set(key, deferred);
  try {
    V value = std::invoke(std::forward<ComputeFn>(compute_fn));
    deferred->callback(std::move(value));
  } catch (...) {
    deferred->errback(std::current_exception());
  }
  return observer.get();
}

// Проверяет истинность произвольного JSON-значения по правилам Python bool(v).
bool json_is_truthy(const pcp::Json& value) noexcept {
  if (value.is_null()) {
    return false;
  }
  if (value.is_boolean()) {
    return value.get<bool>();
  }
  if (value.is_number_integer()) {
    return value.get<std::int64_t>() != 0;
  }
  if (value.is_number_unsigned()) {
    return value.get<std::uint64_t>() != 0;
  }
  if (value.is_number_float()) {
    return value.get<double>() != 0.0;
  }
  if (value.is_string()) {
    return !value.get_ref<const std::string&>().empty();
  }
  if (value.is_array() || value.is_object()) {
    return !value.empty();
  }
  return false;
}

// Преобразует список пар (room_id, thread_id) и сырую выборку event_push_actions
// для get_unread_push_actions_for_user_in_range_for_http / _email.
struct RawHttpPushActionRow {
  std::string event_id;
  std::string room_id;
  std::string thread_id;
  std::int64_t stream_ordering = 0;
  std::string actions;
  bool highlight = false;
};

struct RawEmailPushActionRow {
  std::string event_id;
  std::string room_id;
  std::string thread_id;
  std::int64_t stream_ordering = 0;
  std::string actions;
  bool highlight = false;
  std::optional<std::int64_t> received_ts;
};

// RAII-сброс флага активной ротации уведомлений при выходе из rotate_notifs().
struct ScopedAtomicFlagReset {
  std::atomic<bool>& flag;
  ~ScopedAtomicFlagReset() noexcept {
    flag.store(false, std::memory_order_release);
  }
};

}  // namespace

// ============================================================================
// Константы и функции сериализации push-действий
// ============================================================================

const std::vector<pcp::Json>& default_notif_action() {
  static const std::vector<pcp::Json> kDefaultNotif = {
      pcp::Json("notify"),
      pcp::Json{{"set_tweak", "highlight"}, {"value", false}},
  };
  return kDefaultNotif;
}

const std::vector<pcp::Json>& default_highlight_action() {
  static const std::vector<pcp::Json> kDefaultHighlight = {
      pcp::Json("notify"),
      pcp::Json{{"set_tweak", "sound"}, {"value", "default"}},
      pcp::Json{{"set_tweak", "highlight"}},
  };
  return kDefaultHighlight;
}

const RoomNotifCounts& empty_room_notif_counts() {
  static const RoomNotifCounts kEmpty{};
  return kEmpty;
}

bool action_has_highlight(const std::vector<pcp::Json>& actions) {
  for (const auto& action : actions) {
    if (!action.is_object()) {
      continue;
    }
    const auto it = action.find("set_tweak");
    if (it != action.end() && it->is_string() &&
        it->get_ref<const std::string&>() == "highlight") {
      const auto val_it = action.find("value");
      if (val_it == action.end()) {
        return true;
      }
      return json_is_truthy(*val_it);
    }
  }
  return false;
}

std::string serialize_action(const std::vector<pcp::Json>& actions,
                             bool is_highlight) {
  if (is_highlight) {
    if (actions == default_highlight_action()) {
      // Пустая строка используется вместо NULL, т.к. столбец actions NOT NULL.
      return "";
    }
  } else {
    if (actions == default_notif_action()) {
      return "";
    }
  }
  pcp::Json arr = pcp::Json::array();
  for (const auto& action : actions) {
    arr.push_back(action);
  }
  return pcp::util::encode_json(arr);
}

std::vector<pcp::Json> deserialize_action(std::string_view actions,
                                          bool is_highlight) {
  if (!actions.empty()) {
    const pcp::Json parsed = db_to_json(actions);
    if (parsed.is_array()) {
      return parsed.get<std::vector<pcp::Json>>();
    }
    return {};
  }
  return is_highlight ? default_highlight_action() : default_notif_action();
}

// ============================================================================
// RoomReceipt
// ============================================================================

bool RoomReceipt::is_unread(std::string_view thread_id,
                            std::int64_t stream_ordering) const {
  // Событие считается непрочитанным, только если его stream_ordering строго больше
  // как нетредовой квитанции, так и тредовой квитанции для указанной ветки.
  if (unthreaded_stream_ordering >= stream_ordering) {
    return false;
  }
  const auto it = threaded_stream_ordering.find(std::string(thread_id));
  const std::int64_t threaded_ord =
      (it != threaded_stream_ordering.end()) ? it->second : 0;
  return threaded_ord < stream_ordering;
}

// ============================================================================
// EventPushActionsWorkerStore
// ============================================================================

EventPushActionsWorkerStore::EventPushActionsWorkerStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    util::AbstractStreamIdGenerator* stream_id_gen,
    pcp::util::caches::StreamChangeCache* events_stream_cache,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(database,
                   db_conn,
                   clock,
                   config,
                   cache_invalidation_stream),
      ReceiptsWorkerStore(std::move(database),
                          db_conn,
                          clock,
                          config,
                          std::move(cache_invalidation_stream),
                          std::move(notify_replication)),
      epa_updates_(updates),
      stream_id_gen_(stream_id_gen),
      events_stream_cache_(events_stream_cache),
      lifetime_slot_(std::make_shared<LifetimeSlot>()) {
  init_event_push_actions_worker_store(
      db_conn,
      /*start_stream_ordering_loop=*/true,
      /*run_background_tasks=*/config.worker.run_background_tasks);
}

EventPushActionsWorkerStore::EventPushActionsWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    util::AbstractStreamIdGenerator* stream_id_gen,
    pcp::util::caches::StreamChangeCache* events_stream_cache,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : EventPushActionsWorkerStore(std::move(database),
                                  nullptr,
                                  clock,
                                  config,
                                  updates,
                                  stream_id_gen,
                                  events_stream_cache,
                                  std::move(cache_invalidation_stream),
                                  std::move(notify_replication)) {}

EventPushActionsWorkerStore::EventPushActionsWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::string instance_name,
    std::vector<std::string> writers,
    BackgroundUpdater* updates,
    util::AbstractStreamIdGenerator* stream_id_gen,
    pcp::util::caches::StreamChangeCache* events_stream_cache,
    bool start_background_tasks,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(database, clock, server_name, cache_invalidation_stream),
      ReceiptsWorkerStore(std::move(database),
                          clock,
                          std::move(server_name),
                          std::move(instance_name),
                          std::move(writers),
                          std::move(cache_invalidation_stream),
                          std::move(notify_replication)),
      epa_updates_(updates),
      stream_id_gen_(stream_id_gen),
      events_stream_cache_(events_stream_cache),
      lifetime_slot_(std::make_shared<LifetimeSlot>()) {
  init_event_push_actions_worker_store(
      nullptr,
      /*start_stream_ordering_loop=*/start_background_tasks,
      /*run_background_tasks=*/start_background_tasks);
}

EventPushActionsWorkerStore::~EventPushActionsWorkerStore() {
  stopping_.store(true, std::memory_order_release);
  if (lifetime_slot_) {
    std::lock_guard<std::mutex> lock(lifetime_slot_->mutex);
    lifetime_slot_->alive = false;
  }
  for (auto& task : background_tasks_) {
    if (task) {
      task->stop();
    }
  }
  background_tasks_.clear();
}

void EventPushActionsWorkerStore::init_event_push_actions_worker_store(
    LoggingDatabaseConnection* db_conn,
    bool start_stream_ordering_loop,
    bool run_background_tasks) {
  // Фиксируем момент запуска процесса для безопасной очистки staging с NULL inserted_ts.
  started_ts_ = clock_->time_msec();

  // Инициализируем stream_ordering_month_ago_ и stream_ordering_day_ago_ на старте.
  auto init_with_conn = [&](LoggingDatabaseConnection& conn) {
    auto cur = conn.logging_cursor("_find_stream_orderings_for_times_txn");
    find_stream_orderings_for_times_txn(*cur);
    cur->close();
  };
  if (db_conn != nullptr) {
    init_with_conn(*db_conn);
  } else {
    db_pool_->run_with_connection(init_with_conn);
  }

  // Создаём и регистрируем древовидный кэш счётчиков уведомлений комнаты.
  unread_event_push_actions_cache_ =
      std::make_unique<pcp::util::caches::TreeDeferredCache<
          RoomNotifCounts,
          std::string>>(
          pcp::util::caches::DeferredCacheOptions<
              std::vector<std::string>,
              RoomNotifCounts>{
              .name = "get_unread_event_push_actions_by_room_for_user",
              .clock = clock_,
              .server_name = server_name_,
              .max_entries = 5000,
              .size_callback =
                  [](const RoomNotifCounts& counts) -> std::size_t {
                    return counts.threads.size() + 1;
                  },
          });

  register_cache(
      "get_unread_event_push_actions_by_room_for_user",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (key.empty()) {
                  unread_event_push_actions_cache_->invalidate_all();
                  return;
                }
                std::vector<std::string> tree_key;
                tree_key.reserve(key.size());
                for (const auto& elem : key) {
                  tree_key.push_back(sql_as_str(elem));
                }
                unread_event_push_actions_cache_->invalidate(tree_key);
              },
          .invalidate_all =
              [this]() { unread_event_push_actions_cache_->invalidate_all(); },
      });

  // Запускаем периодические фоновые задачи с защитой времени жизни через LifetimeSlot.
  if (start_stream_ordering_loop) {
    std::weak_ptr<LifetimeSlot> weak_slot = lifetime_slot_;
    background_tasks_.push_back(clock_->looping_call(
        [this, weak_slot]() {
          if (auto slot = weak_slot.lock()) {
            std::lock_guard<std::mutex> lock(slot->mutex);
            if (slot->alive) {
              this->find_stream_orderings_for_times();
            }
          }
        },
        600.0));  // 10 минут
  }

  if (run_background_tasks) {
    std::weak_ptr<LifetimeSlot> weak_slot = lifetime_slot_;
    background_tasks_.push_back(clock_->looping_call(
        [this, weak_slot]() {
          if (auto slot = weak_slot.lock()) {
            std::lock_guard<std::mutex> lock(slot->mutex);
            if (slot->alive) {
              this->rotate_notifs();
            }
          }
        },
        30.0));  // 30 секунд

    background_tasks_.push_back(clock_->looping_call(
        [this, weak_slot]() {
          if (auto slot = weak_slot.lock()) {
            std::lock_guard<std::mutex> lock(slot->mutex);
            if (slot->alive) {
              this->clear_old_push_actions_staging();
            }
          }
        },
        1800.0));  // 30 минут
  }

  if (epa_updates_ != nullptr) {
    register_event_push_actions_background_updates(*epa_updates_);
  }
}

void EventPushActionsWorkerStore::register_event_push_actions_background_updates(
    BackgroundUpdater& updates) {
  epa_updates_ = &updates;

  updates.register_background_index_update(
      "event_push_summary_unique_index2",
      "event_push_summary_unique_index2",
      "event_push_summary",
      {"user_id", "room_id", "thread_id"},
      /*where_clause=*/std::nullopt,
      /*unique=*/true);

  updates.register_background_validate_constraint(
      "event_push_actions_staging_thread_id",
      "event_push_actions_staging_thread_id",
      "event_push_actions_staging");

  updates.register_background_validate_constraint(
      "event_push_actions_thread_id",
      "event_push_actions_thread_id",
      "event_push_actions");

  updates.register_background_validate_constraint(
      "event_push_summary_thread_id",
      "event_push_summary_thread_id",
      "event_push_summary");

  updates.register_background_update_handler(
      "event_push_drop_null_thread_id_indexes",
      [this](const pcp::Json& progress, std::int64_t batch_size) {
        return this->background_drop_null_thread_id_indexes(progress, batch_size);
      });

  // Индекс по room_id для ускорения удаления комнаты.
  updates.register_background_index_update(
      "event_push_summary_index_room_id",
      "event_push_summary_index_room_id",
      "event_push_summary",
      {"room_id"});
}

std::int64_t EventPushActionsWorkerStore::background_drop_null_thread_id_indexes(
    const pcp::Json& /*progress*/, std::int64_t /*batch_size*/) {
  db_pool_->run_interaction(
      "drop_null_thread_id_indexes_txn", [](LoggingTransaction& txn) {
        auto logger = pcp::logging::get_logger(
            "synapse.storage.databases.main.event_push_actions");
        constexpr std::string_view kSql1 =
            "DROP INDEX IF EXISTS event_push_actions_thread_id_null";
        logger->debugf("[SQL] %s", std::string(kSql1).c_str());
        txn.execute(kSql1);

        constexpr std::string_view kSql2 =
            "DROP INDEX IF EXISTS event_push_summary_thread_id_null";
        logger->debugf("[SQL] %s", std::string(kSql2).c_str());
        txn.execute(kSql2);
      });

  if (epa_updates_ != nullptr) {
    epa_updates_->end_background_update("event_push_drop_null_thread_id_indexes");
  }
  return 0;
}

bool EventPushActionsWorkerStore::is_mine_id(
    std::string_view user_id) const noexcept {
  if (server_name_.empty()) {
    return false;
  }
  try {
    return pcp::types::get_domain_from_id(user_id) == server_name_;
  } catch (...) {
    return false;
  }
}

std::optional<std::int64_t>
EventPushActionsWorkerStore::stream_ordering_month_ago() const {
  std::lock_guard<std::mutex> lock(stream_orderings_mutex_);
  return stream_ordering_month_ago_;
}

std::optional<std::int64_t>
EventPushActionsWorkerStore::stream_ordering_day_ago() const {
  std::lock_guard<std::mutex> lock(stream_orderings_mutex_);
  return stream_ordering_day_ago_;
}

std::int64_t EventPushActionsWorkerStore::get_stream_id_for_event_txn(
    LoggingTransaction& txn, std::string_view event_id) const {
  const auto val = db_pool_->simple_select_one_onecol_txn(
      txn,
      "events",
      SqlKeyValues{{"event_id", SqlValue(std::string(event_id))}},
      "stream_ordering",
      /*allow_none=*/false);
  return sql_as_int(*val, 0);
}

std::int64_t EventPushActionsWorkerStore::get_current_event_stream_token(
    LoggingTransaction& txn) const {
  if (stream_id_gen_ != nullptr) {
    return stream_id_gen_->get_current_token();
  }
  txn.execute("SELECT COALESCE(MAX(stream_ordering), 0) FROM events");
  const auto row = txn.fetchone();
  if (!row.has_value() || row->empty()) {
    return 0;
  }
  return sql_as_int((*row)[0], 0);
}

std::map<std::string, std::int64_t>
EventPushActionsWorkerStore::get_unread_counts_by_room_for_user(
    std::string_view user_id) {
  const std::string user_id_str(user_id);
  return db_pool_->run_interaction(
      "get_unread_counts_by_room_for_user",
      [this, &user_id_str](LoggingTransaction& txn) {
        return get_unread_counts_by_room_for_user_txn(txn, user_id_str);
      });
}

std::map<std::string, std::int64_t>
EventPushActionsWorkerStore::get_unread_counts_by_room_for_user_txn(
    LoggingTransaction& txn, std::string_view user_id) const {
  const std::vector<std::string> receipt_types = {
      std::string(pcp::api::ReceiptTypes::READ),
      std::string(pcp::api::ReceiptTypes::READ_PRIVATE),
  };
  auto [receipt_types_clause, args] = make_in_list_sql_clause(
      *database_engine_, "receipt_type", receipt_types);
  args.emplace_back(std::string(user_id));
  args.emplace_back(std::string(user_id));

  const std::string receipts_cte =
      "WITH all_receipts AS ("
      " SELECT room_id, thread_id, MAX(event_stream_ordering) AS max_receipt_stream_ordering"
      " FROM receipts_linearized"
      " WHERE " +
      receipt_types_clause +
      " AND user_id = ?"
      " GROUP BY room_id, thread_id"
      ") ";

  const std::string receipts_joins =
      "LEFT JOIN ("
      " SELECT room_id, thread_id,"
      " max_receipt_stream_ordering AS threaded_receipt_stream_ordering"
      " FROM all_receipts"
      " WHERE thread_id IS NOT NULL"
      ") AS threaded_receipts USING (room_id, thread_id) "
      "LEFT JOIN ("
      " SELECT room_id, thread_id,"
      " max_receipt_stream_ordering AS unthreaded_receipt_stream_ordering"
      " FROM all_receipts"
      " WHERE thread_id IS NULL"
      ") AS unthreaded_receipts USING (room_id) ";

  // PostgreSQL (GREATEST игнорирует NULL) и SQLite (MAX возвращает NULL при NULL).
  const std::string max_clause =
      database_engine_->is_postgres()
          ? "GREATEST(threaded_receipt_stream_ordering, unthreaded_receipt_stream_ordering)"
          : "MAX(COALESCE(threaded_receipt_stream_ordering, 0), "
            "COALESCE(unthreaded_receipt_stream_ordering, 0))";

  // 1. Загружаем актуальные сводки из event_push_summary.
  const std::string sql_summary =
      receipts_cte +
      "SELECT eps.room_id, eps.thread_id, notif_count "
      "FROM event_push_summary AS eps " +
      receipts_joins +
      "WHERE user_id = ?"
      " AND notif_count != 0"
      " AND ("
      "  (last_receipt_stream_ordering IS NULL AND stream_ordering > " +
      max_clause +
      ")"
      "  OR last_receipt_stream_ordering = " +
      max_clause +
      " )";

  txn.execute(sql_summary, args);

  std::set<std::pair<std::string, std::string>> seen_room_thread_ids;
  std::map<std::string, std::int64_t> room_to_count;

  for (const auto& row : txn.fetchall()) {
    const std::string room_id = sql_as_str(row[0]);
    const std::string thread_id = sql_as_str(row[1]);
    const std::int64_t notif_count = sql_as_int(row[2], 0);
    room_to_count[room_id] += notif_count;
    seen_room_thread_ids.emplace(room_id, thread_id);
  }

  // 2. Добавляем непрокрученные push-действия после event_push_summary_stream_ordering
  // для пар (room_id, thread_id) с актуальной сводкой.
  const std::string sql_unrotated =
      receipts_cte +
      "SELECT epa.room_id, epa.thread_id, COUNT(CASE WHEN epa.notif = 1 THEN 1 END) AS notif_count "
      "FROM event_push_actions AS epa " +
      receipts_joins +
      "WHERE user_id = ?"
      " AND epa.notif = 1"
      " AND stream_ordering > (SELECT stream_ordering FROM event_push_summary_stream_ordering)"
      " AND (threaded_receipt_stream_ordering IS NULL OR stream_ordering > threaded_receipt_stream_ordering)"
      " AND (unthreaded_receipt_stream_ordering IS NULL OR stream_ordering > unthreaded_receipt_stream_ordering)"
      " GROUP BY epa.room_id, epa.thread_id";

  txn.execute(sql_unrotated, args);

  for (const auto& row : txn.fetchall()) {
    const std::string room_id = sql_as_str(row[0]);
    const std::string thread_id = sql_as_str(row[1]);
    const std::int64_t notif_count = sql_as_int(row[2], 0);
    if (!seen_room_thread_ids.contains({room_id, thread_id})) {
      continue;
    }
    room_to_count[room_id] += notif_count;
  }

  // 3. Для пар (room_id, thread_id) без актуальной сводки (например, пришла новая квитанция
  // до завершения ротации) считаем напрямую по event_push_actions без нижней границы ротации.
  const std::string sql_fallback =
      receipts_cte +
      "SELECT epa.room_id, epa.thread_id, COUNT(CASE WHEN epa.notif = 1 THEN 1 END) AS notif_count "
      "FROM event_push_actions AS epa " +
      receipts_joins +
      "WHERE user_id = ?"
      " AND epa.notif = 1"
      " AND (threaded_receipt_stream_ordering IS NULL OR stream_ordering > threaded_receipt_stream_ordering)"
      " AND (unthreaded_receipt_stream_ordering IS NULL OR stream_ordering > unthreaded_receipt_stream_ordering)"
      " GROUP BY epa.room_id, epa.thread_id";

  txn.execute(sql_fallback, args);

  for (const auto& row : txn.fetchall()) {
    const std::string room_id = sql_as_str(row[0]);
    const std::string thread_id = sql_as_str(row[1]);
    const std::int64_t notif_count = sql_as_int(row[2], 0);
    if (seen_room_thread_ids.contains({room_id, thread_id})) {
      continue;
    }
    room_to_count[room_id] += notif_count;
  }

  return room_to_count;
}

RoomNotifCounts
EventPushActionsWorkerStore::get_unread_event_push_actions_by_room_for_user(
    std::string_view room_id, std::string_view user_id) {
  const std::string room_id_str(room_id);
  const std::string user_id_str(user_id);
  const std::vector<std::string> cache_key = {room_id_str, user_id_str};

  return epa_tree_cache_get_or_compute(
      *unread_event_push_actions_cache_,
      cache_key,
      [this, &room_id_str, &user_id_str]() -> RoomNotifCounts {
        return db_pool_->run_interaction(
            "get_unread_event_push_actions_by_room",
            [this, &room_id_str, &user_id_str](LoggingTransaction& txn) {
              return get_unread_counts_by_receipt_txn(
                  txn, room_id_str, user_id_str);
            });
      });
}

std::int64_t EventPushActionsWorkerStore::get_unread_message_count(
    std::string_view room_id,
    std::string_view user_id,
    const std::optional<std::string>& thread_id) {
  const RoomNotifCounts counts =
      get_unread_event_push_actions_by_room_for_user(room_id, user_id);
  if (!thread_id.has_value() || *thread_id == pcp::api::MAIN_TIMELINE) {
    return counts.main_timeline.unread_count;
  }
  const auto it = counts.threads.find(*thread_id);
  return it != counts.threads.end() ? it->second.unread_count : 0;
}

std::int64_t EventPushActionsWorkerStore::get_unread_notification_count(
    std::string_view room_id,
    std::string_view user_id,
    const std::optional<std::string>& thread_id) {
  const RoomNotifCounts counts =
      get_unread_event_push_actions_by_room_for_user(room_id, user_id);
  if (!thread_id.has_value() || *thread_id == pcp::api::MAIN_TIMELINE) {
    return counts.main_timeline.notify_count;
  }
  const auto it = counts.threads.find(*thread_id);
  return it != counts.threads.end() ? it->second.notify_count : 0;
}

RoomNotifCounts EventPushActionsWorkerStore::get_unread_counts_by_receipt_txn(
    LoggingTransaction& txn,
    std::string_view room_id,
    std::string_view user_id) const {
  const std::vector<std::string> receipt_types = {
      std::string(pcp::api::ReceiptTypes::READ),
      std::string(pcp::api::ReceiptTypes::READ_PRIVATE),
  };

  std::int64_t stream_ordering = 0;
  const auto receipt = get_last_unthreaded_receipt_for_user_txn(
      txn, user_id, room_id, receipt_types);
  if (receipt.has_value()) {
    stream_ordering = receipt->second;
  } else {
    // Если квитанций в комнате нет, берём stream_ordering последнего события членства.
    const auto event_id_val = db_pool_->simple_select_one_onecol_txn(
        txn,
        "local_current_membership",
        SqlKeyValues{
            {"room_id", SqlValue(std::string(room_id))},
            {"user_id", SqlValue(std::string(user_id))},
        },
        "event_id",
        /*allow_none=*/false);
    const std::string event_id = sql_as_str(*event_id_val);
    stream_ordering = get_stream_id_for_event_txn(txn, event_id);
  }

  return get_unread_counts_by_pos_txn(txn, room_id, user_id, stream_ordering);
}

RoomNotifCounts EventPushActionsWorkerStore::get_unread_counts_by_pos_txn(
    LoggingTransaction& txn,
    std::string_view room_id,
    std::string_view user_id,
    std::int64_t unthreaded_receipt_stream_ordering) const {
  NotifCounts main_counts;
  std::map<std::string, NotifCounts> thread_counts;

  auto get_thread = [&](const std::string& thread_id) -> NotifCounts& {
    if (thread_id == pcp::api::MAIN_TIMELINE) {
      return main_counts;
    }
    return thread_counts[thread_id];
  };

  const std::vector<std::string> receipt_types = {
      std::string(pcp::api::ReceiptTypes::READ),
      std::string(pcp::api::ReceiptTypes::READ_PRIVATE),
  };
  auto [receipt_types_clause, receipts_args] = make_in_list_sql_clause(
      *database_engine_, "receipt_type", receipt_types);

  // 1. Загружаем актуальные сводки по веткам из event_push_summary.
  const std::string sql_summary =
      "SELECT notif_count, COALESCE(unread_count, 0), thread_id "
      "FROM event_push_summary "
      "LEFT JOIN ("
      " SELECT thread_id, MAX(event_stream_ordering) AS threaded_receipt_stream_ordering"
      " FROM receipts_linearized"
      " WHERE user_id = ?"
      "  AND room_id = ?"
      "  AND event_stream_ordering > ?"
      "  AND " +
      receipt_types_clause +
      " GROUP BY thread_id"
      ") AS receipts USING (thread_id) "
      "WHERE room_id = ? AND user_id = ? "
      "AND ("
      " (last_receipt_stream_ordering IS NULL AND stream_ordering > COALESCE(threaded_receipt_stream_ordering, ?))"
      " OR last_receipt_stream_ordering = COALESCE(threaded_receipt_stream_ordering, ?)"
      ") AND (notif_count != 0 OR COALESCE(unread_count, 0) != 0)";

  SqlParams summary_args;
  summary_args.emplace_back(std::string(user_id));
  summary_args.emplace_back(std::string(room_id));
  summary_args.emplace_back(unthreaded_receipt_stream_ordering);
  summary_args.insert(
      summary_args.end(), receipts_args.begin(), receipts_args.end());
  summary_args.emplace_back(std::string(room_id));
  summary_args.emplace_back(std::string(user_id));
  summary_args.emplace_back(unthreaded_receipt_stream_ordering);
  summary_args.emplace_back(unthreaded_receipt_stream_ordering);

  txn.execute(sql_summary, summary_args);

  std::set<std::string> summarised_threads;
  for (const auto& row : txn.fetchall()) {
    const std::int64_t notif_count = sql_as_int(row[0], 0);
    const std::int64_t unread_count = sql_as_int(row[1], 0);
    const std::string thread_id = sql_as_str(row[2]);
    summarised_threads.insert(thread_id);
    auto& counts = get_thread(thread_id);
    counts.notify_count += notif_count;
    counts.unread_count += unread_count;
  }

  // 2. Считаем подсветки (highlights) напрямую в event_push_actions (они не сводятся в summary).
  const std::string sql_highlights =
      "SELECT COUNT(*), thread_id FROM event_push_actions "
      "LEFT JOIN ("
      " SELECT thread_id, MAX(event_stream_ordering) AS threaded_receipt_stream_ordering"
      " FROM receipts_linearized"
      " WHERE user_id = ?"
      "  AND room_id = ?"
      "  AND event_stream_ordering > ?"
      "  AND " +
      receipt_types_clause +
      " GROUP BY thread_id"
      ") AS receipts USING (thread_id) "
      "WHERE user_id = ?"
      " AND room_id = ?"
      " AND stream_ordering > COALESCE(threaded_receipt_stream_ordering, ?)"
      " AND highlight = 1 "
      "GROUP BY thread_id";

  SqlParams highlight_args;
  highlight_args.emplace_back(std::string(user_id));
  highlight_args.emplace_back(std::string(room_id));
  highlight_args.emplace_back(unthreaded_receipt_stream_ordering);
  highlight_args.insert(
      highlight_args.end(), receipts_args.begin(), receipts_args.end());
  highlight_args.emplace_back(std::string(user_id));
  highlight_args.emplace_back(std::string(room_id));
  highlight_args.emplace_back(unthreaded_receipt_stream_ordering);

  txn.execute(sql_highlights, highlight_args);
  for (const auto& row : txn.fetchall()) {
    const std::int64_t highlight_count = sql_as_int(row[0], 0);
    const std::string thread_id = sql_as_str(row[1]);
    get_thread(thread_id).highlight_count += highlight_count;
  }

  // 3. Для веток с актуальной сводкой добавляем события, поступившие после последней ротации.
  const std::vector<std::string> summarised_threads_vec(
      summarised_threads.begin(), summarised_threads.end());
  auto [thread_id_clause, thread_id_args] = make_in_list_sql_clause(
      *database_engine_, "thread_id", summarised_threads_vec);

  const auto rotated_upto_val = db_pool_->simple_select_one_onecol_txn(
      txn,
      "event_push_summary_stream_ordering",
      SqlKeyValues{},
      "stream_ordering",
      /*allow_none=*/false);
  const std::int64_t rotated_upto_stream_ordering =
      sql_as_int(*rotated_upto_val, 0);

  const auto unread_counts = get_notif_unread_count_for_user_room(
      txn, room_id, user_id, rotated_upto_stream_ordering);
  for (const auto& entry : unread_counts) {
    if (!summarised_threads.contains(entry.thread_id)) {
      continue;
    }

    if (entry.thread_id == pcp::api::MAIN_TIMELINE) {
      main_counts.notify_count += entry.notif_count;
      main_counts.unread_count += entry.unread_count;
    } else if (auto it = thread_counts.find(entry.thread_id);
               it != thread_counts.end()) {
      it->second.notify_count += entry.notif_count;
      it->second.unread_count += entry.unread_count;
    } else {
      thread_counts[entry.thread_id] = NotifCounts{
          .notify_count = entry.notif_count,
          .unread_count = entry.unread_count,
          .highlight_count = 0,
      };
    }
  }

  // 4. Считаем push-действия для веток, не попавших в актуальную сводку.
  const std::string sql_unsummarised =
      "SELECT"
      " COUNT(CASE WHEN notif = 1 THEN 1 END),"
      " COUNT(CASE WHEN unread = 1 THEN 1 END),"
      " thread_id "
      "FROM event_push_actions "
      "LEFT JOIN ("
      " SELECT thread_id, MAX(event_stream_ordering) AS threaded_receipt_stream_ordering"
      " FROM receipts_linearized"
      " WHERE user_id = ?"
      "  AND room_id = ?"
      "  AND event_stream_ordering > ?"
      "  AND " +
      receipt_types_clause +
      " GROUP BY thread_id"
      ") AS receipts USING (thread_id) "
      "WHERE user_id = ?"
      " AND room_id = ?"
      " AND stream_ordering > COALESCE(threaded_receipt_stream_ordering, ?)"
      " AND NOT (" +
      thread_id_clause +
      ") "
      "GROUP BY thread_id";

  SqlParams unsummarised_args;
  unsummarised_args.emplace_back(std::string(user_id));
  unsummarised_args.emplace_back(std::string(room_id));
  unsummarised_args.emplace_back(unthreaded_receipt_stream_ordering);
  unsummarised_args.insert(
      unsummarised_args.end(), receipts_args.begin(), receipts_args.end());
  unsummarised_args.emplace_back(std::string(user_id));
  unsummarised_args.emplace_back(std::string(room_id));
  unsummarised_args.emplace_back(unthreaded_receipt_stream_ordering);
  unsummarised_args.insert(
      unsummarised_args.end(), thread_id_args.begin(), thread_id_args.end());

  txn.execute(sql_unsummarised, unsummarised_args);
  for (const auto& row : txn.fetchall()) {
    const std::int64_t notif_count = sql_as_int(row[0], 0);
    const std::int64_t unread_count = sql_as_int(row[1], 0);
    const std::string thread_id = sql_as_str(row[2]);
    auto& counts = get_thread(thread_id);
    counts.notify_count += notif_count;
    counts.unread_count += unread_count;
  }

  return RoomNotifCounts{
      .main_timeline = main_counts,
      .threads = std::move(thread_counts),
  };
}

std::vector<ThreadNotifUnreadCount>
EventPushActionsWorkerStore::get_notif_unread_count_for_user_room(
    LoggingTransaction& txn,
    std::string_view room_id,
    std::string_view user_id,
    std::int64_t stream_ordering,
    std::optional<std::int64_t> max_stream_ordering,
    const std::optional<std::string>& thread_id) const {
  // Если в комнате не было новых событий после stream_ordering, push-действий тоже нет.
  if (events_stream_cache_ != nullptr &&
      !events_stream_cache_->has_entity_changed(
          std::string(room_id), stream_ordering)) {
    return {};
  }

  std::string stream_ordering_clause;
  SqlParams args;
  args.emplace_back(std::string(user_id));
  args.emplace_back(std::string(room_id));
  args.emplace_back(stream_ordering);

  if (max_stream_ordering.has_value()) {
    if (*max_stream_ordering <= stream_ordering) {
      return {};
    }
    stream_ordering_clause = " AND ea.stream_ordering <= ?";
    args.emplace_back(*max_stream_ordering);
  }

  std::string thread_id_clause;
  if (thread_id.has_value()) {
    thread_id_clause = " AND thread_id = ?";
    args.emplace_back(*thread_id);
  }

  const std::string sql =
      "SELECT"
      " COUNT(CASE WHEN notif = 1 THEN 1 END),"
      " COUNT(CASE WHEN unread = 1 THEN 1 END),"
      " thread_id "
      "FROM event_push_actions ea "
      "WHERE user_id = ?"
      " AND room_id = ?"
      " AND ea.stream_ordering > ?" +
      stream_ordering_clause + thread_id_clause + " GROUP BY thread_id";

  txn.execute(sql, args);

  std::vector<ThreadNotifUnreadCount> results;
  for (const auto& row : txn.fetchall()) {
    results.push_back(ThreadNotifUnreadCount{
        .notif_count = sql_as_int(row[0], 0),
        .unread_count = sql_as_int(row[1], 0),
        .thread_id = sql_as_str(row[2]),
    });
  }
  return results;
}

std::vector<std::string>
EventPushActionsWorkerStore::get_push_action_users_in_range(
    std::int64_t min_stream_ordering, std::int64_t max_stream_ordering) {
  return db_pool_->run_interaction(
      "get_push_action_users_in_range",
      [min_stream_ordering, max_stream_ordering](LoggingTransaction& txn) {
        constexpr std::string_view kSql =
            "SELECT DISTINCT(user_id) FROM event_push_actions WHERE "
            "stream_ordering >= ? AND stream_ordering <= ? AND notif = 1";
        txn.execute(kSql,
                    SqlParams{SqlValue(min_stream_ordering),
                              SqlValue(max_stream_ordering)});
        std::vector<std::string> users;
        for (const auto& row : txn.fetchall()) {
          users.push_back(sql_as_str(row[0]));
        }
        return users;
      });
}

std::map<std::string, RoomReceipt>
EventPushActionsWorkerStore::get_receipts_for_room_and_threads_txn(
    LoggingTransaction& txn,
    std::string_view user_id,
    const std::vector<std::string>& room_ids,
    const std::vector<std::string>& thread_ids) const {
  const std::vector<std::string> receipt_types = {
      std::string(pcp::api::ReceiptTypes::READ),
      std::string(pcp::api::ReceiptTypes::READ_PRIVATE),
  };
  auto [receipt_types_clause, receipts_args] = make_in_list_sql_clause(
      *database_engine_, "receipt_type", receipt_types);

  auto [thread_ids_clause, thread_ids_args] =
      make_in_list_sql_clause(*database_engine_, "thread_id", thread_ids);

  auto [room_ids_clause, room_ids_args] =
      make_in_list_sql_clause(*database_engine_, "room_id", room_ids);

  // UNION ALL объединяет тредовые квитанции и нетредовые квитанции (с JOIN events),
  // оптимизируя использование индексов таблицы receipts_linearized.
  const std::string sql =
      "SELECT room_id, thread_id, MAX(event_stream_ordering) "
      "FROM receipts_linearized "
      "WHERE " +
      receipt_types_clause + " AND " + thread_ids_clause + " AND " +
      room_ids_clause +
      " AND user_id = ? "
      "GROUP BY room_id, thread_id "
      "UNION ALL "
      "SELECT room_id, thread_id, MAX(stream_ordering) "
      "FROM receipts_linearized "
      "INNER JOIN events USING (room_id, event_id) "
      "WHERE " +
      receipt_types_clause + " AND " + room_ids_clause +
      " AND thread_id IS NULL "
      "AND user_id = ? "
      "GROUP BY room_id, thread_id";

  SqlParams args;
  args.insert(args.end(), receipts_args.begin(), receipts_args.end());
  args.insert(args.end(), thread_ids_args.begin(), thread_ids_args.end());
  args.insert(args.end(), room_ids_args.begin(), room_ids_args.end());
  args.emplace_back(std::string(user_id));
  args.insert(args.end(), receipts_args.begin(), receipts_args.end());
  args.insert(args.end(), room_ids_args.begin(), room_ids_args.end());
  args.emplace_back(std::string(user_id));

  txn.execute(sql, args);

  std::map<std::string, RoomReceipt> result;
  for (const auto& row : txn.fetchall()) {
    const std::string room_id = sql_as_str(row[0]);
    const std::int64_t stream_ordering = sql_as_int(row[2], 0);
    auto& room_receipt = result[room_id];
    if (sql_is_null(row[1])) {
      room_receipt.unthreaded_stream_ordering = stream_ordering;
    } else {
      room_receipt.threaded_stream_ordering[sql_as_str(row[1])] =
          stream_ordering;
    }
  }
  return result;
}

std::vector<HttpPushAction>
EventPushActionsWorkerStore::get_unread_push_actions_for_user_in_range_for_http(
    std::string_view user_id,
    std::int64_t min_stream_ordering,
    std::int64_t max_stream_ordering,
    std::int64_t limit) {
  const std::string user_id_str(user_id);
  const auto push_actions = db_pool_->run_interaction(
      "get_unread_push_actions_for_user_in_range_http",
      [&user_id_str, min_stream_ordering, max_stream_ordering, limit](
          LoggingTransaction& txn) {
        constexpr std::string_view kSql =
            "SELECT ep.event_id, ep.room_id, ep.thread_id, ep.stream_ordering,"
            " ep.actions, ep.highlight "
            "FROM event_push_actions AS ep "
            "WHERE ep.user_id = ?"
            " AND ep.stream_ordering > ?"
            " AND ep.stream_ordering <= ?"
            " AND ep.notif = 1 "
            "ORDER BY ep.stream_ordering ASC LIMIT ?";
        txn.execute(kSql,
                    SqlParams{
                        SqlValue(user_id_str),
                        SqlValue(min_stream_ordering),
                        SqlValue(max_stream_ordering),
                        SqlValue(limit),
                    });
        std::vector<RawHttpPushActionRow> rows;
        for (const auto& row : txn.fetchall()) {
          rows.push_back(RawHttpPushActionRow{
              .event_id = sql_as_str(row[0]),
              .room_id = sql_as_str(row[1]),
              .thread_id = sql_as_str(row[2]),
              .stream_ordering = sql_as_int(row[3], 0),
              .actions = sql_as_str(row[4]),
              .highlight = sql_as_bool(row[5], false),
          });
        }
        return rows;
      });

  std::set<std::string> room_ids_set;
  std::vector<std::string> thread_ids;
  thread_ids.reserve(push_actions.size());
  for (const auto& pa : push_actions) {
    room_ids_set.insert(pa.room_id);
    thread_ids.push_back(pa.thread_id);
  }
  const std::vector<std::string> room_ids(
      room_ids_set.begin(), room_ids_set.end());

  const auto receipts_by_room = db_pool_->run_interaction(
      "get_unread_push_actions_for_user_in_range_http_receipts",
      [this, &user_id_str, &room_ids, &thread_ids](LoggingTransaction& txn) {
        return get_receipts_for_room_and_threads_txn(
            txn, user_id_str, room_ids, thread_ids);
      });

  static const RoomReceipt kMissingRoomReceipt{};
  std::vector<HttpPushAction> notifs;
  notifs.reserve(push_actions.size());
  for (const auto& pa : push_actions) {
    const auto it = receipts_by_room.find(pa.room_id);
    const RoomReceipt& receipt =
        (it != receipts_by_room.end()) ? it->second : kMissingRoomReceipt;
    if (receipt.is_unread(pa.thread_id, pa.stream_ordering)) {
      HttpPushAction item;
      item.event_id = pa.event_id;
      item.room_id = pa.room_id;
      item.stream_ordering = pa.stream_ordering;
      item.actions = deserialize_action(pa.actions, pa.highlight);
      notifs.push_back(std::move(item));
    }
  }

  std::stable_sort(notifs.begin(),
                   notifs.end(),
                   [](const HttpPushAction& a, const HttpPushAction& b) {
                     return a.stream_ordering < b.stream_ordering;
                   });

  if (limit >= 0 && notifs.size() > static_cast<std::size_t>(limit)) {
    notifs.resize(static_cast<std::size_t>(limit));
  }
  return notifs;
}

std::vector<EmailPushAction>
EventPushActionsWorkerStore::get_unread_push_actions_for_user_in_range_for_email(
    std::string_view user_id,
    std::int64_t min_stream_ordering,
    std::int64_t max_stream_ordering,
    std::int64_t limit) {
  const std::string user_id_str(user_id);
  const auto push_actions = db_pool_->run_interaction(
      "get_unread_push_actions_for_user_in_range_email",
      [&user_id_str, min_stream_ordering, max_stream_ordering, limit](
          LoggingTransaction& txn) {
        constexpr std::string_view kSql =
            "SELECT ep.event_id, ep.room_id, ep.thread_id, ep.stream_ordering,"
            " ep.actions, ep.highlight, e.received_ts "
            "FROM event_push_actions AS ep "
            "INNER JOIN events AS e USING (room_id, event_id) "
            "WHERE ep.user_id = ?"
            " AND ep.stream_ordering > ?"
            " AND ep.stream_ordering <= ?"
            " AND ep.notif = 1 "
            "ORDER BY ep.stream_ordering DESC LIMIT ?";
        txn.execute(kSql,
                    SqlParams{
                        SqlValue(user_id_str),
                        SqlValue(min_stream_ordering),
                        SqlValue(max_stream_ordering),
                        SqlValue(limit),
                    });
        std::vector<RawEmailPushActionRow> rows;
        for (const auto& row : txn.fetchall()) {
          rows.push_back(RawEmailPushActionRow{
              .event_id = sql_as_str(row[0]),
              .room_id = sql_as_str(row[1]),
              .thread_id = sql_as_str(row[2]),
              .stream_ordering = sql_as_int(row[3], 0),
              .actions = sql_as_str(row[4]),
              .highlight = sql_as_bool(row[5], false),
              .received_ts = sql_as_opt_int(row[6]),
          });
        }
        return rows;
      });

  std::set<std::string> room_ids_set;
  std::vector<std::string> thread_ids;
  thread_ids.reserve(push_actions.size());
  for (const auto& pa : push_actions) {
    room_ids_set.insert(pa.room_id);
    thread_ids.push_back(pa.thread_id);
  }
  const std::vector<std::string> room_ids(
      room_ids_set.begin(), room_ids_set.end());

  const auto receipts_by_room = db_pool_->run_interaction(
      "get_unread_push_actions_for_user_in_range_email_receipts",
      [this, &user_id_str, &room_ids, &thread_ids](LoggingTransaction& txn) {
        return get_receipts_for_room_and_threads_txn(
            txn, user_id_str, room_ids, thread_ids);
      });

  static const RoomReceipt kMissingRoomReceipt{};
  std::vector<EmailPushAction> notifs;
  notifs.reserve(push_actions.size());
  for (const auto& pa : push_actions) {
    const auto it = receipts_by_room.find(pa.room_id);
    const RoomReceipt& receipt =
        (it != receipts_by_room.end()) ? it->second : kMissingRoomReceipt;
    if (receipt.is_unread(pa.thread_id, pa.stream_ordering)) {
      EmailPushAction item;
      item.event_id = pa.event_id;
      item.room_id = pa.room_id;
      item.stream_ordering = pa.stream_ordering;
      item.actions = deserialize_action(pa.actions, pa.highlight);
      item.received_ts = pa.received_ts;
      notifs.push_back(std::move(item));
    }
  }

  // Сортируем по убыванию received_ts (сначала самые свежие), как в upstream.
  std::stable_sort(notifs.begin(),
                   notifs.end(),
                   [](const EmailPushAction& a, const EmailPushAction& b) {
                     return a.received_ts.value_or(0) >
                            b.received_ts.value_or(0);
                   });

  if (limit >= 0 && notifs.size() > static_cast<std::size_t>(limit)) {
    notifs.resize(static_cast<std::size_t>(limit));
  }
  return notifs;
}

bool EventPushActionsWorkerStore::get_if_maybe_push_in_range_for_user(
    std::string_view user_id, std::int64_t min_stream_ordering) {
  const std::string user_id_str(user_id);
  return db_pool_->run_interaction(
      "get_if_maybe_push_in_range_for_user",
      [&user_id_str, min_stream_ordering](LoggingTransaction& txn) {
        constexpr std::string_view kSql =
            "SELECT 1 FROM event_push_actions "
            "WHERE user_id = ? AND stream_ordering > ? AND notif = 1 "
            "LIMIT 1";
        txn.execute(kSql,
                    SqlParams{SqlValue(user_id_str),
                              SqlValue(min_stream_ordering)});
        return txn.fetchone().has_value();
      });
}

void EventPushActionsWorkerStore::add_push_actions_to_staging(
    std::string_view event_id,
    const std::map<std::string, std::vector<pcp::Json>>& user_id_actions,
    bool count_as_unread,
    std::string_view thread_id) {
  if (user_id_actions.empty()) {
    return;
  }

  const std::vector<std::string> keys = {
      "event_id",
      "user_id",
      "actions",
      "notif",
      "highlight",
      "unread",
      "thread_id",
      "inserted_ts",
  };

  std::vector<SqlParams> values;
  values.reserve(user_id_actions.size());
  const std::string event_id_str(event_id);
  const std::string thread_id_str(thread_id);
  const std::int64_t unread_int = count_as_unread ? 1 : 0;

  for (const auto& [user_id, actions] : user_id_actions) {
    const bool has_highlight = action_has_highlight(actions);
    const std::int64_t is_highlight = has_highlight ? 1 : 0;
    bool has_notify = false;
    for (const auto& action : actions) {
      if (action.is_string() && action.get_ref<const std::string&>() == "notify") {
        has_notify = true;
        break;
      }
    }
    const std::int64_t notif = has_notify ? 1 : 0;

    values.push_back(SqlParams{
        SqlValue(event_id_str),
        SqlValue(user_id),
        SqlValue(serialize_action(actions, has_highlight)),
        SqlValue(notif),
        SqlValue(is_highlight),
        SqlValue(unread_int),
        SqlValue(thread_id_str),
        SqlValue(clock_->time_msec()),
    });
  }

  db_pool_->simple_insert_many(
      "event_push_actions_staging",
      keys,
      values,
      "add_push_actions_to_staging");
}

void EventPushActionsWorkerStore::remove_push_actions_from_staging(
    std::string_view event_id) {
  try {
    db_pool_->simple_delete(
        "event_push_actions_staging",
        SqlKeyValues{{"event_id", SqlValue(std::string(event_id))}},
        "remove_push_actions_from_staging");
  } catch (const std::exception& ex) {
    // Метод вызывается из обработчиков ошибок, поэтому исключения не пробрасываются.
    pcp::logging::get_logger(
        "synapse.storage.databases.main.event_push_actions")
        ->errorf(
            "Error removing push actions after event persistence failure: %s",
            ex.what());
  } catch (...) {
    pcp::logging::get_logger(
        "synapse.storage.databases.main.event_push_actions")
        ->error("Error removing push actions after event persistence failure");
  }
}

void EventPushActionsWorkerStore::find_stream_orderings_for_times() {
  pcp::metrics::run_as_background_process(
      "event_push_action_stream_orderings", server_name_, [this]() {
        db_pool_->run_interaction(
            "_find_stream_orderings_for_times",
            [this](LoggingTransaction& txn) {
              find_stream_orderings_for_times_txn(txn);
            });
      });
}

void EventPushActionsWorkerStore::find_stream_orderings_for_times_txn(
    LoggingTransaction& txn) {
  auto logger = pcp::logging::get_logger(
      "synapse.storage.databases.main.event_push_actions");

  logger->info("Searching for stream ordering 1 month ago");
  const std::int64_t month_ago = find_first_stream_ordering_after_ts_txn(
      txn, clock_->time_msec() - 30LL * 24 * 60 * 60 * 1000);
  {
    std::lock_guard<std::mutex> lock(stream_orderings_mutex_);
    stream_ordering_month_ago_ = month_ago;
  }
  logger->infof("Found stream ordering 1 month ago: it's %lld",
                static_cast<long long>(month_ago));

  logger->info("Searching for stream ordering 1 day ago");
  const std::int64_t day_ago = find_first_stream_ordering_after_ts_txn(
      txn, clock_->time_msec() - 24LL * 60 * 60 * 1000);
  {
    std::lock_guard<std::mutex> lock(stream_orderings_mutex_);
    stream_ordering_day_ago_ = day_ago;
  }
  logger->infof("Found stream ordering 1 day ago: it's %lld",
                static_cast<long long>(day_ago));
}

std::int64_t EventPushActionsWorkerStore::find_first_stream_ordering_after_ts(
    std::int64_t ts) {
  return db_pool_->run_interaction(
      "_find_first_stream_ordering_after_ts_txn",
      [ts](LoggingTransaction& txn) {
        return find_first_stream_ordering_after_ts_txn(txn, ts);
      });
}

std::int64_t
EventPushActionsWorkerStore::find_first_stream_ordering_after_ts_txn(
    LoggingTransaction& txn, std::int64_t ts) {
  txn.execute("SELECT MAX(stream_ordering) FROM events");
  const auto max_row = txn.fetchone();
  if (!max_row.has_value() || max_row->empty() || sql_is_null((*max_row)[0])) {
    return 0;
  }
  const std::int64_t max_stream_ordering = sql_as_int((*max_row)[0], 0);

  // Инвариант бинарного поиска: range_start <= X <= range_end,
  // где X — наименьший stream_ordering с received_ts >= ts.
  std::int64_t range_start = 0;
  std::int64_t range_end = max_stream_ordering + 1;

  constexpr std::string_view kSql =
      "SELECT received_ts FROM events "
      "WHERE stream_ordering <= ? "
      "ORDER BY stream_ordering DESC "
      "LIMIT 1";

  while (range_end - range_start > 0) {
    const std::int64_t middle = range_start + (range_end - range_start) / 2;
    txn.execute(kSql, SqlParams{SqlValue(middle)});
    const auto row = txn.fetchone();
    if (!row.has_value() || row->empty() || sql_is_null((*row)[0])) {
      range_start = middle + 1;
      continue;
    }

    const std::int64_t middle_ts = sql_as_int((*row)[0], 0);
    if (ts > middle_ts) {
      range_start = middle + 1;
    } else {
      range_end = middle;
    }
  }

  return range_end;
}

std::optional<std::int64_t>
EventPushActionsWorkerStore::get_time_of_last_push_action_before(
    std::int64_t stream_ordering) {
  return db_pool_->run_interaction(
      "get_time_of_last_push_action_before",
      [stream_ordering](LoggingTransaction& txn) -> std::optional<std::int64_t> {
        constexpr std::string_view kSql =
            "SELECT e.received_ts "
            "FROM event_push_actions AS ep "
            "JOIN events e ON ep.room_id = e.room_id AND ep.event_id = e.event_id "
            "WHERE ep.stream_ordering > ? AND notif = 1 "
            "ORDER BY ep.stream_ordering ASC "
            "LIMIT 1";
        txn.execute(kSql, SqlParams{SqlValue(stream_ordering)});
        const auto row = txn.fetchone();
        if (!row.has_value() || row->empty()) {
          return std::nullopt;
        }
        return sql_as_opt_int((*row)[0]);
      });
}

void EventPushActionsWorkerStore::rotate_notifs() {
  pcp::metrics::run_as_background_process(
      "rotate_notifs", server_name_, [this]() {
        if (!stream_ordering_day_ago().has_value()) {
          return;
        }
        bool expected = false;
        if (!doing_notif_rotation_.compare_exchange_strong(
                expected, true, std::memory_order_acq_rel)) {
          return;
        }
        ScopedAtomicFlagReset guard{doing_notif_rotation_};

        auto logger = pcp::logging::get_logger(
            "synapse.storage.databases.main.event_push_actions");

        // 1. Пересчитываем сводки и удаляем устаревшие push-действия по новым квитанциям.
        while (true) {
          logger->debug("Handling new receipts");
          const bool caught_up = db_pool_->run_interaction(
              "_handle_new_receipts_for_notifs_txn",
              [this](LoggingTransaction& txn) {
                return handle_new_receipts_for_notifs_txn(txn);
              });
          if (caught_up) {
            break;
          }
        }

        // 2. Обновляем event_push_summary для новых событий.
        while (true) {
          logger->info("Rotating notifications");
          const bool caught_up = db_pool_->run_interaction(
              "_rotate_notifs", [this](LoggingTransaction& txn) {
                return rotate_notifs_txn(txn);
              });
          if (caught_up) {
            break;
          }
        }

        // 3. Очищаем старые прокрученные строки event_push_actions.
        remove_old_push_actions_that_have_rotated();
      });
}

bool EventPushActionsWorkerStore::handle_new_receipts_for_notifs_txn(
    LoggingTransaction& txn) {
  constexpr std::int64_t kLimit = 100;

  const auto min_receipts_val = db_pool_->simple_select_one_onecol_txn(
      txn,
      "event_push_summary_last_receipt_stream_id",
      SqlKeyValues{},
      "stream_id",
      /*allow_none=*/false);
  const std::int64_t min_receipts_stream_id = sql_as_int(*min_receipts_val, 0);

  const std::int64_t max_receipts_stream_id =
      receipts_id_gen_->get_current_token();

  const auto old_rotate_val = db_pool_->simple_select_one_onecol_txn(
      txn,
      "event_push_summary_stream_ordering",
      SqlKeyValues{},
      "stream_ordering",
      /*allow_none=*/false);
  const std::int64_t old_rotate_stream_ordering =
      sql_as_int(*old_rotate_val, 0);

  constexpr std::string_view kSql =
      "SELECT r.stream_id, r.room_id, r.user_id, r.thread_id, r.event_stream_ordering "
      "FROM receipts_linearized AS r "
      "WHERE ? < r.stream_id AND r.stream_id <= ? AND user_id LIKE ? "
      "ORDER BY r.stream_id ASC "
      "LIMIT ?";

  // Грубый LIKE-фильтр локальных пользователей с точной проверкой is_mine_id ниже.
  const std::string user_filter = user_is_local_like_pattern(server_name_);

  txn.execute(kSql,
              SqlParams{
                  SqlValue(min_receipts_stream_id),
                  SqlValue(max_receipts_stream_id),
                  SqlValue(user_filter),
                  SqlValue(kLimit),
              });
  const auto rows = txn.fetchall();

  for (const auto& row : rows) {
    const std::string room_id = sql_as_str(row[1]);
    const std::string user_id = sql_as_str(row[2]);
    const std::optional<std::string> thread_id = sql_as_opt_str(row[3]);
    const std::int64_t stream_ordering = sql_as_int(row[4], 0);

    // Обрабатываем только квитанции локальных пользователей.
    if (!is_mine_id(user_id)) {
      continue;
    }

    std::string thread_clause;
    SqlParams delete_args;
    delete_args.emplace_back(room_id);
    delete_args.emplace_back(user_id);
    delete_args.emplace_back(stream_ordering);
    if (thread_id.has_value()) {
      thread_clause = " AND thread_id = ?";
      delete_args.emplace_back(*thread_id);
    }

    // Удаляем все неподсвеченные push-действия, предшествующие новой квитанции.
    txn.execute(
        "DELETE FROM event_push_actions "
        "WHERE room_id = ?"
        " AND user_id = ?"
        " AND stream_ordering <= ?"
        " AND highlight = 0" +
            thread_clause,
        delete_args);

    // Вычисляем счётчики между новой квитанцией и границей последней ротации.
    auto unread_counts = get_notif_unread_count_for_user_room(
        txn,
        room_id,
        user_id,
        stream_ordering,
        old_rotate_stream_ordering,
        thread_id);

    if (!thread_id.has_value()) {
      // Нетредовая квитанция обнуляет сводки для всех веток в комнате.
      db_pool_->simple_update_txn(
          txn,
          "event_push_summary",
          SqlKeyValues{
              {"user_id", SqlValue(user_id)},
              {"room_id", SqlValue(room_id)},
          },
          SqlKeyValues{
              {"notif_count", SqlValue(static_cast<std::int64_t>(0))},
              {"unread_count", SqlValue(static_cast<std::int64_t>(0))},
              {"stream_ordering", SqlValue(old_rotate_stream_ordering)},
              {"last_receipt_stream_ordering", SqlValue(stream_ordering)},
          });

      // Предзаполняем строки event_push_summary для всех веток с ожидающими
      // push-действиями, чтобы последующая ротация не вставила строку с
      // last_receipt_stream_ordering = NULL.
      txn.execute(
          "SELECT DISTINCT thread_id "
          "FROM event_push_actions "
          "WHERE user_id = ? AND room_id = ?",
          SqlParams{SqlValue(user_id), SqlValue(room_id)});
      std::vector<SqlParams> pending_key_values;
      std::vector<SqlParams> pending_value_values;
      for (const auto& pending_row : txn.fetchall()) {
        pending_key_values.push_back(SqlParams{
            SqlValue(user_id),
            SqlValue(room_id),
            SqlValue(sql_as_str(pending_row[0])),
        });
        pending_value_values.push_back(SqlParams{
            SqlValue(static_cast<std::int64_t>(0)),
            SqlValue(static_cast<std::int64_t>(0)),
            SqlValue(old_rotate_stream_ordering),
            SqlValue(stream_ordering),
        });
      }
      if (!pending_key_values.empty()) {
        db_pool_->simple_upsert_many_txn(
            txn,
            "event_push_summary",
            {"user_id", "room_id", "thread_id"},
            pending_key_values,
            {"notif_count",
             "unread_count",
             "stream_ordering",
             "last_receipt_stream_ordering"},
            pending_value_values);
      }
    } else if (unread_counts.empty()) {
      // Для тредовой квитанции всегда обновляем запись ветки, чтобы зафиксировать
      // stream_ordering и last_receipt_stream_ordering.
      unread_counts.push_back(ThreadNotifUnreadCount{
          .notif_count = 0,
          .unread_count = 0,
          .thread_id = *thread_id,
      });
    }

    if (!unread_counts.empty()) {
      std::vector<SqlParams> key_values;
      std::vector<SqlParams> value_values;
      key_values.reserve(unread_counts.size());
      value_values.reserve(unread_counts.size());
      for (const auto& entry : unread_counts) {
        key_values.push_back(SqlParams{
            SqlValue(room_id),
            SqlValue(user_id),
            SqlValue(entry.thread_id),
        });
        value_values.push_back(SqlParams{
            SqlValue(entry.notif_count),
            SqlValue(entry.unread_count),
            SqlValue(old_rotate_stream_ordering),
            SqlValue(stream_ordering),
        });
      }
      db_pool_->simple_upsert_many_txn(
          txn,
          "event_push_summary",
          {"room_id", "user_id", "thread_id"},
          key_values,
          {"notif_count",
           "unread_count",
           "stream_ordering",
           "last_receipt_stream_ordering"},
          value_values);
    }
  }

  // Продвигаем позицию обработанных квитанций, чтобы не сканировать повторно
  // квитанции удалённых пользователей.
  std::int64_t receipts_last_processed_stream_id = max_receipts_stream_id;
  if (static_cast<std::int64_t>(rows.size()) >= kLimit) {
    receipts_last_processed_stream_id = sql_as_int(rows.back()[0], 0);
  }

  db_pool_->simple_update_txn(
      txn,
      "event_push_summary_last_receipt_stream_id",
      SqlKeyValues{},
      SqlKeyValues{{"stream_id", SqlValue(receipts_last_processed_stream_id)}});

  return static_cast<std::int64_t>(rows.size()) < kLimit;
}

bool EventPushActionsWorkerStore::rotate_notifs_txn(LoggingTransaction& txn) {
  const auto old_rotate_val = db_pool_->simple_select_one_onecol_txn(
      txn,
      "event_push_summary_stream_ordering",
      SqlKeyValues{},
      "stream_ordering",
      /*allow_none=*/false);
  const std::int64_t old_rotate_stream_ordering =
      sql_as_int(*old_rotate_val, 0);

  // Ограничиваем объём одной итерации ротации параметром rotate_count_.
  txn.execute(
      "SELECT stream_ordering FROM event_push_actions "
      "WHERE stream_ordering > ? "
      "ORDER BY stream_ordering ASC LIMIT 1 OFFSET ?",
      SqlParams{SqlValue(old_rotate_stream_ordering), SqlValue(rotate_count_)});
  const auto stream_row = txn.fetchone();

  const std::int64_t current_token = get_current_event_stream_token(txn);
  std::int64_t rotate_to_stream_ordering = current_token;
  bool caught_up = true;
  if (stream_row.has_value() && !stream_row->empty() &&
      !sql_is_null((*stream_row)[0])) {
    const std::int64_t offset_stream_ordering =
        sql_as_int((*stream_row)[0], 0);
    // Ограничиваем текущим токеном для корректной обработки out-of-order записей.
    rotate_to_stream_ordering = std::min(offset_stream_ordering, current_token);
    caught_up = false;
  }

  pcp::logging::get_logger(
      "synapse.storage.databases.main.event_push_actions")
      ->infof("Rotating notifications up to: %lld",
              static_cast<long long>(rotate_to_stream_ordering));

  rotate_notifs_before_txn(
      txn, old_rotate_stream_ordering, rotate_to_stream_ordering);
  return caught_up;
}

void EventPushActionsWorkerStore::rotate_notifs_before_txn(
    LoggingTransaction& txn,
    std::int64_t old_rotate_stream_ordering,
    std::int64_t rotate_to_stream_ordering) {
  auto make_summary_sql = [](std::string_view summary_col,
                             std::string_view action_col) -> std::string {
    return "SELECT user_id, room_id, thread_id,"
           " coalesce(old." +
           std::string(summary_col) +
           ", 0) + upd.cnt,"
           " upd.stream_ordering "
           "FROM ("
           " SELECT user_id, room_id, thread_id, count(*) as cnt,"
           "  max(ea.stream_ordering) as stream_ordering"
           " FROM event_push_actions AS ea"
           " LEFT JOIN event_push_summary AS old USING (user_id, room_id, thread_id)"
           " WHERE ? < ea.stream_ordering AND ea.stream_ordering <= ?"
           "  AND ("
           "   old.last_receipt_stream_ordering IS NULL"
           "   OR old.last_receipt_stream_ordering < ea.stream_ordering"
           "  )"
           "  AND " +
           std::string(action_col) +
           " = 1"
           " GROUP BY user_id, room_id, thread_id"
           ") AS upd "
           "LEFT JOIN event_push_summary AS old USING (user_id, room_id, thread_id)";
  };

  using SummaryKey = std::tuple<std::string, std::string, std::string>;
  std::map<SummaryKey, EventPushSummary> summaries;

  // 1. Выбираем счётчики непрочитанных сообщений (unread).
  txn.execute(make_summary_sql("unread_count", "unread"),
              SqlParams{SqlValue(old_rotate_stream_ordering),
                        SqlValue(rotate_to_stream_ordering)});
  for (const auto& row : txn.fetchall()) {
    SummaryKey key{sql_as_str(row[0]), sql_as_str(row[1]), sql_as_str(row[2])};
    summaries[std::move(key)] = EventPushSummary{
        .unread_count = sql_as_int(row[3], 0),
        .stream_ordering = sql_as_int(row[4], 0),
        .notif_count = 0,
    };
  }

  // 2. Выбираем счётчики уведомлений (notif) и объединяем с unread.
  txn.execute(make_summary_sql("notif_count", "notif"),
              SqlParams{SqlValue(old_rotate_stream_ordering),
                        SqlValue(rotate_to_stream_ordering)});
  for (const auto& row : txn.fetchall()) {
    SummaryKey key{sql_as_str(row[0]), sql_as_str(row[1]), sql_as_str(row[2])};
    const std::int64_t notif_count = sql_as_int(row[3], 0);
    const std::int64_t stream_ordering = sql_as_int(row[4], 0);
    auto it = summaries.find(key);
    if (it != summaries.end()) {
      it->second.notif_count = notif_count;
    } else {
      summaries[std::move(key)] = EventPushSummary{
          .unread_count = 0,
          .stream_ordering = stream_ordering,
          .notif_count = notif_count,
      };
    }
  }

  pcp::logging::get_logger(
      "synapse.storage.databases.main.event_push_actions")
      ->infof("Rotating notifications, handling %zu rows", summaries.size());

  if (!summaries.empty()) {
    std::vector<SqlParams> key_values;
    std::vector<SqlParams> value_values;
    key_values.reserve(summaries.size());
    value_values.reserve(summaries.size());

    for (const auto& [key, summary] : summaries) {
      key_values.push_back(SqlParams{
          SqlValue(std::get<0>(key)),
          SqlValue(std::get<1>(key)),
          SqlValue(std::get<2>(key)),
      });
      value_values.push_back(SqlParams{
          SqlValue(summary.notif_count),
          SqlValue(summary.unread_count),
          SqlValue(summary.stream_ordering),
      });
    }

    db_pool_->simple_upsert_many_txn(
        txn,
        "event_push_summary",
        {"user_id", "room_id", "thread_id"},
        key_values,
        {"notif_count", "unread_count", "stream_ordering"},
        value_values);
  }

  txn.execute(
      "UPDATE event_push_summary_stream_ordering SET stream_ordering = ?",
      SqlParams{SqlValue(rotate_to_stream_ordering)});
}

void EventPushActionsWorkerStore::remove_old_push_actions_that_have_rotated() {
  const auto day_ago = stream_ordering_day_ago();
  if (!day_ago.has_value()) {
    return;
  }

  const auto rotated_upto_val = db_pool_->simple_select_one_onecol(
      "event_push_summary_stream_ordering",
      SqlKeyValues{},
      "stream_ordering",
      /*allow_none=*/false,
      "remove_old_push_actions_that_have_rotated_get_pos");
  const std::int64_t rotated_upto_stream_ordering =
      sql_as_int(*rotated_upto_val, 0);

  const std::int64_t max_stream_ordering_to_delete =
      std::min(rotated_upto_stream_ordering, *day_ago);

  while (true) {
    const bool done = db_pool_->run_interaction(
        "_remove_old_push_actions_that_have_rotated",
        [this, max_stream_ordering_to_delete](LoggingTransaction& txn) {
          const std::int64_t batch_size = rotate_count_;

          if (database_engine_->is_postgres()) {
            // Временно отключаем seqscan в транзакции: статистика PostgreSQL
            // искажается из-за долгоживущих строк highlight = 1.
            txn.execute("SET LOCAL enable_seqscan=off");
          }

          txn.execute(
              "SELECT stream_ordering FROM event_push_actions "
              "WHERE stream_ordering <= ? AND highlight = 0 "
              "ORDER BY stream_ordering ASC LIMIT 1 OFFSET ?",
              SqlParams{SqlValue(max_stream_ordering_to_delete),
                        SqlValue(batch_size)});
          const auto stream_row = txn.fetchone();

          std::int64_t stream_ordering = max_stream_ordering_to_delete;
          if (stream_row.has_value() && !stream_row->empty() &&
              !sql_is_null((*stream_row)[0])) {
            stream_ordering = sql_as_int((*stream_row)[0], 0);
          }

          txn.execute(
              "DELETE FROM event_push_actions "
              "WHERE stream_ordering <= ? AND highlight = 0",
              SqlParams{SqlValue(stream_ordering)});

          const std::int64_t deleted = txn.rowcount();
          pcp::logging::get_logger(
              "synapse.storage.databases.main.event_push_actions")
              ->infof("Rotating notifications, deleted %lld push actions",
                      static_cast<long long>(deleted));

          return deleted < batch_size;
        });
    if (done) {
      break;
    }
  }
}

void EventPushActionsWorkerStore::clear_old_push_actions_staging() {
  pcp::metrics::run_as_background_process(
      "_clear_old_push_actions_staging", server_name_, [this]() {
        const std::int64_t delete_before_ts =
            clock_->time_msec() - 60LL * 60 * 1000;

        // Ждём не менее часа с момента запуска, чтобы безопасно удалять NULL inserted_ts.
        if (started_ts_ > delete_before_ts) {
          return;
        }

        constexpr std::int64_t kLimit = 1000;
        constexpr std::string_view kSql =
            "DELETE FROM event_push_actions_staging WHERE event_id IN ("
            " SELECT event_id FROM event_push_actions_staging WHERE"
            " inserted_ts < ? OR inserted_ts IS NULL"
            " LIMIT ?"
            ")";

        while (!stopping_.load(std::memory_order_acquire)) {
          const bool more_to_delete = db_pool_->run_interaction(
              "_clear_old_push_actions_staging",
              [delete_before_ts, kLimit, kSql](LoggingTransaction& txn) {
                txn.execute(kSql,
                            SqlParams{SqlValue(delete_before_ts),
                                      SqlValue(kLimit)});
                return txn.rowcount() >= kLimit;
              });

          if (!more_to_delete || stopping_.load(std::memory_order_acquire)) {
            return;
          }

          clock_->sleep(1.0);
        }
      });
}

std::vector<UserPushAction>
EventPushActionsWorkerStore::get_push_actions_for_user(
    std::string_view user_id,
    std::optional<std::int64_t> before,
    std::int64_t limit,
    bool only_highlight) {
  const std::string user_id_str(user_id);

  const auto rows = db_pool_->run_interaction(
      "get_push_actions_for_user",
      [&user_id_str, before, limit, only_highlight](LoggingTransaction& txn) {
        std::string before_clause;
        SqlParams args;
        args.emplace_back(user_id_str);
        if (before.has_value() && *before != 0) {
          before_clause = "AND epa.stream_ordering < ?";
          args.emplace_back(*before);
        }
        args.emplace_back(limit);

        if (only_highlight) {
          if (!before_clause.empty()) {
            before_clause.push_back(' ');
          }
          before_clause += "AND epa.highlight = 1";
        }

        const std::string sql =
            "SELECT epa.event_id, epa.room_id,"
            " epa.stream_ordering, epa.topological_ordering,"
            " epa.actions, epa.highlight, epa.profile_tag, e.received_ts "
            "FROM event_push_actions epa, events e "
            "WHERE epa.event_id = e.event_id"
            " AND epa.user_id = ? " +
            before_clause +
            " AND epa.notif = 1 "
            "ORDER BY epa.stream_ordering DESC "
            "LIMIT ?";

        txn.execute(sql, args);
        return txn.fetchall();
      });

  std::vector<UserPushAction> results;
  results.reserve(rows.size());
  for (const auto& row : rows) {
    const bool highlight = sql_as_bool(row[5], false);
    UserPushAction item;
    item.event_id = sql_as_str(row[0]);
    item.room_id = sql_as_str(row[1]);
    item.stream_ordering = sql_as_int(row[2], 0);
    item.topological_ordering = sql_as_int(row[3], 0);
    item.actions = deserialize_action(sql_as_str(row[4]), highlight);
    item.highlight = highlight;
    item.profile_tag = sql_as_str(row[6]);
    item.received_ts = sql_as_opt_int(row[7]);
    results.push_back(std::move(item));
  }
  return results;
}

// ============================================================================
// EventPushActionsStore
// ============================================================================

EventPushActionsStore::EventPushActionsStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    util::AbstractStreamIdGenerator* stream_id_gen,
    pcp::util::caches::StreamChangeCache* events_stream_cache,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(database,
                   db_conn,
                   clock,
                   config,
                   cache_invalidation_stream),
      ReceiptsWorkerStore(database,
                          db_conn,
                          clock,
                          config,
                          cache_invalidation_stream,
                          notify_replication),
      EventPushActionsWorkerStore(std::move(database),
                                  db_conn,
                                  clock,
                                  config,
                                  updates,
                                  stream_id_gen,
                                  events_stream_cache,
                                  std::move(cache_invalidation_stream),
                                  std::move(notify_replication)) {
  if (updates != nullptr) {
    register_event_push_actions_store_background_updates(*updates);
  }
}

EventPushActionsStore::EventPushActionsStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    util::AbstractStreamIdGenerator* stream_id_gen,
    pcp::util::caches::StreamChangeCache* events_stream_cache,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : EventPushActionsStore(std::move(database),
                            nullptr,
                            clock,
                            config,
                            updates,
                            stream_id_gen,
                            events_stream_cache,
                            std::move(cache_invalidation_stream),
                            std::move(notify_replication)) {}

EventPushActionsStore::EventPushActionsStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::string instance_name,
    std::vector<std::string> writers,
    BackgroundUpdater* updates,
    util::AbstractStreamIdGenerator* stream_id_gen,
    pcp::util::caches::StreamChangeCache* events_stream_cache,
    bool start_background_tasks,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(database, clock, server_name, cache_invalidation_stream),
      ReceiptsWorkerStore(database,
                          clock,
                          server_name,
                          instance_name,
                          writers,
                          cache_invalidation_stream,
                          notify_replication),
      EventPushActionsWorkerStore(std::move(database),
                                  clock,
                                  std::move(server_name),
                                  std::move(instance_name),
                                  std::move(writers),
                                  updates,
                                  stream_id_gen,
                                  events_stream_cache,
                                  start_background_tasks,
                                  std::move(cache_invalidation_stream),
                                  std::move(notify_replication)) {
  if (updates != nullptr) {
    register_event_push_actions_store_background_updates(*updates);
  }
}

void EventPushActionsStore::register_event_push_actions_store_background_updates(
    BackgroundUpdater& updates) {
  updates.register_background_index_update(
      std::string(EPA_HIGHLIGHT_INDEX),
      "event_push_actions_u_highlight",
      "event_push_actions",
      {"user_id", "stream_ordering"});

  updates.register_background_index_update(
      "event_push_actions_highlights_index",
      "event_push_actions_highlights_index",
      "event_push_actions",
      {"user_id", "room_id", "topological_ordering", "stream_ordering"},
      /*where_clause=*/"highlight=1");

  // Индекс для ускорения удаления старых неподсвеченных push-действий при ротации.
  updates.register_background_index_update(
      "event_push_actions_stream_highlight_index",
      "event_push_actions_stream_highlight_index",
      "event_push_actions",
      {"highlight", "stream_ordering"},
      /*where_clause=*/"highlight=0");
}

}  // namespace pcp::storage::main
