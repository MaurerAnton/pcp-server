// Реализация EventsWorkerStore (перевод
// synapse/storage/databases/main/events_worker.py Matrix Synapse v1.167.1).

#include "pcp/storage/databases/main/events_worker.hpp"

#include "pcp/logging/context.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/iterutils.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <set>
#include <sstream>

namespace pcp::storage::main {

namespace {

std::shared_ptr<pcp::logging::Logger> events_worker_logger() {
  return pcp::logging::get_logger("synapse.storage.databases.main.events_worker");
}

// Преобразует вектор строк в SqlParams для передачи в simple_*_many / IN-клаузы.
SqlParams strings_to_sql_params(const std::vector<std::string>& values) {
  SqlParams out;
  out.reserve(values.size());
  for (const auto& v : values) {
    out.emplace_back(v);
  }
  return out;
}

// Безопасно преобразует SqlValue (строка/null) в std::optional<std::string>.
std::optional<std::string> opt_string_from_sql(const SqlValue& v) {
  return sql_as_opt_str(v);
}

// Парсит строки результата get_all_new_forward_event_rows / get_ex_outlier_stream_rows.
std::vector<ForwardEventStreamRow> parse_forward_event_rows(
    const std::vector<SqlRow>& rows) {
  std::vector<ForwardEventStreamRow> result;
  result.reserve(rows.size());
  for (const auto& row : rows) {
    if (row.size() < 10) {
      continue;
    }
    ForwardEventStreamRow item;
    item.stream_ordering = sql_as_int(row[0]);
    item.event_id = sql_as_str(row[1]);
    item.room_id = sql_as_str(row[2]);
    item.type = sql_as_str(row[3]);
    item.state_key = opt_string_from_sql(row[4]);
    item.redacts = opt_string_from_sql(row[5]);
    item.relates_to_id = opt_string_from_sql(row[6]);
    item.membership = opt_string_from_sql(row[7]);
    item.rejected = sql_as_bool(row[8]);
    item.outlier = sql_as_bool(row[9]);
    result.push_back(std::move(item));
  }
  return result;
}

// Парсит одну строку обратного потока событий (backfill).
BackfillEventStreamRow parse_backfill_row(const SqlRow& row) {
  BackfillEventStreamRow item;
  if (row.size() >= 7) {
    item.stream_ordering = sql_as_int(row[0]);
    item.event_id = sql_as_str(row[1]);
    item.room_id = sql_as_str(row[2]);
    item.type = sql_as_str(row[3]);
    item.state_key = opt_string_from_sql(row[4]);
    item.redacts = opt_string_from_sql(row[5]);
    item.relates_to_id = opt_string_from_sql(row[6]);
  }
  return item;
}

// Парсит строки current_state_delta_stream.
std::vector<CurrentStateDeltaRow> parse_current_state_delta_rows(
    const std::vector<SqlRow>& rows) {
  std::vector<CurrentStateDeltaRow> out;
  out.reserve(rows.size());
  for (const auto& row : rows) {
    if (row.size() < 5) {
      continue;
    }
    CurrentStateDeltaRow delta;
    delta.stream_id = sql_as_int(row[0]);
    delta.room_id = sql_as_str(row[1]);
    delta.type = sql_as_str(row[2]);
    delta.state_key = sql_as_str(row[3]);
    delta.event_id = opt_string_from_sql(row[4]);
    out.push_back(std::move(delta));
  }
  return out;
}

}  // namespace

// ============================================================================
// Метрика Prometheus и исключение DatabaseCorruptionError
// ============================================================================

pcp::metrics::Gauge& event_fetch_ongoing_gauge() {
  static pcp::metrics::Gauge gauge(
      "synapse_event_fetch_ongoing",
      "The number of event fetchers that are running",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

DatabaseCorruptionError::DatabaseCorruptionError(
    std::string room_id_in,
    std::string persisted_event_id_in,
    std::string computed_event_id_in)
    : std::runtime_error(
          "Database corruption: Event " + persisted_event_id_in + " in room " +
          room_id_in +
          " from the database appears to have been modified (calculated "
          "event id " +
          computed_event_id_in + ")"),
      room_id(std::move(room_id_in)),
      persisted_event_id(std::move(persisted_event_id_in)),
      computed_event_id(std::move(computed_event_id_in)) {}

// ============================================================================
// EventsWorkerStore::EventAsyncLruCache
// ============================================================================

EventsWorkerStore::EventAsyncLruCache::EventAsyncLruCache(
    pcp::util::caches::LruCacheOptions<std::string, EventCacheEntry> options,
    EventsWorkerHooks* hooks)
    : pcp::util::caches::AsyncLruCache<std::string, EventCacheEntry>(
          std::move(options)),
      hooks_(hooks) {}

std::optional<EventCacheEntry> EventsWorkerStore::EventAsyncLruCache::get_external(
    const std::string& key, bool update_metrics) {
  if (hooks_ != nullptr && hooks_->external_cache_get) {
    return hooks_->external_cache_get(key, update_metrics);
  }
  return std::nullopt;
}

void EventsWorkerStore::EventAsyncLruCache::set_external(
    const std::string& key, const EventCacheEntry& value) {
  if (hooks_ != nullptr && hooks_->external_cache_set) {
    hooks_->external_cache_set(key, value);
  }
}

void EventsWorkerStore::EventAsyncLruCache::invalidate(const std::string& key) {
  lru_cache_.invalidate(key);
  if (hooks_ != nullptr && hooks_->external_cache_invalidate) {
    hooks_->external_cache_invalidate(key);
  }
}

// ============================================================================
// Конструкторы, инициализация и деструктор EventsWorkerStore
// ============================================================================

EventsWorkerStore::EventsWorkerStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<BackgroundUpdater> background_updater,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    EventsWorkerHooks hooks)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      background_updater_(std::move(background_updater)),
      hooks_(std::move(hooks)),
      instance_name_(config.worker.instance_name),
      room_prejoin_state_types_(config.api.room_prejoin_state),
      alive_flag_(std::make_shared<std::atomic<bool>>(true)) {
  if (db_conn != nullptr) {
    init_with_connection(*db_conn);
  } else {
    db_pool_->run_with_connection([this](LoggingDatabaseConnection& conn) {
      init_with_connection(conn);
    });
  }
}

EventsWorkerStore::EventsWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<BackgroundUpdater> background_updater,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    EventsWorkerHooks hooks)
    : EventsWorkerStore(std::move(database),
                        nullptr,
                        clock,
                        config,
                        std::move(background_updater),
                        std::move(cache_invalidation_stream),
                        std::move(hooks)) {}

EventsWorkerStore::~EventsWorkerStore() {
  if (alive_flag_) {
    alive_flag_->store(false, std::memory_order_release);
  }
  if (cleanup_txn_ids_loop_) {
    cleanup_txn_ids_loop_->stop();
  }

  {
    std::lock_guard<std::mutex> lock(event_fetch_mutex_);
    stopping_fetch_threads_ = true;
    event_fetch_cv_.notify_all();
  }

  std::vector<std::thread> threads_to_join;
  {
    std::lock_guard<std::mutex> lock(fetch_threads_mutex_);
    threads_to_join.swap(fetch_threads_);
  }
  for (auto& t : threads_to_join) {
    if (t.joinable()) {
      t.join();
    }
  }
}

void EventsWorkerStore::init_with_connection(LoggingDatabaseConnection& db_conn) {
  const auto& cfg = config();

  // Создаём MultiWriterIdGenerator для прямого и обратного потоков событий.
  stream_id_gen_ = std::make_unique<pcp::storage::util::MultiWriterIdGenerator>(
      db_conn,
      db_pool_.get(),
      pcp::storage::util::MultiWriterIdGeneratorOptions{
          .stream_name = "events",
          .server_name = server_name_,
          .instance_name = instance_name_,
          .tables =
              {
                  {"events", "instance_name", "stream_ordering"},
                  {"current_state_delta_stream", "instance_name", "stream_id"},
                  {"ex_outlier_stream", "instance_name", "event_stream_ordering"},
              },
          .sequence_name = "events_stream_seq",
          .writers = cfg.worker.writers.events,
          .positive = true,
          .notify_replication = hooks_.notify_replication,
      });

  backfill_id_gen_ =
      std::make_unique<pcp::storage::util::BackwardsMultiWriterIdGenerator>(
          db_conn,
          db_pool_.get(),
          pcp::storage::util::MultiWriterIdGeneratorOptions{
              .stream_name = "backfill",
              .server_name = server_name_,
              .instance_name = instance_name_,
              .tables =
                  {
                      {"events", "instance_name", "stream_ordering"},
                      {"ex_outlier_stream", "instance_name",
                       "event_stream_ordering"},
                  },
              .sequence_name = "events_backfill_stream_seq",
              .writers = cfg.worker.writers.events,
              .positive = false,
              .notify_replication = hooks_.notify_replication,
          });

  const std::int64_t events_max = stream_id_gen_->get_current_token();

  // Предзаполнение StreamChangeCache для current_state_delta_stream.
  auto [curr_state_delta_prefill, min_curr_state_delta_id] =
      db_pool_->get_cache_dict(db_conn,
                               "current_state_delta_stream",
                               "room_id",
                               "stream_id",
                               events_max,
                               1000);
  curr_state_delta_stream_cache_ =
      std::make_unique<pcp::util::caches::StreamChangeCache>(
          "_curr_state_delta_stream_cache",
          server_name_,
          min_curr_state_delta_id,
          10000,
          curr_state_delta_prefill);

  // Потоковые кэши событий комнат и изменений членства.
  auto [events_prefill, min_events_id] = db_pool_->get_cache_dict(
      db_conn, "events", "room_id", "stream_ordering", events_max, 100000);
  events_stream_cache_ = std::make_unique<pcp::util::caches::StreamChangeCache>(
      "EventsRoomStreamChangeCache",
      server_name_,
      min_events_id,
      10000,
      events_prefill);

  membership_stream_cache_ =
      std::make_unique<pcp::util::caches::StreamChangeCache>(
          "MembershipStreamChangeCache", server_name_, events_max, 10000);

  // Периодическая очистка устаревших записей event_txn_id_device_id (> 24 часов).
  if (cfg.worker.run_background_tasks && clock_ != nullptr) {
    auto alive = alive_flag_;
    cleanup_txn_ids_loop_ = clock_->looping_call(
        [this, alive]() {
          if (alive->load(std::memory_order_acquire)) {
            this->_cleanup_old_transaction_ids();
          }
        },
        5.0 * 60.0);
  }

  // Асинхронный LRU-кэш событий с вторичным индексом по room_id.
  const std::size_t event_cache_sz =
      cfg.caches.event_cache_size > 0
          ? static_cast<std::size_t>(cfg.caches.event_cache_size)
          : 10240U;
  get_event_cache_ = std::make_unique<EventAsyncLruCache>(
      pcp::util::caches::LruCacheOptions<std::string, EventCacheEntry>{
          .max_size = event_cache_sz,
          .clock = clock_,
          .server_name = server_name_,
          .cache_name = std::string("*getEvent*"),
          .size_callback = nullptr,
          .metrics_collection_callback = nullptr,
          .apply_cache_factor_from_config = true,
          .prune_unread_entries = true,
          .extra_index_cb =
              [](const std::string&, const EventCacheEntry& entry) -> std::string {
            return entry.event ? entry.event->room_id() : std::string{};
          },
      },
      &hooks_);

  event_fetch_ongoing_gauge()
      .labels(pcp::metrics::LabelValues{server_name_})
      .set(0.0);

  // Последовательность chain_id для event_auth_chains (общая с PersistEventsStore).
  auto get_chain_id_txn = [](Cursor& txn) -> std::int64_t {
    txn.execute("SELECT COALESCE(max(chain_id), 0) FROM event_auth_chains");
    const auto row = txn.fetchone();
    if (!row.has_value() || row->empty()) {
      return 0;
    }
    return sql_as_int((*row)[0], 0);
  };
  event_chain_id_gen_ = pcp::storage::util::build_sequence_generator(
      db_conn,
      *database_engine_,
      std::move(get_chain_id_txn),
      "event_auth_chain_id",
      "event_auth_chains",
      "chain_id");

  // Генератор потока un_partial_stated_event_stream.
  un_partial_stated_events_stream_id_gen_ =
      std::make_unique<pcp::storage::util::MultiWriterIdGenerator>(
          db_conn,
          db_pool_.get(),
          pcp::storage::util::MultiWriterIdGeneratorOptions{
              .stream_name = "un_partial_stated_event_stream",
              .server_name = server_name_,
              .instance_name = instance_name_,
              .tables =
                  {
                      {"un_partial_stated_event_stream", "instance_name",
                       "stream_id"},
                  },
              .sequence_name = "un_partial_stated_event_stream_sequence",
              .writers = {"master"},
              .positive = true,
              .notify_replication = hooks_.notify_replication,
          });

  // Регистрация фоновых индексов (если подключён BackgroundUpdater).
  if (background_updater_) {
    background_updater_->register_background_index_update(
        "events_received_ts_index",
        "received_ts_idx",
        "events",
        {"received_ts"},
        std::string("type = 'm.room.member'"));

    background_updater_->register_background_index_update(
        "event_txn_id_device_id_txn_id2",
        "event_txn_id_device_id_txn_id2",
        "event_txn_id_device_id",
        {"user_id", "device_id", "room_id", "txn_id"},
        std::nullopt,
        /*unique=*/true,
        /*psql_only=*/false,
        std::string("event_txn_id_device_id_txn_id"));
  }

  // Инициализация LRU-кэшей методов (@cached / @cachedList).
  have_seen_event_cache_ =
      std::make_unique<pcp::util::caches::LruCache<RoomEventKey, bool>>(
          pcp::util::caches::LruCacheOptions<RoomEventKey, bool>{
              .max_size = 100000,
              .clock = clock_,
              .server_name = server_name_,
              .cache_name = std::string("have_seen_event"),
              .extra_index_cb =
                  [](const RoomEventKey& k, const bool&) -> RoomEventKey {
                return {k.first, ""};
              },
          });

  get_event_ordering_cache_ = std::make_unique<pcp::util::caches::LruCache<
      RoomEventKey, std::pair<std::int64_t, std::int64_t>>>(
      pcp::util::caches::LruCacheOptions<
          RoomEventKey, std::pair<std::int64_t, std::int64_t>>{
          .max_size = 5000,
          .clock = clock_,
          .server_name = server_name_,
          .cache_name = std::string("get_event_ordering"),
      });

  is_partial_state_event_cache_ =
      std::make_unique<pcp::util::caches::LruCache<std::string, bool>>(
          pcp::util::caches::LruCacheOptions<std::string, bool>{
              .max_size = 10000,
              .clock = clock_,
              .server_name = server_name_,
              .cache_name = std::string("is_partial_state_event"),
          });

  get_metadata_for_event_cache_ = std::make_unique<pcp::util::caches::LruCache<
      RoomEventKey, std::optional<EventWorkerMetadata>>>(
      pcp::util::caches::LruCacheOptions<
          RoomEventKey, std::optional<EventWorkerMetadata>>{
          .max_size = 10000,
          .clock = clock_,
          .server_name = server_name_,
          .cache_name = std::string("get_metadata_for_event"),
          .extra_index_cb =
              [](const RoomEventKey& k,
                 const std::optional<EventWorkerMetadata>&) -> RoomEventKey {
            return {k.first, ""};
          },
      });

  // Регистрируем локальные кэши в SQLBaseStore для единой инвалидации по имени.
  register_cache(
      "have_seen_event",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (key.size() >= 2) {
                  have_seen_event_cache_->invalidate(
                      {sql_as_str(key[0]), sql_as_str(key[1])});
                } else if (key.size() == 1) {
                  have_seen_event_cache_->invalidate_on_extra_index(
                      {sql_as_str(key[0]), ""});
                }
              },
          .invalidate_all = [this]() { have_seen_event_cache_->clear(); },
      });

  register_cache(
      "get_event_ordering",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (key.size() >= 2) {
                  get_event_ordering_cache_->invalidate(
                      {sql_as_str(key[0]), sql_as_str(key[1])});
                }
              },
          .invalidate_all = [this]() { get_event_ordering_cache_->clear(); },
      });

  register_cache(
      "is_partial_state_event",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty()) {
                  is_partial_state_event_cache_->invalidate(sql_as_str(key[0]));
                }
              },
          .invalidate_all = [this]() { is_partial_state_event_cache_->clear(); },
      });

  register_cache(
      "get_metadata_for_event",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (key.size() >= 2) {
                  get_metadata_for_event_cache_->invalidate(
                      {sql_as_str(key[0]), sql_as_str(key[1])});
                } else if (key.size() == 1) {
                  get_metadata_for_event_cache_->invalidate_on_extra_index(
                      {sql_as_str(key[0]), ""});
                }
              },
          .invalidate_all = [this]() { get_metadata_for_event_cache_->clear(); },
      });
}

bool EventsWorkerStore::is_mine_id(std::string_view entity_id) const noexcept {
  const auto colon_pos = entity_id.find(':');
  if (colon_pos == std::string_view::npos) {
    return false;
  }
  return entity_id.substr(colon_pos + 1) == server_name_;
}

// ============================================================================
// Потоки и репликация
// ============================================================================

std::int64_t EventsWorkerStore::get_un_partial_stated_events_token(
    std::string_view instance_name) const {
  return un_partial_stated_events_stream_id_gen_->get_current_token_for_writer(
      instance_name);
}

UnPartialStatedEventStreamResult
EventsWorkerStore::get_un_partial_stated_events_from_stream(
    const std::string& instance_name,
    std::int64_t last_id,
    std::int64_t current_id,
    std::int64_t limit) {
  if (last_id == current_id) {
    return UnPartialStatedEventStreamResult{{}, current_id, false};
  }

  return db_pool_->run_interaction(
      "get_un_partial_stated_events_from_stream",
      [&](LoggingTransaction& txn) -> UnPartialStatedEventStreamResult {
        constexpr std::string_view kSql = R"(
            SELECT stream_id, event_id, rejection_status_changed
            FROM un_partial_stated_event_stream
            WHERE ? < stream_id AND stream_id <= ? AND instance_name = ?
            ORDER BY stream_id ASC
            LIMIT ?
        )";
        txn.execute(kSql, {last_id, current_id, instance_name, limit});
        const auto rows = txn.fetchall();

        UnPartialStatedEventStreamResult res;
        res.updates.reserve(rows.size());
        for (const auto& row : rows) {
          if (row.size() < 3) {
            continue;
          }
          res.updates.push_back(UnPartialStatedEventStreamRow{
              .stream_id = sql_as_int(row[0]),
              .event_id = sql_as_str(row[1]),
              .rejection_status_changed = sql_as_bool(row[2]),
          });
        }

        res.limited = false;
        res.upto_token = current_id;
        if (static_cast<std::int64_t>(res.updates.size()) >= limit &&
            !res.updates.empty()) {
          res.upto_token = res.updates.back().stream_id;
          res.limited = true;
        }
        return res;
      });
}

void EventsWorkerStore::process_replication_rows(
    std::string_view stream_name,
    std::string_view instance_name,
    std::int64_t token,
    const std::vector<ReplicationRow>& rows) {
  if (stream_name == ReplicationStreamNames::UN_PARTIAL_STATED_EVENTS) {
    for (const auto& row : rows) {
      std::string event_id;
      bool rejection_status_changed = false;
      if (!row.values.empty()) {
        event_id = sql_as_str(row.values[0]);
        if (row.values.size() >= 2) {
          rejection_status_changed = sql_as_bool(row.values[1]);
        }
      } else if (row.data.is_object()) {
        if (row.data.contains("event_id") && row.data["event_id"].is_string()) {
          event_id = row.data["event_id"].get<std::string>();
        }
        if (row.data.contains("rejection_status_changed") &&
            row.data["rejection_status_changed"].is_boolean()) {
          rejection_status_changed =
              row.data["rejection_status_changed"].get<bool>();
        }
      }

      if (!event_id.empty()) {
        is_partial_state_event_cache_->invalidate(event_id);
        if (rejection_status_changed) {
          // Если событие изменило статус отклонения при снятии partial state,
          // сбрасываем локальный кэш события.
          _invalidate_local_get_event_cache(event_id);
        }
      }
    }
  } else if (stream_name == ReplicationStreamNames::STICKY_EVENTS) {
    for (const auto& row : rows) {
      std::string event_id;
      if (!row.values.empty()) {
        event_id = sql_as_str(row.values[0]);
      } else if (row.data.is_object() && row.data.contains("event_id") &&
                 row.data["event_id"].is_string()) {
        event_id = row.data["event_id"].get<std::string>();
      }

      if (!event_id.empty()) {
        // Изменение статуса soft-failure sticky-события хранится в internal_metadata.
        _invalidate_local_get_event_cache(event_id);
      }
    }
  }

  SQLBaseStore::process_replication_rows(stream_name, instance_name, token, rows);
}

void EventsWorkerStore::process_replication_position(
    std::string_view stream_name,
    std::string_view instance_name,
    std::int64_t token) {
  if (stream_name == ReplicationStreamNames::EVENTS) {
    stream_id_gen_->advance(instance_name, token);
  } else if (stream_name == ReplicationStreamNames::BACKFILL) {
    backfill_id_gen_->advance(instance_name, -token);
  } else if (stream_name == ReplicationStreamNames::UN_PARTIAL_STATED_EVENTS) {
    un_partial_stated_events_stream_id_gen_->advance(instance_name, token);
  }
  SQLBaseStore::process_replication_position(stream_name, instance_name, token);
}

// ============================================================================
// Чтение, редакция и кэширование событий
// ============================================================================

bool EventsWorkerStore::have_censored_event(const std::string& event_id) {
  const auto censored_redactions = db_pool_->simple_select_onecol(
      "redactions",
      SqlKeyValues{{"redacts", event_id}},
      "have_censored",
      "get_have_censored");
  for (const auto& val : censored_redactions) {
    if (sql_as_bool(val, false)) {
      return true;
    }
  }
  return false;
}

pcp::events::EventPtr EventsWorkerStore::get_event(
    const std::string& event_id,
    EventRedactBehaviour redact_behaviour,
    bool get_prev_content,
    bool allow_rejected,
    bool allow_none,
    const std::optional<std::string>& check_room_id) {
  const auto events = get_events_as_list(
      {event_id}, redact_behaviour, get_prev_content, allow_rejected);

  pcp::events::EventPtr event = events.empty() ? nullptr : events.front();
  if (event != nullptr && check_room_id.has_value()) {
    if (event->room_id() != *check_room_id) {
      event = nullptr;
    }
  }

  if (event == nullptr && !allow_none) {
    throw pcp::api::NotFoundError("Could not find event " + event_id);
  }

  return event;
}

std::unordered_map<std::string, pcp::events::EventPtr>
EventsWorkerStore::get_events(
    const std::vector<std::string>& event_ids,
    EventRedactBehaviour redact_behaviour,
    bool get_prev_content,
    bool allow_rejected,
    const std::optional<std::string>& check_room_id) {
  pcp::logging::Scope span;
  if (pcp::logging::is_tracing_enabled()) {
    span = pcp::logging::start_active_span("get_events");
    pcp::logging::set_tag(
        std::string(pcp::logging::SynapseTags::FUNC_ARG_PREFIX) +
            "event_ids.length",
        std::to_string(event_ids.size()));
  }

  const auto events = get_events_as_list(event_ids,
                                         redact_behaviour,
                                         get_prev_content,
                                         allow_rejected,
                                         check_room_id);
  std::unordered_map<std::string, pcp::events::EventPtr> out;
  out.reserve(events.size());
  for (const auto& ev : events) {
    if (ev != nullptr) {
      out.emplace(ev->event_id(), ev);
    }
  }
  return out;
}

std::vector<pcp::events::EventPtr> EventsWorkerStore::get_events_as_list(
    const std::vector<std::string>& event_ids,
    EventRedactBehaviour redact_behaviour,
    bool get_prev_content,
    bool allow_rejected,
    const std::optional<std::string>& check_room_id) {
  pcp::logging::Scope span;
  if (pcp::logging::is_tracing_enabled()) {
    span = pcp::logging::start_active_span("get_events_as_list");
    pcp::logging::set_tag(
        std::string(pcp::logging::SynapseTags::FUNC_ARG_PREFIX) +
            "event_ids.length",
        std::to_string(event_ids.size()));
  }

  if (event_ids.empty()) {
    return {};
  }

  // Дедуплицируем список event_ids перед обращением к кэшу/БД.
  std::vector<std::string> unique_ids;
  unique_ids.reserve(event_ids.size());
  {
    std::unordered_set<std::string_view> seen;
    seen.reserve(event_ids.size());
    for (const auto& id : event_ids) {
      if (seen.insert(id).second) {
        unique_ids.push_back(id);
      }
    }
  }

  const auto event_entry_map =
      get_unredacted_events_from_cache_or_db(unique_ids, allow_rejected);

  auto log = events_worker_logger();
  std::vector<pcp::events::EventPtr> events;
  events.reserve(event_ids.size());

  for (const auto& event_id : event_ids) {
    const auto it = event_entry_map.find(event_id);
    if (it == event_entry_map.end() || it->second.event == nullptr) {
      continue;
    }

    const EventCacheEntry& entry = it->second;
    if (check_room_id.has_value() && entry.event->room_id() != *check_room_id) {
      continue;
    }

    if (!allow_rejected && entry.event->rejected_reason().has_value()) {
      throw std::logic_error(
          "rejected event returned from _get_events_from_cache_or_db despite "
          "allow_rejected=False");
    }

    // Повторная проверка авторизации события редакции (m.room.redaction),
    // если исходное событие могло отсутствовать при первичном получении.
    if (!allow_rejected && entry.event->type() == pcp::api::EventTypes::Redaction) {
      const auto redacts_opt = entry.event->redacts();
      if (!redacts_opt.has_value()) {
        // У отредактированной и цензурированной редакции отсутствует ключ redacts.
        log->debugf(
            "Withholding redaction event %s as we don't have redacts key",
            event_id.c_str());
        continue;
      }

      const std::string& redacted_event_id = *redacts_opt;
      const auto orig_map =
          get_unredacted_events_from_cache_or_db({redacted_event_id}, false);
      const auto orig_it = orig_map.find(redacted_event_id);
      if (orig_it == orig_map.end() || orig_it->second.event == nullptr) {
        // Исходное событие ещё не получено или отклонено: временно скрываем редакцию.
        log->debugf(
            "Withholding redaction event %s since we don't (yet) have the "
            "original %s",
            event_id.c_str(),
            redacted_event_id.c_str());
        continue;
      }

      const pcp::events::EventPtr& original_event = orig_it->second.event;
      if (original_event->type() == pcp::api::EventTypes::Create) {
        // Никогда не отдаём клиентам редакции события m.room.create.
        log->infof("Withholding redaction %s of create event %s",
                   event_id.c_str(),
                   redacted_event_id.c_str());
        continue;
      }

      if (original_event->room_id() != entry.event->room_id()) {
        log->infof("Withholding redaction %s of event %s from a different room",
                   event_id.c_str(),
                   redacted_event_id.c_str());
        continue;
      }

      if (entry.event->internal_metadata().need_to_check_redaction()) {
        const std::string original_domain =
            pcp::types::get_domain_from_id(original_event->sender());
        const std::string redaction_domain =
            pcp::types::get_domain_from_id(entry.event->sender());
        if (original_domain != redaction_domain) {
          log->infof(
              "Withholding redaction %s whose sender domain %s doesn't "
              "match that of redacted event %s %s",
              event_id.c_str(),
              redaction_domain.c_str(),
              redacted_event_id.c_str(),
              original_domain.c_str());
          continue;
        }

        // Кэшируем результат успешной проверки, чтобы не повторять её.
        entry.event->internal_metadata().set_recheck_redaction(false);
      }
    }

    pcp::events::EventPtr event = entry.event;

    if (entry.redacted_event != nullptr) {
      switch (redact_behaviour) {
        case EventRedactBehaviour::block:
          continue;
        case EventRedactBehaviour::redact:
          event = entry.redacted_event;
          break;
        case EventRedactBehaviour::as_is:
          break;
        default:
          throw std::invalid_argument("Unknown EventRedactBehaviour");
      }
    }

    events.push_back(event);

    if (get_prev_content) {
      const auto replaces_state = event->unsigned_data().replaces_state();
      const bool has_prev = event->unsigned_data().contains(
                                pcp::events::unsigned_field::PREV_CONTENT) &&
                            event->unsigned_data().contains(
                                pcp::events::unsigned_field::PREV_SENDER);
      if (replaces_state.has_value() && !has_prev) {
        const auto prev = get_event(*replaces_state,
                                    EventRedactBehaviour::redact,
                                    /*get_prev_content=*/false,
                                    /*allow_rejected=*/false,
                                    /*allow_none=*/true);
        if (prev != nullptr) {
          event->unsigned_data().set_prev_content(std::optional<pcp::Json>(prev->content()));
          event->unsigned_data().set_prev_sender(prev->sender());
        }
      }
    }
  }

  return events;
}

std::optional<pcp::Json> EventsWorkerStore::get_event_json(
    const std::string& event_id, bool allow_none) {
  const auto val = db_pool_->simple_select_one_onecol(
      "event_json",
      SqlKeyValues{{"event_id", event_id}},
      "json",
      /*allow_none=*/true,
      "get_event_json");
  if (!val.has_value() || sql_is_null(*val)) {
    if (!allow_none) {
      throw pcp::api::NotFoundError("Could not find event json for " + event_id);
    }
    return std::nullopt;
  }
  return db_to_json(*val);
}

std::unordered_map<std::string, EventCacheEntry>
EventsWorkerStore::get_unredacted_events_from_cache_or_db(
    const std::vector<std::string>& event_ids, bool allow_rejected) {
  pcp::logging::Scope span;
  if (pcp::logging::is_tracing_enabled()) {
    span = pcp::logging::start_active_span(
        "get_unredacted_events_from_cache_or_db");
    pcp::logging::set_tag(
        std::string(pcp::logging::SynapseTags::FUNC_ARG_PREFIX) +
            "event_ids.length",
        std::to_string(event_ids.size()));
  }

  // Быстрый путь: сначала ищем события в локальном кэше в памяти.
  auto event_entry_map = _get_events_from_local_cache(event_ids);

  std::vector<std::string> missing_event_ids;
  std::unordered_set<std::string> already_fetching_ids;
  std::vector<std::shared_ptr<InFlightEventFetch>> already_fetching_handles;

  std::shared_ptr<
      std::promise<std::unordered_map<std::string, EventCacheEntry>>>
      fetch_promise;

  // Под единым мьютексом отделяем события, которые уже загружаются другим потоком,
  // и регистрируем нашу загрузку для всех оставшихся отсутствующих event_id.
  {
    std::lock_guard<std::mutex> lock(current_fetches_mutex_);
    std::unordered_set<const InFlightEventFetch*> seen_fetches;
    std::unordered_set<std::string_view> seen_missing;

    for (const auto& eid : event_ids) {
      if (event_entry_map.contains(eid) || !seen_missing.insert(eid).second) {
        continue;
      }
      const auto it = current_event_fetches_.find(eid);
      if (it != current_event_fetches_.end()) {
        already_fetching_ids.insert(eid);
        if (seen_fetches.insert(it->second.get()).second) {
          already_fetching_handles.push_back(it->second);
        }
      } else {
        missing_event_ids.push_back(eid);
      }
    }

    if (!missing_event_ids.empty()) {
      fetch_promise = std::make_shared<
          std::promise<std::unordered_map<std::string, EventCacheEntry>>>();
      auto handle = std::make_shared<InFlightEventFetch>(
          InFlightEventFetch{fetch_promise->get_future().share()});
      for (const auto& eid : missing_event_ids) {
        current_event_fetches_.emplace(eid, handle);
      }
    }
  }

  if (!missing_event_ids.empty()) {
    if (auto ctx = pcp::logging::current_context()) {
      ctx->record_event_fetch(static_cast<std::int64_t>(missing_event_ids.size()));
    }

    // RAII-очистка записей в current_event_fetches_ при любом выходе.
    struct InFlightCleanupGuard {
      EventsWorkerStore* self = nullptr;
      const std::vector<std::string>* ids = nullptr;
      ~InFlightCleanupGuard() noexcept {
        if (self != nullptr && ids != nullptr) {
          std::lock_guard<std::mutex> lock(self->current_fetches_mutex_);
          for (const auto& id : *ids) {
            self->current_event_fetches_.erase(id);
          }
        }
      }
    } cleanup_guard{this, &missing_event_ids};

    try {
      auto missing_events = _get_events_from_external_cache(missing_event_ids);

      std::vector<std::string> db_ids;
      db_ids.reserve(missing_event_ids.size());
      for (const auto& eid : missing_event_ids) {
        if (!missing_events.contains(eid)) {
          db_ids.push_back(eid);
        }
      }

      if (!db_ids.empty()) {
        auto db_missing_events = _get_events_from_db(db_ids);
        for (auto& [eid, entry] : db_missing_events) {
          missing_events.insert_or_assign(eid, std::move(entry));
        }
      }

      fetch_promise->set_value(missing_events);
      for (auto& [eid, entry] : missing_events) {
        event_entry_map.insert_or_assign(eid, std::move(entry));
      }
    } catch (...) {
      fetch_promise->set_exception(std::current_exception());
      throw;
    }
  }

  if (!already_fetching_handles.empty()) {
    for (const auto& handle : already_fetching_handles) {
      const auto& res = handle->future.get();
      for (const auto& [eid, entry] : res) {
        if (already_fetching_ids.contains(eid)) {
          event_entry_map.insert_or_assign(eid, entry);
        }
      }
    }
  }

  if (!allow_rejected) {
    for (auto it = event_entry_map.begin(); it != event_entry_map.end();) {
      if (it->second.event == nullptr ||
          it->second.event->rejected_reason().has_value()) {
        it = event_entry_map.erase(it);
      } else {
        ++it;
      }
    }
  }

  return event_entry_map;
}

std::optional<std::string> EventsWorkerStore::get_redaction_censor(
    const std::string& event_id) {
  const auto entries =
      get_unredacted_events_from_cache_or_db({event_id}, /*allow_rejected=*/true);
  const auto it = entries.find(event_id);
  if (it == entries.end() || it->second.redacted_event == nullptr) {
    return std::nullopt;
  }
  return it->second.redacted_event->internal_metadata().redacted_by();
}

std::optional<std::string> EventsWorkerStore::get_redaction_censor(
    const pcp::events::EventBase& original_ev,
    const std::vector<std::string>& unconfirmed_redactions,
    const std::vector<std::string>& confirmed_redactions,
    const std::unordered_map<std::string, pcp::events::EventPtr>& event_map) {
  if (original_ev.type() == pcp::api::EventTypes::Create) {
    // Редакции событий m.room.create игнорируются.
    return std::nullopt;
  }

  if (!confirmed_redactions.empty()) {
    return confirmed_redactions.front();
  }

  auto log = events_worker_logger();
  for (const auto& redaction_id : unconfirmed_redactions) {
    const auto it = event_map.find(redaction_id);
    if (it == event_map.end() || it->second == nullptr ||
        it->second->rejected_reason().has_value()) {
      log->debugf("%s was redacted by %s but redaction not found/authed",
                  original_ev.event_id().c_str(),
                  redaction_id.c_str());
      continue;
    }

    const pcp::events::EventPtr& redaction_event = it->second;
    if (redaction_event->room_id() != original_ev.room_id()) {
      log->debugf(
          "%s was redacted by %s but redaction was in a different room!",
          original_ev.event_id().c_str(),
          redaction_id.c_str());
      continue;
    }

    if (redaction_event->internal_metadata().need_to_check_redaction()) {
      const std::string expected_domain =
          pcp::types::get_domain_from_id(original_ev.sender());
      if (pcp::types::get_domain_from_id(redaction_event->sender()) ==
          expected_domain) {
        redaction_event->internal_metadata().set_recheck_redaction(false);
      } else {
        log->debugf("%s was redacted by %s but the senders don't match",
                    original_ev.event_id().c_str(),
                    redaction_id.c_str());
        continue;
      }
    }

    return redaction_id;
  }

  return std::nullopt;
}

// ============================================================================
// Управление и инвалидация кэшей
// ============================================================================

void EventsWorkerStore::invalidate_get_event_cache_after_txn(
    LoggingTransaction& txn, const std::string& event_id) {
  auto alive = alive_flag_;
  txn.async_call_after([this, alive, event_id]() {
    if (alive->load(std::memory_order_acquire)) {
      this->_invalidate_async_get_event_cache(event_id);
    }
  });
  txn.call_after([this, alive, event_id]() {
    if (alive->load(std::memory_order_acquire)) {
      this->_invalidate_local_get_event_cache(event_id);
    }
  });
}

void EventsWorkerStore::invalidate_get_event_cache_room_after_txn(
    LoggingTransaction& txn, const std::string& room_id) {
  auto alive = alive_flag_;
  txn.async_call_after([this, alive, room_id]() {
    if (alive->load(std::memory_order_acquire)) {
      this->_invalidate_async_get_event_cache_room_id(room_id);
    }
  });
  txn.call_after([this, alive, room_id]() {
    if (alive->load(std::memory_order_acquire)) {
      this->_invalidate_local_get_event_cache_room_id(room_id);
    }
  });
}

void EventsWorkerStore::_invalidate_async_get_event_cache(
    const std::string& event_id) {
  get_event_cache_->invalidate(event_id);
}

void EventsWorkerStore::_invalidate_local_get_event_cache(
    const std::string& event_id) {
  get_event_cache_->invalidate_local(event_id);
  {
    std::lock_guard<std::mutex> lock(event_ref_mutex_);
    event_ref_.erase(event_id);
  }
  {
    std::lock_guard<std::mutex> lock(current_fetches_mutex_);
    current_event_fetches_.erase(event_id);
  }
}

void EventsWorkerStore::_invalidate_local_get_event_cache_room_id(
    const std::string& room_id) {
  get_event_cache_->invalidate_on_extra_index_local(room_id);
  {
    std::lock_guard<std::mutex> lock(event_ref_mutex_);
    event_ref_.clear();
  }
  {
    std::lock_guard<std::mutex> lock(current_fetches_mutex_);
    current_event_fetches_.clear();
  }
}

void EventsWorkerStore::_invalidate_async_get_event_cache_room_id(
    const std::string& room_id) {
  if (hooks_.external_cache_invalidate_room) {
    hooks_.external_cache_invalidate_room(room_id);
  }
}

void EventsWorkerStore::cache_persisted_event(
    const std::string& event_id,
    const pcp::events::EventPtr& event,
    const pcp::events::EventPtr& redacted_event,
    bool update_external_cache) {
  EventCacheEntry entry(event, redacted_event);
  if (update_external_cache) {
    get_event_cache_->set(event_id, entry);
  } else {
    get_event_cache_->set_local(event_id, entry);
  }
  if (redacted_event == nullptr && event != nullptr) {
    std::lock_guard<std::mutex> lock(event_ref_mutex_);
    event_ref_[event_id] = event;
  }
}

std::optional<EventCacheEntry>
EventsWorkerStore::get_event_from_local_cache_only(const std::string& event_id,
                                                   bool update_metrics) {
  return get_event_cache_->get_local(event_id, update_metrics);
}

void EventsWorkerStore::invalidate_cache_and_stream_txn(
    LoggingTransaction& txn,
    const std::string& cache_name,
    const std::optional<CacheKey>& key) {
  auto alive = alive_flag_;
  txn.call_after([this, alive, cache_name, key]() {
    if (!alive->load(std::memory_order_acquire)) {
      return;
    }
    static_cast<void>(attempt_to_invalidate_cache(cache_name, key));
    stream_cache_invalidation(cache_name, key);
    if (hooks_.send_invalidation_to_replication) {
      hooks_.send_invalidation_to_replication(cache_name, key);
    }
  });
}

void EventsWorkerStore::invalidate_state_caches_and_stream_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const std::vector<std::string>& members_changed) {
  auto alive = alive_flag_;
  txn.call_after([this, alive, room_id, members_changed]() {
    if (!alive->load(std::memory_order_acquire)) {
      return;
    }
    invalidate_state_caches(room_id, members_changed);
  });
}

void EventsWorkerStore::invalidate_state_caches_all_and_stream_txn(
    LoggingTransaction& txn, const std::string& room_id) {
  auto alive = alive_flag_;
  txn.call_after([this, alive, room_id]() {
    if (!alive->load(std::memory_order_acquire)) {
      return;
    }
    invalidate_state_caches_all(room_id);
  });
}

void EventsWorkerStore::invalidate_caches_for_event_txn(
    LoggingTransaction& txn,
    std::int64_t stream_ordering,
    const std::string& event_id,
    const std::string& room_id,
    const std::string& event_type,
    const std::optional<std::string>& state_key,
    const std::optional<std::string>& redacts,
    const std::optional<std::string>& relates_to,
    bool backfilled,
    const std::optional<std::string>& membership) {
  auto alive = alive_flag_;
  txn.call_after([this, alive, stream_ordering, event_id, room_id, event_type,
                  state_key, redacts, relates_to, backfilled]() {
    if (!alive->load(std::memory_order_acquire)) {
      return;
    }
    have_seen_event_cache_->invalidate({room_id, event_id});
    get_event_ordering_cache_->invalidate({event_id, room_id});
    get_metadata_for_event_cache_->invalidate({room_id, event_id});
    is_partial_state_event_cache_->invalidate(event_id);

    if (!backfilled && stream_ordering > 0) {
      events_stream_cache_->entity_has_changed(room_id, stream_ordering);
    }

    if (event_type == pcp::api::EventTypes::Member && state_key.has_value()) {
      if (!backfilled && stream_ordering > 0) {
        membership_stream_cache_->entity_has_changed(*state_key,
                                                     stream_ordering);
      }
      static_cast<void>(attempt_to_invalidate_cache(
          "get_users_in_room", CacheKey{room_id}));
      static_cast<void>(attempt_to_invalidate_cache(
          "get_rooms_for_user", CacheKey{*state_key}));
    }

    if (redacts.has_value()) {
      _invalidate_local_get_event_cache(*redacts);
    }

    if (relates_to.has_value()) {
      static_cast<void>(attempt_to_invalidate_cache(
          "get_relations_for_event", CacheKey{*relates_to}));
      static_cast<void>(attempt_to_invalidate_cache(
          "get_applicable_edit", CacheKey{*relates_to}));
      static_cast<void>(attempt_to_invalidate_cache(
          "get_thread_summary", CacheKey{*relates_to}));
    }

    if (state_key.has_value() && !backfilled && stream_ordering > 0) {
      curr_state_delta_stream_cache_->entity_has_changed(room_id,
                                                         stream_ordering);
    }
  });
}

// ============================================================================
// Внутренние методы работы с кэшами и пакетной выборки из БД
// ============================================================================

std::unordered_map<std::string, EventCacheEntry>
EventsWorkerStore::_get_events_from_cache(
    const std::vector<std::string>& events, bool update_metrics) {
  auto event_map = _get_events_from_local_cache(events, update_metrics);

  std::vector<std::string> missing_ids;
  missing_ids.reserve(events.size());
  for (const auto& eid : events) {
    if (!event_map.contains(eid)) {
      missing_ids.push_back(eid);
    }
  }

  if (!missing_ids.empty()) {
    auto external_map =
        _get_events_from_external_cache(missing_ids, update_metrics);
    for (auto& [eid, entry] : external_map) {
      event_map.insert_or_assign(eid, std::move(entry));
    }
  }

  return event_map;
}

std::unordered_map<std::string, EventCacheEntry>
EventsWorkerStore::_get_events_from_external_cache(
    const std::vector<std::string>& events, bool update_metrics) {
  pcp::logging::Scope span;
  if (pcp::logging::is_tracing_enabled()) {
    span = pcp::logging::start_active_span("_get_events_from_external_cache");
    pcp::logging::set_tag(
        std::string(pcp::logging::SynapseTags::FUNC_ARG_PREFIX) +
            "events.length",
        std::to_string(events.size()));
  }

  std::unordered_map<std::string, EventCacheEntry> event_map;
  if (!hooks_.external_cache_get) {
    return event_map;
  }

  for (const auto& event_id : events) {
    auto ret = get_event_cache_->get_external(event_id, update_metrics);
    if (ret.has_value()) {
      event_map.emplace(event_id, std::move(*ret));
    }
  }
  return event_map;
}

std::unordered_map<std::string, EventCacheEntry>
EventsWorkerStore::_get_events_from_local_cache(
    const std::vector<std::string>& events, bool update_metrics) {
  std::unordered_map<std::string, EventCacheEntry> event_map;
  event_map.reserve(events.size());

  for (const auto& event_id : events) {
    auto ret = get_event_cache_->get_local(event_id, update_metrics);
    if (ret.has_value()) {
      event_map.emplace(event_id, std::move(*ret));
      continue;
    }

    // Проверяем слабые ссылки на уже загруженные в память неотредактированные события.
    pcp::events::EventPtr alive_ev;
    {
      std::lock_guard<std::mutex> lock(event_ref_mutex_);
      const auto ref_it = event_ref_.find(event_id);
      if (ref_it != event_ref_.end()) {
        alive_ev = ref_it->second.lock();
        if (alive_ev == nullptr) {
          event_ref_.erase(ref_it);
        }
      }
    }

    if (alive_ev != nullptr) {
      EventCacheEntry cache_entry(std::move(alive_ev), nullptr);
      event_map.emplace(event_id, cache_entry);
      get_event_cache_->set_local(event_id, std::move(cache_entry));
    }
  }

  return event_map;
}

std::vector<pcp::Json>
EventsWorkerStore::get_stripped_room_state_from_event_context(
    const pcp::events::EventBase& event,
    const pcp::events::EventContext& context) {
  const auto selected_state_ids =
      get_stripped_room_state_ids_from_event_context(event, context);
  const auto state_to_include = get_events(selected_state_ids);

  std::vector<pcp::Json> stripped;
  stripped.reserve(state_to_include.size());
  for (const auto& [eid, ev] : state_to_include) {
    if (ev != nullptr) {
      stripped.push_back(pcp::events::strip_event(*ev));
    }
  }
  return stripped;
}

std::vector<std::string>
EventsWorkerStore::get_stripped_room_state_ids_from_event_context(
    const pcp::events::EventBase& event,
    const pcp::events::EventContext& context) {
  pcp::types::StateFilter state_filter = room_prejoin_state_types_;

  // MSC4319: для invite-событий добавляем m.room.member пригласившего пользователя,
  // чтобы приглашённый клиент мог отобразить его профиль.
  const bool is_invite_event =
      event.type() == pcp::api::EventTypes::Member &&
      event.membership() == pcp::api::Membership::INVITE;
  if (is_invite_event) {
    auto types = room_prejoin_state_types_.to_types();
    types.emplace_back(std::string(pcp::api::EventTypes::Member),
                       event.sender());
    state_filter = pcp::types::StateFilter::from_types(types);
  }

  auto selected_state_ids = context.get_current_state_ids(state_filter);

  // Дополнительно фильтруем: get_current_state_ids может включать события
  // из state_delta_due_to_event, не проходящие фильтр.
  selected_state_ids = state_filter.filter_state(selected_state_ids);

  std::vector<std::string> result;
  result.reserve(selected_state_ids.size());
  for (const auto& [state_key, ev_id] : selected_state_ids) {
    result.push_back(ev_id);
  }
  return result;
}

void EventsWorkerStore::_maybe_start_fetch_thread() {
  bool should_start = false;
  {
    std::lock_guard<std::mutex> lock(event_fetch_mutex_);
    if (!stopping_fetch_threads_ && !event_fetch_list_.empty() &&
        event_fetch_ongoing_ < EVENT_QUEUE_THREADS) {
      ++event_fetch_ongoing_;
      event_fetch_ongoing_gauge()
          .labels(pcp::metrics::LabelValues{server_name_})
          .set(static_cast<double>(event_fetch_ongoing_));
      should_start = true;
    }
  }

  if (should_start) {
    std::lock_guard<std::mutex> tlock(fetch_threads_mutex_);
    fetch_threads_.emplace_back([this]() { this->_fetch_thread(); });
  }
}

void EventsWorkerStore::_fetch_thread() {
  std::exception_ptr exc = nullptr;
  try {
    db_pool_->run_with_connection(
        [this](LoggingDatabaseConnection& conn) { this->_fetch_loop(conn); });
  } catch (...) {
    exc = std::current_exception();
  }

  bool should_restart = false;
  std::vector<std::shared_ptr<FetchRequest>> event_fetches_to_fail;
  {
    std::lock_guard<std::mutex> lock(event_fetch_mutex_);
    if (event_fetch_ongoing_ > 0) {
      --event_fetch_ongoing_;
    }
    event_fetch_ongoing_gauge()
        .labels(pcp::metrics::LabelValues{server_name_})
        .set(static_cast<double>(event_fetch_ongoing_));

    if (!event_fetch_list_.empty()) {
      if (exc == nullptr && !stopping_fetch_threads_) {
        should_restart = true;
      } else if (exc != nullptr && event_fetch_ongoing_ == 0) {
        event_fetches_to_fail.swap(event_fetch_list_);
      }
    }
  }

  if (should_restart) {
    _maybe_start_fetch_thread();
  }

  if (!event_fetches_to_fail.empty() && exc != nullptr) {
    for (auto& req : event_fetches_to_fail) {
      req->promise.set_exception(exc);
    }
  }
}

void EventsWorkerStore::_fetch_loop(LoggingDatabaseConnection& conn) {
  std::size_t idle_iterations = 0;
  while (true) {
    std::vector<std::shared_ptr<FetchRequest>> batch;
    {
      std::unique_lock<std::mutex> lock(event_fetch_mutex_);
      batch.swap(event_fetch_list_);

      if (batch.empty()) {
        const bool single_threaded = database_engine_->single_threaded();
        if (stopping_fetch_threads_ ||
            !use_dedicated_db_threads_for_event_fetching() ||
            single_threaded || idle_iterations > EVENT_QUEUE_ITERATIONS) {
          return;
        }
        event_fetch_cv_.wait_for(
            lock,
            std::chrono::duration<double>(EVENT_QUEUE_TIMEOUT_S),
            [this]() {
              return stopping_fetch_threads_ || !event_fetch_list_.empty();
            });
        ++idle_iterations;
        continue;
      }
      idle_iterations = 0;
    }

    _fetch_event_list(conn, batch);
  }
}

void EventsWorkerStore::_fetch_event_list(
    LoggingDatabaseConnection& conn,
    std::vector<std::shared_ptr<FetchRequest>>& event_list) {
  try {
    std::vector<std::string> events_to_fetch;
    std::unordered_set<std::string_view> dedup;
    for (const auto& req : event_list) {
      for (const auto& eid : req->event_ids) {
        if (dedup.insert(eid).second) {
          events_to_fetch.push_back(eid);
        }
      }
    }

    TxnCallbackList after_cbs;
    TxnCallbackList async_after_cbs;
    TxnCallbackList exc_cbs;

    auto row_dict = db_pool_->new_transaction(
        conn,
        "do_fetch",
        after_cbs,
        async_after_cbs,
        exc_cbs,
        [this, &events_to_fetch](LoggingTransaction& txn) {
          return this->_fetch_event_rows(txn, events_to_fetch);
        });

    for (auto& req : event_list) {
      req->promise.set_value(row_dict);
    }
  } catch (...) {
    events_worker_logger()->exception("do_fetch");
    auto eptr = std::current_exception();
    for (auto& req : event_list) {
      req->promise.set_exception(eptr);
    }
  }
}

std::unordered_map<std::string, EventRow> EventsWorkerStore::_enqueue_events(
    const std::vector<std::string>& events) {
  if (events.empty()) {
    return {};
  }

  auto log = events_worker_logger();

  // На однопоточных движках (SQLite) или при отключённых выделенных потоках
  // выполняем выборку напрямую в транзакции без создания фонового потока.
  if (database_engine_->single_threaded() ||
      !use_dedicated_db_threads_for_event_fetching()) {
    log->debugf("Loading %zu events synchronously", events.size());
    auto row_map = db_pool_->run_interaction(
        "do_fetch", [this, &events](LoggingTransaction& txn) {
          return this->_fetch_event_rows(txn, events);
        });
    log->debugf("Loaded %zu events (%zu rows)", events.size(), row_map.size());
    return row_map;
  }

  auto req = std::make_shared<FetchRequest>();
  req->event_ids = events;
  auto fut = req->promise.get_future();

  {
    std::lock_guard<std::mutex> lock(event_fetch_mutex_);
    event_fetch_list_.push_back(req);
    event_fetch_cv_.notify_one();
  }

  _maybe_start_fetch_thread();

  log->debugf("Loading %zu events", events.size());
  auto row_map = fut.get();
  log->debugf("Loaded %zu events (%zu rows)", events.size(), row_map.size());
  return row_map;
}

std::unordered_map<std::string, EventRow> EventsWorkerStore::_fetch_event_rows(
    LoggingTransaction& txn, const std::vector<std::string>& event_ids) {
  std::unordered_map<std::string, EventRow> event_dict;
  if (event_ids.empty()) {
    return event_dict;
  }

  for (const auto& evs : pcp::util::batch_iter(event_ids, 200)) {
    constexpr std::string_view kSqlPrefix = R"(
        SELECT
          e.event_id,
          e.stream_ordering,
          e.received_ts,
          e.instance_name,
          ej.internal_metadata,
          ej.json,
          ej.format_version,
          r.room_version,
          rej.reason,
          e.outlier
        FROM events AS e
          JOIN event_json AS ej USING (event_id)
          LEFT JOIN rooms r ON r.room_id = e.room_id
          LEFT JOIN rejections as rej USING (event_id)
        WHERE )";

    auto [clause, args] =
        make_in_list_sql_clause(txn.database_engine(), "e.event_id", evs);
    txn.execute(std::string(kSqlPrefix) + clause, args);

    for (const auto& row : txn.fetchall()) {
      if (row.size() < 10) {
        continue;
      }
      EventRow ev_row;
      ev_row.event_id = sql_as_str(row[0]);
      ev_row.stream_ordering = sql_as_int(row[1], 0);
      ev_row.received_ts = sql_as_opt_int(row[2]);
      auto inst = sql_as_opt_str(row[3]);
      ev_row.instance_name =
          (inst.has_value() && !inst->empty()) ? std::move(*inst) : "master";
      ev_row.internal_metadata = sql_as_str(row[4], "{}");
      ev_row.json = sql_as_str(row[5], "{}");
      if (const auto fv = sql_as_opt_int(row[6]); fv.has_value()) {
        ev_row.format_version = static_cast<std::int32_t>(*fv);
      }
      ev_row.room_version_id = sql_as_opt_str(row[7]);
      ev_row.rejected_reason = sql_as_opt_str(row[8]);
      ev_row.outlier = sql_as_bool(row[9], false);
      event_dict.insert_or_assign(ev_row.event_id, std::move(ev_row));
    }

    // Проверка редакций в таблице redactions.
    {
      auto [red_clause, red_args] =
          make_in_list_sql_clause(txn.database_engine(), "redacts", evs);
      txn.execute("SELECT event_id, redacts, recheck FROM redactions WHERE " +
                      red_clause,
                  red_args);
      for (const auto& row : txn.fetchall()) {
        if (row.size() < 3) {
          continue;
        }
        const std::string redacter = sql_as_str(row[0]);
        const std::string redacted = sql_as_str(row[1]);
        const bool recheck = sql_as_bool(row[2], false);

        auto it = event_dict.find(redacted);
        if (it != event_dict.end()) {
          if (recheck) {
            it->second.unconfirmed_redactions.push_back(redacter);
          } else {
            it->second.confirmed_redactions.push_back(redacter);
          }
        }
      }
    }

    // Проверка редакций по MSC4293 (room_ban_redactions).
    struct ParsedEventRoomSender {
      EventRow* row = nullptr;
      std::string room_id;
      std::string sender;
    };
    std::vector<ParsedEventRoomSender> batch_events;
    std::set<std::pair<std::string, std::string>> to_check_set;

    for (const auto& eid : evs) {
      auto it = event_dict.find(eid);
      if (it == event_dict.end()) {
        continue;
      }
      try {
        const auto ev_json = pcp::util::decode_json(it->second.json);
        std::string room_id;
        std::string user_id;
        if (ev_json.is_object()) {
          if (auto rit = ev_json.find("room_id");
              rit != ev_json.end() && rit->is_string()) {
            room_id = rit->get<std::string>();
          }
          if (auto sit = ev_json.find("sender");
              sit != ev_json.end() && sit->is_string()) {
            user_id = sit->get<std::string>();
          }
        }
        batch_events.push_back(
            ParsedEventRoomSender{&it->second, room_id, user_id});
        if (!room_id.empty() && !user_id.empty()) {
          to_check_set.emplace(std::move(room_id), std::move(user_id));
        }
      } catch (const std::exception& exc) {
        throw InvalidEventError("Invalid event " + eid + ": " + exc.what());
      }
    }

    if (!to_check_set.empty()) {
      std::vector<SqlRow> tuples;
      tuples.reserve(to_check_set.size());
      for (const auto& [rid, uid] : to_check_set) {
        tuples.push_back(SqlRow{rid, uid});
      }

      auto [in_list_clause, room_redaction_args] =
          make_tuple_in_list_sql_clause(
              *database_engine_, {"room_id", "user_id"}, tuples);
      txn.execute(
          "SELECT room_id, user_id, redacting_event_id, redact_end_ordering "
          "FROM room_ban_redactions WHERE " +
              in_list_clause,
          room_redaction_args);

      for (const auto& rrow : txn.fetchall()) {
        if (rrow.size() < 4) {
          continue;
        }
        const std::string returned_room_id = sql_as_str(rrow[0]);
        const std::string returned_user_id = sql_as_str(rrow[1]);
        const std::string redacting_event_id = sql_as_str(rrow[2]);
        const std::optional<std::int64_t> redact_end_ordering =
            sql_as_opt_int(rrow[3]);

        for (auto& item : batch_events) {
          if (item.room_id != returned_room_id ||
              item.sender != returned_user_id) {
            continue;
          }
          if (redact_end_ordering.has_value() && *redact_end_ordering != 0) {
            // Не редактируем события, пришедшие после события членства,
            // завершившего активную редакцию; backfilled (отрицательный
            // stream_ordering) всегда редактируются.
            if (item.row->stream_ordering >= *redact_end_ordering) {
              continue;
            }
          }
          item.row->unconfirmed_redactions.push_back(redacting_event_id);
        }
      }
    }
  }

  return event_dict;
}

std::unordered_map<std::string, EventCacheEntry>
EventsWorkerStore::_get_events_from_db(
    const std::vector<std::string>& event_ids) {
  pcp::logging::Scope span;
  if (pcp::logging::is_tracing_enabled()) {
    span = pcp::logging::start_active_span("_get_events_from_db");
    pcp::logging::set_tag(
        std::string(pcp::logging::SynapseTags::FUNC_ARG_PREFIX) +
            "event_ids.length",
        std::to_string(event_ids.size()));
  }

  std::unordered_set<std::string> fetched_event_ids;
  std::unordered_map<std::string, EventRow> fetched_events;

  auto fetch_and_collect_redactions =
      [&](const std::vector<std::string>& ids_to_fetch)
      -> std::vector<std::string> {
    if (ids_to_fetch.empty()) {
      return {};
    }
    auto row_map = _enqueue_events(ids_to_fetch);
    std::unordered_set<std::string> redaction_ids;
    for (const auto& eid : ids_to_fetch) {
      fetched_event_ids.insert(eid);
      auto it = row_map.find(eid);
      if (it != row_map.end()) {
        if (it->second.confirmed_redactions.empty()) {
          for (const auto& red_id : it->second.unconfirmed_redactions) {
            if (!fetched_event_ids.contains(red_id)) {
              redaction_ids.insert(red_id);
            }
          }
        }
        fetched_events.insert_or_assign(eid, std::move(it->second));
      }
    }
    return std::vector<std::string>(redaction_ids.begin(), redaction_ids.end());
  };

  auto next_to_fetch = fetch_and_collect_redactions(event_ids);

  // Рекурсивно дозагружаем события редакций, требующие перепроверки.
  {
    pcp::logging::Scope red_span;
    if (pcp::logging::is_tracing_enabled()) {
      red_span =
          pcp::logging::start_active_span("recursively fetching redactions");
    }
    auto log = events_worker_logger();
    while (!next_to_fetch.empty()) {
      log->debugf("Also fetching %zu redaction events", next_to_fetch.size());
      next_to_fetch = fetch_and_collect_redactions(next_to_fetch);
    }
  }

  auto log = events_worker_logger();
  std::unordered_map<std::string, pcp::events::EventPtr> event_map;
  event_map.reserve(fetched_events.size());

  for (const auto& [event_id, row] : fetched_events) {
    pcp::Json d;
    try {
      d = db_to_json(row.json);
    } catch (const std::exception&) {
      log->errorf("Unable to parse json from event: %s", event_id.c_str());
      continue;
    }

    pcp::Json internal_metadata_json;
    try {
      internal_metadata_json = db_to_json(row.internal_metadata);
    } catch (const std::exception&) {
      log->errorf("Unable to parse internal_metadata from event: %s",
                  event_id.c_str());
      continue;
    }

    const std::int32_t format_version =
        row.format_version.value_or(pcp::api::EventFormatVersions::ROOM_V1_V2);

    const std::string room_id_in_json =
        (d.is_object() && d.contains("room_id") && d["room_id"].is_string())
            ? d["room_id"].get<std::string>()
            : std::string{};
    const std::string type_in_json =
        (d.is_object() && d.contains("type") && d["type"].is_string())
            ? d["type"].get<std::string>()
            : std::string{};

    const pcp::api::RoomVersion* room_version = nullptr;
    if (!row.room_version_id.has_value() || row.room_version_id->empty()) {
      // Исторические out-of-band membership события без записи в таблице rooms.
      if (type_in_json != pcp::api::EventTypes::Member) {
        throw InvalidEventError("Room " + room_id_in_json + " for event " +
                                event_id + " is unknown");
      }
      if (format_version == pcp::api::EventFormatVersions::ROOM_V1_V2) {
        room_version = &pcp::api::RoomVersion::V1;
      } else if (format_version == pcp::api::EventFormatVersions::ROOM_V3) {
        room_version = &pcp::api::RoomVersion::V3;
      } else {
        room_version = &pcp::api::RoomVersion::V5;
      }
    } else {
      room_version = pcp::api::RoomVersion::find(*row.room_version_id);
      if (room_version == nullptr) {
        log->warningf("Event %s in room %s has unknown room version %s",
                      event_id.c_str(),
                      room_id_in_json.c_str(),
                      row.room_version_id->c_str());
        continue;
      }
      if (room_version->event_format != format_version) {
        log->errorf(
            "Event %s in room %s with version %s has wrong format: "
            "expected %d, was %d",
            event_id.c_str(),
            room_id_in_json.c_str(),
            row.room_version_id->c_str(),
            room_version->event_format,
            format_version);
        continue;
      }
    }

    pcp::events::MutableEventPtr original_ev;
    try {
      auto meta =
          pcp::events::EventInternalMetadata::from_dict(internal_metadata_json);
      original_ev = pcp::events::make_event_from_dict(
          d, *room_version, std::move(meta), row.rejected_reason);
    } catch (const pcp::api::SynapseError& e) {
      log->errorf("Unable to parse event from database %s: %s",
                  event_id.c_str(),
                  e.what());
      continue;
    }

    if (row.stream_ordering != 0) {
      original_ev->internal_metadata().set_stream_ordering(row.stream_ordering);
    }
    original_ev->internal_metadata().set_received_ts(row.received_ts);
    original_ev->internal_metadata().set_instance_name(row.instance_name);
    original_ev->internal_metadata().set_outlier(row.outlier);

    // Проверка целостности БД: вычисленный event_id обязан совпадать с сохранённым.
    if (original_ev->event_id() != event_id) {
      throw DatabaseCorruptionError(
          room_id_in_json, event_id, original_ev->event_id());
    }

    event_map.emplace(event_id, std::move(original_ev));
  }

  std::unordered_map<std::string, EventCacheEntry> result_map;
  result_map.reserve(event_map.size());

  for (const auto& [event_id, original_ev] : event_map) {
    const EventRow& row = fetched_events.at(event_id);
    auto redacted_event = _maybe_redact_event_row(original_ev,
                                                  row.unconfirmed_redactions,
                                                  row.confirmed_redactions,
                                                  event_map);
    EventCacheEntry cache_entry(original_ev, redacted_event);
    get_event_cache_->set(event_id, cache_entry);
    result_map.emplace(event_id, cache_entry);

    if (redacted_event == nullptr) {
      // Слабые ссылки храним только для неотредактированных событий.
      std::lock_guard<std::mutex> lock(event_ref_mutex_);
      event_ref_[event_id] = original_ev;
    }
  }

  return result_map;
}

pcp::events::EventPtr EventsWorkerStore::_maybe_redact_event_row(
    const pcp::events::EventPtr& original_ev,
    const std::vector<std::string>& unconfirmed_redactions,
    const std::vector<std::string>& confirmed_redactions,
    const std::unordered_map<std::string, pcp::events::EventPtr>& event_map) {
  if (original_ev == nullptr) {
    return nullptr;
  }

  const auto censor_id = get_redaction_censor(
      *original_ev, unconfirmed_redactions, confirmed_redactions, event_map);
  if (!censor_id.has_value()) {
    return nullptr;
  }

  events_worker_logger()->debugf(
      "Redacting %s due to %s", original_ev->event_id().c_str(), censor_id->c_str());

  auto redacted_event = pcp::events::prune_event(*original_ev);
  redacted_event->internal_metadata().set_redacted_by(*censor_id);
  return redacted_event;
}

// ============================================================================
// Проверки наличия событий, сложности комнат и потоковые выборки
// ============================================================================

std::unordered_set<std::string> EventsWorkerStore::have_events_in_timeline(
    const std::vector<std::string>& event_ids) {
  if (event_ids.empty()) {
    return {};
  }
  const auto rows = db_pool_->simple_select_many_batch(
      "events",
      "event_id",
      strings_to_sql_params(event_ids),
      {"event_id"},
      SqlKeyValues{{"outlier", false}},
      "have_events_in_timeline");

  std::unordered_set<std::string> out;
  out.reserve(rows.size());
  for (const auto& row : rows) {
    if (!row.empty()) {
      out.insert(sql_as_str(row[0]));
    }
  }
  return out;
}

std::unordered_set<std::string> EventsWorkerStore::have_seen_events(
    const std::string& room_id, const std::vector<std::string>& event_ids) {
  pcp::logging::Scope span;
  if (pcp::logging::is_tracing_enabled()) {
    span = pcp::logging::start_active_span("have_seen_events");
  }

  std::unordered_set<std::string> results;
  if (event_ids.empty()) {
    return results;
  }

  for (const auto& chunk : pcp::util::batch_iter(event_ids, 500)) {
    const auto seen_dict = _have_seen_events_dict(room_id, chunk);
    for (const auto& [eid, have_event] : seen_dict) {
      if (have_event) {
        results.insert(eid);
      }
    }
  }
  return results;
}

std::unordered_map<std::string, bool> EventsWorkerStore::_have_seen_events_dict(
    const std::string& room_id, const std::vector<std::string>& event_ids) {
  std::unordered_map<std::string, bool> result;
  result.reserve(event_ids.size());

  std::vector<std::string> missing;
  missing.reserve(event_ids.size());

  for (const auto& eid : event_ids) {
    const auto cached = have_seen_event_cache_->get({room_id, eid});
    if (cached.has_value()) {
      result.emplace(eid, *cached);
    } else {
      missing.push_back(eid);
    }
  }

  if (missing.empty()) {
    return result;
  }

  auto db_results = db_pool_->run_interaction(
      "have_seen_events",
      [&](LoggingTransaction& txn) -> std::unordered_map<std::string, bool> {
        // Намеренно не фильтруем по room_id, чтобы использовать index-only scan
        // по events_event_id_key.
        auto [clause, args] =
            make_in_list_sql_clause(txn.database_engine(), "e.event_id", missing);
        txn.execute("SELECT event_id FROM events AS e WHERE " + clause, args);

        std::unordered_set<std::string> found;
        for (const auto& row : txn.fetchall()) {
          if (!row.empty()) {
            found.insert(sql_as_str(row[0]));
          }
        }

        std::unordered_map<std::string, bool> fetched;
        fetched.reserve(missing.size());
        for (const auto& eid : missing) {
          fetched.emplace(eid, found.contains(eid));
        }
        return fetched;
      });

  for (const auto& [eid, seen] : db_results) {
    have_seen_event_cache_->set({room_id, eid}, seen);
    result.emplace(eid, seen);
  }
  return result;
}

bool EventsWorkerStore::have_seen_event(const std::string& room_id,
                                        const std::string& event_id) {
  const auto res = _have_seen_events_dict(room_id, {event_id});
  const auto it = res.find(event_id);
  return it != res.end() && it->second;
}

void EventsWorkerStore::invalidate_have_seen_event(
    const std::string& room_id, const std::optional<std::string>& event_id) {
  if (event_id.has_value()) {
    have_seen_event_cache_->invalidate({room_id, *event_id});
  } else {
    have_seen_event_cache_->invalidate_on_extra_index({room_id, ""});
  }
}

std::int64_t EventsWorkerStore::_get_current_state_event_counts_txn(
    LoggingTransaction& txn, const std::string& room_id) {
  txn.execute("SELECT COUNT(*) FROM current_state_events WHERE room_id=?",
              {room_id});
  const auto row = txn.fetchone();
  return (row.has_value() && !row->empty()) ? sql_as_int((*row)[0], 0) : 0;
}

std::int64_t EventsWorkerStore::get_current_state_event_counts(
    const std::string& room_id) {
  return db_pool_->run_interaction(
      "get_current_state_event_counts", [&](LoggingTransaction& txn) {
        return _get_current_state_event_counts_txn(txn, room_id);
      });
}

std::map<std::string, double> EventsWorkerStore::get_room_complexity(
    const std::string& room_id) {
  const std::int64_t state_events = get_current_state_event_counts(room_id);
  // Округляем до 2 знаков после запятой, как round(state_events / 500, 2) в Python.
  const double complexity_v1 =
      std::round((static_cast<double>(state_events) / 500.0) * 100.0) / 100.0;
  return {{"v1", complexity_v1}};
}

std::vector<ForwardEventStreamRow>
EventsWorkerStore::get_all_new_forward_event_rows(
    const std::string& instance_name,
    std::int64_t last_id,
    std::int64_t current_id,
    std::int64_t limit) {
  return db_pool_->run_interaction(
      "get_all_new_forward_event_rows",
      [&](LoggingTransaction& txn) -> std::vector<ForwardEventStreamRow> {
        constexpr std::string_view kSql =
            "SELECT e.stream_ordering, e.event_id, e.room_id, e.type,"
            " se.state_key, redacts, relates_to_id, membership,"
            " rejections.reason IS NOT NULL, e.outlier"
            " FROM events AS e"
            " LEFT JOIN redactions USING (event_id)"
            " LEFT JOIN state_events AS se USING (event_id)"
            " LEFT JOIN event_relations USING (event_id)"
            " LEFT JOIN room_memberships USING (event_id)"
            " LEFT JOIN rejections USING (event_id)"
            " WHERE ? < stream_ordering AND stream_ordering <= ?"
            " AND instance_name = ?"
            " ORDER BY stream_ordering ASC"
            " LIMIT ?";
        txn.execute(kSql, {last_id, current_id, instance_name, limit});
        return parse_forward_event_rows(txn.fetchall());
      });
}

std::vector<ForwardEventStreamRow> EventsWorkerStore::get_ex_outlier_stream_rows(
    const std::string& instance_name,
    std::int64_t last_id,
    std::int64_t current_id) {
  return db_pool_->run_interaction(
      "get_ex_outlier_stream_rows",
      [&](LoggingTransaction& txn) -> std::vector<ForwardEventStreamRow> {
        constexpr std::string_view kSql =
            "SELECT out.event_stream_ordering, e.event_id, e.room_id, e.type,"
            " se.state_key, redacts, relates_to_id, membership,"
            " rejections.reason IS NOT NULL, e.outlier"
            " FROM events AS e"
            " INNER JOIN ex_outlier_stream AS out USING (event_id)"
            " LEFT JOIN redactions USING (event_id)"
            " LEFT JOIN state_events AS se USING (event_id)"
            " LEFT JOIN event_relations USING (event_id)"
            " LEFT JOIN room_memberships USING (event_id)"
            " LEFT JOIN rejections USING (event_id)"
            " WHERE ? < out.event_stream_ordering"
            " AND out.event_stream_ordering <= ?"
            " AND out.instance_name = ?"
            " ORDER BY out.event_stream_ordering ASC";
        txn.execute(kSql, {last_id, current_id, instance_name});
        return parse_forward_event_rows(txn.fetchall());
      });
}

BackfillEventRowsResult EventsWorkerStore::get_all_new_backfill_event_rows(
    const std::string& instance_name,
    std::int64_t last_id,
    std::int64_t current_id,
    std::int64_t limit) {
  if (last_id == current_id) {
    return BackfillEventRowsResult{{}, current_id, false};
  }

  return db_pool_->run_interaction(
      "get_all_new_backfill_event_rows",
      [&](LoggingTransaction& txn) -> BackfillEventRowsResult {
        constexpr std::string_view kSqlEvents =
            "SELECT -e.stream_ordering, e.event_id, e.room_id, e.type,"
            " se.state_key, redacts, relates_to_id"
            " FROM events AS e"
            " LEFT JOIN redactions USING (event_id)"
            " LEFT JOIN state_events AS se USING (event_id)"
            " LEFT JOIN event_relations USING (event_id)"
            " WHERE ? > stream_ordering AND stream_ordering >= ?"
            "  AND instance_name = ?"
            " ORDER BY stream_ordering ASC"
            " LIMIT ?";
        txn.execute(kSqlEvents, {-last_id, -current_id, instance_name, limit});

        BackfillEventRowsResult res;
        for (const auto& row : txn.fetchall()) {
          res.updates.push_back(parse_backfill_row(row));
        }

        res.limited = false;
        if (static_cast<std::int64_t>(res.updates.size()) == limit &&
            !res.updates.empty()) {
          res.upper_bound = res.updates.back().stream_ordering;
          res.limited = true;
        } else {
          res.upper_bound = current_id;
        }

        constexpr std::string_view kSqlExOutlier =
            "SELECT -event_stream_ordering, e.event_id, e.room_id, e.type,"
            " se.state_key, redacts, relates_to_id"
            " FROM events AS e"
            " INNER JOIN ex_outlier_stream AS out USING (event_id)"
            " LEFT JOIN redactions USING (event_id)"
            " LEFT JOIN state_events AS se USING (event_id)"
            " LEFT JOIN event_relations USING (event_id)"
            " WHERE ? > event_stream_ordering"
            " AND event_stream_ordering >= ?"
            " AND out.instance_name = ?"
            " ORDER BY event_stream_ordering DESC";
        txn.execute(kSqlExOutlier,
                    {-last_id, -res.upper_bound, instance_name});

        for (const auto& row : txn.fetchall()) {
          res.updates.push_back(parse_backfill_row(row));
        }

        if (static_cast<std::int64_t>(res.updates.size()) >= limit &&
            !res.updates.empty()) {
          res.upper_bound = res.updates.back().stream_ordering;
          res.limited = true;
        }

        return res;
      });
}

CurrentStateDeltasResult EventsWorkerStore::get_all_updated_current_state_deltas(
    const std::string& instance_name,
    std::int64_t from_token,
    std::int64_t to_token,
    std::int64_t target_row_count) {
  auto rows = db_pool_->run_interaction(
      "get_all_updated_current_state_deltas",
      [&](LoggingTransaction& txn) -> std::vector<CurrentStateDeltaRow> {
        constexpr std::string_view kSql = R"(
            SELECT stream_id, room_id, type, state_key, event_id
            FROM current_state_delta_stream
            WHERE ? < stream_id AND stream_id <= ?
                AND instance_name = ?
            ORDER BY stream_id ASC LIMIT ?
        )";
        txn.execute(kSql,
                    {from_token, to_token, instance_name, target_row_count});
        return parse_current_state_delta_rows(txn.fetchall());
      });

  // Если получили меньше строк, чем лимит, отдаём всё до to_token.
  if (static_cast<std::int64_t>(rows.size()) < target_row_count) {
    return CurrentStateDeltasResult{std::move(rows), to_token, false};
  }

  // Гарантируем атомарность строк с одинаковым stream_id: отсекаем последний
  // потенциально неполный stream_id.
  std::int64_t truncated_token = rows.back().stream_id - 1;
  for (std::size_t idx = rows.size() - 1; idx > 0; --idx) {
    if (rows[idx - 1].stream_id <= truncated_token) {
      rows.resize(idx);
      return CurrentStateDeltasResult{std::move(rows), truncated_token, true};
    }
  }

  // Один stream_id содержит >= target_row_count строк: перечитываем его целиком.
  const std::int64_t single_stream_id = truncated_token + 1;
  rows = db_pool_->run_interaction(
      "get_deltas_for_stream_id",
      [&](LoggingTransaction& txn) -> std::vector<CurrentStateDeltaRow> {
        constexpr std::string_view kSql = R"(
            SELECT stream_id, room_id, type, state_key, event_id
            FROM current_state_delta_stream
            WHERE stream_id = ?
        )";
        txn.execute(kSql, {single_stream_id});
        return parse_current_state_delta_rows(txn.fetchall());
      });

  return CurrentStateDeltasResult{std::move(rows), single_stream_id, true};
}

std::unordered_map<std::string, std::optional<std::string>>
EventsWorkerStore::get_senders_for_event_ids(
    const std::vector<std::string>& event_ids) {
  if (event_ids.empty()) {
    return {};
  }
  return db_pool_->run_interaction(
      "get_senders_for_event_ids",
      [&](LoggingTransaction& txn)
          -> std::unordered_map<std::string, std::optional<std::string>> {
        const auto rows = txn.simple_select_many_txn(
            "events",
            "event_id",
            strings_to_sql_params(event_ids),
            SqlKeyValues{},
            {"event_id", "sender"});
        std::unordered_map<std::string, std::optional<std::string>> out;
        out.reserve(rows.size());
        for (const auto& row : rows) {
          if (row.size() >= 2) {
            out.emplace(sql_as_str(row[0]), sql_as_opt_str(row[1]));
          }
        }
        return out;
      });
}

std::pair<std::int64_t, std::int64_t> EventsWorkerStore::get_event_ordering(
    const std::string& event_id, const std::string& room_id) {
  const RoomEventKey key{event_id, room_id};
  if (const auto cached = get_event_ordering_cache_->get(key);
      cached.has_value()) {
    return *cached;
  }

  const auto res = db_pool_->simple_select_one(
      "events",
      SqlKeyValues{{"event_id", event_id}, {"room_id", room_id}},
      {"topological_ordering", "stream_ordering"},
      /*allow_none=*/true,
      "get_event_ordering");

  if (!res.has_value() || res->size() < 2) {
    throw pcp::api::SynapseError(
        404, "Could not find event " + event_id + " in room " + room_id);
  }

  const std::pair<std::int64_t, std::int64_t> ordering{
      sql_as_int((*res)[0]), sql_as_int((*res)[1])};
  get_event_ordering_cache_->set(key, ordering);
  return ordering;
}

std::pair<std::int64_t, std::int64_t> EventsWorkerStore::get_event_ordering(
    const std::string& event_id) {
  const auto res = db_pool_->simple_select_one(
      "events",
      SqlKeyValues{{"event_id", event_id}},
      {"room_id", "topological_ordering", "stream_ordering"},
      /*allow_none=*/true,
      "get_event_ordering");

  if (!res.has_value() || res->size() < 3) {
    throw pcp::api::NotFoundError("Could not find event " + event_id);
  }

  const std::string room_id = sql_as_str((*res)[0]);
  const std::pair<std::int64_t, std::int64_t> ordering{
      sql_as_int((*res)[1]), sql_as_int((*res)[2])};
  get_event_ordering_cache_->set({event_id, room_id}, ordering);
  return ordering;
}

pcp::types::RoomStreamToken EventsWorkerStore::get_stream_token_for_event(
    const std::string& event_id, const std::string& room_id) {
  const auto [topological, stream] = get_event_ordering(event_id, room_id);
  return pcp::types::RoomStreamToken(stream, topological);
}

pcp::types::RoomStreamToken EventsWorkerStore::get_stream_token_for_event(
    const std::string& event_id) {
  const auto [topological, stream] = get_event_ordering(event_id);
  return pcp::types::RoomStreamToken(stream, topological);
}

std::optional<ExpiringEventRow> EventsWorkerStore::get_next_event_to_expire() {
  return db_pool_->run_interaction(
      "get_next_event_to_expire",
      [](LoggingTransaction& txn) -> std::optional<ExpiringEventRow> {
        txn.execute(
            "SELECT event_id, expiry_ts FROM event_expiry "
            "ORDER BY expiry_ts ASC LIMIT 1");
        const auto row = txn.fetchone();
        if (!row.has_value() || row->size() < 2) {
          return std::nullopt;
        }
        return ExpiringEventRow{
            .event_id = sql_as_str((*row)[0]),
            .expiry_ts = sql_as_int((*row)[1]),
        };
      });
}

// ============================================================================
// Дедупликация по transaction_id
// ============================================================================

std::optional<std::string>
EventsWorkerStore::get_event_id_from_transaction_id_and_device_id(
    const std::string& room_id,
    const std::string& user_id,
    const std::string& device_id,
    const std::string& txn_id) {
  const auto res = db_pool_->simple_select_one_onecol(
      "event_txn_id_device_id",
      SqlKeyValues{
          {"room_id", room_id},
          {"user_id", user_id},
          {"device_id", device_id},
          {"txn_id", txn_id},
      },
      "event_id",
      /*allow_none=*/true,
      "get_event_id_from_transaction_id_and_device_id");
  if (!res.has_value() || sql_is_null(*res)) {
    return std::nullopt;
  }
  return sql_as_str(*res);
}

pcp::events::EventPtr EventsWorkerStore::get_event_from_txn_id(
    const std::string& room_id,
    const std::string& user_id,
    const std::string& device_id,
    const std::string& txn_id) {
  const auto event_id = get_event_id_from_transaction_id_and_device_id(
      room_id, user_id, device_id, txn_id);
  if (!event_id.has_value()) {
    return nullptr;
  }
  return get_event(*event_id,
                   EventRedactBehaviour::redact,
                   /*get_prev_content=*/false,
                   /*allow_rejected=*/false,
                   /*allow_none=*/true,
                   room_id);
}

std::optional<std::string>
EventsWorkerStore::get_event_id_from_txn_id_and_token_id(
    const std::string& room_id,
    const std::string& user_id,
    std::int64_t token_id,
    const std::string& txn_id) {
  const auto res = db_pool_->simple_select_one_onecol(
      "event_txn_id",
      SqlKeyValues{
          {"room_id", room_id},
          {"user_id", user_id},
          {"token_id", token_id},
          {"txn_id", txn_id},
      },
      "event_id",
      /*allow_none=*/true,
      "get_event_id_from_txn_id_and_token_id");
  if (!res.has_value() || sql_is_null(*res)) {
    return std::nullopt;
  }
  return sql_as_str(*res);
}

std::unordered_map<std::string, std::string>
EventsWorkerStore::get_already_persisted_events(
    const std::vector<pcp::events::EventPtr>& events) {
  using TxnTuple = std::tuple<std::string, std::string, std::string, std::string>;
  std::unordered_map<std::string, std::string> mapping;
  std::map<TxnTuple, std::string> txn_id_to_event;

  for (const auto& event : events) {
    if (event == nullptr) {
      continue;
    }
    const auto device_id = event->internal_metadata().device_id();
    const auto txn_id = event->internal_metadata().txn_id();
    if (!device_id.has_value() || device_id->empty() || !txn_id.has_value() ||
        txn_id->empty()) {
      continue;
    }

    const TxnTuple key{event->room_id(), event->sender(), *device_id, *txn_id};
    if (const auto it = txn_id_to_event.find(key); it != txn_id_to_event.end()) {
      mapping[event->event_id()] = it->second;
      continue;
    }

    const auto existing = get_event_id_from_transaction_id_and_device_id(
        event->room_id(), event->sender(), *device_id, *txn_id);
    if (existing.has_value()) {
      mapping[event->event_id()] = *existing;
      txn_id_to_event.emplace(key, *existing);
    } else {
      txn_id_to_event.emplace(key, event->event_id());
    }
  }

  return mapping;
}

void EventsWorkerStore::_cleanup_old_transaction_ids() {
  auto bg_ctx = pcp::metrics::BackgroundProcessMetrics::instance().start_process(
      "_cleanup_old_transaction_ids", server_name_);
  pcp::metrics::PreserveBackgroundProcessContext bg_guard(bg_ctx.get());

  try {
    db_pool_->run_interaction(
        "_cleanup_old_transaction_ids", [this](LoggingTransaction& txn) {
          const std::int64_t one_day_ago =
              clock_->time_msec() - 24LL * 60LL * 60LL * 1000LL;
          txn.execute(
              "DELETE FROM event_txn_id_device_id WHERE inserted_ts < ?",
              {one_day_ago});
        });
  } catch (...) {
    events_worker_logger()->exception("_cleanup_old_transaction_ids failed");
  }

  if (bg_ctx) {
    bg_ctx->finish();
  }
}

// ============================================================================
// Проверка разрывов (gaps) и поиск по метке времени
// ============================================================================

bool EventsWorkerStore::is_event_next_to_backward_gap(
    const pcp::events::EventBase& event) {
  if (event.internal_metadata().is_outlier()) {
    throw std::logic_error(
        "is_event_next_to_backward_gap(...) can't be used with `outlier` events. "
        "This function relies on `event_backward_extremities` which won't be filled in for `outliers`.");
  }

  return db_pool_->run_interaction(
      "is_event_next_to_backward_gap_txn",
      [&](LoggingTransaction& txn) -> bool {
        std::vector<std::string> ids_to_check;
        const auto prev_ids = event.prev_event_ids();
        ids_to_check.reserve(1 + prev_ids.size());
        ids_to_check.push_back(event.event_id());
        ids_to_check.insert(
            ids_to_check.end(), prev_ids.begin(), prev_ids.end());

        auto [clause, in_args] = make_in_list_sql_clause(
            *database_engine_, "event_id", ids_to_check);

        SqlParams args;
        args.reserve(1 + in_args.size());
        args.emplace_back(event.room_id());
        args.insert(args.end(), in_args.begin(), in_args.end());

        const std::string sql =
            "SELECT 1 FROM event_backward_extremities "
            "WHERE room_id = ? AND " +
            clause + " LIMIT 1";
        txn.execute(sql, args);
        return !txn.fetchall().empty();
      });
}

bool EventsWorkerStore::is_event_next_to_forward_gap(
    const pcp::events::EventBase& event) {
  if (event.internal_metadata().is_outlier()) {
    throw std::logic_error(
        "is_event_next_to_forward_gap(...) can't be used with `outlier` events. "
        "This function relies on `event_edges` and `event_forward_extremities` which won't be filled in for `outliers`.");
  }

  return db_pool_->run_interaction(
      "is_event_next_to_gap_txn", [&](LoggingTransaction& txn) -> bool {
        // Любой forward extremity является последним событием в комнате и не
        // считается разрывом вперёд.
        txn.execute(
            "SELECT 1 FROM event_forward_extremities "
            "WHERE room_id = ? AND event_id = ? LIMIT 1",
            {event.room_id(), event.event_id()});
        if (txn.fetchone().has_value()) {
          return false;
        }

        // Проверяем, ссылается ли на данное событие хоть одно неотклонённое
        // более новое событие через event_edges.
        txn.execute(
            "SELECT 1 FROM event_edges "
            "LEFT JOIN rejections ON event_edges.event_id = rejections.event_id "
            "WHERE event_edges.prev_event_id = ? "
            "AND rejections.event_id IS NULL "
            "LIMIT 1",
            {event.event_id()});
        return !txn.fetchone().has_value();
      });
}

std::optional<std::string> EventsWorkerStore::get_event_id_for_timestamp(
    const std::string& room_id,
    std::int64_t timestamp,
    pcp::api::Direction direction) {
  // Направление фиксировано перечислением Direction (без пользовательского ввода).
  const std::string sql =
      (direction == pcp::api::Direction::BACKWARDS)
          ? R"(
              SELECT event_id FROM events
              LEFT JOIN rejections USING (event_id)
              WHERE
                  room_id = ?
                  AND origin_server_ts <= ?
                  AND NOT outlier
                  AND rejections.event_id IS NULL
              ORDER BY origin_server_ts DESC, depth DESC, stream_ordering DESC
              LIMIT 1
            )"
          : R"(
              SELECT event_id FROM events
              LEFT JOIN rejections USING (event_id)
              WHERE
                  room_id = ?
                  AND origin_server_ts >= ?
                  AND NOT outlier
                  AND rejections.event_id IS NULL
              ORDER BY origin_server_ts ASC, depth ASC, stream_ordering ASC
              LIMIT 1
            )";

  return db_pool_->run_interaction(
      "get_event_id_for_timestamp_txn",
      [&](LoggingTransaction& txn) -> std::optional<std::string> {
        txn.execute(sql, {room_id, timestamp});
        const auto row = txn.fetchone();
        if (!row.has_value() || row->empty() || sql_is_null((*row)[0])) {
          return std::nullopt;
        }
        return sql_as_str((*row)[0]);
      });
}

// ============================================================================
// Частичное состояние (partial_state_events) и отклонение событий
// ============================================================================

std::unordered_map<std::string, bool> EventsWorkerStore::get_partial_state_events(
    const std::vector<std::string>& event_ids) {
  std::unordered_map<std::string, bool> result;
  result.reserve(event_ids.size());

  std::vector<std::string> missing;
  missing.reserve(event_ids.size());

  for (const auto& eid : event_ids) {
    if (const auto cached = is_partial_state_event_cache_->get(eid);
        cached.has_value()) {
      result.emplace(eid, *cached);
    } else {
      missing.push_back(eid);
    }
  }

  if (missing.empty()) {
    return result;
  }

  const auto rows = db_pool_->simple_select_many_batch(
      "partial_state_events",
      "event_id",
      strings_to_sql_params(missing),
      {"event_id"},
      SqlKeyValues{},
      "get_partial_state_events");

  std::unordered_set<std::string> partial_set;
  partial_set.reserve(rows.size());
  for (const auto& row : rows) {
    if (!row.empty()) {
      partial_set.insert(sql_as_str(row[0]));
    }
  }

  for (const auto& eid : missing) {
    const bool is_partial = partial_set.contains(eid);
    is_partial_state_event_cache_->set(eid, is_partial);
    result.emplace(eid, is_partial);
  }
  return result;
}

bool EventsWorkerStore::is_partial_state_event(const std::string& event_id) {
  if (const auto cached = is_partial_state_event_cache_->get(event_id);
      cached.has_value()) {
    return *cached;
  }

  const auto res = db_pool_->simple_select_one_onecol(
      "partial_state_events",
      SqlKeyValues{{"event_id", event_id}},
      "1",
      /*allow_none=*/true,
      "is_partial_state_event");
  const bool is_partial = res.has_value();
  is_partial_state_event_cache_->set(event_id, is_partial);
  return is_partial;
}

void EventsWorkerStore::invalidate_is_partial_state_event(
    const std::string& event_id) {
  is_partial_state_event_cache_->invalidate(event_id);
}

std::vector<std::string> EventsWorkerStore::get_partial_state_events_batch(
    const std::string& room_id) {
  return db_pool_->run_interaction(
      "get_partial_state_events_batch", [&](LoggingTransaction& txn) {
        return _get_partial_state_events_batch_txn(txn, room_id);
      });
}

std::vector<std::string> EventsWorkerStore::_get_partial_state_events_batch_txn(
    LoggingTransaction& txn, const std::string& room_id) {
  constexpr std::string_view kSql = R"(
      SELECT event_id FROM partial_state_events AS pse
          JOIN events USING (event_id)
      WHERE pse.room_id = ? AND
         NOT EXISTS(
            SELECT 1 FROM event_edges AS ee
               JOIN partial_state_events AS prev_pse ON (prev_pse.event_id=ee.prev_event_id)
               WHERE ee.event_id=pse.event_id
         )
      ORDER BY events.stream_ordering
      LIMIT 100
  )";
  txn.execute(kSql, {room_id});

  std::vector<std::string> result;
  for (const auto& row : txn.fetchall()) {
    if (!row.empty()) {
      result.push_back(sql_as_str(row[0]));
    }
  }
  return result;
}

void EventsWorkerStore::mark_event_rejected_txn(
    LoggingTransaction& txn,
    const std::string& event_id,
    const std::optional<std::string>& rejection_reason) {
  auto log = events_worker_logger();
  if (!rejection_reason.has_value()) {
    log->infof("Marking previously-processed event %s as accepted",
               event_id.c_str());
    txn.simple_delete_txn("rejections", SqlKeyValues{{"event_id", event_id}});
  } else {
    log->infof("Marking previously-processed event %s as rejected(%s)",
               event_id.c_str(),
               rejection_reason->c_str());
    txn.simple_upsert_txn(
        "rejections",
        SqlKeyValues{{"event_id", event_id}},
        SqlKeyValues{
            {"reason", *rejection_reason},
            // Столбец last_check имеет тип TEXT, сохраняем как строку.
            {"last_check", std::to_string(clock_->time_msec())},
        });
  }

  txn.simple_update_txn(
      "events",
      SqlKeyValues{{"event_id", event_id}},
      SqlKeyValues{
          {"rejection_reason",
           rejection_reason.has_value() ? SqlValue(*rejection_reason)
                                        : SqlValue(SQL_NULL)},
      });

  invalidate_get_event_cache_after_txn(txn, event_id);
}

// ============================================================================
// Запросы по пользователям, Sliding Sync и метаданным событий
// ============================================================================

std::vector<std::string> EventsWorkerStore::get_events_sent_by_user_in_room(
    const std::string& user_id,
    const std::string& room_id,
    std::int64_t limit,
    const std::optional<std::vector<std::string>>& filter,
    std::optional<std::int64_t> before_ts,
    std::optional<std::int64_t> after_ts) {
  std::int64_t offset = 0;
  const std::int64_t batch_size = std::min<std::int64_t>(100, limit);
  std::vector<std::string> selected_ids;

  while (offset < limit) {
    auto batch_res = db_pool_->run_interaction(
        "get_events_by_user",
        [&](LoggingTransaction& txn) -> std::vector<std::string> {
          std::string clause;
          SqlParams parameters;
          parameters.emplace_back(user_id);
          parameters.emplace_back(room_id);

          if (filter.has_value() && !filter->empty()) {
            auto [base_clause, in_args] =
                make_in_list_sql_clause(txn.database_engine(), "type", *filter);
            clause = "AND " + base_clause;
            parameters.insert(parameters.end(), in_args.begin(), in_args.end());
          }

          if (before_ts.has_value() && *before_ts != 0) {
            clause += " AND origin_server_ts <= ?";
            parameters.emplace_back(*before_ts);
          }

          if (after_ts.has_value() && *after_ts != 0) {
            clause += " AND origin_server_ts >= ?";
            parameters.emplace_back(*after_ts);
          }

          parameters.emplace_back(batch_size);
          parameters.emplace_back(offset);

          const std::string sql =
              "SELECT event_id FROM events "
              "WHERE sender = ? AND room_id = ? " +
              clause +
              " ORDER BY received_ts DESC LIMIT ? OFFSET ?";
          txn.execute(sql, parameters);

          std::vector<std::string> page;
          for (const auto& row : txn.fetchall()) {
            if (!row.empty()) {
              page.push_back(sql_as_str(row[0]));
            }
          }
          return page;
        });

    offset += batch_size;
    if (batch_res.empty()) {
      break;
    }
    selected_ids.insert(selected_ids.end(),
                        std::make_move_iterator(batch_res.begin()),
                        std::make_move_iterator(batch_res.end()));
  }

  return selected_ids;
}

bool EventsWorkerStore::have_finished_sliding_sync_background_jobs() {
  if (has_finished_sliding_sync_background_jobs_.load(
          std::memory_order_acquire)) {
    return true;
  }

  const std::vector<std::string> update_names = {
      std::string(
          BackgroundUpdateNames::
              SLIDING_SYNC_PREFILL_JOINED_ROOMS_TO_RECALCULATE_TABLE_BG_UPDATE),
      std::string(BackgroundUpdateNames::SLIDING_SYNC_JOINED_ROOMS_BG_UPDATE),
      std::string(
          BackgroundUpdateNames::SLIDING_SYNC_MEMBERSHIP_SNAPSHOTS_BG_UPDATE),
  };

  bool finished = false;
  if (background_updater_) {
    finished =
        background_updater_->have_completed_background_updates(update_names);
  } else {
    // Резервная проверка напрямую в таблице background_updates.
    finished = db_pool_->run_interaction(
        "have_finished_sliding_sync_background_jobs",
        [&](LoggingTransaction& txn) -> bool {
          auto [clause, args] = make_in_list_sql_clause(
              txn.database_engine(), "update_name", update_names);
          txn.execute("SELECT 1 FROM background_updates WHERE " + clause +
                          " LIMIT 1",
                      args);
          return !txn.fetchone().has_value();
        });
  }

  if (finished) {
    has_finished_sliding_sync_background_jobs_.store(true,
                                                     std::memory_order_release);
  }
  return finished;
}

std::int64_t EventsWorkerStore::get_sent_invite_count_by_user(
    const std::string& user_id, std::int64_t from_ts) {
  return db_pool_->run_interaction(
      "_get_sent_invite_count_by_user_txn",
      [&](LoggingTransaction& txn) -> std::int64_t {
        constexpr std::string_view kSql = R"(
            SELECT COUNT(rm.event_id)
            FROM room_memberships AS rm
            INNER JOIN events AS e USING(event_id)
            WHERE rm.sender = ?
              AND rm.membership = 'invite'
              AND e.type = 'm.room.member'
              AND e.received_ts >= ?
        )";
        txn.execute(kSql, {user_id, from_ts});
        const auto row = txn.fetchone();
        if (!row.has_value() || row->empty()) {
          return 0;
        }
        return sql_as_int((*row)[0], 0);
      });
}

std::optional<EventWorkerMetadata> EventsWorkerStore::get_metadata_for_event(
    const std::string& room_id, const std::string& event_id) {
  const RoomEventKey key{room_id, event_id};
  if (const auto cached = get_metadata_for_event_cache_->get(key);
      cached.has_value()) {
    return *cached;
  }

  const auto row = db_pool_->simple_select_one(
      "events",
      SqlKeyValues{{"room_id", room_id}, {"event_id", event_id}},
      {"sender", "received_ts"},
      /*allow_none=*/true,
      "get_metadata_for_event");

  std::optional<EventWorkerMetadata> meta;
  if (row.has_value() && row->size() >= 2) {
    meta = EventWorkerMetadata{
        .sender = sql_as_str((*row)[0]),
        .received_ts = sql_as_opt_int((*row)[1]),
    };
  }

  get_metadata_for_event_cache_->set(key, meta);
  return meta;
}

}  // namespace pcp::storage::main
