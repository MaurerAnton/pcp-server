#include "pcp/storage/databases/main/sliding_sync.hpp"

#include "pcp/api/room_versions.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/util/canonical_json.hpp"

#include <algorithm>
#include <charconv>
#include <stdexcept>
#include <unordered_set>

namespace pcp::storage::main {

namespace {

// Разбирает строковый десятичный int64_t (для last_token потока account_data).
int64_t parse_int64_strict(std::string_view value) {
  int64_t result = 0;
  const char* begin = value.data();
  const char* end = value.data() + value.size();
  auto [ptr, ec] = std::from_chars(begin, end, result);
  if (ec != std::errc{} || ptr != end) {
    throw std::invalid_argument(
        "Invalid integer token in sliding sync stream: " + std::string(value));
  }
  return result;
}

// Проверяет, попадает ли позиция (instance_name, stream_ordering) в диапазон
// (lower_token, upper_token] (перевод _filter_results_by_stream из roommember.py).
bool filter_results_by_stream(
    const pcp::types::RoomStreamToken* lower_token,
    const pcp::types::RoomStreamToken* upper_token,
    std::string_view instance_name,
    int64_t stream_ordering) {
  if (lower_token != nullptr) {
    if (stream_ordering <=
        lower_token->get_stream_pos_for_instance(instance_name)) {
      return false;
    }
  }
  if (upper_token != nullptr) {
    if (stream_ordering >
        upper_token->get_stream_pos_for_instance(instance_name)) {
      return false;
    }
  }
  return true;
}

// Сериализует RoomStatusMap<std::string> в JSON для структурного логирования OpenTracing.
pcp::Json room_status_map_to_log_json(
    const pcp::types::RoomStatusMap<std::string>& status_map) {
  pcp::Json out = pcp::Json::object();
  for (const auto& [room_id, entry] : status_map.statuses()) {
    pcp::Json obj = pcp::Json{
        {"status", std::string(pcp::types::have_sent_room_flag_to_string(
                       entry.status))},
    };
    if (entry.last_token.has_value()) {
      obj["last_token"] = *entry.last_token;
    } else {
      obj["last_token"] = nullptr;
    }
    out[room_id] = std::move(obj);
  }
  return out;
}

// Канонически сериализует `required_state_map` в отсортированный JSON-массив пар
// `[event_type, state_key]` (в точности как json_encoder.encode(sorted(...)) в sliding_sync.py).
std::string serialize_required_state_map(
    const std::map<std::string, std::set<std::string>>& required_state_map) {
  std::vector<std::pair<std::string, std::string>> pairs;
  for (const auto& [event_type, state_keys] : required_state_map) {
    for (const auto& state_key : state_keys) {
      pairs.emplace_back(event_type, state_key);
    }
  }
  std::sort(pairs.begin(), pairs.end());

  pcp::Json arr = pcp::Json::array();
  for (const auto& [event_type, state_key] : pairs) {
    arr.push_back(pcp::Json::array({event_type, state_key}));
  }
  return pcp::util::encode_json(arr);
}

// Извлекает строку `SlidingSyncJoinedRoomSummary` из кортежа колонок SELECT.
SlidingSyncJoinedRoomSummary joined_room_summary_from_row(const SqlRow& row) {
  SlidingSyncJoinedRoomSummary summary;
  summary.room_id = sql_as_str(row[0]);
  summary.event_stream_ordering = sql_as_int(row[1]);
  summary.bump_stamp = sql_as_opt_int(row[2]);
  summary.room_type = sql_as_opt_str(row[3]);
  summary.room_name = sql_as_opt_str(row[4]);
  summary.is_encrypted = sql_as_bool(row[5]);
  summary.tombstone_successor_room_id = sql_as_opt_str(row[6]);
  return summary;
}

}  // namespace

// ============================================================================
// PerConnectionStateDB
// ============================================================================

PerConnectionStateDB PerConnectionStateDB::from_state(
    const pcp::types::MutablePerConnectionState& per_connection_state,
    const pcp::types::InstanceMapResolver& resolver) {
  std::map<std::string, pcp::types::HaveSentRoom<std::string>> rooms_map;
  for (const auto& [room_id, status] :
       per_connection_state.rooms.get_updates()) {
    std::optional<std::string> token_str;
    if (status.last_token.has_value()) {
      token_str = status.last_token->to_string(resolver);
    }
    rooms_map.emplace(
        room_id,
        pcp::types::HaveSentRoom<std::string>(status.status,
                                              std::move(token_str)));
  }

  std::map<std::string, pcp::types::HaveSentRoom<std::string>> receipts_map;
  for (const auto& [room_id, status] :
       per_connection_state.receipts.get_updates()) {
    std::optional<std::string> token_str;
    if (status.last_token.has_value()) {
      token_str = status.last_token->to_string(resolver);
    }
    receipts_map.emplace(
        room_id,
        pcp::types::HaveSentRoom<std::string>(status.status,
                                              std::move(token_str)));
  }

  std::map<std::string, pcp::types::HaveSentRoom<std::string>> account_data_map;
  for (const auto& [room_id, status] :
       per_connection_state.account_data.get_updates()) {
    std::optional<std::string> token_str;
    if (status.last_token.has_value()) {
      token_str = std::to_string(*status.last_token);
    }
    account_data_map.emplace(
        room_id,
        pcp::types::HaveSentRoom<std::string>(status.status,
                                              std::move(token_str)));
  }

  std::map<std::string, pcp::types::HaveSentRoom<std::string>> sticky_map;
  for (const auto& [room_id, status] :
       per_connection_state.sticky_events.get_updates()) {
    std::optional<std::string> token_str;
    if (status.last_token.has_value()) {
      token_str = status.last_token->to_string(resolver);
    }
    sticky_map.emplace(
        room_id,
        pcp::types::HaveSentRoom<std::string>(status.status,
                                              std::move(token_str)));
  }

  PerConnectionStateDB db_state;
  db_state.last_used_ts = per_connection_state.last_used_ts;
  db_state.rooms =
      pcp::types::RoomStatusMap<std::string>(std::move(rooms_map));
  db_state.receipts =
      pcp::types::RoomStatusMap<std::string>(std::move(receipts_map));
  db_state.account_data =
      pcp::types::RoomStatusMap<std::string>(std::move(account_data_map));
  db_state.sticky_events =
      pcp::types::RoomStatusMap<std::string>(std::move(sticky_map));
  db_state.room_configs = per_connection_state.get_room_config_updates();
  db_state.room_lazy_membership = per_connection_state.room_lazy_membership;

  if (pcp::logging::is_tracing_enabled()) {
    pcp::Json configs_json = pcp::Json::object();
    for (const auto& [room_id, cfg] : db_state.room_configs) {
      configs_json[room_id] = cfg.to_json();
    }
    pcp::logging::log_kv(pcp::Json{
        {"rooms", room_status_map_to_log_json(db_state.rooms)},
        {"receipts", room_status_map_to_log_json(db_state.receipts)},
        {"account_data", room_status_map_to_log_json(db_state.account_data)},
        {"sticky_events", room_status_map_to_log_json(db_state.sticky_events)},
        {"room_configs", std::move(configs_json)},
    });
  }

  return db_state;
}

pcp::types::PerConnectionState PerConnectionStateDB::to_state(
    const pcp::types::InstanceMapResolver& resolver) const {
  std::map<std::string, pcp::types::HaveSentRoom<pcp::types::RoomStreamToken>>
      rooms_map;
  for (const auto& [room_id, status] : rooms.statuses()) {
    std::optional<pcp::types::RoomStreamToken> parsed_token;
    if (status.last_token.has_value()) {
      parsed_token =
          pcp::types::RoomStreamToken::parse(resolver, *status.last_token);
    }
    rooms_map.emplace(
        room_id,
        pcp::types::HaveSentRoom<pcp::types::RoomStreamToken>(
            status.status, std::move(parsed_token)));
  }

  std::map<std::string,
           pcp::types::HaveSentRoom<pcp::types::MultiWriterStreamToken>>
      receipts_map;
  for (const auto& [room_id, status] : receipts.statuses()) {
    std::optional<pcp::types::MultiWriterStreamToken> parsed_token;
    if (status.last_token.has_value()) {
      parsed_token = pcp::types::MultiWriterStreamToken::parse(
          resolver, *status.last_token);
    }
    receipts_map.emplace(
        room_id,
        pcp::types::HaveSentRoom<pcp::types::MultiWriterStreamToken>(
            status.status, std::move(parsed_token)));
  }

  std::map<std::string, pcp::types::HaveSentRoom<int64_t>> account_data_map;
  for (const auto& [room_id, status] : account_data.statuses()) {
    std::optional<int64_t> parsed_token;
    if (status.last_token.has_value()) {
      parsed_token = parse_int64_strict(*status.last_token);
    }
    account_data_map.emplace(
        room_id,
        pcp::types::HaveSentRoom<int64_t>(status.status, parsed_token));
  }

  std::map<std::string,
           pcp::types::HaveSentRoom<pcp::types::MultiWriterStreamToken>>
      sticky_map;
  for (const auto& [room_id, status] : sticky_events.statuses()) {
    std::optional<pcp::types::MultiWriterStreamToken> parsed_token;
    if (status.last_token.has_value()) {
      parsed_token = pcp::types::MultiWriterStreamToken::parse(
          resolver, *status.last_token);
    }
    sticky_map.emplace(
        room_id,
        pcp::types::HaveSentRoom<pcp::types::MultiWriterStreamToken>(
            status.status, std::move(parsed_token)));
  }

  return pcp::types::PerConnectionState{
      .last_used_ts = last_used_ts,
      .rooms = pcp::types::RoomStatusMap<pcp::types::RoomStreamToken>(
          std::move(rooms_map)),
      .receipts = pcp::types::RoomStatusMap<pcp::types::MultiWriterStreamToken>(
          std::move(receipts_map)),
      .account_data =
          pcp::types::RoomStatusMap<int64_t>(std::move(account_data_map)),
      .sticky_events =
          pcp::types::RoomStatusMap<pcp::types::MultiWriterStreamToken>(
              std::move(sticky_map)),
      .room_configs = room_configs,
  };
}

// ============================================================================
// SlidingSyncStore::DbInstanceMapResolver
// ============================================================================

SlidingSyncStore::DbInstanceMapResolver::DbInstanceMapResolver(
    std::shared_ptr<DatabasePool> db_pool)
    : db_pool_(std::move(db_pool)) {}

std::string SlidingSyncStore::DbInstanceMapResolver::get_name_from_instance_id(
    std::int64_t instance_id) const {
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (auto it = id_to_name_.find(instance_id); it != id_to_name_.end()) {
      return it->second;
    }
  }

  auto result = db_pool_->simple_select_one_onecol(
      "instance_map",
      SqlKeyValues{{"instance_id", SqlValue(instance_id)}},
      "instance_name",
      /*allow_none=*/true,
      "get_name_from_instance_id");

  if (!result.has_value() || sql_is_null(*result)) {
    throw std::runtime_error("Unknown instance_id: " +
                             std::to_string(instance_id));
  }

  std::string name = sql_as_str(*result);
  {
    std::lock_guard<std::mutex> lock(mutex_);
    id_to_name_[instance_id] = name;
    name_to_id_[name] = instance_id;
  }
  return name;
}

std::int64_t SlidingSyncStore::DbInstanceMapResolver::get_id_for_instance(
    std::string_view instance_name) const {
  const std::string name(instance_name);
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (auto it = name_to_id_.find(name); it != name_to_id_.end()) {
      return it->second;
    }
  }

  const int64_t instance_id = db_pool_->run_interaction(
      "get_id_for_instance",
      [&name](LoggingTransaction& txn) -> int64_t {
        auto existing = txn.simple_select_one_onecol_txn(
            "instance_map",
            SqlKeyValues{{"instance_name", SqlValue(name)}},
            "instance_id",
            /*allow_none=*/true);
        if (existing.has_value() && !sql_is_null(*existing)) {
          return sql_as_int(*existing);
        }

        // Гарантируем вставку без гонки при параллельном обращении воркеров.
        txn.execute(
            "INSERT INTO instance_map (instance_name) VALUES (?) "
            "ON CONFLICT (instance_name) DO NOTHING",
            SqlParams{SqlValue(name)});

        auto inserted = txn.simple_select_one_onecol_txn(
            "instance_map",
            SqlKeyValues{{"instance_name", SqlValue(name)}},
            "instance_id",
            /*allow_none=*/false);
        return sql_as_int(*inserted);
      });

  {
    std::lock_guard<std::mutex> lock(mutex_);
    id_to_name_[instance_id] = name;
    name_to_id_[name] = instance_id;
  }
  return instance_id;
}

// ============================================================================
// SlidingSyncStore — конструкторы, деструктор, инициализация
// ============================================================================

SlidingSyncStore::SlidingSyncStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates,
    const pcp::types::InstanceMapResolver* instance_map_resolver)
    : SQLBaseStore(std::move(database),
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      external_resolver_(instance_map_resolver),
      db_resolver_(std::make_unique<DbInstanceMapResolver>(db_pool_)),
      alive_flag_(std::make_shared<std::atomic<bool>>(true)) {
  init_caches_and_timers(updates);
}

SlidingSyncStore::SlidingSyncStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates,
    const pcp::types::InstanceMapResolver* instance_map_resolver)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      external_resolver_(instance_map_resolver),
      db_resolver_(std::make_unique<DbInstanceMapResolver>(db_pool_)),
      alive_flag_(std::make_shared<std::atomic<bool>>(true)) {
  init_caches_and_timers(updates);
}

SlidingSyncStore::SlidingSyncStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates,
    const pcp::types::InstanceMapResolver* instance_map_resolver)
    : SQLBaseStore(std::move(database),
                   clock,
                   std::move(server_name),
                   std::move(cache_invalidation_stream)),
      external_resolver_(instance_map_resolver),
      db_resolver_(std::make_unique<DbInstanceMapResolver>(db_pool_)),
      alive_flag_(std::make_shared<std::atomic<bool>>(true)) {
  init_caches_and_timers(updates);
}

SlidingSyncStore::~SlidingSyncStore() {
  if (alive_flag_) {
    alive_flag_->store(false, std::memory_order_release);
  }
  if (expiry_looping_call_) {
    expiry_looping_call_->stop();
    expiry_looping_call_.reset();
  }
}

void SlidingSyncStore::init_caches_and_timers(BackgroundUpdater* updates) {
  if (updates != nullptr) {
    register_background_updates(*updates);
  }

  // Кэш `get_and_clear_connection_positions` (@cached(iterable=True, max_entries=100000)).
  pcp::util::caches::LruCacheOptions<ConnectionPosCacheKey,
                                     pcp::types::PerConnectionState>
      conn_opts;
  conn_opts.max_size = 100000;
  conn_opts.clock = clock_;
  conn_opts.server_name = server_name_;
  conn_opts.cache_name = "get_and_clear_connection_positions";
  conn_opts.size_callback = [](const pcp::types::PerConnectionState& state) {
    return std::max<std::size_t>(1, state.size());
  };
  connection_positions_cache_ = std::make_unique<pcp::util::caches::LruCache<
      ConnectionPosCacheKey,
      pcp::types::PerConnectionState>>(std::move(conn_opts));

  register_cache(
      "get_and_clear_connection_positions",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (key.size() == 4) {
                  connection_positions_cache_->invalidate(ConnectionPosCacheKey{
                      sql_as_str(key[0]),
                      sql_as_str(key[1]),
                      sql_as_str(key[2]),
                      sql_as_int(key[3]),
                  });
                } else {
                  connection_positions_cache_->invalidate_all();
                }
              },
          .invalidate_all =
              [this]() { connection_positions_cache_->invalidate_all(); },
      });

  // Кэш снимков членства, инвалидируемый через SQLBaseStore::invalidate_state_caches.
  pcp::util::caches::LruCacheOptions<
      std::string,
      std::map<std::string, pcp::storage::RoomsForUserSlidingSync>>
      snap_opts;
  snap_opts.max_size = 10000;
  snap_opts.clock = clock_;
  snap_opts.server_name = server_name_;
  snap_opts.cache_name =
      "get_sliding_sync_rooms_for_user_from_membership_snapshots";
  snap_opts.size_callback =
      [](const std::map<std::string, pcp::storage::RoomsForUserSlidingSync>& m) {
        return std::max<std::size_t>(1, m.size());
      };
  membership_snapshots_cache_ = std::make_unique<pcp::util::caches::LruCache<
      std::string,
      std::map<std::string, pcp::storage::RoomsForUserSlidingSync>>>(
      std::move(snap_opts));

  register_cache(
      "get_sliding_sync_rooms_for_user_from_membership_snapshots",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty()) {
                  membership_snapshots_cache_->invalidate(sql_as_str(key[0]));
                } else {
                  membership_snapshots_cache_->invalidate_all();
                }
              },
          .invalidate_all =
              [this]() { membership_snapshots_cache_->invalidate_all(); },
      });

  if (config_ != nullptr && config_->worker.run_background_tasks &&
      clock_ != nullptr) {
    auto alive = alive_flag_;
    expiry_looping_call_ = clock_->looping_call(
        [this, alive = std::move(alive)]() {
          if (!alive->load(std::memory_order_acquire)) {
            return;
          }
          delete_old_sliding_sync_connections();
        },
        CONNECTION_EXPIRY_FREQUENCY.as_secs());
  }
}

void SlidingSyncStore::register_background_updates(BackgroundUpdater& updates) {
  updates.register_background_index_update(
      "sliding_sync_connection_room_configs_required_state_id_idx",
      "sliding_sync_connection_room_configs_required_state_id_idx",
      "sliding_sync_connection_room_configs",
      {"required_state_id"});

  updates.register_background_index_update(
      "sliding_sync_membership_snapshots_membership_event_id_idx",
      "sliding_sync_membership_snapshots_membership_event_id_idx",
      "sliding_sync_membership_snapshots",
      {"membership_event_id"});

  updates.register_background_index_update(
      "sliding_sync_membership_snapshots_user_id_stream_ordering",
      "sliding_sync_membership_snapshots_user_id_stream_ordering",
      "sliding_sync_membership_snapshots",
      {"user_id", "event_stream_ordering"},
      /*where_clause=*/std::nullopt,
      /*unique=*/false,
      /*psql_only=*/false,
      /*replaces_index=*/"sliding_sync_membership_snapshots_user_id");

  updates.register_background_index_update(
      "sliding_sync_connections_last_used_ts_idx",
      "sliding_sync_connections_last_used_ts_idx",
      "sliding_sync_connections",
      {"last_used_ts"},
      /*where_clause=*/"last_used_ts IS NOT NULL");

  updates.register_background_index_update(
      "sliding_sync_connection_lazy_members_conn_pos_idx",
      "sliding_sync_connection_lazy_members_conn_pos_idx",
      "sliding_sync_connection_lazy_members",
      {"connection_position"},
      /*where_clause=*/"connection_position IS NOT NULL");
}

void SlidingSyncStore::set_instance_map_resolver(
    const pcp::types::InstanceMapResolver* resolver) noexcept {
  external_resolver_ = resolver;
}

const pcp::types::InstanceMapResolver&
SlidingSyncStore::instance_map_resolver() const {
  if (external_resolver_ != nullptr) {
    return *external_resolver_;
  }
  return *db_resolver_;
}

// ============================================================================
// Bump stamps, снимки членства и сводки комнат Sliding Sync
// ============================================================================

std::optional<int64_t> SlidingSyncStore::get_latest_bump_stamp_for_room(
    const std::string& room_id) {
  auto result = db_pool_->simple_select_one_onecol(
      "sliding_sync_joined_rooms",
      SqlKeyValues{{"room_id", SqlValue(room_id)}},
      "bump_stamp",
      /*allow_none=*/true,
      "get_latest_bump_stamp_for_room");
  if (!result.has_value() || sql_is_null(*result)) {
    return std::nullopt;
  }
  return sql_as_int(*result);
}

std::optional<SlidingSyncJoinedRoomSummary>
SlidingSyncStore::get_joined_room_summary(const std::string& room_id) {
  return db_pool_->run_interaction(
      "get_joined_room_summary",
      [&room_id](LoggingTransaction& txn)
          -> std::optional<SlidingSyncJoinedRoomSummary> {
        txn.execute(
            "SELECT room_id, event_stream_ordering, bump_stamp, room_type, "
            "    room_name, is_encrypted, tombstone_successor_room_id "
            "FROM sliding_sync_joined_rooms "
            "WHERE room_id = ?",
            SqlParams{SqlValue(room_id)});
        auto row = txn.fetchone();
        if (!row.has_value()) {
          return std::nullopt;
        }
        return joined_room_summary_from_row(*row);
      },
      /*db_autocommit=*/true);
}

std::map<std::string, SlidingSyncJoinedRoomSummary>
SlidingSyncStore::get_joined_room_summaries(
    const std::vector<std::string>& room_ids) {
  if (room_ids.empty()) {
    return {};
  }

  return db_pool_->run_interaction(
      "get_joined_room_summaries",
      [&room_ids](LoggingTransaction& txn)
          -> std::map<std::string, SlidingSyncJoinedRoomSummary> {
        auto [in_clause, in_args] =
            make_in_list_sql_clause(txn.database_engine(), "room_id", room_ids);
        const std::string sql =
            "SELECT room_id, event_stream_ordering, bump_stamp, room_type, "
            "    room_name, is_encrypted, tombstone_successor_room_id "
            "FROM sliding_sync_joined_rooms "
            "WHERE " +
            in_clause;
        txn.execute(sql, in_args);

        std::map<std::string, SlidingSyncJoinedRoomSummary> result;
        for (const auto& row : txn.fetchall()) {
          auto summary = joined_room_summary_from_row(row);
          std::string rid = summary.room_id;
          result.emplace(std::move(rid), std::move(summary));
        }
        return result;
      },
      /*db_autocommit=*/true);
}

std::map<std::string, SlidingSyncRoomWithBumpStamp>
SlidingSyncStore::get_rooms_for_user_with_bump_stamp(
    const std::string& user_id) {
  return db_pool_->run_interaction(
      "get_rooms_for_user_with_bump_stamp",
      [&user_id](LoggingTransaction& txn)
          -> std::map<std::string, SlidingSyncRoomWithBumpStamp> {
        // Объединяем актуальный снимок членства с метаданными и bump_stamp
        // активной комнаты; при отсутствии bump_stamp в sliding_sync_joined_rooms
        // (например, для invite/knock/leave) используем event_stream_ordering.
        constexpr std::string_view sql = R"SQL(
            SELECT m.room_id, m.sender, m.membership, m.membership_event_id,
                r.room_version,
                m.event_instance_name, m.event_stream_ordering,
                m.has_known_state,
                COALESCE(j.room_type, m.room_type),
                COALESCE(j.is_encrypted, m.is_encrypted),
                COALESCE(j.bump_stamp, m.event_stream_ordering),
                COALESCE(j.room_name, m.room_name),
                COALESCE(j.tombstone_successor_room_id, m.tombstone_successor_room_id)
            FROM sliding_sync_membership_snapshots AS m
            INNER JOIN rooms AS r USING (room_id)
            LEFT JOIN sliding_sync_joined_rooms AS j
                ON (j.room_id = m.room_id AND m.membership = 'join')
            WHERE m.user_id = ?
                AND m.forgotten = 0
                AND (m.membership != 'leave' OR m.user_id != m.sender)
        )SQL";
        txn.execute(sql, SqlParams{SqlValue(user_id)});

        std::map<std::string, SlidingSyncRoomWithBumpStamp> result;
        for (const auto& row : txn.fetchall()) {
          const std::string room_version = sql_as_str(row[4]);
          // Отфильтровываем неизвестные версии комнат проактивно (roommember.py:1680).
          if (!pcp::api::KNOWN_ROOM_VERSIONS.contains(room_version)) {
            continue;
          }

          SlidingSyncRoomWithBumpStamp item;
          item.membership = pcp::storage::RoomsForUserSlidingSync{
              .room_id = sql_as_str(row[0]),
              .sender = sql_as_opt_str(row[1]),
              .membership = sql_as_str(row[2]),
              .event_id = sql_as_opt_str(row[3]),
              .event_pos = pcp::types::PersistedEventPosition(
                  sql_as_str(row[5]), sql_as_int(row[6])),
              .room_version_id = room_version,
              .has_known_state = sql_as_bool(row[7]),
              .room_type = sql_as_opt_str(row[8]),
              .is_encrypted = sql_as_bool(row[9]),
          };
          item.bump_stamp = sql_as_int(row[10]);
          item.room_name = sql_as_opt_str(row[11]);
          item.tombstone_successor_room_id = sql_as_opt_str(row[12]);

          std::string rid = item.membership.room_id;
          result.emplace(std::move(rid), std::move(item));
        }
        return result;
      },
      /*db_autocommit=*/true);
}

std::map<std::string, pcp::storage::RoomsForUserSlidingSync>
SlidingSyncStore::get_membership_snapshots_for_user(const std::string& user_id) {
  if (auto cached = membership_snapshots_cache_->get(user_id);
      cached.has_value()) {
    return *cached;
  }

  auto result = db_pool_->run_interaction(
      "get_sliding_sync_rooms_for_user_from_membership_snapshots",
      [&user_id](LoggingTransaction& txn)
          -> std::map<std::string, pcp::storage::RoomsForUserSlidingSync> {
        constexpr std::string_view sql = R"SQL(
            SELECT m.room_id, m.sender, m.membership, m.membership_event_id,
                r.room_version,
                m.event_instance_name, m.event_stream_ordering,
                m.has_known_state,
                COALESCE(j.room_type, m.room_type),
                COALESCE(j.is_encrypted, m.is_encrypted)
            FROM sliding_sync_membership_snapshots AS m
            INNER JOIN rooms AS r USING (room_id)
            LEFT JOIN sliding_sync_joined_rooms AS j
                ON (j.room_id = m.room_id AND m.membership = 'join')
            WHERE user_id = ?
                AND m.forgotten = 0
                AND (m.membership != 'leave' OR m.user_id != m.sender)
        )SQL";
        txn.execute(sql, SqlParams{SqlValue(user_id)});

        std::map<std::string, pcp::storage::RoomsForUserSlidingSync> rooms;
        for (const auto& row : txn.fetchall()) {
          const std::string room_version = sql_as_str(row[4]);
          if (!pcp::api::KNOWN_ROOM_VERSIONS.contains(room_version)) {
            continue;
          }
          std::string room_id = sql_as_str(row[0]);
          rooms.emplace(
              room_id,
              pcp::storage::RoomsForUserSlidingSync{
                  .room_id = room_id,
                  .sender = sql_as_opt_str(row[1]),
                  .membership = sql_as_str(row[2]),
                  .event_id = sql_as_opt_str(row[3]),
                  .event_pos = pcp::types::PersistedEventPosition(
                      sql_as_str(row[5]), sql_as_int(row[6])),
                  .room_version_id = room_version,
                  .has_known_state = sql_as_bool(row[7]),
                  .room_type = sql_as_opt_str(row[8]),
                  .is_encrypted = sql_as_bool(row[9]),
              });
        }
        return rooms;
      });

  membership_snapshots_cache_->set(user_id, result);
  return result;
}

std::map<std::string, pcp::storage::RoomsForUserSlidingSync>
SlidingSyncStore::get_self_leave_rooms_after_to_token(
    const std::string& user_id,
    const pcp::types::StreamToken& to_token) {
  return db_pool_->run_interaction(
      "get_sliding_sync_self_leave_rooms_after_to_token",
      [&user_id, &to_token](LoggingTransaction& txn)
          -> std::map<std::string, pcp::storage::RoomsForUserSlidingSync> {
        constexpr std::string_view sql = R"SQL(
            SELECT m.room_id, m.sender, m.membership, m.membership_event_id,
                r.room_version,
                m.event_instance_name, m.event_stream_ordering,
                m.has_known_state,
                m.room_type,
                m.is_encrypted
            FROM sliding_sync_membership_snapshots AS m
            INNER JOIN rooms AS r USING (room_id)
            WHERE user_id = ?
                AND m.forgotten = 0
                AND m.membership = 'leave'
                AND m.user_id = m.sender
                AND (m.event_stream_ordering > ?)
        )SQL";
        const int64_t min_to_token_position = to_token.room_key.stream;
        txn.execute(sql,
                    SqlParams{SqlValue(user_id), SqlValue(min_to_token_position)});

        std::map<std::string, pcp::storage::RoomsForUserSlidingSync>
            room_membership_map;
        for (const auto& row : txn.fetchall()) {
          const std::string room_version = sql_as_str(row[4]);
          if (!pcp::api::KNOWN_ROOM_VERSIONS.contains(room_version)) {
            continue;
          }

          pcp::storage::RoomsForUserSlidingSync room_for_user{
              .room_id = sql_as_str(row[0]),
              .sender = sql_as_opt_str(row[1]),
              .membership = sql_as_str(row[2]),
              .event_id = sql_as_opt_str(row[3]),
              .event_pos = pcp::types::PersistedEventPosition(
                  sql_as_str(row[5]), sql_as_int(row[6])),
              .room_version_id = room_version,
              .has_known_state = sql_as_bool(row[7]),
              .room_type = sql_as_opt_str(row[8]),
              .is_encrypted = sql_as_bool(row[9]),
          };

          // Включаем self-leave только если он произошёл строго после to_token.room_key.
          if (filter_results_by_stream(
                  /*lower_token=*/nullptr,
                  /*upper_token=*/&to_token.room_key,
                  room_for_user.event_pos.instance_name,
                  room_for_user.event_pos.stream)) {
            continue;
          }

          std::string rid = room_for_user.room_id;
          room_membership_map.emplace(std::move(rid), std::move(room_for_user));
        }
        return room_membership_map;
      });
}

void SlidingSyncStore::update_joined_room_bump_stamp_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    int64_t max_stream_ordering,
    std::optional<int64_t> max_bump_stamp) {
  if (max_bump_stamp.has_value()) {
    constexpr std::string_view sql = R"SQL(
        UPDATE sliding_sync_joined_rooms
        SET
            event_stream_ordering = CASE
                WHEN event_stream_ordering IS NULL OR event_stream_ordering < ?
                    THEN ?
                ELSE event_stream_ordering
            END,
            bump_stamp = CASE
                WHEN bump_stamp IS NULL OR bump_stamp < ?
                    THEN ?
                ELSE bump_stamp
            END
        WHERE room_id = ?
    )SQL";
    txn.execute(sql,
                SqlParams{
                    SqlValue(max_stream_ordering),
                    SqlValue(max_stream_ordering),
                    SqlValue(*max_bump_stamp),
                    SqlValue(*max_bump_stamp),
                    SqlValue(room_id),
                });
  } else {
    constexpr std::string_view sql = R"SQL(
        UPDATE sliding_sync_joined_rooms
        SET
            event_stream_ordering = CASE
                WHEN event_stream_ordering IS NULL OR event_stream_ordering < ?
                    THEN ?
                ELSE event_stream_ordering
            END
        WHERE room_id = ?
    )SQL";
    txn.execute(sql,
                SqlParams{
                    SqlValue(max_stream_ordering),
                    SqlValue(max_stream_ordering),
                    SqlValue(room_id),
                });
  }
}

void SlidingSyncStore::upsert_joined_room_summary_txn(
    LoggingTransaction& txn,
    const SlidingSyncJoinedRoomSummary& summary) {
  SqlKeyValues values{
      {"event_stream_ordering", SqlValue(summary.event_stream_ordering)},
      {"bump_stamp", summary.bump_stamp.has_value()
                         ? SqlValue(*summary.bump_stamp)
                         : SqlValue(SQL_NULL)},
      {"room_type", summary.room_type.has_value() ? SqlValue(*summary.room_type)
                                                  : SqlValue(SQL_NULL)},
      {"room_name", summary.room_name.has_value() ? SqlValue(*summary.room_name)
                                                  : SqlValue(SQL_NULL)},
      {"is_encrypted", SqlValue(summary.is_encrypted)},
      {"tombstone_successor_room_id",
       summary.tombstone_successor_room_id.has_value()
           ? SqlValue(*summary.tombstone_successor_room_id)
           : SqlValue(SQL_NULL)},
  };
  txn.simple_upsert_txn("sliding_sync_joined_rooms",
                        SqlKeyValues{{"room_id", SqlValue(summary.room_id)}},
                        values);
}

void SlidingSyncStore::delete_joined_room_summary_txn(
    LoggingTransaction& txn,
    const std::string& room_id) {
  txn.simple_delete_txn("sliding_sync_joined_rooms",
                        SqlKeyValues{{"room_id", SqlValue(room_id)}});
}

void SlidingSyncStore::upsert_membership_snapshot_txn(
    LoggingTransaction& txn,
    const SlidingSyncMembershipSnapshot& snapshot) {
  SqlKeyValues keyvalues{
      {"room_id", SqlValue(snapshot.room_id)},
      {"user_id", SqlValue(snapshot.user_id)},
  };
  SqlKeyValues values{
      {"sender", SqlValue(snapshot.sender)},
      {"membership_event_id", SqlValue(snapshot.membership_event_id)},
      {"membership", SqlValue(snapshot.membership)},
      {"forgotten", SqlValue(static_cast<int64_t>(snapshot.forgotten ? 1 : 0))},
      {"event_stream_ordering", SqlValue(snapshot.event_stream_ordering)},
      {"event_instance_name", SqlValue(snapshot.event_instance_name)},
      {"has_known_state", SqlValue(snapshot.has_known_state)},
      {"room_type", snapshot.room_type.has_value()
                        ? SqlValue(*snapshot.room_type)
                        : SqlValue(SQL_NULL)},
      {"room_name", snapshot.room_name.has_value()
                        ? SqlValue(*snapshot.room_name)
                        : SqlValue(SQL_NULL)},
      {"is_encrypted", SqlValue(snapshot.is_encrypted)},
      {"tombstone_successor_room_id",
       snapshot.tombstone_successor_room_id.has_value()
           ? SqlValue(*snapshot.tombstone_successor_room_id)
           : SqlValue(SQL_NULL)},
  };
  txn.simple_upsert_txn("sliding_sync_membership_snapshots", keyvalues, values);

  txn.call_after([this, uid = snapshot.user_id]() {
    attempt_to_invalidate_cache(
        "get_sliding_sync_rooms_for_user_from_membership_snapshots",
        CacheKey{SqlValue(uid)});
    stream_cache_invalidation(
        "get_sliding_sync_rooms_for_user_from_membership_snapshots",
        CacheKey{SqlValue(uid)});
  });
}

void SlidingSyncStore::set_membership_snapshot_forgotten_txn(
    LoggingTransaction& txn,
    const std::string& user_id,
    const std::string& room_id,
    bool forgotten) {
  txn.simple_update_txn(
      "sliding_sync_membership_snapshots",
      SqlKeyValues{
          {"room_id", SqlValue(room_id)},
          {"user_id", SqlValue(user_id)},
      },
      SqlKeyValues{
          {"forgotten", SqlValue(static_cast<int64_t>(forgotten ? 1 : 0))},
      });

  txn.call_after([this, user_id]() {
    attempt_to_invalidate_cache(
        "get_sliding_sync_rooms_for_user_from_membership_snapshots",
        CacheKey{SqlValue(user_id)});
    stream_cache_invalidation(
        "get_sliding_sync_rooms_for_user_from_membership_snapshots",
        CacheKey{SqlValue(user_id)});
  });
}

// ============================================================================
// Персистентное состояние соединений Sliding Sync (sliding_sync.py)
// ============================================================================

int64_t SlidingSyncStore::persist_per_connection_state(
    const std::string& user_id,
    const std::string& device_id,
    const std::string& conn_id,
    std::optional<int64_t> previous_connection_position,
    const pcp::types::MutablePerConnectionState& per_connection_state) {
  PerConnectionStateDB db_state = PerConnectionStateDB::from_state(
      per_connection_state, instance_map_resolver());

  return db_pool_->run_interaction(
      "persist_per_connection_state",
      [this,
       &user_id,
       &device_id,
       &conn_id,
       previous_connection_position,
       &db_state](LoggingTransaction& txn) -> int64_t {
        return persist_per_connection_state_txn(txn,
                                                user_id,
                                                device_id,
                                                conn_id,
                                                previous_connection_position,
                                                db_state);
      });
}

int64_t SlidingSyncStore::persist_per_connection_state_txn(
    LoggingTransaction& txn,
    const std::string& user_id,
    const std::string& device_id,
    const std::string& conn_id,
    std::optional<int64_t> previous_connection_position,
    const PerConnectionStateDB& per_connection_state) {
  // 1. Получаем (или пересоздаём) `connection_key`, связанный с позицией соединения.
  int64_t connection_key = 0;
  if (previous_connection_position.has_value()) {
    std::string lock_clause;
    if (database_engine_->is_postgres()) {
      // Блокируем строку соединения заранее, чтобы избежать deadlock при параллельных
      // INSERT INTO sliding_sync_connection_lazy_members по уникальному индексу
      // (connection_key, room_id, user_id).
      lock_clause = "FOR NO KEY UPDATE OF sliding_sync_connections";
    }

    // `previous_connection_position` поступает от клиента — проверяем принадлежность.
    const std::string sql =
        "SELECT connection_key "
        "FROM sliding_sync_connection_positions "
        "INNER JOIN sliding_sync_connections USING (connection_key) "
        "WHERE connection_position = ? "
        "    AND user_id = ? AND effective_device_id = ? AND conn_id = ? " +
        lock_clause;
    txn.execute(sql,
                SqlParams{
                    SqlValue(*previous_connection_position),
                    SqlValue(user_id),
                    SqlValue(device_id),
                    SqlValue(conn_id),
                });
    auto row = txn.fetchone();
    if (!row.has_value()) {
      throw pcp::api::SlidingSyncUnknownPosition();
    }
    connection_key = sql_as_int((*row)[0]);
  } else {
    // Перезапускаем соединение: удаляем предыдущие данные (зависимые таблицы
    // очистятся автоматически через ON DELETE CASCADE).
    txn.simple_delete_txn("sliding_sync_connections",
                          SqlKeyValues{
                              {"user_id", SqlValue(user_id)},
                              {"effective_device_id", SqlValue(device_id)},
                              {"conn_id", SqlValue(conn_id)},
                          });

    const int64_t now_ms = clock_->time_msec();
    SqlRow inserted = txn.simple_insert_returning_txn(
        "sliding_sync_connections",
        SqlKeyValues{
            {"user_id", SqlValue(user_id)},
            {"effective_device_id", SqlValue(device_id)},
            {"conn_id", SqlValue(conn_id)},
            {"created_ts", SqlValue(now_ms)},
            {"last_used_ts", SqlValue(now_ms)},
        },
        {"connection_key"});
    connection_key = sql_as_int(inserted[0]);
  }

  // 2. Создаём новую запись `connection_position` для сохраняемых обновлений.
  SqlRow pos_row = txn.simple_insert_returning_txn(
      "sliding_sync_connection_positions",
      SqlKeyValues{
          {"connection_key", SqlValue(connection_key)},
          {"created_ts", SqlValue(clock_->time_msec())},
      },
      {"connection_position"});
  const int64_t connection_position = sql_as_int(pos_row[0]);

  // 3. Дедуплицируем JSON `required_state` в рамках соединения.
  std::unordered_map<std::string, int64_t> required_state_to_id;
  if (previous_connection_position.has_value()) {
    auto existing_rows = txn.simple_select_list_txn(
        "sliding_sync_connection_required_state",
        SqlKeyValues{{"connection_key", SqlValue(connection_key)}},
        {"required_state_id", "required_state"});
    for (const auto& row : existing_rows) {
      required_state_to_id.emplace(sql_as_str(row[1]), sql_as_int(row[0]));
    }
  }

  std::unordered_map<std::string, int64_t> room_to_state_ids;
  std::map<std::string, std::vector<std::string>> unique_required_state;
  for (const auto& [room_id, room_state] : per_connection_state.room_configs) {
    std::string serialized_state =
        serialize_required_state_map(room_state.required_state_map);

    if (auto it = required_state_to_id.find(serialized_state);
        it != required_state_to_id.end()) {
      room_to_state_ids.emplace(room_id, it->second);
    } else {
      unique_required_state[std::move(serialized_state)].push_back(room_id);
    }
  }

  // Вставляем новые уникальные JSON-конфигурации `required_state`.
  for (const auto& [serialized_required_state, room_ids] :
       unique_required_state) {
    SqlRow inserted = txn.simple_insert_returning_txn(
        "sliding_sync_connection_required_state",
        SqlKeyValues{
            {"connection_key", SqlValue(connection_key)},
            {"required_state", SqlValue(serialized_required_state)},
        },
        {"required_state_id"});
    const int64_t required_state_id = sql_as_int(inserted[0]);
    for (const auto& room_id : room_ids) {
      room_to_state_ids.emplace(room_id, required_state_id);
    }
  }

  // 4. Копируем состояние из предыдущей позиции (изменённые строки будут перезаписаны ниже).
  if (previous_connection_position.has_value()) {
    constexpr std::string_view copy_streams_sql = R"SQL(
        INSERT INTO sliding_sync_connection_streams
        (connection_position, stream, room_id, room_status, last_token)
        SELECT ?, stream, room_id, room_status, last_token
        FROM sliding_sync_connection_streams
        WHERE connection_position = ?
    )SQL";
    txn.execute(copy_streams_sql,
                SqlParams{
                    SqlValue(connection_position),
                    SqlValue(*previous_connection_position),
                });

    constexpr std::string_view copy_configs_sql = R"SQL(
        INSERT INTO sliding_sync_connection_room_configs
        (connection_position, room_id, timeline_limit, required_state_id)
        SELECT ?, room_id, timeline_limit, required_state_id
        FROM sliding_sync_connection_room_configs
        WHERE connection_position = ?
    )SQL";
    txn.execute(copy_configs_sql,
                SqlParams{
                    SqlValue(connection_position),
                    SqlValue(*previous_connection_position),
                });
  }

  // 5. Выполняем upsert изменений по всем потокам (rooms, receipts, account_data, sticky_events).
  std::vector<SqlParams> stream_key_values;
  std::vector<SqlParams> stream_value_values;

  auto append_stream =
      [&](std::string_view stream_name,
          const pcp::types::RoomStatusMap<std::string>& status_map) {
        for (const auto& [room_id, have_sent_room] : status_map.statuses()) {
          stream_key_values.push_back(SqlParams{
              SqlValue(connection_position),
              SqlValue(std::string(stream_name)),
              SqlValue(room_id),
          });
          stream_value_values.push_back(SqlParams{
              SqlValue(std::string(pcp::types::have_sent_room_flag_to_string(
                  have_sent_room.status))),
              have_sent_room.last_token.has_value()
                  ? SqlValue(*have_sent_room.last_token)
                  : SqlValue(SQL_NULL),
          });
        }
      };

  append_stream("rooms", per_connection_state.rooms);
  append_stream("receipts", per_connection_state.receipts);
  append_stream("account_data", per_connection_state.account_data);
  append_stream("sticky_events", per_connection_state.sticky_events);

  if (!stream_key_values.empty()) {
    txn.simple_upsert_many_txn(
        "sliding_sync_connection_streams",
        {"connection_position", "stream", "room_id"},
        stream_key_values,
        {"room_status", "last_token"},
        stream_value_values);
  }

  // 6. Выполняем upsert изменений конфигураций комнат.
  // Поле `RoomSyncConfig.sticky_events` намеренно не сохраняется: оно относится
  // только к текущему запросу, тогда как статус доставки отслеживается в
  // `PerConnectionState.sticky_events`.
  std::vector<SqlParams> config_keys;
  std::vector<SqlParams> config_values;
  config_keys.reserve(per_connection_state.room_configs.size());
  config_values.reserve(per_connection_state.room_configs.size());
  for (const auto& [room_id, room_config] : per_connection_state.room_configs) {
    config_keys.push_back(SqlParams{
        SqlValue(connection_position),
        SqlValue(room_id),
    });
    config_values.push_back(SqlParams{
        SqlValue(room_config.timeline_limit),
        SqlValue(room_to_state_ids.at(room_id)),
    });
  }

  if (!config_keys.empty()) {
    txn.simple_upsert_many_txn(
        "sliding_sync_connection_room_configs",
        {"connection_position", "room_id"},
        config_keys,
        {"timeline_limit", "required_state_id"},
        config_values);
  }

  // 7. Сохраняем изменения ленивых участников соединения.
  persist_sliding_sync_connection_lazy_members_txn(
      txn,
      connection_key,
      connection_position,
      per_connection_state.room_lazy_membership);

  return connection_position;
}

pcp::types::PerConnectionState
SlidingSyncStore::get_and_clear_connection_positions(
    const std::string& user_id,
    const std::string& device_id,
    const std::string& conn_id,
    int64_t connection_position) {
  const ConnectionPosCacheKey cache_key{
      user_id, device_id, conn_id, connection_position};
  if (auto cached = connection_positions_cache_->get(cache_key);
      cached.has_value()) {
    return cached->copy();
  }

  PerConnectionStateDB per_connection_state_db = db_pool_->run_interaction(
      "get_and_clear_connection_positions",
      [this, &user_id, &device_id, &conn_id, connection_position](
          LoggingTransaction& txn) -> PerConnectionStateDB {
        return get_and_clear_connection_positions_txn(
            txn, user_id, device_id, conn_id, connection_position);
      });

  pcp::types::PerConnectionState state =
      per_connection_state_db.to_state(instance_map_resolver());
  connection_positions_cache_->set(cache_key, state);
  return state;
}

PerConnectionStateDB
SlidingSyncStore::get_and_clear_connection_positions_txn(
    LoggingTransaction& txn,
    const std::string& user_id,
    const std::string& device_id,
    const std::string& conn_id,
    int64_t connection_position) {
  // Проверяем, что переданный клиентом `connection_position` принадлежит ему.
  constexpr std::string_view select_conn_sql = R"SQL(
      SELECT connection_key, last_used_ts
      FROM sliding_sync_connection_positions
      INNER JOIN sliding_sync_connections USING (connection_key)
      WHERE
          connection_position = ?
          AND user_id = ? AND effective_device_id = ? AND conn_id = ?
  )SQL";
  txn.execute(select_conn_sql,
              SqlParams{
                  SqlValue(connection_position),
                  SqlValue(user_id),
                  SqlValue(device_id),
                  SqlValue(conn_id),
              });
  auto conn_row = txn.fetchone();
  if (!conn_row.has_value()) {
    throw pcp::api::SlidingSyncUnknownPosition();
  }

  const int64_t connection_key = sql_as_int((*conn_row)[0]);
  const std::optional<int64_t> last_used_ts = sql_as_opt_int((*conn_row)[1]);

  // Обновляем `last_used_ts`, только если прошло больше UPDATE_INTERVAL_LAST_USED_TS.
  const int64_t now_ms = clock_->time_msec();
  if (!last_used_ts.has_value() ||
      now_ms - *last_used_ts > UPDATE_INTERVAL_LAST_USED_TS.as_millis()) {
    txn.simple_update_txn(
        "sliding_sync_connections",
        SqlKeyValues{{"connection_key", SqlValue(connection_key)}},
        SqlKeyValues{{"last_used_ts", SqlValue(now_ms)}});
  }

  // Клиент подтвердил получение данной позиции — удаляем все остальные позиции.
  // Дальнейший код опирается на то, что `connection_position` осталась единственной.
  constexpr std::string_view delete_other_pos_sql = R"SQL(
      DELETE FROM sliding_sync_connection_positions
      WHERE connection_key = ? AND connection_position != ?
  )SQL";
  txn.execute(delete_other_pos_sql,
              SqlParams{SqlValue(connection_key), SqlValue(connection_position)});

  // Переводим записи ленивых участников этой позиции в `connection_position = NULL`,
  // чтобы они применялись ко всем будущим позициям соединения.
  txn.simple_update_txn(
      "sliding_sync_connection_lazy_members",
      SqlKeyValues{
          {"connection_key", SqlValue(connection_key)},
          {"connection_position", SqlValue(connection_position)},
      },
      SqlKeyValues{{"connection_position", SqlValue(SQL_NULL)}});

  // Загружаем все записи `required_state` данного соединения.
  auto req_state_rows = txn.simple_select_list_txn(
      "sliding_sync_connection_required_state",
      SqlKeyValues{{"connection_key", SqlValue(connection_key)}},
      {"required_state_id", "required_state"});

  std::unordered_map<int64_t, std::map<std::string, std::set<std::string>>>
      stored_required_state_id_maps;
  for (const auto& row : req_state_rows) {
    const int64_t required_state_id = sql_as_int(row[0]);
    auto& state_map = stored_required_state_id_maps[required_state_id];
    const pcp::Json parsed = db_to_json(row[1]);
    if (parsed.is_array()) {
      for (const auto& pair_json : parsed) {
        if (pair_json.is_array() && pair_json.size() == 2) {
          state_map[pair_json[0].get<std::string>()].insert(
              pair_json[1].get<std::string>());
        }
      }
    }
  }

  // Загружаем конфигурации комнат для оставшейся позиции.
  auto room_config_rows = txn.simple_select_list_txn(
      "sliding_sync_connection_room_configs",
      SqlKeyValues{{"connection_position", SqlValue(connection_position)}},
      {"room_id", "timeline_limit", "required_state_id"});

  std::map<std::string, pcp::types::RoomSyncConfig> room_configs;
  std::unordered_set<int64_t> used_required_state_ids;
  used_required_state_ids.reserve(room_config_rows.size());
  for (const auto& row : room_config_rows) {
    const std::string room_id = sql_as_str(row[0]);
    const int64_t timeline_limit = sql_as_int(row[1]);
    const int64_t required_state_id = sql_as_int(row[2]);
    used_required_state_ids.insert(required_state_id);

    // `RoomSyncConfig.sticky_events` не сохраняется и остаётся false по умолчанию.
    room_configs.emplace(
        room_id,
        pcp::types::RoomSyncConfig{
            .timeline_limit = timeline_limit,
            .required_state_map =
                stored_required_state_id_maps[required_state_id],
            .sticky_events = false,
        });
  }

  // Очищаем `required_state_id`, на которые больше не ссылается ни одна комната.
  std::vector<SqlParams> unused_required_state_rows;
  for (const auto& [req_id, state_map] : stored_required_state_id_maps) {
    (void)state_map;
    if (!used_required_state_ids.contains(req_id)) {
      unused_required_state_rows.push_back(
          SqlParams{SqlValue(connection_key), SqlValue(req_id)});
    }
  }
  if (!unused_required_state_rows.empty()) {
    txn.simple_delete_many_batch_txn(
        "sliding_sync_connection_required_state",
        {"connection_key", "required_state_id"},
        unused_required_state_rows);
  }

  // Загружаем покомнатные статусы потоков.
  std::map<std::string, pcp::types::HaveSentRoom<std::string>> rooms_map;
  std::map<std::string, pcp::types::HaveSentRoom<std::string>> receipts_map;
  std::map<std::string, pcp::types::HaveSentRoom<std::string>> account_data_map;
  std::map<std::string, pcp::types::HaveSentRoom<std::string>> sticky_map;

  auto stream_rows = txn.simple_select_list_txn(
      "sliding_sync_connection_streams",
      SqlKeyValues{{"connection_position", SqlValue(connection_position)}},
      {"stream", "room_id", "room_status", "last_token"});

  for (const auto& row : stream_rows) {
    const std::string stream = sql_as_str(row[0]);
    const std::string room_id = sql_as_str(row[1]);
    const std::string room_status_str = sql_as_str(row[2]);
    const std::optional<std::string> last_token = sql_as_opt_str(row[3]);

    const auto flag_opt =
        pcp::types::have_sent_room_flag_from_string(room_status_str);
    if (!flag_opt.has_value()) {
      pcp::logging::get_logger("synapse.storage.databases.main.sliding_sync")
          ->warning("Unrecognized sliding sync room_status in DB: " +
                    room_status_str);
      continue;
    }

    pcp::types::HaveSentRoom<std::string> have_sent_room(*flag_opt, last_token);
    if (stream == "rooms") {
      rooms_map.emplace(room_id, std::move(have_sent_room));
    } else if (stream == "receipts") {
      receipts_map.emplace(room_id, std::move(have_sent_room));
    } else if (stream == "account_data") {
      account_data_map.emplace(room_id, std::move(have_sent_room));
    } else if (stream == "sticky_events") {
      sticky_map.emplace(room_id, std::move(have_sent_room));
    } else {
      // Игнорируем неизвестные потоки ради прямой совместимости.
      pcp::logging::get_logger("synapse.storage.databases.main.sliding_sync")
          ->warning("Unrecognized sliding sync stream in DB '" + stream + "'");
    }
  }

  return PerConnectionStateDB{
      .last_used_ts = last_used_ts,
      .rooms = pcp::types::RoomStatusMap<std::string>(std::move(rooms_map)),
      .receipts =
          pcp::types::RoomStatusMap<std::string>(std::move(receipts_map)),
      .account_data =
          pcp::types::RoomStatusMap<std::string>(std::move(account_data_map)),
      .sticky_events =
          pcp::types::RoomStatusMap<std::string>(std::move(sticky_map)),
      .room_configs = std::move(room_configs),
      .room_lazy_membership = {},
  };
}

std::map<std::string, int64_t>
SlidingSyncStore::get_sliding_sync_connection_lazy_members(
    int64_t connection_position,
    const std::string& room_id,
    const std::set<std::string>& user_ids) {
  std::vector<std::string> user_vec(user_ids.begin(), user_ids.end());
  return get_sliding_sync_connection_lazy_members(
      connection_position, room_id, user_vec);
}

std::map<std::string, int64_t>
SlidingSyncStore::get_sliding_sync_connection_lazy_members(
    int64_t connection_position,
    const std::string& room_id,
    const std::vector<std::string>& user_ids) {
  if (user_ids.empty()) {
    return {};
  }

  return db_pool_->run_interaction(
      "get_sliding_sync_connection_lazy_members",
      [connection_position, &room_id, &user_ids](LoggingTransaction& txn)
          -> std::map<std::string, int64_t> {
        auto [user_clause, user_args] = make_in_list_sql_clause(
            txn.database_engine(), "user_id", user_ids);

        const std::string sql =
            "SELECT user_id, members.connection_position, last_seen_ts "
            "FROM sliding_sync_connection_lazy_members AS members "
            "INNER JOIN sliding_sync_connection_positions AS pos "
            "    USING (connection_key) "
            "WHERE pos.connection_position = ? AND room_id = ? AND " +
            user_clause;

        SqlParams params;
        params.reserve(2 + user_args.size());
        params.emplace_back(connection_position);
        params.emplace_back(room_id);
        for (const auto& arg : user_args) {
          params.push_back(arg);
        }

        txn.execute(sql, params);

        // Отфильтровываем записи, относящиеся к ответвлённым (forked) позициям.
        // Записи с `connection_position IS NULL` действуют для всех позиций соединения.
        std::map<std::string, int64_t> result;
        for (const auto& row : txn.fetchall()) {
          const std::optional<int64_t> db_conn_pos = sql_as_opt_int(row[1]);
          if (!db_conn_pos.has_value() || *db_conn_pos == connection_position) {
            result.emplace(sql_as_str(row[0]), sql_as_int(row[2]));
          }
        }
        return result;
      },
      /*db_autocommit=*/true);
}

void SlidingSyncStore::persist_sliding_sync_connection_lazy_members_txn(
    LoggingTransaction& txn,
    int64_t connection_key,
    int64_t new_connection_position,
    const std::map<std::string, pcp::types::RoomLazyMembershipChanges>&
        all_changes) {
  const int64_t now_ms = clock_->time_msec();

  // Собираем записи для вставки/обновления `last_seen_ts`.
  std::vector<SqlParams> to_update_args;
  for (const auto& [room_id, room_changes] : all_changes) {
    const auto user_ids_to_update =
        room_changes.get_returned_user_ids_to_update(*clock_);
    for (const auto& user_id : user_ids_to_update) {
      to_update_args.push_back(SqlParams{
          SqlValue(connection_key),
          SqlValue(new_connection_position),
          SqlValue(room_id),
          SqlValue(user_id),
          SqlValue(now_ms),
      });
    }
  }

  if (!to_update_args.empty()) {
    // Upsert с игнорированием конфликтов, если существующая запись относится
    // к другой (forked) позиции соединения.
    if (database_engine_->is_postgres()) {
      constexpr std::string_view pg_sql = R"SQL(
          INSERT INTO sliding_sync_connection_lazy_members
          (connection_key, connection_position, room_id, user_id, last_seen_ts)
          VALUES ?
          ON CONFLICT (connection_key, room_id, user_id)
          DO UPDATE SET last_seen_ts = EXCLUDED.last_seen_ts
          WHERE sliding_sync_connection_lazy_members.connection_position IS NULL
              OR sliding_sync_connection_lazy_members.connection_position = EXCLUDED.connection_position
      )SQL";
      txn.execute_values(pg_sql, to_update_args, std::nullopt, /*fetch=*/false);
    } else {
      constexpr std::string_view sqlite_sql = R"SQL(
          INSERT INTO sliding_sync_connection_lazy_members
          (connection_key, connection_position, room_id, user_id, last_seen_ts)
          VALUES (?, ?, ?, ?, ?)
          ON CONFLICT (connection_key, room_id, user_id)
          DO UPDATE SET last_seen_ts = EXCLUDED.last_seen_ts
          WHERE sliding_sync_connection_lazy_members.connection_position IS NULL
              OR sliding_sync_connection_lazy_members.connection_position = EXCLUDED.connection_position
      )SQL";
      txn.execute_batch(sqlite_sql, to_update_args);
    }
  }

  // Удаляем инвалидированные записи по всем веткам соединения.
  std::vector<SqlParams> to_remove_values;
  for (const auto& [room_id, room_changes] : all_changes) {
    for (const auto& user_id : room_changes.invalidated_user_ids) {
      to_remove_values.push_back(SqlParams{
          SqlValue(connection_key),
          SqlValue(room_id),
          SqlValue(user_id),
      });
    }
  }

  if (!to_remove_values.empty()) {
    txn.simple_delete_many_batch_txn(
        "sliding_sync_connection_lazy_members",
        {"connection_key", "room_id", "user_id"},
        to_remove_values);
  }
}

void SlidingSyncStore::delete_old_sliding_sync_connections() {
  pcp::metrics::run_as_background_process(
      "delete_old_sliding_sync_connections",
      server_name_,
      [this]() {
        const int64_t cutoff_ts =
            clock_->time_msec() - CONNECTION_EXPIRY.as_millis();
        db_pool_->run_interaction(
            "delete_old_sliding_sync_connections",
            [cutoff_ts](LoggingTransaction& txn) {
              constexpr std::string_view sql = R"SQL(
                  DELETE FROM sliding_sync_connections
                  WHERE last_used_ts IS NOT NULL AND last_used_ts < ?
              )SQL";
              txn.execute(sql, SqlParams{SqlValue(cutoff_ts)});
            });
      });
}

void SlidingSyncStore::invalidate_connection_positions_cache(
    const std::optional<ConnectionPosCacheKey>& key) {
  if (!key.has_value()) {
    connection_positions_cache_->invalidate_all();
  } else {
    connection_positions_cache_->invalidate(*key);
  }
}

}  // namespace pcp::storage::main
