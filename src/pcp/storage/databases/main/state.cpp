// Реализация хранилищ состояния комнат и дельт текущего состояния в основной БД:
// StateWorkerStore, MainStateBackgroundUpdateStore, StateStore и StateDeltasStore.
// Перевод synapse/storage/databases/main/state.py и
// synapse/storage/databases/main/state_deltas.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/storage/databases/main/state.hpp"

#include "pcp/util/stringutils.hpp"

#include <algorithm>
#include <array>
#include <stdexcept>
#include <tuple>

namespace pcp::storage::main {

namespace {

std::shared_ptr<pcp::logging::Logger> main_state_logger() {
  return pcp::logging::get_logger("synapse.storage.databases.main.state");
}

std::shared_ptr<pcp::logging::Logger> state_deltas_logger() {
  return pcp::logging::get_logger("synapse.storage.databases.main.state_deltas");
}

// Извлекает строковое представление ключа кэша из CacheKey.
std::optional<std::string> cache_key_as_string(const CacheKey& key,
                                               std::size_t idx) {
  if (idx >= key.size() || sql_is_null(key[idx])) {
    return std::nullopt;
  }
  return sql_as_str(key[idx]);
}

// Строит параметризованное SQL-условие на границы токена (from_token, to_token] для stream_id.
std::pair<std::string, SqlParams> build_from_clause(
    const std::optional<pcp::types::RoomStreamToken>& from_token) {
  if (!from_token.has_value()) {
    return {"", {}};
  }
  return {"AND ? < stream_id", SqlParams{from_token->stream}};
}

std::pair<std::string, SqlParams> build_to_clause(
    const std::optional<pcp::types::RoomStreamToken>& to_token) {
  if (!to_token.has_value()) {
    return {"", {}};
  }
  return {"AND stream_id <= ?", SqlParams{to_token->get_max_stream_pos()}};
}

// Преобразует множество или вектор строк в SqlParams.
template <typename Range>
SqlParams to_sql_params(const Range& items) {
  SqlParams params;
  params.reserve(items.size());
  for (const auto& item : items) {
    params.emplace_back(item);
  }
  return params;
}

}  // namespace

// ============================================================================
// Свободные вспомогательные функции
// ============================================================================

pcp::api::RoomVersion retrieve_and_check_room_version(
    const std::string& room_id, std::string_view room_version_id) {
  auto version = pcp::api::KNOWN_ROOM_VERSIONS.get(room_version_id);
  if (!version.has_value()) {
    throw pcp::api::UnsupportedRoomVersionError(
        "Room " + room_id + " has an unknown room version " +
        std::string(room_version_id));
  }
  return *version;
}

bool filter_results_by_stream(
    const std::optional<pcp::types::RoomStreamToken>& from_token,
    const std::optional<pcp::types::RoomStreamToken>& to_token,
    const std::optional<std::string>& instance_name,
    std::int64_t stream_id) noexcept {
  // Исторические строки без instance_name относятся к процессу "master".
  const std::optional<std::string> normalized_instance =
      (instance_name.has_value() && !instance_name->empty())
          ? instance_name
          : std::optional<std::string>(
                std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME));

  const pcp::types::AbstractMultiWriterStreamToken* low_ptr =
      from_token.has_value() ? &(*from_token) : nullptr;
  const pcp::types::AbstractMultiWriterStreamToken* high_ptr =
      to_token.has_value() ? &(*to_token) : nullptr;

  return pcp::types::MultiWriterStreamToken::is_stream_position_in_range(
      low_ptr, high_ptr, normalized_instance, stream_id);
}

// ============================================================================
// StateMapWrapper
// ============================================================================

void StateMapWrapper::ensure_key_in_filter(const Key& key) const {
  if (!state_filter_.contains(key)) {
    throw std::runtime_error(
        "State map was filtered and doesn't include: (" + key.first + ", " +
        key.second + ")");
  }
}

const std::string& StateMapWrapper::at(const Key& key) const {
  ensure_key_in_filter(key);
  return values_.at(key);
}

std::optional<std::string> StateMapWrapper::get(const Key& key) const {
  ensure_key_in_filter(key);
  const auto it = values_.find(key);
  if (it == values_.end()) {
    return std::nullopt;
  }
  return it->second;
}

std::string StateMapWrapper::get_or(const Key& key,
                                    const std::string& default_value) const {
  ensure_key_in_filter(key);
  const auto it = values_.find(key);
  if (it == values_.end()) {
    return default_value;
  }
  return it->second;
}

bool StateMapWrapper::contains(const Key& key) const {
  ensure_key_in_filter(key);
  return values_.find(key) != values_.end();
}

// ============================================================================
// StateWorkerStore
// ============================================================================

StateWorkerStore::StateWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    StateStoreHooks hooks,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      instance_name_(config.worker.instance_name),
      hooks_(std::move(hooks)),
      room_version_id_cache_(
          10000, clock, server_name_, std::string("get_room_version_id")),
      room_type_cache_(
          10000, clock, server_name_, std::string("get_room_type")),
      room_encryption_cache_(
          10000, clock, server_name_, std::string("get_room_encryption")),
      partial_current_state_ids_cache_(
          pcp::util::caches::LruCacheOptions<
              std::string, pcp::types::StateMap<std::string>>{
              .max_size = 100000,
              .clock = &clock,
              .server_name = server_name_,
              .cache_name = std::string("get_partial_current_state_ids"),
              .size_callback =
                  [](const pcp::types::StateMap<std::string>& m) -> std::size_t {
                return m.size();
              },
              .metrics_collection_callback = nullptr,
              .apply_cache_factor_from_config = true,
              .prune_unread_entries = true,
              .extra_index_cb = nullptr,
          }),
      current_state_event_id_cache_(
          pcp::util::caches::LruCacheOptions<
              std::vector<std::string>, std::optional<std::string>>{
              .max_size = 100000,
              .clock = &clock,
              .server_name = server_name_,
              .cache_name = std::string("_get_current_state_event_id"),
              .size_callback = nullptr,
              .metrics_collection_callback = nullptr,
              .apply_cache_factor_from_config = true,
              .prune_unread_entries = true,
              .extra_index_cb = nullptr,
          }),
      state_group_for_event_cache_(
          50000, clock, server_name_, std::string("_get_state_group_for_event")) {
  register_state_worker_caches();
}

StateWorkerStore::StateWorkerStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    StateStoreHooks hooks,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      instance_name_(config.worker.instance_name),
      hooks_(std::move(hooks)),
      room_version_id_cache_(
          10000, clock, server_name_, std::string("get_room_version_id")),
      room_type_cache_(
          10000, clock, server_name_, std::string("get_room_type")),
      room_encryption_cache_(
          10000, clock, server_name_, std::string("get_room_encryption")),
      partial_current_state_ids_cache_(
          pcp::util::caches::LruCacheOptions<
              std::string, pcp::types::StateMap<std::string>>{
              .max_size = 100000,
              .clock = &clock,
              .server_name = server_name_,
              .cache_name = std::string("get_partial_current_state_ids"),
              .size_callback =
                  [](const pcp::types::StateMap<std::string>& m) -> std::size_t {
                return m.size();
              },
              .metrics_collection_callback = nullptr,
              .apply_cache_factor_from_config = true,
              .prune_unread_entries = true,
              .extra_index_cb = nullptr,
          }),
      current_state_event_id_cache_(
          pcp::util::caches::LruCacheOptions<
              std::vector<std::string>, std::optional<std::string>>{
              .max_size = 100000,
              .clock = &clock,
              .server_name = server_name_,
              .cache_name = std::string("_get_current_state_event_id"),
              .size_callback = nullptr,
              .metrics_collection_callback = nullptr,
              .apply_cache_factor_from_config = true,
              .prune_unread_entries = true,
              .extra_index_cb = nullptr,
          }),
      state_group_for_event_cache_(
          50000, clock, server_name_, std::string("_get_state_group_for_event")) {
  register_state_worker_caches();
}

void StateWorkerStore::register_state_worker_caches() {
  register_cache(
      "get_room_version_id",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (auto room_id = cache_key_as_string(key, 0); room_id.has_value()) {
                  room_version_id_cache_.invalidate(*room_id);
                }
              },
          .invalidate_all =
              [this]() { room_version_id_cache_.invalidate_all(); },
      });

  register_cache(
      "get_room_type",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (auto room_id = cache_key_as_string(key, 0); room_id.has_value()) {
                  room_type_cache_.invalidate(*room_id);
                }
              },
          .invalidate_all = [this]() { room_type_cache_.invalidate_all(); },
      });

  register_cache(
      "get_room_encryption",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (auto room_id = cache_key_as_string(key, 0); room_id.has_value()) {
                  room_encryption_cache_.invalidate(*room_id);
                }
              },
          .invalidate_all =
              [this]() { room_encryption_cache_.invalidate_all(); },
      });

  register_cache(
      "get_partial_current_state_ids",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (auto room_id = cache_key_as_string(key, 0); room_id.has_value()) {
                  partial_current_state_ids_cache_.invalidate(*room_id);
                }
              },
          .invalidate_all =
              [this]() { partial_current_state_ids_cache_.invalidate_all(); },
      });

  register_cache(
      "_get_current_state_event_id",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                std::vector<std::string> tree_key;
                tree_key.reserve(key.size());
                for (const auto& elem : key) {
                  if (sql_is_null(elem)) {
                    break;
                  }
                  tree_key.push_back(sql_as_str(elem));
                }
                if (!tree_key.empty()) {
                  current_state_event_id_cache_.invalidate(tree_key);
                }
              },
          .invalidate_all =
              [this]() { current_state_event_id_cache_.invalidate_all(); },
      });

  register_cache(
      "_get_state_group_for_event",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (auto event_id = cache_key_as_string(key, 0); event_id.has_value()) {
                  state_group_for_event_cache_.invalidate(*event_id);
                }
              },
          .invalidate_all =
              [this]() { state_group_for_event_cache_.invalidate_all(); },
      });
}

pcp::events::EventPtr StateWorkerStore::fetch_event_via_hook(
    const std::string& event_id, bool allow_none) {
  if (hooks_.get_event) {
    return hooks_.get_event(event_id, allow_none);
  }
  if (hooks_.get_events) {
    auto events = hooks_.get_events({event_id}, /*allow_rejected=*/false);
    auto it = events.find(event_id);
    if (it != events.end() && it->second != nullptr) {
      return it->second;
    }
    if (allow_none) {
      return nullptr;
    }
    throw pcp::api::NotFoundError("Could not find event " + event_id);
  }

  // Резервное прямое чтение из таблицы event_json + events при автономном использовании.
  auto row_opt = db_pool_->run_interaction(
      "state_worker_get_event_fallback",
      [&](LoggingTransaction& txn) -> std::optional<std::pair<std::string, std::string>> {
        txn.execute(
            "SELECT ej.json, r.room_version "
            "FROM event_json AS ej "
            "INNER JOIN rooms AS r ON r.room_id = ej.room_id "
            "WHERE ej.event_id = ?",
            {event_id});
        auto row = txn.fetchone();
        if (!row.has_value() || row->size() < 2) {
          return std::nullopt;
        }
        return std::make_pair(sql_as_str((*row)[0]), sql_as_str((*row)[1]));
      });

  if (!row_opt.has_value()) {
    if (allow_none) {
      return nullptr;
    }
    throw pcp::api::NotFoundError("Could not find event " + event_id);
  }

  const auto version = pcp::api::RoomVersion::from_str(row_opt->second)
                           .value_or(pcp::api::RoomVersions::V1);
  return pcp::events::make_event_from_json(row_opt->first, version);
}

std::unordered_map<std::string, pcp::events::EventPtr>
StateWorkerStore::fetch_events_via_hook(
    const std::vector<std::string>& event_ids, bool allow_rejected) {
  if (event_ids.empty()) {
    return {};
  }
  if (hooks_.get_events) {
    return hooks_.get_events(event_ids, allow_rejected);
  }

  std::unordered_map<std::string, pcp::events::EventPtr> result;
  for (const auto& chunk : pcp::util::batch_iter(event_ids, 500)) {
    auto rows = db_pool_->run_interaction(
        "state_worker_get_events_fallback",
        [&](LoggingTransaction& txn) -> std::vector<SqlRow> {
          auto [clause, params] =
              txn.make_in_list_sql_clause("ej.event_id", chunk);
          std::string sql =
              "SELECT ej.event_id, ej.json, r.room_version, rej.reason "
              "FROM event_json AS ej "
              "INNER JOIN rooms AS r ON r.room_id = ej.room_id "
              "LEFT JOIN rejections AS rej ON rej.event_id = ej.event_id "
              "WHERE " +
              clause;
          txn.execute(sql, params);
          return txn.fetchall();
        });
    for (const auto& row : rows) {
      if (row.size() < 4) {
        continue;
      }
      const auto rejection_reason = sql_as_opt_str(row[3]);
      if (!allow_rejected && rejection_reason.has_value()) {
        continue;
      }
      const std::string ev_id = sql_as_str(row[0]);
      const std::string json_str = sql_as_str(row[1]);
      const std::string ver_id = sql_as_str(row[2]);
      const auto version =
          pcp::api::RoomVersion::from_str(ver_id).value_or(pcp::api::RoomVersions::V1);
      auto ev = pcp::events::make_event_from_json(
          json_str, version, pcp::events::EventInternalMetadata{}, rejection_reason);
      result.emplace(ev_id, std::move(ev));
    }
  }
  return result;
}

pcp::api::RoomVersion StateWorkerStore::get_room_version(
    const std::string& room_id) {
  const std::string room_version_id = get_room_version_id(room_id);
  return retrieve_and_check_room_version(room_id, room_version_id);
}

pcp::api::RoomVersion StateWorkerStore::get_room_version_txn(
    LoggingTransaction& txn, const std::string& room_id) {
  const std::string room_version_id = get_room_version_id_txn(txn, room_id);
  return retrieve_and_check_room_version(room_id, room_version_id);
}

std::string StateWorkerStore::get_room_version_id(const std::string& room_id) {
  if (auto cached = room_version_id_cache_.get(room_id); cached.has_value()) {
    return *cached;
  }

  std::string version_id = db_pool_->run_interaction(
      "get_room_version_id",
      [this, &room_id](LoggingTransaction& txn) {
        return get_room_version_id_txn(txn, room_id);
      });
  room_version_id_cache_.set(room_id, version_id);
  return version_id;
}

std::string StateWorkerStore::get_room_version_id_txn(
    LoggingTransaction& txn, const std::string& room_id) {
  auto res = txn.simple_select_one_onecol_txn(
      "rooms",
      SqlKeyValues{{"room_id", room_id}},
      "room_version",
      /*allow_none=*/true);
  if (!res.has_value() || sql_is_null(*res)) {
    throw pcp::api::NotFoundError("Unknown room");
  }
  return sql_as_str(*res);
}

std::unordered_map<std::string, pcp::events::EventMetadata>
StateWorkerStore::get_metadata_for_events(
    const std::vector<std::string>& event_ids) {
  if (event_ids.empty()) {
    return {};
  }
  return db_pool_->run_interaction(
      "get_metadata_for_events",
      [this, &event_ids](LoggingTransaction& txn) {
        return _get_metadata_for_events_txn(txn, event_ids);
      });
}

std::unordered_map<std::string, pcp::events::EventMetadata>
StateWorkerStore::_get_metadata_for_events_txn(
    LoggingTransaction& txn, const std::vector<std::string>& event_ids) {
  std::unordered_map<std::string, pcp::events::EventMetadata> result;
  result.reserve(event_ids.size());

  for (const auto& chunk : pcp::util::batch_iter(event_ids, 1000)) {
    auto [clause, params] =
        txn.make_in_list_sql_clause("e.event_id", chunk);
    const std::string sql =
        "SELECT e.event_id, e.room_id, e.type, s.state_key, r.reason "
        "FROM events AS e "
        "LEFT JOIN state_events AS s USING (event_id) "
        "LEFT JOIN rejections AS r USING (event_id) "
        "WHERE " +
        clause;
    txn.execute(sql, params);
    for (const auto& row : txn.fetchall()) {
      if (row.size() < 5) {
        continue;
      }
      pcp::events::EventMetadata meta;
      meta.room_id = sql_as_str(row[1]);
      meta.event_type = sql_as_str(row[2]);
      meta.state_key = sql_as_opt_str(row[3]);
      meta.rejection_reason = sql_as_opt_str(row[4]);
      result.emplace(sql_as_str(row[0]), std::move(meta));
    }
  }
  return result;
}

std::optional<pcp::Json> StateWorkerStore::get_room_predecessor(
    const std::string& room_id) {
  auto create_event = get_create_event_for_room(room_id);
  const auto& content = create_event->content();
  if (!content.is_object()) {
    return std::nullopt;
  }
  const auto it = content.find("predecessor");
  if (it == content.end() || !it->is_object()) {
    return std::nullopt;
  }
  return *it;
}

pcp::events::EventPtr StateWorkerStore::get_create_event_for_room(
    const std::string& room_id) {
  const auto state_ids = get_partial_current_state_ids(room_id);
  if (state_ids.empty()) {
    throw pcp::api::NotFoundError(
        "Current state for room " + room_id + " is empty");
  }

  const pcp::types::StateKey create_key{
      std::string(pcp::api::EventTypes::Create), ""};
  const auto it = state_ids.find(create_key);
  if (it == state_ids.end() || it->second.empty()) {
    throw pcp::api::NotFoundError(
        "No create event in current state for room " + room_id);
  }

  return fetch_event_via_hook(it->second, /*allow_none=*/false);
}

RoomStringOrUnknown StateWorkerStore::get_room_type(
    const std::string& room_id) {
  if (auto cached = room_type_cache_.get(room_id); cached.has_value()) {
    return *cached;
  }

  RoomStringOrUnknown result = ROOM_UNKNOWN_SENTINEL;
  try {
    auto create_event = get_create_event_for_room(room_id);
    const auto& content = create_event->content();
    std::optional<std::string> room_type;
    if (content.is_object()) {
      const auto it = content.find(std::string(pcp::api::EventContentFields::ROOM_TYPE));
      if (it != content.end() && it->is_string()) {
        room_type = it->get<std::string>();
      }
    }
    result = std::move(room_type);
  } catch (const pcp::api::NotFoundError&) {
    result = ROOM_UNKNOWN_SENTINEL;
  }

  room_type_cache_.set(room_id, result);
  return result;
}

std::unordered_map<std::string, RoomStringOrUnknown>
StateWorkerStore::bulk_get_room_type(const std::set<std::string>& room_ids) {
  std::unordered_map<std::string, RoomStringOrUnknown> results;
  results.reserve(room_ids.size());

  std::vector<std::string> missing_room_ids;
  missing_room_ids.reserve(room_ids.size());

  for (const auto& room_id : room_ids) {
    if (auto cached = room_type_cache_.get(room_id); cached.has_value()) {
      results.emplace(room_id, std::move(*cached));
    } else {
      missing_room_ids.push_back(room_id);
    }
  }

  if (missing_room_ids.empty()) {
    return results;
  }

  // Читаем из room_stats_state JOIN room_stats_current WHERE local_users_in_room > 0,
  // чтобы не опираться на устаревшие NULL-записи для покинутых комнат.
  std::unordered_map<std::string, RoomStringOrUnknown> db_results =
      db_pool_->run_interaction(
          "bulk_get_room_type",
          [&](LoggingTransaction& txn) {
            std::unordered_map<std::string, RoomStringOrUnknown> out;
            for (const auto& chunk : pcp::util::batch_iter(missing_room_ids, 500)) {
              auto [clause, params] =
                  txn.make_in_list_sql_clause("room_id", chunk);
              const std::string sql =
                  "SELECT room_id, room_type "
                  "FROM room_stats_state "
                  "INNER JOIN room_stats_current USING (room_id) "
                  "WHERE " +
                  clause + " AND local_users_in_room > 0";
              txn.execute(sql, params);
              for (const auto& row : txn.fetchall()) {
                if (row.size() < 2) {
                  continue;
                }
                out.emplace(sql_as_str(row[0]), sql_as_opt_str(row[1]));
              }
            }
            return out;
          });

  // Для комнат без актуальной статистики обращаемся напрямую к событию m.room.create.
  for (const auto& room_id : missing_room_ids) {
    auto it = db_results.find(room_id);
    if (it != db_results.end()) {
      room_type_cache_.prefill(room_id, it->second);
      results.emplace(room_id, it->second);
      continue;
    }

    RoomStringOrUnknown fallback_val = ROOM_UNKNOWN_SENTINEL;
    try {
      auto create_event = get_create_event_for_room(room_id);
      const auto& content = create_event->content();
      std::optional<std::string> room_type;
      if (content.is_object()) {
        const auto field_it = content.find(
            std::string(pcp::api::EventContentFields::ROOM_TYPE));
        if (field_it != content.end() && field_it->is_string()) {
          room_type = field_it->get<std::string>();
        }
      }
      fallback_val = std::move(room_type);
    } catch (const pcp::api::NotFoundError&) {
      fallback_val = ROOM_UNKNOWN_SENTINEL;
    }

    room_type_cache_.prefill(room_id, fallback_val);
    results.emplace(room_id, std::move(fallback_val));
  }

  return results;
}

RoomStringOrUnknown StateWorkerStore::get_room_encryption(
    const std::string& room_id) {
  if (auto cached = room_encryption_cache_.get(room_id); cached.has_value()) {
    return *cached;
  }

  RoomStringOrUnknown result = ROOM_UNKNOWN_SENTINEL;
  const pcp::types::StateFilter filter = pcp::types::StateFilter::from_types({
      {std::string(pcp::api::EventTypes::Create), std::string("")},
      {std::string(pcp::api::EventTypes::RoomEncryption), std::string("")},
  });

  const auto state_ids = get_partial_filtered_current_state_ids(room_id, filter);
  const pcp::types::StateKey create_key{
      std::string(pcp::api::EventTypes::Create), ""};
  const pcp::types::StateKey enc_key{
      std::string(pcp::api::EventTypes::RoomEncryption), ""};

  if (!state_ids.contains(create_key)) {
    result = ROOM_UNKNOWN_SENTINEL;
  } else {
    auto enc_event_id = state_ids.get(enc_key);
    if (!enc_event_id.has_value()) {
      result = std::optional<std::string>{std::nullopt};
    } else {
      auto enc_event = fetch_event_via_hook(*enc_event_id, /*allow_none=*/true);
      std::optional<std::string> algo;
      if (enc_event != nullptr && enc_event->content().is_object()) {
        const auto field_it = enc_event->content().find(
            std::string(pcp::api::EventContentFields::ENCRYPTION_ALGORITHM));
        if (field_it != enc_event->content().end() && field_it->is_string()) {
          algo = field_it->get<std::string>();
        }
      }
      result = std::move(algo);
    }
  }

  room_encryption_cache_.set(room_id, result);
  return result;
}

std::unordered_map<std::string, RoomStringOrUnknown>
StateWorkerStore::bulk_get_room_encryption(
    const std::set<std::string>& room_ids) {
  std::unordered_map<std::string, RoomStringOrUnknown> results;
  results.reserve(room_ids.size());

  std::vector<std::string> missing_room_ids;
  missing_room_ids.reserve(room_ids.size());

  for (const auto& room_id : room_ids) {
    if (auto cached = room_encryption_cache_.get(room_id); cached.has_value()) {
      results.emplace(room_id, std::move(*cached));
    } else {
      missing_room_ids.push_back(room_id);
    }
  }

  if (missing_room_ids.empty()) {
    return results;
  }

  std::unordered_map<std::string, RoomStringOrUnknown> db_results =
      db_pool_->run_interaction(
          "bulk_get_room_encryption",
          [&](LoggingTransaction& txn) {
            std::unordered_map<std::string, RoomStringOrUnknown> out;
            for (const auto& chunk : pcp::util::batch_iter(missing_room_ids, 500)) {
              auto [clause, params] =
                  txn.make_in_list_sql_clause("room_id", chunk);
              const std::string sql =
                  "SELECT room_id, encryption "
                  "FROM room_stats_state "
                  "INNER JOIN room_stats_current USING (room_id) "
                  "WHERE " +
                  clause + " AND local_users_in_room > 0";
              txn.execute(sql, params);
              for (const auto& row : txn.fetchall()) {
                if (row.size() < 2) {
                  continue;
                }
                out.emplace(sql_as_str(row[0]), sql_as_opt_str(row[1]));
              }
            }
            return out;
          });

  const pcp::types::StateFilter filter = pcp::types::StateFilter::from_types({
      {std::string(pcp::api::EventTypes::Create), std::string("")},
      {std::string(pcp::api::EventTypes::RoomEncryption), std::string("")},
  });
  const pcp::types::StateKey create_key{
      std::string(pcp::api::EventTypes::Create), ""};
  const pcp::types::StateKey enc_key{
      std::string(pcp::api::EventTypes::RoomEncryption), ""};

  // Для комнат, не найденных в room_stats_state, собираем encryption event_id пакетом.
  std::unordered_map<std::string, std::string> room_to_enc_event_id;
  std::vector<std::string> enc_event_ids_to_fetch;

  for (const auto& room_id : missing_room_ids) {
    auto it = db_results.find(room_id);
    if (it != db_results.end()) {
      room_encryption_cache_.prefill(room_id, it->second);
      results.emplace(room_id, it->second);
      continue;
    }

    const auto state_ids = get_partial_filtered_current_state_ids(room_id, filter);
    if (!state_ids.contains(create_key)) {
      room_encryption_cache_.prefill(room_id, ROOM_UNKNOWN_SENTINEL);
      results.emplace(room_id, ROOM_UNKNOWN_SENTINEL);
      continue;
    }

    auto enc_ev_id = state_ids.get(enc_key);
    if (!enc_ev_id.has_value()) {
      const RoomStringOrUnknown unencrypted{std::optional<std::string>{std::nullopt}};
      room_encryption_cache_.prefill(room_id, unencrypted);
      results.emplace(room_id, unencrypted);
    } else {
      room_to_enc_event_id.emplace(room_id, *enc_ev_id);
      enc_event_ids_to_fetch.push_back(*enc_ev_id);
    }
  }

  if (!enc_event_ids_to_fetch.empty()) {
    auto events = fetch_events_via_hook(enc_event_ids_to_fetch, /*allow_rejected=*/false);
    for (const auto& [room_id, enc_ev_id] : room_to_enc_event_id) {
      std::optional<std::string> algo;
      auto ev_it = events.find(enc_ev_id);
      if (ev_it != events.end() && ev_it->second != nullptr &&
          ev_it->second->content().is_object()) {
        const auto field_it = ev_it->second->content().find(
            std::string(pcp::api::EventContentFields::ENCRYPTION_ALGORITHM));
        if (field_it != ev_it->second->content().end() && field_it->is_string()) {
          algo = field_it->get<std::string>();
        }
      }
      RoomStringOrUnknown val{std::move(algo)};
      room_encryption_cache_.prefill(room_id, val);
      results.emplace(room_id, std::move(val));
    }
  }

  return results;
}

pcp::types::StateMap<std::string> StateWorkerStore::get_partial_current_state_ids(
    const std::string& room_id,
    const pcp::util::caches::InvalidationCallback& on_invalidate) {
  auto scope = pcp::logging::start_active_span("get_partial_current_state_ids");
  pcp::logging::tag_args({{"room_id", room_id}});

  if (auto cached = partial_current_state_ids_cache_.get(room_id, on_invalidate);
      cached.has_value()) {
    return *cached;
  }

  const auto rows = db_pool_->simple_select_list(
      "current_state_events",
      SqlKeyValues{{"room_id", room_id}},
      {"type", "state_key", "event_id"},
      "get_partial_current_state_ids");

  pcp::types::StateMap<std::string> state_map;
  for (const auto& row : rows) {
    if (row.size() < 3) {
      continue;
    }
    state_map.emplace(
        pcp::types::StateKey{sql_as_str(row[0]), sql_as_str(row[1])},
        sql_as_str(row[2]));
  }

  partial_current_state_ids_cache_.set(room_id, state_map, on_invalidate);
  return state_map;
}

std::set<std::string> StateWorkerStore::check_if_events_in_current_state(
    const std::string& room_id, const std::vector<std::string>& event_ids) {
  if (event_ids.empty()) {
    return {};
  }

  const auto rows = db_pool_->simple_select_many_batch(
      "current_state_events",
      "event_id",
      to_sql_params(event_ids),
      {"event_id"},
      SqlKeyValues{{"room_id", room_id}},
      "check_if_events_in_current_state");

  std::set<std::string> result;
  for (const auto& row : rows) {
    if (!row.empty()) {
      result.insert(sql_as_str(row[0]));
    }
  }
  return result;
}

std::optional<std::string> StateWorkerStore::_get_current_state_event_id(
    const std::string& room_id,
    const std::string& event_type,
    const std::string& state_key) {
  const std::vector<std::string> tree_key{room_id, event_type, state_key};
  if (auto cached = current_state_event_id_cache_.get(tree_key);
      cached.has_value()) {
    return *cached;
  }

  // Также проверяем кэш полного текущего состояния без учёта в его метриках.
  if (auto full_cached = partial_current_state_ids_cache_.get(
          room_id,
          std::span<const pcp::util::caches::InvalidationCallback>{},
          /*update_metrics=*/false,
          /*update_last_access=*/true);
      full_cached.has_value()) {
    const pcp::types::StateKey sk{event_type, state_key};
    const auto it = full_cached->find(sk);
    std::optional<std::string> found =
        (it != full_cached->end()) ? std::optional<std::string>(it->second)
                                   : std::nullopt;
    current_state_event_id_cache_.set(tree_key, found);
    return found;
  }

  auto val = db_pool_->simple_select_one_onecol(
      "current_state_events",
      SqlKeyValues{
          {"room_id", room_id},
          {"type", event_type},
          {"state_key", state_key},
      },
      "event_id",
      /*allow_none=*/true,
      "_get_current_state_event_id");

  std::optional<std::string> result =
      val.has_value() ? sql_as_opt_str(*val) : std::nullopt;
  current_state_event_id_cache_.set(tree_key, result);
  return result;
}

pcp::types::StateMap<std::string> StateWorkerStore::_get_current_state_event_ids(
    const std::string& room_id,
    const std::vector<pcp::types::StateKey>& keys) {
  if (keys.empty()) {
    return {};
  }

  // Быстрый путь: если полное состояние комнаты уже находится в кэше, извлекаем ключи оттуда
  // без влияния на метрики кэша get_partial_current_state_ids.
  if (auto full_cached = partial_current_state_ids_cache_.get(
          room_id,
          std::span<const pcp::util::caches::InvalidationCallback>{},
          /*update_metrics=*/false,
          /*update_last_access=*/true);
      full_cached.has_value()) {
    pcp::types::StateMap<std::string> res;
    for (const auto& k : keys) {
      if (auto it = full_cached->find(k); it != full_cached->end()) {
        res.emplace(k, it->second);
      }
    }
    return res;
  }

  pcp::types::StateMap<std::string> results;
  std::vector<pcp::types::StateKey> missing_keys;
  missing_keys.reserve(keys.size());

  for (const auto& key : keys) {
    const std::vector<std::string> tree_key{room_id, key.first, key.second};
    if (auto cached = current_state_event_id_cache_.get(tree_key);
        cached.has_value()) {
      if (cached->has_value()) {
        results.emplace(key, **cached);
      }
    } else {
      missing_keys.push_back(key);
    }
  }

  if (missing_keys.empty()) {
    return results;
  }

  // Загружаем отсутствующие ключи из БД пакетами по 500 кортежей (type, state_key).
  std::map<pcp::types::StateKey, std::string> fetched =
      db_pool_->run_interaction(
          "_get_current_state_event_ids",
          [&](LoggingTransaction& txn) {
            std::map<pcp::types::StateKey, std::string> out;
            for (const auto& chunk : pcp::util::batch_iter(missing_keys, 500)) {
              std::vector<SqlRow> tuples;
              tuples.reserve(chunk.size());
              for (const auto& k : chunk) {
                tuples.push_back(SqlRow{k.first, k.second});
              }
              auto [clause, clause_params] = txn.make_tuple_in_list_sql_clause(
                  {"type", "state_key"}, tuples);
              SqlParams params;
              params.reserve(1 + clause_params.size());
              params.emplace_back(room_id);
              params.insert(params.end(),
                            std::make_move_iterator(clause_params.begin()),
                            std::make_move_iterator(clause_params.end()));
              const std::string sql =
                  "SELECT type, state_key, event_id "
                  "FROM current_state_events "
                  "WHERE room_id = ? AND " +
                  clause;
              txn.execute(sql, params);
              for (const auto& row : txn.fetchall()) {
                if (row.size() < 3) {
                  continue;
                }
                out.emplace(
                    pcp::types::StateKey{sql_as_str(row[0]), sql_as_str(row[1])},
                    sql_as_str(row[2]));
              }
            }
            return out;
          });

  for (const auto& key : missing_keys) {
    const std::vector<std::string> tree_key{room_id, key.first, key.second};
    auto it = fetched.find(key);
    if (it != fetched.end()) {
      current_state_event_id_cache_.prefill(
          tree_key, std::optional<std::string>(it->second));
      results.emplace(key, it->second);
    } else {
      current_state_event_id_cache_.prefill(tree_key, std::nullopt);
    }
  }

  return results;
}

StateMapWrapper StateWorkerStore::get_partial_filtered_current_state_ids(
    const std::string& room_id, const pcp::types::StateFilter& state_filter) {
  auto scope =
      pcp::logging::start_active_span("get_partial_filtered_current_state_ids");
  pcp::logging::tag_args({{"room_id", room_id}});

  // Если фильтр пустой, сразу возвращаем пустую обёртку без обращения к БД.
  if (state_filter.empty()) {
    return StateMapWrapper(state_filter, {});
  }

  // Полный фильтр: используем кэш get_partial_current_state_ids.
  if (state_filter.is_full()) {
    return StateMapWrapper(state_filter,
                           get_partial_current_state_ids(room_id));
  }

  // Если полное текущее состояние комнаты уже в кэше, фильтруем его в памяти
  // без обращения к БД (как в upstream state.py).
  if (auto full_cached = partial_current_state_ids_cache_.get(
          room_id,
          std::span<const pcp::util::caches::InvalidationCallback>{},
          /*update_metrics=*/false,
          /*update_last_access=*/true);
      full_cached.has_value()) {
    return StateMapWrapper(state_filter,
                           state_filter.filter_state(*full_cached));
  }

  // Если в фильтре нет wildcard-типов, используем древовидный кэш по конкретным ключам.
  if (!state_filter.has_wildcards()) {
    const auto concrete = state_filter.concrete_types();
    return StateMapWrapper(state_filter,
                           _get_current_state_event_ids(room_id, concrete));
  }

  // Общий случай с wildcard-фильтром: строим параметризованный SQL-запрос.
  auto [where_clause, where_args] = state_filter.make_sql_filter_clause();
  auto state_map = db_pool_->run_interaction(
      "get_partial_filtered_current_state_ids",
      [&](LoggingTransaction& txn) {
        SqlParams params;
        params.reserve(1 + where_args.size());
        params.emplace_back(room_id);
        for (const auto& arg : where_args) {
          params.emplace_back(arg);
        }

        std::string sql =
            "SELECT type, state_key, event_id FROM current_state_events "
            "WHERE room_id = ?";
        if (!where_clause.empty()) {
          sql += " AND (" + where_clause + ")";
        }

        txn.execute(sql, params);
        pcp::types::StateMap<std::string> out;
        for (const auto& row : txn.fetchall()) {
          if (row.size() < 3) {
            continue;
          }
          out.emplace(
              pcp::types::StateKey{sql_as_str(row[0]), sql_as_str(row[1])},
              sql_as_str(row[2]));
        }
        return out;
      });

  return StateMapWrapper(state_filter, std::move(state_map));
}

std::optional<std::int64_t> StateWorkerStore::_get_state_group_for_event(
    const std::string& event_id) {
  if (auto cached = state_group_for_event_cache_.get(event_id);
      cached.has_value()) {
    return *cached;
  }

  auto val = db_pool_->simple_select_one_onecol(
      "event_to_state_groups",
      SqlKeyValues{{"event_id", event_id}},
      "state_group",
      /*allow_none=*/true,
      "_get_state_group_for_event");

  std::optional<std::int64_t> result =
      val.has_value() ? sql_as_opt_int(*val) : std::nullopt;
  state_group_for_event_cache_.set(event_id, result);
  return result;
}

std::unordered_map<std::string, std::int64_t>
StateWorkerStore::_get_state_group_for_events(
    const std::vector<std::string>& event_ids) {
  if (event_ids.empty()) {
    return {};
  }

  std::unordered_map<std::string, std::int64_t> results;
  results.reserve(event_ids.size());

  std::vector<std::string> missing_event_ids;
  missing_event_ids.reserve(event_ids.size());

  for (const auto& event_id : event_ids) {
    if (auto cached = state_group_for_event_cache_.get(event_id);
        cached.has_value()) {
      if (cached->has_value()) {
        results.emplace(event_id, **cached);
      }
      // При закэшированном nullopt сохраняем семантику @cachedList в upstream.
    } else {
      missing_event_ids.push_back(event_id);
    }
  }

  if (missing_event_ids.empty()) {
    return results;
  }

  const auto rows = db_pool_->simple_select_many_batch(
      "event_to_state_groups",
      "event_id",
      to_sql_params(missing_event_ids),
      {"event_id", "state_group"},
      {},
      "_get_state_group_for_events");

  std::unordered_map<std::string, std::int64_t> fetched;
  fetched.reserve(rows.size());
  for (const auto& row : rows) {
    if (row.size() < 2 || sql_is_null(row[1])) {
      continue;
    }
    const std::string ev_id = sql_as_str(row[0]);
    const std::int64_t sg = sql_as_int(row[1]);
    fetched.emplace(ev_id, sg);
  }

  for (const auto& ev_id : missing_event_ids) {
    auto it = fetched.find(ev_id);
    if (it == fetched.end()) {
      throw std::runtime_error(
          "No state group for unknown or outlier event " + ev_id);
    }
    state_group_for_event_cache_.prefill(ev_id, it->second);
    results.emplace(ev_id, it->second);
  }

  return results;
}

std::set<std::int64_t> StateWorkerStore::get_referenced_state_groups(
    const std::vector<std::int64_t>& state_groups) {
  if (state_groups.empty()) {
    return {};
  }

  std::set<std::int64_t> referenced;
  for (const auto& chunk : pcp::util::batch_iter(state_groups, 100)) {
    auto rows = db_pool_->run_interaction(
        "get_referenced_state_groups",
        [&](LoggingTransaction& txn) {
          auto [clause, params] =
              txn.make_in_list_sql_clause("state_group", chunk);
          const std::string sql =
              "SELECT DISTINCT state_group FROM event_to_state_groups WHERE " +
              clause;
          txn.execute(sql, params);
          return txn.fetchall();
        });
    for (const auto& row : rows) {
      if (!row.empty() && !sql_is_null(row[0])) {
        referenced.insert(sql_as_int(row[0]));
      }
    }
  }
  return referenced;
}

std::set<std::int64_t> StateWorkerStore::get_referenced_state_groups(
    const std::set<std::int64_t>& state_groups) {
  std::vector<std::int64_t> vec(state_groups.begin(), state_groups.end());
  return get_referenced_state_groups(vec);
}

void StateWorkerStore::process_replication_rows(
    std::string_view stream_name,
    std::string_view instance_name,
    std::int64_t token,
    const std::vector<ReplicationRow>& rows) {
  if (stream_name == UN_PARTIAL_STATED_EVENT_STREAM_NAME) {
    for (const auto& row : rows) {
      std::string event_id;
      bool rejection_status_changed = false;

      if (!row.values.empty()) {
        event_id = sql_as_str(row.values[0]);
        if (row.values.size() >= 2) {
          rejection_status_changed = sql_as_bool(row.values[1]);
        }
      } else if (row.data.is_object()) {
        if (auto it = row.data.find("event_id");
            it != row.data.end() && it->is_string()) {
          event_id = it->get<std::string>();
        }
        if (auto it = row.data.find("rejection_status_changed");
            it != row.data.end() && it->is_boolean()) {
          rejection_status_changed = it->get<bool>();
        }
      }

      if (event_id.empty()) {
        continue;
      }

      // Инвалидируем кэши состояния и статуса частичного состояния события.
      state_group_for_event_cache_.invalidate(event_id);
      if (hooks_.invalidate_is_partial_state_event) {
        hooks_.invalidate_is_partial_state_event(event_id);
      } else {
        attempt_to_invalidate_cache("is_partial_state_event",
                                    CacheKey{event_id});
      }

      if (rejection_status_changed) {
        // При изменении статуса отклонения инвалидируем все кэши выборки/отклонения события.
        const CacheKey ev_key{event_id};
        attempt_to_invalidate_cache("have_seen_event", ev_key);
        attempt_to_invalidate_cache("get_event_ordering", ev_key);
        attempt_to_invalidate_cache("get_partial_state_events", ev_key);
        attempt_to_invalidate_cache("_fetch_event_row", ev_key);
        attempt_to_invalidate_cache("get_rejection_reason", ev_key);
        attempt_to_invalidate_cache("is_event_rejected", ev_key);
      }
    }
  }

  SQLBaseStore::process_replication_rows(
      stream_name, instance_name, token, rows);
}

std::pair<std::vector<UnPartialStatedEventRow>, bool>
StateWorkerStore::get_un_partial_stated_events_from_stream(
    std::int64_t last_id, std::int64_t current_id, std::int64_t limit) {
  if (last_id >= current_id || limit <= 0) {
    return {{}, false};
  }

  auto rows = db_pool_->run_interaction(
      "get_un_partial_stated_events_from_stream",
      [&](LoggingTransaction& txn) {
        const std::string sql =
            "SELECT stream_id, event_id, rejection_status_changed "
            "FROM un_partial_stated_event_stream "
            "WHERE ? < stream_id AND stream_id <= ? "
            "ORDER BY stream_id ASC "
            "LIMIT ?";
        txn.execute(sql, {last_id, current_id, limit + 1});
        return txn.fetchall();
      });

  bool limited = false;
  if (static_cast<std::int64_t>(rows.size()) > limit) {
    limited = true;
    rows.resize(static_cast<std::size_t>(limit));
  }

  std::vector<UnPartialStatedEventRow> result;
  result.reserve(rows.size());
  for (const auto& row : rows) {
    if (row.size() < 3) {
      continue;
    }
    result.push_back(UnPartialStatedEventRow{
        .stream_id = sql_as_int(row[0]),
        .event_id = sql_as_str(row[1]),
        .rejection_status_changed = sql_as_bool(row[2]),
    });
  }
  return {std::move(result), limited};
}

void StateWorkerStore::invalidate_room_version_id(const std::string& room_id) {
  room_version_id_cache_.invalidate(room_id);
}

void StateWorkerStore::prefill_room_version_id(const std::string& room_id,
                                               const std::string& version_id) {
  room_version_id_cache_.prefill(room_id, version_id);
}

void StateWorkerStore::invalidate_room_type(const std::string& room_id) {
  room_type_cache_.invalidate(room_id);
}

void StateWorkerStore::invalidate_room_encryption(const std::string& room_id) {
  room_encryption_cache_.invalidate(room_id);
}

void StateWorkerStore::invalidate_partial_current_state_ids(
    const std::string& room_id) {
  partial_current_state_ids_cache_.invalidate(room_id);
}

void StateWorkerStore::invalidate_current_state_event_id(
    const std::string& room_id) {
  current_state_event_id_cache_.invalidate(std::vector<std::string>{room_id});
}

void StateWorkerStore::invalidate_current_state_event_id(
    const std::string& room_id,
    const std::string& event_type,
    const std::string& state_key) {
  current_state_event_id_cache_.invalidate(
      std::vector<std::string>{room_id, event_type, state_key});
}

void StateWorkerStore::invalidate_state_group_for_event(
    const std::string& event_id) {
  state_group_for_event_cache_.invalidate(event_id);
}

void StateWorkerStore::prefill_state_group_for_event(
    const std::string& event_id, std::optional<std::int64_t> state_group) {
  state_group_for_event_cache_.prefill(event_id, state_group);
}

// ============================================================================
// MainStateBackgroundUpdateStore
// ============================================================================

MainStateBackgroundUpdateStore::MainStateBackgroundUpdateStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* background_updater,
    StateStoreHooks hooks,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : StateWorkerStore(std::move(database),
                       clock,
                       config,
                       std::move(hooks),
                       std::move(cache_invalidation_stream)),
      background_updater_(background_updater) {
  if (background_updater_ != nullptr) {
    register_background_updates(*background_updater_);
  }
}

MainStateBackgroundUpdateStore::MainStateBackgroundUpdateStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* background_updater,
    StateStoreHooks hooks,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : StateWorkerStore(std::move(database),
                       db_conn,
                       clock,
                       config,
                       std::move(hooks),
                       std::move(cache_invalidation_stream)),
      background_updater_(background_updater) {
  if (background_updater_ != nullptr) {
    register_background_updates(*background_updater_);
  }
}

void MainStateBackgroundUpdateStore::register_background_updates(
    BackgroundUpdater& updater) {
  background_updater_ = &updater;

  updater.register_background_index_update(
      std::string(CURRENT_STATE_INDEX_UPDATE_NAME),
      "current_state_events_member_index",
      "current_state_events",
      {"state_key"},
      std::string("type='m.room.member'"));

  updater.register_background_index_update(
      std::string(EVENT_STATE_GROUP_INDEX_UPDATE_NAME),
      "event_to_state_groups_sg_index",
      "event_to_state_groups",
      {"state_group"});

  updater.register_background_update_handler(
      std::string(DELETE_CURRENT_STATE_UPDATE_NAME),
      [this](const pcp::Json& progress, std::int64_t batch_size) {
        return _background_remove_left_rooms(progress, batch_size);
      });

  updater.register_background_index_update(
      std::string(MEMBERS_CURRENT_STATE_UPDATE_NAME),
      "current_state_events_members_room_index",
      "current_state_events",
      {"room_id", "membership"},
      std::string("type='m.room.member'"));
}

std::int64_t MainStateBackgroundUpdateStore::_background_remove_left_rooms(
    const pcp::Json& progress, std::int64_t batch_size) {
  std::string last_room_id;
  if (progress.is_object()) {
    if (auto it = progress.find("last_room_id");
        it != progress.end() && it->is_string()) {
      last_room_id = it->get<std::string>();
    }
  }

  auto [finished, potentially_left_users] = db_pool_->run_interaction(
      "_background_remove_left_rooms",
      [&](LoggingTransaction& txn) -> std::pair<bool, std::set<std::string>> {
        // 1. Получаем очередной пакет room_id из current_state_events.
        txn.execute(
            "SELECT DISTINCT room_id FROM current_state_events "
            "WHERE room_id > ? ORDER BY room_id LIMIT ?",
            {last_room_id, batch_size});

        std::vector<std::string> room_ids;
        for (const auto& row : txn.fetchall()) {
          if (!row.empty()) {
            room_ids.push_back(sql_as_str(row[0]));
          }
        }
        if (room_ids.empty()) {
          return {true, {}};
        }

        const std::string& max_room_id = room_ids.back();

        // 2. Исключаем комнаты, в которых есть активные локальные участники.
        txn.execute(
            "SELECT room_id "
            "FROM local_current_membership "
            "WHERE room_id > ? AND room_id <= ? AND membership = 'join' "
            "GROUP BY room_id",
            {last_room_id, max_room_id});

        std::set<std::string> joined_room_ids;
        for (const auto& row : txn.fetchall()) {
          if (!row.empty()) {
            joined_room_ids.insert(sql_as_str(row[0]));
          }
        }

        std::set<std::string> to_delete;
        for (const auto& rid : room_ids) {
          if (!joined_room_ids.contains(rid)) {
            to_delete.insert(rid);
          }
        }

        // 3. Исключаем комнаты, находящиеся в процессе создания (единственный
        // forward extremity — событие m.room.create).
        txn.execute(
            "SELECT DISTINCT efe.room_id "
            "FROM event_forward_extremities efe "
            "LEFT JOIN current_state_events cse ON "
            "    cse.event_id = efe.event_id "
            "    AND cse.type = 'm.room.create' "
            "    AND cse.state_key = '' "
            "WHERE cse.event_id IS NULL "
            "    AND efe.room_id > ? AND efe.room_id <= ?",
            {last_room_id, max_room_id});

        std::set<std::string> non_creating_rooms;
        for (const auto& row : txn.fetchall()) {
          if (!row.empty()) {
            non_creating_rooms.insert(sql_as_str(row[0]));
          }
        }

        std::set<std::string> creating_rooms;
        for (const auto& rid : to_delete) {
          if (!non_creating_rooms.contains(rid)) {
            creating_rooms.insert(rid);
          }
        }

        auto log = main_state_logger();
        if (!creating_rooms.empty()) {
          log->info("skipping rooms which are being created: " +
                    pcp::util::shortstr(creating_rooms));
        }

        for (const auto& rid : creating_rooms) {
          to_delete.erase(rid);
        }

        log->info("Deleting current state left rooms: " +
                  pcp::util::shortstr(to_delete));

        std::set<std::string> left_users;
        if (!to_delete.empty()) {
          const SqlParams delete_params = to_sql_params(to_delete);

          // Собираем всех пользователей со статусом join в удаляемых комнатах,
          // чтобы отписать их списки устройств, если общих комнат больше нет.
          const auto member_rows = txn.simple_select_many_txn(
              "current_state_events",
              "room_id",
              delete_params,
              SqlKeyValues{
                  {"type", std::string(pcp::api::EventTypes::Member)},
                  {"membership", std::string(pcp::api::Membership::JOIN)},
              },
              {"state_key"});
          for (const auto& row : member_rows) {
            if (!row.empty()) {
              left_users.insert(sql_as_str(row[0]));
            }
          }

          txn.simple_delete_many_txn(
              "current_state_events", "room_id", delete_params, {});
          txn.simple_delete_many_txn(
              "event_forward_extremities", "room_id", delete_params, {});

          // Инвалидируем кэши состояния после фиксации транзакции.
          std::vector<std::string> deleted_rooms_vec(to_delete.begin(),
                                                     to_delete.end());
          txn.call_after([this, rooms = std::move(deleted_rooms_vec)]() {
            for (const auto& rid : rooms) {
              invalidate_partial_current_state_ids(rid);
              invalidate_current_state_event_id(rid);
              invalidate_room_type(rid);
              invalidate_room_encryption(rid);
              invalidate_state_caches_all(rid);
            }
          });
        }

        if (background_updater_ != nullptr) {
          background_updater_->background_update_progress_txn(
              txn,
              DELETE_CURRENT_STATE_UPDATE_NAME,
              pcp::Json{{"last_room_id", max_room_id}});
        }

        return {false, std::move(left_users)};
      });

  if (finished && background_updater_ != nullptr) {
    background_updater_->end_background_update(DELETE_CURRENT_STATE_UPDATE_NAME);
  }

  // Проверяем, с какими из затронутых пользователей сервер всё ещё делит комнаты.
  if (!potentially_left_users.empty()) {
    std::set<std::string> joined_users;
    if (hooks_.get_users_server_still_shares_room_with) {
      joined_users =
          hooks_.get_users_server_still_shares_room_with(potentially_left_users);
    } else {
      // Резервная проверка напрямую по current_state_events.
      joined_users = db_pool_->run_interaction(
          "get_users_server_still_shares_room_with_fallback",
          [&](LoggingTransaction& txn) {
            std::set<std::string> still_shared;
            std::vector<std::string> users_vec(potentially_left_users.begin(),
                                               potentially_left_users.end());
            for (const auto& chunk : pcp::util::batch_iter(users_vec, 500)) {
              auto [clause, params] =
                  txn.make_in_list_sql_clause("state_key", chunk);
              const std::string sql =
                  "SELECT DISTINCT state_key FROM current_state_events "
                  "WHERE type = 'm.room.member' AND membership = 'join' AND " +
                  clause;
              txn.execute(sql, params);
              for (const auto& row : txn.fetchall()) {
                if (!row.empty()) {
                  still_shared.insert(sql_as_str(row[0]));
                }
              }
            }
            return still_shared;
          });
    }

    if (hooks_.mark_remote_user_device_list_as_unsubscribed) {
      for (const auto& user_id : potentially_left_users) {
        if (!joined_users.contains(user_id)) {
          hooks_.mark_remote_user_device_list_as_unsubscribed(user_id);
        }
      }
    }
  }

  return batch_size;
}

// ============================================================================
// StateStore
// ============================================================================

StateStore::StateStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* background_updater,
    StateStoreHooks hooks,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : MainStateBackgroundUpdateStore(std::move(database),
                                     clock,
                                     config,
                                     background_updater,
                                     std::move(hooks),
                                     std::move(cache_invalidation_stream)) {
  init_stream_id_gen(nullptr);
}

StateStore::StateStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* background_updater,
    StateStoreHooks hooks,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : MainStateBackgroundUpdateStore(std::move(database),
                                     db_conn,
                                     clock,
                                     config,
                                     background_updater,
                                     std::move(hooks),
                                     std::move(cache_invalidation_stream)) {
  init_stream_id_gen(db_conn);
}

void StateStore::init_stream_id_gen(LoggingDatabaseConnection* db_conn) {
  auto notify_cb = [this]() {
    if (hooks_.on_new_replication_data) {
      hooks_.on_new_replication_data();
    }
  };

  if (db_conn != nullptr) {
    un_partial_stated_events_stream_id_gen_ =
        std::make_unique<pcp::storage::util::StreamIdGenerator>(
            *db_conn,
            "un_partial_stated_event_stream",
            "stream_id",
            std::vector<std::pair<std::string, std::string>>{},
            /*step=*/1,
            instance_name_,
            std::move(notify_cb));
  } else {
    un_partial_stated_events_stream_id_gen_ =
        std::make_unique<pcp::storage::util::StreamIdGenerator>(
            db_pool_.get(),
            "un_partial_stated_event_stream",
            "stream_id",
            std::vector<std::pair<std::string, std::string>>{},
            /*step=*/1,
            instance_name_,
            std::move(notify_cb));
  }
}

void StateStore::update_state_for_partial_state_event(
    const pcp::events::EventBase& event,
    const pcp::state::EventContext& context) {
  auto guard = un_partial_stated_events_stream_id_gen_->get_next();
  const std::int64_t stream_id = guard.id();

  db_pool_->run_interaction(
      "update_state_for_partial_state_event",
      [this, &event, &context, stream_id](LoggingTransaction& txn) {
        _update_state_for_partial_state_event_txn(txn, event, context, stream_id);
      });
}

void StateStore::_update_state_for_partial_state_event_txn(
    LoggingTransaction& txn,
    const pcp::events::EventBase& event,
    const pcp::state::EventContext& context,
    std::int64_t un_partial_state_event_stream_id) {
  // События с частичным состоянием не могут быть outlier-событиями.
  if (event.internal_metadata().is_outlier()) {
    throw std::logic_error(
        "Unexpected outlier event in _update_state_for_partial_state_event_txn: " +
        event.event_id());
  }

  // Отклонённое событие наследует группу состояния предшествующего состояния.
  std::optional<std::int64_t> state_group;
  if (context.rejected.has_value()) {
    state_group = context.state_group_before_event;
  } else {
    state_group = context.state_group();
  }

  const SqlValue sg_value =
      state_group.has_value() ? SqlValue{*state_group} : SqlValue{SQL_NULL};
  txn.simple_update_txn(
      "event_to_state_groups",
      SqlKeyValues{{"event_id", event.event_id()}},
      SqlKeyValues{{"state_group", sg_value}});

  // Событие могло стать отклонённым после полной ресинхронизации (или наоборот).
  const bool rejection_status_changed =
      context.rejected.has_value() != event.rejected_reason().has_value();

  if (rejection_status_changed) {
    if (hooks_.mark_event_rejected_txn) {
      hooks_.mark_event_rejected_txn(txn, event.event_id(), context.rejected);
    } else {
      // Резервное обновление таблицы rejections напрямую.
      if (context.rejected.has_value()) {
        txn.simple_upsert_txn(
            "rejections",
            SqlKeyValues{{"event_id", event.event_id()}},
            SqlKeyValues{
                {"reason", *context.rejected},
                {"last_check", std::string("resync")},
            });
      } else {
        txn.simple_delete_txn(
            "rejections", SqlKeyValues{{"event_id", event.event_id()}});
      }
      txn.call_after([this, ev_id = event.event_id()]() {
        const CacheKey key{ev_id};
        attempt_to_invalidate_cache("have_seen_event", key);
        attempt_to_invalidate_cache("get_event_ordering", key);
        attempt_to_invalidate_cache("_fetch_event_row", key);
        attempt_to_invalidate_cache("get_rejection_reason", key);
        attempt_to_invalidate_cache("is_event_rejected", key);
      });
    }
  }

  txn.simple_delete_one_txn(
      "partial_state_events", SqlKeyValues{{"event_id", event.event_id()}});

  txn.call_after([this, ev_id = event.event_id()]() {
    if (hooks_.invalidate_is_partial_state_event) {
      hooks_.invalidate_is_partial_state_event(ev_id);
    } else {
      attempt_to_invalidate_cache("is_partial_state_event", CacheKey{ev_id});
    }
  });

  txn.call_after([this, ev_id = event.event_id(), state_group]() {
    state_group_for_event_cache_.prefill(ev_id, state_group);
  });

  txn.simple_insert_txn(
      "un_partial_stated_event_stream",
      SqlKeyValues{
          {"stream_id", un_partial_state_event_stream_id},
          {"instance_name", instance_name_},
          {"event_id", event.event_id()},
          {"rejection_status_changed", rejection_status_changed},
      });

  txn.call_after([this]() {
    if (hooks_.on_new_replication_data) {
      hooks_.on_new_replication_data();
    }
  });
}

void StateStore::process_replication_position(std::string_view stream_name,
                                              std::string_view instance_name,
                                              std::int64_t token) {
  if (stream_name == UN_PARTIAL_STATED_EVENT_STREAM_NAME &&
      un_partial_stated_events_stream_id_gen_ != nullptr) {
    un_partial_stated_events_stream_id_gen_->advance(instance_name, token);
  }
  SQLBaseStore::process_replication_position(stream_name, instance_name, token);
}

std::int64_t StateStore::get_un_partial_stated_events_current_token() const {
  return un_partial_stated_events_stream_id_gen_ != nullptr
             ? un_partial_stated_events_stream_id_gen_->get_current_token()
             : 0;
}

// ============================================================================
// StateDeltasStore (synapse/storage/databases/main/state_deltas.py)
// ============================================================================

StateDeltasStore::StateDeltasStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* background_updater,
    StateDeltasStoreHooks hooks,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      hooks_(std::move(hooks)) {
  if (background_updater != nullptr) {
    register_background_updates(*background_updater);
  }
  init_delta_stream_cache(nullptr);
}

StateDeltasStore::StateDeltasStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* background_updater,
    StateDeltasStoreHooks hooks,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      hooks_(std::move(hooks)) {
  if (background_updater != nullptr) {
    register_background_updates(*background_updater);
  }
  init_delta_stream_cache(db_conn);
}

void StateDeltasStore::register_background_updates(BackgroundUpdater& updater) {
  updater.register_background_index_update(
      std::string(DELTA_STREAM_ROOM_INDEX_UPDATE_NAME),
      "current_state_delta_stream_room_id_stream_id_idx",
      "current_state_delta_stream",
      {"room_id", "stream_id"});
}

void StateDeltasStore::init_delta_stream_cache(
    LoggingDatabaseConnection* db_conn) {
  std::int64_t max_pos = 0;
  if (hooks_.get_room_max_stream_ordering) {
    max_pos = hooks_.get_room_max_stream_ordering();
  } else {
    max_pos = get_max_stream_id_in_current_state_deltas();
  }

  std::unordered_map<std::string, std::int64_t> prefilled;
  std::int64_t earliest_pos = max_pos;
  try {
    if (db_conn != nullptr) {
      std::tie(prefilled, earliest_pos) = get_cache_dict(
          *db_conn,
          "current_state_delta_stream",
          "room_id",
          "stream_id",
          max_pos);
    } else {
      std::tie(prefilled, earliest_pos) = get_cache_dict(
          "current_state_delta_stream", "room_id", "stream_id", max_pos);
    }
  } catch (const std::exception& ex) {
    state_deltas_logger()->warning(
        std::string("Failed to prefill CurrentStateDeltaStreamChangeCache: ") +
        ex.what());
    earliest_pos = max_pos;
    prefilled.clear();
  }

  curr_state_delta_stream_cache_ =
      std::make_unique<pcp::util::caches::StreamChangeCache>(
          "CurrentStateDeltaStreamChangeCache",
          server_name_,
          earliest_pos,
          /*max_size=*/10000,
          prefilled);
}

std::pair<std::int64_t, std::vector<StateDelta>>
StateDeltasStore::get_partial_current_state_deltas(
    std::int64_t prev_stream_id,
    std::int64_t max_stream_id,
    std::int64_t limit) {
  auto scope =
      pcp::logging::start_active_span("get_partial_current_state_deltas");

  if (prev_stream_id >= max_stream_id || limit <= 0) {
    return {max_stream_id, {}};
  }

  return db_pool_->run_interaction(
      "get_partial_current_state_deltas",
      [&](LoggingTransaction& txn)
          -> std::pair<std::int64_t, std::vector<StateDelta>> {
        // Запрашиваем limit + 1 строку, чтобы обнаружить усечение посередине группы stream_id.
        const std::string sql =
            "SELECT stream_id, room_id, type, state_key, event_id, prev_event_id "
            "FROM current_state_delta_stream "
            "WHERE ? < stream_id AND stream_id <= ? "
            "ORDER BY stream_id ASC "
            "LIMIT ?";
        txn.execute(sql, {prev_stream_id, max_stream_id, limit + 1});
        auto rows = txn.fetchall();

        if (rows.empty()) {
          return {max_stream_id, {}};
        }

        std::int64_t return_stream_id = max_stream_id;

        if (static_cast<std::int64_t>(rows.size()) > limit) {
          // Если превысили лимит, нельзя разрывать записи с одинаковым stream_id.
          const std::int64_t first_stream_id = sql_as_int(rows.front()[0]);
          const std::int64_t last_stream_id = sql_as_int(rows.back()[0]);

          if (first_stream_id == last_stream_id) {
            // Все limit + 1 строк относятся к одному stream_id — догружаем всю группу целиком.
            txn.execute(
                "SELECT stream_id, room_id, type, state_key, event_id, prev_event_id "
                "FROM current_state_delta_stream "
                "WHERE stream_id = ?",
                {first_stream_id});
            rows = txn.fetchall();
            return_stream_id = first_stream_id;
          } else {
            // Отбрасываем хвост, принадлежащий неполной группе last_stream_id.
            while (!rows.empty() &&
                   sql_as_int(rows.back()[0]) == last_stream_id) {
              rows.pop_back();
            }
            return_stream_id = rows.empty() ? prev_stream_id
                                            : sql_as_int(rows.back()[0]);
          }
        }

        std::vector<StateDelta> deltas;
        deltas.reserve(rows.size());
        for (const auto& row : rows) {
          if (row.size() < 6) {
            continue;
          }
          deltas.push_back(StateDelta{
              .stream_id = sql_as_int(row[0]),
              .room_id = sql_as_str(row[1]),
              .event_type = sql_as_str(row[2]),
              .state_key = sql_as_str(row[3]),
              .event_id = sql_as_opt_str(row[4]),
              .prev_event_id = sql_as_opt_str(row[5]),
          });
        }

        return {return_stream_id, std::move(deltas)};
      });
}

std::int64_t StateDeltasStore::get_max_stream_id_in_current_state_deltas() {
  return db_pool_->run_interaction(
      "get_max_stream_id_in_current_state_deltas",
      [](LoggingTransaction& txn) -> std::int64_t {
        txn.execute("SELECT MAX(stream_id) FROM current_state_delta_stream");
        auto row = txn.fetchone();
        if (!row.has_value() || row->empty() || sql_is_null((*row)[0])) {
          return 0;
        }
        return sql_as_int((*row)[0]);
      });
}

std::vector<StateDelta> StateDeltasStore::get_current_state_deltas_for_room_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const std::optional<pcp::types::RoomStreamToken>& from_token,
    const std::optional<pcp::types::RoomStreamToken>& to_token) {
  auto [from_clause, from_args] = build_from_clause(from_token);
  auto [to_clause, to_args] = build_to_clause(to_token);

  SqlParams args;
  args.reserve(1 + from_args.size() + to_args.size());
  args.emplace_back(room_id);
  args.insert(args.end(), from_args.begin(), from_args.end());
  args.insert(args.end(), to_args.begin(), to_args.end());

  const std::string sql =
      "SELECT instance_name, stream_id, type, state_key, event_id, prev_event_id "
      "FROM current_state_delta_stream "
      "WHERE room_id = ? " +
      from_clause + " " + to_clause +
      " ORDER BY stream_id ASC";

  txn.execute(sql, args);

  std::vector<StateDelta> deltas;
  for (const auto& row : txn.fetchall()) {
    if (row.size() < 6) {
      continue;
    }
    const auto row_instance = sql_as_opt_str(row[0]);
    const std::int64_t row_stream = sql_as_int(row[1]);
    if (!filter_results_by_stream(from_token, to_token, row_instance, row_stream)) {
      continue;
    }
    deltas.push_back(StateDelta{
        .stream_id = row_stream,
        .room_id = room_id,
        .event_type = sql_as_str(row[2]),
        .state_key = sql_as_str(row[3]),
        .event_id = sql_as_opt_str(row[4]),
        .prev_event_id = sql_as_opt_str(row[5]),
    });
  }
  return deltas;
}

std::vector<StateDelta> StateDeltasStore::get_current_state_deltas_for_room(
    const std::string& room_id,
    const std::optional<pcp::types::RoomStreamToken>& from_token,
    const std::optional<pcp::types::RoomStreamToken>& to_token) {
  auto scope =
      pcp::logging::start_active_span("get_current_state_deltas_for_room");

  if (to_token.has_value() && from_token.has_value() &&
      to_token->is_before_or_eq(*from_token)) {
    return {};
  }

  if (from_token.has_value() && curr_state_delta_stream_cache_ != nullptr &&
      !curr_state_delta_stream_cache_->has_entity_changed(
          room_id, from_token->stream)) {
    return {};
  }

  return db_pool_->run_interaction(
      "get_current_state_deltas_for_room",
      [this, &room_id, &from_token, &to_token](LoggingTransaction& txn) {
        return get_current_state_deltas_for_room_txn(
            txn, room_id, from_token, to_token);
      });
}

std::vector<StateDelta>
StateDeltasStore::get_current_state_deltas_for_room_by_event_position_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const std::optional<pcp::types::RoomStreamToken>& from_token,
    const std::optional<pcp::types::RoomStreamToken>& to_token) {
  SqlParams args;
  args.emplace_back(room_id);

  std::string lower_clause;
  if (from_token.has_value()) {
    // Находим stream_id граничного пакета from_token: максимальный stream_id <= from_token.stream.
    txn.execute(
        "SELECT MAX(stream_id) FROM current_state_delta_stream "
        "WHERE room_id = ? AND stream_id <= ?",
        {room_id, from_token->stream});
    const auto row = txn.fetchone();
    std::optional<std::int64_t> from_batch_stream_id;
    if (row.has_value() && !row->empty() && !sql_is_null((*row)[0])) {
      from_batch_stream_id = sql_as_int((*row)[0]);
    }

    if (from_batch_stream_id.has_value()) {
      lower_clause = "AND ? <= stream_id";
      args.emplace_back(*from_batch_stream_id);
    } else {
      lower_clause = "AND ? < stream_id";
      args.emplace_back(from_token->stream);
    }
  }

  std::string upper_clause;
  if (to_token.has_value()) {
    upper_clause = "AND stream_id <= ?";
    args.emplace_back(to_token->get_max_stream_pos());
  }

  const std::string sql =
      "SELECT instance_name, stream_id, type, state_key, event_id, prev_event_id "
      "FROM current_state_delta_stream "
      "WHERE room_id = ? " +
      lower_clause + " " + upper_clause +
      " ORDER BY stream_id ASC";
  txn.execute(sql, args);
  const auto rows = txn.fetchall();

  // Определяем stream_id граничных пакетов from_token и to_token для каждого инстанса-писателя.
  std::set<std::pair<std::string, std::int64_t>> token_batch_stream_ids;
  const std::array<const std::optional<pcp::types::RoomStreamToken>*, 2> tokens{
      &from_token, &to_token};

  for (const auto* tok_ptr : tokens) {
    if (!tok_ptr->has_value()) {
      continue;
    }
    const auto& token = **tok_ptr;
    std::unordered_map<std::string, std::int64_t> latest_by_instance;
    for (const auto& row : rows) {
      if (row.size() < 6) {
        continue;
      }
      auto opt_inst = sql_as_opt_str(row[0]);
      std::string inst =
          (opt_inst.has_value() && !opt_inst->empty())
              ? std::move(*opt_inst)
              : std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME);
      const std::int64_t stream_id = sql_as_int(row[1]);
      if (stream_id <= token.get_stream_pos_for_instance(inst)) {
        auto it = latest_by_instance.find(inst);
        if (it == latest_by_instance.end()) {
          latest_by_instance.emplace(std::move(inst), stream_id);
        } else {
          it->second = std::max(it->second, stream_id);
        }
      }
    }
    for (const auto& [inst, sid] : latest_by_instance) {
      token_batch_stream_ids.emplace(inst, sid);
    }
  }

  // Только строки из двух граничных пакетов нуждаются в уточнении позиции по таблице events.
  std::vector<std::string> token_batch_event_ids;
  for (const auto& row : rows) {
    if (row.size() < 6) {
      continue;
    }
    auto opt_event_id = sql_as_opt_str(row[4]);
    if (!opt_event_id.has_value()) {
      continue;
    }
    auto opt_inst = sql_as_opt_str(row[0]);
    const std::string inst =
        (opt_inst.has_value() && !opt_inst->empty())
            ? *opt_inst
            : std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME);
    const std::int64_t stream_id = sql_as_int(row[1]);
    if (token_batch_stream_ids.contains({inst, stream_id})) {
      token_batch_event_ids.push_back(std::move(*opt_event_id));
    }
  }

  std::unordered_map<std::string, std::pair<std::optional<std::string>, std::int64_t>>
      event_positions;
  for (const auto& chunk : pcp::util::batch_iter(token_batch_event_ids, 1000)) {
    auto [clause, clause_args] =
        txn.make_in_list_sql_clause("event_id", chunk);
    txn.execute(
        "SELECT event_id, instance_name, stream_ordering "
        "FROM events WHERE " +
            clause,
        clause_args);
    for (const auto& row : txn.fetchall()) {
      if (row.size() < 3 || sql_is_null(row[2])) {
        continue;
      }
      event_positions.emplace(
          sql_as_str(row[0]),
          std::make_pair(sql_as_opt_str(row[1]), sql_as_int(row[2])));
    }
  }

  std::vector<StateDelta> deltas;
  deltas.reserve(rows.size());
  for (const auto& row : rows) {
    if (row.size() < 6) {
      continue;
    }
    const auto row_instance = sql_as_opt_str(row[0]);
    const std::int64_t row_stream = sql_as_int(row[1]);
    const auto event_id = sql_as_opt_str(row[4]);

    std::optional<std::string> effective_instance = row_instance;
    std::int64_t effective_stream = row_stream;

    const std::string norm_inst =
        (row_instance.has_value() && !row_instance->empty())
            ? *row_instance
            : std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME);

    if (event_id.has_value() &&
        token_batch_stream_ids.contains({norm_inst, row_stream})) {
      if (auto pos_it = event_positions.find(*event_id);
          pos_it != event_positions.end() && pos_it->second.second > row_stream) {
        effective_instance = pos_it->second.first;
        effective_stream = pos_it->second.second;
      }
    }

    if (filter_results_by_stream(
            from_token, to_token, effective_instance, effective_stream)) {
      deltas.push_back(StateDelta{
          .stream_id = row_stream,
          .room_id = room_id,
          .event_type = sql_as_str(row[2]),
          .state_key = sql_as_str(row[3]),
          .event_id = event_id,
          .prev_event_id = sql_as_opt_str(row[5]),
      });
    }
  }

  return deltas;
}

std::vector<StateDelta>
StateDeltasStore::get_current_state_deltas_for_room_by_event_position(
    const std::string& room_id,
    const std::optional<pcp::types::RoomStreamToken>& from_token,
    const std::optional<pcp::types::RoomStreamToken>& to_token) {
  auto scope = pcp::logging::start_active_span(
      "get_current_state_deltas_for_room_by_event_position");

  if (to_token.has_value() && from_token.has_value() &&
      to_token->is_before_or_eq(*from_token)) {
    return {};
  }

  if (from_token.has_value()) {
    const bool delta_changed =
        curr_state_delta_stream_cache_ == nullptr ||
        curr_state_delta_stream_cache_->has_entity_changed(
            room_id, from_token->stream);
    const bool events_changed =
        !hooks_.has_events_stream_changed ||
        hooks_.has_events_stream_changed(room_id, from_token->stream);

    if (!delta_changed && !events_changed) {
      return {};
    }
  }

  return db_pool_->run_interaction(
      "get_current_state_deltas_for_room_by_event_position",
      [this, &room_id, &from_token, &to_token](LoggingTransaction& txn) {
        return get_current_state_deltas_for_room_by_event_position_txn(
            txn, room_id, from_token, to_token);
      });
}

std::vector<StateDelta> StateDeltasStore::get_current_state_deltas_for_rooms(
    const std::vector<std::string>& room_ids,
    const pcp::types::RoomStreamToken& from_token,
    const pcp::types::RoomStreamToken& to_token) {
  auto scope =
      pcp::logging::start_active_span("get_current_state_deltas_for_rooms");

  if (room_ids.empty()) {
    return {};
  }

  std::vector<std::string> changed_rooms;
  if (curr_state_delta_stream_cache_ != nullptr) {
    auto changed_set = curr_state_delta_stream_cache_->get_entities_changed(
        room_ids, from_token.stream);
    if (changed_set.empty()) {
      return {};
    }
    changed_rooms.assign(changed_set.begin(), changed_set.end());
  } else {
    changed_rooms = room_ids;
  }

  const std::optional<pcp::types::RoomStreamToken> opt_from{from_token};
  const std::optional<pcp::types::RoomStreamToken> opt_to{to_token};

  std::vector<StateDelta> results;
  for (const auto& batch : pcp::util::batch_iter(changed_rooms, 1000)) {
    auto batch_deltas = db_pool_->run_interaction(
        "get_current_state_deltas_for_rooms",
        [&](LoggingTransaction& txn) {
          auto [clause, params] =
              txn.make_in_list_sql_clause("room_id", batch);
          params.emplace_back(from_token.stream);
          params.emplace_back(to_token.get_max_stream_pos());

          const std::string sql =
              "SELECT instance_name, stream_id, room_id, type, state_key, "
              "       event_id, prev_event_id "
              "FROM current_state_delta_stream "
              "WHERE " +
              clause +
              " AND ? < stream_id AND stream_id <= ? "
              "ORDER BY stream_id ASC";

          txn.execute(sql, params);

          std::vector<StateDelta> out;
          for (const auto& row : txn.fetchall()) {
            if (row.size() < 7) {
              continue;
            }
            const auto row_instance = sql_as_opt_str(row[0]);
            const std::int64_t row_stream = sql_as_int(row[1]);
            if (!filter_results_by_stream(
                    opt_from, opt_to, row_instance, row_stream)) {
              continue;
            }
            out.push_back(StateDelta{
                .stream_id = row_stream,
                .room_id = sql_as_str(row[2]),
                .event_type = sql_as_str(row[3]),
                .state_key = sql_as_str(row[4]),
                .event_id = sql_as_opt_str(row[5]),
                .prev_event_id = sql_as_opt_str(row[6]),
            });
          }
          return out;
        });

    results.insert(results.end(),
                   std::make_move_iterator(batch_deltas.begin()),
                   std::make_move_iterator(batch_deltas.end()));
  }

  return results;
}

void StateDeltasStore::notify_current_state_delta(const std::string& room_id,
                                                  std::int64_t stream_id) {
  if (curr_state_delta_stream_cache_ != nullptr) {
    curr_state_delta_stream_cache_->entity_has_changed(room_id, stream_id);
  }
}

}  // namespace pcp::storage::main
