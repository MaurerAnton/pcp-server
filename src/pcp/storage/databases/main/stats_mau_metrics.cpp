#include "pcp/storage/databases/main/stats_mau_metrics.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/runtime_helpers.hpp"
#include "pcp/util/threepids.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <set>
#include <stdexcept>

namespace pcp::storage::main {

namespace {

inline SqlValue to_sql_opt_str(const std::optional<std::string>& value) {
  return value.has_value() ? SqlValue(*value) : SqlValue(SQL_NULL);
}

inline std::string join_with_comma(const std::vector<std::string>& parts) {
  std::string out;
  for (std::size_t i = 0; i < parts.size(); ++i) {
    if (i > 0) {
      out += ", ";
    }
    out += parts[i];
  }
  return out;
}

}  // namespace

// ============================================================================
// Часть 1: StatsStore
// ============================================================================

const std::map<std::string, std::vector<std::string>>& absolute_stats_fields() {
  static const std::map<std::string, std::vector<std::string>> kFields = {
      {
          "room",
          {
              "current_state_events",
              "joined_members",
              "invited_members",
              "knocked_members",
              "left_members",
              "banned_members",
              "local_users_in_room",
          },
      },
      {
          "user",
          {
              "joined_rooms",
          },
      },
  };
  return kFields;
}

const std::map<std::string, std::pair<std::string, std::string>>&
stats_type_to_table() {
  static const std::map<std::string, std::pair<std::string, std::string>>
      kTables = {
          {"room", {"room_stats", "room_id"}},
          {"user", {"user_stats", "user_id"}},
      };
  return kTables;
}

const std::map<std::string, std::pair<std::string, std::string>>&
stats_type_to_origin_table() {
  static const std::map<std::string, std::pair<std::string, std::string>>
      kOrigins = {
          {"room", {"rooms", "room_id"}},
          {"user", {"users", "name"}},
      };
  return kOrigins;
}

std::string_view user_sort_order_to_string(UserSortOrder order) noexcept {
  switch (order) {
    case UserSortOrder::MEDIA_LENGTH:
      return "media_length";
    case UserSortOrder::MEDIA_COUNT:
      return "media_count";
    case UserSortOrder::USER_ID:
      return "user_id";
    case UserSortOrder::NAME:
      return "name";
    case UserSortOrder::DISPLAYNAME:
      return "displayname";
    case UserSortOrder::GUEST:
      return "is_guest";
    case UserSortOrder::ADMIN:
      return "admin";
    case UserSortOrder::DEACTIVATED:
      return "deactivated";
    case UserSortOrder::USER_TYPE:
      return "user_type";
    case UserSortOrder::AVATAR_URL:
      return "avatar_url";
    case UserSortOrder::SHADOW_BANNED:
      return "shadow_banned";
    case UserSortOrder::CREATION_TS:
      return "creation_ts";
    case UserSortOrder::LAST_SEEN_TS:
      return "last_seen_ts";
    case UserSortOrder::LOCKED:
      return "locked";
  }
  return "user_id";
}

std::optional<UserSortOrder> user_sort_order_from_string(
    std::string_view value) noexcept {
  if (value == "media_length") return UserSortOrder::MEDIA_LENGTH;
  if (value == "media_count") return UserSortOrder::MEDIA_COUNT;
  if (value == "user_id") return UserSortOrder::USER_ID;
  if (value == "name") return UserSortOrder::NAME;
  if (value == "displayname") return UserSortOrder::DISPLAYNAME;
  if (value == "is_guest") return UserSortOrder::GUEST;
  if (value == "admin") return UserSortOrder::ADMIN;
  if (value == "deactivated") return UserSortOrder::DEACTIVATED;
  if (value == "user_type") return UserSortOrder::USER_TYPE;
  if (value == "avatar_url") return UserSortOrder::AVATAR_URL;
  if (value == "shadow_banned") return UserSortOrder::SHADOW_BANNED;
  if (value == "creation_ts") return UserSortOrder::CREATION_TS;
  if (value == "last_seen_ts") return UserSortOrder::LAST_SEEN_TS;
  if (value == "locked") return UserSortOrder::LOCKED;
  return std::nullopt;
}

StatsStore::StatsStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<BackgroundUpdater> updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      updates_(std::move(updates)),
      stats_enabled_(config_ != nullptr ? config_->stats.stats_enabled : true) {
  earliest_token_cache_ = std::make_unique<
      pcp::util::caches::LruCache<std::pair<std::string, std::string>,
                                  std::optional<int64_t>>>(
      10000,
      *clock_,
      server_name_,
      std::string("get_earliest_token_for_stats"));

  register_cache(
      "get_earliest_token_for_stats",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (key.size() == 2) {
                  earliest_token_cache_->invalidate(
                      {sql_as_str(key[0]), sql_as_str(key[1])});
                } else {
                  earliest_token_cache_->invalidate_all();
                }
              },
          .invalidate_all =
              [this]() { earliest_token_cache_->invalidate_all(); },
      });

  if (updates_) {
    register_background_updates(*updates_);
  }
}

void StatsStore::register_background_updates(BackgroundUpdater& updates) {
  updates.register_background_update_handler(
      "populate_stats_process_rooms",
      [this](const pcp::Json& progress, int64_t batch_size) {
        return populate_stats_process_rooms(progress, batch_size);
      });
  updates.register_background_update_handler(
      "populate_stats_process_users",
      [this](const pcp::Json& progress, int64_t batch_size) {
        return populate_stats_process_users(progress, batch_size);
      });
}

void StatsStore::end_bg_update(std::string_view update_name) {
  if (updates_) {
    updates_->end_background_update(update_name);
  } else {
    db_pool_->simple_delete(
        "background_updates",
        {{"update_name", SqlValue(std::string(update_name))}},
        "end_background_update");
  }
}

void StatsStore::update_bg_progress(std::string_view update_name,
                                    const pcp::Json& progress) {
  if (updates_) {
    updates_->background_update_progress(update_name, progress);
  } else {
    db_pool_->simple_update_one(
        "background_updates",
        {{"update_name", SqlValue(std::string(update_name))}},
        {{"progress_json", SqlValue(pcp::util::encode_json(progress))}},
        "background_update_progress");
  }
}

int64_t StatsStore::populate_stats_process_users(const pcp::Json& progress,
                                                 int64_t batch_size) {
  if (!stats_enabled_) {
    end_bg_update("populate_stats_process_users");
    return 1;
  }

  pcp::Json next_progress = progress.is_object() ? progress : pcp::Json::object();
  const std::string last_user_id =
      (next_progress.contains("last_user_id") &&
       next_progress["last_user_id"].is_string())
          ? next_progress["last_user_id"].get<std::string>()
          : "";

  auto users_to_work_on = db_pool_->run_interaction(
      "_populate_stats_process_users",
      [&](LoggingTransaction& txn) -> std::vector<std::string> {
        txn.execute(
            "SELECT DISTINCT name FROM users "
            "WHERE name > ? "
            "ORDER BY name ASC "
            "LIMIT ?",
            {SqlValue(last_user_id), SqlValue(batch_size)});
        auto rows = txn.fetchall();
        std::vector<std::string> out;
        out.reserve(rows.size());
        for (const auto& row : rows) {
          out.push_back(sql_as_str(row[0]));
        }
        return out;
      });

  if (users_to_work_on.empty()) {
    end_bg_update("populate_stats_process_users");
    return 1;
  }

  for (const auto& user_id : users_to_work_on) {
    calculate_and_set_initial_state_for_user(user_id);
    next_progress["last_user_id"] = user_id;
  }

  update_bg_progress("populate_stats_process_users", next_progress);
  return static_cast<int64_t>(users_to_work_on.size());
}

int64_t StatsStore::populate_stats_process_rooms(const pcp::Json& progress,
                                                 int64_t batch_size) {
  if (!stats_enabled_) {
    end_bg_update("populate_stats_process_rooms");
    return 1;
  }

  pcp::Json next_progress = progress.is_object() ? progress : pcp::Json::object();
  const std::string last_room_id =
      (next_progress.contains("last_room_id") &&
       next_progress["last_room_id"].is_string())
          ? next_progress["last_room_id"].get<std::string>()
          : "";

  auto rooms_to_work_on = db_pool_->run_interaction(
      "populate_stats_rooms_get_batch",
      [&](LoggingTransaction& txn) -> std::vector<std::string> {
        txn.execute(
            "SELECT DISTINCT room_id FROM current_state_events "
            "WHERE room_id > ? "
            "ORDER BY room_id ASC "
            "LIMIT ?",
            {SqlValue(last_room_id), SqlValue(batch_size)});
        auto rows = txn.fetchall();
        std::vector<std::string> out;
        out.reserve(rows.size());
        for (const auto& row : rows) {
          out.push_back(sql_as_str(row[0]));
        }
        return out;
      });

  if (rooms_to_work_on.empty()) {
    end_bg_update("populate_stats_process_rooms");
    return 1;
  }

  for (const auto& room_id : rooms_to_work_on) {
    calculate_and_set_initial_state_for_room(room_id);
    next_progress["last_room_id"] = room_id;
  }

  update_bg_progress("populate_stats_process_rooms", next_progress);
  return static_cast<int64_t>(rooms_to_work_on.size());
}

int64_t StatsStore::get_stats_positions() {
  auto val = db_pool_->simple_select_one_onecol(
      "stats_incremental_position",
      {},
      "stream_id",
      /*allow_none=*/false,
      "stats_incremental_position");
  return val.has_value() ? sql_as_int(*val) : 0;
}

void StatsStore::update_room_state(const std::string& room_id,
                                   pcp::Json fields) {
  if (!fields.is_object()) {
    throw std::invalid_argument("update_room_state requires a JSON object");
  }

  static constexpr std::array<std::string_view, 9> kStringCols = {
      "join_rules",
      "history_visibility",
      "encryption",
      "name",
      "topic",
      "avatar",
      "canonical_alias",
      "guest_access",
      "room_type",
  };

  // Проверяем валидность строковых полей: невалидные значения (не строка или
  // содержащие NUL-байт) перезаписываются на SQL NULL; отсутствующие ключи
  // не затрагиваются.
  SqlKeyValues sql_fields;
  for (auto it = fields.begin(); it != fields.end(); ++it) {
    const std::string& key = it.key();
    const pcp::Json& val = it.value();

    const bool is_string_col =
        std::find(kStringCols.begin(), kStringCols.end(), key) !=
        kStringCols.end();

    if (is_string_col) {
      if (!val.is_string()) {
        sql_fields[key] = SqlValue(SQL_NULL);
      } else {
        const std::string& s = val.get_ref<const std::string&>();
        if (s.find('\0') != std::string::npos) {
          sql_fields[key] = SqlValue(SQL_NULL);
        } else {
          sql_fields[key] = SqlValue(s);
        }
      }
    } else if (val.is_null()) {
      sql_fields[key] = SqlValue(SQL_NULL);
    } else if (val.is_boolean()) {
      sql_fields[key] = SqlValue(val.get<bool>());
    } else if (val.is_number_integer()) {
      sql_fields[key] = SqlValue(val.get<int64_t>());
    } else if (val.is_string()) {
      sql_fields[key] = SqlValue(val.get<std::string>());
    } else {
      sql_fields[key] = sql_from_json(val);
    }
  }

  db_pool_->simple_upsert("room_stats_state",
                          {{"room_id", SqlValue(room_id)}},
                          sql_fields,
                          {},
                          "",
                          "update_room_state");
}

std::optional<int64_t> StatsStore::get_earliest_token_for_stats(
    const std::string& stats_type,
    const std::string& id) {
  const std::pair<std::string, std::string> cache_key{stats_type, id};
  if (auto cached = earliest_token_cache_->get(cache_key); cached.has_value()) {
    return *cached;
  }

  const auto& tables = stats_type_to_table();
  const auto it = tables.find(stats_type);
  if (it == tables.end()) {
    throw std::invalid_argument("Unknown stats_type: " + stats_type);
  }
  const auto& [table, id_col] = it->second;

  auto row = db_pool_->simple_select_one_onecol(
      table + "_current",
      {{id_col, SqlValue(id)}},
      "completed_delta_stream_id",
      /*allow_none=*/true,
      "get_earliest_token_for_stats");

  std::optional<int64_t> result;
  if (row.has_value() && !sql_is_null(*row)) {
    result = sql_as_int(*row);
  }
  earliest_token_cache_->set(cache_key, result);
  return result;
}

void StatsStore::bulk_update_stats_delta(
    int64_t ts,
    const std::map<std::string,
                   std::map<std::string, std::map<std::string, int64_t>>>&
        updates,
    int64_t stream_id) {
  auto log = pcp::logging::get_logger("synapse.storage.databases.main.stats");

  db_pool_->run_interaction(
      "bulk_update_stats_delta", [&](LoggingTransaction& txn) {
        for (const auto& [stats_type, stats_updates] : updates) {
          for (const auto& [stats_id, fields] : stats_updates) {
            log->debugf("Updating %s stats for %s",
                        stats_type.c_str(),
                        stats_id.c_str());
            update_stats_delta_txn(
                txn, ts, stats_type, stats_id, fields, stream_id);
          }
        }

        DatabasePool::simple_update_one_txn(
            txn,
            "stats_incremental_position",
            {},
            {{"stream_id", SqlValue(stream_id)}});
      });
}

void StatsStore::update_stats_delta(
    int64_t ts,
    const std::string& stats_type,
    const std::string& stats_id,
    const std::map<std::string, int64_t>& fields,
    int64_t complete_with_stream_id,
    const std::optional<std::map<std::string, int64_t>>&
        absolute_field_overrides) {
  db_pool_->run_interaction(
      "update_stats_delta", [&](LoggingTransaction& txn) {
        update_stats_delta_txn(txn,
                               ts,
                               stats_type,
                               stats_id,
                               fields,
                               complete_with_stream_id,
                               absolute_field_overrides);
      });
}

void StatsStore::update_stats_delta_txn(
    LoggingTransaction& txn,
    int64_t /*ts*/,
    const std::string& stats_type,
    const std::string& stats_id,
    const std::map<std::string, int64_t>& fields,
    int64_t complete_with_stream_id,
    const std::optional<std::map<std::string, int64_t>>&
        absolute_field_overrides) {
  const auto& tables = stats_type_to_table();
  const auto tbl_it = tables.find(stats_type);
  if (tbl_it == tables.end()) {
    throw std::invalid_argument("Unknown stats_type: " + stats_type);
  }
  const auto& [table, id_col] = tbl_it->second;

  const auto& abs_fields_map = absolute_stats_fields();
  const auto& abs_field_names = abs_fields_map.at(stats_type);

  auto is_known_field = [&](const std::string& name) {
    return std::find(abs_field_names.begin(), abs_field_names.end(), name) !=
           abs_field_names.end();
  };

  for (const auto& [field, _] : fields) {
    if (!is_known_field(field)) {
      throw std::invalid_argument(field +
                                  " is not a recognised field for stats type " +
                                  stats_type);
    }
  }
  if (absolute_field_overrides.has_value()) {
    for (const auto& [field, _] : *absolute_field_overrides) {
      if (!is_known_field(field)) {
        throw std::invalid_argument(
            field + " is not a recognised field for stats type " + stats_type);
      }
    }
  }

  std::map<std::string, int64_t> deltas_of_absolute_fields;
  for (const auto& key : abs_field_names) {
    if (absolute_field_overrides.has_value() &&
        absolute_field_overrides->contains(key)) {
      continue;
    }
    const auto fit = fields.find(key);
    deltas_of_absolute_fields[key] = (fit != fields.end()) ? fit->second : 0;
  }

  SqlKeyValues absolutes;
  if (absolute_field_overrides.has_value()) {
    for (const auto& [k, v] : *absolute_field_overrides) {
      absolutes[k] = SqlValue(v);
    }
  }
  absolutes["completed_delta_stream_id"] = SqlValue(complete_with_stream_id);

  upsert_with_additive_relatives_txn(txn,
                                     table + "_current",
                                     {{id_col, SqlValue(stats_id)}},
                                     absolutes,
                                     deltas_of_absolute_fields);
}

void StatsStore::upsert_with_additive_relatives_txn(
    LoggingTransaction& txn,
    std::string_view table,
    const SqlKeyValues& keyvalues,
    const SqlKeyValues& absolutes,
    const std::map<std::string, int64_t>& additive_relatives) {
  validate_sql_identifier(table, "table", /*allow_qualified=*/true);

  std::vector<std::string> key_cols;
  std::vector<std::string> insert_cols;
  std::vector<std::string> updates;
  SqlParams qargs;

  key_cols.reserve(keyvalues.size());
  insert_cols.reserve(keyvalues.size() + absolutes.size() +
                      additive_relatives.size());
  qargs.reserve(keyvalues.size() + absolutes.size() +
                additive_relatives.size());

  for (const auto& [k, v] : keyvalues) {
    validate_sql_identifier(k, "key column");
    key_cols.push_back(k);
    insert_cols.push_back(k);
    qargs.push_back(v);
  }
  for (const auto& [field, v] : absolutes) {
    validate_sql_identifier(field, "absolute column");
    insert_cols.push_back(field);
    qargs.push_back(v);
    updates.push_back(field + " = EXCLUDED." + field);
  }
  for (const auto& [field, v] : additive_relatives) {
    validate_sql_identifier(field, "relative column");
    insert_cols.push_back(field);
    qargs.emplace_back(v);
    updates.push_back(field + " = EXCLUDED." + field + " + COALESCE(" +
                      std::string(table) + "." + field + ", 0)");
  }

  std::vector<std::string> placeholders(insert_cols.size(), "?");

  const std::string sql =
      "INSERT INTO " + std::string(table) + " (" +
      join_with_comma(insert_cols) + ") VALUES (" +
      join_with_comma(placeholders) + ") ON CONFLICT (" +
      join_with_comma(key_cols) + ") DO UPDATE SET " + join_with_comma(updates);

  txn.execute(sql, qargs);
}

int64_t StatsStore::get_room_max_stream_ordering_for_stats(
    LoggingTransaction& txn) {
  txn.execute("SELECT COALESCE(MAX(stream_ordering), 0) FROM events");
  auto row = txn.fetchone();
  return (row.has_value() && !row->empty()) ? sql_as_int((*row)[0]) : 0;
}

int64_t StatsStore::get_max_stream_id_in_current_state_deltas_txn(
    LoggingTransaction& txn) {
  auto val = DatabasePool::simple_select_one_onecol_txn(
      txn,
      "current_state_delta_stream",
      {},
      "COALESCE(MAX(stream_id), -1)",
      /*allow_none=*/false);
  return val.has_value() ? sql_as_int(*val) : -1;
}

std::vector<std::string> StatsStore::get_users_in_room_for_stats_txn(
    LoggingTransaction& txn,
    const std::string& room_id) {
  txn.execute(
      "SELECT state_key FROM current_state_events "
      "WHERE room_id = ? AND type = ? AND membership = ?",
      {SqlValue(room_id),
       SqlValue(std::string(pcp::api::EventTypes::Member)),
       SqlValue(std::string(pcp::api::Membership::JOIN))});
  auto rows = txn.fetchall();
  std::vector<std::string> users;
  users.reserve(rows.size());
  for (const auto& row : rows) {
    users.push_back(sql_as_str(row[0]));
  }
  return users;
}

std::map<std::string, pcp::events::EventPtr>
StatsStore::fetch_events_map_for_stats(
    const std::vector<std::string>& event_ids) {
  if (event_ids.empty()) {
    return {};
  }
  if (events_map_provider_) {
    return events_map_provider_(event_ids);
  }

  return db_pool_->run_interaction(
      "get_events_for_stats",
      [&](LoggingTransaction& txn)
          -> std::map<std::string, pcp::events::EventPtr> {
        auto [in_clause, args] =
            txn.make_in_list_sql_clause("ej.event_id", event_ids);
        const std::string sql =
            "SELECT ej.event_id, ej.json, ej.internal_metadata, "
            "r.room_version, rej.reason "
            "FROM event_json AS ej "
            "LEFT JOIN rooms AS r ON r.room_id = ej.room_id "
            "LEFT JOIN rejections AS rej ON rej.event_id = ej.event_id "
            "WHERE " +
            in_clause;
        txn.execute(sql, args);
        auto rows = txn.fetchall();

        std::map<std::string, pcp::events::EventPtr> out;
        for (const auto& row : rows) {
          const std::string event_id = sql_as_str(row[0]);
          const std::string raw_json = sql_as_str(row[1]);
          const auto meta_str = sql_as_opt_str(row[2]);
          const std::string room_ver_id = sql_as_str(row[3], "1");
          const auto rejected_reason = sql_as_opt_str(row[4]);

          pcp::events::EventInternalMetadata internal_meta;
          if (meta_str.has_value() && !meta_str->empty()) {
            internal_meta = pcp::events::EventInternalMetadata::from_json(
                db_to_json(*meta_str));
          }
          const auto room_version =
              pcp::api::known_room_versions().get_or(room_ver_id,
                                                     pcp::api::RoomVersions::V1);
          auto ev = pcp::events::make_event_from_json(
              raw_json, room_version, std::move(internal_meta), rejected_reason);
          out.emplace(event_id, std::move(ev));
        }
        return out;
      });
}

void StatsStore::calculate_and_set_initial_state_for_room(
    const std::string& room_id) {
  struct InitialRoomStateData {
    std::vector<std::string> event_ids;
    std::map<std::string, int64_t> membership_counts;
    int64_t current_state_events_count = 0;
    std::vector<std::string> users_in_room;
    int64_t pos = 0;
  };

  auto data = db_pool_->run_interaction(
      "get_initial_state_for_room",
      [&](LoggingTransaction& txn) -> InitialRoomStateData {
        InitialRoomStateData d;
        d.pos = get_room_max_stream_ordering_for_stats(txn);

        const SqlParams state_types = {
            SqlValue(std::string(pcp::api::EventTypes::Create)),
            SqlValue(std::string(pcp::api::EventTypes::JoinRules)),
            SqlValue(std::string(pcp::api::EventTypes::RoomHistoryVisibility)),
            SqlValue(std::string(pcp::api::EventTypes::RoomEncryption)),
            SqlValue(std::string(pcp::api::EventTypes::Name)),
            SqlValue(std::string(pcp::api::EventTypes::Topic)),
            SqlValue(std::string(pcp::api::EventTypes::RoomAvatar)),
            SqlValue(std::string(pcp::api::EventTypes::CanonicalAlias)),
        };

        auto rows = DatabasePool::simple_select_many_txn(
            txn,
            "current_state_events",
            "type",
            state_types,
            {
                {"room_id", SqlValue(room_id)},
                {"state_key", SqlValue(std::string(""))},
            },
            {"event_id"});
        d.event_ids.reserve(rows.size());
        for (const auto& row : rows) {
          d.event_ids.push_back(sql_as_str(row[0]));
        }

        txn.execute(
            "SELECT membership, count(*) FROM current_state_events "
            "WHERE room_id = ? AND type = 'm.room.member' "
            "GROUP BY membership",
            {SqlValue(room_id)});
        for (const auto& row : txn.fetchall()) {
          if (!sql_is_null(row[0])) {
            d.membership_counts[sql_as_str(row[0])] = sql_as_int(row[1]);
          }
        }

        txn.execute(
            "SELECT COUNT(*) FROM current_state_events WHERE room_id = ?",
            {SqlValue(room_id)});
        if (auto cnt_row = txn.fetchone();
            cnt_row.has_value() && !cnt_row->empty()) {
          d.current_state_events_count = sql_as_int((*cnt_row)[0]);
        }

        d.users_in_room = get_users_in_room_for_stats_txn(txn, room_id);
        return d;
      });

  std::map<std::string, pcp::events::EventPtr> state_event_map;
  try {
    state_event_map = fetch_events_map_for_stats(data.event_ids);
  } catch (const std::exception& e) {
    pcp::logging::get_logger("synapse.storage.databases.main.stats")
        ->warningf(
            "Failed to fetch events for room %s, skipping stats calculation: %s.",
            room_id.c_str(),
            e.what());
    return;
  }

  pcp::Json room_state = {
      {"join_rules", nullptr},
      {"history_visibility", nullptr},
      {"encryption", nullptr},
      {"name", nullptr},
      {"topic", nullptr},
      {"avatar", nullptr},
      {"canonical_alias", nullptr},
      {"is_federatable", true},
      {"room_type", nullptr},
  };

  for (const auto& [_, event] : state_event_map) {
    if (!event) {
      continue;
    }
    const auto& content = event->content();
    const std::string& ev_type = event->type();

    if (ev_type == pcp::api::EventTypes::JoinRules) {
      room_state["join_rules"] =
          content.contains("join_rule") ? content["join_rule"] : pcp::Json(nullptr);
    } else if (ev_type == pcp::api::EventTypes::RoomHistoryVisibility) {
      room_state["history_visibility"] =
          content.contains("history_visibility")
              ? content["history_visibility"]
              : pcp::Json(nullptr);
    } else if (ev_type == pcp::api::EventTypes::RoomEncryption) {
      room_state["encryption"] =
          content.contains("algorithm") ? content["algorithm"] : pcp::Json(nullptr);
    } else if (ev_type == pcp::api::EventTypes::Name) {
      room_state["name"] =
          content.contains("name") ? content["name"] : pcp::Json(nullptr);
    } else if (ev_type == pcp::api::EventTypes::Topic) {
      auto topic = pcp::util::get_plain_text_topic_from_event_content(content);
      room_state["topic"] =
          topic.has_value() ? pcp::Json(*topic) : pcp::Json(nullptr);
    } else if (ev_type == pcp::api::EventTypes::RoomAvatar) {
      room_state["avatar"] =
          content.contains("url") ? content["url"] : pcp::Json(nullptr);
    } else if (ev_type == pcp::api::EventTypes::CanonicalAlias) {
      room_state["canonical_alias"] =
          content.contains("alias") ? content["alias"] : pcp::Json(nullptr);
    } else if (ev_type == pcp::api::EventTypes::Create) {
      const std::string fed_key(pcp::api::EventContentFields::FEDERATE);
      bool is_federatable = true;
      if (content.contains(fed_key)) {
        is_federatable =
            content[fed_key].is_boolean() && content[fed_key].get<bool>();
      }
      room_state["is_federatable"] = is_federatable;

      const std::string type_key(pcp::api::EventContentFields::ROOM_TYPE);
      if (content.contains(type_key) && content[type_key].is_string()) {
        room_state["room_type"] = content[type_key];
      }
    }
  }

  update_room_state(room_id, std::move(room_state));

  int64_t local_users_count = 0;
  for (const auto& u : data.users_in_room) {
    try {
      if (pcp::types::get_domain_from_id(u) == server_name_) {
        ++local_users_count;
      }
    } catch (const std::exception&) {
    }
  }

  auto count_for = [&](std::string_view membership) -> int64_t {
    const auto it = data.membership_counts.find(std::string(membership));
    return (it != data.membership_counts.end()) ? it->second : 0;
  };

  update_stats_delta(
      clock_->time_msec(),
      "room",
      room_id,
      {},
      data.pos,
      std::map<std::string, int64_t>{
          {"current_state_events", data.current_state_events_count},
          {"joined_members", count_for(pcp::api::Membership::JOIN)},
          {"invited_members", count_for(pcp::api::Membership::INVITE)},
          {"left_members", count_for(pcp::api::Membership::LEAVE)},
          {"banned_members", count_for(pcp::api::Membership::BAN)},
          {"knocked_members", count_for(pcp::api::Membership::KNOCK)},
          {"local_users_in_room", local_users_count},
      });
}

void StatsStore::calculate_and_set_initial_state_for_user(
    const std::string& user_id) {
  auto [joined_rooms, pos] = db_pool_->run_interaction(
      "calculate_and_set_initial_state_for_user",
      [&](LoggingTransaction& txn) -> std::pair<int64_t, int64_t> {
        const int64_t max_pos = get_max_stream_id_in_current_state_deltas_txn(txn);
        txn.execute(
            "SELECT COUNT(distinct room_id) FROM current_state_events "
            "WHERE type = 'm.room.member' AND state_key = ? "
            "AND membership = 'join'",
            {SqlValue(user_id)});
        auto row = txn.fetchone();
        const int64_t count =
            (row.has_value() && !row->empty()) ? sql_as_int((*row)[0]) : 0;
        return {count, max_pos};
      });

  update_stats_delta(clock_->time_msec(),
                     "user",
                     user_id,
                     {},
                     pos,
                     std::map<std::string, int64_t>{{"joined_rooms", joined_rooms}});
}

std::pair<std::vector<UserMediaUsage>, int64_t>
StatsStore::get_users_media_usage_paginate(
    int64_t start,
    int64_t limit,
    std::optional<int64_t> from_ts,
    std::optional<int64_t> until_ts,
    UserSortOrder order_by,
    pcp::api::Direction direction,
    const std::optional<std::string>& search_term) {
  std::string_view order_by_column;
  switch (order_by) {
    case UserSortOrder::MEDIA_LENGTH:
      order_by_column = "media_length";
      break;
    case UserSortOrder::MEDIA_COUNT:
      order_by_column = "media_count";
      break;
    case UserSortOrder::USER_ID:
      order_by_column = "lmr.user_id";
      break;
    case UserSortOrder::DISPLAYNAME:
      order_by_column = "displayname";
      break;
    default:
      throw pcp::api::StoreError(
          500,
          "Incorrect value for order_by provided: " +
              std::string(user_sort_order_to_string(order_by)));
  }

  const std::string_view order =
      (direction == pcp::api::Direction::BACKWARDS) ? "DESC" : "ASC";

  return db_pool_->run_interaction(
      "get_users_media_usage_paginate_txn",
      [&](LoggingTransaction& txn)
          -> std::pair<std::vector<UserMediaUsage>, int64_t> {
        std::vector<std::string> filters;
        SqlParams args;

        if (search_term.has_value() && !search_term->empty()) {
          filters.push_back("(lmr.user_id LIKE ? OR displayname LIKE ?)");
          args.emplace_back("@%" + *search_term + "%:%");
          args.emplace_back("%" + *search_term + "%");
        }
        if (from_ts.has_value() && *from_ts != 0) {
          filters.push_back("created_ts >= ?");
          args.emplace_back(*from_ts);
        }
        if (until_ts.has_value() && *until_ts != 0) {
          filters.push_back("created_ts <= ?");
          args.emplace_back(*until_ts);
        }

        std::string where_clause;
        if (!filters.empty()) {
          where_clause = "WHERE ";
          for (std::size_t i = 0; i < filters.size(); ++i) {
            if (i > 0) {
              where_clause += " AND ";
            }
            where_clause += filters[i];
          }
        }

        const std::string sql_base =
            "FROM local_media_repository AS lmr "
            "LEFT JOIN profiles AS p ON lmr.user_id = p.full_user_id " +
            where_clause +
            " GROUP BY lmr.user_id, displayname";

        // SQLite не поддерживает SELECT COUNT(*) OVER().
        const std::string count_sql =
            "SELECT COUNT(*) FROM (SELECT lmr.user_id " + sql_base +
            ") AS count_user_ids";
        txn.execute(count_sql, args);
        auto count_row = txn.fetchone();
        const int64_t count =
            (count_row.has_value() && !count_row->empty())
                ? sql_as_int((*count_row)[0])
                : 0;

        SqlParams data_args = args;
        data_args.emplace_back(limit);
        data_args.emplace_back(start);

        const std::string data_sql =
            "SELECT lmr.user_id, displayname, "
            "COUNT(lmr.user_id) AS media_count, "
            "SUM(media_length) AS media_length " +
            sql_base + " ORDER BY " + std::string(order_by_column) + " " +
            std::string(order) + " LIMIT ? OFFSET ?";
        txn.execute(data_sql, data_args);
        auto rows = txn.fetchall();

        std::vector<UserMediaUsage> users;
        users.reserve(rows.size());
        for (const auto& row : rows) {
          users.push_back(UserMediaUsage{
              .user_id = sql_as_str(row[0]),
              .displayname = sql_as_opt_str(row[1]),
              .media_count = sql_as_int(row[2]),
              .media_length = sql_as_int(row[3]),
          });
        }
        return {std::move(users), count};
      });
}

std::pair<std::vector<UserMediaUsage>, int64_t>
StatsStore::get_users_media_usage_paginate(
    int64_t start,
    int64_t limit,
    std::optional<int64_t> from_ts,
    std::optional<int64_t> until_ts,
    std::string_view order_by,
    pcp::api::Direction direction,
    const std::optional<std::string>& search_term) {
  auto parsed = user_sort_order_from_string(order_by);
  if (!parsed.has_value()) {
    throw pcp::api::StoreError(
        500, "Incorrect value for order_by provided: " + std::string(order_by));
  }
  return get_users_media_usage_paginate(
      start, limit, from_ts, until_ts, *parsed, direction, search_term);
}

// ============================================================================
// Часть 2: MonthlyActiveUsersWorkerStore / MonthlyActiveUsersStore
// ============================================================================

MonthlyActiveUsersWorkerStore::MonthlyActiveUsersWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    LoggingDatabaseConnection* db_conn,
    bool initialise_reserved_users_on_start,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)) {
  if (config_ != nullptr) {
    if (config_->redis.redis_enabled) {
      update_on_this_worker_ = config_->worker.run_background_tasks;
    } else {
      update_on_this_worker_ =
          (config_->worker.instance_name ==
           config::MAIN_PROCESS_INSTANCE_NAME);
    }
    limit_usage_by_mau_ = config_->server.limit_usage_by_mau;
    max_mau_value_ = config_->server.max_mau_value;
    mau_stats_only_ = config_->server.mau_stats_only;
  }

  user_last_seen_mau_cache_ = std::make_unique<
      pcp::util::caches::LruCache<std::string, std::optional<int64_t>>>(
      10000,
      *clock_,
      server_name_,
      std::string("user_last_seen_monthly_active"));

  register_cache(
      "get_monthly_active_count",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey&) {
                std::lock_guard<std::mutex> lock(mau_cache_mutex_);
                cached_mau_count_.reset();
              },
          .invalidate_all =
              [this]() {
                std::lock_guard<std::mutex> lock(mau_cache_mutex_);
                cached_mau_count_.reset();
              },
      });

  register_cache(
      "get_monthly_active_count_by_service",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey&) {
                std::lock_guard<std::mutex> lock(mau_cache_mutex_);
                cached_mau_count_by_service_.reset();
              },
          .invalidate_all =
              [this]() {
                std::lock_guard<std::mutex> lock(mau_cache_mutex_);
                cached_mau_count_by_service_.reset();
              },
      });

  register_cache(
      "user_last_seen_monthly_active",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty()) {
                  user_last_seen_mau_cache_->invalidate(sql_as_str(key[0]));
                } else {
                  user_last_seen_mau_cache_->invalidate_all();
                }
              },
          .invalidate_all =
              [this]() { user_last_seen_mau_cache_->invalidate_all(); },
      });

  if (initialise_reserved_users_on_start && update_on_this_worker_ &&
      config_ != nullptr &&
      !config_->server.mau_limits_reserved_threepids.empty() &&
      max_mau_value_ > 0) {
    const auto& all_reserved = config_->server.mau_limits_reserved_threepids;
    const std::size_t count =
        std::min<std::size_t>(all_reserved.size(),
                              static_cast<std::size_t>(max_mau_value_));
    std::vector<pcp::Json> reserved(all_reserved.begin(),
                                    all_reserved.begin() +
                                        static_cast<std::ptrdiff_t>(count));

    if (db_conn != nullptr) {
      TxnCallbackList after_cbs;
      TxnCallbackList async_after_cbs;
      TxnCallbackList exc_cbs;
      db_pool_->new_transaction(
          *db_conn,
          "initialise_mau_threepids",
          after_cbs,
          async_after_cbs,
          exc_cbs,
          [&](LoggingTransaction& txn) {
            initialise_reserved_users(txn, reserved);
          });
    } else {
      db_pool_->run_interaction(
          "initialise_mau_threepids", [&](LoggingTransaction& txn) {
            initialise_reserved_users(txn, reserved);
          });
    }
  }
}

void MonthlyActiveUsersWorkerStore::invalidate_mau_count_caches() {
  std::lock_guard<std::mutex> lock(mau_cache_mutex_);
  cached_mau_count_.reset();
  cached_mau_count_by_service_.reset();
}

void MonthlyActiveUsersWorkerStore::invalidate_user_last_seen_cache(
    const std::optional<std::string>& user_id) {
  if (user_id.has_value()) {
    user_last_seen_mau_cache_->invalidate(*user_id);
  } else {
    user_last_seen_mau_cache_->invalidate_all();
  }
}

std::optional<std::string>
MonthlyActiveUsersWorkerStore::get_user_id_by_threepid_txn(
    LoggingTransaction& txn,
    const std::string& medium,
    const std::string& address) {
  auto val = DatabasePool::simple_select_one_onecol_txn(
      txn,
      "user_threepids",
      {
          {"medium", SqlValue(medium)},
          {"address", SqlValue(address)},
      },
      "user_id",
      /*allow_none=*/true);
  if (!val.has_value() || sql_is_null(*val)) {
    return std::nullopt;
  }
  return sql_as_str(*val);
}

std::optional<std::string> MonthlyActiveUsersWorkerStore::get_user_id_by_threepid(
    const std::string& medium,
    const std::string& address) {
  return db_pool_->run_interaction(
      "get_user_id_by_threepid",
      [&](LoggingTransaction& txn) {
        return get_user_id_by_threepid_txn(txn, medium, address);
      });
}

bool MonthlyActiveUsersWorkerStore::is_support_user_txn(
    LoggingTransaction& txn,
    const std::string& user_id) {
  auto res = DatabasePool::simple_select_one_onecol_txn(
      txn,
      "users",
      {{"name", SqlValue(user_id)}},
      "user_type",
      /*allow_none=*/true);
  return res.has_value() && !sql_is_null(*res) &&
         sql_as_str(*res) == pcp::api::UserTypes::SUPPORT;
}

bool MonthlyActiveUsersWorkerStore::is_support_user(const std::string& user_id) {
  return db_pool_->run_interaction(
      "is_support_user", [&](LoggingTransaction& txn) {
        return is_support_user_txn(txn, user_id);
      });
}

bool MonthlyActiveUsersWorkerStore::is_guest_user(const std::string& user_id) {
  auto res = db_pool_->simple_select_one_onecol(
      "users",
      {{"name", SqlValue(user_id)}},
      "is_guest",
      /*allow_none=*/true,
      "is_guest");
  return res.has_value() && !sql_is_null(*res) && sql_as_bool(*res);
}

bool MonthlyActiveUsersWorkerStore::is_trial_user(const std::string& user_id) {
  if (config_ == nullptr) {
    return false;
  }
  auto row = db_pool_->simple_select_one(
      "users",
      {{"name", SqlValue(user_id)}},
      {"creation_ts", "appservice_id"},
      /*allow_none=*/true,
      "is_trial_user");
  if (!row.has_value()) {
    return false;
  }
  const int64_t creation_ts = sql_as_int((*row)[0]);
  const auto appservice_id = sql_as_opt_str((*row)[1]);

  int64_t days = config_->server.mau_trial_days;
  if (appservice_id.has_value()) {
    const auto it =
        config_->server.mau_appservice_trial_days.find(*appservice_id);
    if (it != config_->server.mau_appservice_trial_days.end()) {
      days = it->second;
    }
  }
  const int64_t trial_duration_ms = days * 24LL * 60LL * 60LL * 1000LL;
  return (clock_->time_msec() - creation_ts * 1000LL) < trial_duration_ms;
}

int64_t MonthlyActiveUsersWorkerStore::get_monthly_active_count() {
  {
    std::lock_guard<std::mutex> lock(mau_cache_mutex_);
    if (cached_mau_count_.has_value()) {
      return *cached_mau_count_;
    }
  }

  const int64_t count = db_pool_->run_interaction(
      "count_users", [](LoggingTransaction& txn) -> int64_t {
        // Исключаем пользователей сервисов приложений.
        txn.execute(
            "SELECT COUNT(*) "
            "FROM monthly_active_users "
            "LEFT JOIN users "
            "ON monthly_active_users.user_id = users.name "
            "WHERE (users.appservice_id IS NULL OR users.appservice_id = '')");
        auto row = txn.fetchone();
        return (row.has_value() && !row->empty()) ? sql_as_int((*row)[0]) : 0;
      });

  {
    std::lock_guard<std::mutex> lock(mau_cache_mutex_);
    cached_mau_count_ = count;
  }
  return count;
}

std::map<std::string, int64_t>
MonthlyActiveUsersWorkerStore::get_monthly_active_count_by_service() {
  {
    std::lock_guard<std::mutex> lock(mau_cache_mutex_);
    if (cached_mau_count_by_service_.has_value()) {
      return *cached_mau_count_by_service_;
    }
  }

  auto result = db_pool_->run_interaction(
      "count_users_by_service",
      [](LoggingTransaction& txn) -> std::map<std::string, int64_t> {
        txn.execute(
            "SELECT COALESCE(appservice_id, 'native'), COUNT(*) "
            "FROM monthly_active_users "
            "LEFT JOIN users ON monthly_active_users.user_id = users.name "
            "GROUP BY appservice_id");
        std::map<std::string, int64_t> out;
        for (const auto& row : txn.fetchall()) {
          out[sql_as_str(row[0])] = sql_as_int(row[1]);
        }
        return out;
      });

  {
    std::lock_guard<std::mutex> lock(mau_cache_mutex_);
    cached_mau_count_by_service_ = result;
  }
  return result;
}

std::vector<std::pair<std::string, std::string>>
MonthlyActiveUsersWorkerStore::get_monthly_active_users_by_service(
    std::optional<int64_t> start_timestamp,
    std::optional<int64_t> end_timestamp) {
  std::string where_clause;
  SqlParams query_params;
  if (start_timestamp.has_value() && end_timestamp.has_value()) {
    where_clause = "WHERE \"timestamp\" >= ? AND \"timestamp\" <= ?";
    query_params = {SqlValue(*start_timestamp), SqlValue(*end_timestamp)};
  } else if (start_timestamp.has_value()) {
    where_clause = "WHERE \"timestamp\" >= ?";
    query_params = {SqlValue(*start_timestamp)};
  } else if (end_timestamp.has_value()) {
    where_clause = "WHERE \"timestamp\" <= ?";
    query_params = {SqlValue(*end_timestamp)};
  }

  return db_pool_->run_interaction(
      "list_users",
      [&](LoggingTransaction& txn)
          -> std::vector<std::pair<std::string, std::string>> {
        const std::string sql =
            "SELECT COALESCE(appservice_id, 'native'), user_id "
            "FROM monthly_active_users "
            "LEFT JOIN users ON monthly_active_users.user_id = users.name " +
            where_clause;
        txn.execute(sql, query_params);
        auto rows = txn.fetchall();
        std::vector<std::pair<std::string, std::string>> out;
        out.reserve(rows.size());
        for (const auto& row : rows) {
          out.emplace_back(sql_as_str(row[0]), sql_as_str(row[1]));
        }
        return out;
      });
}

std::vector<std::string>
MonthlyActiveUsersWorkerStore::get_registered_reserved_users() {
  std::vector<std::string> users;
  if (config_ == nullptr || max_mau_value_ <= 0) {
    return users;
  }

  const auto& reserved = config_->server.mau_limits_reserved_threepids;
  const std::size_t limit = std::min<std::size_t>(
      reserved.size(), static_cast<std::size_t>(max_mau_value_));
  for (std::size_t i = 0; i < limit; ++i) {
    const auto& tp = reserved[i];
    if (!tp.is_object() || !tp.contains("medium") || !tp.contains("address")) {
      continue;
    }
    const std::string medium = tp["medium"].get<std::string>();
    std::string address = tp["address"].get<std::string>();
    if (medium == "email") {
      address = pcp::util::canonicalise_email(address);
    }
    if (auto uid = get_user_id_by_threepid(medium, address); uid.has_value()) {
      users.push_back(std::move(*uid));
    }
  }
  return users;
}

std::optional<int64_t>
MonthlyActiveUsersWorkerStore::user_last_seen_monthly_active(
    const std::string& user_id) {
  if (auto cached = user_last_seen_mau_cache_->get(user_id);
      cached.has_value()) {
    return *cached;
  }

  auto val = db_pool_->simple_select_one_onecol(
      "monthly_active_users",
      {{"user_id", SqlValue(user_id)}},
      "timestamp",
      /*allow_none=*/true,
      "user_last_seen_monthly_active");

  std::optional<int64_t> result;
  if (val.has_value() && !sql_is_null(*val)) {
    result = sql_as_int(*val);
  }
  user_last_seen_mau_cache_->set(user_id, result);
  return result;
}

void MonthlyActiveUsersWorkerStore::reap_monthly_active_users() {
  pcp::metrics::run_as_background_process(
      "reap_monthly_active_users", server_name_, [this]() {
        const auto reserved_users = get_registered_reserved_users();

        db_pool_->run_interaction(
            "reap_monthly_active_users", [&](LoggingTransaction& txn) {
              const int64_t thirty_days_ago =
                  clock_->time_msec() - (1000LL * 60LL * 60LL * 24LL * 30LL);

              auto [in_clause, in_clause_args] = make_in_list_sql_clause(
                  *database_engine_, "user_id", reserved_users);

              SqlParams delete_args;
              delete_args.reserve(1 + in_clause_args.size());
              delete_args.emplace_back(thirty_days_ago);
              delete_args.insert(delete_args.end(),
                                 in_clause_args.begin(),
                                 in_clause_args.end());

              txn.execute("DELETE FROM monthly_active_users "
                          "WHERE timestamp < ? AND NOT " +
                              in_clause,
                          delete_args);

              if (limit_usage_by_mau_) {
                const int64_t num_non_reserved_to_keep = std::max<int64_t>(
                    max_mau_value_ -
                        static_cast<int64_t>(reserved_users.size()),
                    0);

                // Фильтруем зарезервированных пользователей дважды, чтобы их наличие
                // во внутреннем SELECT не приводило к удалению легитимного MAU.
                const std::string sql =
                    "DELETE FROM monthly_active_users "
                    "WHERE user_id NOT IN ("
                    "SELECT user_id FROM monthly_active_users "
                    "WHERE NOT " +
                    in_clause +
                    " ORDER BY timestamp DESC "
                    "LIMIT ?"
                    ") AND NOT " +
                    in_clause;

                SqlParams query_args;
                query_args.reserve(in_clause_args.size() * 2 + 1);
                query_args.insert(query_args.end(),
                                  in_clause_args.begin(),
                                  in_clause_args.end());
                query_args.emplace_back(num_non_reserved_to_keep);
                query_args.insert(query_args.end(),
                                  in_clause_args.begin(),
                                  in_clause_args.end());

                txn.execute(sql, query_args);
              }

              txn.call_after([this]() {
                invalidate_user_last_seen_cache(std::nullopt);
                invalidate_mau_count_caches();
                stream_cache_invalidation("user_last_seen_monthly_active",
                                          std::nullopt);
                stream_cache_invalidation("get_monthly_active_count",
                                          CacheKey{});
              });
            });
      });
}

void MonthlyActiveUsersWorkerStore::initialise_reserved_users(
    LoggingTransaction& txn,
    const std::vector<pcp::Json>& threepids) {
  if (!update_on_this_worker_) {
    throw std::logic_error("This worker is not designated to update MAUs");
  }

  auto log =
      pcp::logging::get_logger("synapse.storage.databases.main.monthly_active_users");

  for (const auto& tp : threepids) {
    if (!tp.is_object() || !tp.contains("medium") || !tp.contains("address")) {
      continue;
    }
    const std::string medium = tp["medium"].get<std::string>();
    const std::string address = tp["address"].get<std::string>();
    auto user_id = get_user_id_by_threepid_txn(txn, medium, address);

    if (user_id.has_value()) {
      if (!is_support_user_txn(txn, *user_id)) {
        db_pool_->simple_upsert_txn(
            txn,
            "monthly_active_users",
            {{"user_id", SqlValue(*user_id)}},
            {{"timestamp", SqlValue(clock_->time_msec())}});
      }
    } else {
      log->warningf("mau limit reserved threepid %s not found in db",
                    tp.dump().c_str());
    }
  }
}

void MonthlyActiveUsersWorkerStore::upsert_monthly_active_user(
    const std::string& user_id) {
  if (!update_on_this_worker_) {
    throw std::logic_error("This worker is not designated to update MAUs");
  }

  // Пользователи типа support никогда не учитываются в MAU.
  if (is_support_user(user_id)) {
    return;
  }

  db_pool_->run_interaction(
      "upsert_monthly_active_user", [&](LoggingTransaction& txn) {
        upsert_monthly_active_user_txn(txn, user_id);
      });
}

void MonthlyActiveUsersWorkerStore::upsert_monthly_active_user_txn(
    LoggingTransaction& txn,
    const std::string& user_id) {
  if (!update_on_this_worker_) {
    throw std::logic_error("This worker is not designated to update MAUs");
  }

  db_pool_->simple_upsert_txn(
      txn,
      "monthly_active_users",
      {{"user_id", SqlValue(user_id)}},
      {{"timestamp", SqlValue(clock_->time_msec())}});

  txn.call_after([this, user_id]() {
    invalidate_mau_count_caches();
    invalidate_user_last_seen_cache(user_id);
    stream_cache_invalidation("get_monthly_active_count", CacheKey{});
    stream_cache_invalidation("get_monthly_active_count_by_service", CacheKey{});
    stream_cache_invalidation("user_last_seen_monthly_active",
                              CacheKey{SqlValue(user_id)});
  });
}

void MonthlyActiveUsersWorkerStore::populate_monthly_active_users(
    const std::string& user_id) {
  if (!update_on_this_worker_) {
    throw std::logic_error("This worker is not designated to update MAUs");
  }

  if (limit_usage_by_mau_ || mau_stats_only_) {
    if (is_guest_user(user_id)) {
      return;
    }
    if (is_trial_user(user_id)) {
      return;
    }

    const auto last_seen_timestamp = user_last_seen_monthly_active(user_id);
    const int64_t now = clock_->time_msec();

    if (!last_seen_timestamp.has_value()) {
      if (!limit_usage_by_mau_) {
        upsert_monthly_active_user(user_id);
      } else {
        const int64_t count = get_monthly_active_count();
        if (count < max_mau_value_) {
          upsert_monthly_active_user(user_id);
        }
      }
    } else if (now - *last_seen_timestamp > LAST_SEEN_GRANULARITY) {
      upsert_monthly_active_user(user_id);
    }
  }
}

MonthlyActiveUsersStore::MonthlyActiveUsersStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    LoggingDatabaseConnection* db_conn,
    bool initialise_reserved_users_on_start,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database, db_conn, clock, config, cache_invalidation_stream),
      MonthlyActiveUsersWorkerStore(std::move(database),
                                    clock,
                                    config,
                                    db_conn,
                                    initialise_reserved_users_on_start,
                                    std::move(cache_invalidation_stream)) {}

// ============================================================================
// Часть 3: MetricsStore / ServerMetricsStore
// ============================================================================

pcp::metrics::GaugeBucketCollector& forward_extremities_collector() {
  static pcp::metrics::GaugeBucketCollector collector(
      "synapse_forward_extremities",
      "Number of rooms on the server with the given number of forward "
      "extremities or fewer",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)},
      {1.0, 2.0, 3.0, 5.0, 7.0, 10.0, 15.0, 20.0, 50.0, 100.0, 200.0, 500.0});
  return collector;
}

pcp::metrics::GaugeBucketCollector& excess_state_events_collector() {
  static pcp::metrics::GaugeBucketCollector collector(
      "synapse_excess_extremity_events",
      "Number of rooms on the server with the given number of excess extremity "
      "events, or fewer",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)},
      {0.0, 1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 128.0, 256.0, 512.0, 1024.0,
       2048.0});
  return collector;
}

MetricsStore::MetricsStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    LoggingDatabaseConnection* db_conn,
    bool start_background_loops,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      last_user_visit_update_(get_start_of_day()),
      alive_(std::make_shared<std::atomic<bool>>(true)) {
  // Инициализируем stream_ordering_day_ago по таблице events (аналог EventPushActionsWorkerStore).
  const int64_t day_ago_ts = clock_->time_msec() - (24LL * 60LL * 60LL * 1000LL);
  try {
    if (db_conn != nullptr) {
      auto txn = db_conn->logging_cursor("_find_stream_orderings_for_times_txn");
      stream_ordering_day_ago_ =
          find_first_stream_ordering_after_ts_txn(*txn, day_ago_ts);
      txn->close();
    } else {
      stream_ordering_day_ago_ = find_first_stream_ordering_after_ts(day_ago_ts);
    }
  } catch (const std::exception&) {
    stream_ordering_day_ago_ = std::nullopt;
  }

  if (start_background_loops && clock_ != nullptr && config_ != nullptr &&
      config_->worker.run_background_tasks) {
    std::weak_ptr<std::atomic<bool>> weak_alive = alive_;
    extremities_loop_ = clock_->looping_call(
        [this, weak_alive]() {
          auto flag = weak_alive.lock();
          if (!flag || !flag->load(std::memory_order_acquire)) {
            return;
          }
          read_forward_extremities();
        },
        pcp::util::Duration::from_hours(1).as_secs());
  }
}

MetricsStore::~MetricsStore() {
  try {
    shutdown();
  } catch (...) {
  }
}

void MetricsStore::shutdown() {
  alive_->store(false, std::memory_order_release);
  if (extremities_loop_) {
    extremities_loop_->stop();
    extremities_loop_.reset();
  }
}

int64_t MetricsStore::find_first_stream_ordering_after_ts_txn(
    LoggingTransaction& txn,
    int64_t ts) {
  txn.execute("SELECT MAX(stream_ordering) FROM events");
  auto max_row = txn.fetchone();
  if (!max_row.has_value() || max_row->empty() || sql_is_null((*max_row)[0])) {
    return 0;
  }
  const int64_t max_stream_ordering = sql_as_int((*max_row)[0]);

  int64_t range_start = 0;
  int64_t range_end = max_stream_ordering + 1;

  constexpr std::string_view sql =
      "SELECT received_ts FROM events "
      "WHERE stream_ordering <= ? "
      "ORDER BY stream_ordering DESC "
      "LIMIT 1";

  while (range_end - range_start > 0) {
    const int64_t middle = range_start + (range_end - range_start) / 2;
    txn.execute(sql, {SqlValue(middle)});
    auto row = txn.fetchone();
    if (!row.has_value() || row->empty() || sql_is_null((*row)[0])) {
      range_start = middle + 1;
      continue;
    }
    const int64_t middle_ts = sql_as_int((*row)[0]);
    if (ts > middle_ts) {
      range_start = middle + 1;
    } else {
      range_end = middle;
    }
  }
  return range_start;
}

int64_t MetricsStore::find_first_stream_ordering_after_ts(int64_t ts) {
  return db_pool_->run_interaction(
      "find_first_stream_ordering_after_ts",
      [&](LoggingTransaction& txn) {
        return find_first_stream_ordering_after_ts_txn(txn, ts);
      });
}

void MetricsStore::refresh_stream_ordering_day_ago() {
  const int64_t day_ago_ts = clock_->time_msec() - (24LL * 60LL * 60LL * 1000LL);
  stream_ordering_day_ago_ = find_first_stream_ordering_after_ts(day_ago_ts);
}

int64_t MetricsStore::resolve_stream_ordering_day_ago(LoggingTransaction& txn) {
  if (stream_ordering_day_ago_.has_value()) {
    return *stream_ordering_day_ago_;
  }
  const int64_t day_ago_ts = clock_->time_msec() - (24LL * 60LL * 60LL * 1000LL);
  const int64_t ordering =
      find_first_stream_ordering_after_ts_txn(txn, day_ago_ts);
  stream_ordering_day_ago_ = ordering;
  return ordering;
}

void MetricsStore::read_forward_extremities() {
  pcp::metrics::run_as_background_process(
      "read_forward_extremities", server_name_, [this]() {
        if (!db_pool_->is_running()) {
          return;
        }
        auto res = db_pool_->run_interaction(
            "read_forward_extremities",
            [](LoggingTransaction& txn)
                -> std::vector<std::pair<int64_t, int64_t>> {
              txn.execute(
                  "SELECT t1.c, t2.c "
                  "FROM ("
                  "SELECT room_id, COUNT(*) c FROM event_forward_extremities "
                  "GROUP BY room_id"
                  ") t1 LEFT JOIN ("
                  "SELECT room_id, COUNT(*) c FROM current_state_events "
                  "GROUP BY room_id"
                  ") t2 ON t1.room_id = t2.room_id");
              auto rows = txn.fetchall();
              std::vector<std::pair<int64_t, int64_t>> out;
              out.reserve(rows.size());
              for (const auto& row : rows) {
                out.emplace_back(sql_as_int(row[0]), sql_as_int(row[1], 0));
              }
              return out;
            });

        std::vector<double> extrem_values;
        std::vector<double> excess_values;
        extrem_values.reserve(res.size());
        excess_values.reserve(res.size());
        for (const auto& [extrems, state_events] : res) {
          extrem_values.push_back(static_cast<double>(extrems));
          if (state_events != 0) {
            excess_values.push_back(
                static_cast<double>((extrems - 1) * state_events));
          }
        }

        const pcp::metrics::LabelValues labels{server_name_};
        forward_extremities_collector().update_data(extrem_values, labels);
        excess_state_events_collector().update_data(excess_values, labels);
      });
}

int64_t MetricsStore::count_daily_e2ee_messages() {
  return db_pool_->run_interaction(
      "count_e2ee_messages", [&](LoggingTransaction& txn) -> int64_t {
        const int64_t ordering = resolve_stream_ordering_day_ago(txn);
        txn.execute(
            "SELECT COUNT(*) FROM events "
            "WHERE type = 'm.room.encrypted' "
            "AND stream_ordering > ?",
            {SqlValue(ordering)});
        auto row = txn.fetchone();
        return (row.has_value() && !row->empty()) ? sql_as_int((*row)[0]) : 0;
      });
}

int64_t MetricsStore::count_daily_sent_e2ee_messages() {
  return db_pool_->run_interaction(
      "count_daily_sent_e2ee_messages",
      [&](LoggingTransaction& txn) -> int64_t {
        const std::string like_clause = user_is_local_like_pattern(server_name_);
        const int64_t ordering = resolve_stream_ordering_day_ago(txn);
        txn.execute(
            "SELECT COUNT(*) FROM events "
            "WHERE type = 'm.room.encrypted' "
            "AND sender LIKE ? "
            "AND stream_ordering > ?",
            {SqlValue(like_clause), SqlValue(ordering)});
        auto row = txn.fetchone();
        return (row.has_value() && !row->empty()) ? sql_as_int((*row)[0]) : 0;
      });
}

int64_t MetricsStore::count_daily_active_e2ee_rooms() {
  return db_pool_->run_interaction(
      "count_daily_active_e2ee_rooms",
      [&](LoggingTransaction& txn) -> int64_t {
        const int64_t ordering = resolve_stream_ordering_day_ago(txn);
        txn.execute(
            "SELECT COUNT(DISTINCT room_id) FROM events "
            "WHERE type = 'm.room.encrypted' "
            "AND stream_ordering > ?",
            {SqlValue(ordering)});
        auto row = txn.fetchone();
        return (row.has_value() && !row->empty()) ? sql_as_int((*row)[0]) : 0;
      });
}

int64_t MetricsStore::count_daily_messages() {
  return db_pool_->run_interaction(
      "count_messages", [&](LoggingTransaction& txn) -> int64_t {
        const int64_t ordering = resolve_stream_ordering_day_ago(txn);
        txn.execute(
            "SELECT COUNT(*) FROM events "
            "WHERE type = 'm.room.message' "
            "AND stream_ordering > ?",
            {SqlValue(ordering)});
        auto row = txn.fetchone();
        return (row.has_value() && !row->empty()) ? sql_as_int((*row)[0]) : 0;
      });
}

int64_t MetricsStore::count_daily_sent_messages() {
  return db_pool_->run_interaction(
      "count_daily_sent_messages", [&](LoggingTransaction& txn) -> int64_t {
        const std::string like_clause = user_is_local_like_pattern(server_name_);
        const int64_t ordering = resolve_stream_ordering_day_ago(txn);
        txn.execute(
            "SELECT COUNT(*) FROM events "
            "WHERE type = 'm.room.message' "
            "AND sender LIKE ? "
            "AND stream_ordering > ?",
            {SqlValue(like_clause), SqlValue(ordering)});
        auto row = txn.fetchone();
        return (row.has_value() && !row->empty()) ? sql_as_int((*row)[0]) : 0;
      });
}

int64_t MetricsStore::count_daily_active_rooms() {
  return db_pool_->run_interaction(
      "count_daily_active_rooms", [&](LoggingTransaction& txn) -> int64_t {
        const int64_t ordering = resolve_stream_ordering_day_ago(txn);
        txn.execute(
            "SELECT COUNT(DISTINCT room_id) FROM events "
            "WHERE type = 'm.room.message' "
            "AND stream_ordering > ?",
            {SqlValue(ordering)});
        auto row = txn.fetchone();
        return (row.has_value() && !row->empty()) ? sql_as_int((*row)[0]) : 0;
      });
}

int64_t MetricsStore::count_daily_users() {
  const int64_t yesterday = clock_->time_msec() - (1000LL * 60LL * 60LL * 24LL);
  return db_pool_->run_interaction(
      "count_daily_users",
      [&](LoggingTransaction& txn) { return count_users_txn(txn, yesterday); });
}

int64_t MetricsStore::count_monthly_users() {
  const int64_t thirty_days_ago =
      clock_->time_msec() - (1000LL * 60LL * 60LL * 24LL * 30LL);
  return db_pool_->run_interaction(
      "count_monthly_users", [&](LoggingTransaction& txn) {
        return count_users_txn(txn, thirty_days_ago);
      });
}

int64_t MetricsStore::count_users_txn(LoggingTransaction& txn,
                                      int64_t time_from) {
  txn.execute(
      "SELECT COUNT(*) FROM ("
      "SELECT user_id FROM user_ips "
      "WHERE last_seen > ? "
      "GROUP BY user_id"
      ") u",
      {SqlValue(time_from)});
  auto row = txn.fetchone();
  return (row.has_value() && !row->empty()) ? sql_as_int((*row)[0]) : 0;
}

std::map<std::string, int64_t> MetricsStore::count_r30v2_users() {
  return db_pool_->run_interaction(
      "count_r30v2_users",
      [&](LoggingTransaction& txn) -> std::map<std::string, int64_t> {
        constexpr int64_t thirty_days_in_secs = 86400LL * 30LL;
        const int64_t now = static_cast<int64_t>(clock_->time());
        const int64_t sixty_days_ago_in_secs = now - 2LL * thirty_days_in_secs;
        const int64_t one_day_from_now_in_secs = now + 86400LL;

        const SqlParams params = {
            SqlValue(sixty_days_ago_in_secs * 1000LL),
            SqlValue(one_day_from_now_in_secs * 1000LL),
            SqlValue(thirty_days_in_secs * 1000LL),
        };

        // Поплатформенный подсчёт R30v2 (одиночный '%' т.к. libpq/SQLite не используют pyformat).
        constexpr std::string_view per_platform_sql =
            "SELECT client_type, count(client_type) "
            "FROM ("
            "  SELECT user_id, "
            "    CASE "
            "      WHEN LOWER(user_agent) LIKE '%riot%' OR LOWER(user_agent) LIKE '%element%' "
            "        THEN CASE "
            "          WHEN LOWER(user_agent) LIKE '%electron%' THEN 'electron' "
            "          WHEN LOWER(user_agent) LIKE '%android%' THEN 'android' "
            "          WHEN LOWER(user_agent) LIKE '%ios%' THEN 'ios' "
            "          ELSE 'unknown' "
            "        END "
            "      WHEN LOWER(user_agent) LIKE '%mozilla%' OR LOWER(user_agent) LIKE '%gecko%' "
            "        THEN 'web' "
            "      ELSE 'unknown' "
            "    END AS client_type "
            "  FROM user_daily_visits "
            "  WHERE timestamp > ? AND timestamp < ? "
            "  GROUP BY user_id, client_type "
            "  HAVING max(timestamp) - min(timestamp) > ?"
            ") AS temp "
            "GROUP BY client_type";

        std::map<std::string, int64_t> results = {
            {"ios", 0},
            {"android", 0},
            {"web", 0},
            {"electron", 0},
        };

        txn.execute(per_platform_sql, params);
        for (const auto& row : txn.fetchall()) {
          const std::string client_type = sql_as_str(row[0]);
          if (client_type == "unknown") {
            continue;
          }
          results[client_type] = sql_as_int(row[1]);
        }

        // Общий подсчёт R30v2 по всем клиентам.
        constexpr std::string_view all_users_sql =
            "SELECT COUNT(*) FROM ("
            "  SELECT 1 FROM user_daily_visits "
            "  WHERE timestamp > ? AND timestamp < ? "
            "  GROUP BY user_id "
            "  HAVING max(timestamp) - min(timestamp) > ?"
            ") AS r30_users";

        txn.execute(all_users_sql, params);
        auto all_row = txn.fetchone();
        results["all"] = (all_row.has_value() && !all_row->empty())
                             ? sql_as_int((*all_row)[0])
                             : 0;
        return results;
      });
}

int64_t MetricsStore::get_start_of_day() const noexcept {
  // Начало текущих UTC-суток в миллисекундах Unix (кроссплатформенный целочисленный расчёт).
  const int64_t sec = static_cast<int64_t>(std::floor(clock_->time()));
  const int64_t rem = ((sec % 86400LL) + 86400LL) % 86400LL;
  return (sec - rem) * 1000LL;
}

int64_t MetricsStore::last_user_visit_update() const {
  std::lock_guard<std::mutex> lock(visit_mutex_);
  return last_user_visit_update_;
}

void MetricsStore::set_last_user_visit_update(int64_t ts_ms) {
  std::lock_guard<std::mutex> lock(visit_mutex_);
  last_user_visit_update_ = ts_ms;
}

void MetricsStore::generate_user_daily_visits() {
  pcp::metrics::run_as_background_process(
      "generate_user_daily_visits", server_name_, [this]() {
        std::lock_guard<std::mutex> lock(visit_mutex_);
        db_pool_->run_interaction(
            "generate_user_daily_visits", [&](LoggingTransaction& txn) {
              pcp::logging::get_logger("synapse.storage.databases.main.metrics")
                  ->info("Calling _generate_user_daily_visits");

              const int64_t today_start = get_start_of_day();
              constexpr int64_t a_day_in_ms = 24LL * 60LL * 60LL * 1000LL;
              const int64_t now = clock_->time_msec();

              constexpr std::string_view sql =
                  "INSERT INTO user_daily_visits (user_id, device_id, timestamp, user_agent) "
                  "SELECT u.user_id, u.device_id, ?, MAX(u.user_agent) "
                  "FROM user_ips AS u "
                  "LEFT JOIN ("
                  "  SELECT user_id, device_id, timestamp FROM user_daily_visits "
                  "  WHERE timestamp = ?"
                  ") udv "
                  "ON u.user_id = udv.user_id AND u.device_id = udv.device_id "
                  "INNER JOIN users ON users.name = u.user_id "
                  "WHERE ? <= last_seen AND last_seen < ? "
                  "AND udv.timestamp IS NULL AND users.is_guest = 0 "
                  "AND users.appservice_id IS NULL "
                  "GROUP BY u.user_id, u.device_id";

              // Если наступили новые UTC-сутки, сначала добираем хвост предыдущего дня.
              if (today_start > last_user_visit_update_) {
                const int64_t yesterday_start = today_start - a_day_in_ms;
                txn.execute(sql,
                            {SqlValue(yesterday_start),
                             SqlValue(yesterday_start),
                             SqlValue(last_user_visit_update_),
                             SqlValue(today_start)});
                last_user_visit_update_ = today_start;
              }

              txn.execute(sql,
                          {SqlValue(today_start),
                           SqlValue(today_start),
                           SqlValue(last_user_visit_update_),
                           SqlValue(now)});
              last_user_visit_update_ = now;
            });
      });
}

// ============================================================================
// Часть 4: TaskSchedulerWorkerStore / TaskSchedulerStore
// ============================================================================

TaskSchedulerWorkerStore::TaskSchedulerWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   clock,
                   config,
                   std::move(cache_invalidation_stream)) {}

pcp::util::ScheduledTask TaskSchedulerWorkerStore::convert_row_to_task(
    const SqlRow& row) {
  if (row.size() < 8) {
    throw std::runtime_error("scheduled_tasks row has fewer than 8 columns");
  }
  const std::string status_str = sql_as_str(row[2]);
  auto parsed_status = pcp::util::task_status_from_string(status_str);
  if (!parsed_status.has_value()) {
    throw std::runtime_error("Unknown TaskStatus in scheduled_tasks: " +
                             status_str);
  }

  std::optional<pcp::Json> params;
  if (!sql_is_null(row[5])) {
    params = db_to_json(row[5]);
  }
  std::optional<pcp::Json> result;
  if (!sql_is_null(row[6])) {
    result = db_to_json(row[6]);
  }

  return pcp::util::ScheduledTask{
      .id = sql_as_str(row[0]),
      .action = sql_as_str(row[1]),
      .status = *parsed_status,
      .timestamp = sql_as_int(row[3]),
      .resource_id = sql_as_opt_str(row[4]),
      .params = std::move(params),
      .result = std::move(result),
      .error = sql_as_opt_str(row[7]),
  };
}

std::vector<pcp::util::ScheduledTask>
TaskSchedulerWorkerStore::get_scheduled_tasks(
    const std::optional<std::vector<std::string>>& actions,
    const std::optional<std::string>& resource_id,
    const std::optional<std::vector<pcp::util::TaskStatus>>& statuses,
    std::optional<int64_t> max_timestamp,
    std::optional<std::size_t> limit) {
  auto rows = db_pool_->run_interaction(
      "get_scheduled_tasks",
      [&](LoggingTransaction& txn) -> std::vector<SqlRow> {
        std::vector<std::string> clauses;
        SqlParams args;

        if (resource_id.has_value() && !resource_id->empty()) {
          clauses.push_back("resource_id = ?");
          args.emplace_back(*resource_id);
        }
        if (actions.has_value()) {
          auto [clause, temp_args] = make_in_list_sql_clause(
              txn.database_engine(), "action", *actions);
          clauses.push_back(std::move(clause));
          args.insert(args.end(), temp_args.begin(), temp_args.end());
        }
        if (statuses.has_value()) {
          std::vector<std::string> status_strings;
          status_strings.reserve(statuses->size());
          for (const auto status : *statuses) {
            status_strings.emplace_back(
                pcp::util::task_status_to_string(status));
          }
          auto [clause, temp_args] = make_in_list_sql_clause(
              txn.database_engine(), "status", status_strings);
          clauses.push_back(std::move(clause));
          args.insert(args.end(), temp_args.begin(), temp_args.end());
        }
        if (max_timestamp.has_value()) {
          clauses.push_back("timestamp <= ?");
          args.emplace_back(*max_timestamp);
        }

        std::string sql =
            "SELECT id, action, status, timestamp, resource_id, params, "
            "result, error FROM scheduled_tasks";
        if (!clauses.empty()) {
          sql += " WHERE ";
          for (std::size_t i = 0; i < clauses.size(); ++i) {
            if (i > 0) {
              sql += " AND ";
            }
            sql += clauses[i];
          }
        }
        sql += " ORDER BY timestamp";
        if (limit.has_value()) {
          sql += " LIMIT ?";
          args.emplace_back(static_cast<int64_t>(*limit));
        }

        txn.execute(sql, args);
        return txn.fetchall();
      });

  std::vector<pcp::util::ScheduledTask> tasks;
  tasks.reserve(rows.size());
  for (const auto& row : rows) {
    tasks.push_back(convert_row_to_task(row));
  }
  return tasks;
}

void TaskSchedulerWorkerStore::insert_scheduled_task(
    const pcp::util::ScheduledTask& task) {
  db_pool_->simple_insert(
      "scheduled_tasks",
      {
          {"id", SqlValue(task.id)},
          {"action", SqlValue(task.action)},
          {"status",
           SqlValue(std::string(pcp::util::task_status_to_string(task.status)))},
          {"timestamp", SqlValue(task.timestamp)},
          {"resource_id", to_sql_opt_str(task.resource_id)},
          {"params",
           task.params.has_value()
               ? SqlValue(pcp::util::encode_json(*task.params))
               : SqlValue(SQL_NULL)},
          {"result",
           task.result.has_value()
               ? SqlValue(pcp::util::encode_json(*task.result))
               : SqlValue(SQL_NULL)},
          {"error", to_sql_opt_str(task.error)},
      },
      "insert_scheduled_task");
}

bool TaskSchedulerWorkerStore::update_scheduled_task(
    const std::string& id,
    int64_t timestamp,
    std::optional<pcp::util::TaskStatus> status,
    std::optional<pcp::Json> result,
    std::optional<std::string> error) {
  SqlKeyValues updatevalues = {
      {"timestamp", SqlValue(timestamp)},
  };
  if (status.has_value()) {
    updatevalues["status"] =
        SqlValue(std::string(pcp::util::task_status_to_string(*status)));
  }
  if (result.has_value()) {
    updatevalues["result"] = SqlValue(pcp::util::encode_json(*result));
  }
  if (error.has_value()) {
    updatevalues["error"] = SqlValue(*error);
  }

  const int64_t nb_rows = db_pool_->simple_update(
      "scheduled_tasks",
      {{"id", SqlValue(id)}},
      updatevalues,
      "update_scheduled_task");
  return nb_rows > 0;
}

std::optional<pcp::util::ScheduledTask>
TaskSchedulerWorkerStore::get_scheduled_task(const std::string& id) {
  auto row = db_pool_->simple_select_one(
      "scheduled_tasks",
      {{"id", SqlValue(id)}},
      {
          "id",
          "action",
          "status",
          "timestamp",
          "resource_id",
          "params",
          "result",
          "error",
      },
      /*allow_none=*/true,
      "get_scheduled_task");
  if (!row.has_value()) {
    return std::nullopt;
  }
  return convert_row_to_task(*row);
}

void TaskSchedulerWorkerStore::delete_scheduled_task(const std::string& id) {
  db_pool_->simple_delete(
      "scheduled_tasks", {{"id", SqlValue(id)}}, "delete_scheduled_task");
}

TaskSchedulerStore::TaskSchedulerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database, clock, config, cache_invalidation_stream),
      TaskSchedulerWorkerStore(std::move(database),
                               clock,
                               config,
                               std::move(cache_invalidation_stream)) {}

}  // namespace pcp::storage::main
