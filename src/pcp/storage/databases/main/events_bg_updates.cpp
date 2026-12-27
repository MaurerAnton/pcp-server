#include "pcp/storage/databases/main/events_bg_updates.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/iterutils.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pcp::storage::main {

namespace {

pcp::logging::Logger& bg_logger() {
  static auto log =
      pcp::logging::get_logger("pcp.storage.databases.main.events_bg_updates");
  return *log;
}

pcp::logging::Logger& extremities_logger() {
  static auto log = pcp::logging::get_logger(
      "pcp.storage.databases.main.events_forward_extremities");
  return *log;
}

// Безопасное чтение целого поля из JSON-объекта прогресса со значением по умолчанию.
[[nodiscard]] std::int64_t json_get_int64(const pcp::Json& obj,
                                          std::string_view key,
                                          std::int64_t default_value) {
  if (!obj.is_object()) {
    return default_value;
  }
  const auto it = obj.find(std::string(key));
  if (it == obj.end() || it->is_null()) {
    return default_value;
  }
  return it->get<std::int64_t>();
}

[[nodiscard]] std::int64_t json_require_int64(const pcp::Json& obj,
                                              std::string_view key) {
  if (!obj.is_object()) {
    throw std::invalid_argument("Background update progress must be a JSON object");
  }
  const auto it = obj.find(std::string(key));
  if (it == obj.end() || it->is_null()) {
    throw std::out_of_range("Missing required progress key: " + std::string(key));
  }
  return it->get<std::int64_t>();
}

[[nodiscard]] std::string json_get_string(const pcp::Json& obj,
                                          std::string_view key,
                                          std::string_view default_value = "") {
  if (!obj.is_object()) {
    return std::string(default_value);
  }
  const auto it = obj.find(std::string(key));
  if (it == obj.end() || it->is_null()) {
    return std::string(default_value);
  }
  return it->get<std::string>();
}

[[nodiscard]] std::optional<std::string> json_get_opt_string(
    const pcp::Json& obj, std::string_view key) {
  if (!obj.is_object()) {
    return std::nullopt;
  }
  const auto it = obj.find(std::string(key));
  if (it == obj.end() || it->is_null()) {
    return std::nullopt;
  }
  return it->get<std::string>();
}

[[nodiscard]] std::optional<std::int64_t> json_get_opt_int64(
    const pcp::Json& obj, std::string_view key) {
  if (!obj.is_object()) {
    return std::nullopt;
  }
  const auto it = obj.find(std::string(key));
  if (it == obj.end() || it->is_null()) {
    return std::nullopt;
  }
  return it->get<std::int64_t>();
}

[[nodiscard]] std::optional<bool> json_get_opt_bool(const pcp::Json& obj,
                                                    std::string_view key) {
  if (!obj.is_object()) {
    return std::nullopt;
  }
  const auto it = obj.find(std::string(key));
  if (it == obj.end() || it->is_null()) {
    return std::nullopt;
  }
  return it->get<bool>();
}

// Строит StateFilter для набора SLIDING_SYNC_RELEVANT_STATE_SET.
[[nodiscard]] pcp::types::StateFilter make_sliding_sync_state_filter() {
  std::vector<pcp::types::StateFilter::TypeStateKeyPair> pairs;
  pairs.reserve(SLIDING_SYNC_RELEVANT_STATE_SET.size());
  for (const auto& [event_type, state_key] : SLIDING_SYNC_RELEVANT_STATE_SET) {
    pairs.emplace_back(std::string(event_type), std::string(state_key));
  }
  return pcp::types::StateFilter::from_types(pairs);
}

// Строит список типов событий по умолчанию, сдвигающих bump_stamp в Sliding Sync.
[[nodiscard]] std::vector<std::string> make_sliding_sync_bump_event_types() {
  std::vector<std::string> types;
  types.reserve(SLIDING_SYNC_DEFAULT_BUMP_EVENT_TYPES.size());
  for (const auto event_type : SLIDING_SYNC_DEFAULT_BUMP_EVENT_TYPES) {
    types.emplace_back(event_type);
  }
  return types;
}

// Создаёт снимок с неизвестным состоянием комнаты для sliding_sync_membership_snapshots.
[[nodiscard]] SlidingSyncMembershipSnapshotSharedInsertValues
make_unknown_state_snapshot_values() {
  SlidingSyncMembershipSnapshotSharedInsertValues values;
  values.has_known_state =
      pcp::util::AllowMissing<std::optional<bool>>::some(false);
  values.room_type =
      pcp::util::AllowMissing<std::optional<std::string>>::some(std::nullopt);
  values.room_name =
      pcp::util::AllowMissing<std::optional<std::string>>::some(std::nullopt);
  values.is_encrypted =
      pcp::util::AllowMissing<std::optional<bool>>::some(false);
  return values;
}

// Значение -(1 << 31) в 64-битной арифметике (без UB на сдвиге знакового int).
inline constexpr std::int64_t MIN_INT32_STREAM_ORDERING =
    -(static_cast<std::int64_t>(1) << 31);

}  // namespace

// ============================================================================
// Стартовая очистка устаревших записей Sliding Sync после отката/обновления
// ============================================================================

void resolve_stale_data_in_sliding_sync_tables(LoggingTransaction& txn) {
  resolve_stale_data_in_sliding_sync_joined_rooms_table(txn);
  resolve_stale_data_in_sliding_sync_membership_snapshots_table(txn);
}

void resolve_stale_data_in_sliding_sync_joined_rooms_table(
    LoggingTransaction& txn) {
  // Находим последний stream_ordering, записанный в sliding_sync_joined_rooms.
  txn.execute(
      "SELECT event_stream_ordering "
      "FROM sliding_sync_joined_rooms "
      "ORDER BY event_stream_ordering DESC "
      "LIMIT 1");

  const auto row = txn.fetchone();
  std::optional<std::string> depends_on;

  if (row.has_value() && !row->empty() && !sql_is_null((*row)[0])) {
    const std::int64_t max_stream_ordering = sql_as_int((*row)[0]);

    txn.execute(
        "SELECT room_id "
        "FROM events "
        "WHERE stream_ordering > ? "
        "GROUP BY room_id "
        "ORDER BY MAX(stream_ordering) ASC",
        SqlParams{SqlValue(max_stream_ordering)});

    const auto room_rows = txn.fetchall();
    // Новых событий после последней записи в sliding_sync_joined_rooms нет —
    // очистка не требуется.
    if (room_rows.empty()) {
      return;
    }

    // Размер пакета 1000 соответствует upstream.
    for (const auto& chunk : pcp::util::batch_iter(room_rows, 1000)) {
      DatabasePool::simple_delete_many_batch_txn(
          txn, "sliding_sync_joined_rooms", {"room_id"}, chunk);

      std::vector<SqlParams> empty_values(chunk.size());
      DatabasePool::simple_upsert_many_txn_native_upsert(
          txn,
          "sliding_sync_joined_rooms_to_recalculate",
          {"room_id"},
          chunk,
          {},
          empty_values);
    }
  } else {
    // Не планируем фоновые обновления на пустом сервере без комнат.
    txn.execute("SELECT 1 FROM local_current_membership LIMIT 1");
    if (!txn.fetchone().has_value()) {
      return;
    }

    // Планируем повторное заполнение sliding_sync_joined_rooms_to_recalculate.
    DatabasePool::simple_upsert_txn_native_upsert(
        txn,
        "background_updates",
        SqlKeyValues{
            {"update_name",
             SqlValue(std::string(
                 BackgroundUpdateNames::
                     SLIDING_SYNC_PREFILL_JOINED_ROOMS_TO_RECALCULATE_TABLE_BG_UPDATE))},
        },
        SqlKeyValues{},
        SqlKeyValues{
            {"progress_json", SqlValue(std::string("{}"))},
        });
    depends_on = std::string(
        BackgroundUpdateNames::
            SLIDING_SYNC_PREFILL_JOINED_ROOMS_TO_RECALCULATE_TABLE_BG_UPDATE);
  }

  // Запускаем фоновое обновление для пересчёта пропущенных комнат.
  DatabasePool::simple_upsert_txn_native_upsert(
      txn,
      "background_updates",
      SqlKeyValues{
          {"update_name",
           SqlValue(std::string(
               BackgroundUpdateNames::SLIDING_SYNC_JOINED_ROOMS_BG_UPDATE))},
      },
      SqlKeyValues{},
      SqlKeyValues{
          {"progress_json", SqlValue(std::string("{}"))},
          {"depends_on",
           depends_on.has_value() ? SqlValue(*depends_on) : SqlValue(SQL_NULL)},
      });
}

void resolve_stale_data_in_sliding_sync_membership_snapshots_table(
    LoggingTransaction& txn) {
  // Находим последний stream_ordering, записанный в sliding_sync_membership_snapshots.
  txn.execute(
      "SELECT event_stream_ordering "
      "FROM sliding_sync_membership_snapshots "
      "ORDER BY event_stream_ordering DESC "
      "LIMIT 1");

  const auto row = txn.fetchone();
  std::optional<std::int64_t> max_stream_ordering;

  if (row.has_value() && !row->empty() && !sql_is_null((*row)[0])) {
    max_stream_ordering = sql_as_int((*row)[0]);

    txn.execute(
        "SELECT user_id, room_id "
        "FROM local_current_membership "
        "WHERE event_stream_ordering > ? "
        "ORDER BY event_stream_ordering ASC",
        SqlParams{SqlValue(*max_stream_ordering)});

    const auto membership_rows = txn.fetchall();
    if (membership_rows.empty()) {
      return;
    }

    for (const auto& chunk : pcp::util::batch_iter(membership_rows, 1000)) {
      DatabasePool::simple_delete_many_batch_txn(
          txn,
          "sliding_sync_membership_snapshots",
          {"user_id", "room_id"},
          chunk);
    }
  } else {
    txn.execute("SELECT 1 FROM local_current_membership LIMIT 1");
    if (!txn.fetchone().has_value()) {
      return;
    }
  }

  pcp::Json progress_json = pcp::Json::object();
  if (max_stream_ordering.has_value()) {
    progress_json["initial_phase"] = false;
    progress_json["last_event_stream_ordering"] = *max_stream_ordering;
  }

  DatabasePool::simple_upsert_txn_native_upsert(
      txn,
      "background_updates",
      SqlKeyValues{
          {"update_name",
           SqlValue(std::string(
               BackgroundUpdateNames::
                   SLIDING_SYNC_MEMBERSHIP_SNAPSHOTS_BG_UPDATE))},
      },
      SqlKeyValues{},
      SqlKeyValues{
          {"progress_json", SqlValue(pcp::util::encode_json(progress_json))},
      });
}

// ============================================================================
// EventsBackgroundUpdatesStore — конструкторы и регистрация обновлений
// ============================================================================

EventsBackgroundUpdatesStore::EventsBackgroundUpdatesStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<BackgroundUpdater> background_updater,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    EventsWorkerHooks worker_hooks,
    EventsBgUpdatesHooks bg_hooks)
    : EventsWorkerStore(std::move(database),
                        db_conn,
                        clock,
                        config,
                        std::move(background_updater),
                        std::move(cache_invalidation_stream),
                        std::move(worker_hooks)),
      bg_hooks_(std::move(bg_hooks)) {
  register_all_background_updates();
  if (bg_hooks_.run_startup_sliding_sync_cleanup) {
    run_startup_cleanup(db_conn);
  }
}

EventsBackgroundUpdatesStore::EventsBackgroundUpdatesStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<BackgroundUpdater> background_updater,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    EventsWorkerHooks worker_hooks,
    EventsBgUpdatesHooks bg_hooks)
    : EventsWorkerStore(std::move(database),
                        clock,
                        config,
                        std::move(background_updater),
                        std::move(cache_invalidation_stream),
                        std::move(worker_hooks)),
      bg_hooks_(std::move(bg_hooks)) {
  register_all_background_updates();
  if (bg_hooks_.run_startup_sliding_sync_cleanup) {
    run_startup_cleanup(nullptr);
  }
}

BackgroundUpdater& EventsBackgroundUpdatesStore::require_background_updater() {
  if (!background_updater_) {
    const config::BackgroundUpdateConfig bg_cfg =
        config_ != nullptr ? config_->background_updates
                           : config::BackgroundUpdateConfig{};
    background_updater_ = std::make_shared<BackgroundUpdater>(
        db_pool_.get(), clock_, server_name_, bg_cfg);
  }
  return *background_updater_;
}

void EventsBackgroundUpdatesStore::register_all_background_updates() {
  BackgroundUpdater& updates = require_background_updater();

  updates.register_background_update_handler(
      std::string(BackgroundUpdateNames::EVENT_ORIGIN_SERVER_TS_NAME),
      [this](const pcp::Json& progress, std::int64_t batch_size) {
        return _background_reindex_origin_server_ts(progress, batch_size);
      });

  updates.register_background_update_handler(
      std::string(BackgroundUpdateNames::EVENT_FIELDS_SENDER_URL_UPDATE_NAME),
      [this](const pcp::Json& progress, std::int64_t batch_size) {
        return _background_reindex_fields_sender(progress, batch_size);
      });

  updates.register_background_index_update(
      "event_contains_url_index",
      "event_contains_url_index",
      "events",
      {"room_id", "topological_ordering", "stream_ordering"},
      std::string("contains_url = true AND outlier = false"));

  // Уникальный индекс по event_id в event_search для purge_history (только PostgreSQL).
  updates.register_background_index_update(
      "event_search_event_id_idx",
      "event_search_event_id_idx",
      "event_search",
      {"event_id"},
      std::nullopt,
      /*unique=*/true,
      /*psql_only=*/true);

  updates.register_background_update_handler(
      std::string(BackgroundUpdateNames::DELETE_SOFT_FAILED_EXTREMITIES),
      [this](const pcp::Json& progress, std::int64_t batch_size) {
        return _cleanup_extremities_bg_update(progress, batch_size);
      });

  updates.register_background_update_handler(
      "redactions_received_ts",
      [this](const pcp::Json& progress, std::int64_t batch_size) {
        return _redactions_received_ts(progress, batch_size);
      });

  updates.register_background_update_handler(
      std::string(BackgroundUpdateNames::REDACTIONS_RECHECK_BG_UPDATE),
      [this](const pcp::Json& progress, std::int64_t batch_size) {
        return _redactions_recheck_bg_update(progress, batch_size);
      });

  // Временный индекс удаляется обработчиком event_fix_redactions_bytes.
  updates.register_background_index_update(
      "event_fix_redactions_bytes_create_index",
      "redactions_censored_redacts",
      "redactions",
      {"redacts"},
      std::string("have_censored"));

  updates.register_background_update_handler(
      "event_fix_redactions_bytes",
      [this](const pcp::Json& progress, std::int64_t batch_size) {
        return _event_fix_redactions_bytes(progress, batch_size);
      });

  updates.register_background_update_handler(
      "event_store_labels",
      [this](const pcp::Json& progress, std::int64_t batch_size) {
        return _event_store_labels(progress, batch_size);
      });

  updates.register_background_index_update(
      "redactions_have_censored_ts_idx",
      "redactions_have_censored_ts",
      "redactions",
      {"received_ts"},
      std::string("NOT have_censored"));

  updates.register_background_index_update(
      "users_have_local_media",
      "users_have_local_media",
      "local_media_repository",
      {"user_id", "created_ts"});

  updates.register_background_update_handler(
      "rejected_events_metadata",
      [this](const pcp::Json& progress, std::int64_t batch_size) {
        return _rejected_events_metadata(progress, batch_size);
      });

  updates.register_background_update_handler(
      "chain_cover",
      [this](const pcp::Json& progress, std::int64_t batch_size) {
        return _chain_cover_index(progress, batch_size);
      });

  updates.register_background_update_handler(
      "purged_chain_cover",
      [this](const pcp::Json& progress, std::int64_t batch_size) {
        return _purged_chain_cover_index(progress, batch_size);
      });

  updates.register_background_update_handler(
      "event_arbitrary_relations",
      [this](const pcp::Json& progress, std::int64_t batch_size) {
        return _event_arbitrary_relations(progress, batch_size);
      });

  // --- Фоновые обновления миграции events.stream_ordering на BIGINT (PostgreSQL) ---

  updates.register_background_update_handler(
      std::string(BackgroundUpdateNames::POPULATE_STREAM_ORDERING2),
      [this](const pcp::Json& progress, std::int64_t batch_size) {
        return _background_populate_stream_ordering2(progress, batch_size);
      });

  updates.register_background_index_update(
      std::string(BackgroundUpdateNames::INDEX_STREAM_ORDERING2),
      "events_stream_ordering",
      "events",
      {"stream_ordering2"},
      std::nullopt,
      /*unique=*/true);

  updates.register_background_index_update(
      std::string(BackgroundUpdateNames::INDEX_STREAM_ORDERING2_CONTAINS_URL),
      "event_contains_url_index2",
      "events",
      {"room_id", "topological_ordering", "stream_ordering2"},
      std::string("contains_url = true AND outlier = false"));

  updates.register_background_index_update(
      std::string(BackgroundUpdateNames::INDEX_STREAM_ORDERING2_ROOM_ORDER),
      "events_order_room2",
      "events",
      {"room_id", "topological_ordering", "stream_ordering2"});

  updates.register_background_index_update(
      std::string(BackgroundUpdateNames::INDEX_STREAM_ORDERING2_ROOM_STREAM),
      "events_room_stream2",
      "events",
      {"room_id", "stream_ordering2"});

  updates.register_background_index_update(
      std::string(BackgroundUpdateNames::INDEX_STREAM_ORDERING2_TS),
      "events_ts2",
      "events",
      {"origin_server_ts", "stream_ordering2"});

  updates.register_background_update_handler(
      std::string(BackgroundUpdateNames::REPLACE_STREAM_ORDERING_COLUMN),
      [this](const pcp::Json& progress, std::int64_t batch_size) {
        return _background_replace_stream_ordering_column(progress, batch_size);
      });

  // --- Индексы event_edges, state_key/rejections, jump-to-date и FK stream_ordering ---

  updates.register_background_index_update(
      std::string(BackgroundUpdateNames::EVENT_EDGES_REPLACE_INDEX),
      "event_edges_event_id_prev_event_id_idx",
      "event_edges",
      {"event_id", "prev_event_id"},
      std::nullopt,
      /*unique=*/true,
      /*psql_only=*/false,
      std::string("ev_edges_id"));

  updates.register_background_update_handler(
      std::string(BackgroundUpdateNames::EVENTS_POPULATE_STATE_KEY_REJECTIONS),
      [this](const pcp::Json& progress, std::int64_t batch_size) {
        return _background_events_populate_state_key_rejections(progress,
                                                                batch_size);
      });

  updates.register_background_index_update(
      std::string(BackgroundUpdateNames::EVENTS_JUMP_TO_DATE_INDEX),
      "events_jump_to_date_idx",
      "events",
      {"room_id", "origin_server_ts"},
      std::string("NOT outlier"));

  updates.register_background_index_update(
      std::string(
          BackgroundUpdateNames::
              CURRENT_STATE_EVENTS_STREAM_ORDERING_INDEX_UPDATE_NAME),
      "current_state_events_stream_ordering_idx",
      "current_state_events",
      {"event_stream_ordering"});

  updates.register_background_index_update(
      std::string(
          BackgroundUpdateNames::
              ROOM_MEMBERSHIPS_STREAM_ORDERING_INDEX_UPDATE_NAME),
      "room_memberships_stream_ordering_idx",
      "room_memberships",
      {"event_stream_ordering"});

  updates.register_background_index_update(
      std::string(
          BackgroundUpdateNames::
              LOCAL_CURRENT_MEMBERSHIP_STREAM_ORDERING_INDEX_UPDATE_NAME),
      "local_current_membership_stream_ordering_idx",
      "local_current_membership",
      {"event_stream_ordering"});

  // --- Фоновые обновления таблиц Sliding Sync ---

  updates.register_background_update_handler(
      std::string(
          BackgroundUpdateNames::
              SLIDING_SYNC_PREFILL_JOINED_ROOMS_TO_RECALCULATE_TABLE_BG_UPDATE),
      [this](const pcp::Json& progress, std::int64_t batch_size) {
        return _sliding_sync_prefill_joined_rooms_to_recalculate_table_bg_update(
            progress, batch_size);
      });

  updates.register_background_update_handler(
      std::string(BackgroundUpdateNames::SLIDING_SYNC_JOINED_ROOMS_BG_UPDATE),
      [this](const pcp::Json& progress, std::int64_t batch_size) {
        return _sliding_sync_joined_rooms_bg_update(progress, batch_size);
      });

  updates.register_background_update_handler(
      std::string(
          BackgroundUpdateNames::SLIDING_SYNC_MEMBERSHIP_SNAPSHOTS_BG_UPDATE),
      [this](const pcp::Json& progress, std::int64_t batch_size) {
        return _sliding_sync_membership_snapshots_bg_update(progress,
                                                            batch_size);
      });

  updates.register_background_update_handler(
      std::string(
          BackgroundUpdateNames::
              SLIDING_SYNC_MEMBERSHIP_SNAPSHOTS_FIX_FORGOTTEN_COLUMN_BG_UPDATE),
      [this](const pcp::Json& progress, std::int64_t batch_size) {
        return _sliding_sync_membership_snapshots_fix_forgotten_column_bg_update(
            progress, batch_size);
      });

  updates.register_background_update_handler(
      std::string(BackgroundUpdateNames::FIXUP_MAX_DEPTH_CAP),
      [this](const pcp::Json& progress, std::int64_t batch_size) {
        return fixup_max_depth_cap_bg_update(progress, batch_size);
      });

  updates.register_background_update_handler(
      std::string(BackgroundUpdateNames::EVENT_RESIGN),
      [this](const pcp::Json& progress, std::int64_t batch_size) {
        return _resign_events(progress, batch_size);
      });
}

void EventsBackgroundUpdatesStore::run_startup_cleanup(
    LoggingDatabaseConnection* db_conn) {
  // Выполняем очистку устаревших данных Sliding Sync на старте до начала обработки событий.
  if (db_conn != nullptr) {
    auto txn = db_conn->logging_cursor("resolve_sliding_sync");
    resolve_stale_data_in_sliding_sync_tables(*txn);
    txn->close();
    if (!db_conn->autocommit()) {
      db_conn->commit();
    }
  } else {
    db_pool_->run_interaction(
        "resolve_sliding_sync",
        [](LoggingTransaction& txn) {
          resolve_stale_data_in_sliding_sync_tables(txn);
        });
  }
}

// ============================================================================
// Обработчики фоновых обновлений событий
// ============================================================================

std::int64_t EventsBackgroundUpdatesStore::_background_reindex_fields_sender(
    const pcp::Json& progress, std::int64_t batch_size) {
  const std::int64_t target_min_stream_id =
      json_require_int64(progress, "target_min_stream_id_inclusive");
  const std::int64_t max_stream_id =
      json_require_int64(progress, "max_stream_id_exclusive");
  const std::int64_t rows_inserted =
      json_get_int64(progress, "rows_inserted", 0);

  const std::int64_t result = db_pool_->run_interaction(
      std::string(BackgroundUpdateNames::EVENT_FIELDS_SENDER_URL_UPDATE_NAME),
      [&](LoggingTransaction& txn) -> std::int64_t {
        txn.execute(
            "SELECT stream_ordering, event_id, json FROM events "
            "INNER JOIN event_json USING (event_id) "
            "WHERE ? <= stream_ordering AND stream_ordering < ? "
            "ORDER BY stream_ordering DESC "
            "LIMIT ?",
            SqlParams{SqlValue(target_min_stream_id),
                      SqlValue(max_stream_id),
                      SqlValue(batch_size)});

        const auto rows = txn.fetchall();
        if (rows.empty()) {
          return 0;
        }

        const std::int64_t min_stream_id = sql_as_int(rows.back()[0]);

        std::vector<SqlParams> update_rows;
        update_rows.reserve(rows.size());
        for (const auto& row : rows) {
          try {
            const std::string event_id = sql_as_str(row[1]);
            const pcp::Json event_json = db_to_json(row[2]);
            if (!event_json.is_object()) {
              continue;
            }
            const auto sender_it = event_json.find("sender");
            const auto content_it = event_json.find("content");
            if (sender_it == event_json.end() || !sender_it->is_string() ||
                content_it == event_json.end() || !content_it->is_object()) {
              continue;
            }

            const std::string sender = sender_it->get<std::string>();
            bool contains_url = false;
            if (const auto url_it = content_it->find("url");
                url_it != content_it->end() && url_it->is_string()) {
              contains_url = true;
            }

            update_rows.push_back(SqlParams{
                SqlValue(sender),
                SqlValue(contains_url),
                SqlValue(event_id),
            });
          } catch (const std::exception&) {
            // Если в событии отсутствует необходимое поле, пропускаем его.
            continue;
          }
        }

        if (!update_rows.empty()) {
          txn.execute_batch(
              "UPDATE events SET sender = ?, contains_url = ? "
              "WHERE event_id = ?",
              update_rows);
        }

        const pcp::Json next_progress = {
            {"target_min_stream_id_inclusive", target_min_stream_id},
            {"max_stream_id_exclusive", min_stream_id},
            {"rows_inserted",
             rows_inserted + static_cast<std::int64_t>(rows.size())},
        };

        require_background_updater().background_update_progress_txn(
            txn,
            BackgroundUpdateNames::EVENT_FIELDS_SENDER_URL_UPDATE_NAME,
            next_progress);

        return static_cast<std::int64_t>(rows.size());
      });

  if (result == 0) {
    require_background_updater().end_background_update(
        BackgroundUpdateNames::EVENT_FIELDS_SENDER_URL_UPDATE_NAME);
  }

  return result;
}

std::int64_t EventsBackgroundUpdatesStore::_background_reindex_origin_server_ts(
    const pcp::Json& progress, std::int64_t batch_size) {
  const std::int64_t target_min_stream_id =
      json_require_int64(progress, "target_min_stream_id_inclusive");
  const std::int64_t max_stream_id =
      json_require_int64(progress, "max_stream_id_exclusive");
  const std::int64_t rows_inserted =
      json_get_int64(progress, "rows_inserted", 0);

  const std::int64_t result = db_pool_->run_interaction(
      std::string(BackgroundUpdateNames::EVENT_ORIGIN_SERVER_TS_NAME),
      [&](LoggingTransaction& txn) -> std::int64_t {
        txn.execute(
            "SELECT stream_ordering, event_id FROM events "
            "WHERE ? <= stream_ordering AND stream_ordering < ? "
            "ORDER BY stream_ordering DESC "
            "LIMIT ?",
            SqlParams{SqlValue(target_min_stream_id),
                      SqlValue(max_stream_id),
                      SqlValue(batch_size)});

        const auto rows = txn.fetchall();
        if (rows.empty()) {
          return 0;
        }

        const std::int64_t min_stream_id = sql_as_int(rows.back()[0]);
        SqlParams event_ids;
        event_ids.reserve(rows.size());
        for (const auto& row : rows) {
          event_ids.emplace_back(sql_as_str(row[1]));
        }

        std::vector<SqlParams> rows_to_update;
        rows_to_update.reserve(rows.size());

        for (const auto& chunk : pcp::util::batch_iter(event_ids, 100)) {
          const auto ev_rows = DatabasePool::simple_select_many_txn(
              txn,
              "event_json",
              "event_id",
              chunk,
              SqlKeyValues{},
              {"event_id", "json"});

          for (const auto& ev_row : ev_rows) {
            try {
              const std::string event_id = sql_as_str(ev_row[0]);
              const pcp::Json event_json = db_to_json(ev_row[1]);
              if (!event_json.is_object()) {
                continue;
              }
              const auto ts_it = event_json.find("origin_server_ts");
              if (ts_it == event_json.end() || !ts_it->is_number_integer()) {
                continue;
              }
              rows_to_update.push_back(SqlParams{
                  SqlValue(ts_it->get<std::int64_t>()),
                  SqlValue(event_id),
              });
            } catch (const std::exception&) {
              continue;
            }
          }
        }

        if (!rows_to_update.empty()) {
          txn.execute_batch(
              "UPDATE events SET origin_server_ts = ? WHERE event_id = ?",
              rows_to_update);
        }

        const pcp::Json next_progress = {
            {"target_min_stream_id_inclusive", target_min_stream_id},
            {"max_stream_id_exclusive", min_stream_id},
            {"rows_inserted",
             rows_inserted + static_cast<std::int64_t>(rows_to_update.size())},
        };

        require_background_updater().background_update_progress_txn(
            txn,
            BackgroundUpdateNames::EVENT_ORIGIN_SERVER_TS_NAME,
            next_progress);

        return static_cast<std::int64_t>(rows_to_update.size());
      });

  if (result == 0) {
    require_background_updater().end_background_update(
        BackgroundUpdateNames::EVENT_ORIGIN_SERVER_TS_NAME);
  }

  return result;
}

std::int64_t EventsBackgroundUpdatesStore::_cleanup_extremities_bg_update(
    const pcp::Json& /*progress*/, std::int64_t batch_size) {
  const std::int64_t num_handled = db_pool_->run_interaction(
      "_cleanup_extremities_bg_update",
      [&](LoggingTransaction& txn) -> std::int64_t {
        std::unordered_set<std::string> original_set;
        std::unordered_map<std::string, std::unordered_set<std::string>> graph;
        std::unordered_set<std::string> non_rejected_leaves;
        std::unordered_set<std::string> soft_failed_events_to_lookup;

        txn.execute(
            "SELECT prev_event_id, event_id, internal_metadata, "
            "rejections.event_id IS NOT NULL, events.outlier "
            "FROM ("
            "  SELECT event_id AS prev_event_id "
            "  FROM _extremities_to_check "
            "  LIMIT ?"
            ") AS f "
            "LEFT JOIN event_edges USING (prev_event_id) "
            "LEFT JOIN events USING (event_id) "
            "LEFT JOIN event_json USING (event_id) "
            "LEFT JOIN rejections USING (event_id)",
            SqlParams{SqlValue(batch_size)});

        for (const auto& row : txn.fetchall()) {
          const std::string prev_event_id = sql_as_str(row[0]);
          original_set.insert(prev_event_id);

          const bool has_event_id =
              !sql_is_null(row[1]) && !sql_as_str(row[1]).empty();
          const bool outlier = sql_as_bool(row[4], false);
          if (!has_event_id || outlier) {
            continue;
          }

          const std::string event_id = sql_as_str(row[1]);
          graph[event_id].insert(prev_event_id);

          bool soft_failed = false;
          if (!sql_is_null(row[2])) {
            const pcp::Json metadata_json = db_to_json(row[2]);
            if (metadata_json.is_object()) {
              const auto sf_it = metadata_json.find("soft_failed");
              if (sf_it != metadata_json.end() && sf_it->is_boolean()) {
                soft_failed = sf_it->get<bool>();
              }
            }
          }

          const bool rejected = sql_as_bool(row[3], false);
          if (soft_failed || rejected) {
            soft_failed_events_to_lookup.insert(event_id);
          } else {
            non_rejected_leaves.insert(event_id);
          }
        }

        // Рекурсивно обходим потомков soft-failed / rejected событий пакетами по 100.
        while (!soft_failed_events_to_lookup.empty()) {
          std::vector<std::string> to_check;
          to_check.reserve(
              std::min<std::size_t>(100, soft_failed_events_to_lookup.size()));
          auto it = soft_failed_events_to_lookup.begin();
          while (it != soft_failed_events_to_lookup.end() &&
                 to_check.size() < 100) {
            to_check.push_back(*it);
            it = soft_failed_events_to_lookup.erase(it);
          }

          auto [clause, args] = make_in_list_sql_clause(
              *database_engine_, "prev_event_id", to_check);
          const std::string sql =
              "SELECT prev_event_id, event_id, internal_metadata, "
              "rejections.event_id IS NOT NULL "
              "FROM event_edges "
              "INNER JOIN events USING (event_id) "
              "INNER JOIN event_json USING (event_id) "
              "LEFT JOIN rejections USING (event_id) "
              "WHERE NOT events.outlier AND " +
              clause;
          txn.execute(sql, args);

          for (const auto& row : txn.fetchall()) {
            const std::string prev_event_id = sql_as_str(row[0]);
            const std::string event_id = sql_as_str(row[1]);

            if (const auto g_it = graph.find(event_id); g_it != graph.end()) {
              g_it->second.insert(prev_event_id);
              continue;
            }

            graph[event_id] = {prev_event_id};

            bool soft_failed = false;
            if (!sql_is_null(row[2])) {
              const pcp::Json metadata_json = db_to_json(row[2]);
              if (metadata_json.is_object()) {
                const auto sf_it = metadata_json.find("soft_failed");
                if (sf_it != metadata_json.end() && sf_it->is_boolean()) {
                  soft_failed = sf_it->get<bool>();
                }
              }
            }

            const bool rejected = sql_as_bool(row[3], false);
            if (soft_failed || rejected) {
              soft_failed_events_to_lookup.insert(event_id);
            } else {
              non_rejected_leaves.insert(event_id);
            }
          }
        }

        // Поднимаемся вверх по графу от не-отклонённых потомков, чтобы найти все
        // предки-экстремумы для удаления.
        std::unordered_set<std::string> to_delete;
        std::unordered_set<std::string> visited_leaves;
        while (!non_rejected_leaves.empty()) {
          auto it = non_rejected_leaves.begin();
          const std::string event_id = *it;
          non_rejected_leaves.erase(it);
          if (!visited_leaves.insert(event_id).second) {
            continue;
          }

          if (const auto g_it = graph.find(event_id); g_it != graph.end()) {
            for (const auto& prev_id : g_it->second) {
              if (!visited_leaves.contains(prev_id)) {
                non_rejected_leaves.insert(prev_id);
              }
              to_delete.insert(prev_id);
            }
          }
        }

        SqlParams delete_params;
        for (const auto& ev_id : to_delete) {
          if (original_set.contains(ev_id)) {
            delete_params.emplace_back(ev_id);
          }
        }

        const std::int64_t deleted = DatabasePool::simple_delete_many_txn(
            txn,
            "event_forward_extremities",
            "event_id",
            delete_params,
            SqlKeyValues{});

        bg_logger().info(
            "Deleted " + std::to_string(deleted) + " forward extremities of " +
            std::to_string(original_set.size()) +
            " checked, to clean up matrix-org/synapse#5269");

        if (deleted > 0) {
          const auto rows = DatabasePool::simple_select_many_txn(
              txn,
              "events",
              "event_id",
              delete_params,
              SqlKeyValues{},
              {"room_id"});
          std::unordered_set<std::string> room_ids;
          for (const auto& row : rows) {
            room_ids.insert(sql_as_str(row[0]));
          }
          for (const auto& room_id : room_ids) {
            invalidate_cache_and_stream_txn(
                txn, "get_latest_event_ids_in_room", CacheKey{SqlValue(room_id)});
          }
        }

        SqlParams checked_params;
        checked_params.reserve(original_set.size());
        for (const auto& ev_id : original_set) {
          checked_params.emplace_back(ev_id);
        }
        DatabasePool::simple_delete_many_txn(txn,
                                             "_extremities_to_check",
                                             "event_id",
                                             checked_params,
                                             SqlKeyValues{});

        return static_cast<std::int64_t>(original_set.size());
      });

  if (num_handled == 0) {
    require_background_updater().end_background_update(
        BackgroundUpdateNames::DELETE_SOFT_FAILED_EXTREMITIES);

    db_pool_->run_interaction(
        "_cleanup_extremities_bg_update_drop_table",
        [](LoggingTransaction& txn) {
          txn.execute("DROP TABLE _extremities_to_check");
        });
  }

  return num_handled;
}

std::int64_t EventsBackgroundUpdatesStore::_redactions_received_ts(
    const pcp::Json& progress, std::int64_t batch_size) {
  const std::string last_event_id = json_get_string(progress, "last_event_id");

  const std::int64_t count = db_pool_->run_interaction(
      "_redactions_received_ts",
      [&](LoggingTransaction& txn) -> std::int64_t {
        txn.execute(
            "SELECT event_id FROM redactions "
            "WHERE event_id > ? "
            "ORDER BY event_id ASC "
            "LIMIT ?",
            SqlParams{SqlValue(last_event_id), SqlValue(batch_size)});

        const auto rows = txn.fetchall();
        if (rows.empty()) {
          return 0;
        }

        const std::string upper_event_id = sql_as_str(rows.back()[0]);

        txn.execute(
            "UPDATE redactions "
            "SET received_ts = ("
            "  SELECT COALESCE(received_ts, origin_server_ts, ?) FROM events "
            "  WHERE events.event_id = redactions.event_id"
            ") "
            "WHERE ? <= event_id AND event_id <= ?",
            SqlParams{SqlValue(clock_->time_msec()),
                      SqlValue(last_event_id),
                      SqlValue(upper_event_id)});

        require_background_updater().background_update_progress_txn(
            txn,
            "redactions_received_ts",
            pcp::Json{{"last_event_id", upper_event_id}});

        return static_cast<std::int64_t>(rows.size());
      });

  if (count == 0) {
    require_background_updater().end_background_update("redactions_received_ts");
  }

  return count;
}

std::int64_t EventsBackgroundUpdatesStore::_redactions_recheck_bg_update(
    const pcp::Json& progress, std::int64_t batch_size) {
  const std::string last_event_id = json_get_string(progress, "last_event_id");

  const std::int64_t count = db_pool_->run_interaction(
      "_redactions_recheck_bg_update",
      [&](LoggingTransaction& txn) -> std::int64_t {
        txn.execute(
            "SELECT r.event_id, ej.internal_metadata "
            "FROM redactions AS r "
            "LEFT JOIN event_json AS ej USING (event_id) "
            "WHERE r.event_id > ? "
            "ORDER BY r.event_id ASC "
            "LIMIT ?",
            SqlParams{SqlValue(last_event_id), SqlValue(batch_size)});

        const auto rows = txn.fetchall();
        if (rows.empty()) {
          return 0;
        }

        std::vector<SqlParams> key_values;
        std::vector<SqlParams> value_values;
        for (const auto& row : rows) {
          const std::string event_id = sql_as_str(row[0]);
          bool recheck = false;
          if (!sql_is_null(row[1])) {
            const pcp::Json internal_metadata = db_to_json(row[1]);
            if (internal_metadata.is_object()) {
              const auto it = internal_metadata.find("recheck_redaction");
              if (it != internal_metadata.end() && it->is_boolean()) {
                recheck = it->get<bool>();
              }
            }
          }
          // Столбец по умолчанию равен true, поэтому обновляем только false.
          if (!recheck) {
            key_values.push_back(SqlParams{SqlValue(event_id)});
            value_values.push_back(SqlParams{SqlValue(false)});
          }
        }

        if (!key_values.empty()) {
          DatabasePool::simple_update_many_txn(txn,
                                               "redactions",
                                               {"event_id"},
                                               key_values,
                                               {"recheck"},
                                               value_values);
        }

        const std::string upper_event_id = sql_as_str(rows.back()[0]);
        require_background_updater().background_update_progress_txn(
            txn,
            BackgroundUpdateNames::REDACTIONS_RECHECK_BG_UPDATE,
            pcp::Json{{"last_event_id", upper_event_id}});

        return static_cast<std::int64_t>(rows.size());
      });

  if (count == 0) {
    require_background_updater().end_background_update(
        BackgroundUpdateNames::REDACTIONS_RECHECK_BG_UPDATE);
  }

  return count;
}

std::int64_t EventsBackgroundUpdatesStore::_event_fix_redactions_bytes(
    const pcp::Json& /*progress*/, std::int64_t /*batch_size*/) {
  db_pool_->run_interaction(
      "_event_fix_redactions_bytes",
      [this](LoggingTransaction& txn) {
        if (database_engine_->is_postgres()) {
          txn.execute(
              "UPDATE event_json "
              "SET json = convert_from(json::bytea, 'utf8') "
              "FROM redactions "
              "WHERE redactions.have_censored "
              "AND event_json.event_id = redactions.redacts "
              "AND json NOT LIKE '{%'");
          txn.execute("DROP INDEX redactions_censored_redacts");
        } else {
          txn.execute("DROP INDEX IF EXISTS redactions_censored_redacts");
        }
      });

  require_background_updater().end_background_update(
      "event_fix_redactions_bytes");

  return 1;
}

std::int64_t EventsBackgroundUpdatesStore::_event_store_labels(
    const pcp::Json& progress, std::int64_t batch_size) {
  const std::string last_event_id = json_get_string(progress, "last_event_id");

  const std::int64_t num_rows = db_pool_->run_interaction(
      "event_store_labels",
      [&](LoggingTransaction& txn) -> std::int64_t {
        txn.execute(
            "SELECT event_id, json FROM event_json "
            "LEFT JOIN event_labels USING (event_id) "
            "WHERE event_id > ? AND label IS NULL "
            "ORDER BY event_id LIMIT ?",
            SqlParams{SqlValue(last_event_id), SqlValue(batch_size)});

        const auto results = txn.fetchall();
        if (results.empty()) {
          return 0;
        }

        std::int64_t nbrows = 0;
        std::string last_row_event_id;
        for (const auto& row : results) {
          const std::string event_id = sql_as_str(row[0]);
          try {
            const pcp::Json event_json = db_to_json(row[1]);
            if (event_json.is_object() && event_json.contains("content") &&
                event_json["content"].is_object() &&
                event_json.contains("room_id") &&
                event_json["room_id"].is_string() &&
                event_json.contains("depth") &&
                event_json["depth"].is_number_integer()) {
              const auto& content = event_json["content"];
              const auto labels_it =
                  content.find(std::string(pcp::api::EventContentFields::LABELS));
              if (labels_it != content.end() && labels_it->is_array()) {
                const std::string room_id =
                    event_json["room_id"].get<std::string>();
                const std::int64_t depth =
                    event_json["depth"].get<std::int64_t>();
                std::vector<SqlParams> label_values;
                for (const auto& label_item : *labels_it) {
                  if (label_item.is_string()) {
                    label_values.push_back(SqlParams{
                        SqlValue(event_id),
                        SqlValue(label_item.get<std::string>()),
                        SqlValue(room_id),
                        SqlValue(depth),
                    });
                  }
                }
                if (!label_values.empty()) {
                  DatabasePool::simple_insert_many_txn(
                      txn,
                      "event_labels",
                      {"event_id", "label", "room_id", "topological_ordering"},
                      label_values);
                }
              }
            }
          } catch (const std::exception& e) {
            bg_logger().warning("Unable to load event " + event_id +
                                " (no labels will be imported): " + e.what());
          }

          ++nbrows;
          last_row_event_id = event_id;
        }

        require_background_updater().background_update_progress_txn(
            txn,
            "event_store_labels",
            pcp::Json{{"last_event_id", last_row_event_id}});

        return nbrows;
      });

  if (num_rows == 0) {
    require_background_updater().end_background_update("event_store_labels");
  }

  return num_rows;
}

std::int64_t EventsBackgroundUpdatesStore::_rejected_events_metadata(
    const pcp::Json& progress, std::int64_t batch_size) {
  std::string last_event_id = json_get_string(progress, "last_event_id");

  struct RejectedRow {
    std::string event_id;
    std::string room_version;
    pcp::Json event_json;
    bool has_state = false;
    bool has_event_auth = false;
  };

  const auto results = db_pool_->run_interaction(
      "_rejected_events_metadata_get",
      [&](LoggingTransaction& txn) -> std::vector<RejectedRow> {
        txn.execute(
            "SELECT DISTINCT "
            "  event_id, "
            "  COALESCE(room_version, '1'), "
            "  json, "
            "  state_events.event_id IS NOT NULL, "
            "  event_auth.event_id IS NOT NULL "
            "FROM rejections "
            "INNER JOIN event_json USING (event_id) "
            "LEFT JOIN rooms USING (room_id) "
            "LEFT JOIN state_events USING (event_id) "
            "LEFT JOIN event_auth USING (event_id) "
            "WHERE event_id > ? "
            "ORDER BY event_id "
            "LIMIT ?",
            SqlParams{SqlValue(last_event_id), SqlValue(batch_size)});

        std::vector<RejectedRow> out;
        const auto rows = txn.fetchall();
        out.reserve(rows.size());
        for (const auto& row : rows) {
          out.push_back(RejectedRow{
              .event_id = sql_as_str(row[0]),
              .room_version = sql_as_str(row[1], "1"),
              .event_json = db_to_json(row[2]),
              .has_state = sql_as_bool(row[3], false),
              .has_event_auth = sql_as_bool(row[4], false),
          });
        }
        return out;
      });

  if (results.empty()) {
    require_background_updater().end_background_update(
        "rejected_events_metadata");
    return 0;
  }

  std::vector<SqlParams> state_events;
  std::vector<SqlParams> auth_events;

  for (const auto& item : results) {
    last_event_id = item.event_id;

    if (item.has_state && item.has_event_auth) {
      continue;
    }

    const auto room_version_obj =
        pcp::api::KNOWN_ROOM_VERSIONS.get(item.room_version);
    if (!room_version_obj.has_value()) {
      bg_logger().info("Ignoring event with unknown room version '" +
                       item.room_version + "': '" + item.event_id + "'");
      continue;
    }

    const auto event =
        pcp::events::make_event_from_dict(item.event_json, *room_version_obj);
    if (!event->is_state()) {
      continue;
    }

    if (!item.has_state) {
      state_events.push_back(SqlParams{
          SqlValue(event->event_id()),
          SqlValue(event->room_id()),
          SqlValue(event->type()),
          SqlValue(event->require_state_key()),
      });
    }

    if (!item.has_event_auth) {
      // Дедуплицируем auth_events для соблюдения уникального ограничения.
      std::unordered_set<std::string> seen_auth;
      for (const auto& auth_id : event->auth_event_ids()) {
        if (seen_auth.insert(auth_id).second) {
          auth_events.push_back(SqlParams{
              SqlValue(event->event_id()),
              SqlValue(event->room_id()),
              SqlValue(auth_id),
          });
        }
      }
    }
  }

  if (!state_events.empty()) {
    db_pool_->simple_insert_many("state_events",
                                 {"event_id", "room_id", "type", "state_key"},
                                 state_events,
                                 "_rejected_events_metadata_state_events");
  }

  if (!auth_events.empty()) {
    db_pool_->simple_insert_many("event_auth",
                                 {"event_id", "room_id", "auth_id"},
                                 auth_events,
                                 "_rejected_events_metadata_event_auth");
  }

  require_background_updater().background_update_progress(
      "rejected_events_metadata",
      pcp::Json{{"last_event_id", last_event_id}});

  if (static_cast<std::int64_t>(results.size()) < batch_size) {
    require_background_updater().end_background_update(
        "rejected_events_metadata");
  }

  return static_cast<std::int64_t>(results.size());
}

std::int64_t EventsBackgroundUpdatesStore::_chain_cover_index(
    const pcp::Json& progress, std::int64_t batch_size) {
  std::string current_room_id = json_get_string(progress, "current_room_id");
  std::int64_t last_depth = json_get_int64(progress, "last_depth", -1);
  std::int64_t last_stream = json_get_int64(progress, "last_stream", -1);

  CalculateChainCoverResult result = db_pool_->run_interaction(
      "_chain_cover_index",
      [&](LoggingTransaction& txn) {
        return _calculate_chain_cover_txn(txn,
                                          current_room_id,
                                          last_depth,
                                          last_stream,
                                          batch_size,
                                          /*single_room=*/false);
      });

  const bool finished = result.processed_count == 0;

  std::int64_t total_rows_processed = result.processed_count;
  current_room_id = result.room_id;
  last_depth = result.depth;
  last_stream = result.stream;

  for (const auto& [room_id, pos] : result.finished_room_map) {
    const auto [depth, stream] = pos;

    db_pool_->simple_update("rooms",
                            SqlKeyValues{{"room_id", SqlValue(room_id)}},
                            SqlKeyValues{{"has_auth_chain_index", SqlValue(true)}},
                            "_chain_cover_index");

    // Обрабатываем события, которые могли успеть сохраниться в момент установки флага.
    const CalculateChainCoverResult tail_result = db_pool_->run_interaction(
        "_chain_cover_index",
        [&](LoggingTransaction& txn) {
          return _calculate_chain_cover_txn(txn,
                                            room_id,
                                            depth,
                                            stream,
                                            std::nullopt,
                                            /*single_room=*/true);
        });

    total_rows_processed += tail_result.processed_count;
  }

  if (finished) {
    require_background_updater().end_background_update("chain_cover");
    return total_rows_processed;
  }

  require_background_updater().background_update_progress(
      "chain_cover",
      pcp::Json{
          {"current_room_id", current_room_id},
          {"last_depth", last_depth},
          {"last_stream", last_stream},
      });

  return total_rows_processed;
}

CalculateChainCoverResult
EventsBackgroundUpdatesStore::_calculate_chain_cover_txn(
    LoggingTransaction& txn,
    const std::string& last_room_id,
    std::int64_t last_depth,
    std::int64_t last_stream,
    std::optional<std::int64_t> batch_size,
    bool single_room) {
  auto [tuple_clause, tuple_args] = make_tuple_comparison_clause({
      {"events.room_id", SqlValue(last_room_id)},
      {"topological_ordering", SqlValue(last_depth)},
      {"stream_ordering", SqlValue(last_stream)},
  });

  std::string extra_clause;
  if (single_room) {
    extra_clause = " AND events.room_id = ?";
    tuple_args.emplace_back(last_room_id);
  }

  std::string sql =
      "SELECT "
      "  event_id, state_events.type, state_events.state_key, "
      "  topological_ordering, stream_ordering, "
      "  events.room_id "
      "FROM events "
      "INNER JOIN state_events USING (event_id) "
      "LEFT JOIN event_auth_chains USING (event_id) "
      "LEFT JOIN event_auth_chain_to_calculate USING (event_id) "
      "WHERE event_auth_chains.event_id IS NULL "
      "  AND event_auth_chain_to_calculate.event_id IS NULL "
      "  AND " +
      tuple_clause + extra_clause +
      " ORDER BY events.room_id, topological_ordering, stream_ordering";

  if (batch_size.has_value()) {
    sql += " LIMIT ?";
    tuple_args.emplace_back(*batch_size);
  }

  txn.execute(sql, tuple_args);
  const auto rows = txn.fetchall();

  std::unordered_map<std::string, std::string> event_to_room_id;
  std::unordered_map<std::string, pcp::types::StateKey> event_to_types;
  SqlParams event_id_params;
  event_to_room_id.reserve(rows.size());
  event_to_types.reserve(rows.size());
  event_id_params.reserve(rows.size());

  for (const auto& row : rows) {
    const std::string event_id = sql_as_str(row[0]);
    event_to_room_id.emplace(event_id, sql_as_str(row[5]));
    event_to_types.emplace(
        event_id, pcp::types::StateKey{sql_as_str(row[1]), sql_as_str(row[2])});
    event_id_params.emplace_back(event_id);
  }

  const std::int64_t new_last_depth =
      !rows.empty() ? sql_as_int(rows.back()[3]) : last_depth;
  const std::int64_t new_last_stream =
      !rows.empty() ? sql_as_int(rows.back()[4]) : last_stream;
  const std::string new_last_room_id =
      !rows.empty() ? sql_as_str(rows.back()[5]) : std::string{};

  std::unordered_map<std::string, std::pair<std::int64_t, std::int64_t>>
      finished_rooms;
  for (const auto& row : rows) {
    const std::string r_id = sql_as_str(row[5]);
    if (r_id != new_last_room_id) {
      finished_rooms[r_id] = {sql_as_int(row[3]), sql_as_int(row[4])};
    }
  }
  if (!finished_rooms.contains(last_room_id) &&
      last_room_id != new_last_room_id) {
    finished_rooms[last_room_id] = {last_depth, last_stream};
  }

  const auto auth_events = DatabasePool::simple_select_many_txn(
      txn,
      "event_auth",
      "event_id",
      event_id_params,
      SqlKeyValues{},
      {"event_id", "auth_id"});

  std::unordered_map<std::string, std::vector<std::string>> event_to_auth_chain;
  for (const auto& auth_row : auth_events) {
    event_to_auth_chain[sql_as_str(auth_row[0])].push_back(
        sql_as_str(auth_row[1]));
  }

  PersistEventsStore::_add_chain_cover_index(txn,
                                             *db_pool_,
                                             *event_chain_id_gen_,
                                             event_to_room_id,
                                             std::move(event_to_types),
                                             std::move(event_to_auth_chain));

  return CalculateChainCoverResult{
      .room_id = new_last_room_id,
      .depth = new_last_depth,
      .stream = new_last_stream,
      .processed_count = static_cast<std::int64_t>(rows.size()),
      .finished_room_map = std::move(finished_rooms),
  };
}

std::int64_t EventsBackgroundUpdatesStore::_purged_chain_cover_index(
    const pcp::Json& progress, std::int64_t batch_size) {
  const std::string current_event_id =
      json_get_string(progress, "current_event_id");

  const std::int64_t result = db_pool_->run_interaction(
      "_purged_chain_cover_index",
      [&](LoggingTransaction& txn) -> std::int64_t {
        txn.execute(
            "SELECT event_id, chain_id, sequence_number, e.event_id IS NOT NULL "
            "FROM event_auth_chains "
            "LEFT JOIN events AS e USING (event_id) "
            "WHERE event_id > ? "
            "ORDER BY event_auth_chains.event_id ASC "
            "LIMIT ?",
            SqlParams{SqlValue(current_event_id), SqlValue(batch_size)});

        const auto rows = txn.fetchall();
        if (rows.empty()) {
          return 0;
        }

        std::vector<SqlParams> unreferenced_event_ids;
        std::vector<SqlParams> unreferenced_chain_id_tuples;
        std::string last_event_id;

        for (const auto& row : rows) {
          last_event_id = sql_as_str(row[0]);
          const bool has_event = sql_as_bool(row[3], false);
          if (!has_event) {
            unreferenced_event_ids.push_back(SqlParams{SqlValue(last_event_id)});
            unreferenced_chain_id_tuples.push_back(SqlParams{
                SqlValue(sql_as_int(row[1])),
                SqlValue(sql_as_int(row[2])),
            });
          }
        }

        if (!unreferenced_event_ids.empty()) {
          txn.executemany(
              "DELETE FROM event_auth_chains WHERE event_id = ?",
              unreferenced_event_ids);
        }
        if (!unreferenced_chain_id_tuples.empty()) {
          txn.executemany(
              "DELETE FROM event_auth_chain_links "
              "WHERE origin_chain_id = ? AND origin_sequence_number = ?",
              unreferenced_chain_id_tuples);
        }

        require_background_updater().background_update_progress_txn(
            txn,
            "purged_chain_cover",
            pcp::Json{{"current_event_id", last_event_id}});

        return static_cast<std::int64_t>(rows.size());
      });

  if (result == 0) {
    require_background_updater().end_background_update("purged_chain_cover");
  }

  return result;
}

std::int64_t EventsBackgroundUpdatesStore::_event_arbitrary_relations(
    const pcp::Json& progress, std::int64_t batch_size) {
  const std::string last_event_id = json_get_string(progress, "last_event_id");

  const std::int64_t num_rows = db_pool_->run_interaction(
      "event_arbitrary_relations",
      [&](LoggingTransaction& txn) -> std::int64_t {
        txn.execute(
            "SELECT event_id, json FROM event_json "
            "WHERE event_id > ? "
            "ORDER BY event_id LIMIT ?",
            SqlParams{SqlValue(last_event_id), SqlValue(batch_size)});

        const auto results = txn.fetchall();

        // Кортежи (room_id, event_id, parent_id, rel_type).
        std::vector<std::tuple<std::string, std::string, std::string, std::string>>
            relations_to_insert;
        for (const auto& row : results) {
          const std::string event_id = sql_as_str(row[0]);
          pcp::Json event_json;
          try {
            event_json = db_to_json(row[1]);
          } catch (const std::exception& e) {
            bg_logger().warning("Unable to load event " + event_id +
                                " (no relations will be updated): " + e.what());
            continue;
          }

          if (!event_json.is_object()) {
            continue;
          }
          const auto content_it = event_json.find("content");
          if (content_it == event_json.end() || !content_it->is_object()) {
            continue;
          }

          const auto relates_it = content_it->find("m.relates_to");
          if (relates_it == content_it->end() || !relates_it->is_object()) {
            continue;
          }

          const auto rel_type_it = relates_it->find("rel_type");
          if (rel_type_it == relates_it->end() || !rel_type_it->is_string()) {
            continue;
          }
          const std::string rel_type = rel_type_it->get<std::string>();
          if (rel_type == pcp::api::RelationTypes::ANNOTATION ||
              rel_type == pcp::api::RelationTypes::REFERENCE ||
              rel_type == pcp::api::RelationTypes::REPLACE) {
            continue;
          }

          const auto parent_it = relates_it->find("event_id");
          if (parent_it == relates_it->end() || !parent_it->is_string()) {
            continue;
          }
          const std::string parent_id = parent_it->get<std::string>();

          const auto room_it = event_json.find("room_id");
          if (room_it == event_json.end() || !room_it->is_string()) {
            continue;
          }
          relations_to_insert.emplace_back(room_it->get<std::string>(),
                                           event_id,
                                           parent_id,
                                           rel_type);
        }

        if (!relations_to_insert.empty()) {
          std::vector<SqlParams> key_values;
          std::vector<SqlParams> value_values;
          key_values.reserve(relations_to_insert.size());
          value_values.reserve(relations_to_insert.size());

          std::set<std::pair<std::string, std::string>> relation_cache_keys;
          std::set<std::string> thread_parent_ids;

          for (const auto& [room_id, event_id, parent_id, rel_type] :
               relations_to_insert) {
            key_values.push_back(SqlParams{SqlValue(event_id)});
            value_values.push_back(
                SqlParams{SqlValue(parent_id), SqlValue(rel_type)});
            relation_cache_keys.emplace(room_id, parent_id);
            if (rel_type == pcp::api::RelationTypes::THREAD) {
              thread_parent_ids.insert(parent_id);
            }
          }

          db_pool_->simple_upsert_many_txn(txn,
                                           "event_relations",
                                           {"event_id"},
                                           key_values,
                                           {"relates_to_id", "relation_type"},
                                           value_values);

          for (const auto& [room_id, parent_id] : relation_cache_keys) {
            invalidate_cache_and_stream_txn(
                txn,
                "get_relations_for_event",
                CacheKey{SqlValue(room_id), SqlValue(parent_id)});
          }
          for (const auto& parent_id : thread_parent_ids) {
            invalidate_cache_and_stream_txn(
                txn, "get_thread_summary", CacheKey{SqlValue(parent_id)});
            invalidate_cache_and_stream_txn(
                txn, "get_thread_participated", CacheKey{SqlValue(parent_id)});
          }
        }

        if (!results.empty()) {
          const std::string latest_event_id = sql_as_str(results.back()[0]);
          require_background_updater().background_update_progress_txn(
              txn,
              "event_arbitrary_relations",
              pcp::Json{{"last_event_id", latest_event_id}});
        }

        return static_cast<std::int64_t>(results.size());
      });

  if (num_rows == 0) {
    require_background_updater().end_background_update(
        "event_arbitrary_relations");
  }

  return num_rows;
}

std::int64_t EventsBackgroundUpdatesStore::_background_populate_stream_ordering2(
    const pcp::Json& progress, std::int64_t batch_size) {
  batch_size = std::max<std::int64_t>(batch_size, 1);

  const std::int64_t result = db_pool_->run_interaction(
      "_background_populate_stream_ordering2",
      [&](LoggingTransaction& txn) -> std::int64_t {
        const std::int64_t last_stream =
            json_get_int64(progress, "last_stream", MIN_INT32_STREAM_ORDERING);

        txn.execute(
            "UPDATE events SET stream_ordering2 = stream_ordering "
            "WHERE stream_ordering IN ("
            "  SELECT stream_ordering FROM events WHERE stream_ordering > ? "
            "  ORDER BY stream_ordering LIMIT ?"
            ") "
            "RETURNING stream_ordering",
            SqlParams{SqlValue(last_stream), SqlValue(batch_size)});

        const auto rows = txn.fetchall();
        if (rows.empty()) {
          return 0;
        }

        std::int64_t max_stream = sql_as_int(rows.front()[0]);
        for (std::size_t i = 1; i < rows.size(); ++i) {
          max_stream = std::max(max_stream, sql_as_int(rows[i][0]));
        }

        std::int64_t row_count = txn.rowcount();
        if (row_count <= 0) {
          row_count = static_cast<std::int64_t>(rows.size());
        }

        bg_logger().info("populated stream_ordering2 up to " +
                         std::to_string(max_stream));

        require_background_updater().background_update_progress_txn(
            txn,
            BackgroundUpdateNames::POPULATE_STREAM_ORDERING2,
            pcp::Json{{"last_stream", max_stream}});

        return row_count;
      });

  if (result != 0) {
    return result;
  }

  require_background_updater().end_background_update(
      BackgroundUpdateNames::POPULATE_STREAM_ORDERING2);
  return 0;
}

std::int64_t
EventsBackgroundUpdatesStore::_background_replace_stream_ordering_column(
    const pcp::Json& /*progress*/, std::int64_t /*batch_size*/) {
  // Собираем статистику по новому столбцу, чтобы PostgreSQL использовал его индексы.
  db_pool_->run_interaction(
      "background_analyze_new_stream_ordering_column",
      [](LoggingTransaction& txn) {
        txn.execute("ANALYZE events(stream_ordering2)");
      });

  db_pool_->run_interaction(
      "_background_replace_stream_ordering_column",
      [](LoggingTransaction& txn) {
        for (const auto sql : REPLACE_STREAM_ORDERING_SQL_COMMANDS) {
          bg_logger().info("completing stream_ordering migration: " +
                           std::string(sql));
          txn.execute(sql);
        }
      });

  require_background_updater().end_background_update(
      BackgroundUpdateNames::REPLACE_STREAM_ORDERING_COLUMN);

  return 0;
}

std::int64_t
EventsBackgroundUpdatesStore::_background_events_populate_state_key_rejections(
    const pcp::Json& progress, std::int64_t batch_size) {
  const std::int64_t min_stream_ordering_exclusive =
      json_require_int64(progress, "min_stream_ordering_exclusive");
  const std::int64_t max_stream_ordering_inclusive =
      json_require_int64(progress, "max_stream_ordering_inclusive");
  const std::int64_t effective_offset = std::max<std::int64_t>(0, batch_size - 1);

  const bool done = db_pool_->run_interaction(
      "events_populate_state_key_rejections",
      [&](LoggingTransaction& txn) -> bool {
        txn.execute(
            "SELECT stream_ordering FROM events "
            "WHERE stream_ordering > ? AND stream_ordering <= ? "
            "ORDER BY stream_ordering "
            "LIMIT 1 OFFSET ?",
            SqlParams{SqlValue(min_stream_ordering_exclusive),
                      SqlValue(max_stream_ordering_inclusive),
                      SqlValue(effective_offset)});

        const auto row = txn.fetchone();
        const std::int64_t endpoint =
            (row.has_value() && !row->empty() && !sql_is_null((*row)[0]))
                ? sql_as_int((*row)[0])
                : max_stream_ordering_inclusive;

        txn.execute(
            "UPDATE events "
            "SET state_key = (SELECT state_key FROM state_events se "
            "                 WHERE se.event_id = events.event_id), "
            "    rejection_reason = (SELECT reason FROM rejections rej "
            "                        WHERE rej.event_id = events.event_id) "
            "WHERE (stream_ordering > ? AND stream_ordering <= ?)",
            SqlParams{SqlValue(min_stream_ordering_exclusive),
                      SqlValue(endpoint)});

        bg_logger().info("populated new `events` columns up to " +
                         std::to_string(endpoint) + "/" +
                         std::to_string(max_stream_ordering_inclusive) +
                         ": updated " + std::to_string(txn.rowcount()) +
                         " rows");

        if (endpoint >= max_stream_ordering_inclusive) {
          return true;
        }

        pcp::Json updated_progress = progress;
        updated_progress["min_stream_ordering_exclusive"] = endpoint;
        require_background_updater().background_update_progress_txn(
            txn,
            BackgroundUpdateNames::EVENTS_POPULATE_STATE_KEY_REJECTIONS,
            updated_progress);
        return false;
      });

  if (done) {
    require_background_updater().end_background_update(
        BackgroundUpdateNames::EVENTS_POPULATE_STATE_KEY_REJECTIONS);
  }

  return batch_size;
}

std::int64_t EventsBackgroundUpdatesStore::
    _sliding_sync_prefill_joined_rooms_to_recalculate_table_bg_update(
        const pcp::Json& /*progress*/, std::int64_t /*batch_size*/) {
  db_pool_->run_interaction(
      "_sliding_sync_prefill_joined_rooms_to_recalculate_table_bg_update",
      [](LoggingTransaction& txn) {
        txn.execute(
            "INSERT INTO sliding_sync_joined_rooms_to_recalculate (room_id) "
            "SELECT DISTINCT room_id FROM local_current_membership "
            "WHERE membership = 'join' "
            "ON CONFLICT (room_id) DO NOTHING");
      });

  require_background_updater().end_background_update(
      BackgroundUpdateNames::
          SLIDING_SYNC_PREFILL_JOINED_ROOMS_TO_RECALCULATE_TABLE_BG_UPDATE);
  return 0;
}

std::int64_t EventsBackgroundUpdatesStore::_sliding_sync_joined_rooms_bg_update(
    const pcp::Json& /*progress*/, std::int64_t batch_size) {
  const auto rooms_to_update = db_pool_->run_interaction(
      "_sliding_sync_joined_rooms_bg_update._get_rooms_to_update_txn",
      [batch_size](LoggingTransaction& txn) -> std::vector<std::string> {
        txn.execute(
            "SELECT room_id "
            "FROM sliding_sync_joined_rooms_to_recalculate "
            "LIMIT ?",
            SqlParams{SqlValue(batch_size)});

        std::vector<std::string> room_ids;
        const auto rows = txn.fetchall();
        room_ids.reserve(rows.size());
        for (const auto& row : rows) {
          room_ids.push_back(sql_as_str(row[0]));
        }
        return room_ids;
      });

  if (rooms_to_update.empty()) {
    require_background_updater().end_background_update(
        BackgroundUpdateNames::SLIDING_SYNC_JOINED_ROOMS_BG_UPDATE);
    return 0;
  }

  std::unordered_map<std::string, SlidingSyncStateInsertValues>
      joined_room_updates;
  std::unordered_map<std::string, JoinedRoomStreamOrderingUpdate>
      joined_room_stream_ordering_updates;

  const std::int64_t most_recent_current_state_delta_stream_id =
      get_max_stream_id_in_current_state_deltas();
  const auto bump_event_types = make_sliding_sync_bump_event_types();

  for (const auto& room_id : rooms_to_update) {
    const auto current_state_ids_map = db_pool_->run_interaction(
        "_sliding_sync_joined_rooms_bg_update."
        "_get_relevant_sliding_sync_current_state_event_ids_txn",
        [&room_id](LoggingTransaction& txn) {
          return PersistEventsStore::
              _get_relevant_sliding_sync_current_state_event_ids_txn(txn,
                                                                     room_id);
        });

    if (current_state_ids_map.empty()) {
      continue;
    }

    std::vector<std::string> state_event_ids;
    state_event_ids.reserve(current_state_ids_map.size());
    for (const auto& [_, event_id] : current_state_ids_map) {
      state_event_ids.push_back(event_id);
    }

    std::unordered_map<std::string, pcp::events::EventPtr> fetched_events;
    try {
      fetched_events = get_events(state_event_ids);
    } catch (const DatabaseCorruptionError& e) {
      bg_logger().warning("Failed to fetch state for room '" + room_id +
                          "' due to corrupted events. Ignoring. Error: " +
                          e.what());
      continue;
    } catch (const InvalidEventError& e) {
      bg_logger().warning("Failed to fetch state for room '" + room_id +
                          "' due to corrupted events. Ignoring. Error: " +
                          e.what());
      continue;
    }

    pcp::types::MutableStateMap<pcp::events::EventPtr> current_state_map;
    for (const auto& [state_key, event_id] : current_state_ids_map) {
      if (const auto ev_it = fetched_events.find(event_id);
          ev_it != fetched_events.end()) {
        current_state_map.emplace(state_key, ev_it->second);
      }
    }

    if (current_state_map.empty()) {
      continue;
    }

    const SlidingSyncStateInsertValues state_insert_values =
        PersistEventsStore::_get_sliding_sync_insert_values_from_state_map(
            current_state_map);
    if (state_insert_values.empty()) {
      throw std::logic_error(
          "Expected non-empty sliding sync state insert values for room " +
          room_id);
    }
    joined_room_updates.emplace(room_id, state_insert_values);

    const auto most_recent_event_pos =
        get_last_event_pos_in_room(room_id, std::nullopt);
    if (!most_recent_event_pos.has_value()) {
      throw std::runtime_error(
          "We should not be seeing None here because the room (" + room_id +
          ") should at-least have a create event given we pulled the room out "
          "of current_state_events");
    }
    const std::int64_t most_recent_event_stream_ordering =
        most_recent_event_pos->second.stream;

    const auto bump_stamp_event_pos =
        get_last_event_pos_in_room(room_id, bump_event_types);
    std::optional<std::int64_t> most_recent_bump_stamp;
    if (bump_stamp_event_pos.has_value() &&
        bump_stamp_event_pos->second.stream > 0) {
      most_recent_bump_stamp = bump_stamp_event_pos->second.stream;
    }

    joined_room_stream_ordering_updates.emplace(
        room_id,
        JoinedRoomStreamOrderingUpdate{
            .most_recent_event_stream_ordering =
                most_recent_event_stream_ordering,
            .most_recent_bump_stamp = most_recent_bump_stamp,
        });
  }

  db_pool_->run_interaction(
      "sliding_sync_joined_rooms_bg_update",
      [&](LoggingTransaction& txn) {
        const pcp::types::RoomStreamToken from_token(
            most_recent_current_state_delta_stream_id);

        for (const auto& [room_id, update_map] : joined_room_updates) {
          const auto& stream_update =
              joined_room_stream_ordering_updates.at(room_id);

          // Проверяем, не изменилось ли релевантное состояние комнаты после его чтения.
          const auto state_deltas = get_current_state_deltas_for_room_txn(
              txn, room_id, from_token, std::nullopt);
          for (const auto& state_delta : state_deltas) {
            const pcp::types::StateKey key{state_delta.event_type,
                                           state_delta.state_key};
            if (is_sliding_sync_relevant_state_key(key)) {
              throw std::runtime_error(
                  "Current state was updated after we gathered it to update "
                  "`sliding_sync_joined_rooms` in the background update. "
                  "Raising exception so we can just try again.");
            }
          }

          SqlKeyValues insertion_values;
          for (const auto& [col, val] : update_map.to_column_values()) {
            insertion_values.emplace(std::string(col), val);
          }
          insertion_values["event_stream_ordering"] =
              SqlValue(stream_update.most_recent_event_stream_ordering);
          insertion_values["bump_stamp"] =
              stream_update.most_recent_bump_stamp.has_value()
                  ? SqlValue(*stream_update.most_recent_bump_stamp)
                  : SqlValue(SQL_NULL);

          db_pool_->simple_upsert_txn(
              txn,
              "sliding_sync_joined_rooms",
              SqlKeyValues{{"room_id", SqlValue(room_id)}},
              SqlKeyValues{},
              insertion_values);
        }

        std::vector<SqlParams> room_rows_to_delete;
        room_rows_to_delete.reserve(rooms_to_update.size());
        for (const auto& room_id : rooms_to_update) {
          room_rows_to_delete.push_back(SqlParams{SqlValue(room_id)});
        }
        DatabasePool::simple_delete_many_batch_txn(
            txn,
            "sliding_sync_joined_rooms_to_recalculate",
            {"room_id"},
            room_rows_to_delete);
      });

  return static_cast<std::int64_t>(rooms_to_update.size());
}

std::int64_t
EventsBackgroundUpdatesStore::_sliding_sync_membership_snapshots_bg_update(
    const pcp::Json& progress, std::int64_t batch_size) {
  auto initial_phase_opt = json_get_opt_bool(progress, "initial_phase");
  std::int64_t last_event_stream_ordering = 0;
  std::string last_room_id;
  std::string last_user_id;
  bool initial_phase = true;

  if (!initial_phase_opt.has_value()) {
    last_event_stream_ordering = get_room_max_stream_ordering();
    const pcp::Json init_progress = {
        {"initial_phase", true},
        {"last_event_stream_ordering", last_event_stream_ordering},
    };
    require_background_updater().background_update_progress(
        BackgroundUpdateNames::SLIDING_SYNC_MEMBERSHIP_SNAPSHOTS_BG_UPDATE,
        init_progress);
    initial_phase = true;
  } else {
    initial_phase = *initial_phase_opt;
    last_room_id = json_get_string(progress, "last_room_id");
    last_user_id = json_get_string(progress, "last_user_id");
    const auto stream_opt =
        json_get_opt_int64(progress, "last_event_stream_ordering");
    if (!initial_phase && !stream_opt.has_value()) {
      throw std::runtime_error("last_event_stream_ordering should not be None");
    }
    last_event_stream_ordering = stream_opt.value_or(0);
  }

  struct MembershipRow {
    std::string room_id;
    std::optional<std::string> room_id_from_rooms_table;
    std::optional<std::string> room_version_id;
    std::string user_id;
    std::string sender;
    std::string membership_event_id;
    std::string membership;
    std::int64_t membership_event_stream_ordering = 0;
    std::optional<std::string> membership_event_instance_name;
    bool is_outlier = false;
  };

  const auto memberships_to_update_rows = db_pool_->run_interaction(
      "sliding_sync_membership_snapshots_bg_update."
      "_find_memberships_to_update_txn",
      [&](LoggingTransaction& txn) -> std::vector<MembershipRow> {
        if (initial_phase) {
          txn.execute(
              "SELECT "
              "  c.room_id, "
              "  r.room_id, "
              "  r.room_version, "
              "  c.user_id, "
              "  e.sender, "
              "  c.event_id, "
              "  c.membership, "
              "  e.stream_ordering, "
              "  e.instance_name, "
              "  e.outlier "
              "FROM local_current_membership AS c "
              "LEFT JOIN sliding_sync_membership_snapshots AS m "
              "  USING (room_id, user_id) "
              "INNER JOIN events AS e USING (event_id) "
              "LEFT JOIN rooms AS r ON (c.room_id = r.room_id) "
              "WHERE (c.room_id, c.user_id) > (?, ?) "
              "  AND (m.user_id IS NULL OR c.event_id != m.membership_event_id) "
              "ORDER BY c.room_id ASC, c.user_id ASC "
              "LIMIT ?",
              SqlParams{SqlValue(last_room_id),
                        SqlValue(last_user_id),
                        SqlValue(batch_size)});
        } else {
          txn.execute(
              "SELECT "
              "  c.room_id, "
              "  r.room_id, "
              "  r.room_version, "
              "  c.user_id, "
              "  e.sender, "
              "  c.event_id, "
              "  c.membership, "
              "  c.event_stream_ordering, "
              "  e.instance_name, "
              "  e.outlier "
              "FROM local_current_membership AS c "
              "LEFT JOIN sliding_sync_membership_snapshots AS m "
              "  USING (room_id, user_id) "
              "INNER JOIN events AS e USING (event_id) "
              "LEFT JOIN rooms AS r ON (c.room_id = r.room_id) "
              "WHERE c.event_stream_ordering > ? "
              "  AND (m.user_id IS NULL OR c.event_id != m.membership_event_id) "
              "ORDER BY c.event_stream_ordering ASC "
              "LIMIT ?",
              SqlParams{SqlValue(last_event_stream_ordering),
                        SqlValue(batch_size)});
        }

        const auto rows = txn.fetchall();
        std::vector<MembershipRow> out;
        out.reserve(rows.size());
        for (const auto& row : rows) {
          out.push_back(MembershipRow{
              .room_id = sql_as_str(row[0]),
              .room_id_from_rooms_table = sql_as_opt_str(row[1]),
              .room_version_id = sql_as_opt_str(row[2]),
              .user_id = sql_as_str(row[3]),
              .sender = sql_as_str(row[4]),
              .membership_event_id = sql_as_str(row[5]),
              .membership = sql_as_str(row[6]),
              .membership_event_stream_ordering = sql_as_int(row[7]),
              .membership_event_instance_name = sql_as_opt_str(row[8]),
              .is_outlier = sql_as_bool(row[9], false),
          });
        }
        return out;
      });

  if (memberships_to_update_rows.empty()) {
    if (initial_phase) {
      require_background_updater().background_update_progress(
          BackgroundUpdateNames::SLIDING_SYNC_MEMBERSHIP_SNAPSHOTS_BG_UPDATE,
          pcp::Json{
              {"initial_phase", false},
              {"last_event_stream_ordering", last_event_stream_ordering},
          });
      return 0;
    }
    require_background_updater().end_background_update(
        BackgroundUpdateNames::SLIDING_SYNC_MEMBERSHIP_SNAPSHOTS_BG_UPDATE);
    return 0;
  }

  const auto find_previous_invite_or_knock_membership_txn =
      [](LoggingTransaction& txn,
         const std::string& room_id,
         const std::string& user_id,
         const std::string& event_id)
      -> std::optional<std::pair<std::string, std::string>> {
    txn.execute(
        "SELECT event_id, membership "
        "FROM room_memberships AS m "
        "INNER JOIN events AS e USING (room_id, event_id) "
        "WHERE room_id = ? "
        "  AND m.user_id = ? "
        "  AND (m.membership = ? OR m.membership = ?) "
        "  AND e.event_id != ? "
        "ORDER BY e.topological_ordering DESC "
        "LIMIT 1",
        SqlParams{
            SqlValue(room_id),
            SqlValue(user_id),
            SqlValue(std::string(pcp::api::Membership::INVITE)),
            SqlValue(std::string(pcp::api::Membership::KNOCK)),
            SqlValue(event_id),
        });
    const auto row = txn.fetchone();
    if (!row.has_value()) {
      return std::nullopt;
    }
    return std::make_pair(sql_as_str((*row)[0]), sql_as_str((*row)[1]));
  };

  const pcp::types::StateFilter sliding_sync_filter =
      make_sliding_sync_state_filter();

  std::map<std::pair<std::string, std::string>,
           SlidingSyncMembershipSnapshotSharedInsertValues>
      to_insert_membership_snapshots;
  std::map<std::pair<std::string, std::string>,
           SlidingSyncMembershipInfoWithEventPos>
      to_insert_membership_infos;

  for (const auto& item : memberships_to_update_rows) {
    if (!pcp::api::Membership::is_valid(item.membership)) {
      throw std::runtime_error("Unexpected membership " + item.membership +
                               " (" + item.membership_event_id +
                               ") that we don't know how to handle yet");
    }

    if (item.room_version_id.has_value() &&
        !pcp::api::KNOWN_ROOM_VERSIONS.contains(*item.room_version_id)) {
      continue;
    }

    // Старые out-of-band членства могли не иметь записи в таблице rooms,
    // что нарушило бы внешний ключ sliding_sync_membership_snapshots.
    if (!item.room_id_from_rooms_table.has_value()) {
      db_pool_->simple_insert(
          "rooms",
          SqlKeyValues{
              {"room_id", SqlValue(item.room_id)},
              {"has_auth_chain_index", SqlValue(true)},
          });
    }

    SlidingSyncMembershipSnapshotSharedInsertValues insert_map;

    if (item.membership == pcp::api::Membership::JOIN) {
      const auto current_state_ids_map = get_current_state_ids(
          item.room_id, sliding_sync_filter, /*await_full_state=*/false);

      if (!current_state_ids_map.empty()) {
        std::vector<std::string> ev_ids;
        ev_ids.reserve(current_state_ids_map.size());
        for (const auto& [_, ev_id] : current_state_ids_map) {
          ev_ids.push_back(ev_id);
        }

        std::unordered_map<std::string, pcp::events::EventPtr> fetched_events;
        try {
          fetched_events = get_events(ev_ids);
        } catch (const DatabaseCorruptionError& e) {
          bg_logger().warning("Failed to fetch state for room '" +
                              item.room_id +
                              "' due to corrupted events. Ignoring. Error: " +
                              e.what());
          continue;
        } catch (const InvalidEventError& e) {
          bg_logger().warning("Failed to fetch state for room '" +
                              item.room_id +
                              "' due to corrupted events. Ignoring. Error: " +
                              e.what());
          continue;
        }

        pcp::types::MutableStateMap<pcp::events::EventPtr> current_state_map;
        for (const auto& [state_key, ev_id] : current_state_ids_map) {
          if (const auto ev_it = fetched_events.find(ev_id);
              ev_it != fetched_events.end()) {
            current_state_map.emplace(state_key, ev_it->second);
          }
        }

        if (current_state_map.empty()) {
          continue;
        }

        insert_map.merge_state_values(
            PersistEventsStore::_get_sliding_sync_insert_values_from_state_map(
                current_state_map));
        insert_map.has_known_state =
            pcp::util::AllowMissing<std::optional<bool>>::some(true);
      } else {
        insert_map = make_unknown_state_snapshot_values();
      }
    } else if (item.membership == pcp::api::Membership::INVITE ||
               item.membership == pcp::api::Membership::KNOCK ||
               ((item.membership == pcp::api::Membership::LEAVE ||
                 item.membership == pcp::api::Membership::BAN) &&
                item.is_outlier)) {
      std::optional<std::string> invite_or_knock_event_id;
      std::optional<std::string> invite_or_knock_membership;

      if ((item.membership == pcp::api::Membership::LEAVE ||
           item.membership == pcp::api::Membership::BAN) &&
          item.is_outlier) {
        const auto prev_membership = db_pool_->run_interaction(
            "sliding_sync_membership_snapshots_bg_update."
            "_find_previous_invite_or_knock_membership_txn",
            [&](LoggingTransaction& txn) {
              return find_previous_invite_or_knock_membership_txn(
                  txn, item.room_id, item.user_id, item.membership_event_id);
            });
        if (prev_membership.has_value()) {
          invite_or_knock_event_id = prev_membership->first;
          invite_or_knock_membership = prev_membership->second;
        }
      } else {
        invite_or_knock_event_id = item.membership_event_id;
        invite_or_knock_membership = item.membership;
      }

      if (invite_or_knock_event_id.has_value() &&
          invite_or_knock_membership.has_value()) {
        const auto invite_or_knock_event = get_event(*invite_or_knock_event_id);
        std::optional<std::vector<pcp::Json>> raw_stripped_state_events;
        if (*invite_or_knock_membership == pcp::api::Membership::INVITE) {
          raw_stripped_state_events =
              invite_or_knock_event->unsigned_data().invite_room_state();
        } else if (*invite_or_knock_membership == pcp::api::Membership::KNOCK) {
          raw_stripped_state_events =
              invite_or_knock_event->unsigned_data().knock_room_state();
        }
        insert_map = PersistEventsStore::
            _get_sliding_sync_insert_values_from_stripped_state(
                raw_stripped_state_events);
      } else {
        insert_map = make_unknown_state_snapshot_values();
      }
    } else if (item.membership == pcp::api::Membership::LEAVE ||
               item.membership == pcp::api::Membership::BAN) {
      const auto state_ids_map = get_state_ids_for_event(
          item.membership_event_id,
          sliding_sync_filter,
          /*await_full_state=*/false);

      std::vector<std::string> ev_ids;
      ev_ids.reserve(state_ids_map.size());
      for (const auto& [_, ev_id] : state_ids_map) {
        ev_ids.push_back(ev_id);
      }

      std::unordered_map<std::string, pcp::events::EventPtr> fetched_events;
      try {
        fetched_events = get_events(ev_ids);
      } catch (const DatabaseCorruptionError& e) {
        bg_logger().warning("Failed to fetch state for room '" + item.room_id +
                            "' due to corrupted events. Ignoring. Error: " +
                            e.what());
        continue;
      } catch (const InvalidEventError& e) {
        bg_logger().warning("Failed to fetch state for room '" + item.room_id +
                            "' due to corrupted events. Ignoring. Error: " +
                            e.what());
        continue;
      }

      pcp::types::MutableStateMap<pcp::events::EventPtr> state_map;
      for (const auto& [state_key, ev_id] : state_ids_map) {
        if (const auto ev_it = fetched_events.find(ev_id);
            ev_it != fetched_events.end()) {
          state_map.emplace(state_key, ev_it->second);
        }
      }

      if (state_map.empty()) {
        continue;
      }

      insert_map.merge_state_values(
          PersistEventsStore::_get_sliding_sync_insert_values_from_state_map(
              state_map));
      insert_map.has_known_state =
          pcp::util::AllowMissing<std::optional<bool>>::some(true);
    } else {
      throw std::runtime_error("Unexpected membership " + item.membership +
                               " (" + item.membership_event_id +
                               ") that we don't know how to handle yet");
    }

    const auto key = std::make_pair(item.room_id, item.user_id);
    to_insert_membership_snapshots[key] = std::move(insert_map);

    SlidingSyncMembershipInfoWithEventPos info;
    info.user_id = item.user_id;
    info.sender = item.sender;
    info.membership_event_id = item.membership_event_id;
    info.membership = item.membership;
    info.membership_event_stream_ordering =
        item.membership_event_stream_ordering;
    info.membership_event_instance_name =
        (item.membership_event_instance_name.has_value() &&
         !item.membership_event_instance_name->empty())
            ? *item.membership_event_instance_name
            : std::string("master");
    to_insert_membership_infos[key] = std::move(info);
  }

  db_pool_->run_interaction(
      "sliding_sync_membership_snapshots_bg_update",
      [&](LoggingTransaction& txn) {
        for (const auto& [key, insert_map] : to_insert_membership_snapshots) {
          const auto& [room_id, user_id] = key;
          const auto& membership_info = to_insert_membership_infos.at(key);

          SqlKeyValues insertion_values;
          for (const auto& [col, val] : insert_map.to_column_values()) {
            insertion_values.emplace(std::string(col), val);
          }
          insertion_values["sender"] = SqlValue(membership_info.sender);
          insertion_values["membership_event_id"] =
              SqlValue(membership_info.membership_event_id);
          insertion_values["membership"] = SqlValue(membership_info.membership);
          insertion_values["event_stream_ordering"] =
              SqlValue(membership_info.membership_event_stream_ordering);
          insertion_values["event_instance_name"] =
              SqlValue(membership_info.membership_event_instance_name);

          db_pool_->simple_upsert_txn(
              txn,
              "sliding_sync_membership_snapshots",
              SqlKeyValues{
                  {"room_id", SqlValue(room_id)},
                  {"user_id", SqlValue(user_id)},
              },
              SqlKeyValues{},
              insertion_values);

          // Синхронизируем флаг forgotten непосредственно внутри транзакции,
          // чтобы не записать устаревшее значение.
          if (txn.database_engine().is_postgres()) {
            txn.execute(
                "UPDATE sliding_sync_membership_snapshots "
                "SET forgotten = m.forgotten "
                "FROM room_memberships AS m "
                "WHERE sliding_sync_membership_snapshots.room_id = ? "
                "  AND sliding_sync_membership_snapshots.user_id = ? "
                "  AND membership_event_id = ? "
                "  AND membership_event_id = m.event_id "
                "  AND m.event_id IS NOT NULL",
                SqlParams{
                    SqlValue(room_id),
                    SqlValue(user_id),
                    SqlValue(membership_info.membership_event_id),
                });
          } else {
            txn.execute(
                "UPDATE sliding_sync_membership_snapshots "
                "SET forgotten = ("
                "  SELECT forgotten FROM room_memberships WHERE event_id = ?"
                ") "
                "WHERE room_id = ? AND user_id = ? AND membership_event_id = ?",
                SqlParams{
                    SqlValue(membership_info.membership_event_id),
                    SqlValue(room_id),
                    SqlValue(user_id),
                    SqlValue(membership_info.membership_event_id),
                });
          }
        }
      });

  const auto& last_row = memberships_to_update_rows.back();
  pcp::Json next_progress = {
      {"initial_phase", initial_phase},
      {"last_room_id", last_row.room_id},
      {"last_user_id", last_row.user_id},
      {"last_event_stream_ordering",
       initial_phase ? last_event_stream_ordering
                     : last_row.membership_event_stream_ordering},
  };

  require_background_updater().background_update_progress(
      BackgroundUpdateNames::SLIDING_SYNC_MEMBERSHIP_SNAPSHOTS_BG_UPDATE,
      next_progress);

  return static_cast<std::int64_t>(memberships_to_update_rows.size());
}

std::int64_t EventsBackgroundUpdatesStore::
    _sliding_sync_membership_snapshots_fix_forgotten_column_bg_update(
        const pcp::Json& progress, std::int64_t batch_size) {
  const std::int64_t last_event_stream_ordering = json_get_int64(
      progress, "last_event_stream_ordering", MIN_INT32_STREAM_ORDERING);

  const std::int64_t num_rows = db_pool_->run_interaction(
      "_sliding_sync_membership_snapshots_fix_forgotten_column_bg_update",
      [&](LoggingTransaction& txn) -> std::int64_t {
        txn.execute(
            "SELECT "
            "  s.room_id, "
            "  s.user_id, "
            "  s.membership_event_id, "
            "  s.event_stream_ordering, "
            "  m.forgotten "
            "FROM sliding_sync_membership_snapshots AS s "
            "INNER JOIN room_memberships AS m "
            "  ON (s.membership_event_id = m.event_id) "
            "WHERE s.event_stream_ordering > ? "
            "  AND s.forgotten = 1 "
            "ORDER BY s.event_stream_ordering ASC "
            "LIMIT ?",
            SqlParams{SqlValue(last_event_stream_ordering),
                      SqlValue(batch_size)});

        const auto rows = txn.fetchall();
        if (rows.empty()) {
          return 0;
        }

        std::vector<SqlParams> key_values;
        std::vector<SqlParams> value_values;
        key_values.reserve(rows.size());
        value_values.reserve(rows.size());

        for (const auto& row : rows) {
          key_values.push_back(SqlParams{
              SqlValue(sql_as_str(row[0])),
              SqlValue(sql_as_str(row[1])),
          });
          value_values.push_back(SqlParams{row[4]});
        }

        DatabasePool::simple_update_many_txn(
            txn,
            "sliding_sync_membership_snapshots",
            {"room_id", "user_id"},
            key_values,
            {"forgotten"},
            value_values);

        const std::int64_t event_stream_ordering = sql_as_int(rows.back()[3]);
        require_background_updater().background_update_progress_txn(
            txn,
            BackgroundUpdateNames::
                SLIDING_SYNC_MEMBERSHIP_SNAPSHOTS_FIX_FORGOTTEN_COLUMN_BG_UPDATE,
            pcp::Json{{"last_event_stream_ordering", event_stream_ordering}});

        return static_cast<std::int64_t>(rows.size());
      });

  if (num_rows == 0) {
    require_background_updater().end_background_update(
        BackgroundUpdateNames::
            SLIDING_SYNC_MEMBERSHIP_SNAPSHOTS_FIX_FORGOTTEN_COLUMN_BG_UPDATE);
  }

  return num_rows;
}

std::int64_t EventsBackgroundUpdatesStore::fixup_max_depth_cap_bg_update(
    const pcp::Json& progress, std::int64_t batch_size) {
  const std::string room_id_bound = json_get_string(progress, "room_id");

  const auto [done, num_rooms] = db_pool_->run_interaction(
      "redo_max_depth_bg_update",
      [&](LoggingTransaction& txn) -> std::pair<bool, std::int64_t> {
        txn.execute(
            "SELECT room_id, room_version FROM rooms "
            "WHERE room_id > ? "
            "ORDER BY room_id "
            "LIMIT ?",
            SqlParams{SqlValue(room_id_bound), SqlValue(batch_size)});

        std::vector<std::string> room_ids;
        std::optional<std::string> max_room_id;
        for (const auto& row : txn.fetchall()) {
          const std::string room_id = sql_as_str(row[0]);
          const std::string room_version_str = sql_as_str(row[1]);
          max_room_id = room_id;

          const auto room_version =
              pcp::api::KNOWN_ROOM_VERSIONS.get(room_version_str);
          if (room_version.has_value() && room_version->strict_canonicaljson) {
            room_ids.push_back(room_id);
          }
        }

        if (!max_room_id.has_value()) {
          return {true, 0};
        }

        require_background_updater().background_update_progress_txn(
            txn,
            BackgroundUpdateNames::FIXUP_MAX_DEPTH_CAP,
            pcp::Json{{"room_id", *max_room_id}});

        if (room_ids.empty()) {
          return {false, 0};
        }

        auto [clause, list_args] = make_in_list_sql_clause(
            *database_engine_, "room_id", room_ids);
        const std::string sql =
            "UPDATE events SET topological_ordering = ? "
            "WHERE topological_ordering > ? AND " +
            clause;
        SqlParams args;
        args.reserve(2 + list_args.size());
        args.emplace_back(pcp::api::MAX_DEPTH);
        args.emplace_back(pcp::api::MAX_DEPTH);
        args.insert(args.end(), list_args.begin(), list_args.end());
        txn.execute(sql, args);

        return {false, static_cast<std::int64_t>(room_ids.size())};
      });

  if (done) {
    require_background_updater().end_background_update(
        BackgroundUpdateNames::FIXUP_MAX_DEPTH_CAP);
  }

  return num_rooms;
}

std::int64_t EventsBackgroundUpdatesStore::_resign_events(
    const pcp::Json& progress, std::int64_t batch_size) {
  const std::optional<std::string> old_key_str =
      json_get_opt_string(progress, "old_key");
  const std::optional<std::int64_t> before_ts =
      json_get_opt_int64(progress, "before_ts");

  std::optional<pcp::crypto::VerifyKey> old_verify_key;
  if (old_key_str.has_value()) {
    const std::size_t space_pos = old_key_str->find(' ');
    if (space_pos == std::string::npos) {
      throw std::invalid_argument(
          "Invalid old_key format: expected 'algorithm:version base64key', got '" +
          *old_key_str + "'");
    }
    const std::string_view key_id(*old_key_str);
    const std::string_view key_id_part = key_id.substr(0, space_pos);
    const std::string_view key_base64 = key_id.substr(space_pos + 1);
    const std::size_t colon_pos = key_id_part.find(':');
    const std::string_view alg = colon_pos == std::string_view::npos
                                     ? key_id_part
                                     : key_id_part.substr(0, colon_pos);
    const std::string_view version =
        colon_pos == std::string_view::npos
            ? std::string_view{}
            : key_id_part.substr(colon_pos + 1);
    old_verify_key =
        pcp::crypto::VerifyKey::from_base64(alg, version, key_base64);
  }

  const std::int64_t initial_stream_pos =
      json_get_int64(progress, "last_stream_pos", MIN_INT32_STREAM_ORDERING);

  const auto [next_event_ids, max_stream_pos] = db_pool_->run_interaction(
      "_resign_events._fetch_next_events",
      [&](LoggingTransaction& txn)
          -> std::pair<std::vector<std::string>, std::int64_t> {
        std::string sql =
            "SELECT event_id, stream_ordering FROM events "
            "WHERE stream_ordering > ? AND sender LIKE ?";
        SqlParams args{
            SqlValue(initial_stream_pos),
            SqlValue("%:" + server_name_),
        };

        if (before_ts.has_value()) {
          sql += " AND received_ts < ?";
          args.emplace_back(*before_ts);
        }

        sql += " ORDER BY stream_ordering ASC LIMIT ?";
        args.emplace_back(batch_size);

        txn.execute(sql, args);
        const auto event_rows = txn.fetchall();
        if (event_rows.empty()) {
          return {{}, initial_stream_pos};
        }

        std::vector<std::string> ids;
        ids.reserve(event_rows.size());
        for (const auto& row : event_rows) {
          ids.push_back(sql_as_str(row[0]));
        }
        return {std::move(ids), sql_as_int(event_rows.back()[1])};
      });

  bg_logger().debug("Resign[num_checking=" +
                    std::to_string(next_event_ids.size()) +
                    ",sp=" + std::to_string(max_stream_pos) + "]");

  if (next_event_ids.empty()) {
    require_background_updater().end_background_update(
        BackgroundUpdateNames::EVENT_RESIGN);
    return 0;
  }

  // Получаем активный ключ подписи домашнего сервера.
  pcp::crypto::SigningKey signing_key;
  if (bg_hooks_.signing_key.has_value()) {
    signing_key = *bg_hooks_.signing_key;
  } else if (config_ != nullptr && !config_->key.signing_key.empty()) {
    signing_key =
        pcp::crypto::SigningKey::from_config(config_->key.signing_key.front());
  } else {
    throw std::runtime_error(
        "Cannot run event_resign background update: no signing key configured");
  }
  const pcp::crypto::VerifyKey current_verify_key =
      pcp::crypto::get_verify_key(signing_key);

  const auto next_events =
      get_events_as_list(next_event_ids, EventRedactBehaviour::as_is);

  std::vector<std::pair<std::string, pcp::Json>> resigned_events;
  for (const auto& event : next_events) {
    if (!event) {
      continue;
    }

    const pcp::Json pdu_json = event->get_pdu_json();
    if (!pcp::crypto::event_needs_resigning(
            pdu_json, server_name_, current_verify_key)) {
      continue;
    }

    // Если задан old_key, переподписываем только события с валидной подписью этого ключа.
    if (old_verify_key.has_value()) {
      const std::string old_key_id = old_verify_key->key_id();
      const auto old_sig =
          event->signatures().get_signature(server_name_, old_key_id);
      if (!old_sig.has_value()) {
        continue;
      }

      const pcp::Json pruned = pcp::events::redact_event(*event)->get_pdu_json();
      try {
        pcp::crypto::verify_signed_json(pruned, server_name_, *old_verify_key);
      } catch (const pcp::crypto::SignatureVerifyException&) {
        bg_logger().warning("Event " + event->event_id() +
                            " has a signature for key " + old_key_id +
                            " that does not verify — skipping");
        continue;
      }
    }

    pcp::Json resigned_dict = pcp::crypto::resign_event(
        event->room_version(), pdu_json, server_name_, signing_key);
    resigned_events.emplace_back(event->event_id(), std::move(resigned_dict));
  }

  // Атомарно записываем обновлённые подписи и позицию прогресса в одной транзакции.
  db_pool_->run_interaction(
      "_resign_events._write_events_txn",
      [&](LoggingTransaction& txn) {
        if (!resigned_events.empty()) {
          std::vector<SqlParams> key_values;
          std::vector<SqlParams> value_values;
          key_values.reserve(resigned_events.size());
          value_values.reserve(resigned_events.size());
          for (const auto& [event_id, event_dict] : resigned_events) {
            key_values.push_back(SqlParams{SqlValue(event_id)});
            value_values.push_back(
                SqlParams{SqlValue(pcp::util::encode_json(event_dict))});
          }
          DatabasePool::simple_update_many_txn(txn,
                                               "event_json",
                                               {"event_id"},
                                               key_values,
                                               {"json"},
                                               value_values);
        }

        pcp::Json next_progress = {
            {"last_stream_pos", max_stream_pos},
            {"old_key",
             old_key_str.has_value() ? pcp::Json(*old_key_str) : pcp::Json(nullptr)},
            {"before_ts",
             before_ts.has_value() ? pcp::Json(*before_ts) : pcp::Json(nullptr)},
        };
        require_background_updater().background_update_progress_txn(
            txn, BackgroundUpdateNames::EVENT_RESIGN, next_progress);

        for (const auto& [event_id, _] : resigned_events) {
          invalidate_get_event_cache_after_txn(txn, event_id);
          invalidate_cache_and_stream_txn(
              txn, "_get_event_cache", CacheKey{SqlValue(event_id)});
        }
      });

  bg_logger().info("Re-signed " + std::to_string(resigned_events.size()) +
                   " events");

  return static_cast<std::int64_t>(next_event_ids.size());
}

// ============================================================================
// SQL-реализации по умолчанию для запросов к смежным таблицам
// ============================================================================

std::int64_t
EventsBackgroundUpdatesStore::get_max_stream_id_in_current_state_deltas() {
  if (bg_hooks_.get_max_stream_id_in_current_state_deltas) {
    return bg_hooks_.get_max_stream_id_in_current_state_deltas();
  }
  return db_pool_->run_interaction(
      "get_max_stream_id_in_current_state_deltas",
      [](LoggingTransaction& txn) -> std::int64_t {
        txn.execute(
            "SELECT COALESCE(MAX(stream_id), 0) "
            "FROM current_state_delta_stream");
        const auto row = txn.fetchone();
        return (row.has_value() && !row->empty()) ? sql_as_int((*row)[0]) : 0;
      });
}

std::vector<StateDeltaRecord>
EventsBackgroundUpdatesStore::get_current_state_deltas_for_room_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const pcp::types::RoomStreamToken& from_token,
    const std::optional<pcp::types::RoomStreamToken>& to_token) {
  if (bg_hooks_.get_current_state_deltas_for_room_txn) {
    return bg_hooks_.get_current_state_deltas_for_room_txn(
        txn, room_id, from_token, to_token);
  }

  std::string sql =
      "SELECT stream_id, type, state_key, event_id, prev_event_id "
      "FROM current_state_delta_stream "
      "WHERE room_id = ? AND stream_id > ?";
  SqlParams args{SqlValue(room_id), SqlValue(from_token.stream)};
  if (to_token.has_value()) {
    sql += " AND stream_id <= ?";
    args.emplace_back(to_token->stream);
  }
  sql += " ORDER BY stream_id ASC";

  txn.execute(sql, args);
  std::vector<StateDeltaRecord> out;
  for (const auto& row : txn.fetchall()) {
    out.push_back(StateDeltaRecord{
        .stream_id = sql_as_int(row[0]),
        .room_id = room_id,
        .event_type = sql_as_str(row[1]),
        .state_key = sql_as_str(row[2]),
        .event_id = sql_as_opt_str(row[3]),
        .prev_event_id = sql_as_opt_str(row[4]),
    });
  }
  return out;
}

std::optional<std::pair<std::string, pcp::types::PersistedEventPosition>>
EventsBackgroundUpdatesStore::get_last_event_pos_in_room(
    const std::string& room_id,
    const std::optional<std::vector<std::string>>& event_types) {
  if (bg_hooks_.get_last_event_pos_in_room) {
    return bg_hooks_.get_last_event_pos_in_room(room_id, event_types);
  }

  return db_pool_->run_interaction(
      "get_last_event_pos_in_room",
      [&](LoggingTransaction& txn)
          -> std::optional<
              std::pair<std::string, pcp::types::PersistedEventPosition>> {
        std::string sql =
            "SELECT event_id, instance_name, stream_ordering "
            "FROM events "
            "WHERE room_id = ? AND NOT outlier";
        SqlParams args{SqlValue(room_id)};

        if (event_types.has_value()) {
          auto [clause, type_args] = make_in_list_sql_clause(
              *database_engine_, "type", *event_types);
          sql += " AND " + clause;
          args.insert(args.end(), type_args.begin(), type_args.end());
        }

        sql += " ORDER BY topological_ordering DESC, stream_ordering DESC LIMIT 1";
        txn.execute(sql, args);
        const auto row = txn.fetchone();
        if (!row.has_value()) {
          return std::nullopt;
        }
        const std::string event_id = sql_as_str((*row)[0]);
        const std::string inst =
            sql_is_null((*row)[1]) ? std::string("master")
                                   : sql_as_str((*row)[1], "master");
        const std::int64_t stream_ordering = sql_as_int((*row)[2]);
        return std::make_pair(
            event_id, pcp::types::PersistedEventPosition{inst, stream_ordering});
      });
}

std::int64_t EventsBackgroundUpdatesStore::get_room_max_stream_ordering() {
  if (bg_hooks_.get_room_max_stream_ordering) {
    return bg_hooks_.get_room_max_stream_ordering();
  }
  return stream_id_gen_->get_current_token();
}

pcp::types::MutableStateMap<std::string>
EventsBackgroundUpdatesStore::get_current_state_ids(
    const std::string& room_id,
    const pcp::types::StateFilter& state_filter,
    bool await_full_state) {
  if (bg_hooks_.get_current_state_ids) {
    return bg_hooks_.get_current_state_ids(
        room_id, state_filter, await_full_state);
  }

  return db_pool_->run_interaction(
      "get_current_state_ids",
      [&](LoggingTransaction& txn) -> pcp::types::MutableStateMap<std::string> {
        const auto [where_clause, filter_args] =
            state_filter.make_sql_filter_clause();
        std::string sql =
            "SELECT type, state_key, event_id FROM current_state_events "
            "WHERE room_id = ?";
        SqlParams args{SqlValue(room_id)};
        if (!where_clause.empty()) {
          sql += " AND (" + where_clause + ")";
          for (const auto& arg : filter_args) {
            args.emplace_back(arg);
          }
        }
        txn.execute(sql, args);

        pcp::types::MutableStateMap<std::string> state_map;
        for (const auto& row : txn.fetchall()) {
          state_map.emplace(
              pcp::types::StateKey{sql_as_str(row[0]), sql_as_str(row[1])},
              sql_as_str(row[2]));
        }
        return state_map;
      });
}

pcp::types::MutableStateMap<std::string>
EventsBackgroundUpdatesStore::get_state_ids_for_event(
    const std::string& event_id,
    const pcp::types::StateFilter& state_filter,
    bool await_full_state) {
  if (bg_hooks_.get_state_ids_for_event) {
    return bg_hooks_.get_state_ids_for_event(
        event_id, state_filter, await_full_state);
  }

  return db_pool_->run_interaction(
      "get_state_ids_for_event",
      [&](LoggingTransaction& txn) -> pcp::types::MutableStateMap<std::string> {
        const auto sg_val = DatabasePool::simple_select_one_onecol_txn(
            txn,
            "event_to_state_groups",
            SqlKeyValues{{"event_id", SqlValue(event_id)}},
            "state_group",
            /*allow_none=*/true);
        if (!sg_val.has_value() || sql_is_null(*sg_val)) {
          return {};
        }

        // Разворачиваем цепочку state_group_edges от корневой группы к текущей,
        // чтобы наложить дельты в правильном хронологическом порядке.
        std::vector<std::int64_t> chain;
        std::unordered_set<std::int64_t> seen_groups;
        std::optional<std::int64_t> cur_group = sql_as_int(*sg_val);
        while (cur_group.has_value() && seen_groups.insert(*cur_group).second) {
          chain.push_back(*cur_group);
          const auto prev_val = DatabasePool::simple_select_one_onecol_txn(
              txn,
              "state_group_edges",
              SqlKeyValues{{"state_group", SqlValue(*cur_group)}},
              "prev_state_group",
              /*allow_none=*/true);
          if (prev_val.has_value() && !sql_is_null(*prev_val)) {
            cur_group = sql_as_int(*prev_val);
          } else {
            cur_group.reset();
          }
        }
        std::reverse(chain.begin(), chain.end());

        const auto [where_clause, filter_args] =
            state_filter.make_sql_filter_clause();
        pcp::types::MutableStateMap<std::string> state_map;

        for (const std::int64_t sg : chain) {
          std::string sql =
              "SELECT type, state_key, event_id FROM state_groups_state "
              "WHERE state_group = ?";
          SqlParams args{SqlValue(sg)};
          if (!where_clause.empty()) {
            sql += " AND (" + where_clause + ")";
            for (const auto& arg : filter_args) {
              args.emplace_back(arg);
            }
          }
          txn.execute(sql, args);
          for (const auto& row : txn.fetchall()) {
            state_map[pcp::types::StateKey{sql_as_str(row[0]),
                                           sql_as_str(row[1])}] =
                sql_as_str(row[2]);
          }
        }
        return state_map;
      });
}

// ============================================================================
// EventForwardExtremitiesStore
// (перевод synapse/storage/databases/main/events_forward_extremities.py)
// ============================================================================

EventForwardExtremitiesStore::EventForwardExtremitiesStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    ReplicationInvalidationCallback send_invalidation_to_replication)
    : SQLBaseStore(std::move(database),
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      send_invalidation_to_replication_(
          std::move(send_invalidation_to_replication)) {}

EventForwardExtremitiesStore::EventForwardExtremitiesStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    ReplicationInvalidationCallback send_invalidation_to_replication)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      send_invalidation_to_replication_(
          std::move(send_invalidation_to_replication)) {}

std::int64_t EventForwardExtremitiesStore::delete_forward_extremities_for_room(
    const std::string& room_id) {
  return db_pool_->run_interaction(
      "delete_forward_extremities_for_room",
      [this, &room_id](LoggingTransaction& txn) -> std::int64_t {
        // Сначала находим event_id экстремума с наибольшим stream_ordering, который сохраняем.
        txn.execute(
            "SELECT event_id FROM event_forward_extremities "
            "INNER JOIN events USING (room_id, event_id) "
            "WHERE room_id = ? "
            "ORDER BY stream_ordering DESC "
            "LIMIT 1",
            SqlParams{SqlValue(room_id)});

        const auto rows = txn.fetchall();
        if (rows.empty()) {
          const std::string msg =
              "No forward extremity event found for room " + room_id;
          extremities_logger().warning(msg);
          throw pcp::api::SynapseError(400, msg);
        }

        const std::string event_id = sql_as_str(rows[0][0]);
        extremities_logger().debug(
            "Found event_id " + event_id +
            " as the forward extremity to keep for room " + room_id);

        // Удаляем остальные forward extremities комнаты.
        txn.execute(
            "DELETE FROM event_forward_extremities "
            "WHERE event_id != ? AND room_id = ?",
            SqlParams{SqlValue(event_id), SqlValue(room_id)});

        const std::int64_t deleted_count = txn.rowcount();
        extremities_logger().info(
            "Deleted " + std::to_string(deleted_count) +
            " extra forward extremities for room " + room_id);

        if (deleted_count > 0) {
          const CacheKey key{SqlValue(room_id)};
          txn.call_after([this, key]() {
            attempt_to_invalidate_cache("get_latest_event_ids_in_room", key);
            stream_cache_invalidation("get_latest_event_ids_in_room", key);
            if (send_invalidation_to_replication_) {
              send_invalidation_to_replication_("get_latest_event_ids_in_room",
                                                key);
            }
          });
        }

        return deleted_count;
      });
}

std::vector<ForwardExtremityInfo>
EventForwardExtremitiesStore::get_forward_extremities_for_room(
    const std::string& room_id) {
  return db_pool_->run_interaction(
      "get_forward_extremities_for_room",
      [&room_id](LoggingTransaction& txn) -> std::vector<ForwardExtremityInfo> {
        txn.execute(
            "SELECT event_id, state_group, depth, received_ts "
            "FROM event_forward_extremities "
            "INNER JOIN event_to_state_groups USING (event_id) "
            "INNER JOIN events USING (room_id, event_id) "
            "WHERE room_id = ?",
            SqlParams{SqlValue(room_id)});

        std::vector<ForwardExtremityInfo> out;
        const auto rows = txn.fetchall();
        out.reserve(rows.size());
        for (const auto& row : rows) {
          out.push_back(ForwardExtremityInfo{
              .event_id = sql_as_str(row[0]),
              .state_group = sql_as_int(row[1]),
              .depth = sql_as_int(row[2]),
              .received_ts = sql_as_opt_int(row[3]),
          });
        }
        return out;
      });
}

}  // namespace pcp::storage::main
