// Реализация административных и вспомогательных хранилищ основной БД (main):
// PurgeEventsStore, CensorEventsStore, ExperimentalFeaturesStore,
// ServerAnnouncementsStore (перевод purge_events.py, censor_events.py,
// experimental_features.py, server_announcements.py Matrix Synapse v1.167.1).

#include "pcp/storage/databases/main/admin_misc_stores.hpp"

#include "pcp/events/internal_metadata.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/util/canonical_json.hpp"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace pcp::storage::main {

namespace {

pcp::logging::Logger& purge_logger() {
  static auto logger =
      pcp::logging::get_logger("pcp.storage.databases.main.purge_events");
  return *logger;
}

pcp::logging::Logger& censor_logger() {
  static auto logger =
      pcp::logging::get_logger("pcp.storage.databases.main.censor_events");
  return *logger;
}

// Форматирует вектор строк в читаемый вид для отладочных логов.
std::string format_string_list_repr(const std::vector<std::string>& items) {
  std::ostringstream out;
  out << "[";
  for (std::size_t i = 0; i < items.size(); ++i) {
    if (i > 0) {
      out << ", ";
    }
    out << "'" << items[i] << "'";
  }
  out << "]";
  return out.str();
}

}  // namespace

// ============================================================================
// Часть 1: PurgeEventsStore (synapse/storage/databases/main/purge_events.py)
// ============================================================================

PurgeEventsStore::PurgeEventsStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    PurgeEventsHooks hooks,
    util::NotifyReplicationCallback notify_replication,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database, db_conn, clock, config, cache_invalidation_stream),
      CacheInvalidationWorkerStore(std::move(database),
                                   db_conn,
                                   clock,
                                   config,
                                   updates,
                                   std::move(notify_replication),
                                   std::move(cache_invalidation_stream)),
      purge_hooks_(std::move(hooks)) {}

PurgeEventsStore::PurgeEventsStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    PurgeEventsHooks hooks,
    util::NotifyReplicationCallback notify_replication,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : PurgeEventsStore(std::move(database),
                       nullptr,
                       clock,
                       config,
                       updates,
                       std::move(hooks),
                       std::move(notify_replication),
                       std::move(cache_invalidation_stream)) {}

void PurgeEventsStore::invalidate_event_cache_after_purge_txn(
    LoggingTransaction& txn,
    const std::string& event_id) {
  if (purge_hooks_.invalidate_get_event_cache_after_txn) {
    purge_hooks_.invalidate_get_event_cache_after_txn(txn, event_id);
    return;
  }
  if (purge_events_worker_ != nullptr) {
    purge_events_worker_->invalidate_get_event_cache_after_txn(txn, event_id);
    return;
  }
  txn.call_after([this, event_id]() {
    invalidate_local_get_event_cache(event_id);
    attempt_to_invalidate_cache("_get_event_cache",
                                CacheKey{SqlValue(event_id)});
  });
}

std::set<std::int64_t> PurgeEventsStore::purge_history(
    const std::string& room_id,
    const std::string& token,
    bool delete_local_events) {
  const pcp::types::RoomStreamToken parsed_token =
      purge_hooks_.instance_map_resolver != nullptr
          ? pcp::types::RoomStreamToken::parse(
                *purge_hooks_.instance_map_resolver, token)
          : pcp::types::RoomStreamToken::parse_without_resolver(token);

  return purge_history(room_id, parsed_token, delete_local_events);
}

std::set<std::int64_t> PurgeEventsStore::purge_history(
    const std::string& room_id,
    const pcp::types::RoomStreamToken& parsed_token,
    bool delete_local_events) {
  return db_pool_->run_interaction(
      "purge_history",
      [this, &room_id, &parsed_token, delete_local_events](
          LoggingTransaction& txn) -> std::set<std::int64_t> {
        return _purge_history_txn(txn, room_id, parsed_token,
                                  delete_local_events);
      });
}

std::set<std::int64_t> PurgeEventsStore::_purge_history_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const pcp::types::RoomStreamToken& token,
    bool delete_local_events) {
  if (!token.topological.has_value()) {
    throw pcp::api::SynapseError(
        400,
        "Expected a topological token for purge_history",
        pcp::api::Codes::INVALID_PARAM);
  }
  const std::int64_t topological_cutoff = *token.topological;

  // Создаём временную таблицу со списком очищаемых событий, чтобы не гонять
  // длинные списки идентификаторов туда-обратно. На SQLite DDL может завершать
  // транзакцию, поэтому делаем это в самом начале (и сбрасываем возможный хвост
  // от предыдущей неудачной попытки).
  if (database_engine_->is_postgres()) {
    // Отключаем таймаут запросов на время транзакции очистки комнаты.
    txn.execute("SET LOCAL statement_timeout = 0");
  }

  txn.execute("DROP TABLE IF EXISTS events_to_purge");

  txn.execute(
      "CREATE TEMPORARY TABLE events_to_purge ("
      "    event_id TEXT NOT NULL,"
      "    should_delete BOOLEAN NOT NULL"
      ")");

  // Проверяем, что мы не удалим все forward extremities комнаты.
  txn.execute(
      "SELECT e.event_id, e.depth FROM events as e "
      "INNER JOIN event_forward_extremities as f "
      "ON e.event_id = f.event_id "
      "AND e.room_id = f.room_id "
      "WHERE f.room_id = ?",
      {SqlValue(room_id)});
  const auto fwd_rows = txn.fetchall();

  // Если forward extremities уже отсутствуют (например, очищены фоновым обновлением
  // `delete_old_current_state_events`), продолжаем очистку.
  if (!fwd_rows.empty()) {
    std::int64_t max_depth = std::numeric_limits<std::int64_t>::min();
    for (const auto& row : fwd_rows) {
      if (row.size() >= 2) {
        max_depth = std::max(max_depth, sql_as_int(row[1]));
      }
    }

    if (max_depth < topological_cutoff) {
      // Нельзя удалять все события из БД, иначе мы не сможем отправлять новые
      // события в комнату (из-за отсутствия backward extremities).
      throw pcp::api::SynapseError(
          400, "topological_ordering is greater than forward extremities");
    }
  }

  purge_logger().info("[purge] looking for events to delete");

  std::string should_delete_expr = "state_events.state_key IS NULL";
  SqlParams should_delete_params;
  if (!delete_local_events) {
    should_delete_expr += " AND sender NOT LIKE ?";
    const std::string local_pattern = user_is_local_like_pattern(server_name_);
    // Передаём параметр дважды, так как выражение используется и в SELECT, и в WHERE.
    should_delete_params.emplace_back(local_pattern);
    should_delete_params.emplace_back(local_pattern);
  }
  should_delete_params.emplace_back(room_id);
  should_delete_params.emplace_back(topological_cutoff);

  // Вставляем события, которые либо не являются outlier, либо подлежат удалению
  // (события-outlier, которые не будут удалены, не требуют изменений).
  const std::string insert_sql =
      "INSERT INTO events_to_purge"
      " SELECT event_id, " +
      should_delete_expr +
      " FROM events AS e LEFT JOIN state_events USING (event_id)"
      " WHERE (NOT outlier OR (" +
      should_delete_expr +
      ")) AND e.room_id = ? AND topological_ordering < ?";
  txn.execute(insert_sql, should_delete_params);

  // Индексы создаём после наполнения временной таблицы — это значительно быстрее.
  txn.execute(
      "CREATE INDEX events_to_purge_should_delete"
      " ON events_to_purge(should_delete)");
  txn.execute("CREATE INDEX events_to_purge_id ON events_to_purge(event_id)");

  txn.execute("SELECT event_id, should_delete FROM events_to_purge");
  const auto raw_event_rows = txn.fetchall();

  std::vector<std::pair<std::string, bool>> event_rows;
  event_rows.reserve(raw_event_rows.size());
  std::size_t deletable_count = 0;
  for (const auto& row : raw_event_rows) {
    if (row.size() < 2) {
      continue;
    }
    const std::string ev_id = sql_as_str(row[0]);
    const bool should_delete = sql_as_bool(row[1]);
    if (should_delete) {
      ++deletable_count;
    }
    event_rows.emplace_back(ev_id, should_delete);
  }

  if (event_rows.empty()) {
    purge_logger().info("[purge] no events found to purge");
    // Удаляем временную таблицу в самом конце (на SQLite DROP TABLE фиксирует транзакцию).
    txn.execute("DROP TABLE events_to_purge");
    return {};
  }

  purge_logger().info(
      "[purge] found " + std::to_string(event_rows.size()) +
      " events before cutoff, of which " + std::to_string(deletable_count) +
      " can be deleted");

  purge_logger().info("[purge] Finding new backward extremities");

  // Новые backward extremities — очищаемые события, на которые ссылаются
  // оставшиеся (не очищаемые) события через event_edges.
  txn.execute(
      "SELECT DISTINCT e.event_id FROM events_to_purge AS e"
      " INNER JOIN event_edges AS ed ON e.event_id = ed.prev_event_id"
      " LEFT JOIN events_to_purge AS ep2 ON ed.event_id = ep2.event_id"
      " WHERE ep2.event_id IS NULL");
  const auto new_backwards_rows = txn.fetchall();

  std::vector<std::string> new_backwards_extrems;
  new_backwards_extrems.reserve(new_backwards_rows.size());
  for (const auto& row : new_backwards_rows) {
    if (!row.empty()) {
      new_backwards_extrems.push_back(sql_as_str(row[0]));
    }
  }

  purge_logger().info("[purge] replacing backward extremities: " +
                      format_string_list_repr(new_backwards_extrems));

  txn.execute("DELETE FROM event_backward_extremities WHERE room_id = ?",
              {SqlValue(room_id)});

  if (!new_backwards_extrems.empty()) {
    std::vector<SqlParams> batch_params;
    batch_params.reserve(new_backwards_extrems.size());
    for (const auto& ev_id : new_backwards_extrems) {
      batch_params.push_back({SqlValue(room_id), SqlValue(ev_id)});
    }
    txn.execute_batch(
        "INSERT INTO event_backward_extremities (room_id, event_id) VALUES (?, ?)",
        batch_params);
  }

  purge_logger().info(
      "[purge] finding state groups referenced by deleted events");

  txn.execute(
      "SELECT DISTINCT state_group FROM events_to_purge "
      "INNER JOIN event_to_state_groups USING (event_id)");
  std::set<std::int64_t> referenced_state_groups;
  for (const auto& row : txn.fetchall()) {
    if (!row.empty() && !sql_is_null(row[0])) {
      referenced_state_groups.insert(sql_as_int(row[0]));
    }
  }

  purge_logger().info("[purge] found " +
                      std::to_string(referenced_state_groups.size()) +
                      " referenced state groups");

  purge_logger().info("[purge] removing events from event_to_state_groups");
  txn.execute(
      "DELETE FROM event_to_state_groups "
      "WHERE event_id IN (SELECT event_id from events_to_purge)");

  // Удаляем все подлежащие удалению (не-state и, при !delete_local_events, удалённые) события.
  for (const std::string_view table : PURGE_HISTORY_EVENT_ID_TABLES) {
    purge_logger().info("[purge] removing events from " + std::string(table));
    const std::string del_sql =
        "DELETE FROM " + std::string(table) +
        " WHERE event_id IN ("
        "    SELECT event_id FROM events_to_purge WHERE should_delete"
        ")";
    txn.execute(del_sql);
  }

  // Корректируем агрегированные счётчики уведомлений `event_push_summary` для
  // удаляемых строк `event_push_actions`, которые уже были ротированы в сводку
  // (stream_ordering <= event_push_summary_stream_ordering и после квитанции
  // last_receipt_stream_ordering), чтобы не завышать число уведомлений.
  purge_logger().info("[purge] adjusting event_push_summary for deleted events");
  txn.execute(
      R"SQL(
      SELECT epa.user_id, epa.thread_id,
          COUNT(CASE WHEN epa.notif = 1 THEN 1 END),
          COUNT(CASE WHEN epa.unread = 1 THEN 1 END)
      FROM event_push_actions AS epa
      INNER JOIN event_push_summary AS eps USING (user_id, room_id, thread_id)
      WHERE epa.room_id = ?
          AND epa.event_id IN (
              SELECT event_id FROM events_to_purge WHERE should_delete
          )
          AND epa.stream_ordering <= (
              SELECT stream_ordering FROM event_push_summary_stream_ordering
          )
          AND (
              eps.last_receipt_stream_ordering IS NULL
              OR epa.stream_ordering > eps.last_receipt_stream_ordering
          )
      GROUP BY epa.user_id, epa.thread_id
      )SQL",
      {SqlValue(room_id)});
  const auto summary_rows = txn.fetchall();

  if (!summary_rows.empty()) {
    // `unread_count` может быть NULL, поэтому оборачиваем в COALESCE;
    // зажимаем оба счётчика снизу нулём через GREATEST (PostgreSQL) / MAX (SQLite).
    const std::string greatest_func =
        database_engine_->is_postgres() ? "GREATEST" : "MAX";
    const std::string update_summary_sql =
        "UPDATE event_push_summary "
        "SET notif_count = " +
        greatest_func +
        "(notif_count - ?, 0), "
        "    unread_count = " +
        greatest_func +
        "(COALESCE(unread_count, 0) - ?, 0) "
        "WHERE room_id = ? AND user_id = ? AND thread_id = ?";

    std::vector<SqlParams> summary_batch;
    summary_batch.reserve(summary_rows.size());
    for (const auto& row : summary_rows) {
      if (row.size() < 4) {
        continue;
      }
      const std::string user_id = sql_as_str(row[0]);
      const std::string thread_id = sql_as_str(row[1]);
      const std::int64_t notif_count = sql_as_int(row[2]);
      const std::int64_t unread_count = sql_as_int(row[3]);
      summary_batch.push_back({SqlValue(notif_count),
                               SqlValue(unread_count),
                               SqlValue(room_id),
                               SqlValue(user_id),
                               SqlValue(thread_id)});
    }
    if (!summary_batch.empty()) {
      txn.execute_batch(update_summary_sql, summary_batch);
    }
  }

  // `event_push_actions` индексирована по `(room_id, event_id)`, а не по `event_id`.
  purge_logger().info("[purge] removing events from event_push_actions");
  txn.execute(
      "DELETE FROM event_push_actions WHERE room_id = ? AND event_id IN ("
      "    SELECT event_id FROM events_to_purge WHERE should_delete"
      ")",
      {SqlValue(room_id)});

  // Помечаем оставшиеся state-события и (при !delete_local_events) локальные события как outlier.
  purge_logger().info("[purge] marking remaining events as outliers");
  txn.execute(
      "UPDATE events SET outlier = TRUE"
      " WHERE event_id IN ("
      "   SELECT event_id FROM events_to_purge "
      "   WHERE NOT should_delete"
      ")");

  // Обновляем `room_depth` в самом конце транзакции, чтобы не удерживать
  // эксклюзивную блокировку на `room_depth` и не мешать сохранению новых событий.
  txn.execute(
      R"SQL(
      SELECT COALESCE(MIN(depth), 0)
      FROM event_backward_extremities AS eb
      INNER JOIN event_edges AS eg ON eg.prev_event_id = eb.event_id
      INNER JOIN events AS e ON e.event_id = eg.event_id
      WHERE eb.room_id = ?
      )SQL",
      {SqlValue(room_id)});
  const auto min_depth_row = txn.fetchone();
  const std::int64_t min_depth =
      (min_depth_row.has_value() && !min_depth_row->empty())
          ? sql_as_int((*min_depth_row)[0], 0)
          : 0;

  purge_logger().info("[purge] updating room_depth to " +
                      std::to_string(min_depth));
  txn.execute("UPDATE room_depth SET min_depth = ? WHERE room_id = ?",
              {SqlValue(min_depth), SqlValue(room_id)});

  // Удаляем временную таблицу последним SQL-оператором транзакции (на SQLite
  // DROP TABLE коммитит текущую транзакцию).
  txn.execute("DROP TABLE events_to_purge");

  std::vector<CacheKey> state_group_keys;
  state_group_keys.reserve(event_rows.size());
  std::vector<CacheKey> have_seen_keys;
  have_seen_keys.reserve(deletable_count);

  for (const auto& [event_id, should_delete] : event_rows) {
    state_group_keys.push_back(CacheKey{SqlValue(event_id)});
    if (should_delete) {
      have_seen_keys.push_back(CacheKey{SqlValue(room_id), SqlValue(event_id)});
      invalidate_event_cache_after_purge_txn(txn, event_id);
    }
  }

  invalidate_cache_and_stream_bulk_txn(
      txn, "_get_state_group_for_event", state_group_keys);
  invalidate_cache_and_stream_bulk_txn(txn, "have_seen_event", have_seen_keys);

  purge_logger().info("[purge] done");

  invalidate_caches_for_room_events_and_stream(txn, room_id);

  return referenced_state_groups;
}

void PurgeEventsStore::purge_room(const std::string& room_id) {
  // Сначала выполняем удаление комнаты под уровнем изоляции READ_COMMITTED,
  // чтобы конкурентно вставляемые строки не вызывали ошибку сериализации;
  // затем повторяем удаление со стандартной изоляцией для очистки «хвостов».
  purge_logger().info("[purge] Starting initial main purge of [1/2]");
  db_pool_->run_interaction(
      "purge_room",
      [this, &room_id](LoggingTransaction& txn) {
        _purge_room_txn(txn, room_id);
      },
      /*db_autocommit=*/false,
      IsolationLevel::READ_COMMITTED);

  purge_logger().info("[purge] Starting secondary main purge of [2/2]");
  db_pool_->run_interaction(
      "purge_room",
      [this, &room_id](LoggingTransaction& txn) {
        _purge_room_txn(txn, room_id);
      });

  purge_logger().info("[purge] Done with main purge");
}

void PurgeEventsStore::_purge_room_txn(LoggingTransaction& txn,
                                       const std::string& room_id) {
  // Блокируем строку комнаты в PostgreSQL, чтобы исключить гонку с сохранением событий.
  if (database_engine_->is_postgres()) {
    txn.execute("SELECT room_version FROM rooms WHERE room_id = ? FOR UPDATE",
                {SqlValue(room_id)});
    // Отключаем statement_timeout на время очистки комнаты.
    txn.execute("SET LOCAL statement_timeout = 0");
  }

  // Находим все цепочки авторизации (auth chains), на которые ссылаются события комнаты.
  txn.execute(
      R"SQL(
      SELECT chain_id, sequence_number FROM events
      LEFT JOIN event_auth_chains USING (event_id)
      WHERE room_id = ?
      )SQL",
      {SqlValue(room_id)});
  const auto chain_rows = txn.fetchall();

  purge_logger().info("[purge] removing from event_auth_chain_links");
  if (!chain_rows.empty()) {
    std::vector<SqlParams> link_params;
    link_params.reserve(chain_rows.size());
    for (const auto& row : chain_rows) {
      if (row.size() >= 2) {
        link_params.push_back({row[0], row[1]});
      }
    }
    if (!link_params.empty()) {
      txn.executemany(
          "DELETE FROM event_auth_chain_links WHERE "
          "origin_chain_id = ? AND origin_sequence_number = ?",
          link_params);
    }
  }

  // Удаляем строки из таблиц, индексированных по `event_id`, но не по `room_id`.
  for (const std::string_view table : PURGE_ROOM_TABLES_WITH_EVENT_ID_INDEX) {
    purge_logger().info("[purge] removing from " + std::string(table));
    const std::string sql =
        "DELETE FROM " + std::string(table) +
        " WHERE event_id IN ("
        "  SELECT event_id FROM events WHERE room_id=?"
        ")";
    txn.execute(sql, {SqlValue(room_id)});
  }

  // Удаляем строки из таблиц со столбцом `room_id` в порядке соблюдения внешних ключей.
  for (const std::string_view table : PURGE_ROOM_TABLES_WITH_ROOM_ID_COLUMN) {
    purge_logger().info("[purge] removing from " + std::string(table));
    const std::string sql =
        "DELETE FROM " + std::string(table) + " WHERE room_id=?";
    txn.execute(sql, {SqlValue(room_id)});
  }

  // Таблицы `blocked_rooms`, `user_directory`, `event_reports`,
  // `current_state_delta_stream`, `ex_outlier_stream`, `room_tags_revisions`
  // намеренно не очищаются (полностью соответствует upstream purge_events.py).
  invalidate_caches_for_room_and_stream(txn, room_id);
}

// ============================================================================
// Часть 2: CensorEventsStore (synapse/storage/databases/main/censor_events.py)
// ============================================================================

CensorEventsStore::CensorEventsStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    EventsWorkerStore* events_worker,
    CensorEventsHooks hooks,
    util::NotifyReplicationCallback notify_replication,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database, db_conn, clock, config, cache_invalidation_stream),
      CacheInvalidationWorkerStore(std::move(database),
                                   db_conn,
                                   clock,
                                   config,
                                   updates,
                                   std::move(notify_replication),
                                   std::move(cache_invalidation_stream)),
      censor_updates_(updates),
      censor_events_worker_(events_worker),
      censor_hooks_(std::move(hooks)),
      censor_alive_flag_(std::make_shared<std::atomic<bool>>(true)) {
  init_censor_events_store();
}

CensorEventsStore::CensorEventsStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    EventsWorkerStore* events_worker,
    CensorEventsHooks hooks,
    util::NotifyReplicationCallback notify_replication,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : CensorEventsStore(std::move(database),
                        nullptr,
                        clock,
                        config,
                        updates,
                        events_worker,
                        std::move(hooks),
                        std::move(notify_replication),
                        std::move(cache_invalidation_stream)) {}

CensorEventsStore::~CensorEventsStore() {
  shutdown();
}

void CensorEventsStore::shutdown() {
  if (censor_alive_flag_) {
    censor_alive_flag_->store(false, std::memory_order_release);
  }
  std::shared_ptr<pcp::util::LoopingCall> loop;
  {
    std::lock_guard<std::mutex> lock(censor_loop_mutex_);
    loop = std::move(censor_redactions_loop_);
  }
  if (loop && loop->running()) {
    loop->stop();
  }
}

void CensorEventsStore::init_censor_events_store() {
  if (clock_ == nullptr || config_ == nullptr) {
    return;
  }

  if (config_->worker.run_background_tasks &&
      config_->server.redaction_retention_period.has_value()) {
    auto alive = censor_alive_flag_;
    auto loop = clock_->looping_call(
        [this, alive]() {
          if (!alive->load(std::memory_order_acquire)) {
            return;
          }
          _censor_redactions();
        },
        CENSOR_REDACTIONS_INTERVAL.as_secs());

    std::lock_guard<std::mutex> lock(censor_loop_mutex_);
    censor_redactions_loop_ = std::move(loop);
  }
}

bool CensorEventsStore::has_completed_censor_index_update() {
  if (censor_updates_ != nullptr) {
    return censor_updates_->has_completed_background_update(
        REDACTIONS_HAVE_CENSORED_TS_IDX_UPDATE);
  }

  // Резервная проверка напрямую по таблице `background_updates`, если
  // BackgroundUpdater не был передан в конструктор.
  const auto row = db_pool_->simple_select_one_onecol(
      "background_updates",
      {{"update_name",
        SqlValue(std::string(REDACTIONS_HAVE_CENSORED_TS_IDX_UPDATE))}},
      "update_name",
      /*allow_none=*/true,
      "has_completed_redactions_have_censored_ts_idx");
  return !row.has_value();
}

pcp::events::EventPtr CensorEventsStore::fetch_event_for_censor(
    const std::string& event_id,
    bool allow_rejected,
    bool allow_none) {
  if (censor_hooks_.get_event) {
    return censor_hooks_.get_event(event_id, allow_rejected, allow_none);
  }
  if (censor_events_worker_ != nullptr) {
    return censor_events_worker_->get_event(
        event_id,
        EventRedactBehaviour::redact,
        /*get_prev_content=*/false,
        allow_rejected,
        allow_none);
  }

  // Автономный SQL-резерв (при отсутствии подключённого EventsWorkerStore):
  // загружаем событие из `event_json`, `events`, `rooms`, `rejections` и `redactions`.
  return db_pool_->run_interaction(
      "censor_fetch_event_fallback",
      [&event_id, allow_rejected, allow_none](
          LoggingTransaction& txn) -> pcp::events::EventPtr {
        txn.execute(
            R"SQL(
            SELECT ej.json, ej.internal_metadata, r.room_version, rej.reason,
                   EXISTS(
                       SELECT 1 FROM redactions AS red
                       WHERE red.redacts = ej.event_id
                   ) AS has_redaction
            FROM event_json AS ej
            LEFT JOIN events AS e ON ej.event_id = e.event_id
            LEFT JOIN rooms AS r ON ej.room_id = r.room_id
            LEFT JOIN rejections AS rej ON ej.event_id = rej.event_id
            WHERE ej.event_id = ?
            )SQL",
            {SqlValue(event_id)});
        const auto row = txn.fetchone();
        if (!row.has_value() || row->size() < 5) {
          if (allow_none) {
            return nullptr;
          }
          throw pcp::api::NotFoundError("Could not find event " + event_id);
        }

        const std::optional<std::string> rejected_reason =
            sql_as_opt_str((*row)[3]);
        if (!allow_rejected && rejected_reason.has_value()) {
          if (allow_none) {
            return nullptr;
          }
          throw pcp::api::NotFoundError("Could not find event " + event_id);
        }

        const std::string raw_json = sql_as_str((*row)[0]);
        const std::string raw_internal_meta = sql_as_str((*row)[1], "{}");
        const std::string room_version_id = sql_as_str((*row)[2], "1");
        const bool has_redaction = sql_as_bool((*row)[4], false);

        const pcp::api::RoomVersion room_version =
            pcp::api::known_room_versions().get_or(room_version_id,
                                                   pcp::api::RoomVersions::V1);

        pcp::events::EventInternalMetadata internal_meta;
        if (!raw_internal_meta.empty()) {
          const pcp::Json meta_json = pcp::util::decode_json(raw_internal_meta);
          if (meta_json.is_object()) {
            internal_meta =
                pcp::events::EventInternalMetadata::from_dict(meta_json);
          }
        }
        if (rejected_reason.has_value()) {
          internal_meta.set_rejected_reason(rejected_reason);
        }

        auto ev = pcp::events::make_event_from_json(
            raw_json, room_version, std::move(internal_meta), rejected_reason);
        if (has_redaction || ev->internal_metadata().is_redacted()) {
          ev = pcp::events::redact_event(*ev);
        }
        return ev;
      });
}

void CensorEventsStore::invalidate_event_cache_after_censor_txn(
    LoggingTransaction& txn,
    const std::string& event_id) {
  if (censor_hooks_.invalidate_get_event_cache_after_txn) {
    censor_hooks_.invalidate_get_event_cache_after_txn(txn, event_id);
    return;
  }
  if (censor_events_worker_ != nullptr) {
    censor_events_worker_->invalidate_get_event_cache_after_txn(txn, event_id);
    return;
  }
  txn.call_after([this, event_id]() {
    invalidate_local_get_event_cache(event_id);
    attempt_to_invalidate_cache("_get_event_cache",
                                CacheKey{SqlValue(event_id)});
  });
}

void CensorEventsStore::_censor_redactions() {
  pcp::metrics::run_as_background_process(
      "_censor_redactions",
      server_name_,
      [this]() {
        if (config_ == nullptr ||
            !config_->server.redaction_retention_period.has_value()) {
          return;
        }

        // Не запускаем фоновое цензурирование, пока не создан нужный индекс.
        if (!has_completed_censor_index_update()) {
          return;
        }

        const std::int64_t before_ts =
            clock_->time_msec() - *config_->server.redaction_retention_period;

        // Выбираем до 100 ещё не цензурированных редакций с received_ts <= before_ts.
        constexpr std::string_view kSql = R"SQL(
            SELECT redactions.event_id, redacts FROM redactions
            LEFT JOIN events AS original_event ON (
                redacts = original_event.event_id
            )
            WHERE NOT have_censored
            AND redactions.received_ts <= ?
            ORDER BY redactions.received_ts ASC
            LIMIT ?
        )SQL";

        const auto rows = db_pool_->execute(
            "_censor_redactions_fetch",
            kSql,
            {SqlValue(before_ts), SqlValue(CENSOR_REDACTIONS_BATCH_LIMIT)});

        struct CensorUpdate {
          std::string redaction_id;
          std::string event_id;
          std::optional<std::string> pruned_json;
        };

        std::vector<CensorUpdate> updates;
        updates.reserve(rows.size());

        for (const auto& row : rows) {
          if (row.size() < 2) {
            continue;
          }
          const std::string redaction_id = sql_as_str(row[0]);
          const std::string event_id = sql_as_str(row[1]);

          const auto redaction_event = fetch_event_for_censor(
              redaction_id, /*allow_rejected=*/false, /*allow_none=*/true);
          const auto original_event = fetch_event_for_censor(
              event_id, /*allow_rejected=*/true, /*allow_none=*/true);

          // Если get_event вернул nullptr или событие не помечено как redacted,
          // значит редакция не была разрешена; тем не менее помечаем её как проверенную.
          std::optional<std::string> pruned_json;
          if (redaction_event && original_event &&
              original_event->internal_metadata().is_redacted()) {
            const auto redacted = pcp::events::redact_event(*original_event);
            pruned_json = pcp::util::encode_json(redacted->get_pdu_json());
          }

          updates.push_back(CensorUpdate{
              redaction_id, event_id, std::move(pruned_json)});
        }

        db_pool_->run_interaction(
            "_update_censor_txn",
            [this, &updates](LoggingTransaction& txn) {
              for (const auto& upd : updates) {
                if (upd.pruned_json.has_value() && !upd.pruned_json->empty()) {
                  _censor_event_txn(txn, upd.event_id, *upd.pruned_json);
                }

                txn.simple_update_one_txn(
                    "redactions",
                    {{"event_id", SqlValue(upd.redaction_id)}},
                    {{"have_censored", SqlValue(true)}});
              }
            });
      });
}

void CensorEventsStore::_censor_event_txn(LoggingTransaction& txn,
                                          const std::string& event_id,
                                          const std::string& pruned_json) {
  txn.simple_update_one_txn("event_json",
                            {{"event_id", SqlValue(event_id)}},
                            {{"json", SqlValue(pruned_json)}});
}

void CensorEventsStore::expire_event(const std::string& event_id) {
  const auto event = fetch_event_for_censor(
      event_id, /*allow_rejected=*/false, /*allow_none=*/true);

  db_pool_->run_interaction(
      "delete_expired_event",
      [this, &event_id, &event](LoggingTransaction& txn) {
        // Удаляем метку срока истечения события независимо от того, найдено ли оно.
        _delete_event_expiry_txn(txn, event_id);

        if (!event) {
          censor_logger().warning("Can't expire event " + event_id +
                                  " because we don't have it.");
          return;
        }

        // Редактируем событие (pruning) и сериализуем его PDU JSON.
        const auto redacted = pcp::events::redact_event(*event);
        const std::string pruned_json =
            pcp::util::encode_json(redacted->get_pdu_json());

        // Заменяем JSON события в таблице `event_json` отредактированной версией.
        _censor_event_txn(txn, event->event_id(), pruned_json);

        // Инвалидируем локальный кэш событий после фиксации транзакции и
        // рассылаем инвалидацию `_get_event_cache` по репликации другим воркерам.
        invalidate_event_cache_after_censor_txn(txn, event->event_id());
        send_invalidation_to_replication_txn(
            txn,
            "_get_event_cache",
            CacheKey{SqlValue(event->event_id())});
      });
}

void CensorEventsStore::_delete_event_expiry_txn(LoggingTransaction& txn,
                                                 const std::string& event_id) {
  txn.simple_delete_txn("event_expiry", {{"event_id", SqlValue(event_id)}});
}

// ============================================================================
// Часть 3: ExperimentalFeaturesStore
// (synapse/storage/databases/main/experimental_features.py)
// ============================================================================

std::string_view experimental_feature_to_string(
    ExperimentalFeature feature) noexcept {
  switch (feature) {
    case ExperimentalFeature::MSC3881:
      return "msc3881";
    case ExperimentalFeature::MSC3575:
      return "msc3575";
  }
  return "";
}

std::optional<ExperimentalFeature> experimental_feature_from_string(
    std::string_view value) noexcept {
  if (value == "msc3881") {
    return ExperimentalFeature::MSC3881;
  }
  if (value == "msc3575") {
    return ExperimentalFeature::MSC3575;
  }
  return std::nullopt;
}

bool is_experimental_feature_globally_enabled(
    ExperimentalFeature feature,
    const config::HomeServerConfig& config) noexcept {
  switch (feature) {
    case ExperimentalFeature::MSC3881:
      return config.experimental.msc3881_enabled;
    case ExperimentalFeature::MSC3575:
      return config.experimental.msc3575_enabled;
  }
  return false;
}

std::size_t ExperimentalFeaturesStore::UserFeatureKeyHash::operator()(
    const UserFeatureKey& key) const noexcept {
  const std::size_t h1 = std::hash<std::string>{}(key.user_id);
  const std::size_t h2 = std::hash<std::string>{}(key.feature);
  return h1 ^ (h2 + 0x9e3779b97f4a7c15ULL + (h1 << 6) + (h1 >> 2));
}

ExperimentalFeaturesStore::ExperimentalFeaturesStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    util::NotifyReplicationCallback notify_replication,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database, db_conn, clock, config, cache_invalidation_stream),
      CacheInvalidationWorkerStore(std::move(database),
                                   db_conn,
                                   clock,
                                   config,
                                   updates,
                                   std::move(notify_replication),
                                   std::move(cache_invalidation_stream)),
      list_enabled_features_cache_(
          pcp::util::caches::LruCacheOptions<std::string, std::set<std::string>>{
              .max_size = 10000,
              .clock = &clock,
              .server_name = server_name_,
              .cache_name = std::string("list_enabled_features"),
          }),
      is_feature_enabled_cache_(
          pcp::util::caches::LruCacheOptions<UserFeatureKey, bool>{
              .max_size = 10000,
              .clock = &clock,
              .server_name = server_name_,
              .cache_name = std::string("is_feature_enabled"),
          }) {
  register_experimental_features_caches();
}

ExperimentalFeaturesStore::ExperimentalFeaturesStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    util::NotifyReplicationCallback notify_replication,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : ExperimentalFeaturesStore(std::move(database),
                                nullptr,
                                clock,
                                config,
                                updates,
                                std::move(notify_replication),
                                std::move(cache_invalidation_stream)) {}

void ExperimentalFeaturesStore::register_experimental_features_caches() {
  register_cache(
      "list_enabled_features",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (key.empty()) {
                  list_enabled_features_cache_.invalidate_all();
                  return;
                }
                list_enabled_features_cache_.invalidate(sql_as_str(key[0]));
              },
          .invalidate_all =
              [this]() { list_enabled_features_cache_.invalidate_all(); },
      });

  register_cache(
      "is_feature_enabled",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (key.size() < 2) {
                  is_feature_enabled_cache_.invalidate_all();
                  return;
                }
                is_feature_enabled_cache_.invalidate(
                    UserFeatureKey{sql_as_str(key[0]), sql_as_str(key[1])});
              },
          .invalidate_all =
              [this]() { is_feature_enabled_cache_.invalidate_all(); },
      });
}

std::set<std::string> ExperimentalFeaturesStore::list_enabled_features(
    const std::string& user_id) {
  if (auto cached = list_enabled_features_cache_.get(user_id);
      cached.has_value()) {
    return *cached;
  }

  const auto rows = db_pool_->simple_select_list(
      "per_user_experimental_features",
      {{"user_id", SqlValue(user_id)}, {"enabled", SqlValue(true)}},
      {"feature"},
      "list_enabled_features");

  std::set<std::string> result;
  for (const auto& row : rows) {
    if (!row.empty()) {
      result.insert(sql_as_str(row[0]));
    }
  }

  list_enabled_features_cache_.set(user_id, result);
  return result;
}

void ExperimentalFeaturesStore::set_features_for_user(
    const std::string& user,
    const std::map<ExperimentalFeature, bool>& features) {
  std::map<std::string, bool> string_features;
  for (const auto& [feature, enabled] : features) {
    string_features.emplace(
        std::string(experimental_feature_to_string(feature)), enabled);
  }
  set_features_for_user(user, string_features);
}

void ExperimentalFeaturesStore::set_features_for_user(
    const std::string& user,
    const std::map<std::string, bool>& features) {
  db_pool_->run_interaction(
      "set_features_for_user",
      [this, &user, &features](LoggingTransaction& txn) {
        for (const auto& [feature, enabled] : features) {
          txn.simple_upsert_txn(
              "per_user_experimental_features",
              {{"feature", SqlValue(feature)}, {"user_id", SqlValue(user)}},
              {{"enabled", SqlValue(enabled)}},
              {{"user_id", SqlValue(user)}, {"feature", SqlValue(feature)}});

          invalidate_cache_and_stream_txn(
              txn,
              "is_feature_enabled",
              CacheKey{SqlValue(user), SqlValue(feature)});
        }

        invalidate_cache_and_stream_txn(
            txn, "list_enabled_features", CacheKey{SqlValue(user)});
      });
}

bool ExperimentalFeaturesStore::is_feature_enabled(
    const std::string& user_id,
    ExperimentalFeature feature) {
  const std::string feature_str(experimental_feature_to_string(feature));
  const UserFeatureKey cache_key{user_id, feature_str};

  if (auto cached = is_feature_enabled_cache_.get(cache_key);
      cached.has_value()) {
    return *cached;
  }

  if (config_ != nullptr &&
      is_experimental_feature_globally_enabled(feature, *config_)) {
    is_feature_enabled_cache_.set(cache_key, true);
    return true;
  }

  const auto res = db_pool_->simple_select_one_onecol(
      "per_user_experimental_features",
      {{"user_id", SqlValue(user_id)}, {"feature", SqlValue(feature_str)}},
      "enabled",
      /*allow_none=*/true,
      "get_feature_enabled");

  // NULL и false трактуются одинаково как отключённая функция.
  const bool db_enabled = res.has_value() && sql_as_bool(*res, false);
  is_feature_enabled_cache_.set(cache_key, db_enabled);
  return db_enabled;
}

bool ExperimentalFeaturesStore::is_feature_enabled(
    const std::string& user_id,
    const std::string& feature) {
  if (const auto parsed = experimental_feature_from_string(feature);
      parsed.has_value()) {
    return is_feature_enabled(user_id, *parsed);
  }

  const UserFeatureKey cache_key{user_id, feature};
  if (auto cached = is_feature_enabled_cache_.get(cache_key);
      cached.has_value()) {
    return *cached;
  }

  const auto res = db_pool_->simple_select_one_onecol(
      "per_user_experimental_features",
      {{"user_id", SqlValue(user_id)}, {"feature", SqlValue(feature)}},
      "enabled",
      /*allow_none=*/true,
      "get_feature_enabled");

  const bool db_enabled = res.has_value() && sql_as_bool(*res, false);
  is_feature_enabled_cache_.set(cache_key, db_enabled);
  return db_enabled;
}

// ============================================================================
// Часть 4: ServerAnnouncementsStore
// (synapse/storage/databases/main/server_announcements.py)
// ============================================================================

ServerAnnouncementsStore::ServerAnnouncementsStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    util::NotifyReplicationCallback notify_replication,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database, db_conn, clock, config, cache_invalidation_stream),
      CacheInvalidationWorkerStore(std::move(database),
                                   db_conn,
                                   clock,
                                   config,
                                   updates,
                                   std::move(notify_replication),
                                   std::move(cache_invalidation_stream)) {
  register_server_announcements_caches();
}

ServerAnnouncementsStore::ServerAnnouncementsStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    util::NotifyReplicationCallback notify_replication,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : ServerAnnouncementsStore(std::move(database),
                               nullptr,
                               clock,
                               config,
                               updates,
                               std::move(notify_replication),
                               std::move(cache_invalidation_stream)) {}

void ServerAnnouncementsStore::register_server_announcements_caches() {
  register_cache(
      "get_server_announcement_config_ids_by_room_id",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& /*key*/) {
                std::lock_guard<std::mutex> lock(config_ids_cache_mutex_);
                config_ids_by_room_id_cache_.reset();
              },
          .invalidate_all =
              [this]() {
                std::lock_guard<std::mutex> lock(config_ids_cache_mutex_);
                config_ids_by_room_id_cache_.reset();
              },
      });
}

std::optional<std::string>
ServerAnnouncementsStore::get_server_announcement_room(
    const std::string& config_id) {
  const auto val = db_pool_->simple_select_one_onecol(
      "server_announcement_rooms",
      {{"config_id", SqlValue(config_id)}},
      "room_id",
      /*allow_none=*/true,
      "get_server_announcement_room");
  if (!val.has_value()) {
    return std::nullopt;
  }
  return sql_as_opt_str(*val);
}

std::optional<std::string>
ServerAnnouncementsStore::get_server_announcement_id(
    const std::string& room_id) {
  const auto val = db_pool_->simple_select_one_onecol(
      "server_announcement_rooms",
      {{"room_id", SqlValue(room_id)}},
      "config_id",
      /*allow_none=*/true,
      "get_server_announcement_id");
  if (!val.has_value()) {
    return std::nullopt;
  }
  return sql_as_opt_str(*val);
}

std::map<std::string, std::string>
ServerAnnouncementsStore::get_server_announcement_config_ids_by_room_id() {
  {
    std::lock_guard<std::mutex> lock(config_ids_cache_mutex_);
    if (config_ids_by_room_id_cache_.has_value()) {
      return *config_ids_by_room_id_cache_;
    }
  }

  SqlParams config_ids;
  if (config_ != nullptr) {
    config_ids.reserve(config_->serverannouncements.rooms.size());
    for (const auto& room : config_->serverannouncements.rooms) {
      config_ids.emplace_back(room.config_id);
    }
  }

  const auto rows = db_pool_->simple_select_many_batch(
      "server_announcement_rooms",
      "config_id",
      config_ids,
      {"room_id", "config_id"},
      {},
      "get_server_announcement_config_ids_by_room_id");

  std::map<std::string, std::string> mapping;
  for (const auto& row : rows) {
    if (row.size() >= 2) {
      mapping.emplace(sql_as_str(row[0]), sql_as_str(row[1]));
    }
  }

  {
    std::lock_guard<std::mutex> lock(config_ids_cache_mutex_);
    config_ids_by_room_id_cache_ = mapping;
  }
  return mapping;
}

std::set<std::string>
ServerAnnouncementsStore::get_server_announcement_room_ids() {
  const auto mapping = get_server_announcement_config_ids_by_room_id();
  std::set<std::string> room_ids;
  for (const auto& [room_id, _] : mapping) {
    room_ids.insert(room_id);
  }
  return room_ids;
}

std::set<std::string>
ServerAnnouncementsStore::get_server_announcement_room_ids_for_user(
    const std::string& user_id) {
  std::set<std::string> excluded_config_ids;
  if (config_ != nullptr) {
    for (const auto& room : config_->serverannouncements.rooms) {
      if (std::find(room.excluded_user_ids.begin(),
                    room.excluded_user_ids.end(),
                    user_id) != room.excluded_user_ids.end()) {
        excluded_config_ids.insert(room.config_id);
      }
    }
  }

  const auto mapping = get_server_announcement_config_ids_by_room_id();
  std::set<std::string> result;
  for (const auto& [room_id, config_id] : mapping) {
    if (!excluded_config_ids.contains(config_id)) {
      result.insert(room_id);
    }
  }
  return result;
}

void ServerAnnouncementsStore::store_server_announcement_room(
    const std::string& config_id,
    const std::string& room_id) {
  db_pool_->run_interaction(
      "store_server_announcement_room",
      [this, &config_id, &room_id](LoggingTransaction& txn) {
        txn.simple_insert_txn(
            "server_announcement_rooms",
            {{"config_id", SqlValue(config_id)}, {"room_id", SqlValue(room_id)}});
        invalidate_cache_and_stream_txn(
            txn, "get_server_announcement_config_ids_by_room_id", CacheKey{});
      });
}

std::optional<ServerAnnouncementAvatar>
ServerAnnouncementsStore::get_server_announcement_avatar(
    const std::string& config_id) {
  const auto row = db_pool_->simple_select_one(
      "server_announcement_rooms",
      {{"config_id", SqlValue(config_id)}},
      {"avatar_path", "avatar_sha256", "avatar_mxc"},
      /*allow_none=*/true,
      "get_server_announcement_avatar");
  if (!row.has_value() || row->size() < 3) {
    return std::nullopt;
  }

  const auto path = sql_as_opt_str((*row)[0]);
  const auto sha256 = sql_as_opt_str((*row)[1]);
  const auto mxc = sql_as_opt_str((*row)[2]);
  if (!path.has_value() || !sha256.has_value() || !mxc.has_value()) {
    return std::nullopt;
  }

  return ServerAnnouncementAvatar{*path, *sha256, *mxc};
}

void ServerAnnouncementsStore::store_server_announcement_avatar(
    const std::string& config_id,
    const std::string& path,
    const std::string& sha256,
    const std::string& mxc) {
  db_pool_->simple_update_one(
      "server_announcement_rooms",
      {{"config_id", SqlValue(config_id)}},
      {{"avatar_path", SqlValue(path)},
       {"avatar_sha256", SqlValue(sha256)},
       {"avatar_mxc", SqlValue(mxc)}},
      "store_server_announcement_avatar");
}

}  // namespace pcp::storage::main
