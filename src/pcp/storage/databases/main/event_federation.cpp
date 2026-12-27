#include "pcp/storage/databases/main/event_federation.hpp"

#include "pcp/api/errors.hpp"
#include "pcp/events/internal_metadata.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/iterutils.hpp"
#include "pcp/util/stringutils.hpp"

#include <algorithm>
#include <chrono>
#include <queue>
#include <set>

namespace pcp::storage::main {

namespace {

std::shared_ptr<pcp::logging::Logger> fed_logger() {
  return pcp::logging::get_logger(
      "synapse.storage.databases.main.event_federation");
}

// Компаратор приоритетной очереди backfill:
// максимальная глубина, затем максимальный stream_ordering,
// затем лексикографически минимальный event_id (зеркало min-heap по (-depth, -stream_ordering, event_id)).
struct BackfillQueueOrder {
  bool operator()(const BackfillQueueNavigationItem& lhs,
                  const BackfillQueueNavigationItem& rhs) const noexcept {
    if (lhs.depth != rhs.depth) {
      return lhs.depth < rhs.depth;
    }
    if (lhs.stream_ordering != rhs.stream_ordering) {
      return lhs.stream_ordering < rhs.stream_ordering;
    }
    return lhs.event_id > rhs.event_id;
  }
};

// Определяет версию комнаты события по столбцам rooms.room_version и event_json.format_version
// (по аналогии с events_worker.py:1505-1565).
std::optional<pcp::api::RoomVersion> resolve_room_version_for_row(
    const std::optional<std::string>& room_version_id,
    std::optional<std::int64_t> format_version,
    const pcp::Json& event_dict,
    const std::string& event_id) {
  const std::int32_t effective_fmt =
      format_version.has_value()
          ? static_cast<std::int32_t>(*format_version)
          : pcp::api::EventFormatVersions::ROOM_V1_V2;

  if (!room_version_id.has_value() || room_version_id->empty()) {
    const std::string ev_type =
        (event_dict.is_object() && event_dict.contains("type") &&
         event_dict["type"].is_string())
            ? event_dict["type"].get<std::string>()
            : std::string();
    if (ev_type != pcp::api::EventTypes::Member) {
      fed_logger()->warningf(
          "Room for event %s is unknown (missing room_version)",
          event_id.c_str());
      return std::nullopt;
    }
    if (effective_fmt == pcp::api::EventFormatVersions::ROOM_V1_V2) {
      return pcp::api::RoomVersions::V1;
    }
    if (effective_fmt == pcp::api::EventFormatVersions::ROOM_V3) {
      return pcp::api::RoomVersions::V3;
    }
    return pcp::api::RoomVersions::V5;
  }

  auto rv = pcp::api::known_room_versions().get(*room_version_id);
  if (!rv.has_value()) {
    rv = pcp::api::RoomVersion::from_str(*room_version_id);
  }
  if (!rv.has_value()) {
    fed_logger()->warningf("Event %s has unknown room version %s",
                           event_id.c_str(),
                           room_version_id->c_str());
  }
  return rv;
}

}  // namespace

// ============================================================================
// Глобальные метрики Prometheus (без SIOF)
// ============================================================================

pcp::metrics::Gauge& oldest_pdu_in_federation_staging() {
  static pcp::metrics::Gauge gauge(
      "synapse_federation_server_oldest_inbound_pdu_in_staging",
      "The age in seconds since we received the oldest pdu in the federation "
      "staging area",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

pcp::metrics::Gauge& number_pdus_in_federation_queue() {
  static pcp::metrics::Gauge gauge(
      "synapse_federation_server_number_inbound_pdu_in_staging",
      "The total number of events in the inbound federation staging",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

pcp::metrics::Counter& pdus_pruned_from_federation_queue() {
  static pcp::metrics::Counter counter(
      "synapse_federation_server_number_inbound_pdu_pruned",
      "The number of events in the inbound federation staging that have been "
      "pruned due to the queue getting too long",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

// ============================================================================
// NoChainCoverIndex
// ============================================================================

NoChainCoverIndex::NoChainCoverIndex(const std::string& room_id)
    : std::runtime_error("Unexpectedly no chain cover for events in " +
                         room_id) {}

// ============================================================================
// Алгоритмы материализации chain cover (event_federation.py:2641-2778)
// ============================================================================

void materialize_auth_chains(
    std::int64_t origin_chain_id,
    std::int64_t origin_sequence_number,
    const ChainLinksMap& links,
    std::unordered_map<std::int64_t, std::int64_t>& materialized,
    bool backwards) {
  std::vector<std::pair<std::int64_t, std::int64_t>> stack;
  stack.emplace_back(origin_chain_id, origin_sequence_number);

  while (!stack.empty()) {
    const auto [c, s] = stack.back();
    stack.pop_back();

    const auto it = links.find(c);
    if (it == links.end()) {
      continue;
    }

    for (const auto& link : it->second) {
      if (backwards) {
        // Пропускаем ссылки, расположенные выше по цепочке.
        if (link.origin_sequence_number > s) {
          continue;
        }
        const auto mat_it = materialized.find(link.target_chain_id);
        const std::int64_t cur =
            (mat_it != materialized.end()) ? mat_it->second : 0;
        if (cur < link.target_sequence_number) {
          stack.emplace_back(link.target_chain_id, link.target_sequence_number);
          materialized[link.target_chain_id] = link.target_sequence_number;
        }
      } else {
        // Пропускаем ссылки, расположенные ниже по цепочке.
        if (link.origin_sequence_number < s) {
          continue;
        }
        const auto mat_it = materialized.find(link.target_chain_id);
        const std::int64_t cur = (mat_it != materialized.end())
                                     ? mat_it->second
                                     : MAX_CHAIN_LENGTH;
        if (cur > link.target_sequence_number) {
          stack.emplace_back(link.target_chain_id, link.target_sequence_number);
          materialized[link.target_chain_id] = link.target_sequence_number;
        }
      }
    }
  }
}

ChainLinksMap generate_forward_links(const ChainLinksMap& links) {
  ChainLinksMap new_links;
  for (const auto& [origin_chain_id, chain_links] : links) {
    for (const auto& link : chain_links) {
      new_links[link.target_chain_id].push_back(ChainLink{
          .origin_sequence_number = link.target_sequence_number,
          .target_chain_id = origin_chain_id,
          .target_sequence_number = link.origin_sequence_number,
      });
    }
  }
  return new_links;
}

void accumulate_forwards_reachable_events(
    std::unordered_map<std::int64_t, std::int64_t>& conflicted_forwards_reachable,
    const ChainLinksMap& back_links,
    const std::unordered_map<std::string, std::pair<std::int64_t, std::int64_t>>&
        conflicted_chain_positions) {
  const ChainLinksMap fwd_links = generate_forward_links(back_links);

  for (const auto& [_, pos] : conflicted_chain_positions) {
    const auto [conflicted_chain_id, conflicted_chain_seq] = pos;
    const auto it = conflicted_forwards_reachable.find(conflicted_chain_id);
    const std::int64_t cur =
        (it != conflicted_forwards_reachable.end()) ? it->second : MAX_CHAIN_LENGTH;
    conflicted_forwards_reachable[conflicted_chain_id] =
        std::min(conflicted_chain_seq, cur);

    materialize_auth_chains(conflicted_chain_id,
                            conflicted_chain_seq,
                            fwd_links,
                            conflicted_forwards_reachable,
                            /*backwards=*/false);
  }
}

// ============================================================================
// EventFederationWorkerStore — конструкторы, деструктор и инициализация
// ============================================================================

EventFederationWorkerStore::EventFederationWorkerStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    util::NotifyReplicationCallback notify_replication,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database,
                   db_conn,
                   clock,
                   config,
                   cache_invalidation_stream),
      CacheInvalidationWorkerStore(database,
                                   db_conn,
                                   clock,
                                   config,
                                   updates,
                                   notify_replication,
                                   cache_invalidation_stream),
      TransactionWorkerStore(std::move(database),
                             db_conn,
                             clock,
                             config,
                             updates,
                             std::move(notify_replication),
                             std::move(cache_invalidation_stream)),
      event_auth_cache_(
          /*max_size=*/500000,
          clock,
          server_name_,
          std::string("_event_auth_cache"),
          [](const std::vector<std::pair<std::string, std::int64_t>>& v) {
            return v.size();
          }),
      latest_event_ids_cache_("get_latest_event_ids_in_room",
                              clock,
                              server_name_,
                              /*max_entries=*/5000,
                              /*iterable=*/true),
      forward_extremities_at_stream_cache_(
          "_get_forward_extremeties_for_room",
          clock,
          server_name_,
          /*max_entries=*/5000),
      event_reference_hash_cache_("get_event_reference_hash",
                                  clock,
                                  server_name_,
                                  /*max_entries=*/10000),
      fed_alive_flag_(std::make_shared<std::atomic<bool>>(true)) {
  init_event_federation_store(config.worker.run_background_tasks, updates);
}

EventFederationWorkerStore::EventFederationWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::string instance_name,
    bool run_background_tasks,
    BackgroundUpdater* updates,
    util::NotifyReplicationCallback notify_replication,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database,
                   clock,
                   server_name,
                   cache_invalidation_stream),
      CacheInvalidationWorkerStore(database,
                                   clock,
                                   server_name,
                                   instance_name,
                                   run_background_tasks,
                                   updates,
                                   notify_replication,
                                   cache_invalidation_stream),
      TransactionWorkerStore(std::move(database),
                             clock,
                             std::move(server_name),
                             std::move(instance_name),
                             run_background_tasks,
                             updates,
                             std::move(notify_replication),
                             std::move(cache_invalidation_stream)),
      event_auth_cache_(
          /*max_size=*/500000,
          clock,
          server_name_,
          std::string("_event_auth_cache"),
          [](const std::vector<std::pair<std::string, std::int64_t>>& v) {
            return v.size();
          }),
      latest_event_ids_cache_("get_latest_event_ids_in_room",
                              clock,
                              server_name_,
                              /*max_entries=*/5000,
                              /*iterable=*/true),
      forward_extremities_at_stream_cache_(
          "_get_forward_extremeties_for_room",
          clock,
          server_name_,
          /*max_entries=*/5000),
      event_reference_hash_cache_("get_event_reference_hash",
                                  clock,
                                  server_name_,
                                  /*max_entries=*/10000),
      fed_alive_flag_(std::make_shared<std::atomic<bool>>(true)) {
  init_event_federation_store(run_background_tasks, updates);
}

EventFederationWorkerStore::~EventFederationWorkerStore() {
  if (fed_alive_flag_) {
    fed_alive_flag_->store(false, std::memory_order_release);
  }
  if (delete_extrem_cache_loop_) {
    delete_extrem_cache_loop_->stop();
  }
  if (staging_stats_loop_) {
    staging_stats_loop_->stop();
  }
}

void EventFederationWorkerStore::register_background_updates(
    BackgroundUpdater& updates) {
  if (database_engine_->is_postgres()) {
    updates.register_background_validate_constraint_and_delete_rows(
        "event_forward_extremities_event_id_foreign_key_constraint_update",
        "event_forward_extremities",
        "event_forward_extremities_event_id",
        std::make_shared<ForeignKeyConstraint>(
            "events",
            std::vector<std::pair<std::string, std::string>>{
                {"event_id", "event_id"}},
            /*deferred=*/true),
        {"event_id", "room_id"});
  }

  updates.register_background_index_update(
      "event_auth_chain_links_origin_index",
      "event_auth_chain_links_origin_index",
      "event_auth_chain_links",
      {"origin_chain_id", "origin_sequence_number"});
}

void EventFederationWorkerStore::init_event_federation_store(
    bool run_background_tasks,
    BackgroundUpdater* updates) {
  // Регистрируем локальные кэши для инвалидации по репликации.
  register_cache(
      "get_latest_event_ids_in_room",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty()) {
                  latest_event_ids_cache_.invalidate(sql_as_str(key[0]));
                } else {
                  latest_event_ids_cache_.invalidate_all();
                }
              },
          .invalidate_all =
              [this]() { latest_event_ids_cache_.invalidate_all(); },
      });

  register_cache(
      "_get_forward_extremeties_for_room",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (key.size() >= 2) {
                  forward_extremities_at_stream_cache_.invalidate(
                      {sql_as_str(key[0]), sql_as_int(key[1])});
                } else {
                  forward_extremities_at_stream_cache_.invalidate_all();
                }
              },
          .invalidate_all =
              [this]() { forward_extremities_at_stream_cache_.invalidate_all(); },
      });

  register_cache(
      "get_event_reference_hash",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty()) {
                  event_reference_hash_cache_.invalidate(sql_as_str(key[0]));
                } else {
                  event_reference_hash_cache_.invalidate_all();
                }
              },
          .invalidate_all =
              [this]() { event_reference_hash_cache_.invalidate_all(); },
      });

  if (updates != nullptr) {
    register_background_updates(*updates);
  }

  if (clock_ != nullptr) {
    auto alive = fed_alive_flag_;
    if (run_background_tasks) {
      delete_extrem_cache_loop_ = clock_->looping_call(
          [this, alive]() {
            if (!alive->load(std::memory_order_acquire)) {
              return;
            }
            this->delete_old_forward_extrem_cache();
          },
          std::chrono::hours(1));
    }

    staging_stats_loop_ = clock_->looping_call(
        [this, alive]() {
          if (!alive->load(std::memory_order_acquire)) {
            return;
          }
          this->get_stats_for_federation_staging();
        },
        std::chrono::seconds(30));
  }
}

// ============================================================================
// Цепочки авторизации (get_auth_chain / get_auth_chain_ids / difference)
// ============================================================================

std::vector<pcp::events::EventPtr> EventFederationWorkerStore::get_auth_chain(
    const std::string& room_id,
    const std::vector<std::string>& event_ids,
    bool include_given) {
  const auto chain_ids_set =
      get_auth_chain_ids(room_id, event_ids, include_given);
  std::vector<std::string> chain_ids(chain_ids_set.begin(), chain_ids_set.end());
  return get_events_as_list(chain_ids);
}

std::unordered_set<std::string> EventFederationWorkerStore::get_auth_chain_ids(
    const std::string& room_id,
    const std::vector<std::string>& event_ids,
    bool include_given) {
  auto span = pcp::logging::start_active_span("get_auth_chain_ids");
  pcp::logging::tag_args({
      {"room_id", room_id},
      {"include_given", include_given ? "true" : "false"},
  });

  const auto room = get_room(room_id);
  if (room.has_value() && room->has_auth_chain_index) {
    try {
      return db_pool_->run_interaction(
          "get_auth_chain_ids_chains",
          [&](LoggingTransaction& txn) {
            return get_auth_chain_ids_using_cover_index_txn(
                txn, room_id, event_ids, include_given);
          });
    } catch (const NoChainCoverIndex&) {
      if (!tests_allow_no_chain_cover_index) {
        throw;
      }
    }
  }

  return db_pool_->run_interaction(
      "get_auth_chain_ids",
      [&](LoggingTransaction& txn) {
        return get_auth_chain_ids_txn(txn, event_ids, include_given);
      });
}

std::unordered_set<std::string>
EventFederationWorkerStore::get_auth_chain_ids_using_cover_index_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const std::vector<std::string>& event_ids,
    bool include_given) {
  std::unordered_set<std::string> initial_events(event_ids.begin(),
                                                 event_ids.end());
  std::unordered_set<std::string> seen_events;
  std::unordered_map<std::int64_t, std::int64_t> event_chains;

  std::vector<std::string> initial_vec(initial_events.begin(),
                                       initial_events.end());
  for (const auto& batch : pcp::util::batch_iter(initial_vec, 1000)) {
    const auto [clause, args] =
        make_in_list_sql_clause(txn.database_engine(), "event_id", batch);
    const std::string sql =
        "SELECT event_id, chain_id, sequence_number "
        "FROM event_auth_chains WHERE " +
        clause;
    txn.execute(sql, args);

    for (const auto& row : txn.fetchall()) {
      if (row.size() < 3) {
        continue;
      }
      const std::string ev_id = sql_as_str(row[0]);
      const std::int64_t chain_id = sql_as_int(row[1]);
      const std::int64_t seq_no = sql_as_int(row[2]);
      seen_events.insert(ev_id);
      auto& max_seq = event_chains[chain_id];
      max_seq = std::max(seq_no, max_seq);
    }
  }

  // Проверяем, что для всех исходных событий найден chain_id.
  std::vector<std::string> missing;
  for (const auto& ev_id : initial_events) {
    if (!seen_events.contains(ev_id)) {
      missing.push_back(ev_id);
    }
  }
  if (!missing.empty()) {
    fed_logger()->errorf(
        "Unexpectedly found that events don't have chain IDs in room %s: %s",
        room_id.c_str(),
        pcp::util::shortstr(missing).c_str());
    throw NoChainCoverIndex(room_id);
  }

  std::unordered_set<std::int64_t> chain_ids_to_fetch;
  chain_ids_to_fetch.reserve(event_chains.size());
  for (const auto& [cid, _] : event_chains) {
    chain_ids_to_fetch.insert(cid);
  }

  std::unordered_map<std::int64_t, std::int64_t> chains;
  for_each_chain_links(
      txn,
      std::move(chain_ids_to_fetch),
      [&](const ChainLinksMap& links) {
        for (const auto& [chain_id, _] : links) {
          const auto ec_it = event_chains.find(chain_id);
          if (ec_it == event_chains.end()) {
            continue;
          }
          materialize_auth_chains(chain_id, ec_it->second, links, chains);
        }
      });

  // Добавляем исходные цепочки, исключая саму позицию исходного события (seq_no - 1).
  for (const auto& [chain_id, seq_no] : event_chains) {
    if (seq_no == 1) {
      continue;
    }
    auto& cur = chains[chain_id];
    cur = std::max(seq_no - 1, cur);
  }

  std::unordered_set<std::string> results;
  if (include_given) {
    results = std::move(initial_events);
  }

  if (chains.empty()) {
    return results;
  }

  if (database_engine_->is_postgres()) {
    constexpr std::string_view kSql = R"SQL(
        SELECT event_id
        FROM event_auth_chains AS c, (VALUES ?) AS l(chain_id, max_seq)
        WHERE
            c.chain_id = l.chain_id
            AND sequence_number <= max_seq
    )SQL";
    std::vector<SqlParams> values;
    values.reserve(chains.size());
    for (const auto& [chain_id, max_seq] : chains) {
      values.push_back({SqlValue(chain_id), SqlValue(max_seq)});
    }
    const auto rows = txn.execute_values(kSql, values);
    for (const auto& r : rows) {
      if (!r.empty()) {
        results.insert(sql_as_str(r[0]));
      }
    }
  } else {
    constexpr std::string_view kSql = R"SQL(
        SELECT event_id FROM event_auth_chains
        WHERE chain_id = ? AND sequence_number <= ?
    )SQL";
    for (const auto& [chain_id, max_no] : chains) {
      txn.execute(kSql, {SqlValue(chain_id), SqlValue(max_no)});
      for (const auto& r : txn.fetchall()) {
        if (!r.empty()) {
          results.insert(sql_as_str(r[0]));
        }
      }
    }
  }

  return results;
}

void EventFederationWorkerStore::for_each_chain_links(
    LoggingTransaction& txn,
    std::unordered_set<std::int64_t> chains_to_fetch,
    const std::function<void(const ChainLinksMap&)>& callback) {
  while (!chains_to_fetch.empty()) {
    std::vector<std::int64_t> batch;
    batch.reserve(std::min<std::size_t>(chains_to_fetch.size(), 1000));
    auto it = chains_to_fetch.begin();
    while (it != chains_to_fetch.end() && batch.size() < 1000) {
      batch.push_back(*it);
      it = chains_to_fetch.erase(it);
    }

    const auto [clause, args] = make_in_list_sql_clause(
        txn.database_engine(), "origin_chain_id", batch);
    const std::string sql =
        "WITH RECURSIVE links(chain_id) AS ("
        "    SELECT DISTINCT origin_chain_id "
        "    FROM event_auth_chain_links WHERE " +
        clause +
        "    UNION "
        "    SELECT target_chain_id "
        "    FROM event_auth_chain_links "
        "    INNER JOIN links ON (chain_id = origin_chain_id)"
        ") "
        "SELECT origin_chain_id, origin_sequence_number, "
        "       target_chain_id, target_sequence_number "
        "FROM links "
        "INNER JOIN event_auth_chain_links ON (chain_id = origin_chain_id)";

    txn.execute(sql, args);

    ChainLinksMap links;
    for (const auto& row : txn.fetchall()) {
      if (row.size() < 4) {
        continue;
      }
      const std::int64_t origin_chain_id = sql_as_int(row[0]);
      links[origin_chain_id].push_back(ChainLink{
          .origin_sequence_number = sql_as_int(row[1]),
          .target_chain_id = sql_as_int(row[2]),
          .target_sequence_number = sql_as_int(row[3]),
      });
    }

    for (const auto& [origin_chain_id, _] : links) {
      chains_to_fetch.erase(origin_chain_id);
    }

    callback(links);
  }
}

std::unordered_set<std::string>
EventFederationWorkerStore::get_auth_chain_ids_txn(
    LoggingTransaction& txn,
    const std::vector<std::string>& event_ids,
    bool include_given) {
  std::unordered_set<std::string> results;
  if (include_given) {
    results.insert(event_ids.begin(), event_ids.end());
  }

  constexpr std::string_view kBaseSql = R"SQL(
      SELECT a.event_id, auth_id, depth
      FROM event_auth AS a
      INNER JOIN events AS e ON (e.event_id = a.auth_id)
      WHERE
  )SQL";

  std::unordered_set<std::string> front(event_ids.begin(), event_ids.end());
  while (!front.empty()) {
    std::unordered_set<std::string> new_front;
    std::vector<std::string> front_vec(front.begin(), front.end());

    for (const auto& chunk : pcp::util::batch_iter(front_vec, 100)) {
      std::vector<std::string> to_fetch;
      to_fetch.reserve(chunk.size());
      for (const auto& ev_id : chunk) {
        const auto cached = event_auth_cache_.get(ev_id);
        if (!cached.has_value()) {
          to_fetch.push_back(ev_id);
        } else {
          for (const auto& [auth_id, _depth] : *cached) {
            new_front.insert(auth_id);
          }
        }
      }

      if (!to_fetch.empty()) {
        const auto [clause, args] = make_in_list_sql_clause(
            txn.database_engine(), "a.event_id", to_fetch);
        txn.execute(std::string(kBaseSql) + " " + clause, args);

        std::unordered_map<std::string,
                           std::vector<std::pair<std::string, std::int64_t>>>
            to_cache;
        for (const auto& row : txn.fetchall()) {
          if (row.size() < 3) {
            continue;
          }
          const std::string ev_id = sql_as_str(row[0]);
          const std::string auth_id = sql_as_str(row[1]);
          const std::int64_t auth_depth = sql_as_int(row[2]);
          to_cache[ev_id].emplace_back(auth_id, auth_depth);
          new_front.insert(auth_id);
        }

        for (auto& [ev_id, auth_events] : to_cache) {
          event_auth_cache_.set(ev_id, std::move(auth_events));
        }
      }
    }

    for (auto it = new_front.begin(); it != new_front.end();) {
      if (results.contains(*it)) {
        it = new_front.erase(it);
      } else {
        ++it;
      }
    }

    front = std::move(new_front);
    results.insert(front.begin(), front.end());
  }

  return results;
}

std::unordered_set<std::string>
EventFederationWorkerStore::get_auth_chain_difference(
    const std::string& room_id,
    const std::vector<std::unordered_set<std::string>>& state_sets) {
  auto state_diff = get_auth_chain_difference_extended(
      room_id, state_sets, std::nullopt, std::nullopt);
  return std::move(state_diff.auth_difference);
}

StateDifference EventFederationWorkerStore::get_auth_chain_difference_extended(
    const std::string& room_id,
    const std::vector<std::unordered_set<std::string>>& state_sets,
    const std::optional<std::unordered_set<std::string>>& conflicted_set,
    const std::optional<std::unordered_set<std::string>>&
        additional_backwards_reachable_conflicted_events) {
  if (state_sets.empty()) {
    return StateDifference{
        .auth_difference = {},
        .conflicted_subgraph =
            conflicted_set.has_value()
                ? std::make_optional<std::unordered_set<std::string>>()
                : std::nullopt,
    };
  }

  const auto room = get_room(room_id);
  if (room.has_value() && room->has_auth_chain_index) {
    try {
      return db_pool_->run_interaction(
          "get_auth_chain_difference_chains",
          [&](LoggingTransaction& txn) {
            return get_auth_chain_difference_using_cover_index_txn(
                txn,
                room_id,
                state_sets,
                conflicted_set,
                additional_backwards_reachable_conflicted_events);
          });
    } catch (const NoChainCoverIndex&) {
      if (!tests_allow_no_chain_cover_index) {
        throw;
      }
    }
  }

  // State Res v2.1 требует наличия chain cover индекса (event_federation.py:547-548).
  if (conflicted_set.has_value()) {
    throw NoChainCoverIndex(room_id);
  }

  auto auth_diff = db_pool_->run_interaction(
      "get_auth_chain_difference",
      [&](LoggingTransaction& txn) {
        return get_auth_chain_difference_txn(txn, state_sets);
      });
  return StateDifference{
      .auth_difference = std::move(auth_diff),
      .conflicted_subgraph = std::nullopt,
  };
}

StateDifference
EventFederationWorkerStore::get_auth_chain_difference_using_cover_index_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const std::vector<std::unordered_set<std::string>>& state_sets,
    const std::optional<std::unordered_set<std::string>>& conflicted_set,
    const std::optional<std::unordered_set<std::string>>&
        additional_backwards_reachable_conflicted_events) {
  const bool is_state_res_v21 = conflicted_set.has_value();
  if (state_sets.empty()) {
    return StateDifference{
        .auth_difference = {},
        .conflicted_subgraph =
            is_state_res_v21
                ? std::make_optional<std::unordered_set<std::string>>()
                : std::nullopt,
    };
  }

  // Рабочая копия state_sets, т.к. fixup может заменять неиндексированные события.
  std::vector<std::unordered_set<std::string>> working_state_sets = state_sets;

  std::unordered_set<std::string> initial_events;
  for (const auto& s : working_state_sets) {
    initial_events.insert(s.begin(), s.end());
  }

  if (is_state_res_v21) {
    for (const auto& cid : *conflicted_set) {
      if (!initial_events.contains(cid)) {
        throw std::invalid_argument(
            "conflicted_set must be a subset of state_sets");
      }
    }
    if (additional_backwards_reachable_conflicted_events.has_value()) {
      for (const auto& aid : *additional_backwards_reachable_conflicted_events) {
        if (!initial_events.contains(aid)) {
          throw std::invalid_argument(
              "additional_backwards_reachable_conflicted_events must be a "
              "subset of state_sets");
        }
      }
    }
  }

  std::unordered_map<std::string, std::pair<std::int64_t, std::int64_t>>
      chain_info;
  std::unordered_map<std::int64_t,
                     std::unordered_map<std::int64_t, std::string>>
      chain_to_event;
  std::unordered_set<std::int64_t> seen_chains;

  auto fetch_chain_info = [&](const std::vector<std::string>& events_to_fetch) {
    for (const auto& batch : pcp::util::batch_iter(events_to_fetch, 1000)) {
      const auto [clause, args] =
          make_in_list_sql_clause(txn.database_engine(), "event_id", batch);
      const std::string sql =
          "SELECT event_id, chain_id, sequence_number "
          "FROM event_auth_chains WHERE " +
          clause;
      txn.execute(sql, args);

      for (const auto& row : txn.fetchall()) {
        if (row.size() < 3) {
          continue;
        }
        const std::string ev_id = sql_as_str(row[0]);
        const std::int64_t chain_id = sql_as_int(row[1]);
        const std::int64_t seq_no = sql_as_int(row[2]);
        chain_info[ev_id] = {chain_id, seq_no};
        seen_chains.insert(chain_id);
        chain_to_event[chain_id][seq_no] = ev_id;
      }
    }
  };

  fetch_chain_info(
      std::vector<std::string>(initial_events.begin(), initial_events.end()));

  std::unordered_set<std::string> events_missing_chain_info;
  for (const auto& ev_id : initial_events) {
    if (!chain_info.contains(ev_id)) {
      events_missing_chain_info.insert(ev_id);
    }
  }

  std::unordered_set<std::string> auth_difference_result;
  if (!events_missing_chain_info.empty()) {
    std::unordered_set<std::string> indexed_events;
    indexed_events.reserve(chain_info.size());
    for (const auto& [ev_id, _] : chain_info) {
      indexed_events.insert(ev_id);
    }

    auth_difference_result = fixup_auth_chain_difference_sets(
        txn,
        room_id,
        working_state_sets,
        events_missing_chain_info,
        indexed_events);

    std::unordered_set<std::string> new_events_set;
    for (const auto& s : working_state_sets) {
      for (const auto& ev_id : s) {
        if (!initial_events.contains(ev_id)) {
          new_events_set.insert(ev_id);
        }
      }
    }
    if (!new_events_set.empty()) {
      fetch_chain_info(std::vector<std::string>(new_events_set.begin(),
                                                new_events_set.end()));
    }
  }

  // Структуры State Res v2.1 для вычисления конфликтного подграфа.
  std::unordered_map<std::string, std::pair<std::int64_t, std::int64_t>>
      conflicted_chain_positions;
  std::unordered_map<std::string, std::pair<std::int64_t, std::int64_t>>
      additional_backwards_reachable_positions;
  std::unordered_map<std::int64_t, std::int64_t> conflicted_backwards_reachable;
  std::unordered_map<std::int64_t, std::int64_t> conflicted_forwards_reachable;

  if (is_state_res_v21) {
    for (const auto& cid : *conflicted_set) {
      const auto it = chain_info.find(cid);
      if (it == chain_info.end()) {
        throw NoChainCoverIndex(room_id);
      }
      conflicted_chain_positions[cid] = it->second;
    }
    if (additional_backwards_reachable_conflicted_events.has_value()) {
      for (const auto& aid : *additional_backwards_reachable_conflicted_events) {
        const auto it = chain_info.find(aid);
        if (it == chain_info.end()) {
          throw NoChainCoverIndex(room_id);
        }
        additional_backwards_reachable_positions[aid] = it->second;
      }
    }
  }

  // Для каждого state_set строим карту chain_id -> max(sequence_number).
  std::vector<std::unordered_map<std::int64_t, std::int64_t>> set_to_chain;
  set_to_chain.reserve(working_state_sets.size());
  for (const auto& state_set : working_state_sets) {
    std::unordered_map<std::int64_t, std::int64_t> chains;
    for (const auto& state_id : state_set) {
      const auto it = chain_info.find(state_id);
      if (it == chain_info.end()) {
        throw NoChainCoverIndex(room_id);
      }
      const auto [chain_id, seq_no] = it->second;
      auto& cur = chains[chain_id];
      cur = std::max(seq_no, cur);
    }
    set_to_chain.push_back(std::move(chains));
  }

  for_each_chain_links(txn, seen_chains, [&](const ChainLinksMap& links) {
    for (auto& chains : set_to_chain) {
      for (const auto& [chain_id, _] : links) {
        const auto cit = chains.find(chain_id);
        if (cit == chains.end()) {
          continue;
        }
        materialize_auth_chains(chain_id, cit->second, links, chains);
      }
      for (const auto& [cid, _] : chains) {
        seen_chains.insert(cid);
      }
    }

    if (is_state_res_v21) {
      accumulate_forwards_reachable_events(
          conflicted_forwards_reachable, links, conflicted_chain_positions);

      for (const auto& [_, pos] : conflicted_chain_positions) {
        const auto [conflicted_chain_id, conflicted_chain_seq] = pos;
        if (!links.contains(conflicted_chain_id)) {
          continue;
        }
        auto& cur = conflicted_backwards_reachable[conflicted_chain_id];
        cur = std::max(conflicted_chain_seq, cur);
        materialize_auth_chains(conflicted_chain_id,
                                conflicted_chain_seq,
                                links,
                                conflicted_backwards_reachable,
                                /*backwards=*/true);
      }

      for (const auto& [_, pos] : additional_backwards_reachable_positions) {
        const auto [additional_chain_id, additional_chain_seq] = pos;
        if (!links.contains(additional_chain_id)) {
          continue;
        }
        auto& cur = conflicted_backwards_reachable[additional_chain_id];
        cur = std::max(additional_chain_seq, cur);
        materialize_auth_chains(additional_chain_id,
                                additional_chain_seq,
                                links,
                                conflicted_backwards_reachable,
                                /*backwards=*/true);
      }
    }
  });

  // Вычисляем интервалы (min_seq_no, max_seq_no] для auth chain difference.
  std::unordered_map<std::int64_t, std::pair<std::int64_t, std::int64_t>>
      auth_diff_chain_to_gap;
  for (const std::int64_t chain_id : seen_chains) {
    std::int64_t min_seq_no = std::numeric_limits<std::int64_t>::max();
    std::int64_t max_seq_no = 0;
    for (const auto& chains : set_to_chain) {
      const auto it = chains.find(chain_id);
      const std::int64_t val = (it != chains.end()) ? it->second : 0;
      min_seq_no = std::min(min_seq_no, val);
      max_seq_no = std::max(max_seq_no, val);
    }

    if (min_seq_no < max_seq_no) {
      const auto cte_it = chain_to_event.find(chain_id);
      for (std::int64_t seq_no = min_seq_no + 1; seq_no <= max_seq_no; ++seq_no) {
        if (cte_it != chain_to_event.end()) {
          const auto ev_it = cte_it->second.find(seq_no);
          if (ev_it != cte_it->second.end()) {
            auth_difference_result.insert(ev_it->second);
            continue;
          }
        }
        auth_diff_chain_to_gap[chain_id] = {min_seq_no, max_seq_no};
        break;
      }
    }
  }

  std::unordered_set<std::string> conflicted_subgraph_result;
  std::unordered_map<std::int64_t, std::pair<std::int64_t, std::int64_t>>
      conflicted_subgraph_chain_to_gap;

  if (is_state_res_v21) {
    for (const auto& [chain_id, backwards_seq_num] :
         conflicted_backwards_reachable) {
      const auto fwd_it = conflicted_forwards_reachable.find(chain_id);
      if (fwd_it == conflicted_forwards_reachable.end()) {
        continue;
      }
      const std::int64_t forwards_seq_num = fwd_it->second;
      if (forwards_seq_num > backwards_seq_num) {
        continue;
      }

      const auto cte_it = chain_to_event.find(chain_id);
      for (std::int64_t seq_no = forwards_seq_num; seq_no <= backwards_seq_num;
           ++seq_no) {
        if (cte_it != chain_to_event.end()) {
          const auto ev_it = cte_it->second.find(seq_no);
          if (ev_it != cte_it->second.end()) {
            conflicted_subgraph_result.insert(ev_it->second);
            continue;
          }
        }
        // fetch_event_ids_from_chains_txn использует строгое неравенство min_seq < sequence_number.
        conflicted_subgraph_chain_to_gap[chain_id] = {forwards_seq_num - 1,
                                                      backwards_seq_num};
        break;
      }
    }
  }

  if (!auth_diff_chain_to_gap.empty()) {
    auto fetched = fetch_event_ids_from_chains_txn(txn, auth_diff_chain_to_gap);
    auth_difference_result.insert(fetched.begin(), fetched.end());
  }
  if (!conflicted_subgraph_chain_to_gap.empty()) {
    auto fetched =
        fetch_event_ids_from_chains_txn(txn, conflicted_subgraph_chain_to_gap);
    conflicted_subgraph_result.insert(fetched.begin(), fetched.end());
  }

  return StateDifference{
      .auth_difference = std::move(auth_difference_result),
      .conflicted_subgraph =
          is_state_res_v21
              ? std::make_optional(std::move(conflicted_subgraph_result))
              : std::nullopt,
  };
}

std::unordered_set<std::string>
EventFederationWorkerStore::fetch_event_ids_from_chains_txn(
    LoggingTransaction& txn,
    const std::unordered_map<std::int64_t,
                             std::pair<std::int64_t, std::int64_t>>& chains) {
  std::unordered_set<std::string> result;
  if (chains.empty()) {
    return result;
  }

  if (database_engine_->is_postgres()) {
    constexpr std::string_view kSql = R"SQL(
        SELECT event_id
        FROM event_auth_chains AS c, (VALUES ?) AS l(chain_id, min_seq, max_seq)
        WHERE
            c.chain_id = l.chain_id
            AND min_seq < sequence_number AND sequence_number <= max_seq
    )SQL";
    std::vector<SqlParams> args;
    args.reserve(chains.size());
    for (const auto& [chain_id, range] : chains) {
      args.push_back(
          {SqlValue(chain_id), SqlValue(range.first), SqlValue(range.second)});
    }
    const auto rows = txn.execute_values(kSql, args);
    for (const auto& r : rows) {
      if (!r.empty()) {
        result.insert(sql_as_str(r[0]));
      }
    }
  } else {
    constexpr std::string_view kSql = R"SQL(
        SELECT event_id FROM event_auth_chains
        WHERE chain_id = ? AND ? < sequence_number AND sequence_number <= ?
    )SQL";
    for (const auto& [chain_id, range] : chains) {
      txn.execute(kSql,
                  {SqlValue(chain_id), SqlValue(range.first),
                   SqlValue(range.second)});
      for (const auto& r : txn.fetchall()) {
        if (!r.empty()) {
          result.insert(sql_as_str(r[0]));
        }
      }
    }
  }

  return result;
}

std::unordered_set<std::string>
EventFederationWorkerStore::fixup_auth_chain_difference_sets(
    LoggingTransaction& txn,
    const std::string& room_id,
    std::vector<std::unordered_set<std::string>>& state_sets,
    const std::unordered_set<std::string>& events_missing_chain_info,
    const std::unordered_set<std::string>& events_that_have_chain_index_in) {
  constexpr std::string_view kSql = R"SQL(
      SELECT tc.event_id, ea.auth_id, eac.chain_id IS NOT NULL
      FROM event_auth_chain_to_calculate AS tc
      LEFT JOIN event_auth AS ea USING (event_id)
      LEFT JOIN event_auth_chains AS eac ON (ea.auth_id = eac.event_id)
      WHERE tc.room_id = ?
  )SQL";
  txn.execute(kSql, {SqlValue(room_id)});

  std::unordered_map<std::string, std::unordered_set<std::string>>
      event_to_auth_ids;
  std::unordered_set<std::string> events_that_have_chain_index =
      events_that_have_chain_index_in;

  for (const auto& row : txn.fetchall()) {
    if (row.size() < 3) {
      continue;
    }
    const std::string ev_id = sql_as_str(row[0]);
    auto& auth_set = event_to_auth_ids[ev_id];
    const auto auth_id = sql_as_opt_str(row[1]);
    if (auth_id.has_value()) {
      auth_set.insert(*auth_id);
      if (sql_as_bool(row[2], false)) {
        events_that_have_chain_index.insert(*auth_id);
      }
    }
  }

  std::vector<std::string> still_missing;
  for (const auto& ev_id : events_missing_chain_info) {
    if (!event_to_auth_ids.contains(ev_id)) {
      still_missing.push_back(ev_id);
    }
  }
  if (!still_missing.empty()) {
    fed_logger()->errorf(
        "Unexpectedly found that events don't have chain IDs in room %s: %s",
        room_id.c_str(),
        pcp::util::shortstr(still_missing).c_str());
    throw NoChainCoverIndex(room_id);
  }

  std::unordered_map<std::string, std::unordered_set<std::string>>
      event_id_to_partial_auth_chain;
  for (const auto& [ev_id, auth_ids] : event_to_auth_ids) {
    bool present = false;
    for (const auto& s : state_sets) {
      if (s.contains(ev_id)) {
        present = true;
        break;
      }
    }
    if (!present) {
      continue;
    }

    std::vector<std::string> processing(auth_ids.begin(), auth_ids.end());
    std::unordered_set<std::string> to_add;
    while (!processing.empty()) {
      std::string auth_id = std::move(processing.back());
      processing.pop_back();
      if (!to_add.insert(auth_id).second) {
        continue;
      }
      const auto sub_it = event_to_auth_ids.find(auth_id);
      if (sub_it == event_to_auth_ids.end()) {
        continue;
      }
      for (const auto& sub_id : sub_it->second) {
        if (!to_add.contains(sub_id)) {
          processing.push_back(sub_id);
        }
      }
    }
    event_id_to_partial_auth_chain[ev_id] = std::move(to_add);
  }

  std::vector<std::unordered_set<std::string>> unindexed_state_sets;
  unindexed_state_sets.reserve(state_sets.size());

  for (auto& state_set : state_sets) {
    std::unordered_set<std::string> unindexed_state_set;
    for (const auto& [ev_id, auth_chain] : event_id_to_partial_auth_chain) {
      if (!state_set.contains(ev_id)) {
        continue;
      }
      unindexed_state_set.insert(ev_id);
      state_set.erase(ev_id);
      for (const auto& auth_id : auth_chain) {
        state_set.erase(auth_id);
      }
      for (const auto& auth_id : auth_chain) {
        if (events_that_have_chain_index.contains(auth_id)) {
          state_set.insert(auth_id);
        } else {
          unindexed_state_set.insert(auth_id);
        }
      }
    }
    unindexed_state_sets.push_back(std::move(unindexed_state_set));
  }

  if (unindexed_state_sets.empty()) {
    return {};
  }

  std::unordered_set<std::string> union_set;
  for (const auto& s : unindexed_state_sets) {
    union_set.insert(s.begin(), s.end());
  }

  std::unordered_set<std::string> result;
  for (const auto& ev_id : union_set) {
    bool in_all = true;
    for (const auto& s : unindexed_state_sets) {
      if (!s.contains(ev_id)) {
        in_all = false;
        break;
      }
    }
    if (!in_all) {
      result.insert(ev_id);
    }
  }
  return result;
}

std::unordered_set<std::string>
EventFederationWorkerStore::get_auth_chain_difference_txn(
    LoggingTransaction& txn,
    const std::vector<std::unordered_set<std::string>>& state_sets) {
  if (state_sets.empty()) {
    return {};
  }

  std::unordered_set<std::string> initial_events;
  for (const auto& s : state_sets) {
    initial_events.insert(s.begin(), s.end());
  }

  // Для каждого события — множество индексов state_sets, которые его НЕ достигают.
  std::unordered_map<std::string, std::unordered_set<std::size_t>>
      event_to_missing_sets;
  event_to_missing_sets.reserve(initial_events.size());
  for (const auto& ev_id : initial_events) {
    std::unordered_set<std::size_t> missing;
    for (std::size_t i = 0; i < state_sets.size(); ++i) {
      if (!state_sets[i].contains(ev_id)) {
        missing.insert(i);
      }
    }
    event_to_missing_sets.emplace(ev_id, std::move(missing));
  }

  std::vector<std::pair<std::int64_t, std::string>> search;
  std::vector<std::string> initial_vec(initial_events.begin(),
                                       initial_events.end());
  for (const auto& batch : pcp::util::batch_iter(initial_vec, 1000)) {
    const auto [clause, args] =
        make_in_list_sql_clause(txn.database_engine(), "event_id", batch);
    const std::string sql = "SELECT depth, event_id FROM events WHERE " + clause;
    txn.execute(sql, args);
    for (const auto& row : txn.fetchall()) {
      if (row.size() >= 2) {
        search.emplace_back(sql_as_int(row[0]), sql_as_str(row[1]));
      }
    }
  }
  std::sort(search.begin(), search.end());

  std::unordered_map<std::string, std::unordered_set<std::string>>
      event_to_auth_events;

  constexpr std::string_view kBaseSql = R"SQL(
      SELECT a.event_id, auth_id, depth
      FROM event_auth AS a
      INNER JOIN events AS e ON (e.event_id = a.auth_id)
      WHERE
  )SQL";

  auto intersect_in_place = [](std::unordered_set<std::size_t>& target,
                               const std::unordered_set<std::size_t>& keep) {
    for (auto it = target.begin(); it != target.end();) {
      if (!keep.contains(*it)) {
        it = target.erase(it);
      } else {
        ++it;
      }
    }
  };

  while (!search.empty()) {
    bool all_reachable = true;
    for (const auto& [_, eid] : search) {
      const auto it = event_to_missing_sets.find(eid);
      if (it != event_to_missing_sets.end() && !it->second.empty()) {
        all_reachable = false;
        break;
      }
    }
    if (all_reachable) {
      break;
    }

    const std::size_t chunk_size = std::min<std::size_t>(search.size(), 100);
    const std::size_t split = search.size() - chunk_size;
    std::vector<std::pair<std::int64_t, std::string>> chunk(
        std::make_move_iterator(search.begin() +
                                static_cast<std::ptrdiff_t>(split)),
        std::make_move_iterator(search.end()));
    search.erase(search.begin() + static_cast<std::ptrdiff_t>(split),
                 search.end());

    std::vector<std::tuple<std::string, std::string, std::int64_t>> found;
    std::vector<std::string> to_fetch;
    for (const auto& [_, ev_id] : chunk) {
      const auto cached = event_auth_cache_.get(ev_id);
      if (!cached.has_value()) {
        to_fetch.push_back(ev_id);
      } else {
        for (const auto& [auth_id, depth] : *cached) {
          found.emplace_back(ev_id, auth_id, depth);
        }
      }
    }

    if (!to_fetch.empty()) {
      const auto [clause, args] = make_in_list_sql_clause(
          txn.database_engine(), "a.event_id", to_fetch);
      txn.execute(std::string(kBaseSql) + " " + clause, args);

      std::unordered_map<std::string,
                         std::vector<std::pair<std::string, std::int64_t>>>
          to_cache;
      for (const auto& row : txn.fetchall()) {
        if (row.size() < 3) {
          continue;
        }
        const std::string ev_id = sql_as_str(row[0]);
        const std::string auth_id = sql_as_str(row[1]);
        const std::int64_t auth_depth = sql_as_int(row[2]);
        to_cache[ev_id].emplace_back(auth_id, auth_depth);
        found.emplace_back(ev_id, auth_id, auth_depth);
      }
      for (auto& [ev_id, auth_events] : to_cache) {
        event_auth_cache_.set(ev_id, std::move(auth_events));
      }
    }

    for (const auto& [ev_id, auth_event_id, auth_event_depth] : found) {
      event_to_auth_events[ev_id].insert(auth_event_id);

      const auto ev_missing_copy = event_to_missing_sets[ev_id];
      auto sets_it = event_to_missing_sets.find(auth_event_id);
      if (sets_it == event_to_missing_sets.end()) {
        search.emplace_back(auth_event_depth, auth_event_id);
        std::unordered_set<std::size_t> all_indices;
        all_indices.reserve(state_sets.size());
        for (std::size_t i = 0; i < state_sets.size(); ++i) {
          all_indices.insert(i);
        }
        sets_it =
            event_to_missing_sets.emplace(auth_event_id, std::move(all_indices))
                .first;
      } else {
        // Рекурсивно распространяем достижимость на уже посещённых предков.
        const auto anc_it = event_to_auth_events.find(auth_event_id);
        if (anc_it != event_to_auth_events.end()) {
          std::unordered_set<std::string> visited;
          std::unordered_set<std::string> a_ids = anc_it->second;
          while (!a_ids.empty()) {
            std::unordered_set<std::string> new_aids;
            for (const auto& a_id : a_ids) {
              if (!visited.insert(a_id).second) {
                continue;
              }
              auto a_missing = event_to_missing_sets.find(a_id);
              if (a_missing != event_to_missing_sets.end()) {
                intersect_in_place(a_missing->second, ev_missing_copy);
              }
              const auto b_it = event_to_auth_events.find(a_id);
              if (b_it != event_to_auth_events.end()) {
                for (const auto& b_id : b_it->second) {
                  if (!visited.contains(b_id)) {
                    new_aids.insert(b_id);
                  }
                }
              }
            }
            a_ids = std::move(new_aids);
          }
        }
      }

      intersect_in_place(sets_it->second, ev_missing_copy);
    }

    std::sort(search.begin(), search.end());
  }

  std::unordered_set<std::string> diff;
  for (const auto& [eid, missing] : event_to_missing_sets) {
    if (!missing.empty()) {
      diff.insert(eid);
    }
  }
  return diff;
}

// ============================================================================
// MSC4242 State DAG (event_federation.py:1198-1387)
// ============================================================================

std::unordered_map<std::string, pcp::events::EventPtr>
EventFederationWorkerStore::get_state_dag(
    const std::string& room_id,
    const std::unordered_set<std::string>& forward_extrems) {
  const auto event_ids = db_pool_->run_interaction(
      "_get_state_events_txn",
      [&room_id](LoggingTransaction& txn) {
        txn.execute(
            "SELECT event_id FROM msc4242_state_dag_edges WHERE room_id = ?",
            {SqlValue(room_id)});
        std::vector<std::string> ids;
        for (const auto& r : txn.fetchall()) {
          if (!r.empty()) {
            ids.push_back(sql_as_str(r[0]));
          }
        }
        return ids;
      });

  const auto event_map = get_events(event_ids);

  std::unordered_map<std::string, pcp::events::EventPtr> result;
  std::vector<std::string> next_ids(forward_extrems.begin(),
                                    forward_extrems.end());
  std::unordered_set<std::string> seen;

  while (!next_ids.empty()) {
    std::string event_id = std::move(next_ids.back());
    next_ids.pop_back();
    if (!seen.insert(event_id).second) {
      continue;
    }

    const auto it = event_map.find(event_id);
    if (it == event_map.end() || !it->second) {
      throw pcp::api::StoreError(
          500, "Missing state DAG event in database: " + event_id);
    }
    const auto& ev = it->second;
    if (!pcp::events::supports_msc4242_state_dag(*ev)) {
      throw std::logic_error(
          "get_state_dag encountered non-MSC4242 event: " + event_id);
    }

    result.emplace(event_id, ev);
    for (const auto& prev_state_event_id : ev->prev_state_events()) {
      next_ids.push_back(prev_state_event_id);
    }
  }

  if (result.empty()) {
    throw std::logic_error("get_state_dag produced empty state DAG for room " +
                           room_id);
  }

  const auto& first_event = result.begin()->second;
  if (first_event->room_version().msc4291_room_ids_as_hashes &&
      room_id.size() > 1) {
    const std::string create_event_id = "$" + room_id.substr(1);
    if (!result.contains(create_event_id)) {
      throw std::logic_error("State DAG for room " + room_id +
                             " is missing create event " + create_event_id);
    }
  }

  return result;
}

std::vector<pcp::events::EventPtr>
EventFederationWorkerStore::get_missing_events_state_dag(
    const std::string& room_id,
    const std::vector<std::string>& earliest_event_ids,
    const std::vector<std::string>& latest_event_ids,
    std::int64_t limit) {
  const auto ids = db_pool_->run_interaction(
      "get_missing_events_state_dag",
      [&](LoggingTransaction& txn) {
        return get_missing_events_state_dag_txn(
            txn, room_id, earliest_event_ids, latest_event_ids, limit);
      });
  return get_events_as_list(ids);
}

std::vector<std::string>
EventFederationWorkerStore::get_missing_events_state_dag_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const std::vector<std::string>& earliest_event_ids,
    const std::vector<std::string>& latest_event_ids,
    std::int64_t limit) {
  std::unordered_set<std::string> earliest_set(earliest_event_ids.begin(),
                                               earliest_event_ids.end());
  std::set<std::string> seed_set;
  for (const auto& eid : latest_event_ids) {
    if (!earliest_set.contains(eid)) {
      seed_set.insert(eid);
    }
  }
  if (seed_set.empty() || limit <= 0) {
    return {};
  }

  std::vector<std::string> seed_ids(seed_set.begin(), seed_set.end());
  const auto [seed_clause, seed_args] =
      make_in_list_sql_clause(*database_engine_, "e.event_id", seed_ids);
  const auto [earliest_clause, earliest_args] = make_in_list_sql_clause(
      *database_engine_,
      "e.prev_state_event_id",
      earliest_event_ids,
      /*negative=*/true);

  const std::string query =
      "WITH RECURSIVE walk(event_id, hops) AS ("
      "    SELECT e.prev_state_event_id, 1 "
      "    FROM msc4242_state_dag_edges e "
      "    WHERE e.room_id = ? "
      "      AND " +
      seed_clause +
      "      AND e.prev_state_event_id IS NOT NULL "
      "      AND " +
      earliest_clause +
      "    UNION "
      "    SELECT e.prev_state_event_id, w.hops + 1 "
      "    FROM walk w "
      "    JOIN msc4242_state_dag_edges e "
      "      ON e.room_id = ? AND e.event_id = w.event_id "
      "    WHERE e.prev_state_event_id IS NOT NULL "
      "      AND " +
      earliest_clause +
      "      AND w.hops < ?"
      ") "
      "SELECT event_id, MIN(hops) AS hops "
      "FROM walk "
      "GROUP BY event_id "
      "ORDER BY hops, event_id "
      "LIMIT ?";

  SqlParams params;
  params.reserve(4 + seed_args.size() + 2 * earliest_args.size());
  params.emplace_back(room_id);
  params.insert(params.end(), seed_args.begin(), seed_args.end());
  params.insert(params.end(), earliest_args.begin(), earliest_args.end());
  params.emplace_back(room_id);
  params.insert(params.end(), earliest_args.begin(), earliest_args.end());
  params.emplace_back(limit);
  params.emplace_back(limit);

  txn.execute(query, params);
  std::vector<std::string> result;
  for (const auto& r : txn.fetchall()) {
    if (!r.empty()) {
      result.push_back(sql_as_str(r[0]));
    }
  }
  return result;
}

// ============================================================================
// Точки backfill, глубины и экстремумы (event_federation.py:1388-1856)
// ============================================================================

std::vector<std::pair<std::string, std::int64_t>>
EventFederationWorkerStore::get_backfill_points_in_room(
    const std::string& room_id,
    std::int64_t nearby_depth,
    std::int64_t limit) {
  auto span = pcp::logging::start_active_span("get_backfill_points_in_room");
  pcp::logging::tag_args({
      {"room_id", room_id},
      {"nearby_depth", std::to_string(nearby_depth)},
      {"limit", std::to_string(limit)},
  });

  return db_pool_->run_interaction(
      "get_backfill_points_in_room",
      [&](LoggingTransaction& txn) {
        std::string_view least_function;
        if (database_engine_->is_postgres()) {
          least_function = "LEAST";
        } else if (database_engine_->is_sqlite()) {
          least_function = "MIN";
        } else {
          throw std::runtime_error("Unknown database engine");
        }

        const std::string sql =
            "SELECT backward_extrem.event_id, event.depth FROM events AS event "
            "INNER JOIN event_edges AS edge ON edge.event_id = event.event_id "
            "INNER JOIN event_backward_extremities AS backward_extrem "
            "  ON edge.prev_event_id = backward_extrem.event_id "
            "LEFT JOIN event_failed_pull_attempts AS failed_backfill_attempt_info "
            "  ON failed_backfill_attempt_info.room_id = backward_extrem.room_id "
            "  AND failed_backfill_attempt_info.event_id = backward_extrem.event_id "
            "WHERE backward_extrem.room_id = ? "
            "  AND event.depth <= ? "
            "  AND ("
            "      failed_backfill_attempt_info.event_id IS NULL "
            "      OR ? >= failed_backfill_attempt_info.last_attempt_ts + ("
            "          (1 << " +
            std::string(least_function) +
            "(failed_backfill_attempt_info.num_attempts, ?)) * ?"
            "      )"
            "  ) "
            "ORDER BY event.depth DESC, backward_extrem.event_id DESC "
            "LIMIT ?";

        txn.execute(
            sql,
            {
                SqlValue(room_id),
                SqlValue(nearby_depth),
                SqlValue(clock_->time_msec()),
                SqlValue(
                    BACKFILL_EVENT_EXPONENTIAL_BACKOFF_MAXIMUM_DOUBLING_STEPS),
                SqlValue(BACKFILL_EVENT_EXPONENTIAL_BACKOFF_STEP_MILLISECONDS),
                SqlValue(limit),
            });

        std::vector<std::pair<std::string, std::int64_t>> out;
        for (const auto& r : txn.fetchall()) {
          if (r.size() >= 2) {
            out.emplace_back(sql_as_str(r[0]), sql_as_int(r[1]));
          }
        }
        return out;
      });
}

std::optional<std::pair<std::string, std::int64_t>>
EventFederationWorkerStore::get_earliest_prev_event_in_room(
    const std::string& room_id) {
  return db_pool_->run_interaction(
      "get_earliest_prev_event_in_room",
      [&room_id](LoggingTransaction& txn)
          -> std::optional<std::pair<std::string, std::int64_t>> {
        constexpr std::string_view kSql = R"SQL(
            SELECT backward_extrem.event_id, event.depth
            FROM events AS event
            INNER JOIN event_edges AS edge ON edge.event_id = event.event_id
            INNER JOIN event_backward_extremities AS backward_extrem
                ON edge.prev_event_id = backward_extrem.event_id
            WHERE backward_extrem.room_id = ?
            ORDER BY event.depth ASC, backward_extrem.event_id ASC
            LIMIT 1
        )SQL";
        txn.execute(kSql, {SqlValue(room_id)});
        const auto row = txn.fetchone();
        if (!row.has_value() || row->size() < 2) {
          return std::nullopt;
        }
        return std::make_pair(sql_as_str((*row)[0]), sql_as_int((*row)[1]));
      });
}

std::pair<std::optional<std::string>, std::int64_t>
EventFederationWorkerStore::get_max_depth_of(
    const std::vector<std::string>& event_ids) {
  SqlParams params;
  params.reserve(event_ids.size());
  for (const auto& id : event_ids) {
    params.emplace_back(id);
  }

  const auto rows = db_pool_->simple_select_many_batch(
      "events",
      "event_id",
      params,
      {"event_id", "depth"},
      /*keyvalues=*/{},
      "get_max_depth_of");

  if (rows.empty()) {
    return {std::nullopt, 0};
  }

  std::string max_depth_event_id;
  std::int64_t current_max_depth = 0;
  bool found = false;
  for (const auto& r : rows) {
    if (r.size() < 2) {
      continue;
    }
    const std::int64_t depth = sql_as_int(r[1]);
    if (!found || depth > current_max_depth) {
      max_depth_event_id = sql_as_str(r[0]);
      current_max_depth = depth;
      found = true;
    }
  }
  if (!found) {
    return {std::nullopt, 0};
  }
  return {std::move(max_depth_event_id), current_max_depth};
}

std::pair<std::optional<std::string>, std::int64_t>
EventFederationWorkerStore::get_min_depth_of(
    const std::vector<std::string>& event_ids) {
  SqlParams params;
  params.reserve(event_ids.size());
  for (const auto& id : event_ids) {
    params.emplace_back(id);
  }

  const auto rows = db_pool_->simple_select_many_batch(
      "events",
      "event_id",
      params,
      {"event_id", "depth"},
      /*keyvalues=*/{},
      "get_min_depth_of");

  if (rows.empty()) {
    return {std::nullopt, 0};
  }

  std::string min_depth_event_id;
  std::int64_t current_min_depth = pcp::api::MAX_DEPTH;
  bool found = false;
  for (const auto& r : rows) {
    if (r.size() < 2) {
      continue;
    }
    const std::int64_t depth = sql_as_int(r[1]);
    if (!found || depth < current_min_depth) {
      min_depth_event_id = sql_as_str(r[0]);
      current_min_depth = depth;
      found = true;
    }
  }
  if (!found) {
    return {std::nullopt, 0};
  }
  return {std::move(min_depth_event_id), current_min_depth};
}

std::optional<std::int64_t> EventFederationWorkerStore::get_min_depth(
    const std::string& room_id) {
  return db_pool_->run_interaction(
      "get_min_depth",
      [&](LoggingTransaction& txn) {
        return get_min_depth_interaction(txn, room_id);
      });
}

std::optional<std::int64_t>
EventFederationWorkerStore::get_min_depth_interaction(
    LoggingTransaction& txn,
    const std::string& room_id) {
  const auto min_depth = db_pool_->simple_select_one_onecol_txn(
      txn,
      "room_depth",
      {{"room_id", SqlValue(room_id)}},
      "min_depth",
      /*allow_none=*/true);
  if (!min_depth.has_value()) {
    return std::nullopt;
  }
  return sql_as_opt_int(*min_depth);
}

std::vector<std::string> EventFederationWorkerStore::get_prev_events_for_room(
    const std::string& room_id) {
  return db_pool_->run_interaction(
      "get_prev_events_for_room",
      [&](LoggingTransaction& txn) {
        return get_prev_events_for_room_txn(txn, room_id);
      });
}

std::vector<std::string>
EventFederationWorkerStore::get_prev_events_for_room_txn(
    LoggingTransaction& txn,
    const std::string& room_id) {
  constexpr std::string_view kSql = R"SQL(
      SELECT e.event_id FROM event_forward_extremities AS f
      INNER JOIN events AS e USING (event_id)
      WHERE f.room_id = ?
      ORDER BY e.depth DESC
      LIMIT 10
  )SQL";
  txn.execute(kSql, {SqlValue(room_id)});
  std::vector<std::string> out;
  for (const auto& r : txn.fetchall()) {
    if (!r.empty()) {
      out.push_back(sql_as_str(r[0]));
    }
  }
  return out;
}

std::vector<std::string>
EventFederationWorkerStore::get_rooms_with_many_extremities(
    std::int64_t min_count,
    std::int64_t limit,
    const std::vector<std::string>& room_id_filter) {
  return db_pool_->run_interaction(
      "get_rooms_with_many_extremities",
      [&](LoggingTransaction& txn) {
        const auto [where_clause, filter_args] = make_in_list_sql_clause(
            txn.database_engine(),
            "room_id",
            room_id_filter,
            /*negative=*/true);

        const std::string sql =
            "SELECT room_id FROM event_forward_extremities "
            "WHERE " +
            where_clause +
            " GROUP BY room_id "
            "HAVING count(*) > ? "
            "ORDER BY count(*) DESC "
            "LIMIT ?";

        SqlParams args = filter_args;
        args.emplace_back(min_count);
        args.emplace_back(limit);

        txn.execute(sql, args);
        std::vector<std::string> rooms;
        for (const auto& r : txn.fetchall()) {
          if (!r.empty()) {
            rooms.push_back(sql_as_str(r[0]));
          }
        }
        return rooms;
      });
}

std::unordered_set<std::string>
EventFederationWorkerStore::get_latest_event_ids_in_room(
    const std::string& room_id) {
  return latest_event_ids_cache_.get_or_compute(room_id, [this, &room_id]() {
    const auto vals = db_pool_->simple_select_onecol(
        "event_forward_extremities",
        {{"room_id", SqlValue(room_id)}},
        "event_id",
        "get_latest_event_ids_in_room");
    std::unordered_set<std::string> out;
    out.reserve(vals.size());
    for (const auto& v : vals) {
      out.insert(sql_as_str(v));
    }
    return out;
  });
}

std::unordered_set<std::string>
EventFederationWorkerStore::get_state_dag_extremities(
    const std::string& room_id) {
  const auto vals = db_pool_->simple_select_onecol(
      "msc4242_state_dag_forward_extremities",
      {{"room_id", SqlValue(room_id)}},
      "event_id",
      "get_state_dag_extremities");
  std::unordered_set<std::string> out;
  out.reserve(vals.size());
  for (const auto& v : vals) {
    out.insert(sql_as_str(v));
  }
  return out;
}

bool EventFederationWorkerStore::have_room_forward_extremities_changed_since(
    const std::string& room_id,
    std::int64_t stream_ordering) {
  if (!stream_ordering_month_ago_.has_value()) {
    throw std::logic_error("stream_ordering_month_ago is not set");
  }
  if (stream_ordering <= *stream_ordering_month_ago_) {
    throw pcp::api::StoreError(
        400, "stream_ordering too old " + std::to_string(stream_ordering));
  }

  return db_pool_->run_interaction(
      "have_room_forward_extremities_changed_since",
      [&](LoggingTransaction& txn) {
        constexpr std::string_view kSql = R"SQL(
            SELECT 1 FROM stream_ordering_to_exterm
            WHERE stream_ordering > ? AND room_id = ?
            LIMIT 1
        )SQL";
        txn.execute(kSql, {SqlValue(stream_ordering), SqlValue(room_id)});
        return txn.fetchone().has_value();
      });
}

std::vector<std::string>
EventFederationWorkerStore::get_forward_extremities_for_room_at_stream_ordering(
    const std::string& room_id,
    std::int64_t stream_ordering) {
  if (!stream_ordering_month_ago_.has_value()) {
    throw std::logic_error("stream_ordering_month_ago is not set");
  }

  std::int64_t last_change = stream_order_on_start_;
  if (events_stream_cache_ != nullptr) {
    const auto max_pos =
        events_stream_cache_->get_max_pos_of_last_change(room_id);
    last_change = max_pos.has_value()
                      ? *max_pos
                      : events_stream_cache_->get_earliest_known_position();
    last_change = std::max(stream_order_on_start_, last_change);
  }

  if (last_change > *stream_ordering_month_ago_) {
    stream_ordering = std::min(last_change, stream_ordering);
  }

  return get_forward_extremeties_for_room_cached(room_id, stream_ordering);
}

std::vector<std::string>
EventFederationWorkerStore::get_forward_extremeties_for_room_cached(
    const std::string& room_id,
    std::int64_t stream_ordering) {
  return forward_extremities_at_stream_cache_.get_or_compute(
      {room_id, stream_ordering}, [this, &room_id, stream_ordering]() {
        if (!stream_ordering_month_ago_.has_value()) {
          throw std::logic_error("stream_ordering_month_ago is not set");
        }
        if (stream_ordering <= *stream_ordering_month_ago_) {
          throw pcp::api::StoreError(
              400,
              "stream_ordering too old " + std::to_string(stream_ordering));
        }

        auto event_ids = db_pool_->run_interaction(
            "get_forward_extremeties_for_room",
            [&](LoggingTransaction& txn) {
              constexpr std::string_view kSql = R"SQL(
                  SELECT event_id FROM stream_ordering_to_exterm
                  INNER JOIN (
                      SELECT room_id, MAX(stream_ordering) AS stream_ordering
                      FROM stream_ordering_to_exterm
                      WHERE stream_ordering <= ? GROUP BY room_id
                  ) AS rms USING (room_id, stream_ordering)
                  WHERE room_id = ?
              )SQL";
              txn.execute(kSql, {SqlValue(stream_ordering), SqlValue(room_id)});
              std::vector<std::string> out;
              for (const auto& r : txn.fetchall()) {
                if (!r.empty()) {
                  out.push_back(sql_as_str(r[0]));
                }
              }
              return out;
            });

        if (event_ids.empty()) {
          throw pcp::api::StoreError(
              400,
              "stream_ordering too old " + std::to_string(stream_ordering));
        }
        return event_ids;
      });
}

// ============================================================================
// Backfill, failed pulls, missing events и потомки (event_federation.py:1857-2276)
// ============================================================================

std::vector<BackfillQueueNavigationItem>
EventFederationWorkerStore::get_connected_prev_event_backfill_results_txn(
    LoggingTransaction& txn,
    const std::string& event_id,
    std::int64_t limit) {
  constexpr std::string_view kSql = R"SQL(
      SELECT depth, stream_ordering, prev_event_id, events.type FROM event_edges
      INNER JOIN events
      ON prev_event_id = events.event_id
      WHERE NOT events.outlier
      AND event_edges.event_id = ?
      ORDER BY depth DESC, stream_ordering DESC
      LIMIT ?
  )SQL";
  txn.execute(kSql, {SqlValue(event_id), SqlValue(limit)});

  std::vector<BackfillQueueNavigationItem> out;
  for (const auto& r : txn.fetchall()) {
    if (r.size() >= 4) {
      out.push_back(BackfillQueueNavigationItem{
          .depth = sql_as_int(r[0]),
          .stream_ordering = sql_as_int(r[1]),
          .event_id = sql_as_str(r[2]),
          .type = sql_as_str(r[3]),
      });
    }
  }
  return out;
}

std::vector<pcp::events::EventPtr>
EventFederationWorkerStore::get_backfill_events(
    const std::string& room_id,
    const std::vector<std::string>& seed_event_id_list,
    std::int64_t limit) {
  const auto event_ids_set = db_pool_->run_interaction(
      "get_backfill_events",
      [&](LoggingTransaction& txn) {
        return get_backfill_events_txn(txn, room_id, seed_event_id_list, limit);
      });

  std::vector<std::string> event_ids(event_ids_set.begin(), event_ids_set.end());
  auto events = get_events_as_list(event_ids);

  std::sort(events.begin(),
            events.end(),
            [](const pcp::events::EventPtr& a, const pcp::events::EventPtr& b) {
              if (a->depth() != b->depth()) {
                return a->depth() > b->depth();
              }
              const std::int64_t sa =
                  a->internal_metadata().stream_ordering().value_or(0);
              const std::int64_t sb =
                  b->internal_metadata().stream_ordering().value_or(0);
              return sa > sb;
            });
  return events;
}

std::unordered_set<std::string>
EventFederationWorkerStore::get_backfill_events_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const std::vector<std::string>& seed_event_id_list,
    std::int64_t limit) {
  fed_logger()->debugf(
      "_get_backfill_events(room_id=%s): seeding backfill with %zu seeds limit=%lld",
      room_id.c_str(),
      seed_event_id_list.size(),
      static_cast<long long>(limit));

  std::unordered_set<std::string> event_id_results;
  if (limit <= 0) {
    return event_id_results;
  }

  std::priority_queue<BackfillQueueNavigationItem,
                      std::vector<BackfillQueueNavigationItem>,
                      BackfillQueueOrder>
      queue;

  for (const auto& seed_event_id : seed_event_id_list) {
    const auto lookup = db_pool_->simple_select_one_txn(
        txn,
        "events",
        {
            {"event_id", SqlValue(seed_event_id)},
            {"room_id", SqlValue(room_id)},
        },
        {"type", "depth", "stream_ordering"},
        /*allow_none=*/true);

    if (lookup.has_value() && lookup->size() >= 3) {
      const std::string event_type = sql_as_str((*lookup)[0]);
      const std::int64_t depth = sql_as_int((*lookup)[1]);
      const std::int64_t stream_ordering = sql_as_int((*lookup)[2]);
      if (depth != 0) {
        queue.push(BackfillQueueNavigationItem{
            .depth = depth,
            .stream_ordering = stream_ordering,
            .event_id = seed_event_id,
            .type = event_type,
        });
      }
    }
  }

  while (!queue.empty() &&
         static_cast<std::int64_t>(event_id_results.size()) < limit) {
    BackfillQueueNavigationItem current = queue.top();
    queue.pop();

    if (!event_id_results.insert(current.event_id).second) {
      continue;
    }

    const std::int64_t remaining =
        limit - static_cast<std::int64_t>(event_id_results.size());
    if (remaining <= 0) {
      break;
    }

    const auto connected = get_connected_prev_event_backfill_results_txn(
        txn, current.event_id, remaining);
    for (const auto& item : connected) {
      if (!event_id_results.contains(item.event_id)) {
        queue.push(item);
      }
    }
  }

  return event_id_results;
}

void EventFederationWorkerStore::record_event_failed_pull_attempt(
    const std::string& room_id,
    const std::string& event_id,
    const std::string& cause) {
  auto span = pcp::logging::start_active_span("record_event_failed_pull_attempt");
  fed_logger()->debugf(
      "record_event_failed_pull_attempt room_id=%s, event_id=%s, cause=%s",
      room_id.c_str(),
      event_id.c_str(),
      cause.c_str());

  db_pool_->run_interaction(
      "record_event_failed_pull_attempt",
      [&](LoggingTransaction& txn) {
        record_event_failed_pull_attempt_upsert_txn(txn, room_id, event_id, cause);
      },
      /*db_autocommit=*/true);
}

void EventFederationWorkerStore::record_event_failed_pull_attempt_upsert_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const std::string& event_id,
    const std::string& cause) {
  constexpr std::string_view kSql = R"SQL(
      INSERT INTO event_failed_pull_attempts (
          room_id, event_id, num_attempts, last_attempt_ts, last_cause
      )
          VALUES (?, ?, ?, ?, ?)
      ON CONFLICT (room_id, event_id) DO UPDATE SET
          num_attempts = event_failed_pull_attempts.num_attempts + 1,
          last_attempt_ts = EXCLUDED.last_attempt_ts,
          last_cause = EXCLUDED.last_cause
  )SQL";
  txn.execute(kSql,
              {
                  SqlValue(room_id),
                  SqlValue(event_id),
                  SqlValue(std::int64_t{1}),
                  SqlValue(clock_->time_msec()),
                  SqlValue(cause),
              });
}

std::unordered_set<std::string>
EventFederationWorkerStore::get_event_ids_with_failed_pull_attempts(
    const std::vector<std::string>& event_ids) {
  auto span =
      pcp::logging::start_active_span("get_event_ids_with_failed_pull_attempts");
  SqlParams params;
  params.reserve(event_ids.size());
  for (const auto& id : event_ids) {
    params.emplace_back(id);
  }

  const auto rows = db_pool_->simple_select_many_batch(
      "event_failed_pull_attempts",
      "event_id",
      params,
      {"event_id"},
      /*keyvalues=*/{},
      "get_event_ids_with_failed_pull_attempts");

  std::unordered_set<std::string> out;
  out.reserve(rows.size());
  for (const auto& r : rows) {
    if (!r.empty()) {
      out.insert(sql_as_str(r[0]));
    }
  }
  return out;
}

std::unordered_map<std::string, std::int64_t>
EventFederationWorkerStore::get_event_ids_to_not_pull_from_backoff(
    const std::string& /*room_id*/,
    const std::vector<std::string>& event_ids) {
  auto span =
      pcp::logging::start_active_span("get_event_ids_to_not_pull_from_backoff");
  SqlParams params;
  params.reserve(event_ids.size());
  for (const auto& id : event_ids) {
    params.emplace_back(id);
  }

  const auto rows = db_pool_->simple_select_many_batch(
      "event_failed_pull_attempts",
      "event_id",
      params,
      {"event_id", "last_attempt_ts", "num_attempts"},
      /*keyvalues=*/{},
      "get_event_ids_to_not_pull_from_backoff");

  const std::int64_t current_time = clock_->time_msec();
  std::unordered_map<std::string, std::int64_t> event_ids_with_backoff;

  for (const auto& r : rows) {
    if (r.size() < 3) {
      continue;
    }
    const std::string ev_id = sql_as_str(r[0]);
    const std::int64_t last_attempt_ts = sql_as_int(r[1]);
    const std::int64_t num_attempts = std::max<std::int64_t>(0, sql_as_int(r[2]));
    const std::int64_t shift = std::min(
        num_attempts, BACKFILL_EVENT_EXPONENTIAL_BACKOFF_MAXIMUM_DOUBLING_STEPS);
    const std::int64_t backoff_end_time =
        last_attempt_ts +
        (std::int64_t{1} << shift) *
            BACKFILL_EVENT_EXPONENTIAL_BACKOFF_STEP_MILLISECONDS;

    if (current_time < backoff_end_time) {
      event_ids_with_backoff[ev_id] = backoff_end_time;
    }
  }

  return event_ids_with_backoff;
}

std::vector<pcp::events::EventPtr>
EventFederationWorkerStore::get_missing_events(
    const std::string& room_id,
    const std::vector<std::string>& earliest_events,
    const std::vector<std::string>& latest_events,
    std::int64_t limit) {
  const auto ids = db_pool_->run_interaction(
      "get_missing_events",
      [&](LoggingTransaction& txn) {
        return get_missing_events_txn(
            txn, room_id, earliest_events, latest_events, limit);
      });
  return get_events_as_list(ids);
}

std::vector<std::string> EventFederationWorkerStore::get_missing_events_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const std::vector<std::string>& earliest_events,
    const std::vector<std::string>& latest_events,
    std::int64_t limit) {
  if (limit <= 0) {
    return {};
  }

  std::unordered_set<std::string> seen_events(earliest_events.begin(),
                                              earliest_events.end());

  std::vector<std::string> candidate_latest;
  candidate_latest.reserve(latest_events.size());
  std::unordered_set<std::string> dedup_latest;
  for (const auto& eid : latest_events) {
    if (!seen_events.contains(eid) && dedup_latest.insert(eid).second) {
      candidate_latest.push_back(eid);
    }
  }

  const auto [events_clause, events_args] =
      make_in_list_sql_clause(*database_engine_, "event_id", candidate_latest);
  SqlParams init_params = events_args;
  init_params.emplace_back(room_id);

  txn.execute(
      "SELECT event_id FROM events WHERE " + events_clause + " AND room_id = ?",
      init_params);

  std::unordered_set<std::string> front;
  for (const auto& r : txn.fetchall()) {
    if (!r.empty()) {
      front.insert(sql_as_str(r[0]));
    }
  }

  std::vector<std::string> event_results;
  while (!front.empty() &&
         static_cast<std::int64_t>(event_results.size()) < limit) {
    std::unordered_set<std::string> new_front;
    for (const auto& ev_id : front) {
      const std::int64_t remaining =
          limit - static_cast<std::int64_t>(event_results.size());
      if (remaining <= 0) {
        break;
      }

      txn.execute(
          R"SQL(
              SELECT ee.prev_event_id FROM event_edges AS ee
              JOIN events ON events.event_id = ee.prev_event_id
              WHERE ee.event_id = ?
              AND events.room_id = ?
              LIMIT ?
          )SQL",
          {SqlValue(ev_id), SqlValue(room_id), SqlValue(remaining)});

      for (const auto& r : txn.fetchall()) {
        if (r.empty()) {
          continue;
        }
        const std::string prev_id = sql_as_str(r[0]);
        if (seen_events.insert(prev_id).second) {
          new_front.insert(prev_id);
          event_results.push_back(prev_id);
        }
      }
    }
    front = std::move(new_front);
  }

  // Переворачиваем список в приблизительно хронологический порядок.
  std::reverse(event_results.begin(), event_results.end());
  return event_results;
}

std::vector<std::string> EventFederationWorkerStore::get_successor_events(
    const std::string& event_id) {
  auto span = pcp::logging::start_active_span("get_successor_events");
  pcp::logging::tag_args({{"event_id", event_id}});

  const auto vals = db_pool_->simple_select_onecol(
      "event_edges",
      {{"prev_event_id", SqlValue(event_id)}},
      "event_id",
      "get_successor_events");
  std::vector<std::string> out;
  out.reserve(vals.size());
  for (const auto& v : vals) {
    out.push_back(sql_as_str(v));
  }
  return out;
}

void EventFederationWorkerStore::delete_old_forward_extrem_cache() {
  pcp::metrics::run_as_background_process(
      "delete_old_forward_extrem_cache",
      server_name_,
      [this]() {
        if (!stream_ordering_month_ago_.has_value()) {
          return;
        }
        const std::int64_t cutoff = *stream_ordering_month_ago_;
        db_pool_->run_interaction(
            "_delete_old_forward_extrem_cache",
            [cutoff](LoggingTransaction& txn) {
              txn.execute(
                  "DELETE FROM stream_ordering_to_exterm WHERE stream_ordering < ?",
                  {SqlValue(cutoff)});
            });
      });
}

// ============================================================================
// Входящая staging-очередь федерации (event_federation.py:2277-2562)
// ============================================================================

void EventFederationWorkerStore::insert_received_event_to_staging(
    const std::string& origin,
    const pcp::events::EventBase& event) {
  db_pool_->simple_upsert(
      "federation_inbound_events_staging",
      {
          {"origin", SqlValue(origin)},
          {"event_id", SqlValue(event.event_id())},
      },
      /*values=*/{},
      /*insertion_values=*/
      {
          {"room_id", SqlValue(event.room_id())},
          {"received_ts", SqlValue(clock_->time_msec())},
          {"event_json", SqlValue(pcp::util::encode_json(event.get_dict()))},
          {"internal_metadata",
           SqlValue(pcp::util::encode_json(event.internal_metadata().get_dict()))},
      },
      /*where_clause=*/"",
      "insert_received_event_to_staging");
}

std::optional<std::int64_t>
EventFederationWorkerStore::remove_received_event_from_staging(
    const std::string& origin,
    const std::string& event_id) {
  return db_pool_->run_interaction(
      "remove_received_event_from_staging",
      [&](LoggingTransaction& txn) -> std::optional<std::int64_t> {
        constexpr std::string_view kSql = R"SQL(
            DELETE FROM federation_inbound_events_staging
            WHERE origin = ? AND event_id = ?
            RETURNING received_ts
        )SQL";
        txn.execute(kSql, {SqlValue(origin), SqlValue(event_id)});
        const auto row = txn.fetchone();
        if (!row.has_value() || row->empty()) {
          return std::nullopt;
        }
        return sql_as_opt_int((*row)[0]);
      },
      /*db_autocommit=*/true);
}

std::optional<std::pair<std::string, std::string>>
EventFederationWorkerStore::get_next_staged_event_id_for_room(
    const std::string& room_id) {
  return db_pool_->run_interaction(
      "get_next_staged_event_id_for_room",
      [&room_id](LoggingTransaction& txn)
          -> std::optional<std::pair<std::string, std::string>> {
        constexpr std::string_view kSql = R"SQL(
            SELECT origin, event_id
            FROM federation_inbound_events_staging
            WHERE room_id = ?
            ORDER BY received_ts ASC
            LIMIT 1
        )SQL";
        txn.execute(kSql, {SqlValue(room_id)});
        const auto row = txn.fetchone();
        if (!row.has_value() || row->size() < 2) {
          return std::nullopt;
        }
        return std::make_pair(sql_as_str((*row)[0]), sql_as_str((*row)[1]));
      });
}

std::optional<std::pair<std::string, pcp::events::EventPtr>>
EventFederationWorkerStore::get_next_staged_event_for_room(
    const std::string& room_id,
    const pcp::api::RoomVersion& room_version) {
  const auto row = db_pool_->run_interaction(
      "get_next_staged_event_for_room",
      [&room_id](LoggingTransaction& txn) -> std::optional<SqlRow> {
        constexpr std::string_view kSql = R"SQL(
            SELECT event_json, internal_metadata, origin
            FROM federation_inbound_events_staging
            WHERE room_id = ?
            ORDER BY received_ts ASC
            LIMIT 1
        )SQL";
        txn.execute(kSql, {SqlValue(room_id)});
        return txn.fetchone();
      });

  if (!row.has_value() || row->size() < 3) {
    return std::nullopt;
  }

  const pcp::Json event_d = db_to_json((*row)[0]);
  const pcp::Json internal_metadata_d = db_to_json((*row)[1]);
  const std::string origin = sql_as_str((*row)[2]);

  auto metadata = pcp::events::EventInternalMetadata::from_dict(
      internal_metadata_d);
  pcp::events::EventPtr event = pcp::events::make_event_from_dict(
      event_d, room_version, std::move(metadata));
  return std::make_pair(origin, std::move(event));
}

bool EventFederationWorkerStore::prune_staged_events_in_room(
    const std::string& room_id,
    const pcp::api::RoomVersion& room_version) {
  const auto count_val = db_pool_->simple_select_one_onecol(
      "federation_inbound_events_staging",
      {{"room_id", SqlValue(room_id)}},
      "COUNT(*)",
      /*allow_none=*/false,
      "prune_staged_events_in_room_count");

  const std::int64_t count =
      count_val.has_value() ? sql_as_int(*count_val, 0) : 0;
  if (count < 100) {
    return false;
  }

  const auto rows = db_pool_->simple_select_list(
      "federation_inbound_events_staging",
      {{"room_id", SqlValue(room_id)}},
      {"event_id", "event_json"},
      "prune_staged_events_in_room_fetch");

  std::unordered_set<std::string> referenced_events;
  std::unordered_set<std::string> seen_events;
  seen_events.reserve(rows.size());

  for (const auto& row : rows) {
    if (row.size() < 2) {
      continue;
    }
    const std::string ev_id = sql_as_str(row[0]);
    seen_events.insert(ev_id);

    const pcp::Json event_d = db_to_json(row[1]);
    if (!event_d.is_object() || !event_d.contains("prev_events")) {
      continue;
    }
    const auto& prev_events = event_d["prev_events"];
    if (!prev_events.is_array()) {
      fed_logger()->infof("Invalid prev_events for %s", ev_id.c_str());
      continue;
    }

    if (room_version.event_format == pcp::api::EventFormatVersions::ROOM_V1_V2) {
      for (const auto& prev_tuple : prev_events) {
        if (!prev_tuple.is_array() || prev_tuple.size() != 2 ||
            !prev_tuple[0].is_string()) {
          fed_logger()->infof("Invalid prev_events for %s", ev_id.c_str());
          break;
        }
        referenced_events.insert(prev_tuple[0].get<std::string>());
      }
    } else {
      for (const auto& prev_ev_id : prev_events) {
        if (!prev_ev_id.is_string()) {
          fed_logger()->infof("Invalid prev_events for %s", ev_id.c_str());
          break;
        }
        referenced_events.insert(prev_ev_id.get<std::string>());
      }
    }
  }

  SqlParams to_delete;
  for (const auto& ev_id : referenced_events) {
    if (seen_events.contains(ev_id)) {
      to_delete.emplace_back(ev_id);
    }
  }
  if (to_delete.empty()) {
    return false;
  }

  pdus_pruned_from_federation_queue()
      .labels(pcp::metrics::LabelValues{server_name_})
      .inc(static_cast<double>(to_delete.size()));
  fed_logger()->infof("Pruning %zu events in room %s from federation queue",
                      to_delete.size(),
                      room_id.c_str());

  db_pool_->simple_delete_many(
      "federation_inbound_events_staging",
      "event_id",
      to_delete,
      {{"room_id", SqlValue(room_id)}},
      "prune_staged_events_in_room_delete");

  return true;
}

std::vector<std::string>
EventFederationWorkerStore::get_all_rooms_with_staged_incoming_events() {
  const auto vals = db_pool_->simple_select_onecol(
      "federation_inbound_events_staging",
      /*keyvalues=*/{},
      "DISTINCT room_id",
      "get_all_rooms_with_staged_incoming_events");
  std::vector<std::string> out;
  out.reserve(vals.size());
  for (const auto& v : vals) {
    out.push_back(sql_as_str(v));
  }
  return out;
}

void EventFederationWorkerStore::get_stats_for_federation_staging() {
  pcp::metrics::run_as_background_process(
      "_get_stats_for_federation_staging",
      server_name_,
      [this]() {
        const auto [count, age] = db_pool_->run_interaction(
            "_get_stats_for_federation_staging",
            [this](LoggingTransaction& txn)
                -> std::pair<std::int64_t, std::int64_t> {
              txn.execute(
                  "SELECT count(*) FROM federation_inbound_events_staging");
              const auto cnt_row = txn.fetchone();
              const std::int64_t cnt =
                  (cnt_row.has_value() && !cnt_row->empty())
                      ? sql_as_int((*cnt_row)[0], 0)
                      : 0;

              txn.execute(
                  "SELECT min(received_ts) FROM "
                  "federation_inbound_events_staging");
              const auto min_row = txn.fetchone();
              std::int64_t oldest_age = 0;
              if (min_row.has_value() && !min_row->empty() &&
                  !sql_is_null((*min_row)[0])) {
                oldest_age = clock_->time_msec() - sql_as_int((*min_row)[0]);
              }
              return {cnt, oldest_age};
            });

        const pcp::metrics::LabelValues labels{server_name_};
        number_pdus_in_federation_queue()
            .labels(labels)
            .set(static_cast<double>(count));
        oldest_pdu_in_federation_staging()
            .labels(labels)
            .set(static_cast<double>(age));
      });
}

void EventFederationWorkerStore::clean_room_for_join(const std::string& room_id) {
  db_pool_->run_interaction(
      "clean_room_for_join",
      [&](LoggingTransaction& txn) { clean_room_for_join_txn(txn, room_id); });
}

void EventFederationWorkerStore::clean_room_for_join_txn(
    LoggingTransaction& txn,
    const std::string& room_id) {
  txn.execute("DELETE FROM event_forward_extremities WHERE room_id = ?",
              {SqlValue(room_id)});
  invalidate_cache_and_stream_txn(
      txn, "get_latest_event_ids_in_room", CacheKey{SqlValue(room_id)});
}

// ============================================================================
// Хеши ссылок событий (signatures.py), out-of-band membership и device pokes
// ============================================================================

std::unordered_map<std::string,
                   std::unordered_map<std::string, std::vector<std::uint8_t>>>
EventFederationWorkerStore::get_event_reference_hashes(
    const std::vector<std::string>& event_ids) {
  std::unordered_map<std::string,
                     std::unordered_map<std::string, std::vector<std::uint8_t>>>
      result;
  if (event_ids.empty()) {
    return result;
  }

  std::vector<std::string> unique_ids;
  unique_ids.reserve(event_ids.size());
  std::unordered_set<std::string> seen;
  for (const auto& id : event_ids) {
    if (seen.insert(id).second) {
      unique_ids.push_back(id);
    }
  }

  auto lookup = event_reference_hash_cache_.get_bulk(unique_ids);
  result = std::move(lookup.cached);

  if (lookup.pending.has_value()) {
    auto pending_res = lookup.pending->get();
    for (auto& [k, v] : pending_res) {
      result.emplace(k, std::move(v));
    }
  }

  if (!lookup.missing.empty()) {
    auto bulk_entry =
        event_reference_hash_cache_.start_bulk_input(lookup.missing);
    try {
      const auto events = get_events(
          lookup.missing, EventRedactBehaviour::AS_IS, /*allow_rejected=*/true);

      std::unordered_map<
          std::string,
          std::unordered_map<std::string, std::vector<std::uint8_t>>>
          computed;
      computed.reserve(lookup.missing.size());

      for (const auto& ev_id : lookup.missing) {
        const auto it = events.find(ev_id);
        if (it == events.end() || !it->second) {
          computed.emplace(ev_id,
                           std::unordered_map<std::string,
                                              std::vector<std::uint8_t>>{});
        } else {
          const auto digest =
              pcp::events::compute_event_reference_hash_bytes(*it->second);
          computed[ev_id]["sha256"] =
              std::vector<std::uint8_t>(digest.begin(), digest.end());
        }
      }

      bulk_entry->complete_bulk(event_reference_hash_cache_, computed);
      for (auto& [k, v] : computed) {
        result.emplace(k, std::move(v));
      }
    } catch (...) {
      bulk_entry->error_bulk(event_reference_hash_cache_,
                             lookup.missing,
                             std::current_exception());
      throw;
    }
  }

  return result;
}

std::vector<std::pair<std::string, std::unordered_map<std::string, std::string>>>
EventFederationWorkerStore::add_event_hashes(
    const std::vector<std::string>& event_ids) {
  const auto hashes = get_event_reference_hashes(event_ids);
  std::vector<
      std::pair<std::string, std::unordered_map<std::string, std::string>>>
      out;
  out.reserve(hashes.size());
  for (const auto& [ev_id, alg_map] : hashes) {
    std::unordered_map<std::string, std::string> encoded;
    for (const auto& [alg, bytes] : alg_map) {
      if (alg == "sha256") {
        encoded.emplace(alg, pcp::util::b64encode_unpadded(bytes));
      }
    }
    out.emplace_back(ev_id, std::move(encoded));
  }
  return out;
}

std::vector<pcp::events::EventPtr>
EventFederationWorkerStore::get_out_of_band_membership_events(
    const std::optional<std::string>& user_id,
    const std::optional<std::string>& room_id,
    std::optional<std::int64_t> limit) {
  const auto candidate_ids = db_pool_->run_interaction(
      "get_out_of_band_membership_events",
      [&](LoggingTransaction& txn) {
        std::string sql =
            "SELECT m.event_id "
            "FROM room_memberships AS m "
            "INNER JOIN events AS e ON e.event_id = m.event_id "
            "WHERE e.outlier = ?";
        SqlParams params = {SqlValue(true)};
        if (user_id.has_value()) {
          sql += " AND m.user_id = ?";
          params.emplace_back(*user_id);
        }
        if (room_id.has_value()) {
          sql += " AND m.room_id = ?";
          params.emplace_back(*room_id);
        }
        sql += " ORDER BY e.stream_ordering DESC";
        if (limit.has_value()) {
          sql += " LIMIT ?";
          params.emplace_back(*limit);
        }
        txn.execute(sql, params);
        std::vector<std::string> ids;
        for (const auto& r : txn.fetchall()) {
          if (!r.empty()) {
            ids.push_back(sql_as_str(r[0]));
          }
        }
        return ids;
      });

  if (candidate_ids.empty()) {
    return {};
  }

  auto loaded = get_events_as_list(candidate_ids);
  std::vector<pcp::events::EventPtr> oob_events;
  oob_events.reserve(loaded.size());
  for (auto& ev : loaded) {
    if (ev && ev->internal_metadata().is_out_of_band_membership()) {
      oob_events.push_back(std::move(ev));
    }
  }
  return oob_events;
}

void EventFederationWorkerStore::prune_old_outbound_device_pokes(
    std::int64_t prune_age_ms) {
  pcp::metrics::run_as_background_process(
      "prune_old_outbound_device_pokes",
      server_name_,
      [this, prune_age_ms]() {
        const std::int64_t yesterday = clock_->time_msec() - prune_age_ms;

        db_pool_->run_interaction(
            "_prune_old_outbound_device_pokes",
            [yesterday](LoggingTransaction& txn) {
              constexpr std::string_view kSelectSql = R"SQL(
                  SELECT
                      dlop1.destination,
                      dlop1.user_id,
                      MAX(dlop1.stream_id) AS stream_id,
                      (SELECT MIN(dlop2.device_id) AS device_id
                       FROM device_lists_outbound_pokes dlop2
                       WHERE dlop2.destination = dlop1.destination
                         AND dlop2.user_id = dlop1.user_id
                         AND dlop2.stream_id = MAX(dlop1.stream_id))
                  FROM device_lists_outbound_pokes dlop1
                  GROUP BY destination, user_id
                  HAVING min(ts) < ? AND count(*) > 1
              )SQL";
              txn.execute(kSelectSql, {SqlValue(yesterday)});
              const auto rows = txn.fetchall();
              if (rows.empty()) {
                return;
              }

              std::vector<std::string> summary_pairs;
              summary_pairs.reserve(rows.size());
              for (const auto& r : rows) {
                if (r.size() >= 2) {
                  summary_pairs.push_back("(" + sql_as_str(r[0]) + ", " +
                                          sql_as_str(r[1]) + ")");
                }
              }
              fed_logger()->infof(
                  "Pruning old outbound device list updates for %zu "
                  "users/destinations: %s",
                  rows.size(),
                  pcp::util::shortstr(summary_pairs).c_str());

              constexpr std::string_view kDeleteSql = R"SQL(
                  DELETE FROM device_lists_outbound_pokes
                  WHERE destination = ? AND user_id = ? AND (
                      stream_id < ? OR
                      (stream_id = ? AND device_id != ?)
                  )
              )SQL";
              std::int64_t count = 0;
              std::vector<SqlParams> last_success_deletes;
              last_success_deletes.reserve(rows.size());

              for (const auto& r : rows) {
                if (r.size() < 4) {
                  continue;
                }
                const std::string destination = sql_as_str(r[0]);
                const std::string user_id = sql_as_str(r[1]);
                const std::int64_t stream_id = sql_as_int(r[2]);
                const std::string device_id = sql_as_str(r[3]);

                txn.execute(kDeleteSql,
                            {
                                SqlValue(destination),
                                SqlValue(user_id),
                                SqlValue(stream_id),
                                SqlValue(stream_id),
                                SqlValue(device_id),
                            });
                if (txn.rowcount() > 0) {
                  count += txn.rowcount();
                }
                last_success_deletes.push_back(
                    {SqlValue(destination), SqlValue(user_id)});
              }

              constexpr std::string_view kDeleteLastSuccessSql = R"SQL(
                  DELETE FROM device_lists_outbound_last_success
                  WHERE destination = ? AND user_id = ?
              )SQL";
              txn.execute_batch(kDeleteLastSuccessSql, last_success_deletes);

              fed_logger()->infof("Pruned %lld device list outbound pokes",
                                  static_cast<long long>(count));
            });
      });
}

// ============================================================================
// Виртуальные хуки get_room / get_events / get_events_as_list (SQL по умолчанию)
// ============================================================================

std::optional<RoomMetaInfo> EventFederationWorkerStore::get_room(
    const std::string& room_id) {
  const auto row = db_pool_->simple_select_one(
      "rooms",
      {{"room_id", SqlValue(room_id)}},
      {"is_public", "has_auth_chain_index"},
      /*allow_none=*/true,
      "get_room");
  if (!row.has_value() || row->size() < 2) {
    return std::nullopt;
  }
  return RoomMetaInfo{
      .is_public = sql_as_bool((*row)[0], false),
      .has_auth_chain_index = sql_as_bool((*row)[1], false),
  };
}

std::unordered_map<std::string, pcp::events::EventPtr>
EventFederationWorkerStore::get_events(
    const std::vector<std::string>& event_ids,
    EventRedactBehaviour redact_behaviour,
    bool allow_rejected) {
  std::unordered_map<std::string, pcp::events::EventPtr> result;
  if (event_ids.empty()) {
    return result;
  }

  std::vector<std::string> unique_ids;
  unique_ids.reserve(event_ids.size());
  std::unordered_set<std::string> seen;
  for (const auto& id : event_ids) {
    if (seen.insert(id).second) {
      unique_ids.push_back(id);
    }
  }

  db_pool_->run_interaction("get_events", [&](LoggingTransaction& txn) {
    for (const auto& batch : pcp::util::batch_iter(unique_ids, 100)) {
      const auto [clause, args] =
          make_in_list_sql_clause(txn.database_engine(), "ej.event_id", batch);
      const std::string sql =
          "SELECT ej.event_id, ej.json, ej.internal_metadata, ej.format_version, "
          "       e.stream_ordering, e.outlier, e.received_ts, e.instance_name, "
          "       r.room_version, rej.reason, red.event_id "
          "FROM event_json AS ej "
          "LEFT JOIN events AS e ON e.event_id = ej.event_id "
          "LEFT JOIN rooms AS r ON r.room_id = ej.room_id "
          "LEFT JOIN rejections AS rej ON rej.event_id = ej.event_id "
          "LEFT JOIN redactions AS red ON red.redacts = ej.event_id "
          "WHERE " +
          clause;
      txn.execute(sql, args);

      for (const auto& row : txn.fetchall()) {
        if (row.size() < 11) {
          continue;
        }
        const std::string ev_id = sql_as_str(row[0]);
        const auto rejected_reason = sql_as_opt_str(row[9]);
        if (rejected_reason.has_value() && !allow_rejected) {
          continue;
        }

        const pcp::Json event_dict = db_to_json(row[1]);
        const pcp::Json meta_dict =
            sql_is_null(row[2]) ? pcp::Json::object() : db_to_json(row[2]);
        const auto format_version = sql_as_opt_int(row[3]);
        const auto stream_ordering = sql_as_opt_int(row[4]);
        const bool outlier = sql_as_bool(row[5], false);
        const auto received_ts = sql_as_opt_int(row[6]);
        const auto instance_name = sql_as_opt_str(row[7]);
        const auto room_version_id = sql_as_opt_str(row[8]);
        const auto redacter = sql_as_opt_str(row[10]);

        const auto rv = resolve_room_version_for_row(
            room_version_id, format_version, event_dict, ev_id);
        if (!rv.has_value()) {
          continue;
        }

        auto metadata = pcp::events::EventInternalMetadata::from_dict(meta_dict);
        metadata.set_outlier(outlier);
        if (stream_ordering.has_value() && *stream_ordering != 0) {
          metadata.set_stream_ordering(*stream_ordering);
        }
        if (received_ts.has_value()) {
          metadata.set_received_ts(*received_ts);
        }
        if (instance_name.has_value()) {
          metadata.set_instance_name(*instance_name);
        }
        if (rejected_reason.has_value()) {
          metadata.set_rejected_reason(*rejected_reason);
        }
        if (redacter.has_value()) {
          metadata.set_redacted_by(*redacter);
        }

        auto ev = pcp::events::make_event_from_dict(
            event_dict, *rv, std::move(metadata), rejected_reason);

        if (redacter.has_value() &&
            redact_behaviour != EventRedactBehaviour::as_is) {
          if (redact_behaviour == EventRedactBehaviour::block) {
            continue;
          }
          if (!ev->is_redacted()) {
            ev = pcp::events::redact_event(*ev);
          }
        }
        result.emplace(ev_id, std::move(ev));
      }
    }
  });

  return result;
}

std::vector<pcp::events::EventPtr>
EventFederationWorkerStore::get_events_as_list(
    const std::vector<std::string>& event_ids,
    EventRedactBehaviour redact_behaviour,
    bool allow_rejected) {
  const auto event_map = get_events(event_ids, redact_behaviour, allow_rejected);
  std::vector<pcp::events::EventPtr> out;
  out.reserve(event_ids.size());
  for (const auto& id : event_ids) {
    const auto it = event_map.find(id);
    if (it != event_map.end() && it->second) {
      out.push_back(it->second);
    }
  }
  return out;
}

// ============================================================================
// EventFederationStore (event_federation.py:2564-2639)
// ============================================================================

EventFederationStore::EventFederationStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    util::NotifyReplicationCallback notify_replication,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database,
                   db_conn,
                   clock,
                   config,
                   cache_invalidation_stream),
      CacheInvalidationWorkerStore(database,
                                   db_conn,
                                   clock,
                                   config,
                                   updates,
                                   notify_replication,
                                   cache_invalidation_stream),
      TransactionWorkerStore(database,
                             db_conn,
                             clock,
                             config,
                             updates,
                             notify_replication,
                             cache_invalidation_stream),
      EventFederationWorkerStore(std::move(database),
                                 db_conn,
                                 clock,
                                 config,
                                 updates,
                                 std::move(notify_replication),
                                 std::move(cache_invalidation_stream)),
      updates_(updates) {
  if (updates_ != nullptr) {
    register_background_updates(*updates_);
  }
}

EventFederationStore::EventFederationStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::string instance_name,
    bool run_background_tasks,
    BackgroundUpdater* updates,
    util::NotifyReplicationCallback notify_replication,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database,
                   clock,
                   server_name,
                   cache_invalidation_stream),
      CacheInvalidationWorkerStore(database,
                                   clock,
                                   server_name,
                                   instance_name,
                                   run_background_tasks,
                                   updates,
                                   notify_replication,
                                   cache_invalidation_stream),
      TransactionWorkerStore(database,
                             clock,
                             server_name,
                             instance_name,
                             run_background_tasks,
                             updates,
                             notify_replication,
                             cache_invalidation_stream),
      EventFederationWorkerStore(std::move(database),
                                 clock,
                                 std::move(server_name),
                                 std::move(instance_name),
                                 run_background_tasks,
                                 updates,
                                 std::move(notify_replication),
                                 std::move(cache_invalidation_stream)),
      updates_(updates) {
  if (updates_ != nullptr) {
    register_background_updates(*updates_);
  }
}

void EventFederationStore::register_background_updates(
    BackgroundUpdater& updates) {
  updates_ = &updates;
  EventFederationWorkerStore::register_background_updates(updates);
  updates.register_background_update_handler(
      std::string(EVENT_AUTH_STATE_ONLY),
      [this](const pcp::Json& progress, std::int64_t batch_size) {
        return background_delete_non_state_event_auth(progress, batch_size);
      });
}

std::int64_t EventFederationStore::background_delete_non_state_event_auth(
    const pcp::Json& progress,
    std::int64_t batch_size) {
  const bool has_more = db_pool_->run_interaction(
      std::string(EVENT_AUTH_STATE_ONLY),
      [this, &progress, batch_size](LoggingTransaction& txn) -> bool {
        std::optional<std::int64_t> target_min_stream_id;
        std::optional<std::int64_t> max_stream_id;

        if (progress.is_object()) {
          if (progress.contains("target_min_stream_id_inclusive") &&
              progress["target_min_stream_id_inclusive"].is_number_integer()) {
            const std::int64_t v =
                progress["target_min_stream_id_inclusive"].get<std::int64_t>();
            if (v != 0) {
              target_min_stream_id = v;
            }
          }
          if (progress.contains("max_stream_id_exclusive") &&
              progress["max_stream_id_exclusive"].is_number_integer()) {
            const std::int64_t v =
                progress["max_stream_id_exclusive"].get<std::int64_t>();
            if (v != 0) {
              max_stream_id = v;
            }
          }
        }

        if (!target_min_stream_id.has_value() || !max_stream_id.has_value()) {
          txn.execute("SELECT COALESCE(MIN(stream_ordering), 0) FROM events");
          const auto min_rows = txn.fetchall();
          target_min_stream_id =
              (!min_rows.empty() && !min_rows[0].empty())
                  ? sql_as_int(min_rows[0][0], 0)
                  : 0;

          txn.execute("SELECT COALESCE(MAX(stream_ordering), 0) FROM events");
          const auto max_rows = txn.fetchall();
          max_stream_id = (!max_rows.empty() && !max_rows[0].empty())
                              ? sql_as_int(max_rows[0][0], 0)
                              : 0;
        }

        const std::int64_t min_stream_id = *max_stream_id - batch_size;

        constexpr std::string_view kDeleteSql = R"SQL(
            DELETE FROM event_auth
            WHERE event_id IN (
                SELECT event_id FROM events
                LEFT JOIN state_events AS se USING (room_id, event_id)
                WHERE ? <= stream_ordering AND stream_ordering < ?
                    AND se.state_key IS NULL
            )
        )SQL";
        txn.execute(kDeleteSql,
                    {SqlValue(min_stream_id), SqlValue(*max_stream_id)});

        const pcp::Json new_progress = {
            {"target_min_stream_id_inclusive", *target_min_stream_id},
            {"max_stream_id_exclusive", min_stream_id},
        };

        if (updates_ != nullptr) {
          updates_->background_update_progress_txn(
              txn, EVENT_AUTH_STATE_ONLY, new_progress);
        }

        return min_stream_id >= *target_min_stream_id;
      });

  if (!has_more && updates_ != nullptr) {
    updates_->end_background_update(EVENT_AUTH_STATE_ONLY);
  }

  return batch_size;
}

}  // namespace pcp::storage::main
