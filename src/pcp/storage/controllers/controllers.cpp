// Реализация высокоуровневых контроллеров хранилища PCP Server:
// StateStorageController, EventPersistQueue, EventsPersistenceStorageController,
// PurgeEventsStorageController, StatsStorageController и StorageControllers.
// Перевод synapse/storage/controllers/{__init__.py,state.py,persist_events.py,
// purge_events.py,stats.py} Matrix Synapse v1.167.1 в C++23.

#include "pcp/storage/controllers/controllers.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <sstream>
#include <stdexcept>

namespace pcp::storage::controllers {

namespace {

std::shared_ptr<pcp::logging::Logger> state_ctrl_logger() {
  return pcp::logging::get_logger("synapse.storage.controllers.state");
}

std::shared_ptr<pcp::logging::Logger> persist_logger() {
  return pcp::logging::get_logger("synapse.storage.controllers.persist_events");
}

std::shared_ptr<pcp::logging::Logger> purge_logger() {
  return pcp::logging::get_logger("synapse.storage.controllers.purge_events");
}

// Проверяет, поддерживают ли все события в пакете MSC4242 State DAG.
bool all_supports_msc4242_state_dag(
    const std::vector<EventPersistencePair>& pairs) noexcept {
  if (pairs.empty()) {
    return false;
  }
  for (const auto& [ev, _] : pairs) {
    if (ev == nullptr || !pcp::events::supports_msc4242_state_dag(*ev)) {
      return false;
    }
  }
  return true;
}

// Стандартная проверка принадлежности ID локальному серверу по домену после ':'.
bool default_is_mine_id(std::string_view server_name, std::string_view id) {
  const auto colon = id.find(':');
  if (colon == std::string_view::npos || colon + 1 >= id.size()) {
    return false;
  }
  return id.substr(colon + 1) == server_name;
}

// Преобразует множество или вектор строк в SqlParams.
template <typename Range>
SqlParams str_range_to_sql_params(const Range& items) {
  SqlParams params;
  params.reserve(items.size());
  for (const auto& s : items) {
    params.emplace_back(s);
  }
  return params;
}

// Рекурсивная сборка auth_chain для одного набора стартовых событий.
std::set<std::string> collect_auth_chain_ids_txn(
    LoggingTransaction& txn, const std::set<std::string>& start_events) {
  std::set<std::string> visited = start_events;
  std::vector<std::string> frontier(start_events.begin(), start_events.end());

  while (!frontier.empty()) {
    std::vector<std::string> next_frontier;
    for (const auto& chunk : pcp::util::batch_iter(frontier, 500)) {
      auto [clause, params] = txn.make_in_list_sql_clause("event_id", chunk);
      txn.execute("SELECT auth_id FROM event_auth WHERE " + clause, params);
      for (const auto& row : txn.fetchall()) {
        if (row.empty() || sql_is_null(row[0])) {
          continue;
        }
        std::string auth_id = sql_as_str(row[0]);
        if (visited.insert(auth_id).second) {
          next_frontier.push_back(std::move(auth_id));
        }
      }
    }
    frontier = std::move(next_frontier);
  }
  return visited;
}

}  // namespace

// ============================================================================
// Метрики Prometheus (persist_events.py)
// ============================================================================

pcp::metrics::Counter& state_delta_counter() {
  static pcp::metrics::Counter metric(
      "synapse_storage_events_state_delta",
      "",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

pcp::metrics::Counter& state_delta_single_event_counter() {
  static pcp::metrics::Counter metric(
      "synapse_storage_events_state_delta_single_event",
      "",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

pcp::metrics::Counter& state_delta_reuse_delta_counter() {
  static pcp::metrics::Counter metric(
      "synapse_storage_events_state_delta_reuse_delta",
      "",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

pcp::metrics::Histogram& forward_extremities_counter() {
  static pcp::metrics::Histogram metric(
      "synapse_storage_events_forward_extremities_persisted",
      "Number of forward extremities for each new event",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)},
      {1.0, 2.0, 3.0, 5.0, 7.0, 10.0, 15.0, 20.0, 50.0, 100.0, 200.0, 500.0});
  return metric;
}

pcp::metrics::Histogram& stale_forward_extremities_counter() {
  static pcp::metrics::Histogram metric(
      "synapse_storage_events_stale_forward_extremities_persisted",
      "Number of unchanged forward extremities for each new event",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)},
      {0.0, 1.0, 2.0, 3.0, 5.0, 7.0, 10.0, 15.0, 20.0, 50.0, 100.0, 200.0, 500.0});
  return metric;
}

pcp::metrics::Histogram& msc4242_state_dag_forward_extremities_counter() {
  static pcp::metrics::Histogram metric(
      "synapse_storage_msc4242_state_dag_forward_extremities_persisted",
      "Number of forward extremities for each new event in the state DAG",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)},
      {1.0, 2.0, 3.0, 5.0, 7.0, 10.0, 15.0, 20.0, 50.0, 100.0, 200.0, 500.0});
  return metric;
}

pcp::metrics::Counter& state_resolutions_during_persistence() {
  static pcp::metrics::Counter metric(
      "synapse_storage_events_state_resolutions_during_persistence",
      "Number of times we had to do state res to calculate new current state",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

pcp::metrics::Counter& potential_times_prune_extremities() {
  static pcp::metrics::Counter metric(
      "synapse_storage_events_potential_times_prune_extremities",
      "Number of times we might be able to prune extremities",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

pcp::metrics::Counter& times_pruned_extremities() {
  static pcp::metrics::Counter metric(
      "synapse_storage_events_times_pruned_extremities",
      "Number of times we were actually be able to prune extremities",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

// ============================================================================
// MainStoreBackend
// ============================================================================

MainStoreBackend::MainStoreBackend(
    std::shared_ptr<pcp::storage::main::StateStore> state_store,
    std::shared_ptr<pcp::storage::main::StateDeltasStore> state_deltas_store)
    : state_store_(std::move(state_store)),
      state_deltas_store_(std::move(state_deltas_store)),
      joined_hosts_cache_(
          pcp::util::caches::LruCacheOptions<
              std::string, std::shared_ptr<JoinedHostsCache>>{
              .max_size = 10000,
              .clock = state_store_ ? &state_store_->clock() : nullptr,
              .server_name = state_store_ ? state_store_->server_name()
                                          : std::string("localhost"),
              .cache_name = std::string("_get_joined_hosts_cache"),
              .size_callback =
                  [](const std::shared_ptr<JoinedHostsCache>& c) -> std::size_t {
                return c ? c->size() : 0;
              },
              .metrics_collection_callback = nullptr,
              .apply_cache_factor_from_config = true,
              .prune_unread_entries = true,
              .extra_index_cb = nullptr,
          }) {}

pcp::state::EventMap MainStoreBackend::get_events(
    const std::vector<std::string>& event_ids, bool allow_rejected) {
  return get_events_ext(
      event_ids, allow_rejected, /*get_prev_content=*/false, EventRedactBehaviour::Redact);
}

pcp::state::EventMap MainStoreBackend::get_events_ext(
    const std::vector<std::string>& event_ids,
    bool allow_rejected,
    bool /*get_prev_content*/,
    EventRedactBehaviour redact_behaviour) {
  if (event_ids.empty()) {
    return {};
  }
  if (state_store_->hooks().get_events) {
    return state_store_->hooks().get_events(event_ids, allow_rejected);
  }

  pcp::state::EventMap result;
  for (const auto& chunk : pcp::util::batch_iter(event_ids, 500)) {
    auto rows = state_store_->db_pool().run_interaction(
        "main_backend_get_events",
        [&](LoggingTransaction& txn) {
          auto [clause, params] =
              txn.make_in_list_sql_clause("ej.event_id", chunk);
          txn.execute(
              "SELECT ej.event_id, ej.json, ej.internal_metadata, "
              "       r.room_version, rej.reason, e.stream_ordering, "
              "       e.outlier, e.received_ts, e.instance_name "
              "FROM event_json AS ej "
              "INNER JOIN rooms AS r ON r.room_id = ej.room_id "
              "LEFT JOIN events AS e ON e.event_id = ej.event_id "
              "LEFT JOIN rejections AS rej ON rej.event_id = ej.event_id "
              "WHERE " +
                  clause,
              params);
          return txn.fetchall();
        });

    for (const auto& row : rows) {
      if (row.size() < 9) {
        continue;
      }
      const auto rejection_reason = sql_as_opt_str(row[4]);
      if (!allow_rejected && rejection_reason.has_value()) {
        continue;
      }
      const std::string ev_id = sql_as_str(row[0]);
      const std::string json_str = sql_as_str(row[1]);
      const std::string ver_id = sql_as_str(row[3]);
      const auto version = pcp::api::RoomVersion::from_str(ver_id)
                               .value_or(pcp::api::RoomVersions::V1);

      pcp::events::EventInternalMetadata meta;
      if (!sql_is_null(row[2])) {
        const auto meta_json = pcp::storage::db_to_json(row[2]);
        if (meta_json.is_object()) {
          meta = pcp::events::EventInternalMetadata::from_dict(meta_json);
        }
      }
      if (!sql_is_null(row[5])) {
        const auto so = sql_as_int(row[5]);
        if (so != 0) {
          meta.set_stream_ordering(so);
        }
      }
      if (!sql_is_null(row[6])) {
        meta.set_outlier(sql_as_bool(row[6]));
      }
      if (!sql_is_null(row[7])) {
        meta.set_received_ts(sql_as_int(row[7]));
      }
      if (auto inst = sql_as_opt_str(row[8]); inst.has_value()) {
        meta.set_instance_name(std::move(inst));
      }
      if (rejection_reason.has_value()) {
        meta.set_rejected_reason(rejection_reason);
      }

      auto ev = pcp::events::make_event_from_json(
          json_str, version, std::move(meta), rejection_reason);
      if (redact_behaviour == EventRedactBehaviour::Block && ev->is_redacted()) {
        continue;
      }
      if (redact_behaviour == EventRedactBehaviour::Redact && ev->is_redacted()) {
        ev = pcp::events::redact_event(*ev);
      }
      result.emplace(ev_id, std::move(ev));
    }
  }
  return result;
}

pcp::events::EventPtr MainStoreBackend::get_event(const std::string& event_id,
                                                  bool allow_none) {
  if (state_store_->hooks().get_event) {
    return state_store_->hooks().get_event(event_id, allow_none);
  }
  auto events = get_events({event_id}, /*allow_rejected=*/false);
  auto it = events.find(event_id);
  if (it != events.end() && it->second != nullptr) {
    return it->second;
  }
  if (allow_none) {
    return nullptr;
  }
  throw pcp::api::NotFoundError("Could not find event " + event_id);
}

pcp::state::StateDifference MainStoreBackend::get_auth_chain_difference_extended(
    const std::string& /*room_id*/,
    const std::vector<std::set<std::string>>& state_sets,
    const std::optional<std::set<std::string>>& conflicted_state,
    const std::optional<std::set<std::string>>&
        additional_backwards_reachable_conflicted_events) {
  pcp::state::StateDifference diff;
  if (state_sets.empty() && !conflicted_state.has_value()) {
    return diff;
  }

  state_store_->db_pool().run_interaction(
      "get_auth_chain_difference_extended",
      [&](LoggingTransaction& txn) {
        if (!state_sets.empty()) {
          std::vector<std::set<std::string>> chains;
          chains.reserve(state_sets.size());
          for (const auto& s : state_sets) {
            chains.push_back(collect_auth_chain_ids_txn(txn, s));
          }

          std::set<std::string> union_all;
          std::set<std::string> intersection_all = chains.front();
          for (const auto& c : chains) {
            union_all.insert(c.begin(), c.end());
            std::set<std::string> next_inter;
            for (const auto& ev : intersection_all) {
              if (c.contains(ev)) {
                next_inter.insert(ev);
              }
            }
            intersection_all = std::move(next_inter);
          }

          for (const auto& ev : union_all) {
            if (!intersection_all.contains(ev)) {
              diff.auth_difference.insert(ev);
            }
          }
        }

        if (conflicted_state.has_value() && !conflicted_state->empty()) {
          std::set<std::string> seeds = *conflicted_state;
          if (additional_backwards_reachable_conflicted_events.has_value()) {
            seeds.insert(
                additional_backwards_reachable_conflicted_events->begin(),
                additional_backwards_reachable_conflicted_events->end());
          }
          diff.conflicted_subgraph = collect_auth_chain_ids_txn(txn, seeds);
        }
      });

  return diff;
}

std::unordered_map<std::string, bool> MainStoreBackend::get_partial_state_events(
    const std::vector<std::string>& event_ids) {
  std::unordered_map<std::string, bool> result;
  if (event_ids.empty()) {
    return result;
  }
  result.reserve(event_ids.size());
  for (const auto& ev_id : event_ids) {
    result.emplace(ev_id, false);
  }

  const auto rows = state_store_->db_pool().simple_select_many_batch(
      "partial_state_events",
      "event_id",
      str_range_to_sql_params(event_ids),
      {"event_id"},
      {},
      "get_partial_state_events");
  for (const auto& row : rows) {
    if (!row.empty()) {
      result[sql_as_str(row[0])] = true;
    }
  }
  return result;
}

std::string MainStoreBackend::get_room_version_id(const std::string& room_id) {
  return state_store_->get_room_version_id(room_id);
}

pcp::state::StateMap MainStoreBackend::get_partial_current_state_ids(
    const std::string& room_id) {
  return state_store_->get_partial_current_state_ids(room_id);
}

pcp::types::StateMap<std::string>
MainStoreBackend::get_partial_current_state_ids_with_callback(
    const std::string& room_id,
    const pcp::util::caches::InvalidationCallback& on_invalidate) {
  return state_store_->get_partial_current_state_ids(room_id, on_invalidate);
}

pcp::storage::main::StateMapWrapper
MainStoreBackend::get_partial_filtered_current_state_ids(
    const std::string& room_id, const pcp::types::StateFilter& state_filter) {
  return state_store_->get_partial_filtered_current_state_ids(
      room_id, state_filter);
}

std::unordered_map<std::string, std::int64_t>
MainStoreBackend::_get_state_group_for_events(
    const std::vector<std::string>& event_ids) {
  return state_store_->_get_state_group_for_events(event_ids);
}

std::unordered_map<std::string, pcp::events::EventMetadata>
MainStoreBackend::get_metadata_for_events(
    const std::vector<std::string>& event_ids) {
  return state_store_->get_metadata_for_events(event_ids);
}

std::set<std::int64_t> MainStoreBackend::get_referenced_state_groups(
    const std::set<std::int64_t>& state_groups) {
  return state_store_->get_referenced_state_groups(state_groups);
}

std::pair<std::int64_t, std::vector<pcp::storage::main::StateDelta>>
MainStoreBackend::get_partial_current_state_deltas(std::int64_t prev_stream_id,
                                                   std::int64_t max_stream_id,
                                                   std::int64_t limit) {
  if (state_deltas_store_ == nullptr) {
    return {max_stream_id, {}};
  }
  return state_deltas_store_->get_partial_current_state_deltas(
      prev_stream_id, max_stream_id, limit);
}

bool MainStoreBackend::is_partial_state_room(const std::string& room_id) {
  const auto val = state_store_->db_pool().simple_select_one_onecol(
      "partial_state_rooms",
      SqlKeyValues{{"room_id", room_id}},
      "room_id",
      /*allow_none=*/true,
      "is_partial_state_room");
  return val.has_value() && !sql_is_null(*val);
}

std::optional<std::string>
MainStoreBackend::get_last_event_id_in_room_before_stream_ordering(
    const std::string& room_id, const pcp::types::RoomStreamToken& end_token) {
  return state_store_->db_pool().run_interaction(
      "get_last_event_id_in_room_before_stream_ordering",
      [&](LoggingTransaction& txn) -> std::optional<std::string> {
        if (end_token.topological.has_value()) {
          txn.execute(
              "SELECT event_id FROM events "
              "WHERE room_id = ? AND NOT outlier "
              "  AND (topological_ordering < ? OR "
              "       (topological_ordering = ? AND stream_ordering <= ?)) "
              "ORDER BY topological_ordering DESC, stream_ordering DESC "
              "LIMIT 1",
              {room_id,
               *end_token.topological,
               *end_token.topological,
               end_token.stream});
        } else {
          txn.execute(
              "SELECT event_id FROM events "
              "WHERE room_id = ? AND NOT outlier AND stream_ordering <= ? "
              "ORDER BY topological_ordering DESC, stream_ordering DESC "
              "LIMIT 1",
              {room_id, end_token.get_max_stream_pos()});
        }
        const auto row = txn.fetchone();
        if (!row.has_value() || row->empty() || sql_is_null((*row)[0])) {
          return std::nullopt;
        }
        return sql_as_str((*row)[0]);
      });
}

std::set<std::string> MainStoreBackend::get_current_hosts_in_room(
    const std::string& room_id) {
  return state_store_->db_pool().run_interaction(
      "get_current_hosts_in_room",
      [&](LoggingTransaction& txn) {
        txn.execute(
            "SELECT state_key FROM current_state_events "
            "WHERE room_id = ? AND type = ? AND membership = ?",
            {room_id,
             std::string(pcp::api::EventTypes::Member),
             std::string(pcp::api::Membership::JOIN)});
        std::set<std::string> hosts;
        for (const auto& row : txn.fetchall()) {
          if (row.empty() || sql_is_null(row[0])) {
            continue;
          }
          const std::string user_id = sql_as_str(row[0]);
          const auto colon = user_id.find(':');
          if (colon != std::string::npos && colon + 1 < user_id.size()) {
            hosts.insert(user_id.substr(colon + 1));
          }
        }
        return hosts;
      });
}

std::vector<std::string> MainStoreBackend::get_current_hosts_in_room_ordered(
    const std::string& room_id) {
  return state_store_->db_pool().run_interaction(
      "get_current_hosts_in_room_ordered",
      [&](LoggingTransaction& txn) {
        txn.execute(
            "SELECT c.state_key, COALESCE(e.depth, 0) "
            "FROM current_state_events AS c "
            "LEFT JOIN events AS e ON e.event_id = c.event_id "
            "WHERE c.room_id = ? AND c.type = ? AND c.membership = ? "
            "ORDER BY COALESCE(e.depth, 0) ASC",
            {room_id,
             std::string(pcp::api::EventTypes::Member),
             std::string(pcp::api::Membership::JOIN)});
        std::vector<std::string> ordered;
        std::unordered_set<std::string> seen;
        for (const auto& row : txn.fetchall()) {
          if (row.empty() || sql_is_null(row[0])) {
            continue;
          }
          const std::string user_id = sql_as_str(row[0]);
          const auto colon = user_id.find(':');
          if (colon != std::string::npos && colon + 1 < user_id.size()) {
            std::string host = user_id.substr(colon + 1);
            if (seen.insert(host).second) {
              ordered.push_back(std::move(host));
            }
          }
        }
        return ordered;
      });
}

std::optional<std::set<std::string>>
MainStoreBackend::get_partial_state_servers_at_join(
    const std::string& room_id) {
  if (!is_partial_state_room(room_id)) {
    return std::nullopt;
  }
  const auto rows = state_store_->db_pool().simple_select_list(
      "partial_state_rooms_servers",
      SqlKeyValues{{"room_id", room_id}},
      {"server_name"},
      "get_partial_state_servers_at_join");
  std::set<std::string> servers;
  for (const auto& row : rows) {
    if (!row.empty() && !sql_is_null(row[0])) {
      servers.insert(sql_as_str(row[0]));
    }
  }
  return servers;
}

std::unordered_map<std::string, pcp::storage::ProfileInfo>
MainStoreBackend::get_users_in_room_with_profiles(const std::string& room_id) {
  return state_store_->db_pool().run_interaction(
      "get_users_in_room_with_profiles",
      [&](LoggingTransaction& txn) {
        txn.execute(
            "SELECT m.user_id, m.display_name, m.avatar_url "
            "FROM current_state_events AS c "
            "INNER JOIN room_memberships AS m ON m.event_id = c.event_id "
            "WHERE c.room_id = ? AND c.type = ? AND c.membership = ?",
            {room_id,
             std::string(pcp::api::EventTypes::Member),
             std::string(pcp::api::Membership::JOIN)});
        std::unordered_map<std::string, pcp::storage::ProfileInfo> out;
        for (const auto& row : txn.fetchall()) {
          if (row.size() < 3 || sql_is_null(row[0])) {
            continue;
          }
          pcp::storage::ProfileInfo info;
          info.display_name = sql_as_opt_str(row[1]);
          info.avatar_url = sql_as_opt_str(row[2]);
          out.emplace(sql_as_str(row[0]), std::move(info));
        }
        return out;
      });
}

std::shared_ptr<JoinedHostsCache> MainStoreBackend::_get_joined_hosts_cache(
    const std::string& room_id) {
  if (auto cached = joined_hosts_cache_.get(room_id); cached.has_value()) {
    return *cached;
  }
  auto entry = std::make_shared<JoinedHostsCache>();
  joined_hosts_cache_.set(room_id, entry);
  return entry;
}

std::unordered_map<std::string, std::string>
MainStoreBackend::_get_approximate_current_memberships_in_room(
    const std::string& room_id) {
  const auto rows = state_store_->db_pool().simple_select_list(
      "current_state_events",
      SqlKeyValues{
          {"room_id", room_id},
          {"type", std::string(pcp::api::EventTypes::Member)},
      },
      {"event_id", "membership"},
      "_get_approximate_current_memberships_in_room");

  std::unordered_map<std::string, std::string> memberships;
  memberships.reserve(rows.size());
  for (const auto& row : rows) {
    if (row.size() >= 2 && !sql_is_null(row[0]) && !sql_is_null(row[1])) {
      memberships.emplace(sql_as_str(row[0]), sql_as_str(row[1]));
    }
  }
  return memberships;
}

std::vector<std::string> MainStoreBackend::get_joined_user_ids_from_state(
    const std::string& /*room_id*/,
    const pcp::types::StateMap<std::string>& state_map) {
  if (state_map.empty()) {
    return {};
  }

  std::vector<std::string> event_ids;
  event_ids.reserve(state_map.size());
  for (const auto& [key, ev_id] : state_map) {
    if (key.first == pcp::api::EventTypes::Member) {
      event_ids.push_back(ev_id);
    }
  }
  if (event_ids.empty()) {
    return {};
  }

  const auto rows = state_store_->db_pool().simple_select_many_batch(
      "room_memberships",
      "event_id",
      str_range_to_sql_params(event_ids),
      {"user_id"},
      SqlKeyValues{{"membership", std::string(pcp::api::Membership::JOIN)}},
      "get_joined_user_ids_from_state");

  std::vector<std::string> joined_users;
  joined_users.reserve(rows.size());
  for (const auto& row : rows) {
    if (!row.empty() && !sql_is_null(row[0])) {
      joined_users.push_back(sql_as_str(row[0]));
    }
  }
  return joined_users;
}

std::unordered_map<std::string, std::string>
MainStoreBackend::get_already_persisted_events(
    const std::vector<pcp::events::EventPtr>& events) {
  std::unordered_map<std::string, std::string> replaced;
  for (const auto& ev : events) {
    if (ev == nullptr) {
      continue;
    }
    const auto txn_id = ev->internal_metadata().txn_id();
    if (!txn_id.has_value() || txn_id->empty()) {
      continue;
    }

    auto existing = state_store_->db_pool().run_interaction(
        "get_already_persisted_event_txn_id",
        [&](LoggingTransaction& txn) -> std::optional<std::string> {
          txn.execute(
              "SELECT event_id FROM event_txn_id "
              "WHERE room_id = ? AND user_id = ? AND txn_id = ? "
              "LIMIT 1",
              {ev->room_id(), ev->sender(), *txn_id});
          const auto row = txn.fetchone();
          if (!row.has_value() || row->empty() || sql_is_null((*row)[0])) {
            return std::nullopt;
          }
          return sql_as_str((*row)[0]);
        });

    if (existing.has_value() && *existing != ev->event_id()) {
      replaced.emplace(ev->event_id(), std::move(*existing));
    }
  }
  return replaced;
}

std::set<std::string> MainStoreBackend::have_seen_events(
    const std::string& room_id, const std::vector<std::string>& event_ids) {
  if (event_ids.empty()) {
    return {};
  }

  const auto rows = state_store_->db_pool().simple_select_many_batch(
      "events",
      "event_id",
      str_range_to_sql_params(event_ids),
      {"event_id"},
      SqlKeyValues{{"room_id", room_id}},
      "have_seen_events");

  std::set<std::string> seen;
  for (const auto& row : rows) {
    if (!row.empty() && !sql_is_null(row[0])) {
      seen.insert(sql_as_str(row[0]));
    }
  }
  return seen;
}

std::set<std::string> MainStoreBackend::get_latest_event_ids_in_room(
    const std::string& room_id) {
  const auto rows = state_store_->db_pool().simple_select_list(
      "event_forward_extremities",
      SqlKeyValues{{"room_id", room_id}},
      {"event_id"},
      "get_latest_event_ids_in_room");

  std::set<std::string> extremities;
  for (const auto& row : rows) {
    if (!row.empty() && !sql_is_null(row[0])) {
      extremities.insert(sql_as_str(row[0]));
    }
  }
  return extremities;
}

std::set<std::string> MainStoreBackend::get_state_dag_extremities(
    const std::string& room_id) {
  const auto rows = state_store_->db_pool().simple_select_list(
      "msc4242_state_dag_forward_extremities",
      SqlKeyValues{{"room_id", room_id}},
      {"event_id"},
      "get_state_dag_extremities");

  std::set<std::string> extremities;
  for (const auto& row : rows) {
    if (!row.empty() && !sql_is_null(row[0])) {
      extremities.insert(sql_as_str(row[0]));
    }
  }
  return extremities;
}

pcp::types::RoomStreamToken MainStoreBackend::get_room_max_token() {
  const std::int64_t max_pos = state_store_->db_pool().run_interaction(
      "get_room_max_token",
      [](LoggingTransaction& txn) -> std::int64_t {
        txn.execute("SELECT COALESCE(MAX(stream_ordering), 0) FROM events");
        const auto row = txn.fetchone();
        if (!row.has_value() || row->empty() || sql_is_null((*row)[0])) {
          return 0;
        }
        return sql_as_int((*row)[0]);
      });
  return pcp::types::RoomStreamToken(max_pos);
}

std::unordered_map<std::string, std::optional<MembershipInfo>>
MainStoreBackend::get_membership_from_event_ids(
    const std::vector<std::string>& event_ids) {
  std::unordered_map<std::string, std::optional<MembershipInfo>> result;
  if (event_ids.empty()) {
    return result;
  }

  const auto rows = state_store_->db_pool().simple_select_many_batch(
      "room_memberships",
      "event_id",
      str_range_to_sql_params(event_ids),
      {"event_id", "membership", "user_id"},
      {},
      "get_membership_from_event_ids");

  for (const auto& row : rows) {
    if (row.size() < 3 || sql_is_null(row[0])) {
      continue;
    }
    result.emplace(
        sql_as_str(row[0]),
        MembershipInfo{
            .membership = sql_as_str(row[1]),
            .user_id = sql_as_str(row[2]),
        });
  }
  return result;
}

bool MainStoreBackend::is_local_host_in_room_ignoring_users(
    const std::string& room_id,
    const std::vector<std::string>& users_to_ignore) {
  return state_store_->db_pool().run_interaction(
      "is_local_host_in_room_ignoring_users",
      [&](LoggingTransaction& txn) -> bool {
        SqlParams params;
        params.emplace_back(room_id);
        params.emplace_back(std::string(pcp::api::Membership::JOIN));
        std::string sql =
            "SELECT user_id FROM local_current_membership "
            "WHERE room_id = ? AND membership = ?";
        if (!users_to_ignore.empty()) {
          auto [clause, clause_params] = txn.make_in_list_sql_clause(
              "user_id", users_to_ignore, /*negative=*/true);
          sql += " AND " + clause;
          params.insert(params.end(), clause_params.begin(), clause_params.end());
        }
        sql += " LIMIT 1";
        txn.execute(sql, params);
        return txn.fetchone().has_value();
      });
}

void MainStoreBackend::purge_room(const std::string& room_id) {
  state_store_->db_pool().run_interaction(
      "purge_room_main_fallback",
      [&](LoggingTransaction& txn) {
        const std::array<std::string_view, 7> tables{
            "current_state_events",
            "event_forward_extremities",
            "event_backward_extremities",
            "room_memberships",
            "local_current_membership",
            "events",
            "rooms",
        };
        for (const auto table : tables) {
          txn.simple_delete_txn(table, SqlKeyValues{{"room_id", room_id}});
        }
      });
  state_store_->invalidate_partial_current_state_ids(room_id);
  state_store_->invalidate_current_state_event_id(room_id);
  state_store_->invalidate_room_version_id(room_id);
  state_store_->invalidate_room_type(room_id);
  state_store_->invalidate_room_encryption(room_id);
}

std::set<std::int64_t> MainStoreBackend::purge_history(
    const std::string& room_id,
    const std::string& token,
    bool delete_local_events) {
  const auto parsed =
      pcp::types::RoomStreamToken::parse_without_resolver(token);
  const auto [topo_ordering, stream_ordering] = parsed.as_historical_tuple();

  return state_store_->db_pool().run_interaction(
      "purge_history_main_fallback",
      [&](LoggingTransaction& txn) {
        txn.execute(
            "SELECT DISTINCT etsg.state_group "
            "FROM events AS e "
            "INNER JOIN event_to_state_groups AS etsg ON etsg.event_id = e.event_id "
            "WHERE e.room_id = ? "
            "  AND (e.topological_ordering < ? OR "
            "       (e.topological_ordering = ? AND e.stream_ordering < ?))",
            {room_id, topo_ordering, topo_ordering, stream_ordering});

        std::set<std::int64_t> affected_state_groups;
        for (const auto& row : txn.fetchall()) {
          if (!row.empty() && !sql_is_null(row[0])) {
            affected_state_groups.insert(sql_as_int(row[0]));
          }
        }

        if (delete_local_events) {
          txn.execute(
              "DELETE FROM event_to_state_groups "
              "WHERE event_id IN ("
              "    SELECT event_id FROM events "
              "    WHERE room_id = ? "
              "      AND (topological_ordering < ? OR "
              "           (topological_ordering = ? AND stream_ordering < ?))"
              ")",
              {room_id, topo_ordering, topo_ordering, stream_ordering});
        }
        return affected_state_groups;
      });
}

// ============================================================================
// PersistEventsStoreBackend (резервные SQL-реализации вспомогательных запросов)
// ============================================================================

std::set<std::string> PersistEventsStoreBackend::_get_events_which_are_prevs(
    const std::set<std::string>& event_ids) {
  if (event_ids.empty() || db_pool_ == nullptr) {
    return {};
  }

  const auto rows = db_pool_->simple_select_many_batch(
      "event_edges",
      "prev_event_id",
      str_range_to_sql_params(event_ids),
      {"prev_event_id"},
      {},
      "_get_events_which_are_prevs");

  std::set<std::string> result;
  for (const auto& row : rows) {
    if (!row.empty() && !sql_is_null(row[0])) {
      result.insert(sql_as_str(row[0]));
    }
  }
  return result;
}

std::set<std::string> PersistEventsStoreBackend::_get_prevs_before_rejected(
    const std::vector<std::string>& event_ids, bool include_soft_failed) {
  if (event_ids.empty() || db_pool_ == nullptr) {
    return {};
  }

  return db_pool_->run_interaction(
      "_get_prevs_before_rejected",
      [&](LoggingTransaction& txn) {
        std::set<std::string> rejected_or_soft_failed;
        std::vector<std::string> frontier = event_ids;
        std::set<std::string> seen(event_ids.begin(), event_ids.end());

        while (!frontier.empty()) {
          std::vector<std::string> next_frontier;
          for (const auto& chunk : pcp::util::batch_iter(frontier, 500)) {
            auto [clause, params] =
                txn.make_in_list_sql_clause("e.event_id", chunk);
            std::string sql =
                "SELECT e.event_id, rej.event_id, e.soft_failed "
                "FROM events AS e "
                "LEFT JOIN rejections AS rej ON rej.event_id = e.event_id "
                "WHERE " +
                clause;
            txn.execute(sql, params);

            std::vector<std::string> to_walk;
            for (const auto& row : txn.fetchall()) {
              if (row.size() < 3) {
                continue;
              }
              const std::string ev_id = sql_as_str(row[0]);
              const bool is_rejected = !sql_is_null(row[1]);
              const bool is_soft_failed =
                  !sql_is_null(row[2]) && sql_as_bool(row[2]);
              if (is_rejected || (include_soft_failed && is_soft_failed)) {
                to_walk.push_back(ev_id);
              }
            }

            if (!to_walk.empty()) {
              auto [e_clause, e_params] =
                  txn.make_in_list_sql_clause("event_id", to_walk);
              txn.execute(
                  "SELECT prev_event_id FROM event_edges WHERE " + e_clause,
                  e_params);
              for (const auto& erow : txn.fetchall()) {
                if (erow.empty() || sql_is_null(erow[0])) {
                  continue;
                }
                std::string prev_id = sql_as_str(erow[0]);
                rejected_or_soft_failed.insert(prev_id);
                if (seen.insert(prev_id).second) {
                  next_frontier.push_back(std::move(prev_id));
                }
              }
            }
          }
          frontier = std::move(next_frontier);
        }
        return rejected_or_soft_failed;
      });
}

// ============================================================================
// StateStorageController (synapse/storage/controllers/state.py)
// ============================================================================

StateStorageController::StateStorageController(ControllerRuntime runtime,
                                               Databases stores)
    : server_name_(std::move(runtime.server_name)),
      clock_(runtime.clock),
      is_mine_id_(std::move(runtime.is_mine_id)),
      stores_(std::move(stores)),
      partial_state_events_tracker_(
          [main = stores_.main](const std::vector<std::string>& event_ids) {
            return main->get_partial_state_events(event_ids);
          }),
      partial_state_room_tracker_(
          [main = stores_.main](const std::string& room_id) {
            return main->is_partial_state_room(room_id);
          }),
      joined_host_linearizer_("_JoinedHostsCache", clock_),
      server_acl_cache_(
          pcp::util::caches::LruCacheOptions<
              std::string, std::optional<pcp::state::ServerAclEvaluator>>{
              .max_size = 1000,
              .clock = clock_,
              .server_name = server_name_,
              .cache_name = std::string("get_server_acl_for_room"),
              .size_callback = nullptr,
              .metrics_collection_callback = nullptr,
              .apply_cache_factor_from_config = true,
              .prune_unread_entries = true,
              .extra_index_cb = nullptr,
          }),
      joined_hosts_lru_cache_(
          pcp::util::caches::LruCacheOptions<JoinedHostsCacheKey,
                                             std::set<std::string>>{
              .max_size = 10000,
              .clock = clock_,
              .server_name = server_name_,
              .cache_name = std::string("_get_joined_hosts"),
              .size_callback =
                  [](const std::set<std::string>& hosts) -> std::size_t {
                return hosts.size();
              },
              .metrics_collection_callback = nullptr,
              .apply_cache_factor_from_config = true,
              .prune_unread_entries = true,
              .extra_index_cb = nullptr,
          }) {
  if (!is_mine_id_) {
    is_mine_id_ = [srv = server_name_](std::string_view id) {
      return default_is_mine_id(srv, id);
    };
  }
}

void StateStorageController::notify_event_un_partial_stated(
    std::string_view event_id) {
  partial_state_events_tracker_.notify_un_partial_stated(event_id);
}

void StateStorageController::notify_room_un_partial_stated(
    std::string_view room_id) {
  partial_state_room_tracker_.notify_un_partial_stated(room_id);
}

std::pair<std::optional<std::int64_t>, std::optional<pcp::state::StateMap>>
StateStorageController::get_state_group_delta(std::int64_t state_group_id) {
  auto scope = pcp::logging::start_active_span("get_state_group_delta");
  const auto delta = stores_.state->get_state_group_delta(state_group_id);
  return delta.as_pair();
}

std::map<std::int64_t, pcp::types::StateMap<std::string>>
StateStorageController::get_state_groups_ids(
    const std::string& room_id,
    const std::vector<std::string>& event_ids,
    bool await_full_state) {
  auto scope = pcp::logging::start_active_span("get_state_groups_ids");
  pcp::logging::tag_args({{"room_id", room_id}});

  if (event_ids.empty()) {
    return {};
  }

  const auto event_to_groups =
      get_state_group_for_events(event_ids, await_full_state);

  std::set<std::int64_t> groups;
  for (const auto& [_, sg] : event_to_groups) {
    groups.insert(sg);
  }
  return stores_.state->_get_state_for_groups(groups);
}

pcp::state::StateMap StateStorageController::get_state_ids_for_group(
    std::int64_t state_group_id,
    const std::optional<pcp::types::StateFilter>& state_filter) {
  auto scope = pcp::logging::start_active_span("get_state_ids_for_group");
  auto group_to_state =
      get_state_for_groups(std::set<std::int64_t>{state_group_id}, state_filter);
  auto it = group_to_state.find(state_group_id);
  if (it == group_to_state.end()) {
    return {};
  }
  return std::move(it->second);
}

std::map<std::int64_t, std::vector<pcp::events::EventPtr>>
StateStorageController::get_state_groups(
    const std::string& room_id, const std::vector<std::string>& event_ids) {
  auto scope = pcp::logging::start_active_span("get_state_groups");
  pcp::logging::tag_args({{"room_id", room_id}});

  if (event_ids.empty()) {
    return {};
  }

  const auto group_to_ids = get_state_groups_ids(room_id, event_ids);

  std::vector<std::string> all_state_event_ids;
  for (const auto& [_, id_map] : group_to_ids) {
    for (const auto& [__, ev_id] : id_map) {
      all_state_event_ids.push_back(ev_id);
    }
  }

  const auto state_event_map = stores_.main->get_events_ext(
      all_state_event_ids, /*allow_rejected=*/false, /*get_prev_content=*/false);

  std::map<std::int64_t, std::vector<pcp::events::EventPtr>> result;
  for (const auto& [group, event_id_map] : group_to_ids) {
    auto& vec = result[group];
    vec.reserve(event_id_map.size());
    for (const auto& [_, ev_id] : event_id_map) {
      if (auto it = state_event_map.find(ev_id); it != state_event_map.end()) {
        vec.push_back(it->second);
      }
    }
  }
  return result;
}

std::map<std::int64_t, pcp::types::StateMap<std::string>>
StateStorageController::_get_state_groups_from_groups(
    const std::vector<std::int64_t>& groups,
    const pcp::types::StateFilter& state_filter) {
  auto scope = pcp::logging::start_active_span("_get_state_groups_from_groups");
  return stores_.state->_get_state_groups_from_groups(groups, state_filter);
}

std::unordered_map<std::string, pcp::types::StateMap<pcp::events::EventPtr>>
StateStorageController::get_state_for_events(
    const std::vector<std::string>& event_ids,
    const std::optional<pcp::types::StateFilter>& state_filter_opt) {
  auto scope = pcp::logging::start_active_span("get_state_for_events");
  const pcp::types::StateFilter state_filter =
      state_filter_opt.has_value() ? *state_filter_opt
                                   : pcp::types::StateFilter::all();

  const bool await_full_state = state_filter.must_await_full_state(is_mine_id_);
  const auto event_to_groups =
      get_state_group_for_events(event_ids, await_full_state);

  std::set<std::int64_t> groups;
  for (const auto& [_, sg] : event_to_groups) {
    groups.insert(sg);
  }
  const auto group_to_state =
      stores_.state->_get_state_for_groups(groups, state_filter);

  std::vector<std::string> state_ev_ids;
  for (const auto& [_, sd] : group_to_state) {
    for (const auto& [__, ev_id] : sd) {
      state_ev_ids.push_back(ev_id);
    }
  }

  const auto state_event_map = stores_.main->get_events_ext(
      state_ev_ids, /*allow_rejected=*/false, /*get_prev_content=*/false);

  std::unordered_map<std::string, pcp::types::StateMap<pcp::events::EventPtr>>
      result;
  result.reserve(event_ids.size());
  for (const auto& event_id : event_ids) {
    const auto git = event_to_groups.find(event_id);
    if (git == event_to_groups.end()) {
      continue;
    }
    const auto sit = group_to_state.find(git->second);
    pcp::types::StateMap<pcp::events::EventPtr> ev_state;
    if (sit != group_to_state.end()) {
      for (const auto& [key, state_ev_id] : sit->second) {
        if (auto eit = state_event_map.find(state_ev_id);
            eit != state_event_map.end()) {
          ev_state.emplace(key, eit->second);
        }
      }
    }
    result.emplace(event_id, std::move(ev_state));
  }
  return result;
}

std::unordered_map<std::string, pcp::types::StateMap<std::string>>
StateStorageController::get_state_ids_for_events(
    const std::vector<std::string>& event_ids,
    const std::optional<pcp::types::StateFilter>& state_filter_opt,
    bool await_full_state) {
  auto scope = pcp::logging::start_active_span("get_state_ids_for_events");
  const pcp::types::StateFilter state_filter =
      state_filter_opt.has_value() ? *state_filter_opt
                                   : pcp::types::StateFilter::all();

  if (await_full_state && !state_filter.must_await_full_state(is_mine_id_)) {
    await_full_state = false;
  }

  const auto event_to_groups =
      get_state_group_for_events(event_ids, await_full_state);

  std::set<std::int64_t> groups;
  for (const auto& [_, sg] : event_to_groups) {
    groups.insert(sg);
  }
  const auto group_to_state =
      stores_.state->_get_state_for_groups(groups, state_filter);

  std::unordered_map<std::string, pcp::types::StateMap<std::string>> result;
  result.reserve(event_ids.size());
  for (const auto& event_id : event_ids) {
    const auto git = event_to_groups.find(event_id);
    if (git == event_to_groups.end()) {
      continue;
    }
    const auto sit = group_to_state.find(git->second);
    if (sit != group_to_state.end()) {
      result.emplace(event_id, sit->second);
    } else {
      result.emplace(event_id, pcp::types::StateMap<std::string>{});
    }
  }
  return result;
}

pcp::types::StateMap<pcp::events::EventPtr>
StateStorageController::get_state_for_event(
    const std::string& event_id,
    const std::optional<pcp::types::StateFilter>& state_filter) {
  auto scope = pcp::logging::start_active_span("get_state_for_event");
  auto state_map = get_state_for_events({event_id}, state_filter);
  return std::move(state_map.at(event_id));
}

pcp::types::StateMap<std::string> StateStorageController::get_state_ids_for_event(
    const std::string& event_id,
    const std::optional<pcp::types::StateFilter>& state_filter,
    bool await_full_state) {
  auto scope = pcp::logging::start_active_span("get_state_ids_for_event");
  auto state_map =
      get_state_ids_for_events({event_id}, state_filter, await_full_state);
  return std::move(state_map.at(event_id));
}

pcp::types::StateMap<std::string> StateStorageController::get_state_after_event(
    const std::string& event_id,
    const std::optional<pcp::types::StateFilter>& state_filter,
    bool await_full_state) {
  auto state_ids =
      get_state_ids_for_event(event_id, state_filter, await_full_state);

  const auto metadata_map = stores_.main->get_metadata_for_events({event_id});
  const auto it = metadata_map.find(event_id);
  if (it != metadata_map.end()) {
    const auto& m = it->second;
    if (m.state_key.has_value() && !m.rejection_reason.has_value()) {
      state_ids.insert_or_assign(
          pcp::types::StateKey{m.event_type, *m.state_key}, event_id);
    }
  }
  return state_ids;
}

pcp::types::StateMap<std::string> StateStorageController::get_state_ids_at(
    const std::string& room_id,
    const pcp::types::StreamToken& stream_position,
    const std::optional<pcp::types::StateFilter>& state_filter,
    bool await_full_state) {
  const auto last_event_id =
      stores_.main->get_last_event_id_in_room_before_stream_ordering(
          room_id, stream_position.room_key);

  if (last_event_id.has_value()) {
    return get_state_after_event(
        *last_event_id, state_filter, await_full_state);
  }

  state_ctrl_logger()->info("Failed to find any events in room " + room_id +
                            " at " + stream_position.room_key.debug_string());
  return {};
}

pcp::types::StateMap<pcp::events::EventPtr> StateStorageController::get_state_at(
    const std::string& room_id,
    const pcp::types::StreamToken& stream_position,
    const std::optional<pcp::types::StateFilter>& state_filter,
    bool await_full_state) {
  auto scope = pcp::logging::start_active_span("get_state_at");
  const auto state_map_ids =
      get_state_ids_at(room_id, stream_position, state_filter, await_full_state);

  std::vector<std::string> ev_ids;
  ev_ids.reserve(state_map_ids.size());
  for (const auto& [_, ev_id] : state_map_ids) {
    ev_ids.push_back(ev_id);
  }

  const auto event_map = stores_.main->get_events(ev_ids);
  pcp::types::StateMap<pcp::events::EventPtr> state_map;
  for (const auto& [key, ev_id] : state_map_ids) {
    if (auto it = event_map.find(ev_id); it != event_map.end()) {
      state_map.emplace(key, it->second);
    }
  }
  return state_map;
}

std::map<std::int64_t, pcp::state::StateMap>
StateStorageController::get_state_for_groups(
    const std::set<std::int64_t>& state_group_ids,
    const std::optional<pcp::types::StateFilter>& state_filter) {
  auto scope = pcp::logging::start_active_span("get_state_for_groups");
  return stores_.state->_get_state_for_groups(state_group_ids, state_filter);
}

std::unordered_map<std::string, std::int64_t>
StateStorageController::get_state_group_for_events(
    const std::vector<std::string>& event_ids, bool await_full_state) {
  auto scope = pcp::logging::start_active_span("get_state_group_for_events");
  if (await_full_state && !event_ids.empty()) {
    partial_state_events_tracker_.await_full_state(event_ids);
  }
  return stores_.main->_get_state_group_for_events(event_ids);
}

std::int64_t StateStorageController::store_state_group(
    const std::string& event_id,
    const std::string& room_id,
    std::optional<std::int64_t> prev_group,
    const std::optional<pcp::state::StateMap>& delta_ids,
    const std::optional<pcp::state::StateMap>& current_state_ids) {
  return stores_.state->store_state_group(
      event_id, room_id, prev_group, delta_ids, current_state_ids);
}

pcp::types::StateMap<std::string> StateStorageController::get_current_state_ids(
    const std::string& room_id,
    const std::optional<pcp::types::StateFilter>& state_filter_opt,
    bool await_full_state,
    const pcp::util::caches::InvalidationCallback& on_invalidate) {
  auto scope = pcp::logging::start_active_span("get_current_state_ids");
  pcp::logging::tag_args({{"room_id", room_id}});

  const pcp::types::StateFilter state_filter =
      state_filter_opt.has_value() ? *state_filter_opt
                                   : pcp::types::StateFilter::all();

  if (await_full_state && state_filter.must_await_full_state(is_mine_id_)) {
    partial_state_room_tracker_.await_full_state(room_id);
  }

  if (!state_filter.is_full()) {
    return stores_.main
        ->get_partial_filtered_current_state_ids(room_id, state_filter)
        .to_state_map();
  }
  return stores_.main->get_partial_current_state_ids_with_callback(
      room_id, on_invalidate);
}

std::optional<std::string> StateStorageController::get_canonical_alias_for_room(
    const std::string& room_id) {
  auto scope = pcp::logging::start_active_span("get_canonical_alias_for_room");
  pcp::logging::tag_args({{"room_id", room_id}});

  const pcp::types::StateKey key{
      std::string(pcp::api::EventTypes::CanonicalAlias), ""};
  const auto state = get_current_state_ids(
      room_id,
      pcp::types::StateFilter::from_types({{key.first, key.second}}));

  const auto it = state.find(key);
  if (it == state.end() || it->second.empty()) {
    return std::nullopt;
  }

  const auto event = stores_.main->get_event(it->second, /*allow_none=*/true);
  if (event == nullptr || !event->content().is_object()) {
    return std::nullopt;
  }
  const auto alias_it = event->content().find("alias");
  if (alias_it == event->content().end() || !alias_it->is_string()) {
    return std::nullopt;
  }
  return alias_it->get<std::string>();
}

std::optional<pcp::state::ServerAclEvaluator>
StateStorageController::get_server_acl_for_room(const std::string& room_id) {
  if (auto cached = server_acl_cache_.get(room_id); cached.has_value()) {
    return *cached;
  }

  const auto acl_event = get_current_state_event(
      room_id, std::string(pcp::api::EventTypes::ServerACL), "");

  std::optional<pcp::state::ServerAclEvaluator> evaluator;
  if (acl_event != nullptr) {
    evaluator = pcp::state::server_acl_evaluator_from_event(*acl_event);
  }
  server_acl_cache_.set(room_id, evaluator);
  return evaluator;
}

void StateStorageController::invalidate_server_acl_for_room(
    const std::string& room_id) {
  server_acl_cache_.invalidate(room_id);
}

std::pair<std::int64_t, std::vector<pcp::storage::main::StateDelta>>
StateStorageController::get_current_state_deltas(std::int64_t prev_stream_id,
                                                 std::int64_t max_stream_id) {
  auto scope = pcp::logging::start_active_span("get_current_state_deltas");
  return stores_.main->get_partial_current_state_deltas(
      prev_stream_id, max_stream_id, /*limit=*/100);
}

pcp::types::StateMap<pcp::events::EventPtr>
StateStorageController::get_current_state(
    const std::string& room_id,
    const std::optional<pcp::types::StateFilter>& state_filter,
    bool await_full_state) {
  auto scope = pcp::logging::start_active_span("get_current_state");
  const auto state_map_ids =
      get_current_state_ids(room_id, state_filter, await_full_state);

  std::vector<std::string> ev_ids;
  ev_ids.reserve(state_map_ids.size());
  for (const auto& [_, ev_id] : state_map_ids) {
    ev_ids.push_back(ev_id);
  }

  const auto event_map = stores_.main->get_events(ev_ids);
  pcp::types::StateMap<pcp::events::EventPtr> state_map;
  for (const auto& [key, ev_id] : state_map_ids) {
    if (auto it = event_map.find(ev_id); it != event_map.end()) {
      state_map.emplace(key, it->second);
    }
  }
  return state_map;
}

pcp::events::EventPtr StateStorageController::get_current_state_event(
    const std::string& room_id,
    const std::string& event_type,
    const std::string& state_key) {
  auto scope = pcp::logging::start_active_span("get_current_state_event");
  const pcp::types::StateKey key{event_type, state_key};
  const auto state_map = get_current_state(
      room_id, pcp::types::StateFilter::from_types({{event_type, state_key}}));
  const auto it = state_map.find(key);
  return (it != state_map.end()) ? it->second : nullptr;
}

std::set<std::string> StateStorageController::get_current_hosts_in_room(
    const std::string& room_id) {
  auto scope = pcp::logging::start_active_span("get_current_hosts_in_room");
  partial_state_room_tracker_.await_full_state(room_id);
  return stores_.main->get_current_hosts_in_room(room_id);
}

std::vector<std::string>
StateStorageController::get_current_hosts_in_room_ordered(
    const std::string& room_id) {
  auto scope =
      pcp::logging::start_active_span("get_current_hosts_in_room_ordered");
  partial_state_room_tracker_.await_full_state(room_id);
  return stores_.main->get_current_hosts_in_room_ordered(room_id);
}

std::set<std::string>
StateStorageController::get_current_hosts_in_room_or_partial_state_approximation(
    const std::string& room_id) {
  auto scope = pcp::logging::start_active_span(
      "get_current_hosts_in_room_or_partial_state_approximation");

  // Сначала читаем серверы на момент partial-state join, чтобы избежать гонки с resync.
  auto hosts_at_join = stores_.main->get_partial_state_servers_at_join(room_id);
  auto hosts_from_state = stores_.main->get_current_hosts_in_room(room_id);

  std::set<std::string> hosts;
  if (hosts_at_join.has_value()) {
    hosts.insert(hosts_at_join->begin(), hosts_at_join->end());
  }
  hosts.insert(hosts_from_state.begin(), hosts_from_state.end());
  return hosts;
}

std::unordered_map<std::string, pcp::storage::ProfileInfo>
StateStorageController::get_users_in_room_with_profiles(
    const std::string& room_id) {
  auto scope =
      pcp::logging::start_active_span("get_users_in_room_with_profiles");
  partial_state_room_tracker_.await_full_state(room_id);
  return stores_.main->get_users_in_room_with_profiles(room_id);
}

std::set<std::string> StateStorageController::get_joined_hosts(
    const std::string& room_id,
    const pcp::state::StateCacheEntry& state_entry) {
  const auto sg = state_entry.state_group();
  const std::int64_t cache_key =
      (sg.has_value() && *sg != 0)
          ? *sg
          : next_unassigned_sg_sentinel_.fetch_sub(1, std::memory_order_relaxed);

  if (clock_ != nullptr) {
    pcp::util::Measure measure(*clock_, "get_joined_hosts", server_name_);
    return _get_joined_hosts(room_id, cache_key, state_entry);
  }
  return _get_joined_hosts(room_id, cache_key, state_entry);
}

std::set<std::string> StateStorageController::_get_joined_hosts(
    const std::string& room_id,
    std::int64_t cache_state_group_key,
    const pcp::state::StateCacheEntry& state_entry) {
  const JoinedHostsCacheKey lru_key{room_id, cache_state_group_key};
  if (cache_state_group_key > 0) {
    if (auto cached = joined_hosts_lru_cache_.get(lru_key); cached.has_value()) {
      return *cached;
    }
  }

  auto cache = stores_.main->_get_joined_hosts_cache(room_id);
  const auto entry_sg = state_entry.state_group();
  const auto entry_prev_sg = state_entry.prev_group();

  auto collect_hosts_from_cache = [&]() -> std::set<std::string> {
    std::set<std::string> hosts;
    for (const auto& [host, users] : cache->hosts_to_joined_users) {
      if (!users.empty()) {
        hosts.insert(host);
      }
    }
    return hosts;
  };

  // Быстрая проверка без блокировки, если кэш уже соответствует нужной state_group.
  if (entry_sg.has_value() && cache->state_group.has_value() &&
      *entry_sg == *cache->state_group) {
    auto hosts = collect_hosts_from_cache();
    if (cache_state_group_key > 0) {
      joined_hosts_lru_cache_.set(lru_key, hosts);
    }
    return hosts;
  }

  // Сериализуем изменение кэша JoinedHostsCache по room_id.
  auto lock_guard = joined_host_linearizer_.queue(room_id);

  if (entry_sg.has_value() && cache->state_group.has_value() &&
      *entry_sg == *cache->state_group) {
    // Уже обновлено другим потоком во время ожидания блокировки.
  } else if (entry_prev_sg.has_value() && cache->state_group.has_value() &&
             *entry_prev_sg == *cache->state_group) {
    // Инкрементальное обновление по дельте от предыдущей state_group.
    const auto delta_ids = state_entry.delta_ids();
    if (!delta_ids.has_value()) {
      throw std::logic_error(
          "StateCacheEntry has prev_group without delta_ids");
    }
    for (const auto& [key, event_id] : *delta_ids) {
      if (key.first != pcp::api::EventTypes::Member) {
        continue;
      }
      const std::string& user_id = key.second;
      const std::string host = pcp::types::get_domain_from_id(user_id);
      auto& known_joins = cache->hosts_to_joined_users[host];

      const auto event = stores_.main->get_event(event_id, /*allow_none=*/false);
      if (event != nullptr &&
          event->membership() == std::string(pcp::api::Membership::JOIN)) {
        known_joins.insert(user_id);
      } else {
        known_joins.erase(user_id);
        if (known_joins.empty()) {
          cache->hosts_to_joined_users.erase(host);
        }
      }
    }
  } else {
    // Полный пересчёт с опорой на приблизительное текущее состояние комнаты.
    const auto current_memberships =
        stores_.main->_get_approximate_current_memberships_in_room(room_id);

    pcp::types::StateMap<std::string> unknown_state_events;
    std::vector<std::string> joined_users_in_current_state;

    const auto state = state_entry.get_state(
        *this,
        pcp::types::StateFilter::from_types(
            {{std::string(pcp::api::EventTypes::Member), std::nullopt}}));

    for (const auto& [key, event_id] : state) {
      const auto mit = current_memberships.find(event_id);
      if (mit == current_memberships.end()) {
        unknown_state_events.emplace(key, event_id);
      } else if (mit->second == pcp::api::Membership::JOIN) {
        joined_users_in_current_state.push_back(key.second);
      }
    }

    const auto joined_user_ids = stores_.main->get_joined_user_ids_from_state(
        room_id, unknown_state_events);

    cache->hosts_to_joined_users.clear();
    for (const auto& user_id : joined_user_ids) {
      const std::string host = pcp::types::get_domain_from_id(user_id);
      cache->hosts_to_joined_users[host].insert(user_id);
    }
    for (const auto& user_id : joined_users_in_current_state) {
      const std::string host = pcp::types::get_domain_from_id(user_id);
      cache->hosts_to_joined_users[host].insert(user_id);
    }
  }

  if (entry_sg.has_value() && *entry_sg != 0) {
    cache->state_group = *entry_sg;
  } else {
    cache->state_group = std::nullopt;
  }

  auto hosts = collect_hosts_from_cache();
  if (cache_state_group_key > 0) {
    joined_hosts_lru_cache_.set(lru_key, hosts);
  }
  return hosts;
}

// ============================================================================
// EventPersistQueue (перевод _EventPeristenceQueue из persist_events.py)
// ============================================================================

std::string_view persist_task_name(const EventPersistQueueTask& task) noexcept {
  if (std::holds_alternative<PersistEventsTask>(task)) {
    return PersistEventsTask::kName;
  }
  return UpdateCurrentStateTask::kName;
}

bool try_merge_persist_task(EventPersistQueueTask& target,
                            EventPersistQueueTask& incoming) {
  if (auto* target_persist = std::get_if<PersistEventsTask>(&target)) {
    auto* incoming_persist = std::get_if<PersistEventsTask>(&incoming);
    if (incoming_persist == nullptr ||
        target_persist->backfilled != incoming_persist->backfilled) {
      return false;
    }
    target_persist->events_and_contexts.insert(
        target_persist->events_and_contexts.end(),
        std::make_move_iterator(incoming_persist->events_and_contexts.begin()),
        std::make_move_iterator(incoming_persist->events_and_contexts.end()));
    return true;
  }
  // Дедупликация последовательных задач пересчёта текущего состояния.
  return std::holds_alternative<UpdateCurrentStateTask>(incoming);
}

EventPersistQueue::EventPersistQueue(std::string server_name,
                                     PerItemCallback per_item_callback)
    : server_name_(std::move(server_name)),
      per_item_callback_(std::move(per_item_callback)) {}

EventPersistQueue::~EventPersistQueue() { wait_all_idle(); }

void EventPersistQueue::wait_all_idle() {
  std::vector<std::future<void>> pending;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    pending.swap(active_workers_);
  }
  for (auto& fut : pending) {
    if (fut.valid()) {
      fut.wait();
    }
  }
}

EventPersistQueue::PersistResult EventPersistQueue::add_to_queue(
    const std::string& room_id, EventPersistQueueTask task) {
  const std::string task_name_str(persist_task_name(task));
  std::shared_ptr<QueueItem> end_item;

  {
    std::lock_guard<std::mutex> lock(mutex_);
    auto& queue = event_persist_queues_[room_id];

    if (!queue.empty() && try_merge_persist_task(queue.back()->task, task)) {
      end_item = queue.back();
    } else {
      end_item = std::make_shared<QueueItem>(std::move(task));
      queue.push_back(end_item);
    }

    if (auto span = pcp::logging::active_span(); span != nullptr) {
      end_item->parent_opentracing_span_contexts.push_back(span->context());
    }

    handle_queue_locked(room_id);
  }

  // Ожидаем завершения элемента очереди через наблюдаемый Deferred.
  auto res = end_item->deferred.observe().wait();

  if (end_item->opentracing_span_context.has_value()) {
    auto finish_scope = pcp::logging::start_active_span_follows_from(
        task_name_str + "_complete", {*end_item->opentracing_span_context});
    (void)finish_scope;
  }

  return res;
}

void EventPersistQueue::handle_queue_locked(const std::string& room_id) {
  if (currently_persisting_rooms_.contains(room_id)) {
    return;
  }
  currently_persisting_rooms_.insert(room_id);

  // Удаляем уже завершившиеся future, чтобы вектор не рос неограниченно.
  std::erase_if(active_workers_, [](const std::future<void>& f) {
    return !f.valid() ||
           f.wait_for(std::chrono::seconds(0)) == std::future_status::ready;
  });

  auto fut = pcp::metrics::run_as_background_process_async(
      "persist_events",
      server_name_,
      [this, room_id]() { drain_room_queue(room_id); });
  active_workers_.push_back(std::move(fut));
}

void EventPersistQueue::drain_room_queue(const std::string& room_id) {
  while (true) {
    std::shared_ptr<QueueItem> item;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      auto it = event_persist_queues_.find(room_id);
      if (it == event_persist_queues_.end() || it->second.empty()) {
        if (it != event_persist_queues_.end()) {
          event_persist_queues_.erase(it);
        }
        currently_persisting_rooms_.erase(room_id);
        return;
      }
      item = std::move(it->second.front());
      it->second.pop_front();
    }

    try {
      PersistResult ret;
      {
        auto scope = pcp::logging::start_active_span_follows_from(
            std::string(persist_task_name(item->task)),
            item->parent_opentracing_span_contexts,
            /*child_of=*/std::nullopt,
            /*tags=*/{},
            /*start_time=*/std::nullopt,
            /*ignore_active_span=*/false,
            /*inherit_force_tracing=*/true);
        if (auto sp = scope.span(); sp != nullptr) {
          item->opentracing_span_context = sp->context();
        }
        ret = per_item_callback_(room_id, item->task);
      }

      pcp::logging::PreserveLoggingContext preserve;
      item->raw_deferred.try_callback(std::move(ret));
    } catch (...) {
      pcp::logging::PreserveLoggingContext preserve;
      item->raw_deferred.try_errback(std::current_exception());
    }
  }
}

// ============================================================================
// EventsPersistenceStorageController (persist_events.py)
// ============================================================================

EventsPersistenceStorageController::EventsPersistenceStorageController(
    ControllerRuntime runtime,
    Databases stores,
    std::shared_ptr<StateStorageController> state_controller)
    : runtime_(std::move(runtime)),
      main_store_(std::move(stores.main)),
      state_store_(std::move(stores.state)),
      state_deletion_store_(std::move(stores.state_deletion)),
      persist_events_store_(std::move(stores.persist_events)),
      state_controller_(std::move(state_controller)) {
  if (!runtime_.is_mine_id) {
    runtime_.is_mine_id = [srv = runtime_.server_name](std::string_view id) {
      return default_is_mine_id(srv, id);
    };
  }
  if (!runtime_.worker_locks) {
    runtime_.worker_locks = std::make_shared<pcp::util::ReadWriteLock>();
  }

  event_persist_queue_ = std::make_unique<EventPersistQueue>(
      runtime_.server_name,
      [this](const std::string& room_id, const EventPersistQueueTask& task) {
        return _process_event_persist_queue_task(room_id, task);
      });
}

std::unordered_map<std::string, std::string>
EventsPersistenceStorageController::_process_event_persist_queue_task(
    const std::string& room_id, const EventPersistQueueTask& task) {
  // Защищаем комнату от параллельного purge_room разделяемой блокировкой чтения.
  std::shared_ptr<void> custom_lock;
  pcp::util::ReadWriteLock::ReadGuard rw_guard;
  if (runtime_.acquire_worker_rw_lock) {
    custom_lock = runtime_.acquire_worker_rw_lock(
        NEW_EVENT_DURING_PURGE_LOCK_NAME, room_id, /*write=*/false);
  } else if (runtime_.worker_locks != nullptr) {
    rw_guard = runtime_.worker_locks->read(
        std::string(NEW_EVENT_DURING_PURGE_LOCK_NAME) + ":" + room_id);
  }

  if (const auto* persist_task = std::get_if<PersistEventsTask>(&task)) {
    return _persist_event_batch(room_id, *persist_task);
  }
  if (std::holds_alternative<UpdateCurrentStateTask>(task)) {
    _update_current_state(room_id);
    return {};
  }
  throw std::logic_error(
      "Found an unexpected task type in event persistence queue");
}

std::pair<std::vector<pcp::events::EventPtr>, pcp::types::RoomStreamToken>
EventsPersistenceStorageController::persist_events(
    const std::vector<EventPersistencePair>& events_and_contexts,
    bool backfilled) {
  auto scope = pcp::logging::start_active_span("persist_events");

  std::vector<std::string> event_ids;
  event_ids.reserve(events_and_contexts.size());
  std::map<std::string, std::vector<EventPersistencePair>> partitioned;
  for (const auto& [event, ctx] : events_and_contexts) {
    partitioned[event->room_id()].emplace_back(event, ctx);
    event_ids.push_back(event->event_id());
  }

  pcp::logging::set_tag(
      std::string(pcp::logging::SynapseTags::FUNC_ARG_PREFIX) + "event_ids",
      pcp::util::shortstr(event_ids, event_ids.size()));
  pcp::logging::set_tag(
      std::string(pcp::logging::SynapseTags::FUNC_ARG_PREFIX) +
          "event_ids.length",
      std::to_string(event_ids.size()));
  pcp::logging::set_tag(
      std::string(pcp::logging::SynapseTags::FUNC_ARG_PREFIX) + "backfilled",
      backfilled ? "True" : "False");

  std::vector<std::pair<std::string, std::vector<EventPersistencePair>>> items;
  items.reserve(partitioned.size());
  for (auto& [room_id, pairs] : partitioned) {
    items.emplace_back(room_id, std::move(pairs));
  }

  const auto ret_vals = pcp::util::yieldable_gather_results(
      [this, backfilled](
          const std::pair<std::string, std::vector<EventPersistencePair>>& item) {
        return event_persist_queue_->add_to_queue(
            item.first,
            PersistEventsTask{
                .events_and_contexts = item.second,
                .backfilled = backfilled,
            });
      },
      items);

  std::unordered_map<std::string, std::string> replaced_events;
  for (const auto& d : ret_vals) {
    for (const auto& [k, v] : d) {
      replaced_events.insert_or_assign(k, v);
    }
  }

  std::vector<pcp::events::EventPtr> persisted_events;
  persisted_events.reserve(events_and_contexts.size());
  for (const auto& [event, _] : events_and_contexts) {
    const auto it = replaced_events.find(event->event_id());
    if (it != replaced_events.end() && !it->second.empty()) {
      persisted_events.push_back(
          main_store_->get_event(it->second, /*allow_none=*/false));
    } else {
      persisted_events.push_back(event);
    }
  }

  return {std::move(persisted_events), main_store_->get_room_max_token()};
}

std::tuple<pcp::events::EventPtr,
           pcp::types::PersistedEventPosition,
           pcp::types::RoomStreamToken>
EventsPersistenceStorageController::persist_event(
    const pcp::events::EventPtr& event,
    const pcp::state::EventContext& context,
    bool backfilled) {
  auto scope = pcp::logging::start_active_span("persist_event");

  const auto replaced_events = event_persist_queue_->add_to_queue(
      event->room_id(),
      PersistEventsTask{
          .events_and_contexts = {{event, context}},
          .backfilled = backfilled,
      });

  pcp::events::EventPtr result_event = event;
  if (auto it = replaced_events.find(event->event_id());
      it != replaced_events.end() && !it->second.empty()) {
    result_event = main_store_->get_event(it->second, /*allow_none=*/false);
  }

  const auto event_stream_id =
      result_event->internal_metadata().stream_ordering();
  if (!event_stream_id.has_value() || *event_stream_id == 0) {
    throw std::logic_error(
        "stream_ordering was not assigned after persisting event " +
        result_event->event_id());
  }

  pcp::types::PersistedEventPosition pos(runtime_.instance_name,
                                         *event_stream_id);
  return {std::move(result_event),
          std::move(pos),
          main_store_->get_room_max_token()};
}

void EventsPersistenceStorageController::update_current_state(
    const std::string& room_id) {
  (void)event_persist_queue_->add_to_queue(room_id, UpdateCurrentStateTask{});
}

void EventsPersistenceStorageController::_update_current_state(
    const std::string& room_id) {
  const auto state = _calculate_current_state(room_id);
  const auto delta = _calculate_state_delta(room_id, state);
  const auto sliding_sync_changes =
      persist_events_store_->_calculate_sliding_sync_table_changes(
          room_id, {}, delta);
  persist_events_store_->update_current_state(
      room_id, delta, sliding_sync_changes);
}

pcp::types::StateMap<std::string>
EventsPersistenceStorageController::_calculate_current_state(
    const std::string& room_id) {
  const std::string room_version = main_store_->get_room_version_id(room_id);
  const auto room_version_obj = pcp::api::KNOWN_ROOM_VERSIONS.at(room_version);

  std::set<std::string> latest_event_ids;
  if (room_version_obj.msc4242_state_dags) {
    latest_event_ids = main_store_->get_state_dag_extremities(room_id);
  } else {
    latest_event_ids = main_store_->get_latest_event_ids_in_room(room_id);
  }

  std::vector<std::string> latest_vec(latest_event_ids.begin(),
                                      latest_event_ids.end());
  const auto ev_to_sg = main_store_->_get_state_group_for_events(latest_vec);

  std::set<std::int64_t> state_groups;
  for (const auto& [_, sg] : ev_to_sg) {
    state_groups.insert(sg);
  }

  const auto state_maps_by_state_group =
      state_store_->_get_state_for_groups(state_groups);

  if (state_groups.size() == 1) {
    return state_maps_by_state_group.at(*state_groups.begin());
  }

  persist_logger()->debug("calling resolve_state_groups from persist_events");

  pcp::state::DatabaseStateResolutionStore state_res_store(
      main_store_, state_deletion_store_);
  const auto res = runtime_.state_resolution_handler->resolve_state_groups(
      room_id,
      room_version,
      state_maps_by_state_group,
      /*event_map=*/nullptr,
      state_res_store);

  return res->get_state(*state_controller_, pcp::types::StateFilter::all());
}

std::unordered_map<std::string, std::string>
EventsPersistenceStorageController::_persist_event_batch(
    const std::string& room_id, const PersistEventsTask& task) {
  auto events_and_contexts = task.events_and_contexts;
  const bool backfilled = task.backfilled;

  std::unordered_map<std::string, std::string> replaced_events;
  if (events_and_contexts.empty()) {
    return replaced_events;
  }

  // Дедупликация по transaction ID перед разбиением на пакеты.
  std::vector<pcp::events::EventPtr> all_events;
  all_events.reserve(events_and_contexts.size());
  for (const auto& [ev, _] : events_and_contexts) {
    all_events.push_back(ev);
  }
  replaced_events = main_store_->get_already_persisted_events(all_events);

  if (!replaced_events.empty()) {
    std::vector<EventPersistencePair> filtered;
    filtered.reserve(events_and_contexts.size());
    for (auto& pair : events_and_contexts) {
      if (!replaced_events.contains(pair.first->event_id())) {
        filtered.push_back(std::move(pair));
      }
    }
    events_and_contexts = std::move(filtered);
    if (events_and_contexts.empty()) {
      return replaced_events;
    }
  }

  for (std::size_t offset = 0; offset < events_and_contexts.size(); offset += 100) {
    const std::size_t end =
        std::min<std::size_t>(offset + 100, events_and_contexts.size());
    std::vector<EventPersistencePair> chunk(
        events_and_contexts.begin() + static_cast<std::ptrdiff_t>(offset),
        events_and_contexts.begin() + static_cast<std::ptrdiff_t>(end));

    std::optional<std::set<std::string>> new_forward_extremities;
    std::optional<DeltaState> state_delta_for_room;
    std::optional<std::set<std::string>> new_state_dag_extrems;

    if (all_supports_msc4242_state_dag(chunk) && backfilled) {
      std::vector<std::string> chunk_ev_ids;
      chunk_ev_ids.reserve(chunk.size());
      for (const auto& [ev, _] : chunk) {
        chunk_ev_ids.push_back(ev->event_id());
      }
      const auto seen_event_ids =
          main_store_->have_seen_events(room_id, chunk_ev_ids);

      std::vector<EventPersistencePair> unseen_chunk;
      for (const auto& pair : chunk) {
        if (!seen_event_ids.contains(pair.first->event_id())) {
          unseen_chunk.push_back(pair);
        }
      }
      if (!unseen_chunk.empty()) {
        new_state_dag_extrems = _calculate_new_state_dag_extremities(
            room_id,
            main_store_->get_state_dag_extremities(room_id),
            unseen_chunk);
      }
    } else if (!backfilled) {
      if (all_supports_msc4242_state_dag(chunk)) {
        std::optional<pcp::util::Measure> measure;
        if (runtime_.clock != nullptr) {
          measure.emplace(*runtime_.clock,
                          "_process_state_dag_forward_extremities_and_state_delta",
                          runtime_.server_name);
        }
        std::tie(new_forward_extremities,
                 state_delta_for_room,
                 new_state_dag_extrems) =
            _process_state_dag_forward_extremities_and_state_delta(room_id, chunk);
      } else {
        std::optional<pcp::util::Measure> measure;
        if (runtime_.clock != nullptr) {
          measure.emplace(*runtime_.clock,
                          "_calculate_state_and_extrem",
                          runtime_.server_name);
        }
        std::tie(new_forward_extremities, state_delta_for_room) =
            _calculate_new_forward_extremities_and_state_delta(room_id, chunk);
      }
    }

    EventChainCoverLinks new_event_links;
    {
      std::optional<pcp::util::Measure> measure;
      if (runtime_.clock != nullptr) {
        measure.emplace(*runtime_.clock,
                        "calculate_chain_cover_index_for_events",
                        runtime_.server_name);
      }
      std::vector<pcp::events::EventPtr> chunk_events;
      chunk_events.reserve(chunk.size());
      for (const auto& [ev, _] : chunk) {
        chunk_events.push_back(ev);
      }
      new_event_links =
          persist_events_store_->calculate_chain_cover_index_for_events(
              room_id, chunk_events);
    }

    // Защищаем state groups от удаления на всё время транзакции сохранения.
    auto persist_guard =
        state_deletion_store_ != nullptr
            ? state_deletion_store_->persisting_state_group_references(
                  events_and_contexts)
            : pcp::storage::state::StateGroupDeletionStore::
                  PersistingStateGroupGuard{};

    std::set<std::string> newly_joined_servers;
    const bool msc4354_enabled =
        runtime_.config != nullptr &&
        runtime_.config->experimental.msc4354_enabled;
    if (msc4354_enabled && state_delta_for_room.has_value() &&
        !state_delta_for_room->is_noop()) {
      std::unordered_set<std::string> new_event_ids_in_current_state;
      for (const auto& [_, ev_id] : state_delta_for_room->to_insert) {
        new_event_ids_in_current_state.insert(ev_id);
      }
      std::vector<pcp::events::EventPtr> matching_events;
      for (const auto& [ev, _] : chunk) {
        if (new_event_ids_in_current_state.contains(ev->event_id())) {
          matching_events.push_back(ev);
        }
      }
      newly_joined_servers =
          _newly_joined_servers_after_state_change(room_id, matching_events);
    }

    persist_events_store_->_persist_events_and_state_updates(
        room_id,
        chunk,
        state_delta_for_room,
        new_forward_extremities,
        /*use_negative_stream_ordering=*/backfilled,
        /*inhibit_local_membership_updates=*/backfilled,
        new_event_links,
        new_state_dag_extrems,
        newly_joined_servers);

    if (!newly_joined_servers.empty()) {
      const bool redis_enabled =
          runtime_.config != nullptr && runtime_.config->redis.redis_enabled;
      for (const auto& srv : newly_joined_servers) {
        if (runtime_.notify_new_server_joined) {
          runtime_.notify_new_server_joined(srv, room_id);
        }
        if (redis_enabled && runtime_.send_new_server_joined) {
          runtime_.send_new_server_joined(srv, room_id);
        }
      }
    }

    // Сохранение прошло успешно — снимаем persisting-метки и удаляем из pending deletion.
    persist_guard.commit();
  }

  return replaced_events;
}

std::set<std::string>
EventsPersistenceStorageController::_newly_joined_servers_after_state_change(
    const std::string& room_id,
    const std::vector<pcp::events::EventPtr>& new_events_in_current_state) {
  std::set<std::string> joining_domains;
  for (const auto& ev : new_events_in_current_state) {
    if (ev == nullptr || ev->type() != pcp::api::EventTypes::Member ||
        !ev->is_state()) {
      continue;
    }
    const std::string& state_key = ev->require_state_key();
    if (runtime_.is_mine_id(state_key)) {
      continue;
    }
    if (ev->membership() == std::string(pcp::api::Membership::JOIN)) {
      joining_domains.insert(pcp::types::get_domain_from_id(state_key));
    }
  }
  if (joining_domains.empty()) {
    return {};
  }

  const auto joined_domains = main_store_->get_current_hosts_in_room(room_id);
  std::set<std::string> newly_joined;
  for (const auto& domain : joining_domains) {
    if (!joined_domains.contains(domain)) {
      newly_joined.insert(domain);
    }
  }
  return newly_joined;
}

std::pair<std::optional<std::set<std::string>>, std::optional<DeltaState>>
EventsPersistenceStorageController::_calculate_new_forward_extremities_and_state_delta(
    const std::string& room_id,
    const std::vector<EventPersistencePair>& ev_ctx_rm) {
  const auto latest_event_ids =
      main_store_->get_latest_event_ids_in_room(room_id);
  auto new_latest_event_ids =
      _calculate_new_extremities(room_id, ev_ctx_rm, latest_event_ids);

  if (new_latest_event_ids == latest_event_ids) {
    return {std::nullopt, std::nullopt};
  }

  if (new_latest_event_ids.empty()) {
    throw std::logic_error("No forward extremities left!");
  }

  // Быстрый путь: длинная линейная цепочка не-state событий без ветвления.
  if (latest_event_ids.size() == 1 && new_latest_event_ids.size() == 1) {
    bool all_single_prev_not_state = true;
    for (const auto& [event, _] : ev_ctx_rm) {
      if (event->prev_event_ids().size() != 1 || event->is_state()) {
        all_single_prev_not_state = false;
        break;
      }
    }
    if (all_single_prev_not_state) {
      return {std::move(new_latest_event_ids), std::nullopt};
    }
  }

  state_delta_counter().labels(pcp::metrics::LabelValues{runtime_.server_name}).inc();
  if (new_latest_event_ids.size() == 1) {
    state_delta_single_event_counter().labels(pcp::metrics::LabelValues{runtime_.server_name}).inc();
    for (const auto& [ev, _] : ev_ctx_rm) {
      const auto prev_vec = ev->prev_event_ids();
      std::set<std::string> prev_set(prev_vec.begin(), prev_vec.end());
      if (latest_event_ids == prev_set) {
        state_delta_reuse_delta_counter().labels(pcp::metrics::LabelValues{runtime_.server_name}).inc();
        break;
      }
    }
  }

  persist_logger()->debug("Calculating state delta for room " + room_id);

  std::optional<pcp::types::StateMap<std::string>> current_state;
  std::optional<pcp::types::StateMap<std::string>> delta_ids;
  {
    std::optional<pcp::util::Measure> measure;
    if (runtime_.clock != nullptr) {
      measure.emplace(*runtime_.clock,
                      "persist_events.get_new_state_after_events",
                      runtime_.server_name);
    }
    std::tie(current_state, delta_ids, new_latest_event_ids) =
        _get_new_state_after_events(
            room_id,
            ev_ctx_rm,
            latest_event_ids,
            std::move(new_latest_event_ids),
            /*should_prune=*/true);
    if (new_latest_event_ids.empty()) {
      throw std::logic_error("No forward extremities left!");
    }
  }

  std::optional<DeltaState> delta;
  if (delta_ids.has_value()) {
    delta = DeltaState{
        .to_delete = {},
        .to_insert = std::move(*delta_ids),
        .no_longer_in_room = false,
    };
  } else if (current_state.has_value()) {
    std::optional<pcp::util::Measure> measure;
    if (runtime_.clock != nullptr) {
      measure.emplace(*runtime_.clock,
                      "persist_events.calculate_state_delta",
                      runtime_.server_name);
    }
    delta = _calculate_state_delta(room_id, *current_state);
  }

  if (delta.has_value() && !delta->is_noop()) {
    if (!_is_server_still_joined(room_id, ev_ctx_rm, *delta)) {
      persist_logger()->info("Server no longer in room " + room_id);
      delta->no_longer_in_room = true;
    }
  }

  return {std::move(new_latest_event_ids), std::move(delta)};
}

std::tuple<std::optional<std::set<std::string>>,
           std::optional<DeltaState>,
           std::optional<std::set<std::string>>>
EventsPersistenceStorageController::_process_state_dag_forward_extremities_and_state_delta(
    const std::string& room_id,
    const std::vector<EventPersistencePair>& event_contexts) {
  const auto existing_state_dag_fwd_extrems =
      main_store_->get_state_dag_extremities(room_id);
  auto new_state_dag_fwd_extrems = _calculate_new_state_dag_extremities(
      room_id, existing_state_dag_fwd_extrems, event_contexts);

  const auto existing_room_dag_fwd_extrems =
      main_store_->get_latest_event_ids_in_room(room_id);
  auto new_room_dag_fwd_extrems = _calculate_new_extremities(
      room_id, event_contexts, existing_room_dag_fwd_extrems);
  if (new_room_dag_fwd_extrems.empty()) {
    throw std::logic_error(
        "No room dag forward extremities left in room " + room_id + "!");
  }

  if (new_state_dag_fwd_extrems == existing_state_dag_fwd_extrems) {
    return {std::move(new_room_dag_fwd_extrems),
            std::nullopt,
            std::move(new_state_dag_fwd_extrems)};
  }

  std::optional<pcp::types::StateMap<std::string>> current_state;
  std::optional<pcp::types::StateMap<std::string>> delta_ids;
  {
    std::optional<pcp::util::Measure> measure;
    if (runtime_.clock != nullptr) {
      measure.emplace(*runtime_.clock,
                      "persist_events.state_dag.get_new_state_after_events",
                      runtime_.server_name);
    }
    std::tie(current_state, delta_ids, std::ignore) =
        _get_new_state_after_events(
            room_id,
            event_contexts,
            existing_state_dag_fwd_extrems,
            new_state_dag_fwd_extrems,
            /*should_prune=*/false);
  }

  std::optional<DeltaState> delta;
  if (delta_ids.has_value()) {
    delta = DeltaState{
        .to_delete = {},
        .to_insert = std::move(*delta_ids),
        .no_longer_in_room = false,
    };
  } else if (current_state.has_value()) {
    std::optional<pcp::util::Measure> measure;
    if (runtime_.clock != nullptr) {
      measure.emplace(*runtime_.clock,
                      "persist_events.calculate_state_delta",
                      runtime_.server_name);
    }
    delta = _calculate_state_delta(room_id, *current_state);
  }

  if (delta.has_value() && !delta->is_noop()) {
    if (!_is_server_still_joined(room_id, event_contexts, *delta)) {
      persist_logger()->info("Server no longer in room " + room_id);
      delta->no_longer_in_room = true;
    }
  }

  return {std::move(new_room_dag_fwd_extrems),
          std::move(delta),
          std::move(new_state_dag_fwd_extrems)};
}

std::set<std::string>
EventsPersistenceStorageController::_calculate_new_state_dag_extremities(
    const std::string& room_id,
    const std::set<std::string>& existing_fwd_extrems,
    const std::vector<EventPersistencePair>& event_contexts) {
  std::vector<EventPersistencePair> new_state_events_contexts;
  for (const auto& pair : event_contexts) {
    if (pair.first != nullptr &&
        pcp::events::event_exists_in_state_dag(*pair.first)) {
      new_state_events_contexts.push_back(pair);
    }
  }

  if (new_state_events_contexts.empty()) {
    return existing_fwd_extrems;
  }

  std::vector<pcp::events::EventPtr> new_state_events;
  std::vector<pcp::events::EventPtr> all_new_state_events;
  all_new_state_events.reserve(new_state_events_contexts.size());

  for (const auto& [ev, ctx] : new_state_events_contexts) {
    all_new_state_events.push_back(ev);
    if (!ctx.rejected.has_value()) {
      new_state_events.push_back(ev);
    }
  }

  // Проверяем, что все prev_state_events известны серверу.
  std::set<std::string> missing_prev_state_events;
  for (const auto& ev : all_new_state_events) {
    for (const auto& prev_id : ev->prev_state_events()) {
      missing_prev_state_events.insert(prev_id);
    }
  }
  for (const auto& ev : all_new_state_events) {
    missing_prev_state_events.erase(ev->event_id());
  }

  if (!missing_prev_state_events.empty()) {
    std::vector<std::string> to_check(missing_prev_state_events.begin(),
                                      missing_prev_state_events.end());
    const auto seen_events = main_store_->have_seen_events(room_id, to_check);
    for (const auto& seen_id : seen_events) {
      missing_prev_state_events.erase(seen_id);
    }
  }

  if (!missing_prev_state_events.empty()) {
    std::vector<std::string> handling_ids;
    handling_ids.reserve(all_new_state_events.size());
    for (const auto& ev : all_new_state_events) {
      handling_ids.push_back(ev->event_id());
    }
    auto log = persist_logger();
    log->error(
        "_calculate_new_state_dag_extremities: missing prev_state_events in room " +
        room_id + ": " + pcp::util::shortstr(missing_prev_state_events));
    log->error("_calculate_new_state_dag_extremities: was handling " +
               pcp::util::shortstr(handling_ids));
    throw pcp::api::SynapseError(
        500,
        "missing " + std::to_string(missing_prev_state_events.size()) +
            " prev_state_events in room " + room_id);
  }

  std::set<std::string> result = existing_fwd_extrems;
  for (const auto& ev : new_state_events) {
    result.insert(ev->event_id());
  }

  std::vector<std::string> all_prev_state_ids;
  for (const auto& ev : new_state_events) {
    for (const auto& prev_id : ev->prev_state_events()) {
      result.erase(prev_id);
      all_prev_state_ids.push_back(prev_id);
    }
  }

  const auto existing_prevs =
      persist_events_store_->_get_prevs_before_rejected(
          all_prev_state_ids, /*include_soft_failed=*/false);
  for (const auto& ev_id : existing_prevs) {
    result.erase(ev_id);
  }

  if (result != existing_fwd_extrems) {
    msc4242_state_dag_forward_extremities_counter()
        .labels(pcp::metrics::LabelValues{runtime_.server_name})
        .observe(static_cast<double>(result.size()));
  }

  if (result.empty()) {
    throw std::logic_error(
        "No state dag forward extremities left in room " + room_id + "!");
  }
  return result;
}

std::set<std::string>
EventsPersistenceStorageController::_calculate_new_extremities(
    const std::string& /*room_id*/,
    const std::vector<EventPersistencePair>& event_contexts,
    const std::set<std::string>& latest_event_ids) {
  std::vector<pcp::events::EventPtr> new_events;
  for (const auto& [ev, ctx] : event_contexts) {
    if (ev != nullptr && !ev->internal_metadata().is_outlier() &&
        !ctx.rejected.has_value() && !ev->internal_metadata().is_soft_failed()) {
      new_events.push_back(ev);
    }
  }

  std::set<std::string> result = latest_event_ids;
  for (const auto& ev : new_events) {
    result.insert(ev->event_id());
  }

  std::vector<std::string> all_new_prev_ids;
  for (const auto& ev : new_events) {
    for (const auto& prev_id : ev->prev_event_ids()) {
      result.erase(prev_id);
      all_new_prev_ids.push_back(prev_id);
    }
  }

  const auto existing_prevs =
      persist_events_store_->_get_events_which_are_prevs(result);
  for (const auto& prev_id : existing_prevs) {
    result.erase(prev_id);
  }

  const auto prevs_before_rejected =
      persist_events_store_->_get_prevs_before_rejected(
          all_new_prev_ids, /*include_soft_failed=*/true);
  for (const auto& prev_id : prevs_before_rejected) {
    result.erase(prev_id);
  }

  if (result != latest_event_ids) {
    forward_extremities_counter()
        .labels(pcp::metrics::LabelValues{runtime_.server_name})
        .observe(static_cast<double>(result.size()));

    std::size_t stale_count = 0;
    for (const auto& ev_id : latest_event_ids) {
      if (result.contains(ev_id)) {
        ++stale_count;
      }
    }
    stale_forward_extremities_counter()
        .labels(pcp::metrics::LabelValues{runtime_.server_name})
        .observe(static_cast<double>(stale_count));
  }

  return result;
}

std::tuple<std::optional<pcp::types::StateMap<std::string>>,
           std::optional<pcp::types::StateMap<std::string>>,
           std::set<std::string>>
EventsPersistenceStorageController::_get_new_state_after_events(
    const std::string& room_id,
    const std::vector<EventPersistencePair>& events_context,
    const std::set<std::string>& old_latest_event_ids,
    std::set<std::string> new_latest_event_ids,
    bool should_prune) {
  pcp::state::StateGroupDeltasMap state_group_deltas;

  for (const auto& [ev, ctx] : events_context) {
    if (ctx.rejected.has_value()) {
      continue;
    }
    const auto sg = ctx.state_group();
    if (!sg.has_value()) {
      if (!ev->internal_metadata().is_outlier()) {
        throw std::runtime_error(
            "Context for new event " + ev->event_id() + " has no state group");
      }
      continue;
    }
    for (const auto& [pair_key, delta_map] : ctx.state_group_deltas) {
      state_group_deltas.insert_or_assign(pair_key, delta_map);
    }
  }

  std::set<std::string> missing_event_ids = old_latest_event_ids;
  std::unordered_map<std::string, std::int64_t> event_id_to_state_group;

  for (const auto& event_id : new_latest_event_ids) {
    bool found = false;
    for (const auto& [ev, ctx] : events_context) {
      if (event_id == ev->event_id() && !ctx.rejected.has_value()) {
        const auto sg = ctx.state_group();
        if (sg.has_value()) {
          event_id_to_state_group.emplace(event_id, *sg);
          found = true;
          break;
        }
      }
    }
    if (!found) {
      missing_event_ids.insert(event_id);
    }
  }

  if (!missing_event_ids.empty()) {
    std::vector<std::string> missing_vec(missing_event_ids.begin(),
                                         missing_event_ids.end());
    const auto event_to_groups =
        main_store_->_get_state_group_for_events(missing_vec);
    for (const auto& [ev_id, sg] : event_to_groups) {
      event_id_to_state_group.insert_or_assign(ev_id, sg);
    }
  }

  std::set<std::int64_t> old_state_groups;
  for (const auto& ev_id : old_latest_event_ids) {
    old_state_groups.insert(event_id_to_state_group.at(ev_id));
  }

  std::set<std::int64_t> new_state_groups;
  for (const auto& ev_id : new_latest_event_ids) {
    new_state_groups.insert(event_id_to_state_group.at(ev_id));
  }

  if (old_state_groups == new_state_groups) {
    return {std::nullopt, std::nullopt, std::move(new_latest_event_ids)};
  }

  if (new_state_groups.size() == 1 && old_state_groups.size() == 1) {
    const std::int64_t old_sg = *old_state_groups.begin();
    const std::int64_t new_sg = *new_state_groups.begin();
    const auto dit = state_group_deltas.find({old_sg, new_sg});
    if (dit != state_group_deltas.end()) {
      return {std::nullopt, dit->second, std::move(new_latest_event_ids)};
    }
  }

  const auto state_groups_map =
      state_store_->_get_state_for_groups(new_state_groups);

  if (new_state_groups.size() == 1) {
    const std::int64_t only_sg = *new_state_groups.begin();
    return {state_groups_map.at(only_sg),
            std::nullopt,
            std::move(new_latest_event_ids)};
  }

  std::map<std::int64_t, pcp::state::StateMap> state_groups;
  for (const std::int64_t sg : new_state_groups) {
    state_groups.emplace(sg, state_groups_map.at(sg));
  }

  pcp::state::EventMap events_map;
  events_map.reserve(events_context.size());
  for (const auto& [ev, _] : events_context) {
    events_map.emplace(ev->event_id(), ev);
  }

  std::optional<std::string> room_version;
  for (const auto& [ev, _] : events_context) {
    if (ev->type() == pcp::api::EventTypes::Create &&
        ev->state_key().has_value() && ev->state_key()->empty()) {
      if (ev->content().is_object()) {
        if (auto it = ev->content().find("room_version");
            it != ev->content().end() && it->is_string()) {
          room_version = it->get<std::string>();
        }
      }
      if (!room_version.has_value()) {
        room_version = "1";
      }
      break;
    }
  }
  if (!room_version.has_value()) {
    room_version = main_store_->get_room_version_id(room_id);
  }

  persist_logger()->debug("calling resolve_state_groups from persist_events");

  pcp::state::DatabaseStateResolutionStore state_res_store(
      main_store_, state_deletion_store_);
  const auto res = runtime_.state_resolution_handler->resolve_state_groups(
      room_id, *room_version, state_groups, &events_map, state_res_store);

  state_resolutions_during_persistence().labels(pcp::metrics::LabelValues{runtime_.server_name}).inc();

  const auto res_sg = res->state_group();
  if (should_prune && res_sg.has_value() && *res_sg != 0 &&
      new_state_groups.contains(*res_sg)) {
    new_latest_event_ids = _prune_extremities(
        room_id,
        new_latest_event_ids,
        *res_sg,
        event_id_to_state_group,
        events_context);
  }

  auto full_state = res->get_state(*state_controller_);
  return {std::move(full_state), std::nullopt, std::move(new_latest_event_ids)};
}

std::set<std::string> EventsPersistenceStorageController::_prune_extremities(
    const std::string& room_id,
    const std::set<std::string>& new_latest_event_ids,
    std::int64_t resolved_state_group,
    const std::unordered_map<std::string, std::int64_t>& event_id_to_state_group,
    const std::vector<EventPersistencePair>& events_context) {
  potential_times_prune_extremities().labels(pcp::metrics::LabelValues{runtime_.server_name}).inc();

  std::set<std::string> new_new_extrems;
  std::set<std::string> dropped_extrems;
  for (const auto& e : new_latest_event_ids) {
    if (event_id_to_state_group.at(e) == resolved_state_group) {
      new_new_extrems.insert(e);
    } else {
      dropped_extrems.insert(e);
    }
  }

  auto log = persist_logger();
  log->debug("Might drop extremities: " + pcp::util::shortstr(dropped_extrems));

  for (const auto& [ev, _] : events_context) {
    if (dropped_extrems.contains(ev->event_id())) {
      log->debug("Not dropping extremities: " + ev->event_id() +
                 " is being persisted");
      return new_latest_event_ids;
    }
  }

  std::vector<std::string> dropped_vec(dropped_extrems.begin(),
                                       dropped_extrems.end());
  const auto dropped_events = main_store_->get_events_ext(
      dropped_vec,
      /*allow_rejected=*/true,
      /*get_prev_content=*/false,
      EventRedactBehaviour::AsIs);

  std::set<std::string> new_senders;
  std::int64_t current_depth = 0;
  bool first_depth = true;
  for (const auto& [ev, _] : events_context) {
    new_senders.insert(pcp::types::get_domain_from_id(ev->sender()));
    if (first_depth || ev->depth() > current_depth) {
      current_depth = ev->depth();
      first_depth = false;
    }
  }

  const std::int64_t one_day_ago =
      (runtime_.clock != nullptr ? runtime_.clock->time_msec() : 0) -
      24LL * 60 * 60 * 1000;

  for (const auto& [_, event] : dropped_events) {
    // Рекурсивная проверка: локальные dummy-события не должны ссылаться на локальные события.
    std::vector<pcp::events::EventPtr> events_to_check{event};
    while (!events_to_check.empty()) {
      std::set<std::string> next_event_ids;
      for (const auto& ev_check : events_to_check) {
        if (runtime_.is_mine_id(ev_check->sender())) {
          if (ev_check->type() != pcp::api::EventTypes::Dummy) {
            log->debug("Not dropping own event");
            return new_latest_event_ids;
          }
          for (const auto& prev_id : ev_check->prev_event_ids()) {
            next_event_ids.insert(prev_id);
          }
        }
      }

      if (next_event_ids.empty()) {
        break;
      }

      std::vector<std::string> next_vec(next_event_ids.begin(),
                                        next_event_ids.end());
      const auto prev_events = main_store_->get_events_ext(
          next_vec,
          /*allow_rejected=*/true,
          /*get_prev_content=*/false,
          EventRedactBehaviour::AsIs);
      events_to_check.clear();
      events_to_check.reserve(prev_events.size());
      for (const auto& [__, pev] : prev_events) {
        events_to_check.push_back(pev);
      }
    }

    if (event->origin_server_ts() < one_day_ago &&
        event->depth() < current_depth - 100) {
      continue;
    }

    if (new_senders.contains(pcp::types::get_domain_from_id(event->sender())) &&
        event->depth() < current_depth - 20) {
      continue;
    }

    log->debug("Not dropping as too new and not in new_senders: " +
               pcp::util::shortstr(new_senders));
    return new_latest_event_ids;
  }

  times_pruned_extremities().labels(pcp::metrics::LabelValues{runtime_.server_name}).inc();

  log->info("Pruning forward extremities in room " + room_id + ": from " +
            pcp::util::shortstr(new_latest_event_ids) + " -> " +
            pcp::util::shortstr(new_new_extrems));
  return new_new_extrems;
}

DeltaState EventsPersistenceStorageController::_calculate_state_delta(
    const std::string& room_id,
    const pcp::types::StateMap<std::string>& current_state) {
  const auto existing_state = main_store_->get_partial_current_state_ids(room_id);

  DeltaState delta;
  for (const auto& [key, _] : existing_state) {
    if (!current_state.contains(key)) {
      delta.to_delete.push_back(key);
    }
  }

  for (const auto& [key, ev_id] : current_state) {
    const auto it = existing_state.find(key);
    if (it == existing_state.end() || it->second != ev_id) {
      delta.to_insert.emplace(key, ev_id);
    }
  }

  return delta;
}

bool EventsPersistenceStorageController::_is_server_still_joined(
    const std::string& room_id,
    const std::vector<EventPersistencePair>& ev_ctx_rm,
    const DeltaState& delta) {
  bool local_membership_changed = false;
  for (const auto& key : delta.to_delete) {
    if (key.first == pcp::api::EventTypes::Member &&
        runtime_.is_mine_id(key.second)) {
      local_membership_changed = true;
      break;
    }
  }
  if (!local_membership_changed) {
    for (const auto& [key, _] : delta.to_insert) {
      if (key.first == pcp::api::EventTypes::Member &&
          runtime_.is_mine_id(key.second)) {
        local_membership_changed = true;
        break;
      }
    }
  }
  if (!local_membership_changed) {
    return true;
  }

  std::vector<std::string> events_to_check;
  for (const auto& [key, event_id] : delta.to_insert) {
    if (key.first != pcp::api::EventTypes::Member ||
        !runtime_.is_mine_id(key.second)) {
      continue;
    }
    for (const auto& [event, _] : ev_ctx_rm) {
      if (event != nullptr && event_id == event->event_id()) {
        if (event->membership() == std::string(pcp::api::Membership::JOIN)) {
          return true;
        }
      }
    }
    events_to_check.push_back(event_id);
  }

  if (!events_to_check.empty()) {
    const auto members =
        main_store_->get_membership_from_event_ids(events_to_check);
    for (const auto& [_, member] : members) {
      if (member.has_value() &&
          member->membership == pcp::api::Membership::JOIN) {
        return true;
      }
    }
  }

  std::vector<std::string> users_to_ignore;
  for (const auto& [key, _] : delta.to_insert) {
    if (key.first == pcp::api::EventTypes::Member &&
        runtime_.is_mine_id(key.second)) {
      users_to_ignore.push_back(key.second);
    }
  }
  for (const auto& key : delta.to_delete) {
    if (key.first == pcp::api::EventTypes::Member &&
        runtime_.is_mine_id(key.second)) {
      users_to_ignore.push_back(key.second);
    }
  }

  return main_store_->is_local_host_in_room_ignoring_users(
      room_id, users_to_ignore);
}

// ============================================================================
// PurgeEventsStorageController (purge_events.py)
// ============================================================================

PurgeEventsStorageController::PurgeEventsStorageController(
    ControllerRuntime runtime, Databases stores)
    : runtime_(std::move(runtime)),
      stores_(std::move(stores)),
      lifetime_slot_(std::make_shared<LifetimeSlot>()) {
  const bool run_bg_tasks =
      runtime_.config == nullptr || runtime_.config->worker.run_background_tasks;

  if (run_bg_tasks && runtime_.clock != nullptr) {
    std::weak_ptr<LifetimeSlot> weak_slot = lifetime_slot_;
    delete_state_loop_call_ = runtime_.clock->looping_call(
        [this, weak_slot]() {
          if (auto slot = weak_slot.lock()) {
            std::lock_guard<std::mutex> lock(slot->mutex);
            if (!slot->alive) {
              return;
            }
            pcp::metrics::run_as_background_process(
                "_delete_state_groups_loop",
                runtime_.server_name,
                [this]() { _delete_state_groups_loop(); });
          }
        },
        std::chrono::minutes(1));
  }

  if (stores_.state_background_updater != nullptr) {
    stores_.state_background_updater->register_background_update_handler(
        std::string(MARK_UNREFERENCED_STATE_GROUPS_FOR_DELETION_BG_UPDATE),
        [this](const pcp::Json& progress, std::int64_t batch_size) {
          return _background_delete_unreferenced_state_groups(
              progress, batch_size);
        });
  }
}

PurgeEventsStorageController::~PurgeEventsStorageController() {
  {
    std::lock_guard<std::mutex> lock(lifetime_slot_->mutex);
    lifetime_slot_->alive = false;
  }
  if (delete_state_loop_call_ != nullptr) {
    delete_state_loop_call_->stop();
  }
}

void PurgeEventsStorageController::purge_room(const std::string& room_id) {
  pcp::logging::PreserveLoggingContext ctx_guard(
      pcp::logging::nested_logging_context(room_id));
  stores_.main->purge_room(room_id);
  stores_.state->purge_room_state(room_id);
}

void PurgeEventsStorageController::purge_history(const std::string& room_id,
                                                 const std::string& token,
                                                 bool delete_local_events) {
  pcp::logging::PreserveLoggingContext ctx_guard(
      pcp::logging::nested_logging_context(room_id));
  const auto state_groups =
      stores_.main->purge_history(room_id, token, delete_local_events);

  purge_logger()->info("[purge] finding state groups that can be deleted");
  const auto sg_to_delete = _find_unreferenced_groups(state_groups);

  if (stores_.state_deletion != nullptr && !sg_to_delete.empty()) {
    stores_.state_deletion->mark_state_groups_as_pending_deletion(sg_to_delete);
  }
}

std::set<std::int64_t> PurgeEventsStorageController::_find_unreferenced_groups(
    const std::set<std::int64_t>& state_groups) {
  std::set<std::int64_t> referenced_groups;
  std::map<std::int64_t, std::int64_t> prev_groups;
  std::set<std::int64_t> state_groups_seen = state_groups;
  std::set<std::int64_t> next_to_search = state_groups;

  while (!next_to_search.empty()) {
    std::set<std::int64_t> current_search;
    if (next_to_search.size() < 100) {
      current_search = std::move(next_to_search);
      next_to_search.clear();
    } else {
      auto it = next_to_search.begin();
      for (std::size_t i = 0; i < 100 && it != next_to_search.end(); ++i) {
        current_search.insert(*it);
        it = next_to_search.erase(it);
      }
    }

    const auto referenced =
        stores_.main->get_referenced_state_groups(current_search);
    referenced_groups.insert(referenced.begin(), referenced.end());

    for (const std::int64_t sg : referenced) {
      current_search.erase(sg);
    }
    if (current_search.empty()) {
      continue;
    }

    const auto edges = stores_.state->get_previous_state_groups(current_search);
    for (const auto& [_, prev_sg] : edges) {
      if (state_groups_seen.insert(prev_sg).second) {
        next_to_search.insert(prev_sg);
      }
    }

    const auto next_edges = stores_.state->get_next_state_groups(current_search);
    for (const auto& [child_sg, parent_sg] : next_edges) {
      prev_groups.insert_or_assign(child_sg, parent_sg);
      if (state_groups_seen.insert(child_sg).second) {
        next_to_search.insert(child_sg);
      }
    }
  }

  std::set<std::int64_t> to_delete;
  for (const std::int64_t sg : state_groups_seen) {
    if (!referenced_groups.contains(sg)) {
      to_delete.insert(sg);
    }
  }

  // Нельзя удалять предка любой группы, которая остаётся в БД.
  for (const auto& [state_group, parent_group] : prev_groups) {
    if (to_delete.contains(state_group)) {
      continue;
    }
    std::optional<std::int64_t> in_use_group = parent_group;
    while (in_use_group.has_value() && to_delete.contains(*in_use_group)) {
      to_delete.erase(*in_use_group);
      const auto pit = prev_groups.find(*in_use_group);
      if (pit != prev_groups.end()) {
        in_use_group = pit->second;
      } else {
        in_use_group.reset();
      }
    }
  }

  return to_delete;
}

void PurgeEventsStorageController::_delete_state_groups_loop() {
  if (stores_.state_deletion == nullptr) {
    return;
  }

  while (true) {
    const auto next_to_delete =
        stores_.state_deletion->get_next_state_group_collection_to_delete();
    if (!next_to_delete.has_value()) {
      break;
    }

    const auto& [room_id, groups_to_sequences] = *next_to_delete;
    std::vector<std::int64_t> sg_keys;
    sg_keys.reserve(groups_to_sequences.size());
    for (const auto& [sg, _] : groups_to_sequences) {
      sg_keys.push_back(sg);
    }
    purge_logger()->info("[purge] deleting state groups for room " + room_id +
                         ": " + pcp::util::shortstr(sg_keys, 10));

    const bool made_progress =
        _delete_state_groups(room_id, groups_to_sequences);
    if (!made_progress) {
      break;
    }
  }
}

bool PurgeEventsStorageController::_delete_state_groups(
    const std::string& room_id,
    const std::map<std::int64_t, std::int64_t>& groups_to_sequences) {
  std::set<std::int64_t> candidate_sgs;
  for (const auto& [sg, _] : groups_to_sequences) {
    candidate_sgs.insert(sg);
  }

  const auto referenced_state_groups =
      stores_.main->get_referenced_state_groups(candidate_sgs);

  std::map<std::int64_t, std::int64_t> remaining;
  if (!referenced_state_groups.empty()) {
    if (stores_.state_deletion != nullptr) {
      stores_.state_deletion->mark_state_groups_as_used(referenced_state_groups);
    }
    for (const auto& [sg, seq] : groups_to_sequences) {
      if (!referenced_state_groups.contains(sg)) {
        remaining.emplace(sg, seq);
      }
    }
  } else {
    remaining = groups_to_sequences;
  }

  if (remaining.empty()) {
    return !referenced_state_groups.empty();
  }

  return stores_.state->purge_unreferenced_state_groups(room_id, remaining);
}

std::int64_t
PurgeEventsStorageController::_background_delete_unreferenced_state_groups(
    const pcp::Json& progress, std::int64_t batch_size) {
  std::optional<std::int64_t> last_checked_state_group;
  if (progress.is_object()) {
    if (auto it = progress.find("last_checked_state_group");
        it != progress.end() && it->is_number_integer()) {
      last_checked_state_group = it->get<std::int64_t>();
    }
  }

  if (!last_checked_state_group.has_value()) {
    const auto max_id_opt = stores_.state->db_pool().run_interaction(
        "get_max_state_group",
        [](LoggingTransaction& txn) -> std::optional<std::int64_t> {
          txn.execute("SELECT MAX(id) FROM state_groups");
          const auto row = txn.fetchone();
          if (!row.has_value() || row->empty() || sql_is_null((*row)[0])) {
            return std::nullopt;
          }
          return sql_as_int((*row)[0]);
        });
    if (!max_id_opt.has_value()) {
      if (stores_.state_background_updater != nullptr) {
        stores_.state_background_updater->end_background_update(
            MARK_UNREFERENCED_STATE_GROUPS_FOR_DELETION_BG_UPDATE);
      }
      return batch_size;
    }
    last_checked_state_group = *max_id_opt + 1;
  }

  auto [next_last_checked, final_batch] =
      _delete_unreferenced_state_groups_batch(
          *last_checked_state_group, batch_size);

  if (stores_.state_background_updater != nullptr) {
    if (!final_batch) {
      stores_.state_background_updater->background_update_progress(
          MARK_UNREFERENCED_STATE_GROUPS_FOR_DELETION_BG_UPDATE,
          pcp::Json{{"last_checked_state_group", next_last_checked}});
    } else {
      stores_.state_background_updater->end_background_update(
          MARK_UNREFERENCED_STATE_GROUPS_FOR_DELETION_BG_UPDATE);
    }
  }

  return batch_size;
}

std::pair<std::int64_t, bool>
PurgeEventsStorageController::_delete_unreferenced_state_groups_batch(
    std::int64_t last_checked_state_group, std::int64_t batch_size) {
  auto [to_delete, next_last_checked, final_batch] =
      _find_unreferenced_groups_for_background_deletion(
          last_checked_state_group, batch_size);

  if (to_delete.empty()) {
    return {next_last_checked, final_batch};
  }

  if (stores_.state_deletion != nullptr) {
    stores_.state_deletion->mark_state_groups_as_pending_deletion(to_delete);
  }
  return {next_last_checked, final_batch};
}

std::tuple<std::set<std::int64_t>, std::int64_t, bool>
PurgeEventsStorageController::_find_unreferenced_groups_for_background_deletion(
    std::int64_t last_checked_state_group, std::int64_t batch_size) {
  auto [state_groups_to_deletion, state_group_edges] =
      stores_.state->db_pool().run_interaction(
          "get_next_state_groups_marked_for_deletion",
          [last_checked_state_group, batch_size](LoggingTransaction& txn) {
            const std::string sql =
                "SELECT s.id, e.state_group, d.state_group "
                "FROM ("
                "    SELECT id FROM state_groups "
                "    WHERE id < ? ORDER BY id DESC LIMIT ?"
                ") AS s "
                "LEFT JOIN state_group_edges AS e ON (s.id = e.prev_state_group) "
                "LEFT JOIN state_groups_pending_deletion AS d "
                "    ON (e.state_group = d.state_group)";
            txn.execute(sql, {last_checked_state_group, batch_size});

            std::map<std::int64_t, bool> sg_to_del;
            std::map<std::int64_t, std::int64_t> sg_to_prev;

            for (const auto& row : txn.fetchall()) {
              if (row.size() < 3 || sql_is_null(row[0])) {
                continue;
              }
              const std::int64_t state_group = sql_as_int(row[0]);
              const auto next_edge = sql_as_opt_int(row[1]);
              const auto pending_deletion = sql_as_opt_int(row[2]);

              if (next_edge.has_value()) {
                sg_to_prev.insert_or_assign(*next_edge, state_group);
              }

              if (next_edge.has_value() &&
                  (!pending_deletion.has_value() || *pending_deletion == 0)) {
                const auto nit = sg_to_del.find(*next_edge);
                if (nit == sg_to_del.end() || !nit->second) {
                  sg_to_del[state_group] = false;
                } else {
                  sg_to_del.try_emplace(state_group, true);
                }
              } else {
                sg_to_del.try_emplace(state_group, true);
              }
            }

            return std::make_pair(std::move(sg_to_del), std::move(sg_to_prev));
          });

  std::set<std::int64_t> deletion_candidates;
  for (const auto& [sg, can_del] : state_groups_to_deletion) {
    if (can_del) {
      deletion_candidates.insert(sg);
    }
  }

  bool final_batch = false;
  std::int64_t next_last_checked = last_checked_state_group;
  if (static_cast<std::int64_t>(state_groups_to_deletion.size()) < batch_size) {
    final_batch = true;
  } else if (!state_groups_to_deletion.empty()) {
    // std::map отсортирован по возрастанию ключа -> begin() даёт минимум.
    next_last_checked = state_groups_to_deletion.begin()->first;
  }

  if (state_groups_to_deletion.empty()) {
    return {{}, next_last_checked, final_batch};
  }

  const auto referenced =
      stores_.main->get_referenced_state_groups(deletion_candidates);

  // Удаляем из кандидатов все группы, прямо ссылающиеся на события или
  // являющиеся предками таких групп в пределах текущего пакета.
  for (const std::int64_t referenced_group : referenced) {
    std::optional<std::int64_t> group = referenced_group;
    while (group.has_value()) {
      deletion_candidates.erase(*group);
      const auto eit = state_group_edges.find(*group);
      if (eit != state_group_edges.end()) {
        group = eit->second;
      } else {
        group.reset();
      }
    }
  }

  return {std::move(deletion_candidates), next_last_checked, final_batch};
}

// ============================================================================
// StatsStorageController (stats.py)
// ============================================================================

std::vector<std::string> parse_pg_text_array(std::string_view pg_array) {
  std::vector<std::string> result;
  if (pg_array.size() < 2 || pg_array.front() != '{' || pg_array.back() != '}') {
    return result;
  }
  const std::string_view inner = pg_array.substr(1, pg_array.size() - 2);
  if (inner.empty()) {
    return result;
  }

  std::size_t i = 0;
  while (i < inner.size()) {
    std::string elem;
    if (inner[i] == '"') {
      ++i;
      while (i < inner.size()) {
        if (inner[i] == '\\' && i + 1 < inner.size()) {
          elem.push_back(inner[i + 1]);
          i += 2;
        } else if (inner[i] == '"') {
          ++i;
          break;
        } else {
          elem.push_back(inner[i]);
          ++i;
        }
      }
      if (i < inner.size() && inner[i] == ',') {
        ++i;
      }
      result.push_back(std::move(elem));
    } else {
      const std::size_t comma = inner.find(',', i);
      const std::size_t end = (comma == std::string_view::npos) ? inner.size() : comma;
      elem.assign(inner.substr(i, end - i));
      if (elem == "NULL") {
        elem.clear();
      }
      result.push_back(std::move(elem));
      i = (comma == std::string_view::npos) ? inner.size() : comma + 1;
    }
  }
  return result;
}

std::vector<double> parse_pg_numeric_array(std::string_view pg_array) {
  const auto tokens = parse_pg_text_array(pg_array);
  std::vector<double> result;
  result.reserve(tokens.size());
  for (const auto& tok : tokens) {
    if (tok.empty()) {
      result.push_back(0.0);
    } else {
      try {
        result.push_back(std::stod(tok));
      } catch (...) {
        result.push_back(0.0);
      }
    }
  }
  return result;
}

StatsStorageController::StatsStorageController(ControllerRuntime runtime,
                                               Databases stores)
    : runtime_(std::move(runtime)), stores_(std::move(stores)) {}

std::vector<std::pair<std::string, std::int64_t>>
StatsStorageController::get_room_db_size_estimate() {
  if (!stores_.main->database_engine().is_postgres()) {
    throw pcp::api::SynapseError(400, "Endpoint requires using PostgreSQL");
  }
  if (!stores_.state->database_engine().is_postgres()) {
    throw pcp::api::SynapseError(400, "Endpoint requires using PostgreSQL");
  }

  std::unordered_map<std::string, std::int64_t> room_estimates;

  const std::string table_sql = "SELECT pg_total_relation_size(?)";
  const std::string column_sql =
      "SELECT most_common_vals::TEXT::TEXT[], most_common_freqs::TEXT::NUMERIC[] "
      "FROM pg_stats "
      "WHERE tablename = ? and attname = 'room_id'";

  auto accumulate_txn = [&](LoggingTransaction& txn,
                            const std::vector<std::string>& tables) {
    for (const auto& table : tables) {
      txn.execute(table_sql, {table});
      const auto size_row = txn.fetchone();
      if (!size_row.has_value() || size_row->empty() ||
          sql_is_null((*size_row)[0])) {
        throw std::runtime_error(
            "pg_total_relation_size returned no row for table " + table);
      }
      const std::int64_t table_size = sql_as_int((*size_row)[0]);

      txn.execute(column_sql, {table});
      const auto stats_row = txn.fetchone();
      if (!stats_row.has_value() || stats_row->size() < 2 ||
          sql_is_null((*stats_row)[0]) || sql_is_null((*stats_row)[1])) {
        continue;
      }

      const auto vals = parse_pg_text_array(sql_as_str((*stats_row)[0]));
      const auto freqs = parse_pg_numeric_array(sql_as_str((*stats_row)[1]));
      const std::size_t count = std::min(vals.size(), freqs.size());
      for (std::size_t i = 0; i < count; ++i) {
        if (vals[i].empty()) {
          continue;
        }
        room_estimates[vals[i]] +=
            static_cast<std::int64_t>(freqs[i] * static_cast<double>(table_size));
      }
    }
  };

  stores_.main->db_pool().run_interaction(
      "get_room_db_size_estimate_main",
      [&](LoggingTransaction& txn) {
        accumulate_txn(txn,
                       {
                           "event_json",
                           "events",
                           "event_search",
                           "event_edges",
                           "event_push_actions",
                           "stream_ordering_to_exterm",
                       });
      });

  stores_.state->db_pool().run_interaction(
      "get_room_db_size_estimate_state",
      [&](LoggingTransaction& txn) {
        accumulate_txn(txn, {"state_groups_state"});
      });

  std::vector<std::pair<std::string, std::int64_t>> sorted(
      room_estimates.begin(), room_estimates.end());
  std::sort(sorted.begin(), sorted.end(), [](const auto& a, const auto& b) {
    if (a.second != b.second) {
      return a.second > b.second;
    }
    return a.first < b.first;
  });

  if (sorted.size() > 10) {
    sorted.resize(10);
  }
  return sorted;
}

// ============================================================================
// StorageControllers (__init__.py)
// ============================================================================

void EventsPersistenceStorageController::shutdown() {
  if (event_persist_queue_ != nullptr) {
    event_persist_queue_->wait_all_idle();
  }
}

void StorageControllers::shutdown() {
  if (persistence != nullptr) {
    persistence->shutdown();
  }
}

StorageControllers::StorageControllers(ControllerRuntime runtime,
                                       Databases stores)
    : main(stores.main),
      purge_events(
          std::make_shared<PurgeEventsStorageController>(runtime, stores)),
      state(std::make_shared<StateStorageController>(runtime, stores)),
      stats(std::make_shared<StatsStorageController>(runtime, stores)) {
  if (stores.persist_events != nullptr) {
    persistence = std::make_shared<EventsPersistenceStorageController>(
        std::move(runtime), std::move(stores), state);
  }
}

}  // namespace pcp::storage::controllers
