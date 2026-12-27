#include "pcp/state/state_handler.hpp"

#include "pcp/api/errors.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/util/runtime_helpers.hpp"
#include "pcp/util/stringutils.hpp"

#include <algorithm>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pcp::state {

namespace {

using pcp::api::EventTypes;
using pcp::api::KNOWN_ROOM_VERSIONS;
using pcp::api::Membership;
using pcp::api::RoomVersion;
using pcp::api::StateResolutionVersions;
using pcp::events::EventBase;
using pcp::events::supports_msc4242_state_dag;
using pcp::types::StateFilter;
using pcp::types::get_domain_from_id;

std::shared_ptr<pcp::logging::Logger> state_logger() {
  return pcp::logging::get_logger("synapse.state");
}

std::shared_ptr<pcp::logging::Logger> state_metrics_logger() {
  return pcp::logging::get_logger("synapse.state.metrics");
}

// Сериализует карту состояния (type, state_key) -> event_id в JSON-массив троек.
pcp::Json encode_state_dict(const std::optional<StateMap>& state_dict) {
  if (!state_dict.has_value()) {
    return nullptr;
  }
  pcp::Json arr = pcp::Json::array();
  for (const auto& [key, val] : *state_dict) {
    arr.push_back(pcp::Json::array({key.first, key.second, val}));
  }
  return arr;
}

std::optional<StateMap> decode_state_dict(const pcp::Json& input) {
  if (input.is_null()) {
    return std::nullopt;
  }
  if (!input.is_array()) {
    throw std::invalid_argument("Expected JSON array for encoded StateMap");
  }
  StateMap out;
  for (const auto& entry : input) {
    if (!entry.is_array() || entry.size() != 3 || !entry[0].is_string() ||
        !entry[1].is_string() || !entry[2].is_string()) {
      throw std::invalid_argument("Invalid tuple in encoded StateMap");
    }
    out.emplace(
        StateKey{entry[0].get<std::string>(), entry[1].get<std::string>()},
        entry[2].get<std::string>());
  }
  return out;
}

pcp::Json encode_state_group_deltas(const StateGroupDeltasMap& deltas) {
  pcp::Json arr = pcp::Json::array();
  for (const auto& [pair_key, state_map] : deltas) {
    arr.push_back(pcp::Json::array(
        {pair_key.first, pair_key.second, encode_state_dict(state_map)}));
  }
  return arr;
}

StateGroupDeltasMap decode_state_group_deltas(const pcp::Json& input) {
  StateGroupDeltasMap deltas;
  if (input.is_null()) {
    return deltas;
  }
  if (!input.is_array()) {
    throw std::invalid_argument("Expected JSON array for state_group_deltas");
  }
  for (const auto& entry : input) {
    if (!entry.is_array() || entry.size() != 3 || !entry[0].is_number_integer() ||
        !entry[1].is_number_integer()) {
      throw std::invalid_argument("Invalid entry in state_group_deltas");
    }
    const std::int64_t g1 = entry[0].get<std::int64_t>();
    const std::int64_t g2 = entry[1].get<std::int64_t>();
    auto decoded = decode_state_dict(entry[2]);
    if (!decoded.has_value()) {
      throw std::invalid_argument("Null state_dict in state_group_deltas");
    }
    deltas.emplace(std::make_pair(g1, g2), std::move(*decoded));
  }
  return deltas;
}

// Вычисляет auth_difference и (при conflicted_state != nullopt) conflicted_subgraph
// по полному графу auth_events в памяти (используется InMemoryStateResolutionStore и InMemoryStateStorage).
StateDifference compute_in_memory_auth_chain_difference(
    const EventMap& events,
    const std::vector<std::set<std::string>>& state_sets,
    const std::optional<std::set<std::string>>& conflicted_state,
    const std::optional<std::set<std::string>>&
        additional_backwards_reachable_conflicted_events) {
  StateDifference diff;
  if (state_sets.empty()) {
    if (conflicted_state.has_value()) {
      diff.conflicted_subgraph = std::set<std::string>{};
    }
    return diff;
  }

  auto collect_auth_chain = [&](const std::set<std::string>& roots) {
    std::set<std::string> visited;
    std::vector<std::string> stack(roots.begin(), roots.end());
    while (!stack.empty()) {
      std::string eid = std::move(stack.back());
      stack.pop_back();
      if (!visited.insert(eid).second) {
        continue;
      }
      const auto it = events.find(eid);
      if (it == events.end() || !it->second) {
        continue;
      }
      for (const auto& aid : it->second->auth_event_ids()) {
        if (!visited.contains(aid)) {
          stack.push_back(aid);
        }
      }
    }
    return visited;
  };

  std::vector<std::set<std::string>> chains;
  chains.reserve(state_sets.size());
  for (const auto& s : state_sets) {
    chains.push_back(collect_auth_chain(s));
  }

  std::set<std::string> union_set = chains.front();
  std::set<std::string> intersection_set = chains.front();
  for (std::size_t i = 1; i < chains.size(); ++i) {
    union_set.insert(chains[i].begin(), chains[i].end());
    std::set<std::string> next_common;
    for (const auto& eid : intersection_set) {
      if (chains[i].contains(eid)) {
        next_common.insert(eid);
      }
    }
    intersection_set = std::move(next_common);
  }

  for (const auto& eid : union_set) {
    if (!intersection_set.contains(eid)) {
      diff.auth_difference.insert(eid);
    }
  }

  // Для state res v2.1 (MSC4297) вычисляем конфликтный подграф как пересечение
  // обратно достижимых и прямо достижимых событий от конфликтных вершин.
  if (conflicted_state.has_value()) {
    std::set<std::string> subgraph;

    // Собираем прямой граф (auth_id -> зависимые события) по всем достижимым узлам.
    std::set<std::string> dag_nodes = union_set;
    if (!conflicted_state->empty()) {
      const auto extra = collect_auth_chain(*conflicted_state);
      dag_nodes.insert(extra.begin(), extra.end());
    }
    if (additional_backwards_reachable_conflicted_events.has_value() &&
        !additional_backwards_reachable_conflicted_events->empty()) {
      const auto extra =
          collect_auth_chain(*additional_backwards_reachable_conflicted_events);
      dag_nodes.insert(extra.begin(), extra.end());
    }

    std::unordered_map<std::string, std::vector<std::string>> forward_adj;
    for (const auto& eid : dag_nodes) {
      const auto it = events.find(eid);
      if (it == events.end() || !it->second) {
        continue;
      }
      for (const auto& aid : it->second->auth_event_ids()) {
        forward_adj[aid].push_back(eid);
      }
    }

    std::set<std::string> backwards_seeds = *conflicted_state;
    if (additional_backwards_reachable_conflicted_events.has_value()) {
      backwards_seeds.insert(
          additional_backwards_reachable_conflicted_events->begin(),
          additional_backwards_reachable_conflicted_events->end());
    }
    const std::set<std::string> backwards_reachable = collect_auth_chain(backwards_seeds);

    std::set<std::string> forwards_reachable;
    std::vector<std::string> fwd_stack(conflicted_state->begin(), conflicted_state->end());
    while (!fwd_stack.empty()) {
      std::string eid = std::move(fwd_stack.back());
      fwd_stack.pop_back();
      if (!forwards_reachable.insert(eid).second) {
        continue;
      }
      const auto adj_it = forward_adj.find(eid);
      if (adj_it != forward_adj.end()) {
        for (const auto& next_id : adj_it->second) {
          if (!forwards_reachable.contains(next_id)) {
            fwd_stack.push_back(next_id);
          }
        }
      }
    }

    for (const auto& eid : backwards_reachable) {
      if (forwards_reachable.contains(eid)) {
        subgraph.insert(eid);
      }
    }

    diff.conflicted_subgraph = std::move(subgraph);
  }

  return diff;
}

}  // namespace

// ============================================================================
// Константы, метрики и вспомогательные функции
// ============================================================================

std::string gen_state_id() {
  static std::atomic<std::uint64_t> next_state_id{1};
  const std::uint64_t id = next_state_id.fetch_add(1, std::memory_order_relaxed);
  return "X" + std::to_string(id);
}

std::size_t state_map_size(const StateMap& state_map) noexcept {
  return state_map.size();
}

pcp::metrics::Histogram& state_groups_histogram() {
  static pcp::metrics::Histogram histogram(
      "synapse_state_number_state_groups_in_resolution",
      "Number of state groups used when performing a state resolution",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)},
      {1.0,
       2.0,
       3.0,
       5.0,
       7.0,
       10.0,
       15.0,
       20.0,
       50.0,
       100.0,
       200.0,
       500.0,
       std::numeric_limits<double>::infinity()});
  return histogram;
}

pcp::metrics::Counter& biggest_room_by_cpu_counter() {
  static pcp::metrics::Counter counter(
      "synapse_state_res_cpu_for_biggest_room_seconds",
      "CPU time spent performing state resolution for the single most expensive "
      "room for state resolution",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& biggest_room_by_db_counter() {
  static pcp::metrics::Counter counter(
      "synapse_state_res_db_for_biggest_room_seconds",
      "Database time spent performing state resolution for the single most "
      "expensive room for state resolution",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Histogram& state_res_cpu_times() {
  static pcp::metrics::Histogram histogram(
      "synapse_state_res_cpu_for_all_rooms_seconds",
      "CPU time (utime+stime) spent computing a single state resolution",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return histogram;
}

pcp::metrics::Histogram& state_res_db_times() {
  static pcp::metrics::Histogram histogram(
      "synapse_state_res_db_for_all_rooms_seconds",
      "Database time spent computing a single state resolution",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return histogram;
}

DeltaState calculate_state_delta(
    const StateMap& existing_state, const StateMap& new_state) {
  DeltaState delta;

  for (const auto& [key, ev_id] : existing_state) {
    (void)ev_id;
    if (new_state.find(key) == new_state.end()) {
      delta.to_delete.push_back(key);
    }
  }

  for (const auto& [key, ev_id] : new_state) {
    const auto existing_it = existing_state.find(key);
    if (existing_it == existing_state.end() || existing_it->second != ev_id) {
      delta.to_insert.emplace(key, ev_id);
    }
  }

  return delta;
}

// ============================================================================
// DatabaseStateResolutionStore
// ============================================================================

DatabaseStateResolutionStore::DatabaseStateResolutionStore(
    std::shared_ptr<StateMainStore> main_store,
    std::shared_ptr<StateDeletionStore> state_deletion_store)
    : main_store_(std::move(main_store)),
      state_deletion_store_(std::move(state_deletion_store)) {
  if (!main_store_) {
    throw std::invalid_argument("DatabaseStateResolutionStore requires non-null main_store");
  }
}

EventMap DatabaseStateResolutionStore::get_events(
    const std::vector<std::string>& event_ids, bool allow_rejected) {
  return main_store_->get_events(event_ids, allow_rejected);
}

StateDifference DatabaseStateResolutionStore::get_auth_chain_difference(
    const std::string& room_id,
    const std::vector<std::set<std::string>>& state_sets,
    const std::optional<std::set<std::string>>& conflicted_state,
    const std::optional<std::set<std::string>>&
        additional_backwards_reachable_conflicted_events) {
  return main_store_->get_auth_chain_difference_extended(
      room_id,
      state_sets,
      conflicted_state,
      additional_backwards_reachable_conflicted_events);
}

std::set<std::int64_t> DatabaseStateResolutionStore::check_state_groups_and_bump_deletion(
    const std::set<std::int64_t>& state_groups) {
  if (!state_deletion_store_) {
    return {};
  }
  return state_deletion_store_->check_state_groups_and_bump_deletion(state_groups);
}

// ============================================================================
// InMemoryStateResolutionStore
// ============================================================================

InMemoryStateResolutionStore::InMemoryStateResolutionStore(EventMap events)
    : events_(std::move(events)) {}

void InMemoryStateResolutionStore::add_event(EventPtr event) {
  if (!event) {
    return;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  events_[event->event_id()] = std::move(event);
}

void InMemoryStateResolutionStore::mark_state_group_deleted(std::int64_t state_group) {
  std::lock_guard<std::mutex> lock(mutex_);
  deleted_state_groups_.insert(state_group);
}

EventMap InMemoryStateResolutionStore::get_events(
    const std::vector<std::string>& event_ids, bool allow_rejected) {
  std::lock_guard<std::mutex> lock(mutex_);
  EventMap result;
  for (const auto& eid : event_ids) {
    const auto it = events_.find(eid);
    if (it != events_.end() && it->second) {
      if (allow_rejected || !it->second->rejected_reason().has_value()) {
        result.emplace(eid, it->second);
      }
    }
  }
  return result;
}

StateDifference InMemoryStateResolutionStore::get_auth_chain_difference(
    const std::string& room_id,
    const std::vector<std::set<std::string>>& state_sets,
    const std::optional<std::set<std::string>>& conflicted_state,
    const std::optional<std::set<std::string>>&
        additional_backwards_reachable_conflicted_events) {
  (void)room_id;
  std::lock_guard<std::mutex> lock(mutex_);
  return compute_in_memory_auth_chain_difference(
      events_,
      state_sets,
      conflicted_state,
      additional_backwards_reachable_conflicted_events);
}

std::set<std::int64_t> InMemoryStateResolutionStore::check_state_groups_and_bump_deletion(
    const std::set<std::int64_t>& state_groups) {
  std::lock_guard<std::mutex> lock(mutex_);
  std::set<std::int64_t> missing;
  for (const std::int64_t sg : state_groups) {
    if (deleted_state_groups_.contains(sg)) {
      missing.insert(sg);
    }
  }
  return missing;
}

// ============================================================================
// InMemoryStateStorage
// ============================================================================

void InMemoryStateStorage::set_room_version(
    std::string room_id, std::string room_version_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  room_versions_[std::move(room_id)] = std::move(room_version_id);
}

void InMemoryStateStorage::store_event(
    EventPtr event, std::optional<std::int64_t> state_group, bool partial_state) {
  if (!event) {
    return;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  const std::string eid = event->event_id();
  if (room_versions_.find(event->room_id()) == room_versions_.end()) {
    room_versions_[event->room_id()] = std::string(event->room_version().identifier);
  }
  events_[eid] = std::move(event);
  if (state_group.has_value()) {
    event_to_state_group_[eid] = *state_group;
  }
  if (partial_state) {
    partial_state_events_[eid] = true;
  } else {
    partial_state_events_.erase(eid);
  }
}

void InMemoryStateStorage::set_event_state_group(
    const std::string& event_id, std::int64_t state_group) {
  std::lock_guard<std::mutex> lock(mutex_);
  event_to_state_group_[event_id] = state_group;
}

void InMemoryStateStorage::set_current_state(
    const std::string& room_id, StateMap state) {
  std::lock_guard<std::mutex> lock(mutex_);
  current_room_states_[room_id] = std::move(state);
}

void InMemoryStateStorage::delete_state_group(std::int64_t state_group) {
  std::lock_guard<std::mutex> lock(mutex_);
  deleted_state_groups_.insert(state_group);
  state_groups_.erase(state_group);
}

EventMap InMemoryStateStorage::get_events(
    const std::vector<std::string>& event_ids, bool allow_rejected) {
  std::lock_guard<std::mutex> lock(mutex_);
  EventMap result;
  for (const auto& eid : event_ids) {
    const auto it = events_.find(eid);
    if (it != events_.end() && it->second) {
      if (allow_rejected || !it->second->rejected_reason().has_value()) {
        result.emplace(eid, it->second);
      }
    }
  }
  return result;
}

StateDifference InMemoryStateStorage::get_auth_chain_difference_extended(
    const std::string& room_id,
    const std::vector<std::set<std::string>>& state_sets,
    const std::optional<std::set<std::string>>& conflicted_state,
    const std::optional<std::set<std::string>>&
        additional_backwards_reachable_conflicted_events) {
  (void)room_id;
  std::lock_guard<std::mutex> lock(mutex_);
  return compute_in_memory_auth_chain_difference(
      events_,
      state_sets,
      conflicted_state,
      additional_backwards_reachable_conflicted_events);
}

std::unordered_map<std::string, bool> InMemoryStateStorage::get_partial_state_events(
    const std::vector<std::string>& event_ids) {
  std::lock_guard<std::mutex> lock(mutex_);
  std::unordered_map<std::string, bool> result;
  for (const auto& eid : event_ids) {
    const auto it = partial_state_events_.find(eid);
    result.emplace(eid, it != partial_state_events_.end() && it->second);
  }
  return result;
}

std::string InMemoryStateStorage::get_room_version_id(const std::string& room_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  const auto it = room_versions_.find(room_id);
  if (it == room_versions_.end()) {
    throw std::runtime_error("Unknown room_id: " + room_id);
  }
  return it->second;
}

StateMap InMemoryStateStorage::get_partial_current_state_ids(
    const std::string& room_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  const auto it = current_room_states_.find(room_id);
  if (it == current_room_states_.end()) {
    return {};
  }
  return it->second;
}

std::set<std::int64_t> InMemoryStateStorage::check_state_groups_and_bump_deletion(
    const std::set<std::int64_t>& state_groups) {
  std::lock_guard<std::mutex> lock(mutex_);
  std::set<std::int64_t> missing;
  for (const std::int64_t sg : state_groups) {
    if (deleted_state_groups_.contains(sg) ||
        state_groups_.find(sg) == state_groups_.end()) {
      missing.insert(sg);
    }
  }
  return missing;
}

std::unordered_map<std::string, std::int64_t>
InMemoryStateStorage::get_state_group_for_events(
    const std::vector<std::string>& event_ids, bool await_full_state) {
  (void)await_full_state;
  std::lock_guard<std::mutex> lock(mutex_);
  std::unordered_map<std::string, std::int64_t> result;
  for (const auto& eid : event_ids) {
    const auto it = event_to_state_group_.find(eid);
    if (it == event_to_state_group_.end()) {
      throw std::runtime_error("No state group found for event " + eid);
    }
    result.emplace(eid, it->second);
  }
  return result;
}

std::pair<std::optional<std::int64_t>, std::optional<StateMap>>
InMemoryStateStorage::get_state_group_delta(std::int64_t state_group_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  const auto it = state_groups_.find(state_group_id);
  if (it == state_groups_.end()) {
    return {std::nullopt, std::nullopt};
  }
  return {it->second.prev_group, it->second.delta_ids};
}

StateMap InMemoryStateStorage::materialize_group_locked(std::int64_t group_id) const {
  std::vector<std::int64_t> chain;
  std::unordered_set<std::int64_t> seen;
  std::optional<std::int64_t> current = group_id;

  while (current.has_value()) {
    if (!seen.insert(*current).second) {
      throw std::runtime_error("Cycle detected in state group delta chain");
    }
    const auto it = state_groups_.find(*current);
    if (it == state_groups_.end()) {
      throw std::runtime_error("Missing state group " + std::to_string(*current));
    }
    chain.push_back(*current);
    if (it->second.full_state.has_value()) {
      break;
    }
    current = it->second.prev_group;
  }

  StateMap materialized;
  for (auto rit = chain.rbegin(); rit != chain.rend(); ++rit) {
    const auto& sg = state_groups_.at(*rit);
    if (sg.full_state.has_value()) {
      materialized = *sg.full_state;
    }
    if (sg.delta_ids.has_value()) {
      for (const auto& [k, v] : *sg.delta_ids) {
        materialized[k] = v;
      }
    }
  }
  return materialized;
}

std::map<std::int64_t, StateMap> InMemoryStateStorage::get_state_for_groups(
    const std::set<std::int64_t>& state_group_ids,
    const std::optional<StateFilter>& state_filter) {
  std::lock_guard<std::mutex> lock(mutex_);
  std::map<std::int64_t, StateMap> result;
  for (const std::int64_t sg : state_group_ids) {
    StateMap state = materialize_group_locked(sg);
    if (state_filter.has_value() && !state_filter->is_full()) {
      state = state_filter->filter_state(state);
    }
    result.emplace(sg, std::move(state));
  }
  return result;
}

StateMap InMemoryStateStorage::get_state_ids_for_group(
    std::int64_t state_group_id,
    const std::optional<StateFilter>& state_filter) {
  std::lock_guard<std::mutex> lock(mutex_);
  StateMap state = materialize_group_locked(state_group_id);
  if (state_filter.has_value() && !state_filter->is_full()) {
    return state_filter->filter_state(state);
  }
  return state;
}

std::int64_t InMemoryStateStorage::store_state_group(
    const std::string& event_id,
    const std::string& room_id,
    std::optional<std::int64_t> prev_group,
    const std::optional<StateMap>& delta_ids,
    const std::optional<StateMap>& current_state_ids) {
  (void)event_id;
  std::lock_guard<std::mutex> lock(mutex_);
  const std::int64_t new_id = next_state_group_id_++;
  StoredStateGroup sg;
  sg.room_id = room_id;
  if (prev_group.has_value()) {
    sg.prev_group = prev_group;
    sg.delta_ids = delta_ids.value_or(StateMap{});
  } else {
    sg.full_state = current_state_ids.value_or(StateMap{});
  }
  state_groups_.emplace(new_id, std::move(sg));
  return new_id;
}

std::set<std::string> InMemoryStateStorage::get_joined_hosts(
    const std::string& room_id, const StateCacheEntry& state_entry) {
  (void)room_id;
  const StateFilter member_filter = StateFilter::from_types(
      {{std::string(EventTypes::Member), std::nullopt}});
  const StateMap state = state_entry.get_state(*this, member_filter);

  std::lock_guard<std::mutex> lock(mutex_);
  std::set<std::string> hosts;
  for (const auto& [key, ev_id] : state) {
    if (key.first != EventTypes::Member) {
      continue;
    }
    const auto it = events_.find(ev_id);
    if (it != events_.end() && it->second) {
      const auto membership = it->second->membership();
      if (membership.has_value() && *membership == Membership::JOIN) {
        hosts.insert(get_domain_from_id(key.second));
      }
    }
  }
  return hosts;
}

// ============================================================================
// StateCacheEntry и make_state_cache_entry
// ============================================================================

StateCacheEntry::StateCacheEntry(
    std::optional<StateMap> state,
    std::optional<std::int64_t> state_group,
    std::optional<std::int64_t> prev_group,
    std::optional<StateMap> delta_ids)
    : state_(std::move(state)),
      state_group_(state_group),
      prev_group_(prev_group),
      delta_ids_(std::move(delta_ids)) {
  if (!state_.has_value() && !state_group_.has_value() && !prev_group_.has_value()) {
    throw std::invalid_argument(
        "One of state, state_group or prev_group must be not None");
  }
  if (prev_group_.has_value() && !delta_ids_.has_value()) {
    throw std::invalid_argument("If prev_group is set so must delta_ids");
  }
}

StateMap StateCacheEntry::get_state(
    StateStorageController& state_storage,
    const std::optional<StateFilter>& state_filter) const {
  std::optional<StateMap> state_copy;
  std::optional<std::int64_t> sg;
  std::optional<std::int64_t> pg;
  std::optional<StateMap> deltas;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    state_copy = state_;
    sg = state_group_;
    pg = prev_group_;
    deltas = delta_ids_;
  }

  if (state_copy.has_value()) {
    if (state_filter.has_value() && !state_filter->is_full()) {
      return state_filter->filter_state(*state_copy);
    }
    return *state_copy;
  }

  if (sg.has_value()) {
    return state_storage.get_state_ids_for_group(*sg, state_filter);
  }

  if (!pg.has_value() || !deltas.has_value()) {
    throw std::logic_error("StateCacheEntry missing both state_group and prev_group/delta_ids");
  }

  StateMap prev_state = state_storage.get_state_ids_for_group(*pg, state_filter);
  for (const auto& [key, ev_id] : *deltas) {
    if (!state_filter.has_value() || state_filter->is_full() ||
        state_filter->contains(key)) {
      prev_state[key] = ev_id;
    }
  }
  return prev_state;
}

void StateCacheEntry::set_state_group(std::int64_t state_group) {
  std::lock_guard<std::mutex> lock(mutex_);
  state_group_ = state_group;
  // Освобождаем полную карту состояния в памяти: теперь её обслуживает кэш state_groups.
  state_.reset();
}

void StateCacheEntry::clear_prev_group() {
  std::lock_guard<std::mutex> lock(mutex_);
  prev_group_.reset();
  delta_ids_.reset();
}

std::optional<std::int64_t> StateCacheEntry::state_group() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return state_group_;
}

std::optional<std::int64_t> StateCacheEntry::prev_group() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return prev_group_;
}

std::optional<StateMap> StateCacheEntry::delta_ids() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return delta_ids_;
}

std::optional<StateMap> StateCacheEntry::cached_state() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return state_;
}

std::size_t StateCacheEntry::size() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  std::size_t length = 0;
  if (state_.has_value()) {
    length += state_map_size(*state_);
  }
  if (delta_ids_.has_value()) {
    length += state_map_size(*delta_ids_);
  }
  return length > 0 ? length : 1;
}

std::shared_ptr<StateCacheEntry> make_state_cache_entry(
    const StateMap& new_state,
    const std::map<std::int64_t, StateMap>& state_groups_ids) {
  // 1. Сначала ищем точное совпадение по множеству event_id.
  std::unordered_set<std::string> new_state_event_ids;
  new_state_event_ids.reserve(new_state.size());
  for (const auto& [k, v] : new_state) {
    (void)k;
    new_state_event_ids.insert(v);
  }

  for (const auto& [sg, state] : state_groups_ids) {
    if (new_state_event_ids.size() != state.size()) {
      continue;
    }
    bool exact_match = true;
    for (const auto& [k, v] : state) {
      (void)k;
      if (!new_state_event_ids.contains(v)) {
        exact_match = false;
        break;
      }
    }
    if (exact_match) {
      return std::make_shared<StateCacheEntry>(std::nullopt, sg);
    }
  }

  // 2. Иначе ищем ближайшую родительскую группу, не требующую удаления ключей.
  std::optional<std::int64_t> prev_group;
  std::optional<StateMap> best_delta_ids;

  for (const auto& [old_group, old_state] : state_groups_ids) {
    bool has_removed_key = false;
    for (const auto& [k, v] : old_state) {
      (void)v;
      if (new_state.find(k) == new_state.end()) {
        has_removed_key = true;
        break;
      }
    }
    if (has_removed_key) {
      // Дельты state groups не поддерживают удаление ключей.
      continue;
    }

    StateMap n_delta_ids;
    for (const auto& [k, v] : new_state) {
      const auto old_it = old_state.find(k);
      if (old_it == old_state.end() || old_it->second != v) {
        n_delta_ids.emplace(k, v);
      }
    }

    if (!best_delta_ids.has_value() || best_delta_ids->empty() ||
        n_delta_ids.size() < best_delta_ids->size()) {
      prev_group = old_group;
      best_delta_ids = std::move(n_delta_ids);
    }
  }

  if (prev_group.has_value()) {
    return std::make_shared<StateCacheEntry>(
        std::nullopt, std::nullopt, prev_group, std::move(best_delta_ids));
  }

  return std::make_shared<StateCacheEntry>(new_state, std::nullopt);
}

// ============================================================================
// EventContext и UnpersistedEventContext
// ============================================================================

EventContext::EventContext(
    std::shared_ptr<StateStorageController> storage,
    StateGroupDeltasMap state_group_deltas_in,
    std::optional<std::string> rejected_in,
    std::optional<std::int64_t> state_group_in,
    std::optional<std::int64_t> state_group_before_event_in,
    std::optional<StateMap> state_delta_due_to_event_in,
    std::optional<std::string> app_service_id_in,
    bool partial_state_in)
    : state_group_deltas(std::move(state_group_deltas_in)),
      rejected(std::move(rejected_in)),
      state_group_before_event(state_group_before_event_in),
      app_service_id(std::move(app_service_id_in)),
      partial_state(partial_state_in),
      storage_(std::move(storage)),
      state_group_(state_group_in),
      state_delta_due_to_event_(std::move(state_delta_due_to_event_in)) {}

EventContext EventContext::with_state(
    std::shared_ptr<StateStorageController> storage,
    std::optional<std::int64_t> state_group,
    std::optional<std::int64_t> state_group_before_event,
    std::optional<StateMap> state_delta_due_to_event,
    bool partial_state,
    StateGroupDeltasMap state_group_deltas) {
  return EventContext(
      std::move(storage),
      std::move(state_group_deltas),
      std::nullopt,
      state_group,
      state_group_before_event,
      std::move(state_delta_due_to_event),
      std::nullopt,
      partial_state);
}

EventContext EventContext::for_outlier(std::shared_ptr<StateStorageController> storage) {
  return EventContext(std::move(storage), StateGroupDeltasMap{});
}

std::optional<std::int64_t> EventContext::state_group() const {
  if (rejected.has_value()) {
    throw std::runtime_error("Attempt to access state_group of rejected event");
  }
  return state_group_;
}

StateMap EventContext::get_prev_state_ids(
    const std::optional<StateFilter>& state_filter) const {
  auto trace_scope = pcp::logging::start_active_span("EventContext.get_prev_state_ids");
  if (!state_group_before_event.has_value()) {
    return {};
  }
  if (!storage_) {
    throw std::logic_error("EventContext has no StateStorageController");
  }
  return storage_->get_state_ids_for_group(*state_group_before_event, state_filter);
}

StateMap EventContext::get_current_state_ids(
    const std::optional<StateFilter>& state_filter) const {
  auto trace_scope = pcp::logging::start_active_span("EventContext.get_current_state_ids");
  if (rejected.has_value()) {
    throw std::runtime_error("Attempt to access state_ids of rejected event");
  }
  if (!state_delta_due_to_event_.has_value()) {
    throw std::logic_error(
        "EventContext has no state_delta_due_to_event (possible outlier)");
  }

  StateMap prev_state_ids = get_prev_state_ids(state_filter);
  if (!state_delta_due_to_event_->empty()) {
    for (const auto& [k, v] : *state_delta_due_to_event_) {
      prev_state_ids[k] = v;
    }
  }
  return prev_state_ids;
}

pcp::Json EventContext::serialize() const {
  pcp::Json obj = pcp::Json::object();
  obj["state_group"] =
      state_group_.has_value() ? pcp::Json(*state_group_) : pcp::Json(nullptr);
  obj["state_group_before_event"] = state_group_before_event.has_value()
                                        ? pcp::Json(*state_group_before_event)
                                        : pcp::Json(nullptr);
  obj["rejected"] = rejected.has_value() ? pcp::Json(*rejected) : pcp::Json(nullptr);
  obj["state_group_deltas"] = encode_state_group_deltas(state_group_deltas);
  obj["state_delta_due_to_event"] = encode_state_dict(state_delta_due_to_event_);
  obj["app_service_id"] =
      app_service_id.has_value() ? pcp::Json(*app_service_id) : pcp::Json(nullptr);
  obj["partial_state"] = partial_state;
  return obj;
}

EventContext EventContext::deserialize(
    std::shared_ptr<StateStorageController> storage, const pcp::Json& input) {
  if (!input.is_object()) {
    throw std::invalid_argument("Expected JSON object for EventContext::deserialize");
  }

  auto opt_int = [&](const char* key) -> std::optional<std::int64_t> {
    const auto it = input.find(key);
    if (it == input.end() || it->is_null()) {
      return std::nullopt;
    }
    return it->get<std::int64_t>();
  };

  auto opt_str = [&](const char* key) -> std::optional<std::string> {
    const auto it = input.find(key);
    if (it == input.end() || it->is_null()) {
      return std::nullopt;
    }
    return it->get<std::string>();
  };

  const bool partial =
      input.contains("partial_state") && input["partial_state"].is_boolean()
          ? input["partial_state"].get<bool>()
          : false;

  return EventContext(
      std::move(storage),
      decode_state_group_deltas(input.at("state_group_deltas")),
      opt_str("rejected"),
      opt_int("state_group"),
      opt_int("state_group_before_event"),
      decode_state_dict(input.at("state_delta_due_to_event")),
      opt_str("app_service_id"),
      partial);
}

UnpersistedEventContext::UnpersistedEventContext(
    std::shared_ptr<StateStorageController> storage,
    std::optional<std::int64_t> state_group_before_event_in,
    std::optional<std::int64_t> state_group_after_event_in,
    std::optional<StateMap> state_delta_due_to_event_in,
    std::optional<std::int64_t> prev_group_for_state_group_before_event_in,
    std::optional<StateMap> delta_ids_to_state_group_before_event_in,
    bool partial_state_in,
    std::optional<StateMap> state_map_before_event_in)
    : state_group_before_event(state_group_before_event_in),
      state_group_after_event(state_group_after_event_in),
      state_delta_due_to_event(std::move(state_delta_due_to_event_in)),
      prev_group_for_state_group_before_event(prev_group_for_state_group_before_event_in),
      delta_ids_to_state_group_before_event(
          std::move(delta_ids_to_state_group_before_event_in)),
      partial_state(partial_state_in),
      state_map_before_event(std::move(state_map_before_event_in)),
      storage_(std::move(storage)) {}

StateMap UnpersistedEventContext::get_prev_state_ids(
    const std::optional<StateFilter>& state_filter) const {
  if (state_map_before_event.has_value() && !state_map_before_event->empty()) {
    if (state_filter.has_value() && !state_filter->is_full()) {
      return state_filter->filter_state(*state_map_before_event);
    }
    return *state_map_before_event;
  }
  if (!state_group_before_event.has_value()) {
    return {};
  }
  if (!storage_) {
    throw std::logic_error("UnpersistedEventContext has no StateStorageController");
  }
  return storage_->get_state_ids_for_group(*state_group_before_event, state_filter);
}

StateGroupDeltasMap UnpersistedEventContext::build_state_group_deltas() const {
  StateGroupDeltasMap deltas;

  if (state_group_before_event.has_value() && state_group_after_event.has_value()) {
    if (!state_delta_due_to_event.has_value()) {
      throw std::logic_error(
          "state_delta_due_to_event must be set when before/after state groups exist");
    }
    deltas[std::make_pair(*state_group_before_event, *state_group_after_event)] =
        *state_delta_due_to_event;
  }

  if (prev_group_for_state_group_before_event.has_value() &&
      state_group_before_event.has_value()) {
    if (!delta_ids_to_state_group_before_event.has_value()) {
      throw std::logic_error(
          "delta_ids_to_state_group_before_event must be set when prev_group exists");
    }
    deltas[std::make_pair(
        *prev_group_for_state_group_before_event, *state_group_before_event)] =
        *delta_ids_to_state_group_before_event;
  }

  return deltas;
}

EventContext UnpersistedEventContext::persist(const EventBase& event) {
  if (!storage_) {
    throw std::logic_error("UnpersistedEventContext::persist requires storage");
  }

  if (!state_group_before_event.has_value()) {
    if (!state_map_before_event.has_value()) {
      throw std::logic_error(
          "state_map_before_event must be set when state_group_before_event is None");
    }
    state_group_before_event = storage_->store_state_group(
        event.event_id(),
        event.room_id(),
        prev_group_for_state_group_before_event,
        delta_ids_to_state_group_before_event,
        state_map_before_event);
  }

  if (!state_delta_due_to_event.has_value() || state_delta_due_to_event->empty()) {
    state_group_after_event = state_group_before_event;
  } else {
    state_group_after_event = storage_->store_state_group(
        event.event_id(),
        event.room_id(),
        state_group_before_event,
        state_delta_due_to_event,
        std::nullopt);
  }

  StateGroupDeltasMap state_group_deltas = build_state_group_deltas();

  EventContext ctx = EventContext::with_state(
      storage_,
      state_group_after_event,
      state_group_before_event,
      state_delta_due_to_event,
      partial_state,
      std::move(state_group_deltas));
  ctx.app_service_id = app_service_id;
  return ctx;
}

// ============================================================================
// StateResolutionHandler
// ============================================================================

StateResolutionHandler::StateResolutionHandler(
    std::string server_name,
    pcp::util::Clock& clock,
    std::size_t state_cache_max_len,
    std::size_t conflict_cache_max_len,
    std::int64_t expiry_ms)
    : server_name_(std::move(server_name)),
      clock_(clock),
      resolve_linearizer_("state_resolve_lock", clock_),
      state_cache_(pcp::util::caches::ExpiringCacheOptions<
                   StateGroupKey,
                   std::shared_ptr<StateCacheEntry>>{
          .cache_name = "state_cache",
          .server_name = server_name_,
          .clock = &clock_,
          .max_len = state_cache_max_len,
          .expiry_ms = expiry_ms,
          .reset_expiry_on_get = true,
          .iterable = false,
          .size_callback =
              [](const std::shared_ptr<StateCacheEntry>& entry) -> std::size_t {
                return entry ? entry->size() : 1;
              },
      }),
      conflict_resolution_cache_(
          pcp::util::caches::ExpiringCacheOptions<ConflictCacheKey, StateMap>{
              .cache_name = "state_conflict_resolution_cache",
              .server_name = server_name_,
              .clock = &clock_,
              .max_len = conflict_cache_max_len,
              .expiry_ms = expiry_ms,
              .reset_expiry_on_get = true,
              .iterable = false,
              .size_callback = [](const StateMap& m) -> std::size_t {
                return state_map_size(m);
              },
          }),
      conflict_cache_adapter_(conflict_resolution_cache_),
      lifetime_slot_(std::make_shared<LifetimeSlot>()) {
  std::weak_ptr<LifetimeSlot> weak_slot = lifetime_slot_;
  metrics_loop_ = clock_.looping_call(
      [this, weak_slot]() {
        if (auto slot = weak_slot.lock()) {
          std::lock_guard<std::mutex> life_lock(slot->mutex);
          if (!slot->alive) {
            return;
          }
          this->report_metrics();
        }
      },
      pcp::util::Duration::from_minutes(2).as_secs());
}

StateResolutionHandler::~StateResolutionHandler() {
  {
    std::lock_guard<std::mutex> life_lock(lifetime_slot_->mutex);
    lifetime_slot_->alive = false;
  }
  if (metrics_loop_) {
    metrics_loop_->stop();
  }
}

std::shared_ptr<StateCacheEntry> StateResolutionHandler::resolve_state_groups(
    const std::string& room_id,
    std::string_view room_version_id,
    const std::map<std::int64_t, StateMap>& state_groups_ids,
    EventMap* event_map,
    StateResolutionStore& state_res_store) {
  StateGroupKey group_names;
  group_names.reserve(state_groups_ids.size());
  std::set<std::int64_t> group_names_set;
  for (const auto& [sg_id, state_map] : state_groups_ids) {
    (void)state_map;
    group_names.push_back(sg_id);
    group_names_set.insert(sg_id);
  }

  auto lock_guard = resolve_linearizer_.queue(group_names);

  // Проверяем кэш _state_cache и убеждаемся, что закэшированные state groups не удалены.
  if (auto cached_opt = state_cache_.get(group_names);
      cached_opt.has_value() && *cached_opt) {
    const auto& cache = *cached_opt;
    std::set<std::int64_t> state_groups_to_check;
    if (const auto sg = cache->state_group(); sg.has_value()) {
      state_groups_to_check.insert(*sg);
    }
    if (const auto pg = cache->prev_group(); pg.has_value()) {
      state_groups_to_check.insert(*pg);
    }

    const std::set<std::int64_t> missing_state_groups =
        state_res_store.check_state_groups_and_bump_deletion(state_groups_to_check);
    if (missing_state_groups.empty()) {
      return cache;
    }

    // Часть групп была удалена — удаляем устаревшую запись кэша и пересчитываем.
    (void)state_cache_.pop(group_names);
  }

  auto log = state_logger();
  log->info(
      "Resolving state for " + room_id + " with groups " +
      pcp::util::shortstr(group_names, group_names.size() + 1));

  // Повторно проверяем, что все входные state groups существуют и не были удалены.
  const std::set<std::int64_t> missing_input_groups =
      state_res_store.check_state_groups_and_bump_deletion(group_names_set);
  if (!missing_input_groups.empty()) {
    throw std::runtime_error(
        "State groups have been deleted: " +
        pcp::util::shortstr(missing_input_groups));
  }

  state_groups_histogram()
      .labels(pcp::metrics::LabelMap{
          {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name_}})
      .observe(static_cast<double>(state_groups_ids.size()));

  std::vector<StateMap> state_sets;
  state_sets.reserve(state_groups_ids.size());
  for (const auto& [sg_id, state_map] : state_groups_ids) {
    (void)sg_id;
    state_sets.push_back(state_map);
  }

  const StateMap new_state = resolve_events_with_store(
      room_id, room_version_id, state_sets, event_map, state_res_store);

  std::shared_ptr<StateCacheEntry> cache_entry;
  {
    pcp::util::Measure measure_groups(
        clock_, "state.create_group_ids", server_name_, true);
    cache_entry = make_state_cache_entry(new_state, state_groups_ids);
  }

  state_cache_.set(group_names, cache_entry);
  return cache_entry;
}

StateMap StateResolutionHandler::resolve_events_with_store(
    const std::string& room_id,
    std::string_view room_version_id,
    std::span<const StateMap> state_sets,
    EventMap* event_map,
    StateResolutionStore& state_res_store) {
  const auto rv_opt = KNOWN_ROOM_VERSIONS.get(room_version_id);
  const RoomVersion room_version_obj =
      rv_opt.has_value() ? *rv_opt : RoomVersion::parse(room_version_id);
  return resolve_events_with_store(
      room_id, room_version_obj, state_sets, event_map, state_res_store);
}

StateMap StateResolutionHandler::resolve_events_with_store(
    const std::string& room_id,
    const RoomVersion& room_version,
    std::span<const StateMap> state_sets,
    EventMap* event_map,
    StateResolutionStore& state_res_store) {
  pcp::util::Measure m(clock_, "state._resolve_events", server_name_, true);

  struct FinallyMetricsGuard {
    StateResolutionHandler* self;
    const std::string& room;
    pcp::util::Measure& measure;

    ~FinallyMetricsGuard() noexcept {
      try {
        measure.exit();
        self->record_state_res_metrics(room, measure.get_resource_usage());
      } catch (...) {
      }
    }
  } guard{this, room_id, m};

  if (room_version.state_res == StateResolutionVersions::V1) {
    return v1::resolve_events_with_store(
        room_id,
        room_version,
        state_sets,
        event_map,
        [&state_res_store](const std::set<std::string>& ids) -> EventMap {
          std::vector<std::string> vec(ids.begin(), ids.end());
          return state_res_store.get_events(vec, /*allow_rejected=*/false);
        });
  }

  return v2::resolve_events_with_store(
      &clock_,
      room_id,
      room_version,
      state_sets,
      event_map,
      state_res_store,
      &conflict_cache_adapter_);
}

void StateResolutionHandler::record_state_res_metrics(
    const std::string& room_id,
    const pcp::logging::ContextResourceUsage& rusage) {
  const double cpu_sec = std::max(0.0, rusage.ru_utime + rusage.ru_stime);
  const double db_sec = std::max(0.0, rusage.db_txn_duration_sec);

  {
    std::lock_guard<std::mutex> lock(metrics_mutex_);
    auto& room_metrics = state_res_metrics_[room_id];
    room_metrics.cpu_time += cpu_sec;
    room_metrics.db_time += db_sec;
    room_metrics.db_events += rusage.evt_db_fetch_count;
  }

  const pcp::metrics::LabelMap labels{
      {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name_}};
  state_res_cpu_times().labels(labels).observe(cpu_sec);
  state_res_db_times().labels(labels).observe(db_sec);
}

void StateResolutionHandler::report_metrics() {
  std::unordered_map<std::string, StateResMetrics> snapshot;
  {
    std::lock_guard<std::mutex> lock(metrics_mutex_);
    if (state_res_metrics_.empty()) {
      return;
    }
    snapshot.swap(state_res_metrics_);
  }

  report_biggest(
      snapshot,
      [](const StateResMetrics& m) { return m.cpu_time; },
      "CPU time",
      biggest_room_by_cpu_counter());

  report_biggest(
      snapshot,
      [](const StateResMetrics& m) { return m.db_time; },
      "DB time",
      biggest_room_by_db_counter());
}

void StateResolutionHandler::report_biggest(
    const std::unordered_map<std::string, StateResMetrics>& snapshot,
    const std::function<double(const StateResMetrics&)>& extract_key,
    std::string_view metric_name,
    pcp::metrics::Counter& prometheus_counter_metric) const {
  if (snapshot.empty()) {
    return;
  }

  auto mlog = state_metrics_logger();
  const std::size_t n_to_log =
      mlog->is_enabled_for(pcp::logging::LogLevel::DEBUG) ? 10 : 1;

  std::vector<std::pair<std::string, StateResMetrics>> items(
      snapshot.begin(), snapshot.end());
  const std::size_t top_n = std::min(n_to_log, items.size());

  std::partial_sort(
      items.begin(),
      items.begin() + static_cast<std::ptrdiff_t>(top_n),
      items.end(),
      [&extract_key](const auto& a, const auto& b) {
        return extract_key(a.second) > extract_key(b.second);
      });

  if (mlog->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
    std::ostringstream oss;
    oss << top_n << " biggest rooms for state-res by " << metric_name << ": [";
    for (std::size_t i = 0; i < top_n; ++i) {
      if (i > 0) {
        oss << ", ";
      }
      oss << '\'' << items[i].first << " (" << extract_key(items[i].second) << "s)'";
    }
    oss << ']';
    mlog->debug(oss.str());
  }

  const double biggest_value = std::max(0.0, extract_key(items.front().second));
  prometheus_counter_metric
      .labels(pcp::metrics::LabelMap{
          {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name_}})
      .inc(biggest_value);
}

std::size_t StateResolutionHandler::state_cache_size() const {
  return state_cache_.len();
}

std::size_t StateResolutionHandler::conflict_cache_size() const {
  return conflict_resolution_cache_.len();
}

void StateResolutionHandler::clear_caches() {
  state_cache_.clear();
  conflict_resolution_cache_.clear();
}

// ============================================================================
// StateHandler
// ============================================================================

StateHandler::StateHandler(StateHandlerConfig config)
    : server_name_(std::move(config.server_name)),
      instance_name_(std::move(config.instance_name)),
      main_store_(std::move(config.main_store)),
      state_storage_controller_(std::move(config.state_storage_controller)),
      state_deletion_store_(std::move(config.state_deletion_store)),
      state_resolution_handler_(std::move(config.state_resolution_handler)),
      events_shard_config_(std::move(config.events_shard_config)),
      is_mine_id_(std::move(config.is_mine_id)),
      update_current_state_client_(std::move(config.update_current_state_client)) {
  if (config.clock != nullptr) {
    clock_ = config.clock;
  } else {
    owned_clock_ = std::make_unique<pcp::util::SystemClock>(server_name_);
    clock_ = owned_clock_.get();
  }

  if (!state_resolution_handler_) {
    state_resolution_handler_ =
        std::make_shared<StateResolutionHandler>(server_name_, *clock_);
  }

  if (!is_mine_id_) {
    const std::string srv = server_name_;
    is_mine_id_ = [srv](std::string_view user_id) -> bool {
      const std::size_t colon = user_id.find(':');
      if (colon == std::string_view::npos) {
        return false;
      }
      return user_id.substr(colon + 1) == srv;
    };
  }
}

std::shared_ptr<StateResolutionStore> StateHandler::make_default_resolution_store()
    const {
  if (!main_store_) {
    throw std::logic_error("StateHandler requires main_store to create StateResolutionStore");
  }
  return std::make_shared<DatabaseStateResolutionStore>(
      main_store_, state_deletion_store_);
}

StateMap StateHandler::compute_state_after_events(
    const std::string& room_id,
    const std::vector<std::string>& event_ids,
    const std::optional<StateFilter>& state_filter,
    bool await_full_state) {
  state_logger()->debug(
      "calling resolve_state_groups from compute_state_after_events");

  if (await_full_state && state_filter.has_value() &&
      !state_filter->must_await_full_state(is_mine_id_)) {
    await_full_state = false;
  }

  const auto entry =
      resolve_state_groups_for_events(room_id, event_ids, await_full_state);
  if (!state_storage_controller_) {
    throw std::logic_error("StateHandler requires state_storage_controller");
  }
  return entry->get_state(*state_storage_controller_, state_filter);
}

std::set<std::string> StateHandler::get_hosts_in_room_at_events(
    const std::string& room_id, const std::vector<std::string>& event_ids) {
  const auto entry = resolve_state_groups_for_events(room_id, event_ids);
  if (!state_storage_controller_) {
    throw std::logic_error("StateHandler requires state_storage_controller");
  }
  return state_storage_controller_->get_joined_hosts(room_id, *entry);
}

std::optional<std::string> StateHandler::annotate_event_with_state(
    const EventBase& event,
    const StateMap& state_ids_before_event,
    const EventMap* known_events) const {
  if (!event.is_state()) {
    return std::nullopt;
  }

  const StateKey key{event.type(), *event.state_key()};
  const auto it = state_ids_before_event.find(key);
  if (it == state_ids_before_event.end() || it->second.empty() ||
      it->second == event.event_id()) {
    return std::nullopt;
  }

  const std::string& replaces = it->second;
  event.unsigned_data().set_replaces_state(replaces);

  if (known_events != nullptr) {
    const auto ev_it = known_events->find(replaces);
    if (ev_it != known_events->end() && ev_it->second) {
      event.unsigned_data().set_prev_content(std::optional<pcp::Json>(ev_it->second->content()));
      event.unsigned_data().set_prev_sender(ev_it->second->sender());
    }
  }

  return replaces;
}

std::optional<std::string> StateHandler::annotate_event_with_state(
    const EventBase& event,
    const StateCacheEntry& state_entry,
    const EventMap* known_events) const {
  if (!event.is_state()) {
    return std::nullopt;
  }
  if (!state_storage_controller_) {
    throw std::logic_error("StateHandler requires state_storage_controller");
  }

  const StateKey key{event.type(), *event.state_key()};
  const StateMap replaces_state_map = state_entry.get_state(
      *state_storage_controller_,
      StateFilter::from_types({{key.first, key.second}}));
  return annotate_event_with_state(event, replaces_state_map, known_events);
}

UnpersistedEventContext StateHandler::calculate_context_info(
    const EventBase& event,
    const std::optional<StateMap>& state_ids_before_event_in,
    std::optional<bool> partial_state,
    std::optional<std::int64_t> state_group_before_event) {
  auto trace_scope = pcp::logging::start_active_span("StateHandler.calculate_context_info");
  pcp::logging::tag_args({{"event_id", event.event_id()}, {"room_id", event.room_id()}});

  if (event.internal_metadata().is_outlier()) {
    throw std::logic_error("calculate_context_info must not be called for an outlier");
  }
  if (!state_storage_controller_) {
    throw std::logic_error("StateHandler requires state_storage_controller");
  }

  std::optional<std::int64_t> state_group_before_event_prev_group;
  std::optional<StateMap> deltas_to_state_group_before_event;
  std::optional<StateMap> state_ids_before_event = state_ids_before_event_in;
  std::shared_ptr<StateCacheEntry> entry;

  if (state_ids_before_event.has_value() && !state_ids_before_event->empty()) {
    // Явно передано состояние до события (например, при backfill или batch persistence).
    if (!partial_state.has_value()) {
      throw std::invalid_argument(
          "partial_state must be provided when state_ids_before_event is given");
    }
  } else {
    // Разрешаем состояние по prev_events (или prev_state_events для MSC4242 State DAG).
    if (partial_state.has_value()) {
      throw std::invalid_argument(
          "partial_state must not be set explicitly when computing from prev_events");
    }
    if (!main_store_) {
      throw std::logic_error("StateHandler requires main_store");
    }

    const std::vector<std::string> raw_prev = supports_msc4242_state_dag(event)
                                                  ? event.prev_state_events()
                                                  : event.prev_event_ids();
    std::set<std::string> unique_prev(raw_prev.begin(), raw_prev.end());
    std::vector<std::string> prev_event_ids(unique_prev.begin(), unique_prev.end());

    const auto incomplete_prev_events =
        main_store_->get_partial_state_events(prev_event_ids);
    bool is_partial = false;
    std::vector<std::string> partial_ids;
    for (const auto& [eid, flag] : incomplete_prev_events) {
      if (flag) {
        is_partial = true;
        partial_ids.push_back(eid);
      }
    }
    partial_state = is_partial;

    if (is_partial && state_logger()->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
      state_logger()->debug(
          "New/incoming event " + event.event_id() + " refers to prev_events " +
          pcp::util::shortstr(partial_ids, partial_ids.size() + 1) +
          " with partial state");
    }

    state_logger()->debug("calling resolve_state_groups from compute_event_context");

    entry = resolve_state_groups_for_events(
        event.room_id(), prev_event_ids, /*await_full_state=*/false);

    // Проверяем, что используемые state groups не удалены, и продлеваем их время жизни.
    if (const auto sg = entry->state_group(); sg.has_value()) {
      if (state_deletion_store_) {
        const auto missing =
            state_deletion_store_->check_state_groups_and_bump_deletion({*sg});
        if (!missing.empty()) {
          throw std::runtime_error("Missing state group: " + std::to_string(*sg));
        }
      }
    } else if (const auto pg = entry->prev_group(); pg.has_value()) {
      if (state_deletion_store_) {
        const auto missing =
            state_deletion_store_->check_state_groups_and_bump_deletion({*pg});
        if (!missing.empty()) {
          entry->clear_prev_group();
        }
      }
    }

    state_group_before_event_prev_group = entry->prev_group();
    deltas_to_state_group_before_event = entry->delta_ids();
    state_ids_before_event.reset();

    if (!entry->state_group().has_value()) {
      if (!state_group_before_event_prev_group.has_value()) {
        state_ids_before_event =
            entry->get_state(*state_storage_controller_, StateFilter::all());
      }
      state_group_before_event = state_storage_controller_->store_state_group(
          event.event_id(),
          event.room_id(),
          state_group_before_event_prev_group,
          deltas_to_state_group_before_event,
          state_ids_before_event);
      entry->set_state_group(*state_group_before_event);
    } else {
      state_group_before_event = entry->state_group();
    }
  }

  // Для не-state событий состояние комнаты не меняется.
  if (!event.is_state()) {
    return UnpersistedEventContext(
        state_storage_controller_,
        state_group_before_event,
        state_group_before_event,
        StateMap{},
        state_group_before_event_prev_group,
        deltas_to_state_group_before_event,
        *partial_state,
        std::move(state_ids_before_event));
  }

  // Для state-события проставляем unsigned.replaces_state (если заменяет другое событие).
  if (state_ids_before_event.has_value()) {
    (void)annotate_event_with_state(event, *state_ids_before_event, nullptr);
  } else if (entry) {
    (void)annotate_event_with_state(event, *entry, nullptr);
  }

  const StateKey key{event.type(), *event.state_key()};
  StateMap delta_ids;
  delta_ids.emplace(key, event.event_id());

  return UnpersistedEventContext(
      state_storage_controller_,
      state_group_before_event,
      std::nullopt,
      std::move(delta_ids),
      state_group_before_event_prev_group,
      deltas_to_state_group_before_event,
      *partial_state,
      std::move(state_ids_before_event));
}

EventContext StateHandler::compute_event_context(
    const EventBase& event,
    const std::optional<StateMap>& state_ids_before_event,
    std::optional<bool> partial_state) {
  UnpersistedEventContext unpersisted =
      calculate_context_info(event, state_ids_before_event, partial_state);
  return unpersisted.persist(event);
}

std::shared_ptr<StateCacheEntry> StateHandler::resolve_state_groups_for_events(
    const std::string& room_id,
    const std::vector<std::string>& event_ids,
    bool await_full_state) {
  auto trace_scope =
      pcp::logging::start_active_span("StateHandler.resolve_state_groups_for_events");
  pcp::util::Measure measure(
      *clock_, "resolve_state_groups_for_events", server_name_, true);

  auto log = state_logger();
  if (log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
    log->debug("resolve_state_groups event_ids " +
               pcp::util::shortstr(event_ids, event_ids.size() + 1));
  }

  if (!state_storage_controller_) {
    throw std::logic_error("StateHandler requires state_storage_controller");
  }

  const auto state_groups = state_storage_controller_->get_state_group_for_events(
      event_ids, await_full_state);

  std::set<std::int64_t> state_group_ids_set;
  for (const auto& [eid, sg_id] : state_groups) {
    (void)eid;
    state_group_ids_set.insert(sg_id);
  }

  if (state_group_ids_set.size() == 1) {
    const std::int64_t state_group_id = *state_group_ids_set.begin();
    auto [prev_group, delta_ids] =
        state_storage_controller_->get_state_group_delta(state_group_id);
    return std::make_shared<StateCacheEntry>(
        std::nullopt, state_group_id, prev_group, std::move(delta_ids));
  }
  if (state_group_ids_set.empty()) {
    return std::make_shared<StateCacheEntry>(StateMap{}, std::nullopt);
  }

  if (!main_store_) {
    throw std::logic_error("StateHandler requires main_store");
  }

  const std::string room_version_id = main_store_->get_room_version_id(room_id);
  const auto state_to_resolve =
      state_storage_controller_->get_state_for_groups(state_group_ids_set);

  const auto state_res_store = make_default_resolution_store();
  return state_resolution_handler_->resolve_state_groups(
      room_id, room_version_id, state_to_resolve, nullptr, *state_res_store);
}

StateMap StateHandler::resolve_events(
    const std::string& room_id,
    std::string_view room_version_id,
    std::span<const StateMap> state_sets,
    EventMap* event_map,
    StateResolutionStore* state_res_store) {
  if (state_res_store != nullptr) {
    return state_resolution_handler_->resolve_events_with_store(
        room_id, room_version_id, state_sets, event_map, *state_res_store);
  }
  const auto default_store = make_default_resolution_store();
  return state_resolution_handler_->resolve_events_with_store(
      room_id, room_version_id, state_sets, event_map, *default_store);
}

StateMap StateHandler::resolve_events(
    const std::string& room_id,
    const RoomVersion& room_version,
    std::span<const StateMap> state_sets,
    EventMap* event_map,
    StateResolutionStore* state_res_store) {
  if (state_res_store != nullptr) {
    return state_resolution_handler_->resolve_events_with_store(
        room_id, room_version, state_sets, event_map, *state_res_store);
  }
  const auto default_store = make_default_resolution_store();
  return state_resolution_handler_->resolve_events_with_store(
      room_id, room_version, state_sets, event_map, *default_store);
}

DeltaState StateHandler::calculate_state_delta(
    const std::string& room_id, const StateMap& current_state) const {
  if (!main_store_) {
    throw std::logic_error("StateHandler requires main_store for calculate_state_delta");
  }
  const StateMap existing_state = main_store_->get_partial_current_state_ids(room_id);
  return pcp::state::calculate_state_delta(existing_state, current_state);
}

void StateHandler::update_current_state(const std::string& room_id) {
  const std::string& writer_instance = events_shard_config_.get_instance(room_id);
  if (writer_instance != instance_name_) {
    if (!update_current_state_client_) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_GATEWAY,
          "No replication client configured to update current state on instance " +
              writer_instance);
    }
    update_current_state_client_(writer_instance, room_id);
    return;
  }

  if (!state_storage_controller_) {
    throw std::logic_error("StateHandler requires state_storage_controller");
  }
  state_storage_controller_->update_current_state(room_id);
}

}  // namespace pcp::state
