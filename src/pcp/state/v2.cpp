#include "pcp/state/v2.hpp"

#include "pcp/api/errors.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/util/canonical_json.hpp"

#include <algorithm>
#include <stdexcept>
#include <string>
#include <thread>
#include <tuple>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pcp::state {

namespace {

using pcp::api::AuthError;
using pcp::api::CREATOR_POWER_LEVEL;
using pcp::api::EventContentFields;
using pcp::api::EventTypes;
using pcp::api::Membership;
using pcp::api::RoomVersion;
using pcp::api::StateResolutionVersions;
using pcp::events::EventBase;

std::shared_ptr<pcp::logging::Logger> v2_logger() {
  return pcp::logging::get_logger("synapse.state.v2");
}

void maybe_yield(pcp::util::Clock* clock, std::size_t idx) {
  if (idx != 0 && idx % v2::AWAIT_AFTER_ITERATIONS == 0) {
    if (clock != nullptr) {
      clock->sleep(0.0);
    }
    std::this_thread::yield();
  }
}

[[nodiscard]] bool is_power_levels_event(const EventBase& ev) noexcept {
  return ev.is_state() && ev.type() == EventTypes::PowerLevels &&
         ev.state_key()->empty();
}

[[nodiscard]] bool is_create_event(const EventBase& ev) noexcept {
  return ev.is_state() && ev.type() == EventTypes::Create &&
         ev.state_key()->empty();
}

}  // namespace

// ============================================================================
// MapConflictCache
// ============================================================================

std::optional<StateMap> MapConflictCache::get(const ConflictCacheKey& key) {
  std::lock_guard<std::mutex> lock(mutex_);
  const auto it = entries_.find(key);
  if (it == entries_.end()) {
    return std::nullopt;
  }
  return it->second;
}

void MapConflictCache::set(const ConflictCacheKey& key, StateMap value) {
  std::lock_guard<std::mutex> lock(mutex_);
  entries_.insert_or_assign(key, std::move(value));
}

void MapConflictCache::clear() {
  std::lock_guard<std::mutex> lock(mutex_);
  entries_.clear();
}

std::size_t MapConflictCache::size() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return entries_.size();
}

// ============================================================================
// Matrix State Resolution v2 и v2.1 (MSC4297)
// ============================================================================

namespace v2 {

SeparateResult separate(std::span<const StateMap> state_sets) {
  SeparateResult result;
  if (state_sets.empty()) {
    return result;
  }

  std::set<StateKey> all_keys;
  for (const auto& state_set : state_sets) {
    for (const auto& [key, ev_id] : state_set) {
      (void)ev_id;
      all_keys.insert(key);
    }
  }

  for (const auto& key : all_keys) {
    bool missing_in_some = false;
    std::set<std::string> event_ids;

    for (const auto& state_set : state_sets) {
      const auto it = state_set.find(key);
      if (it == state_set.end()) {
        missing_in_some = true;
      } else {
        event_ids.insert(it->second);
      }
    }

    if (!missing_in_some && event_ids.size() == 1) {
      result.unconflicted_state.emplace(key, *event_ids.begin());
    } else {
      result.conflicted_state.emplace(key, std::move(event_ids));
    }
  }

  return result;
}

bool is_power_event(const EventBase& event) noexcept {
  if (!event.is_state()) {
    return false;
  }

  const std::string& typ = event.type();
  const std::string& sk = *event.state_key();

  if (sk.empty() &&
      (typ == EventTypes::PowerLevels || typ == EventTypes::JoinRules ||
       typ == EventTypes::Create)) {
    return true;
  }

  if (typ == EventTypes::Member) {
    const auto membership = event.membership();
    if (membership.has_value() &&
        (*membership == Membership::LEAVE || *membership == Membership::BAN)) {
      return event.sender() != sk;
    }
  }

  return false;
}

ConflictCacheKey conflict_cache_key(
    const std::string& room_id,
    const RoomVersion& room_version,
    const std::set<std::string>& full_conflicted_set,
    const StateMap& base_state) {
  pcp::Json conflicted_json = pcp::Json::array();
  for (const auto& eid : full_conflicted_set) {
    conflicted_json.push_back(eid);
  }

  std::vector<std::string> sorted_base_values;
  sorted_base_values.reserve(base_state.size());
  for (const auto& [key, ev_id] : base_state) {
    (void)key;
    sorted_base_values.push_back(ev_id);
  }
  std::sort(sorted_base_values.begin(), sorted_base_values.end());

  pcp::Json base_state_json = pcp::Json::array();
  for (const auto& eid : sorted_base_values) {
    base_state_json.push_back(eid);
  }

  pcp::Json payload = {
      {"room_id", room_id},
      {"room_version", std::string(room_version.identifier)},
      {"conflicted_set", std::move(conflicted_json)},
      {"base_state", std::move(base_state_json)},
  };

  const std::string key_material = pcp::util::encode_json(payload);
  return pcp::util::sha256_bytes(key_material);
}

PowerOrderKey get_power_order(
    const std::string& event_id,
    const EventMap& event_map,
    const std::unordered_map<std::string, std::int64_t>& event_to_pl) {
  const auto ev_it = event_map.find(event_id);
  if (ev_it == event_map.end() || !ev_it->second) {
    throw std::out_of_range("Event not found in event_map: " + event_id);
  }
  const auto pl_it = event_to_pl.find(event_id);
  if (pl_it == event_to_pl.end()) {
    throw std::out_of_range("Power level not found for event: " + event_id);
  }
  return PowerOrderKey{
      .power_level = pl_it->second,
      .origin_server_ts = ev_it->second->origin_server_ts(),
      .event_id = event_id,
  };
}

EventPtr get_event(
    const std::string& room_id,
    const std::string& event_id,
    EventMap& event_map,
    StateResolutionStore& state_res_store,
    bool allow_none) {
  auto it = event_map.find(event_id);
  if (it == event_map.end()) {
    EventMap fetched = state_res_store.get_events({event_id}, /*allow_rejected=*/true);
    for (auto& [eid, ev] : fetched) {
      event_map[eid] = std::move(ev);
    }
    it = event_map.find(event_id);
  }

  if (it == event_map.end() || !it->second) {
    if (allow_none) {
      return nullptr;
    }
    throw std::runtime_error("Unknown event " + event_id);
  }

  const EventPtr& event = it->second;
  if (event->room_id() != room_id) {
    throw std::runtime_error(
        "In state res for room " + room_id + ", event " + event_id + " is in " +
        event->room_id());
  }
  return event;
}

std::int64_t get_power_level_for_sender(
    const std::string& room_id,
    const std::string& event_id,
    EventMap& event_map,
    StateResolutionStore& state_res_store) {
  const EventPtr event = get_event(room_id, event_id, event_map, state_res_store);

  EventPtr pl;
  EventPtr create;
  const auto auth_ids = event->auth_event_ids();
  for (const auto& aid : auth_ids) {
    const EventPtr aev =
        get_event(room_id, aid, event_map, state_res_store, /*allow_none=*/true);
    if (aev && is_power_levels_event(*aev)) {
      pl = aev;
    }
    if (aev && is_create_event(*aev)) {
      create = aev;
    }
  }

  if (event->type() != EventTypes::Create && !create) {
    throw std::logic_error(
        "Missing m.room.create in auth_events for event " + event_id);
  }

  if (create && create->room_version().msc4289_creator_power_enabled) {
    if (pcp::events::is_creator(*create, event->sender())) {
      return CREATOR_POWER_LEVEL;
    }
  }

  if (!pl) {
    // Событие m.room.power_levels отсутствует в auth_events: проверяем, является ли отправитель создателем.
    for (const auto& aid : auth_ids) {
      const EventPtr aev =
          get_event(room_id, aid, event_map, state_res_store, /*allow_none=*/true);
      if (aev && is_create_event(*aev)) {
        std::optional<std::string> creator;
        if (event->room_version().implicit_room_creator) {
          creator = aev->sender();
        } else if (aev->content().is_object()) {
          const auto cr_it =
              aev->content().find(std::string(EventContentFields::ROOM_CREATOR));
          if (cr_it != aev->content().end() && cr_it->is_string()) {
            creator = cr_it->get<std::string>();
          }
        }
        if (!creator.has_value() || creator->empty()) {
          v2_logger()->warningf(
              "_get_power_level_for_sender: event %s has no PL in auth_events and "
              "creator is missing from create event %s",
              event_id.c_str(),
              aev->event_id().c_str());
        }
        if (creator.has_value() && *creator == event->sender()) {
          return 100;
        }
        break;
      }
    }
    return 0;
  }

  const auto& content = pl->content();
  if (!content.is_object()) {
    return 0;
  }

  if (const auto users_it = content.find("users");
      users_it != content.end() && users_it->is_object()) {
    const auto sender_it = users_it->find(event->sender());
    if (sender_it != users_it->end() && !sender_it->is_null()) {
      return parse_power_level_int(*sender_it);
    }
  }

  if (const auto def_it = content.find("users_default");
      def_it != content.end() && !def_it->is_null()) {
    return parse_power_level_int(*def_it);
  }

  return 0;
}

std::set<std::string> get_auth_chain_difference(
    const std::string& room_id,
    std::span<const StateMap> state_sets,
    const EventMap& unpersisted_events,
    StateResolutionStore& state_res_store,
    const std::optional<std::set<std::string>>& conflicted_state) {
  if (state_sets.empty()) {
    return {};
  }

  const bool is_state_res_v21 = conflicted_state.has_value();
  const std::optional<std::size_t> num_conflicted_state =
      conflicted_state.has_value()
          ? std::optional<std::size_t>(conflicted_state->size())
          : std::nullopt;

  // Строим локальные auth-цепочки и прямые рёбра (auth_id -> зависимые события)
  // для всех ещё не сохранённых (unpersisted) событий.
  std::unordered_map<std::string, std::set<std::string>> events_to_auth_chain;
  std::unordered_map<std::string, std::set<std::string>> event_to_next_event;
  events_to_auth_chain.reserve(unpersisted_events.size());

  for (const auto& [ev_id, event] : unpersisted_events) {
    (void)ev_id;
    if (!event) {
      continue;
    }
    auto& chain = events_to_auth_chain[event->event_id()];
    chain.insert(event->event_id());

    std::vector<EventPtr> to_search;
    to_search.push_back(event);
    std::unordered_set<std::string> expanded;
    expanded.insert(event->event_id());

    while (!to_search.empty()) {
      EventPtr next_event = std::move(to_search.back());
      to_search.pop_back();

      for (const auto& auth_id : next_event->auth_event_ids()) {
        chain.insert(auth_id);
        event_to_next_event[auth_id].insert(next_event->event_id());

        const auto auth_it = unpersisted_events.find(auth_id);
        if (auth_it != unpersisted_events.end() && auth_it->second &&
            expanded.insert(auth_id).second) {
          to_search.push_back(auth_it->second);
        }
      }
    }
  }

  std::set<std::string> additional_backwards_reachable_conflicted_events;
  std::set<std::string> unpersisted_conflicted_events;
  std::vector<std::set<std::string>> state_sets_ids;
  state_sets_ids.reserve(state_sets.size());
  std::set<std::string> auth_difference_unpersisted_part;

  if (!unpersisted_events.empty()) {
    std::vector<std::set<std::string>> unpersisted_set_ids;
    unpersisted_set_ids.reserve(state_sets.size());

    for (const auto& state_set : state_sets) {
      std::set<std::string> set_ids;
      std::set<std::string> unpersisted_ids;

      for (const auto& [state_key, event_id] : state_set) {
        (void)state_key;
        const auto chain_it = events_to_auth_chain.find(event_id);
        if (chain_it != events_to_auth_chain.end()) {
          // Заменяем unpersisted-событие сохранёнными событиями из его auth-цепочки
          // и отдельно собираем unpersisted-события для расчёта локальной разности.
          for (const auto& e : chain_it->second) {
            if (unpersisted_events.find(e) == unpersisted_events.end()) {
              set_ids.insert(e);
            } else {
              unpersisted_ids.insert(e);
            }
          }
        } else {
          set_ids.insert(event_id);
        }
      }

      state_sets_ids.push_back(std::move(set_ids));
      unpersisted_set_ids.push_back(std::move(unpersisted_ids));
    }

    if (conflicted_state.has_value() && !conflicted_state->empty()) {
      for (const auto& conflicted_event_id : *conflicted_state) {
        const auto chain_it = events_to_auth_chain.find(conflicted_event_id);
        if (chain_it != events_to_auth_chain.end()) {
          unpersisted_conflicted_events.insert(conflicted_event_id);
          for (const auto& e : chain_it->second) {
            if (unpersisted_events.find(e) == unpersisted_events.end()) {
              additional_backwards_reachable_conflicted_events.insert(e);
            }
          }
        }
      }
    }

    // Разность unpersisted-цепочек = объединение всех наборов минус их пересечение.
    std::set<std::string> union_set = unpersisted_set_ids.front();
    std::set<std::string> intersection_set = unpersisted_set_ids.front();
    for (std::size_t i = 1; i < unpersisted_set_ids.size(); ++i) {
      union_set.insert(unpersisted_set_ids[i].begin(), unpersisted_set_ids[i].end());
      std::set<std::string> next_intersection;
      for (const auto& eid : intersection_set) {
        if (unpersisted_set_ids[i].contains(eid)) {
          next_intersection.insert(eid);
        }
      }
      intersection_set = std::move(next_intersection);
    }

    for (const auto& eid : union_set) {
      if (!intersection_set.contains(eid)) {
        auth_difference_unpersisted_part.insert(eid);
      }
    }
  } else {
    for (const auto& state_set : state_sets) {
      std::set<std::string> set_ids;
      for (const auto& [state_key, event_id] : state_set) {
        (void)state_key;
        set_ids.insert(event_id);
      }
      state_sets_ids.push_back(std::move(set_ids));
    }
  }

  // Передаём в хранилище только сохранённые конфликтные события (сохраняя engaged optional для v2.1).
  std::optional<std::set<std::string>> persisted_conflicted_state = conflicted_state;
  if (persisted_conflicted_state.has_value() && !persisted_conflicted_state->empty()) {
    for (const auto& uce : unpersisted_conflicted_events) {
      persisted_conflicted_state->erase(uce);
    }
  }

  StateDifference difference = state_res_store.get_auth_chain_difference(
      room_id,
      state_sets_ids,
      persisted_conflicted_state,
      std::optional<std::set<std::string>>(
          additional_backwards_reachable_conflicted_events));

  difference.auth_difference.insert(
      auth_difference_unpersisted_part.begin(), auth_difference_unpersisted_part.end());

  // State Resolution v2.1 (MSC4297): расширяем конфликтный подграф на unpersisted-события.
  if (is_state_res_v21 && difference.conflicted_subgraph.has_value() &&
      !unpersisted_events.empty()) {
    auto& subgraph = *difference.conflicted_subgraph;

    if (persisted_conflicted_state.has_value() && !persisted_conflicted_state->empty()) {
      subgraph.insert(
          persisted_conflicted_state->begin(), persisted_conflicted_state->end());
    }

    // Находим границу (frontier) между сохранённым подграфом БД и unpersisted-событиями.
    std::set<std::string> subgraph_frontier;
    for (const auto& eid : additional_backwards_reachable_conflicted_events) {
      if (subgraph.contains(eid)) {
        subgraph_frontier.insert(eid);
      }
    }

    // Обход вперёд от границы и unpersisted-конфликтных событий по прямым auth-ссылкам.
    std::set<std::string> forwards_conflicted_set;
    std::vector<std::string> search_queue;
    search_queue.reserve(
        subgraph_frontier.size() + unpersisted_conflicted_events.size());
    for (const auto& eid : subgraph_frontier) {
      search_queue.push_back(eid);
    }
    for (const auto& eid : unpersisted_conflicted_events) {
      search_queue.push_back(eid);
    }

    while (!search_queue.empty()) {
      std::string frontier_event = std::move(search_queue.back());
      search_queue.pop_back();
      if (!forwards_conflicted_set.insert(frontier_event).second) {
        continue;
      }
      const auto next_it = event_to_next_event.find(frontier_event);
      if (next_it != event_to_next_event.end()) {
        for (const auto& next_id : next_it->second) {
          if (!forwards_conflicted_set.contains(next_id)) {
            search_queue.push_back(next_id);
          }
        }
      }
    }

    // Обратно достижимое множество — объединение auth-цепочек всех unpersisted-конфликтов.
    std::set<std::string> backwards_conflicted_set;
    for (const auto& uce : unpersisted_conflicted_events) {
      const auto chain_it = events_to_auth_chain.find(uce);
      if (chain_it != events_to_auth_chain.end()) {
        backwards_conflicted_set.insert(
            chain_it->second.begin(), chain_it->second.end());
      }
    }

    // Конфликтный подграф среди unpersisted-событий = пересечение backwards и forwards множеств.
    for (const auto& eid : backwards_conflicted_set) {
      if (forwards_conflicted_set.contains(eid)) {
        subgraph.insert(eid);
      }
    }
  }

  if (difference.conflicted_subgraph.has_value() &&
      !difference.conflicted_subgraph->empty()) {
    auto log = v2_logger();
    if (log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
      std::size_t additional_count = 0;
      for (const auto& eid : *difference.conflicted_subgraph) {
        const bool in_old =
            difference.auth_difference.contains(eid) ||
            (persisted_conflicted_state.has_value() &&
             persisted_conflicted_state->contains(eid));
        if (!in_old) {
          ++additional_count;
        }
      }
      log->debugf(
          "v2.1 %s additional events replayed=%zu num_conflicts=%zu "
          "conflicted_subgraph=%zu auth_difference=%zu",
          room_id.c_str(),
          additional_count,
          num_conflicted_state.value_or(0),
          difference.conflicted_subgraph->size(),
          difference.auth_difference.size());
    }

    // State res v2.1 включает конфликтный подграф в итоговую разность.
    std::set<std::string> combined = std::move(difference.auth_difference);
    combined.insert(
        difference.conflicted_subgraph->begin(), difference.conflicted_subgraph->end());
    return combined;
  }

  return difference.auth_difference;
}

void add_event_and_auth_chain_to_graph(
    std::unordered_map<std::string, std::set<std::string>>& graph,
    const std::string& room_id,
    const std::string& event_id,
    EventMap& event_map,
    StateResolutionStore& state_res_store,
    const std::set<std::string>& full_conflicted_set) {
  std::vector<std::string> stack;
  stack.push_back(event_id);

  while (!stack.empty()) {
    std::string eid = std::move(stack.back());
    stack.pop_back();
    graph.try_emplace(eid);

    const EventPtr event = get_event(room_id, eid, event_map, state_res_store);
    for (const auto& aid : event->auth_event_ids()) {
      if (full_conflicted_set.contains(aid)) {
        if (graph.find(aid) == graph.end()) {
          stack.push_back(aid);
        }
        graph[eid].insert(aid);
      }
    }
  }
}

std::vector<std::string> reverse_topological_power_sort(
    pcp::util::Clock* clock,
    const std::string& room_id,
    const std::vector<std::string>& event_ids,
    EventMap& event_map,
    StateResolutionStore& state_res_store,
    const std::set<std::string>& full_conflicted_set) {
  std::unordered_map<std::string, std::set<std::string>> graph;
  std::size_t idx = 0;
  for (const auto& event_id : event_ids) {
    ++idx;
    add_event_and_auth_chain_to_graph(
        graph, room_id, event_id, event_map, state_res_store, full_conflicted_set);
    maybe_yield(clock, idx);
  }

  std::unordered_map<std::string, std::int64_t> event_to_pl;
  event_to_pl.reserve(graph.size());
  idx = 0;
  for (const auto& [event_id, edges] : graph) {
    (void)edges;
    ++idx;
    event_to_pl.emplace(
        event_id,
        get_power_level_for_sender(room_id, event_id, event_map, state_res_store));
    maybe_yield(clock, idx);
  }

  return lexicographical_topological_sort(
      graph,
      [&event_map, &event_to_pl](const std::string& eid) -> PowerOrderKey {
        return get_power_order(eid, event_map, event_to_pl);
      });
}

MutableStateMap iterative_auth_checks(
    pcp::util::Clock* clock,
    const std::string& room_id,
    const RoomVersion& room_version,
    const std::vector<std::string>& event_ids,
    const StateMap& base_state,
    EventMap& event_map,
    StateResolutionStore& state_res_store) {
  auto log = v2_logger();
  MutableStateMap resolved_state = base_state;

  std::size_t idx = 0;
  for (const auto& event_id : event_ids) {
    ++idx;
    const auto ev_it = event_map.find(event_id);
    if (ev_it == event_map.end() || !ev_it->second) {
      throw std::runtime_error("Unknown event in iterative_auth_checks: " + event_id);
    }
    const EventPtr& event = ev_it->second;

    StateEventMap auth_events;
    // 1. Загружаем неотклонённые события из собственных auth_events события.
    for (const auto& aid : event->auth_event_ids()) {
      const EventPtr ev =
          get_event(room_id, aid, event_map, state_res_store, /*allow_none=*/true);
      if (!ev) {
        log->warningf("auth_event id %s for event %s is missing",
                      aid.c_str(),
                      event_id.c_str());
      } else if (!ev->rejected_reason().has_value() && ev->is_state()) {
        auth_events[StateKey{ev->type(), *ev->state_key()}] = ev;
      }
    }

    // 2. Перекрываем auth_events актуальными событиями из текущего resolved_state.
    for (const auto& key : auth_types_for_event(room_version, *event)) {
      const auto rs_it = resolved_state.find(key);
      if (rs_it != resolved_state.end()) {
        const std::string& ev_id = rs_it->second;
        const EventPtr ev = get_event(room_id, ev_id, event_map, state_res_store);
        if (!ev->rejected_reason().has_value()) {
          auth_events[key] = event_map.at(ev_id);
        }
      }
    }

    // Не допускаем ранее отклонённые события в состояние (соответствует Synapse issue #13797).
    if (event->rejected_reason().has_value()) {
      maybe_yield(clock, idx);
      continue;
    }

    try {
      check_state_dependent_auth_rules(*event, auth_events);
      if (event->is_state()) {
        resolved_state[StateKey{event->type(), *event->state_key()}] = event_id;
      }
    } catch (const AuthError&) {
      // Событие не прошло проверку авторизации на текущем состоянии — пропускаем.
    }

    maybe_yield(clock, idx);
  }

  return resolved_state;
}

std::int64_t get_mainline_depth_for_event(
    pcp::util::Clock* clock,
    const EventPtr& event,
    const std::unordered_map<std::string, std::int64_t>& mainline_map,
    EventMap& event_map,
    StateResolutionStore& state_res_store) {
  if (!event) {
    return 0;
  }

  const std::string& room_id = event->room_id();
  EventPtr tmp_event = event;
  std::unordered_set<std::string> visited;
  std::size_t idx = 0;

  while (tmp_event) {
    const auto depth_it = mainline_map.find(tmp_event->event_id());
    if (depth_it != mainline_map.end()) {
      return depth_it->second;
    }

    if (!visited.insert(tmp_event->event_id()).second) {
      break;
    }

    const auto auth_ids = tmp_event->auth_event_ids();
    tmp_event.reset();

    for (const auto& aid : auth_ids) {
      const EventPtr aev =
          get_event(room_id, aid, event_map, state_res_store, /*allow_none=*/true);
      if (aev && is_power_levels_event(*aev)) {
        tmp_event = aev;
        break;
      }
    }

    ++idx;
    maybe_yield(clock, idx);
  }

  // Не найдено событие m.room.power_levels из mainline — возвращаем глубину 0.
  return 0;
}

std::vector<std::string> mainline_sort(
    pcp::util::Clock* clock,
    const std::string& room_id,
    const std::vector<std::string>& event_ids,
    const std::optional<std::string>& resolved_power_event_id,
    EventMap& event_map,
    StateResolutionStore& state_res_store) {
  if (event_ids.empty()) {
    return {};
  }

  // Строим mainline-цепочку событий m.room.power_levels назад до корня.
  std::vector<std::string> mainline;
  std::unordered_set<std::string> seen_mainline;
  std::optional<std::string> pl = resolved_power_event_id;
  std::size_t idx = 0;

  while (pl.has_value()) {
    if (!seen_mainline.insert(*pl).second) {
      break;
    }
    mainline.push_back(*pl);
    const EventPtr pl_ev = get_event(room_id, *pl, event_map, state_res_store);
    const auto auth_ids = pl_ev->auth_event_ids();
    pl.reset();

    for (const auto& aid : auth_ids) {
      const EventPtr ev =
          get_event(room_id, aid, event_map, state_res_store, /*allow_none=*/true);
      if (ev && is_power_levels_event(*ev)) {
        pl = aid;
        break;
      }
    }

    maybe_yield(clock, idx);
    ++idx;
  }

  // Присваиваем mainline-позиции от 1 (самый ранний PL) до N (resolved_power_event_id).
  std::unordered_map<std::string, std::int64_t> mainline_map;
  mainline_map.reserve(mainline.size());
  for (std::size_t i = 0; i < mainline.size(); ++i) {
    const std::string& ev_id = mainline[mainline.size() - 1 - i];
    mainline_map.emplace(ev_id, static_cast<std::int64_t>(i + 1));
  }

  using OrderTuple = std::tuple<std::int64_t, std::int64_t, std::string>;
  std::unordered_map<std::string, OrderTuple> order_map;
  order_map.reserve(event_ids.size());

  idx = 0;
  for (const auto& ev_id : event_ids) {
    ++idx;
    const EventPtr& ev = event_map.at(ev_id);
    const std::int64_t depth =
        get_mainline_depth_for_event(clock, ev, mainline_map, event_map, state_res_store);
    order_map.emplace(ev_id, OrderTuple{depth, ev->origin_server_ts(), ev_id});
    maybe_yield(clock, idx);
  }

  std::vector<std::string> sorted_ids = event_ids;
  std::sort(
      sorted_ids.begin(),
      sorted_ids.end(),
      [&order_map](const std::string& a, const std::string& b) {
        return order_map.at(a) < order_map.at(b);
      });

  return sorted_ids;
}

MutableStateMap resolve_conflicted_set(
    pcp::util::Clock* clock,
    const std::string& room_id,
    const RoomVersion& room_version,
    const std::set<std::string>& full_conflicted_set,
    const StateMap& base_state,
    EventMap& event_map,
    StateResolutionStore& state_res_store) {
  auto log = v2_logger();

  // 1. Выделяем и сортируем силовые события (power events).
  std::vector<std::string> power_events;
  for (const auto& eid : full_conflicted_set) {
    const auto it = event_map.find(eid);
    if (it != event_map.end() && it->second && is_power_event(*it->second)) {
      power_events.push_back(eid);
    }
  }

  const std::vector<std::string> sorted_power_events = reverse_topological_power_sort(
      clock, room_id, power_events, event_map, state_res_store, full_conflicted_set);

  log->debugf("sorted %zu power events", sorted_power_events.size());

  // 2. Последовательно авторизуем силовые события поверх base_state.
  MutableStateMap resolved_state = iterative_auth_checks(
      clock,
      room_id,
      room_version,
      sorted_power_events,
      base_state,
      event_map,
      state_res_store);

  log->debug("resolved power events");

  // 3. Сортируем оставшиеся события относительно mainline разрешённого m.room.power_levels.
  const std::unordered_set<std::string> set_power_events(
      sorted_power_events.begin(), sorted_power_events.end());
  std::vector<std::string> leftover_events;
  leftover_events.reserve(full_conflicted_set.size());
  for (const auto& ev_id : full_conflicted_set) {
    if (!set_power_events.contains(ev_id)) {
      leftover_events.push_back(ev_id);
    }
  }

  log->debugf("sorting %zu remaining events", leftover_events.size());

  std::optional<std::string> resolved_pl;
  if (const auto pl_it = resolved_state.find(power_levels_state_key());
      pl_it != resolved_state.end()) {
    resolved_pl = pl_it->second;
  }

  leftover_events = mainline_sort(
      clock, room_id, leftover_events, resolved_pl, event_map, state_res_store);

  log->debug("resolving remaining events");

  // 4. Авторизуем оставшиеся события поверх состояния после силовых событий.
  resolved_state = iterative_auth_checks(
      clock,
      room_id,
      room_version,
      leftover_events,
      resolved_state,
      event_map,
      state_res_store);

  log->debug("resolved");

  return resolved_state;
}

StateMap resolve_events_with_store(
    pcp::util::Clock* clock,
    const std::string& room_id,
    const RoomVersion& room_version,
    std::span<const StateMap> state_sets,
    EventMap* event_map,
    StateResolutionStore& state_res_store,
    ConflictCache* conflict_cache) {
  auto log = v2_logger();
  log->debug("Computing conflicted state");

  if (state_sets.empty()) {
    return {};
  }

  EventMap owned_event_map;
  EventMap& active_event_map = (event_map != nullptr) ? *event_map : owned_event_map;

  auto [unconflicted_state, conflicted_state] = separate(state_sets);
  if (conflicted_state.empty()) {
    return unconflicted_state;
  }

  log->debugf("%zu conflicted state entries", conflicted_state.size());
  log->debug("Calculating auth chain difference");

  // В state res v2.1 (MSC4297) также вычисляем конфликтный подграф.
  std::optional<std::set<std::string>> conflicted_set;
  if (room_version.state_res == StateResolutionVersions::V2_1) {
    std::set<std::string> cs;
    for (const auto& [key, event_ids] : conflicted_state) {
      (void)key;
      cs.insert(event_ids.begin(), event_ids.end());
    }
    conflicted_set = std::move(cs);
  }

  const std::set<std::string> auth_diff = get_auth_chain_difference(
      room_id, state_sets, active_event_map, state_res_store, conflicted_set);

  std::set<std::string> full_conflicted_set = auth_diff;
  for (const auto& [key, event_ids] : conflicted_state) {
    (void)key;
    full_conflicted_set.insert(event_ids.begin(), event_ids.end());
  }

  std::vector<std::string> missing_event_ids;
  for (const auto& eid : full_conflicted_set) {
    if (active_event_map.find(eid) == active_event_map.end()) {
      missing_event_ids.push_back(eid);
    }
  }
  if (!missing_event_ids.empty()) {
    EventMap fetched =
        state_res_store.get_events(missing_event_ids, /*allow_rejected=*/true);
    for (auto& [eid, ev] : fetched) {
      active_event_map[eid] = std::move(ev);
    }
  }

  // Все события в active_event_map должны принадлежать разрешаемой комнате.
  for (const auto& [ev_id, event] : active_event_map) {
    (void)ev_id;
    if (event && event->room_id() != room_id) {
      throw std::runtime_error(
          "Attempting to state-resolve for room " + room_id + " with event " +
          event->event_id() + " which is in " + event->room_id());
    }
  }

  // Оставляем в full_conflicted_set только найденные события.
  for (auto it = full_conflicted_set.begin(); it != full_conflicted_set.end();) {
    const auto ev_it = active_event_map.find(*it);
    if (ev_it == active_event_map.end() || !ev_it->second) {
      it = full_conflicted_set.erase(it);
    } else {
      ++it;
    }
  }

  log->debugf("%zu full_conflicted_set entries", full_conflicted_set.size());

  // Базовое состояние:
  // - v2 использует релевантное подмножество unconflicted_state;
  // - v2.1 (MSC4297) начинает с пустого состояния.
  StateMap base_state;
  if (room_version.state_res != StateResolutionVersions::V2_1) {
    std::set<StateKey> base_state_keys = {power_levels_state_key()};
    for (const auto& event_id : full_conflicted_set) {
      const auto keys =
          auth_types_for_event(room_version, *active_event_map.at(event_id));
      base_state_keys.insert(keys.begin(), keys.end());
    }

    for (const auto& key : base_state_keys) {
      const auto it = unconflicted_state.find(key);
      if (it != unconflicted_state.end()) {
        base_state.emplace(key, it->second);
      }
    }
  }

  std::optional<StateMap> resolved_state;
  ConflictCacheKey cache_key{};
  if (conflict_cache != nullptr) {
    cache_key = conflict_cache_key(room_id, room_version, full_conflicted_set, base_state);
    resolved_state = conflict_cache->get(cache_key);
  }

  if (!resolved_state.has_value()) {
    resolved_state = resolve_conflicted_set(
        clock,
        room_id,
        room_version,
        full_conflicted_set,
        base_state,
        active_event_map,
        state_res_store);
    if (conflict_cache != nullptr) {
      conflict_cache->set(cache_key, *resolved_state);
    }
  } else {
    log->debugf("Reusing the resolution of %zu conflicted events",
                full_conflicted_set.size());
  }

  log->debug("done");

  // Накладываем unconflicted_state поверх resolved_state (аналог ChainMap(unconflicted, resolved)).
  StateMap final_state = std::move(*resolved_state);
  for (const auto& [key, ev_id] : unconflicted_state) {
    final_state[key] = ev_id;
  }

  return final_state;
}

}  // namespace v2

}  // namespace pcp::state
