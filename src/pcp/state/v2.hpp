#pragma once

// Алгоритмы разрешения конфликтов состояния Matrix State Resolution v2 (MSC1442)
// и v2.1 (MSC4297 / HydraV11 / v12+).
// Перевод synapse/state/v2.py и StateDifference из
// synapse/storage/databases/main/event_federation.py (Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/events/event.hpp"
#include "pcp/state/v1.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/hash.hpp"

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <mutex>
#include <optional>
#include <queue>
#include <set>
#include <span>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

namespace pcp::state {

// ============================================================================
// StateDifference, StateResolutionStore и ConflictCache
// ============================================================================

// Результат вычисления разности цепочек авторизации и конфликтного подграфа v2.1
// (перевод StateDifference из synapse/storage/databases/main/event_federation.py).
struct StateDifference {
  // Идентификаторы событий, присутствующие в части, но не во всех цепочках авторизации.
  std::set<std::string> auth_difference;
  // Идентификаторы событий конфликтного подграфа (используется только в state res v2.1).
  std::optional<std::set<std::string>> conflicted_subgraph;

  [[nodiscard]] bool operator==(const StateDifference&) const = default;
};

// Абстрактный интерфейс хранилища для алгоритмов разрешения состояния
// (перевод Protocol StateResolutionStore из synapse/state/v2.py и класса из synapse/state/__init__.py).
class StateResolutionStore {
 public:
  virtual ~StateResolutionStore() = default;

  // Загружает события из хранилища по идентификаторам (allow_rejected включает отклонённые события).
  [[nodiscard]] virtual EventMap get_events(
      const std::vector<std::string>& event_ids,
      bool allow_rejected = false) = 0;

  // Вычисляет разность цепочек авторизации (и при conflicted_state != std::nullopt —
  // конфликтный подграф для state res v2.1 / MSC4297).
  [[nodiscard]] virtual StateDifference get_auth_chain_difference(
      const std::string& room_id,
      const std::vector<std::set<std::string>>& state_sets,
      const std::optional<std::set<std::string>>& conflicted_state,
      const std::optional<std::set<std::string>>&
          additional_backwards_reachable_conflicted_events) = 0;

  // Проверяет наличие указанных state groups в БД и продлевает время до их удаления.
  // Возвращает множество отсутствующих (удалённых) state group ID.
  [[nodiscard]] virtual std::set<std::int64_t> check_state_groups_and_bump_deletion(
      const std::set<std::int64_t>& state_groups) {
    (void)state_groups;
    return {};
  }
};

// Ключ кэша разрешения конфликтного набора (SHA-256 дайджест входных параметров).
using ConflictCacheKey = std::array<std::uint8_t, pcp::util::SHA256_DIGEST_LEN>;

// Хеш-функтор для ConflictCacheKey (совместим с std::unordered_map и ExpiringCache).
struct ConflictCacheKeyHash {
  [[nodiscard]] std::size_t operator()(const ConflictCacheKey& key) const noexcept {
    std::size_t seed = 0;
    for (std::size_t offset = 0; offset + sizeof(std::uint64_t) <= key.size();
         offset += sizeof(std::uint64_t)) {
      std::uint64_t word = 0;
      std::memcpy(&word, key.data() + offset, sizeof(std::uint64_t));
      const std::size_t h = std::hash<std::uint64_t>{}(word);
      seed ^= h + 0x9e3779b97f4a7c15ULL + (seed << 6U) + (seed >> 2U);
    }
    return seed;
  }
};

// Абстрактный интерфейс кэша разрешения конфликтного набора (Protocol ConflictCache из v2.py).
class ConflictCache {
 public:
  virtual ~ConflictCache() = default;

  [[nodiscard]] virtual std::optional<StateMap> get(const ConflictCacheKey& key) = 0;
  virtual void set(const ConflictCacheKey& key, StateMap value) = 0;
};

// Потокобезопасная реализация ConflictCache в памяти (удобна для автономного запуска и тестов).
class MapConflictCache final : public ConflictCache {
 public:
  [[nodiscard]] std::optional<StateMap> get(const ConflictCacheKey& key) override;
  void set(const ConflictCacheKey& key, StateMap value) override;
  void clear();
  [[nodiscard]] std::size_t size() const;

 private:
  mutable std::mutex mutex_;
  std::unordered_map<ConflictCacheKey, StateMap, ConflictCacheKeyHash> entries_;
};

// ============================================================================
// Matrix State Resolution v2 и v2.1 (MSC4297) (перевод synapse/state/v2.py)
// ============================================================================

namespace v2 {

// Количество итераций циклов state res перед кооперативной передачей управления.
inline constexpr std::size_t AWAIT_AFTER_ITERATIONS = 100;

// Результат разделения состояний в алгоритме v2/v2.1:
// ключ считается конфликтным, если он отсутствует хотя бы в одном входном наборе состояния.
struct SeparateResult {
  StateMap unconflicted_state;
  ConflictedStateMap conflicted_state;
};

// Ключ упорядочивания силовых событий в reverse topological power sort:
// 1) более высокий power_level отправителя идёт раньше (аналог -pl),
// 2) более ранний origin_server_ts идёт раньше,
// 3) лексикографически меньший event_id идёт раньше.
struct PowerOrderKey {
  std::int64_t power_level = 0;
  std::int64_t origin_server_ts = 0;
  std::string event_id;

  [[nodiscard]] std::strong_ordering operator<=>(
      const PowerOrderKey& other) const noexcept {
    if (power_level != other.power_level) {
      return other.power_level <=> power_level;
    }
    if (origin_server_ts != other.origin_server_ts) {
      return origin_server_ts <=> other.origin_server_ts;
    }
    return event_id <=> other.event_id;
  }

  [[nodiscard]] bool operator==(const PowerOrderKey&) const noexcept = default;
};

// Разделяет наборы состояний на unconflicted_state и conflicted_state по правилам v2/v2.1.
[[nodiscard]] SeparateResult separate(std::span<const StateMap> state_sets);

// Проверяет, относится ли событие к силовым событиям ("power event") по спецификации v2:
// m.room.power_levels("",), m.room.join_rules(""), m.room.create(""), либо кик/бан m.room.member.
[[nodiscard]] bool is_power_event(const pcp::events::EventBase& event) noexcept;

// Вычисляет SHA-256 ключ кэша разрешения конфликтного набора (_conflict_cache_key).
[[nodiscard]] ConflictCacheKey conflict_cache_key(
    const std::string& room_id,
    const pcp::api::RoomVersion& room_version,
    const std::set<std::string>& full_conflicted_set,
    const StateMap& base_state);

// Формирует ключ упорядочивания силового события (_get_power_order).
[[nodiscard]] PowerOrderKey get_power_order(
    const std::string& event_id,
    const EventMap& event_map,
    const std::unordered_map<std::string, std::int64_t>& event_to_pl);

// Выполняет лексикографическую обратную топологическую сортировку графа (алгоритм Кана
// по нулевой исходящей степени с min-heap; если A ссылается на B, то B идёт перед A).
// ВНИМАНИЕ: переданный граф модифицируется на месте в ходе сортировки.
template <typename KeyFn>
[[nodiscard]] std::vector<std::string> lexicographical_topological_sort(
    std::unordered_map<std::string, std::set<std::string>>& graph,
    KeyFn&& key_fn) {
  using KeyType = std::decay_t<std::invoke_result_t<KeyFn&, const std::string&>>;
  using QueueItem = std::pair<KeyType, std::string>;

  std::unordered_map<std::string, std::set<std::string>> reverse_graph;
  reverse_graph.reserve(graph.size());

  std::vector<QueueItem> initial_zero;
  initial_zero.reserve(graph.size());

  for (const auto& [node, edges] : graph) {
    if (edges.empty()) {
      initial_zero.emplace_back(key_fn(node), node);
    }
    reverse_graph.try_emplace(node);
    for (const auto& edge : edges) {
      reverse_graph[edge].insert(node);
    }
  }

  std::priority_queue<QueueItem, std::vector<QueueItem>, std::greater<QueueItem>>
      zero_outdegree(std::greater<QueueItem>{}, std::move(initial_zero));

  std::vector<std::string> sorted;
  sorted.reserve(graph.size());

  while (!zero_outdegree.empty()) {
    std::string node = zero_outdegree.top().second;
    zero_outdegree.pop();

    if (const auto rev_it = reverse_graph.find(node); rev_it != reverse_graph.end()) {
      for (const auto& parent : rev_it->second) {
        auto out_it = graph.find(parent);
        if (out_it == graph.end()) {
          continue;
        }
        out_it->second.erase(node);
        if (out_it->second.empty()) {
          zero_outdegree.emplace(key_fn(parent), parent);
        }
      }
    }

    sorted.push_back(std::move(node));
  }

  return sorted;
}

// Загружает событие из event_map либо из state_res_store (проверяя совпадение room_id).
[[nodiscard]] EventPtr get_event(
    const std::string& room_id,
    const std::string& event_id,
    EventMap& event_map,
    StateResolutionStore& state_res_store,
    bool allow_none = false);

// Возвращает уровень прав отправителя события согласно его auth_events
// (с учётом MSC4289 creator power и implicit_room_creator).
[[nodiscard]] std::int64_t get_power_level_for_sender(
    const std::string& room_id,
    const std::string& event_id,
    EventMap& event_map,
    StateResolutionStore& state_res_store);

// Вычисляет разность цепочек авторизации (и конфликтный подграф для v2.1 при conflicted_state != nullopt),
// корректно объединяя сохранённые в БД и ещё не сохранённые (unpersisted) события.
[[nodiscard]] std::set<std::string> get_auth_chain_difference(
    const std::string& room_id,
    std::span<const StateMap> state_sets,
    const EventMap& unpersisted_events,
    StateResolutionStore& state_res_store,
    const std::optional<std::set<std::string>>& conflicted_state = std::nullopt);

// Добавляет событие и его цепочку авторизации (в пределах full_conflicted_set) в граф зависимостей.
void add_event_and_auth_chain_to_graph(
    std::unordered_map<std::string, std::set<std::string>>& graph,
    const std::string& room_id,
    const std::string& event_id,
    EventMap& event_map,
    StateResolutionStore& state_res_store,
    const std::set<std::string>& full_conflicted_set);

// Сортирует силовые события в обратном топологическом порядке с разрывом ничьих по
// (power_level desc, origin_server_ts asc, event_id asc).
[[nodiscard]] std::vector<std::string> reverse_topological_power_sort(
    pcp::util::Clock* clock,
    const std::string& room_id,
    const std::vector<std::string>& event_ids,
    EventMap& event_map,
    StateResolutionStore& state_res_store,
    const std::set<std::string>& full_conflicted_set);

// Последовательно применяет проверки авторизации к упорядоченному списку событий,
// накапливая разрешённое состояние поверх base_state.
[[nodiscard]] MutableStateMap iterative_auth_checks(
    pcp::util::Clock* clock,
    const std::string& room_id,
    const pcp::api::RoomVersion& room_version,
    const std::vector<std::string>& event_ids,
    const StateMap& base_state,
    EventMap& event_map,
    StateResolutionStore& state_res_store);

// Определяет глубину события относительно mainline-цепочки m.room.power_levels.
[[nodiscard]] std::int64_t get_mainline_depth_for_event(
    pcp::util::Clock* clock,
    const EventPtr& event,
    const std::unordered_map<std::string, std::int64_t>& mainline_map,
    EventMap& event_map,
    StateResolutionStore& state_res_store);

// Сортирует оставшиеся несиловые события по порядку mainline от resolved_power_event_id.
[[nodiscard]] std::vector<std::string> mainline_sort(
    pcp::util::Clock* clock,
    const std::string& room_id,
    const std::vector<std::string>& event_ids,
    const std::optional<std::string>& resolved_power_event_id,
    EventMap& event_map,
    StateResolutionStore& state_res_store);

// Применяет полный конфликтный набор событий к базовому состоянию base_state
// (power sort -> auth checks -> mainline sort -> auth checks).
[[nodiscard]] MutableStateMap resolve_conflicted_set(
    pcp::util::Clock* clock,
    const std::string& room_id,
    const pcp::api::RoomVersion& room_version,
    const std::set<std::string>& full_conflicted_set,
    const StateMap& base_state,
    EventMap& event_map,
    StateResolutionStore& state_res_store);

// Главная точка входа алгоритма Matrix State Resolution v2 и v2.1 (MSC4297).
[[nodiscard]] StateMap resolve_events_with_store(
    pcp::util::Clock* clock,
    const std::string& room_id,
    const pcp::api::RoomVersion& room_version,
    std::span<const StateMap> state_sets,
    EventMap* event_map,
    StateResolutionStore& state_res_store,
    ConflictCache* conflict_cache = nullptr);

}  // namespace v2

}  // namespace pcp::state
