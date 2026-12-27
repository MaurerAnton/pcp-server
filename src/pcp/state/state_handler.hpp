#pragma once

// Обработчик состояния комнат Matrix (StateHandler), кэширование и координация
// разрешения конфликтов (StateResolutionHandler), контекст события (EventContext,
// UnpersistedEventContext) и вычисление дельт состояния.
// Перевод synapse/state/__init__.py, synapse/events/snapshot.py и
// _calculate_state_delta из synapse/storage/controllers/persist_events.py
// (Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/config/base.hpp"
#include "pcp/config/workers.hpp"
#include "pcp/events/event.hpp"
#include "pcp/logging/context.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/state/v1.hpp"
#include "pcp/state/v2.hpp"
#include "pcp/types/state.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/async_helpers.hpp"
#include "pcp/util/caches/lrucache.hpp"
#include "pcp/util/caches/specialized_caches.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace pcp::state {

// ============================================================================
// Константы, метрики, дельты и вспомогательные функции
// ============================================================================

// Таймаут вытеснения записей кэшей состояния и разрешения конфликтов (1 час).
inline constexpr std::int64_t EVICTION_TIMEOUT_SECONDS = 60 * 60;

// Генерирует уникальный временный идентификатор состояния вида "X1", "X2", ...
[[nodiscard]] std::string gen_state_id();

// Оценивает размер отображения состояния для квотирования ExpiringCache.
[[nodiscard]] std::size_t state_map_size(const StateMap& state_map) noexcept;

// Глобальные метрики Prometheus подсистемы разрешения состояния (synapse/state/__init__.py).
[[nodiscard]] pcp::metrics::Histogram& state_groups_histogram();
[[nodiscard]] pcp::metrics::Counter& biggest_room_by_cpu_counter();
[[nodiscard]] pcp::metrics::Counter& biggest_room_by_db_counter();
[[nodiscard]] pcp::metrics::Histogram& state_res_cpu_times();
[[nodiscard]] pcp::metrics::Histogram& state_res_db_times();

// Суммарная статистика затрат ресурсов на разрешение состояния для одной комнаты.
struct StateResMetrics {
  // Пользовательское + системное время CPU (секунды).
  double cpu_time = 0.0;
  // Суммарное время транзакций БД (секунды).
  double db_time = 0.0;
  // Количество событий, загруженных из БД.
  std::int64_t db_events = 0;

  [[nodiscard]] bool operator==(const StateResMetrics&) const = default;
};

// Дельта между текущим сохранённым состоянием комнаты и новым вычисленным состоянием
// (перевод DeltaState и _calculate_state_delta из persist_events.py).
struct DeltaState {
  // Ключи состояния, удаляемые из текущего состояния комнаты.
  std::vector<StateKey> to_delete;
  // Ключи состояния, добавляемые или обновляемые в текущем состоянии комнаты.
  StateMap to_insert;

  [[nodiscard]] bool empty() const noexcept {
    return to_delete.empty() && to_insert.empty();
  }

  [[nodiscard]] bool operator==(const DeltaState&) const = default;
};

// Вычисляет дельту (удалённые и добавленные/изменённые ключи) между existing_state и new_state.
[[nodiscard]] DeltaState calculate_state_delta(
    const StateMap& existing_state, const StateMap& new_state);

// ============================================================================
// Абстрактные интерфейсы хранилищ состояния
// (устраняют жёсткую связность pcp::state с конкретными реализациями БД)
// ============================================================================

class StateCacheEntry;

// Интерфейс основного хранилища (подмножество DataStore, используемое в synapse/state/__init__.py).
class StateMainStore {
 public:
  virtual ~StateMainStore() = default;

  [[nodiscard]] virtual EventMap get_events(
      const std::vector<std::string>& event_ids,
      bool allow_rejected = false) = 0;

  [[nodiscard]] virtual StateDifference get_auth_chain_difference_extended(
      const std::string& room_id,
      const std::vector<std::set<std::string>>& state_sets,
      const std::optional<std::set<std::string>>& conflicted_state,
      const std::optional<std::set<std::string>>&
          additional_backwards_reachable_conflicted_events) = 0;

  // Возвращает карту event_id -> true, если событие сохранено с частичным состоянием.
  [[nodiscard]] virtual std::unordered_map<std::string, bool> get_partial_state_events(
      const std::vector<std::string>& event_ids) = 0;

  // Возвращает строковый идентификатор версии комнаты (например, "10", "12").
  [[nodiscard]] virtual std::string get_room_version_id(
      const std::string& room_id) = 0;

  // Возвращает текущее (возможно частичное) состояние комнаты из БД (для calculate_state_delta).
  [[nodiscard]] virtual StateMap get_partial_current_state_ids(
      const std::string& room_id) = 0;
};

// Интерфейс хранилища отслеживания удаления неиспользуемых state groups (StateDeletionDataStore).
class StateDeletionStore {
 public:
  virtual ~StateDeletionStore() = default;

  // Проверяет существование указанных state groups и обновляет их метку использования.
  // Возвращает множество удалённых (отсутствующих) state group ID.
  [[nodiscard]] virtual std::set<std::int64_t> check_state_groups_and_bump_deletion(
      const std::set<std::int64_t>& state_groups) = 0;
};

// Интерфейс контроллера хранения state groups (StateStorageController + persistence hook).
class StateStorageController {
 public:
  virtual ~StateStorageController() = default;

  // Возвращает отображение event_id -> state_group_id для запрошенных событий.
  [[nodiscard]] virtual std::unordered_map<std::string, std::int64_t>
  get_state_group_for_events(
      const std::vector<std::string>& event_ids,
      bool await_full_state = true) = 0;

  // Возвращает пару (prev_group, delta_ids) для указанной state group (или {nullopt, nullopt}).
  [[nodiscard]] virtual std::pair<std::optional<std::int64_t>, std::optional<StateMap>>
  get_state_group_delta(std::int64_t state_group_id) = 0;

  // Возвращает полные (или отфильтрованные) карты состояния для набора state_group_ids.
  [[nodiscard]] virtual std::map<std::int64_t, StateMap> get_state_for_groups(
      const std::set<std::int64_t>& state_group_ids,
      const std::optional<pcp::types::StateFilter>& state_filter = std::nullopt) = 0;

  // Возвращает карту состояния для одной state_group_id с учётом state_filter.
  [[nodiscard]] virtual StateMap get_state_ids_for_group(
      std::int64_t state_group_id,
      const std::optional<pcp::types::StateFilter>& state_filter = std::nullopt) = 0;

  // Сохраняет новую state group (по prev_group+delta_ids либо по полному current_state_ids)
  // и возвращает её числовой идентификатор.
  [[nodiscard]] virtual std::int64_t store_state_group(
      const std::string& event_id,
      const std::string& room_id,
      std::optional<std::int64_t> prev_group,
      const std::optional<StateMap>& delta_ids,
      const std::optional<StateMap>& current_state_ids) = 0;

  // Возвращает множество серверов, участники которых состоят в комнате в состоянии state_entry.
  [[nodiscard]] virtual std::set<std::string> get_joined_hosts(
      const std::string& room_id,
      const StateCacheEntry& state_entry) = 0;

  // Пересчитывает и сохраняет текущее состояние комнаты (вызывается на writer-инстансе).
  virtual void update_current_state(const std::string& room_id) { (void)room_id; }
};

// ============================================================================
// Реализации StateResolutionStore (БД-адаптер и полнофункциональное in-memory хранилище)
// ============================================================================

// Стандартная реализация StateResolutionStore поверх StateMainStore и StateDeletionStore
// (точный перевод класса StateResolutionStore из synapse/state/__init__.py).
class DatabaseStateResolutionStore final : public StateResolutionStore {
 public:
  DatabaseStateResolutionStore(
      std::shared_ptr<StateMainStore> main_store,
      std::shared_ptr<StateDeletionStore> state_deletion_store);

  [[nodiscard]] EventMap get_events(
      const std::vector<std::string>& event_ids,
      bool allow_rejected = false) override;

  [[nodiscard]] StateDifference get_auth_chain_difference(
      const std::string& room_id,
      const std::vector<std::set<std::string>>& state_sets,
      const std::optional<std::set<std::string>>& conflicted_state,
      const std::optional<std::set<std::string>>&
          additional_backwards_reachable_conflicted_events) override;

  [[nodiscard]] std::set<std::int64_t> check_state_groups_and_bump_deletion(
      const std::set<std::int64_t>& state_groups) override;

  [[nodiscard]] const std::shared_ptr<StateMainStore>& main_store() const noexcept {
    return main_store_;
  }
  [[nodiscard]] const std::shared_ptr<StateDeletionStore>& state_deletion_store()
      const noexcept {
    return state_deletion_store_;
  }

 private:
  std::shared_ptr<StateMainStore> main_store_;
  std::shared_ptr<StateDeletionStore> state_deletion_store_;
};

// Потокобезопасное хранилище в памяти для алгоритмов State Resolution v1, v2 и v2.1
// (вычисляет как auth_difference, так и точный conflicted_subgraph для MSC4297).
class InMemoryStateResolutionStore final : public StateResolutionStore {
 public:
  InMemoryStateResolutionStore() = default;
  explicit InMemoryStateResolutionStore(EventMap events);

  void add_event(EventPtr event);
  void mark_state_group_deleted(std::int64_t state_group);

  [[nodiscard]] EventMap get_events(
      const std::vector<std::string>& event_ids,
      bool allow_rejected = false) override;

  [[nodiscard]] StateDifference get_auth_chain_difference(
      const std::string& room_id,
      const std::vector<std::set<std::string>>& state_sets,
      const std::optional<std::set<std::string>>& conflicted_state,
      const std::optional<std::set<std::string>>&
          additional_backwards_reachable_conflicted_events) override;

  [[nodiscard]] std::set<std::int64_t> check_state_groups_and_bump_deletion(
      const std::set<std::int64_t>& state_groups) override;

 private:
  mutable std::mutex mutex_;
  EventMap events_;
  std::set<std::int64_t> deleted_state_groups_;
};

// Комплексное in-memory хранилище (реализует StateMainStore, StateDeletionStore и
// StateStorageController) для автономной работы StateHandler и модульных тестов.
class InMemoryStateStorage final : public StateMainStore,
                                   public StateDeletionStore,
                                   public StateStorageController {
 public:
  InMemoryStateStorage() = default;

  void set_room_version(std::string room_id, std::string room_version_id);
  void store_event(EventPtr event,
                   std::optional<std::int64_t> state_group = std::nullopt,
                   bool partial_state = false);
  void set_event_state_group(const std::string& event_id, std::int64_t state_group);
  void set_current_state(const std::string& room_id, StateMap state);
  void delete_state_group(std::int64_t state_group);

  // StateMainStore
  [[nodiscard]] EventMap get_events(
      const std::vector<std::string>& event_ids,
      bool allow_rejected = false) override;

  [[nodiscard]] StateDifference get_auth_chain_difference_extended(
      const std::string& room_id,
      const std::vector<std::set<std::string>>& state_sets,
      const std::optional<std::set<std::string>>& conflicted_state,
      const std::optional<std::set<std::string>>&
          additional_backwards_reachable_conflicted_events) override;

  [[nodiscard]] std::unordered_map<std::string, bool> get_partial_state_events(
      const std::vector<std::string>& event_ids) override;

  [[nodiscard]] std::string get_room_version_id(const std::string& room_id) override;

  [[nodiscard]] StateMap get_partial_current_state_ids(
      const std::string& room_id) override;

  // StateDeletionStore
  [[nodiscard]] std::set<std::int64_t> check_state_groups_and_bump_deletion(
      const std::set<std::int64_t>& state_groups) override;

  // StateStorageController
  [[nodiscard]] std::unordered_map<std::string, std::int64_t> get_state_group_for_events(
      const std::vector<std::string>& event_ids,
      bool await_full_state = true) override;

  [[nodiscard]] std::pair<std::optional<std::int64_t>, std::optional<StateMap>>
  get_state_group_delta(std::int64_t state_group_id) override;

  [[nodiscard]] std::map<std::int64_t, StateMap> get_state_for_groups(
      const std::set<std::int64_t>& state_group_ids,
      const std::optional<pcp::types::StateFilter>& state_filter = std::nullopt) override;

  [[nodiscard]] StateMap get_state_ids_for_group(
      std::int64_t state_group_id,
      const std::optional<pcp::types::StateFilter>& state_filter = std::nullopt) override;

  [[nodiscard]] std::int64_t store_state_group(
      const std::string& event_id,
      const std::string& room_id,
      std::optional<std::int64_t> prev_group,
      const std::optional<StateMap>& delta_ids,
      const std::optional<StateMap>& current_state_ids) override;

  [[nodiscard]] std::set<std::string> get_joined_hosts(
      const std::string& room_id,
      const StateCacheEntry& state_entry) override;

 private:
  struct StoredStateGroup {
    std::string room_id;
    std::optional<std::int64_t> prev_group;
    std::optional<StateMap> delta_ids;
    std::optional<StateMap> full_state;
  };

  [[nodiscard]] StateMap materialize_group_locked(std::int64_t group_id) const;

  mutable std::mutex mutex_;
  std::int64_t next_state_group_id_ = 1;
  EventMap events_;
  std::unordered_map<std::string, std::string> room_versions_;
  std::unordered_map<std::string, std::int64_t> event_to_state_group_;
  std::unordered_map<std::string, bool> partial_state_events_;
  std::unordered_map<std::int64_t, StoredStateGroup> state_groups_;
  std::set<std::int64_t> deleted_state_groups_;
  std::unordered_map<std::string, StateMap> current_room_states_;
};

// ============================================================================
// StateCacheEntry (перевод _StateCacheEntry из synapse/state/__init__.py)
// ============================================================================

class StateCacheEntry {
 public:
  StateCacheEntry(
      std::optional<StateMap> state,
      std::optional<std::int64_t> state_group,
      std::optional<std::int64_t> prev_group = std::nullopt,
      std::optional<StateMap> delta_ids = std::nullopt);

  // Возвращает карту состояния из памяти, из state_group либо наложением delta_ids поверх prev_group.
  [[nodiscard]] StateMap get_state(
      StateStorageController& state_storage,
      const std::optional<pcp::types::StateFilter>& state_filter = std::nullopt) const;

  // Присваивает сохранённый state_group и сбрасывает закэшированное полное состояние _state.
  void set_state_group(std::int64_t state_group);

  // Сбрасывает ссылки на удалённую prev_group и её дельты.
  void clear_prev_group();

  [[nodiscard]] std::optional<std::int64_t> state_group() const;
  [[nodiscard]] std::optional<std::int64_t> prev_group() const;
  [[nodiscard]] std::optional<StateMap> delta_ids() const;
  [[nodiscard]] std::optional<StateMap> cached_state() const;

  // Оценка размера записи для квотирования ExpiringCache (минимум 1, как в __len__).
  [[nodiscard]] std::size_t size() const noexcept;

 private:
  mutable std::mutex mutex_;
  std::optional<StateMap> state_;
  std::optional<std::int64_t> state_group_;
  std::optional<std::int64_t> prev_group_;
  std::optional<StateMap> delta_ids_;
};

// Подбирает оптимальное представление разрешённого состояния относительно входных state groups
// (точное совпадение -> ближайшая дельта без удалений -> полное состояние в памяти).
[[nodiscard]] std::shared_ptr<StateCacheEntry> make_state_cache_entry(
    const StateMap& new_state,
    const std::map<std::int64_t, StateMap>& state_groups_ids);

// ============================================================================
// EventContext и UnpersistedEventContext (перевод synapse/events/snapshot.py)
// ============================================================================

using StateGroupDeltasMap = std::map<std::pair<std::int64_t, std::int64_t>, StateMap>;

class EventContext {
 public:
  EventContext(
      std::shared_ptr<StateStorageController> storage,
      StateGroupDeltasMap state_group_deltas,
      std::optional<std::string> rejected = std::nullopt,
      std::optional<std::int64_t> state_group = std::nullopt,
      std::optional<std::int64_t> state_group_before_event = std::nullopt,
      std::optional<StateMap> state_delta_due_to_event = std::nullopt,
      std::optional<std::string> app_service_id = std::nullopt,
      bool partial_state = false);

  [[nodiscard]] static EventContext with_state(
      std::shared_ptr<StateStorageController> storage,
      std::optional<std::int64_t> state_group,
      std::optional<std::int64_t> state_group_before_event,
      std::optional<StateMap> state_delta_due_to_event,
      bool partial_state,
      StateGroupDeltasMap state_group_deltas);

  [[nodiscard]] static EventContext for_outlier(
      std::shared_ptr<StateStorageController> storage);

  // Возвращает state_group события; выбрасывает std::runtime_error для отклонённого события.
  [[nodiscard]] std::optional<std::int64_t> state_group() const;

  // Возвращает состояние комнаты, ВКЛЮЧАЯ данное событие.
  [[nodiscard]] StateMap get_current_state_ids(
      const std::optional<pcp::types::StateFilter>& state_filter = std::nullopt) const;

  // Возвращает состояние комнаты ДО данного события (для outlier — пустая карта).
  [[nodiscard]] StateMap get_prev_state_ids(
      const std::optional<pcp::types::StateFilter>& state_filter = std::nullopt) const;

  [[nodiscard]] const std::optional<StateMap>& state_delta_due_to_event() const noexcept {
    return state_delta_due_to_event_;
  }

  // Сериализация/десериализация контекста для репликации (EventContext.serialize/deserialize).
  [[nodiscard]] pcp::Json serialize() const;
  [[nodiscard]] static EventContext deserialize(
      std::shared_ptr<StateStorageController> storage, const pcp::Json& input);

  StateGroupDeltasMap state_group_deltas;
  std::optional<std::string> rejected;
  std::optional<std::int64_t> state_group_before_event;
  std::optional<std::string> app_service_id;
  bool partial_state = false;

 private:
  std::shared_ptr<StateStorageController> storage_;
  std::optional<std::int64_t> state_group_;
  std::optional<StateMap> state_delta_due_to_event_;
};

class UnpersistedEventContext {
 public:
  UnpersistedEventContext(
      std::shared_ptr<StateStorageController> storage,
      std::optional<std::int64_t> state_group_before_event,
      std::optional<std::int64_t> state_group_after_event,
      std::optional<StateMap> state_delta_due_to_event,
      std::optional<std::int64_t> prev_group_for_state_group_before_event,
      std::optional<StateMap> delta_ids_to_state_group_before_event,
      bool partial_state,
      std::optional<StateMap> state_map_before_event = std::nullopt);

  [[nodiscard]] StateMap get_prev_state_ids(
      const std::optional<pcp::types::StateFilter>& state_filter = std::nullopt) const;

  // Сохраняет необходимые state groups в хранилище и возвращает готовый EventContext.
  [[nodiscard]] EventContext persist(const pcp::events::EventBase& event);

  [[nodiscard]] StateGroupDeltasMap build_state_group_deltas() const;

  std::optional<std::int64_t> state_group_before_event;
  std::optional<std::int64_t> state_group_after_event;
  std::optional<StateMap> state_delta_due_to_event;
  std::optional<std::int64_t> prev_group_for_state_group_before_event;
  std::optional<StateMap> delta_ids_to_state_group_before_event;
  bool partial_state = false;
  std::optional<StateMap> state_map_before_event;
  std::optional<std::string> app_service_id;

 private:
  std::shared_ptr<StateStorageController> storage_;
};

// ============================================================================
// StateResolutionHandler (перевод synapse/state/__init__.py:StateResolutionHandler)
// ============================================================================

// Отвечает за разрешение конфликтов состояния, линеаризацию, кэширование
// state_group и конфликтных подграфов, а также учёт CPU/DB-метрик по комнатам.
class StateResolutionHandler {
 public:
  using StateGroupKey = std::vector<std::int64_t>;

  StateResolutionHandler(
      std::string server_name,
      pcp::util::Clock& clock,
      std::size_t state_cache_max_len = 100000,
      std::size_t conflict_cache_max_len = 100000,
      std::int64_t expiry_ms = EVICTION_TIMEOUT_SECONDS * 1000);

  ~StateResolutionHandler();

  StateResolutionHandler(const StateResolutionHandler&) = delete;
  StateResolutionHandler& operator=(const StateResolutionHandler&) = delete;

  // Разрешает конфликты между несколькими state groups с использованием линеаризатора,
  // проверки удаления state groups и кэша _state_cache.
  [[nodiscard]] std::shared_ptr<StateCacheEntry> resolve_state_groups(
      const std::string& room_id,
      std::string_view room_version_id,
      const std::map<std::int64_t, StateMap>& state_groups_ids,
      EventMap* event_map,
      StateResolutionStore& state_res_store);

  // Выбирает алгоритм State Resolution v1 либо v2/v2.1 по версии комнаты,
  // измеряет затраты ресурсов (Measure) и передаёт конфликтный кэш в v2.
  [[nodiscard]] StateMap resolve_events_with_store(
      const std::string& room_id,
      std::string_view room_version_id,
      std::span<const StateMap> state_sets,
      EventMap* event_map,
      StateResolutionStore& state_res_store);

  [[nodiscard]] StateMap resolve_events_with_store(
      const std::string& room_id,
      const pcp::api::RoomVersion& room_version,
      std::span<const StateMap> state_sets,
      EventMap* event_map,
      StateResolutionStore& state_res_store);

  // Учёт и периодический отчёт метрик разрешения состояния по комнатам.
  void record_state_res_metrics(
      const std::string& room_id,
      const pcp::logging::ContextResourceUsage& rusage);
  void report_metrics();

  // Вспомогательные методы инспекции и очистки кэшей.
  [[nodiscard]] std::size_t state_cache_size() const;
  [[nodiscard]] std::size_t conflict_cache_size() const;
  void clear_caches();

  [[nodiscard]] const std::string& server_name() const noexcept { return server_name_; }

 private:
  class ExpiringConflictCacheAdapter final : public ConflictCache {
   public:
    explicit ExpiringConflictCacheAdapter(
        pcp::util::caches::ExpiringCache<ConflictCacheKey, StateMap, ConflictCacheKeyHash>&
            cache) noexcept
        : cache_(cache) {}

    [[nodiscard]] std::optional<StateMap> get(const ConflictCacheKey& key) override {
      return cache_.get(key);
    }

    void set(const ConflictCacheKey& key, StateMap value) override {
      cache_.set(key, std::move(value));
    }

   private:
    pcp::util::caches::ExpiringCache<ConflictCacheKey, StateMap, ConflictCacheKeyHash>&
        cache_;
  };

  struct LifetimeSlot {
    std::mutex mutex;
    bool alive = true;
  };

  void report_biggest(
      const std::unordered_map<std::string, StateResMetrics>& snapshot,
      const std::function<double(const StateResMetrics&)>& extract_key,
      std::string_view metric_name,
      pcp::metrics::Counter& prometheus_counter_metric) const;

  std::string server_name_;
  pcp::util::Clock& clock_;

  pcp::util::KeyedLinearizer<StateGroupKey, pcp::util::caches::CacheKeyHash<StateGroupKey>>
      resolve_linearizer_;

  pcp::util::caches::ExpiringCache<
      StateGroupKey,
      std::shared_ptr<StateCacheEntry>,
      pcp::util::caches::CacheKeyHash<StateGroupKey>>
      state_cache_;

  pcp::util::caches::ExpiringCache<ConflictCacheKey, StateMap, ConflictCacheKeyHash>
      conflict_resolution_cache_;

  ExpiringConflictCacheAdapter conflict_cache_adapter_;

  mutable std::mutex metrics_mutex_;
  std::unordered_map<std::string, StateResMetrics> state_res_metrics_;

  std::shared_ptr<LifetimeSlot> lifetime_slot_;
  std::shared_ptr<pcp::util::LoopingCall> metrics_loop_;
};

// ============================================================================
// StateHandler (перевод synapse/state/__init__.py:StateHandler)
// ============================================================================

struct StateHandlerConfig {
  std::string server_name = "localhost";
  std::string instance_name = std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME);
  pcp::util::Clock* clock = nullptr;
  std::shared_ptr<StateMainStore> main_store;
  std::shared_ptr<StateStorageController> state_storage_controller;
  std::shared_ptr<StateDeletionStore> state_deletion_store;
  std::shared_ptr<StateResolutionHandler> state_resolution_handler;
  pcp::config::RoutableShardedWorkerHandlingConfig events_shard_config{
      {std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME)}};
  std::function<bool(std::string_view)> is_mine_id;
  std::function<void(const std::string& instance_name, const std::string& room_id)>
      update_current_state_client;
};

class StateHandler {
 public:
  explicit StateHandler(StateHandlerConfig config);
  ~StateHandler() = default;

  StateHandler(const StateHandler&) = delete;
  StateHandler& operator=(const StateHandler&) = delete;

  // Вычисляет и разрешает состояние комнаты после набора событий event_ids
  // (например, для forward extremities перед созданием нового события).
  [[nodiscard]] StateMap compute_state_after_events(
      const std::string& room_id,
      const std::vector<std::string>& event_ids,
      const std::optional<pcp::types::StateFilter>& state_filter = std::nullopt,
      bool await_full_state = true);

  // Возвращает множество серверов, присутствующих в комнате в точке event_ids.
  [[nodiscard]] std::set<std::string> get_hosts_in_room_at_events(
      const std::string& room_id,
      const std::vector<std::string>& event_ids);

  // Вычисляет непостоянный контекст события (state_group до/после, partial_state, replaces_state).
  [[nodiscard]] UnpersistedEventContext calculate_context_info(
      const pcp::events::EventBase& event,
      const std::optional<StateMap>& state_ids_before_event = std::nullopt,
      std::optional<bool> partial_state = std::nullopt,
      std::optional<std::int64_t> state_group_before_event = std::nullopt);

  // Строит и сохраняет полный EventContext для не-outlier события.
  [[nodiscard]] EventContext compute_event_context(
      const pcp::events::EventBase& event,
      const std::optional<StateMap>& state_ids_before_event = std::nullopt,
      std::optional<bool> partial_state = std::nullopt);

  // Аннотирует state-событие полем unsigned.replaces_state (и при наличии known_events —
  // unsigned.prev_content / unsigned.prev_sender) на основе состояния до события.
  // Возвращает event_id заменённого события (если замена произошла).
  std::optional<std::string> annotate_event_with_state(
      const pcp::events::EventBase& event,
      const StateMap& state_ids_before_event,
      const EventMap* known_events = nullptr) const;

  std::optional<std::string> annotate_event_with_state(
      const pcp::events::EventBase& event,
      const StateCacheEntry& state_entry,
      const EventMap* known_events = nullptr) const;

  // Загружает state groups для указанных событий, разрешает конфликты между ними
  // и возвращает кэшируемую запись StateCacheEntry.
  [[nodiscard]] std::shared_ptr<StateCacheEntry> resolve_state_groups_for_events(
      const std::string& room_id,
      const std::vector<std::string>& event_ids,
      bool await_full_state = true);

  // Разрешает конфликты между произвольными наборами состояний state_sets
  // с выбором алгоритма (v1 / v2 / v2.1) по версии комнаты.
  [[nodiscard]] StateMap resolve_events(
      const std::string& room_id,
      std::string_view room_version_id,
      std::span<const StateMap> state_sets,
      EventMap* event_map = nullptr,
      StateResolutionStore* state_res_store = nullptr);

  [[nodiscard]] StateMap resolve_events(
      const std::string& room_id,
      const pcp::api::RoomVersion& room_version,
      std::span<const StateMap> state_sets,
      EventMap* event_map = nullptr,
      StateResolutionStore* state_res_store = nullptr);

  // Вычисляет дельту между текущим состоянием комнаты в БД и новым current_state.
  [[nodiscard]] DeltaState calculate_state_delta(
      const std::string& room_id, const StateMap& current_state) const;

  // Пересчитывает и сохраняет текущее состояние комнаты (либо проксирует запрос на writer-воркер).
  void update_current_state(const std::string& room_id);

  [[nodiscard]] const std::string& server_name() const noexcept { return server_name_; }
  [[nodiscard]] const std::string& instance_name() const noexcept {
    return instance_name_;
  }
  [[nodiscard]] const std::shared_ptr<StateResolutionHandler>& state_resolution_handler()
      const noexcept {
    return state_resolution_handler_;
  }

 private:
  [[nodiscard]] std::shared_ptr<StateResolutionStore> make_default_resolution_store()
      const;

  std::unique_ptr<pcp::util::SystemClock> owned_clock_;
  pcp::util::Clock* clock_ = nullptr;
  std::string server_name_;
  std::string instance_name_;

  std::shared_ptr<StateMainStore> main_store_;
  std::shared_ptr<StateStorageController> state_storage_controller_;
  std::shared_ptr<StateDeletionStore> state_deletion_store_;
  std::shared_ptr<StateResolutionHandler> state_resolution_handler_;

  pcp::config::RoutableShardedWorkerHandlingConfig events_shard_config_;
  std::function<bool(std::string_view)> is_mine_id_;
  std::function<void(const std::string& instance_name, const std::string& room_id)>
      update_current_state_client_;
};

}  // namespace pcp::state
