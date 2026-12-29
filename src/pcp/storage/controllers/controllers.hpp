#pragma once

// Высокоуровневые контроллеры хранилища PCP Server:
// StateStorageController, EventPersistQueue, EventsPersistenceStorageController,
// PurgeEventsStorageController, StatsStorageController (StatsController) и StorageControllers.
// Перевод synapse/storage/controllers/{__init__.py,state.py,persist_events.py,
// purge_events.py,stats.py} Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/events/event.hpp"
#include "pcp/logging/context.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/state/acl.hpp"
#include "pcp/state/state_handler.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/databases/main/state.hpp"
#include "pcp/storage/databases/state/store.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/storage/util/sequence.hpp"
#include "pcp/types/state.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/async_helpers.hpp"
#include "pcp/util/caches/lrucache.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"
#include "pcp/util/iterutils.hpp"
#include "pcp/util/runtime_helpers.hpp"
#include "pcp/util/stringutils.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <variant>
#include <vector>

namespace pcp::storage::controllers {

// ============================================================================
// Константы и вспомогательные структуры контроллеров хранилища
// ============================================================================

// Имя фонового обновления пометки неиспользуемых state groups на удаление
// (synapse/types/storage/__init__.py:_BackgroundUpdates).
inline constexpr std::string_view
    MARK_UNREFERENCED_STATE_GROUPS_FOR_DELETION_BG_UPDATE =
        "mark_unreferenced_state_groups_for_deletion_bg_update";

// Имя блокировки чтения-записи воркеров для защиты комнаты от удаления во время
// сохранения событий (synapse/handlers/worker_lock.py).
inline constexpr std::string_view NEW_EVENT_DURING_PURGE_LOCK_NAME =
    "new_event_during_purge_lock";

// Режим обработки отредактированных событий при чтении из БД
// (перевод EventRedactBehaviour из synapse/storage/databases/main/events_worker.py).
enum class EventRedactBehaviour : std::uint8_t {
  AsIs = 0,
  Redact = 1,
  Block = 2,
};

// Пара (событие, контекст) для сохранения (EventPersistencePair).
using EventPersistencePair =
    std::pair<pcp::events::EventPtr, pcp::state::EventContext>;

// Дельта текущего состояния комнаты для обновления current_state_events
// (перевод DeltaState из synapse/storage/databases/main/events.py).
struct DeltaState {
  // Ключи состояния (type, state_key), удаляемые из current_state_events.
  std::vector<pcp::types::StateKey> to_delete;
  // Карта состояния для вставки/обновления в current_state_events.
  pcp::types::StateMap<std::string> to_insert;
  // Сервер больше не состоит в комнате -> текущее состояние и extremities удаляются.
  bool no_longer_in_room = false;

  [[nodiscard]] bool is_noop() const noexcept {
    return to_delete.empty() && to_insert.empty() && !no_longer_in_room;
  }

  [[nodiscard]] bool operator==(const DeltaState&) const = default;
};

// Информация о членстве для проверки _is_server_still_joined.
struct MembershipInfo {
  std::string membership;
  std::string user_id;

  [[nodiscard]] bool operator==(const MembershipInfo&) const = default;
};

// Кэш серверов, чьи пользователи состоят в комнате в конкретной state_group
// (перевод _JoinedHostsCache из synapse/storage/databases/main/roommember.py).
struct JoinedHostsCache {
  std::unordered_map<std::string, std::unordered_set<std::string>>
      hosts_to_joined_users;

  // Числовой state_group, для которого рассчитана карта; nullopt означает
  // вновь созданный или несвязанный с state_group снимок (sentinel).
  std::optional<std::int64_t> state_group;

  [[nodiscard]] std::size_t size() const noexcept {
    std::size_t total = 0;
    for (const auto& [host, users] : hosts_to_joined_users) {
      total += users.size();
    }
    return total;
  }
};

// Индекс цепочек auth chain (calculate_chain_cover_index_for_events).
struct EventChainCoverLinks {
  std::map<std::string, std::pair<std::int64_t, std::int64_t>>
      event_to_chain_seq;
  std::vector<std::tuple<std::int64_t, std::int64_t, std::int64_t, std::int64_t>>
      links;
  pcp::Json extra = pcp::Json::object();
};

// Изменения таблиц Sliding Sync, рассчитываемые перед обновлением current_state_events.
struct SlidingSyncTableChanges {
  pcp::Json payload = pcp::Json::object();
};

// ============================================================================
// Метрики Prometheus контроллера сохранения событий (persist_events.py)
// ============================================================================

[[nodiscard]] pcp::metrics::Counter& state_delta_counter();
[[nodiscard]] pcp::metrics::Counter& state_delta_single_event_counter();
[[nodiscard]] pcp::metrics::Counter& state_delta_reuse_delta_counter();
[[nodiscard]] pcp::metrics::Histogram& forward_extremities_counter();
[[nodiscard]] pcp::metrics::Histogram& stale_forward_extremities_counter();
[[nodiscard]] pcp::metrics::Histogram&
msc4242_state_dag_forward_extremities_counter();
[[nodiscard]] pcp::metrics::Counter& state_resolutions_during_persistence();
[[nodiscard]] pcp::metrics::Counter& potential_times_prune_extremities();
[[nodiscard]] pcp::metrics::Counter& times_pruned_extremities();

// ============================================================================
// Абстрактные и стандартные адаптеры хранилищ (Databases / MainStoreBackend /
// PersistEventsStoreBackend / ControllerRuntime)
// ============================================================================

// Фасад основного хранилища для контроллеров (реализует также pcp::state::StateMainStore).
// По умолчанию делегирует операции в StateStore / StateDeltasStore и выполняет
// параметризованные SQL-запросы к основной БД; конкретный DataStore может переопределить
// любые методы для подключения кэшей смежных хранилищ.
class MainStoreBackend : public pcp::state::StateMainStore {
 public:
  MainStoreBackend(
      std::shared_ptr<pcp::storage::main::StateStore> state_store,
      std::shared_ptr<pcp::storage::main::StateDeltasStore> state_deltas_store =
          nullptr);

  ~MainStoreBackend() override = default;

  [[nodiscard]] DatabasePool& db_pool() noexcept { return state_store_->db_pool(); }
  [[nodiscard]] const DatabasePool& db_pool() const noexcept {
    return state_store_->db_pool();
  }
  [[nodiscard]] const DatabaseEngine& database_engine() const noexcept {
    return state_store_->database_engine();
  }
  [[nodiscard]] const std::shared_ptr<pcp::storage::main::StateStore>&
  state_store() const noexcept {
    return state_store_;
  }
  [[nodiscard]] const std::shared_ptr<pcp::storage::main::StateDeltasStore>&
  state_deltas_store() const noexcept {
    return state_deltas_store_;
  }

  // --- Реализация pcp::state::StateMainStore ---

  [[nodiscard]] pcp::state::EventMap get_events(
      const std::vector<std::string>& event_ids,
      bool allow_rejected = false) override;

  [[nodiscard]] virtual pcp::state::EventMap get_events_ext(
      const std::vector<std::string>& event_ids,
      bool allow_rejected = false,
      bool get_prev_content = false,
      EventRedactBehaviour redact_behaviour = EventRedactBehaviour::Redact);

  [[nodiscard]] virtual pcp::events::EventPtr get_event(
      const std::string& event_id, bool allow_none = false);

  [[nodiscard]] pcp::state::StateDifference get_auth_chain_difference_extended(
      const std::string& room_id,
      const std::vector<std::set<std::string>>& state_sets,
      const std::optional<std::set<std::string>>& conflicted_state,
      const std::optional<std::set<std::string>>&
          additional_backwards_reachable_conflicted_events) override;

  [[nodiscard]] std::unordered_map<std::string, bool> get_partial_state_events(
      const std::vector<std::string>& event_ids) override;

  [[nodiscard]] std::string get_room_version_id(
      const std::string& room_id) override;

  [[nodiscard]] pcp::state::StateMap get_partial_current_state_ids(
      const std::string& room_id) override;

  // --- Дополнительные методы основной БД, используемые контроллерами ---

  [[nodiscard]] virtual pcp::types::StateMap<std::string>
  get_partial_current_state_ids_with_callback(
      const std::string& room_id,
      const pcp::util::caches::InvalidationCallback& on_invalidate);

  [[nodiscard]] virtual pcp::storage::main::StateMapWrapper
  get_partial_filtered_current_state_ids(
      const std::string& room_id, const pcp::types::StateFilter& state_filter);

  [[nodiscard]] virtual std::unordered_map<std::string, std::int64_t>
  _get_state_group_for_events(const std::vector<std::string>& event_ids);

  [[nodiscard]] virtual std::unordered_map<std::string, pcp::events::EventMetadata>
  get_metadata_for_events(const std::vector<std::string>& event_ids);

  [[nodiscard]] virtual std::set<std::int64_t> get_referenced_state_groups(
      const std::set<std::int64_t>& state_groups);

  [[nodiscard]] virtual std::pair<std::int64_t,
                                  std::vector<pcp::storage::main::StateDelta>>
  get_partial_current_state_deltas(std::int64_t prev_stream_id,
                                   std::int64_t max_stream_id,
                                   std::int64_t limit = 100);

  [[nodiscard]] virtual bool is_partial_state_room(const std::string& room_id);

  [[nodiscard]] virtual std::optional<std::string>
  get_last_event_id_in_room_before_stream_ordering(
      const std::string& room_id, const pcp::types::RoomStreamToken& end_token);

  [[nodiscard]] virtual std::set<std::string> get_current_hosts_in_room(
      const std::string& room_id);

  [[nodiscard]] virtual std::vector<std::string>
  get_current_hosts_in_room_ordered(const std::string& room_id);

  [[nodiscard]] virtual std::optional<std::set<std::string>>
  get_partial_state_servers_at_join(const std::string& room_id);

  [[nodiscard]] virtual std::unordered_map<std::string, pcp::storage::ProfileInfo>
  get_users_in_room_with_profiles(const std::string& room_id);

  [[nodiscard]] virtual std::shared_ptr<JoinedHostsCache>
  _get_joined_hosts_cache(const std::string& room_id);

  [[nodiscard]] virtual std::unordered_map<std::string, std::string>
  _get_approximate_current_memberships_in_room(const std::string& room_id);

  [[nodiscard]] virtual std::vector<std::string> get_joined_user_ids_from_state(
      const std::string& room_id,
      const pcp::types::StateMap<std::string>& state_map);

  [[nodiscard]] virtual std::unordered_map<std::string, std::string>
  get_already_persisted_events(const std::vector<pcp::events::EventPtr>& events);

  [[nodiscard]] virtual std::set<std::string> have_seen_events(
      const std::string& room_id, const std::vector<std::string>& event_ids);

  [[nodiscard]] virtual std::set<std::string> get_latest_event_ids_in_room(
      const std::string& room_id);

  [[nodiscard]] virtual std::set<std::string> get_state_dag_extremities(
      const std::string& room_id);

  [[nodiscard]] virtual pcp::types::RoomStreamToken get_room_max_token();

  [[nodiscard]] virtual std::unordered_map<std::string, std::optional<MembershipInfo>>
  get_membership_from_event_ids(const std::vector<std::string>& event_ids);

  [[nodiscard]] virtual bool is_local_host_in_room_ignoring_users(
      const std::string& room_id,
      const std::vector<std::string>& users_to_ignore);

  virtual void purge_room(const std::string& room_id);

  [[nodiscard]] virtual std::set<std::int64_t> purge_history(
      const std::string& room_id,
      const std::string& token,
      bool delete_local_events);

 protected:
  std::shared_ptr<pcp::storage::main::StateStore> state_store_;
  std::shared_ptr<pcp::storage::main::StateDeltasStore> state_deltas_store_;
  pcp::util::caches::LruCache<std::string, std::shared_ptr<JoinedHostsCache>>
      joined_hosts_cache_;
};

// Интерфейс хранилища записи событий (PersistEventsStore из main/events.py).
class PersistEventsStoreBackend {
 public:
  explicit PersistEventsStoreBackend(std::shared_ptr<DatabasePool> db_pool = nullptr)
      : db_pool_(std::move(db_pool)) {}
  virtual ~PersistEventsStoreBackend() = default;

  [[nodiscard]] virtual SlidingSyncTableChanges
  _calculate_sliding_sync_table_changes(
      const std::string& room_id,
      const std::vector<EventPersistencePair>& events_and_contexts,
      const std::optional<DeltaState>& delta) {
    (void)room_id;
    (void)events_and_contexts;
    (void)delta;
    return {};
  }

  virtual void update_current_state(
      const std::string& room_id,
      const DeltaState& delta,
      const SlidingSyncTableChanges& sliding_sync_table_changes) = 0;

  [[nodiscard]] virtual EventChainCoverLinks
  calculate_chain_cover_index_for_events(
      const std::string& room_id,
      const std::vector<pcp::events::EventPtr>& events) {
    (void)room_id;
    (void)events;
    return {};
  }

  [[nodiscard]] virtual std::set<std::string> _get_events_which_are_prevs(
      const std::set<std::string>& event_ids);

  [[nodiscard]] virtual std::set<std::string> _get_prevs_before_rejected(
      const std::vector<std::string>& event_ids,
      bool include_soft_failed = true);

  virtual void _persist_events_and_state_updates(
      const std::string& room_id,
      const std::vector<EventPersistencePair>& events_and_contexts,
      const std::optional<DeltaState>& state_delta_for_room,
      const std::optional<std::set<std::string>>& new_forward_extremities,
      bool use_negative_stream_ordering,
      bool inhibit_local_membership_updates,
      const EventChainCoverLinks& new_event_links,
      const std::optional<std::set<std::string>>&
          new_state_dag_forward_extremities,
      const std::set<std::string>& newly_joined_servers) = 0;

 protected:
  std::shared_ptr<DatabasePool> db_pool_;
};

// Агрегат всех хранилищ баз данных, передаваемый в StorageControllers
// (аналог synapse/storage/databases/__init__.py:Databases).
struct Databases {
  std::shared_ptr<MainStoreBackend> main;
  std::shared_ptr<pcp::storage::state::StateGroupStore> state;
  std::shared_ptr<pcp::storage::state::StateGroupDeletionStore> state_deletion;
  std::shared_ptr<PersistEventsStoreBackend> persist_events;
  BackgroundUpdater* state_background_updater = nullptr;
};

// Среда выполнения домашнего сервера для контроллеров (облегчённый фасад HomeServer).
struct ControllerRuntime {
  const pcp::config::HomeServerConfig* config = nullptr;
  pcp::util::Clock* clock = nullptr;
  std::string server_name = "localhost";
  std::string instance_name =
      std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME);
  std::function<bool(std::string_view)> is_mine_id;
  std::shared_ptr<pcp::state::StateResolutionHandler> state_resolution_handler;
  std::shared_ptr<pcp::util::ReadWriteLock> worker_locks;
  // Пользовательская функция захвата блокировки воркеров (опционально поверх ReadWriteLock).
  std::function<std::shared_ptr<void>(std::string_view lock_name,
                                      const std::string& lock_key,
                                      bool write)>
      acquire_worker_rw_lock;
  std::function<void(const std::string& server, const std::string& room_id)>
      notify_new_server_joined;
  std::function<void(const std::string& server, const std::string& room_id)>
      send_new_server_joined;
};

// ============================================================================
// StateStorageController (перевод synapse/storage/controllers/state.py)
// ============================================================================

class StateStorageController : public pcp::state::StateStorageController {
 public:
  StateStorageController(ControllerRuntime runtime, Databases stores);
  ~StateStorageController() override = default;

  StateStorageController(const StateStorageController&) = delete;
  StateStorageController& operator=(const StateStorageController&) = delete;

  // Уведомляет трекеры о снятии статуса partial state с события или комнаты.
  void notify_event_un_partial_stated(std::string_view event_id);
  void notify_room_un_partial_stated(std::string_view room_id);

  // --- Переопределения pcp::state::StateStorageController ---

  [[nodiscard]] std::unordered_map<std::string, std::int64_t>
  get_state_group_for_events(const std::vector<std::string>& event_ids,
                             bool await_full_state = true) override;

  [[nodiscard]] std::pair<std::optional<std::int64_t>,
                          std::optional<pcp::state::StateMap>>
  get_state_group_delta(std::int64_t state_group_id) override;

  [[nodiscard]] std::map<std::int64_t, pcp::state::StateMap>
  get_state_for_groups(
      const std::set<std::int64_t>& state_group_ids,
      const std::optional<pcp::types::StateFilter>& state_filter =
          std::nullopt) override;

  [[nodiscard]] pcp::state::StateMap get_state_ids_for_group(
      std::int64_t state_group_id,
      const std::optional<pcp::types::StateFilter>& state_filter =
          std::nullopt) override;

  [[nodiscard]] std::int64_t store_state_group(
      const std::string& event_id,
      const std::string& room_id,
      std::optional<std::int64_t> prev_group,
      const std::optional<pcp::state::StateMap>& delta_ids,
      const std::optional<pcp::state::StateMap>& current_state_ids) override;

  [[nodiscard]] std::set<std::string> get_joined_hosts(
      const std::string& room_id,
      const pcp::state::StateCacheEntry& state_entry) override;

  // --- Полный API контроллера состояния (synapse/storage/controllers/state.py) ---

  [[nodiscard]] std::map<std::int64_t, pcp::types::StateMap<std::string>>
  get_state_groups_ids(const std::string& room_id,
                       const std::vector<std::string>& event_ids,
                       bool await_full_state = true);

  [[nodiscard]] std::map<std::int64_t, std::vector<pcp::events::EventPtr>>
  get_state_groups(const std::string& room_id,
                   const std::vector<std::string>& event_ids);

  [[nodiscard]] std::map<std::int64_t, pcp::types::StateMap<std::string>>
  _get_state_groups_from_groups(const std::vector<std::int64_t>& groups,
                                const pcp::types::StateFilter& state_filter);

  [[nodiscard]] std::unordered_map<std::string,
                                   pcp::types::StateMap<pcp::events::EventPtr>>
  get_state_for_events(
      const std::vector<std::string>& event_ids,
      const std::optional<pcp::types::StateFilter>& state_filter = std::nullopt);

  [[nodiscard]] std::unordered_map<std::string, pcp::types::StateMap<std::string>>
  get_state_ids_for_events(
      const std::vector<std::string>& event_ids,
      const std::optional<pcp::types::StateFilter>& state_filter = std::nullopt,
      bool await_full_state = true);

  [[nodiscard]] pcp::types::StateMap<pcp::events::EventPtr> get_state_for_event(
      const std::string& event_id,
      const std::optional<pcp::types::StateFilter>& state_filter = std::nullopt);

  [[nodiscard]] pcp::types::StateMap<std::string> get_state_ids_for_event(
      const std::string& event_id,
      const std::optional<pcp::types::StateFilter>& state_filter = std::nullopt,
      bool await_full_state = true);

  [[nodiscard]] pcp::types::StateMap<std::string> get_state_after_event(
      const std::string& event_id,
      const std::optional<pcp::types::StateFilter>& state_filter = std::nullopt,
      bool await_full_state = true);

  [[nodiscard]] pcp::types::StateMap<std::string> get_state_ids_at(
      const std::string& room_id,
      const pcp::types::StreamToken& stream_position,
      const std::optional<pcp::types::StateFilter>& state_filter = std::nullopt,
      bool await_full_state = true);

  [[nodiscard]] pcp::types::StateMap<pcp::events::EventPtr> get_state_at(
      const std::string& room_id,
      const pcp::types::StreamToken& stream_position,
      const std::optional<pcp::types::StateFilter>& state_filter = std::nullopt,
      bool await_full_state = true);

  [[nodiscard]] pcp::types::StateMap<std::string> get_current_state_ids(
      const std::string& room_id,
      const std::optional<pcp::types::StateFilter>& state_filter = std::nullopt,
      bool await_full_state = true,
      const pcp::util::caches::InvalidationCallback& on_invalidate = {});

  [[nodiscard]] std::optional<std::string> get_canonical_alias_for_room(
      const std::string& room_id);

  [[nodiscard]] std::optional<pcp::state::ServerAclEvaluator>
  get_server_acl_for_room(const std::string& room_id);

  void invalidate_server_acl_for_room(const std::string& room_id);

  [[nodiscard]] std::pair<std::int64_t,
                          std::vector<pcp::storage::main::StateDelta>>
  get_current_state_deltas(std::int64_t prev_stream_id,
                           std::int64_t max_stream_id);

  [[nodiscard]] pcp::types::StateMap<pcp::events::EventPtr> get_current_state(
      const std::string& room_id,
      const std::optional<pcp::types::StateFilter>& state_filter = std::nullopt,
      bool await_full_state = true);

  [[nodiscard]] pcp::events::EventPtr get_current_state_event(
      const std::string& room_id,
      const std::string& event_type,
      const std::string& state_key);

  [[nodiscard]] std::set<std::string> get_current_hosts_in_room(
      const std::string& room_id);

  [[nodiscard]] std::vector<std::string> get_current_hosts_in_room_ordered(
      const std::string& room_id);

  [[nodiscard]] std::set<std::string>
  get_current_hosts_in_room_or_partial_state_approximation(
      const std::string& room_id);

  [[nodiscard]] std::unordered_map<std::string, pcp::storage::ProfileInfo>
  get_users_in_room_with_profiles(const std::string& room_id);

 private:
  // Ключ кэша _get_joined_hosts: (room_id, state_group_or_unique_sentinel).
  // Отрицательные уникальные значения используются для unassigned state_group
  // (аналог object() в Python, чтобы два None никогда не совпали в кэше).
  using JoinedHostsCacheKey = std::pair<std::string, std::int64_t>;

  [[nodiscard]] std::set<std::string> _get_joined_hosts(
      const std::string& room_id,
      std::int64_t cache_state_group_key,
      const pcp::state::StateCacheEntry& state_entry);

  std::string server_name_;
  pcp::util::Clock* clock_ = nullptr;
  std::function<bool(std::string_view)> is_mine_id_;
  Databases stores_;

  pcp::storage::util::PartialStateEventsTracker partial_state_events_tracker_;
  pcp::storage::util::PartialCurrentStateTracker partial_state_room_tracker_;
  pcp::util::Linearizer joined_host_linearizer_;

  pcp::util::caches::LruCache<std::string,
                              std::optional<pcp::state::ServerAclEvaluator>>
      server_acl_cache_;
  pcp::util::caches::LruCache<JoinedHostsCacheKey, std::set<std::string>>
      joined_hosts_lru_cache_;
  std::atomic<std::int64_t> next_unassigned_sg_sentinel_{-1};
};

// ============================================================================
// EventPersistQueue (перевод _EventPeristenceQueue из persist_events.py)
// ============================================================================

// Задача пакетного сохранения событий одной комнаты.
struct PersistEventsTask {
  static constexpr std::string_view kName = "persist_event_batch";

  std::vector<EventPersistencePair> events_and_contexts;
  bool backfilled = false;
};

// Задача пересчёта текущего состояния комнаты.
struct UpdateCurrentStateTask {
  static constexpr std::string_view kName = "update_current_state";
};

using EventPersistQueueTask =
    std::variant<PersistEventsTask, UpdateCurrentStateTask>;

[[nodiscard]] std::string_view persist_task_name(
    const EventPersistQueueTask& task) noexcept;

// Пытается объединить incoming с target (слияние PersistEventsTask с одинаковым
// backfilled, дедупликация последовательных UpdateCurrentStateTask).
[[nodiscard]] bool try_merge_persist_task(EventPersistQueueTask& target,
                                          EventPersistQueueTask& incoming);

// Покомнатная очередь сохранения событий: гарантирует не более одной конкурентной
// транзакции записи на комнату, объединяет соседние совместимые задачи и
// связывает спаны OpenTracing через FOLLOWS_FROM.
class EventPersistQueue {
 public:
  using PersistResult = std::unordered_map<std::string, std::string>;
  using PerItemCallback =
      std::function<PersistResult(const std::string& room_id,
                                  const EventPersistQueueTask& task)>;

  EventPersistQueue(std::string server_name, PerItemCallback per_item_callback);
  ~EventPersistQueue();

  EventPersistQueue(const EventPersistQueue&) = delete;
  EventPersistQueue& operator=(const EventPersistQueue&) = delete;

  // Добавляет задачу в очередь комнаты, при необходимости запускает обработчик
  // и дожидается завершения элемента очереди, возвращая карту дедуплицированных event_id.
  [[nodiscard]] PersistResult add_to_queue(const std::string& room_id,
                                           EventPersistQueueTask task);

  // Дожидается завершения всех активных фоновых потоков очереди.
  void wait_all_idle();

 private:
  struct QueueItem {
    EventPersistQueueTask task;
    pcp::util::Deferred<PersistResult> raw_deferred;
    pcp::util::ObservableDeferred<PersistResult> deferred;
    std::vector<pcp::logging::SpanContext> parent_opentracing_span_contexts;
    std::optional<pcp::logging::SpanContext> opentracing_span_context;

    explicit QueueItem(EventPersistQueueTask task_in)
        : task(std::move(task_in)),
          raw_deferred(),
          deferred(raw_deferred, /*consume_errors=*/true) {}
  };

  void handle_queue_locked(const std::string& room_id);
  void drain_room_queue(const std::string& room_id);

  std::string server_name_;
  PerItemCallback per_item_callback_;

  mutable std::mutex mutex_;
  std::unordered_map<std::string, std::deque<std::shared_ptr<QueueItem>>>
      event_persist_queues_;
  std::unordered_set<std::string> currently_persisting_rooms_;
  std::vector<std::future<void>> active_workers_;
};

// ============================================================================
// EventsPersistenceStorageController (persist_events.py)
// ============================================================================

class EventsPersistenceStorageController {
 public:
  EventsPersistenceStorageController(
      ControllerRuntime runtime,
      Databases stores,
      std::shared_ptr<StateStorageController> state_controller);

  ~EventsPersistenceStorageController() = default;

  EventsPersistenceStorageController(const EventsPersistenceStorageController&) =
      delete;
  EventsPersistenceStorageController& operator=(
      const EventsPersistenceStorageController&) = delete;

  // Сохраняет произвольный набор событий из разных комнат (разбивая по room_id)
  // и возвращает (сохранённые_события_с_учётом_дедупликации_txn_id, текущий_токен).
  [[nodiscard]] std::pair<std::vector<pcp::events::EventPtr>,
                          pcp::types::RoomStreamToken>
  persist_events(const std::vector<EventPersistencePair>& events_and_contexts,
                 bool backfilled = false);

  // Сохраняет одно событие и возвращает (событие, позицию события, текущий токен комнаты).
  [[nodiscard]] std::tuple<pcp::events::EventPtr,
                           pcp::types::PersistedEventPosition,
                           pcp::types::RoomStreamToken>
  persist_event(const pcp::events::EventPtr& event,
                const pcp::state::EventContext& context,
                bool backfilled = false);

  // Пересчитывает и сохраняет текущее состояние комнаты через очередь комнаты.
  void update_current_state(const std::string& room_id);

  // Дожидается завершения всех активных фоновых задач сохранения событий.
  void shutdown();

  // Внутренние и тестируемые методы расчёта состояния, extremities и дельт.
  [[nodiscard]] std::unordered_map<std::string, std::string>
  _process_event_persist_queue_task(const std::string& room_id,
                                    const EventPersistQueueTask& task);

  void _update_current_state(const std::string& room_id);

  [[nodiscard]] pcp::types::StateMap<std::string> _calculate_current_state(
      const std::string& room_id);

  [[nodiscard]] std::unordered_map<std::string, std::string>
  _persist_event_batch(const std::string& room_id, const PersistEventsTask& task);

  [[nodiscard]] std::set<std::string> _newly_joined_servers_after_state_change(
      const std::string& room_id,
      const std::vector<pcp::events::EventPtr>& new_events_in_current_state);

  [[nodiscard]] std::pair<std::optional<std::set<std::string>>,
                          std::optional<DeltaState>>
  _calculate_new_forward_extremities_and_state_delta(
      const std::string& room_id,
      const std::vector<EventPersistencePair>& ev_ctx_rm);

  [[nodiscard]] std::tuple<std::optional<std::set<std::string>>,
                           std::optional<DeltaState>,
                           std::optional<std::set<std::string>>>
  _process_state_dag_forward_extremities_and_state_delta(
      const std::string& room_id,
      const std::vector<EventPersistencePair>& event_contexts);

  [[nodiscard]] std::set<std::string> _calculate_new_state_dag_extremities(
      const std::string& room_id,
      const std::set<std::string>& existing_fwd_extrems,
      const std::vector<EventPersistencePair>& event_contexts);

  [[nodiscard]] std::set<std::string> _calculate_new_extremities(
      const std::string& room_id,
      const std::vector<EventPersistencePair>& event_contexts,
      const std::set<std::string>& latest_event_ids);

  [[nodiscard]] std::tuple<std::optional<pcp::types::StateMap<std::string>>,
                           std::optional<pcp::types::StateMap<std::string>>,
                           std::set<std::string>>
  _get_new_state_after_events(
      const std::string& room_id,
      const std::vector<EventPersistencePair>& events_context,
      const std::set<std::string>& old_latest_event_ids,
      std::set<std::string> new_latest_event_ids,
      bool should_prune = true);

  [[nodiscard]] std::set<std::string> _prune_extremities(
      const std::string& room_id,
      const std::set<std::string>& new_latest_event_ids,
      std::int64_t resolved_state_group,
      const std::unordered_map<std::string, std::int64_t>&
          event_id_to_state_group,
      const std::vector<EventPersistencePair>& events_context);

  [[nodiscard]] DeltaState _calculate_state_delta(
      const std::string& room_id,
      const pcp::types::StateMap<std::string>& current_state);

  [[nodiscard]] bool _is_server_still_joined(
      const std::string& room_id,
      const std::vector<EventPersistencePair>& ev_ctx_rm,
      const DeltaState& delta);

 private:
  ControllerRuntime runtime_;
  std::shared_ptr<MainStoreBackend> main_store_;
  std::shared_ptr<pcp::storage::state::StateGroupStore> state_store_;
  std::shared_ptr<pcp::storage::state::StateGroupDeletionStore>
      state_deletion_store_;
  std::shared_ptr<PersistEventsStoreBackend> persist_events_store_;
  std::shared_ptr<StateStorageController> state_controller_;
  std::unique_ptr<EventPersistQueue> event_persist_queue_;
};

// ============================================================================
// PurgeEventsStorageController (перевод synapse/storage/controllers/purge_events.py)
// ============================================================================

class PurgeEventsStorageController {
 public:
  PurgeEventsStorageController(ControllerRuntime runtime, Databases stores);
  ~PurgeEventsStorageController();

  PurgeEventsStorageController(const PurgeEventsStorageController&) = delete;
  PurgeEventsStorageController& operator=(const PurgeEventsStorageController&) =
      delete;

  // Полностью удаляет все записи комнаты из основной БД и БД состояния.
  void purge_room(const std::string& room_id);

  // Удаляет историю комнаты до топологического токена и помечает
  // неиспользуемые state groups на отложенное удаление.
  void purge_history(const std::string& room_id,
                     const std::string& token,
                     bool delete_local_events);

  // Определяет подмножество state_groups (и их смежных графовых узлов), на которое
  // не ссылаются события и которое не требуется оставшимся группам.
  [[nodiscard]] std::set<std::int64_t> _find_unreferenced_groups(
      const std::set<std::int64_t>& state_groups);

  // Фоновый цикл фактического удаления созревших state_groups_pending_deletion.
  void _delete_state_groups_loop();

  // Пытается удалить пакет групп комнаты; возвращает true при наличии прогресса.
  [[nodiscard]] bool _delete_state_groups(
      const std::string& room_id,
      const std::map<std::int64_t, std::int64_t>& groups_to_sequences);

  // Обработчик фонового обновления mark_unreferenced_state_groups_for_deletion_bg_update.
  [[nodiscard]] std::int64_t _background_delete_unreferenced_state_groups(
      const pcp::Json& progress, std::int64_t batch_size);

  [[nodiscard]] std::pair<std::int64_t, bool>
  _delete_unreferenced_state_groups_batch(std::int64_t last_checked_state_group,
                                          std::int64_t batch_size);

  [[nodiscard]] std::tuple<std::set<std::int64_t>, std::int64_t, bool>
  _find_unreferenced_groups_for_background_deletion(
      std::int64_t last_checked_state_group, std::int64_t batch_size);

 private:
  struct LifetimeSlot {
    std::mutex mutex;
    bool alive = true;
  };

  ControllerRuntime runtime_;
  Databases stores_;
  std::shared_ptr<LifetimeSlot> lifetime_slot_;
  std::shared_ptr<pcp::util::LoopingCall> delete_state_loop_call_;
};

// ============================================================================
// StatsStorageController / StatsController (synapse/storage/controllers/stats.py)
// ============================================================================

// Разбирает текстовый литерал PostgreSQL TEXT[] (например, `{!a:x,"!b,c:y"}`).
[[nodiscard]] std::vector<std::string> parse_pg_text_array(
    std::string_view pg_array);

// Разбирает текстовый литерал PostgreSQL NUMERIC[] (например, `{0.25,0.01}`).
[[nodiscard]] std::vector<double> parse_pg_numeric_array(
    std::string_view pg_array);

class StatsStorageController {
 public:
  StatsStorageController(ControllerRuntime runtime, Databases stores);
  ~StatsStorageController() = default;

  // Возвращает оценку топ-10 крупнейших комнат и объёма занимаемого ими места
  // в байтах по статистике PostgreSQL (`pg_total_relation_size` и `pg_stats`).
  // Выбрасывает SynapseError(400), если main или state БД работает не на PostgreSQL.
  [[nodiscard]] std::vector<std::pair<std::string, std::int64_t>>
  get_room_db_size_estimate();

 private:
  ControllerRuntime runtime_;
  Databases stores_;
};

// Псевдоним в стиле upstream Synapse (`StatsController`).
using StatsController = StatsStorageController;

// ============================================================================
// StorageControllers (перевод synapse/storage/controllers/__init__.py)
// ============================================================================

class StorageControllers {
 public:
  StorageControllers(ControllerRuntime runtime, Databases stores);
  ~StorageControllers() = default;

  // Дожидается завершения фоновых задач контроллеров перед закрытием БД.
  void shutdown();

  std::shared_ptr<MainStoreBackend> main;
  std::shared_ptr<PurgeEventsStorageController> purge_events;
  std::shared_ptr<StateStorageController> state;
  std::shared_ptr<StatsStorageController> stats;
  std::shared_ptr<EventsPersistenceStorageController> persistence;
};

}  // namespace pcp::storage::controllers
