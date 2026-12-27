#pragma once

// Хранилище членства пользователей в комнатах, сводок участников (heroes),
// общих комнат, забытых комнат, хостов в комнатах и снимков Sliding Sync.
// Перевод synapse/storage/databases/main/roommember.py (а также
// _filter_results_by_stream из stream.py и get_joined_hosts из
// controllers/state.py) Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/events/event.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/state/state_handler.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/types/state.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/caches/lrucache.hpp"
#include "pcp/util/caches/specialized_caches.hpp"
#include "pcp/util/clock.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

namespace pcp::storage::main {

// ============================================================================
// Константы фоновых обновлений и метрика известных серверов федерации
// ============================================================================

inline constexpr std::string_view MEMBERSHIP_PROFILE_UPDATE_NAME =
    "room_membership_profile_update";
inline constexpr std::string_view CURRENT_STATE_MEMBERSHIP_UPDATE_NAME =
    "current_state_events_membership";
inline constexpr int64_t POPULATE_PARTICIPANT_BG_UPDATE_BATCH_SIZE = 1000;

// Глобальная метрика Prometheus `synapse_federation_known_servers` (без SIOF).
[[nodiscard]] pcp::metrics::LaterGauge& federation_known_servers_gauge();

// ============================================================================
// Вспомогательные структуры данных и свободные функции (roommember.py)
// ============================================================================

// Результат get_membership_from_event_ids: (user_id, membership).
struct EventIdMembership {
  std::string user_id;
  std::string membership;

  [[nodiscard]] bool operator==(const EventIdMembership&) const = default;
};

// Кэшированные данные для расчёта дельт списка хостов в комнате (_JoinedHostsCache).
struct JoinedHostsCache {
  // Отображение домена сервера -> множество присоединённых пользователей этого сервера.
  std::map<std::string, std::set<std::string>> hosts_to_joined_users;

  // Идентификатор state_group, для которого вычислено hosts_to_joined_users.
  // std::nullopt выступает в роли уникального сентинела (не совпадает ни с чем).
  std::optional<int64_t> state_group;

  [[nodiscard]] std::size_t size() const noexcept {
    std::size_t total = 0;
    for (const auto& [_, users] : hosts_to_joined_users) {
      total += users.size();
    }
    return total;
  }
};

// Определяет список «героев» (heroes) комнаты с точки зрения пользователя `me`
// согласно спецификации Matrix (/sync room summary).
[[nodiscard]] std::vector<std::string> extract_heroes_from_room_summary(
    const std::map<std::string, MemberSummary>& details,
    std::string_view me);

// ============================================================================
// RoomMemberWorkerStore (перевод RoomMemberWorkerStore из roommember.py)
// ============================================================================

class RoomMemberWorkerStore : virtual public pcp::storage::SQLBaseStore {
 public:
  // Опциональный хук чтения событий из локального кэша событий (аналог
  // EventsWorkerStore._get_events_from_local_cache).
  using LocalEventCacheLookup =
      std::function<std::unordered_map<std::string, pcp::events::EventPtr>(
          const std::vector<std::string>& event_ids)>;

  RoomMemberWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      std::string homeserver_instance_id = "");

  RoomMemberWorkerStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      std::string homeserver_instance_id = "");

  RoomMemberWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      std::string homeserver_instance_id = "");

  ~RoomMemberWorkerStore() override;

  RoomMemberWorkerStore(const RoomMemberWorkerStore&) = delete;
  RoomMemberWorkerStore& operator=(const RoomMemberWorkerStore&) = delete;

  // Подключает опциональный локальный кэш событий для ускорения get_joined_user_ids_from_state.
  void set_local_event_cache_lookup(LocalEventCacheLookup lookup);

  // Подсчитывает количество известных серверов федерации для метрики LaterGauge.
  int64_t count_known_servers();

  // --- Участники комнаты и их профили ---

  [[nodiscard]] std::vector<std::string> get_users_in_room(
      const std::string& room_id);

  [[nodiscard]] std::vector<std::string> get_users_in_room_txn(
      LoggingTransaction& txn, const std::string& room_id);

  [[nodiscard]] std::vector<std::string> get_invited_users_in_room(
      const std::string& room_id);

  [[nodiscard]] std::map<std::string, ProfileInfo>
  get_subset_users_in_room_with_profiles(
      const std::string& room_id, const std::vector<std::string>& user_ids);

  [[nodiscard]] std::map<std::string, ProfileInfo>
  get_users_in_room_with_profiles(const std::string& room_id);

  // --- Сводка и счётчики участников комнаты ---

  [[nodiscard]] std::map<std::string, MemberSummary> get_room_summary(
      const std::string& room_id);

  [[nodiscard]] std::map<std::string, int64_t> get_member_counts(
      const std::string& room_id);

  [[nodiscard]] std::map<std::string, int64_t> get_member_counts_txn(
      LoggingTransaction& txn, const std::string& room_id);

  [[nodiscard]] int64_t get_number_joined_users_in_room(
      const std::string& room_id);

  // --- Комнаты локальных пользователей ---

  [[nodiscard]] std::vector<RoomsForUser> get_invited_rooms_for_local_user(
      const std::string& user_id);

  [[nodiscard]] std::vector<RoomsForUser> get_knocked_at_rooms_for_local_user(
      const std::string& user_id);

  // Псевдоним для get_knocked_at_rooms_for_local_user.
  [[nodiscard]] std::vector<RoomsForUser> get_knocked_rooms_for_local_user(
      const std::string& user_id) {
    return get_knocked_at_rooms_for_local_user(user_id);
  }

  [[nodiscard]] std::optional<RoomsForUser> get_invite_for_local_user_in_room(
      const std::string& user_id, const std::string& room_id);

  [[nodiscard]] std::vector<RoomsForUser>
  get_rooms_for_local_user_where_membership_is(
      const std::string& user_id,
      const std::vector<std::string>& membership_list,
      const std::vector<std::string>& excluded_rooms = {},
      std::function<void()> on_invalidate = nullptr);

  [[nodiscard]] std::vector<std::string> get_local_users_in_room(
      const std::string& room_id);

  [[nodiscard]] std::vector<std::pair<std::string, std::string>>
  get_local_users_related_to_room(const std::string& room_id);

  [[nodiscard]] bool check_local_user_in_room(const std::string& user_id,
                                              const std::string& room_id);

  [[nodiscard]] bool is_server_notice_room(const std::string& room_id);

  [[nodiscard]] std::pair<std::optional<std::string>, std::optional<std::string>>
  get_local_current_membership_for_user_in_room(const std::string& user_id,
                                                const std::string& room_id);

  // --- Общие комнаты и пересечения пользователей ---

  [[nodiscard]] std::set<std::string> get_users_server_still_shares_room_with(
      const std::vector<std::string>& user_ids);

  [[nodiscard]] std::set<std::string>
  get_users_server_still_shares_room_with_txn(
      LoggingTransaction& txn, const std::vector<std::string>& user_ids);

  [[nodiscard]] std::set<std::string> get_rooms_user_currently_banned_from(
      const std::string& user_id);

  [[nodiscard]] std::map<std::string, std::string> get_memberships_for_user(
      const std::string& user_id);

  [[nodiscard]] std::set<std::string> get_rooms_for_user(
      const std::string& user_id,
      std::function<void()> on_invalidate = nullptr);

  [[nodiscard]] std::map<std::string, std::set<std::string>>
  get_rooms_for_users(const std::vector<std::string>& user_ids);

  // Возвращает присоединённые комнаты пользователя вместе с позицией stream_ordering
  // соответствующего события членства.
  [[nodiscard]] std::vector<GetRoomsForUserWithStreamOrdering>
  get_rooms_for_user_with_stream_ordering(const std::string& user_id);

  [[nodiscard]] std::map<std::string, bool> do_users_share_a_room_txn(
      LoggingTransaction& txn,
      const std::string& user_id,
      const std::vector<std::string>& other_user_ids,
      const std::optional<std::string>& exclude_room_id = std::nullopt);

  [[nodiscard]] std::set<std::string> do_users_share_a_room(
      const std::string& user_id,
      const std::vector<std::string>& other_user_ids,
      const std::optional<std::string>& exclude_room_id = std::nullopt);

  [[nodiscard]] std::set<std::string> do_users_share_a_room_joined_or_invited(
      const std::string& user_id,
      const std::vector<std::string>& other_user_ids);

  [[nodiscard]] std::set<std::string> get_users_who_share_room_with_user(
      const std::string& user_id,
      const std::set<std::string>& excluded_rooms = {});

  [[nodiscard]] std::set<std::string> get_local_users_who_share_room_with_user(
      const std::string& user_id,
      const std::optional<std::set<std::string>>& limit_to_rooms = std::nullopt);

  [[nodiscard]] std::set<std::string> get_mutual_rooms_between_users(
      const std::set<std::string>& user_ids);

  // --- Извлечение участников и хостов из состояния / контекста ---

  [[nodiscard]] std::set<std::string> get_joined_user_ids_from_state(
      const std::string& room_id, const pcp::types::StateMap<std::string>& state);

  [[nodiscard]] std::set<std::string> get_joined_users_from_context(
      const std::string& room_id, const pcp::state::EventContext& context);

  [[nodiscard]] bool is_host_joined(const std::string& room_id,
                                    const std::string& host);

  [[nodiscard]] bool is_host_invited(const std::string& room_id,
                                     const std::string& host);

  [[nodiscard]] std::set<std::string> get_current_hosts_in_room(
      const std::string& room_id);

  [[nodiscard]] std::vector<std::string> get_current_hosts_in_room_ordered(
      const std::string& room_id);

  // Возвращает множество хостов, чьи пользователи сейчас в комнате (по текущему состоянию).
  [[nodiscard]] std::set<std::string> get_joined_hosts(
      const std::string& room_id);

  // Перегрузка для произвольного StateCacheEntry (перевод StateStorageController.get_joined_hosts).
  [[nodiscard]] std::set<std::string> get_joined_hosts(
      const std::string& room_id,
      const pcp::state::StateCacheEntry& state_entry,
      pcp::state::StateStorageController& state_storage);

  // Возвращает отображение room_id -> множество присоединённых хостов для набора комнат.
  [[nodiscard]] std::map<std::string, std::set<std::string>>
  get_joined_hosts_for_rooms(const std::vector<std::string>& room_ids);

  [[nodiscard]] std::unordered_map<std::string, std::optional<std::string>>
  get_approximate_current_memberships_in_room(const std::string& room_id);

  [[nodiscard]] std::shared_ptr<JoinedHostsCache> get_joined_hosts_cache(
      const std::string& room_id);

  // --- Забывание комнат и история членства ---

  [[nodiscard]] bool did_forget(const std::string& user_id,
                                const std::string& room_id);

  [[nodiscard]] std::set<std::string> get_forgotten_rooms_for_user(
      const std::string& user_id);

  [[nodiscard]] bool is_locally_forgotten_room(const std::string& room_id);

  [[nodiscard]] std::set<std::string> get_rooms_user_has_been_in(
      const std::string& user_id);

  [[nodiscard]] std::set<std::string> get_membership_event_ids_for_user(
      const std::string& user_id, const std::string& room_id);

  [[nodiscard]] std::map<std::string, std::optional<EventIdMembership>>
  get_membership_from_event_ids(
      const std::vector<std::string>& member_event_ids);

  [[nodiscard]] bool is_local_host_in_room_ignoring_users(
      const std::string& room_id, const std::vector<std::string>& ignore_users);

  void forget(const std::string& user_id, const std::string& room_id);

  [[nodiscard]] int64_t get_room_forgetter_stream_pos();
  void update_room_forgetter_stream_pos(int64_t stream_id);

  // --- Снимки членства Sliding Sync ---

  [[nodiscard]] std::map<std::string, RoomsForUserSlidingSync>
  get_sliding_sync_rooms_for_user_from_membership_snapshots(
      const std::string& user_id);

  [[nodiscard]] std::map<std::string, RoomsForUserSlidingSync>
  get_sliding_sync_self_leave_rooms_after_to_token(
      const std::string& user_id, const pcp::types::StreamToken& to_token);

  [[nodiscard]] std::optional<RoomsForUserSlidingSync>
  get_sliding_sync_room_for_user(const std::string& user_id,
                                 const std::string& room_id);

  [[nodiscard]] std::map<std::string, RoomsForUserSlidingSync>
  get_sliding_sync_room_for_user_batch(
      const std::string& user_id, const std::vector<std::string>& room_ids);

  // --- Дата входа, участие (participation) и баны ---

  [[nodiscard]] std::set<std::string> get_rooms_for_user_by_date(
      const std::string& user_id, int64_t from_ts);

  void set_room_participation(const std::string& user_id,
                              const std::string& room_id);

  [[nodiscard]] bool get_room_participation(const std::string& user_id,
                                            const std::string& room_id);

  [[nodiscard]] std::vector<std::string> get_ban_event_ids_in_room(
      const std::string& room_id);

  // --- Утилиты инвалидации кэша ---

  void invalidate_cache_and_stream(LoggingTransaction& txn,
                                   const std::string& cache_name,
                                   const std::optional<CacheKey>& keys);

 protected:
  void init_room_member_worker_store(std::string homeserver_instance_id);
  void init_room_member_caches();
  void register_or_chain_cache(const std::string& cache_name,
                               CacheInvalidator invalidator);

  [[nodiscard]] bool is_mine_id(std::string_view user_id) const noexcept;

  [[nodiscard]] std::vector<RoomsForUser>
  get_rooms_for_local_user_where_membership_is_inner(
      const std::string& user_id,
      const std::set<std::string>& membership_set,
      std::function<void()> on_invalidate);

  [[nodiscard]] std::vector<RoomsForUser>
  get_rooms_for_local_user_where_membership_is_txn(
      LoggingTransaction& txn,
      const std::string& user_id,
      const std::vector<std::string>& membership_list) const;

  [[nodiscard]] std::map<std::string, std::set<std::string>>
  get_rooms_for_users_batch(const std::vector<std::string>& user_ids);

  [[nodiscard]] std::map<std::string, bool> do_users_share_a_room_cached(
      const std::string& user_id,
      const std::vector<std::string>& other_user_ids,
      const std::optional<std::string>& exclude_room_id);

  [[nodiscard]] std::map<std::string, bool>
  do_users_share_a_room_joined_or_invited_cached(
      const std::string& user_id,
      const std::vector<std::string>& other_user_ids);

  [[nodiscard]] std::map<std::string, std::optional<std::string>>
  get_user_ids_from_membership_event_ids(
      const std::vector<std::string>& event_ids);

  [[nodiscard]] bool check_host_room_membership(const std::string& room_id,
                                                const std::string& host,
                                                std::string_view membership);

  [[nodiscard]] std::shared_ptr<std::mutex> get_joined_host_room_mutex(
      const std::string& room_id);

  std::optional<std::string> server_notices_mxid_;
  std::shared_ptr<std::atomic<bool>> alive_ =
      std::make_shared<std::atomic<bool>>(true);
  std::atomic<int64_t> known_servers_count_{1};
  std::string gauge_instance_id_;
  std::shared_ptr<pcp::util::LoopingCall> known_servers_loop_;
  std::shared_ptr<pcp::util::DelayedCall> known_servers_initial_call_;

  mutable std::mutex local_event_cache_mutex_;
  LocalEventCacheLookup local_event_cache_lookup_;

  mutable std::mutex joined_host_locks_mutex_;
  std::unordered_map<std::string, std::shared_ptr<std::mutex>>
      joined_host_room_locks_;

  // Локальные кэши RoomMemberWorkerStore (порядок объявления важен: взаимно
  // зависимые кэши создаются безопасно с проверкой alive_ в колбэках).
  std::unique_ptr<
      pcp::util::caches::LruCache<std::string, std::vector<std::string>>>
      get_users_in_room_cache_;
  std::unique_ptr<pcp::util::caches::LruCache<
      std::pair<std::string, std::string>,
      std::optional<ProfileInfo>>>
      get_user_in_room_with_profile_cache_;
  std::unique_ptr<pcp::util::caches::LruCache<
      std::string,
      std::map<std::string, ProfileInfo>>>
      get_users_in_room_with_profiles_cache_;
  std::unique_ptr<pcp::util::caches::LruCache<
      std::string,
      std::map<std::string, MemberSummary>>>
      get_room_summary_cache_;
  std::unique_ptr<
      pcp::util::caches::LruCache<std::string, std::map<std::string, int64_t>>>
      get_member_counts_cache_;
  std::unique_ptr<pcp::util::caches::LruCache<std::string, int64_t>>
      get_number_joined_users_in_room_cache_;
  std::unique_ptr<
      pcp::util::caches::LruCache<std::string, std::vector<RoomsForUser>>>
      get_invited_rooms_for_local_user_cache_;
  std::unique_ptr<
      pcp::util::caches::TreeLruCache<std::vector<RoomsForUser>, std::string>>
      rooms_for_local_user_where_membership_is_cache_;
  std::unique_ptr<
      pcp::util::caches::LruCache<std::string, std::vector<std::string>>>
      get_local_users_in_room_cache_;
  std::unique_ptr<
      pcp::util::caches::LruCache<std::vector<std::string>, std::set<std::string>>>
      get_mutual_rooms_between_users_cache_;
  std::unique_ptr<
      pcp::util::caches::LruCache<std::string, std::set<std::string>>>
      get_rooms_for_user_cache_;
  std::unique_ptr<pcp::util::caches::LruCache<
      std::tuple<std::string, std::string, std::optional<std::string>>,
      bool>>
      does_pair_of_users_share_a_room_cache_;
  std::unique_ptr<
      pcp::util::caches::LruCache<std::pair<std::string, std::string>, bool>>
      does_pair_of_users_share_a_room_joined_or_invited_cache_;
  std::unique_ptr<
      pcp::util::caches::LruCache<std::string, std::optional<std::string>>>
      get_joined_profile_from_event_id_cache_;
  std::unique_ptr<
      pcp::util::caches::LruCache<std::pair<std::string, std::string>, bool>>
      is_host_joined_cache_;
  std::unique_ptr<
      pcp::util::caches::LruCache<std::pair<std::string, std::string>, bool>>
      is_host_invited_cache_;
  std::unique_ptr<
      pcp::util::caches::LruCache<std::string, std::set<std::string>>>
      get_current_hosts_in_room_cache_;
  std::unique_ptr<
      pcp::util::caches::LruCache<std::string, std::vector<std::string>>>
      get_current_hosts_in_room_ordered_cache_;
  std::unique_ptr<pcp::util::caches::LruCache<std::string,
                                              std::shared_ptr<JoinedHostsCache>>>
      joined_hosts_cache_;
  std::unique_ptr<pcp::util::caches::LruCache<
      std::pair<std::string, int64_t>,
      std::set<std::string>>>
      joined_hosts_by_state_group_cache_;
  std::unique_ptr<
      pcp::util::caches::LruCache<std::pair<std::string, std::string>, bool>>
      did_forget_cache_;
  std::unique_ptr<
      pcp::util::caches::LruCache<std::string, std::set<std::string>>>
      get_forgotten_rooms_for_user_cache_;
  std::unique_ptr<pcp::util::caches::LruCache<
      std::string,
      std::optional<EventIdMembership>>>
      get_membership_from_event_id_cache_;
  std::unique_ptr<pcp::util::caches::LruCache<
      std::string,
      std::map<std::string, RoomsForUserSlidingSync>>>
      sliding_sync_rooms_cache_;
};

// ============================================================================
// RoomMemberBackgroundUpdateStore (перевод RoomMemberBackgroundUpdateStore)
// ============================================================================

class RoomMemberBackgroundUpdateStore : virtual public pcp::storage::SQLBaseStore {
 public:
  RoomMemberBackgroundUpdateStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr);

  RoomMemberBackgroundUpdateStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr);

  RoomMemberBackgroundUpdateStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr);

  ~RoomMemberBackgroundUpdateStore() override = default;

  RoomMemberBackgroundUpdateStore(const RoomMemberBackgroundUpdateStore&) = delete;
  RoomMemberBackgroundUpdateStore& operator=(
      const RoomMemberBackgroundUpdateStore&) = delete;

  void register_background_updates(BackgroundUpdater& updates);

  void set_stream_ordering_bounds(int64_t min_stream_order_on_start,
                                  int64_t stream_order_on_start) noexcept {
    min_stream_order_on_start_ = min_stream_order_on_start;
    stream_order_on_start_ = stream_order_on_start;
  }

  int64_t background_add_membership_profile(const pcp::Json& progress,
                                            int64_t batch_size);

  int64_t background_current_state_membership(const pcp::Json& progress,
                                              int64_t batch_size);

 protected:
  void report_bg_update_progress_txn(LoggingTransaction& txn,
                                     std::string_view update_name,
                                     const pcp::Json& progress);
  void finish_bg_update(std::string_view update_name);

  BackgroundUpdater* updates_ = nullptr;
  std::optional<int64_t> min_stream_order_on_start_;
  std::optional<int64_t> stream_order_on_start_;
};

// ============================================================================
// RoomMemberStore (перевод RoomMemberStore из roommember.py)
// ============================================================================

class RoomMemberStore : public RoomMemberWorkerStore,
                        public RoomMemberBackgroundUpdateStore {
 public:
  RoomMemberStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr,
      std::string homeserver_instance_id = "");

  RoomMemberStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr,
      std::string homeserver_instance_id = "");

  RoomMemberStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr,
      std::string homeserver_instance_id = "");

  ~RoomMemberStore() override = default;
};

}  // namespace pcp::storage::main
