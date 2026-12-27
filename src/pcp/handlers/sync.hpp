#pragma once

// Обработчик синхронизации Matrix Sync v2 (/sync) PCP Server:
// ленивая загрузка участников и полей профилей (LazyLoadedMembersCache /
// LazyLoadedMembersHandle), дедупликация ответов (ResponseCache), long-polling
// через Notifier, вычисление дельт состояния (state / MSC4222 state_after),
// сводок комнат (heroes), счётчиков непрочитанных уведомлений и веток,
// закреплённых событий (MSC4354), синтетических комнат объявлений и
// обновлений профилей (MSC4133).
//
// Полный перевод synapse/handlers/sync.py (4399 строк)
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/auth_blocking.hpp"
#include "pcp/api/constants.hpp"
#include "pcp/api/filtering.hpp"
#include "pcp/api/presence.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/events/event.hpp"
#include "pcp/events/utils.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/notifier.hpp"
#include "pcp/push/pushers.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/streams/events.hpp"
#include "pcp/types/state.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/caches/deferred_cache.hpp"
#include "pcp/util/caches/lrucache.hpp"
#include "pcp/util/caches/specialized_caches.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/system_utils.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <ostream>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

// Предварительные объявления без циклических зависимостей и без одновременного
// включения main/state.hpp и main/stream.hpp.
namespace pcp {
class HomeServer;
class VisibilityStorage;
}  // namespace pcp

namespace pcp::storage::main {
class DataStore;
}  // namespace pcp::storage::main

namespace pcp::storage::controllers {
class StorageControllers;
}  // namespace pcp::storage::controllers

namespace pcp::handlers {

// ============================================================================
// Константы и глобальные метрики Prometheus модуля sync (sync.py:109-139)
// ============================================================================

// Срок жизни кэша лениво загруженных участников устройства при простое (30 мин).
inline constexpr std::int64_t LAZY_LOADED_MEMBERS_CACHE_MAX_AGE =
    30LL * 60LL * 1000LL;

// Срок жизни кэша лениво загруженных полей профилей устройства (30 мин).
inline constexpr std::int64_t LAZY_LOADED_PROFILE_FIELDS_CACHE_MAX_AGE =
    30LL * 60LL * 1000LL;

// Максимальное число участников в LRU-кэше ленивой загрузки на (user, device).
inline constexpr std::size_t LAZY_LOADED_MEMBERS_CACHE_MAX_SIZE = 100;

// Максимальное число записей полей профилей в LRU-кэше на (user, device).
inline constexpr std::size_t LAZY_LOADED_PROFILE_FIELDS_CACHE_MAX_SIZE = 100;

// Длина дайджеста BLAKE2b (в байтах) для кэша полей профилей.
inline constexpr std::size_t LAZY_LOADED_PROFILE_FIELDS_CACHE_DIGEST_SIZE = 16;

// Фиксированный 16-байтовый дайджест keyed-BLAKE2b.
using ProfileFieldDigest =
    std::array<std::uint8_t, LAZY_LOADED_PROFILE_FIELDS_CACHE_DIGEST_SIZE>;

// Счётчик непустых ответов /sync (synapse_handlers_sync_nonempty_total).
[[nodiscard]] pcp::metrics::Counter& non_empty_sync_counter();

// Возвращает случайный 32-байтовый ключ процесса для keyed-BLAKE2b
// (аналог LAZY_LOADED_PROFILE_FIELDS_CACHE_DIGEST_KEY = os.urandom(32)).
[[nodiscard]] const std::array<std::uint8_t, 32>&
lazy_loaded_profile_fields_cache_digest_key();

// ============================================================================
// Внутренний мост между единицами трансляции sync.cpp и initial_sync.cpp
// (изолирует main/stream.hpp в sync.cpp от main/state.hpp и controllers.hpp
// в initial_sync.cpp, предотвращая конфликт объявлений filter_results_by_stream)
// ============================================================================

namespace detail {

// Снимок дельты текущего состояния комнаты для передачи между единицами трансляции.
struct SyncStateDeltaRow {
  std::int64_t stream_id = 0;
  std::string room_id;
  std::string event_type;
  std::string state_key;
  std::optional<std::string> event_id;
  std::optional<std::string> prev_event_id;
};

// Операции StateStorageController / StateStore / StateDeltasStore (реализованы в initial_sync.cpp).
[[nodiscard]] pcp::types::StateMap<std::string> state_get_current_state_ids(
    const std::shared_ptr<pcp::storage::controllers::StorageControllers>&
        controllers,
    const std::string& room_id,
    const pcp::types::StateFilter& state_filter,
    bool await_full_state = true);

[[nodiscard]] pcp::types::StateMap<std::string> state_get_state_ids_at(
    const std::shared_ptr<pcp::storage::controllers::StorageControllers>&
        controllers,
    const std::string& room_id,
    const pcp::types::StreamToken& stream_position,
    const pcp::types::StateFilter& state_filter,
    bool await_full_state = true);

[[nodiscard]] pcp::types::StateMap<std::string> state_get_state_ids_for_event(
    const std::shared_ptr<pcp::storage::controllers::StorageControllers>&
        controllers,
    const std::string& event_id,
    const pcp::types::StateFilter& state_filter,
    bool await_full_state = true);

[[nodiscard]] std::set<std::string> state_check_if_events_in_current_state(
    const std::shared_ptr<pcp::storage::main::DataStore>& store,
    const std::string& room_id,
    const std::vector<std::string>& event_ids);

[[nodiscard]] std::vector<SyncStateDeltaRow>
state_get_current_state_deltas_for_room_by_event_position(
    const std::shared_ptr<pcp::storage::main::DataStore>& store,
    const std::string& room_id,
    const std::optional<pcp::types::RoomStreamToken>& from_token,
    const std::optional<pcp::types::RoomStreamToken>& to_token);

[[nodiscard]] std::shared_ptr<pcp::VisibilityStorage> make_visibility_storage(
    const std::shared_ptr<pcp::storage::main::DataStore>& store,
    const std::shared_ptr<pcp::storage::controllers::StorageControllers>&
        controllers,
    const std::shared_ptr<pcp::util::Clock>& clock);

// Операции StreamWorkerStore (реализованы в sync.cpp, вызываются из initial_sync.cpp).
[[nodiscard]] std::pair<std::vector<pcp::events::EventPtr>,
                        pcp::types::RoomStreamToken>
stream_get_recent_events_for_room(
    const std::shared_ptr<pcp::storage::main::DataStore>& store,
    const std::string& room_id,
    std::int64_t limit,
    const pcp::types::RoomStreamToken& end_token);

[[nodiscard]] pcp::types::PersistedEventPosition stream_get_position_for_event(
    const std::shared_ptr<pcp::storage::main::DataStore>& store,
    const std::string& event_id);

// Хэширование составных типов токенов для ключей кэшей.
[[nodiscard]] std::size_t hash_room_stream_token(
    const pcp::types::RoomStreamToken& token) noexcept;
[[nodiscard]] std::size_t hash_multi_writer_stream_token(
    const pcp::types::MultiWriterStreamToken& token) noexcept;
[[nodiscard]] std::size_t hash_stream_token(
    const pcp::types::StreamToken& token) noexcept;

}  // namespace detail

// Хэшер для 16-байтового дайджеста BLAKE2b в LruCache.
struct ProfileFieldDigestHash {
  [[nodiscard]] std::size_t operator()(
      const ProfileFieldDigest& digest) const noexcept;
};

// ============================================================================
// LazyLoadedMembersCache и LazyLoadedMembersHandle (sync.py:141-358)
// ============================================================================

class LazyLoadedMembersCache;

// Представление кэша ленивой загрузки участников для одного строящегося ответа /sync.
// Чтения обращаются к кэшу с проверкой правила 1 (sent_at <= since);
// отправленные события членства буферизуются в staged и фиксируются при выходе
// из LazyLoadedMembersCache::building_response (правила 2 и 3).
class LazyLoadedMembersHandle {
 public:
  LazyLoadedMembersHandle(LazyLoadedMembersCache* cache,
                          std::optional<pcp::types::RoomStreamToken> since);

  // Проверяет, получал ли клиент event_id в качестве события членства user_id
  // в ответе, завершившемся не позже since.
  [[nodiscard]] bool was_sent(const std::string& user_id,
                              const std::string& event_id) const;

  // Буферизует отправку события членства event_id для user_id в этом ответе.
  // Потокобезопасно для параллельной обработки комнат через concurrently_execute.
  void mark_sent(const std::string& user_id, const std::string& event_id);

  // Возвращает снимок буферизованных записей user_id -> event_id.
  [[nodiscard]] std::unordered_map<std::string, std::string> staged_snapshot()
      const;

  [[nodiscard]] const std::optional<pcp::types::RoomStreamToken>& since()
      const noexcept {
    return since_;
  }

  void set_next_batch(pcp::types::RoomStreamToken token);
  [[nodiscard]] const std::optional<pcp::types::RoomStreamToken>& next_batch()
      const noexcept {
    return next_batch_;
  }

 private:
  friend class LazyLoadedMembersCache;

  LazyLoadedMembersCache* cache_ = nullptr;
  std::optional<pcp::types::RoomStreamToken> since_;
  mutable std::mutex staged_mutex_;
  std::unordered_map<std::string, std::string> staged_;
  std::optional<pcp::types::RoomStreamToken> next_batch_;
};

// Потокобезопасный кэш событий членства, отправленных клиенту с ленивой загрузкой
// (один экземпляр на пару (user_id, device_id)).
// Реализует все три правила работы с конкурентными ветвями /sync из sync.py:186-198.
class LazyLoadedMembersCache {
 public:
  // RAII-область построения одного ответа /sync (аналог @contextmanager building_response).
  // При нормальном выходе (без активного исключения) сбрасывает записи после since
  // и фиксирует буферизованные записи staged, если next_batch строго позже _newest.
  class BuildingResponseScope {
   public:
    BuildingResponseScope(
        LazyLoadedMembersCache* cache,
        const std::optional<pcp::types::StreamToken>& since_token);
    ~BuildingResponseScope();

    BuildingResponseScope(const BuildingResponseScope&) = delete;
    BuildingResponseScope& operator=(const BuildingResponseScope&) = delete;
    BuildingResponseScope(BuildingResponseScope&&) = delete;
    BuildingResponseScope& operator=(BuildingResponseScope&&) = delete;

    [[nodiscard]] LazyLoadedMembersHandle& handle() noexcept { return handle_; }
    [[nodiscard]] const LazyLoadedMembersHandle& handle() const noexcept {
      return handle_;
    }

    // Явная фиксация (обычно выполняется автоматически в деструкторе при отсутствии исключений).
    void commit();

   private:
    LazyLoadedMembersCache* cache_ = nullptr;
    LazyLoadedMembersHandle handle_;
    int uncaught_on_enter_ = 0;
    bool committed_ = false;
  };

  LazyLoadedMembersCache() = default;

  // Возвращает RAII-область построения ответа /sync.
  [[nodiscard]] BuildingResponseScope building_response(
      const std::optional<pcp::types::StreamToken>& since_token);

  // Проверяет, было ли событие членства event_id для user_id отправлено
  // в ответе с позицией <= since (при попадании обновляет порядок LRU).
  [[nodiscard]] bool was_sent(const std::string& user_id,
                              const std::string& event_id,
                              const pcp::types::RoomStreamToken& since);

  // Записывает факт отправки события членства event_id для user_id на позиции sent_at.
  void record(const std::string& user_id,
              const std::string& event_id,
              const pcp::types::RoomStreamToken& sent_at);

  // Внутренние операции поддержки правил 2 и 3 (открыты для модульных тестов).
  void _raise_newest(const pcp::types::RoomStreamToken& position);
  void _forget_after(const std::optional<pcp::types::RoomStreamToken>& since);

  [[nodiscard]] std::size_t size() const;
  [[nodiscard]] std::optional<pcp::types::RoomStreamToken> newest() const;

 private:
  struct Entry {
    std::string user_id;
    std::string event_id;
    pcp::types::RoomStreamToken sent_at;
  };

  using EntryList = std::list<Entry>;

  void raise_newest_locked(const pcp::types::RoomStreamToken& position);
  void forget_after_locked(
      const std::optional<pcp::types::RoomStreamToken>& since);
  void record_locked(const std::string& user_id,
                     const std::string& event_id,
                     const pcp::types::RoomStreamToken& sent_at);
  void finish_response(const LazyLoadedMembersHandle& handle);

  mutable std::mutex mutex_;
  // Голова списка — наименее недавно использованный элемент (OrderedDict LRU).
  EntryList sent_order_;
  std::unordered_map<std::string, EntryList::iterator> sent_index_;
  std::optional<pcp::types::RoomStreamToken> newest_;
};

// ============================================================================
// Ключ дедупликации ResponseCache и структуры результатов Sync v2
// (sync.py:360-560, 4252-4399)
// ============================================================================

// Ключ кэша запросов /sync в ResponseCache (аналог SyncRequestKey = tuple[Any, ...]).
struct SyncRequestKey {
  std::string user_id;
  std::int64_t timeout = 0;
  std::optional<std::string> since;
  std::string filter_id;
  bool full_state = false;
  std::optional<std::string> device_id;
  bool use_state_after = false;
  bool use_unstable_state_after_name = false;
  std::vector<std::string> extra_parts;

  [[nodiscard]] bool operator==(const SyncRequestKey&) const = default;
};

std::ostream& operator<<(std::ostream& os, const SyncRequestKey& key);

// Параметры одного запроса /sync (sync.py:363-378).
struct SyncConfig {
  pcp::types::UserID user;
  pcp::api::FilterCollection filter_collection;
  bool is_guest = false;
  std::optional<std::string> device_id;
  bool use_state_after = false;
  // Клиент включил state_after через нестабильный параметр org.matrix.msc4222.use_state_after.
  bool use_unstable_state_after_name = false;
};

// Пакет событий ленты комнаты в ответе /sync (sync.py:380-394).
struct TimelineBatch {
  pcp::types::StreamToken prev_batch;
  std::vector<pcp::events::FilteredEvent> events;
  bool limited = false;
  // Карта event_id -> вложенные агрегации (вычисляется только при limited или newly_joined).
  std::optional<pcp::events::BundledAggregationsMap> bundled_aggregations;

  [[nodiscard]] explicit operator bool() const noexcept {
    return !events.empty();
  }
  [[nodiscard]] bool empty() const noexcept { return events.empty(); }
};

// Результат синхронизации комнаты со статусом join (sync.py:401-439).
struct JoinedSyncResult {
  std::string room_id;
  TimelineBatch timeline;
  pcp::types::MutableStateMap<pcp::events::EventPtr> state;
  std::vector<pcp::Json> ephemeral;
  std::vector<pcp::Json> account_data;
  std::vector<pcp::events::FilteredEvent> sticky;
  pcp::Json unread_notifications = pcp::Json::object();
  pcp::Json unread_thread_notifications = pcp::Json::object();
  std::optional<pcp::Json> summary;
  std::int64_t unread_count = 0;
  bool is_announcement = false;

  // Комната считается непустой только при наличии событий, состояния, EDU,
  // данных аккаунта или sticky-событий (счётчики уведомлений сами по себе не считаются).
  [[nodiscard]] explicit operator bool() const noexcept {
    return static_cast<bool>(timeline) || !state.empty() || !ephemeral.empty() ||
           !account_data.empty() || !sticky.empty();
  }

  // Множество отправителей событий в timeline и MSC4354 sticky для ленивой загрузки.
  [[nodiscard]] std::set<std::string> lazy_loading_members_user_ids() const;
};

// Результат синхронизации архивной (покинутой/забаненной) комнаты (sync.py:441-453).
struct ArchivedSyncResult {
  std::string room_id;
  TimelineBatch timeline;
  pcp::types::MutableStateMap<pcp::events::EventPtr> state;
  std::vector<pcp::Json> account_data;

  [[nodiscard]] explicit operator bool() const noexcept {
    return static_cast<bool>(timeline) || !state.empty() ||
           !account_data.empty();
  }
};

// Результат синхронизации приглашения в комнату (sync.py:455-463).
struct InvitedSyncResult {
  std::string room_id;
  pcp::events::EventPtr invite;

  // Приглашённые комнаты всегда передаются клиенту.
  [[nodiscard]] explicit operator bool() const noexcept { return true; }
};

// Результат синхронизации запроса на вход (knock) в комнату (sync.py:465-473).
struct KnockedSyncResult {
  std::string room_id;
  pcp::events::EventPtr knock;

  // Комнаты со статусом knock всегда передаются клиенту.
  [[nodiscard]] explicit operator bool() const noexcept { return true; }
};

// Промежуточное описание комнаты для построения JoinedSyncResult / ArchivedSyncResult
// (sync.py:4356-4399).
struct RoomSyncResultBuilder {
  std::string room_id;
  // "joined" или "archived".
  std::string rtype;
  // std::nullopt означает «загрузить события из БД»; пустой вектор — «новых событий нет».
  std::optional<std::vector<pcp::events::EventPtr>> events;
  bool newly_joined = false;
  bool full_state = false;
  std::optional<pcp::types::StreamToken> since_token;
  pcp::types::StreamToken upto_token;
  pcp::types::StreamToken end_token;
  bool out_of_band = false;
};

// Категоризированный набор изменений комнат для прохода генерации ответа /sync
// (перевод _RoomChanges из sync.py:475-486).
struct RoomChanges {
  std::vector<RoomSyncResultBuilder> room_entries;
  std::vector<InvitedSyncResult> invited;
  std::vector<KnockedSyncResult> knocked;
  std::vector<std::string> newly_joined_rooms;
  std::vector<std::string> newly_left_rooms;
};

using _RoomChanges = RoomChanges;

// Тип карты обновлений профилей:
// user_id -> std::nullopt (пользователь покинул все общие комнаты -> JSON null)
//            или JSON-объект {field_name -> value | null}.
using ProfileUpdatesMap = std::map<std::string, std::optional<pcp::Json>>;

// Итоговый структурированный результат /sync (sync.py:488-560).
struct SyncResult {
  pcp::types::StreamToken next_batch;
  std::vector<pcp::api::UserPresenceState> presence;
  std::vector<pcp::Json> account_data;
  ProfileUpdatesMap profile_updates;
  std::vector<JoinedSyncResult> joined;
  std::vector<InvitedSyncResult> invited;
  std::vector<KnockedSyncResult> knocked;
  std::vector<ArchivedSyncResult> archived;
  std::vector<pcp::Json> to_device;
  pcp::types::DeviceListUpdates device_lists;
  std::map<std::string, std::int64_t> device_one_time_keys_count;
  std::vector<std::string> device_unused_fallback_key_types;

  // Возвращает true, если ответ содержит значимые изменения (используется Notifier).
  [[nodiscard]] explicit operator bool() const noexcept {
    return !presence.empty() || !joined.empty() || !invited.empty() ||
           !knocked.empty() || !archived.empty() || !account_data.empty() ||
           !profile_updates.empty() || !to_device.empty() ||
           static_cast<bool>(device_lists);
  }

  [[nodiscard]] static SyncResult empty(
      pcp::types::StreamToken next_batch,
      std::map<std::string, std::int64_t> device_one_time_keys_count = {},
      std::vector<std::string> device_unused_fallback_key_types = {});
};

// Изменяемый накопитель данных при поэтапной сборке SyncResult (sync.py:4252-4354).
class SyncResultBuilder {
 public:
  SyncResultBuilder(
      SyncConfig sync_config_in,
      bool full_state_in,
      std::optional<pcp::types::StreamToken> since_token_in,
      pcp::types::StreamToken now_token_in,
      std::set<std::string> joined_room_ids_in,
      std::set<std::string> synthetic_join_announcement_room_ids_in,
      std::set<std::string> excluded_room_ids_in,
      std::set<std::string> forced_newly_joined_room_ids_in,
      std::vector<pcp::events::EventPtr> membership_change_events_in);

  // Вычисляет множества пользователей, вошедших/приглашённых/постучавшихся или
  // покинувших общие комнаты за период инкрементальной синхронизации.
  [[nodiscard]] std::pair<std::set<std::string>, std::set<std::string>>
  calculate_user_changes() const;

  // Потокобезопасное добавление результатов комнат из параллельных воркеров.
  void append_joined(JoinedSyncResult result);
  void append_archived(ArchivedSyncResult result);

  SyncConfig sync_config;
  bool full_state = false;
  std::optional<pcp::types::StreamToken> since_token;
  pcp::types::StreamToken now_token;
  std::set<std::string> joined_room_ids;
  std::set<std::string> synthetic_join_announcement_room_ids;
  std::set<std::string> excluded_room_ids;
  std::set<std::string> forced_newly_joined_room_ids;
  std::vector<pcp::events::EventPtr> membership_change_events;

  LazyLoadedMembersHandle* lazy_loaded_members = nullptr;

  std::vector<pcp::api::UserPresenceState> presence;
  std::vector<pcp::Json> account_data;
  ProfileUpdatesMap profile_updates;
  std::vector<JoinedSyncResult> joined;
  std::vector<InvitedSyncResult> invited;
  std::vector<KnockedSyncResult> knocked;
  std::vector<ArchivedSyncResult> archived;
  std::vector<pcp::Json> to_device;

 private:
  std::shared_ptr<std::mutex> write_mutex_;
};

// ============================================================================
// Свободные вспомогательные функции (sync.py:4128-4250)
// ============================================================================

// Проверяет, содержит ли список push-действий set_tweak="highlight" с истинным значением.
[[nodiscard]] bool action_has_highlight(const std::vector<pcp::Json>& actions);
[[nodiscard]] bool _action_has_highlight(const std::vector<pcp::Json>& actions);

// Вычисляет карту состояния (type, state_key) -> event_id для блока state ответа /sync
// с учётом ветвлений DAG и ленивой загрузки участников.
[[nodiscard]] pcp::types::StateMap<std::string> calculate_state(
    const pcp::types::StateMap<std::string>& timeline_contains,
    const pcp::types::StateMap<std::string>& timeline_start,
    const pcp::types::StateMap<std::string>& timeline_end,
    const pcp::types::StateMap<std::string>& previous_timeline_end,
    bool lazy_load_members);

[[nodiscard]] pcp::types::StateMap<std::string> _calculate_state(
    const pcp::types::StateMap<std::string>& timeline_contains,
    const pcp::types::StateMap<std::string>& timeline_start,
    const pcp::types::StateMap<std::string>& timeline_end,
    const pcp::types::StateMap<std::string>& previous_timeline_end,
    bool lazy_load_members);

// ============================================================================
// Лёгкие интерфейсы внешних обработчиков для SyncHandler
// (нулевые циклические зависимости между соседними файлами handlers/)
// ============================================================================

// Интерфейс обработчика присутствия (PresenceHandler.get_states).
class SyncPresenceHandlerInterface {
 public:
  virtual ~SyncPresenceHandlerInterface() = default;

  [[nodiscard]] virtual std::vector<pcp::api::UserPresenceState> get_states(
      const std::vector<std::string>& user_ids) = 0;
};

// Интерфейс обработчика связей событий (RelationsHandler.get_bundled_aggregations).
class SyncRelationsHandlerInterface {
 public:
  virtual ~SyncRelationsHandlerInterface() = default;

  [[nodiscard]] virtual pcp::events::BundledAggregationsMap
  get_bundled_aggregations(
      const std::vector<pcp::events::FilteredEvent>& filtered_events,
      const std::string& user_id) = 0;
};

// Интерфейс обработчика правил push (PushRulesHandler.push_rules_for_user).
class SyncPushRulesHandlerInterface {
 public:
  virtual ~SyncPushRulesHandlerInterface() = default;

  [[nodiscard]] virtual pcp::Json push_rules_for_user(
      const pcp::types::UserID& user) = 0;
};

// Интерфейс обработчика списков устройств (DeviceHandler.generate_sync_entry_for_device_list).
class SyncDeviceHandlerInterface {
 public:
  virtual ~SyncDeviceHandlerInterface() = default;

  [[nodiscard]] virtual pcp::types::DeviceListUpdates
  generate_sync_entry_for_device_list(
      const std::string& user_id,
      const pcp::types::StreamToken& since_token,
      const pcp::types::StreamToken& now_token,
      const std::set<std::string>& joined_room_ids,
      const std::set<std::string>& newly_joined_rooms,
      const std::set<std::string>& newly_joined_or_invited_or_knocked_users,
      const std::set<std::string>& newly_left_rooms,
      const std::set<std::string>& newly_left_users) = 0;
};

// Контейнер внедряемых зависимостей SyncHandler.
// Все внешние обработчики опциональны: при их отсутствии SyncHandler использует
// полноценную встроенную реализацию поверх DataStore и StorageControllers.
struct SyncHandlerDeps {
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers;
  std::shared_ptr<pcp::Notifier> notifier;
  std::shared_ptr<pcp::streams::EventSources> event_sources;
  std::shared_ptr<pcp::util::Clock> clock;
  const pcp::config::HomeServerConfig* config = nullptr;
  std::string server_name;
  std::function<bool(std::string_view)> is_mine_id;

  std::shared_ptr<pcp::api::AuthBlocking> auth_blocking;
  std::shared_ptr<SyncPresenceHandlerInterface> presence_handler;
  std::shared_ptr<SyncRelationsHandlerInterface> relations_handler;
  std::shared_ptr<SyncPushRulesHandlerInterface> push_rules_handler;
  std::shared_ptr<SyncDeviceHandlerInterface> device_handler;
  std::shared_ptr<pcp::VisibilityStorage> visibility_storage;

  // Необязательная прямая ссылка на HomeServer (только forward-declaration).
  pcp::HomeServer* hs = nullptr;
};

// ============================================================================
// SyncHandler — главный обработчик Matrix Sync v2 (sync.py:562-4126)
// ============================================================================

class SyncHandler {
 public:
  using ProfileFieldsLruCache =
      pcp::util::caches::LruCache<ProfileFieldDigest,
                                  ProfileFieldDigest,
                                  ProfileFieldDigestHash>;
  using UserDeviceCacheKey = std::pair<std::string, std::optional<std::string>>;

  explicit SyncHandler(SyncHandlerDeps deps);
  ~SyncHandler() = default;

  SyncHandler(const SyncHandler&) = delete;
  SyncHandler& operator=(const SyncHandler&) = delete;

  // --- Основной публичный API /sync ---

  // Возвращает данные синхронизации немедленно или ожидает новые события через
  // Notifier до timeout мс с дедупликацией в ResponseCache и проверкой auth_blocking.
  [[nodiscard]] SyncResult wait_for_sync_for_user(
      const pcp::types::Requester& requester,
      const SyncConfig& sync_config,
      const SyncRequestKey& request_key,
      const std::optional<pcp::types::StreamToken>& since_token = std::nullopt,
      std::int64_t timeout = 0,
      bool full_state = false,
      pcp::util::CancellationToken cancel_token = {});

  // Внутренняя реализация ожидания /sync, исполняемая внутри ResponseCache::wrap.
  [[nodiscard]] SyncResult _wait_for_sync_for_user(
      const SyncConfig& sync_config,
      const std::optional<pcp::types::StreamToken>& since_token,
      std::int64_t timeout,
      bool full_state,
      pcp::util::caches::ResponseCacheContext<SyncRequestKey>& cache_context,
      const pcp::util::CancellationToken& cancel_token = {});

  // Формирует SyncResult на текущий момент с OpenTracing-спаном и тегом SYNC_RESULT.
  [[nodiscard]] SyncResult current_sync_for_user(
      const SyncConfig& sync_config,
      const std::optional<pcp::types::StreamToken>& since_token = std::nullopt,
      bool full_state = false);

  // Формирует SyncResult с управлением областью LazyLoadedMembersCache::building_response.
  [[nodiscard]] SyncResult generate_sync_result(
      const SyncConfig& sync_config,
      const std::optional<pcp::types::StreamToken>& since_token = std::nullopt,
      bool full_state = false);

  [[nodiscard]] SyncResult _generate_sync_result(
      const SyncConfig& sync_config,
      const std::optional<pcp::types::StreamToken>& since_token,
      bool full_state,
      LazyLoadedMembersHandle* lazy_loaded_members);

  // Собирает начальный контекст SyncResultBuilder (список комнат, дельты членства,
  // partial-state исключения и синтетические комнаты объявлений).
  [[nodiscard]] SyncResultBuilder get_sync_result_builder(
      const SyncConfig& sync_config,
      const std::optional<pcp::types::StreamToken>& since_token = std::nullopt,
      bool full_state = false);

  // --- Эфемерные и закреплённые события ---

  // Собирает typing-уведомления и квитанции прочтения по комнатам пользователя.
  [[nodiscard]] std::pair<pcp::types::StreamToken,
                          std::map<std::string, std::vector<pcp::Json>>>
  ephemeral_by_room(
      const SyncResultBuilder& sync_result_builder,
      pcp::types::StreamToken now_token,
      const std::optional<pcp::types::StreamToken>& since_token = std::nullopt);

  // Псевдоним в стиле _generate_sync_entry_for_* для эфемерных событий.
  [[nodiscard]] std::pair<pcp::types::StreamToken,
                          std::map<std::string, std::vector<pcp::Json>>>
  _generate_sync_entry_for_ephemeral(
      const SyncResultBuilder& sync_result_builder,
      pcp::types::StreamToken now_token,
      const std::optional<pcp::types::StreamToken>& since_token = std::nullopt) {
    return ephemeral_by_room(sync_result_builder, std::move(now_token),
                             since_token);
  }

  // Загружает MSC4354 sticky-события по присоединённым комнатам за окно синхронизации.
  [[nodiscard]] std::pair<pcp::types::StreamToken,
                          std::map<std::string, std::vector<std::string>>>
  sticky_events_by_room(
      const SyncResultBuilder& sync_result_builder,
      pcp::types::StreamToken now_token,
      const std::optional<pcp::types::StreamToken>& since_token = std::nullopt);

  // Загружает все актуальные MSC4354 sticky-события для вновь присоединённых комнат.
  [[nodiscard]] std::map<std::string, std::vector<std::string>>
  sticky_events_for_newly_joined_rooms(
      const pcp::types::StreamToken& now_token,
      const std::vector<std::string>& newly_joined_rooms);

  // --- Лента событий, состояние, сводки и счётчики уведомлений ---

  // Строит отфильтрованный пакет ленты комнаты с пагинацией назад и bundled aggregations.
  [[nodiscard]] TimelineBatch _load_filtered_recents(
      const std::string& room_id,
      const SyncResultBuilder& sync_result_builder,
      const SyncConfig& sync_config,
      pcp::types::StreamToken upto_token,
      const std::optional<pcp::types::StreamToken>& since_token = std::nullopt,
      std::optional<std::vector<pcp::events::EventPtr>> potential_recents =
          std::nullopt,
      bool newly_joined_room = false);

  // Вычисляет блок summary (счётчики участников + m.heroes) и при ленивой загрузке
  // догружает недостающие события членства героев в state.
  [[nodiscard]] std::optional<pcp::Json> compute_summary(
      const std::string& room_id,
      const SyncConfig& sync_config,
      const TimelineBatch& batch,
      pcp::types::MutableStateMap<pcp::events::EventPtr>& state,
      const pcp::types::StreamToken& now_token,
      LazyLoadedMembersHandle* lazy_loaded_members);

  // Возвращает (или создаёт) кэш лениво загруженных участников для (user_id, device_id).
  [[nodiscard]] std::shared_ptr<LazyLoadedMembersCache>
  get_lazy_loaded_members_cache(const UserDeviceCacheKey& cache_key);

  // Возвращает (или создаёт) LRU-кэш хешей полей профилей для (user_id, device_id).
  [[nodiscard]] std::shared_ptr<ProfileFieldsLruCache>
  get_lazy_loaded_profile_fields_cache(const UserDeviceCacheKey& cache_key);

  // Вычисляет дельту состояния комнаты (state или MSC4222 state_after) с поддержкой
  // ленивой загрузки участников, частичного состояния и дедупликации.
  [[nodiscard]] pcp::types::MutableStateMap<pcp::events::EventPtr>
  compute_state_delta(
      const std::string& room_id,
      const TimelineBatch& batch,
      const std::vector<pcp::events::FilteredEvent>& sticky_events,
      const SyncConfig& sync_config,
      const std::optional<pcp::types::StreamToken>& since_token,
      const pcp::types::StreamToken& end_token,
      bool full_state,
      bool joined,
      LazyLoadedMembersHandle* lazy_loaded_members);

  // Псевдоним с ведущим подчёркиванием.
  [[nodiscard]] pcp::types::MutableStateMap<pcp::events::EventPtr>
  _compute_state_delta(
      const std::string& room_id,
      const TimelineBatch& batch,
      const std::vector<pcp::events::FilteredEvent>& sticky_events,
      const SyncConfig& sync_config,
      const std::optional<pcp::types::StreamToken>& since_token,
      const pcp::types::StreamToken& end_token,
      bool full_state,
      bool joined,
      LazyLoadedMembersHandle* lazy_loaded_members) {
    return compute_state_delta(room_id, batch, sticky_events, sync_config,
                               since_token, end_token, full_state, joined,
                               lazy_loaded_members);
  }

  [[nodiscard]] pcp::types::StateMap<std::string>
  _compute_state_delta_for_full_sync(
      const std::string& room_id,
      const SyncConfig& sync_config,
      const TimelineBatch& batch,
      const pcp::types::StreamToken& end_token,
      const std::optional<std::set<std::string>>& members_to_fetch,
      const pcp::types::StateMap<std::string>& timeline_state,
      bool joined);

  [[nodiscard]] std::pair<pcp::types::StateMap<std::string>,
                          std::set<pcp::types::StateKey>>
  _compute_state_delta_for_incremental_sync(
      const std::string& room_id,
      const SyncConfig& sync_config,
      const TimelineBatch& batch,
      const pcp::types::StreamToken& since_token,
      const pcp::types::StreamToken& end_token,
      const std::optional<std::set<std::string>>& members_to_fetch,
      const pcp::types::StateMap<std::string>& timeline_state,
      bool joined);

  [[nodiscard]] pcp::types::StateMap<std::string>
  _find_missing_partial_state_memberships(
      const std::string& room_id,
      const std::set<std::string>& members_to_fetch,
      const std::unordered_map<std::string, pcp::events::EventPtr>&
          events_with_membership_auth,
      const pcp::types::StateMap<std::string>& found_state_ids);

  // Возвращает сырые счётчики непрочитанных уведомлений и веток комнаты из БД.
  [[nodiscard]] pcp::push::RoomNotifCounts unread_notifs_for_room_id(
      const std::string& room_id, const SyncConfig& sync_config);

  // Заполняет unread_notifications, unread_thread_notifications и unread_count
  // в JoinedSyncResult с учётом флага unread_thread_notifications и типа комнаты.
  void _compute_unread_counts(JoinedSyncResult& room_sync,
                              const SyncConfig& sync_config);

  // --- Секции ответа /sync ---

  void _generate_sync_entry_for_to_device(
      SyncResultBuilder& sync_result_builder);

  void _generate_sync_entry_for_account_data(
      SyncResultBuilder& sync_result_builder);

  void _generate_initial_sync_entry_for_profile_updates(
      const std::string& user_id,
      SyncResultBuilder& sync_result_builder,
      const std::unordered_set<std::string>& profile_fields,
      const std::optional<std::set<std::string>>& include_users);

  void _generate_sync_entry_for_profile_updates(
      SyncResultBuilder& sync_result_builder);

  void _generate_sync_entry_for_presence(
      SyncResultBuilder& sync_result_builder,
      const std::set<std::string>& newly_joined_rooms,
      const std::set<std::string>& newly_joined_or_invited_users);

  [[nodiscard]] pcp::types::DeviceListUpdates
  _generate_sync_entry_for_device_lists(
      const std::string& user_id,
      const pcp::types::StreamToken& since_token,
      const pcp::types::StreamToken& now_token,
      const std::set<std::string>& joined_room_ids,
      const std::set<std::string>& newly_joined_rooms,
      const std::set<std::string>& newly_joined_or_invited_or_knocked_users,
      const std::set<std::string>& newly_left_rooms,
      const std::set<std::string>& newly_left_users);

  [[nodiscard]] std::pair<std::set<std::string>, std::set<std::string>>
  _generate_sync_entry_for_rooms(SyncResultBuilder& sync_result_builder);

  [[nodiscard]] bool _may_have_rooms_changed(
      const SyncResultBuilder& sync_result_builder) const;

  [[nodiscard]] RoomChanges _get_room_changes_for_incremental_sync(
      const SyncResultBuilder& sync_result_builder,
      const std::unordered_set<std::string>& ignored_users,
      const std::set<std::string>& account_data_room_ids,
      const std::set<std::string>& ephemeral_room_ids);

  [[nodiscard]] std::vector<RoomSyncResultBuilder>
  _get_announcement_room_entries(
      const SyncResultBuilder& sync_result_builder,
      const std::set<std::string>& room_ids,
      const std::set<std::string>& left_room_ids = {},
      const std::set<std::string>& account_data_room_ids = {},
      const std::set<std::string>& ephemeral_room_ids = {});

  [[nodiscard]] RoomChanges _get_room_changes_for_initial_sync(
      const SyncResultBuilder& sync_result_builder,
      const std::unordered_set<std::string>& ignored_users);

  void _generate_room_entry(
      SyncResultBuilder& sync_result_builder,
      const RoomSyncResultBuilder& room_builder,
      const std::vector<pcp::Json>& ephemeral,
      std::optional<std::map<std::string, pcp::Json>> tags,
      const std::map<std::string, pcp::Json>& account_data,
      std::vector<std::string> sticky_event_ids,
      bool always_include = false);

  // Доступ к кэшам для диагностики и модульных тестов.
  [[nodiscard]] pcp::util::caches::ResponseCache<SyncRequestKey, SyncResult>&
  response_cache() noexcept {
    return *response_cache_;
  }

  [[nodiscard]] const std::string& server_name() const noexcept {
    return server_name_;
  }

 private:
  [[nodiscard]] bool is_mine_id(std::string_view entity_id) const;
  [[nodiscard]] pcp::Json fetch_push_rules_for_user(
      const pcp::types::UserID& user);
  [[nodiscard]] std::vector<pcp::api::UserPresenceState>
  fetch_presence_states(const std::vector<std::string>& user_ids);
  [[nodiscard]] pcp::events::BundledAggregationsMap
  fetch_bundled_aggregations(
      const std::vector<pcp::events::FilteredEvent>& filtered_events,
      const std::string& user_id);
  [[nodiscard]] std::vector<pcp::events::FilteredEvent>
  filter_events_for_client_visibility(
      const std::string& user_id,
      const std::vector<pcp::events::EventPtr>& events,
      const std::unordered_set<std::string>& always_include_ids = {});

  std::string server_name_;
  const pcp::config::HomeServerConfig* hs_config_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  std::shared_ptr<pcp::Notifier> notifier_;
  std::shared_ptr<pcp::streams::EventSources> event_sources_;
  std::shared_ptr<pcp::util::Clock> clock_;
  std::function<bool(std::string_view)> is_mine_id_;

  std::shared_ptr<pcp::api::AuthBlocking> auth_blocking_;
  std::shared_ptr<SyncPresenceHandlerInterface> presence_handler_;
  std::shared_ptr<SyncRelationsHandlerInterface> relations_handler_;
  std::shared_ptr<SyncPushRulesHandlerInterface> push_rules_handler_;
  std::shared_ptr<SyncDeviceHandlerInterface> device_handler_;
  std::shared_ptr<pcp::VisibilityStorage> visibility_storage_;
  pcp::HomeServer* hs_ = nullptr;

  bool should_calculate_push_rules_ = true;
  std::vector<std::string> rooms_to_exclude_globally_;

  std::unique_ptr<pcp::util::caches::ResponseCache<SyncRequestKey, SyncResult>>
      response_cache_;

  mutable std::mutex lazy_cache_init_mutex_;
  std::unique_ptr<pcp::util::caches::ExpiringCache<
      UserDeviceCacheKey,
      std::shared_ptr<LazyLoadedMembersCache>>>
      lazy_loaded_members_cache_;
  std::unique_ptr<pcp::util::caches::ExpiringCache<
      UserDeviceCacheKey,
      std::shared_ptr<ProfileFieldsLruCache>>>
      lazy_loaded_profile_fields_cache_;
};

}  // namespace pcp::handlers

// Специализации std::hash и CacheKeyHash для SyncRequestKey.
namespace std {

template <>
struct hash<pcp::handlers::SyncRequestKey> {
  [[nodiscard]] std::size_t operator()(
      const pcp::handlers::SyncRequestKey& key) const noexcept;
};

}  // namespace std

namespace pcp::util::caches {

template <>
struct CacheKeyHash<pcp::handlers::SyncRequestKey> {
  [[nodiscard]] std::size_t operator()(
      const pcp::handlers::SyncRequestKey& key) const noexcept {
    return std::hash<pcp::handlers::SyncRequestKey>{}(key);
  }
};

}  // namespace pcp::util::caches
