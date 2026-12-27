#pragma once

// Хранилища состояния комнат и дельт текущего состояния в основной БД (main):
// StateWorkerStore (StateGroupWorkerStore), MainStateBackgroundUpdateStore,
// StateStore, StateDeltasStore, StateMapWrapper и StateDelta.
// Перевод synapse/storage/databases/main/state.py и
// synapse/storage/databases/main/state_deltas.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/events/event.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/state/state_handler.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/storage/util/id_generators.hpp"
#include "pcp/types/state.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/caches/lrucache.hpp"
#include "pcp/util/caches/specialized_caches.hpp"
#include "pcp/util/caches/stream_change_cache.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/iterutils.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <variant>
#include <vector>

namespace pcp::storage::main {

// ============================================================================
// Константы, сентинел неизвестной комнаты и вспомогательные функции
// ============================================================================

// Максимальная длина цепочки дельт групп состояния до записи полной копии.
inline constexpr std::int64_t MAX_STATE_DELTA_HOPS = 100;

// Имя потока репликации для событий, получивших полное состояние после partial-state join.
inline constexpr std::string_view UN_PARTIAL_STATED_EVENT_STREAM_NAME =
    "un_partial_stated_event";

// Сентинел для различения неизвестной комнаты и комнаты с отсутствующим значением
// (например, room_type == None или нешифрованная комната без m.room.encryption).
struct RoomUnknownSentinel {
  [[nodiscard]] constexpr bool operator==(const RoomUnknownSentinel&) const noexcept = default;
};

inline constexpr RoomUnknownSentinel ROOM_UNKNOWN_SENTINEL{};

// Результат кэшируемого запроса свойства комнаты: либо ROOM_UNKNOWN_SENTINEL,
// либо std::optional<std::string> (где nullopt означает явное отсутствие значения).
using RoomStringOrUnknown =
    std::variant<RoomUnknownSentinel, std::optional<std::string>>;

[[nodiscard]] inline bool is_room_unknown(const RoomStringOrUnknown& value) noexcept {
  return std::holds_alternative<RoomUnknownSentinel>(value);
}

// Проверяет, поддерживается ли версия комнаты room_version_id этим сервером.
// Выбрасывает pcp::api::UnsupportedRoomVersionError для неизвестных версий.
[[nodiscard]] pcp::api::RoomVersion retrieve_and_check_room_version(
    const std::string& room_id, std::string_view room_version_id);

// Проверяет, попадает ли позиция (instance_name, stream_id) в полуинтервал (from_token, to_token].
// Перевод _filter_results_by_stream из synapse/storage/databases/main/stream.py.
[[nodiscard]] bool filter_results_by_stream(
    const std::optional<pcp::types::RoomStreamToken>& from_token,
    const std::optional<pcp::types::RoomStreamToken>& to_token,
    const std::optional<std::string>& instance_name,
    std::int64_t stream_id) noexcept;

// ============================================================================
// StateMapWrapper — обёртка над StateMap с контролем применённого StateFilter
// (точный перевод StateMapWrapper из synapse/storage/databases/main/state.py)
// ============================================================================

class StateMapWrapper {
 public:
  using Key = pcp::types::StateKey;
  using MapType = pcp::types::StateMap<std::string>;

  StateMapWrapper() : state_filter_(pcp::types::StateFilter::all()) {}

  explicit StateMapWrapper(pcp::types::StateFilter state_filter,
                           MapType values = {})
      : state_filter_(std::move(state_filter)), values_(std::move(values)) {}

  // Возвращает event_id по ключу; выбрасывает std::runtime_error, если ключ был отфильтрован,
  // и std::out_of_range, если ключ отсутствует в состоянии.
  [[nodiscard]] const std::string& at(const Key& key) const;

  // Возвращает event_id или nullopt; выбрасывает std::runtime_error, если ключ был отфильтрован.
  [[nodiscard]] std::optional<std::string> get(const Key& key) const;

  // Возвращает event_id или default_value; выбрасывает std::runtime_error, если ключ отфильтрован.
  [[nodiscard]] std::string get_or(const Key& key,
                                   const std::string& default_value) const;

  // Проверяет наличие ключа; выбрасывает std::runtime_error, если ключ был отфильтрован.
  [[nodiscard]] bool contains(const Key& key) const;

  [[nodiscard]] const pcp::types::StateFilter& state_filter() const noexcept {
    return state_filter_;
  }
  [[nodiscard]] const MapType& raw_map() const noexcept { return values_; }
  [[nodiscard]] MapType& raw_map() noexcept { return values_; }
  [[nodiscard]] MapType to_state_map() const { return values_; }

  [[nodiscard]] std::size_t size() const noexcept { return values_.size(); }
  [[nodiscard]] bool empty() const noexcept { return values_.empty(); }
  [[nodiscard]] auto begin() const noexcept { return values_.begin(); }
  [[nodiscard]] auto end() const noexcept { return values_.end(); }

  [[nodiscard]] bool operator==(const StateMapWrapper& other) const = default;

 private:
  void ensure_key_in_filter(const Key& key) const;

  pcp::types::StateFilter state_filter_;
  MapType values_;
};

// ============================================================================
// Хуки межмодульного взаимодействия хранилищ основной БД
// (позволяют StateWorkerStore / StateStore работать как автономно, так и в DataStore)
// ============================================================================

struct StateStoreHooks {
  // Загружает события по их идентификаторам (EventsWorkerStore::get_events).
  std::function<std::unordered_map<std::string, pcp::events::EventPtr>(
      const std::vector<std::string>& event_ids, bool allow_rejected)>
      get_events;

  // Загружает одно событие по идентификатору (EventsWorkerStore::get_event).
  std::function<pcp::events::EventPtr(const std::string& event_id,
                                      bool allow_none)>
      get_event;

  // Помечает событие отклонённым или снимает отклонение в рамках транзакции
  // (EventsStore::mark_event_rejected_txn).
  std::function<void(LoggingTransaction& txn,
                     const std::string& event_id,
                     const std::optional<std::string>& rejection_reason)>
      mark_event_rejected_txn;

  // Инвалидирует кэш проверки частичного состояния события (is_partial_state_event).
  std::function<void(const std::string& event_id)>
      invalidate_is_partial_state_event;

  // Возвращает множество пользователей, с которыми сервер всё ещё делит хотя бы одну комнату
  // (RoomMemberWorkerStore::get_users_server_still_shares_room_with).
  std::function<std::set<std::string>(const std::set<std::string>& user_ids)>
      get_users_server_still_shares_room_with;

  // Отписывает удалённого пользователя от обновлений списков устройств
  // (DeviceStore::mark_remote_user_device_list_as_unsubscribed).
  std::function<void(const std::string& user_id)>
      mark_remote_user_device_list_as_unsubscribed;

  // Уведомляет подсистему репликации о новых данных (Notifier::on_new_replication_data).
  std::function<void()> on_new_replication_data;
};

// Строка потока un_partial_stated_event_stream.
struct UnPartialStatedEventRow {
  std::int64_t stream_id = 0;
  std::string event_id;
  bool rejection_status_changed = false;

  [[nodiscard]] bool operator==(const UnPartialStatedEventRow&) const = default;
};

// ============================================================================
// StateWorkerStore (StateGroupWorkerStore в upstream synapse/storage/databases/main/state.py)
// ============================================================================

class StateWorkerStore : public pcp::storage::SQLBaseStore {
 public:
  StateWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      StateStoreHooks hooks = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  StateWorkerStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      StateStoreHooks hooks = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~StateWorkerStore() override = default;

  // Устанавливает или обновляет хуки взаимодействия со смежными хранилищами.
  void set_hooks(StateStoreHooks hooks) { hooks_ = std::move(hooks); }
  [[nodiscard]] const StateStoreHooks& hooks() const noexcept { return hooks_; }

  [[nodiscard]] const std::string& instance_name() const noexcept {
    return instance_name_;
  }

  // --- Версии комнат и метаданные событий ---

  // Возвращает дескриптор RoomVersion для комнаты; бросает NotFoundError / UnsupportedRoomVersionError.
  [[nodiscard]] pcp::api::RoomVersion get_room_version(const std::string& room_id);

  // Транзакционный вариант get_room_version (не использует кэш).
  [[nodiscard]] pcp::api::RoomVersion get_room_version_txn(
      LoggingTransaction& txn, const std::string& room_id);

  // Возвращает строковый идентификатор версии комнаты (кэшируется, max 10000).
  // Выбрасывает NotFoundError, если комната не найдена в таблице rooms.
  [[nodiscard]] std::string get_room_version_id(const std::string& room_id);

  // Транзакционный вариант get_room_version_id.
  [[nodiscard]] std::string get_room_version_id_txn(
      LoggingTransaction& txn, const std::string& room_id);

  // Загружает краткие метаданные (room_id, event_type, state_key, rejection_reason)
  // для набора event_ids пакетами по 1000 элементов.
  [[nodiscard]] std::unordered_map<std::string, pcp::events::EventMetadata>
  get_metadata_for_events(const std::vector<std::string>& event_ids);

  [[nodiscard]] std::unordered_map<std::string, pcp::events::EventMetadata>
  _get_metadata_for_events_txn(LoggingTransaction& txn,
                               const std::vector<std::string>& event_ids);

  // --- Событие создания комнаты, predecessor, room_type и шифрование ---

  // Возвращает поле `predecessor` из m.room.create (если это JSON-объект), либо std::nullopt.
  // Выбрасывает NotFoundError, если комната неизвестна.
  [[nodiscard]] std::optional<pcp::Json> get_room_predecessor(
      const std::string& room_id);

  // Загружает событие m.room.create из текущего состояния комнаты; бросает NotFoundError.
  [[nodiscard]] pcp::events::EventPtr get_create_event_for_room(
      const std::string& room_id);

  // Возвращает тип комнаты (content["type"]), nullopt если тип не задан,
  // или ROOM_UNKNOWN_SENTINEL если комната неизвестна серверу (кэш 10000).
  [[nodiscard]] RoomStringOrUnknown get_room_type(const std::string& room_id);

  // Пакетно получает типы комнат (сначала из room_stats_state JOIN room_stats_current,
  // с откатом к get_create_event_for_room и предзаполнением кэша get_room_type).
  [[nodiscard]] std::unordered_map<std::string, RoomStringOrUnknown>
  bulk_get_room_type(const std::set<std::string>& room_ids);

  // Возвращает алгоритм шифрования комнаты (m.room.encryption content["algorithm"]),
  // nullopt для нешифрованной комнаты или ROOM_UNKNOWN_SENTINEL (кэш 10000).
  [[nodiscard]] RoomStringOrUnknown get_room_encryption(
      const std::string& room_id);

  // Пакетно получает алгоритмы шифрования комнат (через room_stats_state + fallback к
  // current_state_events / get_events с предзаполнением кэша get_room_encryption).
  [[nodiscard]] std::unordered_map<std::string, RoomStringOrUnknown>
  bulk_get_room_encryption(const std::set<std::string>& room_ids);

  // --- Текущее состояние комнаты (current_state_events) ---

  // Возвращает текущее (возможно частичное) состояние комнаты: (type, state_key) -> event_id.
  // Поддерживает опциональный колбэк инвалидации кэша (аналог @cached on_invalidate).
  [[nodiscard]] pcp::types::StateMap<std::string> get_partial_current_state_ids(
      const std::string& room_id,
      const pcp::util::caches::InvalidationCallback& on_invalidate = {});

  // Возвращает подмножество event_ids, присутствующих в current_state_events для room_id.
  [[nodiscard]] std::set<std::string> check_if_events_in_current_state(
      const std::string& room_id, const std::vector<std::string>& event_ids);

  // Возвращает event_id одного ключа текущего состояния (древовидный LRU-кэш 100000).
  [[nodiscard]] std::optional<std::string> _get_current_state_event_id(
      const std::string& room_id,
      const std::string& event_type,
      const std::string& state_key);

  // Пакетно получает текущие event_id для набора ключей (type, state_key) одной комнаты.
  // Проверяет кэш get_partial_current_state_ids без обновления метрик, затем древовидный кэш,
  // а недостающие ключи запрашивает кортежным IN-пакетом по 500 элементов.
  [[nodiscard]] pcp::types::StateMap<std::string> _get_current_state_event_ids(
      const std::string& room_id,
      const std::vector<pcp::types::StateKey>& keys);

  // Возвращает отфильтрованное текущее (возможно частичное) состояние комнаты в StateMapWrapper.
  [[nodiscard]] StateMapWrapper get_partial_filtered_current_state_ids(
      const std::string& room_id,
      const pcp::types::StateFilter& state_filter =
          pcp::types::StateFilter::all());

  // --- Привязка событий к группам состояния (event_to_state_groups) ---

  // Возвращает state_group для одного события (LRU-кэш 50000).
  [[nodiscard]] std::optional<std::int64_t> _get_state_group_for_event(
      const std::string& event_id);

  // Пакетно возвращает event_id -> state_group; бросает std::runtime_error,
  // если для какого-либо запрошенного события группа состояния отсутствует.
  [[nodiscard]] std::unordered_map<std::string, std::int64_t>
  _get_state_group_for_events(const std::vector<std::string>& event_ids);

  // Возвращает подмножество state_groups, на которые есть ссылки в event_to_state_groups.
  [[nodiscard]] std::set<std::int64_t> get_referenced_state_groups(
      const std::vector<std::int64_t>& state_groups);
  [[nodiscard]] std::set<std::int64_t> get_referenced_state_groups(
      const std::set<std::int64_t>& state_groups);

  // --- Репликация и un-partial-stated поток ---

  void process_replication_rows(
      std::string_view stream_name,
      std::string_view instance_name,
      std::int64_t token,
      const std::vector<ReplicationRow>& rows) override;

  // Возвращает строки из таблицы un_partial_stated_event_stream в диапазоне (from_token, to_token].
  [[nodiscard]] std::pair<std::vector<UnPartialStatedEventRow>, bool>
  get_un_partial_stated_events_from_stream(
      std::int64_t last_id, std::int64_t current_id, std::int64_t limit);

  // --- Прямое управление кэшами хранилища ---

  void invalidate_room_version_id(const std::string& room_id);
  void prefill_room_version_id(const std::string& room_id,
                               const std::string& version_id);
  void invalidate_room_type(const std::string& room_id);
  void invalidate_room_encryption(const std::string& room_id);
  void invalidate_partial_current_state_ids(const std::string& room_id);
  void invalidate_current_state_event_id(const std::string& room_id);
  void invalidate_current_state_event_id(const std::string& room_id,
                                         const std::string& event_type,
                                         const std::string& state_key);
  void invalidate_state_group_for_event(const std::string& event_id);
  void prefill_state_group_for_event(const std::string& event_id,
                                     std::optional<std::int64_t> state_group);

 protected:
  void register_state_worker_caches();

  [[nodiscard]] pcp::events::EventPtr fetch_event_via_hook(
      const std::string& event_id, bool allow_none = false);
  [[nodiscard]] std::unordered_map<std::string, pcp::events::EventPtr>
  fetch_events_via_hook(const std::vector<std::string>& event_ids,
                        bool allow_rejected = false);

  std::string instance_name_;
  StateStoreHooks hooks_;

  // Локальные кэши, соответствующие @cached методам StateGroupWorkerStore.
  pcp::util::caches::LruCache<std::string, std::string> room_version_id_cache_;
  pcp::util::caches::LruCache<std::string, RoomStringOrUnknown> room_type_cache_;
  pcp::util::caches::LruCache<std::string, RoomStringOrUnknown>
      room_encryption_cache_;
  pcp::util::caches::LruCache<std::string, pcp::types::StateMap<std::string>>
      partial_current_state_ids_cache_;
  pcp::util::caches::TreeLruCache<std::optional<std::string>, std::string>
      current_state_event_id_cache_;
  pcp::util::caches::LruCache<std::string, std::optional<std::int64_t>>
      state_group_for_event_cache_;
};

// Псевдоним в стиле upstream Synapse (`StateGroupWorkerStore` в main/state.py).
using StateGroupWorkerStore = StateWorkerStore;

// ============================================================================
// MainStateBackgroundUpdateStore (synapse/storage/databases/main/state.py)
// ============================================================================

class MainStateBackgroundUpdateStore : public StateWorkerStore {
 public:
  static constexpr std::string_view CURRENT_STATE_INDEX_UPDATE_NAME =
      "current_state_members_idx";
  static constexpr std::string_view EVENT_STATE_GROUP_INDEX_UPDATE_NAME =
      "event_to_state_groups_sg_index";
  static constexpr std::string_view DELETE_CURRENT_STATE_UPDATE_NAME =
      "delete_old_current_state_events";
  static constexpr std::string_view MEMBERS_CURRENT_STATE_UPDATE_NAME =
      "current_state_events_members_room_index";

  MainStateBackgroundUpdateStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* background_updater = nullptr,
      StateStoreHooks hooks = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  MainStateBackgroundUpdateStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* background_updater = nullptr,
      StateStoreHooks hooks = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~MainStateBackgroundUpdateStore() override = default;

  // Регистрирует все фоновые обновления индексов и очистки состояния покинутых комнат.
  void register_background_updates(BackgroundUpdater& updater);

  // Обработчик фонового обновления `delete_old_current_state_events`: удаляет строки из
  // `current_state_events` и `event_forward_extremities` для комнат без локальных участников.
  [[nodiscard]] std::int64_t _background_remove_left_rooms(
      const pcp::Json& progress, std::int64_t batch_size);

 protected:
  BackgroundUpdater* background_updater_ = nullptr;
};

// ============================================================================
// StateStore — полная запись состояния основной БД (main/state.py)
// ============================================================================

class StateStore : public MainStateBackgroundUpdateStore {
 public:
  StateStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* background_updater = nullptr,
      StateStoreHooks hooks = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  StateStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* background_updater = nullptr,
      StateStoreHooks hooks = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~StateStore() override = default;

  // Обновляет state_group и статус отклонения для события, получившего полное состояние
  // после partial-state join, удаляет запись из partial_state_events и пишет в поток репликации.
  void update_state_for_partial_state_event(
      const pcp::events::EventBase& event,
      const pcp::state::EventContext& context);

  void _update_state_for_partial_state_event_txn(
      LoggingTransaction& txn,
      const pcp::events::EventBase& event,
      const pcp::state::EventContext& context,
      std::int64_t un_partial_state_event_stream_id);

  // Продвигает генератор потока un_partial_stated_event при получении репликации.
  void process_replication_position(std::string_view stream_name,
                                    std::string_view instance_name,
                                    std::int64_t token) override;

  // Возвращает текущую позицию потока un_partial_stated_event_stream.
  [[nodiscard]] std::int64_t get_un_partial_stated_events_current_token() const;

  [[nodiscard]] pcp::storage::util::StreamIdGenerator&
  un_partial_stated_events_stream_id_gen() noexcept {
    return *un_partial_stated_events_stream_id_gen_;
  }
  [[nodiscard]] const pcp::storage::util::StreamIdGenerator&
  un_partial_stated_events_stream_id_gen() const noexcept {
    return *un_partial_stated_events_stream_id_gen_;
  }

 private:
  void init_stream_id_gen(LoggingDatabaseConnection* db_conn);

  std::unique_ptr<pcp::storage::util::StreamIdGenerator>
      un_partial_stated_events_stream_id_gen_;
};

// ============================================================================
// StateDelta и StateDeltasStore (перевод synapse/storage/databases/main/state_deltas.py)
// ============================================================================

// Запись изменения текущего состояния комнаты в таблице current_state_delta_stream.
struct StateDelta {
  std::int64_t stream_id = 0;
  std::string room_id;
  std::string event_type;
  std::string state_key;
  std::optional<std::string> event_id;
  std::optional<std::string> prev_event_id;

  [[nodiscard]] bool operator==(const StateDelta&) const = default;
};

// Необязательные хуки для интеграции StateDeltasStore с потоком событий и его кэшем.
struct StateDeltasStoreHooks {
  // Возвращает текущую минимальную позицию потока событий (get_room_max_stream_ordering).
  std::function<std::int64_t()> get_room_max_stream_ordering;
  // Проверяет, менялась ли комната в _events_stream_cache после stream_pos.
  std::function<bool(const std::string& room_id, std::int64_t stream_pos)>
      has_events_stream_changed;
};

class StateDeltasStore : public pcp::storage::SQLBaseStore {
 public:
  static constexpr std::string_view DELTA_STREAM_ROOM_INDEX_UPDATE_NAME =
      "current_state_delta_stream_room_index";

  StateDeltasStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* background_updater = nullptr,
      StateDeltasStoreHooks hooks = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  StateDeltasStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* background_updater = nullptr,
      StateDeltasStoreHooks hooks = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~StateDeltasStore() override = default;

  void set_hooks(StateDeltasStoreHooks hooks) { hooks_ = std::move(hooks); }

  // Регистрирует фоновое создание индекса current_state_delta_stream(room_id, stream_id).
  void register_background_updates(BackgroundUpdater& updater);

  // Возвращает (max_stream_id_returned, deltas) для дельт в (prev_stream_id, max_stream_id]
  // с ограничением по количеству строк и гарантией неразрывности групп с одним stream_id.
  [[nodiscard]] std::pair<std::int64_t, std::vector<StateDelta>>
  get_partial_current_state_deltas(std::int64_t prev_stream_id,
                                   std::int64_t max_stream_id,
                                   std::int64_t limit = 100);

  // Возвращает максимальный stream_id в таблице current_state_delta_stream (или 0).
  [[nodiscard]] std::int64_t get_max_stream_id_in_current_state_deltas();

  // Возвращает дельты текущего состояния комнаты в (from_token, to_token],
  // отфильтрованные по собственному stream_id строки дельты.
  [[nodiscard]] std::vector<StateDelta> get_current_state_deltas_for_room_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const std::optional<pcp::types::RoomStreamToken>& from_token,
      const std::optional<pcp::types::RoomStreamToken>& to_token);

  [[nodiscard]] std::vector<StateDelta> get_current_state_deltas_for_room(
      const std::string& room_id,
      const std::optional<pcp::types::RoomStreamToken>& from_token,
      const std::optional<pcp::types::RoomStreamToken>& to_token);

  // Возвращает дельты текущего состояния комнаты в (from_token, to_token],
  // оценивая позицию каждой дельты по max(delta.stream_id, event.stream_ordering)
  // для граничных пакетов from_token и to_token.
  [[nodiscard]] std::vector<StateDelta>
  get_current_state_deltas_for_room_by_event_position_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const std::optional<pcp::types::RoomStreamToken>& from_token,
      const std::optional<pcp::types::RoomStreamToken>& to_token);

  [[nodiscard]] std::vector<StateDelta>
  get_current_state_deltas_for_room_by_event_position(
      const std::string& room_id,
      const std::optional<pcp::types::RoomStreamToken>& from_token,
      const std::optional<pcp::types::RoomStreamToken>& to_token);

  // Возвращает дельты текущего состояния для набора комнат в (from_token, to_token],
  // предварительно отбрасывая неизменённые комнаты по StreamChangeCache и запрашивая пакетами по 1000.
  [[nodiscard]] std::vector<StateDelta> get_current_state_deltas_for_rooms(
      const std::vector<std::string>& room_ids,
      const pcp::types::RoomStreamToken& from_token,
      const pcp::types::RoomStreamToken& to_token);

  // Обновляет кэш изменений потока дельт текущего состояния для комнаты.
  void notify_current_state_delta(const std::string& room_id,
                                  std::int64_t stream_id);

  [[nodiscard]] pcp::util::caches::StreamChangeCache&
  curr_state_delta_stream_cache() noexcept {
    return *curr_state_delta_stream_cache_;
  }
  [[nodiscard]] const pcp::util::caches::StreamChangeCache&
  curr_state_delta_stream_cache() const noexcept {
    return *curr_state_delta_stream_cache_;
  }

 private:
  void init_delta_stream_cache(LoggingDatabaseConnection* db_conn);

  StateDeltasStoreHooks hooks_;
  std::unique_ptr<pcp::util::caches::StreamChangeCache>
      curr_state_delta_stream_cache_;
};

}  // namespace pcp::storage::main
