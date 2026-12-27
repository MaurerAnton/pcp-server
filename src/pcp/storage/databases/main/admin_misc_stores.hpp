#pragma once

// Административные и вспомогательные хранилища основной БД (main) PCP Server:
// - PurgeEventsStore (очистка истории и полное удаление комнат);
// - CensorEventsStore (цензурирование отредактированных и истёкших событий);
// - ExperimentalFeaturesStore (per-user экспериментальные функции);
// - ServerAnnouncementsStore (комнаты серверных объявлений и их аватары).
//
// Перевод:
// - synapse/storage/databases/main/purge_events.py (591 строка)
// - synapse/storage/databases/main/censor_events.py (222 строки)
// - synapse/storage/databases/main/experimental_features.py (130 строк)
// - synapse/storage/databases/main/server_announcements.py (155 строк)
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/events/event.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/transactions_cache.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/caches/lrucache.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"

#include <array>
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
#include <utility>
#include <vector>

namespace pcp::storage::main {

// ============================================================================
// Часть 1: PurgeEventsStore (synapse/storage/databases/main/purge_events.py)
// ============================================================================

// Таблицы без индекса по `room_id`, но имеющие индекс по `event_id`.
// Удаляются через подзапрос `WHERE event_id IN (SELECT event_id FROM events WHERE room_id = ?)`.
inline constexpr std::array<std::string_view, 11>
    PURGE_ROOM_TABLES_WITH_EVENT_ID_INDEX = {
        "event_auth",
        "event_edges",
        "event_json",
        "event_push_actions_staging",
        "event_relations",
        "event_to_state_groups",
        "event_auth_chains",
        "event_auth_chain_to_calculate",
        "redactions",
        "rejections",
        "state_events",
};

// Таблицы со столбцом `room_id` (независимо от наличия индекса по `room_id`).
// Порядок удаления строго соответствует зависимостям внешних ключей схемы Synapse:
// таблицы partial_state_*, *_membership*, sliding_sync_*, msc4242_*, sticky_events
// очищаются до `events`, а `rooms` — последней.
inline constexpr std::array<std::string_view, 38>
    PURGE_ROOM_TABLES_WITH_ROOM_ID_COLUMN = {
        "current_state_events",
        "destination_rooms",
        "destination_rooms_sticky_events_backlog",
        "event_backward_extremities",
        "event_forward_extremities",
        "event_push_actions",
        "event_search",
        "event_failed_pull_attempts",
        // Таблицы частичного состояния имеют внешние ключи между собой, к `events` и `rooms`.
        "partial_state_events",
        "partial_state_rooms_servers",
        "partial_state_rooms",
        // Таблицы членства ссылаются внешним ключом на `events`.
        "local_current_membership",
        "room_memberships",
        // Таблицы Sliding Sync ссылаются внешним ключом на `events`.
        "sliding_sync_joined_rooms",
        "sliding_sync_membership_snapshots",
        // Таблицы MSC4242 State DAG ссылаются внешним ключом на `events`.
        "msc4242_state_dag_forward_extremities",
        "msc4242_state_dag_edges",
        // Таблица `sticky_events` ссылается внешним ключом на `events`.
        "sticky_events",
        "events",
        "federation_inbound_events_staging",
        "receipts_graph",
        "receipts_linearized",
        "room_aliases",
        "room_depth",
        "room_stats_state",
        "room_stats_current",
        "room_stats_earliest_token",
        "server_announcement_rooms",
        "stream_ordering_to_exterm",
        "users_in_public_rooms",
        "users_who_share_private_rooms",
        // Таблицы без эффективного индекса по room_id — очищаем тем не менее.
        "appservice_room_list",
        "e2e_room_keys",
        "event_push_summary",
        "pusher_throttle",
        "room_account_data",
        "room_tags",
        // Таблица `rooms` удаляется последней для соблюдения внешних ключей.
        "rooms",
};

// Таблицы событий, очищаемые по `event_id IN (SELECT event_id FROM events_to_purge WHERE should_delete)`
// при частичной очистке истории комнаты (`_purge_history_txn`).
inline constexpr std::array<std::string_view, 9> PURGE_HISTORY_EVENT_ID_TABLES = {
    "event_edges",
    "events",
    "event_json",
    "event_auth",
    "event_forward_extremities",
    "event_relations",
    "event_search",
    "rejections",
    "redactions",
};

// Необязательные хуки межмодульного взаимодействия для PurgeEventsStore.
struct PurgeEventsHooks {
  // Резолвер instance_id <-> instance_name для разбора мультиписательских токенов.
  const pcp::types::InstanceMapResolver* instance_map_resolver = nullptr;

  // Хук инвалидации кэша событий после фиксации транзакции (EventsWorkerStore).
  std::function<void(LoggingTransaction& txn, const std::string& event_id)>
      invalidate_get_event_cache_after_txn;
};

// Хранилище очистки истории комнат и полного удаления записей о комнатах.
class PurgeEventsStore : public virtual CacheInvalidationWorkerStore {
 public:
  PurgeEventsStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      PurgeEventsHooks hooks = {},
      util::NotifyReplicationCallback notify_replication = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  PurgeEventsStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      PurgeEventsHooks hooks = {},
      util::NotifyReplicationCallback notify_replication = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~PurgeEventsStore() override = default;

  PurgeEventsStore(const PurgeEventsStore&) = delete;
  PurgeEventsStore& operator=(const PurgeEventsStore&) = delete;

  // Настройка хуков и привязка соседнего EventsWorkerStore / InstanceMapResolver.
  void set_hooks(PurgeEventsHooks hooks) { purge_hooks_ = std::move(hooks); }
  void set_instance_map_resolver(
      const pcp::types::InstanceMapResolver* resolver) noexcept {
    purge_hooks_.instance_map_resolver = resolver;
  }
  void attach_events_worker_store(EventsWorkerStore* events_worker) noexcept {
    purge_events_worker_ = events_worker;
  }

  // Удаляет историю комнаты до указанного топологического токена (`token`).
  // Если `delete_local_events == true`, удаляет также локальные не-state события
  // вместо пометки их как outlier и отвязки от state groups.
  // Возвращает множество state_group, на которые ссылались затронутые события.
  [[nodiscard]] std::set<std::int64_t> purge_history(
      const std::string& room_id,
      const std::string& token,
      bool delete_local_events);

  // Перегрузка с уже разобранным RoomStreamToken.
  [[nodiscard]] std::set<std::int64_t> purge_history(
      const std::string& room_id,
      const pcp::types::RoomStreamToken& parsed_token,
      bool delete_local_events);

  // Транзакционная реализация очистки истории комнаты (перевод `_purge_history_txn`).
  [[nodiscard]] std::set<std::int64_t> _purge_history_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const pcp::types::RoomStreamToken& token,
      bool delete_local_events);

  // Удаляет все записи о комнате в два прохода: сначала под READ_COMMITTED,
  // затем со стандартным уровнем изоляции для очистки конкурентно добавленных строк.
  void purge_room(const std::string& room_id);

  // Транзакционная реализация удаления комнаты (перевод `_purge_room_txn`).
  void _purge_room_txn(LoggingTransaction& txn, const std::string& room_id);

 protected:
  void invalidate_event_cache_after_purge_txn(LoggingTransaction& txn,
                                              const std::string& event_id);

  PurgeEventsHooks purge_hooks_;
  EventsWorkerStore* purge_events_worker_ = nullptr;
};

// ============================================================================
// Часть 2: CensorEventsStore (synapse/storage/databases/main/censor_events.py)
// ============================================================================

// Имя фонового обновления индекса, без которого фоновое цензурирование редакций не запускается.
inline constexpr std::string_view REDACTIONS_HAVE_CENSORED_TS_IDX_UPDATE =
    "redactions_have_censored_ts_idx";

// Ограничение размера пакета цензурируемых редакций за один цикл.
inline constexpr std::int64_t CENSOR_REDACTIONS_BATCH_LIMIT = 100;

// Периодичность фоновой задачи цензурирования старых редакций (5 минут).
inline constexpr pcp::util::Duration CENSOR_REDACTIONS_INTERVAL =
    pcp::util::Duration::from_minutes(5);

// Необязательные хуки для получения событий и инвалидации кэша в CensorEventsStore.
struct CensorEventsHooks {
  std::function<pcp::events::EventPtr(
      const std::string& event_id, bool allow_rejected, bool allow_none)>
      get_event;

  std::function<void(LoggingTransaction& txn, const std::string& event_id)>
      invalidate_get_event_cache_after_txn;
};

// Хранилище цензурирования отредактированных (redacted) и истёкших (expired) событий.
class CensorEventsStore : public virtual CacheInvalidationWorkerStore {
 public:
  CensorEventsStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      EventsWorkerStore* events_worker = nullptr,
      CensorEventsHooks hooks = {},
      util::NotifyReplicationCallback notify_replication = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  CensorEventsStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      EventsWorkerStore* events_worker = nullptr,
      CensorEventsHooks hooks = {},
      util::NotifyReplicationCallback notify_replication = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~CensorEventsStore() override;

  CensorEventsStore(const CensorEventsStore&) = delete;
  CensorEventsStore& operator=(const CensorEventsStore&) = delete;

  // Останавливает периодическую фоновую задачу цензурирования редакций.
  void shutdown();

  void set_hooks(CensorEventsHooks hooks) { censor_hooks_ = std::move(hooks); }
  void attach_events_worker_store(EventsWorkerStore* events_worker) noexcept {
    censor_events_worker_ = events_worker;
  }
  void set_background_updater(BackgroundUpdater* updates) noexcept {
    censor_updates_ = updates;
  }

  // Цензурирует до 100 редакций старше `redaction_retention_period`, которые ещё не
  // были обработаны: заменяет JSON в `event_json` отредактированной версией и
  // выставляет `redactions.have_censored = TRUE`.
  void _censor_redactions();

  // Заменяет JSON события в таблице `event_json` переданным отредактированным JSON.
  void _censor_event_txn(LoggingTransaction& txn,
                         const std::string& event_id,
                         const std::string& pruned_json);

  // Истекает событие: удаляет запись из `event_expiry`, при наличии события заменяет
  // его JSON в `event_json` отредактированной версией, инвалидирует локальный кэш
  // событий и отправляет инвалидацию `_get_event_cache` по репликации.
  void expire_event(const std::string& event_id);

  // Удаляет метку истечения срока действия события из таблицы `event_expiry`.
  void _delete_event_expiry_txn(LoggingTransaction& txn,
                                const std::string& event_id);

 protected:
  void init_censor_events_store();

  [[nodiscard]] bool has_completed_censor_index_update();

  [[nodiscard]] pcp::events::EventPtr fetch_event_for_censor(
      const std::string& event_id,
      bool allow_rejected,
      bool allow_none);

  void invalidate_event_cache_after_censor_txn(LoggingTransaction& txn,
                                               const std::string& event_id);

  BackgroundUpdater* censor_updates_ = nullptr;
  EventsWorkerStore* censor_events_worker_ = nullptr;
  CensorEventsHooks censor_hooks_;
  std::shared_ptr<std::atomic<bool>> censor_alive_flag_;
  mutable std::mutex censor_loop_mutex_;
  std::shared_ptr<pcp::util::LoopingCall> censor_redactions_loop_;
};

// ============================================================================
// Часть 3: ExperimentalFeaturesStore
// (synapse/storage/databases/main/experimental_features.py и
//  ExperimentalFeature из synapse/rest/admin/experimental_features.py)
// ============================================================================

// Поддерживаемые per-user экспериментальные функции (перевод ExperimentalFeature).
enum class ExperimentalFeature : std::uint8_t {
  MSC3881,
  MSC3575,
};

inline constexpr std::array<ExperimentalFeature, 2> ALL_EXPERIMENTAL_FEATURES = {
    ExperimentalFeature::MSC3881,
    ExperimentalFeature::MSC3575,
};

[[nodiscard]] std::string_view experimental_feature_to_string(
    ExperimentalFeature feature) noexcept;

[[nodiscard]] std::optional<ExperimentalFeature>
experimental_feature_from_string(std::string_view value) noexcept;

// Проверяет, включена ли экспериментальная функция глобально в HomeServerConfig.
[[nodiscard]] bool is_experimental_feature_globally_enabled(
    ExperimentalFeature feature,
    const config::HomeServerConfig& config) noexcept;

// Хранилище включения/отключения экспериментальных функций на уровне пользователя.
class ExperimentalFeaturesStore : public virtual CacheInvalidationWorkerStore {
 public:
  ExperimentalFeaturesStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      util::NotifyReplicationCallback notify_replication = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ExperimentalFeaturesStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      util::NotifyReplicationCallback notify_replication = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~ExperimentalFeaturesStore() override = default;

  ExperimentalFeaturesStore(const ExperimentalFeaturesStore&) = delete;
  ExperimentalFeaturesStore& operator=(const ExperimentalFeaturesStore&) = delete;

  // Возвращает множество строковых имён экспериментальных функций, включённых
  // в таблице `per_user_experimental_features` для данного пользователя (@cached).
  [[nodiscard]] std::set<std::string> list_enabled_features(
      const std::string& user_id);

  // Включает или отключает набор экспериментальных функций для пользователя и
  // инвалидирует кэши `is_feature_enabled` и `list_enabled_features` с репликацией.
  void set_features_for_user(
      const std::string& user,
      const std::map<ExperimentalFeature, bool>& features);

  // Перегрузка со строковыми идентификаторами функций.
  void set_features_for_user(
      const std::string& user,
      const std::map<std::string, bool>& features);

  // Проверяет, включена ли функция для пользователя (глобально в конфиге либо
  // индивидуально в `per_user_experimental_features`, @cached).
  [[nodiscard]] bool is_feature_enabled(const std::string& user_id,
                                        ExperimentalFeature feature);

  // Перегрузка со строковым именем функции.
  [[nodiscard]] bool is_feature_enabled(const std::string& user_id,
                                        const std::string& feature);

 protected:
  struct UserFeatureKey {
    std::string user_id;
    std::string feature;

    [[nodiscard]] bool operator==(const UserFeatureKey&) const = default;
  };

  struct UserFeatureKeyHash {
    std::size_t operator()(const UserFeatureKey& key) const noexcept;
  };

  void register_experimental_features_caches();

  pcp::util::caches::LruCache<std::string, std::set<std::string>>
      list_enabled_features_cache_;
  pcp::util::caches::LruCache<UserFeatureKey, bool, UserFeatureKeyHash>
      is_feature_enabled_cache_;
};

// ============================================================================
// Часть 4: ServerAnnouncementsStore
// (synapse/storage/databases/main/server_announcements.py)
// ============================================================================

// Кэшированные метаданные загруженного аватара комнаты серверных объявлений.
struct ServerAnnouncementAvatar {
  std::string path;
  std::string sha256;
  std::string mxc;

  [[nodiscard]] bool operator==(const ServerAnnouncementAvatar&) const = default;
};

// Хранилище соответствий логических идентификаторов комнат объявлений (`config_id`)
// их фактическим `room_id` и кэшированных аватаров.
class ServerAnnouncementsStore : public virtual CacheInvalidationWorkerStore {
 public:
  ServerAnnouncementsStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      util::NotifyReplicationCallback notify_replication = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ServerAnnouncementsStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      util::NotifyReplicationCallback notify_replication = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~ServerAnnouncementsStore() override = default;

  ServerAnnouncementsStore(const ServerAnnouncementsStore&) = delete;
  ServerAnnouncementsStore& operator=(const ServerAnnouncementsStore&) = delete;

  // Возвращает `room_id` для заданного `config_id`, если соответствие сохранено.
  [[nodiscard]] std::optional<std::string> get_server_announcement_room(
      const std::string& config_id);

  // Возвращает `config_id` для заданного `room_id`, если соответствие сохранено.
  [[nodiscard]] std::optional<std::string> get_server_announcement_id(
      const std::string& room_id);

  // Возвращает отображение `room_id -> config_id` для всех текущих настроенных
  // в `config.serverannouncements.rooms` и уже созданных комнат (@cached(num_args=0)).
  [[nodiscard]] std::map<std::string, std::string>
  get_server_announcement_config_ids_by_room_id();

  // Возвращает множество `room_id` текущих настроенных комнат объявлений.
  [[nodiscard]] std::set<std::string> get_server_announcement_room_ids();

  // Возвращает множество `room_id` комнат объявлений для конкретного пользователя
  // (исключая комнаты, где `user_id` перечислен в `excluded_user_ids`).
  [[nodiscard]] std::set<std::string> get_server_announcement_room_ids_for_user(
      const std::string& user_id);

  // Сохраняет новое соответствие `config_id <-> room_id` и инвалидирует кэш с репликацией.
  void store_server_announcement_room(const std::string& config_id,
                                      const std::string& room_id);

  // Возвращает кэшированный аватар (path, sha256, mxc), если заданы все три поля.
  [[nodiscard]] std::optional<ServerAnnouncementAvatar>
  get_server_announcement_avatar(const std::string& config_id);

  // Обновляет кэшированные сведения о загруженном аватаре для существующего `config_id`.
  void store_server_announcement_avatar(const std::string& config_id,
                                        const std::string& path,
                                        const std::string& sha256,
                                        const std::string& mxc);

 protected:
  void register_server_announcements_caches();

  mutable std::mutex config_ids_cache_mutex_;
  std::optional<std::map<std::string, std::string>> config_ids_by_room_id_cache_;
};

}  // namespace pcp::storage::main
