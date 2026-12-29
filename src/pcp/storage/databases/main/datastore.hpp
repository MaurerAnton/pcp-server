#pragma once

// Главный агрегатор хранилищ основной базы данных PCP Server (`DataStore`).
// Перевод synapse/storage/databases/main/__init__.py Matrix Synapse v1.167.1 в C++23.
//
// Использует композицию всех подсистем хранилища основной БД вместо множественного
// ромбовидного наследования, полностью исключая неоднозначности имён в C++ и
// гарантируя строгий порядок инициализации и завершения фоновых задач.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/databases/main/stats_mau_metrics.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/storage/util/id_generators.hpp"
#include "pcp/types/state.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/clock.hpp"

#include <atomic>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::storage::main {

// ============================================================================
// Предварительные объявления всех компонентных хранилищ основной БД
// (заголовок намеренно облегчён и не включает одновременно main/state.hpp
// и main/stream.hpp, предотвращая любые конфликты объявлений)
// ============================================================================

class AccountDataStore;
class ApplicationServiceStore;
class ApplicationServiceTransactionStore;
class CacheInvalidationWorkerStore;
class CensorEventsStore;
class ClientIpStore;
class DelayedEventsStore;
class DeviceInboxStore;
class DeviceStore;
class DirectoryStore;
class EndToEndKeyStore;
class EndToEndRoomKeyStore;
class EventFederationStore;
class EventForwardExtremitiesStore;
class EventPushActionsStore;
class EventsBackgroundUpdatesStore;
class EventsWorkerStore;
class ExperimentalFeaturesStore;
class FilteringStore;
class KeyStore;
class LockStore;
class MediaRepositoryStore;
class OpenIdStore;
class PersistEventsStore;
class PresenceStore;
class ProfileStore;
class PurgeEventsStore;
class PushRuleStore;
class PusherStore;
class ReceiptsStore;
class RegistrationStore;
class RejectionsStore;
class RelationsWorkerStore;
class RoomMemberStore;
class RoomStore;
class SearchStore;
class ServerAnnouncementsStore;
class SessionStore;
class SignatureStore;
class SlidingSyncStore;
class StateDeltasStore;
class StateStore;
class StickyEventsWorkerStore;
class StreamWorkerStore;
class TagsStore;
class ThreadSubscriptionsWorkerStore;
class TransactionStore;
class UIAuthStore;
class UserDirectoryStore;
class UserErasureStore;

struct StateDeltaRecord;

class DataStore;

// ============================================================================
// Структуры результатов запросов DataStore
// (перевод UserPaginateResponse и search_users из main/__init__.py)
// ============================================================================

// Запись пагинированного списка пользователей для Admin API
// (перевод UserPaginateResponse из synapse/storage/databases/main/__init__.py).
struct UserPaginateResponse {
  std::string name;
  std::optional<std::string> user_type;
  bool is_guest = false;
  bool admin = false;
  bool deactivated = false;
  bool shadow_banned = false;
  std::optional<std::string> displayname;
  std::optional<std::string> avatar_url;
  std::optional<std::int64_t> creation_ts;
  bool approved = false;
  bool erased = false;
  std::optional<std::int64_t> last_seen_ts;
  bool locked = false;

  [[nodiscard]] pcp::Json to_json() const;

  [[nodiscard]] bool operator==(const UserPaginateResponse&) const = default;
};

// Строка результата поиска пользователей `DataStore::search_users`.
struct UserSearchRow {
  std::string name;
  std::optional<std::string> password_hash;
  bool is_guest = false;
  bool admin = false;
  std::optional<std::string> user_type;

  [[nodiscard]] bool operator==(const UserSearchRow&) const = default;
};

// Группа хранилищ экспериментальных расширений Matrix (MSC4306, MSC4354, MSC4140).
struct MscStores {
  std::shared_ptr<ThreadSubscriptionsWorkerStore> thread_subscriptions;
  std::shared_ptr<StickyEventsWorkerStore> sticky_events;
  std::shared_ptr<DelayedEventsStore> delayed_events;
};

// ============================================================================
// Внутренний мост инициализации StateStore / StateDeltasStore
// (реализован в databases.cpp для изоляции единиц трансляции state.hpp и stream.hpp)
// ============================================================================

namespace detail {

struct StateStoresBundle {
  std::shared_ptr<StateStore> state;
  std::shared_ptr<StateDeltasStore> state_deltas;
};

[[nodiscard]] StateStoresBundle create_state_stores_for_datastore(
    DataStore& owner,
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    util::NotifyReplicationCallback notify_replication,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream);

void wire_state_dependent_callbacks(DataStore& owner);

[[nodiscard]] std::int64_t state_deltas_get_max_stream_id(
    const DataStore& owner);

[[nodiscard]] std::vector<StateDeltaRecord> state_deltas_get_for_room_txn(
    const DataStore& owner,
    LoggingTransaction& txn,
    const std::string& room_id,
    const pcp::types::RoomStreamToken& from_token,
    const std::optional<pcp::types::RoomStreamToken>& to_token);

[[nodiscard]] pcp::types::StateMap<std::string>
state_get_partial_filtered_current_state_ids(
    const DataStore& owner,
    const std::string& room_id,
    const pcp::types::StateFilter& state_filter);

void state_prefill_state_group_for_event(
    const DataStore& owner,
    const std::string& event_id,
    std::optional<std::int64_t> state_group);

void state_process_replication_rows(
    const DataStore& owner,
    std::string_view stream_name,
    std::string_view instance_name,
    std::int64_t token,
    const std::vector<ReplicationRow>& rows);

void state_process_replication_position(
    const DataStore& owner,
    std::string_view stream_name,
    std::string_view instance_name,
    std::int64_t token);

[[nodiscard]] bool state_attempt_to_invalidate_cache(
    const DataStore& owner,
    const std::string& cache_name,
    const std::optional<CacheKey>& key);

}  // namespace detail

// ============================================================================
// DataStore — композиция всех хранилищ основной базы данных Matrix Synapse
// (перевод synapse/storage/databases/main/__init__.py:DataStore)
// ============================================================================

class DataStore : public SQLBaseStore {
 public:
  // Создаёт DataStore со всеми подсистемами основной БД, используя стартовое
  // соединение `db_conn` (может быть nullptr — например, для SQLite :memory:
  // после adopt_connection в DatabasePool).
  DataStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {},
      std::string homeserver_instance_id = "");

  // Перегрузка без явного стартового соединения db_conn.
  DataStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {},
      std::string homeserver_instance_id = "");

  ~DataStore() override;

  DataStore(const DataStore&) = delete;
  DataStore& operator=(const DataStore&) = delete;
  DataStore(DataStore&&) = delete;
  DataStore& operator=(DataStore&&) = delete;

  // --- Доступ к базовым сервисам (наследуются без неоднозначности из SQLBaseStore) ---

  using SQLBaseStore::cache_invalidation_stream;
  using SQLBaseStore::clock;
  using SQLBaseStore::config;
  using SQLBaseStore::config_ptr;
  using SQLBaseStore::database_engine;
  using SQLBaseStore::database_engine_ptr;
  using SQLBaseStore::db_pool;
  using SQLBaseStore::db_pool_ptr;
  using SQLBaseStore::server_name;

  [[nodiscard]] const std::shared_ptr<BackgroundUpdater>& background_updater()
      const noexcept {
    return background_updater_;
  }

  [[nodiscard]] const std::string& instance_name() const noexcept {
    return instance_name_;
  }

  [[nodiscard]] const std::string& homeserver_instance_id() const noexcept {
    return homeserver_instance_id_;
  }

  // --- Запросы DataStore из synapse/storage/databases/main/__init__.py ---

  // Возвращает пагинированный список пользователей и общее количество строк,
  // удовлетворяющих заданным фильтрам (перевод DataStore.get_users_paginate).
  [[nodiscard]] std::pair<std::vector<UserPaginateResponse>, std::int64_t>
  get_users_paginate(
      std::int64_t start,
      std::int64_t limit,
      const std::optional<std::string>& user_id = std::nullopt,
      const std::optional<std::string>& name = std::nullopt,
      bool guests = true,
      std::optional<bool> deactivated = std::nullopt,
      std::optional<bool> admins = std::nullopt,
      UserSortOrder order_by = UserSortOrder::NAME,
      pcp::api::Direction direction = pcp::api::Direction::FORWARDS,
      bool approved = true,
      const std::optional<std::vector<std::string>>& not_user_types = std::nullopt,
      bool locked = false);

  // Перегрузка с именем столбца сортировки в виде строки (как `order_by: str`).
  [[nodiscard]] std::pair<std::vector<UserPaginateResponse>, std::int64_t>
  get_users_paginate(
      std::int64_t start,
      std::int64_t limit,
      const std::optional<std::string>& user_id,
      const std::optional<std::string>& name,
      bool guests,
      std::optional<bool> deactivated,
      std::optional<bool> admins,
      std::string_view order_by,
      pcp::api::Direction direction = pcp::api::Direction::FORWARDS,
      bool approved = true,
      const std::optional<std::vector<std::string>>& not_user_types = std::nullopt,
      bool locked = false);

  // Ищет пользователей по подстроке в таблице `users` (перевод DataStore.search_users).
  [[nodiscard]] std::vector<UserSearchRow> search_users(const std::string& term);

  // --- Координация репликации, кэшей, потоков и завершения работы ---

  void process_replication_rows(
      std::string_view stream_name,
      std::string_view instance_name,
      std::int64_t token,
      const std::vector<ReplicationRow>& rows) override;

  void process_replication_position(
      std::string_view stream_name,
      std::string_view instance_name,
      std::int64_t token) override;

  // Пытается инвалидировать кэш по имени во всех компонентных хранилищах.
  bool attempt_to_invalidate_all_substore_caches(
      const std::string& cache_name,
      const std::optional<CacheKey>& key = std::nullopt);

  // Тонкие прокси-методы к StreamWorkerStore для потребителей, включающих
  // controllers.hpp / main/state.hpp (без подключения main/stream.hpp).
  [[nodiscard]] std::int64_t get_room_max_stream_ordering() const;
  [[nodiscard]] pcp::types::RoomStreamToken get_room_max_token() const;
  [[nodiscard]] std::optional<std::string>
  get_last_event_id_in_room_before_stream_ordering(
      const std::string& room_id,
      const pcp::types::RoomStreamToken& end_token);
  [[nodiscard]] const pcp::types::InstanceMapResolver* instance_map_resolver()
      const noexcept;

  // Корректно останавливает все фоновые циклы и освобождает распределённые блокировки.
  void shutdown();

  // ==========================================================================
  // Компонентные хранилища основной базы данных (композиция без ромбов)
  // ==========================================================================

  // События: фоновые обновления, чтение/кэширование, запись (на event writer) и extremities.
  std::shared_ptr<EventsBackgroundUpdatesStore> events_bg_updates;
  std::shared_ptr<EventsWorkerStore> events_worker;
  std::shared_ptr<PersistEventsStore> events;
  std::shared_ptr<EventForwardExtremitiesStore> forward_extremities;

  // Комнаты и членство.
  std::shared_ptr<RoomStore> room;
  std::shared_ptr<RoomMemberStore> roommember;

  // Регистрация, устройства, to-device, сессии и UI Auth.
  std::shared_ptr<RegistrationStore> registration;
  std::shared_ptr<DeviceStore> devices;
  std::shared_ptr<DeviceInboxStore> deviceinbox;
  std::shared_ptr<SessionStore> session;
  std::shared_ptr<UIAuthStore> ui_auth;

  // E2EE-ключи и резервные копии ключей комнат.
  std::shared_ptr<EndToEndKeyStore> e2e_keys;
  std::shared_ptr<EndToEndRoomKeyStore> e2e_room_keys;

  // Федерация событий и потоки комнат.
  std::shared_ptr<EventFederationStore> federation;
  std::shared_ptr<StreamWorkerStore> stream;

  // Уведомления (push actions, правила push, пушеры).
  std::shared_ptr<EventPushActionsStore> push_actions;
  std::shared_ptr<PushRuleStore> push_rules;
  std::shared_ptr<PusherStore> pushers;

  // Квитанции прочтения, присутствие, данные аккаунта, профили, фильтры и теги.
  std::shared_ptr<ReceiptsStore> receipts;
  std::shared_ptr<PresenceStore> presence;
  std::shared_ptr<AccountDataStore> account_data;
  std::shared_ptr<ProfileStore> profile;
  std::shared_ptr<FilteringStore> filtering;
  std::shared_ptr<TagsStore> tags;

  // Каталог пользователей и стирание данных пользователей.
  std::shared_ptr<UserDirectoryStore> user_directory;
  std::shared_ptr<UserErasureStore> user_erasure;

  // Связи событий (relations), полнотекстовый поиск, Sliding Sync и медиа-репозиторий.
  std::shared_ptr<RelationsWorkerStore> relations;
  std::shared_ptr<SearchStore> search;
  std::shared_ptr<SlidingSyncStore> sliding_sync;
  std::shared_ptr<MediaRepositoryStore> media;

  // Сервисы приложений, IP клиентов, статистика, MAU, метрики, планировщик задач и блокировки.
  std::shared_ptr<ApplicationServiceStore> appservice;
  std::shared_ptr<ApplicationServiceTransactionStore> appservice_txns;
  std::shared_ptr<ClientIpStore> client_ips;
  std::shared_ptr<StatsStore> stats;
  std::shared_ptr<MonthlyActiveUsersStore> mau;
  std::shared_ptr<MetricsStore> metrics;
  std::shared_ptr<TaskSchedulerStore> task_scheduler;
  std::shared_ptr<LockStore> locks;

  // Состояние комнат и поток дельт текущего состояния.
  std::shared_ptr<StateStore> state;
  std::shared_ptr<StateDeltasStore> state_deltas;

  // Федеративные транзакции и инвалидация кэшей.
  std::shared_ptr<TransactionStore> transactions;
  std::shared_ptr<CacheInvalidationWorkerStore> cache;

  // Каталог алиасов комнат, отклонения, серверные ключи, подписи и OpenID.
  std::shared_ptr<DirectoryStore> directory;
  std::shared_ptr<RejectionsStore> rejections;
  std::shared_ptr<KeyStore> keys;
  std::shared_ptr<SignatureStore> signatures;
  std::shared_ptr<OpenIdStore> openid;

  // Очистка истории/комнат, цензурирование редакций, флаги экспериментов и объявления сервера.
  std::shared_ptr<PurgeEventsStore> purge;
  std::shared_ptr<CensorEventsStore> censor;
  std::shared_ptr<ExperimentalFeaturesStore> experimental_features;
  std::shared_ptr<ServerAnnouncementsStore> announcements;

  // Хранилища MSC (подписки на треды, sticky-события, отложенные события).
  MscStores msc;

  // Общий потокобезопасный реестр кэшей всех под-сторов DataStore.
  std::shared_ptr<SharedCacheRegistry> shared_cache_registry_;

 private:
  void wire_cross_store_hooks(util::NotifyReplicationCallback notify_replication);

  std::shared_ptr<BackgroundUpdater> background_updater_;
  std::string instance_name_;
  std::string homeserver_instance_id_;
  std::atomic<bool> shutdown_called_{false};
};

// ============================================================================
// Проверка согласованности БД перед обновлением схемы
// (перевод check_database_before_upgrade из main/__init__.py:397-421)
// ============================================================================

void check_database_before_upgrade(Cursor& cur,
                                   const DatabaseEngine& database_engine,
                                   const config::HomeServerConfig& config);

}  // namespace pcp::storage::main
