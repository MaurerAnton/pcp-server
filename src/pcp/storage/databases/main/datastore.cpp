// Реализация главного агрегатора хранилищ основной базы данных PCP Server (`DataStore`)
// и проверки согласованности БД перед обновлением схемы (`check_database_before_upgrade`).
// Перевод synapse/storage/databases/main/__init__.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/storage/databases/main/datastore.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/storage/databases/main/account_data.hpp"
#include "pcp/storage/databases/main/admin_misc_stores.hpp"
#include "pcp/storage/databases/main/appservice_ips_lock.hpp"
#include "pcp/storage/databases/main/deviceinbox.hpp"
#include "pcp/storage/databases/main/devices.hpp"
#include "pcp/storage/databases/main/directory.hpp"
#include "pcp/storage/databases/main/e2e_room_keys.hpp"
#include "pcp/storage/databases/main/end_to_end_keys.hpp"
#include "pcp/storage/databases/main/event_federation.hpp"
#include "pcp/storage/databases/main/event_push_actions.hpp"
#include "pcp/storage/databases/main/events.hpp"
#include "pcp/storage/databases/main/events_bg_updates.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/keys.hpp"
#include "pcp/storage/databases/main/media_repository.hpp"
#include "pcp/storage/databases/main/msc_stores.hpp"
#include "pcp/storage/databases/main/profile_filtering_tags.hpp"
#include "pcp/storage/databases/main/push_rule_pusher.hpp"
#include "pcp/storage/databases/main/receipts_presence.hpp"
#include "pcp/storage/databases/main/registration.hpp"
#include "pcp/storage/databases/main/relations.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/storage/databases/main/search.hpp"
#include "pcp/storage/databases/main/sliding_sync.hpp"
#include "pcp/storage/databases/main/stream.hpp"
#include "pcp/storage/databases/main/transactions_cache.hpp"
#include "pcp/storage/databases/main/user_directory.hpp"

#include <algorithm>
#include <cctype>
#include <iterator>
#include <map>
#include <set>
#include <stdexcept>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>

namespace pcp::storage::main {

namespace {

std::shared_ptr<pcp::logging::Logger> datastore_logger() {
  return pcp::logging::get_logger("synapse.storage.databases.main");
}

// Преобразует ASCII-символы строки в нижний регистр без UB на знаковом char.
std::string to_ascii_lower(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (const char ch : input) {
    out.push_back(
        static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
  }
  return out;
}

// Возвращает безопасное имя SQL-столбца сортировки строго из белого списка
// UserSortOrder для get_users_paginate (перевод UserSortOrder(order_by).value).
std::string_view user_paginate_order_by_column(UserSortOrder order_by) {
  switch (order_by) {
    case UserSortOrder::NAME:
      return "name";
    case UserSortOrder::DISPLAYNAME:
      return "displayname";
    case UserSortOrder::GUEST:
      return "is_guest";
    case UserSortOrder::ADMIN:
      return "admin";
    case UserSortOrder::DEACTIVATED:
      return "deactivated";
    case UserSortOrder::USER_TYPE:
      return "user_type";
    case UserSortOrder::AVATAR_URL:
      return "avatar_url";
    case UserSortOrder::SHADOW_BANNED:
      return "shadow_banned";
    case UserSortOrder::CREATION_TS:
      return "creation_ts";
    case UserSortOrder::LAST_SEEN_TS:
      return "last_seen_ts";
    case UserSortOrder::LOCKED:
      return "locked";
    case UserSortOrder::MEDIA_LENGTH:
    case UserSortOrder::MEDIA_COUNT:
    case UserSortOrder::USER_ID:
      break;
  }
  throw std::invalid_argument(
      "Invalid UserSortOrder for get_users_paginate: " +
      std::string(user_sort_order_to_string(order_by)));
}

// Преобразует политику редакции из pcp::EventRedactBehaviour в
// pcp::events::EventRedactBehaviour для SearchStore -> EventsWorkerStore.
pcp::events::EventRedactBehaviour to_events_redact_behaviour(
    pcp::EventRedactBehaviour behaviour) noexcept {
  switch (behaviour) {
    case pcp::EventRedactBehaviour::AsIs:
      return pcp::events::EventRedactBehaviour::as_is;
    case pcp::EventRedactBehaviour::Redact:
      return pcp::events::EventRedactBehaviour::redact;
    case pcp::EventRedactBehaviour::Block:
      return pcp::events::EventRedactBehaviour::block;
  }
  return pcp::events::EventRedactBehaviour::redact;
}

}  // namespace

// ============================================================================
// UserPaginateResponse
// ============================================================================

pcp::Json UserPaginateResponse::to_json() const {
  pcp::Json obj = pcp::Json::object();
  obj["name"] = name;
  obj["user_type"] =
      user_type.has_value() ? pcp::Json(*user_type) : pcp::Json(nullptr);
  obj["is_guest"] = is_guest;
  obj["admin"] = admin;
  obj["deactivated"] = deactivated;
  obj["shadow_banned"] = shadow_banned;
  obj["displayname"] =
      displayname.has_value() ? pcp::Json(*displayname) : pcp::Json(nullptr);
  obj["avatar_url"] =
      avatar_url.has_value() ? pcp::Json(*avatar_url) : pcp::Json(nullptr);
  obj["creation_ts"] =
      creation_ts.has_value() ? pcp::Json(*creation_ts) : pcp::Json(nullptr);
  obj["approved"] = approved;
  obj["erased"] = erased;
  obj["last_seen_ts"] =
      last_seen_ts.has_value() ? pcp::Json(*last_seen_ts) : pcp::Json(nullptr);
  obj["locked"] = locked;
  return obj;
}

// ============================================================================
// DataStore — конструкторы, связывание хуков и деструктор
// ============================================================================

DataStore::DataStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<BackgroundUpdater> updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication,
    std::string homeserver_instance_id)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   cache_invalidation_stream != nullptr
                       ? std::move(cache_invalidation_stream)
                       : std::make_shared<CacheInvalidationStream>()),
      background_updater_(std::move(updates)),
      instance_name_(config.worker.instance_name),
      homeserver_instance_id_(std::move(homeserver_instance_id)) {
  BackgroundUpdater* updates_raw = background_updater_.get();

  // --- 1. Ядро событий, кэша инвалидации и потоков ---

  EventsWorkerHooks worker_hooks;
  worker_hooks.notify_replication = notify_replication;
  worker_hooks.send_invalidation_to_replication =
      [this](const std::string& cache_name,
             const std::optional<CacheKey>& keys) {
        if (cache != nullptr) {
          cache->send_invalidation_to_replication(cache_name, keys);
        }
      };

  EventsBgUpdatesHooks bg_hooks;
  bg_hooks.get_max_stream_id_in_current_state_deltas = [this]() -> std::int64_t {
    return detail::state_deltas_get_max_stream_id(*this);
  };
  bg_hooks.get_current_state_deltas_for_room_txn =
      [this](LoggingTransaction& txn,
             const std::string& room_id,
             const pcp::types::RoomStreamToken& from_token,
             const std::optional<pcp::types::RoomStreamToken>& to_token) {
        return detail::state_deltas_get_for_room_txn(
            *this, txn, room_id, from_token, to_token);
      };
  bg_hooks.get_last_event_pos_in_room =
      [this](const std::string& room_id,
             const std::optional<std::vector<std::string>>& event_types)
      -> std::optional<
          std::pair<std::string, pcp::types::PersistedEventPosition>> {
    if (stream == nullptr) {
      return std::nullopt;
    }
    return stream->get_last_event_pos_in_room(
        room_id, event_types.value_or(std::vector<std::string>{}));
  };
  bg_hooks.get_room_max_stream_ordering = [this]() -> std::int64_t {
    return get_room_max_stream_ordering();
  };
  bg_hooks.get_current_state_ids =
      [this](const std::string& room_id,
             const pcp::types::StateFilter& state_filter,
             bool /*await_full_state*/)
      -> pcp::types::MutableStateMap<std::string> {
    return detail::state_get_partial_filtered_current_state_ids(
        *this, room_id, state_filter);
  };

  events_bg_updates = std::make_shared<EventsBackgroundUpdatesStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      background_updater_,
      cache_invalidation_stream_,
      std::move(worker_hooks),
      std::move(bg_hooks));
  events_worker = events_bg_updates;

  // TransactionStore наследует TransactionWorkerStore -> CacheInvalidationWorkerStore,
  // поэтому cache разделяет единый экземпляр без дублирования таймеров и генераторов.
  transactions = std::make_shared<TransactionStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      updates_raw,
      notify_replication,
      cache_invalidation_stream_);
  cache = transactions;
  cache->attach_events_stream_cache(&events_worker->events_stream_cache());
  cache->attach_membership_stream_cache(
      &events_worker->membership_stream_cache());

  // StreamWorkerStore разделяет генераторы потоков events и backfill с EventsWorkerStore.
  // Деструктор DataStore гарантирует освобождение stream до events_bg_updates.
  auto shared_stream_id_gen = std::shared_ptr<util::MultiWriterIdGenerator>(
      &events_worker->stream_id_gen(), [](util::MultiWriterIdGenerator*) {});
  auto shared_backfill_id_gen =
      std::shared_ptr<util::BackwardsMultiWriterIdGenerator>(
          &events_worker->backfill_id_gen(),
          [](util::BackwardsMultiWriterIdGenerator*) {});

  stream = std::make_shared<StreamWorkerStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      updates_raw,
      notify_replication,
      std::move(shared_stream_id_gen),
      std::move(shared_backfill_id_gen),
      cache_invalidation_stream_);

  std::weak_ptr<CacheInvalidationWorkerStore> weak_cache = cache;
  forward_extremities = std::make_shared<EventForwardExtremitiesStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      cache_invalidation_stream_,
      [weak_cache](const std::string& cache_name,
                   const std::optional<CacheKey>& keys) {
        if (auto c = weak_cache.lock()) {
          c->send_invalidation_to_replication(cache_name, keys);
        }
      });

  // --- 2. Комнаты, участники, регистрация, устройства и E2EE ---

  room = std::make_shared<RoomStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      cache_invalidation_stream_,
      updates_raw,
      notify_replication);

  roommember = std::make_shared<RoomMemberStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      cache_invalidation_stream_,
      updates_raw,
      homeserver_instance_id_);
  roommember->set_stream_ordering_bounds(
      stream->min_stream_order_on_start(), stream->stream_order_on_start());

  registration = std::make_shared<RegistrationStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      updates_raw,
      cache_invalidation_stream_);

  devices = std::make_shared<DeviceStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      updates_raw,
      notify_replication,
      cache_invalidation_stream_);

  deviceinbox = std::make_shared<DeviceInboxStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      updates_raw,
      notify_replication,
      cache_invalidation_stream_);

  session = std::make_shared<SessionStore>(
      db_pool_, db_conn, clock, config, cache_invalidation_stream_);

  ui_auth = std::make_shared<UIAuthStore>(
      db_pool_, db_conn, clock, config, cache_invalidation_stream_);

  e2e_keys = std::make_shared<EndToEndKeyStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      cache_invalidation_stream_,
      updates_raw,
      notify_replication);

  e2e_room_keys = std::make_shared<EndToEndRoomKeyStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      cache_invalidation_stream_,
      updates_raw);

  // --- 3. Федерация, push-подсистема, квитанции, присутствие и данные аккаунта ---

  federation = std::make_shared<EventFederationStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      updates_raw,
      notify_replication,
      cache_invalidation_stream_);

  push_actions = std::make_shared<EventPushActionsStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      updates_raw,
      &events_worker->stream_id_gen(),
      &events_worker->events_stream_cache(),
      cache_invalidation_stream_,
      notify_replication);

  push_rules = std::make_shared<PushRuleStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      &events_worker->stream_id_gen(),
      cache_invalidation_stream_,
      notify_replication);

  pushers = std::make_shared<PusherStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      updates_raw,
      cache_invalidation_stream_,
      notify_replication);

  receipts = std::make_shared<ReceiptsStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      updates_raw,
      cache_invalidation_stream_,
      notify_replication);

  presence = std::make_shared<PresenceStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      updates_raw,
      cache_invalidation_stream_,
      notify_replication);

  account_data = std::make_shared<AccountDataStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      background_updater_,
      cache_invalidation_stream_,
      notify_replication);

  profile = std::make_shared<ProfileStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      background_updater_,
      cache_invalidation_stream_,
      notify_replication);

  filtering = std::make_shared<FilteringStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      background_updater_,
      cache_invalidation_stream_);

  tags = std::make_shared<TagsStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      background_updater_,
      cache_invalidation_stream_,
      notify_replication);

  // --- 4. Сервисы приложений, каталог пользователей, поиск, Sliding Sync и медиа ---

  appservice = std::make_shared<ApplicationServiceStore>(
      db_pool_, clock, config, db_conn, cache_invalidation_stream_);

  appservice_txns = std::make_shared<ApplicationServiceTransactionStore>(
      db_pool_, clock, config, db_conn, cache_invalidation_stream_);

  user_directory = std::make_shared<UserDirectoryStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      background_updater_,
      cache_invalidation_stream_,
      appservice->get_app_services());

  user_erasure = std::make_shared<UserErasureStore>(
      db_pool_, db_conn, clock, config, cache_invalidation_stream_);

  relations = std::make_shared<RelationsWorkerStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      cache_invalidation_stream_,
      updates_raw);

  search = std::make_shared<SearchStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      cache_invalidation_stream_,
      updates_raw);

  sliding_sync = std::make_shared<SlidingSyncStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      cache_invalidation_stream_,
      updates_raw,
      stream.get());

  media = std::make_shared<MediaRepositoryStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      background_updater_,
      cache_invalidation_stream_);

  // --- 5. IP клиентов, статистика, MAU, метрики, планировщик задач и блокировки ---

  const bool run_bg_loops = config.worker.run_background_tasks;

  client_ips = std::make_shared<ClientIpStore>(
      db_pool_,
      clock,
      config,
      background_updater_,
      run_bg_loops,
      cache_invalidation_stream_);

  stats = std::make_shared<StatsStore>(
      db_pool_,
      clock,
      config,
      background_updater_,
      cache_invalidation_stream_);

  mau = std::make_shared<MonthlyActiveUsersStore>(
      db_pool_,
      clock,
      config,
      db_conn,
      /*initialise_reserved_users_on_start=*/true,
      cache_invalidation_stream_);

  metrics = std::make_shared<MetricsStore>(
      db_pool_,
      clock,
      config,
      db_conn,
      run_bg_loops,
      cache_invalidation_stream_);

  task_scheduler = std::make_shared<TaskSchedulerStore>(
      db_pool_, clock, config, cache_invalidation_stream_);

  locks = std::make_shared<LockStore>(
      db_pool_, clock, config, run_bg_loops, cache_invalidation_stream_);

  // --- 6. Алиасы, отклонения, ключи, подписи, OpenID, админ-хранилища и MSC ---

  directory = std::make_shared<DirectoryStore>(
      db_pool_, db_conn, clock, config, cache_invalidation_stream_);

  rejections = std::make_shared<RejectionsStore>(
      db_pool_, db_conn, clock, config, cache_invalidation_stream_);

  keys = std::make_shared<KeyStore>(
      db_pool_, db_conn, clock, config, cache_invalidation_stream_);

  signatures = std::make_shared<SignatureStore>(
      db_pool_, db_conn, clock, config, cache_invalidation_stream_);

  openid = std::make_shared<OpenIdStore>(
      db_pool_, db_conn, clock, config, cache_invalidation_stream_);

  std::weak_ptr<EventsWorkerStore> weak_events_worker = events_worker;

  PurgeEventsHooks purge_hooks;
  purge_hooks.instance_map_resolver = stream.get();
  purge_hooks.invalidate_get_event_cache_after_txn =
      [weak_events_worker](LoggingTransaction& txn,
                           const std::string& event_id) {
        if (auto ew = weak_events_worker.lock()) {
          ew->invalidate_get_event_cache_after_txn(txn, event_id);
        }
      };

  purge = std::make_shared<PurgeEventsStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      updates_raw,
      std::move(purge_hooks),
      notify_replication,
      cache_invalidation_stream_);
  purge->attach_events_worker_store(events_worker.get());

  CensorEventsHooks censor_hooks;
  censor_hooks.get_event = [weak_events_worker](const std::string& event_id,
                                                bool allow_rejected,
                                                bool allow_none) {
    if (auto ew = weak_events_worker.lock()) {
      return ew->get_event(
          event_id,
          pcp::events::EventRedactBehaviour::as_is,
          /*get_prev_content=*/false,
          allow_rejected,
          allow_none);
    }
    return pcp::events::EventPtr{};
  };
  censor_hooks.invalidate_get_event_cache_after_txn =
      [weak_events_worker](LoggingTransaction& txn,
                           const std::string& event_id) {
        if (auto ew = weak_events_worker.lock()) {
          ew->invalidate_get_event_cache_after_txn(txn, event_id);
        }
      };

  censor = std::make_shared<CensorEventsStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      updates_raw,
      events_worker.get(),
      std::move(censor_hooks),
      notify_replication,
      cache_invalidation_stream_);

  experimental_features = std::make_shared<ExperimentalFeaturesStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      updates_raw,
      notify_replication,
      cache_invalidation_stream_);

  announcements = std::make_shared<ServerAnnouncementsStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      updates_raw,
      notify_replication,
      cache_invalidation_stream_);

  msc.thread_subscriptions = std::make_shared<ThreadSubscriptionsWorkerStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      cache_invalidation_stream_,
      notify_replication);

  msc.sticky_events = std::make_shared<StickyEventsWorkerStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      cache_invalidation_stream_,
      notify_replication);

  msc.delayed_events = std::make_shared<DelayedEventsStore>(
      db_pool_,
      db_conn,
      clock,
      config,
      cache_invalidation_stream_,
      updates_raw);

  // --- 7. Хранилища состояния и дельт (создаются в databases.cpp) ---

  auto state_bundle = detail::create_state_stores_for_datastore(
      *this,
      db_pool_,
      db_conn,
      clock,
      config,
      updates_raw,
      notify_replication,
      cache_invalidation_stream_);
  state = std::move(state_bundle.state);
  state_deltas = std::move(state_bundle.state_deltas);

  // --- 8. Подключение межмодульных колбэков (строго через weak_ptr без циклов) ---

  wire_cross_store_hooks(notify_replication);
  detail::wire_state_dependent_callbacks(*this);

  // --- 9. PersistEventsStore (только для процессов-писателей событий) ---

  const bool is_event_writer =
      std::ranges::find(config.worker.writers.events, instance_name_) !=
      config.worker.writers.events.end();
  if (is_event_writer) {
    PersistEventsHooks persist_hooks;
    std::weak_ptr<SearchStore> weak_search = search;
    std::weak_ptr<StickyEventsWorkerStore> weak_sticky = msc.sticky_events;
    std::weak_ptr<DeviceStore> weak_devices = devices;
    std::weak_ptr<ProfileStore> weak_profile = profile;
    std::weak_ptr<RoomMemberStore> weak_roommember = roommember;
    std::weak_ptr<StreamWorkerStore> weak_stream = stream;

    persist_hooks.prefill_state_group_for_event =
        [this](const std::string& event_id,
               std::optional<std::int64_t> state_group) {
          detail::state_prefill_state_group_for_event(
              *this, event_id, state_group);
        };

    persist_hooks.store_search_entries_txn =
        [weak_search](LoggingTransaction& txn,
                      const std::vector<SearchEntry>& entries) {
          if (auto s = weak_search.lock()) {
            s->store_search_entries_txn(txn, entries);
          }
        };

    persist_hooks.compute_sticky_events_to_un_soft_fail =
        [weak_sticky](
            const std::string& room_id,
            const std::vector<pcp::events::EventPersistencePair>&
                events_and_contexts,
            const DeltaState& state_delta_for_room)
        -> std::unordered_set<std::string> {
      auto sticky = weak_sticky.lock();
      if (!sticky) {
        return {};
      }
      StickyDeltaState sticky_delta;
      sticky_delta.to_delete = state_delta_for_room.to_delete;
      sticky_delta.to_insert = state_delta_for_room.to_insert;
      sticky_delta.no_longer_in_room = state_delta_for_room.no_longer_in_room;
      const auto ids = sticky->compute_sticky_events_to_un_soft_fail(
          room_id, events_and_contexts, sticky_delta);
      return std::unordered_set<std::string>(ids.begin(), ids.end());
    };

    persist_hooks.insert_sticky_events_txn =
        [weak_sticky](LoggingTransaction& txn,
                      const std::vector<pcp::events::EventPtr>& evs) {
          if (auto sticky = weak_sticky.lock()) {
            sticky->insert_sticky_events_txn(txn, evs);
          }
        };

    persist_hooks.delete_sticky_events_txn =
        [weak_sticky](LoggingTransaction& txn,
                      const std::unordered_set<std::string>& event_ids) {
          if (auto sticky = weak_sticky.lock()) {
            std::vector<std::string> vec(event_ids.begin(), event_ids.end());
            sticky->delete_sticky_events_txn(txn, vec);
          }
        };

    persist_hooks.un_soft_fail_sticky_events_txn =
        [weak_sticky](LoggingTransaction& txn,
                      const std::unordered_set<std::string>& event_ids) {
          if (auto sticky = weak_sticky.lock()) {
            std::set<std::string> ids(event_ids.begin(), event_ids.end());
            sticky->un_soft_fail_sticky_events_txn(txn, ids);
          }
        };

    persist_hooks.mark_backlogged_sticky_events_for_newly_joined_servers_txn =
        [weak_sticky](LoggingTransaction& txn,
                      const std::string& room_id,
                      const std::unordered_set<std::string>& destinations) {
          if (auto sticky = weak_sticky.lock()) {
            std::set<std::string> dests(
                destinations.begin(), destinations.end());
            sticky->mark_backlogged_sticky_events_for_newly_joined_servers_txn(
                txn, room_id, dests);
          }
        };

    persist_hooks.handle_potentially_left_users_txn =
        [weak_devices](LoggingTransaction& txn,
                       const std::unordered_set<std::string>& remote_users) {
          if (auto dev = weak_devices.lock()) {
            std::set<std::string> users(
                remote_users.begin(), remote_users.end());
            dev->handle_potentially_left_users_txn(txn, users);
          }
        };

    persist_hooks.record_profile_updates_for_user_joined_room_txn =
        [weak_profile](LoggingTransaction& txn,
                       const std::string& room_id,
                       const std::unordered_set<std::string>& joined_users) {
          if (auto prof = weak_profile.lock()) {
            std::set<std::string> users(
                joined_users.begin(), joined_users.end());
            prof->record_profile_updates_for_user_joined_room_txn(
                txn, room_id, users);
          }
        };

    persist_hooks.record_profile_updates_txn =
        [weak_profile](LoggingTransaction& txn,
                       const std::unordered_set<std::string>& users,
                       pcp::api::ProfileUpdateAction action,
                       const std::vector<std::string>& field_names,
                       const std::unordered_set<std::string>& target_users) {
          if (auto prof = weak_profile.lock()) {
            std::set<std::string> users_set(users.begin(), users.end());
            std::optional<std::set<std::string>> targets;
            if (!target_users.empty()) {
              targets.emplace(target_users.begin(), target_users.end());
            }
            (void)prof->record_profile_updates_txn(
                txn, users_set, action, field_names, targets);
          }
        };

    persist_hooks.do_users_share_a_room_txn =
        [weak_roommember](LoggingTransaction& txn,
                          const std::string& user_id,
                          const std::unordered_set<std::string>& other_user_ids)
        -> std::unordered_map<std::string, std::string> {
      auto rm = weak_roommember.lock();
      if (!rm || other_user_ids.empty()) {
        return {};
      }
      std::vector<std::string> others(
          other_user_ids.begin(), other_user_ids.end());
      const auto shared = rm->do_users_share_a_room_txn(txn, user_id, others);
      std::unordered_map<std::string, std::string> out;
      for (const auto& [other_uid, shares] : shared) {
        if (shares) {
          out.emplace(other_uid, std::string{});
        }
      }
      return out;
    };

    persist_hooks.get_partial_filtered_current_state_ids =
        [this](const std::string& room_id,
               const pcp::types::StateFilter& state_filter) {
          return detail::state_get_partial_filtered_current_state_ids(
              *this, room_id, state_filter);
        };

    persist_hooks.get_last_event_pos_in_room =
        [weak_stream](const std::string& room_id,
                      const std::optional<std::vector<std::string>>& event_types)
        -> std::optional<
            std::pair<std::string, pcp::types::PersistedEventPosition>> {
      if (auto st = weak_stream.lock()) {
        return st->get_last_event_pos_in_room(
            room_id, event_types.value_or(std::vector<std::string>{}));
      }
      return std::nullopt;
    };

    persist_hooks.get_users_in_room_txn =
        [weak_roommember](LoggingTransaction& txn,
                          const std::string& room_id) -> std::vector<std::string> {
      if (auto rm = weak_roommember.lock()) {
        return rm->get_users_in_room_txn(txn, room_id);
      }
      return {};
    };

    events = std::make_shared<PersistEventsStore>(
        db_pool_, *events_worker, clock, config, std::move(persist_hooks));
  }

  // Подключаем единый SharedCacheRegistry ко всем под-сторам, чтобы кросс-сторовые
  // вызовы attempt_to_invalidate_cache / invalidate_state_caches находили кэши
  // в любом другом под-сторе (как при множественном наследовании в Python Synapse).
  shared_cache_registry_ = std::make_shared<SharedCacheRegistry>();
  attach_shared_cache_registry(shared_cache_registry_);

  auto attach_if_store = [this](const auto& ptr) {
    if constexpr (std::is_base_of_v<
                      SQLBaseStore,
                      std::remove_cv_t<std::remove_reference_t<decltype(*ptr)>>>) {
      if (ptr != nullptr) {
        ptr->attach_shared_cache_registry(shared_cache_registry_);
      }
    }
  };

  attach_if_store(events_bg_updates);
  attach_if_store(events_worker);
  attach_if_store(events);
  attach_if_store(forward_extremities);
  attach_if_store(room);
  attach_if_store(roommember);
  attach_if_store(registration);
  attach_if_store(devices);
  attach_if_store(deviceinbox);
  attach_if_store(session);
  attach_if_store(ui_auth);
  attach_if_store(e2e_keys);
  attach_if_store(e2e_room_keys);
  attach_if_store(federation);
  attach_if_store(stream);
  attach_if_store(push_actions);
  attach_if_store(push_rules);
  attach_if_store(pushers);
  attach_if_store(receipts);
  attach_if_store(presence);
  attach_if_store(account_data);
  attach_if_store(profile);
  attach_if_store(filtering);
  attach_if_store(tags);
  attach_if_store(user_directory);
  attach_if_store(user_erasure);
  attach_if_store(relations);
  attach_if_store(search);
  attach_if_store(sliding_sync);
  attach_if_store(media);
  attach_if_store(appservice);
  attach_if_store(appservice_txns);
  attach_if_store(client_ips);
  attach_if_store(stats);
  attach_if_store(mau);
  attach_if_store(metrics);
  attach_if_store(task_scheduler);
  attach_if_store(locks);
  attach_if_store(transactions);
  attach_if_store(cache);
  attach_if_store(directory);
  attach_if_store(rejections);
  attach_if_store(keys);
  attach_if_store(signatures);
  attach_if_store(openid);
  attach_if_store(purge);
  attach_if_store(censor);
  attach_if_store(experimental_features);
  attach_if_store(announcements);
  attach_if_store(msc.thread_subscriptions);
  attach_if_store(msc.sticky_events);
  attach_if_store(msc.delayed_events);

  // Повторно привязываем state / state_deltas (их полные типы видны в databases.cpp).
  detail::wire_state_dependent_callbacks(*this);
}

DataStore::DataStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<BackgroundUpdater> updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication,
    std::string homeserver_instance_id)
    : DataStore(std::move(database),
                /*db_conn=*/nullptr,
                clock,
                config,
                std::move(updates),
                std::move(cache_invalidation_stream),
                std::move(notify_replication),
                std::move(homeserver_instance_id)) {}

DataStore::~DataStore() {
  shutdown();

  // Освобождаем зависимые хранилища в обратном порядке, чтобы stream /
  // push_actions / push_rules / events / purge / censor / sliding_sync
  // разрушились строго раньше events_bg_updates и stream.
  events.reset();
  censor.reset();
  purge.reset();
  sliding_sync.reset();
  push_actions.reset();
  push_rules.reset();
  pushers.reset();
  msc.delayed_events.reset();
  msc.sticky_events.reset();
  msc.thread_subscriptions.reset();
  state.reset();
  state_deltas.reset();
  search.reset();
  relations.reset();
  signatures.reset();
  stats.reset();
  appservice_txns.reset();
  appservice.reset();
  client_ips.reset();
  mau.reset();
  metrics.reset();
  task_scheduler.reset();
  locks.reset();
  e2e_keys.reset();
  e2e_room_keys.reset();
  devices.reset();
  deviceinbox.reset();
  session.reset();
  ui_auth.reset();
  registration.reset();
  roommember.reset();
  room.reset();
  receipts.reset();
  presence.reset();
  account_data.reset();
  profile.reset();
  filtering.reset();
  tags.reset();
  user_directory.reset();
  user_erasure.reset();
  media.reset();
  federation.reset();
  directory.reset();
  rejections.reset();
  keys.reset();
  openid.reset();
  experimental_features.reset();
  announcements.reset();
  forward_extremities.reset();
  stream.reset();
  cache.reset();
  transactions.reset();
  events_worker.reset();
  events_bg_updates.reset();
}

void DataStore::wire_cross_store_hooks(
    util::NotifyReplicationCallback /*notify_replication*/) {
  std::weak_ptr<EventsWorkerStore> weak_events = events_worker;
  std::weak_ptr<RoomMemberStore> weak_roommember = roommember;
  std::weak_ptr<MonthlyActiveUsersStore> weak_mau = mau;
  std::weak_ptr<DeviceStore> weak_devices = devices;

  // RoomMemberStore: ускорение чтения членств через локальный кэш событий.
  roommember->set_local_event_cache_lookup(
      [weak_events](const std::vector<std::string>& event_ids)
          -> std::unordered_map<std::string, pcp::events::EventPtr> {
        std::unordered_map<std::string, pcp::events::EventPtr> out;
        auto ew = weak_events.lock();
        if (!ew) {
          return out;
        }
        for (const auto& ev_id : event_ids) {
          auto entry = ew->get_event_from_local_cache_only(
              ev_id, /*update_metrics=*/false);
          if (entry.has_value() && entry->event != nullptr) {
            out.emplace(ev_id, entry->event);
          }
        }
        return out;
      });

  // ApplicationServiceStore: список локальных участников комнаты.
  appservice->set_local_users_in_room_provider(
      [weak_roommember](const std::string& room_id,
                        std::function<void()> /*on_invalidate*/)
          -> std::vector<std::string> {
        if (auto rm = weak_roommember.lock()) {
          return rm->get_local_users_in_room(room_id);
        }
        return {};
      });

  // ApplicationServiceTransactionStore: пакетная загрузка событий по event_id.
  appservice_txns->set_events_by_ids_provider(
      [weak_events](const std::vector<std::string>& event_ids)
          -> std::vector<pcp::events::EventPtr> {
        if (auto ew = weak_events.lock()) {
          return ew->get_events_as_list(event_ids);
        }
        return {};
      });

  // ClientIpStore: обновление таблицы MAU при записи клиентского IP.
  client_ips->set_populate_mau_callback(
      [weak_mau](const std::string& user_id) {
        if (auto m = weak_mau.lock()) {
          m->populate_monthly_active_users(user_id);
        }
      });

  // EndToEndKeyStore: текущий токен потока списков устройств.
  e2e_keys->set_device_stream_token_provider(
      [weak_devices]() -> pcp::types::MultiWriterStreamToken {
        if (auto dev = weak_devices.lock()) {
          return dev->get_device_stream_token();
        }
        return pcp::types::MultiWriterStreamToken{};
      });

  // SignatureStore: загрузка неотредактированных (включая rejected) событий.
  signatures->set_event_fetcher(
      [weak_events](const std::vector<std::string>& event_ids)
          -> std::map<std::string, pcp::events::EventPtr> {
        std::map<std::string, pcp::events::EventPtr> out;
        auto ew = weak_events.lock();
        if (!ew) {
          return out;
        }
        auto fetched = ew->get_events(
            event_ids,
            pcp::events::EventRedactBehaviour::as_is,
            /*get_prev_content=*/false,
            /*allow_rejected=*/true);
        for (auto& [id, ev] : fetched) {
          out.emplace(id, std::move(ev));
        }
        return out;
      });

  // RelationsWorkerStore: загрузка событий через EventsWorkerStore.
  relations->set_events_fetcher(
      [weak_events](const std::vector<std::string>& event_ids)
          -> std::unordered_map<std::string, pcp::events::EventPtr> {
        if (auto ew = weak_events.lock()) {
          return ew->get_events(event_ids);
        }
        return {};
      });

  // SearchStore: загрузка списка событий с учётом политики редакции.
  search->set_events_fetcher(
      [weak_events](const std::vector<std::string>& event_ids,
                    pcp::EventRedactBehaviour redact_behaviour)
          -> std::vector<pcp::events::EventPtr> {
        if (auto ew = weak_events.lock()) {
          return ew->get_events_as_list(
              event_ids, to_events_redact_behaviour(redact_behaviour));
        }
        return {};
      });

  // StatsStore: загрузка событий для пересчёта статистики комнат.
  stats->set_events_map_provider(
      [weak_events](const std::vector<std::string>& event_ids)
          -> std::map<std::string, pcp::events::EventPtr> {
        std::map<std::string, pcp::events::EventPtr> out;
        auto ew = weak_events.lock();
        if (!ew) {
          return out;
        }
        auto fetched = ew->get_events(event_ids);
        for (auto& [id, ev] : fetched) {
          out.emplace(id, std::move(ev));
        }
        return out;
      });

  // StickyEventsWorkerStore: загрузка событий и инвалидация кэша событий.
  msc.sticky_events->set_get_events_callback(
      [weak_events](const std::vector<std::string>& event_ids,
                    bool allow_rejected)
          -> std::unordered_map<std::string, pcp::events::EventPtr> {
        if (auto ew = weak_events.lock()) {
          return ew->get_events(
              event_ids,
              pcp::events::EventRedactBehaviour::redact,
              /*get_prev_content=*/false,
              allow_rejected);
        }
        return {};
      });

  msc.sticky_events->set_invalidate_event_cache_after_txn_callback(
      [weak_events](LoggingTransaction& txn, const std::string& event_id) {
        if (auto ew = weak_events.lock()) {
          ew->invalidate_get_event_cache_after_txn(txn, event_id);
        }
      });
}

void DataStore::shutdown() {
  if (shutdown_called_.exchange(true, std::memory_order_acq_rel)) {
    return;
  }

  if (censor != nullptr) {
    censor->shutdown();
  }
  if (client_ips != nullptr) {
    client_ips->shutdown();
  }
  if (locks != nullptr) {
    locks->on_shutdown();
  }
  if (metrics != nullptr) {
    metrics->shutdown();
  }
}

// ============================================================================
// DataStore::get_users_paginate (synapse/storage/databases/main/__init__.py:183-354)
// ============================================================================

std::pair<std::vector<UserPaginateResponse>, std::int64_t>
DataStore::get_users_paginate(
    std::int64_t start,
    std::int64_t limit,
    const std::optional<std::string>& user_id,
    const std::optional<std::string>& name,
    bool guests,
    std::optional<bool> deactivated,
    std::optional<bool> admins,
    UserSortOrder order_by,
    pcp::api::Direction direction,
    bool approved,
    const std::optional<std::vector<std::string>>& not_user_types,
    bool locked) {
  const std::string_view order_by_column =
      user_paginate_order_by_column(order_by);
  const std::string_view order =
      (direction == pcp::api::Direction::BACKWARDS) ? "DESC" : "ASC";

  return db_pool_->run_interaction(
      "get_users_paginate_txn",
      [&](LoggingTransaction& txn)
          -> std::pair<std::vector<UserPaginateResponse>, std::int64_t> {
        std::vector<std::string> filters;
        SqlParams args;

        // `name` в БД уже хранится в нижнем регистре.
        if (name.has_value() && !name->empty()) {
          const std::string lowered = to_ascii_lower(*name);
          filters.emplace_back("(name LIKE ? OR LOWER(displayname) LIKE ?)");
          args.emplace_back("@%" + lowered + "%:%");
          args.emplace_back("%" + lowered + "%");
        } else if (user_id.has_value() && !user_id->empty()) {
          filters.emplace_back("name LIKE ?");
          args.emplace_back("%" + to_ascii_lower(*user_id) + "%");
        }

        if (!guests) {
          filters.emplace_back("is_guest = 0");
        }

        if (deactivated.has_value()) {
          if (*deactivated) {
            filters.emplace_back("deactivated = 1");
          } else {
            filters.emplace_back("deactivated = 0");
          }
        }

        if (!locked) {
          filters.emplace_back("locked IS FALSE");
        }

        if (admins.has_value()) {
          if (*admins) {
            filters.emplace_back("admin = 1");
          } else {
            filters.emplace_back("admin = 0");
          }
        }

        if (!approved) {
          // Значения NULL для столбца approved игнорируются, так как они
          // относятся к пользователям, созданным до введения модерации.
          filters.emplace_back("approved IS FALSE");
        }

        if (not_user_types.has_value() && !not_user_types->empty()) {
          if (not_user_types->size() == 1 && (*not_user_types)[0].empty()) {
            // Исключаем только пользователей с NULL user_type.
            filters.emplace_back("user_type IS NOT NULL");
          } else {
            bool not_user_types_has_empty = false;
            std::vector<std::string> not_user_types_without_empty;
            not_user_types_without_empty.reserve(not_user_types->size());

            for (const auto& not_user_type : *not_user_types) {
              if (not_user_type.empty()) {
                not_user_types_has_empty = true;
              } else {
                not_user_types_without_empty.push_back(not_user_type);
              }
            }

            if (not_user_types_without_empty.empty()) {
              // Все элементы были пустыми строками -> исключаем NULL user_type.
              filters.emplace_back("u.user_type IS NOT NULL");
            } else {
              auto [not_user_type_clause, not_user_type_args] =
                  make_in_list_sql_clause(
                      database_engine(),
                      "u.user_type",
                      not_user_types_without_empty);

              if (not_user_types_has_empty) {
                // Значения NULL также должны быть исключены:
                // `NOT (u.user_type IN (...))` для NULL даёт UNKNOWN (отсекается).
                filters.emplace_back("NOT (" + not_user_type_clause + ")");
              } else {
                // Значения NULL НЕ должны исключаться — добавляем явный предикат.
                filters.emplace_back(
                    "(NOT (" + not_user_type_clause + ") OR u.user_type IS NULL)");
              }

              args.insert(args.end(),
                          std::make_move_iterator(not_user_type_args.begin()),
                          std::make_move_iterator(not_user_type_args.end()));
            }
          }
        }

        std::string where_clause;
        if (!filters.empty()) {
          where_clause = "WHERE ";
          for (std::size_t i = 0; i < filters.size(); ++i) {
            if (i > 0) {
              where_clause += " AND ";
            }
            where_clause += filters[i];
          }
        }

        const std::string sql_base =
            " FROM users as u"
            " LEFT JOIN profiles AS p ON u.name = p.full_user_id"
            " LEFT JOIN erased_users AS eu ON u.name = eu.user_id"
            " LEFT JOIN ("
            "     SELECT user_id, MAX(last_seen) AS last_seen_ts"
            "     FROM devices GROUP BY user_id"
            " ) lsd ON u.name = lsd.user_id"
            " LEFT JOIN ("
            "     SELECT user_id, MAX(last_seen) AS last_seen_ts"
            "     FROM user_ips GROUP BY user_id"
            " ) lsi ON u.name = lsi.user_id " +
            where_clause;

        const std::string count_sql =
            "SELECT COUNT(*) as total_users" + sql_base;
        txn.execute(count_sql, args);
        const auto count_row = txn.fetchone();
        const std::int64_t count =
            (count_row.has_value() && !count_row->empty() &&
             !sql_is_null((*count_row)[0]))
                ? sql_as_int((*count_row)[0])
                : 0;

        std::string select_sql =
            "SELECT name, user_type, is_guest, admin, deactivated, shadow_banned,"
            " displayname, avatar_url, creation_ts * 1000 as creation_ts, approved,"
            " eu.user_id is not null as erased,"
            " COALESCE(lsd.last_seen_ts, lsi.last_seen_ts) as last_seen_ts, locked" +
            sql_base + " ORDER BY ";
        select_sql.append(order_by_column);
        select_sql.push_back(' ');
        select_sql.append(order);
        select_sql.append(", u.name ASC LIMIT ? OFFSET ?");

        args.emplace_back(limit);
        args.emplace_back(start);

        txn.execute(select_sql, args);
        const auto rows = txn.fetchall();

        std::vector<UserPaginateResponse> users;
        users.reserve(rows.size());
        for (const auto& row : rows) {
          if (row.size() < 13) {
            continue;
          }
          UserPaginateResponse item;
          item.name = sql_as_str(row[0]);
          item.user_type = sql_as_opt_str(row[1]);
          item.is_guest = !sql_is_null(row[2]) && sql_as_bool(row[2]);
          item.admin = !sql_is_null(row[3]) && sql_as_bool(row[3]);
          item.deactivated = !sql_is_null(row[4]) && sql_as_bool(row[4]);
          item.shadow_banned = !sql_is_null(row[5]) && sql_as_bool(row[5]);
          item.displayname = sql_as_opt_str(row[6]);
          item.avatar_url = sql_as_opt_str(row[7]);
          item.creation_ts = sql_as_opt_int(row[8]);
          item.approved = !sql_is_null(row[9]) && sql_as_bool(row[9]);
          item.erased = !sql_is_null(row[10]) && sql_as_bool(row[10]);
          item.last_seen_ts = sql_as_opt_int(row[11]);
          item.locked = !sql_is_null(row[12]) && sql_as_bool(row[12]);
          users.push_back(std::move(item));
        }

        return {std::move(users), count};
      });
}

std::pair<std::vector<UserPaginateResponse>, std::int64_t>
DataStore::get_users_paginate(
    std::int64_t start,
    std::int64_t limit,
    const std::optional<std::string>& user_id,
    const std::optional<std::string>& name,
    bool guests,
    std::optional<bool> deactivated,
    std::optional<bool> admins,
    std::string_view order_by,
    pcp::api::Direction direction,
    bool approved,
    const std::optional<std::vector<std::string>>& not_user_types,
    bool locked) {
  const auto parsed = user_sort_order_from_string(order_by);
  if (!parsed.has_value()) {
    throw std::invalid_argument(
        "Unknown UserSortOrder value: '" + std::string(order_by) + "'");
  }
  return get_users_paginate(start,
                            limit,
                            user_id,
                            name,
                            guests,
                            deactivated,
                            admins,
                            *parsed,
                            direction,
                            approved,
                            not_user_types,
                            locked);
}

// ============================================================================
// DataStore::search_users (synapse/storage/databases/main/__init__.py:356-394)
// ============================================================================

std::vector<UserSearchRow> DataStore::search_users(const std::string& term) {
  return db_pool_->run_interaction(
      "search_users",
      [&term](LoggingTransaction& txn) -> std::vector<UserSearchRow> {
        const std::string search_term = "%" + term + "%";
        txn.execute(
            "SELECT name, password_hash, is_guest, admin, user_type "
            "FROM users "
            "WHERE name LIKE ?",
            SqlParams{search_term});

        const auto rows = txn.fetchall();
        std::vector<UserSearchRow> results;
        results.reserve(rows.size());
        for (const auto& row : rows) {
          if (row.size() < 5) {
            continue;
          }
          UserSearchRow item;
          item.name = sql_as_str(row[0]);
          item.password_hash = sql_as_opt_str(row[1]);
          item.is_guest = !sql_is_null(row[2]) && sql_as_bool(row[2]);
          item.admin = !sql_is_null(row[3]) && sql_as_bool(row[3]);
          item.user_type = sql_as_opt_str(row[4]);
          results.push_back(std::move(item));
        }
        return results;
      });
}

// ============================================================================
// Координация репликации, кэшей и потоковые прокси-методы
// ============================================================================

void DataStore::process_replication_rows(
    std::string_view stream_name,
    std::string_view instance_name,
    std::int64_t token,
    const std::vector<ReplicationRow>& rows) {
  auto forward = [&](const auto& store_ptr) {
    if (store_ptr != nullptr) {
      store_ptr->process_replication_rows(
          stream_name, instance_name, token, rows);
    }
  };

  // Сначала инвалидируем кэши во всех задействованных хранилищах.
  forward(cache);
  forward(events_worker);
  forward(room);
  forward(roommember);
  forward(devices);
  forward(deviceinbox);
  forward(e2e_keys);
  forward(push_actions);
  forward(push_rules);
  forward(pushers);
  forward(receipts);
  forward(presence);
  forward(account_data);
  forward(profile);
  forward(tags);
  forward(registration);
  forward(sliding_sync);
  forward(msc.thread_subscriptions);
  forward(msc.sticky_events);

  detail::state_process_replication_rows(
      *this, stream_name, instance_name, token, rows);
}

void DataStore::process_replication_position(std::string_view stream_name,
                                             std::string_view instance_name,
                                             std::int64_t token) {
  auto forward = [&](const auto& store_ptr) {
    if (store_ptr != nullptr) {
      store_ptr->process_replication_position(
          stream_name, instance_name, token);
    }
  };

  // Продвигаем генераторы потоковых позиций после обработки строк.
  forward(cache);
  forward(events_worker);
  forward(stream);
  forward(room);
  forward(devices);
  forward(deviceinbox);
  forward(push_actions);
  forward(push_rules);
  forward(pushers);
  forward(receipts);
  forward(presence);
  forward(account_data);
  forward(profile);
  forward(tags);
  forward(msc.thread_subscriptions);
  forward(msc.sticky_events);

  detail::state_process_replication_position(
      *this, stream_name, instance_name, token);
}

bool DataStore::attempt_to_invalidate_all_substore_caches(
    const std::string& cache_name,
    const std::optional<CacheKey>& key) {
  bool invalidated = SQLBaseStore::attempt_to_invalidate_cache(cache_name, key);

  auto try_store = [&](const auto& store_ptr) {
    if (store_ptr != nullptr &&
        store_ptr->attempt_to_invalidate_cache(cache_name, key)) {
      invalidated = true;
    }
  };

  try_store(events_worker);
  try_store(forward_extremities);
  try_store(room);
  try_store(roommember);
  try_store(registration);
  try_store(devices);
  try_store(deviceinbox);
  try_store(session);
  try_store(ui_auth);
  try_store(e2e_keys);
  try_store(e2e_room_keys);
  try_store(federation);
  try_store(stream);
  try_store(push_actions);
  try_store(push_rules);
  try_store(pushers);
  try_store(receipts);
  try_store(presence);
  try_store(account_data);
  try_store(profile);
  try_store(filtering);
  try_store(tags);
  try_store(user_directory);
  try_store(user_erasure);
  try_store(relations);
  try_store(search);
  try_store(sliding_sync);
  try_store(media);
  try_store(appservice);
  try_store(appservice_txns);
  try_store(client_ips);
  try_store(stats);
  try_store(mau);
  try_store(metrics);
  try_store(task_scheduler);
  try_store(locks);
  try_store(cache);
  try_store(directory);
  try_store(rejections);
  try_store(keys);
  try_store(signatures);
  try_store(openid);
  try_store(purge);
  try_store(censor);
  try_store(experimental_features);
  try_store(announcements);
  try_store(msc.thread_subscriptions);
  try_store(msc.sticky_events);
  try_store(msc.delayed_events);

  if (detail::state_attempt_to_invalidate_cache(*this, cache_name, key)) {
    invalidated = true;
  }

  return invalidated;
}

std::int64_t DataStore::get_room_max_stream_ordering() const {
  if (stream != nullptr) {
    return stream->get_room_max_stream_ordering();
  }
  if (events_worker != nullptr) {
    return events_worker->stream_id_gen().get_current_token();
  }
  return 0;
}

pcp::types::RoomStreamToken DataStore::get_room_max_token() const {
  if (stream != nullptr) {
    return stream->get_room_max_token();
  }
  return pcp::types::RoomStreamToken(
      get_room_max_stream_ordering(), std::nullopt);
}

std::optional<std::string>
DataStore::get_last_event_id_in_room_before_stream_ordering(
    const std::string& room_id,
    const pcp::types::RoomStreamToken& end_token) {
  if (stream != nullptr) {
    return stream->get_last_event_id_in_room_before_stream_ordering(
        room_id, end_token);
  }
  return std::nullopt;
}

const pcp::types::InstanceMapResolver* DataStore::instance_map_resolver()
    const noexcept {
  return stream.get();
}

// ============================================================================
// check_database_before_upgrade (synapse/storage/databases/main/__init__.py:397-421)
// ============================================================================

void check_database_before_upgrade(Cursor& cur,
                                   const DatabaseEngine& /*database_engine*/,
                                   const config::HomeServerConfig& config) {
  auto log = datastore_logger();
  log->info("Checking database for consistency with configuration...");

  // Если в БД уже есть пользователи, убеждаемся, что их домен совпадает с
  // настроенным `server_name` (менять server_name после инициализации нельзя).
  cur.execute("SELECT name FROM users LIMIT 1");
  const auto rows = cur.fetchall();
  if (rows.empty() || rows[0].empty() || sql_is_null(rows[0][0])) {
    return;
  }

  const std::string user_domain =
      pcp::types::get_domain_from_id(sql_as_str(rows[0][0]));
  if (user_domain == config.server.server_name) {
    return;
  }

  throw std::runtime_error(
      "Found users in database not native to " + config.server.server_name +
      "!\nYou cannot change a synapse server_name after it's been configured");
}

}  // namespace pcp::storage::main
