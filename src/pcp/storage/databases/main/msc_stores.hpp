#pragma once

// Хранилища экспериментальных и современных MSC-подсистем Matrix Synapse:
// - ThreadSubscriptionsWorkerStore / ThreadSubscriptionsStore (MSC4306 / MSC4308,
//   перевод synapse/storage/databases/main/thread_subscriptions.py)
// - StickyEventsWorkerStore / StickyEventsStore (MSC4354 / MSC4480,
//   перевод synapse/storage/databases/main/sticky_events.py)
// - DelayedEventsStore (MSC4140,
//   перевод synapse/storage/databases/main/delayed_events.py)
// Перевод Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/event_auth.hpp"
#include "pcp/events/builder.hpp"
#include "pcp/events/event.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/util/id_generators.hpp"
#include "pcp/types/state.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/caches/lrucache.hpp"
#include "pcp/util/caches/specialized_caches.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"

#include <atomic>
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
#include <variant>
#include <vector>

namespace pcp::storage::main {

// ============================================================================
// Часть 1: Подписки на треды (MSC4306 / MSC4308, thread_subscriptions.py)
// ============================================================================

inline constexpr std::string_view THREAD_SUBSCRIPTIONS_STREAM_NAME =
    "thread_subscriptions";

// Информация об активной подписке пользователя на тред (ThreadSubscription).
struct ThreadSubscription {
  // true, если подписка создана автоматически; false — вручную пользователем.
  bool automatic = false;

  [[nodiscard]] bool operator==(const ThreadSubscription&) const noexcept =
      default;
};

// Маркерный тип возврата: автоматическая подписка пропущена из-за конфликта
// с более поздней отпиской (AutomaticSubscriptionConflicted).
struct AutomaticSubscriptionConflicted {
  [[nodiscard]] bool operator==(
      const AutomaticSubscriptionConflicted&) const noexcept = default;
};

// Результат `subscribe_user_to_thread`:
// - std::monostate — подписка уже существует и изменений в БД не потребовалось;
// - int64_t — выделенный stream_id обновления;
// - AutomaticSubscriptionConflicted — автоподписка отклонена из-за отписки.
using ThreadSubscriptionResult =
    std::variant<std::monostate, int64_t, AutomaticSubscriptionConflicted>;

// Строка обновлений потока подписок на треды (результат `get_updated_thread_subscriptions`).
struct ThreadSubscriptionStreamUpdate {
  int64_t stream_id = 0;
  std::string user_id;
  std::string room_id;
  std::string thread_root_event_id;

  [[nodiscard]] bool operator==(
      const ThreadSubscriptionStreamUpdate&) const = default;
};

// Обновление подписки конкретного пользователя (результат
// `get_latest_updated_thread_subscriptions_for_user`).
struct UserThreadSubscriptionUpdate {
  int64_t stream_id = 0;
  std::string room_id;
  std::string thread_root_event_id;
  bool subscribed = false;
  // Заполнено только когда subscribed == true; при отписке — std::nullopt.
  std::optional<bool> automatic;

  [[nodiscard]] bool operator==(
      const UserThreadSubscriptionUpdate&) const = default;
};

// Хранилище подписок пользователей на треды (ThreadSubscriptionsWorkerStore).
class ThreadSubscriptionsWorkerStore
    : public virtual pcp::storage::SQLBaseStore {
 public:
  ThreadSubscriptionsWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr,
      pcp::storage::util::NotifyReplicationCallback notify_replication = {});

  ThreadSubscriptionsWorkerStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr,
      pcp::storage::util::NotifyReplicationCallback notify_replication = {});

  ThreadSubscriptionsWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr,
      pcp::storage::util::NotifyReplicationCallback notify_replication = {});

  ~ThreadSubscriptionsWorkerStore() override = default;

  // Инвалидирует кэши подписок по входящим строкам репликации потока `thread_subscriptions`.
  void process_replication_rows(
      std::string_view stream_name,
      std::string_view instance_name,
      int64_t token,
      const std::vector<ReplicationRow>& rows) override;

  // Продвигает генератор ID потока `thread_subscriptions` при получении позиции репликации.
  void process_replication_position(std::string_view stream_name,
                                    std::string_view instance_name,
                                    int64_t token) override;

  // Определяет, следует ли пропустить автоподписку, если отписка уже «учла»
  // событие-причину (с учётом backfill при отрицательном stream_ordering).
  [[nodiscard]] static bool should_skip_autosubscription_after_unsubscription(
      const pcp::types::EventOrderings& autosub,
      const pcp::types::EventOrderings& unsubscribed_at);

  // Подписывает пользователя на тред (вручную или автоматически).
  [[nodiscard]] ThreadSubscriptionResult subscribe_user_to_thread(
      const std::string& user_id,
      const std::string& room_id,
      const std::string& thread_root_event_id,
      const std::optional<pcp::types::EventOrderings>&
          automatic_event_orderings = std::nullopt);

  // Отписывает пользователя от треда; возвращает stream_id или nullopt, если изменений не было.
  [[nodiscard]] std::optional<int64_t> unsubscribe_user_from_thread(
      const std::string& user_id,
      const std::string& room_id,
      const std::string& thread_root_event_id);

  // Удаляет все настройки подписок пользователя (используется при деактивации).
  void purge_thread_subscription_settings_for_user(const std::string& user_id);

  // Возвращает активную подписку пользователя на тред (кэшируется древовидным LRU).
  [[nodiscard]] std::optional<ThreadSubscription> get_subscription_for_thread(
      const std::string& user_id,
      const std::string& room_id,
      const std::string& thread_root_event_id);

  // Возвращает множество локальных пользователей, подписанных на тред (кэш до 100 записей).
  [[nodiscard]] std::set<std::string> get_subscribers_to_thread(
      const std::string& room_id,
      const std::string& thread_root_event_id);

  // Возвращает текущий максимальный stream_id потока подписок на треды.
  [[nodiscard]] int64_t get_max_thread_subscriptions_stream_id() const;

  // Возвращает генератор идентификаторов потока подписок на треды.
  [[nodiscard]] pcp::storage::util::MultiWriterIdGenerator&
  get_thread_subscriptions_stream_id_generator() noexcept {
    return *thread_subscriptions_id_gen_;
  }
  [[nodiscard]] const pcp::storage::util::MultiWriterIdGenerator&
  get_thread_subscriptions_stream_id_generator() const noexcept {
    return *thread_subscriptions_id_gen_;
  }

  // Возвращает обновления подписок в интервале `from_id < stream_id <= to_id`.
  [[nodiscard]] std::vector<ThreadSubscriptionStreamUpdate>
  get_updated_thread_subscriptions(int64_t from_id,
                                   int64_t to_id,
                                   int64_t limit);

  // Возвращает последние `limit` обновлений подписок пользователя в интервале
  // `(from_id, to_id]`, упорядоченные по возрастанию `stream_id`.
  [[nodiscard]] std::vector<UserThreadSubscriptionUpdate>
  get_latest_updated_thread_subscriptions_for_user(const std::string& user_id,
                                                   int64_t from_id,
                                                   int64_t to_id,
                                                   int64_t limit);

  [[nodiscard]] bool can_write_to_thread_subscriptions() const noexcept {
    return can_write_to_thread_subscriptions_;
  }

 private:
  void init_store(
      LoggingDatabaseConnection* db_conn,
      pcp::storage::util::NotifyReplicationCallback notify_replication);

  std::string instance_name_;
  bool can_write_to_thread_subscriptions_ = true;
  std::unique_ptr<pcp::storage::util::MultiWriterIdGenerator>
      thread_subscriptions_id_gen_;

  std::unique_ptr<pcp::util::caches::TreeLruCache<
      std::optional<ThreadSubscription>,
      std::string>>
      subscription_for_thread_cache_;

  using ThreadKey = std::pair<std::string, std::string>;
  std::unique_ptr<pcp::util::caches::LruCache<ThreadKey, std::set<std::string>>>
      subscribers_to_thread_cache_;
};

// Полное хранилище подписок на треды (для совместимости с именем `ThreadSubscriptionsStore`).
class ThreadSubscriptionsStore : public ThreadSubscriptionsWorkerStore {
 public:
  using ThreadSubscriptionsWorkerStore::ThreadSubscriptionsWorkerStore;
};

// ============================================================================
// Часть 2: Закреплённые события (MSC4354 / MSC4480, sticky_events.py)
// ============================================================================

inline constexpr std::string_view STICKY_EVENTS_STREAM_NAME = "sticky_events";

// Периодичность фоновой очистки истёкших записей таблицы `sticky_events` (1 час).
inline constexpr pcp::util::Duration DELETE_EXPIRED_STICKY_EVENTS_INTERVAL =
    pcp::util::Duration::from_hours(1);

// Позиция в потоке `sticky_events` (StickyEventStreamPosition).
using StickyEventStreamPosition = int64_t;

// Строка обновления потока `sticky_events` для репликации.
struct StickyEventUpdate {
  int64_t stream_id = 0;
  std::string room_id;
  std::string event_id;
  bool soft_failed = false;

  [[nodiscard]] bool operator==(const StickyEventUpdate&) const = default;
};

// Дельта текущего состояния комнаты, применяемая при сохранении событий
// (аналог `DeltaState` из synapse/storage/databases/main/events.py).
struct StickyDeltaState {
  std::vector<pcp::types::StateKey> to_delete;
  pcp::types::StateMap<std::string> to_insert;
  bool no_longer_in_room = false;

  [[nodiscard]] bool is_noop() const noexcept {
    return to_delete.empty() && to_insert.empty() && !no_longer_in_room;
  }

  [[nodiscard]] bool operator==(const StickyDeltaState&) const = default;
};

// Пакет отложенных для федеративной отправки sticky-событий одной комнаты.
struct BackloggedStickyEventsBatch {
  pcp::types::RoomID room_id;
  StickyEventStreamPosition max_stream_position = 0;
  std::vector<std::string> event_ids;

  [[nodiscard]] bool operator==(
      const BackloggedStickyEventsBatch&) const = default;
};

// Хранилище закреплённых событий (StickyEventsWorkerStore).
class StickyEventsWorkerStore : public virtual pcp::storage::SQLBaseStore {
 public:
  using DeltaState = StickyDeltaState;

  // Опциональные колбэки делегирования в EventsWorkerStore / StateGroupWorkerStore.
  // При отсутствии используются встроенные параметризованные SQL-реализации.
  using GetEventsCallback =
      std::function<std::unordered_map<std::string, pcp::events::EventPtr>(
          const std::vector<std::string>& event_ids,
          bool allow_rejected)>;

  using GetPartialFilteredCurrentStateIdsCallback =
      std::function<pcp::types::StateMap<std::string>(
          const std::string& room_id,
          const pcp::types::StateFilter& state_filter)>;

  using InvalidateEventCacheAfterTxnCallback =
      std::function<void(LoggingTransaction& txn, const std::string& event_id)>;

  StickyEventsWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr,
      pcp::storage::util::NotifyReplicationCallback notify_replication = {});

  StickyEventsWorkerStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr,
      pcp::storage::util::NotifyReplicationCallback notify_replication = {});

  StickyEventsWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr,
      pcp::storage::util::NotifyReplicationCallback notify_replication = {});

  ~StickyEventsWorkerStore() override;

  // Настройка колбэков интеграции с соседними хранилищами DataStore.
  void set_get_events_callback(GetEventsCallback cb) {
    get_events_cb_ = std::move(cb);
  }
  void set_get_partial_filtered_current_state_ids_callback(
      GetPartialFilteredCurrentStateIdsCallback cb) {
    get_current_state_ids_cb_ = std::move(cb);
  }
  void set_invalidate_event_cache_after_txn_callback(
      InvalidateEventCacheAfterTxnCallback cb) {
    invalidate_event_cache_cb_ = std::move(cb);
  }

  // Продвигает генератор ID потока `sticky_events` по входящей репликации.
  void process_replication_position(std::string_view stream_name,
                                    std::string_view instance_name,
                                    int64_t token) override;

  // Возвращает текущий (возможно шардированный) токен потока `sticky_events`.
  [[nodiscard]] pcp::types::MultiWriterStreamToken
  get_sticky_events_stream_token() const;

  // Возвращает генератор идентификаторов потока `sticky_events`.
  [[nodiscard]] pcp::storage::util::MultiWriterIdGenerator&
  get_sticky_events_stream_id_generator() noexcept {
    return *sticky_events_id_gen_;
  }
  [[nodiscard]] const pcp::storage::util::MultiWriterIdGenerator&
  get_sticky_events_stream_id_generator() const noexcept {
    return *sticky_events_id_gen_;
  }

  // Загружает неистёкшие и не-soft-failed sticky-события в указанных комнатах
  // в диапазоне `from_token < pos <= to_token`, возвращая продвинутый токен и
  // карту `room_id -> [event_id, ...]`.
  [[nodiscard]] std::pair<pcp::types::MultiWriterStreamToken,
                          std::map<std::string, std::vector<std::string>>>
  get_sticky_events_in_rooms(
      const std::vector<std::string>& room_ids,
      const pcp::types::MultiWriterStreamToken& from_token,
      const pcp::types::MultiWriterStreamToken& to_token,
      int64_t now_ms,
      std::optional<int64_t> limit = std::nullopt);

  // Транзакционная выборка строк `(stream_id, room_id, event_id)` для `get_sticky_events_in_rooms`.
  [[nodiscard]] std::vector<std::tuple<int64_t, std::string, std::string>>
  get_sticky_events_in_rooms_txn(
      LoggingTransaction& txn,
      const std::vector<std::string>& room_ids,
      const pcp::types::MultiWriterStreamToken& from_token,
      const pcp::types::MultiWriterStreamToken& to_token,
      int64_t now_ms,
      std::optional<int64_t> limit = std::nullopt);

  // Возвращает подмножество комнат, у которых есть записи в `sticky_events`
  // в диапазоне `from_token < pos <= to_token`.
  [[nodiscard]] std::set<std::string> get_rooms_with_sticky_events_between(
      const std::vector<std::string>& room_ids,
      const pcp::types::MultiWriterStreamToken& from_token,
      const pcp::types::MultiWriterStreamToken& to_token);

  // Возвращает обновления потока `sticky_events` для репликации (`from_id < stream_id <= to_id`).
  [[nodiscard]] std::vector<StickyEventUpdate> get_updated_sticky_events(
      int64_t from_id,
      int64_t to_id,
      int64_t limit);

  [[nodiscard]] std::vector<StickyEventUpdate> get_updated_sticky_events_txn(
      LoggingTransaction& txn,
      int64_t from_id,
      int64_t to_id,
      int64_t limit);

  // Вставляет валидные неистёкшие не-outlier sticky-события в таблицу `sticky_events`.
  void insert_sticky_events_txn(
      LoggingTransaction& txn,
      const std::vector<pcp::events::EventPtr>& events);

  // Удаляет записи `sticky_events` по списку `event_ids` (например, при редакции).
  void delete_sticky_events_txn(LoggingTransaction& txn,
                                const std::vector<std::string>& event_ids);

  // Вычисляет множество soft-failed sticky-событий комнаты, которые проходят
  // авторизацию после применения `state_delta_for_room`.
  [[nodiscard]] std::set<std::string> compute_sticky_events_to_un_soft_fail(
      const std::string& room_id,
      const std::vector<pcp::events::EventPersistencePair>& events_and_contexts,
      const StickyDeltaState& state_delta_for_room);

  // Снимает статус `soft_failed` с указанных событий в `event_json`, инвалидирует
  // кэши событий и переносит их в конец потока `sticky_events`.
  void un_soft_fail_sticky_events_txn(
      LoggingTransaction& txn,
      const std::set<std::string>& sticky_event_ids);

  // Удаляет все истёкшие записи (`expires_at < now_ms`) из таблицы `sticky_events`.
  void delete_expired_sticky_events();
  void delete_expired_sticky_events_txn(LoggingTransaction& txn,
                                        int64_t now_ms);

  // Запускает очистку истёкших sticky-событий в контексте фонового процесса.
  void run_background_cleanup();

  // --- Федеративный backlog sticky-событий (`destination_rooms_sticky_events_backlog`) ---

  // Возвращает пакет до `limit` отложенных локальных sticky-событий одной комнаты
  // для указанного удалённого сервера (при необходимости очищая устаревший backlog).
  [[nodiscard]] std::optional<BackloggedStickyEventsBatch>
  get_backlogged_sticky_events_for_destination(const std::string& destination,
                                               int64_t limit = 50);

  // Помечает комнату в `destination_rooms_sticky_events_backlog` для серверов,
  // только что присоединившихся к комнате.
  void mark_backlogged_sticky_events_for_newly_joined_servers_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const std::set<std::string>& destinations);

  // Фиксирует пропущенные локальные sticky-события в backlog после catch-up транзакции.
  void mark_backlogged_sticky_events_after_catchup_transaction(
      const std::string& destination,
      int64_t old_last_successfully_sent_stream_ordering,
      int64_t new_last_successfully_sent_stream_ordering,
      const std::vector<int64_t>& event_stream_orderings_sent_in_transaction);

  // Продвигает позицию backlog комнаты на `max_sent_sticky_events_stream_position + 1`.
  void mark_backlogged_sticky_events_sent(
      const std::string& destination,
      const pcp::types::RoomID& room_id,
      StickyEventStreamPosition max_sent_sticky_events_stream_position);

  [[nodiscard]] bool can_write_to_sticky_events() const noexcept {
    return can_write_to_sticky_events_;
  }

 protected:
  // Виртуальные точки интеграции с EventsWorkerStore и StateGroupWorkerStore.
  [[nodiscard]] virtual std::unordered_map<std::string, pcp::events::EventPtr>
  get_events_for_sticky(const std::vector<std::string>& event_ids,
                        bool allow_rejected = false);

  [[nodiscard]] virtual std::vector<pcp::events::EventPtr>
  get_events_as_list_for_sticky(const std::vector<std::string>& event_ids);

  [[nodiscard]] virtual pcp::types::StateMap<std::string>
  get_partial_filtered_current_state_ids_for_sticky(
      const std::string& room_id,
      const pcp::types::StateFilter& state_filter);

  virtual void invalidate_get_event_cache_after_txn(
      LoggingTransaction& txn,
      const std::string& event_id);

  // Выбирает ID soft-failed sticky-событий комнаты, требующих перепроверки.
  [[nodiscard]] std::vector<std::string>
  get_soft_failed_sticky_events_to_recheck(
      const std::string& room_id,
      const StickyDeltaState& state_delta_for_room);

  [[nodiscard]] std::vector<std::string> get_soft_failed_sticky_events_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const std::optional<std::set<std::string>>& senders);

 private:
  void init_store(
      LoggingDatabaseConnection* db_conn,
      pcp::storage::util::NotifyReplicationCallback notify_replication);

  [[nodiscard]] std::string soft_failed_sql_expr() const;

  std::string instance_name_;
  bool can_write_to_sticky_events_ = true;
  std::unique_ptr<pcp::storage::util::MultiWriterIdGenerator>
      sticky_events_id_gen_;

  GetEventsCallback get_events_cb_;
  GetPartialFilteredCurrentStateIdsCallback get_current_state_ids_cb_;
  InvalidateEventCacheAfterTxnCallback invalidate_event_cache_cb_;

  std::shared_ptr<std::atomic<bool>> alive_flag_;
  mutable std::mutex timer_mutex_;
  std::shared_ptr<pcp::util::DelayedCall> cleanup_initial_call_;
  std::shared_ptr<pcp::util::LoopingCall> cleanup_looping_call_;
};

// Полное хранилище sticky-событий (для совместимости с именем `StickyEventsStore`).
class StickyEventsStore : public StickyEventsWorkerStore {
 public:
  using StickyEventsWorkerStore::StickyEventsWorkerStore;
};

// ============================================================================
// Часть 3: Отложенные события (MSC4140, delayed_events.py)
// ============================================================================

using DelayID = std::string;
using UserLocalpart = std::string;
using DeviceID = std::string;
using DelayedEventType = std::string;
using DelayedStateKey = std::string;
using Delay = int64_t;
using Timestamp = int64_t;

// Генерирует криптографически стойкий идентификатор отложенного события `syd_<20 chars>`.
[[nodiscard]] DelayID generate_delay_id();

// Базовые детали отложенного события (EventDetails из delayed_events.py).
struct EventDetails {
  pcp::types::RoomID room_id;
  DelayedEventType type;
  std::optional<DelayedStateKey> state_key;
  std::optional<Timestamp> origin_server_ts;
  pcp::Json content = pcp::Json::object();
  std::optional<DeviceID> device_id;
  std::optional<int64_t> sticky_duration_ms;

  [[nodiscard]] bool operator==(const EventDetails&) const = default;
};

// Полные детали отложенного события с владельцем и `delay_id` (DelayedEventDetails).
struct DelayedEventDetails : EventDetails {
  DelayID delay_id;
  UserLocalpart user_localpart;

  [[nodiscard]] bool operator==(const DelayedEventDetails&) const = default;
};

// Представление отложенного события в формате Client-Server API (MSC4140).
struct DelayedEventResponse {
  std::string delay_id;
  std::string room_id;
  std::string type;
  std::optional<std::string> state_key;
  int64_t delay_ms = 0;
  int64_t delayed_since_ts = 0;
  pcp::Json content = pcp::Json::object();

  virtual ~DelayedEventResponse() = default;

  // Сериализует объект в JSON, опуская поля со значением nullopt (как attr.asdict с фильтром).
  [[nodiscard]] virtual pcp::Json asdict() const;
  [[nodiscard]] pcp::Json to_json() const { return asdict(); }

  [[nodiscard]] bool operator==(const DelayedEventResponse&) const = default;
};

// Версия ответа с полями обратной совместимости ранних ревизий MSC4140
// (`delay` и `running_since`).
struct DelayedEventResponseLegacyCompat : DelayedEventResponse {
  [[nodiscard]] pcp::Json asdict() const override;

  [[nodiscard]] bool operator==(
      const DelayedEventResponseLegacyCompat&) const = default;
};

// Хранилище отложенных событий (перевод DelayedEventsStore из delayed_events.py).
class DelayedEventsStore : public virtual pcp::storage::SQLBaseStore {
 public:
  DelayedEventsStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr,
      BackgroundUpdater* updates = nullptr);

  DelayedEventsStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr,
      BackgroundUpdater* updates = nullptr);

  DelayedEventsStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr,
      BackgroundUpdater* updates = nullptr);

  ~DelayedEventsStore() override = default;

  // Регистрирует фоновое обновление уникального индекса `delayed_events_idx`.
  void register_background_updates(BackgroundUpdater& updates);

  // Добавляет новое отложенное событие в БД с проверкой лимита пользователя.
  // Возвращает `(delay_id, next_send_ts)`.
  // При превышении лимита бросает `pcp::api::LimitExceededError`.
  [[nodiscard]] std::pair<DelayID, Timestamp> add_delayed_event(
      const std::string& user_localpart,
      const std::optional<std::string>& device_id,
      Timestamp creation_ts,
      const std::string& room_id,
      const std::string& event_type,
      const std::optional<std::string>& state_key,
      std::optional<int64_t> origin_server_ts,
      const pcp::Json& content,
      pcp::util::Duration delay,
      std::optional<int64_t> sticky_duration_ms,
      int64_t limit);

  // Перезапускает таймер отправки отложенного события (`send_ts = current_ts + delay`).
  // Бросает `pcp::api::NotFoundError`, если событие не найдено или уже в обработке.
  [[nodiscard]] Timestamp restart_delayed_event(
      const std::string& delay_id,
      const std::string& user_localpart,
      Timestamp current_ts);

  // Возвращает ожидающее отложенное событие пользователя; иначе бросает `NotFoundError`.
  [[nodiscard]] DelayedEventResponse get_delayed_event_for_user(
      const std::string& delay_id,
      const std::string& user_localpart);

  // Возвращает все ожидающие отложенные события пользователя, отсортированные по `send_ts`.
  [[nodiscard]] std::vector<DelayedEventResponseLegacyCompat>
  get_all_delayed_events_for_user(const std::string& user_localpart);

  // Помечает к отправке все просроченные события (`send_ts <= current_ts`) и
  // возвращает пару `(events, next_send_ts)`.
  [[nodiscard]] std::pair<std::vector<DelayedEventDetails>,
                          std::optional<Timestamp>>
  process_timeout_delayed_events(Timestamp current_ts,
                                 bool reprocess_events = false);

  // Немедленно помечает к отправке конкретное событие пользователя независимо от таймера.
  // Бросает `NotFoundError`, если событие не найдено или уже в обработке.
  [[nodiscard]] std::pair<DelayedEventDetails, std::optional<Timestamp>>
  process_target_delayed_event(const std::string& delay_id,
                               const std::string& user_localpart);

  // Отменяет (удаляет) необработанное отложенное событие пользователя.
  // Бросает `NotFoundError`, если событие не найдено или уже в обработке.
  [[nodiscard]] std::optional<Timestamp> cancel_delayed_event(
      const std::string& delay_id,
      const std::string& user_localpart);

  // Отменяет все необработанные отложенные события пользователя.
  [[nodiscard]] std::optional<Timestamp> cancel_delayed_events_for_user(
      const std::string& user_localpart);

  // Удаляет событие, уже помеченное `is_processed = TRUE` (иначе бросает `StoreError`).
  void delete_processed_delayed_event(const DelayID& delay_id);

  // Удаляет обработанные отложенные state-события по `(room_id, event_type, state_key)`.
  void delete_processed_delayed_state_events(const std::string& room_id,
                                             const std::string& event_type,
                                             const std::string& state_key);

  // Снимает флаг `is_processed` со всех обработанных событий (восстановление после рестарта).
  void unprocess_delayed_events();

  // Возвращает минимальный `send_ts` среди ожидающих отложенных событий (или nullopt).
  [[nodiscard]] std::optional<Timestamp> get_next_delayed_event_send_ts();

  [[nodiscard]] std::optional<Timestamp> get_next_delayed_event_send_ts_txn(
      LoggingTransaction& txn);

 private:
  [[nodiscard]] SqlValue encode_content_for_db(const pcp::Json& content) const;
};

}  // namespace pcp::storage::main
