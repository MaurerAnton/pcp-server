#pragma once

// Хранилище push-действий, сводок уведомлений и ротации (event_push_actions).
// Перевод synapse/storage/databases/main/event_push_actions.py Matrix Synapse v1.167.1
// в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/push/pushers.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/databases/main/receipts_presence.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/storage/util/id_generators.hpp"
#include "pcp/util/caches/deferred_cache.hpp"
#include "pcp/util/caches/stream_change_cache.hpp"
#include "pcp/util/clock.hpp"

#include <atomic>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::storage::main {

// Реэкспорт структур push-действий и счётчиков уведомлений из pcp::push
// (исключает дублирование типов между подсистемами push и storage).
using pcp::push::EmailPushAction;
using pcp::push::HttpPushAction;
using pcp::push::NotifCounts;
using pcp::push::RoomNotifCounts;
using pcp::push::UserPushAction;

// ============================================================================
// Константы и хелперы сериализации push-действий
// ============================================================================

// Стандартный набор действий обычного уведомления (DEFAULT_NOTIF_ACTION).
[[nodiscard]] const std::vector<pcp::Json>& default_notif_action();

// Стандартный набор действий уведомления с подсветкой (DEFAULT_HIGHLIGHT_ACTION).
[[nodiscard]] const std::vector<pcp::Json>& default_highlight_action();

// Пустые счётчики уведомлений комнаты (_EMPTY_ROOM_NOTIF_COUNTS).
[[nodiscard]] const RoomNotifCounts& empty_room_notif_counts();

// Проверяет, содержит ли список действий set_tweak="highlight" с истинным значением
// (перевод _action_has_highlight).
[[nodiscard]] bool action_has_highlight(const std::vector<pcp::Json>& actions);

// Сжимает типовые списки push-действий в пустую строку для хранения в столбце actions
// (перевод _serialize_action).
[[nodiscard]] std::string serialize_action(
    const std::vector<pcp::Json>& actions, bool is_highlight);

// Восстанавливает список push-действий из столбца actions (перевод _deserialize_action).
[[nodiscard]] std::vector<pcp::Json> deserialize_action(
    std::string_view actions, bool is_highlight);

// ============================================================================
// Вспомогательные структуры квитанций и сводок push-уведомлений
// ============================================================================

// Сведения о последних квитанциях прочтения пользователя в комнате
// (перевод _RoomReceipt из event_push_actions.py).
struct RoomReceipt {
  std::int64_t unthreaded_stream_ordering = 0;
  // Содержит тредовые квитанции, включая псевдо-ветку MAIN_TIMELINE ("main").
  std::map<std::string, std::int64_t> threaded_stream_ordering;

  // Возвращает true, если событие со stream_ordering не прочитано в указанной ветке.
  [[nodiscard]] bool is_unread(std::string_view thread_id,
                               std::int64_t stream_ordering) const;

  [[nodiscard]] bool operator==(const RoomReceipt&) const = default;
};

// Агрегированная сводка непрочитанных уведомлений для ротации в event_push_summary
// (перевод _EventPushSummary).
struct EventPushSummary {
  std::int64_t unread_count = 0;
  std::int64_t stream_ordering = 0;
  std::int64_t notif_count = 0;

  [[nodiscard]] bool operator==(const EventPushSummary&) const = default;
};

// Кортеж (notif_count, unread_count, thread_id) из выборки event_push_actions.
struct ThreadNotifUnreadCount {
  std::int64_t notif_count = 0;
  std::int64_t unread_count = 0;
  std::string thread_id;

  [[nodiscard]] bool operator==(const ThreadNotifUnreadCount&) const = default;
};

// ============================================================================
// EventPushActionsWorkerStore (synapse/storage/databases/main/event_push_actions.py)
// ============================================================================

class EventPushActionsWorkerStore : public virtual ReceiptsWorkerStore {
 public:
  EventPushActionsWorkerStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      util::AbstractStreamIdGenerator* stream_id_gen = nullptr,
      pcp::util::caches::StreamChangeCache* events_stream_cache = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  EventPushActionsWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      util::AbstractStreamIdGenerator* stream_id_gen = nullptr,
      pcp::util::caches::StreamChangeCache* events_stream_cache = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  EventPushActionsWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::string instance_name = "master",
      std::vector<std::string> writers = {"master"},
      BackgroundUpdater* updates = nullptr,
      util::AbstractStreamIdGenerator* stream_id_gen = nullptr,
      pcp::util::caches::StreamChangeCache* events_stream_cache = nullptr,
      bool start_background_tasks = false,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  ~EventPushActionsWorkerStore() override;

  // Регистрирует фоновые обновления таблиц event_push_actions и event_push_summary.
  void register_event_push_actions_background_updates(BackgroundUpdater& updates);

  // Удаляет устаревшие частичные индексы для NULL thread_id.
  [[nodiscard]] std::int64_t background_drop_null_thread_id_indexes(
      const pcp::Json& progress, std::int64_t batch_size);

  // Возвращает количество непрочитанных уведомлений по комнатам (не кэшируется,
  // используется для расчёта badge push-уведомлений).
  [[nodiscard]] std::map<std::string, std::int64_t>
  get_unread_counts_by_room_for_user(std::string_view user_id);

  // Возвращает кэшированные счётчики уведомлений, подсветок и непрочитанных
  // сообщений (для основной ленты и веток) пользователя в комнате после последней квитанции.
  [[nodiscard]] RoomNotifCounts get_unread_event_push_actions_by_room_for_user(
      std::string_view room_id, std::string_view user_id);

  // Возвращает число непрочитанных сообщений пользователя в комнате (или указанной ветке).
  [[nodiscard]] std::int64_t get_unread_message_count(
      std::string_view room_id,
      std::string_view user_id,
      const std::optional<std::string>& thread_id = std::nullopt);

  // Возвращает число непрочитанных уведомлений пользователя в комнате (или указанной ветке).
  [[nodiscard]] std::int64_t get_unread_notification_count(
      std::string_view room_id,
      std::string_view user_id,
      const std::optional<std::string>& thread_id = std::nullopt);

  // Возвращает список пользователей с notif=1 в диапазоне [min_stream_ordering, max_stream_ordering].
  [[nodiscard]] std::vector<std::string> get_push_action_users_in_range(
      std::int64_t min_stream_ordering, std::int64_t max_stream_ordering);

  // Возвращает непрочитанные HTTP push-действия пользователя в диапазоне
  // (min_stream_ordering, max_stream_ordering], отсортированные по возрастанию stream_ordering.
  [[nodiscard]] std::vector<HttpPushAction>
  get_unread_push_actions_for_user_in_range_for_http(
      std::string_view user_id,
      std::int64_t min_stream_ordering,
      std::int64_t max_stream_ordering,
      std::int64_t limit = 20);

  // Возвращает непрочитанные Email push-действия пользователя в диапазоне
  // (min_stream_ordering, max_stream_ordering], отсортированные по убыванию received_ts.
  [[nodiscard]] std::vector<EmailPushAction>
  get_unread_push_actions_for_user_in_range_for_email(
      std::string_view user_id,
      std::int64_t min_stream_ordering,
      std::int64_t max_stream_ordering,
      std::int64_t limit = 20);

  // Быстрая проверка наличия потенциальных уведомлений после min_stream_ordering.
  [[nodiscard]] bool get_if_maybe_push_in_range_for_user(
      std::string_view user_id, std::int64_t min_stream_ordering);

  // Добавляет вычисленные push-действия события в буферную таблицу event_push_actions_staging.
  void add_push_actions_to_staging(
      std::string_view event_id,
      const std::map<std::string, std::vector<pcp::Json>>& user_id_actions,
      bool count_as_unread,
      std::string_view thread_id = pcp::api::MAIN_TIMELINE);

  // Удаляет записи события из event_push_actions_staging при ошибке сохранения события
  // (ошибки БД перехватываются и логируются без проброса наружу).
  void remove_push_actions_from_staging(std::string_view event_id);

  // Пересчитывает stream_ordering_month_ago и stream_ordering_day_ago в фоновом процессе.
  void find_stream_orderings_for_times();

  // Находит первый stream_ordering события с received_ts >= ts бинарным поиском по events.
  [[nodiscard]] std::int64_t find_first_stream_ordering_after_ts(std::int64_t ts);

  // Возвращает received_ts самого раннего push-действия с stream_ordering > заданного.
  [[nodiscard]] std::optional<std::int64_t> get_time_of_last_push_action_before(
      std::int64_t stream_ordering);

  // Выполняет цикл ротации уведомлений: обработка новых квитанций -> архивация в
  // event_push_summary -> удаление старых прокрученных строк из event_push_actions.
  void rotate_notifs();

  // Удаляет устаревшие (> 1 часа) записи из event_push_actions_staging.
  void clear_old_push_actions_staging();

  // Возвращает историю уведомлений пользователя для Client-Server API /notifications.
  [[nodiscard]] std::vector<UserPushAction> get_push_actions_for_user(
      std::string_view user_id,
      std::optional<std::int64_t> before = std::nullopt,
      std::int64_t limit = 50,
      bool only_highlight = false);

  // Возвращает кэшированные границы stream_ordering за месяц и за сутки.
  [[nodiscard]] std::optional<std::int64_t> stream_ordering_month_ago() const;
  [[nodiscard]] std::optional<std::int64_t> stream_ordering_day_ago() const;

  // Настройка размера пакета ротации (по умолчанию 10000).
  [[nodiscard]] std::int64_t rotate_count() const noexcept { return rotate_count_; }
  void set_rotate_count(std::int64_t count) noexcept {
    rotate_count_ = count > 0 ? count : 1;
  }

  // Явная привязка внешних зависимостей StreamWorkerStore (при поздней инициализации).
  void set_stream_id_gen(util::AbstractStreamIdGenerator* gen) noexcept {
    stream_id_gen_ = gen;
  }
  void set_events_stream_cache(
      pcp::util::caches::StreamChangeCache* cache) noexcept {
    events_stream_cache_ = cache;
  }

 protected:
  // Возвращает stream_ordering события по event_id (метод StreamWorkerStore).
  [[nodiscard]] virtual std::int64_t get_stream_id_for_event_txn(
      LoggingTransaction& txn, std::string_view event_id) const;

  // Возвращает текущий токен потока событий (из stream_id_gen_ или SELECT MAX из events).
  [[nodiscard]] virtual std::int64_t get_current_event_stream_token(
      LoggingTransaction& txn) const;

  [[nodiscard]] std::map<std::string, std::int64_t>
  get_unread_counts_by_room_for_user_txn(
      LoggingTransaction& txn, std::string_view user_id) const;

  [[nodiscard]] RoomNotifCounts get_unread_counts_by_receipt_txn(
      LoggingTransaction& txn,
      std::string_view room_id,
      std::string_view user_id) const;

  [[nodiscard]] RoomNotifCounts get_unread_counts_by_pos_txn(
      LoggingTransaction& txn,
      std::string_view room_id,
      std::string_view user_id,
      std::int64_t unthreaded_receipt_stream_ordering) const;

  [[nodiscard]] std::vector<ThreadNotifUnreadCount>
  get_notif_unread_count_for_user_room(
      LoggingTransaction& txn,
      std::string_view room_id,
      std::string_view user_id,
      std::int64_t stream_ordering,
      std::optional<std::int64_t> max_stream_ordering = std::nullopt,
      const std::optional<std::string>& thread_id = std::nullopt) const;

  [[nodiscard]] std::map<std::string, RoomReceipt>
  get_receipts_for_room_and_threads_txn(
      LoggingTransaction& txn,
      std::string_view user_id,
      const std::vector<std::string>& room_ids,
      const std::vector<std::string>& thread_ids) const;

  void find_stream_orderings_for_times_txn(LoggingTransaction& txn);

  [[nodiscard]] static std::int64_t find_first_stream_ordering_after_ts_txn(
      LoggingTransaction& txn, std::int64_t ts);

  [[nodiscard]] bool handle_new_receipts_for_notifs_txn(
      LoggingTransaction& txn);

  [[nodiscard]] bool rotate_notifs_txn(LoggingTransaction& txn);

  void rotate_notifs_before_txn(LoggingTransaction& txn,
                                std::int64_t old_rotate_stream_ordering,
                                std::int64_t rotate_to_stream_ordering);

  void remove_old_push_actions_that_have_rotated();

  BackgroundUpdater* epa_updates_ = nullptr;
  util::AbstractStreamIdGenerator* stream_id_gen_ = nullptr;
  pcp::util::caches::StreamChangeCache* events_stream_cache_ = nullptr;

 private:
  struct LifetimeSlot {
    std::mutex mutex;
    bool alive = true;
  };

  void init_event_push_actions_worker_store(
      LoggingDatabaseConnection* db_conn,
      bool start_stream_ordering_loop,
      bool run_background_tasks);

  [[nodiscard]] bool is_mine_id(std::string_view user_id) const noexcept;

  std::int64_t started_ts_ = 0;
  std::int64_t rotate_count_ = 10000;
  std::atomic<bool> doing_notif_rotation_{false};
  std::atomic<bool> stopping_{false};

  mutable std::mutex stream_orderings_mutex_;
  std::optional<std::int64_t> stream_ordering_month_ago_;
  std::optional<std::int64_t> stream_ordering_day_ago_;

  std::shared_ptr<LifetimeSlot> lifetime_slot_;
  std::vector<std::shared_ptr<pcp::util::LoopingCall>> background_tasks_;

  std::unique_ptr<pcp::util::caches::TreeDeferredCache<RoomNotifCounts, std::string>>
      unread_event_push_actions_cache_;
};

// ============================================================================
// EventPushActionsStore (synapse/storage/databases/main/event_push_actions.py)
// ============================================================================

class EventPushActionsStore : public virtual EventPushActionsWorkerStore {
 public:
  static constexpr std::string_view EPA_HIGHLIGHT_INDEX = "epa_highlight_index";

  EventPushActionsStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      util::AbstractStreamIdGenerator* stream_id_gen = nullptr,
      pcp::util::caches::StreamChangeCache* events_stream_cache = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  EventPushActionsStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      util::AbstractStreamIdGenerator* stream_id_gen = nullptr,
      pcp::util::caches::StreamChangeCache* events_stream_cache = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  EventPushActionsStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::string instance_name = "master",
      std::vector<std::string> writers = {"master"},
      BackgroundUpdater* updates = nullptr,
      util::AbstractStreamIdGenerator* stream_id_gen = nullptr,
      pcp::util::caches::StreamChangeCache* events_stream_cache = nullptr,
      bool start_background_tasks = false,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  ~EventPushActionsStore() override = default;

  // Регистрирует дополнительные фоновые индексы таблицы event_push_actions.
  void register_event_push_actions_store_background_updates(
      BackgroundUpdater& updates);
};

}  // namespace pcp::storage::main
