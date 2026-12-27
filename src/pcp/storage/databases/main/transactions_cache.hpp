#pragma once

// Хранилища транзакций федерации и потоковой инвалидации кэшей PCP Server.
// Перевод synapse/storage/databases/main/cache.py (937 строк) и
// synapse/storage/databases/main/transactions.py (699 строк)
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/storage/util/id_generators.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/caches/deferred_cache.hpp"
#include "pcp/util/caches/stream_change_cache.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/retryutils.hpp"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>

namespace pcp::storage::main {

// ============================================================================
// Константы потоков репликации и инвалидации кэшей (cache.py, events.py)
// ============================================================================

// Специальное имя кэша для пакетной инвалидации кэшей текущего состояния комнаты.
inline constexpr std::string_view CURRENT_STATE_CACHE_NAME = "cs_cache_fake";

// Специальное имя кэша для инвалидации кэшей событий при очистке истории комнаты.
inline constexpr std::string_view PURGE_HISTORY_CACHE_NAME = "ph_cache_fake";

// Специальное имя кэша для инвалидации кэшей комнаты при её удалении.
inline constexpr std::string_view DELETE_ROOM_CACHE_NAME = "dr_cache_fake";

// Кэш подписей кросс-подписи устройства, принимающий кортежи аргументов.
inline constexpr std::string_view
    GET_E2E_CROSS_SIGNING_SIGNATURES_FOR_DEVICE_CACHE_NAME =
        "_get_e2e_cross_signing_signatures_for_device";

// Кэш ключей серверов, принимающий одиночный кортеж (server_name, key_id).
inline constexpr std::string_view GET_SERVER_KEYS_JSON_CACHE_NAME =
    "_get_server_keys_json";

// Имена потоков репликации Synapse (synapse/replication/tcp/streams/).
inline constexpr std::string_view EVENTS_STREAM_NAME = "events";
inline constexpr std::string_view BACKFILL_STREAM_NAME = "backfill";
inline constexpr std::string_view CACHES_STREAM_NAME = "caches";

// Интервал очистки таблицы инвалидации кэшей после разбора очереди.
inline constexpr std::chrono::hours REGULAR_CLEANUP_INTERVAL{1};

// Интервал очистки таблицы инвалидации кэшей в режиме догоняющей очистки (backlog).
inline constexpr std::chrono::minutes CATCH_UP_CLEANUP_INTERVAL{1};

// Максимальное число записей cache_invalidation_stream_by_instance за один проход очистки.
inline constexpr std::int64_t CLEAN_UP_MAX_BATCH_SIZE = 20000;

// Срок хранения записей в таблице cache_invalidation_stream_by_instance (7 суток, мс).
inline constexpr std::int64_t RETENTION_PERIOD_OF_CACHE_INVALIDATIONS_MS =
    7LL * 24LL * 60LL * 60LL * 1000LL;

// Множество пар (event_type, state_key), влияющих на снимки Sliding Sync
// (перевод SLIDING_SYNC_RELEVANT_STATE_SET из synapse/storage/databases/main/events.py).
[[nodiscard]] const std::set<pcp::types::StateKey>&
sliding_sync_relevant_state_set();

// Проверяет, входит ли (event_type, state_key) в SLIDING_SYNC_RELEVANT_STATE_SET.
[[nodiscard]] bool is_sliding_sync_relevant_state(
    std::string_view event_type,
    std::string_view state_key) noexcept;

// Разбирает строковый литерал PostgreSQL `text[]` (например `{a,"b\"c",NULL}`)
// в вектор опциональных строк.
[[nodiscard]] std::vector<std::optional<std::string>> parse_pg_text_array(
    std::string_view raw);

// Кодирует ключ кэша в строковый литерал PostgreSQL `text[]` для параметризованной вставки.
[[nodiscard]] std::string encode_cache_key_as_pg_text_array(
    const CacheKey& keys);

// ============================================================================
// Типизированные строки потоков репликации (events / backfill / caches)
// ============================================================================

// Строка события потока репликации `events` (EventsStreamEventRow, TypeId = "ev").
struct EventsStreamEventRow {
  static constexpr std::string_view TYPE_ID = "ev";

  std::string event_id;
  std::string room_id;
  std::string type;
  std::optional<std::string> state_key;
  std::optional<std::string> redacts;
  std::optional<std::string> relates_to;
  std::optional<std::string> membership;
  bool rejected = false;
  bool outlier = false;

  [[nodiscard]] bool operator==(const EventsStreamEventRow&) const = default;
};

// Строка изменения текущего состояния комнаты в потоке `events` (TypeId = "state").
struct EventsStreamCurrentStateRow {
  static constexpr std::string_view TYPE_ID = "state";

  std::string room_id;
  std::string type;
  std::string state_key;
  std::optional<std::string> event_id;

  [[nodiscard]] bool operator==(const EventsStreamCurrentStateRow&) const = default;
};

// Строка полной смены состояния комнаты в потоке `events` (TypeId = "all_state").
struct EventsStreamAllStateRow {
  static constexpr std::string_view TYPE_ID = "all_state";

  std::string room_id;

  [[nodiscard]] bool operator==(const EventsStreamAllStateRow&) const = default;
};

// Обобщённая строка потока репликации `events` (EventsStreamRow).
struct EventsStreamRow {
  std::string type;
  std::variant<EventsStreamEventRow,
               EventsStreamCurrentStateRow,
               EventsStreamAllStateRow>
      data;

  [[nodiscard]] static EventsStreamRow from_event(EventsStreamEventRow ev);
  [[nodiscard]] static EventsStreamRow from_current_state(
      EventsStreamCurrentStateRow st);
  [[nodiscard]] static EventsStreamRow from_all_state(
      EventsStreamAllStateRow all_st);
  [[nodiscard]] static std::optional<EventsStreamRow> from_replication_row(
      const ReplicationRow& row);

  [[nodiscard]] bool operator==(const EventsStreamRow&) const = default;
};

// Строка потока репликации `backfill` (BackfillStream.BackfillStreamRow).
struct BackfillStreamRow {
  std::string event_id;
  std::string room_id;
  std::string type;
  std::optional<std::string> state_key;
  std::optional<std::string> redacts;
  std::optional<std::string> relates_to;

  [[nodiscard]] static std::optional<BackfillStreamRow> from_replication_row(
      const ReplicationRow& row);

  [[nodiscard]] bool operator==(const BackfillStreamRow&) const = default;
};

// Строка потока репликации `caches` (CachesStream.CachesStreamRow).
struct CachesStreamRow {
  std::string cache_func;
  // std::nullopt означает полную инвалидацию кэша (invalidate_all).
  std::optional<std::vector<std::string>> keys;
  std::int64_t invalidation_ts = 0;

  [[nodiscard]] static std::optional<CachesStreamRow> from_replication_row(
      const ReplicationRow& row);

  [[nodiscard]] bool operator==(const CachesStreamRow&) const = default;
};

// Одна запись обновления кэшей с позицией потока.
struct CacheInvalidationUpdate {
  std::int64_t stream_id = 0;
  CachesStreamRow row;

  [[nodiscard]] bool operator==(const CacheInvalidationUpdate&) const = default;
};

// Результат выборки get_all_updated_caches (updates, upto_token, limited).
struct UpdatedCachesResult {
  std::vector<CacheInvalidationUpdate> updates;
  std::int64_t upto_token = 0;
  bool limited = false;

  [[nodiscard]] bool operator==(const UpdatedCachesResult&) const = default;
};

// ============================================================================
// CacheInvalidationWorkerStore (перевод synapse/storage/databases/main/cache.py)
// ============================================================================

class CacheInvalidationWorkerStore : public virtual SQLBaseStore {
 public:
  CacheInvalidationWorkerStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      util::NotifyReplicationCallback notify_replication = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  CacheInvalidationWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::string instance_name = "master",
      bool run_background_tasks = false,
      BackgroundUpdater* updates = nullptr,
      util::NotifyReplicationCallback notify_replication = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~CacheInvalidationWorkerStore() override;

  CacheInvalidationWorkerStore(const CacheInvalidationWorkerStore&) = delete;
  CacheInvalidationWorkerStore& operator=(const CacheInvalidationWorkerStore&) = delete;

  // Регистрирует фоновые обновления индекса таблицы cache_invalidation_stream_by_instance.
  void register_background_updates(BackgroundUpdater& updates);

  // Подключение потоковых кэшей изменений из соседних хранилищ (StreamWorkerStore и др.).
  void attach_events_stream_cache(
      pcp::util::caches::StreamChangeCache* cache) noexcept {
    events_stream_cache_ = cache;
  }
  void attach_membership_stream_cache(
      pcp::util::caches::StreamChangeCache* cache) noexcept {
    membership_stream_cache_ = cache;
  }
  void attach_curr_state_delta_stream_cache(
      pcp::util::caches::StreamChangeCache* cache) noexcept {
    curr_state_delta_stream_cache_ = cache;
  }
  void set_notify_replication_callback(util::NotifyReplicationCallback cb) {
    notify_replication_ = std::move(cb);
  }

  [[nodiscard]] const std::string& instance_name() const noexcept {
    return instance_name_;
  }

  // Возвращает обновления потока репликации кэшей после last_id (исключительно).
  [[nodiscard]] UpdatedCachesResult get_all_updated_caches(
      const std::string& instance_name,
      std::int64_t last_id,
      std::int64_t current_id,
      std::int64_t limit);

  // Обработка входящих строк потоков репликации (events / backfill / caches).
  void process_replication_rows(
      std::string_view stream_name,
      std::string_view instance_name,
      std::int64_t token,
      const std::vector<ReplicationRow>& rows) override;

  // Типизированные обработчики строк потоков репликации.
  void process_events_replication_rows(
      std::string_view instance_name,
      std::int64_t token,
      const std::vector<EventsStreamRow>& rows);

  void process_backfill_replication_rows(
      std::string_view instance_name,
      std::int64_t token,
      const std::vector<BackfillStreamRow>& rows);

  void process_caches_replication_rows(
      std::string_view instance_name,
      std::int64_t token,
      const std::vector<CachesStreamRow>& rows);

  // Продвигает генератор потока кэшей после обработки строк репликации.
  void process_replication_position(std::string_view stream_name,
                                    std::string_view instance_name,
                                    std::int64_t token) override;

  // Обрабатывает одну строку потока `events`.
  void process_event_stream_row(std::int64_t token, const EventsStreamRow& row);

  // Инвалидирует локальные кэши, затронутые сохранением одного события.
  void invalidate_caches_for_event(
      std::int64_t stream_ordering,
      const std::string& event_id,
      const std::string& room_id,
      const std::string& etype,
      const std::optional<std::string>& state_key,
      const std::optional<std::string>& redacts,
      const std::optional<std::string>& relates_to,
      bool backfilled);

  // Инвалидирует кэши событий комнаты и отправляет уведомление по репликации.
  void invalidate_caches_for_room_events_and_stream(LoggingTransaction& txn,
                                                    const std::string& room_id);

  // Инвалидирует локальные кэши событий комнаты (при очистке истории).
  void invalidate_caches_for_room_events(const std::string& room_id);

  // Инвалидирует кэши комнаты и отправляет уведомление по репликации (при удалении комнаты).
  void invalidate_caches_for_room_and_stream(LoggingTransaction& txn,
                                             const std::string& room_id);

  // Инвалидирует локальные кэши комнаты и её событий (при удалении комнаты).
  void invalidate_caches_for_room(const std::string& room_id);

  // Инвалидирует именованный кэш локально и публикует инвалидацию в поток репликации.
  void invalidate_cache_and_stream(const std::string& cache_name,
                                   const CacheKey& keys);

  // Транзакционная инвалидация одного ключа кэша (call_after + запись в поток репликации).
  void invalidate_cache_and_stream_txn(LoggingTransaction& txn,
                                       const std::string& cache_name,
                                       const CacheKey& keys);

  // Пакетная транзакционная инвалидация нескольких ключей одного кэша.
  void invalidate_cache_and_stream_bulk_txn(
      LoggingTransaction& txn,
      const std::string& cache_name,
      const std::vector<CacheKey>& key_tuples);

  // Транзакционная полная очистка кэша с репликацией (keys = NULL).
  void invalidate_all_cache_and_stream_txn(LoggingTransaction& txn,
                                           const std::string& cache_name);

  // Пакетная инвалидация кэшей текущего состояния комнаты (разбиение участников по 50).
  void invalidate_state_caches_and_stream_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const std::vector<std::string>& members_changed);

  // Публикует уведомление об инвалидации в репликацию (без локальной инвалидации).
  void send_invalidation_to_replication(
      const std::string& cache_name,
      const std::optional<CacheKey>& keys);

  void send_invalidation_to_replication_txn(
      LoggingTransaction& txn,
      const std::string& cache_name,
      const std::optional<CacheKey>& keys);

  void send_invalidation_to_replication_bulk_txn(
      LoggingTransaction& txn,
      const std::string& cache_name,
      const std::vector<CacheKey>& key_tuples);

  // Возвращает текущий токен потока кэшей для указанного писателя.
  [[nodiscard]] std::int64_t get_cache_stream_token_for_writer(
      std::string_view instance_name) const;

  // Запускает фоновый шаг очистки устаревших записей cache_invalidation_stream_by_instance
  // и планирует следующий запуск в зависимости от наличия backlog.
  void clean_up_cache_invalidation_wrapper();

  // Удаляет пакет старых строк (до CLEAN_UP_MAX_BATCH_SIZE) из
  // cache_invalidation_stream_by_instance. Возвращает true, если остался backlog.
  [[nodiscard]] bool clean_up_batch_of_old_cache_invalidations(
      std::int64_t delete_up_to_millisec);

 protected:
  // Виртуальные хуки для очистки локального кэша событий (переопределяются в EventsWorkerStore).
  virtual void invalidate_local_get_event_cache(const std::string& event_id);
  virtual void invalidate_local_get_event_cache_room_id(
      const std::string& room_id);

  // Уведомляет репликацию о появлении новых данных (аналог notifier.on_new_replication_data).
  void on_new_replication_data();

  // Внутренние хелперы инициализации и планирования.
  void init_cache_invalidation_store(LoggingDatabaseConnection* db_conn,
                                     bool run_background_tasks,
                                     BackgroundUpdater* updates);
  void schedule_cache_cleanup(std::chrono::seconds delay);

  std::string instance_name_ = "master";
  util::NotifyReplicationCallback notify_replication_;
  std::unique_ptr<util::MultiWriterIdGenerator> cache_id_gen_;

  pcp::util::caches::StreamChangeCache* events_stream_cache_ = nullptr;
  pcp::util::caches::StreamChangeCache* membership_stream_cache_ = nullptr;
  pcp::util::caches::StreamChangeCache* curr_state_delta_stream_cache_ = nullptr;

  std::shared_ptr<std::atomic<bool>> cache_alive_flag_;
  mutable std::mutex cleanup_timer_mutex_;
  std::shared_ptr<pcp::util::DelayedCall> cleanup_delayed_call_;
};

// ============================================================================
// Типы хранилища транзакций федерации (synapse/storage/databases/main/transactions.py)
// ============================================================================

// Порядок сортировки при пагинации таблицы destinations.
enum class DestinationSortOrder : std::uint8_t {
  DESTINATION,
  RETRY_LAST_TS,
  RETRY_INTERVAL,
  // Совместимость с опечаткой имени в upstream Synapse (RETTRY_INTERVAL).
  RETTRY_INTERVAL = RETRY_INTERVAL,
  FAILURE_TS,
  LAST_SUCCESSFUL_STREAM_ORDERING,
};

[[nodiscard]] std::string_view destination_sort_order_to_string(
    DestinationSortOrder order) noexcept;

[[nodiscard]] DestinationSortOrder parse_destination_sort_order(
    std::string_view order_by);

// Повторно используем канонический DestinationRetryTimings из pcp/util/retryutils.hpp.
using DestinationRetryTimings = pcp::util::DestinationRetryTimings;

// Сохранённый ответ на входящую федеративную транзакцию.
struct ReceivedTxnResponse {
  int code = 0;
  pcp::Json response_json = pcp::Json::object();

  [[nodiscard]] bool operator==(const ReceivedTxnResponse&) const = default;
};

// Сведения об удалённом сервере для Admin API пагинации (destinations).
struct DestinationInfo {
  std::string destination;
  std::optional<std::int64_t> retry_last_ts;
  std::optional<std::int64_t> retry_interval;
  std::optional<std::int64_t> failure_ts;
  std::optional<std::int64_t> last_successful_stream_ordering;

  [[nodiscard]] bool operator==(const DestinationInfo&) const = default;
};

struct PaginatedDestinationsResult {
  std::vector<DestinationInfo> destinations;
  std::int64_t total_count = 0;

  [[nodiscard]] bool operator==(const PaginatedDestinationsResult&) const = default;
};

struct DestinationRoomEntry {
  std::string room_id;
  std::int64_t stream_ordering = 0;

  [[nodiscard]] bool operator==(const DestinationRoomEntry&) const = default;
};

struct PaginatedDestinationRoomsResult {
  std::vector<DestinationRoomEntry> rooms;
  std::int64_t total_count = 0;

  [[nodiscard]] bool operator==(
      const PaginatedDestinationRoomsResult&) const = default;
};

// ============================================================================
// TransactionWorkerStore & TransactionStore (transactions.py)
// ============================================================================

class TransactionWorkerStore : public virtual CacheInvalidationWorkerStore,
                               public virtual pcp::util::RetryTimingsStore {
 public:
  TransactionWorkerStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      util::NotifyReplicationCallback notify_replication = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  TransactionWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::string instance_name = "master",
      bool run_background_tasks = false,
      BackgroundUpdater* updates = nullptr,
      util::NotifyReplicationCallback notify_replication = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~TransactionWorkerStore() override;

  TransactionWorkerStore(const TransactionWorkerStore&) = delete;
  TransactionWorkerStore& operator=(const TransactionWorkerStore&) = delete;

  // Периодическая очистка записей received_transactions старше 24 часов.
  void cleanup_transactions();

  // --- Кэш ответов на входящие транзакции федерации ---

  [[nodiscard]] std::optional<ReceivedTxnResponse> get_received_txn_response(
      const std::string& transaction_id,
      const std::string& origin);

  [[nodiscard]] std::optional<ReceivedTxnResponse> get_received_txn_response_txn(
      LoggingTransaction& txn,
      const std::string& transaction_id,
      const std::string& origin);

  void set_received_txn_response(const std::string& transaction_id,
                                 const std::string& origin,
                                 int code,
                                 const pcp::Json& response_dict);

  // --- Тайминги повторных попыток для удалённых серверов (destinations) ---

  [[nodiscard]] std::optional<DestinationRetryTimings>
  get_destination_retry_timings(const std::string& destination) override;

  [[nodiscard]] std::optional<DestinationRetryTimings>
  get_destination_retry_timings_txn(LoggingTransaction& txn,
                                    const std::string& destination);

  [[nodiscard]] std::unordered_map<std::string,
                                   std::optional<DestinationRetryTimings>>
  get_destination_retry_timings_batch(
      const std::vector<std::string>& destinations) override;

  void set_destination_retry_timings(
      const std::string& destination,
      std::optional<std::int64_t> failure_ts,
      std::int64_t retry_last_ts,
      std::int64_t retry_interval) override;

  void set_destination_retry_timings_txn(
      LoggingTransaction& txn,
      const std::string& destination,
      std::optional<std::int64_t> failure_ts,
      std::int64_t retry_last_ts,
      std::int64_t retry_interval);

  // --- Отслеживание прогресса доставки PDU по комнатам и catch-up ---

  void store_destination_rooms_entries(
      const std::vector<std::string>& destinations,
      const std::string& room_id,
      std::int64_t stream_ordering);

  [[nodiscard]] std::optional<std::int64_t>
  get_destination_last_successful_stream_ordering(
      const std::string& destination);

  void set_destination_last_successful_stream_ordering(
      const std::string& destination,
      std::int64_t last_successful_stream_ordering);

  [[nodiscard]] std::vector<std::string> get_catch_up_room_event_ids(
      const std::string& destination,
      std::int64_t last_successful_stream_ordering);

  [[nodiscard]] static std::vector<std::string> get_catch_up_room_event_ids_txn(
      LoggingTransaction& txn,
      const std::string& destination,
      std::int64_t last_successful_stream_ordering);

  [[nodiscard]] std::vector<std::string> get_catch_up_outstanding_destinations(
      const std::optional<std::string>& after_destination = std::nullopt);

  [[nodiscard]] static std::vector<std::string>
  get_catch_up_outstanding_destinations_txn(
      LoggingTransaction& txn,
      std::int64_t now_time_ms,
      const std::optional<std::string>& after_destination = std::nullopt);

  // Возвращает серверы, у которых истёк интервал backoff (retry_last_ts + retry_interval <= now)
  // и которым требуется повторная попытка связи.
  [[nodiscard]] std::vector<std::string> get_destinations_needing_retry(
      std::optional<std::int64_t> now_time_ms = std::nullopt,
      std::optional<std::int64_t> limit = std::nullopt);

  [[nodiscard]] std::vector<std::pair<std::string, DestinationRetryTimings>>
  get_destinations_needing_retry_with_timings(
      std::optional<std::int64_t> now_time_ms = std::nullopt,
      std::optional<std::int64_t> limit = std::nullopt);

  // --- Пагинация и проверка известности удалённых серверов ---

  [[nodiscard]] PaginatedDestinationsResult get_destinations_paginate(
      std::int64_t start,
      std::int64_t limit,
      const std::optional<std::string>& destination = std::nullopt,
      std::string_view order_by = "destination",
      pcp::api::Direction direction = pcp::api::Direction::FORWARDS);

  [[nodiscard]] PaginatedDestinationsResult get_destinations_paginate(
      std::int64_t start,
      std::int64_t limit,
      const std::optional<std::string>& destination,
      DestinationSortOrder order_by,
      pcp::api::Direction direction = pcp::api::Direction::FORWARDS);

  [[nodiscard]] PaginatedDestinationRoomsResult get_destination_rooms_paginate(
      const std::string& destination,
      std::int64_t start,
      std::int64_t limit,
      pcp::api::Direction direction = pcp::api::Direction::FORWARDS);

  [[nodiscard]] bool is_destination_known(const std::string& destination);

 protected:
  void init_transaction_store(bool run_background_tasks);

  pcp::util::caches::DeferredCache<std::string,
                                   std::optional<DestinationRetryTimings>>
      destination_retry_timings_cache_;

  std::shared_ptr<std::atomic<bool>> txn_alive_flag_;
  std::shared_ptr<pcp::util::LoopingCall> cleanup_transactions_loop_;
};

// Хранилище транзакций главного процесса (наследует TransactionWorkerStore без
// дублирования виртуальной базы при композиции DataStore).
class TransactionStore : public virtual TransactionWorkerStore {
 public:
  TransactionStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      util::NotifyReplicationCallback notify_replication = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  TransactionStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::string instance_name = "master",
      bool run_background_tasks = false,
      BackgroundUpdater* updates = nullptr,
      util::NotifyReplicationCallback notify_replication = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~TransactionStore() override = default;
};

}  // namespace pcp::storage::main
