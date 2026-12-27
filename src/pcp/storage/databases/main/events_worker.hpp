#pragma once

// Хранилище чтения и кэширования событий Matrix Synapse (воркер-совместимый слой).
// Перевод synapse/storage/databases/main/events_worker.py (2950 строк) и
// констант synapse/types/storage/__init__.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/events/builder.hpp"
#include "pcp/events/event.hpp"
#include "pcp/events/utils.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/storage/util/id_generators.hpp"
#include "pcp/storage/util/sequence.hpp"
#include "pcp/types/state.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/caches/lrucache.hpp"
#include "pcp/util/caches/stream_change_cache.hpp"
#include "pcp/util/clock.hpp"

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pcp::storage::main {

// ============================================================================
// Константы имён фоновых обновлений (synapse/types/storage/__init__.py)
// ============================================================================

struct BackgroundUpdateNames {
  static constexpr std::string_view EVENT_ORIGIN_SERVER_TS_NAME =
      "event_origin_server_ts";
  static constexpr std::string_view EVENT_FIELDS_SENDER_URL_UPDATE_NAME =
      "event_fields_sender_url";
  static constexpr std::string_view DELETE_SOFT_FAILED_EXTREMITIES =
      "delete_soft_failed_extremities";
  static constexpr std::string_view POPULATE_STREAM_ORDERING2 =
      "populate_stream_ordering2";
  static constexpr std::string_view INDEX_STREAM_ORDERING2 =
      "index_stream_ordering2";
  static constexpr std::string_view INDEX_STREAM_ORDERING2_CONTAINS_URL =
      "index_stream_ordering2_contains_url";
  static constexpr std::string_view INDEX_STREAM_ORDERING2_ROOM_ORDER =
      "index_stream_ordering2_room_order";
  static constexpr std::string_view INDEX_STREAM_ORDERING2_ROOM_STREAM =
      "index_stream_ordering2_room_stream";
  static constexpr std::string_view INDEX_STREAM_ORDERING2_TS =
      "index_stream_ordering2_ts";
  static constexpr std::string_view REPLACE_STREAM_ORDERING_COLUMN =
      "replace_stream_ordering_column";

  static constexpr std::string_view EVENT_EDGES_REPLACE_INDEX =
      "event_edges_replace_index";

  static constexpr std::string_view EVENTS_POPULATE_STATE_KEY_REJECTIONS =
      "events_populate_state_key_rejections";

  static constexpr std::string_view EVENTS_JUMP_TO_DATE_INDEX =
      "events_jump_to_date_index";

  static constexpr std::string_view
      CURRENT_STATE_EVENTS_STREAM_ORDERING_INDEX_UPDATE_NAME =
          "current_state_events_stream_ordering_idx";
  static constexpr std::string_view
      ROOM_MEMBERSHIPS_STREAM_ORDERING_INDEX_UPDATE_NAME =
          "room_memberships_stream_ordering_idx";
  static constexpr std::string_view
      LOCAL_CURRENT_MEMBERSHIP_STREAM_ORDERING_INDEX_UPDATE_NAME =
          "local_current_membership_stream_ordering_idx";

  static constexpr std::string_view
      SLIDING_SYNC_PREFILL_JOINED_ROOMS_TO_RECALCULATE_TABLE_BG_UPDATE =
          "sliding_sync_prefill_joined_rooms_to_recalculate_table_bg_update";
  static constexpr std::string_view SLIDING_SYNC_JOINED_ROOMS_BG_UPDATE =
      "sliding_sync_joined_rooms_bg_update";
  static constexpr std::string_view SLIDING_SYNC_MEMBERSHIP_SNAPSHOTS_BG_UPDATE =
      "sliding_sync_membership_snapshots_bg_update";
  static constexpr std::string_view
      SLIDING_SYNC_MEMBERSHIP_SNAPSHOTS_FIX_FORGOTTEN_COLUMN_BG_UPDATE =
          "sliding_sync_membership_snapshots_fix_forgotten_column_bg_update";

  static constexpr std::string_view
      MARK_UNREFERENCED_STATE_GROUPS_FOR_DELETION_BG_UPDATE =
          "mark_unreferenced_state_groups_for_deletion_bg_update";

  static constexpr std::string_view FIXUP_MAX_DEPTH_CAP = "fixup_max_depth_cap";

  static constexpr std::string_view REDACTIONS_RECHECK_BG_UPDATE =
      "redactions_recheck";

  static constexpr std::string_view EVENT_RESIGN = "event_resign";
};

// ============================================================================
// Константы пакетной загрузки событий и метрика Prometheus
// ============================================================================

inline constexpr std::size_t EVENT_QUEUE_THREADS = 3;
inline constexpr std::size_t EVENT_QUEUE_ITERATIONS = 3;
inline constexpr double EVENT_QUEUE_TIMEOUT_S = 0.1;
inline constexpr std::size_t ITERATIONS_BEFORE_YIELDING = 500;

// Метрика числа активных потоков пакетного чтения событий из БД
// (synapse_event_fetch_ongoing).
[[nodiscard]] pcp::metrics::Gauge& event_fetch_ongoing_gauge();

// ============================================================================
// Исключения и структуры данных хранилища событий
// ============================================================================

// Ошибка повреждения БД: сохранённый event_id не совпадает с вычисленным из JSON.
class DatabaseCorruptionError : public std::runtime_error {
 public:
  DatabaseCorruptionError(std::string room_id_in,
                          std::string persisted_event_id_in,
                          std::string computed_event_id_in);

  std::string room_id;
  std::string persisted_event_id;
  std::string computed_event_id;
};

// Ошибка некорректного события, прочитанного из БД.
class InvalidEventError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// Реэкспорт EventCacheEntry и EventRedactBehaviour из pcp::events для полной
// совместимости типов между слоем событий и слоем хранилища.
using pcp::events::EventCacheEntry;
using pcp::events::EventRedactBehaviour;

// Сырая строка события, извлечённая из БД (перевод _EventRow).
struct EventRow {
  std::string event_id;
  std::int64_t stream_ordering = 0;
  std::optional<std::int64_t> received_ts;
  std::string instance_name = "master";
  std::string json;
  std::string internal_metadata;
  std::optional<std::int32_t> format_version;
  std::optional<std::string> room_version_id;
  std::optional<std::string> rejected_reason;
  std::vector<std::string> unconfirmed_redactions;
  std::vector<std::string> confirmed_redactions;
  bool outlier = false;
};

// Краткие метаданные события, возвращаемые get_metadata_for_event
// (перевод EventMetadata из events_worker.py).
struct EventWorkerMetadata {
  std::string sender;
  std::optional<std::int64_t> received_ts;

  [[nodiscard]] bool operator==(const EventWorkerMetadata&) const = default;
};

// Строка прямого потока событий / ex_outlier_stream для репликации.
struct ForwardEventStreamRow {
  std::int64_t stream_ordering = 0;
  std::string event_id;
  std::string room_id;
  std::string type;
  std::optional<std::string> state_key;
  std::optional<std::string> redacts;
  std::optional<std::string> relates_to_id;
  std::optional<std::string> membership;
  bool rejected = false;
  bool outlier = false;

  [[nodiscard]] bool operator==(const ForwardEventStreamRow&) const = default;
};

// Строка обратного потока событий (backfill) для репликации.
struct BackfillEventStreamRow {
  std::int64_t stream_ordering = 0;
  std::string event_id;
  std::string room_id;
  std::string type;
  std::optional<std::string> state_key;
  std::optional<std::string> redacts;
  std::optional<std::string> relates_to_id;

  [[nodiscard]] bool operator==(const BackfillEventStreamRow&) const = default;
};

// Результат пакетной выборки обратного потока событий (updates, upper_bound, limited).
struct BackfillEventRowsResult {
  std::vector<BackfillEventStreamRow> updates;
  std::int64_t upper_bound = 0;
  bool limited = false;
};

// Строка потока дельт текущего состояния комнаты (current_state_delta_stream).
struct CurrentStateDeltaRow {
  std::int64_t stream_id = 0;
  std::string room_id;
  std::string type;
  std::string state_key;
  std::optional<std::string> event_id;

  [[nodiscard]] bool operator==(const CurrentStateDeltaRow&) const = default;
};

// Результат выборки current_state_delta_stream (updates, new_last_token, limited).
struct CurrentStateDeltasResult {
  std::vector<CurrentStateDeltaRow> updates;
  std::int64_t new_last_token = 0;
  bool limited = false;
};

// Строка потока снятия флага частичного состояния событий (un_partial_stated_event_stream).
struct UnPartialStatedEventStreamRow {
  std::int64_t stream_id = 0;
  std::string event_id;
  bool rejection_status_changed = false;

  [[nodiscard]] bool operator==(const UnPartialStatedEventStreamRow&) const = default;
};

// Результат выборки un_partial_stated_event_stream.
struct UnPartialStatedEventStreamResult {
  std::vector<UnPartialStatedEventStreamRow> updates;
  std::int64_t upto_token = 0;
  bool limited = false;
};

// Запись следующего истекающего события (event_expiry).
struct ExpiringEventRow {
  std::string event_id;
  std::int64_t expiry_ts = 0;

  [[nodiscard]] bool operator==(const ExpiringEventRow&) const = default;
};

// Имена потоков репликации (соответствуют synapse/replication/tcp/streams/*).
struct ReplicationStreamNames {
  static constexpr std::string_view EVENTS = "events";
  static constexpr std::string_view BACKFILL = "backfill";
  static constexpr std::string_view UN_PARTIAL_STATED_EVENTS =
      "un_partial_stated_events";
  static constexpr std::string_view STICKY_EVENTS = "sticky_events";
};

// Опциональные хуки интеграции EventsWorkerStore с внешним кэшем (Redis) и репликацией.
struct EventsWorkerHooks {
  // Уведомление репликации при завершении генерации потоковых ID.
  pcp::storage::util::NotifyReplicationCallback notify_replication;

  // Внешний асинхронный кэш событий (например, Redis), расширяющий AsyncLruCache.
  std::function<std::optional<EventCacheEntry>(const std::string& event_id,
                                               bool update_metrics)>
      external_cache_get;
  std::function<void(const std::string& event_id, const EventCacheEntry& entry)>
      external_cache_set;
  std::function<void(const std::string& event_id)> external_cache_invalidate;
  std::function<void(const std::string& room_id)> external_cache_invalidate_room;

  // Опциональный хук отправки инвалидации кэша на другие воркеры репликации.
  std::function<void(const std::string& cache_name,
                     const std::optional<CacheKey>& keys)>
      send_invalidation_to_replication;
};

// ============================================================================
// EventsWorkerStore — воркер-совместимое хранилище чтения и кэширования событий
// (перевод synapse/storage/databases/main/events_worker.py)
// ============================================================================

class EventsWorkerStore : public pcp::storage::SQLBaseStore {
 public:
  // Конструктор с явным стартовым соединением БД (как в DataStore / HomeServer).
  EventsWorkerStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> background_updater = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      EventsWorkerHooks hooks = {});

  // Конструктор без явного db_conn: открывает соединение из пула для инициализации.
  EventsWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> background_updater = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      EventsWorkerHooks hooks = {});

  ~EventsWorkerStore() override;

  EventsWorkerStore(const EventsWorkerStore&) = delete;
  EventsWorkerStore& operator=(const EventsWorkerStore&) = delete;

  // Управление режимом выделенных потоков пакетного чтения (аналог
  // USE_DEDICATED_DB_THREADS_FOR_EVENT_FETCHING).
  [[nodiscard]] bool use_dedicated_db_threads_for_event_fetching() const noexcept {
    return use_dedicated_db_threads_for_event_fetching_.load(
        std::memory_order_acquire);
  }
  void set_use_dedicated_db_threads_for_event_fetching(bool enabled) noexcept {
    use_dedicated_db_threads_for_event_fetching_.store(
        enabled, std::memory_order_release);
  }

  // --- Доступ к генераторам потоковых ID, кэшам и планировщику обновлений ---

  [[nodiscard]] pcp::storage::util::MultiWriterIdGenerator& stream_id_gen() noexcept {
    return *stream_id_gen_;
  }
  [[nodiscard]] const pcp::storage::util::MultiWriterIdGenerator&
  stream_id_gen() const noexcept {
    return *stream_id_gen_;
  }

  [[nodiscard]] pcp::storage::util::BackwardsMultiWriterIdGenerator&
  backfill_id_gen() noexcept {
    return *backfill_id_gen_;
  }
  [[nodiscard]] const pcp::storage::util::BackwardsMultiWriterIdGenerator&
  backfill_id_gen() const noexcept {
    return *backfill_id_gen_;
  }

  [[nodiscard]] pcp::storage::util::MultiWriterIdGenerator&
  un_partial_stated_events_stream_id_gen() noexcept {
    return *un_partial_stated_events_stream_id_gen_;
  }
  [[nodiscard]] const pcp::storage::util::MultiWriterIdGenerator&
  un_partial_stated_events_stream_id_gen() const noexcept {
    return *un_partial_stated_events_stream_id_gen_;
  }

  [[nodiscard]] pcp::storage::util::SequenceGenerator& event_chain_id_gen() noexcept {
    return *event_chain_id_gen_;
  }
  [[nodiscard]] const pcp::storage::util::SequenceGenerator&
  event_chain_id_gen() const noexcept {
    return *event_chain_id_gen_;
  }

  [[nodiscard]] pcp::util::caches::StreamChangeCache&
  curr_state_delta_stream_cache() noexcept {
    return *curr_state_delta_stream_cache_;
  }
  [[nodiscard]] const pcp::util::caches::StreamChangeCache&
  curr_state_delta_stream_cache() const noexcept {
    return *curr_state_delta_stream_cache_;
  }

  [[nodiscard]] pcp::util::caches::StreamChangeCache& events_stream_cache() noexcept {
    return *events_stream_cache_;
  }
  [[nodiscard]] const pcp::util::caches::StreamChangeCache&
  events_stream_cache() const noexcept {
    return *events_stream_cache_;
  }

  [[nodiscard]] pcp::util::caches::StreamChangeCache&
  membership_stream_cache() noexcept {
    return *membership_stream_cache_;
  }
  [[nodiscard]] const pcp::util::caches::StreamChangeCache&
  membership_stream_cache() const noexcept {
    return *membership_stream_cache_;
  }

  [[nodiscard]] std::shared_ptr<BackgroundUpdater> background_updater()
      const noexcept {
    return background_updater_;
  }

  [[nodiscard]] const std::string& instance_name() const noexcept {
    return instance_name_;
  }

  // Проверяет, принадлежит ли user_id / room_alias текущему серверу.
  [[nodiscard]] bool is_mine_id(std::string_view entity_id) const noexcept;

  // --- Потоки и репликация ---

  [[nodiscard]] std::int64_t get_un_partial_stated_events_token(
      std::string_view instance_name) const;

  [[nodiscard]] UnPartialStatedEventStreamResult
  get_un_partial_stated_events_from_stream(const std::string& instance_name,
                                           std::int64_t last_id,
                                           std::int64_t current_id,
                                           std::int64_t limit);

  void process_replication_rows(std::string_view stream_name,
                                std::string_view instance_name,
                                std::int64_t token,
                                const std::vector<ReplicationRow>& rows) override;

  void process_replication_position(std::string_view stream_name,
                                    std::string_view instance_name,
                                    std::int64_t token) override;

  // --- Чтение и кэширование событий ---

  // Проверяет, было ли содержимое события стёрто в БД вследствие редакции.
  [[nodiscard]] bool have_censored_event(const std::string& event_id);

  // Получает одно событие по event_id с учётом политики редакции, prev_content,
  // allow_rejected, allow_none и проверки room_id.
  [[nodiscard]] pcp::events::EventPtr get_event(
      const std::string& event_id,
      EventRedactBehaviour redact_behaviour = EventRedactBehaviour::redact,
      bool get_prev_content = false,
      bool allow_rejected = false,
      bool allow_none = false,
      const std::optional<std::string>& check_room_id = std::nullopt);

  // Получает словарь event_id -> EventPtr; неизвестные/отфильтрованные события опускаются.
  [[nodiscard]] std::unordered_map<std::string, pcp::events::EventPtr> get_events(
      const std::vector<std::string>& event_ids,
      EventRedactBehaviour redact_behaviour = EventRedactBehaviour::redact,
      bool get_prev_content = false,
      bool allow_rejected = false,
      const std::optional<std::string>& check_room_id = std::nullopt);

  // Получает список событий в точном порядке event_ids.
  [[nodiscard]] std::vector<pcp::events::EventPtr> get_events_as_list(
      const std::vector<std::string>& event_ids,
      EventRedactBehaviour redact_behaviour = EventRedactBehaviour::redact,
      bool get_prev_content = false,
      bool allow_rejected = false,
      const std::optional<std::string>& check_room_id = std::nullopt);

  // Возвращает сырой JSON события из таблицы event_json (std::nullopt при allow_none=true).
  [[nodiscard]] std::optional<pcp::Json> get_event_json(
      const std::string& event_id, bool allow_none = false);

  // Загружает записи кэша событий (без применения редакции к полю event) из кэша или БД.
  [[nodiscard]] std::unordered_map<std::string, EventCacheEntry>
  get_unredacted_events_from_cache_or_db(
      const std::vector<std::string>& event_ids, bool allow_rejected = false);

  // Определяет, должно ли событие быть отредактировано (и каким redaction event_id),
  // проверяя таблицы redactions и room_ban_redactions (MSC4293).
  [[nodiscard]] std::optional<std::string> get_redaction_censor(
      const std::string& event_id);

  [[nodiscard]] std::optional<std::string> get_redaction_censor(
      const pcp::events::EventBase& original_ev,
      const std::vector<std::string>& unconfirmed_redactions,
      const std::vector<std::string>& confirmed_redactions,
      const std::unordered_map<std::string, pcp::events::EventPtr>& event_map);

  // --- Управление и инвалидация кэша событий ---

  void invalidate_get_event_cache_after_txn(LoggingTransaction& txn,
                                            const std::string& event_id);

  void invalidate_get_event_cache_room_after_txn(LoggingTransaction& txn,
                                                 const std::string& room_id);

  void _invalidate_async_get_event_cache(const std::string& event_id);
  void _invalidate_local_get_event_cache(const std::string& event_id);
  void _invalidate_local_get_event_cache_room_id(const std::string& room_id);
  void _invalidate_async_get_event_cache_room_id(const std::string& room_id);

  // Добавляет сохранённое событие напрямую в локальный/внешний кэш событий и weak-карту
  // (используется PersistEventsStore::_add_to_cache).
  void cache_persisted_event(const std::string& event_id,
                             const pcp::events::EventPtr& event,
                             const pcp::events::EventPtr& redacted_event,
                             bool update_external_cache = true);

  // Возвращает запись локального кэша событий без обращения к БД.
  [[nodiscard]] std::optional<EventCacheEntry> get_event_from_local_cache_only(
      const std::string& event_id, bool update_metrics = true);

  // Регистрирует транзакционную инвалидацию именованного кэша с публикацией в поток.
  void invalidate_cache_and_stream_txn(LoggingTransaction& txn,
                                       const std::string& cache_name,
                                       const std::optional<CacheKey>& key);

  void invalidate_state_caches_and_stream_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const std::vector<std::string>& members_changed);

  void invalidate_state_caches_all_and_stream_txn(LoggingTransaction& txn,
                                                  const std::string& room_id);

  // Инвалидирует кэши хранилища при сохранении события (в рамках транзакции).
  void invalidate_caches_for_event_txn(
      LoggingTransaction& txn,
      std::int64_t stream_ordering,
      const std::string& event_id,
      const std::string& room_id,
      const std::string& event_type,
      const std::optional<std::string>& state_key,
      const std::optional<std::string>& redacts,
      const std::optional<std::string>& relates_to,
      bool backfilled,
      const std::optional<std::string>& membership = std::nullopt);

  // --- Усечённое состояние (stripped state) для invite / knock ---

  [[nodiscard]] std::vector<pcp::Json> get_stripped_room_state_from_event_context(
      const pcp::events::EventBase& event,
      const pcp::events::EventContext& context);

  [[nodiscard]] std::vector<std::string>
  get_stripped_room_state_ids_from_event_context(
      const pcp::events::EventBase& event,
      const pcp::events::EventContext& context);

  // --- Проверки наличия событий, сложности комнаты и потоковых выборок ---

  [[nodiscard]] std::unordered_set<std::string> have_events_in_timeline(
      const std::vector<std::string>& event_ids);

  [[nodiscard]] std::unordered_set<std::string> have_seen_events(
      const std::string& room_id, const std::vector<std::string>& event_ids);

  [[nodiscard]] std::unordered_map<std::string, bool> _have_seen_events_dict(
      const std::string& room_id, const std::vector<std::string>& event_ids);

  [[nodiscard]] bool have_seen_event(const std::string& room_id,
                                     const std::string& event_id);

  void invalidate_have_seen_event(const std::string& room_id,
                                  const std::optional<std::string>& event_id = std::nullopt);

  [[nodiscard]] std::int64_t _get_current_state_event_counts_txn(
      LoggingTransaction& txn, const std::string& room_id);

  [[nodiscard]] std::int64_t get_current_state_event_counts(
      const std::string& room_id);

  [[nodiscard]] std::map<std::string, double> get_room_complexity(
      const std::string& room_id);

  [[nodiscard]] std::vector<ForwardEventStreamRow> get_all_new_forward_event_rows(
      const std::string& instance_name,
      std::int64_t last_id,
      std::int64_t current_id,
      std::int64_t limit);

  [[nodiscard]] std::vector<ForwardEventStreamRow> get_ex_outlier_stream_rows(
      const std::string& instance_name,
      std::int64_t last_id,
      std::int64_t current_id);

  [[nodiscard]] BackfillEventRowsResult get_all_new_backfill_event_rows(
      const std::string& instance_name,
      std::int64_t last_id,
      std::int64_t current_id,
      std::int64_t limit);

  [[nodiscard]] CurrentStateDeltasResult get_all_updated_current_state_deltas(
      const std::string& instance_name,
      std::int64_t from_token,
      std::int64_t to_token,
      std::int64_t target_row_count);

  [[nodiscard]] std::unordered_map<std::string, std::optional<std::string>>
  get_senders_for_event_ids(const std::vector<std::string>& event_ids);

  // Возвращает (topological_ordering, stream_ordering); бросает SynapseError(404)
  // при отсутствии события в комнате.
  [[nodiscard]] std::pair<std::int64_t, std::int64_t> get_event_ordering(
      const std::string& event_id, const std::string& room_id);

  // Удобная перегрузка get_event_ordering без room_id.
  [[nodiscard]] std::pair<std::int64_t, std::int64_t> get_event_ordering(
      const std::string& event_id);

  // Возвращает RoomStreamToken для события по (event_id, room_id) или event_id.
  [[nodiscard]] pcp::types::RoomStreamToken get_stream_token_for_event(
      const std::string& event_id, const std::string& room_id);
  [[nodiscard]] pcp::types::RoomStreamToken get_stream_token_for_event(
      const std::string& event_id);

  [[nodiscard]] std::optional<ExpiringEventRow> get_next_event_to_expire();

  // --- Дедупликация по transaction_id ---

  [[nodiscard]] std::optional<std::string>
  get_event_id_from_transaction_id_and_device_id(const std::string& room_id,
                                                 const std::string& user_id,
                                                 const std::string& device_id,
                                                 const std::string& txn_id);

  // Удобный метод извлечения события целиком по (room_id, user_id, device_id, txn_id).
  [[nodiscard]] pcp::events::EventPtr get_event_from_txn_id(
      const std::string& room_id,
      const std::string& user_id,
      const std::string& device_id,
      const std::string& txn_id);

  // Устаревший поиск в таблице event_txn_id (room_id, user_id, token_id, txn_id).
  [[nodiscard]] std::optional<std::string> get_event_id_from_txn_id_and_token_id(
      const std::string& room_id,
      const std::string& user_id,
      std::int64_t token_id,
      const std::string& txn_id);

  [[nodiscard]] std::unordered_map<std::string, std::string>
  get_already_persisted_events(
      const std::vector<pcp::events::EventPtr>& events);

  void _cleanup_old_transaction_ids();

  // --- Проверка разрывов (gaps) и поиск по метке времени ---

  [[nodiscard]] bool is_event_next_to_backward_gap(
      const pcp::events::EventBase& event);

  [[nodiscard]] bool is_event_next_to_forward_gap(
      const pcp::events::EventBase& event);

  [[nodiscard]] std::optional<std::string> get_event_id_for_timestamp(
      const std::string& room_id,
      std::int64_t timestamp,
      pcp::api::Direction direction);

  // --- Частичное состояние (faster joins / partial state) и отклонения ---

  [[nodiscard]] std::unordered_map<std::string, bool> get_partial_state_events(
      const std::vector<std::string>& event_ids);

  [[nodiscard]] bool is_partial_state_event(const std::string& event_id);

  void invalidate_is_partial_state_event(const std::string& event_id);

  [[nodiscard]] std::vector<std::string> get_partial_state_events_batch(
      const std::string& room_id);

  [[nodiscard]] static std::vector<std::string>
  _get_partial_state_events_batch_txn(LoggingTransaction& txn,
                                      const std::string& room_id);

  void mark_event_rejected_txn(
      LoggingTransaction& txn,
      const std::string& event_id,
      const std::optional<std::string>& rejection_reason);

  // --- Запросы по пользователям, Sliding Sync и метаданным ---

  [[nodiscard]] std::vector<std::string> get_events_sent_by_user_in_room(
      const std::string& user_id,
      const std::string& room_id,
      std::int64_t limit,
      const std::optional<std::vector<std::string>>& filter = std::nullopt,
      std::optional<std::int64_t> before_ts = std::nullopt,
      std::optional<std::int64_t> after_ts = std::nullopt);

  [[nodiscard]] bool have_finished_sliding_sync_background_jobs();

  [[nodiscard]] std::int64_t get_sent_invite_count_by_user(
      const std::string& user_id, std::int64_t from_ts);

  [[nodiscard]] std::optional<EventWorkerMetadata> get_metadata_for_event(
      const std::string& room_id, const std::string& event_id);

 protected:
  // Внутренний кэш событий с расширяемым хуком внешнего кэша.
  class EventAsyncLruCache final
      : public pcp::util::caches::AsyncLruCache<std::string, EventCacheEntry> {
   public:
    EventAsyncLruCache(
        pcp::util::caches::LruCacheOptions<std::string, EventCacheEntry> options,
        EventsWorkerHooks* hooks);

    std::optional<EventCacheEntry> get_external(
        const std::string& key, bool update_metrics = true) override;

    void set_external(const std::string& key,
                      const EventCacheEntry& value) override;

    void invalidate(const std::string& key) override;

   private:
    EventsWorkerHooks* hooks_ = nullptr;
  };

  void init_with_connection(LoggingDatabaseConnection& db_conn);

  [[nodiscard]] std::unordered_map<std::string, EventCacheEntry>
  _get_events_from_cache(const std::vector<std::string>& events,
                         bool update_metrics = true);

  [[nodiscard]] std::unordered_map<std::string, EventCacheEntry>
  _get_events_from_external_cache(const std::vector<std::string>& events,
                                  bool update_metrics = true);

  [[nodiscard]] std::unordered_map<std::string, EventCacheEntry>
  _get_events_from_local_cache(const std::vector<std::string>& events,
                               bool update_metrics = true);

  [[nodiscard]] std::unordered_map<std::string, EventCacheEntry>
  _get_events_from_db(const std::vector<std::string>& event_ids);

  [[nodiscard]] std::unordered_map<std::string, EventRow> _enqueue_events(
      const std::vector<std::string>& events);

  [[nodiscard]] std::unordered_map<std::string, EventRow> _fetch_event_rows(
      LoggingTransaction& txn, const std::vector<std::string>& event_ids);

  [[nodiscard]] pcp::events::EventPtr _maybe_redact_event_row(
      const pcp::events::EventPtr& original_ev,
      const std::vector<std::string>& unconfirmed_redactions,
      const std::vector<std::string>& confirmed_redactions,
      const std::unordered_map<std::string, pcp::events::EventPtr>& event_map);

  void _maybe_start_fetch_thread();
  void _fetch_thread();
  void _fetch_loop(LoggingDatabaseConnection& conn);

  struct FetchRequest {
    std::vector<std::string> event_ids;
    std::promise<std::unordered_map<std::string, EventRow>> promise;
  };

  void _fetch_event_list(LoggingDatabaseConnection& conn,
                         std::vector<std::shared_ptr<FetchRequest>>& event_list);

  // Зависимости и настройки.
  std::shared_ptr<BackgroundUpdater> background_updater_;
  EventsWorkerHooks hooks_;
  std::string instance_name_ = "master";
  pcp::types::StateFilter room_prejoin_state_types_;
  std::atomic<bool> use_dedicated_db_threads_for_event_fetching_{true};
  std::atomic<bool> has_finished_sliding_sync_background_jobs_{false};
  std::shared_ptr<std::atomic<bool>> alive_flag_;
  std::shared_ptr<pcp::util::LoopingCall> cleanup_txn_ids_loop_;

  // Генераторы потоковых ID и последовательностей.
  std::unique_ptr<pcp::storage::util::MultiWriterIdGenerator> stream_id_gen_;
  std::unique_ptr<pcp::storage::util::BackwardsMultiWriterIdGenerator>
      backfill_id_gen_;
  std::unique_ptr<pcp::storage::util::MultiWriterIdGenerator>
      un_partial_stated_events_stream_id_gen_;
  std::unique_ptr<pcp::storage::util::SequenceGenerator> event_chain_id_gen_;

  // Потоковые кэши изменений.
  std::unique_ptr<pcp::util::caches::StreamChangeCache>
      curr_state_delta_stream_cache_;
  std::unique_ptr<pcp::util::caches::StreamChangeCache> events_stream_cache_;
  std::unique_ptr<pcp::util::caches::StreamChangeCache> membership_stream_cache_;

  // LRU-кэш событий и слабые ссылки на уже загруженные неотредактированные события.
  std::unique_ptr<EventAsyncLruCache> get_event_cache_;

  mutable std::mutex event_ref_mutex_;
  std::unordered_map<std::string, std::weak_ptr<const pcp::events::EventBase>>
      event_ref_;

  // Дедупликация конкурентных загрузок одного и того же event_id из БД.
  struct InFlightEventFetch {
    std::shared_future<std::unordered_map<std::string, EventCacheEntry>> future;
  };
  mutable std::mutex current_fetches_mutex_;
  std::unordered_map<std::string, std::shared_ptr<InFlightEventFetch>>
      current_event_fetches_;

  // Очередь и пул фоновых потоков пакетного чтения событий из БД.
  std::mutex event_fetch_mutex_;
  std::condition_variable event_fetch_cv_;
  std::vector<std::shared_ptr<FetchRequest>> event_fetch_list_;
  std::size_t event_fetch_ongoing_ = 0;
  bool stopping_fetch_threads_ = false;
  std::mutex fetch_threads_mutex_;
  std::vector<std::thread> fetch_threads_;

  // Кэши методов (@cached / @cachedList).
  using RoomEventKey = std::pair<std::string, std::string>;
  std::unique_ptr<pcp::util::caches::LruCache<RoomEventKey, bool>>
      have_seen_event_cache_;
  std::unique_ptr<
      pcp::util::caches::LruCache<RoomEventKey, std::pair<std::int64_t, std::int64_t>>>
      get_event_ordering_cache_;
  std::unique_ptr<pcp::util::caches::LruCache<std::string, bool>>
      is_partial_state_event_cache_;
  std::unique_ptr<
      pcp::util::caches::LruCache<RoomEventKey, std::optional<EventWorkerMetadata>>>
      get_metadata_for_event_cache_;
};

}  // namespace pcp::storage::main
