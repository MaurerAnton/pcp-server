#pragma once

// Хранилище потоков событий, пагинации по stream_ordering и topological_ordering,
// дельт членства и потоковых позиций PCP Server.
// Перевод synapse/storage/databases/main/stream.py (2632 строки) и сопутствующих
// потоковых методов из events_worker.py и controllers/state.py
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/filtering.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/events/event.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/storage/util/id_generators.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/caches/deferred_cache.hpp"
#include "pcp/util/caches/stream_change_cache.hpp"
#include "pcp/util/clock.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pcp::storage::main {

// ============================================================================
// Константы и структуры данных потокового хранилища (stream.py)
// ============================================================================

inline constexpr std::int64_t MAX_STREAM_SIZE = 1000;

inline constexpr std::string_view STREAM_TOKEN = "stream";
inline constexpr std::string_view TOPOLOGICAL_TOKEN = "topological";

// Имена фоновых обновлений Sliding Sync (synapse/types/storage/__init__.py).
inline constexpr std::string_view
    SLIDING_SYNC_PREFILL_JOINED_ROOMS_TO_RECALCULATE_TABLE_BG_UPDATE =
        "sliding_sync_prefill_joined_rooms_to_recalculate_table_bg_update";
inline constexpr std::string_view SLIDING_SYNC_JOINED_ROOMS_BG_UPDATE =
    "sliding_sync_joined_rooms_bg_update";
inline constexpr std::string_view SLIDING_SYNC_MEMBERSHIP_SNAPSHOTS_BG_UPDATE =
    "sliding_sync_membership_snapshots_bg_update";

// Повторное использование структуры из базового слоя хранилища.
using pcp::storage::RoomsForUserStateReset;

// Элемент промежуточного результата пагинации событий (перевод _EventDictReturn).
struct EventDictReturn {
  std::string event_id;
  std::optional<std::int64_t> topological_ordering;
  std::int64_t stream_ordering = 0;

  [[nodiscard]] bool operator==(const EventDictReturn&) const = default;
};

// Контекст событий вокруг заданного события комнаты (перевод _EventsAround).
struct EventsAround {
  std::vector<pcp::events::EventPtr> events_before;
  std::vector<pcp::events::EventPtr> events_after;
  pcp::types::RoomStreamToken start;
  pcp::types::RoomStreamToken end;
};

// Изменение членства пользователя из current_state_delta_stream
// (перевод CurrentStateDeltaMembership из stream.py:127-150).
struct CurrentStateDeltaMembership {
  std::string room_id;
  // Текущее событие членства (nullopt при выходе сервера из комнаты или state reset).
  std::optional<std::string> event_id;
  pcp::types::PersistedEventPosition event_pos;
  std::string membership;
  std::optional<std::string> sender;
  // Предыдущее заменённое событие членства (если было).
  std::optional<std::string> prev_event_id;
  std::optional<pcp::types::PersistedEventPosition> prev_event_pos;
  std::optional<std::string> prev_membership;
  std::optional<std::string> prev_sender;

  [[nodiscard]] bool operator==(
      const CurrentStateDeltaMembership&) const = default;
};

// Пара границ пагинации и направление сортировки (результат generate_pagination_bounds).
struct PaginationBounds {
  // "ASC" или "DESC".
  std::string order;
  std::optional<std::pair<std::optional<std::int64_t>, std::int64_t>> from_bound;
  std::optional<std::pair<std::optional<std::int64_t>, std::int64_t>> to_bound;

  [[nodiscard]] bool operator==(const PaginationBounds&) const = default;
};

// Результат транзакционной пагинации идентификаторов событий.
struct PaginateEventIdsResult {
  std::vector<EventDictReturn> rows;
  pcp::types::RoomStreamToken next_token;
  bool limited = false;
};

// Результат пагинации загруженных событий комнаты.
struct PaginateEventsResult {
  std::vector<pcp::events::EventPtr> events;
  pcp::types::RoomStreamToken next_token;
  bool limited = false;
};

// Координаты и ID события до указанного stream_ordering
// (результат get_room_event_before_stream_ordering).
struct EventOrderingInfo {
  std::int64_t stream_ordering = 0;
  std::int64_t topological_ordering = 0;
  std::string event_id;

  [[nodiscard]] bool operator==(const EventOrderingInfo&) const = default;
};

// Строка прямого потока репликации событий (get_all_new_forward_event_rows /
// get_ex_outlier_stream_rows из events_worker.py:2007-2097).
struct ForwardEventRow {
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

  [[nodiscard]] bool operator==(const ForwardEventRow&) const = default;
};

// Строка потока репликации backfill (get_all_new_backfill_event_rows
// из events_worker.py:2098-2190).
struct BackfillEventRow {
  // Положительный репликационный stream_id (= -stream_ordering).
  std::int64_t stream_id = 0;
  std::string event_id;
  std::string room_id;
  std::string type;
  std::optional<std::string> state_key;
  std::optional<std::string> redacts;
  std::optional<std::string> relates_to_id;

  [[nodiscard]] bool operator==(const BackfillEventRow&) const = default;
};

// Результат get_all_new_backfill_event_rows: (updates, upper_bound, limited).
struct StreamBackfillEventRowsResult {
  std::vector<BackfillEventRow> updates;
  std::int64_t upper_bound = 0;
  bool limited = false;

  [[nodiscard]] bool operator==(
      const StreamBackfillEventRowsResult&) const = default;
};

// Результат get_all_new_event_ids_stream: (next_id, упорядоченный список (event_id, received_ts)).
struct NewEventIdsStreamResult {
  std::int64_t next_id = 0;
  // Сохраняет порядок возрастания stream_ordering (аналог упорядоченного dict в Python).
  std::vector<std::pair<std::string, std::optional<std::int64_t>>>
      event_to_received_ts;

  [[nodiscard]] bool operator==(const NewEventIdsStreamResult&) const = default;
};

// ============================================================================
// Свободные функции построения параметризованных SQL-границ и фильтров (stream.py:152-582)
// ============================================================================

// Строит параметризованное SQL-выражение ограничения двух столбцов значениями:
// на PostgreSQL использует кортежное сравнение `((?, ?) <op> (col1, col2))`,
// на SQLite — развёрнутую дизъюнкцию `(? <strict> col1 OR (? = col1 AND ? <op> col2))`.
// Если values.first == nullopt, ограничивает только второй столбец `(? <op> col2)`.
[[nodiscard]] std::pair<std::string, SqlParams> make_generic_sql_bound(
    std::string_view bound,
    std::pair<std::string_view, std::string_view> column_names,
    std::pair<std::optional<std::int64_t>, std::int64_t> values,
    const DatabaseEngine& engine);

// Строит параметризованное WHERE-выражение пагинации между from_token и to_token.
[[nodiscard]] std::pair<std::string, SqlParams> generate_pagination_where_clause(
    pcp::api::Direction direction,
    std::pair<std::string_view, std::string_view> column_names,
    const std::optional<std::pair<std::optional<std::int64_t>, std::int64_t>>&
        from_token,
    const std::optional<std::pair<std::optional<std::int64_t>, std::int64_t>>&
        to_token,
    const DatabaseEngine& engine);

// Вычисляет направление сортировки ("ASC"/"DESC") и числовые границы пагинации
// для пары RoomStreamToken (с учётом instance_map).
[[nodiscard]] PaginationBounds generate_pagination_bounds(
    pcp::api::Direction direction,
    const std::optional<pcp::types::RoomStreamToken>& from_token,
    const std::optional<pcp::types::RoomStreamToken>& to_token);

// Формирует следующий токен пагинации по последнему возвращённому событию.
[[nodiscard]] pcp::types::RoomStreamToken generate_next_token(
    pcp::api::Direction direction,
    std::optional<std::int64_t> last_topo_ordering,
    std::int64_t last_stream_ordering);

// Проверяет попадание события (instance_name, topological_ordering, stream_ordering)
// в полуинтервал (lower_token, upper_token] с поддержкой live- и historical-токенов.
[[nodiscard]] bool filter_results(
    const std::optional<pcp::types::RoomStreamToken>& lower_token,
    const std::optional<pcp::types::RoomStreamToken>& upper_token,
    const std::optional<std::string>& instance_name,
    std::int64_t topological_ordering,
    std::int64_t stream_ordering);

// Проверяет попадание события (instance_name, stream_ordering) в полуинтервал
// live-токенов (lower_token, upper_token] (требует topological == nullopt).
[[nodiscard]] bool filter_results_by_stream(
    const std::optional<pcp::types::RoomStreamToken>& lower_token,
    const std::optional<pcp::types::RoomStreamToken>& upper_token,
    const std::optional<std::string>& instance_name,
    std::int64_t stream_ordering);

// Преобразует pcp::api::Filter в параметризованное SQL-условие и список аргументов.
[[nodiscard]] std::pair<std::string, SqlParams> filter_to_clause(
    const pcp::api::Filter* event_filter);

// ============================================================================
// StreamWorkerStore (перевод synapse/storage/databases/main/stream.py)
// ============================================================================

class StreamWorkerStore : public virtual SQLBaseStore,
                          public virtual pcp::types::InstanceMapResolver {
 public:
  StreamWorkerStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      util::NotifyReplicationCallback notify_replication = {},
      std::shared_ptr<util::MultiWriterIdGenerator> stream_id_gen = nullptr,
      std::shared_ptr<util::BackwardsMultiWriterIdGenerator> backfill_id_gen =
          nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr);

  StreamWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::string instance_name = "master",
      bool send_federation = true,
      std::vector<std::string> federation_instances = {},
      std::vector<std::string> event_writers = {"master"},
      BackgroundUpdater* updates = nullptr,
      util::NotifyReplicationCallback notify_replication = {},
      std::shared_ptr<util::MultiWriterIdGenerator> stream_id_gen = nullptr,
      std::shared_ptr<util::BackwardsMultiWriterIdGenerator> backfill_id_gen =
          nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr);

  ~StreamWorkerStore() override = default;

  StreamWorkerStore(const StreamWorkerStore&) = delete;
  StreamWorkerStore& operator=(const StreamWorkerStore&) = delete;

  // --- Доступ к потоковым генераторам, кэшам изменений и стартовым позициям ---

  [[nodiscard]] std::int64_t get_room_max_stream_ordering() const;
  [[nodiscard]] std::int64_t get_room_min_stream_ordering() const;
  [[nodiscard]] pcp::types::RoomStreamToken get_room_max_token() const;

  [[nodiscard]] std::shared_ptr<util::MultiWriterIdGenerator>
  get_events_stream_id_generator() const noexcept {
    return stream_id_gen_;
  }

  [[nodiscard]] std::shared_ptr<util::BackwardsMultiWriterIdGenerator>
  get_backfill_stream_id_generator() const noexcept {
    return backfill_id_gen_;
  }

  [[nodiscard]] pcp::util::caches::StreamChangeCache&
  events_stream_cache() noexcept {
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

  [[nodiscard]] std::int64_t stream_order_on_start() const noexcept {
    return stream_order_on_start_;
  }
  [[nodiscard]] std::int64_t min_stream_order_on_start() const noexcept {
    return min_stream_order_on_start_;
  }

  // Продвигает генераторы потоков `events` и `backfill` по репликации.
  void process_replication_position(std::string_view stream_name,
                                    std::string_view instance_name,
                                    std::int64_t token) override;

  // --- Потоки событий и пагинация по комнатам (stream.py:657-941, 2264-2525) ---

  [[nodiscard]] std::unordered_map<std::string, PaginateEventsResult>
  get_room_events_stream_for_rooms(
      const std::vector<std::string>& room_ids,
      const pcp::types::RoomStreamToken& from_key,
      const std::optional<pcp::types::RoomStreamToken>& to_key = std::nullopt,
      pcp::api::Direction direction = pcp::api::Direction::BACKWARDS,
      std::int64_t limit = 0);

  // Псевдоним для paginate_room_events_by_stream_ordering (совместимость с API Synapse).
  [[nodiscard]] PaginateEventsResult get_room_events_stream_for_room(
      const std::string& room_id,
      const pcp::types::RoomStreamToken& from_key,
      const std::optional<pcp::types::RoomStreamToken>& to_key = std::nullopt,
      pcp::api::Direction direction = pcp::api::Direction::BACKWARDS,
      std::int64_t limit = 0);

  [[nodiscard]] PaginateEventsResult paginate_room_events_by_stream_ordering(
      const std::string& room_id,
      const pcp::types::RoomStreamToken& from_key,
      const std::optional<pcp::types::RoomStreamToken>& to_key = std::nullopt,
      pcp::api::Direction direction = pcp::api::Direction::BACKWARDS,
      std::int64_t limit = 0);

  // Псевдоним для paginate_room_events_by_topological_ordering.
  [[nodiscard]] PaginateEventsResult paginate_room_events(
      const std::string& room_id,
      const pcp::types::RoomStreamToken& from_key,
      const std::optional<pcp::types::RoomStreamToken>& to_key = std::nullopt,
      pcp::api::Direction direction = pcp::api::Direction::BACKWARDS,
      std::int64_t limit = 0,
      const pcp::api::Filter* event_filter = nullptr);

  [[nodiscard]] PaginateEventsResult paginate_room_events_by_topological_ordering(
      const std::string& room_id,
      const pcp::types::RoomStreamToken& from_key,
      const std::optional<pcp::types::RoomStreamToken>& to_key = std::nullopt,
      pcp::api::Direction direction = pcp::api::Direction::BACKWARDS,
      std::int64_t limit = 0,
      const pcp::api::Filter* event_filter = nullptr);

  [[nodiscard]] std::unordered_set<std::string> get_rooms_that_changed(
      const std::vector<std::string>& room_ids,
      const pcp::types::RoomStreamToken& from_key) const;

  [[nodiscard]] std::unordered_set<std::string>
  get_rooms_that_have_updates_since_sliding_sync_table(
      const std::vector<std::string>& room_ids,
      const pcp::types::RoomStreamToken& from_key);

  [[nodiscard]] std::unordered_set<std::string>
  get_rooms_that_might_have_updates(
      const std::vector<std::string>& room_ids,
      const pcp::types::RoomStreamToken& from_token) const;

  [[nodiscard]] bool has_room_changed_since(const std::string& room_id,
                                            std::int64_t stream_id) const;

  // --- Изменения членства пользователя (stream.py:942-1404) ---

  [[nodiscard]] std::vector<CurrentStateDeltaMembership>
  get_current_state_delta_membership_changes_for_user(
      const std::string& user_id,
      const pcp::types::RoomStreamToken& from_key,
      const pcp::types::RoomStreamToken& to_key,
      const std::vector<std::string>& excluded_room_ids = {});

  [[nodiscard]] std::unordered_map<std::string, RoomsForUserStateReset>
  get_sliding_sync_membership_changes(
      const std::string& user_id,
      const pcp::types::RoomStreamToken& from_key,
      const pcp::types::RoomStreamToken& to_key,
      const std::unordered_set<std::string>& excluded_room_ids = {});

  [[nodiscard]] std::vector<pcp::events::EventPtr>
  get_membership_changes_for_user(
      const std::string& user_id,
      const pcp::types::RoomStreamToken& from_key,
      const pcp::types::RoomStreamToken& to_key,
      const std::vector<std::string>& excluded_rooms = {});

  // --- Недавние события, последние позиции и контекст вокруг события ---

  [[nodiscard]] std::pair<std::vector<pcp::events::EventPtr>,
                          pcp::types::RoomStreamToken>
  get_recent_events_for_room(const std::string& room_id,
                             std::int64_t limit,
                             const pcp::types::RoomStreamToken& end_token);

  [[nodiscard]] std::pair<std::vector<EventDictReturn>,
                          pcp::types::RoomStreamToken>
  get_recent_event_ids_for_room(const std::string& room_id,
                                std::int64_t limit,
                                const pcp::types::RoomStreamToken& end_token);

  [[nodiscard]] std::optional<EventOrderingInfo>
  get_room_event_before_stream_ordering(const std::string& room_id,
                                        std::int64_t stream_ordering);

  [[nodiscard]] std::optional<std::string>
  get_last_event_id_in_room_before_stream_ordering(
      const std::string& room_id,
      const pcp::types::RoomStreamToken& end_token);

  [[nodiscard]] std::optional<
      std::pair<std::string, pcp::types::PersistedEventPosition>>
  get_last_event_pos_in_room(
      const std::string& room_id,
      const std::vector<std::string>& event_types = {});

  [[nodiscard]] std::optional<
      std::pair<std::string, pcp::types::PersistedEventPosition>>
  get_last_event_pos_in_room_before_stream_ordering(
      const std::string& room_id,
      const pcp::types::RoomStreamToken& end_token,
      const std::vector<std::string>& event_types = {});

  [[nodiscard]] std::unordered_map<std::string, std::int64_t>
  bulk_get_last_event_pos_in_room_before_stream_ordering(
      const std::vector<std::string>& room_ids,
      const pcp::types::RoomStreamToken& end_token);

  [[nodiscard]] std::unordered_map<std::string,
                                   pcp::types::PersistedEventPosition>
  get_first_non_state_event_positions(
      const std::vector<std::string>& room_ids,
      std::int64_t max_stream_ordering);

  [[nodiscard]] pcp::types::RoomStreamToken
  get_current_room_stream_token_for_room_id(const std::string& room_id);

  [[nodiscard]] std::optional<std::int64_t> get_stream_id_for_event_txn(
      LoggingTransaction& txn,
      const std::string& event_id,
      bool allow_none = false) const;

  [[nodiscard]] pcp::types::PersistedEventPosition get_position_for_event(
      const std::string& event_id);

  [[nodiscard]] pcp::types::RoomStreamToken get_topological_token_for_event(
      const std::string& event_id);

  [[nodiscard]] std::int64_t get_current_topological_token(
      const std::string& room_id,
      std::int64_t stream_key);

  [[nodiscard]] EventsAround get_events_around(
      const std::string& room_id,
      const std::string& event_id,
      std::int64_t before_limit,
      std::int64_t after_limit,
      const pcp::api::Filter* event_filter = nullptr);

  [[nodiscard]] NewEventIdsStreamResult get_all_new_event_ids_stream(
      std::int64_t from_id,
      std::int64_t current_id,
      std::int64_t limit);

  [[nodiscard]] std::optional<pcp::types::RoomStreamToken> get_timeline_gaps(
      const std::string& room_id,
      const std::optional<pcp::types::RoomStreamToken>& from_token,
      const pcp::types::RoomStreamToken& to_token);

  // --- Позиции исходящей федерации и резолвер instance_map (stream.py:2170-2260, 2526-2576) ---

  [[nodiscard]] std::int64_t get_federation_out_pos(const std::string& typ);
  void update_federation_out_pos(const std::string& typ,
                                 std::int64_t stream_id);

  // Реализация pcp::types::InstanceMapResolver (с кэшированием в DeferredCache).
  [[nodiscard]] std::int64_t get_id_for_instance(
      std::string_view instance_name) const override;
  [[nodiscard]] std::string get_name_from_instance_id(
      std::int64_t instance_id) const override;

  // --- Потоковые методы репликации и поиска (events_worker.py & controllers/state.py) ---

  [[nodiscard]] std::vector<ForwardEventRow> get_all_new_forward_event_rows(
      const std::string& instance_name,
      std::int64_t last_id,
      std::int64_t current_id,
      std::int64_t limit);

  [[nodiscard]] std::vector<ForwardEventRow> get_ex_outlier_stream_rows(
      const std::string& instance_name,
      std::int64_t last_id,
      std::int64_t current_id);

  [[nodiscard]] StreamBackfillEventRowsResult get_all_new_backfill_event_rows(
      const std::string& instance_name,
      std::int64_t last_id,
      std::int64_t current_id,
      std::int64_t limit);

  // Находит ближайшее к timestamp событие в комнате в заданном направлении (MSC3030).
  [[nodiscard]] std::optional<std::string> get_event_id_for_timestamp(
      const std::string& room_id,
      std::int64_t timestamp,
      pcp::api::Direction direction);

  // Возвращает оценку множества серверов, участвующих в комнате, с учётом
  // комнат в состоянии partial state (объединение partial_state_rooms_servers
  // и текущих серверов в комнате; controllers/state.py).
  [[nodiscard]] std::unordered_set<std::string>
  get_current_hosts_in_room_or_partial_state_approximation(
      const std::string& room_id);

  // Проверяет завершение фоновых обновлений таблиц Sliding Sync (с кэшированием true).
  [[nodiscard]] virtual bool have_finished_sliding_sync_background_jobs();

  // --- Виртуальные хуки межмодульных запросов (с полноценным SQL по умолчанию) ---

  [[nodiscard]] virtual std::unordered_set<std::string>
  get_partial_state_servers_at_join(const std::string& room_id);

  [[nodiscard]] virtual std::unordered_set<std::string>
  get_current_hosts_in_room(const std::string& room_id);

  [[nodiscard]] virtual std::vector<pcp::events::EventPtr> get_events_as_list(
      const std::vector<std::string>& event_ids,
      bool get_prev_content = false,
      bool allow_rejected = false);

 protected:
  struct EventsAroundIdsResult {
    std::vector<std::string> before_event_ids;
    pcp::types::RoomStreamToken start_token;
    std::vector<std::string> after_event_ids;
    pcp::types::RoomStreamToken end_token;
  };

  void init_stream_store(
      LoggingDatabaseConnection* db_conn,
      const std::vector<std::string>& event_writers,
      util::NotifyReplicationCallback notify_replication,
      std::shared_ptr<util::MultiWriterIdGenerator> stream_id_gen,
      std::shared_ptr<util::BackwardsMultiWriterIdGenerator> backfill_id_gen);

  [[nodiscard]] std::unordered_map<std::string, std::optional<std::int64_t>>
  bulk_get_max_event_pos(const std::vector<std::string>& room_ids);

  [[nodiscard]] std::int64_t get_max_topological_txn(
      LoggingTransaction& txn,
      const std::string& room_id) const;

  [[nodiscard]] EventsAroundIdsResult get_events_around_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const std::string& event_id,
      std::int64_t before_limit,
      std::int64_t after_limit,
      const pcp::api::Filter* event_filter) const;

  void reset_federation_positions_txn(LoggingTransaction& txn);

  [[nodiscard]] PaginateEventIdsResult
  paginate_room_events_by_topological_ordering_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const pcp::types::RoomStreamToken& from_token,
      const std::optional<pcp::types::RoomStreamToken>& to_token = std::nullopt,
      pcp::api::Direction direction = pcp::api::Direction::BACKWARDS,
      std::int64_t limit = 0,
      const pcp::api::Filter* event_filter = nullptr) const;

  std::string instance_name_ = "master";
  bool send_federation_ = true;
  std::vector<std::string> federation_shard_instances_;
  std::atomic<bool> need_to_reset_federation_stream_positions_{false};
  std::atomic<bool> has_finished_sliding_sync_background_jobs_{false};

  BackgroundUpdater* updates_ = nullptr;

  std::shared_ptr<util::MultiWriterIdGenerator> stream_id_gen_;
  std::shared_ptr<util::BackwardsMultiWriterIdGenerator> backfill_id_gen_;

  std::unique_ptr<pcp::util::caches::StreamChangeCache> events_stream_cache_;
  std::unique_ptr<pcp::util::caches::StreamChangeCache> membership_stream_cache_;

  std::int64_t stream_order_on_start_ = 0;
  std::int64_t min_stream_order_on_start_ = 0;

  // Кэш максимальных позиций событий в комнатах (_get_max_event_pos).
  pcp::util::caches::DeferredCache<std::string, std::optional<std::int64_t>>
      max_event_pos_cache_;

  // Кэши отображения instance_name <-> instance_id (mutable для const методов InstanceMapResolver).
  mutable pcp::util::caches::DeferredCache<std::string, std::int64_t>
      instance_id_cache_;
  mutable pcp::util::caches::DeferredCache<std::int64_t, std::string>
      instance_name_cache_;
};

}  // namespace pcp::storage::main
