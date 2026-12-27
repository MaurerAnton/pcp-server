#pragma once

// Хранилище федеративного графа событий, цепочек авторизации, State DAG (MSC4242),
// экстремумов, backfill, staging-очереди и хешей ссылок PCP Server.
// Перевод synapse/storage/databases/main/event_federation.py (2778 строк) с
// сопутствующими методами из signatures.py и devices.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/events/builder.hpp"
#include "pcp/events/event.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/databases/main/transactions_cache.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/util/caches/deferred_cache.hpp"
#include "pcp/util/caches/lrucache.hpp"
#include "pcp/util/clock.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pcp::storage::main {

// ============================================================================
// Константы, метрики Prometheus и структуры данных (event_federation.py)
// ============================================================================

// Параметры экспоненциального backoff при неудачных попытках загрузки событий
// (2ч, 4ч, 8ч, ..., до 2^8 = 256 часов ≈ 10.6 суток; event_federation.py:98-110).
inline constexpr std::int64_t
    BACKFILL_EVENT_EXPONENTIAL_BACKOFF_MAXIMUM_DOUBLING_STEPS = 8;

inline constexpr std::int64_t
    BACKFILL_EVENT_EXPONENTIAL_BACKOFF_STEP_MILLISECONDS = 3600LL * 1000LL;

inline constexpr std::int64_t LONGEST_BACKOFF_PERIOD_MILLISECONDS =
    (std::int64_t{1} << BACKFILL_EVENT_EXPONENTIAL_BACKOFF_MAXIMUM_DOUBLING_STEPS) *
    BACKFILL_EVENT_EXPONENTIAL_BACKOFF_STEP_MILLISECONDS;

static_assert(
    LONGEST_BACKOFF_PERIOD_MILLISECONDS > 0 &&
    LONGEST_BACKOFF_PERIOD_MILLISECONDS <= std::numeric_limits<std::int32_t>::max(),
    "Maximum backfill backoff period must fit in signed 32-bit integer");

// Условная «бесконечность» длины цепочки (2^53 - 1; event_federation.py:116).
inline constexpr std::int64_t MAX_CHAIN_LENGTH = (std::int64_t{1} << 53) - 1;

// Глобальные метрики Prometheus staging-очереди входящей федерации (без SIOF).
[[nodiscard]] pcp::metrics::Gauge& oldest_pdu_in_federation_staging();
[[nodiscard]] pcp::metrics::Gauge& number_pdus_in_federation_queue();
[[nodiscard]] pcp::metrics::Counter& pdus_pruned_from_federation_queue();

// Элемент навигации очереди backfill при обходе DAG по prev_events.
struct BackfillQueueNavigationItem {
  std::int64_t depth = 0;
  std::int64_t stream_ordering = 0;
  std::string event_id;
  std::string type;

  [[nodiscard]] bool operator==(const BackfillQueueNavigationItem&) const = default;
};

// Результат вычисления разности цепочек авторизации и (для State Res v2.1)
// конфликтного подграфа (перевод StateDifference из event_federation.py:129-134).
struct StateDifference {
  // Идентификаторы событий, входящих в auth chain difference.
  std::unordered_set<std::string> auth_difference;
  // Идентификаторы событий конфликтного подграфа (только для State Res v2.1).
  std::optional<std::unordered_set<std::string>> conflicted_subgraph;

  [[nodiscard]] bool operator==(const StateDifference&) const = default;
};

// Исключение, сигнализирующее об отсутствии chain cover индекса для комнаты/событий.
class NoChainCoverIndex : public std::runtime_error {
 public:
  explicit NoChainCoverIndex(const std::string& room_id);
};

// Ребро между двумя цепочками авторизации в таблице event_auth_chain_links.
struct ChainLink {
  std::int64_t origin_sequence_number = 0;
  std::int64_t target_chain_id = 0;
  std::int64_t target_sequence_number = 0;

  [[nodiscard]] bool operator==(const ChainLink&) const = default;
};

using ChainLinksMap = std::unordered_map<std::int64_t, std::vector<ChainLink>>;

// Краткие метаданные комнаты из таблицы rooms (get_room -> (is_public, has_auth_chain_index)).
struct RoomMetaInfo {
  bool is_public = false;
  bool has_auth_chain_index = false;

  [[nodiscard]] bool operator==(const RoomMetaInfo&) const = default;
};

// Поведение обработки отредактированных событий при загрузке (из pcp/events/builder.hpp).
using pcp::events::EventRedactBehaviour;

// ============================================================================
// Свободные алгоритмы материализации chain cover индекса (event_federation.py:2641-2778)
// ============================================================================

// Обходит граф связей между цепочками авторизации от (origin_chain_id, origin_sequence_number),
// обновляя карту достижимых цепочек `materialized` (backwards == true: к корню;
// backwards == false: вперёд для вычисления conflicted subgraph в State Res v2.1).
void materialize_auth_chains(
    std::int64_t origin_chain_id,
    std::int64_t origin_sequence_number,
    const ChainLinksMap& links,
    std::unordered_map<std::int64_t, std::int64_t>& materialized,
    bool backwards = true);

// Обращает направленный граф обратных ссылок цепочек в граф прямых ссылок.
[[nodiscard]] ChainLinksMap generate_forward_links(const ChainLinksMap& links);

// Накапливает достижимые вперёд позиции цепочек из конфликтных событий для State Res v2.1.
void accumulate_forwards_reachable_events(
    std::unordered_map<std::int64_t, std::int64_t>& conflicted_forwards_reachable,
    const ChainLinksMap& back_links,
    const std::unordered_map<std::string, std::pair<std::int64_t, std::int64_t>>&
        conflicted_chain_positions);

// ============================================================================
// EventFederationWorkerStore (перевод event_federation.py + signatures.py + devices.py)
// ============================================================================

class EventFederationWorkerStore : public virtual TransactionWorkerStore {
 public:
  EventFederationWorkerStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      util::NotifyReplicationCallback notify_replication = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  EventFederationWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::string instance_name = "master",
      bool run_background_tasks = false,
      BackgroundUpdater* updates = nullptr,
      util::NotifyReplicationCallback notify_replication = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~EventFederationWorkerStore() override;

  EventFederationWorkerStore(const EventFederationWorkerStore&) = delete;
  EventFederationWorkerStore& operator=(const EventFederationWorkerStore&) = delete;

  // Регистрирует фоновые обновления ограничений и индексов этого хранилища.
  void register_background_updates(BackgroundUpdater& updates);

  // Управление полями, разделяемыми с соседними хранилищами (StreamWorkerStore и др.).
  void set_stream_ordering_month_ago(std::optional<std::int64_t> value) noexcept {
    stream_ordering_month_ago_ = value;
  }
  [[nodiscard]] std::optional<std::int64_t> stream_ordering_month_ago()
      const noexcept {
    return stream_ordering_month_ago_;
  }
  void set_stream_order_on_start(std::int64_t value) noexcept {
    stream_order_on_start_ = value;
  }
  [[nodiscard]] std::int64_t stream_order_on_start() const noexcept {
    return stream_order_on_start_;
  }

  // Флаг, используемый тестами для отключения fallback при отсутствии chain cover индекса.
  bool tests_allow_no_chain_cover_index = true;

  // --- Цепочки авторизации (auth chains) и State Res v2 / v2.1 ---

  [[nodiscard]] std::vector<pcp::events::EventPtr> get_auth_chain(
      const std::string& room_id,
      const std::vector<std::string>& event_ids,
      bool include_given = false);

  [[nodiscard]] std::unordered_set<std::string> get_auth_chain_ids(
      const std::string& room_id,
      const std::vector<std::string>& event_ids,
      bool include_given = false);

  [[nodiscard]] std::unordered_set<std::string> get_auth_chain_difference(
      const std::string& room_id,
      const std::vector<std::unordered_set<std::string>>& state_sets);

  [[nodiscard]] StateDifference get_auth_chain_difference_extended(
      const std::string& room_id,
      const std::vector<std::unordered_set<std::string>>& state_sets,
      const std::optional<std::unordered_set<std::string>>& conflicted_set,
      const std::optional<std::unordered_set<std::string>>&
          additional_backwards_reachable_conflicted_events);

  // --- MSC4242 State DAG ---

  [[nodiscard]] std::unordered_map<std::string, pcp::events::EventPtr>
  get_state_dag(const std::string& room_id,
                const std::unordered_set<std::string>& forward_extrems);

  [[nodiscard]] std::vector<pcp::events::EventPtr> get_missing_events_state_dag(
      const std::string& room_id,
      const std::vector<std::string>& earliest_event_ids,
      const std::vector<std::string>& latest_event_ids,
      std::int64_t limit);

  // --- Экстремумы, глубины и точки backfill ---

  [[nodiscard]] std::vector<std::pair<std::string, std::int64_t>>
  get_backfill_points_in_room(const std::string& room_id,
                              std::int64_t nearby_depth,
                              std::int64_t limit);

  // Возвращает самый ранний (по минимальной глубине) backward extremity / prev_event комнаты.
  [[nodiscard]] std::optional<std::pair<std::string, std::int64_t>>
  get_earliest_prev_event_in_room(const std::string& room_id);

  [[nodiscard]] std::pair<std::optional<std::string>, std::int64_t>
  get_max_depth_of(const std::vector<std::string>& event_ids);

  [[nodiscard]] std::pair<std::optional<std::string>, std::int64_t>
  get_min_depth_of(const std::vector<std::string>& event_ids);

  [[nodiscard]] std::optional<std::int64_t> get_min_depth(
      const std::string& room_id);

  [[nodiscard]] std::vector<std::string> get_prev_events_for_room(
      const std::string& room_id);

  [[nodiscard]] std::vector<std::string> get_prev_events_for_room_txn(
      LoggingTransaction& txn,
      const std::string& room_id);

  [[nodiscard]] std::vector<std::string> get_rooms_with_many_extremities(
      std::int64_t min_count,
      std::int64_t limit,
      const std::vector<std::string>& room_id_filter = {});

  [[nodiscard]] std::unordered_set<std::string> get_latest_event_ids_in_room(
      const std::string& room_id);

  [[nodiscard]] std::unordered_set<std::string> get_state_dag_extremities(
      const std::string& room_id);

  [[nodiscard]] bool have_room_forward_extremities_changed_since(
      const std::string& room_id,
      std::int64_t stream_ordering);

  [[nodiscard]] std::vector<std::string>
  get_forward_extremities_for_room_at_stream_ordering(
      const std::string& room_id,
      std::int64_t stream_ordering);

  // --- Backfill, missing events, failed pull attempts и потомки ---

  [[nodiscard]] std::vector<pcp::events::EventPtr> get_backfill_events(
      const std::string& room_id,
      const std::vector<std::string>& seed_event_id_list,
      std::int64_t limit);

  void record_event_failed_pull_attempt(const std::string& room_id,
                                        const std::string& event_id,
                                        const std::string& cause);

  [[nodiscard]] std::unordered_set<std::string>
  get_event_ids_with_failed_pull_attempts(
      const std::vector<std::string>& event_ids);

  [[nodiscard]] std::unordered_map<std::string, std::int64_t>
  get_event_ids_to_not_pull_from_backoff(
      const std::string& room_id,
      const std::vector<std::string>& event_ids);

  [[nodiscard]] std::vector<pcp::events::EventPtr> get_missing_events(
      const std::string& room_id,
      const std::vector<std::string>& earliest_events,
      const std::vector<std::string>& latest_events,
      std::int64_t limit);

  [[nodiscard]] std::vector<std::string> get_successor_events(
      const std::string& event_id);

  void delete_old_forward_extrem_cache();

  // --- Входящая staging-очередь федерации (federation_inbound_events_staging) ---

  void insert_received_event_to_staging(const std::string& origin,
                                        const pcp::events::EventBase& event);

  [[nodiscard]] std::optional<std::int64_t> remove_received_event_from_staging(
      const std::string& origin,
      const std::string& event_id);

  [[nodiscard]] std::optional<std::pair<std::string, std::string>>
  get_next_staged_event_id_for_room(const std::string& room_id);

  [[nodiscard]] std::optional<std::pair<std::string, pcp::events::EventPtr>>
  get_next_staged_event_for_room(const std::string& room_id,
                                 const pcp::api::RoomVersion& room_version);

  [[nodiscard]] bool prune_staged_events_in_room(
      const std::string& room_id,
      const pcp::api::RoomVersion& room_version);

  [[nodiscard]] std::vector<std::string>
  get_all_rooms_with_staged_incoming_events();

  void get_stats_for_federation_staging();

  // --- Очистка комнаты перед join ---

  void clean_room_for_join(const std::string& room_id);
  void clean_room_for_join_txn(LoggingTransaction& txn,
                               const std::string& room_id);

  // --- Хеши ссылок событий (signatures.py), out-of-band membership и очистка device pokes (devices.py) ---

  [[nodiscard]] std::unordered_map<
      std::string,
      std::unordered_map<std::string, std::vector<std::uint8_t>>>
  get_event_reference_hashes(const std::vector<std::string>& event_ids);

  [[nodiscard]] std::vector<
      std::pair<std::string, std::unordered_map<std::string, std::string>>>
  add_event_hashes(const std::vector<std::string>& event_ids);

  // Возвращает out-of-band события членства (удалённые приглашения/отклонения),
  // сохранённые как outliers с флагом internal_metadata.out_of_band_membership.
  [[nodiscard]] std::vector<pcp::events::EventPtr>
  get_out_of_band_membership_events(
      const std::optional<std::string>& user_id = std::nullopt,
      const std::optional<std::string>& room_id = std::nullopt,
      std::optional<std::int64_t> limit = std::nullopt);

  // Удаляет устаревшие записи из device_lists_outbound_pokes и
  // device_lists_outbound_last_success, сохраняя по одной последней записи на пару
  // (destination, user_id) для последующей ресинхронизации (devices.py:1644-1735).
  void prune_old_outbound_device_pokes(
      std::int64_t prune_age_ms = 24LL * 60LL * 60LL * 1000LL);

  // --- Виртуальные хуки межмодульных запросов (с полноценной SQL-реализацией по умолчанию) ---

  [[nodiscard]] virtual std::optional<RoomMetaInfo> get_room(
      const std::string& room_id);

  [[nodiscard]] virtual std::unordered_map<std::string, pcp::events::EventPtr>
  get_events(const std::vector<std::string>& event_ids,
             EventRedactBehaviour redact_behaviour = EventRedactBehaviour::redact,
             bool allow_rejected = false);

  [[nodiscard]] virtual std::vector<pcp::events::EventPtr> get_events_as_list(
      const std::vector<std::string>& event_ids,
      EventRedactBehaviour redact_behaviour = EventRedactBehaviour::redact,
      bool allow_rejected = false);

 protected:
  void init_event_federation_store(bool run_background_tasks,
                                   BackgroundUpdater* updates);

  [[nodiscard]] std::unordered_set<std::string>
  get_auth_chain_ids_using_cover_index_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const std::vector<std::string>& event_ids,
      bool include_given);

  static void for_each_chain_links(
      LoggingTransaction& txn,
      std::unordered_set<std::int64_t> chains_to_fetch,
      const std::function<void(const ChainLinksMap&)>& callback);

  [[nodiscard]] std::unordered_set<std::string> get_auth_chain_ids_txn(
      LoggingTransaction& txn,
      const std::vector<std::string>& event_ids,
      bool include_given);

  [[nodiscard]] StateDifference get_auth_chain_difference_using_cover_index_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const std::vector<std::unordered_set<std::string>>& state_sets,
      const std::optional<std::unordered_set<std::string>>& conflicted_set =
          std::nullopt,
      const std::optional<std::unordered_set<std::string>>&
          additional_backwards_reachable_conflicted_events = std::nullopt);

  [[nodiscard]] std::unordered_set<std::string>
  fetch_event_ids_from_chains_txn(
      LoggingTransaction& txn,
      const std::unordered_map<std::int64_t,
                               std::pair<std::int64_t, std::int64_t>>& chains);

  [[nodiscard]] std::unordered_set<std::string>
  fixup_auth_chain_difference_sets(
      LoggingTransaction& txn,
      const std::string& room_id,
      std::vector<std::unordered_set<std::string>>& state_sets,
      const std::unordered_set<std::string>& events_missing_chain_info,
      const std::unordered_set<std::string>& events_that_have_chain_index);

  [[nodiscard]] std::unordered_set<std::string> get_auth_chain_difference_txn(
      LoggingTransaction& txn,
      const std::vector<std::unordered_set<std::string>>& state_sets);

  [[nodiscard]] std::vector<std::string> get_missing_events_state_dag_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const std::vector<std::string>& earliest_event_ids,
      const std::vector<std::string>& latest_event_ids,
      std::int64_t limit);

  [[nodiscard]] std::optional<std::int64_t> get_min_depth_interaction(
      LoggingTransaction& txn,
      const std::string& room_id);

  [[nodiscard]] std::vector<std::string> get_forward_extremeties_for_room_cached(
      const std::string& room_id,
      std::int64_t stream_ordering);

  [[nodiscard]] std::vector<BackfillQueueNavigationItem>
  get_connected_prev_event_backfill_results_txn(LoggingTransaction& txn,
                                                const std::string& event_id,
                                                std::int64_t limit);

  [[nodiscard]] std::unordered_set<std::string> get_backfill_events_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const std::vector<std::string>& seed_event_id_list,
      std::int64_t limit);

  void record_event_failed_pull_attempt_upsert_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const std::string& event_id,
      const std::string& cause);

  [[nodiscard]] std::vector<std::string> get_missing_events_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const std::vector<std::string>& earliest_events,
      const std::vector<std::string>& latest_events,
      std::int64_t limit);

  // Кэш event_id -> [(auth_event_id, depth)] (500000 элементов, size_callback = len).
  pcp::util::caches::LruCache<
      std::string,
      std::vector<std::pair<std::string, std::int64_t>>>
      event_auth_cache_;

  // Кэш текущих forward extremities комнаты (get_latest_event_ids_in_room).
  pcp::util::caches::DeferredCache<std::string, std::unordered_set<std::string>>
      latest_event_ids_cache_;

  // Кэш исторических forward extremities на момент stream_ordering.
  pcp::util::caches::DeferredCache<std::pair<std::string, std::int64_t>,
                                   std::vector<std::string>>
      forward_extremities_at_stream_cache_;

  // Кэш эталонных хешей событий (get_event_reference_hash).
  pcp::util::caches::DeferredCache<
      std::string,
      std::unordered_map<std::string, std::vector<std::uint8_t>>>
      event_reference_hash_cache_;

  std::optional<std::int64_t> stream_ordering_month_ago_;
  std::int64_t stream_order_on_start_ = 0;

  std::shared_ptr<std::atomic<bool>> fed_alive_flag_;
  std::shared_ptr<pcp::util::LoopingCall> delete_extrem_cache_loop_;
  std::shared_ptr<pcp::util::LoopingCall> staging_stats_loop_;
};

// ============================================================================
// EventFederationStore (перевод event_federation.py:2564-2639)
// ============================================================================

class EventFederationStore : public EventFederationWorkerStore {
 public:
  static constexpr std::string_view EVENT_AUTH_STATE_ONLY =
      "event_auth_state_only";

  EventFederationStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      util::NotifyReplicationCallback notify_replication = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  EventFederationStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::string instance_name = "master",
      bool run_background_tasks = false,
      BackgroundUpdater* updates = nullptr,
      util::NotifyReplicationCallback notify_replication = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~EventFederationStore() override = default;

  // Регистрирует обработчик фонового обновления EVENT_AUTH_STATE_ONLY и базовые обновления.
  void register_background_updates(BackgroundUpdater& updates);

  // Удаляет записи таблицы event_auth для не-state событий пакетами по batch_size.
  [[nodiscard]] std::int64_t background_delete_non_state_event_auth(
      const pcp::Json& progress,
      std::int64_t batch_size);

 private:
  BackgroundUpdater* updates_ = nullptr;
};

}  // namespace pcp::storage::main
