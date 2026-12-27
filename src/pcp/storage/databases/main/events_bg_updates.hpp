#pragma once

// Фоновые обновления таблиц событий, auth chain cover, Sliding Sync и повторная
// подпись событий, а также управление forward extremities комнат Matrix Synapse.
// Перевод synapse/storage/databases/main/events_bg_updates.py (3079 строк) и
// synapse/storage/databases/main/events_forward_extremities.py (126 строк)
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/crypto/event_signing.hpp"
#include "pcp/events/event.hpp"
#include "pcp/events/utils.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/databases/main/events.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/types/state.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/clock.hpp"

#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace pcp::storage::main {

// ============================================================================
// Константы и вспомогательные структуры фоновых обновлений событий
// ============================================================================

// Команды PostgreSQL для замены 32-битного столбца events.stream_ordering
// на 64-битный stream_ordering2 (перевод _REPLACE_STREAM_ORDERING_SQL_COMMANDS).
inline constexpr std::array<std::string_view, 8>
    REPLACE_STREAM_ORDERING_SQL_COMMANDS = {
        "UPDATE events SET stream_ordering2 = stream_ordering "
        "WHERE stream_ordering2 IS NULL",
        "DROP RULE populate_stream_ordering2 ON events",
        "ALTER TABLE events DROP COLUMN stream_ordering",
        "ALTER TABLE events RENAME COLUMN stream_ordering2 TO stream_ordering",
        "ALTER INDEX event_contains_url_index2 RENAME TO event_contains_url_index",
        "ALTER INDEX events_order_room2 RENAME TO events_order_room",
        "ALTER INDEX events_room_stream2 RENAME TO events_room_stream",
        "ALTER INDEX events_ts2 RENAME TO events_ts",
};

// Возвращаемое значение _calculate_chain_cover_txn (перевод _CalculateChainCover).
struct CalculateChainCoverResult {
  // Последняя обработанная позиция (room_id, depth, stream).
  std::string room_id;
  std::int64_t depth = 0;
  std::int64_t stream = 0;

  // Число обработанных строк событий в текущем пакете.
  std::int64_t processed_count = 0;

  // Словарь room_id -> (depth, stream) для комнат, все события которых обработаны
  // и для которых можно установить флаг rooms.has_auth_chain_index = true.
  std::unordered_map<std::string, std::pair<std::int64_t, std::int64_t>>
      finished_room_map;

  [[nodiscard]] bool operator==(const CalculateChainCoverResult&) const = default;
};

// Промежуточный контейнер позиций событий комнаты для
// SLIDING_SYNC_JOINED_ROOMS_BG_UPDATE (перевод _JoinedRoomStreamOrderingUpdate).
struct JoinedRoomStreamOrderingUpdate {
  std::int64_t most_recent_event_stream_ordering = 0;
  std::optional<std::int64_t> most_recent_bump_stamp;

  [[nodiscard]] bool operator==(
      const JoinedRoomStreamOrderingUpdate&) const = default;
};

// Запись дельты текущего состояния комнаты (из таблицы current_state_delta_stream).
struct StateDeltaRecord {
  std::int64_t stream_id = 0;
  std::string room_id;
  std::string event_type;
  std::string state_key;
  std::optional<std::string> event_id;
  std::optional<std::string> prev_event_id;

  [[nodiscard]] bool operator==(const StateDeltaRecord&) const = default;
};

// Сведения об одном forward extremity комнаты (возвращается
// EventForwardExtremitiesStore::get_forward_extremities_for_room).
struct ForwardExtremityInfo {
  std::string event_id;
  std::int64_t state_group = 0;
  std::int64_t depth = 0;
  std::optional<std::int64_t> received_ts;

  [[nodiscard]] bool operator==(const ForwardExtremityInfo&) const = default;
};

// Опциональные хуки интеграции EventsBackgroundUpdatesStore со смежными хранилищами
// (StateDeltasStore, StreamWorkerStore, StateStorageController).
// При незаданных хуках используются полноценные SQL-реализации по умолчанию.
struct EventsBgUpdatesHooks {
  // Возвращает максимальный stream_id в таблице current_state_delta_stream.
  std::function<std::int64_t()> get_max_stream_id_in_current_state_deltas;

  // Возвращает дельты текущего состояния комнаты в интервале (from_token, to_token].
  std::function<std::vector<StateDeltaRecord>(
      LoggingTransaction& txn,
      const std::string& room_id,
      const pcp::types::RoomStreamToken& from_token,
      const std::optional<pcp::types::RoomStreamToken>& to_token)>
      get_current_state_deltas_for_room_txn;

  // Возвращает (event_id, PersistedEventPosition) последнего не-outlier события в комнате.
  std::function<std::optional<
      std::pair<std::string, pcp::types::PersistedEventPosition>>(
      const std::string& room_id,
      const std::optional<std::vector<std::string>>& event_types)>
      get_last_event_pos_in_room;

  // Возвращает текущий максимальный stream_ordering событий комнаты.
  std::function<std::int64_t()> get_room_max_stream_ordering;

  // Возвращает текущие state event_id комнаты с учётом StateFilter.
  std::function<pcp::types::MutableStateMap<std::string>(
      const std::string& room_id,
      const pcp::types::StateFilter& state_filter,
      bool await_full_state)>
      get_current_state_ids;

  // Возвращает исторические state event_id для события с учётом StateFilter.
  std::function<pcp::types::MutableStateMap<std::string>(
      const std::string& event_id,
      const pcp::types::StateFilter& state_filter,
      bool await_full_state)>
      get_state_ids_for_event;

  // Явный ключ подписи сервера для _resign_events (если не задан — берётся из config.key.signing_key).
  std::optional<pcp::crypto::SigningKey> signing_key;

  // Выполнять ли стартовую очистку устаревших данных Sliding Sync в конструкторе.
  bool run_startup_sliding_sync_cleanup = true;
};

// ============================================================================
// Стартовая очистка устаревших записей Sliding Sync после отката/обновления
// (перевод _resolve_stale_data_in_sliding_sync_tables и её помощников)
// ============================================================================

void resolve_stale_data_in_sliding_sync_tables(LoggingTransaction& txn);

void resolve_stale_data_in_sliding_sync_joined_rooms_table(
    LoggingTransaction& txn);

void resolve_stale_data_in_sliding_sync_membership_snapshots_table(
    LoggingTransaction& txn);

// ============================================================================
// EventsBackgroundUpdatesStore — регистрация и исполнение всех фоновых
// обновлений таблиц событий и Sliding Sync
// (перевод synapse/storage/databases/main/events_bg_updates.py)
// ============================================================================

class EventsBackgroundUpdatesStore : public EventsWorkerStore {
 public:
  EventsBackgroundUpdatesStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> background_updater = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr,
      EventsWorkerHooks worker_hooks = {},
      EventsBgUpdatesHooks bg_hooks = {});

  EventsBackgroundUpdatesStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> background_updater = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr,
      EventsWorkerHooks worker_hooks = {},
      EventsBgUpdatesHooks bg_hooks = {});

  ~EventsBackgroundUpdatesStore() override = default;

  EventsBackgroundUpdatesStore(const EventsBackgroundUpdatesStore&) = delete;
  EventsBackgroundUpdatesStore& operator=(const EventsBackgroundUpdatesStore&) =
      delete;

  // --- Обработчики фоновых обновлений (соответствуют методам events_bg_updates.py) ---

  [[nodiscard]] std::int64_t _background_reindex_fields_sender(
      const pcp::Json& progress, std::int64_t batch_size);

  [[nodiscard]] std::int64_t _background_reindex_origin_server_ts(
      const pcp::Json& progress, std::int64_t batch_size);

  [[nodiscard]] std::int64_t _cleanup_extremities_bg_update(
      const pcp::Json& progress, std::int64_t batch_size);

  [[nodiscard]] std::int64_t _redactions_received_ts(
      const pcp::Json& progress, std::int64_t batch_size);

  [[nodiscard]] std::int64_t _redactions_recheck_bg_update(
      const pcp::Json& progress, std::int64_t batch_size);

  [[nodiscard]] std::int64_t _event_fix_redactions_bytes(
      const pcp::Json& progress, std::int64_t batch_size);

  [[nodiscard]] std::int64_t _event_store_labels(
      const pcp::Json& progress, std::int64_t batch_size);

  [[nodiscard]] std::int64_t _rejected_events_metadata(
      const pcp::Json& progress, std::int64_t batch_size);

  [[nodiscard]] std::int64_t _chain_cover_index(
      const pcp::Json& progress, std::int64_t batch_size);

  [[nodiscard]] CalculateChainCoverResult _calculate_chain_cover_txn(
      LoggingTransaction& txn,
      const std::string& last_room_id,
      std::int64_t last_depth,
      std::int64_t last_stream,
      std::optional<std::int64_t> batch_size,
      bool single_room);

  [[nodiscard]] std::int64_t _purged_chain_cover_index(
      const pcp::Json& progress, std::int64_t batch_size);

  [[nodiscard]] std::int64_t _event_arbitrary_relations(
      const pcp::Json& progress, std::int64_t batch_size);

  [[nodiscard]] std::int64_t _background_populate_stream_ordering2(
      const pcp::Json& progress, std::int64_t batch_size);

  [[nodiscard]] std::int64_t _background_replace_stream_ordering_column(
      const pcp::Json& progress, std::int64_t batch_size);

  [[nodiscard]] std::int64_t _background_events_populate_state_key_rejections(
      const pcp::Json& progress, std::int64_t batch_size);

  [[nodiscard]] std::int64_t
  _sliding_sync_prefill_joined_rooms_to_recalculate_table_bg_update(
      const pcp::Json& progress, std::int64_t batch_size);

  [[nodiscard]] std::int64_t _sliding_sync_joined_rooms_bg_update(
      const pcp::Json& progress, std::int64_t batch_size);

  [[nodiscard]] std::int64_t _sliding_sync_membership_snapshots_bg_update(
      const pcp::Json& progress, std::int64_t batch_size);

  [[nodiscard]] std::int64_t
  _sliding_sync_membership_snapshots_fix_forgotten_column_bg_update(
      const pcp::Json& progress, std::int64_t batch_size);

  [[nodiscard]] std::int64_t fixup_max_depth_cap_bg_update(
      const pcp::Json& progress, std::int64_t batch_size);

  [[nodiscard]] std::int64_t _resign_events(
      const pcp::Json& progress, std::int64_t batch_size);

 private:
  void register_all_background_updates();
  void run_startup_cleanup(LoggingDatabaseConnection* db_conn);

  // Реализации запросов к смежным таблицам по умолчанию при отсутствии хуков.
  [[nodiscard]] std::int64_t get_max_stream_id_in_current_state_deltas();

  [[nodiscard]] std::vector<StateDeltaRecord>
  get_current_state_deltas_for_room_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const pcp::types::RoomStreamToken& from_token,
      const std::optional<pcp::types::RoomStreamToken>& to_token);

  [[nodiscard]] std::optional<
      std::pair<std::string, pcp::types::PersistedEventPosition>>
  get_last_event_pos_in_room(
      const std::string& room_id,
      const std::optional<std::vector<std::string>>& event_types);

  [[nodiscard]] std::int64_t get_room_max_stream_ordering();

  [[nodiscard]] pcp::types::MutableStateMap<std::string> get_current_state_ids(
      const std::string& room_id,
      const pcp::types::StateFilter& state_filter,
      bool await_full_state);

  [[nodiscard]] pcp::types::MutableStateMap<std::string> get_state_ids_for_event(
      const std::string& event_id,
      const pcp::types::StateFilter& state_filter,
      bool await_full_state);

  // Возвращает активный BackgroundUpdater, создавая его при необходимости.
  [[nodiscard]] BackgroundUpdater& require_background_updater();

  EventsBgUpdatesHooks bg_hooks_;
};

// ============================================================================
// EventForwardExtremitiesStore — управление forward extremities комнаты
// (перевод synapse/storage/databases/main/events_forward_extremities.py)
// ============================================================================

class EventForwardExtremitiesStore : public pcp::storage::SQLBaseStore {
 public:
  // Опциональный хук отправки инвалидации кэша в репликацию.
  using ReplicationInvalidationCallback = std::function<void(
      const std::string& cache_name, const std::optional<CacheKey>& keys)>;

  EventForwardExtremitiesStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr,
      ReplicationInvalidationCallback send_invalidation_to_replication = {});

  EventForwardExtremitiesStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr,
      ReplicationInvalidationCallback send_invalidation_to_replication = {});

  ~EventForwardExtremitiesStore() override = default;

  EventForwardExtremitiesStore(const EventForwardExtremitiesStore&) = delete;
  EventForwardExtremitiesStore& operator=(const EventForwardExtremitiesStore&) =
      delete;

  // Удаляет лишние forward extremities комнаты, оставляя событие с наибольшим
  // stream_ordering. При удалении хотя бы одной строки инвалидирует кэш
  // get_latest_event_ids_in_room. Выбрасывает SynapseError(400), если экстремумы не найдены.
  [[nodiscard]] std::int64_t delete_forward_extremities_for_room(
      const std::string& room_id);

  // Возвращает список forward extremities комнаты: (event_id, state_group, depth, received_ts).
  [[nodiscard]] std::vector<ForwardExtremityInfo>
  get_forward_extremities_for_room(const std::string& room_id);

 private:
  ReplicationInvalidationCallback send_invalidation_to_replication_;
};

}  // namespace pcp::storage::main
