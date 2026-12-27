#pragma once

// Хранилище состояния соединений Sliding Sync (MSC3575 / MSC4186),
// ленивых списков участников, снимков членства и bump_stamp комнат.
// Перевод synapse/storage/databases/main/sliding_sync.py (а также
// Sliding Sync-выборок из roommember.py и events.py) Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/errors.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/types/sliding_sync.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/caches/lrucache.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"

#include <atomic>
#include <cstdint>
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
#include <vector>

namespace pcp::storage::main {

// ============================================================================
// Константы времени жизни и интервалов обновления Sliding Sync (sliding_sync.py)
// ============================================================================

// Интервал обновления столбца `last_used_ts` в `sliding_sync_connections`
// при использовании позиции соединения клиентом (5 минут).
inline constexpr pcp::util::Duration UPDATE_INTERVAL_LAST_USED_TS =
    pcp::util::Duration::from_minutes(5);

// Срок неактивности соединения, после которого оно считается истёкшим и удаляется (7 дней).
inline constexpr pcp::util::Duration CONNECTION_EXPIRY =
    pcp::util::Duration::from_days(7);

// Периодичность запуска фонового процесса очистки истёкших соединений Sliding Sync (1 час).
inline constexpr pcp::util::Duration CONNECTION_EXPIRY_FREQUENCY =
    pcp::util::Duration::from_hours(1);

// ============================================================================
// Структуры хранения состояния соединения, снимков членства и сводок комнат
// ============================================================================

// Эквивалент `PerConnectionState`, хранящий токены потоков в сериализованном
// строковом формате БД (перевод PerConnectionStateDB из sliding_sync.py).
// При сохранении содержит только изменённые записи (дельту обновлений).
struct PerConnectionStateDB {
  std::optional<int64_t> last_used_ts;

  pcp::types::RoomStatusMap<std::string> rooms;
  pcp::types::RoomStatusMap<std::string> receipts;
  pcp::types::RoomStatusMap<std::string> account_data;
  pcp::types::RoomStatusMap<std::string> sticky_events;

  std::map<std::string, pcp::types::RoomSyncConfig> room_configs;

  // Изменения лениво загруженных участников, сохраняемые вместе с состоянием
  // (используется только при записи в БД).
  std::map<std::string, pcp::types::RoomLazyMembershipChanges>
      room_lazy_membership;

  // Преобразует дельту `MutablePerConnectionState` в БД-представление.
  [[nodiscard]] static PerConnectionStateDB from_state(
      const pcp::types::MutablePerConnectionState& per_connection_state,
      const pcp::types::InstanceMapResolver& resolver);

  // Восстанавливает типизированное состояние `PerConnectionState` из БД-представления.
  [[nodiscard]] pcp::types::PerConnectionState to_state(
      const pcp::types::InstanceMapResolver& resolver) const;

  [[nodiscard]] bool operator==(const PerConnectionStateDB&) const = default;
};

// Сводка метаданных комнаты из таблицы `sliding_sync_joined_rooms`
// (комнаты, в которых участвует хотя бы один локальный пользователь).
struct SlidingSyncJoinedRoomSummary {
  std::string room_id;
  int64_t event_stream_ordering = 0;
  std::optional<int64_t> bump_stamp;
  std::optional<std::string> room_type;
  std::optional<std::string> room_name;
  bool is_encrypted = false;
  std::optional<std::string> tombstone_successor_room_id;

  [[nodiscard]] bool operator==(
      const SlidingSyncJoinedRoomSummary&) const = default;
};

// Снимок членства локального пользователя в таблице `sliding_sync_membership_snapshots`.
struct SlidingSyncMembershipSnapshot {
  std::string room_id;
  std::string user_id;
  std::string sender;
  std::string membership_event_id;
  std::string membership;
  bool forgotten = false;
  int64_t event_stream_ordering = 0;
  std::string event_instance_name;
  bool has_known_state = false;
  std::optional<std::string> room_type;
  std::optional<std::string> room_name;
  bool is_encrypted = false;
  std::optional<std::string> tombstone_successor_room_id;

  [[nodiscard]] bool operator==(
      const SlidingSyncMembershipSnapshot&) const = default;
};

// Объединённая сводка комнаты для пользователя Sliding Sync с актуальным `bump_stamp`,
// метаданными комнаты и снимком членства (результат `get_rooms_for_user_with_bump_stamp`).
struct SlidingSyncRoomWithBumpStamp {
  pcp::storage::RoomsForUserSlidingSync membership;
  int64_t bump_stamp = 0;
  std::optional<std::string> room_name;
  std::optional<std::string> tombstone_successor_room_id;

  [[nodiscard]] bool operator==(
      const SlidingSyncRoomWithBumpStamp&) const = default;
};

// ============================================================================
// SlidingSyncStore (перевод synapse/storage/databases/main/sliding_sync.py)
// ============================================================================

class SlidingSyncStore : public virtual pcp::storage::SQLBaseStore {
 public:
  // Ключ кэша `get_and_clear_connection_positions`:
  // (user_id, device_id, conn_id, connection_position).
  using ConnectionPosCacheKey =
      std::tuple<std::string, std::string, std::string, int64_t>;

  SlidingSyncStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr,
      BackgroundUpdater* updates = nullptr,
      const pcp::types::InstanceMapResolver* instance_map_resolver = nullptr);

  SlidingSyncStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr,
      BackgroundUpdater* updates = nullptr,
      const pcp::types::InstanceMapResolver* instance_map_resolver = nullptr);

  SlidingSyncStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr,
      BackgroundUpdater* updates = nullptr,
      const pcp::types::InstanceMapResolver* instance_map_resolver = nullptr);

  ~SlidingSyncStore() override;

  // Регистрирует все фоновые обновления индексов Sliding Sync в BackgroundUpdater.
  void register_background_updates(BackgroundUpdater& updates);

  // Задаёт внешний резолвер `instance_map` (например, общий для всего DataStore).
  void set_instance_map_resolver(
      const pcp::types::InstanceMapResolver* resolver) noexcept;

  // Возвращает активный резолвер `instance_map` (внешний или встроенный на таблице БД).
  [[nodiscard]] virtual const pcp::types::InstanceMapResolver&
  instance_map_resolver() const;

  // --- Bump stamps и сводки комнат Sliding Sync ---

  // Возвращает `bump_stamp` для комнаты из `sliding_sync_joined_rooms` (или nullopt).
  [[nodiscard]] std::optional<int64_t> get_latest_bump_stamp_for_room(
      const std::string& room_id);

  // Возвращает сводку комнаты из `sliding_sync_joined_rooms` (или nullopt).
  [[nodiscard]] std::optional<SlidingSyncJoinedRoomSummary>
  get_joined_room_summary(const std::string& room_id);

  // Пакетно возвращает сводки комнат из `sliding_sync_joined_rooms`.
  [[nodiscard]] std::map<std::string, SlidingSyncJoinedRoomSummary>
  get_joined_room_summaries(const std::vector<std::string>& room_ids);

  // Возвращает актуальные комнаты пользователя с эффективным `bump_stamp`,
  // объединённым из `sliding_sync_joined_rooms` (для join) и
  // `sliding_sync_membership_snapshots` (COALESCE(j.bump_stamp, m.event_stream_ordering)).
  [[nodiscard]] std::map<std::string, SlidingSyncRoomWithBumpStamp>
  get_rooms_for_user_with_bump_stamp(const std::string& user_id);

  // Возвращает кэшированные снимки членства пользователя из
  // `sliding_sync_membership_snapshots` (аналог
  // `get_sliding_sync_rooms_for_user_from_membership_snapshots` из roommember.py).
  [[nodiscard]] std::map<std::string, pcp::storage::RoomsForUserSlidingSync>
  get_membership_snapshots_for_user(const std::string& user_id);

  // Возвращает комнаты, которые пользователь покинул сам (self-leave) строго
  // после `to_token`, необходимые для перемотки состояния в Sliding Sync.
  [[nodiscard]] std::map<std::string, pcp::storage::RoomsForUserSlidingSync>
  get_self_leave_rooms_after_to_token(const std::string& user_id,
                                      const pcp::types::StreamToken& to_token);

  // Монотонно обновляет `event_stream_ordering` и `bump_stamp` комнаты в
  // `sliding_sync_joined_rooms` внутри транзакции (аналог events.py:2649).
  void update_joined_room_bump_stamp_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      int64_t max_stream_ordering,
      std::optional<int64_t> max_bump_stamp);

  // Создаёт или обновляет запись сводки комнаты в `sliding_sync_joined_rooms`.
  void upsert_joined_room_summary_txn(
      LoggingTransaction& txn,
      const SlidingSyncJoinedRoomSummary& summary);

  // Удаляет комнату из `sliding_sync_joined_rooms` (когда локальных участников не осталось).
  void delete_joined_room_summary_txn(LoggingTransaction& txn,
                                      const std::string& room_id);

  // Создаёт или обновляет снимок членства пользователя в `sliding_sync_membership_snapshots`
  // с последующей инвалидацией кэша снимков.
  void upsert_membership_snapshot_txn(
      LoggingTransaction& txn,
      const SlidingSyncMembershipSnapshot& snapshot);

  // Обновляет флаг `forgotten` в `sliding_sync_membership_snapshots` с инвалидацией кэша.
  void set_membership_snapshot_forgotten_txn(LoggingTransaction& txn,
                                             const std::string& user_id,
                                             const std::string& room_id,
                                             bool forgotten);

  // --- Персистентное состояние соединений Sliding Sync (sliding_sync.py) ---

  // Сохраняет дельту состояния соединения Sliding Sync и возвращает новый `connection_position`.
  // При невалидном `previous_connection_position` выбрасывает `pcp::api::SlidingSyncUnknownPosition`.
  [[nodiscard]] int64_t persist_per_connection_state(
      const std::string& user_id,
      const std::string& device_id,
      const std::string& conn_id,
      std::optional<int64_t> previous_connection_position,
      const pcp::types::MutablePerConnectionState& per_connection_state);

  // Транзакционная реализация `persist_per_connection_state`.
  [[nodiscard]] int64_t persist_per_connection_state_txn(
      LoggingTransaction& txn,
      const std::string& user_id,
      const std::string& device_id,
      const std::string& conn_id,
      std::optional<int64_t> previous_connection_position,
      const PerConnectionStateDB& per_connection_state);

  // Загружает состояние соединения по `connection_position` (с кэшированием до 100 000 записей),
  // обновляет `last_used_ts`, удаляет прочие позиции соединения и очищает неиспользуемые
  // записи `required_state_id`. При неизвестной позиции бросает `SlidingSyncUnknownPosition`.
  [[nodiscard]] pcp::types::PerConnectionState get_and_clear_connection_positions(
      const std::string& user_id,
      const std::string& device_id,
      const std::string& conn_id,
      int64_t connection_position);

  // Транзакционная реализация `get_and_clear_connection_positions`.
  [[nodiscard]] PerConnectionStateDB get_and_clear_connection_positions_txn(
      LoggingTransaction& txn,
      const std::string& user_id,
      const std::string& device_id,
      const std::string& conn_id,
      int64_t connection_position);

  // Возвращает отображение `user_id -> last_seen_ts` для участников комнаты,
  // чьи членства уже отправлялись клиенту в рамках данного соединения/позиции.
  [[nodiscard]] std::map<std::string, int64_t>
  get_sliding_sync_connection_lazy_members(
      int64_t connection_position,
      const std::string& room_id,
      const std::set<std::string>& user_ids);

  [[nodiscard]] std::map<std::string, int64_t>
  get_sliding_sync_connection_lazy_members(
      int64_t connection_position,
      const std::string& room_id,
      const std::vector<std::string>& user_ids);

  // Сохраняет обновлённые и удаляет инвалидированные записи ленивых участников.
  void persist_sliding_sync_connection_lazy_members_txn(
      LoggingTransaction& txn,
      int64_t connection_key,
      int64_t new_connection_position,
      const std::map<std::string, pcp::types::RoomLazyMembershipChanges>&
          all_changes);

  // Фоновый процесс удаления устаревших соединений Sliding Sync (старше CONNECTION_EXPIRY).
  void delete_old_sliding_sync_connections();

  // Инвалидирует локальный кэш `get_and_clear_connection_positions`.
  void invalidate_connection_positions_cache(
      const std::optional<ConnectionPosCacheKey>& key = std::nullopt);

 protected:
  // Внутренний резолвер таблицы `instance_map` с потокобезопасным кэшем.
  class DbInstanceMapResolver final : public pcp::types::InstanceMapResolver {
   public:
    explicit DbInstanceMapResolver(std::shared_ptr<DatabasePool> db_pool);

    [[nodiscard]] std::string get_name_from_instance_id(
        std::int64_t instance_id) const override;
    [[nodiscard]] std::int64_t get_id_for_instance(
        std::string_view instance_name) const override;

   private:
    std::shared_ptr<DatabasePool> db_pool_;
    mutable std::mutex mutex_;
    mutable std::unordered_map<std::int64_t, std::string> id_to_name_;
    mutable std::unordered_map<std::string, std::int64_t> name_to_id_;
  };

 private:
  void init_caches_and_timers(BackgroundUpdater* updates);

  const pcp::types::InstanceMapResolver* external_resolver_ = nullptr;
  std::unique_ptr<DbInstanceMapResolver> db_resolver_;

  std::unique_ptr<pcp::util::caches::LruCache<
      ConnectionPosCacheKey,
      pcp::types::PerConnectionState>>
      connection_positions_cache_;

  std::unique_ptr<pcp::util::caches::LruCache<
      std::string,
      std::map<std::string, pcp::storage::RoomsForUserSlidingSync>>>
      membership_snapshots_cache_;

  std::shared_ptr<std::atomic<bool>> alive_flag_;
  std::shared_ptr<pcp::util::LoopingCall> expiry_looping_call_;
};

}  // namespace pcp::storage::main
