#pragma once

// Хранилище комнат, статистики комнат, каталога публичных комнат,
// блокировок, политик хранения, карантина медиа, жалоб и частичного состояния.
// Перевод synapse/storage/databases/main/room.py Matrix Synapse v1.167.1 в C++23
// (включая вспомогательные запросы get_room_version_id/get_room_version/get_room_type).

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/events/event.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/storage/util/id_generators.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/caches/lrucache.hpp"

#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::storage::main {

// ============================================================================
// Константы имён потоков и фоновых обновлений (synapse/storage/databases/main/room.py)
// ============================================================================

inline constexpr std::string_view UN_PARTIAL_STATED_ROOM_STREAM_NAME =
    "un_partial_stated_room";
inline constexpr std::string_view QUARANTINED_MEDIA_STREAM_NAME =
    "quarantined_media";

struct RoomBackgroundUpdates {
  static constexpr std::string_view INSERT_ROOM_RETENTION =
      "insert_room_retention";
  static constexpr std::string_view REMOVE_TOMESTONED_ROOMS_BG_UPDATE =
      "remove_tombstoned_rooms_from_directory";
  static constexpr std::string_view REMOVE_TOMBSTONED_ROOMS_BG_UPDATE =
      REMOVE_TOMESTONED_ROOMS_BG_UPDATE;
  static constexpr std::string_view ADD_ROOMS_ROOM_VERSION_COLUMN =
      "add_rooms_room_version_column";
  static constexpr std::string_view POPULATE_ROOM_DEPTH_MIN_DEPTH2 =
      "populate_room_depth_min_depth2";
  static constexpr std::string_view REPLACE_ROOM_DEPTH_MIN_DEPTH =
      "replace_room_depth_min_depth";
  static constexpr std::string_view POPULATE_ROOMS_CREATOR_COLUMN =
      "populate_rooms_creator_column";
  static constexpr std::string_view ADD_ROOM_TYPE_COLUMN =
      "add_room_type_column";
  static constexpr std::string_view FLAG_EXISTING_QUARANTINED_MEDIA =
      "flag_existing_quarantined_media";
};

// ============================================================================
// Структуры данных хранилища комнат (room.py)
// ============================================================================

// Индивидуальное переопределение лимита частоты запросов для пользователя.
// Примечание: в БД значения хранятся как целые (или NULL при отключении лимита).
struct RatelimitOverride {
  std::optional<int64_t> messages_per_second;
  std::optional<int64_t> burst_count;

  [[nodiscard]] bool operator==(const RatelimitOverride&) const = default;
};

// Статистика крупной публичной комнаты (LargestRoomStats).
struct LargestRoomStats {
  std::string room_id;
  std::optional<std::string> name;
  std::optional<std::string> canonical_alias;
  int64_t joined_members = 0;
  std::optional<std::string> join_rules;
  std::optional<std::string> guest_access;
  std::optional<std::string> history_visibility;
  int64_t state_events = 0;
  std::optional<std::string> avatar;
  std::optional<std::string> topic;
  std::optional<std::string> room_type;

  [[nodiscard]] bool operator==(const LargestRoomStats&) const = default;
};

// Расширенная статистика комнаты (RoomStats).
struct RoomStats : public LargestRoomStats {
  int64_t joined_local_members = 0;
  std::optional<std::string> version;
  std::optional<std::string> creator;
  std::optional<std::string> encryption;
  bool federatable = false;
  // Соответствует полю `public` в upstream Python (в JSON сериализуется как "public").
  bool is_public = false;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] bool operator==(const RoomStats&) const = default;
};

// Запись потока изменений карантина медиафайлов (QuarantinedMediaUpdate).
struct QuarantinedMediaUpdate {
  int64_t stream_id = 0;
  // std::nullopt для локальных медиафайлов, имя удалённого сервера — для удалённых.
  std::optional<std::string> origin;
  std::string media_id;
  bool quarantined = false;

  [[nodiscard]] bool operator==(const QuarantinedMediaUpdate&) const = default;
};

// Запись жалобы на пользователя (таблица user_reports).
struct UserReport {
  int64_t id = 0;
  int64_t received_ts = 0;
  std::string target_user_id;
  std::string user_id;
  std::optional<std::string> reason;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] bool operator==(const UserReport&) const = default;
};

// Порядок сортировки комнат в get_rooms_paginate (RoomSortOrder).
enum class RoomSortOrder {
  ALPHABETICAL,
  SIZE,
  NAME,
  CANONICAL_ALIAS,
  JOINED_MEMBERS,
  JOINED_LOCAL_MEMBERS,
  VERSION,
  CREATOR,
  ENCRYPTION,
  FEDERATABLE,
  PUBLIC,
  JOIN_RULES,
  GUEST_ACCESS,
  HISTORY_VISIBILITY,
  STATE_EVENTS,
};

[[nodiscard]] std::optional<RoomSortOrder> room_sort_order_from_string(
    std::string_view value) noexcept;
[[nodiscard]] std::string_view room_sort_order_to_string(
    RoomSortOrder order) noexcept;

// Сведения для перезапуска досинхронизации комнаты с частичным состоянием.
struct PartialStateResyncInfo {
  std::optional<std::string> joined_via;
  std::set<std::string> servers_in_room;

  [[nodiscard]] bool operator==(const PartialStateResyncInfo&) const = default;
};

// Элемент потока репликации un_partial_stated_room_stream.
struct UnPartialStatedRoomStreamUpdate {
  int64_t stream_id = 0;
  std::string room_id;

  [[nodiscard]] bool operator==(
      const UnPartialStatedRoomStreamUpdate&) const = default;
};

// Результат выборки из потока un_partial_stated_room_stream.
struct UnPartialStatedRoomStreamResult {
  std::vector<UnPartialStatedRoomStreamUpdate> updates;
  int64_t upto_token = 0;
  bool limited = false;

  [[nodiscard]] bool operator==(
      const UnPartialStatedRoomStreamResult&) const = default;
};

// ============================================================================
// RoomWorkerStore (перевод RoomWorkerStore из room.py)
// ============================================================================

class RoomWorkerStore : virtual public pcp::storage::SQLBaseStore {
 public:
  RoomWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr,
      pcp::storage::util::NotifyReplicationCallback notify_replication = {});

  RoomWorkerStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr,
      pcp::storage::util::NotifyReplicationCallback notify_replication = {});

  RoomWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr,
      pcp::storage::util::NotifyReplicationCallback notify_replication = {});

  ~RoomWorkerStore() override = default;

  RoomWorkerStore(const RoomWorkerStore&) = delete;
  RoomWorkerStore& operator=(const RoomWorkerStore&) = delete;

  // Регистрирует обработчики фоновых обновлений в планировщике BackgroundUpdater.
  virtual void register_background_updates(BackgroundUpdater& updates);

  // Продвигает потоковые генераторы при получении позиций репликации.
  void process_replication_position(std::string_view stream_name,
                                    std::string_view instance_name,
                                    int64_t token) override;

  // Фоновое обновление переноса уже помещённых в карантин медиафайлов в поток изменений.
  int64_t flag_existing_quarantined_media(const pcp::Json& progress,
                                          int64_t batch_size);

  // --- Базовые операции с комнатами ---

  void store_room(const std::string& room_id,
                  const std::string& room_creator_user_id,
                  bool is_public,
                  const pcp::api::RoomVersion& room_version);

  // Возвращает пару (is_public, has_auth_chain_index) или std::nullopt, если комната неизвестна.
  [[nodiscard]] std::optional<std::pair<bool, bool>> get_room(
      const std::string& room_id);

  // Возвращает идентификатор версии комнаты (кэшировано). Бросает NotFoundError.
  [[nodiscard]] std::string get_room_version_id(const std::string& room_id);
  [[nodiscard]] std::string get_room_version_id_txn(LoggingTransaction& txn,
                                                    const std::string& room_id);

  // Возвращает дескриптор RoomVersion. Бросает NotFoundError / UnsupportedRoomVersionError.
  [[nodiscard]] pcp::api::RoomVersion get_room_version(
      const std::string& room_id);
  [[nodiscard]] pcp::api::RoomVersion get_room_version_txn(
      LoggingTransaction& txn, const std::string& room_id);

  // Возвращает тип комнаты (content.type из m.room.create в current_state_events).
  [[nodiscard]] std::optional<std::string> get_room_type(
      const std::string& room_id);

  // Возвращает полную статистику комнаты из rooms + room_stats_state + room_stats_current.
  [[nodiscard]] std::optional<RoomStats> get_room_with_stats(
      const std::string& room_id);

  [[nodiscard]] std::vector<std::string> get_public_room_ids();

  [[nodiscard]] int64_t count_public_rooms(
      const std::optional<pcp::types::ThirdPartyInstanceID>& network_tuple,
      bool ignore_non_federatable,
      const std::optional<pcp::Json>& search_filter);

  [[nodiscard]] int64_t get_room_count();

  [[nodiscard]] std::vector<LargestRoomStats> get_largest_public_rooms(
      const std::optional<pcp::types::ThirdPartyInstanceID>& network_tuple,
      const std::optional<pcp::Json>& search_filter,
      std::optional<int64_t> limit,
      const std::optional<std::pair<int64_t, std::string>>& bounds,
      bool forwards,
      bool ignore_non_federatable = false);

  // --- Блокировка комнат ---

  [[nodiscard]] bool is_room_blocked(const std::string& room_id);
  [[nodiscard]] std::optional<std::string> room_is_blocked_by(
      const std::string& room_id);

  void block_room(const std::string& room_id, const std::string& user_id);
  void unblock_room(const std::string& room_id);

  // --- Пагинация комнат (Admin API) ---

  [[nodiscard]] std::pair<std::vector<pcp::Json>, int64_t> get_rooms_paginate(
      int64_t start,
      int64_t limit,
      std::string_view order_by,
      bool reverse_order,
      const std::optional<std::string>& search_term = std::nullopt,
      std::optional<bool> public_rooms = std::nullopt,
      std::optional<bool> empty_rooms = std::nullopt);

  [[nodiscard]] std::pair<std::vector<pcp::Json>, int64_t> get_rooms_paginate(
      int64_t start,
      int64_t limit,
      RoomSortOrder order_by,
      bool reverse_order,
      const std::optional<std::string>& search_term = std::nullopt,
      std::optional<bool> public_rooms = std::nullopt,
      std::optional<bool> empty_rooms = std::nullopt);

  // --- Переопределения rate-limiting ---

  [[nodiscard]] std::optional<RatelimitOverride> get_ratelimit_for_user(
      const std::string& user_id);

  void set_ratelimit_for_user(const std::string& user_id,
                              std::optional<int64_t> messages_per_second,
                              std::optional<int64_t> burst_count);

  void delete_ratelimit_for_user(const std::string& user_id);

  // --- Политика хранения сообщений (m.room.retention) ---

  [[nodiscard]] pcp::types::RetentionPolicy get_retention_policy_for_room(
      const std::string& room_id);

  // Псевдоним для get_retention_policy_for_room.
  [[nodiscard]] pcp::types::RetentionPolicy get_room_retention(
      const std::string& room_id) {
    return get_retention_policy_for_room(room_id);
  }

  [[nodiscard]] std::map<std::string, pcp::types::RetentionPolicy>
  get_rooms_for_retention_period_in_range(
      std::optional<int64_t> min_ms,
      std::optional<int64_t> max_ms,
      bool include_null = false);

  // --- Псевдонимы, членство и сводка комнаты (удобные запросы для автономного RoomStore) ---

  [[nodiscard]] std::vector<std::string> get_room_aliases(
      const std::string& room_id);

  [[nodiscard]] std::set<std::string> get_rooms_for_user(
      const std::string& user_id);

  [[nodiscard]] std::map<std::string, MemberSummary> get_room_summary(
      const std::string& room_id);

  [[nodiscard]] std::set<std::string> get_forgotten_rooms_for_user(
      const std::string& user_id);

  // --- Медиафайлы и карантин ---

  [[nodiscard]] std::pair<std::vector<std::string>, std::vector<std::string>>
  get_media_mxcs_in_room(const std::string& room_id);

  int64_t quarantine_media_ids_in_room(const std::string& room_id,
                                       const std::string& quarantined_by);

  int64_t quarantine_media_by_id(
      const std::string& server_name,
      const std::string& media_id,
      const std::optional<std::string>& quarantined_by);

  int64_t quarantine_media_ids_by_user(const std::string& user_id,
                                       const std::string& quarantined_by);

  [[nodiscard]] pcp::types::MultiWriterStreamToken
  get_quarantined_media_stream_token();

  [[nodiscard]] pcp::storage::util::MultiWriterIdGenerator&
  get_quarantined_media_stream_id_generator();

  [[nodiscard]] int64_t get_current_quarantined_media_stream_id();
  [[nodiscard]] int64_t get_max_allocated_quarantined_media_stream_id();

  [[nodiscard]] std::vector<QuarantinedMediaUpdate>
  get_quarantined_media_changes(int64_t from_id, int64_t to_id, int64_t limit);

  // --- Частичное состояние комнат (Faster Joins / MSC3706) ---

  [[nodiscard]] std::optional<std::set<std::string>>
  get_partial_state_servers_at_join(const std::string& room_id);

  [[nodiscard]] std::map<std::string, PartialStateResyncInfo>
  get_partial_state_room_resync_info();

  [[nodiscard]] bool is_partial_state_room(const std::string& room_id);

  [[nodiscard]] std::map<std::string, bool> is_partial_state_room_batched(
      const std::vector<std::string>& room_ids);

  [[nodiscard]] std::set<std::string> get_partial_rooms();

  // Псевдоним для get_partial_rooms.
  [[nodiscard]] std::set<std::string> get_partial_state_rooms() {
    return get_partial_rooms();
  }

  [[nodiscard]] std::pair<std::optional<std::string>, int64_t>
  get_join_event_id_and_device_lists_stream_id_for_partial_state(
      const std::string& room_id);

  [[nodiscard]] int64_t get_un_partial_stated_rooms_token(
      std::string_view instance_name);

  [[nodiscard]] pcp::storage::util::MultiWriterIdGenerator&
  get_un_partial_stated_rooms_id_generator();

  [[nodiscard]] std::set<std::string> get_un_partial_stated_rooms_between(
      int64_t last_id,
      int64_t current_id,
      const std::vector<std::string>& room_ids);

  [[nodiscard]] UnPartialStatedRoomStreamResult
  get_un_partial_stated_rooms_from_stream(const std::string& instance_name,
                                          int64_t last_id,
                                          int64_t current_id,
                                          int64_t limit);

  // --- Жалобы на события и пользователей (Admin API) ---

  [[nodiscard]] std::optional<pcp::Json> get_event_report(int64_t report_id);

  [[nodiscard]] std::pair<std::vector<pcp::Json>, int64_t>
  get_event_reports_paginate(
      int64_t start,
      int64_t limit,
      pcp::api::Direction direction = pcp::api::Direction::BACKWARDS,
      const std::optional<std::string>& user_id = std::nullopt,
      const std::optional<std::string>& room_id = std::nullopt,
      const std::optional<std::string>& event_sender_user_id = std::nullopt);

  bool delete_event_report(int64_t report_id);

  [[nodiscard]] std::optional<UserReport> get_user_report(int64_t report_id);

  [[nodiscard]] std::pair<std::vector<pcp::Json>, int64_t>
  get_user_reports_paginate(
      int64_t start,
      int64_t limit,
      pcp::api::Direction direction = pcp::api::Direction::BACKWARDS,
      const std::optional<std::string>& user_id = std::nullopt,
      const std::optional<std::string>& target_user_id = std::nullopt);

  bool delete_user_report(int64_t report_id);

  // --- Публикация комнат и индекс auth chain ---

  void set_room_is_public(const std::string& room_id, bool is_public);

  void set_room_is_public_appservice(const std::string& room_id,
                                     const std::string& appservice_id,
                                     const std::string& network_id,
                                     bool is_public);

  [[nodiscard]] bool has_auth_chain_index(const std::string& room_id);

  void maybe_store_room_on_outlier_membership(
      const std::string& room_id, const pcp::api::RoomVersion& room_version);

  // --- Утилиты инвалидации кэша ---

  void invalidate_cache_and_stream(LoggingTransaction& txn,
                                   const std::string& cache_name,
                                   const std::optional<CacheKey>& keys);

  void invalidate_all_cache_and_stream(LoggingTransaction& txn,
                                       const std::string& cache_name);

 protected:
  void init_room_worker_store(LoggingDatabaseConnection* db_conn);
  void init_room_caches();
  void register_or_chain_cache(const std::string& cache_name,
                               CacheInvalidator invalidator);

  void ensure_un_partial_stated_rooms_id_gen(
      LoggingDatabaseConnection* db_conn = nullptr);
  void ensure_quarantined_media_id_gen(
      LoggingDatabaseConnection* db_conn = nullptr);

  [[nodiscard]] std::pair<std::optional<std::string>, SqlParams>
  construct_room_type_where_clause(const pcp::Json* room_types) const;

  [[nodiscard]] std::pair<std::vector<std::string>,
                          std::vector<std::pair<std::string, std::string>>>
  get_media_mxcs_in_room_txn(LoggingTransaction& txn,
                             const std::string& room_id) const;

  [[nodiscard]] std::vector<std::string> get_media_ids_by_user_txn(
      LoggingTransaction& txn,
      const std::string& user_id,
      bool filter_quarantined = true) const;

  [[nodiscard]] std::vector<QuarantinedMediaUpdate>
  get_quarantined_media_changes_txn(LoggingTransaction& txn,
                                    int64_t from_id,
                                    int64_t to_id,
                                    int64_t limit) const;

  void insert_quarantine_changes_txn(
      LoggingTransaction& txn,
      const std::vector<std::pair<std::optional<std::string>, std::string>>&
          origins_and_media_ids,
      bool quarantined);

  int64_t quarantine_local_media_txn(
      LoggingTransaction& txn,
      const std::set<std::string>& hashes,
      const std::set<std::string>& media_ids,
      const std::optional<std::string>& quarantined_by);

  int64_t quarantine_remote_media_txn(
      LoggingTransaction& txn,
      const std::set<std::string>& hashes,
      const std::set<std::pair<std::string, std::string>>& media,
      const std::optional<std::string>& quarantined_by);

  int64_t quarantine_media_txn(
      LoggingTransaction& txn,
      const std::vector<std::string>& local_mxcs,
      const std::vector<std::pair<std::string, std::string>>& remote_mxcs,
      const std::optional<std::string>& quarantined_by);

  [[nodiscard]] std::set<std::string> get_partial_state_servers_at_join_cached(
      const std::string& room_id);

  // Вспомогательные вызовы обновления прогресса фоновых задач (через updates_ или напрямую).
  void report_bg_update_progress_txn(LoggingTransaction& txn,
                                     std::string_view update_name,
                                     const pcp::Json& progress);
  void report_bg_update_progress(std::string_view update_name,
                                 const pcp::Json& progress);
  void finish_bg_update(std::string_view update_name);

  std::string instance_name_ = "master";
  bool can_write_quarantined_media_changes_ = true;
  BackgroundUpdater* updates_ = nullptr;
  pcp::storage::util::NotifyReplicationCallback notify_replication_;

  mutable std::mutex id_gen_mutex_;
  std::unique_ptr<pcp::storage::util::MultiWriterIdGenerator>
      un_partial_stated_rooms_stream_id_gen_;
  std::unique_ptr<pcp::storage::util::MultiWriterIdGenerator>
      quarantined_media_changes_id_gen_;

  // Локальные LRU-кэши RoomWorkerStore.
  std::unique_ptr<pcp::util::caches::LruCache<std::string, bool>>
      is_room_blocked_cache_;
  std::unique_ptr<
      pcp::util::caches::LruCache<std::string, std::optional<RatelimitOverride>>>
      get_ratelimit_for_user_cache_;
  std::unique_ptr<
      pcp::util::caches::LruCache<std::string, pcp::types::RetentionPolicy>>
      get_retention_policy_for_room_cache_;
  std::unique_ptr<
      pcp::util::caches::LruCache<std::string, std::set<std::string>>>
      partial_state_servers_at_join_cache_;
  std::unique_ptr<pcp::util::caches::LruCache<std::string, bool>>
      is_partial_state_room_cache_;
  mutable std::mutex partial_rooms_cache_mutex_;
  std::optional<std::set<std::string>> partial_rooms_cache_;

  std::unique_ptr<pcp::util::caches::LruCache<std::string, std::string>>
      get_room_version_id_cache_;
  std::unique_ptr<
      pcp::util::caches::LruCache<std::string, std::optional<std::string>>>
      get_room_type_cache_;
  std::unique_ptr<
      pcp::util::caches::LruCache<std::string, std::set<std::string>>>
      room_store_rooms_for_user_cache_;
  std::unique_ptr<pcp::util::caches::LruCache<
      std::string,
      std::map<std::string, MemberSummary>>>
      room_store_room_summary_cache_;
  std::unique_ptr<
      pcp::util::caches::LruCache<std::string, std::set<std::string>>>
      room_store_forgotten_rooms_cache_;
};

// ============================================================================
// RoomBackgroundUpdateStore (перевод RoomBackgroundUpdateStore из room.py)
// ============================================================================

class RoomBackgroundUpdateStore : public RoomWorkerStore {
 public:
  RoomBackgroundUpdateStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr,
      pcp::storage::util::NotifyReplicationCallback notify_replication = {});

  RoomBackgroundUpdateStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr,
      pcp::storage::util::NotifyReplicationCallback notify_replication = {});

  RoomBackgroundUpdateStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr,
      pcp::storage::util::NotifyReplicationCallback notify_replication = {});

  ~RoomBackgroundUpdateStore() override = default;

  void register_background_updates(BackgroundUpdater& updates) override;

  int64_t background_insert_retention(const pcp::Json& progress,
                                      int64_t batch_size);
  int64_t background_add_rooms_room_version_column(const pcp::Json& progress,
                                                   int64_t batch_size);
  int64_t remove_tombstoned_rooms_from_directory(const pcp::Json& progress,
                                                 int64_t batch_size);
  int64_t background_populate_room_depth_min_depth2(const pcp::Json& progress,
                                                    int64_t batch_size);
  int64_t background_replace_room_depth_min_depth(const pcp::Json& progress,
                                                  int64_t batch_size);
  int64_t background_populate_rooms_creator_column(const pcp::Json& progress,
                                                   int64_t batch_size);
  int64_t background_add_room_type_column(const pcp::Json& progress,
                                          int64_t batch_size);
};

// ============================================================================
// RoomStore (перевод RoomStore из room.py)
// ============================================================================

class RoomStore : public RoomBackgroundUpdateStore {
 public:
  RoomStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr,
      pcp::storage::util::NotifyReplicationCallback notify_replication = {});

  RoomStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr,
      pcp::storage::util::NotifyReplicationCallback notify_replication = {});

  RoomStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr,
      pcp::storage::util::NotifyReplicationCallback notify_replication = {});

  ~RoomStore() override = default;

  // Гарантирует наличие записи о комнате в таблице `rooms` при входе по федерации.
  void upsert_room_on_join(
      const std::string& room_id,
      const pcp::api::RoomVersion& room_version,
      const std::vector<pcp::events::EventPtr>& state_events);

  // Помечает комнату как содержащую события с частичным состоянием.
  void store_partial_state_room(const std::string& room_id,
                                const std::set<std::string>& servers,
                                int64_t device_lists_stream_id,
                                const std::string& joined_via);

  void store_partial_state_room_txn(LoggingTransaction& txn,
                                    const std::string& room_id,
                                    const std::set<std::string>& servers,
                                    int64_t device_lists_stream_id,
                                    const std::string& joined_via);

  // Сохраняет event_id события входа, инициировавшего частичное присоединение.
  void write_partial_state_rooms_join_event_id(
      const std::string& room_id, const std::string& join_event_id);

  void write_partial_state_rooms_join_event_id_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const std::string& join_event_id);

  // Добавляет жалобу на событие и возвращает её идентификатор.
  int64_t add_event_report(const std::string& room_id,
                           const std::string& event_id,
                           const std::string& user_id,
                           const std::optional<std::string>& reason,
                           const pcp::Json& content,
                           int64_t received_ts);

  // Добавляет жалобу на комнату и возвращает её идентификатор.
  int64_t add_room_report(const std::string& room_id,
                          const std::string& user_id,
                          const std::string& reason,
                          int64_t received_ts);

  // Добавляет жалобу на пользователя и возвращает её идентификатор.
  int64_t add_user_report(const std::string& target_user_id,
                          const std::string& user_id,
                          const std::string& reason,
                          int64_t received_ts);

  // Снимает флаг частичного состояния комнаты и возвращает stream_id потока
  // un_partial_stated_room_stream, либо std::nullopt при IntegrityError.
  std::optional<int64_t> clear_partial_state_room(const std::string& room_id);

  void clear_partial_state_room_txn(LoggingTransaction& txn,
                                    const std::string& room_id,
                                    int64_t un_partial_state_room_stream_id);

 protected:
  void init_report_id_generators(LoggingDatabaseConnection* db_conn);
  pcp::storage::util::IdGenerator& event_reports_id_gen();
  pcp::storage::util::IdGenerator& room_reports_id_gen();
  pcp::storage::util::IdGenerator& user_reports_id_gen();

  mutable std::mutex report_id_gen_mutex_;
  std::unique_ptr<pcp::storage::util::IdGenerator> event_reports_id_gen_;
  std::unique_ptr<pcp::storage::util::IdGenerator> room_reports_id_gen_;
  std::unique_ptr<pcp::storage::util::IdGenerator> user_reports_id_gen_;
};

}  // namespace pcp::storage::main
