#pragma once

// Хранилище устройств пользователей, потоков изменений списков устройств,
// удалённого кэша списков устройств, исходящих уведомлений федерации и
// dehydrated devices.
// Перевод synapse/storage/databases/main/devices.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/databases/main/end_to_end_keys.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/storage/util/id_generators.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/caches/lrucache.hpp"
#include "pcp/util/caches/specialized_caches.hpp"
#include "pcp/util/caches/stream_change_cache.hpp"
#include "pcp/util/clock.hpp"

#include <atomic>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pcp::storage::main {

// ============================================================================
// Константы модуля devices (synapse/storage/databases/main/devices.py)
// ============================================================================

inline constexpr std::string_view DEVICE_LISTS_STREAM_NAME = "device_lists";

inline constexpr std::string_view DROP_DEVICE_LIST_STREAMS_NON_UNIQUE_INDEXES =
    "drop_device_list_streams_non_unique_indexes";

inline constexpr std::string_view BG_UPDATE_REMOVE_DUP_OUTBOUND_POKES =
    "remove_dup_outbound_pokes";

inline constexpr std::string_view BG_UPDATE_ADD_INSERTED_TS_INDEX =
    "device_lists_changes_in_room_inserted_ts_idx";

inline constexpr std::string_view BG_UPDATE_ADD_UNCONVERTED_IDX =
    "device_lists_changes_in_room_unconverted_idx";

// Возраст записей в device_lists_changes_in_room до очистки (30 дней в мс).
inline constexpr int64_t PRUNE_DEVICE_LISTS_CHANGES_IN_ROOM_AGE_MS =
    30LL * 24LL * 60LL * 60LL * 1000LL;

// Размер пакета при удалении устаревших записей device_lists_changes_in_room.
inline constexpr int64_t PRUNE_DEVICE_LISTS_BATCH_SIZE = 1000;

// ============================================================================
// Структуры данных (DTO)
// ============================================================================

// Запись устройства из таблицы `devices`.
struct DeviceRecord {
  std::string user_id;
  std::string device_id;
  std::optional<std::string> display_name;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] bool operator==(const DeviceRecord&) const = default;
};

// Исходящее EDU-уведомление об обновлении устройства/ключа: (edu_type, edu_content).
using DeviceUpdateEdu = std::pair<std::string, pcp::Json>;

// Строка таблицы `device_lists_outbound_pokes`.
struct DeviceOutboundPokeRow {
  std::string user_id;
  std::string device_id;
  int64_t stream_id = 0;
  std::optional<std::string> opentracing_context;

  [[nodiscard]] bool operator==(const DeviceOutboundPokeRow&) const = default;
};

// Неконвертированное изменение списка устройств в комнате (`device_lists_changes_in_room`).
struct OutboundRoomPoke {
  std::string user_id;
  std::string device_id;
  std::string room_id;
  int64_t stream_id = 0;
  std::optional<std::map<std::string, std::string>> opentracing_context;

  [[nodiscard]] bool operator==(const OutboundRoomPoke&) const = default;
};

// Строка потока репликации `device_lists` (DeviceListsStream.DeviceListsStreamRow).
struct DeviceListsStreamRow {
  std::string user_id;
  bool hosts_calculated = false;
  bool is_signature = false;

  [[nodiscard]] bool operator==(const DeviceListsStreamRow&) const = default;
};

// ============================================================================
// DeviceWorkerStore (synapse/storage/databases/main/devices.py)
// ============================================================================

class DeviceWorkerStore : public virtual SQLBaseStore {
 public:
  DeviceWorkerStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      util::NotifyReplicationCallback notify_replication = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  DeviceWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      util::NotifyReplicationCallback notify_replication = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~DeviceWorkerStore() override;

  DeviceWorkerStore(const DeviceWorkerStore&) = delete;
  DeviceWorkerStore& operator=(const DeviceWorkerStore&) = delete;

  // --- Репликация и потоковые токены ---

  void process_replication_rows(
      std::string_view stream_name,
      std::string_view instance_name,
      int64_t token,
      const std::vector<ReplicationRow>& rows) override;

  void process_replication_position(std::string_view stream_name,
                                    std::string_view instance_name,
                                    int64_t token) override;

  void invalidate_caches_for_devices(
      int64_t token, const std::vector<DeviceListsStreamRow>& rows);

  void device_lists_outbound_pokes_have_changed(
      const std::vector<std::string>& destinations, int64_t token);

  void device_lists_in_rooms_have_changed(
      const std::vector<std::string>& room_ids, int64_t token);

  [[nodiscard]] virtual pcp::types::MultiWriterStreamToken
  get_device_stream_token() const;
  [[nodiscard]] util::MultiWriterIdGenerator& get_device_stream_id_generator() noexcept {
    return *device_list_id_gen_;
  }
  [[nodiscard]] const util::MultiWriterIdGenerator&
  get_device_stream_id_generator() const noexcept {
    return *device_list_id_gen_;
  }

  // --- CRUD устройств пользователей ---

  [[nodiscard]] int64_t count_devices_by_users(
      const std::vector<std::string>& user_ids);

  [[nodiscard]] bool store_device(
      const std::string& user_id,
      const std::string& device_id,
      const std::optional<std::string>& initial_device_display_name,
      const std::optional<std::string>& auth_provider_id = std::nullopt,
      const std::optional<std::string>& auth_provider_session_id = std::nullopt);

  void delete_devices(const std::string& user_id,
                      const std::vector<std::string>& device_ids);

  void update_device(const std::string& user_id,
                     const std::string& device_id,
                     const std::optional<std::string>& new_display_name = std::nullopt);

  [[nodiscard]] std::optional<DeviceRecord> get_device(
      const std::string& user_id, const std::string& device_id);

  [[nodiscard]] std::map<std::string, DeviceRecord> get_devices_by_user(
      const std::string& user_id);

  [[nodiscard]] std::vector<std::pair<std::string, std::string>>
  get_devices_by_auth_provider_session_id(
      const std::string& auth_provider_id,
      const std::string& auth_provider_session_id);

  // --- Исходящие обновления устройств для федерации ---

  [[nodiscard]] std::pair<int64_t, std::vector<DeviceUpdateEdu>>
  get_device_updates_by_remote(const std::string& destination,
                               int64_t from_stream_id,
                               int64_t limit);

  void mark_as_sent_devices_by_remote(const std::string& destination,
                                      int64_t stream_id);

  // --- Поток кросс-подписей пользователей ---

  [[nodiscard]] int64_t add_user_signature_change_to_streams(
      const std::string& from_user_id,
      const std::vector<std::string>& user_ids);

  // --- Кэш удалённых списков устройств ---

  [[nodiscard]] std::pair<std::set<std::string>,
                          std::map<std::string, std::map<std::string, pcp::Json>>>
  get_user_devices_from_cache(
      const std::set<std::string>& user_ids,
      const std::vector<std::pair<std::string, std::string>>& user_and_device_ids);

  [[nodiscard]] std::set<std::string> get_users_whose_devices_are_cached(
      const std::vector<std::string>& user_ids);

  [[nodiscard]] pcp::Json get_cached_user_device(const std::string& user_id,
                                                 const std::string& device_id);

  [[nodiscard]] std::map<std::string, pcp::Json> get_cached_devices_for_user(
      const std::string& user_id);

  // --- Отслеживание изменений устройств и подписей в потоках ---

  [[nodiscard]] std::set<std::string> get_all_devices_changed(
      const pcp::types::MultiWriterStreamToken& from_key,
      const pcp::types::MultiWriterStreamToken& to_key);

  [[nodiscard]] std::set<std::string> get_users_whose_devices_changed(
      const pcp::types::MultiWriterStreamToken& from_key,
      const std::vector<std::string>& user_ids,
      const std::optional<pcp::types::MultiWriterStreamToken>& to_key = std::nullopt);

  [[nodiscard]] std::set<std::pair<std::string, std::string>>
  get_device_changes_for_users(
      const pcp::types::MultiWriterStreamToken& from_key,
      const std::vector<std::string>& user_ids,
      const std::optional<pcp::types::MultiWriterStreamToken>& to_key = std::nullopt);

  // Псевдонимы `get_user_ids_changed` для удобства вызывающих слоёв.
  [[nodiscard]] std::set<std::string> get_user_ids_changed(
      const pcp::types::MultiWriterStreamToken& from_key,
      const pcp::types::MultiWriterStreamToken& to_key) {
    return get_all_devices_changed(from_key, to_key);
  }

  [[nodiscard]] std::set<std::string> get_user_ids_changed(
      const pcp::types::MultiWriterStreamToken& from_key,
      const std::vector<std::string>& user_ids,
      const std::optional<pcp::types::MultiWriterStreamToken>& to_key = std::nullopt) {
    return get_users_whose_devices_changed(from_key, user_ids, to_key);
  }

  [[nodiscard]] std::set<std::string> get_users_whose_signatures_changed(
      const std::string& user_id,
      const pcp::types::MultiWriterStreamToken& from_key);

  // Обновления потока репликации `device_lists`: (updates, upto_token, limited).
  [[nodiscard]] std::tuple<std::vector<std::pair<int64_t, std::pair<std::string, bool>>>,
                           int64_t,
                           bool>
  get_all_device_list_changes_for_remotes(const std::string& instance_name,
                                          int64_t last_id,
                                          int64_t current_id,
                                          int64_t limit);

  // --- Ресинхронизация и отписка удалённых кэшей устройств ---

  [[nodiscard]] std::optional<std::string>
  get_device_list_last_stream_id_for_remote(const std::string& user_id);

  [[nodiscard]] std::map<std::string, std::optional<std::string>>
  get_device_list_last_stream_id_for_remotes(
      const std::vector<std::string>& user_ids);

  [[nodiscard]] std::set<std::string> get_user_ids_requiring_device_list_resync(
      const std::optional<std::vector<std::string>>& user_ids = std::nullopt);

  void mark_remote_users_device_caches_as_stale(
      const std::vector<std::string>& user_ids);

  void mark_remote_user_device_cache_as_stale(const std::string& user_id) {
    mark_remote_users_device_caches_as_stale({user_id});
  }

  void mark_remote_user_device_cache_as_valid(const std::string& user_id);

  void handle_potentially_left_users(const std::set<std::string>& user_ids);
  void handle_potentially_left_users_txn(LoggingTransaction& txn,
                                         const std::set<std::string>& user_ids);

  void mark_remote_user_device_list_as_unsubscribed(const std::string& user_id);
  void mark_remote_user_device_list_as_unsubscribed_txn(
      LoggingTransaction& txn, const std::string& user_id);

  // --- Dehydrated devices (MSC3814) ---

  [[nodiscard]] std::optional<std::pair<std::string, pcp::Json>>
  get_dehydrated_device(const std::string& user_id);

  [[nodiscard]] std::optional<std::string> store_dehydrated_device(
      const std::string& user_id,
      const std::string& device_id,
      const pcp::Json& device_data,
      int64_t time_now,
      const pcp::Json& keys);

  [[nodiscard]] bool remove_dehydrated_device(const std::string& user_id,
                                              const std::string& device_id);

  // --- Очистка, устаревшие устройства и изменения по комнатам ---

  void prune_old_outbound_device_pokes(int64_t prune_age = 24LL * 60LL * 60LL * 1000LL);

  [[nodiscard]] std::map<std::string, std::vector<std::string>>
  get_local_devices_not_accessed_since(int64_t since_ms);

  [[nodiscard]] std::optional<std::set<std::string>>
  get_device_list_changes_in_rooms(
      const std::vector<std::string>& room_ids,
      const pcp::types::MultiWriterStreamToken& from_token,
      const pcp::types::MultiWriterStreamToken& to_token);

  [[nodiscard]] std::set<std::string> get_all_device_list_changes(int64_t from_id,
                                                                  int64_t to_id);

  [[nodiscard]] std::optional<std::vector<std::pair<std::string, std::string>>>
  get_device_list_changes_in_room(const std::string& room_id,
                                  int64_t min_stream_id);

  [[nodiscard]] std::vector<std::string> get_destinations_for_device(
      int64_t stream_id);

  // --- Обновление кэша удалённых устройств ---

  void update_remote_device_list_cache_entry(const std::string& user_id,
                                             const std::string& device_id,
                                             const pcp::Json& content,
                                             const std::string& stream_id);

  void update_remote_device_list_cache(const std::string& user_id,
                                       const std::vector<pcp::Json>& devices,
                                       int64_t stream_id);

  // --- Запись изменений в потоки устройств и конвертация комнатных pokes ---

  [[nodiscard]] std::optional<int64_t> add_device_change_to_streams(
      const std::string& user_id,
      const std::vector<std::string>& device_ids,
      const std::vector<std::string>& room_ids);

  void mark_redundant_device_lists_pokes(const std::string& user_id,
                                         const std::string& device_id,
                                         const std::string& room_id,
                                         int64_t converted_upto_stream_id);

  [[nodiscard]] std::vector<OutboundRoomPoke> get_unconverted_outbound_room_pokes(
      int64_t start_stream_id, const std::string& start_room_id, int64_t limit = 10);

  // Псевдоним с оригинальным именем из upstream Synapse (`get_uncoverted_outbound_room_pokes`).
  [[nodiscard]] std::vector<OutboundRoomPoke> get_uncoverted_outbound_room_pokes(
      int64_t start_stream_id, const std::string& start_room_id, int64_t limit = 10) {
    return get_unconverted_outbound_room_pokes(start_stream_id, start_room_id, limit);
  }

  void add_device_list_outbound_pokes(
      const std::string& user_id,
      const std::string& device_id,
      const std::string& room_id,
      const std::vector<std::string>& hosts,
      const std::optional<std::map<std::string, std::string>>& context);

  void add_remote_device_list_to_pending(const std::string& user_id,
                                         const std::string& device_id);

  [[nodiscard]] std::vector<std::pair<std::string, std::string>>
  get_pending_remote_device_list_updates_for_room(const std::string& room_id);

  [[nodiscard]] std::pair<int64_t, std::string>
  get_device_change_last_converted_pos();

  [[nodiscard]] std::pair<int64_t, std::string>
  get_device_change_last_converted_pos_txn(LoggingTransaction& txn);

  [[nodiscard]] std::pair<std::optional<int64_t>, int64_t>
  get_device_list_conversion_lag();

  void set_device_change_last_converted_pos(int64_t stream_id,
                                            const std::string& room_id);

  void prune_device_lists_changes_in_room();

 protected:
  void init_device_worker(LoggingDatabaseConnection* db_conn,
                          util::NotifyReplicationCallback notify_replication);
  void dev_register_caches();

  [[nodiscard]] bool dev_is_mine_id(std::string_view user_id) const noexcept;

  void dev_invalidate_cache_and_stream_txn(LoggingTransaction& txn,
                                           const std::string& cache_name,
                                           const CacheKey& keys);

  void dev_invalidate_cache_and_stream(const std::string& cache_name,
                                       const CacheKey& keys);

  // Внутренние транзакционные хелперы.
  [[nodiscard]] std::vector<DeviceOutboundPokeRow>
  get_device_updates_by_remote_txn(LoggingTransaction& txn,
                                   const std::string& destination,
                                   int64_t from_stream_id,
                                   int64_t now_stream_id,
                                   int64_t limit);

  [[nodiscard]] std::vector<DeviceUpdateEdu> get_device_update_edus_by_remote(
      const std::string& destination,
      int64_t from_stream_id,
      const std::map<std::pair<std::string, std::string>,
                     std::pair<int64_t, std::optional<std::string>>>& query_map);

  [[nodiscard]] int64_t get_last_device_update_for_remote_user(
      const std::string& destination,
      const std::string& user_id,
      int64_t from_stream_id);

  void mark_as_sent_devices_by_remote_txn(LoggingTransaction& txn,
                                          const std::string& destination,
                                          int64_t stream_id);

  void add_user_signature_change_txn(LoggingTransaction& txn,
                                     const std::string& from_user_id,
                                     const std::vector<std::string>& user_ids,
                                     int64_t stream_id);

  [[nodiscard]] std::optional<std::string> store_dehydrated_device_txn(
      LoggingTransaction& txn,
      const std::string& user_id,
      const std::string& device_id,
      const std::string& device_data,
      int64_t time_now,
      const pcp::Json& keys);

  [[nodiscard]] int64_t get_max_pruned_device_lists_changes_in_room_txn(
      LoggingTransaction& txn);

  void update_remote_device_list_cache_entry_txn(LoggingTransaction& txn,
                                                 const std::string& user_id,
                                                 const std::string& device_id,
                                                 const pcp::Json& content,
                                                 const std::string& stream_id);

  void update_remote_device_list_cache_txn(LoggingTransaction& txn,
                                           const std::string& user_id,
                                           const std::vector<pcp::Json>& devices,
                                           int64_t stream_id);

  void add_device_change_to_stream_txn(LoggingTransaction& txn,
                                       const std::string& user_id,
                                       const std::vector<std::string>& device_ids,
                                       const std::vector<int64_t>& stream_ids);

  void add_device_outbound_poke_to_stream_txn(
      LoggingTransaction& txn,
      const std::string& user_id,
      const std::string& device_id,
      const std::vector<std::string>& hosts,
      int64_t stream_id,
      const std::optional<std::map<std::string, std::string>>& context);

  void add_device_outbound_room_poke_txn(
      LoggingTransaction& txn,
      const std::string& user_id,
      const std::vector<std::string>& device_ids,
      const std::vector<std::string>& room_ids,
      const std::vector<int64_t>& stream_ids,
      const std::map<std::string, std::string>& context);

  // Виртуальные методы взаимодействия с таблицами E2EE и членства комнат
  // (содержат полную SQL-реализацию по умолчанию и могут переопределяться в DataStore).
  [[nodiscard]] virtual std::set<std::string>
  dev_get_users_server_still_shares_room_with_txn(
      LoggingTransaction& txn, const std::set<std::string>& user_ids);

  [[nodiscard]] virtual std::optional<pcp::Json> dev_get_e2e_cross_signing_key(
      const std::string& user_id,
      const std::string& key_type,
      const std::optional<std::string>& from_user_id = std::nullopt);

  [[nodiscard]] virtual std::map<std::string,
                                 std::map<std::string, std::optional<DeviceKeyLookupResult>>>
  dev_get_e2e_device_keys_and_signatures(
      const std::vector<std::pair<std::string, std::optional<std::string>>>& query_list,
      bool include_all_devices = false,
      bool include_deleted_devices = false);

  virtual bool dev_set_e2e_device_keys_txn(LoggingTransaction& txn,
                                           const std::string& user_id,
                                           const std::string& device_id,
                                           int64_t time_now,
                                           const pcp::Json& device_keys);

  virtual void dev_add_e2e_one_time_keys_txn(
      LoggingTransaction& txn,
      const std::string& user_id,
      const std::string& device_id,
      int64_t time_now,
      const std::vector<std::tuple<std::string, std::string, std::string>>& new_keys);

  virtual void dev_set_e2e_fallback_keys_txn(LoggingTransaction& txn,
                                             const std::string& user_id,
                                             const std::string& device_id,
                                             const pcp::Json& fallback_keys);

  BackgroundUpdater* dev_updates_ = nullptr;
  std::string dev_instance_name_ = "master";
  bool is_device_list_writer_ = true;

  std::unique_ptr<util::MultiWriterIdGenerator> device_list_id_gen_;
  std::unique_ptr<pcp::util::caches::StreamChangeCache> device_list_stream_cache_;
  std::unique_ptr<pcp::util::caches::StreamChangeCache> device_list_room_stream_cache_;
  std::unique_ptr<pcp::util::caches::StreamChangeCache> user_signature_stream_cache_;
  std::unique_ptr<pcp::util::caches::StreamChangeCache>
      device_list_federation_stream_cache_;

  std::shared_ptr<std::atomic<bool>> dev_alive_flag_;
  std::shared_ptr<pcp::util::LoopingCall> prune_outbound_pokes_loop_;
  std::shared_ptr<pcp::util::LoopingCall> prune_changes_in_room_loop_;

  // Локальные кэши (зеркалят @cached методы DeviceWorkerStore).
  pcp::util::caches::TreeLruCache<std::optional<DeviceRecord>, std::string>
      get_device_cache_;
  pcp::util::caches::TreeLruCache<pcp::Json, std::string>
      get_cached_user_device_cache_;
  pcp::util::caches::LruCache<std::string, std::map<std::string, pcp::Json>>
      get_cached_devices_for_user_cache_;
  pcp::util::caches::LruCache<std::string, std::optional<std::string>>
      get_device_list_last_stream_id_for_remote_cache_;
};

// ============================================================================
// DeviceBackgroundUpdateStore
// ============================================================================

class DeviceBackgroundUpdateStore : public DeviceWorkerStore {
 public:
  DeviceBackgroundUpdateStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      util::NotifyReplicationCallback notify_replication = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  DeviceBackgroundUpdateStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      util::NotifyReplicationCallback notify_replication = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~DeviceBackgroundUpdateStore() override = default;

  void register_background_updates(BackgroundUpdater& updater);

  [[nodiscard]] int64_t drop_device_list_streams_non_unique_indexes(
      const pcp::Json& progress, int64_t batch_size);

  [[nodiscard]] int64_t remove_duplicate_outbound_pokes(
      const pcp::Json& progress, int64_t batch_size);
};

// ============================================================================
// DeviceStore
// ============================================================================

class DeviceStore : public DeviceBackgroundUpdateStore {
 public:
  DeviceStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      util::NotifyReplicationCallback notify_replication = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  DeviceStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      util::NotifyReplicationCallback notify_replication = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~DeviceStore() override = default;
};

}  // namespace pcp::storage::main
