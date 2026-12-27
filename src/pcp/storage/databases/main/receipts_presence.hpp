#pragma once

// Хранилища квитанций прочтения (receipts) и состояний присутствия (presence).
// Перевод synapse/storage/databases/main/receipts.py и
// synapse/storage/databases/main/presence.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/presence.hpp"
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

#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace pcp::storage::main {

// Имена потоков репликации для квитанций и присутствия.
inline constexpr std::string_view RECEIPTS_STREAM_NAME = "receipts";
inline constexpr std::string_view PRESENCE_STREAM_NAME = "presence";

// ============================================================================
// Структуры данных квитанций прочтения (synapse/storage/databases/main/receipts.py)
// ============================================================================

// Одна квитанция прочтения в комнате (ReceiptInRoom).
struct ReceiptInRoom {
  std::string receipt_type;
  std::string user_id;
  std::string event_id;
  std::optional<std::string> thread_id;
  pcp::Json data = pcp::Json::object();

  // Объединяет набор квитанций комнаты в формат content EDU m.receipt
  // с учётом MSC4102 (нетредовая квитанция заменяет тредовую для той же пары
  // user_id + event_id): event_id -> receipt_type -> user_id -> data.
  [[nodiscard]] static pcp::Json merge_to_content(
      const std::vector<ReceiptInRoom>& receipts);

  [[nodiscard]] bool operator==(const ReceiptInRoom&) const = default;
};

// Сведения о последнем событии квитанции пользователя с порядковыми координатами.
struct ReceiptEventOrdering {
  std::string event_id;
  std::int64_t topological_ordering = 0;
  std::int64_t stream_ordering = 0;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] bool operator==(const ReceiptEventOrdering&) const = default;
};

// Строка потока репликации квитанций (get_all_updated_receipts).
struct ReceiptUpdateRow {
  std::int64_t stream_id = 0;
  std::string room_id;
  std::string receipt_type;
  std::string user_id;
  std::string event_id;
  std::optional<std::string> thread_id;
  pcp::Json data = pcp::Json::object();

  [[nodiscard]] bool operator==(const ReceiptUpdateRow&) const = default;
};

// Пакет обновлений потока репликации квитанций.
struct ReceiptUpdatesBatch {
  std::vector<ReceiptUpdateRow> updates;
  std::int64_t upper_bound = 0;
  bool limited = false;

  [[nodiscard]] bool operator==(const ReceiptUpdatesBatch&) const = default;
};

// Результат get_linearized_receipts_for_all_rooms: карта room_id -> EDU m.receipt
// и фактически достигнутый MultiWriterStreamToken.
struct AllRoomsReceiptsResult {
  std::map<std::string, pcp::Json> room_edus;
  pcp::types::MultiWriterStreamToken reached_token;

  [[nodiscard]] bool operator==(const AllRoomsReceiptsResult&) const = default;
};

// ============================================================================
// ReceiptsWorkerStore (перевод synapse/storage/databases/main/receipts.py)
// ============================================================================

class ReceiptsWorkerStore : public virtual SQLBaseStore {
 public:
  ReceiptsWorkerStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  ReceiptsWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  ReceiptsWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::string instance_name = "master",
      std::vector<std::string> writers = {"master"},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  ~ReceiptsWorkerStore() override = default;

  // Возвращает текущий максимальный MultiWriterStreamToken потока квитанций.
  [[nodiscard]] pcp::types::MultiWriterStreamToken get_max_receipt_stream_id() const;

  // Возвращает текущую позицию потока квитанций для указанного инстанса-писателя.
  [[nodiscard]] std::int64_t get_receipt_stream_id_for_instance(
      std::string_view instance_name) const;

  // Возвращает генератор потоковых ID квитанций.
  [[nodiscard]] util::MultiWriterIdGenerator& get_receipts_stream_id_gen() noexcept {
    return *receipts_id_gen_;
  }
  [[nodiscard]] const util::MultiWriterIdGenerator& get_receipts_stream_id_gen()
      const noexcept {
    return *receipts_id_gen_;
  }

  // Возвращает кэш изменений потока квитанций по комнатам.
  [[nodiscard]] pcp::util::caches::StreamChangeCache& receipts_stream_cache() noexcept {
    return *receipts_stream_cache_;
  }
  [[nodiscard]] const pcp::util::caches::StreamChangeCache& receipts_stream_cache()
      const noexcept {
    return *receipts_stream_cache_;
  }

  // Возвращает (event_id, event_stream_ordering) последней нетредовой квитанции
  // пользователя в комнате среди заданных receipt_types.
  [[nodiscard]] std::optional<std::pair<std::string, std::int64_t>>
  get_last_unthreaded_receipt_for_user_txn(
      LoggingTransaction& txn,
      std::string_view user_id,
      std::string_view room_id,
      const std::vector<std::string>& receipt_types) const;

  // Возвращает отображение room_id -> event_id последних квитанций пользователя.
  [[nodiscard]] std::map<std::string, std::string> get_receipts_for_user(
      std::string_view user_id,
      const std::vector<std::string>& receipt_types);

  // Возвращает отображение room_id -> ReceiptEventOrdering по приоритету receipt_types.
  [[nodiscard]] std::map<std::string, ReceiptEventOrdering>
  get_receipts_for_user_with_orderings(
      std::string_view user_id,
      const std::vector<std::string>& receipt_types);

  // Возвращает EDU m.receipt для набора комнат в диапазоне (from_key, to_key].
  [[nodiscard]] std::vector<pcp::Json> get_linearized_receipts_for_rooms(
      const std::vector<std::string>& room_ids,
      const pcp::types::MultiWriterStreamToken& to_key,
      const std::optional<pcp::types::MultiWriterStreamToken>& from_key = std::nullopt);

  // Возвращает EDU m.receipt для одной комнаты в диапазоне (from_key, to_key].
  [[nodiscard]] std::vector<pcp::Json> get_linearized_receipts_for_room(
      std::string_view room_id,
      const pcp::types::MultiWriterStreamToken& to_key,
      const std::optional<pcp::types::MultiWriterStreamToken>& from_key = std::nullopt);

  // Возвращает все квитанции для заданного набора пар (room_id, event_id).
  [[nodiscard]] std::map<std::string, std::vector<ReceiptInRoom>>
  get_linearized_receipts_for_events(
      const std::vector<std::pair<std::string, std::string>>& room_and_event_ids);

  // Возвращает квитанции по всем комнатам в диапазоне (from_key, to_key] с ограничением limit.
  [[nodiscard]] AllRoomsReceiptsResult get_linearized_receipts_for_all_rooms(
      const pcp::types::MultiWriterStreamToken& to_key,
      const std::optional<pcp::types::MultiWriterStreamToken>& from_key = std::nullopt,
      std::int64_t limit = 100,
      pcp::api::Direction order = pcp::api::Direction::FORWARDS);

  // Возвращает квитанции пользователя в указанных комнатах в диапазоне (from_key, to_key].
  [[nodiscard]] std::map<std::string, std::vector<ReceiptInRoom>>
  get_linearized_receipts_for_user_in_rooms(
      std::string_view user_id,
      const std::vector<std::string>& room_ids,
      const pcp::types::MultiWriterStreamToken& to_key,
      const std::optional<pcp::types::MultiWriterStreamToken>& from_key = std::nullopt);

  // Возвращает комнаты из room_ids, получившие квитанции в диапазоне (from_key, to_key].
  [[nodiscard]] std::vector<std::string> get_rooms_with_receipts_between(
      const std::vector<std::string>& room_ids,
      const pcp::types::MultiWriterStreamToken& from_key,
      const pcp::types::MultiWriterStreamToken& to_key);

  // Возвращает список пользователей, отправивших квитанции в диапазоне (last_id, current_id].
  [[nodiscard]] std::vector<std::string> get_users_sent_receipts_between(
      std::int64_t last_id, std::int64_t current_id);

  // Возвращает обновления потока репликации квитанций для инстанса-писателя.
  [[nodiscard]] ReceiptUpdatesBatch get_all_updated_receipts(
      std::string_view instance_name,
      std::int64_t last_id,
      std::int64_t current_id,
      std::int64_t limit);

  // Инвалидирует локальные кэши квитанций и связанные счётчики непрочитанных уведомлений.
  void invalidate_caches_for_receipt(const std::string& room_id,
                                     const std::string& receipt_type,
                                     const std::string& user_id);

  void process_replication_rows(std::string_view stream_name,
                                std::string_view instance_name,
                                std::int64_t token,
                                const std::vector<ReplicationRow>& rows) override;

  void process_replication_position(std::string_view stream_name,
                                    std::string_view instance_name,
                                    std::int64_t token) override;

  // Сохраняет квитанцию (в receipts_linearized и receipts_graph), если она новее текущей.
  // Возвращает PersistedPosition или std::nullopt, если квитанция устарела/пуста.
  [[nodiscard]] std::optional<pcp::types::PersistedPosition> insert_receipt(
      const std::string& room_id,
      const std::string& receipt_type,
      const std::string& user_id,
      const std::vector<std::string>& event_ids,
      const std::optional<std::string>& thread_id,
      const pcp::Json& data);

  [[nodiscard]] bool can_write_to_receipts() const noexcept {
    return can_write_to_receipts_;
  }
  [[nodiscard]] const std::string& instance_name() const noexcept {
    return instance_name_;
  }

 protected:
  // Кэшированный запрос квитанций одного типа для пользователя.
  [[nodiscard]] std::map<std::string, ReceiptEventOrdering>
  get_receipts_for_user_with_orderings_by_type(
      const std::string& user_id, const std::string& receipt_type);

  // Кэшированный запрос линеаризованных квитанций для одной комнаты.
  [[nodiscard]] std::vector<pcp::Json> get_linearized_receipts_for_room_cached(
      const std::string& room_id,
      const pcp::types::MultiWriterStreamToken& to_key,
      const std::optional<pcp::types::MultiWriterStreamToken>& from_key);

  // Пакетный запрос линеаризованных квитанций с кэшированием по комнатам (@cachedList).
  [[nodiscard]] std::map<std::string, std::vector<pcp::Json>>
  get_linearized_receipts_for_rooms_cached(
      const std::vector<std::string>& room_ids,
      const pcp::types::MultiWriterStreamToken& to_key,
      const std::optional<pcp::types::MultiWriterStreamToken>& from_key);

  // Вставляет запись в receipts_linearized, если она не старше существующей.
  [[nodiscard]] std::optional<std::int64_t> insert_linearized_receipt_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const std::string& receipt_type,
      const std::string& user_id,
      const std::string& event_id,
      const std::optional<std::string>& thread_id,
      const pcp::Json& data,
      std::int64_t stream_id);

  // Выбирает событие с наибольшим stream_ordering из набора event_ids.
  [[nodiscard]] std::string graph_to_linear_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const std::vector<std::string>& event_ids) const;

  // Сохраняет графовое представление квитанции в receipts_graph.
  void insert_graph_receipt(const std::string& room_id,
                            const std::string& receipt_type,
                            const std::string& user_id,
                            const std::vector<std::string>& event_ids,
                            const std::optional<std::string>& thread_id,
                            const pcp::Json& data);

  std::string instance_name_ = "master";
  bool can_write_to_receipts_ = true;
  std::unique_ptr<util::MultiWriterIdGenerator> receipts_id_gen_;
  std::unique_ptr<pcp::util::caches::StreamChangeCache> receipts_stream_cache_;

 private:
  void init_receipts_worker_store(
      LoggingDatabaseConnection* db_conn,
      std::vector<std::string> writers,
      util::NotifyReplicationCallback notify_replication);

  [[nodiscard]] static std::string serialize_token_cache_key(
      const pcp::types::MultiWriterStreamToken& token);
  [[nodiscard]] static std::string serialize_opt_token_cache_key(
      const std::optional<pcp::types::MultiWriterStreamToken>& token);

  using UserReceiptTypeKey = std::pair<std::string, std::string>;
  using AllRoomsCacheKey = std::tuple<std::string, std::string, std::int64_t, int>;

  std::unique_ptr<pcp::util::caches::DeferredCache<
      UserReceiptTypeKey,
      std::map<std::string, ReceiptEventOrdering>>>
      receipts_for_user_with_orderings_cache_;

  std::unique_ptr<pcp::util::caches::TreeDeferredCache<
      std::vector<pcp::Json>,
      std::string>>
      linearized_receipts_for_room_cache_;

  std::unique_ptr<pcp::util::caches::DeferredCache<
      AllRoomsCacheKey,
      AllRoomsReceiptsResult>>
      linearized_receipts_for_all_rooms_cache_;
};

// ============================================================================
// ReceiptsBackgroundUpdateStore и ReceiptsStore
// ============================================================================

class ReceiptsBackgroundUpdateStore : public virtual SQLBaseStore {
 public:
  static constexpr std::string_view POPULATE_RECEIPT_EVENT_STREAM_ORDERING =
      "populate_event_stream_ordering";
  static constexpr std::string_view RECEIPTS_LINEARIZED_UNIQUE_INDEX_UPDATE_NAME =
      "receipts_linearized_unique_index";
  static constexpr std::string_view RECEIPTS_GRAPH_UNIQUE_INDEX_UPDATE_NAME =
      "receipts_graph_unique_index";

  ReceiptsBackgroundUpdateStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ReceiptsBackgroundUpdateStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ReceiptsBackgroundUpdateStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      BackgroundUpdater* updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~ReceiptsBackgroundUpdateStore() override = default;

  // Регистрирует фоновые обновления квитанций в планировщике BackgroundUpdater.
  void register_receipts_background_updates(BackgroundUpdater& updates);

  [[nodiscard]] std::int64_t populate_receipt_event_stream_ordering(
      const pcp::Json& progress, std::int64_t batch_size);

  [[nodiscard]] std::int64_t background_receipts_linearized_unique_index(
      const pcp::Json& progress, std::int64_t batch_size);

  [[nodiscard]] std::int64_t background_receipts_graph_unique_index(
      const pcp::Json& progress, std::int64_t batch_size);

 protected:
  BackgroundUpdater* receipts_updates_ = nullptr;
};

class ReceiptsStore : public virtual ReceiptsWorkerStore,
                      public virtual ReceiptsBackgroundUpdateStore {
 public:
  ReceiptsStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  ReceiptsStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  ReceiptsStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::string instance_name = "master",
      std::vector<std::string> writers = {"master"},
      BackgroundUpdater* updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  ~ReceiptsStore() override = default;
};

// ============================================================================
// Структуры данных и хранилище присутствия (synapse/storage/databases/main/presence.py)
// ============================================================================

// Строка потока репликации присутствия (get_all_presence_updates).
struct PresenceUpdateRow {
  std::int64_t stream_id = 0;
  pcp::api::UserPresenceState state;

  [[nodiscard]] bool operator==(const PresenceUpdateRow&) const = default;
};

// Пакет обновлений потока репликации присутствия.
struct PresenceUpdatesBatch {
  std::vector<PresenceUpdateRow> updates;
  std::int64_t upper_bound = 0;
  bool limited = false;

  [[nodiscard]] bool operator==(const PresenceUpdatesBatch&) const = default;
};

class PresenceBackgroundUpdateStore : public virtual SQLBaseStore {
 public:
  PresenceBackgroundUpdateStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  PresenceBackgroundUpdateStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  PresenceBackgroundUpdateStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      BackgroundUpdater* updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~PresenceBackgroundUpdateStore() override = default;

  // Регистрирует фоновое создание индекса presence_stream_state_not_offline_idx.
  void register_presence_background_updates(BackgroundUpdater& updates);

 protected:
  BackgroundUpdater* presence_updates_ = nullptr;
};

class PresenceStore : public virtual PresenceBackgroundUpdateStore {
 public:
  PresenceStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  PresenceStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  PresenceStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::string instance_name = "master",
      std::vector<std::string> writers = {"master"},
      BackgroundUpdater* updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  ~PresenceStore() override = default;

  // Сохраняет пакет состояний присутствия в presence_stream, удаляя устаревшие строки.
  // Возвращает пару (последний выделенный stream_id, текущий токен потока присутствия).
  [[nodiscard]] std::pair<std::int64_t, std::int64_t> update_presence(
      const std::vector<pcp::api::UserPresenceState>& presence_states);

  // Возвращает обновления потока репликации присутствия в диапазоне (last_id, current_id].
  [[nodiscard]] PresenceUpdatesBatch get_all_presence_updates(
      std::string_view instance_name,
      std::int64_t last_id,
      std::int64_t current_id,
      std::int64_t limit);

  // Возвращает текущее состояние присутствия для заданного списка пользователей (@cachedList).
  [[nodiscard]] std::map<std::string, pcp::api::UserPresenceState>
  get_presence_for_users(const std::vector<std::string>& user_ids);

  // Проверяет, должен ли пользователь получить полный снимок присутствия для from_token.
  [[nodiscard]] bool should_user_receive_full_presence_with_token(
      std::string_view user_id, std::int64_t from_token);

  // Добавляет пользователей в таблицу users_to_send_full_presence_to с текущим токеном.
  void add_users_to_send_full_presence_to(const std::vector<std::string>& user_ids);

  // Возвращает текущее состояние присутствия всех пользователей с постраничным чтением.
  [[nodiscard]] std::map<std::string, pcp::api::UserPresenceState>
  get_presence_for_all_users(bool include_offline = true);

  // Возвращает текущий токен потока присутствия.
  [[nodiscard]] std::int64_t get_current_presence_token() const;

  // Возвращает генератор потоковых ID присутствия.
  [[nodiscard]] util::MultiWriterIdGenerator& get_presence_stream_id_gen() noexcept {
    return *presence_id_gen_;
  }
  [[nodiscard]] const util::MultiWriterIdGenerator& get_presence_stream_id_gen()
      const noexcept {
    return *presence_id_gen_;
  }

  // Возвращает и очищает список активных (не offline) пользователей, загруженных при старте.
  [[nodiscard]] std::vector<pcp::api::UserPresenceState> take_presence_startup_info();

  // Доступ к StreamChangeCache потока присутствия.
  [[nodiscard]] pcp::util::caches::StreamChangeCache& presence_stream_cache() noexcept {
    return *presence_stream_cache_;
  }
  [[nodiscard]] const pcp::util::caches::StreamChangeCache& presence_stream_cache()
      const noexcept {
    return *presence_stream_cache_;
  }

  void process_replication_rows(std::string_view stream_name,
                                std::string_view instance_name,
                                std::int64_t token,
                                const std::vector<ReplicationRow>& rows) override;

  void process_replication_position(std::string_view stream_name,
                                    std::string_view instance_name,
                                    std::int64_t token) override;

  [[nodiscard]] bool can_persist_presence() const noexcept {
    return can_persist_presence_;
  }

 protected:
  void update_presence_txn(
      LoggingTransaction& txn,
      const std::vector<std::int64_t>& stream_orderings,
      const std::vector<pcp::api::UserPresenceState>& presence_states);

  [[nodiscard]] std::optional<std::int64_t> get_full_presence_stream_token_for_user(
      const std::string& user_id);

  [[nodiscard]] std::vector<pcp::api::UserPresenceState> get_active_presence(
      Connection& db_conn) const;

 private:
  void init_presence_store(
      LoggingDatabaseConnection* db_conn,
      std::vector<std::string> writers,
      util::NotifyReplicationCallback notify_replication);

  std::string presence_instance_name_ = "master";
  bool can_persist_presence_ = true;
  std::unique_ptr<util::MultiWriterIdGenerator> presence_id_gen_;
  std::unique_ptr<pcp::util::caches::StreamChangeCache> presence_stream_cache_;

  mutable std::mutex startup_mutex_;
  std::vector<pcp::api::UserPresenceState> presence_on_startup_;

  std::unique_ptr<pcp::util::caches::DeferredCache<
      std::string,
      std::optional<pcp::api::UserPresenceState>>>
      presence_for_user_cache_;

  std::unique_ptr<pcp::util::caches::DeferredCache<
      std::string,
      std::optional<std::int64_t>>>
      full_presence_stream_token_cache_;
};

}  // namespace pcp::storage::main
