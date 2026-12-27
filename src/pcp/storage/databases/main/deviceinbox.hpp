#pragma once

// Хранилище очередей to-device сообщений (`device_inbox`, `device_federation_inbox`,
// `device_federation_outbox`), обобщённых сессий (`sessions`) и сессий интерактивной
// аутентификации UIAA (`ui_auth_sessions*`).
// Перевод synapse/storage/databases/main/{deviceinbox.py,session.py,ui_auth.py}
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/storage/util/id_generators.hpp"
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
#include <utility>
#include <vector>

namespace pcp::storage::main {

// ============================================================================
// Константы и вспомогательные функции модуля deviceinbox
// ============================================================================

inline constexpr std::string_view TO_DEVICE_STREAM_NAME = "to_device";

// Срок хранения записей в device_federation_inbox перед очисткой (7 дней в мс).
inline constexpr int64_t DEVICE_FEDERATION_INBOX_CLEANUP_DELAY_MS =
    7LL * 24LL * 60LL * 60LL * 1000LL;

// Интервал фоновой очистки device_federation_inbox (5 минут в секундах).
inline constexpr double DEVICE_FEDERATION_INBOX_CLEANUP_INTERVAL_SEC = 5.0 * 60.0;

// Имя фонового обновления индекса received_ts таблицы device_federation_inbox.
inline constexpr std::string_view DEVICE_FEDERATION_INBOX_RECEIVED_INDEX_UPDATE =
    "device_federation_inbox_received_ts_index";

// Извлекает org.matrix.msgid из содержимого to-device сообщения (пустая строка при отсутствии).
[[nodiscard]] std::string get_msgid_for_message(const pcp::Json& msg);

// Сериализует to-device сообщение в JSON с записью тегов OpenTracing.
// Возвращает пару (message_json, msgid).
[[nodiscard]] std::pair<std::string, std::string> serialize_to_device_message(
    const std::string& user_id,
    const std::string& device_id,
    const pcp::Json& msg);

// ============================================================================
// DeviceInboxWorkerStore (synapse/storage/databases/main/deviceinbox.py)
// ============================================================================

class DeviceInboxWorkerStore : public virtual SQLBaseStore {
 public:
  DeviceInboxWorkerStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      util::NotifyReplicationCallback notify_replication = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  DeviceInboxWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      util::NotifyReplicationCallback notify_replication = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~DeviceInboxWorkerStore() override;

  DeviceInboxWorkerStore(const DeviceInboxWorkerStore&) = delete;
  DeviceInboxWorkerStore& operator=(const DeviceInboxWorkerStore&) = delete;

  // --- Репликация и потоковые позиции ---

  void process_replication_rows(
      std::string_view stream_name,
      std::string_view instance_name,
      int64_t token,
      const std::vector<ReplicationRow>& rows) override;

  void process_replication_position(std::string_view stream_name,
                                    std::string_view instance_name,
                                    int64_t token) override;

  [[nodiscard]] int64_t get_to_device_stream_token() const;

  [[nodiscard]] util::MultiWriterIdGenerator& get_to_device_id_generator() noexcept {
    return *to_device_msg_id_gen_;
  }
  [[nodiscard]] const util::MultiWriterIdGenerator&
  get_to_device_id_generator() const noexcept {
    return *to_device_msg_id_gen_;
  }

  // --- Чтение и удаление локальных to-device сообщений ---

  [[nodiscard]] std::map<std::pair<std::string, std::string>, std::vector<pcp::Json>>
  get_messages_for_user_devices(const std::vector<std::string>& user_ids,
                                int64_t from_stream_id,
                                int64_t to_stream_id);

  [[nodiscard]] std::pair<std::vector<pcp::Json>, int64_t> get_messages_for_device(
      const std::string& user_id,
      const std::string& device_id,
      int64_t from_stream_id,
      int64_t to_stream_id,
      int64_t limit = 100);

  [[nodiscard]] int64_t delete_messages_for_device(
      const std::string& user_id,
      const std::optional<std::string>& device_id,
      int64_t up_to_stream_id);

  [[nodiscard]] std::pair<std::optional<int64_t>, int64_t>
  delete_messages_for_device_between(
      const std::string& user_id,
      const std::optional<std::string>& device_id,
      std::optional<int64_t> from_stream_id,
      int64_t to_stream_id,
      int64_t limit);

  // --- Исходящие и входящие федеративные to-device сообщения ---

  [[nodiscard]] std::pair<std::vector<pcp::Json>, int64_t>
  get_new_device_msgs_for_remote(const std::string& destination,
                                 int64_t last_stream_id,
                                 int64_t current_stream_id,
                                 int64_t limit);

  void delete_device_msgs_for_remote(const std::string& destination,
                                     int64_t up_to_stream_id);

  // Обновления потока репликации `to_device`: (updates, upto_token, limited).
  [[nodiscard]] std::tuple<std::vector<std::pair<int64_t, std::string>>,
                           int64_t,
                           bool>
  get_all_new_device_messages(const std::string& instance_name,
                              int64_t last_id,
                              int64_t current_id,
                              int64_t limit);

  [[nodiscard]] int64_t add_local_messages_from_client_to_device_inbox(
      const std::map<std::string, std::map<std::string, pcp::Json>>&
          local_messages_by_user_then_device);

  [[nodiscard]] int64_t add_remote_messages_from_client_to_device_inbox(
      const std::map<std::string, pcp::Json>& remote_messages_by_destination);

  [[nodiscard]] int64_t add_messages_from_remote_to_device_inbox(
      const std::string& origin,
      const std::string& message_id,
      const std::map<std::string, std::map<std::string, pcp::Json>>&
          local_messages_by_user_then_device);

  void delete_old_federation_inbox_rows(int64_t batch_size = 1000);

  [[nodiscard]] std::set<std::string> get_devices_with_messages(
      const std::string& user_id,
      const std::vector<std::string>& device_ids);

 protected:
  void init_device_inbox_worker(LoggingDatabaseConnection* db_conn,
                                util::NotifyReplicationCallback notify_replication);

  [[nodiscard]] std::pair<
      std::map<std::pair<std::string, std::string>, std::vector<pcp::Json>>,
      int64_t>
  get_device_messages(const std::vector<std::string>& user_ids,
                      int64_t from_stream_id,
                      int64_t to_stream_id);

  void add_messages_to_local_device_inbox_txn(
      LoggingTransaction& txn,
      int64_t stream_id,
      const std::map<std::string, std::map<std::string, pcp::Json>>&
          messages_by_user_then_device);

  BackgroundUpdater* inbox_updates_ = nullptr;
  std::string inbox_instance_name_ = "master";
  bool can_write_to_device_ = true;

  pcp::util::caches::ExpiringCache<
      std::pair<std::string, std::optional<std::string>>,
      int64_t>
      last_device_delete_cache_;

  std::unique_ptr<util::MultiWriterIdGenerator> to_device_msg_id_gen_;
  std::unique_ptr<pcp::util::caches::StreamChangeCache> device_inbox_stream_cache_;
  std::unique_ptr<pcp::util::caches::StreamChangeCache>
      device_federation_outbox_stream_cache_;

  std::shared_ptr<std::atomic<bool>> inbox_alive_flag_;
  std::shared_ptr<pcp::util::LoopingCall> cleanup_federation_inbox_loop_;
};

// ============================================================================
// DeviceInboxBackgroundUpdateStore
// ============================================================================

class DeviceInboxBackgroundUpdateStore : public DeviceInboxWorkerStore {
 public:
  static constexpr std::string_view DEVICE_INBOX_STREAM_ID =
      "device_inbox_stream_drop";
  static constexpr std::string_view REMOVE_DEAD_DEVICES_FROM_INBOX =
      "remove_dead_devices_from_device_inbox";
  static constexpr std::string_view CLEANUP_DEVICE_FEDERATION_OUTBOX =
      "cleanup_device_federation_outbox";

  DeviceInboxBackgroundUpdateStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      util::NotifyReplicationCallback notify_replication = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  DeviceInboxBackgroundUpdateStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      util::NotifyReplicationCallback notify_replication = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~DeviceInboxBackgroundUpdateStore() override = default;

  void register_background_updates(BackgroundUpdater& updater);

  [[nodiscard]] int64_t background_drop_index_device_inbox(
      const pcp::Json& progress, int64_t batch_size);

  [[nodiscard]] int64_t remove_dead_devices_from_device_inbox(
      const pcp::Json& progress, int64_t batch_size);

  [[nodiscard]] int64_t cleanup_device_federation_outbox(
      const pcp::Json& progress, int64_t batch_size);
};

// ============================================================================
// DeviceInboxStore
// ============================================================================

class DeviceInboxStore : public DeviceInboxBackgroundUpdateStore {
 public:
  DeviceInboxStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      util::NotifyReplicationCallback notify_replication = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  DeviceInboxStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      util::NotifyReplicationCallback notify_replication = {},
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~DeviceInboxStore() override = default;
};

// ============================================================================
// SessionStore (synapse/storage/databases/main/session.py)
// ============================================================================

class SessionStore : public virtual SQLBaseStore {
 public:
  SessionStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  SessionStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~SessionStore() override;

  SessionStore(const SessionStore&) = delete;
  SessionStore& operator=(const SessionStore&) = delete;

  [[nodiscard]] std::string create_session(const std::string& session_type,
                                           const pcp::Json& value,
                                           int64_t expiry_ms);

  [[nodiscard]] pcp::Json get_session(const std::string& session_type,
                                      const std::string& session_id);

  void delete_expired_sessions();

 private:
  void init_session_store();

  std::shared_ptr<std::atomic<bool>> session_alive_flag_;
  std::shared_ptr<pcp::util::LoopingCall> delete_expired_sessions_loop_;
};

// ============================================================================
// UIAuthSessionData, UIAuthWorkerStore, UIAuthStore (ui_auth.py)
// ============================================================================

struct UIAuthSessionData {
  std::string session_id;
  // Словарь корневого уровня клиентского запроса (без ключа "auth").
  pcp::Json clientdict = pcp::Json::object();
  std::string uri;
  std::string method;
  std::string description;

  [[nodiscard]] bool operator==(const UIAuthSessionData&) const = default;
};

class UIAuthWorkerStore : public virtual SQLBaseStore {
 public:
  UIAuthWorkerStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  UIAuthWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  UIAuthWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~UIAuthWorkerStore() override = default;

  [[nodiscard]] UIAuthSessionData create_ui_auth_session(
      const pcp::Json& clientdict,
      const std::string& uri,
      const std::string& method,
      const std::string& description);

  [[nodiscard]] UIAuthSessionData get_ui_auth_session(
      const std::string& session_id);

  void mark_ui_auth_stage_complete(const std::string& session_id,
                                   const std::string& stage_type,
                                   const pcp::Json& result);

  [[nodiscard]] std::map<std::string, pcp::Json> get_completed_ui_auth_stages(
      const std::string& session_id);

  void set_ui_auth_clientdict(const std::string& session_id,
                              const pcp::Json& clientdict);

  void set_ui_auth_session_data(const std::string& session_id,
                                const std::string& key,
                                const pcp::Json& value);

  [[nodiscard]] pcp::Json get_ui_auth_session_data(
      const std::string& session_id,
      const std::string& key,
      const pcp::Json& default_value = nullptr);

  void add_user_agent_ip_to_ui_auth_session(const std::string& session_id,
                                            const std::string& user_agent,
                                            const std::string& ip);

  [[nodiscard]] std::vector<std::pair<std::string, std::string>>
  get_user_agents_ips_to_ui_auth_session(const std::string& session_id);

  void delete_old_ui_auth_sessions(int64_t expiration_time);

 protected:
  void set_ui_auth_session_data_txn(LoggingTransaction& txn,
                                    const std::string& session_id,
                                    const std::string& key,
                                    const pcp::Json& value);

  void delete_old_ui_auth_sessions_txn(LoggingTransaction& txn,
                                       int64_t expiration_time);
};

class UIAuthStore : public UIAuthWorkerStore {
 public:
  UIAuthStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  UIAuthStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  UIAuthStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~UIAuthStore() override = default;
};

}  // namespace pcp::storage::main
