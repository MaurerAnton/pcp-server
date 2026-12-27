#pragma once

// Хранилища сервисов приложений (Application Services), клиентских IP-адресов
// и распределённых блокировок между воркерами.
// Перевод synapse/storage/databases/main/{appservice.py,client_ips.py,lock.py}
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/config/experimental_modules.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/events/event.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/storage/util/sequence.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/caches/lrucache.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <regex>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace pcp::storage::main {

// ============================================================================
// Часть 1: ApplicationServiceStore & ApplicationServiceTransactionStore
// (перевод synapse/storage/databases/main/appservice.py)
// ============================================================================

using ApplicationService = pcp::config::ApplicationService;

// user_id -> {device_id -> {algorithm -> count}}
using TransactionOneTimeKeysCount =
    std::map<std::string, std::map<std::string, std::map<std::string, int64_t>>>;

// user_id -> {device_id -> [algorithm]}
using TransactionUnusedFallbackKeys =
    std::map<std::string, std::map<std::string, std::vector<std::string>>>;

// Состояние связности сервиса приложений (перевод ApplicationServiceState).
enum class ApplicationServiceState {
  DOWN,
  UP,
};

[[nodiscard]] std::string_view application_service_state_to_string(
    ApplicationServiceState state) noexcept;
[[nodiscard]] std::optional<ApplicationServiceState>
application_service_state_from_string(std::string_view value) noexcept;

// Транзакция доставки событий сервису приложений (перевод AppServiceTransaction).
struct AppServiceTransaction {
  ApplicationService service;
  int64_t id = 0;
  std::vector<pcp::events::EventPtr> events;
  std::vector<pcp::Json> ephemeral;
  std::vector<pcp::Json> to_device_messages;
  TransactionOneTimeKeysCount one_time_keys_count;
  TransactionUnusedFallbackKeys unused_fallback_keys;
  pcp::types::DeviceListUpdates device_list_summary;
};

// Компилирует объединённое регулярное выражение всех эксклюзивных user-пространств
// имён настроенных сервисов приложений (перевод _make_exclusive_regex).
[[nodiscard]] std::optional<std::regex> make_exclusive_appservice_user_regex(
    const std::vector<ApplicationService>& services_cache);

class ApplicationServiceWorkerStore : public virtual SQLBaseStore {
 public:
  // Опциональный провайдер списка локальных пользователей комнаты (для интеграции
  // с кэшированным RoomMemberWorkerStore::get_local_users_in_room).
  using LocalUsersInRoomProvider = std::function<std::vector<std::string>(
      const std::string& room_id,
      std::function<void()> on_invalidate)>;

  ApplicationServiceWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      LoggingDatabaseConnection* db_conn = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr);

  ~ApplicationServiceWorkerStore() override = default;

  [[nodiscard]] const std::vector<ApplicationService>& get_app_services()
      const noexcept {
    return services_cache_;
  }

  // Позволяет переустановить список сервисов приложений (например, в тестах).
  void set_app_services(std::vector<ApplicationService> services);

  void set_local_users_in_room_provider(LocalUsersInRoomProvider provider) {
    local_users_in_room_provider_ = std::move(provider);
  }

  // Проверяет, принадлежит ли пользователь эксклюзивному пространству имён какого-либо AS.
  [[nodiscard]] bool get_if_app_services_interested_in_user(
      std::string_view user_id) const;

  // Находит сервис приложений по его sender user_id.
  [[nodiscard]] std::optional<ApplicationService> get_app_service_by_user_id(
      std::string_view user_id) const;

  // Находит сервис приложений по as_token.
  [[nodiscard]] std::optional<ApplicationService> get_app_service_by_token(
      std::string_view token) const;

  // Находит сервис приложений по его уникальному идентификатору id.
  [[nodiscard]] std::optional<ApplicationService> get_app_service_by_id(
      std::string_view as_id) const;

  // Возвращает всех локальных участников комнаты, интересующих указанный AS (с кэшированием).
  [[nodiscard]] std::vector<std::string> get_app_service_users_in_room(
      const std::string& room_id,
      const ApplicationService& app_service);

  // Инвалидирует кэш get_app_service_users_in_room для комнаты или целиком.
  void invalidate_app_service_users_in_room(
      const std::optional<std::string>& room_id = std::nullopt);

 protected:
  // Виртуальный хук чтения локальных участников комнаты; по умолчанию выполняет SQL-запрос
  // по таблице local_current_membership.
  [[nodiscard]] virtual std::vector<std::string>
  fetch_local_users_in_room_for_appservice(
      const std::string& room_id,
      std::function<void()> on_invalidate);

  std::vector<ApplicationService> services_cache_;
  std::optional<std::regex> exclusive_user_regex_;
  std::unique_ptr<pcp::storage::util::SequenceGenerator> as_txn_seq_gen_;

  // Кэш (room_id, as_id) -> список user_id (аналог @cached(iterable=True)).
  std::unique_ptr<pcp::util::caches::LruCache<std::pair<std::string, std::string>,
                                              std::vector<std::string>>>
      app_service_users_in_room_cache_;
  LocalUsersInRoomProvider local_users_in_room_provider_;
};

// Класс основного процесса для совместимости с иерархией upstream Synapse.
class ApplicationServiceStore : public virtual ApplicationServiceWorkerStore {
 public:
  ApplicationServiceStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      LoggingDatabaseConnection* db_conn = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr);

  ~ApplicationServiceStore() override = default;
};

class ApplicationServiceTransactionWorkerStore
    : public virtual ApplicationServiceWorkerStore {
 public:
  // Опциональный провайдер загрузки событий по event_ids (интеграция с EventsWorkerStore).
  using EventsByIdsProvider =
      std::function<std::vector<pcp::events::EventPtr>(
          const std::vector<std::string>& event_ids)>;

  ApplicationServiceTransactionWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      LoggingDatabaseConnection* db_conn = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr);

  ~ApplicationServiceTransactionWorkerStore() override = default;

  void set_events_by_ids_provider(EventsByIdsProvider provider) {
    events_by_ids_provider_ = std::move(provider);
  }

  [[nodiscard]] std::vector<ApplicationService> get_appservices_by_state(
      ApplicationServiceState state);

  [[nodiscard]] std::optional<ApplicationServiceState> get_appservice_state(
      const ApplicationService& service);

  void set_appservice_state(const ApplicationService& service,
                            ApplicationServiceState state);

  [[nodiscard]] AppServiceTransaction create_appservice_txn(
      const ApplicationService& service,
      const std::vector<pcp::events::EventPtr>& events,
      std::vector<pcp::Json> ephemeral = {},
      std::vector<pcp::Json> to_device_messages = {},
      TransactionOneTimeKeysCount one_time_keys_count = {},
      TransactionUnusedFallbackKeys unused_fallback_keys = {},
      pcp::types::DeviceListUpdates device_list_summary = {});

  void complete_appservice_txn(int64_t txn_id,
                               const ApplicationService& service);

  [[nodiscard]] std::optional<AppServiceTransaction> get_oldest_unsent_txn(
      const ApplicationService& service);

  [[nodiscard]] int64_t get_appservice_last_pos();

  void set_appservice_last_pos(int64_t pos);

  [[nodiscard]] int64_t get_type_stream_id_for_appservice(
      const ApplicationService& service,
      std::string_view type);

  void set_appservice_stream_type_pos(const ApplicationService& service,
                                      std::string_view stream_type,
                                      std::optional<int64_t> pos);

 protected:
  // Загружает события по их идентификаторам (переопределяется в DataStore / EventsWorkerStore).
  [[nodiscard]] virtual std::vector<pcp::events::EventPtr>
  fetch_events_as_list_for_appservice(
      const std::vector<std::string>& event_ids);

  EventsByIdsProvider events_by_ids_provider_;
};

class ApplicationServiceTransactionStore
    : public ApplicationServiceTransactionWorkerStore {
 public:
  ApplicationServiceTransactionStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      LoggingDatabaseConnection* db_conn = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr);

  ~ApplicationServiceTransactionStore() override = default;
};

// ============================================================================
// Часть 2: ClientIpBackgroundUpdateStore, ClientIpWorkerStore, ClientIpStore
// (перевод synapse/storage/databases/main/client_ips.py)
// ============================================================================

// Гранулярность записи времени последней активности IP-адреса (120 секунд = 2 минуты).
inline constexpr int64_t LAST_SEEN_GRANULARITY = 120LL * 1000LL;

// Метаданные последнего подключения для пары (user_id, device_id) из таблицы devices.
struct DeviceLastConnectionInfo {
  std::string user_id;
  std::string device_id;
  std::optional<std::string> ip;
  std::optional<std::string> user_agent;
  std::optional<int64_t> last_seen;

  [[nodiscard]] bool operator==(const DeviceLastConnectionInfo&) const = default;
};

// Метаданные последнего подключения для пары (access_token, ip) из таблицы user_ips.
struct LastConnectionInfo {
  std::string access_token;
  std::string ip;
  std::string user_agent;
  int64_t last_seen = 0;

  [[nodiscard]] bool operator==(const LastConnectionInfo&) const = default;
};

class ClientIpBackgroundUpdateStore : public virtual SQLBaseStore {
 public:
  ClientIpBackgroundUpdateStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr);

  ~ClientIpBackgroundUpdateStore() override = default;

  void register_background_updates(BackgroundUpdater& updates);

  int64_t remove_user_ip_nonunique(const pcp::Json& progress,
                                   int64_t batch_size);
  int64_t analyze_user_ip(const pcp::Json& progress, int64_t batch_size);
  int64_t remove_user_ip_dupes(const pcp::Json& progress, int64_t batch_size);
  int64_t devices_last_seen_update(const pcp::Json& progress,
                                   int64_t batch_size);

  [[nodiscard]] std::shared_ptr<BackgroundUpdater> background_updater()
      const noexcept {
    return updates_;
  }

  void set_background_updater(std::shared_ptr<BackgroundUpdater> updates) {
    updates_ = std::move(updates);
  }

 protected:
  void end_bg_update(std::string_view update_name);
  void update_bg_progress_txn(LoggingTransaction& txn,
                              std::string_view update_name,
                              const pcp::Json& progress);
  [[nodiscard]] bool has_completed_bg_update(std::string_view update_name);

  std::shared_ptr<BackgroundUpdater> updates_;
};

class ClientIpWorkerStore : public ClientIpBackgroundUpdateStore {
 public:
  using BatchRowKey = std::tuple<std::string, std::string, std::string>;
  using BatchRowValue = std::tuple<std::string, std::optional<std::string>, int64_t>;
  using BatchRowMap = std::map<BatchRowKey, BatchRowValue>;

  using PopulateMauCallback = std::function<void(const std::string& user_id)>;
  using SendUserIpCallback =
      std::function<void(const std::string& user_id,
                         const std::string& access_token,
                         const std::string& ip,
                         const std::string& user_agent,
                         const std::optional<std::string>& device_id,
                         int64_t now)>;

  ClientIpWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> updates = nullptr,
      bool start_background_loops = true,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr);

  ~ClientIpWorkerStore() override;

  // Останавливает периодические задачи и сбрасывает накопленный пакет IP-адресов.
  void shutdown();

  void set_populate_mau_callback(PopulateMauCallback cb) {
    populate_mau_callback_ = std::move(cb);
  }

  void set_send_user_ip_callback(SendUserIpCallback cb) {
    send_user_ip_callback_ = std::move(cb);
  }

  [[nodiscard]] bool update_on_this_worker() const noexcept {
    return update_on_this_worker_;
  }

  // Удаляет устаревшие записи из user_ips (старше user_ips_max_age).
  void prune_old_user_ips();

  // Регистрирует использование access_token с указанного IP и User-Agent.
  void insert_client_ip(const std::string& user_id,
                        const std::string& access_token,
                        const std::string& ip,
                        const std::string& user_agent,
                        const std::optional<std::string>& device_id,
                        std::optional<int64_t> now = std::nullopt);

  // Сбрасывает накопленный в памяти пакет IP-обновлений в БД (user_ips и devices).
  void update_client_ips_batch();

  void update_client_ips_batch_txn(LoggingTransaction& txn,
                                   const BatchRowMap& to_update);

  // Возвращает последние IP-адреса по устройствам пользователя (БД + буфер в памяти).
  [[nodiscard]] std::map<std::pair<std::string, std::string>,
                         DeviceLastConnectionInfo>
  get_last_client_ip_by_device(
      const std::string& user_id,
      const std::optional<std::string>& device_id = std::nullopt);

  // Возвращает историю IP и User-Agent пользователя начиная с since_ts (БД + буфер в памяти).
  [[nodiscard]] std::vector<LastConnectionInfo> get_user_ip_and_agents(
      const pcp::types::UserID& user,
      int64_t since_ts = 0);

  // Возвращает максимальный last_seen пользователя из таблицы user_ips.
  [[nodiscard]] std::optional<int64_t> get_last_seen_for_user_id(
      const std::string& user_id);

 protected:
  [[nodiscard]] std::map<std::pair<std::string, std::string>,
                         DeviceLastConnectionInfo>
  get_last_client_ip_by_device_from_database(
      const std::string& user_id,
      const std::optional<std::string>& device_id);

  [[nodiscard]] std::vector<LastConnectionInfo>
  get_user_ip_and_agents_from_database(const pcp::types::UserID& user,
                                       int64_t since_ts = 0);

  virtual void populate_monthly_active_users_hook(const std::string& user_id);

  bool update_on_this_worker_ = true;
  std::optional<int64_t> user_ips_max_age_;

  // (user_id, access_token, ip) -> last_seen
  std::unique_ptr<
      pcp::util::caches::LruCache<BatchRowKey, int64_t>>
      client_ip_last_seen_;

  mutable std::mutex batch_mutex_;
  BatchRowMap batch_row_update_;

  PopulateMauCallback populate_mau_callback_;
  SendUserIpCallback send_user_ip_callback_;

  std::shared_ptr<std::atomic<bool>> alive_;
  std::shared_ptr<pcp::util::LoopingCall> prune_loop_;
  std::shared_ptr<pcp::util::LoopingCall> batch_loop_;
  pcp::util::TriggerId shutdown_trigger_id_ = 0;
};

class ClientIpStore : public ClientIpWorkerStore {
 public:
  ClientIpStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> updates = nullptr,
      bool start_background_loops = true,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr);

  ~ClientIpStore() override = default;
};

// ============================================================================
// Часть 3: LockStore, Lock и MultiLockGuard
// (перевод synapse/storage/databases/main/lock.py)
// ============================================================================

// Интервал продления захваченной распределённой блокировки (30 секунд).
inline constexpr pcp::util::Duration LOCK_RENEWAL_INTERVAL =
    pcp::util::Duration::from_seconds(30);

// Таймаут протухания не обновляемой блокировки (2 минуты).
inline constexpr pcp::util::Duration LOCK_TIMEOUT =
    pcp::util::Duration::from_minutes(2);

// Интервал фоновой очистки устаревших read/write блокировок (1/10 от LOCK_TIMEOUT = 12 с).
inline constexpr pcp::util::Duration LOCK_REAP_INTERVAL =
    pcp::util::Duration::from_milliseconds(LOCK_TIMEOUT.as_millis() / 10);

class LockStore;

// Активная распределённая блокировка (аналог Lock из synapse/storage/databases/main/lock.py).
// Автоматически продлевает last_renewed_ts по таймеру и снимается в release() / ScopedLock.
class Lock {
 public:
  Lock(std::string server_name,
       pcp::util::Clock& clock,
       LockStore& store,
       std::shared_ptr<std::atomic<bool>> store_alive,
       bool read_write,
       std::string lock_name,
       std::string lock_key,
       std::string token);

  ~Lock();

  Lock(const Lock&) = delete;
  Lock& operator=(const Lock&) = delete;

  // Запускает периодическое продление блокировки в таблице worker_locks / worker_read_write_locks.
  void start_renewal();

  // Вход в контекст использования блокировки (запрещает повторное использование после release()).
  void enter();

  // Проверяет, что блокировка всё ещё удерживается этим токеном и не истекла по LOCK_TIMEOUT.
  [[nodiscard]] bool is_still_valid() const;

  // Освобождает блокировку в БД и останавливает таймер продления (идемпотентно).
  void release();

  [[nodiscard]] bool is_dropped() const noexcept;
  [[nodiscard]] bool read_write() const noexcept { return read_write_; }
  [[nodiscard]] const std::string& lock_name() const noexcept {
    return lock_name_;
  }
  [[nodiscard]] const std::string& lock_key() const noexcept {
    return lock_key_;
  }
  [[nodiscard]] const std::string& token() const noexcept { return token_; }

  // Статический хелпер продления блокировки (не удерживает сильную ссылку на Lock).
  static void renew_lock(std::weak_ptr<DatabasePool> db_pool_weak,
                         pcp::util::Clock* clock,
                         std::string server_name,
                         bool read_write,
                         std::string lock_name,
                         std::string lock_key,
                         std::string token);

 private:
  std::string server_name_;
  pcp::util::Clock* clock_ = nullptr;
  LockStore* store_ = nullptr;
  std::shared_ptr<std::atomic<bool>> store_alive_;
  std::weak_ptr<DatabasePool> db_pool_weak_;
  bool read_write_ = false;
  std::string lock_name_;
  std::string lock_key_;
  std::string token_;
  std::string table_;

  mutable std::mutex mutex_;
  std::shared_ptr<pcp::util::LoopingCall> looping_call_;
  bool dropped_ = false;
};

// Move-only RAII-охранник для одной блокировки (аналог `async with lock:`).
class ScopedLock {
 public:
  ScopedLock() noexcept = default;
  explicit ScopedLock(std::shared_ptr<Lock> lock);
  ~ScopedLock() noexcept;

  ScopedLock(const ScopedLock&) = delete;
  ScopedLock& operator=(const ScopedLock&) = delete;
  ScopedLock(ScopedLock&& other) noexcept;
  ScopedLock& operator=(ScopedLock&& other) noexcept;

  [[nodiscard]] bool valid() const noexcept { return lock_ != nullptr; }
  [[nodiscard]] explicit operator bool() const noexcept { return valid(); }
  [[nodiscard]] Lock* get() const noexcept { return lock_.get(); }
  [[nodiscard]] Lock* operator->() const noexcept { return lock_.get(); }

  void release();

 private:
  std::shared_ptr<Lock> lock_;
};

// Move-only RAII-охранник набора read/write блокировок (аналог AsyncExitStack).
class MultiLockGuard {
 public:
  MultiLockGuard() noexcept = default;
  explicit MultiLockGuard(std::vector<std::shared_ptr<Lock>> locks);
  ~MultiLockGuard() noexcept;

  MultiLockGuard(const MultiLockGuard&) = delete;
  MultiLockGuard& operator=(const MultiLockGuard&) = delete;
  MultiLockGuard(MultiLockGuard&& other) noexcept;
  MultiLockGuard& operator=(MultiLockGuard&& other) noexcept;

  [[nodiscard]] const std::vector<std::shared_ptr<Lock>>& locks()
      const noexcept {
    return locks_;
  }
  [[nodiscard]] std::size_t size() const noexcept { return locks_.size(); }
  [[nodiscard]] bool empty() const noexcept { return locks_.empty(); }

  void release_all();

 private:
  std::vector<std::shared_ptr<Lock>> locks_;
};

class LockStore : public virtual SQLBaseStore {
 public:
  LockStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      bool start_background_loops = true,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr);

  ~LockStore() override;

  // Освобождает все удерживаемые блокировки и останавливает фоновую очистку.
  void on_shutdown();

  // Пытается захватить эксклюзивную распределённую блокировку (worker_locks).
  // Возвращает nullptr, если блокировка уже занята.
  [[nodiscard]] std::shared_ptr<Lock> try_acquire_lock(
      const std::string& lock_name,
      const std::string& lock_key);

  // Пытается захватить разделяемую (write=false) или эксклюзивную (write=true)
  // блокировку в таблице worker_read_write_locks.
  [[nodiscard]] std::shared_ptr<Lock> try_acquire_read_write_lock(
      const std::string& lock_name,
      const std::string& lock_key,
      bool write);

  [[nodiscard]] std::shared_ptr<Lock> try_acquire_read_write_lock_txn(
      LoggingTransaction& txn,
      const std::string& lock_name,
      const std::string& lock_key,
      bool write);

  // Атомарно захватывает несколько read/write блокировок; при неудаче любой из них
  // откатывает транзакцию и возвращает std::nullopt.
  [[nodiscard]] std::optional<MultiLockGuard> try_acquire_multi_read_write_lock(
      const std::vector<std::pair<std::string, std::string>>& lock_names,
      bool write);

  [[nodiscard]] std::vector<std::shared_ptr<Lock>>
  try_acquire_multi_read_write_lock_txn(
      LoggingTransaction& txn,
      const std::vector<std::pair<std::string, std::string>>& lock_names,
      bool write);

  // Удаляет истёкшие записи из worker_read_write_locks.
  void reap_stale_read_write_locks();

  [[nodiscard]] const std::string& instance_name() const noexcept {
    return instance_name_;
  }

 private:
  friend class Lock;

  [[nodiscard]] std::shared_ptr<Lock> try_acquire_lock_inner(
      const std::string& lock_name,
      const std::string& lock_key);

  void unregister_live_lock(bool read_write,
                            const std::string& lock_name,
                            const std::string& lock_key,
                            const std::string& token);

  std::string instance_name_;
  std::shared_ptr<std::atomic<bool>> alive_;

  mutable std::mutex locks_mutex_;
  std::map<std::pair<std::string, std::string>, std::weak_ptr<Lock>>
      live_lock_tokens_;
  std::map<std::tuple<std::string, std::string, std::string>,
           std::weak_ptr<Lock>>
      live_read_write_lock_tokens_;
  std::set<std::pair<std::string, std::string>> acquiring_locks_;

  std::shared_ptr<pcp::util::LoopingCall> reap_loop_;
  pcp::util::TriggerId shutdown_trigger_id_ = 0;
};

}  // namespace pcp::storage::main
