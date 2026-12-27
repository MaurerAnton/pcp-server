#pragma once

// Обработчики устройств пользователей, обновлений списков устройств (E2EE),
// dehydrated devices (MSC3814) и to-device сообщений (локальных и федеративных).
// Полный перевод synapse/handlers/device.py (1941 строка) и
// synapse/handlers/devicemessage.py (583 строки) Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/ratelimiting.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/federation/federation_server.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/replication/http/endpoints.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/async_helpers.hpp"
#include "pcp/util/caches/specialized_caches.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"
#include "pcp/util/task_scheduler.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <future>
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

namespace pcp {
class HomeServer;
class Notifier;
}  // namespace pcp

namespace pcp::appservice {
class ApplicationServiceApi;
}  // namespace pcp::appservice

namespace pcp::federation {
class AbstractFederationSender;
class FederationClient;
}  // namespace pcp::federation

namespace pcp::push {
class PusherPool;
}  // namespace pcp::push

namespace pcp::storage::controllers {
class StorageControllers;
}  // namespace pcp::storage::controllers

namespace pcp::storage::main {
class DataStore;
struct DeviceLastConnectionInfo;
}  // namespace pcp::storage::main

namespace pcp::streams {
class EventSources;
}  // namespace pcp::streams

namespace pcp::handlers {

class DeviceHandler;
class DeviceWriterHandler;
class DeviceListWorkerUpdater;
class DeviceListUpdater;

// ============================================================================
// Константы и метрики Prometheus модуля device (synapse/handlers/device.py)
// ============================================================================

// Имя фоновой задачи TaskScheduler для пакетного удаления to-device сообщений.
inline constexpr std::string_view DELETE_DEVICE_MSGS_TASK_NAME =
    "delete_device_messages";

// Максимально допустимая длина отображаемого имени устройства (в кодовых точках UTF-8).
inline constexpr std::size_t MAX_DEVICE_DISPLAY_NAME_LEN = 100;

// Периодичность запуска фоновой очистки устаревших устройств (1 сутки).
inline constexpr pcp::util::Duration DELETE_STALE_DEVICES_INTERVAL =
    pcp::util::Duration::from_days(1);

// Периодичность обновления метрик отставания конвертации списков устройств (30 с).
inline constexpr pcp::util::Duration
    DEVICE_LIST_CONVERSION_LAG_GAUGE_METRIC_UPDATE_INTERVAL =
        pcp::util::Duration::from_seconds(30);

// Возраст самой старой неконвертированной записи device_lists_changes_in_room (секунды).
[[nodiscard]] pcp::metrics::Gauge& device_list_conversion_lag_gauge();

// Разность stream_id между текущей позицией потока device_lists и позицией конвертации.
[[nodiscard]] pcp::metrics::Gauge& device_list_conversion_stream_lag_gauge();

// ============================================================================
// Вспомогательные функции валидации, IP-метаданных и разбиения to-device EDU
// ============================================================================

// Проверяет длину отображаемого имени устройства (<= MAX_DEVICE_DISPLAY_NAME_LEN);
// выбрасывает SynapseError(400, ..., Codes::INVALID_PARAM) при превышении.
void check_device_name_length(const std::optional<std::string>& name);

// Псевдоним в стиле upstream Synapse.
inline void _check_device_name_length(const std::optional<std::string>& name) {
  check_device_name_length(name);
}

// Дополняет JSON-описание устройства полями last_seen_user_agent, last_seen_ts и
// last_seen_ip на основе последних подключений клиента.
void update_device_from_client_ips(
    pcp::Json& device,
    const std::map<std::pair<std::string, std::string>,
                   pcp::storage::main::DeviceLastConnectionInfo>& client_ips);

// Псевдоним в стиле upstream Synapse.
inline void _update_device_from_client_ips(
    pcp::Json& device,
    const std::map<std::pair<std::string, std::string>,
                   pcp::storage::main::DeviceLastConnectionInfo>& client_ips) {
  update_device_from_client_ips(device, client_ips);
}

// Разбивает JSON-словарь на подсловари, размер канонического JSON которых с учётом
// обёртки wrapping_object_size не превышает soft_max_size
// (перевод synapse/util/__init__.py:split_dict_to_fit_to_size).
[[nodiscard]] std::vector<std::pair<pcp::Json, std::size_t>>
split_dict_to_fit_to_size(const pcp::Json& original_dict,
                          std::size_t soft_max_size,
                          std::size_t wrapping_object_size = 2);

// Создаёт содержимое EDU `m.direct_to_device` с уникальным 16-символьным message_id.
[[nodiscard]] pcp::Json create_new_to_device_edu_content(
    const std::string& sender_user_id,
    const std::string& message_type,
    const pcp::Json& messages_by_user_then_device);

// Создаёт полный словарь EDU `m.direct_to_device` (edu_type + content).
[[nodiscard]] pcp::Json create_new_to_device_edu(
    const std::string& sender_user_id,
    const std::string& message_type,
    const pcp::Json& messages_by_user_then_device);

// Псевдоним в стиле upstream Synapse.
[[nodiscard]] inline pcp::Json _create_new_to_device_edu(
    const std::string& sender_user_id,
    const std::string& message_type,
    const pcp::Json& messages_by_user_then_device) {
  return create_new_to_device_edu(sender_user_id, message_type,
                                  messages_by_user_then_device);
}

// Размер канонического JSON пустого EDU `m.direct_to_device` (аналог _EMPTY_EDU_SIZE).
[[nodiscard]] std::size_t empty_to_device_edu_size();

// Упаковывает словарь to-device сообщений `{user_id: {device_id: content}}` в один
// или несколько EDU `content`, не превышающих SOFT_MAX_EDU_SIZE.
[[nodiscard]] std::vector<pcp::Json> split_device_messages_into_edus(
    const std::string& sender_user_id,
    const std::string& message_type,
    const pcp::Json& messages_by_user_then_device);

// ============================================================================
// Узкие интерфейсы межобработчиковых зависимостей (без циклических #include)
// ============================================================================

// Интерфейс обработчика аутентификации для отзыва токенов при удалении устройств.
class AuthHandlerDeviceInterface {
 public:
  virtual ~AuthHandlerDeviceInterface() = default;

  virtual void delete_access_tokens_for_devices(
      const std::string& user_id,
      const std::vector<std::string>& device_ids) = 0;
};

// Интерфейс обработчика данных аккаунта для очистки настроек MSC3890.
class AccountDataHandlerDeviceInterface {
 public:
  virtual ~AccountDataHandlerDeviceInterface() = default;

  virtual void remove_account_data_for_user(
      const std::string& user_id,
      const std::string& account_data_type) = 0;
};

// Клиентские колбэки HTTP-репликации воркеров для операций со списками устройств.
struct DeviceReplicationClients {
  std::function<void(const std::string& instance_name,
                     const std::string& user_id,
                     const std::vector<std::string>& device_ids)>
      notify_device_update;

  std::function<void(const std::string& instance_name,
                     const std::string& from_user_id,
                     const std::vector<std::string>& user_ids)>
      notify_user_signature_update;

  std::function<void(const std::string& instance_name)>
      handle_new_device_update;

  std::function<void(const std::string& instance_name,
                     const std::string& room_id)>
      handle_room_un_partial_stated;

  std::function<std::map<std::string, std::optional<pcp::Json>>(
      const std::string& instance_name,
      const std::vector<std::string>& user_ids)>
      multi_user_device_resync;
};

// Структура внедрения зависимостей для DeviceHandler / DeviceWriterHandler / DeviceListUpdater.
struct DeviceHandlerDependencies {
  const pcp::config::HomeServerConfig* config = nullptr;
  std::shared_ptr<pcp::util::Clock> clock;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers;
  std::shared_ptr<pcp::Notifier> notifier;
  std::shared_ptr<pcp::streams::EventSources> event_sources;
  std::shared_ptr<pcp::util::TaskScheduler> task_scheduler;
  std::shared_ptr<pcp::push::PusherPool> pusher_pool;
  std::shared_ptr<pcp::federation::FederationHandlerRegistry>
      federation_registry;
  std::shared_ptr<pcp::federation::FederationClient> federation_client;
  std::shared_ptr<pcp::federation::AbstractFederationSender> federation_sender;
  std::shared_ptr<pcp::appservice::ApplicationServiceApi> as_api;

  // Необязательные обработчики смежных подсистем (при nullptr выполняются прямые операции БД).
  std::shared_ptr<AuthHandlerDeviceInterface> auth_handler;
  std::shared_ptr<AccountDataHandlerDeviceInterface> account_data_handler;

  // Необязательный хук MSC3984 (запрос ключей у сервисов приложений);
  // при отсутствии используется прямой опрос через store->appservice и as_api.
  std::function<pcp::Json(
      const std::map<std::string, std::optional<std::vector<std::string>>>&)>
      appservice_query_keys;

  // Необязательные переопределения имени сервера и инстанса (по умолчанию из config).
  std::string server_name;
  std::string instance_name;
  bool should_send_federation = true;
  bool start_background_tasks = true;

  // Опциональный указатель на HomeServer (для проксирования/расширений без циклического include).
  pcp::HomeServer* hs = nullptr;

  DeviceReplicationClients replication_clients;
};

// ============================================================================
// DeviceListWorkerUpdater (перевод synapse/handlers/device.py:1368)
// ============================================================================

// Базовый обновлятель удалённых списков устройств для произвольного воркера:
// перенаправляет массовую ресинхронизацию главному писателю device_lists по репликации,
// сохраняет кросс-подписи и обрабатывает отложенные обновления после снятия partial-state.
class DeviceListWorkerUpdater
    : public pcp::replication::http::DeviceListUpdaterInterface {
 public:
  explicit DeviceListWorkerUpdater(DeviceHandlerDependencies deps);
  ~DeviceListWorkerUpdater() override = default;

  DeviceListWorkerUpdater(const DeviceListWorkerUpdater&) = delete;
  DeviceListWorkerUpdater& operator=(const DeviceListWorkerUpdater&) = delete;

  // Запускает ресинхронизацию списков устройств набора пользователей одного домена.
  [[nodiscard]] std::map<std::string, std::optional<pcp::Json>>
  multi_user_device_resync(
      const std::vector<std::string>& user_ids) override;

  // Сохраняет изменившиеся master и self_signing ключи удалённого пользователя и
  // возвращает список соответствующих идентификаторов ключей (device_id).
  [[nodiscard]] std::vector<std::string> process_cross_signing_key_update(
      const std::string& user_id,
      const std::optional<pcp::Json>& master_key,
      const std::optional<pcp::Json>& self_signing_key);

  // Обрабатывает отложенные удалённые обновления списков устройств после
  // выхода комнаты из состояния partial-state.
  void handle_room_un_partial_stated(const std::string& room_id);

  virtual void shutdown() {}

 protected:
  DeviceHandlerDependencies deps_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::Notifier> notifier_;
  std::string main_device_list_writer_;
};

// ============================================================================
// DeviceListUpdater (перевод synapse/handlers/device.py:1477)
// ============================================================================

// Полный обновлятель удалённых списков устройств (создаётся только на главном
// писателе потока `device_lists`): обрабатывает входящие EDU `m.device_list_update`,
// отслеживает цепочки stream_id/prev_id, выполняет ресинхронизацию и фоновый повтор каждые 30 с.
class DeviceListUpdater final : public DeviceListWorkerUpdater {
 public:
  struct PendingDeviceUpdate {
    std::string device_id;
    std::string stream_id;
    std::vector<std::string> prev_ids;
    pcp::Json content = pcp::Json::object();
  };

  DeviceListUpdater(DeviceHandlerDependencies deps,
                    DeviceWriterHandler* device_handler);
  ~DeviceListUpdater() override;

  DeviceListUpdater(const DeviceListUpdater&) = delete;
  DeviceListUpdater& operator=(const DeviceListUpdater&) = delete;

  void shutdown() override;

  // Обрабатывает входящий EDU `m.device_list_update` от удалённого сервера origin.
  void incoming_device_list_update(const std::string& origin,
                                   pcp::Json edu_content);

  // Псевдоним, совпадающий с именем метода в спецификации задачи.
  void handle_device_list_update(const std::string& origin,
                                 pcp::Json edu_content) {
    incoming_device_list_update(origin, std::move(edu_content));
  }

  // Последовательно обрабатывает накопленные обновления устройств для user_id.
  void _handle_device_updates(const std::string& user_id);

  // Определяет, пропущены ли промежуточные обновления (нужна ли полная ресинхронизация).
  [[nodiscard]] bool _need_to_do_resync(
      const std::string& user_id,
      const std::vector<PendingDeviceUpdate>& updates);

  // Периодически повторяет ресинхронизацию устаревших удалённых списков устройств.
  void _maybe_retry_device_resync();

  // Псевдоним, совпадающий с именем метода в спецификации задачи.
  void resync_remote_device_lists() { _maybe_retry_device_resync(); }

  // Переопределение интерфейса репликации (mark_failed_as_stale = true).
  [[nodiscard]] std::map<std::string, std::optional<pcp::Json>>
  multi_user_device_resync(const std::vector<std::string>& user_ids) override;

  // Выполняет ресинхронизацию списка пользователей одного удалённого сервера.
  [[nodiscard]] std::map<std::string, std::optional<pcp::Json>>
  multi_user_device_resync(const std::vector<std::string>& user_ids,
                           bool mark_failed_as_stale);

  // Загружает полный снимок устройств удалённого пользователя и обновляет кэш;
  // возвращает (result_or_nullopt, failed_should_mark_stale).
  [[nodiscard]] std::pair<std::optional<pcp::Json>, bool>
  _user_device_resync_returning_failed(const std::string& user_id);

 private:
  void schedule_background_resync(const std::string& user_id);
  void reap_finished_futures_locked();

  std::shared_ptr<pcp::federation::FederationClient> federation_;
  std::string server_name_;
  std::shared_ptr<pcp::util::Clock> clock_;
  DeviceWriterHandler* device_handler_ = nullptr;

  pcp::util::Linearizer remote_edu_linearizer_;
  pcp::util::Linearizer resync_linearizer_;

  mutable std::mutex pending_updates_mutex_;
  std::unordered_map<std::string, std::vector<PendingDeviceUpdate>>
      pending_updates_;

  // Мьютекс для атомарного read-modify-write кэша seen_updates_.
  mutable std::mutex seen_updates_mutex_;
  pcp::util::caches::ExpiringCache<std::string, std::set<std::string>>
      seen_updates_;

  // Неблокирующая защита от параллельного запуска _maybe_retry_device_resync.
  std::mutex resync_retry_lock_;

  std::shared_ptr<std::atomic<bool>> alive_flag_;
  std::shared_ptr<pcp::util::LoopingCall> resync_retry_loop_;

  std::mutex bg_futures_mutex_;
  std::vector<std::future<void>> bg_futures_;
};

// ============================================================================
// DeviceHandler / DeviceWorkerHandler (перевод synapse/handlers/device.py:130)
// ============================================================================

// Основной обработчик устройств для всех воркеров (включая чтение, регистрацию,
// обновление, удаление, dehydrated devices MSC3814 и делегирование записи писателям
// потока `device_lists` через репликацию).
class DeviceHandler : public pcp::federation::DeviceHandlerInterface,
                      public pcp::replication::http::DeviceHandlerInterface {
 public:
  static constexpr std::int64_t DEVICE_MSGS_DELETE_BATCH_LIMIT = 1000;
  static constexpr pcp::util::Duration DEVICE_MSGS_DELETE_SLEEP =
      pcp::util::Duration::from_milliseconds(100);

  explicit DeviceHandler(DeviceHandlerDependencies deps);
  ~DeviceHandler() override;

  DeviceHandler(const DeviceHandler&) = delete;
  DeviceHandler& operator=(const DeviceHandler&) = delete;

  virtual void shutdown();

  // --- Регистрация, чтение, изменение и удаление устройств ---

  // Регистрирует устройство (генерируя случайный 10-символьный ID в верхнем регистре,
  // если device_id не указан) и при необходимости рассылает уведомление device_list.
  [[nodiscard]] std::string check_device_registered(
      const std::string& user_id,
      const std::optional<std::string>& device_id,
      const std::optional<std::string>& initial_device_display_name =
          std::nullopt,
      const std::optional<std::string>& auth_provider_id = std::nullopt,
      const std::optional<std::string>& auth_provider_session_id = std::nullopt,
      bool notify = true);

  // Удаляет все устройства пользователя (кроме except_device_id, если указан).
  void delete_all_devices_for_user(
      const std::string& user_id,
      const std::optional<std::string>& except_device_id = std::nullopt);

  // Удаляет одно устройство пользователя (обёртка над delete_devices).
  void delete_device(const std::string& user_id, const std::string& device_id);

  // Удаляет указанные устройства, настройки MSC3890, планирует очистку to-device,
  // отзывает access tokens, удаляет pushers и уведомляет об изменении списка устройств.
  void delete_devices(const std::string& user_id,
                      const std::vector<std::string>& device_ids);

  // Создаёт или обновляет устройство; возвращает true при создании и false при обновлении.
  [[nodiscard]] bool upsert_device(
      const std::string& user_id,
      const std::string& device_id,
      const std::optional<std::string>& display_name = std::nullopt);

  // Обновляет свойства устройства (display_name); выбрасывает NotFoundError(404) при отсутствии.
  void update_device(const std::string& user_id,
                     const std::string& device_id,
                     const pcp::Json& content);

  // Возвращает список всех устройств пользователя с IP и User-Agent метаданными.
  [[nodiscard]] std::vector<pcp::Json> get_devices_by_user(
      const std::string& user_id);

  // Возвращает описание одного устройства пользователя или выбрасывает NotFoundError(404).
  [[nodiscard]] pcp::Json get_device(const std::string& user_id,
                                     const std::string& device_id);

  // --- Dehydrated devices (MSC3814) ---

  [[nodiscard]] std::optional<std::pair<std::string, pcp::Json>>
  get_dehydrated_device(const std::string& user_id);

  [[nodiscard]] std::string store_dehydrated_device(
      const std::string& user_id,
      const std::optional<std::string>& device_id,
      const pcp::Json& device_data,
      const std::optional<std::string>& initial_device_display_name,
      const pcp::Json& keys_for_device);

  void delete_dehydrated_device(const std::string& user_id,
                                const std::string& device_id);

  // --- Отслеживание изменений списков устройств для /sync и /keys/changes ---

  [[nodiscard]] std::set<std::string> get_device_changes_in_shared_rooms(
      const std::string& user_id,
      const std::vector<std::string>& room_ids,
      const pcp::types::StreamToken& from_token,
      const std::optional<pcp::types::StreamToken>& now_token = std::nullopt);

  [[nodiscard]] std::set<std::string> get_device_changes_in_shared_rooms(
      const std::string& user_id,
      const std::set<std::string>& room_ids,
      const pcp::types::StreamToken& from_token,
      const std::optional<pcp::types::StreamToken>& now_token = std::nullopt);

  [[nodiscard]] pcp::types::DeviceListUpdates get_user_ids_changed(
      const std::string& user_id, const pcp::types::StreamToken& from_token);

  [[nodiscard]] pcp::types::DeviceListUpdates
  generate_sync_entry_for_device_list(
      const std::string& user_id,
      const pcp::types::StreamToken& since_token,
      const pcp::types::StreamToken& now_token,
      const std::set<std::string>& joined_room_ids,
      const std::set<std::string>& newly_joined_rooms,
      const std::set<std::string>& newly_joined_or_invited_or_knocked_users,
      const std::set<std::string>& newly_left_rooms,
      const std::set<std::string>& newly_left_users);

  // --- Запросы федерации и репликационные хуки ---

  // Обрабатывает федеративный запрос GET /_matrix/federation/v1/user/devices/{userId}.
  [[nodiscard]] pcp::Json on_federation_query_user_devices(
      const std::string& user_id) override;

  void handle_room_un_partial_stated(const std::string& room_id) override;

  void notify_device_update(
      const std::string& user_id,
      const std::vector<std::string>& device_ids) override;

  // Псевдоним, совпадающий с именем метода в спецификации задачи.
  void notify_user_update(const std::string& user_id,
                          const std::vector<std::string>& device_ids) {
    notify_device_update(user_id, device_ids);
  }

  void notify_user_signature_update(
      const std::string& from_user_id,
      const std::vector<std::string>& user_ids) override;

  void handle_new_device_update() override;

  // Удобный метод запуска ресинхронизации списков устройств удалённых пользователей.
  [[nodiscard]] std::map<std::string, std::optional<pcp::Json>>
  resync_remote_device_lists(const std::vector<std::string>& user_ids);

  // --- Фоновые задачи и доступы ---

  void _delete_stale_devices();

  [[nodiscard]] pcp::util::TaskResult _delete_device_messages(
      const pcp::util::ScheduledTask& task);

  [[nodiscard]] std::shared_ptr<pcp::replication::http::DeviceListUpdaterInterface>
  device_list_updater() const override;

  [[nodiscard]] const std::shared_ptr<DeviceListWorkerUpdater>&
  device_list_worker_updater() const noexcept {
    return device_list_updater_;
  }

  [[nodiscard]] const std::string& server_name() const noexcept {
    return server_name_;
  }
  [[nodiscard]] const std::string& instance_name() const noexcept {
    return instance_name_;
  }
  [[nodiscard]] bool is_mine_id(std::string_view user_id) const noexcept;
  [[nodiscard]] bool is_mine(const pcp::types::UserID& user) const noexcept;

 protected:
  [[nodiscard]] std::string pick_random_device_list_writer() const;
  [[nodiscard]] pcp::Json query_appservices_for_device_keys(
      const std::string& user_id);

  DeviceHandlerDependencies deps_;
  std::string server_name_;
  std::string instance_name_;
  std::shared_ptr<pcp::util::Clock> clock_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  std::shared_ptr<pcp::Notifier> notifier_;
  std::shared_ptr<pcp::streams::EventSources> event_sources_;
  std::shared_ptr<pcp::util::TaskScheduler> task_scheduler_;
  std::shared_ptr<pcp::push::PusherPool> pusher_pool_;
  std::shared_ptr<pcp::appservice::ApplicationServiceApi> as_api_;
  std::shared_ptr<AuthHandlerDeviceInterface> auth_handler_;
  std::shared_ptr<AccountDataHandlerDeviceInterface> account_data_handler_;

  bool query_appservices_for_keys_ = false;
  bool msc3890_enabled_ = false;
  std::set<std::string> dont_notify_new_devices_for_;
  std::vector<std::string> device_list_writers_;
  std::string main_device_list_writer_;
  std::optional<std::int64_t> delete_stale_devices_after_;

  std::shared_ptr<DeviceListWorkerUpdater> device_list_updater_;

  std::shared_ptr<std::atomic<bool>> alive_flag_;
  std::shared_ptr<pcp::util::LoopingCall> delete_stale_devices_loop_;
};

// Псевдоним для воркерного базового обработчика устройств.
using DeviceWorkerHandler = DeviceHandler;

// ============================================================================
// DeviceWriterHandler (перевод synapse/handlers/device.py:953)
// ============================================================================

// Расширенный обработчик устройств для инстансов, записывающих в поток `device_lists`:
// непосредственно пишет в БД, уведомляет Notifier/FederationSender, конвертирует
// комнатные изменения в исходящие федеративные pokes и на главном писателе
// обслуживает входящие EDU `m.device_list_update` через DeviceListUpdater.
class DeviceWriterHandler final : public DeviceHandler {
 public:
  explicit DeviceWriterHandler(DeviceHandlerDependencies deps);
  ~DeviceWriterHandler() override;

  DeviceWriterHandler(const DeviceWriterHandler&) = delete;
  DeviceWriterHandler& operator=(const DeviceWriterHandler&) = delete;

  void shutdown() override;

  void notify_device_update(
      const std::string& user_id,
      const std::vector<std::string>& device_ids) override;

  void notify_user_signature_update(
      const std::string& from_user_id,
      const std::vector<std::string>& user_ids) override;

  void handle_new_device_update() override;

  void handle_room_un_partial_stated(const std::string& room_id) override;

  // Обновляет Prometheus-метрики отставания конвертации комнатных изменений устройств.
  void _report_device_list_conversion_lag();

  // Асинхронный цикл конвертации `device_lists_changes_in_room` -> `device_lists_outbound_pokes`.
  void _handle_new_device_update_async();

  // Удобный прямой вызов обработки входящего EDU `m.device_list_update`.
  void handle_device_list_update(const std::string& origin,
                                 pcp::Json edu_content);

  // Перегрузка ресинхронизации всех устаревших списков устройств без аргументов.
  using DeviceHandler::resync_remote_device_lists;
  void resync_remote_device_lists();

  [[nodiscard]] bool is_main_device_list_writer() const noexcept {
    return is_main_device_list_writer_;
  }

  [[nodiscard]] const std::shared_ptr<DeviceListUpdater>&
  device_list_writer_updater() const noexcept {
    return device_list_writer_updater_;
  }

 private:
  void run_handle_new_device_update_loop();

  std::shared_ptr<pcp::federation::AbstractFederationSender> federation_sender_;
  bool is_main_device_list_writer_ = true;

  std::mutex conversion_mutex_;
  bool handle_new_device_update_is_processing_ = false;
  bool handle_new_device_update_new_data_ = false;
  std::optional<std::future<void>> conversion_future_;

  std::shared_ptr<DeviceListUpdater> device_list_writer_updater_;
  std::shared_ptr<pcp::util::LoopingCall> conversion_lag_loop_;
  std::shared_ptr<pcp::util::DelayedCall> startup_conversion_call_;
};

// ============================================================================
// DehydratedEvents и DeviceMessageHandler (synapse/handlers/devicemessage.py)
// ============================================================================

// Пакет to-device событий для dehydrated device (MSC3814).
struct DehydratedEvents {
  std::vector<pcp::Json> events;
  std::string stream_id;
  bool limited = false;

  [[nodiscard]] bool operator==(const DehydratedEvents&) const = default;
};

// Структура внедрения зависимостей для DeviceMessageHandler.
struct DeviceMessageHandlerDependencies {
  const pcp::config::HomeServerConfig* config = nullptr;
  std::shared_ptr<pcp::util::Clock> clock;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::Notifier> notifier;
  std::shared_ptr<DeviceHandler> device_handler;
  std::shared_ptr<pcp::streams::EventSources> event_sources;
  std::shared_ptr<pcp::federation::FederationHandlerRegistry>
      federation_registry;
  std::shared_ptr<pcp::federation::AbstractFederationSender> federation_sender;
  pcp::api::RatelimitModuleCallbacks* ratelimit_callbacks = nullptr;

  std::string server_name;
  std::string instance_name;
  bool should_send_federation = true;
};

// Обработчик отправки и приёма to-device сообщений (Client-Server API `/sendToDevice`,
// федеративный EDU `m.direct_to_device` и выборка событий dehydrated devices MSC3814).
class DeviceMessageHandler {
 public:
  explicit DeviceMessageHandler(DeviceMessageHandlerDependencies deps);
  ~DeviceMessageHandler();

  DeviceMessageHandler(const DeviceMessageHandler&) = delete;
  DeviceMessageHandler& operator=(const DeviceMessageHandler&) = delete;

  void shutdown();

  // Обрабатывает входящий федеративный EDU `m.direct_to_device`.
  void on_direct_to_device_edu(const std::string& origin,
                               const pcp::Json& content);

  // Псевдоним, совпадающий с именем метода в спецификации задачи.
  void on_federation_to_device(const std::string& origin,
                               const pcp::Json& content) {
    on_direct_to_device_edu(origin, content);
  }

  // Проверяет входящие m.room_key_request на наличие неизвестных удалённых устройств
  // и при обнаружении помечает кэш пользователя устаревшим с фоновой ресинхронизацией.
  void _check_for_unknown_devices(const std::string& message_type,
                                  const std::string& sender_user_id,
                                  const pcp::Json& by_device);

  // Отправляет to-device сообщения от имени requester локальным и удалённым адресатам
  // с проверкой MAX_TO_DEVICE_CONTENT_SIZE, rate-limiting m.room_key_request и
  // разбиением удалённых EDU под SOFT_MAX_EDU_SIZE.
  void send_device_message(
      const pcp::types::Requester& requester,
      const std::string& message_type,
      const std::map<std::string, std::map<std::string, pcp::Json>>& messages);

  // Перегрузка для JSON-карты `{user_id: {device_id: content}}`.
  void send_device_message(const pcp::types::Requester& requester,
                           const std::string& message_type,
                           const pcp::Json& messages);

  // Возвращает до limit to-device событий для dehydrated device начиная с since_token (`d<N>`).
  [[nodiscard]] DehydratedEvents get_events_for_dehydrated_device(
      const pcp::types::Requester& requester,
      const std::string& device_id,
      const std::optional<std::string>& since_token,
      std::int64_t limit);

  // Читает новые to-device сообщения для устройства в (from_stream_id, to_stream_id]
  // с удалением служебного поля `message_id` и тегированием OpenTracing.
  [[nodiscard]] std::pair<std::vector<pcp::Json>, std::int64_t>
  get_new_messages_for_device(const std::string& user_id,
                              const std::string& device_id,
                              std::int64_t from_stream_id,
                              std::int64_t to_stream_id,
                              std::int64_t limit = 100);

  // Удаляет доставленные to-device сообщения устройства до up_to_stream_id включительно.
  [[nodiscard]] std::int64_t delete_messages_for_device(
      const std::string& user_id,
      const std::optional<std::string>& device_id,
      std::int64_t up_to_stream_id);

  [[nodiscard]] bool is_mine(const pcp::types::UserID& user) const noexcept;

 private:
  class StoreRatelimitAdapter;

  void reap_finished_futures_locked();

  std::string server_name_;
  std::string instance_name_;
  std::shared_ptr<pcp::util::Clock> clock_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::Notifier> notifier_;
  std::shared_ptr<DeviceHandler> device_handler_;
  std::shared_ptr<pcp::streams::EventSources> event_sources_;
  std::shared_ptr<pcp::federation::AbstractFederationSender> federation_sender_;

  std::unique_ptr<StoreRatelimitAdapter> ratelimit_store_adapter_;
  std::unique_ptr<pcp::api::Ratelimiter> ratelimiter_;

  std::shared_ptr<std::atomic<bool>> alive_flag_;
  std::mutex bg_futures_mutex_;
  std::vector<std::future<void>> bg_futures_;
};

}  // namespace pcp::handlers
