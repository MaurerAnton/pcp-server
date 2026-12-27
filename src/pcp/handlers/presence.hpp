#pragma once

// Обработчики присутствия (presence) и маршрутизатор присутствия Matrix Synapse.
// Полный перевод synapse/handlers/presence.py (2888 строк) и
// synapse/events/presence_router.py (243 строки) Matrix Synapse v1.167.1 в C++23.
//
// Содержит:
// - PresenceRouter (маршрутизация обновлений присутствия с модульными колбэками)
// - PresenceIdleTimer (инкапсуляция WheelTimer для переходов online -> unavailable -> offline
//   и федеративных таймаутов/пингов)
// - PresenceFederationQueue (очередь репликации исходящих обновлений присутствия)
// - Чистые функции конечного автомата присутствия: should_notify, handle_timeouts,
//   handle_timeout, handle_update, combine_device_states, get_interested_parties,
//   get_interested_remotes, format_user_presence_state
// - BasePresenceHandler, WorkerPresenceHandler, PresenceHandler
// - Реэкспорт и фабрика PresenceEventSource

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/presence.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/events/event.hpp"
#include "pcp/federation/federation_base.hpp"
#include "pcp/federation/federation_server.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/notifier.hpp"
#include "pcp/replication/http/base.hpp"
#include "pcp/replication/http/endpoints.hpp"
#include "pcp/replication/tcp/handler.hpp"
#include "pcp/replication/tcp/streams.hpp"
#include "pcp/storage/controllers/controllers.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/receipts_presence.hpp"
#include "pcp/storage/databases/main/state.hpp"
#include "pcp/streams/events.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/async_helpers.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/wheel_timer.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pcp::handlers {

// ============================================================================
// Константы таймингов присутствия (synapse/handlers/presence.py)
// ============================================================================

// Значения по умолчанию для переходов состояния присутствия (в миллисекундах).
inline constexpr std::int64_t IDLE_TIMER =
    pcp::config::DEFAULT_IDLE_TIMER;  // 5 минут
inline constexpr std::int64_t SYNC_ONLINE_TIMEOUT =
    pcp::config::DEFAULT_SYNC_ONLINE_TIMEOUT;  // 30 секунд
inline constexpr std::int64_t LAST_ACTIVE_GRANULARITY =
    pcp::config::DEFAULT_LAST_ACTIVE_GRANULARITY;  // 60 секунд

// Пользователи в статусе BUSY остаются в нём 24 часа без активного /sync.
inline constexpr std::int64_t BUSY_ONLINE_TIMEOUT = 24LL * 60 * 60 * 1000;

// Удалённые пользователи считаются offline, если 30 минут не было обновлений.
inline constexpr std::int64_t FEDERATION_TIMEOUT = 30LL * 60 * 1000;

// Повторная отправка присутствия активных локальных пользователей удалённым
// серверам каждые 25 минут для поддержания актуальности состояния.
inline constexpr std::int64_t FEDERATION_PING_INTERVAL = 25LL * 60 * 1000;

// Время жизни внешней записи синхронизации (от воркера), прежде чем она
// считается устаревшей (5 минут).
inline constexpr std::int64_t EXTERNAL_PROCESS_EXPIRY = 5LL * 60 * 1000;

// Порог давности активности (7 дней) при рассылке присутствия новым хостам в комнате.
inline constexpr std::int64_t OFFLINE_USER_JOIN_THRESHOLD_MS =
    7LL * 24 * 60 * 60 * 1000;

// Размер пакета при очистке устаревшего присутствия после перезапуска.
inline constexpr std::size_t STALE_PRESENCE_BATCH_SIZE = 500;

// Минимальная задержка (1 с) перед принудительным сохранением изменений присутствия в БД.
inline constexpr std::int64_t MIN_DELAY_BEFORE_PERSIST_MS = 1000;

// Интервал периодического сброса несохранённых изменений присутствия (60 с).
inline constexpr std::int64_t UNPERSISTED_FLUSH_INTERVAL_MS = 60LL * 1000;

// Интервал проверки таймаутов в PresenceHandler (5 с).
inline constexpr std::int64_t HANDLE_TIMEOUTS_INTERVAL_MS = 5LL * 1000;

// Параметры окна хранения очереди федерации присутствия (60 с, очистка каждые 5 с).
inline constexpr std::int64_t PRESENCE_FEDERATION_QUEUE_KEEP_MS = 60LL * 1000;
inline constexpr std::int64_t PRESENCE_FEDERATION_QUEUE_CLEAR_INTERVAL_MS =
    5LL * 1000;

// Задержка перед отправкой остановки /sync с воркера (3 с — защита от реконнектов).
inline constexpr std::int64_t WORKER_GOING_OFFLINE_DELAY_MS = 3000;

// Интервал очистки кэша _last_sent_presence на воркере (60 с).
inline constexpr std::int64_t WORKER_SWEEP_LAST_SENT_INTERVAL_MS = 60LL * 1000;

// Максимальное число записей присутствия за один пакет обработки дельт состояния.
inline constexpr std::int64_t PRESENCE_DELTA_BATCH_LIMIT = 100;

// ============================================================================
// Метрики Prometheus подсистемы присутствия (синглтоны Мейерса без SIOF)
// ============================================================================

[[nodiscard]] pcp::metrics::Counter& presence_notified_users_counter();
[[nodiscard]] pcp::metrics::Counter& presence_stream_updates_counter();
[[nodiscard]] pcp::metrics::Counter& presence_federation_updates_counter();
[[nodiscard]] pcp::metrics::Counter& presence_state_updates_counter();
[[nodiscard]] pcp::metrics::Counter& presence_incoming_updates_counter();
[[nodiscard]] pcp::metrics::LaterGauge& presence_user_to_current_state_gauge();
[[nodiscard]] pcp::metrics::LaterGauge& presence_user_to_device_states_gauge();
[[nodiscard]] pcp::metrics::LaterGauge& presence_user_syncing_gauge();
[[nodiscard]] pcp::metrics::LaterGauge&
presence_unpersisted_users_changes_gauge();
[[nodiscard]] pcp::metrics::LaterGauge& presence_wheel_timer_size_gauge();
[[nodiscard]] pcp::metrics::LaterGauge& presence_federation_queue_size_gauge();

// ============================================================================
// Ключ пары (user_id, device_id) для таблиц устройств и синхронизаций
// ============================================================================

struct UserDeviceKey {
  std::string user_id;
  std::optional<std::string> device_id;

  [[nodiscard]] bool operator==(const UserDeviceKey&) const = default;
  [[nodiscard]] auto operator<=>(const UserDeviceKey&) const = default;
};

struct UserDeviceKeyHash {
  [[nodiscard]] std::size_t operator()(
      const UserDeviceKey& key) const noexcept {
    std::size_t h1 = std::hash<std::string>{}(key.user_id);
    std::size_t h2 = key.device_id.has_value()
                         ? std::hash<std::string>{}(*key.device_id)
                         : 0x9e3779b97f4a7c15ULL;
    return h1 ^ (h2 + 0x9e3779b97f4a7c15ULL + (h1 << 6U) + (h1 >> 2U));
  }
};

// ============================================================================
// PresenceRouter (перевод synapse/events/presence_router.py)
// ============================================================================

// Маршрутизатор обновлений присутствия.
// По умолчанию рассылает обновления присутствия всем пользователям, разделяющим
// общую комнату (кроме rooms_to_exclude_from_presence), а также поддерживает
// переопределение через модульные колбэки get_users_for_states и
// get_interested_users (обязательно регистрируемые парой, как в Synapse).
class PresenceRouter final : public pcp::streams::PresenceRouterInterface {
 public:
  // Сентинел для обозначения заинтересованности во всех пользователях сервера.
  static constexpr std::string_view ALL_USERS = "ALL";

  using GetUsersForStatesCallback = std::function<std::unordered_map<
      std::string,
      std::vector<pcp::api::UserPresenceState>>(
      const std::vector<pcp::api::UserPresenceState>& states)>;

  using GetInterestedUsersCallback =
      std::function<pcp::streams::PresenceRouterResult(
          const std::string& user_id)>;

  PresenceRouter(std::shared_ptr<pcp::storage::main::DataStore> store,
                 const pcp::config::HomeServerConfig& config,
                 std::string server_name = "");

  ~PresenceRouter() override = default;

  // Регистрирует модульные колбэки маршрутизации присутствия.
  // В точности как в synapse/events/presence_router.py, если задан один из
  // колбэков, обязан быть задан и второй, иначе выбрасывается std::invalid_argument.
  void register_presence_router_callbacks(
      GetUsersForStatesCallback get_users_for_states_cb,
      GetInterestedUsersCallback get_interested_users_cb);

  // Определяет, какие пользователи (помимо участников общих комнат) должны
  // получить обновления присутствия из states.
  // Всегда гарантирует, что локальные пользователи получают собственные обновления.
  [[nodiscard]] std::unordered_map<std::string,
                                   std::vector<pcp::api::UserPresenceState>>
  get_users_for_states(
      const std::vector<pcp::api::UserPresenceState>& states) override;

  // Возвращает множество пользователей, за присутствием которых следит user_id
  // (либо all_users = true для режима ALL_USERS).
  [[nodiscard]] pcp::streams::PresenceRouterResult get_interested_users(
      const std::string& user_id) override;

  // Возвращает true, если зарегистрированы пользовательские модульные колбэки.
  [[nodiscard]] bool has_custom_callbacks() const noexcept;

 private:
  [[nodiscard]] bool is_mine_id(std::string_view user_id) const noexcept;

  std::string server_name_;

  mutable std::mutex callbacks_mutex_;
  GetUsersForStatesCallback get_users_for_states_cb_;
  GetInterestedUsersCallback get_interested_users_cb_;
};

// ============================================================================
// PresenceIdleTimer — обёртка над WheelTimer для переходов состояний присутствия
// ============================================================================

// Управляет планированием таймеров простоя, перехода в offline и федеративных
// пингов/таймаутов поверх pcp::util::WheelTimer<std::string>.
class PresenceIdleTimer {
 public:
  struct Config {
    std::int64_t last_active_granularity_ms = LAST_ACTIVE_GRANULARITY;
    std::int64_t sync_online_timeout_ms = SYNC_ONLINE_TIMEOUT;
    std::int64_t idle_timeout_ms = IDLE_TIMER;
    std::int64_t busy_online_timeout_ms = BUSY_ONLINE_TIMEOUT;
    std::int64_t federation_timeout_ms = FEDERATION_TIMEOUT;
    std::int64_t federation_ping_interval_ms = FEDERATION_PING_INTERVAL;
    std::int64_t bucket_size_ms = pcp::util::WheelTimer<std::string>::DEFAULT_BUCKET_SIZE_MS;
  };

  PresenceIdleTimer();
  explicit PresenceIdleTimer(Config cfg);

  // Планирует следующую проверку состояния пользователя user_id в WheelTimer
  // в зависимости от того, локальный ли пользователь и какое у него состояние.
  void schedule_for_state(const pcp::api::UserPresenceState& state,
                          bool is_mine,
                          std::int64_t now_ms);

  // Планирует проверку конкретного пользователя в указанный момент then_ms.
  void insert(std::int64_t now_ms, const std::string& user_id, std::int64_t then_ms);

  // Извлекает всех пользователей, чьи таймеры истекли к моменту now_ms.
  [[nodiscard]] std::vector<std::string> fetch(std::int64_t now_ms);

  [[nodiscard]] std::size_t size() const noexcept;
  [[nodiscard]] bool empty() const noexcept;
  void clear() noexcept;

  [[nodiscard]] const Config& config() const noexcept { return config_; }
  [[nodiscard]] pcp::util::WheelTimer<std::string>& raw_timer() noexcept {
    return timer_;
  }
  [[nodiscard]] const pcp::util::WheelTimer<std::string>& raw_timer()
      const noexcept {
    return timer_;
  }

 private:
  Config config_;
  pcp::util::WheelTimer<std::string> timer_;
};

// ============================================================================
// Чистые функции конечного автомата присутствия (synapse/handlers/presence.py)
// ============================================================================

// Проверяет, следует ли разослать уведомление об изменении присутствия
// от prev_state к new_state с учётом last_active_granularity.
[[nodiscard]] bool should_notify(
    const pcp::api::UserPresenceState& old_state,
    const pcp::api::UserPresenceState& new_state,
    std::int64_t last_active_granularity = LAST_ACTIVE_GRANULARITY) noexcept;

// Применяет правила истечения таймаутов для одного пользователя.
// Возвращает обновлённое состояние либо std::nullopt, если состояние не изменилось.
[[nodiscard]] std::optional<pcp::api::UserPresenceState> handle_timeout(
    const pcp::api::UserPresenceState& state,
    bool is_mine,
    const std::unordered_set<std::string>& syncing_user_ids,
    std::int64_t now,
    std::int64_t sync_online_timeout = SYNC_ONLINE_TIMEOUT,
    std::int64_t idle_timeout = IDLE_TIMER);

// Применяет правила истечения таймаутов для пакета состояний пользователей.
[[nodiscard]] std::vector<pcp::api::UserPresenceState> handle_timeouts(
    const std::vector<pcp::api::UserPresenceState>& user_states,
    const std::function<bool(std::string_view)>& is_mine_fn,
    const std::unordered_set<std::string>& syncing_user_ids,
    std::int64_t now,
    std::int64_t sync_online_timeout = SYNC_ONLINE_TIMEOUT,
    std::int64_t idle_timeout = IDLE_TIMER);

// Вычисляет итоговое состояние пользователя после обновления, планирует
// необходимые переходы в wheel_timer и возвращает пару (new_state, persist_and_notify).
[[nodiscard]] std::pair<pcp::api::UserPresenceState, bool> handle_update(
    const pcp::api::UserPresenceState& prev_state,
    const pcp::api::UserPresenceState& new_state,
    bool is_mine,
    pcp::util::WheelTimer<std::string>& wheel_timer,
    std::int64_t now,
    std::int64_t sync_online_timeout = SYNC_ONLINE_TIMEOUT,
    std::int64_t idle_timeout = IDLE_TIMER,
    std::int64_t last_active_granularity = LAST_ACTIVE_GRANULARITY);

// Перегрузка handle_update, принимающая PresenceIdleTimer.
[[nodiscard]] std::pair<pcp::api::UserPresenceState, bool> handle_update(
    const pcp::api::UserPresenceState& prev_state,
    const pcp::api::UserPresenceState& new_state,
    bool is_mine,
    PresenceIdleTimer& idle_timer,
    std::int64_t now);

// Агрегирует состояния всех устройств пользователя в единое UserPresenceState
// согласно приоритетам состояний (BUSY > ONLINE > UNAVAILABLE > OFFLINE),
// правилам активности currently_active и сохранению status_msg.
[[nodiscard]] pcp::api::UserPresenceState combine_device_states(
    const std::string& user_id,
    const std::unordered_map<std::optional<std::string>,
                             pcp::api::UserDevicePresenceState>& device_states,
    const pcp::api::UserPresenceState& prev_user_state,
    std::int64_t now,
    std::int64_t sync_online_timeout = SYNC_ONLINE_TIMEOUT,
    std::int64_t idle_timeout = IDLE_TIMER);

// Заинтересованные локальные комнаты и пользователи для уведомления Notifier.
struct InterestedParties {
  std::set<std::string> room_ids;
  std::set<std::string> users;
};

// Вычисляет комнаты и пользователей, которых нужно уведомить об обновлениях states.
[[nodiscard]] InterestedParties get_interested_parties(
    pcp::storage::main::DataStore& store,
    pcp::streams::PresenceRouterInterface* presence_router,
    const std::vector<pcp::api::UserPresenceState>& states,
    std::string_view server_name,
    const std::set<std::string>& rooms_to_exclude_from_presence = {});

// Вычисляет удалённые серверы (хосты), которым нужно отправить обновления states.
[[nodiscard]] std::set<std::string> get_interested_remotes(
    pcp::storage::main::DataStore& store,
    pcp::storage::controllers::StateStorageController* state_controller,
    const std::vector<pcp::api::UserPresenceState>& states,
    std::string_view server_name,
    const std::set<std::string>& rooms_to_exclude_from_presence = {});

// Форматирование UserPresenceState в JSON-словарь Matrix Client-Server API
// (реэкспорт pcp::api::format_user_presence_state).
using pcp::api::format_user_presence_state;

// ============================================================================
// PresenceFederationQueue (перевод PresenceFederationQueue из presence.py)
// ============================================================================

// Очередь передачи исходящих обновлений присутствия между presence writer и
// воркерами отправки федерации (federation sender) через поток репликации
// `presence_federation`.
class PresenceFederationQueue {
 public:
  struct QueueItem {
    std::int64_t stream_id = 0;
    std::int64_t timestamp_ms = 0;
    std::string destination;
    std::string user_id;
  };

  struct ReplicationRowsResult {
    std::vector<std::pair<std::int64_t, pcp::replication::tcp::PresenceFederationStreamRow>>
        rows;
    std::int64_t current_token = 0;
    bool limited = false;
  };

  PresenceFederationQueue(
      const pcp::config::HomeServerConfig& config,
      pcp::util::Clock& clock,
      std::shared_ptr<pcp::storage::main::DataStore> store,
      std::shared_ptr<pcp::Notifier> notifier,
      std::shared_ptr<pcp::federation::AbstractFederationSender>
          federation_sender = nullptr,
      std::string homeserver_instance_id = "",
      bool start_background_tasks = true);

  ~PresenceFederationQueue();

  PresenceFederationQueue(const PresenceFederationQueue&) = delete;
  PresenceFederationQueue& operator=(const PresenceFederationQueue&) = delete;

  // Отправляет обновления присутствия указанным удалённым серверам:
  // напрямую через FederationSender (если текущий инстанс шлёт федерацию)
  // либо складывает в очередь репликации для federation sender воркеров.
  void send_presence_to_destinations(
      const std::vector<pcp::api::UserPresenceState>& states,
      const std::vector<std::string>& destinations);

  // Возвращает текущий потоковый токен очереди presence_federation.
  [[nodiscard]] std::int64_t get_current_token() const noexcept;

  // Возвращает строки репликации в диапазоне (from_token, to_token].
  [[nodiscard]] ReplicationRowsResult get_replication_rows(
      std::int64_t from_token,
      std::int64_t to_token,
      std::size_t target_row_count) const;

  // Обрабатывает строки потока presence_federation на инстансе отправки федерации,
  // подгружая актуальные состояния пользователей и передавая их FederationSender.
  void process_replication_rows(
      const std::vector<pcp::replication::tcp::PresenceFederationStreamRow>&
          rows);

  // Удаляет из очереди записи старше PRESENCE_FEDERATION_QUEUE_KEEP_MS.
  void clear_queue();

  [[nodiscard]] std::size_t queue_size() const noexcept;

  // Останавливает фоновый таймер очистки очереди.
  void shutdown();

 private:
  pcp::util::Clock& clock_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::Notifier> notifier_;
  std::shared_ptr<pcp::federation::AbstractFederationSender> federation_sender_;
  std::string server_name_;
  std::string homeserver_instance_id_;
  bool send_federation_ = true;

  std::shared_ptr<std::atomic<bool>> alive_;
  std::shared_ptr<pcp::util::LoopingCall> clear_loop_;

  mutable std::mutex mutex_;
  std::int64_t next_id_ = 1;
  std::deque<QueueItem> queue_;
};

// ============================================================================
// Инъекция зависимостей для обработчиков присутствия (без циклов заголовков)
// ============================================================================

struct PresenceHandlerDependencies {
  const pcp::config::HomeServerConfig* config = nullptr;
  pcp::util::Clock* clock = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers;
  std::shared_ptr<pcp::Notifier> notifier;
  std::shared_ptr<pcp::federation::AbstractFederationSender> federation_sender;
  std::shared_ptr<pcp::federation::FederationHandlerRegistry>
      federation_registry;
  std::shared_ptr<pcp::replication::tcp::ReplicationCommandHandler>
      replication_command_handler;
  std::shared_ptr<PresenceRouter> presence_router;
  std::optional<pcp::replication::http::ReplicationRuntime> replication_runtime;
  std::string instance_name;
  std::string homeserver_instance_id;
  bool start_background_tasks = true;
};

// ============================================================================
// BasePresenceHandler (перевод BasePresenceHandler из presence.py)
// ============================================================================

class BasePresenceHandler
    : public pcp::replication::http::PresenceHandlerInterface {
 public:
  // RAII-охранник активного /sync (аналог asynccontextmanager user_syncing).
  class SyncGuard {
   public:
    SyncGuard() noexcept = default;
    explicit SyncGuard(std::function<void()> on_exit) noexcept
        : on_exit_(std::move(on_exit)) {}
    ~SyncGuard() noexcept;

    SyncGuard(const SyncGuard&) = delete;
    SyncGuard& operator=(const SyncGuard&) = delete;
    SyncGuard(SyncGuard&& other) noexcept
        : on_exit_(std::exchange(other.on_exit_, nullptr)) {}
    SyncGuard& operator=(SyncGuard&& other) noexcept;

    // Досрочно завершает отслеживание синхронизации (идемпотентно).
    void release() noexcept;

    [[nodiscard]] bool active() const noexcept {
      return static_cast<bool>(on_exit_);
    }

   private:
    std::function<void()> on_exit_;
  };

  explicit BasePresenceHandler(PresenceHandlerDependencies deps);
  ~BasePresenceHandler() override;

  BasePresenceHandler(const BasePresenceHandler&) = delete;
  BasePresenceHandler& operator=(const BasePresenceHandler&) = delete;

  // Возвращает отформатированное состояние присутствия target_user.
  // Если as_event == true, возвращает полный Matrix-ивент {"type": "m.presence", "content": ...}.
  [[nodiscard]] pcp::Json get_state(const pcp::types::UserID& target_user,
                                    bool state = false,
                                    bool as_event = false);

  // Возвращает состояния присутствия для списка пользователей (ключ — user_id).
  [[nodiscard]] std::map<std::string, pcp::Json> get_states(
      const std::vector<std::string>& target_users,
      bool state = false,
      bool as_event = false);

  // Возвращает актуальные UserPresenceState для списка user_ids (из памяти или БД).
  [[nodiscard]] virtual std::map<std::string, pcp::api::UserPresenceState>
  current_state_for_users(const std::vector<std::string>& user_ids);

  // Возвращает актуальное UserPresenceState для одного пользователя.
  [[nodiscard]] virtual pcp::api::UserPresenceState current_state_for_user(
      const std::string& user_id);

  // Отмечает пользователя как выполняющего активный /sync до разрушения SyncGuard.
  [[nodiscard]] virtual SyncGuard user_syncing(
      const std::string& user_id,
      const std::optional<std::string>& device_id,
      bool affect_presence = true);

  // Возвращает список (user_id, device_id, last_sync_ms) локально синхронизирующихся
  // пользователей для отправки при переподключении репликации.
  [[nodiscard]] virtual std::vector<
      std::tuple<std::string, std::optional<std::string>, std::int64_t>>
  get_currently_syncing_users_for_replication() const;

  // Устанавливает состояние присутствия пользователя (PresenceHandlerInterface).
  void set_state(const pcp::types::UserID& target_user,
                 const std::optional<std::string>& device_id,
                 const pcp::Json& state,
                 bool force_notify = false,
                 bool is_sync = false) override = 0;

  // Обновляет время последней активности пользователя (PresenceHandlerInterface).
  void bump_presence_active_time(
      const pcp::types::UserID& user,
      const std::optional<std::string>& device_id = std::nullopt) override = 0;

  // Обработка репликации синхронизаций с других воркеров.
  virtual void update_external_syncs_row(
      const std::string& process_id,
      const std::string& user_id,
      const std::optional<std::string>& device_id,
      bool is_syncing,
      std::int64_t sync_time_msec);

  virtual void update_external_syncs_clear(const std::string& process_id);

  // Обработка строк потоков репликации presence / presence_federation.
  virtual void process_replication_rows(
      std::string_view stream_name,
      std::string_view instance_name,
      std::int64_t token,
      const std::vector<pcp::storage::ReplicationRow>& rows);

  // Прямая обработка типизированных строк PresenceStream / PresenceFederationStream.
  virtual void process_presence_replication_rows(
      const std::vector<pcp::replication::tcp::PresenceStreamRow>& rows,
      std::int64_t token);
  virtual void process_presence_federation_replication_rows(
      const std::vector<pcp::replication::tcp::PresenceFederationStreamRow>&
          rows);

  // Возвращает очередь отправки присутствия по федерации.
  [[nodiscard]] PresenceFederationQueue& get_federation_queue() noexcept {
    return *federation_queue_;
  }
  [[nodiscard]] const PresenceFederationQueue& get_federation_queue()
      const noexcept {
    return *federation_queue_;
  }

  // При необходимости отправляет обновления присутствия заинтересованным удалённым серверам.
  void maybe_send_presence_to_interested_destinations(
      const std::vector<pcp::api::UserPresenceState>& states);

  // Планирует отправку полного снимка присутствия при следующем /sync указанным пользователям.
  void send_full_presence_to_users(const std::vector<std::string>& user_ids);

  // Проверяет, имеет ли observer_user право видеть присутствие observed_user.
  [[nodiscard]] virtual bool is_visible(const pcp::types::UserID& observed_user,
                                        const pcp::types::UserID& observer_user);

  // Доступ к маршрутизатору присутствия и служебным параметрам.
  [[nodiscard]] const std::shared_ptr<PresenceRouter>& presence_router()
      const noexcept {
    return presence_router_;
  }
  [[nodiscard]] bool is_presence_enabled() const noexcept {
    return presence_enabled_;
  }
  [[nodiscard]] bool is_track_presence_enabled() const noexcept {
    return track_presence_;
  }
  [[nodiscard]] const std::string& server_name() const noexcept {
    return server_name_;
  }
  [[nodiscard]] const std::string& instance_name() const noexcept {
    return instance_name_;
  }

  // Явное завершение фоновых циклов и отписка метрик.
  virtual void shutdown();

 protected:
  [[nodiscard]] bool is_mine(const pcp::types::UserID& user) const noexcept;
  [[nodiscard]] bool is_mine_id(std::string_view user_id) const noexcept;

  // Извлекает валидированное состояние и опциональный status_msg из JSON-словаря.
  // Бросает SynapseError(400) при некорректных значениях.
  struct ParsedPresenceInput {
    std::string presence;
    std::optional<std::optional<std::string>> status_msg;
  };
  [[nodiscard]] ParsedPresenceInput parse_and_validate_state(
      const pcp::Json& state) const;

  const pcp::config::HomeServerConfig& config_;
  pcp::util::Clock& clock_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  std::shared_ptr<pcp::Notifier> notifier_;
  std::shared_ptr<pcp::federation::AbstractFederationSender> federation_sender_;
  std::shared_ptr<pcp::federation::FederationHandlerRegistry>
      federation_registry_;
  std::shared_ptr<pcp::replication::tcp::ReplicationCommandHandler>
      replication_command_handler_;
  std::shared_ptr<PresenceRouter> presence_router_;
  pcp::replication::http::ReplicationRuntime replication_runtime_;

  std::string server_name_;
  std::string instance_name_;
  std::string homeserver_instance_id_;
  bool presence_enabled_ = true;
  bool track_presence_ = true;
  bool start_background_tasks_ = true;
  std::int64_t last_active_granularity_ = LAST_ACTIVE_GRANULARITY;
  std::int64_t sync_online_timeout_ = SYNC_ONLINE_TIMEOUT;
  std::int64_t idle_timeout_ = IDLE_TIMER;
  std::set<std::string> rooms_to_exclude_from_presence_;

  std::unique_ptr<PresenceFederationQueue> federation_queue_;

  // Локально синхронизирующиеся пары (user_id, device_id) -> число активных /sync.
  mutable std::mutex syncing_mutex_;
  std::unordered_map<UserDeviceKey, std::int64_t, UserDeviceKeyHash>
      user_to_num_syncs_;

  std::shared_ptr<std::atomic<bool>> alive_;
};

// ============================================================================
// WorkerPresenceHandler (перевод WorkerPresenceHandler из presence.py)
// ============================================================================

// Обработчик присутствия для воркеров, НЕ являющихся presence writer.
// Проксирует set_state / bump_presence_active_time по HTTP-репликации,
// ретранслирует события начала/окончания /sync с троттлингом и 3-секундной
// защитой от реконнектов, а также оповещает локальный Notifier при получении
// строк репликации потока presence.
class WorkerPresenceHandler : public BasePresenceHandler {
 public:
  explicit WorkerPresenceHandler(PresenceHandlerDependencies deps);
  ~WorkerPresenceHandler() override;

  [[nodiscard]] SyncGuard user_syncing(
      const std::string& user_id,
      const std::optional<std::string>& device_id,
      bool affect_presence = true) override;

  [[nodiscard]] std::vector<
      std::tuple<std::string, std::optional<std::string>, std::int64_t>>
  get_currently_syncing_users_for_replication() const override;

  void set_state(const pcp::types::UserID& target_user,
                 const std::optional<std::string>& device_id,
                 const pcp::Json& state,
                 bool force_notify = false,
                 bool is_sync = false) override;

  void bump_presence_active_time(
      const pcp::types::UserID& user,
      const std::optional<std::string>& device_id = std::nullopt) override;

  // Помечает устройство как вошедшее в /sync (с троттлингом отправки UserSyncCommand).
  void mark_as_coming_online(const std::string& user_id,
                             const std::optional<std::string>& device_id);

  // Планирует отправку UserSyncCommand(is_syncing=false) через 3 секунды,
  // если клиент не начал новый /sync.
  void mark_as_going_offline(const std::string& user_id,
                             const std::optional<std::string>& device_id);

  // Немедленно отправляет команду остановки синхронизации на presence writer.
  void send_stop_syncing(const std::string& user_id,
                         const std::optional<std::string>& device_id);

  // Очищает устаревшие записи _last_sent_presence.
  void sweep_last_sent_presence();

  // Уведомляет локальный Notifier о состояниях присутствия, полученных по репликации.
  void notify_from_replication(
      const std::vector<pcp::api::UserPresenceState>& states,
      std::int64_t stream_id);

  void process_presence_replication_rows(
      const std::vector<pcp::replication::tcp::PresenceStreamRow>& rows,
      std::int64_t token) override;

  void shutdown() override;

 private:
  void on_shutdown();

  std::string presence_writer_instance_;
  std::int64_t sync_presence_relay_interval_ = 0;

  pcp::replication::http::ReplicationPresenceSetState::ClientFn
      set_state_client_;
  pcp::replication::http::ReplicationBumpPresenceActiveTime::ClientFn
      bump_active_time_client_;

  mutable std::mutex worker_mutex_;
  // (user_id, device_id) -> timestamp последнего отправленного UserSyncCommand(true).
  std::unordered_map<UserDeviceKey, std::int64_t, UserDeviceKeyHash>
      last_sent_presence_;
  // (user_id, device_id) -> отложенный вызов send_stop_syncing (3 с).
  std::unordered_map<UserDeviceKey,
                     std::shared_ptr<pcp::util::DelayedCall>,
                     UserDeviceKeyHash>
      user_devices_going_offline_;

  std::shared_ptr<pcp::util::LoopingCall> sweep_loop_;
};

// ============================================================================
// PresenceHandler — главный обработчик-писатель присутствия (presence.py)
// ============================================================================

class PresenceHandler : public BasePresenceHandler {
 public:
  explicit PresenceHandler(PresenceHandlerDependencies deps);
  ~PresenceHandler() override;

  [[nodiscard]] std::map<std::string, pcp::api::UserPresenceState>
  current_state_for_users(const std::vector<std::string>& user_ids) override;

  [[nodiscard]] pcp::api::UserPresenceState current_state_for_user(
      const std::string& user_id) override;

  [[nodiscard]] SyncGuard user_syncing(
      const std::string& user_id,
      const std::optional<std::string>& device_id,
      bool affect_presence = true) override;

  void set_state(const pcp::types::UserID& target_user,
                 const std::optional<std::string>& device_id,
                 const pcp::Json& state,
                 bool force_notify = false,
                 bool is_sync = false) override;

  void bump_presence_active_time(
      const pcp::types::UserID& user,
      const std::optional<std::string>& device_id = std::nullopt) override;

  void update_external_syncs_row(const std::string& process_id,
                                 const std::string& user_id,
                                 const std::optional<std::string>& device_id,
                                 bool is_syncing,
                                 std::int64_t sync_time_msec) override;

  void update_external_syncs_clear(const std::string& process_id) override;

  // Обработка входящего EDU m.presence от удалённого сервера origin.
  void incoming_presence(const std::string& origin, const pcp::Json& content);

  // Сохраняет накопленные и указанные состояния в БД, уведомляет Notifier и федерацию.
  void persist_and_notify(
      const std::vector<pcp::api::UserPresenceState>& users);

  // Принудительно сохраняет все несохранённые изменения присутствия в БД.
  void persist_unpersisted_changes();

  // Выполняет шаг проверки истёкших таймеров WheelTimer и внешних синхронизаций.
  void handle_timeouts_tick();

  // Помечает устаревшее (не offline) присутствие после старта как offline пакетами по 500.
  void mark_stale_presence_as_offline();

  // Проверяет видимость присутствия с учётом локального кэша и роутера.
  [[nodiscard]] bool is_visible(const pcp::types::UserID& observed_user,
                                const pcp::types::UserID& observer_user) override;

  // Выборка обновлений потока присутствия для репликации.
  [[nodiscard]] pcp::storage::main::PresenceUpdatesBatch
  get_all_presence_updates(std::string_view instance_name,
                           std::int64_t last_id,
                           std::int64_t current_id,
                           std::int64_t limit);

  // Точка входа уведомления о новых событиях комнат (для обработки дельт m.room.member).
  void notify_new_event();

  // Доступ к таймеру простоя (для диагностики и тестов).
  [[nodiscard]] const PresenceIdleTimer& idle_timer() const noexcept {
    return idle_timer_;
  }

  void shutdown() override;

 private:
  void on_shutdown();

  // Обновляет состояния пакета пользователей через handle_update и инициирует persist_and_notify.
  void update_states(const std::vector<pcp::api::UserPresenceState>& new_states,
                     bool force_notify = false,
                     bool is_federation = false);

  // Вычисляет множество user_id, которые сейчас синхронизируются локально или на воркерах.
  [[nodiscard]] std::unordered_set<std::string> get_syncing_user_ids_locked()
      const;

  // Обновляет устройство пользователя и пересчитывает агрегированное состояние.
  [[nodiscard]] pcp::api::UserPresenceState update_device_state_locked(
      const std::string& user_id,
      const std::optional<std::string>& device_id,
      std::string new_device_state,
      std::optional<std::int64_t> last_active_ts,
      std::optional<std::int64_t> last_sync_ts,
      const std::optional<std::optional<std::string>>& status_msg,
      std::int64_t now_ms,
      bool is_sync);

  // Внутренняя обработка потока дельт текущего состояния комнат.
  void unsafe_process_state_deltas();
  void handle_state_delta(const pcp::storage::main::StateDelta& delta);

  // Мьютекс состояния присутствия (защищает кэши состояний, устройств, таймер и очереди).
  mutable std::mutex state_mutex_;

  // user_id -> актуальное агрегированное UserPresenceState.
  std::unordered_map<std::string, pcp::api::UserPresenceState>
      user_to_current_state_;

  // user_id -> (device_id -> UserDevicePresenceState).
  std::unordered_map<
      std::string,
      std::unordered_map<std::optional<std::string>,
                         pcp::api::UserDevicePresenceState>>
      user_to_device_states_;

  // Внешние синхронизации по process_id:
  // process_id -> ((user_id, device_id) -> last_sync_ms).
  std::unordered_map<
      std::string,
      std::unordered_map<UserDeviceKey, std::int64_t, UserDeviceKeyHash>>
      external_process_to_current_syncs_;

  // Таймер переходов online -> unavailable -> offline и федеративных пингов.
  PresenceIdleTimer idle_timer_;

  // Пользователи с изменениями, ещё не записанными в БД (сбрасываются раз в 60 с
  // либо при следующем срочном persist_and_notify).
  std::unordered_map<std::string, pcp::api::UserPresenceState>
      unpersisted_users_changes_;

  // Ожидающие срочной записи и рассылки изменения (коалесцируются на 1 с).
  std::unordered_map<std::string, pcp::api::UserPresenceState>
      pending_persist_and_notify_;
  bool persist_and_notify_scheduled_ = false;
  std::shared_ptr<pcp::util::DelayedCall> persist_and_notify_call_;

  // Стартовый список не-offline пользователей для очистки устаревшего присутствия.
  std::vector<pcp::api::UserPresenceState> startup_presence_states_;

  // Линеаризаторы обновления внешних синхронизаций и записи в БД.
  pcp::util::Linearizer external_sync_linearizer_;
  pcp::util::Linearizer persist_linearizer_;

  // Обработка дельт состояния комнат для рассылки присутствия при входе в комнату.
  mutable std::mutex delta_mutex_;
  std::int64_t last_state_delta_pos_ = 0;
  bool is_processing_deltas_ = false;
  bool delta_rerun_needed_ = false;

  // Фоновые циклы.
  std::shared_ptr<pcp::util::LoopingCall> timeout_loop_;
  std::shared_ptr<pcp::util::LoopingCall> unpersisted_flush_loop_;
};

// ============================================================================
// PresenceEventSource (реэкспорт из pcp::streams и фабрика подключения)
// ============================================================================

using pcp::streams::PresenceEventSource;

// Создаёт PresenceEventSource, связанный с BasePresenceHandler и PresenceRouter.
[[nodiscard]] std::shared_ptr<PresenceEventSource> make_presence_event_source(
    std::shared_ptr<pcp::storage::main::DataStore> store,
    const pcp::config::HomeServerConfig& config,
    std::shared_ptr<BasePresenceHandler> presence_handler);

}  // namespace pcp::handlers
