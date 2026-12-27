#pragma once

// Административные и вспомогательные обработчики PCP Server:
//   StateDeltasHandler & MatchChange предоставляются pcp/handlers/room_member.hpp
//   (перевод synapse/handlers/state_deltas.py).
// - AdminHandler & ExfiltrationWriter (synapse/handlers/admin.py)
// - ApplicationServicesHandler (synapse/handlers/appservice.py)
// - StatsHandler (synapse/handlers/stats.py)
// - ReportsHandler (synapse/handlers/reports.py)
// - ServerAnnouncementsHandler & make_synthetic_join_event
//     (synapse/handlers/server_announcements.py)
// - WorkerLocksHandler / WorkerLockHandler, WaitingLock, WaitingMultiLock
//     (synapse/handlers/worker_lock.py)
// - MatrixRtcLiveKitHandler / MatrixRtcHandler (synapse/handlers/matrixrtc_livekit.py)
//
// Полный перевод на C++23 соответствующих модулей Matrix Synapse v1.167.1.
// Заголовок намеренно не включает controllers.hpp, databases.hpp, main/state.hpp,
// main/stream.hpp и соседние заголовки handlers/, исключая циклические зависимости
// и конфликты единиц трансляции.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/ratelimiting.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/appservice/appservice.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/config/notices_announcements.hpp"
#include "pcp/events/event.hpp"
#include "pcp/federation/federation_server.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/notifier.hpp"
#include "pcp/storage/databases/main/appservice_ips_lock.hpp"
#include "pcp/storage/databases/main/directory.hpp"
#include "pcp/types/state.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/async_helpers.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"
#include "pcp/util/task_scheduler.hpp"
#include "pcp/visibility.hpp"

#include <atomic>
#include <condition_variable>
#include <cstdint>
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

namespace pcp::http {
class MatrixFederationHttpClient;
}  // namespace pcp::http

namespace pcp::storage::controllers {
class StorageControllers;
}  // namespace pcp::storage::controllers

namespace pcp::storage::main {
class DataStore;
struct StateDelta;
}  // namespace pcp::storage::main

namespace pcp::streams {
class EventSources;
}  // namespace pcp::streams

namespace pcp::handlers {

// ============================================================================
// 1. StateDeltasHandler & MatchChange
//    (synapse/handlers/state_deltas.py)
// ============================================================================
//
// Единственное определение StateDeltasHandler / MatchChange в пространстве
// pcp::handlers содержится в pcp/handlers/room_member.hpp (перевод
// synapse/handlers/state_deltas.py и RoomForgetterHandler). Повторное
// определение здесь нарушило бы ODR при совместном включении заголовков.
//
// В upstream Synapse вспомогательный метод называется `_get_key_change`;
// он доступен как protected member StateDeltasHandler::_get_key_change.
// ============================================================================


// ============================================================================
// 2. ExfiltrationWriter & AdminHandler (synapse/handlers/admin.py)
// ============================================================================

// Имя действия планировщика для фоновой массовой редакции событий пользователя.
inline constexpr std::string_view REDACT_ALL_EVENTS_ACTION_NAME =
    "redact_all_events";

// Абстрактный приёмник экспорта данных пользователя (перевод ExfiltrationWriter).
class ExfiltrationWriter {
 public:
  virtual ~ExfiltrationWriter() = default;

  // Записывает пакет видимых пользователю событий комнаты.
  virtual void write_events(
      const std::string& room_id,
      const std::vector<pcp::FilteredEvent>& events) = 0;

  // Записывает состояние комнаты перед событием-экстремумом (backward extremity).
  virtual void write_state(
      const std::string& room_id,
      const std::string& event_id,
      const pcp::types::StateMap<pcp::events::EventPtr>& state) = 0;

  // Записывает приглашение в комнату и сопутствующее invite_room_state.
  virtual void write_invite(const std::string& room_id,
                            const pcp::events::EventPtr& event,
                            const std::vector<pcp::Json>& state) = 0;

  // Записывает стук (knock) в комнату и сопутствующее knock_room_state.
  virtual void write_knock(const std::string& room_id,
                           const pcp::events::EventPtr& event,
                           const std::vector<pcp::Json>& state) = 0;

  // Записывает профиль пользователя.
  virtual void write_profile(const pcp::Json& profile) = 0;

  // Записывает список устройств пользователя.
  virtual void write_devices(const std::vector<pcp::Json>& devices) = 0;

  // Записывает список подключений / сессий пользователя.
  virtual void write_connections(const std::vector<pcp::Json>& connections) = 0;

  // Записывает глобальные ("global") или комнатные (room_id) данные аккаунта.
  virtual void write_account_data(
      const std::string& file_name,
      const std::map<std::string, pcp::Json>& account_data) = 0;

  // Записывает метаданные одного загруженного пользователем медиафайла.
  virtual void write_media_id(const std::string& media_id,
                              const pcp::Json& media_metadata) = 0;

  // Завершает экспорт и возвращает итоговый результат для вызывающего кода.
  [[nodiscard]] virtual pcp::Json finished() = 0;
};

// Результат одной страницы топологической пагинации событий комнаты.
struct AdminPaginateEventsResult {
  std::vector<pcp::events::EventPtr> events;
  pcp::types::RoomStreamToken next_token;
  bool limited = false;
};

// Обработчик административных операций: whois, детальные сведения о пользователе,
// полный экспорт данных пользователя (GDPR) и фоновая редакция событий.
class AdminHandler {
 public:
  // Хук чтения устройств пользователя (аналог DeviceHandler::get_devices_by_user).
  using GetDevicesByUserFn =
      std::function<std::vector<pcp::Json>(const std::string& user_id)>;

  // Хук создания и отправки не-членского события (аналог
  // EventCreationHandler::create_and_send_nonmember_event).
  using CreateAndSendNonMemberEventFn = std::function<
      std::pair<pcp::events::EventPtr, std::int64_t>(
          const pcp::types::Requester& requester,
          const pcp::Json& event_dict,
          bool ratelimit,
          const std::optional<std::vector<std::string>>& prev_event_ids,
          const std::optional<std::vector<std::string>>& prev_state_events)>;

  // Опциональный хук топологической пагинации комнаты (при отсутствии используется
  // встроенный SQL-запрос к events + events_worker->get_events_as_list).
  using PaginateRoomEventsFn = std::function<AdminPaginateEventsResult(
      const std::string& room_id,
      const pcp::types::RoomStreamToken& from_key,
      const std::optional<pcp::types::RoomStreamToken>& to_key,
      std::int64_t limit,
      pcp::api::Direction direction)>;

  // Опциональный предикат принадлежности идентификатора текущему серверу.
  using IsMineIdFn = std::function<bool(std::string_view id)>;

  struct Dependencies {
    const pcp::config::HomeServerConfig* config = nullptr;
    std::string server_name;
    std::shared_ptr<pcp::storage::main::DataStore> store;
    std::shared_ptr<pcp::storage::controllers::StorageControllers>
        storage_controllers;
    std::shared_ptr<pcp::util::Clock> clock;
    std::shared_ptr<pcp::util::TaskScheduler> task_scheduler;
    std::shared_ptr<pcp::VisibilityStorage> visibility_storage;

    GetDevicesByUserFn get_devices_by_user;
    CreateAndSendNonMemberEventFn create_and_send_nonmember_event;
    PaginateRoomEventsFn paginate_room_events;
    IsMineIdFn is_mine_id;
  };

  explicit AdminHandler(Dependencies deps);
  ~AdminHandler() = default;

  AdminHandler(const AdminHandler&) = delete;
  AdminHandler& operator=(const AdminHandler&) = delete;

  // Возвращает запланированную задачу редакции, если она существует и имеет
  // действие REDACT_ALL_EVENTS_ACTION_NAME.
  [[nodiscard]] std::optional<pcp::util::ScheduledTask> get_redact_task(
      const std::string& redact_id);

  // Возвращает сведения о клиентских подключениях пользователя (/_matrix/client/v3/admin/whois).
  [[nodiscard]] pcp::Json get_whois(const pcp::types::UserID& user);

  // Возвращает полную карточку пользователя для Admin API (или std::nullopt, если не найден).
  [[nodiscard]] std::optional<pcp::Json> get_user(
      const pcp::types::UserID& user);

  // Экспортирует все данные пользователя (комнаты, события, экстремумы состояния,
  // приглашения, стуки, профиль, устройства, подключения, account_data, медиа) в writer.
  [[nodiscard]] pcp::Json export_user_data(const std::string& user_id,
                                           ExfiltrationWriter& writer);

  // Планирует фоновую задачу редакции всех событий пользователя в указанных комнатах.
  // Возвращает идентификатор созданной задачи redact_id.
  [[nodiscard]] std::string start_redact_events(
      const std::string& user_id,
      const std::vector<std::string>& rooms,
      const pcp::Json& requester,
      bool use_admin,
      const std::optional<std::string>& reason,
      std::optional<std::int64_t> before_ts = std::nullopt,
      std::optional<std::int64_t> after_ts = std::nullopt,
      std::optional<std::int64_t> limit = std::nullopt);

  // Исполнитель фоновой задачи редакции событий пользователя (регистрируется в TaskScheduler).
  [[nodiscard]] pcp::util::TaskResult _redact_all_events(
      const pcp::util::ScheduledTask& task);

  // Позволяет подключить хуки после конструирования (для разрыва циклов DI).
  void set_get_devices_by_user(GetDevicesByUserFn fn) {
    get_devices_by_user_ = std::move(fn);
  }
  void set_create_and_send_nonmember_event(CreateAndSendNonMemberEventFn fn) {
    create_and_send_nonmember_event_ = std::move(fn);
  }

 private:
  [[nodiscard]] bool is_mine_id(std::string_view id) const;
  [[nodiscard]] const pcp::VisibilityStorage& visibility_storage() const;
  [[nodiscard]] AdminPaginateEventsResult paginate_room_events_forwards(
      const std::string& room_id,
      const pcp::types::RoomStreamToken& from_key,
      const pcp::types::RoomStreamToken& to_key,
      std::int64_t limit);
  [[nodiscard]] std::vector<pcp::Json> fetch_devices_for_export(
      const std::string& user_id);

  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::string server_name_;
  bool msc3866_enabled_ = false;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  std::shared_ptr<pcp::util::Clock> clock_;
  std::shared_ptr<pcp::util::TaskScheduler> task_scheduler_;
  mutable std::shared_ptr<pcp::VisibilityStorage> visibility_storage_;

  GetDevicesByUserFn get_devices_by_user_;
  CreateAndSendNonMemberEventFn create_and_send_nonmember_event_;
  PaginateRoomEventsFn paginate_room_events_;
  IsMineIdFn is_mine_id_;
};

// ============================================================================
// 3. ApplicationServicesHandler (synapse/handlers/appservice.py)
// ============================================================================

// Глобальный счётчик Prometheus событий, обработанных ApplicationServicesHandler
// (`synapse_handlers_appservice_events_processed`).
[[nodiscard]] pcp::metrics::Counter& appservice_events_processed_counter();

// Центральный обработчик взаимодействия homeserver с сервисами приложений (AS):
// доставка постоянных и эфемерных событий, MSC2409 to-device, MSC3202 device lists,
// запросы пользователей/алиасов/3PE и MSC3983/MSC3984 делегирование E2EE-ключей.
class ApplicationServicesHandler final
    : public pcp::ApplicationServiceNotifierInterface {
 public:
  // Хук чтения пачки новых событий из потока комнат
  // (аналог StreamWorkerStore::get_all_new_event_ids_stream).
  // Возвращает пару (upper_bound_stream_ordering, список (event_id, received_ts)).
  using NewEventIdsStreamFn = std::function<std::pair<
      std::int64_t,
      std::vector<std::pair<std::string, std::optional<std::int64_t>>>>(
      std::int64_t from_id,
      std::int64_t current_id,
      std::int64_t limit)>;

  // Хук чтения новых событий потока печати для AS (аналог TypingEventSource::get_new_events_as).
  using TypingNewEventsAsFn =
      std::function<std::pair<std::vector<pcp::Json>, std::int64_t>(
          std::int64_t from_key,
          std::int64_t limit,
          const pcp::config::ApplicationService& service)>;

  // Хук получения состояний присутствия пользователей (аналог PresenceHandler::current_state_for_users).
  using PresenceStatesLookupFn =
      std::function<std::map<std::string, pcp::api::UserPresenceState>(
          const std::vector<std::string>& user_ids)>;

  // Хук запуска фоновой задачи (позволяет запускать синхронно в тестах).
  using BackgroundTaskRunner = pcp::appservice::BackgroundTaskRunner;

  struct Dependencies {
    const pcp::config::HomeServerConfig* config = nullptr;
    std::string server_name;
    std::shared_ptr<pcp::storage::main::DataStore> store;
    std::shared_ptr<pcp::util::Clock> clock;
    std::shared_ptr<pcp::appservice::ApplicationServiceApi> as_api;
    std::shared_ptr<pcp::appservice::ApplicationServiceScheduler> scheduler;
    std::shared_ptr<pcp::streams::EventSources> event_sources;

    NewEventIdsStreamFn get_all_new_event_ids_stream;
    TypingNewEventsAsFn get_typing_events_as;
    PresenceStatesLookupFn current_presence_for_users;
    BackgroundTaskRunner bg_runner;
  };

  explicit ApplicationServicesHandler(Dependencies deps);
  ~ApplicationServicesHandler() override;

  ApplicationServicesHandler(const ApplicationServicesHandler&) = delete;
  ApplicationServicesHandler& operator=(const ApplicationServicesHandler&) =
      delete;

  // Корректно останавливает фоновые потоки и планировщик транзакций.
  void shutdown();

  // --- Реализация pcp::ApplicationServiceNotifierInterface ---

  // Уведомляет заинтересованные AS о новых постоянных событиях до max_room_stream_token.
  void notify_interested_services(
      const pcp::types::RoomStreamToken& max_room_stream_token) override;

  // Уведомляет заинтересованные AS об эфемерных / to-device / device-list событиях.
  void notify_interested_services_ephemeral(
      pcp::types::StreamKeyType stream_key,
      const pcp::types::StreamToken::FieldValue& new_token,
      const std::vector<std::string>& users) override;

  // Синхронные внутренние циклы обработки (открыты для тестов и прямого вызова).
  void _notify_interested_services(
      const pcp::types::RoomStreamToken& max_room_stream_token);

  void _notify_interested_services_ephemeral(
      pcp::types::StreamKeyType stream_key,
      const pcp::types::StreamToken::FieldValue& new_token,
      const std::vector<std::string>& users);

  // --- Запросы HS -> AS ---

  // Запрашивает создание/существование пользователя в подходящих AS.
  [[nodiscard]] bool query_user_exists(const std::string& user_id);

  // Запрашивает существование/создание псевдонима комнаты в подходящих AS.
  // Возвращает RoomAliasMapping при успехе или std::nullopt, если алиас не найден.
  [[nodiscard]] std::optional<pcp::storage::main::RoomAliasMapping>
  query_room_alias_exists(const pcp::types::RoomAlias& room_alias);

  // Запрашивает сущности сторонних сетей (3PE) у всех AS, поддерживающих протокол.
  [[nodiscard]] std::vector<pcp::Json> query_3pe(
      const std::string& kind,
      const std::string& protocol,
      const pcp::http::QueryParams& fields);

  // Возвращает объединённые метаданные протоколов 3PE от всех соответствующих AS.
  [[nodiscard]] pcp::Json get_3pe_protocols(
      const std::optional<std::string>& only_protocol = std::nullopt);

  // Делегирует claim одноразовых ключей E2EE сервисам приложений (MSC3983).
  // Возвращает пару (полученные ключи, невыполненный остаток запроса).
  [[nodiscard]] std::pair<pcp::appservice::ClaimedKeysMap,
                          std::vector<pcp::appservice::ClaimKeysQueryItem>>
  claim_e2e_one_time_keys(
      const std::vector<pcp::appservice::ClaimKeysQueryItem>& query);

  // Делегирует query_keys (устройства и кросс-подпись) сервисам приложений (MSC3984).
  [[nodiscard]] pcp::appservice::QueriedKeysMap query_keys(
      const std::map<std::string, std::optional<std::vector<std::string>>>&
          query);

  // Перегрузка без optional для удобства вызова с map<string, vector<string>>.
  [[nodiscard]] pcp::appservice::QueriedKeysMap query_keys(
      const std::map<std::string, std::vector<std::string>>& query);

  // --- Вспомогательные методы фильтрации (открыты для тестов) ---

  [[nodiscard]] std::vector<pcp::appservice::ApplicationService>
  _get_services_for_event(const pcp::events::EventPtr& event);

  [[nodiscard]] std::vector<pcp::appservice::ApplicationService>
  _get_services_to_notify() const;

  [[nodiscard]] std::vector<pcp::appservice::ApplicationService>
  _get_services_for_user(const std::string& user_id) const;

  [[nodiscard]] std::vector<pcp::appservice::ApplicationService>
  _get_services_for_3pn(const std::string& protocol) const;

  [[nodiscard]] bool _is_unknown_user(const std::string& user_id);

  [[nodiscard]] bool _check_user_exists(const std::string& user_id);

 private:
  [[nodiscard]] std::vector<pcp::Json> _handle_typing(
      const pcp::appservice::ApplicationService& service,
      std::int64_t new_token);
  [[nodiscard]] std::pair<std::vector<pcp::Json>,
                          pcp::types::MultiWriterStreamToken>
  _handle_receipts(const pcp::appservice::ApplicationService& service,
                   const pcp::types::MultiWriterStreamToken& new_token);
  [[nodiscard]] std::vector<pcp::Json> _handle_presence(
      const pcp::appservice::ApplicationService& service,
      const std::vector<std::string>& users,
      std::optional<std::int64_t> new_token);
  [[nodiscard]] std::vector<pcp::Json> _get_to_device_messages(
      const pcp::appservice::ApplicationService& service,
      std::int64_t new_token,
      const std::vector<std::string>& users);
  [[nodiscard]] pcp::types::DeviceListUpdates _get_device_list_summary(
      const pcp::appservice::ApplicationService& appservice,
      std::int64_t new_key);
  [[nodiscard]] bool _is_appservice_interested_in_device_lists_of_user(
      const pcp::appservice::ApplicationService& appservice,
      const std::string& user_id);

  [[nodiscard]] std::pair<
      std::int64_t,
      std::vector<std::pair<std::string, std::optional<std::int64_t>>>>
  fetch_new_event_ids_stream(std::int64_t from_id,
                             std::int64_t current_id,
                             std::int64_t limit);

  [[nodiscard]] bool is_mine_id(std::string_view id) const;

  // Загружает и кеширует объекты pcp::appservice::ApplicationService с LRU-кэшами.
  [[nodiscard]] std::vector<pcp::appservice::ApplicationService>
  all_runtime_services() const;

  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::string server_name_;
  bool should_notify_appservices_ = true;
  bool msc2409_enabled_ = false;
  bool msc3202_enabled_ = false;
  bool msc3983_enabled_ = false;
  bool msc3984_enabled_ = false;

  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::util::Clock> clock_;
  std::shared_ptr<pcp::appservice::ApplicationServiceApi> as_api_;
  std::shared_ptr<pcp::appservice::ApplicationServiceScheduler> scheduler_;
  std::shared_ptr<pcp::streams::EventSources> event_sources_;

  NewEventIdsStreamFn get_all_new_event_ids_stream_;
  TypingNewEventsAsFn get_typing_events_as_;
  PresenceStatesLookupFn current_presence_for_users_;
  BackgroundTaskRunner bg_runner_;

  // Состояние циклов доставки постоянных событий (аналог current_max / is_processing).
  std::mutex notify_mutex_;
  std::int64_t current_max_ = 0;
  bool is_processing_ = false;
  bool started_scheduler_ = false;

  // Линеаризатор обработки эфемерных потоков по ключу (service.id, stream_key).
  pcp::util::Linearizer ephemeral_events_linearizer_;

  // Кэш рантайм-экземпляров ApplicationService (для сохранения их LRU-кэшей).
  mutable std::mutex services_mutex_;
  mutable std::unordered_map<std::string, pcp::appservice::ApplicationService>
      runtime_services_;

  std::atomic<bool> shutting_down_{false};
};

// ============================================================================
// 4. StatsHandler (synapse/handlers/stats.py)
// ============================================================================

// Инкрементальный обработчик статистики комнат и пользователей по потоку дельт
// текущего состояния (`current_state_delta_stream`).
class StatsHandler {
 public:
  using BackgroundTaskRunner =
      std::function<void(const std::string& desc, std::function<void()> task)>;

  struct Dependencies {
    const pcp::config::HomeServerConfig* config = nullptr;
    std::string server_name;
    std::shared_ptr<pcp::storage::main::DataStore> store;
    std::shared_ptr<pcp::storage::controllers::StorageControllers>
        storage_controllers;
    std::shared_ptr<pcp::util::Clock> clock;
    std::shared_ptr<pcp::Notifier> notifier;
    BackgroundTaskRunner bg_runner;
    std::optional<bool> run_background_tasks;
    std::optional<bool> stats_enabled;
    bool schedule_initial_run = true;
  };

  using StatsDeltaMap =
      std::map<std::string, std::map<std::string, std::int64_t>>;

  explicit StatsHandler(Dependencies deps);
  ~StatsHandler();

  StatsHandler(const StatsHandler&) = delete;
  StatsHandler& operator=(const StatsHandler&) = delete;

  // Сигнализирует о появлении новых событий состояния (аналог notify_new_event).
  void notify_new_event();

  // Последовательно обрабатывает накопленные дельты состояния под блокировкой.
  void _unsafe_process();

  // Обрабатывает пакет дельт состояния и возвращает (room_deltas, user_deltas).
  [[nodiscard]] std::pair<StatsDeltaMap, StatsDeltaMap> _handle_deltas(
      const std::vector<pcp::storage::main::StateDelta>& deltas);

  [[nodiscard]] std::optional<std::int64_t> pos() const noexcept { return pos_; }
  [[nodiscard]] bool stats_enabled() const noexcept { return stats_enabled_; }

 private:
  [[nodiscard]] bool is_mine_id(std::string_view user_id) const;

  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::string server_name_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  std::shared_ptr<pcp::util::Clock> clock_;
  std::shared_ptr<pcp::Notifier> notifier_;
  BackgroundTaskRunner bg_runner_;

  bool stats_enabled_ = true;
  bool run_background_tasks_ = true;
  std::shared_ptr<std::atomic<bool>> alive_flag_;

  std::mutex process_mutex_;
  std::optional<std::int64_t> pos_;
  bool is_processing_ = false;
  bool pending_notification_ = false;
};

// ============================================================================
// 5. ReportsHandler (synapse/handlers/reports.py)
// ============================================================================

// Обработчик жалоб пользователей на других пользователей (MSC4260) и комнаты (MSC4151)
// с защитой через leaky-bucket ограничитель частоты `rc_reports`.
class ReportsHandler {
 public:
  struct Dependencies {
    const pcp::config::HomeServerConfig* config = nullptr;
    std::string server_name;
    std::shared_ptr<pcp::storage::main::DataStore> store;
    std::shared_ptr<pcp::util::Clock> clock;
    pcp::api::RatelimitStoreInterface* ratelimit_store = nullptr;
    pcp::api::RatelimitModuleCallbacks* ratelimit_callbacks = nullptr;
  };

  explicit ReportsHandler(Dependencies deps);
  ~ReportsHandler();

  ReportsHandler(const ReportsHandler&) = delete;
  ReportsHandler& operator=(const ReportsHandler&) = delete;

  // Регистрирует жалобу на локального пользователя (MSC4260).
  // Проверяет лимит частоты и ограничение длины reason (<= 1000 символов).
  // При жалобе на удалённого или несуществующего пользователя завершается без ошибки.
  void report_user(const pcp::types::Requester& requester,
                   const std::string& target_user_id,
                   const std::string& reason);

  // Регистрирует жалобу на комнату (MSC4151).
  // Проверяет лимит частоты; выбрасывает NotFoundError, если комната не существует.
  void report_room(const pcp::types::Requester& requester,
                   const std::string& room_id,
                   const std::string& reason);

  [[nodiscard]] pcp::api::Ratelimiter& ratelimiter() noexcept {
    return *ratelimiter_;
  }

 private:
  [[nodiscard]] bool is_mine_id(std::string_view user_id) const;

  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::string server_name_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::util::Clock> clock_;
  std::unique_ptr<pcp::api::RatelimitStoreInterface> owned_ratelimit_store_;
  std::unique_ptr<pcp::api::Ratelimiter> ratelimiter_;
};

// ============================================================================
// 6. ServerAnnouncementsHandler (synapse/handlers/server_announcements.py)
// ============================================================================

// Префикс синтетических событий членства m.room.member, подставляемых в /sync
// для пользователей, не являющихся отправителями комнаты объявлений.
inline constexpr std::string_view SYNTHETIC_JOIN_EVENT_ID_PREFIX =
    "$fake_announcement_join";

// Создаёт несохраняемое детерминированное событие входа в комнату объявлений
// в федеративном JSON-формате (перевод make_synthetic_join_event).
[[nodiscard]] pcp::Json make_synthetic_join_event(
    const std::string& room_id,
    const std::string& user_id,
    std::int64_t origin_server_ts);

// Обработчик экспериментальных комнат серверных объявлений:
// валидация конфигурации, рассылка объявлений от системной учётной записи и
// идемпотентная сверка комнат на основном процессе при старте.
class ServerAnnouncementsHandler {
 public:
  // Хук создания комнаты (аналог RoomCreationHandler::create_room).
  // Возвращает созданный room_id.
  using CreateRoomFn = std::function<std::string(
      const pcp::types::Requester& requester,
      const pcp::Json& config,
      bool ratelimit,
      const pcp::Json& creator_join_profile,
      bool ignore_forced_encryption)>;

  // Хук обновления членства (аналог RoomMemberHandler::update_membership).
  using UpdateMembershipFn = std::function<void(
      const pcp::types::Requester& requester,
      const pcp::types::UserID& target,
      const std::string& room_id,
      const std::string& action,
      bool ratelimit,
      const std::optional<pcp::Json>& content)>;

  // Хук создания и отправки не-членского события (аналог
  // EventCreationHandler::create_and_send_nonmember_event).
  using CreateAndSendNonMemberEventFn = std::function<
      std::pair<pcp::events::EventPtr, std::int64_t>(
          const pcp::types::Requester& requester,
          const pcp::Json& event_dict,
          bool ratelimit,
          const std::optional<std::string>& txn_id)>;

  struct Dependencies {
    const pcp::config::HomeServerConfig* config = nullptr;
    std::string server_name;
    std::shared_ptr<pcp::storage::main::DataStore> store;
    std::shared_ptr<pcp::storage::controllers::StorageControllers>
        storage_controllers;

    CreateRoomFn create_room;
    UpdateMembershipFn update_membership;
    CreateAndSendNonMemberEventFn create_and_send_nonmember_event;
  };

  explicit ServerAnnouncementsHandler(Dependencies deps);
  ~ServerAnnouncementsHandler() = default;

  ServerAnnouncementsHandler(const ServerAnnouncementsHandler&) = delete;
  ServerAnnouncementsHandler& operator=(const ServerAnnouncementsHandler&) =
      delete;

  // Проверяет, что системная учётная запись управления объявлениями не существует
  // как обычная учётная запись пользователя; иначе выбрасывает pcp::config::ConfigError.
  void validate_configuration();

  // Возвращает конфигурацию комнаты объявлений по config_id (или std::nullopt).
  [[nodiscard]] std::optional<pcp::config::ServerAnnouncementRoom>
  get_configured_room(const std::string& config_id) const;

  // Отправляет событие объявления в настроенную комнату от имени management MXID.
  // Возвращает пару (room_id, event_id).
  [[nodiscard]] std::pair<std::string, std::string> send_announcement(
      const pcp::types::Requester& admin_requester,
      const std::string& config_id,
      const std::string& event_type,
      const pcp::Json& content,
      const std::optional<std::string>& txn_id = std::nullopt);

  // Сверка всех настроенных комнат объявлений (выполняется только на главном процессе).
  void reconcile_rooms();

  // Формирует словарь m.room.power_levels для комнаты объявлений с учётом версии комнаты.
  [[nodiscard]] pcp::Json _power_levels(
      const pcp::config::ServerAnnouncementRoom& room,
      const pcp::api::RoomVersion& version) const;

  // Сверка одной комнаты объявлений с её конфигурацией.
  void _reconcile_room(const pcp::config::ServerAnnouncementRoom& room);

  // Обновляет событие состояния комнаты только при фактическом отличии content.
  void _update_state(const std::string& room_id,
                     const std::string& event_type,
                     const pcp::Json& content);

  void set_create_room(CreateRoomFn fn) { create_room_ = std::move(fn); }
  void set_update_membership(UpdateMembershipFn fn) {
    update_membership_ = std::move(fn);
  }
  void set_create_and_send_nonmember_event(CreateAndSendNonMemberEventFn fn) {
    create_and_send_nonmember_event_ = std::move(fn);
  }

 private:
  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::string server_name_;
  pcp::config::ServerAnnouncementsConfig announcements_config_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;

  std::string creator_;
  pcp::types::Requester requester_;

  CreateRoomFn create_room_;
  UpdateMembershipFn update_membership_;
  CreateAndSendNonMemberEventFn create_and_send_nonmember_event_;
};

// ============================================================================
// 7. WorkerLocksHandler / WorkerLockHandler (synapse/handlers/worker_lock.py)
// ============================================================================

// Имена распределённых read/write блокировок (synapse/handlers/worker_lock.py:55-59).
//
// ВАЖНО: эти константы уже определены в pcp::federation (federation_server.hpp) и в
// соседних заголовках обработчиков (pagination_events.hpp, federation.hpp) внутри
// namespace pcp::handlers. Повторное определение в этом заголовке нарушило бы ODR при
// совместном включении, поэтому здесь используются значения из pcp::federation.
using pcp::federation::INBOUND_EVENT_HANDLING_LOCK_NAME;
using pcp::federation::NEW_EVENT_DURING_PURGE_LOCK_NAME;

// Максимальный интервал ожидания между повторными попытками захвата блокировки (5 с).
inline constexpr pcp::util::Duration WORKER_LOCK_MAX_RETRY_INTERVAL =
    pcp::util::Duration::from_seconds(5);

// Порог длительности ожидания блокировки, после которого логируется предупреждение (10 мин).
inline constexpr pcp::util::Duration
    WORKER_LOCK_EXCESSIVE_WAITING_WARN_DURATION =
        pcp::util::Duration::from_minutes(10);

// Ожидатель уведомления о снятии одной распределённой блокировки (перевод _WaitingLock).
class WaitingLock {
 public:
  WaitingLock(std::shared_ptr<pcp::util::Clock> clock,
              std::string lock_name,
              std::string lock_key);
  ~WaitingLock() = default;

  WaitingLock(const WaitingLock&) = delete;
  WaitingLock& operator=(const WaitingLock&) = delete;

  // Захватывает блокировку, повторяя попытки с экспоненциальным backoff (0.1с..5с)
  // и немедленным пробуждением при вызове notify().
  [[nodiscard]] std::shared_ptr<pcp::storage::main::Lock> wait_for_lock(
      const std::function<std::shared_ptr<pcp::storage::main::Lock>()>&
          try_acquire);

  // Будит ожидающий поток при получении сигнала о снятии блокировки.
  void notify();

  // Возвращает true, если ожидание уже завершено (успешно или отменено).
  [[nodiscard]] bool is_done() const noexcept;

  [[nodiscard]] const std::string& lock_name() const noexcept {
    return lock_name_;
  }
  [[nodiscard]] const std::string& lock_key() const noexcept {
    return lock_key_;
  }

 private:
  void sleep_or_wait(double sleep_sec);

  std::shared_ptr<pcp::util::Clock> clock_;
  std::string lock_name_;
  std::string lock_key_;

  mutable std::mutex mutex_;
  std::condition_variable cv_;
  bool notified_ = false;
  bool done_ = false;
};

// Ожидатель уведомления о снятии набора распределённых блокировок (перевод _WaitingMultiLock).
class WaitingMultiLock {
 public:
  WaitingMultiLock(
      std::shared_ptr<pcp::util::Clock> clock,
      std::vector<std::pair<std::string, std::string>> lock_name_keys);
  ~WaitingMultiLock() = default;

  WaitingMultiLock(const WaitingMultiLock&) = delete;
  WaitingMultiLock& operator=(const WaitingMultiLock&) = delete;

  // Атомарно захватывает набор блокировок, ожидая освобождения при конфликтах.
  [[nodiscard]] pcp::storage::main::MultiLockGuard wait_for_locks(
      const std::function<
          std::optional<pcp::storage::main::MultiLockGuard>()>& try_acquire);

  // Будит ожидающий поток при освобождении любой из отслеживаемых блокировок.
  void notify();

  [[nodiscard]] bool is_done() const noexcept;

  [[nodiscard]] const std::vector<std::pair<std::string, std::string>>&
  lock_name_keys() const noexcept {
    return lock_name_keys_;
  }

 private:
  void sleep_or_wait(double sleep_sec);

  std::shared_ptr<pcp::util::Clock> clock_;
  std::vector<std::pair<std::string, std::string>> lock_name_keys_;

  mutable std::mutex mutex_;
  std::condition_variable cv_;
  bool notified_ = false;
  bool done_ = false;
};

// Обработчик распределённых эксклюзивных и read/write блокировок между воркерами
// с немедленным пробуждением ожидателей по репликации и периодической очисткой.
class WorkerLocksHandler final
    : public pcp::federation::WorkerLocksHandlerInterface {
 public:
  struct Dependencies {
    const pcp::config::HomeServerConfig* config = nullptr;
    std::string instance_name;
    std::shared_ptr<pcp::storage::main::DataStore> store;
    std::shared_ptr<pcp::Notifier> notifier;
    std::shared_ptr<pcp::util::Clock> clock;
    bool start_cleanup_loop = true;
  };

  explicit WorkerLocksHandler(Dependencies deps);
  ~WorkerLocksHandler() override;

  WorkerLocksHandler(const WorkerLocksHandler&) = delete;
  WorkerLocksHandler& operator=(const WorkerLocksHandler&) = delete;

  // Останавливает фоновую очистку и пробуждает ожидателей при завершении работы.
  void shutdown();

  // Захватывает эксклюзивную распределённую блокировку (worker_locks).
  // При освобождении ScopedLock автоматически отправляет notify_lock_released
  // и on_new_replication_data.
  [[nodiscard]] pcp::storage::main::ScopedLock acquire_lock(
      const std::string& lock_name,
      const std::string& lock_key);

  // Захватывает разделяемую (write=false) или эксклюзивную (write=true) блокировку
  // (worker_read_write_locks). Реализует WorkerLocksHandlerInterface.
  [[nodiscard]] pcp::storage::main::ScopedLock acquire_read_write_lock(
      const std::string& lock_name,
      const std::string& lock_key,
      bool write) override;

  // Атомарно захватывает несколько read/write блокировок (worker_read_write_locks).
  // При освобождении MultiLockGuard уведомляет о снятии каждой блокировки.
  [[nodiscard]] pcp::storage::main::MultiLockGuard
  acquire_multi_read_write_lock(
      const std::vector<std::pair<std::string, std::string>>& lock_name_keys,
      bool write);

  // Обрабатывает уведомление о снятии блокировки (локальное или по репликации)
  // и пробуждает все ожидающие WaitingLock / WaitingMultiLock для (lock_name, lock_key).
  void notify_lock_released(const std::string& instance_name,
                            const std::string& lock_name,
                            const std::string& lock_key);

  // Удаляет завершившиеся ожидания из внутренних таблиц (вызывается каждые 30 секунд).
  void _cleanup_locks();

 private:
  [[nodiscard]] pcp::storage::main::ScopedLock wrap_with_release_notification(
      std::shared_ptr<pcp::storage::main::Lock> raw_lock,
      std::string lock_name,
      std::string lock_key);

  // Обновляет / убирает ожидателей при завершении захвата блокировки с
  // последующей рассылкой notify_lock_released.
  void emit_lock_released(const std::string& lock_name,
                          const std::string& lock_key);

  std::string instance_name_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::Notifier> notifier_;
  std::shared_ptr<pcp::util::Clock> clock_;

  std::shared_ptr<std::atomic<bool>> alive_flag_;

  mutable std::mutex waiters_mutex_;
  std::map<std::pair<std::string, std::string>,
           std::vector<std::weak_ptr<WaitingLock>>>
      waiting_locks_;
  std::map<std::pair<std::string, std::string>,
           std::vector<std::weak_ptr<WaitingMultiLock>>>
      waiting_multi_locks_;

  std::shared_ptr<pcp::util::LoopingCall> cleanup_loop_;
};

// Псевдоним для совместимости с альтернативным именем класса `WorkerLockHandler`.
using WorkerLockHandler = WorkerLocksHandler;

// ============================================================================
// 8. MatrixRtcLiveKitHandler / MatrixRtcHandler
//    (synapse/handlers/matrixrtc_livekit.py)
// ============================================================================

// Относительный путь федеративного эндпоинта получения JWT LiveKit (MSC4195).
inline constexpr std::string_view GET_TOKEN_PATH = "/rtc/livekit/get_token";

// Нестабильный префикс федерации для MSC4195 (synapse/handlers/matrixrtc_livekit.py:43).
inline constexpr std::string_view FEDERATION_MSC4195_UNSTABLE_PREFIX =
    "/_matrix/federation/unstable/io.element.msc4195";

// Стабильный и нестабильный идентификаторы слота m.call для комнаты.
inline constexpr std::string_view M_CALL_ROOM_SLOT_ID = "m.call#room";
inline constexpr std::string_view M_CALL_ROOM_SLOT_ID_UNSTABLE = "m.call#ROOM";

// Возвращает стандартную ошибку SynapseError(400, M_INVALID_PARAM), когда локальный
// homeserver не настроен как LiveKit SFU (перевод no_local_sfu_error).
[[nodiscard]] pcp::api::SynapseError no_local_sfu_error();

// Обработчик федеративных запросов токенов LiveKit SFU для MatrixRTC (MSC4195).
class MatrixRtcLiveKitHandler {
 public:
  using IsMineServerNameFn = std::function<bool(std::string_view)>;

  struct Dependencies {
    const pcp::config::HomeServerConfig* config = nullptr;
    std::string server_name;
    std::shared_ptr<pcp::storage::main::DataStore> store;
    std::shared_ptr<pcp::http::MatrixFederationHttpClient> federation_client;
    IsMineServerNameFn is_mine_server_name;
  };

  explicit MatrixRtcLiveKitHandler(Dependencies deps);
  ~MatrixRtcLiveKitHandler() = default;

  MatrixRtcLiveKitHandler(const MatrixRtcLiveKitHandler&) = delete;
  MatrixRtcLiveKitHandler& operator=(const MatrixRtcLiveKitHandler&) = delete;

  // Запрашивает JWT-токен у удалённого homeserver (LiveKit SFU) после проверки
  // членства запрашивающего пользователя и целевого сервера в комнате.
  [[nodiscard]] std::string get_token(
      const pcp::types::Requester& requester,
      const std::optional<std::string>& server_name,
      const std::string& url,
      const std::string& room_id,
      const std::string& slot_id,
      const std::string& member_id);

 private:
  // Выполняет POST к стабильному эндпоинту с автоматическим откатом на
  // нестабильный MSC4195 (с маппингом m.call#room -> m.call#ROOM).
  [[nodiscard]] pcp::Json _request_token(const std::string& destination,
                                         const pcp::Json& content);

  [[nodiscard]] bool is_mine_server_name(std::string_view server_name) const;

  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::string server_name_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::http::MatrixFederationHttpClient> federation_client_;
  IsMineServerNameFn is_mine_server_name_;
};

// Псевдоним для совместимости с альтернативным именем класса `MatrixRtcHandler`.
using MatrixRtcHandler = MatrixRtcLiveKitHandler;

}  // namespace pcp::handlers
