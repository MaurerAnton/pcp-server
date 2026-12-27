#pragma once

// Обработчики авторизации событий, потока событий (/events), получения одиночного
// события, пагинации (/messages) с очисткой истории/комнат и отложенных событий
// (MSC4140) PCP Server.
//
// Полный перевод модулей Matrix Synapse v1.167.1 в C++23:
// - synapse/handlers/event_auth.py      (EventAuthHandler)
// - synapse/handlers/room_member.py     (get_users_which_can_issue_invite)
// - synapse/handlers/events.py          (EventStreamHandler, EventHandler)
// - synapse/handlers/pagination.py      (GetMessagesResult, PaginationHandler)
// - synapse/handlers/delayed_events.py  (DelayedEventsHandler)

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/filtering.hpp"
#include "pcp/api/presence.hpp"
#include "pcp/api/ratelimiting.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/event_auth.hpp"
#include "pcp/events/builder.hpp"
#include "pcp/events/event.hpp"
#include "pcp/events/utils.hpp"
#include "pcp/replication/http/endpoints.hpp"
#include "pcp/state/state_handler.hpp"
#include "pcp/storage/databases/main/msc_stores.hpp"
#include "pcp/streams/events.hpp"
#include "pcp/types/rest_types.hpp"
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
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

// Опережающие объявления для полного исключения циклических включений заголовков
// и изоляции main/state.hpp от main/stream.hpp.
namespace pcp {
class HomeServer;
class Notifier;
}  // namespace pcp

namespace pcp::api {
class BaseAuth;
}  // namespace pcp::api

namespace pcp::config {
class HomeServerConfig;
}  // namespace pcp::config

namespace pcp::module_api {
class SpamCheckerModuleApiCallbacks;
}  // namespace pcp::module_api

namespace pcp::server_notices {
class WorkerServerNoticesSender;
}  // namespace pcp::server_notices

namespace pcp::storage {
namespace controllers {
class StorageControllers;
}  // namespace controllers
namespace main {
class DataStore;
}  // namespace main
}  // namespace pcp::storage

namespace pcp::handlers {

// Опережающие объявления соседних обработчиков событий из message.hpp.
class MessageHandler;
class EventCreationHandler;

// ============================================================================
// Константы блокировок и фоновых задач пагинации/очистки (worker_lock.py, pagination.py)
// ============================================================================

// Сколько одиночных разрывов глубины допускается вернуть в ответе /messages до
// синхронного backfill (BACKFILL_BECAUSE_TOO_MANY_GAPS_THRESHOLD).
inline constexpr std::int64_t BACKFILL_BECAUSE_TOO_MANY_GAPS_THRESHOLD = 3;

// Блокировка между очисткой истории/комнаты и пагинацией (PURGE_PAGINATION_LOCK_NAME).
inline constexpr std::string_view PURGE_PAGINATION_LOCK_NAME =
    "purge_pagination_lock";

// Блокировка создания новых событий во время удаления комнаты (NEW_EVENT_DURING_PURGE_LOCK_NAME).
inline constexpr std::string_view NEW_EVENT_DURING_PURGE_LOCK_NAME =
    "new_event_during_purge_lock";

// Имена действий планировщика задач для очистки истории и удаления комнат.
inline constexpr std::string_view PURGE_HISTORY_ACTION_NAME = "purge_history";
inline constexpr std::string_view PURGE_ROOM_ACTION_NAME = "purge_room";
inline constexpr std::string_view SHUTDOWN_AND_PURGE_ROOM_ACTION_NAME =
    "shutdown_and_purge_room";

// ============================================================================
// Вспомогательные функции (room_member.py, util/events.py)
// ============================================================================

// Генерирует фиктивный event_id вида "$" + random_string(43) (для shadow-banned пользователей).
[[nodiscard]] std::string generate_fake_event_id();

// Возвращает список MXID участников комнаты, способных выдавать приглашения
// на основе событий авторизации (перевод get_users_which_can_issue_invite из room_member.py).
[[nodiscard]] std::vector<std::string> get_users_which_can_issue_invite(
    const pcp::types::StateMap<pcp::events::EventPtr>& auth_events);

// ============================================================================
// Внутренние мосты к StorageControllers / ModuleApi / ServerNotices / EventCreationHandler
// (изолируют main/stream.hpp в pagination_events.cpp от main/state.hpp в message.cpp)
// ============================================================================

namespace detail {

// Результат проверки события спам-чекером для использования без включения module_api.hpp.
struct SpamStateEventCheckOutcome {
  bool is_spam = false;
  std::string errcode;
  pcp::Json additional_fields = pcp::Json::object();
};

[[nodiscard]] std::unordered_set<std::string>
controllers_get_current_hosts_in_room_or_partial_state_approximation(
    const std::shared_ptr<pcp::storage::controllers::StorageControllers>& controllers,
    const std::string& room_id);

[[nodiscard]] pcp::types::StateMap<std::string>
controllers_get_state_ids_for_event(
    const std::shared_ptr<pcp::storage::controllers::StorageControllers>& controllers,
    const std::string& event_id,
    const pcp::types::StateFilter& state_filter,
    bool await_full_state = true);

void controllers_purge_history(
    const std::shared_ptr<pcp::storage::controllers::StorageControllers>& controllers,
    const std::string& room_id,
    const std::string& token,
    bool delete_local_events);

void controllers_purge_room(
    const std::shared_ptr<pcp::storage::controllers::StorageControllers>& controllers,
    const std::string& room_id);

[[nodiscard]] std::shared_ptr<pcp::VisibilityStorage>
make_datastore_visibility_storage(
    const std::shared_ptr<pcp::storage::main::DataStore>& store,
    const std::shared_ptr<pcp::storage::controllers::StorageControllers>& controllers,
    pcp::util::Clock* clock);

[[nodiscard]] pcp::events::BundledAggregationsMap
compute_bundled_aggregations_from_store(
    const std::shared_ptr<pcp::storage::main::DataStore>& store,
    const std::vector<pcp::events::FilteredEvent>& filtered_events,
    const std::string& user_id);

void server_notices_on_user_syncing(
    const std::shared_ptr<pcp::server_notices::WorkerServerNoticesSender>& sender,
    const std::string& user_id);

[[nodiscard]] SpamStateEventCheckOutcome spam_checker_user_may_send_state_event(
    const std::shared_ptr<pcp::module_api::SpamCheckerModuleApiCallbacks>&
        spam_checker,
    const std::string& user_id,
    const std::string& room_id,
    const std::string& event_type,
    const std::string& state_key,
    const pcp::Json& content);

void event_creation_validate_builder_from_dict(
    EventCreationHandler& handler,
    const pcp::api::RoomVersion& room_version,
    const pcp::Json& key_values);

[[nodiscard]] std::pair<pcp::events::EventPtr, pcp::state::UnpersistedEventContext>
event_creation_create_event(
    EventCreationHandler& handler,
    const pcp::types::Requester& requester,
    const pcp::Json& event_dict);

[[nodiscard]] std::pair<pcp::events::EventPtr, std::int64_t>
event_creation_create_and_send_nonmember_event(
    EventCreationHandler& handler,
    const pcp::types::Requester& requester,
    const pcp::Json& event_dict,
    const std::optional<std::string>& txn_id,
    const std::optional<std::string>& delay_id);

}  // namespace detail

// ============================================================================
// 1. EventAuthHandler (перевод synapse/handlers/event_auth.py)
// ============================================================================

struct EventAuthHandlerDeps {
  const pcp::config::HomeServerConfig* config = nullptr;
  pcp::util::Clock* clock = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers;
  std::shared_ptr<pcp::state::StateHandler> state_handler;
  // Имя локального сервера (если пустое — берётся из config->server.server_name).
  std::string server_name;
  // Опциональный предикат проверки принадлежности MXID локальному серверу.
  std::function<bool(std::string_view)> is_mine_id;
  // Необязательный указатель на HomeServer (без циклической зависимости).
  pcp::HomeServer* hs = nullptr;
};

class EventAuthHandler final
    : public pcp::events::EventBuilderAuthHandlerInterface {
 public:
  explicit EventAuthHandler(EventAuthHandlerDeps deps);
  ~EventAuthHandler() override = default;

  EventAuthHandler(const EventAuthHandler&) = delete;
  EventAuthHandler& operator=(const EventAuthHandler&) = delete;

  // Проверяет, проходит ли событие правила авторизации относительно собственных
  // auth_events (с учётом пакетных batched_auth_events).
  void check_auth_rules_from_context(
      const pcp::events::EventBase& event,
      const pcp::EventIdMap* batched_auth_events = nullptr);

  // Вычисляет список event_id, используемых для авторизации EventBuilder.
  [[nodiscard]] std::vector<std::string> compute_auth_events(
      const pcp::events::EventBuilder& builder,
      const pcp::types::StateMap<std::string>& current_state_ids) override;

  // Вычисляет список event_id, используемых для авторизации EventBase.
  [[nodiscard]] std::vector<std::string> compute_auth_events(
      const pcp::events::EventBase& event,
      const pcp::types::StateMap<std::string>& current_state_ids,
      bool for_verification = false) const;

  // Проверяет, разрешено ли событие членства (например, out-of-band invite)
  // состоянием комнаты после prev_event_ids.
  [[nodiscard]] bool is_membership_allowed_by_state(
      const std::string& member_event_id,
      const std::string& room_id,
      const std::vector<std::string>& prev_event_ids) override;

  // Ищет локального участника комнаты с уровнем прав, достаточным для выдачи invite.
  // Выбрасывает SynapseError(400, ..., UNABLE_TO_GRANT_JOIN), если никто не найден.
  [[nodiscard]] std::string get_user_which_could_invite(
      const std::string& room_id,
      const pcp::types::StateMap<std::string>& current_state_ids);

  // Проверяет, присутствует ли сервер host в комнате room_id.
  [[nodiscard]] bool is_host_in_room(const std::string& room_id,
                                     const std::string& host);

  // Проверяет присутствие сервера host в комнате; иначе выбрасывает AuthError(403)
  // (с UNABLE_DUE_TO_PARTIAL_STATE для partial-state комнат при !allow_partial_state_rooms).
  void assert_host_in_room(const std::string& room_id,
                           const std::string& host,
                           bool allow_partial_state_rooms = false);

  // Проверяет возможность входа пользователя в комнату по правилам restricted / knock_restricted.
  void check_restricted_join_rules(
      const pcp::types::StateMap<std::string>& state_ids,
      const pcp::api::RoomVersion& room_version,
      const std::string& user_id,
      const std::optional<std::string>& prev_membership);

  // Возвращает true, если версия комнаты и событие m.room.join_rules задают restricted-доступ.
  [[nodiscard]] bool has_restricted_join_rules(
      const pcp::types::StateMap<std::string>& partial_state_ids,
      const pcp::api::RoomVersion& room_version);

  // Извлекает список room_id из content["allow"] и флаг наличия неизвестных правил allow.
  [[nodiscard]] std::pair<std::vector<std::string>, bool>
  get_rooms_that_allow_join(const pcp::types::StateMap<std::string>& state_ids);

  // Проверяет, состоит ли user_id хотя бы в одной из указанных комнат.
  [[nodiscard]] bool is_user_in_rooms(const std::vector<std::string>& room_ids,
                                      const std::string& user_id);
  [[nodiscard]] bool is_user_in_rooms(const std::set<std::string>& room_ids,
                                      const std::string& user_id);

 private:
  [[nodiscard]] bool is_mine_id(std::string_view user_id) const;

  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  std::shared_ptr<pcp::state::StateHandler> state_handler_;
  std::string server_name_;
  std::function<bool(std::string_view)> is_mine_id_fn_;
  pcp::HomeServer* hs_ = nullptr;
};

// ============================================================================
// 2. EventStreamHandler и EventHandler (перевод synapse/handlers/events.py)
// ============================================================================

// Хуки взаимодействия EventStreamHandler с подсистемой присутствия (PresenceHandler).
struct EventStreamPresenceHooks {
  // Начинает сессию синхронизации присутствия; возвращаемый RAII-указатель
  // завершает контекст присутствия при выходе из области видимости.
  std::function<std::shared_ptr<void>(const std::string& user_id,
                                      const std::optional<std::string>& device_id,
                                      bool affect_presence,
                                      std::string_view presence_state)>
      user_syncing;

  // Возвращает актуальные состояния присутствия для списка пользователей.
  std::function<std::vector<pcp::api::UserPresenceState>(
      const std::vector<std::string>& user_ids)>
      get_states;
};

struct EventStreamHandlerDeps {
  pcp::util::Clock* clock = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::Notifier> notifier;
  std::shared_ptr<pcp::state::StateHandler> state_handler;
  std::shared_ptr<pcp::server_notices::WorkerServerNoticesSender>
      server_notices_sender;
  std::shared_ptr<pcp::events::EventClientSerializer> event_serializer;
  EventStreamPresenceHooks presence_hooks;
  pcp::HomeServer* hs = nullptr;
};

class EventStreamHandler {
 public:
  explicit EventStreamHandler(EventStreamHandlerDeps deps);
  ~EventStreamHandler() = default;

  EventStreamHandler(const EventStreamHandler&) = delete;
  EventStreamHandler& operator=(const EventStreamHandler&) = delete;

  // Возвращает поток событий для пользователя (устаревший эндпоинт /events).
  [[nodiscard]] pcp::Json get_stream(
      const pcp::types::Requester& requester,
      const pcp::streams::PaginationConfig& pagin_config,
      std::int64_t timeout = 0,
      bool as_client_event = true,
      bool affect_presence = true,
      const std::optional<std::string>& room_id = std::nullopt);

  // Перегрузка для pcp::types::PaginationConfig.
  [[nodiscard]] pcp::Json get_stream(
      const pcp::types::Requester& requester,
      const pcp::types::PaginationConfig& pagin_config,
      std::int64_t timeout = 0,
      bool as_client_event = true,
      bool affect_presence = true,
      const std::optional<std::string>& room_id = std::nullopt);

 private:
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::Notifier> notifier_;
  std::shared_ptr<pcp::state::StateHandler> state_handler_;
  std::shared_ptr<pcp::server_notices::WorkerServerNoticesSender>
      server_notices_sender_;
  std::shared_ptr<pcp::events::EventClientSerializer> event_serializer_;
  EventStreamPresenceHooks presence_hooks_;
  pcp::HomeServer* hs_ = nullptr;
};

struct EventHandlerDeps {
  pcp::util::Clock* clock = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers;
  // Необязательный адаптер VisibilityStorage (если nullptr — создаётся из store/controllers).
  std::shared_ptr<pcp::VisibilityStorage> visibility_storage;
  pcp::HomeServer* hs = nullptr;
};

class EventHandler {
 public:
  explicit EventHandler(EventHandlerDeps deps);
  ~EventHandler() = default;

  EventHandler(const EventHandler&) = delete;
  EventHandler& operator=(const EventHandler&) = delete;

  // Загружает одно событие по event_id от имени локального пользователя user
  // с фильтрацией видимости и опциональным отображением исходного содержимого
  // отредактированного события (show_redacted).
  // Возвращает std::nullopt, если событие не найдено (или принадлежит другой комнате).
  // Выбрасывает AuthError(403), если пользователь не имеет прав видеть событие.
  [[nodiscard]] std::optional<pcp::events::FilteredEvent> get_event(
      const pcp::types::UserID& user,
      const std::optional<std::string>& room_id,
      const std::string& event_id,
      bool show_redacted = false);

 private:
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  std::shared_ptr<pcp::VisibilityStorage> visibility_storage_;
  pcp::HomeServer* hs_ = nullptr;
};

// ============================================================================
// 3. GetMessagesResult и PaginationHandler (перевод synapse/handlers/pagination.py)
// ============================================================================

// Полный результат выборки /messages для последующей сериализации ответа.
struct GetMessagesResult {
  // Список событий комнаты после применения фильтра и правил видимости.
  std::vector<pcp::events::FilteredEvent> messages_chunk;
  // Вложенные агрегации (threads, references, edits) по event_id.
  pcp::events::BundledAggregationsMap bundled_aggregations;
  // Список событий состояния (например, m.room.member при lazy_load_members), либо nullopt.
  std::optional<std::vector<pcp::events::EventPtr>> state;
  // Токен начала фрагмента.
  pcp::types::StreamToken start_token;
  // Токен конца фрагмента (nullopt, если достигнут край истории и событий больше нет).
  std::optional<pcp::types::StreamToken> end_token;
};

// Хуки взаимодействия PaginationHandler с внешними обработчиками.
struct PaginationHandlerHooks {
  // Федеративная подкачка пропущенной истории комнаты (FederationHandler::maybe_backfill).
  std::function<bool(const std::string& room_id,
                     std::int64_t current_depth,
                     std::int64_t limit)>
      maybe_backfill;

  // Административное закрытие комнаты (RoomShutdownHandler::shutdown_room).
  std::function<pcp::types::ShutdownRoomResponse(
      const std::string& room_id,
      const pcp::types::ShutdownRoomParams& params,
      const std::optional<pcp::types::ShutdownRoomResponse>& existing_result,
      std::function<void(const pcp::Json&)> update_result_fn)>
      shutdown_room;

  // Опциональное переопределение расчёта bundled aggregations (RelationsHandler).
  // Если не задано — используется полноценный расчёт через DataStore::relations.
  std::function<pcp::events::BundledAggregationsMap(
      const std::vector<pcp::events::FilteredEvent>& filtered_events,
      const std::string& user_id)>
      get_bundled_aggregations;

  // Опциональные хуки распределённых read/write блокировок (WorkerLocksHandler).
  // Если не заданы — используется DataStore::locks с ожиданием освобождения.
  std::function<std::shared_ptr<void>(const std::string& lock_name,
                                      const std::string& lock_key,
                                      bool write)>
      acquire_read_write_lock;

  std::function<std::shared_ptr<void>(
      const std::vector<std::pair<std::string, std::string>>& lock_names,
      bool write)>
      acquire_multi_read_write_lock;

  // Опциональный запуск фонового процесса (по умолчанию run_as_background_process_async).
  std::function<void(const std::string& desc, std::function<void()> task)>
      run_background_process;
};

struct PaginationHandlerDeps {
  const pcp::config::HomeServerConfig* config = nullptr;
  pcp::util::Clock* clock = nullptr;
  std::shared_ptr<pcp::api::BaseAuth> auth;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers;
  std::shared_ptr<pcp::events::EventClientSerializer> event_serializer;
  std::shared_ptr<pcp::streams::EventSources> event_sources;
  std::shared_ptr<pcp::util::TaskScheduler> task_scheduler;
  std::shared_ptr<pcp::VisibilityStorage> visibility_storage;
  std::string server_name;
  std::function<bool(std::string_view)> is_mine_id;
  PaginationHandlerHooks hooks;
  pcp::HomeServer* hs = nullptr;
};

class PaginationHandler {
 public:
  explicit PaginationHandler(PaginationHandlerDeps deps);
  ~PaginationHandler();

  PaginationHandler(const PaginationHandler&) = delete;
  PaginationHandler& operator=(const PaginationHandler&) = delete;

  // Останавливает периодические задания очистки по политике хранения (retention).
  void shutdown();

  // Очищает устаревшие события во всех комнатах с политикой retention в диапазоне
  // (min_ms, max_ms] (включая комнаты без политики при подходящем default_max_lifetime).
  void purge_history_for_rooms_in_range(std::optional<std::int64_t> min_ms,
                                        std::optional<std::int64_t> max_ms);

  // Планирует фоновую задачу очистки истории комнаты до указанного топологического токена.
  [[nodiscard]] std::string start_purge_history(
      const std::string& room_id,
      const std::string& token,
      bool delete_local_events = false);

  // Действие планировщика задач для purge_history.
  [[nodiscard]] pcp::util::TaskResult _purge_history(
      const pcp::util::ScheduledTask& task);

  // Выполняет очистку истории комнаты под write-блокировкой PURGE_PAGINATION_LOCK_NAME.
  // Возвращает std::nullopt при успехе или текст ошибки при сбое.
  [[nodiscard]] std::optional<std::string> purge_history(
      const std::string& room_id,
      const std::string& token,
      bool delete_local_events);

  // Возвращает состояние задачи очистки/удаления по её идентификатору.
  [[nodiscard]] std::optional<pcp::util::ScheduledTask> get_delete_task(
      const std::string& delete_id);

  // Возвращает задачи удаления (purge_room / shutdown_and_purge_room) для комнаты.
  [[nodiscard]] std::vector<pcp::util::ScheduledTask> get_delete_tasks_by_room(
      const std::string& room_id,
      bool only_active = false);

  // Действие планировщика задач для purge_room.
  [[nodiscard]] pcp::util::TaskResult _purge_room(
      const pcp::util::ScheduledTask& task);

  // Полностью удаляет комнату из БД под write-блокировками PURGE_PAGINATION_LOCK_NAME
  // и NEW_EVENT_DURING_PURGE_LOCK_NAME (если !force — проверяет отсутствие локальных участников).
  void purge_room(const std::string& room_id, bool force);

  // Возвращает страницу сообщений комнаты (/messages) с проверкой прав, ограничением
  // токена для покинувших комнату, анализом разрывов глубины, backfill, фильтрацией,
  // lazy-loading участников и вложенными агрегациями.
  [[nodiscard]] GetMessagesResult get_messages(
      const pcp::types::Requester& requester,
      const std::string& room_id,
      const pcp::streams::PaginationConfig& pagin_config,
      bool as_client_event = true,
      const pcp::api::Filter* event_filter = nullptr,
      bool use_admin_priviledge = false);

  // Перегрузка get_messages для pcp::types::PaginationConfig.
  [[nodiscard]] GetMessagesResult get_messages(
      const pcp::types::Requester& requester,
      const std::string& room_id,
      const pcp::types::PaginationConfig& pagin_config,
      bool as_client_event = true,
      const pcp::api::Filter* event_filter = nullptr,
      bool use_admin_priviledge = false);

  // Действие планировщика задач для shutdown_and_purge_room.
  [[nodiscard]] pcp::util::TaskResult _shutdown_and_purge_room(
      const pcp::util::ScheduledTask& task);

  // Планирует административное закрытие и (опционально) полную очистку комнаты.
  [[nodiscard]] std::string start_shutdown_and_purge_room(
      const std::string& room_id,
      const pcp::types::ShutdownRoomParams& shutdown_params);

  // Локальная блокировка пагинации/очистки.
  [[nodiscard]] pcp::util::ReadWriteLock& pagination_lock() noexcept {
    return pagination_lock_;
  }

 private:
  [[nodiscard]] bool is_mine_id(std::string_view user_id) const;
  void assert_user_is_admin(const pcp::types::Requester& requester) const;
  [[nodiscard]] std::shared_ptr<void> acquire_rw_lock(
      const std::string& lock_name,
      const std::string& lock_key,
      bool write);
  [[nodiscard]] std::shared_ptr<void> acquire_multi_rw_lock(
      const std::vector<std::pair<std::string, std::string>>& lock_names,
      bool write);
  void dispatch_background(const std::string& desc, std::function<void()> task);

  const pcp::config::HomeServerConfig* config_ = nullptr;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  std::shared_ptr<pcp::events::EventClientSerializer> event_serializer_;
  std::shared_ptr<pcp::streams::EventSources> event_sources_;
  std::shared_ptr<pcp::util::TaskScheduler> task_scheduler_;
  std::shared_ptr<pcp::VisibilityStorage> visibility_storage_;
  std::string server_name_;
  std::function<bool(std::string_view)> is_mine_id_fn_;
  PaginationHandlerHooks hooks_;
  pcp::HomeServer* hs_ = nullptr;

  pcp::util::ReadWriteLock pagination_lock_;
  std::mutex purges_mutex_;
  std::set<std::string> purges_in_progress_by_room_;

  std::optional<std::int64_t> retention_default_max_lifetime_;
  std::optional<std::int64_t> retention_allowed_lifetime_min_;
  std::optional<std::int64_t> retention_allowed_lifetime_max_;
  std::optional<std::int64_t> forgotten_room_retention_period_;
  bool is_master_ = true;

  std::shared_ptr<std::atomic<bool>> alive_;
  std::vector<std::shared_ptr<pcp::util::LoopingCall>> retention_loops_;
  std::mutex bg_futures_mutex_;
  std::vector<std::future<void>> bg_futures_;
};

// ============================================================================
// 4. DelayedEventsHandler (MSC4140 — перевод synapse/handlers/delayed_events.py)
// ============================================================================

// Хуки взаимодействия DelayedEventsHandler с EventCreationHandler, RoomMemberHandler
// и репликацией между воркерами.
struct DelayedEventsHandlerHooks {
  // Валидация построителя события по версии комнаты и полям (если event_creation_handler == nullptr).
  std::function<void(const pcp::api::RoomVersion& room_version,
                     const pcp::Json& key_values)>
      validate_builder;

  // Создание события для предварительной проверки правил авторизации.
  std::function<std::pair<pcp::events::EventPtr,
                          pcp::state::UnpersistedEventContext>(
      const pcp::types::Requester& requester,
      const pcp::Json& event_dict)>
      create_event;

  // Создание и отправка обычного (не m.room.member) события.
  std::function<std::pair<pcp::events::EventPtr, std::int64_t>(
      const pcp::types::Requester& requester,
      const pcp::Json& event_dict,
      const std::optional<std::string>& txn_id,
      const std::optional<std::string>& delay_id)>
      create_and_send_nonmember_event;

  // Обновление членства комнаты (RoomMemberHandler::update_membership) для отложенного m.room.member.
  std::function<std::pair<std::string, std::int64_t>(
      const pcp::types::Requester& requester,
      const pcp::types::UserID& target,
      const std::string& room_id,
      const std::string& action,
      const pcp::Json& content,
      std::optional<std::int64_t> origin_server_ts,
      const std::optional<std::string>& delay_id)>
      update_membership;

  // Клиенты HTTP-репликации (используются только на воркерах, где worker_app != nullopt).
  pcp::replication::http::ReplicationAddedDelayedEventRestServlet::ClientFn
      repl_added_client;
  pcp::replication::http::ReplicationCancelDelayedEventsForUserRestServlet::ClientFn
      repl_cancel_all_for_user_client;

  // Опциональный запуск фонового процесса.
  std::function<void(const std::string& desc, std::function<void()> task)>
      run_background_process;
};

struct DelayedEventsHandlerDeps {
  const pcp::config::HomeServerConfig* config = nullptr;
  pcp::util::Clock* clock = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers;
  std::shared_ptr<pcp::api::BaseAuth> auth;
  std::shared_ptr<EventAuthHandler> event_auth_handler;
  // Необязательный прямой указатель на EventCreationHandler (альтернатива хукам).
  EventCreationHandler* event_creation_handler = nullptr;
  std::shared_ptr<pcp::module_api::SpamCheckerModuleApiCallbacks>
      spam_checker_module_callbacks;
  std::shared_ptr<pcp::api::RequestRatelimiter> request_ratelimiter;
  // Необязательный адаптер хранилища для Ratelimiter управления отложенными событиями.
  pcp::api::RatelimitStoreInterface* ratelimit_store = nullptr;
  pcp::api::RatelimitModuleCallbacks* ratelimit_callbacks = nullptr;
  std::string server_name;
  DelayedEventsHandlerHooks hooks;
  pcp::HomeServer* hs = nullptr;
};

class DelayedEventsHandler final
    : public pcp::replication::http::DelayedEventsHandlerInterface {
 public:
  explicit DelayedEventsHandler(DelayedEventsHandlerDeps deps);
  ~DelayedEventsHandler() override;

  DelayedEventsHandler(const DelayedEventsHandler&) = delete;
  DelayedEventsHandler& operator=(const DelayedEventsHandler&) = delete;

  // Останавливает запланированные таймеры и дожидается завершения фоновых задач.
  void shutdown();

  // Создаёт новое отложенное событие, проверяет задержку/схему/авторизацию и планирует доставку.
  [[nodiscard]] std::string add(
      const pcp::types::Requester& requester,
      const std::string& room_id,
      const std::string& event_type,
      const std::optional<std::string>& state_key,
      std::optional<std::int64_t> origin_server_ts,
      const pcp::Json& content,
      pcp::util::Duration delay,
      std::optional<std::int64_t> sticky_duration_ms = std::nullopt);

  // Реакция главного процесса на добавление отложенного события с другого воркера.
  void on_added(std::int64_t next_send_ts) override;

  // Отменяет запланированную доставку конкретного отложенного события пользователя.
  void cancel(const pcp::types::Requester& requester,
              const std::string& delay_id);

  // Отменяет все ожидающие отложенные события пользователя (через репликацию на воркерах).
  void cancel_all_for_user(const std::string& user_localpart) override;

  // Перезапускает таймер доставки существующего отложенного события.
  void restart(const pcp::types::Requester& requester,
               const std::string& delay_id);

  // Немедленно отправляет отложенное событие, не дожидаясь окончания его таймера.
  void send(const pcp::types::Requester& requester,
            const std::string& delay_id);

  // Возвращает описание одного ожидающего отложенного события пользователя.
  [[nodiscard]] pcp::storage::main::DelayedEventResponse get_for_user(
      const pcp::types::Requester& requester,
      const std::string& delay_id);

  // Возвращает все ожидающие отложенные события пользователя (с полями совместимости MSC4140).
  [[nodiscard]] std::vector<pcp::storage::main::DelayedEventResponseLegacyCompat>
  get_all_for_user(const pcp::types::Requester& requester);

  // Внутренние методы планирования и отправки (открыты для тестов и репликации).
  void _send_on_timeout();
  void _send_events(
      const std::vector<pcp::storage::main::DelayedEventDetails>& events);
  void _schedule_next_at_or_none(
      std::optional<pcp::storage::main::Timestamp> next_send_ts);
  void _schedule_next_at(pcp::storage::main::Timestamp next_send_ts);
  void _send_event(const pcp::storage::main::DelayedEventDetails& event,
                   const std::optional<std::string>& txn_id = std::nullopt);

  [[nodiscard]] bool is_master() const noexcept { return is_master_; }

 private:
  void wait_initialized_from_db();
  [[nodiscard]] pcp::storage::main::Timestamp _get_current_ts() const;
  [[nodiscard]] bool _next_send_ts_changed(
      std::optional<pcp::storage::main::Timestamp> next_send_ts) const;
  void dispatch_background(const std::string& desc, std::function<void()> task);

  const pcp::config::HomeServerConfig* config_ = nullptr;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<EventAuthHandler> event_auth_handler_;
  EventCreationHandler* event_creation_handler_ = nullptr;
  std::shared_ptr<pcp::module_api::SpamCheckerModuleApiCallbacks>
      spam_checker_module_callbacks_;
  std::shared_ptr<pcp::api::RequestRatelimiter> request_ratelimiter_;
  std::string server_name_;
  DelayedEventsHandlerHooks hooks_;
  pcp::HomeServer* hs_ = nullptr;

  std::unique_ptr<pcp::api::RatelimitStoreInterface> owned_ratelimit_store_;
  std::unique_ptr<pcp::api::Ratelimiter> delayed_event_mgmt_ratelimiter_;

  bool is_master_ = true;

  mutable std::mutex schedule_mutex_;
  std::shared_ptr<pcp::util::DelayedCall> next_delayed_event_call_;
  std::shared_ptr<std::atomic<bool>> alive_;

  std::mutex init_mutex_;
  std::condition_variable init_cv_;
  bool initialized_from_db_ = false;
  std::exception_ptr init_exception_;

  std::mutex bg_futures_mutex_;
  std::vector<std::future<void>> bg_futures_;
};

}  // namespace pcp::handlers
