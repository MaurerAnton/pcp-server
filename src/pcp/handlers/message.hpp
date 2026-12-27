#pragma once

// Обработчики чтения состояния комнат (MessageHandler) и полного конвейера
// создания, валидации, дедупликации, авторизации, сохранения и уведомления
// о клиентских событиях (EventCreationHandler) PCP Server.
//
// Полный перевод synapse/handlers/message.py (2527 строк) Matrix Synapse v1.167.1
// в C++23 в пространстве имён pcp::handlers.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/filtering.hpp"
#include "pcp/api/ratelimiting.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/api/urls.hpp"
#include "pcp/events/builder.hpp"
#include "pcp/events/event.hpp"
#include "pcp/events/utils.hpp"
#include "pcp/replication/http/endpoints.hpp"
#include "pcp/state/state_handler.hpp"
#include "pcp/streams/events.hpp"
#include "pcp/types/rest_types.hpp"
#include "pcp/types/state.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/async_helpers.hpp"
#include "pcp/util/caches/specialized_caches.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>

// Опережающие объявления для полного исключения циклических включений заголовков.
namespace pcp {
class HomeServer;
class Notifier;
}  // namespace pcp

namespace pcp::api {
class AuthBlocking;
class BaseAuth;
}  // namespace pcp::api

namespace pcp::config {
class HomeServerConfig;
}  // namespace pcp::config

namespace pcp::module_api {
class SpamCheckerModuleApiCallbacks;
class ThirdPartyEventRulesModuleApiCallbacks;
}  // namespace pcp::module_api

namespace pcp::push {
class BulkPushRuleEvaluator;
}  // namespace pcp::push

namespace pcp::storage {
namespace controllers {
class StorageControllers;
}  // namespace controllers
namespace main {
class DataStore;
}  // namespace main
namespace state {
class StateGroupStore;
}  // namespace state
}  // namespace pcp::storage

namespace pcp::handlers {

// Опережающие объявления соседних обработчиков из pagination_events.hpp.
class EventAuthHandler;
class EventHandler;
class PaginationHandler;
struct GetMessagesResult;

// ============================================================================
// Константы обработки событий (synapse/handlers/message.py)
// ============================================================================

// Срок исключения комнаты из попыток вставки dummy-событий для сжатия extremities
// (7 суток в миллисекундах; _DUMMY_EVENT_ROOM_EXCLUSION_EXPIRY).
inline constexpr std::int64_t DUMMY_EVENT_ROOM_EXCLUSION_EXPIRY_MS =
    7LL * 24 * 60 * 60 * 1000;

// Псевдоним пары (событие, сохранённый контекст состояния).
using EventPersistencePair =
    std::pair<pcp::events::EventPtr, pcp::state::EventContext>;

// ============================================================================
// CreatedEventContext — единая обёртка над UnpersistedEventContext и outlier EventContext
// (соответствует возвращаемому UnpersistedEventContextBase в message.py)
// ============================================================================

class CreatedEventContext {
 public:
  explicit CreatedEventContext(pcp::state::UnpersistedEventContext unpersisted)
      : variant_(std::move(unpersisted)) {}

  explicit CreatedEventContext(pcp::state::EventContext persisted)
      : variant_(std::move(persisted)) {}

  [[nodiscard]] bool is_unpersisted() const noexcept {
    return std::holds_alternative<pcp::state::UnpersistedEventContext>(variant_);
  }

  [[nodiscard]] bool is_persisted() const noexcept {
    return std::holds_alternative<pcp::state::EventContext>(variant_);
  }

  [[nodiscard]] pcp::state::UnpersistedEventContext& as_unpersisted();
  [[nodiscard]] const pcp::state::UnpersistedEventContext& as_unpersisted()
      const;

  [[nodiscard]] pcp::state::EventContext& as_persisted();
  [[nodiscard]] const pcp::state::EventContext& as_persisted() const;

  // Возвращает состояние комнаты непосредственно перед событием.
  [[nodiscard]] pcp::state::StateMap get_prev_state_ids(
      const std::optional<pcp::types::StateFilter>& state_filter =
          std::nullopt) const;

  // Устанавливает app_service_id на обоих вариантах контекста.
  void set_app_service_id(std::optional<std::string> app_service_id);
  [[nodiscard]] const std::optional<std::string>& app_service_id()
      const noexcept;

  // Сохраняет группы состояния (для не-outlier) и возвращает готовый EventContext.
  [[nodiscard]] pcp::state::EventContext persist(
      const pcp::events::EventBase& event);

 private:
  std::variant<pcp::state::UnpersistedEventContext, pcp::state::EventContext>
      variant_;
};

// ============================================================================
// 1. MessageHandler (перевод MessageHandler из synapse/handlers/message.py)
// ============================================================================

// Хуки опционального делегирования вспомогательных операций из MessageHandler.
struct MessageHandlerHooks {
  // Исключение гостевых пользователей (RoomMemberHandler::kick_guest_users).
  std::function<void(const std::vector<pcp::events::EventPtr>& current_state)>
      kick_guest_users;

  // Опциональный запуск фонового процесса.
  std::function<void(const std::string& desc, std::function<void()> task)>
      run_background_process;
};

struct MessageHandlerDeps {
  const pcp::config::HomeServerConfig* config = nullptr;
  pcp::util::Clock* clock = nullptr;
  std::shared_ptr<pcp::api::BaseAuth> auth;
  std::shared_ptr<pcp::state::StateHandler> state_handler;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers;
  std::shared_ptr<pcp::events::EventClientSerializer> event_serializer;
  // Опциональные указатели на соседние обработчики для удобных фасадных методов.
  PaginationHandler* pagination_handler = nullptr;
  EventHandler* event_handler = nullptr;
  std::string server_name;
  MessageHandlerHooks hooks;
  pcp::HomeServer* hs = nullptr;
};

class MessageHandler {
 public:
  explicit MessageHandler(MessageHandlerDeps deps);
  ~MessageHandler();

  MessageHandler(const MessageHandler&) = delete;
  MessageHandler& operator=(const MessageHandler&) = delete;

  // Отменяет запланированное истечение срока действия эфемерного события и
  // завершает фоновые задачи.
  void shutdown();

  // Привязывает опциональные соседние обработчики после конструирования.
  void set_pagination_handler(PaginationHandler* handler) noexcept {
    pagination_handler_ = handler;
  }
  void set_event_handler(EventHandler* handler) noexcept {
    event_handler_ = handler;
  }

  // Возвращает одиночное событие состояния комнаты (текущее для JOIN или
  // на момент выхода для LEAVE). Выбрасывает AuthError/UnstableSpecAuthError.
  [[nodiscard]] pcp::events::EventPtr get_room_data(
      const pcp::types::Requester& requester,
      const std::string& room_id,
      const std::string& event_type,
      const std::string& state_key);

  // Возвращает сериализованные события состояния комнаты (текущие, на момент
  // выхода или на заданный исторический at_token).
  [[nodiscard]] std::vector<pcp::Json> get_state_events(
      const pcp::types::Requester& requester,
      const std::string& room_id,
      const std::optional<pcp::types::StateFilter>& state_filter = std::nullopt,
      const std::optional<pcp::types::StreamToken>& at_token = std::nullopt);

  // Проверяет, имеет ли пользователь право видеть состояние комнаты в точке event_id.
  [[nodiscard]] bool _user_can_see_state_at_event(
      const std::string& user_id,
      const std::string& room_id,
      const std::string& event_id);

  // Возвращает карту user_id -> {"avatar_url": ..., "display_name": ...}
  // всех текущих участников комнаты (включая проверку прав AppService).
  [[nodiscard]] pcp::Json get_joined_members(
      const pcp::types::Requester& requester,
      const std::string& room_id);

  // Планирует истечение срока действия эфемерного события (MSC2228), если
  // в content задано целочисленное org.matrix.self_destruct_after и событие не state.
  void maybe_schedule_expiry(const pcp::events::EventBase& event);

  // Извлекает ближайшее истекающее событие из БД и ставит таймер на его удаление.
  void _schedule_next_expiry();

  // Ставит (или переносит на более раннее время) таймер удаления события.
  void _schedule_expiry_for_event(const std::string& event_id,
                                  std::int64_t expiry_ts);

  // Удаляет истёкшее событие из БД и планирует следующее по очереди.
  void _expire_event(const std::string& event_id);

  // --- Фасадные делегирующие методы к PaginationHandler / EventHandler / RoomMemberHandler ---

  [[nodiscard]] GetMessagesResult get_messages(
      const pcp::types::Requester& requester,
      const std::string& room_id,
      const pcp::streams::PaginationConfig& pagin_config,
      bool as_client_event = true,
      const pcp::api::Filter* event_filter = nullptr,
      bool use_admin_priviledge = false);

  [[nodiscard]] std::optional<pcp::events::FilteredEvent> get_event(
      const pcp::types::UserID& user,
      const std::optional<std::string>& room_id,
      const std::string& event_id,
      bool show_redacted = false);

  // Исключает гостевых пользователей из комнаты, если событие m.room.guest_access
  // запрещает гостевой доступ (перевод _maybe_kick_guest_users).
  void maybe_kick_guest_users(const pcp::events::EventBase& event,
                              const pcp::state::EventContext& context);

 private:
  void dispatch_background(const std::string& desc, std::function<void()> task);

  const pcp::config::HomeServerConfig* config_ = nullptr;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::state::StateHandler> state_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  std::shared_ptr<pcp::events::EventClientSerializer> event_serializer_;
  PaginationHandler* pagination_handler_ = nullptr;
  EventHandler* event_handler_ = nullptr;
  std::string server_name_;
  MessageHandlerHooks hooks_;
  pcp::HomeServer* hs_ = nullptr;

  bool ephemeral_events_enabled_ = false;
  mutable std::mutex expiry_mutex_;
  std::shared_ptr<pcp::util::DelayedCall> scheduled_expiry_;
  std::shared_ptr<std::atomic<bool>> alive_;

  std::mutex bg_futures_mutex_;
  std::vector<std::future<void>> bg_futures_;
};

// ============================================================================
// 2. EventCreationHandler (перевод EventCreationHandler из synapse/handlers/message.py)
// ============================================================================

// Хуки внешнего кэша Redis (ExternalCache) для предварительного кэширования joined_hosts.
struct ExternalCacheHooks {
  std::function<bool()> is_enabled;
  std::function<void(const std::string& cache_name,
                     const std::string& key,
                     const pcp::Json& value,
                     std::int64_t expiry_ms)>
      set;
};

// Хуки сервера политик комнаты (RoomPolicyHandler — MSC4284).
struct PolicyServerHooks {
  std::function<void(const pcp::events::EventPtr& event, bool verify)>
      ask_policy_server_to_sign_event;
  std::function<bool(const pcp::events::EventPtr& event)> is_event_allowed;
};

// Хуки межмодульных вызовов EventCreationHandler без циклических зависимостей.
struct EventCreationHandlerHooks {
  // Разрешение псевдонима комнаты (DirectoryHandler::get_association -> {"room_id": ..., "servers": [...]}).
  std::function<pcp::Json(const pcp::types::RoomAlias& room_alias)>
      directory_get_association;

  // Отправка приглашения на удалённый сервер и получение подписанного ответа
  // (FederationHandler::send_invite).
  std::function<pcp::events::EventPtr(const std::string& destination,
                                      const pcp::events::EventPtr& event,
                                      const pcp::state::EventContext& context)>
      federation_send_invite;

  // Исключение гостевых пользователей при изменении m.room.guest_access
  // (RoomMemberHandler::kick_guest_users).
  std::function<void(const std::vector<pcp::events::EventPtr>& current_state)>
      kick_guest_users;

  // Обновление времени последней активности присутствия (PresenceHandler::bump_presence_active_time).
  std::function<void(const pcp::types::UserID& user,
                     const std::optional<std::string>& device_id)>
      bump_presence_active_time;

  // Распределённая read/write блокировка воркеров (WorkerLocksHandler::acquire_read_write_lock).
  std::function<std::shared_ptr<void>(const std::string& lock_name,
                                      const std::string& lock_key,
                                      bool write)>
      acquire_read_write_lock;

  // Клиент HTTP-репликации отправки событий на ответственный event writer воркер.
  pcp::replication::http::ReplicationSendEventsRestServlet::ClientFn
      send_events_client;

  // Хуки policy server и внешнего кэша.
  PolicyServerHooks policy_hooks;
  ExternalCacheHooks external_cache;

  // Опциональный запуск фонового процесса.
  std::function<void(const std::string& desc, std::function<void()> task)>
      run_background_process;
};

struct EventCreationHandlerDeps {
  const pcp::config::HomeServerConfig* config = nullptr;
  pcp::util::Clock* clock = nullptr;
  std::shared_ptr<pcp::events::EventBuilderFactory> event_builder_factory;
  std::shared_ptr<pcp::api::AuthBlocking> auth_blocking;
  std::shared_ptr<EventAuthHandler> event_auth_handler;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::storage::state::StateGroupStore> state_store;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers;
  std::shared_ptr<pcp::state::StateHandler> state_handler;
  std::shared_ptr<pcp::Notifier> notifier;
  std::shared_ptr<pcp::api::RequestRatelimiter> request_ratelimiter;
  std::shared_ptr<pcp::push::BulkPushRuleEvaluator> bulk_push_rule_evaluator;
  std::shared_ptr<pcp::module_api::SpamCheckerModuleApiCallbacks>
      spam_checker_module_callbacks;
  std::shared_ptr<pcp::module_api::ThirdPartyEventRulesModuleApiCallbacks>
      third_party_event_rules;
  MessageHandler* message_handler = nullptr;
  std::string server_name;
  std::string instance_name;
  std::function<bool(std::string_view)> is_mine_id;
  EventCreationHandlerHooks hooks;
  pcp::HomeServer* hs = nullptr;
};

class EventCreationHandler final
    : public pcp::replication::http::EventCreationHandlerInterface {
 public:
  explicit EventCreationHandler(EventCreationHandlerDeps deps);
  ~EventCreationHandler() override;

  EventCreationHandler(const EventCreationHandler&) = delete;
  EventCreationHandler& operator=(const EventCreationHandler&) = delete;

  // Останавливает периодический цикл очистки extremities и фоновые задачи.
  void shutdown();

  // Привязывает MessageHandler после конструирования (если создавались независимо).
  void set_message_handler(MessageHandler* handler) noexcept {
    message_handler_ = handler;
  }

  // Доступ к валидатору и фабрике построителей (используется DelayedEventsHandler и др.).
  [[nodiscard]] const pcp::events::EventValidator& validator() const noexcept {
    return validator_;
  }
  [[nodiscard]] const std::shared_ptr<pcp::events::EventBuilderFactory>&
  event_builder_factory() const noexcept {
    return event_builder_factory_;
  }

  // Создаёт новое клиентское событие и его непостоянный контекст состояния.
  [[nodiscard]] std::pair<pcp::events::EventPtr, CreatedEventContext>
  create_event(
      const pcp::types::Requester& requester,
      const pcp::Json& event_dict,
      const std::optional<std::string>& txn_id = std::nullopt,
      const std::optional<std::vector<std::string>>& prev_event_ids =
          std::nullopt,
      const std::optional<std::vector<std::string>>& auth_event_ids =
          std::nullopt,
      const std::optional<std::vector<std::string>>& state_event_ids =
          std::nullopt,
      bool require_consent = true,
      bool outlier = false,
      std::optional<std::int64_t> depth = std::nullopt,
      const std::optional<pcp::types::StateMap<std::string>>& state_map =
          std::nullopt,
      bool for_batch = false,
      std::optional<std::int64_t> current_state_group = std::nullopt,
      const std::optional<std::vector<std::string>>& prev_state_events =
          std::nullopt,
      const std::optional<std::string>& delay_id = std::nullopt);

  // Определяет, освобождено ли создаваемое событие от требования согласия с политикой.
  [[nodiscard]] bool _is_exempt_from_privacy_policy(
      const pcp::events::EventBuilder& builder,
      const pcp::types::Requester& requester);

  // Проверяет, принял ли пользователь актуальную политику конфиденциальности;
  // иначе выбрасывает ConsentNotGivenError.
  void assert_accepted_privacy_policy(const pcp::types::Requester& requester);

  // Проверяет, дублирует ли state-событие текущее состояние в контексте (канонический JSON).
  // Возвращает предыдущее событие при совпадении отправителя и content, иначе nullptr.
  [[nodiscard]] pcp::events::EventPtr deduplicate_state_event(
      const pcp::events::EventBase& event,
      const pcp::state::EventContext& context);

  // Поиск ранее сохранённого события по (room_id, user_id, device_id, txn_id).
  [[nodiscard]] std::optional<std::string> get_event_id_from_transaction(
      const pcp::types::Requester& requester,
      const std::string& txn_id,
      const std::string& room_id);

  [[nodiscard]] pcp::events::EventPtr get_event_from_transaction(
      const pcp::types::Requester& requester,
      const std::string& txn_id,
      const std::string& room_id);

  // Создаёт и отправляет не-member событие (с проверкой shadow ban, MSC4169,
  // предпроверкой ratelimit, дедупликацией txn_id и блокировкой на время purge).
  [[nodiscard]] std::pair<pcp::events::EventPtr, std::int64_t>
  create_and_send_nonmember_event(
      const pcp::types::Requester& requester,
      const pcp::Json& event_dict,
      const std::optional<std::vector<std::string>>& prev_event_ids =
          std::nullopt,
      const std::optional<std::vector<std::string>>& state_event_ids =
          std::nullopt,
      bool ratelimit = true,
      const std::optional<std::string>& txn_id = std::nullopt,
      bool ignore_shadow_ban = false,
      bool outlier = false,
      std::optional<std::int64_t> depth = std::nullopt,
      const std::optional<std::vector<std::string>>& prev_state_events =
          std::nullopt,
      const std::optional<std::string>& delay_id = std::nullopt);

  // Удобный псевдоним для create_and_send_nonmember_event.
  [[nodiscard]] std::pair<pcp::events::EventPtr, std::int64_t>
  send_nonmember_event(
      const pcp::types::Requester& requester,
      const pcp::Json& event_dict,
      const std::optional<std::vector<std::string>>& prev_event_ids =
          std::nullopt,
      const std::optional<std::vector<std::string>>& state_event_ids =
          std::nullopt,
      bool ratelimit = true,
      const std::optional<std::string>& txn_id = std::nullopt,
      bool ignore_shadow_ban = false,
      bool outlier = false,
      std::optional<std::int64_t> depth = std::nullopt,
      const std::optional<std::vector<std::string>>& prev_state_events =
          std::nullopt,
      const std::optional<std::string>& delay_id = std::nullopt) {
    return create_and_send_nonmember_event(
        requester,
        event_dict,
        prev_event_ids,
        state_event_ids,
        ratelimit,
        txn_id,
        ignore_shadow_ban,
        outlier,
        depth,
        prev_state_events,
        delay_id);
  }

  // Внутренний шаг отправки под разделяемой блокировкой NEW_EVENT_DURING_PURGE_LOCK_NAME
  // (с 5 повторами при PartialStateConflictError, policy server и spam checker).
  [[nodiscard]] std::pair<pcp::events::EventPtr, std::int64_t>
  _create_and_send_nonmember_event_locked(
      const pcp::types::Requester& requester,
      const pcp::Json& event_dict,
      const std::optional<std::vector<std::string>>& prev_event_ids =
          std::nullopt,
      const std::optional<std::vector<std::string>>& state_event_ids =
          std::nullopt,
      bool ratelimit = true,
      const std::optional<std::string>& txn_id = std::nullopt,
      bool ignore_shadow_ban = false,
      bool outlier = false,
      std::optional<std::int64_t> depth = std::nullopt,
      const std::optional<std::vector<std::string>>& prev_state_events =
          std::nullopt,
      const std::optional<std::string>& delay_id = std::nullopt);

  // Строит событие из EventBuilder, рассчитывает контекст состояния, применяет
  // third-party rules, валидирует новое событие, связи и запрет m.call.invite в публичных комнатах.
  [[nodiscard]] std::pair<pcp::events::EventPtr, CreatedEventContext>
  create_new_client_event(
      pcp::events::EventBuilder& builder,
      const std::optional<pcp::types::Requester>& requester = std::nullopt,
      const std::optional<std::vector<std::string>>& prev_event_ids =
          std::nullopt,
      const std::optional<std::vector<std::string>>& auth_event_ids =
          std::nullopt,
      const std::optional<std::vector<std::string>>& state_event_ids =
          std::nullopt,
      std::optional<std::int64_t> depth = std::nullopt,
      const std::optional<pcp::types::StateMap<std::string>>& state_map =
          std::nullopt,
      bool for_batch = false,
      std::optional<std::int64_t> current_state_group = std::nullopt,
      const std::optional<std::vector<std::string>>& prev_state_events =
          std::nullopt);

  // Валидирует корректность m.relates_to нового события (та же комната, существование
  // родителя, дубликат m.annotation, запрет треда от события со связью).
  void validate_event_relation(const pcp::events::EventBase& event);
  void _validate_event_relation(const pcp::events::EventBase& event) {
    validate_event_relation(event);
  }

  // Полный конвейер обработки новых клиентских событий: shadow ban, дедупликация
  // state-событий, отметка участия в комнате, авторизация (включая пакетные auth/MSC4242),
  // проверка JSON round-trip и параллельное сохранение + кэширование joined_hosts.
  [[nodiscard]] pcp::events::EventPtr handle_new_client_event(
      const pcp::types::Requester& requester,
      const std::vector<EventPersistencePair>& events_and_context,
      bool ratelimit = true,
      const std::vector<pcp::types::UserID>& extra_users = {},
      bool ignore_shadow_ban = false);

  // Пакетное создание и сохранение последовательности новых клиентских событий в комнате.
  void create_and_send_new_client_events(
      const pcp::types::Requester& requester,
      const std::string& room_id,
      const std::optional<std::string>& prev_event_id,
      const std::vector<pcp::Json>& event_dicts,
      bool ratelimit = true,
      bool ignore_shadow_ban = false);

  // Оценивает push-правила, маршрутизирует сохранение на ответственный event writer
  // (или вызывает persist_and_notify_client_events локально) и очищает staging при ошибке.
  [[nodiscard]] pcp::events::EventPtr _persist_events(
      const pcp::types::Requester& requester,
      const std::vector<EventPersistencePair>& events_and_context,
      bool ratelimit = true,
      const std::vector<pcp::types::UserID>& extra_users = {});

  // Предварительно вычисляет и сохраняет во внешний кэш joined_hosts для пакета событий.
  void cache_joined_hosts_for_events(
      const std::vector<EventPersistencePair>& events_and_context);

  // Проверяет, что указанный псевдоним комнаты действительно ссылается на expected_room_id.
  void _validate_canonical_alias(const std::string& room_alias_str,
                                 const std::string& expected_room_id);

  // Финальная проверка, сохранение и уведомление о клиентских событиях на воркере-писателе
  // (реализует pcp::replication::http::EventCreationHandlerInterface).
  [[nodiscard]] pcp::events::EventPtr persist_and_notify_client_events(
      const pcp::types::Requester& requester,
      const std::vector<EventPersistencePair>& events_and_context,
      bool ratelimit = true,
      const std::vector<pcp::types::UserID>& extra_users = {}) override;

  // Определяет, является ли редакция административной (редактирует чужое событие).
  [[nodiscard]] bool is_admin_redaction(
      std::string_view event_type,
      const std::string& sender,
      const std::optional<std::string>& redacts);

  // Отклоняет редакцию m.room.message старше настроенного redaction_allowed_period
  // (с разрешением редактирований m.replace до исходного сообщения).
  void _check_redaction_allowed_period(const pcp::Json& event_dict);

  // Исключает гостевых пользователей при запрете гостевого доступа в m.room.guest_access.
  void maybe_kick_guest_users(const pcp::events::EventBase& event,
                              const pcp::state::EventContext& context);
  void _maybe_kick_guest_users(const pcp::events::EventBase& event,
                               const pcp::state::EventContext& context) {
    maybe_kick_guest_users(event, context);
  }

  // Фоновое обновление активности присутствия пользователя.
  void _bump_active_time(const pcp::types::UserID& user,
                         const std::optional<std::string>& device_id);

  // Фоновая вставка dummy-событий для сокращения числа forward extremities.
  void _send_dummy_events_to_fill_extremities();
  void _send_dummy_event_after_room_join(const std::string& room_id);
  [[nodiscard]] bool _send_dummy_event_for_room(const std::string& room_id,
                                                bool proactively_send = false);
  void _expire_rooms_to_exclude_from_dummy_event_insertion();

  // Перестраивает событие и его контекст после модификации модулем third_party_event_rules.
  [[nodiscard]] std::pair<pcp::events::EventPtr, CreatedEventContext>
  _rebuild_event_after_third_party_rules(
      const pcp::Json& third_party_result,
      const pcp::events::EventBase& original_event);

 private:
  [[nodiscard]] bool is_mine_id(std::string_view user_id) const;
  [[nodiscard]] std::vector<pcp::Json> build_stripped_room_state(
      const pcp::events::EventBase& event,
      const pcp::state::EventContext& context) const;
  [[nodiscard]] std::shared_ptr<void> acquire_rw_lock(
      const std::string& lock_name,
      const std::string& lock_key,
      bool write);
  void dispatch_background(const std::string& desc, std::function<void()> task);

  pcp::events::EventValidator validator_;
  std::shared_ptr<pcp::events::EventBuilderFactory> event_builder_factory_;
  const pcp::config::HomeServerConfig* config_ = nullptr;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::api::AuthBlocking> auth_blocking_;
  std::shared_ptr<EventAuthHandler> event_auth_handler_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::state::StateGroupStore> state_store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  std::shared_ptr<pcp::state::StateHandler> state_;
  std::shared_ptr<pcp::Notifier> notifier_;
  std::shared_ptr<pcp::api::RequestRatelimiter> request_ratelimiter_;
  std::shared_ptr<pcp::push::BulkPushRuleEvaluator> bulk_push_rule_evaluator_;
  std::shared_ptr<pcp::module_api::SpamCheckerModuleApiCallbacks>
      spam_checker_module_callbacks_;
  std::shared_ptr<pcp::module_api::ThirdPartyEventRulesModuleApiCallbacks>
      third_party_event_rules_;
  MessageHandler* message_handler_ = nullptr;
  std::string server_name_;
  std::string instance_name_;
  std::function<bool(std::string_view)> is_mine_id_fn_;
  EventCreationHandlerHooks hooks_;
  pcp::HomeServer* hs_ = nullptr;

  bool require_membership_for_aliases_ = true;
  bool ephemeral_events_enabled_ = false;
  std::int64_t dummy_events_threshold_ = 10;
  std::optional<std::string> block_events_without_consent_error_;
  std::unique_ptr<pcp::api::ConsentURIBuilder> consent_uri_builder_;

  // Ограничивает одновременное создание событий в одной комнате до 1.
  pcp::util::Linearizer limiter_;

  // Комнаты, временно исключённые из попыток отправки dummy-событий (room_id -> ts_ms).
  mutable std::mutex dummy_exclusion_mutex_;
  std::unordered_map<std::string, std::int64_t>
      rooms_to_exclude_from_dummy_event_insertion_;
  std::shared_ptr<pcp::util::LoopingCall> dummy_events_loop_;

  // Кэш state_group -> marker для снижения нагрузки на внешний кэш joined_hosts.
  std::unique_ptr<pcp::util::caches::ExpiringCache<std::int64_t, bool>>
      external_cache_joined_hosts_updates_;

  std::shared_ptr<std::atomic<bool>> alive_;
  std::mutex bg_futures_mutex_;
  std::vector<std::future<void>> bg_futures_;
};

}  // namespace pcp::handlers
