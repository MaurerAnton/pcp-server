#pragma once

// Обработчик входящих федеративных событий (FederationEventHandler).
// Полный перевод synapse/handlers/federation_event.py (3052 строки)
// Matrix Synapse v1.167.1 в C++23.
//
// Отвечает за:
// - приём входящих PDU по федерации (on_receive_pdu, _process_received_pdu);
// - обработку событий членства через /send_{join,leave,knock} (on_send_membership_event);
// - вытягивание недостающих событий DAG и MSC4242 State DAG (_get_missing_events_for_pdu);
// - загрузку outlier-событий и цепочек авторизации с учётом backoff;
// - разрешение состояния на произвольной точке графа и при пропущенных prev_events;
// - проверку авторизации, soft-fail и сторонних правил событий;
// - сохранение и рассылку уведомлений (persist_events_and_notify) с шардированием;
// - загрузку дерева состояния/авторизации при входе в комнату (persist_auth_tree);
// - пересчёт полного состояния для partial-state событий (faster joins / MSC3706);
// - приём исторических событий при backfill (backfill_events).

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/events/builder.hpp"
#include "pcp/events/event.hpp"
#include "pcp/federation/federation_client.hpp"
#include "pcp/federation/federation_server.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/replication/http/base.hpp"
#include "pcp/replication/http/endpoints.hpp"
#include "pcp/state/state_handler.hpp"
#include "pcp/storage/controllers/controllers.hpp"
#include "pcp/types/state.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/async_helpers.hpp"
#include "pcp/util/clock.hpp"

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
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pcp {
class Notifier;
}  // namespace pcp

namespace pcp::module_api {
class ThirdPartyEventRulesModuleApiCallbacks;
}  // namespace pcp::module_api

namespace pcp::push {
class BulkPushRuleEvaluator;
}  // namespace pcp::push

namespace pcp::storage::main {
class DataStore;
}  // namespace pcp::storage::main

namespace pcp::handlers {

// ============================================================================
// Константы и глобальные метрики Prometheus (federation_event.py)
// ============================================================================

// Максимальное число недостающих событий, запрашиваемых за один вызов /get_missing_events.
inline constexpr std::int64_t MAX_MISSING_EVENTS_PER_REQUEST = 10;

// Максимальное число одновременных запросов get_pdu при загрузке outlier-событий.
inline constexpr std::size_t MAX_CONCURRENT_OUTLIER_FETCHES = 10;

// Таймаут (мс) запроса /get_missing_events к удалённому серверу.
inline constexpr std::int64_t GET_MISSING_EVENTS_TIMEOUT_MS = 60LL * 1000LL;

// Максимальный размер пакета при сохранении outlier-событий и backfill.
inline constexpr std::size_t PERSIST_OUTLIERS_BATCH_SIZE = 100;

// Метрики Prometheus обработчика федеративных событий (без SIOF, синглтоны Мейерса).
[[nodiscard]] pcp::metrics::Counter& received_pdu_counter();
[[nodiscard]] pcp::metrics::Histogram& received_pdu_latency_histogram();
[[nodiscard]] pcp::metrics::Counter& event_persist_counter();
[[nodiscard]] pcp::metrics::Counter& soft_failed_events_counter();
[[nodiscard]] pcp::metrics::Counter& rejected_events_counter();

// ============================================================================
// Свободные вспомогательные функции MSC4242 State DAG
// ============================================================================

// Проверяет, что граф событий State DAG `state_dag` связывает целевые события `targets`
// с уже известными событиями `existing_events` (либо с событием создания комнаты
// m.room.create с пустым prev_state_events).
// Точный перевод функции is_state_dag_connected из synapse/handlers/federation_event.py.
[[nodiscard]] bool is_state_dag_connected(
    const std::string& room_id,
    const std::vector<pcp::events::EventPtr>& state_dag,
    const std::vector<std::string>& targets,
    const std::set<std::string>& existing_events);

// ============================================================================
// Кросс-обработчиковые DI-интерфейсы (нулевые циклические зависимости)
// ============================================================================

// Интерфейс EventAuthHandler (synapse/handlers/event_auth.py) для нужд
// FederationEventHandler и FederationHandler.
class EventAuthHandlerForFederationInterface {
 public:
  virtual ~EventAuthHandlerForFederationInterface() = default;

  // Проверяет правила авторизации события в контексте уже вычисленного состояния
  // (EventAuthHandler.check_auth_rules_from_context).
  virtual void check_auth_rules_from_context(
      const pcp::events::EventBase& event,
      const pcp::state::EventContext& context) = 0;

  // Вычисляет список event_id, которые должны входить в auth_events события
  // относительно state_ids (EventAuthHandler.compute_auth_events).
  [[nodiscard]] virtual std::vector<std::string> compute_auth_events(
      const pcp::events::EventBase& event,
      const pcp::types::StateMap<std::string>& state_ids,
      bool for_verification = false) = 0;

  // Проверяет, может ли user_id присоединиться к restricted/knock_restricted комнате.
  virtual void check_restricted_join_rules(
      const pcp::types::StateMap<std::string>& state_ids,
      const pcp::api::RoomVersion& room_version,
      const std::string& user_id,
      const std::optional<std::string>& prev_membership) = 0;

  // Возвращает true, если в комнате действуют правила restricted / knock_restricted.
  [[nodiscard]] virtual bool has_restricted_join_rules(
      const pcp::types::StateMap<std::string>& state_ids,
      const pcp::api::RoomVersion& room_version) = 0;

  // Возвращает MXID локального пользователя, имеющего право приглашать в комнату
  // (для поля join_authorised_via_users_server при make_join).
  [[nodiscard]] virtual std::string get_user_which_could_invite(
      const std::string& room_id,
      const pcp::types::StateMap<std::string>& state_ids) = 0;

  // Проверяет, состоит ли указанный сервер в комнате (или является нашим сервером
  // в активной комнате).
  [[nodiscard]] virtual bool is_host_in_room(
      const std::string& room_id,
      const std::string& host) = 0;

  // Выбрасывает AuthError(403), если хост не состоит в комнате.
  virtual void assert_host_in_room(
      const std::string& room_id,
      const std::string& host,
      bool allow_partial_state = false) = 0;

  // Проверяет, запрещён ли удалённый хост правилами m.room.server_acl комнаты.
  virtual void check_host_in_room_acl(
      const std::string& room_id,
      const std::string& host) {
    (void)room_id;
    (void)host;
  }
};

// Интерфейс EventCreationHandler (synapse/handlers/message.py) для федерации.
class EventCreationHandlerForFederationInterface {
 public:
  virtual ~EventCreationHandlerForFederationInterface() = default;

  // Прогревает кэш joined_hosts для пакета сохраняемых событий.
  virtual void cache_joined_hosts_for_events(
      const std::vector<pcp::storage::controllers::EventPersistencePair>&
          events_and_contexts) = 0;

  // Создаёт новое клиентское событие и его непостоянный контекст состояния
  // (EventCreationHandler.create_new_client_event).
  [[nodiscard]] virtual std::pair<pcp::events::EventPtr,
                                  pcp::state::UnpersistedEventContext>
  create_new_client_event(
      pcp::events::EventBuilder& builder,
      const std::optional<std::vector<std::string>>& prev_event_ids = std::nullopt,
      const std::optional<std::vector<std::string>>& prev_state_events =
          std::nullopt) = 0;

  // Проверяет дополнительные ограничения при создании события (например, ACL /
  // server notices / права на комнату).
  virtual void assert_accepted_privacy_policy(
      const pcp::types::Requester& requester) {
    (void)requester;
  }
};

// Интерфейс RoomMemberHandler (synapse/handlers/room_member.py) для федерации.
class RoomMemberHandlerForFederationInterface {
 public:
  virtual ~RoomMemberHandlerForFederationInterface() = default;

  // Исключает гостевых пользователей при запрете guest_access в комнате.
  virtual void kick_guest_users(
      const std::vector<pcp::events::EventPtr>& current_state_events) = 0;

  // Переносит пользовательское состояние (теги, push-правила, m.direct и т.д.)
  // при переходе в обновлённую комнату (m.room.tombstone / predecessor).
  virtual void transfer_room_state_on_room_upgrade(
      const std::string& old_room_id,
      const std::string& new_room_id) = 0;

  // Применяет rate-limit к входящему приглашению пользователя в комнату.
  virtual void ratelimit_invite(
      const std::optional<pcp::types::Requester>& requester,
      const std::optional<std::string>& room_id,
      const std::string& user_id) = 0;

  // Создаёт и сохраняет событие членства от имени локального пользователя
  // (используется при exchange_third_party_invite).
  virtual void send_membership_event(
      const std::optional<pcp::types::Requester>& requester,
      const pcp::events::EventPtr& event,
      const pcp::state::EventContext& context) = 0;
};

// Интерфейс MessageHandler (synapse/handlers/message.py) для планирования истечения событий.
class MessageHandlerForFederationInterface {
 public:
  virtual ~MessageHandlerForFederationInterface() = default;

  // Планирует автоматическое удаление события с org.matrix.self_destruct_after (MSC2228).
  virtual void maybe_schedule_expiry(const pcp::events::EventPtr& event) = 0;
};

// Интерфейс распределённых блокировок воркеров (synapse/handlers/worker_lock.py).
class WorkerLocksForFederationInterface {
 public:
  virtual ~WorkerLocksForFederationInterface() = default;

  // Захватывает эксклюзивную блокировку и возвращает RAII-охранник.
  [[nodiscard]] virtual std::shared_ptr<void> acquire_lock(
      const std::string& lock_name,
      const std::string& lock_key) = 0;

  // Захватывает блокировку чтения-записи (write == true -> эксклюзивная).
  [[nodiscard]] virtual std::shared_ptr<void> acquire_read_write_lock(
      const std::string& lock_name,
      const std::string& lock_key,
      bool write) = 0;
};

// ============================================================================
// Структуры очередей и результатов FederationEventHandler
// ============================================================================

// Отложенный входящий PDU, поставленный в очередь комнаты на время удалённого join.
struct QueuedPdu {
  pcp::events::EventPtr event;
  std::string origin;
};

// Результат пакетного сохранения дерева авторизации и состояния при удалённом join.
struct PersistAuthTreeResult {
  // Сохранившийся (возможно дедуплицированный) event_id события входа.
  std::string event_id;
  // Максимальный stream_ordering после сохранения.
  std::int64_t stream_ordering = 0;
  // Полный контекст сохранённого события входа.
  std::optional<pcp::state::EventContext> join_event_context;
};

// Результат обработки одного вытянутого (pulled) события с указанием,
// был ли он уже сохранён или отвергнут.
struct PulledEventResult {
  pcp::events::EventPtr event;
  std::optional<pcp::state::EventContext> context;
  bool already_persisted = false;
  bool rejected = false;
};

// ============================================================================
// FederationEventHandler (перевод synapse/handlers/federation_event.py)
// ============================================================================

class FederationEventHandler
    : public pcp::federation::FederationEventHandlerInterface,
      public pcp::replication::http::FederationEventHandlerInterface {
 public:
  struct Dependencies {
    const pcp::config::HomeServerConfig* config = nullptr;
    pcp::util::Clock* clock = nullptr;
    std::string server_name = "localhost";
    std::string instance_name =
        std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME);
    std::function<bool(std::string_view)> is_mine_id;
    std::function<bool(std::string_view)> is_mine_server_name;

    std::shared_ptr<pcp::storage::main::DataStore> store;
    std::shared_ptr<pcp::storage::controllers::StorageControllers>
        storage_controllers;
    std::shared_ptr<pcp::federation::FederationClient> federation_client;
    std::shared_ptr<pcp::state::StateHandler> state_handler;
    std::shared_ptr<pcp::state::StateResolutionHandler> state_resolution_handler;
    std::shared_ptr<pcp::Notifier> notifier;
    std::shared_ptr<pcp::push::BulkPushRuleEvaluator> bulk_push_rule_evaluator;
    std::shared_ptr<pcp::module_api::ThirdPartyEventRulesModuleApiCallbacks>
        third_party_event_rules;
    std::shared_ptr<pcp::replication::http::DeviceListUpdaterInterface>
        device_list_updater;

    // Кросс-обработчиковые зависимости (через абстрактные интерфейсы).
    std::shared_ptr<EventAuthHandlerForFederationInterface> event_auth_handler;
    std::shared_ptr<EventCreationHandlerForFederationInterface>
        event_creation_handler;
    std::shared_ptr<RoomMemberHandlerForFederationInterface> room_member_handler;
    std::shared_ptr<MessageHandlerForFederationInterface> message_handler;
    std::shared_ptr<WorkerLocksForFederationInterface> worker_locks;

    // Опциональная среда HTTP-репликации для маршрутизации сохранения событий
    // на целевой event-writer воркер в мультиворкерной конфигурации.
    std::optional<pcp::replication::http::ReplicationRuntime>
        replication_runtime;
  };

  explicit FederationEventHandler(Dependencies deps);
  ~FederationEventHandler() override;

  FederationEventHandler(const FederationEventHandler&) = delete;
  FederationEventHandler& operator=(const FederationEventHandler&) = delete;

  // Корректно останавливает все запущенные фоновые задачи и ожидает их завершения.
  void shutdown();

  // --- Реализация pcp::federation::FederationEventHandlerInterface ---

  // Принимает и обрабатывает входящий PDU, доставленный в федеративной транзакции.
  void on_receive_pdu(const std::string& origin,
                      const pcp::events::EventPtr& event) override;

  // Принимает, проверяет, сохраняет и возвращает событие членства из
  // /send_join, /send_leave или /send_knock.
  [[nodiscard]] pcp::events::EventPersistencePair on_send_membership_event(
      const std::string& origin,
      const pcp::events::EventPtr& event) override;

  // --- Реализация pcp::replication::http::FederationEventHandlerInterface ---

  // Сохраняет пакет событий с расчётом push-действий, шардированной маршрутизацией
  // на writer-инстанс, уведомлением Notifier, инвалидацией ServerACL и E2EE-хуками.
  // Возвращает максимальный stream_ordering сохранённых событий.
  [[nodiscard]] std::int64_t persist_events_and_notify(
      const std::string& room_id,
      const std::vector<pcp::storage::controllers::EventPersistencePair>&
          event_and_contexts,
      bool backfilled = false) override;

  // --- Публичные методы для FederationHandler (join, backfill, resync) ---

  // Сохраняет одно событие и возвращает максимальный stream_ordering.
  [[nodiscard]] std::int64_t persist_event_and_notify(
      const std::string& room_id,
      const pcp::events::EventPtr& event,
      const pcp::state::EventContext& context,
      bool backfilled = false);

  // Сохраняет дерево auth_chain + state + (опционально MSC4242 state_dag) + событие
  // входа при выполнении do_invite_join (как для полного, так и для частичного состояния).
  [[nodiscard]] PersistAuthTreeResult persist_auth_tree(
      const std::string& origin,
      const std::string& room_id,
      const std::vector<pcp::events::EventPtr>& auth_events,
      const std::vector<pcp::events::EventPtr>& state,
      const pcp::events::EventPtr& join_event,
      const pcp::api::RoomVersion& room_version,
      bool partial_state,
      const std::optional<std::vector<pcp::events::EventPtr>>& state_dag =
          std::nullopt);

  // Обрабатывает и сохраняет исторические события, полученные по /backfill.
  // Возвращает список успешно сохранённых событий.
  [[nodiscard]] std::vector<pcp::events::EventPtr> backfill_events(
      const std::string& origin,
      const std::string& room_id,
      const std::vector<pcp::events::EventPtr>& pdus);

  // Догружает одиночное событие по event_id с удалённых серверов и сохраняет
  // его как не-outlier (вместе с состоянием и цепочкой авторизации; для /timestamp_to_event).
  [[nodiscard]] pcp::federation::PulledPduInfo backfill_event_id(
      const std::vector<std::string>& destinations,
      const std::string& room_id,
      const std::string& event_id);

  // Пересчитывает полное состояние и повторно проверяет авторизацию для пакета
  // partial-state событий при фоновой досинхронизации комнаты (MSC3706).
  // Возвращает количество событий, для которых снят флаг partial_state.
  [[nodiscard]] std::size_t un_partial_state_events(
      const std::string& room_id,
      const std::vector<std::string>& event_ids,
      const std::vector<std::string>& destinations,
      const pcp::api::RoomVersion& room_version);

  // Вытягивает и сохраняет как outliers указанные события и всю их цепочку авторизации.
  [[nodiscard]] std::unordered_map<std::string, pcp::events::EventPtr>
  fetch_and_persist_outliers(
      const std::vector<std::string>& destinations,
      const std::string& room_id,
      const std::vector<std::string>& event_ids,
      const pcp::api::RoomVersion& room_version,
      bool ignore_backoff = false);

  // Потокобезопасное управление очередями входящих PDU на время удалённого join
  // (аналог self.room_queues в FederationEventHandler).
  [[nodiscard]] bool has_room_queue(const std::string& room_id) const;
  void create_room_queue(const std::string& room_id);
  [[nodiscard]] std::vector<QueuedPdu> pop_room_queue(const std::string& room_id);
  [[nodiscard]] bool try_enqueue_pdu_if_joining(
      const std::string& room_id,
      const pcp::events::EventPtr& pdu,
      const std::string& origin);

  // --- Внутренние методы обработки PDU, DAG, auth и состояния (открыты для тестов) ---

  // Основная обработка входящего PDU после прохождения очередей и базовых проверок.
  void _process_received_pdu(const std::string& origin,
                             const pcp::events::EventPtr& event);

  // Обработка одного вытянутого (из /get_missing_events или /backfill) события
  // с вычислением состояния, проверкой авторизации и soft-fail.
  [[nodiscard]] PulledEventResult _process_pulled_event(
      const std::string& origin,
      const pcp::events::EventPtr& event,
      const pcp::api::RoomVersion& room_version,
      bool backfilled = false,
      bool check_soft_fail = true);

  // Пакетная обработка вытянутых событий в топологическом порядке.
  [[nodiscard]] std::vector<pcp::events::EventPtr> _process_pulled_events(
      const std::string& origin,
      const std::string& room_id,
      const std::vector<pcp::events::EventPtr>& events,
      const pcp::api::RoomVersion& room_version,
      bool backfilled = false);

  // Вытягивает недостающие события DAG для входящего PDU через /get_missing_events.
  [[nodiscard]] std::vector<pcp::events::EventPtr> _get_missing_events_for_pdu(
      const std::string& origin,
      const pcp::events::EventPtr& pdu,
      const std::vector<std::string>& prev_event_ids,
      std::optional<std::int64_t> min_depth);

  // Вытягивает недостающие события MSC4242 State DAG через /get_missing_events (state_dag=true).
  [[nodiscard]] std::vector<pcp::events::EventPtr>
  _get_missing_state_dag_events_for_pdu(
      const std::string& origin,
      const pcp::events::EventPtr& pdu,
      const std::vector<std::string>& missing_prev_state_event_ids);

  // Проверяет правила авторизации события (размер, room_version, state-independent,
  // state-dependent и EventAuthHandler); при отказе устанавливает context.rejected
  // и возвращает причину отклонения.
  [[nodiscard]] std::optional<std::string> _check_event_auth(
      const std::optional<std::string>& origin,
      const pcp::events::EventPtr& event,
      pcp::state::EventContext& context,
      bool throw_on_auth_error = false);

  // Проверяет, должно ли событие получить пометку soft-failed (если оно не проходит
  // авторизацию относительно текущего состояния на forward extremities комнаты).
  void _check_for_soft_fail(const pcp::events::EventPtr& event,
                            const pcp::state::EventContext& context);

  // Разрешает состояние комнаты перед событием event, при необходимости запрашивая
  // /state_ids и /state у удалённых серверов при отсутствующих prev_events.
  [[nodiscard]] pcp::state::EventContext _resolve_state_at_event(
      const std::vector<std::string>& destinations,
      const pcp::events::EventPtr& event,
      const pcp::api::RoomVersion& room_version,
      bool is_partial_state_room);

  // Внутренняя реализация сохранения событий и уведомлений с обработкой
  // PartialStateConflictError и шардированием на нужный event-writer инстанс.
  [[nodiscard]] std::int64_t _persist_events_and_notify(
      const std::string& room_id,
      const std::vector<pcp::storage::controllers::EventPersistencePair>&
          event_and_contexts,
      bool backfilled);

  // Внутренняя загрузка цепочки авторизации события с удалённых серверов.
  [[nodiscard]] std::vector<pcp::events::EventPtr> _get_auth_chain_for_events(
      const std::vector<std::string>& destinations,
      const std::string& room_id,
      const std::vector<pcp::events::EventPtr>& events,
      const pcp::api::RoomVersion& room_version);

  // Возвращает вычисленный StateMap состояния комнаты для указанных state_event_ids
  // (отбрасывая события без state_key или из другой комнаты).
  [[nodiscard]] static pcp::types::StateMap<std::string>
  build_state_map_from_events(
      const std::string& room_id,
      const std::vector<pcp::events::EventPtr>& state_events);

  // Проверяет, принадлежит ли идентификатор (user_id / alias) текущему серверу.
  [[nodiscard]] bool is_mine_id(std::string_view entity_id) const noexcept;
  [[nodiscard]] bool is_mine_server_name(std::string_view host) const noexcept;

 private:
  // Вспомогательная проверка и вычисление auth_event_ids для события MSC4242 State DAG.
  void compute_msc4242_auth_event_ids(
      const pcp::events::EventPtr& event,
      const pcp::types::StateMap<std::string>& prev_state_ids);

  // Загружает и сохраняет как outliers отсутствующие события из state_ids и auth_chain_ids.
  [[nodiscard]] std::unordered_map<std::string, pcp::events::EventPtr>
  get_events_and_persist_outliers_internal(
      const std::vector<std::string>& destinations,
      const std::string& room_id,
      const std::vector<std::string>& event_ids,
      const pcp::api::RoomVersion& room_version,
      bool ignore_backoff);

  // Разрешает состояние при отсутствующих prev_events через /state_ids (с откатом на /state).
  [[nodiscard]] pcp::types::StateMap<std::string> fetch_remote_state_ids_at_event(
      const std::vector<std::string>& destinations,
      const std::string& room_id,
      const std::string& event_id,
      const pcp::api::RoomVersion& room_version);

  // Проверяет наличие отсутствующих событий в auth_events / prev_state_events
  // и догружает их как outliers.
  void ensure_auth_events_persisted(
      const std::vector<std::string>& destinations,
      const pcp::events::EventPtr& event,
      const pcp::api::RoomVersion& room_version);

  // Вычисляет EventContext для события с учётом состояния комнаты и флага partial_state.
  [[nodiscard]] pcp::state::EventContext compute_context_for_event(
      const std::vector<std::string>& destinations,
      const pcp::events::EventPtr& event,
      const pcp::api::RoomVersion& room_version,
      const std::optional<pcp::types::StateMap<std::string>>&
          explicit_prev_state_ids = std::nullopt,
      std::optional<bool> partial_state_override = std::nullopt);

  // Преобразует pcp::state::EventContext в std::shared_ptr<pcp::events::EventContext>
  // для совместимости с интерфейсом FederationServer::on_send_membership_event.
  [[nodiscard]] std::shared_ptr<pcp::events::EventContext>
  to_events_event_context(const pcp::state::EventContext& state_ctx) const;

  // Выполняет пост-хуки после сохранения событий: кэш ServerACL, гостевой кик,
  // обновление кэшей устройств E2EE и планирование истечения событий.
  void run_post_persist_hooks(
      const std::string& room_id,
      const std::vector<pcp::storage::controllers::EventPersistencePair>&
          events_and_contexts,
      bool backfilled);

  // Запускает фоновую задачу с учётом метрик и безопасным завершением в shutdown().
  void spawn_background_task(std::string desc, std::function<void()> task);

  // Захватывает блокировку комнаты (через worker_locks или локальный Linearizer).
  [[nodiscard]] std::shared_ptr<void> acquire_room_lock(
      const std::string& room_id);

  // Проверяет backoff для списка event_ids; при активном backoff для всех событий
  // выбрасывает FederationPullAttemptBackoffError.
  void check_pull_backoff_or_throw(
      const std::string& room_id,
      const std::vector<std::string>& event_ids) const;

  Dependencies deps_;
  std::unique_ptr<pcp::util::SystemClock> owned_clock_;
  pcp::util::Clock* clock_ = nullptr;
  std::string server_name_;
  std::string instance_name_;

  // Клиент репликации для отправки событий на целевой event-writer воркер.
  pcp::replication::http::ReplicationFederationSendEventsRestServlet::ClientFn
      send_events_client_;

  // Покомнатная сериализация обработки входящих PDU и вытягивания недостающих событий.
  pcp::util::Linearizer pdu_linearizer_;
  pcp::util::Linearizer missing_events_linearizer_;
  pcp::util::Linearizer auth_chain_linearizer_;
  pcp::util::Linearizer local_room_lock_;

  // Очереди PDU для комнат, в которые в данный момент выполняется удалённый join.
  mutable std::mutex room_queues_mutex_;
  std::unordered_map<std::string, std::vector<QueuedPdu>> room_queues_;

  // Адаптер StateStorageController для конструирования pcp::events::EventContext.
  std::shared_ptr<pcp::events::EventContextStateStoreInterface>
      events_ctx_state_adapter_;

  // Управление жизненным циклом фоновых задач.
  std::shared_ptr<std::atomic<bool>> alive_ =
      std::make_shared<std::atomic<bool>>(true);
  mutable std::mutex bg_tasks_mutex_;
  std::vector<std::future<void>> bg_tasks_;
};

}  // namespace pcp::handlers
