#pragma once

// Основной обработчик федеративных операций Matrix (FederationHandler).
// Полный перевод synapse/handlers/federation.py (2701 строка)
// Matrix Synapse v1.167.1 в C++23.
//
// Реализует:
// - удалённое присоединение (do_invite_join) с поддержкой faster joins / partial state (MSC3706)
//   и переносом состояния при апгрейде комнаты (m.room.tombstone);
// - удалённый knock (do_knock) с валидацией stripped state (MSC4311);
// - обработку входящих приглашений (on_invite_request) и удалённый отказ (do_remotely_reject_invite);
// - генерацию шаблонов событий членства (on_make_join_request, on_make_leave_request, on_make_knock_request)
//   и обработку /send_{join,leave,knock} (on_send_join_request, on_send_leave_request, on_send_knock_request);
// - обратную дозагрузку истории (backfill, maybe_backfill, on_backfill_request);
// - запросы состояния, auth chain, PDU и missing events (get_state_for_room, get_state_ids_for_room,
//   get_state_ids_for_pdu, get_persisted_pdu, on_event_auth, on_get_missing_events,
//   on_get_missing_events_state_dag для MSC4242);
// - обмен и криптографическую проверку 3PID-приглашений (exchange_third_party_invite,
//   on_exchange_third_party_invite_request, _check_signature, _check_key_revocation);
// - фоновую досинхронизацию комнат с частичным состоянием (faster joins resync).

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/crypto/event_signing.hpp"
#include "pcp/events/builder.hpp"
#include "pcp/events/event.hpp"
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

namespace pcp::federation {
class FederationClient;
}  // namespace pcp::federation

namespace pcp::http {
class BaseHttpClient;
}  // namespace pcp::http

namespace pcp::module_api {
class SpamCheckerModuleApiCallbacks;
class ThirdPartyEventRulesModuleApiCallbacks;
}  // namespace pcp::module_api

namespace pcp::storage::main {
class DataStore;
}  // namespace pcp::storage::main

namespace pcp::handlers {

// Предварительные объявления соседних обработчиков и DI-интерфейсов
// (гарантируют отсутствие циклических включений между заголовочными файлами handlers/).
class FederationEventHandler;
class EventAuthHandlerForFederationInterface;
class EventCreationHandlerForFederationInterface;
class RoomMemberHandlerForFederationInterface;
class WorkerLocksForFederationInterface;
struct QueuedPdu;

// ============================================================================
// Константы, перечисления и метрики Prometheus (synapse/handlers/federation.py)
// ============================================================================

// Количество событий, запрашиваемых при одном цикле maybe_backfill.
inline constexpr std::int64_t NUMBER_OF_EVENTS_TO_BACKFILL = 100;

// Максимальное число видимых extremities, отправляемых в одном запросе /backfill.
inline constexpr std::size_t MAX_VISIBLE_EXTREMITIES_FOR_BACKFILL = 5;

// Максимальное число серверов, вернувших 403/404 при backfill, до остановки перебора.
inline constexpr std::size_t MAX_DENIED_BACKFILL_DOMAINS = 5;

// Тип точки начала обратной дозагрузки (backfill).
enum class BackfillPointType : std::uint8_t {
  BACKWARD_EXTREMITY = 0,
  NON_EXTREMITY_EVENT = 1,
};

// Кандидат на точку backfill в DAG комнаты.
struct BackfillPoint {
  BackfillPointType type = BackfillPointType::BACKWARD_EXTREMITY;
  std::string event_id;
  std::int64_t depth = 0;

  [[nodiscard]] bool operator==(const BackfillPoint&) const = default;
};

// Стратегия обработки некорректных элементов stripped room state (MSC4311).
enum class InvalidStrippedStateBehaviour : std::uint8_t {
  DROP_INVALID_EVENTS = 0,
  FAIL = 1,
};

// Глобальные метрики Prometheus обработчика федерации (без SIOF, синглтоны Мейерса).
[[nodiscard]] pcp::metrics::Counter& backfill_events_counter();
[[nodiscard]] pcp::metrics::Counter& partial_state_resync_events_counter();
[[nodiscard]] pcp::metrics::Gauge& partial_state_resync_rooms_gauge();

// Упорядочивает удалённые серверы для досинхронизации комнаты с частичным состоянием:
// сервер `joined_via` ставится первым (если он задан и не является нашим сервером),
// затем следуют остальные серверы из `servers_in_room` за исключением `our_server_name`.
// Перевод _prioritise_destinations_for_partial_state_resync из federation.py.
[[nodiscard]] std::vector<std::string>
prioritise_destinations_for_partial_state_resync(
    const std::set<std::string>& servers_in_room,
    const std::optional<std::string>& joined_via,
    const std::string& our_server_name);

// ============================================================================
// FederationHandler (перевод synapse/handlers/federation.py)
// ============================================================================

class FederationHandler
    : public pcp::federation::FederationHandlerInterface,
      public pcp::replication::http::FederationHandlerInterface {
 public:
  // Имена распределённых блокировок (вынесены в область класса во избежание коллизий
  // с одноимёнными константами из pagination_events.hpp / admin_misc.hpp).
  static constexpr std::string_view PURGE_PAGINATION_LOCK_NAME =
      "purge_pagination_lock";
  static constexpr std::string_view INBOUND_EVENT_HANDLING_LOCK_NAME =
      "federation_inbound_pdu";

  struct Dependencies {
    const pcp::config::HomeServerConfig* config = nullptr;
    pcp::util::Clock* clock = nullptr;
    std::string server_name = "localhost";
    std::string instance_name =
        std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME);
    pcp::crypto::SigningKey signing_key;
    std::function<bool(std::string_view)> is_mine_id;
    std::function<bool(std::string_view)> is_mine_server_name;

    std::shared_ptr<pcp::storage::main::DataStore> store;
    std::shared_ptr<pcp::storage::controllers::StorageControllers>
        storage_controllers;
    std::shared_ptr<pcp::federation::FederationClient> federation_client;
    std::shared_ptr<pcp::state::StateHandler> state_handler;
    std::shared_ptr<pcp::Notifier> notifier;
    std::shared_ptr<pcp::events::EventBuilderFactory> event_builder_factory;
    std::shared_ptr<pcp::http::BaseHttpClient> http_client;
    std::shared_ptr<pcp::module_api::SpamCheckerModuleApiCallbacks> spam_checker;
    std::shared_ptr<pcp::module_api::ThirdPartyEventRulesModuleApiCallbacks>
        third_party_event_rules;
    std::shared_ptr<pcp::replication::http::DeviceHandlerInterface> device_handler;

    // Кросс-обработчиковые зависимости (forward-declared, без циклов в заголовках).
    std::shared_ptr<FederationEventHandler> federation_event_handler;
    std::shared_ptr<EventAuthHandlerForFederationInterface> event_auth_handler;
    std::shared_ptr<EventCreationHandlerForFederationInterface>
        event_creation_handler;
    std::shared_ptr<RoomMemberHandlerForFederationInterface> room_member_handler;
    std::shared_ptr<WorkerLocksForFederationInterface> worker_locks;

    // Опциональная среда HTTP-репликации (для проксирования clean_room_for_join
    // и store_room_on_outlier_membership с воркеров на event writer).
    std::optional<pcp::replication::http::ReplicationRuntime>
        replication_runtime;

    // Запускать ли фоновую досинхронизацию partial-state комнат при старте
    // главного процесса (по умолчанию true, как в Synapse).
    bool resume_partial_state_sync_on_startup = true;

    // Запрашивать ли partial_state (faster joins / MSC3706) при /send_join.
    bool request_partial_state_on_join = true;
  };

  explicit FederationHandler(Dependencies deps);
  ~FederationHandler() override;

  FederationHandler(const FederationHandler&) = delete;
  FederationHandler& operator=(const FederationHandler&) = delete;

  // Останавливает фоновые задачи досинхронизации partial-state комнат.
  void shutdown();

  // --- Реализация pcp::federation::FederationHandlerInterface ---

  [[nodiscard]] std::vector<pcp::events::EventPtr> on_backfill_request(
      const std::string& origin,
      const std::string& room_id,
      const std::vector<std::string>& versions,
      std::int64_t limit) override;

  [[nodiscard]] std::vector<std::string> get_state_ids_for_pdu(
      const std::string& room_id,
      const std::string& event_id) override;

  [[nodiscard]] pcp::events::EventPtr get_persisted_pdu(
      const std::string& origin,
      const std::string& event_id) override;

  [[nodiscard]] pcp::events::EventPtr on_make_join_request(
      const std::string& origin,
      const std::string& room_id,
      const std::string& user_id) override;

  [[nodiscard]] pcp::events::EventPtr on_invite_request(
      const std::string& origin,
      const pcp::events::EventPtr& event,
      const pcp::api::RoomVersion& room_version) override;

  [[nodiscard]] pcp::events::EventPtr on_make_leave_request(
      const std::string& origin,
      const std::string& room_id,
      const std::string& user_id) override;

  [[nodiscard]] pcp::events::EventPtr on_make_knock_request(
      const std::string& origin,
      const std::string& room_id,
      const std::string& user_id) override;

  [[nodiscard]] std::vector<pcp::events::EventPtr> on_event_auth(
      const std::string& event_id,
      const std::string& room_id) override;

  [[nodiscard]] std::vector<pcp::events::EventPtr> on_get_missing_events(
      const std::string& origin,
      const std::string& room_id,
      const std::vector<std::string>& earliest_events,
      const std::vector<std::string>& latest_events,
      std::int64_t limit) override;

  [[nodiscard]] std::vector<pcp::events::EventPtr>
  on_get_missing_events_state_dag(
      const std::string& origin,
      const std::string& room_id,
      const std::vector<std::string>& earliest_events,
      const std::vector<std::string>& latest_events,
      std::int64_t limit) override;

  void exchange_third_party_invite(
      const std::string& sender_user_id,
      const std::string& target_user_id,
      const std::string& room_id,
      const pcp::Json& signed_dict) override;

  void on_exchange_third_party_invite_request(
      const std::string& origin,
      const std::string& room_id,
      const pcp::Json& event_dict) override;

  // --- Реализация pcp::replication::http::FederationHandlerInterface ---

  [[nodiscard]] std::pair<std::string, std::int64_t> do_invite_join(
      const std::vector<std::string>& remote_room_hosts,
      const std::string& room_id,
      const std::string& user_id,
      const pcp::Json& content) override;

  [[nodiscard]] std::pair<std::string, std::int64_t> do_knock(
      const std::vector<std::string>& remote_room_hosts,
      const std::string& room_id,
      const std::string& user_id,
      const pcp::Json& content) override;

  // --- Расширенный публичный API FederationHandler (synapse/handlers/federation.py) ---

  // Обрабатывает входящие /send_join, /send_leave и /send_knock с проверкой типа
  // членства и делегированием в FederationEventHandler::on_send_membership_event.
  [[nodiscard]] pcp::events::EventPersistencePair on_send_join_request(
      const std::string& origin, const pcp::events::EventPtr& event);

  [[nodiscard]] pcp::events::EventPersistencePair on_send_leave_request(
      const std::string& origin, const pcp::events::EventPtr& event);

  [[nodiscard]] pcp::events::EventPersistencePair on_send_knock_request(
      const std::string& origin, const pcp::events::EventPtr& event);

  // Выполняет прямую обратную дозагрузку (backfill) событий с сервера `dest`.
  [[nodiscard]] std::vector<pcp::events::EventPtr> backfill(
      const std::string& dest,
      const std::string& room_id,
      std::int64_t limit,
      const std::vector<std::string>& extremities);

  // При необходимости выполняет обратную дозагрузку истории комнаты до глубины
  // `current_depth`, если локальных событий недостаточно для удовлетворения `limit`.
  // Возвращает true, если были загружены и сохранены новые события.
  [[nodiscard]] bool maybe_backfill(
      const std::string& room_id,
      std::int64_t current_depth,
      std::int64_t limit);

  // Отправляет локально созданное приглашение удалённому серверу `target_host`,
  // обновляет подписи события ответом удалённого сервера и возвращает подписанное событие.
  [[nodiscard]] pcp::events::EventPtr send_invite(
      const std::string& target_host,
      const pcp::events::EventPtr& event,
      const pcp::events::EventContext& context);

  // Удалённо отклоняет приглашение (make_leave + send_leave) и сохраняет событие
  // как out-of-band membership outlier. Возвращает (event, stream_ordering).
  [[nodiscard]] std::pair<pcp::events::EventPtr, std::int64_t>
  do_remotely_reject_invite(
      const std::vector<std::string>& target_hosts,
      const std::string& room_id,
      const std::string& user_id,
      const pcp::Json& content = pcp::Json::object());

  // Возвращает (state_events, auth_chain_events) для комнаты в точке `event_id`.
  [[nodiscard]] std::pair<std::vector<pcp::events::EventPtr>,
                          std::vector<pcp::events::EventPtr>>
  get_state_for_room(const std::string& room_id, const std::string& event_id);

  // Возвращает (state_event_ids, auth_chain_event_ids) для комнаты в точке `event_id`.
  [[nodiscard]] std::pair<std::vector<std::string>, std::vector<std::string>>
  get_state_ids_for_room(const std::string& room_id,
                         const std::string& event_id);

  // Дополняет content["third_party_invite"]["display_name"] из события
  // m.room.third_party_invite в текущем состоянии комнаты.
  void add_display_name_to_third_party_invite(const std::string& room_id,
                                              pcp::Json& content);

  // Запрашивает оценку сложности комнаты (v1) у удалённых серверов для
  // проверки limit_remote_rooms (возвращает JSON-словарь {"v1": <double>} как в Synapse).
  [[nodiscard]] std::optional<pcp::Json> get_room_complexity(
      const std::vector<std::string>& remote_room_hosts,
      const std::string& room_id);

  // --- Разбор и валидация stripped state (MSC4311) ---

  // Минимальный разбор списка stripped state событий (только проверка структуры JSON).
  [[nodiscard]] static std::vector<pcp::events::StrippedStateEvent>
  _minimal_parse_stripped_room_state(
      const pcp::Json& raw_state,
      InvalidStrippedStateBehaviour invalid_behaviour);

  // Полный разбор, проверка размеров/идентификаторов и дедупликация stripped state
  // для invite_room_state и knock_room_state (с учётом MSC4311).
  [[nodiscard]] static std::vector<pcp::Json> _parse_stripped_room_state(
      const pcp::Json& raw_state,
      const pcp::api::RoomVersion& room_version,
      InvalidStrippedStateBehaviour invalid_behaviour);

  // --- Внутренние методы (открыты для тестов и прямого управления resync) ---

  [[nodiscard]] bool _maybe_backfill_inner(
      const std::string& room_id,
      std::int64_t current_depth,
      std::int64_t limit);

  // Обрабатывает очередь PDU, поступивших в комнату во время удалённого join.
  void _handle_queued_pdus(const std::string& room_id,
                           const std::vector<QueuedPdu>& pdus);

  // Строит и проверяет шаблон события членства для /make_{join,leave,knock}.
  [[nodiscard]] pcp::events::EventPtr _make_and_verify_event(
      const std::string& origin,
      const std::string& room_id,
      const std::string& user_id,
      const std::string& membership,
      const pcp::Json& content = pcp::Json::object());

  // Проверяет Ed25519-подпись блока `signed` 3PID-приглашения через OpenSSL EVP
  // с использованием публичного ключа (и при наличии — проверки key_validity_url).
  [[nodiscard]] bool _check_signature(
      const pcp::Json& signed_dict,
      const std::string& server_name,
      const std::string& public_key_b64,
      const std::optional<std::string>& key_validity_url = std::nullopt);

  // Проверяет, не отозван ли эфемерный ключ identity-сервера по key_validity_url.
  [[nodiscard]] bool _check_key_revocation(
      const std::string& key_validity_url,
      const std::string& public_key_b64);

  // Перезапускает досинхронизацию всех комнат, оставшихся в partial_state после рестарта.
  void _resume_partial_state_room_sync();

  // Регистрирует и запускает фоновую задачу досинхронизации одной partial-state комнаты.
  void _start_partial_state_room_sync(
      const std::string& room_id,
      const std::set<std::string>& servers_in_room,
      const std::optional<std::string>& joined_via);

  // Синхронно выполняет полную досинхронизацию partial-state комнаты до перехода
  // в полное состояние (вызывается из фоновой задачи _start_partial_state_room_sync).
  void _sync_partial_state_room(
      const std::string& room_id,
      const std::set<std::string>& servers_in_room,
      const std::optional<std::string>& joined_via);

  [[nodiscard]] bool is_mine_id(std::string_view entity_id) const noexcept;
  [[nodiscard]] bool is_mine_server_name(std::string_view host) const noexcept;

 private:
  // Проверяет, запрещён ли хост правилами m.room.server_acl комнаты.
  void check_server_acl_for_room(const std::string& room_id,
                                 const std::string& origin) const;

  // Вызывает clean_room_for_join локально либо через ReplicationCleanRoomRestServlet.
  void clean_room_for_join(const std::string& room_id);

  // Вызывает maybe_store_room_on_outlier_membership локально либо через репликацию.
  void store_room_on_outlier_membership(
      const std::string& room_id,
      const pcp::api::RoomVersion& room_version);

  // Возвращает ключ подписи сервера (из Dependencies или HomeServerConfig).
  [[nodiscard]] pcp::crypto::SigningKey resolve_signing_key() const;

  // Захватывает распределённую блокировку чтения-записи (worker_locks или локальный RWLock).
  [[nodiscard]] std::shared_ptr<void> acquire_rw_lock(
      std::string_view lock_name,
      const std::string& lock_key,
      bool write);

  // Проверяет обновление комнаты по predecessor/tombstone и переносит пользовательские данные.
  void maybe_transfer_room_state_on_upgrade(const std::string& room_id);

  // Фильтрует события для отправки удалённому серверу `origin` через pcp::filter_events_for_server.
  [[nodiscard]] std::vector<pcp::events::EventPtr> filter_events_for_remote_server(
      const std::string& origin,
      const std::vector<pcp::events::EventPtr>& events,
      bool redact = true,
      bool filter_out_erased_senders = true,
      bool filter_out_remote_partial_state_events = true,
      bool filter_by_server_acl = false) const;

  // Регистрирует и отслеживает фоновую задачу с гарантированным завершением в shutdown().
  void spawn_background_task(std::string desc, std::function<void()> task);

  Dependencies deps_;
  std::unique_ptr<pcp::util::SystemClock> owned_clock_;
  pcp::util::Clock* clock_ = nullptr;
  std::string server_name_;
  std::string instance_name_;

  // Клиенты репликации на event-writer воркеры.
  pcp::replication::http::ReplicationCleanRoomRestServlet::ClientFn
      clean_room_client_;
  pcp::replication::http::ReplicationStoreRoomOnOutlierMembershipRestServlet::
      ClientFn store_room_on_outlier_client_;

  // Линеаризаторы и локальные RW-блокировки (резерв при отсутствии worker_locks).
  pcp::util::Linearizer backfill_linearizer_;
  pcp::util::Linearizer is_partial_state_room_linearizer_;
  pcp::util::ReadWriteLock local_rw_lock_;

  // Множество комнат, для которых уже запущена фоновая досинхронизация partial state.
  mutable std::mutex partial_resync_mutex_;
  std::unordered_set<std::string> partial_state_resync_rooms_;

  // Управление жизненным циклом фоновых задач.
  std::shared_ptr<std::atomic<bool>> alive_ =
      std::make_shared<std::atomic<bool>>(true);
  mutable std::mutex bg_tasks_mutex_;
  std::vector<std::future<void>> bg_tasks_;
};

}  // namespace pcp::handlers
