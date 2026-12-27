#pragma once

// Сервер федерации Matrix, реестр EDU/Query, аутентификация X-Matrix,
// все HTTP-сервлеты Federation API v1/v2/unstable, прокси сервисов приложений
// (MSC4512) и TransportLayerServer.
// Перевод synapse/federation/federation_server.py и
// synapse/federation/transport/server/{_base.py,federation.py,appservice_proxy.py,__init__.py}
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/ratelimiting.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/api/urls.hpp"
#include "pcp/config/experimental_modules.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/crypto/event_signing.hpp"
#include "pcp/crypto/keyring.hpp"
#include "pcp/events/builder.hpp"
#include "pcp/events/event.hpp"
#include "pcp/federation/federation_client.hpp"
#include "pcp/http/client.hpp"
#include "pcp/http/server.hpp"
#include "pcp/http/servlet.hpp"
#include "pcp/http/site.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/notifier.hpp"
#include "pcp/state/acl.hpp"
#include "pcp/state/state_handler.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/databases/main/appservice_ips_lock.hpp"
#include "pcp/storage/databases/main/events_bg_updates.hpp"
#include "pcp/types/state.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/async_helpers.hpp"
#include "pcp/util/caches/deferred_cache.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"
#include "pcp/util/ratelimitutils.hpp"
#include "pcp/util/retryutils.hpp"

#include <atomic>
#include <cstddef>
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

namespace pcp::storage::main {
class DataStore;
}  // namespace pcp::storage::main

namespace pcp::storage::controllers {
class StateStorageController;
}  // namespace pcp::storage::controllers

namespace pcp::federation {

// ============================================================================
// Константы, перечисления и метрики сервера федерации
// ============================================================================

// Лимит одновременной обработки комнат / EDU внутри одной входящей транзакции.
inline constexpr std::size_t TRANSACTION_CONCURRENCY_LIMIT = 10;

// Имена распределённых блокировок воркеров (synapse/handlers/worker_lock.py).
inline constexpr std::string_view INBOUND_EVENT_HANDLING_LOCK_NAME =
    "federation_inbound_pdu";
inline constexpr std::string_view NEW_EVENT_DURING_PURGE_LOCK_NAME =
    "new_event_during_purge_lock";

// Константы таймаутов и миниатюр для медиа-сервлетов федерации (MSC3916).
inline constexpr std::int64_t DEFAULT_MAX_MEDIA_TIMEOUT_MS = 20000;
inline constexpr std::int64_t MAXIMUM_ALLOWED_MAX_MEDIA_TIMEOUT_MS = 60000;
inline constexpr std::string_view ANIMATED_THUMBNAIL_TYPE = "image/webp";

// Путь и нестабильный префикс MatrixRTC LiveKit (MSC4195).
inline constexpr std::string_view MATRIX_RTC_LIVEKIT_GET_TOKEN_PATH =
    "/rtc/livekit/get_token";
inline constexpr std::string_view FEDERATION_MSC4195_UNSTABLE_PREFIX =
    "/_matrix/federation/unstable/io.element.msc4195";

// Ошибка для LiveKit-запросов, когда локальный сервер не имеет собственного SFU.
[[nodiscard]] pcp::api::SynapseError no_local_sfu_error();

// Валидирует структуру ThirdPartyInviteSigned ({mxid, token, signatures}).
// Бросает std::invalid_argument при нарушении схемы.
void validate_third_party_invite_signed(const pcp::Json& signed_obj);

// Метрики Prometheus сервера федерации (синглтоны Майерса без SIOF).
[[nodiscard]] pcp::metrics::Counter& received_pdus_counter();
[[nodiscard]] pcp::metrics::Counter& received_edus_counter();
[[nodiscard]] pcp::metrics::Counter& received_queries_counter();
[[nodiscard]] pcp::metrics::Histogram& pdu_process_time_histogram();
[[nodiscard]] pcp::metrics::Gauge& last_received_pdu_ts_metric();

// ============================================================================
// Хелперы для partial_state send_join
// ============================================================================

// Вычисляет множество event_id состояния, возвращаемого при partial-state /send_join:
// все не-member события + текущее членство входящего пользователя + герои (если нет имени и алиаса).
[[nodiscard]] std::unordered_set<std::string> get_event_ids_for_partial_state_join(
    const pcp::events::EventBase& join_event,
    const pcp::types::StateMap<std::string>& prev_state_ids,
    const std::map<std::string, pcp::storage::MemberSummary>& summary);

// ============================================================================
// Абстрактные интерфейсы обработчиков и хранилища для FederationServer и сервлетов
// ============================================================================

// Интерфейс хранилища сервера федерации (расширяет FederationBaseStoreInterface).
class FederationServerStoreInterface : public FederationBaseStoreInterface {
 public:
  ~FederationServerStoreInterface() override = default;

  // --- Кэш ответов на входящие транзакции и retry timings ---

  [[nodiscard]] virtual std::optional<std::pair<int, pcp::Json>>
  get_received_txn_response(const std::string& transaction_id,
                            const std::string& origin) = 0;

  virtual void set_received_txn_response(const std::string& transaction_id,
                                         const std::string& origin,
                                         int code,
                                         const pcp::Json& response_dict) = 0;

  [[nodiscard]] virtual std::optional<pcp::util::DestinationRetryTimings>
  get_destination_retry_timings(const std::string& destination) = 0;

  virtual void set_destination_retry_timings(
      const std::string& destination,
      std::optional<std::int64_t> failure_ts,
      std::int64_t retry_last_ts,
      std::int64_t retry_interval) = 0;

  // --- Комнаты, события, цепочки авторизации и State DAG ---

  [[nodiscard]] virtual std::string get_room_version_id(
      const std::string& room_id) = 0;

  [[nodiscard]] virtual bool is_partial_state_room(const std::string& room_id) = 0;

  [[nodiscard]] virtual bool is_room_world_readable_or_publicly_joinable(
      const std::string& room_id) = 0;

  [[nodiscard]] virtual std::map<std::string, double> get_room_complexity(
      const std::string& room_id) = 0;

  [[nodiscard]] virtual std::vector<pcp::events::EventPtr> get_events_as_list(
      const std::vector<std::string>& event_ids) = 0;

  [[nodiscard]] virtual std::vector<pcp::events::EventPtr> get_auth_chain(
      const std::string& room_id,
      const std::vector<std::string>& event_ids) = 0;

  [[nodiscard]] virtual std::unordered_set<std::string> get_auth_chain_ids(
      const std::string& room_id,
      const std::vector<std::string>& event_ids) = 0;

  [[nodiscard]] virtual std::unordered_map<std::string, pcp::events::EventPtr>
  get_state_dag(const std::string& room_id,
                const std::unordered_set<std::string>& forward_extrems) = 0;

  [[nodiscard]] virtual std::vector<pcp::storage::main::ForwardExtremityInfo>
  get_forward_extremities_for_room(const std::string& room_id) = 0;

  [[nodiscard]] virtual std::vector<std::string>
  get_forward_extremities_for_room_at_stream_ordering(
      const std::string& room_id,
      std::int64_t stream_ordering) = 0;

  [[nodiscard]] virtual pcp::types::PersistedEventPosition get_position_for_event(
      const std::string& event_id) = 0;

  [[nodiscard]] virtual std::optional<std::string> get_event_id_for_timestamp(
      const std::string& room_id,
      std::int64_t timestamp,
      pcp::api::Direction direction) = 0;

  [[nodiscard]] virtual std::map<std::string, pcp::storage::MemberSummary>
  get_room_summary(const std::string& room_id) = 0;

  [[nodiscard]] virtual std::optional<std::string> get_user_id_for_open_id_token(
      const std::string& token, std::int64_t ts_now_ms) = 0;

  // --- Входящая staging-очередь федерации и распределённые блокировки ---

  virtual void insert_received_event_to_staging(
      const std::string& origin,
      const pcp::events::EventBase& event) = 0;

  [[nodiscard]] virtual std::optional<std::int64_t>
  remove_received_event_from_staging(const std::string& origin,
                                     const std::string& event_id) = 0;

  [[nodiscard]] virtual std::optional<std::pair<std::string, std::string>>
  get_next_staged_event_id_for_room(const std::string& room_id) = 0;

  [[nodiscard]] virtual std::optional<
      std::pair<std::string, pcp::events::EventPtr>>
  get_next_staged_event_for_room(const std::string& room_id,
                                 const pcp::api::RoomVersion& room_version) = 0;

  [[nodiscard]] virtual bool prune_staged_events_in_room(
      const std::string& room_id,
      const pcp::api::RoomVersion& room_version) = 0;

  [[nodiscard]] virtual std::vector<std::string>
  get_all_rooms_with_staged_incoming_events() = 0;

  [[nodiscard]] virtual std::shared_ptr<pcp::storage::main::Lock>
  try_acquire_lock(const std::string& lock_name,
                   const std::string& lock_key) = 0;

  // --- ACL и сервисы приложений ---

  [[nodiscard]] virtual std::optional<pcp::state::ServerAclEvaluator>
  get_server_acl_for_room(const std::string& room_id) = 0;

  [[nodiscard]] virtual std::vector<pcp::config::ApplicationService>
  get_app_services() const = 0;
};

// Адаптер поверх DataStore и StateStorageController для FederationServer и Authenticator.
class DataStoreFederationServerAdapter final
    : public FederationServerStoreInterface {
 public:
  DataStoreFederationServerAdapter(
      pcp::storage::main::DataStore& store,
      pcp::storage::controllers::StateStorageController* state_storage =
          nullptr) noexcept
      : store_(&store), state_storage_(state_storage) {}

  ~DataStoreFederationServerAdapter() override = default;

  [[nodiscard]] pcp::api::RoomVersion get_room_version(
      const std::string& room_id) override;
  [[nodiscard]] pcp::events::EventPtr get_event(
      const std::string& event_id,
      bool allow_rejected = false,
      bool allow_none = false) override;
  [[nodiscard]] std::unordered_map<std::string, pcp::events::EventPtr>
  get_events(const std::vector<std::string>& event_ids) override;
  void record_event_failed_pull_attempt(const std::string& room_id,
                                        const std::string& event_id,
                                        const std::string& cause) override;
  [[nodiscard]] std::vector<std::string>
  get_stripped_room_state_ids_from_event_context(
      const pcp::events::EventBase& event,
      const pcp::events::EventContext& context) override;

  [[nodiscard]] std::optional<std::pair<int, pcp::Json>>
  get_received_txn_response(const std::string& transaction_id,
                            const std::string& origin) override;
  void set_received_txn_response(const std::string& transaction_id,
                                 const std::string& origin,
                                 int code,
                                 const pcp::Json& response_dict) override;
  [[nodiscard]] std::optional<pcp::util::DestinationRetryTimings>
  get_destination_retry_timings(const std::string& destination) override;
  void set_destination_retry_timings(
      const std::string& destination,
      std::optional<std::int64_t> failure_ts,
      std::int64_t retry_last_ts,
      std::int64_t retry_interval) override;

  [[nodiscard]] std::string get_room_version_id(
      const std::string& room_id) override;
  [[nodiscard]] bool is_partial_state_room(const std::string& room_id) override;
  [[nodiscard]] bool is_room_world_readable_or_publicly_joinable(
      const std::string& room_id) override;
  [[nodiscard]] std::map<std::string, double> get_room_complexity(
      const std::string& room_id) override;
  [[nodiscard]] std::vector<pcp::events::EventPtr> get_events_as_list(
      const std::vector<std::string>& event_ids) override;
  [[nodiscard]] std::vector<pcp::events::EventPtr> get_auth_chain(
      const std::string& room_id,
      const std::vector<std::string>& event_ids) override;
  [[nodiscard]] std::unordered_set<std::string> get_auth_chain_ids(
      const std::string& room_id,
      const std::vector<std::string>& event_ids) override;
  [[nodiscard]] std::unordered_map<std::string, pcp::events::EventPtr>
  get_state_dag(const std::string& room_id,
                const std::unordered_set<std::string>& forward_extrems) override;
  [[nodiscard]] std::vector<pcp::storage::main::ForwardExtremityInfo>
  get_forward_extremities_for_room(const std::string& room_id) override;
  [[nodiscard]] std::vector<std::string>
  get_forward_extremities_for_room_at_stream_ordering(
      const std::string& room_id,
      std::int64_t stream_ordering) override;
  [[nodiscard]] pcp::types::PersistedEventPosition get_position_for_event(
      const std::string& event_id) override;
  [[nodiscard]] std::optional<std::string> get_event_id_for_timestamp(
      const std::string& room_id,
      std::int64_t timestamp,
      pcp::api::Direction direction) override;
  [[nodiscard]] std::map<std::string, pcp::storage::MemberSummary>
  get_room_summary(const std::string& room_id) override;
  [[nodiscard]] std::optional<std::string> get_user_id_for_open_id_token(
      const std::string& token, std::int64_t ts_now_ms) override;

  void insert_received_event_to_staging(
      const std::string& origin,
      const pcp::events::EventBase& event) override;
  [[nodiscard]] std::optional<std::int64_t> remove_received_event_from_staging(
      const std::string& origin,
      const std::string& event_id) override;
  [[nodiscard]] std::optional<std::pair<std::string, std::string>>
  get_next_staged_event_id_for_room(const std::string& room_id) override;
  [[nodiscard]] std::optional<std::pair<std::string, pcp::events::EventPtr>>
  get_next_staged_event_for_room(
      const std::string& room_id,
      const pcp::api::RoomVersion& room_version) override;
  [[nodiscard]] bool prune_staged_events_in_room(
      const std::string& room_id,
      const pcp::api::RoomVersion& room_version) override;
  [[nodiscard]] std::vector<std::string>
  get_all_rooms_with_staged_incoming_events() override;
  [[nodiscard]] std::shared_ptr<pcp::storage::main::Lock> try_acquire_lock(
      const std::string& lock_name,
      const std::string& lock_key) override;

  [[nodiscard]] std::optional<pcp::state::ServerAclEvaluator>
  get_server_acl_for_room(const std::string& room_id) override;
  [[nodiscard]] std::vector<pcp::config::ApplicationService> get_app_services()
      const override;

 private:
  pcp::storage::main::DataStore* store_ = nullptr;
  pcp::storage::controllers::StateStorageController* state_storage_ = nullptr;
};

// Интерфейс проверки спама для отбрасывания входящих федеративных событий
// (should_drop_federated_event из SpamCheckerModuleCallbacks).
class FederationServerSpamCheckerInterface {
 public:
  virtual ~FederationServerSpamCheckerInterface() = default;

  // Возвращает true, если входящее федеративное событие должно быть отброшено.
  [[nodiscard]] virtual bool should_drop_federated_event(
      const pcp::events::EventBase& event) {
    return false;
  }
};

// Интерфейс основного обработчика федеративных операций (FederationHandler).
class FederationHandlerInterface {
 public:
  virtual ~FederationHandlerInterface() = default;

  [[nodiscard]] virtual std::vector<pcp::events::EventPtr> on_backfill_request(
      const std::string& origin,
      const std::string& room_id,
      const std::vector<std::string>& versions,
      std::int64_t limit) = 0;

  [[nodiscard]] virtual std::vector<std::string> get_state_ids_for_pdu(
      const std::string& room_id,
      const std::string& event_id) = 0;

  [[nodiscard]] virtual pcp::events::EventPtr get_persisted_pdu(
      const std::string& origin,
      const std::string& event_id) = 0;

  [[nodiscard]] virtual pcp::events::EventPtr on_make_join_request(
      const std::string& origin,
      const std::string& room_id,
      const std::string& user_id) = 0;

  [[nodiscard]] virtual pcp::events::EventPtr on_invite_request(
      const std::string& origin,
      const pcp::events::EventPtr& event,
      const pcp::api::RoomVersion& room_version) = 0;

  [[nodiscard]] virtual pcp::events::EventPtr on_make_leave_request(
      const std::string& origin,
      const std::string& room_id,
      const std::string& user_id) = 0;

  [[nodiscard]] virtual pcp::events::EventPtr on_make_knock_request(
      const std::string& origin,
      const std::string& room_id,
      const std::string& user_id) = 0;

  [[nodiscard]] virtual std::vector<pcp::events::EventPtr> on_event_auth(
      const std::string& event_id,
      const std::string& room_id) = 0;

  [[nodiscard]] virtual std::vector<pcp::events::EventPtr>
  on_get_missing_events(const std::string& origin,
                        const std::string& room_id,
                        const std::vector<std::string>& earliest_events,
                        const std::vector<std::string>& latest_events,
                        std::int64_t limit) = 0;

  [[nodiscard]] virtual std::vector<pcp::events::EventPtr>
  on_get_missing_events_state_dag(
      const std::string& origin,
      const std::string& room_id,
      const std::vector<std::string>& earliest_events,
      const std::vector<std::string>& latest_events,
      std::int64_t limit) = 0;

  virtual void exchange_third_party_invite(
      const std::string& sender_user_id,
      const std::string& target_user_id,
      const std::string& room_id,
      const pcp::Json& signed_dict) = 0;

  virtual void on_exchange_third_party_invite_request(
      const std::string& origin,
      const std::string& room_id,
      const pcp::Json& event_dict) = 0;
};

// Интерфейс обработчика входящих событий федерации (FederationEventHandler).
class FederationEventHandlerInterface {
 public:
  virtual ~FederationEventHandlerInterface() = default;

  [[nodiscard]] virtual pcp::events::EventPersistencePair
  on_send_membership_event(const std::string& origin,
                           const pcp::events::EventPtr& event) = 0;

  virtual void on_receive_pdu(const std::string& origin,
                              const pcp::events::EventPtr& event) = 0;
};

// Интерфейс обработчика авторизации событий (EventAuthHandler).
class EventAuthHandlerInterface {
 public:
  virtual ~EventAuthHandlerInterface() = default;

  virtual void assert_host_in_room(const std::string& room_id,
                                   const std::string& host) = 0;
};

// Интерфейс создания служебного dummy-события после send_join (EventCreationHandler).
class EventCreationHandlerInterface {
 public:
  virtual ~EventCreationHandlerInterface() = default;

  virtual void send_dummy_event_after_room_join(const std::string& room_id) = 0;
};

// Интерфейс обработчика устройств пользователя (DeviceHandler).
class DeviceHandlerInterface {
 public:
  virtual ~DeviceHandlerInterface() = default;

  [[nodiscard]] virtual pcp::Json on_federation_query_user_devices(
      const std::string& user_id) = 0;
};

// Запрос на получение одноразовых ключей: (user_id, device_id, algorithm, count).
struct OneTimeKeyClaimItem {
  std::string user_id;
  std::string device_id;
  std::string algorithm;
  std::int64_t count = 1;
};

// Интерфейс обработчика ключей E2EE (E2EKeysHandler).
class E2EKeysHandlerInterface {
 public:
  virtual ~E2EKeysHandlerInterface() = default;

  // Возвращает список словарей вида {user_id: {device_id: {key_id: key_json}}}.
  [[nodiscard]] virtual std::vector<pcp::Json> claim_local_one_time_keys(
      const std::vector<OneTimeKeyClaimItem>& query,
      bool always_include_fallback_keys) = 0;
};

// Псевдоним модульных колбэков доставки событий федерации (из sender.hpp).
using FederationCallbacksInterface = FederationModuleCallbacksInterface;

// Интерфейс распределённых read/write блокировок воркеров (WorkerLocksHandler).
class WorkerLocksHandlerInterface {
 public:
  virtual ~WorkerLocksHandlerInterface() = default;

  [[nodiscard]] virtual pcp::storage::main::ScopedLock acquire_read_write_lock(
      const std::string& lock_name,
      const std::string& lock_key,
      bool write) = 0;
};

// Интерфейс каталога публичных комнат (RoomListHandler).
class RoomListHandlerInterface {
 public:
  virtual ~RoomListHandlerInterface() = default;

  [[nodiscard]] virtual pcp::Json get_local_public_room_list(
      std::optional<std::int64_t> limit,
      const std::optional<std::string>& since_token,
      const std::optional<pcp::Json>& search_filter = std::nullopt,
      const std::optional<pcp::types::ThirdPartyInstanceID>& network_tuple =
          std::nullopt,
      const std::optional<std::string>& from_federation_origin =
          std::nullopt) = 0;
};

// Интерфейс сводки и иерархии пространств (RoomSummaryHandler).
class RoomSummaryHandlerInterface {
 public:
  virtual ~RoomSummaryHandlerInterface() = default;

  [[nodiscard]] virtual pcp::Json get_federation_hierarchy(
      const std::string& origin,
      const std::string& room_id,
      bool suggested_only) = 0;
};

// Интерфейс проверки статуса учётных записей (MSC3720 / AccountHandler).
class AccountHandlerInterface {
 public:
  virtual ~AccountHandlerInterface() = default;

  // Возвращает (account_statuses_dict, failures_list).
  [[nodiscard]] virtual std::pair<pcp::Json, std::vector<std::string>>
  get_account_statuses(const std::vector<std::string>& user_ids,
                       bool allow_remote) = 0;
};

// Интерфейс медиа-репозитория для федеративных сервлетов /media/download и /media/thumbnail.
class FederationMediaRepositoryInterface {
 public:
  virtual ~FederationMediaRepositoryInterface() = default;

  virtual void get_local_media(pcp::http::SynapseRequest& request,
                               const std::string& media_id,
                               const std::optional<std::string>& file_name,
                               std::int64_t max_timeout_ms,
                               bool federation) = 0;

  virtual void select_or_generate_local_thumbnail(
      pcp::http::SynapseRequest& request,
      const std::string& media_id,
      std::int64_t width,
      std::int64_t height,
      const std::string& method,
      const std::string& m_type,
      std::int64_t max_timeout_ms,
      bool federation,
      bool animated) = 0;

  virtual void respond_local_thumbnail(pcp::http::SynapseRequest& request,
                                       const std::string& media_id,
                                       std::int64_t width,
                                       std::int64_t height,
                                       const std::string& method,
                                       const std::string& m_type,
                                       std::int64_t max_timeout_ms,
                                       bool federation) = 0;

  virtual void mark_recently_accessed(
      const std::optional<std::string>& server_name,
      const std::string& media_id) = 0;
};

// ============================================================================
// FederationHandlerRegistry (synapse/federation/federation_server.py:1647)
// ============================================================================

// Реестр обработчиков входящих EDU и Query по федерации с поддержкой
// маршрутизации EDU между воркерами через репликацию.
class FederationHandlerRegistry {
 public:
  using EduHandlerFn =
      std::function<void(const std::string& origin, const pcp::Json& content)>;
  using QueryHandlerFn =
      std::function<pcp::Json(const std::map<std::string, std::string>& args)>;
  using SendEduReplicationFn =
      std::function<void(const std::string& instance_name,
                         const std::string& edu_type,
                         const std::string& origin,
                         const pcp::Json& content)>;

  FederationHandlerRegistry(const pcp::config::HomeServerConfig& config,
                            pcp::util::Clock& clock,
                            std::string instance_name = "master",
                            SendEduReplicationFn send_edu_fn = {});

  void register_edu_handler(const std::string& edu_type, EduHandlerFn handler);
  void register_query_handler(const std::string& query_type,
                              QueryHandlerFn handler);
  void register_instances_for_edu(const std::string& edu_type,
                                  std::vector<std::string> instance_names);

  void on_edu(const std::string& edu_type,
              const std::string& origin,
              const pcp::Json& content);

  [[nodiscard]] pcp::Json on_query(
      const std::string& query_type,
      const std::map<std::string, std::string>& args);

 private:
  const pcp::config::HomeServerConfig* config_ = nullptr;
  pcp::util::Clock* clock_ = nullptr;
  std::string instance_name_;
  SendEduReplicationFn send_edu_fn_;

  mutable std::mutex mutex_;
  std::unordered_map<std::string, EduHandlerFn> edu_handlers_;
  std::unordered_map<std::string, QueryHandlerFn> query_handlers_;
  std::unordered_map<std::string, std::vector<std::string>> edu_type_to_instance_;
};

// ============================================================================
// FederationServer (synapse/federation/federation_server.py:139)
// ============================================================================

class FederationServer : public FederationBase {
 public:
  using IsMineUserFn = std::function<bool(const pcp::types::UserID&)>;
  using EventCreationHandlerProvider =
      std::function<EventCreationHandlerInterface*()>;

  struct Dependencies {
    FederationBaseDependencies base;
    const pcp::config::HomeServerConfig* config = nullptr;
    pcp::crypto::SigningKey signing_key;
    IsMineUserFn is_mine_user;
    // Опциональный адаптер/мок хранилища; если nullptr, создаётся
    // DataStoreFederationServerAdapter поверх base.store и base.storage_controllers.
    FederationServerStoreInterface* server_store = nullptr;
    FederationServerSpamCheckerInterface* server_spam_checker = nullptr;
    FederationHandlerInterface* handler = nullptr;
    FederationEventHandlerInterface* federation_event_handler = nullptr;
    pcp::state::StateHandler* state_handler = nullptr;
    EventAuthHandlerInterface* event_auth_handler = nullptr;
    pcp::api::Ratelimiter* join_rate_per_room_limiter = nullptr;
    E2EKeysHandlerInterface* e2e_keys_handler = nullptr;
    DeviceHandlerInterface* device_handler = nullptr;
    WorkerLocksHandlerInterface* worker_lock_handler = nullptr;
    FederationCallbacksInterface* federation_callbacks = nullptr;
    FederationHandlerRegistry* registry = nullptr;
    RoomListHandlerInterface* room_list_handler = nullptr;
    RoomSummaryHandlerInterface* room_summary_handler = nullptr;
    EventCreationHandlerProvider event_creation_handler_provider;
  };

  explicit FederationServer(Dependencies deps);
  ~FederationServer() override;

  FederationServer(const FederationServer&) = delete;
  FederationServer& operator=(const FederationServer&) = delete;

  // --- Обработчики всех входящих федеративных запросов ---

  [[nodiscard]] std::pair<int, pcp::Json> on_backfill_request(
      const std::string& origin,
      const std::string& room_id,
      const std::vector<std::string>& versions,
      std::int64_t limit);

  [[nodiscard]] std::pair<int, pcp::Json> on_timestamp_to_event_request(
      const std::string& origin,
      const std::string& room_id,
      std::int64_t timestamp,
      pcp::api::Direction direction);

  // Псевдоним для on_timestamp_to_event_request.
  [[nodiscard]] std::pair<int, pcp::Json> on_timestamp_to_event(
      const std::string& origin,
      const std::string& room_id,
      std::int64_t timestamp,
      pcp::api::Direction direction) {
    return on_timestamp_to_event_request(origin, room_id, timestamp, direction);
  }

  [[nodiscard]] std::pair<int, pcp::Json> on_incoming_transaction(
      const std::string& origin,
      const std::string& transaction_id,
      const std::string& destination,
      const pcp::Json& transaction_data);

  [[nodiscard]] std::pair<int, pcp::Json> on_room_state_request(
      const std::string& origin,
      const std::string& room_id,
      const std::string& event_id);

  // Псевдоним для on_room_state_request.
  [[nodiscard]] std::pair<int, pcp::Json> on_state_request(
      const std::string& origin,
      const std::string& room_id,
      const std::string& event_id) {
    return on_room_state_request(origin, room_id, event_id);
  }

  [[nodiscard]] std::pair<int, pcp::Json> on_state_ids_request(
      const std::string& origin,
      const std::string& room_id,
      const std::string& event_id);

  [[nodiscard]] std::pair<int, pcp::Json> on_pdu_request(
      const std::string& origin,
      const std::string& event_id);

  [[nodiscard]] std::pair<int, pcp::Json> on_query_request(
      const std::string& query_type,
      const std::map<std::string, std::string>& args);

  [[nodiscard]] pcp::Json on_get_extremities_request(
      const std::string& origin,
      const std::string& room_id);

  [[nodiscard]] pcp::Json on_make_join_request(
      const std::string& origin,
      const std::string& room_id,
      const std::string& user_id,
      const std::vector<std::string>& supported_versions);

  [[nodiscard]] pcp::Json on_invite_request(
      const std::string& origin,
      const std::string& expected_room_id,
      const std::string& expected_event_id,
      const pcp::Json& event_json,
      const std::string& room_version_id);

  [[nodiscard]] pcp::Json on_send_join_request(
      const std::string& origin,
      const pcp::Json& content,
      const std::string& room_id,
      bool caller_supports_partial_state = false);

  [[nodiscard]] pcp::Json on_make_leave_request(
      const std::string& origin,
      const std::string& room_id,
      const std::string& user_id);

  [[nodiscard]] pcp::Json on_send_leave_request(
      const std::string& origin,
      const pcp::Json& content,
      const std::string& room_id);

  [[nodiscard]] pcp::Json on_make_knock_request(
      const std::string& origin,
      const std::string& room_id,
      const std::string& user_id,
      const std::vector<std::string>& supported_versions);

  [[nodiscard]] pcp::Json on_send_knock_request(
      const std::string& origin,
      const pcp::Json& content,
      const std::string& room_id);

  [[nodiscard]] std::pair<int, pcp::Json> on_event_auth(
      const std::string& origin,
      const std::string& room_id,
      const std::string& event_id);

  [[nodiscard]] std::pair<int, pcp::Json> on_query_client_keys(
      const std::string& origin,
      const pcp::Json& content);

  [[nodiscard]] std::pair<int, pcp::Json> on_query_user_devices(
      const std::string& origin,
      const std::string& user_id);

  [[nodiscard]] pcp::Json on_claim_client_keys(
      const std::vector<OneTimeKeyClaimItem>& query,
      bool always_include_fallback_keys);

  [[nodiscard]] pcp::Json on_get_missing_events(
      const std::string& origin,
      const std::string& room_id,
      const std::vector<std::string>& earliest_events,
      const std::vector<std::string>& latest_events,
      std::int64_t limit,
      bool walk_state_dag = false);

  [[nodiscard]] std::optional<std::string> on_openid_userinfo(
      const std::string& token);

  [[nodiscard]] std::pair<int, pcp::Json> on_public_rooms_requested(
      const std::string& origin,
      std::optional<std::int64_t> limit = std::nullopt,
      const std::optional<std::string>& since_token = std::nullopt,
      const std::optional<pcp::Json>& search_filter = std::nullopt,
      bool include_all_networks = false,
      const std::optional<std::string>& third_party_instance_id = std::nullopt);

  [[nodiscard]] std::pair<int, pcp::Json> on_get_room_hierarchy(
      const std::string& origin,
      const std::string& room_id,
      bool suggested_only = false);

  void exchange_third_party_invite(const std::string& sender_user_id,
                                   const std::string& target_user_id,
                                   const std::string& room_id,
                                   const pcp::Json& signed_dict);

  void on_exchange_third_party_invite_request(const std::string& origin,
                                              const std::string& room_id,
                                              const pcp::Json& event_dict);

  // Проверяет, разрешён ли сервер server_name (без порта) согласно m.room.server_acl.
  // При запрете бросает AuthError(403, "Server is banned from room").
  void check_server_matches_acl(const std::string& server_name,
                                const std::string& room_id);

  // Запускает обработку отложенных событий из таблицы staging.
  void handle_old_staged_events();

  [[nodiscard]] FederationHandlerRegistry* registry() const noexcept {
    return registry_;
  }
  [[nodiscard]] TransactionActions& transaction_actions() noexcept {
    return transaction_actions_;
  }
  [[nodiscard]] const TransactionActions& transaction_actions() const noexcept {
    return transaction_actions_;
  }

 private:
  void assert_not_state_dag_room(const std::string& room_id,
                                 std::string_view endpoint);

  [[nodiscard]] std::pair<int, pcp::Json> on_incoming_transaction_inner(
      const std::string& origin,
      const Transaction& transaction,
      std::int64_t request_time);

  [[nodiscard]] std::pair<int, pcp::Json> handle_incoming_transaction(
      const std::string& origin,
      const Transaction& transaction,
      std::int64_t request_time);

  [[nodiscard]] pcp::Json handle_pdus_in_txn(const std::string& origin,
                                             const Transaction& transaction,
                                             std::int64_t request_time);

  void handle_edus_in_txn(const std::string& origin,
                          const Transaction& transaction);

  [[nodiscard]] pcp::Json on_state_ids_request_compute(
      const std::string& room_id,
      const std::string& event_id);

  [[nodiscard]] pcp::Json on_context_state_request_compute(
      const std::string& room_id,
      const std::string& event_id);

  [[nodiscard]] std::pair<pcp::Json, std::vector<pcp::events::EventPtr>>
  on_context_state_request_compute_with_events(const std::string& room_id,
                                               const std::string& event_id);

  [[nodiscard]] pcp::events::EventPersistencePair on_send_membership_event(
      const std::string& origin,
      const pcp::Json& content,
      std::string_view membership_type,
      const std::string& room_id);

  [[nodiscard]] pcp::Json transaction_dict_from_pdus(
      const std::vector<pcp::events::EventPtr>& pdu_list) const;

  void handle_received_pdu(const std::string& origin,
                           const pcp::events::EventPtr& pdu);

  [[nodiscard]] std::optional<std::pair<std::string, pcp::events::EventPtr>>
  get_next_nonspam_staged_event_for_room(
      const std::string& room_id,
      const pcp::api::RoomVersion& room_version);

  void process_incoming_pdus_in_room_inner(
      const std::string& room_id,
      const pcp::api::RoomVersion& room_version,
      std::shared_ptr<pcp::storage::main::Lock> lock,
      std::optional<std::string> latest_origin = std::nullopt,
      pcp::events::EventPtr latest_event = nullptr);

  [[nodiscard]] static std::string linearizer_key(const std::string& origin,
                                                  const std::string& room_id);

  const pcp::config::HomeServerConfig* config_ = nullptr;
  pcp::crypto::SigningKey signing_key_;
  IsMineUserFn is_mine_user_;

  std::unique_ptr<DataStoreFederationServerAdapter> owned_server_store_;
  FederationServerStoreInterface* server_store_ = nullptr;
  FederationServerSpamCheckerInterface* server_spam_checker_ = nullptr;
  FederationHandlerInterface* handler_ = nullptr;
  FederationEventHandlerInterface* federation_event_handler_ = nullptr;
  pcp::state::StateHandler* state_handler_ = nullptr;
  EventAuthHandlerInterface* event_auth_handler_ = nullptr;
  pcp::api::Ratelimiter* join_rate_per_room_limiter_ = nullptr;
  E2EKeysHandlerInterface* e2e_keys_handler_ = nullptr;
  DeviceHandlerInterface* device_handler_ = nullptr;
  WorkerLocksHandlerInterface* worker_lock_handler_ = nullptr;
  FederationCallbacksInterface* federation_callbacks_ = nullptr;
  FederationHandlerRegistry* registry_ = nullptr;
  RoomListHandlerInterface* room_list_handler_ = nullptr;
  RoomSummaryHandlerInterface* room_summary_handler_ = nullptr;
  EventCreationHandlerProvider event_creation_handler_provider_;

  TransactionActions transaction_actions_;
  pcp::util::Linearizer server_linearizer_;

  mutable std::mutex active_txn_mutex_;
  std::unordered_map<std::string, std::string> active_transactions_;

  pcp::util::caches::ResponseCache<std::pair<std::string, std::string>,
                                   std::pair<int, pcp::Json>>
      transaction_resp_cache_;
  pcp::util::caches::ResponseCache<std::pair<std::string, std::string>, pcp::Json>
      state_resp_cache_;
  pcp::util::caches::ResponseCache<std::pair<std::string, std::string>, pcp::Json>
      state_ids_resp_cache_;

  std::set<std::string> federation_metrics_domains_;
  std::atomic<bool> started_handling_of_staged_events_{false};
  std::shared_ptr<std::atomic<bool>> alive_ =
      std::make_shared<std::atomic<bool>>(true);
  std::shared_ptr<pcp::util::LoopingCall> staged_events_loop_;
};

// ============================================================================
// Аутентификация входящих запросов федерации (X-Matrix) и BaseFederationServlet
// (перевод synapse/federation/transport/server/_base.py)
// ============================================================================

class AuthenticationError : public pcp::api::SynapseError {
 public:
  using pcp::api::SynapseError::SynapseError;
};

class NoAuthenticationError : public AuthenticationError {
 public:
  using AuthenticationError::AuthenticationError;
};

// Разобранные поля заголовка `Authorization: X-Matrix ...`.
struct ParsedAuthHeader {
  std::string origin;
  std::string key;
  std::string sig;
  std::optional<std::string> destination;

  [[nodiscard]] bool operator==(const ParsedAuthHeader& other) const = default;
};

// Разбирает заголовок `Authorization: X-Matrix origin=...,key=...,sig=...[,destination=...]`.
// Выбрасывает AuthenticationError(400, "Malformed Authorization header", M_UNAUTHORIZED).
[[nodiscard]] ParsedAuthHeader parse_auth_header(std::string_view header_value);

// Проверяет X-Matrix подписи входящих федеративных запросов через Keyring.
class Authenticator {
 public:
  using IsMineServerNameFn = std::function<bool(std::string_view)>;
  using SendRemoteServerUpFn = std::function<void(const std::string& origin)>;

  struct Dependencies {
    const pcp::config::HomeServerConfig* config = nullptr;
    pcp::util::Clock* clock = nullptr;
    pcp::crypto::Keyring* keyring = nullptr;
    FederationServerStoreInterface* store = nullptr;
    pcp::Notifier* notifier = nullptr;
    IsMineServerNameFn is_mine_server_name;
    SendRemoteServerUpFn send_replication_remote_server_up;
  };

  explicit Authenticator(Dependencies deps);

  // Проверяет заголовок Authorization: X-Matrix, whitelist и подпись через Keyring.
  // При успехе выставляет request.set_requester(origin) и сбрасывает retry timings.
  [[nodiscard]] std::string authenticate_request(
      pcp::http::SynapseRequest& request,
      const std::optional<pcp::Json>& content);

  // Сбрасывает тайминги backoff для ожившего удалённого сервера и уведомляет Notifier.
  void reset_retry_timings(const std::string& origin);

 private:
  pcp::util::Clock* clock_ = nullptr;
  pcp::crypto::Keyring* keyring_ = nullptr;
  std::string server_name_;
  IsMineServerNameFn is_mine_server_name_;
  FederationServerStoreInterface* store_ = nullptr;
  std::optional<std::set<std::string>> federation_domain_whitelist_;
  pcp::Notifier* notifier_ = nullptr;
  SendRemoteServerUpFn send_replication_remote_server_up_;
};

// Контекст всех зависимостей, передаваемых при регистрации федеративных сервлетов.
struct FederationServletContext {
  const pcp::config::HomeServerConfig* config = nullptr;
  pcp::util::Clock* clock = nullptr;
  std::string server_name;
  FederationServer* federation_server = nullptr;
  FederationServerStoreInterface* store = nullptr;
  RoomListHandlerInterface* room_list_handler = nullptr;
  RoomSummaryHandlerInterface* room_summary_handler = nullptr;
  AccountHandlerInterface* account_handler = nullptr;
  FederationMediaRepositoryInterface* media_repository = nullptr;
  pcp::http::HttpAgent* appservice_proxy_agent = nullptr;
};

// Базовый класс федеративного HTTP-сервлета
// (перевод BaseFederationServlet из synapse/federation/transport/server/_base.py).
class BaseFederationServlet
    : public std::enable_shared_from_this<BaseFederationServlet> {
 public:
  BaseFederationServlet(const FederationServletContext& ctx,
                        Authenticator& authenticator,
                        pcp::util::FederationRateLimiter& ratelimiter,
                        std::string server_name);

  virtual ~BaseFederationServlet() = default;

  [[nodiscard]] virtual std::string path() const = 0;
  [[nodiscard]] virtual std::string prefix() const {
    return std::string(pcp::api::FEDERATION_V1_PREFIX);
  }
  [[nodiscard]] virtual bool require_auth() const noexcept { return true; }
  [[nodiscard]] virtual bool ratelimit() const noexcept { return true; }
  [[nodiscard]] virtual std::string category() const {
    return "Federation requests";
  }
  [[nodiscard]] virtual std::string servlet_name() const = 0;
  [[nodiscard]] virtual std::vector<std::string> supported_methods() const = 0;

  // Возвращает true для медиа-сервлетов, которым вместо query передаётся SynapseRequest&.
  [[nodiscard]] virtual bool passes_raw_request() const noexcept { return false; }

  // Помечает, что обработчик объявлен отменяемым (в федерации пока запрещено).
  [[nodiscard]] virtual bool is_cancellable(
      std::string_view /*method*/) const noexcept {
    return false;
  }

  // Обработчики HTTP-методов (переопределяются в конкретных сервлетах).
  virtual pcp::http::ServletResult on_GET(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args);

  virtual pcp::http::ServletResult on_PUT(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args);

  virtual pcp::http::ServletResult on_POST(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args);

  // Специализированный обработчик GET для медиа-сервлетов с прямым доступом к SynapseRequest.
  virtual pcp::http::ServletResult on_GET_raw(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      pcp::http::SynapseRequest& request,
      const pcp::http::PathCaptures& path_args);

  // Регистрирует все поддерживаемые HTTP-методы сервлета на HttpServer.
  void register_servlet(pcp::http::HttpServer& server);

 protected:
  pcp::http::ServletCallback wrap_method(std::string method);

  FederationServletContext ctx_;
  Authenticator* authenticator_ = nullptr;
  pcp::util::FederationRateLimiter* ratelimiter_ = nullptr;
  std::string server_name_;
};

// Базовый класс сервлетов, обращающихся к FederationServer.
class BaseFederationServerServlet : public BaseFederationServlet {
 public:
  BaseFederationServerServlet(const FederationServletContext& ctx,
                              Authenticator& authenticator,
                              pcp::util::FederationRateLimiter& ratelimiter,
                              std::string server_name);

 protected:
  FederationServer* handler_ = nullptr;
};

// ============================================================================
// Все федеративные HTTP-сервлеты v1, v2 и unstable
// (перевод synapse/federation/transport/server/federation.py и __init__.py)
// ============================================================================

class FederationSendServlet final : public BaseFederationServerServlet {
 public:
  using BaseFederationServerServlet::BaseFederationServerServlet;
  [[nodiscard]] std::string path() const override {
    return "/send/(?P<transaction_id>[^/]*)/?";
  }
  [[nodiscard]] std::string category() const override {
    return "Inbound federation transaction request";
  }
  [[nodiscard]] bool ratelimit() const noexcept override { return false; }
  [[nodiscard]] std::string servlet_name() const override {
    return "FederationSendServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"PUT"};
  }
  pcp::http::ServletResult on_PUT(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

class FederationEventServlet final : public BaseFederationServerServlet {
 public:
  using BaseFederationServerServlet::BaseFederationServerServlet;
  [[nodiscard]] std::string path() const override {
    return "/event/(?P<event_id>[^/]*)/?";
  }
  [[nodiscard]] std::string servlet_name() const override {
    return "FederationEventServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }
  pcp::http::ServletResult on_GET(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

class FederationStateV1Servlet final : public BaseFederationServerServlet {
 public:
  using BaseFederationServerServlet::BaseFederationServerServlet;
  [[nodiscard]] std::string path() const override {
    return "/state/(?P<room_id>[^/]*)/?";
  }
  [[nodiscard]] std::string servlet_name() const override {
    return "FederationStateV1Servlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }
  pcp::http::ServletResult on_GET(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

class FederationStateIdsServlet final : public BaseFederationServerServlet {
 public:
  using BaseFederationServerServlet::BaseFederationServerServlet;
  [[nodiscard]] std::string path() const override {
    return "/state_ids/(?P<room_id>[^/]*)/?";
  }
  [[nodiscard]] std::string servlet_name() const override {
    return "FederationStateIdsServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }
  pcp::http::ServletResult on_GET(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

class FederationBackfillServlet final : public BaseFederationServerServlet {
 public:
  using BaseFederationServerServlet::BaseFederationServerServlet;
  [[nodiscard]] std::string path() const override {
    return "/backfill/(?P<room_id>[^/]*)/?";
  }
  [[nodiscard]] std::string servlet_name() const override {
    return "FederationBackfillServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }
  pcp::http::ServletResult on_GET(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

class FederationTimestampLookupServlet final : public BaseFederationServerServlet {
 public:
  using BaseFederationServerServlet::BaseFederationServerServlet;
  [[nodiscard]] std::string path() const override {
    return "/timestamp_to_event/(?P<room_id>[^/]*)/?";
  }
  [[nodiscard]] std::string servlet_name() const override {
    return "FederationTimestampLookupServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }
  pcp::http::ServletResult on_GET(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

class FederationQueryServlet final : public BaseFederationServerServlet {
 public:
  using BaseFederationServerServlet::BaseFederationServerServlet;
  [[nodiscard]] std::string path() const override {
    return "/query/(?P<query_type>[^/]*)";
  }
  [[nodiscard]] std::string servlet_name() const override {
    return "FederationQueryServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }
  pcp::http::ServletResult on_GET(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

class FederationUnstableGetExtremitiesServlet final
    : public BaseFederationServerServlet {
 public:
  using BaseFederationServerServlet::BaseFederationServerServlet;
  [[nodiscard]] std::string prefix() const override {
    return std::string(pcp::api::FEDERATION_UNSTABLE_PREFIX) +
           "/org.matrix.msc4370";
  }
  [[nodiscard]] std::string path() const override {
    return "/extremities/(?P<room_id>[^/]*)";
  }
  [[nodiscard]] std::string servlet_name() const override {
    return "FederationUnstableGetExtremitiesServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }
  pcp::http::ServletResult on_GET(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

class FederationMakeJoinServlet final : public BaseFederationServerServlet {
 public:
  using BaseFederationServerServlet::BaseFederationServerServlet;
  [[nodiscard]] std::string path() const override {
    return "/make_join/(?P<room_id>[^/]*)/(?P<user_id>[^/]*)";
  }
  [[nodiscard]] std::string servlet_name() const override {
    return "FederationMakeJoinServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }
  pcp::http::ServletResult on_GET(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

class FederationMakeLeaveServlet final : public BaseFederationServerServlet {
 public:
  using BaseFederationServerServlet::BaseFederationServerServlet;
  [[nodiscard]] std::string path() const override {
    return "/make_leave/(?P<room_id>[^/]*)/(?P<user_id>[^/]*)";
  }
  [[nodiscard]] std::string servlet_name() const override {
    return "FederationMakeLeaveServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }
  pcp::http::ServletResult on_GET(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

class FederationV1SendLeaveServlet final : public BaseFederationServerServlet {
 public:
  using BaseFederationServerServlet::BaseFederationServerServlet;
  [[nodiscard]] std::string path() const override {
    return "/send_leave/(?P<room_id>[^/]*)/(?P<event_id>[^/]*)";
  }
  [[nodiscard]] std::string servlet_name() const override {
    return "FederationV1SendLeaveServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"PUT"};
  }
  pcp::http::ServletResult on_PUT(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

class FederationV2SendLeaveServlet final : public BaseFederationServerServlet {
 public:
  using BaseFederationServerServlet::BaseFederationServerServlet;
  [[nodiscard]] std::string prefix() const override {
    return std::string(pcp::api::FEDERATION_V2_PREFIX);
  }
  [[nodiscard]] std::string path() const override {
    return "/send_leave/(?P<room_id>[^/]*)/(?P<event_id>[^/]*)";
  }
  [[nodiscard]] std::string servlet_name() const override {
    return "FederationV2SendLeaveServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"PUT"};
  }
  pcp::http::ServletResult on_PUT(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

class FederationMakeKnockServlet final : public BaseFederationServerServlet {
 public:
  using BaseFederationServerServlet::BaseFederationServerServlet;
  [[nodiscard]] std::string path() const override {
    return "/make_knock/(?P<room_id>[^/]*)/(?P<user_id>[^/]*)";
  }
  [[nodiscard]] std::string servlet_name() const override {
    return "FederationMakeKnockServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }
  pcp::http::ServletResult on_GET(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

class FederationV1SendKnockServlet final : public BaseFederationServerServlet {
 public:
  using BaseFederationServerServlet::BaseFederationServerServlet;
  [[nodiscard]] std::string path() const override {
    return "/send_knock/(?P<room_id>[^/]*)/(?P<event_id>[^/]*)";
  }
  [[nodiscard]] std::string servlet_name() const override {
    return "FederationV1SendKnockServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"PUT"};
  }
  pcp::http::ServletResult on_PUT(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

class FederationEventAuthServlet final : public BaseFederationServerServlet {
 public:
  using BaseFederationServerServlet::BaseFederationServerServlet;
  [[nodiscard]] std::string path() const override {
    return "/event_auth/(?P<room_id>[^/]*)/(?P<event_id>[^/]*)";
  }
  [[nodiscard]] std::string servlet_name() const override {
    return "FederationEventAuthServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }
  pcp::http::ServletResult on_GET(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

class FederationV1SendJoinServlet final : public BaseFederationServerServlet {
 public:
  using BaseFederationServerServlet::BaseFederationServerServlet;
  [[nodiscard]] std::string path() const override {
    return "/send_join/(?P<room_id>[^/]*)/(?P<event_id>[^/]*)";
  }
  [[nodiscard]] std::string servlet_name() const override {
    return "FederationV1SendJoinServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"PUT"};
  }
  pcp::http::ServletResult on_PUT(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

class FederationV2SendJoinServlet final : public BaseFederationServerServlet {
 public:
  using BaseFederationServerServlet::BaseFederationServerServlet;
  [[nodiscard]] std::string prefix() const override {
    return std::string(pcp::api::FEDERATION_V2_PREFIX);
  }
  [[nodiscard]] std::string path() const override {
    return "/send_join/(?P<room_id>[^/]*)/(?P<event_id>[^/]*)";
  }
  [[nodiscard]] std::string servlet_name() const override {
    return "FederationV2SendJoinServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"PUT"};
  }
  pcp::http::ServletResult on_PUT(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

class FederationV1InviteServlet final : public BaseFederationServerServlet {
 public:
  using BaseFederationServerServlet::BaseFederationServerServlet;
  [[nodiscard]] std::string path() const override {
    return "/invite/(?P<room_id>[^/]*)/(?P<event_id>[^/]*)";
  }
  [[nodiscard]] std::string servlet_name() const override {
    return "FederationV1InviteServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"PUT"};
  }
  pcp::http::ServletResult on_PUT(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

class FederationV2InviteServlet final : public BaseFederationServerServlet {
 public:
  using BaseFederationServerServlet::BaseFederationServerServlet;
  [[nodiscard]] std::string prefix() const override {
    return std::string(pcp::api::FEDERATION_V2_PREFIX);
  }
  [[nodiscard]] std::string path() const override {
    return "/invite/(?P<room_id>[^/]*)/(?P<event_id>[^/]*)";
  }
  [[nodiscard]] std::string servlet_name() const override {
    return "FederationV2InviteServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"PUT"};
  }
  pcp::http::ServletResult on_PUT(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

class FederationThirdPartyInviteExchangeServlet final
    : public BaseFederationServerServlet {
 public:
  using BaseFederationServerServlet::BaseFederationServerServlet;
  [[nodiscard]] std::string path() const override {
    return "/exchange_third_party_invite/(?P<room_id>[^/]*)";
  }
  [[nodiscard]] std::string servlet_name() const override {
    return "FederationThirdPartyInviteExchangeServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"PUT"};
  }
  pcp::http::ServletResult on_PUT(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

class FederationClientKeysQueryServlet final
    : public BaseFederationServerServlet {
 public:
  using BaseFederationServerServlet::BaseFederationServerServlet;
  [[nodiscard]] std::string path() const override { return "/user/keys/query"; }
  [[nodiscard]] std::string servlet_name() const override {
    return "FederationClientKeysQueryServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }
  pcp::http::ServletResult on_POST(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

class FederationUserDevicesQueryServlet final
    : public BaseFederationServerServlet {
 public:
  using BaseFederationServerServlet::BaseFederationServerServlet;
  [[nodiscard]] std::string path() const override {
    return "/user/devices/(?P<user_id>[^/]*)";
  }
  [[nodiscard]] std::string servlet_name() const override {
    return "FederationUserDevicesQueryServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }
  pcp::http::ServletResult on_GET(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

class FederationClientKeysClaimServlet final
    : public BaseFederationServerServlet {
 public:
  using BaseFederationServerServlet::BaseFederationServerServlet;
  [[nodiscard]] std::string path() const override { return "/user/keys/claim"; }
  [[nodiscard]] std::string servlet_name() const override {
    return "FederationClientKeysClaimServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }
  pcp::http::ServletResult on_POST(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

class FederationUnstableClientKeysClaimServlet final
    : public BaseFederationServerServlet {
 public:
  using BaseFederationServerServlet::BaseFederationServerServlet;
  [[nodiscard]] std::string prefix() const override {
    return std::string(pcp::api::FEDERATION_UNSTABLE_PREFIX);
  }
  [[nodiscard]] std::string path() const override { return "/user/keys/claim"; }
  [[nodiscard]] std::string servlet_name() const override {
    return "FederationUnstableClientKeysClaimServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }
  pcp::http::ServletResult on_POST(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

class FederationGetMissingEventsServlet final
    : public BaseFederationServerServlet {
 public:
  using BaseFederationServerServlet::BaseFederationServerServlet;
  [[nodiscard]] std::string path() const override {
    return "/get_missing_events/(?P<room_id>[^/]*)";
  }
  [[nodiscard]] std::string servlet_name() const override {
    return "FederationGetMissingEventsServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }
  pcp::http::ServletResult on_POST(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

class On3pidBindServlet final : public BaseFederationServerServlet {
 public:
  using BaseFederationServerServlet::BaseFederationServerServlet;
  [[nodiscard]] std::string path() const override { return "/3pid/onbind"; }
  [[nodiscard]] bool require_auth() const noexcept override { return false; }
  [[nodiscard]] std::string servlet_name() const override {
    return "On3pidBindServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }
  pcp::http::ServletResult on_POST(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

class FederationVersionServlet final : public BaseFederationServlet {
 public:
  using BaseFederationServlet::BaseFederationServlet;
  [[nodiscard]] std::string path() const override { return "/version"; }
  [[nodiscard]] bool require_auth() const noexcept override { return false; }
  [[nodiscard]] std::string servlet_name() const override {
    return "FederationVersionServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }
  pcp::http::ServletResult on_GET(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

class FederationRoomHierarchyServlet final : public BaseFederationServlet {
 public:
  using BaseFederationServlet::BaseFederationServlet;
  [[nodiscard]] std::string path() const override {
    return "/hierarchy/(?P<room_id>[^/]*)";
  }
  [[nodiscard]] std::string servlet_name() const override {
    return "FederationRoomHierarchyServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }
  pcp::http::ServletResult on_GET(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

class RoomComplexityServlet final : public BaseFederationServlet {
 public:
  using BaseFederationServlet::BaseFederationServlet;
  [[nodiscard]] std::string prefix() const override {
    return std::string(pcp::api::FEDERATION_UNSTABLE_PREFIX);
  }
  [[nodiscard]] std::string path() const override {
    return "/rooms/(?P<room_id>[^/]*)/complexity";
  }
  [[nodiscard]] std::string category() const override {
    return "Federation requests (unstable)";
  }
  [[nodiscard]] std::string servlet_name() const override {
    return "RoomComplexityServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }
  pcp::http::ServletResult on_GET(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

class FederationAccountStatusServlet final : public BaseFederationServerServlet {
 public:
  using BaseFederationServerServlet::BaseFederationServerServlet;
  [[nodiscard]] std::string prefix() const override {
    return std::string(pcp::api::FEDERATION_UNSTABLE_PREFIX) +
           "/org.matrix.msc3720";
  }
  [[nodiscard]] std::string path() const override {
    return "/query/account_status";
  }
  [[nodiscard]] std::string servlet_name() const override {
    return "FederationAccountStatusServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }
  pcp::http::ServletResult on_POST(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

class FederationMediaDownloadServlet final : public BaseFederationServerServlet {
 public:
  using BaseFederationServerServlet::BaseFederationServerServlet;
  [[nodiscard]] std::string path() const override {
    return "/media/download/(?P<media_id>[^/]*)";
  }
  [[nodiscard]] bool passes_raw_request() const noexcept override { return true; }
  [[nodiscard]] std::string servlet_name() const override {
    return "FederationMediaDownloadServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }
  pcp::http::ServletResult on_GET_raw(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      pcp::http::SynapseRequest& request,
      const pcp::http::PathCaptures& path_args) override;
};

class FederationMediaThumbnailServlet final : public BaseFederationServerServlet {
 public:
  using BaseFederationServerServlet::BaseFederationServerServlet;
  [[nodiscard]] std::string path() const override {
    return "/media/thumbnail/(?P<media_id>[^/]*)";
  }
  [[nodiscard]] bool passes_raw_request() const noexcept override { return true; }
  [[nodiscard]] std::string servlet_name() const override {
    return "FederationMediaThumbnailServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }
  pcp::http::ServletResult on_GET_raw(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      pcp::http::SynapseRequest& request,
      const pcp::http::PathCaptures& path_args) override;
};

class FederationMatrixRtcLiveKitGetTokenServlet : public BaseFederationServlet {
 public:
  using BaseFederationServlet::BaseFederationServlet;
  [[nodiscard]] std::string path() const override {
    return std::string(MATRIX_RTC_LIVEKIT_GET_TOKEN_PATH);
  }
  [[nodiscard]] std::string servlet_name() const override {
    return "FederationMatrixRtcLiveKitGetTokenServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }
  pcp::http::ServletResult on_POST(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

class FederationUnstableMatrixRtcLiveKitGetTokenServlet final
    : public FederationMatrixRtcLiveKitGetTokenServlet {
 public:
  using FederationMatrixRtcLiveKitGetTokenServlet::
      FederationMatrixRtcLiveKitGetTokenServlet;
  [[nodiscard]] std::string prefix() const override {
    return std::string(FEDERATION_MSC4195_UNSTABLE_PREFIX);
  }
  [[nodiscard]] std::string servlet_name() const override {
    return "FederationUnstableMatrixRtcLiveKitGetTokenServlet";
  }
};

class PublicRoomList final : public BaseFederationServlet {
 public:
  using BaseFederationServlet::BaseFederationServlet;
  [[nodiscard]] std::string path() const override { return "/publicRooms"; }
  [[nodiscard]] std::string servlet_name() const override {
    return "PublicRoomList";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "POST"};
  }
  pcp::http::ServletResult on_GET(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
  pcp::http::ServletResult on_POST(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

class OpenIdUserInfo final : public BaseFederationServerServlet {
 public:
  using BaseFederationServerServlet::BaseFederationServerServlet;
  [[nodiscard]] std::string path() const override { return "/openid/userinfo"; }
  [[nodiscard]] bool require_auth() const noexcept override { return false; }
  [[nodiscard]] std::string servlet_name() const override {
    return "OpenIdUserInfo";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }
  pcp::http::ServletResult on_GET(
      const std::optional<std::string>& origin,
      const std::optional<pcp::Json>& content,
      const pcp::http::QueryArgsMap& query,
      const pcp::http::PathCaptures& path_args) override;
};

// ============================================================================
// Проксирование входящих федеративных запросов к сервисам приложений (MSC4512)
// (перевод synapse/federation/transport/server/appservice_proxy.py)
// ============================================================================

[[nodiscard]] pcp::http::ServletCallback make_appservice_proxy_callback(
    const FederationServletContext& ctx,
    Authenticator& authenticator,
    pcp::util::FederationRateLimiter& ratelimiter,
    const pcp::config::ApplicationService& appservice);

void register_appservice_proxy_servlets(
    const FederationServletContext& ctx,
    pcp::http::HttpServer& resource,
    Authenticator& authenticator,
    pcp::util::FederationRateLimiter& ratelimiter);

// ============================================================================
// Регистрация групп сервлетов и TransportLayerServer
// (перевод synapse/federation/transport/server/__init__.py)
// ============================================================================

// Регистрирует все запрошенные группы сервлетов ("federation", "room_list",
// "openid", "media") с учётом флагов конфигурации и возвращает владельцы сервлетов.
std::vector<std::shared_ptr<BaseFederationServlet>> register_servlets(
    const FederationServletContext& ctx,
    pcp::http::HttpServer& resource,
    Authenticator& authenticator,
    pcp::util::FederationRateLimiter& ratelimiter,
    const std::optional<std::vector<std::string>>& servlet_groups = std::nullopt);

// HTTP-ресурс транспортного уровня федерации (наследует JsonResource с canonical_json=false).
class TransportLayerServer : public pcp::http::JsonResource {
 public:
  TransportLayerServer(
      FederationServletContext ctx,
      std::shared_ptr<Authenticator> authenticator,
      pcp::util::FederationRateLimiter& ratelimiter,
      std::optional<std::vector<std::string>> servlet_groups = std::nullopt);

  [[nodiscard]] std::string resource_name() const override {
    return "TransportLayerServer";
  }

  void register_all_servlets();

  [[nodiscard]] const std::shared_ptr<Authenticator>& authenticator()
      const noexcept {
    return authenticator_;
  }
  [[nodiscard]] pcp::util::FederationRateLimiter& ratelimiter() noexcept {
    return *ratelimiter_;
  }
  [[nodiscard]] const std::vector<std::shared_ptr<BaseFederationServlet>>&
  servlets() const noexcept {
    return servlets_;
  }

 private:
  FederationServletContext ctx_;
  std::shared_ptr<Authenticator> authenticator_;
  pcp::util::FederationRateLimiter* ratelimiter_ = nullptr;
  std::optional<std::vector<std::string>> servlet_groups_;
  std::vector<std::shared_ptr<BaseFederationServlet>> servlets_;
};

}  // namespace pcp::federation
