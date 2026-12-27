#pragma once

// Клиент федерации и транспортный клиент Matrix.
// Перевод synapse/federation/transport/client.py и
// synapse/federation/federation_client.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/ratelimiting.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/api/urls.hpp"
#include "pcp/crypto/event_signing.hpp"
#include "pcp/crypto/keyring.hpp"
#include "pcp/events/builder.hpp"
#include "pcp/events/event.hpp"
#include "pcp/federation/federation_base.hpp"
#include "pcp/federation/sender.hpp"
#include "pcp/http/client.hpp"
#include "pcp/http/matrixfederationclient.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/caches/specialized_caches.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/retryutils.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <ostream>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <variant>
#include <vector>

namespace pcp::storage::main {
class DataStore;
}  // namespace pcp::storage::main

namespace pcp::federation {

// ============================================================================
// Константы и метрики клиента федерации
// ============================================================================

// Минимальный интервал повторного опроса одного и того же удалённого сервера
// для одного event_id в FederationClient::get_pdu (1 минута).
inline constexpr std::int64_t PDU_RETRY_TIME_MS = 1LL * 60LL * 1000LL;

// Максимальный размер ответа для /send_join и /state (500 МиБ).
inline constexpr std::size_t FEDERATION_LARGE_RESPONSE_MAX_SIZE =
    500ULL * 1024ULL * 1024ULL;

// Счётчик отправленных запросов федерации (`synapse_federation_client_sent_queries`).
[[nodiscard]] pcp::metrics::Counter& sent_queries_counter();

// ============================================================================
// Исключения и интерфейсы хранилища для FederationClient / FederationServer
// ============================================================================

// Исключение неразбираемого или структурно некорректного ответа удалённого сервера
// (используется в _try_destination_list для перехода к следующему серверу).
class InvalidResponseError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// Интерфейс доступа к хранилищу, необходимый FederationClient.
class FederationBaseStoreInterface {
 public:
  virtual ~FederationBaseStoreInterface() = default;

  [[nodiscard]] virtual pcp::api::RoomVersion get_room_version(
      const std::string& room_id) = 0;

  [[nodiscard]] virtual pcp::events::EventPtr get_event(
      const std::string& event_id,
      bool allow_rejected = false,
      bool allow_none = false) = 0;

  [[nodiscard]] virtual std::unordered_map<std::string, pcp::events::EventPtr>
  get_events(const std::vector<std::string>& event_ids) = 0;

  virtual void record_event_failed_pull_attempt(const std::string& room_id,
                                                const std::string& event_id,
                                                const std::string& cause) = 0;

  [[nodiscard]] virtual std::vector<std::string>
  get_stripped_room_state_ids_from_event_context(
      const pcp::events::EventBase& event,
      const pcp::events::EventContext& context) = 0;
};

// Адаптер поверх pcp::storage::main::DataStore для FederationClient.
class DataStoreFederationBaseAdapter : public FederationBaseStoreInterface {
 public:
  explicit DataStoreFederationBaseAdapter(pcp::storage::main::DataStore& store) noexcept
      : store_(&store) {}

  ~DataStoreFederationBaseAdapter() override = default;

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

 protected:
  pcp::storage::main::DataStore* store_ = nullptr;
};

namespace detail {

// Внутренний мост к StreamWorkerStore::get_position_for_event
// (изолирует main/stream.hpp от main/state.hpp в federation_server.cpp).
[[nodiscard]] pcp::types::PersistedEventPosition stream_get_position_for_event(
    pcp::storage::main::DataStore& store,
    const std::string& event_id);

}  // namespace detail

// ============================================================================
// Транспортный клиент федерации и потоковые парсеры
// (перевод synapse/federation/transport/client.py)
// ============================================================================

// Формирует путь с percent-кодированием всех подставляемых сегментов (safe="").
[[nodiscard]] std::string create_path(
    std::string_view federation_prefix,
    std::string_view path_template,
    const std::vector<std::string>& args = {});

[[nodiscard]] std::string create_v1_path(
    std::string_view path_template,
    const std::vector<std::string>& args = {});

[[nodiscard]] std::string create_v2_path(
    std::string_view path_template,
    const std::vector<std::string>& args = {});

// Разобранный ответ на запрос /send_join (v1 или v2).
struct SendJoinResponse {
  std::vector<pcp::events::EventPtr> auth_events;
  std::vector<pcp::events::EventPtr> state;
  pcp::Json event_dict = pcp::Json::object();
  pcp::events::EventPtr event;
  // MSC4242 State DAGs: заполняется для комнат со State DAG (иначе std::nullopt или пусто).
  std::optional<std::vector<pcp::events::EventPtr>> state_dag;
  bool members_omitted = false;
  std::optional<std::vector<std::string>> servers_in_room;
};

// Разобранный ответ на запрос /state.
struct StateRequestResponse {
  std::vector<pcp::events::EventPtr> auth_events;
  std::vector<pcp::events::EventPtr> state;
};

// Потоковый парсер ответа /send_join (поддерживает v1 [200, {...}] и v2 {...},
// а также поля MSC3706 members_omitted/servers_in_room и MSC4242 state_dag).
class SendJoinParser final : public pcp::http::ByteParser<SendJoinResponse> {
 public:
  static constexpr std::string_view CONTENT_TYPE = "application/json";
  static constexpr std::size_t MAX_RESPONSE_SIZE =
      FEDERATION_LARGE_RESPONSE_MAX_SIZE;

  SendJoinParser(pcp::api::RoomVersion room_version, bool v1_api);

  [[nodiscard]] std::string_view content_type() const noexcept override {
    return CONTENT_TYPE;
  }

  [[nodiscard]] std::size_t max_response_size() const noexcept override {
    return MAX_RESPONSE_SIZE;
  }

  void write(std::string_view data) override;
  [[nodiscard]] SendJoinResponse finish() override;

 private:
  pcp::api::RoomVersion room_version_;
  bool v1_api_ = false;
  std::string buffer_;
};

// Потоковый парсер ответа /state (pdus + auth_chain).
class StateParser final : public pcp::http::ByteParser<StateRequestResponse> {
 public:
  static constexpr std::string_view CONTENT_TYPE = "application/json";
  static constexpr std::size_t MAX_RESPONSE_SIZE =
      FEDERATION_LARGE_RESPONSE_MAX_SIZE;

  explicit StateParser(pcp::api::RoomVersion room_version);

  [[nodiscard]] std::string_view content_type() const noexcept override {
    return CONTENT_TYPE;
  }

  [[nodiscard]] std::size_t max_response_size() const noexcept override {
    return MAX_RESPONSE_SIZE;
  }

  void write(std::string_view data) override;
  [[nodiscard]] StateRequestResponse finish() override;

 private:
  pcp::api::RoomVersion room_version_;
  std::string buffer_;
};

using _StateParser = StateParser;

// Клиент транспортного уровня федерации: формирует URL, заголовки, параметры
// и вызывает MatrixFederationHttpClient.
class TransportLayerClient : public FederationTransportClientInterface {
 public:
  using IsMineServerNameFn = std::function<bool(std::string_view)>;

  TransportLayerClient(pcp::http::MatrixFederationHttpClient& client,
                       IsMineServerNameFn is_mine_server_name = {});
  ~TransportLayerClient() override = default;

  void shutdown() override;

  [[nodiscard]] pcp::Json get_room_state_ids(const std::string& destination,
                                             const std::string& room_id,
                                             const std::string& event_id);

  [[nodiscard]] StateRequestResponse get_room_state(
      const pcp::api::RoomVersion& room_version,
      const std::string& destination,
      const std::string& room_id,
      const std::string& event_id);

  [[nodiscard]] pcp::Json get_event(
      const std::string& destination,
      const std::string& event_id,
      std::optional<std::int64_t> timeout_ms = std::nullopt);

  [[nodiscard]] pcp::Json ask_policy_server_to_sign_event(
      const std::string& destination,
      const pcp::events::EventBase& event,
      std::optional<std::int64_t> timeout_ms = std::nullopt);

  [[nodiscard]] std::optional<pcp::Json> backfill(
      const std::string& destination,
      const std::string& room_id,
      const std::vector<std::string>& event_tuples,
      std::int64_t limit);

  [[nodiscard]] pcp::Json timestamp_to_event(
      const std::string& destination,
      const std::string& room_id,
      std::int64_t timestamp,
      pcp::api::Direction direction);

  [[nodiscard]] pcp::Json send_transaction(
      const Transaction& transaction,
      std::function<pcp::Json()> json_data_callback = {}) override;

  [[nodiscard]] pcp::Json make_query(
      const std::string& destination,
      const std::string& query_type,
      const pcp::http::QueryParams& args,
      bool retry_on_dns_fail,
      bool ignore_backoff = false,
      std::string_view prefix = pcp::api::FEDERATION_V1_PREFIX);

  [[nodiscard]] pcp::Json make_membership_event(
      const std::string& destination,
      const std::string& room_id,
      const std::string& user_id,
      const std::string& membership,
      const std::optional<pcp::http::QueryParams>& params = std::nullopt);

  [[nodiscard]] SendJoinResponse send_join_v1(
      const pcp::api::RoomVersion& room_version,
      const std::string& destination,
      const std::string& room_id,
      const std::string& event_id,
      const pcp::Json& content);

  [[nodiscard]] SendJoinResponse send_join_v2(
      const pcp::api::RoomVersion& room_version,
      const std::string& destination,
      const std::string& room_id,
      const std::string& event_id,
      const pcp::Json& content,
      bool omit_members);

  [[nodiscard]] std::pair<int, pcp::Json> send_leave_v1(
      const std::string& destination,
      const std::string& room_id,
      const std::string& event_id,
      const pcp::Json& content);

  [[nodiscard]] pcp::Json send_leave_v2(const std::string& destination,
                                        const std::string& room_id,
                                        const std::string& event_id,
                                        const pcp::Json& content);

  [[nodiscard]] pcp::Json send_knock_v1(const std::string& destination,
                                        const std::string& room_id,
                                        const std::string& event_id,
                                        const pcp::Json& content);

  [[nodiscard]] std::pair<int, pcp::Json> send_invite_v1(
      const std::string& destination,
      const std::string& room_id,
      const std::string& event_id,
      const pcp::Json& content);

  [[nodiscard]] pcp::Json send_invite_v2(const std::string& destination,
                                         const std::string& room_id,
                                         const std::string& event_id,
                                         const pcp::Json& content);

  [[nodiscard]] pcp::Json get_public_rooms(
      const std::string& remote_server,
      std::optional<std::int64_t> limit = std::nullopt,
      const std::optional<std::string>& since_token = std::nullopt,
      const std::optional<pcp::Json>& search_filter = std::nullopt,
      bool include_all_networks = false,
      const std::optional<std::string>& third_party_instance_id = std::nullopt);

  [[nodiscard]] pcp::Json exchange_third_party_invite(
      const std::string& destination,
      const std::string& room_id,
      const pcp::Json& event_dict);

  // Отправка callback привязки 3PID на POST /_matrix/federation/v1/3pid/onbind.
  [[nodiscard]] pcp::Json send_bind_callback(
      const std::string& destination,
      const pcp::Json& bind_payload,
      std::optional<std::int64_t> timeout_ms = std::nullopt);

  [[nodiscard]] pcp::Json get_event_auth(const std::string& destination,
                                         const std::string& room_id,
                                         const std::string& event_id);

  [[nodiscard]] pcp::Json query_client_keys(const std::string& destination,
                                            const pcp::Json& query_content,
                                            std::int64_t timeout_ms);

  [[nodiscard]] pcp::Json query_user_devices(const std::string& destination,
                                             const std::string& user_id,
                                             std::int64_t timeout_ms);

  [[nodiscard]] pcp::Json claim_client_keys(
      const pcp::types::UserID& user,
      const std::string& destination,
      const pcp::Json& query_content,
      std::optional<std::int64_t> timeout_ms = std::nullopt);

  [[nodiscard]] pcp::Json claim_client_keys_unstable(
      const pcp::types::UserID& user,
      const std::string& destination,
      const pcp::Json& query_content,
      std::optional<std::int64_t> timeout_ms = std::nullopt);

  [[nodiscard]] pcp::Json get_missing_events(
      const std::string& destination,
      const std::string& room_id,
      const std::vector<std::string>& earliest_events,
      const std::vector<std::string>& latest_events,
      std::int64_t limit,
      std::int64_t min_depth,
      std::int64_t timeout_ms,
      bool state_dag);

  [[nodiscard]] pcp::Json get_room_complexity(const std::string& destination,
                                              const std::string& room_id);

  [[nodiscard]] pcp::Json get_room_hierarchy(const std::string& destination,
                                             const std::string& room_id,
                                             bool suggested_only);

  [[nodiscard]] pcp::Json get_room_hierarchy_unstable(
      const std::string& destination,
      const std::string& room_id,
      bool suggested_only);

  [[nodiscard]] pcp::Json get_account_status(
      const std::string& destination,
      const std::vector<std::string>& user_ids);

  [[nodiscard]] pcp::http::FederationGetFileResult download_media_r0(
      const std::string& destination,
      const std::string& media_id,
      std::ostream& output_stream,
      std::size_t max_size,
      std::int64_t max_timeout_ms,
      pcp::api::Ratelimiter& download_ratelimiter,
      const std::string& ip_address);

  [[nodiscard]] pcp::http::FederationGetFileResult download_media_v3(
      const std::string& destination,
      const std::string& media_id,
      std::ostream& output_stream,
      std::size_t max_size,
      std::int64_t max_timeout_ms,
      pcp::api::Ratelimiter& download_ratelimiter,
      const std::string& ip_address);

  [[nodiscard]] pcp::http::FederationMultipartFileResult
  federation_download_media(const std::string& destination,
                            const std::string& media_id,
                            std::ostream& output_stream,
                            std::size_t max_size,
                            std::int64_t max_timeout_ms,
                            pcp::api::Ratelimiter& download_ratelimiter,
                            const std::string& ip_address);

  [[nodiscard]] pcp::http::MatrixFederationHttpClient& http_client() noexcept {
    return *client_;
  }

 private:
  pcp::http::MatrixFederationHttpClient* client_ = nullptr;
  IsMineServerNameFn is_mine_server_name_;
};

// ============================================================================
// Высокоуровневые структуры и клиент федерации FederationClient
// (перевод synapse/federation/federation_client.py)
// ============================================================================

// Информация о вытянутом по федерации PDU и сервере-источнике.
struct PulledPduInfo {
  pcp::events::EventPtr pdu;
  std::string pull_origin;
};

// Результат успешного выполнения /send_join.
struct SendJoinResult {
  pcp::events::EventPtr event;
  std::string origin;
  std::vector<pcp::events::EventPtr> state;
  std::vector<pcp::events::EventPtr> auth_chain;
  bool partial_state = false;
  std::set<std::string> servers_in_room;
  std::optional<std::vector<pcp::events::EventPtr>> state_dag;
};

// Результат выполнения /make_{join,leave,knock}.
struct MakeMembershipResult {
  std::string origin;
  pcp::events::EventPtr event;
  pcp::api::RoomVersion room_version;
};

// Результат выполнения /hierarchy (room без children_state, children_state,
// children, inaccessible_children).
struct RoomHierarchyResult {
  pcp::Json room = pcp::Json::object();
  std::vector<pcp::Json> children_state;
  std::vector<pcp::Json> children;
  std::vector<std::string> inaccessible_children;
};

// Типизированный ответ федеративного эндпоинта /timestamp_to_event.
struct TimestampToEventResponse {
  std::string event_id;
  std::int64_t origin_server_ts = 0;
  pcp::Json data = pcp::Json::object();

  [[nodiscard]] static TimestampToEventResponse from_json_dict(const pcp::Json& d);

  [[nodiscard]] bool operator==(const TimestampToEventResponse& other) const = default;
};

// Карта запроса одноразовых ключей: user_id -> device_id -> algorithm -> count.
using ClientKeyClaimQuery =
    std::map<std::string, std::map<std::string, std::map<std::string, std::int64_t>>>;

// Результат federation_download_media (MSC3916 multipart либо fallback v3).
using FederationDownloadMediaResult =
    std::variant<pcp::http::FederationMultipartFileResult,
                 pcp::http::FederationGetFileResult>;

// Валидация одного события в children_state ответа /hierarchy.
void validate_hierarchy_event(const pcp::Json& d);

// Валидация шаблона события, полученного от /make_{join,leave,knock}.
void validate_membership_template(const pcp::Json& template_json,
                                  const std::string& origin,
                                  const pcp::api::RoomVersion& room_version,
                                  const std::string& room_id,
                                  const std::string& user_id,
                                  const std::string& membership);

// Сборка словаря события членства из проверенного шаблона /make_{join,leave,knock}.
[[nodiscard]] pcp::Json build_membership_event_dict(
    const pcp::Json& template_json,
    const pcp::api::RoomVersion& room_version,
    const std::string& room_id,
    const std::string& user_id,
    const std::string& membership,
    const pcp::Json& content);

// Основной высокоуровневый клиент федерации Matrix.
class FederationClient : public FederationBase {
 public:
  struct Dependencies {
    FederationBaseDependencies base;
    // Опциональный адаптер/мок хранилища; если nullptr, создаётся
    // DataStoreFederationBaseAdapter поверх base.store.
    FederationBaseStoreInterface* client_store = nullptr;
    TransportLayerClient* transport_layer = nullptr;
    pcp::crypto::SigningKey signing_key;
  };

  explicit FederationClient(Dependencies deps);
  ~FederationClient() override;

  FederationClient(const FederationClient&) = delete;
  FederationClient& operator=(const FederationClient&) = delete;

  // Очищает просроченные записи кэша недавних попыток получения PDU.
  void clear_tried_cache();

  // --- Запросы (Query) и ключи E2EE ---

  [[nodiscard]] pcp::Json make_query(
      const std::string& destination,
      const std::string& query_type,
      const pcp::http::QueryParams& args,
      bool retry_on_dns_fail = false,
      bool ignore_backoff = false);

  [[nodiscard]] pcp::Json query_client_keys(const std::string& destination,
                                            const pcp::Json& content,
                                            std::int64_t timeout_ms);

  [[nodiscard]] pcp::Json query_user_devices(const std::string& destination,
                                             const std::string& user_id,
                                             std::int64_t timeout_ms = 30000);

  [[nodiscard]] pcp::Json claim_client_keys(
      const pcp::types::UserID& user,
      const std::string& destination,
      const ClientKeyClaimQuery& query,
      std::optional<std::int64_t> timeout_ms = std::nullopt);

  // --- Транзакции, Backfill, PDU, State, Auth ---

  [[nodiscard]] pcp::Json send_transaction(
      const Transaction& transaction,
      std::function<pcp::Json()> json_data_callback = {}) override;

  [[nodiscard]] std::optional<std::vector<pcp::events::EventPtr>> backfill(
      const std::string& dest,
      const std::string& room_id,
      std::int64_t limit,
      const std::vector<std::string>& extremities);

  [[nodiscard]] pcp::events::EventPtr get_pdu_from_destination_raw(
      const std::string& destination,
      const std::string& event_id,
      const pcp::api::RoomVersion& room_version,
      std::optional<std::int64_t> timeout_ms = std::nullopt);

  [[nodiscard]] pcp::Json ask_policy_server_to_sign_event(
      const std::string& destination,
      const pcp::events::EventBase& pdu,
      std::optional<std::int64_t> timeout_ms = std::nullopt);

  [[nodiscard]] std::optional<PulledPduInfo> get_pdu(
      const std::vector<std::string>& destinations,
      const std::string& event_id,
      const pcp::api::RoomVersion& room_version,
      std::optional<std::int64_t> timeout_ms = std::nullopt);

  // Возвращает (state_event_ids, auth_event_ids).
  [[nodiscard]] std::pair<std::vector<std::string>, std::vector<std::string>>
  get_room_state_ids(const std::string& destination,
                     const std::string& room_id,
                     const std::string& event_id);

  // Возвращает (valid_state_events, valid_auth_events).
  [[nodiscard]] std::pair<std::vector<pcp::events::EventPtr>,
                          std::vector<pcp::events::EventPtr>>
  get_room_state(const std::string& destination,
                 const std::string& room_id,
                 const std::string& event_id,
                 const pcp::api::RoomVersion& room_version);

  [[nodiscard]] std::vector<pcp::events::EventPtr> get_event_auth(
      const std::string& destination,
      const std::string& room_id,
      const std::string& event_id);

  // --- Членство: make_membership, send_join, send_invite, send_leave, send_knock ---

  [[nodiscard]] MakeMembershipResult make_membership_event(
      const std::vector<std::string>& destinations,
      const std::string& room_id,
      const std::string& user_id,
      const std::string& membership,
      const pcp::Json& content,
      const std::optional<pcp::http::QueryParams>& params = std::nullopt);

  [[nodiscard]] SendJoinResult send_join(
      const std::vector<std::string>& destinations,
      const pcp::events::EventPtr& pdu,
      const pcp::api::RoomVersion& room_version,
      bool partial_state = true);

  [[nodiscard]] pcp::events::EventPtr send_invite(
      const std::string& destination,
      const std::string& room_id,
      const pcp::events::EventPtr& pdu,
      const pcp::events::EventContext& context);

  void send_leave(const std::vector<std::string>& destinations,
                  const pcp::events::EventPtr& pdu);

  [[nodiscard]] pcp::Json send_knock(const std::vector<std::string>& destinations,
                                     const pcp::events::EventPtr& pdu);

  // --- Публичные комнаты, недостающие события, 3PID, сложность, иерархия, время ---

  [[nodiscard]] pcp::Json get_public_rooms(
      const std::string& remote_server,
      std::optional<std::int64_t> limit = std::nullopt,
      const std::optional<std::string>& since_token = std::nullopt,
      const std::optional<pcp::Json>& search_filter = std::nullopt,
      bool include_all_networks = false,
      const std::optional<std::string>& third_party_instance_id = std::nullopt);

  [[nodiscard]] std::vector<pcp::events::EventPtr> get_missing_events(
      const std::string& destination,
      const std::string& room_id,
      const std::vector<std::string>& earliest_events_ids,
      const std::vector<pcp::events::EventPtr>& latest_events,
      std::int64_t limit,
      std::int64_t min_depth,
      std::int64_t timeout_ms,
      bool state_dag = false);

  void forward_third_party_invite(const std::vector<std::string>& destinations,
                                  const std::string& room_id,
                                  const pcp::Json& event_dict);

  // Псевдоним для forward_third_party_invite и прямого вызова обмена 3PID invite.
  void exchange_third_party_invite(const std::vector<std::string>& destinations,
                                   const std::string& room_id,
                                   const pcp::Json& event_dict);

  [[nodiscard]] pcp::Json send_bind_callback(
      const std::string& destination,
      const pcp::Json& bind_payload,
      std::optional<std::int64_t> timeout_ms = std::nullopt);

  [[nodiscard]] std::optional<pcp::Json> get_room_complexity(
      const std::string& destination, const std::string& room_id);

  [[nodiscard]] RoomHierarchyResult get_room_hierarchy(
      const std::vector<std::string>& destinations,
      const std::string& room_id,
      bool suggested_only);

  [[nodiscard]] std::optional<TimestampToEventResponse> timestamp_to_event(
      const std::vector<std::string>& destinations,
      const std::string& room_id,
      std::int64_t timestamp,
      pcp::api::Direction direction);

  // Псевдоним для timestamp_to_event.
  [[nodiscard]] std::optional<TimestampToEventResponse> get_timestamp_to_event(
      const std::vector<std::string>& destinations,
      const std::string& room_id,
      std::int64_t timestamp,
      pcp::api::Direction direction) {
    return timestamp_to_event(destinations, room_id, timestamp, direction);
  }

  // Возвращает (filtered_statuses, filtered_failures).
  [[nodiscard]] std::pair<pcp::Json, std::vector<std::string>>
  get_account_status(const std::string& destination,
                     const std::vector<std::string>& user_ids);

  // --- Загрузка медиа по федерации ---

  [[nodiscard]] FederationDownloadMediaResult federation_download_media(
      const std::string& destination,
      const std::string& media_id,
      std::ostream& output_stream,
      std::size_t max_size,
      std::int64_t max_timeout_ms,
      pcp::api::Ratelimiter& download_ratelimiter,
      const std::string& ip_address);

  [[nodiscard]] pcp::http::FederationGetFileResult download_media(
      const std::string& destination,
      const std::string& media_id,
      std::ostream& output_stream,
      std::size_t max_size,
      std::int64_t max_timeout_ms,
      pcp::api::Ratelimiter& download_ratelimiter,
      const std::string& ip_address);

  // Последовательно перебирает серверы-кандидаты до первого успешного результата
  // с учётом failover_errcodes, 5xx и is_unknown_endpoint.
  template <typename T, typename Callback>
  [[nodiscard]] T try_destination_list(
      std::string_view description,
      const std::vector<std::string>& destinations,
      Callback&& callback,
      const std::unordered_set<std::string>& failover_errcodes = {},
      bool failover_on_unknown_endpoint = false);

  [[nodiscard]] TransportLayerClient* transport_layer() const noexcept {
    return transport_layer_;
  }

 protected:
  // Хук базового класса FederationBase для дозагрузки PDU при невалидной подписи.
  [[nodiscard]] pcp::events::EventPtr fetch_pdu_for_verification(
      const std::vector<std::string>& destinations,
      const std::string& event_id,
      const pcp::api::RoomVersion& room_version,
      std::int64_t timeout_ms) override;

 private:
  [[nodiscard]] SendJoinResponse do_send_join(
      const pcp::api::RoomVersion& room_version,
      const std::string& destination,
      const pcp::events::EventBase& pdu,
      bool omit_members);

  [[nodiscard]] pcp::Json do_send_invite(
      const std::string& destination,
      const pcp::events::EventBase& pdu,
      const pcp::events::EventContext& context,
      const pcp::api::RoomVersion& room_version);

  [[nodiscard]] pcp::Json do_send_leave(const std::string& destination,
                                        const pcp::events::EventBase& pdu);

  [[nodiscard]] pcp::Json do_send_knock(const std::string& destination,
                                        const pcp::events::EventBase& pdu);

  [[nodiscard]] TimestampToEventResponse timestamp_to_event_from_destination(
      const std::string& destination,
      const std::string& room_id,
      std::int64_t timestamp,
      pcp::api::Direction direction);

  std::unique_ptr<DataStoreFederationBaseAdapter> owned_client_store_;
  FederationBaseStoreInterface* client_store_ = nullptr;
  TransportLayerClient* transport_layer_ = nullptr;
  pcp::crypto::SigningKey signing_key_;

  mutable std::mutex tried_mutex_;
  std::unordered_map<std::string, std::unordered_map<std::string, std::int64_t>>
      pdu_destination_tried_;

  std::shared_ptr<std::atomic<bool>> alive_ =
      std::make_shared<std::atomic<bool>>(true);
  std::shared_ptr<pcp::util::LoopingCall> clear_tried_cache_loop_;

  pcp::util::caches::ExpiringCache<std::string,
                                   std::pair<pcp::events::EventPtr, std::string>>
      get_pdu_cache_;
  pcp::util::caches::ExpiringCache<std::pair<std::string, bool>,
                                   RoomHierarchyResult>
      get_room_hierarchy_cache_;
};

// ============================================================================
// Шаблонная реализация FederationClient::try_destination_list
// ============================================================================

template <typename T, typename Callback>
T FederationClient::try_destination_list(
    std::string_view description,
    const std::vector<std::string>& destinations,
    Callback&& callback,
    const std::unordered_set<std::string>& failover_errcodes,
    bool failover_on_unknown_endpoint) {
  auto log = pcp::logging::get_logger("synapse.federation.federation_client");

  if (destinations.empty()) {
    throw pcp::api::SynapseError(
        502,
        "Failed to " + std::string(description) +
            " via any server: No servers specified.");
  }

  for (const auto& destination : destinations) {
    // Не опрашиваем собственный сервер за данными, которых у нас нет.
    if (is_mine_server_name(destination)) {
      continue;
    }

    try {
      if constexpr (std::is_void_v<T>) {
        callback(destination);
        return;
      } else {
        return callback(destination);
      }
    } catch (const pcp::api::RequestSendFailed& e) {
      log->warningf("Failed to %s via %s: %s",
                    std::string(description).c_str(),
                    destination.c_str(),
                    e.what());
      continue;
    } catch (const InvalidResponseError& e) {
      log->warningf("Failed to %s via %s: %s",
                    std::string(description).c_str(),
                    destination.c_str(),
                    e.what());
      continue;
    } catch (const pcp::util::NotRetryingDestination& e) {
      log->infof("%s: %s", std::string(description).c_str(), e.what());
      continue;
    } catch (const pcp::api::FederationDeniedError&) {
      log->infof(
          "%s: Not attempting to %s from %s because the homeserver is not on "
          "our federation whitelist",
          std::string(description).c_str(),
          std::string(description).c_str(),
          destination.c_str());
      continue;
    } catch (const pcp::api::UnsupportedRoomVersionError&) {
      throw;
    } catch (const pcp::api::HttpResponseException& e) {
      pcp::api::ProxiedRequestError synapse_error = e.to_synapse_error();
      bool failover = false;

      // Переключаемся на следующий сервер при:
      //  - внутренних ошибках удалённого сервера (5xx);
      //  - 4xx с кодом ошибки из списка failover_errcodes;
      //  - неподдерживаемом эндпоинте (если включён failover_on_unknown_endpoint).
      if (e.code >= 500 && e.code < 600) {
        failover = true;
      } else if (e.code >= 400 && e.code < 500 &&
                 failover_errcodes.contains(synapse_error.errcode)) {
        failover = true;
      } else if (failover_on_unknown_endpoint &&
                 pcp::http::is_unknown_endpoint(e, synapse_error)) {
        failover = true;
      }

      if (!failover) {
        throw synapse_error;
      }

      log->warningf("Failed to %s via %s: %d %s",
                    std::string(description).c_str(),
                    destination.c_str(),
                    e.code,
                    e.msg.c_str());
    } catch (const std::exception& e) {
      log->warningf("Failed to %s via %s: %s",
                    std::string(description).c_str(),
                    destination.c_str(),
                    e.what());
    }
  }

  throw pcp::api::SynapseError(
      502, "Failed to " + std::string(description) + " via any server");
}

}  // namespace pcp::federation
