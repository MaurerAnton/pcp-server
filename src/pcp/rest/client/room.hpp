#pragma once

// Клиентские REST-сервлеты комнат и событий Matrix Synapse
// (namespace pcp::rest::client::room).
//
// Полный перевод на C++23 файла synapse/rest/client/room.py (1903 строки)
// Matrix Synapse v1.167.1:
// - _RoomSize                       -> RoomSize (room_size_from_member_count,
//                                      room_size_to_string)
// - messsages_response_timer         -> messsages_response_timer()
// - TransactionRestServlet           -> TransactionRestServlet
// - RoomCreateRestServlet            -> POST/PUT /createRoom[/{txnId}]
// - RoomStateEventRestServlet        -> GET/PUT /rooms/{roomId}/state/{eventType}[/{stateKey}]
// - RoomSendEventRestServlet         -> POST/PUT /rooms/{roomId}/send/{eventType}[/{txnId}]
// - RoomDelayedEventRestServlet      -> PUT  /_matrix/client/unstable/org.matrix.msc4140
//                                            /rooms/{roomId}/delayed_event/{eventType}/{txnId}
// - _parse_request_for_delayed_event_delay -> parse_request_for_delayed_event_delay
// - _raise_delayed_events_unsupported      -> raise_delayed_events_unsupported
// - JoinRoomAliasServlet             -> POST/PUT /join/{roomIdOrAlias}[/{txnId}]
// - PublicRoomListRestServlet        -> GET/POST /publicRooms
// - RoomMemberListRestServlet        -> GET /rooms/{roomId}/members
// - JoinedRoomMemberListRestServlet  -> GET /rooms/{roomId}/joined_members
// - SerializeMessagesDeps, encode_messages_response
// - RoomMessageListRestServlet       -> GET /rooms/{roomId}/messages
// - RoomStateRestServlet             -> GET /rooms/{roomId}/state
// - RoomInitialSyncRestServlet       -> GET /rooms/{roomId}/initialSync (устаревший)
// - RoomEventServlet                 -> GET /rooms/{roomId}/event/{eventId}
// - RoomEventContextServlet          -> GET /rooms/{roomId}/context/{eventId}
// - RoomForgetRestServlet            -> POST/PUT /rooms/{roomId}/forget[/{txnId}]
// - RoomMembershipRestServlet        -> POST/PUT /rooms/{roomId}/(join|invite|leave|ban|
//                                       unban|kick)[/{txnId}]
// - RoomRedactEventRestServlet       -> POST/PUT /rooms/{roomId}/redact/{eventId}[/{txnId}]
// - RoomAliasListServlet             -> GET /rooms/{roomId}/aliases (+ MSC2432 unstable)
// - SearchRestServlet                -> POST /search
// - JoinedRoomsRestServlet           -> GET /joined_rooms
// - register_txn_path                -> register_txn_path
// - TimestampLookupRestServlet       -> GET /_matrix/client/v1/rooms/{roomId}/timestamp_to_event
// - RoomHierarchyRestServlet         -> GET /_matrix/client/v1/rooms/{roomId}/hierarchy
// - RoomSummaryRestServlet           -> GET /_matrix/client/v1/room_summary/{roomIdOrAlias}
//                                       (+ im.nheko.summary unstable)
// - register_servlets / register_deprecated_servlets -> room::register_servlets /
//                                       room::register_deprecated_servlets
//
// ВНИМАНИЕ: RoomTypingRestServlet из room.py:1578-1635 уже полностью реализован в
// pcp/rest/client/state_ephemeral.hpp (namespace pcp::rest::client) — повторное
// определение класса нарушило бы ODR, поэтому room::register_servlets делегирует
// регистрацию `/_matrix/client/(api/v1|r0|v3|unstable)/rooms/{roomId}/typing/{userId}`
// в typing::register_servlets.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/http/server.hpp"
#include "pcp/http/servlet.hpp"
#include "pcp/rest/client/room_extras.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/duration.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace pcp {
class HomeServer;
}  // namespace pcp

namespace pcp::api {
class BaseAuth;
class Filter;
}  // namespace pcp::api

namespace pcp::events {
class EventClientSerializer;
struct SerializeEventConfig;
}  // namespace pcp::events

namespace pcp::handlers {
class DelayedEventsHandler;
class DirectoryHandler;
class EventCreationHandler;
class EventHandler;
class InitialSyncHandler;
class MessageHandler;
class PaginationHandler;
class RelationsHandler;
class RoomContextHandler;
class RoomCreationHandler;
class RoomListHandler;
class RoomMemberHandler;
class RoomSummaryHandler;
class SearchHandler;
class TimestampLookupHandler;
struct GetMessagesResult;
}  // namespace pcp::handlers

namespace pcp::metrics {
class Histogram;
}  // namespace pcp::metrics

namespace pcp::module_api {
class ModuleApiCallbacks;
}  // namespace pcp::module_api

namespace pcp::storage::controllers {
class StorageControllers;
}  // namespace pcp::storage::controllers

namespace pcp::storage::main {
class DataStore;
}  // namespace pcp::storage::main

namespace pcp::util {
class Clock;
}  // namespace pcp::util

namespace pcp::rest::client {

// ============================================================================
// _RoomSize: приблизительный размер комнаты для метрик /messages
// (перевод _RoomSize из synapse/rest/client/room.py:109-132)
// ============================================================================

enum class RoomSize : std::uint8_t {
  // Не обязательно DM, но количество участников соответствует DM.
  DM_SIZE,
  SMALL,
  SUBSTANTIAL,
  LARGE,
};

// Строковое значение метки `room_size` Prometheus.
[[nodiscard]] std::string_view room_size_to_string(RoomSize size) noexcept;

// Определяет размер комнаты по числу участников:
// <= 2 -> DM_SIZE, < 100 -> SMALL, < 1000 -> SUBSTANTIAL, иначе LARGE.
[[nodiscard]] RoomSize room_size_from_member_count(
    std::int64_t member_count) noexcept;

// Гистограмма времени ответа `/_matrix/client/.../rooms/{roomId}/messages`
// (synapse_room_message_list_rest_servlet_response_time_seconds).
// Возвращается синглтон Мейерса во избежание проблем со статической
// инициализацией (SIOF); метки: {"room_size", SERVER_NAME_LABEL}.
[[nodiscard]] pcp::metrics::Histogram& messsages_response_timer();

// ============================================================================
// TransactionRestServlet: базовый класс сервлетов с кэшем HTTP-транзакций
// (перевод TransactionRestServlet из synapse/rest/client/room.py:173-176)
// ============================================================================

class TransactionRestServlet : public pcp::http::RestServlet {
 public:
  explicit TransactionRestServlet(pcp::HomeServer& hs);
  ~TransactionRestServlet() override;

 protected:
  // Кэш идемпотентности PUT-запросов (transactions.py:HttpTransactionCache).
  RoomHttpTransactionCache txns_;
};

// ============================================================================
// register_txn_path: регистрация пары маршрутов POST + PUT (room.py:1700-1731)
// ============================================================================

// Регистрирует два маршрута для `regex_string`:
//   POST <client_prefix>/(api/v1|r0|v3|unstable)<regex_string>$
//   PUT  <client_prefix>/(api/v1|r0|v3|unstable)<regex_string>/(?P<txn_id>[^/]*)$
// `regex_string` НЕ должен содержать завершающий `$`.
void register_txn_path(pcp::http::RestServlet& servlet,
                       std::string_view regex_string,
                       pcp::http::HttpServer& http_server);

// ============================================================================
// RoomCreateRestServlet: POST/PUT /createRoom (room.py:179-215)
// ============================================================================

class RoomCreateRestServlet : public TransactionRestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Client API requests";

  explicit RoomCreateRestServlet(pcp::HomeServer& hs);
  ~RoomCreateRestServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "RoomCreateRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST", "PUT"};
  }

  void register_servlet(pcp::http::HttpServer& http_server) override;

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;

 private:
  [[nodiscard]] std::pair<int, pcp::Json> do_request(
      pcp::http::SynapseRequest& request,
      const pcp::types::Requester& requester);

  // Возвращает пользовательскую конфигурацию комнаты (тело запроса как есть).
  [[nodiscard]] pcp::Json get_room_config(
      const pcp::http::SynapseRequest& request) const;

  std::shared_ptr<pcp::handlers::RoomCreationHandler> room_creation_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// ============================================================================
// RoomStateEventRestServlet: GET/PUT /rooms/{roomId}/state/... (room.py:219-412)
// ============================================================================

class RoomStateEventRestServlet : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Event sending requests";

  explicit RoomStateEventRestServlet(pcp::HomeServer& hs);
  ~RoomStateEventRestServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "RoomStateEventRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "PUT"};
  }
  // @cancellable применяется только к GET-обработчикам (room.py:269, 280).
  [[nodiscard]] bool is_cancellable(
      std::string_view method) const noexcept override {
    return method == "GET";
  }

  void register_servlet(pcp::http::HttpServer& http_server) override;

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::EventCreationHandler> event_creation_handler_;
  std::shared_ptr<pcp::handlers::RoomMemberHandler> room_member_handler_;
  std::shared_ptr<pcp::handlers::MessageHandler> message_handler_;
  std::shared_ptr<pcp::handlers::DelayedEventsHandler> delayed_events_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::events::EventClientSerializer> event_serializer_;
  std::shared_ptr<pcp::module_api::ModuleApiCallbacks> module_api_callbacks_;
  bool msc4140_enabled_ = false;
};

// ============================================================================
// RoomSendEventRestServlet: POST/PUT /rooms/{roomId}/send/{eventType}
// (room.py:416-527)
// ============================================================================

class RoomSendEventRestServlet : public TransactionRestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Event sending requests";

  explicit RoomSendEventRestServlet(pcp::HomeServer& hs);
  ~RoomSendEventRestServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "RoomSendEventRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST", "PUT"};
  }

  void register_servlet(pcp::http::HttpServer& http_server) override;

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;

 private:
  [[nodiscard]] std::pair<int, pcp::Json> do_request(
      pcp::http::SynapseRequest& request,
      const pcp::types::Requester& requester,
      const std::string& room_id,
      const std::string& event_type,
      const std::optional<std::string>& txn_id);

  std::shared_ptr<pcp::handlers::EventCreationHandler> event_creation_handler_;
  std::shared_ptr<pcp::handlers::DelayedEventsHandler> delayed_events_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  bool msc4140_enabled_ = false;
  bool msc4354_enabled_ = false;
};

// ============================================================================
// RoomDelayedEventRestServlet (MSC4140 — room.py:530-624)
// ============================================================================

class RoomDelayedEventRestServlet : public TransactionRestServlet {
 public:
  static constexpr std::string_view CATEGORY =
      "Delayed event management requests";

  explicit RoomDelayedEventRestServlet(pcp::HomeServer& hs);
  ~RoomDelayedEventRestServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "RoomDelayedEventRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"PUT"};
  }

  void register_servlet(pcp::http::HttpServer& http_server) override;

  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;

 private:
  [[nodiscard]] std::pair<int, pcp::Json> do_request(
      pcp::http::SynapseRequest& request,
      const pcp::types::Requester& requester,
      const std::string& room_id,
      const std::string& event_type);

  std::shared_ptr<pcp::handlers::DelayedEventsHandler> delayed_events_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  bool msc4140_enabled_ = false;
  bool msc4354_enabled_ = false;
};

// Разбирает query-параметр `org.matrix.msc4140.delay` для отложенных событий
// (room.py:627-655). Возвращает std::nullopt, если параметр отсутствует.
// Выбрасывает SynapseError(403, ...) при выключенном MSC4140 и
// SynapseError(400, ..., M_INVALID_PARAM) при значении <= 0.
[[nodiscard]] std::optional<pcp::util::Duration>
parse_request_for_delayed_event_delay(const pcp::http::SynapseRequest& request,
                                      bool msc4140_enabled);

// Выбрасывает SynapseError(403, "Sending delayed events is disabled on this
// homeserver", M_FORBIDDEN) — аналог _raise_delayed_events_unsupported (room.py:658).
[[noreturn]] void raise_delayed_events_unsupported();

// ============================================================================
// JoinRoomAliasServlet: POST/PUT /join/{roomIdOrAlias} (room.py:667-731)
// ============================================================================

class JoinRoomAliasServlet : public pcp::http::ResolveRoomIdMixin,
                             public TransactionRestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Event sending requests";

  explicit JoinRoomAliasServlet(pcp::HomeServer& hs);
  ~JoinRoomAliasServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "JoinRoomAliasServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST", "PUT"};
  }

  void register_servlet(pcp::http::HttpServer& http_server) override;

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;

 private:
  [[nodiscard]] std::pair<int, pcp::Json> do_request(
      pcp::http::SynapseRequest& request,
      const pcp::types::Requester& requester,
      const std::string& room_identifier,
      const std::optional<std::string>& txn_id);

  std::shared_ptr<pcp::handlers::RoomMemberHandler> room_member_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// ============================================================================
// PublicRoomListRestServlet: GET/POST /publicRooms (room.py:735-850)
// ============================================================================

class PublicRoomListRestServlet : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Client API requests";

  explicit PublicRoomListRestServlet(pcp::HomeServer& hs);
  ~PublicRoomListRestServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "PublicRoomListRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "POST"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// ============================================================================
// RoomMemberListRestServlet: GET /rooms/{roomId}/members (room.py:854-905)
// ============================================================================

class RoomMemberListRestServlet : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Client API requests";

  explicit RoomMemberListRestServlet(pcp::HomeServer& hs);
  ~RoomMemberListRestServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "RoomMemberListRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }
  // @cancellable (room.py:864).
  [[nodiscard]] bool is_cancellable(
      std::string_view method) const noexcept override {
    return method == "GET";
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::MessageHandler> message_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// ============================================================================
// JoinedRoomMemberListRestServlet: GET /rooms/{roomId}/joined_members
// (room.py:910-928)
// ============================================================================

class JoinedRoomMemberListRestServlet : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Client API requests";

  explicit JoinedRoomMemberListRestServlet(pcp::HomeServer& hs);
  ~JoinedRoomMemberListRestServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "JoinedRoomMemberListRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::MessageHandler> message_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// ============================================================================
// SerializeMessagesDeps и encode_messages_response (room.py:931-980)
// ============================================================================

// Зависимости сериализации ответа /messages (общие с Synapse Admin API).
struct SerializeMessagesDeps {
  pcp::util::Clock* clock = nullptr;
  pcp::events::EventClientSerializer* event_serializer = nullptr;
  pcp::storage::main::DataStore* store = nullptr;
};

// Сериализует GetMessagesResult в JSON-ответ эндпоинта /messages
// (chunk, start, end, state). Помечена @trace в upstream.
[[nodiscard]] pcp::Json encode_messages_response(
    const pcp::handlers::GetMessagesResult& get_messages_result,
    const pcp::events::SerializeEventConfig& serialize_options,
    const SerializeMessagesDeps& serialize_deps);

// ============================================================================
// RoomMessageListRestServlet: GET /rooms/{roomId}/messages (room.py:984-1086)
// ============================================================================

class RoomMessageListRestServlet : public pcp::http::RestServlet {
 public:
  // TODO upstream: маршрутизация всех запросов одной комнаты на один воркер.
  static constexpr std::string_view CATEGORY =
      "Client API requests (ALL FOR SAME ROOM MUST GO TO SAME WORKER)";

  explicit RoomMessageListRestServlet(pcp::HomeServer& hs);
  ~RoomMessageListRestServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "RoomMessageListRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  // @trace encode_response (room.py:1072-1086).
  [[nodiscard]] pcp::Json encode_response(
      const pcp::handlers::GetMessagesResult& get_messages_result,
      const pcp::events::SerializeEventConfig& serialize_options) const;

  pcp::HomeServer& hs_;
  std::string server_name_;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::handlers::PaginationHandler> pagination_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::events::EventClientSerializer> event_serializer_;
};

// ============================================================================
// RoomStateRestServlet: GET /rooms/{roomId}/state (room.py:1090-1109)
// ============================================================================

class RoomStateRestServlet : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Client API requests";

  explicit RoomStateRestServlet(pcp::HomeServer& hs);
  ~RoomStateRestServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "RoomStateRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }
  // @cancellable (room.py:1099).
  [[nodiscard]] bool is_cancellable(
      std::string_view method) const noexcept override {
    return method == "GET";
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::MessageHandler> message_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// ============================================================================
// RoomInitialSyncRestServlet: GET /rooms/{roomId}/initialSync (room.py:1113-1133)
// ============================================================================

class RoomInitialSyncRestServlet : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Sync requests";

  explicit RoomInitialSyncRestServlet(pcp::HomeServer& hs);
  ~RoomInitialSyncRestServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "RoomInitialSyncRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::InitialSyncHandler> initial_sync_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// ============================================================================
// RoomEventServlet: GET /rooms/{roomId}/event/{eventId} (room.py:1136-1226)
// ============================================================================

class RoomEventServlet : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Client API requests";

  explicit RoomEventServlet(pcp::HomeServer& hs);
  ~RoomEventServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "RoomEventServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  std::shared_ptr<pcp::handlers::EventHandler> event_handler_;
  std::shared_ptr<pcp::events::EventClientSerializer> event_serializer_;
  std::shared_ptr<pcp::handlers::RelationsHandler> relations_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::optional<std::int64_t> content_keep_ms_;
  bool msc2815_enabled_ = false;
};

// ============================================================================
// RoomEventContextServlet: GET /rooms/{roomId}/context/{eventId}
// (room.py:1229-1293)
// ============================================================================

class RoomEventContextServlet : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Client API requests";

  explicit RoomEventContextServlet(pcp::HomeServer& hs);
  ~RoomEventContextServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "RoomEventContextServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::handlers::RoomContextHandler> room_context_handler_;
  std::shared_ptr<pcp::events::EventClientSerializer> event_serializer_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// ============================================================================
// RoomForgetRestServlet: POST/PUT /rooms/{roomId}/forget (room.py:1296-1325)
// Регистрируется только в главном процессе (worker_app == nullopt).
// ============================================================================

class RoomForgetRestServlet : public TransactionRestServlet {
 public:
  explicit RoomForgetRestServlet(pcp::HomeServer& hs);
  ~RoomForgetRestServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "RoomForgetRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST", "PUT"};
  }

  void register_servlet(pcp::http::HttpServer& http_server) override;

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;

 private:
  [[nodiscard]] std::pair<int, pcp::Json> do_request(
      const pcp::types::Requester& requester,
      const std::string& room_id);

  std::shared_ptr<pcp::handlers::RoomMemberHandler> room_member_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// ============================================================================
// RoomMembershipRestServlet: POST/PUT /rooms/{roomId}/join|invite|leave|ban|
// unban|kick (room.py:1328-1449)
// ============================================================================

class RoomMembershipRestServlet : public TransactionRestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Event sending requests";

  explicit RoomMembershipRestServlet(pcp::HomeServer& hs);
  ~RoomMembershipRestServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "RoomMembershipRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST", "PUT"};
  }

  void register_servlet(pcp::http::HttpServer& http_server) override;

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;

 private:
  [[nodiscard]] std::pair<int, pcp::Json> do_request(
      pcp::http::SynapseRequest& request,
      const pcp::types::Requester& requester,
      const std::string& room_id,
      const std::string& membership_action,
      const std::optional<std::string>& txn_id);

  std::shared_ptr<pcp::handlers::RoomMemberHandler> room_member_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  bool msc4293_enabled_ = false;
};

// ============================================================================
// RoomRedactEventRestServlet: POST/PUT /rooms/{roomId}/redact/{eventId}
// (room.py:1452-1575)
// ============================================================================

class RoomRedactEventRestServlet : public TransactionRestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Event sending requests";

  explicit RoomRedactEventRestServlet(pcp::HomeServer& hs);
  ~RoomRedactEventRestServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "RoomRedactEventRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST", "PUT"};
  }

  void register_servlet(pcp::http::HttpServer& http_server) override;

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;

 private:
  [[nodiscard]] std::pair<int, pcp::Json> do_request(
      pcp::http::SynapseRequest& request,
      const pcp::types::Requester& requester,
      const std::string& room_id,
      const std::string& event_id,
      const std::optional<std::string>& txn_id);

  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::handlers::EventCreationHandler> event_creation_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::handlers::RelationsHandler> relations_handler_;
  bool msc3912_enabled_ = false;
};

// ============================================================================
// RoomAliasListServlet: GET /rooms/{roomId}/aliases (MSC2432 + r0/v3)
// (room.py:1638-1661)
// ============================================================================

class RoomAliasListServlet : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Client API requests";

  explicit RoomAliasListServlet(pcp::HomeServer& hs);
  ~RoomAliasListServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "RoomAliasListServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::DirectoryHandler> directory_handler_;
};

// ============================================================================
// SearchRestServlet: POST /search (room.py:1664-1681)
// ============================================================================

class SearchRestServlet : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Client API requests";

  explicit SearchRestServlet(pcp::HomeServer& hs);
  ~SearchRestServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "SearchRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::SearchHandler> search_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// ============================================================================
// JoinedRoomsRestServlet: GET /joined_rooms (room.py:1684-1697)
// ============================================================================

class JoinedRoomsRestServlet : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Client API requests";

  explicit JoinedRoomsRestServlet(pcp::HomeServer& hs);
  ~JoinedRoomsRestServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "JoinedRoomsRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// ============================================================================
// TimestampLookupRestServlet: GET /_matrix/client/v1/rooms/{roomId}/timestamp_to_event
// (room.py:1734-1785)
// ============================================================================

class TimestampLookupRestServlet : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Client API requests";

  explicit TimestampLookupRestServlet(pcp::HomeServer& hs);
  ~TimestampLookupRestServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "TimestampLookupRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::TimestampLookupHandler>
      timestamp_lookup_handler_;
};

// ============================================================================
// RoomHierarchyRestServlet: GET /_matrix/client/v1/rooms/{roomId}/hierarchy
// (MSC2946 / MSC4235 — room.py:1788-1824)
// ============================================================================

class RoomHierarchyRestServlet : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Client API requests";

  explicit RoomHierarchyRestServlet(pcp::HomeServer& hs);
  ~RoomHierarchyRestServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "RoomHierarchyRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::RoomSummaryHandler> room_summary_handler_;
  bool msc4235_enabled_ = false;
};

// ============================================================================
// RoomSummaryRestServlet: GET /room_summary/{roomIdOrAlias} (MSC3266)
// (room.py:1827-1871)
// ============================================================================

class RoomSummaryRestServlet : public pcp::http::ResolveRoomIdMixin,
                               public pcp::http::RestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Client API requests";

  explicit RoomSummaryRestServlet(pcp::HomeServer& hs);
  ~RoomSummaryRestServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "RoomSummaryRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::RoomSummaryHandler> room_summary_handler_;
};

// ============================================================================
// Регистрация сервлетов (room.py:1874-1903)
// ============================================================================

namespace room {

// Регистрирует все сервлеты room.py (кроме устаревшего /initialSync).
void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server);

// Регистрирует устаревший RoomInitialSyncRestServlet.
void register_deprecated_servlets(pcp::HomeServer& hs,
                                  pcp::http::JsonResource& http_server);

}  // namespace room

}  // namespace pcp::rest::client
