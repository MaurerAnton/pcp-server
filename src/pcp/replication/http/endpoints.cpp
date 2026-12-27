#include "pcp/replication/http/endpoints.hpp"

#include "pcp/api/errors.hpp"
#include "pcp/events/internal_metadata.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/push/pushers.hpp"
#include "pcp/storage/databases/databases.hpp"
#include "pcp/storage/databases/main/event_federation.hpp"
#include "pcp/storage/databases/main/push_rule_pusher.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/util/runtime_helpers.hpp"

#include <algorithm>
#include <charconv>
#include <set>
#include <sstream>
#include <stdexcept>

namespace pcp::replication::http {

namespace {

// Извлекает необязательную строку из поля JSON-объекта (null или отсутствие -> nullopt).
std::optional<std::string> get_optional_string(const pcp::Json& obj,
                                               std::string_view key) {
  const auto it = obj.find(std::string(key));
  if (it == obj.end() || it->is_null()) {
    return std::nullopt;
  }
  return it->get<std::string>();
}

// Извлекает список строк из обязательного поля JSON-объекта.
std::vector<std::string> get_string_vector(const pcp::Json& obj,
                                           std::string_view key) {
  const auto& arr = obj.at(std::string(key));
  if (!arr.is_array()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Field '" + std::string(key) + "' must be a JSON array",
        pcp::api::Codes::BAD_JSON);
  }
  std::vector<std::string> out;
  out.reserve(arr.size());
  for (const auto& elem : arr) {
    out.push_back(elem.get<std::string>());
  }
  return out;
}

// Преобразует optional<string> в JSON (строка либо null).
pcp::Json optional_string_to_json(const std::optional<std::string>& val) {
  return val.has_value() ? pcp::Json(*val) : pcp::Json(nullptr);
}

// Преобразует optional<int64_t> в JSON (целое либо null).
pcp::Json optional_int64_to_json(std::optional<std::int64_t> val) {
  return val.has_value() ? pcp::Json(*val) : pcp::Json(nullptr);
}

// Разбирает JSON-значение как int64_t (принимает как JSON-число, так и десятичную строку,
// воспроизводя Python `int(content["next_send_ts"])`).
std::int64_t parse_json_int64(const pcp::Json& value,
                              std::string_view field_name) {
  if (value.is_number_integer()) {
    return value.get<std::int64_t>();
  }
  if (value.is_number_unsigned()) {
    return static_cast<std::int64_t>(value.get<std::uint64_t>());
  }
  if (value.is_string()) {
    const std::string s = value.get<std::string>();
    std::int64_t parsed = 0;
    const auto res = std::from_chars(s.data(), s.data() + s.size(), parsed, 10);
    if (res.ec == std::errc{} && res.ptr == s.data() + s.size()) {
      return parsed;
    }
  }
  throw pcp::api::SynapseError(
      pcp::api::HttpStatus::BAD_REQUEST,
      "Invalid integer value for field '" + std::string(field_name) + "'",
      pcp::api::Codes::BAD_JSON);
}

// Форматирует список строк в стиле Python repr (`['a', 'b']`) для логов и тегов OpenTracing.
std::string format_string_list_repr(const std::vector<std::string>& items) {
  std::ostringstream oss;
  oss << '[';
  for (std::size_t i = 0; i < items.size(); ++i) {
    if (i > 0) {
      oss << ", ";
    }
    oss << '\'' << items[i] << '\'';
  }
  oss << ']';
  return oss.str();
}

// Форматирует множество строк в стиле Python repr (`{'!a:hs', '!b:hs'}`) для логов.
std::string format_string_set_repr(const std::set<std::string>& items) {
  std::ostringstream oss;
  oss << '{';
  bool first = true;
  for (const auto& item : items) {
    if (!first) {
      oss << ", ";
    }
    first = false;
    oss << '\'' << item << '\'';
  }
  oss << '}';
  return oss.str();
}

// Безопасно устанавливает requester на SynapseRequest (не выбрасывает, если уже задан).
void attach_request_requester(pcp::http::SynapseRequest& request,
                              const pcp::types::Requester& requester) {
  if (std::holds_alternative<std::monostate>(request.get_requester())) {
    request.set_requester(requester);
  }
}

// Восстанавливает событие и EventContext из JSON-элемента массивов send_events / fed_send_events.
EventPersistencePair deserialize_event_and_context(
    const pcp::Json& event_payload,
    const std::shared_ptr<pcp::state::StateStorageController>&
        state_storage_controller) {
  const auto& event_dict = event_payload.at("event");
  const std::string room_version_id =
      event_payload.at("room_version").get<std::string>();
  const pcp::api::RoomVersion room_ver =
      pcp::api::KNOWN_ROOM_VERSIONS.at(room_version_id);

  const pcp::events::EventInternalMetadata internal_metadata =
      pcp::events::EventInternalMetadata::from_dict(
          event_payload.at("internal_metadata"));
  const std::optional<std::string> rejected_reason =
      get_optional_string(event_payload, "rejected_reason");

  auto event = pcp::events::make_event_from_dict(
      event_dict, room_ver, internal_metadata, rejected_reason);
  event->internal_metadata().set_outlier(
      event_payload.at("outlier").get<bool>());

  auto context = pcp::state::EventContext::deserialize(
      state_storage_controller, event_payload.at("context"));

  return {std::move(event), std::move(context)};
}

// Выбрасывает ошибку конфигурации, если не подключён обязательный обработчик.
template <typename Ptr>
Ptr& require_handler(Ptr& ptr, std::string_view handler_name) {
  if (!ptr) {
    throw std::runtime_error("Replication handler not configured: " +
                             std::string(handler_name));
  }
  return ptr;
}

}  // namespace

// ============================================================================
// ReplicationHandlers::bind_datastores
// ============================================================================

void ReplicationHandlers::bind_datastores(
    pcp::storage::DataStores& datastores) {
  store = datastores.main.get();
  if (datastores.controllers && datastores.controllers->state) {
    state_storage_controller = datastores.controllers->state;
  }
}

// ============================================================================
// 1. send_events.py — ReplicationSendEventsRestServlet
// ============================================================================

ReplicationEndpointSpec ReplicationSendEventsRestServlet::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationSendEventsRestServlet::serialize_payload(
    const std::vector<EventPersistencePair>& events_and_context,
    const pcp::types::Requester& requester,
    bool ratelimit,
    const std::vector<pcp::types::UserID>& extra_users) {
  pcp::Json serialized_events = pcp::Json::array();
  const pcp::Json serialized_requester = requester.serialize();

  pcp::Json serialized_extra_users = pcp::Json::array();
  for (const auto& u : extra_users) {
    serialized_extra_users.push_back(u.to_string());
  }

  for (const auto& [event, context] : events_and_context) {
    if (!event) {
      throw std::invalid_argument(
          "ReplicationSendEventsRestServlet: null event pointer");
    }
    pcp::Json serialized_event = pcp::Json::object();
    serialized_event["event"] = event->get_pdu_json();
    serialized_event["room_version"] =
        std::string(event->room_version().identifier);
    serialized_event["event_format_version"] = event->format_version();
    serialized_event["internal_metadata"] =
        event->internal_metadata().get_dict();
    serialized_event["outlier"] = event->internal_metadata().is_outlier();
    serialized_event["rejected_reason"] =
        optional_string_to_json(event->rejected_reason());
    serialized_event["context"] = context.serialize();
    serialized_event["requester"] = serialized_requester;
    serialized_event["ratelimit"] = ratelimit;
    serialized_event["extra_users"] = serialized_extra_users;
    serialized_events.push_back(std::move(serialized_event));
  }

  return pcp::Json{{"events", std::move(serialized_events)}};
}

ReplicationSendEventsRestServlet::ClientFn
ReplicationSendEventsRestServlet::make_client(ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const std::vector<EventPersistencePair>& events_and_context,
             const pcp::types::Requester& requester,
             bool ratelimit,
             const std::vector<pcp::types::UserID>& extra_users,
             const std::string& instance_name) -> pcp::Json {
    pcp::Json payload = serialize_payload(events_and_context, requester,
                                          ratelimit, extra_users);
    return ReplicationEndpoint::send_replication_request(
        rt, spec, {}, std::move(payload), instance_name);
  };
}

ReplicationSendEventsRestServlet::ReplicationSendEventsRestServlet(
    ReplicationRuntime runtime, ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse ReplicationSendEventsRestServlet::handle_request(
    pcp::http::SynapseRequest& /*request*/,
    const pcp::Json& payload,
    const pcp::http::PathCaptures& /*path_args*/) {
  auto& handler = require_handler(handlers_.event_creation_handler,
                                  "event_creation_handler");
  auto log = pcp::logging::get_logger("synapse.replication.http.send_events");

  pcp::events::EventPtr last_event;
  {
    pcp::util::Measure measure(clock(), "repl_send_events_parse",
                               server_name());

    const auto& events = payload.at("events");
    if (!events.is_array() || events.empty()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Replication send_events payload must contain a non-empty 'events' list",
          pcp::api::Codes::BAD_JSON);
    }

    std::vector<EventPersistencePair> events_and_context;
    events_and_context.reserve(events.size());
    std::set<std::string> rooms;

    pcp::types::Requester requester;
    bool ratelimit = true;
    std::vector<pcp::types::UserID> extra_users;

    for (const auto& event_payload : events) {
      auto pair = deserialize_event_and_context(
          event_payload, handlers_.state_storage_controller);
      rooms.insert(pair.first->room_id());

      requester = pcp::types::Requester::deserialize(
          event_payload.at("requester"));
      ratelimit = event_payload.at("ratelimit").get<bool>();

      extra_users.clear();
      const auto& raw_extra = event_payload.at("extra_users");
      if (raw_extra.is_array()) {
        extra_users.reserve(raw_extra.size());
        for (const auto& u : raw_extra) {
          extra_users.push_back(
              pcp::types::UserID::from_string(u.get<std::string>()));
        }
      }

      events_and_context.push_back(std::move(pair));
    }

    log->infof("Got batch of %zu events to persist to rooms %s",
               events.size(), format_string_set_repr(rooms).c_str());

    last_event = handler->persist_and_notify_client_events(
        requester, events_and_context, ratelimit, extra_users);
  }

  if (!last_event) {
    throw std::runtime_error(
        "persist_and_notify_client_events returned null event");
  }

  return {
      pcp::api::HttpStatus::OK,
      pcp::Json{
          {"stream_id",
           optional_int64_to_json(
               last_event->internal_metadata().stream_ordering())},
          {"received_ts",
           optional_int64_to_json(
               last_event->internal_metadata().received_ts())},
          {"event_id", last_event->event_id()},
      },
  };
}

void register_send_events_servlets(const ReplicationRuntime& runtime,
                                   const ReplicationHandlers& handlers,
                                   pcp::http::HttpServer& http_server) {
  std::make_shared<ReplicationSendEventsRestServlet>(runtime, handlers)
      ->register_servlet(http_server);
}

// ============================================================================
// 2. federation.py — 5 эндпоинтов федеративной репликации
// ============================================================================

ReplicationEndpointSpec
ReplicationFederationSendEventsRestServlet::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationFederationSendEventsRestServlet::serialize_payload(
    const std::string& room_id,
    const std::vector<EventPersistencePair>& event_and_contexts,
    bool backfilled) {
  pcp::Json event_payloads = pcp::Json::array();
  for (const auto& [event, context] : event_and_contexts) {
    if (!event) {
      throw std::invalid_argument(
          "ReplicationFederationSendEventsRestServlet: null event pointer");
    }
    pcp::Json item = pcp::Json::object();
    item["event"] = event->get_pdu_json();
    item["room_version"] = std::string(event->room_version().identifier);
    item["event_format_version"] = event->format_version();
    item["internal_metadata"] = event->internal_metadata().get_dict();
    item["outlier"] = event->internal_metadata().is_outlier();
    item["rejected_reason"] = optional_string_to_json(event->rejected_reason());
    item["context"] = context.serialize();
    event_payloads.push_back(std::move(item));
  }

  return pcp::Json{
      {"events", std::move(event_payloads)},
      {"backfilled", backfilled},
      {"room_id", room_id},
  };
}

ReplicationFederationSendEventsRestServlet::ClientFn
ReplicationFederationSendEventsRestServlet::make_client(
    ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const std::string& room_id,
             const std::vector<EventPersistencePair>& event_and_contexts,
             bool backfilled,
             const std::string& instance_name) -> pcp::Json {
    pcp::Json payload =
        serialize_payload(room_id, event_and_contexts, backfilled);
    return ReplicationEndpoint::send_replication_request(
        rt, spec, {}, std::move(payload), instance_name);
  };
}

ReplicationFederationSendEventsRestServlet::
    ReplicationFederationSendEventsRestServlet(ReplicationRuntime runtime,
                                               ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse ReplicationFederationSendEventsRestServlet::handle_request(
    pcp::http::SynapseRequest& /*request*/,
    const pcp::Json& content,
    const pcp::http::PathCaptures& /*path_args*/) {
  auto& handler = require_handler(handlers_.federation_event_handler,
                                  "federation_event_handler");
  auto log = pcp::logging::get_logger("synapse.replication.http.federation");

  std::string room_id;
  bool backfilled = false;
  std::vector<EventPersistencePair> event_and_contexts;

  {
    pcp::util::Measure measure(clock(), "repl_fed_send_events_parse",
                               server_name());
    room_id = content.at("room_id").get<std::string>();
    backfilled = content.at("backfilled").get<bool>();

    const auto& event_payloads = content.at("events");
    if (!event_payloads.is_array()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Field 'events' must be a JSON array",
          pcp::api::Codes::BAD_JSON);
    }

    event_and_contexts.reserve(event_payloads.size());
    for (const auto& event_payload : event_payloads) {
      event_and_contexts.push_back(deserialize_event_and_context(
          event_payload, handlers_.state_storage_controller));
    }
  }

  log->infof("Got batch of %zu events to persist to room %s",
             event_and_contexts.size(), room_id.c_str());

  const std::int64_t max_stream_id = handler->persist_events_and_notify(
      room_id, event_and_contexts, backfilled);

  return {pcp::api::HttpStatus::OK, pcp::Json{{"max_stream_id", max_stream_id}}};
}

// --- ReplicationFederationSendEduRestServlet ---

ReplicationEndpointSpec
ReplicationFederationSendEduRestServlet::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {"edu_type"};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationFederationSendEduRestServlet::serialize_payload(
    const std::string& /*edu_type*/,
    const std::string& origin,
    const pcp::Json& content) {
  return pcp::Json{{"origin", origin}, {"content", content}};
}

ReplicationFederationSendEduRestServlet::ClientFn
ReplicationFederationSendEduRestServlet::make_client(
    ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const std::string& edu_type,
             const std::string& origin,
             const pcp::Json& content,
             const std::string& instance_name) -> pcp::Json {
    pcp::Json payload = serialize_payload(edu_type, origin, content);
    return ReplicationEndpoint::send_replication_request(
        rt, spec, {{"edu_type", edu_type}}, std::move(payload), instance_name);
  };
}

ReplicationFederationSendEduRestServlet::
    ReplicationFederationSendEduRestServlet(ReplicationRuntime runtime,
                                            ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse ReplicationFederationSendEduRestServlet::handle_request(
    pcp::http::SynapseRequest& /*request*/,
    const pcp::Json& content,
    const pcp::http::PathCaptures& path_args) {
  auto& registry =
      require_handler(handlers_.federation_registry, "federation_registry");
  auto log = pcp::logging::get_logger("synapse.replication.http.federation");

  const std::string& edu_type = require_path_arg(path_args, "edu_type");
  const std::string origin = content.at("origin").get<std::string>();
  const pcp::Json& edu_content = content.at("content");

  log->infof("Got '%s' edu from %s", edu_type.c_str(), origin.c_str());

  registry->on_edu(edu_type, origin, edu_content);

  return {pcp::api::HttpStatus::OK, pcp::Json::object()};
}

// --- ReplicationGetQueryRestServlet ---

ReplicationEndpointSpec ReplicationGetQueryRestServlet::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {"query_type"};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationGetQueryRestServlet::serialize_payload(
    const std::string& /*query_type*/,
    const pcp::Json& args,
    const std::optional<std::string>& origin) {
  pcp::Json payload{{"args", args}};
  if (origin.has_value()) {
    payload["origin"] = *origin;
  } else if (args.is_object() && args.contains("origin")) {
    payload["origin"] = args.at("origin");
  }
  return payload;
}

ReplicationGetQueryRestServlet::ClientFn
ReplicationGetQueryRestServlet::make_client(ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const std::string& query_type,
             const pcp::Json& args,
             const std::string& instance_name) -> pcp::Json {
    pcp::Json payload = serialize_payload(query_type, args);
    return ReplicationEndpoint::send_replication_request(
        rt, spec, {{"query_type", query_type}}, std::move(payload),
        instance_name);
  };
}

ReplicationGetQueryRestServlet::ReplicationGetQueryRestServlet(
    ReplicationRuntime runtime, ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse ReplicationGetQueryRestServlet::handle_request(
    pcp::http::SynapseRequest& /*request*/,
    const pcp::Json& content,
    const pcp::http::PathCaptures& path_args) {
  auto& registry =
      require_handler(handlers_.federation_registry, "federation_registry");
  auto log = pcp::logging::get_logger("synapse.replication.http.federation");

  const std::string& query_type = require_path_arg(path_args, "query_type");
  pcp::Json args = content.at("args");
  if (!args.is_object()) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "Field 'args' must be a JSON object",
                                 pcp::api::Codes::BAD_JSON);
  }
  if (content.contains("origin") && !content.at("origin").is_null()) {
    args["origin"] = content.at("origin");
  }
  const std::string origin =
      args.contains("origin") && args.at("origin").is_string()
          ? args.at("origin").get<std::string>()
          : content.at("origin").get<std::string>();
  args["origin"] = origin;

  log->infof("Got '%s' query from %s", query_type.c_str(), origin.c_str());

  pcp::Json result = registry->on_query(query_type, args);
  return {pcp::api::HttpStatus::OK, std::move(result)};
}

// --- ReplicationCleanRoomRestServlet ---

ReplicationEndpointSpec ReplicationCleanRoomRestServlet::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {"room_id"};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationCleanRoomRestServlet::serialize_payload(
    const std::string& /*room_id*/) {
  return pcp::Json::object();
}

ReplicationCleanRoomRestServlet::ClientFn
ReplicationCleanRoomRestServlet::make_client(ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const std::string& room_id,
             const std::string& instance_name) -> pcp::Json {
    return ReplicationEndpoint::send_replication_request(
        rt, spec, {{"room_id", room_id}}, serialize_payload(room_id),
        instance_name);
  };
}

ReplicationCleanRoomRestServlet::ReplicationCleanRoomRestServlet(
    ReplicationRuntime runtime, ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse ReplicationCleanRoomRestServlet::handle_request(
    pcp::http::SynapseRequest& /*request*/,
    const pcp::Json& /*content*/,
    const pcp::http::PathCaptures& path_args) {
  const std::string& room_id = require_path_arg(path_args, "room_id");

  if (handlers_.clean_room_for_join_fn) {
    handlers_.clean_room_for_join_fn(room_id);
  } else if (auto* store = handlers_.effective_store();
             store != nullptr && store->federation != nullptr) {
    store->federation->clean_room_for_join(room_id);
  } else {
    throw std::runtime_error(
        "Replication handler not configured: store.federation (clean_room_for_join)");
  }

  return {pcp::api::HttpStatus::OK, pcp::Json::object()};
}

// --- ReplicationStoreRoomOnOutlierMembershipRestServlet ---

ReplicationEndpointSpec
ReplicationStoreRoomOnOutlierMembershipRestServlet::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {"room_id"};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationStoreRoomOnOutlierMembershipRestServlet::serialize_payload(
    const std::string& /*room_id*/, const pcp::api::RoomVersion& room_version) {
  return pcp::Json{{"room_version", std::string(room_version.identifier)}};
}

ReplicationStoreRoomOnOutlierMembershipRestServlet::ClientFn
ReplicationStoreRoomOnOutlierMembershipRestServlet::make_client(
    ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const std::string& room_id,
             const pcp::api::RoomVersion& room_version,
             const std::string& instance_name) -> pcp::Json {
    return ReplicationEndpoint::send_replication_request(
        rt, spec, {{"room_id", room_id}},
        serialize_payload(room_id, room_version), instance_name);
  };
}

ReplicationStoreRoomOnOutlierMembershipRestServlet::
    ReplicationStoreRoomOnOutlierMembershipRestServlet(
        ReplicationRuntime runtime, ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse
ReplicationStoreRoomOnOutlierMembershipRestServlet::handle_request(
    pcp::http::SynapseRequest& /*request*/,
    const pcp::Json& content,
    const pcp::http::PathCaptures& path_args) {
  const std::string& room_id = require_path_arg(path_args, "room_id");
  const pcp::api::RoomVersion room_version =
      pcp::api::KNOWN_ROOM_VERSIONS.at(
          content.at("room_version").get<std::string>());

  if (handlers_.maybe_store_room_on_outlier_membership_fn) {
    handlers_.maybe_store_room_on_outlier_membership_fn(room_id, room_version);
  } else if (auto* store = handlers_.effective_store();
             store != nullptr && store->room != nullptr) {
    store->room->maybe_store_room_on_outlier_membership(room_id, room_version);
  } else {
    throw std::runtime_error(
        "Replication handler not configured: store.room "
        "(maybe_store_room_on_outlier_membership)");
  }

  return {pcp::api::HttpStatus::OK, pcp::Json::object()};
}

void register_federation_servlets(const ReplicationRuntime& runtime,
                                  const ReplicationHandlers& handlers,
                                  pcp::http::HttpServer& http_server) {
  std::make_shared<ReplicationFederationSendEventsRestServlet>(runtime,
                                                               handlers)
      ->register_servlet(http_server);
  std::make_shared<ReplicationFederationSendEduRestServlet>(runtime, handlers)
      ->register_servlet(http_server);
  std::make_shared<ReplicationGetQueryRestServlet>(runtime, handlers)
      ->register_servlet(http_server);
  std::make_shared<ReplicationCleanRoomRestServlet>(runtime, handlers)
      ->register_servlet(http_server);
  std::make_shared<ReplicationStoreRoomOnOutlierMembershipRestServlet>(
      runtime, handlers)
      ->register_servlet(http_server);
}

// ============================================================================
// 3. membership.py — 5 эндпоинтов удалённого членства и сигналов выхода
// ============================================================================

ReplicationEndpointSpec ReplicationRemoteJoinRestServlet::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {"room_id", "user_id"};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationRemoteJoinRestServlet::serialize_payload(
    const pcp::types::Requester& requester,
    const std::string& /*room_id*/,
    const std::string& /*user_id*/,
    const std::vector<std::string>& remote_room_hosts,
    const pcp::Json& content) {
  return pcp::Json{
      {"requester", requester.serialize()},
      {"remote_room_hosts", remote_room_hosts},
      {"content", content},
  };
}

ReplicationRemoteJoinRestServlet::ClientFn
ReplicationRemoteJoinRestServlet::make_client(ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const pcp::types::Requester& requester,
             const std::string& room_id,
             const std::string& user_id,
             const std::vector<std::string>& remote_room_hosts,
             const pcp::Json& content,
             const std::string& instance_name) -> pcp::Json {
    pcp::Json payload = serialize_payload(requester, room_id, user_id,
                                          remote_room_hosts, content);
    return ReplicationEndpoint::send_replication_request(
        rt, spec, {{"room_id", room_id}, {"user_id", user_id}},
        std::move(payload), instance_name);
  };
}

ReplicationRemoteJoinRestServlet::ReplicationRemoteJoinRestServlet(
    ReplicationRuntime runtime, ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse ReplicationRemoteJoinRestServlet::handle_request(
    pcp::http::SynapseRequest& request,
    const pcp::Json& content,
    const pcp::http::PathCaptures& path_args) {
  auto& handler =
      require_handler(handlers_.federation_handler, "federation_handler");
  auto log = pcp::logging::get_logger("synapse.replication.http.membership");

  const std::string& room_id = require_path_arg(path_args, "room_id");
  const std::string& user_id = require_path_arg(path_args, "user_id");
  const std::vector<std::string> remote_room_hosts =
      get_string_vector(content, "remote_room_hosts");
  const pcp::Json& event_content = content.at("content");

  const pcp::types::Requester requester =
      pcp::types::Requester::deserialize(content.at("requester"));
  attach_request_requester(request, requester);

  log->infof("remote_join: %s into room: %s", user_id.c_str(), room_id.c_str());

  const auto [event_id, stream_id] = handler->do_invite_join(
      remote_room_hosts, room_id, user_id, event_content);

  return {
      pcp::api::HttpStatus::OK,
      pcp::Json{{"event_id", event_id}, {"stream_id", stream_id}},
  };
}

// --- ReplicationRemoteKnockRestServlet ---

ReplicationEndpointSpec ReplicationRemoteKnockRestServlet::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {"room_id", "user_id"};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationRemoteKnockRestServlet::serialize_payload(
    const pcp::types::Requester& requester,
    const std::string& /*room_id*/,
    const std::string& /*user_id*/,
    const std::vector<std::string>& remote_room_hosts,
    const pcp::Json& content) {
  return pcp::Json{
      {"requester", requester.serialize()},
      {"remote_room_hosts", remote_room_hosts},
      {"content", content},
  };
}

ReplicationRemoteKnockRestServlet::ClientFn
ReplicationRemoteKnockRestServlet::make_client(ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const pcp::types::Requester& requester,
             const std::string& room_id,
             const std::string& user_id,
             const std::vector<std::string>& remote_room_hosts,
             const pcp::Json& content,
             const std::string& instance_name) -> pcp::Json {
    pcp::Json payload = serialize_payload(requester, room_id, user_id,
                                          remote_room_hosts, content);
    return ReplicationEndpoint::send_replication_request(
        rt, spec, {{"room_id", room_id}, {"user_id", user_id}},
        std::move(payload), instance_name);
  };
}

ReplicationRemoteKnockRestServlet::ReplicationRemoteKnockRestServlet(
    ReplicationRuntime runtime, ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse ReplicationRemoteKnockRestServlet::handle_request(
    pcp::http::SynapseRequest& request,
    const pcp::Json& content,
    const pcp::http::PathCaptures& path_args) {
  auto& handler =
      require_handler(handlers_.federation_handler, "federation_handler");
  auto log = pcp::logging::get_logger("synapse.replication.http.membership");

  const std::string& room_id = require_path_arg(path_args, "room_id");
  const std::string& user_id = require_path_arg(path_args, "user_id");
  const std::vector<std::string> remote_room_hosts =
      get_string_vector(content, "remote_room_hosts");
  const pcp::Json& event_content = content.at("content");

  const pcp::types::Requester requester =
      pcp::types::Requester::deserialize(content.at("requester"));
  attach_request_requester(request, requester);

  log->debugf("remote_knock: %s on room: %s", user_id.c_str(), room_id.c_str());

  const auto [event_id, stream_id] =
      handler->do_knock(remote_room_hosts, room_id, user_id, event_content);

  return {
      pcp::api::HttpStatus::OK,
      pcp::Json{{"event_id", event_id}, {"stream_id", stream_id}},
  };
}

// --- ReplicationRemoteRejectInviteRestServlet ---

ReplicationEndpointSpec
ReplicationRemoteRejectInviteRestServlet::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {"invite_event_id"};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationRemoteRejectInviteRestServlet::serialize_payload(
    const std::string& /*invite_event_id*/,
    const std::optional<std::string>& txn_id,
    const pcp::types::Requester& requester,
    const pcp::Json& content) {
  return pcp::Json{
      {"txn_id", optional_string_to_json(txn_id)},
      {"requester", requester.serialize()},
      {"content", content},
  };
}

ReplicationRemoteRejectInviteRestServlet::ClientFn
ReplicationRemoteRejectInviteRestServlet::make_client(
    ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const std::string& invite_event_id,
             const std::optional<std::string>& txn_id,
             const pcp::types::Requester& requester,
             const pcp::Json& content,
             const std::string& instance_name) -> pcp::Json {
    pcp::Json payload =
        serialize_payload(invite_event_id, txn_id, requester, content);
    return ReplicationEndpoint::send_replication_request(
        rt, spec, {{"invite_event_id", invite_event_id}}, std::move(payload),
        instance_name);
  };
}

ReplicationRemoteRejectInviteRestServlet::
    ReplicationRemoteRejectInviteRestServlet(ReplicationRuntime runtime,
                                             ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse ReplicationRemoteRejectInviteRestServlet::handle_request(
    pcp::http::SynapseRequest& request,
    const pcp::Json& content,
    const pcp::http::PathCaptures& path_args) {
  auto& handler =
      require_handler(handlers_.room_member_handler, "room_member_handler");

  const std::string& invite_event_id =
      require_path_arg(path_args, "invite_event_id");
  const std::optional<std::string> txn_id =
      get_optional_string(content, "txn_id");
  const pcp::Json& event_content = content.at("content");

  const pcp::types::Requester requester =
      pcp::types::Requester::deserialize(content.at("requester"));
  attach_request_requester(request, requester);

  const auto [event_id, stream_id] = handler->remote_reject_invite(
      invite_event_id, txn_id, requester, event_content);

  return {
      pcp::api::HttpStatus::OK,
      pcp::Json{{"event_id", event_id}, {"stream_id", stream_id}},
  };
}

// --- ReplicationRemoteRescindKnockRestServlet ---

ReplicationEndpointSpec
ReplicationRemoteRescindKnockRestServlet::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {"knock_event_id"};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationRemoteRescindKnockRestServlet::serialize_payload(
    const std::string& /*knock_event_id*/,
    const std::optional<std::string>& txn_id,
    const pcp::types::Requester& requester,
    const pcp::Json& content) {
  return pcp::Json{
      {"txn_id", optional_string_to_json(txn_id)},
      {"requester", requester.serialize()},
      {"content", content},
  };
}

ReplicationRemoteRescindKnockRestServlet::ClientFn
ReplicationRemoteRescindKnockRestServlet::make_client(
    ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const std::string& knock_event_id,
             const std::optional<std::string>& txn_id,
             const pcp::types::Requester& requester,
             const pcp::Json& content,
             const std::string& instance_name) -> pcp::Json {
    pcp::Json payload =
        serialize_payload(knock_event_id, txn_id, requester, content);
    return ReplicationEndpoint::send_replication_request(
        rt, spec, {{"knock_event_id", knock_event_id}}, std::move(payload),
        instance_name);
  };
}

ReplicationRemoteRescindKnockRestServlet::
    ReplicationRemoteRescindKnockRestServlet(ReplicationRuntime runtime,
                                             ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse ReplicationRemoteRescindKnockRestServlet::handle_request(
    pcp::http::SynapseRequest& request,
    const pcp::Json& content,
    const pcp::http::PathCaptures& path_args) {
  auto& handler =
      require_handler(handlers_.room_member_handler, "room_member_handler");

  const std::string& knock_event_id =
      require_path_arg(path_args, "knock_event_id");
  const std::optional<std::string> txn_id =
      get_optional_string(content, "txn_id");
  const pcp::Json& event_content = content.at("content");

  const pcp::types::Requester requester =
      pcp::types::Requester::deserialize(content.at("requester"));
  attach_request_requester(request, requester);

  const auto [event_id, stream_id] = handler->remote_rescind_knock(
      knock_event_id, txn_id, requester, event_content);

  return {
      pcp::api::HttpStatus::OK,
      pcp::Json{{"event_id", event_id}, {"stream_id", stream_id}},
  };
}

// --- ReplicationUserJoinedLeftRoomRestServlet ---

ReplicationEndpointSpec
ReplicationUserJoinedLeftRoomRestServlet::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {"room_id", "user_id", "change"};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationUserJoinedLeftRoomRestServlet::serialize_payload(
    const std::string& /*room_id*/,
    const std::string& /*user_id*/,
    const std::string& change) {
  if (change != "left") {
    throw std::invalid_argument("Expected change == 'left', got '" + change +
                                "'");
  }
  return pcp::Json::object();
}

ReplicationUserJoinedLeftRoomRestServlet::ClientFn
ReplicationUserJoinedLeftRoomRestServlet::make_client(
    ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const std::string& room_id,
             const std::string& user_id,
             const std::string& change,
             const std::string& instance_name) -> pcp::Json {
    pcp::Json payload = serialize_payload(room_id, user_id, change);
    return ReplicationEndpoint::send_replication_request(
        rt, spec,
        {{"room_id", room_id}, {"user_id", user_id}, {"change", change}},
        std::move(payload), instance_name);
  };
}

ReplicationUserJoinedLeftRoomRestServlet::
    ReplicationUserJoinedLeftRoomRestServlet(ReplicationRuntime runtime,
                                             ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse ReplicationUserJoinedLeftRoomRestServlet::handle_request(
    pcp::http::SynapseRequest& /*request*/,
    const pcp::Json& /*content*/,
    const pcp::http::PathCaptures& path_args) {
  auto log = pcp::logging::get_logger("synapse.replication.http.membership");

  const std::string& room_id = require_path_arg(path_args, "room_id");
  const std::string& user_id = require_path_arg(path_args, "user_id");
  const std::string& change = require_path_arg(path_args, "change");

  log->infof("user membership change: %s in %s", user_id.c_str(),
             room_id.c_str());

  const pcp::types::UserID user = pcp::types::UserID::from_string(user_id);

  if (change == "left") {
    if (handlers_.user_left_room_fn) {
      handlers_.user_left_room_fn(user, room_id);
    } else if (auto* dist = handlers_.effective_distributor(); dist != nullptr) {
      pcp::util::user_left_room(*dist, user.to_string(), room_id);
    } else {
      throw std::runtime_error(
          "Replication handler not configured: distributor (user_left_room)");
    }
  } else {
    throw std::runtime_error("Unrecognized change: '" + change + "'");
  }

  return {pcp::api::HttpStatus::OK, pcp::Json::object()};
}

void register_membership_servlets(const ReplicationRuntime& runtime,
                                  const ReplicationHandlers& handlers,
                                  pcp::http::HttpServer& http_server) {
  std::make_shared<ReplicationRemoteJoinRestServlet>(runtime, handlers)
      ->register_servlet(http_server);
  std::make_shared<ReplicationRemoteRejectInviteRestServlet>(runtime, handlers)
      ->register_servlet(http_server);
  std::make_shared<ReplicationUserJoinedLeftRoomRestServlet>(runtime, handlers)
      ->register_servlet(http_server);
  std::make_shared<ReplicationRemoteKnockRestServlet>(runtime, handlers)
      ->register_servlet(http_server);
  std::make_shared<ReplicationRemoteRescindKnockRestServlet>(runtime, handlers)
      ->register_servlet(http_server);
}

// ============================================================================
// 4. devices.py — 5 эндпоинтов списков устройств и кросс-подписей
// ============================================================================

ReplicationEndpointSpec
ReplicationNotifyDeviceUpdateRestServlet::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {"user_id"};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationNotifyDeviceUpdateRestServlet::serialize_payload(
    const std::string& /*user_id*/,
    const std::vector<std::string>& device_ids) {
  return pcp::Json{{"device_ids", device_ids}};
}

ReplicationNotifyDeviceUpdateRestServlet::ClientFn
ReplicationNotifyDeviceUpdateRestServlet::make_client(
    ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const std::string& user_id,
             const std::vector<std::string>& device_ids,
             const std::string& instance_name) -> pcp::Json {
    return ReplicationEndpoint::send_replication_request(
        rt, spec, {{"user_id", user_id}},
        serialize_payload(user_id, device_ids), instance_name);
  };
}

ReplicationNotifyDeviceUpdateRestServlet::
    ReplicationNotifyDeviceUpdateRestServlet(ReplicationRuntime runtime,
                                             ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse ReplicationNotifyDeviceUpdateRestServlet::handle_request(
    pcp::http::SynapseRequest& /*request*/,
    const pcp::Json& content,
    const pcp::http::PathCaptures& path_args) {
  auto& handler = require_handler(handlers_.device_handler, "device_handler");

  const std::string& user_id = require_path_arg(path_args, "user_id");
  const std::vector<std::string> device_ids =
      get_string_vector(content, "device_ids");

  if (auto span = pcp::logging::active_span()) {
    span->set_tag("user_id", user_id);
    span->set_tag("device_ids", format_string_list_repr(device_ids));
  }

  handler->notify_device_update(user_id, device_ids);
  return {pcp::api::HttpStatus::OK, pcp::Json::object()};
}

// --- ReplicationNotifyUserSignatureUpdateRestServlet ---

ReplicationEndpointSpec
ReplicationNotifyUserSignatureUpdateRestServlet::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {"from_user_id"};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationNotifyUserSignatureUpdateRestServlet::serialize_payload(
    const std::string& /*from_user_id*/,
    const std::vector<std::string>& user_ids) {
  return pcp::Json{{"user_ids", user_ids}};
}

ReplicationNotifyUserSignatureUpdateRestServlet::ClientFn
ReplicationNotifyUserSignatureUpdateRestServlet::make_client(
    ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const std::string& from_user_id,
             const std::vector<std::string>& user_ids,
             const std::string& instance_name) -> pcp::Json {
    return ReplicationEndpoint::send_replication_request(
        rt, spec, {{"from_user_id", from_user_id}},
        serialize_payload(from_user_id, user_ids), instance_name);
  };
}

ReplicationNotifyUserSignatureUpdateRestServlet::
    ReplicationNotifyUserSignatureUpdateRestServlet(
        ReplicationRuntime runtime, ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse
ReplicationNotifyUserSignatureUpdateRestServlet::handle_request(
    pcp::http::SynapseRequest& /*request*/,
    const pcp::Json& content,
    const pcp::http::PathCaptures& path_args) {
  auto& handler = require_handler(handlers_.device_handler, "device_handler");

  const std::string& from_user_id = require_path_arg(path_args, "from_user_id");
  const std::vector<std::string> user_ids =
      get_string_vector(content, "user_ids");

  if (auto span = pcp::logging::active_span()) {
    span->set_tag("from_user_id", from_user_id);
    span->set_tag("user_ids", format_string_list_repr(user_ids));
  }

  handler->notify_user_signature_update(from_user_id, user_ids);
  return {pcp::api::HttpStatus::OK, pcp::Json::object()};
}

// --- ReplicationMultiUserDevicesResyncRestServlet ---

ReplicationEndpointSpec
ReplicationMultiUserDevicesResyncRestServlet::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationMultiUserDevicesResyncRestServlet::serialize_payload(
    const std::vector<std::string>& user_ids) {
  return pcp::Json{{"user_ids", user_ids}};
}

ReplicationMultiUserDevicesResyncRestServlet::ClientFn
ReplicationMultiUserDevicesResyncRestServlet::make_client(
    ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const std::vector<std::string>& user_ids,
             const std::string& instance_name) -> pcp::Json {
    return ReplicationEndpoint::send_replication_request(
        rt, spec, {}, serialize_payload(user_ids), instance_name);
  };
}

ReplicationMultiUserDevicesResyncRestServlet::
    ReplicationMultiUserDevicesResyncRestServlet(ReplicationRuntime runtime,
                                                 ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse
ReplicationMultiUserDevicesResyncRestServlet::handle_request(
    pcp::http::SynapseRequest& /*request*/,
    const pcp::Json& content,
    const pcp::http::PathCaptures& /*path_args*/) {
  auto log = pcp::logging::get_logger("synapse.replication.http.devices");

  std::shared_ptr<DeviceListUpdaterInterface> updater =
      handlers_.device_list_updater;
  if (!updater && handlers_.device_handler) {
    updater = handlers_.device_handler->device_list_updater();
  }
  if (!updater) {
    throw std::runtime_error(
        "Replication handler not configured: device_list_updater");
  }

  const std::vector<std::string> user_ids =
      get_string_vector(content, "user_ids");
  const std::string repr_ids = format_string_list_repr(user_ids);

  log->infof("Resync for %s", repr_ids.c_str());
  if (auto span = pcp::logging::active_span()) {
    span->set_tag("user_ids", repr_ids);
  }

  const auto multi_user_devices = updater->multi_user_device_resync(user_ids);
  pcp::Json response = pcp::Json::object();
  for (const auto& [uid, devices_opt] : multi_user_devices) {
    response[uid] =
        devices_opt.has_value() ? *devices_opt : pcp::Json(nullptr);
  }

  return {pcp::api::HttpStatus::OK, std::move(response)};
}

// --- ReplicationHandleNewDeviceUpdateRestServlet ---

ReplicationEndpointSpec
ReplicationHandleNewDeviceUpdateRestServlet::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationHandleNewDeviceUpdateRestServlet::serialize_payload() {
  return pcp::Json::object();
}

ReplicationHandleNewDeviceUpdateRestServlet::ClientFn
ReplicationHandleNewDeviceUpdateRestServlet::make_client(
    ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const std::string& instance_name) -> pcp::Json {
    return ReplicationEndpoint::send_replication_request(
        rt, spec, {}, serialize_payload(), instance_name);
  };
}

ReplicationHandleNewDeviceUpdateRestServlet::
    ReplicationHandleNewDeviceUpdateRestServlet(ReplicationRuntime runtime,
                                                ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse
ReplicationHandleNewDeviceUpdateRestServlet::handle_request(
    pcp::http::SynapseRequest& /*request*/,
    const pcp::Json& /*content*/,
    const pcp::http::PathCaptures& /*path_args*/) {
  auto& handler = require_handler(handlers_.device_handler, "device_handler");
  handler->handle_new_device_update();
  return {pcp::api::HttpStatus::OK, pcp::Json::object()};
}

// --- ReplicationDeviceHandleRoomUnPartialStated ---

ReplicationEndpointSpec
ReplicationDeviceHandleRoomUnPartialStated::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {"room_id"};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationDeviceHandleRoomUnPartialStated::serialize_payload(
    const std::string& /*room_id*/) {
  return pcp::Json::object();
}

ReplicationDeviceHandleRoomUnPartialStated::ClientFn
ReplicationDeviceHandleRoomUnPartialStated::make_client(
    ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const std::string& room_id,
             const std::string& instance_name) -> pcp::Json {
    return ReplicationEndpoint::send_replication_request(
        rt, spec, {{"room_id", room_id}}, serialize_payload(room_id),
        instance_name);
  };
}

ReplicationDeviceHandleRoomUnPartialStated::
    ReplicationDeviceHandleRoomUnPartialStated(ReplicationRuntime runtime,
                                               ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse ReplicationDeviceHandleRoomUnPartialStated::handle_request(
    pcp::http::SynapseRequest& /*request*/,
    const pcp::Json& /*content*/,
    const pcp::http::PathCaptures& path_args) {
  auto& handler = require_handler(handlers_.device_handler, "device_handler");
  const std::string& room_id = require_path_arg(path_args, "room_id");
  handler->handle_room_un_partial_stated(room_id);
  return {pcp::api::HttpStatus::OK, pcp::Json::object()};
}

void register_devices_servlets(const ReplicationRuntime& runtime,
                               const ReplicationHandlers& handlers,
                               pcp::http::HttpServer& http_server) {
  std::make_shared<ReplicationNotifyDeviceUpdateRestServlet>(runtime, handlers)
      ->register_servlet(http_server);
  std::make_shared<ReplicationNotifyUserSignatureUpdateRestServlet>(runtime,
                                                                    handlers)
      ->register_servlet(http_server);
  std::make_shared<ReplicationMultiUserDevicesResyncRestServlet>(runtime,
                                                                 handlers)
      ->register_servlet(http_server);
  std::make_shared<ReplicationHandleNewDeviceUpdateRestServlet>(runtime,
                                                                handlers)
      ->register_servlet(http_server);
  std::make_shared<ReplicationDeviceHandleRoomUnPartialStated>(runtime,
                                                               handlers)
      ->register_servlet(http_server);
}

// ============================================================================
// 5. account_data.py — 6 эндпоинтов данных аккаунта и тегов комнат
// ============================================================================

ReplicationEndpointSpec
ReplicationAddUserAccountDataRestServlet::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {"user_id", "account_data_type"};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationAddUserAccountDataRestServlet::serialize_payload(
    const std::string& /*user_id*/,
    const std::string& /*account_data_type*/,
    const pcp::Json& content) {
  return pcp::Json{{"content", content}};
}

ReplicationAddUserAccountDataRestServlet::ClientFn
ReplicationAddUserAccountDataRestServlet::make_client(
    ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const std::string& user_id,
             const std::string& account_data_type,
             const pcp::Json& content,
             const std::string& instance_name) -> pcp::Json {
    return ReplicationEndpoint::send_replication_request(
        rt, spec,
        {{"user_id", user_id}, {"account_data_type", account_data_type}},
        serialize_payload(user_id, account_data_type, content), instance_name);
  };
}

ReplicationAddUserAccountDataRestServlet::
    ReplicationAddUserAccountDataRestServlet(ReplicationRuntime runtime,
                                             ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse ReplicationAddUserAccountDataRestServlet::handle_request(
    pcp::http::SynapseRequest& /*request*/,
    const pcp::Json& content,
    const pcp::http::PathCaptures& path_args) {
  auto& handler = require_handler(handlers_.account_data_handler,
                                  "account_data_handler");
  const std::string& user_id = require_path_arg(path_args, "user_id");
  const std::string& account_data_type =
      require_path_arg(path_args, "account_data_type");

  const std::int64_t max_stream_id = handler->add_account_data_for_user(
      user_id, account_data_type, content.at("content"));

  return {pcp::api::HttpStatus::OK, pcp::Json{{"max_stream_id", max_stream_id}}};
}

// --- ReplicationRemoveUserAccountDataRestServlet ---

ReplicationEndpointSpec
ReplicationRemoveUserAccountDataRestServlet::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {"user_id", "account_data_type"};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationRemoveUserAccountDataRestServlet::serialize_payload(
    const std::string& /*user_id*/,
    const std::string& /*account_data_type*/) {
  return pcp::Json::object();
}

ReplicationRemoveUserAccountDataRestServlet::ClientFn
ReplicationRemoveUserAccountDataRestServlet::make_client(
    ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const std::string& user_id,
             const std::string& account_data_type,
             const std::string& instance_name) -> pcp::Json {
    return ReplicationEndpoint::send_replication_request(
        rt, spec,
        {{"user_id", user_id}, {"account_data_type", account_data_type}},
        serialize_payload(user_id, account_data_type), instance_name);
  };
}

ReplicationRemoveUserAccountDataRestServlet::
    ReplicationRemoveUserAccountDataRestServlet(ReplicationRuntime runtime,
                                                ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse
ReplicationRemoveUserAccountDataRestServlet::handle_request(
    pcp::http::SynapseRequest& /*request*/,
    const pcp::Json& /*content*/,
    const pcp::http::PathCaptures& path_args) {
  auto& handler = require_handler(handlers_.account_data_handler,
                                  "account_data_handler");
  const std::string& user_id = require_path_arg(path_args, "user_id");
  const std::string& account_data_type =
      require_path_arg(path_args, "account_data_type");

  const std::int64_t max_stream_id =
      handler->remove_account_data_for_user(user_id, account_data_type);

  return {pcp::api::HttpStatus::OK, pcp::Json{{"max_stream_id", max_stream_id}}};
}

// --- ReplicationAddRoomAccountDataRestServlet ---

ReplicationEndpointSpec
ReplicationAddRoomAccountDataRestServlet::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {"user_id", "room_id", "account_data_type"};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationAddRoomAccountDataRestServlet::serialize_payload(
    const std::string& /*user_id*/,
    const std::string& /*room_id*/,
    const std::string& /*account_data_type*/,
    const pcp::Json& content) {
  return pcp::Json{{"content", content}};
}

ReplicationAddRoomAccountDataRestServlet::ClientFn
ReplicationAddRoomAccountDataRestServlet::make_client(
    ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const std::string& user_id,
             const std::string& room_id,
             const std::string& account_data_type,
             const pcp::Json& content,
             const std::string& instance_name) -> pcp::Json {
    return ReplicationEndpoint::send_replication_request(
        rt, spec,
        {{"user_id", user_id},
         {"room_id", room_id},
         {"account_data_type", account_data_type}},
        serialize_payload(user_id, room_id, account_data_type, content),
        instance_name);
  };
}

ReplicationAddRoomAccountDataRestServlet::
    ReplicationAddRoomAccountDataRestServlet(ReplicationRuntime runtime,
                                             ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse ReplicationAddRoomAccountDataRestServlet::handle_request(
    pcp::http::SynapseRequest& /*request*/,
    const pcp::Json& content,
    const pcp::http::PathCaptures& path_args) {
  auto& handler = require_handler(handlers_.account_data_handler,
                                  "account_data_handler");
  const std::string& user_id = require_path_arg(path_args, "user_id");
  const std::string& room_id = require_path_arg(path_args, "room_id");
  const std::string& account_data_type =
      require_path_arg(path_args, "account_data_type");

  const std::int64_t max_stream_id = handler->add_account_data_to_room(
      user_id, room_id, account_data_type, content.at("content"));

  return {pcp::api::HttpStatus::OK, pcp::Json{{"max_stream_id", max_stream_id}}};
}

// --- ReplicationRemoveRoomAccountDataRestServlet ---

ReplicationEndpointSpec
ReplicationRemoveRoomAccountDataRestServlet::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {"user_id", "room_id", "account_data_type"};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationRemoveRoomAccountDataRestServlet::serialize_payload(
    const std::string& /*user_id*/,
    const std::string& /*room_id*/,
    const std::string& /*account_data_type*/,
    const pcp::Json& /*content*/) {
  return pcp::Json::object();
}

ReplicationRemoveRoomAccountDataRestServlet::ClientFn
ReplicationRemoveRoomAccountDataRestServlet::make_client(
    ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const std::string& user_id,
             const std::string& room_id,
             const std::string& account_data_type,
             const std::string& instance_name) -> pcp::Json {
    return ReplicationEndpoint::send_replication_request(
        rt, spec,
        {{"user_id", user_id},
         {"room_id", room_id},
         {"account_data_type", account_data_type}},
        serialize_payload(user_id, room_id, account_data_type), instance_name);
  };
}

ReplicationRemoveRoomAccountDataRestServlet::
    ReplicationRemoveRoomAccountDataRestServlet(ReplicationRuntime runtime,
                                                ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse
ReplicationRemoveRoomAccountDataRestServlet::handle_request(
    pcp::http::SynapseRequest& /*request*/,
    const pcp::Json& /*content*/,
    const pcp::http::PathCaptures& path_args) {
  auto& handler = require_handler(handlers_.account_data_handler,
                                  "account_data_handler");
  const std::string& user_id = require_path_arg(path_args, "user_id");
  const std::string& room_id = require_path_arg(path_args, "room_id");
  const std::string& account_data_type =
      require_path_arg(path_args, "account_data_type");

  const std::int64_t max_stream_id = handler->remove_account_data_for_room(
      user_id, room_id, account_data_type);

  return {pcp::api::HttpStatus::OK, pcp::Json{{"max_stream_id", max_stream_id}}};
}

// --- ReplicationAddTagRestServlet ---

ReplicationEndpointSpec ReplicationAddTagRestServlet::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {"user_id", "room_id", "tag"};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationAddTagRestServlet::serialize_payload(
    const std::string& /*user_id*/,
    const std::string& /*room_id*/,
    const std::string& /*tag*/,
    const pcp::Json& content) {
  return pcp::Json{{"content", content}};
}

ReplicationAddTagRestServlet::ClientFn
ReplicationAddTagRestServlet::make_client(ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const std::string& user_id,
             const std::string& room_id,
             const std::string& tag,
             const pcp::Json& content,
             const std::string& instance_name) -> pcp::Json {
    return ReplicationEndpoint::send_replication_request(
        rt, spec, {{"user_id", user_id}, {"room_id", room_id}, {"tag", tag}},
        serialize_payload(user_id, room_id, tag, content), instance_name);
  };
}

ReplicationAddTagRestServlet::ReplicationAddTagRestServlet(
    ReplicationRuntime runtime, ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse ReplicationAddTagRestServlet::handle_request(
    pcp::http::SynapseRequest& /*request*/,
    const pcp::Json& content,
    const pcp::http::PathCaptures& path_args) {
  auto& handler = require_handler(handlers_.account_data_handler,
                                  "account_data_handler");
  const std::string& user_id = require_path_arg(path_args, "user_id");
  const std::string& room_id = require_path_arg(path_args, "room_id");
  const std::string& tag = require_path_arg(path_args, "tag");

  const std::int64_t max_stream_id =
      handler->add_tag_to_room(user_id, room_id, tag, content.at("content"));

  return {pcp::api::HttpStatus::OK, pcp::Json{{"max_stream_id", max_stream_id}}};
}

// --- ReplicationRemoveTagRestServlet ---

ReplicationEndpointSpec ReplicationRemoveTagRestServlet::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {"user_id", "room_id", "tag"};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationRemoveTagRestServlet::serialize_payload(
    const std::string& /*user_id*/,
    const std::string& /*room_id*/,
    const std::string& /*tag*/) {
  return pcp::Json::object();
}

ReplicationRemoveTagRestServlet::ClientFn
ReplicationRemoveTagRestServlet::make_client(ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const std::string& user_id,
             const std::string& room_id,
             const std::string& tag,
             const std::string& instance_name) -> pcp::Json {
    return ReplicationEndpoint::send_replication_request(
        rt, spec, {{"user_id", user_id}, {"room_id", room_id}, {"tag", tag}},
        serialize_payload(user_id, room_id, tag), instance_name);
  };
}

ReplicationRemoveTagRestServlet::ReplicationRemoveTagRestServlet(
    ReplicationRuntime runtime, ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse ReplicationRemoveTagRestServlet::handle_request(
    pcp::http::SynapseRequest& /*request*/,
    const pcp::Json& /*content*/,
    const pcp::http::PathCaptures& path_args) {
  auto& handler = require_handler(handlers_.account_data_handler,
                                  "account_data_handler");
  const std::string& user_id = require_path_arg(path_args, "user_id");
  const std::string& room_id = require_path_arg(path_args, "room_id");
  const std::string& tag = require_path_arg(path_args, "tag");

  const std::int64_t max_stream_id =
      handler->remove_tag_from_room(user_id, room_id, tag);

  return {pcp::api::HttpStatus::OK, pcp::Json{{"max_stream_id", max_stream_id}}};
}

void register_account_data_servlets(const ReplicationRuntime& runtime,
                                    const ReplicationHandlers& handlers,
                                    pcp::http::HttpServer& http_server) {
  std::make_shared<ReplicationAddUserAccountDataRestServlet>(runtime, handlers)
      ->register_servlet(http_server);
  std::make_shared<ReplicationAddRoomAccountDataRestServlet>(runtime, handlers)
      ->register_servlet(http_server);
  std::make_shared<ReplicationAddTagRestServlet>(runtime, handlers)
      ->register_servlet(http_server);
  std::make_shared<ReplicationRemoveTagRestServlet>(runtime, handlers)
      ->register_servlet(http_server);

  if (runtime.config != nullptr &&
      runtime.config->experimental.msc3391_enabled) {
    std::make_shared<ReplicationRemoveUserAccountDataRestServlet>(runtime,
                                                                  handlers)
        ->register_servlet(http_server);
    std::make_shared<ReplicationRemoveRoomAccountDataRestServlet>(runtime,
                                                                  handlers)
        ->register_servlet(http_server);
  }
}

// ============================================================================
// 6. register.py — 2 эндпоинта регистрации пользователей
// ============================================================================

ReplicationEndpointSpec ReplicationRegisterServlet::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {"user_id"};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationRegisterServlet::serialize_payload(
    const RegisterUserParams& params) {
  return serialize_payload(params.user_id,
                           params.password_hash,
                           params.was_guest,
                           params.make_guest,
                           params.appservice_id,
                           params.create_profile_with_displayname,
                           params.admin,
                           params.user_type,
                           params.address,
                           params.shadow_banned,
                           params.approved);
}

pcp::Json ReplicationRegisterServlet::serialize_payload(
    const std::string& /*user_id*/,
    const std::optional<std::string>& password_hash,
    bool was_guest,
    bool make_guest,
    const std::optional<std::string>& appservice_id,
    const std::optional<std::string>& create_profile_with_displayname,
    bool admin,
    const std::optional<std::string>& user_type,
    const std::optional<std::string>& address,
    bool shadow_banned,
    bool approved) {
  return pcp::Json{
      {"password_hash", optional_string_to_json(password_hash)},
      {"was_guest", was_guest},
      {"make_guest", make_guest},
      {"appservice_id", optional_string_to_json(appservice_id)},
      {"create_profile_with_displayname",
       optional_string_to_json(create_profile_with_displayname)},
      {"admin", admin},
      {"user_type", optional_string_to_json(user_type)},
      {"address", optional_string_to_json(address)},
      {"shadow_banned", shadow_banned},
      {"approved", approved},
  };
}

ReplicationRegisterServlet::ClientFn ReplicationRegisterServlet::make_client(
    ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const RegisterUserParams& params,
             const std::string& instance_name) -> pcp::Json {
    return ReplicationEndpoint::send_replication_request(
        rt, spec, {{"user_id", params.user_id}}, serialize_payload(params),
        instance_name);
  };
}

ReplicationRegisterServlet::ReplicationRegisterServlet(
    ReplicationRuntime runtime, ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {
  if (runtime_.config != nullptr &&
      runtime_.config->experimental.msc3866.enabled &&
      runtime_.config->experimental.msc3866.require_approval_for_new_accounts) {
    approval_default_ = false;
  } else {
    approval_default_ = true;
  }
}

ReplicationResponse ReplicationRegisterServlet::handle_request(
    pcp::http::SynapseRequest& /*request*/,
    const pcp::Json& content,
    const pcp::http::PathCaptures& path_args) {
  auto& handler = require_handler(handlers_.registration_handler,
                                  "registration_handler");

  const std::string& user_id = require_path_arg(path_args, "user_id");
  const std::optional<std::string> address =
      get_optional_string(content, "address");
  handler->check_registration_ratelimit(address);

  const bool admin = content.at("admin").get<bool>();
  // Учётные записи администраторов по умолчанию всегда считаются одобренными.
  const bool approved_default = admin ? true : approval_default_;
  const bool approved =
      (content.contains("approved") && content.at("approved").is_boolean())
          ? content.at("approved").get<bool>()
          : approved_default;

  RegisterUserParams params;
  params.user_id = user_id;
  params.password_hash = get_optional_string(content, "password_hash");
  params.was_guest = content.at("was_guest").get<bool>();
  params.make_guest = content.at("make_guest").get<bool>();
  params.appservice_id = get_optional_string(content, "appservice_id");
  params.create_profile_with_displayname =
      get_optional_string(content, "create_profile_with_displayname");
  params.admin = admin;
  params.user_type = get_optional_string(content, "user_type");
  params.address = address;
  params.shadow_banned = content.at("shadow_banned").get<bool>();
  params.approved = approved;

  handler->register_with_store(params);

  return {pcp::api::HttpStatus::OK, pcp::Json::object()};
}

// --- ReplicationPostRegisterActionsServlet ---

ReplicationEndpointSpec
ReplicationPostRegisterActionsServlet::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {"user_id"};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationPostRegisterActionsServlet::serialize_payload(
    const std::string& /*user_id*/,
    const pcp::Json& auth_result,
    const std::optional<std::string>& access_token) {
  return pcp::Json{
      {"auth_result", auth_result},
      {"access_token", optional_string_to_json(access_token)},
  };
}

ReplicationPostRegisterActionsServlet::ClientFn
ReplicationPostRegisterActionsServlet::make_client(ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const std::string& user_id,
             const pcp::Json& auth_result,
             const std::optional<std::string>& access_token,
             const std::string& instance_name) -> pcp::Json {
    return ReplicationEndpoint::send_replication_request(
        rt, spec, {{"user_id", user_id}},
        serialize_payload(user_id, auth_result, access_token), instance_name);
  };
}

ReplicationPostRegisterActionsServlet::ReplicationPostRegisterActionsServlet(
    ReplicationRuntime runtime, ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse ReplicationPostRegisterActionsServlet::handle_request(
    pcp::http::SynapseRequest& /*request*/,
    const pcp::Json& content,
    const pcp::http::PathCaptures& path_args) {
  auto& handler = require_handler(handlers_.registration_handler,
                                  "registration_handler");

  const std::string& user_id = require_path_arg(path_args, "user_id");
  const pcp::Json& auth_result = content.at("auth_result");
  const std::optional<std::string> access_token =
      get_optional_string(content, "access_token");

  handler->post_registration_actions(user_id, auth_result, access_token);

  return {pcp::api::HttpStatus::OK, pcp::Json::object()};
}

void register_register_servlets(const ReplicationRuntime& runtime,
                                const ReplicationHandlers& handlers,
                                pcp::http::HttpServer& http_server) {
  std::make_shared<ReplicationRegisterServlet>(runtime, handlers)
      ->register_servlet(http_server);
  std::make_shared<ReplicationPostRegisterActionsServlet>(runtime, handlers)
      ->register_servlet(http_server);
}

// ============================================================================
// 7. push.py — 3 эндпоинта управления pushers и копирования push-правил
// ============================================================================

ReplicationEndpointSpec ReplicationRemovePusherRestServlet::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {"user_id"};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationRemovePusherRestServlet::serialize_payload(
    const std::string& app_id,
    const std::string& pushkey,
    const std::string& /*user_id*/) {
  return pcp::Json{{"app_id", app_id}, {"pushkey", pushkey}};
}

ReplicationRemovePusherRestServlet::ClientFn
ReplicationRemovePusherRestServlet::make_client(ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const std::string& app_id,
             const std::string& pushkey,
             const std::string& user_id,
             const std::string& instance_name) -> pcp::Json {
    return ReplicationEndpoint::send_replication_request(
        rt, spec, {{"user_id", user_id}},
        serialize_payload(app_id, pushkey, user_id), instance_name);
  };
}

ReplicationRemovePusherRestServlet::ReplicationRemovePusherRestServlet(
    ReplicationRuntime runtime, ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse ReplicationRemovePusherRestServlet::handle_request(
    pcp::http::SynapseRequest& /*request*/,
    const pcp::Json& content,
    const pcp::http::PathCaptures& path_args) {
  const std::string& user_id = require_path_arg(path_args, "user_id");
  const std::string app_id = content.at("app_id").get<std::string>();
  const std::string pushkey = content.at("pushkey").get<std::string>();

  if (handlers_.remove_pusher_fn) {
    handlers_.remove_pusher_fn(app_id, pushkey, user_id);
  } else if (handlers_.pusher_pool) {
    handlers_.pusher_pool->remove_pusher(app_id, pushkey, user_id);
  } else {
    throw std::runtime_error(
        "Replication handler not configured: pusher_pool (remove_pusher)");
  }

  return {pcp::api::HttpStatus::OK, pcp::Json::object()};
}

// --- ReplicationCopyPusherRestServlet ---

ReplicationEndpointSpec ReplicationCopyPusherRestServlet::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {"user_id", "old_room_id", "new_room_id"};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationCopyPusherRestServlet::serialize_payload(
    const std::string& /*user_id*/,
    const std::string& /*old_room_id*/,
    const std::string& /*new_room_id*/) {
  return pcp::Json::object();
}

ReplicationCopyPusherRestServlet::ClientFn
ReplicationCopyPusherRestServlet::make_client(ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const std::string& user_id,
             const std::string& old_room_id,
             const std::string& new_room_id,
             const std::string& instance_name) -> pcp::Json {
    return ReplicationEndpoint::send_replication_request(
        rt, spec,
        {{"user_id", user_id},
         {"old_room_id", old_room_id},
         {"new_room_id", new_room_id}},
        serialize_payload(user_id, old_room_id, new_room_id), instance_name);
  };
}

ReplicationCopyPusherRestServlet::ReplicationCopyPusherRestServlet(
    ReplicationRuntime runtime, ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse ReplicationCopyPusherRestServlet::handle_request(
    pcp::http::SynapseRequest& /*request*/,
    const pcp::Json& /*content*/,
    const pcp::http::PathCaptures& path_args) {
  const std::string& user_id = require_path_arg(path_args, "user_id");
  const std::string& old_room_id = require_path_arg(path_args, "old_room_id");
  const std::string& new_room_id = require_path_arg(path_args, "new_room_id");

  if (handlers_.copy_push_rules_from_room_to_room_for_user_fn) {
    handlers_.copy_push_rules_from_room_to_room_for_user_fn(
        old_room_id, new_room_id, user_id);
  } else if (auto* store = handlers_.effective_store();
             store != nullptr && store->push_rules != nullptr) {
    store->push_rules->copy_push_rules_from_room_to_room_for_user(
        old_room_id, new_room_id, user_id);
  } else {
    throw std::runtime_error(
        "Replication handler not configured: store.push_rules "
        "(copy_push_rules_from_room_to_room_for_user)");
  }

  return {pcp::api::HttpStatus::OK, pcp::Json::object()};
}

// --- ReplicationDeleteAllPushersForUserRestServlet ---

ReplicationEndpointSpec
ReplicationDeleteAllPushersForUserRestServlet::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {"user_id"};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationDeleteAllPushersForUserRestServlet::serialize_payload(
    const std::string& /*user_id*/) {
  return pcp::Json::object();
}

ReplicationDeleteAllPushersForUserRestServlet::ClientFn
ReplicationDeleteAllPushersForUserRestServlet::make_client(
    ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const std::string& user_id,
             const std::string& instance_name) -> pcp::Json {
    return ReplicationEndpoint::send_replication_request(
        rt, spec, {{"user_id", user_id}}, serialize_payload(user_id),
        instance_name);
  };
}

ReplicationDeleteAllPushersForUserRestServlet::
    ReplicationDeleteAllPushersForUserRestServlet(ReplicationRuntime runtime,
                                                  ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse
ReplicationDeleteAllPushersForUserRestServlet::handle_request(
    pcp::http::SynapseRequest& /*request*/,
    const pcp::Json& /*content*/,
    const pcp::http::PathCaptures& path_args) {
  const std::string& user_id = require_path_arg(path_args, "user_id");

  if (handlers_.delete_all_pushers_for_user_fn) {
    handlers_.delete_all_pushers_for_user_fn(user_id);
  } else if (auto* store = handlers_.effective_store();
             store != nullptr && store->pushers != nullptr) {
    store->pushers->delete_all_pushers_for_user(user_id);
  } else {
    throw std::runtime_error(
        "Replication handler not configured: store.pushers "
        "(delete_all_pushers_for_user)");
  }

  return {pcp::api::HttpStatus::OK, pcp::Json::object()};
}

void register_push_servlets(const ReplicationRuntime& runtime,
                            const ReplicationHandlers& handlers,
                            pcp::http::HttpServer& http_server) {
  std::make_shared<ReplicationRemovePusherRestServlet>(runtime, handlers)
      ->register_servlet(http_server);
  std::make_shared<ReplicationCopyPusherRestServlet>(runtime, handlers)
      ->register_servlet(http_server);
  std::make_shared<ReplicationDeleteAllPushersForUserRestServlet>(runtime,
                                                                  handlers)
      ->register_servlet(http_server);
}

// ============================================================================
// 8. profile.py — 2 эндпоинта обновления и удаления полей профиля
// ============================================================================

ReplicationEndpointSpec ReplicationProfileSetField::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {"user_id"};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationProfileSetField::serialize_payload(
    const std::string& /*user_id*/,
    const pcp::types::Requester& requester,
    const std::string& field_name,
    const pcp::Json& new_value,
    bool by_admin,
    bool propagate) {
  return pcp::Json{
      {"requester", requester.user().to_string()},
      {"field_name", field_name},
      {"new_value", new_value},
      {"by_admin", by_admin},
      {"propagate", propagate},
  };
}

ReplicationProfileSetField::ClientFn ReplicationProfileSetField::make_client(
    ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const std::string& user_id,
             const pcp::types::Requester& requester,
             const std::string& field_name,
             const pcp::Json& new_value,
             bool by_admin,
             bool propagate,
             const std::string& instance_name) -> pcp::Json {
    return ReplicationEndpoint::send_replication_request(
        rt, spec, {{"user_id", user_id}},
        serialize_payload(user_id, requester, field_name, new_value, by_admin,
                          propagate),
        instance_name);
  };
}

ReplicationProfileSetField::ReplicationProfileSetField(
    ReplicationRuntime runtime, ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse ReplicationProfileSetField::handle_request(
    pcp::http::SynapseRequest& /*request*/,
    const pcp::Json& content,
    const pcp::http::PathCaptures& path_args) {
  auto& handler = require_handler(handlers_.profile_handler, "profile_handler");

  const std::string& user_id = require_path_arg(path_args, "user_id");
  const pcp::types::UserID target_user =
      pcp::types::UserID::from_string(user_id);
  const pcp::types::Requester requester = pcp::types::create_requester(
      content.at("requester").get<std::string>());
  const std::string field_name = content.at("field_name").get<std::string>();
  const pcp::Json& new_value = content.at("new_value");
  const bool by_admin = content.at("by_admin").get<bool>();
  const bool propagate = content.at("propagate").get<bool>();

  handler->set_field(target_user, requester, field_name, new_value, by_admin,
                     propagate);

  return {pcp::api::HttpStatus::OK, pcp::Json::object()};
}

// --- ReplicationProfileDeleteField ---

ReplicationEndpointSpec ReplicationProfileDeleteField::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {"user_id"};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationProfileDeleteField::serialize_payload(
    const std::string& /*user_id*/,
    const pcp::types::Requester& requester,
    const std::string& field_name,
    bool by_admin) {
  return pcp::Json{
      {"requester", requester.user().to_string()},
      {"field_name", field_name},
      {"by_admin", by_admin},
  };
}

ReplicationProfileDeleteField::ClientFn
ReplicationProfileDeleteField::make_client(ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const std::string& user_id,
             const pcp::types::Requester& requester,
             const std::string& field_name,
             bool by_admin,
             const std::string& instance_name) -> pcp::Json {
    return ReplicationEndpoint::send_replication_request(
        rt, spec, {{"user_id", user_id}},
        serialize_payload(user_id, requester, field_name, by_admin),
        instance_name);
  };
}

ReplicationProfileDeleteField::ReplicationProfileDeleteField(
    ReplicationRuntime runtime, ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse ReplicationProfileDeleteField::handle_request(
    pcp::http::SynapseRequest& /*request*/,
    const pcp::Json& content,
    const pcp::http::PathCaptures& path_args) {
  auto& handler = require_handler(handlers_.profile_handler, "profile_handler");

  const std::string& user_id = require_path_arg(path_args, "user_id");
  const pcp::types::UserID target_user =
      pcp::types::UserID::from_string(user_id);
  const pcp::types::Requester requester = pcp::types::create_requester(
      content.at("requester").get<std::string>());
  const std::string field_name = content.at("field_name").get<std::string>();
  const bool by_admin = content.at("by_admin").get<bool>();

  handler->delete_profile_field(target_user, requester, field_name, by_admin);

  return {pcp::api::HttpStatus::OK, pcp::Json::object()};
}

void register_profile_servlets(const ReplicationRuntime& runtime,
                               const ReplicationHandlers& handlers,
                               pcp::http::HttpServer& http_server) {
  std::make_shared<ReplicationProfileSetField>(runtime, handlers)
      ->register_servlet(http_server);
  std::make_shared<ReplicationProfileDeleteField>(runtime, handlers)
      ->register_servlet(http_server);
}

// ============================================================================
// 9. presence.py — 2 эндпоинта обновления присутствия пользователей
// ============================================================================

ReplicationEndpointSpec ReplicationBumpPresenceActiveTime::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {"user_id"};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationBumpPresenceActiveTime::serialize_payload(
    const std::string& /*user_id*/,
    const std::optional<std::string>& device_id) {
  return pcp::Json{{"device_id", optional_string_to_json(device_id)}};
}

ReplicationBumpPresenceActiveTime::ClientFn
ReplicationBumpPresenceActiveTime::make_client(ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const std::string& user_id,
             const std::optional<std::string>& device_id,
             const std::string& instance_name) -> pcp::Json {
    return ReplicationEndpoint::send_replication_request(
        rt, spec, {{"user_id", user_id}},
        serialize_payload(user_id, device_id), instance_name);
  };
}

ReplicationBumpPresenceActiveTime::ReplicationBumpPresenceActiveTime(
    ReplicationRuntime runtime, ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse ReplicationBumpPresenceActiveTime::handle_request(
    pcp::http::SynapseRequest& /*request*/,
    const pcp::Json& content,
    const pcp::http::PathCaptures& path_args) {
  auto& handler =
      require_handler(handlers_.presence_handler, "presence_handler");

  const std::string& user_id = require_path_arg(path_args, "user_id");
  const std::optional<std::string> device_id =
      get_optional_string(content, "device_id");

  handler->bump_presence_active_time(pcp::types::UserID::from_string(user_id),
                                     device_id);

  return {pcp::api::HttpStatus::OK, pcp::Json::object()};
}

// --- ReplicationPresenceSetState ---

ReplicationEndpointSpec ReplicationPresenceSetState::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {"user_id"};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationPresenceSetState::serialize_payload(
    const std::string& /*user_id*/,
    const std::optional<std::string>& device_id,
    const pcp::Json& state,
    bool force_notify,
    bool is_sync) {
  return pcp::Json{
      {"device_id", optional_string_to_json(device_id)},
      {"state", state},
      {"force_notify", force_notify},
      {"is_sync", is_sync},
  };
}

ReplicationPresenceSetState::ClientFn ReplicationPresenceSetState::make_client(
    ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const std::string& user_id,
             const std::optional<std::string>& device_id,
             const pcp::Json& state,
             bool force_notify,
             bool is_sync,
             const std::string& instance_name) -> pcp::Json {
    return ReplicationEndpoint::send_replication_request(
        rt, spec, {{"user_id", user_id}},
        serialize_payload(user_id, device_id, state, force_notify, is_sync),
        instance_name);
  };
}

ReplicationPresenceSetState::ReplicationPresenceSetState(
    ReplicationRuntime runtime, ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse ReplicationPresenceSetState::handle_request(
    pcp::http::SynapseRequest& /*request*/,
    const pcp::Json& content,
    const pcp::http::PathCaptures& path_args) {
  auto& handler =
      require_handler(handlers_.presence_handler, "presence_handler");

  const std::string& user_id = require_path_arg(path_args, "user_id");
  const std::optional<std::string> device_id =
      get_optional_string(content, "device_id");
  const pcp::Json& state = content.at("state");
  const bool force_notify = content.at("force_notify").get<bool>();
  const bool is_sync =
      (content.contains("is_sync") && content.at("is_sync").is_boolean())
          ? content.at("is_sync").get<bool>()
          : false;

  handler->set_state(pcp::types::UserID::from_string(user_id), device_id, state,
                     force_notify, is_sync);

  return {pcp::api::HttpStatus::OK, pcp::Json::object()};
}

void register_presence_servlets(const ReplicationRuntime& runtime,
                                const ReplicationHandlers& handlers,
                                pcp::http::HttpServer& http_server) {
  std::make_shared<ReplicationBumpPresenceActiveTime>(runtime, handlers)
      ->register_servlet(http_server);
  std::make_shared<ReplicationPresenceSetState>(runtime, handlers)
      ->register_servlet(http_server);
}

// ============================================================================
// 10. login.py — RegisterDeviceReplicationServlet
// ============================================================================

ReplicationEndpointSpec RegisterDeviceReplicationServlet::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {"user_id"};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json RegisterDeviceReplicationServlet::serialize_payload(
    const RegisterDeviceParams& params) {
  return serialize_payload(params.user_id,
                           params.device_id,
                           params.initial_display_name,
                           params.is_guest,
                           params.is_appservice_ghost,
                           params.should_issue_refresh_token,
                           params.auth_provider_id,
                           params.auth_provider_session_id);
}

pcp::Json RegisterDeviceReplicationServlet::serialize_payload(
    const std::string& /*user_id*/,
    const std::optional<std::string>& device_id,
    const std::optional<std::string>& initial_display_name,
    bool is_guest,
    bool is_appservice_ghost,
    bool should_issue_refresh_token,
    const std::optional<std::string>& auth_provider_id,
    const std::optional<std::string>& auth_provider_session_id) {
  return pcp::Json{
      {"device_id", optional_string_to_json(device_id)},
      {"initial_display_name", optional_string_to_json(initial_display_name)},
      {"is_guest", is_guest},
      {"is_appservice_ghost", is_appservice_ghost},
      {"should_issue_refresh_token", should_issue_refresh_token},
      {"auth_provider_id", optional_string_to_json(auth_provider_id)},
      {"auth_provider_session_id",
       optional_string_to_json(auth_provider_session_id)},
  };
}

RegisterDeviceReplicationServlet::ClientFn
RegisterDeviceReplicationServlet::make_client(ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const RegisterDeviceParams& params,
             const std::string& instance_name) -> pcp::Json {
    return ReplicationEndpoint::send_replication_request(
        rt, spec, {{"user_id", params.user_id}}, serialize_payload(params),
        instance_name);
  };
}

RegisterDeviceReplicationServlet::RegisterDeviceReplicationServlet(
    ReplicationRuntime runtime, ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse RegisterDeviceReplicationServlet::handle_request(
    pcp::http::SynapseRequest& /*request*/,
    const pcp::Json& content,
    const pcp::http::PathCaptures& path_args) {
  auto& handler = require_handler(handlers_.registration_handler,
                                  "registration_handler");

  RegisterDeviceParams params;
  params.user_id = require_path_arg(path_args, "user_id");
  params.device_id = get_optional_string(content, "device_id");
  params.initial_display_name =
      get_optional_string(content, "initial_display_name");
  params.is_guest = content.at("is_guest").get<bool>();
  params.is_appservice_ghost = content.at("is_appservice_ghost").get<bool>();
  params.should_issue_refresh_token =
      content.at("should_issue_refresh_token").get<bool>();
  params.auth_provider_id = get_optional_string(content, "auth_provider_id");
  params.auth_provider_session_id =
      get_optional_string(content, "auth_provider_session_id");

  pcp::Json res = handler->register_device_inner(params);
  return {pcp::api::HttpStatus::OK, std::move(res)};
}

void register_login_servlets(const ReplicationRuntime& runtime,
                             const ReplicationHandlers& handlers,
                             pcp::http::HttpServer& http_server) {
  std::make_shared<RegisterDeviceReplicationServlet>(runtime, handlers)
      ->register_servlet(http_server);
}

// ============================================================================
// 11. streams.py — ReplicationGetStreamUpdates
// ============================================================================

ReplicationEndpointSpec ReplicationGetStreamUpdates::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {"stream_name"};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationGetStreamUpdates::serialize_payload(
    const std::string& /*stream_name*/,
    std::int64_t from_token,
    std::int64_t upto_token) {
  return pcp::Json{{"from_token", from_token}, {"upto_token", upto_token}};
}

ReplicationGetStreamUpdates::ClientFn ReplicationGetStreamUpdates::make_client(
    ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const std::string& stream_name,
             std::int64_t from_token,
             std::int64_t upto_token,
             const std::string& instance_name) -> pcp::Json {
    return ReplicationEndpoint::send_replication_request(
        rt, spec, {{"stream_name", stream_name}},
        serialize_payload(stream_name, from_token, upto_token), instance_name);
  };
}

ReplicationGetStreamUpdates::ReplicationGetStreamUpdates(
    ReplicationRuntime runtime)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)) {}

ReplicationResponse ReplicationGetStreamUpdates::handle_request(
    pcp::http::SynapseRequest& request,
    const pcp::Json& /*content*/,
    const pcp::http::PathCaptures& path_args) {
  const std::string& stream_name = require_path_arg(path_args, "stream_name");
  const auto streams = runtime_.resolve_streams_by_name();
  const auto it = streams.find(stream_name);
  if (it == streams.end() || !it->second) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "Unknown stream");
  }

  const std::int64_t from_token =
      pcp::http::parse_integer_required(request, "from_token");
  const std::int64_t upto_token =
      pcp::http::parse_integer_required(request, "upto_token");

  const StreamUpdatesResult result =
      it->second->get_updates_since(instance_name_, from_token, upto_token);

  return {
      pcp::api::HttpStatus::OK,
      pcp::Json{
          {"updates", result.updates},
          {"upto_token", result.upto_token},
          {"limited", result.limited},
      },
  };
}

void register_streams_servlets(const ReplicationRuntime& runtime,
                               pcp::http::HttpServer& http_server) {
  std::make_shared<ReplicationGetStreamUpdates>(runtime)->register_servlet(
      http_server);
}

// ============================================================================
// 12. delayed_events.py — 2 эндпоинта отложенных событий (MSC4140)
// ============================================================================

ReplicationEndpointSpec
ReplicationAddedDelayedEventRestServlet::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationAddedDelayedEventRestServlet::serialize_payload(
    std::int64_t next_send_ts) {
  return pcp::Json{{"next_send_ts", next_send_ts}};
}

ReplicationAddedDelayedEventRestServlet::ClientFn
ReplicationAddedDelayedEventRestServlet::make_client(
    ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             std::int64_t next_send_ts,
             const std::string& instance_name) -> pcp::Json {
    return ReplicationEndpoint::send_replication_request(
        rt, spec, {}, serialize_payload(next_send_ts), instance_name);
  };
}

ReplicationAddedDelayedEventRestServlet::
    ReplicationAddedDelayedEventRestServlet(ReplicationRuntime runtime,
                                            ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse ReplicationAddedDelayedEventRestServlet::handle_request(
    pcp::http::SynapseRequest& /*request*/,
    const pcp::Json& content,
    const pcp::http::PathCaptures& /*path_args*/) {
  auto& handler = require_handler(handlers_.delayed_events_handler,
                                  "delayed_events_handler");
  const std::int64_t next_send_ts =
      parse_json_int64(content.at("next_send_ts"), "next_send_ts");
  handler->on_added(next_send_ts);
  return {pcp::api::HttpStatus::OK, pcp::Json::object()};
}

// --- ReplicationCancelDelayedEventsForUserRestServlet ---

ReplicationEndpointSpec
ReplicationCancelDelayedEventsForUserRestServlet::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {"user_localpart"};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationCancelDelayedEventsForUserRestServlet::serialize_payload(
    const std::string& /*user_localpart*/) {
  return pcp::Json::object();
}

ReplicationCancelDelayedEventsForUserRestServlet::ClientFn
ReplicationCancelDelayedEventsForUserRestServlet::make_client(
    ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const std::string& user_localpart,
             const std::string& instance_name) -> pcp::Json {
    return ReplicationEndpoint::send_replication_request(
        rt, spec, {{"user_localpart", user_localpart}},
        serialize_payload(user_localpart), instance_name);
  };
}

ReplicationCancelDelayedEventsForUserRestServlet::
    ReplicationCancelDelayedEventsForUserRestServlet(
        ReplicationRuntime runtime, ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse
ReplicationCancelDelayedEventsForUserRestServlet::handle_request(
    pcp::http::SynapseRequest& /*request*/,
    const pcp::Json& /*content*/,
    const pcp::http::PathCaptures& path_args) {
  auto& handler = require_handler(handlers_.delayed_events_handler,
                                  "delayed_events_handler");
  const std::string& user_localpart =
      require_path_arg(path_args, "user_localpart");
  handler->cancel_all_for_user(user_localpart);
  return {pcp::api::HttpStatus::OK, pcp::Json::object()};
}

void register_delayed_events_servlets(const ReplicationRuntime& runtime,
                                      const ReplicationHandlers& handlers,
                                      pcp::http::HttpServer& http_server) {
  std::make_shared<ReplicationAddedDelayedEventRestServlet>(runtime, handlers)
      ->register_servlet(http_server);
  std::make_shared<ReplicationCancelDelayedEventsForUserRestServlet>(runtime,
                                                                     handlers)
      ->register_servlet(http_server);
}

// ============================================================================
// 13. state.py — ReplicationUpdateCurrentStateRestServlet
// ============================================================================

ReplicationEndpointSpec
ReplicationUpdateCurrentStateRestServlet::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {"room_id"};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationUpdateCurrentStateRestServlet::serialize_payload(
    const std::string& /*room_id*/) {
  return pcp::Json::object();
}

ReplicationUpdateCurrentStateRestServlet::ClientFn
ReplicationUpdateCurrentStateRestServlet::make_client(
    ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const std::string& room_id,
             const std::string& instance_name) -> pcp::Json {
    return ReplicationEndpoint::send_replication_request(
        rt, spec, {{"room_id", room_id}}, serialize_payload(room_id),
        instance_name);
  };
}

ReplicationUpdateCurrentStateRestServlet::
    ReplicationUpdateCurrentStateRestServlet(ReplicationRuntime runtime,
                                             ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {
  if (runtime_.config != nullptr &&
      !runtime_.config->worker.events_shard_config.instances.empty()) {
    events_shard_config_ = runtime_.config->worker.events_shard_config;
  } else {
    events_shard_config_ = pcp::config::RoutableShardedWorkerHandlingConfig(
        {instance_name_});
  }
}

ReplicationResponse ReplicationUpdateCurrentStateRestServlet::handle_request(
    pcp::http::SynapseRequest& /*request*/,
    const pcp::Json& /*content*/,
    const pcp::http::PathCaptures& path_args) {
  const std::string& room_id = require_path_arg(path_args, "room_id");

  const std::string& writer_instance =
      events_shard_config_.get_instance(room_id);
  if (writer_instance != instance_name_) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "/update_current_state request was routed to the wrong worker");
  }

  if (handlers_.update_current_state_fn) {
    handlers_.update_current_state_fn(room_id);
  } else if (handlers_.state_handler) {
    handlers_.state_handler->update_current_state(room_id);
  } else {
    throw std::runtime_error(
        "Replication handler not configured: state_handler "
        "(update_current_state)");
  }

  return {pcp::api::HttpStatus::OK, pcp::Json::object()};
}

void register_state_servlets(const ReplicationRuntime& runtime,
                             const ReplicationHandlers& handlers,
                             pcp::http::HttpServer& http_server) {
  const std::string local_instance = runtime.effective_instance_name();
  bool is_event_writer = true;
  if (runtime.config != nullptr) {
    const auto& writers = runtime.config->worker.writers.events;
    is_event_writer =
        std::find(writers.begin(), writers.end(), local_instance) !=
        writers.end();
  }
  if (is_event_writer) {
    std::make_shared<ReplicationUpdateCurrentStateRestServlet>(runtime,
                                                               handlers)
        ->register_servlet(http_server);
  }
}

// ============================================================================
// 14. deactivate_account.py — ReplicationNotifyAccountDeactivatedServlet
// ============================================================================

ReplicationEndpointSpec
ReplicationNotifyAccountDeactivatedServlet::endpoint_spec() {
  ReplicationEndpointSpec spec;
  spec.name = std::string(NAME);
  spec.path_args = {"user_id"};
  spec.method = std::string(METHOD);
  spec.cache = CACHE;
  spec.wait_for_streams = WAIT_FOR_STREAMS;
  return spec;
}

pcp::Json ReplicationNotifyAccountDeactivatedServlet::serialize_payload(
    const std::string& /*user_id*/, bool by_admin) {
  return pcp::Json{{"by_admin", by_admin}};
}

ReplicationNotifyAccountDeactivatedServlet::ClientFn
ReplicationNotifyAccountDeactivatedServlet::make_client(
    ReplicationRuntime runtime) {
  const auto spec = endpoint_spec();
  return [rt = std::move(runtime), spec](
             const std::string& user_id,
             bool by_admin,
             const std::string& instance_name) -> pcp::Json {
    return ReplicationEndpoint::send_replication_request(
        rt, spec, {{"user_id", user_id}}, serialize_payload(user_id, by_admin),
        instance_name);
  };
}

ReplicationNotifyAccountDeactivatedServlet::
    ReplicationNotifyAccountDeactivatedServlet(ReplicationRuntime runtime,
                                               ReplicationHandlers handlers)
    : ReplicationEndpoint(endpoint_spec(), std::move(runtime)),
      handlers_(std::move(handlers)) {}

ReplicationResponse ReplicationNotifyAccountDeactivatedServlet::handle_request(
    pcp::http::SynapseRequest& /*request*/,
    const pcp::Json& content,
    const pcp::http::PathCaptures& path_args) {
  auto& handler = require_handler(handlers_.deactivate_account_handler,
                                  "deactivate_account_handler");

  const std::string& user_id = require_path_arg(path_args, "user_id");
  const bool by_admin = content.at("by_admin").get<bool>();

  handler->notify_account_deactivated(user_id, by_admin);

  return {pcp::api::HttpStatus::OK, pcp::Json::object()};
}

void register_deactivate_account_servlets(const ReplicationRuntime& runtime,
                                          const ReplicationHandlers& handlers,
                                          pcp::http::HttpServer& http_server) {
  std::make_shared<ReplicationNotifyAccountDeactivatedServlet>(runtime,
                                                               handlers)
      ->register_servlet(http_server);
}

// ============================================================================
// 15. __init__.py — Общая регистрация сервлетов и ReplicationRestResource
// ============================================================================

void register_servlets(const ReplicationRuntime& runtime,
                       const ReplicationHandlers& handlers,
                       pcp::http::HttpServer& http_server) {
  register_send_events_servlets(runtime, handlers, http_server);
  register_federation_servlets(runtime, handlers, http_server);
  register_presence_servlets(runtime, handlers, http_server);
  register_membership_servlets(runtime, handlers, http_server);
  register_streams_servlets(runtime, http_server);
  register_account_data_servlets(runtime, handlers, http_server);
  register_push_servlets(runtime, handlers, http_server);
  register_state_servlets(runtime, handlers, http_server);
  register_devices_servlets(runtime, handlers, http_server);
  register_profile_servlets(runtime, handlers, http_server);

  // Следующие эндпоинты регистрируются только в главном процессе (worker_app is None).
  const bool is_main_process =
      (runtime.config == nullptr) ||
      (!runtime.config->worker.worker_app.has_value());
  if (is_main_process) {
    register_login_servlets(runtime, handlers, http_server);
    register_register_servlets(runtime, handlers, http_server);
    register_delayed_events_servlets(runtime, handlers, http_server);
    register_deactivate_account_servlets(runtime, handlers, http_server);
  }
}

ReplicationRestResource::ReplicationRestResource(ReplicationRuntime runtime,
                                                 ReplicationHandlers handlers)
    : pcp::http::JsonResource(runtime.clock,
                              runtime.config,
                              /*canonical_json=*/false,
                              /*extract_context=*/true) {
  register_servlets(runtime, handlers);
}

void ReplicationRestResource::register_servlets(
    const ReplicationRuntime& runtime, const ReplicationHandlers& handlers) {
  pcp::replication::http::register_servlets(runtime, handlers, *this);
}

}  // namespace pcp::replication::http
