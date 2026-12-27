// Реализация клиента федерации и транспортного клиента Matrix.
// Перевод synapse/federation/transport/client.py и
// synapse/federation/federation_client.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/federation/federation_client.hpp"

#include "pcp/events/utils.hpp"
#include "pcp/http/servlet.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/event_federation.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/storage/databases/main/stream.hpp"
#include "pcp/util/async_helpers.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <limits>
#include <set>
#include <sstream>
#include <stdexcept>
#include <unordered_set>

namespace pcp::federation {

namespace {

std::shared_ptr<pcp::logging::Logger> transport_logger() {
  return pcp::logging::get_logger("synapse.federation.transport.client");
}

std::shared_ptr<pcp::logging::Logger> client_logger() {
  return pcp::logging::get_logger("synapse.federation.federation_client");
}

// Проверяет, что значение JSON является точным целым числом (не bool и не float)
// и помещается в int64_t.
bool is_strict_int64(const pcp::Json& value, std::int64_t& out) noexcept {
  if (value.is_number_integer()) {
    out = value.get<std::int64_t>();
    return true;
  }
  if (value.is_number_unsigned()) {
    const auto u = value.get<std::uint64_t>();
    if (u <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
      out = static_cast<std::int64_t>(u);
      return true;
    }
  }
  return false;
}

// Формирует единую ошибку MSC4528 для отклонённых приглашений с 400 M_MISSING_PARAM / M_INVALID_PARAM.
[[noreturn]] void throw_incompatible_invite_error(
    const std::string& destination,
    const pcp::api::SynapseError& err) {
  std::ostringstream msg;
  msg << "Invite was rejected by the recipient's server.\n\n"
      << "The remote homeserver (" << destination << ") returned " << err.code
      << " " << err.errcode
      << " which indicates a compatibility problem between your homeserver and the "
      << "homeserver you're trying to send the invite to (either one could be at fault).";
  throw pcp::api::SynapseError(
      pcp::api::HttpStatus::BAD_REQUEST,
      msg.str(),
      pcp::api::Codes::UNKNOWN,
      pcp::Json{
          {"cause", err.msg},
          {"destination_server", destination},
      });
}

// Собирает строковое представление списка идентификаторов для тегов и сообщений об ошибках.
std::string format_string_list(const std::vector<std::string>& items) {
  std::string out = "[";
  for (std::size_t i = 0; i < items.size(); ++i) {
    if (i > 0) {
      out += ", ";
    }
    out += "'";
    out += items[i];
    out += "'";
  }
  out += "]";
  return out;
}

}  // namespace

// ============================================================================
// Метрики клиента федерации
// ============================================================================

pcp::metrics::Counter& sent_queries_counter() {
  static pcp::metrics::Counter instance(
      "synapse_federation_client_sent_queries",
      "",
      {"type", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return instance;
}

// ============================================================================
// DataStoreFederationBaseAdapter и мост к StreamWorkerStore
// ============================================================================

pcp::api::RoomVersion DataStoreFederationBaseAdapter::get_room_version(
    const std::string& room_id) {
  return store_->room->get_room_version(room_id);
}

pcp::events::EventPtr DataStoreFederationBaseAdapter::get_event(
    const std::string& event_id,
    bool allow_rejected,
    bool allow_none) {
  return store_->events_worker->get_event(
      event_id,
      pcp::storage::main::EventRedactBehaviour::redact,
      /*get_prev_content=*/false,
      allow_rejected,
      allow_none);
}

std::unordered_map<std::string, pcp::events::EventPtr>
DataStoreFederationBaseAdapter::get_events(
    const std::vector<std::string>& event_ids) {
  return store_->events_worker->get_events(event_ids);
}

void DataStoreFederationBaseAdapter::record_event_failed_pull_attempt(
    const std::string& room_id,
    const std::string& event_id,
    const std::string& cause) {
  store_->federation->record_event_failed_pull_attempt(room_id, event_id, cause);
}

std::vector<std::string>
DataStoreFederationBaseAdapter::get_stripped_room_state_ids_from_event_context(
    const pcp::events::EventBase& event,
    const pcp::events::EventContext& context) {
  return store_->events_worker->get_stripped_room_state_ids_from_event_context(
      event, context);
}

namespace detail {

pcp::types::PersistedEventPosition stream_get_position_for_event(
    pcp::storage::main::DataStore& store,
    const std::string& event_id) {
  return store.stream->get_position_for_event(event_id);
}

}  // namespace detail

// ============================================================================
// Утилиты формирования путей и парсеры (synapse/federation/transport/client.py)
// ============================================================================

std::string create_path(std::string_view federation_prefix,
                        std::string_view path_template,
                        const std::vector<std::string>& args) {
  std::string out;
  out.reserve(federation_prefix.size() + path_template.size() + args.size() * 16);
  out.append(federation_prefix);

  std::size_t arg_idx = 0;
  for (std::size_t i = 0; i < path_template.size(); ++i) {
    if (path_template[i] == '%' && i + 1 < path_template.size() &&
        path_template[i + 1] == 's') {
      if (arg_idx >= args.size()) {
        throw std::invalid_argument(
            "Not enough arguments for federation path template: " +
            std::string(path_template));
      }
      out.append(pcp::api::url_quote(args[arg_idx++], ""));
      ++i;
    } else {
      out.push_back(path_template[i]);
    }
  }

  if (arg_idx != args.size()) {
    throw std::invalid_argument(
        "Too many arguments for federation path template: " +
        std::string(path_template));
  }
  return out;
}

std::string create_v1_path(std::string_view path_template,
                           const std::vector<std::string>& args) {
  return create_path(pcp::api::FEDERATION_V1_PREFIX, path_template, args);
}

std::string create_v2_path(std::string_view path_template,
                           const std::vector<std::string>& args) {
  return create_path(pcp::api::FEDERATION_V2_PREFIX, path_template, args);
}

SendJoinParser::SendJoinParser(pcp::api::RoomVersion room_version, bool v1_api)
    : room_version_(std::move(room_version)), v1_api_(v1_api) {}

void SendJoinParser::write(std::string_view data) {
  if (buffer_.size() + data.size() > MAX_RESPONSE_SIZE) {
    throw pcp::http::BodyExceededMaxSize(
        "SendJoinParser response exceeded max size");
  }
  buffer_.append(data.data(), data.size());
}

SendJoinResponse SendJoinParser::finish() {
  SendJoinResponse response;
  response.state_dag = std::vector<pcp::events::EventPtr>{};

  pcp::Json parsed;
  try {
    parsed = pcp::Json::parse(buffer_);
  } catch (const pcp::Json::exception& e) {
    throw std::invalid_argument(
        std::string("Failed to parse /send_join JSON response: ") + e.what());
  }

  const pcp::Json* body = nullptr;
  if (v1_api_) {
    // V1 возвращает массив вида [200, {...}]; извлекаем объектный элемент.
    if (!parsed.is_array()) {
      throw std::invalid_argument("Expected JSON array for v1 /send_join response");
    }
    for (const auto& item : parsed) {
      if (item.is_object()) {
        body = &item;
        break;
      }
    }
    if (body == nullptr) {
      return response;
    }
  } else {
    if (!parsed.is_object()) {
      throw std::invalid_argument("Expected JSON object for v2 /send_join response");
    }
    body = &parsed;
  }

  if (auto it = body->find("state"); it != body->end() && it->is_array()) {
    response.state.reserve(it->size());
    for (const auto& ev_json : *it) {
      response.state.push_back(
          pcp::events::make_event_from_dict(ev_json, room_version_));
    }
  }

  if (auto it = body->find("auth_chain"); it != body->end() && it->is_array()) {
    response.auth_events.reserve(it->size());
    for (const auto& ev_json : *it) {
      response.auth_events.push_back(
          pcp::events::make_event_from_dict(ev_json, room_version_));
    }
  }

  if (auto it = body->find("event"); it != body->end() && it->is_object()) {
    response.event_dict = *it;
    if (!response.event_dict.empty()) {
      response.event =
          pcp::events::make_event_from_dict(response.event_dict, room_version_);
    }
  }

  if (!v1_api_) {
    if (auto it = body->find("members_omitted"); it != body->end()) {
      if (!it->is_boolean()) {
        throw std::invalid_argument("members_omitted must be a boolean");
      }
      response.members_omitted = it->get<bool>();
    }

    if (auto it = body->find("servers_in_room"); it != body->end()) {
      if (!it->is_array()) {
        throw std::invalid_argument("servers_in_room must be a list of strings");
      }
      std::vector<std::string> servers;
      servers.reserve(it->size());
      for (const auto& entry : *it) {
        if (!entry.is_string()) {
          throw std::invalid_argument("servers_in_room must be a list of strings");
        }
        servers.push_back(entry.get<std::string>());
      }
      response.servers_in_room = std::move(servers);
    }

    if (room_version_.msc4242_state_dags) {
      if (auto it = body->find("state_dag"); it != body->end() && it->is_array()) {
        std::vector<pcp::events::EventPtr> dag_events;
        dag_events.reserve(it->size());
        for (const auto& ev_json : *it) {
          dag_events.push_back(
              pcp::events::make_event_from_dict(ev_json, room_version_));
        }
        response.state_dag = std::move(dag_events);
      }
    }
  }

  return response;
}

StateParser::StateParser(pcp::api::RoomVersion room_version)
    : room_version_(std::move(room_version)) {}

void StateParser::write(std::string_view data) {
  if (buffer_.size() + data.size() > MAX_RESPONSE_SIZE) {
    throw pcp::http::BodyExceededMaxSize("StateParser response exceeded max size");
  }
  buffer_.append(data.data(), data.size());
}

StateRequestResponse StateParser::finish() {
  StateRequestResponse response;

  pcp::Json parsed;
  try {
    parsed = pcp::Json::parse(buffer_);
  } catch (const pcp::Json::exception& e) {
    throw std::invalid_argument(
        std::string("Failed to parse /state JSON response: ") + e.what());
  }

  if (!parsed.is_object()) {
    throw std::invalid_argument("Expected JSON object for /state response");
  }

  if (auto it = parsed.find("pdus"); it != parsed.end() && it->is_array()) {
    response.state.reserve(it->size());
    for (const auto& ev_json : *it) {
      response.state.push_back(
          pcp::events::make_event_from_dict(ev_json, room_version_));
    }
  }

  if (auto it = parsed.find("auth_chain"); it != parsed.end() && it->is_array()) {
    response.auth_events.reserve(it->size());
    for (const auto& ev_json : *it) {
      response.auth_events.push_back(
          pcp::events::make_event_from_dict(ev_json, room_version_));
    }
  }

  return response;
}

// ============================================================================
// TransportLayerClient (synapse/federation/transport/client.py)
// ============================================================================

TransportLayerClient::TransportLayerClient(
    pcp::http::MatrixFederationHttpClient& client,
    IsMineServerNameFn is_mine_server_name)
    : client_(&client), is_mine_server_name_(std::move(is_mine_server_name)) {
  if (!is_mine_server_name_) {
    is_mine_server_name_ = [own = client.server_name()](std::string_view name) {
      return name == own;
    };
  }
}

void TransportLayerClient::shutdown() {
  if (client_ != nullptr) {
    client_->shutdown();
  }
}

pcp::Json TransportLayerClient::get_room_state_ids(
    const std::string& destination,
    const std::string& room_id,
    const std::string& event_id) {
  transport_logger()->debugf("get_room_state_ids dest=%s, room=%s",
                             destination.c_str(),
                             room_id.c_str());

  const std::string path = create_v1_path("/state_ids/%s", {room_id});
  pcp::http::QueryParams args{{"event_id", {event_id}}};
  return client_->get_json(
      destination,
      path,
      args,
      /*retry_on_dns_fail=*/true,
      /*timeout_ms=*/std::nullopt,
      /*ignore_backoff=*/false,
      /*try_trailing_slash_on_400=*/true);
}

StateRequestResponse TransportLayerClient::get_room_state(
    const pcp::api::RoomVersion& room_version,
    const std::string& destination,
    const std::string& room_id,
    const std::string& event_id) {
  const std::string path = create_v1_path("/state/%s", {room_id});
  pcp::http::QueryParams args{{"event_id", {event_id}}};
  StateParser parser(room_version);
  // Крупным комнатам требуется длительный таймаут (10 минут) при досинхронизации partial state.
  return client_->get_json_with_parser(
      destination,
      path,
      parser,
      args,
      /*retry_on_dns_fail=*/true,
      /*timeout_ms=*/600000,
      /*ignore_backoff=*/false,
      /*try_trailing_slash_on_400=*/false);
}

pcp::Json TransportLayerClient::get_event(
    const std::string& destination,
    const std::string& event_id,
    std::optional<std::int64_t> timeout_ms) {
  transport_logger()->debugf("get_pdu dest=%s, event_id=%s",
                             destination.c_str(),
                             event_id.c_str());

  const std::string path = create_v1_path("/event/%s", {event_id});
  return client_->get_json(
      destination,
      path,
      /*args=*/std::nullopt,
      /*retry_on_dns_fail=*/true,
      timeout_ms,
      /*ignore_backoff=*/false,
      /*try_trailing_slash_on_400=*/true);
}

pcp::Json TransportLayerClient::ask_policy_server_to_sign_event(
    const std::string& destination,
    const pcp::events::EventBase& event,
    std::optional<std::int64_t> timeout_ms) {
  return client_->post_json(
      destination,
      "/_matrix/policy/v1/sign",
      event.get_pdu_json(),
      /*long_retries=*/false,
      timeout_ms,
      /*ignore_backoff=*/true);
}

std::optional<pcp::Json> TransportLayerClient::backfill(
    const std::string& destination,
    const std::string& room_id,
    const std::vector<std::string>& event_tuples,
    std::int64_t limit) {
  transport_logger()->debugf(
      "backfill dest=%s, room_id=%s, event_tuples=%zu, limit=%lld",
      destination.c_str(),
      room_id.c_str(),
      event_tuples.size(),
      static_cast<long long>(limit));

  if (event_tuples.empty()) {
    return std::nullopt;
  }

  const std::string path = create_v1_path("/backfill/%s", {room_id});
  pcp::http::QueryParams args{
      {"v", event_tuples},
      {"limit", {std::to_string(limit)}},
  };
  return client_->get_json(
      destination,
      path,
      args,
      /*retry_on_dns_fail=*/true,
      /*timeout_ms=*/std::nullopt,
      /*ignore_backoff=*/false,
      /*try_trailing_slash_on_400=*/true);
}

pcp::Json TransportLayerClient::timestamp_to_event(
    const std::string& destination,
    const std::string& room_id,
    std::int64_t timestamp,
    pcp::api::Direction direction) {
  const std::string path = create_v1_path("/timestamp_to_event/%s", {room_id});
  pcp::http::QueryParams args{
      {"ts", {std::to_string(timestamp)}},
      {"dir", {std::string(pcp::api::to_string(direction))}},
  };
  return client_->get_json(
      destination,
      path,
      args,
      /*retry_on_dns_fail=*/true,
      /*timeout_ms=*/std::nullopt,
      /*ignore_backoff=*/false,
      /*try_trailing_slash_on_400=*/true);
}

pcp::Json TransportLayerClient::send_transaction(
    const Transaction& transaction,
    std::function<pcp::Json()> json_data_callback) {
  transport_logger()->debugf("send_data dest=%s, txid=%s",
                             transaction.destination.c_str(),
                             transaction.transaction_id.c_str());

  if (is_mine_server_name_ && is_mine_server_name_(transaction.destination)) {
    throw std::runtime_error("Transport layer cannot send to itself!");
  }

  const pcp::Json json_data = transaction.get_dict();
  const std::string path = create_v1_path("/send/%s", {transaction.transaction_id});

  return client_->put_json(
      transaction.destination,
      path,
      /*args=*/std::nullopt,
      std::optional<pcp::Json>(json_data),
      std::move(json_data_callback),
      /*long_retries=*/true,
      /*timeout_ms=*/std::nullopt,
      /*ignore_backoff=*/false,
      /*backoff_on_404=*/false,
      /*try_trailing_slash_on_400=*/true,
      /*backoff_on_all_error_codes=*/true);
}

pcp::Json TransportLayerClient::make_query(
    const std::string& destination,
    const std::string& query_type,
    const pcp::http::QueryParams& args,
    bool retry_on_dns_fail,
    bool ignore_backoff,
    std::string_view prefix) {
  const std::string path = create_path(prefix, "/query/%s", {query_type});
  return client_->get_json(
      destination,
      path,
      args,
      retry_on_dns_fail,
      /*timeout_ms=*/10000,
      ignore_backoff,
      /*try_trailing_slash_on_400=*/false);
}

pcp::Json TransportLayerClient::make_membership_event(
    const std::string& destination,
    const std::string& room_id,
    const std::string& user_id,
    const std::string& membership,
    const std::optional<pcp::http::QueryParams>& params) {
  if (membership != pcp::api::Membership::JOIN &&
      membership != pcp::api::Membership::LEAVE &&
      membership != pcp::api::Membership::KNOCK) {
    throw std::runtime_error(
        "make_membership_event called with membership='" + membership +
        "', must be one of join,leave,knock");
  }

  const std::string path =
      create_v1_path("/make_%s/%s/%s", {membership, room_id, user_id});

  bool ignore_backoff = false;
  bool retry_on_dns_fail = false;
  if (membership == pcp::api::Membership::LEAVE) {
    // Для событий выхода игнорируем backoff и повторяем при сбоях DNS,
    // чтобы не потерять рассинхронизированный выход из комнаты.
    ignore_backoff = true;
    retry_on_dns_fail = true;
  }

  return client_->get_json(
      destination,
      path,
      params,
      retry_on_dns_fail,
      /*timeout_ms=*/20000,
      ignore_backoff,
      /*try_trailing_slash_on_400=*/false);
}

SendJoinResponse TransportLayerClient::send_join_v1(
    const pcp::api::RoomVersion& room_version,
    const std::string& destination,
    const std::string& room_id,
    const std::string& event_id,
    const pcp::Json& content) {
  const std::string path = create_v1_path("/send_join/%s/%s", {room_id, event_id});
  SendJoinParser parser(room_version, /*v1_api=*/true);
  return client_->put_json_with_parser(
      destination,
      path,
      parser,
      /*args=*/std::nullopt,
      std::optional<pcp::Json>(content));
}

SendJoinResponse TransportLayerClient::send_join_v2(
    const pcp::api::RoomVersion& room_version,
    const std::string& destination,
    const std::string& room_id,
    const std::string& event_id,
    const pcp::Json& content,
    bool omit_members) {
  const std::string path = create_v2_path("/send_join/%s/%s", {room_id, event_id});
  pcp::http::QueryParams query_params{
      {"omit_members", {omit_members ? "true" : "false"}},
  };
  SendJoinParser parser(room_version, /*v1_api=*/false);
  return client_->put_json_with_parser(
      destination,
      path,
      parser,
      query_params,
      std::optional<pcp::Json>(content));
}

std::pair<int, pcp::Json> TransportLayerClient::send_leave_v1(
    const std::string& destination,
    const std::string& room_id,
    const std::string& event_id,
    const pcp::Json& content) {
  const std::string path = create_v1_path("/send_leave/%s/%s", {room_id, event_id});
  pcp::http::LegacyJsonSendParser parser;
  return client_->put_json_with_parser(
      destination,
      path,
      parser,
      /*args=*/std::nullopt,
      std::optional<pcp::Json>(content),
      /*json_data_callback=*/{},
      /*long_retries=*/false,
      /*timeout_ms=*/std::nullopt,
      /*ignore_backoff=*/true);
}

pcp::Json TransportLayerClient::send_leave_v2(
    const std::string& destination,
    const std::string& room_id,
    const std::string& event_id,
    const pcp::Json& content) {
  const std::string path = create_v2_path("/send_leave/%s/%s", {room_id, event_id});
  return client_->put_json(
      destination,
      path,
      /*args=*/std::nullopt,
      std::optional<pcp::Json>(content),
      /*json_data_callback=*/{},
      /*long_retries=*/false,
      /*timeout_ms=*/std::nullopt,
      /*ignore_backoff=*/true);
}

pcp::Json TransportLayerClient::send_knock_v1(
    const std::string& destination,
    const std::string& room_id,
    const std::string& event_id,
    const pcp::Json& content) {
  const std::string path = create_v1_path("/send_knock/%s/%s", {room_id, event_id});
  return client_->put_json(destination, path, /*args=*/std::nullopt, std::optional<pcp::Json>(content));
}

std::pair<int, pcp::Json> TransportLayerClient::send_invite_v1(
    const std::string& destination,
    const std::string& room_id,
    const std::string& event_id,
    const pcp::Json& content) {
  const std::string path = create_v1_path("/invite/%s/%s", {room_id, event_id});
  pcp::http::LegacyJsonSendParser parser;
  return client_->put_json_with_parser(
      destination,
      path,
      parser,
      /*args=*/std::nullopt,
      std::optional<pcp::Json>(content),
      /*json_data_callback=*/{},
      /*long_retries=*/false,
      /*timeout_ms=*/std::nullopt,
      /*ignore_backoff=*/true);
}

pcp::Json TransportLayerClient::send_invite_v2(
    const std::string& destination,
    const std::string& room_id,
    const std::string& event_id,
    const pcp::Json& content) {
  const std::string path = create_v2_path("/invite/%s/%s", {room_id, event_id});
  return client_->put_json(
      destination,
      path,
      /*args=*/std::nullopt,
      std::optional<pcp::Json>(content),
      /*json_data_callback=*/{},
      /*long_retries=*/false,
      /*timeout_ms=*/std::nullopt,
      /*ignore_backoff=*/true);
}

pcp::Json TransportLayerClient::get_public_rooms(
    const std::string& remote_server,
    std::optional<std::int64_t> limit,
    const std::optional<std::string>& since_token,
    const std::optional<pcp::Json>& search_filter,
    bool include_all_networks,
    const std::optional<std::string>& third_party_instance_id) {
  const std::string path = create_v1_path("/publicRooms");

  const bool has_filter =
      search_filter.has_value() && !search_filter->is_null() &&
      (!search_filter->is_object() || !search_filter->empty());

  if (has_filter) {
    // MSC2197: фильтрация поиска по каталогу публичных комнат через POST.
    pcp::Json data = {
        {"include_all_networks", include_all_networks},
        {"filter", *search_filter},
    };
    if (third_party_instance_id.has_value() && !third_party_instance_id->empty()) {
      data["third_party_instance_id"] = *third_party_instance_id;
    }
    if (limit.has_value() && *limit != 0) {
      data["limit"] = *limit;
    }
    if (since_token.has_value() && !since_token->empty()) {
      data["since"] = *since_token;
    }

    try {
      return client_->post_json(
          remote_server,
          path,
          data,
          /*long_retries=*/false,
          /*timeout_ms=*/std::nullopt,
          /*ignore_backoff=*/true);
    } catch (const pcp::api::HttpResponseException& e) {
      if (e.code == 403) {
        throw pcp::api::SynapseError(
            403,
            "You are not allowed to view the public rooms list of " + remote_server,
            pcp::api::Codes::FORBIDDEN);
      }
      throw;
    }
  }

  pcp::http::QueryParams args{
      {"include_all_networks", {include_all_networks ? "true" : "false"}},
  };
  if (third_party_instance_id.has_value() && !third_party_instance_id->empty()) {
    args["third_party_instance_id"] = {*third_party_instance_id};
  }
  if (limit.has_value() && *limit != 0) {
    args["limit"] = {std::to_string(*limit)};
  }
  if (since_token.has_value() && !since_token->empty()) {
    args["since"] = {*since_token};
  }

  try {
    return client_->get_json(
        remote_server,
        path,
        args,
        /*retry_on_dns_fail=*/true,
        /*timeout_ms=*/std::nullopt,
        /*ignore_backoff=*/true);
  } catch (const pcp::api::HttpResponseException& e) {
    if (e.code == 403) {
      throw pcp::api::SynapseError(
          403,
          "You are not allowed to view the public rooms list of " + remote_server,
          pcp::api::Codes::FORBIDDEN);
    }
    throw;
  }
}

pcp::Json TransportLayerClient::exchange_third_party_invite(
    const std::string& destination,
    const std::string& room_id,
    const pcp::Json& event_dict) {
  const std::string path =
      create_v1_path("/exchange_third_party_invite/%s", {room_id});
  return client_->put_json(destination, path, /*args=*/std::nullopt, std::optional<pcp::Json>(event_dict));
}

pcp::Json TransportLayerClient::send_bind_callback(
    const std::string& destination,
    const pcp::Json& bind_payload,
    std::optional<std::int64_t> timeout_ms) {
  const std::string path = create_v1_path("/3pid/onbind");
  return client_->post_json(
      destination,
      path,
      std::optional<pcp::Json>(bind_payload),
      /*long_retries=*/false,
      timeout_ms,
      /*ignore_backoff=*/false);
}

pcp::Json TransportLayerClient::get_event_auth(const std::string& destination,
                                               const std::string& room_id,
                                               const std::string& event_id) {
  const std::string path = create_v1_path("/event_auth/%s/%s", {room_id, event_id});
  return client_->get_json(destination, path);
}

pcp::Json TransportLayerClient::query_client_keys(
    const std::string& destination,
    const pcp::Json& query_content,
    std::int64_t timeout_ms) {
  const std::string path = create_v1_path("/user/keys/query");
  return client_->post_json(
      destination,
      path,
      std::optional<pcp::Json>(query_content),
      /*long_retries=*/false,
      timeout_ms);
}

pcp::Json TransportLayerClient::query_user_devices(
    const std::string& destination,
    const std::string& user_id,
    std::int64_t timeout_ms) {
  const std::string path = create_v1_path("/user/devices/%s", {user_id});
  return client_->get_json(
      destination,
      path,
      /*args=*/std::nullopt,
      /*retry_on_dns_fail=*/true,
      timeout_ms);
}

pcp::Json TransportLayerClient::claim_client_keys(
    const pcp::types::UserID& /*user*/,
    const std::string& destination,
    const pcp::Json& query_content,
    std::optional<std::int64_t> timeout_ms) {
  const std::string path = create_v1_path("/user/keys/claim");
  return client_->post_json(
      destination,
      path,
      pcp::Json{{"one_time_keys", query_content}},
      /*long_retries=*/false,
      timeout_ms);
}

pcp::Json TransportLayerClient::claim_client_keys_unstable(
    const pcp::types::UserID& /*user*/,
    const std::string& destination,
    const pcp::Json& query_content,
    std::optional<std::int64_t> timeout_ms) {
  const std::string path =
      create_path(pcp::api::FEDERATION_UNSTABLE_PREFIX, "/user/keys/claim");
  return client_->post_json(
      destination,
      path,
      pcp::Json{{"one_time_keys", query_content}},
      /*long_retries=*/false,
      timeout_ms);
}

pcp::Json TransportLayerClient::get_missing_events(
    const std::string& destination,
    const std::string& room_id,
    const std::vector<std::string>& earliest_events,
    const std::vector<std::string>& latest_events,
    std::int64_t limit,
    std::int64_t min_depth,
    std::int64_t timeout_ms,
    bool state_dag) {
  const std::string path = create_v1_path("/get_missing_events/%s", {room_id});
  pcp::Json request_body = {
      {"limit", limit},
      {"min_depth", min_depth},
      {"earliest_events", earliest_events},
      {"latest_events", latest_events},
  };
  if (state_dag) {
    request_body[std::string(pcp::api::StateDag::GET_MISSING_EVENTS_FIELD)] = true;
  }
  return client_->post_json(
      destination,
      path,
      request_body,
      /*long_retries=*/false,
      timeout_ms);
}

pcp::Json TransportLayerClient::get_room_complexity(
    const std::string& destination, const std::string& room_id) {
  const std::string path = create_path(
      pcp::api::FEDERATION_UNSTABLE_PREFIX, "/rooms/%s/complexity", {room_id});
  return client_->get_json(destination, path);
}

pcp::Json TransportLayerClient::get_room_hierarchy(
    const std::string& destination,
    const std::string& room_id,
    bool suggested_only) {
  const std::string path = create_v1_path("/hierarchy/%s", {room_id});
  pcp::http::QueryParams args{
      {"suggested_only", {suggested_only ? "true" : "false"}},
  };
  return client_->get_json(destination, path, args);
}

pcp::Json TransportLayerClient::get_room_hierarchy_unstable(
    const std::string& destination,
    const std::string& room_id,
    bool suggested_only) {
  const std::string path = create_path(
      pcp::api::FEDERATION_UNSTABLE_PREFIX,
      "/org.matrix.msc2946/hierarchy/%s",
      {room_id});
  pcp::http::QueryParams args{
      {"suggested_only", {suggested_only ? "true" : "false"}},
  };
  return client_->get_json(destination, path, args);
}

pcp::Json TransportLayerClient::get_account_status(
    const std::string& destination,
    const std::vector<std::string>& user_ids) {
  const std::string path = create_path(
      pcp::api::FEDERATION_UNSTABLE_PREFIX, "/org.matrix.msc3720/account_status");
  return client_->post_json(
      destination, path, pcp::Json{{"user_ids", user_ids}});
}

pcp::http::FederationGetFileResult TransportLayerClient::download_media_r0(
    const std::string& destination,
    const std::string& media_id,
    std::ostream& output_stream,
    std::size_t max_size,
    std::int64_t max_timeout_ms,
    pcp::api::Ratelimiter& download_ratelimiter,
    const std::string& ip_address) {
  const std::string path =
      "/_matrix/media/r0/download/" + destination + "/" + media_id;
  pcp::http::QueryParams args{
      {"allow_remote", {"false"}},
      {"timeout_ms", {std::to_string(max_timeout_ms)}},
  };
  return client_->get_file(
      destination,
      path,
      output_stream,
      download_ratelimiter,
      ip_address,
      max_size,
      args,
      /*retry_on_dns_fail=*/true,
      /*ignore_backoff=*/false,
      /*follow_redirects=*/false);
}

pcp::http::FederationGetFileResult TransportLayerClient::download_media_v3(
    const std::string& destination,
    const std::string& media_id,
    std::ostream& output_stream,
    std::size_t max_size,
    std::int64_t max_timeout_ms,
    pcp::api::Ratelimiter& download_ratelimiter,
    const std::string& ip_address) {
  const std::string path =
      "/_matrix/media/v3/download/" + destination + "/" + media_id;
  pcp::http::QueryParams args{
      {"allow_remote", {"false"}},
      {"timeout_ms", {std::to_string(max_timeout_ms)}},
      {"allow_redirect", {"true"}},
  };
  return client_->get_file(
      destination,
      path,
      output_stream,
      download_ratelimiter,
      ip_address,
      max_size,
      args,
      /*retry_on_dns_fail=*/true,
      /*ignore_backoff=*/false,
      /*follow_redirects=*/true);
}

pcp::http::FederationMultipartFileResult
TransportLayerClient::federation_download_media(
    const std::string& destination,
    const std::string& media_id,
    std::ostream& output_stream,
    std::size_t max_size,
    std::int64_t max_timeout_ms,
    pcp::api::Ratelimiter& download_ratelimiter,
    const std::string& ip_address) {
  const std::string path = "/_matrix/federation/v1/media/download/" + media_id;
  pcp::http::QueryParams args{
      {"timeout_ms", {std::to_string(max_timeout_ms)}},
  };
  return client_->federation_get_file(
      destination,
      path,
      output_stream,
      download_ratelimiter,
      ip_address,
      max_size,
      args,
      /*retry_on_dns_fail=*/true,
      /*ignore_backoff=*/false);
}

// ============================================================================
// Вспомогательные функции FederationClient (synapse/federation/federation_client.py)
// ============================================================================

TimestampToEventResponse TimestampToEventResponse::from_json_dict(
    const pcp::Json& d) {
  if (!d.is_object()) {
    throw std::invalid_argument(
        "Invalid response: expected JSON object for TimestampToEventResponse");
  }

  auto eid_it = d.find("event_id");
  if (eid_it == d.end() || !eid_it->is_string()) {
    throw std::invalid_argument(
        "Invalid response: 'event_id' must be a str but received " +
        (eid_it == d.end() ? std::string("null") : eid_it->dump()));
  }

  auto ts_it = d.find("origin_server_ts");
  std::int64_t origin_ts = 0;
  if (ts_it == d.end() || !is_strict_int64(*ts_it, origin_ts)) {
    throw std::invalid_argument(
        "Invalid response: 'origin_server_ts' must be a int but received " +
        (ts_it == d.end() ? std::string("null") : ts_it->dump()));
  }

  return TimestampToEventResponse{
      .event_id = eid_it->get<std::string>(),
      .origin_server_ts = origin_ts,
      .data = d,
  };
}

void validate_hierarchy_event(const pcp::Json& d) {
  if (!d.is_object()) {
    throw std::invalid_argument("Invalid event: must be a dict");
  }

  auto type_it = d.find("type");
  if (type_it == d.end() || !type_it->is_string()) {
    throw std::invalid_argument("Invalid event: 'event_type' must be a str");
  }

  auto sk_it = d.find("state_key");
  if (sk_it == d.end() || !sk_it->is_string()) {
    throw std::invalid_argument("Invalid event: 'state_key' must be a str");
  }

  auto content_it = d.find("content");
  if (content_it == d.end() || !content_it->is_object()) {
    throw std::invalid_argument("Invalid event: 'content' must be a dict");
  }

  auto via_it = content_it->find("via");
  if (via_it == content_it->end() || !via_it->is_array()) {
    throw std::invalid_argument("Invalid event: 'via' must be a list");
  }
  for (const auto& entry : *via_it) {
    if (!entry.is_string()) {
      throw std::invalid_argument("Invalid event: 'via' must be a list of strings");
    }
  }
}

void validate_membership_template(const pcp::Json& template_json,
                                  const std::string& origin,
                                  const pcp::api::RoomVersion& room_version,
                                  const std::string& room_id,
                                  const std::string& user_id,
                                  const std::string& membership) {
  if (!template_json.is_object()) {
    throw InvalidResponseError("make_" + membership + " template from " + origin +
                               " is not a " + membership + " event for " + user_id +
                               " in " + room_id);
  }

  auto content_it = template_json.find("content");
  const bool valid_basic =
      template_json.contains("type") && template_json["type"].is_string() &&
      template_json["type"].get<std::string_view>() == pcp::api::EventTypes::Member &&
      template_json.contains("room_id") && template_json["room_id"].is_string() &&
      template_json["room_id"].get<std::string_view>() == room_id &&
      template_json.contains("sender") && template_json["sender"].is_string() &&
      template_json["sender"].get<std::string_view>() == user_id &&
      template_json.contains("state_key") && template_json["state_key"].is_string() &&
      template_json["state_key"].get<std::string_view>() == user_id &&
      content_it != template_json.end() && content_it->is_object() &&
      content_it->contains("membership") && (*content_it)["membership"].is_string() &&
      (*content_it)["membership"].get<std::string_view>() == membership;

  if (!valid_basic) {
    throw InvalidResponseError("make_" + membership + " template from " + origin +
                               " is not a " + membership + " event for " + user_id +
                               " in " + room_id);
  }

  const std::string auth_user_key(pcp::api::EventContentFields::AUTHORISING_USER);
  if (room_version.restricted_join_rule &&
      membership == pcp::api::Membership::JOIN &&
      content_it->contains(auth_user_key)) {
    const auto& auth_user_val = (*content_it)[auth_user_key];
    if (!auth_user_val.is_string()) {
      throw InvalidResponseError("make_join template from " + origin +
                                 " has an authorising user that is not on " + origin);
    }
    const std::string auth_user = auth_user_val.get<std::string>();
    if (!pcp::types::UserID::is_valid(auth_user) ||
        pcp::types::get_domain_from_id(auth_user) != origin) {
      throw InvalidResponseError("make_join template from " + origin +
                                 " has an authorising user that is not on " + origin);
    }
  }
}

pcp::Json build_membership_event_dict(const pcp::Json& template_json,
                                      const pcp::api::RoomVersion& room_version,
                                      const std::string& room_id,
                                      const std::string& user_id,
                                      const std::string& membership,
                                      const pcp::Json& content) {
  pcp::Json event_content = pcp::Json::object();
  const std::string auth_user_key(pcp::api::EventContentFields::AUTHORISING_USER);

  if (room_version.restricted_join_rule &&
      membership == pcp::api::Membership::JOIN &&
      template_json.contains("content") &&
      template_json["content"].is_object() &&
      template_json["content"].contains(auth_user_key)) {
    event_content[auth_user_key] = template_json["content"][auth_user_key];
  }

  if (content.is_object()) {
    for (const auto& [k, v] : content.items()) {
      event_content[k] = v;
    }
  }
  event_content["membership"] = membership;

  pcp::Json event_dict = {
      {"type", std::string(pcp::api::EventTypes::Member)},
      {"room_id", room_id},
      {"sender", user_id},
      {"state_key", user_id},
      {"content", std::move(event_content)},
      {"prev_events",
       template_json.contains("prev_events") ? template_json["prev_events"]
                                             : pcp::Json(nullptr)},
      {"depth",
       template_json.contains("depth") ? template_json["depth"]
                                       : pcp::Json(nullptr)},
  };

  if (room_version.msc4242_state_dags) {
    event_dict["prev_state_events"] =
        template_json.contains("prev_state_events")
            ? template_json["prev_state_events"]
            : pcp::Json(nullptr);
  } else {
    event_dict["auth_events"] =
        template_json.contains("auth_events") ? template_json["auth_events"]
                                              : pcp::Json(nullptr);
  }

  return event_dict;
}

// ============================================================================
// FederationClient (synapse/federation/federation_client.py)
// ============================================================================

FederationClient::FederationClient(Dependencies deps)
    : FederationBase(std::move(deps.base)),
      owned_client_store_(
          deps.client_store == nullptr && store_ != nullptr
              ? std::make_unique<DataStoreFederationBaseAdapter>(*store_)
              : nullptr),
      client_store_(deps.client_store != nullptr ? deps.client_store
                                                 : owned_client_store_.get()),
      transport_layer_(deps.transport_layer),
      signing_key_(std::move(deps.signing_key)),
      get_pdu_cache_(
          pcp::util::caches::ExpiringCacheOptions<
              std::string,
              std::pair<pcp::events::EventPtr, std::string>>{
              .cache_name = "get_pdu_cache",
              .server_name = server_name_,
              .clock = clock_.get(),
              .max_len = 1000,
              .expiry_ms = 120LL * 1000LL,
              .reset_expiry_on_get = false,
          }),
      get_room_hierarchy_cache_(
          pcp::util::caches::ExpiringCacheOptions<std::pair<std::string, bool>,
                                                  RoomHierarchyResult>{
              .cache_name = "get_room_hierarchy_cache",
              .server_name = server_name_,
              .clock = clock_.get(),
              .max_len = 1000,
              .expiry_ms = 5LL * 60LL * 1000LL,
              .reset_expiry_on_get = false,
          }) {
  if (clock_ != nullptr) {
    std::weak_ptr<std::atomic<bool>> weak_alive = alive_;
    clear_tried_cache_loop_ = clock_->looping_call(
        [this, weak_alive]() {
          if (auto alive = weak_alive.lock();
              alive && alive->load(std::memory_order_acquire)) {
            this->clear_tried_cache();
          }
        },
        std::chrono::minutes(1));
  }
}

FederationClient::~FederationClient() {
  alive_->store(false, std::memory_order_release);
  if (clear_tried_cache_loop_) {
    clear_tried_cache_loop_->stop();
  }
}

void FederationClient::clear_tried_cache() {
  if (clock_ == nullptr) {
    return;
  }
  const std::int64_t now = clock_->time_msec();

  std::lock_guard<std::mutex> lock(tried_mutex_);
  std::unordered_map<std::string, std::unordered_map<std::string, std::int64_t>>
      next_map;
  for (auto& [event_id, dest_map] : pdu_destination_tried_) {
    std::unordered_map<std::string, std::int64_t> kept;
    for (const auto& [dest, ts] : dest_map) {
      if (ts + PDU_RETRY_TIME_MS > now) {
        kept.emplace(dest, ts);
      }
    }
    if (!kept.empty()) {
      next_map.emplace(event_id, std::move(kept));
    }
  }
  pdu_destination_tried_ = std::move(next_map);
}

pcp::Json FederationClient::make_query(const std::string& destination,
                                       const std::string& query_type,
                                       const pcp::http::QueryParams& args,
                                       bool retry_on_dns_fail,
                                       bool ignore_backoff) {
  sent_queries_counter()
      .labels(pcp::metrics::LabelMap{
          {"type", query_type},
          {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name_}})
      .inc();
  return transport_layer_->make_query(
      destination, query_type, args, retry_on_dns_fail, ignore_backoff);
}

pcp::Json FederationClient::query_client_keys(const std::string& destination,
                                              const pcp::Json& content,
                                              std::int64_t timeout_ms) {
  sent_queries_counter()
      .labels(pcp::metrics::LabelMap{
          {"type", "client_device_keys"},
          {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name_}})
      .inc();
  return transport_layer_->query_client_keys(destination, content, timeout_ms);
}

pcp::Json FederationClient::query_user_devices(const std::string& destination,
                                               const std::string& user_id,
                                               std::int64_t timeout_ms) {
  sent_queries_counter()
      .labels(pcp::metrics::LabelMap{
          {"type", "user_devices"},
          {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name_}})
      .inc();
  return transport_layer_->query_user_devices(destination, user_id, timeout_ms);
}

pcp::Json FederationClient::claim_client_keys(
    const pcp::types::UserID& user,
    const std::string& destination,
    const ClientKeyClaimQuery& query,
    std::optional<std::int64_t> timeout_ms) {
  auto log = client_logger();

  sent_queries_counter()
      .labels(pcp::metrics::LabelMap{
          {"type", "client_one_time_keys"},
          {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name_}})
      .inc();

  pcp::Json content = pcp::Json::object();
  pcp::Json unstable_content = pcp::Json::object();
  bool use_unstable = false;

  for (const auto& [user_id, one_time_keys] : query) {
    for (const auto& [device_id, algorithms] : one_time_keys) {
      std::int64_t total_count = 0;
      for (const auto& [_, count] : algorithms) {
        total_count += count;
      }
      if (total_count > 1) {
        use_unstable = true;
      }
      if (!algorithms.empty()) {
        // Для стабильного v1 API берём первый алгоритм.
        content[user_id][device_id] = algorithms.begin()->first;

        // Для нестабильного API разворачиваем {algo: count} в плоский список.
        pcp::Json flat = pcp::Json::array();
        for (const auto& [algorithm, count] : algorithms) {
          for (std::int64_t i = 0; i < count; ++i) {
            flat.push_back(algorithm);
          }
        }
        unstable_content[user_id][device_id] = std::move(flat);
      }
    }
  }

  if (use_unstable) {
    try {
      return transport_layer_->claim_client_keys_unstable(
          user, destination, unstable_content, timeout_ms);
    } catch (const pcp::api::HttpResponseException& e) {
      if (!pcp::http::is_unknown_endpoint(e)) {
        throw;
      }
    }
    log->debug(
        "Couldn't claim client keys with the unstable API, falling back to the v1 API");
  } else {
    log->debug("Skipping unstable claim client keys API");
  }

  return transport_layer_->claim_client_keys(user, destination, content, timeout_ms);
}

pcp::Json FederationClient::send_transaction(
    const Transaction& transaction,
    std::function<pcp::Json()> json_data_callback) {
  return transport_layer_->send_transaction(
      transaction, std::move(json_data_callback));
}

std::optional<std::vector<pcp::events::EventPtr>> FederationClient::backfill(
    const std::string& dest,
    const std::string& room_id,
    std::int64_t limit,
    const std::vector<std::string>& extremities) {
  auto scope = pcp::logging::start_active_span("backfill");
  pcp::logging::tag_args({
      {"dest", dest},
      {"room_id", room_id},
      {"limit", std::to_string(limit)},
  });
  auto log = client_logger();
  log->debugf("backfill extrem=%s", format_string_list(extremities).c_str());

  if (extremities.empty()) {
    return std::nullopt;
  }

  auto transaction_data_opt =
      transport_layer_->backfill(dest, room_id, extremities, limit);
  if (!transaction_data_opt.has_value() || !transaction_data_opt->is_object()) {
    throw InvalidResponseError("Backfill transaction_data is not a dict.");
  }

  const auto& transaction_data = *transaction_data_opt;
  log->debugf("backfill transaction_data=%s", transaction_data.dump().c_str());

  auto pdus_it = transaction_data.find("pdus");
  if (pdus_it == transaction_data.end() || !pdus_it->is_array()) {
    throw InvalidResponseError("transaction_data.pdus is not a list.");
  }

  const auto room_version = client_store_->get_room_version(room_id);

  std::vector<pcp::Json> raw_pdus;
  raw_pdus.reserve(pdus_it->size());
  for (const auto& item : *pdus_it) {
    raw_pdus.push_back(item);
  }

  auto pdus = parse_events_from_pdu_json(raw_pdus, room_version);
  pdus = check_sigs_and_hash_for_pulled_events_and_fetch(dest, pdus, room_version);
  return pdus;
}

pcp::events::EventPtr FederationClient::get_pdu_from_destination_raw(
    const std::string& destination,
    const std::string& event_id,
    const pcp::api::RoomVersion& room_version,
    std::optional<std::int64_t> timeout_ms) {
  auto log = client_logger();
  const pcp::Json transaction_data =
      transport_layer_->get_event(destination, event_id, timeout_ms);

  log->debugf("get_pdu_from_destination_raw: retrieved event id %s from %s",
              event_id.c_str(),
              destination.c_str());

  if (!transaction_data.is_object() || !transaction_data.contains("pdus") ||
      !transaction_data["pdus"].is_array()) {
    throw InvalidResponseError("get_event response missing 'pdus' array");
  }

  std::vector<pcp::Json> raw_pdus;
  raw_pdus.reserve(transaction_data["pdus"].size());
  for (const auto& item : transaction_data["pdus"]) {
    raw_pdus.push_back(item);
  }

  auto pdu_list = parse_events_from_pdu_json(raw_pdus, room_version);
  if (!pdu_list.empty() && pdu_list[0]) {
    auto pdu = pdu_list[0];
    try {
      RecordFailureCallback record_failure =
          [this](const pcp::events::EventPtr& event, const std::string& cause) {
            if (event && client_store_ != nullptr) {
              client_store_->record_event_failed_pull_attempt(
                  event->room_id(), event->event_id(), cause);
            }
          };
      return check_sigs_and_hash(room_version, pdu, record_failure);
    } catch (const InvalidEventSignatureError& e) {
      const std::string errmsg = "event id " + pdu->event_id() + ": " + e.what();
      log->warning(errmsg);
      throw pcp::api::SynapseError(403, errmsg, pcp::api::Codes::FORBIDDEN);
    }
  }

  return nullptr;
}

pcp::Json FederationClient::ask_policy_server_to_sign_event(
    const std::string& destination,
    const pcp::events::EventBase& pdu,
    std::optional<std::int64_t> timeout_ms) {
  auto scope = pcp::logging::start_active_span("ask_policy_server_to_sign_event");
  pcp::logging::tag_args({
      {"destination", destination},
      {"event_id", pdu.event_id()},
  });
  client_logger()->debugf("ask_policy_server_to_sign_event for event_id=%s from %s",
                          pdu.event_id().c_str(),
                          destination.c_str());
  return transport_layer_->ask_policy_server_to_sign_event(
      destination, pdu, timeout_ms);
}

std::optional<PulledPduInfo> FederationClient::get_pdu(
    const std::vector<std::string>& destinations,
    const std::string& event_id,
    const pcp::api::RoomVersion& room_version,
    std::optional<std::int64_t> timeout_ms) {
  auto scope = pcp::logging::start_active_span("get_pdu");
  pcp::logging::tag_args({
      {"event_id", event_id},
      {"destinations", format_string_list(destinations)},
  });
  auto log = client_logger();
  log->debugf("get_pdu(event_id=%s): from destinations=%s",
              event_id.c_str(),
              format_string_list(destinations).c_str());

  pcp::events::EventPtr event;
  std::string pull_origin;

  if (auto cached = get_pdu_cache_.get(event_id); cached.has_value()) {
    event = cached->first;
    pull_origin = cached->second;
  } else {
    for (const auto& destination : destinations) {
      const std::int64_t now = clock_ != nullptr ? clock_->time_msec() : 0;
      std::int64_t last_attempt = 0;
      {
        std::lock_guard<std::mutex> lock(tried_mutex_);
        auto& attempts = pdu_destination_tried_[event_id];
        if (auto it = attempts.find(destination); it != attempts.end()) {
          last_attempt = it->second;
        }
      }

      if (last_attempt > 0 && last_attempt + PDU_RETRY_TIME_MS > now) {
        log->debugf(
            "get_pdu(event_id=%s): skipping destination=%s because we tried it "
            "recently last_attempt=%lld and we only check every %lld (now=%lld)",
            event_id.c_str(),
            destination.c_str(),
            static_cast<long long>(last_attempt),
            static_cast<long long>(PDU_RETRY_TIME_MS),
            static_cast<long long>(now));
        continue;
      }

      try {
        event = get_pdu_from_destination_raw(
            destination, event_id, room_version, timeout_ms);
        pull_origin = destination;

        {
          std::lock_guard<std::mutex> lock(tried_mutex_);
          pdu_destination_tried_[event_id][destination] = now;
        }

        if (event) {
          get_pdu_cache_.set(event->event_id(), {event, pull_origin});
          break;
        }
      } catch (const pcp::util::NotRetryingDestination& e) {
        log->infof("get_pdu(event_id=%s): %s", event_id.c_str(), e.what());
        continue;
      } catch (const pcp::api::FederationDeniedError&) {
        log->infof(
            "get_pdu(event_id=%s): Not attempting to fetch PDU from %s because "
            "the homeserver is not on our federation whitelist",
            event_id.c_str(),
            destination.c_str());
        continue;
      } catch (const pcp::api::SynapseError& e) {
        log->infof("get_pdu(event_id=%s): Failed to get PDU from %s because %s",
                   event_id.c_str(),
                   destination.c_str(),
                   e.what());
        continue;
      } catch (const std::exception& e) {
        {
          std::lock_guard<std::mutex> lock(tried_mutex_);
          pdu_destination_tried_[event_id][destination] = now;
        }
        log->infof("get_pdu(event_id=%s): Failed to get PDU from %s because %s",
                   event_id.c_str(),
                   destination.c_str(),
                   e.what());
        continue;
      }
    }
  }

  if (!event || pull_origin.empty()) {
    return std::nullopt;
  }

  // Возвращаем независимую копию события, чтобы вызывающий мог менять internal_metadata
  // без влияния на объект внутри get_pdu_cache_.
  auto event_copy =
      pcp::events::make_event_from_dict(event->get_pdu_json(), event->room_version());
  return PulledPduInfo{
      .pdu = std::move(event_copy),
      .pull_origin = std::move(pull_origin),
  };
}

std::pair<std::vector<std::string>, std::vector<std::string>>
FederationClient::get_room_state_ids(const std::string& destination,
                                     const std::string& room_id,
                                     const std::string& event_id) {
  auto scope = pcp::logging::start_active_span("get_room_state_ids");
  pcp::logging::tag_args({
      {"destination", destination},
      {"room_id", room_id},
      {"event_id", event_id},
  });

  const pcp::Json result =
      transport_layer_->get_room_state_ids(destination, room_id, event_id);

  if (!result.is_object() || !result.contains("pdu_ids")) {
    throw InvalidResponseError("invalid response from /state_ids");
  }

  const auto& pdu_ids_json = result.at("pdu_ids");
  const pcp::Json auth_ids_json =
      result.contains("auth_chain_ids") ? result.at("auth_chain_ids")
                                        : pcp::Json::array();

  if (!pdu_ids_json.is_array() || !auth_ids_json.is_array()) {
    throw InvalidResponseError("invalid response from /state_ids");
  }

  std::vector<std::string> state_event_ids;
  state_event_ids.reserve(pdu_ids_json.size());
  for (const auto& item : pdu_ids_json) {
    if (!item.is_string()) {
      throw InvalidResponseError("invalid response from /state_ids");
    }
    state_event_ids.push_back(item.get<std::string>());
  }

  std::vector<std::string> auth_event_ids;
  auth_event_ids.reserve(auth_ids_json.size());
  for (const auto& item : auth_ids_json) {
    if (!item.is_string()) {
      throw InvalidResponseError("invalid response from /state_ids");
    }
    auth_event_ids.push_back(item.get<std::string>());
  }

  const std::string prefix(pcp::logging::SynapseTags::RESULT_PREFIX);
  pcp::logging::set_tag(prefix + "state_event_ids",
                        format_string_list(state_event_ids));
  pcp::logging::set_tag(prefix + "state_event_ids.length",
                        std::to_string(state_event_ids.size()));
  pcp::logging::set_tag(prefix + "auth_event_ids",
                        format_string_list(auth_event_ids));
  pcp::logging::set_tag(prefix + "auth_event_ids.length",
                        std::to_string(auth_event_ids.size()));

  return {std::move(state_event_ids), std::move(auth_event_ids)};
}

std::pair<std::vector<pcp::events::EventPtr>, std::vector<pcp::events::EventPtr>>
FederationClient::get_room_state(const std::string& destination,
                                 const std::string& room_id,
                                 const std::string& event_id,
                                 const pcp::api::RoomVersion& room_version) {
  auto scope = pcp::logging::start_active_span("get_room_state");
  pcp::logging::tag_args({
      {"destination", destination},
      {"room_id", room_id},
      {"event_id", event_id},
  });

  auto result =
      transport_layer_->get_room_state(room_version, destination, room_id, event_id);

  // Удаляем дубликаты событий между state и auth_chain.
  std::unordered_map<std::string, pcp::events::EventPtr> state_event_map;
  state_event_map.reserve(result.state.size());
  for (const auto& ev : result.state) {
    if (ev) {
      state_event_map[ev->event_id()] = ev;
    }
  }

  std::unordered_map<std::string, pcp::events::EventPtr> auth_event_map;
  auth_event_map.reserve(result.auth_events.size());
  for (const auto& ev : result.auth_events) {
    if (ev && !state_event_map.contains(ev->event_id())) {
      auth_event_map[ev->event_id()] = ev;
    }
  }

  client_logger()->infof(
      "Processing from /state: %zu state events, %zu auth events",
      state_event_map.size(),
      auth_event_map.size());

  std::vector<pcp::events::EventPtr> auth_events_vec;
  auth_events_vec.reserve(auth_event_map.size());
  for (auto& [_, ev] : auth_event_map) {
    auth_events_vec.push_back(std::move(ev));
  }

  std::vector<pcp::events::EventPtr> state_events_vec;
  state_events_vec.reserve(state_event_map.size());
  for (auto& [_, ev] : state_event_map) {
    state_events_vec.push_back(std::move(ev));
  }

  auto valid_auth_events = check_sigs_and_hash_for_pulled_events_and_fetch(
      destination, auth_events_vec, room_version);
  auto valid_state_events = check_sigs_and_hash_for_pulled_events_and_fetch(
      destination, state_events_vec, room_version);

  return {std::move(valid_state_events), std::move(valid_auth_events)};
}

pcp::events::EventPtr FederationClient::fetch_pdu_for_verification(
    const std::vector<std::string>& destinations,
    const std::string& event_id,
    const pcp::api::RoomVersion& room_version,
    std::int64_t timeout_ms) {
  auto pulled = get_pdu(destinations, event_id, room_version, timeout_ms);
  if (pulled.has_value()) {
    return pulled->pdu;
  }
  return nullptr;
}

std::vector<pcp::events::EventPtr> FederationClient::get_event_auth(
    const std::string& destination,
    const std::string& room_id,
    const std::string& event_id) {
  const pcp::Json res =
      transport_layer_->get_event_auth(destination, room_id, event_id);
  if (!res.is_object() || !res.contains("auth_chain") ||
      !res["auth_chain"].is_array()) {
    throw InvalidResponseError("Invalid response from /event_auth");
  }

  const auto room_version = client_store_->get_room_version(room_id);
  std::vector<pcp::Json> raw_chain;
  raw_chain.reserve(res["auth_chain"].size());
  for (const auto& item : res["auth_chain"]) {
    raw_chain.push_back(item);
  }

  auto auth_chain = parse_events_from_pdu_json(raw_chain, room_version);
  return check_sigs_and_hash_for_pulled_events_and_fetch(
      destination, auth_chain, room_version);
}

MakeMembershipResult FederationClient::make_membership_event(
    const std::vector<std::string>& destinations,
    const std::string& room_id,
    const std::string& user_id,
    const std::string& membership,
    const pcp::Json& content,
    const std::optional<pcp::http::QueryParams>& params) {
  if (membership != pcp::api::Membership::JOIN &&
      membership != pcp::api::Membership::LEAVE &&
      membership != pcp::api::Membership::KNOCK) {
    throw std::runtime_error(
        "make_membership_event called with membership='" + membership +
        "', must be one of join,leave,knock");
  }

  auto send_request = [&](const std::string& destination) -> MakeMembershipResult {
    const pcp::Json ret = transport_layer_->make_membership_event(
        destination, room_id, user_id, membership, params);

    if (!ret.is_object()) {
      throw InvalidResponseError("Invalid response to make_" + membership);
    }

    std::string room_version_id(pcp::api::RoomVersions::V1.identifier);
    if (auto rv_it = ret.find("room_version"); rv_it != ret.end()) {
      if (!rv_it->is_string()) {
        throw pcp::api::UnsupportedRoomVersionError();
      }
      room_version_id = rv_it->get<std::string>();
    }

    auto room_version_opt = pcp::api::KNOWN_ROOM_VERSIONS.get(room_version_id);
    if (!room_version_opt.has_value()) {
      throw pcp::api::UnsupportedRoomVersionError();
    }
    const auto& room_version = *room_version_opt;

    if (!room_version.knock_join_rule && membership == pcp::api::Membership::KNOCK) {
      throw pcp::api::SynapseError(
          400,
          "This room version does not support knocking",
          pcp::api::Codes::FORBIDDEN);
    }

    auto ev_it = ret.find("event");
    if (ev_it == ret.end() || !ev_it->is_object()) {
      throw InvalidResponseError("Bad 'event' field in response");
    }
    const auto& pdu_dict = *ev_it;

    client_logger()->debugf("Got response to make_%s: %s",
                            membership.c_str(),
                            pdu_dict.dump().c_str());

    validate_membership_template(
        pdu_dict, destination, room_version, room_id, user_id, membership);

    pcp::Json event_dict = build_membership_event_dict(
        pdu_dict, room_version, room_id, user_id, membership, content);

    auto ev = pcp::events::create_local_event_from_event_dict(
        *clock_, server_name_, signing_key_, room_version, std::move(event_dict));

    return MakeMembershipResult{
        .origin = destination,
        .event = std::move(ev),
        .room_version = room_version,
    };
  };

  std::unordered_set<std::string> failover_errcodes = {
      std::string(pcp::api::Codes::NOT_FOUND),
  };
  if (membership == pcp::api::Membership::JOIN) {
    failover_errcodes.insert(std::string(pcp::api::Codes::UNABLE_AUTHORISE_JOIN));
    failover_errcodes.insert(std::string(pcp::api::Codes::UNABLE_TO_GRANT_JOIN));
  }

  return try_destination_list<MakeMembershipResult>(
      "make_" + membership, destinations, send_request, failover_errcodes);
}

SendJoinResult FederationClient::send_join(
    const std::vector<std::string>& destinations,
    const pcp::events::EventPtr& pdu,
    const pcp::api::RoomVersion& room_version,
    bool partial_state) {
  auto find_create_event =
      [](const std::vector<pcp::events::EventPtr>& events) -> pcp::events::EventPtr {
    for (const auto& e : events) {
      if (e && e->type() == pcp::api::EventTypes::Create && e->is_state() &&
          *e->state_key() == "") {
        return e;
      }
    }
    return nullptr;
  };

  auto send_request = [&](const std::string& destination) -> SendJoinResult {
    auto response = do_send_join(room_version, destination, *pdu, partial_state);

    // Если для restricted_join_rule удалённый сервер вернул подписанное событие,
    // проверяем совпадение event_id и валидность подписей.
    pcp::events::EventPtr event;
    if (room_version.restricted_join_rule && response.event) {
      event = response.event;
      auto valid_pdu =
          check_sigs_and_hash_and_fetch_one(event, destination, room_version);
      if (!valid_pdu || event->event_id() != pdu->event_id()) {
        throw InvalidResponseError("Returned an invalid join event");
      }
    } else {
      event = pdu;
    }

    const auto& state = response.state;
    const auto& auth_chain = response.auth_events;
    std::vector<pcp::events::EventPtr> state_dag;
    if (room_version.msc4242_state_dags) {
      if (!response.state_dag.has_value() || response.state_dag->empty()) {
        throw InvalidResponseError("No state_dag returned");
      }
      state_dag = *response.state_dag;
    }

    // Проверяем наличие события m.room.create и совпадение room_version.
    auto create_event =
        find_create_event(room_version.msc4242_state_dags ? state_dag : state);
    if (!create_event) {
      throw InvalidResponseError("No create event in state");
    }

    std::string create_room_version(pcp::api::RoomVersions::V1.identifier);
    if (create_event->content().is_object()) {
      if (auto rv_it = create_event->content().find("room_version");
          rv_it != create_event->content().end()) {
        create_room_version = rv_it->is_string() ? rv_it->get<std::string>()
                                                 : rv_it->dump();
      }
    }
    if (create_room_version != room_version.identifier) {
      throw InvalidResponseError("Unexpected room version " + create_room_version +
                                 " in create event");
    }

    // Валидируем поля ускоренного входа (MSC3706 / partial_state).
    std::optional<std::set<std::string>> servers_in_room;
    if (response.servers_in_room.has_value()) {
      servers_in_room = std::set<std::string>(response.servers_in_room->begin(),
                                              response.servers_in_room->end());
    }

    if (response.members_omitted) {
      if (!servers_in_room.has_value() || servers_in_room->empty()) {
        throw InvalidResponseError(
            "members_omitted was set, but no servers were listed in the room");
      }
      if (!partial_state) {
        throw InvalidResponseError(
            "members_omitted was set, but we asked for full state");
      }
      // Гарантируем, что сервер, через который мы вошли, присутствует в списке.
      servers_in_room->insert(destination);
    }

    const std::size_t total_events = room_version.msc4242_state_dags
                                         ? state_dag.size()
                                         : (state.size() + auth_chain.size());
    client_logger()->infof("Processing from send_join %zu events", total_events);

    std::unordered_map<std::string, pcp::events::EventPtr> valid_pdus_map;
    std::mutex valid_map_mutex;

    auto execute_one = [&](const pcp::events::EventPtr& ev) {
      auto valid_pdu =
          check_sigs_and_hash_and_fetch_one(ev, destination, room_version);
      if (valid_pdu) {
        std::lock_guard<std::mutex> lock(valid_map_mutex);
        valid_pdus_map[valid_pdu->event_id()] = std::move(valid_pdu);
      }
    };

    if (room_version.msc4242_state_dags) {
      if (!state.empty() || !auth_chain.empty() ||
          (servers_in_room.has_value() && !servers_in_room->empty())) {
        throw InvalidResponseError(
            "State DAG rooms must not set servers_in_room, state or auth_chain fields");
      }
      const std::size_t concurrency = std::min<std::size_t>(state_dag.size(), 64);
      if (concurrency > 0) {
        pcp::util::concurrently_execute(execute_one, state_dag, concurrency);
      }

      std::vector<pcp::events::EventPtr> signed_state_dag;
      signed_state_dag.reserve(state_dag.size());
      for (const auto& p : state_dag) {
        if (auto it = valid_pdus_map.find(p->event_id()); it != valid_pdus_map.end()) {
          auto copied = it->second->deep_copy();
          if (copied->room_id() != pdu->room_id()) {
            throw InvalidResponseError(copied->event_id() +
                                       " in state_dag belongs to room " +
                                       copied->room_id() + ", not " + pdu->room_id() +
                                       " which we are joining");
          }
          signed_state_dag.push_back(std::move(copied));
        }
      }

      return SendJoinResult{
          .event = std::move(event),
          .origin = destination,
          .state = {},
          .auth_chain = {},
          .partial_state = false,
          .servers_in_room = {},
          .state_dag = std::move(signed_state_dag),
      };
    }

    if (response.state_dag.has_value() && !response.state_dag->empty()) {
      throw InvalidResponseError(
          "Room does not support state DAGs but set state_dag field");
    }

    std::vector<pcp::events::EventPtr> combined;
    combined.reserve(state.size() + auth_chain.size());
    combined.insert(combined.end(), state.begin(), state.end());
    combined.insert(combined.end(), auth_chain.begin(), auth_chain.end());

    const std::size_t concurrency = std::min<std::size_t>(combined.size(), 64);
    if (concurrency > 0) {
      pcp::util::concurrently_execute(execute_one, combined, concurrency);
    }

    // Копируем события состояния (deep_copy), чтобы не разделять мутабельные метаданные.
    std::vector<pcp::events::EventPtr> signed_state;
    signed_state.reserve(state.size());
    for (const auto& p : state) {
      if (auto it = valid_pdus_map.find(p->event_id()); it != valid_pdus_map.end()) {
        signed_state.push_back(it->second->deep_copy());
      }
    }

    std::vector<pcp::events::EventPtr> signed_auth;
    signed_auth.reserve(auth_chain.size());
    for (const auto& p : auth_chain) {
      if (auto it = valid_pdus_map.find(p->event_id()); it != valid_pdus_map.end()) {
        signed_auth.push_back(it->second);
      }
    }

    // Проверяем, что auth_chain не содержит постороннего события m.room.create.
    std::vector<std::string> auth_chain_create_events;
    for (const auto& e : signed_auth) {
      if (e->type() == pcp::api::EventTypes::Create && e->is_state() &&
          *e->state_key() == "") {
        auth_chain_create_events.push_back(e->event_id());
      }
    }
    if (!auth_chain_create_events.empty() &&
        (auth_chain_create_events.size() != 1 ||
         auth_chain_create_events[0] != create_event->event_id())) {
      throw InvalidResponseError("Unexpected create event(s) in auth chain: " +
                                 format_string_list(auth_chain_create_events));
    }

    return SendJoinResult{
        .event = std::move(event),
        .origin = destination,
        .state = std::move(signed_state),
        .auth_chain = std::move(signed_auth),
        .partial_state = response.members_omitted,
        .servers_in_room =
            servers_in_room.has_value() ? std::move(*servers_in_room)
                                        : std::set<std::string>{},
        .state_dag = std::nullopt,
    };
  };

  std::unordered_set<std::string> failover_errcodes;
  std::vector<std::string> effective_destinations = destinations;
  if (room_version.restricted_join_rule) {
    failover_errcodes.insert(std::string(pcp::api::Codes::UNABLE_AUTHORISE_JOIN));
    failover_errcodes.insert(std::string(pcp::api::Codes::UNABLE_TO_GRANT_JOIN));

    const std::string auth_key(pcp::api::EventContentFields::AUTHORISING_USER);
    if (pdu->content().is_object() && pdu->content().contains(auth_key) &&
        pdu->content().at(auth_key).is_string()) {
      // Для restricted join обязаны отправить send_join тому же серверу,
      // который выдал join_authorised_via_users_server в make_join.
      effective_destinations = {
          pcp::types::get_domain_from_id(
              pdu->content().at(auth_key).get<std::string>()),
      };
    }
  }

  return try_destination_list<SendJoinResult>(
      "send_join", effective_destinations, send_request, failover_errcodes);
}

SendJoinResponse FederationClient::do_send_join(
    const pcp::api::RoomVersion& room_version,
    const std::string& destination,
    const pcp::events::EventBase& pdu,
    bool omit_members) {
  const std::int64_t time_now = clock_->time_msec();

  try {
    return transport_layer_->send_join_v2(
        room_version,
        destination,
        pdu.room_id(),
        pdu.event_id(),
        pdu.get_pdu_json(time_now),
        omit_members);
  } catch (const pcp::api::HttpResponseException& e) {
    if (!pcp::http::is_unknown_endpoint(e)) {
      throw;
    }
  }

  client_logger()->debug(
      "Couldn't send_join with the v2 API, falling back to the v1 API");

  return transport_layer_->send_join_v1(
      room_version,
      destination,
      pdu.room_id(),
      pdu.event_id(),
      pdu.get_pdu_json(time_now));
}

pcp::events::EventPtr FederationClient::send_invite(
    const std::string& destination,
    const std::string& room_id,
    const pcp::events::EventPtr& pdu,
    const pcp::events::EventContext& context) {
  const auto room_version = client_store_->get_room_version(room_id);
  const pcp::Json content = do_send_invite(destination, *pdu, context, room_version);

  if (!content.is_object() || !content.contains("event") ||
      !content["event"].is_object()) {
    throw InvalidResponseError("send_invite response missing 'event' object");
  }

  const auto& pdu_dict = content["event"];
  client_logger()->debugf("Got response to send_invite: %s", pdu_dict.dump().c_str());

  pcp::events::EventPtr response_pdu = event_from_pdu_json(pdu_dict, room_version);

  try {
    response_pdu = check_sigs_and_hash(room_version, response_pdu);
  } catch (const InvalidEventSignatureError& e) {
    const std::string errmsg =
        "event id " + response_pdu->event_id() + ": " + e.what();
    client_logger()->warning(errmsg);
    throw pcp::api::SynapseError(403, errmsg, pcp::api::Codes::FORBIDDEN);
  }

  return response_pdu;
}

pcp::Json FederationClient::do_send_invite(
    const std::string& destination,
    const pcp::events::EventBase& pdu,
    const pcp::events::EventContext& context,
    const pcp::api::RoomVersion& room_version) {
  const std::int64_t time_now = clock_->time_msec();

  // MSC4311: формируем invite_room_state как полные PDU.
  const auto state_ids =
      client_store_->get_stripped_room_state_ids_from_event_context(pdu, context);
  const auto state_events = client_store_->get_events(state_ids);
  if (state_events.size() !=
      std::unordered_set<std::string>(state_ids.begin(), state_ids.end()).size()) {
    throw std::runtime_error(
        "We should have all events available that were set as stripped state.");
  }

  pcp::Json invite_room_state = pcp::Json::array();
  for (const auto& [_, state_event] : state_events) {
    if (state_event) {
      invite_room_state.push_back(state_event->get_pdu_json(time_now));
    }
  }

  try {
    return transport_layer_->send_invite_v2(
        destination,
        pdu.room_id(),
        pdu.event_id(),
        pcp::Json{
            {"event", pdu.get_pdu_json(time_now)},
            {"room_version", std::string(room_version.identifier)},
            {"invite_room_state", invite_room_state},
        });
  } catch (const pcp::api::HttpResponseException& e) {
    const auto err = e.to_synapse_error();
    if (pcp::http::is_unknown_endpoint(e, err)) {
      if (room_version.event_format != pcp::api::EventFormatVersions::ROOM_V1_V2) {
        throw pcp::api::SynapseError(
            400,
            "User's homeserver does not support this room version",
            pcp::api::Codes::UNSUPPORTED_ROOM_VERSION);
      }
    } else if (err.code == pcp::api::HttpStatus::BAD_REQUEST &&
               (err.errcode == pcp::api::Codes::MISSING_PARAM ||
                err.errcode == pcp::api::Codes::INVALID_PARAM)) {
      throw_incompatible_invite_error(destination, err);
    } else {
      throw err;
    }
  }

  // Fallback на v1 invite API (только для комнат v1/v2).
  try {
    pcp::Json event_json = pdu.get_pdu_json(time_now);
    if (!event_json.contains("unsigned") || !event_json["unsigned"].is_object()) {
      event_json["unsigned"] = pcp::Json::object();
    }
    event_json["unsigned"]["invite_room_state"] = std::move(invite_room_state);

    auto [_, content] = transport_layer_->send_invite_v1(
        destination, pdu.room_id(), pdu.event_id(), event_json);
    return content;
  } catch (const pcp::api::HttpResponseException& e) {
    const auto err = e.to_synapse_error();
    if (err.code == pcp::api::HttpStatus::BAD_REQUEST &&
        (err.errcode == pcp::api::Codes::MISSING_PARAM ||
         err.errcode == pcp::api::Codes::INVALID_PARAM)) {
      throw_incompatible_invite_error(destination, err);
    }
    throw err;
  }
}

void FederationClient::send_leave(const std::vector<std::string>& destinations,
                                  const pcp::events::EventPtr& pdu) {
  auto send_request = [&](const std::string& destination) {
    const pcp::Json content = do_send_leave(destination, *pdu);
    client_logger()->debugf("Got content: %s", content.dump().c_str());
  };

  try_destination_list<void>("send_leave", destinations, send_request);
}

pcp::Json FederationClient::do_send_leave(const std::string& destination,
                                          const pcp::events::EventBase& pdu) {
  const std::int64_t time_now = clock_->time_msec();

  try {
    return transport_layer_->send_leave_v2(
        destination, pdu.room_id(), pdu.event_id(), pdu.get_pdu_json(time_now));
  } catch (const pcp::api::HttpResponseException& e) {
    if (!pcp::http::is_unknown_endpoint(e)) {
      throw;
    }
  }

  client_logger()->debug(
      "Couldn't send_leave with the v2 API, falling back to the v1 API");

  auto [_, content] = transport_layer_->send_leave_v1(
      destination, pdu.room_id(), pdu.event_id(), pdu.get_pdu_json(time_now));
  return content;
}

pcp::Json FederationClient::send_knock(
    const std::vector<std::string>& destinations,
    const pcp::events::EventPtr& pdu) {
  auto send_request = [&](const std::string& destination) -> pcp::Json {
    return do_send_knock(destination, *pdu);
  };

  return try_destination_list<pcp::Json>("send_knock", destinations, send_request);
}

pcp::Json FederationClient::do_send_knock(const std::string& destination,
                                          const pcp::events::EventBase& pdu) {
  const std::int64_t time_now = clock_->time_msec();
  return transport_layer_->send_knock_v1(
      destination, pdu.room_id(), pdu.event_id(), pdu.get_pdu_json(time_now));
}

pcp::Json FederationClient::get_public_rooms(
    const std::string& remote_server,
    std::optional<std::int64_t> limit,
    const std::optional<std::string>& since_token,
    const std::optional<pcp::Json>& search_filter,
    bool include_all_networks,
    const std::optional<std::string>& third_party_instance_id) {
  return transport_layer_->get_public_rooms(remote_server,
                                            limit,
                                            since_token,
                                            search_filter,
                                            include_all_networks,
                                            third_party_instance_id);
}

std::vector<pcp::events::EventPtr> FederationClient::get_missing_events(
    const std::string& destination,
    const std::string& room_id,
    const std::vector<std::string>& earliest_events_ids,
    const std::vector<pcp::events::EventPtr>& latest_events,
    std::int64_t limit,
    std::int64_t min_depth,
    std::int64_t timeout_ms,
    bool state_dag) {
  std::vector<std::string> latest_event_ids;
  latest_event_ids.reserve(latest_events.size());
  for (const auto& ev : latest_events) {
    if (ev) {
      latest_event_ids.push_back(ev->event_id());
    }
  }

  try {
    const pcp::Json content = transport_layer_->get_missing_events(
        destination,
        room_id,
        earliest_events_ids,
        latest_event_ids,
        limit,
        min_depth,
        timeout_ms,
        state_dag);

    const std::int64_t received_time = clock_->time_msec();
    const auto room_version = client_store_->get_room_version(room_id);

    std::vector<pcp::Json> raw_events;
    if (content.is_object() && content.contains("events") &&
        content["events"].is_array()) {
      raw_events.reserve(content["events"].size());
      for (const auto& item : content["events"]) {
        raw_events.push_back(item);
      }
    }

    auto events = parse_events_from_pdu_json(raw_events, room_version, received_time);
    return check_sigs_and_hash_for_pulled_events_and_fetch(
        destination, events, room_version);
  } catch (const pcp::api::HttpResponseException& e) {
    if (e.code != 400) {
      throw;
    }
    // Старый сервер не поддерживает get_missing_events — возвращаем пустой список.
    return {};
  }
}

void FederationClient::forward_third_party_invite(
    const std::vector<std::string>& destinations,
    const std::string& room_id,
    const pcp::Json& event_dict) {
  auto log = client_logger();
  for (const auto& destination : destinations) {
    if (is_mine_server_name(destination)) {
      continue;
    }

    try {
      (void)transport_layer_->exchange_third_party_invite(
          destination, room_id, event_dict);
      return;
    } catch (const pcp::api::CodeMessageException&) {
      throw;
    } catch (const std::exception& e) {
      log->errorf("Failed to send_third_party_invite via %s: %s",
                  destination.c_str(),
                  e.what());
    }
  }

  throw std::runtime_error("Failed to send to any server.");
}

void FederationClient::exchange_third_party_invite(
    const std::vector<std::string>& destinations,
    const std::string& room_id,
    const pcp::Json& event_dict) {
  forward_third_party_invite(destinations, room_id, event_dict);
}

pcp::Json FederationClient::send_bind_callback(
    const std::string& destination,
    const pcp::Json& bind_payload,
    std::optional<std::int64_t> timeout_ms) {
  return transport_layer_->send_bind_callback(destination, bind_payload, timeout_ms);
}

std::optional<pcp::Json> FederationClient::get_room_complexity(
    const std::string& destination, const std::string& room_id) {
  auto log = client_logger();
  try {
    return transport_layer_->get_room_complexity(destination, room_id);
  } catch (const pcp::api::CodeMessageException& e) {
    log->debugf("Failed to fetch room complexity via %s for %s, got a %d",
                destination.c_str(),
                room_id.c_str(),
                e.code);
  } catch (const std::exception& e) {
    log->errorf("Failed to fetch room complexity via %s for %s: %s",
                destination.c_str(),
                room_id.c_str(),
                e.what());
  }
  return std::nullopt;
}

RoomHierarchyResult FederationClient::get_room_hierarchy(
    const std::vector<std::string>& destinations,
    const std::string& room_id,
    bool suggested_only) {
  const auto cache_key = std::make_pair(room_id, suggested_only);
  if (auto cached = get_room_hierarchy_cache_.get(cache_key); cached.has_value()) {
    return *cached;
  }

  auto send_request = [&](const std::string& destination) -> RoomHierarchyResult {
    pcp::Json res;
    try {
      res = transport_layer_->get_room_hierarchy(
          destination, room_id, suggested_only);
    } catch (const pcp::api::HttpResponseException& e) {
      if (!pcp::http::is_unknown_endpoint(e)) {
        throw;
      }
      client_logger()->debug(
          "Couldn't fetch room hierarchy with the v1 API, falling back to the unstable API");
      res = transport_layer_->get_room_hierarchy_unstable(
          destination, room_id, suggested_only);
    }

    if (!res.is_object()) {
      throw InvalidResponseError("Invalid hierarchy response: not a dict");
    }

    auto room_it = res.find("room");
    if (room_it == res.end() || !room_it->is_object()) {
      throw InvalidResponseError("'room' must be a dict");
    }
    pcp::Json room = *room_it;
    if (!room.contains("room_id") || !room["room_id"].is_string() ||
        room["room_id"].get<std::string_view>() != room_id) {
      throw InvalidResponseError("wrong room returned in hierarchy response");
    }

    // Извлекаем и валидируем room.children_state (удаляя ключ из room).
    pcp::Json children_state_json = pcp::Json::array();
    if (auto cs_it = room.find("children_state"); cs_it != room.end()) {
      children_state_json = std::move(*cs_it);
      room.erase(cs_it);
    }
    if (!children_state_json.is_array()) {
      throw InvalidResponseError("'room.children_state' must be a list");
    }
    std::vector<pcp::Json> children_state;
    children_state.reserve(children_state_json.size());
    for (const auto& child_state : children_state_json) {
      if (!child_state.is_object()) {
        throw InvalidResponseError("Invalid event in 'children_state' list");
      }
      try {
        validate_hierarchy_event(child_state);
      } catch (const std::invalid_argument& e) {
        throw InvalidResponseError(e.what());
      }
      children_state.push_back(child_state);
    }

    // Валидируем children.
    pcp::Json children_json =
        res.contains("children") ? res["children"] : pcp::Json::array();
    if (!children_json.is_array()) {
      throw InvalidResponseError("'children' must be a list");
    }
    std::vector<pcp::Json> children;
    children.reserve(children_json.size());
    for (const auto& r : children_json) {
      if (!r.is_object()) {
        throw InvalidResponseError("Invalid room in 'children' list");
      }
      children.push_back(r);
    }

    // Валидируем inaccessible_children.
    pcp::Json inaccessible_json = res.contains("inaccessible_children")
                                      ? res["inaccessible_children"]
                                      : pcp::Json::array();
    if (!inaccessible_json.is_array()) {
      throw InvalidResponseError("'inaccessible_children' must be a list");
    }
    std::vector<std::string> inaccessible_children;
    inaccessible_children.reserve(inaccessible_json.size());
    for (const auto& r : inaccessible_json) {
      if (!r.is_string()) {
        throw InvalidResponseError("Invalid room ID in 'inaccessible_children' list");
      }
      inaccessible_children.push_back(r.get<std::string>());
    }

    return RoomHierarchyResult{
        .room = std::move(room),
        .children_state = std::move(children_state),
        .children = std::move(children),
        .inaccessible_children = std::move(inaccessible_children),
    };
  };

  auto result = try_destination_list<RoomHierarchyResult>(
      "fetch room hierarchy",
      destinations,
      send_request,
      /*failover_errcodes=*/{},
      /*failover_on_unknown_endpoint=*/true);

  get_room_hierarchy_cache_.set(cache_key, result);
  return result;
}

std::optional<TimestampToEventResponse> FederationClient::timestamp_to_event(
    const std::vector<std::string>& destinations,
    const std::string& room_id,
    std::int64_t timestamp,
    pcp::api::Direction direction) {
  auto fetch_one =
      [&](const std::string& destination) -> TimestampToEventResponse {
    return timestamp_to_event_from_destination(
        destination, room_id, timestamp, direction);
  };

  try {
    return try_destination_list<TimestampToEventResponse>(
        "timestamp_to_event",
        destinations,
        fetch_one,
        /*failover_errcodes=*/{},
        /*failover_on_unknown_endpoint=*/true);
  } catch (const pcp::api::SynapseError& e) {
    client_logger()->warningf(
        "timestamp_to_event(room_id=%s, timestamp=%lld, direction=%s): "
        "encountered error when trying to fetch from destinations: %s",
        room_id.c_str(),
        static_cast<long long>(timestamp),
        std::string(pcp::api::to_string(direction)).c_str(),
        e.what());
    return std::nullopt;
  }
}

TimestampToEventResponse FederationClient::timestamp_to_event_from_destination(
    const std::string& destination,
    const std::string& room_id,
    std::int64_t timestamp,
    pcp::api::Direction direction) {
  const pcp::Json remote_response = transport_layer_->timestamp_to_event(
      destination, room_id, timestamp, direction);

  if (!remote_response.is_object()) {
    throw InvalidResponseError(
        "Response must be a JSON dictionary but received " +
        remote_response.dump());
  }

  try {
    return TimestampToEventResponse::from_json_dict(remote_response);
  } catch (const std::invalid_argument& e) {
    throw InvalidResponseError(e.what());
  }
}

std::pair<pcp::Json, std::vector<std::string>>
FederationClient::get_account_status(const std::string& destination,
                                     const std::vector<std::string>& user_ids) {
  pcp::Json res;
  try {
    res = transport_layer_->get_account_status(destination, user_ids);
  } catch (const std::exception&) {
    return {pcp::Json::object(), user_ids};
  }

  if (!res.is_object()) {
    client_logger()->warningf(
        "Destination %s responded with malformed data to account_status query",
        destination.c_str());
    return {pcp::Json::object(), user_ids};
  }

  const pcp::Json statuses =
      res.contains("account_statuses") ? res["account_statuses"]
                                       : pcp::Json::object();
  const pcp::Json failures_json =
      res.contains("failures") ? res["failures"] : pcp::Json::array();

  if (!statuses.is_object() || !failures_json.is_array()) {
    client_logger()->warningf(
        "Destination %s responded with malformed data to account_status query",
        destination.c_str());
    return {pcp::Json::object(), user_ids};
  }

  std::vector<std::string> failures;
  std::unordered_set<std::string> failures_set;
  for (const auto& entry : failures_json) {
    if (entry.is_string()) {
      std::string uid = entry.get<std::string>();
      failures_set.insert(uid);
      failures.push_back(std::move(uid));
    }
  }

  // Пользователи, отсутствующие и в statuses, и в failures, помечаются как failed.
  for (const auto& user_id : user_ids) {
    if (!statuses.contains(user_id) && !failures_set.contains(user_id)) {
      failures_set.insert(user_id);
      failures.push_back(user_id);
    }
  }

  auto belongs_to_destination = [&](const std::string& user_id) -> bool {
    try {
      return pcp::types::UserID::from_string(user_id).domain == destination;
    } catch (const pcp::api::SynapseError&) {
      return false;
    } catch (const std::exception&) {
      return false;
    }
  };

  pcp::Json filtered_statuses = pcp::Json::object();
  for (const auto& [uid, status_val] : statuses.items()) {
    if (belongs_to_destination(uid)) {
      filtered_statuses[uid] = status_val;
    }
  }

  std::vector<std::string> filtered_failures;
  filtered_failures.reserve(failures.size());
  for (const auto& uid : failures) {
    if (belongs_to_destination(uid)) {
      filtered_failures.push_back(uid);
    }
  }

  return {std::move(filtered_statuses), std::move(filtered_failures)};
}

FederationDownloadMediaResult FederationClient::federation_download_media(
    const std::string& destination,
    const std::string& media_id,
    std::ostream& output_stream,
    std::size_t max_size,
    std::int64_t max_timeout_ms,
    pcp::api::Ratelimiter& download_ratelimiter,
    const std::string& ip_address) {
  try {
    return transport_layer_->federation_download_media(destination,
                                                       media_id,
                                                       output_stream,
                                                       max_size,
                                                       max_timeout_ms,
                                                       download_ratelimiter,
                                                       ip_address);
  } catch (const pcp::api::HttpResponseException& e) {
    if (!pcp::http::is_unknown_endpoint(e)) {
      throw;
    }
  }

  client_logger()->debugf(
      "Couldn't download media %s/%s over _matrix/federation/v1/media/download, "
      "falling back to _matrix/media/v3/download path",
      destination.c_str(),
      media_id.c_str());

  return transport_layer_->download_media_v3(destination,
                                             media_id,
                                             output_stream,
                                             max_size,
                                             max_timeout_ms,
                                             download_ratelimiter,
                                             ip_address);
}

pcp::http::FederationGetFileResult FederationClient::download_media(
    const std::string& destination,
    const std::string& media_id,
    std::ostream& output_stream,
    std::size_t max_size,
    std::int64_t max_timeout_ms,
    pcp::api::Ratelimiter& download_ratelimiter,
    const std::string& ip_address) {
  try {
    return transport_layer_->download_media_v3(destination,
                                               media_id,
                                               output_stream,
                                               max_size,
                                               max_timeout_ms,
                                               download_ratelimiter,
                                               ip_address);
  } catch (const pcp::api::HttpResponseException& e) {
    if (!pcp::http::is_unknown_endpoint(e)) {
      throw;
    }
  }

  client_logger()->debugf(
      "Couldn't download media %s/%s with the v3 API, falling back to the r0 API",
      destination.c_str(),
      media_id.c_str());

  return transport_layer_->download_media_r0(destination,
                                             media_id,
                                             output_stream,
                                             max_size,
                                             max_timeout_ms,
                                             download_ratelimiter,
                                             ip_address);
}

}  // namespace pcp::federation
