// Клиентские REST-сервлеты комнат и событий Matrix Synapse
// (перевод synapse/rest/client/room.py, Matrix Synapse v1.167.1) в C++23.

#include "pcp/rest/client/room.hpp"

#include "pcp/api/filtering.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/api/urls.hpp"
#include "pcp/config/experimental_modules.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/config/server.hpp"
#include "pcp/config/workers.hpp"
#include "pcp/event_auth.hpp"
#include "pcp/events/builder.hpp"
#include "pcp/events/event.hpp"
#include "pcp/events/utils.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/module_api/module_api.hpp"
#include "pcp/server.hpp"
#include "pcp/storage/controllers/controllers.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/profile_filtering_tags.hpp"
#include "pcp/storage/databases/main/registration.hpp"
#include "pcp/storage/databases/main/relations.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/streams/events.hpp"
#include "pcp/types/state.hpp"
#include "pcp/util/runtime_helpers.hpp"
#include "pcp/util/stringutils.hpp"
#include "pcp/visibility.hpp"

// Фиксированный порядок подключения обработчиков с устранением коллизий
// одноимённых констант в pcp::handlers (аналогично src/pcp/server.cpp).
#include "pcp/handlers/initial_sync.hpp"
#include "pcp/handlers/message.hpp"
#include "pcp/handlers/room.hpp"
#include "pcp/handlers/search_relations.hpp"

#define NEW_EVENT_DURING_PURGE_LOCK_NAME \
  PCP_PAGINATION_NEW_EVENT_DURING_PURGE_LOCK_NAME
#include "pcp/handlers/pagination_events.hpp"
#undef NEW_EVENT_DURING_PURGE_LOCK_NAME

#define MAX_DISPLAYNAME_LEN PCP_ROOM_MEMBER_MAX_DISPLAYNAME_LEN
#define MAX_AVATAR_URL_LEN PCP_ROOM_MEMBER_MAX_AVATAR_URL_LEN
#define PURGE_ROOM_ACTION_NAME PCP_ROOM_MEMBER_PURGE_ROOM_ACTION_NAME
#include "pcp/handlers/room_member.hpp"
#undef MAX_DISPLAYNAME_LEN
#undef MAX_AVATAR_URL_LEN
#undef PURGE_ROOM_ACTION_NAME

// discovery.hpp подключает room_member.hpp (уже защищённый #pragma once).
#include "pcp/handlers/discovery.hpp"

// Регистрация уже реализованного RoomTypingRestServlet (state_ephemeral.hpp).
#include "pcp/rest/client/state_ephemeral.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace pcp::rest::client {

namespace {

// Возвращает именованный параметр пути или пустую строку при его отсутствии.
[[nodiscard]] std::string capture_or_empty(
    const pcp::http::SynapseRequest& request, std::string_view key) {
  const auto it = request.path_captures.find(std::string(key));
  if (it == request.path_captures.end()) {
    return {};
  }
  return it->second;
}

// Возвращает резолвер инстансов потока из хранилища (может быть nullptr).
[[nodiscard]] const pcp::types::InstanceMapResolver* store_resolver(
    const pcp::storage::main::DataStore* store) noexcept {
  if (store == nullptr) {
    return nullptr;
  }
  return store->instance_map_resolver();
}

// Сериализует StreamToken с учётом резолвера инстансов (как StreamToken.to_string(store)).
[[nodiscard]] std::string stream_token_to_string(
    const pcp::types::StreamToken& token,
    const pcp::storage::main::DataStore* store) {
  const pcp::types::InstanceMapResolver* resolver = store_resolver(store);
  if (resolver != nullptr) {
    return token.to_string(*resolver);
  }
  return token.to_string();
}

// Разбирает StreamToken с учётом резолвера инстансов (как StreamToken.from_string(store, ...)).
[[nodiscard]] pcp::types::StreamToken stream_token_from_string(
    std::string_view value,
    const pcp::storage::main::DataStore* store) {
  const pcp::types::InstanceMapResolver* resolver = store_resolver(store);
  if (resolver != nullptr) {
    return pcp::types::StreamToken::from_string(*resolver, value);
  }
  return pcp::types::StreamToken::from_string(value);
}

// Адаптер DataStore -> FilteringStoreInterface (аналог DataStoreFilteringStoreAdapter
// из src/pcp/server.cpp) для построения pcp::api::Filter в /messages и /context.
class DataStoreFilteringAdapter final : public pcp::api::FilteringStoreInterface {
 public:
  explicit DataStoreFilteringAdapter(
      std::shared_ptr<pcp::storage::main::DataStore> store)
      : store_(std::move(store)) {}

  pcp::Json get_user_filter(const std::string& user_id,
                            const std::string& filter_id) override {
    return store_->filtering->get_user_filter(user_id, filter_id);
  }

  std::int64_t add_user_filter(const std::string& user_id,
                               const pcp::Json& user_filter) override {
    return store_->filtering->add_user_filter(user_id, user_filter);
  }

  std::unordered_set<std::string> events_have_relations(
      const std::vector<std::string>& event_ids,
      const std::optional<std::vector<std::string>>& related_by_senders,
      const std::optional<std::vector<std::string>>& related_by_rel_types)
      override {
    auto matched = store_->relations->events_have_relations(
        event_ids, related_by_senders, related_by_rel_types);
    return std::unordered_set<std::string>(matched.begin(), matched.end());
  }

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// Формирует FilteringOptions из конфигурации домашнего сервера.
[[nodiscard]] pcp::api::FilteringOptions filtering_options(
    const pcp::config::HomeServerConfig& config) {
  pcp::api::FilteringOptions options;
  options.msc3773_enabled = config.experimental.msc3773_enabled;
  options.msc3874_enabled = config.experimental.msc3874_enabled;
  options.include_profile_updates_in_sync =
      config.server.include_profile_updates_in_sync;
  return options;
}

// Разбирает необязательный JSON-фильтр query-параметра `filter` (room.py:1023-1024,
// 1251-1252). Возвращает std::nullopt для отсутствующего/пустого значения.
[[nodiscard]] std::optional<pcp::api::Filter> build_event_filter(
    const pcp::http::SynapseRequest& request,
    pcp::api::FilteringStoreInterface& filtering_store,
    const pcp::config::HomeServerConfig& config) {
  const auto filter_json = pcp::http::parse_json(request, "filter");
  if (!filter_json.has_value() || filter_json->is_null()) {
    return std::nullopt;
  }
  if (!filter_json->is_object()) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "Filter must be a JSON object",
                                 pcp::api::Codes::BAD_JSON);
  }
  if (filter_json->empty()) {
    // Пустой словарь в Python ложен — фильтр не применяется.
    return std::nullopt;
  }
  return pcp::api::Filter(*filter_json, &filtering_store,
                          filtering_options(config));
}

// Проверяет истинность JSON-значения по правилам Python (bool(value)).
[[nodiscard]] bool py_truthy(const pcp::Json& value) noexcept {
  if (value.is_null()) {
    return false;
  }
  if (value.is_boolean()) {
    return value.get<bool>();
  }
  if (value.is_number_integer()) {
    return value.get<std::int64_t>() != 0;
  }
  if (value.is_number_unsigned()) {
    return value.get<std::uint64_t>() != 0;
  }
  if (value.is_number_float()) {
    return value.get<double>() != 0.0;
  }
  if (value.is_string()) {
    return !value.get<std::string>().empty();
  }
  if (value.is_array() || value.is_object()) {
    return !value.empty();
  }
  return false;
}

// Разбирает JSON-значение как целое число (аналог Python int(value)).
[[nodiscard]] std::int64_t json_to_int64(const pcp::Json& value,
                                         std::string_view field_name) {
  if (value.is_boolean()) {
    return value.get<bool>() ? 1 : 0;
  }
  if (value.is_number_integer()) {
    return value.get<std::int64_t>();
  }
  if (value.is_number_unsigned()) {
    return static_cast<std::int64_t>(value.get<std::uint64_t>());
  }
  if (value.is_number_float()) {
    return static_cast<std::int64_t>(value.get<double>());
  }
  if (value.is_string()) {
    const std::string text = value.get<std::string>();
    std::int64_t parsed = 0;
    const auto result =
        std::from_chars(text.data(), text.data() + text.size(), parsed, 10);
    if (result.ec == std::errc{} && result.ptr == text.data() + text.size()) {
      return parsed;
    }
  }
  throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                               std::string(field_name) + " must be an integer",
                               pcp::api::Codes::BAD_JSON);
}

// Извлекает необязательное строковое поле тела запроса.
[[nodiscard]] std::optional<std::string> optional_string_field(
    const pcp::Json& body, std::string_view field_name) {
  const auto it = body.find(std::string(field_name));
  if (it == body.end() || it->is_null()) {
    return std::nullopt;
  }
  if (!it->is_string()) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 std::string(field_name) + " must be a string",
                                 pcp::api::Codes::BAD_JSON);
  }
  return it->get<std::string>();
}

// Строгое извлечение строкового поля тела запроса (Pydantic StrictStr).
[[nodiscard]] std::string required_string_field(const pcp::Json& body,
                                                std::string_view field_name) {
  const auto value = optional_string_field(body, field_name);
  if (!value.has_value()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Missing required field '" + std::string(field_name) + "'",
        pcp::api::Codes::MISSING_PARAM);
  }
  return *value;
}

// ============================================================================
// Разбор тела отложенного события (Pydantic-модели DelayedEventBodyModel и
// StickyDelayedEventBodyModel из room.py:561-575)
// ============================================================================

struct DelayedEventBody {
  std::int64_t delay_ms = 0;
  pcp::Json content = pcp::Json::object();
  std::optional<std::string> state_key;
  std::optional<std::int64_t> sticky_duration_ms;
};

[[nodiscard]] std::int64_t parse_positive_int_field(const pcp::Json& body,
                                                    std::string_view field_name) {
  const std::string path = "." + std::string(field_name);
  const auto it = body.find(std::string(field_name));
  if (it == body.end()) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "Missing required field '" + path + "'",
                                 pcp::api::Codes::MISSING_PARAM);
  }
  if (!it->is_number_integer() || it->is_boolean()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "'" + path + "': Input should be a valid integer",
        pcp::api::Codes::BAD_JSON);
  }
  const std::int64_t value = it->get<std::int64_t>();
  if (value <= 0) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "'" + path + "': Input should be greater than 0",
        pcp::api::Codes::BAD_JSON);
  }
  return value;
}

// Разбирает и валидирует тело PUT /delayed_event (strict=True, extra="ignore").
[[nodiscard]] DelayedEventBody parse_delayed_event_body(const pcp::Json& body,
                                                        bool sticky_enabled) {
  DelayedEventBody parsed;
  parsed.delay_ms = parse_positive_int_field(body, "delay_ms");

  const auto content_it = body.find("content");
  if (content_it == body.end()) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "Missing required field '.content'",
                                 pcp::api::Codes::MISSING_PARAM);
  }
  if (!content_it->is_object()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "'.content': Input should be a valid dictionary",
        pcp::api::Codes::BAD_JSON);
  }
  parsed.content = *content_it;

  const auto state_key_it = body.find("state_key");
  if (state_key_it != body.end()) {
    if (!state_key_it->is_string()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "'.state_key': Input should be a valid string",
          pcp::api::Codes::BAD_JSON);
    }
    parsed.state_key = state_key_it->get<std::string>();
  }

  if (sticky_enabled) {
    const std::string sticky_field(
        pcp::api::StickyEvent::REQUEST_PARAM_NAME);
    if (body.contains(sticky_field)) {
      parsed.sticky_duration_ms =
          parse_positive_int_field(body, sticky_field);
    }
    // model_validator(mode="after"): state_key и sticky_duration_ms взаимоисключающи.
    if (parsed.state_key.has_value() &&
        parsed.sticky_duration_ms.has_value()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Cannot specify both state_key and sticky_duration_ms",
          pcp::api::Codes::INVALID_PARAM);
    }
  }

  return parsed;
}

}  // namespace

// ============================================================================
// _RoomSize (room.py:109-132)
// ============================================================================

std::string_view room_size_to_string(RoomSize size) noexcept {
  switch (size) {
    case RoomSize::DM_SIZE:
      return "direct_message_size";
    case RoomSize::SMALL:
      return "small";
    case RoomSize::SUBSTANTIAL:
      return "substantial";
    case RoomSize::LARGE:
      return "large";
  }
  return "large";
}

RoomSize room_size_from_member_count(std::int64_t member_count) noexcept {
  if (member_count <= 2) {
    return RoomSize::DM_SIZE;
  }
  if (member_count < 100) {
    return RoomSize::SMALL;
  }
  if (member_count < 1000) {
    return RoomSize::SUBSTANTIAL;
  }
  return RoomSize::LARGE;
}

pcp::metrics::Histogram& messsages_response_timer() {
  // Отдельная гистограмма с широкими бакетами (до 180 c), чтобы не увеличивать
  // кардинальность общей метрики времени ответа (room.py:135-170).
  static pcp::metrics::Histogram histogram = [] {
    std::vector<double> buckets = {
        0.005, 0.01, 0.025, 0.05, 0.1,  0.25, 0.5, 1.0,  2.5,  5.0,
        10.0,  20.0, 30.0,  60.0, 80.0, 100.0, 120.0, 150.0, 180.0,
        std::numeric_limits<double>::infinity()};
    return pcp::metrics::Histogram(
        "synapse_room_message_list_rest_servlet_response_time_seconds", "sec",
        pcp::metrics::LabelNames{
            "room_size", std::string(pcp::metrics::SERVER_NAME_LABEL)},
        std::move(buckets));
  }();
  return histogram;
}

// ============================================================================
// TransactionRestServlet (room.py:173-176)
// ============================================================================

TransactionRestServlet::TransactionRestServlet(pcp::HomeServer& hs)
    : txns_(hs) {}

TransactionRestServlet::~TransactionRestServlet() = default;

// ============================================================================
// register_txn_path (room.py:1700-1731)
// ============================================================================

void register_txn_path(pcp::http::RestServlet& servlet,
                       std::string_view regex_string,
                       pcp::http::HttpServer& http_server) {
  const std::string regex(regex_string);
  const std::string path_no_txn = regex + "$";
  const std::string path_with_txn = regex + "/(?P<txn_id>[^/]*)$";

  const auto post_patterns =
      make_client_route_patterns(path_no_txn, {"r0", "v3"}, true, true);
  const auto put_patterns =
      make_client_route_patterns(path_with_txn, {"r0", "v3"}, true, true);

  // Отражаем фактические маршруты в PATTERN (аналог register() в Synapse).
  servlet.PATTERN = post_patterns;
  servlet.PATTERN.insert(servlet.PATTERN.end(), put_patterns.begin(),
                         put_patterns.end());

  std::shared_ptr<pcp::http::RestServlet> self_shared =
      servlet.weak_from_this().lock();
  pcp::http::RestServlet* self_raw = &servlet;
  const std::string klass_name = servlet.servlet_name();

  http_server.register_paths(
      "POST", post_patterns,
      [self_shared, self_raw](pcp::http::SynapseRequest& request,
                              const pcp::http::PathCaptures&)
          -> pcp::http::ServletResult {
        pcp::http::RestServlet* target =
            self_shared ? self_shared.get() : self_raw;
        return target->on_POST(request);
      },
      klass_name);
  http_server.register_paths(
      "PUT", put_patterns,
      [self_shared, self_raw](pcp::http::SynapseRequest& request,
                              const pcp::http::PathCaptures&)
          -> pcp::http::ServletResult {
        pcp::http::RestServlet* target =
            self_shared ? self_shared.get() : self_raw;
        return target->on_PUT(request);
      },
      klass_name);
}

// ============================================================================
// RoomCreateRestServlet (room.py:179-215)
// ============================================================================

RoomCreateRestServlet::RoomCreateRestServlet(pcp::HomeServer& hs)
    : TransactionRestServlet(hs),
      room_creation_handler_(hs.get_room_creation_handler()),
      auth_(hs.get_auth()) {}

void RoomCreateRestServlet::register_servlet(
    pcp::http::HttpServer& http_server) {
  register_txn_path(*this, "/createRoom", http_server);
}

pcp::Json RoomCreateRestServlet::get_room_config(
    const pcp::http::SynapseRequest& request) const {
  return pcp::http::parse_json_object_from_request(request);
}

std::pair<int, pcp::Json> RoomCreateRestServlet::do_request(
    pcp::http::SynapseRequest& request,
    const pcp::types::Requester& requester) {
  auto [room_id, room_alias, last_stream_id] =
      room_creation_handler_->create_room(requester, get_room_config(request));
  (void)room_alias;
  (void)last_stream_id;
  return {pcp::api::HttpStatus::OK, pcp::Json{{"room_id", std::move(room_id)}}};
}

pcp::http::ServletResult RoomCreateRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  return do_request(request, requester);
}

pcp::http::ServletResult RoomCreateRestServlet::on_PUT(
    pcp::http::SynapseRequest& request) {
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const std::string txn_id = capture_or_empty(request, "txn_id");
  pcp::logging::set_tag("txn_id", pcp::Json(txn_id));
  return txns_.fetch_or_execute_request(
      request, requester,
      [this, &request, &requester]() { return do_request(request, requester); });
}

// ============================================================================
// RoomStateEventRestServlet (room.py:219-412)
// ============================================================================

RoomStateEventRestServlet::RoomStateEventRestServlet(pcp::HomeServer& hs)
    : event_creation_handler_(hs.get_event_creation_handler()),
      room_member_handler_(hs.get_room_member_handler()),
      message_handler_(hs.get_message_handler()),
      delayed_events_handler_(hs.get_delayed_events_handler()),
      auth_(hs.get_auth()),
      clock_(&hs.get_clock()),
      event_serializer_(hs.get_event_client_serializer()),
      module_api_callbacks_(hs.get_module_api_callbacks()),
      msc4140_enabled_(hs.get_config().server.msc4140_enabled) {
  PATTERN = make_client_route_patterns(
      "/rooms/(?P<room_id>[^/]*)/state/(?P<event_type>[^/]*)/(?P<state_key>[^/]*)"
      "$",
      {"r0", "v3"}, /*unstable=*/true, /*v1=*/true);
  const auto no_state_key = make_client_route_patterns(
      "/rooms/(?P<room_id>[^/]*)/state/(?P<event_type>[^/]*)$", {"r0", "v3"},
      /*unstable=*/true, /*v1=*/true);
  PATTERN.insert(PATTERN.end(), no_state_key.begin(), no_state_key.end());
}

void RoomStateEventRestServlet::register_servlet(
    pcp::http::HttpServer& http_server) {
  // /rooms/$roomid/state/$eventtype
  constexpr std::string_view kNoStateKey =
      "/rooms/(?P<room_id>[^/]*)/state/(?P<event_type>[^/]*)$";
  // /rooms/$roomid/state/$eventtype/$statekey
  constexpr std::string_view kStateKey =
      "/rooms/(?P<room_id>[^/]*)/state/(?P<event_type>[^/]*)/(?P<state_key>[^/]*)$";

  const auto state_key_patterns =
      make_client_route_patterns(kStateKey, {"r0", "v3"}, true, true);
  const auto no_state_key_patterns =
      make_client_route_patterns(kNoStateKey, {"r0", "v3"}, true, true);

  std::shared_ptr<pcp::http::RestServlet> self_shared = weak_from_this().lock();
  pcp::http::RestServlet* self_raw = this;
  const std::string klass_name = servlet_name();

  const auto make_callback = [self_shared, self_raw](bool use_put) {
    return [self_shared, self_raw,
            use_put](pcp::http::SynapseRequest& request,
                     const pcp::http::PathCaptures&) -> pcp::http::ServletResult {
      pcp::http::RestServlet* target =
          self_shared ? self_shared.get() : self_raw;
      // Аналогично on_GET_no_state_key / on_PUT_no_state_key (room.py:269-278)
      // отсутствующий state_key эквивалентен пустой строке.
      if (!request.path_captures.contains("state_key") ||
          request.path_captures["state_key"].empty()) {
        request.path_captures["state_key"] = "";
      }
      return use_put ? target->on_PUT(request) : target->on_GET(request);
    };
  };

  http_server.register_paths("GET", state_key_patterns,
                             make_callback(false), klass_name,
                             /*cancellable=*/true);
  http_server.register_paths("PUT", state_key_patterns, make_callback(true),
                             klass_name);
  http_server.register_paths("GET", no_state_key_patterns,
                             make_callback(false), klass_name,
                             /*cancellable=*/true);
  http_server.register_paths("PUT", no_state_key_patterns,
                             make_callback(true), klass_name);
}

pcp::http::ServletResult RoomStateEventRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string room_id = capture_or_empty(request, "room_id");
  const std::string event_type = capture_or_empty(request, "event_type");
  const std::string state_key = capture_or_empty(request, "state_key");

  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);

  const std::string format = pcp::http::parse_string_or(
      request, "format", "content",
      std::vector<std::string>{"content", "event"});

  const pcp::events::EventPtr data = message_handler_->get_room_data(
      requester, room_id, event_type, state_key);

  if (!data) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::NOT_FOUND,
                                 "Event not found.",
                                 pcp::api::Codes::NOT_FOUND);
  }

  if (format == "event") {
    const auto config = event_serializer_->create_config(
        /*as_client_event=*/true, pcp::events::EventFormat::ClientV2,
        std::make_optional(requester));
    pcp::Json serialized = event_serializer_->serialize_event(
        pcp::events::FilteredEvent::state(data), clock_->time_msec(), config);
    return std::make_pair(pcp::api::HttpStatus::OK, std::move(serialized));
  }
  if (format == "content") {
    pcp::Json event_dict = data->get_dict();
    const auto content_it = event_dict.find("content");
    if (content_it == event_dict.end()) {
      return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
    }
    return std::make_pair(pcp::api::HttpStatus::OK, *content_it);
  }

  throw std::runtime_error("Unknown format: " + format + ".");
}

pcp::http::ServletResult RoomStateEventRestServlet::on_PUT(
    pcp::http::SynapseRequest& request) {
  const std::string room_id = capture_or_empty(request, "room_id");
  const std::string event_type = capture_or_empty(request, "event_type");
  const std::string state_key = capture_or_empty(request, "state_key");

  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);

  // room.py регистрирует только 4 пути без txn_id, поэтому параметр всегда None
  // (см. RoomStateEventRestServlet.register и on_PUT(... txn_id=None)).
  const std::optional<std::string> txn_id = std::nullopt;

  const pcp::Json content =
      pcp::http::parse_json_object_from_request(request);

  std::optional<std::int64_t> origin_server_ts;
  if (requester.app_service_id.has_value()) {
    const auto ts = pcp::http::parse_integer(request, "ts");
    if (ts.has_value()) {
      origin_server_ts = *ts;
    }
  }

  // FIXME(MSC4140): удалить после 2026-12-31, когда RoomDelayedEventRestServlet
  // станет достаточно стабильным (room.py:335-336).
  const auto delay =
      parse_request_for_delayed_event_delay(request, msc4140_enabled_);
  if (delay.has_value()) {
    const std::string delay_id = delayed_events_handler_->add(
        requester, room_id, event_type, std::make_optional(state_key),
        origin_server_ts, content, *delay,
        /*sticky_duration_ms=*/std::nullopt);
    pcp::logging::set_tag("delay_id", pcp::Json(delay_id));
    return std::make_pair(pcp::api::HttpStatus::OK,
                          pcp::Json{{"delay_id", delay_id}});
  }

  const bool is_requester_admin =
      auth_->is_server_admin(types_requester_to_auth_requester(requester));
  if (!is_requester_admin) {
    const pcp::module_api::SpamCheckResult spam_check =
        module_api_callbacks_->spam_checker.user_may_send_state_event(
            requester.user_id, room_id, event_type, state_key, content);
    if (const auto* err =
            std::get_if<pcp::module_api::SpamErrorPair>(&spam_check)) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::FORBIDDEN,
          "You are not permitted to send the state event", err->first,
          err->second);
    }
  }

  std::string event_id;
  try {
    if (event_type == pcp::api::EventTypes::Member) {
      const auto membership_it = content.find("membership");
      if (membership_it == content.end() || !membership_it->is_string()) {
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::BAD_REQUEST,
            "Invalid membership (must be a string)",
            pcp::api::Codes::UNKNOWN);
      }
      const std::string membership = membership_it->get<std::string>();
      auto [member_event_id, stream_id] = room_member_handler_->update_membership(
          requester, pcp::types::UserID::from_string(state_key), room_id,
          membership,
          /*txn_id=*/std::nullopt,
          /*remote_room_hosts=*/{},
          /*third_party_signed=*/std::nullopt,
          /*ratelimit=*/true, std::optional<pcp::Json>(content),
          /*new_room=*/false,
          /*require_consent=*/true,
          /*outlier=*/false,
          /*prev_event_ids=*/std::nullopt,
          /*state_event_ids=*/std::nullopt,
          /*depth=*/std::nullopt, origin_server_ts);
      (void)stream_id;
      event_id = std::move(member_event_id);
    } else {
      pcp::Json event_dict = pcp::Json::object();
      event_dict["type"] = event_type;
      event_dict["content"] = content;
      event_dict["room_id"] = room_id;
      event_dict["sender"] = requester.user_id;
      event_dict["state_key"] = state_key;
      if (origin_server_ts.has_value()) {
        event_dict["origin_server_ts"] = *origin_server_ts;
      }

      auto [event, stream_id] =
          event_creation_handler_->create_and_send_nonmember_event(
              requester, event_dict,
              /*prev_event_ids=*/std::nullopt,
              /*state_event_ids=*/std::nullopt,
              /*ratelimit=*/true, txn_id);
      (void)stream_id;
      event_id = event->event_id();
    }
  } catch (const pcp::api::ShadowBanError&) {
    event_id = pcp::util::generate_fake_event_id();
  }

  pcp::logging::set_tag("event_id", pcp::Json(event_id));
  return std::make_pair(pcp::api::HttpStatus::OK,
                        pcp::Json{{"event_id", event_id}});
}

// ============================================================================
// RoomSendEventRestServlet (room.py:416-527)
// ============================================================================

RoomSendEventRestServlet::RoomSendEventRestServlet(pcp::HomeServer& hs)
    : TransactionRestServlet(hs),
      event_creation_handler_(hs.get_event_creation_handler()),
      delayed_events_handler_(hs.get_delayed_events_handler()),
      auth_(hs.get_auth()),
      msc4140_enabled_(hs.get_config().server.msc4140_enabled),
      msc4354_enabled_(hs.get_config().experimental.msc4354_enabled) {}

void RoomSendEventRestServlet::register_servlet(
    pcp::http::HttpServer& http_server) {
  // /rooms/$roomid/send/$event_type[/$txn_id]
  register_txn_path(
      *this, "/rooms/(?P<room_id>[^/]*)/send/(?P<event_type>[^/]*)",
      http_server);
}

std::pair<int, pcp::Json> RoomSendEventRestServlet::do_request(
    pcp::http::SynapseRequest& request,
    const pcp::types::Requester& requester,
    const std::string& room_id,
    const std::string& event_type,
    const std::optional<std::string>& txn_id) {
  const pcp::Json content =
      pcp::http::parse_json_object_from_request(request);

  std::optional<std::int64_t> origin_server_ts;
  if (requester.app_service_id.has_value()) {
    const auto ts = pcp::http::parse_integer(request, "ts");
    if (ts.has_value()) {
      origin_server_ts = *ts;
    }
  }

  std::optional<std::int64_t> sticky_duration_ms;
  if (msc4354_enabled_) {
    const auto sticky = pcp::http::parse_integer(
        request, pcp::api::StickyEvent::REQUEST_PARAM_NAME);
    if (sticky.has_value()) {
      if (*sticky <= 0) {
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::BAD_REQUEST,
            std::string(pcp::api::StickyEvent::REQUEST_PARAM_NAME) +
                " must be strictly positive",
            pcp::api::Codes::INVALID_PARAM);
      }
      sticky_duration_ms = *sticky;
    }
  }

  // FIXME(MSC4140): удалить после 2026-12-31 (room.py:456-457).
  const auto delay =
      parse_request_for_delayed_event_delay(request, msc4140_enabled_);
  if (delay.has_value()) {
    const std::string delay_id = delayed_events_handler_->add(
        requester, room_id, event_type, /*state_key=*/std::nullopt,
        origin_server_ts, content, *delay, sticky_duration_ms);
    pcp::logging::set_tag("delay_id", pcp::Json(delay_id));
    return {pcp::api::HttpStatus::OK, pcp::Json{{"delay_id", delay_id}}};
  }

  pcp::Json event_dict = pcp::Json::object();
  event_dict["type"] = event_type;
  event_dict["content"] = content;
  event_dict["room_id"] = room_id;
  event_dict["sender"] = requester.user_id;

  if (origin_server_ts.has_value()) {
    event_dict["origin_server_ts"] = *origin_server_ts;
  }
  if (sticky_duration_ms.has_value()) {
    event_dict[std::string(pcp::api::StickyEvent::EVENT_FIELD_NAME)] =
        pcp::api::StickyEventField{*sticky_duration_ms}.to_json();
  }

  std::string event_id;
  try {
    auto [event, stream_id] =
        event_creation_handler_->create_and_send_nonmember_event(
            requester, event_dict,
            /*prev_event_ids=*/std::nullopt,
            /*state_event_ids=*/std::nullopt,
            /*ratelimit=*/true, txn_id);
    (void)stream_id;
    event_id = event->event_id();
  } catch (const pcp::api::ShadowBanError&) {
    event_id = pcp::util::generate_fake_event_id();
  }

  pcp::logging::set_tag("event_id", pcp::Json(event_id));
  return {pcp::api::HttpStatus::OK, pcp::Json{{"event_id", event_id}}};
}

pcp::http::ServletResult RoomSendEventRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const std::string room_id = capture_or_empty(request, "room_id");
  const std::string event_type = capture_or_empty(request, "event_type");
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);
  return do_request(request, requester, room_id, event_type, std::nullopt);
}

pcp::http::ServletResult RoomSendEventRestServlet::on_PUT(
    pcp::http::SynapseRequest& request) {
  const std::string room_id = capture_or_empty(request, "room_id");
  const std::string event_type = capture_or_empty(request, "event_type");
  const std::string txn_id = capture_or_empty(request, "txn_id");

  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);
  pcp::logging::set_tag("txn_id", pcp::Json(txn_id));

  return txns_.fetch_or_execute_request(
      request, requester, [this, &request, &requester, room_id, event_type,
                           txn_id]() {
        return do_request(request, requester, room_id, event_type,
                          std::make_optional(txn_id));
      });
}

// ============================================================================
// RoomDelayedEventRestServlet (MSC4140 — room.py:530-624)
// ============================================================================

RoomDelayedEventRestServlet::RoomDelayedEventRestServlet(pcp::HomeServer& hs)
    : TransactionRestServlet(hs),
      delayed_events_handler_(hs.get_delayed_events_handler()),
      auth_(hs.get_auth()),
      msc4140_enabled_(hs.get_config().server.msc4140_enabled),
      msc4354_enabled_(hs.get_config().experimental.msc4354_enabled) {
  PATTERN = make_client_route_patterns(
      "/org.matrix.msc4140/rooms/(?P<room_id>[^/]*)/delayed_event/"
      "(?P<event_type>[^/]*)/(?P<txn_id>[^/]*)$",
      /*releases=*/{}, /*unstable=*/true, /*v1=*/false);
}

void RoomDelayedEventRestServlet::register_servlet(
    pcp::http::HttpServer& http_server) {
  std::shared_ptr<pcp::http::RestServlet> self_shared = weak_from_this().lock();
  pcp::http::RestServlet* self_raw = this;
  http_server.register_paths(
      "PUT", PATTERN,
      [self_shared, self_raw](pcp::http::SynapseRequest& request,
                              const pcp::http::PathCaptures&)
          -> pcp::http::ServletResult {
        pcp::http::RestServlet* target =
            self_shared ? self_shared.get() : self_raw;
        return target->on_PUT(request);
      },
      servlet_name());
}

std::pair<int, pcp::Json> RoomDelayedEventRestServlet::do_request(
    pcp::http::SynapseRequest& request,
    const pcp::types::Requester& requester,
    const std::string& room_id,
    const std::string& event_type) {
  if (!msc4140_enabled_) {
    raise_delayed_events_unsupported();
  }

  const pcp::Json body = pcp::http::parse_json_object_from_request(request);
  const DelayedEventBody parsed =
      parse_delayed_event_body(body, msc4354_enabled_);

  std::optional<std::int64_t> origin_server_ts;
  if (requester.app_service_id.has_value()) {
    const auto ts = pcp::http::parse_integer(request, "ts");
    if (ts.has_value()) {
      origin_server_ts = *ts;
    }
  }

  const std::string delay_id = delayed_events_handler_->add(
      requester, room_id, event_type, parsed.state_key, origin_server_ts,
      parsed.content,
      pcp::util::Duration::from_milliseconds(parsed.delay_ms),
      parsed.sticky_duration_ms);

  pcp::logging::set_tag("delay_id", pcp::Json(delay_id));
  return {pcp::api::HttpStatus::OK, pcp::Json{{"delay_id", delay_id}}};
}

pcp::http::ServletResult RoomDelayedEventRestServlet::on_PUT(
    pcp::http::SynapseRequest& request) {
  const std::string room_id = capture_or_empty(request, "room_id");
  const std::string event_type = capture_or_empty(request, "event_type");
  const std::string txn_id = capture_or_empty(request, "txn_id");

  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);
  pcp::logging::set_tag("txn_id", pcp::Json(txn_id));

  return txns_.fetch_or_execute_request(
      request, requester,
      [this, &request, &requester, room_id, event_type]() {
        return do_request(request, requester, room_id, event_type);
      });
}

std::optional<pcp::util::Duration> parse_request_for_delayed_event_delay(
    const pcp::http::SynapseRequest& request,
    bool msc4140_enabled) {
  constexpr std::string_view kDelayParamName = "org.matrix.msc4140.delay";
  // Отрицательные значения допускаются при разборе, чтобы отклонять любое
  // неположительное значение одинаковой ошибкой (room.py:642-644).
  const auto delay_ms = pcp::http::parse_integer(
      request, kDelayParamName, /*default_val=*/std::nullopt,
      /*required=*/false, /*negative=*/true);
  if (!delay_ms.has_value()) {
    return std::nullopt;
  }
  if (!msc4140_enabled) {
    raise_delayed_events_unsupported();
  }
  if (*delay_ms <= 0) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Query parameter " + std::string(kDelayParamName) +
            " must be an integer greater than zero.",
        pcp::api::Codes::INVALID_PARAM);
  }
  return pcp::util::Duration::from_milliseconds(*delay_ms);
}

[[noreturn]] void raise_delayed_events_unsupported() {
  throw pcp::api::SynapseError(
      pcp::api::HttpStatus::FORBIDDEN,
      "Sending delayed events is disabled on this homeserver",
      pcp::api::Codes::FORBIDDEN);
}

// ============================================================================
// JoinRoomAliasServlet (room.py:667-731)
// ============================================================================

JoinRoomAliasServlet::JoinRoomAliasServlet(pcp::HomeServer& hs)
    : TransactionRestServlet(hs),
      room_member_handler_(hs.get_room_member_handler()),
      auth_(hs.get_auth()) {
  auto handler = room_member_handler_;
  set_lookup_room_alias_fn(
      [handler](const pcp::types::RoomAlias& alias)
          -> std::pair<pcp::types::RoomID,
                       std::optional<std::vector<std::string>>> {
        auto [room_id, hosts] = handler->lookup_room_alias(alias);
        return {std::move(room_id), std::make_optional(std::move(hosts))};
      });
}

void JoinRoomAliasServlet::register_servlet(
    pcp::http::HttpServer& http_server) {
  register_txn_path(*this, "/join/(?P<room_identifier>[^/]*)", http_server);
}

std::pair<int, pcp::Json> JoinRoomAliasServlet::do_request(
    pcp::http::SynapseRequest& request,
    const pcp::types::Requester& requester,
    const std::string& room_identifier,
    const std::optional<std::string>& txn_id) {
  const pcp::Json content = pcp::http::parse_json_object_from_request(
      request, /*allow_empty_body=*/true);

  // Предпочитаем `via` вместо устаревшего `server_name` (MSC4156).
  std::optional<std::vector<std::string>> remote_room_hosts =
      pcp::http::parse_strings_from_args(request.query_params, "via",
                                        std::nullopt, /*required=*/false);
  if (!remote_room_hosts.has_value()) {
    remote_room_hosts = pcp::http::parse_strings_from_args(
        request.query_params, "server_name", std::nullopt,
        /*required=*/false);
  }

  auto [room_id, resolved_hosts] =
      resolve_room_id(room_identifier, remote_room_hosts);

  std::optional<pcp::Json> third_party_signed;
  const auto tps_it = content.find("third_party_signed");
  if (tps_it != content.end() && !tps_it->is_null()) {
    third_party_signed = *tps_it;
  }

  auto [event_id, stream_id] = room_member_handler_->update_membership(
      requester, requester.user(), room_id,
      std::string(pcp::api::Membership::JOIN), txn_id,
      resolved_hosts.value_or(std::vector<std::string>{}), third_party_signed,
      /*ratelimit=*/true, std::optional<pcp::Json>(content));
  (void)event_id;
  (void)stream_id;

  return {pcp::api::HttpStatus::OK, pcp::Json{{"room_id", room_id}}};
}

pcp::http::ServletResult JoinRoomAliasServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const std::string room_identifier =
      capture_or_empty(request, "room_identifier");
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);
  return do_request(request, requester, room_identifier, std::nullopt);
}

pcp::http::ServletResult JoinRoomAliasServlet::on_PUT(
    pcp::http::SynapseRequest& request) {
  const std::string room_identifier =
      capture_or_empty(request, "room_identifier");
  const std::string txn_id = capture_or_empty(request, "txn_id");
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);
  pcp::logging::set_tag("txn_id", pcp::Json(txn_id));

  return txns_.fetch_or_execute_request(
      request, requester, [this, &request, &requester, room_identifier,
                           txn_id]() {
        return do_request(request, requester, room_identifier,
                          std::make_optional(txn_id));
      });
}

// ============================================================================
// PublicRoomListRestServlet (room.py:735-850)
// ============================================================================

PublicRoomListRestServlet::PublicRoomListRestServlet(pcp::HomeServer& hs)
    : hs_(hs), auth_(hs.get_auth()) {
  PATTERN = make_client_route_patterns("/publicRooms$", {"r0", "v3"}, true,
                                       /*v1=*/true);
}

pcp::http::ServletResult PublicRoomListRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const auto server = pcp::http::parse_string(request, "server");

  try {
    (void)authenticate_request(*auth_, request, /*allow_guest=*/true);
  } catch (const pcp::api::InvalidClientCredentialsError&) {
    // Опция allow_public_rooms_without_auth позволяет смотреть каталог без
    // токена, но проксирование запросов к другому серверу требует авторизации.
    if (!hs_.get_config().server.allow_public_rooms_without_auth) {
      throw;
    }
    if (server.has_value() && !server->empty()) {
      throw;
    }
  }

  std::optional<std::int64_t> limit = pcp::http::parse_integer(request, "limit", 0);
  const auto since_token = pcp::http::parse_string(request, "since");

  if (limit.has_value() && *limit == 0) {
    // Ноль — специальное значение, соответствующее отсутствию лимита.
    limit = std::nullopt;
  }

  auto handler = hs_.get_room_list_handler();
  if (server.has_value() && !server->empty() &&
      !hs_.is_mine_server_name(*server)) {
    try {
      (void)pcp::util::parse_and_validate_server_name(*server);
    } catch (const std::invalid_argument&) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Invalid server name: " + *server, pcp::api::Codes::INVALID_PARAM);
    }
    pcp::Json data = handler->get_remote_public_room_list(
        *server, limit, since_token);
    return std::make_pair(pcp::api::HttpStatus::OK, std::move(data));
  }

  pcp::Json data = handler->get_local_public_room_list(limit, since_token);
  return std::make_pair(pcp::api::HttpStatus::OK, std::move(data));
}

pcp::http::ServletResult PublicRoomListRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  (void)authenticate_request(*auth_, request, /*allow_guest=*/true);

  const auto server = pcp::http::parse_string(request, "server");
  const pcp::Json content =
      pcp::http::parse_json_object_from_request(request);

  // limit: int | None = int(content.get("limit", 100)) (room.py:799).
  std::optional<std::int64_t> limit = std::make_optional<std::int64_t>(100);
  if (const auto limit_it = content.find("limit"); limit_it != content.end()) {
    limit = json_to_int64(*limit_it, "limit");
  }
  const auto since_token = optional_string_field(content, "since");

  std::optional<pcp::Json> search_filter;
  const auto filter_it = content.find("filter");
  if (filter_it != content.end() && !filter_it->is_null()) {
    search_filter = *filter_it;
  }

  // Python-семантика истинности content.get("include_all_networks", False).
  bool include_all_networks = false;
  const auto all_networks_it = content.find("include_all_networks");
  if (all_networks_it != content.end()) {
    include_all_networks = py_truthy(*all_networks_it);
  }

  // content.get("third_party_instance_id", None): значение передаётся как есть.
  std::optional<std::string> third_party_instance_id;
  if (const auto tpi_it = content.find("third_party_instance_id");
      tpi_it != content.end() && !tpi_it->is_null()) {
    if (!tpi_it->is_string()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "third_party_instance_id must be a string",
          pcp::api::Codes::BAD_JSON);
    }
    third_party_instance_id = tpi_it->get<std::string>();
  }

  std::optional<pcp::types::ThirdPartyInstanceID> network_tuple;
  if (include_all_networks) {
    if (third_party_instance_id.has_value()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Can't use include_all_networks with an explicit network");
    }
    network_tuple = std::nullopt;
  } else if (!third_party_instance_id.has_value()) {
    network_tuple = pcp::types::ThirdPartyInstanceID(std::nullopt, std::nullopt);
  } else {
    network_tuple =
        pcp::types::ThirdPartyInstanceID::from_string(*third_party_instance_id);
  }

  if (limit.has_value() && *limit == 0) {
    limit = std::nullopt;
  }

  auto handler = hs_.get_room_list_handler();
  if (server.has_value() && !server->empty() &&
      !hs_.is_mine_server_name(*server)) {
    try {
      (void)pcp::util::parse_and_validate_server_name(*server);
    } catch (const std::invalid_argument&) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Invalid server name: " + *server, pcp::api::Codes::INVALID_PARAM);
    }
    pcp::Json data = handler->get_remote_public_room_list(
        *server, limit, since_token, search_filter, include_all_networks,
        third_party_instance_id);
    return std::make_pair(pcp::api::HttpStatus::OK, std::move(data));
  }

  pcp::Json data = handler->get_local_public_room_list(
      limit, since_token, search_filter, network_tuple);
  return std::make_pair(pcp::api::HttpStatus::OK, std::move(data));
}

// ============================================================================
// RoomMemberListRestServlet (room.py:854-905)
// ============================================================================

RoomMemberListRestServlet::RoomMemberListRestServlet(pcp::HomeServer& hs)
    : message_handler_(hs.get_message_handler()),
      auth_(hs.get_auth()),
      store_(hs.get_datastore()) {
  PATTERN = make_client_route_patterns("/rooms/(?P<room_id>[^/]*)/members$",
                                       {"r0", "v3"}, true, /*v1=*/true);
}

pcp::http::ServletResult RoomMemberListRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string room_id = capture_or_empty(request, "room_id");

  // TODO upstream: поддержка пагинации потокового API (limit/tokens).
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);

  // Запрос состояния на заданный момент, идентифицированный stream-токеном,
  // для согласованности с /messages (room.py:876-880).
  const auto at_token_string = pcp::http::parse_string(request, "at");
  std::optional<pcp::types::StreamToken> at_token;
  if (at_token_string.has_value()) {
    at_token = stream_token_from_string(*at_token_string, store_.get());
  }

  // Фильтрация по конкретному членству (room.py:886-887).
  const auto membership = pcp::http::parse_string(request, "membership");
  const auto not_membership = pcp::http::parse_string(request, "not_membership");

  const std::vector<pcp::Json> events = message_handler_->get_state_events(
      requester, room_id,
      pcp::types::StateFilter::from_types(
          {{std::string(pcp::api::EventTypes::Member), std::nullopt}}),
      at_token);

  std::vector<pcp::Json> chunk;
  chunk.reserve(events.size());
  for (const auto& event : events) {
    const auto content_it = event.find("content");
    std::optional<std::string> event_membership;
    if (content_it != event.end() && content_it->is_object()) {
      const auto membership_it = content_it->find("membership");
      if (membership_it != content_it->end() && membership_it->is_string()) {
        event_membership = membership_it->get<std::string>();
      }
    }

    if (membership.has_value() && event_membership != membership) {
      continue;
    }
    if (not_membership.has_value() && event_membership == not_membership) {
      continue;
    }
    chunk.push_back(event);
  }

  return std::make_pair(pcp::api::HttpStatus::OK,
                        pcp::Json{{"chunk", std::move(chunk)}});
}

// ============================================================================
// JoinedRoomMemberListRestServlet (room.py:910-928)
// ============================================================================

JoinedRoomMemberListRestServlet::JoinedRoomMemberListRestServlet(
    pcp::HomeServer& hs)
    : message_handler_(hs.get_message_handler()), auth_(hs.get_auth()) {
  PATTERN = make_client_route_patterns(
      "/rooms/(?P<room_id>[^/]*)/joined_members$", {"r0", "v3"}, true,
      /*v1=*/true);
}

pcp::http::ServletResult JoinedRoomMemberListRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string room_id = capture_or_empty(request, "room_id");
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);

  pcp::Json users_with_profile =
      message_handler_->get_joined_members(requester, room_id);

  return std::make_pair(
      pcp::api::HttpStatus::OK,
      pcp::Json{{"joined", std::move(users_with_profile)}});
}

// ============================================================================
// encode_messages_response (room.py:938-980)
// ============================================================================

pcp::Json encode_messages_response(
    const pcp::handlers::GetMessagesResult& get_messages_result,
    const pcp::events::SerializeEventConfig& serialize_options,
    const SerializeMessagesDeps& serialize_deps) {
  [[maybe_unused]] auto span =
      pcp::logging::start_active_span("encode_messages_response");

  const std::int64_t time_now = serialize_deps.clock->time_msec();

  pcp::Json serialized_result = pcp::Json::object();
  std::vector<pcp::Json> chunk;
  if (serialize_deps.event_serializer != nullptr) {
    chunk = serialize_deps.event_serializer->serialize_events(
        get_messages_result.messages_chunk, time_now, serialize_options,
        &get_messages_result.bundled_aggregations);
  }
  serialized_result["chunk"] = std::move(chunk);
  serialized_result["start"] = stream_token_to_string(
      get_messages_result.start_token, serialize_deps.store);

  if (get_messages_result.end_token.has_value()) {
    serialized_result["end"] = stream_token_to_string(
        *get_messages_result.end_token, serialize_deps.store);
  }

  if (get_messages_result.state.has_value()) {
    std::vector<pcp::events::FilteredEvent> state_events;
    state_events.reserve(get_messages_result.state->size());
    for (const auto& event : *get_messages_result.state) {
      state_events.push_back(pcp::events::FilteredEvent::state(event));
    }
    std::vector<pcp::Json> serialized_state;
    if (serialize_deps.event_serializer != nullptr) {
      serialized_state = serialize_deps.event_serializer->serialize_events(
          state_events, time_now, serialize_options);
    }
    serialized_result["state"] = std::move(serialized_state);
  }

  return serialized_result;
}

// ============================================================================
// RoomMessageListRestServlet (room.py:984-1086)
// ============================================================================

RoomMessageListRestServlet::RoomMessageListRestServlet(pcp::HomeServer& hs)
    : hs_(hs),
      server_name_(hs.get_hostname()),
      clock_(&hs.get_clock()),
      pagination_handler_(hs.get_pagination_handler()),
      auth_(hs.get_auth()),
      store_(hs.get_datastore()),
      event_serializer_(hs.get_event_client_serializer()) {
  PATTERN = make_client_route_patterns("/rooms/(?P<room_id>[^/]*)/messages$",
                                       {"r0", "v3"}, true, /*v1=*/true);
}

pcp::Json RoomMessageListRestServlet::encode_response(
    const pcp::handlers::GetMessagesResult& get_messages_result,
    const pcp::events::SerializeEventConfig& serialize_options) const {
  [[maybe_unused]] auto scope =
      pcp::logging::start_active_span("encode_messages_response");
  SerializeMessagesDeps deps;
  deps.clock = clock_;
  deps.event_serializer = event_serializer_.get();
  deps.store = store_.get();
  return encode_messages_response(get_messages_result, serialize_options, deps);
}

pcp::http::ServletResult RoomMessageListRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::int64_t processing_start_time = clock_->time_msec();

  // Число участников запрашивается заранее (upstream — run_in_background),
  // чтобы успеть использовать его для метки room_size.
  const std::string room_id = capture_or_empty(request, "room_id");
  const std::int64_t room_member_count =
      store_->roommember->get_number_joined_users_in_room(room_id);

  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);

  const pcp::streams::PaginationConfig pagination_config =
      pcp::streams::PaginationConfig::from_request(*store_, request,
                                                  /*default_limit=*/10);

  DataStoreFilteringAdapter filtering_store(store_);
  std::optional<pcp::api::Filter> event_filter =
      build_event_filter(request, filtering_store, hs_.get_config());

  bool as_client_event = !request.has_arg("raw");
  if (event_filter.has_value() && event_filter->filter_json().is_object()) {
    // filter_json.get("event_format", "client") == "federation" (room.py:1027-1032).
    const auto& filter_json = event_filter->filter_json();
    const auto format_it = filter_json.find("event_format");
    if (format_it != filter_json.end() && format_it->is_string() &&
        format_it->get<std::string>() == "federation") {
      as_client_event = false;
    }
  }

  const pcp::events::SerializeEventConfig serialize_options =
      event_serializer_->create_config(as_client_event,
                                       pcp::events::EventFormat::ClientV1,
                                       std::make_optional(requester));

  pcp::handlers::GetMessagesResult get_messages_result =
      pagination_handler_->get_messages(
          requester, room_id, pagination_config, as_client_event,
          event_filter.has_value() ? &(*event_filter) : nullptr);

  // Полезно для отладки проблем пагинации/таймлайна (room.py:1045-1057).
  auto log = pcp::logging::get_logger("synapse.rest.client.room");
  const std::string end_token_for_log =
      get_messages_result.end_token.has_value()
          ? stream_token_to_string(*get_messages_result.end_token, store_.get())
          : std::string("None");
  log->info(
      "Responding to `/messages` request: {" + requester.user_id + "} " +
      request.get_method() + " " + request.get_redacted_uri() + " -> " +
      std::to_string(get_messages_result.messages_chunk.size()) +
      " messages with end_token=" + end_token_for_log);

  pcp::Json response_content =
      encode_response(get_messages_result, serialize_options);

  const std::int64_t processing_end_time = clock_->time_msec();
  messsages_response_timer()
      .labels(pcp::metrics::LabelValues{
          std::string(room_size_to_string(
              room_size_from_member_count(room_member_count))),
          server_name_})
      .observe(static_cast<double>(processing_end_time - processing_start_time) /
               1000.0);

  return std::make_pair(pcp::api::HttpStatus::OK, std::move(response_content));
}

// ============================================================================
// RoomStateRestServlet (room.py:1090-1109)
// ============================================================================

RoomStateRestServlet::RoomStateRestServlet(pcp::HomeServer& hs)
    : message_handler_(hs.get_message_handler()), auth_(hs.get_auth()) {
  PATTERN = make_client_route_patterns("/rooms/(?P<room_id>[^/]*)/state$",
                                       {"r0", "v3"}, true, /*v1=*/true);
}

pcp::http::ServletResult RoomStateRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string room_id = capture_or_empty(request, "room_id");
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);

  // Всё текущее состояние комнаты (upstream возвращает list[JsonDict],
  // который сериализуется как JSON-массив).
  const std::vector<pcp::Json> events =
      message_handler_->get_state_events(requester, room_id);
  return std::make_pair(pcp::api::HttpStatus::OK,
                        pcp::Json(pcp::Json::array_t(events.begin(),
                                                     events.end())));
}

// ============================================================================
// RoomInitialSyncRestServlet (room.py:1113-1133)
// ============================================================================

RoomInitialSyncRestServlet::RoomInitialSyncRestServlet(pcp::HomeServer& hs)
    : initial_sync_handler_(hs.get_initial_sync_handler()),
      auth_(hs.get_auth()),
      store_(hs.get_datastore()) {
  PATTERN = make_client_route_patterns(
      "/rooms/(?P<room_id>[^/]*)/initialSync$", {"r0", "v3"}, true,
      /*v1=*/true);
}

pcp::http::ServletResult RoomInitialSyncRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string room_id = capture_or_empty(request, "room_id");
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);

  const pcp::streams::PaginationConfig pagination_config =
      pcp::streams::PaginationConfig::from_request(*store_, request,
                                                  /*default_limit=*/10);
  pcp::Json content = initial_sync_handler_->room_initial_sync(
      requester, room_id, pagination_config);
  return std::make_pair(pcp::api::HttpStatus::OK, std::move(content));
}

// ============================================================================
// RoomEventServlet (room.py:1136-1226)
// ============================================================================

RoomEventServlet::RoomEventServlet(pcp::HomeServer& hs)
    : clock_(&hs.get_clock()),
      store_(hs.get_datastore()),
      storage_controllers_(hs.get_storage_controllers()),
      event_handler_(hs.get_event_handler()),
      event_serializer_(hs.get_event_client_serializer()),
      relations_handler_(hs.get_relations_handler()),
      auth_(hs.get_auth()),
      content_keep_ms_(hs.get_config().server.redaction_retention_period),
      msc2815_enabled_(hs.get_config().experimental.msc2815_enabled) {
  PATTERN = make_client_route_patterns(
      "/rooms/(?P<room_id>[^/]*)/event/(?P<event_id>[^/]*)$", {"r0", "v3"},
      true, /*v1=*/true);
}

pcp::http::ServletResult RoomEventServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string room_id = capture_or_empty(request, "room_id");
  const std::string event_id = capture_or_empty(request, "event_id");

  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);

  bool include_unredacted_content = false;
  if (msc2815_enabled_) {
    const auto flag = pcp::http::parse_string(
        request, "fi.mau.msc2815.include_unredacted_content", std::nullopt,
        /*required=*/false, std::vector<std::string>{"true", "false"});
    include_unredacted_content = flag.has_value() && *flag == "true";
  }

  if (include_unredacted_content &&
      !auth_->is_server_admin(types_requester_to_auth_requester(requester))) {
    const pcp::AuthEventsMap auth_events =
        storage_controllers_->state->get_current_state(
            room_id,
      pcp::types::StateFilter::from_types(
          {{std::string(pcp::api::EventTypes::PowerLevels), std::string("")},
           {std::string(pcp::api::EventTypes::Create), std::string("")}}));

    const std::int64_t redact_level =
        pcp::get_named_level(auth_events, "redact", 50);
    const std::int64_t user_level =
        pcp::get_user_power_level(requester.user_id, auth_events);
    if (user_level < redact_level) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::FORBIDDEN,
          "You don't have permission to view redacted events in this room.",
          pcp::api::Codes::FORBIDDEN);
    }
  }

  std::optional<pcp::events::FilteredEvent> event;
  try {
    event = event_handler_->get_event(
        requester.user(), std::make_optional(room_id), event_id,
        include_unredacted_content);
  } catch (const pcp::api::AuthError&) {
    // Эндпоинт обязан возвращать 404 при отсутствии прав на доступ к событию.
    throw pcp::api::SynapseError(pcp::api::HttpStatus::NOT_FOUND,
                                 "Event not found.",
                                 pcp::api::Codes::NOT_FOUND);
  }

  if (!event.has_value()) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::NOT_FOUND,
                                 "Event not found.",
                                 pcp::api::Codes::NOT_FOUND);
  }

  if (include_unredacted_content &&
      store_->events_worker->have_censored_event(event_id)) {
    throw pcp::api::UnredactedContentDeletedError(content_keep_ms_);
  }

  // Обеспечиваем наличие вложенных агрегаций (room.py:1211-1214).
  const pcp::events::BundledAggregationsMap aggregations =
      relations_handler_->get_bundled_aggregations(
          std::vector<pcp::events::FilteredEvent>{*event}, requester.user_id);

  // Согласно MSC2676 /rooms/{roomId}/event/{eventId} должен возвращать
  // *исходное* событие, а не отредактированную версию.
  const auto config = event_serializer_->create_config(
      /*as_client_event=*/true, pcp::events::EventFormat::ClientV1,
      std::make_optional(requester));
  pcp::Json event_dict = event_serializer_->serialize_event(
      *event, clock_->time_msec(), config, &aggregations);
  return std::make_pair(pcp::api::HttpStatus::OK, std::move(event_dict));
}

// ============================================================================
// RoomEventContextServlet (room.py:1229-1293)
// ============================================================================

RoomEventContextServlet::RoomEventContextServlet(pcp::HomeServer& hs)
    : hs_(hs),
      clock_(&hs.get_clock()),
      room_context_handler_(hs.get_room_context_handler()),
      event_serializer_(hs.get_event_client_serializer()),
      auth_(hs.get_auth()) {
  PATTERN = make_client_route_patterns(
      "/rooms/(?P<room_id>[^/]*)/context/(?P<event_id>[^/]*)$", {"r0", "v3"},
      true, /*v1=*/true);
}

pcp::http::ServletResult RoomEventContextServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string room_id = capture_or_empty(request, "room_id");
  const std::string event_id = capture_or_empty(request, "event_id");

  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);

  const std::int64_t limit = pcp::http::parse_integer_or(request, "limit", 10);

  // Форма API симметрична /messages (room.py:1250-1252).
  DataStoreFilteringAdapter filtering_store(hs_.get_datastore());
  std::optional<pcp::api::Filter> event_filter = build_event_filter(
      request, filtering_store, hs_.get_config());

  const std::optional<pcp::handlers::EventContext> event_context =
      room_context_handler_->get_event_context(
          requester, room_id, event_id, limit,
          event_filter.has_value() ? &(*event_filter) : nullptr);

  if (!event_context.has_value()) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::NOT_FOUND,
                                 "Event not found.",
                                 pcp::api::Codes::NOT_FOUND);
  }

  const std::int64_t time_now = clock_->time_msec();
  const auto serializer_options = event_serializer_->create_config(
      /*as_client_event=*/true, pcp::events::EventFormat::ClientV1,
      std::make_optional(requester));

  // pcp::FilteredEvent (visibility.hpp) -> pcp::events::FilteredEvent (events/utils.hpp).
  auto convert_events = [](const std::vector<pcp::FilteredEvent>& source) {
    std::vector<pcp::events::FilteredEvent> converted;
    converted.reserve(source.size());
    for (const auto& filtered : source) {
      converted.emplace_back(filtered.event, filtered.membership);
    }
    return converted;
  };

  pcp::Json results = pcp::Json::object();
  results["events_before"] = event_serializer_->serialize_events(
      convert_events(event_context->events_before), time_now,
      serializer_options, &event_context->aggregations);
  results["event"] = event_serializer_->serialize_event(
      pcp::events::FilteredEvent(event_context->event.event,
                                 event_context->event.membership),
      time_now, serializer_options, &event_context->aggregations);
  results["events_after"] = event_serializer_->serialize_events(
      convert_events(event_context->events_after), time_now,
      serializer_options, &event_context->aggregations);

  std::vector<pcp::events::FilteredEvent> state_events;
  state_events.reserve(event_context->state.size());
  for (const auto& state_event : event_context->state) {
    state_events.push_back(pcp::events::FilteredEvent::state(state_event));
  }
  results["state"] = event_serializer_->serialize_events(
      state_events, time_now, serializer_options);
  results["start"] = event_context->start;
  results["end"] = event_context->end;

  return std::make_pair(pcp::api::HttpStatus::OK, std::move(results));
}

// ============================================================================
// RoomForgetRestServlet (room.py:1296-1325)
// ============================================================================

RoomForgetRestServlet::RoomForgetRestServlet(pcp::HomeServer& hs)
    : TransactionRestServlet(hs),
      room_member_handler_(hs.get_room_member_handler()),
      auth_(hs.get_auth()) {}

void RoomForgetRestServlet::register_servlet(
    pcp::http::HttpServer& http_server) {
  register_txn_path(*this, "/rooms/(?P<room_id>[^/]*)/forget", http_server);
}

std::pair<int, pcp::Json> RoomForgetRestServlet::do_request(
    const pcp::types::Requester& requester,
    const std::string& room_id) {
  room_member_handler_->forget(requester.user(), room_id);
  return {pcp::api::HttpStatus::OK, pcp::Json::object()};
}

pcp::http::ServletResult RoomForgetRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const std::string room_id = capture_or_empty(request, "room_id");
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  return do_request(requester, room_id);
}

pcp::http::ServletResult RoomForgetRestServlet::on_PUT(
    pcp::http::SynapseRequest& request) {
  const std::string room_id = capture_or_empty(request, "room_id");
  const std::string txn_id = capture_or_empty(request, "txn_id");
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  pcp::logging::set_tag("txn_id", pcp::Json(txn_id));

  return txns_.fetch_or_execute_request(
      request, requester,
      [this, &requester, room_id]() { return do_request(requester, room_id); });
}

// ============================================================================
// RoomMembershipRestServlet (room.py:1328-1449)
// ============================================================================

RoomMembershipRestServlet::RoomMembershipRestServlet(pcp::HomeServer& hs)
    : TransactionRestServlet(hs),
      room_member_handler_(hs.get_room_member_handler()),
      auth_(hs.get_auth()),
      msc4293_enabled_(hs.get_config().experimental.msc4293_enabled) {}

void RoomMembershipRestServlet::register_servlet(
    pcp::http::HttpServer& http_server) {
  // /rooms/$roomid/[join|invite|leave|ban|unban|kick]
  register_txn_path(*this,
                    "/rooms/(?P<room_id>[^/]*)/"
                    "(?P<membership_action>join|invite|leave|ban|unban|kick)",
                    http_server);
}

std::pair<int, pcp::Json> RoomMembershipRestServlet::do_request(
    pcp::http::SynapseRequest& request,
    const pcp::types::Requester& requester,
    const std::string& room_id,
    const std::string& membership_action,
    const std::optional<std::string>& txn_id) {
  if (requester.is_guest && membership_action != pcp::api::Membership::JOIN &&
      membership_action != pcp::api::Membership::LEAVE) {
    throw pcp::api::AuthError(pcp::api::HttpStatus::FORBIDDEN,
                              "Guest access not allowed");
  }

  const pcp::Json request_body = pcp::http::parse_json_object_from_request(
      request, /*allow_empty_body=*/true);

  if (membership_action == "invite" && request_body.contains("medium") &&
      request_body.contains("address")) {
    if (!request_body.contains("id_server") ||
        !request_body.contains("id_access_token")) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "`id_server` and `id_access_token` are required when doing 3pid invite",
          pcp::api::Codes::MISSING_PARAM);
    }

    const std::string medium = required_string_field(request_body, "medium");
    const std::string address = required_string_field(request_body, "address");
    const std::string id_server =
        required_string_field(request_body, "id_server");
    const std::string id_access_token =
        required_string_field(request_body, "id_access_token");

    try {
      auto [event_id, stream_id] = room_member_handler_->do_3pid_invite(
          room_id, requester.user(), medium, address, id_server, requester,
          txn_id, id_access_token);
      (void)event_id;
      (void)stream_id;
    } catch (const pcp::api::ShadowBanError&) {
      // Притворяемся, что запрос успешно выполнен.
    }
    return {pcp::api::HttpStatus::OK, pcp::Json::object()};
  }

  pcp::types::UserID target = requester.user();
  if (membership_action == "invite" || membership_action == "ban" ||
      membership_action == "unban" || membership_action == "kick") {
    pcp::http::assert_params_in_dict(request_body, {"user_id"});
    target = pcp::types::UserID::from_string(
        required_string_field(request_body, "user_id"));
  }

  std::optional<pcp::Json> event_content;
  if (const auto reason_it = request_body.find("reason");
      reason_it != request_body.end()) {
    event_content = pcp::Json{{"reason", *reason_it}};
  }
  if (msc4293_enabled_) {
    const auto redact_it =
        request_body.find("org.matrix.msc4293.redact_events");
    if (redact_it != request_body.end()) {
      if (!event_content.has_value()) {
        event_content = pcp::Json::object();
      }
      (*event_content)["org.matrix.msc4293.redact_events"] = *redact_it;
    }
  }

  std::optional<pcp::Json> third_party_signed;
  const auto tps_it = request_body.find("third_party_signed");
  if (tps_it != request_body.end() && !tps_it->is_null()) {
    third_party_signed = *tps_it;
  }

  try {
    auto [event_id, stream_id] = room_member_handler_->update_membership(
        requester, target, room_id, membership_action, txn_id,
        /*remote_room_hosts=*/{}, third_party_signed, /*ratelimit=*/true,
        event_content);
    (void)event_id;
    (void)stream_id;
  } catch (const pcp::api::ShadowBanError&) {
    // Притворяемся, что запрос успешно выполнен.
  }

  pcp::Json return_value = pcp::Json::object();
  if (membership_action == "join") {
    return_value["room_id"] = room_id;
  }
  return {pcp::api::HttpStatus::OK, std::move(return_value)};
}

pcp::http::ServletResult RoomMembershipRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const std::string room_id = capture_or_empty(request, "room_id");
  const std::string membership_action =
      capture_or_empty(request, "membership_action");
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);
  return do_request(request, requester, room_id, membership_action,
                    std::nullopt);
}

pcp::http::ServletResult RoomMembershipRestServlet::on_PUT(
    pcp::http::SynapseRequest& request) {
  const std::string room_id = capture_or_empty(request, "room_id");
  const std::string membership_action =
      capture_or_empty(request, "membership_action");
  const std::string txn_id = capture_or_empty(request, "txn_id");

  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);
  pcp::logging::set_tag("txn_id", pcp::Json(txn_id));

  return txns_.fetch_or_execute_request(
      request, requester, [this, &request, &requester, room_id,
                           membership_action, txn_id]() {
        return do_request(request, requester, room_id, membership_action,
                          std::make_optional(txn_id));
      });
}

// ============================================================================
// RoomRedactEventRestServlet (room.py:1452-1575)
// ============================================================================

RoomRedactEventRestServlet::RoomRedactEventRestServlet(pcp::HomeServer& hs)
    : TransactionRestServlet(hs),
      hs_(hs),
      event_creation_handler_(hs.get_event_creation_handler()),
      auth_(hs.get_auth()),
      store_(hs.get_datastore()),
      relations_handler_(hs.get_relations_handler()),
      msc3912_enabled_(hs.get_config().experimental.msc3912_enabled) {}

void RoomRedactEventRestServlet::register_servlet(
    pcp::http::HttpServer& http_server) {
  register_txn_path(
      *this, "/rooms/(?P<room_id>[^/]*)/redact/(?P<event_id>[^/]*)",
      http_server);
}

std::pair<int, pcp::Json> RoomRedactEventRestServlet::do_request(
    pcp::http::SynapseRequest& request,
    const pcp::types::Requester& requester,
    const std::string& room_id,
    const std::string& event_id_in,
    const std::optional<std::string>& txn_id) {
  std::string event_id = event_id_in;
  pcp::Json content = pcp::http::parse_json_object_from_request(request);

  const bool requester_suspended =
      store_->registration->get_user_suspended_status(requester.user_id);

  if (requester_suspended) {
    const pcp::events::EventPtr existing = store_->events_worker->get_event(
        event_id, pcp::events::EventRedactBehaviour::redact,
        /*get_prev_content=*/false, /*allow_rejected=*/false,
        /*allow_none=*/true);
    if (existing) {
      if (existing->sender() != requester.user_id) {
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::FORBIDDEN,
            "You can only redact your own events while account is suspended.",
            pcp::api::Codes::USER_ACCOUNT_SUSPENDED);
      }
    }
  }

  // Гарантируем, что `redacts` в content совпадает с event_id из URL.
  const pcp::api::RoomVersion room_version =
      store_->room->get_room_version(room_id);
  if (room_version.updated_redaction_rules) {
    if (const auto redacts_it = content.find("redacts");
        redacts_it != content.end()) {
      if (!redacts_it->is_string() ||
          redacts_it->get<std::string>() != event_id) {
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::BAD_REQUEST,
            "Cannot provide a redacts value incoherent with the event_id of "
            "the URL parameter",
            pcp::api::Codes::INVALID_PARAM);
      }
    }
    content["redacts"] = event_id;
  }

  std::optional<std::vector<std::string>> with_relations;
  if (msc3912_enabled_) {
    const auto wr_it = content.find("org.matrix.msc3912.with_relations");
    if (wr_it != content.end()) {
      if (!wr_it->is_array()) {
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::BAD_REQUEST,
            "org.matrix.msc3912.with_relations must be a list of relation types",
            pcp::api::Codes::INVALID_PARAM);
      }
      std::vector<std::string> relation_types;
      relation_types.reserve(wr_it->size());
      for (const auto& relation_type : *wr_it) {
        if (!relation_type.is_string()) {
          throw pcp::api::SynapseError(
              pcp::api::HttpStatus::BAD_REQUEST,
              "org.matrix.msc3912.with_relations must be a list of relation "
              "types",
              pcp::api::Codes::INVALID_PARAM);
        }
        relation_types.push_back(relation_type.get<std::string>());
      }
      with_relations = std::move(relation_types);
      content.erase("org.matrix.msc3912.with_relations");
    }
  }

  try {
    // Проверяем наличие уже созданного события для этой транзакции, чтобы
    // пропустить redact_events_related_to при повторном запросе.
    pcp::events::EventPtr event;
    if (txn_id.has_value()) {
      event = event_creation_handler_->get_event_from_transaction(
          requester, *txn_id, room_id);
    }

    // Событие ещё не отредактировано — создаём новое событие редакции.
    if (!event) {
      pcp::Json event_dict = pcp::Json::object();
      event_dict["type"] = std::string(pcp::api::EventTypes::Redaction);
      event_dict["content"] = content;
      event_dict["room_id"] = room_id;
      event_dict["sender"] = requester.user_id;
      // В ранних версиях комнат redacts было полем верхнего уровня.
      if (!room_version.updated_redaction_rules) {
        event_dict["redacts"] = event_id;
      }

      auto [created_event, stream_id] =
          event_creation_handler_->create_and_send_nonmember_event(
              requester, event_dict,
              /*prev_event_ids=*/std::nullopt,
              /*state_event_ids=*/std::nullopt,
              /*ratelimit=*/true, txn_id);
      (void)stream_id;
      event = created_event;
    }

    event_id = event->event_id();

    if (with_relations.has_value() && !with_relations->empty()) {
      auto relations_handler = relations_handler_;
      const std::string redacted_event_id = event_id_in;
      const pcp::types::Requester requester_copy = requester;
      const pcp::events::EventPtr redaction_event = event;
      const std::vector<std::string> relation_types = *with_relations;
      const pcp::api::RoomVersion room_version_copy = room_version;
      hs_.run_as_background_process(
          "redact_related_events",
          [relations_handler, requester_copy, redacted_event_id,
           redaction_event, relation_types, room_version_copy]() {
            relations_handler->redact_events_related_to(
                requester_copy, redacted_event_id, *redaction_event,
                relation_types, room_version_copy);
          });
    }
  } catch (const pcp::api::ShadowBanError&) {
    event_id = pcp::util::generate_fake_event_id();
  }

  pcp::logging::set_tag("event_id", pcp::Json(event_id));
  return {pcp::api::HttpStatus::OK, pcp::Json{{"event_id", event_id}}};
}

pcp::http::ServletResult RoomRedactEventRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const std::string room_id = capture_or_empty(request, "room_id");
  const std::string event_id = capture_or_empty(request, "event_id");
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  return do_request(request, requester, room_id, event_id, std::nullopt);
}

pcp::http::ServletResult RoomRedactEventRestServlet::on_PUT(
    pcp::http::SynapseRequest& request) {
  const std::string room_id = capture_or_empty(request, "room_id");
  const std::string event_id = capture_or_empty(request, "event_id");
  const std::string txn_id = capture_or_empty(request, "txn_id");

  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  pcp::logging::set_tag("txn_id", pcp::Json(txn_id));

  return txns_.fetch_or_execute_request(
      request, requester,
      [this, &request, &requester, room_id, event_id, txn_id]() {
        return do_request(request, requester, room_id, event_id,
                          std::make_optional(txn_id));
      });
}

// ============================================================================
// RoomAliasListServlet (room.py:1638-1661)
// ============================================================================

RoomAliasListServlet::RoomAliasListServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()), directory_handler_(hs.get_directory_handler()) {
  PATTERN = {
      pcp::http::CompiledRoutePattern(
          "^/_matrix/client/unstable/org\\.matrix\\.msc2432"
          "/rooms/(?P<room_id>[^/]*)/aliases$"),
  };
  const auto stable_patterns = make_client_route_patterns(
      "/rooms/(?P<room_id>[^/]*)/aliases$", {"r0", "v3"},
      /*unstable=*/false, /*v1=*/false);
  PATTERN.insert(PATTERN.end(), stable_patterns.begin(), stable_patterns.end());
}

pcp::http::ServletResult RoomAliasListServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string room_id = capture_or_empty(request, "room_id");
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);

  std::vector<std::string> alias_list =
      directory_handler_->get_aliases_for_room(requester, room_id);

  return std::make_pair(pcp::api::HttpStatus::OK,
                        pcp::Json{{"aliases", std::move(alias_list)}});
}

// ============================================================================
// SearchRestServlet (room.py:1664-1681)
// ============================================================================

SearchRestServlet::SearchRestServlet(pcp::HomeServer& hs)
    : search_handler_(hs.get_search_handler()), auth_(hs.get_auth()) {
  PATTERN = make_client_route_patterns("/search$", {"r0", "v3"}, true,
                                       /*v1=*/true);
}

pcp::http::ServletResult SearchRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);

  const pcp::Json content =
      pcp::http::parse_json_object_from_request(request);

  const auto batch = pcp::http::parse_string(request, "next_batch");
  pcp::Json results = search_handler_->search(requester, content, batch);

  return std::make_pair(pcp::api::HttpStatus::OK, std::move(results));
}

// ============================================================================
// JoinedRoomsRestServlet (room.py:1684-1697)
// ============================================================================

JoinedRoomsRestServlet::JoinedRoomsRestServlet(pcp::HomeServer& hs)
    : store_(hs.get_datastore()), auth_(hs.get_auth()) {
  PATTERN = make_client_route_patterns("/joined_rooms$", {"r0", "v3"}, true,
                                       /*v1=*/true);
}

pcp::http::ServletResult JoinedRoomsRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);

  const std::set<std::string> room_ids =
      store_->roommember->get_rooms_for_user(requester.user_id);
  std::vector<std::string> joined_rooms(room_ids.begin(), room_ids.end());
  return std::make_pair(pcp::api::HttpStatus::OK,
                        pcp::Json{{"joined_rooms", std::move(joined_rooms)}});
}

// ============================================================================
// TimestampLookupRestServlet (room.py:1734-1785)
// ============================================================================

TimestampLookupRestServlet::TimestampLookupRestServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      timestamp_lookup_handler_(hs.get_timestamp_lookup_handler()) {
  PATTERN = {pcp::http::CompiledRoutePattern(
      "^/_matrix/client/v1/rooms/(?P<room_id>[^/]*)/timestamp_to_event$")};
}

pcp::http::ServletResult TimestampLookupRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string room_id = capture_or_empty(request, "room_id");
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  (void)auth_->check_user_in_room_or_world_readable(
      room_id, types_requester_to_auth_requester(requester));

  const std::int64_t timestamp =
      pcp::http::parse_integer_required(request, "ts");
  const pcp::api::Direction direction =
      pcp::http::parse_enum<pcp::api::Direction>(request, "dir",
                                                pcp::api::Direction::FORWARDS)
          .value_or(pcp::api::Direction::FORWARDS);

  auto [event_id, origin_server_ts] =
      timestamp_lookup_handler_->get_event_for_timestamp(requester, room_id,
                                                        timestamp, direction);

  return std::make_pair(
      pcp::api::HttpStatus::OK,
      pcp::Json{{"event_id", std::move(event_id)},
                {"origin_server_ts", origin_server_ts}});
}

// ============================================================================
// RoomHierarchyRestServlet (MSC2946 / MSC4235 — room.py:1788-1824)
// ============================================================================

RoomHierarchyRestServlet::RoomHierarchyRestServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      room_summary_handler_(hs.get_room_summary_handler()),
      msc4235_enabled_(hs.get_config().experimental.msc4235_enabled) {
  PATTERN = {pcp::http::CompiledRoutePattern(
      "^/_matrix/client/v1/rooms/(?P<room_id>[^/]*)/hierarchy$")};
}

pcp::http::ServletResult RoomHierarchyRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string room_id = capture_or_empty(request, "room_id");
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);

  const auto max_depth = pcp::http::parse_integer(request, "max_depth");
  const auto limit = pcp::http::parse_integer(request, "limit");

  std::optional<std::vector<std::string>> remote_room_hosts;
  if (msc4235_enabled_) {
    auto via_param = pcp::http::parse_strings_from_args(
        request.query_params, "org.matrix.msc4235.via", std::nullopt,
        /*required=*/false);
    if (!via_param.has_value()) {
      via_param = std::vector<std::string>{};
    }
    remote_room_hosts = std::move(via_param);
  }

  const bool suggested_only =
      pcp::http::parse_boolean_or(request, "suggested_only", false);

  pcp::Json result = room_summary_handler_->get_room_hierarchy(
      requester, room_id, suggested_only,
      /*omit_remote_room_hierarchy=*/false,
      /*admin_skip_room_visibility_check=*/false, max_depth, limit,
      pcp::http::parse_string(request, "from"), remote_room_hosts);
  return std::make_pair(pcp::api::HttpStatus::OK, std::move(result));
}

// ============================================================================
// RoomSummaryRestServlet (MSC3266 — room.py:1827-1871)
// ============================================================================

RoomSummaryRestServlet::RoomSummaryRestServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      room_summary_handler_(hs.get_room_summary_handler()) {
  // Устаревший нестабильный эндпоинт (подлежит удалению).
  PATTERN.push_back(pcp::http::CompiledRoutePattern(
      "^/_matrix/client/unstable/im.nheko.summary"
      "/rooms/(?P<room_identifier>[^/]*)/summary$"));
  // Рекомендуемый нестабильный эндпоинт.
  PATTERN.push_back(pcp::http::CompiledRoutePattern(
      "^/_matrix/client/unstable/im.nheko.summary"
      "/summary/(?P<room_identifier>[^/]*)$"));
  // Стабильный эндпоинт.
  PATTERN.push_back(pcp::http::CompiledRoutePattern(
      "^/_matrix/client/v1/room_summary/(?P<room_identifier>[^/]*)$"));

  auto handler = hs.get_room_member_handler();
  set_lookup_room_alias_fn(
      [handler](const pcp::types::RoomAlias& alias)
          -> std::pair<pcp::types::RoomID,
                       std::optional<std::vector<std::string>>> {
        auto [room_id, hosts] = handler->lookup_room_alias(alias);
        return {std::move(room_id), std::make_optional(std::move(hosts))};
      });
}

pcp::http::ServletResult RoomSummaryRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string room_identifier =
      capture_or_empty(request, "room_identifier");

  std::optional<std::string> requester_user_id;
  try {
    const pcp::types::Requester requester =
        authenticate_request(*auth_, request, /*allow_guest=*/true);
    requester_user_id = requester.user_id;
  } catch (const pcp::api::MissingClientTokenError&) {
    // Аутентификация необязательна.
    requester_user_id = std::nullopt;
  }

  std::optional<std::vector<std::string>> remote_room_hosts =
      pcp::http::parse_strings_from_args(request.query_params, "via",
                                         std::nullopt, /*required=*/false);

  auto [room_id, resolved_hosts] =
      resolve_room_id(room_identifier, remote_room_hosts);

  pcp::Json result = room_summary_handler_->get_room_summary(
      requester_user_id, room_id, resolved_hosts);
  return std::make_pair(pcp::api::HttpStatus::OK, std::move(result));
}

// ============================================================================
// Регистрация сервлетов (room.py:1874-1903)
// ============================================================================

namespace room {

void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server) {
  std::make_shared<RoomStateEventRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<RoomMemberListRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<JoinedRoomMemberListRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<RoomMessageListRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<JoinRoomAliasServlet>(hs)->register_servlet(http_server);
  std::make_shared<RoomMembershipRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<RoomSendEventRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<PublicRoomListRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<RoomStateRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<RoomRedactEventRestServlet>(hs)->register_servlet(
      http_server);
  // RoomTypingRestServlet (`/rooms/{roomId}/typing/{userId}`) реализован в
  // state_ephemeral.cpp — регистрируем его через модульную точку входа.
  typing::register_servlets(hs, http_server);
  std::make_shared<RoomEventContextServlet>(hs)->register_servlet(http_server);
  std::make_shared<RoomHierarchyRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<RoomSummaryRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<RoomEventServlet>(hs)->register_servlet(http_server);
  std::make_shared<JoinedRoomsRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<RoomAliasListServlet>(hs)->register_servlet(http_server);
  std::make_shared<SearchRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<RoomCreateRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<TimestampLookupRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<RoomDelayedEventRestServlet>(hs)->register_servlet(
      http_server);

  // Некоторые сервлеты регистрируются только в главном процессе.
  if (!hs.get_config().worker.worker_app.has_value()) {
    std::make_shared<RoomForgetRestServlet>(hs)->register_servlet(http_server);
  }
}

void register_deprecated_servlets(pcp::HomeServer& hs,
                                  pcp::http::JsonResource& http_server) {
  std::make_shared<RoomInitialSyncRestServlet>(hs)->register_servlet(
      http_server);
}

}  // namespace room

}  // namespace pcp::rest::client
