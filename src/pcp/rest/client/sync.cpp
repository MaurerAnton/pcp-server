// Реализация клиентских REST-сервлетов синхронизации и фильтров PCP Server:
// SyncRestServlet, SlidingSyncRestServlet, InitialSyncRestServlet,
// GetFilterRestServlet, CreateFilterRestServlet.
// Полный перевод synapse/rest/client/sync.py, initial_sync.py, filter.py и
// set_timeline_upper_limit из _base.py (Matrix Synapse v1.167.1) в C++23.

#include "pcp/rest/client/sync.hpp"

#include "pcp/api/auth.hpp"
#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/filtering.hpp"
#include "pcp/api/ratelimiting.hpp"
#include "pcp/api/urls.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/events/event.hpp"
#include "pcp/handlers/admin_misc.hpp"
#include "pcp/handlers/auth.hpp"
#include "pcp/handlers/initial_sync.hpp"
#include "pcp/handlers/presence.hpp"
#include "pcp/handlers/sliding_sync.hpp"
#include "pcp/handlers/sync.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/module_api/module_api.hpp"
#include "pcp/server.hpp"
#include "pcp/server_notices/server_notices.hpp"
#include "pcp/storage/databases/main/account_data.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/profile_filtering_tags.hpp"
#include "pcp/storage/databases/main/relations.hpp"
#include "pcp/storage/databases/main/state.hpp"
#include "pcp/streams/events.hpp"
#include "pcp/types/rest_types.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/clock.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <map>
#include <optional>
#include <stdexcept>
#include <unordered_set>
#include <utility>

namespace pcp::rest::client {

namespace {

// Локальный адаптер DataStore -> FilteringStoreInterface для inline JSON-фильтров /sync.
class SyncFilteringStoreAdapter final
    : public pcp::api::FilteringStoreInterface {
 public:
  explicit SyncFilteringStoreAdapter(
      std::shared_ptr<pcp::storage::main::DataStore> store) noexcept
      : store_(std::move(store)) {}

  pcp::Json get_user_filter(const std::string& user_id,
                            const std::string& filter_id) override {
    if (!store_ || !store_->filtering) {
      throw pcp::api::StoreError(
          pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
          "Filtering store is not initialized");
    }
    return store_->filtering->get_user_filter(user_id, filter_id);
  }

  std::int64_t add_user_filter(const std::string& user_id,
                               const pcp::Json& user_filter) override {
    if (!store_ || !store_->filtering) {
      throw pcp::api::StoreError(
          pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
          "Filtering store is not initialized");
    }
    return store_->filtering->add_user_filter(user_id, user_filter);
  }

  std::unordered_set<std::string> events_have_relations(
      const std::vector<std::string>& event_ids,
      const std::optional<std::vector<std::string>>& related_by_senders,
      const std::optional<std::vector<std::string>>& related_by_rel_types)
      override {
    if (!store_ || !store_->relations) {
      return {};
    }
    auto matched = store_->relations->events_have_relations(
        event_ids, related_by_senders, related_by_rel_types);
    return std::unordered_set<std::string>(matched.begin(), matched.end());
  }

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

[[nodiscard]] pcp::types::Requester to_types_requester(
    const pcp::api::AuthRequester& auth_req) {
  pcp::types::Requester req;
  req.user_id = auth_req.user_id;
  req.access_token_id = auth_req.access_token_id;
  req.is_guest = auth_req.is_guest;
  req.scope.insert(auth_req.scope.begin(), auth_req.scope.end());
  req.shadow_banned = auth_req.shadow_banned;
  req.device_id = auth_req.device_id;
  req.app_service_id = auth_req.app_service_id;
  req.authenticated_entity = auth_req.effective_authenticated_entity();
  return req;
}

[[nodiscard]] pcp::api::RatelimitRequester to_ratelimit_requester(
    const pcp::types::Requester& req) {
  pcp::api::RatelimitRequester rl_req;
  rl_req.user_id = req.user_id;
  rl_req.authenticated_entity = req.authenticated_entity;
  rl_req.app_service_id = req.app_service_id;
  return rl_req;
}

[[nodiscard]] pcp::types::Requester authenticate_request(
    pcp::api::BaseAuth& auth,
    pcp::http::SynapseRequest& request,
    bool allow_guest = false) {
  pcp::api::AuthHttpRequest auth_req = request.to_auth_http_request();
  pcp::api::AuthRequester ar = auth.get_user_by_req(auth_req, allow_guest);
  pcp::types::Requester req = to_types_requester(ar);
  if (std::holds_alternative<std::monostate>(request.requester)) {
    request.set_requester(req);
  }
  return req;
}

[[nodiscard]] pcp::types::Requester authenticate_request_experimental_feature(
    pcp::api::BaseAuth& auth,
    pcp::http::SynapseRequest& request,
    const pcp::api::ExperimentalFeatureDescriptor& feature,
    bool allow_guest = false) {
  pcp::api::AuthHttpRequest auth_req = request.to_auth_http_request();
  pcp::api::AuthRequester ar = auth.get_user_by_req_experimental_feature(
      auth_req, feature, allow_guest);
  pcp::types::Requester req = to_types_requester(ar);
  if (std::holds_alternative<std::monostate>(request.requester)) {
    request.set_requester(req);
  }
  return req;
}

[[nodiscard]] const pcp::types::InstanceMapResolver& resolve_instance_map(
    const pcp::storage::main::DataStore* store) noexcept {
  if (store != nullptr && store->instance_map_resolver() != nullptr) {
    return *store->instance_map_resolver();
  }
  static const pcp::types::InMemoryInstanceMapResolver kEmptyResolver;
  return kEmptyResolver;
}

[[nodiscard]] std::string get_path_capture(
    const pcp::http::SynapseRequest& request, std::string_view key) {
  const auto it = request.path_captures.find(std::string(key));
  if (it != request.path_captures.end()) {
    return it->second;
  }
  return {};
}

// Строгий разбор десятичного 64-битного целого в стиле Python int(s).
[[nodiscard]] std::optional<std::int64_t> parse_int64_python(
    std::string_view raw) noexcept {
  while (!raw.empty() &&
         std::isspace(static_cast<unsigned char>(raw.front())) != 0) {
    raw.remove_prefix(1);
  }
  while (!raw.empty() &&
         std::isspace(static_cast<unsigned char>(raw.back())) != 0) {
    raw.remove_suffix(1);
  }
  if (raw.empty()) {
    return std::nullopt;
  }

  bool leading_plus = false;
  if (raw.front() == '+') {
    leading_plus = true;
    raw.remove_prefix(1);
  }
  if (raw.empty()) {
    return std::nullopt;
  }
  if (leading_plus && (raw.front() == '+' || raw.front() == '-')) {
    return std::nullopt;
  }

  std::int64_t value = 0;
  const auto res =
      std::from_chars(raw.data(), raw.data() + raw.size(), value, 10);
  if (res.ec != std::errc{} || res.ptr != raw.data() + raw.size()) {
    return std::nullopt;
  }
  return value;
}

// Общая логика сериализации одной комнаты (JoinedSyncResult / ArchivedSyncResult).
pcp::Json encode_room_impl(
    const pcp::handlers::SyncConfig& sync_config,
    const std::string& room_id,
    const pcp::types::MutableStateMap<pcp::events::EventPtr>& raw_state_dict,
    const pcp::handlers::TimelineBatch& timeline,
    const std::vector<pcp::Json>& account_data,
    const pcp::handlers::JoinedSyncResult* joined_room,
    std::int64_t time_now,
    const pcp::events::SerializeEventConfig& serialize_options,
    const std::shared_ptr<pcp::events::EventClientSerializer>& event_serializer,
    const std::shared_ptr<pcp::storage::main::DataStore>& store,
    bool msc2654_enabled,
    bool msc3773_enabled) {
  auto log = pcp::logging::get_logger("synapse.rest.client.sync");

  const std::string user_id = sync_config.user.to_string();
  const bool is_announcement =
      (joined_room != nullptr) && joined_room->is_announcement;

  // Бывшие участники комнаты объявлений получают синтетический join: удаляем
  // реальное событие leave/ban из state и timeline перед сериализацией.
  std::vector<pcp::events::EventPtr> state_events;
  state_events.reserve(raw_state_dict.size());
  for (const auto& [key, event] : raw_state_dict) {
    if (!event) {
      continue;
    }
    if (is_announcement && key.first == pcp::api::EventTypes::Member &&
        key.second == user_id) {
      continue;
    }
    if (event->room_id() != room_id) {
      log->warningf("Event '%s' is under room '%s' instead of '%s'",
                    event->event_id().c_str(), room_id.c_str(),
                    event->room_id().c_str());
    }
    state_events.push_back(event);
  }

  std::vector<pcp::events::FilteredEvent> timeline_events;
  timeline_events.reserve(timeline.events.size());
  for (const auto& filtered_event : timeline.events) {
    if (!filtered_event.event) {
      continue;
    }
    if (is_announcement &&
        filtered_event.event->type() == pcp::api::EventTypes::Member &&
        filtered_event.event->state_key().has_value() &&
        *filtered_event.event->state_key() == user_id) {
      continue;
    }
    if (filtered_event.event->room_id() != room_id) {
      log->warningf("Event '%s' is under room '%s' instead of '%s'",
                    filtered_event.event->event_id().c_str(), room_id.c_str(),
                    filtered_event.event->room_id().c_str());
    }
    timeline_events.push_back(filtered_event);
  }

  std::vector<pcp::events::FilteredEvent> state_filtered;
  state_filtered.reserve(state_events.size());
  for (const auto& e : state_events) {
    state_filtered.push_back(pcp::events::FilteredEvent::state(e));
  }

  std::vector<pcp::Json> serialized_state = event_serializer->serialize_events(
      state_filtered, time_now, serialize_options);

  if (is_announcement && store && store->state) {
    const auto create_event = store->state->get_create_event_for_room(room_id);
    if (create_event) {
      serialized_state.push_back(event_serializer->serialize_synthetic_event(
          pcp::handlers::make_synthetic_join_event(
              room_id, user_id, create_event->origin_server_ts()),
          serialize_options));
    }
  }

  std::vector<pcp::Json> serialized_timeline = event_serializer->serialize_events(
      timeline_events, time_now, serialize_options,
      timeline.bundled_aggregations.has_value()
          ? &(*timeline.bundled_aggregations)
          : nullptr);

  // Выбираем ключ `state` или `state_after` (либо нестабильное имя MSC4222).
  std::string state_key_name;
  if (sync_config.use_state_after) {
    if (sync_config.use_unstable_state_after_name) {
      state_key_name = "org.matrix.msc4222.state_after";
    } else {
      state_key_name = "state_after";
    }
  } else {
    state_key_name = "state";
  }

  pcp::Json result = {
      {"timeline",
       {
           {"events", std::move(serialized_timeline)},
           {"prev_batch",
            timeline.prev_batch.to_string(resolve_instance_map(store.get()))},
           {"limited", timeline.limited},
       }},
      {state_key_name, {{"events", std::move(serialized_state)}}},
      {"account_data", {{"events", account_data}}},
  };

  if (joined_room != nullptr) {
    result["ephemeral"] = pcp::Json{{"events", joined_room->ephemeral}};
    result["unread_notifications"] = joined_room->unread_notifications;

    if (!joined_room->sticky.empty()) {
      // Sticky-события уже дедуплицированы относительно timeline; отбрасываем
      // события, успевшие истечь с момента выборки или кэширования SyncResult.
      const pcp::events::SerializeEventFilter sticky_filter{
          .sticky_only = true};
      result["msc4354_sticky"] = pcp::Json{
          {"events", event_serializer->serialize_events(
                         joined_room->sticky, time_now, serialize_options,
                         nullptr, &sticky_filter)},
      };
    }

    if (!joined_room->unread_thread_notifications.empty()) {
      result["unread_thread_notifications"] =
          joined_room->unread_thread_notifications;
      if (msc3773_enabled) {
        result["org.matrix.msc3773.unread_thread_notifications"] =
            joined_room->unread_thread_notifications;
      }
    }

    result["summary"] = joined_room->summary.has_value() ? *joined_room->summary
                                                         : pcp::Json(nullptr);

    if (msc2654_enabled) {
      result["org.matrix.msc2654.unread_count"] = joined_room->unread_count;
    }
  }

  return result;
}

}  // namespace

// ============================================================================
// set_timeline_upper_limit (synapse/rest/client/_base.py)
// ============================================================================

void set_timeline_upper_limit(pcp::Json& filter_json,
                              std::int64_t filter_timeline_limit) {
  if (filter_timeline_limit < 0) {
    return;  // Ограничение отключено.
  }
  if (!filter_json.is_object()) {
    return;
  }
  const auto room_it = filter_json.find("room");
  if (room_it == filter_json.end() || !room_it->is_object()) {
    return;
  }
  const auto timeline_it = room_it->find("timeline");
  if (timeline_it == room_it->end() || !timeline_it->is_object()) {
    return;
  }
  const auto limit_it = timeline_it->find("limit");
  if (limit_it != timeline_it->end() && limit_it->is_number_integer() &&
      !limit_it->is_boolean()) {
    const auto current_limit = limit_it->get<std::int64_t>();
    (*timeline_it)["limit"] = std::min(current_limit, filter_timeline_limit);
  }
}

// ============================================================================
// SyncRestServlet
// ============================================================================

const std::vector<std::string>& SyncRestServlet::allowed_presence() {
  static const std::vector<std::string> kAllowed = {
      "online",
      "offline",
      "unavailable",
  };
  return kAllowed;
}

SyncRestServlet::SyncRestServlet(pcp::HomeServer& hs)
    : hs_(hs),
      server_name_(hs.get_hostname()),
      auth_(hs.get_auth()),
      store_(hs.get_datastore()),
      sync_handler_(hs.get_sync_handler()),
      clock_(hs.get_clock()),
      filtering_(hs.get_filtering()),
      presence_handler_(hs.get_presence_handler()),
      server_notices_sender_(hs.get_server_notices_sender()),
      event_serializer_(hs.get_event_client_serializer()),
      msc2654_enabled_(hs.get_config().experimental.msc2654_enabled),
      msc3773_enabled_(hs.get_config().experimental.msc3773_enabled),
      msc3874_enabled_(hs.get_config().experimental.msc3874_enabled),
      include_profile_updates_in_sync_(
          hs.get_config().server.include_profile_updates_in_sync),
      filter_timeline_limit_(hs.get_config().server.filter_timeline_limit),
      filtering_store_adapter_(
          std::make_unique<SyncFilteringStoreAdapter>(store_)),
      json_filter_cache_(
          std::make_unique<pcp::util::caches::LruCache<std::string, bool>>(
              1000, clock_, server_name_, std::string("sync_valid_filter"))),
      ratelimit_store_adapter_(
          std::make_shared<pcp::handlers::AuthRatelimitStoreAdapter>(store_)),
      module_api_callbacks_(hs.get_module_api_callbacks()),
      presence_per_user_limiter_(std::make_unique<pcp::api::Ratelimiter>(
          ratelimit_store_adapter_.get(),
          clock_,
          hs.get_config().ratelimiting.rc_presence_per_user,
          module_api_callbacks_ ? &module_api_callbacks_->ratelimit
                                : nullptr)) {}

SyncRestServlet::~SyncRestServlet() = default;

std::vector<pcp::http::CompiledRoutePattern> SyncRestServlet::patterns() const {
  return {
      pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string("/sync$")),
  };
}

pcp::http::ServletResult SyncRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  auto log = pcp::logging::get_logger("synapse.rest.client.sync");

  if (request.has_arg("from")) {
    // /events использовал 'from', а /sync использует 'since'.
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "'from' is not a valid query parameter. Did you mean 'since'?");
  }

  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);
  const pcp::types::UserID user = requester.user();
  const std::optional<std::string>& device_id = requester.device_id;

  const std::int64_t timeout = pcp::http::parse_integer_or(request, "timeout", 0);
  const std::optional<std::string> since =
      pcp::http::parse_string(request, "since");
  const std::string set_presence = pcp::http::parse_string_or(
      request, "set_presence", "online", allowed_presence());
  const std::optional<std::string> filter_id =
      pcp::http::parse_string(request, "filter");
  const bool full_state =
      pcp::http::parse_boolean_or(request, "full_state", false);

  bool use_state_after =
      pcp::http::parse_boolean_or(request, "use_state_after", false);
  bool use_unstable_state_after_name = false;
  if (!use_state_after) {
    use_unstable_state_after_name = pcp::http::parse_boolean_or(
        request, "org.matrix.msc4222.use_state_after", false);
    use_state_after = use_unstable_state_after_name;
  }

  if (log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
    log->debugf(
        "/sync: user=%s, timeout=%lld, since=%s, set_presence=%s, filter_id=%s, "
        "device_id=%s",
        user.to_string().c_str(), static_cast<long long>(timeout),
        since.has_value() ? since->c_str() : "None", set_presence.c_str(),
        filter_id.has_value() ? filter_id->c_str() : "None",
        device_id.has_value() ? device_id->c_str() : "None");
  }

  // Позиция потока последнего события m.ignored_user_list для инвалидации
  // кэша ответа начальной синхронизации при изменении списка игнорируемых.
  std::optional<std::int64_t> last_ignore_accdata_streampos;
  if (!since.has_value() || since->empty()) {
    if (store_ && store_->account_data) {
      last_ignore_accdata_streampos =
          store_->account_data
              ->get_latest_stream_id_for_global_account_data_by_type_for_user(
                  user.to_string(),
                  std::string(pcp::api::AccountDataTypes::IGNORED_USER_LIST));
    }
  }

  pcp::handlers::SyncRequestKey request_key;
  request_key.user_id = user.to_string();
  request_key.timeout = timeout;
  request_key.since = since;
  request_key.filter_id = filter_id.value_or("");
  request_key.full_state = full_state;
  request_key.device_id = device_id;
  request_key.use_state_after = use_state_after;
  request_key.use_unstable_state_after_name = use_unstable_state_after_name;
  if (last_ignore_accdata_streampos.has_value()) {
    request_key.extra_parts.push_back(
        "ignore_accdata:" + std::to_string(*last_ignore_accdata_streampos));
  }
  if (filter_id.has_value()) {
    request_key.extra_parts.push_back("has_filter:1");
  }

  pcp::api::FilterCollection filter_collection;
  if (!filter_id.has_value()) {
    filter_collection = filtering_->default_filter_collection();
  } else if (!filter_id->empty() && (*filter_id)[0] == '{') {
    pcp::Json filter_object;
    try {
      filter_object = pcp::util::decode_json(*filter_id);
    } catch (const std::exception&) {
      throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                   "Invalid filter JSON",
                                   pcp::api::Codes::NOT_JSON);
    }

    // Кэшируем проверку валидности inline JSON-фильтра.
    const auto cached_valid = json_filter_cache_->get(*filter_id);
    if (!cached_valid.has_value() || !*cached_valid) {
      filtering_->check_valid_filter(filter_object);
      json_filter_cache_->set(*filter_id, true);
    }

    set_timeline_upper_limit(filter_object, filter_timeline_limit_);
    filter_collection = pcp::api::FilterCollection(
        std::move(filter_object),
        filtering_store_adapter_.get(),
        pcp::api::FilteringOptions{
            .msc3773_enabled = msc3773_enabled_,
            .msc3874_enabled = msc3874_enabled_,
            .include_profile_updates_in_sync = include_profile_updates_in_sync_,
        });
  } else {
    try {
      filter_collection =
          filtering_->get_user_filter(user.to_string(), *filter_id);
    } catch (const pcp::api::StoreError& err) {
      if (err.code != pcp::api::HttpStatus::NOT_FOUND) {
        throw;
      }
      throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                   "No such filter",
                                   pcp::api::Codes::INVALID_PARAM);
    }
  }

  pcp::handlers::SyncConfig sync_config{
      .user = user,
      .filter_collection = std::move(filter_collection),
      .is_guest = requester.is_guest,
      .device_id = device_id,
      .use_state_after = use_state_after,
      .use_unstable_state_after_name = use_unstable_state_after_name,
  };

  std::optional<pcp::types::StreamToken> since_token;
  if (since.has_value()) {
    since_token = pcp::types::StreamToken::from_string(
        resolve_instance_map(store_.get()), *since);
  }

  // Отправляем накопившиеся системные уведомления сервера пользователю.
  if (server_notices_sender_) {
    server_notices_sender_->on_user_syncing(user.to_string());
  }

  // При превышении лимита presence игнорируем обновление присутствия без паузы запроса.
  const auto [allowed, time_allowed] =
      presence_per_user_limiter_->can_do_action(
          to_ratelimit_requester(requester));
  (void)time_allowed;

  bool affect_presence = false;
  if (!allowed) {
    affect_presence = false;
    log->debug("User set_presence ratelimit exceeded; ignoring it.");
  } else {
    affect_presence = (set_presence != pcp::api::PresenceState::OFFLINE);
  }

  if (affect_presence && hs_.get_config().server.track_presence &&
      presence_handler_) {
    presence_handler_->set_state(
        user, requester.device_id, pcp::Json{{"presence", set_presence}},
        /*force_notify=*/false, /*is_sync=*/true);
  }

  pcp::handlers::SyncResult sync_result;
  {
    auto sync_guard =
        presence_handler_
            ? presence_handler_->user_syncing(user.to_string(),
                                              requester.device_id,
                                              affect_presence)
            : pcp::handlers::BasePresenceHandler::SyncGuard{};
    sync_result = sync_handler_->wait_for_sync_for_user(
        requester, sync_config, request_key, since_token, timeout, full_state);
  }

  // Если клиент успел разорвать соединение, не тратим CPU на сериализацию ответа.
  if (request.disconnected) {
    log->info("Client has disconnected; not serializing response.");
    return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
  }

  const std::int64_t time_now = clock_.time_msec();
  pcp::Json response_content = encode_response(
      time_now, sync_config, sync_result, requester,
      sync_config.filter_collection);

  log->debug("Event formatting complete");
  return std::make_pair(pcp::api::HttpStatus::OK, std::move(response_content));
}

pcp::Json SyncRestServlet::encode_response(
    std::int64_t time_now,
    const pcp::handlers::SyncConfig& sync_config,
    const pcp::handlers::SyncResult& sync_result,
    const pcp::types::Requester& requester,
    const pcp::api::FilterCollection& filter) const {
  auto span = pcp::logging::start_active_span("sync.encode_response");
  auto log = pcp::logging::get_logger("synapse.rest.client.sync");
  log->debug("Formatting events in sync response");

  pcp::events::EventFormat event_formatter =
      pcp::events::EventFormat::ClientV2WithoutRoomId;
  if (filter.event_format() == "client") {
    event_formatter = pcp::events::EventFormat::ClientV2WithoutRoomId;
  } else if (filter.event_format() == "federation") {
    event_formatter = pcp::events::EventFormat::Raw;
  } else {
    throw std::runtime_error("Unknown event format " + filter.event_format());
  }

  std::optional<std::vector<std::string>> event_field_allowlist;
  if (!filter.event_fields().empty()) {
    event_field_allowlist = filter.event_fields();
  }

  const pcp::events::SerializeEventConfig serialize_options =
      event_serializer_->create_config(
          /*as_client_event=*/true, event_formatter, requester,
          event_field_allowlist, /*include_stripped_room_state=*/false);

  const pcp::events::SerializeEventConfig stripped_serialize_options =
      event_serializer_->create_config(
          /*as_client_event=*/true, event_formatter, requester, std::nullopt,
          /*include_stripped_room_state=*/true);

  pcp::Json joined =
      encode_joined(sync_config, sync_result.joined, time_now, serialize_options);
  pcp::Json invited =
      encode_invited(sync_result.invited, time_now, stripped_serialize_options);
  pcp::Json knocked =
      encode_knocked(sync_result.knocked, time_now, stripped_serialize_options);
  pcp::Json archived = encode_archived(sync_config, sync_result.archived,
                                       time_now, serialize_options);

  log->debug("building sync response dict");

  pcp::Json response = pcp::Json::object();
  response["next_batch"] =
      sync_result.next_batch.to_string(resolve_instance_map(store_.get()));

  if (!sync_result.account_data.empty()) {
    response["account_data"] = pcp::Json{{"events", sync_result.account_data}};
  }
  if (!sync_result.presence.empty()) {
    response["presence"] =
        SyncRestServlet::encode_presence(sync_result.presence, time_now);
  }
  if (!sync_result.to_device.empty()) {
    response["to_device"] = pcp::Json{{"events", sync_result.to_device}};
  }

  if (include_profile_updates_in_sync_ && !sync_result.profile_updates.empty()) {
    pcp::Json users_obj = pcp::Json::object();
    for (const auto& [user_id, updates] : sync_result.profile_updates) {
      users_obj[user_id] = pcp::Json{
          {"profile_updates",
           updates.has_value() ? *updates : pcp::Json(nullptr)},
      };
    }
    response["org.matrix.msc4429.users"] = std::move(users_obj);
  }

  if (!sync_result.device_lists.changed.empty() ||
      !sync_result.device_lists.left.empty()) {
    pcp::Json device_lists = pcp::Json::object();
    if (!sync_result.device_lists.changed.empty()) {
      device_lists["changed"] = std::vector<std::string>(
          sync_result.device_lists.changed.begin(),
          sync_result.device_lists.changed.end());
    }
    if (!sync_result.device_lists.left.empty()) {
      device_lists["left"] = std::vector<std::string>(
          sync_result.device_lists.left.begin(),
          sync_result.device_lists.left.end());
    }
    response["device_lists"] = std::move(device_lists);
  }

  // Поля device_one_time_keys_count и device_unused_fallback_key_types
  // включаются в ответ /sync всегда (см. matrix-org/synapse#10456 и MSC2732).
  response["device_one_time_keys_count"] =
      sync_result.device_one_time_keys_count;
  response["device_unused_fallback_key_types"] =
      sync_result.device_unused_fallback_key_types;

  pcp::Json rooms = pcp::Json::object();
  if (!joined.empty()) {
    rooms[std::string(pcp::api::Membership::JOIN)] = std::move(joined);
  }
  if (!invited.empty()) {
    rooms[std::string(pcp::api::Membership::INVITE)] = std::move(invited);
  }
  if (!knocked.empty()) {
    rooms[std::string(pcp::api::Membership::KNOCK)] = std::move(knocked);
  }
  if (!archived.empty()) {
    rooms[std::string(pcp::api::Membership::LEAVE)] = std::move(archived);
  }
  if (!rooms.empty()) {
    response["rooms"] = std::move(rooms);
  }

  return response;
}

pcp::Json SyncRestServlet::encode_presence(
    const std::vector<pcp::api::UserPresenceState>& events,
    std::int64_t time_now) {
  pcp::Json arr = pcp::Json::array();
  for (const auto& event : events) {
    arr.push_back(pcp::Json{
        {"type", std::string(pcp::api::EduTypes::PRESENCE)},
        {"sender", event.user_id},
        {"content", pcp::api::format_user_presence_state(
                        event, time_now, /*include_user_id=*/false)},
    });
  }
  return pcp::Json{{"events", std::move(arr)}};
}

pcp::Json SyncRestServlet::encode_joined(
    const pcp::handlers::SyncConfig& sync_config,
    const std::vector<pcp::handlers::JoinedSyncResult>& rooms,
    std::int64_t time_now,
    const pcp::events::SerializeEventConfig& serialize_options) const {
  auto span = pcp::logging::start_active_span("sync.encode_joined");
  pcp::Json joined = pcp::Json::object();
  for (const auto& room : rooms) {
    joined[room.room_id] =
        encode_room(sync_config, room, time_now, serialize_options);
  }
  return joined;
}

pcp::Json SyncRestServlet::encode_invited(
    const std::vector<pcp::handlers::InvitedSyncResult>& rooms,
    std::int64_t time_now,
    const pcp::events::SerializeEventConfig& serialize_options) const {
  auto span = pcp::logging::start_active_span("sync.encode_invited");
  pcp::Json invited = pcp::Json::object();
  for (const auto& room : rooms) {
    if (!room.invite) {
      continue;
    }
    pcp::Json invite = event_serializer_->serialize_event(
        pcp::events::FilteredEvent::state(room.invite), time_now,
        serialize_options);

    pcp::Json invited_state = pcp::Json::array();
    if (invite.is_object()) {
      const auto unsigned_it = invite.find("unsigned");
      if (unsigned_it != invite.end() && unsigned_it->is_object()) {
        const auto irs_it = unsigned_it->find("invite_room_state");
        if (irs_it != unsigned_it->end() && irs_it->is_array()) {
          invited_state = *irs_it;
        }
      }
    }

    // MSC4319: добавляем само событие приглашения в конец invite_state.
    invited_state.push_back(pcp::events::strip_event(*room.invite));
    invited[room.room_id] = pcp::Json{
        {"invite_state", {{"events", std::move(invited_state)}}},
    };
  }
  return invited;
}

pcp::Json SyncRestServlet::encode_knocked(
    const std::vector<pcp::handlers::KnockedSyncResult>& rooms,
    std::int64_t time_now,
    const pcp::events::SerializeEventConfig& serialize_options) const {
  auto span = pcp::logging::start_active_span("sync.encode_knocked");
  pcp::Json knocked = pcp::Json::object();
  for (const auto& room : rooms) {
    if (!room.knock) {
      continue;
    }
    pcp::Json knock = event_serializer_->serialize_event(
        pcp::events::FilteredEvent::state(room.knock), time_now,
        serialize_options);

    pcp::Json knocked_state = pcp::Json::array();
    if (knock.is_object()) {
      const auto unsigned_it = knock.find("unsigned");
      if (unsigned_it != knock.end() && unsigned_it->is_object()) {
        const auto krs_it = unsigned_it->find("knock_room_state");
        if (krs_it != unsigned_it->end() && krs_it->is_array()) {
          knocked_state = *krs_it;
        }
      }
    }

    // MSC4319: добавляем само событие knock в конец knock_state.
    knocked_state.push_back(pcp::events::strip_event(*room.knock));
    knocked[room.room_id] = pcp::Json{
        {"knock_state", {{"events", std::move(knocked_state)}}},
    };
  }
  return knocked;
}

pcp::Json SyncRestServlet::encode_archived(
    const pcp::handlers::SyncConfig& sync_config,
    const std::vector<pcp::handlers::ArchivedSyncResult>& rooms,
    std::int64_t time_now,
    const pcp::events::SerializeEventConfig& serialize_options) const {
  auto span = pcp::logging::start_active_span("sync.encode_archived");
  pcp::Json archived = pcp::Json::object();
  for (const auto& room : rooms) {
    archived[room.room_id] =
        encode_room(sync_config, room, time_now, serialize_options);
  }
  return archived;
}

pcp::Json SyncRestServlet::encode_room(
    const pcp::handlers::SyncConfig& sync_config,
    const pcp::handlers::JoinedSyncResult& room,
    std::int64_t time_now,
    const pcp::events::SerializeEventConfig& serialize_options) const {
  return encode_room_impl(sync_config, room.room_id, room.state, room.timeline,
                          room.account_data, &room, time_now, serialize_options,
                          event_serializer_, store_, msc2654_enabled_,
                          msc3773_enabled_);
}

pcp::Json SyncRestServlet::encode_room(
    const pcp::handlers::SyncConfig& sync_config,
    const pcp::handlers::ArchivedSyncResult& room,
    std::int64_t time_now,
    const pcp::events::SerializeEventConfig& serialize_options) const {
  return encode_room_impl(sync_config, room.room_id, room.state, room.timeline,
                          room.account_data, nullptr, time_now,
                          serialize_options, event_serializer_, store_,
                          msc2654_enabled_, msc3773_enabled_);
}

// ============================================================================
// SlidingSyncRestServlet (MSC3575 / MSC4186)
// ============================================================================

SlidingSyncRestServlet::SlidingSyncRestServlet(pcp::HomeServer& hs)
    : hs_(hs),
      auth_(hs.get_auth()),
      store_(hs.get_datastore()),
      sliding_sync_handler_(hs.get_sliding_sync_handler()) {}

SlidingSyncRestServlet::~SlidingSyncRestServlet() = default;

std::vector<pcp::http::CompiledRoutePattern> SlidingSyncRestServlet::patterns()
    const {
  return {
      pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
          "/org.matrix.simplified_msc3575/sync$", {}, /*unstable=*/true,
          /*v1=*/false)),
      pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
          "/org.matrix.msc3575/sync$", {}, /*unstable=*/true, /*v1=*/false)),
  };
}

pcp::http::ServletResult SlidingSyncRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  auto log = pcp::logging::get_logger("synapse.rest.client.sync");

  const pcp::api::ExperimentalFeatureDescriptor msc3575_feature{
      .internal_name = "msc3575",
      .globally_enabled = hs_.get_config().experimental.msc3575_enabled,
  };
  const pcp::types::Requester requester =
      authenticate_request_experimental_feature(*auth_, request,
                                                msc3575_feature,
                                                /*allow_guest=*/true);
  const pcp::types::UserID user = requester.user();

  const std::int64_t timeout = pcp::http::parse_integer_or(request, "timeout", 0);
  const std::optional<std::string> from_token_string =
      pcp::http::parse_string(request, "pos");

  std::optional<pcp::types::SlidingSyncStreamToken> from_token;
  if (from_token_string.has_value()) {
    from_token = pcp::types::SlidingSyncStreamToken::from_string(
        resolve_instance_map(store_.get()), *from_token_string);
  }

  pcp::types::SlidingSyncBody body =
      pcp::http::parse_and_validate_json_object_from_request<
          pcp::types::SlidingSyncBody>(request);

  // Теги и логи OpenTracing для различения initial и incremental запросов.
  pcp::logging::set_tag("sliding_sync.sync_type",
                        !from_token.has_value() ? "initial" : "incremental");
  pcp::logging::set_tag("sliding_sync.conn_id", body.conn_id.value_or(""));

  pcp::Json lists_log = pcp::Json::object();
  if (body.lists.has_value()) {
    for (const auto& [list_name, list_config] : *body.lists) {
      pcp::Json ranges_json = nullptr;
      if (list_config.ranges.has_value()) {
        ranges_json = pcp::Json::array();
        for (const auto& [r_start, r_end] : *list_config.ranges) {
          ranges_json.push_back(pcp::Json::array({r_start, r_end}));
        }
      }
      lists_log[list_name] = pcp::Json{
          {"ranges", std::move(ranges_json)},
          {"timeline_limit", list_config.timeline_limit},
      };
    }
  }

  pcp::Json subs_list = pcp::Json::array();
  if (body.room_subscriptions.has_value()) {
    for (const auto& [room_id, _] : *body.room_subscriptions) {
      subs_list.push_back(room_id);
    }
  }

  pcp::logging::log_kv(pcp::Json{
      {"sliding_sync.lists", std::move(lists_log)},
      {"sliding_sync.room_subscriptions", subs_list},
      {"sliding_sync.num_room_subscriptions", subs_list.size()},
  });

  const pcp::types::SlidingSyncConfig sync_config =
      pcp::types::SlidingSyncConfig::from_body(user, requester, std::move(body));

  auto [sliding_sync_results, did_wait] =
      sliding_sync_handler_->wait_for_sync_for_user(requester, sync_config,
                                                    from_token, timeout);

  pcp::logging::set_tag("sliding_sync.did_wait", did_wait ? "True" : "False");

  if (request.disconnected) {
    log->info("Client has disconnected; not serializing response.");
    return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
  }

  pcp::Json response_content = encode_response(requester, sliding_sync_results);
  return std::make_pair(pcp::api::HttpStatus::OK, std::move(response_content));
}

pcp::Json SlidingSyncRestServlet::encode_response(
    const pcp::types::Requester& requester,
    const pcp::types::SlidingSyncResult& sliding_sync_result) const {
  auto span = pcp::logging::start_active_span("sliding_sync.encode_response");
  pcp::Json response = pcp::Json::object();

  response["pos"] =
      sliding_sync_result.next_pos.to_string(resolve_instance_map(store_.get()));

  pcp::Json serialized_lists = encode_lists(sliding_sync_result.lists);
  if (!serialized_lists.empty()) {
    response["lists"] = std::move(serialized_lists);
  }
  response["rooms"] = encode_rooms(requester, sliding_sync_result.rooms);
  response["extensions"] = encode_extensions(
      requester, sliding_sync_result.extensions, sliding_sync_result.rooms);

  return response;
}

pcp::Json SlidingSyncRestServlet::encode_lists(
    const std::map<std::string,
                   pcp::types::SlidingSyncResult::SlidingWindowList>& lists)
    const {
  auto span = pcp::logging::start_active_span("sliding_sync.encode_lists");
  pcp::Json serialized_lists = pcp::Json::object();
  for (const auto& [list_key, list_result] : lists) {
    serialized_lists[list_key] = list_result.to_json();
  }
  return serialized_lists;
}

pcp::Json SlidingSyncRestServlet::encode_rooms(
    const pcp::types::Requester& /*requester*/,
    const std::map<std::string, pcp::types::SlidingSyncResult::RoomResult>&
        rooms) const {
  auto span = pcp::logging::start_active_span("sliding_sync.encode_rooms");
  const auto& resolver = resolve_instance_map(store_.get());
  pcp::Json serialized_rooms = pcp::Json::object();

  // SlidingSyncHandler уже сериализовал required_state и timeline_events
  // в формат ClientV2WithoutRoomId с учётом bundled_aggregations; пропускаем
  // комнаты без обновлений аналогично `if not room_result: continue`.
  for (const auto& [room_id, room_result] : rooms) {
    if (!static_cast<bool>(room_result)) {
      continue;
    }
    serialized_rooms[room_id] = room_result.to_json(resolver);
  }
  return serialized_rooms;
}

pcp::Json SlidingSyncRestServlet::encode_extensions(
    const pcp::types::Requester& requester,
    const pcp::types::SlidingSyncResult::Extensions& extensions,
    const std::map<std::string, pcp::types::SlidingSyncResult::RoomResult>&
        ref_rooms_results) const {
  auto span = pcp::logging::start_active_span("sliding_sync.encode_extensions");
  pcp::Json serialized_extensions = pcp::Json::object();

  if (extensions.to_device.has_value()) {
    serialized_extensions["to_device"] = extensions.to_device->to_json();
  }

  if (extensions.e2ee.has_value()) {
    serialized_extensions["e2ee"] = extensions.e2ee->to_json();
  }

  if (extensions.account_data.has_value()) {
    serialized_extensions["account_data"] = extensions.account_data->to_json();
  }

  if (extensions.receipts.has_value()) {
    serialized_extensions["receipts"] = extensions.receipts->to_json();
  }

  if (extensions.typing.has_value()) {
    serialized_extensions["typing"] = extensions.typing->to_json();
  }

  // Исключаем как отсутствующее, так и пустое расширение thread_subscriptions.
  if (extensions.thread_subscriptions.has_value() &&
      static_cast<bool>(*extensions.thread_subscriptions)) {
    serialized_extensions[std::string(
        pcp::types::SlidingSyncBody::Extensions::THREAD_SUBSCRIPTIONS_KEY)] =
        serialise_thread_subscriptions(*extensions.thread_subscriptions);
  }

  if (extensions.sticky_events.has_value() &&
      static_cast<bool>(*extensions.sticky_events)) {
    serialized_extensions[std::string(
        pcp::types::SlidingSyncBody::Extensions::STICKY_EVENTS_KEY)] =
        serialise_sticky_events(requester, *extensions.sticky_events,
                                ref_rooms_results);
  }

  if (extensions.profiles.has_value() &&
      static_cast<bool>(*extensions.profiles)) {
    serialized_extensions[std::string(
        pcp::types::SlidingSyncBody::Extensions::PROFILES_KEY)] =
        serialise_profiles(*extensions.profiles);
  }

  return serialized_extensions;
}

pcp::Json SlidingSyncRestServlet::serialise_thread_subscriptions(
    const pcp::types::SlidingSyncResult::Extensions::
        ThreadSubscriptionsExtension& thread_subscriptions) {
  return thread_subscriptions.to_json();
}

pcp::Json SlidingSyncRestServlet::serialise_profiles(
    const pcp::types::SlidingSyncResult::Extensions::ProfilesExtension&
        profiles) {
  return profiles.to_json();
}

pcp::Json SlidingSyncRestServlet::serialise_sticky_events(
    const pcp::types::Requester& /*requester*/,
    const pcp::types::SlidingSyncResult::Extensions::StickyEventsExtension&
        sticky_events,
    const std::map<std::string, pcp::types::SlidingSyncResult::RoomResult>&
        ref_rooms_results) const {
  // Удаляет sticky-события, уже попавшие в секцию timeline соответствующих
  // комнат (см. MSC4354 / SlidingSyncResult::Extensions::StickyEventsExtension).
  return sticky_events.to_json(ref_rooms_results);
}

// ============================================================================
// InitialSyncRestServlet (synapse/rest/client/initial_sync.py)
// ============================================================================

InitialSyncRestServlet::InitialSyncRestServlet(pcp::HomeServer& hs)
    : initial_sync_handler_(hs.get_initial_sync_handler()),
      auth_(hs.get_auth()),
      store_(hs.get_datastore()) {}

InitialSyncRestServlet::~InitialSyncRestServlet() = default;

std::vector<pcp::http::CompiledRoutePattern> InitialSyncRestServlet::patterns()
    const {
  return {
      pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
          "/initialSync$", {"r0", "v3"}, /*unstable=*/true, /*v1=*/true)),
  };
}

pcp::http::ServletResult InitialSyncRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const bool as_client_event = !request.has_arg("raw");

  const pcp::streams::PaginationConfig pagination_config =
      store_ ? pcp::streams::PaginationConfig::from_request(*store_, request,
                                                            /*default_limit=*/10)
             : pcp::streams::PaginationConfig::from_request(request,
                                                            /*default_limit=*/10);

  const bool include_archived =
      pcp::http::parse_boolean_or(request, "archived", false);

  pcp::Json content = initial_sync_handler_->snapshot_all_rooms(
      requester.user_id, pagination_config, as_client_event, include_archived);

  return std::make_pair(pcp::api::HttpStatus::OK, std::move(content));
}

// ============================================================================
// GetFilterRestServlet и CreateFilterRestServlet (synapse/rest/client/filter.py)
// ============================================================================

GetFilterRestServlet::GetFilterRestServlet(pcp::HomeServer& hs)
    : hs_(hs), auth_(hs.get_auth()), filtering_(hs.get_filtering()) {}

GetFilterRestServlet::~GetFilterRestServlet() = default;

std::vector<pcp::http::CompiledRoutePattern> GetFilterRestServlet::patterns()
    const {
  return {
      pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
          "/user/(?P<user_id>[^/]*)/filter/(?P<filter_id>[^/]*)$")),
  };
}

pcp::http::ServletResult GetFilterRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string user_id = get_path_capture(request, "user_id");
  const std::string filter_id = get_path_capture(request, "filter_id");

  const pcp::types::UserID target_user = pcp::types::UserID::from_string(user_id);
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);

  if (target_user != requester.user()) {
    throw pcp::api::AuthError(pcp::api::HttpStatus::FORBIDDEN,
                              "Cannot get filters for other users");
  }

  if (!hs_.is_mine(target_user)) {
    throw pcp::api::AuthError(pcp::api::HttpStatus::FORBIDDEN,
                              "Can only get filters for local users");
  }

  const auto filter_id_int = parse_int64_python(filter_id);
  if (!filter_id_int.has_value()) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "Invalid filter_id");
  }

  try {
    const pcp::api::FilterCollection filter_collection =
        filtering_->get_user_filter(target_user.to_string(), *filter_id_int);
    return std::make_pair(pcp::api::HttpStatus::OK,
                          filter_collection.get_filter_json());
  } catch (const pcp::api::StoreError& err) {
    if (err.code != pcp::api::HttpStatus::NOT_FOUND) {
      throw;
    }
    throw pcp::api::NotFoundError("No such filter");
  }
}

CreateFilterRestServlet::CreateFilterRestServlet(pcp::HomeServer& hs)
    : hs_(hs), auth_(hs.get_auth()), filtering_(hs.get_filtering()) {}

CreateFilterRestServlet::~CreateFilterRestServlet() = default;

std::vector<pcp::http::CompiledRoutePattern> CreateFilterRestServlet::patterns()
    const {
  return {
      pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
          "/user/(?P<user_id>[^/]*)/filter$")),
  };
}

pcp::http::ServletResult CreateFilterRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const std::string user_id = get_path_capture(request, "user_id");

  const pcp::types::UserID target_user = pcp::types::UserID::from_string(user_id);
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);

  if (target_user != requester.user()) {
    throw pcp::api::AuthError(pcp::api::HttpStatus::FORBIDDEN,
                              "Cannot create filters for other users");
  }

  if (!hs_.is_mine(target_user)) {
    throw pcp::api::AuthError(pcp::api::HttpStatus::FORBIDDEN,
                              "Can only create filters for local users");
  }

  pcp::Json content = pcp::http::parse_json_object_from_request(request);
  set_timeline_upper_limit(content,
                           hs_.get_config().server.filter_timeline_limit);

  const std::int64_t filter_id =
      filtering_->add_user_filter(target_user.to_string(), content);

  return std::make_pair(pcp::api::HttpStatus::OK,
                        pcp::Json{{"filter_id", std::to_string(filter_id)}});
}

// ============================================================================
// Функции регистрации сервлетов
// ============================================================================

namespace sync {

void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server) {
  std::make_shared<SyncRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<SlidingSyncRestServlet>(hs)->register_servlet(http_server);
}

}  // namespace sync

namespace initial_sync {

void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server) {
  std::make_shared<InitialSyncRestServlet>(hs)->register_servlet(http_server);
}

}  // namespace initial_sync

namespace filter {

void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server) {
  std::make_shared<GetFilterRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<CreateFilterRestServlet>(hs)->register_servlet(http_server);
}

}  // namespace filter

void register_initial_sync_servlets(pcp::HomeServer& hs,
                                    pcp::http::JsonResource& http_server) {
  initial_sync::register_servlets(hs, http_server);
}

void register_filter_servlets(pcp::HomeServer& hs,
                              pcp::http::JsonResource& http_server) {
  filter::register_servlets(hs, http_server);
}

void register_sync_servlets(pcp::HomeServer& hs,
                            pcp::http::JsonResource& http_server) {
  sync::register_servlets(hs, http_server);
  initial_sync::register_servlets(hs, http_server);
  filter::register_servlets(hs, http_server);
}

}  // namespace pcp::rest::client
