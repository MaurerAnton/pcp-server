// Реализация клиентских REST-сервлетов присутствия, набора текста, квитанций
// прочтения, маркеров прочтения, тегов, данных аккаунта и уведомлений PCP Server.
// Полный перевод synapse/rest/client/presence.py, room.py (RoomTypingRestServlet),
// receipts.py, read_marker.py, tags.py, account_data.py и notifications.py
// (Matrix Synapse v1.167.1) в C++23.

#include "pcp/rest/client/state_ephemeral.hpp"

#include "pcp/api/auth.hpp"
#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/presence.hpp"
#include "pcp/api/ratelimiting.hpp"
#include "pcp/api/urls.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/events/utils.hpp"
#include "pcp/handlers/auth.hpp"
#include "pcp/handlers/ephemeral.hpp"
#include "pcp/handlers/presence.hpp"
#include "pcp/handlers/profile_account_data.hpp"
#include "pcp/handlers/room_member.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/module_api/module_api.hpp"
#include "pcp/push/pushers.hpp"
#include "pcp/server.hpp"
#include "pcp/server_notices/server_notices.hpp"
#include "pcp/storage/databases/main/account_data.hpp"
#include "pcp/storage/databases/main/admin_misc_stores.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/event_push_actions.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/profile_filtering_tags.hpp"
#include "pcp/storage/databases/main/receipts_presence.hpp"
#include "pcp/storage/databases/main/relations.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/clock.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <tuple>
#include <unordered_map>
#include <utility>

namespace pcp::rest::client {

namespace {

constexpr std::array<std::string_view, 3> kKnownReceiptTypes = {
    pcp::api::ReceiptTypes::READ,
    pcp::api::ReceiptTypes::READ_PRIVATE,
    pcp::api::ReceiptTypes::FULLY_READ,
};

[[nodiscard]] bool is_known_receipt_type(std::string_view receipt_type) noexcept {
  return std::find(kKnownReceiptTypes.begin(), kKnownReceiptTypes.end(),
                   receipt_type) != kKnownReceiptTypes.end();
}

[[nodiscard]] std::string format_known_receipt_types() {
  std::string out;
  for (std::size_t i = 0; i < kKnownReceiptTypes.size(); ++i) {
    if (i > 0) {
      out += ", ";
    }
    out += kKnownReceiptTypes[i];
  }
  return out;
}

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

}  // namespace

// ============================================================================
// check_can_set_account_data_type (synapse/rest/client/account_data.py:40-55)
// ============================================================================

void check_can_set_account_data_type(std::string_view account_data_type) {
  if (account_data_type == pcp::api::ReceiptTypes::FULLY_READ) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::METHOD_NOT_ALLOWED,
        "Cannot set m.fully_read through this API. Use "
        "/rooms/!roomId:server.name/read_markers",
        pcp::api::Codes::BAD_JSON);
  }
  if (account_data_type == pcp::api::AccountDataTypes::PUSH_RULES) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::METHOD_NOT_ALLOWED,
        "Cannot set m.push_rules through this API. Use /pushrules",
        pcp::api::Codes::BAD_JSON);
  }
}

// ============================================================================
// PresenceStatusRestServlet (synapse/rest/client/presence.py)
// ============================================================================

PresenceStatusRestServlet::PresenceStatusRestServlet(pcp::HomeServer& hs)
    : hs_(hs),
      presence_handler_(hs.get_presence_handler()),
      clock_(hs.get_clock()),
      auth_(hs.get_auth()),
      store_(hs.get_datastore()),
      ratelimit_store_adapter_(
          std::make_shared<pcp::handlers::AuthRatelimitStoreAdapter>(store_)),
      module_api_callbacks_(hs.get_module_api_callbacks()),
      presence_per_user_limiter_(std::make_unique<pcp::api::Ratelimiter>(
          ratelimit_store_adapter_.get(),
          clock_,
          hs.get_config().ratelimiting.rc_presence_per_user,
          module_api_callbacks_ ? &module_api_callbacks_->ratelimit
                                : nullptr)) {}

PresenceStatusRestServlet::~PresenceStatusRestServlet() = default;

std::vector<pcp::http::CompiledRoutePattern>
PresenceStatusRestServlet::patterns() const {
  return {
      pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
          "/presence/(?P<user_id>[^/]*)/status$", {"r0", "v3"},
          /*unstable=*/true, /*v1=*/true)),
  };
}

pcp::http::ServletResult PresenceStatusRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const pcp::types::UserID user =
      pcp::types::UserID::from_string(get_path_capture(request, "user_id"));

  if (!hs_.get_config().server.presence_enabled) {
    return std::make_pair(pcp::api::HttpStatus::OK,
                          pcp::Json{{"presence", "offline"}});
  }

  if (requester.user() != user) {
    const bool allowed = presence_handler_->is_visible(user, requester.user());
    if (!allowed) {
      throw pcp::api::AuthError(
          pcp::api::HttpStatus::FORBIDDEN,
          "You are not allowed to see their presence.");
    }
  }

  const pcp::api::UserPresenceState state =
      presence_handler_->current_state_for_user(user.to_string());
  pcp::Json result = pcp::api::format_user_presence_state(
      state, clock_.time_msec(), /*include_user_id=*/false);

  return std::make_pair(pcp::api::HttpStatus::OK, std::move(result));
}

pcp::http::ServletResult PresenceStatusRestServlet::on_PUT(
    pcp::http::SynapseRequest& request) {
  auto log = pcp::logging::get_logger("synapse.rest.client.presence");

  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const pcp::types::UserID user =
      pcp::types::UserID::from_string(get_path_capture(request, "user_id"));

  if (requester.user() != user) {
    throw pcp::api::AuthError(pcp::api::HttpStatus::FORBIDDEN,
                              "Can only set your own presence state");
  }

  // При превышении лимита presence возвращаем 429 M_LIMIT_EXCEEDED.
  try {
    presence_per_user_limiter_->ratelimit(to_ratelimit_requester(requester));
  } catch (const pcp::api::LimitExceededError& e) {
    log->debug("User presence ratelimit exceeded; ignoring it.");
    pcp::Json err_body = {
        {"errcode", std::string(pcp::api::Codes::LIMIT_EXCEEDED)},
        {"error", "Too many requests"},
        {"retry_after_ms",
         e.retry_after_ms.has_value() ? pcp::Json(*e.retry_after_ms)
                                      : pcp::Json(nullptr)},
    };
    return std::make_pair(pcp::api::HttpStatus::TOO_MANY_REQUESTS,
                          std::move(err_body));
  }

  pcp::Json content = pcp::http::parse_json_object_from_request(request);
  pcp::Json state = pcp::Json::object();

  const auto presence_it = content.find("presence");
  if (presence_it == content.end()) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "Unable to parse state");
  }
  state["presence"] = *presence_it;
  content.erase(presence_it);

  const auto status_msg_it = content.find("status_msg");
  if (status_msg_it != content.end()) {
    if (!status_msg_it->is_string()) {
      throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                   "status_msg must be a string.");
    }
    state["status_msg"] = *status_msg_it;
    content.erase(status_msg_it);
  }

  if (!content.empty()) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "Unable to parse state");
  }

  if (hs_.get_config().server.track_presence) {
    presence_handler_->set_state(user, requester.device_id, state);
  }

  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
}

// ============================================================================
// RoomTypingRestServlet (synapse/rest/client/room.py:1578-1635)
// ============================================================================

RoomTypingRestServlet::RoomTypingRestServlet(pcp::HomeServer& hs)
    : hs_(hs),
      presence_handler_(hs.get_presence_handler()),
      auth_(hs.get_auth()) {
  const auto& typing_writers = hs.get_config().worker.writers.typing;
  is_typing_writer_ =
      std::find(typing_writers.begin(), typing_writers.end(),
                hs.get_instance_name()) != typing_writers.end();
}

RoomTypingRestServlet::~RoomTypingRestServlet() = default;

std::vector<pcp::http::CompiledRoutePattern> RoomTypingRestServlet::patterns()
    const {
  return {
      pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
          "/rooms/(?P<room_id>[^/]*)/typing/(?P<user_id>[^/]*)$",
          {"r0", "v3"}, /*unstable=*/true, /*v1=*/true)),
  };
}

pcp::http::ServletResult RoomTypingRestServlet::on_PUT(
    pcp::http::SynapseRequest& request) {
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);

  if (!is_typing_writer_) {
    throw std::runtime_error(
        "Got /typing request on instance that is not typing writer");
  }

  const std::string room_id =
      pcp::http::url_unquote(get_path_capture(request, "room_id"));
  const pcp::types::UserID target_user = pcp::types::UserID::from_string(
      pcp::http::url_unquote(get_path_capture(request, "user_id")));

  const pcp::Json content = pcp::http::parse_json_object_from_request(request);

  presence_handler_->bump_presence_active_time(requester.user(),
                                               requester.device_id);

  // Ограничиваем таймаут набора текста максимумом 120000 мс (по умолчанию 30000 мс).
  std::int64_t timeout = 30000;
  const auto timeout_it = content.find("timeout");
  if (timeout_it != content.end() && !timeout_it->is_null()) {
    if (timeout_it->is_number_integer() && !timeout_it->is_boolean()) {
      timeout = std::min<std::int64_t>(timeout_it->get<std::int64_t>(), 120000);
    } else if (timeout_it->is_number_float()) {
      timeout = std::min<std::int64_t>(
          static_cast<std::int64_t>(timeout_it->get<double>()), 120000);
    } else {
      throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                   "'timeout' must be an integer",
                                   pcp::api::Codes::BAD_JSON);
    }
  }

  const auto typing_it = content.find("typing");
  if (typing_it == content.end()) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "Missing parameter: 'typing'",
                                 pcp::api::Codes::MISSING_PARAM);
  }
  if (!typing_it->is_boolean()) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "'typing' must be a boolean",
                                 pcp::api::Codes::BAD_JSON);
  }
  const bool is_typing = typing_it->get<bool>();

  // Отложенное получение TypingWriterHandler (аналогично room.py:1617).
  auto typing_handler = hs_.get_typing_writer_handler();

  try {
    if (is_typing) {
      typing_handler->started_typing(target_user, requester, room_id, timeout);
    } else {
      typing_handler->stopped_typing(target_user, requester, room_id);
    }
  } catch (const pcp::api::ShadowBanError&) {
    // Для теневого бана возвращаем 200 OK без фактической рассылки.
  }

  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
}

// ============================================================================
// ReceiptRestServlet (synapse/rest/client/receipts.py)
// ============================================================================

ReceiptRestServlet::ReceiptRestServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      receipts_handler_(hs.get_receipts_handler()),
      read_marker_handler_(hs.get_read_marker_handler()),
      presence_handler_(hs.get_presence_handler()),
      store_(hs.get_datastore()),
      msc4446_enabled_(hs.get_config().experimental.msc4446_enabled) {}

ReceiptRestServlet::~ReceiptRestServlet() = default;

std::vector<pcp::http::CompiledRoutePattern> ReceiptRestServlet::patterns()
    const {
  return {
      pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
          "/rooms/(?P<room_id>[^/]*)/receipt/(?P<receipt_type>[^/]*)/"
          "(?P<event_id>[^/]*)$")),
  };
}

pcp::http::ServletResult ReceiptRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);

  const std::string room_id = get_path_capture(request, "room_id");
  const std::string receipt_type = get_path_capture(request, "receipt_type");
  const std::string event_id = get_path_capture(request, "event_id");

  if (!pcp::types::RoomID::is_valid(room_id) || event_id.empty() ||
      event_id.front() != pcp::types::EventID::SIGIL) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "A valid room ID and event ID must be specified");
  }

  if (!is_known_receipt_type(receipt_type)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Receipt type must be " + format_known_receipt_types());
  }

  const pcp::Json body = pcp::http::parse_json_object_from_request(request);

  bool allow_backward = false;
  if (msc4446_enabled_) {
    const auto ab_it = body.find("com.beeper.allow_backward");
    if (ab_it != body.end()) {
      if (!ab_it->is_boolean()) {
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::BAD_REQUEST,
            "com.beeper.allow_backward must be a boolean.",
            pcp::api::Codes::INVALID_PARAM);
      }
      allow_backward = ab_it->get<bool>();
    }

    if (allow_backward && receipt_type != pcp::api::ReceiptTypes::FULLY_READ) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "com.beeper.allow_backward is only allowed to be true for " +
              std::string(pcp::api::ReceiptTypes::FULLY_READ) + ".",
          pcp::api::Codes::INVALID_PARAM);
    }
  }

  // Извлекаем и валидируем опциональный thread_id (MSC3771).
  std::optional<std::string> thread_id;
  if (const auto tid_it = body.find("thread_id"); tid_it != body.end()) {
    if (!tid_it->is_string() ||
        tid_it->get_ref<const std::string&>().empty()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "thread_id field must be a non-empty string",
          pcp::api::Codes::INVALID_PARAM);
    }
    thread_id = tid_it->get<std::string>();

    if (receipt_type == pcp::api::ReceiptTypes::FULLY_READ) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "thread_id is not compatible with " +
              std::string(pcp::api::ReceiptTypes::FULLY_READ) + " receipts.",
          pcp::api::Codes::INVALID_PARAM);
    }

    if (!is_event_in_thread(event_id, *thread_id)) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "event_id " + event_id + " is not related to thread " + *thread_id,
          pcp::api::Codes::INVALID_PARAM);
    }
  }

  presence_handler_->bump_presence_active_time(requester.user(),
                                               requester.device_id);

  if (receipt_type == pcp::api::ReceiptTypes::FULLY_READ) {
    read_marker_handler_->received_client_read_marker(
        room_id, requester.user_id, event_id, allow_backward);
  } else {
    receipts_handler_->received_client_receipt(
        room_id, receipt_type, requester.user(), event_id, thread_id);
  }

  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
}

bool ReceiptRestServlet::is_event_in_thread(
    const std::string& event_id, const std::string& thread_id) const {
  if (!store_ || !store_->relations) {
    return thread_id == pcp::api::MAIN_TIMELINE;
  }

  if (thread_id == pcp::api::MAIN_TIMELINE) {
    return pcp::api::MAIN_TIMELINE == store_->relations->get_thread_id(event_id);
  }

  return thread_id == store_->relations->get_thread_id_for_receipts(event_id);
}

// ============================================================================
// ReadMarkerRestServlet (synapse/rest/client/read_marker.py)
// ============================================================================

ReadMarkerRestServlet::ReadMarkerRestServlet(pcp::HomeServer& hs)
    : hs_(hs),
      auth_(hs.get_auth()),
      receipts_handler_(hs.get_receipts_handler()),
      read_marker_handler_(hs.get_read_marker_handler()),
      presence_handler_(hs.get_presence_handler()) {}

ReadMarkerRestServlet::~ReadMarkerRestServlet() = default;

std::vector<pcp::http::CompiledRoutePattern> ReadMarkerRestServlet::patterns()
    const {
  return {
      pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
          "/rooms/(?P<room_id>[^/]*)/read_markers$")),
  };
}

pcp::http::ServletResult ReadMarkerRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  auto log = pcp::logging::get_logger("synapse.rest.client.read_marker");

  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const std::string room_id = get_path_capture(request, "room_id");

  presence_handler_->bump_presence_active_time(requester.user(),
                                               requester.device_id);

  const pcp::Json body = pcp::http::parse_json_object_from_request(request);

  std::set<std::string> unrecognized_types;
  for (auto it = body.begin(); it != body.end(); ++it) {
    if (!is_known_receipt_type(it.key())) {
      unrecognized_types.insert(it.key());
    }
  }

  bool allow_backward = false;
  if (hs_.get_config().experimental.msc4446_enabled) {
    const auto ab_it = body.find("com.beeper.allow_backward");
    if (ab_it != body.end()) {
      if (!ab_it->is_boolean()) {
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::BAD_REQUEST,
            "com.beeper.allow_backward must be a boolean.",
            pcp::api::Codes::INVALID_PARAM);
      }
      allow_backward = ab_it->get<bool>();
    }
    // Не считаем служебное поле allow_backward неизвестным типом квитанции.
    unrecognized_types.erase("com.beeper.allow_backward");
  }

  if (!unrecognized_types.empty()) {
    std::ostringstream oss;
    oss << "{";
    bool first = true;
    for (const auto& t : unrecognized_types) {
      if (!first) {
        oss << ", ";
      }
      first = false;
      oss << "'" << t << "'";
    }
    oss << "}";
    log->infof("Ignoring unrecognized receipt types: %s", oss.str().c_str());
  }

  for (const std::string_view receipt_type_sv : kKnownReceiptTypes) {
    const std::string receipt_type(receipt_type_sv);
    const auto it = body.find(receipt_type);
    if (it == body.end() || it->is_null()) {
      continue;
    }
    if (!it->is_string()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Event ID for " + receipt_type + " must be a string",
          pcp::api::Codes::BAD_JSON);
    }
    const std::string& event_id = it->get_ref<const std::string&>();
    if (event_id.empty()) {
      continue;
    }

    if (receipt_type == pcp::api::ReceiptTypes::FULLY_READ) {
      read_marker_handler_->received_client_read_marker(
          room_id, requester.user_id, event_id, allow_backward);
    } else {
      receipts_handler_->received_client_receipt(
          room_id, receipt_type, requester.user(), event_id,
          /*thread_id=*/std::nullopt);
    }
  }

  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
}

// ============================================================================
// TagListServlet и TagServlet (synapse/rest/client/tags.py)
// ============================================================================

TagListServlet::TagListServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()), store_(hs.get_datastore()) {}

TagListServlet::~TagListServlet() = default;

std::vector<pcp::http::CompiledRoutePattern> TagListServlet::patterns() const {
  return {
      pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
          "/user/(?P<user_id>[^/]*)/rooms/(?P<room_id>[^/]*)/tags$")),
  };
}

pcp::http::ServletResult TagListServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const std::string user_id = get_path_capture(request, "user_id");
  const std::string room_id = get_path_capture(request, "room_id");

  if (user_id != requester.user_id) {
    throw pcp::api::AuthError(pcp::api::HttpStatus::FORBIDDEN,
                              "Cannot get tags for other users.");
  }

  pcp::Json tags_json = pcp::Json::object();
  if (store_ && store_->tags) {
    const auto tags = store_->tags->get_tags_for_room(user_id, room_id);
    for (const auto& [tag_name, tag_content] : tags) {
      tags_json[tag_name] = tag_content;
    }
  }

  return std::make_pair(pcp::api::HttpStatus::OK,
                        pcp::Json{{"tags", std::move(tags_json)}});
}

TagServlet::TagServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      handler_(hs.get_account_data_handler()),
      room_member_handler_(hs.get_room_member_handler()),
      store_(hs.get_datastore()) {}

TagServlet::~TagServlet() = default;

std::vector<pcp::http::CompiledRoutePattern> TagServlet::patterns() const {
  return {
      pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
          "/user/(?P<user_id>[^/]*)/rooms/(?P<room_id>[^/]*)/tags/"
          "(?P<tag>[^/]*)$")),
  };
}

pcp::http::ServletResult TagServlet::on_PUT(
    pcp::http::SynapseRequest& request) {
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const std::string user_id = get_path_capture(request, "user_id");
  const std::string room_id = get_path_capture(request, "room_id");
  const std::string tag = get_path_capture(request, "tag");

  if (user_id != requester.user_id) {
    throw pcp::api::AuthError(pcp::api::HttpStatus::FORBIDDEN,
                              "Cannot add tags for other users.");
  }

  // Длина тега не должна превышать 255 байт UTF-8 по спецификации Matrix v1.15.
  if (tag.size() > MAX_TAG_LENGTH) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "tag parameter's length is over 255 bytes",
                                 pcp::api::Codes::INVALID_PARAM);
  }

  // Проверяем наличие любого членства пользователя в комнате.
  room_member_handler_->check_for_any_membership_in_room(user_id, room_id);

  const pcp::Json body = pcp::http::parse_json_object_from_request(request);

  (void)handler_->add_tag_to_room(user_id, room_id, tag, body);

  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
}

pcp::http::ServletResult TagServlet::on_DELETE(
    pcp::http::SynapseRequest& request) {
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const std::string user_id = get_path_capture(request, "user_id");
  const std::string room_id = get_path_capture(request, "room_id");
  const std::string tag = get_path_capture(request, "tag");

  if (user_id != requester.user_id) {
    throw pcp::api::AuthError(pcp::api::HttpStatus::FORBIDDEN,
                              "Cannot add tags for other users.");
  }

  if (tag == pcp::server_notices::SERVER_NOTICE_ROOM_TAG && store_ &&
      store_->announcements) {
    const auto announcement_rooms =
        store_->announcements->get_server_announcement_room_ids_for_user(
            user_id);
    if (announcement_rooms.contains(room_id)) {
      throw pcp::api::AuthError(
          pcp::api::HttpStatus::FORBIDDEN,
          "Cannot remove the " +
              std::string(pcp::server_notices::SERVER_NOTICE_ROOM_TAG) +
              " tag from a server announcement room.");
    }
  }

  (void)handler_->remove_tag_from_room(user_id, room_id, tag);

  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
}

// ============================================================================
// AccountDataServlet, UnstableAccountDataServlet, RoomAccountDataServlet,
// UnstableRoomAccountDataServlet (synapse/rest/client/account_data.py)
// ============================================================================

AccountDataServlet::AccountDataServlet(pcp::HomeServer& hs)
    : hs_(hs),
      auth_(hs.get_auth()),
      store_(hs.get_datastore()),
      handler_(hs.get_account_data_handler()),
      push_rules_handler_(hs.get_push_rules_handler()) {}

AccountDataServlet::~AccountDataServlet() = default;

std::vector<pcp::http::CompiledRoutePattern> AccountDataServlet::patterns()
    const {
  return {
      pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
          "/user/(?P<user_id>[^/]*)/account_data/"
          "(?P<account_data_type>[^/]*)$")),
  };
}

pcp::http::ServletResult AccountDataServlet::on_PUT(
    pcp::http::SynapseRequest& request) {
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const std::string user_id = get_path_capture(request, "user_id");
  const std::string account_data_type =
      get_path_capture(request, "account_data_type");

  if (user_id != requester.user_id) {
    throw pcp::api::AuthError(pcp::api::HttpStatus::FORBIDDEN,
                              "Cannot add account data for other users.");
  }

  check_can_set_account_data_type(account_data_type);

  const pcp::Json body = pcp::http::parse_json_object_from_request(request);

  // По MSC3391 пустой JSON-объект {} эквивалентен DELETE данного типа account_data.
  if (hs_.get_config().experimental.msc3391_enabled && body.is_object() &&
      body.empty()) {
    (void)handler_->remove_account_data_for_user(user_id, account_data_type);
    return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
  }

  (void)handler_->add_account_data_for_user(user_id, account_data_type, body);
  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
}

pcp::http::ServletResult AccountDataServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const std::string user_id = get_path_capture(request, "user_id");
  const std::string account_data_type =
      get_path_capture(request, "account_data_type");

  if (user_id != requester.user_id) {
    throw pcp::api::AuthError(pcp::api::HttpStatus::FORBIDDEN,
                              "Cannot get account data for other users.");
  }

  // Правила push хранятся в отдельной таблице и запрашиваются через PushRulesHandler.
  std::optional<pcp::Json> account_data;
  if (account_data_type == pcp::api::AccountDataTypes::PUSH_RULES) {
    account_data = push_rules_handler_->push_rules_for_user(requester.user());
  } else if (store_ && store_->account_data) {
    account_data = store_->account_data->get_global_account_data_by_type_for_user(
        user_id, account_data_type);
  }

  if (!account_data.has_value()) {
    throw pcp::api::NotFoundError("Account data not found");
  }

  // По MSC3391 пустой объект {} трактуется как удалённые данные (404).
  if (hs_.get_config().experimental.msc3391_enabled &&
      account_data->is_object() && account_data->empty()) {
    throw pcp::api::NotFoundError("Account data not found");
  }

  return std::make_pair(pcp::api::HttpStatus::OK, std::move(*account_data));
}

UnstableAccountDataServlet::UnstableAccountDataServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()), handler_(hs.get_account_data_handler()) {}

UnstableAccountDataServlet::~UnstableAccountDataServlet() = default;

std::vector<pcp::http::CompiledRoutePattern>
UnstableAccountDataServlet::patterns() const {
  return {
      pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
          "/org.matrix.msc3391/user/(?P<user_id>[^/]*)/account_data/"
          "(?P<account_data_type>[^/]*)$",
          {}, /*unstable=*/true, /*v1=*/false)),
  };
}

pcp::http::ServletResult UnstableAccountDataServlet::on_DELETE(
    pcp::http::SynapseRequest& request) {
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const std::string user_id = get_path_capture(request, "user_id");
  const std::string account_data_type =
      get_path_capture(request, "account_data_type");

  if (user_id != requester.user_id) {
    throw pcp::api::AuthError(pcp::api::HttpStatus::FORBIDDEN,
                              "Cannot delete account data for other users.");
  }

  check_can_set_account_data_type(account_data_type);

  (void)handler_->remove_account_data_for_user(user_id, account_data_type);
  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
}

RoomAccountDataServlet::RoomAccountDataServlet(pcp::HomeServer& hs)
    : hs_(hs),
      auth_(hs.get_auth()),
      store_(hs.get_datastore()),
      handler_(hs.get_account_data_handler()) {}

RoomAccountDataServlet::~RoomAccountDataServlet() = default;

std::vector<pcp::http::CompiledRoutePattern> RoomAccountDataServlet::patterns()
    const {
  return {
      pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
          "/user/(?P<user_id>[^/]*)/rooms/(?P<room_id>[^/]*)/account_data/"
          "(?P<account_data_type>[^/]*)$")),
  };
}

pcp::http::ServletResult RoomAccountDataServlet::on_PUT(
    pcp::http::SynapseRequest& request) {
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const std::string user_id = get_path_capture(request, "user_id");
  const std::string room_id = get_path_capture(request, "room_id");
  const std::string account_data_type =
      get_path_capture(request, "account_data_type");

  if (user_id != requester.user_id) {
    throw pcp::api::AuthError(pcp::api::HttpStatus::FORBIDDEN,
                              "Cannot add account data for other users.");
  }

  if (!pcp::types::RoomID::is_valid(room_id)) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 room_id + " is not a valid room ID",
                                 pcp::api::Codes::INVALID_PARAM);
  }

  check_can_set_account_data_type(account_data_type);

  const pcp::Json body = pcp::http::parse_json_object_from_request(request);

  if (hs_.get_config().experimental.msc3391_enabled && body.is_object() &&
      body.empty()) {
    (void)handler_->remove_account_data_for_room(user_id, room_id,
                                                 account_data_type);
    return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
  }

  (void)handler_->add_account_data_to_room(user_id, room_id, account_data_type,
                                           body);
  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
}

pcp::http::ServletResult RoomAccountDataServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const std::string user_id = get_path_capture(request, "user_id");
  const std::string room_id = get_path_capture(request, "room_id");
  const std::string account_data_type =
      get_path_capture(request, "account_data_type");

  if (user_id != requester.user_id) {
    throw pcp::api::AuthError(pcp::api::HttpStatus::FORBIDDEN,
                              "Cannot get account data for other users.");
  }

  if (!pcp::types::RoomID::is_valid(room_id)) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 room_id + " is not a valid room ID",
                                 pcp::api::Codes::INVALID_PARAM);
  }

  // Комнатные push-правила пока не поддерживаются: возвращаем пустой объект {}.
  std::optional<pcp::Json> account_data;
  if (account_data_type == pcp::api::AccountDataTypes::PUSH_RULES) {
    account_data = pcp::Json::object();
  } else if (store_ && store_->account_data) {
    account_data = store_->account_data->get_account_data_for_room_and_type(
        user_id, room_id, account_data_type);
  }

  if (!account_data.has_value()) {
    throw pcp::api::NotFoundError("Room account data not found");
  }

  if (hs_.get_config().experimental.msc3391_enabled &&
      account_data->is_object() && account_data->empty()) {
    throw pcp::api::NotFoundError("Room account data not found");
  }

  return std::make_pair(pcp::api::HttpStatus::OK, std::move(*account_data));
}

UnstableRoomAccountDataServlet::UnstableRoomAccountDataServlet(
    pcp::HomeServer& hs)
    : auth_(hs.get_auth()), handler_(hs.get_account_data_handler()) {}

UnstableRoomAccountDataServlet::~UnstableRoomAccountDataServlet() = default;

std::vector<pcp::http::CompiledRoutePattern>
UnstableRoomAccountDataServlet::patterns() const {
  return {
      pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
          "/org.matrix.msc3391/user/(?P<user_id>[^/]*)/rooms/(?P<room_id>[^/]*)"
          "/account_data/(?P<account_data_type>[^/]*)$",
          {}, /*unstable=*/true, /*v1=*/false)),
  };
}

pcp::http::ServletResult UnstableRoomAccountDataServlet::on_DELETE(
    pcp::http::SynapseRequest& request) {
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const std::string user_id = get_path_capture(request, "user_id");
  const std::string room_id = get_path_capture(request, "room_id");
  const std::string account_data_type =
      get_path_capture(request, "account_data_type");

  if (user_id != requester.user_id) {
    throw pcp::api::AuthError(pcp::api::HttpStatus::FORBIDDEN,
                              "Cannot delete account data for other users.");
  }

  if (!pcp::types::RoomID::is_valid(room_id)) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 room_id + " is not a valid room ID",
                                 pcp::api::Codes::INVALID_PARAM);
  }

  check_can_set_account_data_type(account_data_type);

  (void)handler_->remove_account_data_for_room(user_id, room_id,
                                               account_data_type);
  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
}

// ============================================================================
// NotificationsServlet (synapse/rest/client/notifications.py)
// ============================================================================

NotificationsServlet::NotificationsServlet(pcp::HomeServer& hs)
    : store_(hs.get_datastore()),
      auth_(hs.get_auth()),
      clock_(hs.get_clock()),
      event_serializer_(hs.get_event_client_serializer()) {}

NotificationsServlet::~NotificationsServlet() = default;

std::vector<pcp::http::CompiledRoutePattern> NotificationsServlet::patterns()
    const {
  return {
      pcp::http::CompiledRoutePattern(
          pcp::api::client_pattern_string("/notifications$")),
  };
}

pcp::http::ServletResult NotificationsServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const std::string& user_id = requester.user_id;

  // Токен пагинации `from` на сервере является числовым stream_ordering.
  const std::optional<std::string> from_token_str =
      pcp::http::parse_string(request, "from", std::nullopt, /*required=*/false);
  std::optional<std::int64_t> from_token;
  if (from_token_str.has_value()) {
    from_token = parse_int64_python(*from_token_str);
    if (!from_token.has_value()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Query parameter \"from\" contains unrecognised token");
    }
  }

  std::int64_t limit = pcp::http::parse_integer_or(request, "limit", 50);
  const std::optional<std::string> only =
      pcp::http::parse_string(request, "only", std::nullopt, /*required=*/false);

  limit = std::min<std::int64_t>(limit, 500);

  std::vector<pcp::push::UserPushAction> push_actions;
  if (store_ && store_->push_actions) {
    push_actions = store_->push_actions->get_push_actions_for_user(
        user_id, from_token, limit,
        /*only_highlight=*/only.has_value() && *only == "highlight");
  }

  std::map<std::string, pcp::storage::main::ReceiptEventOrdering>
      receipts_by_room;
  if (store_ && store_->receipts) {
    receipts_by_room = store_->receipts->get_receipts_for_user_with_orderings(
        user_id, {
                     std::string(pcp::api::ReceiptTypes::READ),
                     std::string(pcp::api::ReceiptTypes::READ_PRIVATE),
                 });
  }

  std::vector<std::string> notif_event_ids;
  notif_event_ids.reserve(push_actions.size());
  for (const auto& pa : push_actions) {
    notif_event_ids.push_back(pa.event_id);
  }

  std::unordered_map<std::string, pcp::events::EventPtr> notif_events;
  if (store_ && store_->events_worker && !notif_event_ids.empty()) {
    notif_events = store_->events_worker->get_events(notif_event_ids);
  }

  const pcp::events::SerializeEventConfig serialize_options =
      event_serializer_->create_config(
          /*as_client_event=*/true,
          pcp::events::EventFormat::ClientV2WithoutRoomId, requester);
  const std::int64_t now = clock_.time_msec();

  pcp::Json returned_push_actions = pcp::Json::array();
  std::optional<std::string> next_token;

  for (const auto& pa : push_actions) {
    const auto ev_it = notif_events.find(pa.event_id);
    if (ev_it == notif_events.end() || !ev_it->second) {
      continue;
    }

    pcp::Json returned_pa = {
        {"room_id", pa.room_id},
        {"profile_tag", pa.profile_tag},
        {"actions", pa.actions},
        {"ts",
         pa.received_ts.has_value() ? pcp::Json(*pa.received_ts)
                                    : pcp::Json(nullptr)},
        {"event",
         event_serializer_->serialize_event(
             pcp::events::FilteredEvent(ev_it->second, std::nullopt), now,
             serialize_options)},
    };

    const auto r_it = receipts_by_room.find(pa.room_id);
    if (r_it == receipts_by_room.end()) {
      returned_pa["read"] = false;
    } else {
      returned_pa["read"] =
          std::make_tuple(r_it->second.topological_ordering,
                          r_it->second.stream_ordering) >=
          std::make_tuple(pa.topological_ordering, pa.stream_ordering);
    }

    returned_push_actions.push_back(std::move(returned_pa));
    next_token = std::to_string(pa.stream_ordering);
  }

  pcp::Json response = {
      {"notifications", std::move(returned_push_actions)},
      {"next_token",
       next_token.has_value() ? pcp::Json(*next_token) : pcp::Json(nullptr)},
  };
  return std::make_pair(pcp::api::HttpStatus::OK, std::move(response));
}

// ============================================================================
// Функции регистрации сервлетов
// ============================================================================

namespace presence {

void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server) {
  std::make_shared<PresenceStatusRestServlet>(hs)->register_servlet(
      http_server);
}

}  // namespace presence

namespace typing {

void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server) {
  std::make_shared<RoomTypingRestServlet>(hs)->register_servlet(http_server);
}

}  // namespace typing

namespace receipts {

void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server) {
  std::make_shared<ReceiptRestServlet>(hs)->register_servlet(http_server);
}

}  // namespace receipts

namespace read_marker {

void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server) {
  std::make_shared<ReadMarkerRestServlet>(hs)->register_servlet(http_server);
}

}  // namespace read_marker

namespace tags {

void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server) {
  std::make_shared<TagListServlet>(hs)->register_servlet(http_server);
  std::make_shared<TagServlet>(hs)->register_servlet(http_server);
}

}  // namespace tags

namespace account_data {

void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server) {
  std::make_shared<AccountDataServlet>(hs)->register_servlet(http_server);
  std::make_shared<RoomAccountDataServlet>(hs)->register_servlet(http_server);

  if (hs.get_config().experimental.msc3391_enabled) {
    std::make_shared<UnstableAccountDataServlet>(hs)->register_servlet(
        http_server);
    std::make_shared<UnstableRoomAccountDataServlet>(hs)->register_servlet(
        http_server);
  }
}

}  // namespace account_data

namespace notifications {

void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server) {
  std::make_shared<NotificationsServlet>(hs)->register_servlet(http_server);
}

}  // namespace notifications

void register_presence_servlets(pcp::HomeServer& hs,
                                pcp::http::JsonResource& http_server) {
  presence::register_servlets(hs, http_server);
}

void register_typing_servlets(pcp::HomeServer& hs,
                              pcp::http::JsonResource& http_server) {
  typing::register_servlets(hs, http_server);
}

void register_receipts_servlets(pcp::HomeServer& hs,
                                pcp::http::JsonResource& http_server) {
  receipts::register_servlets(hs, http_server);
}

void register_read_marker_servlets(pcp::HomeServer& hs,
                                   pcp::http::JsonResource& http_server) {
  read_marker::register_servlets(hs, http_server);
}

void register_tags_servlets(pcp::HomeServer& hs,
                            pcp::http::JsonResource& http_server) {
  tags::register_servlets(hs, http_server);
}

void register_account_data_servlets(pcp::HomeServer& hs,
                                    pcp::http::JsonResource& http_server) {
  account_data::register_servlets(hs, http_server);
}

void register_notifications_servlets(pcp::HomeServer& hs,
                                     pcp::http::JsonResource& http_server) {
  notifications::register_servlets(hs, http_server);
}

void register_sync_ephemeral_servlets(pcp::HomeServer& hs,
                                      pcp::http::JsonResource& http_server) {
  presence::register_servlets(hs, http_server);
  typing::register_servlets(hs, http_server);
  receipts::register_servlets(hs, http_server);
  read_marker::register_servlets(hs, http_server);
  tags::register_servlets(hs, http_server);
  account_data::register_servlets(hs, http_server);
  notifications::register_servlets(hs, http_server);
}

void register_state_ephemeral_servlets(pcp::HomeServer& hs,
                                       pcp::http::JsonResource& http_server) {
  register_sync_ephemeral_servlets(hs, http_server);
}

namespace state_ephemeral {

void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server) {
  register_sync_ephemeral_servlets(hs, http_server);
}

}  // namespace state_ephemeral

}  // namespace pcp::rest::client
