#include "pcp/rest/client/e2ee_devices.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/urls.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/handlers/auth.hpp"
#include "pcp/handlers/device.hpp"
#include "pcp/handlers/e2e_keys.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/server.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/types/rest_types.hpp"

#include <algorithm>
#include <exception>
#include <stdexcept>
#include <string_view>
#include <variant>

namespace pcp::rest::client {

namespace {

using pcp::api::Codes;
using pcp::api::HttpStatus;
using pcp::api::InteractiveAuthIncompleteError;
using pcp::api::InvalidAPICallError;
using pcp::api::NotFoundError;
using pcp::api::SynapseError;
using pcp::api::UnrecognizedRequestError;

// Преобразует AuthRequester слоя аутентификации в полный pcp::types::Requester.
pcp::types::Requester to_types_requester(const pcp::api::AuthRequester& ar) {
  pcp::types::StrCollection scope_vec(ar.scope.begin(), ar.scope.end());
  std::optional<std::string> auth_entity;
  if (!ar.authenticated_entity.empty()) {
    auth_entity = ar.authenticated_entity;
  }
  return pcp::types::create_requester(
      ar.user_id, ar.access_token_id, ar.is_guest, scope_vec, ar.shadow_banned,
      ar.device_id, ar.app_service_id, std::move(auth_entity));
}

// Аутентифицирует HTTP-запрос через BaseAuth и привязывает Requester к SynapseRequest.
pcp::types::Requester authenticate_request(pcp::api::BaseAuth& auth,
                                           pcp::http::SynapseRequest& request,
                                           bool allow_guest = false,
                                           bool allow_expired = false,
                                           bool allow_locked = false) {
  auto auth_req = request.to_auth_http_request();
  const auto auth_requester =
      auth.get_user_by_req(auth_req, allow_guest, allow_expired, allow_locked);
  auto req = to_types_requester(auth_requester);
  if (std::holds_alternative<std::monostate>(request.get_requester())) {
    request.set_requester(req);
  }
  return req;
}

// Аналог декоратора @interactive_auth_handler из synapse/rest/client/_base.py:
// преобразует InteractiveAuthIncompleteError в ответ 401 с телом UIAA.
template <typename Fn>
pcp::http::ServletResult run_interactive_auth_handler(Fn&& fn) {
  try {
    return fn();
  } catch (const InteractiveAuthIncompleteError& e) {
    return std::make_pair(HttpStatus::UNAUTHORIZED, e.result);
  }
}

// Извлекает именованную группу пути (или пустую строку при отсутствии).
std::string capture_or_empty(const pcp::http::SynapseRequest& request,
                             const std::string& key) {
  const auto it = request.path_captures.find(key);
  if (it == request.path_captures.end()) {
    return {};
  }
  return it->second;
}

// Извлекает опциональную непустую именованную группу пути.
std::optional<std::string> capture_optional(
    const pcp::http::SynapseRequest& request,
    const std::string& key) {
  const auto it = request.path_captures.find(key);
  if (it == request.path_captures.end() || it->second.empty()) {
    return std::nullopt;
  }
  return it->second;
}

// Проверяет, что строковый ключ состоит ровно из двух частей, разделённых ':'.
bool has_single_colon_pair(std::string_view key) noexcept {
  const std::size_t first = key.find(':');
  if (first == std::string_view::npos) {
    return false;
  }
  return key.find(':', first + 1) == std::string_view::npos;
}

// Проверяет словарь подписей Mapping[StrictStr, Mapping[StrictStr, StrictStr]].
void validate_signatures_map(const pcp::Json& value, std::string_view field_path) {
  if (!value.is_object()) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       std::string(field_path) + " must be a JSON object",
                       Codes::BAD_JSON);
  }
  for (const auto& [signer_id, sig_map] : value.items()) {
    if (!sig_map.is_object()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         std::string(field_path) + "." + signer_id +
                             " must be a JSON object",
                         Codes::BAD_JSON);
    }
    for (const auto& [key_id, sig_val] : sig_map.items()) {
      if (!sig_val.is_string()) {
        throw SynapseError(HttpStatus::BAD_REQUEST,
                           std::string(field_path) + "." + signer_id + "." +
                               key_id + " must be a string",
                           Codes::BAD_JSON);
      }
    }
  }
}

// Валидирует объект KeyUploadRequestBody::KeyObject (synapse/rest/client/keys.py:147).
void validate_key_object(const pcp::Json& obj, std::string_view context_field) {
  if (!obj.is_object()) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       std::string(context_field) +
                           " entries must be strings or key objects",
                       Codes::BAD_JSON);
  }
  if (!obj.contains("key") || !obj["key"].is_string()) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       std::string(context_field) +
                           " key object missing valid string 'key'",
                       Codes::BAD_JSON);
  }
  if (obj.contains("fallback") && !obj["fallback"].is_null() &&
      !obj["fallback"].is_boolean()) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       std::string(context_field) +
                           " key object field 'fallback' must be a boolean",
                       Codes::BAD_JSON);
  }
  if (!obj.contains("signatures")) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       std::string(context_field) +
                           " key object missing 'signatures'",
                       Codes::BAD_JSON);
  }
  validate_signatures_map(obj["signatures"],
                          std::string(context_field) + ".signatures");
}

// Полная валидация тела POST /keys/upload (перевод KeyUploadRequestBody из keys.py).
void validate_key_upload_body(const pcp::Json& body) {
  if (!body.is_object()) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Content must be a JSON object.", Codes::BAD_JSON);
  }

  if (body.contains("device_keys")) {
    const auto& dk = body["device_keys"];
    if (dk.is_null()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "device_keys must not be null", Codes::BAD_JSON);
    }
    if (!dk.is_object()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "device_keys must be a JSON object", Codes::BAD_JSON);
    }

    // Обязательное поле algorithms: list[StrictStr]
    if (!dk.contains("algorithms") || !dk["algorithms"].is_array()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "device_keys.algorithms must be a list of strings",
                         Codes::BAD_JSON);
    }
    for (const auto& alg : dk["algorithms"]) {
      if (!alg.is_string()) {
        throw SynapseError(HttpStatus::BAD_REQUEST,
                           "device_keys.algorithms must be a list of strings",
                           Codes::BAD_JSON);
      }
    }

    // Обязательные строковые поля device_id и user_id
    if (!dk.contains("device_id") || !dk["device_id"].is_string()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "device_keys.device_id must be a string",
                         Codes::BAD_JSON);
    }
    if (!dk.contains("user_id") || !dk["user_id"].is_string()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "device_keys.user_id must be a string",
                         Codes::BAD_JSON);
    }

    // Обязательное поле keys: Mapping[StrictStr, StrictStr]
    if (!dk.contains("keys") || !dk["keys"].is_object()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "device_keys.keys must be a JSON object",
                         Codes::BAD_JSON);
    }
    for (const auto& [k, v] : dk["keys"].items()) {
      if (!v.is_string()) {
        throw SynapseError(HttpStatus::BAD_REQUEST,
                           "device_keys.keys." + k + " must be a string",
                           Codes::BAD_JSON);
      }
    }

    // Обязательное поле signatures: Mapping[StrictStr, Mapping[StrictStr, StrictStr]]
    if (!dk.contains("signatures")) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "device_keys.signatures is required",
                         Codes::BAD_JSON);
    }
    validate_signatures_map(dk["signatures"], "device_keys.signatures");
  }

  if (body.contains("fallback_keys") && !body["fallback_keys"].is_null()) {
    const auto& fk = body["fallback_keys"];
    if (!fk.is_object()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "fallback_keys must be a mapping", Codes::BAD_JSON);
    }
    for (const auto& [k, v] : fk.items()) {
      if (!has_single_colon_pair(k)) {
        throw SynapseError(HttpStatus::BAD_REQUEST,
                           "Invalid fallback_keys key '" + k +
                               "'. Expected \"<algorithm>:<device_id>\".",
                           Codes::BAD_JSON);
      }
      if (!v.is_string()) {
        validate_key_object(v, "fallback_keys." + k);
      }
    }
  }

  if (body.contains("one_time_keys") && !body["one_time_keys"].is_null()) {
    const auto& otk = body["one_time_keys"];
    if (!otk.is_object()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "one_time_keys must be a mapping", Codes::BAD_JSON);
    }
    for (const auto& [k, v] : otk.items()) {
      if (!has_single_colon_pair(k)) {
        throw SynapseError(HttpStatus::BAD_REQUEST,
                           "Invalid one_time_keys key '" + k +
                               "'. Expected \"<algorithm>:<device_id>\".",
                           Codes::BAD_JSON);
      }
      if (!v.is_string()) {
        validate_key_object(v, "one_time_keys." + k);
      }
    }
  }
}

// Разбирает опциональное поле auth (AuthenticationData | None) для UIAA-запросов.
void validate_optional_auth_field(const pcp::Json& body) {
  if (body.contains("auth") && !body["auth"].is_null()) {
    try {
      (void)pcp::types::AuthenticationData::from_json(body["auth"]);
    } catch (const SynapseError&) {
      throw;
    } catch (const std::exception& e) {
      throw SynapseError(HttpStatus::BAD_REQUEST, e.what(), Codes::BAD_JSON);
    }
  }
}

}  // namespace

// ============================================================================
// HttpTransactionCache (synapse/rest/client/transactions.py)
// ============================================================================

HttpTransactionCache::HttpTransactionCache(pcp::HomeServer& hs)
    : state_(std::make_shared<State>()) {
  state_->clock = &hs.get_clock();

  // Периодически очищаем устаревшие записи каждые 30 минут через слабую ссылку
  // на состояние, избегая висячих указателей при разрушении сервлета.
  std::weak_ptr<State> weak_state = state_;
  cleanup_loop_ = hs.get_clock().looping_call(
      [weak_state]() {
        if (auto locked = weak_state.lock()) {
          cleanup_state(*locked);
        }
      },
      static_cast<double>(CLEANUP_PERIOD.as_millis()) / 1000.0);
}

HttpTransactionCache::~HttpTransactionCache() {
  if (cleanup_loop_) {
    cleanup_loop_->stop();
  }
}

std::string HttpTransactionCache::get_transaction_key(
    const pcp::http::SynapseRequest& request,
    const pcp::types::Requester& requester) {
  const std::string& path = request.path;

  if (requester.is_guest) {
    if (requester.user_id.empty()) {
      throw std::logic_error("Guest requester must have a user ID set");
    }
    return path + "\0guest\0" + requester.user_id;
  }

  if (requester.app_service_id.has_value()) {
    return path + "\0appservice\0" + *requester.app_service_id;
  }

  // MSC3970: для обычных пользователей ключом служит пара (user_id, device_id).
  if (requester.device_id.has_value() && !requester.device_id->empty()) {
    if (requester.user_id.empty()) {
      throw std::logic_error("Requester must have a user");
    }
    return path + "\0user\0" + requester.user_id + "\0" + *requester.device_id;
  }

  // Токены без device_id (например, созданные Admin API) привязываются к access_token_id.
  if (!requester.access_token_id.has_value()) {
    throw std::logic_error("Requester must have an access_token_id");
  }
  return path + "\0user_admin\0" + std::to_string(*requester.access_token_id);
}

HttpTransactionCache::ResponseTuple
HttpTransactionCache::fetch_or_execute_request(
    const pcp::http::SynapseRequest& request,
    const pcp::types::Requester& requester,
    ExecuteFn fn) {
  const std::string txn_key = get_transaction_key(request, requester);

  std::shared_future<ResponseTuple> existing_future;
  std::promise<ResponseTuple> promise;
  bool should_execute = false;

  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    const auto it = state_->transactions.find(txn_key);
    if (it != state_->transactions.end()) {
      existing_future = it->second.future;
    } else {
      std::shared_future<ResponseTuple> shared_fut =
          promise.get_future().share();
      const std::int64_t now_ms =
          state_->clock ? state_->clock->time_msec() : 0;
      state_->transactions.emplace(txn_key, Entry{shared_fut, now_ms});
      existing_future = std::move(shared_fut);
      should_execute = true;
    }
  }

  if (!should_execute) {
    return existing_future.get();
  }

  try {
    ResponseTuple result = fn();
    promise.set_value(result);
    return result;
  } catch (...) {
    // Не кэшируем исключения (например, временные ошибки rate-limiting).
    {
      std::lock_guard<std::mutex> lock(state_->mutex);
      state_->transactions.erase(txn_key);
    }
    const std::exception_ptr eptr = std::current_exception();
    promise.set_exception(eptr);
    std::rethrow_exception(eptr);
  }
}

void HttpTransactionCache::cleanup() { cleanup_state(*state_); }

void HttpTransactionCache::cleanup_state(State& state) {
  const std::int64_t now_ms = state.clock ? state.clock->time_msec() : 0;
  const std::int64_t ttl_ms = CLEANUP_PERIOD.as_millis();
  std::lock_guard<std::mutex> lock(state.mutex);
  for (auto it = state.transactions.begin(); it != state.transactions.end();) {
    if (now_ms > (it->second.timestamp_ms + ttl_ms)) {
      it = state.transactions.erase(it);
    } else {
      ++it;
    }
  }
}

// ============================================================================
// DevicesRestServlet (synapse/rest/client/devices.py:50)
// ============================================================================

DevicesRestServlet::DevicesRestServlet(pcp::HomeServer& hs)
    : hs_(hs),
      auth_(hs.get_auth()),
      device_handler_(hs.get_device_handler()) {
  PATTERN = {pcp::http::CompiledRoutePattern(
      pcp::api::client_pattern_string("/devices$"))};
}

pcp::http::ServletResult DevicesRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);
  auto devices = device_handler_->get_devices_by_user(requester.user_id);

  pcp::Json devices_array = pcp::Json::array();
  for (auto& device : devices) {
    // Поле last_seen_user_agent предназначено только для Admin API.
    if (device.is_object()) {
      device.erase("last_seen_user_agent");
    }
    devices_array.push_back(std::move(device));
  }

  return std::make_pair(HttpStatus::OK,
                        pcp::Json{{"devices", std::move(devices_array)}});
}

// ============================================================================
// DeleteDevicesRestServlet (synapse/rest/client/devices.py:74)
// ============================================================================

DeleteDevicesRestServlet::DeleteDevicesRestServlet(pcp::HomeServer& hs)
    : hs_(hs),
      auth_(hs.get_auth()),
      device_handler_(hs.get_device_handler()),
      auth_handler_(hs.get_auth_handler()) {
  PATTERN = {pcp::http::CompiledRoutePattern(
      pcp::api::client_pattern_string("/delete_devices$"))};
}

pcp::http::ServletResult DeleteDevicesRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  return run_interactive_auth_handler([&]() -> pcp::http::ServletResult {
    const auto requester =
        authenticate_request(*auth_, request, /*allow_guest=*/false);

    pcp::Json raw_body = pcp::Json::object();
    try {
      raw_body = pcp::http::parse_json_object_from_request(request);
    } catch (const SynapseError& e) {
      if (e.errcode == Codes::NOT_JSON) {
        // Обратная совместимость со старыми клиентами без JSON-тела.
        raw_body = pcp::Json::object();
      } else {
        throw;
      }
    }

    validate_optional_auth_field(raw_body);

    if (!raw_body.contains("devices") || !raw_body["devices"].is_array()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "'devices' must be a list of strings",
                         Codes::BAD_JSON);
    }
    std::vector<std::string> device_ids;
    device_ids.reserve(raw_body["devices"].size());
    for (const auto& item : raw_body["devices"]) {
      if (!item.is_string()) {
        throw SynapseError(HttpStatus::BAD_REQUEST,
                           "'devices' must be a list of strings",
                           Codes::BAD_JSON);
      }
      device_ids.push_back(item.get<std::string>());
    }

    if (!requester.app_service_id.has_value()) {
      // Передаём в UIAA только поля модели PostBody (exclude_unset=True).
      pcp::Json uia_body = pcp::Json::object();
      uia_body["devices"] = raw_body["devices"];
      if (raw_body.contains("auth")) {
        uia_body["auth"] = raw_body["auth"];
      }

      (void)auth_handler_->validate_user_via_ui_auth(
          requester, request, uia_body, "remove device(s) from your account",
          /*can_skip_ui_auth=*/true);
    }

    device_handler_->delete_devices(requester.user_id, device_ids);
    return std::make_pair(HttpStatus::OK, pcp::Json::object());
  });
}

// ============================================================================
// DeviceRestServlet (synapse/rest/client/devices.py:129)
// ============================================================================

DeviceRestServlet::DeviceRestServlet(pcp::HomeServer& hs)
    : hs_(hs),
      auth_(hs.get_auth()),
      device_handler_(hs.get_device_handler()),
      auth_handler_(hs.get_auth_handler()),
      auth_delegation_enabled_(hs.get_config().mas.enabled) {
  PATTERN = {pcp::http::CompiledRoutePattern(
      pcp::api::client_pattern_string("/devices/(?P<device_id>[^/]*)$"))};
}

pcp::http::ServletResult DeviceRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);
  const std::string device_id = capture_or_empty(request, "device_id");

  pcp::Json device;
  try {
    device = device_handler_->get_device(requester.user_id, device_id);
  } catch (const NotFoundError&) {
    throw NotFoundError("No device found");
  }
  if (device.is_null()) {
    throw NotFoundError("No device found");
  }

  // Поле last_seen_user_agent предназначено только для Admin API.
  if (device.is_object()) {
    device.erase("last_seen_user_agent");
  }

  return std::make_pair(HttpStatus::OK, std::move(device));
}

pcp::http::ServletResult DeviceRestServlet::on_DELETE(
    pcp::http::SynapseRequest& request) {
  return run_interactive_auth_handler([&]() -> pcp::http::ServletResult {
    const auto requester =
        authenticate_request(*auth_, request, /*allow_guest=*/false);
    const std::string device_id = capture_or_empty(request, "device_id");

    pcp::Json raw_body = pcp::Json::object();
    try {
      raw_body = pcp::http::parse_json_object_from_request(request);
    } catch (const SynapseError& e) {
      if (e.errcode == Codes::NOT_JSON) {
        // Обратная совместимость со старыми клиентами без JSON-тела.
        raw_body = pcp::Json::object();
      } else {
        throw;
      }
    }

    validate_optional_auth_field(raw_body);

    if (!requester.app_service_id.has_value()) {
      if (auth_delegation_enabled_) {
        throw UnrecognizedRequestError("Unrecognized request",
                                       HttpStatus::NOT_FOUND);
      }

      pcp::Json uia_body = pcp::Json::object();
      if (raw_body.contains("auth")) {
        uia_body["auth"] = raw_body["auth"];
      }

      (void)auth_handler_->validate_user_via_ui_auth(
          requester, request, uia_body, "remove a device from your account",
          /*can_skip_ui_auth=*/true);
    }

    device_handler_->delete_devices(requester.user_id, {device_id});
    return std::make_pair(HttpStatus::OK, pcp::Json::object());
  });
}

pcp::http::ServletResult DeviceRestServlet::on_PUT(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);
  const std::string device_id = capture_or_empty(request, "device_id");

  const pcp::Json raw_body = pcp::http::parse_json_object_from_request(request);
  std::optional<std::string> display_name;
  if (raw_body.contains("display_name") && !raw_body["display_name"].is_null()) {
    if (!raw_body["display_name"].is_string()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "'display_name' must be a string", Codes::BAD_JSON);
    }
    display_name = raw_body["display_name"].get<std::string>();
  }

  // MSC4190: сервисы приложений могут создавать устройства через PUT /devices/{deviceId}.
  if (requester.app_service_id.has_value()) {
    const bool created = device_handler_->upsert_device(
        requester.user_id, device_id, display_name);
    return std::make_pair(created ? HttpStatus::CREATED : HttpStatus::OK,
                          pcp::Json::object());
  }

  pcp::Json update_content = pcp::Json::object();
  if (display_name.has_value()) {
    update_content["display_name"] = *display_name;
  } else {
    update_content["display_name"] = nullptr;
  }

  device_handler_->update_device(requester.user_id, device_id, update_content);
  return std::make_pair(HttpStatus::OK, pcp::Json::object());
}

// ============================================================================
// DehydratedDeviceEventsServlet (synapse/rest/client/devices.py:239)
// ============================================================================

DehydratedDeviceEventsServlet::DehydratedDeviceEventsServlet(
    pcp::HomeServer& hs)
    : message_handler_(hs.get_device_message_handler()),
      auth_(hs.get_auth()),
      store_(hs.get_datastore()) {
  PATTERN = {pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
      "/org\\.matrix\\.msc3814\\.v1/dehydrated_device/(?P<device_id>[^/]*)/events$",
      {}, /*unstable=*/true, /*v1=*/false))};
}

pcp::http::ServletResult DehydratedDeviceEventsServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const std::string device_id = capture_or_empty(request, "device_id");

  const auto since_token = pcp::http::parse_string(request, "from");
  const std::int64_t limit = pcp::http::parse_integer_or(request, "limit", 100);

  const auto msgs = message_handler_->get_events_for_dehydrated_device(
      requester, device_id, since_token, limit);

  pcp::Json msgs_json = pcp::Json::object();
  msgs_json["events"] = msgs.events;
  if (msgs.limited) {
    msgs_json["next_batch"] = msgs.stream_id;
  }

  return std::make_pair(HttpStatus::OK, std::move(msgs_json));
}

pcp::http::ServletResult DehydratedDeviceEventsServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  // Устаревший POST-эндпоинт для обратной совместимости с ранним черновиком MSC3814.
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const std::string device_id = capture_or_empty(request, "device_id");

  const pcp::Json body = pcp::http::parse_json_object_from_request(request);
  std::optional<std::string> next_batch;
  if (body.contains("next_batch") && !body["next_batch"].is_null()) {
    if (!body["next_batch"].is_string()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "'next_batch' must be a string", Codes::BAD_JSON);
    }
    next_batch = body["next_batch"].get<std::string>();
  }

  const std::int64_t limit = pcp::http::parse_integer_or(request, "limit", 100);

  const auto msgs = message_handler_->get_events_for_dehydrated_device(
      requester, device_id, next_batch, limit);

  // Для обратной совместимости POST всегда возвращает next_batch.
  pcp::Json msgs_json = pcp::Json::object();
  msgs_json["events"] = msgs.events;
  msgs_json["next_batch"] = msgs.stream_id;

  return std::make_pair(HttpStatus::OK, std::move(msgs_json));
}

// ============================================================================
// DehydratedDeviceV2Servlet (synapse/rest/client/devices.py:323)
// ============================================================================

DehydratedDeviceV2Servlet::DehydratedDeviceV2Servlet(pcp::HomeServer& hs)
    : hs_(hs),
      auth_(hs.get_auth()),
      e2e_keys_handler_(hs.get_e2e_keys_handler()),
      device_handler_(hs.get_device_handler()) {
  PATTERN = {pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
      "/org\\.matrix\\.msc3814\\.v1/dehydrated_device$", {},
      /*unstable=*/true, /*v1=*/false))};
}

pcp::http::ServletResult DehydratedDeviceV2Servlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const auto dehydrated_device =
      device_handler_->get_dehydrated_device(requester.user_id);

  if (!dehydrated_device.has_value()) {
    throw NotFoundError("No dehydrated device available");
  }

  return std::make_pair(
      HttpStatus::OK,
      pcp::Json{{"device_id", dehydrated_device->first},
                {"device_data", dehydrated_device->second}});
}

pcp::http::ServletResult DehydratedDeviceV2Servlet::on_DELETE(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const auto dehydrated_device =
      device_handler_->get_dehydrated_device(requester.user_id);

  if (!dehydrated_device.has_value()) {
    throw NotFoundError("No dehydrated device available");
  }

  device_handler_->delete_dehydrated_device(requester.user_id,
                                            dehydrated_device->first);
  return std::make_pair(HttpStatus::OK,
                        pcp::Json{{"device_id", dehydrated_device->first}});
}

pcp::http::ServletResult DehydratedDeviceV2Servlet::on_PUT(
    pcp::http::SynapseRequest& request) {
  const pcp::Json submission =
      pcp::http::parse_json_object_from_request(request);

  // Валидация PutBody (device_data.algorithm, device_id, initial_device_display_name).
  if (!submission.contains("device_data") ||
      !submission["device_data"].is_object() ||
      !submission["device_data"].contains("algorithm") ||
      !submission["device_data"]["algorithm"].is_string()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "'device_data' must be an object containing string 'algorithm'",
        Codes::BAD_JSON);
  }
  if (!submission.contains("device_id") ||
      !submission["device_id"].is_string()) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "'device_id' must be a string", Codes::BAD_JSON);
  }
  std::optional<std::string> initial_display_name;
  if (submission.contains("initial_device_display_name") &&
      !submission["initial_device_display_name"].is_null()) {
    if (!submission["initial_device_display_name"].is_string()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "'initial_device_display_name' must be a string",
                         Codes::BAD_JSON);
    }
    initial_display_name =
        submission["initial_device_display_name"].get<std::string>();
  }

  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const std::string& user_id = requester.user_id;

  // При наличии прежнего dehydrated-устройства удаляем его перед сохранением нового.
  const auto old_dehydrated_device =
      device_handler_->get_dehydrated_device(user_id);
  if (old_dehydrated_device.has_value()) {
    device_handler_->delete_dehydrated_device(user_id,
                                              old_dehydrated_device->first);
  }

  if (!submission.contains("device_keys")) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Device key(s) not found, these must be provided.");
  }

  const std::string stored_device_id = device_handler_->store_dehydrated_device(
      user_id, submission["device_id"].get<std::string>(),
      submission["device_data"], initial_display_name, submission);

  return std::make_pair(HttpStatus::OK,
                        pcp::Json{{"device_id", stored_device_id}});
}

// ============================================================================
// KeyUploadServlet (synapse/rest/client/keys.py:60)
// ============================================================================

KeyUploadServlet::KeyUploadServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      e2e_keys_handler_(hs.get_e2e_keys_handler()),
      device_handler_(hs.get_device_handler()),
      clock_(&hs.get_clock()),
      store_(hs.get_datastore()) {
  PATTERN = {pcp::http::CompiledRoutePattern(
      pcp::api::client_pattern_string("/keys/upload$"))};
}

pcp::http::ServletResult KeyUploadServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);
  const std::string& user_id = requester.user_id;

  const pcp::Json body = pcp::http::parse_json_object_from_request(request);
  validate_key_upload_body(body);

  if (!requester.device_id.has_value()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "To upload keys, you must pass device_id when authenticating");
  }
  const std::string& device_id = *requester.device_id;

  if (body.contains("device_keys")) {
    const auto& dk = body["device_keys"];
    if (dk["user_id"].get<std::string>() != user_id) {
      throw SynapseError(
          HttpStatus::BAD_REQUEST,
          "Provided `user_id` in `device_keys` does not match that of the authenticated user",
          Codes::BAD_JSON);
    }
    if (dk["device_id"].get<std::string>() != device_id) {
      throw SynapseError(
          HttpStatus::BAD_REQUEST,
          "Provided `device_id` in `device_keys` does not match that of the authenticated user device",
          Codes::BAD_JSON);
    }
  }

  pcp::Json result =
      e2e_keys_handler_->upload_keys_for_user(user_id, device_id, body);
  return std::make_pair(HttpStatus::OK, std::move(result));
}

// ============================================================================
// KeyQueryServlet (synapse/rest/client/keys.py:292)
// ============================================================================

KeyQueryServlet::KeyQueryServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()), e2e_keys_handler_(hs.get_e2e_keys_handler()) {
  PATTERN = {pcp::http::CompiledRoutePattern(
      pcp::api::client_pattern_string("/keys/query$"))};
}

pcp::http::ServletResult KeyQueryServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);
  const std::int64_t timeout =
      pcp::http::parse_integer_or(request, "timeout", 10 * 1000);
  const pcp::Json body = pcp::http::parse_json_object_from_request(request);

  if (!body.contains("device_keys") || !body["device_keys"].is_object()) {
    throw InvalidAPICallError("'device_keys' must be a JSON object");
  }

  for (const auto& [target_user, device_list] : body["device_keys"].items()) {
    (void)target_user;
    if (!device_list.is_array() ||
        !std::all_of(device_list.begin(), device_list.end(),
                     [](const pcp::Json& v) { return v.is_string(); })) {
      throw InvalidAPICallError(
          "'device_keys' values must be a list of strings");
    }
  }

  pcp::Json result = e2e_keys_handler_->query_devices(
      body, timeout, requester.user_id, requester.device_id);
  return std::make_pair(HttpStatus::OK, std::move(result));
}

// ============================================================================
// KeyChangesServlet (synapse/rest/client/keys.py:360)
// ============================================================================

KeyChangesServlet::KeyChangesServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      device_handler_(hs.get_device_handler()),
      store_(hs.get_datastore()) {
  PATTERN = {pcp::http::CompiledRoutePattern(
      pcp::api::client_pattern_string("/keys/changes$"))};
}

pcp::http::ServletResult KeyChangesServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);

  const std::string from_token_string =
      pcp::http::parse_string_required(request, "from");
  pcp::logging::set_tag("from", from_token_string);

  // Параметр `to` считывается для трассировки, но игнорируется (как в upstream Synapse).
  const auto to_token_opt = pcp::http::parse_string(request, "to");
  pcp::logging::set_tag("to", to_token_opt.has_value() ? *to_token_opt : "None");

  const pcp::types::InstanceMapResolver* resolver =
      store_ ? store_->instance_map_resolver() : nullptr;
  const pcp::types::StreamToken from_token =
      resolver ? pcp::types::StreamToken::from_string(*resolver, from_token_string)
               : pcp::types::StreamToken::from_string(from_token_string);

  const auto device_list_updates =
      device_handler_->get_user_ids_changed(requester.user_id, from_token);

  pcp::Json changed = pcp::Json::array();
  for (const auto& u : device_list_updates.changed) {
    changed.push_back(u);
  }
  pcp::Json left = pcp::Json::array();
  for (const auto& u : device_list_updates.left) {
    left.push_back(u);
  }

  return std::make_pair(
      HttpStatus::OK,
      pcp::Json{{"changed", std::move(changed)}, {"left", std::move(left)}});
}

// ============================================================================
// OneTimeKeyServlet (synapse/rest/client/keys.py:407)
// ============================================================================

OneTimeKeyServlet::OneTimeKeyServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()), e2e_keys_handler_(hs.get_e2e_keys_handler()) {
  PATTERN = {pcp::http::CompiledRoutePattern(
      pcp::api::client_pattern_string("/keys/claim$"))};
}

pcp::http::ServletResult OneTimeKeyServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);
  const std::int64_t timeout =
      pcp::http::parse_integer_or(request, "timeout", 10 * 1000);
  const pcp::Json body = pcp::http::parse_json_object_from_request(request);

  // Формируем запрос с фиксированным количеством 1 на алгоритм для каждого устройства.
  pcp::handlers::OneTimeKeyClaimRequestMap query;
  if (body.contains("one_time_keys")) {
    const auto& otks = body["one_time_keys"];
    if (!otks.is_object()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "'one_time_keys' must be a JSON object",
                         Codes::BAD_JSON);
    }
    for (const auto& [target_user, devices_obj] : otks.items()) {
      if (!devices_obj.is_object()) {
        throw SynapseError(HttpStatus::BAD_REQUEST,
                           "'one_time_keys' entries must be JSON objects",
                           Codes::BAD_JSON);
      }
      for (const auto& [device_id, alg_val] : devices_obj.items()) {
        if (!alg_val.is_string()) {
          throw SynapseError(HttpStatus::BAD_REQUEST,
                             "'one_time_keys' algorithms must be strings",
                             Codes::BAD_JSON);
        }
        query[target_user][device_id] = {{alg_val.get<std::string>(), 1}};
      }
    }
  }

  pcp::Json result = e2e_keys_handler_->claim_one_time_keys(
      query, requester.user(), timeout,
      /*always_include_fallback_keys=*/false);
  return std::make_pair(HttpStatus::OK, std::move(result));
}

// ============================================================================
// UnstableOneTimeKeyServlet (synapse/rest/client/keys.py:451, MSC3983)
// ============================================================================

UnstableOneTimeKeyServlet::UnstableOneTimeKeyServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()), e2e_keys_handler_(hs.get_e2e_keys_handler()) {
  PATTERN = {pcp::http::CompiledRoutePattern(
      R"(^/_matrix/client/unstable/org\.matrix\.msc3983/keys/claim$)")};
}

pcp::http::ServletResult UnstableOneTimeKeyServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);
  const std::int64_t timeout =
      pcp::http::parse_integer_or(request, "timeout", 10 * 1000);
  const pcp::Json body = pcp::http::parse_json_object_from_request(request);

  // Подсчитываем запрошенное число ключей каждого алгоритма (эквивалент Counter).
  pcp::handlers::OneTimeKeyClaimRequestMap query;
  if (body.contains("one_time_keys")) {
    const auto& otks = body["one_time_keys"];
    if (!otks.is_object()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "'one_time_keys' must be a JSON object",
                         Codes::BAD_JSON);
    }
    for (const auto& [target_user, devices_obj] : otks.items()) {
      if (!devices_obj.is_object()) {
        throw SynapseError(HttpStatus::BAD_REQUEST,
                           "'one_time_keys' entries must be JSON objects",
                           Codes::BAD_JSON);
      }
      for (const auto& [device_id, alg_list] : devices_obj.items()) {
        if (!alg_list.is_array()) {
          throw SynapseError(
              HttpStatus::BAD_REQUEST,
              "'one_time_keys' algorithms must be a list of strings",
              Codes::BAD_JSON);
        }
        auto& counts = query[target_user][device_id];
        for (const auto& alg_val : alg_list) {
          if (!alg_val.is_string()) {
            throw SynapseError(
                HttpStatus::BAD_REQUEST,
                "'one_time_keys' algorithms must be a list of strings",
                Codes::BAD_JSON);
          }
          ++counts[alg_val.get<std::string>()];
        }
      }
    }
  }

  pcp::Json result = e2e_keys_handler_->claim_one_time_keys(
      query, requester.user(), timeout,
      /*always_include_fallback_keys=*/true);
  return std::make_pair(HttpStatus::OK, std::move(result));
}

// ============================================================================
// SigningKeyUploadServlet (synapse/rest/client/keys.py:499)
// ============================================================================

SigningKeyUploadServlet::SigningKeyUploadServlet(pcp::HomeServer& hs)
    : hs_(hs),
      auth_(hs.get_auth()),
      e2e_keys_handler_(hs.get_e2e_keys_handler()),
      auth_handler_(hs.get_auth_handler()) {
  PATTERN = {pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
      "/keys/device_signing/upload$", {"v3"}, /*unstable=*/true, /*v1=*/false))};
}

pcp::http::ServletResult SigningKeyUploadServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  return run_interactive_auth_handler([&]() -> pcp::http::ServletResult {
    const auto requester =
        authenticate_request(*auth_, request, /*allow_guest=*/false);
    const std::string& user_id = requester.user_id;

    const pcp::Json body = pcp::http::parse_json_object_from_request(request);
    // Валидируем только поле auth; сырой объект сохраняется целиком для UIAA.
    (void)pcp::http::validate_json_object<pcp::types::UserInteractiveAuthBody>(
        body);

    const auto [is_cross_signing_setup, master_key_updatable_without_uia] =
        e2e_keys_handler_->check_cross_signing_setup(user_id);

    // Повторная отправка идентичных ключей возвращает 200 {} без запроса UIAA.
    if (!e2e_keys_handler_->has_different_keys(user_id, body)) {
      return std::make_pair(HttpStatus::OK, pcp::Json::object());
    }

    // Первичная настройка кросс-подписи (MSC3967) и сервисы приложений (MSC4190)
    // не требуют UIAA; при повторной замене проверяем MAS или UIAA.
    if (is_cross_signing_setup && !requester.app_service_id.has_value()) {
      if (hs_.get_config().mas.enabled) {
        if (!master_key_updatable_without_uia) {
          auto* mas_auth = dynamic_cast<pcp::api::MasDelegatedAuth*>(auth_.get());
          std::string base_url = mas_auth ? mas_auth->account_management_url()
                                          : hs_.get_config().mas.endpoint;
          const std::string url =
              base_url + "?action=org.matrix.cross_signing_reset";

          throw InteractiveAuthIncompleteError(
              "dummy",
              pcp::Json{
                  {"session", "dummy"},
                  {"flows",
                   pcp::Json::array(
                       {pcp::Json{{"stages", pcp::Json::array({"m.oauth"})}},
                        pcp::Json{{"stages",
                                   pcp::Json::array(
                                       {"org.matrix.cross_signing_reset"})}}})},
                  {"params",
                   pcp::Json{
                       {"m.oauth", pcp::Json{{"url", url}}},
                       {"org.matrix.cross_signing_reset",
                        pcp::Json{{"url", url}}},
                   }},
                  {"msg",
                   "To reset your end-to-end encryption cross-signing "
                   "identity, you first need to approve it at " +
                       url + " and then try again."},
              });
        }
      } else {
        (void)auth_handler_->validate_user_via_ui_auth(
            requester, request, body,
            "reset the device signing key on your account",
            /*can_skip_ui_auth=*/false);
      }
    }

    pcp::Json result =
        e2e_keys_handler_->upload_signing_keys_for_user(user_id, body);
    return std::make_pair(HttpStatus::OK, std::move(result));
  });
}

// ============================================================================
// SignaturesUploadServlet (synapse/rest/client/keys.py:591)
// ============================================================================

SignaturesUploadServlet::SignaturesUploadServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()), e2e_keys_handler_(hs.get_e2e_keys_handler()) {
  PATTERN = {pcp::http::CompiledRoutePattern(
      pcp::api::client_pattern_string("/keys/signatures/upload$"))};
}

pcp::http::ServletResult SignaturesUploadServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);
  const pcp::Json body = pcp::http::parse_json_object_from_request(request);

  pcp::Json result = e2e_keys_handler_->upload_signatures_for_device_keys(
      requester.user_id, body);
  return std::make_pair(HttpStatus::OK, std::move(result));
}

// ============================================================================
// RoomKeysServlet (synapse/rest/client/room_keys.py:42)
// ============================================================================

RoomKeysServlet::RoomKeysServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      e2e_room_keys_handler_(hs.get_e2e_room_keys_handler()) {
  PATTERN = {pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
      "/room_keys/keys(/(?P<room_id>[^/]+))?(/(?P<session_id>[^/]+))?$"))};
}

pcp::http::ServletResult RoomKeysServlet::on_PUT(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const auto room_id = capture_optional(request, "room_id");
  const auto session_id = capture_optional(request, "session_id");

  pcp::Json body = pcp::http::parse_json_object_from_request(request);
  const std::string version =
      pcp::http::parse_string_required(request, "version");

  if (session_id.has_value()) {
    pcp::Json sessions = pcp::Json::object();
    sessions[*session_id] = std::move(body);
    body = pcp::Json{{"sessions", std::move(sessions)}};
  }

  if (room_id.has_value()) {
    pcp::Json rooms = pcp::Json::object();
    rooms[*room_id] = std::move(body);
    body = pcp::Json{{"rooms", std::move(rooms)}};
  }

  pcp::Json ret = e2e_room_keys_handler_->upload_room_keys(
      requester.user_id, version, body);
  return std::make_pair(HttpStatus::OK, std::move(ret));
}

pcp::http::ServletResult RoomKeysServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const auto room_id = capture_optional(request, "room_id");
  const auto session_id = capture_optional(request, "session_id");

  const std::string version =
      pcp::http::parse_string_required(request, "version");

  pcp::Json room_keys = e2e_room_keys_handler_->get_room_keys(
      requester.user_id, version, room_id, session_id);

  // Преобразуем результат к формату, соответствующему глубине запрошенного пути.
  if (session_id.has_value()) {
    if (!room_keys.contains("rooms") || !room_keys["rooms"].is_object() ||
        room_keys["rooms"].empty()) {
      throw NotFoundError("No room_keys found");
    }
    room_keys = room_keys["rooms"][*room_id]["sessions"][*session_id];
  } else if (room_id.has_value()) {
    if (!room_keys.contains("rooms") || !room_keys["rooms"].is_object() ||
        room_keys["rooms"].empty()) {
      room_keys = pcp::Json{{"sessions", pcp::Json::object()}};
    } else {
      room_keys = room_keys["rooms"][*room_id];
    }
  }

  return std::make_pair(HttpStatus::OK, std::move(room_keys));
}

pcp::http::ServletResult RoomKeysServlet::on_DELETE(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const auto room_id = capture_optional(request, "room_id");
  const auto session_id = capture_optional(request, "session_id");

  const std::string version =
      pcp::http::parse_string_required(request, "version");

  pcp::Json ret = e2e_room_keys_handler_->delete_room_keys(
      requester.user_id, version, room_id, session_id);
  return std::make_pair(HttpStatus::OK, std::move(ret));
}

// ============================================================================
// RoomKeysNewVersionServlet (synapse/rest/client/room_keys.py:261)
// ============================================================================

RoomKeysNewVersionServlet::RoomKeysNewVersionServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      e2e_room_keys_handler_(hs.get_e2e_room_keys_handler()) {
  PATTERN = {pcp::http::CompiledRoutePattern(
      pcp::api::client_pattern_string("/room_keys/version$"))};
}

pcp::http::ServletResult RoomKeysNewVersionServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);

  try {
    pcp::Json info = e2e_room_keys_handler_->get_version_info(requester.user_id);
    return std::make_pair(HttpStatus::OK, std::move(info));
  } catch (const SynapseError& e) {
    if (e.code == HttpStatus::NOT_FOUND) {
      throw SynapseError(HttpStatus::NOT_FOUND, "No backup found",
                         Codes::NOT_FOUND);
    }
    throw;
  }
}

pcp::http::ServletResult RoomKeysNewVersionServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const pcp::Json info = pcp::http::parse_json_object_from_request(request);

  const std::string new_version =
      e2e_room_keys_handler_->create_version(requester.user_id, info);
  return std::make_pair(HttpStatus::OK, pcp::Json{{"version", new_version}});
}

// ============================================================================
// RoomKeysVersionServlet (synapse/rest/client/room_keys.py:337)
// ============================================================================

RoomKeysVersionServlet::RoomKeysVersionServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      e2e_room_keys_handler_(hs.get_e2e_room_keys_handler()) {
  PATTERN = {pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
      "/room_keys/version/(?P<version>[^/]+)$"))};
}

pcp::http::ServletResult RoomKeysVersionServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const std::string version = capture_or_empty(request, "version");

  try {
    pcp::Json info =
        e2e_room_keys_handler_->get_version_info(requester.user_id, version);
    return std::make_pair(HttpStatus::OK, std::move(info));
  } catch (const SynapseError& e) {
    if (e.code == HttpStatus::NOT_FOUND) {
      throw SynapseError(HttpStatus::NOT_FOUND, "No backup found",
                         Codes::NOT_FOUND);
    }
    throw;
  }
}

pcp::http::ServletResult RoomKeysVersionServlet::on_DELETE(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const std::string version = capture_or_empty(request, "version");

  e2e_room_keys_handler_->delete_version(requester.user_id, version);
  return std::make_pair(HttpStatus::OK, pcp::Json::object());
}

pcp::http::ServletResult RoomKeysVersionServlet::on_PUT(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const std::string version = capture_or_empty(request, "version");
  pcp::Json info = pcp::http::parse_json_object_from_request(request);

  (void)e2e_room_keys_handler_->update_version(requester.user_id, version,
                                               std::move(info));
  return std::make_pair(HttpStatus::OK, pcp::Json::object());
}

// ============================================================================
// SendToDeviceRestServlet (synapse/rest/client/sendtodevice.py:41)
// ============================================================================

SendToDeviceRestServlet::SendToDeviceRestServlet(pcp::HomeServer& hs)
    : hs_(hs),
      auth_(hs.get_auth()),
      txns_(hs),
      device_message_handler_(hs.get_device_message_handler()) {
  PATTERN = {pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
      "/sendToDevice/(?P<message_type>[^/]*)/(?P<txn_id>[^/]*)$"))};
}

pcp::http::ServletResult SendToDeviceRestServlet::on_PUT(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);
  const std::string message_type = capture_or_empty(request, "message_type");
  const std::string txn_id = capture_or_empty(request, "txn_id");

  pcp::logging::set_tag("txn_id", txn_id);

  return txns_.fetch_or_execute_request(
      request, requester, [this, &request, &requester, &message_type]() {
        return handle_put(request, requester, message_type);
      });
}

std::pair<int, pcp::Json> SendToDeviceRestServlet::handle_put(
    pcp::http::SynapseRequest& request,
    const pcp::types::Requester& requester,
    const std::string& message_type) {
  const pcp::Json content = pcp::http::parse_json_object_from_request(request);
  pcp::http::assert_params_in_dict(content, {"messages"});

  device_message_handler_->send_device_message(requester, message_type,
                                               content["messages"]);
  return std::make_pair(HttpStatus::OK, pcp::Json::object());
}

// ============================================================================
// Функции регистрации сервлетов
// ============================================================================

void register_devices_servlets(pcp::HomeServer& hs,
                               pcp::http::JsonResource& http_server) {
  const bool auth_delegated = hs.get_config().mas.enabled;
  if (!auth_delegated) {
    std::make_shared<DeleteDevicesRestServlet>(hs)->register_servlet(
        http_server);
  }
  std::make_shared<DevicesRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<DeviceRestServlet>(hs)->register_servlet(http_server);

  if (hs.get_config().experimental.msc3814_enabled) {
    std::make_shared<DehydratedDeviceV2Servlet>(hs)->register_servlet(
        http_server);
    std::make_shared<DehydratedDeviceEventsServlet>(hs)->register_servlet(
        http_server);
  }
}

void register_keys_servlets(pcp::HomeServer& hs,
                            pcp::http::JsonResource& http_server) {
  std::make_shared<KeyUploadServlet>(hs)->register_servlet(http_server);
  std::make_shared<KeyQueryServlet>(hs)->register_servlet(http_server);
  std::make_shared<KeyChangesServlet>(hs)->register_servlet(http_server);
  std::make_shared<OneTimeKeyServlet>(hs)->register_servlet(http_server);
  if (hs.get_config().experimental.msc3983_appservice_otk_claims) {
    std::make_shared<UnstableOneTimeKeyServlet>(hs)->register_servlet(
        http_server);
  }
  std::make_shared<SigningKeyUploadServlet>(hs)->register_servlet(http_server);
  std::make_shared<SignaturesUploadServlet>(hs)->register_servlet(http_server);
}

void register_room_keys_servlets(pcp::HomeServer& hs,
                                 pcp::http::JsonResource& http_server) {
  std::make_shared<RoomKeysServlet>(hs)->register_servlet(http_server);
  std::make_shared<RoomKeysVersionServlet>(hs)->register_servlet(http_server);
  std::make_shared<RoomKeysNewVersionServlet>(hs)->register_servlet(
      http_server);
}

void register_sendtodevice_servlets(pcp::HomeServer& hs,
                                    pcp::http::JsonResource& http_server) {
  std::make_shared<SendToDeviceRestServlet>(hs)->register_servlet(http_server);
}

void register_e2ee_devices_servlets(pcp::HomeServer& hs,
                                    pcp::http::JsonResource& http_server) {
  register_devices_servlets(hs, http_server);
  register_keys_servlets(hs, http_server);
  register_room_keys_servlets(hs, http_server);
  register_sendtodevice_servlets(hs, http_server);
}

}  // namespace pcp::rest::client
