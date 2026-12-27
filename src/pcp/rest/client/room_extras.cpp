#include "pcp/rest/client/room_extras.hpp"
#include "pcp/rest/client/room.hpp"

#include "pcp/api/room_versions.hpp"
#include "pcp/api/urls.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/event_auth.hpp"
#include "pcp/events/event.hpp"
#include "pcp/events/utils.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/server.hpp"
#include "pcp/storage/controllers/controllers.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/msc_stores.hpp"
#include "pcp/storage/databases/main/relations.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/streams/events.hpp"
#include "pcp/util/stringutils.hpp"

// Фиксированный порядок подключения обработчиков с устранением коллизий
// одноимённых констант в pcp::handlers (аналогично src/pcp/server.cpp).
#include "pcp/handlers/admin_misc.hpp"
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

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <exception>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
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

// Проверяет, является ли последовательность байтов корректной UTF-8 строкой
// (для проверки декодированных токенов base64 в mutual_rooms.py).
[[nodiscard]] bool is_valid_utf8(std::string_view data) noexcept {
  const auto* bytes = reinterpret_cast<const unsigned char*>(data.data());
  const std::size_t len = data.size();
  std::size_t i = 0;
  while (i < len) {
    const unsigned char b0 = bytes[i];
    if (b0 <= 0x7FU) {
      ++i;
      continue;
    }
    if (b0 >= 0xC2U && b0 <= 0xDFU) {
      if (i + 1 >= len) return false;
      const unsigned char b1 = bytes[i + 1];
      if ((b1 & 0xC0U) != 0x80U) return false;
      i += 2;
      continue;
    }
    if (b0 >= 0xE0U && b0 <= 0xEFU) {
      if (i + 2 >= len) return false;
      const unsigned char b1 = bytes[i + 1];
      const unsigned char b2 = bytes[i + 2];
      if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U) return false;
      if (b0 == 0xE0U && b1 < 0xA0U) return false;  // overlong
      if (b0 == 0xEDU && b1 >= 0xA0U) return false;  // UTF-16 surrogates
      i += 3;
      continue;
    }
    if (b0 >= 0xF0U && b0 <= 0xF4U) {
      if (i + 3 >= len) return false;
      const unsigned char b1 = bytes[i + 1];
      const unsigned char b2 = bytes[i + 2];
      const unsigned char b3 = bytes[i + 3];
      if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U ||
          (b3 & 0xC0U) != 0x80U) {
        return false;
      }
      if (b0 == 0xF0U && b1 < 0x90U) return false;  // overlong
      if (b0 == 0xF4U && b1 >= 0x90U) return false;  // > U+10FFFF
      i += 4;
      continue;
    }
    return false;
  }
  return true;
}

// Строго разбирает десятичное целое число (аналог Python int(s) с обрезкой пробелов).
[[nodiscard]] std::optional<std::int64_t> parse_python_int(
    std::string_view input) noexcept {
  std::size_t start = 0;
  std::size_t end = input.size();
  while (start < end &&
         (input[start] == ' ' || input[start] == '\t' || input[start] == '\r' ||
          input[start] == '\n')) {
    ++start;
  }
  while (end > start &&
         (input[end - 1] == ' ' || input[end - 1] == '\t' ||
          input[end - 1] == '\r' || input[end - 1] == '\n')) {
    --end;
  }
  if (start == end) {
    return std::nullopt;
  }
  std::string_view trimmed = input.substr(start, end - start);
  if (trimmed.front() == '+') {
    trimmed.remove_prefix(1);
    if (trimmed.empty() || trimmed.front() == '-' || trimmed.front() == '+') {
      return std::nullopt;
    }
  }
  std::int64_t value = 0;
  const char* begin_ptr = trimmed.data();
  const char* end_ptr = trimmed.data() + trimmed.size();
  const auto [ptr, ec] = std::from_chars(begin_ptr, end_ptr, value);
  if (ec != std::errc{} || ptr != end_ptr) {
    return std::nullopt;
  }
  return value;
}

// Разбирает опциональные сегменты relation_type и event_type пути
// `/rooms/<room_id>/relations/<parent_id>[/<relation_type>[/<event_type>]]`,
// различая отсутствие опциональной группы (nullopt) от явно переданного пустого сегмента.
[[nodiscard]] std::pair<std::optional<std::string>, std::optional<std::string>>
extract_optional_relation_segments(const pcp::http::SynapseRequest& request) {
  std::optional<std::string> relation_type;
  std::optional<std::string> event_type;

  const std::string_view path = request.path;
  constexpr std::string_view kMarker = "/relations/";
  const std::size_t marker_pos = path.find(kMarker);
  if (marker_pos == std::string_view::npos) {
    return {relation_type, event_type};
  }

  const std::size_t after_marker = marker_pos + kMarker.size();
  const std::size_t rel_slash = path.find('/', after_marker);
  if (rel_slash == std::string_view::npos) {
    return {relation_type, event_type};
  }

  relation_type = capture_or_empty(request, "relation_type");

  const std::size_t ev_slash = path.find('/', rel_slash + 1);
  if (ev_slash != std::string_view::npos) {
    event_type = capture_or_empty(request, "event_type");
  }

  return {std::move(relation_type), std::move(event_type)};
}

// Разбирает JSON-значение для action в UpdateDelayedEventServlet,
// воспроизводя Python `str(body["action"])`.
[[nodiscard]] std::string json_value_to_python_str(const pcp::Json& val) {
  if (val.is_string()) {
    return val.get<std::string>();
  }
  if (val.is_null()) {
    return "None";
  }
  if (val.is_boolean()) {
    return val.get<bool>() ? "True" : "False";
  }
  return val.dump();
}

// Парсинг строгого строкового поля `reason` (Pydantic StrictStr в RequestBodyModel).
[[nodiscard]] std::string parse_strict_reason_field(const pcp::Json& j) {
  if (!j.is_object()) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "Content must be a JSON object.",
                                 pcp::api::Codes::BAD_JSON);
  }
  const auto it = j.find("reason");
  if (it == j.end()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Missing required field 'reason'",
        pcp::api::Codes::BAD_JSON);
  }
  if (!it->is_string()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Field 'reason' must be a string",
        pcp::api::Codes::BAD_JSON);
  }
  return it->get<std::string>();
}

}  // namespace

// ============================================================================
// Общие вспомогательные функции клиентских REST-сервлетов
// ============================================================================

pcp::types::Requester auth_requester_to_types_requester(
    const pcp::api::AuthRequester& auth_req) {
  pcp::types::StrCollection scope_vec(auth_req.scope.begin(),
                                      auth_req.scope.end());
  std::optional<std::string> auth_entity;
  if (!auth_req.authenticated_entity.empty()) {
    auth_entity = auth_req.authenticated_entity;
  }
  return pcp::types::create_requester(auth_req.user_id,
                                      auth_req.access_token_id,
                                      auth_req.is_guest,
                                      scope_vec,
                                      auth_req.shadow_banned,
                                      auth_req.device_id,
                                      auth_req.app_service_id,
                                      std::move(auth_entity));
}

pcp::api::AuthRequester types_requester_to_auth_requester(
    const pcp::types::Requester& requester) {
  std::unordered_set<std::string> scope_set(requester.scope.begin(),
                                            requester.scope.end());
  std::optional<std::string> auth_entity;
  if (!requester.authenticated_entity.empty()) {
    auth_entity = requester.authenticated_entity;
  }
  return pcp::api::create_auth_requester(requester.user_id,
                                         requester.access_token_id,
                                         requester.is_guest,
                                         std::move(scope_set),
                                         requester.shadow_banned,
                                         requester.device_id,
                                         requester.app_service_id,
                                         std::move(auth_entity));
}

pcp::types::Requester authenticate_request(
    pcp::api::BaseAuth& auth,
    pcp::http::SynapseRequest& request,
    bool allow_guest,
    bool allow_expired,
    bool allow_locked) {
  pcp::api::AuthHttpRequest auth_req = request.to_auth_http_request();
  const pcp::api::AuthRequester raw =
      auth.get_user_by_req(auth_req, allow_guest, allow_expired, allow_locked);
  pcp::types::Requester requester = auth_requester_to_types_requester(raw);
  if (std::holds_alternative<std::monostate>(request.get_requester())) {
    request.set_requester(requester);
  }
  return requester;
}

std::optional<pcp::types::Requester> authenticate_optional_request(
    pcp::api::BaseAuth& auth,
    pcp::http::SynapseRequest& request,
    bool allow_guest,
    bool allow_expired,
    bool allow_locked) {
  try {
    return authenticate_request(
        auth, request, allow_guest, allow_expired, allow_locked);
  } catch (const pcp::api::MissingClientTokenError&) {
    return std::nullopt;
  }
}

std::vector<pcp::http::CompiledRoutePattern> make_client_route_patterns(
    std::string_view path_regex,
    const std::vector<std::string_view>& releases,
    bool unstable,
    bool v1) {
  return {pcp::http::CompiledRoutePattern(
      pcp::api::client_pattern_string(path_regex, releases, unstable, v1))};
}

// ============================================================================
// 1. RoomHttpTransactionCache (synapse/rest/client/transactions.py)
// ============================================================================

std::size_t TransactionKeyHash::operator()(
    const TransactionKey& key) const noexcept {
  std::size_t seed = std::hash<std::string>{}(key.path);
  auto combine = [&seed](std::size_t h) noexcept {
    seed ^= h + 0x9e3779b97f4a7c15ULL + (seed << 6U) + (seed >> 2U);
  };
  combine(std::hash<std::string>{}(key.kind));
  combine(std::hash<std::string>{}(key.primary_id));
  combine(std::hash<std::string>{}(key.secondary_id));
  combine(std::hash<std::int64_t>{}(key.token_id));
  return seed;
}

RoomHttpTransactionCache::RoomHttpTransactionCache(pcp::HomeServer& hs)
    : hs_(hs),
      clock_(hs.get_clock()),
      alive_(std::make_shared<std::atomic<bool>>(true)) {
  // Периодическая очистка каждые 30 минут: записи существуют минимум 30 и
  // максимум 60 минут (точное соответствие transactions.py:58-60).
  std::weak_ptr<std::atomic<bool>> weak_alive = alive_;
  cleanup_loop_ = clock_.looping_call(
      [this, weak_alive]() {
        if (auto flag = weak_alive.lock()) {
          if (flag->load(std::memory_order_acquire)) {
            this->cleanup();
          }
        }
      },
      CLEANUP_PERIOD.as_secs());
}

RoomHttpTransactionCache::~RoomHttpTransactionCache() {
  if (alive_) {
    alive_->store(false, std::memory_order_release);
  }
  if (cleanup_loop_) {
    cleanup_loop_->stop();
  }
}

TransactionKey RoomHttpTransactionCache::get_transaction_key(
    const pcp::http::SynapseRequest& request,
    const pcp::types::Requester& requester) const {
  const std::string& path = request.path;

  if (requester.is_guest) {
    if (requester.user_id.empty()) {
      throw std::logic_error("Guest requester must have a user ID set");
    }
    return TransactionKey{path, "guest", requester.user_id, "", 0};
  }

  if (requester.app_service_id.has_value()) {
    return TransactionKey{path, "appservice", *requester.app_service_id, "", 0};
  }

  // MSC3970: для обычных пользователей ключ состоит из user_id и device_id.
  if (requester.device_id.has_value() && !requester.device_id->empty()) {
    if (requester.user_id.empty()) {
      throw std::logic_error("Requester must have a user");
    }
    return TransactionKey{
        path, "user", requester.user_id, *requester.device_id, 0};
  }

  // Токены без device_id (например, выпущенные через Admin API) — используем access_token_id.
  if (!requester.access_token_id.has_value()) {
    throw std::logic_error("Requester must have an access_token_id");
  }
  return TransactionKey{
      path, "user_admin", "", "", *requester.access_token_id};
}

std::pair<int, pcp::Json> RoomHttpTransactionCache::fetch_or_execute_request(
    const pcp::http::SynapseRequest& request,
    const pcp::types::Requester& requester,
    std::function<std::pair<int, pcp::Json>()> fn) {
  const TransactionKey txn_key = get_transaction_key(request, requester);

  std::shared_ptr<TransactionEntry> existing_entry;
  std::shared_ptr<TransactionEntry> owned_entry;
  std::promise<std::pair<int, pcp::Json>> promise;

  {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = transactions_.find(txn_key);
    if (it != transactions_.end()) {
      existing_entry = it->second;
    } else {
      owned_entry = std::make_shared<TransactionEntry>();
      owned_entry->future = promise.get_future().share();
      owned_entry->timestamp_ms = clock_.time_msec();
      transactions_.emplace(txn_key, owned_entry);
    }
  }

  if (existing_entry) {
    return existing_entry->future.get();
  }

  try {
    std::pair<int, pcp::Json> result = fn();
    promise.set_value(result);
    return result;
  } catch (...) {
    const std::exception_ptr ex = std::current_exception();
    {
      // При ошибке удаляем запись из кэша, чтобы не кэшировать временные сбои
      // (например, ошибки ограничения частоты запросов).
      std::lock_guard<std::mutex> lock(mutex_);
      const auto it = transactions_.find(txn_key);
      if (it != transactions_.end() && it->second == owned_entry) {
        transactions_.erase(it);
      }
    }
    promise.set_exception(ex);
    std::rethrow_exception(ex);
  }
}

void RoomHttpTransactionCache::cleanup() {
  const std::int64_t now = clock_.time_msec();
  const std::int64_t period_ms = CLEANUP_PERIOD.as_millis();
  std::lock_guard<std::mutex> lock(mutex_);
  for (auto it = transactions_.begin(); it != transactions_.end();) {
    if (now > (it->second->timestamp_ms + period_ms)) {
      it = transactions_.erase(it);
    } else {
      ++it;
    }
  }
}

std::size_t RoomHttpTransactionCache::size() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return transactions_.size();
}

// ============================================================================
// 2. AppserviceRoomMembershipRestServlet (synapse/rest/client/room_membership.py)
// ============================================================================

AppserviceRoomMembershipRestServlet::AppserviceRoomMembershipRestServlet(
    pcp::HomeServer& hs)
    : hs_(hs),
      auth_(hs.get_auth()),
      store_(hs.get_datastore()),
      storage_controllers_(hs.get_storage_controllers()) {
  PATTERN = make_client_route_patterns(
      R"(/io\.element\.msc4502/rooms/(?P<room_id>[^/]*)/is_joined$)",
      /*releases=*/{},
      /*unstable=*/true,
      /*v1=*/false);
}

pcp::http::ServletResult AppserviceRoomMembershipRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string room_id = capture_or_empty(request, "room_id");

  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  auth_->assert_requester_has_scope(
      types_requester_to_auth_requester(requester),
      pcp::api::AppServiceScopes::QUERY_ROOM_MEMBERSHIP);

  if (!pcp::types::RoomID::is_valid(room_id)) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "Invalid room ID",
                                 pcp::api::Codes::INVALID_PARAM);
  }

  const auto mxid = pcp::http::parse_string(request, "mxid");
  const auto server_name = pcp::http::parse_string(request, "server_name");

  if (mxid.has_value() == server_name.has_value()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Exactly one of 'mxid' or 'server_name' query parameters must be given",
        pcp::api::Codes::MISSING_PARAM);
  }

  bool joined = false;
  if (mxid.has_value()) {
    if (!pcp::types::UserID::is_valid(*mxid)) {
      throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                   "Invalid MXID: " + *mxid,
                                   pcp::api::Codes::INVALID_PARAM);
    }
    if (hs_.is_mine_id(*mxid)) {
      joined = store_->roommember->check_local_user_in_room(*mxid, room_id);
    } else {
      const auto event = storage_controllers_->state->get_current_state_event(
          room_id, std::string(pcp::api::EventTypes::Member), *mxid);
      if (event != nullptr && event->content().is_object()) {
        const auto mit = event->content().find("membership");
        joined = (mit != event->content().end() && mit->is_string() &&
                  mit->get_ref<const std::string&>() ==
                      pcp::api::Membership::JOIN);
      }
    }
  } else {
    try {
      (void)pcp::util::parse_and_validate_server_name(*server_name);
    } catch (const std::invalid_argument&) {
      throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                   "Invalid server name: " + *server_name,
                                   pcp::api::Codes::INVALID_PARAM);
    }
    joined = store_->roommember->is_host_joined(room_id, *server_name);
  }

  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json{{"joined", joined}});
}

// ============================================================================
// 3. RoomUpgradeRestServlet (synapse/rest/client/room_upgrade_rest_servlet.py)
// ============================================================================

RoomUpgradeRestServlet::RoomUpgradeRestServlet(pcp::HomeServer& hs)
    : hs_(hs),
      room_creation_handler_(hs.get_room_creation_handler()),
      auth_(hs.get_auth()),
      worker_lock_handler_(hs.get_worker_locks_handler()) {
  PATTERN = make_client_route_patterns("/rooms/(?P<room_id>[^/]*)/upgrade$");
}

pcp::http::ServletResult RoomUpgradeRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const std::string room_id = capture_or_empty(request, "room_id");

  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);

  const pcp::Json content = pcp::http::parse_json_object_from_request(request);
  pcp::http::assert_params_in_dict(content, {"new_version"});

  std::optional<pcp::api::RoomVersion> new_version;
  if (content["new_version"].is_string()) {
    new_version = pcp::api::KNOWN_ROOM_VERSIONS.get(
        content["new_version"].get_ref<const std::string&>());
  }
  if (!new_version.has_value()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Your homeserver does not support this room version",
        pcp::api::Codes::UNSUPPORTED_ROOM_VERSION);
  }

  std::optional<std::vector<std::string>> additional_creators;
  if (new_version->msc4289_creator_power_enabled) {
    const auto it = content.find("additional_creators");
    if (it != content.end() && !it->is_null()) {
      pcp::check_valid_additional_creators(*it);
      std::vector<std::string> creators;
      creators.reserve(it->size());
      for (const auto& item : *it) {
        creators.push_back(item.get<std::string>());
      }
      additional_creators = std::move(creators);
    }
  }

  std::string new_room_id;
  try {
    auto lock_guard = worker_lock_handler_->acquire_read_write_lock(
        std::string(pcp::federation::NEW_EVENT_DURING_PURGE_LOCK_NAME),
        room_id,
        /*write=*/false);
    new_room_id = room_creation_handler_->upgrade_room(
        requester, room_id, *new_version, additional_creators);
  } catch (const pcp::api::ShadowBanError&) {
    // Генерируем случайный идентификатор комнаты для теневого бана.
    new_room_id = pcp::util::random_string(18);
  }

  return std::make_pair(pcp::api::HttpStatus::OK,
                        pcp::Json{{"replacement_room", std::move(new_room_id)}});
}

// ============================================================================
// 4. KnockRoomAliasServlet (synapse/rest/client/knock.py)
// ============================================================================

KnockRoomAliasServlet::KnockRoomAliasServlet(pcp::HomeServer& hs)
    : room_member_handler_(hs.get_room_member_handler()),
      auth_(hs.get_auth()) {
  PATTERN = make_client_route_patterns("/knock/(?P<room_identifier>[^/]*)$");
}

pcp::http::ServletResult KnockRoomAliasServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const std::string room_identifier =
      capture_or_empty(request, "room_identifier");

  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);

  const pcp::Json content = pcp::http::parse_json_object_from_request(request);
  std::optional<pcp::Json> event_content;
  if (const auto it = content.find("reason"); it != content.end()) {
    event_content = pcp::Json{{"reason", *it}};
  }

  std::string room_id;
  std::vector<std::string> remote_room_hosts;

  if (pcp::types::RoomID::is_valid(room_identifier)) {
    room_id = room_identifier;
    // Предпочитаем `via` вместо устаревшего `server_name` (MSC4156).
    auto hosts = pcp::http::parse_strings_from_args(
        request.query_params, "via", std::nullopt, /*required=*/false);
    if (!hosts.has_value()) {
      hosts = pcp::http::parse_strings_from_args(
          request.query_params, "server_name", std::nullopt, /*required=*/false);
    }
    if (hosts.has_value()) {
      remote_room_hosts = std::move(*hosts);
    }
  } else if (pcp::types::RoomAlias::is_valid(room_identifier)) {
    const auto room_alias = pcp::types::RoomAlias::from_string(room_identifier);
    auto [room_id_obj, hosts] =
        room_member_handler_->lookup_room_alias(room_alias);
    room_id = room_id_obj.to_string();
    remote_room_hosts = std::move(hosts);
  } else {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        room_identifier + " was not legal room ID or room alias");
  }

  (void)room_member_handler_->update_membership(
      requester,
      requester.user(),
      room_id,
      std::string(pcp::api::Membership::KNOCK),
      /*txn_id=*/std::nullopt,
      std::move(remote_room_hosts),
      /*third_party_signed=*/std::nullopt,
      /*ratelimit=*/true,
      event_content);

  return std::make_pair(pcp::api::HttpStatus::OK,
                        pcp::Json{{"room_id", std::move(room_id)}});
}

// ============================================================================
// 5. EventStreamRestServlet & EventRestServlet (synapse/rest/client/events.py)
// ============================================================================

EventStreamRestServlet::EventStreamRestServlet(pcp::HomeServer& hs)
    : event_stream_handler_(hs.get_event_stream_handler()),
      auth_(hs.get_auth()),
      store_(hs.get_datastore()) {
  PATTERN = make_client_route_patterns(
      "/events$", /*releases=*/{"r0", "v3"}, /*unstable=*/true, /*v1=*/true);
}

pcp::http::ServletResult EventStreamRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);

  if (requester.is_guest && !request.has_arg("room_id")) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "Guest users must specify room_id param");
  }
  const auto room_id = pcp::http::parse_string(request, "room_id");

  const auto pagin_config =
      pcp::streams::PaginationConfig::from_request(*store_, request, 10);

  std::int64_t timeout = DEFAULT_LONGPOLL_TIME_MS;
  if (const auto it = request.query_params.find("timeout");
      it != request.query_params.end() && !it->second.empty()) {
    const auto parsed = parse_python_int(it->second.front());
    if (!parsed.has_value()) {
      throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                   "timeout must be in milliseconds.");
    }
    timeout = *parsed;
  }

  const bool as_client_event = !request.has_arg("raw");

  pcp::Json chunk = event_stream_handler_->get_stream(
      requester,
      pagin_config,
      timeout,
      as_client_event,
      /*affect_presence=*/!requester.is_guest,
      room_id);

  return std::make_pair(pcp::api::HttpStatus::OK, std::move(chunk));
}

EventRestServlet::EventRestServlet(pcp::HomeServer& hs)
    : clock_(hs.get_clock()),
      event_handler_(hs.get_event_handler()),
      auth_(hs.get_auth()),
      event_serializer_(hs.get_event_client_serializer()) {
  PATTERN = make_client_route_patterns("/events/(?P<event_id>[^/]*)$",
                                       /*releases=*/{"r0", "v3"},
                                       /*unstable=*/true,
                                       /*v1=*/true);
}

pcp::http::ServletResult EventRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string event_id = capture_or_empty(request, "event_id");

  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);

  const auto event =
      event_handler_->get_event(requester.user(), std::nullopt, event_id);

  if (event.has_value()) {
    const auto config = event_serializer_->create_config(
        /*as_client_event=*/true,
        pcp::events::EventFormat::ClientV1,
        requester);
    pcp::Json result = event_serializer_->serialize_event(
        *event, clock_.time_msec(), config);
    return std::make_pair(pcp::api::HttpStatus::OK, std::move(result));
  }

  return std::make_pair(pcp::api::HttpStatus::NOT_FOUND,
                        pcp::Json("Event not found."));
}

// ============================================================================
// 6. RelationPaginationServlet & ThreadsServlet (synapse/rest/client/relations.py)
// ============================================================================

RelationPaginationServlet::RelationPaginationServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      store_(hs.get_datastore()),
      relations_handler_(hs.get_relations_handler()) {
  PATTERN = make_client_route_patterns(
      "/rooms/(?P<room_id>[^/]*)/relations/(?P<parent_id>[^/]*)"
      "(/(?P<relation_type>[^/]*)(/(?P<event_type>[^/]*))?)?$",
      /*releases=*/{"v1"},
      /*unstable=*/true,
      /*v1=*/false);
}

pcp::http::ServletResult RelationPaginationServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string room_id = capture_or_empty(request, "room_id");
  const std::string parent_id = capture_or_empty(request, "parent_id");
  auto [relation_type, event_type] =
      extract_optional_relation_segments(request);

  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);

  const auto pagination_config = pcp::streams::PaginationConfig::from_request(
      *store_, request, /*default_limit=*/5, pcp::api::Direction::BACKWARDS);

  const bool recurse =
      pcp::http::parse_boolean_or(request, "recurse", false) ||
      pcp::http::parse_boolean_or(
          request, "org.matrix.msc3981.recurse", false);

  // Нестабильная версия API возвращает дополнительное поле original_event
  // для обратной совместимости (synapse#12930).
  const bool include_original_event =
      request.path.starts_with("/_matrix/client/unstable/");

  pcp::Json result = relations_handler_->get_relations(
      requester,
      parent_id,
      room_id,
      pagination_config,
      recurse,
      include_original_event,
      relation_type,
      event_type);

  return std::make_pair(pcp::api::HttpStatus::OK, std::move(result));
}

ThreadsServlet::ThreadsServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      store_(hs.get_datastore()),
      relations_handler_(hs.get_relations_handler()) {
  PATTERN = {pcp::http::CompiledRoutePattern(
      "^/_matrix/client/v1/rooms/(?P<room_id>[^/]*)/threads$")};
}

pcp::http::ServletResult ThreadsServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string room_id = capture_or_empty(request, "room_id");

  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);

  const std::int64_t limit = pcp::http::parse_integer_or(request, "limit", 5);
  const auto from_token_str = pcp::http::parse_string(request, "from");

  const std::vector<std::string> allowed_include = {
      std::string(pcp::handlers::threads_list_include_to_string(
          pcp::handlers::ThreadsListInclude::all)),
      std::string(pcp::handlers::threads_list_include_to_string(
          pcp::handlers::ThreadsListInclude::participated)),
  };
  const std::string include_str = pcp::http::parse_string_or(
      request,
      "include",
      std::string(pcp::handlers::threads_list_include_to_string(
          pcp::handlers::ThreadsListInclude::all)),
      allowed_include);

  const auto include_opt =
      pcp::handlers::threads_list_include_from_string(include_str);
  const pcp::handlers::ThreadsListInclude include =
      include_opt.value_or(pcp::handlers::ThreadsListInclude::all);

  std::optional<pcp::storage::main::ThreadsNextBatch> from_token;
  if (from_token_str.has_value() && !from_token_str->empty()) {
    from_token =
        pcp::storage::main::ThreadsNextBatch::from_string(*from_token_str);
  }

  pcp::Json result = relations_handler_->get_threads(
      requester, room_id, include, limit, from_token);

  return std::make_pair(pcp::api::HttpStatus::OK, std::move(result));
}

// ============================================================================
// 7. RetentionConfigurationServlet (synapse/rest/client/retention.py)
// ============================================================================

RetentionConfigurationServlet::RetentionConfigurationServlet(
    pcp::HomeServer& hs)
    : auth_(hs.get_auth()), retention_config_(hs.get_config().retention) {
  PATTERN = make_client_route_patterns(
      "/org.matrix.msc1763/retention/configuration$",
      /*releases=*/{},
      /*unstable=*/true,
      /*v1=*/false);
}

pcp::http::ServletResult RetentionConfigurationServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  (void)authenticate_request(*auth_, request, /*allow_guest=*/false);

  pcp::Json default_policy = pcp::Json::object();
  if (retention_config_.retention_default_min_lifetime.has_value()) {
    default_policy["min_lifetime"] =
        *retention_config_.retention_default_min_lifetime;
  }
  if (retention_config_.retention_default_max_lifetime.has_value()) {
    default_policy["max_lifetime"] =
        *retention_config_.retention_default_max_lifetime;
  }

  pcp::Json max_lifetime_limits = pcp::Json::object();
  if (retention_config_.retention_allowed_lifetime_min.has_value()) {
    max_lifetime_limits["min"] =
        *retention_config_.retention_allowed_lifetime_min;
  }
  if (retention_config_.retention_allowed_lifetime_max.has_value()) {
    max_lifetime_limits["max"] =
        *retention_config_.retention_allowed_lifetime_max;
  }

  pcp::Json limits = pcp::Json::object();
  if (!max_lifetime_limits.empty()) {
    limits["max_lifetime"] = std::move(max_lifetime_limits);
  }

  pcp::Json policies = pcp::Json::object();
  if (!default_policy.empty()) {
    policies["*"] = std::move(default_policy);
  }

  return std::make_pair(
      pcp::api::HttpStatus::OK,
      pcp::Json{{"policies", std::move(policies)},
                {"limits", std::move(limits)}});
}

// ============================================================================
// 8. Report*RestServlet (synapse/rest/client/reporting.py)
// ============================================================================

ReportEventRestServlet::ReportEventRestServlet(pcp::HomeServer& hs)
    : hs_(hs),
      auth_(hs.get_auth()),
      clock_(hs.get_clock()),
      store_(hs.get_datastore()),
      event_handler_(hs.get_event_handler()) {
  PATTERN = make_client_route_patterns(
      "/rooms/(?P<room_id>[^/]*)/report/(?P<event_id>[^/]*)$");
}

pcp::http::ServletResult ReportEventRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const std::string room_id = capture_or_empty(request, "room_id");
  const std::string event_id = capture_or_empty(request, "event_id");

  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const std::string user_id = requester.user().to_string();

  const pcp::Json body = pcp::http::parse_json_object_from_request(request);

  std::optional<std::string> reason;
  if (const auto it = body.find("reason"); it != body.end()) {
    if (!it->is_string()) {
      throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                   "Param 'reason' must be a string",
                                   pcp::api::Codes::BAD_JSON);
    }
    reason = it->get<std::string>();
  }

  const bool msc4277_enabled = hs_.get_config().experimental.msc4277_enabled;
  if (!msc4277_enabled) {
    if (const auto it = body.find("score"); it != body.end()) {
      if (!it->is_number_integer()) {
        throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                     "Param 'score' must be an integer",
                                     pcp::api::Codes::BAD_JSON);
      }
    }
  }

  std::optional<pcp::events::FilteredEvent> event;
  try {
    event = event_handler_->get_event(
        requester.user(), room_id, event_id, /*show_redacted=*/false);
  } catch (const pcp::api::AuthError&) {
    // Событие существует, но пользователь не имеет права его видеть.
    event = std::nullopt;
  }

  if (!event.has_value()) {
    if (msc4277_enabled) {
      // Отвечаем 200 {} независимо от существования события (защита от перебора).
      return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
    }
    throw pcp::api::NotFoundError(
        "Unable to report event: "
        "it does not exist or you aren't able to see it.");
  }

  (void)store_->room->add_event_report(
      room_id, event_id, user_id, reason, body, clock_.time_msec());

  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
}

ReportRoomRestServlet::PostBody ReportRoomRestServlet::PostBody::from_json(
    const pcp::Json& j) {
  return PostBody{parse_strict_reason_field(j)};
}

ReportRoomRestServlet::ReportRoomRestServlet(pcp::HomeServer& hs)
    : hs_(hs),
      auth_(hs.get_auth()),
      reports_handler_(hs.get_reports_handler()) {
  PATTERN = make_client_route_patterns("/rooms/(?P<room_id>[^/]*)/report$",
                                       /*releases=*/{"v3"},
                                       /*unstable=*/false,
                                       /*v1=*/false);
}

pcp::http::ServletResult ReportRoomRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const std::string room_id = capture_or_empty(request, "room_id");

  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const auto body =
      pcp::http::parse_and_validate_json_object_from_request<PostBody>(request);

  try {
    reports_handler_->report_room(requester, room_id, body.reason);
  } catch (const pcp::api::NotFoundError&) {
    if (!hs_.get_config().experimental.msc4277_enabled) {
      throw;
    }
    // Отвечаем 200 {} независимо от существования комнаты (MSC4277).
  }

  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
}

ReportUserRestServlet::PostBody ReportUserRestServlet::PostBody::from_json(
    const pcp::Json& j) {
  return PostBody{parse_strict_reason_field(j)};
}

ReportUserRestServlet::ReportUserRestServlet(pcp::HomeServer& hs)
    : hs_(hs),
      auth_(hs.get_auth()),
      clock_(hs.get_clock()),
      store_(hs.get_datastore()),
      handler_(hs.get_reports_handler()) {
  PATTERN = make_client_route_patterns(
      "/users/(?P<target_user_id>[^/]*)/report$",
      /*releases=*/{"v3"},
      /*unstable=*/false,
      /*v1=*/false);
}

pcp::http::ServletResult ReportUserRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const std::string target_user_id =
      capture_or_empty(request, "target_user_id");

  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const auto body =
      pcp::http::parse_and_validate_json_object_from_request<PostBody>(request);

  handler_->report_user(requester, target_user_id, body.reason);

  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
}

// ============================================================================
// 9. Сервлеты отложенных событий (synapse/rest/client/delayed_events.py)
// ============================================================================

UpdateDelayedEventServlet::UpdateDelayedEventServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      delayed_events_handler_(hs.get_delayed_events_handler()) {
  PATTERN = make_client_route_patterns(
      R"(/org\.matrix\.msc4140/delayed_events/(?P<delay_id>[^/]+)$)",
      /*releases=*/{},
      /*unstable=*/true,
      /*v1=*/false);
}

pcp::http::ServletResult UpdateDelayedEventServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const std::string delay_id = capture_or_empty(request, "delay_id");

  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);
  const pcp::Json body = pcp::http::parse_json_object_from_request(request);

  const auto it = body.find("action");
  if (it == body.end()) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "'action' is missing",
                                 pcp::api::Codes::MISSING_PARAM);
  }

  const std::string action = json_value_to_python_str(*it);
  UpdateDelayedEventAction enum_action = UpdateDelayedEventAction::CANCEL;
  if (action == "cancel") {
    enum_action = UpdateDelayedEventAction::CANCEL;
  } else if (action == "restart") {
    enum_action = UpdateDelayedEventAction::RESTART;
  } else if (action == "send") {
    enum_action = UpdateDelayedEventAction::SEND;
  } else {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "'action' is not one of 'cancel', 'restart', 'send'",
        pcp::api::Codes::INVALID_PARAM);
  }

  switch (enum_action) {
    case UpdateDelayedEventAction::CANCEL:
      delayed_events_handler_->cancel(requester, delay_id);
      break;
    case UpdateDelayedEventAction::RESTART:
      delayed_events_handler_->restart(requester, delay_id);
      break;
    case UpdateDelayedEventAction::SEND:
      delayed_events_handler_->send(requester, delay_id);
      break;
  }

  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
}

CancelDelayedEventServlet::CancelDelayedEventServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      delayed_events_handler_(hs.get_delayed_events_handler()) {
  PATTERN = make_client_route_patterns(
      R"(/org\.matrix\.msc4140/delayed_events/(?P<delay_id>[^/]+)/cancel$)",
      /*releases=*/{},
      /*unstable=*/true,
      /*v1=*/false);
}

pcp::http::ServletResult CancelDelayedEventServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const std::string delay_id = capture_or_empty(request, "delay_id");
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);
  delayed_events_handler_->cancel(requester, delay_id);
  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
}

RestartDelayedEventServlet::RestartDelayedEventServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      delayed_events_handler_(hs.get_delayed_events_handler()) {
  PATTERN = make_client_route_patterns(
      R"(/org\.matrix\.msc4140/delayed_events/(?P<delay_id>[^/]+)/restart$)",
      /*releases=*/{},
      /*unstable=*/true,
      /*v1=*/false);
}

pcp::http::ServletResult RestartDelayedEventServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const std::string delay_id = capture_or_empty(request, "delay_id");
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);
  delayed_events_handler_->restart(requester, delay_id);
  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
}

SendDelayedEventServlet::SendDelayedEventServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      delayed_events_handler_(hs.get_delayed_events_handler()) {
  PATTERN = make_client_route_patterns(
      R"(/org\.matrix\.msc4140/delayed_events/(?P<delay_id>[^/]+)/send$)",
      /*releases=*/{},
      /*unstable=*/true,
      /*v1=*/false);
}

pcp::http::ServletResult SendDelayedEventServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const std::string delay_id = capture_or_empty(request, "delay_id");
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);
  delayed_events_handler_->send(requester, delay_id);
  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
}

DelayedEventServlet::DelayedEventServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      delayed_events_handler_(hs.get_delayed_events_handler()) {
  PATTERN = make_client_route_patterns(
      R"(/org\.matrix\.msc4140/delayed_events/(?P<delay_id>[^/]+)$)",
      /*releases=*/{},
      /*unstable=*/true,
      /*v1=*/false);
}

pcp::http::ServletResult DelayedEventServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string delay_id = capture_or_empty(request, "delay_id");
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);
  const auto delayed_event =
      delayed_events_handler_->get_for_user(requester, delay_id);
  return std::make_pair(pcp::api::HttpStatus::OK, delayed_event.asdict());
}

DelayedEventsServlet::DelayedEventsServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      delayed_events_handler_(hs.get_delayed_events_handler()) {
  PATTERN = make_client_route_patterns(
      R"(/org\.matrix\.msc4140/delayed_events$)",
      /*releases=*/{},
      /*unstable=*/true,
      /*v1=*/false);
}

pcp::http::ServletResult DelayedEventsServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);
  const auto delayed_events =
      delayed_events_handler_->get_all_for_user(requester);

  pcp::Json list = pcp::Json::array();
  for (const auto& delayed_event : delayed_events) {
    list.push_back(delayed_event.asdict());
  }

  return std::make_pair(pcp::api::HttpStatus::OK,
                        pcp::Json{{"delayed_events", std::move(list)}});
}

// ============================================================================
// 10. ThreadSubscriptions*RestServlet (synapse/rest/client/thread_subscriptions.py)
// ============================================================================

ThreadSubscriptionsRestServlet::PutBody
ThreadSubscriptionsRestServlet::PutBody::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "Content must be a JSON object.",
                                 pcp::api::Codes::BAD_JSON);
  }
  PutBody body;
  const auto it = j.find("automatic");
  if (it != j.end() && !it->is_null()) {
    if (!it->is_string()) {
      throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                   "Field 'automatic' must be a string",
                                   pcp::api::Codes::BAD_JSON);
    }
    const std::string& val = it->get_ref<const std::string&>();
    if (!val.starts_with('$')) {
      throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                   "Field 'automatic' must be a valid event ID",
                                   pcp::api::Codes::BAD_JSON);
    }
    body.automatic = val;
  }
  return body;
}

ThreadSubscriptionsRestServlet::ThreadSubscriptionsRestServlet(
    pcp::HomeServer& hs)
    : hs_(hs),
      auth_(hs.get_auth()),
      store_(hs.get_datastore()),
      handler_(hs.get_thread_subscriptions_handler()) {
  PATTERN = make_client_route_patterns(
      "/io.element.msc4306/rooms/(?P<room_id>[^/]*)/thread/"
      "(?P<thread_root_id>[^/]*)/subscription$",
      /*releases=*/{},
      /*unstable=*/true,
      /*v1=*/false);
}

pcp::http::ServletResult ThreadSubscriptionsRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string room_id = capture_or_empty(request, "room_id");
  const std::string thread_root_id =
      capture_or_empty(request, "thread_root_id");

  (void)pcp::types::RoomID::from_string(room_id);
  if (!thread_root_id.starts_with('$')) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "Invalid event ID",
                                 pcp::api::Codes::INVALID_PARAM);
  }

  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);

  const auto subscription = handler_->get_thread_subscription_settings(
      requester.user(), room_id, thread_root_id);

  if (!subscription.has_value()) {
    throw pcp::api::NotFoundError("Not subscribed.");
  }

  return std::make_pair(pcp::api::HttpStatus::OK,
                        pcp::Json{{"automatic", subscription->automatic}});
}

pcp::http::ServletResult ThreadSubscriptionsRestServlet::on_PUT(
    pcp::http::SynapseRequest& request) {
  const std::string room_id = capture_or_empty(request, "room_id");
  const std::string thread_root_id =
      capture_or_empty(request, "thread_root_id");

  (void)pcp::types::RoomID::from_string(room_id);
  if (!thread_root_id.starts_with('$')) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "Invalid event ID",
                                 pcp::api::Codes::INVALID_PARAM);
  }

  const auto body =
      pcp::http::parse_and_validate_json_object_from_request<PutBody>(request);

  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);

  (void)handler_->subscribe_user_to_thread(
      requester.user(), room_id, thread_root_id, body.automatic);

  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
}

pcp::http::ServletResult ThreadSubscriptionsRestServlet::on_DELETE(
    pcp::http::SynapseRequest& request) {
  const std::string room_id = capture_or_empty(request, "room_id");
  const std::string thread_root_id =
      capture_or_empty(request, "thread_root_id");

  (void)pcp::types::RoomID::from_string(room_id);
  if (!thread_root_id.starts_with('$')) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "Invalid event ID",
                                 pcp::api::Codes::INVALID_PARAM);
  }

  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);

  (void)handler_->unsubscribe_user_from_thread(
      requester.user(), room_id, thread_root_id);

  return std::make_pair(pcp::api::HttpStatus::OK, pcp::Json::object());
}

ThreadSubscriptionsPaginationRestServlet::
    ThreadSubscriptionsPaginationRestServlet(pcp::HomeServer& hs)
    : hs_(hs), auth_(hs.get_auth()), store_(hs.get_datastore()) {
  PATTERN = make_client_route_patterns(
      "/io.element.msc4308/thread_subscriptions$",
      /*releases=*/{},
      /*unstable=*/true,
      /*v1=*/false);
}

pcp::http::ServletResult ThreadSubscriptionsPaginationRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);

  const std::int64_t limit = std::min(
      pcp::http::parse_integer_or(request, "limit", 100, /*negative=*/false),
      MAX_LIMIT);
  const auto from_end_opt = pcp::http::parse_string(
      request, "from", std::nullopt, /*required=*/false);
  const auto to_start_opt = pcp::http::parse_string(
      request, "to", std::nullopt, /*required=*/false);
  (void)pcp::http::parse_string_required(
      request, "dir", std::vector<std::string>{"b"});

  if (limit <= 0) {
    // Дополнительная проверка, т.к. negative=false допускает значение 0.
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "limit must be greater than 0",
                                 pcp::api::Codes::INVALID_PARAM);
  }

  std::int64_t end_stream_id = 0;
  if (from_end_opt.has_value()) {
    try {
      // При обратной пагинации `from` задаёт верхнюю (включённую) границу потока.
      end_stream_id =
          pcp::types::ThreadSubscriptionsToken::from_string(*from_end_opt)
              .stream_id;
    } catch (const std::exception&) {
      throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                   "`from` is not a valid token",
                                   pcp::api::Codes::INVALID_PARAM);
    }
  } else {
    end_stream_id =
        store_->msc.thread_subscriptions->get_max_thread_subscriptions_stream_id();
  }

  std::int64_t start_stream_id = 0;
  if (to_start_opt.has_value()) {
    // При обратной пагинации `to` задаёт нижнюю (исключённую) границу потока.
    try {
      start_stream_id =
          pcp::types::ThreadSubscriptionsToken::from_string(*to_start_opt)
              .stream_id;
    } catch (const std::exception&) {
      // Также принимаем токен `pos` из Sliding Sync.
      try {
        const auto* resolver = store_->instance_map_resolver();
        const pcp::types::SlidingSyncStreamToken sliding_sync_pos =
            resolver != nullptr
                ? pcp::types::SlidingSyncStreamToken::from_string(
                      *resolver, *to_start_opt)
                : pcp::types::SlidingSyncStreamToken::from_string(
                      *to_start_opt);
        start_stream_id =
            sliding_sync_pos.stream_token.thread_subscriptions_key;
      } catch (const std::exception&) {
        throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                     "`to` is not a valid token",
                                     pcp::api::Codes::INVALID_PARAM);
      }
    }
  } else {
    // Поток начинается с ID 1, а нижняя граница не включается.
    start_stream_id = 0;
  }

  const auto subscriptions =
      store_->msc.thread_subscriptions
          ->get_latest_updated_thread_subscriptions_for_user(
              requester.user().to_string(),
              start_stream_id,
              end_stream_id,
              limit);

  pcp::Json subscribed_threads = pcp::Json::object();
  pcp::Json unsubscribed_threads = pcp::Json::object();
  for (const auto& entry : subscriptions) {
    if (entry.subscribed) {
      subscribed_threads[entry.room_id][entry.thread_root_event_id] =
          pcp::Json{
              {"automatic", entry.automatic.value_or(false)},
              {"bump_stamp", entry.stream_id},
          };
    } else {
      unsubscribed_threads[entry.room_id][entry.thread_root_event_id] =
          pcp::Json{
              {"bump_stamp", entry.stream_id},
          };
    }
  }

  pcp::Json result = pcp::Json::object();
  if (!subscribed_threads.empty()) {
    result["subscribed"] = std::move(subscribed_threads);
  }
  if (!unsubscribed_threads.empty()) {
    result["unsubscribed"] = std::move(unsubscribed_threads);
  }

  if (static_cast<std::int64_t>(subscriptions.size()) == limit) {
    // Вычитаем 1, поскольку верхняя граница включена, а элемент 0 уже возвращён.
    const std::int64_t min_returned_stream_id = subscriptions.front().stream_id;
    result["end"] =
        pcp::types::ThreadSubscriptionsToken(min_returned_stream_id - 1)
            .to_string();
  }

  return std::make_pair(pcp::api::HttpStatus::OK, std::move(result));
}

// ============================================================================
// 11. UserMutualRoomsServlet (synapse/rest/client/mutual_rooms.py)
// ============================================================================

std::optional<std::string> parse_mutual_rooms_batch_token_args(
    const pcp::http::QueryArgsMap& args) {
  const auto from_batches = pcp::http::parse_strings_from_args(args, "from");
  if (!from_batches.has_value() || from_batches->empty()) {
    return std::nullopt;
  }
  if (from_batches->size() > 1) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "Duplicate from query parameter",
                                 pcp::api::Codes::INVALID_PARAM);
  }
  const std::string& token = from_batches->front();
  if (token.empty()) {
    return std::nullopt;
  }
  try {
    // unpaddedbase64.decode_base64 принимает как URL-safe, так и стандартный алфавит.
    std::string decoded;
    try {
      decoded = pcp::util::b64decode_urlsafe_unpadded_str(token);
    } catch (const std::invalid_argument&) {
      decoded = pcp::util::b64decode_unpadded_str(token);
    }
    if (!is_valid_utf8(decoded)) {
      throw std::invalid_argument("Invalid UTF-8 in base64 token");
    }
    return decoded;
  } catch (const std::exception&) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "Malformed from token",
                                 pcp::api::Codes::INVALID_PARAM);
  }
}

UserMutualRoomsServlet::UserMutualRoomsServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()), store_(hs.get_datastore()) {
  PATTERN = make_client_route_patterns(
      "/mutual_rooms$", /*releases=*/{"v1"}, /*unstable=*/true, /*v1=*/false);
}

pcp::http::ServletResult UserMutualRoomsServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const auto user_ids = pcp::http::parse_strings_from_args(
      request.query_params,
      "user_id",
      std::nullopt,
      /*required=*/true,
      std::nullopt,
      "utf-8");
  const auto from_batch =
      parse_mutual_rooms_batch_token_args(request.query_params);

  if (!user_ids.has_value() || user_ids->size() > 1) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "Duplicate user_id query parameter",
                                 pcp::api::Codes::INVALID_PARAM);
  }

  const std::string& user_id = user_ids->front();
  if (!pcp::types::UserID::is_valid_strict(user_id)) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "Invalid user_id query parameter",
                                 pcp::api::Codes::INVALID_PARAM);
  }

  const pcp::types::Requester requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const std::string requester_user_id = requester.user().to_string();
  if (user_id == requester_user_id) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "You cannot request a list of shared rooms with yourself",
        pcp::api::Codes::INVALID_PARAM);
  }

  // Сортируем результат здесь, чтобы не зависеть от алгоритма сортировки БД.
  const std::set<std::string> mutual_set =
      store_->roommember->get_mutual_rooms_between_users(
          {requester_user_id, user_id});
  std::vector<std::string> rooms(mutual_set.begin(), mutual_set.end());
  const std::size_t total_count = rooms.size();

  if (from_batch.has_value() && !from_batch->empty()) {
    // Аналог Python bisect.bisect(rooms, from_batch): отсекаем все room_id <= *from_batch.
    const auto cut = std::upper_bound(rooms.begin(), rooms.end(), *from_batch);
    rooms.erase(rooms.begin(), cut);
  }

  if (rooms.size() <= MUTUAL_ROOMS_BATCH_LIMIT) {
    return std::make_pair(
        pcp::api::HttpStatus::OK,
        pcp::Json{{"joined", std::move(rooms)}, {"count", total_count}});
  }

  rooms.resize(MUTUAL_ROOMS_BATCH_LIMIT);
  // Кодируем последний room_id в urlsafe unpadded base64 и ограничиваем 255 символами.
  std::string next_batch =
      pcp::util::b64encode_urlsafe_unpadded(rooms.back()).substr(0, 255);
  if (from_batch.has_value() && next_batch == *from_batch) {
    return std::make_pair(
        pcp::api::HttpStatus::OK,
        pcp::Json{{"joined", std::move(rooms)}, {"count", total_count}});
  }

  return std::make_pair(
      pcp::api::HttpStatus::OK,
      pcp::Json{{"joined", std::move(rooms)},
                {"next_batch", std::move(next_batch)},
                {"count", total_count}});
}

// ============================================================================
// Функции регистрации сервлетов
// ============================================================================

namespace room_membership {

void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server) {
  if (hs.get_config().experimental.msc4502_enabled) {
    std::make_shared<AppserviceRoomMembershipRestServlet>(hs)->register_servlet(
        http_server);
  }
}

}  // namespace room_membership

namespace room_upgrade {

void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server) {
  std::make_shared<RoomUpgradeRestServlet>(hs)->register_servlet(http_server);
}

}  // namespace room_upgrade

namespace knock {

void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server) {
  std::make_shared<KnockRoomAliasServlet>(hs)->register_servlet(http_server);
}

}  // namespace knock

namespace events {

void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server) {
  std::make_shared<EventStreamRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<EventRestServlet>(hs)->register_servlet(http_server);
}

}  // namespace events

namespace relations {

void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server) {
  std::make_shared<RelationPaginationServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<ThreadsServlet>(hs)->register_servlet(http_server);
}

}  // namespace relations

namespace retention {

void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server) {
  if (hs.get_config().retention.retention_enabled &&
      hs.get_config().experimental.msc1763_enabled) {
    std::make_shared<RetentionConfigurationServlet>(hs)->register_servlet(
        http_server);
  }
}

}  // namespace retention

namespace reporting {

void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server) {
  std::make_shared<ReportEventRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<ReportRoomRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<ReportUserRestServlet>(hs)->register_servlet(http_server);
}

}  // namespace reporting

namespace delayed_events {

void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server) {
  // Часть эндпоинтов управления отложенными событиями работает только на главном процессе.
  if (!hs.get_config().worker.worker_app.has_value()) {
    std::make_shared<UpdateDelayedEventServlet>(hs)->register_servlet(
        http_server);
    std::make_shared<CancelDelayedEventServlet>(hs)->register_servlet(
        http_server);
    std::make_shared<SendDelayedEventServlet>(hs)->register_servlet(
        http_server);
  }
  std::make_shared<RestartDelayedEventServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<DelayedEventServlet>(hs)->register_servlet(http_server);
  std::make_shared<DelayedEventsServlet>(hs)->register_servlet(http_server);
}

}  // namespace delayed_events

namespace thread_subscriptions {

void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server) {
  if (hs.get_config().experimental.msc4306_enabled) {
    std::make_shared<ThreadSubscriptionsRestServlet>(hs)->register_servlet(
        http_server);
    std::make_shared<ThreadSubscriptionsPaginationRestServlet>(hs)
        ->register_servlet(http_server);
  }
}

}  // namespace thread_subscriptions

namespace mutual_rooms {

void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server) {
  std::make_shared<UserMutualRoomsServlet>(hs)->register_servlet(http_server);
}

}  // namespace mutual_rooms

namespace room_extras {

void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server) {
  room_membership::register_servlets(hs, http_server);
  room_upgrade::register_servlets(hs, http_server);
  knock::register_servlets(hs, http_server);
  events::register_servlets(hs, http_server);
  relations::register_servlets(hs, http_server);
  retention::register_servlets(hs, http_server);
  reporting::register_servlets(hs, http_server);
  delayed_events::register_servlets(hs, http_server);
  thread_subscriptions::register_servlets(hs, http_server);
  mutual_rooms::register_servlets(hs, http_server);
}

}  // namespace room_extras

void register_room_extras_servlets(pcp::HomeServer& hs,
                                   pcp::http::JsonResource& http_server) {
  room_extras::register_servlets(hs, http_server);
}

void register_room_servlets(pcp::HomeServer& hs,
                            pcp::http::JsonResource& http_server) {
  room::register_servlets(hs, http_server);
  room_extras::register_servlets(hs, http_server);
}

void register_deprecated_room_servlets(pcp::HomeServer& hs,
                                       pcp::http::JsonResource& http_server) {
  room::register_deprecated_servlets(hs, http_server);
}

}  // namespace pcp::rest::client
