#include "pcp/api/auth.hpp"

#include "pcp/api/room_versions.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/hash.hpp"
#include "pcp/util/stringutils.hpp"

#include <arpa/inet.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <iomanip>
#include <regex>
#include <sstream>

namespace pcp::api {

namespace {

constexpr std::size_t MAS_INTROSPECTION_RESPONSE_LIMIT = 1024 * 1024;

std::shared_ptr<pcp::logging::Logger> auth_internal_logger() {
  return pcp::logging::get_logger("synapse.api.auth.internal");
}

std::shared_ptr<pcp::logging::Logger> auth_mas_logger() {
  return pcp::logging::get_logger("synapse.api.auth.mas");
}

bool ascii_iequals(std::string_view a, std::string_view b) noexcept {
  if (a.size() != b.size()) {
    return false;
  }
  for (std::size_t i = 0; i < a.size(); ++i) {
    const unsigned char ca = static_cast<unsigned char>(a[i]);
    const unsigned char cb = static_cast<unsigned char>(b[i]);
    if (std::tolower(ca) != std::tolower(cb)) {
      return false;
    }
  }
  return true;
}

std::string strip_trailing_slashes(std::string_view s) {
  while (!s.empty() && s.back() == '/') {
    s.remove_suffix(1);
  }
  return std::string(s);
}

// Проверяет попадание IP-адреса (IPv4 или IPv6) в CIDR-диапазон или точный IP.
bool ip_matches_cidr(std::string_view ip_str, std::string_view cidr_str) {
  std::string_view net_part = cidr_str;
  std::optional<int> prefix_len;

  if (const std::size_t slash = cidr_str.find('/');
      slash != std::string_view::npos) {
    net_part = cidr_str.substr(0, slash);
    const std::string_view prefix_str = cidr_str.substr(slash + 1);
    if (prefix_str.empty()) {
      return false;
    }
    int parsed = 0;
    for (char c : prefix_str) {
      if (c < '0' || c > '9') {
        return false;
      }
      parsed = parsed * 10 + (c - '0');
      if (parsed > 128) {
        return false;
      }
    }
    prefix_len = parsed;
  }

  const std::string ip_copy(ip_str);
  const std::string net_copy(net_part);

  // Попытка разбора как IPv4.
  std::array<std::uint8_t, 4> ip4{};
  std::array<std::uint8_t, 4> net4{};
  if (::inet_pton(AF_INET, ip_copy.c_str(), ip4.data()) == 1 &&
      ::inet_pton(AF_INET, net_copy.c_str(), net4.data()) == 1) {
    const int bits = prefix_len.value_or(32);
    if (bits < 0 || bits > 32) {
      return false;
    }
    const int full_bytes = bits / 8;
    const int rem_bits = bits % 8;
    for (int i = 0; i < full_bytes; ++i) {
      if (ip4[static_cast<std::size_t>(i)] !=
          net4[static_cast<std::size_t>(i)]) {
        return false;
      }
    }
    if (rem_bits > 0) {
      const std::uint8_t mask =
          static_cast<std::uint8_t>(0xFFu << (8 - rem_bits));
      const std::size_t idx = static_cast<std::size_t>(full_bytes);
      if ((ip4[idx] & mask) != (net4[idx] & mask)) {
        return false;
      }
    }
    return true;
  }

  // Попытка разбора как IPv6.
  std::array<std::uint8_t, 16> ip6{};
  std::array<std::uint8_t, 16> net6{};
  if (::inet_pton(AF_INET6, ip_copy.c_str(), ip6.data()) == 1 &&
      ::inet_pton(AF_INET6, net_copy.c_str(), net6.data()) == 1) {
    const int bits = prefix_len.value_or(128);
    if (bits < 0 || bits > 128) {
      return false;
    }
    const int full_bytes = bits / 8;
    const int rem_bits = bits % 8;
    for (int i = 0; i < full_bytes; ++i) {
      if (ip6[static_cast<std::size_t>(i)] !=
          net6[static_cast<std::size_t>(i)]) {
        return false;
      }
    }
    if (rem_bits > 0) {
      const std::uint8_t mask =
          static_cast<std::uint8_t>(0xFFu << (8 - rem_bits));
      const std::size_t idx = static_cast<std::size_t>(full_bytes);
      if ((ip6[idx] & mask) != (net6[idx] & mask)) {
        return false;
      }
    }
    return true;
  }

  return false;
}

// Преобразует JSON-число или строковое целое уровня прав (аналог int(val) в event_auth.py).
std::optional<std::int64_t> parse_power_level_int(const pcp::Json& val) {
  if (val.is_null() || val.is_boolean()) {
    return std::nullopt;
  }
  if (val.is_number_integer()) {
    return val.get<std::int64_t>();
  }
  if (val.is_number_unsigned()) {
    return static_cast<std::int64_t>(val.get<std::uint64_t>());
  }
  if (val.is_number_float()) {
    return static_cast<std::int64_t>(val.get<double>());
  }
  if (val.is_string()) {
    try {
      const auto& s = val.get_ref<const std::string&>();
      std::size_t pos = 0;
      const std::int64_t parsed = std::stoll(s, &pos, 10);
      if (pos == s.size()) {
        return parsed;
      }
    } catch (...) {
      return std::nullopt;
    }
  }
  return std::nullopt;
}

// Вычисляет требуемый уровень прав для отправки события (перевод event_auth.get_send_level).
std::int64_t compute_send_level(
    std::string_view event_type,
    bool is_state_event,
    const std::optional<AuthEventSummary>& power_levels_event) {
  if (!power_levels_event.has_value() ||
      !power_levels_event->content.is_object()) {
    return is_state_event ? 50 : 0;
  }

  const auto& content = power_levels_event->content;
  if (const auto events_it = content.find("events");
      events_it != content.end() && events_it->is_object()) {
    if (const auto ev_it = events_it->find(std::string(event_type));
        ev_it != events_it->end()) {
      if (const auto parsed = parse_power_level_int(*ev_it);
          parsed.has_value()) {
        return *parsed;
      }
    }
  }

  const char* default_key = is_state_event ? "state_default" : "events_default";
  const std::int64_t fallback = is_state_event ? 50 : 0;
  if (const auto def_it = content.find(default_key); def_it != content.end()) {
    if (const auto parsed = parse_power_level_int(*def_it);
        parsed.has_value()) {
      return *parsed;
    }
  }
  return fallback;
}

// Проверяет, является ли пользователь создателем комнаты (MSC4289).
bool is_room_creator(
    const AuthEventSummary& create_event, std::string_view user_id) {
  if (create_event.sender == user_id) {
    return true;
  }
  if (create_event.content.is_object()) {
    const auto add_it = create_event.content.find(
        std::string(EventContentFields::ADDITIONAL_CREATORS));
    if (add_it != create_event.content.end() && add_it->is_array()) {
      for (const auto& entry : *add_it) {
        if (entry.is_string() &&
            entry.get_ref<const std::string&>() == user_id) {
          return true;
        }
      }
    }
  }
  return false;
}

// Вычисляет уровень прав пользователя в комнате (перевод event_auth.get_user_power_level).
std::int64_t compute_user_power_level(
    const std::string& user_id,
    const std::optional<AuthEventSummary>& create_event,
    const std::optional<AuthEventSummary>& power_levels_event) {
  if (!create_event.has_value()) {
    throw SynapseError(
        HttpStatus::INTERNAL_SERVER_ERROR,
        "Missing m.room.create event while evaluating user power level");
  }

  const RoomVersion rv =
      known_room_versions().get_or(create_event->room_version, RoomVersions::V10);

  if (rv.msc4289_creator_power_enabled &&
      is_room_creator(*create_event, user_id)) {
    return CREATOR_POWER_LEVEL;
  }

  if (power_levels_event.has_value() &&
      power_levels_event->content.is_object()) {
    const auto& content = power_levels_event->content;
    if (const auto users_it = content.find("users");
        users_it != content.end() && users_it->is_object()) {
      if (const auto u_it = users_it->find(user_id); u_it != users_it->end()) {
        if (const auto parsed = parse_power_level_int(*u_it);
            parsed.has_value()) {
          return *parsed;
        }
      }
    }
    if (const auto def_it = content.find("users_default");
        def_it != content.end()) {
      if (const auto parsed = parse_power_level_int(*def_it);
          parsed.has_value()) {
        return *parsed;
      }
    }
    return 0;
  }

  // Если события m.room.power_levels нет, создатель получает 100, остальные — 0.
  std::string creator;
  if (rv.implicit_room_creator) {
    creator = create_event->sender;
  } else if (create_event->content.is_object()) {
    const auto cr_it =
        create_event->content.find(std::string(EventContentFields::ROOM_CREATOR));
    if (cr_it != create_event->content.end() && cr_it->is_string()) {
      creator = cr_it->get<std::string>();
    }
  }
  return (creator == user_id) ? 100 : 0;
}

// Строго извлекает необязательное строковое поле (аналог Pydantic StrictStr | None).
std::optional<std::string> strict_optional_string(
    const pcp::Json& obj, const char* key) {
  const auto it = obj.find(key);
  if (it == obj.end() || it->is_null()) {
    return std::nullopt;
  }
  if (!it->is_string()) {
    throw std::invalid_argument(
        std::string("Field '") + key + "' must be a string");
  }
  return it->get<std::string>();
}

// Строго извлекает необязательное целочисленное поле (аналог Pydantic StrictInt | None).
std::optional<std::int64_t> strict_optional_int(
    const pcp::Json& obj, const char* key) {
  const auto it = obj.find(key);
  if (it == obj.end() || it->is_null()) {
    return std::nullopt;
  }
  if (it->is_boolean() || !it->is_number_integer()) {
    throw std::invalid_argument(
        std::string("Field '") + key + "' must be an integer");
  }
  return it->get<std::int64_t>();
}

}  // namespace

// ============================================================================
// Глобальная метрика интроспекции
// ============================================================================

pcp::metrics::Histogram& introspection_response_timer() {
  static pcp::metrics::Histogram kTimer(
      "synapse_api_auth_delegated_introspection_response",
      "Time taken to get a response for an introspection request",
      {"code", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return kTimer;
}

// ============================================================================
// AuthRequester / AuthHttpRequest / AppServiceRecord
// ============================================================================

AuthRequester create_auth_requester(
    std::string user_id,
    std::optional<std::int64_t> access_token_id,
    bool is_guest,
    std::unordered_set<std::string> scope,
    bool shadow_banned,
    std::optional<std::string> device_id,
    std::optional<std::string> app_service_id,
    std::optional<std::string> authenticated_entity) {
  AuthRequester req;
  req.authenticated_entity =
      authenticated_entity.has_value() ? std::move(*authenticated_entity)
                                       : user_id;
  req.user_id = std::move(user_id);
  req.access_token_id = access_token_id;
  req.is_guest = is_guest;
  req.scope = std::move(scope);
  req.shadow_banned = shadow_banned;
  req.device_id = std::move(device_id);
  req.app_service_id = std::move(app_service_id);
  return req;
}

std::vector<std::string> AuthHttpRequest::get_raw_headers(
    std::string_view header_name) const {
  std::vector<std::string> result;
  for (const auto& [name, values] : headers) {
    if (ascii_iequals(name, header_name)) {
      result.insert(result.end(), values.begin(), values.end());
    }
  }
  return result;
}

std::optional<std::string> AuthHttpRequest::get_query_param(
    std::string_view param_name) const {
  const auto it = query_args.find(std::string(param_name));
  if (it == query_args.end() || it->second.empty()) {
    return std::nullopt;
  }
  return it->second.front();
}

bool AuthHttpRequest::has_query_param(std::string_view param_name) const {
  return query_args.find(std::string(param_name)) != query_args.end();
}

std::string AuthHttpRequest::get_user_agent() const {
  const auto ua = get_raw_headers("User-Agent");
  if (ua.empty()) {
    return "";
  }
  return ua.front();
}

bool AppServiceRecord::is_interested_in_user(std::string_view user_id) const {
  if (custom_user_matcher) {
    return custom_user_matcher(user_id);
  }
  const std::string uid(user_id);
  for (const auto& pattern : user_namespace_regexes) {
    try {
      const std::regex re(pattern, std::regex::ECMAScript);
      if (std::regex_match(uid, re)) {
        return true;
      }
    } catch (const std::regex_error&) {
      continue;
    }
  }
  return false;
}

bool AppServiceRecord::has_scope(std::string_view scope) const {
  return scopes.find(std::string(scope)) != scopes.end();
}

bool AppServiceRecord::is_ip_whitelisted(std::string_view ip_address) const {
  if (ip_range_whitelist.empty()) {
    return true;
  }
  if (ip_address.empty()) {
    return false;
  }
  for (const auto& cidr : ip_range_whitelist) {
    if (ip_matches_cidr(ip_address, cidr)) {
      return true;
    }
  }
  return false;
}

// ============================================================================
// BaseAuth (перевод synapse/api/auth/base.py)
// ============================================================================

BaseAuth::BaseAuth(AuthStoreInterface* store, BaseAuthConfig config)
    : store_(store), config_(std::move(config)) {}

std::pair<std::string, std::optional<std::string>> BaseAuth::check_user_in_room(
    const std::string& room_id,
    const AuthRequester& requester,
    bool allow_departed_users) const {
  if (store_ == nullptr) {
    throw SynapseError(
        HttpStatus::INTERNAL_SERVER_ERROR, "Auth store is not configured");
  }

  const std::string& user_id = requester.user_id;
  const auto [membership, member_event_id] =
      store_->get_local_current_membership_for_user_in_room(user_id, room_id);

  if (membership.has_value() && !membership->empty()) {
    if (*membership == Membership::JOIN) {
      return {*membership, member_event_id};
    }

    if (allow_departed_users && *membership == Membership::LEAVE) {
      const bool forgot = store_->did_forget(user_id, room_id);
      if (!forgot && member_event_id.has_value()) {
        const auto leave_event = store_->get_event(*member_event_id);
        // Out-of-band leave (отклонённое удалённое приглашение или отозванный knock)
        // хранится как outlier без состояния комнаты — пользователь никогда не был в комнате.
        if (leave_event.has_value() &&
            !(leave_event->is_outlier &&
              leave_event->is_out_of_band_membership)) {
          return {*membership, member_event_id};
        }
      }
    }
  }

  throw UnstableSpecAuthError(
      HttpStatus::FORBIDDEN,
      "User " + user_id + " not in room " + room_id,
      Codes::NOT_JOINED);
}

std::pair<std::string, std::optional<std::string>>
BaseAuth::check_user_in_room_or_world_readable(
    const std::string& room_id,
    const AuthRequester& requester,
    bool allow_departed_users) const {
  auto trace_scope =
      pcp::logging::start_active_span("check_user_in_room_or_world_readable");

  std::string membership;
  std::optional<std::string> member_event_id;
  try {
    auto res = check_user_in_room(room_id, requester, allow_departed_users);
    membership = std::move(res.first);
    member_event_id = std::move(res.second);
  } catch (const AuthError&) {
    if (is_world_readable(room_id)) {
      return {std::string(Membership::JOIN), std::nullopt};
    }
    throw AuthError(
        HttpStatus::FORBIDDEN,
        "User " + requester.user_id + " not in room " + room_id +
            ", and room previews are disabled");
  }

  // Разрешаем пользователям, покинувшим комнату объявлений сервера, продолжать её чтение.
  if (membership != Membership::JOIN && is_server_announcement_room(room_id) &&
      is_world_readable(room_id)) {
    return {std::string(Membership::JOIN), std::nullopt};
  }

  return {std::move(membership), std::move(member_event_id)};
}

bool BaseAuth::is_world_readable(const std::string& room_id) const {
  if (store_ == nullptr) {
    return false;
  }
  const auto visibility = store_->get_current_state_event(
      room_id, EventTypes::RoomHistoryVisibility, "");
  if (!visibility.has_value() || !visibility->content.is_object()) {
    return false;
  }
  const auto it = visibility->content.find("history_visibility");
  return it != visibility->content.end() && it->is_string() &&
         it->get_ref<const std::string&>() == HistoryVisibility::WORLD_READABLE;
}

bool BaseAuth::is_server_announcement_room(const std::string& room_id) const {
  if (store_ == nullptr) {
    return false;
  }
  const auto rooms = store_->get_server_announcement_room_ids();
  return rooms.find(room_id) != rooms.end();
}

void BaseAuth::validate_appservice_can_control_user_id(
    const AppServiceRecord& app_service, const std::string& user_id) const {
  // Сервису приложений всегда разрешено действовать от имени собственного sender.
  if (app_service.sender == user_id) {
    return;
  }
  if (!app_service.is_interested_in_user(user_id)) {
    throw AuthError(
        HttpStatus::FORBIDDEN,
        "Application service cannot masquerade as this user (" + user_id +
            ").");
  }
  if (store_ == nullptr || !store_->get_user_by_id(user_id).has_value()) {
    throw AuthError(
        HttpStatus::FORBIDDEN,
        "Application service has not registered this user (" + user_id + ")");
  }
}

bool BaseAuth::check_can_change_room_list(
    const std::string& room_id, const AuthRequester& requester) const {
  if (is_server_admin(requester)) {
    return true;
  }

  (void)check_user_in_room(room_id, requester);

  if (store_ == nullptr) {
    throw SynapseError(
        HttpStatus::INTERNAL_SERVER_ERROR, "Auth store is not configured");
  }

  const auto power_levels_event =
      store_->get_current_state_event(room_id, EventTypes::PowerLevels, "");
  const auto create_event =
      store_->get_current_state_event(room_id, EventTypes::Create, "");

  const std::int64_t send_level = compute_send_level(
      EventTypes::CanonicalAlias, /*is_state_event=*/true, power_levels_event);
  const std::int64_t user_level = compute_user_power_level(
      requester.user_id, create_event, power_levels_event);

  return user_level >= send_level;
}

std::optional<AuthRequester> BaseAuth::get_optional_user_by_req(
    AuthHttpRequest& request,
    bool allow_guest,
    bool allow_expired,
    bool allow_locked) {
  if (!has_access_token(request)) {
    return std::nullopt;
  }
  return get_user_by_req(request, allow_guest, allow_expired, allow_locked);
}

bool BaseAuth::has_access_token(const AuthHttpRequest& request) {
  const auto query_param = request.get_query_param("access_token");
  const auto auth_headers = request.get_raw_headers("Authorization");
  return query_param.has_value() || !auth_headers.empty();
}

std::string BaseAuth::get_access_token_from_request(
    const AuthHttpRequest& request) {
  const auto auth_headers = request.get_raw_headers("Authorization");
  const bool has_query_key = request.has_query_param("access_token");
  const auto query_param = request.get_query_param("access_token");

  if (!auth_headers.empty()) {
    if (has_query_key) {
      throw MissingClientTokenError(
          "Mixing Authorization headers and access_token query parameters.");
    }
    if (auth_headers.size() > 1) {
      throw MissingClientTokenError("Too many Authorization headers.");
    }

    // Разбираем заголовок строго как "Bearer <token>" (два сегмента через один пробел).
    const std::string& header_val = auth_headers[0];
    const std::size_t first_space = header_val.find(' ');
    if (first_space == std::string::npos) {
      throw MissingClientTokenError("Invalid Authorization header.");
    }
    const std::size_t second_space = header_val.find(' ', first_space + 1);
    if (second_space != std::string::npos) {
      throw MissingClientTokenError("Invalid Authorization header.");
    }

    const std::string_view scheme =
        std::string_view(header_val).substr(0, first_space);
    const std::string_view token =
        std::string_view(header_val).substr(first_space + 1);

    if (scheme != "Bearer" || !pcp::util::is_ascii(token)) {
      throw MissingClientTokenError("Invalid Authorization header.");
    }
    return std::string(token);
  }

  if (!query_param.has_value() || query_param->empty()) {
    throw MissingClientTokenError();
  }
  if (!pcp::util::is_ascii(*query_param)) {
    throw MissingClientTokenError("Invalid access_token query parameter.");
  }
  return *query_param;
}

std::optional<AuthRequester> BaseAuth::get_appservice_user(
    const AuthHttpRequest& request, const std::string& access_token) const {
  if (store_ == nullptr) {
    return std::nullopt;
  }

  const auto app_service = store_->get_app_service_by_token(access_token);
  if (!app_service.has_value()) {
    return std::nullopt;
  }

  if (!app_service->ip_range_whitelist.empty()) {
    const std::string_view ip = request.client_ip.has_value()
                                    ? std::string_view(*request.client_ip)
                                    : std::string_view{};
    if (!app_service->is_ip_whitelisted(ip)) {
      return std::nullopt;
    }
  }

  std::string effective_user_id;
  if (const auto user_id_arg = request.get_query_param("user_id");
      user_id_arg.has_value()) {
    effective_user_id = *user_id_arg;
    validate_appservice_can_control_user_id(*app_service, effective_user_id);
  } else {
    effective_user_id = app_service->sender;
  }

  std::optional<std::string> effective_device_id;
  if (const auto device_id_arg = request.get_query_param("device_id");
      device_id_arg.has_value() && !device_id_arg->empty()) {
    effective_device_id = *device_id_arg;
    if (!store_->device_exists(effective_user_id, *effective_device_id)) {
      throw AuthError(
          HttpStatus::BAD_REQUEST,
          "Application service trying to use a device that doesn't exist ('" +
              *effective_device_id + "' for " + effective_user_id + ")",
          Codes::UNKNOWN_DEVICE);
    }
  }

  return create_auth_requester(
      std::move(effective_user_id),
      std::nullopt,
      /*is_guest=*/false,
      /*scope=*/{},
      /*shadow_banned=*/false,
      std::move(effective_device_id),
      app_service->id);
}

std::optional<AuthRequester> BaseAuth::get_appservice_by_req(
    const AuthHttpRequest& request) const {
  const std::string access_token = get_access_token_from_request(request);
  return get_appservice_user(request, access_token);
}

void BaseAuth::assert_requester_has_scope(
    const AuthRequester& requester, std::string_view scope) const {
  if (requester.scope.find(std::string(scope)) != requester.scope.end()) {
    return;
  }

  if (requester.app_service_id.has_value() && store_ != nullptr) {
    const auto app_service =
        store_->get_app_service_by_id(*requester.app_service_id);
    if (app_service.has_value() && app_service->has_scope(scope)) {
      return;
    }
  }

  throw AuthError(
      HttpStatus::FORBIDDEN, "Missing " + std::string(scope) + " scope");
}

void BaseAuth::record_request(
    const AuthHttpRequest& request, const AuthRequester& requester) const {
  if (store_ == nullptr) {
    return;
  }
  if (!request.client_ip.has_value() || request.client_ip->empty()) {
    return;
  }
  if (requester.app_service_id.has_value() &&
      !config_.track_appservice_user_ips) {
    return;
  }

  const std::string user_agent = request.get_user_agent();
  const std::string access_token = get_access_token_from_request(request);

  const std::optional<std::string> recorded_device_id =
      (!requester.device_id.has_value() && requester.app_service_id.has_value())
          ? std::optional<std::string>("dummy-device")
          : requester.device_id;

  const std::string& auth_entity = requester.effective_authenticated_entity();
  store_->insert_client_ip(
      auth_entity,
      access_token,
      *request.client_ip,
      user_agent,
      recorded_device_id);

  // При puppeting дополнительно фиксируем IP целевого пользователя, если включено в конфиге.
  if (requester.user_id != auth_entity && config_.track_puppeted_user_ips) {
    store_->insert_client_ip(
        requester.user_id,
        access_token,
        *request.client_ip,
        user_agent,
        requester.device_id);
  }
}

void BaseAuth::apply_tracing_tags(const AuthRequester& requester) const {
  // parent_span передаётся вызывающим кодом (см. InternalAuth / MasAuth).
  // Данный метод настраивает активный спан, если он есть.
  auto span = pcp::logging::active_span();
  if (!span) {
    return;
  }
  const std::string& auth_entity = requester.effective_authenticated_entity();
  if (config_.force_tracing_for_users.contains(auth_entity)) {
    pcp::logging::force_tracing(span);
  }
  span->set_tag("authenticated_entity", auth_entity);
  span->set_tag("user_id", requester.user_id);
  if (requester.device_id.has_value()) {
    span->set_tag("device_id", *requester.device_id);
  }
  if (requester.app_service_id.has_value()) {
    span->set_tag("appservice_id", *requester.app_service_id);
  }
}

// ============================================================================
// InternalAuth (перевод synapse/api/auth/internal.py)
// ============================================================================

InternalAuth::InternalAuth(
    AuthStoreInterface* store,
    pcp::util::Clock& clock,
    AccountValidityInterface* account_validity,
    MacaroonVerifierInterface* macaroon_verifier,
    BaseAuthConfig config)
    : BaseAuth(store, std::move(config)),
      clock_(&clock),
      account_validity_(account_validity),
      macaroon_verifier_(macaroon_verifier) {}

AuthRequester InternalAuth::get_user_by_req(
    AuthHttpRequest& request,
    bool allow_guest,
    bool allow_expired,
    bool allow_locked) {
  auto parent_span = pcp::logging::active_span();
  auto scope = pcp::logging::start_active_span("get_user_by_req");

  AuthRequester requester =
      wrapped_get_user_by_req(request, allow_guest, allow_expired, allow_locked);

  if (parent_span) {
    const std::string& auth_entity = requester.effective_authenticated_entity();
    if (config_.force_tracing_for_users.contains(auth_entity)) {
      pcp::logging::force_tracing();
      pcp::logging::force_tracing(parent_span);
    }
    parent_span->set_tag("authenticated_entity", auth_entity);
    parent_span->set_tag("user_id", requester.user_id);
    if (requester.device_id.has_value()) {
      parent_span->set_tag("device_id", *requester.device_id);
    }
    if (requester.app_service_id.has_value()) {
      parent_span->set_tag("appservice_id", *requester.app_service_id);
    }
  }
  return requester;
}

AuthRequester InternalAuth::get_user_by_req_experimental_feature(
    AuthHttpRequest& request,
    const ExperimentalFeatureDescriptor& feature,
    bool allow_guest,
    bool allow_expired,
    bool allow_locked) {
  try {
    AuthRequester requester =
        get_user_by_req(request, allow_guest, allow_expired, allow_locked);
    if (store_ != nullptr &&
        store_->is_feature_enabled(requester.user_id, feature.internal_name)) {
      return requester;
    }
    throw UnrecognizedRequestError(
        "Unrecognized request", HttpStatus::NOT_FOUND);
  } catch (const AuthError&) {
    if (feature.globally_enabled) {
      throw;
    }
    throw UnrecognizedRequestError(
        "Unrecognized request", HttpStatus::NOT_FOUND);
  } catch (const InvalidClientTokenError&) {
    if (feature.globally_enabled) {
      throw;
    }
    throw UnrecognizedRequestError(
        "Unrecognized request", HttpStatus::NOT_FOUND);
  }
}

AuthRequester InternalAuth::wrapped_get_user_by_req(
    AuthHttpRequest& request,
    bool allow_guest,
    bool allow_expired,
    bool allow_locked) {
  const std::string access_token = get_access_token_from_request(request);

  std::optional<AuthRequester> requester =
      get_appservice_user(request, access_token);
  if (!requester.has_value()) {
    requester = get_user_by_access_token(access_token, allow_expired);

    // Отклоняем запрос, если учётная запись заблокирована.
    if (!allow_locked && store_ != nullptr &&
        store_->get_user_locked_status(requester->user_id)) {
      throw UserLockedError();
    }

    // Отклоняем запрос, если срок действия учётной записи истёк (только для обычных пользователей).
    if (!allow_expired && account_validity_ != nullptr &&
        account_validity_->is_user_expired(requester->user_id)) {
      throw AuthError(
          HttpStatus::FORBIDDEN,
          "User account has expired",
          Codes::EXPIRED_ACCOUNT);
    }
  }

  record_request(request, *requester);

  if (requester->is_guest && !allow_guest) {
    throw AuthError(
        HttpStatus::FORBIDDEN,
        "Guest access not allowed",
        Codes::GUEST_ACCESS_FORBIDDEN);
  }

  request.requester = *requester;
  return *requester;
}

AuthRequester InternalAuth::get_user_by_access_token(
    const std::string& token, bool allow_expired) {
  if (store_ != nullptr) {
    const auto user_info = store_->get_user_by_access_token(token);
    if (user_info.has_value()) {
      if (!allow_expired && user_info->valid_until_ms.has_value() &&
          *user_info->valid_until_ms < clock_->time_msec()) {
        // Срок действия access token истёк — выполняем soft_logout.
        throw InvalidClientTokenError(
            "Access token has expired", /*soft_logout=*/true);
      }

      if (user_info->token_id.has_value()) {
        store_->mark_access_token_as_used(*user_info->token_id);
      }

      return create_auth_requester(
          user_info->user_id,
          user_info->token_id,
          user_info->is_guest,
          /*scope=*/{},
          user_info->shadow_banned,
          user_info->device_id,
          /*app_service_id=*/std::nullopt,
          user_info->token_owner);
    }
  }

  // Если токен не найден в БД, проверяем его как гостевой macaroon.
  return get_guest_user_from_access_token(token);
}

AuthRequester InternalAuth::get_guest_user_from_access_token(
    const std::string& token) const {
  if (macaroon_verifier_ == nullptr) {
    throw InvalidClientTokenError("Invalid access token passed.");
  }

  try {
    const std::string user_id = macaroon_verifier_->verify_guest_token(token);

    if (store_ == nullptr) {
      throw InvalidClientTokenError("Unknown user_id " + user_id);
    }
    const auto stored_user = store_->get_user_by_id(user_id);
    if (!stored_user.has_value()) {
      throw InvalidClientTokenError("Unknown user_id " + user_id);
    }
    if (!stored_user->is_guest) {
      throw InvalidClientTokenError("Guest access token used for regular user");
    }

    return create_auth_requester(
        user_id,
        std::nullopt,
        /*is_guest=*/true,
        /*scope=*/{},
        /*shadow_banned=*/false,
        std::string(GUEST_DEVICE_ID),
        std::nullopt,
        user_id);
  } catch (const InvalidClientTokenError&) {
    throw;
  } catch (const MacaroonError& e) {
    auth_internal_logger()->warning(
        std::string("Invalid access token in auth: MacaroonError ") + e.what() +
        ".");
    throw InvalidClientTokenError("Invalid access token passed.");
  } catch (const std::invalid_argument& e) {
    auth_internal_logger()->warning(
        std::string("Invalid access token in auth: invalid_argument ") +
        e.what() + ".");
    throw InvalidClientTokenError("Invalid access token passed.");
  }
}

bool InternalAuth::is_server_admin(const AuthRequester& requester) const {
  if (store_ == nullptr) {
    return false;
  }
  return store_->is_server_admin(requester.user_id);
}

// ============================================================================
// MasAuth (перевод synapse/api/auth/mas.py)
// ============================================================================

ServerMetadata ServerMetadata::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw std::invalid_argument("ServerMetadata must be a JSON object");
  }
  const auto it = j.find("account_management_uri");
  if (it == j.end() || !it->is_string()) {
    throw std::invalid_argument(
        "ServerMetadata requires string 'account_management_uri'");
  }
  ServerMetadata md;
  md.account_management_uri = it->get<std::string>();
  md.raw_metadata = j;
  return md;
}

pcp::Json ServerMetadata::to_dict() const {
  pcp::Json out = raw_metadata.is_object() ? raw_metadata : pcp::Json::object();
  out["account_management_uri"] = account_management_uri;
  return out;
}

std::unordered_set<std::string> IntrospectionResponse::get_scope_set() const {
  std::unordered_set<std::string> result;
  if (!scope.has_value() || scope->empty()) {
    return result;
  }
  const std::string& s = *scope;
  std::size_t pos = 0;
  while (pos < s.size()) {
    const std::size_t next = s.find(' ', pos);
    const std::size_t len =
        (next == std::string::npos) ? (s.size() - pos) : (next - pos);
    if (len > 0) {
      result.insert(s.substr(pos, len));
    }
    if (next == std::string::npos) {
      break;
    }
    pos = next + 1;
  }
  return result;
}

bool IntrospectionResponse::is_active(std::int64_t now_ms) const noexcept {
  if (!active) {
    return false;
  }
  // Токены совместимости не истекают и не содержат поля expires_in.
  if (!expires_in.has_value()) {
    return true;
  }
  const std::int64_t absolute_expiry_ms = (*expires_in) * 1000 + retrieved_at_ms;
  return now_ms < absolute_expiry_ms;
}

IntrospectionResponse IntrospectionResponse::from_json(
    const pcp::Json& j, std::int64_t retrieved_at_ms) {
  if (!j.is_object()) {
    throw std::invalid_argument(
        "The introspection endpoint returned an invalid JSON response");
  }
  const auto active_it = j.find("active");
  if (active_it == j.end() || !active_it->is_boolean()) {
    throw std::invalid_argument(
        "The introspection endpoint returned an invalid JSON response");
  }

  IntrospectionResponse resp;
  resp.retrieved_at_ms = retrieved_at_ms;
  resp.active = active_it->get<bool>();
  resp.scope = strict_optional_string(j, "scope");
  resp.username = strict_optional_string(j, "username");
  resp.sub = strict_optional_string(j, "sub");
  resp.device_id = strict_optional_string(j, "device_id");
  resp.expires_in = strict_optional_int(j, "expires_in");

  // Сохраняем дополнительные поля (ConfigDict(extra="allow")).
  resp.extra = pcp::Json::object();
  for (auto it = j.begin(); it != j.end(); ++it) {
    const std::string& k = it.key();
    if (k != "active" && k != "scope" && k != "username" && k != "sub" &&
        k != "device_id" && k != "expires_in" && k != "retrieved_at_ms") {
      resp.extra[k] = it.value();
    }
  }
  return resp;
}

pcp::Json IntrospectionResponse::to_dict() const {
  pcp::Json out = extra.is_object() ? extra : pcp::Json::object();
  out["retrieved_at_ms"] = retrieved_at_ms;
  out["active"] = active;
  if (scope.has_value()) {
    out["scope"] = *scope;
  }
  if (username.has_value()) {
    out["username"] = *username;
  }
  if (sub.has_value()) {
    out["sub"] = *sub;
  }
  if (device_id.has_value()) {
    out["device_id"] = *device_id;
  }
  if (expires_in.has_value()) {
    out["expires_in"] = *expires_in;
  }
  return out;
}

std::string form_urlencode(
    const std::vector<std::pair<std::string, std::string>>& params) {
  auto encode_component = [](std::string_view input) -> std::string {
    std::ostringstream oss;
    oss << std::uppercase << std::hex;
    for (unsigned char c : input) {
      if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
          (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' ||
          c == '~') {
        oss << static_cast<char>(c);
      } else if (c == ' ') {
        oss << '+';
      } else {
        oss << '%' << std::setw(2) << std::setfill('0')
            << static_cast<unsigned int>(c);
      }
    }
    return oss.str();
  };

  std::string out;
  for (std::size_t i = 0; i < params.size(); ++i) {
    if (i > 0) {
      out.push_back('&');
    }
    out += encode_component(params[i].first);
    out.push_back('=');
    out += encode_component(params[i].second);
  }
  return out;
}

MasAuth::MasAuth(
    AuthStoreInterface* store,
    pcp::util::Clock& clock,
    std::string server_name,
    MasConfig mas_config,
    MasHttpClientInterface* http_client,
    BaseAuthConfig base_config)
    : BaseAuth(store, std::move(base_config)),
      server_name_(std::move(server_name)),
      clock_(&clock),
      mas_config_(std::move(mas_config)),
      http_client_(http_client) {}

std::string MasAuth::metadata_url() const {
  return strip_trailing_slashes(mas_config_.endpoint) +
         "/.well-known/openid-configuration";
}

std::string MasAuth::introspection_endpoint() const {
  return strip_trailing_slashes(mas_config_.endpoint) + "/oauth2/introspect";
}

ServerMetadata MasAuth::get_or_load_metadata() {
  {
    std::lock_guard<std::mutex> lock(metadata_mutex_);
    if (cached_metadata_.has_value()) {
      return *cached_metadata_;
    }
  }

  if (http_client_ == nullptr) {
    throw SynapseError(
        HttpStatus::SERVICE_UNAVAILABLE, "MAS HTTP client is not configured");
  }

  // Загружаем вне блокировки; при ошибке не кэшируем (аналог RetryOnExceptionCachedCall).
  const pcp::Json response = http_client_->get_json(metadata_url());
  ServerMetadata metadata = ServerMetadata::from_json(response);

  {
    std::lock_guard<std::mutex> lock(metadata_mutex_);
    cached_metadata_ = metadata;
  }
  return metadata;
}

std::string MasAuth::account_management_url() {
  return get_or_load_metadata().account_management_uri;
}

pcp::Json MasAuth::auth_metadata() {
  return get_or_load_metadata().to_dict();
}

bool MasAuth::is_request_using_the_shared_secret(
    const AuthHttpRequest& request) const {
  const std::string access_token = get_access_token_from_request(request);
  if (mas_config_.shared_secret.empty()) {
    return false;
  }
  return pcp::util::constant_time_compare(
      access_token, mas_config_.shared_secret);
}

bool MasAuth::is_server_admin(const AuthRequester& requester) const {
  return requester.scope.find(std::string(SYNAPSE_ADMIN_SCOPE)) !=
         requester.scope.end();
}

IntrospectionResponse MasAuth::introspect_token_network(
    const std::string& token, bool& should_cache) {
  should_cache = false;

  if (http_client_ == nullptr) {
    throw std::runtime_error("MAS HTTP client is not configured");
  }

  std::unordered_map<std::string, std::string> raw_headers = {
      {"Content-Type", "application/x-www-form-urlencoded"},
      {"Accept", "application/json"},
      {"Authorization", "Bearer " + mas_config_.shared_secret},
      // Уведомляем MAS 0.15+ о поддержке явного поля device_id вне строки scope.
      {"X-MAS-Supports-Device-Id", "1"},
  };

  const std::string body =
      form_urlencode({{"token", token}, {"token_type_hint", "access_token"}});

  auth_mas_logger()->debug("Fetching token from MAS");
  const double start_time = clock_->time();
  std::string resp_body;

  try {
    auto span_scope = pcp::logging::start_active_span("mas-introspect-token");
    pcp::logging::inject_request_headers(raw_headers);
    resp_body = http_client_->post_form(
        introspection_endpoint(),
        raw_headers,
        body,
        MAS_INTROSPECTION_RESPONSE_LIMIT);
  } catch (const HttpResponseException& e) {
    const double end_time = clock_->time();
    introspection_response_timer()
        .labels(pcp::metrics::LabelMap{
            {"code", std::to_string(e.code)},
            {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name_},
        })
        .observe(end_time - start_time);
    throw;
  } catch (...) {
    const double end_time = clock_->time();
    introspection_response_timer()
        .labels(pcp::metrics::LabelMap{
            {"code", "ERR"},
            {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name_},
        })
        .observe(end_time - start_time);
    throw;
  }

  auth_mas_logger()->debug("Fetched token from MAS");
  const double end_time = clock_->time();
  introspection_response_timer()
      .labels(pcp::metrics::LabelMap{
          {"code", "200"},
          {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name_},
      })
      .observe(end_time - start_time);

  const pcp::Json raw_response = pcp::util::decode_json(resp_body);
  IntrospectionResponse response =
      IntrospectionResponse::from_json(raw_response, clock_->time_msec());

  should_cache = true;
  return response;
}

IntrospectionResponse MasAuth::introspect_token_cached(
    const std::string& token) {
  const std::int64_t now_ms = clock_->time_msec();
  {
    std::lock_guard<std::mutex> lock(cache_mutex_);
    if (const auto it = introspection_cache_.find(token);
        it != introspection_cache_.end()) {
      if (now_ms < it->second.expires_at_ms) {
        return it->second.response;
      }
      introspection_cache_.erase(it);
    }
  }

  bool should_cache = false;
  IntrospectionResponse response =
      introspect_token_network(token, should_cache);

  if (should_cache && mas_config_.introspection_cache_ttl_ms > 0) {
    const std::int64_t expiry =
        clock_->time_msec() + mas_config_.introspection_cache_ttl_ms;
    std::lock_guard<std::mutex> lock(cache_mutex_);
    introspection_cache_[token] = CachedIntrospectionEntry{response, expiry};
  }

  return response;
}

AuthRequester MasAuth::get_user_by_req(
    AuthHttpRequest& request,
    bool /*allow_guest*/,
    bool allow_expired,
    bool /*allow_locked*/) {
  auto parent_span = pcp::logging::active_span();
  auto scope = pcp::logging::start_active_span("get_user_by_req");

  const std::string access_token = get_access_token_from_request(request);

  std::optional<AuthRequester> requester =
      get_appservice_user(request, access_token);
  if (!requester.has_value()) {
    requester = get_user_by_access_token(access_token, allow_expired);
  }

  record_request(request, *requester);
  request.requester = *requester;

  if (parent_span) {
    const std::string& auth_entity = requester->effective_authenticated_entity();
    if (config_.force_tracing_for_users.contains(auth_entity)) {
      pcp::logging::force_tracing();
      pcp::logging::force_tracing(parent_span);
    }
    parent_span->set_tag("authenticated_entity", auth_entity);
    parent_span->set_tag("user_id", requester->user_id);
    if (requester->device_id.has_value()) {
      parent_span->set_tag("device_id", *requester->device_id);
    }
    if (requester->app_service_id.has_value()) {
      parent_span->set_tag("appservice_id", *requester->app_service_id);
    }
  }

  return *requester;
}

AuthRequester MasAuth::get_user_by_access_token(
    const std::string& token, bool /*allow_expired*/) {
  IntrospectionResponse introspection_result;
  try {
    introspection_result = introspect_token_cached(token);
  } catch (const std::exception& e) {
    auth_mas_logger()->error(
        std::string("Failed to introspect token: ") + e.what());
    throw SynapseError(
        HttpStatus::SERVICE_UNAVAILABLE,
        "Unable to introspect the access token");
  } catch (...) {
    auth_mas_logger()->error("Failed to introspect token");
    throw SynapseError(
        HttpStatus::SERVICE_UNAVAILABLE,
        "Unable to introspect the access token");
  }

  if (!introspection_result.is_active(clock_->time_msec())) {
    throw InvalidClientTokenError("Token is not active");
  }

  const auto scope = introspection_result.get_scope_set();

  if (scope.find(std::string(UNSTABLE_SCOPE_MATRIX_API)) == scope.end() &&
      scope.find(std::string(STABLE_SCOPE_MATRIX_API)) == scope.end()) {
    throw InvalidClientTokenError(
        "Token doesn't grant access to the Matrix C-S API");
  }

  if (!introspection_result.username.has_value()) {
    throw AuthError(
        HttpStatus::INTERNAL_SERVER_ERROR,
        "Invalid username claim in the introspection result");
  }

  const std::string user_id =
      "@" + *introspection_result.username + ":" + server_name_;

  if (store_ == nullptr || !store_->get_user_by_id(user_id).has_value()) {
    throw AuthError(HttpStatus::INTERNAL_SERVER_ERROR, "User not found");
  }

  // Явный device_id передаётся для compatibility-сессий; иначе извлекаем из scope.
  std::optional<std::string> device_id = introspection_result.device_id;
  if (!device_id.has_value()) {
    std::unordered_set<std::string> device_ids;
    for (const auto& tok : scope) {
      if (tok.starts_with(UNSTABLE_SCOPE_MATRIX_DEVICE_PREFIX)) {
        device_ids.insert(
            tok.substr(UNSTABLE_SCOPE_MATRIX_DEVICE_PREFIX.size()));
      } else if (tok.starts_with(STABLE_SCOPE_MATRIX_DEVICE_PREFIX)) {
        device_ids.insert(tok.substr(STABLE_SCOPE_MATRIX_DEVICE_PREFIX.size()));
      }
    }

    if (device_ids.size() > 1) {
      throw AuthError(
          HttpStatus::INTERNAL_SERVER_ERROR, "Multiple device IDs in scope");
    }
    if (!device_ids.empty()) {
      device_id = *device_ids.begin();
    }
  }

  if (device_id.has_value()) {
    if (device_id->empty() || device_id->size() > 255) {
      throw AuthError(
          HttpStatus::INTERNAL_SERVER_ERROR,
          "Invalid device ID in introspection result");
    }

    // Проверяем существование устройства: при выходе из сессии MAS удаляет устройство.
    if (!store_->device_exists(user_id, *device_id)) {
      invalidate_cached_token(token);
      throw InvalidClientTokenError("Token is not active");
    }
  }

  return create_auth_requester(
      user_id,
      std::nullopt,
      /*is_guest=*/false,
      scope,
      /*shadow_banned=*/false,
      std::move(device_id));
}

AuthRequester MasAuth::get_user_by_req_experimental_feature(
    AuthHttpRequest& request,
    const ExperimentalFeatureDescriptor& feature,
    bool allow_guest,
    bool allow_expired,
    bool allow_locked) {
  try {
    AuthRequester requester =
        get_user_by_req(request, allow_guest, allow_expired, allow_locked);
    if (store_ != nullptr &&
        store_->is_feature_enabled(requester.user_id, feature.internal_name)) {
      return requester;
    }
    throw UnrecognizedRequestError(
        "Unrecognized request", HttpStatus::NOT_FOUND);
  } catch (const AuthError&) {
    if (feature.globally_enabled) {
      throw;
    }
    throw UnrecognizedRequestError(
        "Unrecognized request", HttpStatus::NOT_FOUND);
  } catch (const InvalidClientTokenError&) {
    if (feature.globally_enabled) {
      throw;
    }
    throw UnrecognizedRequestError(
        "Unrecognized request", HttpStatus::NOT_FOUND);
  }
}

void MasAuth::invalidate_cached_token(const std::string& token) {
  std::lock_guard<std::mutex> lock(cache_mutex_);
  introspection_cache_.erase(token);
}

void MasAuth::clear_introspection_cache() {
  std::lock_guard<std::mutex> lock(cache_mutex_);
  introspection_cache_.clear();
}

void MasAuth::clear_metadata_cache() {
  std::lock_guard<std::mutex> lock(metadata_mutex_);
  cached_metadata_.reset();
}

std::size_t MasAuth::cached_introspection_count() const {
  std::lock_guard<std::mutex> lock(cache_mutex_);
  return introspection_cache_.size();
}

}  // namespace pcp::api
