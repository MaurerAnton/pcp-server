#include "pcp/types/rest_types.hpp"

#include <algorithm>
#include <charconv>
#include <limits>
#include <sstream>

namespace pcp::types {

namespace {

using pcp::api::Codes;
using pcp::api::Direction;
using pcp::api::HttpStatus;
using pcp::api::SynapseError;

std::int64_t require_strict_int(
    const pcp::Json& value, std::string_view field_name) {
  if (!value.is_number_integer()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Field '" + std::string(field_name) + "' must be an integer",
        Codes::INVALID_PARAM);
  }
  if (value.is_number_unsigned()) {
    const auto u = value.get<std::uint64_t>();
    if (u > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
      throw SynapseError(
          HttpStatus::BAD_REQUEST,
          "Field '" + std::string(field_name) + "' integer overflow",
          Codes::INVALID_PARAM);
    }
    return static_cast<std::int64_t>(u);
  }
  return value.get<std::int64_t>();
}

bool require_strict_bool(const pcp::Json& value, std::string_view field_name) {
  if (!value.is_boolean()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Field '" + std::string(field_name) + "' must be a boolean",
        Codes::INVALID_PARAM);
  }
  return value.get<bool>();
}

std::string require_strict_string(
    const pcp::Json& value, std::string_view field_name) {
  if (!value.is_string()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Field '" + std::string(field_name) + "' must be a string",
        Codes::INVALID_PARAM);
  }
  return value.get<std::string>();
}

std::vector<std::string> require_strict_string_list(
    const pcp::Json& value, std::string_view field_name) {
  if (!value.is_array()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Field '" + std::string(field_name) + "' must be a list of strings",
        Codes::INVALID_PARAM);
  }
  std::vector<std::string> out;
  out.reserve(value.size());
  for (const auto& item : value) {
    if (!item.is_string()) {
      throw SynapseError(
          HttpStatus::BAD_REQUEST,
          "All elements of '" + std::string(field_name) + "' must be strings",
          Codes::INVALID_PARAM);
    }
    out.push_back(item.get<std::string>());
  }
  return out;
}

std::vector<std::optional<std::string>> require_optional_string_list(
    const pcp::Json& value, std::string_view field_name) {
  if (!value.is_array()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Field '" + std::string(field_name) + "' must be a list",
        Codes::INVALID_PARAM);
  }
  std::vector<std::optional<std::string>> out;
  out.reserve(value.size());
  for (const auto& item : value) {
    if (item.is_null()) {
      out.push_back(std::nullopt);
    } else if (item.is_string()) {
      out.push_back(item.get<std::string>());
    } else {
      throw SynapseError(
          HttpStatus::BAD_REQUEST,
          "Elements of '" + std::string(field_name) + "' must be strings or null",
          Codes::INVALID_PARAM);
    }
  }
  return out;
}

bool is_parseable_int_string(std::string_view s) noexcept {
  if (s.empty()) {
    return false;
  }
  std::size_t idx = 0;
  // В Python int() допускает пробелы по краям и ведущий '+'/'-'.
  while (idx < s.size() &&
         (s[idx] == ' ' || s[idx] == '\t' || s[idx] == '\n' || s[idx] == '\r')) {
    ++idx;
  }
  std::size_t end = s.size();
  while (end > idx &&
         (s[end - 1] == ' ' || s[end - 1] == '\t' || s[end - 1] == '\n' ||
          s[end - 1] == '\r')) {
    --end;
  }
  if (idx >= end) {
    return false;
  }
  std::string_view trimmed = s.substr(idx, end - idx);
  if (trimmed[0] == '+') {
    trimmed.remove_prefix(1);
    if (trimmed.empty() || trimmed[0] == '-' || trimmed[0] == '+') {
      return false;
    }
  }
  std::int64_t out = 0;
  const auto [ptr, ec] =
      std::from_chars(trimmed.data(), trimmed.data() + trimmed.size(), out);
  return ec == std::errc{} && ptr == trimmed.data() + trimmed.size();
}

void validate_user_id_array(
    const std::vector<std::string>& ids, std::string_view field_name) {
  for (const auto& uid : ids) {
    if (!UserID::is_valid(uid)) {
      throw SynapseError(
          HttpStatus::BAD_REQUEST,
          "Invalid user_id in '" + std::string(field_name) + "': " + uid);
    }
  }
}

void validate_room_id_array(
    const std::vector<std::string>& ids, std::string_view field_name) {
  for (const auto& rid : ids) {
    if (!RoomID::is_valid(rid)) {
      throw SynapseError(
          HttpStatus::BAD_REQUEST,
          "Invalid room_id in '" + std::string(field_name) + "': " + rid);
    }
  }
}

bool contains_string(
    const std::vector<std::string>& vec, std::string_view target) noexcept {
  for (const auto& item : vec) {
    if (item == target) {
      return true;
    }
  }
  return false;
}

}  // namespace

// ============================================================================
// Константы и типы обработчиков (synapse/types/handlers/__init__.py)
// ============================================================================

const std::set<std::string>& sliding_sync_default_bump_event_types_set() {
  static const std::set<std::string> kSet = [] {
    std::set<std::string> s;
    for (const auto ev_type : SLIDING_SYNC_DEFAULT_BUMP_EVENT_TYPES) {
      s.emplace(ev_type);
    }
    return s;
  }();
  return kSet;
}

pcp::Json ShutdownRoomParams::to_json() const {
  pcp::Json j = pcp::Json::object();
  j["requester_user_id"] = requester_user_id.has_value()
                               ? pcp::Json(*requester_user_id)
                               : pcp::Json(nullptr);
  j["new_room_user_id"] = new_room_user_id.has_value()
                              ? pcp::Json(*new_room_user_id)
                              : pcp::Json(nullptr);
  j["new_room_name"] =
      new_room_name.has_value() ? pcp::Json(*new_room_name) : pcp::Json(nullptr);
  j["message"] = message.has_value() ? pcp::Json(*message) : pcp::Json(nullptr);
  j["block"] = block;
  j["purge"] = purge;
  j["force_purge"] = force_purge;
  return j;
}

ShutdownRoomParams ShutdownRoomParams::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "ShutdownRoomParams must be a JSON object",
        Codes::INVALID_PARAM);
  }
  ShutdownRoomParams p;
  if (auto it = j.find("requester_user_id"); it != j.end() && !it->is_null()) {
    p.requester_user_id = require_strict_string(*it, "requester_user_id");
  }
  if (auto it = j.find("new_room_user_id"); it != j.end() && !it->is_null()) {
    p.new_room_user_id = require_strict_string(*it, "new_room_user_id");
  }
  if (auto it = j.find("new_room_name"); it != j.end() && !it->is_null()) {
    p.new_room_name = require_strict_string(*it, "new_room_name");
  }
  if (auto it = j.find("message"); it != j.end() && !it->is_null()) {
    p.message = require_strict_string(*it, "message");
  }
  if (auto it = j.find("block"); it != j.end() && !it->is_null()) {
    p.block = require_strict_bool(*it, "block");
  }
  if (auto it = j.find("purge"); it != j.end() && !it->is_null()) {
    p.purge = require_strict_bool(*it, "purge");
  }
  if (auto it = j.find("force_purge"); it != j.end() && !it->is_null()) {
    p.force_purge = require_strict_bool(*it, "force_purge");
  }
  return p;
}

void to_json(pcp::Json& j, const ShutdownRoomParams& params) {
  j = params.to_json();
}

void from_json(const pcp::Json& j, ShutdownRoomParams& params) {
  params = ShutdownRoomParams::from_json(j);
}

pcp::Json ShutdownRoomResponse::to_json() const {
  pcp::Json j = pcp::Json::object();
  j["kicked_users"] = kicked_users;
  j["failed_to_kick_users"] = failed_to_kick_users;
  j["local_aliases"] = local_aliases;
  j["new_room_id"] =
      new_room_id.has_value() ? pcp::Json(*new_room_id) : pcp::Json(nullptr);
  return j;
}

ShutdownRoomResponse ShutdownRoomResponse::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "ShutdownRoomResponse must be a JSON object",
        Codes::INVALID_PARAM);
  }
  ShutdownRoomResponse r;
  if (auto it = j.find("kicked_users"); it != j.end() && !it->is_null()) {
    r.kicked_users = require_strict_string_list(*it, "kicked_users");
  }
  if (auto it = j.find("failed_to_kick_users"); it != j.end() && !it->is_null()) {
    r.failed_to_kick_users =
        require_strict_string_list(*it, "failed_to_kick_users");
  }
  if (auto it = j.find("local_aliases"); it != j.end() && !it->is_null()) {
    r.local_aliases = require_strict_string_list(*it, "local_aliases");
  }
  if (auto it = j.find("new_room_id"); it != j.end() && !it->is_null()) {
    r.new_room_id = require_strict_string(*it, "new_room_id");
  }
  return r;
}

void to_json(pcp::Json& j, const ShutdownRoomResponse& resp) {
  j = resp.to_json();
}

void from_json(const pcp::Json& j, ShutdownRoomResponse& resp) {
  resp = ShutdownRoomResponse::from_json(j);
}

// ============================================================================
// Валидаторы и модели аутентификации / 3PID
// ============================================================================

void validate_client_secret_param(std::string_view client_secret) {
  if (!pcp::util::is_valid_client_secret(client_secret)) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Invalid client_secret parameter",
        Codes::INVALID_PARAM);
  }
}

void validate_iso3166_1_alpha_2(std::string_view country) {
  const bool valid = country.size() == 2 &&
                     (country[0] >= 'A' && country[0] <= 'Z') &&
                     (country[1] >= 'A' && country[1] <= 'Z');
  if (!valid) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Not a valid ISO 3166-1 alpha-2 country code",
        Codes::INVALID_PARAM);
  }
}

pcp::Json AuthenticationData::to_json() const {
  pcp::Json j = extra.is_object() ? extra : pcp::Json::object();
  if (session.has_value()) {
    j["session"] = *session;
  }
  if (type.has_value()) {
    j["type"] = *type;
  }
  return j;
}

AuthenticationData AuthenticationData::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "AuthenticationData must be a JSON object",
        Codes::INVALID_PARAM);
  }
  AuthenticationData data;
  data.extra = pcp::Json::object();
  for (auto it = j.begin(); it != j.end(); ++it) {
    if (it.key() == "session") {
      if (!it.value().is_null()) {
        data.session = require_strict_string(it.value(), "session");
      }
    } else if (it.key() == "type") {
      if (!it.value().is_null()) {
        data.type = require_strict_string(it.value(), "type");
      }
    } else {
      data.extra[it.key()] = it.value();
    }
  }
  return data;
}

void to_json(pcp::Json& j, const AuthenticationData& data) {
  j = data.to_json();
}

void from_json(const pcp::Json& j, AuthenticationData& data) {
  data = AuthenticationData::from_json(j);
}

pcp::Json UserInteractiveAuthBody::to_json() const {
  pcp::Json j = extra.is_object() ? extra : pcp::Json::object();
  if (auth.has_value()) {
    j["auth"] = auth->to_json();
  }
  return j;
}

UserInteractiveAuthBody UserInteractiveAuthBody::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "UserInteractiveAuthBody must be a JSON object",
        Codes::INVALID_PARAM);
  }
  UserInteractiveAuthBody body;
  body.extra = pcp::Json::object();
  for (auto it = j.begin(); it != j.end(); ++it) {
    if (it.key() == "auth") {
      if (!it.value().is_null()) {
        body.auth = AuthenticationData::from_json(it.value());
      }
    } else {
      body.extra[it.key()] = it.value();
    }
  }
  return body;
}

void to_json(pcp::Json& j, const UserInteractiveAuthBody& body) {
  j = body.to_json();
}

void from_json(const pcp::Json& j, UserInteractiveAuthBody& body) {
  body = UserInteractiveAuthBody::from_json(j);
}

void ThreepidRequestTokenBody::validate() const {
  validate_client_secret_param(client_secret);
  if (id_server.has_value() && !id_access_token.has_value()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "id_access_token is required if an id_server is supplied.",
        Codes::INVALID_PARAM);
  }
}

pcp::Json ThreepidRequestTokenBody::to_json() const {
  pcp::Json j = pcp::Json::object();
  j["client_secret"] = client_secret;
  if (id_server.has_value()) {
    j["id_server"] = *id_server;
  }
  if (id_access_token.has_value()) {
    j["id_access_token"] = *id_access_token;
  }
  if (next_link.has_value()) {
    j["next_link"] = *next_link;
  }
  j["send_attempt"] = send_attempt;
  return j;
}

ThreepidRequestTokenBody ThreepidRequestTokenBody::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Request body must be a JSON object",
        Codes::BAD_JSON);
  }
  if (!j.contains("client_secret")) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Missing required parameter: 'client_secret'",
        Codes::MISSING_PARAM);
  }
  if (!j.contains("send_attempt")) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Missing required parameter: 'send_attempt'",
        Codes::MISSING_PARAM);
  }

  ThreepidRequestTokenBody body;
  body.client_secret = require_strict_string(j.at("client_secret"), "client_secret");
  body.send_attempt = require_strict_int(j.at("send_attempt"), "send_attempt");
  if (auto it = j.find("id_server"); it != j.end() && !it->is_null()) {
    body.id_server = require_strict_string(*it, "id_server");
  }
  if (auto it = j.find("id_access_token"); it != j.end() && !it->is_null()) {
    body.id_access_token = require_strict_string(*it, "id_access_token");
  }
  if (auto it = j.find("next_link"); it != j.end() && !it->is_null()) {
    body.next_link = require_strict_string(*it, "next_link");
  }
  body.validate();
  return body;
}

void to_json(pcp::Json& j, const ThreepidRequestTokenBody& body) {
  j = body.to_json();
}

void from_json(const pcp::Json& j, ThreepidRequestTokenBody& body) {
  body = ThreepidRequestTokenBody::from_json(j);
}

void EmailRequestTokenBody::validate_and_canonicalise() {
  validate();
  try {
    email = pcp::util::validate_email(email);
  } catch (const std::exception& e) {
    throw SynapseError(HttpStatus::BAD_REQUEST, e.what(), Codes::INVALID_PARAM);
  }
}

pcp::Json EmailRequestTokenBody::to_json() const {
  pcp::Json j = ThreepidRequestTokenBody::to_json();
  j["email"] = email;
  return j;
}

EmailRequestTokenBody EmailRequestTokenBody::from_json(const pcp::Json& j) {
  ThreepidRequestTokenBody base = ThreepidRequestTokenBody::from_json(j);
  if (!j.contains("email")) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Missing required parameter: 'email'",
        Codes::MISSING_PARAM);
  }
  EmailRequestTokenBody body;
  static_cast<ThreepidRequestTokenBody&>(body) = std::move(base);
  body.email = require_strict_string(j.at("email"), "email");
  body.validate_and_canonicalise();
  return body;
}

void to_json(pcp::Json& j, const EmailRequestTokenBody& body) {
  j = body.to_json();
}

void from_json(const pcp::Json& j, EmailRequestTokenBody& body) {
  body = EmailRequestTokenBody::from_json(j);
}

void MsisdnRequestTokenBody::validate_msisdn() const {
  validate();
  validate_iso3166_1_alpha_2(country);
}

pcp::Json MsisdnRequestTokenBody::to_json() const {
  pcp::Json j = ThreepidRequestTokenBody::to_json();
  j["country"] = country;
  j["phone_number"] = phone_number;
  return j;
}

MsisdnRequestTokenBody MsisdnRequestTokenBody::from_json(const pcp::Json& j) {
  ThreepidRequestTokenBody base = ThreepidRequestTokenBody::from_json(j);
  if (!j.contains("country")) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Missing required parameter: 'country'",
        Codes::MISSING_PARAM);
  }
  if (!j.contains("phone_number")) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Missing required parameter: 'phone_number'",
        Codes::MISSING_PARAM);
  }
  MsisdnRequestTokenBody body;
  static_cast<ThreepidRequestTokenBody&>(body) = std::move(base);
  body.country = require_strict_string(j.at("country"), "country");
  body.phone_number = require_strict_string(j.at("phone_number"), "phone_number");
  body.validate_msisdn();
  return body;
}

void to_json(pcp::Json& j, const MsisdnRequestTokenBody& body) {
  j = body.to_json();
}

void from_json(const pcp::Json& j, MsisdnRequestTokenBody& body) {
  body = MsisdnRequestTokenBody::from_json(j);
}

// ============================================================================
// SlidingSyncBody (MSC3575 / MSC4186)
// ============================================================================

void SlidingSyncBody::CommonRoomParameters::validate() const {
  if (timeline_limit > MAX_TIMELINE_LIMIT) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "timeline_limit must be <= 1000",
        Codes::INVALID_PARAM);
  }
}

pcp::Json SlidingSyncBody::CommonRoomParameters::to_json() const {
  pcp::Json req_state = pcp::Json::array();
  for (const auto& [etype, skey] : required_state) {
    req_state.push_back(pcp::Json::array({etype, skey}));
  }
  return pcp::Json{
      {"required_state", std::move(req_state)},
      {"timeline_limit", timeline_limit},
  };
}

SlidingSyncBody::CommonRoomParameters
SlidingSyncBody::CommonRoomParameters::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Room parameters must be a JSON object",
        Codes::INVALID_PARAM);
  }
  if (!j.contains("required_state")) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Missing required field 'required_state'",
        Codes::INVALID_PARAM);
  }
  if (!j.contains("timeline_limit")) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Missing required field 'timeline_limit'",
        Codes::INVALID_PARAM);
  }

  CommonRoomParameters params;
  const auto& rs = j.at("required_state");
  if (!rs.is_array()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "'required_state' must be a list of [type, state_key] tuples",
        Codes::INVALID_PARAM);
  }
  params.required_state.reserve(rs.size());
  for (const auto& entry : rs) {
    if (!entry.is_array() || entry.size() != 2 || !entry[0].is_string() ||
        !entry[1].is_string()) {
      throw SynapseError(
          HttpStatus::BAD_REQUEST,
          "Each element of 'required_state' must be a 2-tuple of strings",
          Codes::INVALID_PARAM);
    }
    params.required_state.emplace_back(
        entry[0].get<std::string>(), entry[1].get<std::string>());
  }

  params.timeline_limit = require_strict_int(j.at("timeline_limit"), "timeline_limit");
  params.validate();
  return params;
}

pcp::Json SlidingSyncBody::SlidingSyncList::Filters::to_json() const {
  pcp::Json j = pcp::Json::object();
  if (is_dm.has_value()) j["is_dm"] = *is_dm;
  if (spaces.has_value()) j["spaces"] = *spaces;
  if (is_encrypted.has_value()) j["is_encrypted"] = *is_encrypted;
  if (is_invite.has_value()) j["is_invite"] = *is_invite;
  if (room_types.has_value()) {
    pcp::Json arr = pcp::Json::array();
    for (const auto& rt : *room_types) {
      arr.push_back(rt.has_value() ? pcp::Json(*rt) : pcp::Json(nullptr));
    }
    j["room_types"] = std::move(arr);
  }
  if (not_room_types.has_value()) {
    pcp::Json arr = pcp::Json::array();
    for (const auto& rt : *not_room_types) {
      arr.push_back(rt.has_value() ? pcp::Json(*rt) : pcp::Json(nullptr));
    }
    j["not_room_types"] = std::move(arr);
  }
  if (room_name_like.has_value()) j["room_name_like"] = *room_name_like;
  if (tags.has_value()) j["tags"] = *tags;
  if (not_tags.has_value()) j["not_tags"] = *not_tags;
  return j;
}

SlidingSyncBody::SlidingSyncList::Filters
SlidingSyncBody::SlidingSyncList::Filters::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "SlidingSyncList 'filters' must be a JSON object",
        Codes::INVALID_PARAM);
  }
  Filters f;
  if (auto it = j.find("is_dm"); it != j.end() && !it->is_null()) {
    f.is_dm = require_strict_bool(*it, "filters.is_dm");
  }
  if (auto it = j.find("spaces"); it != j.end() && !it->is_null()) {
    f.spaces = require_strict_string_list(*it, "filters.spaces");
  }
  if (auto it = j.find("is_encrypted"); it != j.end() && !it->is_null()) {
    f.is_encrypted = require_strict_bool(*it, "filters.is_encrypted");
  }
  if (auto it = j.find("is_invite"); it != j.end() && !it->is_null()) {
    f.is_invite = require_strict_bool(*it, "filters.is_invite");
  }
  if (auto it = j.find("room_types"); it != j.end() && !it->is_null()) {
    f.room_types = require_optional_string_list(*it, "filters.room_types");
  }
  if (auto it = j.find("not_room_types"); it != j.end() && !it->is_null()) {
    f.not_room_types = require_optional_string_list(*it, "filters.not_room_types");
  }
  if (auto it = j.find("room_name_like"); it != j.end() && !it->is_null()) {
    f.room_name_like = require_strict_string(*it, "filters.room_name_like");
  }
  if (auto it = j.find("tags"); it != j.end() && !it->is_null()) {
    f.tags = require_strict_string_list(*it, "filters.tags");
  }
  if (auto it = j.find("not_tags"); it != j.end() && !it->is_null()) {
    f.not_tags = require_strict_string_list(*it, "filters.not_tags");
  }
  return f;
}

void SlidingSyncBody::SlidingSyncList::validate_list() const {
  validate();
  if (ranges.has_value()) {
    for (const auto& [start, end] : *ranges) {
      if (start < 0 || end < 0) {
        throw SynapseError(
            HttpStatus::BAD_REQUEST,
            "Sliding sync range indices must be >= 0",
            Codes::INVALID_PARAM);
      }
    }
  }
}

pcp::Json SlidingSyncBody::SlidingSyncList::to_json() const {
  pcp::Json j = CommonRoomParameters::to_json();
  if (ranges.has_value()) {
    pcp::Json arr = pcp::Json::array();
    for (const auto& [start, end] : *ranges) {
      arr.push_back(pcp::Json::array({start, end}));
    }
    j["ranges"] = std::move(arr);
  }
  if (slow_get_all_rooms.has_value()) {
    j["slow_get_all_rooms"] = *slow_get_all_rooms;
  }
  if (filters.has_value()) {
    j["filters"] = filters->to_json();
  }
  return j;
}

SlidingSyncBody::SlidingSyncList SlidingSyncBody::SlidingSyncList::from_json(
    const pcp::Json& j) {
  CommonRoomParameters base = CommonRoomParameters::from_json(j);
  SlidingSyncList list;
  static_cast<CommonRoomParameters&>(list) = std::move(base);

  if (auto it = j.find("ranges"); it != j.end() && !it->is_null()) {
    if (!it->is_array()) {
      throw SynapseError(
          HttpStatus::BAD_REQUEST,
          "'ranges' must be a list of [start, end] pairs",
          Codes::INVALID_PARAM);
    }
    std::vector<std::pair<std::int64_t, std::int64_t>> parsed_ranges;
    parsed_ranges.reserve(it->size());
    for (const auto& r : *it) {
      if (!r.is_array() || r.size() != 2) {
        throw SynapseError(
            HttpStatus::BAD_REQUEST,
            "Each range in 'ranges' must be a 2-tuple of non-negative integers",
            Codes::INVALID_PARAM);
      }
      const std::int64_t start = parse_non_negative_strict_int(r[0], "ranges[0]");
      const std::int64_t end = parse_non_negative_strict_int(r[1], "ranges[1]");
      parsed_ranges.emplace_back(start, end);
    }
    list.ranges = std::move(parsed_ranges);
  }

  if (auto it = j.find("slow_get_all_rooms"); it != j.end()) {
    if (it->is_null()) {
      list.slow_get_all_rooms = std::nullopt;
    } else {
      list.slow_get_all_rooms = require_strict_bool(*it, "slow_get_all_rooms");
    }
  }

  if (auto it = j.find("filters"); it != j.end() && !it->is_null()) {
    list.filters = Filters::from_json(*it);
  }

  list.validate_list();
  return list;
}

pcp::Json SlidingSyncBody::RoomSubscription::to_json() const {
  return CommonRoomParameters::to_json();
}

SlidingSyncBody::RoomSubscription SlidingSyncBody::RoomSubscription::from_json(
    const pcp::Json& j) {
  CommonRoomParameters base = CommonRoomParameters::from_json(j);
  RoomSubscription sub;
  static_cast<CommonRoomParameters&>(sub) = std::move(base);
  return sub;
}

void SlidingSyncBody::Extensions::ToDeviceExtension::validate() const {
  if (since.has_value() && !is_parseable_int_string(*since)) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "'extensions.to_device.since' is invalid (should look like an int)",
        Codes::INVALID_PARAM);
  }
}

pcp::Json SlidingSyncBody::Extensions::ToDeviceExtension::to_json() const {
  pcp::Json j = pcp::Json::object();
  if (enabled.has_value()) {
    j["enabled"] = *enabled;
  } else {
    j["enabled"] = nullptr;
  }
  j["limit"] = limit;
  if (since.has_value()) {
    j["since"] = *since;
  }
  return j;
}

SlidingSyncBody::Extensions::ToDeviceExtension
SlidingSyncBody::Extensions::ToDeviceExtension::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "extensions.to_device must be a JSON object",
        Codes::INVALID_PARAM);
  }
  ToDeviceExtension ext;
  if (auto it = j.find("enabled"); it != j.end()) {
    if (it->is_null()) {
      ext.enabled = std::nullopt;
    } else {
      ext.enabled = require_strict_bool(*it, "extensions.to_device.enabled");
    }
  }
  if (auto it = j.find("limit"); it != j.end()) {
    ext.limit = require_strict_int(*it, "extensions.to_device.limit");
  }
  if (auto it = j.find("since"); it != j.end() && !it->is_null()) {
    ext.since = require_strict_string(*it, "extensions.to_device.since");
  }
  ext.validate();
  return ext;
}

pcp::Json SlidingSyncBody::Extensions::E2eeExtension::to_json() const {
  return pcp::Json{{"enabled", enabled}};
}

SlidingSyncBody::Extensions::E2eeExtension
SlidingSyncBody::Extensions::E2eeExtension::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "extensions.e2ee must be a JSON object",
        Codes::INVALID_PARAM);
  }
  E2eeExtension ext;
  if (auto it = j.find("enabled"); it != j.end()) {
    ext.enabled = require_strict_bool(*it, "extensions.e2ee.enabled");
  }
  return ext;
}

pcp::Json SlidingSyncBody::Extensions::AccountDataExtension::to_json() const {
  return pcp::Json{
      {"enabled", enabled},
      {"lists", lists},
      {"rooms", rooms},
  };
}

SlidingSyncBody::Extensions::AccountDataExtension
SlidingSyncBody::Extensions::AccountDataExtension::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "extensions.account_data must be a JSON object",
        Codes::INVALID_PARAM);
  }
  AccountDataExtension ext;
  if (auto it = j.find("enabled"); it != j.end()) {
    ext.enabled = require_strict_bool(*it, "extensions.account_data.enabled");
  }
  if (auto it = j.find("lists"); it != j.end()) {
    ext.lists = require_strict_string_list(*it, "extensions.account_data.lists");
  }
  if (auto it = j.find("rooms"); it != j.end()) {
    ext.rooms = require_strict_string_list(*it, "extensions.account_data.rooms");
  }
  return ext;
}

pcp::Json SlidingSyncBody::Extensions::ReceiptsExtension::to_json() const {
  return pcp::Json{
      {"enabled", enabled},
      {"lists", lists},
      {"rooms", rooms},
  };
}

SlidingSyncBody::Extensions::ReceiptsExtension
SlidingSyncBody::Extensions::ReceiptsExtension::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "extensions.receipts must be a JSON object",
        Codes::INVALID_PARAM);
  }
  ReceiptsExtension ext;
  if (auto it = j.find("enabled"); it != j.end()) {
    ext.enabled = require_strict_bool(*it, "extensions.receipts.enabled");
  }
  if (auto it = j.find("lists"); it != j.end()) {
    ext.lists = require_strict_string_list(*it, "extensions.receipts.lists");
  }
  if (auto it = j.find("rooms"); it != j.end()) {
    ext.rooms = require_strict_string_list(*it, "extensions.receipts.rooms");
  }
  return ext;
}

pcp::Json SlidingSyncBody::Extensions::TypingExtension::to_json() const {
  return pcp::Json{
      {"enabled", enabled},
      {"lists", lists},
      {"rooms", rooms},
  };
}

SlidingSyncBody::Extensions::TypingExtension
SlidingSyncBody::Extensions::TypingExtension::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "extensions.typing must be a JSON object",
        Codes::INVALID_PARAM);
  }
  TypingExtension ext;
  if (auto it = j.find("enabled"); it != j.end()) {
    ext.enabled = require_strict_bool(*it, "extensions.typing.enabled");
  }
  if (auto it = j.find("lists"); it != j.end()) {
    ext.lists = require_strict_string_list(*it, "extensions.typing.lists");
  }
  if (auto it = j.find("rooms"); it != j.end()) {
    ext.rooms = require_strict_string_list(*it, "extensions.typing.rooms");
  }
  return ext;
}

pcp::Json SlidingSyncBody::Extensions::ThreadSubscriptionsExtension::to_json()
    const {
  return pcp::Json{
      {"enabled", enabled},
      {"limit", limit},
  };
}

SlidingSyncBody::Extensions::ThreadSubscriptionsExtension
SlidingSyncBody::Extensions::ThreadSubscriptionsExtension::from_json(
    const pcp::Json& j) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "extensions.io.element.msc4308.thread_subscriptions must be a JSON object",
        Codes::INVALID_PARAM);
  }
  ThreadSubscriptionsExtension ext;
  if (auto it = j.find("enabled"); it != j.end()) {
    ext.enabled = require_strict_bool(*it, "thread_subscriptions.enabled");
  }
  if (auto it = j.find("limit"); it != j.end()) {
    ext.limit = require_strict_int(*it, "thread_subscriptions.limit");
  }
  return ext;
}

void SlidingSyncBody::Extensions::StickyEventsExtension::validate() const {
  if (limit < 0) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "sticky_events.limit must be >= 0",
        Codes::INVALID_PARAM);
  }
}

pcp::Json SlidingSyncBody::Extensions::StickyEventsExtension::to_json() const {
  return pcp::Json{
      {"enabled", enabled},
      {"limit", limit},
      {"lists", lists},
      {"rooms", rooms},
  };
}

SlidingSyncBody::Extensions::StickyEventsExtension
SlidingSyncBody::Extensions::StickyEventsExtension::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "extensions.org.matrix.msc4354.sticky_events must be a JSON object",
        Codes::INVALID_PARAM);
  }
  StickyEventsExtension ext;
  if (auto it = j.find("enabled"); it != j.end()) {
    ext.enabled = require_strict_bool(*it, "sticky_events.enabled");
  }
  if (auto it = j.find("limit"); it != j.end()) {
    ext.limit = parse_non_negative_strict_int(*it, "sticky_events.limit");
  }
  if (auto it = j.find("lists"); it != j.end()) {
    ext.lists = require_strict_string_list(*it, "sticky_events.lists");
  }
  if (auto it = j.find("rooms"); it != j.end()) {
    ext.rooms = require_strict_string_list(*it, "sticky_events.rooms");
  }
  ext.validate();
  return ext;
}

pcp::Json SlidingSyncBody::Extensions::ProfilesExtension::to_json() const {
  pcp::Json j = pcp::Json{{"enabled", enabled}};
  if (fields.is_some()) {
    j["fields"] = fields.value();
  }
  return j;
}

SlidingSyncBody::Extensions::ProfilesExtension
SlidingSyncBody::Extensions::ProfilesExtension::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "extensions.org.matrix.msc4262.profiles must be a JSON object",
        Codes::INVALID_PARAM);
  }
  ProfilesExtension ext;
  if (auto it = j.find("enabled"); it != j.end()) {
    ext.enabled = require_strict_bool(*it, "profiles.enabled");
  }
  if (auto it = j.find("fields"); it != j.end()) {
    // Поле `fields: list[StrictStr] | AbsentType` не допускает JSON null.
    ext.fields = MaybeAbsent<std::vector<std::string>>::some(
        require_strict_string_list(*it, "profiles.fields"));
  }
  return ext;
}

pcp::Json SlidingSyncBody::Extensions::to_json() const {
  pcp::Json j = pcp::Json::object();
  if (to_device.has_value()) j["to_device"] = to_device->to_json();
  if (e2ee.has_value()) j["e2ee"] = e2ee->to_json();
  if (account_data.has_value()) j["account_data"] = account_data->to_json();
  if (receipts.has_value()) j["receipts"] = receipts->to_json();
  if (typing.has_value()) j["typing"] = typing->to_json();
  if (thread_subscriptions.has_value()) {
    j[std::string(THREAD_SUBSCRIPTIONS_KEY)] = thread_subscriptions->to_json();
  }
  if (sticky_events.is_some()) {
    j[std::string(STICKY_EVENTS_KEY)] = sticky_events.value().to_json();
  }
  if (profiles.is_some()) {
    j[std::string(PROFILES_KEY)] = profiles.value().to_json();
  }
  return j;
}

SlidingSyncBody::Extensions SlidingSyncBody::Extensions::from_json(
    const pcp::Json& j) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "'extensions' must be a JSON object",
        Codes::INVALID_PARAM);
  }
  Extensions ext;
  if (auto it = j.find("to_device"); it != j.end() && !it->is_null()) {
    ext.to_device = ToDeviceExtension::from_json(*it);
  }
  if (auto it = j.find("e2ee"); it != j.end() && !it->is_null()) {
    ext.e2ee = E2eeExtension::from_json(*it);
  }
  if (auto it = j.find("account_data"); it != j.end() && !it->is_null()) {
    ext.account_data = AccountDataExtension::from_json(*it);
  }
  if (auto it = j.find("receipts"); it != j.end() && !it->is_null()) {
    ext.receipts = ReceiptsExtension::from_json(*it);
  }
  if (auto it = j.find("typing"); it != j.end() && !it->is_null()) {
    ext.typing = TypingExtension::from_json(*it);
  }
  if (auto it = j.find(std::string(THREAD_SUBSCRIPTIONS_KEY));
      it != j.end() && !it->is_null()) {
    ext.thread_subscriptions = ThreadSubscriptionsExtension::from_json(*it);
  }
  if (auto it = j.find(std::string(STICKY_EVENTS_KEY)); it != j.end()) {
    // StickyEventsExtension | AbsentType: JSON null отклоняется.
    ext.sticky_events = MaybeAbsent<StickyEventsExtension>::some(
        StickyEventsExtension::from_json(*it));
  }
  if (auto it = j.find(std::string(PROFILES_KEY)); it != j.end()) {
    // ProfilesExtension | AbsentType: JSON null отклоняется.
    ext.profiles =
        MaybeAbsent<ProfilesExtension>::some(ProfilesExtension::from_json(*it));
  }
  // Неизвестные ключи расширений игнорируются согласно MSC3575.
  return ext;
}

void SlidingSyncBody::validate() const {
  if (lists.has_value()) {
    if (lists->size() > MAX_LISTS) {
      throw SynapseError(
          HttpStatus::BAD_REQUEST,
          "Max lists: 100 but saw " + std::to_string(lists->size()),
          Codes::INVALID_PARAM);
    }
    for (const auto& [list_key, list_cfg] : *lists) {
      if (list_key.size() > MAX_LIST_KEY_LENGTH) {
        throw SynapseError(
            HttpStatus::BAD_REQUEST,
            "Sliding sync list key exceeds max length of 64 bytes",
            Codes::INVALID_PARAM);
      }
      list_cfg.validate_list();
    }
  }
  if (room_subscriptions.has_value()) {
    for (const auto& [room_id, sub] : *room_subscriptions) {
      (void)room_id;
      sub.validate();
    }
  }
  if (extensions.has_value()) {
    if (extensions->to_device.has_value()) {
      extensions->to_device->validate();
    }
    if (extensions->sticky_events.is_some()) {
      extensions->sticky_events.value().validate();
    }
  }
}

pcp::Json SlidingSyncBody::to_json() const {
  pcp::Json j = pcp::Json::object();
  if (conn_id.has_value()) {
    j["conn_id"] = *conn_id;
  }
  if (lists.has_value()) {
    pcp::Json lists_obj = pcp::Json::object();
    for (const auto& [k, v] : *lists) {
      lists_obj[k] = v.to_json();
    }
    j["lists"] = std::move(lists_obj);
  }
  if (room_subscriptions.has_value()) {
    pcp::Json subs_obj = pcp::Json::object();
    for (const auto& [k, v] : *room_subscriptions) {
      subs_obj[k] = v.to_json();
    }
    j["room_subscriptions"] = std::move(subs_obj);
  }
  if (extensions.has_value()) {
    j["extensions"] = extensions->to_json();
  }
  return j;
}

SlidingSyncBody SlidingSyncBody::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "SlidingSyncBody must be a JSON object",
        Codes::BAD_JSON);
  }
  SlidingSyncBody body;
  if (auto it = j.find("conn_id"); it != j.end() && !it->is_null()) {
    body.conn_id = require_strict_string(*it, "conn_id");
  }
  if (auto it = j.find("lists"); it != j.end() && !it->is_null()) {
    if (!it->is_object()) {
      throw SynapseError(
          HttpStatus::BAD_REQUEST,
          "'lists' must be a JSON object",
          Codes::INVALID_PARAM);
    }
    if (it->size() > MAX_LISTS) {
      throw SynapseError(
          HttpStatus::BAD_REQUEST,
          "Max lists: 100 but saw " + std::to_string(it->size()),
          Codes::INVALID_PARAM);
    }
    std::map<std::string, SlidingSyncList> parsed_lists;
    for (auto entry = it->begin(); entry != it->end(); ++entry) {
      if (entry.key().size() > MAX_LIST_KEY_LENGTH) {
        throw SynapseError(
            HttpStatus::BAD_REQUEST,
            "Sliding sync list key exceeds max length of 64 bytes",
            Codes::INVALID_PARAM);
      }
      parsed_lists.emplace(
          entry.key(), SlidingSyncList::from_json(entry.value()));
    }
    body.lists = std::move(parsed_lists);
  }
  if (auto it = j.find("room_subscriptions"); it != j.end() && !it->is_null()) {
    if (!it->is_object()) {
      throw SynapseError(
          HttpStatus::BAD_REQUEST,
          "'room_subscriptions' must be a JSON object",
          Codes::INVALID_PARAM);
    }
    std::map<std::string, RoomSubscription> parsed_subs;
    for (auto entry = it->begin(); entry != it->end(); ++entry) {
      parsed_subs.emplace(
          entry.key(), RoomSubscription::from_json(entry.value()));
    }
    body.room_subscriptions = std::move(parsed_subs);
  }
  if (auto it = j.find("extensions"); it != j.end() && !it->is_null()) {
    body.extensions = Extensions::from_json(*it);
  }
  body.validate();
  return body;
}

void to_json(pcp::Json& j, const SlidingSyncBody& body) {
  j = body.to_json();
}

void from_json(const pcp::Json& j, SlidingSyncBody& body) {
  body = SlidingSyncBody::from_json(j);
}

// ============================================================================
// PaginationConfig (synapse/streams/config.py)
// ============================================================================

PaginationConfig PaginationConfig::from_params(
    const InstanceMapResolver& resolver,
    const std::optional<std::string>& from_tok_str,
    const std::optional<std::string>& to_tok_str,
    const std::optional<std::string>& dir_str,
    std::optional<std::int64_t> limit_opt,
    std::int64_t default_limit,
    Direction default_dir) {
  Direction dir = default_dir;
  if (dir_str.has_value()) {
    const auto parsed_dir = pcp::api::direction_from_string(*dir_str);
    if (!parsed_dir.has_value()) {
      throw SynapseError(
          HttpStatus::BAD_REQUEST,
          "'dir' parameter must be 'b' or 'f'",
          Codes::INVALID_PARAM);
    }
    dir = *parsed_dir;
  }

  std::optional<StreamToken> from_tok;
  try {
    if (from_tok_str.has_value() && !from_tok_str->empty()) {
      if (*from_tok_str == "END") {
        from_tok = std::nullopt;
      } else {
        from_tok = StreamToken::from_string(resolver, *from_tok_str);
      }
    }
  } catch (const std::exception&) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "'from' parameter is invalid");
  }

  std::optional<StreamToken> to_tok;
  try {
    if (to_tok_str.has_value() && !to_tok_str->empty()) {
      to_tok = StreamToken::from_string(resolver, *to_tok_str);
    }
  } catch (const std::exception&) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "'to' parameter is invalid");
  }

  const std::int64_t raw_limit = limit_opt.value_or(default_limit);
  const std::int64_t clamped_limit = std::min(raw_limit, MAX_LIMIT);

  return PaginationConfig{
      .from_token = std::move(from_tok),
      .to_token = std::move(to_tok),
      .direction = dir,
      .limit = clamped_limit,
  };
}

PaginationConfig PaginationConfig::from_params(
    const std::optional<std::string>& from_tok_str,
    const std::optional<std::string>& to_tok_str,
    const std::optional<std::string>& dir_str,
    std::optional<std::int64_t> limit_opt,
    std::int64_t default_limit,
    Direction default_dir) {
  InMemoryInstanceMapResolver empty_resolver;
  return from_params(
      empty_resolver,
      from_tok_str,
      to_tok_str,
      dir_str,
      limit_opt,
      default_limit,
      default_dir);
}

std::string PaginationConfig::repr() const {
  std::ostringstream oss;
  oss << "PaginationConfig(from_tok=";
  if (from_token.has_value()) {
    oss << from_token->debug_string();
  } else {
    oss << "None";
  }
  oss << ", to_tok=";
  if (to_token.has_value()) {
    oss << to_token->debug_string();
  } else {
    oss << "None";
  }
  oss << ", direction='" << pcp::api::to_string(direction) << "', limit=" << limit
      << ")";
  return oss.str();
}

pcp::Json PaginationConfig::to_json(const InstanceMapResolver& resolver) const {
  pcp::Json j = pcp::Json::object();
  j["from"] = from_token.has_value() ? pcp::Json(from_token->to_string(resolver))
                                     : pcp::Json(nullptr);
  j["to"] = to_token.has_value() ? pcp::Json(to_token->to_string(resolver))
                                 : pcp::Json(nullptr);
  j["dir"] = std::string(pcp::api::to_string(direction));
  j["limit"] = limit;
  return j;
}

pcp::Json PaginationConfig::to_json() const {
  InMemoryInstanceMapResolver empty_resolver;
  return to_json(empty_resolver);
}

std::ostream& operator<<(std::ostream& os, const PaginationConfig& cfg) {
  return os << cfg.repr();
}

// ============================================================================
// EventContext, EventSearchResult, RoomListEntry
// ============================================================================

pcp::Json EventContext::to_json() const {
  pcp::Json j = pcp::Json::object();
  j["events_before"] = events_before;
  j["event"] = event;
  j["events_after"] = events_after;
  j["state"] = state;
  if (!aggregations.empty()) {
    j["aggregations"] = aggregations;
  }
  j["start"] = start;
  j["end"] = end;
  return j;
}

EventContext EventContext::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "EventContext must be a JSON object",
        Codes::INVALID_PARAM);
  }
  EventContext ctx;
  if (auto it = j.find("events_before"); it != j.end() && it->is_array()) {
    ctx.events_before = it->get<std::vector<pcp::Json>>();
  }
  if (auto it = j.find("event"); it != j.end()) {
    ctx.event = *it;
  }
  if (auto it = j.find("events_after"); it != j.end() && it->is_array()) {
    ctx.events_after = it->get<std::vector<pcp::Json>>();
  }
  if (auto it = j.find("state"); it != j.end() && it->is_array()) {
    ctx.state = it->get<std::vector<pcp::Json>>();
  }
  if (auto it = j.find("aggregations"); it != j.end() && it->is_object()) {
    for (auto entry = it->begin(); entry != it->end(); ++entry) {
      ctx.aggregations.emplace(entry.key(), entry.value());
    }
  }
  if (auto it = j.find("start"); it != j.end() && it->is_string()) {
    ctx.start = it->get<std::string>();
  }
  if (auto it = j.find("end"); it != j.end() && it->is_string()) {
    ctx.end = it->get<std::string>();
  }
  return ctx;
}

void to_json(pcp::Json& j, const EventContext& ctx) {
  j = ctx.to_json();
}

void from_json(const pcp::Json& j, EventContext& ctx) {
  ctx = EventContext::from_json(j);
}

pcp::Json EventSearchResult::to_json() const {
  pcp::Json j = pcp::Json::object();
  j["count"] = count;
  j["rank_map"] = rank_map;
  j["results"] = allowed_events;
  j["groups"] = room_groups;
  j["highlights"] =
      std::vector<std::string>(highlights.begin(), highlights.end());
  if (next_batch.has_value()) {
    j["next_batch"] = *next_batch;
  }
  if (!state.empty()) {
    j["state"] = state;
  }
  return j;
}

EventSearchResult EventSearchResult::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "EventSearchResult must be a JSON object",
        Codes::INVALID_PARAM);
  }
  EventSearchResult res;
  if (auto it = j.find("count"); it != j.end() && !it->is_null()) {
    res.count = require_strict_int(*it, "count");
  }
  if (auto it = j.find("rank_map"); it != j.end() && it->is_object()) {
    for (auto entry = it->begin(); entry != it->end(); ++entry) {
      res.rank_map.emplace(entry.key(), entry.value().get<double>());
    }
  }
  if (auto it = j.find("results"); it != j.end() && it->is_array()) {
    res.allowed_events = it->get<std::vector<pcp::Json>>();
  } else if (auto it2 = j.find("allowed_events");
             it2 != j.end() && it2->is_array()) {
    res.allowed_events = it2->get<std::vector<pcp::Json>>();
  }
  if (auto it = j.find("groups"); it != j.end() && it->is_object()) {
    for (auto entry = it->begin(); entry != it->end(); ++entry) {
      res.room_groups.emplace(entry.key(), entry.value());
    }
  } else if (auto it2 = j.find("room_groups");
             it2 != j.end() && it2->is_object()) {
    for (auto entry = it2->begin(); entry != it2->end(); ++entry) {
      res.room_groups.emplace(entry.key(), entry.value());
    }
  }
  if (auto it = j.find("highlights"); it != j.end() && it->is_array()) {
    for (const auto& h : *it) {
      res.highlights.insert(h.get<std::string>());
    }
  }
  if (auto it = j.find("next_batch"); it != j.end() && !it->is_null()) {
    res.next_batch = require_strict_string(*it, "next_batch");
  }
  if (auto it = j.find("state"); it != j.end() && it->is_object()) {
    for (auto entry = it->begin(); entry != it->end(); ++entry) {
      if (entry.value().is_array()) {
        res.state.emplace(
            entry.key(), entry.value().get<std::vector<pcp::Json>>());
      }
    }
  }
  return res;
}

void to_json(pcp::Json& j, const EventSearchResult& res) {
  j = res.to_json();
}

void from_json(const pcp::Json& j, EventSearchResult& res) {
  res = EventSearchResult::from_json(j);
}

pcp::Json RoomListEntry::to_json() const {
  pcp::Json j = pcp::Json::object();
  j["room_id"] = room_id;
  if (name.has_value()) j["name"] = *name;
  if (topic.has_value()) j["topic"] = *topic;
  if (canonical_alias.has_value()) j["canonical_alias"] = *canonical_alias;
  if (!aliases.empty()) j["aliases"] = aliases;
  if (avatar_url.has_value()) j["avatar_url"] = *avatar_url;
  j["num_joined_members"] = num_joined_members;
  j["world_readable"] = world_readable;
  j["guest_can_join"] = guest_can_join;
  if (join_rule.has_value()) j["join_rule"] = *join_rule;
  if (room_type.has_value()) j["room_type"] = *room_type;
  j["m.federate"] = m_federate;
  return j;
}

RoomListEntry RoomListEntry::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "RoomListEntry must be a JSON object",
        Codes::INVALID_PARAM);
  }
  RoomListEntry entry;
  entry.room_id = require_strict_string(j.at("room_id"), "room_id");
  if (auto it = j.find("name"); it != j.end() && !it->is_null()) {
    entry.name = require_strict_string(*it, "name");
  }
  if (auto it = j.find("topic"); it != j.end() && !it->is_null()) {
    entry.topic = require_strict_string(*it, "topic");
  }
  if (auto it = j.find("canonical_alias"); it != j.end() && !it->is_null()) {
    entry.canonical_alias = require_strict_string(*it, "canonical_alias");
  }
  if (auto it = j.find("aliases"); it != j.end() && !it->is_null()) {
    entry.aliases = require_strict_string_list(*it, "aliases");
  }
  if (auto it = j.find("avatar_url"); it != j.end() && !it->is_null()) {
    entry.avatar_url = require_strict_string(*it, "avatar_url");
  }
  if (auto it = j.find("num_joined_members"); it != j.end() && !it->is_null()) {
    entry.num_joined_members = require_strict_int(*it, "num_joined_members");
  }
  if (auto it = j.find("world_readable"); it != j.end() && !it->is_null()) {
    entry.world_readable = require_strict_bool(*it, "world_readable");
  }
  if (auto it = j.find("guest_can_join"); it != j.end() && !it->is_null()) {
    entry.guest_can_join = require_strict_bool(*it, "guest_can_join");
  }
  if (auto it = j.find("join_rule"); it != j.end() && !it->is_null()) {
    entry.join_rule = require_strict_string(*it, "join_rule");
  }
  if (auto it = j.find("room_type"); it != j.end() && !it->is_null()) {
    entry.room_type = require_strict_string(*it, "room_type");
  }
  if (auto it = j.find("m.federate"); it != j.end() && !it->is_null()) {
    entry.m_federate = require_strict_bool(*it, "m.federate");
  }
  return entry;
}

void to_json(pcp::Json& j, const RoomListEntry& entry) {
  j = entry.to_json();
}

void from_json(const pcp::Json& j, RoomListEntry& entry) {
  entry = RoomListEntry::from_json(j);
}

// ============================================================================
// RoomEventFilter, RoomFilter, UserFilter (synapse/api/filtering.py)
// ============================================================================

bool RoomEventFilter::matches_wildcard(
    std::optional<std::string_view> actual_value,
    std::string_view filter_value) noexcept {
  if (!filter_value.empty() && filter_value.back() == '*' &&
      actual_value.has_value()) {
    const std::string_view prefix =
        filter_value.substr(0, filter_value.size() - 1);
    return actual_value->starts_with(prefix);
  }
  return actual_value.has_value() && *actual_value == filter_value;
}

bool RoomEventFilter::filters_all_types() const noexcept {
  return (types.has_value() && types->empty()) || contains_string(not_types, "*");
}

bool RoomEventFilter::filters_all_senders() const noexcept {
  return (senders.has_value() && senders->empty()) ||
         contains_string(not_senders, "*");
}

bool RoomEventFilter::filters_all_rooms() const noexcept {
  return (rooms.has_value() && rooms->empty()) || contains_string(not_rooms, "*");
}

bool RoomEventFilter::matches_event(const pcp::Json& event) const {
  if (!event.is_object()) {
    return false;
  }

  const pcp::Json empty_obj = pcp::Json::object();
  const auto content_it = event.find("content");
  const pcp::Json& content =
      (content_it != event.end() && content_it->is_object()) ? *content_it
                                                             : empty_obj;

  std::optional<std::string_view> sender;
  if (auto it = event.find("sender");
      it != event.end() && it->is_string() &&
      !it->get_ref<const std::string&>().empty()) {
    sender = it->get_ref<const std::string&>();
  } else if (auto cit = content.find("user_id");
             cit != content.end() && cit->is_string()) {
    sender = cit->get_ref<const std::string&>();
  }

  std::optional<std::string_view> room_id;
  if (auto it = event.find("room_id"); it != event.end() && it->is_string()) {
    room_id = it->get_ref<const std::string&>();
  }

  std::optional<std::string_view> ev_type;
  if (auto it = event.find("type"); it != event.end() && it->is_string()) {
    ev_type = it->get_ref<const std::string&>();
  }

  std::vector<std::string_view> event_labels;
  if (auto it = content.find(std::string(pcp::api::EventContentFields::LABELS));
      it != content.end() && it->is_array()) {
    for (const auto& lbl : *it) {
      if (lbl.is_string()) {
        event_labels.push_back(lbl.get_ref<const std::string&>());
      }
    }
  }

  std::optional<std::string_view> rel_type;
  if (auto it = content.find("m.relates_to");
      it != content.end() && it->is_object()) {
    if (auto rt = it->find("rel_type"); rt != it->end() && rt->is_string()) {
      rel_type = rt->get_ref<const std::string&>();
    }
  }

  // Проверка пар (allowed, disallowed) в точном соответствии с Filter._check_fields.
  auto check_field = [](const std::optional<std::vector<std::string>>& allowed,
                        const std::vector<std::string>& disallowed,
                        auto&& matcher) -> bool {
    for (const auto& d : disallowed) {
      if (matcher(d)) {
        return false;
      }
    }
    if (allowed.has_value()) {
      bool matched = false;
      for (const auto& a : *allowed) {
        if (matcher(a)) {
          matched = true;
          break;
        }
      }
      if (!matched) {
        return false;
      }
    }
    return true;
  };

  if (!check_field(rooms, not_rooms, [&](std::string_view v) {
        return room_id.has_value() && *room_id == v;
      })) {
    return false;
  }
  if (!check_field(senders, not_senders, [&](std::string_view v) {
        return sender.has_value() && *sender == v;
      })) {
    return false;
  }
  if (!check_field(types, not_types, [&](std::string_view v) {
        return matches_wildcard(ev_type, v);
      })) {
    return false;
  }
  if (!check_field(labels, not_labels, [&](std::string_view v) {
        for (const auto lbl : event_labels) {
          if (lbl == v) {
            return true;
          }
        }
        return false;
      })) {
    return false;
  }
  if (!check_field(rel_types, not_rel_types, [&](std::string_view v) {
        return rel_type.has_value() && *rel_type == v;
      })) {
    return false;
  }

  if (contains_url.has_value()) {
    const auto url_it = content.find("url");
    const bool has_url = (url_it != content.end() && url_it->is_string());
    if (*contains_url != has_url) {
      return false;
    }
  }

  return true;
}

bool RoomEventFilter::matches_presence(
    const pcp::api::UserPresenceState& presence) const {
  auto check_field = [](const std::optional<std::vector<std::string>>& allowed,
                        const std::vector<std::string>& disallowed,
                        auto&& matcher) -> bool {
    for (const auto& d : disallowed) {
      if (matcher(d)) {
        return false;
      }
    }
    if (allowed.has_value()) {
      bool matched = false;
      for (const auto& a : *allowed) {
        if (matcher(a)) {
          matched = true;
          break;
        }
      }
      if (!matched) {
        return false;
      }
    }
    return true;
  };

  if (!check_field(senders, not_senders, [&](std::string_view v) {
        return presence.user_id == v;
      })) {
    return false;
  }
  if (!check_field(types, not_types, [&](std::string_view v) {
        return pcp::api::EduTypes::PRESENCE == v;
      })) {
    return false;
  }
  return true;
}

std::vector<pcp::Json> RoomEventFilter::filter_events(
    const std::vector<pcp::Json>& events) const {
  std::vector<pcp::Json> out;
  out.reserve(events.size());
  for (const auto& ev : events) {
    if (matches_event(ev)) {
      out.push_back(ev);
    }
  }
  return out;
}

std::set<std::string> RoomEventFilter::filter_rooms(
    const std::vector<std::string>& room_ids) const {
  std::set<std::string> result(room_ids.begin(), room_ids.end());
  for (const auto& disallowed : not_rooms) {
    result.erase(disallowed);
  }
  if (rooms.has_value()) {
    const std::set<std::string> allowed(rooms->begin(), rooms->end());
    std::set<std::string> intersected;
    for (const auto& rid : result) {
      if (allowed.contains(rid)) {
        intersected.insert(rid);
      }
    }
    result = std::move(intersected);
  }
  return result;
}

RoomEventFilter RoomEventFilter::with_room_ids(
    const std::vector<std::string>& room_ids) const {
  RoomEventFilter copy = *this;
  if (!copy.rooms.has_value()) {
    copy.rooms = room_ids;
  } else {
    copy.rooms->insert(copy.rooms->end(), room_ids.begin(), room_ids.end());
  }
  return copy;
}

pcp::Json RoomEventFilter::to_json() const {
  pcp::Json j = pcp::Json::object();
  j["limit"] = limit;
  if (senders.has_value()) j["senders"] = *senders;
  if (!not_senders.empty()) j["not_senders"] = not_senders;
  if (types.has_value()) j["types"] = *types;
  if (!not_types.empty()) j["not_types"] = not_types;
  if (rooms.has_value()) j["rooms"] = *rooms;
  if (!not_rooms.empty()) j["not_rooms"] = not_rooms;
  if (contains_url.has_value()) j["contains_url"] = *contains_url;
  if (lazy_load_members) j["lazy_load_members"] = true;
  if (include_redundant_members) j["include_redundant_members"] = true;
  if (unread_thread_notifications) j["unread_thread_notifications"] = true;
  if (labels.has_value()) j["org.matrix.labels"] = *labels;
  if (!not_labels.empty()) j["org.matrix.not_labels"] = not_labels;
  if (related_by_senders.has_value()) {
    j["related_by_senders"] = *related_by_senders;
  }
  if (related_by_rel_types.has_value()) {
    j["related_by_rel_types"] = *related_by_rel_types;
  }
  if (rel_types.has_value()) j["org.matrix.msc3874.rel_types"] = *rel_types;
  if (!not_rel_types.empty()) {
    j["org.matrix.msc3874.not_rel_types"] = not_rel_types;
  }
  return j;
}

RoomEventFilter RoomEventFilter::from_json(
    const pcp::Json& j, bool msc3773_enabled, bool msc3874_enabled) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "RoomEventFilter must be a JSON object",
        Codes::INVALID_PARAM);
  }
  RoomEventFilter f;
  f.filter_json = j;

  if (auto it = j.find("limit"); it != j.end() && !it->is_null()) {
    if (it->is_number_integer()) {
      f.limit = require_strict_int(*it, "limit");
    } else if (it->is_number_float()) {
      f.limit = static_cast<std::int64_t>(it->get<double>());
    } else {
      throw SynapseError(
          HttpStatus::BAD_REQUEST,
          "'limit' must be a number",
          Codes::INVALID_PARAM);
    }
  }
  if (auto it = j.find("lazy_load_members"); it != j.end() && !it->is_null()) {
    f.lazy_load_members = require_strict_bool(*it, "lazy_load_members");
  }
  if (auto it = j.find("include_redundant_members");
      it != j.end() && !it->is_null()) {
    f.include_redundant_members =
        require_strict_bool(*it, "include_redundant_members");
  }
  if (auto it = j.find("unread_thread_notifications");
      it != j.end() && !it->is_null()) {
    f.unread_thread_notifications =
        require_strict_bool(*it, "unread_thread_notifications");
  }
  if (!f.unread_thread_notifications && msc3773_enabled) {
    if (auto it = j.find("org.matrix.msc3773.unread_thread_notifications");
        it != j.end() && !it->is_null()) {
      f.unread_thread_notifications = require_strict_bool(
          *it, "org.matrix.msc3773.unread_thread_notifications");
    }
  }

  if (auto it = j.find("types"); it != j.end() && !it->is_null()) {
    f.types = require_strict_string_list(*it, "types");
  }
  if (auto it = j.find("not_types"); it != j.end() && !it->is_null()) {
    f.not_types = require_strict_string_list(*it, "not_types");
  }

  if (auto it = j.find("rooms"); it != j.end() && !it->is_null()) {
    auto list = require_strict_string_list(*it, "rooms");
    validate_room_id_array(list, "rooms");
    f.rooms = std::move(list);
  }
  if (auto it = j.find("not_rooms"); it != j.end() && !it->is_null()) {
    auto list = require_strict_string_list(*it, "not_rooms");
    validate_room_id_array(list, "not_rooms");
    f.not_rooms = std::move(list);
  }

  if (auto it = j.find("senders"); it != j.end() && !it->is_null()) {
    auto list = require_strict_string_list(*it, "senders");
    validate_user_id_array(list, "senders");
    f.senders = std::move(list);
  }
  if (auto it = j.find("not_senders"); it != j.end() && !it->is_null()) {
    auto list = require_strict_string_list(*it, "not_senders");
    validate_user_id_array(list, "not_senders");
    f.not_senders = std::move(list);
  }

  if (auto it = j.find("contains_url"); it != j.end() && !it->is_null()) {
    f.contains_url = require_strict_bool(*it, "contains_url");
  }

  if (auto it = j.find("org.matrix.labels"); it != j.end() && !it->is_null()) {
    f.labels = require_strict_string_list(*it, "org.matrix.labels");
  }
  if (auto it = j.find("org.matrix.not_labels");
      it != j.end() && !it->is_null()) {
    f.not_labels = require_strict_string_list(*it, "org.matrix.not_labels");
  }

  if (auto it = j.find("related_by_senders"); it != j.end() && !it->is_null()) {
    f.related_by_senders = require_strict_string_list(*it, "related_by_senders");
  }
  if (auto it = j.find("related_by_rel_types");
      it != j.end() && !it->is_null()) {
    f.related_by_rel_types =
        require_strict_string_list(*it, "related_by_rel_types");
  }

  if (msc3874_enabled) {
    if (auto it = j.find("org.matrix.msc3874.rel_types");
        it != j.end() && !it->is_null()) {
      f.rel_types =
          require_strict_string_list(*it, "org.matrix.msc3874.rel_types");
    }
    if (auto it = j.find("org.matrix.msc3874.not_rel_types");
        it != j.end() && !it->is_null()) {
      f.not_rel_types =
          require_strict_string_list(*it, "org.matrix.msc3874.not_rel_types");
    }
  }

  return f;
}

void to_json(pcp::Json& j, const RoomEventFilter& filter) {
  j = filter.to_json();
}

void from_json(const pcp::Json& j, RoomEventFilter& filter) {
  filter = RoomEventFilter::from_json(j);
}

pcp::Json RoomFilter::to_json() const {
  pcp::Json j = pcp::Json::object();
  if (rooms.has_value()) j["rooms"] = *rooms;
  if (!not_rooms.empty()) j["not_rooms"] = not_rooms;
  if (include_leave) j["include_leave"] = true;
  j["ephemeral"] = ephemeral.to_json();
  j["state"] = state.to_json();
  j["timeline"] = timeline.to_json();
  j["account_data"] = account_data.to_json();
  return j;
}

RoomFilter RoomFilter::from_json(
    const pcp::Json& j, bool msc3773_enabled, bool msc3874_enabled) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "RoomFilter must be a JSON object",
        Codes::INVALID_PARAM);
  }
  RoomFilter rf;
  if (auto it = j.find("rooms"); it != j.end() && !it->is_null()) {
    auto list = require_strict_string_list(*it, "room.rooms");
    validate_room_id_array(list, "room.rooms");
    rf.rooms = std::move(list);
  }
  if (auto it = j.find("not_rooms"); it != j.end() && !it->is_null()) {
    auto list = require_strict_string_list(*it, "room.not_rooms");
    validate_room_id_array(list, "room.not_rooms");
    rf.not_rooms = std::move(list);
  }
  if (auto it = j.find("include_leave"); it != j.end() && !it->is_null()) {
    rf.include_leave = require_strict_bool(*it, "room.include_leave");
  }
  if (auto it = j.find("ephemeral"); it != j.end() && !it->is_null()) {
    rf.ephemeral =
        RoomEventFilter::from_json(*it, msc3773_enabled, msc3874_enabled);
  }
  if (auto it = j.find("state"); it != j.end() && !it->is_null()) {
    rf.state = RoomEventFilter::from_json(*it, msc3773_enabled, msc3874_enabled);
  }
  if (auto it = j.find("timeline"); it != j.end() && !it->is_null()) {
    rf.timeline =
        RoomEventFilter::from_json(*it, msc3773_enabled, msc3874_enabled);
  }
  if (auto it = j.find("account_data"); it != j.end() && !it->is_null()) {
    rf.account_data =
        RoomEventFilter::from_json(*it, msc3773_enabled, msc3874_enabled);
  }
  return rf;
}

void to_json(pcp::Json& j, const RoomFilter& filter) {
  j = filter.to_json();
}

void from_json(const pcp::Json& j, RoomFilter& filter) {
  filter = RoomFilter::from_json(j);
}

pcp::Json UserFilter::to_json() const {
  pcp::Json j = pcp::Json::object();
  j["presence"] = presence.to_json();
  j["account_data"] = account_data.to_json();
  j["room"] = room.to_json();
  j["event_format"] = event_format;
  if (!event_fields.empty()) {
    j["event_fields"] = event_fields;
  }
  if (!profile_fields.empty()) {
    j["org.matrix.msc4429.profile_fields"] = pcp::Json{
        {"ids", std::vector<std::string>(
                    profile_fields.begin(), profile_fields.end())},
    };
  }
  return j;
}

UserFilter UserFilter::from_json(
    const pcp::Json& j,
    bool msc3773_enabled,
    bool msc3874_enabled,
    bool include_profile_updates_in_sync) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "UserFilter must be a JSON object",
        Codes::INVALID_PARAM);
  }
  UserFilter uf;
  uf.raw_json = j;
  if (auto it = j.find("presence"); it != j.end() && !it->is_null()) {
    uf.presence =
        RoomEventFilter::from_json(*it, msc3773_enabled, msc3874_enabled);
  }
  if (auto it = j.find("account_data"); it != j.end() && !it->is_null()) {
    uf.account_data =
        RoomEventFilter::from_json(*it, msc3773_enabled, msc3874_enabled);
  }
  if (auto it = j.find("room"); it != j.end() && !it->is_null()) {
    uf.room = RoomFilter::from_json(*it, msc3773_enabled, msc3874_enabled);
  }
  if (auto it = j.find("event_format"); it != j.end() && !it->is_null()) {
    const std::string fmt = require_strict_string(*it, "event_format");
    if (fmt != "client" && fmt != "federation") {
      throw SynapseError(
          HttpStatus::BAD_REQUEST,
          "'event_format' must be 'client' or 'federation'",
          Codes::INVALID_PARAM);
    }
    uf.event_format = fmt;
  }
  if (auto it = j.find("event_fields"); it != j.end() && !it->is_null()) {
    uf.event_fields = require_strict_string_list(*it, "event_fields");
  }
  if (include_profile_updates_in_sync) {
    if (auto it = j.find("org.matrix.msc4429.profile_fields");
        it != j.end() && it->is_object()) {
      if (auto ids_it = it->find("ids");
          ids_it != it->end() && !ids_it->is_null()) {
        const auto ids = require_strict_string_list(
            *ids_it, "org.matrix.msc4429.profile_fields.ids");
        uf.profile_fields.insert(ids.begin(), ids.end());
      }
    }
  }
  return uf;
}

void to_json(pcp::Json& j, const UserFilter& filter) {
  j = filter.to_json();
}

void from_json(const pcp::Json& j, UserFilter& filter) {
  filter = UserFilter::from_json(j);
}

}  // namespace pcp::types
