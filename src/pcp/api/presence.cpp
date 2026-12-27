#include "pcp/api/presence.hpp"

#include <stdexcept>
#include <utility>

namespace pcp::api {

namespace {

std::string require_string_field(const pcp::Json& data, const char* field) {
  if (!data.contains(field) || !data.at(field).is_string()) {
    throw std::invalid_argument(std::string("Presence JSON requires string field '") +
                                field + "'");
  }
  return data.at(field).get<std::string>();
}

std::optional<std::string> optional_string_field(const pcp::Json& data,
                                                 const char* field) {
  if (!data.contains(field) || data.at(field).is_null()) {
    return std::nullopt;
  }
  if (!data.at(field).is_string()) {
    throw std::invalid_argument(
        std::string("Presence JSON field '") + field + "' must be string or null");
  }
  return data.at(field).get<std::string>();
}

std::int64_t optional_int64_field(const pcp::Json& data,
                                  const char* field,
                                  std::int64_t fallback = 0) {
  if (!data.contains(field) || data.at(field).is_null()) {
    return fallback;
  }
  if (!data.at(field).is_number_integer()) {
    throw std::invalid_argument(
        std::string("Presence JSON field '") + field + "' must be an integer");
  }
  return data.at(field).get<std::int64_t>();
}

bool optional_bool_field(const pcp::Json& data,
                         const char* field,
                         bool fallback = false) {
  if (!data.contains(field) || data.at(field).is_null()) {
    return fallback;
  }
  if (!data.at(field).is_boolean()) {
    throw std::invalid_argument(
        std::string("Presence JSON field '") + field + "' must be a boolean");
  }
  return data.at(field).get<bool>();
}

}  // namespace

UserDevicePresenceState UserDevicePresenceState::default_state(
    std::string user_id, std::optional<std::string> device_id) {
  return UserDevicePresenceState{
      .user_id = std::move(user_id),
      .device_id = std::move(device_id),
      .state = std::string(PresenceState::OFFLINE),
      .last_active_ts = 0,
      .last_sync_ts = 0,
  };
}

pcp::Json UserDevicePresenceState::as_dict() const {
  return pcp::Json{
      {"user_id", user_id},
      {"device_id",
       device_id.has_value() ? pcp::Json(*device_id) : pcp::Json(nullptr)},
      {"state", state},
      {"last_active_ts", last_active_ts},
      {"last_sync_ts", last_sync_ts},
  };
}

UserDevicePresenceState UserDevicePresenceState::from_dict(const pcp::Json& data) {
  if (!data.is_object()) {
    throw std::invalid_argument("UserDevicePresenceState JSON must be an object");
  }
  return UserDevicePresenceState{
      .user_id = require_string_field(data, "user_id"),
      .device_id = optional_string_field(data, "device_id"),
      .state = require_string_field(data, "state"),
      .last_active_ts = optional_int64_field(data, "last_active_ts", 0),
      .last_sync_ts = optional_int64_field(data, "last_sync_ts", 0),
  };
}

pcp::Json UserPresenceState::as_dict() const {
  return pcp::Json{
      {"user_id", user_id},
      {"state", state},
      {"last_active_ts", last_active_ts},
      {"last_federation_update_ts", last_federation_update_ts},
      {"last_user_sync_ts", last_user_sync_ts},
      {"status_msg",
       status_msg.has_value() ? pcp::Json(*status_msg) : pcp::Json(nullptr)},
      {"currently_active", currently_active},
  };
}

UserPresenceState UserPresenceState::from_dict(const pcp::Json& data) {
  if (!data.is_object()) {
    throw std::invalid_argument("UserPresenceState JSON must be an object");
  }
  return UserPresenceState{
      .user_id = require_string_field(data, "user_id"),
      .state = require_string_field(data, "state"),
      .last_active_ts = optional_int64_field(data, "last_active_ts", 0),
      .last_federation_update_ts =
          optional_int64_field(data, "last_federation_update_ts", 0),
      .last_user_sync_ts = optional_int64_field(data, "last_user_sync_ts", 0),
      .status_msg = optional_string_field(data, "status_msg"),
      .currently_active = optional_bool_field(data, "currently_active", false),
  };
}

UserPresenceState UserPresenceState::copy_and_replace(const Patch& patch) const {
  UserPresenceState updated = *this;
  if (patch.user_id.has_value()) {
    updated.user_id = *patch.user_id;
  }
  if (patch.state.has_value()) {
    updated.state = *patch.state;
  }
  if (patch.last_active_ts.has_value()) {
    updated.last_active_ts = *patch.last_active_ts;
  }
  if (patch.last_federation_update_ts.has_value()) {
    updated.last_federation_update_ts = *patch.last_federation_update_ts;
  }
  if (patch.last_user_sync_ts.has_value()) {
    updated.last_user_sync_ts = *patch.last_user_sync_ts;
  }
  if (patch.status_msg.has_value()) {
    updated.status_msg = *patch.status_msg;
  }
  if (patch.currently_active.has_value()) {
    updated.currently_active = *patch.currently_active;
  }
  return updated;
}

UserPresenceState UserPresenceState::default_state(std::string user_id) {
  return UserPresenceState{
      .user_id = std::move(user_id),
      .state = std::string(PresenceState::OFFLINE),
      .last_active_ts = 0,
      .last_federation_update_ts = 0,
      .last_user_sync_ts = 0,
      .status_msg = std::nullopt,
      .currently_active = false,
  };
}

bool is_valid_presence_state(std::string_view state) noexcept {
  return PresenceState::is_valid(state);
}

int presence_state_priority(std::string_view state) noexcept {
  if (state == PresenceState::OFFLINE) {
    return 0;
  }
  if (state == PresenceState::UNAVAILABLE) {
    return 1;
  }
  if (state == PresenceState::ONLINE) {
    return 2;
  }
  if (state == PresenceState::BUSY) {
    return 3;
  }
  return -1;
}

std::string_view coalesce_presence_states(std::string_view first,
                                          std::string_view second) noexcept {
  return presence_state_priority(second) > presence_state_priority(first)
             ? second
             : first;
}

pcp::Json format_user_presence_state(const UserPresenceState& state,
                                     std::int64_t now_ms,
                                     bool include_user_id) {
  pcp::Json content = pcp::Json::object();
  content["presence"] = state.state;
  if (include_user_id) {
    content["user_id"] = state.user_id;
  }
  if (state.last_active_ts != 0) {
    content["last_active_ago"] = now_ms - state.last_active_ts;
  }
  if (state.status_msg.has_value() && !state.status_msg->empty()) {
    content["status_msg"] = *state.status_msg;
  }
  if (state.state == PresenceState::ONLINE) {
    content["currently_active"] = state.currently_active;
  }
  return content;
}

pcp::Json format_user_presence_event(const UserPresenceState& state,
                                     std::int64_t now_ms) {
  return pcp::Json{
      {"type", std::string(EduTypes::PRESENCE)},
      {"sender", state.user_id},
      {"content", format_user_presence_state(state, now_ms, false)},
  };
}

void to_json(pcp::Json& j, const UserDevicePresenceState& state) {
  j = state.as_dict();
}

void from_json(const pcp::Json& j, UserDevicePresenceState& state) {
  state = UserDevicePresenceState::from_dict(j);
}

void to_json(pcp::Json& j, const UserPresenceState& state) {
  j = state.as_dict();
}

void from_json(const pcp::Json& j, UserPresenceState& state) {
  state = UserPresenceState::from_dict(j);
}

}  // namespace pcp::api
