#include "pcp/api/constants.hpp"

#include <algorithm>
#include <stdexcept>

namespace pcp::api {

bool Membership::is_valid(std::string_view value) noexcept {
  return std::find(LIST.begin(), LIST.end(), value) != LIST.end();
}

bool PresenceState::is_valid(std::string_view value) noexcept {
  return std::find(ALL.begin(), ALL.end(), value) != ALL.end();
}

bool JoinRules::is_valid(std::string_view value) noexcept {
  return std::find(ALL.begin(), ALL.end(), value) != ALL.end();
}

bool RoomCreationPreset::is_valid(std::string_view value) noexcept {
  return std::find(ALL.begin(), ALL.end(), value) != ALL.end();
}

bool UserTypes::is_builtin(std::string_view value) noexcept {
  return std::find(ALL_BUILTIN_USER_TYPES.begin(),
                   ALL_BUILTIN_USER_TYPES.end(),
                   value) != ALL_BUILTIN_USER_TYPES.end();
}

bool HistoryVisibility::is_valid(std::string_view value) noexcept {
  return std::find(ALL.begin(), ALL.end(), value) != ALL.end();
}

bool GuestAccess::is_valid(std::string_view value) noexcept {
  return std::find(ALL.begin(), ALL.end(), value) != ALL.end();
}

bool ReceiptTypes::is_valid(std::string_view value) noexcept {
  return std::find(ALL.begin(), ALL.end(), value) != ALL.end();
}

std::string_view to_string(Direction dir) noexcept {
  switch (dir) {
    case Direction::BACKWARDS:
      return "b";
    case Direction::FORWARDS:
      return "f";
  }
  return "f";
}

std::optional<Direction> direction_from_string(std::string_view value) noexcept {
  if (value == "b") {
    return Direction::BACKWARDS;
  }
  if (value == "f") {
    return Direction::FORWARDS;
  }
  return std::nullopt;
}

void to_json(pcp::Json& j, Direction dir) {
  j = std::string(to_string(dir));
}

void from_json(const pcp::Json& j, Direction& dir) {
  if (!j.is_string()) {
    throw std::invalid_argument("Direction must be a JSON string");
  }
  const auto& value = j.get_ref<const std::string&>();
  const auto parsed = direction_from_string(value);
  if (!parsed.has_value()) {
    throw std::invalid_argument("Invalid Direction value: " + value);
  }
  dir = *parsed;
}

std::string_view to_string(ProfileUpdateAction action) noexcept {
  switch (action) {
    case ProfileUpdateAction::JOINED_ROOM:
      return "joined_room";
    case ProfileUpdateAction::LEFT_ROOM:
      return "left_room";
    case ProfileUpdateAction::UPDATE:
      return "update";
  }
  return "update";
}

std::optional<ProfileUpdateAction> profile_update_action_from_string(
    std::string_view value) noexcept {
  if (value == "joined_room") {
    return ProfileUpdateAction::JOINED_ROOM;
  }
  if (value == "left_room") {
    return ProfileUpdateAction::LEFT_ROOM;
  }
  if (value == "update") {
    return ProfileUpdateAction::UPDATE;
  }
  return std::nullopt;
}

void to_json(pcp::Json& j, ProfileUpdateAction action) {
  j = std::string(to_string(action));
}

void from_json(const pcp::Json& j, ProfileUpdateAction& action) {
  if (!j.is_string()) {
    throw std::invalid_argument("ProfileUpdateAction must be a JSON string");
  }
  const auto& value = j.get_ref<const std::string&>();
  const auto parsed = profile_update_action_from_string(value);
  if (!parsed.has_value()) {
    throw std::invalid_argument("Invalid ProfileUpdateAction value: " + value);
  }
  action = *parsed;
}

pcp::Json StickyEventField::to_json() const {
  return pcp::Json{{"duration_ms", duration_ms}};
}

StickyEventField StickyEventField::from_json(const pcp::Json& j) {
  if (!j.is_object() || !j.contains("duration_ms") ||
      !j.at("duration_ms").is_number_integer()) {
    throw std::invalid_argument(
        "StickyEventField requires an integer 'duration_ms' field");
  }
  return StickyEventField{.duration_ms = j.at("duration_ms").get<std::int64_t>()};
}

void to_json(pcp::Json& j, const StickyEventField& field) {
  j = field.to_json();
}

void from_json(const pcp::Json& j, StickyEventField& field) {
  field = StickyEventField::from_json(j);
}

}  // namespace pcp::api
