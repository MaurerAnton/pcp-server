#include "pcp/api/room_versions.hpp"

#include <algorithm>
#include <mutex>
#include <stdexcept>

namespace pcp::api {

bool is_known_event_format_version(std::int32_t version) noexcept {
  return std::find(KNOWN_EVENT_FORMAT_VERSIONS.begin(),
                   KNOWN_EVENT_FORMAT_VERSIONS.end(),
                   version) != KNOWN_EVENT_FORMAT_VERSIONS.end();
}

bool is_known_state_resolution_version(std::int32_t version) noexcept {
  return version == StateResolutionVersions::V1 ||
         version == StateResolutionVersions::V2 ||
         version == StateResolutionVersions::V2_1;
}

const RoomVersion* RoomVersion::find(std::string_view id) noexcept {
  if (id == "1") return &RoomVersions::V1;
  if (id == "2") return &RoomVersions::V2;
  if (id == "3") return &RoomVersions::V3;
  if (id == "4") return &RoomVersions::V4;
  if (id == "5") return &RoomVersions::V5;
  if (id == "6") return &RoomVersions::V6;
  if (id == "7") return &RoomVersions::V7;
  if (id == "8") return &RoomVersions::V8;
  if (id == "9") return &RoomVersions::V9;
  if (id == "10") return &RoomVersions::V10;
  if (id == "11") return &RoomVersions::V11;
  if (id == "12") return &RoomVersions::V12;
  if (id == "org.matrix.msc1767.10") return &RoomVersions::MSC1767v10;
  if (id == "org.matrix.msc3389.10") return &RoomVersions::MSC3389v10;
  if (id == "org.matrix.msc3757.10") return &RoomVersions::MSC3757v10;
  if (id == "org.matrix.msc3757.11") return &RoomVersions::MSC3757v11;
  if (id == "org.matrix.hydra.11") return &RoomVersions::HydraV11;
  if (id == "org.matrix.msc4242.12") return &RoomVersions::MSC4242v12;
  return nullptr;
}

std::optional<RoomVersion> RoomVersion::from_str(std::string_view id) noexcept {
  if (const RoomVersion* found = find(id); found != nullptr) {
    return *found;
  }
  return std::nullopt;
}

RoomVersion RoomVersion::parse(std::string_view id) {
  if (const RoomVersion* found = find(id); found != nullptr) {
    return *found;
  }
  throw std::invalid_argument("Unknown room version: " + std::string(id));
}

pcp::Json RoomVersion::to_json() const {
  pcp::Json push_features = pcp::Json::array();
  for (const auto feature : msc3931_push_features) {
    push_features.push_back(std::string(feature));
  }
  return pcp::Json{
      {"identifier", std::string(identifier)},
      {"disposition", std::string(disposition)},
      {"event_format", event_format},
      {"state_res", state_res},
      {"enforce_key_validity", enforce_key_validity},
      {"special_case_aliases_auth", special_case_aliases_auth},
      {"strict_canonicaljson", strict_canonicaljson},
      {"limit_notifications_power_levels", limit_notifications_power_levels},
      {"implicit_room_creator", implicit_room_creator},
      {"updated_redaction_rules", updated_redaction_rules},
      {"restricted_join_rule", restricted_join_rule},
      {"restricted_join_rule_fix", restricted_join_rule_fix},
      {"knock_join_rule", knock_join_rule},
      {"msc3389_relation_redactions", msc3389_relation_redactions},
      {"knock_restricted_join_rule", knock_restricted_join_rule},
      {"enforce_int_power_levels", enforce_int_power_levels},
      {"msc3931_push_features", std::move(push_features)},
      {"msc3757_enabled", msc3757_enabled},
      {"msc4289_creator_power_enabled", msc4289_creator_power_enabled},
      {"msc4291_room_ids_as_hashes", msc4291_room_ids_as_hashes},
      {"strict_event_byte_limits_room_versions",
       strict_event_byte_limits_room_versions},
      {"msc4242_state_dags", msc4242_state_dags},
      {"msc4311_stripped_state", msc4311_stripped_state},
  };
}

std::ostream& operator<<(std::ostream& os, const RoomVersion& rv) {
  return os << rv.identifier;
}

void to_json(pcp::Json& j, const RoomVersion& rv) {
  j = rv.to_json();
}

KnownRoomVersionsMapping::KnownRoomVersionsMapping(
    std::vector<RoomVersion> initial_versions) {
  versions_.reserve(initial_versions.size());
  for (const auto& version : initial_versions) {
    // Сохраняем инвариант отсутствия дубликатов по identifier.
    const bool exists = std::any_of(
        versions_.begin(), versions_.end(),
        [&](const RoomVersion& v) { return v.identifier == version.identifier; });
    if (!exists) {
      versions_.push_back(version);
    }
  }
}

KnownRoomVersionsMapping::KnownRoomVersionsMapping(
    const KnownRoomVersionsMapping& other) {
  std::shared_lock lock(other.mutex_);
  versions_ = other.versions_;
}

KnownRoomVersionsMapping& KnownRoomVersionsMapping::operator=(
    const KnownRoomVersionsMapping& other) {
  if (this == &other) {
    return *this;
  }
  std::unique_lock<std::shared_mutex> lhs_lock(mutex_, std::defer_lock);
  std::shared_lock<std::shared_mutex> rhs_lock(other.mutex_, std::defer_lock);
  std::lock(lhs_lock, rhs_lock);
  versions_ = other.versions_;
  return *this;
}

void KnownRoomVersionsMapping::add_room_version(const RoomVersion& version) {
  std::unique_lock lock(mutex_);
  const bool exists = std::any_of(
      versions_.begin(), versions_.end(),
      [&](const RoomVersion& v) { return v.identifier == version.identifier; });
  if (exists) {
    return;
  }
  versions_.push_back(version);
}

bool KnownRoomVersionsMapping::contains(std::string_view key) const {
  std::shared_lock lock(mutex_);
  return std::any_of(versions_.begin(), versions_.end(),
                     [key](const RoomVersion& v) { return v.identifier == key; });
}

std::optional<RoomVersion> KnownRoomVersionsMapping::get(
    std::string_view key) const {
  std::shared_lock lock(mutex_);
  const auto it =
      std::find_if(versions_.begin(), versions_.end(),
                   [key](const RoomVersion& v) { return v.identifier == key; });
  if (it != versions_.end()) {
    return *it;
  }
  return std::nullopt;
}

RoomVersion KnownRoomVersionsMapping::get_or(
    std::string_view key, const RoomVersion& default_version) const {
  if (auto found = get(key); found.has_value()) {
    return *found;
  }
  return default_version;
}

RoomVersion KnownRoomVersionsMapping::at(std::string_view key) const {
  if (auto found = get(key); found.has_value()) {
    return *found;
  }
  throw std::out_of_range("Unknown room version: " + std::string(key));
}

RoomVersion KnownRoomVersionsMapping::operator[](std::string_view key) const {
  return at(key);
}

std::vector<std::string_view> KnownRoomVersionsMapping::keys() const {
  std::shared_lock lock(mutex_);
  std::vector<std::string_view> result;
  result.reserve(versions_.size());
  for (const auto& v : versions_) {
    result.push_back(v.identifier);
  }
  return result;
}

std::vector<RoomVersion> KnownRoomVersionsMapping::values() const {
  std::shared_lock lock(mutex_);
  return versions_;
}

std::vector<std::pair<std::string_view, RoomVersion>>
KnownRoomVersionsMapping::items() const {
  std::shared_lock lock(mutex_);
  std::vector<std::pair<std::string_view, RoomVersion>> result;
  result.reserve(versions_.size());
  for (const auto& v : versions_) {
    result.emplace_back(v.identifier, v);
  }
  return result;
}

std::size_t KnownRoomVersionsMapping::size() const {
  std::shared_lock lock(mutex_);
  return versions_.size();
}

bool KnownRoomVersionsMapping::empty() const {
  std::shared_lock lock(mutex_);
  return versions_.empty();
}

KnownRoomVersionsMapping make_default_known_room_versions() {
  // Порядок и состав строго совпадают с KNOWN_ROOM_VERSIONS в rust/src/room_versions.rs.
  return KnownRoomVersionsMapping({
      RoomVersions::V1,
      RoomVersions::V2,
      RoomVersions::V3,
      RoomVersions::V4,
      RoomVersions::V5,
      RoomVersions::V6,
      RoomVersions::V7,
      RoomVersions::V8,
      RoomVersions::V9,
      RoomVersions::V10,
      RoomVersions::V11,
      RoomVersions::V12,
      RoomVersions::MSC3757v10,
      RoomVersions::MSC3757v11,
      RoomVersions::HydraV11,
  });
}

KnownRoomVersionsMapping& known_room_versions() {
  static KnownRoomVersionsMapping instance = make_default_known_room_versions();
  return instance;
}

}  // namespace pcp::api

namespace std {

std::size_t hash<pcp::api::RoomVersion>::operator()(
    const pcp::api::RoomVersion& rv) const noexcept {
  std::size_t seed = 0;
  const auto combine = [&seed](std::size_t value) noexcept {
    seed ^= value + 0x9e3779b97f4a7c15ULL + (seed << 6) + (seed >> 2);
  };
  combine(std::hash<std::string_view>{}(rv.identifier));
  combine(std::hash<std::string_view>{}(rv.disposition));
  combine(std::hash<std::int32_t>{}(rv.event_format));
  combine(std::hash<std::int32_t>{}(rv.state_res));
  combine(std::hash<bool>{}(rv.enforce_key_validity));
  combine(std::hash<bool>{}(rv.special_case_aliases_auth));
  combine(std::hash<bool>{}(rv.strict_canonicaljson));
  combine(std::hash<bool>{}(rv.limit_notifications_power_levels));
  combine(std::hash<bool>{}(rv.implicit_room_creator));
  combine(std::hash<bool>{}(rv.updated_redaction_rules));
  combine(std::hash<bool>{}(rv.restricted_join_rule));
  combine(std::hash<bool>{}(rv.restricted_join_rule_fix));
  combine(std::hash<bool>{}(rv.knock_join_rule));
  combine(std::hash<bool>{}(rv.msc3389_relation_redactions));
  combine(std::hash<bool>{}(rv.knock_restricted_join_rule));
  combine(std::hash<bool>{}(rv.enforce_int_power_levels));
  combine(std::hash<std::size_t>{}(rv.msc3931_push_features.size()));
  for (const auto feature : rv.msc3931_push_features) {
    combine(std::hash<std::string_view>{}(feature));
  }
  combine(std::hash<bool>{}(rv.msc3757_enabled));
  combine(std::hash<bool>{}(rv.msc4289_creator_power_enabled));
  combine(std::hash<bool>{}(rv.msc4291_room_ids_as_hashes));
  combine(std::hash<bool>{}(rv.strict_event_byte_limits_room_versions));
  combine(std::hash<bool>{}(rv.msc4242_state_dags));
  combine(std::hash<bool>{}(rv.msc4311_stripped_state));
  return seed;
}

}  // namespace std
