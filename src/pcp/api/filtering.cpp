#include "pcp/api/filtering.hpp"

#include "pcp/util/stringutils.hpp"

#include <algorithm>
#include <stdexcept>

namespace pcp::api {

namespace {

// Регулярное выражение для доменлесс Room ID (MSC4291): 43 символа URL-safe Base64.
bool is_domainless_room_id_body(std::string_view body) noexcept {
  if (body.size() != 43) {
    return false;
  }
  for (unsigned char c : body) {
    const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                    (c >= '0' && c <= '9') || c == '-' || c == '_';
    if (!ok) {
      return false;
    }
  }
  return true;
}

// Форматирует путь поля для понятного сообщения об ошибке валидации JSON-схемы.
std::string join_schema_path(std::string_view base, std::string_view key) {
  if (base.empty()) {
    return std::string(key);
  }
  std::string result;
  result.reserve(base.size() + 1 + key.size());
  result.append(base);
  result.push_back('.');
  result.append(key);
  return result;
}

void throw_filter_validation_error(const std::string& message) {
  throw SynapseError(HttpStatus::BAD_REQUEST, message);
}

void validate_string_array(const pcp::Json& value, const std::string& path) {
  if (!value.is_array()) {
    throw_filter_validation_error(path + " is not of type 'array'");
  }
  for (std::size_t i = 0; i < value.size(); ++i) {
    if (!value[i].is_string()) {
      throw_filter_validation_error(
          path + "[" + std::to_string(i) + "] is not of type 'string'");
    }
  }
}

void validate_user_id_array(const pcp::Json& value, const std::string& path) {
  if (!value.is_array()) {
    throw_filter_validation_error(path + " is not of type 'array'");
  }
  for (std::size_t i = 0; i < value.size(); ++i) {
    const auto& elem = value[i];
    if (!elem.is_string()) {
      throw_filter_validation_error(
          path + "[" + std::to_string(i) + "] is not of type 'string'");
    }
    const auto& s = elem.get_ref<const std::string&>();
    if (!matrix_user_id_validator(std::string_view(s))) {
      throw_filter_validation_error(
          "'" + s + "' is not a 'matrix_user_id' at " + path + "[" +
          std::to_string(i) + "]");
    }
  }
}

void validate_room_id_array(const pcp::Json& value, const std::string& path) {
  if (!value.is_array()) {
    throw_filter_validation_error(path + " is not of type 'array'");
  }
  for (std::size_t i = 0; i < value.size(); ++i) {
    const auto& elem = value[i];
    if (!elem.is_string()) {
      throw_filter_validation_error(
          path + "[" + std::to_string(i) + "] is not of type 'string'");
    }
    const auto& s = elem.get_ref<const std::string&>();
    if (!matrix_room_id_validator(std::string_view(s))) {
      throw_filter_validation_error(
          "'" + s + "' is not a 'matrix_room_id' at " + path + "[" +
          std::to_string(i) + "]");
    }
  }
}

void validate_boolean_field(const pcp::Json& value, const std::string& path) {
  if (!value.is_boolean()) {
    throw_filter_validation_error(path + " is not of type 'boolean'");
  }
}

void validate_number_field(const pcp::Json& value, const std::string& path) {
  if (!value.is_number()) {
    throw_filter_validation_error(path + " is not of type 'number'");
  }
}

std::optional<std::vector<std::string>> read_optional_string_list(
    const pcp::Json& obj, const char* key) {
  if (!obj.is_object()) {
    return std::nullopt;
  }
  const auto it = obj.find(key);
  if (it == obj.end() || it->is_null()) {
    return std::nullopt;
  }
  if (!it->is_array()) {
    return std::nullopt;
  }
  std::vector<std::string> out;
  out.reserve(it->size());
  for (const auto& elem : *it) {
    if (elem.is_string()) {
      out.push_back(elem.get<std::string>());
    }
  }
  return out;
}

std::vector<std::string> read_string_list_or_empty(
    const pcp::Json& obj, const char* key) {
  auto opt = read_optional_string_list(obj, key);
  if (opt.has_value()) {
    return std::move(*opt);
  }
  return {};
}

std::int64_t read_limit_or_default(
    const pcp::Json& obj, std::int64_t default_value) {
  if (!obj.is_object()) {
    return default_value;
  }
  const auto it = obj.find("limit");
  if (it == obj.end() || it->is_null()) {
    return default_value;
  }
  if (it->is_number_integer()) {
    return it->get<std::int64_t>();
  }
  if (it->is_number_unsigned()) {
    return static_cast<std::int64_t>(it->get<std::uint64_t>());
  }
  if (it->is_number_float()) {
    return static_cast<std::int64_t>(it->get<double>());
  }
  return default_value;
}

std::optional<std::int64_t> read_optional_limit(const pcp::Json& obj) {
  if (!obj.is_object()) {
    return std::nullopt;
  }
  const auto it = obj.find("limit");
  if (it == obj.end() || it->is_null()) {
    return std::nullopt;
  }
  if (it->is_number_integer()) {
    return it->get<std::int64_t>();
  }
  if (it->is_number_unsigned()) {
    return static_cast<std::int64_t>(it->get<std::uint64_t>());
  }
  if (it->is_number_float()) {
    return static_cast<std::int64_t>(it->get<double>());
  }
  return std::nullopt;
}

bool read_bool_or_false(const pcp::Json& obj, const char* key) {
  if (!obj.is_object()) {
    return false;
  }
  const auto it = obj.find(key);
  if (it == obj.end() || !it->is_boolean()) {
    return false;
  }
  return it->get<bool>();
}

std::optional<bool> read_optional_bool(const pcp::Json& obj, const char* key) {
  if (!obj.is_object()) {
    return std::nullopt;
  }
  const auto it = obj.find(key);
  if (it == obj.end() || it->is_null() || !it->is_boolean()) {
    return std::nullopt;
  }
  return it->get<bool>();
}

std::optional<std::string> read_optional_string(
    const pcp::Json& obj, std::string_view key) {
  if (!obj.is_object()) {
    return std::nullopt;
  }
  const auto it = obj.find(std::string(key));
  if (it == obj.end() || !it->is_string()) {
    return std::nullopt;
  }
  return it->get<std::string>();
}

bool contains_string(
    const std::vector<std::string>& items, std::string_view needle) noexcept {
  for (const auto& item : items) {
    if (item == needle) {
      return true;
    }
  }
  return false;
}

// Проверяет одно поле по правилам Synapse Filter._check_fields:
// сначала проверяется список исключений (not_*), затем список разрешений (*).
template <typename Matcher>
bool check_single_field(
    const std::vector<std::string>& disallowed,
    const std::optional<std::vector<std::string>>& allowed,
    const Matcher& match_fn) {
  for (const auto& val : disallowed) {
    if (match_fn(val)) {
      return false;
    }
  }
  if (allowed.has_value()) {
    bool any_match = false;
    for (const auto& val : *allowed) {
      if (match_fn(val)) {
        any_match = true;
        break;
      }
    }
    if (!any_match) {
      return false;
    }
  }
  return true;
}

// Разбирает путь поля event_fields с учётом экранирования '\.' и '\\' по спецификации Matrix.
std::vector<std::string> split_event_field_path(std::string_view field) {
  std::vector<std::string> segments;
  std::string current;
  bool escaped = false;
  for (char c : field) {
    if (escaped) {
      current.push_back(c);
      escaped = false;
    } else if (c == '\\') {
      escaped = true;
    } else if (c == '.') {
      segments.push_back(std::move(current));
      current.clear();
    } else {
      current.push_back(c);
    }
  }
  if (escaped) {
    current.push_back('\\');
  }
  segments.push_back(std::move(current));
  return segments;
}

void copy_event_field_path(
    const pcp::Json& src,
    pcp::Json& dst,
    const std::vector<std::string>& segments,
    std::size_t idx) {
  if (idx >= segments.size() || !src.is_object()) {
    return;
  }
  const std::string& key = segments[idx];
  const auto it = src.find(key);
  if (it == src.end()) {
    return;
  }
  if (idx + 1 == segments.size()) {
    dst[key] = *it;
    return;
  }
  if (!it->is_object()) {
    return;
  }
  if (!dst.contains(key) || !dst[key].is_object()) {
    dst[key] = pcp::Json::object();
  }
  copy_event_field_path(*it, dst[key], segments, idx + 1);
}

}  // namespace

// ============================================================================
// JSON-схемы фильтров Matrix
// ============================================================================

const pcp::Json& user_id_array_schema() {
  static const pcp::Json kSchema = {
      {"type", "array"},
      {"items", {{"type", "string"}, {"format", "matrix_user_id"}}},
  };
  return kSchema;
}

const pcp::Json& room_id_array_schema() {
  static const pcp::Json kSchema = {
      {"type", "array"},
      {"items", {{"type", "string"}, {"format", "matrix_room_id"}}},
  };
  return kSchema;
}

const pcp::Json& filter_schema() {
  static const pcp::Json kSchema = {
      {"additionalProperties", true},
      {"type", "object"},
      {"properties",
       {
           {"limit", {{"type", "number"}}},
           {"senders", {{"$ref", "#/definitions/user_id_array"}}},
           {"not_senders", {{"$ref", "#/definitions/user_id_array"}}},
           {"types", {{"type", "array"}, {"items", {{"type", "string"}}}}},
           {"not_types", {{"type", "array"}, {"items", {{"type", "string"}}}}},
           {"org.matrix.msc3874.rel_types",
            {{"type", "array"}, {"items", {{"type", "string"}}}}},
           {"org.matrix.msc3874.not_rel_types",
            {{"type", "array"}, {"items", {{"type", "string"}}}}},
       }},
  };
  return kSchema;
}

const pcp::Json& room_event_filter_schema() {
  static const pcp::Json kSchema = {
      {"additionalProperties", true},
      {"type", "object"},
      {"properties",
       {
           {"limit", {{"type", "number"}}},
           {"senders", {{"$ref", "#/definitions/user_id_array"}}},
           {"not_senders", {{"$ref", "#/definitions/user_id_array"}}},
           {"types", {{"type", "array"}, {"items", {{"type", "string"}}}}},
           {"not_types", {{"type", "array"}, {"items", {{"type", "string"}}}}},
           {"rooms", {{"$ref", "#/definitions/room_id_array"}}},
           {"not_rooms", {{"$ref", "#/definitions/room_id_array"}}},
           {"contains_url", {{"type", "boolean"}}},
           {"lazy_load_members", {{"type", "boolean"}}},
           {"include_redundant_members", {{"type", "boolean"}}},
           {"unread_thread_notifications", {{"type", "boolean"}}},
           {"org.matrix.msc3773.unread_thread_notifications",
            {{"type", "boolean"}}},
           {"org.matrix.labels",
            {{"type", "array"}, {"items", {{"type", "string"}}}}},
           {"org.matrix.not_labels",
            {{"type", "array"}, {"items", {{"type", "string"}}}}},
           {"related_by_senders",
            {{"type", "array"}, {"items", {{"type", "string"}}}}},
           {"related_by_rel_types",
            {{"type", "array"}, {"items", {{"type", "string"}}}}},
       }},
  };
  return kSchema;
}

const pcp::Json& room_filter_schema() {
  static const pcp::Json kSchema = {
      {"additionalProperties", true},
      {"type", "object"},
      {"properties",
       {
           {"not_rooms", {{"$ref", "#/definitions/room_id_array"}}},
           {"rooms", {{"$ref", "#/definitions/room_id_array"}}},
           {"ephemeral", {{"$ref", "#/definitions/room_event_filter"}}},
           {"include_leave", {{"type", "boolean"}}},
           {"state", {{"$ref", "#/definitions/room_event_filter"}}},
           {"timeline", {{"$ref", "#/definitions/room_event_filter"}}},
           {"account_data", {{"$ref", "#/definitions/room_event_filter"}}},
       }},
  };
  return kSchema;
}

const pcp::Json& user_filter_schema() {
  static const pcp::Json kSchema = {
      {"$schema", "http://json-schema.org/draft-04/schema#"},
      {"description", "schema for a Sync filter"},
      {"type", "object"},
      {"definitions",
       {
           {"room_id_array", room_id_array_schema()},
           {"user_id_array", user_id_array_schema()},
           {"filter", filter_schema()},
           {"room_filter", room_filter_schema()},
           {"room_event_filter", room_event_filter_schema()},
           {"profile_fields_filter",
            {
                {"type", "object"},
                {"properties",
                 {{"ids",
                   {{"type", "array"}, {"items", {{"type", "string"}}}}}}},
                {"additionalProperties", true},
            }},
       }},
      {"properties",
       {
           {"presence", {{"$ref", "#/definitions/filter"}}},
           {"account_data", {{"$ref", "#/definitions/filter"}}},
           {"room", {{"$ref", "#/definitions/room_filter"}}},
           {"event_format",
            {{"type", "string"}, {"enum", pcp::Json::array({"client", "federation"})}}},
           {"event_fields",
            {{"type", "array"}, {"items", {{"type", "string"}}}}},
           {"org.matrix.msc4429.profile_fields",
            {{"$ref", "#/definitions/profile_fields_filter"}}},
       }},
      {"additionalProperties", true},
  };
  return kSchema;
}

// ============================================================================
// Валидаторы идентификаторов и схем
// ============================================================================

bool matrix_user_id_validator(std::string_view user_id) noexcept {
  if (user_id.empty() || user_id[0] != '@') {
    return false;
  }
  const std::size_t colon = user_id.find(':', 1);
  if (colon == std::string_view::npos) {
    return false;
  }
  const std::string_view domain = user_id.substr(colon + 1);
  try {
    (void)pcp::util::parse_and_validate_server_name(domain);
    return true;
  } catch (...) {
    return false;
  }
}

bool matrix_user_id_validator(const pcp::Json& value) noexcept {
  if (!value.is_string()) {
    return false;
  }
  return matrix_user_id_validator(std::string_view(value.get_ref<const std::string&>()));
}

bool matrix_room_id_validator(std::string_view room_id) noexcept {
  if (room_id.empty() || room_id[0] != '!') {
    return false;
  }
  const std::size_t colon = room_id.find(':', 1);
  if (colon != std::string_view::npos) {
    const std::string_view domain = room_id.substr(colon + 1);
    try {
      (void)pcp::util::parse_and_validate_server_name(domain);
      return true;
    } catch (...) {
      return false;
    }
  }
  // MSC4291: доменлесс Room ID из 43 символов URL-safe Base64.
  return is_domainless_room_id_body(room_id.substr(1));
}

bool matrix_room_id_validator(const pcp::Json& value) noexcept {
  if (!value.is_string()) {
    return false;
  }
  return matrix_room_id_validator(std::string_view(value.get_ref<const std::string&>()));
}

bool matches_wildcard(
    const std::optional<std::string>& actual_value,
    std::string_view filter_value) noexcept {
  if (!actual_value.has_value()) {
    return false;
  }
  return matches_wildcard(std::string_view(*actual_value), filter_value);
}

bool matches_wildcard(
    std::string_view actual_value, std::string_view filter_value) noexcept {
  if (!filter_value.empty() && filter_value.back() == '*') {
    const std::string_view prefix =
        filter_value.substr(0, filter_value.size() - 1);
    return actual_value.starts_with(prefix);
  }
  return actual_value == filter_value;
}

void validate_event_filter_json(
    const pcp::Json& filter_json, std::string_view path) {
  if (!filter_json.is_object()) {
    const std::string loc = path.empty() ? "filter" : std::string(path);
    throw_filter_validation_error(loc + " is not of type 'object'");
  }
  for (auto it = filter_json.begin(); it != filter_json.end(); ++it) {
    const std::string& key = it.key();
    const auto& val = it.value();
    const std::string field_path = join_schema_path(path, key);

    if (key == "limit") {
      validate_number_field(val, field_path);
    } else if (key == "senders" || key == "not_senders") {
      validate_user_id_array(val, field_path);
    } else if (
        key == "types" || key == "not_types" ||
        key == "org.matrix.msc3874.rel_types" ||
        key == "org.matrix.msc3874.not_rel_types") {
      validate_string_array(val, field_path);
    }
    // additionalProperties: true — неизвестные ключи допускаются для обратной совместимости.
  }
}

void validate_room_event_filter_json(
    const pcp::Json& filter_json, std::string_view path) {
  if (!filter_json.is_object()) {
    const std::string loc =
        path.empty() ? "room_event_filter" : std::string(path);
    throw_filter_validation_error(loc + " is not of type 'object'");
  }
  for (auto it = filter_json.begin(); it != filter_json.end(); ++it) {
    const std::string& key = it.key();
    const auto& val = it.value();
    const std::string field_path = join_schema_path(path, key);

    if (key == "limit") {
      validate_number_field(val, field_path);
    } else if (key == "senders" || key == "not_senders") {
      validate_user_id_array(val, field_path);
    } else if (key == "rooms" || key == "not_rooms") {
      validate_room_id_array(val, field_path);
    } else if (
        key == "types" || key == "not_types" ||
        key == "org.matrix.labels" || key == "org.matrix.not_labels" ||
        key == "related_by_senders" || key == "related_by_rel_types") {
      validate_string_array(val, field_path);
    } else if (
        key == "contains_url" || key == "lazy_load_members" ||
        key == "include_redundant_members" ||
        key == "unread_thread_notifications" ||
        key == "org.matrix.msc3773.unread_thread_notifications") {
      validate_boolean_field(val, field_path);
    }
  }
}

void validate_room_filter_json(
    const pcp::Json& filter_json, std::string_view path) {
  if (!filter_json.is_object()) {
    const std::string loc = path.empty() ? "room" : std::string(path);
    throw_filter_validation_error(loc + " is not of type 'object'");
  }
  for (auto it = filter_json.begin(); it != filter_json.end(); ++it) {
    const std::string& key = it.key();
    const auto& val = it.value();
    const std::string field_path = join_schema_path(path, key);

    if (key == "rooms" || key == "not_rooms") {
      validate_room_id_array(val, field_path);
    } else if (key == "include_leave") {
      validate_boolean_field(val, field_path);
    } else if (
        key == "ephemeral" || key == "state" || key == "timeline" ||
        key == "account_data") {
      validate_room_event_filter_json(val, field_path);
    }
  }
}

void check_valid_filter(const pcp::Json& user_filter_json) {
  if (!user_filter_json.is_object()) {
    throw_filter_validation_error("Filter is not of type 'object'");
  }

  for (auto it = user_filter_json.begin(); it != user_filter_json.end(); ++it) {
    const std::string& key = it.key();
    const auto& val = it.value();

    if (key == "presence" || key == "account_data") {
      validate_event_filter_json(val, key);
    } else if (key == "room") {
      validate_room_filter_json(val, key);
    } else if (key == "event_format") {
      if (!val.is_string()) {
        throw_filter_validation_error("event_format is not of type 'string'");
      }
      const auto& fmt = val.get_ref<const std::string&>();
      if (fmt != "client" && fmt != "federation") {
        throw_filter_validation_error(
            "'" + fmt + "' is not one of ['client', 'federation']");
      }
    } else if (key == "event_fields") {
      validate_string_array(val, key);
    } else if (key == "org.matrix.msc4429.profile_fields") {
      if (!val.is_object()) {
        throw_filter_validation_error(
            "org.matrix.msc4429.profile_fields is not of type 'object'");
      }
      const auto ids_it = val.find("ids");
      if (ids_it != val.end()) {
        validate_string_array(
            *ids_it, "org.matrix.msc4429.profile_fields.ids");
      }
    }
  }
}

// ============================================================================
// EventFilter / RoomEventFilter / RoomFilter / StateFilterConfig
// ============================================================================

pcp::Json EventFilter::to_json() const {
  pcp::Json j = pcp::Json::object();
  if (limit.has_value()) {
    j["limit"] = *limit;
  }
  if (senders.has_value()) {
    j["senders"] = *senders;
  }
  if (!not_senders.empty()) {
    j["not_senders"] = not_senders;
  }
  if (types.has_value()) {
    j["types"] = *types;
  }
  if (!not_types.empty()) {
    j["not_types"] = not_types;
  }
  if (rel_types.has_value()) {
    j["org.matrix.msc3874.rel_types"] = *rel_types;
  }
  if (!not_rel_types.empty()) {
    j["org.matrix.msc3874.not_rel_types"] = not_rel_types;
  }
  return j;
}

EventFilter EventFilter::from_json(const pcp::Json& j) {
  validate_event_filter_json(j);
  EventFilter f;
  f.limit = read_optional_limit(j);
  f.senders = read_optional_string_list(j, "senders");
  f.not_senders = read_string_list_or_empty(j, "not_senders");
  f.types = read_optional_string_list(j, "types");
  f.not_types = read_string_list_or_empty(j, "not_types");
  f.rel_types = read_optional_string_list(j, "org.matrix.msc3874.rel_types");
  f.not_rel_types =
      read_string_list_or_empty(j, "org.matrix.msc3874.not_rel_types");
  return f;
}

pcp::Json RoomEventFilter::to_json() const {
  pcp::Json j = pcp::Json::object();
  if (limit.has_value()) {
    j["limit"] = *limit;
  }
  if (senders.has_value()) {
    j["senders"] = *senders;
  }
  if (!not_senders.empty()) {
    j["not_senders"] = not_senders;
  }
  if (types.has_value()) {
    j["types"] = *types;
  }
  if (!not_types.empty()) {
    j["not_types"] = not_types;
  }
  if (rooms.has_value()) {
    j["rooms"] = *rooms;
  }
  if (!not_rooms.empty()) {
    j["not_rooms"] = not_rooms;
  }
  if (contains_url.has_value()) {
    j["contains_url"] = *contains_url;
  }
  if (lazy_load_members) {
    j["lazy_load_members"] = true;
  }
  if (include_redundant_members) {
    j["include_redundant_members"] = true;
  }
  if (unread_thread_notifications) {
    j["unread_thread_notifications"] = true;
  }
  if (labels.has_value()) {
    j["org.matrix.labels"] = *labels;
  }
  if (!not_labels.empty()) {
    j["org.matrix.not_labels"] = not_labels;
  }
  if (related_by_senders.has_value()) {
    j["related_by_senders"] = *related_by_senders;
  }
  if (related_by_rel_types.has_value()) {
    j["related_by_rel_types"] = *related_by_rel_types;
  }
  if (rel_types.has_value()) {
    j["org.matrix.msc3874.rel_types"] = *rel_types;
  }
  if (!not_rel_types.empty()) {
    j["org.matrix.msc3874.not_rel_types"] = not_rel_types;
  }
  return j;
}

RoomEventFilter RoomEventFilter::from_json(
    const pcp::Json& j, bool msc3773_enabled, bool msc3874_enabled) {
  validate_room_event_filter_json(j);
  RoomEventFilter f;
  f.limit = read_optional_limit(j);
  f.senders = read_optional_string_list(j, "senders");
  f.not_senders = read_string_list_or_empty(j, "not_senders");
  f.types = read_optional_string_list(j, "types");
  f.not_types = read_string_list_or_empty(j, "not_types");
  f.rooms = read_optional_string_list(j, "rooms");
  f.not_rooms = read_string_list_or_empty(j, "not_rooms");
  f.contains_url = read_optional_bool(j, "contains_url");
  f.lazy_load_members = read_bool_or_false(j, "lazy_load_members");
  f.include_redundant_members =
      read_bool_or_false(j, "include_redundant_members");
  f.unread_thread_notifications =
      read_bool_or_false(j, "unread_thread_notifications");
  if (!f.unread_thread_notifications && msc3773_enabled) {
    f.unread_thread_notifications =
        read_bool_or_false(j, "org.matrix.msc3773.unread_thread_notifications");
  }
  f.labels = read_optional_string_list(j, "org.matrix.labels");
  f.not_labels = read_string_list_or_empty(j, "org.matrix.not_labels");
  f.related_by_senders = read_optional_string_list(j, "related_by_senders");
  f.related_by_rel_types = read_optional_string_list(j, "related_by_rel_types");
  if (msc3874_enabled) {
    f.rel_types = read_optional_string_list(j, "org.matrix.msc3874.rel_types");
    f.not_rel_types =
        read_string_list_or_empty(j, "org.matrix.msc3874.not_rel_types");
  }
  return f;
}

pcp::Json RoomFilter::to_json() const {
  pcp::Json j = pcp::Json::object();
  if (rooms.has_value()) {
    j["rooms"] = *rooms;
  }
  if (!not_rooms.empty()) {
    j["not_rooms"] = not_rooms;
  }
  if (include_leave) {
    j["include_leave"] = true;
  }
  if (ephemeral.has_value()) {
    j["ephemeral"] = ephemeral->to_json();
  }
  if (state.has_value()) {
    j["state"] = state->to_json();
  }
  if (timeline.has_value()) {
    j["timeline"] = timeline->to_json();
  }
  if (account_data.has_value()) {
    j["account_data"] = account_data->to_json();
  }
  return j;
}

RoomFilter RoomFilter::from_json(
    const pcp::Json& j, bool msc3773_enabled, bool msc3874_enabled) {
  validate_room_filter_json(j);
  RoomFilter rf;
  rf.rooms = read_optional_string_list(j, "rooms");
  rf.not_rooms = read_string_list_or_empty(j, "not_rooms");
  rf.include_leave = read_bool_or_false(j, "include_leave");
  if (j.contains("ephemeral")) {
    rf.ephemeral = RoomEventFilter::from_json(
        j["ephemeral"], msc3773_enabled, msc3874_enabled);
  }
  if (j.contains("state")) {
    rf.state = RoomEventFilter::from_json(
        j["state"], msc3773_enabled, msc3874_enabled);
  }
  if (j.contains("timeline")) {
    rf.timeline = RoomEventFilter::from_json(
        j["timeline"], msc3773_enabled, msc3874_enabled);
  }
  if (j.contains("account_data")) {
    rf.account_data = RoomEventFilter::from_json(
        j["account_data"], msc3773_enabled, msc3874_enabled);
  }
  return rf;
}

void StateFilterConfig::canonicalize() {
  if (include_others) {
    // При include_others=true записи с wildcard (nullopt) избыточны и удаляются.
    for (auto it = types.begin(); it != types.end();) {
      if (!it->second.has_value()) {
        it = types.erase(it);
      } else {
        ++it;
      }
    }
  } else {
    // При include_others=false записи с пустым множеством state_key избыточны и удаляются.
    for (auto it = types.begin(); it != types.end();) {
      if (it->second.has_value() && it->second->empty()) {
        it = types.erase(it);
      } else {
        ++it;
      }
    }
  }
}

StateFilterConfig StateFilterConfig::all(
    bool lazy_load_members, bool include_redundant_members) {
  StateFilterConfig cfg;
  cfg.include_others = true;
  cfg.lazy_load_members = lazy_load_members;
  cfg.include_redundant_members = include_redundant_members;
  return cfg;
}

StateFilterConfig StateFilterConfig::none(
    bool lazy_load_members, bool include_redundant_members) {
  StateFilterConfig cfg;
  cfg.include_others = false;
  cfg.lazy_load_members = lazy_load_members;
  cfg.include_redundant_members = include_redundant_members;
  return cfg;
}

StateFilterConfig StateFilterConfig::from_types(
    const std::vector<std::pair<std::string, std::optional<std::string>>>&
        type_list,
    bool lazy_load_members,
    bool include_redundant_members) {
  StateFilterConfig cfg;
  cfg.include_others = false;
  cfg.lazy_load_members = lazy_load_members;
  cfg.include_redundant_members = include_redundant_members;

  for (const auto& [etype, state_key] : type_list) {
    auto it = cfg.types.find(etype);
    if (!state_key.has_value()) {
      cfg.types[etype] = std::nullopt;
    } else if (it == cfg.types.end()) {
      cfg.types[etype] = std::set<std::string>{*state_key};
    } else if (it->second.has_value()) {
      it->second->insert(*state_key);
    }
  }
  cfg.canonicalize();
  return cfg;
}

bool StateFilterConfig::is_full() const noexcept {
  return include_others && types.empty();
}

bool StateFilterConfig::matches_state_key(
    std::string_view event_type, std::string_view state_key) const {
  const auto it = types.find(std::string(event_type));
  if (it == types.end()) {
    return include_others;
  }
  if (!it->second.has_value()) {
    return true;
  }
  return it->second->find(std::string(state_key)) != it->second->end();
}

// ============================================================================
// EventRelation и FilterableEvent
// ============================================================================

std::optional<EventRelation> extract_event_relation(const pcp::Json& content) {
  if (!content.is_object()) {
    return std::nullopt;
  }
  const auto rel_it = content.find("m.relates_to");
  if (rel_it == content.end() || !rel_it->is_object()) {
    return std::nullopt;
  }
  const auto& relation = *rel_it;

  const auto rel_type_it = relation.find("rel_type");
  if (rel_type_it == relation.end() || !rel_type_it->is_string()) {
    return std::nullopt;
  }
  const auto parent_it = relation.find("event_id");
  if (parent_it == relation.end() || !parent_it->is_string()) {
    return std::nullopt;
  }

  EventRelation out;
  out.parent_id = parent_it->get<std::string>();
  out.rel_type = rel_type_it->get<std::string>();

  if (out.rel_type == RelationTypes::ANNOTATION) {
    const auto key_it = relation.find("key");
    if (key_it != relation.end() && key_it->is_string()) {
      out.aggregation_key = key_it->get<std::string>();
    }
  }
  return out;
}

FilterableEvent FilterableEvent::from_json(
    const pcp::Json& event_json, bool is_room_event) {
  FilterableEvent ev;
  ev.is_room_event = is_room_event;
  if (!event_json.is_object()) {
    return ev;
  }
  ev.event_id = read_optional_string(event_json, "event_id");
  ev.type = read_optional_string(event_json, "type");
  ev.sender = read_optional_string(event_json, "sender");
  ev.room_id = read_optional_string(event_json, "room_id");
  ev.state_key = read_optional_string(event_json, "state_key");

  const auto content_it = event_json.find("content");
  if (content_it != event_json.end()) {
    ev.content = *content_it;
  }
  if (is_room_event && ev.content.is_object()) {
    if (auto rel = extract_event_relation(ev.content); rel.has_value()) {
      ev.rel_type = std::move(rel->rel_type);
    }
  }
  return ev;
}

pcp::Json FilterableEvent::to_json() const {
  pcp::Json j = pcp::Json::object();
  if (event_id.has_value()) {
    j["event_id"] = *event_id;
  }
  if (type.has_value()) {
    j["type"] = *type;
  }
  if (sender.has_value()) {
    j["sender"] = *sender;
  }
  if (room_id.has_value()) {
    j["room_id"] = *room_id;
  }
  if (state_key.has_value()) {
    j["state_key"] = *state_key;
  }
  j["content"] = content;
  return j;
}

// ============================================================================
// Filter
// ============================================================================

Filter::Filter(
    pcp::Json filter_json,
    FilteringStoreInterface* store,
    FilteringOptions options)
    : store_(store),
      options_(options),
      filter_json_(
          filter_json.is_object() ? std::move(filter_json)
                                  : pcp::Json::object()) {
  limit_ = read_limit_or_default(filter_json_, 10);
  lazy_load_members_ = read_bool_or_false(filter_json_, "lazy_load_members");
  include_redundant_members_ =
      read_bool_or_false(filter_json_, "include_redundant_members");
  unread_thread_notifications_ =
      read_bool_or_false(filter_json_, "unread_thread_notifications");
  if (!unread_thread_notifications_ && options_.msc3773_enabled) {
    unread_thread_notifications_ = read_bool_or_false(
        filter_json_, "org.matrix.msc3773.unread_thread_notifications");
  }

  types_ = read_optional_string_list(filter_json_, "types");
  not_types_ = read_string_list_or_empty(filter_json_, "not_types");

  rooms_ = read_optional_string_list(filter_json_, "rooms");
  not_rooms_ = read_string_list_or_empty(filter_json_, "not_rooms");

  senders_ = read_optional_string_list(filter_json_, "senders");
  not_senders_ = read_string_list_or_empty(filter_json_, "not_senders");

  contains_url_ = read_optional_bool(filter_json_, "contains_url");

  labels_ = read_optional_string_list(filter_json_, "org.matrix.labels");
  not_labels_ = read_string_list_or_empty(filter_json_, "org.matrix.not_labels");

  related_by_senders_ =
      read_optional_string_list(filter_json_, "related_by_senders");
  related_by_rel_types_ =
      read_optional_string_list(filter_json_, "related_by_rel_types");

  if (options_.msc3874_enabled) {
    rel_types_ =
        read_optional_string_list(filter_json_, "org.matrix.msc3874.rel_types");
    not_rel_types_ = read_string_list_or_empty(
        filter_json_, "org.matrix.msc3874.not_rel_types");
  }
}

bool Filter::filters_all_types() const noexcept {
  return (types_.has_value() && types_->empty()) ||
         contains_string(not_types_, "*");
}

bool Filter::filters_all_senders() const noexcept {
  return (senders_.has_value() && senders_->empty()) ||
         contains_string(not_senders_, "*");
}

bool Filter::filters_all_rooms() const noexcept {
  return (rooms_.has_value() && rooms_->empty()) ||
         contains_string(not_rooms_, "*");
}

bool Filter::check_event_matches(const UserPresenceState& event) const {
  // Для UserPresenceState проверяются только senders и types (согласно filtering.py).
  if (!check_single_field(not_senders_, senders_, [&](const std::string& v) {
        return event.user_id == v;
      })) {
    return false;
  }
  if (!check_single_field(not_types_, types_, [&](const std::string& v) {
        return EduTypes::PRESENCE == v;
      })) {
    return false;
  }
  return true;
}

bool Filter::check_event_core(
    const std::optional<std::string>& room_id,
    const std::optional<std::string>& sender_in,
    const std::optional<std::string>& ev_type,
    const pcp::Json& raw_content,
    const std::optional<std::string>& rel_type) const {
  const pcp::Json empty_obj = pcp::Json::object();
  const pcp::Json& content = raw_content.is_object() ? raw_content : empty_obj;

  std::optional<std::string> sender = sender_in;
  if (!sender.has_value() || sender->empty()) {
    // Совместимость со старыми событиями, где отправитель передавался в content.user_id.
    sender = read_optional_string(content, "user_id");
  }

  // Извлекаем метки события из content["org.matrix.labels"] (MSC2326).
  const auto labels_it = content.find(std::string(EventContentFields::LABELS));
  const bool has_labels_array =
      labels_it != content.end() && labels_it->is_array();
  const auto label_matches = [&](const std::string& v) -> bool {
    if (!has_labels_array) {
      return false;
    }
    for (const auto& elem : *labels_it) {
      if (elem.is_string() && elem.get_ref<const std::string&>() == v) {
        return true;
      }
    }
    return false;
  };

  if (!check_single_field(not_rooms_, rooms_, [&](const std::string& v) {
        return room_id.has_value() && *room_id == v;
      })) {
    return false;
  }
  if (!check_single_field(not_senders_, senders_, [&](const std::string& v) {
        return sender.has_value() && *sender == v;
      })) {
    return false;
  }
  if (!check_single_field(not_types_, types_, [&](const std::string& v) {
        return matches_wildcard(ev_type, v);
      })) {
    return false;
  }
  if (!check_single_field(not_labels_, labels_, label_matches)) {
    return false;
  }
  if (!check_single_field(
          not_rel_types_, rel_types_, [&](const std::string& v) {
            return rel_type.has_value() && *rel_type == v;
          })) {
    return false;
  }

  if (contains_url_.has_value()) {
    const auto url_it = content.find("url");
    const bool has_url = url_it != content.end() && url_it->is_string();
    if (*contains_url_ != has_url) {
      return false;
    }
  }

  return true;
}

bool Filter::check_event_matches(const FilterableEvent& event) const {
  std::optional<std::string> rel_type = event.rel_type;
  if (!rel_type.has_value() && event.is_room_event &&
      event.content.is_object()) {
    if (auto rel = extract_event_relation(event.content); rel.has_value()) {
      rel_type = std::move(rel->rel_type);
    }
  }
  return check_event_core(
      event.room_id, event.sender, event.type, event.content, rel_type);
}

bool Filter::check_event_matches(
    const pcp::Json& event_json, bool is_room_event) const {
  if (!event_json.is_object()) {
    return check_event_core(
        std::nullopt, std::nullopt, std::nullopt, pcp::Json::object(),
        std::nullopt);
  }
  const auto room_id = read_optional_string(event_json, "room_id");
  const auto sender = read_optional_string(event_json, "sender");
  const auto ev_type = read_optional_string(event_json, "type");
  const auto content_it = event_json.find("content");
  const pcp::Json empty_obj = pcp::Json::object();
  const pcp::Json& content =
      (content_it != event_json.end()) ? *content_it : empty_obj;

  std::optional<std::string> rel_type;
  if (is_room_event && content.is_object()) {
    if (auto rel = extract_event_relation(content); rel.has_value()) {
      rel_type = std::move(rel->rel_type);
    }
  }
  return check_event_core(room_id, sender, ev_type, content, rel_type);
}

bool Filter::needs_relation_check() const noexcept {
  const bool has_senders =
      related_by_senders_.has_value() && !related_by_senders_->empty();
  const bool has_rel_types =
      related_by_rel_types_.has_value() && !related_by_rel_types_->empty();
  return has_senders || has_rel_types;
}

std::vector<UserPresenceState> Filter::filter_events(
    const std::vector<UserPresenceState>& events) const {
  std::vector<UserPresenceState> result;
  result.reserve(events.size());
  for (const auto& ev : events) {
    if (check_event_matches(ev)) {
      result.push_back(ev);
    }
  }
  // UserPresenceState не является EventBase, поэтому _check_event_relations пропускает его.
  return result;
}

std::vector<FilterableEvent> Filter::filter_events(
    const std::vector<FilterableEvent>& events) const {
  std::vector<FilterableEvent> result;
  result.reserve(events.size());
  for (const auto& ev : events) {
    if (check_event_matches(ev)) {
      result.push_back(ev);
    }
  }

  if (needs_relation_check() && store_ != nullptr) {
    std::vector<std::string> event_ids;
    for (const auto& ev : result) {
      if (ev.is_room_event && ev.event_id.has_value()) {
        event_ids.push_back(*ev.event_id);
      }
    }
    const auto keep_ids = store_->events_have_relations(
        event_ids, related_by_senders_, related_by_rel_types_);

    std::vector<FilterableEvent> filtered;
    filtered.reserve(result.size());
    for (auto& ev : result) {
      if (!ev.is_room_event ||
          (ev.event_id.has_value() && keep_ids.contains(*ev.event_id))) {
        filtered.push_back(std::move(ev));
      }
    }
    return filtered;
  }

  return result;
}

std::vector<pcp::Json> Filter::filter_events(
    const std::vector<pcp::Json>& events, bool is_room_event) const {
  std::vector<pcp::Json> result;
  result.reserve(events.size());
  for (const auto& ev : events) {
    if (check_event_matches(ev, is_room_event)) {
      result.push_back(ev);
    }
  }

  if (is_room_event && needs_relation_check() && store_ != nullptr) {
    std::vector<std::string> event_ids;
    for (const auto& ev : result) {
      if (auto eid = read_optional_string(ev, "event_id"); eid.has_value()) {
        event_ids.push_back(std::move(*eid));
      }
    }
    const auto keep_ids = store_->events_have_relations(
        event_ids, related_by_senders_, related_by_rel_types_);

    std::vector<pcp::Json> filtered;
    filtered.reserve(result.size());
    for (auto& ev : result) {
      const auto eid = read_optional_string(ev, "event_id");
      if (!eid.has_value() || keep_ids.contains(*eid)) {
        filtered.push_back(std::move(ev));
      }
    }
    return filtered;
  }

  return result;
}

std::unordered_set<std::string> Filter::filter_rooms(
    const std::vector<std::string>& room_ids) const {
  std::unordered_set<std::string> set_ids(room_ids.begin(), room_ids.end());
  return filter_rooms(set_ids);
}

std::unordered_set<std::string> Filter::filter_rooms(
    const std::unordered_set<std::string>& room_ids) const {
  std::unordered_set<std::string> result = room_ids;

  for (const auto& disallowed : not_rooms_) {
    result.erase(disallowed);
  }

  if (rooms_.has_value()) {
    std::unordered_set<std::string> allowed(rooms_->begin(), rooms_->end());
    for (auto it = result.begin(); it != result.end();) {
      if (!allowed.contains(*it)) {
        it = result.erase(it);
      } else {
        ++it;
      }
    }
  }

  return result;
}

Filter Filter::with_room_ids(const std::vector<std::string>& room_ids) const {
  Filter new_filter(filter_json_, store_, options_);
  if (!new_filter.rooms_.has_value()) {
    new_filter.rooms_ = std::vector<std::string>{};
  }
  new_filter.rooms_->insert(
      new_filter.rooms_->end(), room_ids.begin(), room_ids.end());
  return new_filter;
}

// ============================================================================
// FilterCollection
// ============================================================================

namespace {

pcp::Json extract_subobject(const pcp::Json& obj, const char* key) {
  if (!obj.is_object()) {
    return pcp::Json::object();
  }
  const auto it = obj.find(key);
  if (it != obj.end() && it->is_object()) {
    return *it;
  }
  return pcp::Json::object();
}

pcp::Json extract_room_only_filter(const pcp::Json& room_filter_json) {
  pcp::Json out = pcp::Json::object();
  if (!room_filter_json.is_object()) {
    return out;
  }
  if (const auto it = room_filter_json.find("rooms");
      it != room_filter_json.end()) {
    out["rooms"] = *it;
  }
  if (const auto it = room_filter_json.find("not_rooms");
      it != room_filter_json.end()) {
    out["not_rooms"] = *it;
  }
  return out;
}

}  // namespace

FilterCollection::FilterCollection(
    pcp::Json filter_json,
    FilteringStoreInterface* store,
    FilteringOptions options)
    : filter_json_(
          filter_json.is_object() ? std::move(filter_json)
                                  : pcp::Json::object()),
      room_filter_(
          extract_room_only_filter(extract_subobject(filter_json_, "room")),
          store,
          options),
      room_timeline_filter_(
          extract_subobject(
              extract_subobject(filter_json_, "room"), "timeline"),
          store,
          options),
      room_state_filter_(
          extract_subobject(extract_subobject(filter_json_, "room"), "state"),
          store,
          options),
      room_ephemeral_filter_(
          extract_subobject(
              extract_subobject(filter_json_, "room"), "ephemeral"),
          store,
          options),
      room_account_data_filter_(
          extract_subobject(
              extract_subobject(filter_json_, "room"), "account_data"),
          store,
          options),
      presence_filter_(
          extract_subobject(filter_json_, "presence"), store, options),
      global_account_data_filter_(
          extract_subobject(filter_json_, "account_data"), store, options) {
  const auto room_json = extract_subobject(filter_json_, "room");
  include_leave_ = read_bool_or_false(room_json, "include_leave");
  event_fields_ = read_string_list_or_empty(filter_json_, "event_fields");

  if (auto fmt = read_optional_string(filter_json_, "event_format");
      fmt.has_value()) {
    event_format_ = std::move(*fmt);
  }

  if (options.include_profile_updates_in_sync) {
    const auto pf_it = filter_json_.find("org.matrix.msc4429.profile_fields");
    if (pf_it != filter_json_.end() && pf_it->is_object()) {
      const auto ids = read_string_list_or_empty(*pf_it, "ids");
      profile_fields_.insert(ids.begin(), ids.end());
    }
  }
}

StateFilterConfig FilterCollection::state_filter_config() const {
  StateFilterConfig cfg;
  cfg.lazy_load_members = lazy_load_members();
  cfg.include_redundant_members = include_redundant_members();

  if (room_state_filter_.filters_all_types()) {
    cfg.include_others = false;
    return cfg;
  }

  // Если types не задан, включаем все типы, кроме явно исключённых точных типов в not_types.
  if (!room_state_filter_.types().has_value()) {
    cfg.include_others = true;
    for (const auto& nt : room_state_filter_.not_types()) {
      if (nt.find('*') == std::string::npos) {
        cfg.types[nt] = std::set<std::string>{};
      }
    }
    cfg.canonicalize();
    return cfg;
  }

  // Если среди types есть wildcard-шаблон, запрашиваем всё состояние и дофильтровываем в памяти.
  for (const auto& t : *room_state_filter_.types()) {
    if (!t.empty() && t.back() == '*') {
      cfg.include_others = true;
      cfg.canonicalize();
      return cfg;
    }
  }

  cfg.include_others = false;
  for (const auto& t : *room_state_filter_.types()) {
    bool excluded = false;
    for (const auto& nt : room_state_filter_.not_types()) {
      if (matches_wildcard(std::string_view(t), std::string_view(nt))) {
        excluded = true;
        break;
      }
    }
    if (!excluded) {
      cfg.types[t] = std::nullopt;
    }
  }
  cfg.canonicalize();
  return cfg;
}

std::vector<UserPresenceState> FilterCollection::filter_presence(
    const std::vector<UserPresenceState>& presence_states) const {
  return presence_filter_.filter_events(presence_states);
}

std::vector<pcp::Json> FilterCollection::filter_global_account_data(
    const std::vector<pcp::Json>& events) const {
  return global_account_data_filter_.filter_events(events, false);
}

std::vector<FilterableEvent> FilterCollection::filter_room_state(
    const std::vector<FilterableEvent>& events) const {
  return room_state_filter_.filter_events(room_filter_.filter_events(events));
}

std::vector<pcp::Json> FilterCollection::filter_room_state(
    const std::vector<pcp::Json>& events) const {
  return room_state_filter_.filter_events(
      room_filter_.filter_events(events, true), true);
}

std::vector<FilterableEvent> FilterCollection::filter_room_timeline(
    const std::vector<FilterableEvent>& events) const {
  return room_timeline_filter_.filter_events(
      room_filter_.filter_events(events));
}

std::vector<pcp::Json> FilterCollection::filter_room_timeline(
    const std::vector<pcp::Json>& events) const {
  return room_timeline_filter_.filter_events(
      room_filter_.filter_events(events, true), true);
}

std::vector<pcp::Json> FilterCollection::filter_room_ephemeral(
    const std::vector<pcp::Json>& events) const {
  return room_ephemeral_filter_.filter_events(
      room_filter_.filter_events(events, false), false);
}

std::vector<pcp::Json> FilterCollection::filter_room_account_data(
    const std::vector<pcp::Json>& events) const {
  return room_account_data_filter_.filter_events(
      room_filter_.filter_events(events, false), false);
}

std::unordered_set<std::string> FilterCollection::filter_rooms(
    const std::vector<std::string>& room_ids) const {
  return room_filter_.filter_rooms(room_ids);
}

std::unordered_set<std::string> FilterCollection::filter_rooms(
    const std::unordered_set<std::string>& room_ids) const {
  return room_filter_.filter_rooms(room_ids);
}

bool FilterCollection::blocks_all_rooms() const noexcept {
  return room_filter_.filters_all_rooms();
}

bool FilterCollection::blocks_all_presence() const noexcept {
  return presence_filter_.filters_all_types() ||
         presence_filter_.filters_all_senders();
}

bool FilterCollection::blocks_all_global_account_data() const noexcept {
  return global_account_data_filter_.filters_all_types() ||
         global_account_data_filter_.filters_all_senders();
}

bool FilterCollection::blocks_all_room_ephemeral() const noexcept {
  return room_ephemeral_filter_.filters_all_types() ||
         room_ephemeral_filter_.filters_all_senders() ||
         room_ephemeral_filter_.filters_all_rooms();
}

bool FilterCollection::blocks_all_room_account_data() const noexcept {
  return room_account_data_filter_.filters_all_types() ||
         room_account_data_filter_.filters_all_senders() ||
         room_account_data_filter_.filters_all_rooms();
}

bool FilterCollection::blocks_all_room_timeline() const noexcept {
  return room_timeline_filter_.filters_all_types() ||
         room_timeline_filter_.filters_all_senders() ||
         room_timeline_filter_.filters_all_rooms();
}

pcp::Json FilterCollection::apply_event_fields(
    const pcp::Json& event_json) const {
  if (event_fields_.empty() || !event_json.is_object()) {
    return event_json;
  }
  pcp::Json projected = pcp::Json::object();
  for (const auto& field : event_fields_) {
    const auto segments = split_event_field_path(field);
    copy_event_field_path(event_json, projected, segments, 0);
  }
  return projected;
}

std::string FilterCollection::to_string() const {
  return "<FilterCollection " + filter_json_.dump() + ">";
}

// ============================================================================
// Filtering
// ============================================================================

Filtering::Filtering(FilteringStoreInterface* store, FilteringOptions options)
    : store_(store),
      options_(options),
      default_filter_collection_(pcp::Json::object(), store, options) {}

FilterCollection Filtering::get_user_filter(
    const std::string& user_id, const std::string& filter_id) const {
  if (store_ == nullptr) {
    throw SynapseError(
        HttpStatus::INTERNAL_SERVER_ERROR, "Filtering store is not configured");
  }
  pcp::Json result = store_->get_user_filter(user_id, filter_id);
  return FilterCollection(std::move(result), store_, options_);
}

FilterCollection Filtering::get_user_filter(
    const std::string& user_id, std::int64_t filter_id) const {
  return get_user_filter(user_id, std::to_string(filter_id));
}

std::int64_t Filtering::add_user_filter(
    const std::string& user_id, const pcp::Json& user_filter) const {
  check_valid_filter(user_filter);
  if (store_ == nullptr) {
    throw SynapseError(
        HttpStatus::INTERNAL_SERVER_ERROR, "Filtering store is not configured");
  }
  return store_->add_user_filter(user_id, user_filter);
}

void Filtering::check_valid_filter(const pcp::Json& user_filter_json) {
  pcp::api::check_valid_filter(user_filter_json);
}

// ============================================================================
// event_visible_to_server (перевод rust/src/events/filter.rs)
// ============================================================================

bool event_visible_to_server(
    std::string_view sender,
    std::string_view target_server_name,
    std::string_view history_visibility,
    bool sticky,
    const std::unordered_map<std::string, bool>& erased_senders,
    bool partial_state_invisible,
    const std::vector<std::pair<std::string, std::string>>& memberships) {
  if (const auto it = erased_senders.find(std::string(sender));
      it != erased_senders.end() && it->second) {
    return false;
  }

  if (partial_state_invisible) {
    return false;
  }

  if (sticky) {
    // Закреплённые события (MSC4354) всегда ведут себя как 'shared' history visibility.
    return true;
  }

  if (history_visibility != HISTORY_VISIBILITY_INVITED &&
      history_visibility != HISTORY_VISIBILITY_JOINED) {
    return true;
  }

  bool visible = false;
  for (const auto& [state_key, membership] : memberships) {
    if (state_key.empty() || state_key[0] != '@') {
      throw std::invalid_argument(
          "invalid user_id (" + state_key + "): incorrect sigil");
    }
    const std::size_t colon = state_key.find(':');
    if (colon == std::string::npos) {
      throw std::invalid_argument(
          "invalid user_id (" + state_key + "): missing colon");
    }

    const std::string_view server_name =
        std::string_view(state_key).substr(colon + 1);
    if (server_name != target_server_name) {
      throw std::invalid_argument(
          "state_key.server_name (" + std::string(server_name) +
          ") does not match target_server_name (" +
          std::string(target_server_name) + ")");
    }

    if (membership == MEMBERSHIP_INVITE) {
      if (history_visibility == HISTORY_VISIBILITY_INVITED) {
        visible = true;
        break;
      }
    } else if (membership == MEMBERSHIP_JOIN) {
      visible = true;
      break;
    }
  }

  return visible;
}

}  // namespace pcp::api
