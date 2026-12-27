#include "pcp/events/builder.hpp"

#include "pcp/config/experimental_modules.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/events/utils.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/runtime_helpers.hpp"
#include "pcp/util/stringutils.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <limits>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pcp::events {

namespace {

// Потокобезопасный монотонный счётчик для генерации v1/v2 event_id (_event_id_counter).
std::atomic<std::uint64_t> g_event_id_counter{0};

std::shared_ptr<pcp::logging::Logger> builder_logger() {
  return pcp::logging::get_logger("synapse.events.builder");
}

std::shared_ptr<pcp::logging::Logger> validator_logger() {
  return pcp::logging::get_logger("synapse.events.validator");
}

// Генерирует новый event_id формата $<ts><counter><5-random-chars>:<hostname> для комнат v1/v2.
std::string create_event_id(pcp::util::Clock& clock, const std::string& hostname) {
  const std::uint64_t i = g_event_id_counter.fetch_add(1, std::memory_order_relaxed);
  const auto epoch_sec = static_cast<std::int64_t>(clock.time());
  const std::string local_part =
      std::to_string(epoch_sec) + std::to_string(i) + pcp::util::random_string(5);
  return types::EventID(local_part, hostname).to_string();
}

// Преобразует список пар [event_id, {alg: hash}] в JSON-массив формата ROOM_V1_V2.
pcp::Json event_hash_refs_to_json(const std::vector<EventHashReference>& refs) {
  pcp::Json arr = pcp::Json::array();
  for (const auto& [id, hashes] : refs) {
    pcp::Json hash_obj = pcp::Json::object();
    for (const auto& [alg, digest] : hashes) {
      hash_obj[alg] = digest;
    }
    pcp::Json pair_arr = pcp::Json::array();
    pair_arr.push_back(id);
    pair_arr.push_back(std::move(hash_obj));
    arr.push_back(std::move(pair_arr));
  }
  return arr;
}

// Преобразует множество StateKey в вектор пар для StateFilter::from_types().
std::vector<types::StateFilter::TypeStateKeyPair> state_keys_to_filter_pairs(
    const std::set<types::StateKey>& keys) {
  std::vector<types::StateFilter::TypeStateKeyPair> pairs;
  pairs.reserve(keys.size());
  for (const auto& [ev_type, state_key] : keys) {
    pairs.emplace_back(ev_type, std::optional<std::string>(state_key));
  }
  return pairs;
}

// Общая реализация auth_types_for_event для EventBuilder и EventBase
// (перевод synapse/event_auth.py::auth_types_for_event).
std::set<types::StateKey> auth_types_for_event_impl(
    const api::RoomVersion& room_version,
    std::string_view event_type,
    const std::string& sender,
    const std::optional<std::string>& state_key,
    const pcp::Json& content) {
  if (event_type == api::EventTypes::Create) {
    return {};
  }

  std::set<types::StateKey> auth_types = {
      {std::string(api::EventTypes::PowerLevels), ""},
      {std::string(api::EventTypes::Member), sender},
      {std::string(api::EventTypes::Create), ""},
  };

  if (event_type == api::EventTypes::Member && content.is_object()) {
    const auto membership_it = content.find(std::string(membership_field::MEMBERSHIP));
    if (membership_it == content.end() || !membership_it->is_string()) {
      throw std::invalid_argument(
          "m.room.member event is missing string 'membership' field");
    }
    const std::string_view membership = membership_it->get_ref<const std::string&>();

    if (membership == api::Membership::JOIN || membership == api::Membership::INVITE ||
        membership == api::Membership::KNOCK) {
      auth_types.emplace(std::string(api::EventTypes::JoinRules), "");
    }

    if (!state_key.has_value()) {
      throw std::invalid_argument("m.room.member event is missing state_key");
    }
    auth_types.emplace(std::string(api::EventTypes::Member), *state_key);

    if (membership == api::Membership::INVITE) {
      if (const auto tpi_it = content.find(std::string(membership_field::THIRD_PARTY_INVITE));
          tpi_it != content.end() && tpi_it->is_object()) {
        if (const auto signed_it = tpi_it->find(std::string(membership_field::SIGNED));
            signed_it != tpi_it->end() && signed_it->is_object()) {
          if (const auto token_it = signed_it->find("token");
              token_it != signed_it->end() && token_it->is_string()) {
            auth_types.emplace(
                std::string(api::EventTypes::ThirdPartyInvite),
                token_it->get<std::string>());
          }
        }
      }
    }

    if (room_version.restricted_join_rule && membership == api::Membership::JOIN) {
      if (const auto auth_user_it =
              content.find(std::string(api::EventContentFields::AUTHORISING_USER));
          auth_user_it != content.end() && auth_user_it->is_string()) {
        auth_types.emplace(
            std::string(api::EventTypes::Member), auth_user_it->get<std::string>());
      }
    }
  }

  return auth_types;
}

// Подсчитывает количество кодовых точек Unicode в UTF-8 строке (аналог Python len(str)).
std::size_t utf8_codepoint_length(std::string_view s) noexcept {
  std::size_t count = 0;
  for (const char ch : s) {
    if ((static_cast<unsigned char>(ch) & 0xC0U) != 0x80U) {
      ++count;
    }
  }
  return count;
}

std::string ascii_to_lower(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (const char ch : s) {
    const auto u = static_cast<unsigned char>(ch);
    out.push_back(static_cast<char>(std::tolower(u)));
  }
  return out;
}

bool is_plain_ascii_acl_pattern(std::string_view s) noexcept {
  for (const char ch : s) {
    const auto u = static_cast<unsigned char>(ch);
    if (u >= 0x80U || ch == '*' || ch == '?') {
      return false;
    }
  }
  return true;
}

// Вычислитель правил ACL серверов (перевод rust/src/acl/mod.rs +
// synapse/storage/controllers/state.py::server_acl_evaluator_from_event).
class AclList {
 public:
  explicit AclList(const std::vector<std::string>& entries) {
    for (const auto& entry : entries) {
      if (entry == "*") {
        all_ = true;
      } else if (is_plain_ascii_acl_pattern(entry)) {
        exact_.insert(ascii_to_lower(entry));
      } else if (entry.starts_with('*') &&
                 is_plain_ascii_acl_pattern(std::string_view(entry).substr(1))) {
        suffix_.push_back(ascii_to_lower(std::string_view(entry).substr(1)));
      } else {
        globs_.emplace_back(entry, pcp::util::GlobMatchType::Whole, true);
      }
    }
  }

  [[nodiscard]] bool matches(std::string_view server_name) const {
    if (all_) {
      return true;
    }
    const std::string lowercased = ascii_to_lower(server_name);
    if (exact_.contains(lowercased)) {
      return true;
    }
    for (const auto& suffix : suffix_) {
      if (lowercased.ends_with(suffix)) {
        return true;
      }
    }
    for (const auto& matcher : globs_) {
      if (matcher.is_match(server_name)) {
        return true;
      }
    }
    return false;
  }

 private:
  bool all_ = false;
  std::unordered_set<std::string> exact_;
  std::vector<std::string> suffix_;
  std::vector<pcp::util::GlobMatcher> globs_;
};

bool server_matches_acl_event(const EventBase& acl_event, std::string_view server_name) {
  const auto& content = acl_event.content();
  bool allow_ip_literals = true;
  std::vector<std::string> deny;
  std::vector<std::string> allow;

  if (content.is_object()) {
    if (const auto it = content.find("allow_ip_literals"); it != content.end()) {
      if (it->is_boolean()) {
        allow_ip_literals = it->get<bool>();
      } else {
        validator_logger()->warning("Ignoring non-bool allow_ip_literals flag");
      }
    }

    if (const auto it = content.find("deny"); it != content.end()) {
      if (it->is_array()) {
        for (const auto& item : *it) {
          if (item.is_string()) {
            deny.push_back(item.get<std::string>());
          }
        }
      } else {
        validator_logger()->warning("Ignoring non-list deny ACL " + it->dump());
      }
    }

    if (const auto it = content.find("allow"); it != content.end()) {
      if (it->is_array()) {
        for (const auto& item : *it) {
          if (item.is_string()) {
            allow.push_back(item.get<std::string>());
          }
        }
      } else {
        validator_logger()->warning("Ignoring non-list allow ACL " + it->dump());
      }
    }
  }

  // Шаг 1: проверяем запрет IP-литералов (IPv6 начинается с '[', IPv4 парсится как IPv4).
  if (!allow_ip_literals) {
    if (server_name.starts_with('[')) {
      return false;
    }
    if (const auto ip = pcp::util::IpAddress::parse(server_name);
        ip.has_value() && ip->is_ipv4()) {
      return false;
    }
  }

  // Шаг 2: проверяем список deny.
  const AclList deny_list(deny);
  if (deny_list.matches(server_name)) {
    return false;
  }

  // Шаг 3: проверяем список allow; всё остальное отклоняется.
  const AclList allow_list(allow);
  return allow_list.matches(server_name);
}

// Проверяет строгое целое число JSON в диапазоне Canonical JSON [-2^53+1, 2^53-1].
void validate_power_level_int(const pcp::Json& value, const std::string& field_label) {
  if (!value.is_number_integer()) {
    throw api::SynapseError(
        api::HttpStatus::BAD_REQUEST,
        "\"" + field_label + "\": " + value.dump() + " is not of type 'integer'",
        api::Codes::BAD_JSON);
  }
  if (value.is_number_unsigned()) {
    const auto u = value.get<std::uint64_t>();
    if (u > static_cast<std::uint64_t>(api::CANONICALJSON_MAX_INT)) {
      throw api::SynapseError(
          api::HttpStatus::BAD_REQUEST,
          "\"" + field_label + "\": " + value.dump() +
              " is greater than the maximum of " +
              std::to_string(api::CANONICALJSON_MAX_INT),
          api::Codes::BAD_JSON);
    }
    return;
  }
  const auto v = value.get<std::int64_t>();
  if (v < api::CANONICALJSON_MIN_INT) {
    throw api::SynapseError(
        api::HttpStatus::BAD_REQUEST,
        "\"" + field_label + "\": " + value.dump() +
            " is less than the minimum of " +
            std::to_string(api::CANONICALJSON_MIN_INT),
        api::Codes::BAD_JSON);
  }
  if (v > api::CANONICALJSON_MAX_INT) {
    throw api::SynapseError(
        api::HttpStatus::BAD_REQUEST,
        "\"" + field_label + "\": " + value.dump() +
            " is greater than the maximum of " +
            std::to_string(api::CANONICALJSON_MAX_INT),
        api::Codes::BAD_JSON);
  }
}

// Валидирует content события m.room.power_levels по POWER_LEVELS_SCHEMA.
void validate_power_levels_content(const pcp::Json& content) {
  if (!content.is_object()) {
    throw api::SynapseError(
        api::HttpStatus::BAD_REQUEST,
        content.dump() + " is not of type 'object'",
        api::Codes::BAD_JSON);
  }

  static constexpr std::array<std::string_view, 7> kIntFields = {
      "ban",
      "events_default",
      "invite",
      "kick",
      "redact",
      "state_default",
      "users_default",
  };

  for (const std::string_view key_sv : kIntFields) {
    const std::string key(key_sv);
    if (const auto it = content.find(key); it != content.end()) {
      validate_power_level_int(*it, key);
    }
  }

  static constexpr std::array<std::string_view, 3> kObjectOfIntsFields = {
      "events",
      "notifications",
      "users",
  };

  for (const std::string_view key_sv : kObjectOfIntsFields) {
    const std::string key(key_sv);
    if (const auto it = content.find(key); it != content.end()) {
      if (!it->is_object()) {
        throw api::SynapseError(
            api::HttpStatus::BAD_REQUEST,
            "\"" + key + "\": " + it->dump() + " is not of type 'object'",
            api::Codes::BAD_JSON);
      }
      for (auto sub = it->begin(); sub != it->end(); ++sub) {
        validate_power_level_int(sub.value(), sub.key());
      }
    }
  }
}

// Валидирует content["m.mentions"] по MENTIONS_SCHEMA.
void validate_mentions_content(const pcp::Json& mentions) {
  if (!mentions.is_object()) {
    throw api::SynapseError(
        api::HttpStatus::BAD_REQUEST,
        mentions.dump() + " is not of type 'object'",
        api::Codes::BAD_JSON);
  }

  if (const auto it = mentions.find("user_ids"); it != mentions.end()) {
    if (!it->is_array()) {
      throw api::SynapseError(
          api::HttpStatus::BAD_REQUEST,
          "\"user_ids\": " + it->dump() + " is not of type 'array'",
          api::Codes::BAD_JSON);
    }
    for (std::size_t idx = 0; idx < it->size(); ++idx) {
      if (!(*it)[idx].is_string()) {
        throw api::SynapseError(
            api::HttpStatus::BAD_REQUEST,
            "\"" + std::to_string(idx) + "\": " + (*it)[idx].dump() +
                " is not of type 'string'",
            api::Codes::BAD_JSON);
      }
    }
  }

  if (const auto it = mentions.find("room"); it != mentions.end()) {
    if (!it->is_boolean()) {
      throw api::SynapseError(
          api::HttpStatus::BAD_REQUEST,
          "\"room\": " + it->dump() + " is not of type 'boolean'",
          api::Codes::BAD_JSON);
    }
  }
}

// Безопасно извлекает int64_t из JSON-целого с проверкой переполнения uint64_t.
std::int64_t parse_i64_value(const pcp::Json& value, std::string_view label) {
  if (!value.is_number_integer()) {
    throw std::invalid_argument(
        "Field '" + std::string(label) + "' must be an integer");
  }
  if (value.is_number_unsigned()) {
    const auto u = value.get<std::uint64_t>();
    if (u > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
      throw std::overflow_error(
          "Field '" + std::string(label) + "' is out of int64 range");
    }
    return static_cast<std::int64_t>(u);
  }
  return value.get<std::int64_t>();
}

// Точное представление произвольного целого числа JSON (int64_t или uint64_t)
// для сравнения min_lifetime и max_lifetime без знакового переполнения.
struct ExactJsonInt {
  bool is_unsigned_large = false;
  std::int64_t signed_val = 0;
  std::uint64_t unsigned_val = 0;

  static ExactJsonInt from_json(const pcp::Json& value) {
    if (value.is_number_unsigned()) {
      const auto u = value.get<std::uint64_t>();
      if (u > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
        return {true, 0, u};
      }
      return {false, static_cast<std::int64_t>(u), u};
    }
    return {false, value.get<std::int64_t>(), 0};
  }

  friend bool operator>(const ExactJsonInt& lhs, const ExactJsonInt& rhs) noexcept {
    if (lhs.is_unsigned_large != rhs.is_unsigned_large) {
      return lhs.is_unsigned_large;
    }
    if (lhs.is_unsigned_large) {
      return lhs.unsigned_val > rhs.unsigned_val;
    }
    return lhs.signed_val > rhs.signed_val;
  }
};

std::optional<std::int64_t> parse_optional_i64(
    const pcp::Json& obj, std::string_view key) {
  const auto it = obj.find(std::string(key));
  if (it == obj.end() || it->is_null()) {
    return std::nullopt;
  }
  if (!it->is_number_integer()) {
    throw std::invalid_argument(
        "Field '" + std::string(key) + "' must be an integer or null");
  }
  return parse_i64_value(*it, key);
}

std::optional<std::string> parse_optional_str(
    const pcp::Json& obj, std::string_view key) {
  const auto it = obj.find(std::string(key));
  if (it == obj.end() || it->is_null()) {
    return std::nullopt;
  }
  if (!it->is_string()) {
    throw std::invalid_argument(
        "Field '" + std::string(key) + "' must be a string or null");
  }
  return it->get<std::string>();
}

}  // namespace

// ============================================================================
// auth_types_for_event
// ============================================================================

std::set<types::StateKey> auth_types_for_event(
    const api::RoomVersion& room_version, const EventBuilder& event) {
  return auth_types_for_event_impl(
      room_version, event.type, event.sender, event.try_state_key(), event.content);
}

std::set<types::StateKey> auth_types_for_event(
    const api::RoomVersion& room_version, const EventBase& event) {
  return auth_types_for_event_impl(
      room_version, event.type(), event.sender(), event.state_key(), event.content());
}

// ============================================================================
// EventBuilder
// ============================================================================

EventBuilder::EventBuilder(
    EventBuilderStateHandlerInterface* state,
    EventBuilderAuthHandlerInterface* event_auth_handler,
    EventBuilderStoreInterface* store,
    pcp::util::Clock* clock,
    std::string hostname,
    pcp::crypto::SigningKey signing_key,
    api::RoomVersion room_version_in,
    std::optional<std::string> room_id_in,
    std::string type_in,
    std::string sender_in,
    pcp::Json content_in,
    pcp::Json unsigned_data_in,
    std::optional<api::StickyEventField> sticky_in,
    std::optional<std::string> state_key_in,
    std::optional<std::string> redacts_in,
    std::optional<std::int64_t> origin_server_ts_in,
    EventInternalMetadata internal_metadata_in)
    : room_version(room_version_in),
      room_id(std::move(room_id_in)),
      type(std::move(type_in)),
      sender(std::move(sender_in)),
      content(std::move(content_in)),
      unsigned_data(std::move(unsigned_data_in)),
      sticky(std::move(sticky_in)),
      internal_metadata(std::move(internal_metadata_in)),
      state_(state),
      event_auth_handler_(event_auth_handler),
      store_(store),
      clock_(clock),
      hostname_(std::move(hostname)),
      signing_key_(std::move(signing_key)),
      state_key_(std::move(state_key_in)),
      redacts_(std::move(redacts_in)),
      origin_server_ts_(origin_server_ts_in) {}

const std::string& EventBuilder::state_key() const {
  if (state_key_.has_value()) {
    return *state_key_;
  }
  throw std::out_of_range("state_key");
}

bool EventBuilder::is_mine_id(std::string_view user_id) const noexcept {
  const std::size_t colon = user_id.find(':');
  if (colon == std::string_view::npos) {
    return false;
  }
  return user_id.substr(colon + 1) == hostname_;
}

MutableEventPtr EventBuilder::build(
    std::vector<std::string> prev_event_ids,
    std::optional<std::vector<std::string>> auth_event_ids,
    std::optional<std::int64_t> depth,
    std::optional<std::vector<std::string>> prev_state_events) {
  if (clock_ == nullptr) {
    throw std::logic_error("EventBuilder requires a non-null Clock");
  }

  // Если вызывающий код передал prev_state_events, комната обязана поддерживать MSC4242.
  if (prev_state_events.has_value() && !prev_state_events->empty() &&
      !room_version.msc4242_state_dags) {
    throw std::invalid_argument(
        "prev_state_events is only supported on MSC4242 state DAG rooms");
  }

  const bool is_create_event =
      (type == api::EventTypes::Create && is_state() && state_key() == "");

  if (room_version.msc4242_state_dags) {
    if (!prev_state_events.has_value()) {
      throw std::invalid_argument(
          "prev_state_events must be provided for MSC4242 state DAG rooms");
    }
    std::sort(prev_state_events->begin(), prev_state_events->end());
    if (prev_state_events->size() > api::StateDag::MAX_PREV_STATE_EVENTS) {
      prev_state_events->resize(api::StateDag::MAX_PREV_STATE_EVENTS);
    }

    std::vector<std::string> calculated_auth_event_ids;
    if (room_id.has_value() && !room_id->empty()) {
      if (state_ == nullptr) {
        throw std::logic_error("EventBuilder requires a StateHandler for MSC4242 rooms");
      }
      const auto filter = types::StateFilter::from_types(
          state_keys_to_filter_pairs(auth_types_for_event(room_version, *this)));
      const auto state_ids = state_->compute_state_after_events(
          *room_id, *prev_state_events, filter, /*await_full_state=*/false);

      // При пакетном создании комнаты prev_state_events ещё не сохранены в БД;
      // в этом случае auth_event_ids передаются вызывающим кодом.
      if (state_ids.empty() && !prev_state_events->empty()) {
        if (!auth_event_ids.has_value() || auth_event_ids->empty()) {
          throw std::logic_error(
              "Batched MSC4242 event requires caller-supplied auth_event_ids");
        }
        calculated_auth_event_ids = *auth_event_ids;
      } else {
        if (event_auth_handler_ == nullptr) {
          throw std::logic_error(
              "EventBuilder requires an EventAuthHandler to compute auth_events");
        }
        calculated_auth_event_ids =
            event_auth_handler_->compute_auth_events(*this, state_ids);
      }
    } else {
      // Событие создания комнаты в MSC4242: room_id отсутствует, auth_events пуст.
      if (!is_create_event) {
        throw std::invalid_argument(
            "Only m.room.create (state_key == \"\") may omit room_id in MSC4242 rooms");
      }
      calculated_auth_event_ids = {};
    }

    internal_metadata.set_calculated_auth_event_ids(calculated_auth_event_ids);
    auth_event_ids = std::move(calculated_auth_event_ids);
  }

  // События m.room.create всегда имеют пустой список auth_events.
  if (is_create_event) {
    auth_event_ids = std::vector<std::string>{};
  }

  // Вычисляем auth_events для обычных (не-create, не-MSC4242) событий, если они не заданы.
  if (!auth_event_ids.has_value()) {
    if (!room_id.has_value()) {
      throw std::invalid_argument("Non-create event must have a room_id");
    }
    if (room_version.msc4242_state_dags) {
      throw std::logic_error(
          "Unexpectedly entered non-MSC4242 auth_events computation path");
    }
    if (state_ == nullptr || event_auth_handler_ == nullptr) {
      throw std::logic_error(
          "EventBuilder requires StateHandler and EventAuthHandler to compute auth_events");
    }

    const auto filter = types::StateFilter::from_types(
        state_keys_to_filter_pairs(auth_types_for_event(room_version, *this)));
    const auto state_ids = state_->compute_state_after_events(
        *room_id, prev_event_ids, filter, /*await_full_state=*/false);
    auth_event_ids = event_auth_handler_->compute_auth_events(*this, state_ids);

    // Проверяем out-of-band membership (например, входящий федеративный invite,
    // который ещё не прошёл де-outliering), чтобы событие членства локального
    // пользователя корректно ссылалось на него в auth_events и prev_events.
    if (type == api::EventTypes::Member && is_state() && is_mine_id(state_key()) &&
        store_ != nullptr) {
      const auto member_event_id =
          store_->get_local_current_membership_for_user_in_room(state_key(), *room_id).second;
      if (member_event_id.has_value() &&
          std::find(auth_event_ids->begin(), auth_event_ids->end(), *member_event_id) ==
              auth_event_ids->end() &&
          event_auth_handler_->is_membership_allowed_by_state(
              *member_event_id, *room_id, prev_event_ids)) {
        auth_event_ids->push_back(*member_event_id);
        prev_event_ids.push_back(*member_event_id);
      }
    }
  }

  const std::int32_t format_version = room_version.event_format;
  pcp::Json auth_events_json;
  pcp::Json prev_events_json;
  if (format_version == api::EventFormatVersions::ROOM_V1_V2) {
    if (store_ == nullptr) {
      throw std::logic_error(
          "EventBuilder requires DataStore to attach event hashes for room v1/v2");
    }
    auth_events_json = event_hash_refs_to_json(store_->add_event_hashes(*auth_event_ids));
    prev_events_json = event_hash_refs_to_json(store_->add_event_hashes(prev_event_ids));
  } else {
    auth_events_json = *auth_event_ids;
    prev_events_json = prev_event_ids;
  }

  // Вычисляем depth на основе максимальной глубины prev_event_ids.
  if (!depth.has_value()) {
    std::int64_t most_recent_prev_event_depth = 0;
    if (store_ != nullptr) {
      most_recent_prev_event_depth = store_->get_max_depth_of(prev_event_ids).second;
    }
    depth = (most_recent_prev_event_depth >= api::MAX_DEPTH)
                ? api::MAX_DEPTH
                : (most_recent_prev_event_depth + 1);
  }

  // Ограничиваем глубину значением MAX_DEPTH (2^53 - 1) ради совместимости с другими серверами и БД.
  const std::int64_t capped_depth = std::min(*depth, api::MAX_DEPTH);

  pcp::Json event_dict = pcp::Json::object();
  event_dict[std::string(event_field::AUTH_EVENTS)] = std::move(auth_events_json);
  event_dict[std::string(event_field::PREV_EVENTS)] = std::move(prev_events_json);
  event_dict[std::string(event_field::TYPE)] = type;
  event_dict[std::string(event_field::SENDER)] = sender;
  event_dict[std::string(event_field::CONTENT)] = content;
  event_dict[std::string(event_field::UNSIGNED)] = unsigned_data;
  event_dict[std::string(event_field::DEPTH)] = capped_depth;

  if (room_version.msc4291_room_ids_as_hashes) {
    if (is_create_event) {
      if (room_id.has_value()) {
        throw std::invalid_argument(
            "In MSC4291 rooms, m.room.create must not have a room_id");
      }
    } else {
      if (!room_id.has_value() || !room_id->starts_with('!')) {
        throw std::invalid_argument(
            "In MSC4291 rooms, non-create event must have a valid room_id");
      }
      // В MSC4291 событие m.room.create неявно входит в цепочку авторизации через room_id
      // и должно быть исключено из явного списка auth_events.
      const std::string create_event_id = "$" + room_id->substr(1);
      const auto it =
          std::find(auth_event_ids->begin(), auth_event_ids->end(), create_event_id);
      if (it == auth_event_ids->end()) {
        throw std::invalid_argument(
            "Expected create event ID '" + create_event_id + "' in auth_event_ids");
      }
      auth_event_ids->erase(it);
      event_dict[std::string(event_field::AUTH_EVENTS)] = *auth_event_ids;
    }
  }

  if (room_version.msc4242_state_dags) {
    // В State DAG комнатах auth_events отсутствует в PDU и заменён на prev_state_events.
    event_dict.erase(std::string(event_field::AUTH_EVENTS));
    event_dict[std::string(event_field::PREV_STATE_EVENTS)] = *prev_state_events;
  }

  if (room_id.has_value()) {
    event_dict[std::string(event_field::ROOM_ID)] = *room_id;
  }

  if (is_state()) {
    event_dict[std::string(event_field::STATE_KEY)] = state_key();
  }

  // По MSC2174 / v11+ поле redacts перенесено в content; на верхнем уровне его передавать нельзя.
  if (redacts_.has_value() && !room_version.updated_redaction_rules) {
    event_dict[std::string(redaction_field::REDACTS)] = *redacts_;
  }

  if (origin_server_ts_.has_value()) {
    event_dict[std::string(event_field::ORIGIN_SERVER_TS)] = *origin_server_ts_;
  }

  if (sticky.has_value()) {
    event_dict[std::string(api::StickyEvent::EVENT_FIELD_NAME)] = sticky->to_json();
  }

  return create_local_event_from_event_dict(
      *clock_,
      hostname_,
      signing_key_,
      room_version,
      std::move(event_dict),
      internal_metadata.get_dict());
}

// ============================================================================
// EventBuilderFactory
// ============================================================================

EventBuilderFactory::EventBuilderFactory(
    pcp::util::Clock* clock,
    std::string hostname,
    pcp::crypto::SigningKey signing_key,
    EventBuilderStoreInterface* store,
    EventBuilderStateHandlerInterface* state,
    EventBuilderAuthHandlerInterface* event_auth_handler)
    : clock_(clock),
      hostname_(std::move(hostname)),
      signing_key_(std::move(signing_key)),
      store_(store),
      state_(state),
      event_auth_handler_(event_auth_handler) {}

EventBuilder EventBuilderFactory::for_room_version(
    const api::RoomVersion& room_version, const pcp::Json& key_values) const {
  if (!key_values.is_object()) {
    throw std::invalid_argument("key_values must be a JSON object");
  }

  const auto type_it = key_values.find(std::string(event_field::TYPE));
  if (type_it == key_values.end() || !type_it->is_string()) {
    throw api::SynapseError(api::HttpStatus::BAD_REQUEST, "Not 'type' a string type");
  }
  const auto sender_it = key_values.find(std::string(event_field::SENDER));
  if (sender_it == key_values.end() || !sender_it->is_string()) {
    throw api::SynapseError(api::HttpStatus::BAD_REQUEST, "Not 'sender' a string type");
  }

  auto state_key = parse_optional_str(key_values, event_field::STATE_KEY);
  auto room_id = parse_optional_str(key_values, event_field::ROOM_ID);
  auto redacts = parse_optional_str(key_values, redaction_field::REDACTS);
  auto origin_server_ts = parse_optional_i64(key_values, event_field::ORIGIN_SERVER_TS);

  pcp::Json content = pcp::Json::object();
  if (const auto it = key_values.find(std::string(event_field::CONTENT));
      it != key_values.end() && !it->is_null()) {
    content = *it;
  }

  pcp::Json unsigned_data = pcp::Json::object();
  if (const auto it = key_values.find(std::string(event_field::UNSIGNED));
      it != key_values.end() && !it->is_null()) {
    unsigned_data = *it;
  }

  std::optional<api::StickyEventField> sticky;
  if (const auto it = key_values.find(std::string(api::StickyEvent::EVENT_FIELD_NAME));
      it != key_values.end() && !it->is_null()) {
    sticky = api::StickyEventField::from_json(*it);
  }

  return EventBuilder(
      state_,
      event_auth_handler_,
      store_,
      clock_,
      hostname_,
      signing_key_,
      room_version,
      std::move(room_id),
      type_it->get<std::string>(),
      sender_it->get<std::string>(),
      std::move(content),
      std::move(unsigned_data),
      std::move(sticky),
      std::move(state_key),
      std::move(redacts),
      origin_server_ts);
}

// ============================================================================
// create_local_event_from_event_dict
// ============================================================================

MutableEventPtr create_local_event_from_event_dict(
    pcp::util::Clock& clock,
    const std::string& hostname,
    const pcp::crypto::SigningKey& signing_key,
    const api::RoomVersion& room_version,
    pcp::Json event_dict,
    const pcp::Json& internal_metadata_dict) {
  if (!event_dict.is_object()) {
    throw std::invalid_argument("event_dict must be a JSON object");
  }

  const std::int32_t format_version = room_version.event_format;
  if (!api::is_known_event_format_version(format_version)) {
    throw std::invalid_argument(
        "No event format defined for version " + std::to_string(format_version));
  }

  const std::int64_t time_now = clock.time_msec();

  if (format_version == api::EventFormatVersions::ROOM_V1_V2) {
    event_dict[std::string(event_field::EVENT_ID)] = create_event_id(clock, hostname);
  }

  if (!event_dict.contains(std::string(event_field::ORIGIN_SERVER_TS))) {
    event_dict[std::string(event_field::ORIGIN_SERVER_TS)] = time_now;
  }

  auto uns_it = event_dict.find(std::string(event_field::UNSIGNED));
  if (uns_it == event_dict.end() || !uns_it->is_object()) {
    event_dict[std::string(event_field::UNSIGNED)] = pcp::Json::object();
    uns_it = event_dict.find(std::string(event_field::UNSIGNED));
  }
  std::int64_t age = 0;
  if (const auto age_it = uns_it->find(std::string(unsigned_field::AGE));
      age_it != uns_it->end()) {
    if (age_it->is_number_integer()) {
      age = parse_i64_value(*age_it, unsigned_field::AGE);
    }
    uns_it->erase(age_it);
  }
  if (!uns_it->contains(std::string(unsigned_field::AGE_TS))) {
    if ((age < 0 && time_now > std::numeric_limits<std::int64_t>::max() + age) ||
        (age > 0 && time_now < std::numeric_limits<std::int64_t>::min() + age)) {
      throw std::overflow_error("age_ts calculation overflowed int64 range");
    }
    (*uns_it)[std::string(unsigned_field::AGE_TS)] = time_now - age;
  }

  if (!event_dict.contains(std::string(event_field::SIGNATURES))) {
    event_dict[std::string(event_field::SIGNATURES)] = pcp::Json::object();
  }

  pcp::crypto::add_hashes(event_dict);

  EventInternalMetadata metadata = internal_metadata_dict.is_object()
                                       ? EventInternalMetadata::from_dict(internal_metadata_dict)
                                       : EventInternalMetadata{};

  MutableEventPtr event =
      make_event_from_dict(event_dict, room_version, std::move(metadata));

  // Подписываем именно разобранное событие, а не исходный event_dict, поскольку
  // отправляется и проверяется каноническая форма разобранного события.
  const pcp::Json signatures = pcp::crypto::compute_event_signature(
      room_version, event->get_dict(), hostname, signing_key);
  event->signatures().update(signatures);

  if (auto log = builder_logger(); log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
    log->debug("Created local event " + event->event_id() + " in room " + event->room_id());
  }

  return event;
}

// ============================================================================
// EventValidator и JSON-схемы (перевод synapse/events/validator.py)
// ============================================================================

const pcp::Json& power_levels_schema() {
  static const pcp::Json kSchema = {
      {"type", "object"},
      {"properties",
       {
           {"ban", {{"$ref", "#/definitions/int"}}},
           {"events", {{"$ref", "#/definitions/objectOfInts"}}},
           {"events_default", {{"$ref", "#/definitions/int"}}},
           {"invite", {{"$ref", "#/definitions/int"}}},
           {"kick", {{"$ref", "#/definitions/int"}}},
           {"notifications", {{"$ref", "#/definitions/objectOfInts"}}},
           {"redact", {{"$ref", "#/definitions/int"}}},
           {"state_default", {{"$ref", "#/definitions/int"}}},
           {"users", {{"$ref", "#/definitions/objectOfInts"}}},
           {"users_default", {{"$ref", "#/definitions/int"}}},
       }},
      {"definitions",
       {
           {"int",
            {
                {"type", "integer"},
                {"minimum", api::CANONICALJSON_MIN_INT},
                {"maximum", api::CANONICALJSON_MAX_INT},
            }},
           {"objectOfInts",
            {
                {"type", "object"},
                {"additionalProperties", {{"$ref", "#/definitions/int"}}},
            }},
       }},
  };
  return kSchema;
}

const pcp::Json& mentions_schema() {
  static const pcp::Json kSchema = {
      {"type", "object"},
      {"properties",
       {
           {"user_ids",
            {
                {"type", "array"},
                {"items", {{"type", "string"}}},
            }},
           {"room", {{"type", "boolean"}}},
       }},
  };
  return kSchema;
}

void EventValidator::validate_new(
    const EventBase& event, const config::HomeServerConfig& config) const {
  validate_builder(event);

  if (event.format_version() == api::EventFormatVersions::ROOM_V1_V2) {
    (void)types::EventID::from_string(event.event_id());
  }

  std::set<std::string_view> required = {
      event_field::AUTH_EVENTS,
      event_field::CONTENT,
      event_field::HASHES,
      event_field::PREV_EVENTS,
      event_field::SENDER,
      event_field::TYPE,
  };
  if (event.room_version().msc4242_state_dags) {
    required.erase(event_field::AUTH_EVENTS);
    required.insert(event_field::PREV_STATE_EVENTS);
  }

  const pcp::Json event_dict = event.get_dict();
  for (const std::string_view key : required) {
    if (!event_dict.contains(std::string(key))) {
      throw api::SynapseError(
          api::HttpStatus::BAD_REQUEST, "Event does not have key " + std::string(key));
    }
  }

  // Для версий комнат со строгим Canonical JSON проверяем весь PDU.
  if (event.room_version().strict_canonicaljson) {
    validate_canonicaljson(event.get_pdu_json());
  }

  if (event.type() == api::EventTypes::Aliases) {
    if (const auto aliases_it = event.content().find(std::string(aliases_field::ALIASES));
        aliases_it != event.content().end() && aliases_it->is_array()) {
      for (const auto& alias : *aliases_it) {
        if (alias.is_string() &&
            utf8_codepoint_length(alias.get_ref<const std::string&>()) >
                api::MAX_ALIAS_LENGTH) {
          throw api::SynapseError(
              api::HttpStatus::BAD_REQUEST,
              "Can't create aliases longer than " + std::to_string(api::MAX_ALIAS_LENGTH) +
                  " characters",
              api::Codes::INVALID_PARAM);
        }
      }
    }
  } else if (event.type() == api::EventTypes::Retention) {
    validate_retention(event);
  } else if (event.type() == api::EventTypes::ServerACL) {
    if (!server_matches_acl_event(event, config.server.server_name)) {
      throw api::SynapseError(
          api::HttpStatus::BAD_REQUEST,
          "Can't create an ACL event that denies the local server");
    }
  } else if (event.type() == api::EventTypes::PowerLevels) {
    validate_power_levels_content(event.content());
  } else if (event.type() == api::EventTypes::RoomEncryption) {
    if (config.room.prevent_room_encryption_setup) {
      throw api::SynapseError(
          api::HttpStatus::FORBIDDEN,
          "Enabling end-to-end encryption is not allowed on this homeserver",
          api::Codes::FORBIDDEN);
    }
  }

  // Если в content присутствует поле m.mentions, валидируем его по MENTIONS_SCHEMA.
  if (const auto mentions_it =
          event.content().find(std::string(api::EventContentFields::MENTIONS));
      mentions_it != event.content().end()) {
    validate_mentions_content(*mentions_it);
  }
}

void EventValidator::validate_retention(const EventBase& event) const {
  if (!event.is_state()) {
    throw api::SynapseError(api::HttpStatus::BAD_REQUEST, "must be a state event");
  }

  std::optional<ExactJsonInt> min_lifetime;
  if (const auto it = event.content().find("min_lifetime");
      it != event.content().end() && !it->is_null()) {
    if (!it->is_number_integer()) {
      throw api::SynapseError(
          api::HttpStatus::BAD_REQUEST,
          "'min_lifetime' must be an integer",
          api::Codes::BAD_JSON);
    }
    min_lifetime = ExactJsonInt::from_json(*it);
  }

  std::optional<ExactJsonInt> max_lifetime;
  if (const auto it = event.content().find("max_lifetime");
      it != event.content().end() && !it->is_null()) {
    if (!it->is_number_integer()) {
      throw api::SynapseError(
          api::HttpStatus::BAD_REQUEST,
          "'max_lifetime' must be an integer",
          api::Codes::BAD_JSON);
    }
    max_lifetime = ExactJsonInt::from_json(*it);
  }

  if (min_lifetime.has_value() && max_lifetime.has_value() &&
      *min_lifetime > *max_lifetime) {
    throw api::SynapseError(
        api::HttpStatus::BAD_REQUEST,
        "'min_lifetime' can't be greater than 'max_lifetime",
        api::Codes::BAD_JSON);
  }
}

void EventValidator::validate_builder(const EventBase& event) const {
  validate_builder_common(
      event.room_version(),
      event.room_id(),
      event.sender(),
      event.type(),
      event.state_key(),
      event.content());
}

void EventValidator::validate_builder(const EventBuilder& builder) const {
  validate_builder_common(
      builder.room_version,
      builder.room_id,
      builder.sender,
      builder.type,
      builder.try_state_key(),
      builder.content);
}

void EventValidator::validate_builder_common(
    const api::RoomVersion& room_version,
    const std::optional<std::string>& room_id,
    const std::string& sender,
    const std::string& type,
    const std::optional<std::string>& state_key,
    const pcp::Json& content) const {
  const bool is_state = state_key.has_value();
  const bool create_event_as_room_id = room_version.msc4291_room_ids_as_hashes &&
                                       type == api::EventTypes::Create && is_state &&
                                       *state_key == "";

  if (!create_event_as_room_id) {
    if (!room_id.has_value()) {
      throw api::SynapseError(
          api::HttpStatus::BAD_REQUEST, "Not 'room_id' a string type");
    }
    (void)types::RoomID::from_string(*room_id);
    if (room_version.msc4291_room_ids_as_hashes && !types::RoomID::is_valid(*room_id)) {
      throw api::SynapseError(
          api::HttpStatus::BAD_REQUEST, "Invalid room ID '" + *room_id + "'");
    }
  }

  (void)types::UserID::from_string(sender);

  if (type == api::EventTypes::Message) {
    ensure_strings(content, {"body", "msgtype"});
  } else if (type == api::EventTypes::Topic) {
    ensure_strings(content, {"topic"});
    ensure_state_event(type, is_state);
  } else if (type == api::EventTypes::Name) {
    ensure_strings(content, {"name"});
    ensure_state_event(type, is_state);
  } else if (type == api::EventTypes::Member) {
    if (!content.is_object() || !content.contains(std::string(membership_field::MEMBERSHIP))) {
      throw api::SynapseError(
          api::HttpStatus::BAD_REQUEST, "Content has not membership key");
    }
    const auto& membership_val = content.at(std::string(membership_field::MEMBERSHIP));
    if (!membership_val.is_string() ||
        !api::Membership::is_valid(membership_val.get_ref<const std::string&>())) {
      throw api::SynapseError(api::HttpStatus::BAD_REQUEST, "Invalid membership key");
    }
    ensure_state_event(type, is_state);
  } else if (type == api::EventTypes::Tombstone) {
    if (!content.is_object() ||
        !content.contains(std::string(api::EventContentFields::TOMBSTONE_SUCCESSOR_ROOM))) {
      throw api::SynapseError(
          api::HttpStatus::BAD_REQUEST, "Content has no replacement_room key");
    }
    const auto& replacement =
        content.at(std::string(api::EventContentFields::TOMBSTONE_SUCCESSOR_ROOM));
    if (room_id.has_value() && replacement.is_string() &&
        replacement.get_ref<const std::string&>() == *room_id) {
      throw api::SynapseError(
          api::HttpStatus::BAD_REQUEST,
          "Tombstone cannot reference the room it was sent in");
    }
    ensure_state_event(type, is_state);
  }
}

void EventValidator::ensure_strings(
    const pcp::Json& content, const std::vector<std::string_view>& keys) {
  for (const std::string_view key_sv : keys) {
    const std::string key(key_sv);
    if (!content.is_object() || !content.contains(key)) {
      throw api::SynapseError(
          api::HttpStatus::BAD_REQUEST, "'" + key + "' not in content");
    }
    if (!content.at(key).is_string()) {
      throw api::SynapseError(
          api::HttpStatus::BAD_REQUEST, "'" + key + "' not a string type");
    }
  }
}

void EventValidator::ensure_state_event(std::string_view event_type, bool is_state) {
  if (!is_state) {
    throw api::SynapseError(
        api::HttpStatus::BAD_REQUEST, "'" + std::string(event_type) + "' must be state events");
  }
}

// ============================================================================
// EventContext и UnpersistedEventContext (перевод synapse/events/snapshot.py)
// ============================================================================

pcp::Json encode_state_dict(
    const std::optional<types::StateMap<std::string>>& state_dict) {
  if (!state_dict.has_value()) {
    return nullptr;
  }
  pcp::Json arr = pcp::Json::array();
  for (const auto& [key, event_id] : *state_dict) {
    arr.push_back(pcp::Json::array({key.first, key.second, event_id}));
  }
  return arr;
}

std::optional<types::StateMap<std::string>> decode_state_dict(const pcp::Json& input) {
  if (input.is_null()) {
    return std::nullopt;
  }
  if (!input.is_array()) {
    throw std::invalid_argument("Encoded state_dict must be an array or null");
  }
  types::StateMap<std::string> out;
  for (const auto& entry : input) {
    if (!entry.is_array() || entry.size() != 3 || !entry[0].is_string() ||
        !entry[1].is_string() || !entry[2].is_string()) {
      throw std::invalid_argument(
          "Encoded state_dict entries must be [event_type, state_key, event_id] string triples");
    }
    out.emplace(
        types::StateKey{entry[0].get<std::string>(), entry[1].get<std::string>()},
        entry[2].get<std::string>());
  }
  return out;
}

pcp::Json encode_state_group_delta(const StateGroupDeltasMap& state_group_delta) {
  pcp::Json arr = pcp::Json::array();
  for (const auto& [key, state_map] : state_group_delta) {
    arr.push_back(pcp::Json::array({
        key.first,
        key.second,
        encode_state_dict(state_map),
    }));
  }
  return arr;
}

StateGroupDeltasMap decode_state_group_delta(const pcp::Json& input) {
  StateGroupDeltasMap result;
  if (input.is_null()) {
    return result;
  }
  if (!input.is_array()) {
    throw std::invalid_argument("Encoded state_group_deltas must be an array");
  }
  for (const auto& entry : input) {
    if (!entry.is_array() || entry.size() != 3 || !entry[0].is_number_integer() ||
        !entry[1].is_number_integer()) {
      throw std::invalid_argument(
          "Encoded state_group_deltas entries must be [sg1, sg2, state_dict]");
    }
    const auto sg1 = parse_i64_value(entry[0], "state_group_deltas[0]");
    const auto sg2 = parse_i64_value(entry[1], "state_group_deltas[1]");
    auto state_map = decode_state_dict(entry[2]);
    if (!state_map.has_value()) {
      throw std::invalid_argument(
          "Encoded state_group_deltas entry has null state_dict");
    }
    result.emplace(StateGroupDeltaKey{sg1, sg2}, std::move(*state_map));
  }
  return result;
}

EventContext::EventContext(
    EventContextStorage storage,
    StateGroupDeltasMap state_group_deltas_in,
    std::optional<std::string> rejected_in,
    std::optional<std::int64_t> state_group_in,
    std::optional<std::int64_t> state_group_before_event_in,
    std::optional<types::StateMap<std::string>> state_delta_due_to_event_in,
    std::shared_ptr<config::ApplicationService> app_service_in,
    bool partial_state_in)
    : UnpersistedEventContextBase(storage),
      state_group_deltas(std::move(state_group_deltas_in)),
      rejected(std::move(rejected_in)),
      state_group_before_event(state_group_before_event_in),
      partial_state(partial_state_in),
      state_group_(state_group_in),
      state_delta_due_to_event_(std::move(state_delta_due_to_event_in)) {
  app_service = std::move(app_service_in);
}

std::shared_ptr<EventContext> EventContext::with_state(
    EventContextStorage storage,
    std::optional<std::int64_t> state_group,
    std::optional<std::int64_t> state_group_before_event,
    std::optional<types::StateMap<std::string>> state_delta_due_to_event,
    bool partial_state,
    StateGroupDeltasMap state_group_deltas) {
  return std::make_shared<EventContext>(
      storage,
      std::move(state_group_deltas),
      std::nullopt,
      state_group,
      state_group_before_event,
      std::move(state_delta_due_to_event),
      nullptr,
      partial_state);
}

std::shared_ptr<EventContext> EventContext::for_outlier(EventContextStorage storage) {
  return std::make_shared<EventContext>(storage, StateGroupDeltasMap{});
}

std::shared_ptr<EventContext> EventContext::persist(const EventBase& /*event*/) {
  if (auto self = weak_from_this().lock()) {
    return self;
  }
  return std::make_shared<EventContext>(
      storage_,
      state_group_deltas,
      rejected,
      state_group_,
      state_group_before_event,
      state_delta_due_to_event_,
      app_service,
      partial_state);
}

pcp::Json EventContext::serialize(const EventBase& /*event*/) const {
  pcp::Json obj = pcp::Json::object();
  obj["state_group"] = state_group_.has_value() ? pcp::Json(*state_group_) : pcp::Json(nullptr);
  obj["state_group_before_event"] = state_group_before_event.has_value()
                                        ? pcp::Json(*state_group_before_event)
                                        : pcp::Json(nullptr);
  obj["rejected"] = rejected.has_value() ? pcp::Json(*rejected) : pcp::Json(nullptr);
  obj["state_group_deltas"] = encode_state_group_delta(state_group_deltas);
  obj["state_delta_due_to_event"] = encode_state_dict(state_delta_due_to_event_);
  obj["app_service_id"] =
      (app_service != nullptr) ? pcp::Json(app_service->id) : pcp::Json(nullptr);
  obj["partial_state"] = partial_state;
  return obj;
}

std::shared_ptr<EventContext> EventContext::deserialize(
    EventContextStorage storage, const pcp::Json& input) {
  if (!input.is_object()) {
    throw std::invalid_argument("EventContext::deserialize expects a JSON object");
  }

  const auto state_group = parse_optional_i64(input, "state_group");
  const auto state_group_before_event = parse_optional_i64(input, "state_group_before_event");
  const auto rejected = parse_optional_str(input, "rejected");

  StateGroupDeltasMap state_group_deltas;
  if (const auto it = input.find("state_group_deltas"); it != input.end()) {
    state_group_deltas = decode_state_group_delta(*it);
  }

  std::optional<types::StateMap<std::string>> state_delta_due_to_event;
  if (const auto it = input.find("state_delta_due_to_event"); it != input.end()) {
    state_delta_due_to_event = decode_state_dict(*it);
  }

  bool partial_state = false;
  if (const auto it = input.find("partial_state"); it != input.end() && it->is_boolean()) {
    partial_state = it->get<bool>();
  }

  auto context = std::make_shared<EventContext>(
      storage,
      std::move(state_group_deltas),
      rejected,
      state_group,
      state_group_before_event,
      std::move(state_delta_due_to_event),
      nullptr,
      partial_state);

  const auto app_service_id = parse_optional_str(input, "app_service_id");
  if (app_service_id.has_value() && !app_service_id->empty() && storage.main != nullptr) {
    context->app_service = storage.main->get_app_service_by_id(*app_service_id);
  }

  return context;
}

std::optional<std::int64_t> EventContext::state_group() const {
  if (rejected.has_value() && !rejected->empty()) {
    throw std::runtime_error("Attempt to access state_group of rejected event");
  }
  return state_group_;
}

types::StateMap<std::string> EventContext::get_current_state_ids(
    const std::optional<types::StateFilter>& state_filter) const {
  auto trace_scope = pcp::logging::is_tracing_enabled()
                         ? pcp::logging::start_active_span("get_current_state_ids")
                         : pcp::logging::Scope{};

  if (rejected.has_value() && !rejected->empty()) {
    throw std::runtime_error("Attempt to access state_ids of rejected event");
  }

  if (!state_delta_due_to_event_.has_value()) {
    throw std::logic_error("state_delta_due_to_event is not set on EventContext");
  }

  auto prev_state_ids = get_prev_state_ids(state_filter);
  if (!state_delta_due_to_event_->empty()) {
    for (const auto& [k, v] : *state_delta_due_to_event_) {
      prev_state_ids[k] = v;
    }
  }
  return prev_state_ids;
}

types::StateMap<std::string> EventContext::get_prev_state_ids(
    const std::optional<types::StateFilter>& state_filter) const {
  auto trace_scope = pcp::logging::is_tracing_enabled()
                         ? pcp::logging::start_active_span("get_prev_state_ids")
                         : pcp::logging::Scope{};

  if (!state_group_before_event.has_value()) {
    return {};
  }
  if (storage_.state == nullptr) {
    throw std::logic_error("EventContext has no state store configured");
  }
  return storage_.state->get_state_ids_for_group(*state_group_before_event, state_filter);
}

// ============================================================================
// UnpersistedEventContext
// ============================================================================

UnpersistedEventContext::UnpersistedEventContext(
    EventContextStorage storage,
    std::optional<std::int64_t> state_group_before_event_in,
    std::optional<std::int64_t> state_group_after_event_in,
    std::optional<types::StateMap<std::string>> state_delta_due_to_event_in,
    std::optional<std::int64_t> prev_group_for_state_group_before_event_in,
    std::optional<types::StateMap<std::string>> delta_ids_to_state_group_before_event_in,
    bool partial_state_in,
    std::optional<types::StateMap<std::string>> state_map_before_event_in)
    : UnpersistedEventContextBase(storage),
      state_group_before_event(state_group_before_event_in),
      state_group_after_event(state_group_after_event_in),
      state_delta_due_to_event(std::move(state_delta_due_to_event_in)),
      prev_group_for_state_group_before_event(prev_group_for_state_group_before_event_in),
      delta_ids_to_state_group_before_event(
          std::move(delta_ids_to_state_group_before_event_in)),
      partial_state(partial_state_in),
      state_map_before_event(std::move(state_map_before_event_in)) {}

std::vector<EventPersistencePair>
UnpersistedEventContext::batch_persist_unpersisted_contexts(
    const std::vector<std::pair<EventPtr, std::shared_ptr<UnpersistedEventContextBase>>>&
        events_and_context,
    const std::string& room_id,
    std::int64_t last_known_state_group,
    EventContextStateStoreInterface& datastore) {
  auto amended_events_and_context = datastore.store_state_deltas_for_batched(
      events_and_context, room_id, last_known_state_group);

  std::vector<EventPersistencePair> events_and_persisted_context;
  events_and_persisted_context.reserve(amended_events_and_context.size());

  for (auto& [event, unpersisted_context] : amended_events_and_context) {
    if (!unpersisted_context) {
      throw std::logic_error("store_state_deltas_for_batched returned null context");
    }
    auto state_group_deltas = unpersisted_context->build_state_group_deltas();

    auto context = std::make_shared<EventContext>(
        unpersisted_context->storage(),
        std::move(state_group_deltas),
        std::nullopt,
        unpersisted_context->state_group_after_event,
        unpersisted_context->state_group_before_event,
        unpersisted_context->state_delta_due_to_event,
        unpersisted_context->app_service,
        unpersisted_context->partial_state);

    events_and_persisted_context.emplace_back(std::move(event), std::move(context));
  }

  return events_and_persisted_context;
}

types::StateMap<std::string> UnpersistedEventContext::get_prev_state_ids(
    const std::optional<types::StateFilter>& state_filter) const {
  if (state_map_before_event.has_value() && !state_map_before_event->empty()) {
    return *state_map_before_event;
  }
  if (!state_group_before_event.has_value()) {
    throw std::logic_error(
        "UnpersistedEventContext has neither state_map_before_event nor "
        "state_group_before_event");
  }
  if (storage_.state == nullptr) {
    throw std::logic_error("UnpersistedEventContext has no state store configured");
  }
  return storage_.state->get_state_ids_for_group(*state_group_before_event, state_filter);
}

std::shared_ptr<EventContext> UnpersistedEventContext::persist(const EventBase& event) {
  // Если состояние до события есть только в памяти, сохраняем новую группу состояния.
  if (!state_group_before_event.has_value()) {
    if (!state_map_before_event.has_value() || state_map_before_event->empty()) {
      throw std::logic_error(
          "UnpersistedEventContext::persist requires non-empty state_map_before_event "
          "when state_group_before_event is unset");
    }
    if (storage_.state == nullptr) {
      throw std::logic_error("UnpersistedEventContext has no state store configured");
    }
    state_group_before_event = storage_.state->store_state_group(
        event.event_id(),
        event.room_id(),
        prev_group_for_state_group_before_event,
        delta_ids_to_state_group_before_event,
        state_map_before_event);
  }

  // Если событие не меняет состояние (дельта пуста), группа состояния остаётся прежней.
  if (!state_delta_due_to_event.has_value() || state_delta_due_to_event->empty()) {
    state_group_after_event = state_group_before_event;
  } else {
    if (storage_.state == nullptr) {
      throw std::logic_error("UnpersistedEventContext has no state store configured");
    }
    state_group_after_event = storage_.state->store_state_group(
        event.event_id(),
        event.room_id(),
        state_group_before_event,
        state_delta_due_to_event,
        std::nullopt);
  }

  auto state_group_deltas = build_state_group_deltas();

  auto ctx = EventContext::with_state(
      storage_,
      state_group_after_event,
      state_group_before_event,
      state_delta_due_to_event,
      partial_state,
      std::move(state_group_deltas));
  ctx->app_service = app_service;
  return ctx;
}

StateGroupDeltasMap UnpersistedEventContext::build_state_group_deltas() const {
  StateGroupDeltasMap state_group_deltas;

  // Если известны группы состояния до и после события, фиксируем дельту между ними.
  if (state_group_before_event.has_value() && *state_group_before_event != 0 &&
      state_group_after_event.has_value() && *state_group_after_event != 0) {
    if (!state_delta_due_to_event.has_value()) {
      throw std::logic_error(
          "state_delta_due_to_event must be set when both state_group_before_event "
          "and state_group_after_event are known");
    }
    state_group_deltas.emplace(
        StateGroupDeltaKey{*state_group_before_event, *state_group_after_event},
        *state_delta_due_to_event);
  }

  // Если известна предшествующая группа для state_group_before_event, фиксируем и эту дельту.
  if (prev_group_for_state_group_before_event.has_value() &&
      *prev_group_for_state_group_before_event != 0 &&
      state_group_before_event.has_value() && *state_group_before_event != 0) {
    if (!delta_ids_to_state_group_before_event.has_value()) {
      throw std::logic_error(
          "delta_ids_to_state_group_before_event must be set when "
          "prev_group_for_state_group_before_event and state_group_before_event are known");
    }
    state_group_deltas.emplace(
        StateGroupDeltaKey{
            *prev_group_for_state_group_before_event, *state_group_before_event},
        *delta_ids_to_state_group_before_event);
  }

  return state_group_deltas;
}

}  // namespace pcp::events
