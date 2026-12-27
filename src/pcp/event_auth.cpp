#include "pcp/event_auth.hpp"

#include "pcp/crypto/event_signing.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/stringutils.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <limits>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <unordered_set>
#include <utility>
#include <variant>
#include <vector>

namespace pcp {

namespace {

std::shared_ptr<pcp::logging::Logger> auth_logger() {
  static auto log = pcp::logging::get_logger("synapse.event_auth");
  return log;
}

// Подсчитывает количество кодовых точек Unicode в корректной UTF-8 строке
// (аналог len(str) в Python, в отличие от len(str.encode("utf-8"))).
std::size_t utf8_codepoint_count(std::string_view s) noexcept {
  std::size_t count = 0;
  for (const unsigned char b : s) {
    if ((b & 0xC0u) != 0x80u) {
      ++count;
    }
  }
  return count;
}

// Форматирует пару (type, state_key) для сообщений об ошибках в стиле кортежа Python.
std::string format_state_key_tuple(
    std::string_view type,
    const std::optional<std::string>& state_key) {
  std::string out = "('";
  out.append(type);
  out.append("', ");
  if (state_key.has_value()) {
    out.push_back('\'');
    out.append(*state_key);
    out.push_back('\'');
  } else {
    out.append("None");
  }
  out.push_back(')');
  return out;
}

// Проверяет, содержит ли исходное представление события явное поле `room_id`
// (аналог `"room_id" in event` в Python для MSC4291 / EventFormatV4 / VMSC4242).
bool event_has_explicit_room_id(const pcp::events::EventBase& event) noexcept {
  const bool in_format = std::visit(
      [](const auto& fmt) -> bool {
        using T = std::decay_t<decltype(fmt)>;
        if constexpr (std::is_same_v<T, pcp::events::EventFormatV1> ||
                      std::is_same_v<T, pcp::events::EventFormatV2V3>) {
          return true;
        } else {
          return fmt.room_id.has_value();
        }
      },
      event.specific_fields());
  if (in_format) {
    return true;
  }
  return event.other_fields().contains(std::string(pcp::events::event_field::ROOM_ID));
}

// Проверяет, является ли JSON-значение строгим целым числом (не bool, не float, не string),
// представимым в std::int64_t (аналог `type(v) is int` для enforce_int_power_levels в v10+).
bool is_strict_json_int(const pcp::Json& value) noexcept {
  if (value.is_boolean()) {
    return false;
  }
  if (value.is_number_unsigned()) {
    return value.get<std::uint64_t>() <=
           static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
  }
  return value.is_number_integer();
}

// Преобразует JSON-значение в std::int64_t по семантике Python `int(v)` для комнат v1..v9:
// поддерживает int, bool (0/1), конечные float (усечение к нулю) и десятичные строки.
std::optional<std::int64_t> parse_power_level_int(const pcp::Json& value) noexcept {
  if (value.is_boolean()) {
    return value.get<bool>() ? std::int64_t{1} : std::int64_t{0};
  }
  if (value.is_number_unsigned()) {
    const auto u = value.get<std::uint64_t>();
    if (u > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
      return std::nullopt;
    }
    return static_cast<std::int64_t>(u);
  }
  if (value.is_number_integer()) {
    return value.get<std::int64_t>();
  }
  if (value.is_number_float()) {
    const double d = value.get<double>();
    if (!std::isfinite(d)) {
      return std::nullopt;
    }
    const double t = std::trunc(d);
    if (t < static_cast<double>(std::numeric_limits<std::int64_t>::min()) ||
        t >= 9223372036854775808.0) {
      return std::nullopt;
    }
    return static_cast<std::int64_t>(t);
  }
  if (value.is_string()) {
    std::string_view sv = value.get_ref<const std::string&>();
    while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t' ||
                           sv.front() == '\n' || sv.front() == '\r' ||
                           sv.front() == '\v' || sv.front() == '\f')) {
      sv.remove_prefix(1);
    }
    while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' ||
                           sv.back() == '\n' || sv.back() == '\r' ||
                           sv.back() == '\v' || sv.back() == '\f')) {
      sv.remove_suffix(1);
    }
    if (sv.empty()) {
      return std::nullopt;
    }
    // std::from_chars не принимает ведущий '+', поэтому обрабатываем его явно.
    if (sv.front() == '+') {
      sv.remove_prefix(1);
      if (sv.empty() || sv.front() == '-' || sv.front() == '+') {
        return std::nullopt;
      }
    }
    std::int64_t parsed = 0;
    const char* begin = sv.data();
    const char* end = sv.data() + sv.size();
    const auto res = std::from_chars(begin, end, parsed, 10);
    if (res.ec != std::errc{} || res.ptr != end) {
      return std::nullopt;
    }
    return parsed;
  }
  return std::nullopt;
}

// Извлекает int64 уровень прав или выбрасывает SynapseError(400) при невалидном значении.
std::int64_t require_power_level_int(const pcp::Json& value) {
  const auto parsed = parse_power_level_int(value);
  if (!parsed.has_value()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Not a valid power level: " + value.dump());
  }
  return *parsed;
}

// Безопасно ищет событие в AuthEventsMap по (event_type, state_key).
pcp::events::EventPtr find_auth_event(
    const AuthEventsMap& auth_events,
    std::string_view event_type,
    std::string_view state_key) {
  const pcp::types::StateKey key{std::string(event_type), std::string(state_key)};
  const auto it = auth_events.find(key);
  if (it == auth_events.end()) {
    return nullptr;
  }
  return it->second;
}

// Извлекает значение строкового поля `membership` из m.room.member или выбрасывает AuthError(403).
std::string require_membership_string(const pcp::events::EventBase& event) {
  const auto& content = event.content();
  if (!content.is_object()) {
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::FORBIDDEN, "Missing membership in event content");
  }
  const auto it = content.find(std::string(pcp::api::EventContentFields::MEMBERSHIP));
  if (it == content.end() || !it->is_string()) {
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::FORBIDDEN, "Missing or invalid membership in event content");
  }
  return it->get<std::string>();
}

// Декодирует публичный ключ стороннего приглашения из стандартного или URL-safe unpadded Base64.
std::vector<std::uint8_t> decode_3pid_public_key(std::string_view encoded) {
  try {
    return pcp::util::b64decode_unpadded(encoded);
  } catch (const std::invalid_argument&) {
    return pcp::util::b64decode_urlsafe_unpadded(encoded);
  }
}

// Преобразует список событий в AuthEventsMap, сохраняя только state-события.
AuthEventsMap build_auth_dict_from_events(std::span<const pcp::events::EventPtr> auth_events) {
  AuthEventsMap auth_dict;
  for (const auto& ev : auth_events) {
    if (ev == nullptr || !ev->is_state()) {
      continue;
    }
    auth_dict[pcp::types::StateKey{ev->type(), ev->require_state_key()}] = ev;
  }
  return auth_dict;
}

}  // namespace

// ============================================================================
// Ключ создания комнаты и InMemoryEventSourceStore
// ============================================================================

const pcp::types::StateKey& create_state_key() {
  static const pcp::types::StateKey kCreateKey{
      std::string(pcp::api::EventTypes::Create), ""};
  return kCreateKey;
}

InMemoryEventSourceStore::InMemoryEventSourceStore(EventIdMap initial_events)
    : events_(std::move(initial_events)) {}

void InMemoryEventSourceStore::add_event(pcp::events::EventPtr event) {
  if (event == nullptr) {
    return;
  }
  std::lock_guard lock(mutex_);
  events_[event->event_id()] = std::move(event);
}

void InMemoryEventSourceStore::add_events(std::span<const pcp::events::EventPtr> events) {
  std::lock_guard lock(mutex_);
  for (const auto& ev : events) {
    if (ev != nullptr) {
      events_[ev->event_id()] = ev;
    }
  }
}

void InMemoryEventSourceStore::remove_event(std::string_view event_id) {
  std::lock_guard lock(mutex_);
  events_.erase(std::string(event_id));
}

void InMemoryEventSourceStore::clear() {
  std::lock_guard lock(mutex_);
  events_.clear();
}

bool InMemoryEventSourceStore::contains(std::string_view event_id) const {
  std::lock_guard lock(mutex_);
  return events_.contains(std::string(event_id));
}

std::size_t InMemoryEventSourceStore::size() const {
  std::lock_guard lock(mutex_);
  return events_.size();
}

EventIdMap InMemoryEventSourceStore::get_events(
    const std::vector<std::string>& event_ids,
    EventRedactBehaviour redact_behaviour,
    bool /*get_prev_content*/,
    bool allow_rejected) const {
  std::lock_guard lock(mutex_);
  EventIdMap result;
  result.reserve(event_ids.size());
  for (const auto& id : event_ids) {
    const auto it = events_.find(id);
    if (it == events_.end() || it->second == nullptr) {
      continue;
    }
    const auto& ev = it->second;
    if (!allow_rejected && ev->rejected_reason().has_value()) {
      continue;
    }
    if (ev->is_redacted()) {
      if (redact_behaviour == EventRedactBehaviour::Block) {
        continue;
      }
      if (redact_behaviour == EventRedactBehaviour::Redact) {
        result[id] = pcp::events::prune_event(*ev);
        continue;
      }
    }
    result[id] = ev;
  }
  return result;
}

// ============================================================================
// Проверка ограничений размера PDU и валидация события для версии комнаты
// ============================================================================

void check_size_limits(const pcp::events::EventBase& event) {
  // Проверка суммарного размера PDU в каноническом JSON (ослабленный режим, чтобы
  // не падать на float/больших int в старых версиях комнат при замере размера).
  const std::string encoded = pcp::util::encode_canonical_json(
      event.get_pdu_json(), pcp::util::CanonicalizationOptions::relaxed());
  if (encoded.size() > pcp::api::MAX_PDU_SIZE) {
    throw pcp::api::EventSizeError("event too large", true);
  }

  // Проверка длины в кодовых точках Unicode (применялась Synapse всегда, строго unpersistable=true).
  if (utf8_codepoint_count(event.sender()) > 255) {
    throw pcp::api::EventSizeError("'sender' too large", true);
  }
  if (utf8_codepoint_count(event.room_id()) > 255) {
    throw pcp::api::EventSizeError("'room_id' too large", true);
  }
  if (event.is_state() && utf8_codepoint_count(event.require_state_key()) > 255) {
    throw pcp::api::EventSizeError("'state_key' too large", true);
  }
  if (utf8_codepoint_count(event.type()) > 255) {
    throw pcp::api::EventSizeError("'type' too large", true);
  }
  if (utf8_codepoint_count(event.event_id()) > 255) {
    throw pcp::api::EventSizeError("'event_id' too large", true);
  }

  const bool strict_byte_limits =
      event.room_version().strict_event_byte_limits_room_versions;

  // Проверка длины в байтах UTF-8 (для старых версий комнат мягко отклоняем с unpersistable=false).
  if (event.sender().size() > 255) {
    throw pcp::api::EventSizeError("'sender' too large", strict_byte_limits);
  }
  if (event.room_id().size() > 255) {
    throw pcp::api::EventSizeError("'room_id' too large", strict_byte_limits);
  }
  if (event.is_state() && event.require_state_key().size() > 255) {
    throw pcp::api::EventSizeError("'state_key' too large", strict_byte_limits);
  }
  if (event.type().size() > 255) {
    throw pcp::api::EventSizeError("'type' too large", strict_byte_limits);
  }
  if (event.event_id().size() > 255) {
    throw pcp::api::EventSizeError("'event_id' too large", strict_byte_limits);
  }
}

void validate_event_for_room_version(const pcp::events::EventBase& event) {
  check_size_limits(event);

  if (event.room_id().empty()) {
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
        "Event has no room_id: " + event.repr());
  }

  const std::string sender_domain = pcp::types::get_domain_from_id(event.sender());

  const auto membership = event.membership();
  const bool is_invite_via_3pid =
      event.type() == pcp::api::EventTypes::Member &&
      membership.has_value() && *membership == pcp::api::Membership::INVITE &&
      event.content().is_object() &&
      event.content().contains("third_party_invite");

  // Проверяем наличие подписи сервера отправителя (кроме приглашений через 3PID,
  // где отправитель совпадает с исходным m.room.third_party_invite и проверяется ниже).
  if (!event.signatures().contains(sender_domain)) {
    if (!is_invite_via_3pid) {
      throw pcp::api::AuthError(
          pcp::api::HttpStatus::FORBIDDEN, "Event not signed by sender's server");
    }
  }

  // Только комнаты v1 и v2 имеют домен в event_id, требующий подписи sending server.
  if (event.format_version() == pcp::api::EventFormatVersions::ROOM_V1_V2) {
    const std::string event_id_domain = pcp::types::get_domain_from_id(event.event_id());
    if (!event.signatures().contains(event_id_domain)) {
      throw pcp::api::AuthError(
          pcp::api::HttpStatus::FORBIDDEN, "Event not signed by sending server");
    }
  }

  // Для restricted / knock_restricted join с join_authorised_via_users_server
  // требуется подпись авторизующего сервера.
  const bool is_invite_via_allow_rule =
      event.room_version().restricted_join_rule &&
      event.type() == pcp::api::EventTypes::Member &&
      membership.has_value() && *membership == pcp::api::Membership::JOIN &&
      event.content().is_object() &&
      event.content().contains(std::string(pcp::api::EventContentFields::AUTHORISING_USER));

  if (is_invite_via_allow_rule) {
    const auto& auth_user_val =
        event.content().at(std::string(pcp::api::EventContentFields::AUTHORISING_USER));
    if (!auth_user_val.is_string()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Invalid ID: " + auth_user_val.dump());
    }
    const std::string authoriser_domain =
        pcp::types::get_domain_from_id(auth_user_val.get_ref<const std::string&>());
    if (!event.signatures().contains(authoriser_domain)) {
      throw pcp::api::AuthError(
          pcp::api::HttpStatus::FORBIDDEN, "Event not signed by authorising server");
    }
  }
}

// ============================================================================
// Выбор типов auth_events
// ============================================================================

std::set<pcp::types::StateKey> auth_types_for_event(
    const pcp::api::RoomVersion& room_version,
    std::string_view event_type,
    std::string_view sender,
    const std::optional<std::string>& state_key,
    const pcp::Json& content) {
  if (event_type == pcp::api::EventTypes::Create) {
    return {};
  }

  std::set<pcp::types::StateKey> auth_types = {
      {std::string(pcp::api::EventTypes::PowerLevels), ""},
      {std::string(pcp::api::EventTypes::Member), std::string(sender)},
      {std::string(pcp::api::EventTypes::Create), ""},
  };

  if (event_type == pcp::api::EventTypes::Member) {
    std::optional<std::string> membership;
    if (content.is_object()) {
      if (const auto it = content.find(std::string(pcp::api::EventContentFields::MEMBERSHIP));
          it != content.end() && it->is_string()) {
        membership = it->get<std::string>();
      }
    }

    if (membership.has_value() &&
        (*membership == pcp::api::Membership::JOIN ||
         *membership == pcp::api::Membership::INVITE ||
         *membership == pcp::api::Membership::KNOCK)) {
      auth_types.emplace(std::string(pcp::api::EventTypes::JoinRules), "");
    }

    if (state_key.has_value()) {
      auth_types.emplace(std::string(pcp::api::EventTypes::Member), *state_key);
    }

    if (membership.has_value() && *membership == pcp::api::Membership::INVITE &&
        content.is_object()) {
      if (const auto tpi_it = content.find("third_party_invite");
          tpi_it != content.end() && tpi_it->is_object()) {
        if (const auto signed_it = tpi_it->find("signed");
            signed_it != tpi_it->end() && signed_it->is_object()) {
          if (const auto token_it = signed_it->find("token");
              token_it != signed_it->end() && token_it->is_string()) {
            auth_types.emplace(
                std::string(pcp::api::EventTypes::ThirdPartyInvite),
                token_it->get<std::string>());
          }
        }
      }
    }

    if (room_version.restricted_join_rule &&
        membership.has_value() && *membership == pcp::api::Membership::JOIN &&
        content.is_object()) {
      if (const auto auth_it =
              content.find(std::string(pcp::api::EventContentFields::AUTHORISING_USER));
          auth_it != content.end() && auth_it->is_string()) {
        auth_types.emplace(
            std::string(pcp::api::EventTypes::Member),
            auth_it->get<std::string>());
      }
    }
  }

  return auth_types;
}

std::set<pcp::types::StateKey> auth_types_for_event(
    const pcp::api::RoomVersion& room_version,
    const pcp::events::EventBase& event) {
  return auth_types_for_event(
      room_version, event.type(), event.sender(), event.state_key(), event.content());
}

// ============================================================================
// Правила авторизации m.room.create и additional_creators (MSC4289 / MSC4291)
// ============================================================================

void check_valid_additional_creators(const pcp::Json& additional_creators) {
  if (!additional_creators.is_array()) {
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::BAD_REQUEST, "additional_creators must be an array");
  }
  for (const auto& entry : additional_creators) {
    if (!entry.is_string()) {
      throw pcp::api::AuthError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "entry in additional_creators is not a string");
    }
    const std::string& user_id = entry.get_ref<const std::string&>();
    if (!pcp::types::UserID::is_valid(user_id)) {
      throw pcp::api::AuthError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "entry in additional_creators is not a valid user ID");
    }
    // UserID::is_valid не проверяет ограничение длины MXID, проверяем вручную.
    if (utf8_codepoint_count(user_id) > 255 || user_id.size() > 255) {
      throw pcp::api::AuthError(
          pcp::api::HttpStatus::BAD_REQUEST, "entry in additional_creators too long");
    }
  }
}

void check_create(const pcp::events::EventBase& event) {
  if (event.type() != pcp::api::EventTypes::Create) {
    throw std::invalid_argument("check_create expects an m.room.create event");
  }

  // 1.1 Если у m.room.create есть prev_events — отклоняем.
  if (!event.prev_event_ids().empty()) {
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::FORBIDDEN, "Create event has prev events");
  }

  // State DAGs (MSC4242) 1.2: если у m.room.create есть prev_state_events — отклоняем.
  if (pcp::events::supports_msc4242_state_dag(event)) {
    if (!event.prev_state_events().empty()) {
      throw pcp::api::AuthError(
          pcp::api::HttpStatus::FORBIDDEN, "Create event has prev state events");
    }
  }

  // 1.2 Проверка room_id: для MSC4291 (HydraV11 / v12+) поле room_id должно отсутствовать;
  // для более ранних версий домен room_id обязан совпадать с доменом sender.
  if (event.room_version().msc4291_room_ids_as_hashes) {
    if (event_has_explicit_room_id(event)) {
      throw pcp::api::AuthError(
          pcp::api::HttpStatus::FORBIDDEN, "Create event has a room_id");
    }
  } else {
    const std::string sender_domain = pcp::types::get_domain_from_id(event.sender());
    const std::string room_id_domain = pcp::types::get_domain_from_id(event.room_id());
    if (room_id_domain != sender_domain) {
      throw pcp::api::AuthError(
          pcp::api::HttpStatus::FORBIDDEN,
          "Creation event's room_id domain does not match sender's");
    }
  }

  // 1.3 Проверка content.room_version (по умолчанию "1") на наличие в KNOWN_ROOM_VERSIONS.
  std::string room_version_prop = "1";
  if (event.content().is_object()) {
    if (const auto rv_it =
            event.content().find(std::string(pcp::api::EventContentFields::ROOM_VERSION));
        rv_it != event.content().end()) {
      if (!rv_it->is_string()) {
        throw pcp::api::AuthError(
            pcp::api::HttpStatus::FORBIDDEN,
            "room appears to have unsupported version " + rv_it->dump());
      }
      room_version_prop = rv_it->get<std::string>();
    }
  }
  if (!pcp::api::known_room_versions().contains(room_version_prop)) {
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::FORBIDDEN,
        "room appears to have unsupported version " + room_version_prop);
  }

  // 1.4 Если версия комнаты не использует implicit_room_creator (v1..v10),
  // поле content.creator обязательно.
  if (!event.room_version().implicit_room_creator &&
      (!event.content().is_object() ||
       !event.content().contains(std::string(pcp::api::EventContentFields::ROOM_CREATOR)))) {
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::FORBIDDEN, "Create event lacks a 'creator' property");
  }

  // 1.5 MSC4289: если присутствует additional_creators, проверяем его как массив валидных UserID.
  if (event.room_version().msc4289_creator_power_enabled &&
      event.content().is_object()) {
    if (const auto ac_it = event.content().find(
            std::string(pcp::api::EventContentFields::ADDITIONAL_CREATORS));
        ac_it != event.content().end()) {
      check_valid_additional_creators(*ac_it);
    }
  }
}

// ============================================================================
// State-independent правила авторизации
// ============================================================================

void check_state_independent_auth_rules(
    const EventSourceStore& store,
    const pcp::events::EventBase& event,
    const EventIdMap* batched_auth_events,
    const RejectionMap* batched_rejections) {
  // 1. Если тип события m.room.create:
  if (event.type() == pcp::api::EventTypes::Create) {
    check_create(event);
    // 1.5 Иначе разрешаем.
    return;
  }

  // State DAGs (MSC4242) 2. Проверка prev_state_events события:
  if (pcp::events::supports_msc4242_state_dag(event)) {
    const std::vector<std::string> raw_prev_state_ids = event.prev_state_events();
    std::set<std::string> prev_state_events_ids(
        raw_prev_state_ids.begin(), raw_prev_state_ids.end());

    EventIdMap prev_state_events;
    std::vector<std::string> missing_prev_state_ids;
    missing_prev_state_ids.reserve(prev_state_events_ids.size());

    for (const auto& ev_id : prev_state_events_ids) {
      if (batched_auth_events != nullptr) {
        if (const auto it = batched_auth_events->find(ev_id);
            it != batched_auth_events->end() && it->second != nullptr) {
          prev_state_events.emplace(ev_id, it->second);
          continue;
        }
      }
      missing_prev_state_ids.push_back(ev_id);
    }

    if (!missing_prev_state_ids.empty()) {
      EventIdMap fetched = store.get_events(
          missing_prev_state_ids, EventRedactBehaviour::AsIs, false, true);
      for (auto& [id, ev] : fetched) {
        if (ev != nullptr) {
          prev_state_events.emplace(id, std::move(ev));
        }
      }
    }

    if (prev_state_events.size() != prev_state_events_ids.size()) {
      std::ostringstream oss;
      oss << "Event " << event.event_id() << " has unknown prev_state_events ("
          << prev_state_events.size() << "/" << prev_state_events_ids.size()
          << " known): missing [";
      bool first = true;
      for (const auto& id : prev_state_events_ids) {
        if (!prev_state_events.contains(id)) {
          if (!first) {
            oss << ", ";
          }
          first = false;
          oss << id;
        }
      }
      oss << "]";
      throw std::logic_error(oss.str());
    }

    for (const auto& entry : prev_state_events) {
      const auto& prev_state_event = entry.second;
      // 2.1 Отклоняем, если prev_state_event принадлежит другой комнате.
      if (prev_state_event->room_id() != event.room_id()) {
        throw pcp::api::AuthError(
            pcp::api::HttpStatus::FORBIDDEN,
            "During auth for event " + event.event_id() + " in room " +
                event.room_id() + ", found event " + prev_state_event->event_id() +
                " in prev_state_events which belongs to a different room " +
                prev_state_event->room_id());
      }

      // 2.2 Отклоняем, если prev_state_event не является state-событием.
      if (!prev_state_event->is_state()) {
        throw pcp::api::AuthError(
            pcp::api::HttpStatus::FORBIDDEN,
            "During auth for event " + event.event_id() + " in room " +
                event.room_id() + ", event has a prev_state_event which is not state: " +
                prev_state_event->event_id());
      }

      // 2.3 Отклоняем, если prev_state_event был отклонён (в БД или в текущем пакете).
      std::optional<std::string> rejected_reason = prev_state_event->rejected_reason();
      if (!rejected_reason.has_value() && batched_rejections != nullptr) {
        if (const auto rej_it = batched_rejections->find(prev_state_event->event_id());
            rej_it != batched_rejections->end()) {
          rejected_reason = rej_it->second;
        }
      }
      if (rejected_reason.has_value()) {
        throw pcp::api::AuthError(
            pcp::api::HttpStatus::FORBIDDEN,
            "During auth for event " + event.event_id() + " in room " +
                event.room_id() + ", event has a prev_state_event which is rejected (" +
                *rejected_reason + "): " + prev_state_event->event_id());
      }
    }
  }

  // 2. Загружаем недостающие auth_events без копирования batched_auth_events (аналог ChainMap).
  const std::vector<std::string> auth_event_ids = event.auth_event_ids();
  EventIdMap fetched_auth_events;
  if (batched_auth_events != nullptr && !batched_auth_events->empty()) {
    std::vector<std::string> needed_auth_event_ids;
    needed_auth_event_ids.reserve(auth_event_ids.size());
    for (const auto& ev_id : auth_event_ids) {
      const auto it = batched_auth_events->find(ev_id);
      if (it == batched_auth_events->end() || it->second == nullptr) {
        needed_auth_event_ids.push_back(ev_id);
      }
    }
    if (!needed_auth_event_ids.empty()) {
      fetched_auth_events = store.get_events(
          needed_auth_event_ids, EventRedactBehaviour::AsIs, false, true);
    }
  } else if (!auth_event_ids.empty()) {
    fetched_auth_events = store.get_events(
        auth_event_ids, EventRedactBehaviour::AsIs, false, true);
  }

  const auto lookup_auth_event = [&](const std::string& id) -> pcp::events::EventPtr {
    if (const auto it = fetched_auth_events.find(id);
        it != fetched_auth_events.end() && it->second != nullptr) {
      return it->second;
    }
    if (batched_auth_events != nullptr) {
      if (const auto it = batched_auth_events->find(id);
          it != batched_auth_events->end() && it->second != nullptr) {
        return it->second;
      }
    }
    return nullptr;
  };

  const std::string& room_id = event.room_id();
  // Используем пару (type, optional<state_key>), чтобы корректно ловить дубликаты
  // даже если в auth_events попадёт не-state событие.
  using OptionalStateKey = std::pair<std::string, std::optional<std::string>>;
  std::map<OptionalStateKey, std::string> auth_dict;
  const std::set<pcp::types::StateKey> expected_auth_types =
      auth_types_for_event(event.room_version(), event);

  for (const auto& auth_event_id : auth_event_ids) {
    const pcp::events::EventPtr auth_event = lookup_auth_event(auth_event_id);

    // К этому моменту все auth_events должны быть загружены; отсутствие означает ошибку логики.
    if (auth_event == nullptr) {
      throw std::runtime_error(
          "Event " + event.event_id() + " has unknown auth event " + auth_event_id);
    }

    // Проверяем, что auth_event принадлежит той же комнате.
    if (auth_event->room_id() != room_id) {
      throw pcp::api::AuthError(
          pcp::api::HttpStatus::FORBIDDEN,
          "During auth for event " + event.event_id() + " in room " + room_id +
              ", found event " + auth_event_id + " in the state which is in room " +
              auth_event->room_id());
    }

    const OptionalStateKey k{auth_event->type(), auth_event->state_key()};

    // 2.1 Дублирующиеся записи для одной пары (type, state_key).
    if (const auto dup_it = auth_dict.find(k); dup_it != auth_dict.end()) {
      throw pcp::api::AuthError(
          pcp::api::HttpStatus::FORBIDDEN,
          "Event " + event.event_id() + " has duplicate auth_events for " +
              format_state_key_tuple(auth_event->type(), auth_event->state_key()) + ": " +
              dup_it->second + " and " + auth_event_id);
    }

    // 2.2 Запись с парой (type, state_key), не входящей в ожидаемый набор auth_types_for_event.
    const bool expected =
        auth_event->state_key().has_value() &&
        expected_auth_types.contains(
            pcp::types::StateKey{auth_event->type(), *auth_event->state_key()});
    if (!expected) {
      throw pcp::api::AuthError(
          pcp::api::HttpStatus::FORBIDDEN,
          "Event " + event.event_id() + " has unexpected auth_event for " +
              format_state_key_tuple(auth_event->type(), auth_event->state_key()) + ": " +
              auth_event_id);
    }

    // 2.3 Ссылка на отклонённое событие (в БД или в текущем пакете).
    std::optional<std::string> rejected_reason = auth_event->rejected_reason();
    if (!rejected_reason.has_value() && batched_rejections != nullptr) {
      if (const auto rej_it = batched_rejections->find(auth_event->event_id());
          rej_it != batched_rejections->end()) {
        rejected_reason = rej_it->second;
      }
    }
    if (rejected_reason.has_value()) {
      throw pcp::api::AuthError(
          pcp::api::HttpStatus::FORBIDDEN,
          "During auth for event " + event.event_id() + ": found rejected event " +
              auth_event->event_id() + " in the state");
    }

    auth_dict.emplace(k, auth_event_id);
  }

  // 2.4 В auth_events обязательно должно присутствовать событие m.room.create (state_key == "").
  const OptionalStateKey create_opt_key{
      std::string(pcp::api::EventTypes::Create), std::string("")};
  if (!auth_dict.contains(create_opt_key)) {
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::FORBIDDEN, "No create event in auth events");
  }
}

// ============================================================================
// Федерация, aliases, membership, third_party_invite, send_event, PL, redaction
// ============================================================================

bool can_federate(
    const pcp::events::EventBase& /*event*/,
    const AuthEventsMap& auth_events) {
  const auto creation_event = find_auth_event(
      auth_events, pcp::api::EventTypes::Create, "");
  if (creation_event == nullptr) {
    return false;
  }
  const auto& content = creation_event->content();
  if (!content.is_object()) {
    return true;
  }
  const auto it = content.find(std::string(pcp::api::EventContentFields::FEDERATE));
  if (it == content.end()) {
    return true;
  }
  // В Python: `creation_event.content.get(EventContentFields.FEDERATE, True) is True`.
  return it->is_boolean() && it->get<bool>();
}

void check_aliases(const pcp::events::EventBase& event) {
  // 4a. Событие m.room.aliases должно быть state-событием с непустым state_key.
  if (!event.is_state()) {
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::FORBIDDEN, "Alias event must be a state event");
  }
  if (event.require_state_key().empty()) {
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::FORBIDDEN, "Alias event must have non-empty state_key");
  }

  // 4b. Домен отправителя обязан совпадать со state_key.
  const std::string sender_domain = pcp::types::get_domain_from_id(event.sender());
  if (event.require_state_key() != sender_domain) {
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Alias event's state_key does not match sender's domain");
  }
}

void check_joined_room(
    const pcp::events::EventPtr& member_event,
    std::string_view user_id,
    std::string_view room_id) {
  const auto membership =
      member_event != nullptr ? member_event->membership() : std::nullopt;
  if (member_event == nullptr || !membership.has_value() ||
      *membership != pcp::api::Membership::JOIN) {
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::FORBIDDEN,
        "User " + std::string(user_id) + " not in room " + std::string(room_id) +
            " (" + (member_event != nullptr ? member_event->repr() : "None") + ")");
  }
}

void check_event_sender_in_room(
    const pcp::events::EventBase& event,
    const AuthEventsMap& auth_events) {
  const auto member_event = find_auth_event(
      auth_events, pcp::api::EventTypes::Member, event.sender());
  check_joined_room(member_event, event.sender(), event.room_id());
}

void check_third_party_invite(
    const pcp::events::EventBase& event,
    const AuthEventsMap& auth_events) {
  const std::int64_t user_level = get_user_power_level(event.sender(), auth_events);
  const std::int64_t invite_level = get_named_level(auth_events, "invite", 0);
  if (user_level < invite_level) {
    throw pcp::api::UnstableSpecAuthError(
        pcp::api::HttpStatus::FORBIDDEN,
        "You don't have permission to invite users",
        pcp::api::Codes::INSUFFICIENT_POWER);
  }
}

std::vector<pcp::Json> get_public_keys(const pcp::events::EventBase& invite_event) {
  std::vector<pcp::Json> public_keys;
  const auto& content = invite_event.content();
  if (!content.is_object()) {
    return public_keys;
  }
  if (const auto pk_it = content.find("public_key"); pk_it != content.end()) {
    pcp::Json entry = pcp::Json::object();
    entry["public_key"] = *pk_it;
    if (const auto kvu_it = content.find("key_validity_url"); kvu_it != content.end()) {
      entry["key_validity_url"] = *kvu_it;
    }
    public_keys.push_back(std::move(entry));
  }
  if (const auto pks_it = content.find("public_keys");
      pks_it != content.end() && pks_it->is_array()) {
    for (const auto& elem : *pks_it) {
      public_keys.push_back(elem);
    }
  }
  return public_keys;
}

bool verify_third_party_invite(
    const pcp::events::EventBase& event,
    const AuthEventsMap& auth_events) {
  const auto& content = event.content();
  if (!content.is_object()) {
    return false;
  }
  const auto tpi_it = content.find("third_party_invite");
  if (tpi_it == content.end() || !tpi_it->is_object()) {
    return false;
  }
  const auto signed_it = tpi_it->find("signed");
  if (signed_it == tpi_it->end() || !signed_it->is_object()) {
    return false;
  }
  const pcp::Json& signed_obj = *signed_it;

  const auto mxid_it = signed_obj.find("mxid");
  const auto token_it = signed_obj.find("token");
  const auto sigs_it = signed_obj.find("signatures");
  if (mxid_it == signed_obj.end() || token_it == signed_obj.end() ||
      sigs_it == signed_obj.end()) {
    return false;
  }
  if (!mxid_it->is_string() || !token_it->is_string() || !sigs_it->is_object()) {
    return false;
  }

  const std::string& token = token_it->get_ref<const std::string&>();
  const auto invite_event = find_auth_event(
      auth_events, pcp::api::EventTypes::ThirdPartyInvite, token);
  if (invite_event == nullptr) {
    return false;
  }

  if (invite_event->sender() != event.sender()) {
    return false;
  }

  if (!event.is_state() ||
      mxid_it->get_ref<const std::string&>() != event.require_state_key()) {
    return false;
  }

  const auto public_keys = get_public_keys(*invite_event);
  for (const auto& public_key_object : public_keys) {
    if (!public_key_object.is_object()) {
      continue;
    }
    const auto pk_it = public_key_object.find("public_key");
    if (pk_it == public_key_object.end() || !pk_it->is_string()) {
      continue;
    }

    std::vector<std::uint8_t> key_bytes;
    try {
      key_bytes = decode_3pid_public_key(pk_it->get_ref<const std::string&>());
    } catch (const std::exception&) {
      continue;
    }

    for (auto server_it = sigs_it->begin(); server_it != sigs_it->end(); ++server_it) {
      if (!server_it.value().is_object()) {
        continue;
      }
      const std::string& server = server_it.key();
      const pcp::Json& signature_block = server_it.value();
      for (auto key_it = signature_block.begin(); key_it != signature_block.end(); ++key_it) {
        const std::string& key_name = key_it.key();
        if (!key_name.starts_with("ed25519:")) {
          continue;
        }
        try {
          const pcp::crypto::VerifyKey verify_key = pcp::crypto::decode_verify_key_bytes(
              key_name,
              std::span<const std::uint8_t>(key_bytes.data(), key_bytes.size()));
          pcp::crypto::verify_signed_json(signed_obj, server, verify_key);
          // Подпись проверена открытым ключом из m.room.third_party_invite.
          // Проверка отзыва ключа на keyserver остаётся на вызывающей стороне.
          return true;
        } catch (const pcp::crypto::SignatureVerifyException&) {
          continue;
        } catch (const std::invalid_argument&) {
          continue;
        }
      }
    }
  }

  return false;
}

void check_membership(
    const pcp::api::RoomVersion& room_version,
    const pcp::events::EventBase& event,
    const AuthEventsMap& auth_events) {
  if (!event.is_state()) {
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::FORBIDDEN, "Member event must be a state event");
  }

  const std::string membership = require_membership_string(event);
  const std::string& target_user_id = event.require_state_key();

  // Особый случай: вход создателя комнаты первым событием сразу после m.room.create.
  const std::vector<std::string> prev_ids = event.prev_event_ids();
  if (prev_ids.size() == 1 && membership == pcp::api::Membership::JOIN) {
    const auto create = find_auth_event(auth_events, pcp::api::EventTypes::Create, "");
    if (create != nullptr && prev_ids[0] == create->event_id()) {
      std::optional<std::string> creator;
      if (room_version.implicit_room_creator) {
        creator = create->sender();
      } else if (create->content().is_object()) {
        if (const auto c_it =
                create->content().find(std::string(pcp::api::EventContentFields::ROOM_CREATOR));
            c_it != create->content().end() && c_it->is_string()) {
          creator = c_it->get<std::string>();
        }
      }
      if (creator.has_value() && *creator == target_user_id) {
        return;
      }
    }
  }

  // Требуем наличие события создания комнаты для проверки федерации.
  const auto create_event = find_auth_event(auth_events, pcp::api::EventTypes::Create, "");
  if (create_event == nullptr) {
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::FORBIDDEN, "Create event missing from auth_events");
  }
  const std::string creating_domain = pcp::types::get_domain_from_id(create_event->sender());
  const std::string target_domain = pcp::types::get_domain_from_id(target_user_id);
  if (creating_domain != target_domain) {
    if (!can_federate(event, auth_events)) {
      throw pcp::api::AuthError(
          pcp::api::HttpStatus::FORBIDDEN, "This room has been marked as unfederatable.");
    }
  }

  // Состояние отправителя (caller).
  const auto caller = find_auth_event(auth_events, pcp::api::EventTypes::Member, event.sender());
  const auto caller_membership = caller != nullptr ? caller->membership() : std::nullopt;
  const bool caller_in_room =
      caller_membership.has_value() && *caller_membership == pcp::api::Membership::JOIN;
  const bool caller_invited =
      caller_membership.has_value() && *caller_membership == pcp::api::Membership::INVITE;
  const bool caller_knocked =
      room_version.knock_join_rule &&
      caller_membership.has_value() && *caller_membership == pcp::api::Membership::KNOCK;

  // Состояние целевого пользователя (target).
  const auto target = find_auth_event(auth_events, pcp::api::EventTypes::Member, target_user_id);
  const auto target_membership = target != nullptr ? target->membership() : std::nullopt;
  const bool target_in_room =
      target_membership.has_value() && *target_membership == pcp::api::Membership::JOIN;
  const bool target_banned =
      target_membership.has_value() && *target_membership == pcp::api::Membership::BAN;

  // Правило входа в комнату (join_rule).
  std::string join_rule(pcp::api::JoinRules::INVITE);
  const auto join_rule_event = find_auth_event(
      auth_events, pcp::api::EventTypes::JoinRules, "");
  if (join_rule_event != nullptr && join_rule_event->content().is_object()) {
    if (const auto jr_it = join_rule_event->content().find("join_rule");
        jr_it != join_rule_event->content().end()) {
      if (jr_it->is_string()) {
        join_rule = jr_it->get<std::string>();
      } else {
        // Нестроковое значение join_rule не совпадает ни с одним известным правилом входа.
        join_rule.clear();
      }
    }
  }

  const std::int64_t user_level = get_user_power_level(event.sender(), auth_events);
  const std::int64_t target_level = get_user_power_level(target_user_id, auth_events);
  const std::int64_t invite_level = get_named_level(auth_events, "invite", 0);
  const std::int64_t ban_level = get_named_level(auth_events, "ban", 50);

  if (auto log = auth_logger(); log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
    log->debugf(
        "_is_membership_change_allowed: caller=%s target=%s membership=%s join_rule=%s",
        event.sender().c_str(),
        target_user_id.c_str(),
        membership.c_str(),
        join_rule.c_str());
  }

  // Приглашение на основе m.room.third_party_invite.
  if (membership == pcp::api::Membership::INVITE &&
      event.content().is_object() &&
      event.content().contains("third_party_invite")) {
    if (!verify_third_party_invite(event, auth_events)) {
      throw pcp::api::AuthError(
          pcp::api::HttpStatus::FORBIDDEN, "You are not invited to this room.");
    }
    if (target_banned) {
      throw pcp::api::AuthError(
          pcp::api::HttpStatus::FORBIDDEN, target_user_id + " is banned from the room");
    }
    return;
  }

  // Для любых изменений членства кроме join и knock отправитель обязан быть в комнате
  // (за исключением отказа от собственного invite или отзыва собственного knock).
  if (membership != pcp::api::Membership::JOIN && membership != pcp::api::Membership::KNOCK) {
    if ((caller_invited || caller_knocked) &&
        membership == pcp::api::Membership::LEAVE &&
        target_user_id == event.sender()) {
      return;
    }

    if (!caller_in_room) {
      throw pcp::api::UnstableSpecAuthError(
          pcp::api::HttpStatus::FORBIDDEN,
          event.sender() + " not in room " + event.room_id() + ".",
          pcp::api::Codes::NOT_JOINED);
    }
  }

  if (membership == pcp::api::Membership::INVITE) {
    if (target_banned) {
      throw pcp::api::AuthError(
          pcp::api::HttpStatus::FORBIDDEN, target_user_id + " is banned from the room");
    }
    if (target_in_room) {
      throw pcp::api::UnstableSpecAuthError(
          pcp::api::HttpStatus::FORBIDDEN,
          target_user_id + " is already in the room.",
          pcp::api::Codes::ALREADY_JOINED);
    }
    if (user_level < invite_level) {
      throw pcp::api::UnstableSpecAuthError(
          pcp::api::HttpStatus::FORBIDDEN,
          "You don't have permission to invite users",
          pcp::api::Codes::INSUFFICIENT_POWER);
    }
  } else if (membership == pcp::api::Membership::JOIN) {
    if (event.sender() != target_user_id) {
      throw pcp::api::AuthError(
          pcp::api::HttpStatus::FORBIDDEN, "Cannot force another user to join.");
    }
    if (target_banned) {
      throw pcp::api::AuthError(
          pcp::api::HttpStatus::FORBIDDEN, "You are banned from this room");
    }
    if (join_rule == pcp::api::JoinRules::PUBLIC) {
      return;
    }
    if ((room_version.restricted_join_rule &&
         join_rule == pcp::api::JoinRules::RESTRICTED) ||
        (room_version.knock_restricted_join_rule &&
         join_rule == pcp::api::JoinRules::KNOCK_RESTRICTED)) {
      // Если пользователь уже в комнате или приглашён, авторизация через allow-правила не нужна.
      if (!caller_in_room && !caller_invited) {
        const auto auth_it = event.content().find(
            std::string(pcp::api::EventContentFields::AUTHORISING_USER));
        if (auth_it == event.content().end() || auth_it->is_null()) {
          throw pcp::api::AuthError(
              pcp::api::HttpStatus::FORBIDDEN,
              "Join event is missing authorising user.");
        }
        if (!auth_it->is_string()) {
          throw pcp::api::AuthError(
              pcp::api::HttpStatus::FORBIDDEN,
              "Join event has invalid authorising user.");
        }
        const std::string& authorising_user = auth_it->get_ref<const std::string&>();
        const auto member_event = find_auth_event(
            auth_events, pcp::api::EventTypes::Member, authorising_user);
        check_joined_room(member_event, authorising_user, event.room_id());

        const std::int64_t authorising_user_level =
            get_user_power_level(authorising_user, auth_events);
        if (authorising_user_level < invite_level) {
          throw pcp::api::AuthError(
              pcp::api::HttpStatus::FORBIDDEN,
              "Join event authorised by invalid server.");
        }
      }
    } else if (join_rule == pcp::api::JoinRules::INVITE ||
               (room_version.knock_join_rule &&
                join_rule == pcp::api::JoinRules::KNOCK) ||
               (room_version.knock_restricted_join_rule &&
                join_rule == pcp::api::JoinRules::KNOCK_RESTRICTED)) {
      if (!(caller_in_room || caller_invited)) {
        throw pcp::api::AuthError(
            pcp::api::HttpStatus::FORBIDDEN, "You are not invited to this room.");
      }
    } else {
      throw pcp::api::AuthError(
          pcp::api::HttpStatus::FORBIDDEN, "You are not allowed to join this room");
    }
  } else if (membership == pcp::api::Membership::LEAVE) {
    if (target_banned && user_level < ban_level) {
      throw pcp::api::UnstableSpecAuthError(
          pcp::api::HttpStatus::FORBIDDEN,
          "You cannot unban user " + target_user_id + ".",
          pcp::api::Codes::INSUFFICIENT_POWER);
    }
    if (target_user_id != event.sender()) {
      const std::int64_t kick_level = get_named_level(auth_events, "kick", 50);
      if (user_level < kick_level || user_level <= target_level) {
        throw pcp::api::UnstableSpecAuthError(
            pcp::api::HttpStatus::FORBIDDEN,
            "You cannot kick user " + target_user_id + ".",
            pcp::api::Codes::INSUFFICIENT_POWER);
      }
    }
  } else if (membership == pcp::api::Membership::BAN) {
    if (user_level < ban_level) {
      throw pcp::api::UnstableSpecAuthError(
          pcp::api::HttpStatus::FORBIDDEN,
          "You don't have permission to ban",
          pcp::api::Codes::INSUFFICIENT_POWER);
    }
    if (user_level <= target_level) {
      throw pcp::api::UnstableSpecAuthError(
          pcp::api::HttpStatus::FORBIDDEN,
          "You don't have permission to ban this user",
          pcp::api::Codes::INSUFFICIENT_POWER);
    }
  } else if (room_version.knock_join_rule && membership == pcp::api::Membership::KNOCK) {
    if (join_rule != pcp::api::JoinRules::KNOCK &&
        (!room_version.knock_restricted_join_rule ||
         join_rule != pcp::api::JoinRules::KNOCK_RESTRICTED)) {
      throw pcp::api::AuthError(
          pcp::api::HttpStatus::FORBIDDEN, "You don't have permission to knock");
    }
    if (target_user_id != event.sender()) {
      throw pcp::api::AuthError(
          pcp::api::HttpStatus::FORBIDDEN, "You cannot knock for other users");
    }
    if (target_in_room) {
      throw pcp::api::UnstableSpecAuthError(
          pcp::api::HttpStatus::FORBIDDEN,
          "You cannot knock on a room you are already in",
          pcp::api::Codes::ALREADY_JOINED);
    }
    if (caller_invited) {
      throw pcp::api::AuthError(
          pcp::api::HttpStatus::FORBIDDEN, "You are already invited to this room");
    }
    if (target_banned) {
      throw pcp::api::AuthError(
          pcp::api::HttpStatus::FORBIDDEN, "You are banned from this room");
    }
  } else {
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
        "Unknown membership " + membership);
  }
}

bool can_send_event(
    const pcp::events::EventBase& event,
    const AuthEventsMap& auth_events) {
  const auto& state_key = event.get_state_key();
  const auto power_levels_event = get_power_level_event(auth_events);

  const std::int64_t send_level =
      get_send_level(event.type(), state_key, power_levels_event);
  const std::int64_t user_level = get_user_power_level(event.sender(), auth_events);

  if (user_level < send_level) {
    throw pcp::api::UnstableSpecAuthError(
        pcp::api::HttpStatus::FORBIDDEN,
        "You don't have permission to post that to the room. user_level (" +
            std::to_string(user_level) + ") < send_level (" +
            std::to_string(send_level) + ")",
        pcp::api::Codes::INSUFFICIENT_POWER);
  }

  // Защита state_key, начинающихся с '@' (пользовательские ключи состояния и MSC3757).
  if (state_key.has_value() && state_key->starts_with('@') &&
      *state_key != event.sender()) {
    if (event.room_version().msc3757_enabled) {
      const std::size_t colon_idx = state_key->find(':', 1);
      if (colon_idx == std::string::npos) {
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::BAD_REQUEST,
            "State key neither equals a valid user ID, nor starts with one plus an underscore",
            pcp::api::Codes::BAD_JSON);
      }
      const std::size_t suffix_idx = state_key->find('_', colon_idx + 1);
      const std::string_view state_key_user_id =
          (suffix_idx != std::string::npos)
              ? std::string_view(*state_key).substr(0, suffix_idx)
              : std::string_view(*state_key);
      if (!pcp::types::UserID::is_valid(state_key_user_id)) {
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::BAD_REQUEST,
            "State key neither equals a valid user ID, nor starts with one plus an underscore",
            pcp::api::Codes::BAD_JSON);
      }
      if (state_key_user_id == event.sender() ||
          user_level > get_user_power_level(state_key_user_id, auth_events)) {
        return true;
      }
    }
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::FORBIDDEN, "You are not allowed to set others state");
  }

  return true;
}

bool check_redaction(
    const pcp::api::RoomVersion& room_version,
    const pcp::events::EventBase& event,
    const AuthEventsMap& auth_events) {
  const std::int64_t user_level = get_user_power_level(event.sender(), auth_events);
  const std::int64_t redact_level = get_named_level(auth_events, "redact", 50);

  if (user_level >= redact_level) {
    return false;
  }

  if (room_version.event_format == pcp::api::EventFormatVersions::ROOM_V1_V2) {
    const std::string redacter_domain = pcp::types::get_domain_from_id(event.event_id());
    const auto redacts_opt = event.redacts();
    if (!redacts_opt.has_value()) {
      return false;
    }
    const std::string redactee_domain = pcp::types::get_domain_from_id(*redacts_opt);
    if (redacter_domain == redactee_domain) {
      return true;
    }
  } else {
    event.internal_metadata().set_recheck_redaction(true);
    return true;
  }

  throw pcp::api::AuthError(
      pcp::api::HttpStatus::FORBIDDEN, "You don't have permission to redact events");
}

void check_power_levels(
    const pcp::api::RoomVersion& room_version,
    const pcp::events::EventBase& event,
    const AuthEventsMap& auth_events) {
  const pcp::Json& content = event.content();
  const pcp::Json empty_object = pcp::Json::object();

  const pcp::Json* user_list_ptr = &empty_object;
  if (content.is_object()) {
    if (const auto u_it = content.find("users"); u_it != content.end()) {
      if (!u_it->is_object()) {
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::BAD_REQUEST,
            u_it->dump() + " must be a dict wherein all the values are integers.");
      }
      user_list_ptr = &(*u_it);
    }
  }
  const pcp::Json& user_list = *user_list_ptr;

  // Валидация всех записей в content.users (корректный UserID и целочисленный уровень).
  for (auto it = user_list.begin(); it != user_list.end(); ++it) {
    try {
      (void)pcp::types::UserID::from_string(it.key());
    } catch (const std::exception&) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST, "Not a valid user_id: " + it.key());
    }

    if (!parse_power_level_int(it.value()).has_value()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Not a valid power level: " + it.value().dump());
    }
  }

  // MSC4289: создатель комнаты и additional_creators не имеют права появляться в content.users.
  if (room_version.msc4289_creator_power_enabled) {
    const auto create_event = find_auth_event(
        auth_events, pcp::api::EventTypes::Create, "");
    if (create_event == nullptr) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Cannot check power levels without a create event in auth_events");
    }
    if (user_list.contains(create_event->sender())) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Creator user " + create_event->sender() +
              " must not appear in content.users");
    }
    if (create_event->content().is_object()) {
      if (const auto ac_it = create_event->content().find(
              std::string(pcp::api::EventContentFields::ADDITIONAL_CREATORS));
          ac_it != create_event->content().end() && ac_it->is_array()) {
        for (const auto& elem : *ac_it) {
          if (elem.is_string() && user_list.contains(elem.get_ref<const std::string&>())) {
            throw pcp::api::SynapseError(
                pcp::api::HttpStatus::BAD_REQUEST,
                "Additional creators users must not appear in content.users");
          }
        }
      }
    }
  }

  // Room v10+: строгий запрет строковых и нецелочисленных значений уровней прав.
  if (event.type() == pcp::api::EventTypes::PowerLevels &&
      room_version.enforce_int_power_levels &&
      content.is_object()) {
    static const std::unordered_set<std::string_view> kScalarKeys = {
        "users_default", "events_default", "state_default",
        "ban",           "redact",         "kick",
        "invite",
    };
    static const std::unordered_set<std::string_view> kMapKeys = {
        "events",
        "notifications",
        "users",
    };

    for (auto it = content.begin(); it != content.end(); ++it) {
      const std::string_view k = it.key();
      const pcp::Json& v = it.value();
      if (kScalarKeys.contains(k)) {
        if (!is_strict_json_int(v)) {
          throw pcp::api::SynapseError(
              pcp::api::HttpStatus::BAD_REQUEST, v.dump() + " must be an integer.");
        }
      }
      if (kMapKeys.contains(k)) {
        bool all_ints = v.is_object();
        if (all_ints) {
          for (auto sub_it = v.begin(); sub_it != v.end(); ++sub_it) {
            if (!is_strict_json_int(sub_it.value())) {
              all_ints = false;
              break;
            }
          }
        }
        if (!all_ints) {
          throw pcp::api::SynapseError(
              pcp::api::HttpStatus::BAD_REQUEST,
              v.dump() + " must be a dict wherein all the values are integers.");
        }
      }
    }
  }

  if (!event.is_state()) {
    return;
  }

  const auto current_state = find_auth_event(
      auth_events, event.type(), event.require_state_key());
  if (current_state == nullptr) {
    return;
  }

  const std::int64_t user_level = get_user_power_level(event.sender(), auth_events);

  std::vector<std::pair<std::string, std::optional<std::string>>> levels_to_check = {
      {"users_default", std::nullopt},
      {"events_default", std::nullopt},
      {"state_default", std::nullopt},
      {"ban", std::nullopt},
      {"redact", std::nullopt},
      {"kick", std::nullopt},
      {"invite", std::nullopt},
  };

  const pcp::Json& old_state =
      current_state->content().is_object() ? current_state->content() : empty_object;
  const pcp::Json& new_state = content.is_object() ? content : empty_object;

  const auto get_sub_object = [&empty_object](
                                  const pcp::Json& parent,
                                  const std::string& field) -> const pcp::Json& {
    if (const auto it = parent.find(field); it != parent.end() && it->is_object()) {
      return *it;
    }
    return empty_object;
  };

  const auto append_union_keys = [&](const std::string& dir) {
    const pcp::Json& old_map = get_sub_object(old_state, dir);
    const pcp::Json& new_map = get_sub_object(new_state, dir);
    std::set<std::string> union_keys;
    for (auto it = old_map.begin(); it != old_map.end(); ++it) {
      union_keys.insert(it.key());
    }
    for (auto it = new_map.begin(); it != new_map.end(); ++it) {
      union_keys.insert(it.key());
    }
    for (const auto& k : union_keys) {
      levels_to_check.emplace_back(k, dir);
    }
  };

  append_union_keys("users");
  append_union_keys("events");

  // MSC2209 (v6+): проверяем изменения в ключе "notifications".
  if (room_version.limit_notifications_power_levels) {
    append_union_keys("notifications");
  }

  for (const auto& [level_to_check, dir] : levels_to_check) {
    const pcp::Json& old_loc =
        dir.has_value() ? get_sub_object(old_state, *dir) : old_state;
    const pcp::Json& new_loc =
        dir.has_value() ? get_sub_object(new_state, *dir) : new_state;

    std::optional<std::int64_t> old_level;
    if (const auto it = old_loc.find(level_to_check); it != old_loc.end()) {
      old_level = require_power_level_int(*it);
    }

    std::optional<std::int64_t> new_level;
    if (const auto it = new_loc.find(level_to_check); it != new_loc.end()) {
      new_level = require_power_level_int(*it);
    }

    if (new_level.has_value() && old_level.has_value() && *new_level == *old_level) {
      continue;
    }

    if (dir.has_value() && *dir == "users" && level_to_check != event.sender()) {
      if (old_level.has_value() && *old_level == user_level) {
        throw pcp::api::AuthError(
            pcp::api::HttpStatus::FORBIDDEN,
            "You don't have permission to remove ops level equal to your own");
      }
    }

    const bool old_level_too_big = old_level.has_value() && *old_level > user_level;
    const bool new_level_too_big = new_level.has_value() && *new_level > user_level;
    if (old_level_too_big || new_level_too_big) {
      throw pcp::api::AuthError(
          pcp::api::HttpStatus::FORBIDDEN,
          "You don't have permission to add ops level greater than your own");
    }
  }
}

// ============================================================================
// State-dependent правила авторизации и пакетная проверка
// ============================================================================

void check_state_dependent_auth_rules(
    const pcp::events::EventBase& event,
    const AuthEventsMap& auth_dict) {
  auto log = auth_logger();

  // Для m.room.create нет правил авторизации, зависящих от состояния.
  if (event.type() == pcp::api::EventTypes::Create) {
    if (log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
      log->debug("Allowing! " + event.repr());
    }
    return;
  }

  const auto create_event = find_auth_event(auth_dict, pcp::api::EventTypes::Create, "");
  if (create_event == nullptr) {
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Event " + event.event_id() + " is missing a create event in auth_events.");
  }

  // Проверка m.federate для отправителей с другого домена.
  const std::string creating_domain = pcp::types::get_domain_from_id(create_event->sender());
  const std::string originating_domain = pcp::types::get_domain_from_id(event.sender());
  if (creating_domain != originating_domain) {
    if (!can_federate(event, auth_dict)) {
      throw pcp::api::AuthError(
          pcp::api::HttpStatus::FORBIDDEN, "This room has been marked as unfederatable.");
    }
  }

  // 4. Особое правило для m.room.aliases (версии комнат V1..V5, до MSC2432).
  if (event.type() == pcp::api::EventTypes::Aliases &&
      event.room_version().special_case_aliases_auth) {
    check_aliases(event);
    if (log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
      log->debug("Allowing! " + event.repr());
    }
    return;
  }

  // 5. События членства m.room.member.
  if (event.type() == pcp::api::EventTypes::Member) {
    check_membership(event.room_version(), event, auth_dict);
    if (log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
      log->debug("Allowing! " + event.repr());
    }
    return;
  }

  // Для остальных событий отправитель обязан быть участником комнаты (join).
  check_event_sender_in_room(event, auth_dict);

  // Особый случай: m.room.third_party_invite разрешён всем, кто может приглашать.
  if (event.type() == pcp::api::EventTypes::ThirdPartyInvite) {
    check_third_party_invite(event, auth_dict);
    if (log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
      log->debug("Allowing! " + event.repr());
    }
    return;
  }

  (void)can_send_event(event, auth_dict);

  if (event.type() == pcp::api::EventTypes::PowerLevels) {
    check_power_levels(event.room_version(), event, auth_dict);
  }

  if (event.type() == pcp::api::EventTypes::Redaction) {
    (void)check_redaction(event.room_version(), event, auth_dict);
  }

  if (log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
    log->debug("Allowing! " + event.repr());
  }
}

void check_state_dependent_auth_rules(
    const pcp::events::EventBase& event,
    std::span<const pcp::events::EventPtr> auth_events) {
  if (event.type() == pcp::api::EventTypes::Create) {
    if (auto log = auth_logger(); log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
      log->debug("Allowing! " + event.repr());
    }
    return;
  }
  const AuthEventsMap auth_dict = build_auth_dict_from_events(auth_events);
  check_state_dependent_auth_rules(event, auth_dict);
}

void check_auth_rules_for_event(
    const EventSourceStore& store,
    const pcp::events::EventBase& event,
    const EventIdMap* batched_auth_events,
    const RejectionMap* batched_rejections) {
  check_state_independent_auth_rules(
      store, event, batched_auth_events, batched_rejections);

  if (event.type() == pcp::api::EventTypes::Create) {
    return;
  }

  const std::vector<std::string> auth_event_ids = event.auth_event_ids();
  std::vector<pcp::events::EventPtr> resolved_auth_events;
  resolved_auth_events.reserve(auth_event_ids.size());

  std::vector<std::string> missing_ids;
  for (const auto& ev_id : auth_event_ids) {
    if (batched_auth_events != nullptr) {
      if (const auto it = batched_auth_events->find(ev_id);
          it != batched_auth_events->end() && it->second != nullptr) {
        resolved_auth_events.push_back(it->second);
        continue;
      }
    }
    missing_ids.push_back(ev_id);
  }

  if (!missing_ids.empty()) {
    const EventIdMap fetched = store.get_events(
        missing_ids, EventRedactBehaviour::AsIs, false, true);
    for (const auto& ev_id : missing_ids) {
      if (const auto it = fetched.find(ev_id);
          it != fetched.end() && it->second != nullptr) {
        resolved_auth_events.push_back(it->second);
      }
    }
  }

  check_state_dependent_auth_rules(event, resolved_auth_events);
}

std::vector<EventAuthBatchResult> check_auth_rules_batch(
    const EventSourceStore& store,
    const std::vector<pcp::events::EventPtr>& events,
    bool validate_room_version,
    const EventIdMap* extra_batched_auth_events,
    const RejectionMap* initial_rejections) {
  EventIdMap batched_auth_events;
  if (extra_batched_auth_events != nullptr) {
    batched_auth_events = *extra_batched_auth_events;
  }
  batched_auth_events.reserve(batched_auth_events.size() + events.size());

  RejectionMap batched_rejections;
  if (initial_rejections != nullptr) {
    batched_rejections = *initial_rejections;
  }

  for (const auto& [id, ev] : batched_auth_events) {
    if (ev != nullptr && ev->rejected_reason().has_value() &&
        !batched_rejections.contains(id)) {
      batched_rejections.emplace(id, *ev->rejected_reason());
    }
  }

  for (const auto& ev : events) {
    if (ev == nullptr) {
      continue;
    }
    batched_auth_events[ev->event_id()] = ev;
    if (ev->rejected_reason().has_value() && !batched_rejections.contains(ev->event_id())) {
      batched_rejections.emplace(ev->event_id(), *ev->rejected_reason());
    }
  }

  std::vector<EventAuthBatchResult> results;
  results.reserve(events.size());

  for (const auto& ev : events) {
    if (ev == nullptr) {
      results.push_back(EventAuthBatchResult{
          .event_id = {},
          .accepted = false,
          .rejection_reason = std::string(pcp::api::RejectedReason::AUTH_ERROR),
          .error_message = std::string("Null event pointer in auth batch"),
      });
      continue;
    }

    try {
      if (validate_room_version) {
        validate_event_for_room_version(*ev);
      }
      check_auth_rules_for_event(store, *ev, &batched_auth_events, &batched_rejections);
      results.push_back(EventAuthBatchResult{
          .event_id = ev->event_id(),
          .accepted = true,
          .rejection_reason = std::nullopt,
          .error_message = std::nullopt,
      });
    } catch (const pcp::api::EventSizeError& err) {
      const std::string reason(pcp::api::RejectedReason::OVERSIZED_EVENT);
      batched_rejections[ev->event_id()] = reason;
      results.push_back(EventAuthBatchResult{
          .event_id = ev->event_id(),
          .accepted = false,
          .rejection_reason = reason,
          .error_message = std::string(err.what()),
      });
    } catch (const pcp::api::SynapseError& err) {
      const std::string reason(pcp::api::RejectedReason::AUTH_ERROR);
      batched_rejections[ev->event_id()] = reason;
      results.push_back(EventAuthBatchResult{
          .event_id = ev->event_id(),
          .accepted = false,
          .rejection_reason = reason,
          .error_message = std::string(err.what()),
      });
    }
  }

  return results;
}

// ============================================================================
// Вычисление уровней прав (power levels)
// ============================================================================

pcp::events::EventPtr get_power_level_event(const AuthEventsMap& auth_events) {
  return find_auth_event(auth_events, pcp::api::EventTypes::PowerLevels, "");
}

std::int64_t get_user_power_level(
    std::string_view user_id,
    const AuthEventsMap& auth_events) {
  const auto create_event = find_auth_event(auth_events, pcp::api::EventTypes::Create, "");
  if (create_event == nullptr) {
    throw std::logic_error(
        "A create event in the auth events chain is required to calculate user power "
        "level correctly, but was not found. This indicates a bug");
  }

  // MSC4289 (HydraV11 / v12+): создатели комнаты всегда имеют CREATOR_POWER_LEVEL (2^53).
  if (create_event->room_version().msc4289_creator_power_enabled) {
    if (pcp::events::is_creator(*create_event, user_id)) {
      return pcp::api::CREATOR_POWER_LEVEL;
    }
  }

  const auto power_level_event = get_power_level_event(auth_events);
  if (power_level_event != nullptr) {
    const pcp::Json& content = power_level_event->content();
    const pcp::Json* level_ptr = nullptr;
    if (content.is_object()) {
      if (const auto users_it = content.find("users");
          users_it != content.end() && users_it->is_object()) {
        if (const auto user_it = users_it->find(std::string(user_id));
            user_it != users_it->end() && !user_it->is_null()) {
          level_ptr = &(*user_it);
        }
      }
      if (level_ptr == nullptr) {
        if (const auto def_it = content.find("users_default");
            def_it != content.end() && !def_it->is_null()) {
          level_ptr = &(*def_it);
        }
      }
    }

    if (level_ptr == nullptr) {
      return 0;
    }
    return require_power_level_int(*level_ptr);
  }

  // Если события m.room.power_levels ещё нет: создатель получает 100, остальные — 0.
  std::optional<std::string> creator;
  if (create_event->room_version().implicit_room_creator) {
    creator = create_event->sender();
  } else if (create_event->content().is_object()) {
    if (const auto c_it = create_event->content().find(
            std::string(pcp::api::EventContentFields::ROOM_CREATOR));
        c_it != create_event->content().end() && c_it->is_string()) {
      creator = c_it->get<std::string>();
    }
  }
  if (creator.has_value() && *creator == user_id) {
    return 100;
  }
  return 0;
}

std::int64_t get_named_level(
    const AuthEventsMap& auth_events,
    std::string_view name,
    std::int64_t default_level) {
  const auto power_level_event = get_power_level_event(auth_events);
  if (power_level_event == nullptr || !power_level_event->content().is_object()) {
    return default_level;
  }

  const auto it = power_level_event->content().find(std::string(name));
  if (it == power_level_event->content().end() || it->is_null()) {
    return default_level;
  }
  return require_power_level_int(*it);
}

std::int64_t get_send_level(
    std::string_view etype,
    const std::optional<std::string>& state_key,
    const pcp::events::EventPtr& power_levels_event) {
  if (power_levels_event == nullptr || !power_levels_event->content().is_object()) {
    return state_key.has_value() ? 50 : 0;
  }

  const pcp::Json& content = power_levels_event->content();
  const pcp::Json* send_level_ptr = nullptr;

  if (const auto events_it = content.find("events");
      events_it != content.end() && events_it->is_object()) {
    if (const auto et_it = events_it->find(std::string(etype));
        et_it != events_it->end() && !et_it->is_null()) {
      send_level_ptr = &(*et_it);
    }
  }

  if (send_level_ptr == nullptr) {
    if (state_key.has_value()) {
      if (const auto sd_it = content.find("state_default");
          sd_it != content.end() && !sd_it->is_null()) {
        send_level_ptr = &(*sd_it);
      } else {
        return 50;
      }
    } else {
      if (const auto ed_it = content.find("events_default");
          ed_it != content.end() && !ed_it->is_null()) {
        send_level_ptr = &(*ed_it);
      } else {
        return 0;
      }
    }
  }

  return require_power_level_int(*send_level_ptr);
}

}  // namespace pcp
