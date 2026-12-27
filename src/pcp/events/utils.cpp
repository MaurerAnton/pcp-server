#include "pcp/events/utils.hpp"

#include "pcp/config/homeserver.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/clock.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <limits>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::events {

namespace {

// Поле верхнего уровня `user_id`, копируемое из `sender` в клиентском формате v1.
inline constexpr std::string_view kUserIdField = "user_id";

// Ключи, удаляемые клиентским форматом v2 (V2_DROP_KEYS из serialize.rs).
inline constexpr std::array<std::string_view, 7> kV2DropKeys = {
    event_field::AUTH_EVENTS,
    event_field::PREV_EVENTS,
    event_field::HASHES,
    event_field::SIGNATURES,
    event_field::DEPTH,
    event_field::ORIGIN,
    event_field::PREV_STATE,
};

// Ключи, копируемые из `unsigned` на верхний уровень клиентским форматом v1 (V1_COPY_KEYS).
inline constexpr std::array<std::string_view, 6> kV1CopyKeys = {
    unsigned_field::AGE,
    unsigned_field::REDACTED_BECAUSE,
    unsigned_field::REPLACES_STATE,
    unsigned_field::PREV_CONTENT,
    unsigned_field::INVITE_ROOM_STATE,
    unsigned_field::KNOCK_ROOM_STATE,
};

// Безопасное вычитание двух int64_t без знакового переполнения.
bool safe_sub_i64(std::int64_t lhs, std::int64_t rhs, std::int64_t& out) noexcept {
  if ((rhs < 0 && lhs > std::numeric_limits<std::int64_t>::max() + rhs) ||
      (rhs > 0 && lhs < std::numeric_limits<std::int64_t>::min() + rhs)) {
    return false;
  }
  out = lhs - rhs;
  return true;
}

// Возвращает изменяемую ссылку на map[key], создавая пустой объект при отсутствии.
// Выбрасывает std::invalid_argument, если существующее значение не является JSON-объектом.
pcp::Json& object_entry_mut(pcp::Json& map, std::string_view key) {
  if (!map.is_object()) {
    throw std::invalid_argument(
        "Expected a JSON object when accessing key '" + std::string(key) + "'");
  }
  const std::string key_str(key);
  auto it = map.find(key_str);
  if (it == map.end()) {
    auto inserted_it = map.emplace(key_str, pcp::Json::object()).first;
    return inserted_it.value();
  }
  if (!it->is_object()) {
    throw std::invalid_argument("Expected an object for key '" + key_str + "'");
  }
  return *it;
}

pcp::Json& unsigned_mut(pcp::Json& map) {
  return object_entry_mut(map, event_field::UNSIGNED);
}

// Снимает экранирование пути поля: `\\` -> `\`, `\.` -> `.`; прочие `\x` остаются без изменений.
std::string unescape_field_segment(std::string_view segment) {
  std::string out;
  out.reserve(segment.size());
  for (std::size_t i = 0; i < segment.size(); ++i) {
    if (segment[i] == '\\' && i + 1 < segment.size() &&
        (segment[i + 1] == '\\' || segment[i + 1] == '.')) {
      out.push_back(segment[i + 1]);
      ++i;
    } else {
      out.push_back(segment[i]);
    }
  }
  return out;
}

// Копирует одиночный (возможно вложенный) путь ключей из src в dst.
void copy_field(
    const pcp::Json& src, pcp::Json& dst, const std::vector<std::string>& field) {
  if (field.empty()) {
    return;
  }
  if (field.size() == 1) {
    const auto it = src.find(field[0]);
    if (it != src.end()) {
      dst[field[0]] = *it;
    }
    return;
  }

  // Спускаемся по родительским ключам в src.
  const pcp::Json* sub = &src;
  for (std::size_t i = 0; i + 1 < field.size(); ++i) {
    const auto it = sub->find(field[i]);
    if (it == sub->end() || !it->is_object()) {
      return;
    }
    sub = &(*it);
  }

  const std::string& key_to_move = field.back();
  const auto val_it = sub->find(key_to_move);
  if (val_it == sub->end()) {
    return;
  }
  pcp::Json value = *val_it;

  // Создаём промежуточные объекты в dst по мере необходимости.
  pcp::Json* out = &dst;
  for (std::size_t i = 0; i + 1 < field.size(); ++i) {
    out = &object_entry_mut(*out, field[i]);
  }
  (*out)[key_to_move] = std::move(value);
}

void format_for_client_v2_inplace(pcp::Json& d) {
  if (!d.is_object()) {
    return;
  }
  for (const std::string_view key : kV2DropKeys) {
    d.erase(std::string(key));
  }
}

// Сериализует одиночное событие в клиентский JSON без рекурсии в редакции и агрегации
// (перевод rust/src/events/serialize.rs::serialize_event_value).
std::optional<pcp::Json> serialize_event_value(
    const EventBase& event,
    std::int64_t time_now_ms,
    const SerializeEventConfig& config,
    std::optional<std::string_view> membership,
    const SerializeEventFilter* filter) {
  pcp::Json d = event.get_dict();
  if (!d.is_object()) {
    throw std::invalid_argument("event did not serialize to a JSON object");
  }

  // Всегда включаем event_id в клиентское представление события (для комнат v3+ его нет в PDU).
  d[std::string(event_field::EVENT_ID)] = event.event_id();

  // Заменяем age_ts на age = time_now_ms - age_ts, если age_ts представимо как int64_t.
  {
    pcp::Json& unsigned_obj = unsigned_mut(d);
    if (const auto age_ts = event.unsigned_data().age_ts(); age_ts.has_value()) {
      std::int64_t age = 0;
      if (safe_sub_i64(time_now_ms, *age_ts, age)) {
        unsigned_obj[std::string(unsigned_field::AGE)] = age;
        unsigned_obj.erase(std::string(unsigned_field::AGE_TS));
      }
    }
  }

  // Включаем transaction_id и delay_id в unsigned, если событие отправлено тем же пользователем/сессией.
  if (config.requester.has_value() && config.requester->user_id == event.sender()) {
    const auto& requester = *config.requester;
    if (const auto txn_id = event.internal_metadata().txn_id(); txn_id.has_value()) {
      if (const auto event_device_id = event.internal_metadata().device_id();
          event_device_id.has_value()) {
        if (requester.device_id.has_value() && *event_device_id == *requester.device_id) {
          unsigned_mut(d)[std::string(unsigned_field::TRANSACTION_ID)] = *txn_id;
        }
      } else {
        // Для старых событий, appservice, гостей и admin API device_id не сохранён —
        // сверяем access_token_id или разрешаем для гостей и appservice.
        const auto event_token_id = event.internal_metadata().token_id();
        const bool token_matches = event_token_id.has_value() &&
                                   requester.access_token_id.has_value() &&
                                   (*event_token_id == *requester.access_token_id);
        if (token_matches || requester.is_guest || requester.app_service_id.has_value()) {
          unsigned_mut(d)[std::string(unsigned_field::TRANSACTION_ID)] = *txn_id;
        }
      }
    }

    if (const auto delay_id = event.internal_metadata().delay_id(); delay_id.has_value()) {
      unsigned_mut(d)[std::string(unsigned_field::DELAY_ID)] = *delay_id;
    }
  }

  // Удаляем invite_room_state / knock_room_state, если они не запрошены явно.
  if (!config.include_stripped_room_state) {
    pcp::Json& unsigned_obj = unsigned_mut(d);
    unsigned_obj.erase(std::string(unsigned_field::INVITE_ROOM_STATE));
    unsigned_obj.erase(std::string(unsigned_field::KNOCK_ROOM_STATE));
  }

  if (config.as_client_event) {
    apply_event_format(config.event_format, d);
  }

  // Для событий m.room.create в комнатах MSC4291 гарантируем наличие поля room_id.
  if (event.type() == event_type::M_ROOM_CREATE &&
      event.room_version().msc4291_room_ids_as_hashes) {
    d[std::string(event_field::ROOM_ID)] = event.room_id();
  }

  // Для m.room.redaction дублируем redacts между верхним уровнем и content ради совместимости клиентов.
  if (event.type() == event_type::M_ROOM_REDACTION) {
    if (const auto redacts = event.redacts_json();
        redacts.has_value() && !redacts->is_null()) {
      if (event.room_version().updated_redaction_rules) {
        d[std::string(redaction_field::REDACTS)] = *redacts;
      } else {
        object_entry_mut(d, event_field::CONTENT)[std::string(redaction_field::REDACTS)] =
            *redacts;
      }
    }
  }

  pcp::Json& unsigned_obj = unsigned_mut(d);
  if (config.include_admin_metadata) {
    if (event.internal_metadata().is_soft_failed()) {
      unsigned_obj[std::string(unsigned_field::SOFT_FAILED)] = true;
    }
    if (event.internal_metadata().policy_server_spammy()) {
      unsigned_obj[std::string(unsigned_field::POLICY_SERVER_SPAMMY)] = true;
    }
  }

  if (config.msc4354_enabled) {
    std::optional<std::int64_t> sticky_remaining_ms;
    if (const auto sticky_until = event.locally_sticky_until_ts(); sticky_until.has_value()) {
      std::int64_t remaining = 0;
      if (safe_sub_i64(*sticky_until, time_now_ms, remaining) && remaining > 0) {
        sticky_remaining_ms = remaining;
      }
    }
    if (sticky_remaining_ms.has_value()) {
      unsigned_obj[std::string(unsigned_field::STICKY_TTL)] = *sticky_remaining_ms;
    } else if (filter != nullptr && filter->sticky_only) {
      // Событие не является sticky или его срок закрепления истёк — отфильтровываем.
      return std::nullopt;
    }
  }

  if (membership.has_value()) {
    unsigned_obj[std::string(unsigned_field::MEMBERSHIP)] = std::string(*membership);
  }

  return d;
}

// Вкладывает агрегации события (m.reference, m.replace, m.thread) в unsigned["m.relations"].
void inject_bundled_aggregations(
    std::int64_t time_now_ms,
    const SerializeEventConfig& config,
    const BundledAggregations& aggregation,
    pcp::Json& serialized_event,
    const BundledAggregationsMap* bundle_aggregations,
    const RedactionMap* redaction_map,
    const UnsignedAdditionsMap* unsigned_additions) {
  pcp::Json serialized_aggregations = pcp::Json::object();

  if (aggregation.references.has_value() && aggregation.references->is_object() &&
      !aggregation.references->empty()) {
    serialized_aggregations[std::string(relation_type::REFERENCE)] = *aggregation.references;
  }

  if (aggregation.replace != nullptr) {
    // По MSC3925 вкладываем полное событие редактирования (без собственных bundled aggregations).
    auto serialized_edit = serialize_event(
        *aggregation.replace,
        time_now_ms,
        config,
        std::nullopt,
        nullptr,
        redaction_map,
        unsigned_additions,
        nullptr);
    if (serialized_edit.has_value()) {
      serialized_aggregations[std::string(relation_type::REPLACE)] =
          std::move(*serialized_edit);
    }
  }

  if (aggregation.thread.has_value() && aggregation.thread->latest_event != nullptr) {
    const auto& thread = *aggregation.thread;
    // Последнее событие треда сериализуется с той же картой агрегаций (допускает рекурсию).
    auto serialized_latest = serialize_event(
        *thread.latest_event,
        time_now_ms,
        config,
        std::nullopt,
        bundle_aggregations,
        redaction_map,
        unsigned_additions,
        nullptr);
    if (serialized_latest.has_value()) {
      pcp::Json thread_summary = pcp::Json::object();
      thread_summary["latest_event"] = std::move(*serialized_latest);
      thread_summary["count"] = thread.count;
      thread_summary["current_user_participated"] = thread.current_user_participated;
      serialized_aggregations[std::string(relation_type::THREAD)] =
          std::move(thread_summary);
    }
  }

  if (!serialized_aggregations.empty()) {
    pcp::Json& unsigned_obj = unsigned_mut(serialized_event);
    pcp::Json& relations = object_entry_mut(unsigned_obj, unsigned_field::M_RELATIONS);
    for (auto it = serialized_aggregations.begin(); it != serialized_aggregations.end(); ++it) {
      relations[it.key()] = std::move(it.value());
    }
  }
}

// Разбирает десятичное целое число из строки с поведением, аналогичным Python int(s, base=10).
std::optional<std::int64_t> parse_base10_int(std::string_view raw) noexcept {
  while (!raw.empty() && std::isspace(static_cast<unsigned char>(raw.front())) != 0) {
    raw.remove_prefix(1);
  }
  while (!raw.empty() && std::isspace(static_cast<unsigned char>(raw.back())) != 0) {
    raw.remove_suffix(1);
  }
  if (raw.empty()) {
    return std::nullopt;
  }

  // std::from_chars не принимает ведущий '+', поэтому обрабатываем его явно.
  if (raw.front() == '+') {
    raw.remove_prefix(1);
    if (raw.empty() || !std::isdigit(static_cast<unsigned char>(raw.front()))) {
      return std::nullopt;
    }
  }

  std::int64_t value = 0;
  const char* begin = raw.data();
  const char* end = raw.data() + raw.size();
  const auto [ptr, ec] = std::from_chars(begin, end, value, 10);
  if (ec != std::errc{} || ptr != end) {
    return std::nullopt;
  }
  return value;
}

// Преобразует элемент power_levels в int64_t (принимает строгий int или десятичную строку).
void copy_power_level_value_as_integer(
    const pcp::Json& old_value, pcp::Json& target, const std::string& key) {
  if (old_value.is_number_integer()) {
    if (old_value.is_number_unsigned()) {
      const auto u = old_value.get<std::uint64_t>();
      if (u <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
        target[key] = static_cast<std::int64_t>(u);
        return;
      }
      throw std::invalid_argument(
          "Invalid power_levels value for " + key + ": " + old_value.dump());
    }
    target[key] = old_value.get<std::int64_t>();
    return;
  }

  if (old_value.is_string()) {
    const auto parsed = parse_base10_int(old_value.get_ref<const std::string&>());
    if (parsed.has_value()) {
      target[key] = *parsed;
      return;
    }
  }

  throw std::invalid_argument(
      "Invalid power_levels value for " + key + ": " + old_value.dump());
}

}  // namespace

// ============================================================================
// Редакция (pruning) и клонирование событий
// ============================================================================

MutableEventPtr prune_event(const EventPtr& event) {
  if (!event) {
    throw std::invalid_argument("prune_event called with null event");
  }
  return prune_event(*event);
}

MutableEventPtr clone_event(const EventPtr& event) {
  if (!event) {
    throw std::invalid_argument("clone_event called with null event");
  }
  return clone_event(*event);
}

pcp::Json prune_event_dict(
    const api::RoomVersion& room_version, const pcp::Json& event_dict) {
  if (!event_dict.is_object()) {
    throw std::invalid_argument("Event is not a JSON object");
  }

  std::set<std::string_view> allowed_keys = {
      event_field::EVENT_ID,
      event_field::SENDER,
      event_field::ROOM_ID,
      event_field::HASHES,
      event_field::SIGNATURES,
      event_field::CONTENT,
      event_field::TYPE,
      event_field::STATE_KEY,
      event_field::DEPTH,
      event_field::PREV_EVENTS,
      event_field::ORIGIN_SERVER_TS,
  };

  // Ранние версии комнат (до v11 / MSC3820 updated_redaction_rules) сохраняли
  // дополнительные ключи верхнего уровня: prev_state, membership, origin.
  if (!room_version.updated_redaction_rules) {
    allowed_keys.insert(event_field::PREV_STATE);
    allowed_keys.insert(event_field::MEMBERSHIP);
    allowed_keys.insert(event_field::ORIGIN);
  }

  // Версии комнат с MSC4242 State DAGs используют prev_state_events вместо auth_events.
  if (room_version.msc4242_state_dags) {
    allowed_keys.insert(event_field::PREV_STATE_EVENTS);
  } else {
    allowed_keys.insert(event_field::AUTH_EVENTS);
  }

  const auto type_it = event_dict.find(std::string(event_field::TYPE));
  if (type_it == event_dict.end()) {
    throw std::invalid_argument("Missing type field in json");
  }
  if (!type_it->is_string()) {
    throw std::invalid_argument("type field is not a string");
  }
  const std::string_view ev_type = type_it->get_ref<const std::string&>();

  const auto content_it = event_dict.find(std::string(event_field::CONTENT));
  if (content_it == event_dict.end()) {
    throw std::invalid_argument("Missing content field in json");
  }
  const pcp::Json& event_content = *content_it;

  pcp::Json new_content = pcp::Json::object();
  const auto add_content_field = [&event_content, &new_content](std::string_view field) {
    if (!event_content.is_object()) {
      return;
    }
    const std::string key(field);
    if (const auto it = event_content.find(key); it != event_content.end()) {
      new_content[key] = *it;
    }
  };

  if (ev_type == event_type::M_ROOM_MEMBER) {
    add_content_field(membership_field::MEMBERSHIP);
    if (room_version.restricted_join_rule_fix) {
      add_content_field(membership_field::JOIN_AUTHORISED_VIA_USERS_SERVER);
    }
    if (room_version.updated_redaction_rules && event_content.is_object()) {
      // MSC2176 / v11+: сохраняем поле `signed` внутри `third_party_invite`.
      if (const auto tpi_it =
              event_content.find(std::string(membership_field::THIRD_PARTY_INVITE));
          tpi_it != event_content.end() && tpi_it->is_object()) {
        pcp::Json new_tpi = pcp::Json::object();
        if (const auto signed_it = tpi_it->find(std::string(membership_field::SIGNED));
            signed_it != tpi_it->end()) {
          new_tpi[std::string(membership_field::SIGNED)] = *signed_it;
        }
        new_content[std::string(membership_field::THIRD_PARTY_INVITE)] = std::move(new_tpi);
      }
    }
  } else if (ev_type == event_type::M_ROOM_CREATE) {
    if (room_version.updated_redaction_rules && event_content.is_object()) {
      // По правилам MSC2176 / MSC3820 содержимое m.room.create не редактируется.
      for (auto it = event_content.begin(); it != event_content.end(); ++it) {
        new_content[it.key()] = it.value();
      }
    }
    if (!room_version.implicit_room_creator) {
      // В комнатах v1..v10 поле creator сохраняется.
      add_content_field(create_field::CREATOR);
    }
    if (room_version.msc4291_room_ids_as_hashes) {
      // В комнатах MSC4291 / HydraV11 / v12 у m.room.create нет поля room_id.
      allowed_keys.erase(event_field::ROOM_ID);
    }
  } else if (ev_type == event_type::M_ROOM_JOIN_RULES) {
    add_content_field(join_rules_field::JOIN_RULE);
    if (room_version.restricted_join_rule) {
      add_content_field(join_rules_field::ALLOW);
    }
  } else if (ev_type == event_type::M_ROOM_POWER_LEVELS) {
    add_content_field(power_levels_field::USERS);
    add_content_field(power_levels_field::USERS_DEFAULT);
    add_content_field(power_levels_field::EVENTS);
    add_content_field(power_levels_field::EVENTS_DEFAULT);
    add_content_field(power_levels_field::STATE_DEFAULT);
    add_content_field(power_levels_field::BAN);
    add_content_field(power_levels_field::KICK);
    add_content_field(power_levels_field::REDACT);
    if (room_version.updated_redaction_rules) {
      add_content_field(power_levels_field::INVITE);
    }
  } else if (ev_type == event_type::M_ROOM_ALIASES && room_version.special_case_aliases_auth) {
    add_content_field(aliases_field::ALIASES);
  } else if (ev_type == event_type::M_ROOM_HISTORY_VISIBILITY) {
    add_content_field(history_visibility_field::HISTORY_VISIBILITY);
  } else if (ev_type == event_type::M_ROOM_REDACTION && room_version.updated_redaction_rules) {
    add_content_field(redaction_field::REDACTS);
  }

  pcp::Json allowed_fields = pcp::Json::object();
  for (auto it = event_dict.begin(); it != event_dict.end(); ++it) {
    if (allowed_keys.contains(it.key())) {
      allowed_fields[it.key()] = it.value();
    }
  }

  // MSC3389: сохраняем rel_type и event_id внутри content["m.relates_to"].
  if (room_version.msc3389_relation_redactions && event_content.is_object()) {
    if (const auto rel_it = event_content.find(std::string(event_field::M_RELATES_TO));
        rel_it != event_content.end() && rel_it->is_object()) {
      pcp::Json new_relates_to = pcp::Json::object();
      for (const std::string_view field :
           {std::string_view("rel_type"), std::string_view("event_id")}) {
        const std::string key(field);
        if (const auto it = rel_it->find(key); it != rel_it->end()) {
          new_relates_to[key] = *it;
        }
      }
      if (!new_relates_to.empty()) {
        new_content[std::string(event_field::M_RELATES_TO)] = std::move(new_relates_to);
      }
    }
  }

  allowed_fields[std::string(event_field::CONTENT)] = std::move(new_content);

  // Копируем разрешённые ключи unsigned (age_ts и replaces_state).
  if (const auto uns_it = event_dict.find(std::string(event_field::UNSIGNED));
      uns_it != event_dict.end()) {
    pcp::Json new_unsigned = pcp::Json::object();
    if (uns_it->is_object()) {
      for (const std::string_view key_sv :
           {unsigned_field::AGE_TS, event_field::REPLACES_STATE}) {
        const std::string key(key_sv);
        if (const auto it = uns_it->find(key); it != uns_it->end()) {
          new_unsigned[key] = *it;
        }
      }
    }
    allowed_fields[std::string(event_field::UNSIGNED)] = std::move(new_unsigned);
  }

  return allowed_fields;
}

pcp::Json redact(const pcp::Json& event_dict, const api::RoomVersion& room_version) {
  return prune_event_dict(room_version, event_dict);
}

// ============================================================================
// EventFormat и FilteredEvent
// ============================================================================

std::string_view event_format_to_string(EventFormat format) noexcept {
  switch (format) {
    case EventFormat::Raw:
      return "federation";
    case EventFormat::ClientV1:
      return "client_v1";
    case EventFormat::ClientV2:
      return "client_v2";
    case EventFormat::ClientV2WithoutRoomId:
      return "client_v2_without_room_id";
  }
  return "client_v1";
}

std::optional<EventFormat> event_format_from_string(std::string_view value) noexcept {
  if (value == "federation" || value == "raw") {
    return EventFormat::Raw;
  }
  if (value == "client_v1") {
    return EventFormat::ClientV1;
  }
  if (value == "client_v2" || value == "client") {
    return EventFormat::ClientV2;
  }
  if (value == "client_v2_without_room_id") {
    return EventFormat::ClientV2WithoutRoomId;
  }
  return std::nullopt;
}

FilteredEvent FilteredEvent::state(EventPtr event) {
  if (!event) {
    throw std::invalid_argument("FilteredEvent::state() called with null event");
  }
  if (!event->is_state()) {
    throw std::invalid_argument(
        "FilteredEvent.state() called with non-state event " + event->event_id());
  }
  return FilteredEvent(std::move(event), std::nullopt);
}

FilteredEvent FilteredEvent::admin_override(EventPtr event) {
  if (!event) {
    throw std::invalid_argument("FilteredEvent::admin_override() called with null event");
  }
  return FilteredEvent(std::move(event), std::nullopt);
}

// ============================================================================
// Преобразования клиентских форматов и фильтрация полей
// ============================================================================

void apply_event_format(EventFormat format, pcp::Json& event_dict) {
  if (!event_dict.is_object()) {
    return;
  }
  switch (format) {
    case EventFormat::Raw:
      return;
    case EventFormat::ClientV2:
      format_for_client_v2_inplace(event_dict);
      return;
    case EventFormat::ClientV2WithoutRoomId:
      format_for_client_v2_inplace(event_dict);
      event_dict.erase(std::string(event_field::ROOM_ID));
      return;
    case EventFormat::ClientV1: {
      format_for_client_v2_inplace(event_dict);

      if (const auto sender_it = event_dict.find(std::string(event_field::SENDER));
          sender_it != event_dict.end() && !sender_it->is_null()) {
        pcp::Json sender_val = *sender_it;
        event_dict[std::string(kUserIdField)] = std::move(sender_val);
      }

      std::vector<std::pair<std::string, pcp::Json>> to_copy;
      if (const auto uns_it = event_dict.find(std::string(event_field::UNSIGNED));
          uns_it != event_dict.end() && uns_it->is_object()) {
        for (const std::string_view key : kV1CopyKeys) {
          const std::string key_str(key);
          if (const auto it = uns_it->find(key_str); it != uns_it->end()) {
            to_copy.emplace_back(key_str, *it);
          }
        }
      }
      for (auto& [key, value] : to_copy) {
        event_dict[std::move(key)] = std::move(value);
      }
      return;
    }
  }
}

pcp::Json format_event_raw(pcp::Json event_dict) {
  return event_dict;
}

pcp::Json format_event_for_client_v1(pcp::Json event_dict) {
  if (!event_dict.is_object()) {
    throw std::invalid_argument("format_event_for_client_v1 expects a JSON object");
  }
  event_dict = format_event_for_client_v2(std::move(event_dict));

  if (const auto sender_it = event_dict.find(std::string(event_field::SENDER));
      sender_it != event_dict.end() && !sender_it->is_null()) {
    pcp::Json sender_val = *sender_it;
    event_dict[std::string(kUserIdField)] = std::move(sender_val);
  }

  // Точное соответствие Python/Rust: отсутствие ключа `unsigned` вызывает исключение.
  const auto uns_it = event_dict.find(std::string(event_field::UNSIGNED));
  if (uns_it == event_dict.end()) {
    throw std::out_of_range("Missing required key 'unsigned'");
  }
  if (!uns_it->is_object()) {
    throw std::invalid_argument("Expected 'unsigned' to be a JSON object");
  }

  std::vector<std::pair<std::string, pcp::Json>> to_copy;
  for (const std::string_view key : kV1CopyKeys) {
    const std::string key_str(key);
    if (const auto it = uns_it->find(key_str); it != uns_it->end()) {
      to_copy.emplace_back(key_str, *it);
    }
  }
  for (auto& [key, value] : to_copy) {
    event_dict[std::move(key)] = std::move(value);
  }
  return event_dict;
}

pcp::Json format_event_for_client_v2(pcp::Json event_dict) {
  if (!event_dict.is_object()) {
    throw std::invalid_argument("format_event_for_client_v2 expects a JSON object");
  }
  format_for_client_v2_inplace(event_dict);
  return event_dict;
}

pcp::Json format_event_for_client_v2_without_room_id(pcp::Json event_dict) {
  event_dict = format_event_for_client_v2(std::move(event_dict));
  event_dict.erase(std::string(event_field::ROOM_ID));
  return event_dict;
}

std::vector<std::string> split_field(std::string_view field) {
  std::vector<std::string> result;
  std::size_t prev_start = 0;

  for (std::size_t i = 0; i < field.size(); ++i) {
    if (field[i] != '.') {
      continue;
    }
    // Подсчитываем серию обратных слешей непосредственно перед точкой:
    // точка экранирована тогда и только тогда, когда их количество нечётно.
    std::size_t backslashes = 0;
    std::size_t j = i;
    while (j > 0 && field[j - 1] == '\\') {
      ++backslashes;
      --j;
    }
    if (backslashes % 2 == 0) {
      result.push_back(unescape_field_segment(field.substr(prev_start, i - prev_start)));
      prev_start = i + 1;
    }
  }

  result.push_back(unescape_field_segment(field.substr(prev_start)));
  return result;
}

pcp::Json only_fields(
    const pcp::Json& dictionary, const std::vector<std::string>& fields) {
  if (!dictionary.is_object()) {
    throw std::invalid_argument("only_fields expects a JSON object");
  }
  pcp::Json output = pcp::Json::object();
  for (const auto& field : fields) {
    copy_field(dictionary, output, split_field(field));
  }
  return output;
}

// ============================================================================
// Синхронное ядро клиентской сериализации
// ============================================================================

std::optional<pcp::Json> serialize_event(
    const EventBase& event,
    std::int64_t time_now_ms,
    const SerializeEventConfig& config,
    std::optional<std::string_view> membership,
    const BundledAggregationsMap* bundle_aggregations,
    const RedactionMap* redaction_map,
    const UnsignedAdditionsMap* unsigned_additions,
    const SerializeEventFilter* filter) {
  auto serialized_opt =
      serialize_event_value(event, time_now_ms, config, membership, filter);
  if (!serialized_opt.has_value()) {
    return std::nullopt;
  }
  pcp::Json serialized = std::move(*serialized_opt);

  // Если событие отредактировано, добавляем redacted_by и redacted_because в unsigned.
  if (const auto redacted_by = event.internal_metadata().redacted_by();
      redacted_by.has_value()) {
    unsigned_mut(serialized)[std::string(unsigned_field::REDACTED_BY)] = *redacted_by;

    if (redaction_map != nullptr) {
      if (const auto red_it = redaction_map->find(*redacted_by);
          red_it != redaction_map->end() && red_it->second != nullptr) {
        auto serialized_redaction_opt = serialize_event_value(
            *red_it->second, time_now_ms, config, std::nullopt, nullptr);
        if (serialized_redaction_opt.has_value()) {
          pcp::Json serialized_redaction = std::move(*serialized_redaction_opt);
          unsigned_mut(serialized)[std::string(unsigned_field::REDACTED_BECAUSE)] =
              serialized_redaction;
          // Клиентский формат v1 дублирует redacted_because на верхний уровень.
          if (config.as_client_event && config.event_format == EventFormat::ClientV1) {
            serialized[std::string(unsigned_field::REDACTED_BECAUSE)] =
                std::move(serialized_redaction);
          }
        }
      }
    }
  }

  // Подмешиваем дополнения из колбэков модулей, не перезаписывая существующие ключи unsigned.
  if (unsigned_additions != nullptr) {
    if (const auto add_it = unsigned_additions->find(event.event_id());
        add_it != unsigned_additions->end() && add_it->second.is_object()) {
      pcp::Json& unsigned_obj = unsigned_mut(serialized);
      for (auto it = add_it->second.begin(); it != add_it->second.end(); ++it) {
        if (!unsigned_obj.contains(it.key())) {
          unsigned_obj[it.key()] = it.value();
        }
      }
    }
  }

  // Оставляем только запрошенные клиентом поля (event_field_allowlist).
  if (config.event_field_allowlist.has_value() &&
      !config.event_field_allowlist->empty()) {
    serialized = only_fields(serialized, *config.event_field_allowlist);
  }

  // Вкладываем bundled aggregations уже после фильтрации полей (они возвращаются всегда).
  if (bundle_aggregations != nullptr) {
    if (const auto agg_it = bundle_aggregations->find(event.event_id());
        agg_it != bundle_aggregations->end()) {
      inject_bundled_aggregations(
          time_now_ms,
          config,
          agg_it->second,
          serialized,
          bundle_aggregations,
          redaction_map,
          unsigned_additions);
    }
  }

  return serialized;
}

std::vector<std::optional<pcp::Json>> serialize_events(
    const std::vector<FilteredEvent>& events,
    std::int64_t time_now_ms,
    const SerializeEventConfig& config,
    const BundledAggregationsMap* bundle_aggregations,
    const RedactionMap* redaction_map,
    const UnsignedAdditionsMap* unsigned_additions,
    const SerializeEventFilter* filter) {
  std::vector<std::optional<pcp::Json>> result;
  result.reserve(events.size());
  for (const auto& item : events) {
    if (!item.event) {
      throw std::invalid_argument("serialize_events received FilteredEvent with null event");
    }
    const std::optional<std::string_view> membership_view =
        item.membership.has_value()
            ? std::optional<std::string_view>(*item.membership)
            : std::nullopt;
    result.push_back(serialize_event(
        *item.event,
        time_now_ms,
        config,
        membership_view,
        bundle_aggregations,
        redaction_map,
        unsigned_additions,
        filter));
  }
  return result;
}

pcp::Json serialize_synthetic_event(
    const pcp::Json& event, const SerializeEventConfig& config) {
  if (!event.is_object()) {
    throw std::invalid_argument("serialize_synthetic_event expects a JSON object");
  }
  pcp::Json d = event;
  if (config.as_client_event) {
    apply_event_format(config.event_format, d);
  }
  if (config.event_field_allowlist.has_value() &&
      !config.event_field_allowlist->empty()) {
    d = only_fields(d, *config.event_field_allowlist);
  }
  return d;
}

// ============================================================================
// EventClientSerializer
// ============================================================================

EventClientSerializer::EventClientSerializer(
    EventSerializerStoreInterface* store,
    EventSerializerAuthInterface* auth,
    bool msc4354_enabled,
    pcp::util::Clock* clock)
    : store_(store), auth_(auth), msc4354_enabled_(msc4354_enabled), clock_(clock) {}

EventClientSerializer::EventClientSerializer(
    EventSerializerStoreInterface* store,
    EventSerializerAuthInterface* auth,
    const config::HomeServerConfig& config,
    pcp::util::Clock* clock)
    : store_(store),
      auth_(auth),
      msc4354_enabled_(config.experimental.msc4354_enabled),
      clock_(clock) {}

SerializeEventConfig EventClientSerializer::create_config(
    bool as_client_event,
    EventFormat event_format,
    std::optional<types::Requester> requester,
    std::optional<std::vector<std::string>> event_field_allowlist,
    bool include_stripped_room_state,
    std::optional<bool> include_admin_metadata) const {
  bool resolved_admin_metadata = false;
  if (include_admin_metadata.has_value()) {
    resolved_admin_metadata = *include_admin_metadata;
  } else if (requester.has_value() && auth_ != nullptr) {
    resolved_admin_metadata = auth_->is_server_admin(*requester);
  }

  SerializeEventConfig cfg;
  cfg.as_client_event = as_client_event;
  cfg.event_format = event_format;
  cfg.requester = std::move(requester);
  cfg.event_field_allowlist = std::move(event_field_allowlist);
  cfg.include_stripped_room_state = include_stripped_room_state;
  cfg.include_admin_metadata = resolved_admin_metadata;
  cfg.msc4354_enabled = msc4354_enabled_;
  return cfg;
}

std::pair<RedactionMap, UnsignedAdditionsMap>
EventClientSerializer::prepare_serialization(
    const std::vector<FilteredEvent>& events,
    const BundledAggregationsMap* bundle_aggregations,
    const RedactionMap* redaction_map) const {
  // Собираем все дедуплицированные события: основные + вложенные replace и thread.latest_event.
  std::unordered_map<std::string, EventPtr> collected;
  collected.reserve(events.size());
  for (const auto& item : events) {
    if (item.event) {
      collected[item.event->event_id()] = item.event;
    }
  }
  if (bundle_aggregations != nullptr) {
    for (const auto& entry : *bundle_aggregations) {
      const auto& aggregation = entry.second;
      if (aggregation.replace != nullptr) {
        collected[aggregation.replace->event_id()] = aggregation.replace;
      }
      if (aggregation.thread.has_value() && aggregation.thread->latest_event != nullptr) {
        const auto& latest = aggregation.thread->latest_event;
        collected[latest->event_id()] = latest;
      }
    }
  }

  // Находим недостающие события редакций (redacted_by) и дозагружаем их из хранилища.
  std::unordered_set<std::string> redaction_ids_set;
  for (const auto& entry : collected) {
    const auto& collected_event = entry.second;
    if (const auto redacted_by = collected_event->internal_metadata().redacted_by();
        redacted_by.has_value()) {
      const bool already_present =
          redaction_map != nullptr && redaction_map->contains(*redacted_by);
      if (!already_present) {
        redaction_ids_set.insert(*redacted_by);
      }
    }
  }

  RedactionMap fetched_redaction_map;
  if (!redaction_ids_set.empty() && store_ != nullptr) {
    std::vector<std::string> ids_to_fetch(
        redaction_ids_set.begin(), redaction_ids_set.end());
    fetched_redaction_map = store_->get_events(ids_to_fetch);
  }

  // Переданные вызывающим кодом редакции имеют приоритет над загруженными.
  if (redaction_map != nullptr) {
    for (const auto& [k, v] : *redaction_map) {
      fetched_redaction_map[k] = v;
    }
  }

  // Вызываем зарегистрированные модульные колбэки один раз на каждый уникальный event_id.
  UnsignedAdditionsMap unsigned_additions;
  if (!add_extra_fields_to_unsigned_callbacks_.empty()) {
    for (const auto& [event_id, collected_event] : collected) {
      pcp::Json new_unsigned = pcp::Json::object();
      for (const auto& callback : add_extra_fields_to_unsigned_callbacks_) {
        if (!callback) {
          continue;
        }
        pcp::Json extra = callback(*collected_event);
        if (extra.is_object()) {
          for (auto it = extra.begin(); it != extra.end(); ++it) {
            new_unsigned[it.key()] = std::move(it.value());
          }
        }
      }
      if (!new_unsigned.empty()) {
        unsigned_additions.emplace(event_id, std::move(new_unsigned));
      }
    }
  }

  return {std::move(fetched_redaction_map), std::move(unsigned_additions)};
}

pcp::Json EventClientSerializer::serialize_event(
    const FilteredEvent& event,
    std::int64_t time_now,
    const std::optional<SerializeEventConfig>& config,
    const BundledAggregationsMap* bundle_aggregations,
    const RedactionMap* redaction_map) const {
  if (!event.event) {
    throw std::invalid_argument("EventClientSerializer::serialize_event called with null event");
  }
  const SerializeEventConfig effective_config =
      config.has_value() ? *config : create_config();

  std::vector<FilteredEvent> single_batch = {event};
  const auto [resolved_redactions, unsigned_additions] =
      prepare_serialization(single_batch, bundle_aggregations, redaction_map);

  auto serialized_list = pcp::events::serialize_events(
      single_batch,
      time_now,
      effective_config,
      bundle_aggregations,
      &resolved_redactions,
      &unsigned_additions,
      nullptr);

  if (serialized_list.empty() || !serialized_list[0].has_value()) {
    throw std::logic_error(
        "Unfiltered EventClientSerializer::serialize_event unexpectedly produced nullopt");
  }
  return std::move(*serialized_list[0]);
}

pcp::Json EventClientSerializer::serialize_event(
    const pcp::Json& raw_event,
    std::int64_t /*time_now*/,
    const std::optional<SerializeEventConfig>& /*config*/,
    const BundledAggregationsMap* /*bundle_aggregations*/,
    const RedactionMap* /*redaction_map*/) const {
  // Для legacy-путей вроде /events (presence и т.п.) возвращаем JSON как есть.
  return raw_event;
}

std::vector<pcp::Json> EventClientSerializer::serialize_events(
    const std::vector<SerializableEventItem>& events,
    std::int64_t time_now,
    const std::optional<SerializeEventConfig>& config,
    const BundledAggregationsMap* bundle_aggregations,
    const SerializeEventFilter* filter) const {
  auto trace_scope = pcp::logging::is_tracing_enabled()
                         ? pcp::logging::start_active_span("serialize_events")
                         : pcp::logging::Scope{};
  if (pcp::logging::is_tracing_enabled()) {
    pcp::logging::set_tag(
        std::string(pcp::logging::SynapseTags::FUNC_ARG_PREFIX) + "events.length",
        pcp::Json(events.size()));
  }

  const SerializeEventConfig effective_config =
      config.has_value() ? *config : create_config();

  std::vector<FilteredEvent> filtered_events;
  filtered_events.reserve(events.size());
  for (const auto& item : events) {
    if (const auto* fe = std::get_if<FilteredEvent>(&item)) {
      filtered_events.push_back(*fe);
    }
  }

  const auto [redaction_map, unsigned_additions] =
      prepare_serialization(filtered_events, bundle_aggregations);

  auto serialized_filtered = pcp::events::serialize_events(
      filtered_events,
      time_now,
      effective_config,
      bundle_aggregations,
      &redaction_map,
      &unsigned_additions,
      filter);

  // Восстанавливаем исходный порядок, пропуская отфильтрованные события и сохраняя raw JSON.
  std::vector<pcp::Json> output;
  output.reserve(events.size());
  std::size_t filtered_idx = 0;
  for (const auto& item : events) {
    if (std::holds_alternative<FilteredEvent>(item)) {
      if (serialized_filtered[filtered_idx].has_value()) {
        output.push_back(std::move(*serialized_filtered[filtered_idx]));
      }
      ++filtered_idx;
    } else {
      output.push_back(std::get<pcp::Json>(item));
    }
  }
  return output;
}

std::vector<pcp::Json> EventClientSerializer::serialize_events(
    const std::vector<FilteredEvent>& events,
    std::int64_t time_now,
    const std::optional<SerializeEventConfig>& config,
    const BundledAggregationsMap* bundle_aggregations,
    const SerializeEventFilter* filter) const {
  auto trace_scope = pcp::logging::is_tracing_enabled()
                         ? pcp::logging::start_active_span("serialize_events")
                         : pcp::logging::Scope{};
  if (pcp::logging::is_tracing_enabled()) {
    pcp::logging::set_tag(
        std::string(pcp::logging::SynapseTags::FUNC_ARG_PREFIX) + "events.length",
        pcp::Json(events.size()));
  }

  const SerializeEventConfig effective_config =
      config.has_value() ? *config : create_config();

  const auto [redaction_map, unsigned_additions] =
      prepare_serialization(events, bundle_aggregations);

  auto serialized = pcp::events::serialize_events(
      events,
      time_now,
      effective_config,
      bundle_aggregations,
      &redaction_map,
      &unsigned_additions,
      filter);

  std::vector<pcp::Json> output;
  output.reserve(serialized.size());
  for (auto& item : serialized) {
    if (item.has_value()) {
      output.push_back(std::move(*item));
    }
  }
  return output;
}

pcp::Json EventClientSerializer::serialize_synthetic_event(
    const pcp::Json& event, const SerializeEventConfig& config) const {
  return pcp::events::serialize_synthetic_event(event, config);
}

void EventClientSerializer::register_add_extra_fields_to_unsigned_client_event_callback(
    AddExtraFieldsToUnsignedClientEventCallback callback) {
  if (callback) {
    add_extra_fields_to_unsigned_callbacks_.push_back(std::move(callback));
  }
}

// ============================================================================
// get_bundled_aggregations (перевод synapse/handlers/relations.py)
// ============================================================================

BundledAggregationsMap get_bundled_aggregations(
    BundledAggregationsStoreInterface& store,
    const std::vector<FilteredEvent>& filtered_events,
    const std::string& user_id) {
  auto trace_scope = pcp::logging::is_tracing_enabled()
                         ? pcp::logging::start_active_span("get_bundled_aggregations")
                         : pcp::logging::Scope{};

  // Дедуплицируем события по ID и исключаем state-события, аннотации и редактирования.
  std::unordered_map<std::string, EventPtr> events_by_id;
  std::unordered_map<std::string, std::string> relations_by_id;
  events_by_id.reserve(filtered_events.size());

  for (const auto& filtered_event : filtered_events) {
    const auto& event = filtered_event.event;
    if (!event) {
      continue;
    }

    // State-события не получают bundled aggregations.
    if (event->is_state()) {
      continue;
    }

    if (const auto relates_to = relation_from_event(*event); relates_to.has_value()) {
      // События m.annotation и m.replace не могут иметь зависимых агрегаций.
      if (relates_to->rel_type == api::RelationTypes::ANNOTATION ||
          relates_to->rel_type == api::RelationTypes::REPLACE) {
        continue;
      }
      relations_by_id[event->event_id()] = relates_to->rel_type;
    }

    events_by_id[event->event_id()] = event;
  }

  if (events_by_id.empty()) {
    return {};
  }

  std::unordered_map<std::string, ThreadAggregation> thread_by_id;
  std::unordered_map<std::string, pcp::Json> references_by_id;
  std::unordered_map<std::string, EventPtr> replace_by_id;

  const std::unordered_set<std::string> ignored = store.ignored_users(user_id);

  // Сначала получаем сводки тредов: последнее событие треда может добавить новые event_id
  // для последующей выборки references и edits.
  auto threads =
      store.get_threads_for_events(events_by_id, relations_by_id, user_id, ignored);
  for (auto& [event_id, thread] : threads) {
    const EventPtr latest_thread_event = thread.latest_event;
    thread_by_id.emplace(event_id, std::move(thread));

    if (latest_thread_event != nullptr &&
        !events_by_id.contains(latest_thread_event->event_id())) {
      const std::string& latest_id = latest_thread_event->event_id();
      events_by_id.emplace(latest_id, latest_thread_event);
      relations_by_id[latest_id] = std::string(api::RelationTypes::THREAD);
    }
  }

  // Формируем списки ID для references и edits (редактирования не нужны для redacted-событий).
  std::vector<std::string> all_event_ids;
  std::vector<std::string> unredacted_event_ids;
  all_event_ids.reserve(events_by_id.size());
  unredacted_event_ids.reserve(events_by_id.size());
  for (const auto& [event_id, event] : events_by_id) {
    all_event_ids.push_back(event_id);
    if (!event->internal_metadata().is_redacted()) {
      unredacted_event_ids.push_back(event_id);
    }
  }

  // Получаем m.reference-связи.
  auto refs_by_event_id = store.get_references_for_events(all_event_ids, ignored);
  for (const auto& [event_id, references] : refs_by_event_id) {
    if (!references.empty()) {
      pcp::Json chunk = pcp::Json::array();
      for (const auto& ev : references) {
        if (ev) {
          chunk.push_back(pcp::Json{{"event_id", ev->event_id()}});
        }
      }
      if (!chunk.empty()) {
        references_by_id.emplace(event_id, pcp::Json{{"chunk", std::move(chunk)}});
      }
    }
  }

  // Получаем применимые редактирования (m.replace).
  if (!unredacted_event_ids.empty()) {
    auto edits = store.get_applicable_edits(unredacted_event_ids);
    for (auto& [event_id, edit] : edits) {
      if (edit != nullptr) {
        replace_by_id.emplace(event_id, std::move(edit));
      }
    }
  }

  // Собираем единый словарь BundledAggregations по объединению ключей.
  std::unordered_set<std::string> all_keys;
  all_keys.reserve(thread_by_id.size() + references_by_id.size() + replace_by_id.size());
  for (const auto& entry : thread_by_id) {
    all_keys.insert(entry.first);
  }
  for (const auto& entry : references_by_id) {
    all_keys.insert(entry.first);
  }
  for (const auto& entry : replace_by_id) {
    all_keys.insert(entry.first);
  }

  BundledAggregationsMap results;
  results.reserve(all_keys.size());
  for (const auto& event_id : all_keys) {
    std::optional<pcp::Json> refs;
    if (const auto it = references_by_id.find(event_id); it != references_by_id.end()) {
      refs = std::move(it->second);
    }

    EventPtr replace = nullptr;
    if (const auto it = replace_by_id.find(event_id); it != replace_by_id.end()) {
      replace = std::move(it->second);
    }

    std::optional<ThreadAggregation> thread;
    if (const auto it = thread_by_id.find(event_id); it != thread_by_id.end()) {
      thread = std::move(it->second);
    }

    results.emplace(
        event_id,
        BundledAggregations(std::move(refs), std::move(replace), std::move(thread)));
  }

  return results;
}

// ============================================================================
// Вспомогательные функции работы с содержимым событий
// ============================================================================

pcp::Json copy_and_fixup_power_levels_contents(const pcp::Json& old_power_levels) {
  if (!old_power_levels.is_object()) {
    throw std::invalid_argument(
        "Not a valid power-levels content: " + old_power_levels.dump());
  }

  pcp::Json power_levels = pcp::Json::object();
  for (auto it = old_power_levels.begin(); it != old_power_levels.end(); ++it) {
    if (it.value().is_object()) {
      pcp::Json nested = pcp::Json::object();
      for (auto sub = it.value().begin(); sub != it.value().end(); ++sub) {
        copy_power_level_value_as_integer(sub.value(), nested, sub.key());
      }
      power_levels[it.key()] = std::move(nested);
    } else {
      copy_power_level_value_as_integer(it.value(), power_levels, it.key());
    }
  }
  return power_levels;
}

pcp::Json copy_power_levels_contents(const pcp::Json& old_power_levels) {
  return copy_and_fixup_power_levels_contents(old_power_levels);
}

void validate_canonicaljson(const pcp::Json& value) {
  if (value.is_number_integer()) {
    if (value.is_number_unsigned()) {
      const auto u = value.get<std::uint64_t>();
      if (u > static_cast<std::uint64_t>(api::CANONICALJSON_MAX_INT)) {
        throw api::SynapseError(
            api::HttpStatus::BAD_REQUEST, "JSON integer out of range", api::Codes::BAD_JSON);
      }
    } else {
      const auto v = value.get<std::int64_t>();
      if (v < api::CANONICALJSON_MIN_INT || v > api::CANONICALJSON_MAX_INT) {
        throw api::SynapseError(
            api::HttpStatus::BAD_REQUEST, "JSON integer out of range", api::Codes::BAD_JSON);
      }
    }
    return;
  }

  if (value.is_number_float()) {
    // В JSON NaN, Infinity и -Infinity также отклоняются как числа с плавающей точкой.
    throw api::SynapseError(
        api::HttpStatus::BAD_REQUEST, "Bad JSON value: float", api::Codes::BAD_JSON);
  }

  if (value.is_object()) {
    for (auto it = value.begin(); it != value.end(); ++it) {
      validate_canonicaljson(it.value());
    }
    return;
  }

  if (value.is_array()) {
    for (const auto& item : value) {
      validate_canonicaljson(item);
    }
    return;
  }

  if (value.is_boolean() || value.is_string() || value.is_null()) {
    return;
  }

  throw api::SynapseError(
      api::HttpStatus::BAD_REQUEST, "Unknown JSON value", api::Codes::BAD_JSON);
}

bool maybe_upsert_event_field(
    const EventBase& event,
    const Unsigned& container,
    std::string_view key,
    pcp::Json value) {
  const auto fits_pdu_limit = [&event]() {
    const std::string encoded = pcp::util::encode_canonical_json(
        event.get_pdu_json(), pcp::util::CanonicalizationOptions::relaxed());
    return encoded.size() <= api::MAX_PDU_SIZE;
  };

  if (container.contains(key)) {
    pcp::Json old_value = container.at(key);
    container.set(key, std::move(value));
    const bool upsert_okay = fits_pdu_limit();
    if (!upsert_okay) {
      container.set(key, std::move(old_value));
    }
    return upsert_okay;
  }

  container.set(key, std::move(value));
  const bool upsert_okay = fits_pdu_limit();
  if (!upsert_okay) {
    container.erase(key);
  }
  return upsert_okay;
}

pcp::Json strip_event(const EventBase& event) {
  pcp::Json stripped = pcp::Json::object();
  stripped[std::string(event_field::TYPE)] = event.type();
  if (event.state_key().has_value()) {
    stripped[std::string(event_field::STATE_KEY)] = *event.state_key();
  } else {
    stripped[std::string(event_field::STATE_KEY)] = nullptr;
  }
  stripped[std::string(event_field::CONTENT)] = event.content();
  stripped[std::string(event_field::SENDER)] = event.sender();
  return stripped;
}

}  // namespace pcp::events
