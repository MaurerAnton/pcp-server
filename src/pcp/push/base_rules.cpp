#include "pcp/push/base_rules.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/util/canonical_json.hpp"

#include <limits>
#include <sstream>
#include <stdexcept>
#include <type_traits>

namespace pcp::push {

namespace {

std::shared_ptr<pcp::logging::Logger> push_logger() {
  return pcp::logging::get_logger("synapse.push");
}

// Преобразует pattern_type / value_type в конкретные pattern / value для пользователя
// (перевод _convert_type_to_value из synapse/push/clientformat.py).
void convert_type_to_value(pcp::Json& rule_or_cond, const pcp::types::UserID& user) {
  if (!rule_or_cond.is_object()) {
    return;
  }
  for (const std::string_view type_key : {"pattern", "value"}) {
    const std::string suffixed = std::string(type_key) + "_type";
    const auto it = rule_or_cond.find(suffixed);
    if (it == rule_or_cond.end()) {
      continue;
    }
    const pcp::Json type_value = *it;
    rule_or_cond.erase(it);
    if (type_value.is_string()) {
      const auto& s = type_value.get_ref<const std::string&>();
      if (s == "user_id") {
        rule_or_cond[std::string(type_key)] = user.to_string();
      } else if (s == "user_localpart") {
        rule_or_cond[std::string(type_key)] = user.localpart;
      }
    }
  }
}

// Извлекает последнюю компоненту после '/' (перевод _rule_id_from_namespaced).
std::string rule_id_from_namespaced(std::string_view in_rule_id) {
  const std::size_t pos = in_rule_id.rfind('/');
  if (pos == std::string_view::npos) {
    return std::string(in_rule_id);
  }
  return std::string(in_rule_id.substr(pos + 1));
}

// Преобразует PushRule в шаблонный объект Client-Server API (перевод _rule_to_template).
std::optional<pcp::Json> rule_to_template(const PushRule& rule) {
  const auto& inverse_map = priority_class_inverse_map();
  const auto kind_it = inverse_map.find(rule.priority_class);
  if (kind_it == inverse_map.end()) {
    throw std::invalid_argument(
        "Unexpected priority_class: " + std::to_string(rule.priority_class));
  }
  const std::string& template_name = kind_it->second;

  std::string unscoped_rule_id = rule_id_from_namespaced(rule.rule_id);

  pcp::Json actions_json = pcp::Json::array();
  for (const auto& action : rule.actions) {
    actions_json.push_back(action.to_json());
  }

  pcp::Json template_rule = pcp::Json::object();
  if (template_name == "override" || template_name == "underride" ||
      template_name == "postcontent") {
    pcp::Json conds_json = pcp::Json::array();
    for (const auto& cond : rule.conditions) {
      conds_json.push_back(cond.to_json());
    }
    template_rule["conditions"] = std::move(conds_json);
    template_rule["actions"] = std::move(actions_json);
  } else if (template_name == "sender" || template_name == "room") {
    template_rule["actions"] = std::move(actions_json);
    if (!rule.conditions.empty()) {
      const pcp::Json first_cond = rule.conditions[0].to_json();
      if (first_cond.is_object() && first_cond.contains("pattern") &&
          first_cond["pattern"].is_string()) {
        unscoped_rule_id = first_cond["pattern"].get<std::string>();
      }
    }
  } else if (template_name == "content") {
    if (rule.conditions.size() != 1) {
      return std::nullopt;
    }
    const pcp::Json thecond = rule.conditions[0].to_json();
    if (!thecond.is_object()) {
      return std::nullopt;
    }
    template_rule["actions"] = std::move(actions_json);
    if (thecond.contains("pattern")) {
      template_rule["pattern"] = thecond["pattern"];
    } else if (thecond.contains("pattern_type")) {
      template_rule["pattern_type"] = thecond["pattern_type"];
    } else {
      return std::nullopt;
    }
  } else {
    throw std::invalid_argument("Unexpected template_name: " + template_name);
  }

  template_rule["rule_id"] = std::move(unscoped_rule_id);
  template_rule["default"] = rule.is_default;
  return template_rule;
}

}  // namespace

// ============================================================================
// RuleKind и словари приоритетов
// ============================================================================

std::string_view rule_kind_to_string(RuleKind kind) noexcept {
  switch (kind) {
    case RuleKind::Underride:
      return "underride";
    case RuleKind::Sender:
      return "sender";
    case RuleKind::Room:
      return "room";
    case RuleKind::Content:
      return "content";
    case RuleKind::Override:
      return "override";
    case RuleKind::PostContent:
      return "postcontent";
  }
  return "underride";
}

std::optional<RuleKind> rule_kind_from_string(std::string_view name) noexcept {
  if (name == "underride") return RuleKind::Underride;
  if (name == "sender") return RuleKind::Sender;
  if (name == "room") return RuleKind::Room;
  if (name == "content") return RuleKind::Content;
  if (name == "override") return RuleKind::Override;
  if (name == "postcontent") return RuleKind::PostContent;
  return std::nullopt;
}

std::optional<RuleKind> rule_kind_from_priority_class(
    std::int32_t priority_class) noexcept {
  switch (priority_class) {
    case 1:
      return RuleKind::Underride;
    case 2:
      return RuleKind::Sender;
    case 3:
      return RuleKind::Room;
    case 4:
      return RuleKind::Content;
    case 5:
      return RuleKind::Override;
    case 6:
      return RuleKind::PostContent;
    default:
      return std::nullopt;
  }
}

const std::map<std::string, std::int32_t>& priority_class_map() {
  static const std::map<std::string, std::int32_t> kMap = {
      {"underride", 1},
      {"sender", 2},
      {"room", 3},
      {"content", 4},
      {"override", 5},
      // MSC4306
      {"postcontent", 6},
  };
  return kMap;
}

const std::map<std::int32_t, std::string>& priority_class_inverse_map() {
  static const std::map<std::int32_t, std::string> kInverse = {
      {1, "underride"},
      {2, "sender"},
      {3, "room"},
      {4, "content"},
      {5, "override"},
      {6, "postcontent"},
  };
  return kInverse;
}

// ============================================================================
// SimpleJsonValue и JsonValue
// ============================================================================

pcp::Json SimpleJsonValue::to_json() const {
  return std::visit(
      [](const auto& v) -> pcp::Json {
        using T = std::decay_t<decltype(v)>;
        if constexpr (std::is_same_v<T, std::nullptr_t>) {
          return nullptr;
        } else {
          return pcp::Json(v);
        }
      },
      value_);
}

std::optional<SimpleJsonValue> SimpleJsonValue::try_from_json(const pcp::Json& j) {
  if (j.is_string()) {
    return SimpleJsonValue::from_string(j.get<std::string>());
  }
  if (j.is_boolean()) {
    return SimpleJsonValue::from_bool(j.get<bool>());
  }
  if (j.is_number_integer()) {
    if (j.is_number_unsigned()) {
      const auto u = j.get<std::uint64_t>();
      if (u > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
        return std::nullopt;
      }
      return SimpleJsonValue::from_int(static_cast<std::int64_t>(u));
    }
    return SimpleJsonValue::from_int(j.get<std::int64_t>());
  }
  if (j.is_null()) {
    return SimpleJsonValue::null();
  }
  return std::nullopt;
}

SimpleJsonValue SimpleJsonValue::from_json(const pcp::Json& j) {
  auto parsed = try_from_json(j);
  if (!parsed.has_value()) {
    throw std::invalid_argument("Cannot convert JSON value to SimpleJsonValue");
  }
  return std::move(*parsed);
}

void to_json(pcp::Json& j, const SimpleJsonValue& v) { j = v.to_json(); }

void from_json(const pcp::Json& j, SimpleJsonValue& v) {
  v = SimpleJsonValue::from_json(j);
}

pcp::Json JsonValue::to_json() const {
  if (const auto* simple = as_value()) {
    return simple->to_json();
  }
  pcp::Json arr = pcp::Json::array();
  for (const auto& elem : *as_array()) {
    arr.push_back(elem.to_json());
  }
  return arr;
}

std::optional<JsonValue> JsonValue::try_from_json(const pcp::Json& j) {
  if (j.is_array()) {
    std::vector<SimpleJsonValue> elems;
    elems.reserve(j.size());
    for (const auto& item : j) {
      auto simple = SimpleJsonValue::try_from_json(item);
      if (!simple.has_value()) {
        return std::nullopt;
      }
      elems.push_back(std::move(*simple));
    }
    return JsonValue::from_array(std::move(elems));
  }
  auto simple = SimpleJsonValue::try_from_json(j);
  if (!simple.has_value()) {
    return std::nullopt;
  }
  return JsonValue::from_simple(std::move(*simple));
}

JsonValue JsonValue::from_json(const pcp::Json& j) {
  auto parsed = try_from_json(j);
  if (!parsed.has_value()) {
    throw std::invalid_argument("Cannot convert JSON value to JsonValue");
  }
  return std::move(*parsed);
}

void to_json(pcp::Json& j, const JsonValue& v) { j = v.to_json(); }

void from_json(const pcp::Json& j, JsonValue& v) { v = JsonValue::from_json(j); }

// ============================================================================
// SetTweak и Action
// ============================================================================

pcp::Json SetTweak::to_json() const {
  pcp::Json obj = pcp::Json::object();
  obj["set_tweak"] = set_tweak;
  if (value.has_value()) {
    obj["value"] = *value;
  }
  for (const auto& [k, v] : other_keys) {
    if (k != "set_tweak" && k != "value") {
      obj[k] = v;
    }
  }
  return obj;
}

SetTweak SetTweak::from_json(const pcp::Json& j) {
  if (!j.is_object() || !j.contains("set_tweak") || !j["set_tweak"].is_string()) {
    throw std::invalid_argument("Expected SetTweak JSON object with string 'set_tweak'");
  }
  SetTweak tweak;
  tweak.set_tweak = j["set_tweak"].get<std::string>();
  if (const auto it = j.find("value"); it != j.end()) {
    tweak.value = *it;
  }
  for (auto it = j.begin(); it != j.end(); ++it) {
    if (it.key() != "set_tweak" && it.key() != "value") {
      tweak.other_keys.emplace(it.key(), it.value());
    }
  }
  return tweak;
}

void to_json(pcp::Json& j, const SetTweak& tweak) { j = tweak.to_json(); }

void from_json(const pcp::Json& j, SetTweak& tweak) {
  tweak = SetTweak::from_json(j);
}

pcp::Json Action::to_json() const {
  switch (kind_) {
    case ActionKind::DontNotify:
      return pcp::Json("dont_notify");
    case ActionKind::Notify:
      return pcp::Json("notify");
    case ActionKind::Coalesce:
      return pcp::Json("coalesce");
    case ActionKind::SetTweak:
      return tweak_.has_value() ? tweak_->to_json() : pcp::Json::object();
    case ActionKind::Unknown:
      return unknown_value_;
  }
  return nullptr;
}

Action Action::from_json(const pcp::Json& j) {
  if (j.is_string()) {
    const auto& s = j.get_ref<const std::string&>();
    if (s == "dont_notify") return Action::dont_notify();
    if (s == "notify") return Action::notify();
    if (s == "coalesce") return Action::coalesce();
    throw std::invalid_argument("unrecognized action");
  }
  if (j.is_object() && j.contains("set_tweak") && j["set_tweak"].is_string()) {
    return Action::make_set_tweak(SetTweak::from_json(j));
  }
  return Action::unknown(j);
}

void to_json(pcp::Json& j, const Action& action) { j = action.to_json(); }

void from_json(const pcp::Json& j, Action& action) {
  action = Action::from_json(j);
}

const Action& highlight_action() {
  static const Action kAction = Action::make_set_tweak("highlight", std::nullopt);
  return kAction;
}

const Action& highlight_false_action() {
  static const Action kAction = Action::make_set_tweak("highlight", pcp::Json(false));
  return kAction;
}

const Action& sound_action() {
  static const Action kAction =
      Action::make_set_tweak("sound", pcp::Json("default"));
  return kAction;
}

const Action& ring_action() {
  static const Action kAction = Action::make_set_tweak("sound", pcp::Json("ring"));
  return kAction;
}

// ============================================================================
// Condition и KnownCondition
// ============================================================================

std::string_view event_match_pattern_type_to_string(
    EventMatchPatternType pattern_type) noexcept {
  switch (pattern_type) {
    case EventMatchPatternType::UserId:
      return "user_id";
    case EventMatchPatternType::UserLocalpart:
      return "user_localpart";
  }
  return "user_id";
}

pcp::Json Condition::to_json() const {
  if (const auto* raw = as_unknown()) {
    return *raw;
  }
  return std::visit(
      [](const auto& c) -> pcp::Json {
        using T = std::decay_t<decltype(c)>;
        if constexpr (std::is_same_v<T, EventMatchCondition>) {
          return pcp::Json{
              {"kind", "event_match"},
              {"key", c.key},
              {"pattern", c.pattern},
          };
        } else if constexpr (std::is_same_v<T, EventMatchTypeCondition>) {
          return pcp::Json{
              {"kind", "event_match"},
              {"key", c.key},
              {"pattern_type",
               std::string(event_match_pattern_type_to_string(c.pattern_type))},
          };
        } else if constexpr (std::is_same_v<T, EventPropertyIsCondition>) {
          return pcp::Json{
              {"kind", "event_property_is"},
              {"key", c.key},
              {"value", c.value.to_json()},
          };
        } else if constexpr (std::is_same_v<T, RelatedEventMatchCondition>) {
          pcp::Json obj = pcp::Json::object();
          obj["kind"] = "im.nheko.msc3664.related_event_match";
          if (c.key.has_value()) {
            obj["key"] = *c.key;
          }
          if (c.pattern.has_value()) {
            obj["pattern"] = *c.pattern;
          }
          obj["rel_type"] = c.rel_type;
          if (c.include_fallbacks.has_value()) {
            obj["include_fallbacks"] = *c.include_fallbacks;
          }
          return obj;
        } else if constexpr (std::is_same_v<T, RelatedEventMatchTypeCondition>) {
          pcp::Json obj = pcp::Json::object();
          obj["kind"] = "im.nheko.msc3664.related_event_match";
          obj["key"] = c.key;
          obj["pattern_type"] =
              std::string(event_match_pattern_type_to_string(c.pattern_type));
          obj["rel_type"] = c.rel_type;
          if (c.include_fallbacks.has_value()) {
            obj["include_fallbacks"] = *c.include_fallbacks;
          }
          return obj;
        } else if constexpr (std::is_same_v<T, EventPropertyContainsCondition>) {
          return pcp::Json{
              {"kind", "event_property_contains"},
              {"key", c.key},
              {"value", c.value.to_json()},
          };
        } else if constexpr (std::is_same_v<T, EventPropertyIsTypeCondition>) {
          return pcp::Json{
              {"kind", "event_property_contains"},
              {"key", c.key},
              {"value_type",
               std::string(event_match_pattern_type_to_string(c.value_type))},
          };
        } else if constexpr (std::is_same_v<T, ContainsDisplayNameCondition>) {
          return pcp::Json{{"kind", "contains_display_name"}};
        } else if constexpr (std::is_same_v<T, RoomMemberCountCondition>) {
          pcp::Json obj = {{"kind", "room_member_count"}};
          if (c.is.has_value()) {
            obj["is"] = *c.is;
          }
          return obj;
        } else if constexpr (std::is_same_v<T, SenderNotificationPermissionCondition>) {
          return pcp::Json{
              {"kind", "sender_notification_permission"},
              {"key", c.key},
          };
        } else if constexpr (std::is_same_v<T, RoomVersionSupportsCondition>) {
          return pcp::Json{
              {"kind", "org.matrix.msc3931.room_version_supports"},
              {"feature", c.feature},
          };
        } else {
          static_assert(std::is_same_v<T, Msc4306ThreadSubscriptionCondition>);
          return pcp::Json{
              {"kind", "io.element.msc4306.thread_subscription"},
              {"subscribed", c.subscribed},
          };
        }
      },
      *as_known());
}

Condition Condition::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    return Condition::unknown(j);
  }
  const auto kind_it = j.find("kind");
  if (kind_it == j.end() || !kind_it->is_string()) {
    return Condition::unknown(j);
  }
  const auto& kind = kind_it->get_ref<const std::string&>();

  // Примечание: EventMatchType, RelatedEventMatchType и ExactEventPropertyContainsType
  // помечены skip_deserializing в rust/src/push/mod.rs и никогда не десериализуются из JSON.
  if (kind == "event_match") {
    const auto key_it = j.find("key");
    const auto pat_it = j.find("pattern");
    if (key_it != j.end() && key_it->is_string() && pat_it != j.end() &&
        pat_it->is_string()) {
      return Condition::event_match(
          key_it->get<std::string>(), pat_it->get<std::string>());
    }
    return Condition::unknown(j);
  }

  if (kind == "event_property_is") {
    const auto key_it = j.find("key");
    const auto val_it = j.find("value");
    if (key_it != j.end() && key_it->is_string() && val_it != j.end()) {
      auto simple = SimpleJsonValue::try_from_json(*val_it);
      if (simple.has_value()) {
        return Condition::event_property_is(
            key_it->get<std::string>(), std::move(*simple));
      }
    }
    return Condition::unknown(j);
  }

  if (kind == "im.nheko.msc3664.related_event_match") {
    const auto rel_it = j.find("rel_type");
    if (rel_it == j.end() || !rel_it->is_string()) {
      return Condition::unknown(j);
    }
    RelatedEventMatchCondition cond;
    cond.rel_type = rel_it->get<std::string>();

    if (const auto key_it = j.find("key"); key_it != j.end() && !key_it->is_null()) {
      if (!key_it->is_string()) {
        return Condition::unknown(j);
      }
      cond.key = key_it->get<std::string>();
    }
    if (const auto pat_it = j.find("pattern");
        pat_it != j.end() && !pat_it->is_null()) {
      if (!pat_it->is_string()) {
        return Condition::unknown(j);
      }
      cond.pattern = pat_it->get<std::string>();
    }
    if (const auto fb_it = j.find("include_fallbacks");
        fb_it != j.end() && !fb_it->is_null()) {
      if (!fb_it->is_boolean()) {
        return Condition::unknown(j);
      }
      cond.include_fallbacks = fb_it->get<bool>();
    }
    return Condition::known(std::move(cond));
  }

  if (kind == "event_property_contains") {
    const auto key_it = j.find("key");
    const auto val_it = j.find("value");
    if (key_it != j.end() && key_it->is_string() && val_it != j.end()) {
      auto simple = SimpleJsonValue::try_from_json(*val_it);
      if (simple.has_value()) {
        return Condition::event_property_contains(
            key_it->get<std::string>(), std::move(*simple));
      }
    }
    return Condition::unknown(j);
  }

  if (kind == "contains_display_name") {
    return Condition::contains_display_name();
  }

  if (kind == "room_member_count") {
    RoomMemberCountCondition cond;
    if (const auto is_it = j.find("is"); is_it != j.end() && !is_it->is_null()) {
      if (!is_it->is_string()) {
        return Condition::unknown(j);
      }
      cond.is = is_it->get<std::string>();
    }
    return Condition::known(std::move(cond));
  }

  if (kind == "sender_notification_permission") {
    const auto key_it = j.find("key");
    if (key_it != j.end() && key_it->is_string()) {
      return Condition::sender_notification_permission(key_it->get<std::string>());
    }
    return Condition::unknown(j);
  }

  if (kind == "org.matrix.msc3931.room_version_supports") {
    const auto feat_it = j.find("feature");
    if (feat_it != j.end() && feat_it->is_string()) {
      return Condition::room_version_supports(feat_it->get<std::string>());
    }
    return Condition::unknown(j);
  }

  if (kind == "io.element.msc4306.thread_subscription") {
    const auto sub_it = j.find("subscribed");
    if (sub_it != j.end() && sub_it->is_boolean()) {
      return Condition::msc4306_thread_subscription(sub_it->get<bool>());
    }
    return Condition::unknown(j);
  }

  return Condition::unknown(j);
}

void to_json(pcp::Json& j, const Condition& cond) { j = cond.to_json(); }

void from_json(const pcp::Json& j, Condition& cond) {
  cond = Condition::from_json(j);
}

// ============================================================================
// PushRule и все 42 встроенных базовых правила (rust/src/push/base_rules.rs)
// ============================================================================

PushRule PushRule::from_db(
    std::string rule_id,
    std::int32_t priority_class,
    std::string_view conditions_json,
    std::string_view actions_json) {
  pcp::Json parsed_conditions;
  try {
    parsed_conditions = pcp::util::decode_json(conditions_json);
  } catch (const std::exception& e) {
    throw std::invalid_argument(std::string("parsing conditions: ") + e.what());
  }
  if (!parsed_conditions.is_array()) {
    throw std::invalid_argument("parsing conditions: expected JSON array");
  }

  pcp::Json parsed_actions;
  try {
    parsed_actions = pcp::util::decode_json(actions_json);
  } catch (const std::exception& e) {
    throw std::invalid_argument(std::string("parsing actions: ") + e.what());
  }
  if (!parsed_actions.is_array()) {
    throw std::invalid_argument("parsing actions: expected JSON array");
  }

  std::vector<Condition> conditions;
  conditions.reserve(parsed_conditions.size());
  for (const auto& item : parsed_conditions) {
    conditions.push_back(Condition::from_json(item));
  }

  std::vector<Action> actions;
  actions.reserve(parsed_actions.size());
  for (const auto& item : parsed_actions) {
    try {
      actions.push_back(Action::from_json(item));
    } catch (const std::exception& e) {
      throw std::invalid_argument(std::string("parsing actions: ") + e.what());
    }
  }

  return PushRule{
      .rule_id = std::move(rule_id),
      .priority_class = priority_class,
      .conditions = std::move(conditions),
      .actions = std::move(actions),
      .is_default = false,
      .default_enabled = true,
  };
}

std::string PushRule::repr() const {
  pcp::Json conds = pcp::Json::array();
  for (const auto& c : conditions) {
    conds.push_back(c.to_json());
  }
  pcp::Json acts = pcp::Json::array();
  for (const auto& a : actions) {
    acts.push_back(a.to_json());
  }
  std::ostringstream oss;
  oss << "<PushRule rule_id=" << rule_id << ", conditions=" << conds.dump()
      << ", actions=" << acts.dump() << ">";
  return oss.str();
}

std::ostream& operator<<(std::ostream& os, const PushRule& rule) {
  return os << rule.repr();
}

const std::vector<PushRule>& base_prepend_override_rules() {
  static const std::vector<PushRule> kRules = {
      PushRule{
          .rule_id = "global/override/.m.rule.master",
          .priority_class = 5,
          .conditions = {},
          .actions = {},
          .is_default = true,
          .default_enabled = false,
      },
  };
  return kRules;
}

const std::vector<PushRule>& base_append_override_rules() {
  static const std::vector<PushRule> kRules = {
      PushRule{
          .rule_id = "global/override/.org.matrix.msc4028.encrypted_event",
          .priority_class = 5,
          .conditions = {Condition::event_match("type", "m.room.encrypted")},
          .actions = {Action::notify()},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id = "global/override/.m.rule.suppress_notices",
          .priority_class = 5,
          .conditions = {Condition::event_match("content.msgtype", "m.notice")},
          .actions = {},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id = "global/override/.m.rule.invite_for_me",
          .priority_class = 5,
          .conditions =
              {
                  Condition::event_match("type", "m.room.member"),
                  Condition::event_match("content.membership", "invite"),
                  Condition::event_match_type(
                      "state_key", EventMatchPatternType::UserId),
              },
          .actions = {Action::notify(), highlight_false_action(), sound_action()},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id = "global/override/.m.rule.member_event",
          .priority_class = 5,
          .conditions = {Condition::event_match("type", "m.room.member")},
          .actions = {},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id = "global/override/.im.nheko.msc3664.reply",
          .priority_class = 5,
          .conditions =
              {
                  Condition::related_event_match_type(
                      "sender",
                      EventMatchPatternType::UserId,
                      "m.in_reply_to",
                      std::nullopt),
              },
          .actions = {Action::notify(), highlight_action(), sound_action()},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id = "global/override/.org.matrix.msc4075.rule.rtc.invite_for_me",
          .priority_class = 5,
          .conditions =
              {
                  Condition::event_property_is(
                      "type",
                      SimpleJsonValue::from_string(
                          "org.matrix.msc4075.rtc.notification")),
                  Condition::exact_event_property_contains_type(
                      R"(content.m\.mentions.user_ids)",
                      EventMatchPatternType::UserId),
              },
          .actions = {Action::notify(), ring_action()},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id =
              "global/override/.org.matrix.msc4075.rule.rtc.invite_for_room",
          .priority_class = 5,
          .conditions =
              {
                  Condition::event_property_is(
                      "type",
                      SimpleJsonValue::from_string(
                          "org.matrix.msc4075.rtc.notification")),
                  Condition::event_property_is(
                      R"(content.m\.mentions.room)",
                      SimpleJsonValue::from_bool(true)),
                  Condition::sender_notification_permission("room"),
              },
          .actions = {Action::notify(), ring_action()},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id = "global/override/.m.rule.is_user_mention",
          .priority_class = 5,
          .conditions =
              {
                  Condition::exact_event_property_contains_type(
                      R"(content.m\.mentions.user_ids)",
                      EventMatchPatternType::UserId),
              },
          .actions = {Action::notify(), highlight_action(), sound_action()},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id = "global/override/.m.rule.contains_display_name",
          .priority_class = 5,
          .conditions = {Condition::contains_display_name()},
          .actions = {Action::notify(), highlight_action(), sound_action()},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id = "global/override/.m.rule.is_room_mention",
          .priority_class = 5,
          .conditions =
              {
                  Condition::event_property_is(
                      R"(content.m\.mentions.room)",
                      SimpleJsonValue::from_bool(true)),
                  Condition::sender_notification_permission("room"),
              },
          .actions = {Action::notify(), highlight_action()},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id = "global/override/.m.rule.roomnotif",
          .priority_class = 5,
          .conditions =
              {
                  Condition::sender_notification_permission("room"),
                  Condition::event_match("content.body", "@room"),
              },
          .actions = {Action::notify(), highlight_action()},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id = "global/override/.m.rule.tombstone",
          .priority_class = 5,
          .conditions =
              {
                  Condition::event_match("type", "m.room.tombstone"),
                  Condition::event_match("state_key", ""),
              },
          .actions = {Action::notify(), highlight_action()},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id = "global/override/.m.rule.reaction",
          .priority_class = 5,
          .conditions = {Condition::event_match("type", "m.reaction")},
          .actions = {},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id = "global/override/.m.rule.room.server_acl",
          .priority_class = 5,
          .conditions =
              {
                  Condition::event_match("type", "m.room.server_acl"),
                  Condition::event_match("state_key", ""),
              },
          .actions = {},
          .is_default = true,
          .default_enabled = true,
      },
      // Редактирования не должны вызывать уведомлений, если в них нет явного упоминания
      // пользователя (которое обрабатывается правилами выше).
      PushRule{
          .rule_id = "global/override/.m.rule.suppress_edits",
          .priority_class = 5,
          .conditions =
              {
                  Condition::event_property_is(
                      R"(content.m\.relates_to.rel_type)",
                      SimpleJsonValue::from_string("m.replace")),
              },
          .actions = {},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id = "global/override/.org.matrix.msc3930.rule.poll_response",
          .priority_class = 5,
          .conditions =
              {
                  Condition::event_match("type", "org.matrix.msc3381.poll.response"),
              },
          .actions = {},
          .is_default = true,
          .default_enabled = true,
      },
  };
  return kRules;
}

const std::vector<PushRule>& base_append_content_rules() {
  static const std::vector<PushRule> kRules = {
      PushRule{
          .rule_id = "global/content/.m.rule.contains_user_name",
          .priority_class = 4,
          .conditions =
              {
                  Condition::event_match_type(
                      "content.body", EventMatchPatternType::UserLocalpart),
              },
          .actions = {Action::notify(), highlight_action(), sound_action()},
          .is_default = true,
          .default_enabled = true,
      },
  };
  return kRules;
}

const std::vector<PushRule>& base_append_postcontent_rules() {
  static const std::vector<PushRule> kRules = {
      PushRule{
          .rule_id =
              "global/postcontent/.io.element.msc4306.rule.unsubscribed_thread",
          .priority_class = 6,
          .conditions = {Condition::msc4306_thread_subscription(false)},
          .actions = {},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id =
              "global/postcontent/.io.element.msc4306.rule.subscribed_thread",
          .priority_class = 6,
          .conditions = {Condition::msc4306_thread_subscription(true)},
          .actions = {Action::notify(), sound_action()},
          .is_default = true,
          .default_enabled = true,
      },
  };
  return kRules;
}

const std::vector<PushRule>& base_append_underride_rules() {
  static const std::vector<PushRule> kRules = {
      PushRule{
          .rule_id = "global/underride/.m.rule.call",
          .priority_class = 1,
          .conditions = {Condition::event_match("type", "m.call.invite")},
          .actions = {Action::notify(), ring_action(), highlight_false_action()},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id = "global/underride/.m.rule.encrypted_room_one_to_one",
          .priority_class = 1,
          .conditions =
              {
                  Condition::event_match("type", "m.room.encrypted"),
                  Condition::room_member_count("2"),
              },
          .actions = {Action::notify(), sound_action(), highlight_false_action()},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id = "global/underride/.m.rule.room_one_to_one",
          .priority_class = 1,
          .conditions =
              {
                  Condition::event_match("type", "m.room.message"),
                  Condition::room_member_count("2"),
              },
          .actions = {Action::notify(), sound_action(), highlight_false_action()},
          .is_default = true,
          .default_enabled = true,
      },
      // MSC3933: расширяемые события для комнат 1-на-1.
      PushRule{
          .rule_id =
              "global/underride/.org.matrix.msc3933.rule.extensible.encrypted_room_one_to_one",
          .priority_class = 1,
          .conditions =
              {
                  Condition::event_match("type", "org.matrix.msc1767.encrypted"),
                  Condition::room_member_count("2"),
                  Condition::room_version_supports(
                      "org.matrix.msc3932.extensible_events"),
              },
          .actions = {Action::notify(), sound_action(), highlight_false_action()},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id =
              "global/underride/.org.matrix.msc3933.rule.extensible.message.room_one_to_one",
          .priority_class = 1,
          .conditions =
              {
                  Condition::event_match("type", "org.matrix.msc1767.message"),
                  Condition::room_member_count("2"),
                  Condition::room_version_supports(
                      "org.matrix.msc3932.extensible_events"),
              },
          .actions = {Action::notify(), sound_action(), highlight_false_action()},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id =
              "global/underride/.org.matrix.msc3933.rule.extensible.file.room_one_to_one",
          .priority_class = 1,
          .conditions =
              {
                  Condition::event_match("type", "org.matrix.msc1767.file"),
                  Condition::room_member_count("2"),
                  Condition::room_version_supports(
                      "org.matrix.msc3932.extensible_events"),
              },
          .actions = {Action::notify(), sound_action(), highlight_false_action()},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id =
              "global/underride/.org.matrix.msc3933.rule.extensible.image.room_one_to_one",
          .priority_class = 1,
          .conditions =
              {
                  Condition::event_match("type", "org.matrix.msc1767.image"),
                  Condition::room_member_count("2"),
                  Condition::room_version_supports(
                      "org.matrix.msc3932.extensible_events"),
              },
          .actions = {Action::notify(), sound_action(), highlight_false_action()},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id =
              "global/underride/.org.matrix.msc3933.rule.extensible.video.room_one_to_one",
          .priority_class = 1,
          .conditions =
              {
                  Condition::event_match("type", "org.matrix.msc1767.video"),
                  Condition::room_member_count("2"),
                  Condition::room_version_supports(
                      "org.matrix.msc3932.extensible_events"),
              },
          .actions = {Action::notify(), sound_action(), highlight_false_action()},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id =
              "global/underride/.org.matrix.msc3933.rule.extensible.audio.room_one_to_one",
          .priority_class = 1,
          .conditions =
              {
                  Condition::event_match("type", "org.matrix.msc1767.audio"),
                  Condition::room_member_count("2"),
                  Condition::room_version_supports(
                      "org.matrix.msc3932.extensible_events"),
              },
          .actions = {Action::notify(), sound_action(), highlight_false_action()},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id = "global/underride/.m.rule.message",
          .priority_class = 1,
          .conditions = {Condition::event_match("type", "m.room.message")},
          .actions = {Action::notify(), highlight_false_action()},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id = "global/underride/.m.rule.encrypted",
          .priority_class = 1,
          .conditions = {Condition::event_match("type", "m.room.encrypted")},
          .actions = {Action::notify(), highlight_false_action()},
          .is_default = true,
          .default_enabled = true,
      },
      // MSC1767 / MSC3933: расширяемые события для общих комнат.
      PushRule{
          .rule_id =
              "global/underride/.org.matrix.msc1767.rule.extensible.encrypted",
          .priority_class = 1,
          .conditions =
              {
                  Condition::event_match("type", "m.encrypted"),
                  Condition::room_version_supports(
                      "org.matrix.msc3932.extensible_events"),
              },
          .actions = {Action::notify(), highlight_false_action()},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id =
              "global/underride/.org.matrix.msc1767.rule.extensible.message",
          .priority_class = 1,
          .conditions =
              {
                  Condition::event_match("type", "m.message"),
                  Condition::room_version_supports(
                      "org.matrix.msc3932.extensible_events"),
              },
          .actions = {Action::notify(), highlight_false_action()},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id = "global/underride/.org.matrix.msc1767.rule.extensible.file",
          .priority_class = 1,
          .conditions =
              {
                  Condition::event_match("type", "m.file"),
                  Condition::room_version_supports(
                      "org.matrix.msc3932.extensible_events"),
              },
          .actions = {Action::notify(), highlight_false_action()},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id = "global/underride/.org.matrix.msc1767.rule.extensible.image",
          .priority_class = 1,
          .conditions =
              {
                  Condition::event_match("type", "m.image"),
                  Condition::room_version_supports(
                      "org.matrix.msc3932.extensible_events"),
              },
          .actions = {Action::notify(), highlight_false_action()},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id = "global/underride/.org.matrix.msc1767.rule.extensible.video",
          .priority_class = 1,
          .conditions =
              {
                  Condition::event_match("type", "m.video"),
                  Condition::room_version_supports(
                      "org.matrix.msc3932.extensible_events"),
              },
          .actions = {Action::notify(), highlight_false_action()},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id = "global/underride/.org.matrix.msc1767.rule.extensible.audio",
          .priority_class = 1,
          .conditions =
              {
                  Condition::event_match("type", "m.audio"),
                  Condition::room_version_supports(
                      "org.matrix.msc3932.extensible_events"),
              },
          .actions = {Action::notify(), highlight_false_action()},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id = "global/underride/.im.vector.jitsi",
          .priority_class = 1,
          .conditions =
              {
                  Condition::event_match("type", "im.vector.modular.widgets"),
                  Condition::event_match("content.type", "jitsi"),
                  Condition::event_match("state_key", "*"),
              },
          .actions = {Action::notify(), highlight_false_action()},
          .is_default = true,
          .default_enabled = true,
      },
      // MSC3930 / MSC3381: правила уведомлений об опросах.
      PushRule{
          .rule_id =
              "global/underride/.org.matrix.msc3930.rule.poll_start_one_to_one",
          .priority_class = 1,
          .conditions =
              {
                  Condition::room_member_count("2"),
                  Condition::event_match("type", "org.matrix.msc3381.poll.start"),
              },
          .actions = {Action::notify(), sound_action()},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id = "global/underride/.org.matrix.msc3930.rule.poll_start",
          .priority_class = 1,
          .conditions =
              {
                  Condition::event_match("type", "org.matrix.msc3381.poll.start"),
              },
          .actions = {Action::notify()},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id =
              "global/underride/.org.matrix.msc3930.rule.poll_end_one_to_one",
          .priority_class = 1,
          .conditions =
              {
                  Condition::room_member_count("2"),
                  Condition::event_match("type", "org.matrix.msc3381.poll.end"),
              },
          .actions = {Action::notify(), sound_action()},
          .is_default = true,
          .default_enabled = true,
      },
      PushRule{
          .rule_id = "global/underride/.org.matrix.msc3930.rule.poll_end",
          .priority_class = 1,
          .conditions =
              {
                  Condition::event_match("type", "org.matrix.msc3381.poll.end"),
              },
          .actions = {Action::notify()},
          .is_default = true,
          .default_enabled = true,
      },
  };
  return kRules;
}

const std::unordered_map<std::string, const PushRule*>& base_rules_by_id() {
  static const std::unordered_map<std::string, const PushRule*> kMap = [] {
    std::unordered_map<std::string, const PushRule*> m;
    auto insert_all = [&](const std::vector<PushRule>& list) {
      for (const auto& rule : list) {
        m.emplace(rule.rule_id, &rule);
      }
    };
    insert_all(base_prepend_override_rules());
    insert_all(base_append_override_rules());
    insert_all(base_append_content_rules());
    insert_all(base_append_postcontent_rules());
    insert_all(base_append_underride_rules());
    return m;
  }();
  return kMap;
}

// ============================================================================
// PushRules и FilteredPushRules
// ============================================================================

PushRules::PushRules(std::vector<PushRule> rules) {
  const auto& base_by_id = base_rules_by_id();
  for (auto& rule : rules) {
    if (const auto it = base_by_id.find(rule.rule_id); it != base_by_id.end()) {
      PushRule overridden = *it->second;
      overridden.actions = std::move(rule.actions);
      overridden_base_rules_.insert_or_assign(
          rule.rule_id, std::move(overridden));
      continue;
    }

    switch (rule.priority_class) {
      case 5:
        override_rules_.push_back(std::move(rule));
        break;
      case 4:
        content_.push_back(std::move(rule));
        break;
      case 3:
        room_.push_back(std::move(rule));
        break;
      case 2:
        sender_.push_back(std::move(rule));
        break;
      case 1:
        underride_.push_back(std::move(rule));
        break;
      default:
        push_logger()->warningf(
            "Unrecognized priority class for rule %s: %d",
            rule.rule_id.c_str(),
            rule.priority_class);
        break;
    }
  }
}

void PushRules::for_each_rule(
    const std::function<bool(const PushRule&)>& callback) const {
  auto emit_slice = [&](const std::vector<PushRule>& slice) -> bool {
    for (const auto& rule : slice) {
      const auto it = overridden_base_rules_.find(rule.rule_id);
      const PushRule& effective =
          (it != overridden_base_rules_.end()) ? it->second : rule;
      if (!callback(effective)) {
        return false;
      }
    }
    return true;
  };

  if (!emit_slice(base_prepend_override_rules())) return;
  if (!emit_slice(override_rules_)) return;
  if (!emit_slice(base_append_override_rules())) return;
  if (!emit_slice(content_)) return;
  if (!emit_slice(base_append_content_rules())) return;
  if (!emit_slice(base_append_postcontent_rules())) return;
  if (!emit_slice(room_)) return;
  if (!emit_slice(sender_)) return;
  if (!emit_slice(underride_)) return;
  (void)emit_slice(base_append_underride_rules());
}

std::vector<PushRule> PushRules::rules() const {
  std::vector<PushRule> out;
  for_each_rule([&](const PushRule& r) {
    out.push_back(r);
    return true;
  });
  return out;
}

FilteredPushRulesFlags FilteredPushRulesFlags::from_experimental_config(
    const pcp::config::ExperimentalConfig& experimental) noexcept {
  return FilteredPushRulesFlags{
      .msc1767_enabled = experimental.msc1767_enabled,
      .msc3381_polls_enabled = experimental.msc3381_polls_enabled,
      .msc3664_enabled = experimental.msc3664_enabled,
      .msc4028_push_encrypted_events = experimental.msc4028_push_encrypted_events,
      .msc4075_enabled = experimental.msc4075_enabled,
      .msc4210_enabled = experimental.msc4210_enabled,
      .msc4306_enabled = experimental.msc4306_enabled,
  };
}

FilteredPushRules::FilteredPushRules(
    PushRules push_rules,
    std::map<std::string, bool> enabled_map,
    bool msc1767_enabled,
    bool msc3381_polls_enabled,
    bool msc3664_enabled,
    bool msc4028_push_encrypted_events,
    bool msc4075_enabled,
    bool msc4210_enabled,
    bool msc4306_enabled)
    : push_rules_(std::move(push_rules)),
      enabled_map_(std::move(enabled_map)),
      flags_{
          .msc1767_enabled = msc1767_enabled,
          .msc3381_polls_enabled = msc3381_polls_enabled,
          .msc3664_enabled = msc3664_enabled,
          .msc4028_push_encrypted_events = msc4028_push_encrypted_events,
          .msc4075_enabled = msc4075_enabled,
          .msc4210_enabled = msc4210_enabled,
          .msc4306_enabled = msc4306_enabled,
      } {}

FilteredPushRules::FilteredPushRules(
    PushRules push_rules,
    std::map<std::string, bool> enabled_map,
    const FilteredPushRulesFlags& flags)
    : push_rules_(std::move(push_rules)),
      enabled_map_(std::move(enabled_map)),
      flags_(flags) {}

FilteredPushRules::FilteredPushRules(
    PushRules push_rules,
    std::map<std::string, bool> enabled_map,
    const pcp::config::ExperimentalConfig& experimental)
    : FilteredPushRules(
          std::move(push_rules),
          std::move(enabled_map),
          FilteredPushRulesFlags::from_experimental_config(experimental)) {}

bool FilteredPushRules::is_rule_included(const PushRule& rule) const noexcept {
  const std::string_view id = rule.rule_id;

  if (!flags_.msc1767_enabled &&
      (id.find("org.matrix.msc1767") != std::string_view::npos ||
       id.find("org.matrix.msc3933") != std::string_view::npos)) {
    return false;
  }

  if (!flags_.msc3664_enabled && id == "global/override/.im.nheko.msc3664.reply") {
    return false;
  }

  if (!flags_.msc3381_polls_enabled &&
      id.find("org.matrix.msc3930") != std::string_view::npos) {
    return false;
  }

  if (!flags_.msc4028_push_encrypted_events &&
      id == "global/override/.org.matrix.msc4028.encrypted_event") {
    return false;
  }

  if (!flags_.msc4075_enabled &&
      (id == "global/override/.org.matrix.msc4075.rule.rtc.invite_for_me" ||
       id == "global/override/.org.matrix.msc4075.rule.rtc.invite_for_room")) {
    return false;
  }

  if (flags_.msc4210_enabled &&
      (id == "global/override/.m.rule.contains_display_name" ||
       id == "global/content/.m.rule.contains_user_name" ||
       id == "global/override/.m.rule.roomnotif")) {
    return false;
  }

  if (!flags_.msc4306_enabled &&
      id.find("/.io.element.msc4306.rule.") != std::string_view::npos) {
    return false;
  }

  return true;
}

void FilteredPushRules::for_each_rule(
    const std::function<bool(const PushRule&, bool)>& callback) const {
  push_rules_.for_each_rule([&](const PushRule& rule) -> bool {
    if (!is_rule_included(rule)) {
      return true;
    }
    const auto it = enabled_map_.find(rule.rule_id);
    const bool enabled =
        (it != enabled_map_.end()) ? it->second : rule.default_enabled;
    return callback(rule, enabled);
  });
}

std::vector<std::pair<PushRule, bool>> FilteredPushRules::rules() const {
  std::vector<std::pair<PushRule, bool>> out;
  for_each_rule([&](const PushRule& rule, bool enabled) {
    out.emplace_back(rule, enabled);
    return true;
  });
  return out;
}

// ============================================================================
// format_push_rules_for_user (перевод synapse/push/clientformat.py)
// ============================================================================

pcp::Json format_push_rules_for_user(
    const pcp::types::UserID& user,
    const FilteredPushRules& ruleslist) {
  pcp::Json global_obj = pcp::Json::object();
  for (const auto& entry : priority_class_map()) {
    global_obj[entry.first] = pcp::Json::array();
  }

  const auto& inverse_map = priority_class_inverse_map();

  ruleslist.for_each_rule([&](const PushRule& r, bool enabled) -> bool {
    const auto kind_it = inverse_map.find(r.priority_class);
    if (kind_it == inverse_map.end()) {
      return true;
    }
    const std::string& template_name = kind_it->second;

    auto maybe_template = rule_to_template(r);
    if (!maybe_template.has_value()) {
      return true;
    }

    pcp::Json template_rule = std::move(*maybe_template);
    convert_type_to_value(template_rule, user);
    template_rule["enabled"] = enabled;

    if (const auto conds_it = template_rule.find("conditions");
        conds_it != template_rule.end() && conds_it->is_array()) {
      for (auto& cond : *conds_it) {
        if (cond.is_object()) {
          cond.erase("_cache_key");
          convert_type_to_value(cond, user);
        }
      }
    }

    global_obj[template_name].push_back(std::move(template_rule));
    return true;
  });

  return pcp::Json{{"global", std::move(global_obj)}};
}

// ============================================================================
// Сериализация типов email-уведомлений (synapse/push/push_types.py)
// ============================================================================

pcp::Json EmailReason::to_json() const {
  pcp::Json obj = pcp::Json::object();
  obj["room_id"] = room_id;
  obj["now"] = now;
  if (room_name.has_value()) {
    obj["room_name"] = *room_name;
  } else {
    obj["room_name"] = nullptr;
  }
  obj["received_at"] = received_at;
  obj["delay_before_mail_ms"] = delay_before_mail_ms;
  obj["last_sent_ts"] = last_sent_ts;
  obj["throttle_ms"] = throttle_ms;
  return obj;
}

EmailReason EmailReason::from_json(const pcp::Json& j) {
  EmailReason r;
  if (!j.is_object()) {
    return r;
  }
  if (j.contains("room_id") && j["room_id"].is_string()) {
    r.room_id = j["room_id"].get<std::string>();
  }
  if (j.contains("now") && j["now"].is_number_integer()) {
    r.now = j["now"].get<std::int64_t>();
  }
  if (j.contains("room_name") && j["room_name"].is_string()) {
    r.room_name = j["room_name"].get<std::string>();
  }
  if (j.contains("received_at") && j["received_at"].is_number_integer()) {
    r.received_at = j["received_at"].get<std::int64_t>();
  }
  if (j.contains("delay_before_mail_ms") &&
      j["delay_before_mail_ms"].is_number_integer()) {
    r.delay_before_mail_ms = j["delay_before_mail_ms"].get<std::int64_t>();
  }
  if (j.contains("last_sent_ts") && j["last_sent_ts"].is_number_integer()) {
    r.last_sent_ts = j["last_sent_ts"].get<std::int64_t>();
  }
  if (j.contains("throttle_ms") && j["throttle_ms"].is_number_integer()) {
    r.throttle_ms = j["throttle_ms"].get<std::int64_t>();
  }
  return r;
}

void to_json(pcp::Json& j, const EmailReason& reason) { j = reason.to_json(); }
void from_json(const pcp::Json& j, EmailReason& reason) {
  reason = EmailReason::from_json(j);
}

pcp::Json MessageVars::to_json() const {
  pcp::Json obj = pcp::Json::object();
  obj["event_type"] = event_type;
  obj["is_historical"] = is_historical;
  obj["id"] = id;
  obj["ts"] = ts;
  obj["sender_name"] = sender_name;
  if (sender_avatar_url.has_value()) {
    obj["sender_avatar_url"] = *sender_avatar_url;
  } else {
    obj["sender_avatar_url"] = nullptr;
  }
  obj["sender_hash"] = sender_hash;
  if (has_msgtype || msgtype.has_value()) {
    if (msgtype.has_value()) {
      obj["msgtype"] = *msgtype;
    } else {
      obj["msgtype"] = nullptr;
    }
  }
  if (body_text_html.has_value()) {
    obj["body_text_html"] = *body_text_html;
  }
  if (body_text_plain.has_value()) {
    obj["body_text_plain"] = *body_text_plain;
  }
  if (image_url.has_value()) {
    obj["image_url"] = *image_url;
  }
  return obj;
}

MessageVars MessageVars::from_json(const pcp::Json& j) {
  MessageVars m;
  if (!j.is_object()) {
    return m;
  }
  if (j.contains("event_type") && j["event_type"].is_string()) {
    m.event_type = j["event_type"].get<std::string>();
  }
  if (j.contains("is_historical") && j["is_historical"].is_boolean()) {
    m.is_historical = j["is_historical"].get<bool>();
  }
  if (j.contains("id") && j["id"].is_string()) {
    m.id = j["id"].get<std::string>();
  }
  if (j.contains("ts") && j["ts"].is_number_integer()) {
    m.ts = j["ts"].get<std::int64_t>();
  }
  if (j.contains("sender_name") && j["sender_name"].is_string()) {
    m.sender_name = j["sender_name"].get<std::string>();
  }
  if (j.contains("sender_avatar_url") && j["sender_avatar_url"].is_string()) {
    m.sender_avatar_url = j["sender_avatar_url"].get<std::string>();
  }
  if (j.contains("sender_hash") && j["sender_hash"].is_number_integer()) {
    m.sender_hash = j["sender_hash"].get<std::int64_t>();
  }
  if (j.contains("msgtype")) {
    m.has_msgtype = true;
    if (j["msgtype"].is_string()) {
      m.msgtype = j["msgtype"].get<std::string>();
    }
  }
  if (j.contains("body_text_html") && j["body_text_html"].is_string()) {
    m.body_text_html = j["body_text_html"].get<std::string>();
  }
  if (j.contains("body_text_plain") && j["body_text_plain"].is_string()) {
    m.body_text_plain = j["body_text_plain"].get<std::string>();
  }
  if (j.contains("image_url") && j["image_url"].is_string()) {
    m.image_url = j["image_url"].get<std::string>();
  }
  return m;
}

void to_json(pcp::Json& j, const MessageVars& vars) { j = vars.to_json(); }
void from_json(const pcp::Json& j, MessageVars& vars) {
  vars = MessageVars::from_json(j);
}

pcp::Json NotifVars::to_json() const {
  pcp::Json obj = pcp::Json::object();
  obj["link"] = link;
  if (ts.has_value()) {
    obj["ts"] = *ts;
  } else {
    obj["ts"] = nullptr;
  }
  pcp::Json msgs = pcp::Json::array();
  for (const auto& m : messages) {
    msgs.push_back(m.to_json());
  }
  obj["messages"] = std::move(msgs);
  return obj;
}

NotifVars NotifVars::from_json(const pcp::Json& j) {
  NotifVars n;
  if (!j.is_object()) {
    return n;
  }
  if (j.contains("link") && j["link"].is_string()) {
    n.link = j["link"].get<std::string>();
  }
  if (j.contains("ts") && j["ts"].is_number_integer()) {
    n.ts = j["ts"].get<std::int64_t>();
  }
  if (j.contains("messages") && j["messages"].is_array()) {
    for (const auto& item : j["messages"]) {
      n.messages.push_back(MessageVars::from_json(item));
    }
  }
  return n;
}

void to_json(pcp::Json& j, const NotifVars& vars) { j = vars.to_json(); }
void from_json(const pcp::Json& j, NotifVars& vars) {
  vars = NotifVars::from_json(j);
}

pcp::Json RoomVars::to_json() const {
  pcp::Json obj = pcp::Json::object();
  if (title.has_value()) {
    obj["title"] = *title;
  } else {
    obj["title"] = nullptr;
  }
  obj["hash"] = hash;
  obj["invite"] = invite;
  pcp::Json notif_arr = pcp::Json::array();
  for (const auto& n : notifs) {
    notif_arr.push_back(n.to_json());
  }
  obj["notifs"] = std::move(notif_arr);
  obj["link"] = link;
  if (avatar_url.has_value()) {
    obj["avatar_url"] = *avatar_url;
  } else {
    obj["avatar_url"] = nullptr;
  }
  return obj;
}

RoomVars RoomVars::from_json(const pcp::Json& j) {
  RoomVars r;
  if (!j.is_object()) {
    return r;
  }
  if (j.contains("title") && j["title"].is_string()) {
    r.title = j["title"].get<std::string>();
  }
  if (j.contains("hash") && j["hash"].is_number_integer()) {
    r.hash = j["hash"].get<std::int64_t>();
  }
  if (j.contains("invite") && j["invite"].is_boolean()) {
    r.invite = j["invite"].get<bool>();
  }
  if (j.contains("notifs") && j["notifs"].is_array()) {
    for (const auto& item : j["notifs"]) {
      r.notifs.push_back(NotifVars::from_json(item));
    }
  }
  if (j.contains("link") && j["link"].is_string()) {
    r.link = j["link"].get<std::string>();
  }
  if (j.contains("avatar_url") && j["avatar_url"].is_string()) {
    r.avatar_url = j["avatar_url"].get<std::string>();
  }
  return r;
}

void to_json(pcp::Json& j, const RoomVars& vars) { j = vars.to_json(); }
void from_json(const pcp::Json& j, RoomVars& vars) {
  vars = RoomVars::from_json(j);
}

pcp::Json TemplateVars::to_json() const {
  pcp::Json obj = pcp::Json::object();
  if (app_name.has_value()) obj["app_name"] = *app_name;
  if (server_name.has_value()) obj["server_name"] = *server_name;
  if (link.has_value()) obj["link"] = *link;
  if (user_display_name.has_value()) obj["user_display_name"] = *user_display_name;
  if (unsubscribe_link.has_value()) obj["unsubscribe_link"] = *unsubscribe_link;
  if (summary_text.has_value()) obj["summary_text"] = *summary_text;
  if (rooms.has_value()) {
    pcp::Json arr = pcp::Json::array();
    for (const auto& room : *rooms) {
      arr.push_back(room.to_json());
    }
    obj["rooms"] = std::move(arr);
  }
  if (reason.has_value()) obj["reason"] = reason->to_json();
  return obj;
}

TemplateVars TemplateVars::from_json(const pcp::Json& j) {
  TemplateVars t;
  if (!j.is_object()) {
    return t;
  }
  if (j.contains("app_name") && j["app_name"].is_string()) {
    t.app_name = j["app_name"].get<std::string>();
  }
  if (j.contains("server_name") && j["server_name"].is_string()) {
    t.server_name = j["server_name"].get<std::string>();
  }
  if (j.contains("link") && j["link"].is_string()) {
    t.link = j["link"].get<std::string>();
  }
  if (j.contains("user_display_name") && j["user_display_name"].is_string()) {
    t.user_display_name = j["user_display_name"].get<std::string>();
  }
  if (j.contains("unsubscribe_link") && j["unsubscribe_link"].is_string()) {
    t.unsubscribe_link = j["unsubscribe_link"].get<std::string>();
  }
  if (j.contains("summary_text") && j["summary_text"].is_string()) {
    t.summary_text = j["summary_text"].get<std::string>();
  }
  if (j.contains("rooms") && j["rooms"].is_array()) {
    std::vector<RoomVars> rlist;
    rlist.reserve(j["rooms"].size());
    for (const auto& item : j["rooms"]) {
      rlist.push_back(RoomVars::from_json(item));
    }
    t.rooms = std::move(rlist);
  }
  if (j.contains("reason") && j["reason"].is_object()) {
    t.reason = EmailReason::from_json(j["reason"]);
  }
  return t;
}

void to_json(pcp::Json& j, const TemplateVars& vars) { j = vars.to_json(); }
void from_json(const pcp::Json& j, TemplateVars& vars) {
  vars = TemplateVars::from_json(j);
}

}  // namespace pcp::push
