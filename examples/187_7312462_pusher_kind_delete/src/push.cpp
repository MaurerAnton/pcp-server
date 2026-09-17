// push.cpp — see push.hpp. JSON wire forms follow ruma's serde:
//   notify/dont_notify, {"set_tweak":…[, "value":…]},
//   {"kind":"event_match","key","pattern"}, {"kind":"contains_display_name"},
//   {"kind":"room_member_count","is"}, {"kind":"sender_notification_permission","key"}.

#include "push.hpp"

namespace push {
namespace {

nlohmann::json tweak_sound(const std::string& v) {
  return {{"set_tweak", "sound"}, {"value", v}};
}
nlohmann::json tweak_highlight(bool v) {
  return {{"set_tweak", "highlight"}, {"value", v}};
}
nlohmann::json event_match(const std::string& key, const std::string& pattern) {
  return {{"kind", "event_match"}, {"key", key}, {"pattern", pattern}};
}

nlohmann::json conditional_rule(const std::string& rule_id,
                                const nlohmann::json& actions, bool enabled,
                                const nlohmann::json& conditions) {
  return {{"rule_id", rule_id},
          {"default", true},
          {"enabled", enabled},
          {"conditions", conditions},
          {"actions", actions}};
}

}  // namespace

nlohmann::json default_ruleset(const std::string& localpart) {
  using json = nlohmann::json;
  const json notify = "notify";
  const json dont_notify = "dont_notify";

  json content = json::array();
  content.push_back({{"rule_id", ".m.rule.contains_user_name"},
                     {"default", true},
                     {"enabled", true},
                     {"pattern", localpart},
                     {"actions",
                      {notify, tweak_sound("default"), tweak_highlight(true)}}});

  auto cond = [&](const std::string& id, const json& actions, bool enabled,
                  const json& conditions) {
    return conditional_rule(id, actions, enabled, conditions);
  };

  json override = json::array(
      {cond(".m.rule.master", {dont_notify}, false, json::array()),
       cond(".m.rule.suppress_notices", {dont_notify}, true,
            {event_match("content.msgtype", "m.notice")}),
       cond(".m.rule.invite_for_me",
            {notify, tweak_sound("default"), tweak_highlight(false)}, true,
            {event_match("content.membership", "m.invite")}),
       cond(".m.rule.member_event", {dont_notify}, true,
            {event_match("content.membership", "type")}),
       cond(".m.rule.contains_display_name",
            {notify, tweak_sound("default"), tweak_highlight(true)}, true,
            {{{"kind", "contains_display_name"}}}),
       cond(".m.rule.tombstone",
            {notify, tweak_highlight(true)}, true,
            {event_match("type", "m.room.tombstone"),
             event_match("state_key", "")}),
       cond(".m.rule.roomnotif",
            {notify, tweak_highlight(true)}, true,
            {event_match("content.body", "@room"),
             {{"kind", "sender_notification_permission"}, {"key", "room"}}})});

  json underride = json::array(
      {cond(".m.rule.call",
            {notify, tweak_sound("ring"), tweak_highlight(false)}, true,
            {event_match("type", "m.call.invite")}),
       cond(".m.rule.encrypted_room_one_to_one",
            {notify, tweak_sound("default"), tweak_highlight(false)}, true,
            {{{"kind", "room_member_count"}, {"is", "2"}},
             event_match("type", "m.room.encrypted")}),
       cond(".m.rule.room_one_to_one",
            {notify, tweak_sound("default"), tweak_highlight(false)}, true,
            {{{"kind", "room_member_count"}, {"is", "2"}},
             event_match("type", "m.room.message")}),
       cond(".m.rule.message",
            {notify, tweak_highlight(false)}, true,
            {event_match("type", "m.room.message")}),
       cond(".m.rule.encrypted",
            {notify, tweak_highlight(false)}, true,
            {event_match("type", "m.room.encrypted")})});

  return {{"global",
           {{"override", std::move(override)},
            {"content", std::move(content)},
            {"room", json::array()},
            {"sender", json::array()},
            {"underride", std::move(underride)}}}};
}

bool valid_kind(const std::string& kind) {
  return kind == "override" || kind == "underride" || kind == "content" ||
         kind == "room" || kind == "sender";
}

namespace {
nlohmann::json* find_in(nlohmann::json& global, const std::string& kind,
                        const std::string& rule_id) {
  if (!valid_kind(kind) || !global.contains(kind) || !global[kind].is_array())
    return nullptr;
  for (auto& rule : global[kind]) {
    if (rule.is_object() && rule.value("rule_id", "") == rule_id) return &rule;
  }
  return nullptr;
}
const nlohmann::json* find_in(const nlohmann::json& global,
                              const std::string& kind,
                              const std::string& rule_id) {
  if (!valid_kind(kind) || !global.contains(kind) || !global[kind].is_array())
    return nullptr;
  for (const auto& rule : global[kind]) {
    if (rule.is_object() && rule.value("rule_id", "") == rule_id) return &rule;
  }
  return nullptr;
}
}  // namespace

nlohmann::json* find_rule(nlohmann::json& global, const std::string& kind,
                          const std::string& rule_id) {
  return find_in(global, kind, rule_id);
}
const nlohmann::json* find_rule(const nlohmann::json& global,
                                const std::string& kind,
                                const std::string& rule_id) {
  return find_in(global, kind, rule_id);
}

nlohmann::json make_rule(const std::string& kind, const std::string& rule_id,
                         const nlohmann::json& body) {
  nlohmann::json rule{{"rule_id", rule_id},
                      {"default", false},
                      {"enabled", true},
                      {"actions", body.value("actions", nlohmann::json::array())}};
  if (kind == "override" || kind == "underride") {
    rule["conditions"] = body.value("conditions", nlohmann::json::array());
  } else if (kind == "content") {
    rule["pattern"] = body.value("pattern", "");
  }
  return rule;
}

}  // namespace push
