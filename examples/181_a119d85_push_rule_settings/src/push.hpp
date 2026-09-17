// push.hpp — translation of Conduit commits a119d85 / 265fab8
// ("feature: push rule settings").
//
// Upstream keeps the per-user global push ruleset in the m.push_rules
// account-data event (seeded from push_rules::default_pushrules at
// registration) and exposes per-rule get/set/enabled/actions/delete
// endpoints. This port stores the same JSON ruleset in a dedicated
// userid_pushrules tree (no account-data store exists in this base).

#pragma once

#include <nlohmann/json.hpp>

#include <string>

class Data;

namespace push {

// Server-default global push ruleset for a fresh user. Mirrors upstream
// push_rules::default_pushrules, including its quirks (e.g. the
// .m.rule.member_event pattern is verbatim "type").
nlohmann::json default_ruleset(const std::string& localpart);

// Rule kinds addressable under /pushrules/global/<kind>/<ruleId>.
bool valid_kind(const std::string& kind);

// Mutable/const lookup of a rule object inside global.<kind> by rule_id.
// Returns nullptr for unknown kinds or missing rules.
nlohmann::json* find_rule(nlohmann::json& global, const std::string& kind,
                          const std::string& rule_id);
const nlohmann::json* find_rule(const nlohmann::json& global,
                                const std::string& kind,
                                const std::string& rule_id);

// Build the stored rule object for PUT (default:false, enabled:true).
// Conditional kinds (override/underride) take conditions (default []);
// content takes pattern (default ""); room/sender take neither.
nlohmann::json make_rule(const std::string& kind, const std::string& rule_id,
                         const nlohmann::json& body);

}  // namespace push
