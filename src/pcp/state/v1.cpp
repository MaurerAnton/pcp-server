#include "pcp/state/v1.hpp"

#include "pcp/api/errors.hpp"
#include "pcp/crypto/event_signing.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/util/hash.hpp"
#include "pcp/util/stringutils.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::state {

namespace {

using pcp::api::AuthError;
using pcp::api::Codes;
using pcp::api::CREATOR_POWER_LEVEL;
using pcp::api::EventContentFields;
using pcp::api::EventFormatVersions;
using pcp::api::EventTypes;
using pcp::api::JoinRules;
using pcp::api::Membership;
using pcp::api::RoomVersion;
using pcp::api::SynapseError;
using pcp::api::UnstableSpecAuthError;
using pcp::events::EventBase;
using pcp::types::UserID;
using pcp::types::get_domain_from_id;

std::shared_ptr<pcp::logging::Logger> v1_logger() {
  return pcp::logging::get_logger("synapse.state.v1");
}

std::shared_ptr<pcp::logging::Logger> auth_logger() {
  return pcp::logging::get_logger("synapse.event_auth");
}

[[nodiscard]] bool can_federate(const StateEventMap& auth_events) {
  const auto it = auth_events.find(create_state_key());
  if (it == auth_events.end() || !it->second) {
    return false;
  }
  const auto& content = it->second->content();
  if (!content.is_object()) {
    return true;
  }
  const auto fed_it = content.find(std::string(EventContentFields::FEDERATE));
  if (fed_it == content.end()) {
    return true;
  }
  return fed_it->is_boolean() && fed_it->get<bool>();
}

void check_joined_room(
    const EventPtr& member,
    std::string_view user_id,
    std::string_view room_id) {
  const auto membership = member ? member->membership() : std::nullopt;
  if (!membership.has_value() || *membership != Membership::JOIN) {
    throw AuthError(
        403,
        "User " + std::string(user_id) + " not in room " + std::string(room_id) +
            " (" + (member ? member->repr() : std::string("None")) + ")");
  }
}

void check_event_sender_in_room(
    const EventBase& event, const StateEventMap& auth_events) {
  const StateKey key{std::string(EventTypes::Member), event.sender()};
  const auto it = auth_events.find(key);
  const EventPtr member = (it != auth_events.end()) ? it->second : nullptr;
  check_joined_room(member, event.sender(), event.room_id());
}

[[nodiscard]] std::vector<pcp::Json> get_public_keys(const EventBase& invite_event) {
  std::vector<pcp::Json> public_keys;
  const auto& content = invite_event.content();
  if (!content.is_object()) {
    return public_keys;
  }

  if (const auto it = content.find("public_key"); it != content.end()) {
    pcp::Json obj = pcp::Json::object();
    obj["public_key"] = *it;
    if (const auto url_it = content.find("key_validity_url"); url_it != content.end()) {
      obj["key_validity_url"] = *url_it;
    }
    public_keys.push_back(std::move(obj));
  }

  if (const auto it = content.find("public_keys");
      it != content.end() && it->is_array()) {
    for (const auto& entry : *it) {
      public_keys.push_back(entry);
    }
  }
  return public_keys;
}

[[nodiscard]] bool verify_third_party_invite(
    const EventBase& event, const StateEventMap& auth_events) {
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
  const auto& signed_obj = *signed_it;
  if (!signed_obj.contains("mxid") || !signed_obj.contains("token") ||
      !signed_obj.contains("signatures")) {
    return false;
  }
  if (!signed_obj["mxid"].is_string() || !signed_obj["token"].is_string() ||
      !signed_obj["signatures"].is_object()) {
    return false;
  }

  const std::string& token = signed_obj["token"].get_ref<const std::string&>();
  const auto invite_it =
      auth_events.find(StateKey{std::string(EventTypes::ThirdPartyInvite), token});
  if (invite_it == auth_events.end() || !invite_it->second) {
    return false;
  }
  const EventPtr& invite_event = invite_it->second;

  if (invite_event->sender() != event.sender()) {
    return false;
  }
  if (!event.state_key().has_value() ||
      signed_obj["mxid"].get_ref<const std::string&>() != *event.state_key()) {
    return false;
  }

  const auto& signatures = signed_obj["signatures"];
  for (const auto& public_key_object : get_public_keys(*invite_event)) {
    if (!public_key_object.is_object()) {
      continue;
    }
    const auto pk_it = public_key_object.find("public_key");
    if (pk_it == public_key_object.end() || !pk_it->is_string()) {
      continue;
    }
    const std::string& public_key_b64 = pk_it->get_ref<const std::string&>();

    try {
      const auto decoded_key = pcp::util::b64decode_unpadded(public_key_b64);
      for (auto srv_it = signatures.begin(); srv_it != signatures.end(); ++srv_it) {
        if (!srv_it.value().is_object()) {
          continue;
        }
        const std::string& server = srv_it.key();
        for (auto key_it = srv_it.value().begin(); key_it != srv_it.value().end();
             ++key_it) {
          const std::string& key_name = key_it.key();
          if (!key_name.starts_with("ed25519:")) {
            continue;
          }
          const auto verify_key =
              pcp::crypto::decode_verify_key_bytes(key_name, decoded_key);
          pcp::crypto::verify_signed_json(signed_obj, server, verify_key);
          return true;
        }
      }
    } catch (const pcp::crypto::SignatureVerifyException&) {
      continue;
    } catch (const std::invalid_argument&) {
      continue;
    } catch (const std::runtime_error&) {
      continue;
    }
  }

  return false;
}

void is_membership_change_allowed(
    const RoomVersion& room_version,
    const EventBase& event,
    const StateEventMap& auth_events) {
  const auto membership_opt = event.membership();
  if (!membership_opt.has_value()) {
    throw AuthError(403, "Membership event missing string 'membership' property");
  }
  if (!event.state_key().has_value()) {
    throw AuthError(403, "Membership event must have a state_key");
  }

  const std::string& membership = *membership_opt;
  const std::string& target_user_id = *event.state_key();

  // Особый случай: вход создателя комнаты сразу после m.room.create.
  const auto prev_ids = event.prev_event_ids();
  if (prev_ids.size() == 1 && membership == Membership::JOIN) {
    const auto create_it = auth_events.find(create_state_key());
    if (create_it != auth_events.end() && create_it->second &&
        prev_ids[0] == create_it->second->event_id()) {
      const EventPtr& create = create_it->second;
      std::optional<std::string> creator;
      if (room_version.implicit_room_creator) {
        creator = create->sender();
      } else if (create->content().is_object()) {
        const auto cr_it =
            create->content().find(std::string(EventContentFields::ROOM_CREATOR));
        if (cr_it != create->content().end() && cr_it->is_string()) {
          creator = cr_it->get<std::string>();
        }
      }
      if (creator.has_value() && *creator == target_user_id) {
        return;
      }
    }
  }

  // Для проверки флага m.federate обязательно требуется событие m.room.create.
  const auto create_it = auth_events.find(create_state_key());
  if (create_it == auth_events.end() || !create_it->second) {
    throw AuthError(403, "Create event missing from auth_events");
  }
  const std::string creating_domain = get_domain_from_id(create_it->second->sender());
  const std::string target_domain = get_domain_from_id(target_user_id);
  if (creating_domain != target_domain) {
    if (!can_federate(auth_events)) {
      throw AuthError(403, "This room has been marked as unfederatable.");
    }
  }

  // Состояние членства отправителя (caller).
  const auto caller_it =
      auth_events.find(StateKey{std::string(EventTypes::Member), event.sender()});
  const EventPtr caller = (caller_it != auth_events.end()) ? caller_it->second : nullptr;

  const auto caller_membership = caller ? caller->membership() : std::nullopt;
  const bool caller_in_room =
      caller_membership.has_value() && *caller_membership == Membership::JOIN;
  const bool caller_invited =
      caller_membership.has_value() && *caller_membership == Membership::INVITE;
  const bool caller_knocked =
      caller_membership.has_value() && room_version.knock_join_rule &&
      *caller_membership == Membership::KNOCK;

  // Состояние членства целевого пользователя (target).
  const auto target_it =
      auth_events.find(StateKey{std::string(EventTypes::Member), target_user_id});
  const EventPtr target = (target_it != auth_events.end()) ? target_it->second : nullptr;

  const auto target_membership = target ? target->membership() : std::nullopt;
  const bool target_in_room =
      target_membership.has_value() && *target_membership == Membership::JOIN;
  const bool target_banned =
      target_membership.has_value() && *target_membership == Membership::BAN;

  // Правило входа в комнату (по умолчанию invite).
  std::string join_rule(JoinRules::INVITE);
  const auto jr_it =
      auth_events.find(StateKey{std::string(EventTypes::JoinRules), ""});
  if (jr_it != auth_events.end() && jr_it->second && jr_it->second->content().is_object()) {
    const auto field_it = jr_it->second->content().find("join_rule");
    if (field_it != jr_it->second->content().end() && field_it->is_string()) {
      join_rule = field_it->get<std::string>();
    }
  }

  const std::int64_t user_level = get_user_power_level(event.sender(), auth_events);
  const std::int64_t target_level = get_user_power_level(target_user_id, auth_events);
  const std::int64_t invite_level = get_named_level(auth_events, "invite", 0);
  const std::int64_t ban_level = get_named_level(auth_events, "ban", 50);

  // Приглашение по third_party_invite проверяется по подписи 3PID-ключа.
  if (membership == Membership::INVITE && event.content().is_object() &&
      event.content().contains("third_party_invite")) {
    if (!verify_third_party_invite(event, auth_events)) {
      throw AuthError(403, "You are not invited to this room.");
    }
    if (target_banned) {
      throw AuthError(403, target_user_id + " is banned from the room");
    }
    return;
  }

  // Для изменений членства, кроме join и knock, отправитель должен быть в комнате
  // (за исключением отклонения собственного приглашения или отзыва собственного knock).
  if (membership != Membership::JOIN && membership != Membership::KNOCK) {
    if ((caller_invited || caller_knocked) && membership == Membership::LEAVE &&
        target_user_id == event.sender()) {
      return;
    }
    if (!caller_in_room) {
      throw UnstableSpecAuthError(
          403,
          event.sender() + " not in room " + event.room_id() + ".",
          Codes::NOT_JOINED);
    }
  }

  if (membership == Membership::INVITE) {
    if (target_banned) {
      throw AuthError(403, target_user_id + " is banned from the room");
    }
    if (target_in_room) {
      throw UnstableSpecAuthError(
          403,
          target_user_id + " is already in the room.",
          Codes::ALREADY_JOINED);
    }
    if (user_level < invite_level) {
      throw UnstableSpecAuthError(
          403,
          "You don't have permission to invite users",
          Codes::INSUFFICIENT_POWER);
    }
  } else if (membership == Membership::JOIN) {
    if (event.sender() != target_user_id) {
      throw AuthError(403, "Cannot force another user to join.");
    }
    if (target_banned) {
      throw AuthError(403, "You are banned from this room");
    }
    if (join_rule == JoinRules::PUBLIC) {
      // Вход разрешён.
    } else if ((room_version.restricted_join_rule && join_rule == JoinRules::RESTRICTED) ||
               (room_version.knock_restricted_join_rule &&
                join_rule == JoinRules::KNOCK_RESTRICTED)) {
      if (!caller_in_room && !caller_invited) {
        std::optional<std::string> authorising_user;
        if (event.content().is_object()) {
          const auto auth_it =
              event.content().find(std::string(EventContentFields::AUTHORISING_USER));
          if (auth_it != event.content().end() && auth_it->is_string()) {
            authorising_user = auth_it->get<std::string>();
          }
        }
        if (!authorising_user.has_value()) {
          throw AuthError(403, "Join event is missing authorising user.");
        }

        const auto auth_member_it = auth_events.find(
            StateKey{std::string(EventTypes::Member), *authorising_user});
        const EventPtr auth_member =
            (auth_member_it != auth_events.end()) ? auth_member_it->second : nullptr;
        check_joined_room(auth_member, *authorising_user, event.room_id());

        const std::int64_t authorising_user_level =
            get_user_power_level(*authorising_user, auth_events);
        if (authorising_user_level < invite_level) {
          throw AuthError(403, "Join event authorised by invalid server.");
        }
      }
    } else if (join_rule == JoinRules::INVITE ||
               (room_version.knock_join_rule && join_rule == JoinRules::KNOCK) ||
               (room_version.knock_restricted_join_rule &&
                join_rule == JoinRules::KNOCK_RESTRICTED)) {
      if (!(caller_in_room || caller_invited)) {
        throw AuthError(403, "You are not invited to this room.");
      }
    } else {
      throw AuthError(403, "You are not allowed to join this room");
    }
  } else if (membership == Membership::LEAVE) {
    if (target_banned && user_level < ban_level) {
      throw UnstableSpecAuthError(
          403,
          "You cannot unban user " + target_user_id + ".",
          Codes::INSUFFICIENT_POWER);
    }
    if (target_user_id != event.sender()) {
      const std::int64_t kick_level = get_named_level(auth_events, "kick", 50);
      if (user_level < kick_level || user_level <= target_level) {
        throw UnstableSpecAuthError(
            403,
            "You cannot kick user " + target_user_id + ".",
            Codes::INSUFFICIENT_POWER);
      }
    }
  } else if (membership == Membership::BAN) {
    if (user_level < ban_level) {
      throw UnstableSpecAuthError(
          403,
          "You don't have permission to ban",
          Codes::INSUFFICIENT_POWER);
    }
    if (user_level <= target_level) {
      throw UnstableSpecAuthError(
          403,
          "You don't have permission to ban this user",
          Codes::INSUFFICIENT_POWER);
    }
  } else if (room_version.knock_join_rule && membership == Membership::KNOCK) {
    if (join_rule != JoinRules::KNOCK &&
        (!room_version.knock_restricted_join_rule ||
         join_rule != JoinRules::KNOCK_RESTRICTED)) {
      throw AuthError(403, "You don't have permission to knock");
    }
    if (target_user_id != event.sender()) {
      throw AuthError(403, "You cannot knock for other users");
    }
    if (target_in_room) {
      throw UnstableSpecAuthError(
          403,
          "You cannot knock on a room you are already in",
          Codes::ALREADY_JOINED);
    }
    if (caller_invited) {
      throw AuthError(403, "You are already invited to this room");
    }
    if (target_banned) {
      throw AuthError(403, "You are banned from this room");
    }
  } else {
    throw AuthError(500, "Unknown membership " + membership);
  }
}

void can_send_event(const EventBase& event, const StateEventMap& auth_events) {
  const auto& state_key = event.get_state_key();
  const EventPtr power_levels_event = get_power_level_event(auth_events);

  const std::int64_t send_level =
      get_send_level(event.type(), state_key, power_levels_event);
  const std::int64_t user_level = get_user_power_level(event.sender(), auth_events);

  if (user_level < send_level) {
    throw UnstableSpecAuthError(
        403,
        "You don't have permission to post that to the room. user_level (" +
            std::to_string(user_level) + ") < send_level (" +
            std::to_string(send_level) + ")",
        Codes::INSUFFICIENT_POWER);
  }

  if (state_key.has_value() && !state_key->empty() && state_key->front() == '@' &&
      *state_key != event.sender()) {
    if (event.room_version().msc3757_enabled) {
      const std::size_t colon_idx = state_key->find(':', 1);
      if (colon_idx == std::string::npos) {
        throw SynapseError(
            400,
            "State key neither equals a valid user ID, nor starts with one plus an underscore",
            Codes::BAD_JSON);
      }
      const std::size_t suffix_idx = state_key->find('_', colon_idx + 1);
      const std::string_view state_key_user_id =
          (suffix_idx != std::string::npos)
              ? std::string_view(*state_key).substr(0, suffix_idx)
              : std::string_view(*state_key);
      if (!UserID::is_valid(state_key_user_id)) {
        throw SynapseError(
            400,
            "State key neither equals a valid user ID, nor starts with one plus an underscore",
            Codes::BAD_JSON);
      }
      if (state_key_user_id == event.sender() ||
          user_level > get_user_power_level(state_key_user_id, auth_events)) {
        return;
      }
    }
    throw AuthError(403, "You are not allowed to set others state");
  }
}

void check_power_levels(
    const RoomVersion& room_version,
    const EventBase& event,
    const StateEventMap& auth_events) {
  const auto& content = event.content();
  const pcp::Json empty_obj = pcp::Json::object();

  const pcp::Json* user_list_ptr = &empty_obj;
  if (content.is_object()) {
    if (const auto it = content.find("users"); it != content.end()) {
      if (!it->is_object()) {
        throw SynapseError(400, "Not a valid users power levels dict");
      }
      user_list_ptr = &(*it);
    }
  }
  const pcp::Json& user_list = *user_list_ptr;

  // Валидация словаря users: каждый ключ — валидный UserID, значение — целое.
  for (auto it = user_list.begin(); it != user_list.end(); ++it) {
    try {
      (void)UserID::from_string(it.key());
    } catch (const std::exception&) {
      throw SynapseError(400, "Not a valid user_id: " + it.key());
    }
    try {
      (void)parse_power_level_int(it.value());
    } catch (const std::exception&) {
      throw SynapseError(400, "Not a valid power level: " + it.value().dump());
    }
  }

  // MSC4289: создатели комнаты не могут присутствовать в content.users.
  if (room_version.msc4289_creator_power_enabled) {
    const auto create_it = auth_events.find(create_state_key());
    if (create_it == auth_events.end() || !create_it->second) {
      throw SynapseError(
          400, "Cannot check power levels without a create event in auth_events");
    }
    const EventPtr& create_event = create_it->second;
    if (user_list.contains(create_event->sender())) {
      throw SynapseError(
          400,
          "Creator user " + create_event->sender() +
              " must not appear in content.users");
    }
    if (create_event->content().is_object()) {
      const auto add_it = create_event->content().find(
          std::string(EventContentFields::ADDITIONAL_CREATORS));
      if (add_it != create_event->content().end() && add_it->is_array()) {
        for (const auto& entry : *add_it) {
          if (entry.is_string() &&
              user_list.contains(entry.get_ref<const std::string&>())) {
            throw SynapseError(
                400, "Additional creators users must not appear in content.users");
          }
        }
      }
    }
  }

  // Версии комнат v10+: строгая целочисленность значений в m.room.power_levels.
  if (event.type() == EventTypes::PowerLevels &&
      room_version.enforce_int_power_levels && content.is_object()) {
    for (auto it = content.begin(); it != content.end(); ++it) {
      const std::string_view k = it.key();
      const auto& v = it.value();
      if (k == "users_default" || k == "events_default" || k == "state_default" ||
          k == "ban" || k == "redact" || k == "kick" || k == "invite") {
        if (!v.is_number_integer()) {
          throw SynapseError(400, v.dump() + " must be an integer.");
        }
      }
      if (k == "events" || k == "notifications" || k == "users") {
        bool all_ints = v.is_object();
        if (all_ints) {
          for (auto sub = v.begin(); sub != v.end(); ++sub) {
            if (!sub.value().is_number_integer()) {
              all_ints = false;
              break;
            }
          }
        }
        if (!all_ints) {
          throw SynapseError(
              400, v.dump() + " must be a dict wherein all the values are integers.");
        }
      }
    }
  }

  if (!event.state_key().has_value()) {
    return;
  }
  const StateKey key{event.type(), *event.state_key()};
  const auto curr_it = auth_events.find(key);
  if (curr_it == auth_events.end() || !curr_it->second) {
    return;
  }
  const EventPtr& current_state = curr_it->second;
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

  auto collect_section_keys = [&](const std::string& section_name) {
    std::set<std::string> keys;
    if (current_state->content().is_object()) {
      if (const auto it = current_state->content().find(section_name);
          it != current_state->content().end() && it->is_object()) {
        for (auto sub = it->begin(); sub != it->end(); ++sub) {
          keys.insert(sub.key());
        }
      }
    }
    if (content.is_object()) {
      if (const auto it = content.find(section_name);
          it != content.end() && it->is_object()) {
        for (auto sub = it->begin(); sub != it->end(); ++sub) {
          keys.insert(sub.key());
        }
      }
    }
    for (const auto& k : keys) {
      levels_to_check.emplace_back(k, section_name);
    }
  };

  collect_section_keys("users");
  collect_section_keys("events");
  if (room_version.limit_notifications_power_levels) {
    collect_section_keys("notifications");
  }

  const pcp::Json& old_state =
      current_state->content().is_object() ? current_state->content() : empty_obj;
  const pcp::Json& new_state = content.is_object() ? content : empty_obj;

  for (const auto& [level_to_check, dir] : levels_to_check) {
    const pcp::Json* old_loc = &old_state;
    const pcp::Json* new_loc = &new_state;
    if (dir.has_value()) {
      const auto old_dir = old_state.find(*dir);
      old_loc = (old_dir != old_state.end() && old_dir->is_object()) ? &(*old_dir)
                                                                     : &empty_obj;
      const auto new_dir = new_state.find(*dir);
      new_loc = (new_dir != new_state.end() && new_dir->is_object()) ? &(*new_dir)
                                                                     : &empty_obj;
    }

    std::optional<std::int64_t> old_level;
    if (const auto it = old_loc->find(level_to_check); it != old_loc->end()) {
      old_level = parse_power_level_int(*it);
    }

    std::optional<std::int64_t> new_level;
    if (const auto it = new_loc->find(level_to_check); it != new_loc->end()) {
      new_level = parse_power_level_int(*it);
    }

    if (new_level.has_value() && old_level.has_value() && *new_level == *old_level) {
      continue;
    }

    if (dir.has_value() && *dir == "users" && level_to_check != event.sender()) {
      if (old_level.has_value() && *old_level == user_level) {
        throw AuthError(
            403,
            "You don't have permission to remove ops level equal to your own");
      }
    }

    const bool old_level_too_big = old_level.has_value() && *old_level > user_level;
    const bool new_level_too_big = new_level.has_value() && *new_level > user_level;
    if (old_level_too_big || new_level_too_big) {
      throw AuthError(
          403, "You don't have permission to add ops level greater than your own");
    }
  }
}

}  // namespace

const StateKey& create_state_key() {
  static const StateKey kKey{std::string(EventTypes::Create), ""};
  return kKey;
}

const StateKey& power_levels_state_key() {
  static const StateKey kKey{std::string(EventTypes::PowerLevels), ""};
  return kKey;
}

std::int64_t parse_power_level_int(const pcp::Json& value) {
  if (value.is_number_integer()) {
    if (value.is_number_unsigned()) {
      const auto u = value.get<std::uint64_t>();
      if (u > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
        throw std::invalid_argument("Unsigned power level exceeds int64 range");
      }
      return static_cast<std::int64_t>(u);
    }
    return value.get<std::int64_t>();
  }
  if (value.is_boolean()) {
    return value.get<bool>() ? 1 : 0;
  }
  if (value.is_number_float()) {
    const double d = value.get<double>();
    if (!std::isfinite(d)) {
      throw std::invalid_argument("Non-finite float power level");
    }
    const double t = std::trunc(d);
    // Диапазон точной представимости int64 в IEEE-754 double: [-2^63, 2^63).
    constexpr double kMinInt64 = -9223372036854775808.0;
    constexpr double kMaxInt64Exclusive = 9223372036854775808.0;
    if (t < kMinInt64 || t >= kMaxInt64Exclusive) {
      throw std::invalid_argument("Float power level exceeds int64 range");
    }
    return static_cast<std::int64_t>(t);
  }
  if (value.is_string()) {
    std::string_view sv = value.get_ref<const std::string&>();
    while (!sv.empty() &&
           (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\r' ||
            sv.front() == '\n')) {
      sv.remove_prefix(1);
    }
    while (!sv.empty() &&
           (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\r' ||
            sv.back() == '\n')) {
      sv.remove_suffix(1);
    }
    if (sv.empty()) {
      throw std::invalid_argument("Empty power level string");
    }
    if (sv.front() == '+') {
      sv.remove_prefix(1);
      if (sv.empty() || sv.front() == '-' || sv.front() == '+') {
        throw std::invalid_argument("Invalid power level string");
      }
    }
    std::int64_t parsed = 0;
    const auto res = std::from_chars(sv.data(), sv.data() + sv.size(), parsed);
    if (res.ec != std::errc{} || res.ptr != sv.data() + sv.size()) {
      throw std::invalid_argument("Invalid integer power level string");
    }
    return parsed;
  }
  throw std::invalid_argument("Power level value is not convertible to int");
}

std::set<StateKey> auth_types_for_event(
    const RoomVersion& room_version, const EventBase& event) {
  if (event.type() == EventTypes::Create) {
    return {};
  }

  std::set<StateKey> auth_types = {
      power_levels_state_key(),
      StateKey{std::string(EventTypes::Member), event.sender()},
      create_state_key(),
  };

  if (event.type() == EventTypes::Member) {
    const auto membership_opt = event.membership();
    if (membership_opt.has_value()) {
      const std::string& membership = *membership_opt;
      if (membership == Membership::JOIN || membership == Membership::INVITE ||
          membership == Membership::KNOCK) {
        auth_types.emplace(std::string(EventTypes::JoinRules), "");
      }

      if (event.state_key().has_value()) {
        auth_types.emplace(std::string(EventTypes::Member), *event.state_key());
      }

      if (membership == Membership::INVITE && event.content().is_object()) {
        const auto tpi_it = event.content().find("third_party_invite");
        if (tpi_it != event.content().end() && tpi_it->is_object()) {
          const auto signed_it = tpi_it->find("signed");
          if (signed_it != tpi_it->end() && signed_it->is_object()) {
            const auto token_it = signed_it->find("token");
            if (token_it != signed_it->end() && token_it->is_string()) {
              auth_types.emplace(
                  std::string(EventTypes::ThirdPartyInvite),
                  token_it->get<std::string>());
            }
          }
        }
      }

      if (room_version.restricted_join_rule && membership == Membership::JOIN &&
          event.content().is_object()) {
        const auto auth_it =
            event.content().find(std::string(EventContentFields::AUTHORISING_USER));
        if (auth_it != event.content().end() && auth_it->is_string()) {
          auth_types.emplace(
              std::string(EventTypes::Member), auth_it->get<std::string>());
        }
      }
    } else if (event.state_key().has_value()) {
      auth_types.emplace(std::string(EventTypes::Member), *event.state_key());
    }
  }

  return auth_types;
}

EventPtr get_power_level_event(const StateEventMap& auth_events) {
  const auto it = auth_events.find(power_levels_state_key());
  return (it != auth_events.end()) ? it->second : nullptr;
}

std::int64_t get_user_power_level(
    std::string_view user_id, const StateEventMap& auth_events) {
  const auto create_it = auth_events.find(create_state_key());
  if (create_it == auth_events.end() || !create_it->second) {
    throw std::logic_error(
        "A create event in the auth events chain is required to calculate user power "
        "level correctly, but was not found. This indicates a bug");
  }
  const EventPtr& create_event = create_it->second;

  if (create_event->room_version().msc4289_creator_power_enabled) {
    if (pcp::events::is_creator(*create_event, user_id)) {
      return CREATOR_POWER_LEVEL;
    }
  }

  const EventPtr power_level_event = get_power_level_event(auth_events);
  if (power_level_event) {
    const auto& content = power_level_event->content();
    if (content.is_object()) {
      if (const auto users_it = content.find("users");
          users_it != content.end() && users_it->is_object()) {
        const auto u_it = users_it->find(std::string(user_id));
        if (u_it != users_it->end() && !u_it->is_null()) {
          return parse_power_level_int(*u_it);
        }
      }
      if (const auto def_it = content.find("users_default");
          def_it != content.end() && !def_it->is_null()) {
        return parse_power_level_int(*def_it);
      }
    }
    return 0;
  }

  // Без m.room.power_levels создатель получает 100, остальные — 0.
  std::optional<std::string> creator;
  if (create_event->room_version().implicit_room_creator) {
    creator = create_event->sender();
  } else if (create_event->content().is_object()) {
    const auto cr_it =
        create_event->content().find(std::string(EventContentFields::ROOM_CREATOR));
    if (cr_it != create_event->content().end() && cr_it->is_string()) {
      creator = cr_it->get<std::string>();
    }
  }
  if (creator.has_value() && *creator == user_id) {
    return 100;
  }
  return 0;
}

std::int64_t get_named_level(
    const StateEventMap& auth_events,
    std::string_view name,
    std::int64_t default_level) {
  const EventPtr power_level_event = get_power_level_event(auth_events);
  if (!power_level_event || !power_level_event->content().is_object()) {
    return default_level;
  }
  const auto it = power_level_event->content().find(std::string(name));
  if (it != power_level_event->content().end() && !it->is_null()) {
    return parse_power_level_int(*it);
  }
  return default_level;
}

std::int64_t get_send_level(
    std::string_view event_type,
    const std::optional<std::string>& state_key,
    const EventPtr& power_levels_event) {
  const pcp::Json empty_obj = pcp::Json::object();
  const pcp::Json& pl_content =
      (power_levels_event && power_levels_event->content().is_object())
          ? power_levels_event->content()
          : empty_obj;

  if (const auto events_it = pl_content.find("events");
      events_it != pl_content.end() && events_it->is_object()) {
    const auto custom_it = events_it->find(std::string(event_type));
    if (custom_it != events_it->end() && !custom_it->is_null()) {
      return parse_power_level_int(*custom_it);
    }
  }

  if (state_key.has_value()) {
    if (const auto sd_it = pl_content.find("state_default");
        sd_it != pl_content.end() && !sd_it->is_null()) {
      return parse_power_level_int(*sd_it);
    }
    return 50;
  }

  if (const auto ed_it = pl_content.find("events_default");
      ed_it != pl_content.end() && !ed_it->is_null()) {
    return parse_power_level_int(*ed_it);
  }
  return 0;
}

bool check_redaction(
    const RoomVersion& room_version,
    const EventBase& event,
    const StateEventMap& auth_events) {
  const std::int64_t user_level = get_user_power_level(event.sender(), auth_events);
  const std::int64_t redact_level = get_named_level(auth_events, "redact", 50);

  if (user_level >= redact_level) {
    return false;
  }

  if (room_version.event_format == EventFormatVersions::ROOM_V1_V2) {
    const std::string redacter_domain = get_domain_from_id(event.event_id());
    const auto redacts_opt = event.redacts();
    if (!redacts_opt.has_value()) {
      return false;
    }
    const std::string redactee_domain = get_domain_from_id(*redacts_opt);
    if (redacter_domain == redactee_domain) {
      return true;
    }
  } else {
    event.internal_metadata().set_recheck_redaction(true);
    return true;
  }

  throw AuthError(403, "You don't have permission to redact events");
}

void check_state_dependent_auth_rules(
    const EventBase& event, const StateEventMap& auth_dict) {
  auto log = auth_logger();

  // Для m.room.create нет правил авторизации, зависящих от состояния комнаты.
  if (event.type() == EventTypes::Create) {
    if (log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
      log->debug("Allowing! " + event.repr());
    }
    return;
  }

  const auto create_it = auth_dict.find(create_state_key());
  if (create_it == auth_dict.end() || !create_it->second) {
    throw AuthError(
        403,
        "Event " + event.event_id() + " is missing a create event in auth_events.");
  }
  const EventPtr& create_event = create_it->second;

  // Проверка запрета федерации (m.federate == false).
  const std::string creating_domain = get_domain_from_id(create_event->sender());
  const std::string originating_domain = get_domain_from_id(event.sender());
  if (creating_domain != originating_domain) {
    if (!can_federate(auth_dict)) {
      throw AuthError(403, "This room has been marked as unfederatable.");
    }
  }

  // 4. Особые правила для m.room.aliases (комнаты v1..v5 до MSC2432).
  if (event.type() == EventTypes::Aliases &&
      event.room_version().special_case_aliases_auth) {
    if (!event.is_state()) {
      throw AuthError(403, "Alias event must be a state event");
    }
    if (event.state_key()->empty()) {
      throw AuthError(403, "Alias event must have non-empty state_key");
    }
    const std::string sender_domain = get_domain_from_id(event.sender());
    if (*event.state_key() != sender_domain) {
      throw AuthError(403, "Alias event's state_key does not match sender's domain");
    }
    if (log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
      log->debug("Allowing! " + event.repr());
    }
    return;
  }

  // 5. Правила авторизации событий членства (m.room.member).
  if (event.type() == EventTypes::Member) {
    is_membership_change_allowed(event.room_version(), event, auth_dict);
    if (log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
      log->debug("Allowing! " + event.repr());
    }
    return;
  }

  // 6. Для всех остальных событий отправитель должен состоять в комнате.
  check_event_sender_in_room(event, auth_dict);

  // Особый случай для m.room.third_party_invite: достаточно уровня invite.
  if (event.type() == EventTypes::ThirdPartyInvite) {
    const std::int64_t user_level = get_user_power_level(event.sender(), auth_dict);
    const std::int64_t invite_level = get_named_level(auth_dict, "invite", 0);
    if (user_level < invite_level) {
      throw UnstableSpecAuthError(
          403,
          "You don't have permission to invite users",
          Codes::INSUFFICIENT_POWER);
    }
    if (log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
      log->debug("Allowing! " + event.repr());
    }
    return;
  }

  // 7. Проверка достаточности уровня прав на отправку события.
  can_send_event(event, auth_dict);

  // 8. Специфические проверки для m.room.power_levels и m.room.redaction.
  if (event.type() == EventTypes::PowerLevels) {
    check_power_levels(event.room_version(), event, auth_dict);
  }

  if (event.type() == EventTypes::Redaction) {
    (void)check_redaction(event.room_version(), event, auth_dict);
  }

  if (log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
    log->debug("Allowing! " + event.repr());
  }
}

void check_state_dependent_auth_rules(
    const EventBase& event, const std::vector<EventPtr>& auth_events) {
  StateEventMap auth_dict;
  for (const auto& ev : auth_events) {
    if (ev && ev->is_state()) {
      auth_dict[StateKey{ev->type(), *ev->state_key()}] = ev;
    }
  }
  check_state_dependent_auth_rules(event, auth_dict);
}

// ============================================================================
// Реализация Matrix State Resolution v1 (synapse/state/v1.py)
// ============================================================================

namespace v1 {

std::string sha1_event_id_hex(std::string_view event_id) {
  static constexpr std::uint8_t kEmptySentinel = 0;
  std::array<std::uint8_t, pcp::util::SHA1_DIGEST_LEN> digest{};
  unsigned int out_len = 0;
  const std::uint8_t* data = event_id.empty()
                                 ? &kEmptySentinel
                                 : reinterpret_cast<const std::uint8_t*>(event_id.data());
  if (EVP_Digest(data, event_id.size(), digest.data(), &out_len, EVP_sha1(), nullptr) != 1 ||
      out_len != pcp::util::SHA1_DIGEST_LEN) {
    throw std::runtime_error("OpenSSL EVP_Digest(SHA-1) failed");
  }
  return pcp::util::bytes_to_hex(digest.data(), digest.size());
}

SeparateResult separate(std::span<const StateMap> state_sets) {
  SeparateResult result;
  if (state_sets.empty()) {
    return result;
  }

  result.unconflicted_state = state_sets.front();

  for (std::size_t i = 1; i < state_sets.size(); ++i) {
    for (const auto& [key, value] : state_sets[i]) {
      const auto unconf_it = result.unconflicted_state.find(key);
      if (unconf_it == result.unconflicted_state.end()) {
        const auto conf_it = result.conflicted_state.find(key);
        if (conf_it == result.conflicted_state.end()) {
          // Ключ ещё не встречался: в алгоритме v1 он считается неконфликтным.
          result.unconflicted_state.emplace(key, value);
        } else {
          // Ключ уже конфликтен: добавляем новый вариант event_id.
          conf_it->second.insert(value);
        }
      } else if (unconf_it->second != value) {
        // Обнаружен новый конфликт: переносим ключ из unconflicted в conflicted.
        std::set<std::string> conflicting_ids;
        conflicting_ids.insert(value);
        conflicting_ids.insert(unconf_it->second);
        result.conflicted_state.emplace(key, std::move(conflicting_ids));
        result.unconflicted_state.erase(unconf_it);
      }
    }
  }

  return result;
}

StateMap create_auth_events_from_maps(
    const RoomVersion& room_version,
    const StateMap& unconflicted_state,
    const ConflictedStateMap& conflicted_state,
    const EventMap& state_map) {
  StateMap auth_events;
  for (const auto& [state_key, event_ids] : conflicted_state) {
    (void)state_key;
    for (const auto& event_id : event_ids) {
      const auto ev_it = state_map.find(event_id);
      if (ev_it == state_map.end() || !ev_it->second) {
        continue;
      }
      const auto keys = auth_types_for_event(room_version, *ev_it->second);
      for (const auto& key : keys) {
        if (auth_events.find(key) == auth_events.end()) {
          const auto unconf_it = unconflicted_state.find(key);
          if (unconf_it != unconflicted_state.end() && !unconf_it->second.empty()) {
            auth_events.emplace(key, unconf_it->second);
          }
        }
      }
    }
  }
  return auth_events;
}

std::vector<EventPtr> ordered_events(const std::vector<EventPtr>& events) {
  struct SortItem {
    std::int64_t depth;
    std::string sha1_hex;
    EventPtr event;
  };

  std::vector<SortItem> items;
  items.reserve(events.size());
  for (const auto& ev : events) {
    if (!ev) {
      continue;
    }
    items.push_back(SortItem{
        .depth = ev->depth(),
        .sha1_hex = sha1_event_id_hex(ev->event_id()),
        .event = ev,
    });
  }

  // Порядок сортировки: по убыванию depth (аналог -int(e.depth)), затем по возрастанию sha1 hex.
  std::stable_sort(
      items.begin(), items.end(), [](const SortItem& a, const SortItem& b) {
        if (a.depth != b.depth) {
          return a.depth > b.depth;
        }
        return a.sha1_hex < b.sha1_hex;
      });

  std::vector<EventPtr> sorted;
  sorted.reserve(items.size());
  for (auto& item : items) {
    sorted.push_back(std::move(item.event));
  }
  return sorted;
}

EventPtr resolve_auth_events(
    const RoomVersion& room_version,
    const std::vector<EventPtr>& events,
    const StateEventMap& auth_events) {
  std::vector<EventPtr> reverse = ordered_events(events);
  if (reverse.empty()) {
    throw std::invalid_argument("resolve_auth_events requires at least one event");
  }
  std::reverse(reverse.begin(), reverse.end());

  std::set<StateKey> auth_keys;
  for (const auto& ev : events) {
    if (!ev) {
      continue;
    }
    const auto keys = auth_types_for_event(room_version, *ev);
    auth_keys.insert(keys.begin(), keys.end());
  }

  StateEventMap new_auth_events;
  for (const auto& key : auth_keys) {
    const auto it = auth_events.find(key);
    if (it != auth_events.end() && it->second) {
      new_auth_events.emplace(key, it->second);
    }
  }

  EventPtr prev_event = reverse.front();
  EventPtr last_event = prev_event;

  for (std::size_t i = 1; i < reverse.size(); ++i) {
    const EventPtr& event = reverse[i];
    last_event = event;

    if (prev_event->is_state()) {
      new_auth_events[StateKey{prev_event->type(), *prev_event->state_key()}] = prev_event;
    }

    try {
      // Подписи уже проверены на более раннем этапе приёма события.
      check_state_dependent_auth_rules(*event, new_auth_events);
      prev_event = event;
    } catch (const AuthError&) {
      return prev_event;
    }
  }

  return last_event;
}

EventPtr resolve_normal_events(
    const std::vector<EventPtr>& events, const StateEventMap& auth_events) {
  const std::vector<EventPtr> ordered = ordered_events(events);
  if (ordered.empty()) {
    throw std::invalid_argument("resolve_normal_events requires at least one event");
  }

  for (const auto& event : ordered) {
    try {
      // Подписи уже проверены на более раннем этапе приёма события.
      check_state_dependent_auth_rules(*event, auth_events);
      return event;
    } catch (const AuthError&) {
      // Пробуем следующее событие по порядку глубины и SHA-1.
    }
  }

  // Если ни одно событие не прошло проверку, возвращаем последнее (с наименьшей глубиной).
  return ordered.back();
}

StateEventMap resolve_state_events(
    const RoomVersion& room_version,
    const ConflictedStateEventMap& conflicted_state,
    StateEventMap auth_events) {
  auto log = v1_logger();
  StateEventMap resolved_state;

  // Фаза 1: разрешение конфликтов m.room.power_levels.
  const StateKey& power_key = power_levels_state_key();
  if (const auto it = conflicted_state.find(power_key); it != conflicted_state.end()) {
    if (log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
      log->debugf("Resolving conflicted power levels (%zu events)", it->second.size());
    }
    resolved_state[power_key] =
        resolve_auth_events(room_version, it->second, auth_events);
  }
  for (const auto& [k, v] : resolved_state) {
    auth_events[k] = v;
  }

  // Фаза 2: разрешение конфликтов m.room.join_rules.
  for (const auto& [key, events] : conflicted_state) {
    if (key.first == EventTypes::JoinRules) {
      if (log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
        log->debugf("Resolving conflicted join rules (%zu events)", events.size());
      }
      resolved_state[key] = resolve_auth_events(room_version, events, auth_events);
    }
  }
  for (const auto& [k, v] : resolved_state) {
    auth_events[k] = v;
  }

  // Фаза 3: разрешение конфликтов m.room.member.
  for (const auto& [key, events] : conflicted_state) {
    if (key.first == EventTypes::Member) {
      if (log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
        log->debugf("Resolving conflicted member lists (%zu events)", events.size());
      }
      resolved_state[key] = resolve_auth_events(room_version, events, auth_events);
    }
  }
  for (const auto& [k, v] : resolved_state) {
    auth_events[k] = v;
  }

  // Фаза 4: разрешение всех остальных конфликтных событий состояния.
  for (const auto& [key, events] : conflicted_state) {
    if (resolved_state.find(key) == resolved_state.end()) {
      if (log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
        log->debugf("Resolving conflicted state (%s, %s) (%zu events)",
                    key.first.c_str(),
                    key.second.c_str(),
                    events.size());
      }
      resolved_state[key] = resolve_normal_events(events, auth_events);
    }
  }

  return resolved_state;
}

MutableStateMap resolve_with_state(
    const RoomVersion& room_version,
    MutableStateMap unconflicted_state_ids,
    const ConflictedStateMap& conflicted_state_ids,
    const StateMap& auth_event_ids,
    const EventMap& state_map) {
  ConflictedStateEventMap conflicted_state;
  for (const auto& [key, event_ids] : conflicted_state_ids) {
    std::vector<EventPtr> events;
    events.reserve(event_ids.size());
    for (const auto& ev_id : event_ids) {
      const auto it = state_map.find(ev_id);
      if (it != state_map.end() && it->second) {
        events.push_back(it->second);
      }
    }
    if (events.size() > 1) {
      conflicted_state.emplace(key, std::move(events));
    } else if (events.size() == 1) {
      unconflicted_state_ids[key] = events.front()->event_id();
    }
  }

  StateEventMap auth_events;
  for (const auto& [key, ev_id] : auth_event_ids) {
    const auto it = state_map.find(ev_id);
    if (it != state_map.end() && it->second) {
      auth_events.emplace(key, it->second);
    }
  }

  StateEventMap resolved_state;
  try {
    resolved_state = resolve_state_events(
        room_version, conflicted_state, std::move(auth_events));
  } catch (const std::exception&) {
    v1_logger()->exception("Failed to resolve state");
    throw;
  }

  for (const auto& [key, event] : resolved_state) {
    if (event) {
      unconflicted_state_ids[key] = event->event_id();
    }
  }

  return unconflicted_state_ids;
}

StateMap resolve_events_with_store(
    const std::string& room_id,
    const RoomVersion& room_version,
    std::span<const StateMap> state_sets,
    const EventMap* event_map,
    const StateMapFactory& state_map_factory) {
  if (state_sets.empty()) {
    return {};
  }
  if (state_sets.size() == 1) {
    return state_sets.front();
  }

  auto [unconflicted_state, conflicted_state] = separate(state_sets);

  std::set<std::string> needed_events;
  for (const auto& [key, event_ids] : conflicted_state) {
    (void)key;
    needed_events.insert(event_ids.begin(), event_ids.end());
  }
  const std::size_t needed_event_count = needed_events.size();
  if (event_map != nullptr) {
    for (const auto& [ev_id, ev] : *event_map) {
      (void)ev;
      needed_events.erase(ev_id);
    }
  }

  auto log = v1_logger();
  log->infof("Asking for %zu/%zu conflicted events",
             needed_events.size(),
             needed_event_count);

  EventMap state_map = state_map_factory ? state_map_factory(needed_events) : EventMap{};
  if (event_map != nullptr) {
    for (const auto& [ev_id, ev] : *event_map) {
      state_map[ev_id] = ev;
    }
  }

  for (const auto& [ev_id, event] : state_map) {
    (void)ev_id;
    if (event && event->room_id() != room_id) {
      throw std::runtime_error(
          "Attempting to state-resolve for room " + room_id + " with event " +
          event->event_id() + " which is in " + event->room_id());
    }
  }

  // Получаем идентификаторы событий авторизации для конфликтных событий из unconflicted_state.
  const StateMap auth_events = create_auth_events_from_maps(
      room_version, unconflicted_state, conflicted_state, state_map);

  std::set<std::string> new_needed_events;
  for (const auto& [key, ev_id] : auth_events) {
    (void)key;
    new_needed_events.insert(ev_id);
  }
  const std::size_t new_needed_event_count = new_needed_events.size();
  for (const auto& ev_id : needed_events) {
    new_needed_events.erase(ev_id);
  }
  if (event_map != nullptr) {
    for (const auto& [ev_id, ev] : *event_map) {
      (void)ev;
      new_needed_events.erase(ev_id);
    }
  }

  log->infof("Asking for %zu/%zu auth events",
             new_needed_events.size(),
             new_needed_event_count);

  EventMap state_map_new =
      state_map_factory ? state_map_factory(new_needed_events) : EventMap{};
  for (const auto& [ev_id, event] : state_map_new) {
    (void)ev_id;
    if (event && event->room_id() != room_id) {
      throw std::runtime_error(
          "Attempting to state-resolve for room " + room_id + " with event " +
          event->event_id() + " which is in " + event->room_id());
    }
  }

  for (auto& [ev_id, ev] : state_map_new) {
    state_map[ev_id] = std::move(ev);
  }

  return resolve_with_state(
      room_version,
      std::move(unconflicted_state),
      conflicted_state,
      auth_events,
      state_map);
}

}  // namespace v1

}  // namespace pcp::state
