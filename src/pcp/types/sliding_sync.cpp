#include "pcp/types/sliding_sync.hpp"

#include "pcp/api/errors.hpp"

namespace pcp::types {

namespace {

using pcp::api::Codes;
using pcp::api::HttpStatus;
using pcp::api::SynapseError;

}  // namespace

// ============================================================================
// SlidingSyncConfig & OperationType
// ============================================================================

SlidingSyncConfig SlidingSyncConfig::from_body(
    UserID user_in, Requester requester_in, SlidingSyncBody body) {
  SlidingSyncConfig cfg;
  static_cast<SlidingSyncBody&>(cfg) = std::move(body);
  cfg.user = std::move(user_in);
  cfg.requester = std::move(requester_in);
  return cfg;
}

std::string_view operation_type_to_string(OperationType op) noexcept {
  switch (op) {
    case OperationType::SYNC:
      return "SYNC";
    case OperationType::INSERT:
      return "INSERT";
    case OperationType::DELETE:
      return "DELETE";
    case OperationType::INVALIDATE:
      return "INVALIDATE";
  }
  return "";
}

std::optional<OperationType> operation_type_from_string(
    std::string_view value) noexcept {
  if (value == "SYNC") return OperationType::SYNC;
  if (value == "INSERT") return OperationType::INSERT;
  if (value == "DELETE") return OperationType::DELETE;
  if (value == "INVALIDATE") return OperationType::INVALIDATE;
  return std::nullopt;
}

void to_json(pcp::Json& j, OperationType op) {
  j = std::string(operation_type_to_string(op));
}

void from_json(const pcp::Json& j, OperationType& op) {
  if (!j.is_string()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Expected string for OperationType",
        Codes::INVALID_PARAM);
  }
  const auto parsed = operation_type_from_string(j.get_ref<const std::string&>());
  if (!parsed.has_value()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Unknown OperationType: " + j.get_ref<const std::string&>(),
        Codes::INVALID_PARAM);
  }
  op = *parsed;
}

// ============================================================================
// SlidingSyncResult::RoomResult
// ============================================================================

pcp::Json SlidingSyncResult::RoomResult::StrippedHero::to_json() const {
  pcp::Json j = pcp::Json{{"user_id", user_id}};
  if (display_name.has_value()) {
    // По спецификации MSC3575 ключ называется именно "displayname".
    j["displayname"] = *display_name;
  }
  if (avatar_url.has_value()) {
    j["avatar_url"] = *avatar_url;
  }
  return j;
}

SlidingSyncResult::RoomResult::StrippedHero
SlidingSyncResult::RoomResult::StrippedHero::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "StrippedHero must be a JSON object",
        Codes::INVALID_PARAM);
  }
  StrippedHero h;
  h.user_id = j.at("user_id").get<std::string>();
  if (auto it = j.find("displayname"); it != j.end() && !it->is_null()) {
    h.display_name = it->get<std::string>();
  } else if (auto it2 = j.find("display_name");
             it2 != j.end() && !it2->is_null()) {
    h.display_name = it2->get<std::string>();
  }
  if (auto it = j.find("avatar_url"); it != j.end() && !it->is_null()) {
    h.avatar_url = it->get<std::string>();
  }
  return h;
}

SlidingSyncResult::RoomResult::operator bool() const noexcept {
  return initial || name.has_value() || avatar.has_value() ||
         (heroes.has_value() && !heroes->empty()) || joined_count.has_value() ||
         invited_count.has_value() || !required_state.empty() ||
         !timeline_events.empty() || !stripped_state.empty();
}

pcp::Json SlidingSyncResult::RoomResult::to_json(
    const InstanceMapResolver& resolver) const {
  pcp::Json j = pcp::Json{
      {"notification_count", notification_count},
      {"highlight_count", highlight_count},
  };

  if (bump_stamp.has_value()) {
    j["bump_stamp"] = *bump_stamp;
  }
  if (joined_count.has_value()) {
    j["joined_count"] = *joined_count;
  }
  if (invited_count.has_value()) {
    j["invited_count"] = *invited_count;
  }
  if (name.has_value() && !name->empty()) {
    j["name"] = *name;
  }
  if (avatar.has_value() && !avatar->empty()) {
    j["avatar"] = *avatar;
  }
  if (heroes.has_value() && !heroes->empty()) {
    pcp::Json arr = pcp::Json::array();
    for (const auto& hero : *heroes) {
      arr.push_back(hero.to_json());
    }
    j["heroes"] = std::move(arr);
  }
  if (initial) {
    j["initial"] = true;
  }
  if (unstable_expanded_timeline) {
    j["unstable_expanded_timeline"] = true;
  }
  if (!required_state.empty()) {
    j["required_state"] = required_state;
  }
  if (!timeline_events.empty()) {
    j["timeline"] = timeline_events;
  }
  if (limited.has_value()) {
    j["limited"] = *limited;
  }
  if (prev_batch.has_value()) {
    j["prev_batch"] = prev_batch->to_string(resolver);
  }
  if (num_live.has_value()) {
    j["num_live"] = *num_live;
  }
  if (is_dm) {
    j["is_dm"] = true;
  }
  if (!stripped_state.empty()) {
    j["invite_state"] = stripped_state;
  }
  return j;
}

pcp::Json SlidingSyncResult::RoomResult::to_json() const {
  InMemoryInstanceMapResolver empty_resolver;
  return to_json(empty_resolver);
}

// ============================================================================
// SlidingSyncResult::SlidingWindowList
// ============================================================================

pcp::Json SlidingSyncResult::SlidingWindowList::Operation::to_json() const {
  return pcp::Json{
      {"op", std::string(operation_type_to_string(op))},
      {"range", pcp::Json::array({range.first, range.second})},
      {"room_ids", room_ids},
  };
}

SlidingSyncResult::SlidingWindowList::Operation
SlidingSyncResult::SlidingWindowList::Operation::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "SlidingWindowList::Operation must be a JSON object",
        Codes::INVALID_PARAM);
  }
  Operation res;
  pcp::types::from_json(j.at("op"), res.op);
  if (auto it = j.find("range"); it != j.end() && it->is_array() && it->size() == 2) {
    res.range = {(*it)[0].get<std::int64_t>(), (*it)[1].get<std::int64_t>()};
  }
  if (auto it = j.find("room_ids"); it != j.end() && it->is_array()) {
    res.room_ids = it->get<std::vector<std::string>>();
  }
  return res;
}

pcp::Json SlidingSyncResult::SlidingWindowList::to_json() const {
  pcp::Json ops_arr = pcp::Json::array();
  for (const auto& op : ops) {
    ops_arr.push_back(op.to_json());
  }
  return pcp::Json{
      {"count", count},
      {"ops", std::move(ops_arr)},
  };
}

SlidingSyncResult::SlidingWindowList
SlidingSyncResult::SlidingWindowList::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "SlidingWindowList must be a JSON object",
        Codes::INVALID_PARAM);
  }
  SlidingWindowList list;
  list.count = j.at("count").get<std::int64_t>();
  if (auto it = j.find("ops"); it != j.end() && it->is_array()) {
    list.ops.reserve(it->size());
    for (const auto& op : *it) {
      list.ops.push_back(Operation::from_json(op));
    }
  }
  return list;
}

// ============================================================================
// SlidingSyncResult::Extensions
// ============================================================================

pcp::Json SlidingSyncResult::Extensions::ToDeviceExtension::to_json() const {
  return pcp::Json{
      {"next_batch", next_batch},
      {"events", events},
  };
}

pcp::Json SlidingSyncResult::Extensions::E2eeExtension::to_json() const {
  pcp::Json j = pcp::Json{
      {"device_one_time_keys_count", device_one_time_keys_count},
      {"device_unused_fallback_key_types", device_unused_fallback_key_types},
  };
  if (device_list_updates.has_value()) {
    j["device_lists"] = device_list_updates->to_json();
  }
  return j;
}

pcp::Json SlidingSyncResult::Extensions::AccountDataExtension::to_json() const {
  pcp::Json global_arr = pcp::Json::array();
  for (const auto& [type, content] : global_account_data_map) {
    global_arr.push_back(pcp::Json{{"type", type}, {"content", content}});
  }

  pcp::Json rooms_obj = pcp::Json::object();
  for (const auto& [room_id, event_map] : account_data_by_room_map) {
    pcp::Json room_arr = pcp::Json::array();
    for (const auto& [type, content] : event_map) {
      room_arr.push_back(pcp::Json{{"type", type}, {"content", content}});
    }
    rooms_obj[room_id] = std::move(room_arr);
  }

  return pcp::Json{
      {"global", std::move(global_arr)},
      {"rooms", std::move(rooms_obj)},
  };
}

pcp::Json SlidingSyncResult::Extensions::ReceiptsExtension::to_json() const {
  pcp::Json rooms_obj = pcp::Json::object();
  for (const auto& [room_id, receipt_ev] : room_id_to_receipt_map) {
    rooms_obj[room_id] = receipt_ev;
  }
  return pcp::Json{{"rooms", std::move(rooms_obj)}};
}

pcp::Json SlidingSyncResult::Extensions::TypingExtension::to_json() const {
  pcp::Json rooms_obj = pcp::Json::object();
  for (const auto& [room_id, typing_ev] : room_id_to_typing_map) {
    rooms_obj[room_id] = typing_ev;
  }
  return pcp::Json{{"rooms", std::move(rooms_obj)}};
}

pcp::Json
SlidingSyncResult::Extensions::ThreadSubscriptionsExtension::ThreadSubscription::
    to_json() const {
  pcp::Json j = pcp::Json{{"bump_stamp", bump_stamp}};
  if (automatic.has_value()) {
    j["automatic"] = *automatic;
  }
  return j;
}

pcp::Json SlidingSyncResult::Extensions::ThreadSubscriptionsExtension::
    ThreadUnsubscription::to_json() const {
  return pcp::Json{{"bump_stamp", bump_stamp}};
}

SlidingSyncResult::Extensions::ThreadSubscriptionsExtension::operator bool()
    const noexcept {
  return (subscribed.has_value() && !subscribed->empty()) ||
         (unsubscribed.has_value() && !unsubscribed->empty()) ||
         prev_batch.has_value();
}

pcp::Json SlidingSyncResult::Extensions::ThreadSubscriptionsExtension::to_json()
    const {
  pcp::Json out = pcp::Json::object();
  if (subscribed.has_value() && !subscribed->empty()) {
    pcp::Json sub_rooms = pcp::Json::object();
    for (const auto& [room_id, threads] : *subscribed) {
      pcp::Json thread_obj = pcp::Json::object();
      for (const auto& [thread_root_id, change] : threads) {
        thread_obj[thread_root_id] = change.to_json();
      }
      sub_rooms[room_id] = std::move(thread_obj);
    }
    out["subscribed"] = std::move(sub_rooms);
  }
  if (unsubscribed.has_value() && !unsubscribed->empty()) {
    pcp::Json unsub_rooms = pcp::Json::object();
    for (const auto& [room_id, threads] : *unsubscribed) {
      pcp::Json thread_obj = pcp::Json::object();
      for (const auto& [thread_root_id, change] : threads) {
        thread_obj[thread_root_id] = change.to_json();
      }
      unsub_rooms[room_id] = std::move(thread_obj);
    }
    out["unsubscribed"] = std::move(unsub_rooms);
  }
  if (prev_batch.has_value()) {
    out["prev_batch"] = prev_batch->to_string();
  }
  return out;
}

pcp::Json SlidingSyncResult::Extensions::StickyEventsExtension::to_json(
    const std::map<std::string, RoomResult>& ref_rooms) const {
  pcp::Json rooms_out = pcp::Json::object();
  for (const auto& [room_id, sticky_list] : room_id_to_sticky_events) {
    std::set<std::string> sent_in_timeline;
    if (auto it = ref_rooms.find(room_id); it != ref_rooms.end()) {
      for (const auto& ev : it->second.timeline_events) {
        if (ev.is_object()) {
          if (auto eid = ev.find("event_id");
              eid != ev.end() && eid->is_string()) {
            sent_in_timeline.insert(eid->get<std::string>());
          }
        }
      }
    }

    pcp::Json deduped = pcp::Json::array();
    for (const auto& ev : sticky_list) {
      if (ev.is_object()) {
        if (auto eid = ev.find("event_id");
            eid != ev.end() && eid->is_string() &&
            sent_in_timeline.contains(eid->get_ref<const std::string&>())) {
          continue;
        }
      }
      deduped.push_back(ev);
    }

    rooms_out[room_id] = pcp::Json{{"events", std::move(deduped)}};
  }
  return pcp::Json{{"rooms", std::move(rooms_out)}};
}

pcp::Json SlidingSyncResult::Extensions::ProfilesExtension::to_json() const {
  pcp::Json users_obj = pcp::Json::object();
  for (const auto& [user_id, profile_update] : users) {
    users_obj[user_id] =
        profile_update.has_value() ? *profile_update : pcp::Json(nullptr);
  }
  return pcp::Json{{"users", std::move(users_obj)}};
}

SlidingSyncResult::Extensions::operator bool() const noexcept {
  return (to_device.has_value() && static_cast<bool>(*to_device)) ||
         (e2ee.has_value() && static_cast<bool>(*e2ee)) ||
         (account_data.has_value() && static_cast<bool>(*account_data)) ||
         (receipts.has_value() && static_cast<bool>(*receipts)) ||
         (typing.has_value() && static_cast<bool>(*typing)) ||
         (thread_subscriptions.has_value() &&
          static_cast<bool>(*thread_subscriptions)) ||
         (sticky_events.has_value() && static_cast<bool>(*sticky_events)) ||
         (profiles.has_value() && static_cast<bool>(*profiles));
}

pcp::Json SlidingSyncResult::Extensions::to_json(
    const std::map<std::string, RoomResult>& ref_rooms) const {
  pcp::Json out = pcp::Json::object();
  if (to_device.has_value()) {
    out["to_device"] = to_device->to_json();
  }
  if (e2ee.has_value()) {
    out["e2ee"] = e2ee->to_json();
  }
  if (account_data.has_value()) {
    out["account_data"] = account_data->to_json();
  }
  if (receipts.has_value()) {
    out["receipts"] = receipts->to_json();
  }
  if (typing.has_value()) {
    out["typing"] = typing->to_json();
  }
  if (thread_subscriptions.has_value() &&
      static_cast<bool>(*thread_subscriptions)) {
    out[std::string(SlidingSyncBody::Extensions::THREAD_SUBSCRIPTIONS_KEY)] =
        thread_subscriptions->to_json();
  }
  if (sticky_events.has_value() && static_cast<bool>(*sticky_events)) {
    out[std::string(SlidingSyncBody::Extensions::STICKY_EVENTS_KEY)] =
        sticky_events->to_json(ref_rooms);
  }
  if (profiles.has_value() && static_cast<bool>(*profiles)) {
    out[std::string(SlidingSyncBody::Extensions::PROFILES_KEY)] =
        profiles->to_json();
  }
  return out;
}

// ============================================================================
// SlidingSyncResult
// ============================================================================

SlidingSyncResult::operator bool() const noexcept {
  for (const auto& [room_id, room_res] : rooms) {
    (void)room_id;
    if (static_cast<bool>(room_res)) {
      return true;
    }
  }
  return static_cast<bool>(extensions);
}

SlidingSyncResult SlidingSyncResult::empty(SlidingSyncStreamToken next_pos_in) {
  return SlidingSyncResult{
      .next_pos = std::move(next_pos_in),
      .lists = {},
      .rooms = {},
      .extensions = Extensions{},
  };
}

pcp::Json SlidingSyncResult::to_json(const InstanceMapResolver& resolver) const {
  pcp::Json response = pcp::Json::object();
  response["pos"] = next_pos.to_string(resolver);

  if (!lists.empty()) {
    pcp::Json lists_obj = pcp::Json::object();
    for (const auto& [list_key, list_res] : lists) {
      lists_obj[list_key] = list_res.to_json();
    }
    response["lists"] = std::move(lists_obj);
  }

  pcp::Json rooms_obj = pcp::Json::object();
  for (const auto& [room_id, room_res] : rooms) {
    if (!static_cast<bool>(room_res)) {
      continue;
    }
    rooms_obj[room_id] = room_res.to_json(resolver);
  }
  response["rooms"] = std::move(rooms_obj);
  response["extensions"] = extensions.to_json(rooms);
  return response;
}

pcp::Json SlidingSyncResult::to_json() const {
  InMemoryInstanceMapResolver empty_resolver;
  return to_json(empty_resolver);
}

// ============================================================================
// RoomSyncConfig
// ============================================================================

RoomSyncConfig RoomSyncConfig::from_room_config(
    const SlidingSyncBody::CommonRoomParameters& room_params,
    bool sticky_events_in) {
  const std::string wildcard(StateValues::WILDCARD);
  std::map<std::string, std::set<std::string>> req_map;

  for (const auto& [state_type, state_key] : room_params.required_state) {
    // Если уже есть wildcard по типу с таким state_key — пропускаем.
    if (auto wc_it = req_map.find(wildcard);
        wc_it != req_map.end() && wc_it->second.contains(state_key)) {
      continue;
    }

    // Если уже есть wildcard state_key для этого state_type — пропускаем.
    if (auto st_it = req_map.find(state_type);
        st_it != req_map.end() && st_it->second.contains(wildcard)) {
      continue;
    }

    // ["*", "*"] перекрывает всё остальное.
    if (state_type == wildcard && state_key == wildcard) {
      req_map.clear();
      req_map[wildcard] = {wildcard};
      break;
    }

    // ["*", state_key] перекрывает все существующие записи с тем же state_key.
    if (state_type == wildcard) {
      for (auto it = req_map.begin(); it != req_map.end();) {
        it->second.erase(state_key);
        if (it->second.empty()) {
          it = req_map.erase(it);
        } else {
          ++it;
        }
      }
    }

    // [state_type, "*"] перекрывает все остальные state_key для данного state_type.
    if (state_key == wildcard) {
      req_map[state_type] = {wildcard};
    } else {
      req_map[state_type].insert(state_key);
    }
  }

  return RoomSyncConfig{
      .timeline_limit = room_params.timeline_limit,
      .required_state_map = std::move(req_map),
      .sticky_events = sticky_events_in,
  };
}

RoomSyncConfig RoomSyncConfig::combine_room_sync_config(
    const RoomSyncConfig& other_room_sync_config) const {
  const std::string wildcard(StateValues::WILDCARD);
  std::int64_t new_timeline_limit =
      std::max(timeline_limit, other_room_sync_config.timeline_limit);
  std::map<std::string, std::set<std::string>> merged = required_state_map;

  for (const auto& [state_type, state_key_set] :
       other_room_sync_config.required_state_map) {
    // Если уже есть ["*", "*"] — добавлять больше нечего.
    if (auto wc_it = merged.find(wildcard);
        wc_it != merged.end() && wc_it->second.contains(wildcard)) {
      break;
    }

    // Если уже есть [state_type, "*"] — этот тип полностью покрыт.
    if (auto st_it = merged.find(state_type);
        st_it != merged.end() && st_it->second.contains(wildcard)) {
      continue;
    }

    // Если другой конфиг приносит ["*", "*"] — он покрывает всё.
    if (state_type == wildcard && state_key_set.contains(wildcard)) {
      merged.clear();
      merged[wildcard] = {wildcard};
      break;
    }

    for (const auto& state_key : state_key_set) {
      if (auto wc_it = merged.find(wildcard);
          wc_it != merged.end() && wc_it->second.contains(state_key)) {
        continue;
      }

      if (state_type == wildcard) {
        for (auto it = merged.begin(); it != merged.end();) {
          it->second.erase(state_key);
          if (it->second.empty()) {
            it = merged.erase(it);
          } else {
            ++it;
          }
        }
      }

      if (state_key == wildcard) {
        merged[state_type] = {wildcard};
        break;
      }

      merged[state_type].insert(state_key);
    }
  }

  return RoomSyncConfig{
      .timeline_limit = new_timeline_limit,
      .required_state_map = std::move(merged),
      .sticky_events = sticky_events || other_room_sync_config.sticky_events,
  };
}

bool RoomSyncConfig::requests_more_than(
    const RoomSyncConfig& other_room_sync_config) const {
  const RoomSyncConfig combined =
      other_room_sync_config.combine_room_sync_config(*this);
  return combined.timeline_limit != other_room_sync_config.timeline_limit ||
         combined.required_state_map !=
             other_room_sync_config.required_state_map;
}

bool RoomSyncConfig::must_await_full_state(
    const std::function<bool(std::string_view)>& is_mine_id) const {
  const std::string wildcard(StateValues::WILDCARD);
  const auto wc_it = required_state_map.find(wildcard);
  if (wc_it != required_state_map.end()) {
    if (wc_it->second.contains(wildcard)) {
      return true;
    }

    for (const auto& possible_user_id : wc_it->second) {
      if (possible_user_id.empty() || possible_user_id[0] != UserID::SIGIL) {
        continue;
      }
      if (possible_user_id.find(':') == std::string::npos) {
        continue;
      }
      if (!is_mine_id(possible_user_id)) {
        return true;
      }
    }
  }

  const auto member_it =
      required_state_map.find(std::string(pcp::api::EventTypes::Member));
  if (member_it == required_state_map.end()) {
    return false;
  }

  for (const auto& user_id : member_it->second) {
    if (user_id == StateValues::ME) {
      continue;
    }
    if (user_id == StateValues::LAZY) {
      continue;
    }
    // В точном соответствии с synapse/types/handlers/sliding_sync.py:825-826.
    if (user_id == StateValues::WILDCARD) {
      return false;
    }
    if (!is_mine_id(user_id)) {
      return true;
    }
  }

  return false;
}

pcp::Json RoomSyncConfig::to_json() const {
  pcp::Json state_obj = pcp::Json::object();
  for (const auto& [etype, keys] : required_state_map) {
    state_obj[etype] = std::vector<std::string>(keys.begin(), keys.end());
  }
  return pcp::Json{
      {"timeline_limit", timeline_limit},
      {"required_state_map", std::move(state_obj)},
  };
}

RoomSyncConfig RoomSyncConfig::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "RoomSyncConfig must be a JSON object",
        Codes::INVALID_PARAM);
  }
  RoomSyncConfig cfg;
  cfg.timeline_limit = j.at("timeline_limit").get<std::int64_t>();
  if (auto it = j.find("required_state_map"); it != j.end() && it->is_object()) {
    for (auto entry = it->begin(); entry != it->end(); ++entry) {
      std::set<std::string> keys;
      for (const auto& sk : entry.value()) {
        keys.insert(sk.get<std::string>());
      }
      cfg.required_state_map.emplace(entry.key(), std::move(keys));
    }
  }
  return cfg;
}

void to_json(pcp::Json& j, const RoomSyncConfig& cfg) {
  j = cfg.to_json();
}

void from_json(const pcp::Json& j, RoomSyncConfig& cfg) {
  cfg = RoomSyncConfig::from_json(j);
}

// ============================================================================
// HaveSentRoomFlag, RoomLazyMembershipChanges, PerConnectionState
// ============================================================================

std::string_view have_sent_room_flag_to_string(HaveSentRoomFlag flag) noexcept {
  switch (flag) {
    case HaveSentRoomFlag::NEVER:
      return "never";
    case HaveSentRoomFlag::PREVIOUSLY:
      return "previously";
    case HaveSentRoomFlag::LIVE:
      return "live";
  }
  return "";
}

std::optional<HaveSentRoomFlag> have_sent_room_flag_from_string(
    std::string_view value) noexcept {
  if (value == "never") return HaveSentRoomFlag::NEVER;
  if (value == "previously") return HaveSentRoomFlag::PREVIOUSLY;
  if (value == "live") return HaveSentRoomFlag::LIVE;
  return std::nullopt;
}

void to_json(pcp::Json& j, HaveSentRoomFlag flag) {
  j = std::string(have_sent_room_flag_to_string(flag));
}

void from_json(const pcp::Json& j, HaveSentRoomFlag& flag) {
  if (!j.is_string()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Expected string for HaveSentRoomFlag",
        Codes::INVALID_PARAM);
  }
  const auto parsed =
      have_sent_room_flag_from_string(j.get_ref<const std::string&>());
  if (!parsed.has_value()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Unknown HaveSentRoomFlag: " + j.get_ref<const std::string&>(),
        Codes::INVALID_PARAM);
  }
  flag = *parsed;
}

StrCollection RoomLazyMembershipChanges::get_returned_user_ids_to_update(
    const pcp::util::Clock& clock) const {
  return get_returned_user_ids_to_update(clock.time_msec());
}

StrCollection RoomLazyMembershipChanges::get_returned_user_ids_to_update(
    std::int64_t now_ms) const {
  const std::int64_t threshold_ms = LAZY_MEMBERS_UPDATE_INTERVAL.as_millis();
  StrCollection result;
  for (const auto& [user_id, last_seen_ts] :
       returned_user_id_to_last_seen_ts_map) {
    if (!last_seen_ts.has_value() || now_ms - *last_seen_ts >= threshold_ms) {
      result.push_back(user_id);
    }
  }
  return result;
}

bool RoomLazyMembershipChanges::has_updates(const pcp::util::Clock& clock) const {
  return has_updates(clock.time_msec());
}

bool RoomLazyMembershipChanges::has_updates(std::int64_t now_ms) const {
  if (!invalidated_user_ids.empty()) {
    return true;
  }
  return !get_returned_user_ids_to_update(now_ms).empty();
}

MutablePerConnectionState PerConnectionState::get_mutable() const {
  return MutablePerConnectionState{
      .last_used_ts = last_used_ts,
      .rooms = rooms.get_mutable(),
      .receipts = receipts.get_mutable(),
      .account_data = account_data.get_mutable(),
      .sticky_events = sticky_events.get_mutable(),
      .base_room_configs = room_configs,
      .room_config_updates = {},
      .room_lazy_membership = {},
  };
}

PerConnectionState PerConnectionState::copy() const {
  return PerConnectionState{
      .last_used_ts = last_used_ts,
      .rooms = rooms.copy(),
      .receipts = receipts.copy(),
      .account_data = account_data.copy(),
      .sticky_events = sticky_events.copy(),
      .room_configs = room_configs,
  };
}

std::size_t PerConnectionState::size() const noexcept {
  return account_data.size() + rooms.size() + receipts.size() +
         sticky_events.size() + room_configs.size();
}

std::optional<RoomSyncConfig> MutablePerConnectionState::get_room_config(
    std::string_view room_id) const {
  const std::string key(room_id);
  if (auto it = room_config_updates.find(key); it != room_config_updates.end()) {
    return it->second;
  }
  if (auto it = base_room_configs.find(key); it != base_room_configs.end()) {
    return it->second;
  }
  return std::nullopt;
}

void MutablePerConnectionState::set_room_config(
    std::string room_id, RoomSyncConfig config) {
  room_config_updates[std::move(room_id)] = std::move(config);
}

std::map<std::string, RoomSyncConfig>
MutablePerConnectionState::flattened_room_configs() const {
  std::map<std::string, RoomSyncConfig> merged = base_room_configs;
  for (const auto& [k, v] : room_config_updates) {
    merged[k] = v;
  }
  return merged;
}

bool MutablePerConnectionState::has_updates(const pcp::util::Clock& clock) const {
  return has_updates(clock.time_msec());
}

bool MutablePerConnectionState::has_updates(std::int64_t now_ms) const {
  if (!rooms.get_updates().empty() || !receipts.get_updates().empty() ||
      !account_data.get_updates().empty() ||
      !sticky_events.get_updates().empty() || !room_config_updates.empty()) {
    return true;
  }
  for (const auto& [room_id, change] : room_lazy_membership) {
    (void)room_id;
    if (change.has_updates(now_ms)) {
      return true;
    }
  }
  return false;
}

PerConnectionState MutablePerConnectionState::copy() const {
  return PerConnectionState{
      .last_used_ts = last_used_ts,
      .rooms = rooms.copy(),
      .receipts = receipts.copy(),
      .account_data = account_data.copy(),
      .sticky_events = sticky_events.copy(),
      .room_configs = flattened_room_configs(),
  };
}

std::size_t MutablePerConnectionState::size() const {
  std::size_t cfg_count = base_room_configs.size();
  for (const auto& [k, v] : room_config_updates) {
    (void)v;
    if (!base_room_configs.contains(k)) {
      ++cfg_count;
    }
  }
  return account_data.size() + rooms.size() + receipts.size() +
         sticky_events.size() + cfg_count;
}

}  // namespace pcp::types
