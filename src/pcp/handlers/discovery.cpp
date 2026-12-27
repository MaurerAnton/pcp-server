#include "pcp/handlers/discovery.hpp"

#include "pcp/api/auth.hpp"
#include "pcp/appservice/appservice.hpp"
#include "pcp/federation/federation_client.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/module_api/module_api.hpp"
#include "pcp/notifier.hpp"
#include "pcp/state/acl.hpp"
#include "pcp/storage/controllers/controllers.hpp"
#include "pcp/storage/databases/main/appservice_ips_lock.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/deviceinbox.hpp"
#include "pcp/storage/databases/main/directory.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/storage/databases/main/state.hpp"
#include "pcp/storage/databases/main/user_directory.hpp"
#include "pcp/util/retryutils.hpp"
#include "pcp/util/runtime_helpers.hpp"
#include "pcp/util/stringutils.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <iterator>
#include <limits>
#include <ranges>
#include <sstream>
#include <stdexcept>
#include <variant>

namespace pcp::handlers {

namespace {

using pcp::api::AuthError;
using pcp::api::CodeMessageException;
using pcp::api::Codes;
using pcp::api::EventContentFields;
using pcp::api::EventTypes;
using pcp::api::GuestAccess;
using pcp::api::HistoryVisibility;
using pcp::api::HttpResponseException;
using pcp::api::HttpStatus;
using pcp::api::JoinRules;
using pcp::api::MAX_ALIAS_LENGTH;
using pcp::api::Membership;
using pcp::api::NotFoundError;
using pcp::api::ProfileFields;
using pcp::api::PublicRoomsFilterFields;
using pcp::api::RequestSendFailed;
using pcp::api::RestrictedJoinRuleTypes;
using pcp::api::RoomTypes;
using pcp::api::ShadowBanError;
using pcp::api::StoreError;
using pcp::api::SynapseError;
using pcp::api::UnstableSpecAuthError;
using pcp::api::UnsupportedRoomVersionError;

std::shared_ptr<pcp::logging::Logger> room_list_logger() {
  return pcp::logging::get_logger("synapse.handlers.room_list");
}

std::shared_ptr<pcp::logging::Logger> room_summary_logger() {
  return pcp::logging::get_logger("synapse.handlers.room_summary");
}

std::shared_ptr<pcp::logging::Logger> directory_logger() {
  return pcp::logging::get_logger("synapse.handlers.directory");
}

std::shared_ptr<pcp::logging::Logger> user_directory_logger() {
  return pcp::logging::get_logger("synapse.handlers.user_directory");
}

// Комбинирует хэш-значение по схеме Boost/standard hash_combine.
void hash_combine(std::size_t& seed, std::size_t value) noexcept {
  seed ^= value + 0x9e3779b97f4a7c15ULL + (seed << 6U) + (seed >> 2U);
}

// Приводит строку к верхнему регистру (ASCII-символы, сохраняя UTF-8 байты).
std::string to_upper_copy(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (unsigned char ch : input) {
    out.push_back(static_cast<char>(std::toupper(ch)));
  }
  return out;
}

// Проверяет, является ли символ пробельным согласно Python string.whitespace
// (" \t\n\r\x0b\x0c").
bool contains_python_whitespace(std::string_view s) noexcept {
  for (char c : s) {
    if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\x0b' ||
        c == '\x0c') {
      return true;
    }
  }
  return false;
}

// Конвертирует pcp::types::Requester в pcp::api::AuthRequester.
pcp::api::AuthRequester to_auth_requester(const pcp::types::Requester& req) {
  pcp::api::AuthRequester out;
  out.user_id = req.user_id;
  out.access_token_id = req.access_token_id;
  out.is_guest = req.is_guest;
  out.scope.insert(req.scope.begin(), req.scope.end());
  out.shadow_banned = req.shadow_banned;
  out.device_id = req.device_id;
  out.app_service_id = req.app_service_id;
  out.authenticated_entity = req.authenticated_entity;
  return out;
}

// Конвертирует pcp::types::Requester в pcp::api::RatelimitRequester.
pcp::api::RatelimitRequester to_ratelimit_requester(
    const pcp::types::Requester& req) {
  pcp::api::RatelimitRequester out;
  out.user_id = req.user_id;
  out.authenticated_entity = req.authenticated_entity;
  out.app_service_id = req.app_service_id;
  return out;
}

// Адаптер поверх DataStore для pcp::api::RatelimitStoreInterface.
class DataStoreRatelimitAdapter final
    : public pcp::api::RatelimitStoreInterface {
 public:
  explicit DataStoreRatelimitAdapter(
      std::shared_ptr<pcp::storage::main::DataStore> store)
      : store_(std::move(store)) {}

  std::optional<pcp::api::RatelimitAppServiceInfo> get_app_service_by_id(
      const std::string& as_id) override {
    if (!store_ || !store_->appservice) {
      return std::nullopt;
    }
    auto svc = store_->appservice->get_app_service_by_id(as_id);
    if (!svc.has_value()) {
      return std::nullopt;
    }
    return pcp::api::RatelimitAppServiceInfo{svc->id, svc->rate_limited};
  }

  std::optional<pcp::api::RatelimitAppServiceInfo> get_app_service_by_user_id(
      const std::string& user_id) override {
    if (!store_ || !store_->appservice) {
      return std::nullopt;
    }
    auto svc = store_->appservice->get_app_service_by_user_id(user_id);
    if (!svc.has_value()) {
      return std::nullopt;
    }
    return pcp::api::RatelimitAppServiceInfo{svc->id, svc->rate_limited};
  }

  std::optional<pcp::api::UserRatelimitOverride> get_ratelimit_for_user(
      const std::string& user_id) override {
    if (!store_ || !store_->room) {
      return std::nullopt;
    }
    auto ov = store_->room->get_ratelimit_for_user(user_id);
    if (!ov.has_value()) {
      return std::nullopt;
    }
    pcp::api::UserRatelimitOverride out;
    if (ov->messages_per_second.has_value()) {
      out.messages_per_second = static_cast<double>(*ov->messages_per_second);
    }
    out.burst_count = ov->burst_count;
    return out;
  }

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// Проверяет, содержит ли JSON-объект непустой фильтр поиска.
bool has_non_empty_search_filter(const std::optional<pcp::Json>& search_filter) {
  return search_filter.has_value() && !search_filter->is_null() &&
         !search_filter->empty();
}

// Формирует JSON-запись комнаты из LargestRoomStats, опуская отсутствующие поля.
pcp::Json build_largest_room_entry(
    const pcp::storage::main::LargestRoomStats& room) {
  pcp::Json entry = pcp::Json::object();
  entry["room_id"] = room.room_id;
  if (room.name.has_value()) {
    entry["name"] = *room.name;
  }
  if (room.topic.has_value()) {
    entry["topic"] = *room.topic;
  }
  if (room.canonical_alias.has_value()) {
    entry["canonical_alias"] = *room.canonical_alias;
  }
  entry["num_joined_members"] = room.joined_members;
  if (room.avatar.has_value()) {
    entry["avatar_url"] = *room.avatar;
  }
  entry["world_readable"] =
      room.history_visibility.has_value() &&
      *room.history_visibility == HistoryVisibility::WORLD_READABLE;
  entry["guest_can_join"] =
      room.guest_access.has_value() && *room.guest_access == GuestAccess::CAN_JOIN;
  if (room.join_rules.has_value()) {
    entry["join_rule"] = *room.join_rules;
  }
  if (room.room_type.has_value()) {
    entry["room_type"] = *room.room_type;
  }
  return entry;
}

}  // namespace

// ============================================================================
// Часть 1: RoomListNextBatch и RoomListHandler (synapse/handlers/room_list.py)
// ============================================================================

RoomListNextBatch RoomListNextBatch::from_token(std::string_view token) {
  try {
    const auto raw_bytes = pcp::util::b64decode_unpadded(token);
    const pcp::Json decoded = pcp::Json::from_msgpack(raw_bytes);
    if (!decoded.is_object() || !decoded.contains("m") ||
        !decoded.contains("r") || !decoded.contains("d")) {
      throw SynapseError(400, "Invalid since token", Codes::INVALID_PARAM);
    }
    RoomListNextBatch out;
    out.last_joined_members = decoded.at("m").get<std::int64_t>();
    out.last_room_id = decoded.at("r").get<std::string>();
    out.direction_is_forward = decoded.at("d").get<bool>();
    return out;
  } catch (const SynapseError&) {
    throw;
  } catch (const std::exception&) {
    throw SynapseError(400, "Invalid since token", Codes::INVALID_PARAM);
  }
}

std::string RoomListNextBatch::to_token() const {
  const pcp::Json payload = {
      {"m", last_joined_members},
      {"r", last_room_id},
      {"d", direction_is_forward},
  };
  const std::vector<std::uint8_t> packed = pcp::Json::to_msgpack(payload);
  return pcp::util::b64encode_unpadded(packed);
}

RoomListNextBatch RoomListNextBatch::copy_and_replace(
    std::optional<std::int64_t> last_joined_members_opt,
    std::optional<std::string> last_room_id_opt,
    std::optional<bool> direction_is_forward_opt) const {
  RoomListNextBatch copy = *this;
  if (last_joined_members_opt.has_value()) {
    copy.last_joined_members = *last_joined_members_opt;
  }
  if (last_room_id_opt.has_value()) {
    copy.last_room_id = std::move(*last_room_id_opt);
  }
  if (direction_is_forward_opt.has_value()) {
    copy.direction_is_forward = *direction_is_forward_opt;
  }
  return copy;
}

bool matches_room_entry(const pcp::Json& room_entry,
                        const pcp::Json& search_filter) {
  if (!search_filter.is_object()) {
    return true;
  }
  const std::string term_key(PublicRoomsFilterFields::GENERIC_SEARCH_TERM);
  auto it = search_filter.find(term_key);
  if (it == search_filter.end() || !it->is_string()) {
    return true;
  }
  const std::string term_raw = it->get<std::string>();
  if (term_raw.empty()) {
    return true;
  }

  const std::string needle = to_upper_copy(term_raw);
  auto contains_in_field = [&](const char* field) -> bool {
    if (!room_entry.is_object()) {
      return false;
    }
    auto fit = room_entry.find(field);
    if (fit == room_entry.end() || !fit->is_string()) {
      return false;
    }
    return to_upper_copy(fit->get<std::string>()).find(needle) !=
           std::string::npos;
  };

  if (contains_in_field("name")) {
    return true;
  }
  if (contains_in_field("topic")) {
    return true;
  }
  if (contains_in_field("canonical_alias")) {
    return true;
  }
  return false;
}

std::ostream& operator<<(std::ostream& os, const LocalRoomListCacheKey& key) {
  os << "(" << key.limit << ", "
     << (key.since_token.has_value() ? *key.since_token : "null") << ", ";
  if (key.network_tuple.has_value()) {
    os << *key.network_tuple;
  } else {
    os << "null";
  }
  return os << ")";
}

std::size_t LocalRoomListCacheKeyHash::operator()(
    const LocalRoomListCacheKey& key) const noexcept {
  std::size_t h = std::hash<std::int64_t>{}(key.limit);
  hash_combine(h, key.since_token.has_value()
                      ? std::hash<std::string>{}(*key.since_token)
                      : 0x12345678ULL);
  if (key.network_tuple.has_value()) {
    hash_combine(h, 1);
    hash_combine(
        h, key.network_tuple->appservice_id.has_value()
               ? std::hash<std::string>{}(*key.network_tuple->appservice_id)
               : 0x23456789ULL);
    hash_combine(
        h, key.network_tuple->network_id.has_value()
               ? std::hash<std::string>{}(*key.network_tuple->network_id)
               : 0x3456789aULL);
  } else {
    hash_combine(h, 0);
  }
  return h;
}

std::ostream& operator<<(std::ostream& os, const RemoteRoomListCacheKey& key) {
  os << "(" << key.server_name << ", "
     << (key.limit.has_value() ? std::to_string(*key.limit) : "null") << ", "
     << (key.since_token.has_value() ? *key.since_token : "null") << ", "
     << (key.include_all_networks ? "true" : "false") << ", "
     << (key.third_party_instance_id.has_value() ? *key.third_party_instance_id
                                                 : "null")
     << ")";
  return os;
}

std::size_t RemoteRoomListCacheKeyHash::operator()(
    const RemoteRoomListCacheKey& key) const noexcept {
  std::size_t h = std::hash<std::string>{}(key.server_name);
  hash_combine(h, key.limit.has_value() ? std::hash<std::int64_t>{}(*key.limit)
                                        : 0x456789abULL);
  hash_combine(h, key.since_token.has_value()
                      ? std::hash<std::string>{}(*key.since_token)
                      : 0x56789abcULL);
  hash_combine(h, std::hash<bool>{}(key.include_all_networks));
  hash_combine(
      h, key.third_party_instance_id.has_value()
             ? std::hash<std::string>{}(*key.third_party_instance_id)
             : 0x6789abcdULL);
  return h;
}

RoomListHandler::RoomListHandler(Dependencies deps)
    : server_name_(std::move(deps.server_name)),
      config_(deps.config),
      store_(std::move(deps.store)),
      storage_controllers_(std::move(deps.storage_controllers)),
      clock_(deps.clock),
      federation_client_(deps.federation_client) {
  if (server_name_.empty() && config_ != nullptr) {
    server_name_ = config_->server.server_name;
  }
  if (config_ != nullptr) {
    enable_room_list_search_ = config_->roomdirectory.enable_room_list_search;
  }
  if (clock_ == nullptr && store_ != nullptr) {
    clock_ = &store_->clock();
  }

  if (clock_ != nullptr) {
    response_cache_ = std::make_unique<pcp::util::caches::ResponseCache<
        LocalRoomListCacheKey,
        pcp::Json,
        LocalRoomListCacheKeyHash>>(*clock_, "room_list", server_name_);
    remote_response_cache_ = std::make_unique<pcp::util::caches::ResponseCache<
        RemoteRoomListCacheKey,
        pcp::Json,
        RemoteRoomListCacheKeyHash>>(
        *clock_, "remote_room_list", server_name_,
        pcp::util::Duration::from_seconds(30));
  }

  generate_room_entry_cache_ = std::make_unique<
      pcp::util::caches::LruCache<std::string, std::optional<pcp::Json>>>(
      /*max_size=*/10000, *clock_, "generate_room_entry");
}

RoomListHandler::~RoomListHandler() { alive_->store(false); }

pcp::Json RoomListHandler::get_local_public_room_list(
    std::optional<std::int64_t> limit,
    const std::optional<std::string>& since_token,
    const std::optional<pcp::Json>& search_filter,
    const std::optional<pcp::types::ThirdPartyInstanceID>& network_tuple,
    const std::optional<std::string>& from_federation_origin) {
  if (!enable_room_list_search_) {
    return pcp::Json{{"chunk", pcp::Json::array()},
                     {"total_room_count_estimate", 0}};
  }

  const bool has_search = has_non_empty_search_filter(search_filter);
  room_list_logger()->infof(
      "Getting public room list: limit=%s, since=%s, search=%s",
      limit.has_value() ? std::to_string(*limit).c_str() : "None",
      since_token.has_value() ? since_token->c_str() : "None",
      has_search ? "True" : "False");

  const std::int64_t capped_limit =
      (!limit.has_value() || *limit > MAX_PUBLIC_ROOMS_IN_RESPONSE)
          ? MAX_PUBLIC_ROOMS_IN_RESPONSE
          : *limit;

  if (has_search || from_federation_origin.has_value() ||
      response_cache_ == nullptr) {
    // Поисковые запросы и запросы по федерации не кэшируются.
    room_list_logger()->debug("Bypassing cache as search or federation request.");
    return get_public_room_list_impl(capped_limit, since_token, search_filter,
                                     network_tuple, from_federation_origin);
  }

  const LocalRoomListCacheKey key{capped_limit, since_token, network_tuple};
  return response_cache_->wrap(key, [&]() -> pcp::Json {
    return get_public_room_list_impl(capped_limit, since_token, std::nullopt,
                                     network_tuple, from_federation_origin);
  });
}

pcp::Json RoomListHandler::get_public_room_list_impl(
    std::int64_t limit,
    const std::optional<std::string>& since_token,
    const std::optional<pcp::Json>& search_filter,
    const std::optional<pcp::types::ThirdPartyInstanceID>& network_tuple,
    const std::optional<std::string>& from_federation_origin) {
  std::optional<std::pair<std::int64_t, std::string>> bounds;
  bool forwards = true;
  bool has_batch_token = false;

  if (since_token.has_value() && !since_token->empty()) {
    const RoomListNextBatch batch_token =
        RoomListNextBatch::from_token(*since_token);
    bounds = std::make_pair(batch_token.last_joined_members,
                            batch_token.last_room_id);
    forwards = batch_token.direction_is_forward;
    has_batch_token = true;
  }

  // Для CS API запрашиваем +1 запись, чтобы узнать о наличии следующей страницы;
  // для федерации запрашиваем +10 записей с запасом на фильтрацию по Server ACL.
  const std::int64_t probing_limit =
      from_federation_origin.has_value() ? (limit + 10) : (limit + 1);

  const auto results = store_->room->get_largest_public_rooms(
      network_tuple, search_filter, probing_limit, bounds, forwards,
      /*ignore_non_federatable=*/from_federation_origin.has_value());

  std::vector<pcp::Json> room_entries;
  if (limit > 0) {
    room_entries.reserve(static_cast<std::size_t>(limit));
  }

  std::optional<pcp::storage::main::LargestRoomStats> first_considered_room;
  std::optional<pcp::storage::main::LargestRoomStats> last_considered_room;
  bool cut_off_due_to_limit = false;

  auto process_room = [&](const pcp::storage::main::LargestRoomStats& room)
      -> bool {
    if (static_cast<std::int64_t>(room_entries.size()) >= limit) {
      cut_off_due_to_limit = true;
      return false;
    }

    if (!first_considered_room.has_value()) {
      first_considered_room = room;
    }
    last_considered_room = room;

    if (from_federation_origin.has_value() && storage_controllers_ != nullptr &&
        storage_controllers_->state != nullptr) {
      const auto acl_evaluator =
          storage_controllers_->state->get_server_acl_for_room(room.room_id);
      if (acl_evaluator.has_value() &&
          !acl_evaluator->server_matches_acl_event(*from_federation_origin)) {
        // Сервер заблокирован ACL этой комнаты — исключаем из каталога.
        return true;
      }
    }

    room_entries.push_back(build_largest_room_entry(room));
    return true;
  };

  if (forwards) {
    for (const auto& room_result : results) {
      if (!process_room(room_result)) {
        break;
      }
    }
  } else {
    for (auto it = results.rbegin(); it != results.rend(); ++it) {
      if (!process_room(*it)) {
        break;
      }
    }
  }

  if (!forwards) {
    // При пагинации назад возвращаем чанк в порядке убывания числа участников.
    std::reverse(room_entries.begin(), room_entries.end());
    std::swap(first_considered_room, last_considered_room);
  }

  pcp::Json response = pcp::Json::object();
  response["chunk"] = room_entries;

  const std::int64_t num_results = static_cast<std::int64_t>(results.size());
  const bool more_to_come_from_database = (num_results == probing_limit);

  if (forwards && has_batch_token) {
    if (first_considered_room.has_value()) {
      response["prev_batch"] =
          RoomListNextBatch{first_considered_room->joined_members,
                            first_considered_room->room_id, false}
              .to_token();
    } else {
      // Достигнут конец списка — формируем маркер (0, "", false) для обратного хода.
      response["prev_batch"] = RoomListNextBatch{0, "", false}.to_token();
    }
  }

  if (num_results > 0) {
    if (forwards) {
      if ((more_to_come_from_database || cut_off_due_to_limit) &&
          last_considered_room.has_value()) {
        response["next_batch"] =
            RoomListNextBatch{last_considered_room->joined_members,
                              last_considered_room->room_id, true}
                .to_token();
      }
    } else {
      if (has_batch_token && last_considered_room.has_value()) {
        response["next_batch"] =
            RoomListNextBatch{last_considered_room->joined_members,
                              last_considered_room->room_id, true}
                .to_token();
      }
      if ((more_to_come_from_database || cut_off_due_to_limit) &&
          first_considered_room.has_value()) {
        response["prev_batch"] =
            RoomListNextBatch{first_considered_room->joined_members,
                              first_considered_room->room_id, false}
                .to_token();
      }
    }
  }

  response["total_room_count_estimate"] = store_->room->count_public_rooms(
      network_tuple,
      /*ignore_non_federatable=*/from_federation_origin.has_value(),
      search_filter);

  return response;
}

std::optional<pcp::Json> RoomListHandler::generate_room_entry(
    const std::string& room_id,
    std::int64_t num_joined_users,
    bool with_alias,
    bool allow_private) {
  if (generate_room_entry_cache_ != nullptr) {
    if (auto cached = generate_room_entry_cache_->get(room_id);
        cached.has_value()) {
      return *cached;
    }
  }

  pcp::Json result = {
      {"room_id", room_id},
      {"num_joined_members", num_joined_users},
  };

  if (with_alias && store_->directory != nullptr) {
    const auto aliases = store_->directory->get_aliases_for_room(room_id);
    if (!aliases.empty()) {
      result["aliases"] = aliases;
    }
  }

  std::weak_ptr<std::atomic<bool>> weak_alive = alive_;
  pcp::util::caches::InvalidationCallback on_invalidate;
  on_invalidate.fn = [this, weak_alive, room_id]() {
    if (auto alive_flag = weak_alive.lock();
        alive_flag && alive_flag->load()) {
      this->invalidate_room_entry(room_id);
    }
  };

  const auto current_state_ids =
      storage_controllers_->state->get_current_state_ids(
          room_id, std::nullopt, /*await_full_state=*/true, on_invalidate);

  if (current_state_ids.empty()) {
    std::optional<pcp::Json> out = std::move(result);
    if (generate_room_entry_cache_ != nullptr) {
      generate_room_entry_cache_->set(room_id, out);
    }
    return out;
  }

  std::vector<std::string> event_ids_to_fetch;
  for (const auto& [key, event_id] : current_state_ids) {
    const std::string& etype = key.first;
    if (etype == EventTypes::Create || etype == EventTypes::JoinRules ||
        etype == EventTypes::Name || etype == EventTypes::Topic ||
        etype == EventTypes::CanonicalAlias ||
        etype == EventTypes::RoomHistoryVisibility ||
        etype == EventTypes::GuestAccess || etype == EventTypes::RoomAvatar) {
      event_ids_to_fetch.push_back(event_id);
    }
  }

  const auto event_map = store_->events_worker->get_events(event_ids_to_fetch);
  pcp::types::StateMap<pcp::events::EventPtr> current_state;
  for (const auto& [_, ev] : event_map) {
    if (ev && ev->state_key().has_value()) {
      current_state.emplace(pcp::types::StateKey{ev->type(), *ev->state_key()},
                            ev);
    }
  }

  // Повторная проверка, что комната действительно публичная.
  if (auto it = current_state.find({std::string(EventTypes::JoinRules), ""});
      it != current_state.end() && it->second) {
    const auto& content = it->second->content();
    if (content.is_object()) {
      if (auto jit = content.find("join_rule");
          jit != content.end() && jit->is_string()) {
        const std::string join_rule = jit->get<std::string>();
        if (!allow_private && !join_rule.empty() &&
            join_rule != JoinRules::PUBLIC) {
          if (generate_room_entry_cache_ != nullptr) {
            generate_room_entry_cache_->set(room_id, std::nullopt);
          }
          return std::nullopt;
        }
      }
    }
  }

  // Признак доступности комнаты по федерации из m.room.create.
  bool federate = true;
  if (auto it = current_state.find({std::string(EventTypes::Create), ""});
      it != current_state.end() && it->second &&
      it->second->content().is_object()) {
    const std::string fed_key(EventContentFields::FEDERATE);
    if (auto fit = it->second->content().find(fed_key);
        fit != it->second->content().end() && fit->is_boolean()) {
      federate = fit->get<bool>();
    }
  }
  result["m.federate"] = federate;

  if (auto it = current_state.find({std::string(EventTypes::Name), ""});
      it != current_state.end() && it->second &&
      it->second->content().is_object()) {
    if (auto nit = it->second->content().find("name");
        nit != it->second->content().end() && nit->is_string() &&
        !nit->get<std::string>().empty()) {
      result["name"] = *nit;
    }
  }

  if (auto it = current_state.find({std::string(EventTypes::Topic), ""});
      it != current_state.end() && it->second &&
      it->second->content().is_object()) {
    if (auto tit = it->second->content().find("topic");
        tit != it->second->content().end() && tit->is_string() &&
        !tit->get<std::string>().empty()) {
      result["topic"] = *tit;
    }
  }

  if (auto it =
          current_state.find({std::string(EventTypes::CanonicalAlias), ""});
      it != current_state.end() && it->second &&
      it->second->content().is_object()) {
    if (auto ait = it->second->content().find("alias");
        ait != it->second->content().end() && ait->is_string() &&
        !ait->get<std::string>().empty()) {
      result["canonical_alias"] = *ait;
    }
  }

  bool world_readable = false;
  if (auto it = current_state.find(
          {std::string(EventTypes::RoomHistoryVisibility), ""});
      it != current_state.end() && it->second &&
      it->second->content().is_object()) {
    if (auto vit = it->second->content().find("history_visibility");
        vit != it->second->content().end() && vit->is_string()) {
      world_readable =
          (vit->get<std::string>() == HistoryVisibility::WORLD_READABLE);
    }
  }
  result["world_readable"] = world_readable;

  bool guest_can_join = false;
  if (auto it = current_state.find({std::string(EventTypes::GuestAccess), ""});
      it != current_state.end() && it->second &&
      it->second->content().is_object()) {
    const std::string guest_key(EventContentFields::GUEST_ACCESS);
    if (auto git = it->second->content().find(guest_key);
        git != it->second->content().end() && git->is_string()) {
      guest_can_join = (git->get<std::string>() == GuestAccess::CAN_JOIN);
    }
  }
  result["guest_can_join"] = guest_can_join;

  if (auto it = current_state.find({std::string(EventTypes::RoomAvatar), ""});
      it != current_state.end() && it->second &&
      it->second->content().is_object()) {
    if (auto uit = it->second->content().find("url");
        uit != it->second->content().end() && uit->is_string() &&
        !uit->get<std::string>().empty()) {
      result["avatar_url"] = *uit;
    }
  }

  std::optional<pcp::Json> out = std::move(result);
  if (generate_room_entry_cache_ != nullptr) {
    generate_room_entry_cache_->set(room_id, out);
  }
  return out;
}

void RoomListHandler::invalidate_room_entry(const std::string& room_id) {
  if (generate_room_entry_cache_ != nullptr) {
    generate_room_entry_cache_->invalidate(room_id);
  }
}

pcp::Json RoomListHandler::get_remote_public_room_list(
    const std::string& server_name,
    std::optional<std::int64_t> limit,
    const std::optional<std::string>& since_token,
    const std::optional<pcp::Json>& search_filter,
    bool include_all_networks,
    const std::optional<std::string>& third_party_instance_id) {
  if (!enable_room_list_search_) {
    return pcp::Json{{"chunk", pcp::Json::array()},
                     {"total_room_count_estimate", 0}};
  }

  if (federation_client_ == nullptr) {
    throw SynapseError(502, "Failed to fetch room list");
  }

  std::optional<std::int64_t> effective_limit = limit;
  std::optional<std::string> effective_since = since_token;
  const bool has_search = has_non_empty_search_filter(search_filter);

  if (has_search) {
    // Сначала пробуем поиск на стороне удалённого сервера по MSC2197;
    // при 404/405/M_UNRECOGNIZED/M_NOT_FOUND откатываемся на локальную фильтрацию.
    try {
      return get_remote_list_cached(server_name, effective_limit,
                                    effective_since, search_filter,
                                    include_all_networks,
                                    third_party_instance_id);
    } catch (const HttpResponseException& hre) {
      const auto syn_err = hre.to_synapse_error();
      if (hre.code == 404 || hre.code == 405 ||
          syn_err.errcode == Codes::UNRECOGNIZED ||
          syn_err.errcode == Codes::NOT_FOUND) {
        room_list_logger()->debug(
            "Falling back to locally-filtered /publicRooms");
      } else {
        throw SynapseError(502, "Failed to fetch room list");
      }
    } catch (const RequestSendFailed&) {
      throw SynapseError(502, "Failed to fetch room list");
    }

    // Откат: удалённый сервер не поддерживает фильтрацию, запрашиваем без пагинации.
    effective_limit = std::nullopt;
    effective_since = std::nullopt;
  }

  pcp::Json res;
  try {
    res = get_remote_list_cached(server_name, effective_limit, effective_since,
                                 std::nullopt, include_all_networks,
                                 third_party_instance_id);
  } catch (const RequestSendFailed&) {
    throw SynapseError(502, "Failed to fetch room list");
  } catch (const HttpResponseException&) {
    throw SynapseError(502, "Failed to fetch room list");
  }

  if (has_search) {
    pcp::Json filtered_chunk = pcp::Json::array();
    if (res.is_object() && res.contains("chunk") && res["chunk"].is_array()) {
      for (const auto& entry : res["chunk"]) {
        if (matches_room_entry(entry, *search_filter)) {
          filtered_chunk.push_back(entry);
        }
      }
    }
    return pcp::Json{{"chunk", std::move(filtered_chunk)}};
  }

  return res;
}

pcp::Json RoomListHandler::get_remote_list_cached(
    const std::string& server_name,
    std::optional<std::int64_t> limit,
    const std::optional<std::string>& since_token,
    const std::optional<pcp::Json>& search_filter,
    bool include_all_networks,
    const std::optional<std::string>& third_party_instance_id) {
  if (has_non_empty_search_filter(search_filter) ||
      remote_response_cache_ == nullptr) {
    return federation_client_->get_public_rooms(
        server_name, limit, since_token, search_filter, include_all_networks,
        third_party_instance_id);
  }

  const RemoteRoomListCacheKey key{server_name, limit, since_token,
                                   include_all_networks,
                                   third_party_instance_id};
  return remote_response_cache_->wrap(key, [&]() -> pcp::Json {
    return federation_client_->get_public_rooms(
        server_name, limit, since_token, search_filter, include_all_networks,
        third_party_instance_id);
  });
}

// ============================================================================
// Часть 2: RoomSummaryHandler (synapse/handlers/room_summary.py)
// ============================================================================

pcp::Json RoomQueueEntry::to_json() const {
  return pcp::Json::array({
      room_id,
      via,
      depth,
      remote_room.has_value() ? *remote_room : pcp::Json(nullptr),
  });
}

RoomQueueEntry RoomQueueEntry::from_json(const pcp::Json& j) {
  RoomQueueEntry out;
  if (!j.is_array() || j.size() < 2) {
    throw SynapseError(400, "Unknown pagination token", Codes::INVALID_PARAM);
  }
  out.room_id = j.at(0).get<std::string>();
  if (j.at(1).is_array()) {
    for (const auto& v : j.at(1)) {
      if (v.is_string()) {
        out.via.push_back(v.get<std::string>());
      }
    }
  }
  if (j.size() >= 3 && j.at(2).is_number_integer()) {
    out.depth = j.at(2).get<std::int64_t>();
  }
  if (j.size() >= 4 && !j.at(3).is_null()) {
    out.remote_room = j.at(3);
  }
  return out;
}

pcp::Json RoomEntry::as_json() const {
  pcp::Json result = room.is_object() ? room : pcp::Json::object();
  result["children_state"] = children_state_events;
  return result;
}

bool has_valid_via(const pcp::events::EventBase& event) {
  const auto& content = event.content();
  if (!content.is_object()) {
    return false;
  }
  auto it = content.find("via");
  if (it == content.end() || !it->is_array() || it->empty()) {
    return false;
  }
  for (const auto& v : *it) {
    if (!v.is_string()) {
      room_summary_logger()->debugf(
          "Ignoring edge event %s with invalid via entry",
          event.event_id().c_str());
      return false;
    }
  }
  return true;
}

bool is_suggested_child_event(const pcp::events::EventBase& event) {
  const auto& content = event.content();
  if (content.is_object()) {
    auto it = content.find("suggested");
    if (it != content.end() && it->is_boolean() && it->get<bool>()) {
      return true;
    }
  }
  room_summary_logger()->debugf(
      "Ignorning not-suggested child %s",
      event.state_key().has_value() ? event.state_key()->c_str() : "");
  return false;
}

std::tuple<bool, std::string, std::int64_t, std::string>
child_events_comparison_key(const pcp::events::EventBase& child) {
  std::optional<std::string> order;
  const auto& content = child.content();
  if (content.is_object()) {
    auto it = content.find("order");
    if (it != content.end() && it->is_string()) {
      const std::string candidate = it->get<std::string>();
      bool valid = candidate.size() <= 50;
      if (valid) {
        for (unsigned char c : candidate) {
          if (c < 0x20U || c > 0x7EU) {
            valid = false;
            break;
          }
        }
      }
      if (valid) {
        order = candidate;
      }
    }
  }
  // Элементы без валидного поля order идут в конце.
  return std::make_tuple(!order.has_value(),
                         order.has_value() ? *order : std::string{},
                         child.origin_server_ts(), child.room_id());
}

std::ostream& operator<<(std::ostream& os, const RoomHierarchyCacheKey& key) {
  os << "(" << key.requester_user_id << ", " << key.requested_room_id << ", "
     << (key.suggested_only ? "1" : "0") << ", "
     << (key.omit_remote_room_hierarchy ? "1" : "0") << ", "
     << (key.admin_skip_room_visibility_check ? "1" : "0") << ", "
     << (key.max_depth.has_value() ? std::to_string(*key.max_depth) : "null")
     << ", " << (key.limit.has_value() ? std::to_string(*key.limit) : "null")
     << ", " << (key.from_token.has_value() ? *key.from_token : "null") << ")";
  return os;
}

std::size_t RoomHierarchyCacheKeyHash::operator()(
    const RoomHierarchyCacheKey& key) const noexcept {
  std::size_t h = std::hash<std::string>{}(key.requester_user_id);
  hash_combine(h, std::hash<std::string>{}(key.requested_room_id));
  hash_combine(h, std::hash<bool>{}(key.suggested_only));
  hash_combine(h, std::hash<bool>{}(key.omit_remote_room_hierarchy));
  hash_combine(h, std::hash<bool>{}(key.admin_skip_room_visibility_check));
  hash_combine(h, key.max_depth.has_value()
                      ? std::hash<std::int64_t>{}(*key.max_depth)
                      : 0x11111111ULL);
  hash_combine(h, key.limit.has_value() ? std::hash<std::int64_t>{}(*key.limit)
                                        : 0x22222222ULL);
  hash_combine(h, key.from_token.has_value()
                      ? std::hash<std::string>{}(*key.from_token)
                      : 0x33333333ULL);
  if (key.remote_room_hosts.has_value()) {
    hash_combine(h, key.remote_room_hosts->size() + 1);
    for (const auto& host : *key.remote_room_hosts) {
      hash_combine(h, std::hash<std::string>{}(host));
    }
  } else {
    hash_combine(h, 0);
  }
  return h;
}

RoomSummaryHandler::RoomSummaryHandler(Dependencies deps)
    : server_name_(std::move(deps.server_name)),
      store_(std::move(deps.store)),
      storage_controllers_(std::move(deps.storage_controllers)),
      clock_(deps.clock),
      federation_client_(deps.federation_client),
      event_auth_hooks_(std::move(deps.event_auth_hooks)) {
  if (clock_ == nullptr && store_ != nullptr) {
    clock_ = &store_->clock();
  }
  if (server_name_.empty() && store_ != nullptr) {
    server_name_ = store_->server_name();
  }

  pcp::api::RatelimitStoreInterface* rl_store = deps.ratelimit_store;
  if (rl_store == nullptr && store_ != nullptr) {
    owned_ratelimit_store_ = std::make_unique<DataStoreRatelimitAdapter>(store_);
    rl_store = owned_ratelimit_store_.get();
  }

  if (clock_ != nullptr) {
    ratelimiter_ = std::make_unique<pcp::api::Ratelimiter>(
        rl_store, *clock_,
        pcp::api::RatelimitSettings{"<room summary>", 5.0, 10},
        deps.ratelimit_callbacks);
    pagination_response_cache_ =
        std::make_unique<pcp::util::caches::ResponseCache<
            RoomHierarchyCacheKey,
            pcp::Json,
            RoomHierarchyCacheKeyHash>>(*clock_, "get_room_hierarchy",
                                        server_name_);
  }
}

RoomSummaryHandler::~RoomSummaryHandler() = default;

pcp::Json RoomSummaryHandler::get_room_hierarchy(
    const pcp::types::Requester& requester,
    const std::string& requested_room_id,
    bool suggested_only,
    bool omit_remote_room_hierarchy,
    bool admin_skip_room_visibility_check,
    std::optional<std::int64_t> max_depth,
    std::optional<std::int64_t> limit,
    const std::optional<std::string>& from_token,
    const std::optional<std::vector<std::string>>& remote_room_hosts) {
  if (ratelimiter_ != nullptr) {
    ratelimiter_->ratelimit(to_ratelimit_requester(requester));
  }

  const std::string requester_id = requester.user_id;
  if (pagination_response_cache_ == nullptr) {
    return get_room_hierarchy_impl(
        requester_id, requested_room_id, suggested_only,
        omit_remote_room_hierarchy, admin_skip_room_visibility_check, max_depth,
        limit, from_token, remote_room_hosts);
  }

  const RoomHierarchyCacheKey key{
      requester_id,
      requested_room_id,
      suggested_only,
      omit_remote_room_hierarchy,
      admin_skip_room_visibility_check,
      max_depth,
      limit,
      from_token,
      remote_room_hosts,
  };
  return pagination_response_cache_->wrap(key, [&]() -> pcp::Json {
    return get_room_hierarchy_impl(
        requester_id, requested_room_id, suggested_only,
        omit_remote_room_hierarchy, admin_skip_room_visibility_check, max_depth,
        limit, from_token, remote_room_hosts);
  });
}

pcp::Json RoomSummaryHandler::get_room_hierarchy_impl(
    const std::string& requester,
    const std::string& requested_room_id,
    bool suggested_only,
    bool omit_remote_room_hierarchy,
    bool admin_skip_room_visibility_check,
    std::optional<std::int64_t> max_depth,
    std::optional<std::int64_t> limit,
    const std::optional<std::string>& from_token,
    const std::optional<std::vector<std::string>>& remote_room_hosts) {
  // Если комната известна локально, сразу проверяем право доступа пользователя.
  const bool local_room =
      store_->roommember->is_host_joined(requested_room_id, server_name_);
  if (!admin_skip_room_visibility_check) {
    if (local_room && !is_local_room_accessible(requested_room_id, requester)) {
      throw UnstableSpecAuthError(
          403,
          "User " + requester + " not in room " + requested_room_id +
              ", and room previews are disabled",
          Codes::NOT_JOINED);
    }
  }

  if (!local_room && !omit_remote_room_hierarchy) {
    auto [root_room_entry, unused_children, unused_inaccessible] =
        summarize_remote_room_hierarchy(
            RoomQueueEntry{
                requested_room_id,
                remote_room_hosts.value_or(std::vector<std::string>{}), 0,
                std::nullopt},
            /*suggested_only=*/false);
    if (!root_room_entry.has_value() ||
        !is_remote_room_accessible(requester, requested_room_id,
                                    root_room_entry->room)) {
      if (!admin_skip_room_visibility_check) {
        throw UnstableSpecAuthError(
            403,
            "User " + requester + " not in room " + requested_room_id +
                ", and room previews are disabled",
            Codes::NOT_JOINED);
      }
    }
  }

  std::vector<RoomQueueEntry> room_queue;
  std::unordered_set<std::string> processed_rooms;

  if (from_token.has_value() && !from_token->empty()) {
    pcp::Json pagination_session;
    try {
      pagination_session = store_->session->get_session(
          std::string(PAGINATION_SESSION_TYPE), *from_token);
    } catch (const StoreError&) {
      throw SynapseError(400, "Unknown pagination token", Codes::INVALID_PARAM);
    }

    auto optional_int_eq = [](const pcp::Json& j,
                              std::optional<std::int64_t> expected) -> bool {
      if (!expected.has_value()) {
        return j.is_null();
      }
      return j.is_number_integer() && j.get<std::int64_t>() == *expected;
    };

    if (!pagination_session.is_object() ||
        pagination_session.value("requester", "") != requester ||
        pagination_session.value("room_id", "") != requested_room_id ||
        pagination_session.value("suggested_only", !suggested_only) !=
            suggested_only ||
        !pagination_session.contains("max_depth") ||
        !optional_int_eq(pagination_session["max_depth"], max_depth) ||
        pagination_session.value("omit_remote_room_hierarchy",
                                 !omit_remote_room_hierarchy) !=
            omit_remote_room_hierarchy ||
        pagination_session.value("admin_skip_room_visibility_check",
                                 !admin_skip_room_visibility_check) !=
            admin_skip_room_visibility_check) {
      throw SynapseError(400, "Unknown pagination token", Codes::INVALID_PARAM);
    }

    if (pagination_session.contains("room_queue") &&
        pagination_session["room_queue"].is_array()) {
      for (const auto& fields : pagination_session["room_queue"]) {
        room_queue.push_back(RoomQueueEntry::from_json(fields));
      }
    }
    if (pagination_session.contains("processed_rooms") &&
        pagination_session["processed_rooms"].is_array()) {
      for (const auto& r : pagination_session["processed_rooms"]) {
        if (r.is_string()) {
          processed_rooms.insert(r.get<std::string>());
        }
      }
    }
  } else {
    room_queue.push_back(RoomQueueEntry{
        requested_room_id,
        remote_room_hosts.value_or(std::vector<std::string>{}),
        0,
        std::nullopt,
    });
  }

  std::vector<pcp::Json> rooms_result;
  const std::size_t capped_limit =
      limit.has_value()
          ? std::min<std::size_t>(
                static_cast<std::size_t>(std::max<std::int64_t>(0, *limit)),
                MAX_ROOMS)
          : MAX_ROOMS;

  // Обход в глубину (стек: последний элемент room_queue обрабатывается первым).
  while (!room_queue.empty() && rooms_result.size() < capped_limit) {
    RoomQueueEntry queue_entry = std::move(room_queue.back());
    room_queue.pop_back();
    const std::string& room_id = queue_entry.room_id;
    const std::int64_t current_depth = queue_entry.depth;

    if (processed_rooms.contains(room_id)) {
      continue;
    }

    room_summary_logger()->debugf("Processing room %s", room_id.c_str());

    std::optional<RoomEntry> room_entry;
    std::unordered_map<std::string, pcp::Json> children_room_entries;
    std::unordered_set<std::string> inaccessible_children;

    const bool is_in_room =
        store_->roommember->is_host_joined(room_id, server_name_);
    if (is_in_room) {
      room_entry = summarize_local_room(requester, std::nullopt, room_id,
                                        suggested_only,
                                        /*include_children=*/true,
                                        admin_skip_room_visibility_check);
    } else {
      bool can_reuse_remote_room = false;
      if (queue_entry.remote_room.has_value() &&
          queue_entry.remote_room->is_object()) {
        std::string rtype;
        if (auto tit = queue_entry.remote_room->find("room_type");
            tit != queue_entry.remote_room->end() && tit->is_string()) {
          rtype = tit->get<std::string>();
        }
        if (rtype != RoomTypes::SPACE ||
            (max_depth.has_value() && current_depth >= *max_depth)) {
          can_reuse_remote_room = true;
        }
      }

      if (can_reuse_remote_room) {
        room_entry = RoomEntry{queue_entry.room_id, *queue_entry.remote_room, {}};
      } else if (!omit_remote_room_hierarchy) {
        std::tie(room_entry, children_room_entries, inaccessible_children) =
            summarize_remote_room_hierarchy(queue_entry, suggested_only);
      }

      if (room_entry.has_value() &&
          !is_remote_room_accessible(requester, queue_entry.room_id,
                                     room_entry->room)) {
        room_entry = std::nullopt;
      }
    }

    processed_rooms.insert(room_id);

    if (room_entry.has_value()) {
      rooms_result.push_back(room_entry->as_json());

      if (!max_depth.has_value() || current_depth < *max_depth) {
        // Добавляем дочерние комнаты в обратном порядке, чтобы стек извлекал их в нужном порядке.
        for (auto it = room_entry->children_state_events.rbegin();
             it != room_entry->children_state_events.rend(); ++it) {
          const auto& ev = *it;
          if (!ev.is_object()) {
            continue;
          }
          if (ev.value("type", "") != EventTypes::SpaceChild) {
            continue;
          }
          if (!ev.contains("state_key") || !ev["state_key"].is_string()) {
            continue;
          }
          const std::string child_room_id = ev["state_key"].get<std::string>();
          if (inaccessible_children.contains(child_room_id)) {
            continue;
          }
          std::vector<std::string> child_via;
          if (ev.contains("content") && ev["content"].is_object() &&
              ev["content"].contains("via") && ev["content"]["via"].is_array()) {
            for (const auto& v : ev["content"]["via"]) {
              if (v.is_string()) {
                child_via.push_back(v.get<std::string>());
              }
            }
          }
          std::optional<pcp::Json> cached_child;
          if (auto cit = children_room_entries.find(child_room_id);
              cit != children_room_entries.end()) {
            cached_child = cit->second;
          }
          room_queue.push_back(RoomQueueEntry{
              child_room_id,
              std::move(child_via),
              current_depth + 1,
              std::move(cached_child),
          });
        }
      }
    }
  }

  pcp::Json result = {{"rooms", rooms_result}};

  if (!room_queue.empty()) {
    pcp::Json serialized_queue = pcp::Json::array();
    for (const auto& entry : room_queue) {
      serialized_queue.push_back(entry.to_json());
    }
    pcp::Json serialized_processed = pcp::Json::array();
    for (const auto& rid : processed_rooms) {
      serialized_processed.push_back(rid);
    }

    pcp::Json session_value = {
        {"requester", requester},
        {"room_id", requested_room_id},
        {"suggested_only", suggested_only},
        {"max_depth",
         max_depth.has_value() ? pcp::Json(*max_depth) : pcp::Json(nullptr)},
        {"omit_remote_room_hierarchy", omit_remote_room_hierarchy},
        {"admin_skip_room_visibility_check", admin_skip_room_visibility_check},
        {"room_queue", std::move(serialized_queue)},
        {"processed_rooms", std::move(serialized_processed)},
    };

    result["next_batch"] = store_->session->create_session(
        std::string(PAGINATION_SESSION_TYPE), session_value,
        PAGINATION_SESSION_VALIDITY_PERIOD_MS);
  }

  return result;
}

pcp::Json RoomSummaryHandler::get_federation_hierarchy(
    const std::string& origin,
    const std::string& requested_room_id,
    bool suggested_only) {
  auto root_room_entry = summarize_local_room(std::nullopt, origin,
                                              requested_room_id, suggested_only);
  if (!root_room_entry.has_value()) {
    throw SynapseError(404, "Unknown room: " + requested_room_id);
  }

  pcp::Json children_rooms_result = pcp::Json::array();
  pcp::Json inaccessible_children = pcp::Json::array();

  const std::size_t count =
      std::min(root_room_entry->children_state_events.size(),
               MAX_ROOMS_PER_SPACE);
  for (std::size_t i = 0; i < count; ++i) {
    const auto& child_room = root_room_entry->children_state_events[i];
    if (!child_room.is_object() || !child_room.contains("state_key") ||
        !child_room["state_key"].is_string()) {
      continue;
    }
    const std::string room_id = child_room["state_key"].get<std::string>();
    if (!store_->roommember->is_host_joined(room_id, server_name_)) {
      continue;
    }

    auto room_entry = summarize_local_room(std::nullopt, origin, room_id,
                                           suggested_only,
                                           /*include_children=*/false);
    if (room_entry.has_value()) {
      children_rooms_result.push_back(room_entry->room);
    } else {
      inaccessible_children.push_back(room_id);
    }
  }

  return pcp::Json{
      {"room", root_room_entry->as_json()},
      {"children", std::move(children_rooms_result)},
      {"inaccessible_children", std::move(inaccessible_children)},
  };
}

std::optional<RoomEntry> RoomSummaryHandler::summarize_local_room(
    const std::optional<std::string>& requester,
    const std::optional<std::string>& origin,
    const std::string& room_id,
    bool suggested_only,
    bool include_children,
    bool admin_skip_room_visibility_check) {
  if (!admin_skip_room_visibility_check &&
      !is_local_room_accessible(room_id, requester, origin)) {
    return std::nullopt;
  }

  pcp::Json room_entry = build_room_entry(room_id);

  std::string rtype;
  if (auto tit = room_entry.find("room_type");
      tit != room_entry.end() && tit->is_string()) {
    rtype = tit->get<std::string>();
  }

  if (rtype != RoomTypes::SPACE || !include_children) {
    return RoomEntry{room_id, std::move(room_entry), {}};
  }

  auto child_events = get_child_events(room_id);
  std::vector<pcp::Json> stripped_events;
  stripped_events.reserve(child_events.size());
  for (const auto& ev : child_events) {
    if (!ev) {
      continue;
    }
    if (suggested_only && !is_suggested_child_event(*ev)) {
      continue;
    }
    stripped_events.push_back(pcp::Json{
        {"type", ev->type()},
        {"state_key", ev->state_key().value_or("")},
        {"content", ev->content()},
        {"sender", ev->sender()},
        {"origin_server_ts", ev->origin_server_ts()},
    });
  }

  return RoomEntry{room_id, std::move(room_entry), std::move(stripped_events)};
}

std::tuple<std::optional<RoomEntry>,
           std::unordered_map<std::string, pcp::Json>,
           std::unordered_set<std::string>>
RoomSummaryHandler::summarize_remote_room_hierarchy(const RoomQueueEntry& room,
                                                    bool suggested_only) {
  const std::string& room_id = room.room_id;
  room_summary_logger()->infof("Requesting summary for %s", room_id.c_str());

  if (federation_client_ == nullptr) {
    return {std::nullopt, {}, {}};
  }

  std::vector<std::string> via;
  const std::size_t max_via = std::min(room.via.size(), MAX_SERVERS_PER_SPACE);
  via.assign(room.via.begin(),
             room.via.begin() + static_cast<std::ptrdiff_t>(max_via));

  try {
    auto hierarchy = federation_client_->get_room_hierarchy(via, room_id,
                                                            suggested_only);

    std::unordered_map<std::string, pcp::Json> children_by_room_id;
    for (const auto& c : hierarchy.children) {
      if (c.is_object() && c.contains("room_id") && c["room_id"].is_string()) {
        children_by_room_id.emplace(c["room_id"].get<std::string>(), c);
      }
    }

    std::unordered_set<std::string> inaccessible(
        hierarchy.inaccessible_children.begin(),
        hierarchy.inaccessible_children.end());

    return {
        RoomEntry{room_id, std::move(hierarchy.room),
                  std::move(hierarchy.children_state)},
        std::move(children_by_room_id),
        std::move(inaccessible),
    };
  } catch (const std::exception& e) {
    room_summary_logger()->warningf(
        "Unable to get hierarchy of %s via federation: %s", room_id.c_str(),
        e.what());
    return {std::nullopt, {}, {}};
  }
}

bool RoomSummaryHandler::is_local_room_accessible(
    const std::string& room_id,
    const std::optional<std::string>& requester,
    const std::optional<std::string>& origin) {
  std::vector<pcp::types::StateFilter::TypeStateKeyPair> event_types = {
      {std::string(EventTypes::JoinRules), std::string("")},
      {std::string(EventTypes::RoomHistoryVisibility), std::string("")},
  };
  if (requester.has_value() && !requester->empty()) {
    event_types.emplace_back(std::string(EventTypes::Member), *requester);
  }

  const auto state_ids = storage_controllers_->state->get_current_state_ids(
      room_id, pcp::types::StateFilter::from_types(event_types));

  if (state_ids.empty()) {
    // У пользователя может быть активное приглашение в неизвестную локально комнату.
    if (requester.has_value() && !requester->empty() &&
        store_->roommember->get_invite_for_local_user_in_room(*requester,
                                                              room_id)
            .has_value()) {
      return true;
    }

    room_summary_logger()->infof("room %s is unknown, omitting from summary",
                                 room_id.c_str());
    return false;
  }

  pcp::api::RoomVersion room_version = pcp::api::RoomVersions::V1;
  try {
    room_version = store_->room->get_room_version(room_id);
  } catch (const UnsupportedRoomVersionError&) {
    return false;
  }

  // Разрешаем, если join_rule == public, knock (при поддержке) или knock_restricted.
  if (auto jit = state_ids.find({std::string(EventTypes::JoinRules), ""});
      jit != state_ids.end()) {
    const auto join_rules_event = store_->events_worker->get_event(jit->second);
    if (join_rules_event && join_rules_event->content().is_object()) {
      if (auto r_it = join_rules_event->content().find("join_rule");
          r_it != join_rules_event->content().end() && r_it->is_string()) {
        const std::string join_rule = r_it->get<std::string>();
        if (join_rule == JoinRules::PUBLIC ||
            (room_version.knock_join_rule && join_rule == JoinRules::KNOCK) ||
            (room_version.knock_restricted_join_rule &&
             join_rule == JoinRules::KNOCK_RESTRICTED)) {
          return true;
        }
      }
    }
  }

  // Разрешаем, если комната доступна для предпросмотра (world_readable).
  if (auto hit =
          state_ids.find({std::string(EventTypes::RoomHistoryVisibility), ""});
      hit != state_ids.end()) {
    const auto hist_vis_ev = store_->events_worker->get_event(hit->second);
    if (hist_vis_ev && hist_vis_ev->content().is_object()) {
      if (auto v_it = hist_vis_ev->content().find("history_visibility");
          v_it != hist_vis_ev->content().end() && v_it->is_string() &&
          v_it->get<std::string>() == HistoryVisibility::WORLD_READABLE) {
        return true;
      }
    }
  }

  if (requester.has_value() && !requester->empty()) {
    if (auto mit = state_ids.find({std::string(EventTypes::Member), *requester});
        mit != state_ids.end()) {
      const auto member_event = store_->events_worker->get_event(mit->second);
      if (member_event) {
        const auto m = member_event->membership();
        if (m.has_value() &&
            (*m == Membership::JOIN || *m == Membership::INVITE)) {
          return true;
        }
      }
    }

    if (has_restricted_join_rules(state_ids, room_version)) {
      const auto [allowed_rooms, unused_unknown] =
          get_rooms_that_allow_join(state_ids);
      if (is_user_in_rooms(allowed_rooms, *requester)) {
        return true;
      }
    }
  } else if (origin.has_value() && !origin->empty()) {
    if (is_host_in_room(room_id, *origin) ||
        store_->roommember->is_host_invited(room_id, *origin)) {
      return true;
    }

    if (has_restricted_join_rules(state_ids, room_version)) {
      const auto [allowed_rooms, unused_unknown] =
          get_rooms_that_allow_join(state_ids);
      for (const auto& space_id : allowed_rooms) {
        if (is_host_in_room(space_id, *origin)) {
          return true;
        }
      }
    }
  }

  room_summary_logger()->infof(
      "room %s is unpeekable and requester %s is not a member / not allowed to "
      "join, omitting from summary",
      room_id.c_str(),
      requester.has_value() ? requester->c_str()
                            : (origin.has_value() ? origin->c_str() : ""));
  return false;
}

bool RoomSummaryHandler::is_remote_room_accessible(
    const std::optional<std::string>& requester,
    const std::string& room_id,
    const pcp::Json& room) {
  std::string join_rule(JoinRules::PUBLIC);
  if (room.is_object()) {
    if (auto jit = room.find("join_rule");
        jit != room.end() && jit->is_string()) {
      join_rule = jit->get<std::string>();
    }
    const bool world_readable =
        room.contains("world_readable") && room["world_readable"].is_boolean() &&
        room["world_readable"].get<bool>();
    if (join_rule == JoinRules::PUBLIC || join_rule == JoinRules::KNOCK ||
        join_rule == JoinRules::KNOCK_RESTRICTED || world_readable) {
      return true;
    }
  } else {
    return true;
  }

  if (!requester.has_value() || requester->empty()) {
    return false;
  }

  if (room.is_object() && room.contains("allowed_room_ids") &&
      room["allowed_room_ids"].is_array()) {
    std::vector<std::string> allowed_rooms;
    for (const auto& r : room["allowed_room_ids"]) {
      if (r.is_string()) {
        allowed_rooms.push_back(r.get<std::string>());
      }
    }
    if (!allowed_rooms.empty() && is_user_in_rooms(allowed_rooms, *requester)) {
      return true;
    }
  }

  return is_local_room_accessible(room_id, requester);
}

pcp::Json RoomSummaryHandler::build_room_entry(const std::string& room_id) {
  const auto stats = store_->room->get_room_with_stats(room_id);
  if (!stats.has_value()) {
    throw std::runtime_error("unable to retrieve stats for " + room_id);
  }

  pcp::Json entry = pcp::Json::object();
  entry["room_id"] = stats->room_id;
  if (stats->version.has_value()) {
    entry["room_version"] = *stats->version;
  }
  if (stats->name.has_value()) {
    entry["name"] = *stats->name;
  }
  if (stats->topic.has_value()) {
    entry["topic"] = *stats->topic;
  }
  if (stats->canonical_alias.has_value()) {
    entry["canonical_alias"] = *stats->canonical_alias;
  }
  entry["num_joined_members"] = stats->joined_members;
  if (stats->avatar.has_value()) {
    entry["avatar_url"] = *stats->avatar;
  }
  entry["world_readable"] =
      stats->history_visibility.has_value() &&
      *stats->history_visibility == HistoryVisibility::WORLD_READABLE;
  entry["guest_can_join"] =
      stats->guest_access.has_value() &&
      *stats->guest_access == GuestAccess::CAN_JOIN;
  if (stats->room_type.has_value()) {
    entry["room_type"] = *stats->room_type;
  }
  if (stats->encryption.has_value()) {
    entry["encryption"] = *stats->encryption;
  }

  // Загружаем актуальное состояние m.room.join_rules для join_rule и allowed_room_ids.
  const auto join_rules_state_ids =
      storage_controllers_->state->get_current_state_ids(
          room_id,
          pcp::types::StateFilter::from_types(
              {{std::string(EventTypes::JoinRules), std::string("")}}));

  if (auto jit =
          join_rules_state_ids.find({std::string(EventTypes::JoinRules), ""});
      jit != join_rules_state_ids.end()) {
    const auto join_event = store_->events_worker->get_event(jit->second);
    if (join_event && join_event->content().is_object()) {
      const std::string jr_key(EventContentFields::JOIN_RULE);
      if (auto r_it = join_event->content().find(jr_key);
          r_it != join_event->content().end() && r_it->is_string()) {
        entry["join_rule"] = r_it->get<std::string>();
      }
    }
  }

  std::optional<pcp::api::RoomVersion> room_version;
  try {
    room_version = store_->room->get_room_version(room_id);
  } catch (const UnsupportedRoomVersionError&) {
    room_version = std::nullopt;
  }

  if (room_version.has_value() &&
      has_restricted_join_rules(join_rules_state_ids, *room_version)) {
    const auto [allowed_rooms, unused_unknown] =
        get_rooms_that_allow_join(join_rules_state_ids);
    if (!allowed_rooms.empty()) {
      entry["allowed_room_ids"] = allowed_rooms;
    }
  }

  return entry;
}

std::vector<pcp::events::EventPtr> RoomSummaryHandler::get_child_events(
    const std::string& room_id) {
  const auto current_state_ids =
      storage_controllers_->state->get_current_state_ids(room_id);

  std::vector<std::string> child_event_ids;
  for (const auto& [key, event_id] : current_state_ids) {
    if (key.first == EventTypes::SpaceChild) {
      child_event_ids.push_back(event_id);
    }
  }

  auto events = store_->events_worker->get_events_as_list(child_event_ids);

  std::vector<pcp::events::EventPtr> valid_events;
  valid_events.reserve(events.size());
  for (auto& ev : events) {
    if (ev && has_valid_via(*ev)) {
      valid_events.push_back(std::move(ev));
    }
  }

  std::stable_sort(
      valid_events.begin(), valid_events.end(),
      [](const pcp::events::EventPtr& lhs, const pcp::events::EventPtr& rhs) {
        return child_events_comparison_key(*lhs) <
               child_events_comparison_key(*rhs);
      });

  return valid_events;
}

pcp::Json RoomSummaryHandler::get_room_summary(
    const std::optional<std::string>& requester,
    const std::string& room_id,
    const std::optional<std::vector<std::string>>& remote_room_hosts) {
  const bool is_in_room =
      store_->roommember->is_host_joined(room_id, server_name_);

  if (is_in_room) {
    auto room_entry = summarize_local_room(requester, std::nullopt, room_id,
                                           /*suggested_only=*/false,
                                           /*include_children=*/false);
    if (!room_entry.has_value()) {
      throw NotFoundError("Room not found or is not accessible");
    }

    pcp::Json room_summary = std::move(room_entry->room);
    if (requester.has_value() && !requester->empty()) {
      const auto [membership, unused_ev_id] =
          store_->roommember->get_local_current_membership_for_user_in_room(
              *requester, room_id);
      room_summary["membership"] = membership.value_or("leave");
    }
    return room_summary;
  }

  if (!remote_room_hosts.has_value()) {
    throw SynapseError(400, "Missing via to query remote room");
  }

  auto [room_entry, unused_children, unused_inaccessible] =
      summarize_remote_room_hierarchy(
          RoomQueueEntry{room_id, *remote_room_hosts, 0, std::nullopt},
          /*suggested_only=*/true);

  if (!room_entry.has_value() ||
      !is_remote_room_accessible(requester, room_entry->room_id,
                                 room_entry->room)) {
    throw NotFoundError("Room not found or is not accessible");
  }

  pcp::Json room = room_entry->room;
  if (requester.has_value() && !requester->empty()) {
    const auto [membership, unused_ev_id] =
        store_->roommember->get_local_current_membership_for_user_in_room(
            *requester, room_id);
    room["membership"] = membership.value_or("leave");
  }
  return room;
}

bool RoomSummaryHandler::has_restricted_join_rules(
    const pcp::types::StateMap<std::string>& partial_state_ids,
    const pcp::api::RoomVersion& room_version) {
  if (event_auth_hooks_.has_restricted_join_rules) {
    return event_auth_hooks_.has_restricted_join_rules(partial_state_ids,
                                                       room_version);
  }
  if (!room_version.restricted_join_rule) {
    return false;
  }
  auto it = partial_state_ids.find({std::string(EventTypes::JoinRules), ""});
  if (it == partial_state_ids.end()) {
    return false;
  }
  const auto join_rules_event = store_->events_worker->get_event(it->second);
  if (!join_rules_event || !join_rules_event->content().is_object()) {
    return false;
  }
  auto jit = join_rules_event->content().find("join_rule");
  if (jit == join_rules_event->content().end() || !jit->is_string()) {
    return false;
  }
  const std::string content_join_rule = jit->get<std::string>();
  if (content_join_rule == JoinRules::RESTRICTED) {
    return true;
  }
  if (room_version.knock_restricted_join_rule) {
    return content_join_rule == JoinRules::KNOCK_RESTRICTED;
  }
  return false;
}

std::pair<std::vector<std::string>, bool>
RoomSummaryHandler::get_rooms_that_allow_join(
    const pcp::types::StateMap<std::string>& state_ids) {
  if (event_auth_hooks_.get_rooms_that_allow_join) {
    return event_auth_hooks_.get_rooms_that_allow_join(state_ids);
  }
  auto it = state_ids.find({std::string(EventTypes::JoinRules), ""});
  if (it == state_ids.end()) {
    return {{}, false};
  }
  const auto join_rules_event = store_->events_worker->get_event(it->second);
  if (!join_rules_event || !join_rules_event->content().is_object()) {
    return {{}, false};
  }
  auto ait = join_rules_event->content().find("allow");
  if (ait == join_rules_event->content().end() || !ait->is_array()) {
    return {{}, false};
  }

  std::vector<std::string> result;
  bool has_unknown_rules = false;
  for (const auto& allow : *ait) {
    if (!allow.is_object()) {
      continue;
    }
    auto tit = allow.find("type");
    if (tit == allow.end() || !tit->is_string() ||
        tit->get<std::string>() != RestrictedJoinRuleTypes::ROOM_MEMBERSHIP) {
      has_unknown_rules = true;
      continue;
    }
    auto rit = allow.find("room_id");
    if (rit == allow.end() || !rit->is_string()) {
      continue;
    }
    result.push_back(rit->get<std::string>());
  }
  return {std::move(result), has_unknown_rules};
}

bool RoomSummaryHandler::is_user_in_rooms(
    const std::vector<std::string>& room_ids, const std::string& user_id) {
  if (event_auth_hooks_.is_user_in_rooms) {
    return event_auth_hooks_.is_user_in_rooms(room_ids, user_id);
  }
  if (room_ids.empty()) {
    return false;
  }
  const auto joined_rooms = store_->roommember->get_rooms_for_user(user_id);
  for (const auto& room_id : room_ids) {
    if (joined_rooms.contains(room_id)) {
      return true;
    }
  }
  return false;
}

bool RoomSummaryHandler::is_host_in_room(const std::string& room_id,
                                         const std::string& host) {
  if (event_auth_hooks_.is_host_in_room) {
    return event_auth_hooks_.is_host_in_room(room_id, host);
  }
  return store_->roommember->is_host_joined(room_id, host);
}

// ============================================================================
// Часть 3: DirectoryHandler (synapse/handlers/directory.py)
// ============================================================================

DirectoryHandler::DirectoryHandler(Dependencies deps)
    : server_name_(std::move(deps.server_name)),
      config_(deps.config),
      store_(std::move(deps.store)),
      storage_controllers_(std::move(deps.storage_controllers)),
      auth_(deps.auth),
      federation_client_(deps.federation_client),
      spam_checker_(deps.spam_checker),
      third_party_event_rules_(deps.third_party_event_rules),
      query_room_alias_exists_(std::move(deps.query_room_alias_exists)),
      create_and_send_nonmember_event_(
          std::move(deps.create_and_send_nonmember_event)) {
  if (server_name_.empty() && config_ != nullptr) {
    server_name_ = config_->server.server_name;
  } else if (server_name_.empty() && store_ != nullptr) {
    server_name_ = store_->server_name();
  }
  if (config_ != nullptr) {
    enable_room_list_search_ = config_->roomdirectory.enable_room_list_search;
    require_membership_ = config_->server.require_membership_for_aliases;
  }
  if (deps.federation_registry != nullptr) {
    deps.federation_registry->register_query_handler(
        "directory", [this](const std::map<std::string, std::string>& args) {
          return this->on_directory_query(args);
        });
  }
}

bool DirectoryHandler::is_mine(const pcp::types::RoomAlias& room_alias) const {
  return room_alias.domain == server_name_;
}

void DirectoryHandler::create_association_internal(
    const pcp::types::RoomAlias& room_alias,
    const std::string& room_id,
    const std::optional<std::vector<std::string>>& servers,
    const std::optional<std::string>& creator) {
  if (contains_python_whitespace(room_alias.localpart)) {
    throw SynapseError(400, "Invalid characters in room alias");
  }
  if (room_alias.localpart.find(':') != std::string::npos) {
    throw SynapseError(400, "Invalid character in room alias localpart: ':'.");
  }
  if (!is_mine(room_alias)) {
    throw SynapseError(400, "Room alias must be local");
  }

  std::vector<std::string> effective_servers;
  if (servers.has_value() && !servers->empty()) {
    effective_servers = *servers;
  } else {
    const auto hosts = storage_controllers_->state
                           ->get_current_hosts_in_room_or_partial_state_approximation(
                               room_id);
    effective_servers.assign(hosts.begin(), hosts.end());
  }

  if (effective_servers.empty()) {
    throw SynapseError(400, "Failed to get server list");
  }

  store_->directory->create_room_alias_association(
      room_alias, room_id, effective_servers, creator);
}

void DirectoryHandler::create_association(
    const pcp::types::Requester& requester,
    const pcp::types::RoomAlias& room_alias,
    const std::string& room_id,
    const std::optional<std::vector<std::string>>& servers,
    bool check_membership) {
  const std::string& user_id = requester.user_id;
  const std::string room_alias_str = room_alias.to_string();

  if (room_alias_str.size() > MAX_ALIAS_LENGTH) {
    throw SynapseError(
        400,
        "Can't create aliases longer than " +
            std::to_string(MAX_ALIAS_LENGTH) + " characters",
        Codes::INVALID_PARAM);
  }

  std::optional<pcp::config::ApplicationService> service;
  if (requester.app_service_id.has_value() && store_->appservice != nullptr) {
    service = store_->appservice->get_app_service_by_id(*requester.app_service_id);
  }

  if (service.has_value()) {
    if (!service->is_room_alias_in_namespace(room_alias_str)) {
      throw SynapseError(
          400, "This application service has not reserved this kind of alias.",
          Codes::EXCLUSIVE);
    }
  } else {
    const bool is_admin =
        (auth_ != nullptr) && auth_->is_server_admin(to_auth_requester(requester));

    if ((require_membership_ && check_membership) && !is_admin) {
      const auto rooms_for_user =
          store_->roommember->get_rooms_for_user(user_id);
      if (!rooms_for_user.contains(room_id)) {
        throw AuthError(403,
                        "You must be in the room to create an alias for it");
      }
    }

    if (spam_checker_ != nullptr) {
      const auto spam_check =
          spam_checker_->user_may_create_room_alias(user_id, room_alias);
      if (const auto* err =
              std::get_if<pcp::module_api::SpamErrorPair>(&spam_check)) {
        throw AuthError(403, "This user is not permitted to create this alias",
                        err->first, err->second);
      }
    }

    if (config_ != nullptr &&
        !config_->roomdirectory.is_alias_creation_allowed(user_id, room_id,
                                                          room_alias_str)) {
      throw SynapseError(403, "Not allowed to create alias");
    }

    if (!can_modify_alias(room_alias, user_id)) {
      throw AuthError(400, "This alias is reserved by an application service.",
                      Codes::EXCLUSIVE);
    }
  }

  create_association_internal(room_alias, room_id, servers, user_id);
}

std::string DirectoryHandler::delete_association(
    const pcp::types::Requester& requester,
    const pcp::types::RoomAlias& room_alias) {
  const std::string& user_id = requester.user_id;

  bool can_delete = false;
  try {
    can_delete = user_can_delete_alias(room_alias, requester);
  } catch (const StoreError& e) {
    if (e.code == 404) {
      throw NotFoundError("Unknown room alias");
    }
    throw;
  }

  if (!can_delete) {
    throw AuthError(403, "You don't have permission to delete the alias.");
  }

  if (!can_modify_alias(room_alias, user_id)) {
    throw SynapseError(400, "This alias is reserved by an application service.",
                       Codes::EXCLUSIVE);
  }

  const auto room_id = delete_association_internal(room_alias);
  if (!room_id.has_value()) {
    throw NotFoundError("Unknown room alias");
  }

  try {
    update_canonical_alias(requester, user_id, *room_id, room_alias);
  } catch (const ShadowBanError& e) {
    directory_logger()->infof(
        "Failed to update alias events due to shadow-ban: %s", e.what());
  } catch (const AuthError& e) {
    directory_logger()->infof("Failed to update alias events: %s",
                              e.msg.c_str());
  }

  return *room_id;
}

void DirectoryHandler::delete_appservice_association(
    const pcp::config::ApplicationService& service,
    const pcp::types::RoomAlias& room_alias) {
  if (!service.is_room_alias_in_namespace(room_alias.to_string())) {
    throw SynapseError(
        400, "This application service has not reserved this kind of alias",
        Codes::EXCLUSIVE);
  }
  (void)delete_association_internal(room_alias);
}

void DirectoryHandler::delete_appservice_association(
    const pcp::appservice::ApplicationService& service,
    const pcp::types::RoomAlias& room_alias) {
  if (!service.is_room_alias_in_namespace(room_alias.to_string())) {
    throw SynapseError(
        400, "This application service has not reserved this kind of alias",
        Codes::EXCLUSIVE);
  }
  (void)delete_association_internal(room_alias);
}

std::optional<std::string> DirectoryHandler::delete_association_internal(
    const pcp::types::RoomAlias& room_alias) {
  if (!is_mine(room_alias)) {
    throw SynapseError(400, "Room alias must be local");
  }
  return store_->directory->delete_room_alias(room_alias);
}

pcp::Json DirectoryHandler::get_association(
    const pcp::types::RoomAlias& room_alias) {
  std::optional<std::string> room_id;
  std::vector<std::string> servers;

  if (is_mine(room_alias)) {
    auto result = get_association_from_room_alias(room_alias);
    if (result.has_value()) {
      room_id = result->room_id;
      servers = std::move(result->servers);
    }
  } else {
    if (federation_client_ == nullptr) {
      throw SynapseError(502, "Failed to fetch alias");
    }
    std::optional<pcp::Json> fed_result;
    try {
      fed_result = federation_client_->make_query(
          room_alias.domain, "directory",
          pcp::http::QueryParams{{"room_alias", {room_alias.to_string()}}},
          /*retry_on_dns_fail=*/false,
          /*ignore_backoff=*/true);
    } catch (const RequestSendFailed&) {
      throw SynapseError(502, "Failed to fetch alias");
    } catch (const CodeMessageException& e) {
      directory_logger()->warningf("Error retrieving alias %s -> %d %s",
                                   room_alias.to_string().c_str(), e.code,
                                   e.msg.c_str());
      if (e.code == 404) {
        fed_result = std::nullopt;
      } else {
        throw SynapseError(502, "Failed to fetch alias");
      }
    }

    if (fed_result.has_value() && fed_result->is_object() &&
        fed_result->contains("room_id") && (*fed_result)["room_id"].is_string() &&
        fed_result->contains("servers") && (*fed_result)["servers"].is_array()) {
      room_id = (*fed_result)["room_id"].get<std::string>();
      for (const auto& srv : (*fed_result)["servers"]) {
        if (srv.is_string()) {
          servers.push_back(srv.get<std::string>());
        }
      }
    }
  }

  if (!room_id.has_value() || room_id->empty()) {
    throw SynapseError(
        404, "Room alias " + room_alias.to_string() + " not found",
        Codes::NOT_FOUND);
  }

  std::set<std::string> servers_set(servers.begin(), servers.end());
  if (storage_controllers_ != nullptr && storage_controllers_->state != nullptr) {
    const auto extra_servers =
        storage_controllers_->state
            ->get_current_hosts_in_room_or_partial_state_approximation(*room_id);
    servers_set.insert(extra_servers.begin(), extra_servers.end());
  }

  // Если наш сервер присутствует в списке — помещаем его первым.
  std::vector<std::string> ordered_servers;
  ordered_servers.reserve(servers_set.size());
  if (servers_set.contains(server_name_)) {
    ordered_servers.push_back(server_name_);
    for (const auto& s : servers_set) {
      if (s != server_name_) {
        ordered_servers.push_back(s);
      }
    }
  } else {
    ordered_servers.assign(servers_set.begin(), servers_set.end());
  }

  return pcp::Json{
      {"room_id", *room_id},
      {"servers", std::move(ordered_servers)},
  };
}

pcp::Json DirectoryHandler::on_directory_query(
    const std::map<std::string, std::string>& args) {
  auto it = args.find("room_alias");
  if (it == args.end()) {
    throw SynapseError(400, "Missing 'room_alias' parameter",
                       Codes::MISSING_PARAM);
  }
  const auto room_alias = pcp::types::RoomAlias::from_string(it->second);
  if (!is_mine(room_alias)) {
    throw SynapseError(400, "Room Alias is not hosted on this homeserver");
  }
  return get_association(room_alias);
}

void DirectoryHandler::update_canonical_alias(
    const pcp::types::Requester& requester,
    const std::string& user_id,
    const std::string& room_id,
    const pcp::types::RoomAlias& room_alias) {
  const auto alias_event = storage_controllers_->state->get_current_state_event(
      room_id, std::string(EventTypes::CanonicalAlias), "");
  if (!alias_event || !alias_event->content().is_object()) {
    return;
  }

  pcp::Json content = alias_event->content();
  bool send_update = false;
  const std::string alias_str = room_alias.to_string();

  if (auto it = content.find("alias");
      it != content.end() && it->is_string() &&
      it->get<std::string>() == alias_str) {
    send_update = true;
    content.erase("alias");
  }

  if (auto ait = content.find("alt_aliases");
      ait != content.end() && ait->is_array()) {
    bool found = false;
    pcp::Json filtered = pcp::Json::array();
    for (const auto& a : *ait) {
      if (a.is_string() && a.get<std::string>() == alias_str) {
        found = true;
      } else {
        filtered.push_back(a);
      }
    }
    if (found) {
      send_update = true;
      if (!filtered.empty()) {
        content["alt_aliases"] = std::move(filtered);
      } else {
        content.erase("alt_aliases");
      }
    }
  }

  if (send_update && create_and_send_nonmember_event_) {
    create_and_send_nonmember_event_(
        requester,
        pcp::Json{
            {"type", std::string(EventTypes::CanonicalAlias)},
            {"state_key", ""},
            {"room_id", room_id},
            {"sender", user_id},
            {"content", std::move(content)},
        },
        /*ratelimit=*/false);
  }
}

std::optional<pcp::storage::main::RoomAliasMapping>
DirectoryHandler::get_association_from_room_alias(
    const pcp::types::RoomAlias& room_alias) {
  auto result = store_->directory->get_association_from_room_alias(room_alias);
  if (!result.has_value() && query_room_alias_exists_) {
    result = query_room_alias_exists_(room_alias);
  }
  return result;
}

bool DirectoryHandler::can_modify_alias(
    const pcp::types::RoomAlias& alias,
    const std::optional<std::string>& user_id) const {
  if (!store_ || !store_->appservice) {
    return true;
  }
  const std::string alias_str = alias.to_string();
  const auto& services = store_->appservice->get_app_services();

  for (const auto& service : services) {
    if (!service.is_room_alias_in_namespace(alias_str)) {
      continue;
    }
    if (user_id.has_value() && *user_id == service.sender.to_string()) {
      // Пользователь сам является этим сервисом приложений.
      return true;
    }
    if (service.is_exclusive_alias(alias_str)) {
      // Другой сервис приложений удерживает эксклюзивную блокировку псевдонима.
      return false;
    }
  }
  return true;
}

bool DirectoryHandler::user_can_delete_alias(
    const pcp::types::RoomAlias& alias,
    const pcp::types::Requester& requester) {
  const auto creator =
      store_->directory->get_room_alias_creator(alias.to_string());
  if (creator.has_value() && *creator == requester.user_id) {
    return true;
  }

  const pcp::Json room_mapping = get_association(alias);
  const std::string room_id = room_mapping.value("room_id", "");
  if (room_id.empty()) {
    return false;
  }

  if (auth_ == nullptr) {
    return false;
  }
  return auth_->check_can_change_room_list(room_id,
                                           to_auth_requester(requester));
}

void DirectoryHandler::edit_published_room_list(
    const pcp::types::Requester& requester,
    const std::string& room_id,
    std::string_view visibility) {
  const std::string& user_id = requester.user_id;

  if (spam_checker_ != nullptr) {
    const auto spam_check =
        spam_checker_->user_may_publish_room(user_id, room_id);
    if (const auto* err =
            std::get_if<pcp::module_api::SpamErrorPair>(&spam_check)) {
      throw AuthError(
          403, "This user is not permitted to publish rooms to the room list",
          err->first, err->second);
    }
  }

  if (requester.is_guest) {
    throw AuthError(403, "Guests cannot edit the published room list");
  }

  if (visibility == "public" && !enable_room_list_search_) {
    throw AuthError(
        403, "This user is not permitted to publish rooms to the room list");
  }

  const auto room = store_->room->get_room(room_id);
  if (!room.has_value()) {
    throw SynapseError(400, "Unknown room");
  }

  const bool can_change_room_list =
      (auth_ != nullptr) &&
      auth_->check_can_change_room_list(room_id, to_auth_requester(requester));
  if (!can_change_room_list) {
    throw AuthError(
        403,
        "This server requires you to be a moderator in the room to edit its "
        "room list entry");
  }

  const bool making_public = (visibility == "public");
  if (making_public) {
    std::vector<std::string> room_aliases =
        store_->directory->get_aliases_for_room(room_id);
    const auto canonical_alias =
        storage_controllers_->state->get_canonical_alias_for_room(room_id);
    if (canonical_alias.has_value() && !canonical_alias->empty()) {
      room_aliases.push_back(*canonical_alias);
    }

    if (config_ != nullptr &&
        !config_->roomdirectory.is_publishing_room_allowed(user_id, room_id,
                                                           room_aliases)) {
      throw SynapseError(403, "Not allowed to publish room");
    }

    if (third_party_event_rules_ != nullptr &&
        !third_party_event_rules_->check_visibility_can_be_modified(
            room_id, std::string(visibility))) {
      throw SynapseError(403, "Not allowed to publish room");
    }
  }

  store_->room->set_room_is_public(room_id, making_public);
}

void DirectoryHandler::edit_published_appservice_room_list(
    const std::string& appservice_id,
    const std::string& network_id,
    const std::string& room_id,
    std::string_view visibility) {
  store_->room->set_room_is_public_appservice(
      room_id, appservice_id, network_id, visibility == "public");
}

std::vector<std::string> DirectoryHandler::get_aliases_for_room(
    const pcp::types::Requester& requester, const std::string& room_id) {
  const auto auth_req = to_auth_requester(requester);
  const bool is_admin = (auth_ != nullptr) && auth_->is_server_admin(auth_req);
  if (!is_admin && auth_ != nullptr) {
    (void)auth_->check_user_in_room_or_world_readable(room_id, auth_req);
  }
  return store_->directory->get_aliases_for_room(room_id);
}

// ============================================================================
// Часть 4: UserDirectoryHandler (synapse/handlers/user_directory.py)
// ============================================================================

std::int64_t calculate_time_of_next_retry(std::int64_t now_ts,
                                          std::int64_t retry_count) noexcept {
  const std::int64_t capped =
      std::clamp<std::int64_t>(retry_count, 0, 7);
  std::int64_t mult = 1;
  for (std::int64_t i = 0; i < capped; ++i) {
    mult *= 5;
  }
  return now_ts + 60'000LL * mult;
}

UserDirectoryHandler::UserDirectoryHandler(Dependencies deps)
    : StateDeltasHandler(deps.store),
      server_name_(std::move(deps.server_name)),
      storage_controllers_(std::move(deps.storage_controllers)),
      clock_(deps.clock),
      notifier_(deps.notifier),
      federation_client_(deps.federation_client),
      spam_checker_(deps.spam_checker),
      get_profile_(std::move(deps.get_profile)),
      background_runner_(std::move(deps.background_runner)) {
  if (server_name_.empty() && deps.config != nullptr) {
    server_name_ = deps.config->server.server_name;
  } else if (server_name_.empty() && store_ != nullptr) {
    server_name_ = store_->server_name();
  }
  if (clock_ == nullptr && store_ != nullptr) {
    clock_ = &store_->clock();
  }
  if (deps.config != nullptr) {
    update_user_directory_ = deps.config->worker.should_update_user_directory;
    search_all_users_ =
        deps.config->userdirectory.user_directory_search_all_users;
    exclude_remote_users_ =
        deps.config->userdirectory.user_directory_exclude_remote_users;
    show_locked_users_ = deps.config->userdirectory.show_locked_users;
  }

  if (update_user_directory_) {
    std::weak_ptr<std::atomic<bool>> weak_alive = alive_;
    if (notifier_ != nullptr) {
      notifier_->add_replication_callback([this, weak_alive]() {
        if (auto flag = weak_alive.lock(); flag && flag->load()) {
          this->notify_new_event();
        }
      });
    }

    if (clock_ != nullptr) {
      (void)clock_->call_later(0.0, [this, weak_alive]() {
        if (auto flag = weak_alive.lock(); flag && flag->load()) {
          this->notify_new_event();
        }
      });

      std::lock_guard<std::mutex> lock(state_mutex_);
      refresh_remote_profiles_call_later_ = clock_->call_later(
          10.0, [this, weak_alive]() {
            if (auto flag = weak_alive.lock(); flag && flag->load()) {
              this->kick_off_remote_profile_refresh_process();
            }
          });
    }
  }
}

UserDirectoryHandler::~UserDirectoryHandler() {
  alive_->store(false);
  std::shared_ptr<pcp::util::DelayedCall> call;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    call = std::move(refresh_remote_profiles_call_later_);
  }
  if (call && call->active()) {
    try {
      call->cancel();
    } catch (...) {
    }
  }
}

bool UserDirectoryHandler::is_mine_id(
    std::string_view user_id) const noexcept {
  const auto colon = user_id.find(':');
  if (colon == std::string_view::npos) {
    return false;
  }
  return user_id.substr(colon + 1) == server_name_;
}

void UserDirectoryHandler::run_bg_process(const std::string& desc,
                                          std::function<void()> fn) {
  if (background_runner_) {
    background_runner_(desc, std::move(fn));
    return;
  }
  pcp::metrics::run_as_background_process(desc, server_name_, std::move(fn));
}

pcp::storage::main::SearchResult UserDirectoryHandler::search_users(
    const std::string& user_id,
    const std::string& search_term,
    std::int64_t limit) {
  auto results = store_->user_directory->search_user_dir(
      user_id, search_term, limit, show_locked_users_);

  if (spam_checker_ != nullptr) {
    std::vector<pcp::types::UserProfile> non_spammy_users;
    non_spammy_users.reserve(results.results.size());
    for (auto& user : results.results) {
      if (!spam_checker_->check_username_for_spam(user, user_id)) {
        non_spammy_users.push_back(std::move(user));
      }
    }
    results.results = std::move(non_spammy_users);
  }

  return results;
}

void UserDirectoryHandler::notify_new_event() {
  if (!update_user_directory_) {
    return;
  }

  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (is_processing_) {
      return;
    }
    is_processing_ = true;
  }

  run_bg_process("user_directory.notify_new_event", [this]() {
    struct ResetGuard {
      UserDirectoryHandler* self;
      ~ResetGuard() {
        std::lock_guard<std::mutex> lk(self->state_mutex_);
        self->is_processing_ = false;
      }
    } guard{this};
    this->unsafe_process();
  });
}

void UserDirectoryHandler::process_deltas_sync() {
  if (!update_user_directory_) {
    return;
  }
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (is_processing_) {
      return;
    }
    is_processing_ = true;
  }
  struct ResetGuard {
    UserDirectoryHandler* self;
    ~ResetGuard() {
      std::lock_guard<std::mutex> lk(self->state_mutex_);
      self->is_processing_ = false;
    }
  } guard{this};
  unsafe_process();
}

void UserDirectoryHandler::handle_local_profile_change(
    const std::string& user_id, const pcp::storage::ProfileInfo& profile) {
  if (store_->user_directory->should_include_local_user_in_dir(user_id)) {
    store_->user_directory->update_profile_in_user_dir(
        user_id, profile.display_name, profile.avatar_url);
  }
}

void UserDirectoryHandler::handle_local_user_deactivated(
    const std::string& user_id) {
  store_->user_directory->remove_from_user_dir(user_id);
}

void UserDirectoryHandler::unsafe_process() {
  if (!pos_.has_value()) {
    pos_ = store_->user_directory->get_user_directory_stream_pos();
    if (!pos_.has_value()) {
      // Начальное фоновое обновление каталога ещё не завершено.
      return;
    }

    const std::int64_t room_max_stream_ordering =
        store_->get_room_max_stream_ordering();
    if (*pos_ > room_max_stream_ordering) {
      user_directory_logger()->warningf(
          "Event stream ordering appears to have gone backwards (%lld -> %lld): "
          "rewinding user directory processor",
          static_cast<long long>(*pos_),
          static_cast<long long>(room_max_stream_ordering));
      pos_ = room_max_stream_ordering;
    }
  }

  while (true) {
    std::optional<pcp::util::Measure> measure;
    if (clock_ != nullptr) {
      measure.emplace(*clock_, "user_dir_delta", server_name_);
    }

    const std::int64_t room_max_stream_ordering =
        store_->get_room_max_stream_ordering();
    if (*pos_ == room_max_stream_ordering) {
      return;
    }

    user_directory_logger()->debugf(
        "Processing user stats %lld->%lld", static_cast<long long>(*pos_),
        static_cast<long long>(room_max_stream_ordering));

    const auto [max_pos, deltas] =
        storage_controllers_->state->get_current_state_deltas(
            *pos_, room_max_stream_ordering);

    user_directory_logger()->debugf("Handling %zu state deltas", deltas.size());
    handle_deltas(deltas);

    pos_ = max_pos;

    pcp::metrics::event_processing_positions()
        .labels(pcp::metrics::LabelValues{"user_dir", server_name_})
        .set(static_cast<double>(max_pos));

    store_->user_directory->update_user_directory_stream_pos(max_pos);
  }
}

void UserDirectoryHandler::handle_deltas(
    const std::vector<pcp::storage::main::StateDelta>& deltas) {
  for (const auto& delta : deltas) {
    user_directory_logger()->debugf(
        "Handling: %s %s, %s", delta.event_type.c_str(),
        delta.state_key.c_str(),
        delta.event_id.has_value() ? delta.event_id->c_str() : "None");

    if (delta.event_type == EventTypes::RoomHistoryVisibility ||
        delta.event_type == EventTypes::JoinRules) {
      handle_room_publicity_change(delta.room_id, delta.prev_event_id,
                                   delta.event_id, delta.event_type);
    } else if (delta.event_type == EventTypes::Member) {
      handle_room_membership_event(delta.room_id, delta.prev_event_id,
                                   delta.event_id, delta.state_key);
    } else {
      user_directory_logger()->debugf("Ignoring irrelevant type: %s",
                                      delta.event_type.c_str());
    }
  }
}

void UserDirectoryHandler::handle_room_publicity_change(
    const std::string& room_id,
    const std::optional<std::string>& prev_event_id,
    const std::optional<std::string>& event_id,
    const std::string& typ) {
  user_directory_logger()->debugf("Handling change for %s: %s", typ.c_str(),
                                  room_id.c_str());

  MatchChange publicness = MatchChange::no_change;
  if (typ == EventTypes::RoomHistoryVisibility) {
    publicness = _get_key_change(prev_event_id, event_id, "history_visibility",
                                HistoryVisibility::WORLD_READABLE);
  } else if (typ == EventTypes::JoinRules) {
    publicness =
        _get_key_change(prev_event_id, event_id, "join_rule", JoinRules::PUBLIC);
  } else {
    throw std::runtime_error("Invalid event type");
  }

  if (publicness == MatchChange::no_change) {
    user_directory_logger()->debug("No change");
    return;
  }

  const bool is_public =
      store_->user_directory->is_room_world_readable_or_publicly_joinable(
          room_id);

  if (publicness == MatchChange::now_true && !is_public) {
    return;
  }
  if (publicness == MatchChange::now_false && is_public) {
    return;
  }

  const auto users_in_room = store_->roommember->get_users_in_room(room_id);

  for (const auto& user_id : users_in_room) {
    store_->user_directory->remove_user_who_share_room(user_id, room_id);
  }

  for (const auto& user_id : users_in_room) {
    if (!is_mine_id(user_id) ||
        store_->user_directory->should_include_local_user_in_dir(user_id)) {
      track_user_joined_room(room_id, user_id);
    }
  }
}

void UserDirectoryHandler::handle_room_membership_event(
    const std::string& room_id,
    const std::optional<std::string>& prev_event_id,
    const std::optional<std::string>& event_id,
    const std::string& state_key) {
  const MatchChange joined =
      _get_key_change(prev_event_id, event_id, "membership", Membership::JOIN);

  const bool is_remote = !is_mine_id(state_key);
  if (!is_remote &&
      !store_->user_directory->should_include_local_user_in_dir(state_key)) {
    return;
  }

  if (joined == MatchChange::now_false) {
    const bool is_in_room =
        store_->roommember->is_host_joined(room_id, server_name_);
    if (!is_in_room) {
      user_directory_logger()->debugf("Server left room: %s", room_id.c_str());
      const auto user_ids =
          store_->user_directory->get_users_in_dir_due_to_room(room_id);
      for (const auto& uid : user_ids) {
        handle_remove_user(room_id, uid);
      }
    } else {
      user_directory_logger()->debugf("Server is still in room: %s",
                                      room_id.c_str());
      handle_remove_user(room_id, state_key);
    }
  } else if (joined == MatchChange::no_change) {
    if (is_remote && event_id.has_value()) {
      handle_possible_remote_profile_change(state_key, room_id, prev_event_id,
                                            *event_id);
    }
  } else if (joined == MatchChange::now_true) {
    if (is_remote && event_id.has_value()) {
      handle_possible_remote_profile_change(state_key, room_id, std::nullopt,
                                            *event_id);
    }
    track_user_joined_room(room_id, state_key);
  }
}

void UserDirectoryHandler::track_user_joined_room(
    const std::string& room_id, const std::string& joining_user_id) {
  const bool is_public =
      store_->user_directory->is_room_world_readable_or_publicly_joinable(
          room_id);
  if (is_public) {
    store_->user_directory->add_users_in_public_rooms(
        room_id, std::vector<std::string>{joining_user_id});
    return;
  }

  const auto users_in_room = store_->roommember->get_users_in_room(room_id);
  std::vector<std::string> other_users_in_room;
  other_users_in_room.reserve(users_in_room.size());
  for (const auto& other : users_in_room) {
    if (other != joining_user_id &&
        (!is_mine_id(other) ||
         store_->user_directory->should_include_local_user_in_dir(other))) {
      other_users_in_room.push_back(other);
    }
  }

  std::set<std::pair<std::string, std::string>> updates_to_users_who_share_rooms;

  if (is_mine_id(joining_user_id)) {
    for (const auto& other_user_id : other_users_in_room) {
      updates_to_users_who_share_rooms.emplace(joining_user_id, other_user_id);
    }
  }

  for (const auto& other_user_id : other_users_in_room) {
    if (is_mine_id(other_user_id)) {
      updates_to_users_who_share_rooms.emplace(other_user_id, joining_user_id);
    }
  }

  if (!updates_to_users_who_share_rooms.empty()) {
    store_->user_directory->add_users_who_share_private_room(
        room_id, updates_to_users_who_share_rooms);
  }
}

void UserDirectoryHandler::handle_remove_user(const std::string& room_id,
                                              const std::string& user_id) {
  user_directory_logger()->debugf("Removing user %s from room %s",
                                  user_id.c_str(), room_id.c_str());

  store_->user_directory->remove_user_who_share_room(user_id, room_id);

  if (!is_mine_id(user_id)) {
    const auto rooms_user_is_in =
        store_->user_directory->get_user_dir_rooms_user_is_in(user_id);
    if (rooms_user_is_in.empty()) {
      user_directory_logger()->debugf("Removing user %s from directory",
                                      user_id.c_str());
      store_->user_directory->remove_from_user_dir(user_id);
    }
  }
}

void UserDirectoryHandler::handle_possible_remote_profile_change(
    const std::string& user_id,
    const std::string& room_id,
    const std::optional<std::string>& prev_event_id_in,
    const std::string& event_id) {
  const std::string prev_event_id = prev_event_id_in.value_or(event_id);

  const auto prev_event = store_->events_worker->get_event(
      prev_event_id, pcp::storage::main::EventRedactBehaviour::redact,
      /*get_prev_content=*/false, /*allow_rejected=*/false,
      /*allow_none=*/true);
  const auto event = store_->events_worker->get_event(
      event_id, pcp::storage::main::EventRedactBehaviour::redact,
      /*get_prev_content=*/false, /*allow_rejected=*/false,
      /*allow_none=*/true);

  if (!prev_event || !event) {
    return;
  }

  const auto membership = event->membership();
  if (!membership.has_value() || *membership != Membership::JOIN) {
    return;
  }

  const bool is_public =
      store_->user_directory->is_room_world_readable_or_publicly_joinable(
          room_id);
  if (!is_public) {
    // Из приватных комнат профили не берём: помечаем профиль устаревшим и
    // планируем обновление глобального профиля через федерацию.
    const std::int64_t now_ts = clock_ != nullptr ? clock_->time_msec() : 0;
    store_->user_directory->set_remote_user_profile_in_user_dir_stale(
        user_id,
        now_ts + USER_DIRECTORY_STALE_REFRESH_TIME.as_millis(),
        /*retry_counter=*/0);

    if (clock_ != nullptr) {
      std::weak_ptr<std::atomic<bool>> weak_alive = alive_;
      const std::string remote_domain =
          pcp::types::UserID::from_string(user_id).domain;
      (void)clock_->call_later(
          USER_DIRECTORY_STALE_REFRESH_TIME.as_secs() + 1.0,
          [this, weak_alive, remote_domain]() {
            if (auto flag = weak_alive.lock(); flag && flag->load()) {
              this->kick_off_remote_profile_refresh_process_for_remote_server(
                  remote_domain);
            }
          });
      (void)clock_->call_later(
          USER_DIRECTORY_STALE_REFRESH_TIME.as_secs() * 2.0 + 1.0,
          [this, weak_alive]() {
            if (auto flag = weak_alive.lock(); flag && flag->load()) {
              this->kick_off_remote_profile_refresh_process();
            }
          });
    }
    return;
  }

  auto extract_opt_str = [](const pcp::Json& content,
                            const char* key) -> std::optional<std::string> {
    if (!content.is_object()) {
      return std::nullopt;
    }
    auto it = content.find(key);
    if (it == content.end() || !it->is_string()) {
      return std::nullopt;
    }
    return it->get<std::string>();
  };

  auto raw_field_eq = [](const pcp::Json& prev_content,
                         const std::optional<std::string>& new_val,
                         const char* key) -> bool {
    const bool prev_present =
        prev_content.is_object() && prev_content.contains(key) &&
        !prev_content[key].is_null();
    if (!prev_present && !new_val.has_value()) {
      return true;
    }
    if (prev_present && new_val.has_value() && prev_content[key].is_string()) {
      return prev_content[key].get<std::string>() == *new_val;
    }
    return false;
  };

  const auto new_name = extract_opt_str(event->content(), "displayname");
  const auto new_avatar = extract_opt_str(event->content(), "avatar_url");

  if (!raw_field_eq(prev_event->content(), new_name, "displayname") ||
      !raw_field_eq(prev_event->content(), new_avatar, "avatar_url") ||
      prev_event_id == event_id) {
    store_->user_directory->update_profile_in_user_dir(user_id, new_name,
                                                       new_avatar);
  }
}

void UserDirectoryHandler::kick_off_remote_profile_refresh_process() {
  if (!update_user_directory_) {
    return;
  }

  std::shared_ptr<pcp::util::DelayedCall> pending_call;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (is_refreshing_remote_profiles_) {
      return;
    }
    is_refreshing_remote_profiles_ = true;
    pending_call = std::move(refresh_remote_profiles_call_later_);
  }

  if (pending_call && pending_call->active()) {
    try {
      pending_call->cancel();
    } catch (...) {
    }
  }

  run_bg_process("user_directory.refresh_remote_profiles", [this]() {
    struct ResetGuard {
      UserDirectoryHandler* self;
      ~ResetGuard() {
        std::lock_guard<std::mutex> lk(self->state_mutex_);
        self->is_refreshing_remote_profiles_ = false;
      }
    } guard{this};
    this->unsafe_refresh_remote_profiles();
  });
}

void UserDirectoryHandler::unsafe_refresh_remote_profiles() {
  std::size_t active_servers = 0;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    active_servers = is_refreshing_remote_profiles_for_servers_.size();
  }

  const std::int64_t limit =
      static_cast<std::int64_t>(MAX_SERVERS_TO_REFRESH_PROFILES_FOR_IN_ONE_GO) -
      static_cast<std::int64_t>(active_servers);

  std::weak_ptr<std::atomic<bool>> weak_alive = alive_;
  auto schedule_next_refresh = [this, weak_alive](double delay_sec) {
    if (clock_ == nullptr) {
      return;
    }
    const double clamped = std::max(0.0, delay_sec);
    std::lock_guard<std::mutex> lock(state_mutex_);
    refresh_remote_profiles_call_later_ =
        clock_->call_later(clamped, [this, weak_alive]() {
          if (auto flag = weak_alive.lock(); flag && flag->load()) {
            this->kick_off_remote_profile_refresh_process();
          }
        });
  };

  if (limit <= 0) {
    schedule_next_refresh(
        INTERVAL_TO_ADD_MORE_SERVERS_TO_REFRESH_PROFILES.as_secs());
    return;
  }

  const std::int64_t now_ts = clock_ != nullptr ? clock_->time_msec() : 0;
  const auto servers_to_refresh =
      store_->user_directory->get_remote_servers_with_profiles_to_refresh(
          now_ts, limit);

  if (servers_to_refresh.empty()) {
    // Проверяем, есть ли серверы в backoff, для которых нужно запланировать пробуждение.
    constexpr std::int64_t kEndOfTime = std::int64_t{1} << 62;
    const auto backing_off_servers =
        store_->user_directory->get_remote_servers_with_profiles_to_refresh(
            kEndOfTime, 1);
    if (!backing_off_servers.empty()) {
      const auto users =
          store_->user_directory->get_remote_users_to_refresh_on_server(
              backing_off_servers.front(), kEndOfTime, 1);
      if (users.empty()) {
        return;
      }
      const std::int64_t next_try_at_ts = users.front().next_try_at_ts;
      const std::int64_t current_ms =
          clock_ != nullptr ? clock_->time_msec() : 0;
      const double delay_sec =
          static_cast<double>(next_try_at_ts - current_ms) / 1000.0 + 2.0;
      schedule_next_refresh(delay_sec);
    }
    return;
  }

  for (const auto& server_to_refresh : servers_to_refresh) {
    kick_off_remote_profile_refresh_process_for_remote_server(
        server_to_refresh);
  }

  schedule_next_refresh(
      INTERVAL_TO_ADD_MORE_SERVERS_TO_REFRESH_PROFILES.as_secs());
}

void UserDirectoryHandler::
    kick_off_remote_profile_refresh_process_for_remote_server(
        const std::string& server_name) {
  if (!update_user_directory_) {
    return;
  }

  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (is_refreshing_remote_profiles_for_servers_.contains(server_name)) {
      return;
    }
    is_refreshing_remote_profiles_for_servers_.insert(server_name);
  }

  run_bg_process(
      "user_directory.refresh_remote_profiles_for_remote_server",
      [this, server_name]() {
        struct ResetGuard {
          UserDirectoryHandler* self;
          std::string srv;
          ~ResetGuard() {
            std::lock_guard<std::mutex> lk(self->state_mutex_);
            self->is_refreshing_remote_profiles_for_servers_.erase(srv);
          }
        } guard{this, server_name};
        this->unsafe_refresh_remote_profiles_for_remote_server(server_name);
      });
}

void UserDirectoryHandler::unsafe_refresh_remote_profiles_for_remote_server(
    const std::string& server_name) {
  user_directory_logger()->infof(
      "Refreshing profiles in user directory for %s", server_name.c_str());

  while (alive_->load()) {
    const std::int64_t now_ts = clock_ != nullptr ? clock_->time_msec() : 0;
    const auto next_batch =
        store_->user_directory->get_remote_users_to_refresh_on_server(
            server_name, now_ts, /*limit=*/10);
    if (next_batch.empty()) {
      return;
    }

    for (const auto& row : next_batch) {
      const std::string& user_id = row.user_id;
      const std::int64_t retry_counter = row.retry_counter;
      pcp::Json profile;

      try {
        if (get_profile_) {
          profile = get_profile_(user_id, /*ignore_backoff=*/false);
        } else if (federation_client_ != nullptr) {
          profile = federation_client_->make_query(
              server_name, "profile",
              pcp::http::QueryParams{{"user_id", {user_id}}},
              /*retry_on_dns_fail=*/false, /*ignore_backoff=*/false);
        } else {
          throw SynapseError(502, "No profile handler or federation client");
        }
      } catch (const pcp::util::NotRetryingDestination& e) {
        user_directory_logger()->infof(
            "Failed to refresh profile for %s because the destination is "
            "undergoing backoff",
            user_id.c_str());
        store_->user_directory->set_remote_user_profile_in_user_dir_stale(
            user_id, e.retry_last_ts() + e.retry_interval(), retry_counter + 1);
        continue;
      } catch (const SynapseError& e) {
        if (e.code == HttpStatus::NOT_FOUND && e.errcode == Codes::NOT_FOUND) {
          store_->user_directory->clear_remote_user_profile_in_user_dir_stale(
              user_id);
          user_directory_logger()->warningf(
              "Refresh of remote profile %s: not found (%s)", user_id.c_str(),
              e.msg.c_str());
          continue;
        }
        user_directory_logger()->warningf(
            "Failed to refresh profile for %s because %s", user_id.c_str(),
            e.msg.c_str());
        const std::int64_t cur_ms = clock_ != nullptr ? clock_->time_msec() : 0;
        store_->user_directory->set_remote_user_profile_in_user_dir_stale(
            user_id, calculate_time_of_next_retry(cur_ms, retry_counter + 1),
            retry_counter + 1);
        continue;
      } catch (const std::exception& e) {
        user_directory_logger()->exception(
            "Failed to refresh profile for " + user_id +
            " due to unhandled exception: " + e.what());
        const std::int64_t cur_ms = clock_ != nullptr ? clock_->time_msec() : 0;
        store_->user_directory->set_remote_user_profile_in_user_dir_stale(
            user_id, calculate_time_of_next_retry(cur_ms, retry_counter + 1),
            retry_counter + 1);
        continue;
      }

      std::optional<std::string> display_name;
      std::optional<std::string> avatar_url;
      if (profile.is_object()) {
        const std::string dn_key(ProfileFields::DISPLAYNAME);
        if (auto it = profile.find(dn_key); it != profile.end()) {
          display_name = pcp::util::non_null_str_or_none(*it);
        }
        const std::string av_key(ProfileFields::AVATAR_URL);
        if (auto it = profile.find(av_key); it != profile.end()) {
          avatar_url = pcp::util::non_null_str_or_none(*it);
        }
      }

      store_->user_directory->update_profile_in_user_dir(user_id, display_name,
                                                         avatar_url);
    }
  }
}

}  // namespace pcp::handlers
