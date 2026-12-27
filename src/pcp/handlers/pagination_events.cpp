// Реализация обработчиков авторизации событий, потока событий (/events),
// получения одиночного события, пагинации (/messages) с очисткой истории и
// комнат, а также отложенных событий (MSC4140).
//
// Полный перевод модулей Matrix Synapse v1.167.1 в C++23:
// - synapse/handlers/event_auth.py
// - synapse/handlers/room_member.py (get_users_which_can_issue_invite)
// - synapse/handlers/events.py
// - synapse/handlers/pagination.py
// - synapse/handlers/delayed_events.py

#include "pcp/handlers/pagination_events.hpp"

#include "pcp/api/auth.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/notifier.hpp"
#include "pcp/storage/databases/main/appservice_ips_lock.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/event_push_actions.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/registration.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/storage/databases/main/stream.hpp"
#include "pcp/util/stringutils.hpp"

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <exception>
#include <random>
#include <set>
#include <sstream>
#include <stdexcept>
#include <tuple>
#include <unordered_set>

namespace pcp::handlers {

namespace {

std::shared_ptr<pcp::logging::Logger> event_auth_logger() {
  return pcp::logging::get_logger("synapse.handlers.event_auth");
}

std::shared_ptr<pcp::logging::Logger> pagination_logger() {
  return pcp::logging::get_logger("synapse.handlers.pagination");
}

std::shared_ptr<pcp::logging::Logger> delayed_events_logger() {
  return pcp::logging::get_logger("synapse.handlers.delayed_events");
}

// Преобразует pcp::types::Requester в pcp::api::AuthRequester для вызовов BaseAuth.
pcp::api::AuthRequester to_auth_requester(
    const pcp::types::Requester& requester) {
  pcp::api::AuthRequester out;
  out.user_id = requester.user_id;
  out.access_token_id = requester.access_token_id;
  out.is_guest = requester.is_guest;
  out.scope.insert(requester.scope.begin(), requester.scope.end());
  out.shadow_banned = requester.shadow_banned;
  out.device_id = requester.device_id;
  out.app_service_id = requester.app_service_id;
  out.authenticated_entity = requester.authenticated_entity;
  return out;
}

// Преобразует pcp::types::Requester в pcp::api::RatelimitRequester.
pcp::api::RatelimitRequester to_ratelimit_requester(
    const pcp::types::Requester& requester) {
  pcp::api::RatelimitRequester out;
  out.user_id = requester.user_id;
  out.authenticated_entity = requester.authenticated_entity;
  out.app_service_id = requester.app_service_id;
  return out;
}

// Преобразует pcp::FilteredEvent (visibility.hpp) в pcp::events::FilteredEvent (events/utils.hpp).
pcp::events::FilteredEvent to_events_filtered_event(
    const pcp::FilteredEvent& src) {
  pcp::events::FilteredEvent out;
  out.event = src.event;
  out.membership = src.membership;
  return out;
}

std::vector<pcp::events::FilteredEvent> to_events_filtered_events(
    const std::vector<pcp::FilteredEvent>& src) {
  std::vector<pcp::events::FilteredEvent> out;
  out.reserve(src.size());
  for (const auto& item : src) {
    out.push_back(to_events_filtered_event(item));
  }
  return out;
}

// Конвертация режимов редакции между event_auth.hpp и events_worker.hpp.
pcp::storage::main::EventRedactBehaviour to_worker_redact_behaviour(
    pcp::EventRedactBehaviour behaviour) noexcept {
  switch (behaviour) {
    case pcp::EventRedactBehaviour::AsIs:
      return pcp::storage::main::EventRedactBehaviour::as_is;
    case pcp::EventRedactBehaviour::Redact:
      return pcp::storage::main::EventRedactBehaviour::redact;
    case pcp::EventRedactBehaviour::Block:
      return pcp::storage::main::EventRedactBehaviour::block;
  }
  return pcp::storage::main::EventRedactBehaviour::as_is;
}

// Проверяет, принадлежит ли доменная часть MXID данному server_name.
bool default_is_mine_id(std::string_view entity_id,
                        std::string_view server_name) {
  if (server_name.empty()) {
    return false;
  }
  const std::size_t colon = entity_id.find(':');
  if (colon == std::string_view::npos || colon + 1 >= entity_id.size()) {
    return false;
  }
  return entity_id.substr(colon + 1) == server_name;
}

// Проверяет, является ли user_id создателем комнаты по событию m.room.create
// (перевод synapse.event_auth.is_creator с поддержкой MSC2175/v11 и MSC4289).
bool is_room_creator(const pcp::events::EventBase& create_event,
                     std::string_view user_id) {
  const auto& rv = create_event.room_version();
  if (rv.implicit_room_creator) {
    if (create_event.sender() == user_id) {
      return true;
    }
  } else {
    const auto& content = create_event.content();
    if (content.is_object()) {
      auto it = content.find(std::string(pcp::api::EventContentFields::ROOM_CREATOR));
      if (it != content.end() && it->is_string() &&
          it->get<std::string>() == user_id) {
        return true;
      }
    }
  }

  if (rv.msc4289_creator_power_enabled) {
    const auto& content = create_event.content();
    if (content.is_object()) {
      auto it = content.find(
          std::string(pcp::api::EventContentFields::ADDITIONAL_CREATORS));
      if (it != content.end() && it->is_array()) {
        for (const auto& entry : *it) {
          if (entry.is_string() && entry.get<std::string>() == user_id) {
            return true;
          }
        }
      }
    }
  }

  return false;
}

// Адаптер DataStore к pcp::EventSourceStore для check_state_independent_auth_rules.
class DataStoreEventSourceStore final : public pcp::EventSourceStore {
 public:
  explicit DataStoreEventSourceStore(
      std::shared_ptr<pcp::storage::main::DataStore> store)
      : store_(std::move(store)) {}

  [[nodiscard]] pcp::EventIdMap get_events(
      const std::vector<std::string>& event_ids,
      pcp::EventRedactBehaviour redact_behaviour =
          pcp::EventRedactBehaviour::AsIs,
      bool get_prev_content = false,
      bool allow_rejected = false) const override {
    if (!store_ || !store_->events_worker || event_ids.empty()) {
      return {};
    }
    const auto fetched = store_->events_worker->get_events(
        event_ids,
        to_worker_redact_behaviour(redact_behaviour),
        get_prev_content,
        allow_rejected);
    pcp::EventIdMap out;
    out.reserve(fetched.size());
    for (const auto& [eid, ev] : fetched) {
      if (ev) {
        out.emplace(eid, ev);
      }
    }
    return out;
  }

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// Адаптер DataStore к pcp::api::RatelimitStoreInterface для Ratelimiter.
class DataStoreRatelimitStoreAdapter final
    : public pcp::api::RatelimitStoreInterface {
 public:
  explicit DataStoreRatelimitStoreAdapter(
      std::shared_ptr<pcp::storage::main::DataStore> store)
      : store_(std::move(store)) {}

  std::optional<pcp::api::RatelimitAppServiceInfo> get_app_service_by_id(
      const std::string& as_id) override {
    if (!store_ || !store_->appservice) {
      return std::nullopt;
    }
    const auto as = store_->appservice->get_app_service_by_id(as_id);
    if (!as.has_value()) {
      return std::nullopt;
    }
    return pcp::api::RatelimitAppServiceInfo{as->id, as->rate_limited};
  }

  std::optional<pcp::api::RatelimitAppServiceInfo> get_app_service_by_user_id(
      const std::string& user_id) override {
    if (!store_ || !store_->appservice) {
      return std::nullopt;
    }
    const auto as = store_->appservice->get_app_service_by_user_id(user_id);
    if (!as.has_value()) {
      return std::nullopt;
    }
    return pcp::api::RatelimitAppServiceInfo{as->id, as->rate_limited};
  }

  std::optional<pcp::api::UserRatelimitOverride> get_ratelimit_for_user(
      const std::string& user_id) override {
    if (!store_ || !store_->room) {
      return std::nullopt;
    }
    const auto ov = store_->room->get_ratelimit_for_user(user_id);
    if (!ov.has_value()) {
      return std::nullopt;
    }
    pcp::api::UserRatelimitOverride out;
    if (ov->messages_per_second.has_value()) {
      out.messages_per_second =
          static_cast<double>(*ov->messages_per_second);
    }
    out.burst_count = ov->burst_count;
    return out;
  }

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// Фильтрует вектор EventPtr с помощью pcp::api::Filter, сохраняя порядок событий.
std::vector<pcp::events::EventPtr> apply_event_filter(
    const pcp::api::Filter& filter,
    const std::vector<pcp::events::EventPtr>& events) {
  if (events.empty()) {
    return {};
  }

  std::vector<pcp::api::FilterableEvent> filterables;
  filterables.reserve(events.size());
  for (const auto& ev : events) {
    if (!ev) {
      continue;
    }
    pcp::api::FilterableEvent fe;
    fe.event_id = ev->event_id();
    fe.type = ev->type();
    fe.sender = ev->sender();
    fe.room_id = ev->room_id();
    fe.state_key = ev->state_key();
    fe.content = ev->content();
    if (const auto rel = pcp::api::extract_event_relation(ev->content());
        rel.has_value()) {
      fe.rel_type = rel->rel_type;
    }
    fe.is_room_event = true;
    filterables.push_back(std::move(fe));
  }

  const auto kept = filter.filter(filterables);
  std::unordered_set<std::string> kept_ids;
  kept_ids.reserve(kept.size());
  for (const auto& item : kept) {
    if (item.event_id.has_value()) {
      kept_ids.insert(*item.event_id);
    }
  }

  std::vector<pcp::events::EventPtr> out;
  out.reserve(kept_ids.size());
  for (const auto& ev : events) {
    if (ev && kept_ids.contains(ev->event_id())) {
      out.push_back(ev);
    }
  }
  return out;
}

// Захватывает одиночную read/write блокировку через LockStore с ожиданием освобождения.
std::shared_ptr<void> acquire_lock_store_rw(
    const std::shared_ptr<pcp::storage::main::DataStore>& store,
    pcp::util::Clock* clock,
    const std::string& lock_name,
    const std::string& lock_key,
    bool write) {
  if (!store || !store->locks) {
    return nullptr;
  }
  constexpr int kMaxAttempts = 1200;
  for (int attempt = 0; attempt < kMaxAttempts; ++attempt) {
    if (auto lock = store->locks->try_acquire_read_write_lock(
            lock_name, lock_key, write)) {
      lock->enter();
      return std::shared_ptr<void>(
          new pcp::storage::main::ScopedLock(std::move(lock)),
          [](void* ptr) {
            delete static_cast<pcp::storage::main::ScopedLock*>(ptr);
          });
    }
    if (clock != nullptr) {
      clock->sleep(0.1);
    } else {
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
  }
  throw pcp::api::SynapseError(
      503, "Timed out waiting for lock " + lock_name + ":" + lock_key);
}

// Захватывает набор read/write блокировок через LockStore с ожиданием освобождения.
std::shared_ptr<void> acquire_lock_store_multi_rw(
    const std::shared_ptr<pcp::storage::main::DataStore>& store,
    pcp::util::Clock* clock,
    const std::vector<std::pair<std::string, std::string>>& lock_names,
    bool write) {
  if (!store || !store->locks) {
    return nullptr;
  }
  constexpr int kMaxAttempts = 1200;
  for (int attempt = 0; attempt < kMaxAttempts; ++attempt) {
    if (auto guard = store->locks->try_acquire_multi_read_write_lock(
            lock_names, write)) {
      return std::shared_ptr<void>(
          new pcp::storage::main::MultiLockGuard(std::move(*guard)),
          [](void* ptr) {
            delete static_cast<pcp::storage::main::MultiLockGuard*>(ptr);
          });
    }
    if (clock != nullptr) {
      clock->sleep(0.1);
    } else {
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
  }
  throw pcp::api::SynapseError(
      503, "Timed out waiting for multi read-write lock");
}

}  // namespace

// ============================================================================
// Вспомогательные функции
// ============================================================================

std::string generate_fake_event_id() {
  return "$" + pcp::util::random_string(43);
}

std::vector<std::string> get_users_which_can_issue_invite(
    const pcp::types::StateMap<pcp::events::EventPtr>& auth_events) {
  const std::int64_t invite_level =
      pcp::get_named_level(auth_events, "invite", 0);
  const std::int64_t users_default_level =
      pcp::get_named_level(auth_events, "users_default", 0);
  const auto power_level_event = pcp::get_power_level_event(auth_events);

  const pcp::Json* users_obj = nullptr;
  if (power_level_event && power_level_event->content().is_object()) {
    const auto it = power_level_event->content().find("users");
    if (it != power_level_event->content().end() && it->is_object()) {
      users_obj = &(*it);
    }
  }

  pcp::events::EventPtr create_event;
  if (const auto cit = auth_events.find(
          {std::string(pcp::api::EventTypes::Create), ""});
      cit != auth_events.end()) {
    create_event = cit->second;
  }

  std::vector<std::string> result;
  for (const auto& [key, event] : auth_events) {
    const auto& [event_type, state_key] = key;
    if (event_type != pcp::api::EventTypes::Member) {
      continue;
    }
    if (!event || event->membership() != pcp::api::Membership::JOIN) {
      continue;
    }

    if (create_event &&
        create_event->room_version().msc4289_creator_power_enabled &&
        is_room_creator(*create_event, state_key)) {
      result.push_back(state_key);
      continue;
    }

    std::int64_t user_level = users_default_level;
    if (users_obj != nullptr) {
      const auto uit = users_obj->find(state_key);
      if (uit != users_obj->end() && uit->is_number_integer()) {
        user_level = uit->get<std::int64_t>();
      }
    }

    if (user_level >= invite_level) {
      result.push_back(state_key);
    }
  }

  return result;
}

// ============================================================================
// 1. EventAuthHandler (synapse/handlers/event_auth.py)
// ============================================================================

EventAuthHandler::EventAuthHandler(EventAuthHandlerDeps deps)
    : clock_(deps.clock),
      store_(std::move(deps.store)),
      storage_controllers_(std::move(deps.storage_controllers)),
      state_handler_(std::move(deps.state_handler)),
      server_name_(std::move(deps.server_name)),
      is_mine_id_fn_(std::move(deps.is_mine_id)),
      hs_(deps.hs) {
  if (server_name_.empty() && deps.config != nullptr) {
    server_name_ = deps.config->server.server_name;
  }
}

bool EventAuthHandler::is_mine_id(std::string_view user_id) const {
  if (is_mine_id_fn_) {
    return is_mine_id_fn_(user_id);
  }
  return default_is_mine_id(user_id, server_name_);
}

void EventAuthHandler::check_auth_rules_from_context(
    const pcp::events::EventBase& event,
    const pcp::EventIdMap* batched_auth_events) {
  DataStoreEventSourceStore event_source(store_);
  pcp::check_state_independent_auth_rules(
      event_source, event, batched_auth_events);

  const std::vector<std::string> auth_event_ids = event.auth_event_ids();

  pcp::EventIdMap auth_events_by_id;
  if (batched_auth_events != nullptr && !batched_auth_events->empty()) {
    // Копируем пакетные события авторизации, не мутируя переданный словарь.
    auth_events_by_id = *batched_auth_events;
    std::vector<std::string> needed_auth_event_ids;
    for (const auto& eid : auth_event_ids) {
      if (!batched_auth_events->contains(eid)) {
        needed_auth_event_ids.push_back(eid);
      }
    }
    if (!needed_auth_event_ids.empty() && store_ && store_->events_worker) {
      const auto fetched =
          store_->events_worker->get_events(needed_auth_event_ids);
      for (const auto& [eid, ev] : fetched) {
        if (ev) {
          auth_events_by_id.emplace(eid, ev);
        }
      }
    }
  } else if (!auth_event_ids.empty() && store_ && store_->events_worker) {
    const auto fetched = store_->events_worker->get_events(auth_event_ids);
    for (const auto& [eid, ev] : fetched) {
      if (ev) {
        auth_events_by_id.emplace(eid, ev);
      }
    }
  }

  std::vector<pcp::events::EventPtr> auth_events_values;
  auth_events_values.reserve(auth_events_by_id.size());
  for (const auto& [_, ev] : auth_events_by_id) {
    if (ev) {
      auth_events_values.push_back(ev);
    }
  }

  pcp::check_state_dependent_auth_rules(event, auth_events_values);
}

std::vector<std::string> EventAuthHandler::compute_auth_events(
    const pcp::events::EventBuilder& builder,
    const pcp::types::StateMap<std::string>& current_state_ids) {
  if (builder.type == pcp::api::EventTypes::Create) {
    return {};
  }

  std::vector<std::string> auth_ids;
  const auto auth_types = pcp::auth_types_for_event(
      builder.room_version,
      builder.type,
      builder.sender,
      builder.try_state_key(),
      builder.content);

  for (const auto& key : auth_types) {
    const auto it = current_state_ids.find(key);
    if (it != current_state_ids.end() && !it->second.empty()) {
      auth_ids.push_back(it->second);
    }
  }
  return auth_ids;
}

std::vector<std::string> EventAuthHandler::compute_auth_events(
    const pcp::events::EventBase& event,
    const pcp::types::StateMap<std::string>& current_state_ids,
    bool for_verification) const {
  (void)for_verification;
  if (event.type() == pcp::api::EventTypes::Create) {
    return {};
  }

  std::vector<std::string> auth_ids;
  const auto auth_types =
      pcp::auth_types_for_event(event.room_version(), event);
  for (const auto& key : auth_types) {
    const auto it = current_state_ids.find(key);
    if (it != current_state_ids.end() && !it->second.empty()) {
      auth_ids.push_back(it->second);
    }
  }
  return auth_ids;
}

bool EventAuthHandler::is_membership_allowed_by_state(
    const std::string& member_event_id,
    const std::string& room_id,
    const std::vector<std::string>& prev_event_ids) {
  if (!store_ || !store_->events_worker || !state_handler_) {
    return false;
  }

  const auto member_event = store_->events_worker->get_event(
      member_event_id,
      pcp::storage::main::EventRedactBehaviour::redact,
      /*get_prev_content=*/false,
      /*allow_rejected=*/false,
      /*allow_none=*/true);
  if (!member_event || member_event->room_id() != room_id) {
    return false;
  }

  const auto auth_types =
      pcp::auth_types_for_event(member_event->room_version(), *member_event);
  std::vector<pcp::types::StateFilter::TypeStateKeyPair> filter_types;
  filter_types.reserve(auth_types.size());
  for (const auto& [etype, skey] : auth_types) {
    filter_types.emplace_back(etype, skey);
  }

  const auto state_ids = state_handler_->compute_state_after_events(
      room_id,
      prev_event_ids,
      pcp::types::StateFilter::from_types(filter_types),
      /*await_full_state=*/false);

  const auto auth_event_ids = compute_auth_events(*member_event, state_ids);
  const auto auth_events =
      store_->events_worker->get_events_as_list(auth_event_ids);

  try {
    pcp::check_state_dependent_auth_rules(*member_event, auth_events);
  } catch (const pcp::api::AuthError& e) {
    event_auth_logger()->infof(
        "Membership %s is not allowed by the state of %s: %s",
        member_event_id.c_str(),
        room_id.c_str(),
        e.what());
    return false;
  }

  return true;
}

std::string EventAuthHandler::get_user_which_could_invite(
    const std::string& room_id,
    const pcp::types::StateMap<std::string>& current_state_ids) {
  if (!store_ || !store_->roommember || !store_->events_worker) {
    throw pcp::api::SynapseError(
        400,
        "Unable to find a user which could issue an invite",
        pcp::api::Codes::UNABLE_TO_GRANT_JOIN);
  }

  const auto local_users_vec =
      store_->roommember->get_local_users_in_room(room_id);
  const std::unordered_set<std::string> local_users_in_room(
      local_users_vec.begin(), local_users_vec.end());

  std::vector<std::string> state_event_ids;
  state_event_ids.reserve(current_state_ids.size());
  for (const auto& [_, eid] : current_state_ids) {
    state_event_ids.push_back(eid);
  }

  const auto current_state =
      store_->events_worker->get_events(state_event_ids);

  pcp::types::StateMap<pcp::events::EventPtr> auth_events;
  for (const auto& [state_key, event_id] : current_state_ids) {
    const auto it = current_state.find(event_id);
    if (it != current_state.end() && it->second) {
      auth_events.emplace(state_key, it->second);
    }
  }

  const auto users_which_can_invite =
      get_users_which_can_issue_invite(auth_events);
  for (const auto& uid : users_which_can_invite) {
    if (local_users_in_room.contains(uid)) {
      return uid;
    }
  }

  throw pcp::api::SynapseError(
      400,
      "Unable to find a user which could issue an invite",
      pcp::api::Codes::UNABLE_TO_GRANT_JOIN);
}

bool EventAuthHandler::is_host_in_room(const std::string& room_id,
                                       const std::string& host) {
  if (!store_ || !store_->roommember) {
    return false;
  }
  return store_->roommember->is_host_joined(room_id, host);
}

void EventAuthHandler::assert_host_in_room(const std::string& room_id,
                                           const std::string& host,
                                           bool allow_partial_state_rooms) {
  if (store_ && store_->room && store_->room->is_partial_state_room(room_id)) {
    if (allow_partial_state_rooms) {
      const auto current_hosts =
          detail::controllers_get_current_hosts_in_room_or_partial_state_approximation(
              storage_controllers_, room_id);
      if (!current_hosts.contains(host)) {
        throw pcp::api::AuthError(
            403, "Host not in room (partial-state approx).");
      }
    } else {
      throw pcp::api::AuthError(
          403,
          "Unable to authorise you right now; room is partial-stated here.",
          pcp::api::Codes::UNABLE_DUE_TO_PARTIAL_STATE);
    }
  } else {
    if (!is_host_in_room(room_id, host)) {
      throw pcp::api::AuthError(403, "Host not in room.");
    }
  }
}

void EventAuthHandler::check_restricted_join_rules(
    const pcp::types::StateMap<std::string>& state_ids,
    const pcp::api::RoomVersion& room_version,
    const std::string& user_id,
    const std::optional<std::string>& prev_membership) {
  // Если пользователь уже в комнате или приглашён, дополнительные проверки не нужны.
  if (prev_membership.has_value() &&
      (*prev_membership == pcp::api::Membership::JOIN ||
       *prev_membership == pcp::api::Membership::INVITE)) {
    return;
  }

  if (!has_restricted_join_rules(state_ids, room_version)) {
    return;
  }

  const auto [allowed_rooms, has_unknown_rules] =
      get_rooms_that_allow_join(state_ids);

  if (!is_user_in_rooms(allowed_rooms, user_id)) {
    if (has_unknown_rules) {
      throw pcp::api::SynapseError(
          400,
          "Unrecognized restricted join rules found.",
          pcp::api::Codes::UNABLE_AUTHORISE_JOIN);
    } else if (!is_mine_id(user_id)) {
      for (const auto& allowed_room_id : allowed_rooms) {
        if (!store_ || !store_->roommember ||
            !store_->roommember->is_host_joined(allowed_room_id, server_name_)) {
          throw pcp::api::SynapseError(
              400,
              "Unable to check if " + user_id + " is in allowed rooms.",
              pcp::api::Codes::UNABLE_AUTHORISE_JOIN);
        }
      }
    }

    throw pcp::api::AuthError(
        403,
        "You do not belong to any of the required rooms/spaces to join this room.");
  }
}

bool EventAuthHandler::has_restricted_join_rules(
    const pcp::types::StateMap<std::string>& partial_state_ids,
    const pcp::api::RoomVersion& room_version) {
  if (!room_version.restricted_join_rule) {
    return false;
  }

  const auto it = partial_state_ids.find(
      {std::string(pcp::api::EventTypes::JoinRules), ""});
  if (it == partial_state_ids.end() || it->second.empty()) {
    return false;
  }

  if (!store_ || !store_->events_worker) {
    return false;
  }

  const auto join_rules_event = store_->events_worker->get_event(it->second);
  if (!join_rules_event || !join_rules_event->content().is_object()) {
    return false;
  }

  const auto jrit = join_rules_event->content().find("join_rule");
  if (jrit == join_rules_event->content().end() || !jrit->is_string()) {
    return false;
  }

  const std::string content_join_rule = jrit->get<std::string>();
  if (content_join_rule == pcp::api::JoinRules::RESTRICTED) {
    return true;
  }

  if (room_version.knock_restricted_join_rule) {
    return content_join_rule == pcp::api::JoinRules::KNOCK_RESTRICTED;
  }

  return false;
}

std::pair<std::vector<std::string>, bool>
EventAuthHandler::get_rooms_that_allow_join(
    const pcp::types::StateMap<std::string>& state_ids) {
  const auto it =
      state_ids.find({std::string(pcp::api::EventTypes::JoinRules), ""});
  if (it == state_ids.end() || it->second.empty()) {
    return {{}, false};
  }

  if (!store_ || !store_->events_worker) {
    return {{}, false};
  }

  const auto join_rules_event = store_->events_worker->get_event(it->second);
  if (!join_rules_event || !join_rules_event->content().is_object()) {
    return {{}, false};
  }

  const auto ait = join_rules_event->content().find("allow");
  if (ait == join_rules_event->content().end() || !ait->is_array()) {
    return {{}, false};
  }

  std::vector<std::string> result;
  bool has_unknown_rules = false;

  for (const auto& allow : *ait) {
    if (!allow.is_object()) {
      continue;
    }

    const auto type_it = allow.find("type");
    if (type_it == allow.end() || !type_it->is_string() ||
        type_it->get<std::string>() !=
            pcp::api::RestrictedJoinRuleTypes::ROOM_MEMBERSHIP) {
      has_unknown_rules = true;
      continue;
    }

    const auto rid_it = allow.find("room_id");
    if (rid_it == allow.end() || !rid_it->is_string()) {
      continue;
    }

    result.push_back(rid_it->get<std::string>());
  }

  return {std::move(result), has_unknown_rules};
}

bool EventAuthHandler::is_user_in_rooms(
    const std::vector<std::string>& room_ids,
    const std::string& user_id) {
  if (room_ids.empty() || !store_ || !store_->roommember) {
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

bool EventAuthHandler::is_user_in_rooms(const std::set<std::string>& room_ids,
                                        const std::string& user_id) {
  if (room_ids.empty() || !store_ || !store_->roommember) {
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

// ============================================================================
// 2. EventStreamHandler и EventHandler (synapse/handlers/events.py)
// ============================================================================

EventStreamHandler::EventStreamHandler(EventStreamHandlerDeps deps)
    : clock_(deps.clock),
      store_(std::move(deps.store)),
      notifier_(std::move(deps.notifier)),
      state_handler_(std::move(deps.state_handler)),
      server_notices_sender_(std::move(deps.server_notices_sender)),
      event_serializer_(std::move(deps.event_serializer)),
      presence_hooks_(std::move(deps.presence_hooks)),
      hs_(deps.hs) {}

pcp::Json EventStreamHandler::get_stream(
    const pcp::types::Requester& requester,
    const pcp::types::PaginationConfig& pagin_config,
    std::int64_t timeout,
    bool as_client_event,
    bool affect_presence,
    const std::optional<std::string>& room_id) {
  return get_stream(
      requester,
      pcp::streams::PaginationConfig::from_types(pagin_config),
      timeout,
      as_client_event,
      affect_presence,
      room_id);
}

pcp::Json EventStreamHandler::get_stream(
    const pcp::types::Requester& requester,
    const pcp::streams::PaginationConfig& pagin_config,
    std::int64_t timeout,
    bool as_client_event,
    bool affect_presence,
    const std::optional<std::string>& room_id) {
  if (room_id.has_value() && !room_id->empty()) {
    if (store_ && store_->room && store_->room->is_room_blocked(*room_id)) {
      throw pcp::api::SynapseError(
          403, "This room has been blocked on this server");
    }
  }

  // Отправляем пользователю все ожидающие системные уведомления сервера.
  if (server_notices_sender_) {
    detail::server_notices_on_user_syncing(
        server_notices_sender_, requester.user().to_string());
  }

  std::shared_ptr<void> presence_guard;
  if (presence_hooks_.user_syncing) {
    presence_guard = presence_hooks_.user_syncing(
        requester.user().to_string(),
        requester.device_id,
        affect_presence,
        pcp::api::PresenceState::ONLINE);
  }

  std::int64_t effective_timeout = timeout;
  if (effective_timeout > 0) {
    // Минимальный порог таймаута и случайный джиттер ±10% против thundering herd.
    effective_timeout = std::max<std::int64_t>(effective_timeout, 500);
    const std::int64_t low =
        static_cast<std::int64_t>(static_cast<double>(effective_timeout) * 0.9);
    const std::int64_t high =
        static_cast<std::int64_t>(static_cast<double>(effective_timeout) * 1.1);
    thread_local std::mt19937_64 rng{std::random_device{}()};
    std::uniform_int_distribution<std::int64_t> dist(low, high);
    effective_timeout = dist(rng);
  }

  if (!notifier_) {
    throw pcp::api::SynapseError(500, "Notifier is not configured");
  }

  const auto stream_result = notifier_->get_events_for(
      requester.user(),
      pagin_config,
      effective_timeout,
      requester.is_guest,
      room_id);

  const std::int64_t time_now = clock_ != nullptr ? clock_->time_msec() : 0;

  // При входе пользователя в комнату (или входе другого участника в текущую
  // комнату) добавляем актуальные EDU m.presence для соответствующих пользователей.
  std::vector<pcp::events::SerializableEventItem> serializable_events;
  serializable_events.reserve(stream_result.events.size());

  std::vector<pcp::Json> to_add;
  const std::string requester_user_str = requester.user().to_string();

  for (const auto& item : stream_result.events) {
    if (const auto* json_item = std::get_if<pcp::Json>(&item)) {
      serializable_events.emplace_back(*json_item);
      continue;
    }

    const auto& filtered = std::get<pcp::FilteredEvent>(item);
    serializable_events.emplace_back(to_events_filtered_event(filtered));

    if (!filtered.event ||
        filtered.event->type() != pcp::api::EventTypes::Member) {
      continue;
    }
    if (filtered.event->membership() != pcp::api::Membership::JOIN) {
      continue;
    }
    if (!filtered.event->state_key().has_value()) {
      continue;
    }

    std::vector<std::string> users;
    if (*filtered.event->state_key() == requester_user_str) {
      if (store_ && store_->roommember) {
        users = store_->roommember->get_users_in_room(filtered.event->room_id());
      }
    } else {
      users.push_back(*filtered.event->state_key());
    }

    if (presence_hooks_.get_states && !users.empty()) {
      const auto states = presence_hooks_.get_states(users);
      for (const auto& state : states) {
        to_add.push_back(pcp::Json{
            {"type", std::string(pcp::api::EduTypes::PRESENCE)},
            {"content", pcp::api::format_user_presence_state(state, time_now)},
        });
      }
    }
  }

  for (auto& edu : to_add) {
    serializable_events.emplace_back(std::move(edu));
  }

  std::vector<pcp::Json> chunks;
  if (event_serializer_) {
    const auto serialize_cfg = event_serializer_->create_config(
        as_client_event,
        pcp::events::EventFormat::ClientV1,
        requester);
    chunks = event_serializer_->serialize_events(
        serializable_events, time_now, serialize_cfg);
  } else {
    for (const auto& item : serializable_events) {
      if (const auto* j = std::get_if<pcp::Json>(&item)) {
        chunks.push_back(*j);
      } else if (const auto* fe =
                     std::get_if<pcp::events::FilteredEvent>(&item)) {
        if (fe->event) {
          chunks.push_back(fe->event->get_dict());
        }
      }
    }
  }

  const std::string start_str =
      (store_ && store_->stream)
          ? stream_result.start_token.to_string(*store_->stream)
          : stream_result.start_token.to_string();
  const std::string end_str =
      (store_ && store_->stream)
          ? stream_result.end_token.to_string(*store_->stream)
          : stream_result.end_token.to_string();

  return pcp::Json{
      {"chunk", std::move(chunks)},
      {"start", start_str},
      {"end", end_str},
  };
}

EventHandler::EventHandler(EventHandlerDeps deps)
    : clock_(deps.clock),
      store_(std::move(deps.store)),
      storage_controllers_(std::move(deps.storage_controllers)),
      visibility_storage_(std::move(deps.visibility_storage)),
      hs_(deps.hs) {}

std::optional<pcp::events::FilteredEvent> EventHandler::get_event(
    const pcp::types::UserID& user,
    const std::optional<std::string>& room_id,
    const std::string& event_id,
    bool show_redacted) {
  if (!store_ || !store_->events_worker) {
    return std::nullopt;
  }

  const auto redact_behaviour =
      show_redacted ? pcp::storage::main::EventRedactBehaviour::as_is
                    : pcp::storage::main::EventRedactBehaviour::redact;

  const auto event = store_->events_worker->get_event(
      event_id,
      redact_behaviour,
      /*get_prev_content=*/false,
      /*allow_rejected=*/false,
      /*allow_none=*/true,
      room_id);

  if (!event) {
    return std::nullopt;
  }

  const std::string user_str = user.to_string();
  const bool is_user_in_room =
      store_->roommember
          ? store_->roommember->check_local_user_in_room(
                user_str, event->room_id())
          : false;
  // Пользователь считается просматривающим (peeking), если не состоит в комнате.
  const bool is_peeking = !is_user_in_room;

  auto vis_storage = visibility_storage_;
  if (!vis_storage) {
    vis_storage = detail::make_datastore_visibility_storage(
        store_, storage_controllers_, clock_);
  }

  const auto filtered = pcp::filter_and_transform_events_for_client(
      *vis_storage, user_str, {event}, is_peeking);

  if (filtered.empty()) {
    throw pcp::api::AuthError(
        403, "You don't have permission to access that event.");
  }

  return to_events_filtered_event(filtered.front());
}

// ============================================================================
// 3. PaginationHandler (synapse/handlers/pagination.py)
// ============================================================================

PaginationHandler::PaginationHandler(PaginationHandlerDeps deps)
    : config_(deps.config),
      clock_(deps.clock),
      auth_(std::move(deps.auth)),
      store_(std::move(deps.store)),
      storage_controllers_(std::move(deps.storage_controllers)),
      event_serializer_(std::move(deps.event_serializer)),
      event_sources_(std::move(deps.event_sources)),
      task_scheduler_(std::move(deps.task_scheduler)),
      visibility_storage_(std::move(deps.visibility_storage)),
      server_name_(std::move(deps.server_name)),
      is_mine_id_fn_(std::move(deps.is_mine_id)),
      hooks_(std::move(deps.hooks)),
      hs_(deps.hs),
      alive_(std::make_shared<std::atomic<bool>>(true)) {
  if (config_ != nullptr) {
    if (server_name_.empty()) {
      server_name_ = config_->server.server_name;
    }
    retention_default_max_lifetime_ =
        config_->retention.retention_default_max_lifetime;
    retention_allowed_lifetime_min_ =
        config_->retention.retention_allowed_lifetime_min;
    retention_allowed_lifetime_max_ =
        config_->retention.retention_allowed_lifetime_max;
    forgotten_room_retention_period_ =
        config_->server.forgotten_room_retention_period;
    is_master_ = !config_->worker.worker_app.has_value();

    if (config_->retention.retention_enabled && is_master_ &&
        clock_ != nullptr) {
      for (const auto& job : config_->retention.retention_purge_jobs) {
        pagination_logger()->infof(
            "Setting up purge job with config: interval=%lld",
            static_cast<long long>(job.interval));

        const double interval_sec =
            static_cast<double>(job.interval) / 1000.0;
        const auto shortest = job.shortest_max_lifetime;
        const auto longest = job.longest_max_lifetime;
        auto alive = alive_;

        auto loop = clock_->looping_call(
            [this, alive, shortest, longest]() {
              if (!alive->load(std::memory_order_acquire)) {
                return;
              }
              dispatch_background(
                  "purge_history_for_rooms_in_range",
                  [this, alive, shortest, longest]() {
                    if (!alive->load(std::memory_order_acquire)) {
                      return;
                    }
                    purge_history_for_rooms_in_range(shortest, longest);
                  });
            },
            interval_sec);
        retention_loops_.push_back(std::move(loop));
      }
    }
  }

  if (task_scheduler_) {
    task_scheduler_->register_action(
        [this](const pcp::util::ScheduledTask& task) {
          return _purge_history(task);
        },
        std::string(PURGE_HISTORY_ACTION_NAME));

    task_scheduler_->register_action(
        [this](const pcp::util::ScheduledTask& task) {
          return _purge_room(task);
        },
        std::string(PURGE_ROOM_ACTION_NAME));

    task_scheduler_->register_action(
        [this](const pcp::util::ScheduledTask& task) {
          return _shutdown_and_purge_room(task);
        },
        std::string(SHUTDOWN_AND_PURGE_ROOM_ACTION_NAME));
  }
}

PaginationHandler::~PaginationHandler() {
  shutdown();
}

void PaginationHandler::shutdown() {
  if (alive_) {
    alive_->store(false, std::memory_order_release);
  }
  for (auto& loop : retention_loops_) {
    if (loop) {
      loop->stop();
    }
  }
  retention_loops_.clear();

  std::vector<std::future<void>> pending;
  {
    std::lock_guard<std::mutex> lock(bg_futures_mutex_);
    pending = std::move(bg_futures_);
  }
  for (auto& fut : pending) {
    if (fut.valid()) {
      try {
        fut.get();
      } catch (...) {
      }
    }
  }
}

bool PaginationHandler::is_mine_id(std::string_view user_id) const {
  if (is_mine_id_fn_) {
    return is_mine_id_fn_(user_id);
  }
  return default_is_mine_id(user_id, server_name_);
}

void PaginationHandler::assert_user_is_admin(
    const pcp::types::Requester& requester) const {
  bool is_admin = false;
  if (auth_) {
    is_admin = auth_->is_server_admin(to_auth_requester(requester));
  } else if (store_ && store_->registration) {
    is_admin = store_->registration->is_server_admin(requester.user_id);
  }
  if (!is_admin) {
    throw pcp::api::AuthError(403, "You are not a server admin");
  }
}

std::shared_ptr<void> PaginationHandler::acquire_rw_lock(
    const std::string& lock_name,
    const std::string& lock_key,
    bool write) {
  if (hooks_.acquire_read_write_lock) {
    return hooks_.acquire_read_write_lock(lock_name, lock_key, write);
  }
  if (store_ && store_->locks) {
    return acquire_lock_store_rw(store_, clock_, lock_name, lock_key, write);
  }
  if (write) {
    auto guard = std::make_shared<pcp::util::ReadWriteLock::WriteGuard>(
        pagination_lock_.write(lock_name + ":" + lock_key));
    return std::static_pointer_cast<void>(guard);
  }
  auto guard = std::make_shared<pcp::util::ReadWriteLock::ReadGuard>(
      pagination_lock_.read(lock_name + ":" + lock_key));
  return std::static_pointer_cast<void>(guard);
}

std::shared_ptr<void> PaginationHandler::acquire_multi_rw_lock(
    const std::vector<std::pair<std::string, std::string>>& lock_names,
    bool write) {
  if (hooks_.acquire_multi_read_write_lock) {
    return hooks_.acquire_multi_read_write_lock(lock_names, write);
  }
  if (store_ && store_->locks) {
    return acquire_lock_store_multi_rw(store_, clock_, lock_names, write);
  }
  std::vector<std::shared_ptr<void>> guards;
  guards.reserve(lock_names.size());
  for (const auto& [name, key] : lock_names) {
    guards.push_back(acquire_rw_lock(name, key, write));
  }
  return std::make_shared<std::vector<std::shared_ptr<void>>>(
      std::move(guards));
}

void PaginationHandler::dispatch_background(const std::string& desc,
                                            std::function<void()> task) {
  if (hooks_.run_background_process) {
    hooks_.run_background_process(desc, std::move(task));
    return;
  }
  auto fut = pcp::metrics::run_as_background_process_async(
      desc, server_name_, std::move(task));
  std::lock_guard<std::mutex> lock(bg_futures_mutex_);
  std::erase_if(bg_futures_, [](const std::future<void>& f) {
    return !f.valid() ||
           f.wait_for(std::chrono::seconds(0)) == std::future_status::ready;
  });
  bg_futures_.push_back(std::move(fut));
}

void PaginationHandler::purge_history_for_rooms_in_range(
    std::optional<std::int64_t> min_ms,
    std::optional<std::int64_t> max_ms) {
  if (!store_ || !store_->room || !store_->push_actions || !store_->stream) {
    return;
  }

  bool include_null = false;
  if (retention_default_max_lifetime_.has_value()) {
    include_null = true;
    if (min_ms.has_value() && *min_ms >= *retention_default_max_lifetime_) {
      include_null = false;
    }
    if (max_ms.has_value() && *max_ms < *retention_default_max_lifetime_) {
      include_null = false;
    }
  }

  pagination_logger()->infof(
      "[purge] Running retention purge job for %s < max_lifetime <= %s (include NULLs = %s)",
      min_ms.has_value() ? std::to_string(*min_ms).c_str() : "None",
      max_ms.has_value() ? std::to_string(*max_ms).c_str() : "None",
      include_null ? "True" : "False");

  const auto rooms = store_->room->get_rooms_for_retention_period_in_range(
      min_ms, max_ms, include_null);

  for (const auto& [room_id, retention_policy] : rooms) {
    pagination_logger()->infof(
        "[purge] Attempting to purge messages in room %s", room_id.c_str());

    if (!get_delete_tasks_by_room(room_id, /*only_active=*/true).empty()) {
      pagination_logger()->warningf(
          "[purge] not purging room %s for retention as there's an ongoing purge running for this room",
          room_id.c_str());
      continue;
    }

    std::optional<std::int64_t> max_lifetime_opt =
        retention_policy.max_lifetime.has_value() &&
                *retention_policy.max_lifetime > 0
            ? retention_policy.max_lifetime
            : retention_default_max_lifetime_;
    if (!max_lifetime_opt.has_value()) {
      continue;
    }

    std::int64_t max_lifetime = *max_lifetime_opt;

    // Ограничиваем эффективное время жизни допустимым диапазоном конфигурации:
    // сначала снизу (retention_allowed_lifetime_min), затем сверху (retention_allowed_lifetime_max).
    if (retention_allowed_lifetime_min_.has_value()) {
      max_lifetime =
          std::max(*retention_allowed_lifetime_min_, max_lifetime);
    }
    if (retention_allowed_lifetime_max_.has_value()) {
      max_lifetime =
          std::min(max_lifetime, *retention_allowed_lifetime_max_);
    }

    pagination_logger()->debugf(
        "[purge] max_lifetime for room %s: %lld",
        room_id.c_str(),
        static_cast<long long>(max_lifetime));

    const std::int64_t now_ms = clock_ != nullptr ? clock_->time_msec() : 0;
    const std::int64_t ts = now_ms - max_lifetime;

    const std::int64_t stream_ordering =
        store_->push_actions->find_first_stream_ordering_after_ts(ts);

    const auto event_info =
        store_->stream->get_room_event_before_stream_ordering(
            room_id, stream_ordering);
    if (!event_info.has_value()) {
      pagination_logger()->warningf(
          "[purge] purging events not possible: No event found (ts %lld => stream_ordering %lld)",
          static_cast<long long>(ts),
          static_cast<long long>(stream_ordering));
      continue;
    }

    const std::string token = "t" +
                              std::to_string(event_info->topological_ordering) +
                              "-" + std::to_string(event_info->stream_ordering);

    pagination_logger()->infof(
        "Starting purging events in room %s", room_id.c_str());

    auto alive = alive_;
    dispatch_background(
        std::string(PURGE_HISTORY_ACTION_NAME),
        [this, alive, room_id, token]() {
          if (!alive->load(std::memory_order_acquire)) {
            return;
          }
          (void)purge_history(room_id, token, /*delete_local_events=*/true);
        });
  }
}

std::string PaginationHandler::start_purge_history(const std::string& room_id,
                                                   const std::string& token,
                                                   bool delete_local_events) {
  if (!task_scheduler_) {
    throw pcp::api::SynapseError(500, "TaskScheduler is not configured");
  }

  const std::string purge_id = task_scheduler_->schedule_task(
      std::string(PURGE_HISTORY_ACTION_NAME),
      room_id,
      std::nullopt,
      pcp::Json{
          {"token", token},
          {"delete_local_events", delete_local_events},
      });

  pagination_logger()->infof("[purge] starting purge_id %s", purge_id.c_str());
  return purge_id;
}

pcp::util::TaskResult PaginationHandler::_purge_history(
    const pcp::util::ScheduledTask& task) {
  if (!task.resource_id.has_value() || !task.params.has_value() ||
      !task.params->is_object() || !task.params->contains("token") ||
      !task.params->contains("delete_local_events")) {
    return pcp::util::TaskResult{
        pcp::util::TaskStatus::FAILED,
        std::nullopt,
        std::string("Not enough parameters passed to _purge_history"),
    };
  }

  const auto err = purge_history(
      *task.resource_id,
      task.params->at("token").get<std::string>(),
      task.params->at("delete_local_events").get<bool>());
  if (err.has_value()) {
    return pcp::util::TaskResult{
        pcp::util::TaskStatus::FAILED, std::nullopt, err};
  }
  return pcp::util::TaskResult{
      pcp::util::TaskStatus::COMPLETE, std::nullopt, std::nullopt};
}

std::optional<std::string> PaginationHandler::purge_history(
    const std::string& room_id,
    const std::string& token,
    bool delete_local_events) {
  try {
    {
      auto lock_guard = acquire_rw_lock(
          std::string(PURGE_PAGINATION_LOCK_NAME), room_id, /*write=*/true);
      {
        std::lock_guard<std::mutex> lock(purges_mutex_);
        purges_in_progress_by_room_.insert(room_id);
      }
      struct PurgeCleanup {
        std::mutex& mu;
        std::set<std::string>& rooms;
        const std::string& rid;
        ~PurgeCleanup() {
          std::lock_guard<std::mutex> l(mu);
          rooms.erase(rid);
        }
      } cleanup{purges_mutex_, purges_in_progress_by_room_, room_id};

      detail::controllers_purge_history(
          storage_controllers_, room_id, token, delete_local_events);
    }
    pagination_logger()->info("[purge] complete");
    return std::nullopt;
  } catch (const std::exception& ex) {
    pagination_logger()->exception("[purge] failed");
    return std::string(ex.what());
  } catch (...) {
    pagination_logger()->exception("[purge] failed");
    return std::string("Unknown error during purge_history");
  }
}

std::optional<pcp::util::ScheduledTask> PaginationHandler::get_delete_task(
    const std::string& delete_id) {
  if (!task_scheduler_) {
    return std::nullopt;
  }
  return task_scheduler_->get_task(delete_id);
}

std::vector<pcp::util::ScheduledTask>
PaginationHandler::get_delete_tasks_by_room(const std::string& room_id,
                                            bool only_active) {
  if (!task_scheduler_) {
    return {};
  }

  std::vector<pcp::util::TaskStatus> statuses = {
      pcp::util::TaskStatus::ACTIVE};
  if (!only_active) {
    statuses.push_back(pcp::util::TaskStatus::COMPLETE);
    statuses.push_back(pcp::util::TaskStatus::FAILED);
  }

  return task_scheduler_->get_tasks(
      std::vector<std::string>{
          std::string(PURGE_ROOM_ACTION_NAME),
          std::string(SHUTDOWN_AND_PURGE_ROOM_ACTION_NAME),
      },
      room_id,
      statuses);
}

pcp::util::TaskResult PaginationHandler::_purge_room(
    const pcp::util::ScheduledTask& task) {
  if (!task.resource_id.has_value() || task.resource_id->empty()) {
    throw std::runtime_error("No room id passed to purge_room task");
  }
  bool force = false;
  if (task.params.has_value() && task.params->is_object()) {
    force = task.params->value("force", false);
  }
  purge_room(*task.resource_id, force);
  return pcp::util::TaskResult{
      pcp::util::TaskStatus::COMPLETE, std::nullopt, std::nullopt};
}

void PaginationHandler::purge_room(const std::string& room_id, bool force) {
  pagination_logger()->infof(
      "starting purge room_id=%s force=%s",
      room_id.c_str(),
      force ? "True" : "False");

  {
    auto lock_guard = acquire_multi_rw_lock(
        {
            {std::string(PURGE_PAGINATION_LOCK_NAME), room_id},
            {std::string(NEW_EVENT_DURING_PURGE_LOCK_NAME), room_id},
        },
        /*write=*/true);

    {
      std::lock_guard<std::mutex> lock(purges_mutex_);
      purges_in_progress_by_room_.insert(room_id);
    }
    struct PurgeCleanup {
      std::mutex& mu;
      std::set<std::string>& rooms;
      const std::string& rid;
      ~PurgeCleanup() {
        std::lock_guard<std::mutex> l(mu);
        rooms.erase(rid);
      }
    } cleanup{purges_mutex_, purges_in_progress_by_room_, room_id};

    // Сначала убеждаемся, что в комнате не осталось локальных участников.
    const bool joined =
        (store_ && store_->roommember)
            ? store_->roommember->is_host_joined(room_id, server_name_)
            : false;
    if (joined) {
      if (force) {
        pagination_logger()->infof(
            "force-purging room %s with some local users still joined",
            room_id.c_str());
      } else {
        throw pcp::api::SynapseError(400, "Users are still joined to this room");
      }
    }

    detail::controllers_purge_room(storage_controllers_, room_id);
  }

  pagination_logger()->infof("purge complete for room_id %s", room_id.c_str());
}

GetMessagesResult PaginationHandler::get_messages(
    const pcp::types::Requester& requester,
    const std::string& room_id,
    const pcp::types::PaginationConfig& pagin_config,
    bool as_client_event,
    const pcp::api::Filter* event_filter,
    bool use_admin_priviledge) {
  return get_messages(
      requester,
      room_id,
      pcp::streams::PaginationConfig::from_types(pagin_config),
      as_client_event,
      event_filter,
      use_admin_priviledge);
}

GetMessagesResult PaginationHandler::get_messages(
    const pcp::types::Requester& requester,
    const std::string& room_id,
    const pcp::streams::PaginationConfig& pagin_config,
    bool as_client_event,
    const pcp::api::Filter* event_filter,
    bool use_admin_priviledge) {
  (void)as_client_event;
  auto trace_scope =
      pcp::logging::start_active_span("PaginationHandler.get_messages");

  if (use_admin_priviledge) {
    assert_user_is_admin(requester);
  }

  if (!store_ || !store_->stream) {
    throw pcp::api::SynapseError(500, "StreamWorkerStore is not configured");
  }

  const std::string user_id = requester.user().to_string();

  pcp::types::StreamToken from_token;
  if (pagin_config.from_token.has_value()) {
    from_token = *pagin_config.from_token;
  } else if (pagin_config.direction == pcp::api::Direction::FORWARDS) {
    if (event_sources_) {
      from_token = event_sources_->get_start_token_for_pagination(room_id);
    } else {
      from_token = pcp::types::StreamToken::START();
    }
  } else {
    if (event_sources_) {
      from_token = event_sources_->get_current_token_for_pagination(room_id);
    } else {
      const auto room_tok =
          store_->stream->get_current_room_stream_token_for_room_id(room_id);
      from_token = pcp::types::StreamToken::START().copy_and_replace(
          pcp::types::StreamKeyType::ROOM, room_tok);
    }
    if (!from_token.room_key.topological.has_value()) {
      throw std::logic_error(
          "Expected historic topological room_key from get_current_token_for_pagination");
    }
  }

  const auto room_token = from_token.room_key;

  std::optional<std::string> membership;
  std::optional<std::string> member_event_id;
  if (!use_admin_priviledge) {
    if (!auth_) {
      throw pcp::api::SynapseError(500, "BaseAuth is not configured");
    }
    const auto res = auth_->check_user_in_room_or_world_readable(
        room_id, to_auth_requester(requester), /*allow_departed_users=*/true);
    membership = res.first;
    member_event_id = res.second;
  }

  std::int64_t curr_topo = 0;
  if (pagin_config.direction == pcp::api::Direction::BACKWARDS) {
    if (room_token.topological.has_value() && *room_token.topological != 0) {
      curr_topo = *room_token.topological;
    } else {
      curr_topo = store_->stream->get_current_topological_token(
          room_id, room_token.stream);
    }
  }

  // Если пользователь покинул комнату, ограничиваем стартовый токен точкой выхода,
  // чтобы не вычитывать лишние события из БД.
  if (pagin_config.direction == pcp::api::Direction::BACKWARDS &&
      !use_admin_priviledge &&
      membership.has_value() &&
      *membership == pcp::api::Membership::LEAVE) {
    if (!member_event_id.has_value()) {
      throw std::logic_error(
          "Expected member_event_id for departed user with LEAVE membership");
    }
    const auto leave_token =
        store_->stream->get_topological_token_for_event(*member_event_id);
    if (!leave_token.topological.has_value()) {
      throw std::logic_error(
          "Expected topological token from get_topological_token_for_event");
    }

    if (*leave_token.topological < curr_topo) {
      from_token = from_token.copy_and_replace(
          pcp::types::StreamKeyType::ROOM, leave_token);
    }
  }

  std::optional<pcp::types::RoomStreamToken> to_room_key;
  if (pagin_config.to_token.has_value()) {
    to_room_key = pagin_config.to_token->room_key;
  }

  auto page = store_->stream->paginate_room_events_by_topological_ordering(
      room_id,
      from_token.room_key,
      to_room_key,
      pagin_config.direction,
      pagin_config.limit,
      event_filter);

  if (pagin_config.direction == pcp::api::Direction::BACKWARDS) {
    // Собираем уникальные глубины событий по возрастанию для поиска разрывов истории.
    std::set<std::int64_t> sorted_event_depths;
    for (const auto& ev : page.events) {
      if (ev) {
        sorted_event_depths.insert(ev->depth());
      }
    }

    bool found_big_gap = false;
    std::int64_t number_of_gaps = 0;
    std::int64_t previous_event_depth =
        !sorted_event_depths.empty() ? *sorted_event_depths.begin() : 0;

    for (const std::int64_t event_depth : sorted_event_depths) {
      const std::int64_t depth_gap =
          std::abs(event_depth - previous_event_depth);
      if (depth_gap > 1) {
        ++number_of_gaps;
      }
      if (depth_gap > 2) {
        found_big_gap = true;
        break;
      }
      previous_event_depth = event_depth;
    }

    const bool missing_too_many_events =
        number_of_gaps > BACKFILL_BECAUSE_TOO_MANY_GAPS_THRESHOLD;
    const bool not_enough_events_to_fill_response =
        static_cast<std::int64_t>(page.events.size()) < pagin_config.limit;

    if (hooks_.maybe_backfill) {
      if (found_big_gap || missing_too_many_events ||
          not_enough_events_to_fill_response) {
        const bool did_backfill =
            hooks_.maybe_backfill(room_id, curr_topo, pagin_config.limit);
        if (did_backfill) {
          page = store_->stream->paginate_room_events_by_topological_ordering(
              room_id,
              from_token.room_key,
              to_room_key,
              pagin_config.direction,
              pagin_config.limit,
              event_filter);
        }
      } else {
        auto backfill_fn = hooks_.maybe_backfill;
        const std::int64_t limit_copy = pagin_config.limit;
        dispatch_background(
            "maybe_backfill_in_the_background",
            [backfill_fn = std::move(backfill_fn),
             room_id,
             curr_topo,
             limit_copy]() {
              (void)backfill_fn(room_id, curr_topo, limit_copy);
            });
      }
    }
  }

  const pcp::types::StreamToken next_token =
      from_token.copy_and_replace(pcp::types::StreamKeyType::ROOM, page.next_token);

  // Если событий нет и страница не ограничена лимитом — достигнут край истории,
  // end_token не возвращается.
  if (!page.limited && page.events.empty()) {
    return GetMessagesResult{
        /*messages_chunk=*/{},
        /*bundled_aggregations=*/{},
        /*state=*/std::nullopt,
        /*start_token=*/from_token,
        /*end_token=*/std::nullopt,
    };
  }

  std::vector<pcp::events::EventPtr> events = std::move(page.events);
  if (event_filter != nullptr) {
    events = apply_event_filter(*event_filter, events);
  }

  std::vector<pcp::events::FilteredEvent> filtered_events;
  if (!use_admin_priviledge) {
    auto vis_storage = visibility_storage_;
    if (!vis_storage) {
      vis_storage = detail::make_datastore_visibility_storage(
          store_, storage_controllers_, clock_);
    }
    const auto vis_filtered = pcp::filter_and_transform_events_for_client(
        *vis_storage,
        user_id,
        events,
        /*is_peeking=*/!member_event_id.has_value());
    filtered_events = to_events_filtered_events(vis_filtered);
  } else {
    filtered_events.reserve(events.size());
    for (const auto& ev : events) {
      filtered_events.push_back(pcp::events::FilteredEvent::admin_override(ev));
    }
  }

  // Если после фильтрации событий не осталось, возвращаем пустой chunk,
  // но сохраняем end_token для продолжения пагинации клиентом.
  if (filtered_events.empty()) {
    return GetMessagesResult{
        /*messages_chunk=*/{},
        /*bundled_aggregations=*/{},
        /*state=*/std::nullopt,
        /*start_token=*/from_token,
        /*end_token=*/next_token,
    };
  }

  std::optional<std::vector<pcp::events::EventPtr>> state;
  if (event_filter != nullptr && event_filter->lazy_load_members() &&
      !filtered_events.empty()) {
    std::vector<pcp::types::StateFilter::TypeStateKeyPair> member_types;
    member_types.reserve(filtered_events.size());
    for (const auto& fe : filtered_events) {
      if (fe.event) {
        member_types.emplace_back(
            std::string(pcp::api::EventTypes::Member), fe.event->sender());
      }
    }

    const auto state_filter = pcp::types::StateFilter::from_types(member_types);
    const auto state_ids = detail::controllers_get_state_ids_for_event(
        storage_controllers_,
        filtered_events.front().event->event_id(),
        state_filter);

    if (!state_ids.empty() && store_->events_worker) {
      std::vector<std::string> ids;
      ids.reserve(state_ids.size());
      for (const auto& [_, eid] : state_ids) {
        ids.push_back(eid);
      }
      const auto state_dict = store_->events_worker->get_events(ids);
      std::vector<pcp::events::EventPtr> state_list;
      state_list.reserve(state_dict.size());
      for (const auto& [_, ev] : state_dict) {
        if (ev) {
          state_list.push_back(ev);
        }
      }
      state = std::move(state_list);
    }
  }

  pcp::events::BundledAggregationsMap aggregations;
  if (hooks_.get_bundled_aggregations) {
    aggregations = hooks_.get_bundled_aggregations(filtered_events, user_id);
  } else {
    aggregations = detail::compute_bundled_aggregations_from_store(
        store_, filtered_events, user_id);
  }

  return GetMessagesResult{
      /*messages_chunk=*/std::move(filtered_events),
      /*bundled_aggregations=*/std::move(aggregations),
      /*state=*/std::move(state),
      /*start_token=*/from_token,
      /*end_token=*/next_token,
  };
}

pcp::util::TaskResult PaginationHandler::_shutdown_and_purge_room(
    const pcp::util::ScheduledTask& task) {
  if (!task.resource_id.has_value() || !task.params.has_value() ||
      !task.params->is_object()) {
    throw std::runtime_error(
        "No room id and/or no parameters passed to shutdown_and_purge_room task");
  }

  const std::string& room_id = *task.resource_id;
  const auto params = pcp::types::ShutdownRoomParams::from_json(*task.params);

  auto update_result = [this, task_id = task.id](const pcp::Json& result) {
    if (task_scheduler_) {
      (void)task_scheduler_->update_task(
          task_id, std::nullopt, std::nullopt, std::optional<pcp::Json>(result), std::nullopt);
    }
  };

  std::optional<pcp::types::ShutdownRoomResponse> existing_result;
  if (task.result.has_value() && task.result->is_object()) {
    existing_result = pcp::types::ShutdownRoomResponse::from_json(*task.result);
  }

  if (!hooks_.shutdown_room) {
    throw std::runtime_error(
        "RoomShutdownHandler hook is not configured for shutdown_and_purge_room");
  }

  const auto shutdown_result = hooks_.shutdown_room(
      room_id, params, existing_result, std::move(update_result));

  if (params.purge) {
    purge_room(room_id, params.force_purge);
  }

  return pcp::util::TaskResult{
      pcp::util::TaskStatus::COMPLETE,
      shutdown_result.to_json(),
      std::nullopt,
  };
}

std::string PaginationHandler::start_shutdown_and_purge_room(
    const std::string& room_id,
    const pcp::types::ShutdownRoomParams& shutdown_params) {
  if (!get_delete_tasks_by_room(room_id, /*only_active=*/true).empty()) {
    throw pcp::api::SynapseError(400, "Purge already in progress for " + room_id);
  }

  // Дублируем проверку принадлежности пользователя нашему серверу,
  // чтобы вернуть ошибку синхронно в HTTP-ответе.
  if (shutdown_params.new_room_user_id.has_value()) {
    if (!is_mine_id(*shutdown_params.new_room_user_id)) {
      throw pcp::api::SynapseError(
          400, "User must be our own: " + *shutdown_params.new_room_user_id);
    }
  }

  if (!task_scheduler_) {
    throw pcp::api::SynapseError(500, "TaskScheduler is not configured");
  }

  const std::string delete_id = task_scheduler_->schedule_task(
      std::string(SHUTDOWN_AND_PURGE_ROOM_ACTION_NAME),
      room_id,
      std::nullopt,
      shutdown_params.to_json());

  pagination_logger()->infof(
      "starting shutdown room_id %s with delete_id %s",
      room_id.c_str(),
      delete_id.c_str());

  return delete_id;
}

// ============================================================================
// 4. DelayedEventsHandler (MSC4140 — synapse/handlers/delayed_events.py)
// ============================================================================

DelayedEventsHandler::DelayedEventsHandler(DelayedEventsHandlerDeps deps)
    : config_(deps.config),
      clock_(deps.clock),
      store_(std::move(deps.store)),
      storage_controllers_(std::move(deps.storage_controllers)),
      auth_(std::move(deps.auth)),
      event_auth_handler_(std::move(deps.event_auth_handler)),
      event_creation_handler_(deps.event_creation_handler),
      spam_checker_module_callbacks_(
          std::move(deps.spam_checker_module_callbacks)),
      request_ratelimiter_(std::move(deps.request_ratelimiter)),
      server_name_(std::move(deps.server_name)),
      hooks_(std::move(deps.hooks)),
      hs_(deps.hs),
      alive_(std::make_shared<std::atomic<bool>>(true)) {
  if (config_ != nullptr && server_name_.empty()) {
    server_name_ = config_->server.server_name;
  }

  pcp::api::RatelimitStoreInterface* rl_store = deps.ratelimit_store;
  if (rl_store == nullptr && store_) {
    owned_ratelimit_store_ =
        std::make_unique<DataStoreRatelimitStoreAdapter>(store_);
    rl_store = owned_ratelimit_store_.get();
  }

  if (clock_ != nullptr && config_ != nullptr) {
    delayed_event_mgmt_ratelimiter_ = std::make_unique<pcp::api::Ratelimiter>(
        rl_store,
        *clock_,
        config_->ratelimiting.rc_delayed_event_mgmt,
        deps.ratelimit_callbacks);
  }

  is_master_ = (config_ == nullptr) || !config_->worker.worker_app.has_value();

  if (is_master_) {
    // На главном процессе загружаем просроченные отложенные события из БД при старте
    // с reprocess_events=true, чтобы не потерять события после аварийного останова.
    auto alive = alive_;
    dispatch_background("_schedule_db_events", [this, alive]() {
      try {
        if (!alive->load(std::memory_order_acquire)) {
          std::lock_guard<std::mutex> lk(init_mutex_);
          initialized_from_db_ = true;
          init_cv_.notify_all();
          return;
        }
        if (store_ && store_->msc.delayed_events) {
          const auto [events, next_send_ts] =
              store_->msc.delayed_events->process_timeout_delayed_events(
                  _get_current_ts(), /*reprocess_events=*/true);

          if (next_send_ts.has_value()) {
            _schedule_next_at(*next_send_ts);
          }

          if (!events.empty()) {
            dispatch_background(
                "_send_events",
                [this, alive, events = std::move(events)]() {
                  if (!alive->load(std::memory_order_acquire)) {
                    return;
                  }
                  _send_events(events);
                });
          }
        }
        {
          std::lock_guard<std::mutex> lk(init_mutex_);
          initialized_from_db_ = true;
        }
        init_cv_.notify_all();
      } catch (...) {
        {
          std::lock_guard<std::mutex> lk(init_mutex_);
          init_exception_ = std::current_exception();
          initialized_from_db_ = true;
        }
        init_cv_.notify_all();
      }
    });
  } else {
    std::lock_guard<std::mutex> lk(init_mutex_);
    initialized_from_db_ = true;
  }
}

DelayedEventsHandler::~DelayedEventsHandler() {
  shutdown();
}

void DelayedEventsHandler::shutdown() {
  if (alive_) {
    alive_->store(false, std::memory_order_release);
  }

  {
    std::lock_guard<std::mutex> lock(schedule_mutex_);
    if (next_delayed_event_call_) {
      if (clock_ != nullptr) {
        clock_->cancel_call_later(next_delayed_event_call_, /*ignore_errs=*/true);
      } else {
        try {
          next_delayed_event_call_->cancel();
        } catch (...) {
        }
      }
      next_delayed_event_call_.reset();
    }
  }

  std::vector<std::future<void>> pending;
  {
    std::lock_guard<std::mutex> lock(bg_futures_mutex_);
    pending = std::move(bg_futures_);
  }
  for (auto& fut : pending) {
    if (fut.valid()) {
      try {
        fut.get();
      } catch (...) {
      }
    }
  }
}

void DelayedEventsHandler::wait_initialized_from_db() {
  std::unique_lock<std::mutex> lk(init_mutex_);
  init_cv_.wait(lk, [this]() { return initialized_from_db_; });
  if (init_exception_) {
    std::rethrow_exception(init_exception_);
  }
}

void DelayedEventsHandler::dispatch_background(const std::string& desc,
                                               std::function<void()> task) {
  if (hooks_.run_background_process) {
    hooks_.run_background_process(desc, std::move(task));
    return;
  }
  auto fut = pcp::metrics::run_as_background_process_async(
      desc, server_name_, std::move(task));
  std::lock_guard<std::mutex> lock(bg_futures_mutex_);
  std::erase_if(bg_futures_, [](const std::future<void>& f) {
    return !f.valid() ||
           f.wait_for(std::chrono::seconds(0)) == std::future_status::ready;
  });
  bg_futures_.push_back(std::move(fut));
}

std::string DelayedEventsHandler::add(
    const pcp::types::Requester& requester,
    const std::string& room_id,
    const std::string& event_type,
    const std::optional<std::string>& state_key,
    std::optional<std::int64_t> origin_server_ts,
    const pcp::Json& content,
    pcp::util::Duration delay,
    std::optional<std::int64_t> sticky_duration_ms) {
  if (request_ratelimiter_) {
    request_ratelimiter_->ratelimit(to_ratelimit_requester(requester));
  }

  if (config_ != nullptr &&
      delay > config_->server.max_event_delay_duration) {
    const std::int64_t requested_delay = delay.as_millis();
    const std::int64_t max_delay =
        config_->server.max_event_delay_duration.as_millis();
    throw pcp::api::SynapseError(
        400,
        "The requested delay (" + std::to_string(requested_delay) +
            "ms) exceeds the allowed maximum (" + std::to_string(max_delay) +
            "ms)",
        pcp::api::Codes::DELAY_TOO_LARGE);
  }

  if (!store_ || !store_->room || !store_->msc.delayed_events) {
    throw pcp::api::SynapseError(500, "DelayedEventsStore is not configured");
  }

  const auto room_version = store_->room->get_room_version(room_id);
  const std::string requester_user_str = requester.user().to_string();

  pcp::Json builder_dict{
      {"type", event_type},
      {"content", content},
      {"room_id", room_id},
      {"sender", requester_user_str},
  };
  if (state_key.has_value()) {
    builder_dict["state_key"] = *state_key;
  }

  if (hooks_.validate_builder) {
    hooks_.validate_builder(room_version, builder_dict);
  } else if (event_creation_handler_ != nullptr) {
    detail::event_creation_validate_builder_from_dict(
        *event_creation_handler_, room_version, builder_dict);
  } else {
    pcp::events::EventBuilder builder(
        nullptr,
        nullptr,
        nullptr,
        clock_,
        server_name_,
        pcp::crypto::SigningKey{},
        room_version,
        room_id,
        event_type,
        requester_user_str,
        content,
        pcp::Json::object(),
        std::nullopt,
        state_key);
    pcp::events::EventValidator{}.validate_builder(builder);
  }

  // MSC4140: не сохраняем отложенные события, которые не могут быть отправлены
  // сейчас (кроме изменения собственного членства пользователя).
  const bool is_self_membership =
      event_type == pcp::api::EventTypes::Member && state_key.has_value() &&
      *state_key == requester_user_str;

  if (!is_self_membership) {
    pcp::events::EventPtr created_event;
    if (hooks_.create_event) {
      auto [ev, _ctx] = hooks_.create_event(requester, builder_dict);
      created_event = std::move(ev);
    } else if (event_creation_handler_ != nullptr) {
      auto [ev, _ctx] = detail::event_creation_create_event(
          *event_creation_handler_, requester, builder_dict);
      created_event = std::move(ev);
    }
    if (created_event && event_auth_handler_) {
      event_auth_handler_->check_auth_rules_from_context(*created_event);
    }
  }

  const auto creation_ts = _get_current_ts();
  const std::int64_t limit =
      config_ != nullptr ? config_->server.max_delayed_events_per_user : 100;

  const auto [delay_id, next_send_ts] =
      store_->msc.delayed_events->add_delayed_event(
          requester.user().localpart,
          requester.device_id,
          creation_ts,
          room_id,
          event_type,
          state_key,
          origin_server_ts,
          content,
          delay,
          sticky_duration_ms,
          limit);

  if (!is_master_) {
    if (hooks_.repl_added_client) {
      (void)hooks_.repl_added_client(
          next_send_ts, std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME));
    }
  } else if (_next_send_ts_changed(next_send_ts)) {
    _schedule_next_at(next_send_ts);
  }

  return delay_id;
}

void DelayedEventsHandler::on_added(std::int64_t next_send_ts) {
  if (_next_send_ts_changed(next_send_ts)) {
    _schedule_next_at(next_send_ts);
  }
}

void DelayedEventsHandler::cancel(const pcp::types::Requester& requester,
                                  const std::string& delay_id) {
  if (!is_master_) {
    throw std::logic_error(
        "DelayedEventsHandler::cancel may only be called on master");
  }
  if (delayed_event_mgmt_ratelimiter_) {
    delayed_event_mgmt_ratelimiter_->ratelimit(
        to_ratelimit_requester(requester));
  }
  wait_initialized_from_db();

  const auto next_send_ts = store_->msc.delayed_events->cancel_delayed_event(
      delay_id, requester.user().localpart);

  if (_next_send_ts_changed(next_send_ts)) {
    _schedule_next_at_or_none(next_send_ts);
  }
}

void DelayedEventsHandler::cancel_all_for_user(
    const std::string& user_localpart) {
  if (!is_master_) {
    if (hooks_.repl_cancel_all_for_user_client) {
      (void)hooks_.repl_cancel_all_for_user_client(
          user_localpart, std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME));
    }
    return;
  }

  wait_initialized_from_db();

  const auto next_send_ts =
      store_->msc.delayed_events->cancel_delayed_events_for_user(
          user_localpart);

  if (_next_send_ts_changed(next_send_ts)) {
    _schedule_next_at_or_none(next_send_ts);
  }
}

void DelayedEventsHandler::restart(const pcp::types::Requester& requester,
                                   const std::string& delay_id) {
  if (delayed_event_mgmt_ratelimiter_) {
    delayed_event_mgmt_ratelimiter_->ratelimit(
        to_ratelimit_requester(requester));
  }

  const auto next_send_ts = store_->msc.delayed_events->restart_delayed_event(
      delay_id, requester.user().localpart, _get_current_ts());

  // Только главный процесс отвечает за планирование отправки отложенных событий.
  if (is_master_ && _next_send_ts_changed(next_send_ts)) {
    _schedule_next_at(next_send_ts);
  }
}

void DelayedEventsHandler::send(const pcp::types::Requester& requester,
                                const std::string& delay_id) {
  if (!is_master_) {
    throw std::logic_error(
        "DelayedEventsHandler::send may only be called on master");
  }
  if (delayed_event_mgmt_ratelimiter_) {
    delayed_event_mgmt_ratelimiter_->ratelimit(
        to_ratelimit_requester(requester));
  }
  wait_initialized_from_db();

  const auto [event, next_send_ts] =
      store_->msc.delayed_events->process_target_delayed_event(
          delay_id, requester.user().localpart);

  if (_next_send_ts_changed(next_send_ts)) {
    _schedule_next_at_or_none(next_send_ts);
  }

  _send_event(event);
}

void DelayedEventsHandler::_send_on_timeout() {
  {
    std::lock_guard<std::mutex> lock(schedule_mutex_);
    next_delayed_event_call_.reset();
  }

  if (!store_ || !store_->msc.delayed_events) {
    return;
  }

  const auto [events, next_send_ts] =
      store_->msc.delayed_events->process_timeout_delayed_events(
          _get_current_ts());

  if (next_send_ts.has_value()) {
    _schedule_next_at(*next_send_ts);
  }

  _send_events(events);
}

void DelayedEventsHandler::_send_events(
    const std::vector<pcp::storage::main::DelayedEventDetails>& events) {
  using StateTuple = std::tuple<std::string, std::string, std::string>;
  std::set<StateTuple> sent_state;

  for (const auto& event : events) {
    std::optional<StateTuple> state_info;
    if (event.state_key.has_value()) {
      state_info = std::make_tuple(
          event.room_id.to_string(), event.type, *event.state_key);
      if (sent_state.contains(*state_info)) {
        continue;
      }
    }

    try {
      _send_event(event);
      if (state_info.has_value()) {
        sent_state.insert(*state_info);
      }
    } catch (...) {
      delayed_events_logger()->exception("Failed to send delayed event");
    }

    if (store_ && store_->msc.delayed_events) {
      for (const auto& [rid, etype, skey] : sent_state) {
        store_->msc.delayed_events->delete_processed_delayed_state_events(
            rid, etype, skey);
      }
    }
  }
}

void DelayedEventsHandler::_schedule_next_at_or_none(
    std::optional<pcp::storage::main::Timestamp> next_send_ts) {
  if (next_send_ts.has_value()) {
    _schedule_next_at(*next_send_ts);
    return;
  }

  std::lock_guard<std::mutex> lock(schedule_mutex_);
  if (next_delayed_event_call_) {
    if (clock_ != nullptr) {
      clock_->cancel_call_later(next_delayed_event_call_, /*ignore_errs=*/true);
    } else {
      try {
        next_delayed_event_call_->cancel();
      } catch (...) {
      }
    }
    next_delayed_event_call_.reset();
  }
}

void DelayedEventsHandler::_schedule_next_at(
    pcp::storage::main::Timestamp next_send_ts) {
  if (clock_ == nullptr) {
    return;
  }

  const std::int64_t delay_ms =
      std::max<std::int64_t>(next_send_ts - _get_current_ts(), 0);
  const auto delay_duration = pcp::util::Duration::from_milliseconds(delay_ms);

  std::lock_guard<std::mutex> lock(schedule_mutex_);
  if (!next_delayed_event_call_ || !next_delayed_event_call_->active()) {
    auto alive = alive_;
    next_delayed_event_call_ = clock_->call_later(
        delay_duration.as_secs(),
        [this, alive]() {
          if (!alive->load(std::memory_order_acquire)) {
            return;
          }
          dispatch_background("_send_on_timeout", [this, alive]() {
            if (!alive->load(std::memory_order_acquire)) {
              return;
            }
            _send_on_timeout();
          });
        });
  } else {
    next_delayed_event_call_->reset(delay_duration.as_secs());
  }
}

pcp::storage::main::DelayedEventResponse DelayedEventsHandler::get_for_user(
    const pcp::types::Requester& requester,
    const std::string& delay_id) {
  if (delayed_event_mgmt_ratelimiter_) {
    delayed_event_mgmt_ratelimiter_->ratelimit(
        to_ratelimit_requester(requester));
  }
  return store_->msc.delayed_events->get_delayed_event_for_user(
      delay_id, requester.user().localpart);
}

std::vector<pcp::storage::main::DelayedEventResponseLegacyCompat>
DelayedEventsHandler::get_all_for_user(
    const pcp::types::Requester& requester) {
  if (delayed_event_mgmt_ratelimiter_) {
    delayed_event_mgmt_ratelimiter_->ratelimit(
        to_ratelimit_requester(requester));
  }
  return store_->msc.delayed_events->get_all_delayed_events_for_user(
      requester.user().localpart);
}

void DelayedEventsHandler::_send_event(
    const pcp::storage::main::DelayedEventDetails& event,
    const std::optional<std::string>& txn_id) {
  const std::string domain =
      config_ != nullptr ? config_->server.server_name : server_name_;
  const pcp::types::UserID user_id(event.user_localpart, domain);
  const std::string user_id_str = user_id.to_string();
  const std::string room_id_str = event.room_id.to_string();

  const bool is_guest = (store_ && store_->registration)
                            ? store_->registration->is_guest(user_id_str)
                            : false;

  const auto requester = pcp::types::create_requester(
      user_id,
      /*access_token_id=*/std::nullopt,
      is_guest,
      /*scope=*/{},
      /*shadow_banned=*/false,
      event.device_id);

  // Гарантируем удаление обработанного отложенного события из БД в блоке finally.
  struct DeleteGuard {
    std::shared_ptr<pcp::storage::main::DataStore> store;
    std::string delay_id;
    ~DeleteGuard() {
      if (store && store->msc.delayed_events) {
        try {
          store->msc.delayed_events->delete_processed_delayed_event(delay_id);
        } catch (...) {
          delayed_events_logger()->exception(
              "Failed to delete processed delayed event");
        }
      }
    }
  } delete_guard{store_, event.delay_id};

  std::string event_id;
  try {
    if (event.state_key.has_value()) {
      bool is_requester_admin = false;
      if (auth_) {
        is_requester_admin = auth_->is_server_admin(to_auth_requester(requester));
      } else if (store_ && store_->registration) {
        is_requester_admin = store_->registration->is_server_admin(user_id_str);
      }

      if (!is_requester_admin && spam_checker_module_callbacks_) {
        const auto spam_check = detail::spam_checker_user_may_send_state_event(
            spam_checker_module_callbacks_,
            user_id_str,
            room_id_str,
            event.type,
            *event.state_key,
            event.content);
        if (spam_check.is_spam) {
          throw pcp::api::SynapseError(
              403,
              "You are not permitted to send the state event",
              spam_check.errcode,
              spam_check.additional_fields);
        }
      }
    }

    if (event.state_key.has_value() &&
        event.type == pcp::api::EventTypes::Member) {
      if (!event.content.is_object() ||
          !event.content.contains("membership") ||
          !event.content.at("membership").is_string()) {
        throw std::logic_error(
            "Delayed m.room.member event is missing string membership");
      }
      const std::string membership =
          event.content.at("membership").get<std::string>();
      if (!hooks_.update_membership) {
        throw pcp::api::SynapseError(
            500, "RoomMemberHandler::update_membership hook is not configured");
      }
      const auto [member_event_id, _stream_id] = hooks_.update_membership(
          requester,
          pcp::types::UserID::from_string(*event.state_key),
          room_id_str,
          membership,
          event.content,
          event.origin_server_ts,
          event.delay_id);
      event_id = member_event_id;
    } else {
      pcp::Json event_dict{
          {"type", event.type},
          {"content", event.content},
          {"room_id", room_id_str},
          {"sender", user_id_str},
      };

      if (event.origin_server_ts.has_value()) {
        event_dict["origin_server_ts"] = *event.origin_server_ts;
      }
      if (event.state_key.has_value()) {
        event_dict["state_key"] = *event.state_key;
      }
      if (event.sticky_duration_ms.has_value()) {
        pcp::api::StickyEventField sticky{*event.sticky_duration_ms};
        event_dict[std::string(pcp::api::StickyEvent::EVENT_FIELD_NAME)] =
            sticky.to_json();
      }

      if (hooks_.create_and_send_nonmember_event) {
        const auto [sent_event, _stream_id] =
            hooks_.create_and_send_nonmember_event(
                requester, event_dict, txn_id, event.delay_id);
        if (sent_event) {
          event_id = sent_event->event_id();
        }
      } else if (event_creation_handler_ != nullptr) {
        const auto [sent_event, _stream_id] =
            detail::event_creation_create_and_send_nonmember_event(
                *event_creation_handler_,
                requester,
                event_dict,
                txn_id,
                event.delay_id);
        if (sent_event) {
          event_id = sent_event->event_id();
        }
      } else {
        throw pcp::api::SynapseError(
            500, "EventCreationHandler is not configured for DelayedEventsHandler");
      }
    }
  } catch (const pcp::api::ShadowBanError&) {
    event_id = generate_fake_event_id();
  }

  pcp::logging::set_tag("event_id", event_id);
}

pcp::storage::main::Timestamp DelayedEventsHandler::_get_current_ts() const {
  return clock_ != nullptr ? clock_->time_msec() : 0;
}

bool DelayedEventsHandler::_next_send_ts_changed(
    std::optional<pcp::storage::main::Timestamp> next_send_ts) const {
  std::lock_guard<std::mutex> lock(schedule_mutex_);
  std::optional<pcp::storage::main::Timestamp> cached_next_send_ts;
  if (next_delayed_event_call_ && next_delayed_event_call_->active()) {
    cached_next_send_ts = static_cast<pcp::storage::main::Timestamp>(
        next_delayed_event_call_->get_time() * 1000.0);
  }
  return next_send_ts != cached_next_send_ts;
}

}  // namespace pcp::handlers
