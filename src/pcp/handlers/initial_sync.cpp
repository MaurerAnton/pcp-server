// Реализация обработчика начальной синхронизации (InitialSyncHandler) и
// внутреннего моста доступа к StateStorageController / StateStore /
// StateDeltasStore / VisibilityStorage для SyncHandler.
//
// ВАЖНО: эта единица трансляции включает controllers.hpp и main/state.hpp и
// НИКОГДА не включает main/stream.hpp (во избежание конфликта объявлений
// filter_results_by_stream с разными спецификаторами noexcept).
//
// Полный перевод synapse/handlers/initial_sync.py (541 строка)
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/handlers/initial_sync.hpp"
#include "pcp/handlers/sync.hpp"

#include "pcp/logging/context.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/storage/controllers/controllers.hpp"
#include "pcp/storage/databases/main/account_data.hpp"
#include "pcp/storage/databases/main/admin_misc_stores.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/profile_filtering_tags.hpp"
#include "pcp/storage/databases/main/receipts_presence.hpp"
#include "pcp/storage/databases/main/registration.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/storage/databases/main/state.hpp"
#include "pcp/storage/databases/main/user_directory.hpp"
#include "pcp/util/async_helpers.hpp"
#include "pcp/visibility.hpp"

#include <exception>
#include <future>
#include <map>
#include <numeric>
#include <set>
#include <stdexcept>
#include <tuple>
#include <unordered_map>
#include <unordered_set>

namespace pcp::handlers {

namespace {

std::shared_ptr<pcp::logging::Logger> initial_sync_logger() {
  return pcp::logging::get_logger("synapse.handlers.initial_sync");
}

void hash_combine_local(std::size_t& seed, std::size_t value) noexcept {
  seed ^= value + 0x9e3779b97f4a7c15ULL + (seed << 6U) + (seed >> 2U);
}

// Преобразует pcp::types::Requester в pcp::api::AuthRequester для вызова BaseAuth.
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

// Преобразует результат фильтрации видимости pcp::FilteredEvent в
// pcp::events::FilteredEvent для EventClientSerializer.
std::vector<pcp::events::FilteredEvent> to_events_filtered_list(
    std::vector<pcp::FilteredEvent>&& src) {
  std::vector<pcp::events::FilteredEvent> out;
  out.reserve(src.size());
  for (auto& item : src) {
    out.emplace_back(std::move(item.event), std::move(item.membership));
  }
  return out;
}

// Преобразует карту тегов комнаты (tag -> content JSON) в JSON-объект.
pcp::Json room_tags_to_json(const std::map<std::string, pcp::Json>& tags) {
  pcp::Json obj = pcp::Json::object();
  for (const auto& [tag_name, tag_content] : tags) {
    obj[tag_name] = tag_content;
  }
  return obj;
}

// Формирует список pcp::events::FilteredEvent::state(...) из карты состояния комнаты.
std::vector<pcp::events::FilteredEvent> state_map_to_filtered_events(
    const pcp::types::StateMap<pcp::events::EventPtr>& state_map) {
  std::vector<pcp::events::FilteredEvent> out;
  out.reserve(state_map.size());
  for (const auto& [_, event] : state_map) {
    if (event != nullptr && event->is_state()) {
      out.push_back(pcp::events::FilteredEvent::state(event));
    }
  }
  return out;
}

// Адаптер DataStore + StorageControllers к интерфейсу pcp::VisibilityStorage.
class HandlerVisibilityStorage final : public pcp::VisibilityStorage {
 public:
  HandlerVisibilityStorage(
      std::shared_ptr<pcp::storage::main::DataStore> store,
      std::shared_ptr<pcp::storage::controllers::StorageControllers> controllers,
      std::shared_ptr<pcp::util::Clock> clock)
      : store_(std::move(store)),
        controllers_(std::move(controllers)),
        clock_(std::move(clock)) {
    if (!clock_) {
      const std::string sname =
          store_ ? store_->server_name() : std::string("localhost");
      clock_ = std::make_shared<pcp::util::SystemClock>(sname);
    }
  }

  [[nodiscard]] const pcp::util::Clock& clock() const override {
    return *clock_;
  }

  [[nodiscard]] bool msc4354_enabled() const noexcept override {
    return store_ ? store_->config().experimental.msc4354_enabled : false;
  }

  [[nodiscard]] pcp::AdminClientConfig get_admin_client_config_for_user(
      std::string_view user_id) const override {
    if (store_ && store_->account_data) {
      return store_->account_data->get_admin_client_config_for_user(
          std::string(user_id));
    }
    return pcp::AdminClientConfig{};
  }

  [[nodiscard]] bool is_server_admin(std::string_view user_id) const override {
    if (store_ && store_->registration) {
      return store_->registration->is_server_admin(std::string(user_id));
    }
    return false;
  }

  [[nodiscard]] std::unordered_set<std::string> ignored_users(
      std::string_view user_id) const override {
    if (store_ && store_->account_data) {
      const auto ignored =
          store_->account_data->ignored_users(std::string(user_id));
      return std::unordered_set<std::string>(ignored.begin(), ignored.end());
    }
    return {};
  }

  [[nodiscard]] std::unordered_set<std::string> ignored_by(
      std::string_view user_id) const override {
    if (store_ && store_->account_data) {
      const auto ignored =
          store_->account_data->ignored_by(std::string(user_id));
      return std::unordered_set<std::string>(ignored.begin(), ignored.end());
    }
    return {};
  }

  [[nodiscard]] std::unordered_map<std::string, bool> are_users_erased(
      const std::vector<std::string>& user_ids) const override {
    if (store_ && store_->user_erasure) {
      const auto erased = store_->user_erasure->are_users_erased(user_ids);
      return std::unordered_map<std::string, bool>(erased.begin(), erased.end());
    }
    return {};
  }

  [[nodiscard]] pcp::types::RetentionPolicy get_retention_policy_for_room(
      std::string_view room_id) const override {
    if (store_ && store_->room) {
      return store_->room->get_retention_policy_for_room(std::string(room_id));
    }
    return pcp::types::RetentionPolicy{};
  }

  [[nodiscard]] bool is_partial_state_room(
      std::string_view room_id) const override {
    if (store_ && store_->room) {
      return store_->room->is_partial_state_room(std::string(room_id));
    }
    return false;
  }

  [[nodiscard]] std::unordered_set<std::string>
  get_current_hosts_in_room_or_partial_state_approximation(
      std::string_view room_id) const override {
    if (controllers_ && controllers_->state) {
      const auto hosts =
          controllers_->state
              ->get_current_hosts_in_room_or_partial_state_approximation(
                  std::string(room_id));
      return std::unordered_set<std::string>(hosts.begin(), hosts.end());
    }
    if (store_ && store_->roommember) {
      const auto hosts =
          store_->roommember->get_current_hosts_in_room(std::string(room_id));
      return std::unordered_set<std::string>(hosts.begin(), hosts.end());
    }
    return {};
  }

  [[nodiscard]] std::unordered_map<std::string, pcp::events::EventPtr>
  get_events(const std::vector<std::string>& event_ids,
             bool get_prev_content = false) const override {
    if (controllers_ && controllers_->main) {
      const auto raw = controllers_->main->get_events_ext(
          event_ids, /*allow_rejected=*/false, get_prev_content);
      std::unordered_map<std::string, pcp::events::EventPtr> out;
      out.reserve(raw.size());
      for (const auto& [eid, ev] : raw) {
        out.emplace(eid, ev);
      }
      return out;
    }
    if (store_ && store_->events_worker) {
      return store_->events_worker->get_events(
          event_ids, pcp::storage::main::EventRedactBehaviour::redact,
          get_prev_content, /*allow_rejected=*/false);
    }
    return {};
  }

  [[nodiscard]] std::unordered_map<
      std::string,
      pcp::types::StateMap<pcp::events::EventPtr>>
  get_state_for_events(
      const std::vector<std::string>& event_ids,
      const pcp::types::StateFilter& state_filter) const override {
    if (controllers_ && controllers_->state) {
      return controllers_->state->get_state_for_events(event_ids, state_filter);
    }
    return {};
  }

  [[nodiscard]] std::unordered_map<std::string,
                                   pcp::types::StateMap<std::string>>
  get_state_ids_for_events(
      const std::vector<std::string>& event_ids,
      const pcp::types::StateFilter& state_filter) const override {
    if (controllers_ && controllers_->state) {
      return controllers_->state->get_state_ids_for_events(event_ids,
                                                           state_filter);
    }
    return {};
  }

  [[nodiscard]] std::optional<pcp::ServerAclEvaluator> get_server_acl_for_room(
      std::string_view room_id) const override {
    if (controllers_ && controllers_->state) {
      const auto acl_event = controllers_->state->get_current_state_event(
          std::string(room_id), std::string(pcp::api::EventTypes::ServerACL),
          "");
      if (acl_event) {
        return pcp::server_acl_evaluator_from_event(*acl_event);
      }
    }
    return std::nullopt;
  }

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers> controllers_;
  std::shared_ptr<pcp::util::Clock> clock_;
};

// Встроенный адаптер DataStore к EventSerializerStoreInterface.
class DataStoreEventSerializerStore final
    : public pcp::events::EventSerializerStoreInterface {
 public:
  explicit DataStoreEventSerializerStore(
      std::shared_ptr<pcp::storage::main::DataStore> store)
      : store_(std::move(store)) {}

  pcp::events::RedactionMap get_events(
      const std::vector<std::string>& event_ids) override {
    if (!store_ || !store_->events_worker || event_ids.empty()) {
      return {};
    }
    return store_->events_worker->get_events(event_ids);
  }

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// Встроенный адаптер BaseAuth / DataStore к EventSerializerAuthInterface.
class DefaultEventSerializerAuth final
    : public pcp::events::EventSerializerAuthInterface {
 public:
  DefaultEventSerializerAuth(
      std::shared_ptr<pcp::api::BaseAuth> auth,
      std::shared_ptr<pcp::storage::main::DataStore> store)
      : auth_(std::move(auth)), store_(std::move(store)) {}

  [[nodiscard]] bool is_server_admin(
      const pcp::types::Requester& requester) const override {
    if (auth_) {
      return auth_->is_server_admin(to_auth_requester(requester));
    }
    if (store_ && store_->registration) {
      return store_->registration->is_server_admin(requester.user_id);
    }
    return false;
  }

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

}  // namespace

// ============================================================================
// Реализация внутреннего моста pcp::handlers::detail (объявлен в sync.hpp)
// ============================================================================

namespace detail {

pcp::types::StateMap<std::string> state_get_current_state_ids(
    const std::shared_ptr<pcp::storage::controllers::StorageControllers>&
        controllers,
    const std::string& room_id,
    const pcp::types::StateFilter& state_filter,
    bool await_full_state) {
  if (!controllers || !controllers->state) {
    return {};
  }
  return controllers->state->get_current_state_ids(room_id, state_filter,
                                                   await_full_state);
}

pcp::types::StateMap<std::string> state_get_state_ids_at(
    const std::shared_ptr<pcp::storage::controllers::StorageControllers>&
        controllers,
    const std::string& room_id,
    const pcp::types::StreamToken& stream_position,
    const pcp::types::StateFilter& state_filter,
    bool await_full_state) {
  if (!controllers || !controllers->state) {
    return {};
  }
  return controllers->state->get_state_ids_at(room_id, stream_position,
                                              state_filter, await_full_state);
}

pcp::types::StateMap<std::string> state_get_state_ids_for_event(
    const std::shared_ptr<pcp::storage::controllers::StorageControllers>&
        controllers,
    const std::string& event_id,
    const pcp::types::StateFilter& state_filter,
    bool await_full_state) {
  if (!controllers || !controllers->state) {
    return {};
  }
  return controllers->state->get_state_ids_for_event(event_id, state_filter,
                                                     await_full_state);
}

std::set<std::string> state_check_if_events_in_current_state(
    const std::shared_ptr<pcp::storage::main::DataStore>& store,
    const std::string& room_id,
    const std::vector<std::string>& event_ids) {
  if (!store || !store->state || event_ids.empty()) {
    return {};
  }
  return store->state->check_if_events_in_current_state(room_id, event_ids);
}

std::vector<SyncStateDeltaRow>
state_get_current_state_deltas_for_room_by_event_position(
    const std::shared_ptr<pcp::storage::main::DataStore>& store,
    const std::string& room_id,
    const std::optional<pcp::types::RoomStreamToken>& from_token,
    const std::optional<pcp::types::RoomStreamToken>& to_token) {
  if (!store || !store->state_deltas) {
    return {};
  }
  const auto deltas =
      store->state_deltas->get_current_state_deltas_for_room_by_event_position(
          room_id, from_token, to_token);
  std::vector<SyncStateDeltaRow> out;
  out.reserve(deltas.size());
  for (const auto& d : deltas) {
    SyncStateDeltaRow row;
    row.stream_id = d.stream_id;
    row.room_id = d.room_id;
    row.event_type = d.event_type;
    row.state_key = d.state_key;
    row.event_id = d.event_id;
    row.prev_event_id = d.prev_event_id;
    out.push_back(std::move(row));
  }
  return out;
}

std::shared_ptr<pcp::VisibilityStorage> make_visibility_storage(
    const std::shared_ptr<pcp::storage::main::DataStore>& store,
    const std::shared_ptr<pcp::storage::controllers::StorageControllers>&
        controllers,
    const std::shared_ptr<pcp::util::Clock>& clock) {
  return std::make_shared<HandlerVisibilityStorage>(store, controllers, clock);
}

}  // namespace detail

// ============================================================================
// InitialSyncCacheKey (initial_sync.py:71-120)
// ============================================================================

std::ostream& operator<<(std::ostream& os, const InitialSyncCacheKey& key) {
  os << "InitialSyncCacheKey(user_id=" << key.user_id << ", from_token="
     << (key.from_token.has_value() ? key.from_token->debug_string() : "None")
     << ", to_token="
     << (key.to_token.has_value() ? key.to_token->debug_string() : "None")
     << ", direction="
     << (key.direction == pcp::api::Direction::FORWARDS ? "f" : "b")
     << ", limit=" << key.limit
     << ", as_client_event=" << (key.as_client_event ? "true" : "false")
     << ", include_archived=" << (key.include_archived ? "true" : "false")
     << ")";
  return os;
}

// ============================================================================
// InitialSyncHandler (initial_sync.py:61-541)
// ============================================================================

InitialSyncHandler::InitialSyncHandler(InitialSyncHandlerDeps deps)
    : server_name_(std::move(deps.server_name)),
      hs_config_(deps.config),
      store_(std::move(deps.store)),
      storage_controllers_(std::move(deps.storage_controllers)),
      event_sources_(std::move(deps.event_sources)),
      auth_(std::move(deps.auth)),
      clock_(std::move(deps.clock)),
      state_handler_(std::move(deps.state_handler)),
      presence_handler_(std::move(deps.presence_handler)),
      get_presence_states_(std::move(deps.get_presence_states)),
      visibility_storage_(std::move(deps.visibility_storage)),
      hs_(deps.hs) {
  if (hs_config_ == nullptr && store_) {
    hs_config_ = store_->config_ptr();
  }
  if (server_name_.empty()) {
    if (hs_config_ != nullptr && !hs_config_->server.server_name.empty()) {
      server_name_ = hs_config_->server.server_name;
    } else if (store_ && !store_->server_name().empty()) {
      server_name_ = store_->server_name();
    } else {
      server_name_ = "localhost";
    }
  }
  if (!clock_) {
    clock_ = std::make_shared<pcp::util::SystemClock>(server_name_);
  }
  if (!visibility_storage_) {
    visibility_storage_ =
        detail::make_visibility_storage(store_, storage_controllers_, clock_);
  }

  if (deps.event_serializer) {
    event_serializer_ = std::move(deps.event_serializer);
  } else {
    default_serializer_store_ =
        std::make_unique<DataStoreEventSerializerStore>(store_);
    default_serializer_auth_ =
        std::make_unique<DefaultEventSerializerAuth>(auth_, store_);
    const bool msc4354 =
        hs_config_ != nullptr ? hs_config_->experimental.msc4354_enabled : false;
    event_serializer_ = std::make_shared<pcp::events::EventClientSerializer>(
        default_serializer_store_.get(), default_serializer_auth_.get(),
        msc4354, clock_.get());
  }

  // initial_sync.py:71-85: ResponseCache(clock, name="initial_sync_cache", server_name)
  snapshot_cache_ = std::make_unique<
      pcp::util::caches::ResponseCache<InitialSyncCacheKey, pcp::Json>>(
      *clock_, "initial_sync_cache", server_name_);
}

InitialSyncHandler::~InitialSyncHandler() = default;

std::string InitialSyncHandler::stream_token_to_string(
    const pcp::types::StreamToken& token) const {
  if (store_) {
    if (const auto* resolver = store_->instance_map_resolver();
        resolver != nullptr) {
      return token.to_string(*resolver);
    }
  }
  return token.to_string();
}

std::pair<std::string, std::optional<std::string>>
InitialSyncHandler::check_user_in_room_or_world_readable(
    const std::string& room_id,
    const pcp::types::Requester& requester) const {
  if (auth_) {
    return auth_->check_user_in_room_or_world_readable(
        room_id, to_auth_requester(requester), /*allow_departed_users=*/true);
  }

  // Полная встроенная проверка членства и world_readable (эквивалент BaseAuth)
  // на случай запуска InitialSyncHandler без внешнего экземпляра BaseAuth.
  const std::string& user_id = requester.user_id;

  auto is_world_readable = [&]() -> bool {
    if (!storage_controllers_ || !storage_controllers_->state) {
      return false;
    }
    const auto vis_event = storage_controllers_->state->get_current_state_event(
        room_id, std::string(pcp::api::EventTypes::RoomHistoryVisibility), "");
    if (!vis_event || !vis_event->content().is_object()) {
      return false;
    }
    const auto it = vis_event->content().find("history_visibility");
    return it != vis_event->content().end() && it->is_string() &&
           it->get_ref<const std::string&>() ==
               pcp::api::HistoryVisibility::WORLD_READABLE;
  };

  auto is_announcement_room = [&]() -> bool {
    if (!store_ || !store_->announcements) {
      return false;
    }
    const auto rooms = store_->announcements->get_server_announcement_room_ids();
    return rooms.contains(room_id);
  };

  std::optional<std::string> membership;
  std::optional<std::string> member_event_id;
  if (store_ && store_->roommember) {
    std::tie(membership, member_event_id) =
        store_->roommember->get_local_current_membership_for_user_in_room(
            user_id, room_id);
  }

  bool authorized_member = false;
  if (membership.has_value() && !membership->empty()) {
    if (*membership == pcp::api::Membership::JOIN) {
      authorized_member = true;
    } else if (*membership == pcp::api::Membership::LEAVE) {
      const bool forgot = store_ && store_->roommember &&
                          store_->roommember->did_forget(user_id, room_id);
      if (!forgot && member_event_id.has_value() && store_ &&
          store_->events_worker) {
        const auto leave_event = store_->events_worker->get_event(
            *member_event_id, pcp::storage::main::EventRedactBehaviour::redact,
            /*get_prev_content=*/false, /*allow_rejected=*/false,
            /*allow_none=*/true);
        if (leave_event &&
            !(leave_event->internal_metadata().is_outlier() &&
              leave_event->internal_metadata().is_out_of_band_membership())) {
          authorized_member = true;
        }
      }
    }
  }

  if (!authorized_member) {
    if (is_world_readable()) {
      return {std::string(pcp::api::Membership::JOIN), std::nullopt};
    }
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::FORBIDDEN,
        "User " + user_id + " not in room " + room_id +
            ", and room previews are disabled");
  }

  // Пользователям, покинувшим комнату объявлений сервера с world_readable,
  // разрешаем продолжать её просмотр (аналог BaseAuth).
  if (*membership != pcp::api::Membership::JOIN && is_announcement_room() &&
      is_world_readable()) {
    return {std::string(pcp::api::Membership::JOIN), std::nullopt};
  }

  return {*membership, std::move(member_event_id)};
}

std::vector<pcp::api::UserPresenceState>
InitialSyncHandler::fetch_presence_states(
    const std::vector<std::string>& user_ids) const {
  if (user_ids.empty()) {
    return {};
  }
  if (presence_handler_) {
    return presence_handler_->get_states(user_ids);
  }
  if (get_presence_states_) {
    return get_presence_states_(user_ids);
  }
  if (store_ && store_->presence) {
    const auto by_user = store_->presence->get_presence_for_users(user_ids);
    std::vector<pcp::api::UserPresenceState> states;
    states.reserve(user_ids.size());
    for (const auto& uid : user_ids) {
      if (const auto it = by_user.find(uid); it != by_user.end()) {
        states.push_back(it->second);
      } else {
        states.push_back(pcp::api::UserPresenceState::default_state(uid));
      }
    }
    return states;
  }
  return {};
}

std::vector<pcp::events::FilteredEvent>
InitialSyncHandler::filter_events_for_client(
    const std::string& user_id,
    const std::vector<pcp::events::EventPtr>& events,
    bool is_peeking) const {
  if (events.empty()) {
    return {};
  }
  if (visibility_storage_) {
    auto filtered = pcp::filter_and_transform_events_for_client(
        *visibility_storage_, user_id, events, is_peeking);
    return to_events_filtered_list(std::move(filtered));
  }
  std::vector<pcp::events::FilteredEvent> passthrough;
  passthrough.reserve(events.size());
  for (const auto& ev : events) {
    if (ev != nullptr) {
      passthrough.emplace_back(ev, std::nullopt);
    }
  }
  return passthrough;
}

// ============================================================================
// snapshot_all_rooms / _snapshot_all_rooms (initial_sync.py:90-301)
// ============================================================================

pcp::Json InitialSyncHandler::snapshot_all_rooms(
    const std::string& user_id,
    const pcp::streams::PaginationConfig& pagin_config,
    bool as_client_event,
    bool include_archived,
    pcp::util::CancellationToken cancel_token) {
  InitialSyncCacheKey key{
      .user_id = user_id,
      .from_token = pagin_config.from_token,
      .to_token = pagin_config.to_token,
      .direction = pagin_config.direction,
      .limit = pagin_config.limit,
      .as_client_event = as_client_event,
      .include_archived = include_archived,
  };

  return snapshot_cache_->wrap(
      key,
      [this, user_id, pagin_config, as_client_event,
       include_archived]() -> pcp::Json {
        return this->_snapshot_all_rooms(user_id, pagin_config, as_client_event,
                                         include_archived);
      },
      cancel_token);
}

pcp::Json InitialSyncHandler::_snapshot_all_rooms(
    const std::string& user_id,
    const pcp::streams::PaginationConfig& pagin_config,
    bool as_client_event,
    bool include_archived) {
  std::vector<std::string> memberships = {
      std::string(pcp::api::Membership::INVITE),
      std::string(pcp::api::Membership::JOIN),
  };
  if (include_archived) {
    memberships.emplace_back(pcp::api::Membership::LEAVE);
  }

  std::vector<pcp::storage::RoomsForUser> room_list;
  if (store_ && store_->roommember) {
    room_list = store_->roommember->get_rooms_for_local_user_where_membership_is(
        user_id, memberships);
  }

  const auto user = pcp::types::UserID::from_string(user_id);

  const pcp::types::StreamToken now_token =
      event_sources_ ? event_sources_->get_current_token()
                     : pcp::types::StreamToken::START();

  std::vector<pcp::api::UserPresenceState> presence;
  if (event_sources_ && event_sources_->sources.presence) {
    auto [presence_events, _unused_key] =
        event_sources_->sources.presence->get_new_events_with_options(
            user, /*from_key=*/std::nullopt, /*limit=*/std::nullopt,
            /*is_guest=*/false, /*room_ids=*/{},
            /*explicit_room_id=*/std::nullopt, /*include_offline=*/false);
    presence = std::move(presence_events);
  }

  std::vector<std::string> joined_rooms;
  joined_rooms.reserve(room_list.size());
  for (const auto& r : room_list) {
    if (r.membership == pcp::api::Membership::JOIN) {
      joined_rooms.push_back(r.room_id);
    }
  }

  std::vector<pcp::Json> receipt;
  if (store_ && store_->receipts) {
    receipt = store_->receipts->get_linearized_receipts_for_rooms(
        joined_rooms, now_token.receipt_key);
  }

  std::set<std::string> announcement_room_ids;
  if (store_ && store_->announcements) {
    announcement_room_ids =
        store_->announcements->get_server_announcement_room_ids();
  }

  receipt = pcp::streams::ReceiptEventSource::filter_out_private_receipts(
      receipt, user_id, announcement_room_ids);

  pcp::storage::main::UserTagsByRoomMap tags_by_room;
  if (store_ && store_->tags) {
    tags_by_room = store_->tags->get_tags_for_user(user_id);
  }

  pcp::storage::main::GlobalAccountDataMap account_data;
  pcp::storage::main::RoomAccountDataMap account_data_by_room;
  if (store_ && store_->account_data) {
    account_data = store_->account_data->get_global_account_data_for_user(user_id);
    account_data_by_room =
        store_->account_data->get_room_account_data_for_user(user_id);
  }

  std::unordered_set<std::string> public_room_ids;
  if (store_ && store_->room) {
    const auto public_vec = store_->room->get_public_room_ids();
    public_room_ids.insert(public_vec.begin(), public_vec.end());
  }

  const auto serializer_options = event_serializer_->create_config(
      /*as_client_event=*/as_client_event);

  // Предварительно выделяем слоты по индексам для потокобезопасной параллельной
  // обработки комнат (до 10 потоков) с сохранением порядка room_list.
  std::vector<pcp::Json> rooms_ret(room_list.size());
  std::vector<std::size_t> room_indices(room_list.size());
  std::iota(room_indices.begin(), room_indices.end(), std::size_t{0});

  auto handle_room = [&](std::size_t idx) {
    const auto& event = room_list[idx];
    pcp::Json d = {
        {"room_id", event.room_id},
        {"membership", event.membership},
        {"visibility",
         public_room_ids.contains(event.room_id) ? "public" : "private"},
    };

    if (event.membership == pcp::api::Membership::INVITE) {
      const std::int64_t time_now = clock_->time_msec();
      d["inviter"] = event.sender;

      if (!store_ || !store_->events_worker) {
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
            "Events store is not configured");
      }
      const auto invite_event = store_->events_worker->get_event(event.event_id);
      d["invite"] = event_serializer_->serialize_event(
          pcp::events::FilteredEvent::state(invite_event), time_now,
          serializer_options);
    }

    if (event.membership != pcp::api::Membership::JOIN &&
        event.membership != pcp::api::Membership::LEAVE) {
      rooms_ret[idx] = std::move(d);
      return;
    }

    try {
      pcp::types::RoomStreamToken room_end_token;
      if (event.membership == pcp::api::Membership::JOIN) {
        room_end_token = now_token.room_key;
      } else {
        // initial_sync.py:210-212: RoomStreamToken(stream=event.event_pos.stream)
        room_end_token = pcp::types::RoomStreamToken(event.event_pos.stream);
      }

      // Параллельная загрузка состояния комнаты и последних сообщений с сохранением
      // LoggingContext (аналог gather_results(run_in_background(...))).
      auto parent_ctx = pcp::logging::current_context();
      const std::string ctx_name = parent_ctx->to_string();
      const std::string ctx_server =
          parent_ctx->is_sentinel()
              ? std::string(pcp::logging::SENTINEL_SERVER_NAME)
              : parent_ctx->server_name;
      auto parent_ptr = parent_ctx->is_sentinel() ? nullptr : parent_ctx;

      auto state_future = std::async(
          std::launch::async,
          [this, &event, ctx_name, ctx_server,
           parent_ptr]() -> pcp::types::StateMap<pcp::events::EventPtr> {
            pcp::logging::LoggingContextGuard guard(ctx_name, ctx_server,
                                                    parent_ptr);
            if (!storage_controllers_ || !storage_controllers_->state) {
              return {};
            }
            if (event.membership == pcp::api::Membership::JOIN) {
              return storage_controllers_->state->get_current_state(
                  event.room_id);
            }
            auto states = storage_controllers_->state->get_state_for_events(
                std::vector<std::string>{event.event_id});
            auto it = states.find(event.event_id);
            if (it == states.end()) {
              throw std::out_of_range(
                  "Missing state for leave event: " + event.event_id);
            }
            return std::move(it->second);
          });

      std::pair<std::vector<pcp::events::EventPtr>, pcp::types::RoomStreamToken>
          recent_result;
      std::exception_ptr recent_err;
      try {
        recent_result = detail::stream_get_recent_events_for_room(
            store_, event.room_id, pagin_config.limit, room_end_token);
      } catch (...) {
        recent_err = std::current_exception();
      }

      pcp::types::StateMap<pcp::events::EventPtr> current_state;
      std::exception_ptr state_err;
      try {
        current_state = state_future.get();
      } catch (...) {
        state_err = std::current_exception();
      }

      // Соответствует gather_results(...).addErrback(unwrapFirstError).
      if (recent_err) {
        std::rethrow_exception(recent_err);
      }
      if (state_err) {
        std::rethrow_exception(state_err);
      }

      auto& [messages, token] = recent_result;

      auto filtered_messages =
          filter_events_for_client(user_id, messages, /*is_peeking=*/false);

      const auto start_token = now_token.copy_and_replace(
          pcp::types::StreamKeyType::ROOM, token);
      const auto end_token = now_token.copy_and_replace(
          pcp::types::StreamKeyType::ROOM, room_end_token);
      const std::int64_t time_now = clock_->time_msec();

      d["messages"] = pcp::Json{
          {"chunk", event_serializer_->serialize_events(
                        filtered_messages, time_now, serializer_options)},
          {"start", stream_token_to_string(start_token)},
          {"end", stream_token_to_string(end_token)},
      };

      d["state"] = event_serializer_->serialize_events(
          state_map_to_filtered_events(current_state), time_now,
          serializer_options);

      pcp::Json room_account_data_events = pcp::Json::array();
      if (const auto tags_it = tags_by_room.find(event.room_id);
          tags_it != tags_by_room.end() && !tags_it->second.empty()) {
        room_account_data_events.push_back(pcp::Json{
            {"type", std::string(pcp::api::AccountDataTypes::TAG)},
            {"content", pcp::Json{{"tags", room_tags_to_json(tags_it->second)}}},
        });
      }

      if (const auto ad_it = account_data_by_room.find(event.room_id);
          ad_it != account_data_by_room.end()) {
        for (const auto& [account_data_type, content] : ad_it->second) {
          room_account_data_events.push_back(pcp::Json{
              {"type", account_data_type},
              {"content", content},
          });
        }
      }

      d["account_data"] = std::move(room_account_data_events);
    } catch (const std::exception&) {
      // initial_sync.py:276-277: логируем ошибку, сохраняя базовую запись комнаты d.
      initial_sync_logger()->exception("Failed to get snapshot");
    } catch (...) {
      initial_sync_logger()->exception("Failed to get snapshot");
    }

    rooms_ret[idx] = std::move(d);
  };

  pcp::util::concurrently_execute(handle_room, room_indices, 10);

  pcp::Json global_account_data_events = pcp::Json::array();
  for (const auto& [account_data_type, content] : account_data) {
    global_account_data_events.push_back(pcp::Json{
        {"type", account_data_type},
        {"content", content},
    });
  }

  const std::int64_t now = clock_->time_msec();
  pcp::Json presence_json = pcp::Json::array();
  for (const auto& ev : presence) {
    presence_json.push_back(pcp::Json{
        {"type", std::string(pcp::api::EduTypes::PRESENCE)},
        {"content", pcp::api::format_user_presence_state(ev, now)},
    });
  }

  pcp::Json rooms_json = pcp::Json::array();
  for (auto& room_entry : rooms_ret) {
    rooms_json.push_back(std::move(room_entry));
  }

  return pcp::Json{
      {"rooms", std::move(rooms_json)},
      {"presence", std::move(presence_json)},
      {"account_data", std::move(global_account_data_events)},
      {"receipts", std::move(receipt)},
      {"end", stream_token_to_string(now_token)},
  };
}

// ============================================================================
// room_initial_sync / snapshot_room (initial_sync.py:303-367)
// ============================================================================

pcp::Json InitialSyncHandler::room_initial_sync(
    const pcp::types::Requester& requester,
    const std::string& room_id,
    const pcp::streams::PaginationConfig& pagin_config) {
  if (store_ && store_->room && store_->room->is_room_blocked(room_id)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "This room has been blocked on this server");
  }

  auto [membership, member_event_id] =
      check_user_in_room_or_world_readable(room_id, requester);
  const bool is_peeking = !member_event_id.has_value();

  pcp::Json result = pcp::Json::object();
  if (membership == pcp::api::Membership::JOIN) {
    result = _room_initial_sync_joined(requester, room_id, pagin_config,
                                       membership, is_peeking);
  } else if (membership == pcp::api::Membership::LEAVE) {
    // initial_sync.py:340-342: member_event_id всегда присутствует для leave.
    if (!member_event_id.has_value() || member_event_id->empty()) {
      throw std::logic_error(
          "Expected member_event_id to be present for departed user in room " +
          room_id);
    }
    result = _room_initial_sync_parted(requester, room_id, pagin_config,
                                       membership, *member_event_id,
                                       is_peeking);
  } else {
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::FORBIDDEN,
        "User " + requester.user_id + " not in room " + room_id);
  }

  pcp::Json account_data_events = pcp::Json::array();
  const std::string user_id = requester.user().to_string();

  if (store_ && store_->tags) {
    const auto tags = store_->tags->get_tags_for_room(user_id, room_id);
    if (!tags.empty()) {
      account_data_events.push_back(pcp::Json{
          {"type", std::string(pcp::api::AccountDataTypes::TAG)},
          {"content", pcp::Json{{"tags", room_tags_to_json(tags)}}},
      });
    }
  }

  if (store_ && store_->account_data) {
    const auto account_data =
        store_->account_data->get_account_data_for_room(user_id, room_id);
    for (const auto& [account_data_type, content] : account_data) {
      account_data_events.push_back(pcp::Json{
          {"type", account_data_type},
          {"content", content},
      });
    }
  }

  result["account_data"] = std::move(account_data_events);
  return result;
}

pcp::Json InitialSyncHandler::snapshot_room(
    const pcp::types::Requester& requester,
    const std::string& room_id,
    const pcp::streams::PaginationConfig& pagin_config) {
  return room_initial_sync(requester, room_id, pagin_config);
}

// ============================================================================
// _room_initial_sync_parted (initial_sync.py:369-429)
// ============================================================================

pcp::Json InitialSyncHandler::_room_initial_sync_parted(
    const pcp::types::Requester& requester,
    const std::string& room_id,
    const pcp::streams::PaginationConfig& pagin_config,
    const std::string& membership,
    const std::string& member_event_id,
    bool is_peeking) {
  pcp::types::StateMap<pcp::events::EventPtr> room_state;
  if (storage_controllers_ && storage_controllers_->state) {
    room_state =
        storage_controllers_->state->get_state_for_event(member_event_id);
  }

  const auto leave_position =
      detail::stream_get_position_for_event(store_, member_event_id);
  const auto stream_token = leave_position.to_room_stream_token();

  auto [messages, token] = detail::stream_get_recent_events_for_room(
      store_, room_id, pagin_config.limit, stream_token);

  const std::string user_id = requester.user().to_string();
  auto filtered_messages =
      filter_events_for_client(user_id, messages, is_peeking);

  const auto start_token = pcp::types::StreamToken::START().copy_and_replace(
      pcp::types::StreamKeyType::ROOM, token);
  const auto end_token = pcp::types::StreamToken::START().copy_and_replace(
      pcp::types::StreamKeyType::ROOM, stream_token);

  const std::int64_t time_now = clock_->time_msec();
  const auto serialize_options = event_serializer_->create_config(
      /*as_client_event=*/true, pcp::events::EventFormat::ClientV1, requester);

  // Агрегации не вкладываются, так как /rooms/{roomId}/initialSync устарел.
  return pcp::Json{
      {"membership", membership},
      {"room_id", room_id},
      {"messages",
       pcp::Json{
           {"chunk", event_serializer_->serialize_events(
                         filtered_messages, time_now, serialize_options)},
           {"start", stream_token_to_string(start_token)},
           {"end", stream_token_to_string(end_token)},
       }},
      {"state", event_serializer_->serialize_events(
                    state_map_to_filtered_events(room_state), time_now,
                    serialize_options)},
      {"presence", pcp::Json::array()},
      {"receipts", pcp::Json::array()},
  };
}

// ============================================================================
// _room_initial_sync_joined (initial_sync.py:431-541)
// ============================================================================

pcp::Json InitialSyncHandler::_room_initial_sync_joined(
    const pcp::types::Requester& requester,
    const std::string& room_id,
    const pcp::streams::PaginationConfig& pagin_config,
    const std::string& membership,
    bool is_peeking) {
  pcp::types::StateMap<pcp::events::EventPtr> current_state;
  if (storage_controllers_ && storage_controllers_->state) {
    current_state = storage_controllers_->state->get_current_state(room_id);
  }

  const std::int64_t time_now = clock_->time_msec();
  const auto serialize_options = event_serializer_->create_config(
      /*as_client_event=*/true, pcp::events::EventFormat::ClientV1, requester);

  // Агрегации не вкладываются, так как /rooms/{roomId}/initialSync устарел.
  auto serialized_state = event_serializer_->serialize_events(
      state_map_to_filtered_events(current_state), time_now, serialize_options);

  const pcp::types::StreamToken now_token =
      event_sources_ ? event_sources_->get_current_token()
                     : pcp::types::StreamToken::START();

  std::vector<std::string> room_member_senders;
  room_member_senders.reserve(current_state.size());
  for (const auto& [_, event] : current_state) {
    if (event != nullptr && event->type() == pcp::api::EventTypes::Member &&
        event->membership() == pcp::api::Membership::JOIN) {
      room_member_senders.push_back(event->sender());
    }
  }

  const std::string user_id = requester.user().to_string();
  const bool presence_enabled =
      hs_config_ == nullptr || hs_config_->server.presence_enabled;

  // Запускаем выборку присутствия, квитанций и последних сообщений конкурентно
  // (аналог gather_results(..., consumeErrors=True).addErrback(unwrapFirstError)).
  auto parent_ctx = pcp::logging::current_context();
  const std::string ctx_name = parent_ctx->to_string();
  const std::string ctx_server =
      parent_ctx->is_sentinel()
          ? std::string(pcp::logging::SENTINEL_SERVER_NAME)
          : parent_ctx->server_name;
  auto parent_ptr = parent_ctx->is_sentinel() ? nullptr : parent_ctx;

  auto presence_future = std::async(
      std::launch::async,
      [this, presence_enabled, &room_member_senders, time_now, ctx_name,
       ctx_server, parent_ptr]() -> pcp::Json {
        pcp::logging::LoggingContextGuard guard(ctx_name, ctx_server,
                                                parent_ptr);
        if (!presence_enabled) {
          return pcp::Json::array();
        }
        const auto states = fetch_presence_states(room_member_senders);
        pcp::Json out = pcp::Json::array();
        for (const auto& s : states) {
          out.push_back(pcp::Json{
              {"type", std::string(pcp::api::EduTypes::PRESENCE)},
              {"content", pcp::api::format_user_presence_state(s, time_now)},
          });
        }
        return out;
      });

  auto receipts_future = std::async(
      std::launch::async,
      [this, &room_id, &now_token, &user_id, ctx_name, ctx_server,
       parent_ptr]() -> std::vector<pcp::Json> {
        pcp::logging::LoggingContextGuard guard(ctx_name, ctx_server,
                                                parent_ptr);
        if (!store_ || !store_->receipts) {
          return {};
        }
        auto receipts = store_->receipts->get_linearized_receipts_for_room(
            room_id, now_token.receipt_key);
        if (receipts.empty()) {
          return {};
        }
        std::set<std::string> announcement_rooms;
        if (store_->announcements) {
          announcement_rooms =
              store_->announcements->get_server_announcement_room_ids();
        }
        return pcp::streams::ReceiptEventSource::filter_out_private_receipts(
            receipts, user_id, announcement_rooms);
      });

  std::pair<std::vector<pcp::events::EventPtr>, pcp::types::RoomStreamToken>
      recent_result;
  std::exception_ptr recent_err;
  try {
    recent_result = detail::stream_get_recent_events_for_room(
        store_, room_id, pagin_config.limit, now_token.room_key);
  } catch (...) {
    recent_err = std::current_exception();
  }

  pcp::Json presence = pcp::Json::array();
  std::exception_ptr presence_err;
  try {
    presence = presence_future.get();
  } catch (...) {
    presence_err = std::current_exception();
  }

  std::vector<pcp::Json> receipts;
  std::exception_ptr receipts_err;
  try {
    receipts = receipts_future.get();
  } catch (...) {
    receipts_err = std::current_exception();
  }

  // Воспроизводим порядок первого исключения из gather_results (presence, receipts, messages).
  if (presence_err) {
    std::rethrow_exception(presence_err);
  }
  if (receipts_err) {
    std::rethrow_exception(receipts_err);
  }
  if (recent_err) {
    std::rethrow_exception(recent_err);
  }

  auto& [messages, token] = recent_result;
  auto filtered_messages =
      filter_events_for_client(user_id, messages, is_peeking);

  const auto start_token =
      now_token.copy_and_replace(pcp::types::StreamKeyType::ROOM, token);
  const auto& end_token = now_token;

  pcp::Json ret = {
      {"room_id", room_id},
      {"messages",
       pcp::Json{
           {"chunk", event_serializer_->serialize_events(
                         filtered_messages, time_now, serialize_options)},
           {"start", stream_token_to_string(start_token)},
           {"end", stream_token_to_string(end_token)},
       }},
      {"state", std::move(serialized_state)},
      {"presence", std::move(presence)},
      {"receipts", std::move(receipts)},
  };
  if (!is_peeking) {
    ret["membership"] = membership;
  }

  return ret;
}

}  // namespace pcp::handlers

// ============================================================================
// Специализация std::hash<pcp::handlers::InitialSyncCacheKey>
// ============================================================================

namespace std {

std::size_t hash<pcp::handlers::InitialSyncCacheKey>::operator()(
    const pcp::handlers::InitialSyncCacheKey& key) const noexcept {
  std::size_t seed = std::hash<std::string>{}(key.user_id);
  if (key.from_token.has_value()) {
    pcp::handlers::hash_combine_local(
        seed, pcp::handlers::detail::hash_stream_token(*key.from_token));
  } else {
    pcp::handlers::hash_combine_local(seed, 0x11111111ULL);
  }
  if (key.to_token.has_value()) {
    pcp::handlers::hash_combine_local(
        seed, pcp::handlers::detail::hash_stream_token(*key.to_token));
  } else {
    pcp::handlers::hash_combine_local(seed, 0x22222222ULL);
  }
  pcp::handlers::hash_combine_local(
      seed, static_cast<std::size_t>(static_cast<int>(key.direction)));
  pcp::handlers::hash_combine_local(seed, std::hash<std::int64_t>{}(key.limit));
  pcp::handlers::hash_combine_local(
      seed, std::hash<bool>{}(key.as_client_event));
  pcp::handlers::hash_combine_local(
      seed, std::hash<bool>{}(key.include_archived));
  return seed;
}

}  // namespace std
