#include "pcp/events/helpers.hpp"

#include "pcp/config/server.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/util/system_utils.hpp"

#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace pcp::events {

namespace {

std::shared_ptr<pcp::logging::Logger> presence_router_logger() {
  return pcp::logging::get_logger("synapse.events.presence_router");
}

std::shared_ptr<pcp::logging::Logger> auto_accept_logger() {
  return pcp::logging::get_logger("synapse.events.auto_accept_invites");
}

std::string format_optional_worker(const std::optional<std::string>& worker) {
  if (!worker.has_value()) {
    return "None";
  }
  return "'" + *worker + "'";
}

}  // namespace

// ============================================================================
// PresenceRouter (перевод synapse/events/presence_router.py)
// ============================================================================

bool UserPresenceStateLess::operator()(
    const api::UserPresenceState& lhs,
    const api::UserPresenceState& rhs) const noexcept {
  return std::tie(
             lhs.user_id,
             lhs.state,
             lhs.last_active_ts,
             lhs.last_federation_update_ts,
             lhs.last_user_sync_ts,
             lhs.status_msg,
             lhs.currently_active) <
         std::tie(
             rhs.user_id,
             rhs.state,
             rhs.last_active_ts,
             rhs.last_federation_update_ts,
             rhs.last_user_sync_ts,
             rhs.status_msg,
             rhs.currently_active);
}

UsersForStatesMap LegacyPresenceRouterModule::get_users_for_states(
    const std::vector<api::UserPresenceState>& /*state_updates*/) {
  return {};
}

InterestedUsersResult LegacyPresenceRouterModule::get_interested_users(
    const std::string& /*user_id*/) {
  return std::set<std::string>{};
}

void PresenceRouter::register_presence_router_callbacks(
    GetUsersForStatesCallback get_users_for_states,
    GetInterestedUsersCallback get_interested_users) {
  // Модули PresenceRouter обязаны регистрировать либо оба парных колбэка, либо ни одного.
  const bool has_users_cb = static_cast<bool>(get_users_for_states);
  const bool has_interested_cb = static_cast<bool>(get_interested_users);
  if (has_users_cb != has_interested_cb) {
    throw std::runtime_error(
        "PresenceRouter modules must register neither or both of the paired callbacks: "
        "[get_users_for_states, get_interested_users]");
  }

  std::lock_guard<std::mutex> lock(mutex_);
  if (has_users_cb) {
    get_users_for_states_callbacks_.push_back(std::move(get_users_for_states));
  }
  if (has_interested_cb) {
    get_interested_users_callbacks_.push_back(std::move(get_interested_users));
  }
}

UsersForStatesMap PresenceRouter::get_users_for_states(
    const std::vector<api::UserPresenceState>& state_updates) const {
  std::vector<GetUsersForStatesCallback> callbacks;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (get_users_for_states_callbacks_.empty()) {
      return {};
    }
    callbacks = get_users_for_states_callbacks_;
  }

  UsersForStatesMap users_for_states;
  auto log = presence_router_logger();

  for (std::size_t idx = 0; idx < callbacks.size(); ++idx) {
    UsersForStatesMap result;
    try {
      result = callbacks[idx](state_updates);
    } catch (const pcp::util::CancelledError&) {
      throw;
    } catch (const std::exception& e) {
      log->warning(
          "Failed to run module API callback get_users_for_states[" +
          std::to_string(idx) + "]: " + e.what());
      continue;
    }

    for (auto& [key, new_entries] : result) {
      auto& target_set = users_for_states[key];
      target_set.insert(new_entries.begin(), new_entries.end());
    }
  }

  return users_for_states;
}

InterestedUsersResult PresenceRouter::get_interested_users(
    const std::string& user_id) const {
  std::vector<GetInterestedUsersCallback> callbacks;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (get_interested_users_callbacks_.empty()) {
      return std::set<std::string>{};
    }
    callbacks = get_interested_users_callbacks_;
  }

  std::set<std::string> interested_users;
  auto log = presence_router_logger();

  for (std::size_t idx = 0; idx < callbacks.size(); ++idx) {
    InterestedUsersResult result;
    try {
      result = callbacks[idx](user_id);
    } catch (const pcp::util::CancelledError&) {
      throw;
    } catch (const std::exception& e) {
      log->warning(
          "Failed to run module API callback get_interested_users[" +
          std::to_string(idx) + "]: " + e.what());
      continue;
    }

    if (const auto* str_val = std::get_if<std::string>(&result)) {
      // Если хотя бы один колбэк вернул ALL_USERS, дальнейшие вызовы не нужны.
      if (*str_val == ALL_USERS) {
        return std::string(ALL_USERS);
      }
      log->warning(
          "Wrong type returned by module API callback get_interested_users[" +
          std::to_string(idx) + "]: '" + *str_val + "', expected set");
      continue;
    }

    const auto& user_set = std::get<std::set<std::string>>(result);
    interested_users.insert(user_set.begin(), user_set.end());
  }

  return interested_users;
}

bool PresenceRouter::is_all_users(const InterestedUsersResult& result) noexcept {
  const auto* str_val = std::get_if<std::string>(&result);
  return str_val != nullptr && *str_val == ALL_USERS;
}

std::size_t PresenceRouter::callback_count() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return get_users_for_states_callbacks_.size();
}

void load_legacy_presence_router(
    const config::ServerConfig& server_config,
    PresenceRouter& router,
    const LegacyPresenceRouterFactory& factory) {
  std::shared_ptr<LegacyPresenceRouterModule> module;

  if (server_config.presence_router_module_class.has_value()) {
    if (factory) {
      module = factory(
          *server_config.presence_router_module_class,
          server_config.presence_router_config);
    } else if (server_config.presence_router_module.has_value() &&
               server_config.presence_router_module->provider.factory) {
      auto raw = server_config.presence_router_module->provider.factory(
          server_config.presence_router_module->parsed_config);
      module = std::static_pointer_cast<LegacyPresenceRouterModule>(raw);
    }
  } else if (server_config.presence_router_module.has_value() &&
             server_config.presence_router_module->provider.factory) {
    auto raw = server_config.presence_router_module->provider.factory(
        server_config.presence_router_module->parsed_config);
    module = std::static_pointer_cast<LegacyPresenceRouterModule>(raw);
  } else {
    return;
  }

  if (!module) {
    return;
  }

  GetUsersForStatesCallback users_cb = nullptr;
  if (module->implements_get_users_for_states()) {
    users_cb = [module](const std::vector<api::UserPresenceState>& updates) {
      return module->get_users_for_states(updates);
    };
  }

  GetInterestedUsersCallback interested_cb = nullptr;
  if (module->implements_get_interested_users()) {
    interested_cb = [module](const std::string& user_id) {
      return module->get_interested_users(user_id);
    };
  }

  router.register_presence_router_callbacks(
      std::move(users_cb), std::move(interested_cb));
}

// ============================================================================
// InviteAutoAccepter (перевод synapse/events/auto_accept_invites.py)
// ============================================================================

void AutoAcceptInvitesModuleApi::run_background_task(
    const std::string& desc, std::function<void()> task) {
  pcp::metrics::run_as_background_process(desc, server_name(), std::move(task));
}

InviteAutoAccepter::InviteAutoAccepter(
    config::AutoAcceptInvitesConfig config, AutoAcceptInvitesModuleApi* api)
    : api_(api), config_(std::move(config)) {
  if (api_ == nullptr) {
    throw std::invalid_argument("InviteAutoAccepter requires a non-null ModuleApi");
  }
  server_name_ = api_->server_name();

  if (!config_.enabled) {
    return;
  }

  const bool should_run_on_this_worker =
      (config_.worker_to_run_on == api_->worker_name());

  auto log = auto_accept_logger();
  if (!should_run_on_this_worker) {
    log->info(
        "Not accepting invites on this worker (configured: " +
        format_optional_worker(config_.worker_to_run_on) + ", here: " +
        format_optional_worker(api_->worker_name()) + ")");
    return;
  }

  log->info(
      "Accepting invites on this worker (here: " +
      format_optional_worker(api_->worker_name()) + ")");

  active_ = true;
  api_->register_on_new_event_callback(
      [this](const EventBase& event) { this->on_new_event(event); });
}

void InviteAutoAccepter::on_new_event(const EventBase& event) {
  // Проверяем, является ли событие приглашением для локального пользователя.
  const auto membership = event.membership();
  if (event.type() != api::EventTypes::Member || !event.is_state() ||
      !membership.has_value() || *membership != api::Membership::INVITE ||
      !api_->is_mine(event.require_state_key())) {
    return;
  }

  const std::string& target_user_id = event.require_state_key();

  // Если включена опция accept_invites_only_for_direct_messages, принимаем только DM.
  bool is_direct_message = false;
  if (event.content().is_object()) {
    if (const auto it = event.content().find("is_direct");
        it != event.content().end() && it->is_boolean()) {
      is_direct_message = it->get<bool>();
    }
  }
  if (config_.accept_invites_only_for_direct_messages && !is_direct_message) {
    return;
  }

  // Если включена опция accept_invites_only_from_local_users, отклоняем удалённых отправителей.
  const bool is_from_local_user = api_->is_mine(event.sender());
  if (config_.accept_invites_only_from_local_users && !is_from_local_user) {
    return;
  }

  // Проверяем статус учётной записи получателя.
  const auto recipient = api_->get_userinfo_by_id(target_user_id);
  if (!recipient.has_value()) {
    return;
  }

  // Никогда не принимаем приглашения для деактивированных, приостановленных и заблокированных аккаунтов.
  if (recipient->is_deactivated) {
    return;
  }
  if (recipient->suspended) {
    return;
  }
  if (recipient->locked) {
    return;
  }

  // Выполняем вход пользователя в фоновом процессе, чтобы обойти состояние гонки
  // при обработке приглашений по федерации.
  const std::string room_id = event.room_id();
  api_->run_background_task(
      "retry_make_join",
      [this, target_user_id, room_id]() {
        this->retry_make_join(
            target_user_id,
            target_user_id,
            room_id,
            std::string(api::Membership::JOIN));
      });

  if (is_direct_message) {
    // Помечаем комнату как личный чат (m.direct) в account data пользователя.
    mark_room_as_direct_message(target_user_id, event.sender(), event.room_id());
  }
}

void InviteAutoAccepter::mark_room_as_direct_message(
    const std::string& user_id,
    const std::string& dm_user_id,
    const std::string& room_id) {
  auto existing = api_->get_global_account_data(user_id, api::AccountDataTypes::DIRECT);

  pcp::Json dm_map = pcp::Json::object();
  if (existing.has_value() && existing->is_object()) {
    dm_map = std::move(*existing);
  }

  const auto it = dm_map.find(dm_user_id);
  if (it == dm_map.end()) {
    dm_map[dm_user_id] = pcp::Json::array({room_id});
  } else {
    if (!it->is_array()) {
      throw std::runtime_error(
          "Expected list of room IDs in m.direct for user " + dm_user_id);
    }
    it->push_back(room_id);
  }

  api_->put_global_account_data(user_id, api::AccountDataTypes::DIRECT, dm_map);
}

void InviteAutoAccepter::retry_make_join(
    const std::string& sender,
    const std::string& target,
    const std::string& room_id,
    const std::string& new_membership) {
  double sleep_sec = 0.0;
  int retries = 0;
  EventPtr join_event = nullptr;
  auto log = auto_accept_logger();

  while (retries < MAX_JOIN_RETRIES) {
    try {
      api_->sleep_seconds(sleep_sec);
      join_event = api_->update_room_membership(sender, target, room_id, new_membership);
    } catch (const api::SynapseError& e) {
      if (e.code == api::HttpStatus::FORBIDDEN) {
        log->debug(
            "Update_room_membership was forbidden. This can sometimes be expected for "
            "remote invites. Exception: " +
            std::string(e.what()));
      } else {
        log->warning(
            "Update_room_membership raised the following unexpected (SynapseError) "
            "exception: " +
            std::string(e.what()));
      }
    } catch (const std::exception& e) {
      log->warning(
          "Update_room_membership raised the following unexpected exception: " +
          std::string(e.what()));
    }

    sleep_sec = static_cast<double>(1 << retries);
    ++retries;

    if (join_event != nullptr) {
      break;
    }
  }
}

}  // namespace pcp::events
