#include "pcp/server_notices/server_notices.hpp"

#include "pcp/storage/databases/main/admin_misc_stores.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/profile_filtering_tags.hpp"
#include "pcp/storage/databases/main/registration.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/storage/databases/main/stats_mau_metrics.hpp"

#include <stdexcept>
#include <utility>

namespace pcp::server_notices {

namespace {

std::shared_ptr<pcp::logging::Logger> manager_logger() {
  return pcp::logging::get_logger(
      "synapse.server_notices.server_notices_manager");
}

std::shared_ptr<pcp::logging::Logger> consent_logger() {
  return pcp::logging::get_logger(
      "synapse.server_notices.consent_server_notices");
}

std::shared_ptr<pcp::logging::Logger> resource_limits_logger() {
  return pcp::logging::get_logger(
      "synapse.server_notices.resource_limits_server_notices");
}

// Подставляет Python-шаблоны `%(key)s` и экранированные `%%` в строке.
[[nodiscard]] std::string substitute_percent_vars(
    std::string_view input,
    const std::map<std::string, std::string>& substs) {
  std::string out;
  out.reserve(input.size() + 32);

  std::size_t i = 0;
  while (i < input.size()) {
    if (input[i] != '%') {
      out.push_back(input[i]);
      ++i;
      continue;
    }

    if (i + 1 < input.size() && input[i + 1] == '%') {
      out.push_back('%');
      i += 2;
      continue;
    }

    if (i + 1 < input.size() && input[i + 1] == '(') {
      const std::size_t close_paren = input.find(")s", i + 2);
      if (close_paren != std::string_view::npos) {
        const std::string key(input.substr(i + 2, close_paren - (i + 2)));
        const auto it = substs.find(key);
        if (it != substs.end()) {
          out.append(it->second);
          i = close_paren + 2;
          continue;
        }
        throw std::out_of_range(
            "Missing substitution key in server notice template: " + key);
      }
    }

    out.push_back(input[i]);
    ++i;
  }

  return out;
}

// RAII-охранник удаления user_id из множества users_in_progress_.
class ScopedInProgressErase {
 public:
  ScopedInProgressErase(std::mutex& mutex,
                        std::unordered_set<std::string>& set,
                        std::string user_id)
      : mutex_(mutex), set_(set), user_id_(std::move(user_id)) {}

  ~ScopedInProgressErase() noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    set_.erase(user_id_);
  }

  ScopedInProgressErase(const ScopedInProgressErase&) = delete;
  ScopedInProgressErase& operator=(const ScopedInProgressErase&) = delete;

 private:
  std::mutex& mutex_;
  std::unordered_set<std::string>& set_;
  std::string user_id_;
};

}  // namespace

// ============================================================================
// copy_with_str_subst
// ============================================================================

pcp::Json copy_with_str_subst(
    const pcp::Json& value, const std::map<std::string, std::string>& substs) {
  if (value.is_string()) {
    return substitute_percent_vars(value.get_ref<const std::string&>(), substs);
  }
  if (value.is_array()) {
    pcp::Json arr = pcp::Json::array();
    for (const auto& elem : value) {
      arr.push_back(copy_with_str_subst(elem, substs));
    }
    return arr;
  }
  if (value.is_object()) {
    pcp::Json obj = pcp::Json::object();
    for (auto it = value.begin(); it != value.end(); ++it) {
      obj[it.key()] = copy_with_str_subst(it.value(), substs);
    }
    return obj;
  }
  return value;
}

// ============================================================================
// ServerNoticesManager
// ============================================================================

ServerNoticesManager::ServerNoticesManager(ServerNoticesRuntime runtime)
    : config_(runtime.config),
      store_(std::move(runtime.store)),
      storage_controllers_(std::move(runtime.storage_controllers)),
      notifier_(std::move(runtime.notifier)),
      hooks_(std::move(runtime.hooks)),
      server_notices_mxid_(
          runtime.config ? runtime.config->servernotices.server_notices_mxid
                         : std::nullopt),
      get_notice_room_lock_("get_notice_room_lock", runtime.clock, 1),
      notice_room_cache_(
          pcp::util::caches::LruCacheOptions<std::string,
                                             std::optional<std::string>>{
              .max_size = 10000,
              .clock = runtime.clock,
              .server_name = runtime.config
                                 ? runtime.config->server.server_name
                                 : std::string("localhost"),
              .cache_name = std::string("maybe_get_notice_room_for_user"),
          }) {}

pcp::events::EventPtr ServerNoticesManager::send_notice(
    const std::string& user_id,
    const pcp::Json& event_content,
    std::string_view type,
    const std::optional<std::string>& state_key) {
  if (!is_enabled()) {
    throw std::logic_error("Server notices not enabled");
  }
  if (!hooks_.create_and_send_nonmember_event) {
    throw std::runtime_error(
        "create_and_send_nonmember_event hook is not configured in "
        "ServerNoticesManager");
  }

  const std::string room_id = get_or_create_notice_room_for_user(user_id);
  const auto requester = pcp::types::create_requester(*server_notices_mxid_);

  pcp::Json event_dict{
      {"type", std::string(type)},
      {"room_id", room_id},
      {"sender", *server_notices_mxid_},
      {"content", event_content},
  };
  if (state_key.has_value()) {
    event_dict["state_key"] = *state_key;
  }

  const auto [event, stream_ordering] = hooks_.create_and_send_nonmember_event(
      requester, event_dict, /*ratelimit=*/false);
  (void)stream_ordering;
  return event;
}

std::optional<std::string> ServerNoticesManager::maybe_get_notice_room_for_user(
    const std::string& user_id) {
  if (!is_enabled()) {
    throw std::logic_error("Server notices not enabled");
  }

  if (auto cached = notice_room_cache_.get(user_id); cached.has_value()) {
    return *cached;
  }

  if (!store_ || !store_->roommember) {
    return std::nullopt;
  }

  // Привязываем инвалидацию нашего LRU-кэша к кэшу членства пользователя в комнатах.
  auto on_invalidate = [this, user_id]() {
    notice_room_cache_.invalidate(user_id);
  };

  const std::vector<std::string> memberships = {
      std::string(pcp::api::Membership::INVITE),
      std::string(pcp::api::Membership::JOIN),
  };

  const auto rooms =
      store_->roommember->get_rooms_for_local_user_where_membership_is(
          user_id, memberships, /*excluded_rooms=*/{}, on_invalidate);

  std::optional<std::string> found_room_id;
  for (const auto& room : rooms) {
    // Проверяем, состоит ли системный пользователь уведомлений в этой комнате.
    if (!store_->roommember->check_local_user_in_room(*server_notices_mxid_,
                                                      room.room_id)) {
      continue;
    }

    // Исключаем комнаты серверных объявлений (Server Announcements), если
    // системный пользователь также присутствует в них.
    if (store_->announcements &&
        store_->announcements->get_server_announcement_id(room.room_id)
            .has_value()) {
      continue;
    }

    found_room_id = room.room_id;
    break;
  }

  notice_room_cache_.set(user_id, found_room_id);
  return found_room_id;
}

std::string ServerNoticesManager::get_or_create_notice_room_for_user(
    const std::string& user_id) {
  if (!is_enabled()) {
    throw std::logic_error("Server notices not enabled");
  }

  // Линеаризуем поиск/создание комнаты на уровне user_id, чтобы исключить создание
  // дублирующих комнат системных уведомлений при одновременных событиях.
  auto guard = get_notice_room_lock_.queue(user_id);
  (void)guard;

  if (auto existing_room = maybe_get_notice_room_for_user(user_id);
      existing_room.has_value()) {
    // Обновляем имя, аватар и тему комнаты, если они изменились в конфигурации.
    if (config_) {
      update_room_info(*existing_room, pcp::api::EventTypes::Name, "name",
                       config_->servernotices.server_notices_room_name);
      update_room_info(*existing_room, pcp::api::EventTypes::RoomAvatar, "url",
                       config_->servernotices.server_notices_room_avatar_url);
      update_room_info(*existing_room, pcp::api::EventTypes::Topic, "topic",
                       config_->servernotices.server_notices_room_topic);
    }
    return *existing_room;
  }

  if (!hooks_.create_room) {
    throw std::runtime_error(
        "create_room hook is not configured in ServerNoticesManager");
  }

  const auto requester = pcp::types::create_requester(*server_notices_mxid_);

  // Создаём приватную комнату, в которой у пользователя недостаточно прав для отправки сообщений.
  pcp::Json room_config{
      {"preset", std::string(pcp::api::RoomCreationPreset::PRIVATE_CHAT)},
      {"power_level_content_override", pcp::Json{{"users_default", -10}}},
  };

  if (config_) {
    if (config_->servernotices.server_notices_room_name.has_value()) {
      room_config["name"] = *config_->servernotices.server_notices_room_name;
    }
    if (config_->servernotices.server_notices_room_topic.has_value()) {
      room_config["topic"] = *config_->servernotices.server_notices_room_topic;
    }
    if (config_->servernotices.server_notices_room_avatar_url.has_value()) {
      room_config["initial_state"] = pcp::Json::array({
          pcp::Json{
              {"type", std::string(pcp::api::EventTypes::RoomAvatar)},
              {"state_key", ""},
              {"content",
               pcp::Json{
                   {"url",
                    *config_->servernotices.server_notices_room_avatar_url},
               }},
          },
      });
    }
  }

  std::optional<pcp::Json> creator_join_profile;
  if (config_ &&
      (config_->servernotices.server_notices_mxid_display_name.has_value() ||
       config_->servernotices.server_notices_mxid_avatar_url.has_value())) {
    pcp::Json profile = pcp::Json::object();
    if (config_->servernotices.server_notices_mxid_display_name.has_value()) {
      profile["displayname"] =
          *config_->servernotices.server_notices_mxid_display_name;
    }
    if (config_->servernotices.server_notices_mxid_avatar_url.has_value()) {
      profile["avatar_url"] =
          *config_->servernotices.server_notices_mxid_avatar_url;
    }
    creator_join_profile = std::move(profile);
  }

  const auto [room_id, room_alias] = hooks_.create_room(
      requester, room_config, /*ratelimit=*/false, creator_join_profile,
      /*ignore_forced_encryption=*/true);
  (void)room_alias;

  maybe_invite_user_to_room(user_id, room_id);

  // Помечаем комнату тегом m.server_notice, чтобы клиенты отображали её в отдельном разделе.
  if (hooks_.add_tag_to_room) {
    hooks_.add_tag_to_room(user_id, room_id,
                           std::string(SERVER_NOTICE_ROOM_TAG),
                           pcp::Json::object());
  } else if (store_ && store_->tags) {
    const std::int64_t max_id = store_->tags->add_tag_to_room(
        user_id, room_id, std::string(SERVER_NOTICE_ROOM_TAG),
        pcp::Json::object());
    if (notifier_) {
      notifier_->on_new_event(pcp::types::StreamKeyType::ACCOUNT_DATA, max_id,
                              std::vector<std::string>{user_id});
    }
  }

  // Инвалидируем кэш, чтобы последующий вызов сразу увидел новую комнату.
  notice_room_cache_.invalidate(user_id);

  manager_logger()->info("Created server notices room " + room_id + " for " +
                         user_id);
  return room_id;
}

void ServerNoticesManager::maybe_invite_user_to_room(
    const std::string& user_id, const std::string& room_id) {
  if (!is_enabled()) {
    throw std::logic_error("Server notices not enabled");
  }

  if (store_ && store_->roommember) {
    const std::vector<std::string> memberships = {
        std::string(pcp::api::Membership::INVITE),
        std::string(pcp::api::Membership::JOIN),
    };
    const auto rooms =
        store_->roommember->get_rooms_for_local_user_where_membership_is(
            user_id, memberships);
    for (const auto& r : rooms) {
      if (r.room_id == room_id) {
        return;
      }
    }
  }

  if (!hooks_.update_membership) {
    throw std::runtime_error(
        "update_membership hook is not configured in ServerNoticesManager");
  }

  const auto target_uid = pcp::types::UserID::from_string(user_id);
  const auto sender_requester =
      pcp::types::create_requester(*server_notices_mxid_);

  (void)hooks_.update_membership(
      sender_requester, target_uid, room_id,
      std::string(pcp::api::Membership::INVITE), /*ratelimit=*/false);

  if (config_ && config_->servernotices.server_notices_auto_join) {
    const auto user_requester = pcp::types::create_requester(target_uid);
    (void)hooks_.update_membership(
        user_requester, target_uid, room_id,
        std::string(pcp::api::Membership::JOIN), /*ratelimit=*/false);
  }
}

void ServerNoticesManager::invalidate_notice_room_cache(
    const std::string& user_id) {
  notice_room_cache_.invalidate(user_id);
}

void ServerNoticesManager::invalidate_all_notice_room_cache() {
  notice_room_cache_.invalidate_all();
}

void ServerNoticesManager::update_room_info(
    const std::string& room_id,
    std::string_view state_type,
    std::string_view info_content_key,
    const std::optional<std::string>& info_value) {
  if (!storage_controllers_ || !storage_controllers_->state ||
      !hooks_.create_and_send_nonmember_event) {
    return;
  }

  const auto existing_event =
      storage_controllers_->state->get_current_state_event(
          room_id, std::string(state_type), "");

  std::optional<std::string> existing_value;
  if (existing_event && existing_event->content().is_object()) {
    const std::string key_str(info_content_key);
    const auto it = existing_event->content().find(key_str);
    if (it != existing_event->content().end() && it->is_string()) {
      existing_value = it->get<std::string>();
    }
  }

  const bool existing_empty =
      !existing_value.has_value() || existing_value->empty();
  const bool desired_empty = !info_value.has_value() || info_value->empty();

  if (existing_empty && desired_empty) {
    return;
  }
  if (!existing_empty && !desired_empty && *existing_value == *info_value) {
    return;
  }

  const auto requester = pcp::types::create_requester(*server_notices_mxid_);
  const pcp::Json event_dict{
      {"type", std::string(state_type)},
      {"room_id", room_id},
      {"sender", *server_notices_mxid_},
      {"state_key", ""},
      {"content",
       pcp::Json{{std::string(info_content_key), info_value.value_or("")}}},
  };

  (void)hooks_.create_and_send_nonmember_event(requester, event_dict,
                                               /*ratelimit=*/false);
}

// ============================================================================
// ConsentServerNotices
// ============================================================================

ConsentServerNotices::ConsentServerNotices(
    const pcp::config::HomeServerConfig& config,
    std::shared_ptr<pcp::storage::main::DataStore> store,
    std::shared_ptr<ServerNoticesManager> server_notices_manager)
    : config_(&config),
      store_(std::move(store)),
      server_notices_manager_(std::move(server_notices_manager)) {
  if (!config_->consent.user_consent_server_notice_content.has_value()) {
    return;
  }

  if (!server_notices_manager_ || !server_notices_manager_->is_enabled()) {
    throw pcp::config::ConfigError(
        "Server notices must be enabled to use "
        "user_consent_server_notice_content");
  }

  const auto& notice_content =
      *config_->consent.user_consent_server_notice_content;
  if (!notice_content.is_object() || !notice_content.contains("body")) {
    throw pcp::config::ConfigError(
        "user_consent_server_notice_content must be a mapping containing a "
        "'body' key");
  }

  consent_uri_builder_ = std::make_unique<pcp::api::ConsentURIBuilder>(
      config_->server.public_baseurl, config_->key.form_secret);
  enabled_ = true;
}

void ConsentServerNotices::maybe_send_server_notice_to_user(
    const std::string& user_id) {
  if (!enabled_ || !store_ || !store_->registration ||
      !server_notices_manager_ || !consent_uri_builder_) {
    return;
  }

  {
    std::lock_guard<std::mutex> lock(in_progress_mutex_);
    if (!users_in_progress_.insert(user_id).second) {
      consent_logger()->debug(
          "Consent server notice already in progress for " + user_id);
      return;
    }
  }
  ScopedInProgressErase guard(in_progress_mutex_, users_in_progress_, user_id);

  const auto user = store_->registration->get_user_by_id(user_id);
  if (!user.has_value()) {
    consent_logger()->debug("Ignoring unknown user for consent notice: " +
                            user_id);
    return;
  }

  if (user->is_guest && !config_->consent.user_consent_server_notice_to_guests) {
    return;
  }

  if (!config_->consent.user_consent_version.has_value()) {
    return;
  }
  const std::string& current_version = *config_->consent.user_consent_version;

  if (user->consent_version.has_value() &&
      *user->consent_version == current_version) {
    return;
  }
  if (user->consent_server_notice_sent.has_value() &&
      *user->consent_server_notice_sent == current_version) {
    return;
  }

  try {
    const std::string localpart = pcp::types::get_localpart_from_id(user_id);
    const std::string consent_uri =
        consent_uri_builder_->build_user_consent_uri(localpart);
    const pcp::Json content = copy_with_str_subst(
        *config_->consent.user_consent_server_notice_content,
        {{"consent_uri", consent_uri}});

    (void)server_notices_manager_->send_notice(user_id, content);
    store_->registration->user_set_consent_server_notice_sent(user_id,
                                                              current_version);
  } catch (const pcp::api::SynapseError& e) {
    consent_logger()->warning(
        "Failed to send consent server notice to " + user_id + ": " + e.msg);
  }
}

// ============================================================================
// ResourceLimitsServerNotices
// ============================================================================

ResourceLimitsServerNotices::ResourceLimitsServerNotices(
    const pcp::config::HomeServerConfig& config,
    std::shared_ptr<pcp::storage::main::DataStore> store,
    std::shared_ptr<pcp::storage::controllers::StorageControllers>
        storage_controllers,
    std::shared_ptr<pcp::api::AuthBlocking> auth_blocking,
    std::shared_ptr<ServerNoticesManager> server_notices_manager)
    : config_(&config),
      store_(std::move(store)),
      storage_controllers_(std::move(storage_controllers)),
      auth_blocking_(std::move(auth_blocking)),
      server_notices_manager_(std::move(server_notices_manager)),
      enabled_(config.server.limit_usage_by_mau && server_notices_manager_ &&
               server_notices_manager_->is_enabled() &&
               !config.server.hs_disabled) {}

void ResourceLimitsServerNotices::maybe_send_server_notice_to_user(
    const std::string& user_id) {
  if (!enabled_ || !store_ || !store_->mau || !server_notices_manager_ ||
      !auth_blocking_) {
    return;
  }

  try {
    // Отправляем уведомления только пользователям, учтённым в MAU.
    const auto last_seen = store_->mau->user_last_seen_monthly_active(user_id);
    if (!last_seen.has_value()) {
      return;
    }

    const auto room_id =
        server_notices_manager_->maybe_get_notice_room_for_user(user_id);

    bool currently_blocked = false;
    std::vector<std::string> remaining_pinned;
    if (room_id.has_value()) {
      std::tie(currently_blocked, remaining_pinned) =
          is_room_currently_blocked(*room_id);
    }

    std::optional<std::string> limit_msg;
    std::optional<std::string> limit_type;
    try {
      auth_blocking_->check_auth_blocking();
    } catch (const pcp::api::ResourceLimitError& e) {
      limit_msg = e.msg;
      limit_type = e.limit_type;
    }

    // Если предупреждения о MAU-лимите отключены, снимаем ранее выставленный баннер и выходим.
    if (limit_type.has_value() &&
        *limit_type == pcp::api::LimitBlockingTypes::MONTHLY_ACTIVE_USER &&
        !config_->server.mau_limit_alerting) {
      if (currently_blocked) {
        remove_limit_block_notice(user_id, remaining_pinned);
      }
      return;
    }

    if (currently_blocked && !limit_msg.has_value()) {
      remove_limit_block_notice(user_id, remaining_pinned);
    } else if (!currently_blocked && limit_msg.has_value()) {
      pcp::Json content{
          {"body", *limit_msg},
          {"msgtype", std::string(pcp::api::ServerNoticeMsgType)},
          {"server_notice_type",
           std::string(pcp::api::ServerNoticeLimitReached)},
      };
      if (config_->server.admin_contact.has_value()) {
        content["admin_contact"] = *config_->server.admin_contact;
      }
      if (limit_type.has_value()) {
        content["limit_type"] = *limit_type;
      }

      const auto notice_event =
          server_notices_manager_->send_notice(user_id, content);
      if (notice_event) {
        pcp::Json pinned_list = pcp::Json::array();
        for (const auto& ev_id : remaining_pinned) {
          pinned_list.push_back(ev_id);
        }
        pinned_list.push_back(notice_event->event_id());

        (void)server_notices_manager_->send_notice(
            user_id, pcp::Json{{"pinned", std::move(pinned_list)}},
            pcp::api::EventTypes::Pinned, "");
      }
    }
  } catch (const pcp::api::SynapseError& e) {
    resource_limits_logger()->warning(
        "Unable to send resource limit server notice to " + user_id + ": " +
        e.msg);
  }
}

std::pair<bool, std::vector<std::string>>
ResourceLimitsServerNotices::is_room_currently_blocked(
    const std::string& room_id) const {
  if (!storage_controllers_ || !storage_controllers_->state) {
    return {false, {}};
  }

  pcp::events::EventPtr pinned_state_event;
  try {
    pinned_state_event = storage_controllers_->state->get_current_state_event(
        room_id, std::string(pcp::api::EventTypes::Pinned), "");
  } catch (const pcp::api::AuthError&) {
    return {false, {}};
  }

  if (!pinned_state_event || !pinned_state_event->content().is_object()) {
    return {false, {}};
  }

  const auto pinned_it = pinned_state_event->content().find("pinned");
  if (pinned_it == pinned_state_event->content().end() ||
      !pinned_it->is_array()) {
    return {false, {}};
  }

  std::vector<std::string> referenced_events;
  referenced_events.reserve(pinned_it->size());
  for (const auto& elem : *pinned_it) {
    if (elem.is_string()) {
      referenced_events.push_back(elem.get<std::string>());
    }
  }

  if (referenced_events.empty() || !store_ || !store_->events_worker) {
    return {false, referenced_events};
  }

  const auto events_map = store_->events_worker->get_events(referenced_events);

  bool currently_blocked = false;
  std::vector<std::string> remaining_pinned;
  remaining_pinned.reserve(referenced_events.size());

  for (const auto& event_id : referenced_events) {
    const auto it = events_map.find(event_id);
    if (it != events_map.end() && it->second &&
        it->second->type() == pcp::api::EventTypes::Message &&
        it->second->content().is_object() &&
        it->second->content().contains("msgtype") &&
        it->second->content()["msgtype"].is_string() &&
        it->second->content()["msgtype"].get_ref<const std::string&>() ==
            pcp::api::ServerNoticeMsgType) {
      currently_blocked = true;
    } else {
      remaining_pinned.push_back(event_id);
    }
  }

  return {currently_blocked, std::move(remaining_pinned)};
}

void ResourceLimitsServerNotices::remove_limit_block_notice(
    const std::string& user_id,
    const std::vector<std::string>& remaining_pinned) {
  pcp::Json pinned_list = pcp::Json::array();
  for (const auto& ev_id : remaining_pinned) {
    pinned_list.push_back(ev_id);
  }
  (void)server_notices_manager_->send_notice(
      user_id, pcp::Json{{"pinned", std::move(pinned_list)}},
      pcp::api::EventTypes::Pinned, "");
}

// ============================================================================
// WorkerServerNoticesSender и ServerNoticesSender
// ============================================================================

void WorkerServerNoticesSender::on_user_syncing(
    const std::string& /*user_id*/) {}

void WorkerServerNoticesSender::on_user_ip(const std::string& /*user_id*/) {
  throw std::logic_error("on_user_ip unexpectedly called on worker");
}

ServerNoticesSender::ServerNoticesSender(
    const pcp::config::HomeServerConfig& config,
    std::shared_ptr<pcp::storage::main::DataStore> store,
    std::shared_ptr<pcp::storage::controllers::StorageControllers>
        storage_controllers,
    std::shared_ptr<pcp::api::AuthBlocking> auth_blocking,
    std::shared_ptr<ServerNoticesManager> server_notices_manager)
    : consent_notices_(std::make_unique<ConsentServerNotices>(
          config, store, server_notices_manager)),
      resource_limits_notices_(std::make_unique<ResourceLimitsServerNotices>(
          config,
          std::move(store),
          std::move(storage_controllers),
          std::move(auth_blocking),
          std::move(server_notices_manager))) {}

void ServerNoticesSender::on_user_syncing(const std::string& user_id) {
  notify_all(user_id);
}

void ServerNoticesSender::on_user_ip(const std::string& user_id) {
  notify_all(user_id);
}

void ServerNoticesSender::notify_all(const std::string& user_id) {
  if (consent_notices_) {
    consent_notices_->maybe_send_server_notice_to_user(user_id);
  }
  if (resource_limits_notices_) {
    resource_limits_notices_->maybe_send_server_notice_to_user(user_id);
  }
}

}  // namespace pcp::server_notices
