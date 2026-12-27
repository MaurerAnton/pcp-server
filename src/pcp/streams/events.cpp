// Реализация конфигурации пагинации, источников потоковых событий и агрегатора
// EventSources PCP Server.
// Перевод synapse/streams/__init__.py, synapse/streams/config.py,
// synapse/streams/events.py и обработчиков EventSource из
// synapse/handlers/{room,presence,typing,receipts,account_data}.py
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/streams/events.hpp"

#include "pcp/config/experimental_modules.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/http/servlet.hpp"
#include "pcp/http/site.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/storage/databases/main/account_data.hpp"
#include "pcp/storage/databases/main/admin_misc_stores.hpp"
#include "pcp/storage/databases/main/appservice_ips_lock.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/deviceinbox.hpp"
#include "pcp/storage/databases/main/devices.hpp"
#include "pcp/storage/databases/main/msc_stores.hpp"
#include "pcp/storage/databases/main/profile_filtering_tags.hpp"
#include "pcp/storage/databases/main/push_rule_pusher.hpp"
#include "pcp/storage/databases/main/receipts_presence.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/storage/databases/main/stream.hpp"
#include "pcp/storage/util/id_generators.hpp"
#include "pcp/util/caches/stream_change_cache.hpp"
#include "pcp/util/clock.hpp"

#include <algorithm>
#include <array>
#include <exception>
#include <sstream>
#include <unordered_set>

namespace pcp::streams {

namespace {

std::shared_ptr<pcp::logging::Logger> config_logger() {
  return pcp::logging::get_logger("synapse.streams.config");
}

std::shared_ptr<pcp::logging::Logger> events_logger() {
  return pcp::logging::get_logger("synapse.streams.events");
}

std::shared_ptr<pcp::logging::Logger> room_stream_logger() {
  return pcp::logging::get_logger("synapse.handlers.room");
}

pcp::metrics::Counter& presence_get_updates_counter() {
  static pcp::metrics::Counter counter(
      "synapse_presence_get_updates",
      "Number of calls to PresenceEventSource.get_new_events by lookup strategy",
      pcp::metrics::LabelNames{"type", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

// Проверяет, заинтересован ли сервис приложений в событиях комнаты room_id
// (соответствует ApplicationService.is_interested_in_room из synapse/appservice/__init__.py).
bool is_appservice_interested_in_room(
    const pcp::config::ApplicationService& service,
    const std::string& room_id,
    pcp::storage::main::DataStore* store) {
  if (service.is_room_id_in_namespace(room_id)) {
    return true;
  }
  if (store == nullptr) {
    return false;
  }

  if (store->room) {
    const auto aliases = store->room->get_room_aliases(room_id);
    for (const auto& alias : aliases) {
      if (service.is_room_alias_in_namespace(alias)) {
        return true;
      }
    }
  }

  if (store->appservice) {
    const auto as_users =
        store->appservice->get_app_service_users_in_room(room_id, service);
    if (!as_users.empty()) {
      return true;
    }
  }

  return false;
}

// Форматирует опциональный StreamToken для repr() в стиле Python.
std::string format_opt_token(const std::optional<pcp::types::StreamToken>& tok) {
  if (!tok.has_value()) {
    return "None";
  }
  return tok->debug_string();
}

// Форматирует значение StreamToken::FieldValue для диагностических логов.
std::string format_field_value(const pcp::types::StreamToken::FieldValue& val) {
  return std::visit(
      [](const auto& v) -> std::string {
        using T = std::decay_t<decltype(v)>;
        if constexpr (std::is_same_v<T, std::int64_t>) {
          return std::to_string(v);
        } else {
          return v.debug_string();
        }
      },
      val);
}

// Канонический перечень всех 13 потоков StreamKeyType.
constexpr std::array<pcp::types::StreamKeyType, 13> kAllStreamKeyTypes = {
    pcp::types::StreamKeyType::ROOM,
    pcp::types::StreamKeyType::PRESENCE,
    pcp::types::StreamKeyType::TYPING,
    pcp::types::StreamKeyType::RECEIPT,
    pcp::types::StreamKeyType::ACCOUNT_DATA,
    pcp::types::StreamKeyType::PUSH_RULES,
    pcp::types::StreamKeyType::TO_DEVICE,
    pcp::types::StreamKeyType::DEVICE_LIST,
    pcp::types::StreamKeyType::UN_PARTIAL_STATED_ROOMS,
    pcp::types::StreamKeyType::THREAD_SUBSCRIPTIONS,
    pcp::types::StreamKeyType::STICKY_EVENTS,
    pcp::types::StreamKeyType::QUARANTINED_MEDIA,
    pcp::types::StreamKeyType::PROFILE_UPDATES,
};

// Возвращает указатель на MultiWriterIdGenerator в DataStore для указанного потока
// (или nullptr, если генератор не подключён / поток TYPING).
pcp::storage::util::MultiWriterIdGenerator* get_id_generator_for_stream(
    pcp::storage::main::DataStore& store,
    pcp::types::StreamKeyType key) {
  using pcp::types::StreamKeyType;
  switch (key) {
    case StreamKeyType::ROOM:
      return store.stream ? store.stream->get_events_stream_id_generator().get()
                          : nullptr;
    case StreamKeyType::PRESENCE:
      return store.presence ? &store.presence->get_presence_stream_id_gen()
                            : nullptr;
    case StreamKeyType::TYPING:
      return nullptr;
    case StreamKeyType::RECEIPT:
      return store.receipts ? &store.receipts->get_receipts_stream_id_gen()
                            : nullptr;
    case StreamKeyType::ACCOUNT_DATA:
      return store.account_data
                 ? &store.account_data->get_account_data_id_generator()
                 : nullptr;
    case StreamKeyType::PUSH_RULES:
      return store.push_rules
                 ? &store.push_rules->get_push_rules_stream_id_gen()
                 : nullptr;
    case StreamKeyType::TO_DEVICE:
      return store.deviceinbox
                 ? &store.deviceinbox->get_to_device_id_generator()
                 : nullptr;
    case StreamKeyType::DEVICE_LIST:
      return store.devices ? &store.devices->get_device_stream_id_generator()
                           : nullptr;
    case StreamKeyType::UN_PARTIAL_STATED_ROOMS:
      return store.room
                 ? &store.room->get_un_partial_stated_rooms_id_generator()
                 : nullptr;
    case StreamKeyType::THREAD_SUBSCRIPTIONS:
      return store.msc.thread_subscriptions
                 ? &store.msc.thread_subscriptions
                        ->get_thread_subscriptions_stream_id_generator()
                 : nullptr;
    case StreamKeyType::STICKY_EVENTS:
      return store.msc.sticky_events
                 ? &store.msc.sticky_events
                        ->get_sticky_events_stream_id_generator()
                 : nullptr;
    case StreamKeyType::QUARANTINED_MEDIA:
      return store.room
                 ? &store.room->get_quarantined_media_stream_id_generator()
                 : nullptr;
    case StreamKeyType::PROFILE_UPDATES:
      return store.profile
                 ? &store.profile->get_profile_updates_stream_id_generator()
                 : nullptr;
  }
  return nullptr;
}

}  // namespace

// ============================================================================
// PaginationConfig (synapse/streams/config.py)
// ============================================================================

PaginationConfig PaginationConfig::from_request(
    const pcp::storage::main::DataStore& store,
    const pcp::http::SynapseRequest& request,
    std::int64_t default_limit,
    pcp::api::Direction default_dir) {
  return from_request(store.instance_map_resolver(), request, default_limit,
                      default_dir);
}

PaginationConfig PaginationConfig::from_request(
    const pcp::types::InstanceMapResolver* resolver,
    const pcp::http::SynapseRequest& request,
    std::int64_t default_limit,
    pcp::api::Direction default_dir) {
  const auto direction =
      pcp::http::parse_enum<pcp::api::Direction>(request, "dir", default_dir)
          .value_or(default_dir);

  const auto from_tok_str = pcp::http::parse_string(request, "from");
  const auto to_tok_str = pcp::http::parse_string(request, "to");

  std::optional<pcp::types::StreamToken> from_tok;
  try {
    if (from_tok_str.has_value()) {
      if (*from_tok_str == "END") {
        // Обратная совместимость со старыми клиентами Matrix.
        from_tok = std::nullopt;
      } else if (!from_tok_str->empty()) {
        if (resolver != nullptr) {
          from_tok = pcp::types::StreamToken::from_string(*resolver, *from_tok_str);
        } else {
          from_tok = pcp::types::StreamToken::from_string(*from_tok_str);
        }
      }
    }
  } catch (const std::exception&) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "'from' parameter is invalid");
  }

  std::optional<pcp::types::StreamToken> to_tok;
  try {
    if (to_tok_str.has_value() && !to_tok_str->empty()) {
      if (resolver != nullptr) {
        to_tok = pcp::types::StreamToken::from_string(*resolver, *to_tok_str);
      } else {
        to_tok = pcp::types::StreamToken::from_string(*to_tok_str);
      }
    }
  } catch (const std::exception&) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "'to' parameter is invalid");
  }

  std::int64_t limit = pcp::http::parse_integer_or(request, "limit", default_limit);
  limit = std::min(limit, MAX_LIMIT);

  try {
    return PaginationConfig(std::move(from_tok), std::move(to_tok), direction,
                            limit);
  } catch (const std::exception&) {
    config_logger()->exception("Failed to create pagination config");
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "Invalid request.");
  }
}

PaginationConfig PaginationConfig::from_request(
    const pcp::http::SynapseRequest& request,
    std::int64_t default_limit,
    pcp::api::Direction default_dir) {
  return from_request(static_cast<const pcp::types::InstanceMapResolver*>(nullptr),
                      request, default_limit, default_dir);
}

PaginationConfig PaginationConfig::from_types(
    const pcp::types::PaginationConfig& cfg) {
  return PaginationConfig(cfg.from_token, cfg.to_token, cfg.direction, cfg.limit);
}

pcp::types::PaginationConfig PaginationConfig::to_types() const {
  pcp::types::PaginationConfig out;
  out.from_token = from_token;
  out.to_token = to_token;
  out.direction = direction;
  out.limit = limit;
  return out;
}

std::string PaginationConfig::repr() const {
  std::ostringstream oss;
  oss << "PaginationConfig(from_tok=" << format_opt_token(from_token)
      << ", to_tok=" << format_opt_token(to_token)
      << ", direction='" << pcp::api::to_string(direction)
      << "', limit=" << limit << ')';
  return oss.str();
}

std::ostream& operator<<(std::ostream& os, const PaginationConfig& config) {
  return os << config.repr();
}

// ============================================================================
// 1. RoomEventSource (synapse/handlers/room.py)
// ============================================================================

RoomEventSource::RoomEventSource(
    std::shared_ptr<pcp::storage::main::DataStore> store)
    : store_(std::move(store)) {}

pcp::types::RoomStreamToken RoomEventSource::get_current_key() {
  if (store_) {
    return store_->get_room_max_token();
  }
  std::lock_guard<std::mutex> lock(fallback_mutex_);
  return fallback_key_;
}

pcp::types::RoomStreamToken RoomEventSource::get_current_key_for_room(
    const std::string& room_id) {
  if (store_ && store_->stream) {
    return store_->stream->get_current_room_stream_token_for_room_id(room_id);
  }
  return get_current_key();
}

std::pair<std::vector<pcp::events::EventPtr>, pcp::types::RoomStreamToken>
RoomEventSource::get_new_events(
    const pcp::types::UserID& user,
    const pcp::types::RoomStreamToken& from_key_in,
    std::optional<std::int64_t> limit,
    bool /*is_guest*/,
    const std::vector<std::string>& room_ids,
    const std::optional<std::string>& /*explicit_room_id*/) {
  pcp::types::RoomStreamToken to_key = get_current_key();
  pcp::types::RoomStreamToken from_key = from_key_in;

  if (from_key.topological.has_value()) {
    room_stream_logger()->warning(
        "Stream has topological part!!!! " + from_key.debug_string());
    from_key = pcp::types::RoomStreamToken(from_key.stream);
  }

  if (!store_) {
    return {{}, to_key};
  }

  const std::string user_str = user.to_string();
  if (store_->appservice) {
    const auto app_service =
        store_->appservice->get_app_service_by_user_id(user_str);
    if (app_service.has_value()) {
      // Пользователи сервисов приложений больше не поддерживают прямой /sync.
      // См. https://github.com/matrix-org/matrix-doc/issues/1144
      throw std::logic_error(
          "Application service users using /sync or /events directly are not "
          "supported");
    }
  }

  if (!store_->stream) {
    return {{}, to_key};
  }

  std::vector<pcp::events::EventPtr> room_events =
      store_->stream->get_membership_changes_for_user(user_str, from_key, to_key);

  const std::int64_t effective_limit =
      (limit.has_value() && *limit > 0) ? *limit : 10;

  const auto room_to_events = store_->stream->get_room_events_stream_for_rooms(
      room_ids, from_key, to_key, pcp::api::Direction::FORWARDS, effective_limit);

  std::vector<pcp::events::EventPtr> events;
  std::unordered_set<std::string> seen_event_ids;
  events.reserve(room_events.size() + room_to_events.size());

  for (auto& ev : room_events) {
    if (ev && seen_event_ids.insert(ev->event_id()).second) {
      events.push_back(std::move(ev));
    }
  }
  for (const auto& [rid, page] : room_to_events) {
    (void)rid;
    for (const auto& ev : page.events) {
      if (ev && seen_event_ids.insert(ev->event_id()).second) {
        events.push_back(ev);
      }
    }
  }

  // Сортируем все события по возрастанию stream_ordering (как в upstream room.py).
  std::stable_sort(
      events.begin(), events.end(),
      [](const pcp::events::EventPtr& a, const pcp::events::EventPtr& b) {
        const std::int64_t ord_a =
            a->internal_metadata().stream_ordering().value_or(0);
        const std::int64_t ord_b =
            b->internal_metadata().stream_ordering().value_or(0);
        return ord_a < ord_b;
      });

  if (limit.has_value() && *limit > 0 &&
      events.size() > static_cast<std::size_t>(*limit)) {
    events.resize(static_cast<std::size_t>(*limit));
  }

  pcp::types::RoomStreamToken end_key = to_key;
  if (!events.empty()) {
    const auto last_ordering =
        events.back()->internal_metadata().stream_ordering();
    if (last_ordering.has_value()) {
      end_key = pcp::types::RoomStreamToken(*last_ordering);
    }
  }

  return {std::move(events), std::move(end_key)};
}

void RoomEventSource::set_fallback_key(pcp::types::RoomStreamToken key) {
  std::lock_guard<std::mutex> lock(fallback_mutex_);
  fallback_key_ = std::move(key);
}

// ============================================================================
// 2. PresenceEventSource (synapse/handlers/presence.py)
// ============================================================================

PresenceEventSource::PresenceEventSource(
    std::shared_ptr<pcp::storage::main::DataStore> store,
    std::string server_name,
    std::set<std::string> rooms_to_exclude_from_presence,
    std::shared_ptr<PresenceRouterInterface> presence_router,
    CurrentStatesLookup current_states_lookup)
    : store_(std::move(store)),
      server_name_(std::move(server_name)),
      rooms_to_exclude_from_presence_(std::move(rooms_to_exclude_from_presence)),
      presence_router_(std::move(presence_router)),
      current_states_lookup_(std::move(current_states_lookup)) {
  if (store_ && rooms_to_exclude_from_presence_.empty()) {
    const auto& excluded = store_->config().server.rooms_to_exclude_from_presence;
    rooms_to_exclude_from_presence_.insert(excluded.begin(), excluded.end());
  }
  if (server_name_.empty() && store_) {
    server_name_ = store_->server_name();
  }
}

std::int64_t PresenceEventSource::get_current_key() {
  if (store_ && store_->presence) {
    return store_->presence->get_current_presence_token();
  }
  std::lock_guard<std::mutex> lock(hooks_mutex_);
  return fallback_key_;
}

std::pair<std::vector<pcp::api::UserPresenceState>, std::int64_t>
PresenceEventSource::get_new_events(
    const pcp::types::UserID& user,
    const std::int64_t& from_key,
    std::optional<std::int64_t> limit,
    bool is_guest,
    const std::vector<std::string>& room_ids,
    const std::optional<std::string>& explicit_room_id) {
  return get_new_events_with_options(user, from_key, limit, is_guest, room_ids,
                                     explicit_room_id, /*include_offline=*/true);
}

std::pair<std::vector<pcp::api::UserPresenceState>, std::int64_t>
PresenceEventSource::get_new_events_with_options(
    const pcp::types::UserID& user,
    std::optional<std::int64_t> from_key,
    std::optional<std::int64_t> /*limit*/,
    bool /*is_guest*/,
    const std::vector<std::string>& /*room_ids*/,
    const std::optional<std::string>& explicit_room_id,
    bool include_offline) {
  const std::int64_t max_token = get_current_key();
  if (!store_ || !store_->presence) {
    return {{}, max_token};
  }

  const std::string user_id = user.to_string();
  auto& stream_change_cache = store_->presence->presence_stream_cache();

  if (from_key.has_value()) {
    if (store_->presence->should_user_receive_full_presence_with_token(
            user_id, *from_key)) {
      // Модуль потребовал выдать пользователю полный снимок онлайн-присутствия.
      from_key = std::nullopt;
      include_offline = false;
    }
  }

  if (from_key.has_value() && *from_key == max_token) {
    // Защита от зацикливания /sync при опережающих позициях MultiWriterIdGenerator
    // (см. https://github.com/matrix-org/synapse/issues/5503).
    return {{}, max_token};
  }

  std::shared_ptr<PresenceRouterInterface> router;
  {
    std::lock_guard<std::mutex> lock(hooks_mutex_);
    router = presence_router_;
  }

  std::unordered_set<std::string> additional_users_interested_in;
  if (router) {
    auto router_res = router->get_interested_users(user_id);
    if (router_res.all_users) {
      auto updates =
          filter_all_presence_updates_for_user(user_id, include_offline, from_key);
      return {std::move(updates), max_token};
    }
    additional_users_interested_in = std::move(router_res.users);
  }

  // Пользователь всегда заинтересован в собственном статусе присутствия.
  additional_users_interested_in.insert(user_id);

  if (explicit_room_id.has_value() && store_->roommember) {
    const auto room_users =
        store_->roommember->get_users_in_room(*explicit_room_id);
    additional_users_interested_in.insert(room_users.begin(), room_users.end());
  }

  std::unordered_set<std::string> interested_and_updated_users;

  if (from_key.has_value()) {
    const auto cache_res =
        stream_change_cache.get_all_entities_changed(*from_key);
    if (cache_res.hit()) {
      const auto& updated_users = cache_res.entities();
      presence_get_updates_counter()
          .labels(pcp::metrics::LabelValues{"stream", server_name_})
          .inc();

      std::unordered_set<std::string> updated_set(updated_users.begin(),
                                                  updated_users.end());

      std::set<std::string> my_rooms;
      if (store_->roommember) {
        my_rooms = store_->roommember->get_rooms_for_user(user_id);
        if (!rooms_to_exclude_from_presence_.empty()) {
          for (const auto& excluded_room : rooms_to_exclude_from_presence_) {
            my_rooms.erase(excluded_room);
          }
        }

        const auto rooms_by_user =
            store_->roommember->get_rooms_for_users(updated_users);
        for (const auto& [updated_user, rooms] : rooms_by_user) {
          for (const auto& room_id : rooms) {
            if (my_rooms.contains(room_id)) {
              interested_and_updated_users.insert(updated_user);
              break;
            }
          }
        }
      }

      for (const auto& extra_user : additional_users_interested_in) {
        if (updated_set.contains(extra_user)) {
          interested_and_updated_users.insert(extra_user);
        }
      }
    } else {
      presence_get_updates_counter()
          .labels(pcp::metrics::LabelValues{"full", server_name_})
          .inc();

      std::unordered_set<std::string> users_interested_in =
          additional_users_interested_in;
      if (store_->roommember) {
        const auto shared = store_->roommember->get_users_who_share_room_with_user(
            user_id, rooms_to_exclude_from_presence_);
        users_interested_in.insert(shared.begin(), shared.end());
      }
      interested_and_updated_users =
          stream_change_cache.get_entities_changed(users_interested_in, *from_key);
    }
  } else {
    interested_and_updated_users = additional_users_interested_in;
    if (store_->roommember) {
      const auto shared = store_->roommember->get_users_who_share_room_with_user(
          user_id, rooms_to_exclude_from_presence_);
      interested_and_updated_users.insert(shared.begin(), shared.end());
    }
  }

  std::vector<std::string> user_list(interested_and_updated_users.begin(),
                                     interested_and_updated_users.end());
  const auto users_to_state = fetch_current_states(user_list);

  std::vector<pcp::api::UserPresenceState> presence_updates;
  presence_updates.reserve(users_to_state.size());
  for (const auto& [uid, state] : users_to_state) {
    (void)uid;
    presence_updates.push_back(state);
  }

  if (!include_offline) {
    presence_updates = filter_offline_presence_state(presence_updates);
  }

  return {std::move(presence_updates), max_token};
}

std::vector<pcp::api::UserPresenceState>
PresenceEventSource::filter_all_presence_updates_for_user(
    const std::string& user_id,
    bool include_offline,
    std::optional<std::int64_t> from_key) {
  std::optional<std::vector<std::string>> updated_users;
  if (from_key.has_value() && *from_key != 0) {
    const auto cache_res =
        store_->presence->presence_stream_cache().get_all_entities_changed(
            *from_key);
    if (cache_res.hit()) {
      updated_users = cache_res.entities();
    }
  }

  std::vector<pcp::api::UserPresenceState> presence_updates;
  if (updated_users.has_value()) {
    const auto users_to_state = fetch_current_states(*updated_users);
    presence_updates.reserve(users_to_state.size());
    for (const auto& [uid, state] : users_to_state) {
      (void)uid;
      presence_updates.push_back(state);
    }
    if (!include_offline) {
      presence_updates = filter_offline_presence_state(presence_updates);
    }
  } else {
    const auto users_to_state =
        store_->presence->get_presence_for_all_users(include_offline);
    presence_updates.reserve(users_to_state.size());
    for (const auto& [uid, state] : users_to_state) {
      (void)uid;
      presence_updates.push_back(state);
    }
  }

  std::shared_ptr<PresenceRouterInterface> router;
  {
    std::lock_guard<std::mutex> lock(hooks_mutex_);
    router = presence_router_;
  }
  if (router) {
    auto routed = router->get_users_for_states(presence_updates);
    const auto it = routed.find(user_id);
    if (it != routed.end()) {
      return std::move(it->second);
    }
    return {};
  }

  return presence_updates;
}

std::map<std::string, pcp::api::UserPresenceState>
PresenceEventSource::fetch_current_states(
    const std::vector<std::string>& user_ids) {
  if (user_ids.empty()) {
    return {};
  }

  CurrentStatesLookup lookup;
  {
    std::lock_guard<std::mutex> lock(hooks_mutex_);
    lookup = current_states_lookup_;
  }

  if (lookup) {
    return lookup(user_ids);
  }

  if (store_ && store_->presence) {
    auto states = store_->presence->get_presence_for_users(user_ids);
    for (const auto& uid : user_ids) {
      if (!states.contains(uid)) {
        states.emplace(uid, pcp::api::UserPresenceState::default_state(uid));
      }
    }
    return states;
  }

  return {};
}

std::vector<pcp::api::UserPresenceState>
PresenceEventSource::filter_offline_presence_state(
    const std::vector<pcp::api::UserPresenceState>& states) {
  std::vector<pcp::api::UserPresenceState> filtered;
  filtered.reserve(states.size());
  for (const auto& state : states) {
    if (state.state != pcp::api::PresenceState::OFFLINE) {
      filtered.push_back(state);
    }
  }
  return filtered;
}

void PresenceEventSource::set_presence_router(
    std::shared_ptr<PresenceRouterInterface> router) {
  std::lock_guard<std::mutex> lock(hooks_mutex_);
  presence_router_ = std::move(router);
}

void PresenceEventSource::set_current_states_lookup(CurrentStatesLookup lookup) {
  std::lock_guard<std::mutex> lock(hooks_mutex_);
  current_states_lookup_ = std::move(lookup);
}

void PresenceEventSource::set_fallback_key(std::int64_t key) {
  std::lock_guard<std::mutex> lock(hooks_mutex_);
  fallback_key_ = key;
}

// ============================================================================
// 3. TypingNotificationEventSource (synapse/handlers/typing.py)
// ============================================================================

TypingNotificationEventSource::TypingNotificationEventSource(
    std::shared_ptr<pcp::storage::main::DataStore> store,
    std::string server_name,
    std::shared_ptr<TypingStateProvider> provider)
    : store_(std::move(store)),
      server_name_(std::move(server_name)),
      provider_(std::move(provider)) {
  if (server_name_.empty() && store_) {
    server_name_ = store_->server_name();
  }
}

std::int64_t TypingNotificationEventSource::get_current_key() {
  std::shared_ptr<TypingStateProvider> provider;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!provider_) {
      return latest_room_serial_;
    }
    provider = provider_;
  }
  return provider->latest_room_serial();
}

std::pair<std::vector<pcp::Json>, std::int64_t>
TypingNotificationEventSource::get_new_events(
    const pcp::types::UserID& user,
    const std::int64_t& from_key,
    std::optional<std::int64_t> /*limit*/,
    bool /*is_guest*/,
    const std::vector<std::string>& room_ids,
    const std::optional<std::string>& /*explicit_room_id*/) {
  return get_new_events_in_range(user, from_key, std::nullopt, room_ids);
}

std::pair<std::vector<pcp::Json>, std::int64_t>
TypingNotificationEventSource::get_new_events_in_range(
    const pcp::types::UserID& /*user*/,
    std::int64_t from_key,
    std::optional<std::int64_t> to_key,
    const std::vector<std::string>& room_ids) {
  TypingSnapshot snap;
  std::shared_ptr<TypingStateProvider> provider;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    provider = provider_;
    if (!provider) {
      snap.latest_room_serial = latest_room_serial_;
      snap.room_serials = room_serials_;
      snap.room_typing = room_typing_;
    }
  }
  if (provider) {
    snap = provider->snapshot();
  }

  std::vector<pcp::Json> events;
  for (const auto& room_id : room_ids) {
    const auto it = snap.room_serials.find(room_id);
    if (it == snap.room_serials.end()) {
      continue;
    }
    const std::int64_t serial = it->second;
    if (serial <= from_key || (to_key.has_value() && serial > *to_key)) {
      continue;
    }
    const auto typing_it = snap.room_typing.find(room_id);
    static const std::set<std::string> kEmptySet;
    const auto& typing_users =
        (typing_it != snap.room_typing.end()) ? typing_it->second : kEmptySet;
    events.push_back(make_typing_event(room_id, typing_users));
  }

  return {std::move(events), snap.latest_room_serial};
}

std::pair<std::vector<pcp::Json>, std::int64_t>
TypingNotificationEventSource::get_new_events_as(
    const std::int64_t& from_key,
    std::int64_t limit,
    const pcp::config::ApplicationService& service) {
  TypingSnapshot snap;
  std::shared_ptr<TypingStateProvider> provider;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    provider = provider_;
    if (!provider) {
      snap.latest_room_serial = latest_room_serial_;
      snap.room_serials = room_serials_;
      snap.room_typing = room_typing_;
    }
  }
  if (provider) {
    snap = provider->snapshot();
  }

  std::vector<pcp::Json> events;
  static const std::set<std::string> kEmptySet;

  for (const auto& [room_id, serial] : snap.room_serials) {
    if (serial <= from_key) {
      continue;
    }
    if (!is_appservice_interested_in_room(service, room_id, store_.get())) {
      continue;
    }
    const auto typing_it = snap.room_typing.find(room_id);
    const auto& typing_users =
        (typing_it != snap.room_typing.end()) ? typing_it->second : kEmptySet;
    events.push_back(make_typing_event(room_id, typing_users));
    if (limit > 0 && events.size() >= static_cast<std::size_t>(limit)) {
      break;
    }
  }

  return {std::move(events), snap.latest_room_serial};
}

void TypingNotificationEventSource::set_provider(
    std::shared_ptr<TypingStateProvider> provider) {
  std::lock_guard<std::mutex> lock(mutex_);
  provider_ = std::move(provider);
}

std::int64_t TypingNotificationEventSource::set_room_typing(
    const std::string& room_id, std::set<std::string> typing_user_ids) {
  std::lock_guard<std::mutex> lock(mutex_);
  ++latest_room_serial_;
  room_serials_[room_id] = latest_room_serial_;
  room_typing_[room_id] = std::move(typing_user_ids);
  return latest_room_serial_;
}

std::set<std::string> TypingNotificationEventSource::get_room_typing(
    const std::string& room_id) const {
  std::lock_guard<std::mutex> lock(mutex_);
  const auto it = room_typing_.find(room_id);
  if (it == room_typing_.end()) {
    return {};
  }
  return it->second;
}

std::optional<std::int64_t> TypingNotificationEventSource::get_room_serial(
    const std::string& room_id) const {
  std::lock_guard<std::mutex> lock(mutex_);
  const auto it = room_serials_.find(room_id);
  if (it == room_serials_.end()) {
    return std::nullopt;
  }
  return it->second;
}

pcp::Json TypingNotificationEventSource::make_typing_event(
    const std::string& room_id, const std::set<std::string>& user_ids) {
  pcp::Json ids = pcp::Json::array();
  for (const auto& uid : user_ids) {
    ids.push_back(uid);
  }
  return pcp::Json{
      {"type", std::string(pcp::api::EduTypes::TYPING)},
      {"room_id", room_id},
      {"content", pcp::Json{{"user_ids", std::move(ids)}}},
  };
}

// ============================================================================
// 4. ReceiptEventSource (synapse/handlers/receipts.py)
// ============================================================================

ReceiptEventSource::ReceiptEventSource(
    std::shared_ptr<pcp::storage::main::DataStore> store)
    : store_(std::move(store)) {}

bool ReceiptEventSource::read_receipt_should_be_shared(
    std::string_view receipt_type,
    const std::string& room_id,
    const std::set<std::string>& announcement_room_ids) {
  return receipt_type != pcp::api::ReceiptTypes::READ_PRIVATE &&
         !announcement_room_ids.contains(room_id);
}

std::vector<pcp::Json> ReceiptEventSource::filter_out_private_receipts(
    const std::vector<pcp::Json>& rooms,
    std::string_view user_id,
    const std::set<std::string>& announcement_room_ids) {
  return filter_private_receipts(
      rooms,
      [user_id](std::string_view receipt_user_id) {
        return receipt_user_id == user_id;
      },
      announcement_room_ids);
}

std::vector<pcp::Json> ReceiptEventSource::filter_private_receipts(
    const std::vector<pcp::Json>& rooms,
    const std::function<bool(std::string_view)>& is_visible,
    const std::set<std::string>& announcement_room_ids) {
  std::vector<pcp::Json> result;
  result.reserve(rooms.size());

  for (const auto& room : rooms) {
    if (!room.is_object() || !room.contains("room_id") ||
        !room["room_id"].is_string()) {
      continue;
    }
    const std::string room_id = room["room_id"].get<std::string>();
    const auto content_it = room.find("content");
    if (content_it == room.end() || !content_it->is_object()) {
      continue;
    }

    pcp::Json filtered_content = pcp::Json::object();

    for (const auto& [event_id, orig_event_content] : content_it->items()) {
      if (!orig_event_content.is_object()) {
        continue;
      }

      bool all_shared = true;
      for (const auto& [receipt_type, _] : orig_event_content.items()) {
        if (!read_receipt_should_be_shared(receipt_type, room_id,
                                           announcement_room_ids)) {
          all_shared = false;
          break;
        }
      }

      pcp::Json event_content;
      if (all_shared) {
        event_content = orig_event_content;
      } else {
        event_content = pcp::Json::object();
        for (const auto& [receipt_type, orig_receipt_value] :
             orig_event_content.items()) {
          if (!orig_receipt_value.is_object()) {
            continue;
          }
          if (!read_receipt_should_be_shared(receipt_type, room_id,
                                             announcement_room_ids)) {
            pcp::Json filtered_users = pcp::Json::object();
            for (const auto& [receipt_user_id, receipt_user_value] :
                 orig_receipt_value.items()) {
              if (is_visible(receipt_user_id)) {
                filtered_users[receipt_user_id] = receipt_user_value;
              }
            }
            if (!filtered_users.empty()) {
              event_content[receipt_type] = std::move(filtered_users);
            }
          } else if (!orig_receipt_value.empty()) {
            event_content[receipt_type] = orig_receipt_value;
          }
        }
      }

      if (!event_content.empty()) {
        filtered_content[event_id] = std::move(event_content);
      }
    }

    if (!filtered_content.empty()) {
      pcp::Json new_room = pcp::Json::object();
      for (const auto& [k, v] : room.items()) {
        if (k != "content") {
          new_room[k] = v;
        }
      }
      new_room["content"] = std::move(filtered_content);
      result.push_back(std::move(new_room));
    }
  }

  return result;
}

pcp::types::MultiWriterStreamToken ReceiptEventSource::get_current_key() {
  if (store_ && store_->receipts) {
    return store_->receipts->get_max_receipt_stream_id();
  }
  std::lock_guard<std::mutex> lock(fallback_mutex_);
  return fallback_key_;
}

std::pair<std::vector<pcp::Json>, pcp::types::MultiWriterStreamToken>
ReceiptEventSource::get_new_events(
    const pcp::types::UserID& user,
    const pcp::types::MultiWriterStreamToken& from_key,
    std::optional<std::int64_t> /*limit*/,
    bool /*is_guest*/,
    const std::vector<std::string>& room_ids,
    const std::optional<std::string>& /*explicit_room_id*/) {
  return get_new_events_in_range(user, from_key, std::nullopt, room_ids);
}

std::pair<std::vector<pcp::Json>, pcp::types::MultiWriterStreamToken>
ReceiptEventSource::get_new_events_in_range(
    const pcp::types::UserID& user,
    const pcp::types::MultiWriterStreamToken& from_key,
    const std::optional<pcp::types::MultiWriterStreamToken>& to_key_opt,
    const std::vector<std::string>& room_ids) {
  const pcp::types::MultiWriterStreamToken to_key =
      to_key_opt.has_value() ? *to_key_opt : get_current_key();

  if (from_key == to_key || !store_ || !store_->receipts) {
    return {{}, to_key};
  }

  auto events = store_->receipts->get_linearized_receipts_for_rooms(
      room_ids, to_key, from_key);

  std::set<std::string> announcement_rooms;
  if (store_->announcements) {
    announcement_rooms = store_->announcements->get_server_announcement_room_ids();
  }

  events = filter_out_private_receipts(events, user.to_string(), announcement_rooms);
  return {std::move(events), to_key};
}

std::pair<std::vector<pcp::Json>, pcp::types::MultiWriterStreamToken>
ReceiptEventSource::get_new_events_as(
    const pcp::types::MultiWriterStreamToken& from_key,
    std::int64_t limit,
    const pcp::config::ApplicationService& service) {
  return get_new_events_as_in_range(from_key, get_current_key(), service,
                                    limit > 0 ? limit : 100);
}

std::pair<std::vector<pcp::Json>, pcp::types::MultiWriterStreamToken>
ReceiptEventSource::get_new_events_as_in_range(
    const pcp::types::MultiWriterStreamToken& from_key,
    const pcp::types::MultiWriterStreamToken& to_key,
    const pcp::config::ApplicationService& service,
    std::int64_t limit) {
  if (from_key == to_key || !store_ || !store_->receipts) {
    return {{}, to_key};
  }

  // Позиция <= 1 означает первую доставку квитанций сервису приложений:
  // не пересылаем всю историю с начала времён, а берём самые свежие (BACKWARDS).
  const bool is_first_receipt_delivery = from_key.stream <= 1;
  const auto order = is_first_receipt_delivery ? pcp::api::Direction::BACKWARDS
                                               : pcp::api::Direction::FORWARDS;

  auto batch = store_->receipts->get_linearized_receipts_for_all_rooms(
      to_key, from_key, limit > 0 ? limit : 100, order);

  std::vector<pcp::Json> events;
  events.reserve(batch.room_edus.size());
  for (auto& [room_id, edu] : batch.room_edus) {
    if (!is_appservice_interested_in_room(service, room_id, store_.get())) {
      continue;
    }
    events.push_back(std::move(edu));
  }

  std::set<std::string> announcement_rooms;
  if (store_->announcements) {
    announcement_rooms = store_->announcements->get_server_announcement_room_ids();
  }

  events = filter_private_receipts(
      events,
      [&service](std::string_view receipt_user_id) {
        return service.is_interested_in_user(receipt_user_id);
      },
      announcement_rooms);

  return {std::move(events), std::move(batch.reached_token)};
}

void ReceiptEventSource::set_fallback_key(
    pcp::types::MultiWriterStreamToken key) {
  std::lock_guard<std::mutex> lock(fallback_mutex_);
  fallback_key_ = std::move(key);
}

// ============================================================================
// 5. AccountDataEventSource (synapse/handlers/account_data.py)
// ============================================================================

AccountDataEventSource::AccountDataEventSource(
    std::shared_ptr<pcp::storage::main::DataStore> store)
    : store_(std::move(store)) {}

std::int64_t AccountDataEventSource::get_current_key() {
  if (store_ && store_->account_data) {
    return store_->account_data->get_max_account_data_stream_id();
  }
  std::lock_guard<std::mutex> lock(fallback_mutex_);
  return fallback_key_;
}

std::pair<std::vector<pcp::Json>, std::int64_t>
AccountDataEventSource::get_new_events(
    const pcp::types::UserID& user,
    const std::int64_t& from_key,
    std::optional<std::int64_t> /*limit*/,
    bool /*is_guest*/,
    const std::vector<std::string>& /*room_ids*/,
    const std::optional<std::string>& /*explicit_room_id*/) {
  const std::int64_t current_stream_id = get_current_key();
  if (!store_) {
    return {{}, current_stream_id};
  }

  const std::string user_id = user.to_string();
  std::vector<pcp::Json> results;

  if (store_->tags) {
    const auto tags = store_->tags->get_updated_tags(user_id, from_key);
    for (const auto& [room_id, room_tags] : tags) {
      pcp::Json tags_obj = pcp::Json::object();
      for (const auto& [tag_name, tag_content] : room_tags) {
        tags_obj[tag_name] = tag_content;
      }
      results.push_back(pcp::Json{
          {"type", std::string(pcp::api::AccountDataTypes::TAG)},
          {"content", pcp::Json{{"tags", std::move(tags_obj)}}},
          {"room_id", room_id},
      });
    }
  }

  if (store_->account_data) {
    const auto global_data =
        store_->account_data->get_updated_global_account_data_for_user(user_id,
                                                                       from_key);
    for (const auto& [account_data_type, content] : global_data) {
      results.push_back(pcp::Json{
          {"type", account_data_type},
          {"content", content},
      });
    }

    const auto room_data =
        store_->account_data->get_updated_room_account_data_for_user(user_id,
                                                                     from_key);
    for (const auto& [room_id, room_entries] : room_data) {
      for (const auto& [account_data_type, content] : room_entries) {
        results.push_back(pcp::Json{
            {"type", account_data_type},
            {"content", content},
            {"room_id", room_id},
        });
      }
    }
  }

  return {std::move(results), current_stream_id};
}

void AccountDataEventSource::set_fallback_key(std::int64_t key) {
  std::lock_guard<std::mutex> lock(fallback_mutex_);
  fallback_key_ = key;
}

// ============================================================================
// 6. ToDeviceEventSource (DeviceInboxStore)
// ============================================================================

ToDeviceEventSource::ToDeviceEventSource(
    std::shared_ptr<pcp::storage::main::DataStore> store)
    : store_(std::move(store)) {}

std::int64_t ToDeviceEventSource::get_current_key() {
  if (store_ && store_->deviceinbox) {
    return store_->deviceinbox->get_to_device_stream_token();
  }
  std::lock_guard<std::mutex> lock(fallback_mutex_);
  return fallback_key_;
}

std::pair<std::vector<pcp::Json>, std::int64_t>
ToDeviceEventSource::get_new_events(
    const pcp::types::UserID& user,
    const std::int64_t& from_key,
    std::optional<std::int64_t> limit,
    bool /*is_guest*/,
    const std::vector<std::string>& /*room_ids*/,
    const std::optional<std::string>& /*explicit_room_id*/) {
  const std::int64_t to_key = get_current_key();
  if (!store_ || !store_->deviceinbox || from_key >= to_key) {
    return {{}, to_key};
  }

  const auto by_user_device =
      store_->deviceinbox->get_messages_for_user_devices(
          {user.to_string()}, from_key, to_key);

  std::vector<pcp::Json> messages;
  for (const auto& [key, device_msgs] : by_user_device) {
    (void)key;
    for (const auto& msg : device_msgs) {
      messages.push_back(msg);
      if (limit.has_value() && *limit > 0 &&
          messages.size() >= static_cast<std::size_t>(*limit)) {
        return {std::move(messages), to_key};
      }
    }
  }

  return {std::move(messages), to_key};
}

std::pair<std::vector<pcp::Json>, std::int64_t>
ToDeviceEventSource::get_new_events_for_device(
    const std::string& user_id,
    const std::string& device_id,
    std::int64_t from_key,
    std::optional<std::int64_t> to_key_opt,
    std::int64_t limit) {
  const std::int64_t to_key =
      to_key_opt.has_value() ? *to_key_opt : get_current_key();
  if (!store_ || !store_->deviceinbox || from_key >= to_key) {
    return {{}, to_key};
  }

  return store_->deviceinbox->get_messages_for_device(
      user_id, device_id, from_key, to_key, limit > 0 ? limit : 100);
}

void ToDeviceEventSource::set_fallback_key(std::int64_t key) {
  std::lock_guard<std::mutex> lock(fallback_mutex_);
  fallback_key_ = key;
}

// ============================================================================
// 7. DeviceListEventSource (DeviceStore)
// ============================================================================

DeviceListEventSource::DeviceListEventSource(
    std::shared_ptr<pcp::storage::main::DataStore> store)
    : store_(std::move(store)) {}

pcp::types::MultiWriterStreamToken DeviceListEventSource::get_current_key() {
  if (store_ && store_->devices) {
    return store_->devices->get_device_stream_token();
  }
  std::lock_guard<std::mutex> lock(fallback_mutex_);
  return fallback_key_;
}

std::pair<std::vector<pcp::Json>, pcp::types::MultiWriterStreamToken>
DeviceListEventSource::get_new_events(
    const pcp::types::UserID& /*user*/,
    const pcp::types::MultiWriterStreamToken& from_key,
    std::optional<std::int64_t> limit,
    bool /*is_guest*/,
    const std::vector<std::string>& room_ids,
    const std::optional<std::string>& /*explicit_room_id*/) {
  auto [changed_users, to_key] =
      get_changed_users(room_ids, from_key, std::nullopt);

  std::vector<pcp::Json> events;
  events.reserve(changed_users.size());
  for (const auto& uid : changed_users) {
    events.push_back(pcp::Json{
        {"type", std::string(pcp::api::EduTypes::DEVICE_LIST_UPDATE)},
        {"user_id", uid},
    });
    if (limit.has_value() && *limit > 0 &&
        events.size() >= static_cast<std::size_t>(*limit)) {
      break;
    }
  }

  return {std::move(events), std::move(to_key)};
}

std::pair<std::set<std::string>, pcp::types::MultiWriterStreamToken>
DeviceListEventSource::get_changed_users(
    const std::vector<std::string>& room_ids,
    const pcp::types::MultiWriterStreamToken& from_key,
    const std::optional<pcp::types::MultiWriterStreamToken>& to_key_opt) {
  const pcp::types::MultiWriterStreamToken to_key =
      to_key_opt.has_value() ? *to_key_opt : get_current_key();

  if (from_key == to_key || !store_ || !store_->devices) {
    return {{}, to_key};
  }

  if (!room_ids.empty()) {
    const auto in_rooms = store_->devices->get_device_list_changes_in_rooms(
        room_ids, from_key, to_key);
    if (in_rooms.has_value()) {
      return {*in_rooms, to_key};
    }
  }

  return {store_->devices->get_all_devices_changed(from_key, to_key), to_key};
}

void DeviceListEventSource::set_fallback_key(
    pcp::types::MultiWriterStreamToken key) {
  std::lock_guard<std::mutex> lock(fallback_mutex_);
  fallback_key_ = std::move(key);
}

// ============================================================================
// EventSourcesInner и EventSources (synapse/streams/events.py)
// ============================================================================

std::vector<std::pair<pcp::types::StreamKeyType, std::shared_ptr<AnyEventSource>>>
EventSourcesInner::get_sources() const {
  using pcp::types::StreamKeyType;
  return {
      {StreamKeyType::ROOM, room},
      {StreamKeyType::PRESENCE, presence},
      {StreamKeyType::TYPING, typing},
      {StreamKeyType::RECEIPT, receipt},
      {StreamKeyType::ACCOUNT_DATA, account_data},
  };
}

std::vector<std::pair<pcp::types::StreamKeyType, std::shared_ptr<AnyEventSource>>>
EventSourcesInner::get_all_sources() const {
  using pcp::types::StreamKeyType;
  return {
      {StreamKeyType::ROOM, room},
      {StreamKeyType::PRESENCE, presence},
      {StreamKeyType::TYPING, typing},
      {StreamKeyType::RECEIPT, receipt},
      {StreamKeyType::ACCOUNT_DATA, account_data},
      {StreamKeyType::TO_DEVICE, to_device},
      {StreamKeyType::DEVICE_LIST, device_list},
  };
}

EventSources::EventSources() : EventSources(EventSourcesOptions{}) {}

EventSources::EventSources(EventSourcesOptions options)
    : store(std::move(options.store)),
      instance_name_(
          !options.instance_name.empty()
              ? std::move(options.instance_name)
              : (store ? store->instance_name() : std::string("master"))),
      clock_(options.clock) {
  const std::string server_name =
      !options.server_name.empty()
          ? options.server_name
          : (store ? store->server_name() : std::string("localhost"));

  sources.room = options.room_source
                     ? std::move(options.room_source)
                     : std::make_shared<RoomEventSource>(store);

  sources.presence =
      options.presence_source
          ? std::move(options.presence_source)
          : std::make_shared<PresenceEventSource>(
                store, server_name, std::set<std::string>{},
                std::move(options.presence_router),
                std::move(options.presence_states_lookup));

  sources.typing =
      options.typing_source
          ? std::move(options.typing_source)
          : std::make_shared<TypingNotificationEventSource>(
                store, server_name, std::move(options.typing_provider));

  sources.receipt = options.receipt_source
                        ? std::move(options.receipt_source)
                        : std::make_shared<ReceiptEventSource>(store);

  sources.account_data =
      options.account_data_source
          ? std::move(options.account_data_source)
          : std::make_shared<AccountDataEventSource>(store);

  sources.to_device = options.to_device_source
                          ? std::move(options.to_device_source)
                          : std::make_shared<ToDeviceEventSource>(store);

  sources.device_list = options.device_list_source
                            ? std::move(options.device_list_source)
                            : std::make_shared<DeviceListEventSource>(store);
}

EventSources::EventSources(std::shared_ptr<pcp::storage::main::DataStore> store_in,
                           std::string instance_name_in,
                           pcp::util::Clock* clock_in)
    : EventSources(EventSourcesOptions{
          .store = std::move(store_in),
          .instance_name = std::move(instance_name_in),
          .server_name = {},
          .clock = clock_in,
          .presence_router = nullptr,
          .presence_states_lookup = {},
          .typing_provider = nullptr,
          .room_source = nullptr,
          .presence_source = nullptr,
          .typing_source = nullptr,
          .receipt_source = nullptr,
          .account_data_source = nullptr,
          .to_device_source = nullptr,
          .device_list_source = nullptr,
      }) {}

pcp::types::StreamToken EventSources::get_current_token() const {
  const std::int64_t push_rules_key =
      (store && store->push_rules)
          ? store->push_rules->get_max_push_rules_stream_id()
          : 0;

  const std::int64_t to_device_key =
      sources.to_device
          ? sources.to_device->get_current_key()
          : ((store && store->deviceinbox)
                 ? store->deviceinbox->get_to_device_stream_token()
                 : 0);

  const pcp::types::MultiWriterStreamToken device_list_key =
      sources.device_list
          ? sources.device_list->get_current_key()
          : ((store && store->devices)
                 ? store->devices->get_device_stream_token()
                 : pcp::types::MultiWriterStreamToken{0});

  const std::int64_t un_partial_stated_rooms_key =
      (store && store->room)
          ? store->room->get_un_partial_stated_rooms_token(instance_name_)
          : 0;

  const std::int64_t thread_subscriptions_key =
      (store && store->msc.thread_subscriptions)
          ? store->msc.thread_subscriptions
                ->get_max_thread_subscriptions_stream_id()
          : 0;

  const pcp::types::MultiWriterStreamToken sticky_events_key =
      (store && store->msc.sticky_events)
          ? store->msc.sticky_events->get_sticky_events_stream_token()
          : pcp::types::MultiWriterStreamToken{0};

  const pcp::types::MultiWriterStreamToken quarantined_media_key =
      (store && store->room)
          ? store->room->get_quarantined_media_stream_token()
          : pcp::types::MultiWriterStreamToken{0};

  const std::int64_t profile_updates_key =
      (store && store->profile)
          ? store->profile->get_max_profile_updates_stream_id()
          : 0;

  pcp::types::StreamToken token;
  token.room_key = sources.room ? sources.room->get_current_key()
                                : pcp::types::RoomStreamToken{0};
  token.presence_key = sources.presence ? sources.presence->get_current_key() : 0;
  token.typing_key = sources.typing ? sources.typing->get_current_key() : 0;
  token.receipt_key = sources.receipt
                          ? sources.receipt->get_current_key()
                          : pcp::types::MultiWriterStreamToken{0};
  token.account_data_key =
      sources.account_data ? sources.account_data->get_current_key() : 0;
  token.push_rules_key = push_rules_key;
  token.to_device_key = to_device_key;
  token.device_list_key = device_list_key;
  // Поле groups_key устарело и всегда равно 0.
  token.groups_key = 0;
  token.un_partial_stated_rooms_key = un_partial_stated_rooms_key;
  token.thread_subscriptions_key = thread_subscriptions_key;
  token.sticky_events_key = sticky_events_key;
  token.quarantined_media_key = quarantined_media_key;
  token.profile_updates_key = profile_updates_key;

  return token;
}

pcp::types::StreamToken EventSources::bound_future_token(
    pcp::types::StreamToken token) const {
  const pcp::types::StreamToken current_token = get_current_token();

  if (!store) {
    return token;
  }

  for (const auto key : kAllStreamKeyTypes) {
    if (key == pcp::types::StreamKeyType::TYPING) {
      // Поток typing может сбрасываться при рестарте, поэтому его не ограничиваем.
      continue;
    }

    auto* id_gen = get_id_generator_for_stream(*store, key);
    if (id_gen == nullptr) {
      continue;
    }

    const auto token_value = token.get_field(key);
    const auto current_value = current_token.get_field(key);

    if (const auto* room_tok =
            std::get_if<pcp::types::RoomStreamToken>(&token_value)) {
      const auto& current_room_tok =
          std::get<pcp::types::RoomStreamToken>(current_value);
      if (!room_tok->is_before_or_eq(current_room_tok)) {
        const std::int64_t max_token = id_gen->get_max_allocated_token();
        if (max_token < room_tok->get_max_stream_pos()) {
          events_logger()->errorf(
              "Bounding token from the future '%s': token: %s, bound: %lld",
              std::string(pcp::types::stream_key_type_to_string(key)).c_str(),
              format_field_value(token_value).c_str(),
              static_cast<long long>(max_token));
          token = token.copy_and_replace(
              key, room_tok->bound_stream_token(max_token));
        }
      }
    } else if (const auto* mw_tok =
                   std::get_if<pcp::types::MultiWriterStreamToken>(&token_value)) {
      const auto& current_mw_tok =
          std::get<pcp::types::MultiWriterStreamToken>(current_value);
      if (!mw_tok->is_before_or_eq(current_mw_tok)) {
        const std::int64_t max_token = id_gen->get_max_allocated_token();
        if (max_token < mw_tok->get_max_stream_pos()) {
          events_logger()->errorf(
              "Bounding token from the future '%s': token: %s, bound: %lld",
              std::string(pcp::types::stream_key_type_to_string(key)).c_str(),
              format_field_value(token_value).c_str(),
              static_cast<long long>(max_token));
          token =
              token.copy_and_replace(key, mw_tok->bound_stream_token(max_token));
        }
      }
    } else {
      const std::int64_t tok_int = std::get<std::int64_t>(token_value);
      const std::int64_t cur_int = std::get<std::int64_t>(current_value);
      if (cur_int < tok_int) {
        const std::int64_t max_token = id_gen->get_max_allocated_token();
        if (max_token < tok_int) {
          events_logger()->errorf(
              "Bounding token from the future '%s': token: %s, bound: %lld",
              std::string(pcp::types::stream_key_type_to_string(key)).c_str(),
              format_field_value(token_value).c_str(),
              static_cast<long long>(max_token));
          token = token.copy_and_replace(key, max_token);
        }
      }
    }
  }

  return token;
}

pcp::types::StreamToken EventSources::get_start_token_for_pagination(
    const std::string& /*room_id*/) const {
  auto span = pcp::logging::start_active_span("get_start_token_for_pagination");
  return pcp::types::StreamToken::START();
}

pcp::types::StreamToken EventSources::get_current_token_for_pagination(
    const std::string& room_id) const {
  auto span =
      pcp::logging::start_active_span("get_current_token_for_pagination");
  const pcp::types::RoomStreamToken room_key =
      sources.room ? sources.room->get_current_key_for_room(room_id)
                   : pcp::types::RoomStreamToken{0};
  return pcp::types::StreamToken::START().copy_and_replace(
      pcp::types::StreamKeyType::ROOM, room_key);
}

}  // namespace pcp::streams
