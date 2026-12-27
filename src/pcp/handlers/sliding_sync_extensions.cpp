// Реализация SlidingSyncExtensionHandler (все расширения MSC3575 / MSC4186).
// Перевод synapse/handlers/sliding_sync/extensions.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/handlers/sliding_sync_extensions.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/push/base_rules.hpp"
#include "pcp/storage/databases/main/account_data.hpp"
#include "pcp/storage/databases/main/admin_misc_stores.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/deviceinbox.hpp"
#include "pcp/storage/databases/main/devices.hpp"
#include "pcp/storage/databases/main/end_to_end_keys.hpp"
#include "pcp/storage/databases/main/msc_stores.hpp"
#include "pcp/storage/databases/main/profile_filtering_tags.hpp"
#include "pcp/storage/databases/main/push_rule_pusher.hpp"
#include "pcp/storage/databases/main/receipts_presence.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/streams/events.hpp"
#include "pcp/util/async_helpers.hpp"
#include "pcp/util/clock.hpp"

#include <algorithm>
#include <cassert>
#include <charconv>
#include <iterator>
#include <mutex>
#include <system_error>

namespace pcp::handlers {

namespace {

using pcp::api::AccountDataTypes;
using pcp::api::Codes;
using pcp::api::EduTypes;
using pcp::api::EventTypes;
using pcp::api::HttpStatus;
using pcp::api::ProfileUpdateAction;
using pcp::api::SlidingSync;
using pcp::api::SynapseError;
using pcp::storage::main::ReceiptInRoom;
using pcp::streams::ReceiptEventSource;
using pcp::types::DeviceListUpdates;
using pcp::types::HaveSentRoomFlag;
using pcp::types::JsonMapping;
using pcp::types::MaybeAbsent;
using pcp::types::MultiWriterStreamToken;
using pcp::types::MutablePerConnectionState;
using pcp::types::OperationType;
using pcp::types::PerConnectionState;
using pcp::types::SlidingSyncBody;
using pcp::types::SlidingSyncConfig;
using pcp::types::SlidingSyncResult;
using pcp::types::SlidingSyncStreamToken;
using pcp::types::StateValues;
using pcp::types::StreamToken;
using pcp::types::ThreadSubscriptionsToken;
using pcp::types::UserID;

using ThreadSubscriptionResult = SlidingSyncResult::Extensions::
    ThreadSubscriptionsExtension::ThreadSubscription;
using ThreadUnsubscriptionResult = SlidingSyncResult::Extensions::
    ThreadSubscriptionsExtension::ThreadUnsubscription;

[[nodiscard]] const std::shared_ptr<pcp::logging::Logger>& ext_logger() {
  static const auto logger =
      pcp::logging::get_logger("synapse.handlers.sliding_sync.extensions");
  return logger;
}

// Безопасно разбирает десятичное целое число (для to_device.since).
[[nodiscard]] std::int64_t parse_strict_int64(std::string_view text) {
  std::int64_t value = 0;
  const char* begin = text.data();
  const char* end = text.data() + text.size();
  const auto [ptr, ec] = std::from_chars(begin, end, value);
  if (ec != std::errc{} || ptr != end) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Invalid to_device.since token",
                       Codes::INVALID_PARAM);
  }
  return value;
}

// Извлекает строковое поле JSON-объекта, если оно присутствует и является строкой.
[[nodiscard]] std::optional<std::string> json_string_field(
    const pcp::Json& obj, std::string_view key) {
  if (!obj.is_object()) {
    return std::nullopt;
  }
  const auto it = obj.find(std::string(key));
  if (it != obj.end() && it->is_string()) {
    return it->get<std::string>();
  }
  return std::nullopt;
}

}  // namespace

// ============================================================================
// Конструктор и DI-сеттеры
// ============================================================================

SlidingSyncExtensionHandler::SlidingSyncExtensionHandler(
    SlidingSyncExtensionHandlerDependencies deps)
    : store_(std::move(deps.store)),
      event_sources_(std::move(deps.event_sources)),
      storage_controllers_(std::move(deps.storage_controllers)),
      clock_(deps.clock),
      device_list_changes_provider_(std::move(deps.device_list_changes_provider)),
      push_rules_provider_(std::move(deps.push_rules_provider)),
      device_handler_(deps.device_handler),
      push_rules_handler_(deps.push_rules_handler),
      hs_(deps.hs),
      enable_thread_subscriptions_(deps.enable_thread_subscriptions),
      enable_sticky_events_(deps.enable_sticky_events),
      enable_profiles_(deps.enable_profiles) {
  if (deps.config != nullptr) {
    enable_thread_subscriptions_ =
        enable_thread_subscriptions_ ||
        deps.config->experimental.msc4306_enabled;
    enable_sticky_events_ =
        enable_sticky_events_ || deps.config->experimental.msc4354_enabled;
    enable_profiles_ =
        enable_profiles_ || deps.config->server.include_profile_updates_in_sync;
  }
  if (!clock_ && store_) {
    clock_ = &store_->clock();
  }
}

void SlidingSyncExtensionHandler::set_device_list_changes_provider(
    SlidingSyncExtensionHandlerDependencies::DeviceListChangesProvider provider) {
  device_list_changes_provider_ = std::move(provider);
}

void SlidingSyncExtensionHandler::set_push_rules_provider(
    SlidingSyncExtensionHandlerDependencies::PushRulesProvider provider) {
  push_rules_provider_ = std::move(provider);
}

// ============================================================================
// Диспетчеризация всех расширений
// ============================================================================

SlidingSyncResult::Extensions
SlidingSyncExtensionHandler::get_extensions_response(
    const SlidingSyncConfig& sync_config,
    const PerConnectionState& previous_connection_state,
    MutablePerConnectionState& new_connection_state,
    const std::map<std::string, SlidingSyncResult::SlidingWindowList>&
        actual_lists,
    const std::set<std::string>& actual_room_ids,
    const std::map<std::string, SlidingSyncResult::RoomResult>&
        actual_room_response_map,
    const StreamToken& to_token,
    const std::optional<SlidingSyncStreamToken>& from_token) {
  auto span = pcp::logging::start_active_span(
      "SlidingSyncExtensionHandler.get_extensions_response");

  const SlidingSyncBody::Extensions extensions =
      sync_config.extensions.value_or(SlidingSyncBody::Extensions{});

  SlidingSyncResult::Extensions result;

  if (extensions.to_device.has_value()) {
    result.to_device = get_to_device_extension_response(
        sync_config, *extensions.to_device, to_token);
  }

  if (extensions.e2ee.has_value()) {
    result.e2ee = get_e2ee_extension_response(
        sync_config, *extensions.e2ee, to_token, from_token);
  }

  if (extensions.account_data.has_value()) {
    result.account_data = get_account_data_extension_response(
        sync_config,
        previous_connection_state,
        new_connection_state,
        actual_lists,
        actual_room_ids,
        *extensions.account_data,
        to_token,
        from_token);
  }

  if (extensions.receipts.has_value()) {
    result.receipts = get_receipts_extension_response(
        sync_config,
        previous_connection_state,
        new_connection_state,
        actual_lists,
        actual_room_ids,
        actual_room_response_map,
        *extensions.receipts,
        to_token,
        from_token);
  }

  if (extensions.typing.has_value()) {
    result.typing = get_typing_extension_response(sync_config,
                                                  actual_lists,
                                                  actual_room_ids,
                                                  actual_room_response_map,
                                                  *extensions.typing,
                                                  to_token,
                                                  from_token);
  }

  if (extensions.thread_subscriptions.has_value() &&
      enable_thread_subscriptions_) {
    result.thread_subscriptions = get_thread_subscriptions_extension_response(
        sync_config, *extensions.thread_subscriptions, to_token, from_token);
  }

  // Вызывается даже когда запрос опускает расширение sticky_events, чтобы
  // отслеживать sticky-события в комнатах вне области видимости.
  if (enable_sticky_events_) {
    result.sticky_events = get_sticky_events_extension_response(
        previous_connection_state,
        new_connection_state,
        extensions.sticky_events,
        actual_room_response_map,
        to_token,
        from_token);
  }

  if (!extensions.profiles.is_absent() && enable_profiles_) {
    result.profiles = get_profiles_extension_response(
        sync_config,
        extensions.profiles.value(),
        actual_room_ids,
        to_token,
        from_token,
        actual_room_response_map,
        actual_lists);
  }

  return result;
}

// ============================================================================
// Сопоставление списков и подписок для области действия расширения
// ============================================================================

std::set<std::string>
SlidingSyncExtensionHandler::find_relevant_room_ids_for_extension(
    const std::vector<std::string>& requested_lists,
    const std::vector<std::string>& requested_room_ids,
    const std::map<std::string, SlidingSyncResult::SlidingWindowList>&
        actual_lists,
    const std::set<std::string>& actual_room_ids) {
  std::set<std::string> relevant_room_ids;

  // Отбираем комнаты из подписок, реально присутствующих в ответе.
  for (const auto& room_id : requested_room_ids) {
    if (room_id == SlidingSync::EXTENSION_WILDCARD) {
      relevant_room_ids.insert(actual_room_ids.begin(), actual_room_ids.end());
      break;
    }
    if (actual_room_ids.contains(room_id)) {
      relevant_room_ids.insert(room_id);
    }
  }

  // Отбираем комнаты из скользящих списков (поддерживаем 0..N операций SYNC).
  auto collect_list_rooms =
      [&relevant_room_ids](
          const SlidingSyncResult::SlidingWindowList& actual_list) {
        for (const auto& op : actual_list.ops) {
          assert(op.op == OperationType::SYNC);
          if (op.op == OperationType::SYNC) {
            relevant_room_ids.insert(op.room_ids.begin(), op.room_ids.end());
          }
        }
      };

  for (const auto& list_key : requested_lists) {
    if (list_key == SlidingSync::EXTENSION_WILDCARD) {
      for (const auto& [_, actual_list] : actual_lists) {
        collect_list_rooms(actual_list);
      }
      break;
    }

    if (const auto it = actual_lists.find(list_key); it != actual_lists.end()) {
      collect_list_rooms(it->second);
    }
  }

  return relevant_room_ids;
}

// ============================================================================
// Расширение to_device (MSC3885)
// ============================================================================

std::optional<SlidingSyncResult::Extensions::ToDeviceExtension>
SlidingSyncExtensionHandler::get_to_device_extension_response(
    const SlidingSyncConfig& sync_config,
    const SlidingSyncBody::Extensions::ToDeviceExtension& to_device_request,
    const StreamToken& to_token) {
  auto span = pcp::logging::start_active_span(
      "SlidingSyncExtensionHandler.get_to_device_extension_response");

  if (!to_device_request.enabled.value_or(false)) {
    return std::nullopt;
  }

  const std::string user_id = sync_config.user.to_string();
  const auto& device_id = sync_config.requester.device_id;

  if (!device_id.has_value()) {
    return SlidingSyncResult::Extensions::ToDeviceExtension{
        .next_batch = std::to_string(to_token.to_device_key),
        .events = {},
    };
  }

  std::int64_t since_stream_id = 0;
  if (to_device_request.since.has_value()) {
    since_stream_id = parse_strict_int64(*to_device_request.since);

    if (to_token.to_device_key < since_stream_id) {
      ext_logger()->warningf(
          "Got to-device.since from the future. since token: %lld is ahead of "
          "our current to_device stream position: %lld",
          static_cast<long long>(since_stream_id),
          static_cast<long long>(to_token.to_device_key));
      return SlidingSyncResult::Extensions::ToDeviceExtension{
          .next_batch = *to_device_request.since,
          .events = {},
      };
    }

    if (store_ && store_->deviceinbox) {
      const std::int64_t deleted =
          store_->deviceinbox->delete_messages_for_device(
              user_id, *device_id, since_stream_id);
      ext_logger()->debugf(
          "Deleted %lld to-device messages up to %lld for %s",
          static_cast<long long>(deleted),
          static_cast<long long>(since_stream_id),
          user_id.c_str());
    }
  }

  std::vector<JsonMapping> messages;
  std::int64_t stream_id = to_token.to_device_key;
  if (store_ && store_->deviceinbox) {
    const std::int64_t effective_limit =
        std::min<std::int64_t>(to_device_request.limit, 100);
    auto [fetched_msgs, next_stream_id] =
        store_->deviceinbox->get_messages_for_device(
            user_id,
            *device_id,
            since_stream_id,
            to_token.to_device_key,
            effective_limit);
    messages = std::move(fetched_msgs);
    stream_id = next_stream_id;
  }

  return SlidingSyncResult::Extensions::ToDeviceExtension{
      .next_batch = std::to_string(stream_id),
      .events = std::move(messages),
  };
}

// ============================================================================
// Расширение E2EE (MSC3884)
// ============================================================================

DeviceListUpdates SlidingSyncExtensionHandler::default_get_user_ids_changed(
    const std::string& user_id, const StreamToken& from_token) {
  DeviceListUpdates updates;
  if (!store_ || !store_->devices) {
    return updates;
  }

  // Пользователи, разделяющие с user_id хотя бы одну комнату (плюс сам user_id).
  std::set<std::string> tracked_users;
  tracked_users.insert(user_id);
  if (store_->roommember) {
    const auto shared_users =
        store_->roommember->get_users_who_share_room_with_user(user_id);
    tracked_users.insert(shared_users.begin(), shared_users.end());
  }

  std::vector<std::string> tracked_vec(tracked_users.begin(),
                                       tracked_users.end());

  const auto device_changed =
      store_->devices->get_users_whose_devices_changed(
          from_token.device_list_key, tracked_vec);
  updates.changed.insert(device_changed.begin(), device_changed.end());

  const auto sig_changed =
      store_->devices->get_users_whose_signatures_changed(
          user_id, from_token.device_list_key);
  updates.changed.insert(sig_changed.begin(), sig_changed.end());

  return updates;
}

std::optional<SlidingSyncResult::Extensions::E2eeExtension>
SlidingSyncExtensionHandler::get_e2ee_extension_response(
    const SlidingSyncConfig& sync_config,
    const SlidingSyncBody::Extensions::E2eeExtension& e2ee_request,
    const StreamToken& to_token,
    const std::optional<SlidingSyncStreamToken>& from_token) {
  auto span = pcp::logging::start_active_span(
      "SlidingSyncExtensionHandler.get_e2ee_extension_response");
  (void)to_token;

  if (!e2ee_request.enabled) {
    return std::nullopt;
  }

  const std::string user_id = sync_config.user.to_string();
  const auto& device_id = sync_config.requester.device_id;

  std::optional<DeviceListUpdates> device_list_updates;
  if (from_token.has_value()) {
    if (device_list_changes_provider_) {
      device_list_updates =
          device_list_changes_provider_(user_id, from_token->stream_token);
    } else {
      device_list_updates =
          default_get_user_ids_changed(user_id, from_token->stream_token);
    }
  }

  std::map<std::string, std::int64_t> device_one_time_keys_count;
  std::vector<std::string> device_unused_fallback_key_types;
  if (device_id.has_value() && !device_id->empty() && store_ &&
      store_->e2e_keys) {
    device_one_time_keys_count =
        store_->e2e_keys->count_e2e_one_time_keys(user_id, *device_id);
    device_unused_fallback_key_types =
        store_->e2e_keys->get_e2e_unused_fallback_key_types(user_id,
                                                            *device_id);
  }

  return SlidingSyncResult::Extensions::E2eeExtension{
      .device_list_updates = std::move(device_list_updates),
      .device_one_time_keys_count = std::move(device_one_time_keys_count),
      .device_unused_fallback_key_types =
          std::move(device_unused_fallback_key_types),
  };
}

// ============================================================================
// Расширение account_data (MSC3959 / MSC4548)
// ============================================================================

pcp::Json SlidingSyncExtensionHandler::default_push_rules_for_user(
    const UserID& user) {
  if (!store_ || !store_->push_rules) {
    return pcp::Json{{"global", pcp::Json::object()}};
  }
  const auto rules =
      store_->push_rules->get_push_rules_for_user(user.to_string());
  return pcp::push::format_push_rules_for_user(user, rules);
}

std::optional<SlidingSyncResult::Extensions::AccountDataExtension>
SlidingSyncExtensionHandler::get_account_data_extension_response(
    const SlidingSyncConfig& sync_config,
    const PerConnectionState& previous_connection_state,
    MutablePerConnectionState& new_connection_state,
    const std::map<std::string, SlidingSyncResult::SlidingWindowList>&
        actual_lists,
    const std::set<std::string>& actual_room_ids,
    const SlidingSyncBody::Extensions::AccountDataExtension&
        account_data_request,
    const StreamToken& to_token,
    const std::optional<SlidingSyncStreamToken>& from_token) {
  auto span = pcp::logging::start_active_span(
      "SlidingSyncExtensionHandler.get_account_data_extension_response");

  if (!account_data_request.enabled) {
    return std::nullopt;
  }

  const std::string user_id = sync_config.user.to_string();
  const auto fetch_push_rules = [&]() -> pcp::Json {
    if (push_rules_provider_) {
      return push_rules_provider_(sync_config.user);
    }
    return default_push_rules_for_user(sync_config.user);
  };

  std::map<std::string, JsonMapping> global_account_data_map;
  if (from_token.has_value()) {
    if (store_ && store_->account_data) {
      global_account_data_map =
          store_->account_data->get_updated_global_account_data_for_user(
              user_id, from_token->stream_token.account_data_key);
    }
    const bool have_push_rules_changed =
        (store_ && store_->push_rules)
            ? store_->push_rules->have_push_rules_changed_for_user(
                  user_id, from_token->stream_token.push_rules_key)
            : false;
    if (have_push_rules_changed) {
      global_account_data_map[std::string(AccountDataTypes::PUSH_RULES)] =
          fetch_push_rules();
    }
  } else {
    if (store_ && store_->account_data) {
      global_account_data_map =
          store_->account_data->get_global_account_data_for_user(user_id);
    }
    global_account_data_map[std::string(AccountDataTypes::PUSH_RULES)] =
        fetch_push_rules();
  }

  // Загружаем комнатные account_data для релевантных комнат.
  std::map<std::string, std::map<std::string, JsonMapping>>
      account_data_by_room_map;
  const std::set<std::string> relevant_room_ids =
      find_relevant_room_ids_for_extension(account_data_request.lists,
                                           account_data_request.rooms,
                                           actual_lists,
                                           actual_room_ids);

  if (!relevant_room_ids.empty()) {
    std::set<std::string> live_rooms;
    std::map<std::string, std::int64_t> previously_rooms;
    std::set<std::string> initial_rooms;

    for (const auto& room_id : relevant_room_ids) {
      if (!from_token.has_value()) {
        initial_rooms.insert(room_id);
        continue;
      }

      const auto room_status =
          previous_connection_state.account_data.have_sent_room(room_id);
      switch (room_status.status) {
        case HaveSentRoomFlag::LIVE:
          live_rooms.insert(room_id);
          break;
        case HaveSentRoomFlag::PREVIOUSLY:
          assert(room_status.last_token.has_value());
          previously_rooms.emplace(room_id, *room_status.last_token);
          break;
        case HaveSentRoomFlag::NEVER:
          initial_rooms.insert(room_id);
          break;
      }
    }

    // Загружаем все комнатные обновления с from_token, чтобы также зафиксировать
    // комнаты вне окна, в которых появились неотправленные обновления.
    std::map<std::string, std::map<std::string, JsonMapping>>
        all_updates_since_from_token;
    if (from_token.has_value()) {
      if (store_ && store_->account_data) {
        all_updates_since_from_token =
            store_->account_data->get_updated_room_account_data_for_user(
                user_id, from_token->stream_token.account_data_key);
      }
      if (store_ && store_->tags) {
        const auto tags_by_room = store_->tags->get_updated_tags(
            user_id, from_token->stream_token.account_data_key);
        for (const auto& [room_id, tags] : tags_by_room) {
          pcp::Json tags_obj = pcp::Json::object();
          for (const auto& [tag_name, tag_content] : tags) {
            tags_obj[tag_name] = tag_content;
          }
          all_updates_since_from_token[room_id]
                                      [std::string(AccountDataTypes::TAG)] =
                                          pcp::Json{{"tags", std::move(tags_obj)}};
        }
      }
    }

    // Для LIVE-комнат используем уже полученные обновления с from_token.
    if (!live_rooms.empty()) {
      for (const auto& [room_id, updates] : all_updates_since_from_token) {
        if (live_rooms.contains(room_id)) {
          account_data_by_room_map.emplace(room_id, updates);
        }
      }
    }

    // Для PREVIOUSLY- и NEVER-комнат выполняем параллельные запросы по комнатам.
    if (!previously_rooms.empty() || !initial_rooms.empty()) {
      std::vector<std::string> rooms_to_fetch;
      rooms_to_fetch.reserve(previously_rooms.size() + initial_rooms.size());
      for (const auto& [room_id, _] : previously_rooms) {
        rooms_to_fetch.push_back(room_id);
      }
      for (const auto& room_id : initial_rooms) {
        if (!previously_rooms.contains(room_id)) {
          rooms_to_fetch.push_back(room_id);
        }
      }

      std::mutex map_mutex;
      auto handle_previously = [&](const std::string& room_id) {
        const auto prev_it = previously_rooms.find(room_id);
        if (prev_it != previously_rooms.end()) {
          const std::int64_t previous_token = prev_it->second;
          std::map<std::string, JsonMapping> room_account_data;
          if (store_ && store_->account_data) {
            room_account_data =
                store_->account_data
                    ->get_updated_room_account_data_for_user_for_room(
                        user_id,
                        room_id,
                        previous_token,
                        to_token.account_data_key);
          }

          if (store_ && store_->tags) {
            const bool changed = store_->tags->has_tags_changed_for_room(
                user_id, room_id, previous_token, to_token.account_data_key);
            if (changed) {
              const auto tag_map =
                  store_->tags->get_tags_for_room(user_id, room_id);
              pcp::Json tags_obj = pcp::Json::object();
              for (const auto& [tag_name, tag_content] : tag_map) {
                tags_obj[tag_name] = tag_content;
              }
              room_account_data[std::string(AccountDataTypes::TAG)] =
                  pcp::Json{{"tags", std::move(tags_obj)}};
            }
          }

          if (!room_account_data.empty()) {
            std::lock_guard<std::mutex> lock(map_mutex);
            account_data_by_room_map.insert_or_assign(
                room_id, std::move(room_account_data));
          }
        } else {
          std::map<std::string, JsonMapping> room_account_data;
          if (store_ && store_->account_data) {
            room_account_data =
                store_->account_data->get_account_data_for_room(user_id,
                                                                room_id);
          }
          if (store_ && store_->tags) {
            const auto tag_map =
                store_->tags->get_tags_for_room(user_id, room_id);
            if (!tag_map.empty()) {
              pcp::Json tags_obj = pcp::Json::object();
              for (const auto& [tag_name, tag_content] : tag_map) {
                tags_obj[tag_name] = tag_content;
              }
              room_account_data[std::string(AccountDataTypes::TAG)] =
                  pcp::Json{{"tags", std::move(tags_obj)}};
            }
          }

          std::lock_guard<std::mutex> lock(map_mutex);
          account_data_by_room_map.insert_or_assign(
              room_id, std::move(room_account_data));
        }
      };

      pcp::util::concurrently_execute(handle_previously, rooms_to_fetch, 20);
    }

    // Обновляем состояние соединения: отправленные и пропущенные комнаты.
    std::set<std::string> prev_keys;
    for (const auto& [room_id, _] : previously_rooms) {
      prev_keys.insert(room_id);
    }
    new_connection_state.account_data.record_sent_rooms(prev_keys);
    new_connection_state.account_data.record_sent_rooms(initial_rooms);

    std::set<std::string> missing_updates;
    for (const auto& [room_id, _] : all_updates_since_from_token) {
      if (!relevant_room_ids.contains(room_id)) {
        missing_updates.insert(room_id);
      }
    }
    if (!missing_updates.empty()) {
      assert(from_token.has_value());
      new_connection_state.account_data.record_unsent_rooms(
          missing_updates, from_token->stream_token.account_data_key);
    }
  }

  return SlidingSyncResult::Extensions::AccountDataExtension{
      .global_account_data_map = std::move(global_account_data_map),
      .account_data_by_room_map = std::move(account_data_by_room_map),
  };
}

// ============================================================================
// Расширение receipts (MSC3960 / MSC4551)
// ============================================================================

std::optional<SlidingSyncResult::Extensions::ReceiptsExtension>
SlidingSyncExtensionHandler::get_receipts_extension_response(
    const SlidingSyncConfig& sync_config,
    const PerConnectionState& previous_connection_state,
    MutablePerConnectionState& new_connection_state,
    const std::map<std::string, SlidingSyncResult::SlidingWindowList>&
        actual_lists,
    const std::set<std::string>& actual_room_ids,
    const std::map<std::string, SlidingSyncResult::RoomResult>&
        actual_room_response_map,
    const SlidingSyncBody::Extensions::ReceiptsExtension& receipts_request,
    const StreamToken& to_token,
    const std::optional<SlidingSyncStreamToken>& from_token) {
  auto span = pcp::logging::start_active_span(
      "SlidingSyncExtensionHandler.get_receipts_extension_response");

  if (!receipts_request.enabled) {
    return std::nullopt;
  }

  const std::string user_id = sync_config.user.to_string();
  const std::set<std::string> relevant_room_ids =
      find_relevant_room_ids_for_extension(receipts_request.lists,
                                           receipts_request.rooms,
                                           actual_lists,
                                           actual_room_ids);

  std::map<std::string, JsonMapping> room_id_to_receipt_map;

  if (!relevant_room_ids.empty()) {
    std::set<std::string> live_rooms;
    std::map<std::string, MultiWriterStreamToken> previously_rooms;
    std::set<std::string> initial_rooms;

    for (const auto& room_id : relevant_room_ids) {
      if (!from_token.has_value()) {
        initial_rooms.insert(room_id);
        continue;
      }

      // При повторной начальной отправке или расширении таймлайна комнаты
      // отправляем квитанции как для initial-комнаты.
      if (const auto res_it = actual_room_response_map.find(room_id);
          res_it != actual_room_response_map.end() &&
          static_cast<bool>(res_it->second)) {
        if (res_it->second.initial ||
            res_it->second.unstable_expanded_timeline) {
          initial_rooms.insert(room_id);
          continue;
        }
      }

      const auto room_status =
          previous_connection_state.receipts.have_sent_room(room_id);
      switch (room_status.status) {
        case HaveSentRoomFlag::LIVE:
          live_rooms.insert(room_id);
          break;
        case HaveSentRoomFlag::PREVIOUSLY:
          assert(room_status.last_token.has_value());
          previously_rooms.emplace(room_id, *room_status.last_token);
          break;
        case HaveSentRoomFlag::NEVER:
          initial_rooms.insert(room_id);
          break;
      }
    }

    std::vector<pcp::Json> fetched_receipts;

    // 1. LIVE-комнаты: все квитанции в диапазоне (from_key, to_key].
    if (!live_rooms.empty() && store_ && store_->receipts) {
      assert(from_token.has_value());
      std::vector<std::string> live_vec(live_rooms.begin(), live_rooms.end());
      // Внимание на порядок параметров ReceiptsWorkerStore: to_key перед from_key.
      auto receipts = store_->receipts->get_linearized_receipts_for_rooms(
          live_vec, to_token.receipt_key, from_token->stream_token.receipt_key);
      fetched_receipts.insert(fetched_receipts.end(),
                              std::make_move_iterator(receipts.begin()),
                              std::make_move_iterator(receipts.end()));
    }

    // 2. PREVIOUSLY-комнаты: дозагрузка от сохранённого токена каждой комнаты.
    if (!previously_rooms.empty() && store_ && store_->receipts) {
      std::vector<std::string> prev_room_ids;
      prev_room_ids.reserve(previously_rooms.size());
      for (const auto& [rid, _] : previously_rooms) {
        prev_room_ids.push_back(rid);
      }

      std::mutex receipts_mutex;
      auto handle_previously_room = [&](const std::string& room_id) {
        const auto& receipt_token = previously_rooms.at(room_id);
        auto prev_receipts = store_->receipts->get_linearized_receipts_for_room(
            room_id, to_token.receipt_key, receipt_token);
        if (!prev_receipts.empty()) {
          std::lock_guard<std::mutex> lock(receipts_mutex);
          fetched_receipts.insert(fetched_receipts.end(),
                                  std::make_move_iterator(prev_receipts.begin()),
                                  std::make_move_iterator(prev_receipts.end()));
        }
      };

      pcp::util::concurrently_execute(handle_previously_room, prev_room_ids, 20);
    }

    // 3. INITIAL-комнаты: личные квитанции пользователя + квитанции по событиям таймлайна.
    if (!initial_rooms.empty() && store_ && store_->receipts) {
      std::vector<std::string> initial_vec(initial_rooms.begin(),
                                           initial_rooms.end());
      const auto user_receipts =
          store_->receipts->get_linearized_receipts_for_user_in_rooms(
              user_id, initial_vec, to_token.receipt_key);

      std::vector<std::pair<std::string, std::string>>
          initial_rooms_and_event_ids;
      for (const auto& room_id : initial_rooms) {
        const auto res_it = actual_room_response_map.find(room_id);
        if (res_it == actual_room_response_map.end()) {
          continue;
        }
        for (const auto& timeline_ev : res_it->second.timeline_events) {
          if (const auto eid = json_string_field(timeline_ev, "event_id");
              eid.has_value()) {
            initial_rooms_and_event_ids.emplace_back(room_id, *eid);
          }
        }
      }

      const auto initial_receipts =
          store_->receipts->get_linearized_receipts_for_events(
              initial_rooms_and_event_ids);

      std::set<std::string> union_room_ids;
      for (const auto& [rid, _] : initial_receipts) {
        union_room_ids.insert(rid);
      }
      for (const auto& [rid, _] : user_receipts) {
        union_room_ids.insert(rid);
      }

      for (const auto& room_id : union_room_ids) {
        std::vector<ReceiptInRoom> combined;
        if (const auto it = initial_receipts.find(room_id);
            it != initial_receipts.end()) {
          combined.insert(combined.end(), it->second.begin(), it->second.end());
        }
        if (const auto it = user_receipts.find(room_id);
            it != user_receipts.end()) {
          combined.insert(combined.end(), it->second.begin(), it->second.end());
        }
        pcp::Json receipt_content = ReceiptInRoom::merge_to_content(combined);
        fetched_receipts.push_back(pcp::Json{
            {"room_id", room_id},
            {"type", std::string(EduTypes::RECEIPT)},
            {"content", std::move(receipt_content)},
        });
      }
    }

    // Фильтруем приватные квитанции других пользователей и квитанции в комнатах объявлений.
    std::set<std::string> announcement_room_ids;
    if (store_ && store_->announcements) {
      announcement_room_ids =
          store_->announcements->get_server_announcement_room_ids();
    }
    fetched_receipts = ReceiptEventSource::filter_out_private_receipts(
        fetched_receipts, user_id, announcement_room_ids);

    for (const auto& receipt : fetched_receipts) {
      if (!receipt.is_object()) {
        continue;
      }
      const auto room_id_it = receipt.find("room_id");
      const auto type_it = receipt.find("type");
      const auto content_it = receipt.find("content");
      if (room_id_it == receipt.end() || !room_id_it->is_string() ||
          type_it == receipt.end() || content_it == receipt.end()) {
        continue;
      }
      room_id_to_receipt_map.insert_or_assign(
          room_id_it->get<std::string>(),
          pcp::Json{
              {"type", *type_it},
              {"content", *content_it},
          });
    }

    std::set<std::string> prev_keys;
    for (const auto& [rid, _] : previously_rooms) {
      prev_keys.insert(rid);
    }
    new_connection_state.receipts.record_sent_rooms(prev_keys);
    new_connection_state.receipts.record_sent_rooms(initial_rooms);
  }

  // Помечаем LIVE-комнаты вне relevant_room_ids, получившие квитанции, как PREVIOUSLY.
  if (from_token.has_value() && store_ && store_->receipts) {
    std::vector<std::string> rooms_no_receipts;
    for (const auto& [room_id, room_status] :
         previous_connection_state.receipts.statuses()) {
      if (room_status.status == HaveSentRoomFlag::LIVE &&
          !relevant_room_ids.contains(room_id)) {
        rooms_no_receipts.push_back(room_id);
      }
    }
    if (!rooms_no_receipts.empty()) {
      const auto changed_rooms =
          store_->receipts->get_rooms_with_receipts_between(
              rooms_no_receipts,
              from_token->stream_token.receipt_key,
              to_token.receipt_key);
      new_connection_state.receipts.record_unsent_rooms(
          changed_rooms, from_token->stream_token.receipt_key);
    }
  }

  return SlidingSyncResult::Extensions::ReceiptsExtension{
      .room_id_to_receipt_map = std::move(room_id_to_receipt_map),
  };
}

// ============================================================================
// Расширение typing (MSC3961 / MSC4508)
// ============================================================================

std::optional<SlidingSyncResult::Extensions::TypingExtension>
SlidingSyncExtensionHandler::get_typing_extension_response(
    const SlidingSyncConfig& sync_config,
    const std::map<std::string, SlidingSyncResult::SlidingWindowList>&
        actual_lists,
    const std::set<std::string>& actual_room_ids,
    const std::map<std::string, SlidingSyncResult::RoomResult>&
        actual_room_response_map,
    const SlidingSyncBody::Extensions::TypingExtension& typing_request,
    const StreamToken& to_token,
    const std::optional<SlidingSyncStreamToken>& from_token) {
  (void)actual_room_response_map;
  if (!typing_request.enabled) {
    return std::nullopt;
  }

  const std::set<std::string> relevant_room_ids =
      find_relevant_room_ids_for_extension(typing_request.lists,
                                           typing_request.rooms,
                                           actual_lists,
                                           actual_room_ids);

  std::map<std::string, JsonMapping> room_id_to_typing_map;
  if (!relevant_room_ids.empty() && event_sources_ &&
      event_sources_->sources.typing) {
    const std::vector<std::string> room_ids_vec(relevant_room_ids.begin(),
                                                relevant_room_ids.end());
    const std::int64_t from_typing_key =
        from_token.has_value() ? from_token->stream_token.typing_key : 0;

    auto [typing_notifications, _] =
        event_sources_->sources.typing->get_new_events_in_range(
            sync_config.user,
            from_typing_key,
            to_token.typing_key,
            room_ids_vec);

    for (const auto& notification : typing_notifications) {
      if (!notification.is_object()) {
        continue;
      }
      const auto room_id_it = notification.find("room_id");
      const auto type_it = notification.find("type");
      const auto content_it = notification.find("content");
      if (room_id_it == notification.end() || !room_id_it->is_string() ||
          type_it == notification.end() || content_it == notification.end()) {
        continue;
      }
      room_id_to_typing_map.insert_or_assign(
          room_id_it->get<std::string>(),
          pcp::Json{
              {"type", *type_it},
              {"content", *content_it},
          });
    }
  }

  return SlidingSyncResult::Extensions::TypingExtension{
      .room_id_to_typing_map = std::move(room_id_to_typing_map),
  };
}

// ============================================================================
// Расширение thread_subscriptions (MSC4308)
// ============================================================================

std::optional<SlidingSyncResult::Extensions::ThreadSubscriptionsExtension>
SlidingSyncExtensionHandler::get_thread_subscriptions_extension_response(
    const SlidingSyncConfig& sync_config,
    const SlidingSyncBody::Extensions::ThreadSubscriptionsExtension&
        thread_subscriptions_request,
    const StreamToken& to_token,
    const std::optional<SlidingSyncStreamToken>& from_token) {
  if (!thread_subscriptions_request.enabled || !store_ ||
      !store_->msc.thread_subscriptions) {
    return std::nullopt;
  }

  const std::int64_t limit = thread_subscriptions_request.limit;
  const std::int64_t from_stream_id =
      from_token.has_value()
          ? from_token->stream_token.thread_subscriptions_key
          : StreamToken::START().thread_subscriptions_key;
  const std::int64_t to_stream_id = to_token.thread_subscriptions_key;

  const auto updates =
      store_->msc.thread_subscriptions
          ->get_latest_updated_thread_subscriptions_for_user(
              sync_config.user.to_string(),
              from_stream_id,
              to_stream_id,
              limit);

  if (updates.empty()) {
    return std::nullopt;
  }

  std::map<std::string, std::map<std::string, ThreadSubscriptionResult>>
      subscribed_threads;
  std::map<std::string, std::map<std::string, ThreadUnsubscriptionResult>>
      unsubscribed_threads;

  for (const auto& update : updates) {
    if (update.subscribed) {
      subscribed_threads[update.room_id].insert_or_assign(
          update.thread_root_event_id,
          ThreadSubscriptionResult{
              .automatic = update.automatic,
              .bump_stamp = update.stream_id,
          });
    } else {
      unsubscribed_threads[update.room_id].insert_or_assign(
          update.thread_root_event_id,
          ThreadUnsubscriptionResult{
              .bump_stamp = update.stream_id,
          });
    }
  }

  std::optional<ThreadSubscriptionsToken> prev_batch;
  if (static_cast<std::int64_t>(updates.size()) == limit) {
    // Вычитаем 1, поскольку верхняя граница пагинации включительна, а элемент 0 уже получен.
    prev_batch = ThreadSubscriptionsToken(updates[0].stream_id - 1);
  }

  return SlidingSyncResult::Extensions::ThreadSubscriptionsExtension{
      .subscribed = std::move(subscribed_threads),
      .unsubscribed = std::move(unsubscribed_threads),
      .prev_batch = std::move(prev_batch),
  };
}

// ============================================================================
// Расширение sticky_events (MSC4354 / MSC4480)
// ============================================================================

std::optional<SlidingSyncResult::Extensions::StickyEventsExtension>
SlidingSyncExtensionHandler::get_sticky_events_extension_response(
    const PerConnectionState& previous_connection_state,
    MutablePerConnectionState& new_connection_state,
    const MaybeAbsent<SlidingSyncBody::Extensions::StickyEventsExtension>&
        sticky_events_request,
    const std::map<std::string, SlidingSyncResult::RoomResult>&
        actual_room_response_map,
    const StreamToken& to_token,
    const std::optional<SlidingSyncStreamToken>& from_token) {
  std::set<std::string> relevant_room_ids;
  for (const auto& [room_id, room_result] : actual_room_response_map) {
    if (room_result.sticky_events.has_value()) {
      relevant_room_ids.insert(room_id);
    }
  }

  record_sticky_events_in_out_of_scope_rooms(previous_connection_state,
                                             new_connection_state,
                                             relevant_room_ids,
                                             to_token,
                                             from_token);

  if (sticky_events_request.is_absent() ||
      !sticky_events_request.value().enabled) {
    return std::nullopt;
  }

  std::map<std::string, std::vector<pcp::Json>> room_id_to_sticky_events;
  for (const auto& [room_id, room_result] : actual_room_response_map) {
    if (room_result.sticky_events.has_value() &&
        !room_result.sticky_events->empty()) {
      room_id_to_sticky_events.emplace(room_id, *room_result.sticky_events);
    }
  }

  return SlidingSyncResult::Extensions::StickyEventsExtension{
      .room_id_to_sticky_events = std::move(room_id_to_sticky_events),
  };
}

void SlidingSyncExtensionHandler::record_sticky_events_in_out_of_scope_rooms(
    const PerConnectionState& previous_connection_state,
    MutablePerConnectionState& new_connection_state,
    const std::set<std::string>& relevant_room_ids,
    const StreamToken& to_token,
    const std::optional<SlidingSyncStreamToken>& from_token) {
  if (!from_token.has_value() || !store_ || !store_->msc.sticky_events) {
    return;
  }

  std::vector<std::string> rooms_out_of_scope;
  for (const auto& [room_id, room_status] :
       previous_connection_state.sticky_events.statuses()) {
    if (room_status.status == HaveSentRoomFlag::LIVE &&
        !relevant_room_ids.contains(room_id)) {
      rooms_out_of_scope.push_back(room_id);
    }
  }

  if (rooms_out_of_scope.empty()) {
    return;
  }

  const auto changed_rooms =
      store_->msc.sticky_events->get_rooms_with_sticky_events_between(
          rooms_out_of_scope,
          from_token->stream_token.sticky_events_key,
          to_token.sticky_events_key);
  new_connection_state.sticky_events.record_unsent_rooms(
      changed_rooms, from_token->stream_token.sticky_events_key);
}

// ============================================================================
// Расширение profiles (MSC4262)
// ============================================================================

std::pair<std::set<std::string>, std::set<std::string>>
SlidingSyncExtensionHandler::get_profile_ids_for_profiles_extension(
    const std::string& user_id,
    const std::set<std::string>& actual_room_ids,
    const SlidingSyncConfig& sync_config,
    const std::map<std::string, SlidingSyncResult::RoomResult>&
        actual_room_response_map,
    const std::map<std::string, SlidingSyncResult::SlidingWindowList>&
        actual_lists) {
  std::set<std::string> lazy_profile_user_ids;
  std::set<std::string> non_lazy_profile_user_ids;

  const std::pair<std::string, std::string> lazy_member_pair{
      std::string(EventTypes::Member), std::string(StateValues::LAZY)};

  auto has_lazy_members =
      [&lazy_member_pair](
          const std::vector<std::pair<std::string, std::string>>& req_state) {
        return std::find(req_state.begin(), req_state.end(), lazy_member_pair) !=
               req_state.end();
      };

  // Разделяем комнаты на lazy и non-lazy согласно конфигурации sync_config.
  std::set<std::string> lazy_rooms;
  if (sync_config.room_subscriptions.has_value()) {
    for (const auto& [room_id, room_cfg] : *sync_config.room_subscriptions) {
      if (has_lazy_members(room_cfg.required_state)) {
        lazy_rooms.insert(room_id);
      }
    }
  }
  if (sync_config.lists.has_value()) {
    for (const auto& [list_name, list_cfg] : *sync_config.lists) {
      if (!has_lazy_members(list_cfg.required_state)) {
        continue;
      }
      if (const auto it = actual_lists.find(list_name);
          it != actual_lists.end()) {
        for (const auto& op : it->second.ops) {
          lazy_rooms.insert(op.room_ids.begin(), op.room_ids.end());
        }
      }
    }
  }

  if (!lazy_rooms.empty()) {
    for (const auto& [room_id, room_data] : actual_room_response_map) {
      if (!lazy_rooms.contains(room_id)) {
        continue;
      }
      for (const auto& timeline_ev : room_data.timeline_events) {
        if (auto sender = json_string_field(timeline_ev, "sender");
            sender.has_value()) {
          lazy_profile_user_ids.insert(std::move(*sender));
        }
      }
      if (room_data.sticky_events.has_value()) {
        for (const auto& sticky_ev : *room_data.sticky_events) {
          if (auto sender = json_string_field(sticky_ev, "sender");
              sender.has_value()) {
            lazy_profile_user_ids.insert(std::move(*sender));
          }
        }
      }
      for (const auto& state_ev : room_data.required_state) {
        const auto ev_type = json_string_field(state_ev, "type");
        if (ev_type.has_value() && *ev_type == EventTypes::Member) {
          if (auto state_key = json_string_field(state_ev, "state_key");
              state_key.has_value()) {
            lazy_profile_user_ids.insert(std::move(*state_key));
          }
        }
      }
      if (room_data.heroes.has_value()) {
        for (const auto& hero : *room_data.heroes) {
          lazy_profile_user_ids.insert(hero.user_id);
        }
      }
    }
  }

  std::set<std::string> non_lazy_rooms;
  for (const auto& room_id : actual_room_ids) {
    if (!lazy_rooms.contains(room_id)) {
      non_lazy_rooms.insert(room_id);
    }
  }

  if (!non_lazy_rooms.empty() && store_ && store_->roommember) {
    non_lazy_profile_user_ids =
        store_->roommember->get_local_users_who_share_room_with_user(
            user_id, non_lazy_rooms);
  }

  std::set<std::string> profile_user_ids = lazy_profile_user_ids;
  profile_user_ids.insert(non_lazy_profile_user_ids.begin(),
                          non_lazy_profile_user_ids.end());

  return {std::move(profile_user_ids), std::move(lazy_profile_user_ids)};
}

std::map<std::string, std::optional<JsonMapping>>
SlidingSyncExtensionHandler::get_profiles_extension_initial_sync_response(
    const UserID& user_id,
    const std::optional<std::set<std::string>>& fields,
    const std::set<std::string>& profile_user_ids) {
  std::map<std::string, std::optional<JsonMapping>> response;
  if (!store_ || !store_->profile) {
    return response;
  }

  // Всегда включаем собственного пользователя, чтобы клиент видел свой профиль.
  std::set<std::string> target_user_ids = profile_user_ids;
  target_user_ids.insert(user_id.to_string());

  const auto profile_data_by_user =
      store_->profile->get_profile_data_for_users(target_user_ids, fields);

  for (const auto& [profile_user_id, profile_data] : profile_data_by_user) {
    response.emplace(profile_user_id, pcp::Json{{"updated", profile_data}});
  }

  return response;
}

std::optional<SlidingSyncResult::Extensions::ProfilesExtension>
SlidingSyncExtensionHandler::get_profiles_extension_response(
    const SlidingSyncConfig& sync_config,
    const SlidingSyncBody::Extensions::ProfilesExtension& profiles_request,
    const std::set<std::string>& actual_room_ids,
    const StreamToken& to_token,
    const std::optional<SlidingSyncStreamToken>& from_token,
    const std::map<std::string, SlidingSyncResult::RoomResult>&
        actual_room_response_map,
    const std::map<std::string, SlidingSyncResult::SlidingWindowList>&
        actual_lists) {
  if (!profiles_request.enabled) {
    return std::nullopt;
  }

  const std::string user_id = sync_config.user.to_string();
  std::optional<std::set<std::string>> fields;
  if (!profiles_request.fields.is_absent()) {
    const auto& req_fields = profiles_request.fields.value();
    fields.emplace(req_fields.begin(), req_fields.end());
  }

  auto [profile_user_ids, lazy_profile_user_ids] =
      get_profile_ids_for_profiles_extension(user_id,
                                             actual_room_ids,
                                             sync_config,
                                             actual_room_response_map,
                                             actual_lists);

  if (!from_token.has_value()) {
    return SlidingSyncResult::Extensions::ProfilesExtension{
        .users = get_profiles_extension_initial_sync_response(
            sync_config.user, fields, profile_user_ids),
    };
  }

  std::map<std::string, std::optional<JsonMapping>> response;
  if (!store_ || !store_->profile) {
    return SlidingSyncResult::Extensions::ProfilesExtension{
        .users = std::move(response),
    };
  }

  const auto updates = store_->profile->get_profile_updates_for_user_and_fields(
      from_token->stream_token.profile_updates_key,
      to_token.profile_updates_key,
      user_id,
      fields);

  const std::string_view kJoinedAction =
      pcp::api::to_string(ProfileUpdateAction::JOINED_ROOM);
  const std::string_view kUpdateAction =
      pcp::api::to_string(ProfileUpdateAction::UPDATE);
  const std::string_view kLeftAction =
      pcp::api::to_string(ProfileUpdateAction::LEFT_ROOM);

  std::set<std::string> joined_room_user_ids;
  std::set<std::string> updated_user_ids;
  std::set<std::string> left_room_user_ids;

  // Обрабатываем события в порядке потока: более поздние переходы перекрывают ранние.
  for (const auto& update : updates) {
    if (update.action == kJoinedAction) {
      joined_room_user_ids.insert(update.user_id);
      left_room_user_ids.erase(update.user_id);
    } else if (update.action == kUpdateAction) {
      updated_user_ids.insert(update.user_id);
    } else if (update.action == kLeftAction) {
      left_room_user_ids.insert(update.user_id);
      joined_room_user_ids.erase(update.user_id);
      updated_user_ids.erase(update.user_id);
    }
  }

  profile_user_ids.insert(joined_room_user_ids.begin(),
                          joined_room_user_ids.end());
  profile_user_ids.insert(updated_user_ids.begin(), updated_user_ids.end());

  // Для пользователей, покинувших последнюю общую комнату, возвращаем JSON null.
  for (const auto& other_user_id : left_room_user_ids) {
    response.insert_or_assign(other_user_id, std::nullopt);
  }

  std::map<std::string, std::set<std::string>> updated_user_fields;
  for (const auto& update : updates) {
    if (update.action != kUpdateAction || !update.affected_fields.has_value() ||
        update.affected_fields->empty() ||
        left_room_user_ids.contains(update.user_id) ||
        !profile_user_ids.contains(update.user_id)) {
      continue;
    }

    std::set<std::string> interesting_changed_fields;
    if (fields.has_value()) {
      for (const auto& field_name : *update.affected_fields) {
        if (fields->contains(field_name)) {
          interesting_changed_fields.insert(field_name);
        }
      }
    } else {
      interesting_changed_fields = *update.affected_fields;
    }

    if (interesting_changed_fields.empty()) {
      continue;
    }

    auto& target_set = updated_user_fields[update.user_id];
    target_set.insert(interesting_changed_fields.begin(),
                      interesting_changed_fields.end());
  }

  const auto profile_data_by_user =
      store_->profile->get_profile_data_for_users(profile_user_ids, fields);

  for (const auto& profile_user_id : profile_user_ids) {
    if (left_room_user_ids.contains(profile_user_id)) {
      continue;
    }

    pcp::Json profile_data = pcp::Json::object();
    if (const auto it = profile_data_by_user.find(profile_user_id);
        it != profile_data_by_user.end() && it->second.is_object()) {
      profile_data = it->second;
    }

    std::set<std::string> updated_fields;
    if (const auto it = updated_user_fields.find(profile_user_id);
        it != updated_user_fields.end()) {
      updated_fields = it->second;
    }

    std::set<std::string> user_fields;
    if (joined_room_user_ids.contains(profile_user_id) ||
        lazy_profile_user_ids.contains(profile_user_id)) {
      // Для вновь вошедших и lazy-loaded пользователей отправляем полный набор полей.
      for (const auto& [k, _] : profile_data.items()) {
        user_fields.insert(k);
      }
      user_fields.insert(updated_fields.begin(), updated_fields.end());
    } else {
      // Для остальных — только изменившиеся поля.
      user_fields = updated_fields;
    }

    if (user_fields.empty()) {
      continue;
    }

    pcp::Json per_user_updates = pcp::Json::object();
    std::vector<std::string> per_user_removals;
    for (const auto& field_name : user_fields) {
      const auto field_it = profile_data.find(field_name);
      if (field_it == profile_data.end() &&
          updated_fields.contains(field_name)) {
        per_user_removals.push_back(field_name);
      } else if (field_it != profile_data.end()) {
        per_user_updates[field_name] = *field_it;
      }
    }

    if (!per_user_updates.empty() || !per_user_removals.empty()) {
      pcp::Json entry = pcp::Json::object();
      if (!per_user_updates.empty()) {
        entry["updated"] = std::move(per_user_updates);
      }
      if (!per_user_removals.empty()) {
        entry["removed"] = std::move(per_user_removals);
      }
      response.insert_or_assign(profile_user_id, std::move(entry));
    }
  }

  return SlidingSyncResult::Extensions::ProfilesExtension{
      .users = std::move(response),
  };
}

}  // namespace pcp::handlers
