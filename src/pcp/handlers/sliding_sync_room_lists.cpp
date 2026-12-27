// Реализация SlidingSyncRoomLists и мостов к StreamWorkerStore.
// Перевод synapse/handlers/sliding_sync/room_lists.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/handlers/sliding_sync_room_lists.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/push/evaluator.hpp"
#include "pcp/storage/databases/main/account_data.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/msc_stores.hpp"
#include "pcp/storage/databases/main/profile_filtering_tags.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/storage/databases/main/sliding_sync.hpp"
#include "pcp/storage/databases/main/stream.hpp"
#include "pcp/util/clock.hpp"

#include <algorithm>
#include <cassert>
#include <limits>
#include <stdexcept>

namespace pcp::handlers {

namespace {

using pcp::api::AccountDataTypes;
using pcp::api::Codes;
using pcp::api::EventContentFields;
using pcp::api::EventTypes;
using pcp::api::HttpStatus;
using pcp::api::Membership;
using pcp::api::SlidingSync;
using pcp::api::SlidingSyncUnknownPosition;
using pcp::api::SynapseError;
using pcp::events::StrippedStateEvent;
using pcp::push::InviteRule;
using pcp::storage::RoomsForUser;
using pcp::storage::RoomsForUserSlidingSync;
using pcp::storage::RoomsForUserStateReset;
using pcp::storage::main::CurrentStateDeltaMembership;
using pcp::storage::main::DataStore;
using pcp::storage::main::UPDATE_INTERVAL_LAST_USED_TS;
using pcp::types::HaveSentRoomFlag;
using pcp::types::OperationType;
using pcp::types::PerConnectionState;
using pcp::types::PersistedEventPosition;
using pcp::types::RoomStreamToken;
using pcp::types::RoomSyncConfig;
using pcp::types::SlidingSyncBody;
using pcp::types::SlidingSyncConfig;
using pcp::types::SlidingSyncResult;
using pcp::types::StateFilter;
using pcp::types::StreamKeyType;
using pcp::types::StreamToken;
using pcp::types::UserID;

// Проверка согласованности порога устаревания соединения с интервалом обновления
// last_used_ts (см. assert 2 * UPDATE_INTERVAL_LAST_USED_TS < MINIMUM_NOT_USED_AGE_EXPIRY).
static_assert(2 * UPDATE_INTERVAL_LAST_USED_TS.as_millis() <
                  MINIMUM_NOT_USED_AGE_EXPIRY.as_millis(),
              "MINIMUM_NOT_USED_AGE_EXPIRY must exceed 2 * UPDATE_INTERVAL_LAST_USED_TS");

// Проверяет, принадлежит ли значение std::optional<std::string> списку фильтров
// room_types / not_room_types (где std::nullopt соответствует JSON null).
[[nodiscard]] bool optional_room_type_in_list(
    const std::optional<std::string>& value,
    const std::vector<std::optional<std::string>>& list) {
  return std::find(list.begin(), list.end(), value) != list.end();
}

}  // namespace

// ============================================================================
// Мосты к StreamWorkerStore (единственная единица трансляции с main/stream.hpp)
// ============================================================================

namespace sliding_sync_detail {

StreamPaginateResult stream_paginate_room_events_by_topological_ordering(
    DataStore& store,
    const std::string& room_id,
    const RoomStreamToken& from_key,
    const std::optional<RoomStreamToken>& to_key,
    pcp::api::Direction direction,
    std::int64_t limit) {
  if (!store.stream) {
    return StreamPaginateResult{};
  }
  auto res = store.stream->paginate_room_events_by_topological_ordering(
      room_id, from_key, to_key, direction, limit);
  return StreamPaginateResult{
      .events = std::move(res.events),
      .next_token = std::move(res.next_token),
      .limited = res.limited,
  };
}

StreamPaginateResult stream_paginate_room_events_by_stream_ordering(
    DataStore& store,
    const std::string& room_id,
    const RoomStreamToken& from_key,
    const std::optional<RoomStreamToken>& to_key,
    pcp::api::Direction direction,
    std::int64_t limit) {
  if (!store.stream) {
    return StreamPaginateResult{};
  }
  auto res = store.stream->paginate_room_events_by_stream_ordering(
      room_id, from_key, to_key, direction, limit);
  return StreamPaginateResult{
      .events = std::move(res.events),
      .next_token = std::move(res.next_token),
      .limited = res.limited,
  };
}

std::unordered_map<std::string, StreamPaginateResult>
stream_get_room_events_stream_for_rooms(
    DataStore& store,
    const std::vector<std::string>& room_ids,
    const RoomStreamToken& from_key,
    const std::optional<RoomStreamToken>& to_key,
    pcp::api::Direction direction,
    std::int64_t limit) {
  std::unordered_map<std::string, StreamPaginateResult> out;
  if (!store.stream || room_ids.empty()) {
    return out;
  }
  auto raw = store.stream->get_room_events_stream_for_rooms(
      room_ids, from_key, to_key, direction, limit);
  out.reserve(raw.size());
  for (auto& [room_id, res] : raw) {
    out.emplace(room_id,
                StreamPaginateResult{
                    .events = std::move(res.events),
                    .next_token = std::move(res.next_token),
                    .limited = res.limited,
                });
  }
  return out;
}

std::unordered_set<std::string>
stream_get_rooms_that_have_updates_since_sliding_sync_table(
    DataStore& store,
    const std::vector<std::string>& room_ids,
    const RoomStreamToken& from_key) {
  if (!store.stream || room_ids.empty()) {
    return {};
  }
  return store.stream->get_rooms_that_have_updates_since_sliding_sync_table(
      room_ids, from_key);
}

std::optional<std::pair<std::string, PersistedEventPosition>>
stream_get_last_event_pos_in_room_before_stream_ordering(
    DataStore& store,
    const std::string& room_id,
    const RoomStreamToken& end_token,
    const std::vector<std::string>& event_types) {
  if (!store.stream) {
    return std::nullopt;
  }
  return store.stream->get_last_event_pos_in_room_before_stream_ordering(
      room_id, end_token, event_types);
}

bool stream_have_finished_sliding_sync_background_jobs(DataStore& store) {
  if (!store.stream) {
    return false;
  }
  return store.stream->have_finished_sliding_sync_background_jobs();
}

}  // namespace sliding_sync_detail

// ============================================================================
// Вспомогательные функции доступа к RoomsForUserType и фильтры членства
// ============================================================================

const std::string& room_for_user_room_id(
    const RoomsForUserType& entry) noexcept {
  return std::visit(
      [](const auto& item) -> const std::string& { return item.room_id; },
      entry);
}

std::optional<std::string> room_for_user_sender(const RoomsForUserType& entry) {
  return std::visit(
      [](const auto& item) -> std::optional<std::string> {
        using T = std::decay_t<decltype(item)>;
        if constexpr (std::is_same_v<T, RoomsForUser>) {
          return item.sender;
        } else {
          return item.sender;
        }
      },
      entry);
}

const std::string& room_for_user_membership(
    const RoomsForUserType& entry) noexcept {
  return std::visit(
      [](const auto& item) -> const std::string& { return item.membership; },
      entry);
}

std::optional<std::string> room_for_user_event_id(
    const RoomsForUserType& entry) {
  return std::visit(
      [](const auto& item) -> std::optional<std::string> {
        using T = std::decay_t<decltype(item)>;
        if constexpr (std::is_same_v<T, RoomsForUser>) {
          return item.event_id;
        } else {
          return item.event_id;
        }
      },
      entry);
}

const PersistedEventPosition& room_for_user_event_pos(
    const RoomsForUserType& entry) noexcept {
  return std::visit(
      [](const auto& item) -> const PersistedEventPosition& {
        return item.event_pos;
      },
      entry);
}

const std::string& room_for_user_room_version_id(
    const RoomsForUserType& entry) noexcept {
  return std::visit(
      [](const auto& item) -> const std::string& {
        return item.room_version_id;
      },
      entry);
}

bool StickyEventsScope::includes_list(std::string_view list_key) const {
  return lists.contains(std::string(SlidingSync::EXTENSION_WILDCARD)) ||
         lists.contains(std::string(list_key));
}

bool StickyEventsScope::includes_room(std::string_view room_id) const {
  return rooms.contains(std::string(SlidingSync::EXTENSION_WILDCARD)) ||
         rooms.contains(std::string(room_id));
}

SlidingSyncInterestedRooms SlidingSyncInterestedRooms::empty() {
  return SlidingSyncInterestedRooms{};
}

bool filter_membership_for_sync(
    std::string_view user_id,
    const RoomsForUserType& room_membership_for_user,
    bool newly_left) noexcept {
  const std::string& membership =
      room_for_user_membership(room_membership_for_user);
  if (membership != Membership::LEAVE || newly_left) {
    return true;
  }

  // Кики (leave от другого пользователя) сохраняются в sync; собственные выходы
  // и state-reset (sender == nullopt) отбрасываются, если не newly_left.
  return std::visit(
      [user_id](const auto& item) noexcept -> bool {
        using T = std::decay_t<decltype(item)>;
        if constexpr (std::is_same_v<T, RoomsForUser>) {
          return item.sender != user_id;
        } else {
          return item.sender.has_value() && *item.sender != user_id;
        }
      },
      room_membership_for_user);
}

bool filter_membership_for_sync(
    std::string_view user_id,
    const RoomsForUserSlidingSync& room_membership_for_user,
    bool newly_left) noexcept {
  if (room_membership_for_user.membership != Membership::LEAVE || newly_left) {
    return true;
  }
  return room_membership_for_user.sender.has_value() &&
         *room_membership_for_user.sender != user_id;
}

// ============================================================================
// SlidingSyncRoomLists — конструктор и публичные методы
// ============================================================================

SlidingSyncRoomLists::SlidingSyncRoomLists(
    SlidingSyncRoomListsDependencies deps)
    : store_(std::move(deps.store)),
      storage_controllers_(std::move(deps.storage_controllers)),
      clock_(deps.clock),
      rooms_to_exclude_globally_(std::move(deps.rooms_to_exclude_globally)),
      is_mine_id_(std::move(deps.is_mine_id)),
      enable_sticky_events_(deps.enable_sticky_events),
      hs_(deps.hs) {
  if (deps.config != nullptr) {
    if (rooms_to_exclude_globally_.empty()) {
      rooms_to_exclude_globally_ =
          deps.config->server.rooms_to_exclude_from_sync;
    }
    enable_sticky_events_ =
        enable_sticky_events_ || deps.config->experimental.msc4354_enabled;
    if (!is_mine_id_) {
      const std::string server_name = deps.config->server.server_name;
      is_mine_id_ = [server_name](std::string_view entity_id) {
        const auto pos = entity_id.find(':');
        if (pos == std::string_view::npos) {
          return false;
        }
        return entity_id.substr(pos + 1) == server_name;
      };
    }
  }
  if (!clock_ && store_) {
    clock_ = &store_->clock();
  }
  if (!is_mine_id_) {
    const std::string server_name = store_ ? store_->server_name() : "";
    is_mine_id_ = [server_name](std::string_view entity_id) {
      if (server_name.empty()) {
        return false;
      }
      const auto pos = entity_id.find(':');
      if (pos == std::string_view::npos) {
        return false;
      }
      return entity_id.substr(pos + 1) == server_name;
    };
  }
}

SlidingSyncInterestedRooms SlidingSyncRoomLists::compute_interested_rooms(
    const SlidingSyncConfig& sync_config,
    const PerConnectionState& previous_connection_state,
    const StreamToken& to_token,
    const std::optional<StreamToken>& from_token) {
  const bool has_lists =
      sync_config.lists.has_value() && !sync_config.lists->empty();
  const bool has_room_subscriptions =
      sync_config.room_subscriptions.has_value() &&
      !sync_config.room_subscriptions->empty();

  if (!has_lists && !has_room_subscriptions) {
    return SlidingSyncInterestedRooms::empty();
  }

  if (store_ &&
      sliding_sync_detail::stream_have_finished_sliding_sync_background_jobs(
          *store_)) {
    return compute_interested_rooms_new_tables(
        sync_config, previous_connection_state, to_token, from_token);
  }
  return compute_interested_rooms_fallback(
      sync_config, previous_connection_state, to_token, from_token);
}

// ============================================================================
// Основной путь с таблицами Sliding Sync (sliding_sync_membership_snapshots)
// ============================================================================

SlidingSyncInterestedRooms
SlidingSyncRoomLists::compute_interested_rooms_new_tables(
    const SlidingSyncConfig& sync_config,
    const PerConnectionState& previous_connection_state,
    const StreamToken& to_token,
    const std::optional<StreamToken>& from_token) {
  auto span = pcp::logging::start_active_span(
      "SlidingSyncRoomLists._compute_interested_rooms_new_tables");
  const std::string user_id = sync_config.user.to_string();

  std::map<std::string, SlidingSyncResult::SlidingWindowList> lists;
  std::map<std::string, RoomSyncConfig> relevant_room_map;
  const StickyEventsScope sticky_events_scope =
      get_sticky_events_scope(sync_config);
  std::set<std::string> all_rooms;

  // Загружаем снимки членства пользователя (без старых собственных выходов).
  std::map<std::string, RoomsForUserSlidingSync> room_membership_for_user_map;
  if (store_ && store_->roommember) {
    room_membership_for_user_map =
        store_->roommember
            ->get_sliding_sync_rooms_for_user_from_membership_snapshots(
                user_id);

    // Дозагружаем комнаты, которые пользователь покинул сам после to_token,
    // чтобы логика перемотки ниже могла корректно восстановить состояние на to_token.
    auto self_leave_map =
        store_->roommember->get_sliding_sync_self_leave_rooms_after_to_token(
            user_id, to_token);
    for (auto& [room_id, entry] : self_leave_map) {
      room_membership_for_user_map.insert_or_assign(room_id, std::move(entry));
    }
  }

  // Удаляем приглашения от игнорируемых пользователей и по правилам фильтрации
  // приглашений (MSC4155 / MSC4380).
  std::set<std::string> ignored_users;
  std::shared_ptr<const pcp::push::InviteRulesConfig> invite_config;
  if (store_ && store_->account_data) {
    ignored_users = store_->account_data->ignored_users(user_id);
    invite_config = store_->account_data->get_invite_config_for_user(user_id);
  }
  if (!ignored_users.empty() || invite_config != nullptr) {
    for (auto it = room_membership_for_user_map.begin();
         it != room_membership_for_user_map.end();) {
      const auto& entry = it->second;
      if (entry.membership == Membership::INVITE && entry.sender.has_value() &&
          !entry.sender->empty()) {
        const bool is_ignored = ignored_users.contains(*entry.sender) ||
                                (invite_config != nullptr &&
                                 invite_config->get_invite_rule(*entry.sender) ==
                                     InviteRule::Ignore);
        if (is_ignored) {
          it = room_membership_for_user_map.erase(it);
          continue;
        }
      }
      ++it;
    }
  }

  auto [newly_joined_room_ids, newly_left_room_map] =
      get_newly_joined_and_left_rooms(user_id, to_token, from_token);

  // Строим обёртку RoomsForUserType для вычисления перемотки членств к to_token.
  std::map<std::string, RoomsForUserType> rewind_input_map;
  for (const auto& [room_id, entry] : room_membership_for_user_map) {
    rewind_input_map.emplace(room_id, entry);
  }
  const auto changes = get_rewind_changes_to_current_membership_to_token(
      sync_config.user, rewind_input_map, to_token);

  if (!changes.empty()) {
    for (const auto& [room_id, change_opt] : changes) {
      if (!change_opt.has_value()) {
        // Пользователь вошёл в комнату уже после to_token — убираем её.
        room_membership_for_user_map.erase(room_id);
        continue;
      }

      const auto existing_it = room_membership_for_user_map.find(room_id);
      if (existing_it != room_membership_for_user_map.end()) {
        const auto& change = *change_opt;
        const auto& existing_room = existing_it->second;
        RoomsForUserSlidingSync rewound{
            .room_id = room_id,
            .sender = change.sender,
            .membership = change.membership,
            .event_id = change.event_id,
            .event_pos = change.event_pos,
            .room_version_id = change.room_version_id,
            // Сохраняем известное состояние комнаты из таблицы Sliding Sync.
            .has_known_state = existing_room.has_known_state,
            .room_type = existing_room.room_type,
            .is_encrypted = existing_room.is_encrypted,
        };
        if (filter_membership_for_sync(
                user_id, rewound, newly_left_room_map.contains(room_id))) {
          existing_it->second = std::move(rewound);
        } else {
          room_membership_for_user_map.erase(existing_it);
        }
      }
    }
  }

  // Возвращаем комнаты newly_left, отсутствующие в membership_snapshots
  // (самостоятельный выход или state-reset в диапазоне from_token..to_token).
  for (const auto& [room_id, newly_left_room_for_user] : newly_left_room_map) {
    if (room_membership_for_user_map.contains(room_id)) {
      continue;
    }
    assert(newly_left_room_for_user.membership == Membership::LEAVE);

    std::optional<RoomsForUserSlidingSync> sliding_sync_room;
    if (store_ && store_->roommember) {
      sliding_sync_room =
          store_->roommember->get_sliding_sync_room_for_user(user_id, room_id);
    }

    if (sliding_sync_room.has_value()) {
      if (filter_membership_for_sync(user_id, *sliding_sync_room, true)) {
        room_membership_for_user_map.insert_or_assign(room_id,
                                                      *sliding_sync_room);
      } else {
        room_membership_for_user_map.erase(room_id);
      }

      const auto change_it = changes.find(room_id);
      if (change_it != changes.end() && change_it->second.has_value()) {
        const auto& change = *change_it->second;
        RoomsForUserSlidingSync rewound{
            .room_id = room_id,
            .sender = change.sender,
            .membership = change.membership,
            .event_id = change.event_id,
            .event_pos = change.event_pos,
            .room_version_id = change.room_version_id,
            .has_known_state = sliding_sync_room->has_known_state,
            .room_type = sliding_sync_room->room_type,
            .is_encrypted = sliding_sync_room->is_encrypted,
        };
        if (filter_membership_for_sync(user_id, rewound, true)) {
          room_membership_for_user_map.insert_or_assign(room_id,
                                                        std::move(rewound));
        } else {
          room_membership_for_user_map.erase(room_id);
        }
      }
    } else {
      // Пользователя выбило из комнаты через state reset: в таблицах Sliding Sync
      // членства нет, поэтому определяем room_type и шифрование отдельно.
      sliding_sync_detail::RoomStringLookupResult room_type_res;
      if (store_) {
        room_type_res =
            sliding_sync_detail::state_get_room_type(*store_, room_id);
      }
      const bool has_known_state = !room_type_res.unknown;
      const std::optional<std::string> room_type =
          room_type_res.unknown ? std::nullopt : room_type_res.value;

      const bool is_encrypted = get_is_encrypted_for_room_at_token(
          room_id, newly_left_room_for_user.event_pos.to_room_stream_token());

      RoomsForUserSlidingSync state_reset_room{
          .room_id = room_id,
          .sender = newly_left_room_for_user.sender,
          .membership = newly_left_room_for_user.membership,
          .event_id = newly_left_room_for_user.event_id,
          .event_pos = newly_left_room_for_user.event_pos,
          .room_version_id = newly_left_room_for_user.room_version_id,
          .has_known_state = has_known_state,
          .room_type = room_type,
          .is_encrypted = is_encrypted,
      };
      if (filter_membership_for_sync(user_id, state_reset_room, true)) {
        room_membership_for_user_map.insert_or_assign(
            room_id, std::move(state_reset_room));
      } else {
        room_membership_for_user_map.erase(room_id);
      }
    }
  }

  // Удаляем глобально исключённые из sync комнаты.
  for (const auto& excluded_room_id : rooms_to_exclude_globally_) {
    room_membership_for_user_map.erase(excluded_room_id);
  }

  const std::set<std::string> dm_room_ids = get_dm_rooms_for_user(user_id);

  // Сборка скользящих списков (lists).
  if (sync_config.lists.has_value() && !sync_config.lists->empty()) {
    auto list_span =
        pcp::logging::start_active_span("assemble_sliding_window_lists");
    const auto& sync_room_map = room_membership_for_user_map;

    for (const auto& [list_key, list_config] : *sync_config.lists) {
      std::map<std::string, RoomsForUserSlidingSync> filtered_sync_room_map =
          list_config.filters.has_value()
              ? filter_rooms_using_tables(user_id,
                                          sync_room_map,
                                          previous_connection_state,
                                          *list_config.filters,
                                          to_token,
                                          dm_room_ids)
              : sync_room_map;

      std::set<std::string> partial_state_rooms;
      if (store_ && store_->room) {
        partial_state_rooms = store_->room->get_partial_rooms();
      }

      const RoomSyncConfig list_room_sync_config =
          RoomSyncConfig::from_room_config(
              list_config, sticky_events_scope.includes_list(list_key));

      if (list_room_sync_config.must_await_full_state(is_mine_id_)) {
        for (const auto& partial_room_id : partial_state_rooms) {
          filtered_sync_room_map.erase(partial_room_id);
        }
      }

      for (const auto& [room_id, _] : filtered_sync_room_map) {
        all_rooms.insert(room_id);
      }

      std::vector<SlidingSyncResult::SlidingWindowList::Operation> ops;

      if (list_config.ranges.has_value() && !list_config.ranges->empty()) {
        const auto& ranges = *list_config.ranges;
        std::vector<RoomsForUserType> sorted_room_info;

        // Оптимизация: если запрошен один диапазон, покрывающий весь список
        // целиком от 0 до конца, сортировка не требуется.
        const bool covers_entire_list =
            ranges.size() == 1 && ranges[0].first == 0 &&
            ranges[0].second >=
                static_cast<std::int64_t>(filtered_sync_room_map.size()) - 1;

        if (covers_entire_list) {
          sorted_room_info.reserve(filtered_sync_room_map.size());
          for (const auto& [_, room_entry] : filtered_sync_room_map) {
            sorted_room_info.emplace_back(room_entry);
          }
        } else {
          std::map<std::string, RoomsForUserType> sort_input;
          for (const auto& [rid, room_entry] : filtered_sync_room_map) {
            sort_input.emplace(rid, room_entry);
          }
          std::int64_t max_range_end = 0;
          for (const auto& rng : ranges) {
            if (rng.second + 1 > max_range_end) {
              max_range_end = rng.second + 1;
            }
          }
          const std::optional<std::size_t> sort_limit =
              max_range_end > 0
                  ? std::optional<std::size_t>(
                        static_cast<std::size_t>(max_range_end))
                  : std::optional<std::size_t>(0);
          sorted_room_info = sort_rooms(sort_input, to_token, sort_limit);
        }

        for (const auto& rng : ranges) {
          std::vector<std::string> room_ids_in_list;
          if (rng.first >= 0 && rng.second >= rng.first &&
              static_cast<std::size_t>(rng.first) < sorted_room_info.size()) {
            const std::size_t max_num_rooms =
                static_cast<std::size_t>(rng.second - rng.first + 1);
            for (std::size_t idx = static_cast<std::size_t>(rng.first);
                 idx < sorted_room_info.size();
                 ++idx) {
              if (room_ids_in_list.size() >= max_num_rooms) {
                break;
              }
              const auto& room_membership = sorted_room_info[idx];
              const std::string& room_id =
                  room_for_user_room_id(room_membership);

              RoomSyncConfig room_sync_config = list_room_sync_config;
              if (room_sync_config.sticky_events &&
                  room_for_user_membership(room_membership) !=
                      Membership::JOIN) {
                // Sticky-события запрашиваются только для комнат с членством join.
                room_sync_config.sticky_events = false;
              }

              if (const auto existing_it = relevant_room_map.find(room_id);
                  existing_it != relevant_room_map.end()) {
                room_sync_config =
                    existing_it->second.combine_room_sync_config(
                        room_sync_config);
              }
              relevant_room_map.insert_or_assign(room_id,
                                                 std::move(room_sync_config));
              room_ids_in_list.push_back(room_id);
            }
          }

          ops.push_back(SlidingSyncResult::SlidingWindowList::Operation{
              .op = OperationType::SYNC,
              .range = rng,
              .room_ids = std::move(room_ids_in_list),
          });
        }
      }

      lists.emplace(
          list_key,
          SlidingSyncResult::SlidingWindowList{
              .count = static_cast<std::int64_t>(filtered_sync_room_map.size()),
              .ops = std::move(ops),
          });
    }
  }

  // Сборка явных подписок на комнаты (room_subscriptions).
  if (sync_config.room_subscriptions.has_value() &&
      !sync_config.room_subscriptions->empty()) {
    auto sub_span =
        pcp::logging::start_active_span("assemble_room_subscriptions");

    std::set<std::string> partial_state_rooms;
    if (store_ && store_->room) {
      partial_state_rooms = store_->room->get_partial_rooms();
    }

    // Дозагружаем из БД комнаты подписок, отсутствующие в room_membership_for_user_map.
    std::vector<std::string> missing_sub_room_ids;
    for (const auto& [room_id, _] : *sync_config.room_subscriptions) {
      if (!room_membership_for_user_map.contains(room_id)) {
        missing_sub_room_ids.push_back(room_id);
      }
    }
    if (!missing_sub_room_ids.empty() && store_ && store_->roommember) {
      auto fetched_subs =
          store_->roommember->get_sliding_sync_room_for_user_batch(
              user_id, missing_sub_room_ids);
      for (auto& [room_id, entry] : fetched_subs) {
        room_membership_for_user_map.insert_or_assign(room_id,
                                                      std::move(entry));
      }
    }

    for (const auto& [room_id, room_subscription] :
         *sync_config.room_subscriptions) {
      const auto current_it = room_membership_for_user_map.find(room_id);
      if (current_it == room_membership_for_user_map.end()) {
        // Пользователь не состоит и не состоял в комнате.
        continue;
      }

      all_rooms.insert(room_id);

      RoomSyncConfig room_sync_config = RoomSyncConfig::from_room_config(
          room_subscription,
          sticky_events_scope.includes_room(room_id) &&
              current_it->second.membership == Membership::JOIN);

      if (room_sync_config.must_await_full_state(is_mine_id_) &&
          partial_state_rooms.contains(room_id)) {
        continue;
      }

      if (const auto existing_it = relevant_room_map.find(room_id);
          existing_it != relevant_room_map.end()) {
        room_sync_config =
            existing_it->second.combine_room_sync_config(room_sync_config);
      }
      relevant_room_map.insert_or_assign(room_id, std::move(room_sync_config));
    }
  }

  auto [relevant_rooms_to_send_map, un_partial_stated_rooms] =
      filter_relevant_rooms_to_send(
          previous_connection_state, from_token, to_token, relevant_room_map);

  std::map<std::string, RoomsForUserType> out_membership_map;
  for (auto& [room_id, entry] : room_membership_for_user_map) {
    out_membership_map.emplace(room_id, std::move(entry));
  }

  std::set<std::string> newly_left_room_ids;
  for (const auto& [room_id, _] : newly_left_room_map) {
    newly_left_room_ids.insert(room_id);
  }

  return SlidingSyncInterestedRooms{
      .lists = std::move(lists),
      .relevant_room_map = std::move(relevant_room_map),
      .relevant_rooms_to_send_map = std::move(relevant_rooms_to_send_map),
      .all_rooms = std::move(all_rooms),
      .room_membership_for_user_map = std::move(out_membership_map),
      .newly_joined_rooms = std::move(newly_joined_room_ids),
      .newly_left_rooms = std::move(newly_left_room_ids),
      .dm_room_ids = dm_room_ids,
      .un_partial_stated_rooms = std::move(un_partial_stated_rooms),
  };
}

// ============================================================================
// Резервный путь (до завершения фоновых обновлений таблиц Sliding Sync)
// ============================================================================

SlidingSyncInterestedRooms
SlidingSyncRoomLists::compute_interested_rooms_fallback(
    const SlidingSyncConfig& sync_config,
    const PerConnectionState& previous_connection_state,
    const StreamToken& to_token,
    const std::optional<StreamToken>& from_token) {
  auto [room_membership_for_user_map, newly_joined_room_ids,
        newly_left_room_ids] =
      get_room_membership_for_user_at_to_token(
          sync_config.user, to_token, from_token);

  const std::set<std::string> dm_room_ids =
      get_dm_rooms_for_user(sync_config.user.to_string());

  std::map<std::string, SlidingSyncResult::SlidingWindowList> lists;
  std::map<std::string, RoomSyncConfig> relevant_room_map;
  const StickyEventsScope sticky_events_scope =
      get_sticky_events_scope(sync_config);
  std::set<std::string> all_rooms;

  if (sync_config.lists.has_value() && !sync_config.lists->empty()) {
    auto list_span =
        pcp::logging::start_active_span("assemble_sliding_window_lists");
    const auto sync_room_map = filter_rooms_relevant_for_sync(
        sync_config.user, room_membership_for_user_map, newly_left_room_ids);

    for (const auto& [list_key, list_config] : *sync_config.lists) {
      std::map<std::string, RoomsForUserType> filtered_sync_room_map =
          list_config.filters.has_value()
              ? filter_rooms(sync_config.user,
                             sync_room_map,
                             previous_connection_state,
                             *list_config.filters,
                             to_token,
                             dm_room_ids)
              : sync_room_map;

      std::set<std::string> partial_state_rooms;
      if (store_ && store_->room) {
        partial_state_rooms = store_->room->get_partial_rooms();
      }

      const RoomSyncConfig list_room_sync_config =
          RoomSyncConfig::from_room_config(
              list_config, sticky_events_scope.includes_list(list_key));

      if (list_room_sync_config.must_await_full_state(is_mine_id_)) {
        for (const auto& partial_room_id : partial_state_rooms) {
          filtered_sync_room_map.erase(partial_room_id);
        }
      }

      for (const auto& [room_id, _] : filtered_sync_room_map) {
        all_rooms.insert(room_id);
      }

      const auto sorted_room_info =
          sort_rooms(filtered_sync_room_map, to_token);

      std::vector<SlidingSyncResult::SlidingWindowList::Operation> ops;
      if (list_config.ranges.has_value() && !list_config.ranges->empty()) {
        for (const auto& rng : *list_config.ranges) {
          std::vector<std::string> room_ids_in_list;
          if (rng.first >= 0 && rng.second >= rng.first &&
              static_cast<std::size_t>(rng.first) < sorted_room_info.size()) {
            const std::size_t max_num_rooms =
                static_cast<std::size_t>(rng.second - rng.first + 1);
            for (std::size_t idx = static_cast<std::size_t>(rng.first);
                 idx < sorted_room_info.size();
                 ++idx) {
              if (room_ids_in_list.size() >= max_num_rooms) {
                break;
              }
              const auto& room_membership = sorted_room_info[idx];
              const std::string& room_id =
                  room_for_user_room_id(room_membership);

              RoomSyncConfig room_sync_config = list_room_sync_config;
              if (room_sync_config.sticky_events &&
                  room_for_user_membership(room_membership) !=
                      Membership::JOIN) {
                room_sync_config.sticky_events = false;
              }

              if (const auto existing_it = relevant_room_map.find(room_id);
                  existing_it != relevant_room_map.end()) {
                room_sync_config =
                    existing_it->second.combine_room_sync_config(
                        room_sync_config);
              }
              relevant_room_map.insert_or_assign(room_id,
                                                 std::move(room_sync_config));
              room_ids_in_list.push_back(room_id);
            }
          }

          ops.push_back(SlidingSyncResult::SlidingWindowList::Operation{
              .op = OperationType::SYNC,
              .range = rng,
              .room_ids = std::move(room_ids_in_list),
          });
        }
      }

      lists.emplace(
          list_key,
          SlidingSyncResult::SlidingWindowList{
              .count = static_cast<std::int64_t>(sorted_room_info.size()),
              .ops = std::move(ops),
          });
    }
  }

  if (sync_config.room_subscriptions.has_value() &&
      !sync_config.room_subscriptions->empty()) {
    auto sub_span =
        pcp::logging::start_active_span("assemble_room_subscriptions");

    std::set<std::string> partial_state_rooms;
    if (store_ && store_->room) {
      partial_state_rooms = store_->room->get_partial_rooms();
    }

    for (const auto& [room_id, room_subscription] :
         *sync_config.room_subscriptions) {
      auto room_membership_opt = check_room_subscription_allowed_for_user(
          room_id, room_membership_for_user_map, to_token);
      if (!room_membership_opt.has_value()) {
        continue;
      }

      all_rooms.insert(room_id);

      const bool is_joined =
          room_for_user_membership(*room_membership_opt) == Membership::JOIN;
      room_membership_for_user_map.insert_or_assign(
          room_id, std::move(*room_membership_opt));

      RoomSyncConfig room_sync_config = RoomSyncConfig::from_room_config(
          room_subscription,
          sticky_events_scope.includes_room(room_id) && is_joined);

      if (room_sync_config.must_await_full_state(is_mine_id_) &&
          partial_state_rooms.contains(room_id)) {
        continue;
      }

      if (const auto existing_it = relevant_room_map.find(room_id);
          existing_it != relevant_room_map.end()) {
        room_sync_config =
            existing_it->second.combine_room_sync_config(room_sync_config);
      }
      relevant_room_map.insert_or_assign(room_id, std::move(room_sync_config));
    }
  }

  auto [relevant_rooms_to_send_map, un_partial_stated_rooms] =
      filter_relevant_rooms_to_send(
          previous_connection_state, from_token, to_token, relevant_room_map);

  return SlidingSyncInterestedRooms{
      .lists = std::move(lists),
      .relevant_room_map = std::move(relevant_room_map),
      .relevant_rooms_to_send_map = std::move(relevant_rooms_to_send_map),
      .all_rooms = std::move(all_rooms),
      .room_membership_for_user_map = std::move(room_membership_for_user_map),
      .newly_joined_rooms = std::move(newly_joined_room_ids),
      .newly_left_rooms = std::move(newly_left_room_ids),
      .dm_room_ids = dm_room_ids,
      .un_partial_stated_rooms = std::move(un_partial_stated_rooms),
  };
}

// ============================================================================
// Область sticky_events и отбор комнат, требующих отправки обновлений
// ============================================================================

StickyEventsScope SlidingSyncRoomLists::get_sticky_events_scope(
    const SlidingSyncConfig& sync_config) const {
  if (!enable_sticky_events_ || !sync_config.extensions.has_value()) {
    return StickyEventsScope{};
  }
  const auto& sticky_req = sync_config.extensions->sticky_events;
  if (sticky_req.is_absent() || !sticky_req.value().enabled ||
      sticky_req.value().limit <= 0) {
    return StickyEventsScope{};
  }

  StickyEventsScope scope;
  for (const auto& list_name : sticky_req.value().lists) {
    scope.lists.insert(list_name);
  }
  for (const auto& room_id : sticky_req.value().rooms) {
    scope.rooms.insert(room_id);
  }
  return scope;
}

std::pair<std::map<std::string, RoomSyncConfig>, std::set<std::string>>
SlidingSyncRoomLists::filter_relevant_rooms_to_send(
    const PerConnectionState& previous_connection_state,
    const std::optional<StreamToken>& from_token,
    const StreamToken& to_token,
    const std::map<std::string, RoomSyncConfig>& relevant_room_map) {
  std::map<std::string, RoomSyncConfig> relevant_rooms_to_send_map =
      relevant_room_map;
  std::set<std::string> un_partial_stated_rooms;

  if (relevant_room_map.empty() || !from_token.has_value()) {
    return {std::move(relevant_rooms_to_send_map),
            std::move(un_partial_stated_rooms)};
  }

  auto span =
      pcp::logging::start_active_span("filter_relevant_rooms_to_send");

  std::set<std::string> rooms_should_send;
  std::vector<std::string> all_relevant_room_ids;
  all_relevant_room_ids.reserve(relevant_room_map.size());

  for (const auto& [room_id, room_config] : relevant_room_map) {
    all_relevant_room_ids.push_back(room_id);

    if (const auto prev_it =
            previous_connection_state.room_configs.find(room_id);
        prev_it != previous_connection_state.room_configs.end()) {
      // Всегда включаем комнаты, у которых расширилась конфигурация
      // (увеличен timeline_limit или добавлены новые required_state).
      if (room_config.requests_more_than(prev_it->second)) {
        rooms_should_send.insert(room_id);
        continue;
      }
    }

    const auto status = previous_connection_state.rooms.have_sent_room(room_id);
    switch (status.status) {
      case HaveSentRoomFlag::NEVER:
      case HaveSentRoomFlag::PREVIOUSLY:
        rooms_should_send.insert(room_id);
        break;
      case HaveSentRoomFlag::LIVE:
        break;
    }
  }

  if (store_ && store_->stream) {
    const auto rooms_that_have_updates =
        store_->stream->get_rooms_that_have_updates_since_sliding_sync_table(
            all_relevant_room_ids, from_token->room_key);

    // Если накопилось слишком много комнат с обновлениями для давно не
    // использовавшегося соединения, принудительно сбрасываем позицию (M_UNKNOWN_POS).
    if (rooms_that_have_updates.size() > NUM_ROOMS_THRESHOLD) {
      const auto last_sync_ts = previous_connection_state.last_used_ts;
      if (last_sync_ts.has_value() && clock_ != nullptr &&
          (clock_->time_msec() - *last_sync_ts) >
              MINIMUM_NOT_USED_AGE_EXPIRY.as_millis()) {
        throw SlidingSyncUnknownPosition();
      }
    }

    for (const auto& rid : rooms_that_have_updates) {
      rooms_should_send.insert(rid);
    }
  }

  // Комната, чьё partial state разрешилось в диапазоне токенов, могла изменить
  // счётчики участников без нового события — отправляем её повторно.
  if (store_ && store_->room) {
    un_partial_stated_rooms =
        store_->room->get_un_partial_stated_rooms_between(
            from_token->un_partial_stated_rooms_key,
            to_token.un_partial_stated_rooms_key,
            all_relevant_room_ids);
    for (const auto& rid : un_partial_stated_rooms) {
      rooms_should_send.insert(rid);
    }
  }

  // Комнаты в области sticky_events могут иметь неотправленные sticky-события
  // даже при отсутствии обычных обновлений в потоке комнаты.
  std::vector<std::string> live_sticky_events_room_ids;
  for (const auto& [room_id, room_config] : relevant_room_map) {
    if (!room_config.sticky_events || rooms_should_send.contains(room_id)) {
      continue;
    }
    const auto sticky_status =
        previous_connection_state.sticky_events.have_sent_room(room_id);
    switch (sticky_status.status) {
      case HaveSentRoomFlag::LIVE:
        live_sticky_events_room_ids.push_back(room_id);
        break;
      case HaveSentRoomFlag::NEVER:
      case HaveSentRoomFlag::PREVIOUSLY:
        rooms_should_send.insert(room_id);
        break;
    }
  }

  if (!live_sticky_events_room_ids.empty() && store_ &&
      store_->msc.sticky_events) {
    const auto sticky_rooms =
        store_->msc.sticky_events->get_rooms_with_sticky_events_between(
            live_sticky_events_room_ids,
            from_token->sticky_events_key,
            to_token.sticky_events_key);
    for (const auto& rid : sticky_rooms) {
      rooms_should_send.insert(rid);
    }
  }

  relevant_rooms_to_send_map.clear();
  for (const auto& [room_id, room_config] : relevant_room_map) {
    if (rooms_should_send.contains(room_id)) {
      relevant_rooms_to_send_map.emplace(room_id, room_config);
    }
  }

  return {std::move(relevant_rooms_to_send_map),
          std::move(un_partial_stated_rooms)};
}

// ============================================================================
// Перемотка снимка членства к to_token и поиск newly_joined / newly_left
// ============================================================================

std::map<std::string, std::optional<RoomsForUser>>
SlidingSyncRoomLists::get_rewind_changes_to_current_membership_to_token(
    const UserID& user,
    const std::map<std::string, RoomsForUserType>& rooms_for_user,
    const StreamToken& to_token) {
  auto span = pcp::logging::start_active_span(
      "SlidingSyncRoomLists._get_rewind_changes_to_current_membership_to_token");

  if (rooms_for_user.empty() || !store_ || !store_->stream) {
    return {};
  }

  const std::string user_id = user.to_string();

  // Собираем максимальный stream_ordering для каждого event-writer инстанса,
  // встречающегося в снимке членств.
  std::map<std::string, std::int64_t> instance_to_max_stream_ordering_map;
  for (const auto& [_, room_for_user] : rooms_for_user) {
    const auto& pos = room_for_user_event_pos(room_for_user);
    const auto it =
        instance_to_max_stream_ordering_map.find(pos.instance_name);
    if (it == instance_to_max_stream_ordering_map.end() ||
        pos.stream > it->second) {
      instance_to_max_stream_ordering_map.insert_or_assign(pos.instance_name,
                                                           pos.stream);
    }
  }

  std::int64_t min_stream_pos = std::numeric_limits<std::int64_t>::max();
  for (const auto& [_, stream_pos] : instance_to_max_stream_ordering_map) {
    if (stream_pos < min_stream_pos) {
      min_stream_pos = stream_pos;
    }
  }

  std::map<std::string, std::int64_t> instance_map;
  for (const auto& [instance_name, stream_pos] :
       instance_to_max_stream_ordering_map) {
    if (stream_pos > min_stream_pos) {
      instance_map.emplace(instance_name, stream_pos);
    }
  }

  const RoomStreamToken membership_snapshot_token(
      min_stream_pos, std::nullopt, std::move(instance_map));

  // Если to_token уже >= membership_snapshot_token, перемотка не требуется.
  if (membership_snapshot_token.is_before_or_eq(to_token.room_key)) {
    return {};
  }

  const auto delta_changes =
      store_->stream->get_current_state_delta_membership_changes_for_user(
          user_id,
          to_token.room_key,
          membership_snapshot_token,
          rooms_to_exclude_globally_);

  if (delta_changes.empty()) {
    return {};
  }

  // Находим первое изменение членства после to_token для каждой комнаты, чтобы
  // откатиться ровно на шаг назад к prev_event_id.
  std::map<std::string, CurrentStateDeltaMembership>
      first_change_by_room_after_to_token;
  for (const auto& membership_change : delta_changes) {
    first_change_by_room_after_to_token.try_emplace(membership_change.room_id,
                                                    membership_change);
  }

  std::map<std::string, std::optional<RoomsForUser>> changes;
  for (const auto& [room_id, first_change] :
       first_change_by_room_after_to_token) {
    if (!first_change.prev_event_id.has_value()) {
      // Пользователь вошёл в комнату впервые после to_token.
      changes.emplace(room_id, std::nullopt);
      continue;
    }

    if (first_change.prev_event_pos.has_value() &&
        first_change.prev_membership.has_value() &&
        first_change.prev_sender.has_value()) {
      std::string room_version_id;
      if (const auto cur_it = rooms_for_user.find(room_id);
          cur_it != rooms_for_user.end()) {
        room_version_id = room_for_user_room_version_id(cur_it->second);
      } else if (store_->room) {
        room_version_id = store_->room->get_room_version_id(room_id);
      }

      changes.emplace(
          room_id,
          RoomsForUser{
              .room_id = room_id,
              .sender = *first_change.prev_sender,
              .membership = *first_change.prev_membership,
              .event_id = *first_change.prev_event_id,
              .event_pos = *first_change.prev_event_pos,
              .room_version_id = std::move(room_version_id),
          });
    } else {
      // Предыдущее событие членства отсутствует в БД — исключаем комнату из ответа.
      changes.emplace(room_id, std::nullopt);
    }
  }

  return changes;
}

std::tuple<std::map<std::string, RoomsForUserType>,
           std::set<std::string>,
           std::set<std::string>>
SlidingSyncRoomLists::get_room_membership_for_user_at_to_token(
    const UserID& user,
    const StreamToken& to_token,
    const std::optional<StreamToken>& from_token) {
  auto span = pcp::logging::start_active_span(
      "SlidingSyncRoomLists.get_room_membership_for_user_at_to_token");

  const std::string user_id = user.to_string();

  std::vector<std::string> all_memberships;
  all_memberships.reserve(Membership::LIST.size());
  for (const auto m : Membership::LIST) {
    all_memberships.emplace_back(m);
  }

  std::vector<RoomsForUser> room_for_user_list;
  if (store_ && store_->roommember) {
    room_for_user_list =
        store_->roommember->get_rooms_for_local_user_where_membership_is(
            user_id, all_memberships, rooms_to_exclude_globally_);
  }

  // Отфильтровываем неизвестные версии комнат до чтения их метаданных.
  const auto& known_versions = pcp::api::known_room_versions();
  std::erase_if(room_for_user_list, [&known_versions](const RoomsForUser& r) {
    return !known_versions.contains(r.room_version_id);
  });

  // Удаляем приглашения от игнорируемых пользователей и по правилам приглашений.
  if (store_ && store_->account_data) {
    const auto ignored_users = store_->account_data->ignored_users(user_id);
    const auto invite_config =
        store_->account_data->get_invite_config_for_user(user_id);
    if (!ignored_users.empty() || invite_config != nullptr) {
      std::erase_if(
          room_for_user_list,
          [&ignored_users, &invite_config](const RoomsForUser& r) {
            if (r.membership != Membership::INVITE) {
              return false;
            }
            return ignored_users.contains(r.sender) ||
                   (invite_config != nullptr &&
                    invite_config->get_invite_rule(r.sender) ==
                        InviteRule::Ignore);
          });
    }
  }

  auto [newly_joined_room_ids, newly_left_room_map] =
      get_newly_joined_and_left_rooms_fallback(user_id, to_token, from_token);

  if (room_for_user_list.empty() && newly_left_room_map.empty()) {
    return {{}, {}, {}};
  }

  std::map<std::string, RoomsForUserType> rooms_for_user;
  for (auto& room : room_for_user_list) {
    std::string rid = room.room_id;
    rooms_for_user.emplace(std::move(rid), std::move(room));
  }

  const auto changes = get_rewind_changes_to_current_membership_to_token(
      user, rooms_for_user, to_token);
  for (const auto& [room_id, change_opt] : changes) {
    if (!change_opt.has_value()) {
      rooms_for_user.erase(room_id);
    } else {
      rooms_for_user.insert_or_assign(room_id, *change_opt);
    }
  }

  // Добавляем комнаты, из которых пользователя выбило state-reset'ом.
  std::set<std::string> newly_left_room_ids;
  for (const auto& [room_id, newly_left_entry] : newly_left_room_map) {
    newly_left_room_ids.insert(room_id);
    if (rooms_for_user.contains(room_id)) {
      continue;
    }
    assert(newly_left_entry.membership == Membership::LEAVE);
    assert(!newly_left_entry.event_id.has_value());
    assert(!newly_left_entry.sender.has_value());
    rooms_for_user.emplace(room_id, newly_left_entry);
  }

  return {std::move(rooms_for_user),
          std::move(newly_joined_room_ids),
          std::move(newly_left_room_ids)};
}

std::pair<std::set<std::string>,
          std::map<std::string, RoomsForUserStateReset>>
SlidingSyncRoomLists::get_newly_joined_and_left_rooms(
    const std::string& user_id,
    const StreamToken& to_token,
    const std::optional<StreamToken>& from_token) {
  auto span = pcp::logging::start_active_span(
      "SlidingSyncRoomLists._get_newly_joined_and_left_rooms");

  std::set<std::string> newly_joined_room_ids;
  std::map<std::string, RoomsForUserStateReset> newly_left_room_map;

  if (!from_token.has_value() || !store_ || !store_->stream) {
    return {std::move(newly_joined_room_ids), std::move(newly_left_room_map)};
  }

  const std::unordered_set<std::string> excluded(
      rooms_to_exclude_globally_.begin(), rooms_to_exclude_globally_.end());

  auto changes = store_->stream->get_sliding_sync_membership_changes(
      user_id, from_token->room_key, to_token.room_key, excluded);

  for (auto& [room_id, entry] : changes) {
    if (entry.membership == Membership::JOIN) {
      newly_joined_room_ids.insert(room_id);
    } else if (entry.membership == Membership::LEAVE) {
      newly_left_room_map.emplace(room_id, std::move(entry));
    }
  }

  return {std::move(newly_joined_room_ids), std::move(newly_left_room_map)};
}

std::pair<std::set<std::string>,
          std::map<std::string, RoomsForUserStateReset>>
SlidingSyncRoomLists::get_newly_joined_and_left_rooms_fallback(
    const std::string& user_id,
    const StreamToken& to_token,
    const std::optional<StreamToken>& from_token) {
  auto span = pcp::logging::start_active_span(
      "SlidingSyncRoomLists._get_newly_joined_and_left_rooms_fallback");

  std::set<std::string> newly_joined_room_ids;
  std::map<std::string, RoomsForUserStateReset> newly_left_room_map;

  if (!from_token.has_value() || !store_ || !store_->stream) {
    return {std::move(newly_joined_room_ids), std::move(newly_left_room_map)};
  }

  const auto delta_changes =
      store_->stream->get_current_state_delta_membership_changes_for_user(
          user_id,
          from_token->room_key,
          to_token.room_key,
          rooms_to_exclude_globally_);

  std::map<std::string, CurrentStateDeltaMembership> last_change_by_room;
  std::map<std::string, CurrentStateDeltaMembership> first_change_by_room;
  std::map<std::string, bool> has_non_join_by_room;

  for (const auto& change : delta_changes) {
    last_change_by_room.insert_or_assign(change.room_id, change);
    first_change_by_room.try_emplace(change.room_id, change);
    if (change.membership != Membership::JOIN) {
      has_non_join_by_room[change.room_id] = true;
    }
  }

  std::set<std::string> possibly_newly_joined_room_ids;
  for (const auto& [room_id, last_change] : last_change_by_room) {
    if (last_change.membership == Membership::JOIN) {
      possibly_newly_joined_room_ids.insert(room_id);
    } else if (last_change.membership == Membership::LEAVE) {
      std::string room_version_id;
      if (store_->room) {
        room_version_id = store_->room->get_room_version_id(room_id);
      }
      newly_left_room_map.emplace(
          room_id,
          RoomsForUserStateReset{
              .room_id = room_id,
              .sender = last_change.sender,
              .membership = std::string(Membership::LEAVE),
              .event_id = last_change.event_id,
              .event_pos = last_change.event_pos,
              .room_version_id = std::move(room_version_id),
          });
    }
  }

  for (const auto& room_id : possibly_newly_joined_room_ids) {
    const auto non_join_it = has_non_join_by_room.find(room_id);
    if (non_join_it != has_non_join_by_room.end() && non_join_it->second) {
      // Пользователь выходил и снова заходил в пределах диапазона.
      newly_joined_room_ids.insert(room_id);
      continue;
    }

    const auto& first_change = first_change_by_room.at(room_id);
    if (!first_change.prev_event_id.has_value()) {
      // Первый вход пользователя в комнату в этом диапазоне.
      newly_joined_room_ids.insert(room_id);
    } else if (!first_change.prev_membership.has_value() ||
               *first_change.prev_membership != Membership::JOIN) {
      // До начала диапазона пользователь не был в статусе join.
      newly_joined_room_ids.insert(room_id);
    }
  }

  return {std::move(newly_joined_room_ids), std::move(newly_left_room_map)};
}

std::set<std::string> SlidingSyncRoomLists::get_dm_rooms_for_user(
    const std::string& user_id) {
  auto span = pcp::logging::start_active_span(
      "SlidingSyncRoomLists._get_dm_rooms_for_user");

  std::set<std::string> dm_room_id_set;
  if (!store_ || !store_->account_data) {
    return dm_room_id_set;
  }

  const auto dm_map =
      store_->account_data->get_global_account_data_by_type_for_user(
          user_id, std::string(AccountDataTypes::DIRECT));
  if (!dm_map.has_value() || !dm_map->is_object()) {
    return dm_room_id_set;
  }

  for (const auto& [_, room_ids] : dm_map->items()) {
    if (!room_ids.is_array()) {
      continue;
    }
    for (const auto& room_id : room_ids) {
      if (room_id.is_string()) {
        dm_room_id_set.insert(room_id.get<std::string>());
      }
    }
  }

  return dm_room_id_set;
}

std::map<std::string, RoomsForUserType>
SlidingSyncRoomLists::filter_rooms_relevant_for_sync(
    const UserID& user,
    const std::map<std::string, RoomsForUserType>& room_membership_for_user_map,
    const std::set<std::string>& newly_left_room_ids) {
  auto span = pcp::logging::start_active_span(
      "SlidingSyncRoomLists.filter_rooms_relevant_for_sync");

  const std::string user_id = user.to_string();
  std::map<std::string, RoomsForUserType> filtered;
  for (const auto& [room_id, room_membership] : room_membership_for_user_map) {
    if (filter_membership_for_sync(
            user_id, room_membership, newly_left_room_ids.contains(room_id))) {
      filtered.emplace(room_id, room_membership);
    }
  }
  return filtered;
}

std::optional<RoomsForUserType>
SlidingSyncRoomLists::check_room_subscription_allowed_for_user(
    const std::string& room_id,
    const std::map<std::string, RoomsForUserType>& room_membership_for_user_map,
    const StreamToken& to_token) {
  (void)to_token;
  if (const auto it = room_membership_for_user_map.find(room_id);
      it != room_membership_for_user_map.end()) {
    return it->second;
  }
  return std::nullopt;
}

// ============================================================================
// Пакетная загрузка stripped state и fallback-чтение room_type / encryption
// ============================================================================

std::map<std::string, std::optional<SlidingSyncRoomLists::StrippedStateMap>>
SlidingSyncRoomLists::bulk_get_stripped_state_for_rooms_from_sync_room_map(
    const std::set<std::string>& room_ids,
    const std::map<std::string, RoomsForUserType>& sync_room_map) {
  auto span = pcp::logging::start_active_span(
      "SlidingSyncRoomLists._bulk_get_stripped_state_for_rooms_from_sync_room_map");

  std::map<std::string, std::optional<StrippedStateMap>>
      room_id_to_stripped_state_map;
  std::vector<std::string> invite_or_knock_event_ids;

  for (const auto& room_id : room_ids) {
    const auto it = sync_room_map.find(room_id);
    if (it == sync_room_map.end()) {
      room_id_to_stripped_state_map.emplace(room_id, std::nullopt);
      continue;
    }
    const std::string& membership = room_for_user_membership(it->second);
    if (membership == Membership::INVITE || membership == Membership::KNOCK) {
      const auto event_id = room_for_user_event_id(it->second);
      assert(event_id.has_value());
      if (event_id.has_value()) {
        invite_or_knock_event_ids.push_back(*event_id);
      }
      // Инициализируем слот, чтобы гарантировать наличие ключа даже при отсутствии события.
      room_id_to_stripped_state_map.emplace(room_id, std::nullopt);
    } else {
      room_id_to_stripped_state_map.emplace(room_id, std::nullopt);
    }
  }

  if (invite_or_knock_event_ids.empty() || !store_ || !store_->events_worker) {
    return room_id_to_stripped_state_map;
  }

  const auto invite_or_knock_events =
      store_->events_worker->get_events(invite_or_knock_event_ids);

  for (const auto& [_, event] : invite_or_knock_events) {
    if (!event) {
      continue;
    }
    const std::string& room_id = event->room_id();
    const auto membership = event->membership();

    std::optional<std::vector<pcp::Json>> raw_stripped_state_events;
    if (membership.has_value() && *membership == Membership::INVITE) {
      raw_stripped_state_events = event->unsigned_data().invite_room_state();
    } else if (membership.has_value() && *membership == Membership::KNOCK) {
      raw_stripped_state_events = event->unsigned_data().knock_room_state();
    } else {
      throw std::logic_error("Unexpected membership in invite/knock event");
    }

    std::optional<StrippedStateMap> stripped_state_map;
    if (raw_stripped_state_events.has_value()) {
      StrippedStateMap parsed_map;
      for (const auto& raw_stripped_event : *raw_stripped_state_events) {
        auto parsed = StrippedStateEvent::from_json_dict(raw_stripped_event);
        if (parsed.has_value()) {
          pcp::types::StateKey key{parsed->type, parsed->state_key};
          parsed_map.insert_or_assign(std::move(key), std::move(*parsed));
        }
      }
      stripped_state_map = std::move(parsed_map);
    }

    room_id_to_stripped_state_map.insert_or_assign(
        room_id, std::move(stripped_state_map));
  }

  return room_id_to_stripped_state_map;
}

std::unordered_map<std::string, sliding_sync_detail::RoomStringLookupResult>
SlidingSyncRoomLists::bulk_get_partial_current_state_content_for_rooms(
    PartialStateContentType content_type,
    const std::set<std::string>& room_ids,
    const std::map<std::string, RoomsForUserType>& sync_room_map,
    const StreamToken& to_token,
    std::map<std::string, std::optional<StrippedStateMap>>&
        room_id_to_stripped_state_map) {
  auto span = pcp::logging::start_active_span(
      "SlidingSyncRoomLists._bulk_get_partial_current_state_content_for_rooms");

  std::string event_type;
  std::string event_content_field;
  std::unordered_map<std::string, sliding_sync_detail::RoomStringLookupResult>
      room_id_to_content;

  if (content_type == PartialStateContentType::RoomType) {
    event_type = std::string(EventTypes::Create);
    event_content_field = std::string(EventContentFields::ROOM_TYPE);
    if (store_) {
      room_id_to_content =
          sliding_sync_detail::state_bulk_get_room_type(*store_, room_ids);
    }
  } else {
    event_type = std::string(EventTypes::RoomEncryption);
    event_content_field =
        std::string(EventContentFields::ENCRYPTION_ALGORITHM);
    if (store_) {
      room_id_to_content = sliding_sync_detail::state_bulk_get_room_encryption(
          *store_, room_ids);
    }
  }

  // Определяем комнаты, для которых current state недоступно, и пробуем
  // извлечь данные из stripped state (invite/knock).
  std::set<std::string> room_ids_without_results;
  for (const auto& room_id : room_ids) {
    const auto it = room_id_to_content.find(room_id);
    if (it != room_id_to_content.end() && !it->second.unknown) {
      continue;
    }
    const auto stripped_it = room_id_to_stripped_state_map.find(room_id);
    if (stripped_it != room_id_to_stripped_state_map.end() &&
        stripped_it->second.has_value()) {
      // Уже загружено ранее в этом вызове filter_rooms.
    } else {
      room_ids_without_results.insert(room_id);
    }
  }

  if (!room_ids_without_results.empty()) {
    auto fetched_stripped =
        bulk_get_stripped_state_for_rooms_from_sync_room_map(
            room_ids_without_results, sync_room_map);
    for (auto& [rid, stripped] : fetched_stripped) {
      room_id_to_stripped_state_map.insert_or_assign(rid, std::move(stripped));
    }
  }

  // Применяем stripped state ко всем комнатам без current state (включая уже
  // закэшированные в room_id_to_stripped_state_map).
  std::set<std::string> rooms_without_stripped_state;
  for (const auto& room_id : room_ids) {
    const auto content_it = room_id_to_content.find(room_id);
    if (content_it != room_id_to_content.end() && !content_it->second.unknown) {
      continue;
    }
    const auto stripped_it = room_id_to_stripped_state_map.find(room_id);
    if (stripped_it != room_id_to_stripped_state_map.end() &&
        stripped_it->second.has_value()) {
      const auto& stripped_map = *stripped_it->second;
      const auto create_it =
          stripped_map.find({std::string(EventTypes::Create), ""});
      if (create_it != stripped_map.end()) {
        const auto ev_it = stripped_map.find({event_type, ""});
        if (ev_it != stripped_map.end() && ev_it->second.content.is_object()) {
          const auto field_it = ev_it->second.content.find(event_content_field);
          if (field_it != ev_it->second.content.end() &&
              field_it->is_string()) {
            room_id_to_content[room_id] =
                sliding_sync_detail::RoomStringLookupResult{
                    .unknown = false,
                    .value = field_it->get<std::string>(),
                };
          } else {
            room_id_to_content[room_id] =
                sliding_sync_detail::RoomStringLookupResult{
                    .unknown = false,
                    .value = std::nullopt,
                };
          }
        } else {
          room_id_to_content[room_id] =
              sliding_sync_detail::RoomStringLookupResult{
                  .unknown = false,
                  .value = std::nullopt,
              };
        }
      }
    } else {
      rooms_without_stripped_state.insert(room_id);
    }
  }

  // Последний резерв: читаем историческое состояние на момент события членства.
  if (storage_controllers_ != nullptr) {
    const StateFilter state_filter = StateFilter::from_types({
        {std::string(EventTypes::Create), std::string("")},
        {event_type, std::string("")},
    });
    for (const auto& room_id : rooms_without_stripped_state) {
      const auto sync_it = sync_room_map.find(room_id);
      if (sync_it == sync_room_map.end()) {
        continue;
      }
      const StreamToken pos_token = to_token.copy_and_replace(
          StreamKeyType::ROOM,
          room_for_user_event_pos(sync_it->second).to_room_stream_token());
      const auto room_state = sliding_sync_detail::state_controller_get_state_at(
          *storage_controllers_,
          room_id,
          pos_token,
          state_filter,
          /*await_full_state=*/false);

      const auto create_it =
          room_state.find({std::string(EventTypes::Create), ""});
      if (create_it == room_state.end() || !create_it->second) {
        // Неизвестная серверу комната.
        continue;
      }

      const auto state_it = room_state.find({event_type, ""});
      if (state_it != room_state.end() && state_it->second &&
          state_it->second->content().is_object()) {
        const auto& content = state_it->second->content();
        const auto field_it = content.find(event_content_field);
        if (field_it != content.end() && field_it->is_string()) {
          room_id_to_content[room_id] =
              sliding_sync_detail::RoomStringLookupResult{
                  .unknown = false,
                  .value = field_it->get<std::string>(),
              };
        } else {
          room_id_to_content[room_id] =
              sliding_sync_detail::RoomStringLookupResult{
                  .unknown = false,
                  .value = std::nullopt,
              };
        }
      } else {
        room_id_to_content[room_id] =
            sliding_sync_detail::RoomStringLookupResult{
                .unknown = false,
                .value = std::nullopt,
            };
      }
    }
  }

  return room_id_to_content;
}

// ============================================================================
// Фильтрация списков комнат (fallback и табличный варианты)
// ============================================================================

std::map<std::string, RoomsForUserType> SlidingSyncRoomLists::filter_rooms(
    const UserID& user,
    const std::map<std::string, RoomsForUserType>& sync_room_map,
    const PerConnectionState& previous_connection_state,
    const SlidingSyncBody::SlidingSyncList::Filters& filters,
    const StreamToken& to_token,
    const std::set<std::string>& dm_room_ids) {
  auto span =
      pcp::logging::start_active_span("SlidingSyncRoomLists.filter_rooms");

  const std::string user_id = user.to_string();
  std::map<std::string, std::optional<StrippedStateMap>>
      room_id_to_stripped_state_map;

  std::set<std::string> filtered_room_id_set;
  for (const auto& [room_id, _] : sync_room_map) {
    filtered_room_id_set.insert(room_id);
  }

  // Фильтр DM-комнат (is_dm).
  if (filters.is_dm.has_value()) {
    auto s = pcp::logging::start_active_span("filters.is_dm");
    std::erase_if(filtered_room_id_set, [&](const std::string& room_id) {
      const bool is_dm = dm_room_ids.contains(room_id);
      return *filters.is_dm ? !is_dm : is_dm;
    });
  }

  // Фильтр пространств (spaces) не реализован в Synapse v1.167.1.
  if (filters.spaces.has_value()) {
    auto s = pcp::logging::start_active_span("filters.spaces");
    throw SynapseError(HttpStatus::NOT_IMPLEMENTED,
                       "Filtering by spaces is not implemented",
                       Codes::UNRECOGNIZED);
  }

  // Фильтр шифрования комнат (is_encrypted).
  if (filters.is_encrypted.has_value()) {
    auto s = pcp::logging::start_active_span("filters.is_encrypted");
    const auto room_id_to_encryption =
        bulk_get_partial_current_state_content_for_rooms(
            PartialStateContentType::RoomEncryption,
            filtered_room_id_set,
            sync_room_map,
            to_token,
            room_id_to_stripped_state_map);

    std::erase_if(filtered_room_id_set, [&](const std::string& room_id) {
      const auto it = room_id_to_encryption.find(room_id);
      if (it == room_id_to_encryption.end() || it->second.unknown) {
        return true;
      }
      const bool is_encrypted = it->second.value.has_value();
      return (*filters.is_encrypted && !is_encrypted) ||
             (!*filters.is_encrypted && is_encrypted);
    });
  }

  // Фильтр приглашений (is_invite).
  if (filters.is_invite.has_value()) {
    auto s = pcp::logging::start_active_span("filters.is_invite");
    std::erase_if(filtered_room_id_set, [&](const std::string& room_id) {
      const auto& room_for_user = sync_room_map.at(room_id);
      const bool is_inv =
          room_for_user_membership(room_for_user) == Membership::INVITE;
      return (*filters.is_invite && !is_inv) ||
             (!*filters.is_invite && is_inv);
    });
  }

  // Фильтры по типу комнаты (room_types / not_room_types).
  if (filters.room_types.has_value() || filters.not_room_types.has_value()) {
    auto s = pcp::logging::start_active_span("filters.room_types");
    const auto room_id_to_type =
        bulk_get_partial_current_state_content_for_rooms(
            PartialStateContentType::RoomType,
            filtered_room_id_set,
            sync_room_map,
            to_token,
            room_id_to_stripped_state_map);

    std::erase_if(filtered_room_id_set, [&](const std::string& room_id) {
      const auto it = room_id_to_type.find(room_id);
      if (it == room_id_to_type.end() || it->second.unknown) {
        return true;
      }
      if (filters.room_types.has_value() &&
          !optional_room_type_in_list(it->second.value, *filters.room_types)) {
        return true;
      }
      if (filters.not_room_types.has_value() &&
          optional_room_type_in_list(it->second.value,
                                     *filters.not_room_types)) {
        return true;
      }
      return false;
    });
  }

  // Фильтр room_name_like не реализован в Synapse v1.167.1.
  if (filters.room_name_like.has_value()) {
    auto s = pcp::logging::start_active_span("filters.room_name_like");
    throw SynapseError(HttpStatus::NOT_IMPLEMENTED,
                       "Filtering by room_name_like is not implemented",
                       Codes::UNRECOGNIZED);
  }

  // Фильтры по тегам комнаты (tags / not_tags).
  if (filters.tags.has_value() || filters.not_tags.has_value()) {
    auto s = pcp::logging::start_active_span("filters.tags");
    pcp::storage::main::UserTagsByRoomMap room_tags;
    if (store_ && store_->tags) {
      room_tags = store_->tags->get_tags_for_user(user_id);
    }

    if (filters.tags.has_value()) {
      const std::set<std::string> tags_set(filters.tags->begin(),
                                           filters.tags->end());
      std::erase_if(filtered_room_id_set, [&](const std::string& room_id) {
        const auto it = room_tags.find(room_id);
        if (it == room_tags.end()) {
          return true;
        }
        for (const auto& [tag_name, _] : it->second) {
          if (tags_set.contains(tag_name)) {
            return false;
          }
        }
        return true;
      });
    }

    if (filters.not_tags.has_value()) {
      const std::set<std::string> not_tags_set(filters.not_tags->begin(),
                                               filters.not_tags->end());
      std::erase_if(filtered_room_id_set, [&](const std::string& room_id) {
        const auto it = room_tags.find(room_id);
        if (it == room_tags.end()) {
          return false;
        }
        for (const auto& [tag_name, _] : it->second) {
          if (not_tags_set.contains(tag_name)) {
            return true;
          }
        }
        return false;
      });
    }
  }

  // Комнаты, из которых пользователя выбило state-reset'ом и которые уже
  // отправлялись клиенту по этому соединению, всегда сохраняем в списке,
  // чтобы клиент узнал о выходе независимо от фильтров.
  for (const auto& [room_id, room_entry] : sync_room_map) {
    if (!room_for_user_event_id(room_entry).has_value() &&
        previous_connection_state.rooms.have_sent_room(room_id).status !=
            HaveSentRoomFlag::NEVER) {
      filtered_room_id_set.insert(room_id);
    }
  }

  std::map<std::string, RoomsForUserType> result;
  for (const auto& room_id : filtered_room_id_set) {
    result.emplace(room_id, sync_room_map.at(room_id));
  }
  return result;
}

std::map<std::string, RoomsForUserSlidingSync>
SlidingSyncRoomLists::filter_rooms_using_tables(
    const std::string& user_id,
    const std::map<std::string, RoomsForUserSlidingSync>& sync_room_map,
    const PerConnectionState& previous_connection_state,
    const SlidingSyncBody::SlidingSyncList::Filters& filters,
    const StreamToken& to_token,
    const std::set<std::string>& dm_room_ids) {
  auto span = pcp::logging::start_active_span(
      "SlidingSyncRoomLists.filter_rooms_using_tables");
  (void)to_token;

  std::set<std::string> filtered_room_id_set;
  for (const auto& [room_id, _] : sync_room_map) {
    filtered_room_id_set.insert(room_id);
  }

  // Фильтр DM-комнат (is_dm).
  if (filters.is_dm.has_value()) {
    auto s = pcp::logging::start_active_span("filters.is_dm");
    std::erase_if(filtered_room_id_set, [&](const std::string& room_id) {
      const bool is_dm = dm_room_ids.contains(room_id);
      return *filters.is_dm ? !is_dm : is_dm;
    });
  }

  // Фильтр пространств (spaces) не реализован в Synapse v1.167.1.
  if (filters.spaces.has_value()) {
    auto s = pcp::logging::start_active_span("filters.spaces");
    throw SynapseError(HttpStatus::NOT_IMPLEMENTED,
                       "Filtering by spaces is not implemented",
                       Codes::UNRECOGNIZED);
  }

  // Фильтр шифрования (is_encrypted) по данным таблиц Sliding Sync.
  if (filters.is_encrypted.has_value()) {
    std::erase_if(filtered_room_id_set, [&](const std::string& room_id) {
      const auto& room = sync_room_map.at(room_id);
      return !room.has_known_state ||
             room.is_encrypted != *filters.is_encrypted;
    });
  }

  // Фильтр приглашений (is_invite).
  if (filters.is_invite.has_value()) {
    auto s = pcp::logging::start_active_span("filters.is_invite");
    std::erase_if(filtered_room_id_set, [&](const std::string& room_id) {
      const auto& room = sync_room_map.at(room_id);
      const bool is_inv = room.membership == Membership::INVITE;
      return (*filters.is_invite && !is_inv) ||
             (!*filters.is_invite && is_inv);
    });
  }

  // Фильтры по типу комнаты (room_types / not_room_types).
  if (filters.room_types.has_value() || filters.not_room_types.has_value()) {
    auto s = pcp::logging::start_active_span("filters.room_types");
    std::erase_if(filtered_room_id_set, [&](const std::string& room_id) {
      const auto& room = sync_room_map.at(room_id);
      if (!room.has_known_state) {
        return true;
      }
      if (filters.room_types.has_value() &&
          !optional_room_type_in_list(room.room_type, *filters.room_types)) {
        return true;
      }
      if (filters.not_room_types.has_value() &&
          optional_room_type_in_list(room.room_type,
                                     *filters.not_room_types)) {
        return true;
      }
      return false;
    });
  }

  // Фильтр room_name_like не реализован в Synapse v1.167.1.
  if (filters.room_name_like.has_value()) {
    auto s = pcp::logging::start_active_span("filters.room_name_like");
    throw SynapseError(HttpStatus::NOT_IMPLEMENTED,
                       "Filtering by room_name_like is not implemented",
                       Codes::UNRECOGNIZED);
  }

  // Фильтры по тегам комнаты (tags / not_tags).
  if (filters.tags.has_value() || filters.not_tags.has_value()) {
    auto s = pcp::logging::start_active_span("filters.tags");
    pcp::storage::main::UserTagsByRoomMap room_tags;
    if (store_ && store_->tags) {
      room_tags = store_->tags->get_tags_for_user(user_id);
    }

    if (filters.tags.has_value()) {
      const std::set<std::string> tags_set(filters.tags->begin(),
                                           filters.tags->end());
      std::erase_if(filtered_room_id_set, [&](const std::string& room_id) {
        const auto it = room_tags.find(room_id);
        if (it == room_tags.end()) {
          return true;
        }
        for (const auto& [tag_name, _] : it->second) {
          if (tags_set.contains(tag_name)) {
            return false;
          }
        }
        return true;
      });
    }

    if (filters.not_tags.has_value()) {
      const std::set<std::string> not_tags_set(filters.not_tags->begin(),
                                               filters.not_tags->end());
      std::erase_if(filtered_room_id_set, [&](const std::string& room_id) {
        const auto it = room_tags.find(room_id);
        if (it == room_tags.end()) {
          return false;
        }
        for (const auto& [tag_name, _] : it->second) {
          if (not_tags_set.contains(tag_name)) {
            return true;
          }
        }
        return false;
      });
    }
  }

  // Сохраняем комнаты со state-reset, если клиент уже получал их по этому соединению.
  for (const auto& [room_id, room] : sync_room_map) {
    if (!room.event_id.has_value() &&
        previous_connection_state.rooms.have_sent_room(room_id).status !=
            HaveSentRoomFlag::NEVER) {
      filtered_room_id_set.insert(room_id);
    }
  }

  std::map<std::string, RoomsForUserSlidingSync> result;
  for (const auto& room_id : filtered_room_id_set) {
    result.emplace(room_id, sync_room_map.at(room_id));
  }
  return result;
}

// ============================================================================
// Сортировка комнат и проверка шифрования на историческом токене
// ============================================================================

std::vector<RoomsForUserType> SlidingSyncRoomLists::sort_rooms(
    const std::map<std::string, RoomsForUserType>& sync_room_map,
    const StreamToken& to_token,
    std::optional<std::size_t> limit) {
  auto span =
      pcp::logging::start_active_span("SlidingSyncRoomLists.sort_rooms");

  if (sync_room_map.empty()) {
    return {};
  }

  std::unordered_map<std::string, std::int64_t> last_activity_in_room_map;
  std::unordered_map<std::string, std::int64_t> cached_positions;

  const std::int64_t earliest_cache_position =
      (store_ && store_->stream)
          ? store_->stream->events_stream_cache().get_earliest_known_position()
          : std::numeric_limits<std::int64_t>::max();

  for (const auto& [room_id, room_for_user] : sync_room_map) {
    if (room_for_user_membership(room_for_user) == Membership::JOIN) {
      if (store_ && store_->stream) {
        const auto cached_pos =
            store_->stream->events_stream_cache().get_max_pos_of_last_change(
                room_id);
        if (cached_pos.has_value()) {
          cached_positions.emplace(room_id, *cached_pos);
        }
      }
    } else {
      const std::int64_t stream_pos =
          room_for_user_event_pos(room_for_user).stream;
      last_activity_in_room_map.emplace(room_id, stream_pos);
      if (stream_pos > earliest_cache_position) {
        cached_positions.emplace(room_id, stream_pos);
      }
    }
  }

  // Быстрый путь: если нужен только топ N комнат и в StreamChangeCache
  // достаточно записей (все события новее earliest_cache_position точно в кэше),
  // обходимся без пакетного запроса по всем комнатам.
  if (limit.has_value() && cached_positions.size() >= *limit && store_ &&
      store_->stream) {
    std::vector<std::string> cached_room_ids;
    cached_room_ids.reserve(cached_positions.size());
    for (const auto& [rid, _] : cached_positions) {
      cached_room_ids.push_back(rid);
    }

    for (const auto& room_id : cached_room_ids) {
      const std::int64_t position = cached_positions.at(room_id);
      if (position > to_token.room_key.stream) {
        const auto res =
            store_->stream->get_last_event_pos_in_room_before_stream_ordering(
                room_id, to_token.room_key);
        if (res.has_value() && res->second.stream > earliest_cache_position) {
          cached_positions[room_id] = res->second.stream;
        } else {
          cached_positions.erase(room_id);
        }
      }
    }
  }

  if (limit.has_value() && cached_positions.size() >= *limit) {
    std::vector<RoomsForUserType> out;
    out.reserve(cached_positions.size());
    for (const auto& [room_id, room_entry] : sync_room_map) {
      if (cached_positions.contains(room_id)) {
        out.push_back(room_entry);
      }
    }
    std::stable_sort(
        out.begin(),
        out.end(),
        [&cached_positions](const RoomsForUserType& a,
                            const RoomsForUserType& b) {
          return cached_positions.at(room_for_user_room_id(a)) >
                 cached_positions.at(room_for_user_room_id(b));
        });
    return out;
  }

  // Для комнат в статусе join запрашиваем последнюю позицию активности <= to_token.
  std::vector<std::string> joined_room_ids;
  for (const auto& [room_id, room_for_user] : sync_room_map) {
    if (room_for_user_membership(room_for_user) == Membership::JOIN) {
      joined_room_ids.push_back(room_id);
    }
  }

  if (!joined_room_ids.empty() && store_ && store_->stream) {
    const auto joined_room_positions =
        store_->stream->bulk_get_last_event_pos_in_room_before_stream_ordering(
            joined_room_ids, to_token.room_key);
    for (const auto& [room_id, pos] : joined_room_positions) {
      last_activity_in_room_map.insert_or_assign(room_id, pos);
    }
  }

  std::vector<RoomsForUserType> out;
  out.reserve(sync_room_map.size());
  for (const auto& [_, room_entry] : sync_room_map) {
    out.push_back(room_entry);
  }

  const auto get_sort_key =
      [&last_activity_in_room_map](const RoomsForUserType& room_info) {
        const auto it =
            last_activity_in_room_map.find(room_for_user_room_id(room_info));
        if (it != last_activity_in_room_map.end()) {
          return it->second;
        }
        return room_for_user_event_pos(room_info).stream;
      };

  std::stable_sort(
      out.begin(),
      out.end(),
      [&get_sort_key](const RoomsForUserType& a, const RoomsForUserType& b) {
        return get_sort_key(a) > get_sort_key(b);
      });

  return out;
}

bool SlidingSyncRoomLists::get_is_encrypted_for_room_at_token(
    const std::string& room_id, const RoomStreamToken& to_token) {
  if (!store_) {
    return false;
  }

  const StateFilter encryption_filter =
      StateFilter::from_types({{std::string(EventTypes::RoomEncryption),
                                std::string("")}});
  const auto state_ids =
      sliding_sync_detail::state_get_partial_filtered_current_state_ids(
          *store_, room_id, encryption_filter);

  std::optional<std::string> encryption_event_id;
  if (const auto it =
          state_ids.find({std::string(EventTypes::RoomEncryption), ""});
      it != state_ids.end()) {
    encryption_event_id = it->second;
  }

  // Откатываем состояние назад по дельтам между to_token и текущей позицией.
  const auto deltas =
      sliding_sync_detail::state_get_current_state_deltas_for_room(
          *store_, room_id, to_token, store_->get_room_max_token());

  for (const auto& delta : deltas) {
    if (delta.event_type != EventTypes::RoomEncryption) {
      continue;
    }
    if (!delta.prev_event_id.has_value()) {
      // До to_token события шифрования не было.
      return false;
    }
    encryption_event_id = *delta.prev_event_id;
    break;
  }

  if (!encryption_event_id.has_value() || !store_->events_worker) {
    return false;
  }

  const auto encrypted_event = store_->events_worker->get_event(
      *encryption_event_id,
      pcp::events::EventRedactBehaviour::redact,
      /*get_prev_content=*/false,
      /*allow_rejected=*/false,
      /*allow_none=*/true);
  if (!encrypted_event || !encrypted_event->content().is_object()) {
    return false;
  }

  const auto& content = encrypted_event->content();
  const auto alg_it =
      content.find(std::string(EventContentFields::ENCRYPTION_ALGORITHM));
  return alg_it != content.end() && !alg_it->is_null();
}

}  // namespace pcp::handlers
