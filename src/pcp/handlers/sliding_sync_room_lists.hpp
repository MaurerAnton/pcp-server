#pragma once

// Вычисление списков комнат, фильтрация, сортировка, перемотка членства и
// определение набора релевантных комнат для Sliding Sync (MSC3575 / MSC4186 / MSC4480).
// Перевод synapse/handlers/sliding_sync/room_lists.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/events/event.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/types/rest_types.hpp"
#include "pcp/types/sliding_sync.hpp"
#include "pcp/types/state.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/duration.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <variant>
#include <vector>

namespace pcp {
class HomeServer;
}  // namespace pcp

namespace pcp::config {
class HomeServerConfig;
}  // namespace pcp::config

namespace pcp::storage::controllers {
class StorageControllers;
}  // namespace pcp::storage::controllers

namespace pcp::storage::main {
class DataStore;
}  // namespace pcp::storage::main

namespace pcp::util {
class Clock;
}  // namespace pcp::util

namespace pcp::handlers {

// ============================================================================
// Внутренние мосты изоляции единиц трансляции (state.hpp vs stream.hpp)
// ============================================================================
// Заголовки main/state.hpp (подключается через controllers.hpp) и main/stream.hpp
// нельзя включать в одну единицу трансляции из-за различия спецификатора noexcept
// у filter_results_by_stream. Мосты ниже разделяют вызовы между sliding_sync.cpp
// (state/controllers) и sliding_sync_room_lists.cpp (stream).
namespace sliding_sync_detail {

// Облегчённый результат чтения свойства комнаты (room_type / room_encryption)
// без подключения main/state.hpp.
struct RoomStringLookupResult {
  bool unknown = false;
  std::optional<std::string> value;

  [[nodiscard]] bool operator==(const RoomStringLookupResult&) const = default;
};

// Облегчённая запись дельты текущего состояния комнаты (зеркало StateDelta).
struct StateDeltaSummary {
  std::int64_t stream_id = 0;
  std::string room_id;
  std::string event_type;
  std::string state_key;
  std::optional<std::string> event_id;
  std::optional<std::string> prev_event_id;

  [[nodiscard]] bool operator==(const StateDeltaSummary&) const = default;
};

// Облегчённый результат пагинации событий комнаты (зеркало PaginateEventsResult).
struct StreamPaginateResult {
  std::vector<pcp::events::EventPtr> events;
  pcp::types::RoomStreamToken next_token;
  bool limited = false;
};

// Мосты к StateStore / StateDeltasStore / StateStorageController (реализованы в sliding_sync.cpp).
[[nodiscard]] std::unordered_map<std::string, RoomStringLookupResult>
state_bulk_get_room_type(pcp::storage::main::DataStore& store,
                         const std::set<std::string>& room_ids);

[[nodiscard]] std::unordered_map<std::string, RoomStringLookupResult>
state_bulk_get_room_encryption(pcp::storage::main::DataStore& store,
                               const std::set<std::string>& room_ids);

[[nodiscard]] RoomStringLookupResult state_get_room_type(
    pcp::storage::main::DataStore& store, const std::string& room_id);

[[nodiscard]] pcp::types::StateMap<std::string>
state_get_partial_filtered_current_state_ids(
    pcp::storage::main::DataStore& store,
    const std::string& room_id,
    const pcp::types::StateFilter& state_filter);

[[nodiscard]] pcp::types::StateMap<pcp::events::EventPtr>
state_controller_get_state_at(
    pcp::storage::controllers::StorageControllers& controllers,
    const std::string& room_id,
    const pcp::types::StreamToken& stream_position,
    const std::optional<pcp::types::StateFilter>& state_filter,
    bool await_full_state);

[[nodiscard]] std::vector<StateDeltaSummary>
state_get_current_state_deltas_for_room(
    pcp::storage::main::DataStore& store,
    const std::string& room_id,
    const std::optional<pcp::types::RoomStreamToken>& from_token,
    const std::optional<pcp::types::RoomStreamToken>& to_token);

// Мосты к StreamWorkerStore (реализованы в sliding_sync_room_lists.cpp).
[[nodiscard]] StreamPaginateResult
stream_paginate_room_events_by_topological_ordering(
    pcp::storage::main::DataStore& store,
    const std::string& room_id,
    const pcp::types::RoomStreamToken& from_key,
    const std::optional<pcp::types::RoomStreamToken>& to_key,
    pcp::api::Direction direction,
    std::int64_t limit);

[[nodiscard]] StreamPaginateResult
stream_paginate_room_events_by_stream_ordering(
    pcp::storage::main::DataStore& store,
    const std::string& room_id,
    const pcp::types::RoomStreamToken& from_key,
    const std::optional<pcp::types::RoomStreamToken>& to_key,
    pcp::api::Direction direction,
    std::int64_t limit);

[[nodiscard]] std::unordered_map<std::string, StreamPaginateResult>
stream_get_room_events_stream_for_rooms(
    pcp::storage::main::DataStore& store,
    const std::vector<std::string>& room_ids,
    const pcp::types::RoomStreamToken& from_key,
    const std::optional<pcp::types::RoomStreamToken>& to_key,
    pcp::api::Direction direction,
    std::int64_t limit);

[[nodiscard]] std::unordered_set<std::string>
stream_get_rooms_that_have_updates_since_sliding_sync_table(
    pcp::storage::main::DataStore& store,
    const std::vector<std::string>& room_ids,
    const pcp::types::RoomStreamToken& from_key);

[[nodiscard]] std::optional<
    std::pair<std::string, pcp::types::PersistedEventPosition>>
stream_get_last_event_pos_in_room_before_stream_ordering(
    pcp::storage::main::DataStore& store,
    const std::string& room_id,
    const pcp::types::RoomStreamToken& end_token,
    const std::vector<std::string>& event_types = {});

[[nodiscard]] bool stream_have_finished_sliding_sync_background_jobs(
    pcp::storage::main::DataStore& store);

}  // namespace sliding_sync_detail

// ============================================================================
// Константы и типы SlidingSyncRoomLists (room_lists.py)
// ============================================================================

// Минимальное время неактивности соединения перед принудительным сбросом
// позиции при слишком большом числе комнат с обновлениями (1 час).
inline constexpr pcp::util::Duration MINIMUM_NOT_USED_AGE_EXPIRY =
    pcp::util::Duration::from_hours(1);

// Порог числа комнат с обновлениями, выше которого старое соединение сбрасывается.
inline constexpr std::size_t NUM_ROOMS_THRESHOLD = 100;

// Объединённый тип записи членства пользователя в комнате (аналог
// RoomsForUserType = RoomsForUserStateReset | RoomsForUser | RoomsForUserSlidingSync).
using RoomsForUserType = std::variant<pcp::storage::RoomsForUserStateReset,
                                      pcp::storage::RoomsForUser,
                                      pcp::storage::RoomsForUserSlidingSync>;

// Аксессоры общих полей RoomsForUserType без копирования данных.
[[nodiscard]] const std::string& room_for_user_room_id(
    const RoomsForUserType& entry) noexcept;
[[nodiscard]] std::optional<std::string> room_for_user_sender(
    const RoomsForUserType& entry);
[[nodiscard]] const std::string& room_for_user_membership(
    const RoomsForUserType& entry) noexcept;
[[nodiscard]] std::optional<std::string> room_for_user_event_id(
    const RoomsForUserType& entry);
[[nodiscard]] const pcp::types::PersistedEventPosition& room_for_user_event_pos(
    const RoomsForUserType& entry) noexcept;
[[nodiscard]] const std::string& room_for_user_room_version_id(
    const RoomsForUserType& entry) noexcept;

// Область действия расширения sticky_events (MSC4480): какие списки и подписки
// комнат попадают в выборку sticky-событий.
struct StickyEventsScope {
  std::set<std::string> lists;
  std::set<std::string> rooms;

  [[nodiscard]] bool includes_list(std::string_view list_key) const;
  [[nodiscard]] bool includes_room(std::string_view room_id) const;

  [[nodiscard]] bool operator==(const StickyEventsScope&) const = default;
};

// Набор комнат, списков и метаданных членства, интересующих клиента в данном
// запросе Sliding Sync (перевод SlidingSyncInterestedRooms из room_lists.py).
struct SlidingSyncInterestedRooms {
  // Отображение имени списка -> результат скользящего окна (count и ops).
  std::map<std::string, pcp::types::SlidingSyncResult::SlidingWindowList> lists;

  // Все комнаты, попавшие в окна списков или в подписки, -> объединённый RoomSyncConfig.
  std::map<std::string, pcp::types::RoomSyncConfig> relevant_room_map;

  // Подмножество relevant_room_map, содержащее комнаты, у которых могут быть
  // обновления для отправки клиенту.
  std::map<std::string, pcp::types::RoomSyncConfig> relevant_rooms_to_send_map;

  // Множество room_id всех комнат, потенциально присутствующих в любом списке
  // (включая комнаты вне текущих ranges) или подписке.
  std::set<std::string> all_rooms;

  // Сведения о членстве пользователя в комнатах на момент to_token.
  std::map<std::string, RoomsForUserType> room_membership_for_user_map;

  // Комнаты, в которые пользователь вошёл в диапазоне (from_token, to_token]
  // и в которых всё ещё состоит на момент to_token.
  std::set<std::string> newly_joined_rooms;

  // Комнаты, которые пользователь покинул в диапазоне (from_token, to_token]
  // и в которых остаётся со статусом leave на момент to_token.
  std::set<std::string> newly_left_rooms;

  // Множество DM-комнат пользователя (по глобальным account_data m.direct).
  std::set<std::string> dm_room_ids;

  // Комнаты, чьё частичное состояние (partial state) было разрешено в диапазоне
  // (from_token, to_token]: их счётчики участников могли измениться без нового события.
  std::set<std::string> un_partial_stated_rooms;

  [[nodiscard]] static SlidingSyncInterestedRooms empty();
};

// Возвращает true, если запись членства должна включаться в ответ Sliding Sync
// (исключает старые самостоятельные выходы и state-reset, но оставляет newly_left и кики).
[[nodiscard]] bool filter_membership_for_sync(
    std::string_view user_id,
    const RoomsForUserType& room_membership_for_user,
    bool newly_left) noexcept;

[[nodiscard]] bool filter_membership_for_sync(
    std::string_view user_id,
    const pcp::storage::RoomsForUserSlidingSync& room_membership_for_user,
    bool newly_left) noexcept;

// Тип запрашиваемого нечувствительного поля состояния комнаты при fallback-фильтрации.
enum class PartialStateContentType : std::uint8_t {
  RoomType,
  RoomEncryption,
};

// Зависимости SlidingSyncRoomLists (инъекция без циклических заголовков).
struct SlidingSyncRoomListsDependencies {
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers;
  pcp::util::Clock* clock = nullptr;
  const pcp::config::HomeServerConfig* config = nullptr;
  std::vector<std::string> rooms_to_exclude_globally;
  std::function<bool(std::string_view)> is_mine_id;
  bool enable_sticky_events = false;
  // Необязательная ссылка на HomeServer (для DI-интеграции при наличии).
  HomeServer* hs = nullptr;
};

// ============================================================================
// SlidingSyncRoomLists — расчёт списков комнат Sliding Sync (room_lists.py)
// ============================================================================

class SlidingSyncRoomLists {
 public:
  explicit SlidingSyncRoomLists(SlidingSyncRoomListsDependencies deps);
  ~SlidingSyncRoomLists() = default;

  SlidingSyncRoomLists(const SlidingSyncRoomLists&) = delete;
  SlidingSyncRoomLists& operator=(const SlidingSyncRoomLists&) = delete;

  // Вычисляет все списки, подписки и множество комнат с обновлениями для запроса.
  [[nodiscard]] SlidingSyncInterestedRooms compute_interested_rooms(
      const pcp::types::SlidingSyncConfig& sync_config,
      const pcp::types::PerConnectionState& previous_connection_state,
      const pcp::types::StreamToken& to_token,
      const std::optional<pcp::types::StreamToken>& from_token);

  // Получает карту членств пользователя на момент to_token (fallback-путь без
  // заполненных таблиц Sliding Sync) вместе с newly_joined и newly_left.
  [[nodiscard]] std::tuple<std::map<std::string, RoomsForUserType>,
                           std::set<std::string>,
                           std::set<std::string>>
  get_room_membership_for_user_at_to_token(
      const pcp::types::UserID& user,
      const pcp::types::StreamToken& to_token,
      const std::optional<pcp::types::StreamToken>& from_token);

  // Отфильтровывает из карты членств комнаты, релевантные для отображения в sync.
  [[nodiscard]] std::map<std::string, RoomsForUserType>
  filter_rooms_relevant_for_sync(
      const pcp::types::UserID& user,
      const std::map<std::string, RoomsForUserType>&
          room_membership_for_user_map,
      const std::set<std::string>& newly_left_room_ids);

  // Проверяет, разрешено ли пользователю подписаться на комнату room_id.
  [[nodiscard]] std::optional<RoomsForUserType>
  check_room_subscription_allowed_for_user(
      const std::string& room_id,
      const std::map<std::string, RoomsForUserType>&
          room_membership_for_user_map,
      const pcp::types::StreamToken& to_token);

  // Применяет фильтры списка комнат (fallback-путь без таблиц Sliding Sync).
  [[nodiscard]] std::map<std::string, RoomsForUserType> filter_rooms(
      const pcp::types::UserID& user,
      const std::map<std::string, RoomsForUserType>& sync_room_map,
      const pcp::types::PerConnectionState& previous_connection_state,
      const pcp::types::SlidingSyncBody::SlidingSyncList::Filters& filters,
      const pcp::types::StreamToken& to_token,
      const std::set<std::string>& dm_room_ids);

  // Применяет фильтры списка комнат с использованием таблиц Sliding Sync.
  [[nodiscard]] std::map<std::string, pcp::storage::RoomsForUserSlidingSync>
  filter_rooms_using_tables(
      const std::string& user_id,
      const std::map<std::string, pcp::storage::RoomsForUserSlidingSync>&
          sync_room_map,
      const pcp::types::PerConnectionState& previous_connection_state,
      const pcp::types::SlidingSyncBody::SlidingSyncList::Filters& filters,
      const pcp::types::StreamToken& to_token,
      const std::set<std::string>& dm_room_ids);

  // Сортирует комнаты по убыванию stream_ordering последней видимой активности
  // (с быстрым путём через StreamChangeCache при наличии limit).
  [[nodiscard]] std::vector<RoomsForUserType> sort_rooms(
      const std::map<std::string, RoomsForUserType>& sync_room_map,
      const pcp::types::StreamToken& to_token,
      std::optional<std::size_t> limit = std::nullopt);

  // Определяет, была ли комната зашифрована на момент to_token, откатывая
  // current_state_events по дельтам current_state_delta_stream.
  [[nodiscard]] bool get_is_encrypted_for_room_at_token(
      const std::string& room_id, const pcp::types::RoomStreamToken& to_token);

  // Возвращает область действия расширения sticky_events (списки и подписки).
  [[nodiscard]] StickyEventsScope get_sticky_events_scope(
      const pcp::types::SlidingSyncConfig& sync_config) const;

  // Геттеры конфигурации для смежных компонентов Sliding Sync.
  [[nodiscard]] const std::vector<std::string>& rooms_to_exclude_globally()
      const noexcept {
    return rooms_to_exclude_globally_;
  }
  [[nodiscard]] bool enable_sticky_events() const noexcept {
    return enable_sticky_events_;
  }
  [[nodiscard]] HomeServer* homeserver() const noexcept { return hs_; }

 private:
  [[nodiscard]] SlidingSyncInterestedRooms compute_interested_rooms_new_tables(
      const pcp::types::SlidingSyncConfig& sync_config,
      const pcp::types::PerConnectionState& previous_connection_state,
      const pcp::types::StreamToken& to_token,
      const std::optional<pcp::types::StreamToken>& from_token);

  [[nodiscard]] SlidingSyncInterestedRooms compute_interested_rooms_fallback(
      const pcp::types::SlidingSyncConfig& sync_config,
      const pcp::types::PerConnectionState& previous_connection_state,
      const pcp::types::StreamToken& to_token,
      const std::optional<pcp::types::StreamToken>& from_token);

  [[nodiscard]] std::pair<std::map<std::string, pcp::types::RoomSyncConfig>,
                          std::set<std::string>>
  filter_relevant_rooms_to_send(
      const pcp::types::PerConnectionState& previous_connection_state,
      const std::optional<pcp::types::StreamToken>& from_token,
      const pcp::types::StreamToken& to_token,
      const std::map<std::string, pcp::types::RoomSyncConfig>&
          relevant_room_map);

  [[nodiscard]] std::map<std::string, std::optional<pcp::storage::RoomsForUser>>
  get_rewind_changes_to_current_membership_to_token(
      const pcp::types::UserID& user,
      const std::map<std::string, RoomsForUserType>& rooms_for_user,
      const pcp::types::StreamToken& to_token);

  [[nodiscard]] std::pair<
      std::set<std::string>,
      std::map<std::string, pcp::storage::RoomsForUserStateReset>>
  get_newly_joined_and_left_rooms(
      const std::string& user_id,
      const pcp::types::StreamToken& to_token,
      const std::optional<pcp::types::StreamToken>& from_token);

  [[nodiscard]] std::pair<
      std::set<std::string>,
      std::map<std::string, pcp::storage::RoomsForUserStateReset>>
  get_newly_joined_and_left_rooms_fallback(
      const std::string& user_id,
      const pcp::types::StreamToken& to_token,
      const std::optional<pcp::types::StreamToken>& from_token);

  [[nodiscard]] std::set<std::string> get_dm_rooms_for_user(
      const std::string& user_id);

  using StrippedStateMap = pcp::types::StateMap<pcp::events::StrippedStateEvent>;

  [[nodiscard]] std::map<std::string, std::optional<StrippedStateMap>>
  bulk_get_stripped_state_for_rooms_from_sync_room_map(
      const std::set<std::string>& room_ids,
      const std::map<std::string, RoomsForUserType>& sync_room_map);

  [[nodiscard]] std::unordered_map<
      std::string,
      sliding_sync_detail::RoomStringLookupResult>
  bulk_get_partial_current_state_content_for_rooms(
      PartialStateContentType content_type,
      const std::set<std::string>& room_ids,
      const std::map<std::string, RoomsForUserType>& sync_room_map,
      const pcp::types::StreamToken& to_token,
      std::map<std::string, std::optional<StrippedStateMap>>&
          room_id_to_stripped_state_map);

  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  pcp::util::Clock* clock_ = nullptr;
  std::vector<std::string> rooms_to_exclude_globally_;
  std::function<bool(std::string_view)> is_mine_id_;
  bool enable_sticky_events_ = false;
  HomeServer* hs_ = nullptr;
};

}  // namespace pcp::handlers
