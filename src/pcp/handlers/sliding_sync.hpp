#pragma once

// Главный обработчик Sliding Sync (MSC3575 / MSC4186 / MSC4480):
// SlidingSyncConnectionPosition, SlidingSyncConnectionStore (SlidingSyncStoreHelper),
// RequiredStateChangesReturn / required_state_changes и SlidingSyncHandler.
// Перевод synapse/handlers/sliding_sync/__init__.py и
// synapse/handlers/sliding_sync/store.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/events/event.hpp"
#include "pcp/events/utils.hpp"
#include "pcp/handlers/sliding_sync_extensions.hpp"
#include "pcp/handlers/sliding_sync_room_lists.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/types/rest_types.hpp"
#include "pcp/types/sliding_sync.hpp"
#include "pcp/types/state.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/async_helpers.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp {
class HomeServer;
class Notifier;
class VisibilityStorage;
}  // namespace pcp

namespace pcp::api {
class AuthBlocking;
}  // namespace pcp::api

namespace pcp::config {
class HomeServerConfig;
}  // namespace pcp::config

namespace pcp::storage::controllers {
class StorageControllers;
}  // namespace pcp::storage::controllers

namespace pcp::storage::main {
class DataStore;
}  // namespace pcp::storage::main

namespace pcp::streams {
class EventSources;
}  // namespace pcp::streams

namespace pcp::util {
class Clock;
}  // namespace pcp::util

namespace pcp::handlers {

// Предварительное объявление RelationsHandler для исключения циклических заголовков.
class RelationsHandler;

// ============================================================================
// Константы, метрика Prometheus и вспомогательные структуры
// ============================================================================

// Максимальное число state_key на пару (room_id, user_id), запоминаемых между
// запросами соединения для предотвращения повторной отправки состояния.
inline constexpr std::size_t MAX_NUMBER_PREVIOUS_STATE_KEYS_TO_REMEMBER = 100;

// Глобальная метрика времени генерации ответа Sliding Sync (синглтон Мейерса без SIOF).
[[nodiscard]] pcp::metrics::Histogram& sliding_sync_processing_time_histogram();

// Дельта текущего состояния комнаты в API SlidingSyncHandler (без включения main/state.hpp).
using SlidingSyncStateDelta = sliding_sync_detail::StateDeltaSummary;

// Идентификатор позиции соединения Sliding Sync (user_id, device_id, conn_id, pos).
struct SlidingSyncConnectionPosition {
  std::string user_id;
  std::string device_id;
  std::string conn_id;
  std::int64_t connection_position = 0;

  [[nodiscard]] static SlidingSyncConnectionPosition from_sync_config(
      const pcp::types::SlidingSyncConfig& sync_config,
      const std::optional<pcp::types::SlidingSyncStreamToken>& from_token);

  [[nodiscard]] bool is_initial() const noexcept {
    return connection_position == 0;
  }

  [[nodiscard]] bool operator==(
      const SlidingSyncConnectionPosition&) const = default;
};

// ============================================================================
// SlidingSyncConnectionStore / SlidingSyncStoreHelper (store.py)
// ============================================================================

class SlidingSyncConnectionStore {
 public:
  SlidingSyncConnectionStore(
      pcp::util::Clock* clock,
      std::shared_ptr<pcp::storage::main::DataStore> store);
  ~SlidingSyncConnectionStore() = default;

  // Загружает состояние соединения по from_token и очищает устаревшие позиции.
  // Выбрасывает pcp::api::SlidingSyncUnknownPosition при неизвестной позиции.
  [[nodiscard]] pcp::types::PerConnectionState
  get_and_clear_connection_positions(
      const pcp::types::SlidingSyncConfig& sync_config,
      const std::optional<pcp::types::SlidingSyncStreamToken>& from_token);

  // Сохраняет дельту состояния соединения в БД и возвращает новый connection_position.
  // Если изменений нет, возвращает прежнюю позицию (или 0 для initial sync).
  [[nodiscard]] std::int64_t record_new_state(
      const pcp::types::SlidingSyncConfig& sync_config,
      const std::optional<pcp::types::SlidingSyncStreamToken>& from_token,
      const pcp::types::MutablePerConnectionState& new_connection_state);

 private:
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// Псевдоним для совместимости с альтернативным именем помощника хранилища Sliding Sync.
using SlidingSyncStoreHelper = SlidingSyncConnectionStore;

// ============================================================================
// Расчёт дельты конфигурации required_state и кэша ленивых участников
// (_RequiredStateChangesReturn и _required_state_changes из __init__.py)
// ============================================================================

struct RequiredStateChangesReturn {
  // Обновлённая карта required_state для сохранения в room_configs, или nullopt
  // при отсутствии изменений.
  std::optional<std::map<std::string, std::set<std::string>>>
      changed_required_state_map;

  // Фильтр дополнительного текущего состояния, которое нужно дозагрузить и
  // вернуть клиенту поверх дельт current_state_delta_stream.
  pcp::types::StateFilter added_state_filter = pcp::types::StateFilter::none();

  // Пользователи, ранее отправленные явно, которых нужно перенести в кэш
  // лениво загруженных участников (при переходе на $LAZY).
  std::set<std::string> extra_users_to_add_to_lazy_cache;

  // Лениво загруженные участники, чьё членство изменилось, но не было отправлено
  // в текущем ответе — требуют инвалидации в БД.
  std::set<std::string> lazy_members_invalidated;

  [[nodiscard]] bool operator==(
      const RequiredStateChangesReturn&) const = default;
};

// Вычисляет изменения в эффективной конфигурации required_state комнаты между
// предыдущим и текущим запросом, а также изменения кэша ленивых участников.
[[nodiscard]] RequiredStateChangesReturn required_state_changes(
    const std::string& user_id,
    const std::map<std::string, std::set<std::string>>& prev_required_state_map,
    const std::map<std::string, std::set<std::string>>&
        request_required_state_map,
    const std::set<std::string>& previously_returned_lazy_user_ids,
    const std::set<std::string>& request_lazy_load_user_ids,
    const pcp::types::StateMap<std::string>& state_deltas);

// ============================================================================
// Зависимости и основной класс SlidingSyncHandler (__init__.py)
// ============================================================================

struct SlidingSyncHandlerDependencies {
  using BundledAggregationsProvider =
      std::function<pcp::events::BundledAggregationsMap(
          const std::vector<pcp::events::FilteredEvent>& filtered_events,
          const std::string& user_id)>;

  std::string server_name;
  pcp::util::Clock* clock = nullptr;
  const pcp::config::HomeServerConfig* config = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers;
  std::shared_ptr<pcp::api::AuthBlocking> auth_blocking;
  std::shared_ptr<pcp::Notifier> notifier;
  std::shared_ptr<pcp::streams::EventSources> event_sources;

  // Необязательные внешние зависимости/провайдеры (при отсутствии создаются
  // полноценные адаптеры поверх DataStore и StorageControllers).
  std::shared_ptr<pcp::VisibilityStorage> visibility_storage;
  std::shared_ptr<pcp::events::EventClientSerializer> event_serializer;
  BundledAggregationsProvider bundled_aggregations_provider;
  SlidingSyncExtensionHandlerDependencies::DeviceListChangesProvider
      device_list_changes_provider;
  SlidingSyncExtensionHandlerDependencies::PushRulesProvider
      push_rules_provider;

  std::vector<std::string> rooms_to_exclude_globally;
  std::function<bool(std::string_view)> is_mine_id;

  // Необязательные указатели для DI-интеграции без циклических заголовков.
  RelationsHandler* relations_handler = nullptr;
  DeviceHandler* device_handler = nullptr;
  PushRulesHandler* push_rules_handler = nullptr;
  HomeServer* hs = nullptr;
};

class SlidingSyncHandler {
 public:
  explicit SlidingSyncHandler(SlidingSyncHandlerDependencies deps);
  ~SlidingSyncHandler();

  SlidingSyncHandler(const SlidingSyncHandler&) = delete;
  SlidingSyncHandler& operator=(const SlidingSyncHandler&) = delete;

  // Основная точка входа long-polling Sliding Sync: проверяет auth_blocking,
  // ограничивает токен из будущего, ждёт синхронизации воркера, вычисляет ответ
  // и при отсутствии данных ждёт новых событий через Notifier до timeout_ms.
  // Возвращает (SlidingSyncResult, did_wait).
  [[nodiscard]] std::pair<pcp::types::SlidingSyncResult, bool>
  wait_for_sync_for_user(
      const pcp::types::Requester& requester,
      const pcp::types::SlidingSyncConfig& sync_config,
      const std::optional<pcp::types::SlidingSyncStreamToken>& from_token =
          std::nullopt,
      std::int64_t timeout_ms = 0,
      pcp::util::CancellationToken cancel_token = {});

  // Формирует ответ Sliding Sync в диапазоне (from_token, to_token].
  [[nodiscard]] pcp::types::SlidingSyncResult current_sync_for_user(
      const pcp::types::SlidingSyncConfig& sync_config,
      const pcp::types::StreamToken& to_token,
      const std::optional<pcp::types::SlidingSyncStreamToken>& from_token =
          std::nullopt);

  // Псевдоним для current_sync_for_user.
  [[nodiscard]] pcp::types::SlidingSyncResult sync(
      const pcp::types::SlidingSyncConfig& sync_config,
      const pcp::types::StreamToken& to_token,
      const std::optional<pcp::types::SlidingSyncStreamToken>& from_token =
          std::nullopt) {
    return current_sync_for_user(sync_config, to_token, from_token);
  }

  // Проверяет и загружает состояние позиции соединения Sliding Sync,
  // очищая устаревшие позиции (выбрасывает SlidingSyncUnknownPosition при ошибке).
  [[nodiscard]] pcp::types::PerConnectionState check_connection_positions(
      const pcp::types::SlidingSyncConfig& sync_config,
      const std::optional<pcp::types::SlidingSyncStreamToken>& from_token);

  // Возвращает карту event_id текущего состояния комнаты с учётом членства
  // пользователя (для leave/ban — состояние на момент выхода/бана).
  [[nodiscard]] pcp::types::StateMap<std::string> get_current_state_ids_at(
      const std::string& room_id,
      const RoomsForUserType& room_membership_for_user_at_to_token,
      const pcp::types::StateFilter& state_filter,
      const pcp::types::StreamToken& to_token);

  // Возвращает события текущего состояния комнаты с учётом членства пользователя.
  [[nodiscard]] pcp::types::StateMap<pcp::events::EventPtr>
  get_current_state_at(
      const std::string& room_id,
      const RoomsForUserType& room_membership_for_user_at_to_token,
      const pcp::types::StateFilter& state_filter,
      const pcp::types::StreamToken& to_token);

  // Возвращает дельты текущего состояния комнаты в диапазоне (from_token, to_token],
  // ограничивая верхнюю границу событием leave/ban (и возвращая пустой список для invite/knock).
  [[nodiscard]] std::vector<SlidingSyncStateDelta>
  get_current_state_deltas_for_room(
      const std::string& room_id,
      const RoomsForUserType& room_membership_for_user_at_to_token,
      const pcp::types::RoomStreamToken& from_token,
      const pcp::types::RoomStreamToken& to_token);

  // Вычисляет полные данные одной комнаты для ответа Sliding Sync:
  // таймлайн, bundled aggregations, sticky events, stripped state, state deltas,
  // required_state, ленивую загрузку участников, name, avatar, heroes, counts, bump_stamp.
  [[nodiscard]] pcp::types::SlidingSyncResult::RoomResult get_room_sync_data(
      const pcp::types::SlidingSyncConfig& sync_config,
      const pcp::types::PerConnectionState& previous_connection_state,
      pcp::types::MutablePerConnectionState& new_connection_state,
      const std::string& room_id,
      const pcp::types::RoomSyncConfig& room_sync_config,
      const RoomsForUserType& room_membership_for_user_at_to_token,
      const std::optional<pcp::types::SlidingSyncStreamToken>& from_token,
      const pcp::types::StreamToken& to_token,
      bool newly_joined,
      bool newly_left,
      bool is_dm,
      bool un_partial_stated = false);

  // Псевдоним для get_room_sync_data.
  [[nodiscard]] pcp::types::SlidingSyncResult::RoomResult compute_room_sync(
      const pcp::types::SlidingSyncConfig& sync_config,
      const pcp::types::PerConnectionState& previous_connection_state,
      pcp::types::MutablePerConnectionState& new_connection_state,
      const std::string& room_id,
      const pcp::types::RoomSyncConfig& room_sync_config,
      const RoomsForUserType& room_membership_for_user_at_to_token,
      const std::optional<pcp::types::SlidingSyncStreamToken>& from_token,
      const pcp::types::StreamToken& to_token,
      bool newly_joined,
      bool newly_left,
      bool is_dm,
      bool un_partial_stated = false) {
    return get_room_sync_data(sync_config,
                              previous_connection_state,
                              new_connection_state,
                              room_id,
                              room_sync_config,
                              room_membership_for_user_at_to_token,
                              from_token,
                              to_token,
                              newly_joined,
                              newly_left,
                              is_dm,
                              un_partial_stated);
  }

  // Доступ к дочерним компонентам обработчика.
  [[nodiscard]] SlidingSyncConnectionStore& connection_store() noexcept {
    return *connection_store_;
  }
  [[nodiscard]] SlidingSyncExtensionHandler& extensions() noexcept {
    return *extensions_;
  }
  [[nodiscard]] SlidingSyncRoomLists& room_lists() noexcept {
    return *room_lists_;
  }
  [[nodiscard]] RelationsHandler* relations_handler() const noexcept {
    return relations_handler_;
  }
  [[nodiscard]] HomeServer* homeserver() const noexcept { return hs_; }

  void set_bundled_aggregations_provider(
      SlidingSyncHandlerDependencies::BundledAggregationsProvider provider);

 private:
  [[nodiscard]] pcp::types::SlidingSyncResult::RoomResult
  get_room_sync_data_impl(
      const pcp::types::SlidingSyncConfig& sync_config,
      const pcp::types::PerConnectionState& previous_connection_state,
      pcp::types::MutablePerConnectionState& new_connection_state,
      std::mutex* connection_state_mutex,
      const std::string& room_id,
      const pcp::types::RoomSyncConfig& room_sync_config,
      const RoomsForUserType& room_membership_for_user_at_to_token,
      const std::optional<pcp::types::SlidingSyncStreamToken>& from_token,
      const pcp::types::StreamToken& to_token,
      bool newly_joined,
      bool newly_left,
      bool is_dm,
      bool un_partial_stated);

  [[nodiscard]] std::vector<pcp::events::FilteredEvent>
  get_sticky_events_for_room(
      const pcp::types::SlidingSyncConfig& sync_config,
      const pcp::types::PerConnectionState& previous_connection_state,
      pcp::types::MutablePerConnectionState& new_connection_state,
      std::mutex* connection_state_mutex,
      const std::string& room_id,
      bool initial,
      const std::optional<pcp::types::SlidingSyncStreamToken>& from_token,
      const pcp::types::StreamToken& to_token);

  [[nodiscard]] std::optional<std::int64_t> get_bump_stamp(
      const std::string& room_id,
      const pcp::types::StreamToken& to_token,
      const std::vector<pcp::events::FilteredEvent>& timeline,
      bool check_outside_timeline);

  [[nodiscard]] pcp::events::BundledAggregationsMap
  compute_bundled_aggregations(
      const std::vector<pcp::events::FilteredEvent>& filtered_events,
      const std::string& user_id);

  std::string server_name_;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  std::shared_ptr<pcp::api::AuthBlocking> auth_blocking_;
  std::shared_ptr<pcp::Notifier> notifier_;
  std::shared_ptr<pcp::streams::EventSources> event_sources_;

  std::shared_ptr<pcp::VisibilityStorage> visibility_storage_;
  std::unique_ptr<pcp::events::EventSerializerStoreInterface>
      owned_serializer_store_;
  std::unique_ptr<pcp::events::EventSerializerAuthInterface>
      owned_serializer_auth_;
  std::shared_ptr<pcp::events::EventClientSerializer> event_serializer_;
  std::unique_ptr<pcp::events::BundledAggregationsStoreInterface>
      bundled_aggregations_store_;
  SlidingSyncHandlerDependencies::BundledAggregationsProvider
      bundled_aggregations_provider_;

  std::vector<std::string> rooms_to_exclude_globally_;
  std::function<bool(std::string_view)> is_mine_id_;
  bool msc4354_enabled_ = false;

  RelationsHandler* relations_handler_ = nullptr;
  HomeServer* hs_ = nullptr;

  std::unique_ptr<SlidingSyncConnectionStore> connection_store_;
  std::unique_ptr<SlidingSyncExtensionHandler> extensions_;
  std::unique_ptr<SlidingSyncRoomLists> room_lists_;
};

}  // namespace pcp::handlers
