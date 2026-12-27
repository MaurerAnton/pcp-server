#pragma once

// Обработчик расширений Sliding Sync (MSC3575 / MSC4186):
// to_device (MSC3885), e2ee (MSC3884), account_data (MSC3959 / MSC4548),
// receipts (MSC3960 / MSC4551), typing (MSC3961 / MSC4508),
// thread_subscriptions (MSC4308), sticky_events (MSC4354 / MSC4480) и
// profiles (MSC4262).
// Перевод synapse/handlers/sliding_sync/extensions.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/handlers/sliding_sync_room_lists.hpp"
#include "pcp/types/rest_types.hpp"
#include "pcp/types/sliding_sync.hpp"
#include "pcp/types/types.hpp"

#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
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

namespace pcp::streams {
class EventSources;
}  // namespace pcp::streams

namespace pcp::util {
class Clock;
}  // namespace pcp::util

namespace pcp::handlers {

// Предварительные объявления соседних обработчиков для исключения циклов заголовков.
class DeviceHandler;
class PushRulesHandler;

// Зависимости SlidingSyncExtensionHandler (инъекция через конструктор).
struct SlidingSyncExtensionHandlerDependencies {
  using DeviceListChangesProvider =
      std::function<pcp::types::DeviceListUpdates(
          const std::string& user_id,
          const pcp::types::StreamToken& from_token)>;

  using PushRulesProvider =
      std::function<pcp::Json(const pcp::types::UserID& user)>;

  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::streams::EventSources> event_sources;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers;
  pcp::util::Clock* clock = nullptr;
  const pcp::config::HomeServerConfig* config = nullptr;

  // Опциональные провайдеры для DeviceHandler.get_user_ids_changed и
  // PushRulesHandler.push_rules_for_user; при отсутствии используются
  // полноценные реализации поверх DataStore.
  DeviceListChangesProvider device_list_changes_provider;
  PushRulesProvider push_rules_provider;

  // Опциональные указатели для DI-интеграции с HomeServer / соседними обработчиками.
  DeviceHandler* device_handler = nullptr;
  PushRulesHandler* push_rules_handler = nullptr;
  HomeServer* hs = nullptr;

  bool enable_thread_subscriptions = false;
  bool enable_sticky_events = false;
  bool enable_profiles = false;
};

// ============================================================================
// SlidingSyncExtensionHandler (synapse/handlers/sliding_sync/extensions.py)
// ============================================================================

class SlidingSyncExtensionHandler {
 public:
  explicit SlidingSyncExtensionHandler(
      SlidingSyncExtensionHandlerDependencies deps);
  ~SlidingSyncExtensionHandler() = default;

  SlidingSyncExtensionHandler(const SlidingSyncExtensionHandler&) = delete;
  SlidingSyncExtensionHandler& operator=(const SlidingSyncExtensionHandler&) =
      delete;

  // Формирует совокупный ответ всех включённых расширений Sliding Sync.
  [[nodiscard]] pcp::types::SlidingSyncResult::Extensions
  get_extensions_response(
      const pcp::types::SlidingSyncConfig& sync_config,
      const pcp::types::PerConnectionState& previous_connection_state,
      pcp::types::MutablePerConnectionState& new_connection_state,
      const std::map<std::string,
                     pcp::types::SlidingSyncResult::SlidingWindowList>&
          actual_lists,
      const std::set<std::string>& actual_room_ids,
      const std::map<std::string, pcp::types::SlidingSyncResult::RoomResult>&
          actual_room_response_map,
      const pcp::types::StreamToken& to_token,
      const std::optional<pcp::types::SlidingSyncStreamToken>& from_token);

  // Определяет подмножество room_id, попадающих в область действия расширения
  // по ключам `lists` и `rooms` (включая wildcard "*").
  [[nodiscard]] static std::set<std::string>
  find_relevant_room_ids_for_extension(
      const std::vector<std::string>& requested_lists,
      const std::vector<std::string>& requested_room_ids,
      const std::map<std::string,
                     pcp::types::SlidingSyncResult::SlidingWindowList>&
          actual_lists,
      const std::set<std::string>& actual_room_ids);

  // Расширение to_device (MSC3885).
  [[nodiscard]] std::optional<
      pcp::types::SlidingSyncResult::Extensions::ToDeviceExtension>
  get_to_device_extension_response(
      const pcp::types::SlidingSyncConfig& sync_config,
      const pcp::types::SlidingSyncBody::Extensions::ToDeviceExtension&
          to_device_request,
      const pcp::types::StreamToken& to_token);

  // Расширение E2EE (MSC3884): списки изменившихся устройств, счётчики OTK и fallback-ключи.
  [[nodiscard]] std::optional<
      pcp::types::SlidingSyncResult::Extensions::E2eeExtension>
  get_e2ee_extension_response(
      const pcp::types::SlidingSyncConfig& sync_config,
      const pcp::types::SlidingSyncBody::Extensions::E2eeExtension& e2ee_request,
      const pcp::types::StreamToken& to_token,
      const std::optional<pcp::types::SlidingSyncStreamToken>& from_token);

  // Расширение account_data (MSC3959 / MSC4548): глобальные, push_rules, комнатные и теги.
  [[nodiscard]] std::optional<
      pcp::types::SlidingSyncResult::Extensions::AccountDataExtension>
  get_account_data_extension_response(
      const pcp::types::SlidingSyncConfig& sync_config,
      const pcp::types::PerConnectionState& previous_connection_state,
      pcp::types::MutablePerConnectionState& new_connection_state,
      const std::map<std::string,
                     pcp::types::SlidingSyncResult::SlidingWindowList>&
          actual_lists,
      const std::set<std::string>& actual_room_ids,
      const pcp::types::SlidingSyncBody::Extensions::AccountDataExtension&
          account_data_request,
      const pcp::types::StreamToken& to_token,
      const std::optional<pcp::types::SlidingSyncStreamToken>& from_token);

  // Расширение receipts (MSC3960 / MSC4551): квитанции прочтения с фильтрацией приватных.
  [[nodiscard]] std::optional<
      pcp::types::SlidingSyncResult::Extensions::ReceiptsExtension>
  get_receipts_extension_response(
      const pcp::types::SlidingSyncConfig& sync_config,
      const pcp::types::PerConnectionState& previous_connection_state,
      pcp::types::MutablePerConnectionState& new_connection_state,
      const std::map<std::string,
                     pcp::types::SlidingSyncResult::SlidingWindowList>&
          actual_lists,
      const std::set<std::string>& actual_room_ids,
      const std::map<std::string, pcp::types::SlidingSyncResult::RoomResult>&
          actual_room_response_map,
      const pcp::types::SlidingSyncBody::Extensions::ReceiptsExtension&
          receipts_request,
      const pcp::types::StreamToken& to_token,
      const std::optional<pcp::types::SlidingSyncStreamToken>& from_token);

  // Расширение typing (MSC3961 / MSC4508): уведомления о наборе текста.
  [[nodiscard]] std::optional<
      pcp::types::SlidingSyncResult::Extensions::TypingExtension>
  get_typing_extension_response(
      const pcp::types::SlidingSyncConfig& sync_config,
      const std::map<std::string,
                     pcp::types::SlidingSyncResult::SlidingWindowList>&
          actual_lists,
      const std::set<std::string>& actual_room_ids,
      const std::map<std::string, pcp::types::SlidingSyncResult::RoomResult>&
          actual_room_response_map,
      const pcp::types::SlidingSyncBody::Extensions::TypingExtension&
          typing_request,
      const pcp::types::StreamToken& to_token,
      const std::optional<pcp::types::SlidingSyncStreamToken>& from_token);

  // Расширение thread_subscriptions (MSC4308): подписки и отписки от тредов.
  [[nodiscard]] std::optional<
      pcp::types::SlidingSyncResult::Extensions::ThreadSubscriptionsExtension>
  get_thread_subscriptions_extension_response(
      const pcp::types::SlidingSyncConfig& sync_config,
      const pcp::types::SlidingSyncBody::Extensions::ThreadSubscriptionsExtension&
          thread_subscriptions_request,
      const pcp::types::StreamToken& to_token,
      const std::optional<pcp::types::SlidingSyncStreamToken>& from_token);

  // Расширение sticky_events (MSC4354 / MSC4480): сбор sticky-событий и трекинг комнат вне окна.
  [[nodiscard]] std::optional<
      pcp::types::SlidingSyncResult::Extensions::StickyEventsExtension>
  get_sticky_events_extension_response(
      const pcp::types::PerConnectionState& previous_connection_state,
      pcp::types::MutablePerConnectionState& new_connection_state,
      const pcp::types::MaybeAbsent<
          pcp::types::SlidingSyncBody::Extensions::StickyEventsExtension>&
          sticky_events_request,
      const std::map<std::string, pcp::types::SlidingSyncResult::RoomResult>&
          actual_room_response_map,
      const pcp::types::StreamToken& to_token,
      const std::optional<pcp::types::SlidingSyncStreamToken>& from_token);

  // Расширение profiles (MSC4262): начальная выгрузка и инкрементальные обновления профилей.
  [[nodiscard]] std::optional<
      pcp::types::SlidingSyncResult::Extensions::ProfilesExtension>
  get_profiles_extension_response(
      const pcp::types::SlidingSyncConfig& sync_config,
      const pcp::types::SlidingSyncBody::Extensions::ProfilesExtension&
          profiles_request,
      const std::set<std::string>& actual_room_ids,
      const pcp::types::StreamToken& to_token,
      const std::optional<pcp::types::SlidingSyncStreamToken>& from_token,
      const std::map<std::string, pcp::types::SlidingSyncResult::RoomResult>&
          actual_room_response_map,
      const std::map<std::string,
                     pcp::types::SlidingSyncResult::SlidingWindowList>&
          actual_lists);

  // Позволяет подключить провайдеры после конструирования для разрыва циклов DI.
  void set_device_list_changes_provider(
      SlidingSyncExtensionHandlerDependencies::DeviceListChangesProvider
          provider);
  void set_push_rules_provider(
      SlidingSyncExtensionHandlerDependencies::PushRulesProvider provider);

  // Геттеры внедрённых DI-зависимостей.
  [[nodiscard]] const std::shared_ptr<
      pcp::storage::controllers::StorageControllers>&
  storage_controllers() const noexcept {
    return storage_controllers_;
  }
  [[nodiscard]] pcp::util::Clock* clock() const noexcept { return clock_; }
  [[nodiscard]] DeviceHandler* device_handler() const noexcept {
    return device_handler_;
  }
  [[nodiscard]] PushRulesHandler* push_rules_handler() const noexcept {
    return push_rules_handler_;
  }
  [[nodiscard]] HomeServer* homeserver() const noexcept { return hs_; }

 private:
  void record_sticky_events_in_out_of_scope_rooms(
      const pcp::types::PerConnectionState& previous_connection_state,
      pcp::types::MutablePerConnectionState& new_connection_state,
      const std::set<std::string>& relevant_room_ids,
      const pcp::types::StreamToken& to_token,
      const std::optional<pcp::types::SlidingSyncStreamToken>& from_token);

  [[nodiscard]] std::pair<std::set<std::string>, std::set<std::string>>
  get_profile_ids_for_profiles_extension(
      const std::string& user_id,
      const std::set<std::string>& actual_room_ids,
      const pcp::types::SlidingSyncConfig& sync_config,
      const std::map<std::string, pcp::types::SlidingSyncResult::RoomResult>&
          actual_room_response_map,
      const std::map<std::string,
                     pcp::types::SlidingSyncResult::SlidingWindowList>&
          actual_lists);

  [[nodiscard]] std::map<std::string, std::optional<pcp::types::JsonMapping>>
  get_profiles_extension_initial_sync_response(
      const pcp::types::UserID& user_id,
      const std::optional<std::set<std::string>>& fields,
      const std::set<std::string>& profile_user_ids);

  [[nodiscard]] pcp::types::DeviceListUpdates default_get_user_ids_changed(
      const std::string& user_id, const pcp::types::StreamToken& from_token);

  [[nodiscard]] pcp::Json default_push_rules_for_user(
      const pcp::types::UserID& user);

  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::streams::EventSources> event_sources_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  pcp::util::Clock* clock_ = nullptr;

  SlidingSyncExtensionHandlerDependencies::DeviceListChangesProvider
      device_list_changes_provider_;
  SlidingSyncExtensionHandlerDependencies::PushRulesProvider
      push_rules_provider_;

  DeviceHandler* device_handler_ = nullptr;
  PushRulesHandler* push_rules_handler_ = nullptr;
  HomeServer* hs_ = nullptr;

  bool enable_thread_subscriptions_ = false;
  bool enable_sticky_events_ = false;
  bool enable_profiles_ = false;
};

// Псевдоним для краткого именования компонента расширений Sliding Sync.
using SlidingSyncExtensions = SlidingSyncExtensionHandler;

}  // namespace pcp::handlers
