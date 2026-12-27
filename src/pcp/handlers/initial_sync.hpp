#pragma once

// Обработчик начальной синхронизации (/initialSync и /rooms/{roomId}/initialSync)
// PCP Server: кэшируемый снимок всех комнат пользователя (snapshot_all_rooms),
// снимок отдельной комнаты для текущих, покинувших и подсматривающих (peeking)
// пользователей (room_initial_sync / snapshot_room), фильтрация видимости,
// клиентская сериализация событий, приватные квитанции прочтения, присутствие,
// теги и данные аккаунта.
//
// Полный перевод synapse/handlers/initial_sync.py (541 строка)
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/auth.hpp"
#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/presence.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/events/builder.hpp"
#include "pcp/events/event.hpp"
#include "pcp/events/utils.hpp"
#include "pcp/streams/events.hpp"
#include "pcp/types/state.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/caches/deferred_cache.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/system_utils.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <ostream>
#include <string>
#include <utility>
#include <vector>

// Предварительные объявления без циклических зависимостей между обработчиками
// и без одновременного включения main/state.hpp и main/stream.hpp.
namespace pcp {
class HomeServer;
class VisibilityStorage;
}  // namespace pcp

namespace pcp::state {
class StateHandler;
}  // namespace pcp::state

namespace pcp::storage::main {
class DataStore;
}  // namespace pcp::storage::main

namespace pcp::storage::controllers {
class StorageControllers;
}  // namespace pcp::storage::controllers

namespace pcp::handlers {

// ============================================================================
// Ключ дедупликации ResponseCache для snapshot_all_rooms (initial_sync.py:71-120)
// ============================================================================

struct InitialSyncCacheKey {
  std::string user_id;
  std::optional<pcp::types::StreamToken> from_token;
  std::optional<pcp::types::StreamToken> to_token;
  pcp::api::Direction direction = pcp::api::Direction::FORWARDS;
  std::int64_t limit = 10;
  bool as_client_event = true;
  bool include_archived = false;

  [[nodiscard]] bool operator==(const InitialSyncCacheKey&) const = default;
};

std::ostream& operator<<(std::ostream& os, const InitialSyncCacheKey& key);

// ============================================================================
// Лёгкий интерфейс обработчика присутствия для InitialSyncHandler
// ============================================================================

class InitialSyncPresenceHandlerInterface {
 public:
  virtual ~InitialSyncPresenceHandlerInterface() = default;

  [[nodiscard]] virtual std::vector<pcp::api::UserPresenceState> get_states(
      const std::vector<std::string>& user_ids) = 0;
};

// Контейнер внедряемых зависимостей InitialSyncHandler.
// Все опциональные обработчики имеют полноценную встроенную реализацию поверх
// DataStore и StorageControllers, если не переданы явно.
struct InitialSyncHandlerDeps {
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers;
  std::shared_ptr<pcp::streams::EventSources> event_sources;
  std::shared_ptr<pcp::api::BaseAuth> auth;
  std::shared_ptr<pcp::util::Clock> clock;
  std::shared_ptr<pcp::events::EventClientSerializer> event_serializer;
  std::shared_ptr<pcp::VisibilityStorage> visibility_storage;
  std::shared_ptr<InitialSyncPresenceHandlerInterface> presence_handler;
  std::function<std::vector<pcp::api::UserPresenceState>(
      const std::vector<std::string>&)>
      get_presence_states;
  std::shared_ptr<pcp::state::StateHandler> state_handler;
  const pcp::config::HomeServerConfig* config = nullptr;
  std::string server_name;

  // Необязательная прямая ссылка на HomeServer (только forward-declaration).
  pcp::HomeServer* hs = nullptr;
};

// ============================================================================
// InitialSyncHandler (перевод synapse/handlers/initial_sync.py:61-541)
// ============================================================================

class InitialSyncHandler {
 public:
  explicit InitialSyncHandler(InitialSyncHandlerDeps deps);
  ~InitialSyncHandler();

  InitialSyncHandler(const InitialSyncHandler&) = delete;
  InitialSyncHandler& operator=(const InitialSyncHandler&) = delete;

  // Возвращает кэшируемый снимок всех комнат, в которые пользователь приглашён
  // или входит (и опционально покинутых комнат при include_archived == true).
  [[nodiscard]] pcp::Json snapshot_all_rooms(
      const std::string& user_id,
      const pcp::streams::PaginationConfig& pagin_config,
      bool as_client_event = true,
      bool include_archived = false,
      pcp::util::CancellationToken cancel_token = {});

  // Внутренняя реализация построения снимка всех комнат (вызывается через ResponseCache).
  [[nodiscard]] pcp::Json _snapshot_all_rooms(
      const std::string& user_id,
      const pcp::streams::PaginationConfig& pagin_config,
      bool as_client_event = true,
      bool include_archived = false);

  // Строит снимок одной комнаты: текущего состояния для участника/peeking,
  // либо состояния на момент выхода для покинувшего комнату пользователя.
  // Выбрасывает SynapseError(403) для заблокированной комнаты и AuthError(403)
  // при отсутствии доступа.
  [[nodiscard]] pcp::Json room_initial_sync(
      const pcp::types::Requester& requester,
      const std::string& room_id,
      const pcp::streams::PaginationConfig& pagin_config);

  // Псевдоним для room_initial_sync (снимок одной комнаты).
  [[nodiscard]] pcp::Json snapshot_room(
      const pcp::types::Requester& requester,
      const std::string& room_id,
      const pcp::streams::PaginationConfig& pagin_config);

  // Снимок комнаты для пользователя, покинувшего её (состояние на момент leave).
  [[nodiscard]] pcp::Json _room_initial_sync_parted(
      const pcp::types::Requester& requester,
      const std::string& room_id,
      const pcp::streams::PaginationConfig& pagin_config,
      const std::string& membership,
      const std::string& member_event_id,
      bool is_peeking);

  // Снимок комнаты для активного участника или world_readable-просмотра (peeking).
  [[nodiscard]] pcp::Json _room_initial_sync_joined(
      const pcp::types::Requester& requester,
      const std::string& room_id,
      const pcp::streams::PaginationConfig& pagin_config,
      const std::string& membership,
      bool is_peeking);

  // Доступ к кэшу снимков, валидатору событий и имени сервера для диагностики/тестов.
  [[nodiscard]] pcp::util::caches::ResponseCache<InitialSyncCacheKey, pcp::Json>&
  snapshot_cache() noexcept {
    return *snapshot_cache_;
  }
  [[nodiscard]] const pcp::events::EventValidator& validator() const noexcept {
    return validator_;
  }
  [[nodiscard]] const std::string& server_name() const noexcept {
    return server_name_;
  }

 private:
  [[nodiscard]] std::string stream_token_to_string(
      const pcp::types::StreamToken& token) const;

  [[nodiscard]] std::pair<std::string, std::optional<std::string>>
  check_user_in_room_or_world_readable(
      const std::string& room_id,
      const pcp::types::Requester& requester) const;

  [[nodiscard]] std::vector<pcp::api::UserPresenceState> fetch_presence_states(
      const std::vector<std::string>& user_ids) const;

  [[nodiscard]] std::vector<pcp::events::FilteredEvent>
  filter_events_for_client(const std::string& user_id,
                           const std::vector<pcp::events::EventPtr>& events,
                           bool is_peeking) const;

  std::string server_name_;
  const pcp::config::HomeServerConfig* hs_config_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  std::shared_ptr<pcp::streams::EventSources> event_sources_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::util::Clock> clock_;
  std::shared_ptr<pcp::state::StateHandler> state_handler_;
  std::shared_ptr<InitialSyncPresenceHandlerInterface> presence_handler_;
  std::function<std::vector<pcp::api::UserPresenceState>(
      const std::vector<std::string>&)>
      get_presence_states_;
  std::shared_ptr<pcp::VisibilityStorage> visibility_storage_;
  pcp::HomeServer* hs_ = nullptr;

  pcp::events::EventValidator validator_;

  // Встроенные адаптеры для EventClientSerializer должны жить дольше event_serializer_.
  std::unique_ptr<pcp::events::EventSerializerStoreInterface>
      default_serializer_store_;
  std::unique_ptr<pcp::events::EventSerializerAuthInterface>
      default_serializer_auth_;
  std::shared_ptr<pcp::events::EventClientSerializer> event_serializer_;

  std::unique_ptr<pcp::util::caches::ResponseCache<InitialSyncCacheKey, pcp::Json>>
      snapshot_cache_;
};

}  // namespace pcp::handlers

// Специализации std::hash и CacheKeyHash для InitialSyncCacheKey.
namespace std {

template <>
struct hash<pcp::handlers::InitialSyncCacheKey> {
  [[nodiscard]] std::size_t operator()(
      const pcp::handlers::InitialSyncCacheKey& key) const noexcept;
};

}  // namespace std

namespace pcp::util::caches {

template <>
struct CacheKeyHash<pcp::handlers::InitialSyncCacheKey> {
  [[nodiscard]] std::size_t operator()(
      const pcp::handlers::InitialSyncCacheKey& key) const noexcept {
    return std::hash<pcp::handlers::InitialSyncCacheKey>{}(key);
  }
};

}  // namespace pcp::util::caches
