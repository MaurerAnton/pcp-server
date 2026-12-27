#pragma once

// Обработчики обнаружения комнат, иерархии пространств (MSC2946/MSC3266/MSC4235),
// каталога псевдонимов комнат и каталога пользователей PCP Server.
// Полный перевод на C++23 модулей Matrix Synapse v1.167.1:
// - synapse/handlers/room_list.py -> RoomListHandler, RoomListNextBatch
// - synapse/handlers/room_summary.py -> RoomSummaryHandler
// - synapse/handlers/directory.py -> DirectoryHandler
// - synapse/handlers/user_directory.py -> UserDirectoryHandler

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/ratelimiting.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/config/experimental_modules.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/events/event.hpp"
#include "pcp/federation/federation_server.hpp"
#include "pcp/handlers/room_member.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/databases/main/directory.hpp"
#include "pcp/storage/databases/main/user_directory.hpp"
#include "pcp/types/state.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/caches/deferred_cache.hpp"
#include "pcp/util/caches/lrucache.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <ostream>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pcp {
class HomeServer;
class Notifier;
}  // namespace pcp

namespace pcp::api {
class BaseAuth;
}  // namespace pcp::api

namespace pcp::appservice {
class ApplicationService;
}  // namespace pcp::appservice

namespace pcp::federation {
class FederationClient;
}  // namespace pcp::federation

namespace pcp::module_api {
class SpamCheckerModuleApiCallbacks;
class ThirdPartyEventRulesModuleApiCallbacks;
}  // namespace pcp::module_api

namespace pcp::storage::controllers {
class StorageControllers;
}  // namespace pcp::storage::controllers

namespace pcp::storage::main {
class DataStore;
struct StateDelta;
}  // namespace pcp::storage::main

namespace pcp::handlers {

// ============================================================================
// Часть 1: RoomListHandler и RoomListNextBatch (synapse/handlers/room_list.py)
// ============================================================================

inline constexpr std::int64_t REMOTE_ROOM_LIST_POLL_INTERVAL = 60 * 1000;

// Пустой идентификатор сторонней сети: указывает вернуть комнаты основного каталога.
inline const pcp::types::ThirdPartyInstanceID EMPTY_THIRD_PARTY_ID{
    std::nullopt, std::nullopt};

// Максимальное число локальных публичных комнат в одном ответе CS/SS API.
inline constexpr std::int64_t MAX_PUBLIC_ROOMS_IN_RESPONSE = 100;

// Токен пагинации каталога публичных комнат (msgpack + unpadded base64).
struct RoomListNextBatch {
  std::int64_t last_joined_members = 0;
  std::string last_room_id;
  bool direction_is_forward = true;

  [[nodiscard]] static RoomListNextBatch from_token(std::string_view token);
  [[nodiscard]] std::string to_token() const;

  [[nodiscard]] RoomListNextBatch copy_and_replace(
      std::optional<std::int64_t> last_joined_members_opt = std::nullopt,
      std::optional<std::string> last_room_id_opt = std::nullopt,
      std::optional<bool> direction_is_forward_opt = std::nullopt) const;

  [[nodiscard]] bool operator==(const RoomListNextBatch&) const = default;
};

// Проверяет, удовлетворяет ли запись комнаты, полученная по федерации без MSC2197,
// клиентскому фильтру generic_search_term.
[[nodiscard]] bool matches_room_entry(const pcp::Json& room_entry,
                                      const pcp::Json& search_filter);

// Ключ кэша локального каталога публичных комнат.
struct LocalRoomListCacheKey {
  std::int64_t limit = 0;
  std::optional<std::string> since_token;
  std::optional<pcp::types::ThirdPartyInstanceID> network_tuple;

  [[nodiscard]] bool operator==(const LocalRoomListCacheKey&) const = default;
  friend std::ostream& operator<<(std::ostream& os,
                                  const LocalRoomListCacheKey& key);
};

struct LocalRoomListCacheKeyHash {
  [[nodiscard]] std::size_t operator()(
      const LocalRoomListCacheKey& key) const noexcept;
};

// Ключ кэша удалённого каталога публичных комнат.
struct RemoteRoomListCacheKey {
  std::string server_name;
  std::optional<std::int64_t> limit;
  std::optional<std::string> since_token;
  bool include_all_networks = false;
  std::optional<std::string> third_party_instance_id;

  [[nodiscard]] bool operator==(const RemoteRoomListCacheKey&) const = default;
  friend std::ostream& operator<<(std::ostream& os,
                                  const RemoteRoomListCacheKey& key);
};

struct RemoteRoomListCacheKeyHash {
  [[nodiscard]] std::size_t operator()(
      const RemoteRoomListCacheKey& key) const noexcept;
};

// Обработчик каталога публичных комнат (/publicRooms локально и по федерации).
class RoomListHandler : public pcp::federation::RoomListHandlerInterface {
 public:
  struct Dependencies {
    std::string server_name;
    const pcp::config::HomeServerConfig* config = nullptr;
    std::shared_ptr<pcp::storage::main::DataStore> store;
    std::shared_ptr<pcp::storage::controllers::StorageControllers>
        storage_controllers;
    pcp::util::Clock* clock = nullptr;
    pcp::federation::FederationClient* federation_client = nullptr;
    pcp::HomeServer* hs = nullptr;
  };

  explicit RoomListHandler(Dependencies deps);
  ~RoomListHandler() override;

  RoomListHandler(const RoomListHandler&) = delete;
  RoomListHandler& operator=(const RoomListHandler&) = delete;

  // Генерирует локальный список публичных комнат (основной, сети AS или все сети).
  [[nodiscard]] pcp::Json get_local_public_room_list(
      std::optional<std::int64_t> limit = std::nullopt,
      const std::optional<std::string>& since_token = std::nullopt,
      const std::optional<pcp::Json>& search_filter = std::nullopt,
      const std::optional<pcp::types::ThirdPartyInstanceID>& network_tuple =
          EMPTY_THIRD_PARTY_ID,
      const std::optional<std::string>& from_federation_origin =
          std::nullopt) override;

  // Строит (с кэшированием по room_id) запись публичной комнаты по текущему состоянию.
  // Возвращает std::nullopt, если комната не является публичной (при !allow_private).
  [[nodiscard]] std::optional<pcp::Json> generate_room_entry(
      const std::string& room_id,
      std::int64_t num_joined_users,
      bool with_alias = true,
      bool allow_private = false);

  // Инвалидирует кэшированную запись generate_room_entry для указанной комнаты.
  void invalidate_room_entry(const std::string& room_id);

  // Запрашивает каталог публичных комнат с удалённого сервера (MSC2197 + fallback).
  [[nodiscard]] pcp::Json get_remote_public_room_list(
      const std::string& server_name,
      std::optional<std::int64_t> limit = std::nullopt,
      const std::optional<std::string>& since_token = std::nullopt,
      const std::optional<pcp::Json>& search_filter = std::nullopt,
      bool include_all_networks = false,
      const std::optional<std::string>& third_party_instance_id = std::nullopt);

 private:
  [[nodiscard]] pcp::Json get_public_room_list_impl(
      std::int64_t limit,
      const std::optional<std::string>& since_token,
      const std::optional<pcp::Json>& search_filter,
      const std::optional<pcp::types::ThirdPartyInstanceID>& network_tuple,
      const std::optional<std::string>& from_federation_origin);

  [[nodiscard]] pcp::Json get_remote_list_cached(
      const std::string& server_name,
      std::optional<std::int64_t> limit = std::nullopt,
      const std::optional<std::string>& since_token = std::nullopt,
      const std::optional<pcp::Json>& search_filter = std::nullopt,
      bool include_all_networks = false,
      const std::optional<std::string>& third_party_instance_id = std::nullopt);

  std::string server_name_;
  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  pcp::util::Clock* clock_ = nullptr;
  pcp::federation::FederationClient* federation_client_ = nullptr;
  bool enable_room_list_search_ = true;

  std::shared_ptr<std::atomic<bool>> alive_ =
      std::make_shared<std::atomic<bool>>(true);

  std::unique_ptr<pcp::util::caches::ResponseCache<
      LocalRoomListCacheKey,
      pcp::Json,
      LocalRoomListCacheKeyHash>>
      response_cache_;
  std::unique_ptr<pcp::util::caches::ResponseCache<
      RemoteRoomListCacheKey,
      pcp::Json,
      RemoteRoomListCacheKeyHash>>
      remote_response_cache_;
  std::unique_ptr<
      pcp::util::caches::LruCache<std::string, std::optional<pcp::Json>>>
      generate_room_entry_cache_;
};

// ============================================================================
// Часть 2: RoomSummaryHandler (synapse/handlers/room_summary.py)
// ============================================================================

// Ограничения обхода иерархии пространств (MSC2946).
inline constexpr std::size_t MAX_ROOMS = 50;
inline constexpr std::size_t MAX_ROOMS_PER_SPACE = 50;
inline constexpr std::size_t MAX_SERVERS_PER_SPACE = 3;

// Элемент очереди обхода иерархии комнат (_RoomQueueEntry).
struct RoomQueueEntry {
  std::string room_id;
  std::vector<std::string> via;
  std::int64_t depth = 0;
  std::optional<pcp::Json> remote_room;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static RoomQueueEntry from_json(const pcp::Json& j);
  [[nodiscard]] bool operator==(const RoomQueueEntry&) const = default;
};

// Сводная запись комнаты и отсортированный список дочерних событий m.space.child.
struct RoomEntry {
  std::string room_id;
  pcp::Json room = pcp::Json::object();
  std::vector<pcp::Json> children_state_events;

  [[nodiscard]] pcp::Json as_json() const;
  [[nodiscard]] bool operator==(const RoomEntry&) const = default;
};

// Вспомогательные предикаты и ключ сортировки событий m.space.child.
[[nodiscard]] bool has_valid_via(const pcp::events::EventBase& event);
[[nodiscard]] bool is_suggested_child_event(
    const pcp::events::EventBase& event);
[[nodiscard]] std::tuple<bool, std::string, std::int64_t, std::string>
child_events_comparison_key(const pcp::events::EventBase& child);

// Ключ кэша дедупликации пагинации /hierarchy.
struct RoomHierarchyCacheKey {
  std::string requester_user_id;
  std::string requested_room_id;
  bool suggested_only = false;
  bool omit_remote_room_hierarchy = false;
  bool admin_skip_room_visibility_check = false;
  std::optional<std::int64_t> max_depth;
  std::optional<std::int64_t> limit;
  std::optional<std::string> from_token;
  std::optional<std::vector<std::string>> remote_room_hosts;

  [[nodiscard]] bool operator==(const RoomHierarchyCacheKey&) const = default;
  friend std::ostream& operator<<(std::ostream& os,
                                  const RoomHierarchyCacheKey& key);
};

struct RoomHierarchyCacheKeyHash {
  [[nodiscard]] std::size_t operator()(
      const RoomHierarchyCacheKey& key) const noexcept;
};

// Хуки авторизации restricted join rules (аналог EventAuthHandler без циклических зависимостей).
struct RoomSummaryEventAuthHooks {
  std::function<bool(const pcp::types::StateMap<std::string>&,
                     const pcp::api::RoomVersion&)>
      has_restricted_join_rules;
  std::function<std::pair<std::vector<std::string>, bool>(
      const pcp::types::StateMap<std::string>&)>
      get_rooms_that_allow_join;
  std::function<bool(const std::vector<std::string>&, const std::string&)>
      is_user_in_rooms;
  std::function<bool(const std::string&, const std::string&)> is_host_in_room;
};

// Обработчик иерархии пространств (MSC2946 / MSC4235) и сводки комнат (MSC3266).
class RoomSummaryHandler : public pcp::federation::RoomSummaryHandlerInterface {
 public:
  static constexpr std::string_view PAGINATION_SESSION_TYPE =
      "room_hierarchy_pagination";
  static constexpr std::int64_t PAGINATION_SESSION_VALIDITY_PERIOD_MS =
      5LL * 60LL * 1000LL;

  struct Dependencies {
    std::string server_name;
    std::shared_ptr<pcp::storage::main::DataStore> store;
    std::shared_ptr<pcp::storage::controllers::StorageControllers>
        storage_controllers;
    pcp::util::Clock* clock = nullptr;
    pcp::federation::FederationClient* federation_client = nullptr;
    pcp::api::RatelimitStoreInterface* ratelimit_store = nullptr;
    pcp::api::RatelimitModuleCallbacks* ratelimit_callbacks = nullptr;
    RoomSummaryEventAuthHooks event_auth_hooks;
    pcp::HomeServer* hs = nullptr;
  };

  explicit RoomSummaryHandler(Dependencies deps);
  ~RoomSummaryHandler() override;

  RoomSummaryHandler(const RoomSummaryHandler&) = delete;
  RoomSummaryHandler& operator=(const RoomSummaryHandler&) = delete;

  // Реализация Client-Server API GET /rooms/{roomId}/hierarchy (MSC2946 / MSC4235).
  [[nodiscard]] pcp::Json get_room_hierarchy(
      const pcp::types::Requester& requester,
      const std::string& requested_room_id,
      bool suggested_only = false,
      bool omit_remote_room_hierarchy = false,
      bool admin_skip_room_visibility_check = false,
      std::optional<std::int64_t> max_depth = std::nullopt,
      std::optional<std::int64_t> limit = std::nullopt,
      const std::optional<std::string>& from_token = std::nullopt,
      const std::optional<std::vector<std::string>>& remote_room_hosts =
          std::nullopt);

  // Реализация Federation API GET /hierarchy/{roomId} (без рекурсии).
  [[nodiscard]] pcp::Json get_federation_hierarchy(
      const std::string& origin,
      const std::string& requested_room_id,
      bool suggested_only) override;

  // Реализация Client-Server API GET /room_summary/{roomIdOrAlias} (MSC3266 / Matrix v1.19).
  [[nodiscard]] pcp::Json get_room_summary(
      const std::optional<std::string>& requester,
      const std::string& room_id,
      const std::optional<std::vector<std::string>>& remote_room_hosts =
          std::nullopt);

 private:
  [[nodiscard]] pcp::Json get_room_hierarchy_impl(
      const std::string& requester,
      const std::string& requested_room_id,
      bool suggested_only,
      bool omit_remote_room_hierarchy,
      bool admin_skip_room_visibility_check,
      std::optional<std::int64_t> max_depth,
      std::optional<std::int64_t> limit,
      const std::optional<std::string>& from_token,
      const std::optional<std::vector<std::string>>& remote_room_hosts);

  [[nodiscard]] std::optional<RoomEntry> summarize_local_room(
      const std::optional<std::string>& requester,
      const std::optional<std::string>& origin,
      const std::string& room_id,
      bool suggested_only,
      bool include_children = true,
      bool admin_skip_room_visibility_check = false);

  [[nodiscard]] std::tuple<std::optional<RoomEntry>,
                           std::unordered_map<std::string, pcp::Json>,
                           std::unordered_set<std::string>>
  summarize_remote_room_hierarchy(const RoomQueueEntry& room,
                                  bool suggested_only);

  [[nodiscard]] bool is_local_room_accessible(
      const std::string& room_id,
      const std::optional<std::string>& requester,
      const std::optional<std::string>& origin = std::nullopt);

  [[nodiscard]] bool is_remote_room_accessible(
      const std::optional<std::string>& requester,
      const std::string& room_id,
      const pcp::Json& room);

  [[nodiscard]] pcp::Json build_room_entry(const std::string& room_id);

  [[nodiscard]] std::vector<pcp::events::EventPtr> get_child_events(
      const std::string& room_id);

  // Реализации проверок restricted join rules по умолчанию (если хуки не заданы).
  [[nodiscard]] bool has_restricted_join_rules(
      const pcp::types::StateMap<std::string>& partial_state_ids,
      const pcp::api::RoomVersion& room_version);
  [[nodiscard]] std::pair<std::vector<std::string>, bool>
  get_rooms_that_allow_join(
      const pcp::types::StateMap<std::string>& state_ids);
  [[nodiscard]] bool is_user_in_rooms(const std::vector<std::string>& room_ids,
                                      const std::string& user_id);
  [[nodiscard]] bool is_host_in_room(const std::string& room_id,
                                     const std::string& host);

  std::string server_name_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  pcp::util::Clock* clock_ = nullptr;
  pcp::federation::FederationClient* federation_client_ = nullptr;
  RoomSummaryEventAuthHooks event_auth_hooks_;

  std::unique_ptr<pcp::api::RatelimitStoreInterface> owned_ratelimit_store_;
  std::unique_ptr<pcp::api::Ratelimiter> ratelimiter_;
  std::unique_ptr<pcp::util::caches::ResponseCache<
      RoomHierarchyCacheKey,
      pcp::Json,
      RoomHierarchyCacheKeyHash>>
      pagination_response_cache_;
};

// ============================================================================
// Часть 3: DirectoryHandler (synapse/handlers/directory.py)
// ============================================================================

// Обработчик каталога псевдонимов комнат и публикации комнат в каталоге.
class DirectoryHandler {
 public:
  // Хук запроса существования псевдонима у сервисов приложений.
  using QueryRoomAliasExistsFn =
      std::function<std::optional<pcp::storage::main::RoomAliasMapping>(
          const pcp::types::RoomAlias&)>;
  // Хук отправки non-member события (используется при обновлении m.room.canonical_alias).
  using CreateAndSendNonmemberEventFn =
      std::function<void(const pcp::types::Requester&,
                         const pcp::Json& event_dict,
                         bool ratelimit)>;

  struct Dependencies {
    std::string server_name;
    const pcp::config::HomeServerConfig* config = nullptr;
    std::shared_ptr<pcp::storage::main::DataStore> store;
    std::shared_ptr<pcp::storage::controllers::StorageControllers>
        storage_controllers;
    pcp::api::BaseAuth* auth = nullptr;
    pcp::federation::FederationClient* federation_client = nullptr;
    pcp::federation::FederationHandlerRegistry* federation_registry = nullptr;
    pcp::module_api::SpamCheckerModuleApiCallbacks* spam_checker = nullptr;
    pcp::module_api::ThirdPartyEventRulesModuleApiCallbacks*
        third_party_event_rules = nullptr;
    QueryRoomAliasExistsFn query_room_alias_exists;
    CreateAndSendNonmemberEventFn create_and_send_nonmember_event;
    pcp::HomeServer* hs = nullptr;
  };

  explicit DirectoryHandler(Dependencies deps);
  ~DirectoryHandler() = default;

  DirectoryHandler(const DirectoryHandler&) = delete;
  DirectoryHandler& operator=(const DirectoryHandler&) = delete;

  // Создаёт новый псевдоним комнаты (для обычных пользователей, админов и AS).
  void create_association(
      const pcp::types::Requester& requester,
      const pcp::types::RoomAlias& room_alias,
      const std::string& room_id,
      const std::optional<std::vector<std::string>>& servers = std::nullopt,
      bool check_membership = true);

  // Удаляет псевдоним комнаты, возвращая room_id, на который он указывал.
  [[nodiscard]] std::string delete_association(
      const pcp::types::Requester& requester,
      const pcp::types::RoomAlias& room_alias);

  // Удаляет псевдоним, зарезервированный сервисом приложений.
  void delete_appservice_association(
      const pcp::config::ApplicationService& service,
      const pcp::types::RoomAlias& room_alias);
  void delete_appservice_association(
      const pcp::appservice::ApplicationService& service,
      const pcp::types::RoomAlias& room_alias);

  // Разрешает локальный или удалённый псевдоним в {"room_id": ..., "servers": [...]}.
  [[nodiscard]] pcp::Json get_association(
      const pcp::types::RoomAlias& room_alias);

  // Обработчик входящего федеративного query типа "directory".
  [[nodiscard]] pcp::Json on_directory_query(
      const std::map<std::string, std::string>& args);

  // Ищет привязку псевдонима в локальной БД, а при отсутствии — опрашивает AS.
  [[nodiscard]] std::optional<pcp::storage::main::RoomAliasMapping>
  get_association_from_room_alias(const pcp::types::RoomAlias& room_alias);

  // Проверяет, не заблокирован ли псевдоним эксклюзивным пространством имён чужого AS.
  [[nodiscard]] bool can_modify_alias(
      const pcp::types::RoomAlias& alias,
      const std::optional<std::string>& user_id = std::nullopt) const;

  // Изменяет видимость комнаты в основном публичном каталоге ("public" или "private").
  void edit_published_room_list(const pcp::types::Requester& requester,
                                const std::string& room_id,
                                std::string_view visibility);

  // Добавляет или удаляет комнату из каталога сторонней сети сервиса приложений.
  void edit_published_appservice_room_list(const std::string& appservice_id,
                                           const std::string& network_id,
                                           const std::string& room_id,
                                           std::string_view visibility);

  // Возвращает список локальных псевдонимов комнаты (для участников, world_readable или админов).
  [[nodiscard]] std::vector<std::string> get_aliases_for_room(
      const pcp::types::Requester& requester, const std::string& room_id);

  // Позволяет подключить межмодульные хуки после конструирования графа обработчиков.
  void set_query_room_alias_exists_hook(QueryRoomAliasExistsFn fn) {
    query_room_alias_exists_ = std::move(fn);
  }
  void set_create_and_send_nonmember_event_hook(
      CreateAndSendNonmemberEventFn fn) {
    create_and_send_nonmember_event_ = std::move(fn);
  }

 private:
  [[nodiscard]] bool is_mine(const pcp::types::RoomAlias& room_alias) const;

  void create_association_internal(
      const pcp::types::RoomAlias& room_alias,
      const std::string& room_id,
      const std::optional<std::vector<std::string>>& servers,
      const std::optional<std::string>& creator);

  [[nodiscard]] std::optional<std::string> delete_association_internal(
      const pcp::types::RoomAlias& room_alias);

  void update_canonical_alias(const pcp::types::Requester& requester,
                              const std::string& user_id,
                              const std::string& room_id,
                              const pcp::types::RoomAlias& room_alias);

  [[nodiscard]] bool user_can_delete_alias(
      const pcp::types::RoomAlias& alias,
      const pcp::types::Requester& requester);

  std::string server_name_;
  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  pcp::api::BaseAuth* auth_ = nullptr;
  pcp::federation::FederationClient* federation_client_ = nullptr;
  pcp::module_api::SpamCheckerModuleApiCallbacks* spam_checker_ = nullptr;
  pcp::module_api::ThirdPartyEventRulesModuleApiCallbacks*
      third_party_event_rules_ = nullptr;
  bool enable_room_list_search_ = true;
  bool require_membership_ = false;
  QueryRoomAliasExistsFn query_room_alias_exists_;
  CreateAndSendNonmemberEventFn create_and_send_nonmember_event_;
};

// ============================================================================
// Часть 4: UserDirectoryHandler (synapse/handlers/user_directory.py)
// ============================================================================

// Задержка перед обновлением устаревшего удалённого профиля (для коалесценции событий).
inline constexpr pcp::util::Duration USER_DIRECTORY_STALE_REFRESH_TIME =
    pcp::util::Duration::from_minutes(1);

// Максимум удалённых серверов, чьи профили обновляются одновременно.
inline constexpr std::size_t MAX_SERVERS_TO_REFRESH_PROFILES_FOR_IN_ONE_GO = 5;

// Интервал добавления новых серверов в фоновый процесс обновления профилей.
inline constexpr pcp::util::Duration
    INTERVAL_TO_ADD_MORE_SERVERS_TO_REFRESH_PROFILES =
        pcp::util::Duration::from_seconds(15);

// Вычисляет метку времени (мс) следующей попытки обновления профиля с экспоненциальным backoff:
// 1 min, 5 min, 25 min, 2 h, 10 h, 52 h, 10 d, 7.75 w.
[[nodiscard]] std::int64_t calculate_time_of_next_retry(
    std::int64_t now_ts, std::int64_t retry_count) noexcept;

// Обработчик каталога пользователей: инкрементальная индексация общих и публичных
// комнат по дельтам состояния, поиск с проверкой спам-чекера и обновление устаревших
// удалённых профилей по федерации.
class UserDirectoryHandler : public StateDeltasHandler {
 public:
  // Хук получения профиля пользователя (аналог ProfileHandler::get_profile).
  using GetProfileFn =
      std::function<pcp::Json(const std::string& user_id, bool ignore_backoff)>;
  // Хук запуска фоновой задачи (аналог HomeServer::run_as_background_process).
  using BackgroundRunnerFn =
      std::function<void(const std::string& desc, std::function<void()> fn)>;

  struct Dependencies {
    std::string server_name;
    const pcp::config::HomeServerConfig* config = nullptr;
    std::shared_ptr<pcp::storage::main::DataStore> store;
    std::shared_ptr<pcp::storage::controllers::StorageControllers>
        storage_controllers;
    pcp::util::Clock* clock = nullptr;
    pcp::Notifier* notifier = nullptr;
    pcp::federation::FederationClient* federation_client = nullptr;
    pcp::module_api::SpamCheckerModuleApiCallbacks* spam_checker = nullptr;
    GetProfileFn get_profile;
    BackgroundRunnerFn background_runner;
    pcp::HomeServer* hs = nullptr;
  };

  explicit UserDirectoryHandler(Dependencies deps);
  ~UserDirectoryHandler() override;

  UserDirectoryHandler(const UserDirectoryHandler&) = delete;
  UserDirectoryHandler& operator=(const UserDirectoryHandler&) = delete;

  // Выполняет поиск в каталоге пользователей с фильтрацией спам-чекером.
  [[nodiscard]] pcp::storage::main::SearchResult search_users(
      const std::string& user_id,
      const std::string& search_term,
      std::int64_t limit);

  // Сигнализирует о появлении новых дельт текущего состояния для обработки.
  void notify_new_event();

  // Обновляет профиль локального пользователя в каталоге при смене профиля.
  void handle_local_profile_change(const std::string& user_id,
                                   const pcp::storage::ProfileInfo& profile);

  // Удаляет деактивированного локального пользователя из каталога.
  void handle_local_user_deactivated(const std::string& user_id);

  // Запускает фоновое обновление устаревших удалённых профилей.
  void kick_off_remote_profile_refresh_process();

  // Запускает обновление устаревших удалённых профилей для конкретного сервера.
  void kick_off_remote_profile_refresh_process_for_remote_server(
      const std::string& server_name);

  // Позволяет подключить хук получения профиля после конструирования.
  void set_get_profile_hook(GetProfileFn fn) { get_profile_ = std::move(fn); }

  // Принудительная синхронная обработка накопившихся дельт (удобно для тестов/админки).
  void process_deltas_sync();

 private:
  [[nodiscard]] bool is_mine_id(std::string_view user_id) const noexcept;

  void run_bg_process(const std::string& desc, std::function<void()> fn);

  void unsafe_process();
  void handle_deltas(
      const std::vector<pcp::storage::main::StateDelta>& deltas);
  void handle_room_publicity_change(
      const std::string& room_id,
      const std::optional<std::string>& prev_event_id,
      const std::optional<std::string>& event_id,
      const std::string& typ);
  void handle_room_membership_event(
      const std::string& room_id,
      const std::optional<std::string>& prev_event_id,
      const std::optional<std::string>& event_id,
      const std::string& state_key);
  void track_user_joined_room(const std::string& room_id,
                              const std::string& joining_user_id);
  void handle_remove_user(const std::string& room_id,
                          const std::string& user_id);
  void handle_possible_remote_profile_change(
      const std::string& user_id,
      const std::string& room_id,
      const std::optional<std::string>& prev_event_id,
      const std::string& event_id);

  void unsafe_refresh_remote_profiles();
  void unsafe_refresh_remote_profiles_for_remote_server(
      const std::string& server_name);

  std::string server_name_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  pcp::util::Clock* clock_ = nullptr;
  pcp::Notifier* notifier_ = nullptr;
  pcp::federation::FederationClient* federation_client_ = nullptr;
  pcp::module_api::SpamCheckerModuleApiCallbacks* spam_checker_ = nullptr;
  GetProfileFn get_profile_;
  BackgroundRunnerFn background_runner_;

  bool update_user_directory_ = true;
  bool search_all_users_ = false;
  bool exclude_remote_users_ = false;
  bool show_locked_users_ = false;

  std::shared_ptr<std::atomic<bool>> alive_ =
      std::make_shared<std::atomic<bool>>(true);

  mutable std::mutex state_mutex_;
  std::optional<std::int64_t> pos_;
  bool is_processing_ = false;
  bool is_refreshing_remote_profiles_ = false;
  std::shared_ptr<pcp::util::DelayedCall> refresh_remote_profiles_call_later_;
  std::unordered_set<std::string> is_refreshing_remote_profiles_for_servers_;
};

}  // namespace pcp::handlers
