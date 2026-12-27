#pragma once

// Обработчики полнотекстового поиска, связей событий (агрегаций, редакций,
// ссылок, веток) и подписок на треды (MSC4306) PCP Server.
// Полный перевод на C++23 модулей Matrix Synapse v1.167.1:
// - synapse/handlers/search.py -> SearchHandler
// - synapse/handlers/relations.py -> RelationsHandler, ThreadsListInclude
// - synapse/handlers/thread_subscriptions.py -> ThreadSubscriptionsHandler

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/filtering.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/events/event.hpp"
#include "pcp/events/utils.hpp"
#include "pcp/storage/databases/main/msc_stores.hpp"
#include "pcp/storage/databases/main/relations.hpp"
#include "pcp/streams/events.hpp"
#include "pcp/types/state.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/clock.hpp"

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
#include <vector>

namespace pcp {
class HomeServer;
class Notifier;
class VisibilityStorage;
}  // namespace pcp

namespace pcp::api {
class BaseAuth;
}  // namespace pcp::api

namespace pcp::storage::controllers {
class StorageControllers;
}  // namespace pcp::storage::controllers

namespace pcp::storage::main {
class DataStore;
}  // namespace pcp::storage::main

namespace pcp::handlers {

// Реэкспорт структур вложенных агрегаций в пространство имён pcp::handlers
// (как в synapse/handlers/relations.py).
using pcp::events::BundledAggregations;
using pcp::events::BundledAggregationsMap;
using pcp::events::ThreadAggregation;

// ============================================================================
// Общие вспомогательные типы и хуки межобработчиковых вызовов
// ============================================================================

// Результат выборки контекста вокруг события (автономный аналог EventsAround
// без включения main/stream.hpp в заголовки).
struct SearchEventsAround {
  std::vector<pcp::events::EventPtr> events_before;
  std::vector<pcp::events::EventPtr> events_after;
  pcp::types::RoomStreamToken start;
  pcp::types::RoomStreamToken end;
};

// Хук загрузки одиночного события с проверкой видимости для пользователя
// (аналог EventHandler::get_event).
using GetFilteredEventForUserFn = std::function<std::optional<pcp::events::FilteredEvent>(
    const pcp::types::UserID& user,
    const std::string& room_id,
    const std::string& event_id)>;

// Хук отправки non-member события (аналог EventCreationHandler::create_and_send_nonmember_event).
using CreateAndSendNonmemberEventFn =
    std::function<void(const pcp::types::Requester& requester,
                       const pcp::Json& event_dict,
                       bool ratelimit)>;

// ============================================================================
// Часть 1: RelationsHandler и ThreadsListInclude (synapse/handlers/relations.py)
// ============================================================================

// Допустимые значения флага include в эндпоинте /threads.
enum class ThreadsListInclude : std::uint8_t {
  all,
  participated,
};

[[nodiscard]] std::string_view threads_list_include_to_string(
    ThreadsListInclude include) noexcept;
[[nodiscard]] std::optional<ThreadsListInclude>
threads_list_include_from_string(std::string_view value) noexcept;

// Обработчик связей между событиями: /relations, /threads, каскадная редакция
// связанных событий (MSC3912) и вычисление bundled aggregations (m.relations).
class RelationsHandler {
 public:
  struct Dependencies {
    const pcp::config::HomeServerConfig* config = nullptr;
    std::shared_ptr<pcp::storage::main::DataStore> store;
    std::shared_ptr<pcp::storage::controllers::StorageControllers>
        storage_controllers;
    pcp::api::BaseAuth* auth = nullptr;
    pcp::util::Clock* clock = nullptr;
    pcp::events::EventClientSerializer* event_serializer = nullptr;
    const pcp::VisibilityStorage* visibility_storage = nullptr;
    GetFilteredEventForUserFn get_event;
    CreateAndSendNonmemberEventFn create_and_send_nonmember_event;
    pcp::HomeServer* hs = nullptr;
  };

  explicit RelationsHandler(Dependencies deps);
  ~RelationsHandler();

  RelationsHandler(const RelationsHandler&) = delete;
  RelationsHandler& operator=(const RelationsHandler&) = delete;

  // Возвращает связанные с event_id события в топологическом порядке
  // с пагинацией, опциональной рекурсией (глубина 3) и оригинальным событием.
  [[nodiscard]] pcp::Json get_relations(
      const pcp::types::Requester& requester,
      const std::string& event_id,
      const std::string& room_id,
      const pcp::streams::PaginationConfig& pagin_config,
      bool recurse,
      bool include_original_event,
      const std::optional<std::string>& relation_type = std::nullopt,
      const std::optional<std::string>& event_type = std::nullopt);

  // Редактирует все события, связанные с event_id указанными типами связей
  // (или всеми связями при наличии "*" в relation_types).
  void redact_events_related_to(
      const pcp::types::Requester& requester,
      const std::string& event_id,
      const pcp::events::EventBase& initial_redaction_event,
      const std::vector<std::string>& relation_types,
      const pcp::api::RoomVersion& room_version);

  // Возвращает m.reference-связи для списка event_ids с фильтрацией ignored_users.
  [[nodiscard]] std::unordered_map<std::string,
                                   std::vector<pcp::storage::main::RelatedEvent>>
  get_references_for_events(
      const std::vector<std::string>& event_ids,
      const std::unordered_set<std::string>& ignored_users = {});

  // Вычисляет вложенные агрегации (threads, references, replace) для списка FilteredEvent.
  [[nodiscard]] BundledAggregationsMap get_bundled_aggregations(
      const std::vector<pcp::events::FilteredEvent>& filtered_events,
      const std::string& user_id);

  // Возвращает пагинированный список корневых событий веток комнаты (/threads).
  [[nodiscard]] pcp::Json get_threads(
      const pcp::types::Requester& requester,
      const std::string& room_id,
      ThreadsListInclude include,
      std::int64_t limit = 5,
      const std::optional<pcp::storage::main::ThreadsNextBatch>& from_token =
          std::nullopt);

  // Позволяет подключить межобработчиковые хуки после конструирования графа.
  void set_get_event_hook(GetFilteredEventForUserFn fn) { get_event_ = std::move(fn); }
  void set_create_and_send_nonmember_event_hook(
      CreateAndSendNonmemberEventFn fn) {
    create_and_send_nonmember_event_ = std::move(fn);
  }

 private:
  [[nodiscard]] std::optional<pcp::events::FilteredEvent> fetch_event_for_user(
      const pcp::types::UserID& user,
      const std::string& room_id,
      const std::string& event_id);

  [[nodiscard]] std::unordered_map<std::string, ThreadAggregation>
  get_threads_for_events(
      const std::unordered_map<std::string, pcp::events::EventPtr>& events_by_id,
      const std::unordered_map<std::string, std::string>& relations_by_id,
      const std::string& user_id,
      const std::unordered_set<std::string>& ignored_users);

  [[nodiscard]] std::string format_stream_token(
      const pcp::types::StreamToken& token) const;

  const pcp::VisibilityStorage& visibility_storage() const;
  pcp::events::EventClientSerializer& event_serializer();

  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  pcp::api::BaseAuth* auth_ = nullptr;
  pcp::util::Clock* clock_ = nullptr;
  pcp::events::EventClientSerializer* external_event_serializer_ = nullptr;
  const pcp::VisibilityStorage* external_visibility_storage_ = nullptr;
  GetFilteredEventForUserFn get_event_;
  CreateAndSendNonmemberEventFn create_and_send_nonmember_event_;

  std::unique_ptr<pcp::VisibilityStorage> owned_visibility_storage_;
  std::unique_ptr<pcp::events::EventSerializerStoreInterface>
      owned_serializer_store_;
  std::unique_ptr<pcp::events::EventSerializerAuthInterface>
      owned_serializer_auth_;
  std::unique_ptr<pcp::events::EventClientSerializer> owned_event_serializer_;
};

// ============================================================================
// Часть 2: SearchHandler (synapse/handlers/search.py)
// ============================================================================

// Обработчик полнотекстового поиска по событиям комнат (/search).
class SearchHandler {
 public:
  // Опциональный хук получения контекста событий вокруг заданного event_id
  // (если не задан, используется встроенная SQL-реализация поверх DataStore).
  using GetEventsAroundFn = std::function<SearchEventsAround(
      const std::string& room_id,
      const std::string& event_id,
      std::int64_t before_limit,
      std::int64_t after_limit)>;

  // Опциональный хук получения текущего StreamToken (EventSources::get_current_token).
  using GetCurrentTokenFn = std::function<pcp::types::StreamToken()>;

  struct Dependencies {
    const pcp::config::HomeServerConfig* config = nullptr;
    std::shared_ptr<pcp::storage::main::DataStore> store;
    std::shared_ptr<pcp::storage::controllers::StorageControllers>
        storage_controllers;
    pcp::api::BaseAuth* auth = nullptr;
    pcp::util::Clock* clock = nullptr;
    pcp::events::EventClientSerializer* event_serializer = nullptr;
    RelationsHandler* relations_handler = nullptr;
    const pcp::streams::EventSources* event_sources = nullptr;
    const pcp::VisibilityStorage* visibility_storage = nullptr;
    GetEventsAroundFn get_events_around;
    GetCurrentTokenFn get_current_token;
    pcp::HomeServer* hs = nullptr;
  };

  explicit SearchHandler(Dependencies deps);
  ~SearchHandler();

  SearchHandler(const SearchHandler&) = delete;
  SearchHandler& operator=(const SearchHandler&) = delete;

  // Возвращает цепочку предшествующих room_id для обновлённой комнаты (predecessor).
  [[nodiscard]] std::vector<std::string> get_old_rooms_from_upgraded_room(
      const std::string& room_id);

  // Выполняет полнотекстовый поиск по событиям комнат для пользователя.
  [[nodiscard]] pcp::Json search(
      const pcp::types::Requester& requester,
      const pcp::Json& content,
      const std::optional<std::string>& batch = std::nullopt);

  void set_relations_handler(RelationsHandler* handler) {
    relations_handler_ = handler;
  }
  void set_get_events_around_hook(GetEventsAroundFn fn) {
    get_events_around_ = std::move(fn);
  }

 private:
  struct InternalSearchResult {
    std::int64_t count = 0;
    std::unordered_map<std::string, double> rank_map;
    std::vector<pcp::events::FilteredEvent> allowed_events;
    std::map<std::string, pcp::Json> room_groups;
    std::set<std::string> highlights;
  };

  struct EventContextData {
    std::vector<pcp::events::FilteredEvent> events_before;
    std::vector<pcp::events::FilteredEvent> events_after;
    std::string start;
    std::string end;
    std::optional<pcp::Json> profile_info;
  };

  [[nodiscard]] pcp::Json search_impl(
      const pcp::types::Requester& requester,
      const std::optional<std::string>& batch_group,
      const std::optional<std::string>& batch_group_key,
      const std::optional<std::string>& batch_token,
      const std::string& search_term,
      const std::vector<std::string>& keys,
      const pcp::Json& filter_dict,
      const std::string& order_by,
      bool include_state,
      const std::vector<std::string>& group_keys,
      bool has_event_context,
      std::optional<std::int64_t> before_limit,
      std::optional<std::int64_t> after_limit,
      bool include_profile);

  [[nodiscard]] std::pair<InternalSearchResult, std::map<std::string, pcp::Json>>
  search_by_rank(const pcp::types::UserID& user,
                 const std::vector<std::string>& room_ids,
                 const std::string& search_term,
                 const std::vector<std::string>& keys,
                 const pcp::api::Filter& search_filter);

  [[nodiscard]] std::pair<InternalSearchResult, std::optional<std::string>>
  search_by_recent(const pcp::types::UserID& user,
                   const std::vector<std::string>& room_ids,
                   const std::string& search_term,
                   const std::vector<std::string>& keys,
                   const pcp::api::Filter& search_filter,
                   const std::optional<std::string>& batch_group,
                   const std::optional<std::string>& batch_group_key,
                   const std::optional<std::string>& batch_token);

  [[nodiscard]] std::unordered_map<std::string, EventContextData>
  calculate_event_contexts(
      const pcp::types::UserID& user,
      const std::vector<pcp::events::FilteredEvent>& allowed_events,
      std::int64_t before_limit,
      std::int64_t after_limit,
      bool include_profile);

  [[nodiscard]] std::vector<pcp::events::EventPtr> apply_search_filter(
      const pcp::api::Filter& search_filter,
      const std::vector<pcp::events::EventPtr>& events) const;

  [[nodiscard]] SearchEventsAround fetch_events_around(
      const std::string& room_id,
      const std::string& event_id,
      std::int64_t before_limit,
      std::int64_t after_limit);

  [[nodiscard]] std::string format_stream_token(
      const pcp::types::StreamToken& token) const;

  const pcp::VisibilityStorage& visibility_storage() const;
  pcp::events::EventClientSerializer& event_serializer();

  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  pcp::api::BaseAuth* auth_ = nullptr;
  pcp::util::Clock* clock_ = nullptr;
  pcp::events::EventClientSerializer* external_event_serializer_ = nullptr;
  RelationsHandler* relations_handler_ = nullptr;
  const pcp::streams::EventSources* event_sources_ = nullptr;
  const pcp::VisibilityStorage* external_visibility_storage_ = nullptr;
  GetEventsAroundFn get_events_around_;
  GetCurrentTokenFn get_current_token_;

  std::unique_ptr<pcp::api::FilteringStoreInterface> owned_filtering_store_;
  std::unique_ptr<pcp::VisibilityStorage> owned_visibility_storage_;
  std::unique_ptr<pcp::events::EventSerializerStoreInterface>
      owned_serializer_store_;
  std::unique_ptr<pcp::events::EventSerializerAuthInterface>
      owned_serializer_auth_;
  std::unique_ptr<pcp::events::EventClientSerializer> owned_event_serializer_;
};

// ============================================================================
// Часть 3: ThreadSubscriptionsHandler (synapse/handlers/thread_subscriptions.py)
// ============================================================================

// Обработчик подписок пользователей на ветки (MSC4306 / MSC4308).
class ThreadSubscriptionsHandler {
 public:
  struct Dependencies {
    std::shared_ptr<pcp::storage::main::DataStore> store;
    std::shared_ptr<pcp::storage::controllers::StorageControllers>
        storage_controllers;
    pcp::api::BaseAuth* auth = nullptr;
    pcp::Notifier* notifier = nullptr;
    const pcp::VisibilityStorage* visibility_storage = nullptr;
    GetFilteredEventForUserFn get_event;
    pcp::HomeServer* hs = nullptr;
  };

  explicit ThreadSubscriptionsHandler(Dependencies deps);
  ~ThreadSubscriptionsHandler();

  ThreadSubscriptionsHandler(const ThreadSubscriptionsHandler&) = delete;
  ThreadSubscriptionsHandler& operator=(const ThreadSubscriptionsHandler&) =
      delete;

  // Возвращает активную подписку пользователя на ветку (или nullopt, если не задана).
  [[nodiscard]] std::optional<pcp::storage::main::ThreadSubscription>
  get_thread_subscription_settings(const pcp::types::UserID& user_id,
                                   const std::string& room_id,
                                   const std::string& thread_root_event_id);

  // Подписывает пользователя на ветку (вручную или автоматически по automatic_event_id).
  // Возвращает stream_id обновления или nullopt, если изменений не потребовалось.
  [[nodiscard]] std::optional<std::int64_t> subscribe_user_to_thread(
      const pcp::types::UserID& user_id,
      const std::string& room_id,
      const std::string& thread_root_event_id,
      const std::optional<std::string>& automatic_event_id = std::nullopt);

  // Отписывает пользователя от ветки; возвращает stream_id обновления или nullopt.
  [[nodiscard]] std::optional<std::int64_t> unsubscribe_user_from_thread(
      const pcp::types::UserID& user_id,
      const std::string& room_id,
      const std::string& thread_root_event_id);

  void set_get_event_hook(GetFilteredEventForUserFn fn) { get_event_ = std::move(fn); }

 private:
  [[nodiscard]] std::optional<pcp::events::FilteredEvent> fetch_event_for_user(
      const pcp::types::UserID& user_id,
      const std::string& room_id,
      const std::string& event_id);

  const pcp::VisibilityStorage& visibility_storage() const;

  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  pcp::api::BaseAuth* auth_ = nullptr;
  pcp::Notifier* notifier_ = nullptr;
  const pcp::VisibilityStorage* external_visibility_storage_ = nullptr;
  GetFilteredEventForUserFn get_event_;

  std::unique_ptr<pcp::VisibilityStorage> owned_visibility_storage_;
};

}  // namespace pcp::handlers
