#pragma once

// Клиентские REST-сервлеты синхронизации и фильтров PCP Server:
// - SyncRestServlet (`/_matrix/client/(r0|v3|unstable)/sync`)
// - SlidingSyncRestServlet (`/_matrix/client/unstable/org.matrix.simplified_msc3575/sync`,
//                           `/_matrix/client/unstable/org.matrix.msc3575/sync`)
// - InitialSyncRestServlet (`/_matrix/client/(api/v1|r0|v3|unstable)/initialSync`)
// - GetFilterRestServlet (`/_matrix/client/(r0|v3|unstable)/user/{userId}/filter/{filterId}`)
// - CreateFilterRestServlet (`/_matrix/client/(r0|v3|unstable)/user/{userId}/filter`)
//
// Полный перевод synapse/rest/client/sync.py (1342 строки),
// synapse/rest/client/initial_sync.py, synapse/rest/client/filter.py и
// set_timeline_upper_limit из synapse/rest/client/_base.py
// (Matrix Synapse v1.167.1) в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/presence.hpp"
#include "pcp/events/utils.hpp"
#include "pcp/http/server.hpp"
#include "pcp/http/servlet.hpp"
#include "pcp/types/sliding_sync.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/caches/lrucache.hpp"

#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace pcp {
class HomeServer;
}  // namespace pcp

namespace pcp::api {
class BaseAuth;
class FilterCollection;
class Filtering;
class FilteringStoreInterface;
class Ratelimiter;
class RatelimitStoreInterface;
}  // namespace pcp::api

namespace pcp::events {
class EventClientSerializer;
}  // namespace pcp::events

namespace pcp::handlers {
struct ArchivedSyncResult;
class BasePresenceHandler;
class InitialSyncHandler;
struct InvitedSyncResult;
struct JoinedSyncResult;
struct KnockedSyncResult;
class SlidingSyncHandler;
struct SyncConfig;
class SyncHandler;
struct SyncResult;
}  // namespace pcp::handlers

namespace pcp::module_api {
class ModuleApiCallbacks;
}  // namespace pcp::module_api

namespace pcp::server_notices {
class WorkerServerNoticesSender;
}  // namespace pcp::server_notices

namespace pcp::storage::main {
class DataStore;
}  // namespace pcp::storage::main

namespace pcp::util {
class Clock;
}  // namespace pcp::util

namespace pcp::rest::client {

// Ограничивает верхний предел `room.timeline.limit` в JSON-фильтре значением
// `filter_timeline_limit` (перевод set_timeline_upper_limit из _base.py).
// Отрицательное значение `filter_timeline_limit` отключает ограничение.
void set_timeline_upper_limit(pcp::Json& filter_json,
                              std::int64_t filter_timeline_limit);

// ============================================================================
// SyncRestServlet (перевод synapse/rest/client/sync.py: SyncRestServlet)
// ============================================================================

class SyncRestServlet final : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Sync requests";

  // Допустимые значения query-параметра `set_presence`.
  [[nodiscard]] static const std::vector<std::string>& allowed_presence();

  explicit SyncRestServlet(pcp::HomeServer& hs);
  ~SyncRestServlet() override;

  SyncRestServlet(const SyncRestServlet&) = delete;
  SyncRestServlet& operator=(const SyncRestServlet&) = delete;

  [[nodiscard]] std::vector<pcp::http::CompiledRoutePattern> patterns()
      const override;
  [[nodiscard]] std::string servlet_name() const override {
    return "SyncRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }
  [[nodiscard]] bool is_cancellable(
      std::string_view method) const noexcept override {
    return method == "GET";
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

  // Сериализация полного ответа /sync (SyncRestServlet.encode_response).
  [[nodiscard]] pcp::Json encode_response(
      std::int64_t time_now,
      const pcp::handlers::SyncConfig& sync_config,
      const pcp::handlers::SyncResult& sync_result,
      const pcp::types::Requester& requester,
      const pcp::api::FilterCollection& filter) const;

  // Сериализация блока presence (SyncRestServlet.encode_presence).
  [[nodiscard]] static pcp::Json encode_presence(
      const std::vector<pcp::api::UserPresenceState>& events,
      std::int64_t time_now);

  // Сериализация списков комнат по категориям членства.
  [[nodiscard]] pcp::Json encode_joined(
      const pcp::handlers::SyncConfig& sync_config,
      const std::vector<pcp::handlers::JoinedSyncResult>& rooms,
      std::int64_t time_now,
      const pcp::events::SerializeEventConfig& serialize_options) const;

  [[nodiscard]] pcp::Json encode_invited(
      const std::vector<pcp::handlers::InvitedSyncResult>& rooms,
      std::int64_t time_now,
      const pcp::events::SerializeEventConfig& serialize_options) const;

  [[nodiscard]] pcp::Json encode_knocked(
      const std::vector<pcp::handlers::KnockedSyncResult>& rooms,
      std::int64_t time_now,
      const pcp::events::SerializeEventConfig& serialize_options) const;

  [[nodiscard]] pcp::Json encode_archived(
      const pcp::handlers::SyncConfig& sync_config,
      const std::vector<pcp::handlers::ArchivedSyncResult>& rooms,
      std::int64_t time_now,
      const pcp::events::SerializeEventConfig& serialize_options) const;

  // Сериализация одной комнаты (joined или archived / leave).
  [[nodiscard]] pcp::Json encode_room(
      const pcp::handlers::SyncConfig& sync_config,
      const pcp::handlers::JoinedSyncResult& room,
      std::int64_t time_now,
      const pcp::events::SerializeEventConfig& serialize_options) const;

  [[nodiscard]] pcp::Json encode_room(
      const pcp::handlers::SyncConfig& sync_config,
      const pcp::handlers::ArchivedSyncResult& room,
      std::int64_t time_now,
      const pcp::events::SerializeEventConfig& serialize_options) const;

 private:
  pcp::HomeServer& hs_;
  std::string server_name_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::handlers::SyncHandler> sync_handler_;
  pcp::util::Clock& clock_;
  std::shared_ptr<pcp::api::Filtering> filtering_;
  std::shared_ptr<pcp::handlers::BasePresenceHandler> presence_handler_;
  std::shared_ptr<pcp::server_notices::WorkerServerNoticesSender>
      server_notices_sender_;
  std::shared_ptr<pcp::events::EventClientSerializer> event_serializer_;

  bool msc2654_enabled_ = false;
  bool msc3773_enabled_ = false;
  bool msc3874_enabled_ = false;
  bool include_profile_updates_in_sync_ = false;
  std::int64_t filter_timeline_limit_ = 100;

  std::unique_ptr<pcp::api::FilteringStoreInterface> filtering_store_adapter_;
  std::unique_ptr<pcp::util::caches::LruCache<std::string, bool>>
      json_filter_cache_;

  // Адаптер и колбэки должны разрушаться после presence_per_user_limiter_.
  std::shared_ptr<pcp::api::RatelimitStoreInterface> ratelimit_store_adapter_;
  std::shared_ptr<pcp::module_api::ModuleApiCallbacks> module_api_callbacks_;
  std::unique_ptr<pcp::api::Ratelimiter> presence_per_user_limiter_;
};

// ============================================================================
// SlidingSyncRestServlet (перевод synapse/rest/client/sync.py: SlidingSyncRestServlet)
// ============================================================================

class SlidingSyncRestServlet final : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Sync requests";

  explicit SlidingSyncRestServlet(pcp::HomeServer& hs);
  ~SlidingSyncRestServlet() override;

  SlidingSyncRestServlet(const SlidingSyncRestServlet&) = delete;
  SlidingSyncRestServlet& operator=(const SlidingSyncRestServlet&) = delete;

  [[nodiscard]] std::vector<pcp::http::CompiledRoutePattern> patterns()
      const override;
  [[nodiscard]] std::string servlet_name() const override {
    return "SlidingSyncRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }
  [[nodiscard]] bool is_cancellable(
      std::string_view method) const noexcept override {
    return method == "POST";
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

  // Сериализация полного ответа Sliding Sync (MSC3575 / MSC4186).
  [[nodiscard]] pcp::Json encode_response(
      const pcp::types::Requester& requester,
      const pcp::types::SlidingSyncResult& sliding_sync_result) const;

  [[nodiscard]] pcp::Json encode_lists(
      const std::map<std::string,
                     pcp::types::SlidingSyncResult::SlidingWindowList>& lists)
      const;

  [[nodiscard]] pcp::Json encode_rooms(
      const pcp::types::Requester& requester,
      const std::map<std::string, pcp::types::SlidingSyncResult::RoomResult>&
          rooms) const;

  [[nodiscard]] pcp::Json encode_extensions(
      const pcp::types::Requester& requester,
      const pcp::types::SlidingSyncResult::Extensions& extensions,
      const std::map<std::string, pcp::types::SlidingSyncResult::RoomResult>&
          ref_rooms_results) const;

  [[nodiscard]] static pcp::Json serialise_thread_subscriptions(
      const pcp::types::SlidingSyncResult::Extensions::
          ThreadSubscriptionsExtension& thread_subscriptions);

 private:
  [[nodiscard]] static pcp::Json serialise_profiles(
      const pcp::types::SlidingSyncResult::Extensions::ProfilesExtension&
          profiles);

  [[nodiscard]] pcp::Json serialise_sticky_events(
      const pcp::types::Requester& requester,
      const pcp::types::SlidingSyncResult::Extensions::StickyEventsExtension&
          sticky_events,
      const std::map<std::string, pcp::types::SlidingSyncResult::RoomResult>&
          ref_rooms_results) const;

  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::handlers::SlidingSyncHandler> sliding_sync_handler_;
};

// ============================================================================
// InitialSyncRestServlet (перевод synapse/rest/client/initial_sync.py)
// ============================================================================

class InitialSyncRestServlet final : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Sync requests";

  explicit InitialSyncRestServlet(pcp::HomeServer& hs);
  ~InitialSyncRestServlet() override;

  InitialSyncRestServlet(const InitialSyncRestServlet&) = delete;
  InitialSyncRestServlet& operator=(const InitialSyncRestServlet&) = delete;

  [[nodiscard]] std::vector<pcp::http::CompiledRoutePattern> patterns()
      const override;
  [[nodiscard]] std::string servlet_name() const override {
    return "InitialSyncRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::InitialSyncHandler> initial_sync_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// ============================================================================
// GetFilterRestServlet и CreateFilterRestServlet (synapse/rest/client/filter.py)
// ============================================================================

class GetFilterRestServlet final : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Encryption requests";

  explicit GetFilterRestServlet(pcp::HomeServer& hs);
  ~GetFilterRestServlet() override;

  GetFilterRestServlet(const GetFilterRestServlet&) = delete;
  GetFilterRestServlet& operator=(const GetFilterRestServlet&) = delete;

  [[nodiscard]] std::vector<pcp::http::CompiledRoutePattern> patterns()
      const override;
  [[nodiscard]] std::string servlet_name() const override {
    return "GetFilterRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::api::Filtering> filtering_;
};

class CreateFilterRestServlet final : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Encryption requests";

  explicit CreateFilterRestServlet(pcp::HomeServer& hs);
  ~CreateFilterRestServlet() override;

  CreateFilterRestServlet(const CreateFilterRestServlet&) = delete;
  CreateFilterRestServlet& operator=(const CreateFilterRestServlet&) = delete;

  [[nodiscard]] std::vector<pcp::http::CompiledRoutePattern> patterns()
      const override;
  [[nodiscard]] std::string servlet_name() const override {
    return "CreateFilterRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::api::Filtering> filtering_;
};

// ============================================================================
// Функции регистрации сервлетов синхронизации и фильтров
// ============================================================================

// Регистрирует все сервлеты этого модуля (sync, sliding sync, initialSync, filter).
void register_sync_servlets(pcp::HomeServer& hs,
                            pcp::http::JsonResource& http_server);

// Раздельная регистрация по исходным модулям Synapse.
void register_initial_sync_servlets(pcp::HomeServer& hs,
                                    pcp::http::JsonResource& http_server);
void register_filter_servlets(pcp::HomeServer& hs,
                              pcp::http::JsonResource& http_server);

namespace sync {
void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server);
}  // namespace sync

namespace initial_sync {
void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server);
}  // namespace initial_sync

namespace filter {
void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server);
}  // namespace filter

}  // namespace pcp::rest::client
