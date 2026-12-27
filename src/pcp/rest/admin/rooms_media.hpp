#pragma once

// Административные REST-сервлеты управления комнатами, событиями, жалобами
// на события, медиафайлами и очисткой истории/кэша медиа PCP Server.
//
// Полный перевод на C++23 модулей Matrix Synapse v1.167.1:
// - synapse/rest/admin/__init__.py (PurgeHistoryRestServlet, PurgeHistoryStatusRestServlet)
// - synapse/rest/admin/rooms.py (все 15 сервлетов + AdminRoomHierarchy)
// - synapse/rest/admin/events.py (EventRestServlet)
// - synapse/rest/admin/event_reports.py (EventReportsRestServlet, EventReportDetailRestServlet)
// - synapse/rest/admin/media.py (все 13 сервлетов + register_servlets_for_media_repo)

#include "pcp/pch.hpp"

#include "pcp/http/server.hpp"
#include "pcp/http/servlet.hpp"
#include "pcp/http/site.hpp"
#include "pcp/rest/admin/users.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace pcp {
class HomeServer;
}  // namespace pcp

namespace pcp::api {
class BaseAuth;
}  // namespace pcp::api

namespace pcp::http {
class SynapseRequest;
}  // namespace pcp::http

namespace pcp::media {
class MediaRepository;
}  // namespace pcp::media

namespace pcp::module_api {
class ModuleApiCallbacks;
}  // namespace pcp::module_api

namespace pcp::storage::controllers {
class StorageControllers;
}  // namespace pcp::storage::controllers

namespace pcp::storage::main {
class DataStore;
}  // namespace pcp::storage::main

namespace pcp::events {
class EventClientSerializer;
}  // namespace pcp::events

namespace pcp::handlers {
class AdminHandler;
class EventCreationHandler;
class PaginationHandler;
class RoomContextHandler;
class RoomMemberHandler;
class RoomShutdownHandler;
class RoomSummaryHandler;
class TimestampLookupHandler;
}  // namespace pcp::handlers

namespace pcp::util {
class Clock;
}  // namespace pcp::util

namespace pcp::rest::admin {

// ============================================================================
// Очистка истории комнат (synapse/rest/admin/__init__.py)
// ============================================================================

// POST /_synapse/admin/v1/purge_history/(?P<room_id>[^/]*)(/(?P<event_id>[^/]*))?$
class PurgeHistoryRestServlet final : public pcp::http::RestServlet {
 public:
  explicit PurgeHistoryRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "PurgeHistoryRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::PaginationHandler> pagination_handler_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// GET /_synapse/admin/v1/purge_history_status/(?P<purge_id>[^/]*)$
class PurgeHistoryStatusRestServlet final : public pcp::http::RestServlet {
 public:
  explicit PurgeHistoryStatusRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "PurgeHistoryStatusRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::PaginationHandler> pagination_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// ============================================================================
// Управление комнатами (synapse/rest/admin/rooms.py)
// ============================================================================

// GET /_synapse/admin/v1/rooms/(?P<room_id>[^/]*)/hierarchy$
class AdminRoomHierarchy final : public pcp::http::RestServlet {
 public:
  explicit AdminRoomHierarchy(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "AdminRoomHierarchy";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::RoomSummaryHandler> room_summary_handler_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
};

// DELETE /_synapse/admin/v2/rooms/(?P<room_id>[^/]*)$
class RoomRestV2Servlet final : public pcp::http::RestServlet {
 public:
  explicit RoomRestV2Servlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "RoomRestV2Servlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"DELETE"};
  }

  pcp::http::ServletResult on_DELETE(
      pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::handlers::PaginationHandler> pagination_handler_;
  std::shared_ptr<pcp::module_api::ModuleApiCallbacks> module_api_callbacks_;
};

// GET /_synapse/admin/v2/rooms/(?P<room_id>[^/]*)/delete_status$
class DeleteRoomStatusByRoomIdRestServlet final
    : public pcp::http::RestServlet {
 public:
  explicit DeleteRoomStatusByRoomIdRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "DeleteRoomStatusByRoomIdRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::PaginationHandler> pagination_handler_;
};

// GET /_synapse/admin/v2/rooms/delete_status/(?P<delete_id>[^/]*)$
class DeleteRoomStatusByDeleteIdRestServlet final
    : public pcp::http::RestServlet {
 public:
  explicit DeleteRoomStatusByDeleteIdRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "DeleteRoomStatusByDeleteIdRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::PaginationHandler> pagination_handler_;
};

// GET /_synapse/admin/v1/rooms$
class ListRoomRestServlet final : public pcp::http::RestServlet {
 public:
  explicit ListRoomRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "ListRoomRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::AdminHandler> admin_handler_;
};

// GET, DELETE /_synapse/admin/v1/rooms/(?P<room_id>[^/]*)$
class RoomRestServlet final : public pcp::http::RestServlet {
 public:
  explicit RoomRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "RoomRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "DELETE"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_DELETE(
      pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::handlers::RoomShutdownHandler> room_shutdown_handler_;
  std::shared_ptr<pcp::handlers::PaginationHandler> pagination_handler_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  std::shared_ptr<pcp::util::Clock> clock_;
};

// GET /_synapse/admin/v1/rooms/(?P<room_id>[^/]*)/members$
class RoomMembersRestServlet final : public pcp::http::RestServlet {
 public:
  explicit RoomMembersRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "RoomMembersRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// GET /_synapse/admin/v1/rooms/(?P<room_id>[^/]*)/state$
class RoomStateRestServlet final : public pcp::http::RestServlet {
 public:
  explicit RoomStateRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "RoomStateRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  std::shared_ptr<pcp::util::Clock> clock_;
  std::shared_ptr<pcp::events::EventClientSerializer> event_serializer_;
};

// POST /_synapse/admin/v1/join/(?P<room_identifier>[^/]*)$
class JoinRoomAliasServlet final : public pcp::http::ResolveRoomIdMixin,
                                   public pcp::http::RestServlet {
 public:
  explicit JoinRoomAliasServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "JoinRoomAliasServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::AdminHandler> admin_handler_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  std::shared_ptr<pcp::handlers::RoomMemberHandler> room_member_handler_;
};

// POST /_synapse/admin/v1/rooms/(?P<room_identifier>[^/]*)/make_room_admin$
class MakeRoomAdminRestServlet final : public pcp::http::ResolveRoomIdMixin,
                                       public pcp::http::RestServlet {
 public:
  explicit MakeRoomAdminRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "MakeRoomAdminRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  std::shared_ptr<pcp::handlers::EventCreationHandler> event_creation_handler_;
  std::shared_ptr<pcp::handlers::RoomMemberHandler> room_member_handler_;
};

// GET, DELETE /_synapse/admin/v1/rooms/(?P<room_identifier>[^/]*)/forward_extremities$
class ForwardExtremitiesRestServlet final
    : public pcp::http::ResolveRoomIdMixin,
      public pcp::http::RestServlet {
 public:
  explicit ForwardExtremitiesRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "ForwardExtremitiesRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "DELETE"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_DELETE(
      pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// GET /_synapse/admin/v1/rooms/(?P<room_id>[^/]*)/context/(?P<event_id>[^/]*)$
class RoomEventContextServlet final : public pcp::http::RestServlet {
 public:
  explicit RoomEventContextServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "RoomEventContextServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::util::Clock> clock_;
  std::shared_ptr<pcp::handlers::RoomContextHandler> room_context_handler_;
  std::shared_ptr<pcp::events::EventClientSerializer> event_serializer_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// GET, PUT /_synapse/admin/v1/rooms/(?P<room_id>[^/]*)/block$
class BlockRoomRestServlet final : public pcp::http::RestServlet {
 public:
  explicit BlockRoomRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "BlockRoomRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "PUT"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// GET /_synapse/admin/v1/rooms/(?P<room_id>[^/]*)/messages$
class RoomMessagesRestServlet final : public pcp::http::RestServlet {
 public:
  explicit RoomMessagesRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "RoomMessagesRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::util::Clock> clock_;
  std::shared_ptr<pcp::handlers::PaginationHandler> pagination_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::events::EventClientSerializer> event_serializer_;
};

// GET /_synapse/admin/v1/rooms/(?P<room_id>[^/]*)/timestamp_to_event$
class RoomTimestampToEventRestServlet final : public pcp::http::RestServlet {
 public:
  explicit RoomTimestampToEventRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "RoomTimestampToEventRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::handlers::TimestampLookupHandler>
      timestamp_lookup_handler_;
};

// ============================================================================
// Получение отдельного события (synapse/rest/admin/events.py)
// ============================================================================

// GET /_synapse/admin/v1/fetch_event/(?P<event_id>[^/]*)$
class EventRestServlet final : public pcp::http::RestServlet {
 public:
  explicit EventRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "EventRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::util::Clock> clock_;
  std::shared_ptr<pcp::events::EventClientSerializer> event_serializer_;
};

// ============================================================================
// Жалобы на события (synapse/rest/admin/event_reports.py)
// ============================================================================

// GET /_synapse/admin/v1/event_reports$
class EventReportsRestServlet final : public pcp::http::RestServlet {
 public:
  explicit EventReportsRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "EventReportsRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// GET, DELETE /_synapse/admin/v1/event_reports/(?P<report_id>[^/]*)$
class EventReportDetailRestServlet final : public pcp::http::RestServlet {
 public:
  explicit EventReportDetailRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "EventReportDetailRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "DELETE"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_DELETE(
      pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// ============================================================================
// Управление медиафайлами и карантином (synapse/rest/admin/media.py)
// ============================================================================

// GET /_synapse/admin/v1/media/(?P<server_name>[^/]*)/(?P<media_id>[^/]*)$
class QueryMediaById final : public pcp::http::RestServlet {
 public:
  explicit QueryMediaById(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "QueryMediaById";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::media::MediaRepository> media_repository_;
};

// POST /_synapse/admin/v1/room/(?P<room_id>[^/]*)/media/quarantine$
// POST /_synapse/admin/v1/quarantine_media/(?P<room_id>[^/]*)$
class QuarantineMediaInRoom final : public pcp::http::RestServlet {
 public:
  explicit QuarantineMediaInRoom(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "QuarantineMediaInRoom";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// POST /_synapse/admin/v1/user/(?P<user_id>[^/]*)/media/quarantine$
class QuarantineMediaByUser final : public pcp::http::RestServlet {
 public:
  explicit QuarantineMediaByUser(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "QuarantineMediaByUser";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// POST /_synapse/admin/v1/media/quarantine/(?P<server_name>[^/]*)/(?P<media_id>[^/]*)$
class QuarantineMediaByID final : public pcp::http::RestServlet {
 public:
  explicit QuarantineMediaByID(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "QuarantineMediaByID";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// POST /_synapse/admin/v1/media/unquarantine/(?P<server_name>[^/]*)/(?P<media_id>[^/]*)$
class UnquarantineMediaByID final : public pcp::http::RestServlet {
 public:
  explicit UnquarantineMediaByID(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "UnquarantineMediaByID";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// GET /_synapse/admin/v1/media/quarantine_changes$
class ListQuarantineChanges final : public pcp::http::RestServlet {
 public:
  explicit ListQuarantineChanges(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "ListQuarantineChanges";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// POST /_synapse/admin/v1/media/protect/(?P<media_id>[^/]*)$
class ProtectMediaByID final : public pcp::http::RestServlet {
 public:
  explicit ProtectMediaByID(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "ProtectMediaByID";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// POST /_synapse/admin/v1/media/unprotect/(?P<media_id>[^/]*)$
class UnprotectMediaByID final : public pcp::http::RestServlet {
 public:
  explicit UnprotectMediaByID(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "UnprotectMediaByID";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// GET /_synapse/admin/v1/room/(?P<room_id>[^/]*)/media$
class ListMediaInRoom final : public pcp::http::RestServlet {
 public:
  explicit ListMediaInRoom(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "ListMediaInRoom";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// POST /_synapse/admin/v1/purge_media_cache$
class PurgeMediaCacheRestServlet final : public pcp::http::RestServlet {
 public:
  explicit PurgeMediaCacheRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "PurgeMediaCacheRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::media::MediaRepository> media_repository_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// DELETE /_synapse/admin/v1/media/(?P<server_name>[^/]*)/(?P<media_id>[^/]*)$
class DeleteMediaByID final : public pcp::http::RestServlet {
 public:
  explicit DeleteMediaByID(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "DeleteMediaByID";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"DELETE"};
  }

  pcp::http::ServletResult on_DELETE(
      pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::media::MediaRepository> media_repository_;
};

// POST /_synapse/admin/v1/media/delete$
// POST /_synapse/admin/v1/media/(?P<server_name>[^/]*)/delete$
class DeleteMediaByDateSize final : public pcp::http::RestServlet {
 public:
  explicit DeleteMediaByDateSize(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "DeleteMediaByDateSize";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::media::MediaRepository> media_repository_;
};

// GET, DELETE /_synapse/admin/v1/users/(?P<user_id>[^/]*)/media$
class UserMediaRestServlet final : public pcp::http::RestServlet {
 public:
  explicit UserMediaRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "UserMediaRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "DELETE"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_DELETE(
      pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::media::MediaRepository> media_repository_;
};

// ============================================================================
// Регистрация сервлетов подсистемы rooms/events/reports/media
// ============================================================================

// Регистрирует медиа-специфичные Admin API (перевод register_servlets_for_media_repo).
void register_servlets_for_media_repo(pcp::HomeServer& hs,
                                      pcp::http::HttpServer& http_server);

void register_servlets_for_media_repo(pcp::HomeServer& hs,
                                      pcp::http::JsonResource& http_server);

// Регистрирует все сервлеты rooms/events/event_reports/media.
void register_rooms_media_servlets(pcp::HomeServer& hs,
                                   pcp::http::HttpServer& http_server);

void register_rooms_media_servlets(pcp::HomeServer& hs,
                                   pcp::http::JsonResource& http_server);

namespace rooms_media {

void register_servlets(pcp::HomeServer& hs,
                       pcp::http::HttpServer& http_server);

void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server);

}  // namespace rooms_media

}  // namespace pcp::rest::admin
