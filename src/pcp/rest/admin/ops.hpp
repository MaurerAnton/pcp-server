#pragma once

// Административные REST-сервлеты федерации, фоновых обновлений, регистрационных
// токенов, планировщика задач, серверных объявлений/уведомлений, статистики и
// экспериментальных функций PCP Server.
//
// Полный перевод на C++23 модулей Matrix Synapse v1.167.1:
// - synapse/rest/admin/federation.py
// - synapse/rest/admin/background_updates.py
// - synapse/rest/admin/registration_tokens.py
// - synapse/rest/admin/scheduled_tasks.py
// - synapse/rest/admin/server_announcements.py
// - synapse/rest/admin/server_notice_servlet.py
// - synapse/rest/admin/statistics.py
// - synapse/rest/admin/experimental_features.py
// - synapse/rest/admin/__init__.py (register_servlets_for_client_rest_resource,
//   register_servlets)

#include "pcp/pch.hpp"

#include "pcp/api/auth.hpp"
#include "pcp/http/server.hpp"
#include "pcp/http/servlet.hpp"
#include "pcp/http/site.hpp"
#include "pcp/rest/admin/users.hpp"
#include "pcp/types/types.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp {
class HomeServer;
}  // namespace pcp

namespace pcp::federation {
class Authenticator;
}  // namespace pcp::federation

namespace pcp::handlers {
class AdminHandler;
class ServerAnnouncementsHandler;
}  // namespace pcp::handlers

namespace pcp::server_notices {
class ServerNoticesManager;
}  // namespace pcp::server_notices

namespace pcp::storage {
class DataStores;
}  // namespace pcp::storage

namespace pcp::storage::controllers {
class StorageControllers;
}  // namespace pcp::storage::controllers

namespace pcp::storage::main {
class DataStore;
}  // namespace pcp::storage::main

namespace pcp::util {
class Clock;
}  // namespace pcp::util

namespace pcp::rest::admin {

// Внутренний кэш идемпотентности HTTP PUT-транзакций (реализация в ops.cpp).
struct AdminTransactionCache;

// ============================================================================
// Сервлеты управления федерацией (synapse/rest/admin/federation.py)
// ============================================================================

// GET /_synapse/admin/v1/federation/destinations
class ListDestinationsRestServlet final : public pcp::http::RestServlet {
 public:
  explicit ListDestinationsRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "ListDestinationsRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// GET /_synapse/admin/v1/federation/destinations/(?P<destination>[^/]*)$
class DestinationRestServlet final : public pcp::http::RestServlet {
 public:
  explicit DestinationRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "DestinationRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// GET /_synapse/admin/v1/federation/destinations/(?P<destination>[^/]*)/rooms
class DestinationMembershipRestServlet final : public pcp::http::RestServlet {
 public:
  explicit DestinationMembershipRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "DestinationMembershipRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// POST /_synapse/admin/v1/federation/destinations/(?P<destination>[^/]+)/reset_connection
class DestinationResetConnectionRestServlet final
    : public pcp::http::RestServlet {
 public:
  explicit DestinationResetConnectionRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "DestinationResetConnectionRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::federation::Authenticator> authenticator_;
};

// ============================================================================
// Сервлеты фоновых обновлений БД (synapse/rest/admin/background_updates.py)
// ============================================================================

// GET, POST /_synapse/admin/v1/background_updates/enabled
class BackgroundUpdateEnabledRestServlet final : public pcp::http::RestServlet {
 public:
  explicit BackgroundUpdateEnabledRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "BackgroundUpdateEnabledRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "POST"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::DataStores> datastores_;
};

// GET /_synapse/admin/v1/background_updates/status
class BackgroundUpdateRestServlet final : public pcp::http::RestServlet {
 public:
  explicit BackgroundUpdateRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "BackgroundUpdateRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::DataStores> datastores_;
};

// POST /_synapse/admin/v1/background_updates/start_job
class BackgroundUpdateStartJobRestServlet final
    : public pcp::http::RestServlet {
 public:
  explicit BackgroundUpdateStartJobRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "BackgroundUpdateStartJobRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// ============================================================================
// Сервлеты регистрационных токенов (synapse/rest/admin/registration_tokens.py)
// ============================================================================

// GET /_synapse/admin/v1/registration_tokens
class ListRegistrationTokensRestServlet final : public pcp::http::RestServlet {
 public:
  explicit ListRegistrationTokensRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "ListRegistrationTokensRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// POST /_synapse/admin/v1/registration_tokens/new
class NewRegistrationTokenRestServlet final : public pcp::http::RestServlet {
 public:
  explicit NewRegistrationTokenRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "NewRegistrationTokenRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::util::Clock> clock_;
};

// GET, PUT, DELETE /_synapse/admin/v1/registration_tokens/(?P<token>[^/]*)$
class RegistrationTokenRestServlet final : public pcp::http::RestServlet {
 public:
  explicit RegistrationTokenRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "RegistrationTokenRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "PUT", "DELETE"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_DELETE(
      pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::util::Clock> clock_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// ============================================================================
// Сервлет планировщика задач (synapse/rest/admin/scheduled_tasks.py)
// ============================================================================

// GET /_synapse/admin/v1/scheduled_tasks
class ScheduledTasksRestServlet final : public pcp::http::RestServlet {
 public:
  explicit ScheduledTasksRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "ScheduledTasksRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// ============================================================================
// Сервлеты серверных объявлений (synapse/rest/admin/server_announcements.py)
// ============================================================================

// GET /_synapse/admin/v1/server_announcements
class ServerAnnouncementsRestServlet final : public pcp::http::RestServlet {
 public:
  explicit ServerAnnouncementsRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "ServerAnnouncementsRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// GET /_synapse/admin/v1/server_announcements/(?P<config_id>[^/]*)$
class ServerAnnouncementRestServlet final : public pcp::http::RestServlet {
 public:
  explicit ServerAnnouncementRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "ServerAnnouncementRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::ServerAnnouncementsHandler> handler_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// POST /_synapse/admin/v1/server_announcements/(?P<config_id>[^/]*)/send
// PUT  /_synapse/admin/v1/server_announcements/(?P<config_id>[^/]*)/send/(?P<txn_id>[^/]*)$
class SendServerAnnouncementRestServlet final : public pcp::http::RestServlet {
 public:
  explicit SendServerAnnouncementRestServlet(pcp::HomeServer& hs);
  ~SendServerAnnouncementRestServlet() override;

  [[nodiscard]] std::string servlet_name() const override {
    return "SendServerAnnouncementRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST", "PUT"};
  }

  void register_servlet(pcp::http::HttpServer& http_server) override;

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;

 private:
  [[nodiscard]] std::pair<int, pcp::Json> do_send(
      pcp::http::SynapseRequest& request,
      const pcp::types::Requester& requester,
      const std::string& config_id,
      const std::optional<std::string>& txn_id);

  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::ServerAnnouncementsHandler> handler_;
  std::shared_ptr<AdminTransactionCache> txns_;
};

// ============================================================================
// Сервлет системных уведомлений (synapse/rest/admin/server_notice_servlet.py)
// ============================================================================

// POST /_synapse/admin/v1/send_server_notice
// PUT  /_synapse/admin/v1/send_server_notice/(?P<txn_id>[^/]*)$
class SendServerNoticeServlet final : public pcp::http::RestServlet {
 public:
  explicit SendServerNoticeServlet(pcp::HomeServer& hs);
  ~SendServerNoticeServlet() override;

  [[nodiscard]] std::string servlet_name() const override {
    return "SendServerNoticeServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST", "PUT"};
  }

  void register_servlet(pcp::http::HttpServer& http_server) override;

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;

 private:
  [[nodiscard]] std::pair<int, pcp::Json> do_send(
      pcp::http::SynapseRequest& request,
      const pcp::types::Requester& requester,
      const std::optional<std::string>& txn_id);

  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::server_notices::ServerNoticesManager>
      server_notices_manager_;
  std::shared_ptr<pcp::handlers::AdminHandler> admin_handler_;
  std::shared_ptr<AdminTransactionCache> txns_;
};

// ============================================================================
// Сервлеты статистики (synapse/rest/admin/statistics.py)
// ============================================================================

// GET /_synapse/admin/v1/statistics/users/media
class UserMediaStatisticsRestServlet final : public pcp::http::RestServlet {
 public:
  explicit UserMediaStatisticsRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "UserMediaStatisticsRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// GET /_synapse/admin/v1/statistics/database/rooms
class LargestRoomsStatistics final : public pcp::http::RestServlet {
 public:
  explicit LargestRoomsStatistics(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "LargestRoomsStatistics";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
};

// ============================================================================
// Сервлет экспериментальных функций (synapse/rest/admin/experimental_features.py)
// ============================================================================

// GET, PUT /_synapse/admin/v1/experimental_features/(?P<user_id>[^/]*)$
class ExperimentalFeaturesRestServlet final : public pcp::http::RestServlet {
 public:
  explicit ExperimentalFeaturesRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "ExperimentalFeaturesRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "PUT"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// ============================================================================
// Регистрация сервлетов Module 3 (ops) и всех Admin API сервлетов
// ============================================================================

// Регистрирует сервлеты ops-подсистемы (federation, background_updates,
// registration_tokens, scheduled_tasks, server_announcements, server_notice,
// statistics, experimental_features).
void register_ops_servlets(pcp::HomeServer& hs,
                           pcp::http::HttpServer& http_server);

void register_ops_servlets(pcp::HomeServer& hs,
                           pcp::http::JsonResource& http_server);

namespace ops {

void register_servlets(pcp::HomeServer& hs,
                       pcp::http::HttpServer& http_server);

void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server);

}  // namespace ops

// Регистрирует только сервлеты, доступные также через клиентский REST-ресурс
// (перевод register_servlets_for_client_rest_resource из synapse/rest/admin/__init__.py).
void register_servlets_for_client_rest_resource(
    pcp::HomeServer& hs, pcp::http::HttpServer& http_server);

void register_servlets_for_client_rest_resource(
    pcp::HomeServer& hs, pcp::http::JsonResource& http_server);

// Регистрирует все административные сервлеты Synapse (перевод register_servlets
// из synapse/rest/admin/__init__.py).
void register_admin_servlets(pcp::HomeServer& hs,
                             pcp::http::HttpServer& http_server);

void register_admin_servlets(pcp::HomeServer& hs,
                             pcp::http::JsonResource& http_server);

// Модульная точка входа для регистрации всех сервлетов пакета synapse/rest/admin.
void register_servlets(pcp::HomeServer& hs,
                       pcp::http::HttpServer& http_server);

void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server);

}  // namespace pcp::rest::admin
