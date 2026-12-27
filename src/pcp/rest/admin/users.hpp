#pragma once

// Административные REST-сервлеты управления пользователями, устройствами,
// проверкой доступности имени пользователя, жалобами на пользователей,
// версией сервера и базовыми хелперами Admin API PCP Server.
//
// Полный перевод на C++23 модулей Matrix Synapse v1.167.1:
// - synapse/rest/admin/_base.py
// - synapse/rest/admin/__init__.py (VersionServlet)
// - synapse/rest/admin/users.py
// - synapse/rest/admin/devices.py
// - synapse/rest/admin/username_available.py
// - synapse/rest/admin/user_reports.py

#include "pcp/pch.hpp"

#include "pcp/api/auth.hpp"
#include "pcp/http/server.hpp"
#include "pcp/http/servlet.hpp"
#include "pcp/http/site.hpp"
#include "pcp/types/types.hpp"

#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// Предварительные объявления подсистем HomeServer (для минимального времени компиляции).
namespace pcp {
class HomeServer;
}  // namespace pcp

namespace pcp::handlers {
class AccountValidityHandler;
class AdminHandler;
class AuthHandler;
class DeactivateAccountHandler;
class DeviceHandler;
class ProfileHandler;
class RegistrationHandler;
class SetPasswordHandler;
}  // namespace pcp::handlers

namespace pcp::module_api {
class AccountValidityModuleApiCallbacks;
}  // namespace pcp::module_api

namespace pcp::push {
class PusherPool;
}  // namespace pcp::push

namespace pcp::storage::main {
class DataStore;
}  // namespace pcp::storage::main

namespace pcp::util {
class Clock;
}  // namespace pcp::util

namespace pcp::rest::admin {

// ============================================================================
// Базовые хелперы Admin API (перевод synapse/rest/admin/_base.py)
// ============================================================================

// Формирует список скомпилированных шаблонов маршрутов Admin API
// (`^/_synapse/admin/<version><path_regex>`) с сохранением именованных групп Python `(?P<name>...)`.
[[nodiscard]] std::vector<pcp::http::CompiledRoutePattern> admin_patterns(
    std::string_view path_regex,
    std::string_view version = "v1");

// Преобразует pcp::api::AuthRequester в pcp::types::Requester.
[[nodiscard]] pcp::types::Requester to_types_requester(
    const pcp::api::AuthRequester& auth_requester);

// Преобразует pcp::types::Requester в pcp::api::AuthRequester.
[[nodiscard]] pcp::api::AuthRequester to_auth_requester(
    const pcp::types::Requester& requester);

// Аутентифицирует входящий HTTP-запрос через BaseAuth, фиксирует requester в SynapseRequest
// и возвращает пару (pcp::types::Requester, pcp::api::AuthRequester).
[[nodiscard]] std::pair<pcp::types::Requester, pcp::api::AuthRequester>
authenticate_requester(pcp::api::BaseAuth& auth,
                       pcp::http::SynapseRequest& request,
                       bool allow_guest = false);

// Проверяет, что указанный пользователь является администратором сервера;
// иначе выбрасывает pcp::api::AuthError(403, "You are not a server admin").
void assert_user_is_admin(pcp::api::BaseAuth& auth,
                          const pcp::api::AuthRequester& requester);

void assert_user_is_admin(pcp::api::BaseAuth& auth,
                          const pcp::types::Requester& requester);

// Аутентифицирует инициатора запроса и проверяет его права администратора сервера.
// Возвращает аутентифицированного pcp::types::Requester.
pcp::types::Requester assert_requester_is_admin(
    pcp::api::BaseAuth& auth,
    pcp::http::SynapseRequest& request);

// ============================================================================
// VersionServlet (synapse/rest/admin/__init__.py)
// ============================================================================

// GET /_synapse/admin/v1/server_version
class VersionServlet final : public pcp::http::RestServlet {
 public:
  explicit VersionServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "VersionServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::Json res_;
};

// ============================================================================
// Сервлеты управления пользователями (synapse/rest/admin/users.py)
// ============================================================================

// GET /_synapse/admin/v2/users
class UsersRestServletV2 : public pcp::http::RestServlet {
 public:
  explicit UsersRestServletV2(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "UsersRestServletV2";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 protected:
  [[nodiscard]] virtual std::optional<bool> parse_parameter_deactivated(
      const pcp::http::SynapseRequest& request) const;

  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::AdminHandler> admin_handler_;
  bool msc3866_enabled_ = false;
  bool auth_delegation_enabled_ = false;
};

// GET /_synapse/admin/v3/users
class UsersRestServletV3 final : public UsersRestServletV2 {
 public:
  explicit UsersRestServletV3(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "UsersRestServletV3";
  }

 protected:
  [[nodiscard]] std::optional<bool> parse_parameter_deactivated(
      const pcp::http::SynapseRequest& request) const override;
};

// GET /_synapse/admin/v2/users/{user_id}
class UserRestServletV2Get : public pcp::http::RestServlet {
 public:
  explicit UserRestServletV2Get(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "UserRestServletV2Get";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 protected:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::AdminHandler> admin_handler_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::handlers::AuthHandler> auth_handler_;
  std::shared_ptr<pcp::handlers::ProfileHandler> profile_handler_;
  std::shared_ptr<pcp::handlers::SetPasswordHandler> set_password_handler_;
  std::shared_ptr<pcp::handlers::DeactivateAccountHandler>
      deactivate_account_handler_;
  std::shared_ptr<pcp::handlers::RegistrationHandler> registration_handler_;
  std::shared_ptr<pcp::push::PusherPool> pusher_pool_;
  bool msc3866_enabled_ = false;
  std::vector<std::string> all_user_types_;
  bool auth_delegation_enabled_ = false;
};

// GET, PUT /_synapse/admin/v2/users/{user_id}
class UserRestServletV2 final : public UserRestServletV2Get {
 public:
  explicit UserRestServletV2(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "UserRestServletV2";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "PUT"};
  }

  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;
};

// GET, POST /_synapse/admin/v1/register (регистрация по shared secret с HMAC-SHA1 и nonce)
class UserRegisterServlet final : public pcp::http::RestServlet {
 public:
  static constexpr std::int64_t NONCE_TIMEOUT = 60;

  explicit UserRegisterServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "UserRegisterServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "POST"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  void clear_old_nonces_locked(std::int64_t now_sec);
  [[nodiscard]] pcp::Json create_registration_details(
      const std::string& user_id,
      const pcp::Json& params,
      bool should_issue_refresh_token) const;

  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::handlers::AuthHandler> auth_handler_;
  std::shared_ptr<pcp::handlers::RegistrationHandler> registration_handler_;
  pcp::util::Clock& clock_;
  std::vector<std::string> all_user_types_;
  mutable std::mutex nonces_mutex_;
  std::map<std::string, std::int64_t> nonces_;
};

// GET /_synapse/admin/v1/whois/{user_id} и /_matrix/client/(r0|v3|v1|unstable)/admin/whois/{user_id}
class WhoisRestServlet final : public pcp::http::RestServlet {
 public:
  explicit WhoisRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "WhoisRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::AdminHandler> admin_handler_;
};

// POST /_synapse/admin/v1/deactivate/{target_user_id}
class DeactivateAccountRestServlet final : public pcp::http::RestServlet {
 public:
  explicit DeactivateAccountRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "DeactivateAccountRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::handlers::DeactivateAccountHandler>
      deactivate_account_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// PUT /_synapse/admin/v1/suspend/{target_user_id}
class SuspendAccountRestServlet final : public pcp::http::RestServlet {
 public:
  struct PutBody {
    bool suspend = false;

    [[nodiscard]] static PutBody from_json(const pcp::Json& j);
  };

  explicit SuspendAccountRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "SuspendAccountRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"PUT"};
  }

  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// POST /_synapse/admin/v1/account_validity/validity
class AccountValidityRenewServlet final : public pcp::http::RestServlet {
 public:
  explicit AccountValidityRenewServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "AccountValidityRenewServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::AccountValidityHandler>
      account_validity_handler_;
  pcp::module_api::AccountValidityModuleApiCallbacks*
      account_validity_module_callbacks_ = nullptr;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// POST /_synapse/admin/v1/reset_password/{target_user_id}
class ResetPasswordRestServlet final : public pcp::http::RestServlet {
 public:
  explicit ResetPasswordRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "ResetPasswordRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::AuthHandler> auth_handler_;
  std::shared_ptr<pcp::handlers::SetPasswordHandler> set_password_handler_;
};

// GET /_synapse/admin/v1/search_users/{target_user_id}
class SearchUsersRestServlet final : public pcp::http::RestServlet {
 public:
  explicit SearchUsersRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "SearchUsersRestServlet";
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

// GET, PUT /_synapse/admin/v1/users/{user_id}/admin
class UserAdminServlet final : public pcp::http::RestServlet {
 public:
  explicit UserAdminServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "UserAdminServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "PUT"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// GET /_synapse/admin/v1/users/{user_id}/joined_rooms
class UserJoinedRoomsRestServlet final : public pcp::http::RestServlet {
 public:
  explicit UserJoinedRoomsRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "UserJoinedRoomsRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// GET /_synapse/admin/v1/users/{user_id}/memberships
class UserMembershipsRestServlet final : public pcp::http::RestServlet {
 public:
  explicit UserMembershipsRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "UserMembershipsRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// GET /_synapse/admin/v1/users/{user_id}/pushers
class PushersRestServlet final : public pcp::http::RestServlet {
 public:
  explicit PushersRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "PushersRestServlet";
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

// POST /_synapse/admin/v1/users/{user_id}/login
class UserTokenRestServlet final : public pcp::http::RestServlet {
 public:
  explicit UserTokenRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "UserTokenRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::AuthHandler> auth_handler_;
  std::shared_ptr<pcp::handlers::AdminHandler> admin_handler_;
};

// POST, DELETE /_synapse/admin/v1/users/{user_id}/shadow_ban
class ShadowBanRestServlet final : public pcp::http::RestServlet {
 public:
  explicit ShadowBanRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "ShadowBanRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST", "DELETE"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_DELETE(
      pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// GET, POST, DELETE /_synapse/admin/v1/users/{user_id}/override_ratelimit
class RateLimitRestServlet final : public pcp::http::RestServlet {
 public:
  explicit RateLimitRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "RateLimitRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "POST", "DELETE"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_DELETE(
      pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// GET /_synapse/admin/v1/users/{user_id}/accountdata
class AccountDataRestServlet final : public pcp::http::RestServlet {
 public:
  explicit AccountDataRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "AccountDataRestServlet";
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

// POST /_synapse/admin/v1/users/{user_id}/_allow_cross_signing_replacement_without_uia
class UserReplaceMasterCrossSigningKeyRestServlet final
    : public pcp::http::RestServlet {
 public:
  static constexpr std::int64_t REPLACEMENT_PERIOD_MS = 10LL * 60LL * 1000LL;

  explicit UserReplaceMasterCrossSigningKeyRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "UserReplaceMasterCrossSigningKeyRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// GET /_synapse/admin/v1/auth_providers/{provider}/users/{external_id}
class UserByExternalId final : public pcp::http::RestServlet {
 public:
  explicit UserByExternalId(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "UserByExternalId";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// GET /_synapse/admin/v1/threepid/{medium}/users/{address}
class UserByThreePid final : public pcp::http::RestServlet {
 public:
  explicit UserByThreePid(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "UserByThreePid";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// POST /_synapse/admin/v1/user/{user_id}/redact
class RedactUser final : public pcp::http::RestServlet {
 public:
  struct PostBody {
    std::vector<std::string> rooms;
    std::optional<std::string> reason;
    std::optional<std::int64_t> limit;
    std::optional<bool> use_admin;
    std::optional<std::int64_t> before_ts;
    std::optional<std::int64_t> after_ts;

    [[nodiscard]] static PostBody from_json(const pcp::Json& j);
  };

  explicit RedactUser(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "RedactUser";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::handlers::AdminHandler> admin_handler_;
};

// GET /_synapse/admin/v1/user/redact_status/{redact_id}
class RedactUserStatus final : public pcp::http::RestServlet {
 public:
  explicit RedactUserStatus(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "RedactUserStatus";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::AdminHandler> admin_handler_;
};

// GET /_synapse/admin/v1/users/{user_id}/sent_invite_count
class UserInvitesCount final : public pcp::http::RestServlet {
 public:
  explicit UserInvitesCount(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "UserInvitesCount";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// GET /_synapse/admin/v1/users/{user_id}/cumulative_joined_room_count
class UserJoinedRoomCount final : public pcp::http::RestServlet {
 public:
  explicit UserJoinedRoomCount(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "UserJoinedRoomCount";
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
// Сервлеты управления устройствами (synapse/rest/admin/devices.py)
// ============================================================================

// GET, PUT, DELETE /_synapse/admin/v2/users/{user_id}/devices/{device_id}
class DeviceRestServlet final : public pcp::http::RestServlet {
 public:
  explicit DeviceRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "DeviceRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "PUT", "DELETE"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_DELETE(
      pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::DeviceHandler> device_handler_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// GET, POST /_synapse/admin/v2/users/{user_id}/devices
class DevicesRestServlet final : public pcp::http::RestServlet {
 public:
  explicit DevicesRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "DevicesRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "POST"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::DeviceHandler> device_worker_handler_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// POST /_synapse/admin/v2/users/{user_id}/delete_devices
class DeleteDevicesRestServlet final : public pcp::http::RestServlet {
 public:
  explicit DeleteDevicesRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "DeleteDevicesRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::DeviceHandler> device_handler_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// ============================================================================
// Сервлет проверки доступности имени (synapse/rest/admin/username_available.py)
// ============================================================================

// GET /_synapse/admin/v1/username_available
class UsernameAvailableRestServlet final : public pcp::http::RestServlet {
 public:
  explicit UsernameAvailableRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "UsernameAvailableRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::RegistrationHandler> registration_handler_;
};

// ============================================================================
// Сервлеты жалоб на пользователей (synapse/rest/admin/user_reports.py)
// ============================================================================

// GET /_synapse/admin/v1/user_reports
class UserReportsRestServlet final : public pcp::http::RestServlet {
 public:
  explicit UserReportsRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "UserReportsRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// GET, DELETE /_synapse/admin/v1/user_reports/{report_id}
class UserReportDetailRestServlet final : public pcp::http::RestServlet {
 public:
  explicit UserReportDetailRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "UserReportDetailRestServlet";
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
// Регистрация сервлетов подсистемы users/devices/reports
// ============================================================================

void register_users_servlets(pcp::HomeServer& hs,
                             pcp::http::HttpServer& http_server);

void register_users_servlets(pcp::HomeServer& hs,
                             pcp::http::JsonResource& http_server);

namespace users {

// Регистрирует сервлеты раздела users/devices/username_available/user_reports/version.
void register_servlets(pcp::HomeServer& hs,
                       pcp::http::HttpServer& http_server);

void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server);

}  // namespace users

}  // namespace pcp::rest::admin
