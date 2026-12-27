#pragma once

// Клиентские REST-сервлеты аутентификации, регистрации, учётных записей, версий,
// возможностей сервера, 3PID, срока действия аккаунтов, политики паролей,
// OAuth-метаданных и OpenID (PCP Server).
//
// Полный перевод на C++23 модулей Matrix Synapse v1.167.1:
// - synapse/rest/client/_base.py
// - synapse/rest/client/versions.py + rust/src/handlers/versions.rs
// - synapse/rest/client/capabilities.py
// - synapse/rest/client/login.py (+ synapse/rest/well_known.py:WellKnownBuilder)
// - synapse/rest/client/logout.py
// - synapse/rest/client/register.py
// - synapse/rest/client/account.py
// - synapse/rest/client/account_validity.py
// - synapse/rest/client/auth.py
// - synapse/rest/client/auth_metadata.py
// - synapse/rest/client/password_policy.py
// - synapse/rest/client/tokenrefresh.py
// - synapse/rest/client/login_token_request.py
// - synapse/rest/client/openid.py

#include "pcp/pch.hpp"

#include "pcp/api/auth.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/ratelimiting.hpp"
#include "pcp/api/urls.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/handlers/auth.hpp"
#include "pcp/handlers/external_auth.hpp"
#include "pcp/handlers/identity_email.hpp"
#include "pcp/handlers/register_account.hpp"
#include "pcp/handlers/sso.hpp"
#include "pcp/http/server.hpp"
#include "pcp/http/servlet.hpp"
#include "pcp/http/site.hpp"
#include "pcp/push/pushers.hpp"
#include "pcp/util/ratelimitutils.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace pcp {
class HomeServer;
}  // namespace pcp

namespace pcp::handlers {
class DeviceHandler;
}  // namespace pcp::handlers

namespace pcp::module_api {
class SpamCheckerModuleApiCallbacks;
}  // namespace pcp::module_api

namespace pcp::storage::main {
class DataStore;
}  // namespace pcp::storage::main

namespace pcp::util {
class Clock;
class MacaroonGenerator;
}  // namespace pcp::util

namespace pcp::rest::client {

// ============================================================================
// Базовые утилиты клиентского REST API (synapse/rest/client/_base.py)
// ============================================================================

// Формирует список скомпилированных маршрутов Client-Server API с поддержкой
// именованных групп захвата Python `(?P<name>...)` (перевод client_patterns).
// `path_regex` не должен начинаться с '^'.
[[nodiscard]] std::vector<pcp::http::CompiledRoutePattern> client_patterns(
    std::string_view path_regex,
    const std::vector<std::string_view>& releases = {"r0", "v3"},
    bool unstable = true,
    bool v1 = false);

// Ограничивает максимальный лимит timeline-запроса в JSON-фильтре
// (перевод set_timeline_upper_limit из _base.py).
// При filter_timeline_limit < 0 ограничение не применяется.
void set_timeline_upper_limit(pcp::Json& filter_json,
                              std::int64_t filter_timeline_limit);

// Обёртка обработчика UIAA (перевод декоратора @interactive_auth_handler из _base.py):
// перехватывает InteractiveAuthIncompleteError и возвращает HTTP 401 с телом result.
template <typename Fn>
[[nodiscard]] pcp::http::ServletResult interactive_auth_handler(Fn&& fn) {
  try {
    return std::forward<Fn>(fn)();
  } catch (const pcp::api::InteractiveAuthIncompleteError& e) {
    return std::make_pair(pcp::api::HttpStatus::UNAUTHORIZED, e.result);
  }
}

// Проверяет, разрешён ли 3PID (email / msisdn) правилами allowed_local_3pids
// и зарегистрированными модулями PasswordAuthProvider (перевод check_3pid_allowed).
[[nodiscard]] bool check_3pid_allowed(HomeServer& hs,
                                      const std::string& medium,
                                      const std::string& address,
                                      bool registration = false);

// Проверяет валидность next_link (запрет схемы file: и проверка
// next_link_domain_whitelist). При нарушении бросает SynapseError(400, INVALID_PARAM).
void assert_valid_next_link(const HomeServer& hs, std::string_view next_link);

// Вычисляет допустимые потоки UIAA для регистрации пользователей
// (перевод _calculate_registration_flows из register.py).
[[nodiscard]] std::vector<std::vector<std::string>> calculate_registration_flows(
    const pcp::config::HomeServerConfig& config,
    const pcp::handlers::AuthHandler& auth_handler);

// Загружает и регистрирует включённые обработчики SSO (CAS, SAML, OIDC) в SsoHandler
// (перевод _load_sso_handlers из login.py).
void load_sso_handlers(HomeServer& hs);

// ============================================================================
// Построитель /.well-known/matrix/client (synapse/rest/well_known.py)
// ============================================================================

class WellKnownBuilder {
 public:
  explicit WellKnownBuilder(const HomeServer& hs);
  explicit WellKnownBuilder(const pcp::config::HomeServerConfig& config);

  // Возвращает содержимое .well-known/matrix/client либо std::nullopt,
  // если serve_client_wellknown отключён.
  [[nodiscard]] std::optional<pcp::Json> get_well_known() const;

 private:
  const pcp::config::HomeServerConfig* config_ = nullptr;
};

// ============================================================================
// 1. Версии протокола и экспериментальные флаги (versions.py + versions.rs)
// ============================================================================

class VersionsRestServlet final : public pcp::http::RestServlet {
 public:
  explicit VersionsRestServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "VersionsRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  [[nodiscard]] pcp::Json build_versions_response(
      const std::optional<std::string>& user_id) const;

  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// ============================================================================
// 2. Возможности сервера (capabilities.py)
// ============================================================================

class CapabilitiesRestServlet final : public pcp::http::RestServlet {
 public:
  explicit CapabilitiesRestServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "CapabilitiesRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::AuthHandler> auth_handler_;
};

// ============================================================================
// 3. Вход, обновление токена, SSO-перенаправления и CAS-билеты (login.py)
// ============================================================================

class LoginRestServlet final : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view CAS_TYPE = "m.login.cas";
  static constexpr std::string_view SSO_TYPE = "m.login.sso";
  static constexpr std::string_view TOKEN_TYPE = "m.login.token";
  static constexpr std::string_view JWT_TYPE = "org.matrix.login.jwt";
  static constexpr std::string_view APPSERVICE_TYPE = "m.login.application_service";
  static constexpr std::string_view REFRESH_TOKEN_PARAM = "refresh_token";

  explicit LoginRestServlet(HomeServer& hs);
  ~LoginRestServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "LoginRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "POST"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  [[nodiscard]] pcp::Json do_appservice_login(
      const pcp::Json& login_submission,
      const pcp::config::ApplicationService& appservice,
      bool should_issue_refresh_token,
      const pcp::http::RequestInfo& request_info);

  [[nodiscard]] pcp::Json do_other_login(
      const pcp::Json& login_submission,
      bool should_issue_refresh_token,
      const pcp::http::RequestInfo& request_info);

  [[nodiscard]] pcp::Json do_token_login(
      const pcp::Json& login_submission,
      bool should_issue_refresh_token,
      const pcp::http::RequestInfo& request_info);

  [[nodiscard]] pcp::Json do_jwt_login(
      const pcp::Json& login_submission,
      bool should_issue_refresh_token,
      const pcp::http::RequestInfo& request_info);

  [[nodiscard]] pcp::Json complete_login(
      std::string user_id,
      const pcp::Json& login_submission,
      const pcp::handlers::LoginCallback& callback,
      bool create_non_existent_users,
      const std::optional<std::string>& default_display_name,
      bool ratelimit,
      const std::optional<std::string>& auth_provider_id,
      bool should_issue_refresh_token,
      const std::optional<std::string>& auth_provider_session_id,
      bool should_check_deactivated_or_locked,
      const pcp::http::RequestInfo& request_info);

  HomeServer* hs_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> main_store_;
  bool jwt_enabled_ = false;
  bool saml2_enabled_ = false;
  bool cas_enabled_ = false;
  bool oidc_enabled_ = false;
  bool refresh_tokens_enabled_ = false;
  bool require_approval_ = false;
  bool get_login_token_enabled_ = false;

  std::shared_ptr<pcp::api::BaseAuth> auth_;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::handlers::AuthHandler> auth_handler_;
  std::shared_ptr<pcp::handlers::RegistrationHandler> registration_handler_;
  std::shared_ptr<pcp::handlers::SsoHandler> sso_handler_;
  pcp::module_api::SpamCheckerModuleApiCallbacks* spam_checker_ = nullptr;
  std::shared_ptr<pcp::handlers::AccountValidityHandler> account_validity_handler_;

  WellKnownBuilder well_known_builder_;
  std::unique_ptr<pcp::handlers::AuthRatelimitStoreAdapter> ratelimit_store_;
  std::unique_ptr<pcp::api::Ratelimiter> address_ratelimiter_;
  std::unique_ptr<pcp::api::Ratelimiter> account_ratelimiter_;
};

class RefreshTokenServlet final : public pcp::http::RestServlet {
 public:
  explicit RefreshTokenServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "RefreshTokenServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::AuthHandler> auth_handler_;
  pcp::util::Clock* clock_ = nullptr;
};

class SsoRedirectServlet final : public pcp::http::RestServlet {
 public:
  explicit SsoRedirectServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "SsoRedirectServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::SsoHandler> sso_handler_;
  std::string public_baseurl_;
};

class CasTicketServlet final : public pcp::http::RestServlet {
 public:
  explicit CasTicketServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "CasTicketServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::CasHandler> cas_handler_;
};

// ============================================================================
// 4. Выход из сессии и отзыв всех сессий (logout.py)
// ============================================================================

class LogoutRestServlet final : public pcp::http::RestServlet {
 public:
  explicit LogoutRestServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "LogoutRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::AuthHandler> auth_handler_;
  std::shared_ptr<pcp::handlers::DeviceHandler> device_handler_;
};

class LogoutAllRestServlet final : public pcp::http::RestServlet {
 public:
  explicit LogoutAllRestServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "LogoutAllRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::AuthHandler> auth_handler_;
  std::shared_ptr<pcp::handlers::DeviceHandler> device_handler_;
};

// ============================================================================
// 5. Регистрация, 3PID-токены регистрации, доступность имени (register.py)
// ============================================================================

class EmailRegisterRequestTokenRestServlet final : public pcp::http::RestServlet {
 public:
  explicit EmailRegisterRequestTokenRestServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "EmailRegisterRequestTokenRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  HomeServer* hs_ = nullptr;
  std::string server_name_;
  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::shared_ptr<pcp::handlers::IdentityHandler> identity_handler_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  bool registration_enabled_ = false;
  std::unique_ptr<pcp::push::Mailer> registration_mailer_;
  std::unique_ptr<pcp::push::Mailer> already_in_use_mailer_;
};

class MsisdnRegisterRequestTokenRestServlet final : public pcp::http::RestServlet {
 public:
  explicit MsisdnRegisterRequestTokenRestServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "MsisdnRegisterRequestTokenRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  HomeServer* hs_ = nullptr;
  std::string server_name_;
  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::shared_ptr<pcp::handlers::IdentityHandler> identity_handler_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

class RegistrationSubmitTokenServlet final : public pcp::http::RestServlet {
 public:
  explicit RegistrationSubmitTokenServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "RegistrationSubmitTokenServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  const pcp::config::HomeServerConfig* config_ = nullptr;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::optional<pcp::config::LoadedTemplate> failure_email_template_;
};

class UsernameAvailabilityRestServlet final : public pcp::http::RestServlet {
 public:
  explicit UsernameAvailabilityRestServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "UsernameAvailabilityRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::string server_name_;
  std::shared_ptr<pcp::handlers::RegistrationHandler> registration_handler_;
  std::unique_ptr<pcp::util::FederationRateLimiter> ratelimiter_;
  bool inhibit_user_in_use_error_ = false;
};

class RegistrationTokenValidityRestServlet final : public pcp::http::RestServlet {
 public:
  explicit RegistrationTokenValidityRestServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "RegistrationTokenValidityRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::unique_ptr<pcp::handlers::AuthRatelimitStoreAdapter> ratelimit_store_;
  std::unique_ptr<pcp::api::Ratelimiter> ratelimiter_;
};

class RegisterRestServlet final : public pcp::http::RestServlet {
 public:
  explicit RegisterRestServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "RegisterRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  [[nodiscard]] pcp::Json do_appservice_registration(
      const std::string& username,
      const std::string& as_token,
      const pcp::Json& body,
      bool should_issue_refresh_token);

  [[nodiscard]] pcp::Json create_registration_details(
      const std::string& user_id,
      const pcp::Json& params,
      bool is_appservice_ghost,
      bool should_issue_refresh_token);

  [[nodiscard]] std::pair<int, pcp::Json> do_guest_registration(
      const pcp::Json& params,
      const std::optional<std::string>& address);

  HomeServer* hs_ = nullptr;
  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::handlers::AuthHandler> auth_handler_;
  std::shared_ptr<pcp::handlers::RegistrationHandler> registration_handler_;
  std::shared_ptr<pcp::api::Ratelimiter> ratelimiter_;
  std::shared_ptr<pcp::handlers::PasswordPolicyHandler> password_policy_handler_;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::handlers::PasswordAuthProvider> password_auth_provider_;

  bool registration_enabled_ = false;
  bool refresh_tokens_enabled_ = false;
  bool inhibit_user_in_use_error_ = false;
  bool require_approval_ = false;
  std::vector<std::vector<std::string>> registration_flows_;
};

class RegisterAppServiceOnlyRestServlet final : public pcp::http::RestServlet {
 public:
  explicit RegisterAppServiceOnlyRestServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "RegisterAppServiceOnlyRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::RegistrationHandler> registration_handler_;
  std::shared_ptr<pcp::api::Ratelimiter> ratelimiter_;
};

// ============================================================================
// 6. Управление учётной записью, паролем, 3PID, whoami и статусом (account.py)
// ============================================================================

class EmailPasswordRequestTokenRestServlet final : public pcp::http::RestServlet {
 public:
  explicit EmailPasswordRequestTokenRestServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "EmailPasswordRequestTokenRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  HomeServer* hs_ = nullptr;
  std::string server_name_;
  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> datastore_;
  std::shared_ptr<pcp::handlers::IdentityHandler> identity_handler_;
  std::unique_ptr<pcp::push::Mailer> mailer_;
};

class PasswordRestServlet final : public pcp::http::RestServlet {
 public:
  explicit PasswordRestServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "PasswordRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::AuthHandler> auth_handler_;
  std::shared_ptr<pcp::storage::main::DataStore> datastore_;
  std::shared_ptr<pcp::handlers::PasswordPolicyHandler> password_policy_handler_;
  std::shared_ptr<pcp::handlers::SetPasswordHandler> set_password_handler_;
};

class DeactivateAccountRestServlet final : public pcp::http::RestServlet {
 public:
  explicit DeactivateAccountRestServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "DeactivateAccountRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::AuthHandler> auth_handler_;
  std::shared_ptr<pcp::handlers::DeactivateAccountHandler>
      deactivate_account_handler_;
};

class EmailThreepidRequestTokenRestServlet final : public pcp::http::RestServlet {
 public:
  explicit EmailThreepidRequestTokenRestServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "EmailThreepidRequestTokenRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  HomeServer* hs_ = nullptr;
  std::string server_name_;
  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::shared_ptr<pcp::handlers::IdentityHandler> identity_handler_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::unique_ptr<pcp::push::Mailer> mailer_;
};

class MsisdnThreepidRequestTokenRestServlet final : public pcp::http::RestServlet {
 public:
  explicit MsisdnThreepidRequestTokenRestServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "MsisdnThreepidRequestTokenRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  HomeServer* hs_ = nullptr;
  std::string server_name_;
  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::handlers::IdentityHandler> identity_handler_;
};

class AddThreepidEmailSubmitTokenServlet final : public pcp::http::RestServlet {
 public:
  explicit AddThreepidEmailSubmitTokenServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "AddThreepidEmailSubmitTokenServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  const pcp::config::HomeServerConfig* config_ = nullptr;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::optional<pcp::config::LoadedTemplate> failure_email_template_;
};

class AddThreepidMsisdnSubmitTokenServlet final : public pcp::http::RestServlet {
 public:
  explicit AddThreepidMsisdnSubmitTokenServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "AddThreepidMsisdnSubmitTokenServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::shared_ptr<pcp::handlers::IdentityHandler> identity_handler_;
};

class ThreepidRestServlet final : public pcp::http::RestServlet {
 public:
  explicit ThreepidRestServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "ThreepidRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "POST"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::shared_ptr<pcp::handlers::IdentityHandler> identity_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::AuthHandler> auth_handler_;
  std::shared_ptr<pcp::storage::main::DataStore> datastore_;
};

class ThreepidAddRestServlet final : public pcp::http::RestServlet {
 public:
  explicit ThreepidAddRestServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "ThreepidAddRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::shared_ptr<pcp::handlers::IdentityHandler> identity_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::AuthHandler> auth_handler_;
};

class ThreepidBindRestServlet final : public pcp::http::RestServlet {
 public:
  explicit ThreepidBindRestServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "ThreepidBindRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::IdentityHandler> identity_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

class ThreepidUnbindRestServlet final : public pcp::http::RestServlet {
 public:
  explicit ThreepidUnbindRestServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "ThreepidUnbindRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::IdentityHandler> identity_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

class ThreepidDeleteRestServlet final : public pcp::http::RestServlet {
 public:
  explicit ThreepidDeleteRestServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "ThreepidDeleteRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::AuthHandler> auth_handler_;
  std::shared_ptr<pcp::handlers::IdentityHandler> identity_handler_;
};

class WhoamiRestServlet final : public pcp::http::RestServlet {
 public:
  explicit WhoamiRestServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "WhoamiRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

class AccountStatusRestServlet final : public pcp::http::RestServlet {
 public:
  explicit AccountStatusRestServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "AccountStatusRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::AccountHandler> account_handler_;
};

// ============================================================================
// 7. Срок действия учётных записей (account_validity.py)
// ============================================================================

class AccountValidityRenewServlet final : public pcp::http::RestServlet {
 public:
  explicit AccountValidityRenewServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "AccountValidityRenewServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::AccountValidityHandler>
      account_activity_handler_;
  pcp::config::LoadedTemplate account_renewed_template_;
  pcp::config::LoadedTemplate account_previously_renewed_template_;
  pcp::config::LoadedTemplate invalid_token_template_;
};

class AccountValiditySendMailServlet final : public pcp::http::RestServlet {
 public:
  explicit AccountValiditySendMailServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "AccountValiditySendMailServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::AccountValidityHandler>
      account_activity_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// ============================================================================
// 8. Веб-fallback интерактивной аутентификации (auth.py)
// ============================================================================

class AuthRestServlet final : public pcp::http::RestServlet {
 public:
  explicit AuthRestServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "AuthRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "POST"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::AuthHandler> auth_handler_;
  pcp::config::LoadedTemplate recaptcha_template_;
  pcp::config::LoadedTemplate terms_template_;
  pcp::config::LoadedTemplate registration_token_template_;
  pcp::config::LoadedTemplate success_template_;
  bool msc4450_enabled_ = false;
};

// ============================================================================
// 9. Метаданные OAuth 2.0 / MAS (auth_metadata.py)
// ============================================================================

class AuthMetadataServlet final : public pcp::http::RestServlet {
 public:
  explicit AuthMetadataServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "AuthMetadataServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// ============================================================================
// 10. Политика сложности паролей (password_policy.py)
// ============================================================================

class PasswordPolicyServlet final : public pcp::http::RestServlet {
 public:
  explicit PasswordPolicyServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "PasswordPolicyServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::Json policy_;
  bool enabled_ = false;
};

// ============================================================================
// 11. Устаревший эндпоинт /tokenrefresh (tokenrefresh.py)
// ============================================================================

class TokenRefreshRestServlet final : public pcp::http::RestServlet {
 public:
  explicit TokenRefreshRestServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "TokenRefreshRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;
};

// ============================================================================
// 12. Выпуск токена входа из существующей сессии (login_token_request.py)
// ============================================================================

class LoginTokenRequestServlet final : public pcp::http::RestServlet {
 public:
  explicit LoginTokenRequestServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "LoginTokenRequestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::AuthHandler> auth_handler_;
  std::int64_t token_timeout_ms_ = 0;
  bool require_ui_auth_ = true;
  std::unique_ptr<pcp::handlers::AuthRatelimitStoreAdapter> ratelimit_store_;
  std::unique_ptr<pcp::api::Ratelimiter> ratelimiter_;
};

// ============================================================================
// 13. Выпуск OpenID-токенов (openid.py)
// ============================================================================

class IdTokenServlet final : public pcp::http::RestServlet {
 public:
  static constexpr std::int64_t EXPIRES_MS = 3600LL * 1000LL;

  explicit IdTokenServlet(HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "IdTokenServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  pcp::util::Clock* clock_ = nullptr;
  std::string server_name_;
};

// ============================================================================
// Регистрация всех сервлетов аутентификации и учётных записей на HTTP-сервере
// ============================================================================

// Регистрирует все 14 модулей клиентских REST-сервлетов аутентификации и
// учётных записей с соблюдением условий конфигурации (mas.enabled, worker_app,
// refreshable_access_token_lifetime, SSO/CAS, login_via_existing, MSC3720).
void register_auth_account_servlets(HomeServer& hs,
                                    pcp::http::JsonResource& http_server);

void register_auth_account_servlets(HomeServer& hs,
                                    pcp::http::HttpServer& http_server);

// Псевдоним стандартной точки входа модуля (как register_servlets в Synapse).
void register_servlets(HomeServer& hs, pcp::http::JsonResource& http_server);

}  // namespace pcp::rest::client
