#pragma once

// Дополнительные REST-сервлеты PCP Server (Matrix Synapse v1.167.1):
// - /.well-known/matrix/{client,server,support} (synapse/rest/well_known.py + MSC1929)
// - /health (synapse/rest/health.py)
// - /_matrix/metrics и /_synapse/metrics (Prometheus exposition)
// - /_matrix/consent (synapse/rest/consent/consent_resource.py)
// - /_synapse/client/* (все 15 ресурсов: federation_whitelist,
//   media_upload_limit_exceeded, pick_idp, pick_username/{check,account_details},
//   new_user_consent, sso_register, password_reset/email/submit_token, unsubscribe,
//   oidc/{callback,backchannel_logout}, saml2/{metadata,authn_response}, cas/ticket,
//   rendezvous MSC4108)
// - /_synapse/mas/* (все 12 внутренних эндпоинтов Matrix Authentication Service:
//   query_user, provision_user, is_localpart_available, delete_user, reactivate_user,
//   set_displayname, unset_displayname, allow_cross_signing_reset, upsert_device,
//   delete_device, update_device_display_name, sync_devices)

#include "pcp/pch.hpp"

#include "pcp/api/auth.hpp"
#include "pcp/api/ratelimiting.hpp"
#include "pcp/config/base.hpp"
#include "pcp/http/server.hpp"
#include "pcp/http/servlet.hpp"
#include "pcp/http/site.hpp"
#include "pcp/util/async_helpers.hpp"
#include "pcp/util/runtime_helpers.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace pcp {
class HomeServer;
class Notifier;
}  // namespace pcp

namespace pcp::handlers {
class AuthHandler;
class CasHandler;
class DeactivateAccountHandler;
class DeviceHandler;
class IdentityHandler;
class OidcHandler;
class ProfileHandler;
class RegistrationHandler;
class SamlHandler;
class SsoHandler;
}  // namespace pcp::handlers

namespace pcp::metrics {
class MetricsResource;
}  // namespace pcp::metrics

namespace pcp::push {
class PusherPool;
}  // namespace pcp::push

namespace pcp::storage::main {
class DataStore;
}  // namespace pcp::storage::main

namespace pcp::util {
class Clock;
class MacaroonGenerator;
}  // namespace pcp::util

namespace pcp::rest {

// ============================================================================
// Часть 1: Well-Known (synapse/rest/well_known.py + /.well-known/matrix/support)
// ============================================================================

class WellKnownBuilder {
 public:
  explicit WellKnownBuilder(pcp::HomeServer& hs);

  // Формирует JSON для /.well-known/matrix/client (или std::nullopt, если отключено).
  [[nodiscard]] std::optional<pcp::Json> get_well_known() const;

  // Формирует JSON для /.well-known/matrix/server (или std::nullopt, если отключено).
  [[nodiscard]] std::optional<pcp::Json> get_server_well_known() const;

  // Формирует JSON для /.well-known/matrix/support (MSC1929 / Matrix 1.10)
  // на основе admin_contact (или std::nullopt, если контакт не настроен).
  [[nodiscard]] std::optional<pcp::Json> get_support_well_known() const;

 private:
  pcp::HomeServer* hs_ = nullptr;
};

// GET /.well-known/matrix/client
class ClientWellKnownResource final : public pcp::http::RestServlet {
 public:
  explicit ClientWellKnownResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "ClientWellKnownResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  WellKnownBuilder well_known_builder_;
};

// GET /.well-known/matrix/server
class ServerWellKnownResource final : public pcp::http::RestServlet {
 public:
  explicit ServerWellKnownResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "ServerWellKnownResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  bool serve_server_wellknown_ = false;
  std::string response_bytes_;
};

// GET /.well-known/matrix/support
class SupportWellKnownResource final : public pcp::http::RestServlet {
 public:
  explicit SupportWellKnownResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "SupportWellKnownResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  WellKnownBuilder well_known_builder_;
};

// ============================================================================
// Часть 2: Health и Prometheus Metrics (synapse/rest/health.py, metrics)
// ============================================================================

// GET /health
class HealthResource final : public pcp::http::RestServlet {
 public:
  HealthResource();

  [[nodiscard]] std::string servlet_name() const override {
    return "HealthResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
};

// GET /_matrix/metrics и GET /_synapse/metrics
class MetricsServlet final : public pcp::http::RestServlet {
 public:
  explicit MetricsServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "MetricsServlet";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::metrics::MetricsResource> metrics_resource_;
};

// ============================================================================
// Часть 3: Согласие с политикой конфиденциальности (/_matrix/consent)
// (перевод synapse/rest/consent/consent_resource.py)
// ============================================================================

class ConsentResource final : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view TEMPLATE_LANGUAGE = "en";

  explicit ConsentResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "ConsentResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "POST"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

  // Вычисляет и сверяет HMAC-SHA256(form_secret, userid) за постоянное время.
  void check_hash(std::string_view userid, std::string_view userhmac) const;

 private:
  void render_template(pcp::http::SynapseRequest& request,
                       const std::string& template_name,
                       const pcp::Json& context) const;

  pcp::HomeServer* hs_ = nullptr;
  std::string hostname_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::handlers::RegistrationHandler> registration_handler_;
  std::string default_consent_version_;
  std::string hmac_secret_;
  pcp::util::TemplateRenderer template_renderer_;
};

// ============================================================================
// Часть 4: Клиентские эндпоинты Synapse (/_synapse/client/*)
// ============================================================================

// GET /_synapse/client/v1/config/federation_whitelist
class FederationWhitelistResource final : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view PATH =
      "/_synapse/client/v1/config/federation_whitelist";

  explicit FederationWhitelistResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "FederationWhitelistResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer* hs_ = nullptr;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// GET /_synapse/client/media_upload_limit_exceeded
class MediaUploadLimitExceededResource final : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view PATH =
      "/_synapse/client/media_upload_limit_exceeded";

  explicit MediaUploadLimitExceededResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "MediaUploadLimitExceededResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::config::LoadedTemplate template_;
};

// GET /_synapse/client/pick_idp
class PickIdpResource final : public pcp::http::RestServlet {
 public:
  explicit PickIdpResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "PickIdpResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer* hs_ = nullptr;
  std::shared_ptr<pcp::handlers::SsoHandler> sso_handler_;
  std::string server_name_;
  std::string public_baseurl_;
};

// GET /_synapse/client/pick_username/check
class AvailabilityCheckResource final : public pcp::http::RestServlet {
 public:
  explicit AvailabilityCheckResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "AvailabilityCheckResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::SsoHandler> sso_handler_;
};

// GET, POST /_synapse/client/pick_username/account_details
class AccountDetailsResource final : public pcp::http::RestServlet {
 public:
  explicit AccountDetailsResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "AccountDetailsResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "POST"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer* hs_ = nullptr;
  std::shared_ptr<pcp::handlers::SsoHandler> sso_handler_;
  pcp::util::TemplateRenderer template_renderer_;
};

// GET, POST /_synapse/client/new_user_consent
class NewUserConsentResource final : public pcp::http::RestServlet {
 public:
  explicit NewUserConsentResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "NewUserConsentResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "POST"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer* hs_ = nullptr;
  std::shared_ptr<pcp::handlers::SsoHandler> sso_handler_;
  std::string server_name_;
  std::optional<std::string> consent_version_;
  pcp::util::TemplateRenderer template_renderer_;
};

// GET /_synapse/client/sso_register
class SsoRegisterResource final : public pcp::http::RestServlet {
 public:
  explicit SsoRegisterResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "SsoRegisterResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer* hs_ = nullptr;
  std::shared_ptr<pcp::handlers::SsoHandler> sso_handler_;
};

// GET, POST /_synapse/client/password_reset/email/submit_token
class PasswordResetSubmitTokenResource final : public pcp::http::RestServlet {
 public:
  explicit PasswordResetSubmitTokenResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "PasswordResetSubmitTokenResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "POST"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer* hs_ = nullptr;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::optional<pcp::config::LoadedTemplate> confirmation_template_;
  std::optional<std::string> success_html_content_;
  std::optional<pcp::config::LoadedTemplate> failure_template_;
};

// GET, POST /_synapse/client/unsubscribe
class UnsubscribeResource final : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view SUCCESS_HTML =
      "<html><body>You have been unsubscribed</body><html>";

  explicit UnsubscribeResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "UnsubscribeResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "POST"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::Notifier> notifier_;
  std::shared_ptr<pcp::push::PusherPool> pusher_pool_;
  std::shared_ptr<pcp::util::MacaroonGenerator> macaroon_generator_;
};

// GET, POST /_synapse/client/oidc/callback
class OIDCCallbackResource final : public pcp::http::RestServlet {
 public:
  explicit OIDCCallbackResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "OIDCCallbackResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "POST"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::OidcHandler> oidc_handler_;
};

// POST /_synapse/client/oidc/backchannel_logout[/{idp_id}]
class OIDCBackchannelLogoutResource final : public pcp::http::RestServlet {
 public:
  explicit OIDCBackchannelLogoutResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "OIDCBackchannelLogoutResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::OidcHandler> oidc_handler_;
};

// GET /_synapse/client/saml2/metadata(.xml)? и /_matrix/saml2/metadata.xml
class SAML2MetadataResource final : public pcp::http::RestServlet {
 public:
  explicit SAML2MetadataResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "SAML2MetadataResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::SamlHandler> saml_handler_;
};

// GET, POST /_synapse/client/saml2/authn_response и /_matrix/saml2/authn_response
class SAML2ResponseResource final : public pcp::http::RestServlet {
 public:
  explicit SAML2ResponseResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "SAML2ResponseResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "POST"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::SamlHandler> saml_handler_;
  std::shared_ptr<pcp::handlers::SsoHandler> sso_handler_;
};

// GET /_synapse/client/cas/ticket
class CasTicketResource final : public pcp::http::RestServlet {
 public:
  explicit CasTicketResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "CasTicketResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::CasHandler> cas_handler_;
  std::shared_ptr<pcp::handlers::SsoHandler> sso_handler_;
};

// ============================================================================
// Часть 5: MSC4108 Rendezvous (rust/src/rendezvous/* +
//          synapse/rest/synapse/client/rendezvous.py +
//          synapse/rest/client/rendezvous.py)
// ============================================================================

class MSC4108RendezvousHandler {
 public:
  static constexpr std::size_t DEFAULT_CAPACITY = 100;
  static constexpr std::uint64_t DEFAULT_MAX_CONTENT_LENGTH = 4ULL * 1024ULL;
  static constexpr std::int64_t DEFAULT_EVICTION_INTERVAL_MS = 60LL * 1000LL;
  static constexpr std::int64_t DEFAULT_TTL_MS = 60LL * 1000LL;

  MSC4108RendezvousHandler(
      pcp::HomeServer& hs,
      std::size_t capacity = DEFAULT_CAPACITY,
      std::uint64_t max_content_length = DEFAULT_MAX_CONTENT_LENGTH,
      std::int64_t eviction_interval_ms = DEFAULT_EVICTION_INTERVAL_MS,
      std::int64_t ttl_ms = DEFAULT_TTL_MS);
  ~MSC4108RendezvousHandler();

  MSC4108RendezvousHandler(const MSC4108RendezvousHandler&) = delete;
  MSC4108RendezvousHandler& operator=(const MSC4108RendezvousHandler&) = delete;

  void shutdown();
  void evict_now();

  void handle_post(pcp::http::SynapseRequest& request);
  void handle_get(pcp::http::SynapseRequest& request,
                  const std::string& session_id);
  void handle_put(pcp::http::SynapseRequest& request,
                  const std::string& session_id);
  void handle_delete(pcp::http::SynapseRequest& request,
                     const std::string& session_id);

  [[nodiscard]] std::size_t active_session_count() const;

 private:
  struct Session {
    std::array<std::uint8_t, 32> sha256_hash{};
    std::vector<std::uint8_t> data;
    std::string content_type;
    std::int64_t last_modified_ms = 0;
    std::int64_t expires_ms = 0;

    [[nodiscard]] bool expired(std::int64_t now_ms) const noexcept {
      return expires_ms <= now_ms;
    }

    [[nodiscard]] std::string etag() const;
    [[nodiscard]] std::string last_modified_http_date() const;
    [[nodiscard]] std::string expires_http_date() const;
  };

  [[nodiscard]] std::string check_input_headers(
      const pcp::http::SynapseRequest& request) const;
  void evict_locked(std::int64_t now_ms);
  static void prepare_headers(pcp::http::SynapseRequest& request,
                              const Session& session);
  static pcp::api::HttpHeaders build_session_error_headers(
      const Session& session);
  static std::array<std::uint8_t, 32> compute_sha256(
      const std::vector<std::uint8_t>& data);
  static std::string generate_ulid(std::int64_t now_ms);
  static bool is_valid_ulid(std::string_view id) noexcept;

  pcp::util::Clock* clock_ = nullptr;
  std::string base_uri_;
  std::size_t capacity_ = DEFAULT_CAPACITY;
  std::uint64_t max_content_length_ = DEFAULT_MAX_CONTENT_LENGTH;
  std::int64_t ttl_ms_ = DEFAULT_TTL_MS;

  mutable std::mutex mutex_;
  // Лексикографический порядок ULID соответствует хронологическому порядку создания.
  std::map<std::string, Session> sessions_;

  std::shared_ptr<std::atomic<bool>> alive_flag_;
  std::shared_ptr<pcp::util::LoopingCall> eviction_loop_;
};

// POST /_matrix/client/unstable/org.matrix.msc4108/rendezvous (режим делегирования 307)
class MSC4108DelegationRendezvousServlet final : public pcp::http::RestServlet {
 public:
  explicit MSC4108DelegationRendezvousServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "MSC4108DelegationRendezvousServlet";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::string endpoint_;
};

// POST /_matrix/client/unstable/org.matrix.msc4108/rendezvous (встроенный обработчик)
class MSC4108RendezvousServlet final : public pcp::http::RestServlet {
 public:
  MSC4108RendezvousServlet(
      pcp::HomeServer& hs,
      std::shared_ptr<MSC4108RendezvousHandler> handler);

  [[nodiscard]] std::string servlet_name() const override {
    return "MSC4108RendezvousServlet";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<MSC4108RendezvousHandler> handler_;
  std::unique_ptr<pcp::api::Ratelimiter> create_ratelimiter_;
};

// GET, PUT, DELETE /_synapse/client/rendezvous/{session_id}
class MSC4108RendezvousSessionResource final : public pcp::http::RestServlet {
 public:
  MSC4108RendezvousSessionResource(
      pcp::HomeServer& hs,
      std::shared_ptr<MSC4108RendezvousHandler> handler);

  [[nodiscard]] std::string servlet_name() const override {
    return "MSC4108RendezvousSessionResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "PUT", "DELETE"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_DELETE(pcp::http::SynapseRequest& request) override;

 private:
  std::string prepare_request(pcp::http::SynapseRequest& request);

  std::shared_ptr<MSC4108RendezvousHandler> handler_;
  std::unique_ptr<pcp::api::Ratelimiter> requests_ratelimiter_;
};

// ============================================================================
// Часть 6: Matrix Authentication Service API (/_synapse/mas/*)
// (перевод synapse/rest/synapse/mas/{__init__,_base,users,devices}.py)
// ============================================================================

class MasBaseResource : public pcp::http::RestServlet {
 public:
  explicit MasBaseResource(pcp::HomeServer& hs);

 protected:
  // Проверяет, что запрос подписан общим секретом MAS; иначе бросает SynapseError(403).
  void assert_request_is_from_mas(const pcp::http::SynapseRequest& request) const;

  pcp::HomeServer* hs_ = nullptr;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  const pcp::api::MasAuth* mas_auth_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::string hostname_;
};

// GET /_synapse/mas/query_user?localpart=...
class MasQueryUserResource final : public MasBaseResource {
 public:
  explicit MasQueryUserResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "MasQueryUserResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
};

// POST /_synapse/mas/provision_user
class MasProvisionUserResource final : public MasBaseResource {
 public:
  explicit MasProvisionUserResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "MasProvisionUserResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::RegistrationHandler> registration_handler_;
  std::shared_ptr<pcp::handlers::IdentityHandler> identity_handler_;
  std::shared_ptr<pcp::handlers::AuthHandler> auth_handler_;
  std::shared_ptr<pcp::handlers::ProfileHandler> profile_handler_;
  pcp::util::Clock* clock_ = nullptr;
};

// GET /_synapse/mas/is_localpart_available?localpart=...
class MasIsLocalpartAvailableResource final : public MasBaseResource {
 public:
  explicit MasIsLocalpartAvailableResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "MasIsLocalpartAvailableResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::RegistrationHandler> registration_handler_;
};

// POST /_synapse/mas/delete_user
class MasDeleteUserResource final : public MasBaseResource {
 public:
  explicit MasDeleteUserResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "MasDeleteUserResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::DeactivateAccountHandler>
      deactivate_account_handler_;
};

// POST /_synapse/mas/reactivate_user
class MasReactivateUserResource final : public MasBaseResource {
 public:
  explicit MasReactivateUserResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "MasReactivateUserResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::DeactivateAccountHandler>
      deactivate_account_handler_;
};

// POST /_synapse/mas/set_displayname
class MasSetDisplayNameResource final : public MasBaseResource {
 public:
  explicit MasSetDisplayNameResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "MasSetDisplayNameResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::ProfileHandler> profile_handler_;
};

// POST /_synapse/mas/unset_displayname
class MasUnsetDisplayNameResource final : public MasBaseResource {
 public:
  explicit MasUnsetDisplayNameResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "MasUnsetDisplayNameResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::ProfileHandler> profile_handler_;
};

// POST /_synapse/mas/allow_cross_signing_reset
class MasAllowCrossSigningResetResource final : public MasBaseResource {
 public:
  static constexpr std::int64_t REPLACEMENT_PERIOD_MS = 10LL * 60LL * 1000LL;

  explicit MasAllowCrossSigningResetResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "MasAllowCrossSigningResetResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;
};

// POST /_synapse/mas/upsert_device
class MasUpsertDeviceResource final : public MasBaseResource {
 public:
  explicit MasUpsertDeviceResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "MasUpsertDeviceResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::DeviceHandler> device_handler_;
};

// POST /_synapse/mas/delete_device
class MasDeleteDeviceResource final : public MasBaseResource {
 public:
  explicit MasDeleteDeviceResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "MasDeleteDeviceResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::DeviceHandler> device_handler_;
};

// POST /_synapse/mas/update_device_display_name
class MasUpdateDeviceDisplayNameResource final : public MasBaseResource {
 public:
  explicit MasUpdateDeviceDisplayNameResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "MasUpdateDeviceDisplayNameResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::DeviceHandler> device_handler_;
};

// POST /_synapse/mas/sync_devices
class MasSyncDevicesResource final : public MasBaseResource {
 public:
  explicit MasSyncDevicesResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "MasSyncDevicesResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::DeviceHandler> device_handler_;
};

// ============================================================================
// Функции регистрации всех дополнительных сервлетов Synapse
// ============================================================================

void register_extra_servlets(pcp::HomeServer& hs,
                             pcp::http::HttpServer& http_server);
void register_extra_servlets(pcp::HomeServer& hs,
                             pcp::http::JsonResource& http_server);

// Псевдоним для единообразия с остальными REST-модулями.
inline void register_servlets(pcp::HomeServer& hs,
                              pcp::http::JsonResource& http_server) {
  register_extra_servlets(hs, http_server);
}

}  // namespace pcp::rest
