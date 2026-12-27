#include "pcp/app/homeserver.hpp"

#include "pcp/app/phone_stats_home.hpp"
#include "pcp/federation/federation_server.hpp"
#include "pcp/handlers/admin_misc.hpp"
#include "pcp/handlers/auth.hpp"
#include "pcp/handlers/discovery.hpp"
#include "pcp/handlers/external_auth.hpp"
#include "pcp/handlers/register_account.hpp"
#include "pcp/logging/context.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/media/media_repository.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/metrics/system_metrics.hpp"
#include "pcp/push/pushers.hpp"
#include "pcp/replication/http/base.hpp"
#include "pcp/replication/http/endpoints.hpp"
#include "pcp/replication/tcp/handler.hpp"
#include "pcp/rest/media/media_resources.hpp"
#include "pcp/storage/databases/databases.hpp"
#include "pcp/storage/databases/main/datastore.hpp"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::app {

namespace {

std::shared_ptr<pcp::logging::Logger> hs_logger() {
  return pcp::logging::get_logger("synapse.app.homeserver");
}

// Промежуточный узел дерева HTTP-ресурсов, совмещающий дочерние маршруты с
// листовым обработчиком по умолчанию (например, когда смонтированы одновременно
// `/_synapse/client` и `/_synapse/client/password_reset/email/submit_token`).
class FallbackBranchResource final : public http::HttpResource {
 public:
  explicit FallbackBranchResource(std::shared_ptr<http::HttpResource> fallback)
      : fallback_(std::move(fallback)) {}

  [[nodiscard]] bool is_leaf() const noexcept override { return false; }

  [[nodiscard]] std::string resource_name() const override {
    return fallback_ ? fallback_->resource_name() : "FallbackBranchResource";
  }

  http::SynapseResponse render(http::SynapseRequest& request) override {
    if (fallback_) {
      return fallback_->render(request);
    }
    http::UnrecognizedRequestResource not_found;
    return not_found.render(request);
  }

  [[nodiscard]] std::shared_ptr<http::HttpResource> get_child(
      std::string_view /*segment*/,
      http::SynapseRequest& /*request*/) override {
    if (fallback_) {
      return fallback_;
    }
    return std::make_shared<http::UnrecognizedRequestResource>();
  }

 private:
  std::shared_ptr<http::HttpResource> fallback_;
};

// Разбивает URL-путь на непустые сегменты (аналог create_resource_tree).
std::vector<std::string> split_resource_path(std::string_view raw_path) {
  std::vector<std::string> segments;
  std::size_t pos = 0;
  while (pos < raw_path.size()) {
    while (pos < raw_path.size() && raw_path[pos] == '/') {
      ++pos;
    }
    if (pos >= raw_path.size()) {
      break;
    }
    const std::size_t next = raw_path.find('/', pos);
    if (next == std::string_view::npos) {
      segments.emplace_back(raw_path.substr(pos));
      break;
    }
    segments.emplace_back(raw_path.substr(pos, next - pos));
    pos = next + 1;
  }
  return segments;
}

// Строит иерархическое дерево HttpResource по карте `путь -> ресурс` поверх
// заданного корневого ресурса (перевод synapse/util/httpresourcetree.py).
std::shared_ptr<http::HttpResource> create_resource_tree(
    const std::map<std::string, std::shared_ptr<http::HttpResource>>&
        desired_tree,
    std::shared_ptr<http::HttpResource> root_resource) {
  if (!root_resource) {
    root_resource = std::make_shared<http::OptionsResource>();
  }

  for (const auto& [raw_path, leaf_resource] : desired_tree) {
    if (!leaf_resource) {
      continue;
    }
    const auto segments = split_resource_path(raw_path);
    if (segments.empty()) {
      root_resource->put_child("", leaf_resource);
      continue;
    }

    auto current = root_resource;
    for (std::size_t i = 0; i + 1 < segments.size(); ++i) {
      const auto& seg = segments[i];
      const auto& existing_children = current->children();
      const auto it = existing_children.find(seg);
      if (it == existing_children.end() || !it->second) {
        auto branch = std::make_shared<http::UnrecognizedRequestResource>();
        current->put_child(seg, branch);
        current = std::move(branch);
      } else if (it->second->is_leaf()) {
        // Превращаем ранее смонтированный лист в ветвь с откатом на этот лист,
        // чтобы вложенные пути (например, password_reset или веб-ресурсы модулей)
        // могли сосуществовать с базовым префиксом.
        auto wrapped = std::make_shared<FallbackBranchResource>(it->second);
        current->put_child(seg, wrapped);
        current = std::move(wrapped);
      } else {
        current = it->second;
      }
    }

    const auto& last_seg = segments.back();
    const auto& existing_children = current->children();
    const auto it = existing_children.find(last_seg);
    if (it != existing_children.end() && it->second && !it->second->is_leaf() &&
        !it->second->children().empty()) {
      auto wrapped = std::make_shared<FallbackBranchResource>(leaf_resource);
      for (const auto& [child_name, child_res] : it->second->children()) {
        wrapped->put_child(child_name, child_res);
      }
      current->put_child(last_seg, std::move(wrapped));
    } else {
      current->put_child(last_seg, leaf_resource);
    }
  }

  return root_resource;
}

// Адаптер медиа-репозитория для специализированных групп федеративных сервлетов
// ("media" / "openid"), создаваемых вне синглтона get_federation_transport_server().
class ScopedFederationMediaAdapter final
    : public pcp::federation::FederationMediaRepositoryInterface {
 public:
  explicit ScopedFederationMediaAdapter(HomeServer& hs) : hs_(hs) {}

  void get_local_media(pcp::http::SynapseRequest& request,
                       const std::string& media_id,
                       const std::optional<std::string>& file_name,
                       std::int64_t max_timeout_ms,
                       bool federation) override {
    hs_.get_media_repository()->get_local_media(
        request,
        media_id,
        file_name,
        max_timeout_ms,
        /*allow_authenticated=*/false,
        federation,
        /*bypass_quarantine=*/false);
  }

  void select_or_generate_local_thumbnail(pcp::http::SynapseRequest& request,
                                          const std::string& media_id,
                                          std::int64_t width,
                                          std::int64_t height,
                                          const std::string& method,
                                          const std::string& m_type,
                                          std::int64_t max_timeout_ms,
                                          bool /*federation*/,
                                          bool animated) override {
    hs_.get_media_repository()->get_thumbnail(
        request,
        hs_.get_hostname(),
        media_id,
        width,
        height,
        method,
        m_type,
        max_timeout_ms,
        request.get_client_ip(),
        /*use_federation=*/false,
        /*allow_authenticated=*/false,
        animated);
  }

  void respond_local_thumbnail(pcp::http::SynapseRequest& request,
                               const std::string& media_id,
                               std::int64_t width,
                               std::int64_t height,
                               const std::string& method,
                               const std::string& m_type,
                               std::int64_t max_timeout_ms,
                               bool /*federation*/) override {
    hs_.get_media_repository()->get_thumbnail(
        request,
        hs_.get_hostname(),
        media_id,
        width,
        height,
        method,
        m_type,
        max_timeout_ms,
        request.get_client_ip(),
        /*use_federation=*/false,
        /*allow_authenticated=*/false,
        /*animated=*/false);
  }

  void mark_recently_accessed(const std::optional<std::string>& server_name,
                              const std::string& media_id) override {
    hs_.get_media_repository()->mark_recently_accessed(server_name, media_id);
  }

 private:
  HomeServer& hs_;
};

// Базовый держатель адаптеров, инициализируемый раньше TransportLayerServer и
// разрушаемый позже него (гарантия валидности указателей в FederationServletContext).
struct FederationAdaptersHolder {
  std::shared_ptr<pcp::federation::DataStoreFederationServerAdapter> store;
  std::shared_ptr<ScopedFederationMediaAdapter> media;

  explicit FederationAdaptersHolder(HomeServer& hs)
      : store(std::make_shared<pcp::federation::DataStoreFederationServerAdapter>(
            *hs.get_datastore(), hs.get_storage_controllers()->state.get())),
        media(std::make_shared<ScopedFederationMediaAdapter>(hs)) {}
};

class ScopedTransportLayerServer final : private FederationAdaptersHolder,
                                         public pcp::federation::TransportLayerServer {
 public:
  ScopedTransportLayerServer(
      HomeServer& hs,
      std::vector<std::string> servlet_groups)
      : FederationAdaptersHolder(hs),
        pcp::federation::TransportLayerServer(
            build_context(hs, *store, *media),
            hs.get_federation_authenticator(),
            *hs.get_federation_ratelimiter(),
            std::move(servlet_groups)) {
    register_all_servlets();
  }

 private:
  static pcp::federation::FederationServletContext build_context(
      HomeServer& hs,
      pcp::federation::DataStoreFederationServerAdapter& store_adapter,
      ScopedFederationMediaAdapter& media_adapter) {
    pcp::federation::FederationServletContext ctx;
    ctx.config = &hs.get_config();
    ctx.clock = &hs.get_clock();
    ctx.server_name = hs.get_hostname();
    ctx.federation_server = hs.get_federation_server().get();
    ctx.store = &store_adapter;
    ctx.room_list_handler = hs.get_room_list_handler().get();
    ctx.room_summary_handler = hs.get_room_summary_handler().get();
    ctx.account_handler = hs.get_account_handler().get();
    ctx.media_repository = &media_adapter;
    return ctx;
  }
};

// Регистрирует все клиентские группы сервлетов ("client" и "media") в
// переданном ClientRestResource и применяет фильтрацию по servlet_groups.
void populate_client_rest_resource(
    HomeServer& hs,
    http::ClientRestResource& client_res,
    std::shared_ptr<pcp::rest::MSC4108RendezvousHandler> shared_rendezvous,
    const std::optional<std::vector<std::string>>& servlet_groups =
        std::nullopt) {
  std::vector<http::ClientServletRegistration> client_group;
  client_group.push_back(
      {"auth_account",
       [&hs](http::HttpServer& server) {
         pcp::rest::client::register_auth_account_servlets(hs, server);
       },
       /*main_process_only=*/false});
  client_group.push_back(
      {"room",
       [&hs](http::HttpServer& server) {
         auto& jr = dynamic_cast<http::JsonResource&>(server);
         pcp::rest::client::register_room_servlets(hs, jr);
       },
       /*main_process_only=*/false});
  client_group.push_back(
      {"room_deprecated",
       [&hs](http::HttpServer& server) {
         auto& jr = dynamic_cast<http::JsonResource&>(server);
         pcp::rest::client::register_deprecated_room_servlets(hs, jr);
       },
       /*main_process_only=*/false});
  client_group.push_back(
      {"sync",
       [&hs](http::HttpServer& server) {
         auto& jr = dynamic_cast<http::JsonResource&>(server);
         pcp::rest::client::register_sync_servlets(hs, jr);
       },
       /*main_process_only=*/false});
  client_group.push_back(
      {"state_ephemeral",
       [&hs](http::HttpServer& server) {
         auto& jr = dynamic_cast<http::JsonResource&>(server);
         pcp::rest::client::register_state_ephemeral_servlets(hs, jr);
       },
       /*main_process_only=*/false});
  client_group.push_back(
      {"e2ee_devices",
       [&hs](http::HttpServer& server) {
         auto& jr = dynamic_cast<http::JsonResource&>(server);
         pcp::rest::client::register_e2ee_devices_servlets(hs, jr);
       },
       /*main_process_only=*/false});
  client_group.push_back(
      {"profile",
       [&hs](http::HttpServer& server) {
         auto& jr = dynamic_cast<http::JsonResource&>(server);
         pcp::rest::client::register_profile_servlets(hs, jr);
       },
       /*main_process_only=*/false});
  client_group.push_back(
      {"directory",
       [&hs](http::HttpServer& server) {
         auto& jr = dynamic_cast<http::JsonResource&>(server);
         pcp::rest::client::register_directory_servlets(hs, jr);
       },
       /*main_process_only=*/false});
  client_group.push_back(
      {"user_directory",
       [&hs](http::HttpServer& server) {
         auto& jr = dynamic_cast<http::JsonResource&>(server);
         pcp::rest::client::register_user_directory_servlets(hs, jr);
       },
       /*main_process_only=*/false});
  client_group.push_back(
      {"push_rule",
       [&hs](http::HttpServer& server) {
         auto& jr = dynamic_cast<http::JsonResource&>(server);
         pcp::rest::client::register_push_rule_servlets(hs, jr);
       },
       /*main_process_only=*/false});
  client_group.push_back(
      {"pusher",
       [&hs](http::HttpServer& server) {
         auto& jr = dynamic_cast<http::JsonResource&>(server);
         pcp::rest::client::register_pusher_servlets(hs, jr);
       },
       /*main_process_only=*/true});
  client_group.push_back(
      {"voip",
       [&hs](http::HttpServer& server) {
         auto& jr = dynamic_cast<http::JsonResource&>(server);
         pcp::rest::client::register_voip_servlets(hs, jr);
       },
       /*main_process_only=*/false});
  client_group.push_back(
      {"matrixrtc",
       [&hs](http::HttpServer& server) {
         auto& jr = dynamic_cast<http::JsonResource&>(server);
         pcp::rest::client::register_matrixrtc_servlets(hs, jr);
       },
       /*main_process_only=*/false});
  client_group.push_back(
      {"rendezvous",
       [&hs, shared_rendezvous = std::move(shared_rendezvous)](
           http::HttpServer& server) {
         const auto& exp = hs.get_config().experimental;
         if (exp.msc4108_delegation_endpoint.has_value() &&
             !exp.msc4108_delegation_endpoint->empty()) {
           std::make_shared<pcp::rest::MSC4108DelegationRendezvousServlet>(hs)
               ->register_servlet(server);
         } else if (exp.msc4108_enabled && shared_rendezvous) {
           std::make_shared<pcp::rest::MSC4108RendezvousServlet>(
               hs, shared_rendezvous)
               ->register_servlet(server);
         } else {
           auto& jr = dynamic_cast<http::JsonResource&>(server);
           pcp::rest::client::register_rendezvous_servlets(hs, jr);
         }
       },
       /*main_process_only=*/true});
  client_group.push_back(
      {"thirdparty",
       [&hs](http::HttpServer& server) {
         auto& jr = dynamic_cast<http::JsonResource&>(server);
         pcp::rest::client::register_thirdparty_servlets(hs, jr);
       },
       /*main_process_only=*/true});
  client_group.push_back(
      {"appservice_ping",
       [&hs](http::HttpServer& server) {
         auto& jr = dynamic_cast<http::JsonResource&>(server);
         pcp::rest::client::register_appservice_ping_servlets(hs, jr);
       },
       /*main_process_only=*/false});
  client_group.push_back(
      {"appservice_proxy",
       [&hs](http::HttpServer& server) {
         auto& jr = dynamic_cast<http::JsonResource&>(server);
         pcp::rest::client::register_appservice_proxy_servlets(hs, jr);
       },
       /*main_process_only=*/false});
  client_group.push_back(
      {"appservice_federation_proxy",
       [&hs](http::HttpServer& server) {
         auto& jr = dynamic_cast<http::JsonResource&>(server);
         pcp::rest::client::register_appservice_federation_proxy_servlets(hs,
                                                                          jr);
       },
       /*main_process_only=*/false});
  client_group.push_back(
      {"admin",
       [&hs](http::HttpServer& server) {
         pcp::rest::admin::register_servlets_for_client_rest_resource(hs,
                                                                      server);
       },
       /*main_process_only=*/true});

  client_res.define_servlet_group("client", std::move(client_group));

  if (hs.get_config().media.can_load_media_repo) {
    std::vector<http::ClientServletRegistration> media_group;
    media_group.push_back(
        {"media",
         [&hs](http::HttpServer& server) {
           auto& jr = dynamic_cast<http::JsonResource&>(server);
           pcp::rest::client::register_media_servlets(hs, jr);
         },
         /*main_process_only=*/false});
    client_res.define_servlet_group("media", std::move(media_group));
  }

  client_res.register_servlet_groups(client_res, servlet_groups);
}

std::shared_ptr<http::ClientRestResource> build_client_resource(
    HomeServer& hs,
    std::shared_ptr<pcp::rest::MSC4108RendezvousHandler> shared_rendezvous =
        nullptr,
    const std::optional<std::vector<std::string>>& servlet_groups =
        std::nullopt) {
  auto client_res = std::make_shared<http::ClientRestResource>(
      &hs.get_clock(), &hs.get_config());
  populate_client_rest_resource(
      hs, *client_res, std::move(shared_rendezvous), servlet_groups);
  return client_res;
}

std::shared_ptr<http::JsonResource> build_health_resource(HomeServer& hs) {
  auto res = std::make_shared<http::JsonResource>(
      &hs.get_clock(), &hs.get_config(), /*canonical_json=*/false);
  std::make_shared<pcp::rest::HealthResource>()->register_servlet(*res);
  return res;
}

std::shared_ptr<http::JsonResource> build_well_known_resource(HomeServer& hs) {
  auto res = std::make_shared<http::JsonResource>(
      &hs.get_clock(), &hs.get_config(), /*canonical_json=*/false);
  std::make_shared<pcp::rest::ClientWellKnownResource>(hs)->register_servlet(
      *res);
  std::make_shared<pcp::rest::ServerWellKnownResource>(hs)->register_servlet(
      *res);
  std::make_shared<pcp::rest::SupportWellKnownResource>(hs)->register_servlet(
      *res);
  return res;
}

// Строит дерево ресурсов `/_synapse/client`, `/_matrix/saml2` и `/_synapse/mas`
// (перевод build_synapse_client_resource_tree из synapse/rest/synapse/client/__init__.py).
std::map<std::string, std::shared_ptr<http::HttpResource>>
build_synapse_client_resource_tree(
    HomeServer& hs,
    std::shared_ptr<pcp::rest::MSC4108RendezvousHandler> shared_rendezvous) {
  std::map<std::string, std::shared_ptr<http::HttpResource>> resources;
  const auto& cfg = hs.get_config();

  auto synapse_client_res = std::make_shared<http::JsonResource>(
      &hs.get_clock(), &cfg, /*canonical_json=*/false);

  std::make_shared<pcp::rest::MediaUploadLimitExceededResource>(hs)
      ->register_servlet(*synapse_client_res);
  std::make_shared<pcp::rest::UnsubscribeResource>(hs)->register_servlet(
      *synapse_client_res);
  std::make_shared<pcp::rest::PickIdpResource>(hs)->register_servlet(
      *synapse_client_res);
  std::make_shared<pcp::rest::AvailabilityCheckResource>(hs)->register_servlet(
      *synapse_client_res);
  std::make_shared<pcp::rest::AccountDetailsResource>(hs)->register_servlet(
      *synapse_client_res);
  std::make_shared<pcp::rest::NewUserConsentResource>(hs)->register_servlet(
      *synapse_client_res);
  std::make_shared<pcp::rest::SsoRegisterResource>(hs)->register_servlet(
      *synapse_client_res);

  if (cfg.federation.federation_whitelist_endpoint_enabled) {
    std::make_shared<pcp::rest::FederationWhitelistResource>(hs)
        ->register_servlet(*synapse_client_res);
  }

  if (cfg.oidc.oidc_enabled()) {
    std::make_shared<pcp::rest::OIDCCallbackResource>(hs)->register_servlet(
        *synapse_client_res);
    std::make_shared<pcp::rest::OIDCBackchannelLogoutResource>(hs)
        ->register_servlet(*synapse_client_res);
  }

  if (cfg.saml2.saml2_enabled) {
    std::make_shared<pcp::rest::SAML2MetadataResource>(hs)->register_servlet(
        *synapse_client_res);
    std::make_shared<pcp::rest::SAML2ResponseResource>(hs)->register_servlet(
        *synapse_client_res);

    // Устаревшие маршруты /_matrix/saml2/* (для обратной совместимости).
    auto legacy_saml_res = std::make_shared<http::JsonResource>(
        &hs.get_clock(), &cfg, /*canonical_json=*/false);
    std::make_shared<pcp::rest::SAML2MetadataResource>(hs)->register_servlet(
        *legacy_saml_res);
    std::make_shared<pcp::rest::SAML2ResponseResource>(hs)->register_servlet(
        *legacy_saml_res);
    resources["/_matrix/saml2"] = std::move(legacy_saml_res);
  }

  if (cfg.cas.cas_enabled) {
    std::make_shared<pcp::rest::CasTicketResource>(hs)->register_servlet(
        *synapse_client_res);
  }

  if (shared_rendezvous) {
    std::make_shared<pcp::rest::MSC4108RendezvousSessionResource>(
        hs, std::move(shared_rendezvous))
        ->register_servlet(*synapse_client_res);
  }

  resources[std::string(api::SYNAPSE_CLIENT_API_PREFIX)] =
      std::move(synapse_client_res);

  // Внутренний API Matrix Authentication Service (/_synapse/mas/*).
  if (cfg.mas.enabled) {
    auto mas_res = std::make_shared<http::JsonResource>(
        &hs.get_clock(), &cfg, /*canonical_json=*/false);
    std::make_shared<pcp::rest::MasQueryUserResource>(hs)->register_servlet(
        *mas_res);
    std::make_shared<pcp::rest::MasProvisionUserResource>(hs)->register_servlet(
        *mas_res);
    std::make_shared<pcp::rest::MasIsLocalpartAvailableResource>(hs)
        ->register_servlet(*mas_res);
    std::make_shared<pcp::rest::MasDeleteUserResource>(hs)->register_servlet(
        *mas_res);
    std::make_shared<pcp::rest::MasReactivateUserResource>(hs)
        ->register_servlet(*mas_res);
    std::make_shared<pcp::rest::MasSetDisplayNameResource>(hs)
        ->register_servlet(*mas_res);
    std::make_shared<pcp::rest::MasUnsetDisplayNameResource>(hs)
        ->register_servlet(*mas_res);
    std::make_shared<pcp::rest::MasAllowCrossSigningResetResource>(hs)
        ->register_servlet(*mas_res);
    std::make_shared<pcp::rest::MasUpsertDeviceResource>(hs)->register_servlet(
        *mas_res);
    std::make_shared<pcp::rest::MasDeleteDeviceResource>(hs)->register_servlet(
        *mas_res);
    std::make_shared<pcp::rest::MasUpdateDeviceDisplayNameResource>(hs)
        ->register_servlet(*mas_res);
    std::make_shared<pcp::rest::MasSyncDevicesResource>(hs)->register_servlet(
        *mas_res);
    resources["/_synapse/mas"] = std::move(mas_res);
  }

  return resources;
}

std::shared_ptr<http::HttpResource> build_federation_resource(
    HomeServer& hs,
    const std::optional<std::vector<std::string>>& servlet_groups =
        std::nullopt) {
  if (!servlet_groups.has_value()) {
    return hs.get_federation_transport_server();
  }
  return std::make_shared<ScopedTransportLayerServer>(hs, *servlet_groups);
}

std::filesystem::path resolve_static_directory(
    const config::HomeServerConfig& cfg) {
  if (cfg.server.custom_template_directory.has_value() &&
      !cfg.server.custom_template_directory->empty()) {
    const std::filesystem::path custom_static =
        std::filesystem::path(*cfg.server.custom_template_directory) / "static";
    if (std::filesystem::exists(custom_static)) {
      return custom_static;
    }
  }
  return std::filesystem::path("static");
}

bool contains_name(const std::vector<std::string>& names,
                   std::string_view needle) {
  return std::find(names.begin(), names.end(), needle) != names.end();
}

}  // namespace

// ============================================================================
// gz_wrap
// ============================================================================

std::shared_ptr<http::HttpResource> gz_wrap(
    std::shared_ptr<http::HttpResource> resource) {
  return resource;
}

// ============================================================================
// SynapseHomeServer
// ============================================================================

SynapseHomeServer::SynapseHomeServer(
    std::shared_ptr<config::HomeServerConfig> config,
    std::shared_ptr<util::Clock> clock)
    : HomeServer(std::move(config), std::move(clock)) {}

SynapseHomeServer::SynapseHomeServer(
    std::unique_ptr<config::HomeServerConfig> config,
    std::shared_ptr<util::Clock> clock)
    : HomeServer(std::move(config), std::move(clock)) {}

std::map<std::string, std::shared_ptr<http::HttpResource>>
SynapseHomeServer::configure_named_resource(const std::string& name,
                                            bool compress) {
  std::map<std::string, std::shared_ptr<http::HttpResource>> resources;
  const auto& cfg = get_config();

  if (name == "client") {
    std::shared_ptr<pcp::rest::MSC4108RendezvousHandler> shared_rendezvous;
    if (cfg.experimental.msc4108_enabled &&
        !(cfg.experimental.msc4108_delegation_endpoint.has_value() &&
          !cfg.experimental.msc4108_delegation_endpoint->empty())) {
      shared_rendezvous = std::make_shared<pcp::rest::MSC4108RendezvousHandler>(
          *this,
          static_cast<std::size_t>(std::max<std::int64_t>(
              1, cfg.experimental.msc4108_session_capacity)),
          pcp::rest::MSC4108RendezvousHandler::DEFAULT_MAX_CONTENT_LENGTH,
          pcp::rest::MSC4108RendezvousHandler::DEFAULT_EVICTION_INTERVAL_MS,
          cfg.experimental.msc4108_session_ttl_ms);
    }

    std::shared_ptr<http::HttpResource> client_resource =
        build_client_resource(*this, shared_rendezvous);
    if (compress) {
      client_resource = gz_wrap(std::move(client_resource));
    }

    auto admin_resource = std::make_shared<http::JsonResource>(
        &get_clock(), &cfg, /*canonical_json=*/false);
    pcp::rest::admin::register_servlets(*this, *admin_resource);

    resources[std::string(api::CLIENT_API_PREFIX)] = std::move(client_resource);
    resources["/.well-known"] = build_well_known_resource(*this);
    resources[std::string(api::ADMIN_PREFIX)] = std::move(admin_resource);

    auto synapse_client_tree =
        build_synapse_client_resource_tree(*this, std::move(shared_rendezvous));
    for (auto& [path, res] : synapse_client_tree) {
      resources[path] = std::move(res);
    }

    if (cfg.email.can_verify_email) {
      auto pwd_reset_res = std::make_shared<http::JsonResource>(
          &get_clock(), &cfg, /*canonical_json=*/false);
      std::make_shared<pcp::rest::PasswordResetSubmitTokenResource>(*this)
          ->register_servlet(*pwd_reset_res);
      resources["/_synapse/client/password_reset/email/submit_token"] =
          std::move(pwd_reset_res);
    }
  }

  if (name == "consent") {
    auto consent_json = std::make_shared<http::JsonResource>(
        &get_clock(), &cfg, /*canonical_json=*/false);
    std::make_shared<pcp::rest::ConsentResource>(*this)->register_servlet(
        *consent_json);
    std::shared_ptr<http::HttpResource> consent_resource =
        std::move(consent_json);
    if (compress) {
      consent_resource = gz_wrap(std::move(consent_resource));
    }
    resources[std::string(api::CONSENT_PREFIX)] = std::move(consent_resource);
  }

  if (name == "federation") {
    std::shared_ptr<http::HttpResource> federation_resource =
        build_federation_resource(*this);
    if (compress) {
      federation_resource = gz_wrap(std::move(federation_resource));
    }
    resources[std::string(api::FEDERATION_PREFIX)] =
        std::move(federation_resource);
  }

  if (name == "openid") {
    resources[std::string(api::FEDERATION_PREFIX)] = build_federation_resource(
        *this, std::vector<std::string>{"openid"});
  }

  if (name == "static" || name == "client") {
    resources[std::string(api::STATIC_PREFIX)] =
        std::make_shared<http::StaticResource>(resolve_static_directory(cfg));
  }

  if (name == "media" || name == "federation" || name == "client") {
    if (cfg.media.can_load_media_repo) {
      std::shared_ptr<http::HttpResource> media_repo =
          std::make_shared<pcp::rest::media::MediaRepositoryResource>(*this);
      resources[std::string(api::MEDIA_R0_PREFIX)] = media_repo;
      resources[std::string(api::MEDIA_V3_PREFIX)] = media_repo;
      resources[std::string(api::LEGACY_MEDIA_PREFIX)] = std::move(media_repo);
    } else if (name == "media") {
      throw config::ConfigError(
          "'media' resource conflicts with enable_media_repo=False");
    }
  }

  if (name == "media") {
    resources[std::string(api::FEDERATION_PREFIX)] = build_federation_resource(
        *this, std::vector<std::string>{"media"});
    resources[std::string(api::CLIENT_API_PREFIX)] = build_client_resource(
        *this, nullptr, std::vector<std::string>{"media"});
  }

  if (name == "keys" || name == "federation") {
    resources[std::string(api::SERVER_KEY_PREFIX)] =
        std::make_shared<pcp::rest::key::v2::KeyResource>(*this);
  }

  if (name == "metrics" && cfg.metrics.enable_metrics) {
    auto metrics_json = std::make_shared<http::JsonResource>(
        &get_clock(), &cfg, /*canonical_json=*/false);
    std::make_shared<pcp::rest::MetricsServlet>(*this)->register_servlet(
        *metrics_json);
    std::shared_ptr<http::HttpResource> metrics_resource =
        std::move(metrics_json);
    if (compress) {
      metrics_resource = gz_wrap(std::move(metrics_resource));
    }
    resources[std::string(api::METRICS_PREFIX)] = std::move(metrics_resource);
  }

  if (name == "replication") {
    resources[std::string(replication::http::REPLICATION_PREFIX)] =
        get_replication_rest_resource();
  }

  return resources;
}

void SynapseHomeServer::listener_http(
    const config::ListenerConfig& listener_config) {
  const auto& http_opts = config::listener_http_options(listener_config);
  if (!http_opts.has_value()) {
    throw ListenerException(listener_config);
  }

  const std::string site_tag = config::listener_get_site_tag(listener_config);

  // Ресурс /health всегда монтируется на каждый HTTP-слушатель.
  std::map<std::string, std::shared_ptr<http::HttpResource>> resources;
  resources["/health"] = build_health_resource(*this);

  for (const auto& res : http_opts->resources) {
    for (const auto& name : res.names) {
      if (name == "openid" && contains_name(res.names, "federation")) {
        // Ресурс federation уже включает openid.
        continue;
      }
      if (name == "media" && (contains_name(res.names, "federation") ||
                              contains_name(res.names, "client"))) {
        // Ресурсы federation и client уже включают media.
        continue;
      }
      if (name == "health") {
        // Ресурс health всегда включён по умолчанию.
        continue;
      }
      auto named_resources = configure_named_resource(name, res.compress);
      for (auto& [path, resource] : named_resources) {
        resources[path] = std::move(resource);
      }
    }
  }

  if (!http_opts->additional_resources.empty()) {
    hs_logger()->debug("Configuring additional resources for listener " +
                       site_tag);
    (void)get_module_api();
    for (const auto& [path, resmodule] : http_opts->additional_resources) {
      pcp::util::LoadedModule loaded;
      try {
        loaded = pcp::util::load_module(
            resmodule,
            {"listeners", site_tag, "additional_resources", "<" + path + ">"});
      } catch (const pcp::util::ConfigError& e) {
        throw config::ConfigError(e.what());
      }

      if (!loaded.provider.factory) {
        throw config::ConfigError("additional_resource " +
                                  loaded.provider.name +
                                  " does not implement a known interface");
      }
      auto handler_any = loaded.provider.factory(loaded.parsed_config);
      if (!handler_any) {
        throw config::ConfigError("additional_resource " +
                                  loaded.provider.name +
                                  " does not implement a known interface");
      }
      auto resource = std::static_pointer_cast<http::HttpResource>(handler_any);
      resources[path] = std::move(resource);
    }
  }

  // Подключаем дополнительные веб-ресурсы, зарегистрированные модулями.
  for (auto& [path, mod_res] : get_module_web_resources()) {
    resources[path] = std::move(mod_res);
  }

  // Выбираем корневой ресурс для `/`:
  // 1. Перенаправление на web_client_location, если задан.
  // 2. Перенаправление на /_matrix/static, если смонтирован статический ресурс.
  // 3. Пустой OptionsResource без перенаправления.
  std::shared_ptr<http::HttpResource> root_resource;
  const auto& cfg = get_config();
  if (cfg.server.web_client_location.has_value() &&
      !cfg.server.web_client_location->empty()) {
    root_resource = std::make_shared<http::RootOptionsRedirectResource>(
        *cfg.server.web_client_location);
  } else if (resources.contains(std::string(api::STATIC_PREFIX))) {
    root_resource = std::make_shared<http::RootOptionsRedirectResource>(
        std::string(api::STATIC_PREFIX));
  } else {
    root_resource = std::make_shared<http::OptionsResource>();
  }

  std::shared_ptr<crypto::ServerContextFactory> tls_factory;
  if (config::listener_is_tls(listener_config)) {
    tls_factory = get_server_tls_context_factory();
  }

  auto site = listen_http(
      *this,
      listener_config,
      create_resource_tree(resources, std::move(root_resource)),
      get_version_string(),
      max_request_body_size(cfg),
      std::move(tls_factory));

  auto stop_fn = [site]() {
    if (site) {
      site->stop();
    }
  };
  listener_stops_.push_back(stop_fn);
  register_sync_shutdown_handler(std::move(stop_fn));
}

void SynapseHomeServer::start_listening() {
  if (!is_setup()) {
    HomeServer::setup();
  }

  const auto& cfg = get_config();
  if (cfg.redis.redis_enabled) {
    // При включённом Redis подключаемся через обработчик команд репликации
    // так же, как воркеры.
    if (auto repl_handler = get_replication_command_handler()) {
      repl_handler->start_replication();
    }
  }

  for (const auto& listener : cfg.server.listeners) {
    const std::string& ltype = config::listener_type(listener);
    if (ltype == "http") {
      listener_http(listener);
    } else if (ltype == "manhole") {
      if (std::holds_alternative<config::TCPListenerConfig>(listener)) {
        const auto& tcp = std::get<config::TCPListenerConfig>(listener);
        auto handles = listen_manhole(
            tcp.bind_addresses,
            tcp.port,
            cfg.server.manhole_settings,
            {{"hs", get_hostname()}});
        for (auto& handle : handles) {
          if (handle.stop) {
            listener_stops_.push_back(handle.stop);
            register_sync_shutdown_handler(std::move(handle.stop));
          }
        }
      } else {
        throw config::ConfigError(
            "Can not use a unix socket for manhole at this time.");
      }
    } else if (ltype == "metrics") {
      if (!cfg.metrics.enable_metrics) {
        hs_logger()->warning(
            "Metrics listener configured, but enable_metrics is not True!");
      } else if (std::holds_alternative<config::TCPListenerConfig>(listener)) {
        const auto& tcp = std::get<config::TCPListenerConfig>(listener);
        auto handles = listen_metrics(tcp.bind_addresses, tcp.port);
        for (auto& handle : handles) {
          if (handle.stop) {
            listener_stops_.push_back(handle.stop);
            register_sync_shutdown_handler(std::move(handle.stop));
          }
        }
      } else {
        throw config::ConfigError(
            "Can not use a unix socket for metrics at this time.");
      }
    } else {
      hs_logger()->warning("Unrecognized listener type: " + ltype);
    }
  }
}

// ============================================================================
// Свободные функции запуска главного процесса homeserver
// ============================================================================

std::unique_ptr<config::HomeServerConfig> load_or_generate_config(
    const std::vector<std::string>& argv_options,
    std::ostream& err) {
  std::unique_ptr<config::HomeServerConfig> cfg;
  try {
    cfg = config::HomeServerConfig::load_or_generate_config(
        "Synapse Homeserver", argv_options);
  } catch (const config::ConfigError& e) {
    err << "\n";
    for (const auto& part : config::format_config_error_parts(e)) {
      err << part;
    }
    err << "\n";
    err.flush();
    std::exit(1);
  }

  if (!cfg) {
    // Выполнена только генерация конфигурации/ключей — завершаем процесс с 0.
    std::exit(0);
  }

  return cfg;
}

std::unique_ptr<SynapseHomeServer> create_homeserver(
    std::shared_ptr<config::HomeServerConfig> config,
    std::shared_ptr<util::Clock> clock) {
  if (!config) {
    throw config::ConfigError("HomeServerConfig must not be null.");
  }

  if (config->worker.worker_app.has_value() &&
      !config->worker.worker_app->empty()) {
    throw config::ConfigError(
        "You have specified `worker_app` in the config but are attempting to "
        "setup a non-worker instance. Please use `python -m "
        "synapse.app.generic_worker` instead (or remove the option if this is "
        "the main process).");
  }

  pcp::util::caches::set_track_memory_usage(config->caches.track_memory_usage);

  if (config->server.gc_seconds.has_value()) {
    const auto& [g0, g1, g2] = *config->server.gc_seconds;
    pcp::metrics::GCManager::instance().set_min_intervals({g0, g1, g2});
  }

  return std::make_unique<SynapseHomeServer>(std::move(config),
                                             std::move(clock));
}

void setup(SynapseHomeServer& hs) {
  const auto& cfg = hs.get_config();

  config::LoggingSetupParams log_params;
  log_params.log_config_path = cfg.logging.log_config;
  log_params.worker_log_config_path = cfg.worker.worker_log_config;
  log_params.server_name = cfg.server.server_name;
  if (!cfg.server.public_baseurl.empty()) {
    log_params.public_baseurl = cfg.server.public_baseurl;
  }
  log_params.instance_name = hs.get_instance_name();
  log_params.use_worker_options = false;
  config::setup_logging(log_params);

  hs_logger()->info("Setting up server");

  pcp::logging::init_tracer(cfg.tracing.to_logging_tracer_config(
      cfg.server.server_name, hs.get_instance_name()));

  hs.setup();

  // Наполняем базовый ClientRestResource, чтобы прямые обращения к
  // hs.get_client_rest_resource() также содержали полный набор маршрутов.
  if (auto client_res = hs.get_client_rest_resource();
      client_res && client_res->route_count() == 0) {
    populate_client_rest_resource(hs, *client_res, nullptr);
  }
}

void start(SynapseHomeServer& hs, bool freeze) {
  const auto& cfg = hs.get_config();
  auto& clock = hs.get_clock();

  (void)pcp::util::caches::setup_expire_lru_cache_entries(
      hs.get_hostname(), clock, cfg.caches.expiry_time_msec);

  setup_sighup_handling();
  register_sighup(hs.get_instance_id(), [&hs]() { refresh_certificate(hs); });
  register_sighup(hs.get_instance_id(), [&cfg]() { reload_cache_config(cfg); });

  cfg.caches.resize_all_caches();

  if (cfg.oidc.oidc_enabled()) {
    if (auto oidc = hs.get_oidc_handler()) {
      oidc->preload_metadata();
    }
  }

  if (cfg.server.has_tls_listener()) {
    const_cast<config::TlsConfig&>(cfg.tls).read_certificate_from_disk();
    (void)hs.get_server_tls_context_factory();
  }

  (void)hs.get_module_api();
  for (const auto& mod : cfg.modules.loaded_modules) {
    if (mod.provider.factory) {
      auto instance = mod.provider.factory(mod.parsed_config);
      hs_logger()->info("Loaded module " + mod.provider.name);
      (void)instance;
    }
  }

  if (cfg.auto_accept_invites.enabled) {
    hs_logger()->info("Loaded local module InviteAutoAccepter");
  }

  if (auto p = hs.get_password_auth_provider()) {
    p->load_legacy_password_auth_providers({});
  }

  if (!cfg.worker.worker_app.has_value() &&
      !cfg.serverannouncements.rooms.empty()) {
    if (auto ann = hs.get_server_announcements_handler()) {
      ann->validate_configuration();
      ann->reconcile_rooms();
    }
  }

  // Запускаем полную карту слушателей SynapseHomeServer (HTTP/TLS/UNIX,
  // manhole, metrics, Redis-репликация).
  hs.start_listening();

  if (auto ds = hs.get_datastore()) {
    if (auto pool = ds->db_pool_ptr()) {
      pool->start_profiling();
    }
  }
  if (auto pp = hs.get_pusherpool()) {
    pp->start();
  }

  hs.register_sync_shutdown_handler(
      []() { hs_logger()->info("Shutting down..."); });

  setup_sentry(hs);
  setup_sdnotify(hs);

  if (cfg.worker.run_background_tasks) {
    hs.start_background_tasks();
    start_phone_stats_home(hs);
  }

  if (freeze) {
    hs_logger()->info(
        "garbage collector: Freezing all allocated objects in the hopes that "
        "(almost) everything currently allocated are things that will be used "
        "by the homeserver for the rest of time.");
  }

  // Запускаем фоновые обновления схемы/данных для всех баз данных
  // (перевод цикла `for db in hs.get_datastores().databases` из homeserver.py).
  if (auto datastores = hs.get_datastores()) {
    for (const auto& [db_name, updater] : datastores->database_updaters) {
      (void)db_name;
      if (updater) {
        updater->start_doing_background_updates();
      }
    }
  }
}

void start_reactor(const config::HomeServerConfig& config) {
  StartReactorOptions opts;
  opts.appname = "synapse-homeserver";
  opts.soft_file_limit = config.server.soft_file_limit;
  opts.gc_thresholds = config.server.gc_thresholds;
  opts.gc_min_intervals = config.server.gc_seconds;
  opts.pid_file = config.server.pid_file;
  opts.daemonize = config.server.daemonize;
  opts.print_pidfile = config.server.print_pidfile;
  opts.logger = hs_logger();
  start_reactor(opts);
}

int homeserver_main(const std::vector<std::string>& argv) {
  auto owned_cfg = load_or_generate_config(argv);
  std::shared_ptr<config::HomeServerConfig> cfg(std::move(owned_cfg));

  pcp::logging::LoggingContextGuard ctx("main", cfg->server.server_name);

  auto hs = create_homeserver(cfg);
  try {
    setup(*hs);
  } catch (const std::exception& e) {
    handle_startup_exception(e);
  }

  if (!cfg->logging.no_redirect_stdio) {
    redirect_stdio_to_logs();
  }

  register_start(*hs, [&hs]() { start(*hs); });

  start_reactor(*cfg);
  hs->shutdown();
  return 0;
}

int homeserver_main(int argc, char* const* argv) {
  std::vector<std::string> args;
  if (argc > 1 && argv != nullptr) {
    args.reserve(static_cast<std::size_t>(argc - 1));
    for (int i = 1; i < argc; ++i) {
      args.emplace_back(argv[i] != nullptr ? argv[i] : "");
    }
  }
  return homeserver_main(args);
}

}  // namespace pcp::app
