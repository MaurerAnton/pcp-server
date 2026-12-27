#include "pcp/app/generic_worker.hpp"

#include "pcp/api/urls.hpp"
#include "pcp/app/phone_stats_home.hpp"
#include "pcp/config/ops_observability.hpp"
#include "pcp/federation/federation_server.hpp"
#include "pcp/handlers/admin_misc.hpp"
#include "pcp/handlers/auth.hpp"
#include "pcp/handlers/discovery.hpp"
#include "pcp/handlers/external_auth.hpp"
#include "pcp/handlers/register_account.hpp"
#include "pcp/logging/context.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/media/media_repository.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/metrics/system_metrics.hpp"
#include "pcp/push/pushers.hpp"
#include "pcp/replication/http/base.hpp"
#include "pcp/replication/http/endpoints.hpp"
#include "pcp/replication/tcp/handler.hpp"
#include "pcp/rest/admin/ops.hpp"
#include "pcp/rest/admin/rooms_media.hpp"
#include "pcp/rest/client/auth_account.hpp"
#include "pcp/rest/client/e2ee_devices.hpp"
#include "pcp/rest/client/profile_push_misc.hpp"
#include "pcp/rest/client/room.hpp"
#include "pcp/rest/client/room_extras.hpp"
#include "pcp/rest/client/state_ephemeral.hpp"
#include "pcp/rest/client/sync.hpp"
#include "pcp/rest/key/v2/key_resources.hpp"
#include "pcp/rest/media/media_resources.hpp"
#include "pcp/rest/synapse_extra.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/util/caches/lrucache.hpp"

#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::app {

namespace {

std::shared_ptr<pcp::logging::Logger> worker_logger() {
  return pcp::logging::get_logger("synapse.app.generic_worker");
}

bool contains_name(const std::vector<std::string>& names,
                   std::string_view needle) {
  return std::find(names.begin(), names.end(), needle) != names.end();
}

// Промежуточный узел дерева ресурсов с откатом на листовой ресурс.
class WorkerFallbackBranchResource final : public http::HttpResource {
 public:
  explicit WorkerFallbackBranchResource(
      std::shared_ptr<http::HttpResource> fallback)
      : fallback_(std::move(fallback)) {}

  [[nodiscard]] bool is_leaf() const noexcept override { return false; }

  [[nodiscard]] std::string resource_name() const override {
    return fallback_ ? fallback_->resource_name()
                     : "WorkerFallbackBranchResource";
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

std::vector<std::string> split_path(std::string_view raw_path) {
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

std::shared_ptr<http::HttpResource> build_resource_tree(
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
    const auto segments = split_path(raw_path);
    if (segments.empty()) {
      root_resource->put_child("", leaf_resource);
      continue;
    }

    auto current = root_resource;
    for (std::size_t i = 0; i + 1 < segments.size(); ++i) {
      const auto& seg = segments[i];
      const auto& existing = current->children();
      const auto it = existing.find(seg);
      if (it == existing.end() || !it->second) {
        auto branch = std::make_shared<http::UnrecognizedRequestResource>();
        current->put_child(seg, branch);
        current = std::move(branch);
      } else if (it->second->is_leaf()) {
        auto wrapped =
            std::make_shared<WorkerFallbackBranchResource>(it->second);
        current->put_child(seg, wrapped);
        current = std::move(wrapped);
      } else {
        current = it->second;
      }
    }

    const auto& last_seg = segments.back();
    const auto& existing = current->children();
    const auto it = existing.find(last_seg);
    if (it != existing.end() && it->second && !it->second->is_leaf() &&
        !it->second->children().empty()) {
      auto wrapped =
          std::make_shared<WorkerFallbackBranchResource>(leaf_resource);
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

class WorkerFederationMediaAdapter final
    : public pcp::federation::FederationMediaRepositoryInterface {
 public:
  explicit WorkerFederationMediaAdapter(HomeServer& hs) : hs_(hs) {}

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

struct WorkerFederationAdaptersHolder {
  std::shared_ptr<pcp::federation::DataStoreFederationServerAdapter> store;
  std::shared_ptr<WorkerFederationMediaAdapter> media;

  explicit WorkerFederationAdaptersHolder(HomeServer& hs)
      : store(std::make_shared<pcp::federation::DataStoreFederationServerAdapter>(
            *hs.get_datastore(), hs.get_storage_controllers()->state.get())),
        media(std::make_shared<WorkerFederationMediaAdapter>(hs)) {}
};

class WorkerTransportLayerServer final
    : private WorkerFederationAdaptersHolder,
      public pcp::federation::TransportLayerServer {
 public:
  WorkerTransportLayerServer(HomeServer& hs,
                             std::vector<std::string> servlet_groups)
      : WorkerFederationAdaptersHolder(hs),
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
      WorkerFederationMediaAdapter& media_adapter) {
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

std::shared_ptr<http::ClientRestResource> build_worker_client_resource(
    HomeServer& hs,
    const std::optional<std::vector<std::string>>& servlet_groups =
        std::nullopt) {
  auto client_res = std::make_shared<http::ClientRestResource>(
      &hs.get_clock(), &hs.get_config());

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
       [&hs](http::HttpServer& server) {
         auto& jr = dynamic_cast<http::JsonResource&>(server);
         pcp::rest::client::register_rendezvous_servlets(hs, jr);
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

  client_res->define_servlet_group("client", std::move(client_group));

  if (hs.get_config().media.can_load_media_repo) {
    std::vector<http::ClientServletRegistration> media_group;
    media_group.push_back(
        {"media",
         [&hs](http::HttpServer& server) {
           auto& jr = dynamic_cast<http::JsonResource&>(server);
           pcp::rest::client::register_media_servlets(hs, jr);
         },
         /*main_process_only=*/false});
    client_res->define_servlet_group("media", std::move(media_group));
  }

  client_res->register_servlet_groups(*client_res, servlet_groups);
  return client_res;
}

std::shared_ptr<http::JsonResource> build_worker_health_resource(
    HomeServer& hs) {
  auto res = std::make_shared<http::JsonResource>(
      &hs.get_clock(), &hs.get_config(), /*canonical_json=*/false);
  std::make_shared<pcp::rest::HealthResource>()->register_servlet(*res);
  return res;
}

std::shared_ptr<http::JsonResource> build_worker_well_known_resource(
    HomeServer& hs) {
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

std::map<std::string, std::shared_ptr<http::HttpResource>>
build_worker_synapse_client_tree(HomeServer& hs) {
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

  resources[std::string(api::SYNAPSE_CLIENT_API_PREFIX)] =
      std::move(synapse_client_res);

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

std::optional<config::HttpListenerConfig> to_http_listener_config(
    const std::optional<config::WorkerHttpListenerConfig>& in) {
  if (!in.has_value()) {
    return std::nullopt;
  }
  config::HttpListenerConfig out;
  out.x_forwarded = in->x_forwarded;
  out.additional_resources = in->additional_resources;
  out.tag = in->tag;
  out.request_id_header = in->request_id_header;
  out.resources.reserve(in->resources.size());
  for (const auto& r : in->resources) {
    config::HttpResourceConfig rc;
    rc.names = r.names;
    rc.compress = r.compress;
    out.resources.push_back(std::move(rc));
  }
  return out;
}

}  // namespace

bool is_supported_worker_app(std::string_view worker_app) noexcept {
  return std::find(ALLOWED_WORKER_APPS.begin(), ALLOWED_WORKER_APPS.end(),
                   worker_app) != ALLOWED_WORKER_APPS.end();
}

config::ListenerConfig to_listener_config(
    const config::WorkerListenerConfig& worker_listener) {
  if (worker_listener.is_tcp()) {
    const auto& src = worker_listener.as_tcp();
    config::TCPListenerConfig dst;
    dst.port = src.port;
    dst.bind_addresses = src.bind_addresses;
    dst.type = src.type;
    dst.tls = src.tls;
    dst.http_options = to_http_listener_config(src.http_options);
    return dst;
  }
  const auto& src = worker_listener.as_unix();
  config::UnixListenerConfig dst;
  dst.path = src.path;
  dst.mode = src.mode;
  dst.type = src.type;
  dst.http_options = to_http_listener_config(src.http_options);
  return dst;
}

// ============================================================================
// GenericWorkerServer
// ============================================================================

GenericWorkerServer::GenericWorkerServer(
    std::shared_ptr<config::HomeServerConfig> config,
    std::shared_ptr<util::Clock> clock)
    : HomeServer(std::move(config), std::move(clock)) {}

GenericWorkerServer::GenericWorkerServer(
    std::unique_ptr<config::HomeServerConfig> config,
    std::shared_ptr<util::Clock> clock)
    : HomeServer(std::move(config), std::move(clock)) {}

std::map<std::string, std::shared_ptr<http::HttpResource>>
GenericWorkerServer::configure_listener_resources(
    const config::WorkerListenerConfig& listener_config) {
  return configure_listener_resources(to_listener_config(listener_config));
}

std::map<std::string, std::shared_ptr<http::HttpResource>>
GenericWorkerServer::configure_listener_resources(
    const config::ListenerConfig& listener_config) {
  const auto& http_opts = config::listener_http_options(listener_config);
  if (!http_opts.has_value()) {
    throw ListenerException(listener_config);
  }

  const auto& cfg = get_config();

  // На каждом HTTP-слушателе воркера всегда монтируются /health и /_synapse/admin.
  auto admin_resource = std::make_shared<http::JsonResource>(
      &get_clock(), &cfg, /*canonical_json=*/false);
  std::map<std::string, std::shared_ptr<http::HttpResource>> resources;
  resources["/health"] = build_worker_health_resource(*this);
  resources[std::string(api::ADMIN_PREFIX)] = admin_resource;

  for (const auto& res : http_opts->resources) {
    for (const auto& name : res.names) {
      if (name == "metrics") {
        auto metrics_res = std::make_shared<http::JsonResource>(
            &get_clock(), &cfg, /*canonical_json=*/false);
        std::make_shared<pcp::rest::MetricsServlet>(*this)->register_servlet(
            *metrics_res);
        resources[std::string(api::METRICS_PREFIX)] = std::move(metrics_res);
      } else if (name == "client") {
        resources[std::string(api::CLIENT_API_PREFIX)] =
            build_worker_client_resource(*this);
        for (auto& [path, tree_res] : build_worker_synapse_client_tree(*this)) {
          resources[path] = std::move(tree_res);
        }
        resources["/.well-known"] = build_worker_well_known_resource(*this);
        pcp::rest::admin::register_servlets(*this, *admin_resource);
      } else if (name == "federation") {
        resources[std::string(api::FEDERATION_PREFIX)] =
            get_federation_transport_server();
      } else if (name == "media") {
        if (cfg.media.can_load_media_repo) {
          std::shared_ptr<http::HttpResource> media_repo =
              std::make_shared<pcp::rest::media::MediaRepositoryResource>(*this);

          // Регистрируем административные сервлеты медиа на воркере.
          pcp::rest::admin::register_servlets_for_media_repo(*this,
                                                             *admin_resource);

          resources[std::string(api::MEDIA_R0_PREFIX)] = media_repo;
          resources[std::string(api::MEDIA_V3_PREFIX)] = media_repo;
          resources[std::string(api::LEGACY_MEDIA_PREFIX)] =
              std::move(media_repo);

          if (!contains_name(res.names, "federation")) {
            resources[std::string(api::FEDERATION_PREFIX)] =
                std::make_shared<WorkerTransportLayerServer>(
                    *this, std::vector<std::string>{"media"});
          }
          if (!contains_name(res.names, "client")) {
            resources[std::string(api::CLIENT_API_PREFIX)] =
                build_worker_client_resource(*this,
                                             std::vector<std::string>{"media"});
          }
        } else {
          worker_logger()->warning(
              "A 'media' listener is configured but the media repository is "
              "disabled. Ignoring.");
        }
      } else if (name == "health") {
        // /health уже добавлен по умолчанию.
        continue;
      }

      if (name == "openid" && !contains_name(res.names, "federation")) {
        resources[std::string(api::FEDERATION_PREFIX)] =
            std::make_shared<WorkerTransportLayerServer>(
                *this, std::vector<std::string>{"openid"});
      }

      if (name == "keys" || name == "federation") {
        resources[std::string(api::SERVER_KEY_PREFIX)] =
            std::make_shared<pcp::rest::key::v2::KeyResource>(*this);
      }

      if (name == "replication") {
        resources[std::string(replication::http::REPLICATION_PREFIX)] =
            get_replication_rest_resource();
      }
    }
  }

  // Подключаем дополнительные веб-ресурсы, зарегистрированные модулями.
  for (auto& [path, mod_res] : get_module_web_resources()) {
    resources[path] = std::move(mod_res);
  }

  return resources;
}

void GenericWorkerServer::listen_http(
    const config::WorkerListenerConfig& listener_config) {
  listen_http(to_listener_config(listener_config));
}

void GenericWorkerServer::listen_http(
    const config::ListenerConfig& listener_config) {
  auto resources = configure_listener_resources(listener_config);
  auto root_resource = build_resource_tree(
      resources, std::make_shared<http::OptionsResource>());

  std::shared_ptr<crypto::ServerContextFactory> tls_factory;
  if (config::listener_is_tls(listener_config)) {
    tls_factory = get_server_tls_context_factory();
  }

  auto site = pcp::app::listen_http(
      *this,
      listener_config,
      std::move(root_resource),
      get_version_string(),
      max_request_body_size(get_config()),
      std::move(tls_factory));

  auto stop_fn = [site]() {
    if (site) {
      site->stop();
    }
  };
  listener_stops_.push_back(stop_fn);
  register_sync_shutdown_handler(std::move(stop_fn));
}

void GenericWorkerServer::start_listening() {
  if (!is_setup()) {
    HomeServer::setup();
  }

  const auto& cfg = get_config();
  for (const auto& listener : cfg.worker.worker_listeners) {
    const std::string& ltype = listener.type();
    if (ltype == "http") {
      listen_http(listener);
    } else if (ltype == "manhole") {
      if (listener.is_tcp()) {
        const auto& tcp = listener.as_tcp();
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
            "Can not using a unix socket for manhole at this time.");
      }
    } else if (ltype == "metrics") {
      if (!cfg.metrics.enable_metrics) {
        worker_logger()->warning(
            "Metrics listener configured, but enable_metrics is not True!");
      } else if (listener.is_tcp()) {
        const auto& tcp = listener.as_tcp();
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
      worker_logger()->warning("Unsupported listener type: " + ltype);
    }
  }

  if (auto repl_handler = get_replication_command_handler()) {
    repl_handler->start_replication();
  }
}

// ============================================================================
// Компонуемые функции и точка входа generic_worker
// ============================================================================

std::unique_ptr<config::HomeServerConfig> load_worker_config(
    const std::vector<std::string>& argv_options,
    std::ostream& err) {
  try {
    return config::HomeServerConfig::load_config("Synapse worker",
                                                 argv_options);
  } catch (const config::ConfigError& e) {
    err << "\n" << e.what() << "\n";
    err.flush();
    std::exit(1);
  }
}

std::unique_ptr<GenericWorkerServer> create_generic_worker(
    std::shared_ptr<config::HomeServerConfig> config,
    std::shared_ptr<util::Clock> clock) {
  if (!config) {
    throw config::ConfigError("HomeServerConfig must not be null.");
  }

  if (!config->worker.worker_app.has_value() ||
      !is_supported_worker_app(*config->worker.worker_app)) {
    const std::string got =
        config->worker.worker_app.value_or("<unset>");
    throw config::ConfigError("Unsupported or missing worker_app: '" + got +
                              "'");
  }

  pcp::util::caches::set_track_memory_usage(config->caches.track_memory_usage);

  if (config->server.gc_seconds.has_value()) {
    const auto& [g0, g1, g2] = *config->server.gc_seconds;
    pcp::metrics::GCManager::instance().set_min_intervals({g0, g1, g2});
  }

  return std::make_unique<GenericWorkerServer>(std::move(config),
                                               std::move(clock));
}

void setup(GenericWorkerServer& hs) {
  const auto& cfg = hs.get_config();

  config::LoggingSetupParams log_params;
  log_params.log_config_path = cfg.logging.log_config;
  log_params.worker_log_config_path = cfg.worker.worker_log_config;
  log_params.server_name = cfg.server.server_name;
  if (!cfg.server.public_baseurl.empty()) {
    log_params.public_baseurl = cfg.server.public_baseurl;
  }
  log_params.instance_name = hs.get_instance_name();
  log_params.use_worker_options = true;
  config::setup_logging(log_params);

  pcp::logging::init_tracer(cfg.tracing.to_logging_tracer_config(
      cfg.server.server_name, hs.get_instance_name()));

  hs.setup();

  // Гарантируем инициализацию replication_streamer на случай, если воркер
  // выступает писателем каких-либо потоков репликации.
  (void)hs.get_replication_streamer();
}

void start(GenericWorkerServer& hs, bool freeze) {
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
      worker_logger()->info("Loaded module " + mod.provider.name);
      (void)instance;
    }
  }

  if (cfg.auto_accept_invites.enabled) {
    worker_logger()->info("Loaded local module InviteAutoAccepter");
  }

  if (auto p = hs.get_password_auth_provider()) {
    p->load_legacy_password_auth_providers({});
  }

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
      []() { worker_logger()->info("Shutting down..."); });

  setup_sentry(hs);
  setup_sdnotify(hs);

  if (cfg.worker.run_background_tasks) {
    hs.start_background_tasks();
    start_phone_stats_home(hs);
  }

  if (freeze) {
    worker_logger()->info(
        "garbage collector: Freezing all allocated objects in the hopes that "
        "(almost) everything currently allocated are things that will be used "
        "by the homeserver for the rest of time.");
  }
}

int generic_worker_main(const std::vector<std::string>& argv) {
  auto owned_cfg = load_worker_config(argv);
  std::shared_ptr<config::HomeServerConfig> cfg(std::move(owned_cfg));

  pcp::logging::LoggingContextGuard ctx("main", cfg->server.server_name);

  auto hs = create_generic_worker(cfg);
  try {
    setup(*hs);
  } catch (const std::exception& e) {
    handle_startup_exception(e);
  }

  if (!cfg->logging.no_redirect_stdio) {
    redirect_stdio_to_logs();
  }

  register_start(*hs, [&hs]() { start(*hs); });

  start_worker_reactor("synapse-generic-worker", *cfg);
  hs->shutdown();
  return 0;
}

int generic_worker_main(int argc, char* const* argv) {
  std::vector<std::string> args;
  if (argc > 1 && argv != nullptr) {
    args.reserve(static_cast<std::size_t>(argc - 1));
    for (int i = 1; i < argc; ++i) {
      args.emplace_back(argv[i] != nullptr ? argv[i] : "");
    }
  }
  return generic_worker_main(args);
}

}  // namespace pcp::app
