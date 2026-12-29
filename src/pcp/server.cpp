// Центральный контейнер внедрения зависимостей (DI) и жизненного цикла PCP Server.
// Полный перевод synapse/server.py (1333 строки, Matrix Synapse v1.167.1) в C++23.

#include "pcp/server.hpp"

#include "pcp/api/auth.hpp"
#include "pcp/api/auth_blocking.hpp"
#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/filtering.hpp"
#include "pcp/api/presence.hpp"
#include "pcp/api/ratelimiting.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/appservice/appservice.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/crypto/context_factory.hpp"
#include "pcp/crypto/event_signing.hpp"
#include "pcp/crypto/keyring.hpp"
#include "pcp/events/builder.hpp"
#include "pcp/events/event.hpp"
#include "pcp/events/utils.hpp"
#include "pcp/federation/federation_base.hpp"
#include "pcp/federation/federation_client.hpp"
#include "pcp/federation/federation_server.hpp"
#include "pcp/federation/sender.hpp"
#include "pcp/http/client.hpp"
#include "pcp/http/matrixfederationclient.hpp"
#include "pcp/http/server.hpp"
#include "pcp/http/servlet.hpp"
#include "pcp/http/site.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/media/media_repository.hpp"
#include "pcp/media/media_storage.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/metrics/system_metrics.hpp"
#include "pcp/module_api/module_api.hpp"
#include "pcp/notifier.hpp"
#include "pcp/push/evaluator.hpp"
#include "pcp/push/pushers.hpp"
#include "pcp/replication/http/base.hpp"
#include "pcp/replication/http/endpoints.hpp"
#include "pcp/replication/tcp/handler.hpp"
#include "pcp/replication/tcp/protocol.hpp"
#include "pcp/replication/tcp/streams.hpp"
#include "pcp/server_notices/server_notices.hpp"
#include "pcp/state/acl.hpp"
#include "pcp/state/state_handler.hpp"
#include "pcp/storage/controllers/controllers.hpp"
#include "pcp/storage/databases/databases.hpp"
#include "pcp/storage/databases/main/account_data.hpp"
#include "pcp/storage/databases/main/admin_misc_stores.hpp"
#include "pcp/storage/databases/main/appservice_ips_lock.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/devices.hpp"
#include "pcp/storage/databases/main/event_federation.hpp"
#include "pcp/storage/databases/main/event_push_actions.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/keys.hpp"
#include "pcp/storage/databases/main/msc_stores.hpp"
#include "pcp/storage/databases/main/profile_filtering_tags.hpp"
#include "pcp/storage/databases/main/push_rule_pusher.hpp"
#include "pcp/storage/databases/main/registration.hpp"
#include "pcp/storage/databases/main/relations.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/storage/databases/main/stats_mau_metrics.hpp"
#include "pcp/storage/databases/main/transactions_cache.hpp"
#include "pcp/storage/databases/state/store.hpp"
#include "pcp/storage/prepare_database.hpp"
#include "pcp/streams/events.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/caches/lrucache.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/macaroons.hpp"
#include "pcp/util/ratelimitutils.hpp"
#include "pcp/util/stringutils.hpp"
#include "pcp/util/task_scheduler.hpp"
#include "pcp/version.hpp"
#include "pcp/visibility.hpp"

// Порядок подключения заголовков обработчиков фиксирован для устранения
// коллизий одноимённых inline constexpr-констант между независимыми модулями:
// profile_account_data.hpp, admin_misc.hpp, message.hpp подключаются первыми,
// затем pagination_events.hpp и room_member.hpp с макро-переименованием дублей.
#include "pcp/handlers/admin_misc.hpp"
#include "pcp/handlers/auth.hpp"
#include "pcp/handlers/device.hpp"
#include "pcp/handlers/e2e_keys.hpp"
#include "pcp/handlers/ephemeral.hpp"
#include "pcp/handlers/external_auth.hpp"
#include "pcp/handlers/federation.hpp"
#include "pcp/handlers/federation_event.hpp"
#include "pcp/handlers/identity_email.hpp"
#include "pcp/handlers/initial_sync.hpp"
#include "pcp/handlers/message.hpp"
#include "pcp/handlers/presence.hpp"
#include "pcp/handlers/profile_account_data.hpp"
#include "pcp/handlers/register_account.hpp"
#include "pcp/handlers/room.hpp"
#include "pcp/handlers/search_relations.hpp"
#include "pcp/handlers/sliding_sync.hpp"
#include "pcp/handlers/sso.hpp"
#include "pcp/handlers/sync.hpp"

#define NEW_EVENT_DURING_PURGE_LOCK_NAME \
  PCP_PAGINATION_NEW_EVENT_DURING_PURGE_LOCK_NAME
#include "pcp/handlers/pagination_events.hpp"
#undef NEW_EVENT_DURING_PURGE_LOCK_NAME

#define MAX_DISPLAYNAME_LEN PCP_ROOM_MEMBER_MAX_DISPLAYNAME_LEN
#define MAX_AVATAR_URL_LEN PCP_ROOM_MEMBER_MAX_AVATAR_URL_LEN
#define PURGE_ROOM_ACTION_NAME PCP_ROOM_MEMBER_PURGE_ROOM_ACTION_NAME
#include "pcp/handlers/room_member.hpp"
#undef MAX_DISPLAYNAME_LEN
#undef MAX_AVATAR_URL_LEN
#undef PURGE_ROOM_ACTION_NAME

// discovery.hpp подключает room_member.hpp (уже защищённый #pragma once).
#include "pcp/handlers/discovery.hpp"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <exception>
#include <filesystem>
#include <future>
#include <set>
#include <span>
#include <stdexcept>
#include <type_traits>
#include <unordered_map>
#include <utility>

namespace pcp {

namespace {

[[nodiscard]] std::shared_ptr<pcp::logging::Logger> server_logger() {
  static auto logger = pcp::logging::get_logger("synapse.server");
  return logger;
}

// ============================================================================
// Вспомогательные конвертеры между типами подсистем
// ============================================================================

[[nodiscard]] pcp::api::AuthRequester make_auth_requester_from_types(
    const pcp::types::Requester& req) {
  std::unordered_set<std::string> scope_set(req.scope.begin(), req.scope.end());
  return pcp::api::create_auth_requester(
      req.user_id,
      req.access_token_id,
      req.is_guest,
      std::move(scope_set),
      req.shadow_banned,
      req.device_id,
      req.app_service_id,
      req.authenticated_entity.empty()
          ? std::optional<std::string>(std::nullopt)
          : std::optional<std::string>(req.authenticated_entity));
}

[[nodiscard]] pcp::api::AppServiceRecord convert_app_service_to_auth_record(
    const pcp::config::ApplicationService& svc) {
  pcp::api::AppServiceRecord rec;
  rec.id = svc.id;
  rec.sender = svc.sender.to_string();
  rec.token = svc.token;
  rec.rate_limited = svc.rate_limited;
  if (svc.ip_range_whitelist.has_value()) {
    for (const auto& net : svc.ip_range_whitelist->networks()) {
      rec.ip_range_whitelist.push_back(net.to_string());
    }
  }
  if (auto it = svc.namespaces.find(
          std::string(pcp::config::ApplicationService::NS_USERS));
      it != svc.namespaces.end()) {
    for (const auto& ns : it->second) {
      rec.user_namespace_regexes.push_back(ns.regex_str);
    }
  }
  rec.scopes.insert(svc.scopes.begin(), svc.scopes.end());
  rec.custom_user_matcher = [svc](std::string_view user_id) {
    return svc.is_interested_in_user(user_id);
  };
  return rec;
}

[[nodiscard]] pcp::events::EventContext to_events_event_context(
    const pcp::state::EventContext& ctx,
    const pcp::events::EventContextStorage& storage,
    const std::shared_ptr<pcp::storage::main::DataStore>& store) {
  std::optional<std::int64_t> state_group;
  if (!ctx.rejected.has_value()) {
    state_group = ctx.state_group();
  }
  std::shared_ptr<pcp::config::ApplicationService> app_service;
  if (ctx.app_service_id.has_value() && store && store->appservice) {
    if (auto found = store->appservice->get_app_service_by_id(
            *ctx.app_service_id)) {
      app_service =
          std::make_shared<pcp::config::ApplicationService>(std::move(*found));
    }
  }
  return pcp::events::EventContext(
      storage,
      ctx.state_group_deltas,
      ctx.rejected,
      state_group,
      ctx.state_group_before_event,
      ctx.state_delta_due_to_event(),
      std::move(app_service),
      ctx.partial_state);
}

[[nodiscard]] pcp::state::EventContext to_state_event_context(
    const pcp::events::EventContext& ctx,
    const std::shared_ptr<pcp::state::StateStorageController>& state_storage) {
  std::optional<std::int64_t> state_group;
  if (!ctx.rejected.has_value()) {
    state_group = ctx.state_group();
  }
  std::optional<std::string> app_service_id;
  if (ctx.app_service) {
    app_service_id = ctx.app_service->id;
  }
  return pcp::state::EventContext(
      state_storage,
      ctx.state_group_deltas,
      ctx.rejected,
      state_group,
      ctx.state_group_before_event,
      ctx.state_delta_due_to_event(),
      std::move(app_service_id),
      ctx.partial_state);
}

[[nodiscard]] std::shared_ptr<pcp::events::UnpersistedEventContextBase>
to_events_unpersisted_context(
    const pcp::handlers::CreatedEventContext& created,
    const pcp::events::EventContextStorage& storage,
    const std::shared_ptr<pcp::storage::main::DataStore>& store) {
  if (created.is_unpersisted()) {
    const auto& u = created.as_unpersisted();
    auto out = std::make_shared<pcp::events::UnpersistedEventContext>(
        storage,
        u.state_group_before_event,
        u.state_group_after_event,
        u.state_delta_due_to_event,
        u.prev_group_for_state_group_before_event,
        u.delta_ids_to_state_group_before_event,
        u.partial_state,
        u.state_map_before_event);
    if (u.app_service_id.has_value() && store && store->appservice) {
      if (auto found =
              store->appservice->get_app_service_by_id(*u.app_service_id)) {
        out->app_service = std::make_shared<pcp::config::ApplicationService>(
            std::move(*found));
      }
    }
    return out;
  }
  const auto& p = created.as_persisted();
  return std::make_shared<pcp::events::EventContext>(
      to_events_event_context(p, storage, store));
}

[[nodiscard]] std::vector<pcp::handlers::EventPersistencePair>
convert_events_pairs_to_state_pairs(
    const std::vector<pcp::events::EventPersistencePair>& pairs,
    const std::shared_ptr<pcp::state::StateStorageController>& state_storage) {
  std::vector<pcp::handlers::EventPersistencePair> out;
  out.reserve(pairs.size());
  for (const auto& [event, ctx] : pairs) {
    if (ctx) {
      out.emplace_back(event, to_state_event_context(*ctx, state_storage));
    } else {
      out.emplace_back(event,
                       pcp::state::EventContext::for_outlier(state_storage));
    }
  }
  return out;
}

[[nodiscard]] pcp::config::ListenerConfig make_listener_config_from_worker(
    const pcp::config::WorkerListenerConfig& w) {
  auto convert_http_opts =
      [](const std::optional<pcp::config::WorkerHttpListenerConfig>& in)
      -> std::optional<pcp::config::HttpListenerConfig> {
    if (!in.has_value()) {
      return std::nullopt;
    }
    pcp::config::HttpListenerConfig out;
    out.x_forwarded = in->x_forwarded;
    out.additional_resources = in->additional_resources;
    out.tag = in->tag;
    out.request_id_header = in->request_id_header;
    out.resources.reserve(in->resources.size());
    for (const auto& r : in->resources) {
      pcp::config::HttpResourceConfig hr;
      hr.names = r.names;
      hr.compress = r.compress;
      out.resources.push_back(std::move(hr));
    }
    return out;
  };

  if (w.is_tcp()) {
    const auto& src = w.as_tcp();
    pcp::config::TCPListenerConfig tcp;
    tcp.port = src.port;
    tcp.bind_addresses = src.bind_addresses;
    tcp.type = src.type;
    tcp.tls = src.tls;
    tcp.http_options = convert_http_opts(src.http_options);
    return pcp::config::ListenerConfig{std::move(tcp)};
  }
  const auto& src = w.as_unix();
  pcp::config::UnixListenerConfig u;
  u.path = src.path;
  u.mode = src.mode;
  u.type = src.type;
  u.http_options = convert_http_opts(src.http_options);
  return pcp::config::ListenerConfig{std::move(u)};
}

// Монтирует HTTP-ресурс в дерево маршрутов root по сегментам пути (аналог create_resource_tree).
void mount_resource_at_path(
    const std::shared_ptr<pcp::http::HttpResource>& root,
    std::string_view raw_path,
    std::shared_ptr<pcp::http::HttpResource> leaf_resource) {
  if (!root || !leaf_resource) {
    return;
  }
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
  if (segments.empty()) {
    root->put_child("", std::move(leaf_resource));
    return;
  }
  auto current = root;
  pcp::http::SynapseRequest probe_req;
  for (std::size_t i = 0; i + 1 < segments.size(); ++i) {
    auto existing = current->get_child_with_default(segments[i], probe_req);
    if (!existing || existing->is_leaf() ||
        existing->resource_name() == "UnrecognizedRequestResource") {
      auto branch = std::make_shared<pcp::http::UnrecognizedRequestResource>();
      current->put_child(segments[i], branch);
      current = std::move(branch);
    } else {
      current = std::move(existing);
    }
  }
  current->put_child(segments.back(), std::move(leaf_resource));
}

// ============================================================================
// Адаптеры слоя хранения и базовой инфраструктуры
// ============================================================================

class DataStoreAuthStoreAdapter final : public pcp::api::AuthStoreInterface {
 public:
  DataStoreAuthStoreAdapter(
      std::shared_ptr<pcp::storage::main::DataStore> store,
      std::shared_ptr<pcp::storage::controllers::StorageControllers>
          controllers)
      : store_(std::move(store)), controllers_(std::move(controllers)) {}

  std::pair<std::optional<std::string>, std::optional<std::string>>
  get_local_current_membership_for_user_in_room(
      const std::string& user_id, const std::string& room_id) override {
    return store_->roommember->get_local_current_membership_for_user_in_room(
        user_id, room_id);
  }

  bool did_forget(const std::string& user_id,
                  const std::string& room_id) override {
    return store_->roommember->did_forget(user_id, room_id);
  }

  std::optional<pcp::api::AuthEventSummary> get_event(
      const std::string& event_id) override {
    auto ev = store_->events_worker->get_event(
        event_id,
        pcp::storage::main::EventRedactBehaviour::redact,
        /*get_prev_content=*/false,
        /*allow_rejected=*/false,
        /*allow_none=*/true);
    if (!ev) {
      return std::nullopt;
    }
    pcp::api::AuthEventSummary summary;
    summary.event_id = ev->event_id();
    summary.type = ev->type();
    summary.sender = ev->sender();
    summary.state_key = ev->state_key();
    summary.content = ev->content();
    summary.room_version = std::string(ev->room_version().identifier);
    summary.is_outlier = ev->internal_metadata().is_outlier();
    summary.is_out_of_band_membership =
        ev->internal_metadata().is_out_of_band_membership();
    return summary;
  }

  std::optional<pcp::api::AuthEventSummary> get_current_state_event(
      const std::string& room_id,
      std::string_view event_type,
      std::string_view state_key) override {
    if (!controllers_ || !controllers_->state) {
      return std::nullopt;
    }
    const auto filter = pcp::types::StateFilter::from_types(
        {{std::string(event_type), std::string(state_key)}});
    const auto state_ids =
        controllers_->state->get_current_state_ids(room_id, filter);
    auto it = state_ids.find(
        pcp::types::StateKey{std::string(event_type), std::string(state_key)});
    if (it == state_ids.end()) {
      return std::nullopt;
    }
    return get_event(it->second);
  }

  std::unordered_set<std::string> get_server_announcement_room_ids() override {
    std::unordered_set<std::string> out;
    if (store_->announcements) {
      auto ids = store_->announcements->get_server_announcement_room_ids();
      out.insert(ids.begin(), ids.end());
    }
    return out;
  }

  std::optional<pcp::api::StoredUserInfo> get_user_by_id(
      const std::string& user_id) override {
    auto info = store_->registration->get_user_by_id(user_id);
    if (!info.has_value()) {
      return std::nullopt;
    }
    pcp::api::StoredUserInfo out;
    out.user_id = info->user_id.to_string();
    out.is_guest = info->is_guest;
    out.is_deactivated = info->is_deactivated;
    out.is_locked = info->locked;
    out.is_shadow_banned = info->is_shadow_banned;
    return out;
  }

  std::optional<pcp::api::AppServiceRecord> get_app_service_by_token(
      const std::string& token) override {
    if (!store_->appservice) {
      return std::nullopt;
    }
    auto svc = store_->appservice->get_app_service_by_token(token);
    if (!svc.has_value()) {
      return std::nullopt;
    }
    return convert_app_service_to_auth_record(*svc);
  }

  std::optional<pcp::api::AppServiceRecord> get_app_service_by_id(
      const std::string& as_id) override {
    if (!store_->appservice) {
      return std::nullopt;
    }
    auto svc = store_->appservice->get_app_service_by_id(as_id);
    if (!svc.has_value()) {
      return std::nullopt;
    }
    return convert_app_service_to_auth_record(*svc);
  }

  bool device_exists(const std::string& user_id,
                     const std::string& device_id) override {
    return store_->devices->get_device(user_id, device_id).has_value();
  }

  void insert_client_ip(const std::string& user_id,
                        const std::string& access_token,
                        const std::string& ip,
                        const std::string& user_agent,
                        const std::optional<std::string>& device_id) override {
    store_->client_ips->insert_client_ip(
        user_id, access_token, ip, user_agent, device_id);
  }

  std::optional<pcp::api::AccessTokenUserInfo> get_user_by_access_token(
      const std::string& token) override {
    auto info = store_->registration->get_user_by_access_token(token);
    if (!info.has_value()) {
      return std::nullopt;
    }
    pcp::api::AccessTokenUserInfo out;
    out.user_id = info->user_id;
    out.token_id = info->token_id;
    out.is_guest = info->is_guest;
    out.shadow_banned = info->shadow_banned;
    out.device_id = info->device_id;
    out.valid_until_ms = info->valid_until_ms;
    out.token_owner = info->token_owner;
    return out;
  }

  void mark_access_token_as_used(std::int64_t token_id) override {
    store_->registration->mark_access_token_as_used(token_id);
  }

  bool get_user_locked_status(const std::string& user_id) override {
    return store_->registration->get_user_locked_status(user_id);
  }

  bool is_server_admin(const std::string& user_id) override {
    return store_->registration->is_server_admin(user_id);
  }

  bool is_feature_enabled(const std::string& user_id,
                          const std::string& feature_name) override {
    if (!store_->experimental_features) {
      return false;
    }
    return store_->experimental_features->is_feature_enabled(user_id,
                                                             feature_name);
  }

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers> controllers_;
};

class SimpleHttpMasClientAdapter final
    : public pcp::api::MasHttpClientInterface {
 public:
  explicit SimpleHttpMasClientAdapter(
      std::shared_ptr<pcp::http::SimpleHttpClient> http_client)
      : http_client_(std::move(http_client)) {}

  pcp::Json get_json(const std::string& url) override {
    return http_client_->get_json(url);
  }

  std::string post_form(
      const std::string& url,
      const std::unordered_map<std::string, std::string>& headers,
      const std::string& body,
      std::size_t response_limit) override {
    pcp::http::Headers hdrs;
    for (const auto& [k, v] : headers) {
      hdrs.add_raw_header(k, v);
    }
    pcp::http::HttpRequestOptions opts;
    if (response_limit > 0) {
      opts.max_response_size = response_limit;
    }
    auto resp = http_client_->request("POST", url, body, hdrs, opts);
    if (!resp.is_2xx()) {
      throw pcp::api::HttpResponseException(resp.code, resp.phrase, resp.body);
    }
    return resp.body;
  }

 private:
  std::shared_ptr<pcp::http::SimpleHttpClient> http_client_;
};

class DataStoreAuthBlockingStoreAdapter final
    : public pcp::api::AuthBlockingStoreInterface {
 public:
  explicit DataStoreAuthBlockingStoreAdapter(
      std::shared_ptr<pcp::storage::main::DataStore> store)
      : store_(std::move(store)) {}

  bool is_support_user(const std::string& user_id) override {
    return store_->registration->is_support_user(user_id);
  }

  std::optional<std::int64_t> user_last_seen_monthly_active(
      const std::string& user_id) override {
    return store_->mau->user_last_seen_monthly_active(user_id);
  }

  bool is_trial_user(const std::string& user_id) override {
    return store_->registration->is_trial_user(user_id);
  }

  std::int64_t get_monthly_active_count() override {
    return store_->mau->get_monthly_active_count();
  }

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

class DataStoreFilteringStoreAdapter final
    : public pcp::api::FilteringStoreInterface {
 public:
  explicit DataStoreFilteringStoreAdapter(
      std::shared_ptr<pcp::storage::main::DataStore> store)
      : store_(std::move(store)) {}

  pcp::Json get_user_filter(const std::string& user_id,
                            const std::string& filter_id) override {
    return store_->filtering->get_user_filter(user_id, filter_id);
  }

  std::int64_t add_user_filter(const std::string& user_id,
                               const pcp::Json& user_filter) override {
    return store_->filtering->add_user_filter(user_id, user_filter);
  }

  std::unordered_set<std::string> events_have_relations(
      const std::vector<std::string>& event_ids,
      const std::optional<std::vector<std::string>>& related_by_senders,
      const std::optional<std::vector<std::string>>& related_by_rel_types)
      override {
    auto matched = store_->relations->events_have_relations(
        event_ids, related_by_senders, related_by_rel_types);
    return std::unordered_set<std::string>(matched.begin(), matched.end());
  }

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

class FederationKeyHttpClientAdapter final
    : public pcp::crypto::FederationKeyHttpClient {
 public:
  explicit FederationKeyHttpClientAdapter(
      std::shared_ptr<pcp::http::MatrixFederationHttpClient> client)
      : client_(std::move(client)) {}

  pcp::Json get_json(const std::string& destination,
                     const std::string& path,
                     bool ignore_backoff,
                     std::int64_t timeout_ms) override {
    return client_->get_json(destination,
                             path,
                             /*args=*/{},
                             /*retry_on_dns_fail=*/true,
                             /*timeout_ms=*/timeout_ms,
                             /*ignore_backoff=*/ignore_backoff,
                             /*try_trailing_slash_on_400=*/false);
  }

  pcp::Json post_json(const std::string& destination,
                      const std::string& path,
                      const pcp::Json& data) override {
    return client_->post_json(destination, path, std::optional<pcp::Json>(data));
  }

 private:
  std::shared_ptr<pcp::http::MatrixFederationHttpClient> client_;
};

class DataStoreEventBuilderStoreAdapter final
    : public pcp::events::EventBuilderStoreInterface {
 public:
  explicit DataStoreEventBuilderStoreAdapter(
      std::shared_ptr<pcp::storage::main::DataStore> store)
      : store_(std::move(store)) {}

  std::pair<std::optional<std::string>, std::optional<std::string>>
  get_local_current_membership_for_user_in_room(
      const std::string& user_id, const std::string& room_id) override {
    return store_->roommember->get_local_current_membership_for_user_in_room(
        user_id, room_id);
  }

  std::vector<pcp::events::EventHashReference> add_event_hashes(
      const std::vector<std::string>& event_ids) override {
    return store_->signatures->add_event_hashes(event_ids);
  }

  std::pair<std::int64_t, std::int64_t> get_max_depth_of(
      const std::vector<std::string>& event_ids) override {
    auto [max_event_id, max_depth] =
        store_->federation->get_max_depth_of(event_ids);
    std::int64_t max_stream_ordering = 0;
    if (max_event_id.has_value()) {
      try {
        max_stream_ordering =
            store_->events_worker->get_event_ordering(*max_event_id).second;
      } catch (const pcp::api::NotFoundError&) {
        max_stream_ordering = 0;
      }
    }
    return {max_stream_ordering, max_depth};
  }

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

class StateHandlerEventBuilderAdapter final
    : public pcp::events::EventBuilderStateHandlerInterface {
 public:
  explicit StateHandlerEventBuilderAdapter(
      std::shared_ptr<pcp::state::StateHandler> state_handler)
      : state_handler_(std::move(state_handler)) {}

  pcp::types::StateMap<std::string> compute_state_after_events(
      const std::string& room_id,
      const std::vector<std::string>& event_ids,
      const pcp::types::StateFilter& state_filter,
      bool await_full_state) override {
    return state_handler_->compute_state_after_events(
        room_id, event_ids, state_filter, await_full_state);
  }

 private:
  std::shared_ptr<pcp::state::StateHandler> state_handler_;
};

class DataStoreEventSerializerStoreAdapter final
    : public pcp::events::EventSerializerStoreInterface {
 public:
  explicit DataStoreEventSerializerStoreAdapter(
      std::shared_ptr<pcp::storage::main::DataStore> store)
      : store_(std::move(store)) {}

  pcp::events::RedactionMap get_events(
      const std::vector<std::string>& event_ids) override {
    auto map = store_->events_worker->get_events(
        event_ids,
        pcp::storage::main::EventRedactBehaviour::as_is,
        /*get_prev_content=*/false,
        /*allow_rejected=*/true);
    pcp::events::RedactionMap out;
    out.reserve(map.size());
    for (auto& [id, ev] : map) {
      out.emplace(id, std::move(ev));
    }
    return out;
  }

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

class BaseAuthEventSerializerAdapter final
    : public pcp::events::EventSerializerAuthInterface {
 public:
  explicit BaseAuthEventSerializerAdapter(
      std::shared_ptr<pcp::api::BaseAuth> auth)
      : auth_(std::move(auth)) {}

  bool is_server_admin(const pcp::types::Requester& requester) const override {
    if (!auth_) {
      return false;
    }
    return auth_->is_server_admin(make_auth_requester_from_types(requester));
  }

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

class EventContextMainStoreAdapter final
    : public pcp::events::EventContextMainStoreInterface {
 public:
  explicit EventContextMainStoreAdapter(
      std::shared_ptr<pcp::storage::main::DataStore> store)
      : store_(std::move(store)) {}

  std::shared_ptr<pcp::config::ApplicationService> get_app_service_by_id(
      const std::string& app_service_id) override {
    if (!store_ || !store_->appservice) {
      return nullptr;
    }
    if (auto svc = store_->appservice->get_app_service_by_id(app_service_id)) {
      return std::make_shared<pcp::config::ApplicationService>(std::move(*svc));
    }
    return nullptr;
  }

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

class EventContextStateStoreAdapter final
    : public pcp::events::EventContextStateStoreInterface {
 public:
  explicit EventContextStateStoreAdapter(
      std::shared_ptr<pcp::storage::controllers::StorageControllers>
          controllers)
      : controllers_(std::move(controllers)) {}

  pcp::types::StateMap<std::string> get_state_ids_for_group(
      std::int64_t state_group,
      const std::optional<pcp::types::StateFilter>& state_filter) override {
    return controllers_->state->get_state_ids_for_group(state_group,
                                                        state_filter);
  }

  std::int64_t store_state_group(
      const std::string& event_id,
      const std::string& room_id,
      std::optional<std::int64_t> prev_group,
      const std::optional<pcp::types::StateMap<std::string>>& delta_ids,
      const std::optional<pcp::types::StateMap<std::string>>& current_state_ids)
      override {
    return controllers_->state->store_state_group(
        event_id, room_id, prev_group, delta_ids, current_state_ids);
  }

  std::vector<std::pair<pcp::events::EventPtr,
                        std::shared_ptr<pcp::events::UnpersistedEventContext>>>
  store_state_deltas_for_batched(
      const std::vector<
          std::pair<pcp::events::EventPtr,
                    std::shared_ptr<pcp::events::UnpersistedEventContextBase>>>&
          events_and_context,
      const std::string& room_id,
      std::int64_t last_known_state_group) override {
    std::vector<std::pair<pcp::events::EventPtr,
                          std::shared_ptr<pcp::events::UnpersistedEventContext>>>
        result;
    result.reserve(events_and_context.size());

    std::int64_t current_group = last_known_state_group;
    for (const auto& [event, base_ctx] : events_and_context) {
      if (!event) {
        continue;
      }
      auto storage = base_ctx ? base_ctx->storage()
                              : pcp::events::EventContextStorage{};
      pcp::types::StateMap<std::string> delta_ids;
      bool partial_state = false;
      if (auto* unpersisted =
              dynamic_cast<pcp::events::UnpersistedEventContext*>(
                  base_ctx.get())) {
        partial_state = unpersisted->partial_state;
        if (unpersisted->state_delta_due_to_event.has_value()) {
          delta_ids = *unpersisted->state_delta_due_to_event;
        }
      } else if (auto* persisted =
                     dynamic_cast<pcp::events::EventContext*>(base_ctx.get())) {
        partial_state = persisted->partial_state;
        if (persisted->state_delta_due_to_event().has_value()) {
          delta_ids = *persisted->state_delta_due_to_event();
        }
      }
      const std::int64_t before_group = current_group;
      std::int64_t after_group = current_group;
      if (!delta_ids.empty()) {
        after_group = store_state_group(event->event_id(),
                                        room_id,
                                        before_group,
                                        delta_ids,
                                        std::nullopt);
      }
      auto next_ctx = std::make_shared<pcp::events::UnpersistedEventContext>(
          storage,
          before_group,
          after_group,
          delta_ids.empty()
              ? std::optional<pcp::types::StateMap<std::string>>(std::nullopt)
              : std::optional<pcp::types::StateMap<std::string>>(delta_ids),
          std::nullopt,
          std::nullopt,
          partial_state,
          std::nullopt);
      if (base_ctx) {
        next_ctx->app_service = base_ctx->app_service;
      }
      current_group = after_group;
      result.emplace_back(event, std::move(next_ctx));
    }
    return result;
  }

 private:
  std::shared_ptr<pcp::storage::controllers::StorageControllers> controllers_;
};

// Адаптер PushEventContext -> VisibilityEventContext для BulkPushRuleEvaluator.
class PushToVisibilityEventContext final : public pcp::VisibilityEventContext {
 public:
  explicit PushToVisibilityEventContext(const pcp::push::PushEventContext& ctx)
      : ctx_(ctx) {}

  pcp::types::StateMap<std::string> get_prev_state_ids(
      const pcp::types::StateFilter& state_filter) const override {
    return ctx_.get_prev_state_ids(state_filter);
  }

 private:
  const pcp::push::PushEventContext& ctx_;
};

class DataStoreBulkPushRuleStoreAdapter final
    : public pcp::push::BulkPushRuleStore {
 public:
  DataStoreBulkPushRuleStoreAdapter(
      HomeServer& hs,
      std::shared_ptr<pcp::storage::main::DataStore> store,
      std::shared_ptr<pcp::storage::controllers::StorageControllers>
          controllers,
      std::shared_ptr<pcp::VisibilityStorage> visibility_storage)
      : hs_(hs),
        store_(std::move(store)),
        controllers_(std::move(controllers)),
        visibility_storage_(std::move(visibility_storage)) {}

  bool is_mine_id(std::string_view user_id) const override {
    return hs_.is_mine_id(user_id);
  }

  bool check_local_user_in_room(std::string_view user_id,
                                std::string_view room_id) override {
    return store_->roommember->check_local_user_in_room(std::string(user_id),
                                                        std::string(room_id));
  }

  std::vector<std::string> get_local_users_in_room(
      std::string_view room_id) override {
    return store_->roommember->get_local_users_in_room(std::string(room_id));
  }

  bool get_if_app_services_interested_in_user(
      std::string_view user_id) override {
    return store_->appservice &&
           store_->appservice->get_if_app_services_interested_in_user(user_id);
  }

  std::shared_ptr<const pcp::push::InviteRulesConfig> get_invite_config_for_user(
      std::string_view user_id) override {
    if (hs_.get_config().experimental.msc4155_enabled && store_->account_data) {
      auto data =
          store_->account_data->get_global_account_data_by_type_for_user(
              std::string(user_id),
              std::string(pcp::api::AccountDataTypes::INVITE_PERMISSION_CONFIG));
      if (data.has_value()) {
        return std::make_shared<pcp::push::MSC4155InviteRulesConfig>(*data);
      }
    }
    return std::make_shared<pcp::push::AllowAllInviteRulesConfig>();
  }

  std::map<std::string, pcp::push::FilteredPushRules> bulk_get_push_rules(
      const std::vector<std::string>& user_ids) override {
    return store_->push_rules->bulk_get_push_rules(user_ids);
  }

  pcp::events::EventPtr get_event(std::string_view event_id,
                                  bool allow_none) override {
    return store_->events_worker->get_event(
        std::string(event_id),
        pcp::storage::main::EventRedactBehaviour::redact,
        /*get_prev_content=*/false,
        /*allow_rejected=*/false,
        allow_none);
  }

  std::map<std::string, pcp::events::EventPtr> get_events(
      const std::vector<std::string>& event_ids) override {
    auto fetched = store_->events_worker->get_events(event_ids);
    return std::map<std::string, pcp::events::EventPtr>(fetched.begin(),
                                                        fetched.end());
  }

  pcp::events::EventPtr get_create_event_for_room(
      std::string_view room_id) override {
    const auto filter = pcp::types::StateFilter::from_types(
        {{std::string(pcp::api::EventTypes::Create), std::string("")}});
    const auto ids = controllers_->state->get_current_state_ids(
        std::string(room_id), filter);
    auto it = ids.find(pcp::types::StateKey{
        std::string(pcp::api::EventTypes::Create), ""});
    if (it == ids.end()) {
      return nullptr;
    }
    return get_event(it->second, /*allow_none=*/true);
  }

  std::vector<std::string> compute_auth_events(
      const pcp::events::EventBase& event,
      const pcp::types::StateMap<std::string>& prev_state_ids,
      bool for_verification) override {
    return hs_.get_event_auth_handler()->compute_auth_events(
        event, prev_state_ids, for_verification);
  }

  std::uint64_t get_number_joined_users_in_room(
      std::string_view room_id) override {
    const auto n = store_->roommember->get_number_joined_users_in_room(
        std::string(room_id));
    return n > 0 ? static_cast<std::uint64_t>(n) : 0ULL;
  }

  std::map<std::string, pcp::push::ProfileInfo>
  get_subset_users_in_room_with_profiles(
      std::string_view room_id,
      const std::vector<std::string>& user_ids) override {
    return store_->roommember->get_subset_users_in_room_with_profiles(
        std::string(room_id), user_ids);
  }

  std::string get_thread_id(std::string_view event_id) override {
    return store_->relations->get_thread_id(std::string(event_id));
  }

  std::unordered_set<std::string> get_subscribers_to_thread(
      std::string_view room_id, std::string_view thread_id) override {
    if (!store_->msc.thread_subscriptions) {
      return {};
    }
    auto subs = store_->msc.thread_subscriptions->get_subscribers_to_thread(
        std::string(room_id), std::string(thread_id));
    return std::unordered_set<std::string>(subs.begin(), subs.end());
  }

  std::unordered_set<std::string> filter_event_for_clients_with_state(
      const std::vector<std::string>& user_ids,
      const pcp::events::EventBase& event,
      const pcp::push::PushEventContext& context) override {
    auto ev_ptr = get_event(event.event_id(), /*allow_none=*/true);
    if (!ev_ptr) {
      return std::unordered_set<std::string>(user_ids.begin(), user_ids.end());
    }
    PushToVisibilityEventContext vis_ctx(context);
    auto allowed = pcp::filter_event_for_clients_with_state(
        *visibility_storage_, user_ids, ev_ptr, vis_ctx);
    return std::unordered_set<std::string>(allowed.begin(), allowed.end());
  }

  void add_push_actions_to_staging(
      std::string_view event_id,
      const std::map<std::string, std::vector<pcp::Json>>& actions_by_user,
      bool count_as_unread,
      std::string_view thread_id) override {
    store_->push_actions->add_push_actions_to_staging(
        event_id, actions_by_user, count_as_unread, thread_id);
  }

 private:
  HomeServer& hs_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers> controllers_;
  std::shared_ptr<pcp::VisibilityStorage> visibility_storage_;
};

class DataStorePusherStoreAdapter final : public pcp::push::PusherStore {
 public:
  DataStorePusherStoreAdapter(
      HomeServer& hs,
      std::shared_ptr<pcp::storage::main::DataStore> store,
      std::shared_ptr<pcp::storage::controllers::StorageControllers>
          controllers,
      std::shared_ptr<pcp::VisibilityStorage> visibility_storage)
      : hs_(hs),
        store_(std::move(store)),
        controllers_(std::move(controllers)),
        visibility_storage_(std::move(visibility_storage)) {}

  // --- PushToolsStore ---

  pcp::events::EventPtr get_event(std::string_view event_id,
                                  bool allow_none) override {
    return store_->events_worker->get_event(
        std::string(event_id),
        pcp::storage::main::EventRedactBehaviour::redact,
        /*get_prev_content=*/false,
        /*allow_rejected=*/false,
        allow_none);
  }

  std::map<std::string, pcp::events::EventPtr> get_events(
      const std::vector<std::string>& event_ids) override {
    auto fetched = store_->events_worker->get_events(event_ids);
    return std::map<std::string, pcp::events::EventPtr>(fetched.begin(),
                                                        fetched.end());
  }

  std::vector<std::string> get_invited_rooms_for_local_user(
      std::string_view user_id) override {
    const auto rooms = store_->roommember->get_invited_rooms_for_local_user(
        std::string(user_id));
    std::vector<std::string> ids;
    ids.reserve(rooms.size());
    for (const auto& r : rooms) {
      ids.push_back(r.room_id);
    }
    return ids;
  }

  std::unordered_set<std::string> get_rooms_for_user(
      std::string_view user_id) override {
    auto rooms = store_->roommember->get_rooms_for_user(std::string(user_id));
    return std::unordered_set<std::string>(rooms.begin(), rooms.end());
  }

  std::map<std::string, std::int64_t> get_unread_counts_by_room_for_user(
      std::string_view user_id) override {
    return store_->push_actions->get_unread_counts_by_room_for_user(user_id);
  }

  pcp::types::StateMap<std::string> get_state_ids_for_event(
      std::string_view event_id) override {
    return controllers_->state->get_state_ids_for_event(std::string(event_id));
  }

  // --- PusherStore ---

  std::int64_t get_room_max_stream_ordering() override {
    return store_->get_room_max_stream_ordering();
  }

  std::vector<pcp::push::HttpPushAction>
  get_unread_push_actions_for_user_in_range_for_http(
      std::string_view user_id,
      std::int64_t min_stream_ordering,
      std::int64_t max_stream_ordering) override {
    return store_->push_actions
        ->get_unread_push_actions_for_user_in_range_for_http(
            user_id, min_stream_ordering, max_stream_ordering);
  }

  std::vector<pcp::push::EmailPushAction>
  get_unread_push_actions_for_user_in_range_for_email(
      std::string_view user_id,
      std::int64_t min_stream_ordering,
      std::int64_t max_stream_ordering) override {
    return store_->push_actions
        ->get_unread_push_actions_for_user_in_range_for_email(
            user_id, min_stream_ordering, max_stream_ordering);
  }

  bool update_pusher_last_stream_ordering_and_success(
      std::string_view app_id,
      std::string_view pushkey,
      std::string_view user_id,
      std::int64_t last_stream_ordering,
      std::int64_t last_success_ms) override {
    return store_->pushers->update_pusher_last_stream_ordering_and_success(
        app_id, pushkey, user_id, last_stream_ordering, last_success_ms);
  }

  void update_pusher_last_stream_ordering(
      std::string_view app_id,
      std::string_view pushkey,
      std::string_view user_id,
      std::int64_t last_stream_ordering) override {
    store_->pushers->update_pusher_last_stream_ordering(
        app_id, pushkey, user_id, last_stream_ordering);
  }

  void update_pusher_failing_since(
      std::string_view app_id,
      std::string_view pushkey,
      std::string_view user_id,
      std::optional<std::int64_t> failing_since) override {
    store_->pushers->update_pusher_failing_since(app_id, pushkey, user_id,
                                                 failing_since);
  }

  std::map<std::string, pcp::push::ThrottleParams> get_throttle_params_by_room(
      std::int64_t pusher_id) override {
    return store_->pushers->get_throttle_params_by_room(pusher_id);
  }

  void set_throttle_params(std::int64_t pusher_id,
                           std::string_view room_id,
                           const pcp::push::ThrottleParams& params) override {
    store_->pushers->set_throttle_params(pusher_id, room_id, params);
  }

  std::optional<std::int64_t> get_time_of_last_push_action_before(
      std::int64_t stream_ordering) override {
    return store_->push_actions->get_time_of_last_push_action_before(
        stream_ordering);
  }

  std::optional<std::string> get_user_id_by_threepid(
      std::string_view medium, std::string_view address) override {
    return store_->registration->get_user_id_by_threepid(std::string(medium),
                                                         std::string(address));
  }

  void add_pusher(const pcp::push::PusherConfig& config) override {
    store_->pushers->add_pusher(config);
  }

  std::vector<pcp::push::PusherConfig> get_pushers_by_app_id_and_pushkey(
      std::string_view app_id, std::string_view pushkey) override {
    return store_->pushers->get_pushers_by_app_id_and_pushkey(app_id, pushkey);
  }

  std::vector<pcp::push::PusherConfig> get_pushers_by_user_id(
      std::string_view user_id) override {
    return store_->pushers->get_pushers_by_user_id(user_id);
  }

  std::vector<pcp::push::PusherConfig> get_enabled_pushers() override {
    return store_->pushers->get_enabled_pushers();
  }

  std::vector<std::string> get_push_action_users_in_range(
      std::int64_t min_stream_ordering,
      std::int64_t max_stream_ordering) override {
    return store_->push_actions->get_push_action_users_in_range(
        min_stream_ordering, max_stream_ordering);
  }

  bool get_if_maybe_push_in_range_for_user(
      std::string_view user_id, std::int64_t min_stream_ordering) override {
    return store_->push_actions->get_if_maybe_push_in_range_for_user(
        user_id, min_stream_ordering);
  }

  void delete_pusher_by_app_id_pushkey_user_id(
      std::string_view app_id,
      std::string_view pushkey,
      std::string_view user_id) override {
    store_->pushers->delete_pusher_by_app_id_pushkey_user_id(app_id, pushkey,
                                                             user_id);
  }

  void delete_all_pushers_for_user(std::string_view user_id) override {
    store_->pushers->delete_all_pushers_for_user(user_id);
  }

  std::optional<std::string> get_profile_displayname(
      const pcp::types::UserID& user_id) override {
    return store_->profile->get_profile_displayname(user_id);
  }

  pcp::types::StateMap<std::string> get_current_state_ids(
      std::string_view room_id) override {
    return controllers_->state->get_current_state_ids(std::string(room_id));
  }

  pcp::types::StateMap<pcp::events::EventPtr> get_state_for_event(
      std::string_view event_id,
      const pcp::types::StateFilter& state_filter) override {
    return controllers_->state->get_state_for_event(std::string(event_id),
                                                    state_filter);
  }

  pcp::push::EventsAroundResult get_events_around(
      std::string_view room_id,
      std::string_view event_id,
      std::size_t before_limit,
      std::size_t after_limit) override {
    pcp::push::EventsAroundResult result;
    const std::string room_str(room_id);
    const std::string event_str(event_id);

    auto ids_pair = store_->db_pool().run_interaction(
        "pusher_get_events_around",
        [&](pcp::storage::LoggingTransaction& txn)
            -> std::pair<std::vector<std::string>, std::vector<std::string>> {
          txn.execute(
              "SELECT topological_ordering, stream_ordering FROM events "
              "WHERE event_id = ? AND room_id = ?",
              {event_str, room_str});
          const auto pos_row = txn.fetchone();
          if (!pos_row.has_value() || pos_row->size() < 2) {
            return {};
          }
          const std::int64_t topo = pcp::storage::sql_as_int((*pos_row)[0]);
          const std::int64_t stream = pcp::storage::sql_as_int((*pos_row)[1]);

          std::vector<std::string> before_ids;
          if (before_limit > 0) {
            txn.execute(
                "SELECT event_id FROM events "
                "WHERE room_id = ? AND NOT outlier AND "
                "(topological_ordering < ? OR "
                " (topological_ordering = ? AND stream_ordering < ?)) "
                "ORDER BY topological_ordering DESC, stream_ordering DESC "
                "LIMIT ?",
                {room_str,
                 topo,
                 topo,
                 stream,
                 static_cast<std::int64_t>(before_limit)});
            for (const auto& row : txn.fetchall()) {
              if (!row.empty()) {
                before_ids.push_back(pcp::storage::sql_as_str(row[0]));
              }
            }
          }

          std::vector<std::string> after_ids;
          if (after_limit > 0) {
            txn.execute(
                "SELECT event_id FROM events "
                "WHERE room_id = ? AND NOT outlier AND "
                "(topological_ordering > ? OR "
                " (topological_ordering = ? AND stream_ordering > ?)) "
                "ORDER BY topological_ordering ASC, stream_ordering ASC "
                "LIMIT ?",
                {room_str,
                 topo,
                 topo,
                 stream,
                 static_cast<std::int64_t>(after_limit)});
            for (const auto& row : txn.fetchall()) {
              if (!row.empty()) {
                after_ids.push_back(pcp::storage::sql_as_str(row[0]));
              }
            }
          }
          return {std::move(before_ids), std::move(after_ids)};
        });

    if (!ids_pair.first.empty()) {
      result.events_before =
          store_->events_worker->get_events_as_list(ids_pair.first);
    }
    if (!ids_pair.second.empty()) {
      result.events_after =
          store_->events_worker->get_events_as_list(ids_pair.second);
    }
    return result;
  }

  std::vector<pcp::events::EventPtr> filter_events_for_client(
      std::string_view user_id,
      const std::vector<pcp::events::EventPtr>& events) override {
    return pcp::filter_events_for_client(*visibility_storage_, user_id, events);
  }

  bool is_user_expired(std::string_view user_id) override {
    if (!hs_.get_config().account_validity.account_validity_enabled) {
      return false;
    }
    return hs_.get_account_validity_handler()->is_user_expired(
        std::string(user_id));
  }

 private:
  HomeServer& hs_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers> controllers_;
  std::shared_ptr<pcp::VisibilityStorage> visibility_storage_;
};

// ============================================================================
// Адаптеры модулей, федерации и медиа-репозитория
// ============================================================================

class ModuleSpamCheckerFederationAdapter final
    : public pcp::federation::FederationSpamCheckerInterface {
 public:
  explicit ModuleSpamCheckerFederationAdapter(
      std::shared_ptr<pcp::module_api::ModuleApiCallbacks> callbacks)
      : callbacks_(std::move(callbacks)) {}

  std::string check_event_for_spam(const pcp::events::EventPtr& pdu) override {
    if (!callbacks_) {
      return std::string(NOT_SPAM);
    }
    auto res = callbacks_->spam_checker.check_event_for_spam(pdu);
    if (std::holds_alternative<pcp::module_api::NotSpamTag>(res)) {
      return std::string(NOT_SPAM);
    }
    if (const auto* err = std::get_if<pcp::module_api::SpamErrorPair>(&res)) {
      return std::string(pcp::api::errcode_to_string(err->first));
    }
    return std::get<std::string>(res);
  }

 private:
  std::shared_ptr<pcp::module_api::ModuleApiCallbacks> callbacks_;
};

class ModuleSpamCheckerServerAdapter final
    : public pcp::federation::FederationServerSpamCheckerInterface {
 public:
  explicit ModuleSpamCheckerServerAdapter(
      std::shared_ptr<pcp::module_api::ModuleApiCallbacks> callbacks)
      : callbacks_(std::move(callbacks)) {}

  bool should_drop_federated_event(
      const pcp::events::EventBase& event) override {
    if (!callbacks_) {
      return false;
    }
    // Если EventBase хранится под shared_ptr в вызывающем слое, пробуем
    // безопасный вызов через фабрику/неизменяемую копию события из JSON.
    const auto ev_ptr = pcp::events::make_event_from_dict(
        event.get_dict(), event.room_version(), event.internal_metadata());
    auto res = callbacks_->spam_checker.should_drop_federated_event(ev_ptr);
    if (const auto* b = std::get_if<bool>(&res)) {
      return *b;
    }
    return !std::get<std::string>(res).empty();
  }

 private:
  std::shared_ptr<pcp::module_api::ModuleApiCallbacks> callbacks_;
};

class ModuleSpamCheckerMediaAdapter final
    : public pcp::media::MediaSpamCheckerInterface {
 public:
  explicit ModuleSpamCheckerMediaAdapter(
      std::shared_ptr<pcp::module_api::ModuleApiCallbacks> callbacks)
      : callbacks_(std::move(callbacks)) {}

  std::optional<std::string> check_media_file_for_spam(
      const pcp::media::ReadableFileWrapper& file_wrapper,
      const pcp::media::FileInfo& file_info) override {
    if (!callbacks_) {
      return std::nullopt;
    }
    pcp::module_api::ReadableFileWrapper mod_file(
        [&file_wrapper](
            const pcp::module_api::ReadableFileWrapper::ChunkConsumer& cb) {
          file_wrapper.write_chunks_to(
              [&cb](std::span<const std::uint8_t> chunk) {
                cb(std::string_view(
                    reinterpret_cast<const char*>(chunk.data()), chunk.size()));
              });
        });
    pcp::module_api::FileInfo mod_info;
    mod_info.server_name = file_info.server_name;
    mod_info.file_id = file_info.file_id;
    mod_info.url_cache = file_info.url_cache;
    if (file_info.thumbnail.has_value()) {
      mod_info.thumbnail = true;
      mod_info.thumbnail_width = file_info.thumbnail->width;
      mod_info.thumbnail_height = file_info.thumbnail->height;
      mod_info.thumbnail_method = file_info.thumbnail->method;
      mod_info.thumbnail_type = file_info.thumbnail->type;
    }
    auto res =
        callbacks_->spam_checker.check_media_file_for_spam(mod_file, mod_info);
    if (std::holds_alternative<pcp::module_api::NotSpamTag>(res)) {
      return std::nullopt;
    }
    const auto& err = std::get<pcp::module_api::SpamErrorPair>(res);
    return std::string(pcp::api::errcode_to_string(err.first));
  }

 private:
  std::shared_ptr<pcp::module_api::ModuleApiCallbacks> callbacks_;
};

class ModuleFederationCallbacksAdapter final
    : public pcp::federation::FederationModuleCallbacksInterface {
 public:
  explicit ModuleFederationCallbacksAdapter(
      std::shared_ptr<pcp::module_api::ModuleApiCallbacks> callbacks)
      : callbacks_(std::move(callbacks)) {}

  bool interested_in_events_delivered_over_federation() const override {
    return callbacks_ &&
           callbacks_->federation
               .interested_in_events_delivered_over_federation();
  }

  void notify_on_event_delivered_over_federation(
      const std::string& destination,
      const std::vector<pcp::events::EventPtr>& events,
      pcp::federation::FederatedEventDeliveryMethod method) override {
    if (!callbacks_) {
      return;
    }
    using Src = pcp::federation::FederatedEventDeliveryMethod;
    using Dst = pcp::module_api::FederatedEventDeliveryMethod;
    std::optional<Dst> mapped;
    switch (method) {
      case Src::SEND:
        mapped = Dst::SEND;
        break;
      case Src::BACKFILL:
        mapped = Dst::BACKFILL;
        break;
      case Src::GET_MISSING_EVENTS:
        mapped = Dst::GET_MISSING_EVENTS;
        break;
      case Src::EVENT:
        mapped = Dst::EVENT;
        break;
      case Src::EVENT_AUTH:
        mapped = Dst::EVENT_AUTH;
        break;
      case Src::STATE:
        mapped = Dst::STATE;
        break;
      case Src::SEND_JOIN:
        mapped = Dst::SEND_JOIN;
        break;
      default:
        mapped = Dst::SEND;
        break;
    }
    callbacks_->federation.notify_on_event_delivered_over_federation(
        destination, events, *mapped);
  }

 private:
  std::shared_ptr<pcp::module_api::ModuleApiCallbacks> callbacks_;
};

class ModuleMediaCallbacksAdapter final
    : public pcp::media::MediaRepositoryModuleCallbacks {
 public:
  explicit ModuleMediaCallbacksAdapter(
      std::shared_ptr<pcp::module_api::ModuleApiCallbacks> callbacks)
      : callbacks_(std::move(callbacks)) {}

  std::optional<std::vector<pcp::config::MediaUploadLimit>>
  get_media_upload_limits_for_user(const std::string& user_id) override {
    if (!callbacks_) {
      return std::nullopt;
    }
    return callbacks_->media_repository.get_media_upload_limits_for_user(
        user_id);
  }

  void on_media_upload_limit_exceeded(
      const std::string& user_id,
      const pcp::config::MediaUploadLimit& limit,
      std::int64_t sent_bytes,
      std::int64_t attempted_bytes) override {
    if (!callbacks_) {
      return;
    }
    callbacks_->media_repository.on_media_upload_limit_exceeded(
        user_id, limit, sent_bytes, attempted_bytes);
  }

  bool is_user_allowed_to_upload_media_of_size(
      const std::string& user_id, std::int64_t content_length) override {
    if (!callbacks_) {
      return true;
    }
    return callbacks_->media_repository.is_user_allowed_to_upload_media_of_size(
        user_id, content_length);
  }

  std::optional<pcp::Json> get_media_config_for_user(
      const std::string& user_id) override {
    if (!callbacks_) {
      return std::nullopt;
    }
    return callbacks_->media_repository.get_media_config_for_user(user_id);
  }

 private:
  std::shared_ptr<pcp::module_api::ModuleApiCallbacks> callbacks_;
};

class FederationPduFetcherAdapter final
    : public pcp::federation::FederationPduFetcherInterface {
 public:
  explicit FederationPduFetcherAdapter(HomeServer& hs) : hs_(hs) {}

  pcp::events::EventPtr fetch_pdu(const std::vector<std::string>& destinations,
                                  const std::string& event_id,
                                  const pcp::api::RoomVersion& room_version,
                                  std::int64_t timeout_ms) override {
    auto client = hs_.get_federation_client();
    for (const auto& dest : destinations) {
      try {
        auto pulled =
            client->get_pdu({dest}, event_id, room_version, timeout_ms);
        if (pulled.has_value() && pulled->pdu) {
          return pulled->pdu;
        }
      } catch (const std::exception&) {
        continue;
      }
    }
    return nullptr;
  }

 private:
  HomeServer& hs_;
};

class RoomPolicyFederationAdapter final
    : public pcp::federation::FederationRoomPolicyInterface {
 public:
  explicit RoomPolicyFederationAdapter(HomeServer& hs) : hs_(hs) {}

  bool is_event_allowed(const pcp::events::EventPtr& pdu) override {
    if (!pdu) {
      return true;
    }
    return hs_.get_room_policy_handler()->is_event_allowed(*pdu);
  }

 private:
  HomeServer& hs_;
};

class MediaRepositoryFederationAdapter final
    : public pcp::federation::FederationMediaRepositoryInterface {
 public:
  explicit MediaRepositoryFederationAdapter(HomeServer& hs) : hs_(hs) {}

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

class FederationEventAuthAdapter final
    : public pcp::federation::EventAuthHandlerInterface {
 public:
  explicit FederationEventAuthAdapter(HomeServer& hs) : hs_(hs) {}

  void assert_host_in_room(const std::string& room_id,
                           const std::string& host) override {
    hs_.get_event_auth_handler()->assert_host_in_room(room_id, host);
  }

 private:
  HomeServer& hs_;
};

class FederationEventCreationAdapter final
    : public pcp::federation::EventCreationHandlerInterface {
 public:
  explicit FederationEventCreationAdapter(HomeServer& hs) : hs_(hs) {}

  void send_dummy_event_after_room_join(const std::string& room_id) override {
    hs_.get_event_creation_handler()->_send_dummy_event_after_room_join(
        room_id);
  }

 private:
  HomeServer& hs_;
};

// ============================================================================
// Ленивые кросс-обработчиковые адаптеры (разрыв циклических зависимостей)
// ============================================================================

class EventAuthForFederationAdapter final
    : public pcp::handlers::EventAuthHandlerForFederationInterface {
 public:
  explicit EventAuthForFederationAdapter(HomeServer& hs) : hs_(hs) {}

  void check_auth_rules_from_context(
      const pcp::events::EventBase& event,
      const pcp::state::EventContext& /*context*/) override {
    hs_.get_event_auth_handler()->check_auth_rules_from_context(event);
  }

  std::vector<std::string> compute_auth_events(
      const pcp::events::EventBase& event,
      const pcp::types::StateMap<std::string>& state_ids,
      bool for_verification) override {
    return hs_.get_event_auth_handler()->compute_auth_events(
        event, state_ids, for_verification);
  }

  void check_restricted_join_rules(
      const pcp::types::StateMap<std::string>& state_ids,
      const pcp::api::RoomVersion& room_version,
      const std::string& user_id,
      const std::optional<std::string>& prev_membership) override {
    hs_.get_event_auth_handler()->check_restricted_join_rules(
        state_ids, room_version, user_id, prev_membership);
  }

  bool has_restricted_join_rules(
      const pcp::types::StateMap<std::string>& state_ids,
      const pcp::api::RoomVersion& room_version) override {
    return hs_.get_event_auth_handler()->has_restricted_join_rules(
        state_ids, room_version);
  }

  std::string get_user_which_could_invite(
      const std::string& room_id,
      const pcp::types::StateMap<std::string>& state_ids) override {
    return hs_.get_event_auth_handler()->get_user_which_could_invite(
        room_id, state_ids);
  }

  bool is_host_in_room(const std::string& room_id,
                       const std::string& host) override {
    return hs_.get_event_auth_handler()->is_host_in_room(room_id, host);
  }

  void assert_host_in_room(const std::string& room_id,
                           const std::string& host,
                           bool allow_partial_state) override {
    hs_.get_event_auth_handler()->assert_host_in_room(
        room_id, host, allow_partial_state);
  }

  void check_host_in_room_acl(const std::string& room_id,
                              const std::string& host) override {
    auto controllers = hs_.get_storage_controllers();
    if (!controllers || !controllers->state) {
      return;
    }
    const auto acl_filter = pcp::types::StateFilter::from_types(
        {{std::string(pcp::api::EventTypes::ServerACL), std::string("")}});
    const auto state =
        controllers->state->get_current_state(room_id, acl_filter);
    auto it = state.find(
        pcp::types::StateKey{std::string(pcp::api::EventTypes::ServerACL), ""});
    if (it == state.end() || !it->second) {
      return;
    }
    if (!pcp::state::server_matches_acl_event(host, *it->second)) {
      throw pcp::api::AuthError(
          pcp::api::HttpStatus::FORBIDDEN,
          "Server is banned by room server ACL");
    }
  }

 private:
  HomeServer& hs_;
};

class EventCreationForFederationAdapter final
    : public pcp::handlers::EventCreationHandlerForFederationInterface {
 public:
  explicit EventCreationForFederationAdapter(HomeServer& hs) : hs_(hs) {}

  void cache_joined_hosts_for_events(
      const std::vector<pcp::storage::controllers::EventPersistencePair>&
          events_and_contexts) override {
    hs_.get_event_creation_handler()->cache_joined_hosts_for_events(
        events_and_contexts);
  }

  std::pair<pcp::events::EventPtr, pcp::state::UnpersistedEventContext>
  create_new_client_event(
      pcp::events::EventBuilder& builder,
      const std::optional<std::vector<std::string>>& prev_event_ids,
      const std::optional<std::vector<std::string>>& prev_state_events)
      override {
    auto [event, created_ctx] =
        hs_.get_event_creation_handler()->create_new_client_event(
            builder,
            /*requester=*/std::nullopt,
            prev_event_ids,
            /*auth_event_ids=*/std::nullopt,
            /*state_event_ids=*/std::nullopt,
            /*depth=*/std::nullopt,
            /*state_map=*/std::nullopt,
            /*for_batch=*/false,
            /*current_state_group=*/std::nullopt,
            prev_state_events);
    if (created_ctx.is_unpersisted()) {
      return {std::move(event), std::move(created_ctx.as_unpersisted())};
    }
    const auto& persisted = created_ctx.as_persisted();
    auto state_storage = hs_.get_storage_controllers()->state;
    pcp::state::UnpersistedEventContext unpersisted(
        state_storage,
        persisted.state_group_before_event,
        persisted.rejected.has_value() ? std::nullopt : persisted.state_group(),
        persisted.state_delta_due_to_event(),
        std::nullopt,
        std::nullopt,
        persisted.partial_state,
        std::nullopt);
    unpersisted.app_service_id = persisted.app_service_id;
    return {std::move(event), std::move(unpersisted)};
  }

  void assert_accepted_privacy_policy(
      const pcp::types::Requester& requester) override {
    hs_.get_event_creation_handler()->assert_accepted_privacy_policy(requester);
  }

 private:
  HomeServer& hs_;
};

class RoomMemberForFederationAdapter final
    : public pcp::handlers::RoomMemberHandlerForFederationInterface {
 public:
  RoomMemberForFederationAdapter(
      HomeServer& hs,
      std::function<pcp::events::EventContextStorage()> storage_fn)
      : hs_(hs), storage_fn_(std::move(storage_fn)) {}

  void kick_guest_users(
      const std::vector<pcp::events::EventPtr>& current_state_events) override {
    hs_.get_room_member_handler()->kick_guest_users(current_state_events);
  }

  void transfer_room_state_on_room_upgrade(
      const std::string& old_room_id,
      const std::string& new_room_id) override {
    hs_.get_room_member_handler()->transfer_room_state_on_room_upgrade(
        old_room_id, new_room_id);
  }

  void ratelimit_invite(const std::optional<pcp::types::Requester>& requester,
                        const std::optional<std::string>& room_id,
                        const std::string& user_id) override {
    hs_.get_room_member_handler()->ratelimit_invite(requester, room_id, user_id);
  }

  void send_membership_event(
      const std::optional<pcp::types::Requester>& requester,
      const pcp::events::EventPtr& event,
      const pcp::state::EventContext& context) override {
    auto ev_ctx = std::make_shared<pcp::events::EventContext>(
        to_events_event_context(context, storage_fn_(), hs_.get_datastore()));
    hs_.get_room_member_handler()->send_membership_event(
        requester, event, ev_ctx, /*ratelimit=*/true);
  }

 private:
  HomeServer& hs_;
  std::function<pcp::events::EventContextStorage()> storage_fn_;
};

class MessageForFederationAdapter final
    : public pcp::handlers::MessageHandlerForFederationInterface {
 public:
  explicit MessageForFederationAdapter(HomeServer& hs) : hs_(hs) {}

  void maybe_schedule_expiry(const pcp::events::EventPtr& event) override {
    if (!event) {
      return;
    }
    hs_.get_message_handler()->maybe_schedule_expiry(*event);
  }

 private:
  HomeServer& hs_;
};

class WorkerLocksForFederationAdapter final
    : public pcp::handlers::WorkerLocksForFederationInterface {
 public:
  explicit WorkerLocksForFederationAdapter(HomeServer& hs) : hs_(hs) {}

  std::shared_ptr<void> acquire_lock(const std::string& lock_name,
                                     const std::string& lock_key) override {
    auto guard = std::make_shared<pcp::storage::main::ScopedLock>(
        hs_.get_worker_locks_handler()->acquire_lock(lock_name, lock_key));
    return std::shared_ptr<void>(guard, guard.get());
  }

  std::shared_ptr<void> acquire_read_write_lock(const std::string& lock_name,
                                                const std::string& lock_key,
                                                bool write) override {
    auto guard = std::make_shared<pcp::storage::main::ScopedLock>(
        hs_.get_worker_locks_handler()->acquire_read_write_lock(
            lock_name, lock_key, write));
    return std::shared_ptr<void>(guard, guard.get());
  }

 private:
  HomeServer& hs_;
};

class RoomEventCreationAdapter final
    : public pcp::handlers::RoomEventCreationHandlerInterface {
 public:
  RoomEventCreationAdapter(
      HomeServer& hs,
      std::function<pcp::events::EventContextStorage()> storage_fn)
      : hs_(hs), storage_fn_(std::move(storage_fn)) {}

  std::pair<pcp::events::EventPtr,
            std::shared_ptr<pcp::events::UnpersistedEventContextBase>>
  create_event(
      const pcp::types::Requester& requester,
      const pcp::Json& event_dict,
      const std::optional<std::vector<std::string>>& prev_event_ids,
      const std::optional<std::vector<std::string>>& prev_state_events,
      std::optional<std::int64_t> depth,
      const std::optional<pcp::types::StateMap<std::string>>& state_map,
      bool for_batch) override {
    auto [event, created_ctx] = hs_.get_event_creation_handler()->create_event(
        requester,
        event_dict,
        /*txn_id=*/std::nullopt,
        prev_event_ids,
        /*auth_event_ids=*/std::nullopt,
        /*state_event_ids=*/std::nullopt,
        /*require_consent=*/true,
        /*outlier=*/false,
        depth,
        state_map,
        for_batch,
        /*current_state_group=*/std::nullopt,
        prev_state_events,
        /*delay_id=*/std::nullopt);
    return {std::move(event),
            to_events_unpersisted_context(created_ctx, storage_fn_(),
                                          hs_.get_datastore())};
  }

  pcp::events::EventPtr handle_new_client_event(
      const pcp::types::Requester& requester,
      const std::vector<pcp::events::EventPersistencePair>& events_and_context,
      const std::vector<pcp::types::UserID>& extra_users,
      bool ratelimit,
      bool ignore_shadow_ban) override {
    auto state_pairs = convert_events_pairs_to_state_pairs(
        events_and_context, hs_.get_storage_controllers()->state);
    // Порядок параметров EventCreationHandler: (requester, pairs, ratelimit, extra_users, ignore_shadow_ban).
    return hs_.get_event_creation_handler()->handle_new_client_event(
        requester, state_pairs, ratelimit, extra_users, ignore_shadow_ban);
  }

  std::pair<pcp::events::EventPtr, std::int64_t>
  create_and_send_nonmember_event(const pcp::types::Requester& requester,
                                  const pcp::Json& event_dict,
                                  bool ratelimit) override {
    return hs_.get_event_creation_handler()->create_and_send_nonmember_event(
        requester,
        event_dict,
        /*prev_event_ids=*/std::nullopt,
        /*state_event_ids=*/std::nullopt,
        ratelimit);
  }

  void create_and_send_new_client_events(
      const pcp::types::Requester& requester,
      const std::string& room_id,
      const std::optional<std::string>& prev_event_id,
      const std::vector<pcp::Json>& event_dicts,
      bool ratelimit) override {
    hs_.get_event_creation_handler()->create_and_send_new_client_events(
        requester, room_id, prev_event_id, event_dicts, ratelimit);
  }

  void assert_accepted_privacy_policy(
      const pcp::types::Requester& requester) override {
    hs_.get_event_creation_handler()->assert_accepted_privacy_policy(requester);
  }

 private:
  HomeServer& hs_;
  std::function<pcp::events::EventContextStorage()> storage_fn_;
};

class RoomEventAuthAdapter final
    : public pcp::handlers::RoomEventAuthHandlerInterface {
 public:
  explicit RoomEventAuthAdapter(HomeServer& hs) : hs_(hs) {}

  void check_auth_rules_from_context(
      const pcp::events::EventPtr& event) override {
    if (!event) {
      return;
    }
    hs_.get_event_auth_handler()->check_auth_rules_from_context(*event);
  }

 private:
  HomeServer& hs_;
};

class RoomDirectoryAdapter final
    : public pcp::handlers::RoomDirectoryHandlerInterface {
 public:
  explicit RoomDirectoryAdapter(HomeServer& hs) : hs_(hs) {}

  void create_association(const pcp::types::Requester& requester,
                          const std::string& room_id,
                          const pcp::types::RoomAlias& room_alias,
                          const std::vector<std::string>& servers,
                          bool check_membership) override {
    // Порядок параметров DirectoryHandler::create_association:
    // (requester, room_alias, room_id, servers, check_membership).
    hs_.get_directory_handler()->create_association(
        requester, room_alias, room_id, servers, check_membership);
  }

 private:
  HomeServer& hs_;
};

class RoomRelationsAdapter final
    : public pcp::handlers::RoomRelationsHandlerInterface {
 public:
  explicit RoomRelationsAdapter(HomeServer& hs) : hs_(hs) {}

  pcp::events::BundledAggregationsMap get_bundled_aggregations(
      const std::vector<pcp::events::FilteredEvent>& events,
      const std::string& user_id) override {
    return hs_.get_relations_handler()->get_bundled_aggregations(events,
                                                                 user_id);
  }

 private:
  HomeServer& hs_;
};

class RoomFederationEventAdapter final
    : public pcp::handlers::RoomFederationEventHandlerInterface {
 public:
  explicit RoomFederationEventAdapter(HomeServer& hs) : hs_(hs) {}

  pcp::federation::PulledPduInfo backfill_event_id(
      const std::vector<std::string>& destinations,
      const std::string& room_id,
      const std::string& event_id) override {
    return hs_.get_federation_event_handler()->backfill_event_id(
        destinations, room_id, event_id);
  }

 private:
  HomeServer& hs_;
};

class MemberEventCreationAdapter final
    : public pcp::handlers::MemberEventCreationHandlerInterface {
 public:
  MemberEventCreationAdapter(
      HomeServer& hs,
      std::function<pcp::events::EventContextStorage()> storage_fn)
      : hs_(hs), storage_fn_(std::move(storage_fn)) {}

  std::pair<pcp::events::EventPtr,
            std::shared_ptr<pcp::events::UnpersistedEventContextBase>>
  create_event(
      const pcp::types::Requester& requester,
      const pcp::Json& event_dict,
      const std::optional<std::string>& txn_id,
      const std::optional<std::vector<std::string>>& prev_event_ids,
      const std::optional<std::vector<std::string>>& auth_event_ids,
      const std::optional<std::vector<std::string>>& state_event_ids,
      std::optional<std::int64_t> depth,
      bool require_consent,
      bool outlier,
      const std::optional<std::vector<std::string>>& prev_state_events,
      const std::optional<std::string>& delay_id) override {
    // Порядок параметров EventCreationHandler::create_event:
    // (..., require_consent, outlier, depth, state_map, for_batch, current_state_group, prev_state_events, delay_id).
    auto [event, created_ctx] = hs_.get_event_creation_handler()->create_event(
        requester,
        event_dict,
        txn_id,
        prev_event_ids,
        auth_event_ids,
        state_event_ids,
        require_consent,
        outlier,
        depth,
        /*state_map=*/std::nullopt,
        /*for_batch=*/false,
        /*current_state_group=*/std::nullopt,
        prev_state_events,
        delay_id);
    return {std::move(event),
            to_events_unpersisted_context(created_ctx, storage_fn_(),
                                          hs_.get_datastore())};
  }

  pcp::events::EventPtr handle_new_client_event(
      const pcp::types::Requester& requester,
      const std::vector<pcp::events::EventPersistencePair>& events_and_context,
      const std::vector<pcp::types::UserID>& extra_users,
      bool ratelimit) override {
    auto state_pairs = convert_events_pairs_to_state_pairs(
        events_and_context, hs_.get_storage_controllers()->state);
    return hs_.get_event_creation_handler()->handle_new_client_event(
        requester, state_pairs, ratelimit, extra_users,
        /*ignore_shadow_ban=*/false);
  }

  std::pair<pcp::events::EventPtr, std::int64_t>
  create_and_send_nonmember_event(
      const pcp::types::Requester& requester,
      const pcp::Json& event_dict,
      bool ratelimit,
      const std::optional<std::string>& txn_id,
      const std::optional<std::vector<std::string>>& prev_event_ids,
      std::optional<std::int64_t> depth) override {
    return hs_.get_event_creation_handler()->create_and_send_nonmember_event(
        requester,
        event_dict,
        prev_event_ids,
        /*state_event_ids=*/std::nullopt,
        ratelimit,
        txn_id,
        /*ignore_shadow_ban=*/false,
        /*outlier=*/false,
        depth);
  }

  std::optional<std::string> get_event_id_from_transaction(
      const pcp::types::Requester& requester,
      const std::string& txn_id,
      const std::string& room_id) override {
    return hs_.get_event_creation_handler()->get_event_id_from_transaction(
        requester, txn_id, room_id);
  }

 private:
  HomeServer& hs_;
  std::function<pcp::events::EventContextStorage()> storage_fn_;
};

class MemberEventAuthAdapter final
    : public pcp::handlers::MemberEventAuthHandlerInterface {
 public:
  explicit MemberEventAuthAdapter(HomeServer& hs) : hs_(hs) {}

  bool is_membership_allowed_by_state(
      const std::string& member_event_id,
      const std::string& room_id,
      const std::vector<std::string>& prev_event_ids) override {
    return hs_.get_event_auth_handler()->is_membership_allowed_by_state(
        member_event_id, room_id, prev_event_ids);
  }

  bool has_restricted_join_rules(
      const pcp::types::StateMap<std::string>& state_ids,
      const pcp::api::RoomVersion& room_version) override {
    return hs_.get_event_auth_handler()->has_restricted_join_rules(
        state_ids, room_version);
  }

  void check_restricted_join_rules(
      const pcp::types::StateMap<std::string>& state_ids,
      const pcp::api::RoomVersion& room_version,
      const std::string& user_id,
      const std::optional<std::string>& prev_membership) override {
    hs_.get_event_auth_handler()->check_restricted_join_rules(
        state_ids, room_version, user_id, prev_membership);
  }

  std::string get_user_which_could_invite(
      const std::string& room_id,
      const pcp::types::StateMap<std::string>& current_state_ids) override {
    return hs_.get_event_auth_handler()->get_user_which_could_invite(
        room_id, current_state_ids);
  }

  bool is_host_in_room(const std::string& room_id,
                       const std::string& host) override {
    return hs_.get_event_auth_handler()->is_host_in_room(room_id, host);
  }

 private:
  HomeServer& hs_;
};

class MemberFederationAdapter final
    : public pcp::handlers::MemberFederationHandlerInterface {
 public:
  explicit MemberFederationAdapter(HomeServer& hs) : hs_(hs) {}

  void exchange_third_party_invite(const std::string& sender_user_id,
                                   const std::string& target_user_id,
                                   const std::string& room_id,
                                   const pcp::Json& signed_dict) override {
    hs_.get_federation_handler()->exchange_third_party_invite(
        sender_user_id, target_user_id, room_id, signed_dict);
  }

  std::optional<pcp::Json> get_room_complexity(
      const std::vector<std::string>& remote_room_hosts,
      const std::string& room_id) override {
    return hs_.get_federation_handler()->get_room_complexity(
        remote_room_hosts, room_id);
  }

  std::pair<std::string, std::int64_t> do_invite_join(
      const std::vector<std::string>& target_hosts,
      const std::string& room_id,
      const std::string& joinee,
      const pcp::Json& content) override {
    return hs_.get_federation_handler()->do_invite_join(
        target_hosts, room_id, joinee, content);
  }

  std::pair<pcp::events::EventPtr, std::int64_t> do_remotely_reject_invite(
      const std::vector<std::string>& target_hosts,
      const std::string& room_id,
      const std::string& user_id,
      const pcp::Json& content) override {
    return hs_.get_federation_handler()->do_remotely_reject_invite(
        target_hosts, room_id, user_id, content);
  }

  std::pair<std::string, std::int64_t> do_knock(
      const std::vector<std::string>& target_hosts,
      const std::string& room_id,
      const std::string& knocker,
      const pcp::Json& content) override {
    return hs_.get_federation_handler()->do_knock(
        target_hosts, room_id, knocker, content);
  }

 private:
  HomeServer& hs_;
};

class MemberDirectoryAdapter final
    : public pcp::handlers::MemberDirectoryHandlerInterface {
 public:
  explicit MemberDirectoryAdapter(HomeServer& hs) : hs_(hs) {}

  std::optional<pcp::handlers::MemberRoomAliasMapping> get_association(
      const pcp::types::RoomAlias& room_alias) override {
    try {
      const auto info =
          hs_.get_directory_handler()->get_association(room_alias);
      if (!info.is_object() || !info.contains("room_id") ||
          !info["room_id"].is_string()) {
        return std::nullopt;
      }
      pcp::handlers::MemberRoomAliasMapping out;
      out.room_id = info["room_id"].get<std::string>();
      if (info.contains("servers") && info["servers"].is_array()) {
        for (const auto& s : info["servers"]) {
          if (s.is_string()) {
            out.servers.push_back(s.get<std::string>());
          }
        }
      }
      return out;
    } catch (const pcp::api::NotFoundError&) {
      return std::nullopt;
    }
  }

 private:
  HomeServer& hs_;
};

class MemberIdentityAdapter final
    : public pcp::handlers::MemberIdentityHandlerInterface {
 public:
  explicit MemberIdentityAdapter(HomeServer& hs) : hs_(hs) {}

  std::optional<std::string> lookup_3pid(
      const std::string& id_server,
      const std::string& medium,
      const std::string& address,
      const std::string& id_access_token) override {
    return hs_.get_identity_handler()->lookup_3pid(
        id_server,
        medium,
        address,
        id_access_token.empty()
            ? std::optional<std::string>(std::nullopt)
            : std::optional<std::string>(id_access_token));
  }

  pcp::handlers::ThirdPartyInviteInfo ask_id_server_for_third_party_invite(
      const pcp::types::Requester& requester,
      const std::string& id_server,
      const std::string& medium,
      const std::string& address,
      const std::string& room_id,
      const std::string& inviter_user_id,
      const std::string& room_alias,
      const std::string& room_avatar_url,
      const std::string& room_join_rules,
      const std::string& room_name,
      const std::optional<std::string>& room_type,
      const std::string& inviter_display_name,
      const std::string& inviter_avatar_url,
      const std::string& id_access_token) override {
    auto opt_str = [](const std::string& s) -> std::optional<std::string> {
      return s.empty() ? std::nullopt : std::optional<std::string>(s);
    };
    const auto res =
        hs_.get_identity_handler()->ask_id_server_for_third_party_invite(
            requester.user_id,
            medium,
            address,
            room_id,
            inviter_user_id,
            opt_str(room_alias),
            opt_str(room_avatar_url),
            opt_str(room_join_rules),
            opt_str(room_name),
            room_type,
            opt_str(inviter_display_name),
            opt_str(inviter_avatar_url),
            id_server,
            opt_str(id_access_token));
    pcp::handlers::ThirdPartyInviteInfo info;
    info.token = res.token;
    info.display_name = res.display_name;
    info.public_keys = pcp::Json::array();
    for (const auto& [pub_key, validity_url] : res.public_keys) {
      pcp::Json entry = pcp::Json::object();
      entry["public_key"] = pub_key;
      if (validity_url.has_value()) {
        entry["key_validity_url"] = *validity_url;
      }
      info.public_keys.push_back(std::move(entry));
    }
    info.fallback_public_key = pcp::Json::object();
    info.fallback_public_key["public_key"] = res.fallback_public_key;
    return info;
  }

 private:
  HomeServer& hs_;
};

class MemberProfileAdapter final
    : public pcp::handlers::MemberProfileHandlerInterface {
 public:
  explicit MemberProfileAdapter(HomeServer& hs) : hs_(hs) {}

  std::optional<std::string> get_displayname(
      const pcp::types::UserID& target) override {
    return hs_.get_profile_handler()->get_displayname(target);
  }

  std::optional<std::string> get_avatar_url(
      const pcp::types::UserID& target) override {
    return hs_.get_profile_handler()->get_avatar_url(target);
  }

  bool check_avatar_size_and_mime_type(const std::string& avatar_url) override {
    return hs_.get_profile_handler()->check_avatar_size_and_mime_type(
        avatar_url);
  }

 private:
  HomeServer& hs_;
};

class MemberAccountDataAdapter final
    : public pcp::handlers::MemberAccountDataHandlerInterface {
 public:
  explicit MemberAccountDataAdapter(HomeServer& hs) : hs_(hs) {}

  std::int64_t add_account_data_for_user(
      const std::string& user_id,
      const std::string& account_data_type,
      const pcp::Json& content) override {
    return hs_.get_account_data_handler()->add_account_data_for_user(
        user_id, account_data_type, content);
  }

  std::int64_t add_tag_to_room(const std::string& user_id,
                               const std::string& room_id,
                               const std::string& tag,
                               const pcp::Json& content) override {
    return hs_.get_account_data_handler()->add_tag_to_room(
        user_id, room_id, tag, content);
  }

 private:
  HomeServer& hs_;
};

class MemberWorkerLockAdapter final
    : public pcp::handlers::MemberWorkerLockHandlerInterface {
 public:
  explicit MemberWorkerLockAdapter(HomeServer& hs) : hs_(hs) {}

  std::shared_ptr<void> acquire_read_write_lock(std::string_view lock_name,
                                                const std::string& lock_key,
                                                bool write) override {
    auto guard = std::make_shared<pcp::storage::main::ScopedLock>(
        hs_.get_worker_locks_handler()->acquire_read_write_lock(
            std::string(lock_name), lock_key, write));
    return std::shared_ptr<void>(guard, guard.get());
  }

 private:
  HomeServer& hs_;
};

class SyncPresenceAdapter final
    : public pcp::handlers::SyncPresenceHandlerInterface {
 public:
  explicit SyncPresenceAdapter(HomeServer& hs) : hs_(hs) {}

  std::vector<pcp::api::UserPresenceState> get_states(
      const std::vector<std::string>& user_ids) override {
    auto state_map =
        hs_.get_presence_handler()->current_state_for_users(user_ids);
    std::vector<pcp::api::UserPresenceState> out;
    out.reserve(state_map.size());
    for (const auto& uid : user_ids) {
      if (auto it = state_map.find(uid); it != state_map.end()) {
        out.push_back(std::move(it->second));
      }
    }
    return out;
  }

 private:
  HomeServer& hs_;
};

class InitialSyncPresenceAdapter final
    : public pcp::handlers::InitialSyncPresenceHandlerInterface {
 public:
  explicit InitialSyncPresenceAdapter(HomeServer& hs) : hs_(hs) {}

  std::vector<pcp::api::UserPresenceState> get_states(
      const std::vector<std::string>& user_ids) override {
    auto state_map =
        hs_.get_presence_handler()->current_state_for_users(user_ids);
    std::vector<pcp::api::UserPresenceState> out;
    out.reserve(state_map.size());
    for (const auto& uid : user_ids) {
      if (auto it = state_map.find(uid); it != state_map.end()) {
        out.push_back(std::move(it->second));
      }
    }
    return out;
  }

 private:
  HomeServer& hs_;
};

class SyncRelationsAdapter final
    : public pcp::handlers::SyncRelationsHandlerInterface {
 public:
  explicit SyncRelationsAdapter(HomeServer& hs) : hs_(hs) {}

  pcp::events::BundledAggregationsMap get_bundled_aggregations(
      const std::vector<pcp::events::FilteredEvent>& filtered_events,
      const std::string& user_id) override {
    return hs_.get_relations_handler()->get_bundled_aggregations(
        filtered_events, user_id);
  }

 private:
  HomeServer& hs_;
};

class SyncPushRulesAdapter final
    : public pcp::handlers::SyncPushRulesHandlerInterface {
 public:
  explicit SyncPushRulesAdapter(HomeServer& hs) : hs_(hs) {}

  pcp::Json push_rules_for_user(const pcp::types::UserID& user) override {
    return hs_.get_push_rules_handler()->push_rules_for_user(user);
  }

 private:
  HomeServer& hs_;
};

class SyncDeviceAdapter final
    : public pcp::handlers::SyncDeviceHandlerInterface {
 public:
  explicit SyncDeviceAdapter(HomeServer& hs) : hs_(hs) {}

  pcp::types::DeviceListUpdates generate_sync_entry_for_device_list(
      const std::string& user_id,
      const pcp::types::StreamToken& since_token,
      const pcp::types::StreamToken& now_token,
      const std::set<std::string>& joined_room_ids,
      const std::set<std::string>& newly_joined_rooms,
      const std::set<std::string>& newly_joined_or_invited_or_knocked_users,
      const std::set<std::string>& newly_left_rooms,
      const std::set<std::string>& newly_left_users) override {
    return hs_.get_device_handler()->generate_sync_entry_for_device_list(
        user_id,
        since_token,
        now_token,
        joined_room_ids,
        newly_joined_rooms,
        newly_joined_or_invited_or_knocked_users,
        newly_left_rooms,
        newly_left_users);
  }

 private:
  HomeServer& hs_;
};

class AuthHandlerDeviceAdapter final
    : public pcp::handlers::AuthHandlerDeviceInterface {
 public:
  explicit AuthHandlerDeviceAdapter(HomeServer& hs) : hs_(hs) {}

  void delete_access_tokens_for_devices(
      const std::string& user_id,
      const std::vector<std::string>& device_ids) override {
    hs_.get_auth_handler()->delete_access_tokens_for_devices(user_id,
                                                             device_ids);
  }

 private:
  HomeServer& hs_;
};

class AccountDataHandlerDeviceAdapter final
    : public pcp::handlers::AccountDataHandlerDeviceInterface {
 public:
  explicit AccountDataHandlerDeviceAdapter(HomeServer& hs) : hs_(hs) {}

  void remove_account_data_for_user(
      const std::string& user_id,
      const std::string& account_data_type) override {
    (void)hs_.get_account_data_handler()->remove_account_data_for_user(
        user_id, account_data_type);
  }

 private:
  HomeServer& hs_;
};

// ============================================================================
// Адаптеры HTTP-репликации (мост между TCP-потоками, обработчиками и HTTP)
// ============================================================================

class TcpToHttpReplicationStreamAdapter final
    : public pcp::replication::http::ReplicationStream {
 public:
  explicit TcpToHttpReplicationStreamAdapter(
      std::shared_ptr<pcp::replication::tcp::Stream> stream)
      : stream_(std::move(stream)) {}

  std::string name() const override {
    return stream_ ? std::string(stream_->name()) : std::string{};
  }

  std::int64_t minimal_local_current_token() const override {
    return stream_ ? stream_->minimal_local_current_token() : 0;
  }

  pcp::replication::http::StreamUpdatesResult get_updates_since(
      const std::string& instance_name,
      std::int64_t from_token,
      std::int64_t upto_token) override {
    pcp::replication::http::StreamUpdatesResult out;
    if (!stream_) {
      out.upto_token = from_token;
      return out;
    }
    const auto batch =
        stream_->get_updates_since(instance_name, from_token, upto_token);
    out.upto_token = batch.new_last_token;
    out.limited = batch.limited;
    out.updates.reserve(batch.updates.size());
    for (const auto& [tok, row] : batch.updates) {
      out.updates.push_back(pcp::Json::array({tok, row}));
    }
    return out;
  }

 private:
  std::shared_ptr<pcp::replication::tcp::Stream> stream_;
};

class ReplicationCommandHandlerHttpAdapter final
    : public pcp::replication::http::ReplicationCommandHandlerInterface {
 public:
  explicit ReplicationCommandHandlerHttpAdapter(HomeServer& hs) : hs_(hs) {}

  std::vector<std::shared_ptr<pcp::replication::http::ReplicationStream>>
  get_streams_to_replicate() const override {
    auto cmd = hs_.get_replication_command_handler();
    std::vector<std::shared_ptr<pcp::replication::http::ReplicationStream>> out;
    if (!cmd) {
      return out;
    }
    const auto& tcp_streams = cmd->get_streams_to_replicate();
    out.reserve(tcp_streams.size());
    for (const auto& s : tcp_streams) {
      if (s) {
        out.push_back(std::make_shared<TcpToHttpReplicationStreamAdapter>(s));
      }
    }
    return out;
  }

 private:
  HomeServer& hs_;
};

class ReplicationDataHandlerHttpAdapter final
    : public pcp::replication::http::ReplicationDataHandlerInterface {
 public:
  explicit ReplicationDataHandlerHttpAdapter(HomeServer& hs) : hs_(hs) {}

  void wait_for_stream_position(const std::string& instance_name,
                                const std::string& stream_name,
                                std::int64_t position) override {
    auto data = hs_.get_replication_data_handler();
    if (data) {
      data->wait_for_stream_position(instance_name, stream_name, position);
    }
  }

 private:
  HomeServer& hs_;
};

class FederationRegistryHttpAdapter final
    : public pcp::replication::http::FederationRegistryInterface {
 public:
  explicit FederationRegistryHttpAdapter(HomeServer& hs) : hs_(hs) {}

  void on_edu(const std::string& edu_type,
              const std::string& origin,
              const pcp::Json& content) override {
    hs_.get_federation_registry()->on_edu(edu_type, origin, content);
  }

  pcp::Json on_query(const std::string& query_type,
                     const pcp::Json& args) override {
    std::map<std::string, std::string> string_args;
    if (args.is_object()) {
      for (const auto& [k, v] : args.items()) {
        if (v.is_string()) {
          string_args.emplace(k, v.get<std::string>());
        } else if (v.is_array() && !v.empty() && v.front().is_string()) {
          string_args.emplace(k, v.front().get<std::string>());
        } else if (!v.is_null()) {
          string_args.emplace(k, v.dump());
        }
      }
    }
    return hs_.get_federation_registry()->on_query(query_type, string_args);
  }

 private:
  HomeServer& hs_;
};

class RegistrationHttpAdapter final
    : public pcp::replication::http::RegistrationHandlerInterface {
 public:
  explicit RegistrationHttpAdapter(HomeServer& hs) : hs_(hs) {}

  void check_registration_ratelimit(
      const std::optional<std::string>& address) override {
    hs_.get_registration_handler()->check_registration_ratelimit(address);
  }

  void register_with_store(
      const pcp::replication::http::RegisterUserParams& params) override {
    hs_.get_registration_handler()->register_with_store(
        params.user_id,
        params.password_hash,
        params.was_guest,
        params.make_guest,
        params.appservice_id,
        params.create_profile_with_displayname,
        params.admin,
        params.user_type,
        params.address,
        params.shadow_banned,
        params.approved);
  }

  void post_registration_actions(
      const std::string& user_id,
      const pcp::Json& auth_result,
      const std::optional<std::string>& access_token) override {
    std::map<std::string, pcp::Json> auth_map;
    if (auth_result.is_object()) {
      for (const auto& [k, v] : auth_result.items()) {
        auth_map.emplace(k, v);
      }
    }
    hs_.get_registration_handler()->post_registration_actions(
        user_id, auth_map, access_token, /*is_guest=*/false);
  }

  pcp::Json register_device_inner(
      const pcp::replication::http::RegisterDeviceParams& params) override {
    const auto res = hs_.get_registration_handler()->register_device_inner(
        params.user_id,
        params.device_id,
        params.initial_display_name,
        params.is_guest,
        params.should_issue_refresh_token,
        params.auth_provider_id,
        params.auth_provider_session_id);
    pcp::Json out = {
        {"device_id", res.device_id},
        {"access_token", res.access_token},
    };
    if (res.access_token_expiration_ms.has_value()) {
      out["valid_until_ms"] = *res.access_token_expiration_ms;
    }
    if (res.refresh_token.has_value()) {
      out["refresh_token"] = *res.refresh_token;
    }
    return out;
  }

 private:
  HomeServer& hs_;
};

class DeactivateAccountHttpAdapter final
    : public pcp::replication::http::DeactivateAccountHandlerInterface {
 public:
  explicit DeactivateAccountHttpAdapter(HomeServer& hs) : hs_(hs) {}

  void notify_account_deactivated(const std::string& user_id,
                                  bool by_admin) override {
    hs_.get_deactivate_account_handler()->notify_account_deactivated(user_id,
                                                                     by_admin);
  }

 private:
  HomeServer& hs_;
};

// ============================================================================
// HTTP-ресурсы верхнего уровня для start_listening() (metrics, health, модули)
// ============================================================================

class MetricsHttpResource final : public pcp::http::HttpResource {
 public:
  explicit MetricsHttpResource(
      std::shared_ptr<pcp::metrics::MetricsResource> metrics)
      : metrics_(std::move(metrics)) {}

  bool is_leaf() const noexcept override { return true; }

  std::string resource_name() const override { return "MetricsHttpResource"; }

  pcp::http::SynapseResponse render(pcp::http::SynapseRequest& /*request*/)
      override {
    pcp::http::SynapseResponse resp;
    if (!metrics_) {
      resp.status_code = pcp::api::HttpStatus::NOT_FOUND;
      return resp;
    }
    const auto rendered = metrics_->render_get();
    resp.status_code = rendered.status_code;
    resp.headers.set("Content-Type", rendered.content_type);
    resp.body.assign(rendered.body.begin(), rendered.body.end());
    resp.finished = true;
    return resp;
  }

 private:
  std::shared_ptr<pcp::metrics::MetricsResource> metrics_;
};

class HealthHttpResource final : public pcp::http::HttpResource {
 public:
  bool is_leaf() const noexcept override { return true; }

  std::string resource_name() const override { return "HealthHttpResource"; }

  pcp::http::SynapseResponse render(pcp::http::SynapseRequest& /*request*/)
      override {
    static constexpr std::string_view kOk = "OK";
    pcp::http::SynapseResponse resp(
        pcp::api::HttpStatus::OK,
        std::vector<std::uint8_t>(kOk.begin(), kOk.end()));
    resp.headers.set("Content-Type", "text/plain; charset=utf-8");
    resp.finished = true;
    return resp;
  }
};

class RestServletHttpResource final : public pcp::http::JsonResource {
 public:
  RestServletHttpResource(pcp::util::Clock* clock,
                          const pcp::config::HomeServerConfig* config,
                          std::shared_ptr<pcp::http::RestServlet> servlet)
      : pcp::http::JsonResource(clock, config), servlet_(std::move(servlet)) {
    if (servlet_) {
      servlet_->register_servlet(*this);
    }
  }

  std::string resource_name() const override {
    return servlet_ ? servlet_->servlet_name() : "RestServletHttpResource";
  }

 private:
  std::shared_ptr<pcp::http::RestServlet> servlet_;
};

// Ленивый прокси TypingStateProvider для разрыва цикла
// Notifier -> EventSources -> TypingHandler -> Notifier.
class LazyTypingStateProvider final : public pcp::streams::TypingStateProvider {
 public:
  explicit LazyTypingStateProvider(HomeServer& hs) noexcept : hs_(hs) {}

  std::int64_t latest_room_serial() const override {
    return hs_.get_typing_handler()->latest_room_serial();
  }

  pcp::streams::TypingSnapshot snapshot() const override {
    return hs_.get_typing_handler()->snapshot();
  }

 private:
  HomeServer& hs_;
};

// Проверка, является ли текущий процесс писателем указанного потока репликации.
[[nodiscard]] bool is_writer_for_stream(
    const pcp::config::HomeServerConfig& config,
    const std::vector<std::string>& writers) {
  return std::find(writers.begin(), writers.end(),
                   config.worker.instance_name) != writers.end();
}

}  // namespace

// ============================================================================
// Внутреннее состояние адаптеров и скрытых зависимостей (HomeServer::AdapterState)
// ============================================================================

struct HomeServer::AdapterState {
  // Резервный эфемерный ключ подписи (создаётся, только если config->key.signing_key пуст).
  std::optional<config::SigningKey> fallback_signing_key;

  // Флаги однократной регистрации UIAA, сигналов Distributor и межподсистемных хуков.
  bool ui_auth_checkers_registered = false;
  bool distributor_signals_declared = false;
  bool cross_subsystem_hooks_wired = false;

  // Хранилище и базовые адаптеры.
  std::shared_ptr<DataStoreAuthStoreAdapter> auth_store;
  std::shared_ptr<SimpleHttpMasClientAdapter> mas_http_client;
  std::shared_ptr<DataStoreAuthBlockingStoreAdapter> auth_blocking_store;
  std::shared_ptr<DataStoreFilteringStoreAdapter> filtering_store;
  std::shared_ptr<handlers::AuthRatelimitStoreAdapter> ratelimit_store;
  std::shared_ptr<FederationKeyHttpClientAdapter> federation_key_http_client;

  std::shared_ptr<DataStoreEventBuilderStoreAdapter> event_builder_store;
  std::shared_ptr<StateHandlerEventBuilderAdapter> event_builder_state;
  std::shared_ptr<DataStoreEventSerializerStoreAdapter> event_serializer_store;
  std::shared_ptr<BaseAuthEventSerializerAdapter> event_serializer_auth;
  std::shared_ptr<EventContextMainStoreAdapter> event_context_main_store;
  std::shared_ptr<EventContextStateStoreAdapter> event_context_state_store;

  // Push-адаптеры.
  std::shared_ptr<DataStoreBulkPushRuleStoreAdapter> bulk_push_rule_store;
  std::shared_ptr<DataStorePusherStoreAdapter> pusher_store;
  std::shared_ptr<push::PushHttpClient> push_http_client;

  // Адаптеры модулей, федерации и медиа.
  std::shared_ptr<ModuleSpamCheckerFederationAdapter> federation_spam_checker;
  std::shared_ptr<ModuleSpamCheckerServerAdapter>
      federation_server_spam_checker;
  std::shared_ptr<ModuleSpamCheckerMediaAdapter> media_spam_checker;
  std::shared_ptr<ModuleFederationCallbacksAdapter> federation_module_callbacks;
  std::shared_ptr<ModuleMediaCallbacksAdapter> media_module_callbacks;
  std::shared_ptr<FederationPduFetcherAdapter> federation_pdu_fetcher;
  std::shared_ptr<RoomPolicyFederationAdapter> federation_room_policy;
  std::shared_ptr<MediaRepositoryFederationAdapter> federation_media_repo;
  std::shared_ptr<FederationEventAuthAdapter> federation_event_auth;
  std::shared_ptr<FederationEventCreationAdapter> federation_event_creation;
  std::shared_ptr<federation::DataStoreFederationServerAdapter>
      federation_server_store;

  // Кросс-обработчиковые адаптеры.
  std::shared_ptr<EventAuthForFederationAdapter> event_auth_for_fed;
  std::shared_ptr<EventCreationForFederationAdapter> event_creation_for_fed;
  std::shared_ptr<RoomMemberForFederationAdapter> room_member_for_fed;
  std::shared_ptr<MessageForFederationAdapter> message_for_fed;
  std::shared_ptr<WorkerLocksForFederationAdapter> worker_locks_for_fed;

  std::shared_ptr<RoomEventCreationAdapter> room_event_creation;
  std::shared_ptr<RoomEventAuthAdapter> room_event_auth;
  std::shared_ptr<RoomDirectoryAdapter> room_directory;
  std::shared_ptr<RoomRelationsAdapter> room_relations;
  std::shared_ptr<RoomFederationEventAdapter> room_federation_event;

  std::shared_ptr<MemberEventCreationAdapter> member_event_creation;
  std::shared_ptr<MemberEventAuthAdapter> member_event_auth;
  std::shared_ptr<MemberFederationAdapter> member_federation;
  std::shared_ptr<MemberDirectoryAdapter> member_directory;
  std::shared_ptr<MemberIdentityAdapter> member_identity;
  std::shared_ptr<MemberProfileAdapter> member_profile;
  std::shared_ptr<MemberAccountDataAdapter> member_account_data;
  std::shared_ptr<MemberWorkerLockAdapter> member_worker_lock;

  std::shared_ptr<SyncPresenceAdapter> sync_presence;
  std::shared_ptr<InitialSyncPresenceAdapter> initial_sync_presence;
  std::shared_ptr<SyncRelationsAdapter> sync_relations;
  std::shared_ptr<SyncPushRulesAdapter> sync_push_rules;
  std::shared_ptr<SyncDeviceAdapter> sync_device;
  std::shared_ptr<AuthHandlerDeviceAdapter> auth_device;
  std::shared_ptr<AccountDataHandlerDeviceAdapter> account_data_device;
  std::shared_ptr<LazyTypingStateProvider> typing_state_provider;

  // Репликация TCP и HTTP.
  std::map<std::string, std::shared_ptr<replication::tcp::Stream>>
      replication_streams;
  std::shared_ptr<ReplicationCommandHandlerHttpAdapter> repl_cmd_http_adapter;
  std::shared_ptr<ReplicationDataHandlerHttpAdapter> repl_data_http_adapter;
  std::shared_ptr<FederationRegistryHttpAdapter> fed_registry_http_adapter;
  std::shared_ptr<RegistrationHttpAdapter> registration_http_adapter;
  std::shared_ptr<DeactivateAccountHttpAdapter> deactivate_http_adapter;

  // Хелпер получения EventContextStorage для конвертеров контекста.
  [[nodiscard]] events::EventContextStorage event_context_storage()
      const noexcept {
    events::EventContextStorage s;
    s.main = event_context_main_store.get();
    s.state = event_context_state_store.get();
    return s;
  }

  // Формирует ReplicationRuntime для исходящих HTTP-клиентов репликации воркеров.
  [[nodiscard]] replication::http::ReplicationRuntime make_http_repl_runtime(
      HomeServer& hs) {
    replication::http::ReplicationRuntime rt;
    rt.server_name = hs.get_hostname();
    rt.instance_name = hs.get_instance_name();
    rt.config = &hs.get_config();
    rt.clock = &hs.get_clock();
    rt.replication_client = hs.get_replication_client();
    rt.instance_map = hs.get_config().worker.instance_map;
    rt.replication_secret = hs.get_config().worker.worker_replication_secret;
    rt.command_handler = repl_cmd_http_adapter;
    rt.replication_data_handler = repl_data_http_adapter;
    rt.streams_provider = [&hs]() {
      return hs.adapters_->repl_cmd_http_adapter->get_streams_to_replicate();
    };
    rt.streams_map_provider = [&hs]() {
      std::map<std::string,
               std::shared_ptr<replication::http::ReplicationStream>>
          m;
      for (const auto& [name, tcp_stream] : hs.get_replication_streams()) {
        if (tcp_stream) {
          m.emplace(name,
                    std::make_shared<TcpToHttpReplicationStreamAdapter>(
                        tcp_stream));
        }
      }
      return m;
    };
    rt.wait_for_stream_position_fn = [&hs](const std::string& instance_name,
                                           const std::string& stream_name,
                                           std::int64_t position) {
      if (auto dh = hs.get_replication_data_handler()) {
        dh->wait_for_stream_position(instance_name, stream_name, position);
      }
    };
    return rt;
  }

  // Формирует ReplicationRuntime для подсистемы TCP/Redis-репликации.
  [[nodiscard]] replication::tcp::ReplicationRuntime make_tcp_repl_runtime(
      HomeServer& hs) {
    replication::tcp::ReplicationRuntime rt;
    rt.config = &hs.get_config();
    rt.clock = &hs.get_clock();
    rt.store = hs.get_datastore();
    rt.state_storage_controller = hs.get_storage_controllers()->state;
    rt.task_scheduler = hs.get_task_scheduler();
    rt.http_client = hs.get_replication_client();
    rt.instance_id = hs.get_instance_id();
    rt.is_mine_id = [&hs](std::string_view uid) { return hs.is_mine_id(uid); };
    rt.bg_runner = [&hs](std::string desc, std::function<void()> fn) {
      hs.run_as_background_process(std::move(desc), std::move(fn));
    };

    // Среда потоков репликации (StreamRuntime).
    rt.stream_runtime.config = &hs.get_config();
    rt.stream_runtime.clock = &hs.get_clock();
    rt.stream_runtime.store = rt.store;
    rt.stream_runtime.http_client = rt.http_client;
    rt.stream_runtime.presence_updates_fn =
        [&hs](const std::string& instance_name,
              replication::tcp::Token from_token,
              replication::tcp::Token to_token,
              std::int64_t target_row_count) {
          replication::tcp::StreamUpdateResult res;
          res.new_last_token = from_token;
          if (auto ph = std::dynamic_pointer_cast<handlers::PresenceHandler>(
                  hs.get_presence_handler())) {
            const auto batch = ph->get_all_presence_updates(
                instance_name, from_token, to_token, target_row_count);
            res.new_last_token = batch.upper_bound;
            res.limited = batch.limited;
            res.updates.reserve(batch.updates.size());
            for (const auto& [tok, state] : batch.updates) {
              replication::tcp::PresenceStreamRow row;
              row.user_id = state.user_id;
              row.state = state.state;
              row.last_active_ts = state.last_active_ts;
              row.last_federation_update_ts = state.last_federation_update_ts;
              row.last_user_sync_ts = state.last_user_sync_ts;
              row.status_msg = state.status_msg;
              row.currently_active = state.currently_active;
              res.updates.emplace_back(tok, row.to_wire_row());
            }
          }
          return res;
        };
    rt.stream_runtime.presence_federation_token_fn =
        [&hs](const std::string& /*instance_name*/) -> replication::tcp::Token {
      return hs.get_presence_handler()->get_federation_queue().get_current_token();
    };
    rt.stream_runtime.presence_federation_updates_fn =
        [&hs](const std::string& /*instance_name*/,
              replication::tcp::Token from_token,
              replication::tcp::Token to_token,
              std::int64_t target_row_count) {
          replication::tcp::StreamUpdateResult res;
          const auto rows =
              hs.get_presence_handler()
                  ->get_federation_queue()
                  .get_replication_rows(
                      from_token,
                      to_token,
                      target_row_count > 0
                          ? static_cast<std::size_t>(target_row_count)
                          : 0U);
          res.new_last_token = rows.current_token;
          res.limited = rows.limited;
          res.updates.reserve(rows.rows.size());
          for (const auto& [tok, row] : rows.rows) {
            res.updates.emplace_back(tok, row.to_wire_row());
          }
          return res;
        };
    rt.stream_runtime.typing_current_token_fn = [&hs]() {
      return hs.get_typing_handler()->get_current_token();
    };
    rt.stream_runtime.typing_updates_fn =
        [&hs](const std::string& instance_name,
              replication::tcp::Token from_token,
              replication::tcp::Token to_token,
              std::int64_t target_row_count) {
          replication::tcp::StreamUpdateResult res;
          res.new_last_token = from_token;
          if (auto writer = hs.get_typing_writer_handler()) {
            const auto batch = writer->get_all_typing_updates(
                instance_name, from_token, to_token, target_row_count);
            res.new_last_token = batch.upper_bound;
            res.limited = batch.limited;
            res.updates.reserve(batch.updates.size());
            for (const auto& [tok, row] : batch.updates) {
              res.updates.emplace_back(tok, row.to_wire_row());
            }
          }
          return res;
        };
    rt.stream_runtime.federation_current_token_fn = [&hs]() {
      return hs.get_federation_sender()->get_current_token();
    };
    rt.stream_runtime.federation_updates_fn =
        [&hs](const std::string& instance_name,
              replication::tcp::Token from_token,
              replication::tcp::Token to_token,
              std::int64_t target_row_count) {
          return hs.get_federation_sender()->get_replication_rows(
              instance_name, from_token, to_token, target_row_count);
        };

    // Хуки Notifier.
    rt.notifier.on_new_event =
        [&hs](types::StreamKeyType key,
              replication::tcp::Token token,
              const std::vector<std::string>& users,
              const std::vector<std::string>& rooms) {
          hs.get_notifier()->on_new_event(key, token, users, rooms);
        };
    rt.notifier.on_new_event_multi_writer =
        [&hs](types::StreamKeyType key,
              const types::MultiWriterStreamToken& token,
              const std::vector<std::string>& users,
              const std::vector<std::string>& rooms) {
          hs.get_notifier()->on_new_event(key, token, users, rooms);
        };
    rt.notifier.notify_new_room_event =
        [&hs](const types::PersistedEventPosition& event_pos,
              const std::vector<types::UserID>& extra_users,
              const std::string& room_id,
              const std::string& event_type,
              const std::optional<std::string>& state_key,
              const std::optional<std::string>& membership,
              const std::string& event_id,
              const types::RoomStreamToken& max_token) {
          auto notifier = hs.get_notifier();
          auto entry = notifier->create_pending_room_event_entry(
              event_pos, extra_users, room_id, event_type, state_key,
              membership);
          notifier->notify_new_room_events({{std::move(entry), event_id}},
                                           max_token);
        };
    rt.notifier.notify_user_joined_room =
        [&hs](const std::string& event_id, const std::string& room_id) {
          hs.get_notifier()->notify_user_joined_room(event_id, room_id);
        };
    rt.notifier.on_un_partial_stated_room =
        [&hs](const std::string& room_id, replication::tcp::Token token) {
          hs.get_notifier()->on_un_partial_stated_room(room_id, token);
        };
    rt.notifier.notify_replication = [&hs]() {
      hs.get_notifier()->notify_replication();
    };
    rt.notifier.add_replication_callback = [&hs](std::function<void()> cb) {
      hs.get_notifier()->add_replication_callback(std::move(cb));
    };
    rt.notifier.add_lock_released_callback =
        [&hs](std::function<void(const std::string&, const std::string&,
                                 const std::string&)> cb) {
          hs.get_notifier()->add_lock_released_callback(std::move(cb));
        };
    rt.notifier.notify_remote_server_up = [&hs](const std::string& server) {
      hs.get_notifier()->notify_remote_server_up(server);
    };
    rt.notifier.notify_new_server_joined =
        [&hs](const std::string& server, const std::string& room_id) {
          hs.get_notifier()->notify_new_server_joined(server, room_id);
        };
    rt.notifier.notify_lock_released =
        [&hs](const std::string& instance_name,
              const std::string& lock_name,
              const std::string& lock_key) {
          hs.get_notifier()->notify_lock_released(instance_name, lock_name,
                                                  lock_key);
        };

    // Хуки Presence.
    rt.presence.process_replication_rows =
        [&hs](std::string_view stream_name,
              std::string_view /*instance_name*/,
              replication::tcp::Token token,
              const std::vector<replication::tcp::ParsedStreamRow>& rows) {
          auto ph = hs.get_presence_handler();
          if (stream_name == replication::tcp::PresenceStream::NAME) {
            std::vector<replication::tcp::PresenceStreamRow> typed;
            typed.reserve(rows.size());
            for (const auto& r : rows) {
              if (const auto* pr =
                      std::get_if<replication::tcp::PresenceStreamRow>(&r)) {
                typed.push_back(*pr);
              }
            }
            ph->process_presence_replication_rows(typed, token);
          } else if (stream_name ==
                     replication::tcp::PresenceFederationStream::NAME) {
            std::vector<replication::tcp::PresenceFederationStreamRow> typed;
            typed.reserve(rows.size());
            for (const auto& r : rows) {
              if (const auto* pf = std::get_if<
                      replication::tcp::PresenceFederationStreamRow>(&r)) {
                typed.push_back(*pf);
              }
            }
            ph->process_presence_federation_replication_rows(typed);
          }
        };
    rt.presence.update_external_syncs_row =
        [&hs](const std::string& instance_id,
              const std::string& user_id,
              const std::optional<std::string>& device_id,
              bool is_syncing,
              std::int64_t last_sync_ms) {
          hs.get_presence_handler()->update_external_syncs_row(
              instance_id, user_id, device_id, is_syncing, last_sync_ms);
        };
    rt.presence.update_external_syncs_clear =
        [&hs](const std::string& instance_id) {
          hs.get_presence_handler()->update_external_syncs_clear(instance_id);
        };
    rt.presence.get_currently_syncing_users_for_replication = [&hs]() {
      std::vector<std::pair<std::string, std::optional<std::string>>> out;
      const auto syncing =
          hs.get_presence_handler()
              ->get_currently_syncing_users_for_replication();
      out.reserve(syncing.size());
      for (const auto& [uid, dev, _ts] : syncing) {
        out.emplace_back(uid, dev);
      }
      return out;
    };

    // Хуки Typing.
    rt.typing.process_replication_rows =
        [&hs](replication::tcp::Token token,
              const std::vector<replication::tcp::TypingStreamRow>& rows) {
          hs.get_typing_handler()->process_typing_replication_rows(token, rows);
        };

    // Хуки PusherPool.
    rt.pusher_pool.on_new_receipts =
        [&hs](const std::set<std::string>& user_ids) {
          types::StrCollection affected(user_ids.begin(), user_ids.end());
          hs.get_pusherpool()->on_new_receipts(affected);
        };
    rt.pusher_pool.stop_pusher = [&hs](const std::string& user_id,
                                       const std::string& app_id,
                                       const std::string& pushkey) {
      hs.get_pusherpool()->maybe_stop_pusher(app_id, pushkey, user_id);
    };
    rt.pusher_pool.process_pusher_change_by_id =
        [&hs](const std::string& app_id,
              const std::string& pushkey,
              const std::string& user_id) {
          (void)hs.get_pusherpool()->process_pusher_change_by_id(
              app_id, pushkey, user_id);
        };

    // Хуки FederationSender.
    rt.federation_sender.process_rows_for_federation =
        [&hs](const std::vector<replication::tcp::FederationStreamRow>& rows) {
          auto sender = hs.get_federation_sender();
          for (const auto& row : rows) {
            if (row.type == "k" && row.data.is_object() &&
                row.data.contains("edu") && row.data["edu"].is_object()) {
              const auto& edu = row.data["edu"];
              const std::string dest = edu.value("destination", "");
              const std::string edu_type = edu.value("edu_type", "");
              const auto content = edu.value("content", pcp::Json::object());
              if (!dest.empty() && !edu_type.empty()) {
                sender->build_and_send_edu(dest, edu_type, content);
              }
            } else if (row.type == "e" && row.data.is_object()) {
              const std::string dest = row.data.value("destination", "");
              const std::string edu_type = row.data.value("edu_type", "");
              const auto content =
                  row.data.value("content", pcp::Json::object());
              if (!dest.empty() && !edu_type.empty()) {
                sender->build_and_send_edu(dest, edu_type, content);
              }
            } else if (row.type == "d" && row.data.is_object() &&
                       row.data.contains("destination") &&
                       row.data["destination"].is_string()) {
              sender->send_device_messages(
                  {row.data["destination"].get<std::string>()},
                  /*immediate=*/true);
            }
          }
        };
    rt.federation_sender.send_device_messages =
        [&hs](const std::set<std::string>& hosts, bool immediate) {
          types::StrCollection dests(hosts.begin(), hosts.end());
          hs.get_federation_sender()->send_device_messages(dests, immediate);
        };
    rt.federation_sender.send_read_receipt =
        [&hs](const types::ReadReceipt& receipt) {
          hs.get_federation_sender()->send_read_receipt(receipt);
        };
    rt.federation_sender.federation_ack =
        [&hs](const std::string& instance_name, replication::tcp::Token token) {
          hs.get_federation_sender()->federation_ack(instance_name, token);
        };

    // Хуки ServerNotices.
    rt.server_notices.on_user_ip = [&hs](const std::string& user_id) {
      hs.get_server_notices_sender()->on_user_ip(user_id);
    };

    return rt;
  }
};

// ============================================================================
// Шаблон ленивой инициализации с проверкой циклических зависимостей
// (перевод _DEPENDENCY_CACHE и _building из synapse/server.py)
// ============================================================================

template <typename T, typename BuilderFn>
std::shared_ptr<T> HomeServer::get_or_build(std::string_view key,
                                            std::shared_ptr<T>& slot,
                                            BuilderFn&& builder) {
  std::lock_guard<std::recursive_mutex> lock(di_mutex_);
  if (slot) {
    return slot;
  }
  const std::string key_str(key);
  if (building_keys_.contains(key_str)) {
    throw std::runtime_error(
        "Circular dependency detected while building HomeServer component: " +
        key_str);
  }
  building_keys_.insert(key_str);
  struct Guard {
    std::unordered_set<std::string>& set;
    std::string k;
    ~Guard() { set.erase(k); }
  } guard{building_keys_, key_str};

  slot = builder();
  return slot;
}

// ============================================================================
// Конструкторы, деструктор и инициализация базовых полей HomeServer
// ============================================================================

HomeServer::HomeServer(std::shared_ptr<config::HomeServerConfig> config,
                       std::shared_ptr<util::Clock> clock)
    : config_(std::move(config)), clock_(std::move(clock)) {
  if (!config_) {
    throw std::invalid_argument("HomeServer requires non-null HomeServerConfig");
  }
  init_common();
}

HomeServer::HomeServer(std::shared_ptr<const config::HomeServerConfig> config,
                       std::shared_ptr<util::Clock> clock)
    : config_(std::move(config)), clock_(std::move(clock)) {
  if (!config_) {
    throw std::invalid_argument("HomeServer requires non-null HomeServerConfig");
  }
  init_common();
}

HomeServer::HomeServer(std::unique_ptr<config::HomeServerConfig> config,
                       std::shared_ptr<util::Clock> clock)
    : config_(std::shared_ptr<const config::HomeServerConfig>(
          std::move(config))),
      clock_(std::move(clock)) {
  if (!config_) {
    throw std::invalid_argument("HomeServer requires non-null HomeServerConfig");
  }
  init_common();
}

HomeServer::HomeServer(const config::HomeServerConfig& config,
                       std::shared_ptr<util::Clock> clock)
    : config_(std::shared_ptr<const config::HomeServerConfig>(
          &config, [](const config::HomeServerConfig*) {})),
      clock_(std::move(clock)) {
  init_common();
}

HomeServer::~HomeServer() {
  try {
    shutdown();
  } catch (...) {
    // Деструктор не должен выпускать исключения при аварийном завершении.
  }
}

void HomeServer::init_common() {
  if (!clock_) {
    clock_ = std::make_shared<util::SystemClock>();
  }
  hostname_ = config_->server.server_name;
  instance_name_ = config_->worker.instance_name.empty()
                       ? std::string(config::MAIN_PROCESS_INSTANCE_NAME)
                       : config_->worker.instance_name;
  instance_id_ =
      hostname_ + ":" + instance_name_ + ":" + util::random_string(8);
  adapters_ = std::make_unique<AdapterState>();
  if (config_->key.signing_key.empty()) {
    adapters_->fallback_signing_key =
        config::generate_signing_key("a_ephemeral");
  }
}

void HomeServer::ensure_adapters_locked() {
  if (!adapters_) {
    adapters_ = std::make_unique<AdapterState>();
  }
  if (!adapters_->event_context_main_store) {
    adapters_->event_context_main_store =
        std::make_shared<EventContextMainStoreAdapter>(get_datastore());
  }
  if (!adapters_->event_context_state_store) {
    adapters_->event_context_state_store =
        std::make_shared<EventContextStateStoreAdapter>(
            get_storage_controllers());
  }
  auto storage_fn = [this]() { return adapters_->event_context_storage(); };

  if (!adapters_->ratelimit_store) {
    adapters_->ratelimit_store =
        std::make_shared<handlers::AuthRatelimitStoreAdapter>(get_datastore());
  }
  if (!adapters_->event_auth_for_fed) {
    adapters_->event_auth_for_fed =
        std::make_shared<EventAuthForFederationAdapter>(*this);
  }
  if (!adapters_->event_creation_for_fed) {
    adapters_->event_creation_for_fed =
        std::make_shared<EventCreationForFederationAdapter>(*this);
  }
  if (!adapters_->room_member_for_fed) {
    adapters_->room_member_for_fed =
        std::make_shared<RoomMemberForFederationAdapter>(*this, storage_fn);
  }
  if (!adapters_->message_for_fed) {
    adapters_->message_for_fed =
        std::make_shared<MessageForFederationAdapter>(*this);
  }
  if (!adapters_->worker_locks_for_fed) {
    adapters_->worker_locks_for_fed =
        std::make_shared<WorkerLocksForFederationAdapter>(*this);
  }
  if (!adapters_->room_event_creation) {
    adapters_->room_event_creation =
        std::make_shared<RoomEventCreationAdapter>(*this, storage_fn);
  }
  if (!adapters_->room_event_auth) {
    adapters_->room_event_auth = std::make_shared<RoomEventAuthAdapter>(*this);
  }
  if (!adapters_->room_directory) {
    adapters_->room_directory = std::make_shared<RoomDirectoryAdapter>(*this);
  }
  if (!adapters_->room_relations) {
    adapters_->room_relations = std::make_shared<RoomRelationsAdapter>(*this);
  }
  if (!adapters_->room_federation_event) {
    adapters_->room_federation_event =
        std::make_shared<RoomFederationEventAdapter>(*this);
  }
  if (!adapters_->member_event_creation) {
    adapters_->member_event_creation =
        std::make_shared<MemberEventCreationAdapter>(*this, storage_fn);
  }
  if (!adapters_->member_event_auth) {
    adapters_->member_event_auth =
        std::make_shared<MemberEventAuthAdapter>(*this);
  }
  if (!adapters_->member_federation) {
    adapters_->member_federation =
        std::make_shared<MemberFederationAdapter>(*this);
  }
  if (!adapters_->member_directory) {
    adapters_->member_directory =
        std::make_shared<MemberDirectoryAdapter>(*this);
  }
  if (!adapters_->member_identity) {
    adapters_->member_identity = std::make_shared<MemberIdentityAdapter>(*this);
  }
  if (!adapters_->member_profile) {
    adapters_->member_profile = std::make_shared<MemberProfileAdapter>(*this);
  }
  if (!adapters_->member_account_data) {
    adapters_->member_account_data =
        std::make_shared<MemberAccountDataAdapter>(*this);
  }
  if (!adapters_->member_worker_lock) {
    adapters_->member_worker_lock =
        std::make_shared<MemberWorkerLockAdapter>(*this);
  }
  if (!adapters_->sync_presence) {
    adapters_->sync_presence = std::make_shared<SyncPresenceAdapter>(*this);
  }
  if (!adapters_->initial_sync_presence) {
    adapters_->initial_sync_presence =
        std::make_shared<InitialSyncPresenceAdapter>(*this);
  }
  if (!adapters_->sync_relations) {
    adapters_->sync_relations = std::make_shared<SyncRelationsAdapter>(*this);
  }
  if (!adapters_->sync_push_rules) {
    adapters_->sync_push_rules = std::make_shared<SyncPushRulesAdapter>(*this);
  }
  if (!adapters_->sync_device) {
    adapters_->sync_device = std::make_shared<SyncDeviceAdapter>(*this);
  }
  if (!adapters_->auth_device) {
    adapters_->auth_device = std::make_shared<AuthHandlerDeviceAdapter>(*this);
  }
  if (!adapters_->account_data_device) {
    adapters_->account_data_device =
        std::make_shared<AccountDataHandlerDeviceAdapter>(*this);
  }
  if (!adapters_->repl_cmd_http_adapter) {
    adapters_->repl_cmd_http_adapter =
        std::make_shared<ReplicationCommandHandlerHttpAdapter>(*this);
  }
  if (!adapters_->repl_data_http_adapter) {
    adapters_->repl_data_http_adapter =
        std::make_shared<ReplicationDataHandlerHttpAdapter>(*this);
  }
  if (!adapters_->fed_registry_http_adapter) {
    adapters_->fed_registry_http_adapter =
        std::make_shared<FederationRegistryHttpAdapter>(*this);
  }
  if (!adapters_->registration_http_adapter) {
    adapters_->registration_http_adapter =
        std::make_shared<RegistrationHttpAdapter>(*this);
  }
  if (!adapters_->deactivate_http_adapter) {
    adapters_->deactivate_http_adapter =
        std::make_shared<DeactivateAccountHttpAdapter>(*this);
  }
  if (!adapters_->typing_state_provider) {
    adapters_->typing_state_provider =
        std::make_shared<LazyTypingStateProvider>(*this);
  }
}

void HomeServer::ensure_datastores_initialized() {
  std::lock_guard<std::recursive_mutex> lock(di_mutex_);
  if (datastores_) {
    return;
  }
  storage::PrepareDatabaseOptions prepare_opts;
  prepare_opts.run_pre_upgrade_check = true;

  auto notify_repl = [this]() {
    if (notifier_) {
      notifier_->on_new_replication_data();
    } else if (replication_notifier_) {
      replication_notifier_->notify_replication();
    }
  };

  auto created = storage::DataStores::create(
      *config_, *clock_, prepare_opts, instance_id_, std::move(notify_repl));
  datastores_ = std::shared_ptr<storage::DataStores>(std::move(created));

  // Алиасирующие shared_ptr разделяют владение datastores_ для безопасного порядка разрушения.
  store_ = std::shared_ptr<storage::main::DataStore>(datastores_,
                                                     datastores_->main.get());
  storage_controllers_ =
      std::shared_ptr<storage::controllers::StorageControllers>(
          datastores_, datastores_->controllers.get());
  state_store_ = std::shared_ptr<storage::state::StateGroupStore>(
      datastores_, datastores_->state.get());
  if (datastores_->state_resolution_handler) {
    state_resolution_handler_ = datastores_->state_resolution_handler;
  }
}

void HomeServer::wire_cross_subsystem_hooks() {
  std::lock_guard<std::recursive_mutex> lock(di_mutex_);
  if (adapters_->cross_subsystem_hooks_wired) {
    return;
  }
  adapters_->cross_subsystem_hooks_wired = true;

  // 1. Связываем Notifier со всеми потребителями уведомлений (pushers, AS, федерация, модули).
  auto notifier = get_notifier();
  notifier->set_visibility_storage(get_visibility_storage());
  notifier->set_federation_client(get_federation_http_client());
  notifier->set_federation_sender(get_federation_sender());
  notifier->set_pusher_pool(get_pusherpool());
  notifier->set_appservice_handler(get_application_service_handler());
  {
    auto cbs = get_module_api_callbacks();
    notifier->set_third_party_rules(
        std::shared_ptr<module_api::ThirdPartyEventRulesModuleApiCallbacks>(
            cbs, &cbs->third_party_event_rules));
  }

  // 2. Связываем MessageHandler <-> EventCreationHandler, PaginationHandler, EventHandler.
  auto msg = get_message_handler();
  auto ev_create = get_event_creation_handler();
  auto pag = get_pagination_handler();
  auto ev_handler = get_event_handler();
  msg->set_pagination_handler(pag.get());
  msg->set_event_handler(ev_handler.get());
  ev_create->set_message_handler(msg.get());

  // 3. Связываем RoomCreationHandler с RoomMemberHandler, DirectoryHandler, EventCreation/EventAuth.
  auto room_creation = get_room_creation_handler();
  room_creation->set_room_member_handler(get_room_member_handler().get());
  room_creation->set_directory_handler(adapters_->room_directory.get());
  room_creation->set_event_creation_handler(
      adapters_->room_event_creation.get());
  room_creation->set_event_auth_handler(adapters_->room_event_auth.get());

  // 4. Регистрируем все встроенные UIAA-чекеры в AuthHandler (единожды).
  if (!adapters_->ui_auth_checkers_registered) {
    auto cbs = get_module_api_callbacks();
    handlers::UIAuthCheckersDependencies uia_deps;
    uia_deps.config = config_.get();
    uia_deps.clock = clock_.get();
    uia_deps.store = get_datastore();
    uia_deps.auth_handler = get_auth_handler();
    uia_deps.http_client = get_proxied_blocklisted_http_client();
    uia_deps.ratelimit_callbacks =
        std::shared_ptr<module_api::RatelimitModuleApiCallbacks>(
            cbs, &cbs->ratelimit);
    uia_deps.remote_threepid_check_cb =
        [this](const std::string& /*medium*/,
               const pcp::Json& threepid_creds) -> std::optional<pcp::Json> {
      if (!threepid_creds.is_object()) {
        return std::nullopt;
      }
      const std::string client_secret =
          threepid_creds.value("client_secret", "");
      const std::string sid = threepid_creds.value("sid", "");
      return get_identity_handler()->validate_threepid_session(client_secret,
                                                               sid);
    };
    handlers::UIAuthCheckers::create_all(std::move(uia_deps))
        .register_all(*get_auth_handler());
    adapters_->ui_auth_checkers_registered = true;
  }

  // 5. Подключаем AuthBlocking к ServerNoticesSender при включённых server notices.
  if (config_->servernotices.server_notices_mxid.has_value()) {
    get_auth_blocking()->set_server_notices_hook(
        [this](const std::string& user_id, std::string_view /*limit_type*/,
               const std::optional<std::string>& /*resource*/) {
          get_server_notices_sender()->on_user_ip(user_id);
        });
  }

  // 6. Регистрируем обработчик дельт состояния для StatsHandler, UserDirectoryHandler,
  // RoomForgetterHandler и PresenceHandler через Distributor и Notifier.
  if (!adapters_->distributor_signals_declared) {
    auto dist = get_distributor();
    if (!dist->has_signal("user_joined_room")) {
      dist->declare("user_joined_room");
    }
    if (!dist->has_signal("user_left_room")) {
      dist->declare("user_left_room");
    }
    if (!dist->has_signal("registered_user")) {
      dist->declare("registered_user");
    }
    if (!dist->has_signal("removed_user")) {
      dist->declare("removed_user");
    }
    adapters_->distributor_signals_declared = true;
  }

  // 7. При наличии replication streamer связываем ReplicationNotifier с поком стримера.
  if (config_->redis.redis_enabled || !config_->worker.instance_map.empty()) {
    auto streamer = get_replication_streamer();
    get_replication_notifier()->add_replication_callback(
        [weak_streamer = std::weak_ptr<replication::tcp::ReplicationStreamer>(
             streamer)]() {
          if (auto s = weak_streamer.lock()) {
            s->on_notifier_poke();
          }
        });
  }
}

// ============================================================================
// Жизненный цикл домашнего сервера: setup(), start_background_tasks(),
// start_listening(), shutdown()
// ============================================================================

void HomeServer::setup() {
  std::lock_guard<std::recursive_mutex> lock(di_mutex_);
  if (setup_done_.load(std::memory_order_acquire)) {
    return;
  }

  server_logger()->infof("Setting up HomeServer '%s' (instance='%s', id='%s')",
                         hostname_.c_str(), instance_name_.c_str(),
                         instance_id_.c_str());

  // 1. Хранилища и схема БД (включая prepare_database).
  ensure_datastores_initialized();
  ensure_adapters_locked();

  // 2. Криптография, утилиты, состояние, аутентификация и сериализация событий.
  (void)get_distributor();
  (void)get_macaroon_generator();
  (void)get_task_scheduler();
  (void)get_http_client_context_factory();
  (void)get_federation_tls_context_factory();
  (void)get_simple_http_client();
  (void)get_proxied_http_client();
  (void)get_proxied_blocklisted_http_client();
  (void)get_federation_http_client();
  (void)get_replication_client();
  (void)get_keyring();
  (void)get_state_resolution_handler();
  (void)get_state_handler();
  (void)get_visibility_storage();
  (void)get_module_api_callbacks();
  (void)get_auth_blocking();
  (void)get_filtering();
  (void)get_auth();
  (void)get_event_auth_handler();
  (void)get_event_builder_factory();
  (void)get_event_client_serializer();

  // 3. Ограничители частоты, уведомления и источники событий.
  (void)get_registration_ratelimiter();
  (void)get_profile_lookup_ratelimiter();
  (void)get_request_ratelimiter();
  (void)get_federation_ratelimiter();
  (void)get_join_rate_per_room_limiter();
  (void)get_presence_router();
  (void)get_event_sources();
  (void)get_notifier();

  // 4. Репликация и внешний кэш.
  (void)get_external_cache();
  (void)get_replication_streams();
  (void)get_replication_data_handler();
  (void)get_replication_command_handler();
  (void)get_replication_streamer();

  // 5. Федерация, медиа, сервисы приложений, push и системные уведомления.
  (void)get_federation_registry();
  (void)get_federation_transport_client();
  (void)get_federation_client();
  (void)get_federation_sender();
  (void)get_media_repository();
  if (config_->media.can_load_media_repo) {
    (void)get_media_repository_resource();
  }
  (void)get_application_service_api();
  (void)get_application_service_scheduler();
  (void)get_push_send_email_handler();
  (void)get_bulk_push_rule_evaluator();
  (void)get_pusherpool();
  (void)get_server_notices_manager();
  (void)get_server_notices_sender();

  // 6. Все обработчики бизнес-логики (pcp::handlers).
  (void)get_worker_locks_handler();
  (void)get_password_auth_provider();
  (void)get_macaroon_auth_handler();
  (void)get_account_validity_handler();
  (void)get_password_policy_handler();
  (void)get_auth_handler();
  (void)get_registration_handler();
  (void)get_deactivate_account_handler();
  (void)get_set_password_handler();
  (void)get_account_handler();

  (void)get_message_handler();
  (void)get_event_creation_handler();
  (void)get_event_handler();
  (void)get_pagination_handler();
  (void)get_delayed_events_handler();
  (void)get_event_stream_handler();

  (void)get_relations_handler();
  (void)get_search_handler();
  (void)get_thread_subscriptions_handler();
  (void)get_directory_handler();
  (void)get_identity_handler();
  (void)get_send_email_handler();
  (void)get_profile_handler();
  (void)get_account_data_handler();
  (void)get_push_rules_handler();

  (void)get_presence_handler();
  (void)get_typing_handler();
  (void)get_receipts_handler();
  (void)get_read_marker_handler();

  (void)get_device_handler();
  (void)get_device_message_handler();
  (void)get_e2e_keys_handler();
  (void)get_e2e_room_keys_handler();

  (void)get_room_policy_handler();
  (void)get_federation_event_handler();
  (void)get_federation_handler();
  (void)get_room_member_handler();
  (void)get_room_creation_handler();
  (void)get_room_shutdown_handler();
  (void)get_room_context_handler();
  (void)get_timestamp_lookup_handler();
  (void)get_room_forgetter_handler();

  (void)get_room_list_handler();
  (void)get_room_summary_handler();
  (void)get_user_directory_handler();

  (void)get_sync_handler();
  (void)get_initial_sync_handler();
  (void)get_sliding_sync_handler();

  (void)get_admin_handler();
  (void)get_application_service_handler();
  (void)get_reports_handler();
  (void)get_stats_handler();
  (void)get_server_announcements_handler();
  (void)get_matrixrtc_livekit_handler();

  (void)get_sso_handler();
  if (!config_->oidc.oidc_providers.empty()) {
    (void)get_oidc_handler();
  }
  if (config_->cas.cas_enabled) {
    (void)get_cas_handler();
  }
  if (config_->saml2.saml2_enabled) {
    (void)get_saml_handler();
  }
  if (config_->jwt.jwt_enabled) {
    (void)get_jwt_handler();
  }

  // 7. Сервер федерации, транспортный сервер, ModuleApi, метрики и REST-ресурсы.
  (void)get_federation_server();
  (void)get_federation_authenticator();
  (void)get_federation_transport_server();
  (void)get_module_api();
  (void)get_metrics_resource();
  (void)get_common_usage_metrics_manager();
  (void)get_replication_rest_resource();
  (void)get_client_rest_resource();

  // 8. Пост-связывание межподсистемных хуков, UIAA-чекеров и сигналов Distributor.
  wire_cross_subsystem_hooks();

  setup_done_.store(true, std::memory_order_release);
  server_logger()->info("HomeServer '{}' setup complete", hostname_);
}

void HomeServer::start_background_tasks() {
  if (!setup_done_.load(std::memory_order_acquire)) {
    setup();
  }
  bool expected = false;
  if (!background_tasks_started_.compare_exchange_strong(
          expected, true, std::memory_order_acq_rel)) {
    return;
  }

  server_logger()->info("Starting background tasks for HomeServer '{}'",
                        hostname_);

  // 1. Фоновые обновления схемы и данных БД.
  if (datastores_ && config_->worker.should_run_bg_updates()) {
    datastores_->start_background_updates();
  }

  // 2. Планировщик сервисов приложений (если этот процесс уведомляет AS).
  if (config_->worker.should_notify_appservices && appservice_scheduler_) {
    appservice_scheduler_->start();
  }

  // 3. Пул pushers (если этот процесс отвечает за доставку push).
  if (config_->worker.start_pushers && pusher_pool_) {
    pusher_pool_->start();
  }

  // 4. Репликация (подписка на Redis / запуск потоков, если включён Redis).
  if (config_->redis.redis_enabled && replication_command_handler_) {
    replication_command_handler_->start_replication();
  }

  // 5. Периодический сбор метрик использования (DAU / MAU).
  if (config_->metrics.enable_metrics && common_usage_metrics_manager_) {
    common_usage_metrics_manager_->setup();
  }

  // 6. Возобновление фонового выхода деактивированных пользователей из комнат.
  if (config_->worker.is_main_process() && deactivate_account_handler_) {
    deactivate_account_handler_->start_user_parting();
  }
}

void HomeServer::start_listening() {
  if (!setup_done_.load(std::memory_order_acquire)) {
    setup();
  }
  bool expected = false;
  if (!listening_started_.compare_exchange_strong(
          expected, true, std::memory_order_acq_rel)) {
    return;
  }

  // Собираем список слушателей: для воркера — worker_listeners, для main — server.listeners.
  std::vector<config::ListenerConfig> listener_configs;
  if (!config_->worker.is_main_process() &&
      !config_->worker.worker_listeners.empty()) {
    listener_configs.reserve(config_->worker.worker_listeners.size());
    for (const auto& wl : config_->worker.worker_listeners) {
      listener_configs.push_back(make_listener_config_from_worker(wl));
    }
  } else {
    listener_configs = config_->server.listeners;
  }

  // Добавляем выделенный listener метрик, если задан legacy metrics_port.
  if (config_->metrics.enable_metrics &&
      config_->metrics.metrics_port.has_value()) {
    config::TCPListenerConfig metrics_tcp;
    metrics_tcp.port = *config_->metrics.metrics_port;
    metrics_tcp.bind_addresses = {config_->metrics.metrics_bind_host};
    metrics_tcp.type = "metrics";
    metrics_tcp.tls = false;
    listener_configs.emplace_back(std::move(metrics_tcp));
  }

  const auto version_str = get_version_string();
  const auto max_upload =
      config_->media.max_upload_size > 0
          ? static_cast<std::size_t>(config_->media.max_upload_size)
          : static_cast<std::size_t>(config::DEFAULT_MAX_UPLOAD_SIZE);
  const auto module_resources = get_module_web_resources();

  for (const auto& listener_cfg : listener_configs) {
    const std::string& ltype = config::listener_type(listener_cfg);
    if (ltype == "manhole") {
      continue;
    }

    std::shared_ptr<http::HttpResource> root;
    if (ltype == "metrics") {
      root = std::make_shared<http::UnrecognizedRequestResource>();
      auto metrics_http =
          std::make_shared<MetricsHttpResource>(get_metrics_resource());
      mount_resource_at_path(root, "/_synapse/metrics", metrics_http);
      mount_resource_at_path(root, "/metrics", metrics_http);
    } else if (ltype == "http") {
      if (config_->server.web_client_location.has_value() &&
          !config_->server.web_client_location->empty()) {
        root = std::make_shared<http::RootOptionsRedirectResource>(
            *config_->server.web_client_location);
      } else {
        root = std::make_shared<http::OptionsResource>();
      }

      const auto& http_opts = config::listener_http_options(listener_cfg);
      std::unordered_set<std::string> resource_names;
      if (http_opts.has_value()) {
        for (const auto& res_cfg : http_opts->resources) {
          for (const auto& name : res_cfg.names) {
            resource_names.insert(name);
          }
        }
      }

      if (resource_names.contains("client") ||
          resource_names.contains("consent") ||
          resource_names.contains("openid")) {
        auto client_res = get_client_rest_resource();
        mount_resource_at_path(root, "/_matrix/client", client_res);
        mount_resource_at_path(root, "/_synapse/admin", client_res);
        mount_resource_at_path(root, "/_synapse/client", client_res);
        mount_resource_at_path(root, "/.well-known/matrix", client_res);
      }

      if (resource_names.contains("federation") ||
          resource_names.contains("keys") ||
          resource_names.contains("openid")) {
        auto fed_res = get_federation_transport_server();
        mount_resource_at_path(root, "/_matrix/federation", fed_res);
        mount_resource_at_path(root, "/_matrix/key", fed_res);
      }

      if ((resource_names.contains("media") ||
           resource_names.contains("client")) &&
          config_->media.can_load_media_repo) {
        auto media_res = get_media_repository_resource();
        mount_resource_at_path(root, "/_matrix/media", media_res);
        mount_resource_at_path(root, "/_matrix/client/v1/media", media_res);
      }

      if (resource_names.contains("replication")) {
        auto repl_res = get_replication_rest_resource();
        mount_resource_at_path(root, "/_synapse/replication", repl_res);
      }

      if (resource_names.contains("metrics")) {
        auto metrics_http =
            std::make_shared<MetricsHttpResource>(get_metrics_resource());
        mount_resource_at_path(root, "/_synapse/metrics", metrics_http);
      }

      if (resource_names.contains("health")) {
        auto health_res = std::make_shared<HealthHttpResource>();
        mount_resource_at_path(root, "/health", health_res);
      }

      if (resource_names.contains("static")) {
        const std::filesystem::path static_dir =
            config_->server.custom_template_directory.has_value()
                ? std::filesystem::path(
                      *config_->server.custom_template_directory)
                : std::filesystem::path("static");
        if (std::filesystem::exists(static_dir)) {
          mount_resource_at_path(
              root, "/_matrix/static",
              std::make_shared<http::StaticResource>(static_dir));
        }
      }

      // Монтируем зарегистрированные веб-ресурсы модулей на клиентские слушатели.
      if (resource_names.contains("client")) {
        for (const auto& [path, mod_res] : module_resources) {
          mount_resource_at_path(root, path, mod_res);
        }
      }
    } else {
      continue;
    }

    std::shared_ptr<crypto::ServerContextFactory> tls_factory;
    if (config::listener_is_tls(listener_cfg)) {
      tls_factory = get_server_tls_context_factory();
    }

    const std::string logger_name =
        "synapse.access.http." + config::listener_get_site_tag(listener_cfg);
    auto site = std::make_shared<http::SynapseSite>(
        listener_cfg,
        std::move(root),
        hostname_,
        version_str,
        max_upload,
        logger_name,
        std::move(tls_factory));
    site->start();

    std::lock_guard<std::mutex> llock(lifecycle_mutex_);
    listeners_.push_back(std::move(site));
  }

  server_logger()->infof("HomeServer '%s' started %zu listener(s)",
                         hostname_.c_str(), get_listeners().size());
}

void HomeServer::shutdown() {
  bool expected = false;
  if (!shutting_down_.compare_exchange_strong(
          expected, true, std::memory_order_acq_rel)) {
    return;
  }

  server_logger()->infof("Shutting down HomeServer '%s' (id='%s')...",
                         hostname_.c_str(), instance_id_.c_str());

  {
    std::lock_guard<std::mutex> llock(lifecycle_mutex_);
    shutdown_info_.shutdown_started = true;
  }

  // 1. Останавливаем все HTTP/TLS/UNIX-слушатели, прекращая приём новых запросов.
  std::vector<std::shared_ptr<http::SynapseSite>> sites_to_stop;
  {
    std::lock_guard<std::mutex> llock(lifecycle_mutex_);
    sites_to_stop = std::move(listeners_);
    listeners_.clear();
  }
  for (auto& site : sites_to_stop) {
    if (!site) {
      continue;
    }
    try {
      site->stop();
      std::lock_guard<std::mutex> llock(lifecycle_mutex_);
      ++shutdown_info_.listeners_stopped;
    } catch (const std::exception& e) {
      server_logger()->error("Error stopping HTTP listener: {}", e.what());
    }
  }

  // 1b. Неблокирующе сигнализируем фоновым циклам об остановке ДО clock_->shutdown(),
  // чтобы проснувшиеся из sleep() потоки немедленно завершались без обращений к БД.
  if (room_forgetter_handler_) {
    try {
      room_forgetter_handler_->request_stop();
    } catch (const std::exception& e) {
      server_logger()->error("Error signalling RoomForgetterHandler stop: {}",
                             e.what());
    }
  }

  // 2. Запускаем пользовательские и подсистемные асинхронные, затем синхронные
  // shutdown-обработчики в порядке LIFO (как в Synapse reactor shutdown hooks).
  std::vector<std::function<void()>> async_hooks;
  std::vector<std::function<void()>> sync_hooks;
  {
    std::lock_guard<std::mutex> llock(lifecycle_mutex_);
    async_hooks = std::move(async_shutdown_handlers_);
    sync_hooks = std::move(sync_shutdown_handlers_);
    async_shutdown_handlers_.clear();
    sync_shutdown_handlers_.clear();
  }

  for (auto it = async_hooks.rbegin(); it != async_hooks.rend(); ++it) {
    if (*it) {
      try {
        (*it)();
        std::lock_guard<std::mutex> llock(lifecycle_mutex_);
        ++shutdown_info_.async_handlers_executed;
      } catch (const std::exception& e) {
        server_logger()->error("Error in async shutdown handler: {}", e.what());
      }
    }
  }
  for (auto it = sync_hooks.rbegin(); it != sync_hooks.rend(); ++it) {
    if (*it) {
      try {
        (*it)();
        std::lock_guard<std::mutex> llock(lifecycle_mutex_);
        ++shutdown_info_.sync_handlers_executed;
      } catch (const std::exception& e) {
        server_logger()->error("Error in sync shutdown handler: {}", e.what());
      }
    }
  }

  // 2b. Останавливаем часы (SystemClock / TestClock) после shutdown hooks и до
  // ожидания фоновых процессов (synapse/server.py:534), чтобы разбудить потоки,
  // ожидающие в clock_->sleep() (например, RoomForgetterHandler).
  if (clock_) {
    try {
      clock_->shutdown();
    } catch (const std::exception& e) {
      server_logger()->error("Error shutting down Clock: {}", e.what());
    }
  }

  // 3. Дожидаемся завершения запущенных фоновых процессов.
  std::vector<std::future<void>> pending_futures;
  {
    std::lock_guard<std::mutex> llock(lifecycle_mutex_);
    pending_futures = std::move(background_futures_);
    background_futures_.clear();
  }
  for (auto& fut : pending_futures) {
    if (fut.valid()) {
      try {
        fut.wait();
      } catch (...) {
      }
    }
  }

  // 4. Останавливаем подсистемы и обработчики в обратном порядке зависимостей.
  auto safe_call = [](std::string_view name, auto&& fn) {
    try {
      fn();
    } catch (const std::exception& e) {
      server_logger()->error("Error shutting down {}: {}", name, e.what());
    }
  };

  if (common_usage_metrics_manager_) {
    safe_call("CommonUsageMetricsManager",
              [&]() { common_usage_metrics_manager_->stop(); });
  }
  if (sso_handler_) {
    safe_call("SsoHandler", [&]() { sso_handler_->shutdown(); });
  }
  if (saml_handler_) {
    safe_call("SamlHandler", [&]() { saml_handler_->shutdown(); });
  }
  if (application_service_handler_) {
    safe_call("ApplicationServicesHandler",
              [&]() { application_service_handler_->shutdown(); });
  }
  if (appservice_scheduler_) {
    safe_call("ApplicationServiceScheduler",
              [&]() { appservice_scheduler_->shutdown(); });
  }
  if (pusher_pool_) {
    safe_call("PusherPool", [&]() { pusher_pool_->stop_all(); });
  }
  if (media_repository_) {
    safe_call("MediaRepository", [&]() { media_repository_->shutdown(); });
  }
  if (delayed_events_handler_) {
    safe_call("DelayedEventsHandler",
              [&]() { delayed_events_handler_->shutdown(); });
  }
  if (pagination_handler_) {
    safe_call("PaginationHandler", [&]() { pagination_handler_->shutdown(); });
  }
  if (event_creation_handler_) {
    safe_call("EventCreationHandler",
              [&]() { event_creation_handler_->shutdown(); });
  }
  if (message_handler_) {
    safe_call("MessageHandler", [&]() { message_handler_->shutdown(); });
  }
  if (room_forgetter_handler_) {
    safe_call("RoomForgetterHandler",
              [&]() { room_forgetter_handler_->shutdown(); });
  }
  if (device_handler_) {
    safe_call("DeviceHandler", [&]() { device_handler_->shutdown(); });
  }
  if (device_message_handler_) {
    safe_call("DeviceMessageHandler",
              [&]() { device_message_handler_->shutdown(); });
  }
  if (deactivate_account_handler_) {
    safe_call("DeactivateAccountHandler",
              [&]() { deactivate_account_handler_->shutdown(); });
  }
  if (federation_handler_) {
    safe_call("FederationHandler", [&]() { federation_handler_->shutdown(); });
  }
  if (federation_event_handler_) {
    safe_call("FederationEventHandler",
              [&]() { federation_event_handler_->shutdown(); });
  }
  if (sso_handler_) {
    safe_call("SsoHandler", [&]() { sso_handler_->shutdown(); });
  }
  if (saml_handler_) {
    safe_call("SamlHandler", [&]() { saml_handler_->shutdown(); });
  }
  if (federation_handler_) {
    safe_call("FederationHandler", [&]() { federation_handler_->shutdown(); });
  }
  if (federation_event_handler_) {
    safe_call("FederationEventHandler",
              [&]() { federation_event_handler_->shutdown(); });
  }
  if (federation_sender_) {
    safe_call("FederationSender", [&]() { federation_sender_->shutdown(); });
  }
  if (federation_transport_client_) {
    safe_call("TransportLayerClient",
              [&]() { federation_transport_client_->shutdown(); });
  }
  if (presence_handler_) {
    safe_call("PresenceHandler", [&]() { presence_handler_->shutdown(); });
  }
  if (typing_handler_) {
    safe_call("TypingHandler", [&]() { typing_handler_->shutdown(); });
  }
  if (receipts_handler_) {
    safe_call("ReceiptsHandler", [&]() { receipts_handler_->shutdown(); });
  }
  if (profile_handler_) {
    safe_call("ProfileHandler", [&]() { profile_handler_->shutdown(); });
  }
  if (device_message_handler_) {
    safe_call("DeviceMessageHandler",
              [&]() { device_message_handler_->shutdown(); });
  }
  if (device_handler_) {
    safe_call("DeviceHandler", [&]() { device_handler_->shutdown(); });
  }
  if (e2e_keys_handler_) {
    safe_call("E2eKeysHandler", [&]() { e2e_keys_handler_->shutdown(); });
  }
  if (deactivate_account_handler_) {
    safe_call("DeactivateAccountHandler",
              [&]() { deactivate_account_handler_->shutdown(); });
  }
  if (account_validity_handler_) {
    safe_call("AccountValidityHandler",
              [&]() { account_validity_handler_->shutdown(); });
  }
  if (auth_handler_) {
    safe_call("AuthHandler", [&]() { auth_handler_->shutdown(); });
  }
  if (worker_locks_handler_) {
    safe_call("WorkerLocksHandler",
              [&]() { worker_locks_handler_->shutdown(); });
  }
  if (replication_streamer_) {
    safe_call("ReplicationStreamer",
              [&]() { replication_streamer_->stop(); });
  }
  if (replication_command_handler_) {
    safe_call("ReplicationCommandHandler",
              [&]() { replication_command_handler_->shutdown(); });
  }
  if (notifier_) {
    safe_call("Notifier", [&]() { notifier_->shutdown(); });
  }
  if (task_scheduler_) {
    safe_call("TaskScheduler", [&]() { task_scheduler_->shutdown(); });
  }
  if (distributor_) {
    safe_call("Distributor", [&]() { distributor_->wait_all(); });
  }
  if (keyring_) {
    safe_call("Keyring", [&]() { keyring_->shutdown(); });
  }
  if (federation_http_client_) {
    safe_call("MatrixFederationHttpClient",
              [&]() { federation_http_client_->shutdown(); });
  }

  // 5. Очищаем глобальные хуки метрик для данного инстанса (LaterGauge и кэши).
  safe_call("LaterGauge cleanup", [&]() {
    metrics::LaterGauge::cleanup_all_for_homeserver_instance_id(instance_id_);
  });
  safe_call("CacheMetricRegistry cleanup", [&]() {
    if (auto reg = util::caches::cache_metric_registry()) {
      reg->unregister_hooks_for_homeserver(hostname_);
    }
  });

  // 5b. Дожидаемся фоновых задач контроллеров сохранения и оставшихся futures.
  if (storage_controllers_) {
    safe_call("StorageControllers",
              [&]() { storage_controllers_->shutdown(); });
  }
  {
    std::vector<std::future<void>> remaining_futures;
    {
      std::lock_guard<std::mutex> lock(lifecycle_mutex_);
      remaining_futures.swap(background_futures_);
    }
    for (auto& fut : remaining_futures) {
      if (fut.valid()) {
        try {
          fut.wait();
        } catch (const std::exception&) {
        }
      }
    }
  }

  // 6. Закрываем контроллеры и пулы соединений БД последними.
  if (datastores_) {
    safe_call("DataStores", [&]() { datastores_->shutdown(); });
  }

  {
    std::lock_guard<std::mutex> llock(lifecycle_mutex_);
    shutdown_info_.shutdown_completed = true;
  }
  shutdown_completed_.store(true, std::memory_order_release);
  server_logger()->info("HomeServer '{}' shutdown complete", hostname_);
}

// ============================================================================
// Базовая идентификация, конфигурация и принадлежность домену
// ============================================================================

const config::HomeServerConfig& HomeServer::get_config() const noexcept {
  return *config_;
}

util::Clock& HomeServer::get_clock() const noexcept {
  return *clock_;
}

const config::SigningKey& HomeServer::get_signing_key() const noexcept {
  if (!config_->key.signing_key.empty()) {
    return config_->key.signing_key.front();
  }
  return *adapters_->fallback_signing_key;
}

std::string HomeServer::get_version_string() const {
  return pcp::get_version_string();
}

bool HomeServer::is_mine(const types::UserID& user) const noexcept {
  return user.domain == hostname_;
}

bool HomeServer::is_mine_id(std::string_view entity_id) const noexcept {
  const auto colon = entity_id.find(':');
  if (colon == std::string_view::npos || colon + 1 >= entity_id.size()) {
    return false;
  }
  return entity_id.substr(colon + 1) == hostname_;
}

bool HomeServer::is_mine_server_name(
    std::string_view server_name) const noexcept {
  return server_name == hostname_;
}

bool HomeServer::should_send_federation() const noexcept {
  return config_->worker.send_federation &&
         config_->worker.federation_shard_config.should_handle(instance_name_,
                                                               instance_name_);
}

// ============================================================================
// Геттеры хранилищ, состояния, криптографии, событий и уведомлений
// ============================================================================

std::shared_ptr<storage::DataStores> HomeServer::get_datastores() {
  ensure_datastores_initialized();
  return datastores_;
}

std::shared_ptr<storage::main::DataStore> HomeServer::get_datastore() {
  ensure_datastores_initialized();
  return store_;
}

std::shared_ptr<storage::controllers::StorageControllers>
HomeServer::get_storage_controllers() {
  ensure_datastores_initialized();
  return storage_controllers_;
}

std::shared_ptr<storage::state::StateGroupStore> HomeServer::get_state_store() {
  ensure_datastores_initialized();
  return state_store_;
}

std::shared_ptr<crypto::Keyring> HomeServer::get_keyring() {
  return get_or_build("keyring", keyring_, [this]() {
    auto store = get_datastore();
    if (!adapters_->federation_key_http_client) {
      adapters_->federation_key_http_client =
          std::make_shared<FederationKeyHttpClientAdapter>(
              get_federation_http_client());
    }
    return std::make_shared<crypto::Keyring>(
        *config_,
        *clock_,
        store->keys,
        adapters_->federation_key_http_client);
  });
}

std::shared_ptr<ReplicationNotifier> HomeServer::get_replication_notifier() {
  return get_or_build("replication_notifier", replication_notifier_, []() {
    return std::make_shared<ReplicationNotifier>();
  });
}

std::shared_ptr<streams::EventSources> HomeServer::get_event_sources() {
  return get_or_build("event_sources", event_sources_, [this]() {
    ensure_adapters_locked();
    streams::EventSourcesOptions opts;
    opts.store = get_datastore();
    opts.instance_name = instance_name_;
    opts.server_name = hostname_;
    opts.clock = clock_.get();
    opts.presence_router = get_presence_router();
    opts.presence_states_lookup =
        [this](const std::vector<std::string>& user_ids) {
          return get_presence_handler()->current_state_for_users(user_ids);
        };
    opts.typing_provider = adapters_->typing_state_provider;
    return std::make_shared<streams::EventSources>(std::move(opts));
  });
}

std::shared_ptr<VisibilityStorage> HomeServer::get_visibility_storage() {
  return get_or_build("visibility_storage", visibility_storage_, [this]() {
    return handlers::detail::make_datastore_visibility_storage(
        get_datastore(), get_storage_controllers(), clock_.get());
  });
}

std::shared_ptr<Notifier> HomeServer::get_notifier() {
  return get_or_build("notifier", notifier_, [this]() {
    NotifierDependencies deps;
    deps.server_name = hostname_;
    deps.homeserver_instance_id = instance_id_;
    deps.store = get_datastore();
    deps.storage_controllers = get_storage_controllers();
    deps.event_sources = get_event_sources();
    deps.replication_notifier = get_replication_notifier();
    deps.clock = clock_;
    deps.visibility_storage = get_visibility_storage();
    deps.enable_expiry_loop = true;
    return std::make_shared<Notifier>(std::move(deps));
  });
}

std::shared_ptr<state::StateResolutionHandler>
HomeServer::get_state_resolution_handler() {
  ensure_datastores_initialized();
  return get_or_build(
      "state_resolution_handler", state_resolution_handler_, [this]() {
        return std::make_shared<state::StateResolutionHandler>(hostname_,
                                                               *clock_);
      });
}

std::shared_ptr<state::StateHandler> HomeServer::get_state_handler() {
  return get_or_build("state_handler", state_handler_, [this]() {
    ensure_datastores_initialized();
    ensure_adapters_locked();
    state::StateHandlerConfig cfg;
    cfg.server_name = hostname_;
    cfg.instance_name = instance_name_;
    cfg.clock = clock_.get();
    cfg.main_store = storage_controllers_->main;
    cfg.state_storage_controller = storage_controllers_->state;
    cfg.state_deletion_store = datastores_->state_deletion;
    cfg.state_resolution_handler = get_state_resolution_handler();
    cfg.events_shard_config = config_->worker.events_shard_config;
    cfg.is_mine_id = [this](std::string_view uid) { return is_mine_id(uid); };
    if (!config_->worker.is_main_process() ||
        config_->worker.events_shard_config.instances.size() > 1) {
      auto repl_rt = adapters_->make_http_repl_runtime(*this);
      auto update_client =
          replication::http::ReplicationUpdateCurrentStateRestServlet::
              make_client(std::move(repl_rt));
      cfg.update_current_state_client =
          [update_client = std::move(update_client)](
              const std::string& target_instance, const std::string& room_id) {
            (void)update_client(room_id, target_instance);
          };
    }
    return std::make_shared<state::StateHandler>(std::move(cfg));
  });
}

std::shared_ptr<api::BaseAuth> HomeServer::get_auth() {
  return get_or_build("auth", auth_, [this]() -> std::shared_ptr<api::BaseAuth> {
    if (!adapters_->auth_store) {
      adapters_->auth_store = std::make_shared<DataStoreAuthStoreAdapter>(
          get_datastore(), get_storage_controllers());
    }
    api::BaseAuthConfig base_cfg;
    base_cfg.track_appservice_user_ips =
        config_->appservice.track_appservice_user_ips;
    base_cfg.track_puppeted_user_ips = config_->api.track_puppeted_user_ips;
    base_cfg.force_tracing_for_users.insert(
        config_->tracing.force_tracing_for_users.begin(),
        config_->tracing.force_tracing_for_users.end());

    if (config_->mas.enabled) {
      if (!adapters_->mas_http_client) {
        adapters_->mas_http_client =
            std::make_shared<SimpleHttpMasClientAdapter>(
                get_simple_http_client());
      }
      api::MasConfig mas_cfg;
      mas_cfg.endpoint = config_->mas.endpoint;
      mas_cfg.shared_secret =
          config_->mas.has_secret() ? config_->mas.secret() : std::string{};
      mas_cfg.force_http2 = config_->mas.force_http2;
      return std::make_shared<api::MasAuth>(
          adapters_->auth_store.get(),
          *clock_,
          hostname_,
          std::move(mas_cfg),
          adapters_->mas_http_client.get(),
          std::move(base_cfg));
    }

    auto account_validity = get_account_validity_handler();
    auto macaroon_auth = get_macaroon_auth_handler();
    return std::make_shared<api::InternalAuth>(
        adapters_->auth_store.get(),
        *clock_,
        account_validity.get(),
        macaroon_auth.get(),
        std::move(base_cfg));
  });
}

std::shared_ptr<api::AuthBlocking> HomeServer::get_auth_blocking() {
  return get_or_build("auth_blocking", auth_blocking_, [this]() {
    if (!adapters_->auth_blocking_store) {
      adapters_->auth_blocking_store =
          std::make_shared<DataStoreAuthBlockingStoreAdapter>(get_datastore());
    }
    api::AuthBlockingConfig cfg;
    cfg.server_notices_mxid = config_->servernotices.server_notices_mxid;
    cfg.hs_disabled = config_->server.hs_disabled;
    if (!config_->server.hs_disabled_message.empty()) {
      cfg.hs_disabled_message = config_->server.hs_disabled_message;
    }
    cfg.admin_contact = config_->server.admin_contact;
    cfg.max_mau_value = config_->server.max_mau_value;
    cfg.limit_usage_by_mau = config_->server.limit_usage_by_mau;
    for (const auto& entry : config_->server.mau_limits_reserved_threepids) {
      if (entry.is_object() && entry.contains("medium") &&
          entry.contains("address") && entry["medium"].is_string() &&
          entry["address"].is_string()) {
        cfg.mau_limits_reserved_threepids.push_back(
            pcp::api::ReservedThreepid{entry["medium"].get<std::string>(),
                                       entry["address"].get<std::string>()});
      }
    }
    cfg.track_appservice_user_ips = config_->appservice.track_appservice_user_ips;
    cfg.server_name = hostname_;
    cfg.is_mine_server_name = [this](std::string_view name) {
      return is_mine_server_name(name);
    };
    return std::make_shared<api::AuthBlocking>(
        adapters_->auth_blocking_store.get(), std::move(cfg));
  });
}

std::shared_ptr<api::Filtering> HomeServer::get_filtering() {
  return get_or_build("filtering", filtering_, [this]() {
    if (!adapters_->filtering_store) {
      adapters_->filtering_store =
          std::make_shared<DataStoreFilteringStoreAdapter>(get_datastore());
    }
    api::FilteringOptions opts;
    opts.msc3773_enabled = config_->experimental.msc3773_enabled;
    opts.msc3874_enabled = config_->experimental.msc3874_enabled;
    opts.include_profile_updates_in_sync =
        config_->server.include_profile_updates_in_sync;
    return std::make_shared<api::Filtering>(adapters_->filtering_store.get(),
                                            opts);
  });
}

std::shared_ptr<util::Distributor> HomeServer::get_distributor() {
  return get_or_build("distributor", distributor_, [this]() {
    return std::make_shared<util::Distributor>(hostname_,
                                               /*async_dispatch=*/true);
  });
}

std::shared_ptr<util::MacaroonGenerator> HomeServer::get_macaroon_generator() {
  return get_or_build("macaroon_generator", macaroon_generator_, [this]() {
    std::vector<std::uint8_t> secret = config_->key.macaroon_secret_key;
    if (secret.empty()) {
      const auto& sk = get_signing_key();
      secret.assign(sk.seed.begin(), sk.seed.end());
    }
    return std::make_shared<util::MacaroonGenerator>(*clock_, hostname_,
                                                     std::move(secret));
  });
}

std::shared_ptr<util::TaskScheduler> HomeServer::get_task_scheduler() {
  return get_or_build("task_scheduler", task_scheduler_, [this]() {
    auto store = get_datastore();
    util::TaskSchedulerConfig cfg;
    cfg.server_name = hostname_;
    cfg.instance_id = instance_name_;
    cfg.max_concurrent_tasks =
        config_->task_scheduler.max_concurrent_tasks > 0
            ? static_cast<std::size_t>(
                  config_->task_scheduler.max_concurrent_tasks)
            : util::TaskScheduler::DEFAULT_MAX_CONCURRENT_RUNNING_TASKS;
    cfg.run_background_tasks = config_->worker.run_background_tasks;
    cfg.auto_start_loops = config_->worker.run_background_tasks;

    util::TaskSchedulerReplicationHooks repl_hooks;
    repl_hooks.send_new_active_task = [this](const std::string& task_id) {
      if (replication_command_handler_) {
        replication_command_handler_->send_new_active_task(task_id);
      }
    };
    repl_hooks.send_cancel_task = [this](const std::string& task_id) {
      if (replication_command_handler_) {
        replication_command_handler_->send_cancel_task(task_id);
      }
    };
    return std::make_shared<util::TaskScheduler>(
        *clock_, *store->task_scheduler, std::move(cfg), std::move(repl_hooks));
  });
}

std::shared_ptr<events::EventBuilderFactory>
HomeServer::get_event_builder_factory() {
  return get_or_build(
      "event_builder_factory", event_builder_factory_, [this]() {
        if (!adapters_->event_builder_store) {
          adapters_->event_builder_store =
              std::make_shared<DataStoreEventBuilderStoreAdapter>(
                  get_datastore());
        }
        if (!adapters_->event_builder_state) {
          adapters_->event_builder_state =
              std::make_shared<StateHandlerEventBuilderAdapter>(
                  get_state_handler());
        }
        auto event_auth = get_event_auth_handler();
        return std::make_shared<events::EventBuilderFactory>(
            clock_.get(),
            hostname_,
            crypto::SigningKey::from_config(get_signing_key()),
            adapters_->event_builder_store.get(),
            adapters_->event_builder_state.get(),
            event_auth.get());
      });
}

std::shared_ptr<events::EventClientSerializer>
HomeServer::get_event_client_serializer() {
  return get_or_build(
      "event_client_serializer", event_client_serializer_, [this]() {
        if (!adapters_->event_serializer_store) {
          adapters_->event_serializer_store =
              std::make_shared<DataStoreEventSerializerStoreAdapter>(
                  get_datastore());
        }
        if (!adapters_->event_serializer_auth) {
          adapters_->event_serializer_auth =
              std::make_shared<BaseAuthEventSerializerAdapter>(get_auth());
        }
        return std::make_shared<events::EventClientSerializer>(
            adapters_->event_serializer_store.get(),
            adapters_->event_serializer_auth.get(),
            *config_,
            clock_.get());
      });
}

// ============================================================================
// Исходящие HTTP-клиенты, фабрики TLS и ограничители частоты запросов
// ============================================================================

std::shared_ptr<crypto::RegularPolicyForHTTPS>
HomeServer::get_http_client_context_factory() {
  return get_or_build(
      "http_client_tls_factory", http_client_tls_factory_, [this]() {
        return std::make_shared<crypto::RegularPolicyForHTTPS>(
            config_->tls.use_insecure_ssl_client_just_for_testing_do_not_use);
      });
}

std::shared_ptr<crypto::FederationPolicyForHTTPS>
HomeServer::get_federation_tls_context_factory() {
  return get_or_build(
      "federation_tls_factory", federation_tls_factory_, [this]() {
        return std::make_shared<crypto::FederationPolicyForHTTPS>(*config_);
      });
}

std::shared_ptr<crypto::ServerContextFactory>
HomeServer::get_server_tls_context_factory() {
  return get_or_build("server_tls_factory", server_tls_factory_, [this]() {
    return std::make_shared<crypto::ServerContextFactory>(*config_);
  });
}

std::shared_ptr<http::SimpleHttpClient> HomeServer::get_http_client() {
  return get_simple_http_client();
}

std::shared_ptr<http::SimpleHttpClient> HomeServer::get_simple_http_client() {
  return get_or_build("simple_http_client", simple_http_client_, [this]() {
    return std::make_shared<http::SimpleHttpClient>(
        *config_,
        *clock_,
        /*ip_allowlist=*/std::nullopt,
        /*ip_blocklist=*/std::nullopt,
        /*use_proxy=*/false,
        get_http_client_context_factory());
  });
}

std::shared_ptr<http::SimpleHttpClient> HomeServer::get_proxied_http_client() {
  return get_or_build("proxied_http_client", proxied_http_client_, [this]() {
    return std::make_shared<http::SimpleHttpClient>(
        *config_,
        *clock_,
        /*ip_allowlist=*/std::nullopt,
        /*ip_blocklist=*/std::nullopt,
        /*use_proxy=*/true,
        get_http_client_context_factory());
  });
}

std::shared_ptr<http::SimpleHttpClient>
HomeServer::get_proxied_blocklisted_http_client() {
  return get_or_build(
      "proxied_blocklisted_http_client",
      proxied_blocklisted_http_client_,
      [this]() {
        return std::make_shared<http::SimpleHttpClient>(
            *config_,
            *clock_,
            config_->server.ip_range_allowlist,
            config_->server.ip_range_blocklist,
            /*use_proxy=*/true,
            get_http_client_context_factory());
      });
}

std::shared_ptr<http::MatrixFederationHttpClient>
HomeServer::get_federation_http_client() {
  return get_or_build(
      "federation_http_client", federation_http_client_, [this]() {
        auto store = get_datastore();
        http::MatrixFederationHttpClient::Options opts;
        opts.config = config_.get();
        opts.clock = clock_.get();
        opts.store = store->transactions.get();
        opts.signing_key = crypto::SigningKey::from_config(get_signing_key());
        opts.tls_client_options_factory = get_federation_tls_context_factory();
        opts.on_notify_remote_server_up = [this](const std::string& server) {
          if (notifier_) {
            notifier_->notify_remote_server_up(server);
          }
        };
        opts.on_replication_remote_server_up =
            [this](const std::string& server) {
              if (replication_command_handler_) {
                replication_command_handler_->send_remote_server_up(server);
              }
            };
        opts.background_runner = [this](std::string desc,
                                        std::function<void()> fn) {
          run_as_background_process(std::move(desc), std::move(fn));
        };
        return std::make_shared<http::MatrixFederationHttpClient>(
            std::move(opts));
      });
}

std::shared_ptr<http::ReplicationClient> HomeServer::get_replication_client() {
  return get_or_build("replication_client", replication_client_, [this]() {
    return std::make_shared<http::ReplicationClient>(
        *config_, *clock_, get_http_client_context_factory());
  });
}

std::shared_ptr<api::Ratelimiter> HomeServer::get_registration_ratelimiter() {
  return get_or_build(
      "registration_ratelimiter", registration_ratelimiter_, [this]() {
        ensure_adapters_locked();
        auto cbs = get_module_api_callbacks();
        return std::make_shared<api::Ratelimiter>(
            adapters_->ratelimit_store.get(),
            *clock_,
            config_->ratelimiting.rc_registration,
            &cbs->ratelimit);
      });
}

std::shared_ptr<api::Ratelimiter> HomeServer::get_profile_lookup_ratelimiter() {
  return get_or_build(
      "profile_lookup_ratelimiter", profile_lookup_ratelimiter_, [this]() {
        ensure_adapters_locked();
        auto cbs = get_module_api_callbacks();
        return std::make_shared<api::Ratelimiter>(
            adapters_->ratelimit_store.get(),
            *clock_,
            config_->ratelimiting.rc_profile,
            &cbs->ratelimit);
      });
}

std::shared_ptr<api::RequestRatelimiter> HomeServer::get_request_ratelimiter() {
  return get_or_build("request_ratelimiter", request_ratelimiter_, [this]() {
    ensure_adapters_locked();
    return std::make_shared<api::RequestRatelimiter>(
        adapters_->ratelimit_store.get(),
        *clock_,
        config_->ratelimiting.rc_message,
        config_->ratelimiting.rc_admin_redaction);
  });
}

std::shared_ptr<util::FederationRateLimiter>
HomeServer::get_federation_ratelimiter() {
  return get_or_build(
      "federation_ratelimiter", federation_ratelimiter_, [this]() {
        util::FederationRateLimitConfig rl_cfg;
        rl_cfg.window_size = config_->ratelimiting.rc_federation.window_size;
        rl_cfg.sleep_limit =
            static_cast<std::size_t>(config_->ratelimiting.rc_federation.sleep_limit);
        rl_cfg.sleep_delay = config_->ratelimiting.rc_federation.sleep_delay;
        rl_cfg.reject_limit =
            static_cast<std::size_t>(config_->ratelimiting.rc_federation.reject_limit);
        rl_cfg.concurrent =
            static_cast<std::size_t>(config_->ratelimiting.rc_federation.concurrent);
        return std::make_shared<util::FederationRateLimiter>(
            hostname_, *clock_, rl_cfg, std::string("federation"));
      });
}

std::shared_ptr<api::Ratelimiter> HomeServer::get_join_rate_per_room_limiter() {
  return get_or_build(
      "join_rate_per_room_limiter", join_rate_per_room_limiter_, [this]() {
        ensure_adapters_locked();
        auto cbs = get_module_api_callbacks();
        return std::make_shared<api::Ratelimiter>(
            adapters_->ratelimit_store.get(),
            *clock_,
            config_->ratelimiting.rc_joins_per_room,
            &cbs->ratelimit);
      });
}

// ============================================================================
// Федерация (транспорт, клиент, реестр, сервер, отправитель, аутентификатор)
// ============================================================================

std::shared_ptr<federation::TransportLayerClient>
HomeServer::get_federation_transport_client() {
  return get_or_build(
      "federation_transport_client", federation_transport_client_, [this]() {
        auto http_client = get_federation_http_client();
        return std::make_shared<federation::TransportLayerClient>(
            *http_client, [this](std::string_view name) {
              return is_mine_server_name(name);
            });
      });
}

std::shared_ptr<federation::FederationClient>
HomeServer::get_federation_client() {
  return get_or_build("federation_client", federation_client_, [this]() {
    if (!adapters_->federation_spam_checker) {
      adapters_->federation_spam_checker =
          std::make_shared<ModuleSpamCheckerFederationAdapter>(
              get_module_api_callbacks());
    }
    if (!adapters_->federation_pdu_fetcher) {
      adapters_->federation_pdu_fetcher =
          std::make_shared<FederationPduFetcherAdapter>(*this);
    }
    if (!adapters_->federation_room_policy) {
      adapters_->federation_room_policy =
          std::make_shared<RoomPolicyFederationAdapter>(*this);
    }

    federation::FederationClient::Dependencies deps;
    deps.base.server_name = hostname_;
    deps.base.is_mine_server_name = [this](std::string_view name) {
      return is_mine_server_name(name);
    };
    deps.base.keyring = get_keyring();
    deps.base.store = get_datastore();
    deps.base.clock = clock_;
    deps.base.storage_controllers = get_storage_controllers();
    deps.base.spam_checker = adapters_->federation_spam_checker;
    deps.base.policy_handler_factory = [this]() {
      return adapters_->federation_room_policy;
    };
    deps.base.pdu_fetcher = adapters_->federation_pdu_fetcher;
    deps.transport_layer = get_federation_transport_client().get();
    deps.signing_key = crypto::SigningKey::from_config(get_signing_key());
    return std::make_shared<federation::FederationClient>(std::move(deps));
  });
}

std::shared_ptr<federation::FederationHandlerRegistry>
HomeServer::get_federation_registry() {
  return get_or_build("federation_registry", federation_registry_, [this]() {
    ensure_adapters_locked();
    federation::FederationHandlerRegistry::SendEduReplicationFn send_edu_fn;
    if (!config_->worker.instance_map.empty()) {
      auto repl_rt = adapters_->make_http_repl_runtime(*this);
      auto edu_client =
          replication::http::ReplicationFederationSendEduRestServlet::make_client(
              std::move(repl_rt));
      send_edu_fn = [edu_client = std::move(edu_client)](
                        const std::string& target_instance,
                        const std::string& edu_type,
                        const std::string& origin,
                        const pcp::Json& content) {
        (void)edu_client(edu_type, origin, content, target_instance);
      };
    }
    return std::make_shared<federation::FederationHandlerRegistry>(
        *config_, *clock_, instance_name_, std::move(send_edu_fn));
  });
}

std::shared_ptr<federation::FederationServer>
HomeServer::get_federation_server() {
  return get_or_build("federation_server", federation_server_, [this]() {
    if (!adapters_->federation_spam_checker) {
      adapters_->federation_spam_checker =
          std::make_shared<ModuleSpamCheckerFederationAdapter>(
              get_module_api_callbacks());
    }
    if (!adapters_->federation_server_spam_checker) {
      adapters_->federation_server_spam_checker =
          std::make_shared<ModuleSpamCheckerServerAdapter>(
              get_module_api_callbacks());
    }
    if (!adapters_->federation_module_callbacks) {
      adapters_->federation_module_callbacks =
          std::make_shared<ModuleFederationCallbacksAdapter>(
              get_module_api_callbacks());
    }
    if (!adapters_->federation_pdu_fetcher) {
      adapters_->federation_pdu_fetcher =
          std::make_shared<FederationPduFetcherAdapter>(*this);
    }
    if (!adapters_->federation_room_policy) {
      adapters_->federation_room_policy =
          std::make_shared<RoomPolicyFederationAdapter>(*this);
    }
    if (!adapters_->federation_event_auth) {
      adapters_->federation_event_auth =
          std::make_shared<FederationEventAuthAdapter>(*this);
    }
    if (!adapters_->federation_event_creation) {
      adapters_->federation_event_creation =
          std::make_shared<FederationEventCreationAdapter>(*this);
    }
    if (!adapters_->federation_server_store) {
      adapters_->federation_server_store =
          std::make_shared<federation::DataStoreFederationServerAdapter>(
              *get_datastore(), get_storage_controllers()->state.get());
    }

    federation::FederationServer::Dependencies deps;
    deps.base.server_name = hostname_;
    deps.base.is_mine_server_name = [this](std::string_view name) {
      return is_mine_server_name(name);
    };
    deps.base.keyring = get_keyring();
    deps.base.store = get_datastore();
    deps.base.clock = clock_;
    deps.base.storage_controllers = get_storage_controllers();
    deps.base.spam_checker = adapters_->federation_spam_checker;
    deps.base.policy_handler_factory = [this]() {
      return adapters_->federation_room_policy;
    };
    deps.base.pdu_fetcher = adapters_->federation_pdu_fetcher;

    deps.config = config_.get();
    deps.signing_key = crypto::SigningKey::from_config(get_signing_key());
    deps.is_mine_user = [this](const types::UserID& u) { return is_mine(u); };
    deps.server_store = adapters_->federation_server_store.get();
    deps.server_spam_checker = adapters_->federation_server_spam_checker.get();
    deps.handler = get_federation_handler().get();
    deps.federation_event_handler = get_federation_event_handler().get();
    deps.state_handler = get_state_handler().get();
    deps.event_auth_handler = adapters_->federation_event_auth.get();
    deps.join_rate_per_room_limiter = get_join_rate_per_room_limiter().get();
    deps.e2e_keys_handler = get_e2e_keys_handler().get();
    deps.device_handler = get_device_handler().get();
    deps.worker_lock_handler = get_worker_locks_handler().get();
    deps.federation_callbacks = adapters_->federation_module_callbacks.get();
    deps.registry = get_federation_registry().get();
    deps.room_list_handler = get_room_list_handler().get();
    deps.room_summary_handler = get_room_summary_handler().get();
    deps.event_creation_handler_provider = [this]() {
      return adapters_->federation_event_creation.get();
    };
    return std::make_shared<federation::FederationServer>(std::move(deps));
  });
}

std::shared_ptr<federation::AbstractFederationSender>
HomeServer::get_federation_sender() {
  return get_or_build(
      "federation_sender",
      federation_sender_,
      [this]() -> std::shared_ptr<federation::AbstractFederationSender> {
        if (should_send_federation()) {
          if (!adapters_->federation_module_callbacks) {
            adapters_->federation_module_callbacks =
                std::make_shared<ModuleFederationCallbacksAdapter>(
                    get_module_api_callbacks());
          }
          federation::FederationSenderDependencies deps;
          deps.server_name = hostname_;
          deps.homeserver_instance_id = instance_id_;
          deps.instance_name = instance_name_;
          deps.config = config_.get();
          deps.is_mine_id = [this](std::string_view uid) {
            return is_mine_id(uid);
          };
          deps.is_mine_server_name = [this](std::string_view name) {
            return is_mine_server_name(name);
          };
          deps.clock = clock_;
          deps.store = get_datastore();
          deps.storage_controllers = get_storage_controllers();
          deps.state_handler = get_state_handler();
          deps.external_cache = get_external_cache();
          deps.transport_layer = get_federation_transport_client();
          deps.http_client = get_federation_http_client();
          deps.federation_callbacks = adapters_->federation_module_callbacks;
          deps.visibility_storage = get_visibility_storage();
          deps.on_notify_remote_server_up = [this](const std::string& server) {
            if (notifier_) {
              notifier_->notify_remote_server_up(server);
            }
          };
          deps.on_replication_remote_server_up =
              [this](const std::string& server) {
                if (replication_command_handler_) {
                  replication_command_handler_->send_remote_server_up(server);
                }
              };
          deps.background_runner = [this](std::string desc,
                                          std::function<void()> fn) {
            run_as_background_process(std::move(desc), std::move(fn));
          };
          return std::make_shared<federation::FederationSender>(
              std::move(deps));
        }

        federation::FederationRemoteSendQueueDependencies qdeps;
        qdeps.server_name = hostname_;
        qdeps.homeserver_instance_id = instance_id_;
        qdeps.clock = clock_;
        qdeps.notifier = get_notifier();
        qdeps.is_mine_id = [this](std::string_view uid) {
          return is_mine_id(uid);
        };
        qdeps.is_mine_server_name = [this](std::string_view name) {
          return is_mine_server_name(name);
        };
        qdeps.sender_instances =
            config_->worker.federation_shard_config.instances;
        return std::make_shared<federation::FederationRemoteSendQueue>(
            std::move(qdeps));
      });
}

std::shared_ptr<federation::Authenticator>
HomeServer::get_federation_authenticator() {
  return get_or_build(
      "federation_authenticator", federation_authenticator_, [this]() {
        if (!adapters_->federation_server_store) {
          adapters_->federation_server_store =
              std::make_shared<federation::DataStoreFederationServerAdapter>(
                  *get_datastore(), get_storage_controllers()->state.get());
        }
        federation::Authenticator::Dependencies deps;
        deps.config = config_.get();
        deps.clock = clock_.get();
        deps.keyring = get_keyring().get();
        deps.store = adapters_->federation_server_store.get();
        deps.notifier = get_notifier().get();
        deps.is_mine_server_name = [this](std::string_view name) {
          return is_mine_server_name(name);
        };
        deps.send_replication_remote_server_up =
            [this](const std::string& origin) {
              if (replication_command_handler_) {
                replication_command_handler_->send_remote_server_up(origin);
              }
            };
        return std::make_shared<federation::Authenticator>(std::move(deps));
      });
}

std::shared_ptr<federation::TransportLayerServer>
HomeServer::get_federation_transport_server() {
  return get_or_build(
      "federation_transport_server", federation_transport_server_, [this]() {
        if (!adapters_->federation_server_store) {
          adapters_->federation_server_store =
              std::make_shared<federation::DataStoreFederationServerAdapter>(
                  *get_datastore(), get_storage_controllers()->state.get());
        }
        if (!adapters_->federation_media_repo) {
          adapters_->federation_media_repo =
              std::make_shared<MediaRepositoryFederationAdapter>(*this);
        }

        federation::FederationServletContext ctx;
        ctx.config = config_.get();
        ctx.clock = clock_.get();
        ctx.server_name = hostname_;
        ctx.federation_server = get_federation_server().get();
        ctx.store = adapters_->federation_server_store.get();
        ctx.room_list_handler = get_room_list_handler().get();
        ctx.room_summary_handler = get_room_summary_handler().get();
        ctx.account_handler = get_account_handler().get();
        ctx.media_repository = adapters_->federation_media_repo.get();

        auto server = std::make_shared<federation::TransportLayerServer>(
            std::move(ctx),
            get_federation_authenticator(),
            *get_federation_ratelimiter());
        server->register_all_servlets();
        return server;
      });
}

// ============================================================================
// Медиа, сервисы приложений, модули, системные уведомления, push, метрики,
// репликация и клиентский REST-ресурс
// ============================================================================

std::shared_ptr<media::MediaRepository> HomeServer::get_media_repository() {
  return get_or_build("media_repository", media_repository_, [this]() {
    ensure_adapters_locked();
    if (!adapters_->media_spam_checker) {
      adapters_->media_spam_checker =
          std::make_shared<ModuleSpamCheckerMediaAdapter>(
              get_module_api_callbacks());
    }
    if (!adapters_->media_module_callbacks) {
      adapters_->media_module_callbacks =
          std::make_shared<ModuleMediaCallbacksAdapter>(
              get_module_api_callbacks());
    }
    media::MediaRepositoryOptions opts;
    opts.config = config_.get();
    opts.clock = clock_.get();
    opts.datastore = get_datastore();
    opts.ratelimit_store = adapters_->ratelimit_store.get();
    opts.auth = get_auth().get();
    opts.federation_client = get_federation_http_client();
    opts.spam_checker = adapters_->media_spam_checker;
    opts.module_callbacks = adapters_->media_module_callbacks;
    opts.url_preview_http_client = get_proxied_blocklisted_http_client();
    opts.start_background_jobs =
        config_->media.can_load_media_repo &&
        (!config_->media.media_instance_running_background_jobs.has_value() ||
         *config_->media.media_instance_running_background_jobs ==
             instance_name_);
    return std::make_shared<media::MediaRepository>(std::move(opts));
  });
}

std::shared_ptr<media::MediaRepositoryResource>
HomeServer::get_media_repository_resource() {
  return get_or_build(
      "media_repository_resource", media_repository_resource_, [this]() {
        return std::make_shared<media::MediaRepositoryResource>(
            *get_media_repository());
      });
}

std::shared_ptr<appservice::ApplicationServiceApi>
HomeServer::get_application_service_api() {
  return get_or_build("appservice_api", appservice_api_, [this]() {
    return std::make_shared<appservice::ApplicationServiceApi>(
        *config_,
        *clock_,
        get_event_client_serializer(),
        /*ip_allowlist=*/std::nullopt,
        /*ip_blocklist=*/std::nullopt,
        /*use_proxy=*/true,
        get_http_client_context_factory());
  });
}

std::shared_ptr<appservice::ApplicationServiceScheduler>
HomeServer::get_application_service_scheduler() {
  return get_or_build("appservice_scheduler", appservice_scheduler_, [this]() {
    return std::make_shared<appservice::ApplicationServiceScheduler>(
        *config_,
        *clock_,
        get_datastore(),
        get_application_service_api(),
        [this](std::string desc, std::function<void()> fn) {
          run_as_background_process(std::move(desc), std::move(fn));
        });
  });
}

std::shared_ptr<module_api::ModuleApiCallbacks>
HomeServer::get_module_api_callbacks() {
  return get_or_build("module_api_callbacks", module_api_callbacks_, [this]() {
    return std::make_shared<module_api::ModuleApiCallbacks>(
        hostname_, clock_.get(), get_datastore(), get_storage_controllers());
  });
}

std::shared_ptr<module_api::ModuleApi> HomeServer::get_module_api() {
  return get_or_build("module_api", module_api_, [this]() {
    ensure_datastores_initialized();
    if (!adapters_->push_http_client) {
      adapters_->push_http_client =
          std::make_shared<push::BlocklistedHttpPushClient>(
              config_->server.ip_range_blocklist,
              config_->server.ip_range_allowlist,
              /*timeout_sec=*/30,
              config_->tls.use_insecure_ssl_client_just_for_testing_do_not_use,
              "PCP-Server/" + get_version_string());
    }

    module_api::ModuleApiRuntime rt;
    rt.config = config_.get();
    rt.clock = clock_.get();
    rt.store = get_datastore();
    rt.storage_controllers = get_storage_controllers();
    rt.auth = get_auth();
    rt.http_client = get_proxied_blocklisted_http_client();
    rt.event_serializer = get_event_client_serializer();
    rt.send_email_handler = get_push_send_email_handler();
    rt.pusher_pool = get_pusherpool();
    rt.push_http_client = adapters_->push_http_client;
    rt.notifier = get_notifier();
    rt.callbacks = get_module_api_callbacks();
    for (const auto& [_name, updater] : datastores_->database_updaters) {
      if (updater) {
        rt.background_updaters.push_back(updater);
      }
    }

    // Привязываем все хуки ModuleApi к реальным обработчикам HomeServer.
    rt.hooks.register_web_resource =
        [this](const std::string& path,
               std::shared_ptr<http::RestServlet> resource) {
          register_module_web_resource(path, std::move(resource));
        };
    rt.hooks.register_presence_router_callbacks =
        [this](const module_api::PresenceRouterCallbacksConfig& cfg) {
          auto router = get_presence_router();
          handlers::PresenceRouter::GetUsersForStatesCallback users_cb;
          if (cfg.get_users_for_states) {
            users_cb = [cb = cfg.get_users_for_states](
                           const std::vector<api::UserPresenceState>& states) {
              std::unordered_map<std::string,
                                 std::vector<api::UserPresenceState>>
                  merged;
              for (const auto& st : states) {
                auto res = cb(st, {});
                if (const auto* mp = std::get_if<std::map<
                        std::string,
                        std::vector<api::UserPresenceState>>>(&res)) {
                  for (const auto& [uid, list] : *mp) {
                    auto& dst = merged[uid];
                    dst.insert(dst.end(), list.begin(), list.end());
                  }
                }
              }
              return merged;
            };
          }
          handlers::PresenceRouter::GetInterestedUsersCallback interested_cb;
          if (cfg.get_interested_users) {
            interested_cb = [cb = cfg.get_interested_users](
                                const std::string& user_id) {
              streams::PresenceRouterResult res;
              const auto interested = cb(user_id);
              res.users.insert(interested.begin(), interested.end());
              return res;
            };
          }
          router->register_presence_router_callbacks(
              std::move(users_cb), std::move(interested_cb));
        };
    rt.hooks.register_password_auth_provider_callbacks =
        [this](const module_api::PasswordAuthProviderCallbacksConfig& cfg) {
          handlers::PasswordAuthProviderCallbacks cbs;
          for (const auto& [login_type, fn] : cfg.auth_checkers) {
            cbs.auth_checkers.emplace(
                login_type,
                std::make_pair(
                    std::set<std::string>{},
                    [fn](const std::string& username,
                         const std::string& lt,
                         const pcp::Json& login_dict)
                        -> std::optional<handlers::AuthCheckResult> {
                      auto res = fn(username, lt, login_dict);
                      if (!res.has_value()) {
                        return std::nullopt;
                      }
                      return handlers::AuthCheckResult{
                          std::move(res->first),
                          [cb = std::move(res->second)](pcp::Json&) {
                            if (cb) {
                              cb();
                            }
                          }};
                    }));
          }
          if (cfg.check_3pid_auth) {
            cbs.check_3pid_auth =
                [fn = cfg.check_3pid_auth](
                    const std::string& medium,
                    const std::string& address,
                    const std::string& /*password*/)
                -> std::optional<handlers::AuthCheckResult> {
              auto uid = fn(medium, address);
              if (!uid.has_value()) {
                return std::nullopt;
              }
              return handlers::AuthCheckResult{std::move(*uid), nullptr};
            };
          }
          if (cfg.on_logged_out) {
            cbs.on_logged_out = [fn = cfg.on_logged_out](
                                    const std::string& user_id,
                                    const std::optional<std::string>& /*dev*/,
                                    const std::string& access_token) {
              fn(user_id, access_token);
            };
          }
          get_password_auth_provider()
              ->register_password_auth_provider_callbacks(std::move(cbs));
        };
    rt.hooks.check_user_exists = [this](const std::string& user_id) {
      return get_auth_handler()->check_user_exists(user_id);
    };
    rt.hooks.register_user =
        [this](const std::string& localpart,
               const std::optional<std::string>& displayname,
               const std::vector<pcp::Json>& emails,
               const std::optional<std::string>& password_hash,
               const std::optional<std::string>& user_type,
               bool admin,
               bool approved,
               const std::optional<std::string>& default_display_name,
               bool /*inhibit_user_in_use_error*/) {
          handlers::RegisterUserOptions opts;
          opts.localpart = localpart;
          opts.admin = admin;
          opts.user_type = user_type;
          opts.default_display_name =
              displayname.has_value() ? displayname : default_display_name;
          opts.by_admin = true;
          opts.approved = approved;
          for (const auto& e : emails) {
            if (e.is_string()) {
              opts.bind_emails.push_back(e.get<std::string>());
            } else if (e.is_object() && e.contains("address") &&
                       e["address"].is_string()) {
              opts.bind_emails.push_back(e["address"].get<std::string>());
            }
          }
          const std::string uid =
              get_registration_handler()->register_user(opts);
          if (password_hash.has_value()) {
            get_datastore()->registration->user_set_password_hash(
                uid, password_hash);
          }
          return uid;
        };
    rt.hooks.register_device =
        [this](const std::string& user_id,
               const std::optional<std::string>& device_id,
               const std::optional<std::string>& initial_display_name,
               bool is_guest,
               bool should_issue_refresh_token) {
          const auto res = get_registration_handler()->register_device(
              user_id,
              device_id,
              initial_display_name,
              is_guest,
              should_issue_refresh_token);
          module_api::RegisterDeviceResult out;
          out.device_id = res.device_id;
          out.access_token = res.access_token;
          out.access_token_expiration_ms = res.access_token_expiration_ms;
          out.refresh_token = res.refresh_token;
          return out;
        };
    rt.hooks.register_user_and_device =
        [reg_user = rt.hooks.register_user,
         reg_dev = rt.hooks.register_device](
            const std::string& localpart,
            const std::optional<std::string>& displayname,
            const std::vector<pcp::Json>& emails,
            const std::optional<std::string>& password_hash,
            const std::optional<std::string>& user_type,
            bool admin,
            bool approved) {
          const std::string uid = reg_user(localpart, displayname, emails,
                                           password_hash, user_type, admin,
                                           approved, displayname, false);
          const auto dev = reg_dev(uid, std::nullopt, std::nullopt, false, false);
          module_api::RegisterUserAndDeviceResult out;
          out.user_id = uid;
          out.access_token = dev.access_token;
          out.access_token_expiration_ms = dev.access_token_expiration_ms;
          out.refresh_token = dev.refresh_token;
          return out;
        };
    rt.hooks.create_login_token =
        [this](const std::string& user_id,
               const std::optional<std::string>& auth_provider_id,
               const std::optional<std::string>& auth_provider_session_id,
               std::optional<std::int64_t> duration_ms) {
          return get_auth_handler()->create_login_token_for_user_id(
              user_id,
              duration_ms.value_or(
                  handlers::AuthHandler::DEFAULT_LOGIN_TOKEN_DURATION_MS),
              auth_provider_id,
              auth_provider_session_id);
        };
    rt.hooks.delete_devices = [this](const std::string& user_id,
                                     const std::vector<std::string>& device_ids) {
      get_device_handler()->delete_devices(user_id, device_ids);
    };
    rt.hooks.delete_access_token = [this](const std::string& access_token) {
      get_auth_handler()->delete_access_token(access_token);
    };
    rt.hooks.complete_sso_login_async =
        [this](const std::string& registered_user_id,
               const std::string& auth_provider_id,
               http::SynapseRequest& request,
               const std::string& client_redirect_url,
               bool new_user,
               const std::optional<std::string>& auth_provider_session_id) {
          (void)get_sso_handler()->complete_sso_login(
              registered_user_id,
              auth_provider_id,
              request,
              client_redirect_url,
              new_user,
              auth_provider_session_id);
        };
    rt.hooks.check_username = [this](const std::string& localpart) {
      (void)get_registration_handler()->check_username(localpart);
    };
    rt.hooks.store_remote_3pid_association =
        [this](const std::string& user_id,
               const std::string& medium,
               const std::string& address,
               const std::string& id_server) {
          get_datastore()->registration->add_user_bound_threepid(
              user_id, medium, address, id_server);
        };
    rt.hooks.get_profile_for_user = [this](const types::UserID& user) {
      const auto profile_json = get_profile_handler()->get_profile(user);
      storage::ProfileInfo info;
      if (profile_json.contains("displayname") &&
          profile_json["displayname"].is_string()) {
        info.display_name = profile_json["displayname"].get<std::string>();
      }
      if (profile_json.contains("avatar_url") &&
          profile_json["avatar_url"].is_string()) {
        info.avatar_url = profile_json["avatar_url"].get<std::string>();
      }
      return info;
    };
    rt.hooks.set_displayname =
        [this](const types::UserID& target_user,
               const std::optional<std::string>& new_displayname,
               bool by_admin,
               bool deactivation) {
          auto requester = types::create_requester(target_user);
          get_profile_handler()->set_displayname(
              target_user, requester, new_displayname, by_admin, deactivation);
        };
    rt.hooks.update_membership =
        [this](const types::Requester& requester,
               const types::UserID& target,
               const std::string& room_id,
               const std::string& action,
               const std::optional<std::string>& txn_id,
               const std::optional<std::vector<std::string>>& remote_room_hosts,
               const std::optional<pcp::Json>& content,
               const std::optional<pcp::Json>& third_party_signed,
               bool ratelimit,
               bool require_consent) {
          return get_room_member_handler()->update_membership(
              requester,
              target,
              room_id,
              action,
              txn_id,
              remote_room_hosts.value_or(std::vector<std::string>{}),
              third_party_signed,
              ratelimit,
              content,
              /*new_room=*/false,
              require_consent);
        };
    rt.hooks.create_and_send_nonmember_event =
        [this](const types::Requester& requester,
               const pcp::Json& event_dict,
               const std::optional<std::string>& txn_id,
               bool ratelimit,
               bool ignore_shadow_ban) {
          return get_event_creation_handler()->create_and_send_nonmember_event(
              requester,
              event_dict,
              /*prev_event_ids=*/std::nullopt,
              /*state_event_ids=*/std::nullopt,
              ratelimit,
              txn_id,
              ignore_shadow_ban);
        };
    rt.hooks.lookup_room_alias = [this](const types::RoomAlias& room_alias) {
      const auto info = get_directory_handler()->get_association(room_alias);
      types::RoomID rid =
          types::RoomID::from_string(info.at("room_id").get<std::string>());
      std::vector<std::string> servers;
      if (info.contains("servers") && info["servers"].is_array()) {
        for (const auto& s : info["servers"]) {
          if (s.is_string()) {
            servers.push_back(s.get<std::string>());
          }
        }
      }
      return std::make_pair(std::move(rid), std::move(servers));
    };
    rt.hooks.create_room = [this](const types::Requester& requester,
                                  const pcp::Json& room_cfg,
                                  bool ratelimit) {
      auto [room_id, alias, stream_id] = get_room_creation_handler()->create_room(
          requester, room_cfg, ratelimit);
      (void)stream_id;
      std::optional<std::string> alias_str;
      if (alias.has_value()) {
        alias_str = alias->to_string();
      }
      return std::make_pair(std::move(room_id), std::move(alias_str));
    };
    rt.hooks.shutdown_room =
        [this](const std::string& room_id,
               const std::optional<std::string>& new_room_user_id,
               const std::optional<std::string>& new_room_name,
               const std::optional<std::string>& message,
               const std::optional<types::Requester>& requester,
               bool block,
               bool purge,
               bool force_purge) {
          types::ShutdownRoomParams params;
          params.requester_user_id =
              requester.has_value()
                  ? requester->user_id
                  : new_room_user_id.value_or("@admin:" + hostname_);
          params.new_room_user_id = new_room_user_id;
          params.new_room_name = new_room_name;
          params.message = message;
          params.block = block;
          params.purge = purge;
          params.force_purge = force_purge;
          (void)get_room_shutdown_handler()->shutdown_room(room_id, params);
        };
    rt.hooks.send_local_online_presence_to =
        [this](const std::set<std::string>& local_users,
               const std::set<std::string>& remote_hosts) {
          std::vector<std::string> uids(local_users.begin(), local_users.end());
          std::vector<std::string> dests(remote_hosts.begin(),
                                         remote_hosts.end());
          auto states_map =
              get_presence_handler()->current_state_for_users(uids);
          std::vector<api::UserPresenceState> online_states;
          for (auto& [_uid, st] : states_map) {
            if (st.state != std::string(api::PresenceState::OFFLINE)) {
              online_states.push_back(std::move(st));
            }
          }
          if (!online_states.empty() && !dests.empty()) {
            get_presence_handler()
                ->get_federation_queue()
                .send_presence_to_destinations(online_states, dests);
          }
        };
    rt.hooks.set_presence_for_users =
        [this](const std::map<std::string, api::UserPresenceState>& states) {
          auto ph = get_presence_handler();
          if (auto writer =
                  std::dynamic_pointer_cast<handlers::PresenceHandler>(ph)) {
            std::vector<api::UserPresenceState> list;
            list.reserve(states.size());
            for (const auto& [_uid, st] : states) {
              list.push_back(st);
            }
            writer->persist_and_notify(list);
          } else {
            for (const auto& [uid, st] : states) {
              pcp::Json state_json = {{"presence", st.state}};
              if (st.status_msg.has_value()) {
                state_json["status_msg"] = *st.status_msg;
              }
              ph->set_state(types::UserID::from_string(uid), std::nullopt,
                            state_json, /*force_notify=*/true,
                            /*is_sync=*/false);
            }
          }
        };
    rt.hooks.set_push_rule_action = [this](const std::string& user_id,
                                           const std::string& scope,
                                           const std::string& kind,
                                           const std::string& rule_id,
                                           const pcp::Json& actions) {
      handlers::RuleSpec spec;
      spec.scope = scope;
      spec.template_name = kind;
      spec.rule_id = rule_id;
      spec.attr = "actions";
      get_push_rules_handler()->set_rule_attr(user_id, spec, actions);
    };
    rt.hooks.add_global_account_data =
        [this](const std::string& user_id,
               const std::string& account_data_type,
               const pcp::Json& content) {
          (void)get_account_data_handler()->add_account_data_for_user(
              user_id, account_data_type, content);
        };
    rt.hooks.send_cache_invalidation =
        [this](const std::string& cache_name,
               const std::vector<storage::SqlValue>& keys) {
          get_datastore()->cache->invalidate_cache_and_stream(cache_name, keys);
        };

    return std::make_shared<module_api::ModuleApi>(std::move(rt));
  });
}

std::shared_ptr<server_notices::ServerNoticesManager>
HomeServer::get_server_notices_manager() {
  return get_or_build(
      "server_notices_manager", server_notices_manager_, [this]() {
        server_notices::ServerNoticesRuntime rt;
        rt.config = config_.get();
        rt.clock = clock_.get();
        rt.store = get_datastore();
        rt.storage_controllers = get_storage_controllers();
        rt.auth_blocking = get_auth_blocking();
        rt.notifier = get_notifier();
        rt.hooks.create_room =
            [this](const types::Requester& requester,
                   const pcp::Json& room_cfg,
                   bool ratelimit,
                   const std::optional<pcp::Json>& creator_join_profile,
                   bool ignore_forced_encryption) {
              auto [room_id, alias, stream_id] =
                  get_room_creation_handler()->create_room(
                      requester, room_cfg, ratelimit, creator_join_profile,
                      ignore_forced_encryption);
              (void)stream_id;
              std::optional<std::string> alias_str;
              if (alias.has_value()) {
                alias_str = alias->to_string();
              }
              return std::make_pair(std::move(room_id), std::move(alias_str));
            };
        rt.hooks.create_and_send_nonmember_event =
            [this](const types::Requester& requester,
                   const pcp::Json& event_dict,
                   bool ratelimit) {
              return get_event_creation_handler()
                  ->create_and_send_nonmember_event(
                      requester,
                      event_dict,
                      /*prev_event_ids=*/std::nullopt,
                      /*state_event_ids=*/std::nullopt,
                      ratelimit);
            };
        rt.hooks.update_membership = [this](const types::Requester& requester,
                                            const types::UserID& target,
                                            const std::string& room_id,
                                            const std::string& action,
                                            bool ratelimit) {
          return get_room_member_handler()->update_membership(
              requester,
              target,
              room_id,
              action,
              /*txn_id=*/std::nullopt,
              /*remote_room_hosts=*/{},
              /*third_party_signed=*/std::nullopt,
              ratelimit);
        };
        rt.hooks.add_tag_to_room = [this](const std::string& user_id,
                                          const std::string& room_id,
                                          const std::string& tag,
                                          const pcp::Json& content) {
          (void)get_account_data_handler()->add_tag_to_room(
              user_id, room_id, tag, content);
        };
        return std::make_shared<server_notices::ServerNoticesManager>(
            std::move(rt));
      });
}

std::shared_ptr<server_notices::WorkerServerNoticesSender>
HomeServer::get_server_notices_sender() {
  return get_or_build(
      "server_notices_sender",
      server_notices_sender_,
      [this]() -> std::shared_ptr<server_notices::WorkerServerNoticesSender> {
        if (config_->worker.is_main_process()) {
          return std::make_shared<server_notices::ServerNoticesSender>(
              *config_,
              get_datastore(),
              get_storage_controllers(),
              get_auth_blocking(),
              get_server_notices_manager());
        }
        return std::make_shared<server_notices::WorkerServerNoticesSender>();
      });
}

std::shared_ptr<push::SendEmailHandler>
HomeServer::get_push_send_email_handler() {
  return get_or_build(
      "push_send_email_handler", push_send_email_handler_, [this]() {
        return std::make_shared<push::SendEmailHandler>(*config_);
      });
}

std::shared_ptr<push::BulkPushRuleEvaluator>
HomeServer::get_bulk_push_rule_evaluator() {
  return get_or_build(
      "bulk_push_rule_evaluator", bulk_push_rule_evaluator_, [this]() {
        if (!adapters_->bulk_push_rule_store) {
          adapters_->bulk_push_rule_store =
              std::make_shared<DataStoreBulkPushRuleStoreAdapter>(
                  *this,
                  get_datastore(),
                  get_storage_controllers(),
                  get_visibility_storage());
        }
        return std::make_shared<push::BulkPushRuleEvaluator>(
            *config_, adapters_->bulk_push_rule_store, *clock_);
      });
}

std::shared_ptr<push::PusherPool> HomeServer::get_pusherpool() {
  return get_or_build("pusher_pool", pusher_pool_, [this]() {
    ensure_adapters_locked();
    if (!adapters_->pusher_store) {
      adapters_->pusher_store = std::make_shared<DataStorePusherStoreAdapter>(
          *this,
          get_datastore(),
          get_storage_controllers(),
          get_visibility_storage());
    }
    if (!adapters_->push_http_client) {
      adapters_->push_http_client =
          std::make_shared<push::BlocklistedHttpPushClient>(
              config_->server.ip_range_blocklist,
              config_->server.ip_range_allowlist,
              /*timeout_sec=*/30,
              config_->tls.use_insecure_ssl_client_just_for_testing_do_not_use,
              "PCP-Server/" + get_version_string());
    }

    push::PusherPoolReplicationClients repl_clients;
    if (!config_->worker.is_main_process()) {
      auto repl_rt = adapters_->make_http_repl_runtime(*this);
      auto remove_client =
          replication::http::ReplicationRemovePusherRestServlet::make_client(
              repl_rt);
      auto delete_all_client =
          replication::http::ReplicationDeleteAllPushersForUserRestServlet::
              make_client(std::move(repl_rt));
      repl_clients.remove_pusher =
          [remove_client = std::move(remove_client)](
              const std::string& app_id,
              const std::string& pushkey,
              const std::string& user_id) {
            (void)remove_client(app_id, pushkey, user_id);
          };
      repl_clients.delete_all_pushers_for_user =
          [delete_all_client = std::move(delete_all_client)](
              const std::string& user_id) { (void)delete_all_client(user_id); };
    }

    return std::make_shared<push::PusherPool>(
        *config_,
        adapters_->pusher_store,
        *clock_,
        adapters_->push_http_client,
        get_push_send_email_handler(),
        get_macaroon_generator(),
        std::move(repl_clients),
        [this](std::string desc, std::function<void()> fn) {
          run_as_background_process(std::move(desc), std::move(fn));
        });
  });
}

std::shared_ptr<metrics::CommonUsageMetricsManager>
HomeServer::get_common_usage_metrics_manager() {
  return get_or_build(
      "common_usage_metrics_manager", common_usage_metrics_manager_, [this]() {
        return std::make_shared<metrics::CommonUsageMetricsManager>(
            hostname_, [this]() -> std::int64_t {
              auto store = get_datastore();
              if (store && store->metrics) {
                return store->metrics->count_daily_users();
              }
              return 0;
            });
      });
}

std::shared_ptr<metrics::MetricsResource> HomeServer::get_metrics_resource() {
  return get_or_build("metrics_resource", metrics_resource_, []() {
    return std::make_shared<metrics::MetricsResource>(
        metrics::MetricsRegistry::instance(), /*filter_internal=*/true);
  });
}

std::shared_ptr<replication::tcp::ExternalCache>
HomeServer::get_external_cache() {
  return get_or_build("external_cache", external_cache_, [this]() {
    return std::make_shared<replication::tcp::ExternalCache>(*config_);
  });
}

std::map<std::string, std::shared_ptr<replication::tcp::Stream>>
HomeServer::get_replication_streams() {
  std::lock_guard<std::recursive_mutex> lock(di_mutex_);
  ensure_adapters_locked();
  if (adapters_->replication_streams.empty()) {
    auto rt = adapters_->make_tcp_repl_runtime(*this);
    adapters_->replication_streams =
        replication::tcp::create_all_streams(rt.stream_runtime);
  }
  return adapters_->replication_streams;
}

std::shared_ptr<replication::tcp::ReplicationDataHandler>
HomeServer::get_replication_data_handler() {
  return get_or_build(
      "replication_data_handler", replication_data_handler_, [this]() {
        ensure_adapters_locked();
        auto rt = adapters_->make_tcp_repl_runtime(*this);
        auto streams = get_replication_streams();
        return std::make_shared<replication::tcp::ReplicationDataHandler>(
            rt, std::move(streams));
      });
}

std::shared_ptr<replication::tcp::ReplicationCommandHandler>
HomeServer::get_replication_command_handler() {
  return get_or_build(
      "replication_command_handler", replication_command_handler_, [this]() {
        ensure_adapters_locked();
        auto rt = adapters_->make_tcp_repl_runtime(*this);
        return std::make_shared<replication::tcp::ReplicationCommandHandler>(
            std::move(rt), get_replication_data_handler());
      });
}

std::shared_ptr<replication::tcp::ReplicationStreamer>
HomeServer::get_replication_streamer() {
  return get_or_build("replication_streamer", replication_streamer_, [this]() {
    ensure_adapters_locked();
    auto rt = adapters_->make_tcp_repl_runtime(*this);
    return std::make_shared<replication::tcp::ReplicationStreamer>(
        rt, *get_replication_command_handler());
  });
}

std::shared_ptr<replication::http::ReplicationRestResource>
HomeServer::get_replication_rest_resource() {
  return get_or_build(
      "replication_rest_resource", replication_rest_resource_, [this]() {
        ensure_datastores_initialized();
        ensure_adapters_locked();
        auto rt = adapters_->make_http_repl_runtime(*this);
        replication::http::ReplicationHandlers handlers;
        handlers.bind_datastores(*datastores_);
        handlers.owned_store = get_datastore();
        handlers.state_handler = get_state_handler();
        handlers.pusher_pool = get_pusherpool();
        handlers.owned_distributor = get_distributor();
        handlers.distributor = handlers.owned_distributor.get();
        handlers.event_creation_handler = get_event_creation_handler();
        handlers.federation_event_handler = get_federation_event_handler();
        handlers.federation_registry = adapters_->fed_registry_http_adapter;
        handlers.federation_handler = get_federation_handler();
        handlers.room_member_handler = get_room_member_handler();
        handlers.device_handler = get_device_handler();
        handlers.device_list_updater =
            get_device_handler()->device_list_updater();
        handlers.account_data_handler = get_account_data_handler();
        handlers.registration_handler = adapters_->registration_http_adapter;
        handlers.profile_handler = get_profile_handler();
        handlers.presence_handler = get_presence_handler();
        handlers.delayed_events_handler = get_delayed_events_handler();
        handlers.deactivate_account_handler = adapters_->deactivate_http_adapter;
        handlers.user_left_room_fn = [this](const types::UserID& user,
                                            const std::string& room_id) {
          if (auto writer = get_typing_writer_handler()) {
            writer->user_left_room(user, room_id);
          }
        };
        return std::make_shared<replication::http::ReplicationRestResource>(
            std::move(rt), std::move(handlers));
      });
}

std::shared_ptr<http::ClientRestResource>
HomeServer::get_client_rest_resource() {
  return get_or_build("client_rest_resource", client_rest_resource_, [this]() {
    return std::make_shared<http::ClientRestResource>(clock_.get(),
                                                      config_.get());
  });
}

// ============================================================================
// Обработчики бизнес-логики (pcp::handlers): аутентификация, регистрация,
// учётные записи
// ============================================================================

std::shared_ptr<handlers::PasswordAuthProvider>
HomeServer::get_password_auth_provider() {
  return get_or_build("password_auth_provider", password_auth_provider_, []() {
    return std::make_shared<handlers::PasswordAuthProvider>();
  });
}

std::shared_ptr<handlers::MacaroonAuthHandler>
HomeServer::get_macaroon_auth_handler() {
  return get_or_build(
      "macaroon_auth_handler", macaroon_auth_handler_, [this]() {
        return std::make_shared<handlers::MacaroonAuthHandler>(
            *config_, *clock_, get_datastore(), get_macaroon_generator());
      });
}

std::shared_ptr<handlers::AccountValidityHandler>
HomeServer::get_account_validity_handler() {
  return get_or_build(
      "account_validity_handler", account_validity_handler_, [this]() {
        auto cbs = get_module_api_callbacks();
        handlers::AccountValidityHandlerDependencies deps;
        deps.config = config_.get();
        deps.clock = clock_.get();
        deps.store = get_datastore();
        deps.send_email_handler = get_push_send_email_handler();
        deps.module_callbacks =
            std::shared_ptr<module_api::AccountValidityModuleApiCallbacks>(
                cbs, &cbs->account_validity);
        deps.hs = this;
        return std::make_shared<handlers::AccountValidityHandler>(
            std::move(deps));
      });
}

std::shared_ptr<handlers::PasswordPolicyHandler>
HomeServer::get_password_policy_handler() {
  return get_or_build(
      "password_policy_handler", password_policy_handler_, [this]() {
        return std::make_shared<handlers::PasswordPolicyHandler>(*config_);
      });
}

std::shared_ptr<handlers::AuthHandler> HomeServer::get_auth_handler() {
  return get_or_build("auth_handler", auth_handler_, [this]() {
    auto cbs = get_module_api_callbacks();
    handlers::AuthHandlerDependencies deps;
    deps.config = config_.get();
    deps.clock = clock_.get();
    deps.store = get_datastore();
    deps.auth = get_auth().get();
    deps.auth_blocking = get_auth_blocking();
    deps.macaroon_auth_handler = get_macaroon_auth_handler();
    deps.pusher_pool = get_pusherpool();
    deps.spam_checker =
        std::shared_ptr<module_api::SpamCheckerModuleApiCallbacks>(
            cbs, &cbs->spam_checker);
    deps.third_party_rules =
        std::shared_ptr<module_api::ThirdPartyEventRulesModuleApiCallbacks>(
            cbs, &cbs->third_party_event_rules);
    deps.ratelimit_callbacks =
        std::shared_ptr<module_api::RatelimitModuleApiCallbacks>(
            cbs, &cbs->ratelimit);
    deps.password_auth_provider = get_password_auth_provider();
    deps.hs = this;

    deps.hooks.is_mine_id = [this](std::string_view uid) {
      return is_mine_id(uid);
    };
    deps.hooks.is_mine_server_name = [this](std::string_view name) {
      return is_mine_server_name(name);
    };
    deps.hooks.on_user_login_account_validity =
        [this](const std::string& user_id,
               const std::optional<std::string>& auth_provider_type,
               const std::optional<std::string>& auth_provider_id) {
          get_account_validity_handler()->on_user_login(
              user_id, auth_provider_type, auth_provider_id);
        };
    deps.hooks.get_sso_identity_providers = [this]() {
      std::vector<handlers::SsoIdentityProviderInfo> out;
      const auto idps = get_sso_handler()->get_identity_providers();
      out.reserve(idps.size());
      for (const auto& [_id, idp] : idps) {
        if (!idp) {
          continue;
        }
        handlers::SsoIdentityProviderInfo info;
        info.idp_id = idp->idp_id();
        info.idp_name = idp->idp_name();
        info.idp_icon = idp->idp_icon();
        info.idp_brand = idp->idp_brand();
        out.push_back(std::move(info));
      }
      return out;
    };
    deps.hooks.get_sso_identity_providers_for_user =
        [this](const std::string& user_id) {
          std::vector<handlers::SsoIdentityProviderInfo> out;
          const auto ext_ids =
              get_datastore()->registration->get_external_ids_by_user(user_id);
          const auto idps = get_sso_handler()->get_identity_providers();
          std::unordered_set<std::string> seen;
          for (const auto& [auth_provider, _ext_id] : ext_ids) {
            if (!seen.insert(auth_provider).second) {
              continue;
            }
            if (auto it = idps.find(auth_provider);
                it != idps.end() && it->second) {
              handlers::SsoIdentityProviderInfo info;
              info.idp_id = it->second->idp_id();
              info.idp_name = it->second->idp_name();
              info.idp_icon = it->second->idp_icon();
              info.idp_brand = it->second->idp_brand();
              out.push_back(std::move(info));
            }
          }
          return out;
        };
    deps.hooks.render_sso_error =
        [this](http::SynapseRequest& request,
               const std::string& error,
               const std::optional<std::string>& error_description,
               int code) {
          get_sso_handler()->render_error(request, error, error_description,
                                          code);
        };
    deps.hooks.delete_devices = [this](const std::string& user_id,
                                       const std::vector<std::string>& dev_ids) {
      get_device_handler()->delete_devices(user_id, dev_ids);
    };
    deps.hooks.register_device =
        [this](const std::string& user_id,
               const std::optional<std::string>& device_id,
               const std::optional<std::string>& initial_display_name,
               bool is_guest,
               bool should_issue_refresh_token,
               const std::optional<std::string>& auth_provider_id,
               const std::optional<std::string>& auth_provider_session_id) {
          return get_registration_handler()->register_device(
              user_id,
              device_id,
              initial_display_name,
              is_guest,
              should_issue_refresh_token,
              auth_provider_id,
              auth_provider_session_id);
        };
    deps.hooks.unbind_threepid_on_identity_server =
        [this](const std::string& user_id,
               const std::string& medium,
               const std::string& address,
               const std::string& id_server) {
          pcp::Json threepid = {{"medium", medium}, {"address", address}};
          return get_identity_handler()->try_unbind_threepid_with_id_server(
              user_id, threepid, id_server);
        };

    return std::make_shared<handlers::AuthHandler>(std::move(deps));
  });
}

std::shared_ptr<handlers::RegistrationHandler>
HomeServer::get_registration_handler() {
  return get_or_build(
      "registration_handler", registration_handler_, [this]() {
        auto cbs = get_module_api_callbacks();
        handlers::RegistrationHandlerDependencies deps;
        deps.config = config_.get();
        deps.clock = clock_.get();
        deps.store = get_datastore();
        deps.auth = get_auth().get();
        deps.auth_blocking = get_auth_blocking();
        deps.auth_handler = get_auth_handler();
        deps.password_policy_handler = get_password_policy_handler();
        deps.account_validity_handler = get_account_validity_handler();
        deps.pusher_pool = get_pusherpool();
        deps.server_notices_sender = get_server_notices_sender();
        deps.spam_checker =
            std::shared_ptr<module_api::SpamCheckerModuleApiCallbacks>(
                cbs, &cbs->spam_checker);
        deps.ratelimit_callbacks =
            std::shared_ptr<module_api::RatelimitModuleApiCallbacks>(
                cbs, &cbs->ratelimit);
        deps.hs = this;

        deps.hooks.is_mine_id = [this](std::string_view uid) {
          return is_mine_id(uid);
        };
        deps.hooks.is_mine_server_name = [this](std::string_view name) {
          return is_mine_server_name(name);
        };
        deps.hooks.create_room =
            [this](const types::Requester& requester, const pcp::Json& room_cfg,
                   bool ratelimit) {
              auto [room_id, alias, stream_id] =
                  get_room_creation_handler()->create_room(requester, room_cfg,
                                                           ratelimit);
              (void)stream_id;
              std::optional<std::string> alias_str;
              if (alias.has_value()) {
                alias_str = alias->to_string();
              }
              return std::make_pair(std::move(room_id), std::move(alias_str));
            };
        deps.hooks.update_membership =
            [this](const types::Requester& requester,
                   const types::UserID& target,
                   const std::string& room_id,
                   const std::string& action,
                   const std::vector<std::string>& remote_room_hosts,
                   bool ratelimit,
                   bool require_consent) {
              (void)get_room_member_handler()->update_membership(
                  requester,
                  target,
                  room_id,
                  action,
                  /*txn_id=*/std::nullopt,
                  remote_room_hosts,
                  /*third_party_signed=*/std::nullopt,
                  ratelimit,
                  /*content=*/std::nullopt,
                  /*new_room=*/false,
                  require_consent);
            };
        deps.hooks.resolve_room_alias =
            [this](const types::RoomAlias& alias)
            -> std::optional<std::pair<std::string, std::vector<std::string>>> {
          try {
            const auto info = get_directory_handler()->get_association(alias);
            if (!info.is_object() || !info.contains("room_id") ||
                !info["room_id"].is_string()) {
              return std::nullopt;
            }
            std::vector<std::string> servers;
            if (info.contains("servers") && info["servers"].is_array()) {
              for (const auto& s : info["servers"]) {
                if (s.is_string()) {
                  servers.push_back(s.get<std::string>());
                }
              }
            }
            return std::make_pair(info["room_id"].get<std::string>(),
                                  std::move(servers));
          } catch (const api::NotFoundError&) {
            return std::nullopt;
          }
        };
        deps.hooks.notify_device_update = [this](const std::string& user_id,
                                                 const std::string& device_id) {
          get_device_handler()->notify_device_update(user_id, {device_id});
        };
        deps.hooks.handle_local_profile_change =
            [this](const std::string& user_id,
                   const storage::ProfileInfo& profile) {
              get_user_directory_handler()->handle_local_profile_change(
                  user_id, profile);
            };
        deps.hooks.get_join_rule =
            [this](const std::string& room_id) -> std::optional<std::string> {
          const auto filter = types::StateFilter::from_types(
              {{std::string(api::EventTypes::JoinRules), std::string("")}});
          const auto state =
              get_storage_controllers()->state->get_current_state(room_id,
                                                                  filter);
          auto it = state.find(
              types::StateKey{std::string(api::EventTypes::JoinRules), ""});
          if (it == state.end() || !it->second) {
            return std::nullopt;
          }
          const auto& content = it->second->content();
          if (content.is_object() && content.contains("join_rule") &&
              content["join_rule"].is_string()) {
            return content["join_rule"].get<std::string>();
          }
          return std::nullopt;
        };
        return std::make_shared<handlers::RegistrationHandler>(std::move(deps));
      });
}

std::shared_ptr<handlers::DeactivateAccountHandler>
HomeServer::get_deactivate_account_handler() {
  return get_or_build(
      "deactivate_account_handler", deactivate_account_handler_, [this]() {
        auto cbs = get_module_api_callbacks();
        handlers::DeactivateAccountHandlerDependencies deps;
        deps.config = config_.get();
        deps.clock = clock_.get();
        deps.store = get_datastore();
        deps.auth_handler = get_auth_handler();
        deps.pusher_pool = get_pusherpool();
        deps.third_party_rules =
            std::shared_ptr<module_api::ThirdPartyEventRulesModuleApiCallbacks>(
                cbs, &cbs->third_party_event_rules);
        deps.notifier = get_notifier();
        deps.hs = this;

        deps.hooks.delete_all_devices_for_user =
            [this](const std::string& user_id) {
              get_device_handler()->delete_all_devices_for_user(user_id);
            };
        deps.hooks.update_membership = [this](const types::Requester& requester,
                                              const types::UserID& target,
                                              const std::string& room_id,
                                              const std::string& action,
                                              bool ratelimit,
                                              bool require_consent) {
          (void)get_room_member_handler()->update_membership(
              requester,
              target,
              room_id,
              action,
              /*txn_id=*/std::nullopt,
              /*remote_room_hosts=*/{},
              /*third_party_signed=*/std::nullopt,
              ratelimit,
              /*content=*/std::nullopt,
              /*new_room=*/false,
              require_consent);
        };
        deps.hooks.handle_local_user_removed =
            [this](const std::string& user_id) {
              get_user_directory_handler()->handle_local_user_deactivated(
                  user_id);
            };
        deps.hooks.handle_local_profile_change =
            [this](const std::string& user_id,
                   const storage::ProfileInfo& profile) {
              get_user_directory_handler()->handle_local_profile_change(
                  user_id, profile);
            };
        deps.hooks.on_account_deactivated = [this](const std::string& user_id) {
          if (config_->server.msc4140_enabled) {
            const auto uid = types::UserID::from_string(user_id);
            get_delayed_events_handler()->cancel_all_for_user(uid.localpart);
          }
        };
        deps.hooks.set_displayname =
            [this](const types::UserID& target,
                   const std::optional<std::string>& new_displayname,
                   bool by_admin,
                   bool deactivation) {
              auto requester = types::create_requester(target);
              get_profile_handler()->set_displayname(
                  target, requester, new_displayname, by_admin, deactivation);
            };
        deps.hooks.set_avatar_url =
            [this](const types::UserID& target,
                   const std::optional<std::string>& new_avatar_url,
                   bool by_admin,
                   bool deactivation) {
              auto requester = types::create_requester(target);
              get_profile_handler()->set_avatar_url(
                  target, requester, new_avatar_url, by_admin, deactivation);
            };
        return std::make_shared<handlers::DeactivateAccountHandler>(
            std::move(deps));
      });
}

std::shared_ptr<handlers::SetPasswordHandler>
HomeServer::get_set_password_handler() {
  return get_or_build(
      "set_password_handler", set_password_handler_, [this]() {
        handlers::SetPasswordHandlerDependencies deps;
        deps.store = get_datastore();
        deps.auth_handler = get_auth_handler();
        deps.hs = this;
        deps.hooks.delete_all_devices_for_user =
            [this](const std::string& user_id,
                   const std::optional<std::string>& except_device_id) {
              get_device_handler()->delete_all_devices_for_user(
                  user_id, except_device_id);
            };
        return std::make_shared<handlers::SetPasswordHandler>(std::move(deps));
      });
}

std::shared_ptr<handlers::AccountHandler> HomeServer::get_account_handler() {
  return get_or_build("account_handler", account_handler_, [this]() {
    handlers::AccountHandlerDependencies deps;
    deps.config = config_.get();
    deps.store = get_datastore();
    deps.federation_client = get_federation_client();
    deps.account_validity_handler = get_account_validity_handler();
    deps.is_mine_server_name = [this](std::string_view name) {
      return is_mine_server_name(name);
    };
    deps.hs = this;
    return std::make_shared<handlers::AccountHandler>(std::move(deps));
  });
}

// ============================================================================
// События, сообщения, пагинация и отложенные события
// ============================================================================

std::shared_ptr<handlers::EventAuthHandler>
HomeServer::get_event_auth_handler() {
  return get_or_build("event_auth_handler", event_auth_handler_, [this]() {
    handlers::EventAuthHandlerDeps deps;
    deps.config = config_.get();
    deps.clock = clock_.get();
    deps.store = get_datastore();
    deps.storage_controllers = get_storage_controllers();
    deps.state_handler = get_state_handler();
    deps.server_name = hostname_;
    deps.is_mine_id = [this](std::string_view uid) { return is_mine_id(uid); };
    deps.hs = this;
    return std::make_shared<handlers::EventAuthHandler>(std::move(deps));
  });
}

std::shared_ptr<handlers::EventCreationHandler>
HomeServer::get_event_creation_handler() {
  return get_or_build(
      "event_creation_handler", event_creation_handler_, [this]() {
        ensure_adapters_locked();
        auto cbs = get_module_api_callbacks();
        handlers::EventCreationHandlerDeps deps;
        deps.config = config_.get();
        deps.clock = clock_.get();
        deps.event_builder_factory = get_event_builder_factory();
        deps.auth_blocking = get_auth_blocking();
        deps.event_auth_handler = get_event_auth_handler();
        deps.store = get_datastore();
        deps.state_store = get_state_store();
        deps.storage_controllers = get_storage_controllers();
        deps.state_handler = get_state_handler();
        deps.notifier = get_notifier();
        deps.request_ratelimiter = get_request_ratelimiter();
        deps.bulk_push_rule_evaluator = get_bulk_push_rule_evaluator();
        deps.spam_checker_module_callbacks =
            std::shared_ptr<module_api::SpamCheckerModuleApiCallbacks>(
                cbs, &cbs->spam_checker);
        deps.third_party_event_rules =
            std::shared_ptr<module_api::ThirdPartyEventRulesModuleApiCallbacks>(
                cbs, &cbs->third_party_event_rules);
        deps.message_handler = get_message_handler().get();
        deps.server_name = hostname_;
        deps.instance_name = instance_name_;
        deps.is_mine_id = [this](std::string_view uid) {
          return is_mine_id(uid);
        };
        deps.hs = this;

        deps.hooks.directory_get_association =
            [this](const types::RoomAlias& alias) {
              return get_directory_handler()->get_association(alias);
            };
        deps.hooks.federation_send_invite =
            [this](const std::string& destination,
                   const events::EventPtr& event,
                   const state::EventContext& context) {
              auto ev_ctx = to_events_event_context(
                  context, adapters_->event_context_storage(), get_datastore());
              return get_federation_handler()->send_invite(destination, event,
                                                           ev_ctx);
            };
        deps.hooks.kick_guest_users =
            [this](const std::vector<events::EventPtr>& current_state) {
              get_room_member_handler()->kick_guest_users(current_state);
            };
        deps.hooks.bump_presence_active_time =
            [this](const types::UserID& user,
                   const std::optional<std::string>& device_id) {
              get_presence_handler()->bump_presence_active_time(user,
                                                                device_id);
            };
        deps.hooks.acquire_read_write_lock =
            [this](const std::string& lock_name,
                   const std::string& lock_key,
                   bool write) {
              auto guard = std::make_shared<storage::main::ScopedLock>(
                  get_worker_locks_handler()->acquire_read_write_lock(
                      lock_name, lock_key, write));
              return std::shared_ptr<void>(guard, guard.get());
            };
        if (!config_->worker.is_main_process() ||
            config_->worker.events_shard_config.instances.size() > 1) {
          deps.hooks.send_events_client =
              replication::http::ReplicationSendEventsRestServlet::make_client(
                  adapters_->make_http_repl_runtime(*this));
        }
        deps.hooks.policy_hooks.ask_policy_server_to_sign_event =
            [this](const events::EventPtr& event, bool verify) {
              if (event) {
                get_room_policy_handler()->ask_policy_server_to_sign_event(
                    *event, verify);
              }
            };
        deps.hooks.policy_hooks.is_event_allowed =
            [this](const events::EventPtr& event) {
              return !event ||
                     get_room_policy_handler()->is_event_allowed(*event);
            };
        deps.hooks.external_cache.is_enabled = [this]() {
          return get_external_cache()->is_enabled();
        };
        deps.hooks.external_cache.set = [this](const std::string& cache_name,
                                               const std::string& key,
                                               const pcp::Json& value,
                                               std::int64_t expiry_ms) {
          get_external_cache()->set(cache_name, key, value, expiry_ms);
        };
        deps.hooks.run_background_process = [this](const std::string& desc,
                                                   std::function<void()> task) {
          run_as_background_process(desc, std::move(task));
        };
        return std::make_shared<handlers::EventCreationHandler>(
            std::move(deps));
      });
}

std::shared_ptr<handlers::MessageHandler> HomeServer::get_message_handler() {
  return get_or_build("message_handler", message_handler_, [this]() {
    handlers::MessageHandlerDeps deps;
    deps.config = config_.get();
    deps.clock = clock_.get();
    deps.auth = get_auth();
    deps.state_handler = get_state_handler();
    deps.store = get_datastore();
    deps.storage_controllers = get_storage_controllers();
    deps.event_serializer = get_event_client_serializer();
    deps.pagination_handler = get_pagination_handler().get();
    deps.event_handler = get_event_handler().get();
    deps.server_name = hostname_;
    deps.hs = this;
    deps.hooks.kick_guest_users =
        [this](const std::vector<events::EventPtr>& current_state) {
          get_room_member_handler()->kick_guest_users(current_state);
        };
    deps.hooks.run_background_process = [this](const std::string& desc,
                                               std::function<void()> task) {
      run_as_background_process(desc, std::move(task));
    };
    return std::make_shared<handlers::MessageHandler>(std::move(deps));
  });
}

std::shared_ptr<handlers::EventHandler> HomeServer::get_event_handler() {
  return get_or_build("event_handler", event_handler_, [this]() {
    handlers::EventHandlerDeps deps;
    deps.clock = clock_.get();
    deps.store = get_datastore();
    deps.storage_controllers = get_storage_controllers();
    deps.visibility_storage = get_visibility_storage();
    deps.hs = this;
    return std::make_shared<handlers::EventHandler>(std::move(deps));
  });
}

std::shared_ptr<handlers::EventStreamHandler>
HomeServer::get_event_stream_handler() {
  return get_or_build("event_stream_handler", event_stream_handler_, [this]() {
    handlers::EventStreamHandlerDeps deps;
    deps.clock = clock_.get();
    deps.store = get_datastore();
    deps.notifier = get_notifier();
    deps.state_handler = get_state_handler();
    deps.server_notices_sender = get_server_notices_sender();
    deps.event_serializer = get_event_client_serializer();
    deps.hs = this;
    deps.presence_hooks.user_syncing =
        [this](const std::string& user_id,
               const std::optional<std::string>& device_id,
               bool affect_presence,
               std::string_view /*presence_state*/) -> std::shared_ptr<void> {
      auto guard = std::make_shared<handlers::BasePresenceHandler::SyncGuard>(
          get_presence_handler()->user_syncing(user_id, device_id,
                                               affect_presence));
      return std::shared_ptr<void>(guard, guard.get());
    };
    deps.presence_hooks.get_states =
        [this](const std::vector<std::string>& user_ids) {
          auto states_map =
              get_presence_handler()->current_state_for_users(user_ids);
          std::vector<api::UserPresenceState> out;
          out.reserve(states_map.size());
          for (const auto& uid : user_ids) {
            if (auto it = states_map.find(uid); it != states_map.end()) {
              out.push_back(std::move(it->second));
            }
          }
          return out;
        };
    return std::make_shared<handlers::EventStreamHandler>(std::move(deps));
  });
}

std::shared_ptr<handlers::PaginationHandler>
HomeServer::get_pagination_handler() {
  return get_or_build("pagination_handler", pagination_handler_, [this]() {
    handlers::PaginationHandlerDeps deps;
    deps.config = config_.get();
    deps.clock = clock_.get();
    deps.auth = get_auth();
    deps.store = get_datastore();
    deps.storage_controllers = get_storage_controllers();
    deps.event_serializer = get_event_client_serializer();
    deps.event_sources = get_event_sources();
    deps.task_scheduler = get_task_scheduler();
    deps.visibility_storage = get_visibility_storage();
    deps.server_name = hostname_;
    deps.is_mine_id = [this](std::string_view uid) { return is_mine_id(uid); };
    deps.hs = this;

    deps.hooks.maybe_backfill = [this](const std::string& room_id,
                                       std::int64_t current_depth,
                                       std::int64_t limit) {
      return get_federation_handler()->maybe_backfill(room_id, current_depth,
                                                      limit);
    };
    deps.hooks.shutdown_room =
        [this](const std::string& room_id,
               const types::ShutdownRoomParams& params,
               const std::optional<types::ShutdownRoomResponse>& existing_result,
               std::function<void(const pcp::Json&)> update_result_fn) {
          return get_room_shutdown_handler()->shutdown_room(
              room_id, params, existing_result, std::move(update_result_fn));
        };
    deps.hooks.get_bundled_aggregations =
        [this](const std::vector<events::FilteredEvent>& filtered_events,
               const std::string& user_id) {
          return get_relations_handler()->get_bundled_aggregations(
              filtered_events, user_id);
        };
    deps.hooks.acquire_read_write_lock =
        [this](const std::string& lock_name,
               const std::string& lock_key,
               bool write) {
          auto guard = std::make_shared<storage::main::ScopedLock>(
              get_worker_locks_handler()->acquire_read_write_lock(
                  lock_name, lock_key, write));
          return std::shared_ptr<void>(guard, guard.get());
        };
    deps.hooks.acquire_multi_read_write_lock =
        [this](const std::vector<std::pair<std::string, std::string>>& locks,
               bool write) {
          auto guard =
              std::make_shared<storage::main::MultiLockGuard>(
                  get_worker_locks_handler()->acquire_multi_read_write_lock(
                      locks, write));
          return std::shared_ptr<void>(guard, guard.get());
        };
    deps.hooks.run_background_process = [this](const std::string& desc,
                                               std::function<void()> task) {
      run_as_background_process(desc, std::move(task));
    };
    return std::make_shared<handlers::PaginationHandler>(std::move(deps));
  });
}

std::shared_ptr<handlers::DelayedEventsHandler>
HomeServer::get_delayed_events_handler() {
  return get_or_build(
      "delayed_events_handler", delayed_events_handler_, [this]() {
        ensure_adapters_locked();
        auto cbs = get_module_api_callbacks();
        handlers::DelayedEventsHandlerDeps deps;
        deps.config = config_.get();
        deps.clock = clock_.get();
        deps.store = get_datastore();
        deps.storage_controllers = get_storage_controllers();
        deps.auth = get_auth();
        deps.event_auth_handler = get_event_auth_handler();
        deps.event_creation_handler = get_event_creation_handler().get();
        deps.spam_checker_module_callbacks =
            std::shared_ptr<module_api::SpamCheckerModuleApiCallbacks>(
                cbs, &cbs->spam_checker);
        deps.request_ratelimiter = get_request_ratelimiter();
        deps.ratelimit_store = adapters_->ratelimit_store.get();
        deps.ratelimit_callbacks = &cbs->ratelimit;
        deps.server_name = hostname_;
        deps.hs = this;

        deps.hooks.validate_builder =
            [this](const api::RoomVersion& room_version,
                   const pcp::Json& key_values) {
              (void)get_event_builder_factory()->for_room_version(room_version,
                                                                  key_values);
            };
        deps.hooks.create_event = [this](const types::Requester& requester,
                                         const pcp::Json& event_dict) {
          auto [ev, created] =
              get_event_creation_handler()->create_event(requester, event_dict);
          if (created.is_unpersisted()) {
            return std::make_pair(std::move(ev),
                                  std::move(created.as_unpersisted()));
          }
          const auto& p = created.as_persisted();
          state::UnpersistedEventContext u(
              get_storage_controllers()->state,
              p.state_group_before_event,
              p.rejected.has_value() ? std::nullopt : p.state_group(),
              p.state_delta_due_to_event(),
              std::nullopt,
              std::nullopt,
              p.partial_state,
              std::nullopt);
          return std::make_pair(std::move(ev), std::move(u));
        };
        deps.hooks.create_and_send_nonmember_event =
            [this](const types::Requester& requester,
                   const pcp::Json& event_dict,
                   const std::optional<std::string>& txn_id,
                   const std::optional<std::string>& delay_id) {
              return get_event_creation_handler()
                  ->create_and_send_nonmember_event(
                      requester,
                      event_dict,
                      /*prev_event_ids=*/std::nullopt,
                      /*state_event_ids=*/std::nullopt,
                      /*ratelimit=*/true,
                      txn_id,
                      /*ignore_shadow_ban=*/false,
                      /*outlier=*/false,
                      /*depth=*/std::nullopt,
                      /*prev_state_events=*/std::nullopt,
                      delay_id);
            };
        deps.hooks.update_membership =
            [this](const types::Requester& requester,
                   const types::UserID& target,
                   const std::string& room_id,
                   const std::string& action,
                   const pcp::Json& content,
                   std::optional<std::int64_t> origin_server_ts,
                   const std::optional<std::string>& delay_id) {
              return get_room_member_handler()->update_membership(
                  requester,
                  target,
                  room_id,
                  action,
                  /*txn_id=*/std::nullopt,
                  /*remote_room_hosts=*/{},
                  /*third_party_signed=*/std::nullopt,
                  /*ratelimit=*/true,
                  std::optional<pcp::Json>(content),
                  /*new_room=*/false,
                  /*require_consent=*/true,
                  /*outlier=*/false,
                  /*prev_event_ids=*/std::nullopt,
                  /*state_event_ids=*/std::nullopt,
                  /*depth=*/std::nullopt,
                  origin_server_ts,
                  /*prev_state_events=*/std::nullopt,
                  delay_id);
            };
        if (!config_->worker.is_main_process()) {
          auto repl_rt = adapters_->make_http_repl_runtime(*this);
          deps.hooks.repl_added_client =
              replication::http::ReplicationAddedDelayedEventRestServlet::
                  make_client(repl_rt);
          deps.hooks.repl_cancel_all_for_user_client =
              replication::http::
                  ReplicationCancelDelayedEventsForUserRestServlet::make_client(
                      std::move(repl_rt));
        }
        deps.hooks.run_background_process = [this](const std::string& desc,
                                                   std::function<void()> task) {
          run_as_background_process(desc, std::move(task));
        };
        return std::make_shared<handlers::DelayedEventsHandler>(
            std::move(deps));
      });
}

// ============================================================================
// Комнаты и членство
// ============================================================================

std::shared_ptr<handlers::RoomCreationHandler>
HomeServer::get_room_creation_handler() {
  return get_or_build(
      "room_creation_handler", room_creation_handler_, [this]() {
        ensure_adapters_locked();
        auto cbs = get_module_api_callbacks();
        handlers::RoomCreationHandlerDeps deps;
        deps.config = config_.get();
        deps.clock = clock_.get();
        deps.hostname = hostname_;
        deps.store = get_datastore();
        deps.state_store = get_state_store();
        deps.storage_controllers = get_storage_controllers();
        deps.auth = get_auth().get();
        deps.auth_blocking = get_auth_blocking().get();
        deps.request_ratelimiter = get_request_ratelimiter().get();
        deps.ratelimit_callbacks = &cbs->ratelimit;
        deps.spam_checker_callbacks = &cbs->spam_checker;
        deps.third_party_event_rules = &cbs->third_party_event_rules;
        deps.event_creation_handler = adapters_->room_event_creation.get();
        deps.event_auth_handler = adapters_->room_event_auth.get();
        deps.directory_handler = adapters_->room_directory.get();
        deps.room_member_handler = get_room_member_handler().get();
        deps.replication = get_replication_data_handler().get();
        deps.state_group_store_adapter =
            adapters_->event_context_state_store.get();
        deps.hs = this;
        return std::make_shared<handlers::RoomCreationHandler>(std::move(deps));
      });
}

std::shared_ptr<handlers::RoomShutdownHandler>
HomeServer::get_room_shutdown_handler() {
  return get_or_build(
      "room_shutdown_handler", room_shutdown_handler_, [this]() {
        ensure_adapters_locked();
        auto cbs = get_module_api_callbacks();
        handlers::RoomShutdownHandlerDeps deps;
        deps.config = config_.get();
        deps.hostname = hostname_;
        deps.room_member_handler = get_room_member_handler().get();
        deps.room_creation_handler = get_room_creation_handler().get();
        deps.replication = get_replication_data_handler().get();
        deps.third_party_rules = &cbs->third_party_event_rules;
        deps.event_creation_handler = adapters_->room_event_creation.get();
        deps.store = get_datastore();
        deps.hs = this;
        return std::make_shared<handlers::RoomShutdownHandler>(std::move(deps));
      });
}

std::shared_ptr<handlers::RoomContextHandler>
HomeServer::get_room_context_handler() {
  return get_or_build("room_context_handler", room_context_handler_, [this]() {
    ensure_adapters_locked();
    handlers::RoomContextHandlerDeps deps;
    deps.config = config_.get();
    deps.clock = clock_.get();
    deps.auth = get_auth().get();
    deps.store = get_datastore();
    deps.storage_controllers = get_storage_controllers();
    deps.relations_handler = adapters_->room_relations.get();
    deps.visibility_storage = get_visibility_storage().get();
    deps.hs = this;
    return std::make_shared<handlers::RoomContextHandler>(std::move(deps));
  });
}

std::shared_ptr<handlers::TimestampLookupHandler>
HomeServer::get_timestamp_lookup_handler() {
  return get_or_build(
      "timestamp_lookup_handler", timestamp_lookup_handler_, [this]() {
        ensure_adapters_locked();
        handlers::TimestampLookupHandlerDeps deps;
        deps.store = get_datastore();
        deps.state_handler = get_state_handler().get();
        deps.federation_client = get_federation_client().get();
        deps.federation_event_handler = adapters_->room_federation_event.get();
        deps.storage_controllers = get_storage_controllers();
        deps.hs = this;
        return std::make_shared<handlers::TimestampLookupHandler>(
            std::move(deps));
      });
}

std::shared_ptr<handlers::RoomMemberHandler>
HomeServer::get_room_member_handler() {
  return get_or_build(
      "room_member_handler",
      room_member_handler_,
      [this]() -> std::shared_ptr<handlers::RoomMemberHandler> {
        ensure_adapters_locked();
        auto cbs = get_module_api_callbacks();
        handlers::RoomMemberHandlerDeps base;
        base.config = config_.get();
        base.clock = clock_.get();
        base.hostname = hostname_;
        base.instance_name = instance_name_;
        base.store = get_datastore();
        base.storage_controllers = get_storage_controllers();
        base.auth = get_auth().get();
        base.state_handler = get_state_handler().get();
        base.notifier = get_notifier().get();
        base.task_scheduler = get_task_scheduler().get();
        base.request_ratelimiter = get_request_ratelimiter().get();
        base.ratelimit_callbacks = &cbs->ratelimit;
        base.spam_checker_callbacks = &cbs->spam_checker;
        base.third_party_event_rules = &cbs->third_party_event_rules;
        base.federation_handler = adapters_->member_federation.get();
        base.directory_handler = adapters_->member_directory.get();
        base.identity_handler = adapters_->member_identity.get();
        base.profile_handler = adapters_->member_profile.get();
        base.event_creation_handler = adapters_->member_event_creation.get();
        base.account_data_handler = adapters_->member_account_data.get();
        base.event_auth_handler = adapters_->member_event_auth.get();
        base.worker_lock_handler = adapters_->member_worker_lock.get();
        base.hs = this;

        if (!config_->worker.is_main_process()) {
          auto repl_rt = adapters_->make_http_repl_runtime(*this);
          base.replication_runtime = repl_rt;
          base.copy_push_client =
              replication::http::ReplicationCopyPusherRestServlet::make_client(
                  repl_rt);
          handlers::RoomMemberWorkerHandlerDeps wdeps;
          wdeps.base = std::move(base);
          wdeps.remote_join_client =
              replication::http::ReplicationRemoteJoinRestServlet::make_client(
                  repl_rt);
          wdeps.remote_knock_client =
              replication::http::ReplicationRemoteKnockRestServlet::make_client(
                  repl_rt);
          wdeps.remote_reject_client =
              replication::http::ReplicationRemoteRejectInviteRestServlet::
                  make_client(repl_rt);
          wdeps.remote_rescind_client =
              replication::http::ReplicationRemoteRescindKnockRestServlet::
                  make_client(repl_rt);
          wdeps.notify_change_client =
              replication::http::ReplicationUserJoinedLeftRoomRestServlet::
                  make_client(std::move(repl_rt));
          return std::make_shared<handlers::RoomMemberWorkerHandler>(
              std::move(wdeps));
        }

        handlers::RoomMemberMasterHandlerDeps mdeps;
        mdeps.base = std::move(base);
        mdeps.distributor = get_distributor().get();
        return std::make_shared<handlers::RoomMemberMasterHandler>(
            std::move(mdeps));
      });
}

std::shared_ptr<handlers::RoomForgetterHandler>
HomeServer::get_room_forgetter_handler() {
  return get_or_build(
      "room_forgetter_handler", room_forgetter_handler_, [this]() {
        handlers::RoomForgetterHandlerDeps deps;
        deps.config = config_.get();
        deps.server_name = hostname_;
        deps.store = get_datastore();
        deps.storage_controllers = get_storage_controllers();
        deps.clock = clock_.get();
        deps.notifier = get_notifier().get();
        deps.room_member_handler = get_room_member_handler().get();
        deps.hs = this;
        return std::make_shared<handlers::RoomForgetterHandler>(
            std::move(deps));
      });
}

std::shared_ptr<handlers::RoomPolicyHandler>
HomeServer::get_room_policy_handler() {
  return get_or_build("room_policy_handler", room_policy_handler_, [this]() {
    ensure_adapters_locked();
    handlers::RoomPolicyHandlerDeps deps;
    deps.hostname = hostname_;
    deps.store = get_datastore();
    deps.storage_controllers = get_storage_controllers();
    deps.event_auth_handler = adapters_->member_event_auth.get();
    deps.federation_client = get_federation_client().get();
    deps.keyring = get_keyring().get();
    deps.hs = this;
    return std::make_shared<handlers::RoomPolicyHandler>(std::move(deps));
  });
}

// ============================================================================
// Синхронизация (/sync, /initialSync, Sliding Sync)
// ============================================================================

std::shared_ptr<handlers::SyncHandler> HomeServer::get_sync_handler() {
  return get_or_build("sync_handler", sync_handler_, [this]() {
    ensure_adapters_locked();
    handlers::SyncHandlerDeps deps;
    deps.store = get_datastore();
    deps.storage_controllers = get_storage_controllers();
    deps.notifier = get_notifier();
    deps.event_sources = get_event_sources();
    deps.clock = clock_;
    deps.config = config_.get();
    deps.server_name = hostname_;
    deps.is_mine_id = [this](std::string_view uid) { return is_mine_id(uid); };
    deps.auth_blocking = get_auth_blocking();
    deps.presence_handler = adapters_->sync_presence;
    deps.relations_handler = adapters_->sync_relations;
    deps.push_rules_handler = adapters_->sync_push_rules;
    deps.device_handler = adapters_->sync_device;
    deps.visibility_storage = get_visibility_storage();
    deps.hs = this;
    return std::make_shared<handlers::SyncHandler>(std::move(deps));
  });
}

std::shared_ptr<handlers::InitialSyncHandler>
HomeServer::get_initial_sync_handler() {
  return get_or_build("initial_sync_handler", initial_sync_handler_, [this]() {
    ensure_adapters_locked();
    handlers::InitialSyncHandlerDeps deps;
    deps.store = get_datastore();
    deps.storage_controllers = get_storage_controllers();
    deps.event_sources = get_event_sources();
    deps.auth = get_auth();
    deps.clock = clock_;
    deps.event_serializer = get_event_client_serializer();
    deps.visibility_storage = get_visibility_storage();
    deps.presence_handler = adapters_->initial_sync_presence;
    deps.state_handler = get_state_handler();
    deps.config = config_.get();
    deps.server_name = hostname_;
    deps.hs = this;
    return std::make_shared<handlers::InitialSyncHandler>(std::move(deps));
  });
}

std::shared_ptr<handlers::SlidingSyncHandler>
HomeServer::get_sliding_sync_handler() {
  return get_or_build("sliding_sync_handler", sliding_sync_handler_, [this]() {
    handlers::SlidingSyncHandlerDependencies deps;
    deps.server_name = hostname_;
    deps.clock = clock_.get();
    deps.config = config_.get();
    deps.store = get_datastore();
    deps.storage_controllers = get_storage_controllers();
    deps.auth_blocking = get_auth_blocking();
    deps.notifier = get_notifier();
    deps.event_sources = get_event_sources();
    deps.visibility_storage = get_visibility_storage();
    deps.event_serializer = get_event_client_serializer();
    deps.bundled_aggregations_provider =
        [this](const std::vector<events::FilteredEvent>& filtered_events,
               const std::string& user_id) {
          return get_relations_handler()->get_bundled_aggregations(
              filtered_events, user_id);
        };
    deps.device_list_changes_provider =
        [this](const std::string& user_id,
               const types::StreamToken& from_token) {
          return get_device_handler()->get_user_ids_changed(user_id,
                                                            from_token);
        };
    deps.push_rules_provider = [this](const types::UserID& user) {
      return get_push_rules_handler()->push_rules_for_user(user);
    };
    deps.rooms_to_exclude_globally = config_->server.rooms_to_exclude_from_sync;
    deps.is_mine_id = [this](std::string_view uid) { return is_mine_id(uid); };
    deps.relations_handler = get_relations_handler().get();
    deps.device_handler = get_device_handler().get();
    deps.push_rules_handler = get_push_rules_handler().get();
    deps.hs = this;
    return std::make_shared<handlers::SlidingSyncHandler>(std::move(deps));
  });
}

// ============================================================================
// Федерация (обработчики бизнес-логики)
// ============================================================================

std::shared_ptr<handlers::FederationEventHandler>
HomeServer::get_federation_event_handler() {
  return get_or_build(
      "federation_event_handler", federation_event_handler_, [this]() {
        ensure_adapters_locked();
        auto cbs = get_module_api_callbacks();
        handlers::FederationEventHandler::Dependencies deps;
        deps.config = config_.get();
        deps.clock = clock_.get();
        deps.server_name = hostname_;
        deps.instance_name = instance_name_;
        deps.is_mine_id = [this](std::string_view uid) {
          return is_mine_id(uid);
        };
        deps.is_mine_server_name = [this](std::string_view name) {
          return is_mine_server_name(name);
        };
        deps.store = get_datastore();
        deps.storage_controllers = get_storage_controllers();
        deps.federation_client = get_federation_client();
        deps.state_handler = get_state_handler();
        deps.state_resolution_handler = get_state_resolution_handler();
        deps.notifier = get_notifier();
        deps.bulk_push_rule_evaluator = get_bulk_push_rule_evaluator();
        deps.third_party_event_rules =
            std::shared_ptr<module_api::ThirdPartyEventRulesModuleApiCallbacks>(
                cbs, &cbs->third_party_event_rules);
        deps.device_list_updater =
            get_device_handler()->device_list_updater();
        deps.event_auth_handler = adapters_->event_auth_for_fed;
        deps.event_creation_handler = adapters_->event_creation_for_fed;
        deps.room_member_handler = adapters_->room_member_for_fed;
        deps.message_handler = adapters_->message_for_fed;
        deps.worker_locks = adapters_->worker_locks_for_fed;
        if (!config_->worker.is_main_process() ||
            config_->worker.events_shard_config.instances.size() > 1) {
          deps.replication_runtime = adapters_->make_http_repl_runtime(*this);
        }
        return std::make_shared<handlers::FederationEventHandler>(
            std::move(deps));
      });
}

std::shared_ptr<handlers::FederationHandler>
HomeServer::get_federation_handler() {
  return get_or_build("federation_handler", federation_handler_, [this]() {
    ensure_adapters_locked();
    auto cbs = get_module_api_callbacks();
    handlers::FederationHandler::Dependencies deps;
    deps.config = config_.get();
    deps.clock = clock_.get();
    deps.server_name = hostname_;
    deps.instance_name = instance_name_;
    deps.signing_key = crypto::SigningKey::from_config(get_signing_key());
    deps.is_mine_id = [this](std::string_view uid) { return is_mine_id(uid); };
    deps.is_mine_server_name = [this](std::string_view name) {
      return is_mine_server_name(name);
    };
    deps.store = get_datastore();
    deps.storage_controllers = get_storage_controllers();
    deps.federation_client = get_federation_client();
    deps.state_handler = get_state_handler();
    deps.notifier = get_notifier();
    deps.event_builder_factory = get_event_builder_factory();
    deps.http_client = get_proxied_blocklisted_http_client();
    deps.spam_checker =
        std::shared_ptr<module_api::SpamCheckerModuleApiCallbacks>(
            cbs, &cbs->spam_checker);
    deps.third_party_event_rules =
        std::shared_ptr<module_api::ThirdPartyEventRulesModuleApiCallbacks>(
            cbs, &cbs->third_party_event_rules);
    deps.device_handler = get_device_handler();
    deps.federation_event_handler = get_federation_event_handler();
    deps.event_auth_handler = adapters_->event_auth_for_fed;
    deps.event_creation_handler = adapters_->event_creation_for_fed;
    deps.room_member_handler = adapters_->room_member_for_fed;
    deps.worker_locks = adapters_->worker_locks_for_fed;
    if (!config_->worker.is_main_process() ||
        config_->worker.events_shard_config.instances.size() > 1) {
      deps.replication_runtime = adapters_->make_http_repl_runtime(*this);
    }
    return std::make_shared<handlers::FederationHandler>(std::move(deps));
  });
}

// ============================================================================
// Присутствие, набор текста, квитанции и маркер прочтения
// ============================================================================

std::shared_ptr<handlers::PresenceRouter> HomeServer::get_presence_router() {
  return get_or_build("presence_router", presence_router_, [this]() {
    return std::make_shared<handlers::PresenceRouter>(get_datastore(), *config_,
                                                      hostname_);
  });
}

std::shared_ptr<handlers::BasePresenceHandler>
HomeServer::get_presence_handler() {
  return get_or_build(
      "presence_handler",
      presence_handler_,
      [this]() -> std::shared_ptr<handlers::BasePresenceHandler> {
        ensure_adapters_locked();
        handlers::PresenceHandlerDependencies deps;
        deps.config = config_.get();
        deps.clock = clock_.get();
        deps.store = get_datastore();
        deps.storage_controllers = get_storage_controllers();
        deps.notifier = get_notifier();
        deps.federation_sender = get_federation_sender();
        deps.federation_registry = get_federation_registry();
        deps.replication_command_handler = get_replication_command_handler();
        deps.presence_router = get_presence_router();
        deps.instance_name = instance_name_;
        deps.homeserver_instance_id = instance_id_;
        deps.start_background_tasks = true;

        if (is_writer_for_stream(*config_, config_->worker.writers.presence)) {
          return std::make_shared<handlers::PresenceHandler>(std::move(deps));
        }
        deps.replication_runtime = adapters_->make_http_repl_runtime(*this);
        return std::make_shared<handlers::WorkerPresenceHandler>(
            std::move(deps));
      });
}

std::shared_ptr<handlers::FollowerTypingHandler>
HomeServer::get_typing_handler() {
  return get_or_build(
      "typing_handler",
      typing_handler_,
      [this]() -> std::shared_ptr<handlers::FollowerTypingHandler> {
        handlers::TypingHandlerDependencies deps;
        deps.config = config_.get();
        deps.clock = clock_.get();
        deps.store = get_datastore();
        deps.storage_controllers = get_storage_controllers();
        deps.notifier = get_notifier();
        deps.federation_sender = get_federation_sender();
        deps.federation_registry = get_federation_registry();
        deps.auth = get_auth();
        deps.distributor = get_distributor();
        deps.is_host_in_room_fn = [this](const std::string& room_id,
                                         const std::string& host) {
          return get_event_auth_handler()->is_host_in_room(room_id, host);
        };
        deps.instance_name = instance_name_;
        deps.start_background_tasks = true;

        if (is_writer_for_stream(*config_, config_->worker.writers.typing)) {
          return std::make_shared<handlers::TypingWriterHandler>(
              std::move(deps));
        }
        return std::make_shared<handlers::FollowerTypingHandler>(
            std::move(deps));
      });
}

std::shared_ptr<handlers::TypingWriterHandler>
HomeServer::get_typing_writer_handler() {
  return std::dynamic_pointer_cast<handlers::TypingWriterHandler>(
      get_typing_handler());
}

std::shared_ptr<handlers::ReceiptsHandler> HomeServer::get_receipts_handler() {
  return get_or_build("receipts_handler", receipts_handler_, [this]() {
    handlers::ReceiptsHandlerDependencies deps;
    deps.config = config_.get();
    deps.clock = clock_.get();
    deps.store = get_datastore();
    deps.storage_controllers = get_storage_controllers();
    deps.notifier = get_notifier();
    deps.federation_sender = get_federation_sender();
    deps.federation_registry = get_federation_registry();
    deps.pusher_pool = get_pusherpool();
    deps.is_host_in_room_fn = [this](const std::string& room_id,
                                     const std::string& host) {
      return get_event_auth_handler()->is_host_in_room(room_id, host);
    };
    deps.get_event_fn = [this](const types::UserID& user,
                               const std::string& room_id,
                               const std::string& event_id) -> events::EventPtr {
      auto filtered = get_event_handler()->get_event(user, room_id, event_id);
      if (filtered.has_value()) {
        return filtered->event;
      }
      return nullptr;
    };
    deps.instance_name = instance_name_;
    return std::make_shared<handlers::ReceiptsHandler>(std::move(deps));
  });
}

std::shared_ptr<handlers::ReadMarkerHandler>
HomeServer::get_read_marker_handler() {
  return get_or_build("read_marker_handler", read_marker_handler_, [this]() {
    return std::make_shared<handlers::ReadMarkerHandler>(
        get_datastore(), get_account_data_handler());
  });
}

// ============================================================================
// Устройства и сквозное шифрование (E2EE)
// ============================================================================

std::shared_ptr<handlers::DeviceHandler> HomeServer::get_device_handler() {
  return get_or_build(
      "device_handler",
      device_handler_,
      [this]() -> std::shared_ptr<handlers::DeviceHandler> {
        ensure_adapters_locked();
        handlers::DeviceHandlerDependencies deps;
        deps.config = config_.get();
        deps.clock = clock_;
        deps.store = get_datastore();
        deps.storage_controllers = get_storage_controllers();
        deps.notifier = get_notifier();
        deps.event_sources = get_event_sources();
        deps.task_scheduler = get_task_scheduler();
        deps.pusher_pool = get_pusherpool();
        deps.federation_registry = get_federation_registry();
        deps.federation_client = get_federation_client();
        deps.federation_sender = get_federation_sender();
        deps.as_api = get_application_service_api();
        deps.auth_handler = adapters_->auth_device;
        deps.account_data_handler = adapters_->account_data_device;
        deps.appservice_query_keys =
            [this](
                const std::map<std::string,
                               std::optional<std::vector<std::string>>>& query)
            -> pcp::Json {
          auto res = get_application_service_handler()->query_keys(query);
          pcp::Json out = pcp::Json::object();
          for (const auto& [uid, devices] : res) {
            pcp::Json dev_map = pcp::Json::object();
            for (const auto& [dev_id, keys] : devices) {
              dev_map[dev_id] = keys;
            }
            out[uid] = std::move(dev_map);
          }
          return out;
        };
        deps.server_name = hostname_;
        deps.instance_name = instance_name_;
        deps.should_send_federation = should_send_federation();
        deps.start_background_tasks = true;
        deps.hs = this;

        if (!is_writer_for_stream(*config_,
                                  config_->worker.writers.device_lists)) {
          auto repl_rt = adapters_->make_http_repl_runtime(*this);
          auto notify_dev =
              replication::http::ReplicationNotifyDeviceUpdateRestServlet::
                  make_client(repl_rt);
          auto notify_sig = replication::http::
              ReplicationNotifyUserSignatureUpdateRestServlet::make_client(
                  repl_rt);
          auto handle_new =
              replication::http::ReplicationHandleNewDeviceUpdateRestServlet::
                  make_client(repl_rt);
          auto handle_unpartial =
              replication::http::ReplicationDeviceHandleRoomUnPartialStated::
                  make_client(repl_rt);
          auto resync_client =
              replication::http::ReplicationMultiUserDevicesResyncRestServlet::
                  make_client(std::move(repl_rt));

          deps.replication_clients.notify_device_update =
              [notify_dev = std::move(notify_dev)](
                  const std::string& target,
                  const std::string& user_id,
                  const std::vector<std::string>& device_ids) {
                (void)notify_dev(user_id, device_ids, target);
              };
          deps.replication_clients.notify_user_signature_update =
              [notify_sig = std::move(notify_sig)](
                  const std::string& target,
                  const std::string& from_user_id,
                  const std::vector<std::string>& user_ids) {
                (void)notify_sig(from_user_id, user_ids, target);
              };
          deps.replication_clients.handle_new_device_update =
              [handle_new = std::move(handle_new)](const std::string& target) {
                (void)handle_new(target);
              };
          deps.replication_clients.handle_room_un_partial_stated =
              [handle_unpartial = std::move(handle_unpartial)](
                  const std::string& target, const std::string& room_id) {
                (void)handle_unpartial(room_id, target);
              };
          deps.replication_clients.multi_user_device_resync =
              [resync_client = std::move(resync_client)](
                  const std::string& target,
                  const std::vector<std::string>& user_ids) {
                const auto resp = resync_client(user_ids, target);
                std::map<std::string, std::optional<pcp::Json>> out;
                if (resp.is_object()) {
                  for (const auto& [k, v] : resp.items()) {
                    if (v.is_null()) {
                      out.emplace(k, std::nullopt);
                    } else {
                      out.emplace(k, v);
                    }
                  }
                }
                return out;
              };
          return std::make_shared<handlers::DeviceHandler>(std::move(deps));
        }

        return std::make_shared<handlers::DeviceWriterHandler>(std::move(deps));
      });
}

std::shared_ptr<handlers::DeviceMessageHandler>
HomeServer::get_device_message_handler() {
  return get_or_build(
      "device_message_handler", device_message_handler_, [this]() {
        auto cbs = get_module_api_callbacks();
        handlers::DeviceMessageHandlerDependencies deps;
        deps.config = config_.get();
        deps.clock = clock_;
        deps.store = get_datastore();
        deps.notifier = get_notifier();
        deps.device_handler = get_device_handler();
        deps.event_sources = get_event_sources();
        deps.federation_registry = get_federation_registry();
        deps.federation_sender = get_federation_sender();
        deps.ratelimit_callbacks = &cbs->ratelimit;
        deps.server_name = hostname_;
        deps.instance_name = instance_name_;
        deps.should_send_federation = should_send_federation();
        return std::make_shared<handlers::DeviceMessageHandler>(
            std::move(deps));
      });
}

std::shared_ptr<handlers::E2eKeysHandler> HomeServer::get_e2e_keys_handler() {
  return get_or_build("e2e_keys_handler", e2e_keys_handler_, [this]() {
    handlers::E2eKeysHandlerDependencies deps;
    deps.config = config_.get();
    deps.clock = clock_;
    deps.store = get_datastore();
    deps.federation_client = get_federation_client();
    deps.federation_registry = get_federation_registry();
    deps.device_handler = get_device_handler();
    deps.task_scheduler = get_task_scheduler();
    deps.as_api = get_application_service_api();
    deps.acquire_lock = [this](const std::string& lock_name,
                               const std::string& lock_key) {
      return get_worker_locks_handler()->acquire_lock(lock_name, lock_key);
    };
    deps.appservice_query_keys =
        [this](const handlers::DeviceKeysQueryMap& query) -> pcp::Json {
      auto res = get_application_service_handler()->query_keys(query);
      pcp::Json out = pcp::Json::object();
      for (const auto& [uid, devices] : res) {
        pcp::Json dev_map = pcp::Json::object();
        for (const auto& [dev_id, keys] : devices) {
          dev_map[dev_id] = keys;
        }
        out[uid] = std::move(dev_map);
      }
      return out;
    };
    deps.server_name = hostname_;
    deps.instance_name = instance_name_;
    deps.hs = this;
    return std::make_shared<handlers::E2eKeysHandler>(std::move(deps));
  });
}

std::shared_ptr<handlers::E2eRoomKeysHandler>
HomeServer::get_e2e_room_keys_handler() {
  return get_or_build(
      "e2e_room_keys_handler", e2e_room_keys_handler_, [this]() {
        handlers::E2eRoomKeysHandlerDependencies deps;
        deps.store = get_datastore();
        deps.hs = this;
        return std::make_shared<handlers::E2eRoomKeysHandler>(std::move(deps));
      });
}

// ============================================================================
// Профили, данные аккаунта и правила push
// ============================================================================

std::shared_ptr<handlers::ProfileHandler> HomeServer::get_profile_handler() {
  return get_or_build("profile_handler", profile_handler_, [this]() {
    ensure_adapters_locked();
    auto cbs = get_module_api_callbacks();
    handlers::ProfileHandlerDependencies deps;
    deps.config = config_.get();
    deps.clock = clock_.get();
    deps.store = get_datastore();
    deps.notifier = get_notifier();
    deps.federation_client = get_federation_client();
    deps.federation_registry = get_federation_registry();
    deps.media_repository = get_media_repository();
    deps.task_scheduler = get_task_scheduler();
    deps.third_party_rules =
        std::shared_ptr<module_api::ThirdPartyEventRulesModuleApiCallbacks>(
            cbs, &cbs->third_party_event_rules);
    deps.ratelimit_store = adapters_->ratelimit_store.get();
    deps.ratelimit_module_callbacks = &cbs->ratelimit;
    deps.on_local_profile_change_fn = [this](const std::string& user_id,
                                             const storage::ProfileInfo& prof) {
      get_user_directory_handler()->handle_local_profile_change(user_id, prof);
    };
    deps.update_membership_fn = [this](const types::Requester& requester,
                                       const types::UserID& target_user,
                                       const std::string& room_id,
                                       const std::string& membership,
                                       bool ratelimit) {
      (void)get_room_member_handler()->update_membership(
          requester,
          target_user,
          room_id,
          membership,
          /*txn_id=*/std::nullopt,
          /*remote_room_hosts=*/{},
          /*third_party_signed=*/std::nullopt,
          ratelimit);
    };
    deps.acquire_worker_lock_fn = [this](const std::string& lock_name,
                                         const std::string& lock_key) {
      auto guard = std::make_shared<storage::main::ScopedLock>(
          get_worker_locks_handler()->acquire_lock(lock_name, lock_key));
      return handlers::ScopedWorkerLock([guard]() mutable { guard.reset(); });
    };
    if (!config_->worker.is_main_process()) {
      deps.replication_runtime = adapters_->make_http_repl_runtime(*this);
    }
    deps.instance_name = instance_name_;
    return std::make_shared<handlers::ProfileHandler>(std::move(deps));
  });
}

std::shared_ptr<handlers::AccountDataHandler>
HomeServer::get_account_data_handler() {
  return get_or_build(
      "account_data_handler", account_data_handler_, [this]() {
        ensure_adapters_locked();
        handlers::AccountDataHandlerDependencies deps;
        deps.config = config_.get();
        deps.clock = clock_.get();
        deps.store = get_datastore();
        deps.notifier = get_notifier();
        if (!is_writer_for_stream(*config_,
                                  config_->worker.writers.account_data)) {
          deps.replication_runtime = adapters_->make_http_repl_runtime(*this);
        }
        deps.instance_name = instance_name_;
        return std::make_shared<handlers::AccountDataHandler>(std::move(deps));
      });
}

std::shared_ptr<handlers::PushRulesHandler>
HomeServer::get_push_rules_handler() {
  return get_or_build("push_rules_handler", push_rules_handler_, [this]() {
    return std::make_shared<handlers::PushRulesHandler>(
        *config_, get_datastore(), get_notifier());
  });
}

// ============================================================================
// Каталоги комнат и пользователей, поиск, связи и подписки на ветки
// ============================================================================

std::shared_ptr<handlers::RoomListHandler> HomeServer::get_room_list_handler() {
  return get_or_build("room_list_handler", room_list_handler_, [this]() {
    handlers::RoomListHandler::Dependencies deps;
    deps.server_name = hostname_;
    deps.config = config_.get();
    deps.store = get_datastore();
    deps.storage_controllers = get_storage_controllers();
    deps.clock = clock_.get();
    deps.federation_client = get_federation_client().get();
    deps.hs = this;
    return std::make_shared<handlers::RoomListHandler>(std::move(deps));
  });
}

std::shared_ptr<handlers::RoomSummaryHandler>
HomeServer::get_room_summary_handler() {
  return get_or_build("room_summary_handler", room_summary_handler_, [this]() {
    ensure_adapters_locked();
    auto cbs = get_module_api_callbacks();
    handlers::RoomSummaryHandler::Dependencies deps;
    deps.server_name = hostname_;
    deps.store = get_datastore();
    deps.storage_controllers = get_storage_controllers();
    deps.clock = clock_.get();
    deps.federation_client = get_federation_client().get();
    deps.ratelimit_store = adapters_->ratelimit_store.get();
    deps.ratelimit_callbacks = &cbs->ratelimit;
    deps.event_auth_hooks.has_restricted_join_rules =
        [this](const types::StateMap<std::string>& state_ids,
               const api::RoomVersion& room_version) {
          return get_event_auth_handler()->has_restricted_join_rules(
              state_ids, room_version);
        };
    deps.event_auth_hooks.get_rooms_that_allow_join =
        [this](const types::StateMap<std::string>& state_ids) {
          return get_event_auth_handler()->get_rooms_that_allow_join(state_ids);
        };
    deps.event_auth_hooks.is_user_in_rooms =
        [this](const std::vector<std::string>& room_ids,
               const std::string& user_id) {
          return get_event_auth_handler()->is_user_in_rooms(room_ids, user_id);
        };
    deps.event_auth_hooks.is_host_in_room = [this](const std::string& room_id,
                                                   const std::string& host) {
      return get_event_auth_handler()->is_host_in_room(room_id, host);
    };
    deps.hs = this;
    return std::make_shared<handlers::RoomSummaryHandler>(std::move(deps));
  });
}

std::shared_ptr<handlers::DirectoryHandler>
HomeServer::get_directory_handler() {
  return get_or_build("directory_handler", directory_handler_, [this]() {
    auto cbs = get_module_api_callbacks();
    handlers::DirectoryHandler::Dependencies deps;
    deps.server_name = hostname_;
    deps.config = config_.get();
    deps.store = get_datastore();
    deps.storage_controllers = get_storage_controllers();
    deps.auth = get_auth().get();
    deps.federation_client = get_federation_client().get();
    deps.federation_registry = get_federation_registry().get();
    deps.spam_checker = &cbs->spam_checker;
    deps.third_party_event_rules = &cbs->third_party_event_rules;
    deps.query_room_alias_exists = [this](const types::RoomAlias& alias) {
      return get_application_service_handler()->query_room_alias_exists(alias);
    };
    deps.create_and_send_nonmember_event =
        [this](const types::Requester& requester,
               const pcp::Json& event_dict,
               bool ratelimit) {
          (void)get_event_creation_handler()->create_and_send_nonmember_event(
              requester,
              event_dict,
              /*prev_event_ids=*/std::nullopt,
              /*state_event_ids=*/std::nullopt,
              ratelimit);
        };
    deps.hs = this;
    return std::make_shared<handlers::DirectoryHandler>(std::move(deps));
  });
}

std::shared_ptr<handlers::UserDirectoryHandler>
HomeServer::get_user_directory_handler() {
  return get_or_build(
      "user_directory_handler", user_directory_handler_, [this]() {
        auto cbs = get_module_api_callbacks();
        handlers::UserDirectoryHandler::Dependencies deps;
        deps.server_name = hostname_;
        deps.config = config_.get();
        deps.store = get_datastore();
        deps.storage_controllers = get_storage_controllers();
        deps.clock = clock_.get();
        deps.notifier = get_notifier().get();
        deps.federation_client = get_federation_client().get();
        deps.spam_checker = &cbs->spam_checker;
        deps.get_profile = [this](const std::string& user_id,
                                  bool /*ignore_backoff*/) {
          return get_profile_handler()->get_profile(
              types::UserID::from_string(user_id));
        };
        deps.background_runner = [this](const std::string& desc,
                                        std::function<void()> fn) {
          run_as_background_process(desc, std::move(fn));
        };
        deps.hs = this;
        return std::make_shared<handlers::UserDirectoryHandler>(
            std::move(deps));
      });
}

std::shared_ptr<handlers::SearchHandler> HomeServer::get_search_handler() {
  return get_or_build("search_handler", search_handler_, [this]() {
    handlers::SearchHandler::Dependencies deps;
    deps.config = config_.get();
    deps.store = get_datastore();
    deps.storage_controllers = get_storage_controllers();
    deps.auth = get_auth().get();
    deps.clock = clock_.get();
    deps.event_serializer = get_event_client_serializer().get();
    deps.relations_handler = get_relations_handler().get();
    deps.event_sources = get_event_sources().get();
    deps.visibility_storage = get_visibility_storage().get();
    deps.get_current_token = [this]() {
      return get_event_sources()->get_current_token();
    };
    deps.hs = this;
    return std::make_shared<handlers::SearchHandler>(std::move(deps));
  });
}

std::shared_ptr<handlers::RelationsHandler>
HomeServer::get_relations_handler() {
  return get_or_build("relations_handler", relations_handler_, [this]() {
    handlers::RelationsHandler::Dependencies deps;
    deps.config = config_.get();
    deps.store = get_datastore();
    deps.storage_controllers = get_storage_controllers();
    deps.auth = get_auth().get();
    deps.clock = clock_.get();
    deps.event_serializer = get_event_client_serializer().get();
    deps.visibility_storage = get_visibility_storage().get();
    deps.get_event = [this](const types::UserID& user,
                            const std::string& room_id,
                            const std::string& event_id) {
      return get_event_handler()->get_event(user, room_id, event_id);
    };
    deps.create_and_send_nonmember_event =
        [this](const types::Requester& requester,
               const pcp::Json& event_dict,
               bool ratelimit) {
          (void)get_event_creation_handler()->create_and_send_nonmember_event(
              requester,
              event_dict,
              /*prev_event_ids=*/std::nullopt,
              /*state_event_ids=*/std::nullopt,
              ratelimit);
        };
    deps.hs = this;
    return std::make_shared<handlers::RelationsHandler>(std::move(deps));
  });
}

std::shared_ptr<handlers::ThreadSubscriptionsHandler>
HomeServer::get_thread_subscriptions_handler() {
  return get_or_build("thread_subscriptions_handler",
                      thread_subscriptions_handler_, [this]() {
                        handlers::ThreadSubscriptionsHandler::Dependencies deps;
                        deps.store = get_datastore();
                        deps.storage_controllers = get_storage_controllers();
                        deps.auth = get_auth().get();
                        deps.notifier = get_notifier().get();
                        deps.visibility_storage = get_visibility_storage().get();
                        deps.get_event = [this](const types::UserID& user,
                                                const std::string& room_id,
                                                const std::string& event_id) {
                          return get_event_handler()->get_event(user, room_id,
                                                                event_id);
                        };
                        deps.hs = this;
                        return std::make_shared<
                            handlers::ThreadSubscriptionsHandler>(
                            std::move(deps));
                      });
}

// ============================================================================
// Администрирование, AS, жалобы, статистика, объявления, блокировки, MatrixRTC
// ============================================================================

std::shared_ptr<handlers::AdminHandler> HomeServer::get_admin_handler() {
  return get_or_build("admin_handler", admin_handler_, [this]() {
    handlers::AdminHandler::Dependencies deps;
    deps.config = config_.get();
    deps.server_name = hostname_;
    deps.store = get_datastore();
    deps.storage_controllers = get_storage_controllers();
    deps.clock = clock_;
    deps.task_scheduler = get_task_scheduler();
    deps.visibility_storage = get_visibility_storage();
    deps.get_devices_by_user = [this](const std::string& user_id) {
      return get_device_handler()->get_devices_by_user(user_id);
    };
    deps.create_and_send_nonmember_event =
        [this](
            const types::Requester& requester,
            const pcp::Json& event_dict,
            bool ratelimit,
            const std::optional<std::vector<std::string>>& prev_event_ids,
            const std::optional<std::vector<std::string>>& prev_state_events) {
          return get_event_creation_handler()->create_and_send_nonmember_event(
              requester,
              event_dict,
              prev_event_ids,
              /*state_event_ids=*/std::nullopt,
              ratelimit,
              /*txn_id=*/std::nullopt,
              /*ignore_shadow_ban=*/false,
              /*outlier=*/false,
              /*depth=*/std::nullopt,
              prev_state_events);
        };
    deps.is_mine_id = [this](std::string_view id) { return is_mine_id(id); };
    return std::make_shared<handlers::AdminHandler>(std::move(deps));
  });
}

std::shared_ptr<handlers::ApplicationServicesHandler>
HomeServer::get_application_service_handler() {
  return get_or_build(
      "application_service_handler", application_service_handler_, [this]() {
        handlers::ApplicationServicesHandler::Dependencies deps;
        deps.config = config_.get();
        deps.server_name = hostname_;
        deps.store = get_datastore();
        deps.clock = clock_;
        deps.as_api = get_application_service_api();
        deps.scheduler = get_application_service_scheduler();
        deps.event_sources = get_event_sources();
        deps.get_all_new_event_ids_stream =
            [this](std::int64_t from_id,
                   std::int64_t current_id,
                   std::int64_t limit) {
              const auto batch =
                  federation::detail::stream_get_all_new_event_ids_stream(
                      *get_datastore(), from_id, current_id, limit);
              std::vector<std::pair<std::string, std::optional<std::int64_t>>>
                  rows;
              rows = batch.event_to_received_ts;
              return std::make_pair(batch.next_id, std::move(rows));
            };
        deps.current_presence_for_users =
            [this](const std::vector<std::string>& user_ids) {
              return get_presence_handler()->current_state_for_users(user_ids);
            };
        deps.bg_runner = [this](std::string desc, std::function<void()> fn) {
          run_as_background_process(std::move(desc), std::move(fn));
        };
        return std::make_shared<handlers::ApplicationServicesHandler>(
            std::move(deps));
      });
}

std::shared_ptr<handlers::ReportsHandler> HomeServer::get_reports_handler() {
  return get_or_build("reports_handler", reports_handler_, [this]() {
    ensure_adapters_locked();
    auto cbs = get_module_api_callbacks();
    handlers::ReportsHandler::Dependencies deps;
    deps.config = config_.get();
    deps.server_name = hostname_;
    deps.store = get_datastore();
    deps.clock = clock_;
    deps.ratelimit_store = adapters_->ratelimit_store.get();
    deps.ratelimit_callbacks = &cbs->ratelimit;
    return std::make_shared<handlers::ReportsHandler>(std::move(deps));
  });
}

std::shared_ptr<handlers::StatsHandler> HomeServer::get_stats_handler() {
  return get_or_build("stats_handler", stats_handler_, [this]() {
    handlers::StatsHandler::Dependencies deps;
    deps.config = config_.get();
    deps.server_name = hostname_;
    deps.store = get_datastore();
    deps.storage_controllers = get_storage_controllers();
    deps.clock = clock_;
    deps.notifier = get_notifier();
    deps.bg_runner = [this](std::string desc, std::function<void()> fn) {
      run_as_background_process(std::move(desc), std::move(fn));
    };
    deps.run_background_tasks = config_->worker.run_background_tasks;
    deps.stats_enabled = config_->stats.stats_enabled;
    return std::make_shared<handlers::StatsHandler>(std::move(deps));
  });
}

std::shared_ptr<handlers::ServerAnnouncementsHandler>
HomeServer::get_server_announcements_handler() {
  return get_or_build("server_announcements_handler",
                      server_announcements_handler_, [this]() {
                        handlers::ServerAnnouncementsHandler::Dependencies deps;
                        deps.config = config_.get();
                        deps.server_name = hostname_;
                        deps.store = get_datastore();
                        deps.storage_controllers = get_storage_controllers();
                        deps.create_room =
                            [this](const types::Requester& requester,
                                   const pcp::Json& room_cfg,
                                   bool ratelimit,
                                   const pcp::Json& creator_join_profile,
                                   bool ignore_forced_encryption) {
                              return std::get<0>(
                                  get_room_creation_handler()->create_room(
                                      requester, room_cfg, ratelimit,
                                      std::optional<pcp::Json>(creator_join_profile),
                                      ignore_forced_encryption));
                            };
                        deps.update_membership =
                            [this](const types::Requester& requester,
                                   const types::UserID& target,
                                   const std::string& room_id,
                                   const std::string& action,
                                   bool ratelimit,
                                   const std::optional<pcp::Json>& content) {
                              (void)get_room_member_handler()
                                  ->update_membership(
                                      requester,
                                      target,
                                      room_id,
                                      action,
                                      /*txn_id=*/std::nullopt,
                                      /*remote_room_hosts=*/{},
                                      /*third_party_signed=*/std::nullopt,
                                      ratelimit,
                                      content);
                            };
                        deps.create_and_send_nonmember_event =
                            [this](const types::Requester& requester,
                                   const pcp::Json& event_dict,
                                   bool ratelimit,
                                   const std::optional<std::string>& txn_id) {
                              return get_event_creation_handler()
                                  ->create_and_send_nonmember_event(
                                      requester,
                                      event_dict,
                                      /*prev_event_ids=*/std::nullopt,
                                      /*state_event_ids=*/std::nullopt,
                                      ratelimit,
                                      txn_id);
                            };
                        return std::make_shared<
                            handlers::ServerAnnouncementsHandler>(
                            std::move(deps));
                      });
}

std::shared_ptr<handlers::WorkerLocksHandler>
HomeServer::get_worker_locks_handler() {
  return get_or_build("worker_locks_handler", worker_locks_handler_, [this]() {
    handlers::WorkerLocksHandler::Dependencies deps;
    deps.config = config_.get();
    deps.instance_name = instance_name_;
    deps.store = get_datastore();
    deps.notifier = get_notifier();
    deps.clock = clock_;
    deps.start_cleanup_loop = true;
    return std::make_shared<handlers::WorkerLocksHandler>(std::move(deps));
  });
}

std::shared_ptr<handlers::MatrixRtcLiveKitHandler>
HomeServer::get_matrixrtc_livekit_handler() {
  return get_or_build(
      "matrixrtc_livekit_handler", matrixrtc_livekit_handler_, [this]() {
        handlers::MatrixRtcLiveKitHandler::Dependencies deps;
        deps.config = config_.get();
        deps.server_name = hostname_;
        deps.store = get_datastore();
        deps.federation_client = get_federation_http_client();
        deps.is_mine_server_name = [this](std::string_view name) {
          return is_mine_server_name(name);
        };
        return std::make_shared<handlers::MatrixRtcLiveKitHandler>(
            std::move(deps));
      });
}

// ============================================================================
// Внешняя аутентификация (SSO, OIDC, CAS, SAML, JWT), Identity и Email
// ============================================================================

std::shared_ptr<handlers::SsoHandler> HomeServer::get_sso_handler() {
  return get_or_build("sso_handler", sso_handler_, [this]() {
    handlers::SsoHandlerDependencies deps;
    deps.config = config_.get();
    deps.clock = clock_.get();
    deps.store = get_datastore();
    deps.http_client = get_proxied_blocklisted_http_client();
    deps.media_repo = get_media_repository();
    deps.macaroon_generator = get_macaroon_generator().get();
    deps.auth_blocking = get_auth_blocking().get();
    deps.homeserver = this;

    deps.register_user_fn =
        [this](const std::string& localpart,
               const std::vector<std::pair<std::string, std::string>>& threepids,
               const std::optional<std::string>& default_display_name,
               const std::vector<std::pair<std::string, std::string>>&
                   external_ids,
               const std::optional<std::string>& consent_version,
               bool approved,
               bool shadow_banned) {
          handlers::RegisterUserOptions opts;
          opts.localpart = localpart;
          opts.default_display_name = default_display_name;
          opts.approved = approved;
          opts.shadow_banned = shadow_banned;
          opts.consent_version = consent_version;
          for (const auto& [medium, address] : threepids) {
            if (medium == "email") {
              opts.bind_emails.push_back(address);
            }
          }
          const std::string user_id =
              get_registration_handler()->register_user(opts);
          for (const auto& [auth_provider, remote_user_id] : external_ids) {
            get_datastore()->registration->record_user_external_id(
                auth_provider, remote_user_id, user_id);
          }
          return user_id;
        };
    deps.check_user_exists_fn = [this](const std::string& user_id) {
      return get_auth_handler()->check_user_exists(user_id);
    };
    deps.validate_username_fn = [this](const std::string& localpart) {
      (void)get_registration_handler()->check_username(localpart);
    };
    deps.delete_devices_fn = [this](const std::string& user_id,
                                    const std::vector<std::string>& device_ids) {
      get_device_handler()->delete_devices(user_id, device_ids);
    };
    deps.set_displayname_fn = [this](const types::UserID& target_user,
                                     const types::Requester& requester,
                                     const std::string& displayname,
                                     bool by_admin) {
      get_profile_handler()->set_displayname(target_user, requester,
                                             displayname, by_admin);
    };
    deps.set_avatar_url_fn = [this](const types::UserID& target_user,
                                    const types::Requester& requester,
                                    const std::string& avatar_url,
                                    bool by_admin) {
      get_profile_handler()->set_avatar_url(target_user, requester, avatar_url,
                                            by_admin);
    };
    deps.check_registration_spam_fn =
        [this](const std::optional<std::pair<std::string, std::string>>&
                   email_threepid,
               const std::string& username,
               const std::vector<std::pair<std::string, std::string>>&
                   request_info,
               const std::pair<std::string, std::string>& auth_provider_id) {
          std::optional<pcp::Json> email_json;
          if (email_threepid.has_value()) {
            pcp::Json obj = pcp::Json::object();
            obj["medium"] = email_threepid->first;
            obj["address"] = email_threepid->second;
            email_json = std::move(obj);
          }
          return get_module_api_callbacks()
              ->spam_checker.check_registration_for_spam(
                  email_json, username, request_info, auth_provider_id.first);
        };
    deps.on_sso_login_complete_fn = [this](const std::string& user_id,
                                           const std::string& auth_provider_id,
                                           bool /*new_user*/) {
      get_account_validity_handler()->on_user_login(
          user_id, std::string("sso"), auth_provider_id);
    };
    deps.start_background_tasks = true;
    return std::make_shared<handlers::SsoHandler>(std::move(deps));
  });
}

std::shared_ptr<handlers::OidcHandler> HomeServer::get_oidc_handler() {
  return get_or_build("oidc_handler", oidc_handler_, [this]() {
    return std::make_shared<handlers::OidcHandler>(
        *config_,
        *clock_,
        get_proxied_http_client(),
        *get_macaroon_generator(),
        *get_sso_handler(),
        /*register_with_sso=*/true);
  });
}

std::shared_ptr<handlers::CasHandler> HomeServer::get_cas_handler() {
  return get_or_build("cas_handler", cas_handler_, [this]() {
    return std::make_shared<handlers::CasHandler>(
        *config_,
        get_proxied_http_client(),
        *get_sso_handler(),
        /*register_with_sso=*/true);
  });
}

std::shared_ptr<handlers::SamlHandler> HomeServer::get_saml_handler() {
  return get_or_build("saml_handler", saml_handler_, [this]() {
    return std::make_shared<handlers::SamlHandler>(
        *config_,
        *clock_,
        *get_sso_handler(),
        /*custom_mapping_provider=*/nullptr,
        /*register_with_sso=*/true,
        /*start_background_tasks=*/true);
  });
}

std::shared_ptr<handlers::JwtHandler> HomeServer::get_jwt_handler() {
  return get_or_build("jwt_handler", jwt_handler_, [this]() {
    handlers::JwtHandlerDependencies deps;
    deps.config = config_.get();
    deps.clock = clock_.get();
    deps.store = get_datastore();
    deps.register_user_fn =
        [this](const std::string& localpart,
               const std::optional<std::string>& display_name) {
          handlers::RegisterUserOptions opts;
          opts.localpart = localpart;
          opts.default_display_name = display_name;
          return get_registration_handler()->register_user(opts);
        };
    deps.check_user_exists_fn = [this](const std::string& user_id) {
      return get_auth_handler()->check_user_exists(user_id);
    };
    return std::make_shared<handlers::JwtHandler>(std::move(deps));
  });
}

std::shared_ptr<handlers::IdentityHandler> HomeServer::get_identity_handler() {
  return get_or_build("identity_handler", identity_handler_, [this]() {
    ensure_adapters_locked();
    auto cbs = get_module_api_callbacks();
    handlers::IdentityHandlerDependencies deps;
    deps.config = config_.get();
    deps.clock = clock_.get();
    deps.store = get_datastore();
    deps.http_client = get_proxied_blocklisted_http_client();
    deps.trusted_http_client = get_proxied_http_client();
    deps.federation_client = get_federation_http_client();
    deps.ratelimit_store = adapters_->ratelimit_store.get();
    deps.ratelimit_callbacks = &cbs->ratelimit;
    return std::make_shared<handlers::IdentityHandler>(std::move(deps));
  });
}

std::shared_ptr<handlers::SendEmailHandler>
HomeServer::get_send_email_handler() {
  return get_or_build("send_email_handler", send_email_handler_, [this]() {
    return std::make_shared<handlers::SendEmailHandler>(*config_, *clock_);
  });
}

// ============================================================================
// Регистрация веб-ресурсов модулей, shutdown-хуков, фоновых процессов и
// диагностика слушателей/завершения
// ============================================================================

void HomeServer::register_module_web_resource(
    std::string path, std::shared_ptr<http::RestServlet> resource) {
  if (!resource) {
    return;
  }
  auto wrapper = std::make_shared<RestServletHttpResource>(
      clock_.get(), config_.get(), std::move(resource));
  register_module_web_resource(std::move(path),
                               std::static_pointer_cast<http::HttpResource>(
                                   std::move(wrapper)));
}

void HomeServer::register_module_web_resource(
    std::string path, std::shared_ptr<http::HttpResource> resource) {
  if (!resource) {
    return;
  }
  std::lock_guard<std::mutex> llock(lifecycle_mutex_);
  module_web_resources_[std::move(path)] = std::move(resource);
}

std::map<std::string, std::shared_ptr<http::HttpResource>>
HomeServer::get_module_web_resources() const {
  std::lock_guard<std::mutex> llock(lifecycle_mutex_);
  return module_web_resources_;
}

void HomeServer::register_sync_shutdown_handler(
    std::function<void()> handler) {
  if (!handler) {
    return;
  }
  std::lock_guard<std::mutex> llock(lifecycle_mutex_);
  sync_shutdown_handlers_.push_back(std::move(handler));
}

void HomeServer::register_async_shutdown_handler(
    std::function<void()> handler) {
  if (!handler) {
    return;
  }
  std::lock_guard<std::mutex> llock(lifecycle_mutex_);
  async_shutdown_handlers_.push_back(std::move(handler));
}

void HomeServer::run_as_background_process(std::string desc,
                                           std::function<void()> func) {
  if (!func || shutting_down_.load(std::memory_order_acquire)) {
    return;
  }
  auto fut = std::async(
      std::launch::async,
      [desc = std::move(desc), fn = std::move(func)]() mutable {
        try {
          fn();
        } catch (const std::exception& e) {
          server_logger()->error("Background process '{}' failed: {}", desc,
                                 e.what());
        } catch (...) {
          server_logger()->error(
              "Background process '{}' failed with unknown exception", desc);
        }
      });

  std::lock_guard<std::mutex> llock(lifecycle_mutex_);
  // Убираем уже завершившиеся futures, чтобы список не рос неограниченно.
  background_futures_.erase(
      std::remove_if(background_futures_.begin(),
                     background_futures_.end(),
                     [](const std::future<void>& f) {
                       return !f.valid() ||
                              f.wait_for(std::chrono::seconds(0)) ==
                                  std::future_status::ready;
                     }),
      background_futures_.end());
  background_futures_.push_back(std::move(fut));
}

std::vector<std::shared_ptr<http::SynapseSite>> HomeServer::get_listeners()
    const {
  std::lock_guard<std::mutex> llock(lifecycle_mutex_);
  return listeners_;
}

ShutdownInfo HomeServer::get_shutdown_info() const {
  std::lock_guard<std::mutex> llock(lifecycle_mutex_);
  return shutdown_info_;
}

}  // namespace pcp
