#pragma once

// Клиентские REST-сервлеты профилей, каталогов комнат и пользователей, правил push,
// пушеров (включая отписку по ссылке), VoIP/TURN, MatrixRTC, Rendezvous (MSC4108/MSC4388),
// сторонних сетей (3PE), аутентифицированных медиа (v1/media), appservice ping и
// проксирования сервисов приложений MSC4512 (namespace pcp::rest::client).
//
// Полный перевод на C++23 модулей Matrix Synapse v1.167.1:
// - synapse/rest/client/profile.py                    (ProfileRestServlet, ProfileFieldRestServlet,
//                                                      ProfileQueryRestServlet)
// - synapse/rest/client/directory.py                  (ClientDirectoryServer, ClientDirectoryListServer,
//                                                      ClientAppserviceDirectoryListServer)
// - synapse/rest/client/user_directory.py             (UserDirectorySearchRestServlet)
// - synapse/rest/client/push_rule.py                  (PushRuleRestServlet)
// - synapse/rest/client/pusher.py                     (PushersRestServlet, PushersSetRestServlet,
//                                                      LegacyPushersRemoveRestServlet)
// - synapse/rest/synapse/client/unsubscribe.py        (UnsubscribeResource)
// - synapse/rest/client/voip.py                       (VoipRestServlet)
// - synapse/rest/client/matrixrtc.py                  (MatrixRTCTransportsRestServlet,
//                                                      UnstableMatrixRTCTransportsRestServlet,
//                                                      MatrixRTCLiveKitGetTokenRestServlet,
//                                                      MatrixRTCLiveKitDelegateDelayedLeaveRestServlet)
// - synapse/rest/client/rendezvous.py                 (MSC4108DelegationRendezvousServlet,
//   + synapse/rest/synapse/client/rendezvous.py        MSC4108RendezvousServlet,
//   + rust/src/rendezvous/{mod,session}.rs             MSC4108RendezvousSessionServlet,
//   + rust/src/msc4388_rendezvous/{mod,session}.rs     MSC4388CreateRendezvousServlet,
//                                                      MSC4388UpdateRendezvousServlet,
//                                                      MSC4388SendRendezvousServlet)
// - synapse/rest/client/thirdparty.py                 (ThirdPartyProtocolsServlet,
//                                                      ThirdPartyProtocolServlet,
//                                                      ThirdPartyUserServlet,
//                                                      ThirdPartyLocationServlet)
// - synapse/rest/client/media.py                      (PreviewURLServlet, MediaConfigResource,
//                                                      ThumbnailResource, DownloadResource)
// - synapse/rest/client/appservice_ping.py            (AppservicePingRestServlet)
// - synapse/rest/client/appservice_proxy.py           (register_appservice_proxy_servlets)
// - synapse/rest/client/appservice_federation_proxy.py (AppserviceFederationProxyRestServlet)

#include "pcp/pch.hpp"

#include "pcp/api/auth.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/ratelimiting.hpp"
#include "pcp/http/server.hpp"
#include "pcp/http/servlet.hpp"
#include "pcp/http/site.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/async_helpers.hpp"
#include "pcp/util/clock.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp {
class HomeServer;
class Notifier;
}  // namespace pcp

namespace pcp::appservice {
class ApplicationServiceApi;
class ApplicationServiceScheduler;
}  // namespace pcp::appservice

namespace pcp::handlers {
class ApplicationServicesHandler;
class AuthRatelimitStoreAdapter;
class DirectoryHandler;
class MatrixRtcLiveKitHandler;
class ProfileHandler;
class PushRulesHandler;
class UserDirectoryHandler;
}  // namespace pcp::handlers

namespace pcp::media {
class MediaRepository;
}  // namespace pcp::media

namespace pcp::module_api {
class MediaRepositoryModuleApiCallbacks;
}  // namespace pcp::module_api

namespace pcp::push {
class PusherPool;
}  // namespace pcp::push

namespace pcp::storage::main {
class DataStore;
}  // namespace pcp::storage::main

namespace pcp::util {
class MacaroonGenerator;
}  // namespace pcp::util

namespace pcp::rest::client {

// ============================================================================
// Константы профилей MSC4536 (synapse/rest/client/profile.py)
// ============================================================================

inline constexpr std::size_t PROFILE_QUERY_MAX_TARGET_USERS = 100;
inline constexpr std::size_t PROFILE_QUERY_MAX_FIELD_NAMES = 30;

// ============================================================================
// Сервлеты профилей пользователей (synapse/rest/client/profile.py)
// ============================================================================

// GET /_matrix/client/(v1|r0|v3|unstable)/profile/{userId}
class ProfileRestServlet final : public pcp::http::RestServlet {
 public:
  explicit ProfileRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "ProfileRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::handlers::ProfileHandler> profile_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// GET/PUT/DELETE /_matrix/client/.../profile/{userId}/{fieldName}
class ProfileFieldRestServlet final : public pcp::http::RestServlet {
 public:
  explicit ProfileFieldRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "ProfileFieldRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "PUT", "DELETE"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_DELETE(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::handlers::ProfileHandler> profile_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  bool include_profile_updates_in_sync_ = false;
};

// POST /_matrix/client/unstable/org.matrix.msc4536/profile/query
class ProfileQueryRestServlet final : public pcp::http::RestServlet {
 public:
  explicit ProfileQueryRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "ProfileQueryRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::handlers::ProfileHandler> profile_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// ============================================================================
// Сервлеты каталога псевдонимов и публикации комнат (synapse/rest/client/directory.py)
// ============================================================================

// GET/PUT/DELETE /_matrix/client/(v1|r0|v3|unstable)/directory/room/{roomAlias}
class ClientDirectoryServer final : public pcp::http::RestServlet {
 public:
  explicit ClientDirectoryServer(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "ClientDirectoryServer";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "PUT", "DELETE"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_DELETE(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::handlers::DirectoryHandler> directory_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// GET/PUT /_matrix/client/(v1|r0|v3|unstable)/directory/list/room/{roomId}
class ClientDirectoryListServer final : public pcp::http::RestServlet {
 public:
  explicit ClientDirectoryListServer(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "ClientDirectoryListServer";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "PUT"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::handlers::DirectoryHandler> directory_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// PUT/DELETE /_matrix/client/(v1|r0|v3|unstable)/directory/list/appservice/{networkId}/{roomId}
class ClientAppserviceDirectoryListServer final : public pcp::http::RestServlet {
 public:
  explicit ClientAppserviceDirectoryListServer(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "ClientAppserviceDirectoryListServer";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"PUT", "DELETE"};
  }

  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_DELETE(pcp::http::SynapseRequest& request) override;

 private:
  pcp::http::ServletResult edit(pcp::http::SynapseRequest& request,
                                const std::string& network_id,
                                const std::string& room_id,
                                std::string_view visibility);

  // Хранится для паритета с upstream (directory.py), в обработчике не используется.
  [[maybe_unused]] std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::handlers::DirectoryHandler> directory_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// ============================================================================
// Сервлет поиска в каталоге пользователей (synapse/rest/client/user_directory.py)
// ============================================================================

// POST /_matrix/client/(r0|v3|unstable)/user_directory/search
class UserDirectorySearchRestServlet final : public pcp::http::RestServlet {
 public:
  explicit UserDirectorySearchRestServlet(pcp::HomeServer& hs);
  ~UserDirectorySearchRestServlet() override;

  [[nodiscard]] std::string servlet_name() const override {
    return "UserDirectorySearchRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::UserDirectoryHandler> user_directory_handler_;
  // Хранилище-адаптер должно жить дольше Ratelimiter (используется через указатель в ctor).
  [[maybe_unused]] std::unique_ptr<pcp::handlers::AuthRatelimitStoreAdapter> ratelimit_store_;
  std::unique_ptr<pcp::api::Ratelimiter> per_user_limiter_;
};

// ============================================================================
// Сервлет управления правилами push-уведомлений (synapse/rest/client/push_rule.py)
// ============================================================================

// GET/PUT/DELETE /_matrix/client/(v1|r0|v3|unstable)/pushrules/...
class PushRuleRestServlet final : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view SLIGHTLY_PEDANTIC_TRAILING_SLASH_ERROR =
      "Unrecognised request: You probably wanted a trailing slash";

  explicit PushRuleRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "PushRuleRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "PUT", "DELETE"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_DELETE(pcp::http::SynapseRequest& request) override;

 private:
  std::pair<int, pcp::Json> handle_put(pcp::http::SynapseRequest& request,
                                       const std::string& path,
                                       const std::string& user_id);
  std::pair<int, pcp::Json> handle_delete(pcp::http::SynapseRequest& request,
                                          const std::string& path,
                                          const std::string& user_id);

  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  // Хранится для паритета с upstream (push_rule.py), в обработчике не используется.
  [[maybe_unused]] std::shared_ptr<pcp::Notifier> notifier_;
  std::shared_ptr<pcp::handlers::PushRulesHandler> push_rules_handler_;
  bool is_push_worker_ = true;
  pcp::util::Linearizer push_rule_linearizer_;
};

// ============================================================================
// Сервлеты пушеров и отписки от email-уведомлений
// (synapse/rest/client/pusher.py + synapse/rest/synapse/client/unsubscribe.py)
// ============================================================================

// GET /_matrix/client/(v1|r0|v3|unstable)/pushers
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
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// POST /_matrix/client/(v1|r0|v3|unstable)/pushers/set
class PushersSetRestServlet final : public pcp::http::RestServlet {
 public:
  explicit PushersSetRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "PushersSetRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::Notifier> notifier_;
  std::shared_ptr<pcp::push::PusherPool> pusher_pool_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// HTML-ресурс отписки от email-уведомлений (synapse/rest/synapse/client/unsubscribe.py).
class UnsubscribeResource final : public pcp::http::DirectServeHtmlResource {
 public:
  static constexpr std::string_view SUCCESS_HTML =
      "<html><body>You have been unsubscribed</body><html>";

  explicit UnsubscribeResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string resource_name() const override {
    return "UnsubscribeResource";
  }

  void handle_unsubscribe(pcp::http::SynapseRequest& request);

 protected:
  pcp::http::ServletResult async_render_GET(
      pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult async_render_POST(
      pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::Notifier> notifier_;
  std::shared_ptr<pcp::push::PusherPool> pusher_pool_;
  std::shared_ptr<pcp::util::MacaroonGenerator> macaroon_generator_;
};

// GET /_matrix/client/unstable/pushers/remove (устаревшая ссылка отписки из email)
class LegacyPushersRemoveRestServlet final : public pcp::http::RestServlet {
 public:
  explicit LegacyPushersRemoveRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "LegacyPushersRemoveRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<UnsubscribeResource> unsubscribe_;
};

// ============================================================================
// Сервлет VoIP / TURN (synapse/rest/client/voip.py)
// ============================================================================

// GET /_matrix/client/(v1|r0|v3|unstable)/voip/turnServer
class VoipRestServlet final : public pcp::http::RestServlet {
 public:
  explicit VoipRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "VoipRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// ============================================================================
// Сервлеты MatrixRTC (MSC4143 / MSC4195, synapse/rest/client/matrixrtc.py)
// ============================================================================

// GET /_matrix/client/v1/rtc/transports
class MatrixRTCTransportsRestServlet final : public pcp::http::RestServlet {
 public:
  explicit MatrixRTCTransportsRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "MatrixRTCTransportsRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::vector<pcp::Json> transports_;
};

// GET /_matrix/client/unstable/org.matrix.msc4143/rtc/transports
class UnstableMatrixRTCTransportsRestServlet final : public pcp::http::RestServlet {
 public:
  explicit UnstableMatrixRTCTransportsRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "UnstableMatrixRTCTransportsRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::vector<pcp::Json> transports_;
};

// POST /_matrix/client/(v1|unstable/io.element.msc4195)/rtc/livekit/get_token
class MatrixRTCLiveKitGetTokenRestServlet final : public pcp::http::RestServlet {
 public:
  explicit MatrixRTCLiveKitGetTokenRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "MatrixRTCLiveKitGetTokenRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::api::RequestRatelimiter> ratelimiter_;
  std::shared_ptr<pcp::handlers::MatrixRtcLiveKitHandler> handler_;
};

// POST /_matrix/client/(v1|unstable/io.element.msc4195)/rtc/livekit/delegate_delayed_leave
class MatrixRTCLiveKitDelegateDelayedLeaveRestServlet final
    : public pcp::http::RestServlet {
 public:
  explicit MatrixRTCLiveKitDelegateDelayedLeaveRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "MatrixRTCLiveKitDelegateDelayedLeaveRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::api::RequestRatelimiter> ratelimiter_;
};

// ============================================================================
// Обработчики и сервлеты Rendezvous (MSC4108 и MSC4388)
// (synapse/rest/client/rendezvous.py, synapse/rest/synapse/client/rendezvous.py,
//  rust/src/rendezvous/*, rust/src/msc4388_rendezvous/*)
// ============================================================================

// Потокобезопасный обработчик сессий MSC4108 в памяти (перевод rust/src/rendezvous).
class MSC4108RendezvousHandler {
 public:
  static constexpr std::size_t DEFAULT_CAPACITY = 100;
  static constexpr std::uint64_t DEFAULT_MAX_CONTENT_LENGTH = 4ULL * 1024ULL;
  static constexpr std::int64_t DEFAULT_EVICTION_INTERVAL_MS = 60LL * 1000LL;
  static constexpr std::int64_t DEFAULT_TTL_MS = 60LL * 1000LL;

  MSC4108RendezvousHandler(pcp::HomeServer& hs,
                           std::size_t capacity = DEFAULT_CAPACITY,
                           std::uint64_t max_content_length = DEFAULT_MAX_CONTENT_LENGTH,
                           std::int64_t eviction_interval_ms = DEFAULT_EVICTION_INTERVAL_MS,
                           std::int64_t ttl_ms = DEFAULT_TTL_MS);
  ~MSC4108RendezvousHandler();

  MSC4108RendezvousHandler(const MSC4108RendezvousHandler&) = delete;
  MSC4108RendezvousHandler& operator=(const MSC4108RendezvousHandler&) = delete;

  void handle_post(pcp::http::SynapseRequest& request);
  void handle_get(pcp::http::SynapseRequest& request, std::string_view id);
  void handle_put(pcp::http::SynapseRequest& request, std::string_view id);
  void handle_delete(pcp::http::SynapseRequest& request, std::string_view id);

  // Удаляет просроченные и избыточные сессии (вызывается периодически через Clock).
  void evict();

 private:
  struct Session {
    std::array<std::uint8_t, 32> hash{};
    std::vector<std::uint8_t> data;
    std::string content_type;
    std::int64_t last_modified_ms = 0;
    std::int64_t expires_ms = 0;

    [[nodiscard]] bool expired(std::int64_t now_ms) const noexcept {
      return expires_ms <= now_ms;
    }
    [[nodiscard]] std::string etag() const;
    void update(std::vector<std::uint8_t> new_data,
                std::string new_content_type,
                std::int64_t now_ms);
  };

  struct State {
    pcp::util::Clock* clock = nullptr;
    std::string base_uri;
    std::size_t capacity = DEFAULT_CAPACITY;
    std::uint64_t max_content_length = DEFAULT_MAX_CONTENT_LENGTH;
    std::int64_t ttl_ms = DEFAULT_TTL_MS;
    std::mutex mutex;
    std::map<std::string, Session> sessions;
  };

  [[nodiscard]] static std::string check_input_headers(
      const pcp::http::SynapseRequest& request,
      std::uint64_t max_content_length);
  static void evict_locked(State& state, std::int64_t now_ms);
  static void prepare_headers(pcp::http::SynapseRequest& request,
                              const Session& session);
  [[nodiscard]] static pcp::api::HttpHeaders prepare_error_headers(
      const Session& session);

  std::shared_ptr<State> state_;
  std::shared_ptr<pcp::util::LoopingCall> evict_loop_;
};

// Потокобезопасный обработчик сессий MSC4388 в памяти (перевод rust/src/msc4388_rendezvous).
class MSC4388RendezvousHandler {
 public:
  static constexpr std::size_t DEFAULT_MAX_UNAUTH_SESSIONS = 1000;
  static constexpr std::uint64_t DEFAULT_MAX_CONTENT_LENGTH = 4ULL * 1024ULL;
  static constexpr std::int64_t DEFAULT_EVICTION_INTERVAL_MS = 60LL * 1000LL;
  static constexpr std::int64_t DEFAULT_TTL_MS = 2LL * 60LL * 1000LL;
  static constexpr std::size_t MAX_RECORDED_TRANSACTIONS = 100;

  MSC4388RendezvousHandler(
      pcp::HomeServer& hs,
      std::size_t max_unauthenticated_sessions = DEFAULT_MAX_UNAUTH_SESSIONS,
      std::uint64_t max_content_length = DEFAULT_MAX_CONTENT_LENGTH,
      std::int64_t eviction_interval_ms = DEFAULT_EVICTION_INTERVAL_MS,
      std::int64_t ttl_ms = DEFAULT_TTL_MS);
  ~MSC4388RendezvousHandler();

  MSC4388RendezvousHandler(const MSC4388RendezvousHandler&) = delete;
  MSC4388RendezvousHandler& operator=(const MSC4388RendezvousHandler&) = delete;

  [[nodiscard]] std::pair<int, pcp::Json> handle_post(
      const pcp::http::SynapseRequest& request, bool authenticated);
  [[nodiscard]] std::pair<int, pcp::Json> handle_get(
      std::string_view id, const pcp::http::SynapseRequest& request);
  [[nodiscard]] std::pair<int, pcp::Json> handle_put(
      std::string_view id,
      std::string_view txn_id,
      const pcp::http::SynapseRequest& request);
  [[nodiscard]] std::pair<int, pcp::Json> handle_delete(std::string_view id);

  void evict();

 private:
  struct Session {
    std::string id;
    std::string data;
    std::uint64_t sequence = 0;
    std::deque<std::pair<pcp::types::OpaqueIdentifier, std::string>> transactions;
    std::int64_t last_modified_ms = 0;
    std::int64_t expires_ms = 0;
    bool authenticated = false;

    [[nodiscard]] bool expired(std::int64_t now_ms) const noexcept {
      return expires_ms <= now_ms;
    }
    [[nodiscard]] std::string sequence_token() const {
      return std::to_string(sequence);
    }
    [[nodiscard]] std::optional<std::string> transaction_outcome(
        const pcp::types::OpaqueIdentifier& txn_id) const;
    [[nodiscard]] std::optional<std::string> send(
        const pcp::types::OpaqueIdentifier& txn_id,
        std::string_view expected_sequence_token,
        std::string new_data,
        std::int64_t now_ms);
    [[nodiscard]] pcp::Json post_response(std::int64_t now_ms) const;
    [[nodiscard]] pcp::Json get_response(std::int64_t now_ms) const;
  };

  struct State {
    pcp::util::Clock* clock = nullptr;
    std::size_t unauthenticated_sessions = 0;
    std::size_t max_unauthenticated_sessions = DEFAULT_MAX_UNAUTH_SESSIONS;
    std::uint64_t max_content_length = DEFAULT_MAX_CONTENT_LENGTH;
    std::int64_t ttl_ms = DEFAULT_TTL_MS;
    std::mutex mutex;
    std::map<std::string, Session> sessions;
  };

  static void evict_locked(State& state, std::int64_t now_ms);

  std::shared_ptr<State> state_;
  std::shared_ptr<pcp::util::LoopingCall> evict_loop_;
};

// POST /_matrix/client/unstable/org.matrix.msc4108/rendezvous (307 delegation)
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

// POST /_matrix/client/unstable/org.matrix.msc4108/rendezvous
class MSC4108RendezvousServlet final : public pcp::http::RestServlet {
 public:
  MSC4108RendezvousServlet(
      pcp::HomeServer& hs,
      std::shared_ptr<MSC4108RendezvousHandler> handler);
  ~MSC4108RendezvousServlet() override;

  [[nodiscard]] std::string servlet_name() const override {
    return "MSC4108RendezvousServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<MSC4108RendezvousHandler> handler_;
  // Хранилище-адаптер должно жить дольше Ratelimiter (используется через указатель в ctor).
  [[maybe_unused]] std::unique_ptr<pcp::handlers::AuthRatelimitStoreAdapter> ratelimit_store_;
  std::unique_ptr<pcp::api::Ratelimiter> create_ratelimiter_;
};

// GET/PUT/DELETE /_synapse/client/rendezvous/{sessionId} (MSC4108)
class MSC4108RendezvousSessionServlet final : public pcp::http::RestServlet {
 public:
  MSC4108RendezvousSessionServlet(
      pcp::HomeServer& hs,
      std::shared_ptr<MSC4108RendezvousHandler> handler);
  ~MSC4108RendezvousSessionServlet() override;

  [[nodiscard]] std::string servlet_name() const override {
    return "MSC4108RendezvousSessionServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "PUT", "DELETE"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_DELETE(pcp::http::SynapseRequest& request) override;

 private:
  std::string prepare(const pcp::http::SynapseRequest& request);

  std::shared_ptr<MSC4108RendezvousHandler> handler_;
  // Хранилище-адаптер должно жить дольше Ratelimiter (используется через указатель в ctor).
  [[maybe_unused]] std::unique_ptr<pcp::handlers::AuthRatelimitStoreAdapter> ratelimit_store_;
  std::unique_ptr<pcp::api::Ratelimiter> requests_ratelimiter_;
};

// GET/POST /_matrix/client/unstable/io.element.msc4388/rendezvous
class MSC4388CreateRendezvousServlet final : public pcp::http::RestServlet {
 public:
  MSC4388CreateRendezvousServlet(
      pcp::HomeServer& hs,
      std::shared_ptr<MSC4388RendezvousHandler> handler,
      std::shared_ptr<pcp::handlers::AuthRatelimitStoreAdapter> ratelimit_store,
      std::shared_ptr<pcp::api::Ratelimiter> create_ratelimiter,
      std::shared_ptr<pcp::api::Ratelimiter> requests_ratelimiter);

  [[nodiscard]] std::string servlet_name() const override {
    return "MSC4388CreateRendezvousServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "POST"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::optional<pcp::types::Requester> get_requester(
      pcp::http::SynapseRequest& request);
  [[nodiscard]] bool can_create(
      const std::optional<pcp::types::Requester>& requester) const noexcept;

  std::shared_ptr<MSC4388RendezvousHandler> handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  bool require_authentication_ = false;
  // Хранилище-адаптер удерживается, чтобы лимитеры не потеряли указатель на него.
  [[maybe_unused]] std::shared_ptr<pcp::handlers::AuthRatelimitStoreAdapter> ratelimit_store_;
  std::shared_ptr<pcp::api::Ratelimiter> create_ratelimiter_;
  std::shared_ptr<pcp::api::Ratelimiter> requests_ratelimiter_;
};

// GET/DELETE /_matrix/client/unstable/io.element.msc4388/rendezvous/{rendezvousId}
class MSC4388UpdateRendezvousServlet final : public pcp::http::RestServlet {
 public:
  MSC4388UpdateRendezvousServlet(
      std::shared_ptr<MSC4388RendezvousHandler> handler,
      std::shared_ptr<pcp::handlers::AuthRatelimitStoreAdapter> ratelimit_store,
      std::shared_ptr<pcp::api::Ratelimiter> requests_ratelimiter);

  [[nodiscard]] std::string servlet_name() const override {
    return "MSC4388UpdateRendezvousServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "DELETE"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_DELETE(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<MSC4388RendezvousHandler> handler_;
  // Хранилище-адаптер удерживается, чтобы лимитер не потерял указатель на него.
  [[maybe_unused]] std::shared_ptr<pcp::handlers::AuthRatelimitStoreAdapter> ratelimit_store_;
  std::shared_ptr<pcp::api::Ratelimiter> requests_ratelimiter_;
};

// PUT /_matrix/client/unstable/io.element.msc4388/rendezvous/{rendezvousId}/{txnId}
class MSC4388SendRendezvousServlet final : public pcp::http::RestServlet {
 public:
  MSC4388SendRendezvousServlet(
      std::shared_ptr<MSC4388RendezvousHandler> handler,
      std::shared_ptr<pcp::handlers::AuthRatelimitStoreAdapter> ratelimit_store,
      std::shared_ptr<pcp::api::Ratelimiter> requests_ratelimiter);

  [[nodiscard]] std::string servlet_name() const override {
    return "MSC4388SendRendezvousServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"PUT"};
  }

  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<MSC4388RendezvousHandler> handler_;
  // Хранилище-адаптер удерживается, чтобы лимитер не потерял указатель на него.
  [[maybe_unused]] std::shared_ptr<pcp::handlers::AuthRatelimitStoreAdapter> ratelimit_store_;
  std::shared_ptr<pcp::api::Ratelimiter> requests_ratelimiter_;
};

// ============================================================================
// Сервлеты сторонних сетей 3PE (synapse/rest/client/thirdparty.py)
// ============================================================================

// GET /_matrix/client/(r0|v3|unstable)/thirdparty/protocols
class ThirdPartyProtocolsServlet final : public pcp::http::RestServlet {
 public:
  explicit ThirdPartyProtocolsServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "ThirdPartyProtocolsServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::ApplicationServicesHandler> appservice_handler_;
};

// GET /_matrix/client/(r0|v3|unstable)/thirdparty/protocol/{protocol}
class ThirdPartyProtocolServlet final : public pcp::http::RestServlet {
 public:
  explicit ThirdPartyProtocolServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "ThirdPartyProtocolServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::ApplicationServicesHandler> appservice_handler_;
};

// GET /_matrix/client/(r0|v3|unstable)/thirdparty/user[/{protocol}]
class ThirdPartyUserServlet final : public pcp::http::RestServlet {
 public:
  explicit ThirdPartyUserServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "ThirdPartyUserServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::ApplicationServicesHandler> appservice_handler_;
};

// GET /_matrix/client/(r0|v3|unstable)/thirdparty/location[/{protocol}]
class ThirdPartyLocationServlet final : public pcp::http::RestServlet {
 public:
  explicit ThirdPartyLocationServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "ThirdPartyLocationServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::ApplicationServicesHandler> appservice_handler_;
};

// ============================================================================
// Сервлеты аутентифицированных клиентских медиа (synapse/rest/client/media.py)
// ============================================================================

// GET /_matrix/client/v1/media/preview_url
class PreviewURLServlet final : public pcp::http::RestServlet {
 public:
  PreviewURLServlet(pcp::HomeServer& hs,
                    std::shared_ptr<pcp::media::MediaRepository> media_repo);

  [[nodiscard]] std::string servlet_name() const override {
    return "PreviewURLServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::media::MediaRepository> media_repo_;
};

// GET /_matrix/client/v1/media/config
class MediaConfigResource final : public pcp::http::RestServlet {
 public:
  explicit MediaConfigResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "MediaConfigResource";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  // Хранится для паритета с upstream (media.py), в обработчике не используется.
  [[maybe_unused]] pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  pcp::Json limits_dict_;
};

// GET /_matrix/client/v1/media/thumbnail/{server_name}/{media_id}
class ThumbnailResource final : public pcp::http::RestServlet {
 public:
  ThumbnailResource(pcp::HomeServer& hs,
                    std::shared_ptr<pcp::media::MediaRepository> media_repo);

  [[nodiscard]] std::string servlet_name() const override {
    return "ThumbnailResource";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  // Хранится для паритета с upstream (media.py), в обработчике не используется.
  [[maybe_unused]] std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::media::MediaRepository> media_repo_;
  bool dynamic_thumbnails_ = false;
  std::vector<std::string> prevent_media_downloads_from_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// GET /_matrix/client/v1/media/download/{server_name}/{media_id}[/{file_name}]
class DownloadResource final : public pcp::http::RestServlet {
 public:
  DownloadResource(pcp::HomeServer& hs,
                   std::shared_ptr<pcp::media::MediaRepository> media_repo);

  [[nodiscard]] std::string servlet_name() const override {
    return "DownloadResource";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::media::MediaRepository> media_repo_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// ============================================================================
// Сервлеты appservice ping и MSC4512 federation proxy
// (synapse/rest/client/appservice_ping.py, appservice_proxy.py,
//  appservice_federation_proxy.py)
// ============================================================================

// POST /_matrix/client/(v1|unstable)/appservice/{appserviceId}/ping
class AppservicePingRestServlet final : public pcp::http::RestServlet {
 public:
  explicit AppservicePingRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "AppservicePingRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::appservice::ApplicationServiceApi> as_api_;
  std::shared_ptr<pcp::appservice::ApplicationServiceScheduler> scheduler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// POST /_matrix/client/unstable/io.element.msc4512/appservice/fed_proxy
class AppserviceFederationProxyRestServlet final : public pcp::http::RestServlet {
 public:
  explicit AppserviceFederationProxyRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "AppserviceFederationProxyRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// ============================================================================
// Функции регистрации сервлетов
// ============================================================================

void register_profile_servlets(pcp::HomeServer& hs,
                               pcp::http::JsonResource& http_server);

void register_directory_servlets(pcp::HomeServer& hs,
                                 pcp::http::JsonResource& http_server);

void register_user_directory_servlets(pcp::HomeServer& hs,
                                      pcp::http::JsonResource& http_server);

void register_push_rule_servlets(pcp::HomeServer& hs,
                                 pcp::http::JsonResource& http_server);

void register_pusher_servlets(pcp::HomeServer& hs,
                              pcp::http::JsonResource& http_server);

void register_voip_servlets(pcp::HomeServer& hs,
                            pcp::http::JsonResource& http_server);

void register_matrixrtc_servlets(pcp::HomeServer& hs,
                                 pcp::http::JsonResource& http_server);

void register_rendezvous_servlets(pcp::HomeServer& hs,
                                  pcp::http::JsonResource& http_server);

void register_thirdparty_servlets(pcp::HomeServer& hs,
                                  pcp::http::JsonResource& http_server);

void register_media_servlets(pcp::HomeServer& hs,
                             pcp::http::JsonResource& http_server);

void register_appservice_ping_servlets(pcp::HomeServer& hs,
                                       pcp::http::JsonResource& http_server);

void register_appservice_proxy_servlets(pcp::HomeServer& hs,
                                        pcp::http::JsonResource& http_server);

void register_appservice_federation_proxy_servlets(
    pcp::HomeServer& hs, pcp::http::JsonResource& http_server);

void register_profile_push_misc_servlets(pcp::HomeServer& hs,
                                         pcp::http::JsonResource& http_server);

// Объединённая регистрация всех клиентских сервлетов E2EE/устройств и
// профилей/каталогов/push/VoIP/RTC/Rendezvous/3PE/media/appservice.
void register_e2ee_misc_servlets(pcp::HomeServer& hs,
                                 pcp::http::JsonResource& http_server);

// Модульная точка входа register_servlets без конфликтов ODR между файлами pcp::rest::client.
namespace profile_push_misc {

inline void register_servlets(pcp::HomeServer& hs,
                              pcp::http::JsonResource& http_server) {
  register_profile_push_misc_servlets(hs, http_server);
}

}  // namespace profile_push_misc

}  // namespace pcp::rest::client
