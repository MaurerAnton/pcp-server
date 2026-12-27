#pragma once

// Клиентские REST-сервлеты присутствия, эфемерных событий, тегов,
// данных аккаунта и уведомлений PCP Server:
// - PresenceStatusRestServlet (`/_matrix/client/(api/v1|r0|v3|unstable)/presence/{userId}/status`)
// - RoomTypingRestServlet (`/_matrix/client/(api/v1|r0|v3|unstable)/rooms/{roomId}/typing/{userId}`)
// - ReceiptRestServlet (`/_matrix/client/(r0|v3|unstable)/rooms/{roomId}/receipt/{receiptType}/{eventId}`)
// - ReadMarkerRestServlet (`/_matrix/client/(r0|v3|unstable)/rooms/{roomId}/read_markers`)
// - TagListServlet (`/_matrix/client/(r0|v3|unstable)/user/{userId}/rooms/{roomId}/tags`)
// - TagServlet (`/_matrix/client/(r0|v3|unstable)/user/{userId}/rooms/{roomId}/tags/{tag}`)
// - AccountDataServlet (`/_matrix/client/(r0|v3|unstable)/user/{userId}/account_data/{type}`)
// - UnstableAccountDataServlet (`/_matrix/client/unstable/org.matrix.msc3391/user/{userId}/account_data/{type}`)
// - RoomAccountDataServlet (`/_matrix/client/(r0|v3|unstable)/user/{userId}/rooms/{roomId}/account_data/{type}`)
// - UnstableRoomAccountDataServlet (`/_matrix/client/unstable/org.matrix.msc3391/user/{userId}/rooms/{roomId}/account_data/{type}`)
// - NotificationsServlet (`/_matrix/client/(r0|v3|unstable)/notifications`)
//
// Полный перевод synapse/rest/client/presence.py, room.py (RoomTypingRestServlet),
// receipts.py, read_marker.py, tags.py, account_data.py и notifications.py
// (Matrix Synapse v1.167.1) в C++23.

#include "pcp/pch.hpp"

#include "pcp/http/server.hpp"
#include "pcp/http/servlet.hpp"

#include <cstddef>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace pcp {
class HomeServer;
}  // namespace pcp

namespace pcp::api {
class BaseAuth;
class Ratelimiter;
class RatelimitStoreInterface;
}  // namespace pcp::api

namespace pcp::events {
class EventClientSerializer;
}  // namespace pcp::events

namespace pcp::handlers {
class AccountDataHandler;
class BasePresenceHandler;
class PushRulesHandler;
class ReadMarkerHandler;
class ReceiptsHandler;
class RoomMemberHandler;
}  // namespace pcp::handlers

namespace pcp::module_api {
class ModuleApiCallbacks;
}  // namespace pcp::module_api

namespace pcp::storage::main {
class DataStore;
}  // namespace pcp::storage::main

namespace pcp::util {
class Clock;
}  // namespace pcp::util

namespace pcp::rest::client {

// Максимальная длина тега комнаты в байтах UTF-8 (Matrix spec / tags.py).
inline constexpr std::size_t MAX_TAG_LENGTH = 255;

// Проверяет, допускается ли прямая запись/удаление типа account_data через /account_data
// (m.fully_read и m.push_rules отклоняются с 405 M_BAD_JSON).
void check_can_set_account_data_type(std::string_view account_data_type);

// ============================================================================
// PresenceStatusRestServlet (synapse/rest/client/presence.py)
// ============================================================================

class PresenceStatusRestServlet final : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Presence requests";

  explicit PresenceStatusRestServlet(pcp::HomeServer& hs);
  ~PresenceStatusRestServlet() override;

  PresenceStatusRestServlet(const PresenceStatusRestServlet&) = delete;
  PresenceStatusRestServlet& operator=(const PresenceStatusRestServlet&) =
      delete;

  [[nodiscard]] std::vector<pcp::http::CompiledRoutePattern> patterns()
      const override;
  [[nodiscard]] std::string servlet_name() const override {
    return "PresenceStatusRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "PUT"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::handlers::BasePresenceHandler> presence_handler_;
  pcp::util::Clock& clock_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;

  // Адаптер и колбэки должны разрушаться после presence_per_user_limiter_.
  std::shared_ptr<pcp::api::RatelimitStoreInterface> ratelimit_store_adapter_;
  std::shared_ptr<pcp::module_api::ModuleApiCallbacks> module_api_callbacks_;
  std::unique_ptr<pcp::api::Ratelimiter> presence_per_user_limiter_;
};

// ============================================================================
// RoomTypingRestServlet (synapse/rest/client/room.py:1578-1635)
// ============================================================================

class RoomTypingRestServlet final : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view CATEGORY = "The typing stream";

  explicit RoomTypingRestServlet(pcp::HomeServer& hs);
  ~RoomTypingRestServlet() override;

  RoomTypingRestServlet(const RoomTypingRestServlet&) = delete;
  RoomTypingRestServlet& operator=(const RoomTypingRestServlet&) = delete;

  [[nodiscard]] std::vector<pcp::http::CompiledRoutePattern> patterns()
      const override;
  [[nodiscard]] std::string servlet_name() const override {
    return "RoomTypingRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"PUT"};
  }

  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::handlers::BasePresenceHandler> presence_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  bool is_typing_writer_ = true;
};

// ============================================================================
// ReceiptRestServlet (synapse/rest/client/receipts.py)
// ============================================================================

class ReceiptRestServlet final : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Receipts requests";

  explicit ReceiptRestServlet(pcp::HomeServer& hs);
  ~ReceiptRestServlet() override;

  ReceiptRestServlet(const ReceiptRestServlet&) = delete;
  ReceiptRestServlet& operator=(const ReceiptRestServlet&) = delete;

  [[nodiscard]] std::vector<pcp::http::CompiledRoutePattern> patterns()
      const override;
  [[nodiscard]] std::string servlet_name() const override {
    return "ReceiptRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  [[nodiscard]] bool is_event_in_thread(const std::string& event_id,
                                        const std::string& thread_id) const;

  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::ReceiptsHandler> receipts_handler_;
  std::shared_ptr<pcp::handlers::ReadMarkerHandler> read_marker_handler_;
  std::shared_ptr<pcp::handlers::BasePresenceHandler> presence_handler_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  bool msc4446_enabled_ = false;
};

// ============================================================================
// ReadMarkerRestServlet (synapse/rest/client/read_marker.py)
// ============================================================================

class ReadMarkerRestServlet final : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Receipts requests";

  explicit ReadMarkerRestServlet(pcp::HomeServer& hs);
  ~ReadMarkerRestServlet() override;

  ReadMarkerRestServlet(const ReadMarkerRestServlet&) = delete;
  ReadMarkerRestServlet& operator=(const ReadMarkerRestServlet&) = delete;

  [[nodiscard]] std::vector<pcp::http::CompiledRoutePattern> patterns()
      const override;
  [[nodiscard]] std::string servlet_name() const override {
    return "ReadMarkerRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::ReceiptsHandler> receipts_handler_;
  std::shared_ptr<pcp::handlers::ReadMarkerHandler> read_marker_handler_;
  std::shared_ptr<pcp::handlers::BasePresenceHandler> presence_handler_;
};

// ============================================================================
// TagListServlet и TagServlet (synapse/rest/client/tags.py)
// ============================================================================

class TagListServlet final : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Account data requests";

  explicit TagListServlet(pcp::HomeServer& hs);
  ~TagListServlet() override;

  TagListServlet(const TagListServlet&) = delete;
  TagListServlet& operator=(const TagListServlet&) = delete;

  [[nodiscard]] std::vector<pcp::http::CompiledRoutePattern> patterns()
      const override;
  [[nodiscard]] std::string servlet_name() const override {
    return "TagListServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

class TagServlet final : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Account data requests";

  explicit TagServlet(pcp::HomeServer& hs);
  ~TagServlet() override;

  TagServlet(const TagServlet&) = delete;
  TagServlet& operator=(const TagServlet&) = delete;

  [[nodiscard]] std::vector<pcp::http::CompiledRoutePattern> patterns()
      const override;
  [[nodiscard]] std::string servlet_name() const override {
    return "TagServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"PUT", "DELETE"};
  }

  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_DELETE(
      pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::AccountDataHandler> handler_;
  std::shared_ptr<pcp::handlers::RoomMemberHandler> room_member_handler_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// ============================================================================
// AccountDataServlet, UnstableAccountDataServlet, RoomAccountDataServlet,
// UnstableRoomAccountDataServlet (synapse/rest/client/account_data.py)
// ============================================================================

class AccountDataServlet final : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Account data requests";

  explicit AccountDataServlet(pcp::HomeServer& hs);
  ~AccountDataServlet() override;

  AccountDataServlet(const AccountDataServlet&) = delete;
  AccountDataServlet& operator=(const AccountDataServlet&) = delete;

  [[nodiscard]] std::vector<pcp::http::CompiledRoutePattern> patterns()
      const override;
  [[nodiscard]] std::string servlet_name() const override {
    return "AccountDataServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"PUT", "GET"};
  }

  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::handlers::AccountDataHandler> handler_;
  std::shared_ptr<pcp::handlers::PushRulesHandler> push_rules_handler_;
};

class UnstableAccountDataServlet final : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Account data requests";

  explicit UnstableAccountDataServlet(pcp::HomeServer& hs);
  ~UnstableAccountDataServlet() override;

  UnstableAccountDataServlet(const UnstableAccountDataServlet&) = delete;
  UnstableAccountDataServlet& operator=(const UnstableAccountDataServlet&) =
      delete;

  [[nodiscard]] std::vector<pcp::http::CompiledRoutePattern> patterns()
      const override;
  [[nodiscard]] std::string servlet_name() const override {
    return "UnstableAccountDataServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"DELETE"};
  }

  pcp::http::ServletResult on_DELETE(
      pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::AccountDataHandler> handler_;
};

class RoomAccountDataServlet final : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Account data requests";

  explicit RoomAccountDataServlet(pcp::HomeServer& hs);
  ~RoomAccountDataServlet() override;

  RoomAccountDataServlet(const RoomAccountDataServlet&) = delete;
  RoomAccountDataServlet& operator=(const RoomAccountDataServlet&) = delete;

  [[nodiscard]] std::vector<pcp::http::CompiledRoutePattern> patterns()
      const override;
  [[nodiscard]] std::string servlet_name() const override {
    return "RoomAccountDataServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"PUT", "GET"};
  }

  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::handlers::AccountDataHandler> handler_;
};

class UnstableRoomAccountDataServlet final : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Account data requests";

  explicit UnstableRoomAccountDataServlet(pcp::HomeServer& hs);
  ~UnstableRoomAccountDataServlet() override;

  UnstableRoomAccountDataServlet(const UnstableRoomAccountDataServlet&) = delete;
  UnstableRoomAccountDataServlet& operator=(
      const UnstableRoomAccountDataServlet&) = delete;

  [[nodiscard]] std::vector<pcp::http::CompiledRoutePattern> patterns()
      const override;
  [[nodiscard]] std::string servlet_name() const override {
    return "UnstableRoomAccountDataServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"DELETE"};
  }

  pcp::http::ServletResult on_DELETE(
      pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::AccountDataHandler> handler_;
};

// ============================================================================
// NotificationsServlet (synapse/rest/client/notifications.py)
// ============================================================================

class NotificationsServlet final : public pcp::http::RestServlet {
 public:
  static constexpr std::string_view CATEGORY = "Client API requests";

  explicit NotificationsServlet(pcp::HomeServer& hs);
  ~NotificationsServlet() override;

  NotificationsServlet(const NotificationsServlet&) = delete;
  NotificationsServlet& operator=(const NotificationsServlet&) = delete;

  [[nodiscard]] std::vector<pcp::http::CompiledRoutePattern> patterns()
      const override;
  [[nodiscard]] std::string servlet_name() const override {
    return "NotificationsServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  pcp::util::Clock& clock_;
  std::shared_ptr<pcp::events::EventClientSerializer> event_serializer_;
};

// ============================================================================
// Функции регистрации сервлетов состояния, эфемерных событий и уведомлений
// ============================================================================

// Регистрирует все сервлеты присутствия, typing, квитанций, read_markers,
// тегов, данных аккаунта и уведомлений (плюс sync/filter при отдельной регистрации).
void register_sync_ephemeral_servlets(pcp::HomeServer& hs,
                                      pcp::http::JsonResource& http_server);

// Псевдоним по имени файла модуля.
void register_state_ephemeral_servlets(pcp::HomeServer& hs,
                                       pcp::http::JsonResource& http_server);

// Раздельная регистрация по исходным модулям Synapse.
void register_presence_servlets(pcp::HomeServer& hs,
                                pcp::http::JsonResource& http_server);
void register_typing_servlets(pcp::HomeServer& hs,
                              pcp::http::JsonResource& http_server);
void register_receipts_servlets(pcp::HomeServer& hs,
                                pcp::http::JsonResource& http_server);
void register_read_marker_servlets(pcp::HomeServer& hs,
                                   pcp::http::JsonResource& http_server);
void register_tags_servlets(pcp::HomeServer& hs,
                            pcp::http::JsonResource& http_server);
void register_account_data_servlets(pcp::HomeServer& hs,
                                    pcp::http::JsonResource& http_server);
void register_notifications_servlets(pcp::HomeServer& hs,
                                     pcp::http::JsonResource& http_server);

namespace presence {
void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server);
}  // namespace presence

namespace typing {
void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server);
}  // namespace typing

namespace receipts {
void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server);
}  // namespace receipts

namespace read_marker {
void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server);
}  // namespace read_marker

namespace tags {
void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server);
}  // namespace tags

namespace account_data {
void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server);
}  // namespace account_data

namespace notifications {
void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server);
}  // namespace notifications

namespace state_ephemeral {
void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server);
}  // namespace state_ephemeral

}  // namespace pcp::rest::client
