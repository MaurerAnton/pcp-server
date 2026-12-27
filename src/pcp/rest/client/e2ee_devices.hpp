#pragma once

// Клиентские REST-сервлеты устройств, ключей E2EE, резервных копий ключей комнат
// и to-device сообщений Matrix Client-Server API (namespace pcp::rest::client).
//
// Полный перевод на C++23 модулей Matrix Synapse v1.167.1:
// - synapse/rest/client/transactions.py (HttpTransactionCache)
// - synapse/rest/client/devices.py      (DevicesRestServlet, DeleteDevicesRestServlet,
//                                        DeviceRestServlet, DehydratedDeviceEventsServlet,
//                                        DehydratedDeviceV2Servlet)
// - synapse/rest/client/keys.py         (KeyUploadServlet, KeyQueryServlet,
//                                        KeyChangesServlet, OneTimeKeyServlet,
//                                        UnstableOneTimeKeyServlet, SigningKeyUploadServlet,
//                                        SignaturesUploadServlet)
// - synapse/rest/client/room_keys.py    (RoomKeysServlet, RoomKeysNewVersionServlet,
//                                        RoomKeysVersionServlet)
// - synapse/rest/client/sendtodevice.py (SendToDeviceRestServlet)

#include "pcp/pch.hpp"

#include "pcp/api/auth.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/http/server.hpp"
#include "pcp/http/servlet.hpp"
#include "pcp/http/site.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"

#include <cstdint>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace pcp {
class HomeServer;
}  // namespace pcp

namespace pcp::handlers {
class AuthHandler;
class DeviceHandler;
class DeviceMessageHandler;
class E2eKeysHandler;
class E2eRoomKeysHandler;
}  // namespace pcp::handlers

namespace pcp::storage::main {
class DataStore;
}  // namespace pcp::storage::main

namespace pcp::rest::client {

// ============================================================================
// HttpTransactionCache — кэш идемпотентности HTTP PUT-транзакций
// (перевод synapse/rest/client/transactions.py)
// ============================================================================

class HttpTransactionCache {
 public:
  // Период очистки кэша транзакций (30 минут; записи живут от 30 до 60 минут).
  static constexpr pcp::util::Duration CLEANUP_PERIOD =
      pcp::util::Duration::from_minutes(30);

  using ResponseTuple = std::pair<int, pcp::Json>;
  using ExecuteFn = std::function<ResponseTuple()>;

  explicit HttpTransactionCache(pcp::HomeServer& hs);
  ~HttpTransactionCache();

  HttpTransactionCache(const HttpTransactionCache&) = delete;
  HttpTransactionCache& operator=(const HttpTransactionCache&) = delete;

  // Возвращает кэшированный ответ для транзакции (либо ожидает выполняющийся
  // запрос с тем же ключом), либо выполняет fn() и кэширует успешный результат.
  // При исключении запись удаляется из кэша, чтобы не кэшировать временные ошибки.
  [[nodiscard]] ResponseTuple fetch_or_execute_request(
      const pcp::http::SynapseRequest& request,
      const pcp::types::Requester& requester,
      ExecuteFn fn);

  // Удаляет записи старше CLEANUP_PERIOD.
  void cleanup();

  // Вычисляет ключ транзакции с учётом MSC3970 (путь + тип/идентификатор инициатора).
  [[nodiscard]] static std::string get_transaction_key(
      const pcp::http::SynapseRequest& request,
      const pcp::types::Requester& requester);

 private:
  struct Entry {
    std::shared_future<ResponseTuple> future;
    std::int64_t timestamp_ms = 0;
  };

  struct State {
    pcp::util::Clock* clock = nullptr;
    std::mutex mutex;
    std::map<std::string, Entry> transactions;
  };

  static void cleanup_state(State& state);

  std::shared_ptr<State> state_;
  std::shared_ptr<pcp::util::LoopingCall> cleanup_loop_;
};

// ============================================================================
// Сервлеты управления устройствами и dehydrated devices (synapse/rest/client/devices.py)
// ============================================================================

// GET /_matrix/client/(r0|v3|unstable)/devices
class DevicesRestServlet final : public pcp::http::RestServlet {
 public:
  explicit DevicesRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "DevicesRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  // Ссылка на HomeServer сохраняется для паритета с upstream (devices.py).
  [[maybe_unused]] pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::DeviceHandler> device_handler_;
};

// POST /_matrix/client/(r0|v3|unstable)/delete_devices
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
  // Ссылка на HomeServer сохраняется для паритета с upstream (devices.py).
  [[maybe_unused]] pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::DeviceHandler> device_handler_;
  std::shared_ptr<pcp::handlers::AuthHandler> auth_handler_;
};

// GET/PUT/DELETE /_matrix/client/(r0|v3|unstable)/devices/{deviceId}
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
  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_DELETE(pcp::http::SynapseRequest& request) override;

 private:
  // Ссылка на HomeServer сохраняется для паритета с upstream (devices.py).
  [[maybe_unused]] pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::DeviceHandler> device_handler_;
  std::shared_ptr<pcp::handlers::AuthHandler> auth_handler_;
  bool auth_delegation_enabled_ = false;
};

// GET/POST /_matrix/client/unstable/org.matrix.msc3814.v1/dehydrated_device/{deviceId}/events
class DehydratedDeviceEventsServlet final : public pcp::http::RestServlet {
 public:
  explicit DehydratedDeviceEventsServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "DehydratedDeviceEventsServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "POST"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::DeviceMessageHandler> message_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  // Хранится для паритета с upstream (devices.py), в обработчике не используется.
  [[maybe_unused]] std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// GET/PUT/DELETE /_matrix/client/unstable/org.matrix.msc3814.v1/dehydrated_device
class DehydratedDeviceV2Servlet final : public pcp::http::RestServlet {
 public:
  explicit DehydratedDeviceV2Servlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "DehydratedDeviceV2Servlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "PUT", "DELETE"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_DELETE(pcp::http::SynapseRequest& request) override;

 private:
  // Ссылка на HomeServer сохраняется для паритета с upstream (devices.py).
  [[maybe_unused]] pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  // Хранится для паритета с upstream (devices.py), в обработчике не используется.
  [[maybe_unused]] std::shared_ptr<pcp::handlers::E2eKeysHandler> e2e_keys_handler_;
  std::shared_ptr<pcp::handlers::DeviceHandler> device_handler_;
};

// ============================================================================
// Сервлеты ключей E2EE, OTK и кросс-подписи (synapse/rest/client/keys.py)
// ============================================================================

// POST /_matrix/client/(r0|v3|unstable)/keys/upload
class KeyUploadServlet final : public pcp::http::RestServlet {
 public:
  explicit KeyUploadServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "KeyUploadServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::E2eKeysHandler> e2e_keys_handler_;
  // Хранятся для паритета с upstream (keys.py), в обработчике не используются.
  [[maybe_unused]] std::shared_ptr<pcp::handlers::DeviceHandler> device_handler_;
  [[maybe_unused]] pcp::util::Clock* clock_ = nullptr;
  [[maybe_unused]] std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// POST /_matrix/client/(r0|v3|unstable)/keys/query
class KeyQueryServlet final : public pcp::http::RestServlet {
 public:
  explicit KeyQueryServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "KeyQueryServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }
  [[nodiscard]] bool is_cancellable(std::string_view method) const noexcept override {
    return method == "POST";
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::E2eKeysHandler> e2e_keys_handler_;
};

// GET /_matrix/client/(r0|v3|unstable)/keys/changes
class KeyChangesServlet final : public pcp::http::RestServlet {
 public:
  explicit KeyChangesServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "KeyChangesServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }
  [[nodiscard]] bool is_cancellable(std::string_view method) const noexcept override {
    return method == "GET";
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::DeviceHandler> device_handler_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// POST /_matrix/client/(r0|v3|unstable)/keys/claim
class OneTimeKeyServlet final : public pcp::http::RestServlet {
 public:
  explicit OneTimeKeyServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "OneTimeKeyServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::E2eKeysHandler> e2e_keys_handler_;
};

// POST /_matrix/client/unstable/org.matrix.msc3983/keys/claim
class UnstableOneTimeKeyServlet final : public pcp::http::RestServlet {
 public:
  explicit UnstableOneTimeKeyServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "UnstableOneTimeKeyServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::E2eKeysHandler> e2e_keys_handler_;
};

// POST /_matrix/client/(v3|unstable)/keys/device_signing/upload
class SigningKeyUploadServlet final : public pcp::http::RestServlet {
 public:
  explicit SigningKeyUploadServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "SigningKeyUploadServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::E2eKeysHandler> e2e_keys_handler_;
  std::shared_ptr<pcp::handlers::AuthHandler> auth_handler_;
};

// POST /_matrix/client/(r0|v3|unstable)/keys/signatures/upload
class SignaturesUploadServlet final : public pcp::http::RestServlet {
 public:
  explicit SignaturesUploadServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "SignaturesUploadServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::E2eKeysHandler> e2e_keys_handler_;
};

// ============================================================================
// Сервлеты серверных резервных копий ключей комнат (synapse/rest/client/room_keys.py)
// ============================================================================

// GET/PUT/DELETE /_matrix/client/(r0|v3|unstable)/room_keys/keys[/{roomId}[/{sessionId}]]
class RoomKeysServlet final : public pcp::http::RestServlet {
 public:
  explicit RoomKeysServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "RoomKeysServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "PUT", "DELETE"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_DELETE(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::E2eRoomKeysHandler> e2e_room_keys_handler_;
};

// GET/POST /_matrix/client/(r0|v3|unstable)/room_keys/version
class RoomKeysNewVersionServlet final : public pcp::http::RestServlet {
 public:
  explicit RoomKeysNewVersionServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "RoomKeysNewVersionServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "POST"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::E2eRoomKeysHandler> e2e_room_keys_handler_;
};

// GET/PUT/DELETE /_matrix/client/(r0|v3|unstable)/room_keys/version/{version}
class RoomKeysVersionServlet final : public pcp::http::RestServlet {
 public:
  explicit RoomKeysVersionServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "RoomKeysVersionServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "PUT", "DELETE"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_DELETE(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::E2eRoomKeysHandler> e2e_room_keys_handler_;
};

// ============================================================================
// Сервлет отправки to-device сообщений (synapse/rest/client/sendtodevice.py)
// ============================================================================

// PUT /_matrix/client/(r0|v3|unstable)/sendToDevice/{eventType}/{txnId}
class SendToDeviceRestServlet final : public pcp::http::RestServlet {
 public:
  explicit SendToDeviceRestServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "SendToDeviceRestServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"PUT"};
  }

  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;

 private:
  std::pair<int, pcp::Json> handle_put(pcp::http::SynapseRequest& request,
                                       const pcp::types::Requester& requester,
                                       const std::string& message_type);

  // Ссылка на HomeServer сохраняется для паритета с upstream (sendtodevice.py).
  [[maybe_unused]] pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  HttpTransactionCache txns_;
  std::shared_ptr<pcp::handlers::DeviceMessageHandler> device_message_handler_;
};

// ============================================================================
// Функции регистрации сервлетов
// ============================================================================

void register_devices_servlets(pcp::HomeServer& hs,
                               pcp::http::JsonResource& http_server);

void register_keys_servlets(pcp::HomeServer& hs,
                            pcp::http::JsonResource& http_server);

void register_room_keys_servlets(pcp::HomeServer& hs,
                                 pcp::http::JsonResource& http_server);

void register_sendtodevice_servlets(pcp::HomeServer& hs,
                                    pcp::http::JsonResource& http_server);

void register_e2ee_devices_servlets(pcp::HomeServer& hs,
                                    pcp::http::JsonResource& http_server);

// Модульная точка входа register_servlets без конфликтов ODR между файлами pcp::rest::client.
namespace e2ee_devices {

inline void register_servlets(pcp::HomeServer& hs,
                              pcp::http::JsonResource& http_server) {
  register_e2ee_devices_servlets(hs, http_server);
}

}  // namespace e2ee_devices

}  // namespace pcp::rest::client
