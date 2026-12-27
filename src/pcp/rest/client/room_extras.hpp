#pragma once

// Клиентские REST-сервлеты Matrix Synapse для расширений комнат и событий
// (namespace pcp::rest::client).
//
// Полный перевод на C++23 11 модулей Matrix Synapse v1.167.1:
// - synapse/rest/client/transactions.py -> RoomHttpTransactionCache, CLEANUP_PERIOD
// - synapse/rest/client/room_membership.py -> AppserviceRoomMembershipRestServlet
// - synapse/rest/client/room_upgrade_rest_servlet.py -> RoomUpgradeRestServlet
// - synapse/rest/client/knock.py -> KnockRoomAliasServlet
// - synapse/rest/client/events.py -> EventStreamRestServlet, EventRestServlet
// - synapse/rest/client/relations.py -> RelationPaginationServlet, ThreadsServlet
// - synapse/rest/client/retention.py -> RetentionConfigurationServlet
// - synapse/rest/client/reporting.py -> ReportEventRestServlet, ReportRoomRestServlet,
//                                       ReportUserRestServlet
// - synapse/rest/client/delayed_events.py -> UpdateDelayedEventServlet,
//                                            CancelDelayedEventServlet,
//                                            RestartDelayedEventServlet,
//                                            SendDelayedEventServlet,
//                                            DelayedEventServlet,
//                                            DelayedEventsServlet
// - synapse/rest/client/thread_subscriptions.py -> ThreadSubscriptionsRestServlet,
//                                                  ThreadSubscriptionsPaginationRestServlet
// - synapse/rest/client/mutual_rooms.py -> UserMutualRoomsServlet,
//                                          MUTUAL_ROOMS_BATCH_LIMIT

#include "pcp/pch.hpp"

#include "pcp/api/auth.hpp"
#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/http/server.hpp"
#include "pcp/http/servlet.hpp"
#include "pcp/http/site.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

// Опережающие объявления зависимостей для минимизации связности заголовка.
namespace pcp {
class HomeServer;
}  // namespace pcp

namespace pcp::config {
class RetentionConfig;
}  // namespace pcp::config

namespace pcp::events {
class EventClientSerializer;
}  // namespace pcp::events

namespace pcp::handlers {
class DelayedEventsHandler;
class EventHandler;
class EventStreamHandler;
class RelationsHandler;
class ReportsHandler;
class RoomCreationHandler;
class RoomMemberHandler;
class ThreadSubscriptionsHandler;
class WorkerLocksHandler;
}  // namespace pcp::handlers

namespace pcp::storage::controllers {
class StorageControllers;
}  // namespace pcp::storage::controllers

namespace pcp::storage::main {
class DataStore;
}  // namespace pcp::storage::main

namespace pcp::rest::client {

// ============================================================================
// Общие вспомогательные функции клиентских REST-сервлетов
// ============================================================================

// Преобразует pcp::api::AuthRequester в pcp::types::Requester.
[[nodiscard]] pcp::types::Requester auth_requester_to_types_requester(
    const pcp::api::AuthRequester& auth_req);

// Преобразует pcp::types::Requester обратно в pcp::api::AuthRequester
// (для вызовов BaseAuth::is_server_admin, check_user_in_room_or_world_readable,
// assert_requester_has_scope).
[[nodiscard]] pcp::api::AuthRequester types_requester_to_auth_requester(
    const pcp::types::Requester& requester);

// Аутентифицирует входящий HTTP-запрос через BaseAuth::get_user_by_req,
// сохраняет requester на SynapseRequest (если ещё не установлен) и возвращает
// pcp::types::Requester.
[[nodiscard]] pcp::types::Requester authenticate_request(
    pcp::api::BaseAuth& auth,
    pcp::http::SynapseRequest& request,
    bool allow_guest = false,
    bool allow_expired = false,
    bool allow_locked = false);

// Аутентифицирует входящий HTTP-запрос, возвращая std::nullopt при полном
// отсутствии токена (MissingClientTokenError).
[[nodiscard]] std::optional<pcp::types::Requester> authenticate_optional_request(
    pcp::api::BaseAuth& auth,
    pcp::http::SynapseRequest& request,
    bool allow_guest = false,
    bool allow_expired = false,
    bool allow_locked = false);

// Формирует список CompiledRoutePattern для клиентского REST-маршрута
// с сохранением именованных групп захвата Python (?P<name>...).
[[nodiscard]] std::vector<pcp::http::CompiledRoutePattern>
make_client_route_patterns(
    std::string_view path_regex,
    const std::vector<std::string_view>& releases = {"r0", "v3"},
    bool unstable = true,
    bool v1 = false);

// ============================================================================
// 1. Кэш идемпотентности HTTP PUT-транзакций (synapse/rest/client/transactions.py)
// ============================================================================

// Период очистки кэша транзакций (30 минут: записи живут от 30 до 60 минут).
inline constexpr pcp::util::Duration CLEANUP_PERIOD =
    pcp::util::Duration::from_minutes(30);

// Ключ идемпотентности HTTP-транзакции (путь + идентификация инициатора по MSC3970).
struct TransactionKey {
  std::string path;
  std::string kind;  // "guest" | "appservice" | "user" | "user_admin"
  std::string primary_id;
  std::string secondary_id;
  std::int64_t token_id = 0;

  [[nodiscard]] bool operator==(const TransactionKey& other) const = default;
};

struct TransactionKeyHash {
  [[nodiscard]] std::size_t operator()(
      const TransactionKey& key) const noexcept;
};

// Потокобезопасный кэш ответов HTTP-транзакций (перевод RoomHttpTransactionCache).
// Дедуплицирует одновременные запросы с одинаковым ключом и не кэширует ошибки
// (например, rate-limit), удаляя запись при выбросе исключения.
class RoomHttpTransactionCache {
 public:
  explicit RoomHttpTransactionCache(pcp::HomeServer& hs);
  ~RoomHttpTransactionCache();

  RoomHttpTransactionCache(const RoomHttpTransactionCache&) = delete;
  RoomHttpTransactionCache& operator=(const RoomHttpTransactionCache&) = delete;

  // Вычисляет ключ транзакции по пути запроса и атрибутам requester.
  [[nodiscard]] TransactionKey get_transaction_key(
      const pcp::http::SynapseRequest& request,
      const pcp::types::Requester& requester) const;

  // Возвращает кэшированный (или ожидает выполняющийся) ответ для транзакции,
  // либо выполняет fn() и сохраняет результат.
  [[nodiscard]] std::pair<int, pcp::Json> fetch_or_execute_request(
      const pcp::http::SynapseRequest& request,
      const pcp::types::Requester& requester,
      std::function<std::pair<int, pcp::Json>()> fn);

  // Удаляет записи, возраст которых превышает CLEANUP_PERIOD.
  void cleanup();

  [[nodiscard]] std::size_t size() const;

 private:
  struct TransactionEntry {
    std::shared_future<std::pair<int, pcp::Json>> future;
    std::int64_t timestamp_ms = 0;
  };

  pcp::HomeServer& hs_;
  pcp::util::Clock& clock_;

  mutable std::mutex mutex_;
  std::unordered_map<TransactionKey,
                     std::shared_ptr<TransactionEntry>,
                     TransactionKeyHash>
      transactions_;

  std::shared_ptr<std::atomic<bool>> alive_;
  std::shared_ptr<pcp::util::LoopingCall> cleanup_loop_;
};

// ============================================================================
// 2. Запрос членства комнаты для AppService (MSC4502 — room_membership.py)
// ============================================================================

// GET /_matrix/client/unstable/io.element.msc4502/rooms/{room_id}/is_joined
class AppserviceRoomMembershipRestServlet : public pcp::http::RestServlet {
 public:
  explicit AppserviceRoomMembershipRestServlet(pcp::HomeServer& hs);
  ~AppserviceRoomMembershipRestServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "AppserviceRoomMembershipRestServlet";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
};

// ============================================================================
// 3. Обновление версии комнаты (room_upgrade_rest_servlet.py)
// ============================================================================

// POST /_matrix/client/{r0,v3,unstable}/rooms/{room_id}/upgrade
class RoomUpgradeRestServlet : public pcp::http::RestServlet {
 public:
  explicit RoomUpgradeRestServlet(pcp::HomeServer& hs);
  ~RoomUpgradeRestServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "RoomUpgradeRestServlet";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::handlers::RoomCreationHandler> room_creation_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::WorkerLocksHandler> worker_lock_handler_;
};

// ============================================================================
// 4. Стук в комнату (knock.py)
// ============================================================================

// POST /_matrix/client/{r0,v3,unstable}/knock/{room_identifier}
class KnockRoomAliasServlet : public pcp::http::RestServlet {
 public:
  explicit KnockRoomAliasServlet(pcp::HomeServer& hs);
  ~KnockRoomAliasServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "KnockRoomAliasServlet";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::RoomMemberHandler> room_member_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// ============================================================================
// 5. Устаревший поток событий /events и чтение /events/{event_id} (events.py)
// ============================================================================

// GET /_matrix/client/{api/v1,r0,v3,unstable}/events
class EventStreamRestServlet : public pcp::http::RestServlet {
 public:
  static constexpr std::int64_t DEFAULT_LONGPOLL_TIME_MS = 30000;

  explicit EventStreamRestServlet(pcp::HomeServer& hs);
  ~EventStreamRestServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "EventStreamRestServlet";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::handlers::EventStreamHandler> event_stream_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// GET /_matrix/client/{api/v1,r0,v3,unstable}/events/{event_id}
class EventRestServlet : public pcp::http::RestServlet {
 public:
  explicit EventRestServlet(pcp::HomeServer& hs);
  ~EventRestServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "EventRestServlet";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::util::Clock& clock_;
  std::shared_ptr<pcp::handlers::EventHandler> event_handler_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::events::EventClientSerializer> event_serializer_;
};

// ============================================================================
// 6. Пагинация связей /relations и список тредов /threads (relations.py)
// ============================================================================

// GET /_matrix/client/{v1,unstable}/rooms/{room_id}/relations/{parent_id}[/{relation_type}[/{event_type}]]
class RelationPaginationServlet : public pcp::http::RestServlet {
 public:
  explicit RelationPaginationServlet(pcp::HomeServer& hs);
  ~RelationPaginationServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "RelationPaginationServlet";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::handlers::RelationsHandler> relations_handler_;
};

// GET /_matrix/client/v1/rooms/{room_id}/threads
class ThreadsServlet : public pcp::http::RestServlet {
 public:
  explicit ThreadsServlet(pcp::HomeServer& hs);
  ~ThreadsServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "ThreadsServlet";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::handlers::RelationsHandler> relations_handler_;
};

// ============================================================================
// 7. Конфигурация политики хранения сообщений (MSC1763 — retention.py)
// ============================================================================

// GET /_matrix/client/unstable/org.matrix.msc1763/retention/configuration
class RetentionConfigurationServlet : public pcp::http::RestServlet {
 public:
  explicit RetentionConfigurationServlet(pcp::HomeServer& hs);
  ~RetentionConfigurationServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "RetentionConfigurationServlet";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  const pcp::config::RetentionConfig& retention_config_;
};

// ============================================================================
// 8. Жалобы на события, комнаты и пользователей (reporting.py)
// ============================================================================

// POST /_matrix/client/{r0,v3,unstable}/rooms/{room_id}/report/{event_id}
class ReportEventRestServlet : public pcp::http::RestServlet {
 public:
  explicit ReportEventRestServlet(pcp::HomeServer& hs);
  ~ReportEventRestServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "ReportEventRestServlet";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  pcp::util::Clock& clock_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::handlers::EventHandler> event_handler_;
};

// POST /_matrix/client/v3/rooms/{room_id}/report (MSC4151)
class ReportRoomRestServlet : public pcp::http::RestServlet {
 public:
  struct PostBody {
    std::string reason;

    [[nodiscard]] static PostBody from_json(const pcp::Json& j);
  };

  explicit ReportRoomRestServlet(pcp::HomeServer& hs);
  ~ReportRoomRestServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "ReportRoomRestServlet";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::ReportsHandler> reports_handler_;
};

// POST /_matrix/client/v3/users/{target_user_id}/report (MSC4260)
class ReportUserRestServlet : public pcp::http::RestServlet {
 public:
  struct PostBody {
    std::string reason;

    [[nodiscard]] static PostBody from_json(const pcp::Json& j);
  };

  explicit ReportUserRestServlet(pcp::HomeServer& hs);
  ~ReportUserRestServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "ReportUserRestServlet";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  pcp::util::Clock& clock_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::handlers::ReportsHandler> handler_;
};

// ============================================================================
// 9. Управление отложенными событиями (MSC4140 — delayed_events.py)
// ============================================================================

enum class UpdateDelayedEventAction : std::uint8_t {
  CANCEL,
  RESTART,
  SEND,
};

// POST /_matrix/client/unstable/org.matrix.msc4140/delayed_events/{delay_id}
class UpdateDelayedEventServlet : public pcp::http::RestServlet {
 public:
  explicit UpdateDelayedEventServlet(pcp::HomeServer& hs);
  ~UpdateDelayedEventServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "UpdateDelayedEventServlet";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::DelayedEventsHandler> delayed_events_handler_;
};

// POST /_matrix/client/unstable/org.matrix.msc4140/delayed_events/{delay_id}/cancel
class CancelDelayedEventServlet : public pcp::http::RestServlet {
 public:
  explicit CancelDelayedEventServlet(pcp::HomeServer& hs);
  ~CancelDelayedEventServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "CancelDelayedEventServlet";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::DelayedEventsHandler> delayed_events_handler_;
};

// POST /_matrix/client/unstable/org.matrix.msc4140/delayed_events/{delay_id}/restart
class RestartDelayedEventServlet : public pcp::http::RestServlet {
 public:
  explicit RestartDelayedEventServlet(pcp::HomeServer& hs);
  ~RestartDelayedEventServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "RestartDelayedEventServlet";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::DelayedEventsHandler> delayed_events_handler_;
};

// POST /_matrix/client/unstable/org.matrix.msc4140/delayed_events/{delay_id}/send
class SendDelayedEventServlet : public pcp::http::RestServlet {
 public:
  explicit SendDelayedEventServlet(pcp::HomeServer& hs);
  ~SendDelayedEventServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "SendDelayedEventServlet";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::DelayedEventsHandler> delayed_events_handler_;
};

// GET /_matrix/client/unstable/org.matrix.msc4140/delayed_events/{delay_id}
class DelayedEventServlet : public pcp::http::RestServlet {
 public:
  explicit DelayedEventServlet(pcp::HomeServer& hs);
  ~DelayedEventServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "DelayedEventServlet";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::DelayedEventsHandler> delayed_events_handler_;
};

// GET /_matrix/client/unstable/org.matrix.msc4140/delayed_events
class DelayedEventsServlet : public pcp::http::RestServlet {
 public:
  explicit DelayedEventsServlet(pcp::HomeServer& hs);
  ~DelayedEventsServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "DelayedEventsServlet";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::handlers::DelayedEventsHandler> delayed_events_handler_;
};

// ============================================================================
// 10. Подписки на треды (MSC4306 / MSC4308 — thread_subscriptions.py)
// ============================================================================

// GET/PUT/DELETE /_matrix/client/unstable/io.element.msc4306/rooms/{room_id}/thread/{thread_root_id}/subscription
class ThreadSubscriptionsRestServlet : public pcp::http::RestServlet {
 public:
  struct PutBody {
    std::optional<std::string> automatic;

    [[nodiscard]] static PutBody from_json(const pcp::Json& j);
  };

  explicit ThreadSubscriptionsRestServlet(pcp::HomeServer& hs);
  ~ThreadSubscriptionsRestServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "ThreadSubscriptionsRestServlet";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "PUT", "DELETE"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_DELETE(
      pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer& hs_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::handlers::ThreadSubscriptionsHandler> handler_;
};

// GET /_matrix/client/unstable/io.element.msc4308/thread_subscriptions
class ThreadSubscriptionsPaginationRestServlet : public pcp::http::RestServlet {
 public:
  static constexpr std::int64_t MAX_LIMIT = 512;

  explicit ThreadSubscriptionsPaginationRestServlet(pcp::HomeServer& hs);
  ~ThreadSubscriptionsPaginationRestServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "ThreadSubscriptionsPaginationRestServlet";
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

// ============================================================================
// 11. Общие комнаты пользователей (MSC2666 — mutual_rooms.py)
// ============================================================================

inline constexpr std::size_t MUTUAL_ROOMS_BATCH_LIMIT = 100;

// Разбирает query-параметр `from` (unpadded base64 UTF-8) для /mutual_rooms.
[[nodiscard]] std::optional<std::string> parse_mutual_rooms_batch_token_args(
    const pcp::http::QueryArgsMap& args);

// GET /_matrix/client/{v1,unstable}/mutual_rooms?user_id={user_id}&from={token}
class UserMutualRoomsServlet : public pcp::http::RestServlet {
 public:
  explicit UserMutualRoomsServlet(pcp::HomeServer& hs);
  ~UserMutualRoomsServlet() override = default;

  [[nodiscard]] std::string servlet_name() const override {
    return "UserMutualRoomsServlet";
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
// Функции регистрации сервлетов (по модулям и агрегированные)
// ============================================================================

namespace room_membership {
void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server);
}  // namespace room_membership

namespace room_upgrade {
void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server);
}  // namespace room_upgrade

namespace knock {
void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server);
}  // namespace knock

namespace events {
void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server);
}  // namespace events

namespace relations {
void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server);
}  // namespace relations

namespace retention {
void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server);
}  // namespace retention

namespace reporting {
void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server);
}  // namespace reporting

namespace delayed_events {
void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server);
}  // namespace delayed_events

namespace thread_subscriptions {
void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server);
}  // namespace thread_subscriptions

namespace mutual_rooms {
void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server);
}  // namespace mutual_rooms

namespace room_extras {
void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server);
}  // namespace room_extras

// Регистрирует все дополнительные комнатные и событийные сервлеты из room_extras.
void register_room_extras_servlets(pcp::HomeServer& hs,
                                   pcp::http::JsonResource& http_server);

// Регистрирует ВСЕ комнатные и событийные сервлеты (и room.hpp, и room_extras.hpp).
void register_room_servlets(pcp::HomeServer& hs,
                            pcp::http::JsonResource& http_server);

// Регистрирует устаревшие комнатные сервлеты (RoomInitialSyncRestServlet).
void register_deprecated_room_servlets(pcp::HomeServer& hs,
                                       pcp::http::JsonResource& http_server);

}  // namespace pcp::rest::client
