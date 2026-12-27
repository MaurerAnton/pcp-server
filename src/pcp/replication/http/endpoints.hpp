#pragma once

// Все 37 HTTP-эндпоинтов репликации воркеров Matrix Synapse и ресурс
// ReplicationRestResource PCP Server.
//
// Полный перевод всех 15 модулей из synapse/replication/http/ (Matrix Synapse v1.167.1):
// - __init__.py            (ReplicationRestResource, register_servlets)
// - send_events.py         (ReplicationSendEventsRestServlet)
// - federation.py          (ReplicationFederationSendEventsRestServlet,
//                           ReplicationFederationSendEduRestServlet,
//                           ReplicationGetQueryRestServlet,
//                           ReplicationCleanRoomRestServlet,
//                           ReplicationStoreRoomOnOutlierMembershipRestServlet)
// - membership.py          (ReplicationRemoteJoinRestServlet,
//                           ReplicationRemoteKnockRestServlet,
//                           ReplicationRemoteRejectInviteRestServlet,
//                           ReplicationRemoteRescindKnockRestServlet,
//                           ReplicationUserJoinedLeftRoomRestServlet)
// - devices.py             (ReplicationNotifyDeviceUpdateRestServlet,
//                           ReplicationNotifyUserSignatureUpdateRestServlet,
//                           ReplicationMultiUserDevicesResyncRestServlet,
//                           ReplicationHandleNewDeviceUpdateRestServlet,
//                           ReplicationDeviceHandleRoomUnPartialStated)
// - account_data.py        (ReplicationAddUserAccountDataRestServlet,
//                           ReplicationRemoveUserAccountDataRestServlet,
//                           ReplicationAddRoomAccountDataRestServlet,
//                           ReplicationRemoveRoomAccountDataRestServlet,
//                           ReplicationAddTagRestServlet,
//                           ReplicationRemoveTagRestServlet)
// - register.py            (ReplicationRegisterServlet,
//                           ReplicationPostRegisterActionsServlet)
// - push.py                (ReplicationRemovePusherRestServlet,
//                           ReplicationCopyPusherRestServlet,
//                           ReplicationDeleteAllPushersForUserRestServlet)
// - profile.py             (ReplicationProfileSetField,
//                           ReplicationProfileDeleteField)
// - presence.py            (ReplicationBumpPresenceActiveTime,
//                           ReplicationPresenceSetState)
// - login.py               (RegisterDeviceReplicationServlet)
// - streams.py             (ReplicationGetStreamUpdates)
// - delayed_events.py      (ReplicationAddedDelayedEventRestServlet,
//                           ReplicationCancelDelayedEventsForUserRestServlet)
// - state.py               (ReplicationUpdateCurrentStateRestServlet)
// - deactivate_account.py  (ReplicationNotifyAccountDeactivatedServlet)

#include "pcp/pch.hpp"

#include "pcp/api/room_versions.hpp"
#include "pcp/events/event.hpp"
#include "pcp/replication/http/base.hpp"
#include "pcp/state/state_handler.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/task_scheduler.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::push {
class PusherPool;
}  // namespace pcp::push

namespace pcp::storage {
class DataStores;
namespace main {
class DataStore;
}  // namespace main
}  // namespace pcp::storage

namespace pcp::replication::http {

// Пара (событие, контекст состояния) для сохранения (совпадает с
// pcp::storage::controllers::EventPersistencePair и synapse.events.snapshot.EventPersistencePair).
using EventPersistencePair =
    std::pair<pcp::events::EventPtr, pcp::state::EventContext>;

// ============================================================================
// Абстрактные интерфейсы обработчиков (развязка с pcp::handlers / HomeServer)
// ============================================================================

// Интерфейс EventCreationHandler (synapse/handlers/message.py).
class EventCreationHandlerInterface {
 public:
  virtual ~EventCreationHandlerInterface() = default;

  [[nodiscard]] virtual pcp::events::EventPtr persist_and_notify_client_events(
      const pcp::types::Requester& requester,
      const std::vector<EventPersistencePair>& events_and_context,
      bool ratelimit,
      const std::vector<pcp::types::UserID>& extra_users) = 0;
};

// Интерфейс FederationEventHandler (synapse/handlers/federation_event.py).
class FederationEventHandlerInterface {
 public:
  virtual ~FederationEventHandlerInterface() = default;

  [[nodiscard]] virtual std::int64_t persist_events_and_notify(
      const std::string& room_id,
      const std::vector<EventPersistencePair>& event_and_contexts,
      bool backfilled) = 0;
};

// Интерфейс FederationRegistry (synapse/federation/federation_server.py).
class FederationRegistryInterface {
 public:
  virtual ~FederationRegistryInterface() = default;

  virtual void on_edu(const std::string& edu_type,
                      const std::string& origin,
                      const pcp::Json& content) = 0;

  [[nodiscard]] virtual pcp::Json on_query(const std::string& query_type,
                                           const pcp::Json& args) = 0;
};

// Интерфейс FederationHandler (synapse/handlers/federation.py).
class FederationHandlerInterface {
 public:
  virtual ~FederationHandlerInterface() = default;

  // Возвращает пару (event_id, stream_id).
  [[nodiscard]] virtual std::pair<std::string, std::int64_t> do_invite_join(
      const std::vector<std::string>& remote_room_hosts,
      const std::string& room_id,
      const std::string& user_id,
      const pcp::Json& content) = 0;

  // Возвращает пару (event_id, stream_id).
  [[nodiscard]] virtual std::pair<std::string, std::int64_t> do_knock(
      const std::vector<std::string>& remote_room_hosts,
      const std::string& room_id,
      const std::string& user_id,
      const pcp::Json& content) = 0;
};

// Интерфейс RoomMemberHandler (synapse/handlers/room_member.py).
class RoomMemberHandlerInterface {
 public:
  virtual ~RoomMemberHandlerInterface() = default;

  // Возвращает пару (event_id, stream_id).
  [[nodiscard]] virtual std::pair<std::string, std::int64_t>
  remote_reject_invite(const std::string& invite_event_id,
                       const std::optional<std::string>& txn_id,
                       const pcp::types::Requester& requester,
                       const pcp::Json& content) = 0;

  // Возвращает пару (event_id, stream_id).
  [[nodiscard]] virtual std::pair<std::string, std::int64_t>
  remote_rescind_knock(const std::string& knock_event_id,
                       const std::optional<std::string>& txn_id,
                       const pcp::types::Requester& requester,
                       const pcp::Json& content) = 0;
};

// Интерфейс DeviceListUpdater (synapse/handlers/device.py).
class DeviceListUpdaterInterface {
 public:
  virtual ~DeviceListUpdaterInterface() = default;

  [[nodiscard]] virtual std::map<std::string, std::optional<pcp::Json>>
  multi_user_device_resync(const std::vector<std::string>& user_ids) = 0;
};

// Интерфейс DeviceHandler (synapse/handlers/device.py).
class DeviceHandlerInterface {
 public:
  virtual ~DeviceHandlerInterface() = default;

  virtual void notify_device_update(
      const std::string& user_id,
      const std::vector<std::string>& device_ids) = 0;

  virtual void notify_user_signature_update(
      const std::string& from_user_id,
      const std::vector<std::string>& user_ids) = 0;

  virtual void handle_new_device_update() = 0;

  virtual void handle_room_un_partial_stated(const std::string& room_id) = 0;

  // Необязательный прямой доступ к device_list_updater (если не задан отдельно).
  [[nodiscard]] virtual std::shared_ptr<DeviceListUpdaterInterface>
  device_list_updater() const {
    return nullptr;
  }
};

// Интерфейс AccountDataHandler (synapse/handlers/account_data.py).
class AccountDataHandlerInterface {
 public:
  virtual ~AccountDataHandlerInterface() = default;

  [[nodiscard]] virtual std::int64_t add_account_data_for_user(
      const std::string& user_id,
      const std::string& account_data_type,
      const pcp::Json& content) = 0;

  [[nodiscard]] virtual std::int64_t remove_account_data_for_user(
      const std::string& user_id,
      const std::string& account_data_type) = 0;

  [[nodiscard]] virtual std::int64_t add_account_data_to_room(
      const std::string& user_id,
      const std::string& room_id,
      const std::string& account_data_type,
      const pcp::Json& content) = 0;

  [[nodiscard]] virtual std::int64_t remove_account_data_for_room(
      const std::string& user_id,
      const std::string& room_id,
      const std::string& account_data_type) = 0;

  [[nodiscard]] virtual std::int64_t add_tag_to_room(
      const std::string& user_id,
      const std::string& room_id,
      const std::string& tag,
      const pcp::Json& content) = 0;

  [[nodiscard]] virtual std::int64_t remove_tag_from_room(
      const std::string& user_id,
      const std::string& room_id,
      const std::string& tag) = 0;
};

// Параметры регистрации пользователя для ReplicationRegisterServlet.
struct RegisterUserParams {
  std::string user_id;
  std::optional<std::string> password_hash;
  bool was_guest = false;
  bool make_guest = false;
  std::optional<std::string> appservice_id;
  std::optional<std::string> create_profile_with_displayname;
  bool admin = false;
  std::optional<std::string> user_type;
  std::optional<std::string> address;
  bool shadow_banned = false;
  bool approved = true;

  [[nodiscard]] bool operator==(const RegisterUserParams&) const = default;
};

// Параметры регистрации устройства для RegisterDeviceReplicationServlet.
struct RegisterDeviceParams {
  std::string user_id;
  std::optional<std::string> device_id;
  std::optional<std::string> initial_display_name;
  bool is_guest = false;
  bool is_appservice_ghost = false;
  bool should_issue_refresh_token = false;
  std::optional<std::string> auth_provider_id;
  std::optional<std::string> auth_provider_session_id;

  [[nodiscard]] bool operator==(const RegisterDeviceParams&) const = default;
};

// Интерфейс RegistrationHandler (synapse/handlers/register.py).
class RegistrationHandlerInterface {
 public:
  virtual ~RegistrationHandlerInterface() = default;

  virtual void check_registration_ratelimit(
      const std::optional<std::string>& address) = 0;

  virtual void register_with_store(const RegisterUserParams& params) = 0;

  virtual void post_registration_actions(
      const std::string& user_id,
      const pcp::Json& auth_result,
      const std::optional<std::string>& access_token) = 0;

  [[nodiscard]] virtual pcp::Json register_device_inner(
      const RegisterDeviceParams& params) = 0;
};

// Интерфейс ProfileHandler (synapse/handlers/profile.py).
class ProfileHandlerInterface {
 public:
  virtual ~ProfileHandlerInterface() = default;

  virtual void set_field(const pcp::types::UserID& target_user,
                         const pcp::types::Requester& requester,
                         const std::string& field_name,
                         const pcp::Json& new_value,
                         bool by_admin,
                         bool propagate) = 0;

  virtual void delete_profile_field(const pcp::types::UserID& target_user,
                                    const pcp::types::Requester& requester,
                                    const std::string& field_name,
                                    bool by_admin) = 0;
};

// Интерфейс PresenceHandler (synapse/handlers/presence.py).
class PresenceHandlerInterface {
 public:
  virtual ~PresenceHandlerInterface() = default;

  virtual void bump_presence_active_time(
      const pcp::types::UserID& user,
      const std::optional<std::string>& device_id) = 0;

  virtual void set_state(const pcp::types::UserID& target_user,
                         const std::optional<std::string>& device_id,
                         const pcp::Json& state,
                         bool force_notify,
                         bool is_sync) = 0;
};

// Интерфейс DelayedEventsHandler (synapse/handlers/delayed_events.py).
class DelayedEventsHandlerInterface {
 public:
  virtual ~DelayedEventsHandlerInterface() = default;

  virtual void on_added(std::int64_t next_send_ts) = 0;

  virtual void cancel_all_for_user(const std::string& user_localpart) = 0;
};

// Интерфейс DeactivateAccountHandler (synapse/handlers/deactivate_account.py).
class DeactivateAccountHandlerInterface {
 public:
  virtual ~DeactivateAccountHandlerInterface() = default;

  virtual void notify_account_deactivated(const std::string& user_id,
                                          bool by_admin) = 0;
};

// Агрегат всех обработчиков и хранилищ, передаваемый в сервлеты HTTP-репликации
// и ReplicationRestResource.
struct ReplicationHandlers {
  // Основное хранилище БД (невладеющий указатель на DataStores::main или владеющий shared_ptr).
  pcp::storage::main::DataStore* store = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> owned_store;

  // Контроллер состояния (для EventContext::deserialize).
  std::shared_ptr<pcp::state::StateStorageController> state_storage_controller;

  // Обработчик состояния комнат (для ReplicationUpdateCurrentStateRestServlet).
  std::shared_ptr<pcp::state::StateHandler> state_handler;

  // Пул pushers (для ReplicationRemovePusherRestServlet).
  std::shared_ptr<pcp::push::PusherPool> pusher_pool;

  // Шина сигналов Distributor (для ReplicationUserJoinedLeftRoomRestServlet).
  pcp::util::Distributor* distributor = nullptr;
  std::shared_ptr<pcp::util::Distributor> owned_distributor;

  // Обработчики бизнес-логики.
  std::shared_ptr<EventCreationHandlerInterface> event_creation_handler;
  std::shared_ptr<FederationEventHandlerInterface> federation_event_handler;
  std::shared_ptr<FederationRegistryInterface> federation_registry;
  std::shared_ptr<FederationHandlerInterface> federation_handler;
  std::shared_ptr<RoomMemberHandlerInterface> room_member_handler;
  std::shared_ptr<DeviceHandlerInterface> device_handler;
  std::shared_ptr<DeviceListUpdaterInterface> device_list_updater;
  std::shared_ptr<AccountDataHandlerInterface> account_data_handler;
  std::shared_ptr<RegistrationHandlerInterface> registration_handler;
  std::shared_ptr<ProfileHandlerInterface> profile_handler;
  std::shared_ptr<PresenceHandlerInterface> presence_handler;
  std::shared_ptr<DelayedEventsHandlerInterface> delayed_events_handler;
  std::shared_ptr<DeactivateAccountHandlerInterface> deactivate_account_handler;

  // Опциональные функциональные переопределения операций хранилища/пула
  // (позволяют вызывать эндпоинты в изолированных тестах без полного DataStore).
  std::function<void(const std::string& room_id)> clean_room_for_join_fn;
  std::function<void(const std::string& room_id,
                     const pcp::api::RoomVersion& room_version)>
      maybe_store_room_on_outlier_membership_fn;
  std::function<void(const std::string& app_id,
                     const std::string& pushkey,
                     const std::string& user_id)>
      remove_pusher_fn;
  std::function<void(const std::string& old_room_id,
                     const std::string& new_room_id,
                     const std::string& user_id)>
      copy_push_rules_from_room_to_room_for_user_fn;
  std::function<void(const std::string& user_id)> delete_all_pushers_for_user_fn;
  std::function<void(const std::string& room_id)> update_current_state_fn;
  std::function<void(const pcp::types::UserID& user, const std::string& room_id)>
      user_left_room_fn;

  // Привязывает `store` и `state_storage_controller` из pcp::storage::DataStores.
  void bind_datastores(pcp::storage::DataStores& datastores);

  [[nodiscard]] pcp::storage::main::DataStore* effective_store() const noexcept {
    return store != nullptr ? store : owned_store.get();
  }

  [[nodiscard]] pcp::util::Distributor* effective_distributor() const noexcept {
    return distributor != nullptr ? distributor : owned_distributor.get();
  }
};

// ============================================================================
// 1. send_events.py — ReplicationSendEventsRestServlet
// ============================================================================

class ReplicationSendEventsRestServlet final : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "send_events";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = true;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<
      const std::vector<EventPersistencePair>&,
      const pcp::types::Requester&,
      bool,
      const std::vector<pcp::types::UserID>&>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();

  [[nodiscard]] static pcp::Json serialize_payload(
      const std::vector<EventPersistencePair>& events_and_context,
      const pcp::types::Requester& requester,
      bool ratelimit,
      const std::vector<pcp::types::UserID>& extra_users);

  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationSendEventsRestServlet(ReplicationRuntime runtime,
                                   ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationSendEventsRestServlet";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& payload,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

// Псевдоним для обратной совместимости с одиночной отправкой событий.
using ReplicationSendEventRestServlet = ReplicationSendEventsRestServlet;

void register_send_events_servlets(const ReplicationRuntime& runtime,
                                   const ReplicationHandlers& handlers,
                                   pcp::http::HttpServer& http_server);

// ============================================================================
// 2. federation.py — 5 эндпоинтов федеративной репликации
// ============================================================================

class ReplicationFederationSendEventsRestServlet final
    : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "fed_send_events";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = true;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<
      const std::string&,
      const std::vector<EventPersistencePair>&,
      bool>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();

  [[nodiscard]] static pcp::Json serialize_payload(
      const std::string& room_id,
      const std::vector<EventPersistencePair>& event_and_contexts,
      bool backfilled);

  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationFederationSendEventsRestServlet(ReplicationRuntime runtime,
                                             ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationFederationSendEventsRestServlet";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

class ReplicationFederationSendEduRestServlet final
    : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "fed_send_edu";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = true;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<const std::string&,
                                             const std::string&,
                                             const pcp::Json&>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();

  [[nodiscard]] static pcp::Json serialize_payload(const std::string& edu_type,
                                                   const std::string& origin,
                                                   const pcp::Json& content);

  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationFederationSendEduRestServlet(ReplicationRuntime runtime,
                                          ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationFederationSendEduRestServlet";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

class ReplicationGetQueryRestServlet final : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "fed_query";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = false;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn =
      ReplicationClientCallable<const std::string&, const pcp::Json&>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();

  [[nodiscard]] static pcp::Json serialize_payload(
      const std::string& query_type,
      const pcp::Json& args,
      const std::optional<std::string>& origin = std::nullopt);

  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationGetQueryRestServlet(ReplicationRuntime runtime,
                                 ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationGetQueryRestServlet";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

class ReplicationCleanRoomRestServlet final : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "fed_cleanup_room";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = true;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<const std::string&>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();
  [[nodiscard]] static pcp::Json serialize_payload(const std::string& room_id);
  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationCleanRoomRestServlet(ReplicationRuntime runtime,
                                  ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationCleanRoomRestServlet";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

using ReplicationFederationClearQueueRestServlet =
    ReplicationCleanRoomRestServlet;

class ReplicationStoreRoomOnOutlierMembershipRestServlet final
    : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "store_room_on_outlier_membership";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = true;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<const std::string&,
                                             const pcp::api::RoomVersion&>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();
  [[nodiscard]] static pcp::Json serialize_payload(
      const std::string& room_id, const pcp::api::RoomVersion& room_version);
  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationStoreRoomOnOutlierMembershipRestServlet(
      ReplicationRuntime runtime, ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationStoreRoomOnOutlierMembershipRestServlet";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

void register_federation_servlets(const ReplicationRuntime& runtime,
                                  const ReplicationHandlers& handlers,
                                  pcp::http::HttpServer& http_server);

// ============================================================================
// 3. membership.py — 5 эндпоинтов удалённого членства и сигналов выхода
// ============================================================================

class ReplicationRemoteJoinRestServlet final : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "remote_join";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = true;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<
      const pcp::types::Requester&,
      const std::string&,
      const std::string&,
      const std::vector<std::string>&,
      const pcp::Json&>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();

  [[nodiscard]] static pcp::Json serialize_payload(
      const pcp::types::Requester& requester,
      const std::string& room_id,
      const std::string& user_id,
      const std::vector<std::string>& remote_room_hosts,
      const pcp::Json& content);

  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationRemoteJoinRestServlet(ReplicationRuntime runtime,
                                   ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationRemoteJoinRestServlet";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

class ReplicationRemoteKnockRestServlet final : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "remote_knock";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = true;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<
      const pcp::types::Requester&,
      const std::string&,
      const std::string&,
      const std::vector<std::string>&,
      const pcp::Json&>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();

  [[nodiscard]] static pcp::Json serialize_payload(
      const pcp::types::Requester& requester,
      const std::string& room_id,
      const std::string& user_id,
      const std::vector<std::string>& remote_room_hosts,
      const pcp::Json& content);

  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationRemoteKnockRestServlet(ReplicationRuntime runtime,
                                    ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationRemoteKnockRestServlet";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

class ReplicationRemoteRejectInviteRestServlet final
    : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "remote_reject_invite";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = true;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<
      const std::string&,
      const std::optional<std::string>&,
      const pcp::types::Requester&,
      const pcp::Json&>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();

  [[nodiscard]] static pcp::Json serialize_payload(
      const std::string& invite_event_id,
      const std::optional<std::string>& txn_id,
      const pcp::types::Requester& requester,
      const pcp::Json& content);

  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationRemoteRejectInviteRestServlet(ReplicationRuntime runtime,
                                           ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationRemoteRejectInviteRestServlet";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

class ReplicationRemoteRescindKnockRestServlet final
    : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "remote_rescind_knock";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = true;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<
      const std::string&,
      const std::optional<std::string>&,
      const pcp::types::Requester&,
      const pcp::Json&>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();

  [[nodiscard]] static pcp::Json serialize_payload(
      const std::string& knock_event_id,
      const std::optional<std::string>& txn_id,
      const pcp::types::Requester& requester,
      const pcp::Json& content);

  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationRemoteRescindKnockRestServlet(ReplicationRuntime runtime,
                                           ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationRemoteRescindKnockRestServlet";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

class ReplicationUserJoinedLeftRoomRestServlet final
    : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "membership_change";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = false;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<const std::string&,
                                             const std::string&,
                                             const std::string&>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();

  [[nodiscard]] static pcp::Json serialize_payload(const std::string& room_id,
                                                   const std::string& user_id,
                                                   const std::string& change);

  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationUserJoinedLeftRoomRestServlet(ReplicationRuntime runtime,
                                           ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationUserJoinedLeftRoomRestServlet";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

using ReplicationUserMembershipRestServlet =
    ReplicationUserJoinedLeftRoomRestServlet;

void register_membership_servlets(const ReplicationRuntime& runtime,
                                  const ReplicationHandlers& handlers,
                                  pcp::http::HttpServer& http_server);

// ============================================================================
// 4. devices.py — 5 эндпоинтов списков устройств и кросс-подписей
// ============================================================================

class ReplicationNotifyDeviceUpdateRestServlet final
    : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "notify_device_update";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = false;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<
      const std::string&,
      const std::vector<std::string>&>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();

  [[nodiscard]] static pcp::Json serialize_payload(
      const std::string& user_id, const std::vector<std::string>& device_ids);

  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationNotifyDeviceUpdateRestServlet(ReplicationRuntime runtime,
                                           ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationNotifyDeviceUpdateRestServlet";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

using ReplicationDeviceMessageRestServlet =
    ReplicationNotifyDeviceUpdateRestServlet;

class ReplicationNotifyUserSignatureUpdateRestServlet final
    : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "notify_user_signature_update";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = false;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<
      const std::string&,
      const std::vector<std::string>&>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();

  [[nodiscard]] static pcp::Json serialize_payload(
      const std::string& from_user_id,
      const std::vector<std::string>& user_ids);

  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationNotifyUserSignatureUpdateRestServlet(ReplicationRuntime runtime,
                                                  ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationNotifyUserSignatureUpdateRestServlet";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

class ReplicationMultiUserDevicesResyncRestServlet final
    : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "multi_user_device_resync";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = true;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn =
      ReplicationClientCallable<const std::vector<std::string>&>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();

  [[nodiscard]] static pcp::Json serialize_payload(
      const std::vector<std::string>& user_ids);

  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationMultiUserDevicesResyncRestServlet(ReplicationRuntime runtime,
                                               ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationMultiUserDevicesResyncRestServlet";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

class ReplicationHandleNewDeviceUpdateRestServlet final
    : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "handle_new_device_update";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = false;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();
  [[nodiscard]] static pcp::Json serialize_payload();
  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationHandleNewDeviceUpdateRestServlet(ReplicationRuntime runtime,
                                              ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationHandleNewDeviceUpdateRestServlet";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

class ReplicationDeviceHandleRoomUnPartialStated final
    : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME =
      "device_handle_room_un_partial_stated";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = true;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<const std::string&>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();
  [[nodiscard]] static pcp::Json serialize_payload(const std::string& room_id);
  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationDeviceHandleRoomUnPartialStated(ReplicationRuntime runtime,
                                             ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationDeviceHandleRoomUnPartialStated";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

void register_devices_servlets(const ReplicationRuntime& runtime,
                               const ReplicationHandlers& handlers,
                               pcp::http::HttpServer& http_server);

// ============================================================================
// 5. account_data.py — 6 эндпоинтов данных аккаунта и тегов комнат
// ============================================================================

class ReplicationAddUserAccountDataRestServlet final
    : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "add_user_account_data";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = false;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<const std::string&,
                                             const std::string&,
                                             const pcp::Json&>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();

  [[nodiscard]] static pcp::Json serialize_payload(
      const std::string& user_id,
      const std::string& account_data_type,
      const pcp::Json& content);

  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationAddUserAccountDataRestServlet(ReplicationRuntime runtime,
                                           ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationAddUserAccountDataRestServlet";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

using ReplicationAddAccountDataRestServlet =
    ReplicationAddUserAccountDataRestServlet;

class ReplicationRemoveUserAccountDataRestServlet final
    : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "remove_user_account_data";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = false;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn =
      ReplicationClientCallable<const std::string&, const std::string&>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();

  [[nodiscard]] static pcp::Json serialize_payload(
      const std::string& user_id, const std::string& account_data_type);

  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationRemoveUserAccountDataRestServlet(ReplicationRuntime runtime,
                                              ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationRemoveUserAccountDataRestServlet";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

class ReplicationAddRoomAccountDataRestServlet final
    : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "add_room_account_data";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = false;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<const std::string&,
                                             const std::string&,
                                             const std::string&,
                                             const pcp::Json&>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();

  [[nodiscard]] static pcp::Json serialize_payload(
      const std::string& user_id,
      const std::string& room_id,
      const std::string& account_data_type,
      const pcp::Json& content);

  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationAddRoomAccountDataRestServlet(ReplicationRuntime runtime,
                                           ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationAddRoomAccountDataRestServlet";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

class ReplicationRemoveRoomAccountDataRestServlet final
    : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "remove_room_account_data";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = false;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<const std::string&,
                                             const std::string&,
                                             const std::string&>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();

  [[nodiscard]] static pcp::Json serialize_payload(
      const std::string& user_id,
      const std::string& room_id,
      const std::string& account_data_type,
      const pcp::Json& content = pcp::Json::object());

  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationRemoveRoomAccountDataRestServlet(ReplicationRuntime runtime,
                                              ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationRemoveRoomAccountDataRestServlet";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

class ReplicationAddTagRestServlet final : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "add_tag";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = false;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<const std::string&,
                                             const std::string&,
                                             const std::string&,
                                             const pcp::Json&>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();

  [[nodiscard]] static pcp::Json serialize_payload(const std::string& user_id,
                                                   const std::string& room_id,
                                                   const std::string& tag,
                                                   const pcp::Json& content);

  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationAddTagRestServlet(ReplicationRuntime runtime,
                               ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationAddTagRestServlet";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

class ReplicationRemoveTagRestServlet final : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "remove_tag";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = false;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<const std::string&,
                                             const std::string&,
                                             const std::string&>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();

  [[nodiscard]] static pcp::Json serialize_payload(const std::string& user_id,
                                                   const std::string& room_id,
                                                   const std::string& tag);

  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationRemoveTagRestServlet(ReplicationRuntime runtime,
                                  ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationRemoveTagRestServlet";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

void register_account_data_servlets(const ReplicationRuntime& runtime,
                                    const ReplicationHandlers& handlers,
                                    pcp::http::HttpServer& http_server);

// ============================================================================
// 6. register.py — 2 эндпоинта регистрации пользователей
// ============================================================================

class ReplicationRegisterServlet final : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "register_user";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = true;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<const RegisterUserParams&>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();

  [[nodiscard]] static pcp::Json serialize_payload(
      const RegisterUserParams& params);

  [[nodiscard]] static pcp::Json serialize_payload(
      const std::string& user_id,
      const std::optional<std::string>& password_hash,
      bool was_guest,
      bool make_guest,
      const std::optional<std::string>& appservice_id,
      const std::optional<std::string>& create_profile_with_displayname,
      bool admin,
      const std::optional<std::string>& user_type,
      const std::optional<std::string>& address,
      bool shadow_banned,
      bool approved);

  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationRegisterServlet(ReplicationRuntime runtime,
                             ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationRegisterServlet";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
  bool approval_default_ = true;
};

using ReplicationRegisterRestServlet = ReplicationRegisterServlet;

class ReplicationPostRegisterActionsServlet final : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "post_register";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = true;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<
      const std::string&,
      const pcp::Json&,
      const std::optional<std::string>&>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();

  [[nodiscard]] static pcp::Json serialize_payload(
      const std::string& user_id,
      const pcp::Json& auth_result,
      const std::optional<std::string>& access_token);

  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationPostRegisterActionsServlet(ReplicationRuntime runtime,
                                        ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationPostRegisterActionsServlet";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

void register_register_servlets(const ReplicationRuntime& runtime,
                                const ReplicationHandlers& handlers,
                                pcp::http::HttpServer& http_server);

// ============================================================================
// 7. push.py — 3 эндпоинта управления pushers и копирования push-правил
// ============================================================================

class ReplicationRemovePusherRestServlet final : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "remove_pusher";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = false;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<const std::string&,
                                             const std::string&,
                                             const std::string&>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();

  [[nodiscard]] static pcp::Json serialize_payload(const std::string& app_id,
                                                   const std::string& pushkey,
                                                   const std::string& user_id);

  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationRemovePusherRestServlet(ReplicationRuntime runtime,
                                     ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationRemovePusherRestServlet";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

using ReplicationPushUpdateRestServlet = ReplicationRemovePusherRestServlet;

class ReplicationCopyPusherRestServlet final : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "copy_push_rules";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = false;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<const std::string&,
                                             const std::string&,
                                             const std::string&>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();

  [[nodiscard]] static pcp::Json serialize_payload(
      const std::string& user_id,
      const std::string& old_room_id,
      const std::string& new_room_id);

  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationCopyPusherRestServlet(ReplicationRuntime runtime,
                                   ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationCopyPusherRestServlet";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

class ReplicationDeleteAllPushersForUserRestServlet final
    : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "delete_all_pushers_for_user";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = false;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<const std::string&>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();
  [[nodiscard]] static pcp::Json serialize_payload(const std::string& user_id);
  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationDeleteAllPushersForUserRestServlet(ReplicationRuntime runtime,
                                                ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationDeleteAllPushersForUserRestServlet";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

void register_push_servlets(const ReplicationRuntime& runtime,
                            const ReplicationHandlers& handlers,
                            pcp::http::HttpServer& http_server);

// ============================================================================
// 8. profile.py — 2 эндпоинта обновления и удаления полей профиля
// ============================================================================

class ReplicationProfileSetField final : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "profile_set_field";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = false;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<const std::string&,
                                             const pcp::types::Requester&,
                                             const std::string&,
                                             const pcp::Json&,
                                             bool,
                                             bool>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();

  [[nodiscard]] static pcp::Json serialize_payload(
      const std::string& user_id,
      const pcp::types::Requester& requester,
      const std::string& field_name,
      const pcp::Json& new_value,
      bool by_admin,
      bool propagate);

  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationProfileSetField(ReplicationRuntime runtime,
                             ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationProfileSetField";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

using ReplicationProfileUpdateRestServlet = ReplicationProfileSetField;

class ReplicationProfileDeleteField final : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "profile_delete_field";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = false;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<const std::string&,
                                             const pcp::types::Requester&,
                                             const std::string&,
                                             bool>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();

  [[nodiscard]] static pcp::Json serialize_payload(
      const std::string& user_id,
      const pcp::types::Requester& requester,
      const std::string& field_name,
      bool by_admin);

  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationProfileDeleteField(ReplicationRuntime runtime,
                                ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationProfileDeleteField";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

void register_profile_servlets(const ReplicationRuntime& runtime,
                               const ReplicationHandlers& handlers,
                               pcp::http::HttpServer& http_server);

// ============================================================================
// 9. presence.py — 2 эндпоинта обновления присутствия пользователей
// ============================================================================

class ReplicationBumpPresenceActiveTime final : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "bump_presence_active_time";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = false;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<
      const std::string&,
      const std::optional<std::string>&>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();

  [[nodiscard]] static pcp::Json serialize_payload(
      const std::string& user_id, const std::optional<std::string>& device_id);

  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationBumpPresenceActiveTime(ReplicationRuntime runtime,
                                    ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationBumpPresenceActiveTime";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

class ReplicationPresenceSetState final : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "presence_set_state";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = false;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<
      const std::string&,
      const std::optional<std::string>&,
      const pcp::Json&,
      bool,
      bool>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();

  [[nodiscard]] static pcp::Json serialize_payload(
      const std::string& user_id,
      const std::optional<std::string>& device_id,
      const pcp::Json& state,
      bool force_notify = false,
      bool is_sync = false);

  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationPresenceSetState(ReplicationRuntime runtime,
                              ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationPresenceSetState";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

using ReplicationPresenceSetStateRestServlet = ReplicationPresenceSetState;

void register_presence_servlets(const ReplicationRuntime& runtime,
                                const ReplicationHandlers& handlers,
                                pcp::http::HttpServer& http_server);

// ============================================================================
// 10. login.py — RegisterDeviceReplicationServlet
// ============================================================================

class RegisterDeviceReplicationServlet final : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "device_check_registered";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = true;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<const RegisterDeviceParams&>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();

  [[nodiscard]] static pcp::Json serialize_payload(
      const RegisterDeviceParams& params);

  [[nodiscard]] static pcp::Json serialize_payload(
      const std::string& user_id,
      const std::optional<std::string>& device_id,
      const std::optional<std::string>& initial_display_name,
      bool is_guest,
      bool is_appservice_ghost,
      bool should_issue_refresh_token,
      const std::optional<std::string>& auth_provider_id,
      const std::optional<std::string>& auth_provider_session_id);

  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  RegisterDeviceReplicationServlet(ReplicationRuntime runtime,
                                   ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "RegisterDeviceReplicationServlet";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

using ReplicationLoginRestServlet = RegisterDeviceReplicationServlet;

void register_login_servlets(const ReplicationRuntime& runtime,
                             const ReplicationHandlers& handlers,
                             pcp::http::HttpServer& http_server);

// ============================================================================
// 11. streams.py — ReplicationGetStreamUpdates
// ============================================================================

class ReplicationGetStreamUpdates final : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "get_repl_stream_updates";
  static constexpr std::string_view METHOD = "GET";
  static constexpr bool CACHE = true;
  static constexpr bool WAIT_FOR_STREAMS = false;

  using ClientFn = ReplicationClientCallable<const std::string&,
                                             std::int64_t,
                                             std::int64_t>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();

  [[nodiscard]] static pcp::Json serialize_payload(
      const std::string& stream_name,
      std::int64_t from_token,
      std::int64_t upto_token);

  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  explicit ReplicationGetStreamUpdates(ReplicationRuntime runtime);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationGetStreamUpdates";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;
};

using ReplicationStreamsRestServlet = ReplicationGetStreamUpdates;

void register_streams_servlets(const ReplicationRuntime& runtime,
                               pcp::http::HttpServer& http_server);

// ============================================================================
// 12. delayed_events.py — 2 эндпоинта отложенных событий (MSC4140)
// ============================================================================

class ReplicationAddedDelayedEventRestServlet final
    : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "added_delayed_event";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = false;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<std::int64_t>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();
  [[nodiscard]] static pcp::Json serialize_payload(std::int64_t next_send_ts);
  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationAddedDelayedEventRestServlet(ReplicationRuntime runtime,
                                          ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationAddedDelayedEventRestServlet";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

using ReplicationDelayedEventsRestServlet =
    ReplicationAddedDelayedEventRestServlet;

class ReplicationCancelDelayedEventsForUserRestServlet final
    : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "cancel_delayed_events_for_user";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = false;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<const std::string&>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();
  [[nodiscard]] static pcp::Json serialize_payload(
      const std::string& user_localpart);
  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationCancelDelayedEventsForUserRestServlet(ReplicationRuntime runtime,
                                                   ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationCancelDelayedEventsForUserRestServlet";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

void register_delayed_events_servlets(const ReplicationRuntime& runtime,
                                      const ReplicationHandlers& handlers,
                                      pcp::http::HttpServer& http_server);

// ============================================================================
// 13. state.py — ReplicationUpdateCurrentStateRestServlet
// ============================================================================

class ReplicationUpdateCurrentStateRestServlet final
    : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "update_current_state";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = true;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<const std::string&>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();
  [[nodiscard]] static pcp::Json serialize_payload(const std::string& room_id);
  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationUpdateCurrentStateRestServlet(ReplicationRuntime runtime,
                                           ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationUpdateCurrentStateRestServlet";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
  pcp::config::RoutableShardedWorkerHandlingConfig events_shard_config_{
      {std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME)}};
};

using ReplicationStateResetRestServlet =
    ReplicationUpdateCurrentStateRestServlet;

void register_state_servlets(const ReplicationRuntime& runtime,
                             const ReplicationHandlers& handlers,
                             pcp::http::HttpServer& http_server);

// ============================================================================
// 14. deactivate_account.py — ReplicationNotifyAccountDeactivatedServlet
// ============================================================================

class ReplicationNotifyAccountDeactivatedServlet final
    : public ReplicationEndpoint {
 public:
  static constexpr std::string_view NAME = "notify_account_deactivated";
  static constexpr std::string_view METHOD = "POST";
  static constexpr bool CACHE = true;
  static constexpr bool WAIT_FOR_STREAMS = true;

  using ClientFn = ReplicationClientCallable<const std::string&, bool>;

  [[nodiscard]] static ReplicationEndpointSpec endpoint_spec();
  [[nodiscard]] static pcp::Json serialize_payload(const std::string& user_id,
                                                   bool by_admin);
  [[nodiscard]] static ClientFn make_client(ReplicationRuntime runtime);

  ReplicationNotifyAccountDeactivatedServlet(ReplicationRuntime runtime,
                                             ReplicationHandlers handlers);

  [[nodiscard]] std::string servlet_classname() const override {
    return "ReplicationNotifyAccountDeactivatedServlet";
  }

 protected:
  [[nodiscard]] ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) override;

 private:
  ReplicationHandlers handlers_;
};

using ReplicationDeactivateAccountRestServlet =
    ReplicationNotifyAccountDeactivatedServlet;

void register_deactivate_account_servlets(const ReplicationRuntime& runtime,
                                          const ReplicationHandlers& handlers,
                                          pcp::http::HttpServer& http_server);

// ============================================================================
// 15. __init__.py — Общая регистрация сервлетов и ReplicationRestResource
// ============================================================================

// Регистрирует все HTTP-сервлеты репликации на http_server в точном порядке
// synapse/replication/http/__init__.py (с учётом worker_app, msc3391_enabled
// и writers.events).
void register_servlets(const ReplicationRuntime& runtime,
                       const ReplicationHandlers& handlers,
                       pcp::http::HttpServer& http_server);

// HTTP-ресурс `/_synapse/replication` (перевод ReplicationRestResource из
// synapse/replication/http/__init__.py: canonical_json=False, extract_context=True).
class ReplicationRestResource final : public pcp::http::JsonResource {
 public:
  ReplicationRestResource(ReplicationRuntime runtime,
                          ReplicationHandlers handlers);

  [[nodiscard]] std::string resource_name() const override {
    return "ReplicationRestResource";
  }

  void register_servlets(const ReplicationRuntime& runtime,
                         const ReplicationHandlers& handlers);
};

}  // namespace pcp::replication::http
