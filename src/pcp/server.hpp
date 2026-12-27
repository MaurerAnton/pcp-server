#pragma once

// Центральный контейнер внедрения зависимостей (DI) домашнего сервера PCP Server.
// Полный перевод synapse/server.py (Matrix Synapse v1.167.1) в C++23.
//
// Все подсистемы и обработчики объявлены через forward declarations для
// минимального времени компиляции клиентских и федеративных сервлетов;
// полные определения подключаются исключительно в server.cpp.

#include "pcp/pch.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

// ============================================================================
// Опережающие объявления (forward declarations) всех подсистем PCP Server
// ============================================================================

namespace pcp::config {
class HomeServerConfig;
struct SigningKey;
}  // namespace pcp::config

namespace pcp::types {
class UserID;
}  // namespace pcp::types

namespace pcp::util {
class Clock;
class Distributor;
class FederationRateLimiter;
class MacaroonGenerator;
class TaskScheduler;
}  // namespace pcp::util

namespace pcp::storage {
class DataStores;
}  // namespace pcp::storage

namespace pcp::storage::main {
class DataStore;
}  // namespace pcp::storage::main

namespace pcp::storage::controllers {
class StorageControllers;
}  // namespace pcp::storage::controllers

namespace pcp::storage::state {
class StateGroupStore;
}  // namespace pcp::storage::state

namespace pcp::crypto {
class ClientTLSOptionsFactory;
class FederationPolicyForHTTPS;
class Keyring;
class RegularPolicyForHTTPS;
class ServerContextFactory;
}  // namespace pcp::crypto

namespace pcp::state {
class StateHandler;
class StateResolutionHandler;
}  // namespace pcp::state

namespace pcp::streams {
class EventSources;
}  // namespace pcp::streams

namespace pcp::api {
class AuthBlocking;
class BaseAuth;
class Filtering;
class Ratelimiter;
class RequestRatelimiter;
}  // namespace pcp::api

namespace pcp::events {
class EventBuilderFactory;
class EventClientSerializer;
}  // namespace pcp::events

namespace pcp::http {
class ClientRestResource;
class HttpResource;
class JsonResource;
class MatrixFederationHttpClient;
class ReplicationClient;
class RestServlet;
class SimpleHttpClient;
class SynapseSite;
}  // namespace pcp::http

namespace pcp::federation {
class AbstractFederationSender;
class Authenticator;
class FederationClient;
class FederationHandlerRegistry;
class FederationServer;
class TransportLayerClient;
class TransportLayerServer;
}  // namespace pcp::federation

namespace pcp::media {
class MediaRepository;
class MediaRepositoryResource;
}  // namespace pcp::media

namespace pcp::appservice {
class ApplicationServiceApi;
class ApplicationServiceScheduler;
}  // namespace pcp::appservice

namespace pcp::module_api {
class ModuleApi;
class ModuleApiCallbacks;
}  // namespace pcp::module_api

namespace pcp::server_notices {
class ServerNoticesManager;
class WorkerServerNoticesSender;
}  // namespace pcp::server_notices

namespace pcp::push {
class BulkPushRuleEvaluator;
class PusherPool;
class SendEmailHandler;
}  // namespace pcp::push

namespace pcp::metrics {
class CommonUsageMetricsManager;
class MetricsResource;
}  // namespace pcp::metrics

namespace pcp::replication::tcp {
class ExternalCache;
class ReplicationCommandHandler;
class ReplicationDataHandler;
class ReplicationStreamer;
class Stream;
}  // namespace pcp::replication::tcp

namespace pcp::replication::http {
class ReplicationRestResource;
}  // namespace pcp::replication::http

namespace pcp::handlers {
class AccountDataHandler;
class AccountHandler;
class AccountValidityHandler;
class AdminHandler;
class ApplicationServicesHandler;
class AuthHandler;
class BasePresenceHandler;
class CasHandler;
class DeactivateAccountHandler;
class DelayedEventsHandler;
class DeviceHandler;
class DeviceMessageHandler;
class DirectoryHandler;
class E2eKeysHandler;
class E2eRoomKeysHandler;
class EventAuthHandler;
class EventCreationHandler;
class EventHandler;
class EventStreamHandler;
class FederationEventHandler;
class FederationHandler;
class FollowerTypingHandler;
class IdentityHandler;
class InitialSyncHandler;
class JwtHandler;
class MacaroonAuthHandler;
class MatrixRtcLiveKitHandler;
class MessageHandler;
class OidcHandler;
class PaginationHandler;
class PasswordAuthProvider;
class PasswordPolicyHandler;
class PresenceRouter;
class ProfileHandler;
class PushRulesHandler;
class ReadMarkerHandler;
class ReceiptsHandler;
class RegistrationHandler;
class RelationsHandler;
class ReportsHandler;
class RoomContextHandler;
class RoomCreationHandler;
class RoomForgetterHandler;
class RoomListHandler;
class RoomMemberHandler;
class RoomPolicyHandler;
class RoomShutdownHandler;
class RoomSummaryHandler;
class SamlHandler;
class SearchHandler;
class SendEmailHandler;
class ServerAnnouncementsHandler;
class SetPasswordHandler;
class SlidingSyncHandler;
class SsoHandler;
class StatsHandler;
class SyncHandler;
class ThreadSubscriptionsHandler;
class TimestampLookupHandler;
class TypingWriterHandler;
class UserDirectoryHandler;
class WorkerLocksHandler;
}  // namespace pcp::handlers

namespace pcp {

class Notifier;
class ReplicationNotifier;
class VisibilityStorage;

// ============================================================================
// Диагностическая информация о состоянии завершения работы HomeServer
// ============================================================================

struct ShutdownInfo {
  bool shutdown_started = false;
  bool shutdown_completed = false;
  std::size_t sync_handlers_executed = 0;
  std::size_t async_handlers_executed = 0;
  std::size_t listeners_stopped = 0;
};

// ============================================================================
// HomeServer — центральный контейнер зависимостей и жизненного цикла PCP Server
// (перевод synapse/server.py: HomeServer)
// ============================================================================

class HomeServer {
 public:
  // Конструкторы с поддержкой владеющей и невладеющей передачи HomeServerConfig
  // (HomeServerConfig некопируем и неперемещаем в C++23).
  explicit HomeServer(std::shared_ptr<config::HomeServerConfig> config,
                      std::shared_ptr<util::Clock> clock = nullptr);

  explicit HomeServer(std::shared_ptr<const config::HomeServerConfig> config,
                      std::shared_ptr<util::Clock> clock = nullptr);

  explicit HomeServer(std::unique_ptr<config::HomeServerConfig> config,
                      std::shared_ptr<util::Clock> clock = nullptr);

  // Невладеющая ссылка: вызывающая сторона гарантирует время жизни config дольше HomeServer.
  explicit HomeServer(const config::HomeServerConfig& config,
                      std::shared_ptr<util::Clock> clock = nullptr);

  virtual ~HomeServer();

  HomeServer(const HomeServer&) = delete;
  HomeServer& operator=(const HomeServer&) = delete;
  HomeServer(HomeServer&&) = delete;
  HomeServer& operator=(HomeServer&&) = delete;

  // ==========================================================================
  // Жизненный цикл домашнего сервера (setup / start / shutdown)
  // ==========================================================================

  // Инициализирует хранилища (включая prepare_database), криптографию, HTTP-клиенты,
  // федерацию, медиа, appservices, модули, pushers, репликацию и все обработчики.
  // Идемпотентен при повторном вызове.
  void setup();

  // Запускает фоновые задачи, обновления БД, планировщик AS, пушеры и сбор метрик.
  void start_background_tasks();

  // Создаёт и запускает все настроенные HTTP/TLS/UNIX-слушатели (client, federation,
  // media, replication, metrics, health, static и веб-ресурсы модулей).
  void start_listening();

  // Выполняет корректное завершение работы: останавливает слушатели, запускает
  // зарегистрированные shutdown-обработчики, гасит все подсистемы, очищает
  // глобальные метрики LaterGauge/кэшей и закрывает пулы БД.
  void shutdown();

  // ==========================================================================
  // Базовая идентификация, конфигурация и принадлежность домену
  // ==========================================================================

  [[nodiscard]] const config::HomeServerConfig& get_config() const noexcept;
  // Псевдоним, требуемый шаблоном http::JsonResource(HomeServerT&).
  [[nodiscard]] const config::HomeServerConfig& config() const noexcept {
    return get_config();
  }
  [[nodiscard]] std::shared_ptr<const config::HomeServerConfig>
  get_config_shared() const noexcept {
    return config_;
  }

  [[nodiscard]] util::Clock& get_clock() const noexcept;
  [[nodiscard]] std::shared_ptr<util::Clock> get_clock_shared() const noexcept {
    return clock_;
  }

  [[nodiscard]] const std::string& get_hostname() const noexcept {
    return hostname_;
  }
  [[nodiscard]] const config::SigningKey& get_signing_key() const noexcept;
  [[nodiscard]] const std::string& get_instance_id() const noexcept {
    return instance_id_;
  }
  [[nodiscard]] const std::string& get_instance_name() const noexcept {
    return instance_name_;
  }
  [[nodiscard]] std::string get_version_string() const;

  // Проверяет, принадлежит ли идентификатор Matrix (UserID / RoomAlias / и т.п.) этому серверу.
  [[nodiscard]] bool is_mine(const types::UserID& user) const noexcept;
  [[nodiscard]] bool is_mine_id(std::string_view entity_id) const noexcept;
  [[nodiscard]] bool is_mine_server_name(
      std::string_view server_name) const noexcept;
  [[nodiscard]] bool should_send_federation() const noexcept;
  [[nodiscard]] bool is_setup() const noexcept {
    return setup_done_.load(std::memory_order_acquire);
  }
  [[nodiscard]] bool is_shutting_down() const noexcept {
    return shutting_down_.load(std::memory_order_acquire);
  }

  // ==========================================================================
  // Хранилища, состояние, криптография, события и уведомления
  // ==========================================================================

  [[nodiscard]] std::shared_ptr<storage::DataStores> get_datastores();
  [[nodiscard]] std::shared_ptr<storage::main::DataStore> get_datastore();
  [[nodiscard]] std::shared_ptr<storage::controllers::StorageControllers>
  get_storage_controllers();
  [[nodiscard]] std::shared_ptr<storage::state::StateGroupStore>
  get_state_store();

  [[nodiscard]] std::shared_ptr<crypto::Keyring> get_keyring();
  [[nodiscard]] std::shared_ptr<Notifier> get_notifier();
  [[nodiscard]] std::shared_ptr<ReplicationNotifier> get_replication_notifier();
  [[nodiscard]] std::shared_ptr<streams::EventSources> get_event_sources();
  [[nodiscard]] std::shared_ptr<VisibilityStorage> get_visibility_storage();

  [[nodiscard]] std::shared_ptr<state::StateHandler> get_state_handler();
  [[nodiscard]] std::shared_ptr<state::StateResolutionHandler>
  get_state_resolution_handler();

  [[nodiscard]] std::shared_ptr<api::BaseAuth> get_auth();
  [[nodiscard]] std::shared_ptr<api::AuthBlocking> get_auth_blocking();
  [[nodiscard]] std::shared_ptr<api::Filtering> get_filtering();

  [[nodiscard]] std::shared_ptr<util::Distributor> get_distributor();
  [[nodiscard]] std::shared_ptr<util::MacaroonGenerator>
  get_macaroon_generator();
  [[nodiscard]] std::shared_ptr<util::TaskScheduler> get_task_scheduler();

  [[nodiscard]] std::shared_ptr<events::EventBuilderFactory>
  get_event_builder_factory();
  [[nodiscard]] std::shared_ptr<events::EventClientSerializer>
  get_event_client_serializer();

  // ==========================================================================
  // Исходящие HTTP-клиенты, фабрики TLS и ограничители частоты запросов
  // ==========================================================================

  [[nodiscard]] std::shared_ptr<http::SimpleHttpClient> get_http_client();
  [[nodiscard]] std::shared_ptr<http::SimpleHttpClient>
  get_simple_http_client();
  [[nodiscard]] std::shared_ptr<http::SimpleHttpClient>
  get_proxied_http_client();
  [[nodiscard]] std::shared_ptr<http::SimpleHttpClient>
  get_proxied_blocklisted_http_client();
  [[nodiscard]] std::shared_ptr<http::MatrixFederationHttpClient>
  get_federation_http_client();
  [[nodiscard]] std::shared_ptr<http::ReplicationClient>
  get_replication_client();

  [[nodiscard]] std::shared_ptr<crypto::RegularPolicyForHTTPS>
  get_http_client_context_factory();
  [[nodiscard]] std::shared_ptr<crypto::FederationPolicyForHTTPS>
  get_federation_tls_context_factory();
  [[nodiscard]] std::shared_ptr<crypto::ServerContextFactory>
  get_server_tls_context_factory();

  [[nodiscard]] std::shared_ptr<api::Ratelimiter>
  get_registration_ratelimiter();
  [[nodiscard]] std::shared_ptr<api::Ratelimiter>
  get_profile_lookup_ratelimiter();
  [[nodiscard]] std::shared_ptr<api::RequestRatelimiter>
  get_request_ratelimiter();
  [[nodiscard]] std::shared_ptr<util::FederationRateLimiter>
  get_federation_ratelimiter();
  [[nodiscard]] std::shared_ptr<api::Ratelimiter>
  get_join_rate_per_room_limiter();

  // ==========================================================================
  // Федерация (транспорт, клиент, сервер, отправитель, реестр, аутентификатор)
  // ==========================================================================

  [[nodiscard]] std::shared_ptr<federation::TransportLayerClient>
  get_federation_transport_client();
  [[nodiscard]] std::shared_ptr<federation::FederationClient>
  get_federation_client();
  [[nodiscard]] std::shared_ptr<federation::FederationServer>
  get_federation_server();
  [[nodiscard]] std::shared_ptr<federation::AbstractFederationSender>
  get_federation_sender();
  [[nodiscard]] std::shared_ptr<federation::FederationHandlerRegistry>
  get_federation_registry();
  [[nodiscard]] std::shared_ptr<federation::Authenticator>
  get_federation_authenticator();
  [[nodiscard]] std::shared_ptr<federation::TransportLayerServer>
  get_federation_transport_server();

  // ==========================================================================
  // Медиа, сервисы приложений, модули, уведомления, push, метрики, репликация
  // ==========================================================================

  [[nodiscard]] std::shared_ptr<media::MediaRepository> get_media_repository();
  [[nodiscard]] std::shared_ptr<media::MediaRepositoryResource>
  get_media_repository_resource();

  [[nodiscard]] std::shared_ptr<appservice::ApplicationServiceApi>
  get_application_service_api();
  [[nodiscard]] std::shared_ptr<appservice::ApplicationServiceScheduler>
  get_application_service_scheduler();

  [[nodiscard]] std::shared_ptr<module_api::ModuleApi> get_module_api();
  [[nodiscard]] std::shared_ptr<module_api::ModuleApiCallbacks>
  get_module_api_callbacks();

  [[nodiscard]] std::shared_ptr<server_notices::ServerNoticesManager>
  get_server_notices_manager();
  [[nodiscard]] std::shared_ptr<server_notices::WorkerServerNoticesSender>
  get_server_notices_sender();

  [[nodiscard]] std::shared_ptr<push::PusherPool> get_pusherpool();
  [[nodiscard]] std::shared_ptr<push::BulkPushRuleEvaluator>
  get_bulk_push_rule_evaluator();
  [[nodiscard]] std::shared_ptr<push::SendEmailHandler>
  get_push_send_email_handler();

  [[nodiscard]] std::shared_ptr<metrics::CommonUsageMetricsManager>
  get_common_usage_metrics_manager();
  [[nodiscard]] std::shared_ptr<metrics::MetricsResource>
  get_metrics_resource();

  [[nodiscard]] std::shared_ptr<replication::tcp::ExternalCache>
  get_external_cache();
  [[nodiscard]] std::shared_ptr<replication::tcp::ReplicationCommandHandler>
  get_replication_command_handler();
  [[nodiscard]] std::shared_ptr<replication::tcp::ReplicationDataHandler>
  get_replication_data_handler();
  [[nodiscard]] std::shared_ptr<replication::tcp::ReplicationStreamer>
  get_replication_streamer();
  [[nodiscard]] std::map<std::string, std::shared_ptr<replication::tcp::Stream>>
  get_replication_streams();
  [[nodiscard]] std::shared_ptr<replication::http::ReplicationRestResource>
  get_replication_rest_resource();

  // Корневой клиентский REST-ресурс (для регистрации сервлетов до start_listening()).
  [[nodiscard]] std::shared_ptr<http::ClientRestResource>
  get_client_rest_resource();

  // ==========================================================================
  // Все обработчики бизнес-логики (pcp::handlers)
  // ==========================================================================

  // Аутентификация, регистрация и учётные записи
  [[nodiscard]] std::shared_ptr<handlers::AuthHandler> get_auth_handler();
  [[nodiscard]] std::shared_ptr<handlers::PasswordAuthProvider>
  get_password_auth_provider();
  [[nodiscard]] std::shared_ptr<handlers::MacaroonAuthHandler>
  get_macaroon_auth_handler();
  [[nodiscard]] std::shared_ptr<handlers::AccountValidityHandler>
  get_account_validity_handler();
  [[nodiscard]] std::shared_ptr<handlers::PasswordPolicyHandler>
  get_password_policy_handler();
  [[nodiscard]] std::shared_ptr<handlers::RegistrationHandler>
  get_registration_handler();
  [[nodiscard]] std::shared_ptr<handlers::DeactivateAccountHandler>
  get_deactivate_account_handler();
  [[nodiscard]] std::shared_ptr<handlers::SetPasswordHandler>
  get_set_password_handler();
  [[nodiscard]] std::shared_ptr<handlers::AccountHandler> get_account_handler();

  // События, сообщения, пагинация и отложенные события
  [[nodiscard]] std::shared_ptr<handlers::EventAuthHandler>
  get_event_auth_handler();
  [[nodiscard]] std::shared_ptr<handlers::EventCreationHandler>
  get_event_creation_handler();
  [[nodiscard]] std::shared_ptr<handlers::MessageHandler> get_message_handler();
  [[nodiscard]] std::shared_ptr<handlers::EventHandler> get_event_handler();
  [[nodiscard]] std::shared_ptr<handlers::EventStreamHandler>
  get_event_stream_handler();
  [[nodiscard]] std::shared_ptr<handlers::PaginationHandler>
  get_pagination_handler();
  [[nodiscard]] std::shared_ptr<handlers::DelayedEventsHandler>
  get_delayed_events_handler();

  // Комнаты и членство
  [[nodiscard]] std::shared_ptr<handlers::RoomCreationHandler>
  get_room_creation_handler();
  [[nodiscard]] std::shared_ptr<handlers::RoomShutdownHandler>
  get_room_shutdown_handler();
  [[nodiscard]] std::shared_ptr<handlers::RoomContextHandler>
  get_room_context_handler();
  [[nodiscard]] std::shared_ptr<handlers::TimestampLookupHandler>
  get_timestamp_lookup_handler();
  [[nodiscard]] std::shared_ptr<handlers::RoomMemberHandler>
  get_room_member_handler();
  [[nodiscard]] std::shared_ptr<handlers::RoomForgetterHandler>
  get_room_forgetter_handler();
  [[nodiscard]] std::shared_ptr<handlers::RoomPolicyHandler>
  get_room_policy_handler();

  // Синхронизация (/sync, /initialSync, Sliding Sync)
  [[nodiscard]] std::shared_ptr<handlers::SyncHandler> get_sync_handler();
  [[nodiscard]] std::shared_ptr<handlers::InitialSyncHandler>
  get_initial_sync_handler();
  [[nodiscard]] std::shared_ptr<handlers::SlidingSyncHandler>
  get_sliding_sync_handler();

  // Федерация (обработчики бизнес-логики)
  [[nodiscard]] std::shared_ptr<handlers::FederationHandler>
  get_federation_handler();
  [[nodiscard]] std::shared_ptr<handlers::FederationEventHandler>
  get_federation_event_handler();

  // Присутствие, набор текста, квитанции и маркер прочтения
  [[nodiscard]] std::shared_ptr<handlers::BasePresenceHandler>
  get_presence_handler();
  [[nodiscard]] std::shared_ptr<handlers::PresenceRouter> get_presence_router();
  [[nodiscard]] std::shared_ptr<handlers::FollowerTypingHandler>
  get_typing_handler();
  [[nodiscard]] std::shared_ptr<handlers::TypingWriterHandler>
  get_typing_writer_handler();
  [[nodiscard]] std::shared_ptr<handlers::ReceiptsHandler>
  get_receipts_handler();
  [[nodiscard]] std::shared_ptr<handlers::ReadMarkerHandler>
  get_read_marker_handler();

  // Устройства и сквозное шифрование (E2EE)
  [[nodiscard]] std::shared_ptr<handlers::DeviceHandler> get_device_handler();
  [[nodiscard]] std::shared_ptr<handlers::DeviceMessageHandler>
  get_device_message_handler();
  [[nodiscard]] std::shared_ptr<handlers::E2eKeysHandler>
  get_e2e_keys_handler();
  [[nodiscard]] std::shared_ptr<handlers::E2eRoomKeysHandler>
  get_e2e_room_keys_handler();

  // Профили, данные аккаунта и правила push
  [[nodiscard]] std::shared_ptr<handlers::ProfileHandler> get_profile_handler();
  [[nodiscard]] std::shared_ptr<handlers::AccountDataHandler>
  get_account_data_handler();
  [[nodiscard]] std::shared_ptr<handlers::PushRulesHandler>
  get_push_rules_handler();

  // Каталоги комнат и пользователей, поиск, связи и подписки на ветки
  [[nodiscard]] std::shared_ptr<handlers::RoomListHandler>
  get_room_list_handler();
  [[nodiscard]] std::shared_ptr<handlers::RoomSummaryHandler>
  get_room_summary_handler();
  [[nodiscard]] std::shared_ptr<handlers::DirectoryHandler>
  get_directory_handler();
  [[nodiscard]] std::shared_ptr<handlers::UserDirectoryHandler>
  get_user_directory_handler();
  [[nodiscard]] std::shared_ptr<handlers::SearchHandler> get_search_handler();
  [[nodiscard]] std::shared_ptr<handlers::RelationsHandler>
  get_relations_handler();
  [[nodiscard]] std::shared_ptr<handlers::ThreadSubscriptionsHandler>
  get_thread_subscriptions_handler();

  // Администрирование, AS, жалобы, статистика, объявления, блокировки, MatrixRTC
  [[nodiscard]] std::shared_ptr<handlers::AdminHandler> get_admin_handler();
  [[nodiscard]] std::shared_ptr<handlers::ApplicationServicesHandler>
  get_application_service_handler();
  [[nodiscard]] std::shared_ptr<handlers::ReportsHandler> get_reports_handler();
  [[nodiscard]] std::shared_ptr<handlers::StatsHandler> get_stats_handler();
  [[nodiscard]] std::shared_ptr<handlers::ServerAnnouncementsHandler>
  get_server_announcements_handler();
  [[nodiscard]] std::shared_ptr<handlers::WorkerLocksHandler>
  get_worker_locks_handler();
  [[nodiscard]] std::shared_ptr<handlers::MatrixRtcLiveKitHandler>
  get_matrixrtc_livekit_handler();

  // Внешняя аутентификация (SSO, OIDC, CAS, SAML, JWT), Identity и Email
  [[nodiscard]] std::shared_ptr<handlers::SsoHandler> get_sso_handler();
  [[nodiscard]] std::shared_ptr<handlers::OidcHandler> get_oidc_handler();
  [[nodiscard]] std::shared_ptr<handlers::CasHandler> get_cas_handler();
  [[nodiscard]] std::shared_ptr<handlers::SamlHandler> get_saml_handler();
  [[nodiscard]] std::shared_ptr<handlers::JwtHandler> get_jwt_handler();
  [[nodiscard]] std::shared_ptr<handlers::IdentityHandler>
  get_identity_handler();
  [[nodiscard]] std::shared_ptr<handlers::SendEmailHandler>
  get_send_email_handler();

  // ==========================================================================
  // Регистрация веб-ресурсов модулей, shutdown-хуков и фоновых процессов
  // ==========================================================================

  void register_module_web_resource(
      std::string path, std::shared_ptr<http::RestServlet> resource);
  void register_module_web_resource(
      std::string path, std::shared_ptr<http::HttpResource> resource);

  [[nodiscard]] std::map<std::string, std::shared_ptr<http::HttpResource>>
  get_module_web_resources() const;

  // Регистрирует синхронный или асинхронный обработчик завершения работы (LIFO).
  void register_sync_shutdown_handler(std::function<void()> handler);
  void register_async_shutdown_handler(std::function<void()> handler);

  // Запускает фоновый процесс с отслеживанием завершения при shutdown().
  void run_as_background_process(std::string desc, std::function<void()> func);

  // Возвращает запущенные HTTP/TLS/UNIX-слушатели (после start_listening()).
  [[nodiscard]] std::vector<std::shared_ptr<http::SynapseSite>>
  get_listeners() const;

  [[nodiscard]] ShutdownInfo get_shutdown_info() const;

 private:
  // Внутреннее состояние адаптеров и скрытых зависимостей (PImpl).
  struct AdapterState;

  // Проверка и защита от циклических зависимостей при ленивой сборке синглтонов
  // (перевод _DEPENDENCY_CACHE и _building из synapse/server.py).
  template <typename T, typename BuilderFn>
  std::shared_ptr<T> get_or_build(std::string_view key,
                                  std::shared_ptr<T>& slot,
                                  BuilderFn&& builder);

  void init_common();
  void ensure_adapters_locked();
  void ensure_datastores_initialized();
  void wire_cross_subsystem_hooks();

  std::shared_ptr<const config::HomeServerConfig> config_;
  std::shared_ptr<util::Clock> clock_;

  std::string hostname_;
  std::string instance_id_;
  std::string instance_name_;

  mutable std::recursive_mutex di_mutex_;
  std::unordered_set<std::string> building_keys_;

  std::atomic<bool> setup_done_{false};
  std::atomic<bool> background_tasks_started_{false};
  std::atomic<bool> listening_started_{false};
  std::atomic<bool> shutting_down_{false};
  std::atomic<bool> shutdown_completed_{false};

  // Скрытое состояние адаптеров интерфейсов, репликационных сред и ключей.
  std::unique_ptr<AdapterState> adapters_;

  // --- Кэш синглтонов базовых подсистем ---
  std::shared_ptr<storage::DataStores> datastores_;
  std::shared_ptr<storage::main::DataStore> store_;
  std::shared_ptr<storage::controllers::StorageControllers> storage_controllers_;
  std::shared_ptr<storage::state::StateGroupStore> state_store_;

  std::shared_ptr<crypto::Keyring> keyring_;
  std::shared_ptr<ReplicationNotifier> replication_notifier_;
  std::shared_ptr<streams::EventSources> event_sources_;
  std::shared_ptr<Notifier> notifier_;
  std::shared_ptr<VisibilityStorage> visibility_storage_;

  std::shared_ptr<state::StateHandler> state_handler_;
  std::shared_ptr<state::StateResolutionHandler> state_resolution_handler_;

  std::shared_ptr<api::BaseAuth> auth_;
  std::shared_ptr<api::AuthBlocking> auth_blocking_;
  std::shared_ptr<api::Filtering> filtering_;

  std::shared_ptr<util::Distributor> distributor_;
  std::shared_ptr<util::MacaroonGenerator> macaroon_generator_;
  std::shared_ptr<util::TaskScheduler> task_scheduler_;

  std::shared_ptr<events::EventBuilderFactory> event_builder_factory_;
  std::shared_ptr<events::EventClientSerializer> event_client_serializer_;

  // --- HTTP-клиенты, TLS-фабрики и ограничители частоты ---
  std::shared_ptr<crypto::RegularPolicyForHTTPS> http_client_tls_factory_;
  std::shared_ptr<crypto::FederationPolicyForHTTPS> federation_tls_factory_;
  std::shared_ptr<crypto::ServerContextFactory> server_tls_factory_;

  std::shared_ptr<http::SimpleHttpClient> simple_http_client_;
  std::shared_ptr<http::SimpleHttpClient> proxied_http_client_;
  std::shared_ptr<http::SimpleHttpClient> proxied_blocklisted_http_client_;
  std::shared_ptr<http::MatrixFederationHttpClient> federation_http_client_;
  std::shared_ptr<http::ReplicationClient> replication_client_;

  std::shared_ptr<api::Ratelimiter> registration_ratelimiter_;
  std::shared_ptr<api::Ratelimiter> profile_lookup_ratelimiter_;
  std::shared_ptr<api::RequestRatelimiter> request_ratelimiter_;
  std::shared_ptr<util::FederationRateLimiter> federation_ratelimiter_;
  std::shared_ptr<api::Ratelimiter> join_rate_per_room_limiter_;

  // --- Федерация ---
  std::shared_ptr<federation::TransportLayerClient> federation_transport_client_;
  std::shared_ptr<federation::FederationClient> federation_client_;
  std::shared_ptr<federation::FederationHandlerRegistry> federation_registry_;
  std::shared_ptr<federation::FederationServer> federation_server_;
  std::shared_ptr<federation::AbstractFederationSender> federation_sender_;
  std::shared_ptr<federation::Authenticator> federation_authenticator_;
  std::shared_ptr<federation::TransportLayerServer> federation_transport_server_;

  // --- Медиа, AppServices, Модули, Уведомления, Push, Метрики, Репликация ---
  std::shared_ptr<media::MediaRepository> media_repository_;
  std::shared_ptr<media::MediaRepositoryResource> media_repository_resource_;

  std::shared_ptr<appservice::ApplicationServiceApi> appservice_api_;
  std::shared_ptr<appservice::ApplicationServiceScheduler> appservice_scheduler_;

  std::shared_ptr<module_api::ModuleApiCallbacks> module_api_callbacks_;
  std::shared_ptr<module_api::ModuleApi> module_api_;

  std::shared_ptr<server_notices::ServerNoticesManager> server_notices_manager_;
  std::shared_ptr<server_notices::WorkerServerNoticesSender>
      server_notices_sender_;

  std::shared_ptr<push::SendEmailHandler> push_send_email_handler_;
  std::shared_ptr<push::BulkPushRuleEvaluator> bulk_push_rule_evaluator_;
  std::shared_ptr<push::PusherPool> pusher_pool_;

  std::shared_ptr<metrics::CommonUsageMetricsManager>
      common_usage_metrics_manager_;
  std::shared_ptr<metrics::MetricsResource> metrics_resource_;

  std::shared_ptr<replication::tcp::ExternalCache> external_cache_;
  std::shared_ptr<replication::tcp::ReplicationDataHandler>
      replication_data_handler_;
  std::shared_ptr<replication::tcp::ReplicationCommandHandler>
      replication_command_handler_;
  std::shared_ptr<replication::tcp::ReplicationStreamer> replication_streamer_;
  std::shared_ptr<replication::http::ReplicationRestResource>
      replication_rest_resource_;

  std::shared_ptr<http::ClientRestResource> client_rest_resource_;

  // --- Кэш синглтонов всех обработчиков pcp::handlers ---
  std::shared_ptr<handlers::PasswordAuthProvider> password_auth_provider_;
  std::shared_ptr<handlers::MacaroonAuthHandler> macaroon_auth_handler_;
  std::shared_ptr<handlers::AccountValidityHandler> account_validity_handler_;
  std::shared_ptr<handlers::PasswordPolicyHandler> password_policy_handler_;
  std::shared_ptr<handlers::AuthHandler> auth_handler_;
  std::shared_ptr<handlers::RegistrationHandler> registration_handler_;
  std::shared_ptr<handlers::DeactivateAccountHandler>
      deactivate_account_handler_;
  std::shared_ptr<handlers::SetPasswordHandler> set_password_handler_;
  std::shared_ptr<handlers::AccountHandler> account_handler_;

  std::shared_ptr<handlers::EventAuthHandler> event_auth_handler_;
  std::shared_ptr<handlers::EventCreationHandler> event_creation_handler_;
  std::shared_ptr<handlers::MessageHandler> message_handler_;
  std::shared_ptr<handlers::EventHandler> event_handler_;
  std::shared_ptr<handlers::EventStreamHandler> event_stream_handler_;
  std::shared_ptr<handlers::PaginationHandler> pagination_handler_;
  std::shared_ptr<handlers::DelayedEventsHandler> delayed_events_handler_;

  std::shared_ptr<handlers::RoomCreationHandler> room_creation_handler_;
  std::shared_ptr<handlers::RoomShutdownHandler> room_shutdown_handler_;
  std::shared_ptr<handlers::RoomContextHandler> room_context_handler_;
  std::shared_ptr<handlers::TimestampLookupHandler> timestamp_lookup_handler_;
  std::shared_ptr<handlers::RoomMemberHandler> room_member_handler_;
  std::shared_ptr<handlers::RoomForgetterHandler> room_forgetter_handler_;
  std::shared_ptr<handlers::RoomPolicyHandler> room_policy_handler_;

  std::shared_ptr<handlers::SyncHandler> sync_handler_;
  std::shared_ptr<handlers::InitialSyncHandler> initial_sync_handler_;
  std::shared_ptr<handlers::SlidingSyncHandler> sliding_sync_handler_;

  std::shared_ptr<handlers::FederationHandler> federation_handler_;
  std::shared_ptr<handlers::FederationEventHandler> federation_event_handler_;

  std::shared_ptr<handlers::PresenceRouter> presence_router_;
  std::shared_ptr<handlers::BasePresenceHandler> presence_handler_;
  std::shared_ptr<handlers::FollowerTypingHandler> typing_handler_;
  std::shared_ptr<handlers::ReceiptsHandler> receipts_handler_;
  std::shared_ptr<handlers::ReadMarkerHandler> read_marker_handler_;

  std::shared_ptr<handlers::DeviceHandler> device_handler_;
  std::shared_ptr<handlers::DeviceMessageHandler> device_message_handler_;
  std::shared_ptr<handlers::E2eKeysHandler> e2e_keys_handler_;
  std::shared_ptr<handlers::E2eRoomKeysHandler> e2e_room_keys_handler_;

  std::shared_ptr<handlers::ProfileHandler> profile_handler_;
  std::shared_ptr<handlers::AccountDataHandler> account_data_handler_;
  std::shared_ptr<handlers::PushRulesHandler> push_rules_handler_;

  std::shared_ptr<handlers::RoomListHandler> room_list_handler_;
  std::shared_ptr<handlers::RoomSummaryHandler> room_summary_handler_;
  std::shared_ptr<handlers::DirectoryHandler> directory_handler_;
  std::shared_ptr<handlers::UserDirectoryHandler> user_directory_handler_;
  std::shared_ptr<handlers::SearchHandler> search_handler_;
  std::shared_ptr<handlers::RelationsHandler> relations_handler_;
  std::shared_ptr<handlers::ThreadSubscriptionsHandler>
      thread_subscriptions_handler_;

  std::shared_ptr<handlers::AdminHandler> admin_handler_;
  std::shared_ptr<handlers::ApplicationServicesHandler>
      application_service_handler_;
  std::shared_ptr<handlers::ReportsHandler> reports_handler_;
  std::shared_ptr<handlers::StatsHandler> stats_handler_;
  std::shared_ptr<handlers::ServerAnnouncementsHandler>
      server_announcements_handler_;
  std::shared_ptr<handlers::WorkerLocksHandler> worker_locks_handler_;
  std::shared_ptr<handlers::MatrixRtcLiveKitHandler> matrixrtc_livekit_handler_;

  std::shared_ptr<handlers::SsoHandler> sso_handler_;
  std::shared_ptr<handlers::OidcHandler> oidc_handler_;
  std::shared_ptr<handlers::CasHandler> cas_handler_;
  std::shared_ptr<handlers::SamlHandler> saml_handler_;
  std::shared_ptr<handlers::JwtHandler> jwt_handler_;
  std::shared_ptr<handlers::IdentityHandler> identity_handler_;
  std::shared_ptr<handlers::SendEmailHandler> send_email_handler_;

  // --- Веб-ресурсы модулей, слушатели, shutdown-хуки и фоновые задачи ---
  mutable std::mutex lifecycle_mutex_;
  std::map<std::string, std::shared_ptr<http::HttpResource>>
      module_web_resources_;
  std::vector<std::shared_ptr<http::SynapseSite>> listeners_;
  std::vector<std::function<void()>> sync_shutdown_handlers_;
  std::vector<std::function<void()>> async_shutdown_handlers_;
  std::vector<std::future<void>> background_futures_;
  ShutdownInfo shutdown_info_;
};

}  // namespace pcp
