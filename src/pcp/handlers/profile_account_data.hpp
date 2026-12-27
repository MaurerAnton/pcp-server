#pragma once

// Обработчики правил push-уведомлений, данных аккаунта (account_data / tags) и
// профилей пользователей Matrix Synapse:
// - synapse/handlers/push_rules.py (164 строки)
// - synapse/handlers/account_data.py (360 строк)
// - synapse/handlers/profile.py (1119 строк)
//
// Полный перевод на C++23 Matrix Synapse v1.167.1 в пространстве имён pcp::handlers.
// Без циклических зависимостей между заголовками обработчиков.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/ratelimiting.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/federation/federation_client.hpp"
#include "pcp/federation/federation_server.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/media/media_repository.hpp"
#include "pcp/module_api/module_api.hpp"
#include "pcp/notifier.hpp"
#include "pcp/push/base_rules.hpp"
#include "pcp/replication/http/base.hpp"
#include "pcp/replication/http/endpoints.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/streams/events.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/async_helpers.hpp"
#include "pcp/util/caches/lrucache.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/task_scheduler.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pcp::handlers {

// ============================================================================
// Часть 1: Правила push-уведомлений (synapse/handlers/push_rules.py)
// ============================================================================

// Реэкспорт InvalidRuleException (synapse/push/rulekinds.py / module_api).
using InvalidRuleException = pcp::module_api::InvalidRuleException;

// Спецификация целевого push-правила и изменяемого атрибута (перевод RuleSpec).
struct RuleSpec {
  std::string scope;
  std::string template_name;
  std::string rule_id;
  std::string attr;

  // Возвращает канонический составной идентификатор вида "scope/template/rule_id".
  [[nodiscard]] std::string full_rule_id() const {
    return scope + "/" + template_name + "/" + rule_id;
  }

  [[nodiscard]] bool operator==(const RuleSpec&) const = default;
};

// Проверяет корректность списка действий push-правила (перевод check_actions).
// Допускает строки "notify", "dont_notify", "coalesce" и объекты
// {"set_tweak": "<str>", ["value": ...]}. При нарушении бросает InvalidRuleException.
void check_actions(const std::vector<pcp::Json>& actions);

// Обработчик чтения и изменения push-правил пользователей (synapse/handlers/push_rules.py).
class PushRulesHandler {
 public:
  PushRulesHandler(const pcp::config::HomeServerConfig& config,
                   std::shared_ptr<pcp::storage::main::DataStore> store,
                   std::shared_ptr<pcp::Notifier> notifier);

  ~PushRulesHandler() = default;

  PushRulesHandler(const PushRulesHandler&) = delete;
  PushRulesHandler& operator=(const PushRulesHandler&) = delete;

  // Изменяет атрибут ("enabled" или "actions") push-правила пользователя
  // с валидацией базовых правил (`.`-префикс), проверкой действий и уведомлением Notifier.
  void set_rule_attr(const std::string& user_id,
                     const RuleSpec& spec,
                     const pcp::Json& val);

  // Уведомляет Notifier о новой позиции потока StreamKeyType::PUSH_RULES для user_id.
  void notify_user(const std::string& user_id);

  // Возвращает push-правила пользователя в формате Client-Server API Matrix.
  [[nodiscard]] pcp::Json push_rules_for_user(const pcp::types::UserID& user);

  // Возвращает множество поддерживаемых сервером идентификаторов базовых правил.
  [[nodiscard]] const std::unordered_set<std::string>& served_default_rule_ids()
      const noexcept {
    return served_default_rule_ids_;
  }

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::Notifier> notifier_;

  // Полные идентификаторы базовых push-правил, активных при текущей конфигурации.
  std::unordered_set<std::string> served_default_rule_ids_;
};

// ============================================================================
// Часть 2: Данные аккаунта и теги комнат (synapse/handlers/account_data.py)
// ============================================================================

// Колбэк модулей при обновлении глобальных или комнатных данных аккаунта.
using OnAccountDataUpdatedCallback =
    std::function<void(const std::string& user_id,
                       const std::optional<std::string>& room_id,
                       const std::string& account_data_type,
                       const pcp::Json& content)>;

// Инъекция зависимостей для AccountDataHandler.
struct AccountDataHandlerDependencies {
  const pcp::config::HomeServerConfig* config = nullptr;
  pcp::util::Clock* clock = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::Notifier> notifier;
  std::optional<pcp::replication::http::ReplicationRuntime> replication_runtime;
  std::string instance_name;
};

// Обработчик глобальных/комнатных account_data и тегов комнат (m.tag).
// Реализует pcp::replication::http::AccountDataHandlerInterface, поддерживая как
// локальную запись на инстансе-писателе, так и прозрачное проксирование по HTTP-репликации
// с воркеров на случайного писателя из config.worker.writers.account_data.
class AccountDataHandler final
    : public pcp::replication::http::AccountDataHandlerInterface {
 public:
  explicit AccountDataHandler(AccountDataHandlerDependencies deps);
  ~AccountDataHandler() override = default;

  AccountDataHandler(const AccountDataHandler&) = delete;
  AccountDataHandler& operator=(const AccountDataHandler&) = delete;

  // Регистрирует модульный колбэк, вызываемый после каждого изменения account_data.
  void register_module_callbacks(
      OnAccountDataUpdatedCallback on_account_data_updated);

  [[nodiscard]] std::int64_t add_account_data_for_user(
      const std::string& user_id,
      const std::string& account_data_type,
      const pcp::Json& content) override;

  [[nodiscard]] std::int64_t remove_account_data_for_user(
      const std::string& user_id,
      const std::string& account_data_type) override;

  [[nodiscard]] std::int64_t add_account_data_to_room(
      const std::string& user_id,
      const std::string& room_id,
      const std::string& account_data_type,
      const pcp::Json& content) override;

  [[nodiscard]] std::int64_t remove_account_data_for_room(
      const std::string& user_id,
      const std::string& room_id,
      const std::string& account_data_type) override;

  [[nodiscard]] std::int64_t add_tag_to_room(
      const std::string& user_id,
      const std::string& room_id,
      const std::string& tag,
      const pcp::Json& content) override;

  [[nodiscard]] std::int64_t remove_tag_from_room(
      const std::string& user_id,
      const std::string& room_id,
      const std::string& tag) override;

  [[nodiscard]] bool is_account_data_writer() const noexcept {
    return is_account_data_writer_;
  }

 private:
  [[nodiscard]] std::string pick_writer_instance() const;

  void notify_modules(const std::string& user_id,
                      const std::optional<std::string>& room_id,
                      const std::string& account_data_type,
                      const pcp::Json& content) const;

  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::Notifier> notifier_;

  std::vector<std::string> account_data_writers_;
  bool is_account_data_writer_ = true;

  pcp::replication::http::ReplicationAddUserAccountDataRestServlet::ClientFn
      add_user_account_data_client_;
  pcp::replication::http::ReplicationRemoveUserAccountDataRestServlet::ClientFn
      remove_user_account_data_client_;
  pcp::replication::http::ReplicationAddRoomAccountDataRestServlet::ClientFn
      add_room_account_data_client_;
  pcp::replication::http::ReplicationRemoveRoomAccountDataRestServlet::ClientFn
      remove_room_account_data_client_;
  pcp::replication::http::ReplicationAddTagRestServlet::ClientFn
      add_tag_client_;
  pcp::replication::http::ReplicationRemoveTagRestServlet::ClientFn
      remove_tag_client_;

  mutable std::mutex callbacks_mutex_;
  std::vector<OnAccountDataUpdatedCallback> module_callbacks_;
};

// Реэкспорт AccountDataEventSource и фабрика создания.
using pcp::streams::AccountDataEventSource;

[[nodiscard]] std::shared_ptr<AccountDataEventSource>
make_account_data_event_source(
    std::shared_ptr<pcp::storage::main::DataStore> store);

// ============================================================================
// Часть 3: Профили пользователей и MSC4133 (synapse/handlers/profile.py)
// ============================================================================

// Константы ограничений профиля (точное соответствие synapse/handlers/profile.py).
inline constexpr std::size_t MAX_DISPLAYNAME_LEN = 256;
inline constexpr std::size_t MAX_AVATAR_URL_LEN = 1000;
inline constexpr std::size_t MAX_CUSTOM_FIELD_LEN = 255;

inline constexpr std::string_view UPDATE_JOIN_STATES_ACTION_NAME =
    "update_join_states";
inline constexpr std::string_view UPDATE_JOIN_STATES_LOCK_NAME =
    "update_join_states_lock";

// Поля статусов пользователей MSC4426, вырезаемые при федеративных запросах профиля.
inline constexpr std::array<std::string_view, 4> MSC4426_FIELDS = {
    "m.status",
    "m.call",
    "org.matrix.msc4426.status",
    "org.matrix.msc4426.call",
};

// RAII-охранник распределённой блокировки воркера для обновления m.room.member.
class ScopedWorkerLock {
 public:
  ScopedWorkerLock() noexcept = default;
  explicit ScopedWorkerLock(std::function<void()> release_fn) noexcept
      : release_fn_(std::move(release_fn)) {}
  ~ScopedWorkerLock() noexcept;

  ScopedWorkerLock(const ScopedWorkerLock&) = delete;
  ScopedWorkerLock& operator=(const ScopedWorkerLock&) = delete;
  ScopedWorkerLock(ScopedWorkerLock&& other) noexcept
      : release_fn_(std::exchange(other.release_fn_, nullptr)) {}
  ScopedWorkerLock& operator=(ScopedWorkerLock&& other) noexcept;

  void release() noexcept;

 private:
  std::function<void()> release_fn_;
};

// Колбэки межобработчиковых зависимостей (нулевые циклические включения).

// Уведомление каталога пользователей о локальном изменении профиля (UserDirectoryHandler).
using OnLocalProfileChangeFn =
    std::function<void(const std::string& user_id,
                       const pcp::storage::ProfileInfo& profile)>;

// Отправка обновлённого m.room.member в комнату (RoomMemberHandler::update_membership).
using UpdateMembershipFn =
    std::function<void(const pcp::types::Requester& requester,
                       const pcp::types::UserID& target_user,
                       const std::string& room_id,
                       const std::string& membership,
                       bool ratelimit)>;

// Захват распределённой блокировки воркера (LockStore / WorkerLocksHandler).
using AcquireWorkerLockFn = std::function<ScopedWorkerLock(
    const std::string& lock_name, const std::string& lock_key)>;

// Инъекция зависимостей для ProfileHandler.
struct ProfileHandlerDependencies {
  const pcp::config::HomeServerConfig* config = nullptr;
  pcp::util::Clock* clock = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::Notifier> notifier;
  std::shared_ptr<pcp::federation::FederationClient> federation_client;
  std::shared_ptr<pcp::federation::FederationHandlerRegistry>
      federation_registry;
  std::shared_ptr<pcp::media::MediaRepository> media_repository;
  std::shared_ptr<pcp::util::TaskScheduler> task_scheduler;
  std::shared_ptr<pcp::module_api::ThirdPartyEventRulesModuleApiCallbacks>
      third_party_rules;
  pcp::api::RatelimitStoreInterface* ratelimit_store = nullptr;
  pcp::api::RatelimitModuleCallbacks* ratelimit_module_callbacks = nullptr;
  OnLocalProfileChangeFn on_local_profile_change_fn;
  UpdateMembershipFn update_membership_fn;
  AcquireWorkerLockFn acquire_worker_lock_fn;
  std::optional<pcp::replication::http::ReplicationRuntime> replication_runtime;
  std::string instance_name;
};

// Обработчик чтения, валидации, изменения и распространения профилей пользователей
// (displayname, avatar_url, пользовательские поля MSC4133, федеративные запросы и
// обновление m.room.member во всех комнатах через TaskScheduler).
class ProfileHandler final
    : public pcp::replication::http::ProfileHandlerInterface {
 public:
  explicit ProfileHandler(ProfileHandlerDependencies deps);
  ~ProfileHandler() override;

  ProfileHandler(const ProfileHandler&) = delete;
  ProfileHandler& operator=(const ProfileHandler&) = delete;

  // Возвращает локально известные данные профилей для набора пользователей.
  [[nodiscard]] std::map<std::string, pcp::Json> get_locally_known_profiles(
      const std::set<std::string>& user_ids,
      const std::optional<std::set<std::string>>& fields = std::nullopt);

  // Возвращает полный профиль локального или удалённого пользователя.
  // Для удалённых пользователей выполняет федеративный запрос `profile` и вырезает MSC4426_FIELDS.
  [[nodiscard]] pcp::Json get_profile(const pcp::types::UserID& target_user);

  // Возвращает displayname локального или удалённого пользователя.
  [[nodiscard]] std::optional<std::string> get_displayname(
      const pcp::types::UserID& target_user);

  // Устанавливает или сбрасывает displayname локального пользователя.
  void set_displayname(const pcp::types::UserID& target_user,
                       const pcp::types::Requester& requester,
                       const std::optional<std::string>& new_displayname,
                       bool by_admin = false,
                       bool deactivation = false,
                       bool propagate = true);

  // Возвращает avatar_url локального или удалённого пользователя.
  [[nodiscard]] std::optional<std::string> get_avatar_url(
      const pcp::types::UserID& target_user);

  // Устанавливает или сбрасывает avatar_url локального пользователя
  // с проверкой размера и MIME-типа медиафайла.
  void set_avatar_url(const pcp::types::UserID& target_user,
                      const pcp::types::Requester& requester,
                      const std::optional<std::string>& new_avatar_url,
                      bool by_admin = false,
                      bool deactivation = false,
                      bool propagate = true);

  // Полностью удаляет профиль при деактивации пользователя с очисткой данных.
  void delete_profile_upon_deactivation(const pcp::types::UserID& target_user);

  // Диспетчеризирует установку поля профиля на писателя событий (локально или по HTTP-репликации).
  void dispatch_set_profile_field(const pcp::types::UserID& target_user,
                                  const pcp::types::Requester& requester,
                                  const std::string& field_name,
                                  const pcp::Json& new_value,
                                  bool by_admin = false,
                                  bool propagate = true);

  // Проверяет, соответствует ли медиафайл аватара (mxc://...) ограничениям
  // max_avatar_size и allowed_avatar_mimetypes (результат кэшируется в LruCache).
  [[nodiscard]] bool check_avatar_size_and_mime_type(
      const std::string& mxc_url);

  // Возвращает значение произвольного (стандартного или MSC4133) поля профиля.
  [[nodiscard]] pcp::Json get_profile_field(
      const pcp::types::UserID& target_user,
      const std::string& field_name);

  // Реализация ProfileHandlerInterface::set_field (выполняется на писателе событий).
  void set_field(const pcp::types::UserID& target_user,
                 const pcp::types::Requester& requester,
                 const std::string& field_name,
                 const pcp::Json& new_value,
                 bool by_admin,
                 bool propagate) override;

  // Записывает поле профиля в БД после проверки существования пользователя.
  [[nodiscard]] std::optional<std::int64_t> set_profile_field(
      const pcp::types::UserID& target_user,
      const std::string& field_name,
      const pcp::Json& new_value);

  // Диспетчеризирует удаление поля профиля (локально или по HTTP-репликации).
  void dispatch_delete_profile_field(const pcp::types::UserID& target_user,
                                     const pcp::types::Requester& requester,
                                     const std::string& field_name,
                                     bool by_admin = false);

  // Реализация ProfileHandlerInterface::delete_profile_field.
  void delete_profile_field(const pcp::types::UserID& target_user,
                            const pcp::types::Requester& requester,
                            const std::string& field_name,
                            bool by_admin) override;

  // Обработчик входящего федеративного запроса `/_matrix/federation/v1/query/profile`.
  [[nodiscard]] pcp::Json on_profile_query(
      const std::map<std::string, std::string>& args);

  // Планирует фоновую задачу обновления событий m.room.member во всех комнатах пользователя.
  void update_join_states(const pcp::types::UserID& target_user,
                          const pcp::types::Requester& requester,
                          bool by_admin = false);

  // Проверяет, разрешено ли requester запрашивать профиль target_user
  // (require_auth_for_profile_requests и limit_profile_requests_to_users_who_share_rooms).
  void check_profile_query_allowed(
      const pcp::types::UserID& target_user,
      const std::optional<pcp::types::UserID>& requester = std::nullopt);

  // Пакетная проверка прав доступа к профилям списка пользователей;
  // возвращает подмножество разрешённых user_id.
  [[nodiscard]] std::set<std::string> check_profile_query_allowed_for_users(
      const std::vector<std::string>& target_user_ids,
      const pcp::types::UserID& requester);

  // Деактивирует колбэки федерации и планировщика при остановке.
  void shutdown();

 private:
  [[nodiscard]] bool is_mine(const pcp::types::UserID& user) const noexcept;
  [[nodiscard]] static bool is_msc4426_field(std::string_view field) noexcept;
  [[nodiscard]] static std::size_t utf8_codepoint_length(
      std::string_view text) noexcept;

  // Уведомляет Notifier о новой записи потока StreamKeyType::PROFILE_UPDATES.
  void notify_profile_update(const std::string& user_id, std::int64_t stream_id);

  // Выполняет возобновляемую задачу TaskScheduler обновления m.room.member.
  [[nodiscard]] pcp::util::TaskResult update_join_states_task(
      const pcp::util::ScheduledTask& task,
      pcp::util::CancellationToken cancel_token);

  // Захватывает блокировку обновления m.room.member для user_id.
  [[nodiscard]] ScopedWorkerLock acquire_update_lock(
      const std::string& user_id);

  // Выполняет удалённый запрос профиля по федерации с нормализацией ошибок (502 vs 403/404).
  [[nodiscard]] pcp::Json make_remote_profile_query(
      const std::string& destination,
      const pcp::http::QueryParams& args);

  const pcp::config::HomeServerConfig& config_;
  pcp::util::Clock& clock_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::Notifier> notifier_;
  std::shared_ptr<pcp::federation::FederationClient> federation_client_;
  std::shared_ptr<pcp::media::MediaRepository> media_repository_;
  std::shared_ptr<pcp::util::TaskScheduler> task_scheduler_;
  std::shared_ptr<pcp::module_api::ThirdPartyEventRulesModuleApiCallbacks>
      third_party_rules_;
  OnLocalProfileChangeFn on_local_profile_change_fn_;
  UpdateMembershipFn update_membership_fn_;
  AcquireWorkerLockFn acquire_worker_lock_fn_;

  std::string server_name_;
  bool is_events_writer_ = true;
  std::string events_writer_instance_;

  pcp::api::Ratelimiter profile_update_ratelimiter_;
  pcp::util::caches::LruCache<std::string, bool> avatar_check_cache_;
  pcp::util::Linearizer local_update_join_states_linearizer_;

  pcp::replication::http::ReplicationProfileSetField::ClientFn
      set_field_client_;
  pcp::replication::http::ReplicationProfileDeleteField::ClientFn
      delete_field_client_;

  std::shared_ptr<std::atomic<bool>> alive_;
};

}  // namespace pcp::handlers
