#pragma once

// Обработчики членства в комнатах Matrix, воркерной репликации членства,
// автоматического забывания покинутых комнат и серверов политик комнат (MSC4284):
// RoomMemberHandler, RoomMemberMasterHandler, RoomMemberWorkerHandler,
// StateDeltasHandler, RoomForgetterHandler и RoomPolicyHandler.
// Перевод synapse/handlers/room_member.py (2611 строк),
// synapse/handlers/room_member_worker.py (151 строка),
// synapse/handlers/room_policy.py (246 строк) и
// synapse/handlers/state_deltas.py (82 строки) Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/auth.hpp"
#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/ratelimiting.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/crypto/keyring.hpp"
#include "pcp/events/builder.hpp"
#include "pcp/events/event.hpp"
#include "pcp/federation/federation_client.hpp"
#include "pcp/module_api/module_api.hpp"
#include "pcp/notifier.hpp"
#include "pcp/replication/http/base.hpp"
#include "pcp/replication/http/endpoints.hpp"
#include "pcp/types/state.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/async_helpers.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"
#include "pcp/util/task_scheduler.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <future>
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

namespace pcp {
class HomeServer;
}  // namespace pcp

namespace pcp::state {
class StateHandler;
}  // namespace pcp::state

namespace pcp::storage::controllers {
class StorageControllers;
}  // namespace pcp::storage::controllers

namespace pcp::storage::main {
class DataStore;
struct StateDelta;
}  // namespace pcp::storage::main

namespace pcp::handlers {

// Предварительное объявление соседнего обработчика создания комнат без циклического #include.
class RoomCreationHandler;

// ============================================================================
// Константы и исключения обработчиков членства и политик комнат
// ============================================================================

// Ограничения длины полей профиля в событиях членства (synapse/handlers/profile.py).
inline constexpr std::size_t MAX_DISPLAYNAME_LEN = 256;
inline constexpr std::size_t MAX_AVATAR_URL_LEN = 1000;

// Имя планируемой задачи удаления комнаты (synapse/handlers/pagination.py).
inline constexpr std::string_view PURGE_ROOM_ACTION_NAME = "purge_room";

// Идентификатор Ed25519-ключа сервера политик комнаты (synapse/handlers/room_policy.py).
inline constexpr std::string_view POLICY_SERVER_KEY_ID = "ed25519:policy_server";

// Ошибка отсутствия известных серверов комнаты для удалённого join/knock (HTTP 404).
class NoKnownServersError : public pcp::api::SynapseError {
 public:
  explicit NoKnownServersError(std::string_view msg = "No known servers")
      : pcp::api::SynapseError(404, msg) {}
};

// ============================================================================
// Вспомогательные структуры и интерфейсы зависимостей обработчиков членства
// ============================================================================

// Результат разрешения псевдонима комнаты в каталоге (room_id + список серверов).
struct MemberRoomAliasMapping {
  std::string room_id;
  std::vector<std::string> servers;

  [[nodiscard]] bool operator==(const MemberRoomAliasMapping&) const = default;
};

// Результат запроса 3PID-приглашения к identity server (IdentityHandler).
struct ThirdPartyInviteInfo {
  std::string token;
  pcp::Json public_keys = pcp::Json::array();
  pcp::Json fallback_public_key = pcp::Json::object();
  std::string display_name;
};

// Интерфейс обработчика создания событий для RoomMemberHandler.
class MemberEventCreationHandlerInterface {
 public:
  virtual ~MemberEventCreationHandlerInterface() = default;

  [[nodiscard]] virtual std::pair<
      pcp::events::EventPtr,
      std::shared_ptr<pcp::events::UnpersistedEventContextBase>>
  create_event(
      const pcp::types::Requester& requester,
      const pcp::Json& event_dict,
      const std::optional<std::string>& txn_id = std::nullopt,
      const std::optional<std::vector<std::string>>& prev_event_ids =
          std::nullopt,
      const std::optional<std::vector<std::string>>& auth_event_ids =
          std::nullopt,
      const std::optional<std::vector<std::string>>& state_event_ids =
          std::nullopt,
      std::optional<std::int64_t> depth = std::nullopt,
      bool require_consent = true,
      bool outlier = false,
      const std::optional<std::vector<std::string>>& prev_state_events =
          std::nullopt,
      const std::optional<std::string>& delay_id = std::nullopt) = 0;

  [[nodiscard]] virtual pcp::events::EventPtr handle_new_client_event(
      const pcp::types::Requester& requester,
      const std::vector<pcp::events::EventPersistencePair>& events_and_context,
      const std::vector<pcp::types::UserID>& extra_users = {},
      bool ratelimit = true) = 0;

  [[nodiscard]] virtual std::pair<pcp::events::EventPtr, std::int64_t>
  create_and_send_nonmember_event(
      const pcp::types::Requester& requester,
      const pcp::Json& event_dict,
      bool ratelimit = true,
      const std::optional<std::string>& txn_id = std::nullopt,
      const std::optional<std::vector<std::string>>& prev_event_ids =
          std::nullopt,
      std::optional<std::int64_t> depth = std::nullopt) = 0;

  [[nodiscard]] virtual std::optional<std::string>
  get_event_id_from_transaction(const pcp::types::Requester& requester,
                                const std::string& txn_id,
                                const std::string& room_id) = 0;
};

// Интерфейс обработчика авторизации событий для RoomMemberHandler и RoomPolicyHandler.
class MemberEventAuthHandlerInterface {
 public:
  virtual ~MemberEventAuthHandlerInterface() = default;

  [[nodiscard]] virtual bool is_membership_allowed_by_state(
      const std::string& member_event_id,
      const std::string& room_id,
      const std::vector<std::string>& prev_event_ids) = 0;

  [[nodiscard]] virtual bool has_restricted_join_rules(
      const pcp::types::StateMap<std::string>& state_ids,
      const pcp::api::RoomVersion& room_version) = 0;

  virtual void check_restricted_join_rules(
      const pcp::types::StateMap<std::string>& state_ids,
      const pcp::api::RoomVersion& room_version,
      const std::string& user_id,
      const std::optional<std::string>& prev_membership) = 0;

  [[nodiscard]] virtual std::string get_user_which_could_invite(
      const std::string& room_id,
      const pcp::types::StateMap<std::string>& current_state_ids) = 0;

  [[nodiscard]] virtual bool is_host_in_room(const std::string& room_id,
                                             const std::string& host) = 0;
};

// Интерфейс федеративного обработчика (FederationHandler) для RoomMemberHandler.
class MemberFederationHandlerInterface {
 public:
  virtual ~MemberFederationHandlerInterface() = default;

  virtual void exchange_third_party_invite(
      const std::string& sender_user_id,
      const std::string& target_user_id,
      const std::string& room_id,
      const pcp::Json& signed_dict) = 0;

  [[nodiscard]] virtual std::optional<pcp::Json> get_room_complexity(
      const std::vector<std::string>& remote_room_hosts,
      const std::string& room_id) = 0;

  [[nodiscard]] virtual std::pair<std::string, std::int64_t> do_invite_join(
      const std::vector<std::string>& target_hosts,
      const std::string& room_id,
      const std::string& joinee,
      const pcp::Json& content) = 0;

  [[nodiscard]] virtual std::pair<pcp::events::EventPtr, std::int64_t>
  do_remotely_reject_invite(const std::vector<std::string>& target_hosts,
                            const std::string& room_id,
                            const std::string& user_id,
                            const pcp::Json& content) = 0;

  [[nodiscard]] virtual std::pair<std::string, std::int64_t> do_knock(
      const std::vector<std::string>& target_hosts,
      const std::string& room_id,
      const std::string& knocker,
      const pcp::Json& content) = 0;
};

// Интерфейс обработчика каталога псевдонимов (DirectoryHandler) для lookup_room_alias.
class MemberDirectoryHandlerInterface {
 public:
  virtual ~MemberDirectoryHandlerInterface() = default;

  [[nodiscard]] virtual std::optional<MemberRoomAliasMapping> get_association(
      const pcp::types::RoomAlias& room_alias) = 0;
};

// Интерфейс обработчика серверов идентификации (IdentityHandler) для 3PID-приглашений.
class MemberIdentityHandlerInterface {
 public:
  virtual ~MemberIdentityHandlerInterface() = default;

  [[nodiscard]] virtual std::optional<std::string> lookup_3pid(
      const std::string& id_server,
      const std::string& medium,
      const std::string& address,
      const std::string& id_access_token) = 0;

  [[nodiscard]] virtual ThirdPartyInviteInfo ask_id_server_for_third_party_invite(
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
      const std::string& id_access_token) = 0;
};

// Интерфейс обработчика профилей пользователей (ProfileHandler).
class MemberProfileHandlerInterface {
 public:
  virtual ~MemberProfileHandlerInterface() = default;

  [[nodiscard]] virtual std::optional<std::string> get_displayname(
      const pcp::types::UserID& target) = 0;

  [[nodiscard]] virtual std::optional<std::string> get_avatar_url(
      const pcp::types::UserID& target) = 0;

  [[nodiscard]] virtual bool check_avatar_size_and_mime_type(
      const std::string& avatar_url) = 0;
};

// Интерфейс обработчика данных аккаунта и тегов комнат (AccountDataHandler).
class MemberAccountDataHandlerInterface {
 public:
  virtual ~MemberAccountDataHandlerInterface() = default;

  virtual std::int64_t add_account_data_for_user(
      const std::string& user_id,
      const std::string& account_data_type,
      const pcp::Json& content) = 0;

  virtual std::int64_t add_tag_to_room(const std::string& user_id,
                                       const std::string& room_id,
                                       const std::string& tag,
                                       const pcp::Json& content) = 0;
};

// Интерфейс распределённых блокировок воркеров (WorkerLocksHandler).
class MemberWorkerLockHandlerInterface {
 public:
  virtual ~MemberWorkerLockHandlerInterface() = default;

  // Возвращает RAII-токен удержания блокировки чтения или записи.
  [[nodiscard]] virtual std::shared_ptr<void> acquire_read_write_lock(
      std::string_view lock_name,
      const std::string& lock_key,
      bool write) = 0;
};

// ============================================================================
// RoomMemberHandler (перевод synapse/handlers/room_member.py:RoomMemberHandler)
// ============================================================================

struct RoomMemberHandlerDeps {
  const pcp::config::HomeServerConfig* config = nullptr;
  pcp::util::Clock* clock = nullptr;
  std::string hostname;
  std::string instance_name =
      std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME);

  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers;

  pcp::api::BaseAuth* auth = nullptr;
  pcp::state::StateHandler* state_handler = nullptr;
  pcp::Notifier* notifier = nullptr;
  pcp::util::TaskScheduler* task_scheduler = nullptr;
  pcp::api::RequestRatelimiter* request_ratelimiter = nullptr;
  pcp::api::RatelimitModuleCallbacks* ratelimit_callbacks = nullptr;

  pcp::module_api::SpamCheckerModuleApiCallbacks* spam_checker_callbacks =
      nullptr;
  pcp::module_api::ThirdPartyEventRulesModuleApiCallbacks*
      third_party_event_rules = nullptr;

  MemberFederationHandlerInterface* federation_handler = nullptr;
  MemberDirectoryHandlerInterface* directory_handler = nullptr;
  MemberIdentityHandlerInterface* identity_handler = nullptr;
  MemberProfileHandlerInterface* profile_handler = nullptr;
  MemberEventCreationHandlerInterface* event_creation_handler = nullptr;
  MemberAccountDataHandlerInterface* account_data_handler = nullptr;
  MemberEventAuthHandlerInterface* event_auth_handler = nullptr;
  MemberWorkerLockHandlerInterface* worker_lock_handler = nullptr;

  // Среда HTTP-репликации (для ReplicationCopyPusherRestServlet и воркер-клиентов).
  std::optional<pcp::replication::http::ReplicationRuntime> replication_runtime;
  pcp::replication::http::ReplicationCopyPusherRestServlet::ClientFn
      copy_push_client;

  // Опциональная ссылка на HomeServer.
  pcp::HomeServer* hs = nullptr;
};

class RoomMemberHandler
    : public pcp::replication::http::RoomMemberHandlerInterface {
 public:
  explicit RoomMemberHandler(RoomMemberHandlerDeps deps);
  ~RoomMemberHandler() override;

  RoomMemberHandler(const RoomMemberHandler&) = delete;
  RoomMemberHandler& operator=(const RoomMemberHandler&) = delete;

  // Уведомляет per-room ограничитель частоты о входе, выполненном на другом
  // сервере или другом воркере (подписывается на Notifier).
  void _on_user_joined_room(const std::string& event_id,
                            const std::string& room_id);

  // Абстрактные методы удалённого членства (реализуются в Master и Worker).
  [[nodiscard]] virtual std::pair<std::string, std::int64_t> _remote_join(
      const pcp::types::Requester& requester,
      std::vector<std::string> remote_room_hosts,
      const std::string& room_id,
      const pcp::types::UserID& user,
      pcp::Json content) = 0;

  [[nodiscard]] virtual std::pair<std::string, std::int64_t> remote_knock(
      const pcp::types::Requester& requester,
      std::vector<std::string> remote_room_hosts,
      const std::string& room_id,
      const pcp::types::UserID& user,
      pcp::Json content) = 0;

  [[nodiscard]] std::pair<std::string, std::int64_t> remote_reject_invite(
      const std::string& invite_event_id,
      const std::optional<std::string>& txn_id,
      const pcp::types::Requester& requester,
      const pcp::Json& content) override = 0;

  [[nodiscard]] std::pair<std::string, std::int64_t> remote_rescind_knock(
      const std::string& knock_event_id,
      const std::optional<std::string>& txn_id,
      const pcp::types::Requester& requester,
      const pcp::Json& content) override = 0;

  virtual void _user_left_room(const pcp::types::UserID& target,
                               const std::string& room_id) = 0;

  // Помечает комнату забытой для пользователя и при необходимости планирует
  // отложенную очистку комнаты (purge_room), если все локальные участники её забыли.
  void forget(const pcp::types::UserID& user,
              const std::string& room_id,
              bool do_not_schedule_purge = false);

  // Ограничивает пакет из n_invites приглашений (например, в /createRoom).
  void ratelimit_multiple_invites(
      const std::optional<pcp::types::Requester>& requester,
      const std::optional<std::string>& room_id,
      std::int64_t n_invites,
      bool update = true);

  // Применяет тройной rate-limit приглашений: по комнате, получателю и отправителю.
  void ratelimit_invite(const std::optional<pcp::types::Requester>& requester,
                        const std::optional<std::string>& room_id,
                        const std::string& invitee_user_id);

  // Создаёт и сохраняет локальное событие изменения членства с повторами при
  // PartialStateConflictError и проверкой дубликата по txn_id.
  [[nodiscard]] std::pair<std::string, std::int64_t> _local_membership_update(
      const pcp::types::Requester& requester,
      const pcp::types::UserID& target,
      const std::string& room_id,
      const std::string& membership,
      const std::optional<std::vector<std::string>>& prev_event_ids =
          std::nullopt,
      const std::optional<std::vector<std::string>>& state_event_ids =
          std::nullopt,
      std::optional<std::int64_t> depth = std::nullopt,
      const std::optional<std::string>& txn_id = std::nullopt,
      bool ratelimit = true,
      const std::optional<pcp::Json>& content = std::nullopt,
      bool require_consent = true,
      bool outlier = false,
      std::optional<std::int64_t> origin_server_ts = std::nullopt,
      const std::optional<std::vector<std::string>>& prev_state_events =
          std::nullopt,
      const std::optional<std::string>& delay_id = std::nullopt);

  // Копирует теги комнаты и отметку m.direct со старой комнаты на новую при апгрейде.
  void copy_room_tags_and_direct_to_room(const std::string& old_room_id,
                                         const std::string& new_room_id,
                                         const std::string& user_id);

  // Главная точка входа изменения членства (join, invite, knock, leave, kick, ban, unban):
  // проверяет лимиты частоты, shadow-ban, захватывает линеаризаторы и worker RW-lock.
  [[nodiscard]] std::pair<std::string, std::int64_t> update_membership(
      const pcp::types::Requester& requester,
      const pcp::types::UserID& target,
      const std::string& room_id,
      const std::string& action,
      const std::optional<std::string>& txn_id = std::nullopt,
      std::vector<std::string> remote_room_hosts = {},
      const std::optional<pcp::Json>& third_party_signed = std::nullopt,
      bool ratelimit = true,
      const std::optional<pcp::Json>& content = std::nullopt,
      bool new_room = false,
      bool require_consent = true,
      bool outlier = false,
      const std::optional<std::vector<std::string>>& prev_event_ids =
          std::nullopt,
      const std::optional<std::vector<std::string>>& state_event_ids =
          std::nullopt,
      std::optional<std::int64_t> depth = std::nullopt,
      std::optional<std::int64_t> origin_server_ts = std::nullopt,
      const std::optional<std::vector<std::string>>& prev_state_events =
          std::nullopt,
      const std::optional<std::string>& delay_id = std::nullopt);

  // Внутренняя логика изменения членства при уже захваченном member_linearizer.
  [[nodiscard]] std::pair<std::string, std::int64_t> update_membership_locked(
      const pcp::types::Requester& requester,
      const pcp::types::UserID& target,
      const std::string& room_id,
      const std::string& action,
      const std::optional<std::string>& txn_id = std::nullopt,
      std::vector<std::string> remote_room_hosts = {},
      const std::optional<pcp::Json>& third_party_signed = std::nullopt,
      bool ratelimit = true,
      const std::optional<pcp::Json>& content = std::nullopt,
      bool new_room = false,
      bool require_consent = true,
      bool outlier = false,
      const std::optional<std::vector<std::string>>& prev_event_ids =
          std::nullopt,
      const std::optional<std::vector<std::string>>& state_event_ids =
          std::nullopt,
      std::optional<std::int64_t> depth = std::nullopt,
      std::optional<std::int64_t> origin_server_ts = std::nullopt,
      const std::optional<std::vector<std::string>>& prev_state_events =
          std::nullopt,
      const std::optional<std::string>& delay_id = std::nullopt);

  // Возвращает out-of-band приглашение пользователя в комнату, если его текущее
  // локальное членство — такое приглашение; иначе nullptr.
  [[nodiscard]] pcp::events::EventPtr _get_out_of_band_invite(
      const std::string& user_id, const std::string& room_id);

  // Проверяет, пройдёт ли обычное событие leave правила авторизации в комнате
  // (для принятия решения об out-of-band отклонении подозрительного инвайта).
  [[nodiscard]] bool _can_leave_with_room_event(
      const std::string& user_id,
      const std::string& room_id,
      const pcp::types::StateMap<std::string>& state_ids,
      const std::vector<std::string>& prev_event_ids,
      const pcp::events::EventBase& oob_invite);

  // Проверяет наличие любого членства пользователя в комнате (включая
  // синтетическое членство в комнатах серверных объявлений); иначе бросает AuthError(403).
  void check_for_any_membership_in_room(const std::string& user_id,
                                        const std::string& room_id);

  // Определяет, требуется ли удалённый join (отсутствие хоста в комнате, partial state,
  // restricted/knock_restricted правила без локального авторизующего пользователя).
  // При локальном restricted join добавляет EventContentFields::AUTHORISING_USER в content.
  [[nodiscard]] std::pair<bool, std::vector<std::string>>
  _should_perform_remote_join(
      const std::string& user_id,
      const std::string& room_id,
      std::vector<std::string> remote_room_hosts,
      pcp::Json& content,
      bool is_partial_state_room,
      bool is_host_in_room,
      const pcp::types::StateMap<std::string>& partial_state_before_join);

  // Переносит пользовательское состояние (теги, m.direct, push rules), публикацию
  // в каталоге и алиасы со старой комнаты на новую при апгрейде комнаты.
  void transfer_room_state_on_room_upgrade(const std::string& old_room_id,
                                           const std::string& room_id);

  // Копирует теги, m.direct и push-правила для указанных локальных пользователей.
  void copy_user_state_on_room_upgrade(const std::string& old_room_id,
                                       const std::string& new_room_id,
                                       const std::vector<std::string>& user_ids);

  // Отправляет подготовленное событие членства (с проверками guest_access,
  // блокировки комнаты и генерацией сигнала _user_left_room при выходе).
  void send_membership_event(
      const std::optional<pcp::types::Requester>& requester,
      const pcp::events::EventPtr& event,
      const std::shared_ptr<pcp::events::EventContext>& context,
      bool ratelimit = true);

  // Проверяет, разрешён ли вход гостей согласно m.room.guest_access в состоянии комнаты.
  [[nodiscard]] bool _can_guest_join(
      const pcp::types::StateMap<std::string>& partial_current_state_ids);

  // Выводит всех локальных гостевых пользователей (join/invite) из комнаты при
  // запрете гостевого доступа.
  void kick_guest_users(const std::vector<pcp::events::EventPtr>& current_state);

  // Разрешает псевдоним комнаты в (RoomID, список серверов с приоритетом домена алиаса).
  [[nodiscard]] std::pair<pcp::types::RoomID, std::vector<std::string>>
  lookup_room_alias(const pcp::types::RoomAlias& room_alias);

  // Возвращает MXID пригласившего пользователя для локального приглашения либо nullopt.
  [[nodiscard]] std::optional<pcp::types::UserID> _get_inviter(
      const std::string& user_id, const std::string& room_id);

  // Приглашает сторонний идентификатор (3PID): проверяет политику приглашений,
  // shadow-ban, rate-limit, сторонние правила, ищет MXID на identity server или
  // создаёт событие m.room.third_party_invite.
  [[nodiscard]] std::pair<std::string, std::int64_t> do_3pid_invite(
      const std::string& room_id,
      const pcp::types::UserID& inviter,
      const std::string& medium,
      const std::string& address,
      const std::string& id_server,
      const pcp::types::Requester& requester,
      const std::optional<std::string>& txn_id,
      const std::string& id_access_token,
      const std::optional<std::vector<std::string>>& prev_event_ids =
          std::nullopt,
      std::optional<std::int64_t> depth = std::nullopt);

  // Собирает метаданные комнаты, запрашивает токен у identity server и отправляет
  // событие m.room.third_party_invite.
  [[nodiscard]] std::pair<pcp::events::EventPtr, std::int64_t>
  _make_and_store_3pid_invite(
      const pcp::types::Requester& requester,
      const std::string& id_server,
      const std::string& medium,
      const std::string& address,
      const std::string& room_id,
      const pcp::types::UserID& user,
      const std::optional<std::string>& txn_id,
      const std::string& id_access_token,
      const std::optional<std::vector<std::string>>& prev_event_ids =
          std::nullopt,
      std::optional<std::int64_t> depth = std::nullopt);

  // Проверяет по карте состояния, состоит ли локальный homeserver в комнате
  // (включая этап создания, когда присутствует только m.room.create).
  [[nodiscard]] bool _is_host_in_room(
      const pcp::types::StateMap<std::string>& partial_current_state_ids);

  // Возвращает множество удалённых и локальных хостов, участвующих в указанных
  // доступных комнатах (с учётом partial-state комнат и серверных ACL).
  [[nodiscard]] std::set<std::string> get_joined_hosts_for_accessible_rooms(
      const std::vector<std::string>& room_ids);

  // Возвращает множество хостов, разделяющих комнаты с указанным пользователем.
  [[nodiscard]] std::set<std::string> get_joined_hosts_for_accessible_rooms(
      const pcp::types::UserID& user);

  // Доступ к линеаризатору операций членства (используется RoomCreationHandler).
  [[nodiscard]] pcp::util::Linearizer& member_linearizer() noexcept {
    return member_linearizer_;
  }
  [[nodiscard]] const std::string& hostname() const noexcept {
    return hostname_;
  }
  [[nodiscard]] bool is_mine_id(std::string_view entity_id) const noexcept;
  [[nodiscard]] bool is_mine(const pcp::types::UserID& user) const noexcept;

 protected:
  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::unique_ptr<pcp::util::SystemClock> owned_clock_;
  pcp::util::Clock* clock_ = nullptr;
  std::string hostname_;
  std::string server_name_;
  std::string instance_name_;

  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;

  pcp::api::BaseAuth* auth_ = nullptr;
  pcp::state::StateHandler* state_handler_ = nullptr;
  pcp::Notifier* notifier_ = nullptr;
  pcp::util::TaskScheduler* task_scheduler_ = nullptr;
  pcp::api::RequestRatelimiter* request_ratelimiter_ = nullptr;

  pcp::module_api::SpamCheckerModuleApiCallbacks* spam_checker_callbacks_ =
      nullptr;
  pcp::module_api::ThirdPartyEventRulesModuleApiCallbacks*
      third_party_event_rules_ = nullptr;

  MemberFederationHandlerInterface* federation_handler_ = nullptr;
  MemberDirectoryHandlerInterface* directory_handler_ = nullptr;
  MemberIdentityHandlerInterface* identity_handler_ = nullptr;
  MemberProfileHandlerInterface* profile_handler_ = nullptr;
  MemberEventCreationHandlerInterface* event_creation_handler_ = nullptr;
  MemberAccountDataHandlerInterface* account_data_handler_ = nullptr;
  MemberEventAuthHandlerInterface* event_auth_handler_ = nullptr;
  MemberWorkerLockHandlerInterface* worker_lock_handler_ = nullptr;

  std::unordered_set<std::string> membership_types_to_include_profile_data_in_;
  pcp::util::Linearizer member_linearizer_;
  pcp::util::Linearizer member_as_limiter_;
  pcp::util::ReadWriteLock fallback_rw_lock_;

  std::optional<std::string> server_notices_mxid_;
  bool enable_lookup_ = false;
  bool allow_per_room_profiles_ = true;
  std::optional<std::int64_t> forgotten_room_retention_period_;

  std::unique_ptr<pcp::api::RatelimitStoreInterface> owned_ratelimit_store_;
  std::unique_ptr<pcp::api::Ratelimiter> join_rate_limiter_local_;
  std::unique_ptr<pcp::api::Ratelimiter> join_rate_limiter_remote_;
  std::unique_ptr<pcp::api::Ratelimiter> join_rate_per_room_limiter_;
  std::unique_ptr<pcp::api::Ratelimiter> invites_per_room_limiter_;
  std::unique_ptr<pcp::api::Ratelimiter> invites_per_recipient_limiter_;
  std::unique_ptr<pcp::api::Ratelimiter> invites_per_issuer_limiter_;
  std::unique_ptr<pcp::api::Ratelimiter> third_party_invite_limiter_;

  bool is_push_writer_ = true;
  std::string push_writer_;
  std::optional<pcp::replication::http::ReplicationRuntime>
      replication_runtime_;
  pcp::replication::http::ReplicationCopyPusherRestServlet::ClientFn
      copy_push_client_;

  pcp::HomeServer* hs_ = nullptr;
};

// ============================================================================
// RoomMemberMasterHandler (перевод room_member.py:RoomMemberMasterHandler)
// ============================================================================

struct RoomMemberMasterHandlerDeps {
  RoomMemberHandlerDeps base;
  pcp::util::Distributor* distributor = nullptr;
};

class RoomMemberMasterHandler : public RoomMemberHandler {
 public:
  explicit RoomMemberMasterHandler(RoomMemberMasterHandlerDeps deps);
  ~RoomMemberMasterHandler() override = default;

  // Проверяет сложность удалённой комнаты по федерации относительно limit_remote_rooms.
  [[nodiscard]] std::optional<bool> _is_remote_room_too_complex(
      const std::string& room_id,
      const std::vector<std::string>& remote_room_hosts);

  // Проверяет сложность локально синхронизированной комнаты относительно limit_remote_rooms.
  [[nodiscard]] bool _is_local_room_too_complex(const std::string& room_id);

  [[nodiscard]] std::pair<std::string, std::int64_t> _remote_join(
      const pcp::types::Requester& requester,
      std::vector<std::string> remote_room_hosts,
      const std::string& room_id,
      const pcp::types::UserID& user,
      pcp::Json content) override;

  [[nodiscard]] std::pair<std::string, std::int64_t> remote_reject_invite(
      const std::string& invite_event_id,
      const std::optional<std::string>& txn_id,
      const pcp::types::Requester& requester,
      const pcp::Json& content) override;

  [[nodiscard]] std::pair<std::string, std::int64_t> remote_rescind_knock(
      const std::string& knock_event_id,
      const std::optional<std::string>& txn_id,
      const pcp::types::Requester& requester,
      const pcp::Json& content) override;

  // Формирует локальное out-of-band событие leave (например, при недоступности
  // пригласившего удалённого сервера или отзыве стука).
  [[nodiscard]] std::pair<std::string, std::int64_t>
  _generate_local_out_of_band_leave(
      const pcp::events::EventBase& previous_membership_event,
      const std::optional<std::string>& txn_id,
      const pcp::types::Requester& requester,
      pcp::Json content);

  [[nodiscard]] std::pair<std::string, std::int64_t> remote_knock(
      const pcp::types::Requester& requester,
      std::vector<std::string> remote_room_hosts,
      const std::string& room_id,
      const pcp::types::UserID& user,
      pcp::Json content) override;

  void _user_left_room(const pcp::types::UserID& target,
                       const std::string& room_id) override;

 private:
  pcp::util::Distributor* distributor_ = nullptr;
};

// ============================================================================
// RoomMemberWorkerHandler (перевод room_member_worker.py:RoomMemberWorkerHandler)
// ============================================================================

struct RoomMemberWorkerHandlerDeps {
  RoomMemberHandlerDeps base;
  pcp::replication::http::ReplicationRemoteJoinRestServlet::ClientFn
      remote_join_client;
  pcp::replication::http::ReplicationRemoteKnockRestServlet::ClientFn
      remote_knock_client;
  pcp::replication::http::ReplicationRemoteRejectInviteRestServlet::ClientFn
      remote_reject_client;
  pcp::replication::http::ReplicationRemoteRescindKnockRestServlet::ClientFn
      remote_rescind_client;
  pcp::replication::http::ReplicationUserJoinedLeftRoomRestServlet::ClientFn
      notify_change_client;
};

class RoomMemberWorkerHandler : public RoomMemberHandler {
 public:
  explicit RoomMemberWorkerHandler(RoomMemberWorkerHandlerDeps deps);
  ~RoomMemberWorkerHandler() override = default;

  [[nodiscard]] std::pair<std::string, std::int64_t> _remote_join(
      const pcp::types::Requester& requester,
      std::vector<std::string> remote_room_hosts,
      const std::string& room_id,
      const pcp::types::UserID& user,
      pcp::Json content) override;

  [[nodiscard]] std::pair<std::string, std::int64_t> remote_reject_invite(
      const std::string& invite_event_id,
      const std::optional<std::string>& txn_id,
      const pcp::types::Requester& requester,
      const pcp::Json& content) override;

  [[nodiscard]] std::pair<std::string, std::int64_t> remote_rescind_knock(
      const std::string& knock_event_id,
      const std::optional<std::string>& txn_id,
      const pcp::types::Requester& requester,
      const pcp::Json& content) override;

  [[nodiscard]] std::pair<std::string, std::int64_t> remote_knock(
      const pcp::types::Requester& requester,
      std::vector<std::string> remote_room_hosts,
      const std::string& room_id,
      const pcp::types::UserID& user,
      pcp::Json content) override;

  void _user_left_room(const pcp::types::UserID& target,
                       const std::string& room_id) override;

 private:
  pcp::replication::http::ReplicationRemoteJoinRestServlet::ClientFn
      remote_join_client_;
  pcp::replication::http::ReplicationRemoteKnockRestServlet::ClientFn
      remote_knock_client_;
  pcp::replication::http::ReplicationRemoteRejectInviteRestServlet::ClientFn
      remote_reject_client_;
  pcp::replication::http::ReplicationRemoteRescindKnockRestServlet::ClientFn
      remote_rescind_client_;
  pcp::replication::http::ReplicationUserJoinedLeftRoomRestServlet::ClientFn
      notify_change_client_;
};

// ============================================================================
// StateDeltasHandler и RoomForgetterHandler
// (перевод state_deltas.py и room_member.py:RoomForgetterHandler)
// ============================================================================

enum class MatchChange : std::uint8_t {
  no_change = 0,
  now_true = 1,
  now_false = 2,
};

class StateDeltasHandler {
 public:
  explicit StateDeltasHandler(
      std::shared_ptr<pcp::storage::main::DataStore> store);
  virtual ~StateDeltasHandler() = default;

  // Проверяет, изменилось ли значение поля content[key_name] между prev_event_id
  // и event_id относительно целевого значения public_value.
  [[nodiscard]] MatchChange _get_key_change(
      const std::optional<std::string>& prev_event_id,
      const std::optional<std::string>& event_id,
      std::string_view key_name,
      std::string_view public_value);

 protected:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

struct RoomForgetterHandlerDeps {
  const pcp::config::HomeServerConfig* config = nullptr;
  std::string server_name;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers;
  pcp::util::Clock* clock = nullptr;
  pcp::Notifier* notifier = nullptr;
  RoomMemberHandler* room_member_handler = nullptr;
  pcp::HomeServer* hs = nullptr;
};

class RoomForgetterHandler : public StateDeltasHandler {
 public:
  explicit RoomForgetterHandler(RoomForgetterHandlerDeps deps);
  ~RoomForgetterHandler() override;

  RoomForgetterHandler(const RoomForgetterHandler&) = delete;
  RoomForgetterHandler& operator=(const RoomForgetterHandler&) = delete;

  // Останавливает отложенный запуск и дожидается завершения фонового цикла.
  void shutdown();

  // Сигнал о возможном появлении новых дельт текущего состояния комнат.
  void notify_new_event();

  // Последовательно обрабатывает все накопившиеся дельты состояния комнат.
  void _unsafe_process();

  // Обрабатывает пакет дельт состояния и забывает комнаты, покинутые локальными
  // пользователями (при включённой опции forget_on_leave).
  void _handle_deltas(
      const std::vector<pcp::storage::main::StateDelta>& deltas);

  [[nodiscard]] const std::optional<std::int64_t>& pos() const noexcept {
    return pos_;
  }
  [[nodiscard]] pcp::HomeServer* homeserver() const noexcept { return hs_; }

 private:
  [[nodiscard]] bool is_mine_id(std::string_view entity_id) const noexcept;

  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::string server_name_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  pcp::util::Clock* clock_ = nullptr;
  pcp::Notifier* notifier_ = nullptr;
  RoomMemberHandler* room_member_handler_ = nullptr;
  pcp::HomeServer* hs_ = nullptr;

  std::optional<std::int64_t> pos_;
  std::atomic<bool> is_processing_{false};
  std::shared_ptr<std::atomic<bool>> alive_ =
      std::make_shared<std::atomic<bool>>(true);
  std::shared_ptr<pcp::util::DelayedCall> initial_call_;
  mutable std::mutex worker_mutex_;
  std::vector<std::future<void>> bg_futures_;
};

// ============================================================================
// Свободные функции restricted join (synapse/handlers/room_member.py:2549-2611)
// ============================================================================

// Возвращает список MXID участников комнаты, которые состоят в ней (JOIN) и
// обладают уровнем прав >= invite (либо являются создателями по MSC4289).
[[nodiscard]] std::vector<std::string> get_users_which_can_issue_invite(
    const pcp::types::StateMap<pcp::events::EventPtr>& auth_events);

// Преобразует список MXID в множество их доменных имён серверов (игнорируя невалидные).
[[nodiscard]] std::set<std::string> get_servers_from_users(
    const std::vector<std::string>& users);

// ============================================================================
// RoomPolicyHandler (перевод synapse/handlers/room_policy.py)
// ============================================================================

// Информация о настроенном сервере политик комнаты (m.room.policy).
struct PolicyServerInfo {
  // Имя сервера политик (поле via).
  std::string server_name;
  // Открытый Ed25519-ключ сервера политик в unpadded Base64.
  std::string public_key;

  [[nodiscard]] bool operator==(const PolicyServerInfo&) const = default;
};

struct RoomPolicyHandlerDeps {
  std::string hostname;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers;
  MemberEventAuthHandlerInterface* event_auth_handler = nullptr;
  pcp::federation::FederationClient* federation_client = nullptr;
  pcp::crypto::Keyring* keyring = nullptr;
  pcp::HomeServer* hs = nullptr;
};

class RoomPolicyHandler {
 public:
  explicit RoomPolicyHandler(RoomPolicyHandlerDeps deps);
  ~RoomPolicyHandler() = default;

  RoomPolicyHandler(const RoomPolicyHandler&) = delete;
  RoomPolicyHandler& operator=(const RoomPolicyHandler&) = delete;

  // Проверяет, является ли событие событием конфигурации сервера политик
  // (m.room.policy с пустым state_key).
  [[nodiscard]] bool _is_policy_server_state_event(
      const pcp::events::EventBase& event) const noexcept;

  // Извлекает и валидирует сервер политик комнаты (via + public_keys.ed25519 +
  // валидное имя сервера + присутствие в комнате + не равен локальному серверу).
  [[nodiscard]] std::optional<PolicyServerInfo> _get_policy_server(
      const std::string& room_id);

  // Проверяет, разрешено ли событие сервером политик комнаты: проверяет имеющуюся
  // подпись, а при её отсутствии запрашивает подпись у сервера политик.
  [[nodiscard]] bool is_event_allowed(const pcp::events::EventBase& event);

  // Криптографически проверяет подпись события ключом сервера политик (без
  // обращения к внешним серверам ключей — строго по ключу из m.room.policy).
  [[nodiscard]] bool _verify_policy_server_signature(
      const pcp::events::EventBase& event,
      const std::string& policy_server,
      const std::string& public_key);

  // Запрашивает подпись события у сервера политик комнаты по федерации и
  // добавляет полученные подписи в event.signatures(); при verify=true
  // проверяет подпись и бросает SynapseError(500) при невалидной подписи.
  void ask_policy_server_to_sign_event(const pcp::events::EventBase& event,
                                       bool verify = false);

  [[nodiscard]] const std::shared_ptr<pcp::storage::main::DataStore>& store()
      const noexcept {
    return store_;
  }
  [[nodiscard]] pcp::HomeServer* homeserver() const noexcept { return hs_; }

 private:
  std::string hostname_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  MemberEventAuthHandlerInterface* event_auth_handler_ = nullptr;
  pcp::federation::FederationClient* federation_client_ = nullptr;
  pcp::crypto::Keyring* keyring_ = nullptr;
  pcp::HomeServer* hs_ = nullptr;
};

}  // namespace pcp::handlers
