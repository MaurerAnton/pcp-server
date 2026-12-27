#pragma once

// Модульный API и все реестры обратных вызовов расширений PCP Server.
// Перевод:
// - synapse/module_api/__init__.py (2189 строк)
// - synapse/module_api/errors.py
// - synapse/module_api/callbacks/__init__.py
// - synapse/module_api/callbacks/account_validity_callbacks.py
// - synapse/module_api/callbacks/federation.py
// - synapse/module_api/callbacks/media_repository_callbacks.py
// - synapse/module_api/callbacks/ratelimit_callbacks.py
// - synapse/module_api/callbacks/spamchecker_callbacks.py
// - synapse/module_api/callbacks/third_party_event_rules_callbacks.py
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/auth.hpp"
#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/presence.hpp"
#include "pcp/api/ratelimiting.hpp"
#include "pcp/config/base.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/config/repository.hpp"
#include "pcp/events/event.hpp"
#include "pcp/events/utils.hpp"
#include "pcp/http/client.hpp"
#include "pcp/http/server.hpp"
#include "pcp/http/servlet.hpp"
#include "pcp/http/site.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/notifier.hpp"
#include "pcp/push/pushers.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/controllers/controllers.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/types/state.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/async_helpers.hpp"
#include "pcp/util/caches/lrucache.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/runtime_helpers.hpp"
#include "pcp/util/system_utils.hpp"

#include <any>
#include <atomic>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <variant>
#include <vector>

namespace pcp::module_api {

// ============================================================================
// Часть 1: Ошибки и константы модульного API (synapse/module_api/errors.py)
// ============================================================================

// Исключение некорректного push-правила или набора его действий
// (перевод synapse/push/rulekinds.py / synapse/rest/client/push_rule.py: InvalidRuleException).
class InvalidRuleException : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// Реэкспорт стандартных исключений и кодов ошибок в пространстве имён module_api.
using pcp::api::AuthError;
using pcp::api::Codes;
using pcp::api::ErrorCode;
using pcp::api::InvalidClientCredentialsError;
using pcp::api::ModuleFailedException;
using pcp::api::RedirectException;
using pcp::api::ShadowBanError;
using pcp::api::SynapseError;
using pcp::config::ConfigError;
using pcp::http::parse_json_object_from_request;
using pcp::storage::RuleNotFoundException;

// Подпространство имён errors (зеркало `from synapse.module_api.errors import ...`).
namespace errors {
using pcp::api::AuthError;
using pcp::api::Codes;
using pcp::api::ErrorCode;
using pcp::api::InvalidClientCredentialsError;
using pcp::api::ModuleFailedException;
using pcp::api::RedirectException;
using pcp::api::ShadowBanError;
using pcp::api::SynapseError;
using pcp::config::ConfigError;
using pcp::module_api::InvalidRuleException;
using pcp::storage::RuleNotFoundException;
}  // namespace errors

// Сентинел-строка «не спам» для всех колбэков проверки на спам (SpamCheckerApi.NOT_SPAM).
inline constexpr std::string_view NOT_SPAM = "NOT_SPAM";

// Сентинел маршрутизатора присутствия «отправлять всем локальным пользователям»
// (PresenceRouter.ALL_USERS).
inline constexpr std::string_view PRESENCE_ALL_USERS = "ALL_USERS";

// Типизированный маркер NOT_SPAM для std::variant.
struct NotSpamTag {
  [[nodiscard]] bool operator==(const NotSpamTag&) const noexcept = default;
};
inline constexpr NotSpamTag NOT_SPAM_TAG{};

// Сообщение по умолчанию при возврате некорректного результата из check_event_for_spam.
inline constexpr std::string_view DEFAULT_SPAM_REJECTION_MESSAGE =
    "This message has been rejected as probable spam";

// ============================================================================
// Часть 2: Вспомогательные типы (RegistrationBehaviour, FileInfo,
// ReadableFileWrapper, UserIpAndAgent, NamedCallback)
// ============================================================================

// Реакция на проверку регистрации пользователя (synapse/spam_checker_api/__init__.py).
enum class RegistrationBehaviour : std::uint8_t {
  ALLOW,
  SHADOW_BAN,
  DENY,
};

[[nodiscard]] std::string_view registration_behaviour_to_string(
    RegistrationBehaviour behaviour) noexcept;
[[nodiscard]] std::optional<RegistrationBehaviour>
registration_behaviour_from_string(std::string_view value) noexcept;

void to_json(pcp::Json& j, RegistrationBehaviour behaviour);
void from_json(const pcp::Json& j, RegistrationBehaviour& behaviour);

// Метаданные загружаемого/скачиваемого медиафайла (перевод FileInfo из synapse/media/_base.py).
struct FileInfo {
  // Имя сервера для удалённого медиафайла (std::nullopt для локального).
  std::optional<std::string> server_name;
  // Локальный идентификатор медиафайла (media_id / filesystem_id).
  std::string file_id;
  // Относится ли файл к кэшу предпросмотра URL.
  bool url_cache = false;
  // Является ли файл миниатюрой.
  bool thumbnail = false;
  std::optional<std::int64_t> thumbnail_width;
  std::optional<std::int64_t> thumbnail_height;
  std::optional<std::string> thumbnail_type;
  std::optional<std::string> thumbnail_method;
  std::optional<std::string> upload_name;
  std::optional<std::string> content_type;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] bool operator==(const FileInfo&) const = default;
};

// Безопасная потоковая обёртка для чтения медиафайла в модулях
// (перевод ReadableFileWrapper из synapse/media/_base.py).
class ReadableFileWrapper {
 public:
  using ChunkConsumer = std::function<void(std::string_view)>;
  using ChunkProducer = std::function<void(const ChunkConsumer&)>;

  ReadableFileWrapper() = default;
  explicit ReadableFileWrapper(ChunkProducer producer);

  // Создаёт обёртку поверх буфера байт в памяти с заданным размером блока чтения.
  [[nodiscard]] static ReadableFileWrapper from_bytes(
      std::string data, std::size_t chunk_size = 65536);

  // Последовательно передаёт все блоки данных файла в consumer.
  void write_chunks_to(const ChunkConsumer& consumer) const;

  // Считывает весь файл целиком в буфер std::string.
  [[nodiscard]] std::string read_all() const;

  [[nodiscard]] bool empty() const noexcept { return !producer_; }

 private:
  ChunkProducer producer_;
};

// Запись истории IP и User-Agent пользователя (без access_token) для ModuleApi.
struct UserIpAndAgent {
  std::string ip;
  std::string user_agent;
  std::int64_t last_seen = 0;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] bool operator==(const UserIpAndAgent&) const = default;
};

// Именованный колбэк модуля для метрик Measure (аналог fn.__module__ + "." + fn.__qualname__).
template <typename Fn>
struct NamedCallback {
  std::string name;
  Fn callback;

  NamedCallback() = default;

  template <typename Callable>
    requires(!std::same_as<std::remove_cvref_t<Callable>, NamedCallback<Fn>> &&
             std::constructible_from<Fn, Callable>)
  NamedCallback(Callable&& fn)
      : name("module.callback"), callback(std::forward<Callable>(fn)) {}

  NamedCallback(std::string name_in, Fn fn)
      : name(std::move(name_in)), callback(std::move(fn)) {}

  [[nodiscard]] explicit operator bool() const noexcept {
    return static_cast<bool>(callback);
  }
};

// ============================================================================
// Часть 3: SpamCheckerModuleApiCallbacks / SpamCheckerApi
// (перевод synapse/module_api/callbacks/spamchecker_callbacks.py)
// ============================================================================

// Пара (ErrorCode, additional_error_dict) для отказа спам-чекера.
using SpamErrorPair = std::pair<ErrorCode, pcp::Json>;

// Стандартный результат большинства проверок спам-чекера: NOT_SPAM либо (ErrorCode, dict).
using SpamCheckResult = std::variant<NotSpamTag, SpamErrorPair>;

// Результат check_event_for_spam: NOT_SPAM, (ErrorCode, dict) либо пользовательская строка причины.
using SpamCheckEventResult = std::variant<NotSpamTag, SpamErrorPair, std::string>;

// Сырой возвращаемый тип пользовательского колбэка check_event_for_spam.
using CheckEventForSpamRawResult =
    std::variant<NotSpamTag, bool, ErrorCode, SpamErrorPair, std::string>;

// Сырой возвращаемый тип колбэков user_may_* и check_login_for_spam
// (true / NOT_SPAM = разрешено, false = отклонено с FORBIDDEN).
using UserMayRawResult = std::variant<NotSpamTag, bool, ErrorCode, SpamErrorPair>;

// Сырой возвращаемый тип user_may_send_state_event / federated_user_may_invite
// (bool запрещён upstream).
using StrictSpamRawResult = std::variant<NotSpamTag, ErrorCode, SpamErrorPair>;

// Сырой возвращаемый тип check_media_file_for_spam
// (false / NOT_SPAM = разрешено, true = отклонено с FORBIDDEN).
using CheckMediaFileForSpamRawResult =
    std::variant<NotSpamTag, bool, ErrorCode, SpamErrorPair>;

// Результат should_drop_federated_event (bool либо непустая строка причины).
using ShouldDropFederatedEventResult = std::variant<bool, std::string>;

// Вспомогательные предикаты проверки результата спам-чекера.
[[nodiscard]] bool is_not_spam(const SpamCheckResult& result) noexcept;
[[nodiscard]] bool is_not_spam(const SpamCheckEventResult& result) noexcept;
[[nodiscard]] bool is_spam(const SpamCheckResult& result) noexcept;
[[nodiscard]] bool is_spam(const SpamCheckEventResult& result) noexcept;

// Сигнатуры всех 14 колбэков спам-чекера.
using CheckEventForSpamCallback =
    std::function<CheckEventForSpamRawResult(const pcp::events::EventPtr&)>;
using ShouldDropFederatedEventCallback =
    std::function<ShouldDropFederatedEventResult(const pcp::events::EventPtr&)>;
using UserMayJoinRoomCallback = std::function<UserMayRawResult(
    const std::string& user_id, const std::string& room_id, bool is_invited)>;
using UserMayInviteCallback = std::function<UserMayRawResult(
    const std::string& inviter_userid,
    const std::string& invitee_userid,
    const std::string& room_id)>;
using FederatedUserMayInviteCallback =
    std::function<StrictSpamRawResult(const pcp::events::EventPtr&)>;
using UserMaySend3pidInviteCallback = std::function<UserMayRawResult(
    const std::string& inviter_userid,
    const std::string& medium,
    const std::string& address,
    const std::string& room_id)>;
using UserMayCreateRoomCallback = std::function<UserMayRawResult(
    const std::string& userid, const pcp::Json& room_config)>;
using LegacyUserMayCreateRoomCallback =
    std::function<UserMayRawResult(const std::string& userid)>;
using UserMaySendStateEventCallback = std::function<StrictSpamRawResult(
    const std::string& user_id,
    const std::string& room_id,
    const std::string& event_type,
    const std::string& state_key,
    const pcp::Json& content)>;
using UserMayCreateRoomAliasCallback = std::function<UserMayRawResult(
    const std::string& userid, const pcp::types::RoomAlias& room_alias)>;
using UserMayPublishRoomCallback = std::function<UserMayRawResult(
    const std::string& userid, const std::string& room_id)>;
using CheckUsernameForSpamCallback = std::function<bool(
    const pcp::types::UserProfile& user_profile, const std::string& requester_id)>;
using LegacyCheckUsernameForSpamCallback =
    std::function<bool(const pcp::types::UserProfile& user_profile)>;
using CheckRegistrationForSpamCallback = std::function<RegistrationBehaviour(
    const std::optional<pcp::Json>& email_threepid,
    const std::optional<std::string>& username,
    const std::vector<std::pair<std::string, std::string>>& request_info,
    const std::optional<std::string>& auth_provider_id)>;
using LegacyCheckRegistrationForSpamCallback = std::function<RegistrationBehaviour(
    const std::optional<pcp::Json>& email_threepid,
    const std::optional<std::string>& username,
    const std::vector<std::pair<std::string, std::string>>& request_info)>;
using CheckMediaFileForSpamCallback = std::function<CheckMediaFileForSpamRawResult(
    const ReadableFileWrapper& file, const FileInfo& file_info)>;
using CheckLoginForSpamCallback = std::function<UserMayRawResult(
    const std::string& user_id,
    const std::optional<std::string>& device_id,
    const std::optional<std::string>& initial_display_name,
    const std::vector<std::pair<std::optional<std::string>, std::string>>& request_info,
    const std::optional<std::string>& auth_provider_id)>;

// Конфигурация пакетной регистрации колбэков спам-чекера (аргументы register_callbacks).
struct SpamCheckerCallbacksConfig {
  std::optional<NamedCallback<CheckEventForSpamCallback>> check_event_for_spam;
  std::optional<NamedCallback<ShouldDropFederatedEventCallback>>
      should_drop_federated_event;
  std::optional<NamedCallback<UserMayJoinRoomCallback>> user_may_join_room;
  std::optional<NamedCallback<UserMayInviteCallback>> user_may_invite;
  std::optional<NamedCallback<FederatedUserMayInviteCallback>>
      federated_user_may_invite;
  std::optional<NamedCallback<UserMaySend3pidInviteCallback>>
      user_may_send_3pid_invite;
  std::optional<NamedCallback<UserMayCreateRoomCallback>> user_may_create_room;
  std::optional<NamedCallback<LegacyUserMayCreateRoomCallback>>
      legacy_user_may_create_room;
  std::optional<NamedCallback<UserMaySendStateEventCallback>>
      user_may_send_state_event;
  std::optional<NamedCallback<UserMayCreateRoomAliasCallback>>
      user_may_create_room_alias;
  std::optional<NamedCallback<UserMayPublishRoomCallback>> user_may_publish_room;
  std::optional<NamedCallback<CheckUsernameForSpamCallback>>
      check_username_for_spam;
  std::optional<NamedCallback<LegacyCheckUsernameForSpamCallback>>
      legacy_check_username_for_spam;
  std::optional<NamedCallback<CheckRegistrationForSpamCallback>>
      check_registration_for_spam;
  std::optional<NamedCallback<LegacyCheckRegistrationForSpamCallback>>
      legacy_check_registration_for_spam;
  std::optional<NamedCallback<CheckMediaFileForSpamCallback>>
      check_media_file_for_spam;
  std::optional<NamedCallback<CheckLoginForSpamCallback>> check_login_for_spam;
};

// Интерфейс устаревшего модуля spam_checker для load_legacy_spam_checker().
class LegacySpamCheckerInterface {
 public:
  virtual ~LegacySpamCheckerInterface() = default;

  [[nodiscard]] virtual std::string name() const { return "LegacySpamChecker"; }

  virtual std::optional<CheckEventForSpamRawResult> check_event_for_spam(
      const pcp::events::EventPtr& /*event*/) {
    return std::nullopt;
  }
  virtual std::optional<UserMayRawResult> user_may_invite(
      const std::string& /*inviter_userid*/,
      const std::string& /*invitee_userid*/,
      const std::string& /*room_id*/) {
    return std::nullopt;
  }
  virtual std::optional<UserMayRawResult> user_may_create_room(
      const std::string& /*userid*/) {
    return std::nullopt;
  }
  virtual std::optional<UserMayRawResult> user_may_create_room_alias(
      const std::string& /*userid*/,
      const pcp::types::RoomAlias& /*room_alias*/) {
    return std::nullopt;
  }
  virtual std::optional<UserMayRawResult> user_may_publish_room(
      const std::string& /*userid*/, const std::string& /*room_id*/) {
    return std::nullopt;
  }
  virtual std::optional<bool> check_username_for_spam(
      const pcp::types::UserProfile& /*user_profile*/) {
    return std::nullopt;
  }
  virtual std::optional<RegistrationBehaviour> check_registration_for_spam(
      const std::optional<pcp::Json>& /*email_threepid*/,
      const std::optional<std::string>& /*username*/,
      const std::vector<std::pair<std::string, std::string>>& /*request_info*/,
      const std::optional<std::string>& /*auth_provider_id*/) {
    return std::nullopt;
  }
  virtual std::optional<CheckMediaFileForSpamRawResult> check_media_file_for_spam(
      const ReadableFileWrapper& /*file*/, const FileInfo& /*file_info*/) {
    return std::nullopt;
  }
  virtual std::optional<UserMayRawResult> check_login_for_spam(
      const std::string& /*user_id*/,
      const std::optional<std::string>& /*device_id*/,
      const std::optional<std::string>& /*initial_display_name*/,
      const std::vector<std::pair<std::optional<std::string>, std::string>>&
          /*request_info*/,
      const std::optional<std::string>& /*auth_provider_id*/) {
    return std::nullopt;
  }
};

// Реестр и диспетчер всех колбэков проверки на спам (SpamCheckerModuleApiCallbacks).
class SpamCheckerModuleApiCallbacks {
 public:
  static constexpr std::string_view NOT_SPAM = pcp::module_api::NOT_SPAM;

  SpamCheckerModuleApiCallbacks(std::string server_name,
                                pcp::util::Clock* clock = nullptr);

  // Регистрирует набор колбэков спам-чекера.
  void register_callbacks(SpamCheckerCallbacksConfig config);

  // Подключает устаревший экземпляр спам-чекера через адаптеры совместимости.
  void load_legacy_spam_checker(
      std::shared_ptr<LegacySpamCheckerInterface> legacy_checker);

  // --- Все 14 хуков проверки на спам ---

  // Проверяет событие на спам (с OpenTracing span и Measure).
  [[nodiscard]] SpamCheckEventResult check_event_for_spam(
      const pcp::events::EventPtr& event) const;

  // Проверяет, следует ли молча отбросить входящее федеративное событие.
  [[nodiscard]] ShouldDropFederatedEventResult should_drop_federated_event(
      const pcp::events::EventPtr& event) const;

  // Проверяет, может ли локальный пользователь войти в комнату.
  [[nodiscard]] SpamCheckResult user_may_join_room(
      const std::string& user_id,
      const std::string& room_id,
      bool is_invited) const;

  // Проверяет, может ли inviter_userid пригласить invitee_userid в room_id.
  [[nodiscard]] SpamCheckResult user_may_invite(
      const std::string& inviter_userid,
      const std::string& invitee_userid,
      const std::string& room_id) const;

  // Проверяет входящее федеративное приглашение (сначала federated_user_may_invite,
  // затем резервный вызов user_may_invite).
  [[nodiscard]] SpamCheckResult federated_user_may_invite(
      const pcp::events::EventPtr& event) const;

  // Проверяет, может ли пользователь отправить 3PID-приглашение.
  [[nodiscard]] SpamCheckResult user_may_send_3pid_invite(
      const std::string& inviter_userid,
      const std::string& medium,
      const std::string& address,
      const std::string& room_id) const;

  // Проверяет, может ли пользователь создать комнату (передаёт копию room_config).
  [[nodiscard]] SpamCheckResult user_may_create_room(
      const std::string& userid, const pcp::Json& room_config) const;

  // Проверяет, может ли пользователь отправить state-событие (передаёт копию content).
  [[nodiscard]] SpamCheckResult user_may_send_state_event(
      const std::string& user_id,
      const std::string& room_id,
      const std::string& event_type,
      const std::string& state_key,
      const pcp::Json& content) const;

  // Проверяет, может ли пользователь создать псевдоним комнаты.
  [[nodiscard]] SpamCheckResult user_may_create_room_alias(
      const std::string& userid,
      const pcp::types::RoomAlias& room_alias) const;

  // Проверяет, может ли пользователь опубликовать комнату в каталоге.
  [[nodiscard]] SpamCheckResult user_may_publish_room(
      const std::string& userid, const std::string& room_id) const;

  // Проверяет, следует ли скрыть профиль пользователя из результатов поиска каталога.
  [[nodiscard]] bool check_username_for_spam(
      const pcp::types::UserProfile& user_profile,
      const std::string& requester_id) const;

  // Проверяет регистрацию пользователя на спам (возвращает ALLOW / SHADOW_BAN / DENY).
  [[nodiscard]] RegistrationBehaviour check_registration_for_spam(
      const std::optional<pcp::Json>& email_threepid,
      const std::optional<std::string>& username,
      const std::vector<std::pair<std::string, std::string>>& request_info,
      const std::optional<std::string>& auth_provider_id = std::nullopt) const;

  // Проверяет медиафайл на спам (с OpenTracing span и Measure).
  [[nodiscard]] SpamCheckResult check_media_file_for_spam(
      const ReadableFileWrapper& file, const FileInfo& file_info) const;

  // Проверяет вход пользователя на спам.
  [[nodiscard]] SpamCheckResult check_login_for_spam(
      const std::string& user_id,
      const std::optional<std::string>& device_id,
      const std::optional<std::string>& initial_display_name,
      const std::vector<std::pair<std::optional<std::string>, std::string>>&
          request_info,
      const std::optional<std::string>& auth_provider_id = std::nullopt) const;

 private:
  [[nodiscard]] static SpamCheckResult interpret_user_may_result(
      const UserMayRawResult& raw, std::string_view callback_name);
  [[nodiscard]] static SpamCheckResult interpret_strict_spam_result(
      const StrictSpamRawResult& raw, std::string_view callback_name);

  std::string server_name_;
  pcp::util::Clock* clock_ = nullptr;

  mutable std::mutex mutex_;
  std::vector<NamedCallback<CheckEventForSpamCallback>>
      check_event_for_spam_callbacks_;
  std::vector<NamedCallback<ShouldDropFederatedEventCallback>>
      should_drop_federated_event_callbacks_;
  std::vector<NamedCallback<UserMayJoinRoomCallback>>
      user_may_join_room_callbacks_;
  std::vector<NamedCallback<UserMayInviteCallback>> user_may_invite_callbacks_;
  std::vector<NamedCallback<FederatedUserMayInviteCallback>>
      federated_user_may_invite_callbacks_;
  std::vector<NamedCallback<UserMaySend3pidInviteCallback>>
      user_may_send_3pid_invite_callbacks_;
  std::vector<NamedCallback<UserMayCreateRoomCallback>>
      user_may_create_room_callbacks_;
  std::vector<NamedCallback<UserMaySendStateEventCallback>>
      user_may_send_state_event_callbacks_;
  std::vector<NamedCallback<UserMayCreateRoomAliasCallback>>
      user_may_create_room_alias_callbacks_;
  std::vector<NamedCallback<UserMayPublishRoomCallback>>
      user_may_publish_room_callbacks_;
  std::vector<NamedCallback<CheckUsernameForSpamCallback>>
      check_username_for_spam_callbacks_;
  std::vector<NamedCallback<CheckRegistrationForSpamCallback>>
      check_registration_for_spam_callbacks_;
  std::vector<NamedCallback<CheckMediaFileForSpamCallback>>
      check_media_file_for_spam_callbacks_;
  std::vector<NamedCallback<CheckLoginForSpamCallback>>
      check_login_for_spam_callbacks_;
};

// Псевдоним с именем из задания.
using SpamCheckerApi = SpamCheckerModuleApiCallbacks;

// ============================================================================
// Часть 4: ThirdPartyEventRulesModuleApiCallbacks / ThirdPartyEventRulesApi
// (перевод synapse/module_api/callbacks/third_party_event_rules_callbacks.py)
// ============================================================================

// Результат колбэка check_event_allowed: bool (разрешить/запретить) или JSON-словарь замены события.
using CheckEventAllowedCallbackResult = std::variant<bool, pcp::Json>;

using CheckEventAllowedCallback = std::function<CheckEventAllowedCallbackResult(
    const pcp::events::EventPtr& event,
    const pcp::types::StateMap<pcp::events::EventPtr>& state_events)>;

using OnCreateRoomCallback = std::function<void(
    const pcp::types::Requester& requester,
    pcp::Json& config,
    bool is_requester_admin)>;

using CheckThreepidCanBeInvitedCallback = std::function<bool(
    const std::string& medium,
    const std::string& address,
    const pcp::types::StateMap<pcp::events::EventPtr>& state_events)>;

using CheckVisibilityCanBeModifiedCallback = std::function<bool(
    const std::string& room_id,
    const pcp::types::StateMap<pcp::events::EventPtr>& state_events,
    const std::string& new_visibility)>;

using OnNewEventCallback = std::function<void(
    const pcp::events::EventPtr& event,
    const pcp::types::StateMap<pcp::events::EventPtr>& state_events)>;

using CheckCanShutdownRoomCallback = std::function<bool(
    const std::optional<std::string>& user_id, const std::string& room_id)>;

using CheckCanDeactivateUserCallback =
    std::function<bool(const std::string& user_id, bool by_admin)>;

using OnProfileUpdateCallback = std::function<void(
    const std::string& user_id,
    const pcp::storage::ProfileInfo& new_profile,
    bool by_admin,
    bool deactivation)>;

using OnUserDeactivationStatusChangedCallback = std::function<void(
    const std::string& user_id, bool deactivated, bool by_admin)>;

using OnThreepidBindCallback = std::function<void(
    const std::string& user_id,
    const std::string& medium,
    const std::string& address)>;

using OnAddUserThirdPartyIdentifierCallback = std::function<void(
    const std::string& user_id,
    const std::string& medium,
    const std::string& address)>;

using OnRemoveUserThirdPartyIdentifierCallback = std::function<void(
    const std::string& user_id,
    const std::string& medium,
    const std::string& address)>;

// Конфигурация регистрации колбэков сторонних правил событий.
struct ThirdPartyEventRulesCallbacksConfig {
  std::optional<CheckEventAllowedCallback> check_event_allowed;
  std::optional<OnCreateRoomCallback> on_create_room;
  std::optional<CheckThreepidCanBeInvitedCallback> check_threepid_can_be_invited;
  std::optional<CheckVisibilityCanBeModifiedCallback>
      check_visibility_can_be_modified;
  std::optional<OnNewEventCallback> on_new_event;
  std::optional<CheckCanShutdownRoomCallback> check_can_shutdown_room;
  std::optional<CheckCanDeactivateUserCallback> check_can_deactivate_user;
  std::optional<OnProfileUpdateCallback> on_profile_update;
  std::optional<OnUserDeactivationStatusChangedCallback>
      on_user_deactivation_status_changed;
  std::optional<OnThreepidBindCallback> on_threepid_bind;
  std::optional<OnAddUserThirdPartyIdentifierCallback>
      on_add_user_third_party_identifier;
  std::optional<OnRemoveUserThirdPartyIdentifierCallback>
      on_remove_user_third_party_identifier;
};

// Интерфейс устаревшего модуля third_party_event_rules (для адаптера совместимости).
class LegacyThirdPartyEventRulesInterface {
 public:
  virtual ~LegacyThirdPartyEventRulesInterface() = default;

  virtual std::optional<bool> check_event_allowed(
      const pcp::events::EventPtr& /*event*/,
      const pcp::types::StateMap<pcp::events::EventPtr>& /*state_events*/) {
    return std::nullopt;
  }
  virtual std::optional<bool> on_create_room(
      const pcp::types::Requester& /*requester*/,
      pcp::Json& /*config*/,
      bool /*is_requester_admin*/) {
    return std::nullopt;
  }
  virtual std::optional<bool> check_threepid_can_be_invited(
      const std::string& /*medium*/,
      const std::string& /*address*/,
      const pcp::types::StateMap<pcp::events::EventPtr>& /*state_events*/) {
    return std::nullopt;
  }
  virtual std::optional<bool> check_visibility_can_be_modified(
      const std::string& /*room_id*/,
      const pcp::types::StateMap<pcp::events::EventPtr>& /*state_events*/,
      const std::string& /*new_visibility*/) {
    return std::nullopt;
  }
};

// Реестр и диспетчер сторонних правил событий (реализует ThirdPartyEventRulesNotifierInterface).
class ThirdPartyEventRulesModuleApiCallbacks
    : public pcp::ThirdPartyEventRulesNotifierInterface {
 public:
  ThirdPartyEventRulesModuleApiCallbacks(
      std::shared_ptr<pcp::storage::main::DataStore> store,
      std::shared_ptr<pcp::storage::controllers::StorageControllers>
          storage_controllers);

  ~ThirdPartyEventRulesModuleApiCallbacks() override = default;

  // Регистрирует набор колбэков сторонних правил событий.
  void register_callbacks(ThirdPartyEventRulesCallbacksConfig config);

  // Регистрирует устаревший модуль third_party_event_rules с адаптерами совместимости.
  void load_legacy_third_party_rules(
      std::shared_ptr<LegacyThirdPartyEventRulesInterface> legacy_rules);

  // Проверяет, разрешено ли событие по сторонним правилам.
  // Возвращает (allowed, optional_replacement_event_dict).
  // При неожиданной ошибке колбэка выбрасывает ModuleFailedException.
  [[nodiscard]] std::pair<bool, std::optional<pcp::Json>> check_event_allowed(
      const pcp::events::EventPtr& event,
      const pcp::types::StateMap<std::string>& prev_state_ids) const;

  // Перегрузка с ленивым получением prev_state_ids (не запрашивает БД, если колбэков нет).
  [[nodiscard]] std::pair<bool, std::optional<pcp::Json>> check_event_allowed(
      const pcp::events::EventPtr& event,
      const std::function<pcp::types::StateMap<std::string>()>&
          get_prev_state_ids) const;

  // Вызывается при создании комнаты; может изменять config или выбросить SynapseError(403).
  void on_create_room(const pcp::types::Requester& requester,
                      pcp::Json& config,
                      bool is_requester_admin) const;

  // Проверяет, разрешено ли пригласить указанный 3PID в комнату.
  [[nodiscard]] bool check_threepid_can_be_invited(
      const std::string& medium,
      const std::string& address,
      const std::string& room_id) const;

  // Проверяет, разрешено ли изменить видимость комнаты в каталоге.
  [[nodiscard]] bool check_visibility_can_be_modified(
      const std::string& room_id, const std::string& new_visibility) const;

  // Уведомляет модули о новом сохранённом событии (переопределение Notifier).
  void on_new_event(const std::string& event_id) override;

  // Проверяет, разрешено ли закрытие (shutdown) комнаты.
  [[nodiscard]] bool check_can_shutdown_room(
      const std::optional<std::string>& user_id,
      const std::string& room_id) const;

  // Проверяет, разрешена ли деактивация учётной записи пользователя.
  [[nodiscard]] bool check_can_deactivate_user(
      const std::string& user_id, bool by_admin) const;

  // Уведомляет модули об обновлении профиля пользователя.
  void on_profile_update(const std::string& user_id,
                         const pcp::storage::ProfileInfo& new_profile,
                         bool by_admin,
                         bool deactivation) const;

  // Уведомляет модули об изменении статуса деактивации пользователя.
  void on_user_deactivation_status_changed(const std::string& user_id,
                                           bool deactivated,
                                           bool by_admin) const;

  // Уведомляет модули о привязке 3PID пользователя.
  void on_threepid_bind(const std::string& user_id,
                        const std::string& medium,
                        const std::string& address) const;

  // Уведомляет модули о добавлении 3PID к учётной записи пользователя.
  void on_add_user_third_party_identifier(const std::string& user_id,
                                          const std::string& medium,
                                          const std::string& address) const;

  // Уведомляет модули об удалении 3PID из учётной записи пользователя.
  void on_remove_user_third_party_identifier(const std::string& user_id,
                                             const std::string& medium,
                                             const std::string& address) const;

  // Предикаты наличия зарегистрированных колбэков.
  [[nodiscard]] bool has_check_event_allowed_callbacks() const;
  [[nodiscard]] bool has_on_new_event_callbacks() const;

 private:
  [[nodiscard]] pcp::types::StateMap<pcp::events::EventPtr>
  load_state_events_from_ids(
      const pcp::types::StateMap<std::string>& state_ids) const;

  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;

  mutable std::mutex mutex_;
  std::vector<CheckEventAllowedCallback> check_event_allowed_callbacks_;
  std::vector<OnCreateRoomCallback> on_create_room_callbacks_;
  std::vector<CheckThreepidCanBeInvitedCallback>
      check_threepid_can_be_invited_callbacks_;
  std::vector<CheckVisibilityCanBeModifiedCallback>
      check_visibility_can_be_modified_callbacks_;
  std::vector<OnNewEventCallback> on_new_event_callbacks_;
  std::vector<CheckCanShutdownRoomCallback> check_can_shutdown_room_callbacks_;
  std::vector<CheckCanDeactivateUserCallback>
      check_can_deactivate_user_callbacks_;
  std::vector<OnProfileUpdateCallback> on_profile_update_callbacks_;
  std::vector<OnUserDeactivationStatusChangedCallback>
      on_user_deactivation_status_changed_callbacks_;
  std::vector<OnThreepidBindCallback> on_threepid_bind_callbacks_;
  std::vector<OnAddUserThirdPartyIdentifierCallback>
      on_add_user_third_party_identifier_callbacks_;
  std::vector<OnRemoveUserThirdPartyIdentifierCallback>
      on_remove_user_third_party_identifier_callbacks_;
};

// Псевдоним с именем из задания.
using ThirdPartyEventRulesApi = ThirdPartyEventRulesModuleApiCallbacks;

// ============================================================================
// Часть 5: AccountValidityModuleApiCallbacks / AccountValidityCallbacks
// (перевод synapse/module_api/callbacks/account_validity_callbacks.py)
// ============================================================================

using IsUserExpiredCallback =
    std::function<std::optional<bool>(const std::string& user_id)>;
using OnUserRegistrationCallback =
    std::function<void(const std::string& user_id)>;
using OnUserLoginCallback = std::function<void(
    const std::string& user_id,
    const std::optional<std::string>& auth_provider_type,
    const std::optional<std::string>& auth_provider_id)>;
using OnLegacySendMailCallback =
    std::function<void(const std::string& user_id)>;
// Возвращает (valid, token_already_used, new_expiration_ts).
using OnLegacyRenewCallback = std::function<std::tuple<bool, bool, std::int64_t>(
    const std::string& renewal_token)>;
using OnLegacyAdminRequestCallback =
    std::function<pcp::Json(pcp::http::SynapseRequest& request)>;

struct AccountValidityCallbacksConfig {
  std::optional<IsUserExpiredCallback> is_user_expired;
  std::optional<OnUserRegistrationCallback> on_user_registration;
  std::optional<OnUserLoginCallback> on_user_login;
  std::optional<OnLegacySendMailCallback> on_legacy_send_mail;
  std::optional<OnLegacyRenewCallback> on_legacy_renew;
  std::optional<OnLegacyAdminRequestCallback> on_legacy_admin_request;
};

class AccountValidityModuleApiCallbacks {
 public:
  AccountValidityModuleApiCallbacks() = default;

  // Регистрирует колбэки срока действия учётных записей.
  // Повторная регистрация on_legacy_send_mail / on_legacy_renew / on_legacy_admin_request
  // выбрасывает std::runtime_error (как в upstream Synapse).
  void register_callbacks(AccountValidityCallbacksConfig config);

  // Опрашивает зарегистрированные модули, истекла ли учётная запись user_id.
  // Возвращает первое не-nullopt значение либо std::nullopt.
  [[nodiscard]] std::optional<bool> is_user_expired(
      const std::string& user_id) const;

  void on_user_registration(const std::string& user_id) const;

  void on_user_login(
      const std::string& user_id,
      const std::optional<std::string>& auth_provider_type = std::nullopt,
      const std::optional<std::string>& auth_provider_id = std::nullopt) const;

  [[nodiscard]] std::vector<IsUserExpiredCallback>
  is_user_expired_callbacks() const;
  [[nodiscard]] std::vector<OnUserRegistrationCallback>
  on_user_registration_callbacks() const;
  [[nodiscard]] std::vector<OnUserLoginCallback> on_user_login_callbacks() const;

  [[nodiscard]] OnLegacySendMailCallback on_legacy_send_mail() const;
  [[nodiscard]] OnLegacyRenewCallback on_legacy_renew() const;
  [[nodiscard]] OnLegacyAdminRequestCallback on_legacy_admin_request() const;

 private:
  mutable std::mutex mutex_;
  std::vector<IsUserExpiredCallback> is_user_expired_callbacks_;
  std::vector<OnUserRegistrationCallback> on_user_registration_callbacks_;
  std::vector<OnUserLoginCallback> on_user_login_callbacks_;

  OnLegacySendMailCallback on_legacy_send_mail_;
  OnLegacyRenewCallback on_legacy_renew_;
  OnLegacyAdminRequestCallback on_legacy_admin_request_;
};

using AccountValidityCallbacks = AccountValidityModuleApiCallbacks;

// ============================================================================
// Часть 6: FederationModuleApiCallbacks / FederationCallbacks
// (перевод synapse/module_api/callbacks/federation.py)
// ============================================================================

// Способ доставки события по федерации (FederatedEventDeliveryMethod).
enum class FederatedEventDeliveryMethod : std::uint8_t {
  SEND,
  BACKFILL,
  GET_MISSING_EVENTS,
  EVENT,
  EVENT_AUTH,
  STATE,
  SEND_JOIN,
};

[[nodiscard]] std::string_view to_string(
    FederatedEventDeliveryMethod method) noexcept;

// Событие уведомления о доставке федеративных событий от удалённого сервера.
struct FederationEventDeliveryEvent {
  std::string server_name;
  std::vector<pcp::events::EventPtr> events;
  FederatedEventDeliveryMethod method = FederatedEventDeliveryMethod::SEND;
};

using OnEventDeliveredOverFederationCallback =
    std::function<void(const FederationEventDeliveryEvent&)>;

struct FederationCallbacksConfig {
  std::optional<OnEventDeliveredOverFederationCallback>
      on_event_delivered_over_federation;
};

class FederationModuleApiCallbacks {
 public:
  FederationModuleApiCallbacks() = default;

  // Возвращает true, если хотя бы один модуль подписан на события федерации.
  [[nodiscard]] bool interested_in_events_delivered_over_federation() const;

  void register_callbacks(FederationCallbacksConfig config);

  // Уведомляет подписчиков о пакете событий, полученных от server_name методом method.
  // Пустой список событий или отсутствие подписчиков — безопасный no-op.
  void notify_on_event_delivered_over_federation(
      const std::string& server_name,
      const std::vector<pcp::events::EventPtr>& events,
      FederatedEventDeliveryMethod method) const;

 private:
  mutable std::mutex mutex_;
  std::vector<OnEventDeliveredOverFederationCallback>
      on_event_delivered_over_federation_callbacks_;
};

using FederationCallbacks = FederationModuleApiCallbacks;

// ============================================================================
// Часть 7: MediaRepositoryModuleApiCallbacks / MediaRepositoryCallbacks
// (перевод synapse/module_api/callbacks/media_repository_callbacks.py)
// ============================================================================

using pcp::config::MediaUploadLimit;

using GetMediaConfigForUserCallback =
    std::function<std::optional<pcp::Json>(const std::string& user_id)>;
using IsUserAllowedToUploadMediaOfSizeCallback =
    std::function<bool(const std::string& user_id, std::int64_t size)>;
using GetMediaUploadLimitsForUserCallback =
    std::function<std::optional<std::vector<MediaUploadLimit>>(
        const std::string& user_id)>;
using OnMediaUploadLimitExceededCallback = std::function<void(
    const std::string& user_id,
    MediaUploadLimit limit,
    std::int64_t sent_bytes,
    std::int64_t attempted_bytes)>;

struct MediaRepositoryCallbacksConfig {
  std::optional<NamedCallback<GetMediaConfigForUserCallback>>
      get_media_config_for_user;
  std::optional<NamedCallback<IsUserAllowedToUploadMediaOfSizeCallback>>
      is_user_allowed_to_upload_media_of_size;
  std::optional<NamedCallback<GetMediaUploadLimitsForUserCallback>>
      get_media_upload_limits_for_user;
  std::optional<NamedCallback<OnMediaUploadLimitExceededCallback>>
      on_media_upload_limit_exceeded;
};

class MediaRepositoryModuleApiCallbacks {
 public:
  MediaRepositoryModuleApiCallbacks(std::string server_name,
                                    pcp::util::Clock* clock = nullptr);

  void register_callbacks(MediaRepositoryCallbacksConfig config);

  // Возвращает переопределение /_matrix/media/v3/config для пользователя (первое непустое).
  [[nodiscard]] std::optional<pcp::Json> get_media_config_for_user(
      const std::string& user_id) const;

  // Проверяет, разрешено ли пользователю загружать медиафайл указанного размера.
  [[nodiscard]] bool is_user_allowed_to_upload_media_of_size(
      const std::string& user_id, std::int64_t size) const;

  // Возвращает переопределение лимитов загрузок медиа (отсортированное по убыванию time_period_ms).
  // Пустой вектор в optional означает «лимиты отключены», std::nullopt — использовать конфиг сервера.
  [[nodiscard]] std::optional<std::vector<MediaUploadLimit>>
  get_media_upload_limits_for_user(const std::string& user_id) const;

  // Уведомляет все подписанные модули о превышении лимита загрузок медиафайлов.
  void on_media_upload_limit_exceeded(const std::string& user_id,
                                      const MediaUploadLimit& limit,
                                      std::int64_t sent_bytes,
                                      std::int64_t attempted_bytes) const;

 private:
  std::string server_name_;
  pcp::util::Clock* clock_ = nullptr;

  mutable std::mutex mutex_;
  std::vector<NamedCallback<GetMediaConfigForUserCallback>>
      get_media_config_for_user_callbacks_;
  std::vector<NamedCallback<IsUserAllowedToUploadMediaOfSizeCallback>>
      is_user_allowed_to_upload_media_of_size_callbacks_;
  std::vector<NamedCallback<GetMediaUploadLimitsForUserCallback>>
      get_media_upload_limits_for_user_callbacks_;
  std::vector<NamedCallback<OnMediaUploadLimitExceededCallback>>
      on_media_upload_limit_exceeded_callbacks_;
};

using MediaRepositoryCallbacks = MediaRepositoryModuleApiCallbacks;

// ============================================================================
// Часть 8: RatelimitModuleApiCallbacks / RatelimitCallbacks
// (перевод synapse/module_api/callbacks/ratelimit_callbacks.py)
// ============================================================================

// Переопределение параметров rate-limiter от модуля (per_second, burst_count).
struct RatelimitOverride {
  double per_second = 0.0;
  std::int64_t burst_count = 0;

  [[nodiscard]] bool operator==(const RatelimitOverride&) const = default;
};

using GetRatelimitOverrideForUserCallback =
    std::function<std::optional<RatelimitOverride>(
        const std::string& user_id, const std::string& limiter_name)>;

struct RatelimitCallbacksConfig {
  std::optional<NamedCallback<GetRatelimitOverrideForUserCallback>>
      get_ratelimit_override_for_user;
};

// Реестр колбэков переопределения rate-limiting (наследует pcp::api::RatelimitModuleCallbacks
// для прямой интеграции с pcp::api::Ratelimiter).
class RatelimitModuleApiCallbacks : public pcp::api::RatelimitModuleCallbacks {
 public:
  RatelimitModuleApiCallbacks(std::string server_name,
                              pcp::util::Clock* clock = nullptr);

  ~RatelimitModuleApiCallbacks() override = default;

  void register_callbacks(RatelimitCallbacksConfig config);

  // Возвращает первое переопределение лимита от зарегистрированных модулей.
  [[nodiscard]] std::optional<RatelimitOverride>
  get_ratelimit_override_for_user_raw(
      const std::string& user_id, const std::string& limiter_name) const;

  // Реализация pcp::api::RatelimitModuleCallbacks для Ratelimiter.
  [[nodiscard]] std::optional<pcp::api::RatelimitSettings>
  get_ratelimit_override_for_user(const std::string& user_id,
                                  const std::string& limiter_name) override;

 private:
  std::string server_name_;
  pcp::util::Clock* clock_ = nullptr;

  mutable std::mutex mutex_;
  std::vector<NamedCallback<GetRatelimitOverrideForUserCallback>>
      get_ratelimit_override_for_user_callbacks_;
};

using RatelimitCallbacks = RatelimitModuleApiCallbacks;

// ============================================================================
// Часть 9: ModuleApiCallbacks / ModuleApiCallbacksRegistry
// (перевод synapse/module_api/callbacks/__init__.py)
// ============================================================================

class ModuleApiCallbacks {
 public:
  ModuleApiCallbacks(
      std::string server_name,
      pcp::util::Clock* clock,
      std::shared_ptr<pcp::storage::main::DataStore> store,
      std::shared_ptr<pcp::storage::controllers::StorageControllers>
          storage_controllers);

  AccountValidityModuleApiCallbacks account_validity;
  FederationModuleApiCallbacks federation;
  MediaRepositoryModuleApiCallbacks media_repository;
  RatelimitModuleApiCallbacks ratelimit;
  SpamCheckerModuleApiCallbacks spam_checker;
  ThirdPartyEventRulesModuleApiCallbacks third_party_event_rules;
};

using ModuleApiCallbacksRegistry = ModuleApiCallbacks;

// ============================================================================
// Часть 10: Валидатор действий push-правил, PublicRoomListManager и AccountDataManager
// (перевод PublicRoomListManager и AccountDataManager из synapse/module_api/__init__.py)
// ============================================================================

// Проверяет корректность списка действий push-правила по спецификации Matrix.
// Допустимые действия: "notify", "dont_notify", "coalesce", либо объект
// {"set_tweak": "<str>", ["value": ...]}. При нарушении бросает InvalidRuleException.
void check_push_rule_actions(const pcp::Json& actions);

// Управление публикацией комнат в каталоге публичных комнат (PublicRoomListManager).
class PublicRoomListManager {
 public:
  explicit PublicRoomListManager(
      std::shared_ptr<pcp::storage::main::DataStore> store);

  // Возвращает true, если комната существует и помечена как публичная.
  [[nodiscard]] bool room_is_in_public_room_list(
      const std::string& room_id) const;

  void add_room_to_public_room_list(const std::string& room_id) const;
  void remove_room_from_public_room_list(const std::string& room_id) const;

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// Интерфейс обработчика account_data для уведомления потоков /sync и репликации.
using AddGlobalAccountDataFn = std::function<void(
    const std::string& user_id,
    const std::string& data_type,
    const pcp::Json& new_data)>;

// Безопасный доступ к глобальным данным аккаунта локальных пользователей (AccountDataManager).
class AccountDataManager {
 public:
  AccountDataManager(std::string server_name,
                     std::shared_ptr<pcp::storage::main::DataStore> store,
                     AddGlobalAccountDataFn add_account_data_fn = {},
                     std::shared_ptr<pcp::Notifier> notifier = nullptr);

  // Читает глобальные данные аккаунта локального пользователя (возвращает глубокую копию).
  // Выбрасывает std::invalid_argument, если user_id не принадлежит локальному серверу.
  [[nodiscard]] std::optional<pcp::Json> get_global(
      const std::string& user_id, const std::string& data_type) const;

  // Сохраняет глобальные данные аккаунта локального пользователя.
  // Выбрасывает std::invalid_argument, если user_id удалённый, пользователь не найден,
  // или new_data не является JSON-объектом.
  void put_global(const std::string& user_id,
                  const std::string& data_type,
                  const pcp::Json& new_data) const;

 private:
  void assert_is_local_user(const std::string& user_id) const;

  std::string server_name_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  AddGlobalAccountDataFn add_account_data_fn_;
  std::shared_ptr<pcp::Notifier> notifier_;
};

// ============================================================================
// Часть 11: Интерфейсы регистрации дополнительных колбэков и runtime-зависимостей ModuleApi
// ============================================================================

// Колбэки маршрутизатора присутствия (PresenceRouterCallbacks).
struct PresenceRouterCallbacksConfig {
  // (state, interested_users) -> map<user_id, set<UserPresenceState>> | PRESENCE_ALL_USERS
  std::function<std::variant<
      std::string,
      std::map<std::string, std::vector<pcp::api::UserPresenceState>>>(
      const pcp::api::UserPresenceState& state,
      const std::set<std::string>& interested_users)>
      get_users_for_states;
  std::function<std::set<std::string>(const std::string& user_id)>
      get_interested_users;
};

// Колбэки провайдера парольной аутентификации (PasswordAuthProviderCallbacks).
struct PasswordAuthProviderCallbacksConfig {
  // Карта login_type -> callback(username, login_type, login_dict) -> optional<(user_id, on_logged_in)>
  std::map<
      std::string,
      std::function<std::optional<std::pair<std::string, std::function<void()>>>(
          const std::string& username,
          const std::string& login_type,
          const pcp::Json& login_dict)>>
      auth_checkers;
  std::function<std::optional<std::string>(
      const std::string& medium, const std::string& address)>
      on_3pid_bind;
  std::function<std::optional<std::string>(
      const std::string& medium, const std::string& address)>
      check_3pid_auth;
  std::function<void(const std::string& user_id, const std::string& password)>
      on_logged_out;
};

// Колбэки контроллера фоновых обновлений БД (BackgroundUpdateControllerCallbacks).
struct BackgroundUpdateControllerCallbacksConfig {
  pcp::storage::OnUpdateCallback on_update;
  pcp::storage::DefaultBatchSizeCallback default_batch_size;
  pcp::storage::MinBatchSizeCallback min_batch_size;
};

// Результат регистрации пользователя и устройства (ModuleApi::register_user_and_device).
struct RegisterUserAndDeviceResult {
  std::string user_id;
  std::string access_token;
  std::optional<std::int64_t> access_token_expiration_ms;
  std::optional<std::string> refresh_token;
};

// Результат регистрации устройства (ModuleApi::register_device).
struct RegisterDeviceResult {
  std::string device_id;
  std::string access_token;
  std::optional<std::int64_t> access_token_expiration_ms;
  std::optional<std::string> refresh_token;
};

// Хуки внешних обработчиков HomeServer для полной функциональности ModuleApi.
struct ModuleApiHandlerHooks {
  // Регистрация веб-ресурса по пути path (/_synapse/client/... и т.п.).
  std::function<void(const std::string& path,
                     std::shared_ptr<pcp::http::RestServlet> resource)>
      register_web_resource;

  // Регистрация колбэков маршрутизатора присутствия и парольной аутентификации.
  std::function<void(const PresenceRouterCallbacksConfig&)>
      register_presence_router_callbacks;
  std::function<void(const PasswordAuthProviderCallbacksConfig&)>
      register_password_auth_provider_callbacks;

  // Пользователи, регистрация, аутентификация, устройства и SSO.
  std::function<std::optional<std::string>(const std::string& user_id)>
      check_user_exists;
  std::function<RegisterUserAndDeviceResult(
      const std::string& localpart,
      const std::optional<std::string>& displayname,
      const std::vector<pcp::Json>& emails,
      const std::optional<std::string>& password_hash,
      const std::optional<std::string>& user_type,
      bool admin,
      bool approved)>
      register_user_and_device;
  std::function<std::string(
      const std::string& localpart,
      const std::optional<std::string>& displayname,
      const std::vector<pcp::Json>& emails,
      const std::optional<std::string>& password_hash,
      const std::optional<std::string>& user_type,
      bool admin,
      bool approved,
      const std::optional<std::string>& default_display_name,
      bool inhibit_user_in_use_error)>
      register_user;
  std::function<RegisterDeviceResult(
      const std::string& user_id,
      const std::optional<std::string>& device_id,
      const std::optional<std::string>& initial_display_name,
      bool is_guest,
      bool should_issue_refresh_token)>
      register_device;
  std::function<std::string(
      const std::string& user_id,
      const std::optional<std::string>& auth_provider_id,
      const std::optional<std::string>& auth_provider_session_id,
      std::optional<std::int64_t> duration_ms)>
      create_login_token;
  std::function<void(const std::string& user_id,
                     const std::vector<std::string>& device_ids)>
      delete_devices;
  std::function<void(const std::string& access_token)> delete_access_token;
  std::function<void(
      const std::string& registered_user_id,
      const std::string& auth_provider_id,
      pcp::http::SynapseRequest& request,
      const std::string& client_redirect_url,
      bool new_user,
      const std::optional<std::string>& auth_provider_session_id)>
      complete_sso_login_async;
  std::function<void(const std::string& localpart)> check_username;
  std::function<void(const std::string& user_id,
                     const std::string& medium,
                     const std::string& address,
                     const std::string& id_server)>
      store_remote_3pid_association;

  // Профили.
  std::function<pcp::storage::ProfileInfo(const pcp::types::UserID& user)>
      get_profile_for_user;
  std::function<void(const pcp::types::UserID& target_user,
                     const std::optional<std::string>& new_displayname,
                     bool by_admin,
                     bool deactivation)>
      set_displayname;

  // Комнаты, события, членство, каталог и удаление комнат.
  std::function<std::pair<std::string, std::int64_t>(
      const pcp::types::Requester& requester,
      const pcp::types::UserID& target,
      const std::string& room_id,
      const std::string& action,
      const std::optional<std::string>& txn_id,
      const std::optional<std::vector<std::string>>& remote_room_hosts,
      const std::optional<pcp::Json>& content,
      const std::optional<pcp::Json>& third_party_signed,
      bool ratelimit,
      bool require_consent)>
      update_membership;
  std::function<std::pair<pcp::events::EventPtr, std::int64_t>(
      const pcp::types::Requester& requester,
      const pcp::Json& event_dict,
      const std::optional<std::string>& txn_id,
      bool ratelimit,
      bool ignore_shadow_ban)>
      create_and_send_nonmember_event;
  std::function<std::pair<pcp::types::RoomID, std::vector<std::string>>(
      const pcp::types::RoomAlias& room_alias)>
      lookup_room_alias;
  std::function<std::pair<std::string, std::optional<std::string>>(
      const pcp::types::Requester& requester,
      const pcp::Json& config,
      bool ratelimit)>
      create_room;
  std::function<void(
      const std::string& room_id,
      const std::optional<std::string>& new_room_user_id,
      const std::optional<std::string>& new_room_name,
      const std::optional<std::string>& message,
      const std::optional<pcp::types::Requester>& requester,
      bool block,
      bool purge,
      bool force_purge)>
      shutdown_room;

  // Присутствие (presence).
  std::function<void(const std::set<std::string>& local_users,
                     const std::set<std::string>& remote_hosts)>
      send_local_online_presence_to;
  std::function<void(
      const std::map<std::string, pcp::api::UserPresenceState>& states)>
      set_presence_for_users;

  // Push-уведомления, push-правила, account_data и инвалидация кэшей.
  std::function<void(const std::string& user_id,
                     const std::string& app_id,
                     const std::string& pushkey,
                     const pcp::Json& content,
                     const pcp::Json& tweaks)>
      send_http_push_notification;
  std::function<void(const std::string& user_id,
                     const std::string& scope,
                     const std::string& kind,
                     const std::string& rule_id,
                     const pcp::Json& actions)>
      set_push_rule_action;
  AddGlobalAccountDataFn add_global_account_data;
  std::function<void(const std::string& cache_name,
                     const std::vector<pcp::storage::SqlValue>& keys)>
      send_cache_invalidation;
};

// Все зависимости среды выполнения для конструирования ModuleApi.
struct ModuleApiRuntime {
  const pcp::config::HomeServerConfig* config = nullptr;
  pcp::util::Clock* clock = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers;
  std::shared_ptr<pcp::api::BaseAuth> auth;
  std::shared_ptr<pcp::http::SimpleHttpClient> http_client;
  std::shared_ptr<pcp::events::EventClientSerializer> event_serializer;
  std::shared_ptr<pcp::push::SendEmailHandler> send_email_handler;
  std::shared_ptr<pcp::push::PusherPool> pusher_pool;
  std::shared_ptr<pcp::push::PushHttpClient> push_http_client;
  std::shared_ptr<pcp::Notifier> notifier;
  std::shared_ptr<ModuleApiCallbacks> callbacks;
  // Все планировщики фоновых обновлений (main, state и т.д.).
  std::vector<std::shared_ptr<pcp::storage::BackgroundUpdater>>
      background_updaters;
  ModuleApiHandlerHooks hooks;
};

// ============================================================================
// Часть 12: ModuleApi (перевод synapse/module_api/__init__.py)
// ============================================================================

class ModuleApi {
 public:
  explicit ModuleApi(ModuleApiRuntime runtime);

  ModuleApi(const ModuleApi&) = delete;
  ModuleApi& operator=(const ModuleApi&) = delete;

  // --- Свойства и вспомогательные менеджеры ---

  [[nodiscard]] const std::shared_ptr<pcp::http::SimpleHttpClient>&
  http_client() const noexcept {
    return http_client_;
  }
  [[nodiscard]] const PublicRoomListManager& public_room_list_manager()
      const noexcept {
    return public_room_list_manager_;
  }
  [[nodiscard]] const AccountDataManager& account_data_manager() const noexcept {
    return account_data_manager_;
  }
  [[nodiscard]] const std::string& public_baseurl() const noexcept;
  [[nodiscard]] const std::string& email_app_name() const noexcept;
  [[nodiscard]] const std::string& server_name() const noexcept {
    return server_name_;
  }
  [[nodiscard]] const std::optional<std::string>& worker_name() const noexcept;
  [[nodiscard]] const std::optional<std::string>& worker_app() const noexcept;
  [[nodiscard]] const std::optional<std::string>& custom_template_dir()
      const noexcept;
  [[nodiscard]] const std::shared_ptr<ModuleApiCallbacks>& callbacks()
      const noexcept {
    return callbacks_;
  }

  // --- Регистрация колбэков модулей и веб-ресурсов ---

  void register_spam_checker_callbacks(SpamCheckerCallbacksConfig config);
  void register_third_party_rules_callbacks(
      ThirdPartyEventRulesCallbacksConfig config);
  void register_account_validity_callbacks(
      AccountValidityCallbacksConfig config);
  void register_presence_router_callbacks(
      const PresenceRouterCallbacksConfig& config);
  void register_password_auth_provider_callbacks(
      const PasswordAuthProviderCallbacksConfig& config);
  void register_background_update_controller_callbacks(
      const BackgroundUpdateControllerCallbacksConfig& config);
  void register_media_repository_callbacks(
      MediaRepositoryCallbacksConfig config);
  void register_ratelimit_callbacks(RatelimitCallbacksConfig config);
  void register_federation_callbacks(FederationCallbacksConfig config);
  void register_add_extra_fields_to_unsigned_client_event_callbacks(
      pcp::events::AddExtraFieldsToUnsignedClientEventCallback callback);
  void register_web_resource(const std::string& path,
                             std::shared_ptr<pcp::http::RestServlet> resource);

  // --- Пользователи, аутентификация, регистрация, устройства и SSO ---

  [[nodiscard]] std::optional<pcp::types::UserInfo> get_userinfo_by_id(
      const std::string& user_id) const;

  [[nodiscard]] pcp::api::AuthRequester get_user_by_req(
      pcp::api::AuthHttpRequest& request,
      bool allow_guest = false,
      bool allow_expired = false) const;

  [[nodiscard]] bool is_user_admin(const std::string& user_id) const;
  void set_user_admin(const std::string& user_id, bool admin) const;

  [[nodiscard]] std::string get_qualified_user_id(
      std::string_view username) const;

  [[nodiscard]] pcp::storage::ProfileInfo get_profile_for_user(
      const std::string& localpart) const;

  [[nodiscard]] std::vector<pcp::Json> get_threepids_for_user(
      const std::string& user_id) const;

  [[nodiscard]] std::optional<std::string> check_user_exists(
      const std::string& user_id) const;

  // Устаревший комбинированный метод регистрации пользователя и устройства
  // (в upstream Python называется `register`, что является ключевым словом в C++).
  [[nodiscard]] RegisterUserAndDeviceResult register_user_and_device(
      const std::string& localpart,
      const std::optional<std::string>& displayname = std::nullopt,
      const std::vector<pcp::Json>& emails = {},
      const std::optional<std::string>& password_hash = std::nullopt,
      const std::optional<std::string>& user_type = std::nullopt,
      bool admin = false,
      bool approved = true) const;

  // Регистрирует нового локального пользователя без создания устройства.
  [[nodiscard]] std::string register_user(
      const std::string& localpart,
      const std::optional<std::string>& displayname = std::nullopt,
      const std::vector<pcp::Json>& emails = {},
      const std::optional<std::string>& password_hash = std::nullopt,
      const std::optional<std::string>& user_type = std::nullopt,
      bool admin = false,
      bool approved = true,
      const std::optional<std::string>& default_display_name = std::nullopt,
      bool inhibit_user_in_use_error = false) const;

  // Создаёт новое устройство и токен доступа для существующего пользователя.
  [[nodiscard]] RegisterDeviceResult register_device(
      const std::string& user_id,
      const std::optional<std::string>& device_id = std::nullopt,
      const std::optional<std::string>& initial_display_name = std::nullopt,
      bool is_guest = false,
      bool should_issue_refresh_token = false) const;

  void record_user_external_id(const std::string& auth_provider,
                               const std::string& external_id,
                               const std::string& user_id) const;

  [[nodiscard]] std::string create_login_token(
      const std::string& user_id,
      const std::optional<std::string>& auth_provider_id = std::nullopt,
      const std::optional<std::string>& auth_provider_session_id = std::nullopt,
      std::optional<std::int64_t> duration_ms = std::nullopt) const;

  // Аннулирует токен доступа (и удаляет связанное устройство, если оно указано).
  void invalidate_access_token(const std::string& access_token) const;

  void complete_sso_login_async(
      const std::string& registered_user_id,
      const std::string& auth_provider_id,
      pcp::http::SynapseRequest& request,
      const std::string& client_redirect_url,
      bool new_user = false,
      const std::optional<std::string>& auth_provider_session_id =
          std::nullopt) const;

  void check_username(const std::string& localpart) const;

  void store_remote_3pid_association(const std::string& user_id,
                                     const std::string& medium,
                                     const std::string& address,
                                     const std::string& id_server) const;

  void set_displayname(const pcp::types::UserID& target_user,
                       const std::optional<std::string>& new_displayname,
                       bool by_admin = false,
                       std::optional<bool> deactivation = std::nullopt) const;

  // Проверяет, принадлежит ли идентификатор (MXID / алиас / DomainSpecificString) этому серверу.
  [[nodiscard]] bool is_mine(std::string_view id) const noexcept;
  [[nodiscard]] bool is_mine(
      const pcp::types::DomainSpecificString& id) const noexcept;

  // Возвращает историю IP и User-Agent локального пользователя (без access_token).
  // Для удалённого или невалидного MXID возвращает пустой вектор.
  [[nodiscard]] std::vector<UserIpAndAgent> get_user_ip_and_agents(
      const std::string& user_id, std::int64_t since_ts = 0) const;

  [[nodiscard]] std::vector<std::pair<std::string, std::string>>
  get_monthly_active_users_by_service(
      std::optional<std::int64_t> start_timestamp = std::nullopt,
      std::optional<std::int64_t> end_timestamp = std::nullopt) const;

  // --- Комнаты, события, состояние и членство ---

  // Возвращает события состояния комнаты, отфильтрованные по парам (event_type, state_key | nullopt).
  [[nodiscard]] std::vector<pcp::events::EventPtr> get_state_events_in_room(
      const std::string& room_id,
      const std::vector<pcp::types::StateFilter::TypeStateKeyPair>& types) const;

  // Возвращает карту текущего состояния комнаты (type, state_key) -> EventPtr.
  [[nodiscard]] pcp::types::StateMap<pcp::events::EventPtr> get_room_state(
      const std::string& room_id,
      const std::optional<
          std::vector<pcp::types::StateFilter::TypeStateKeyPair>>& event_filter =
          std::nullopt) const;

  // Обновляет членство target в комнате room_id от имени локального пользователя sender.
  [[nodiscard]] pcp::events::EventPtr update_room_membership(
      const std::string& sender,
      const std::string& target,
      const std::string& room_id,
      const std::string& new_membership,
      const std::optional<pcp::Json>& content = std::nullopt,
      const std::optional<std::vector<std::string>>& remote_room_hosts =
          std::nullopt,
      bool ratelimit = true,
      bool require_consent = true) const;

  // Создаёт и отправляет не-member событие в комнату от имени локального sender.
  [[nodiscard]] pcp::events::EventPtr create_and_send_event_into_room(
      const pcp::Json& event_dict) const;

  [[nodiscard]] std::optional<std::string> get_canonical_room_alias(
      const std::string& room_id) const;

  [[nodiscard]] std::pair<pcp::types::RoomID, std::vector<std::string>>
  lookup_room_alias(const pcp::types::RoomAlias& room_alias) const;

  [[nodiscard]] std::pair<std::string, std::optional<std::string>> create_room(
      const std::string& user_id,
      const pcp::Json& config,
      bool ratelimit = true) const;

  void delete_room(
      const std::string& room_id,
      const std::optional<std::string>& new_room_user_id = std::nullopt,
      const std::optional<std::string>& new_room_name = std::nullopt,
      const std::optional<std::string>& message = std::nullopt,
      const std::optional<pcp::types::Requester>& requester = std::nullopt,
      bool block = false,
      bool purge = true,
      bool force_purge = false) const;

  // --- Присутствие (presence) ---

  // Отправляет локальное online-присутствие указанным пользователям (только на presence writer).
  void send_local_online_presence_to(const std::set<std::string>& users) const;

  // Устанавливает состояния присутствия для указанных пользователей.
  void set_presence_for_users(
      const std::map<std::string, pcp::api::UserPresenceState>& states) const;

  // --- Push-уведомления, email, шаблоны и push-правила ---

  void send_http_push_notification(
      const std::string& user_id,
      const std::string& app_id,
      const std::string& pushkey,
      const pcp::Json& content,
      const pcp::Json& tweaks = pcp::Json::object()) const;

  void send_mail(
      const std::string& recipient,
      const std::string& subject,
      const std::string& html,
      const std::string& text,
      const std::map<std::string, std::string>& additional_headers = {}) const;

  [[nodiscard]] std::vector<pcp::config::LoadedTemplate> read_templates(
      const std::vector<std::string>& filenames,
      const std::optional<std::vector<std::string>>& custom_template_directories =
          std::nullopt) const;

  void set_push_rule_action(const std::string& user_id,
                            const std::string& scope,
                            const std::string& kind,
                            const std::string& rule_id,
                            const pcp::Json& actions) const;

  // --- База данных, кэши, фоновые задачи, таймеры и потоки ---

  template <typename Func>
    requires std::invocable<Func, pcp::storage::LoggingTransaction&>
  auto run_db_interaction(const std::string& desc, Func&& func) const
      -> std::invoke_result_t<Func, pcp::storage::LoggingTransaction&> {
    if (!store_) {
      throw std::runtime_error("DataStore is not configured in ModuleApi");
    }
    return store_->db_pool().run_interaction(desc, std::forward<Func>(func));
  }

  // Регистрирует кэш модуля для поддержки распределённой инвалидации через invalidate_cache().
  void register_cached_function(
      const std::string& cache_name,
      pcp::storage::CacheInvalidator invalidator) const;

  // Инвалидирует локальный кэш и рассылает инвалидацию остальным воркерам.
  void invalidate_cache(
      const std::string& cache_name,
      const std::vector<pcp::storage::SqlValue>& keys = {}) const;

  // Запускает периодическую фоновую задачу с интервалом msec миллисекунд.
  std::shared_ptr<pcp::util::LoopingCall> looping_background_call(
      std::function<void()> fn,
      std::int64_t msec,
      bool run_on_all_instances = false) const;

  // Возвращает true, если текущий инстанс отвечает за выполнение фоновых задач.
  [[nodiscard]] bool should_run_background_tasks() const noexcept;

  // Планирует однократный отложенный вызов через msec миллисекунд.
  std::shared_ptr<pcp::util::DelayedCall> delayed_background_call(
      std::function<void()> fn, std::int64_t msec) const;

  // Приостанавливает выполнение на указанное количество секунд (через Clock).
  void sleep(double seconds) const;

  // Выполняет fn в контексте фонового процесса (с метриками и OpenTracing).
  template <typename Func, typename... Args>
  auto run_as_background_process(const std::string& desc,
                                 Func&& fn,
                                 Args&&... args) const {
    return pcp::metrics::run_as_background_process(
        desc, server_name_, std::forward<Func>(fn), std::forward<Args>(args)...);
  }

  // Выполняет блокирующую функцию fn в отдельном рабочем потоке (аналог defer_to_thread).
  template <typename Func, typename... Args>
  auto defer_to_thread(Func&& fn, Args&&... args) const
      -> std::future<std::invoke_result_t<std::decay_t<Func>, std::decay_t<Args>...>> {
    auto bound = [f = std::forward<Func>(fn),
                  tup = std::make_tuple(std::forward<Args>(args)...)]() mutable {
      return std::apply(std::move(f), std::move(tup));
    };
    return std::async(std::launch::async, std::move(bound));
  }

  // Возвращает текущее серверное время в миллисекундах (через Clock).
  [[nodiscard]] std::int64_t get_current_time_msec() const;

 private:
  const pcp::config::HomeServerConfig* config_ = nullptr;
  pcp::util::Clock* clock_ = nullptr;
  std::string server_name_;

  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::http::SimpleHttpClient> http_client_;
  std::shared_ptr<pcp::events::EventClientSerializer> event_serializer_;
  std::shared_ptr<pcp::push::SendEmailHandler> send_email_handler_;
  std::shared_ptr<pcp::push::PusherPool> pusher_pool_;
  std::shared_ptr<pcp::push::PushHttpClient> push_http_client_;
  std::shared_ptr<pcp::Notifier> notifier_;
  std::shared_ptr<ModuleApiCallbacks> callbacks_;
  std::vector<std::shared_ptr<pcp::storage::BackgroundUpdater>>
      background_updaters_;
  ModuleApiHandlerHooks hooks_;

  PublicRoomListManager public_room_list_manager_;
  AccountDataManager account_data_manager_;

  // Сформированный адрес отправителя email (из config.email.email_notif_from).
  std::optional<std::string> from_addr_;

  mutable std::mutex cache_registry_mutex_;
  mutable std::unordered_map<std::string, pcp::storage::CacheInvalidator> module_caches_;
};

}  // namespace pcp::module_api
