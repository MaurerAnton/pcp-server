#include "pcp/module_api/module_api.hpp"

#include "pcp/config/push_email.hpp"
#include "pcp/storage/databases/main/account_data.hpp"
#include "pcp/storage/databases/main/appservice_ips_lock.hpp"
#include "pcp/storage/databases/main/directory.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/profile_filtering_tags.hpp"
#include "pcp/storage/databases/main/push_rule_pusher.hpp"
#include "pcp/storage/databases/main/registration.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/storage/databases/main/stats_mau_metrics.hpp"

#include <algorithm>
#include <cctype>
#include <limits>
#include <sstream>
#include <utility>

namespace pcp::module_api {

namespace {

std::shared_ptr<pcp::logging::Logger> module_api_logger() {
  return pcp::logging::get_logger("synapse.module_api");
}

std::shared_ptr<pcp::logging::Logger> spamchecker_logger() {
  return pcp::logging::get_logger("synapse.module_api.callbacks.spamchecker");
}

std::shared_ptr<pcp::logging::Logger> third_party_logger() {
  return pcp::logging::get_logger(
      "synapse.module_api.callbacks.third_party_event_rules");
}

std::shared_ptr<pcp::logging::Logger> federation_cb_logger() {
  return pcp::logging::get_logger("synapse.module_api.callbacks.federation");
}

std::shared_ptr<pcp::logging::Logger> media_cb_logger() {
  return pcp::logging::get_logger(
      "synapse.module_api.callbacks.media_repository");
}

// Опциональная RAII-обёртка над pcp::util::Measure (безопасна при clock == nullptr).
class ScopedOptionalMeasure {
 public:
  ScopedOptionalMeasure(pcp::util::Clock* clock,
                        std::string name,
                        std::string server_name) {
    if (clock != nullptr) {
      measure_.emplace(*clock, std::move(name), std::move(server_name), true);
    }
  }

 private:
  std::optional<pcp::util::Measure> measure_;
};

// Проверяет, что JSON-словарь дополнительных полей ошибки является объектом (или null).
[[nodiscard]] bool is_valid_error_dict(const pcp::Json& dict) noexcept {
  return dict.is_object();
}

// Извлекает имя колбэка для метрик (или подставляет fallback).
template <typename Fn>
[[nodiscard]] std::string effective_callback_name(
    const NamedCallback<Fn>& cb, std::string_view fallback) {
  return cb.name.empty() ? std::string(fallback) : cb.name;
}

}  // namespace

// ============================================================================
// Часть 2: Вспомогательные типы
// ============================================================================

std::string_view registration_behaviour_to_string(
    RegistrationBehaviour behaviour) noexcept {
  switch (behaviour) {
    case RegistrationBehaviour::ALLOW:
      return "allow";
    case RegistrationBehaviour::SHADOW_BAN:
      return "shadow_ban";
    case RegistrationBehaviour::DENY:
      return "deny";
  }
  return "allow";
}

std::optional<RegistrationBehaviour> registration_behaviour_from_string(
    std::string_view value) noexcept {
  if (value == "allow") {
    return RegistrationBehaviour::ALLOW;
  }
  if (value == "shadow_ban") {
    return RegistrationBehaviour::SHADOW_BAN;
  }
  if (value == "deny") {
    return RegistrationBehaviour::DENY;
  }
  return std::nullopt;
}

void to_json(pcp::Json& j, RegistrationBehaviour behaviour) {
  j = std::string(registration_behaviour_to_string(behaviour));
}

void from_json(const pcp::Json& j, RegistrationBehaviour& behaviour) {
  if (!j.is_string()) {
    throw std::invalid_argument("RegistrationBehaviour must be a string");
  }
  const auto parsed =
      registration_behaviour_from_string(j.get_ref<const std::string&>());
  if (!parsed.has_value()) {
    throw std::invalid_argument("Unknown RegistrationBehaviour: " +
                                j.get<std::string>());
  }
  behaviour = *parsed;
}

pcp::Json FileInfo::to_json() const {
  pcp::Json obj = pcp::Json::object();
  if (server_name.has_value()) {
    obj["server_name"] = *server_name;
  } else {
    obj["server_name"] = nullptr;
  }
  obj["file_id"] = file_id;
  obj["url_cache"] = url_cache;
  obj["thumbnail"] = thumbnail;
  if (thumbnail_width.has_value()) {
    obj["thumbnail_width"] = *thumbnail_width;
  }
  if (thumbnail_height.has_value()) {
    obj["thumbnail_height"] = *thumbnail_height;
  }
  if (thumbnail_type.has_value()) {
    obj["thumbnail_type"] = *thumbnail_type;
  }
  if (thumbnail_method.has_value()) {
    obj["thumbnail_method"] = *thumbnail_method;
  }
  if (upload_name.has_value()) {
    obj["upload_name"] = *upload_name;
  }
  if (content_type.has_value()) {
    obj["content_type"] = *content_type;
  }
  return obj;
}

ReadableFileWrapper::ReadableFileWrapper(ChunkProducer producer)
    : producer_(std::move(producer)) {}

ReadableFileWrapper ReadableFileWrapper::from_bytes(std::string data,
                                                    std::size_t chunk_size) {
  const std::size_t safe_chunk = chunk_size == 0 ? 65536 : chunk_size;
  auto shared_data = std::make_shared<std::string>(std::move(data));
  return ReadableFileWrapper(
      [shared_data = std::move(shared_data),
       safe_chunk](const ChunkConsumer& consumer) {
        if (!consumer) {
          return;
        }
        const std::string_view view(*shared_data);
        std::size_t offset = 0;
        while (offset < view.size()) {
          const std::size_t len = std::min(safe_chunk, view.size() - offset);
          consumer(view.substr(offset, len));
          offset += len;
        }
      });
}

void ReadableFileWrapper::write_chunks_to(const ChunkConsumer& consumer) const {
  if (producer_ && consumer) {
    producer_(consumer);
  }
}

std::string ReadableFileWrapper::read_all() const {
  std::string out;
  write_chunks_to([&out](std::string_view chunk) { out.append(chunk); });
  return out;
}

pcp::Json UserIpAndAgent::to_json() const {
  return pcp::Json{
      {"ip", ip},
      {"user_agent", user_agent},
      {"last_seen", last_seen},
  };
}

bool is_not_spam(const SpamCheckResult& result) noexcept {
  return std::holds_alternative<NotSpamTag>(result);
}

bool is_not_spam(const SpamCheckEventResult& result) noexcept {
  return std::holds_alternative<NotSpamTag>(result);
}

bool is_spam(const SpamCheckResult& result) noexcept {
  return !is_not_spam(result);
}

bool is_spam(const SpamCheckEventResult& result) noexcept {
  return !is_not_spam(result);
}

// ============================================================================
// Часть 3: SpamCheckerModuleApiCallbacks / SpamCheckerApi
// ============================================================================

SpamCheckerModuleApiCallbacks::SpamCheckerModuleApiCallbacks(
    std::string server_name, pcp::util::Clock* clock)
    : server_name_(std::move(server_name)), clock_(clock) {}

void SpamCheckerModuleApiCallbacks::register_callbacks(
    SpamCheckerCallbacksConfig config) {
  std::lock_guard<std::mutex> lock(mutex_);

  if (config.check_event_for_spam.has_value() && *config.check_event_for_spam) {
    check_event_for_spam_callbacks_.push_back(
        std::move(*config.check_event_for_spam));
  }
  if (config.should_drop_federated_event.has_value() &&
      *config.should_drop_federated_event) {
    should_drop_federated_event_callbacks_.push_back(
        std::move(*config.should_drop_federated_event));
  }
  if (config.user_may_join_room.has_value() && *config.user_may_join_room) {
    user_may_join_room_callbacks_.push_back(
        std::move(*config.user_may_join_room));
  }
  if (config.user_may_invite.has_value() && *config.user_may_invite) {
    user_may_invite_callbacks_.push_back(std::move(*config.user_may_invite));
  }
  if (config.federated_user_may_invite.has_value() &&
      *config.federated_user_may_invite) {
    federated_user_may_invite_callbacks_.push_back(
        std::move(*config.federated_user_may_invite));
  }
  if (config.user_may_send_3pid_invite.has_value() &&
      *config.user_may_send_3pid_invite) {
    user_may_send_3pid_invite_callbacks_.push_back(
        std::move(*config.user_may_send_3pid_invite));
  }
  if (config.user_may_create_room.has_value() && *config.user_may_create_room) {
    user_may_create_room_callbacks_.push_back(
        std::move(*config.user_may_create_room));
  }
  if (config.legacy_user_may_create_room.has_value() &&
      *config.legacy_user_may_create_room) {
    auto legacy = std::move(*config.legacy_user_may_create_room);
    std::string cb_name = legacy.name;
    auto fn = std::move(legacy.callback);
    user_may_create_room_callbacks_.emplace_back(
        std::move(cb_name),
        [fn = std::move(fn)](const std::string& userid,
                             const pcp::Json& /*room_config*/) {
          return fn(userid);
        });
  }
  if (config.user_may_send_state_event.has_value() &&
      *config.user_may_send_state_event) {
    user_may_send_state_event_callbacks_.push_back(
        std::move(*config.user_may_send_state_event));
  }
  if (config.user_may_create_room_alias.has_value() &&
      *config.user_may_create_room_alias) {
    user_may_create_room_alias_callbacks_.push_back(
        std::move(*config.user_may_create_room_alias));
  }
  if (config.user_may_publish_room.has_value() &&
      *config.user_may_publish_room) {
    user_may_publish_room_callbacks_.push_back(
        std::move(*config.user_may_publish_room));
  }
  if (config.check_username_for_spam.has_value() &&
      *config.check_username_for_spam) {
    check_username_for_spam_callbacks_.push_back(
        std::move(*config.check_username_for_spam));
  }
  if (config.legacy_check_username_for_spam.has_value() &&
      *config.legacy_check_username_for_spam) {
    auto legacy = std::move(*config.legacy_check_username_for_spam);
    std::string cb_name = legacy.name;
    auto fn = std::move(legacy.callback);
    check_username_for_spam_callbacks_.emplace_back(
        std::move(cb_name),
        [fn = std::move(fn)](const pcp::types::UserProfile& profile,
                             const std::string& /*requester_id*/) {
          return fn(profile);
        });
  }
  if (config.check_registration_for_spam.has_value() &&
      *config.check_registration_for_spam) {
    check_registration_for_spam_callbacks_.push_back(
        std::move(*config.check_registration_for_spam));
  }
  if (config.legacy_check_registration_for_spam.has_value() &&
      *config.legacy_check_registration_for_spam) {
    auto legacy = std::move(*config.legacy_check_registration_for_spam);
    std::string cb_name = legacy.name;
    auto fn = std::move(legacy.callback);
    check_registration_for_spam_callbacks_.emplace_back(
        std::move(cb_name),
        [fn = std::move(fn)](
            const std::optional<pcp::Json>& email_threepid,
            const std::optional<std::string>& username,
            const std::vector<std::pair<std::string, std::string>>& request_info,
            const std::optional<std::string>& /*auth_provider_id*/) {
          return fn(email_threepid, username, request_info);
        });
  }
  if (config.check_media_file_for_spam.has_value() &&
      *config.check_media_file_for_spam) {
    check_media_file_for_spam_callbacks_.push_back(
        std::move(*config.check_media_file_for_spam));
  }
  if (config.check_login_for_spam.has_value() && *config.check_login_for_spam) {
    check_login_for_spam_callbacks_.push_back(
        std::move(*config.check_login_for_spam));
  }
}

void SpamCheckerModuleApiCallbacks::load_legacy_spam_checker(
    std::shared_ptr<LegacySpamCheckerInterface> legacy_checker) {
  if (!legacy_checker) {
    return;
  }

  const std::string prefix = legacy_checker->name() + ".";
  SpamCheckerCallbacksConfig cfg;

  cfg.check_event_for_spam = NamedCallback<CheckEventForSpamCallback>(
      prefix + "check_event_for_spam",
      [legacy_checker](
          const pcp::events::EventPtr& event) -> CheckEventForSpamRawResult {
        auto res = legacy_checker->check_event_for_spam(event);
        if (!res.has_value()) {
          return NOT_SPAM_TAG;
        }
        return *res;
      });

  cfg.user_may_invite = NamedCallback<UserMayInviteCallback>(
      prefix + "user_may_invite",
      [legacy_checker](const std::string& inviter,
                       const std::string& invitee,
                       const std::string& room_id) -> UserMayRawResult {
        auto res = legacy_checker->user_may_invite(inviter, invitee, room_id);
        if (!res.has_value()) {
          return NOT_SPAM_TAG;
        }
        return *res;
      });

  cfg.user_may_create_room = NamedCallback<UserMayCreateRoomCallback>(
      prefix + "user_may_create_room",
      [legacy_checker](const std::string& userid,
                       const pcp::Json& /*room_config*/) -> UserMayRawResult {
        auto res = legacy_checker->user_may_create_room(userid);
        if (!res.has_value()) {
          return NOT_SPAM_TAG;
        }
        return *res;
      });

  cfg.user_may_create_room_alias =
      NamedCallback<UserMayCreateRoomAliasCallback>(
          prefix + "user_may_create_room_alias",
          [legacy_checker](
              const std::string& userid,
              const pcp::types::RoomAlias& alias) -> UserMayRawResult {
            auto res =
                legacy_checker->user_may_create_room_alias(userid, alias);
            if (!res.has_value()) {
              return NOT_SPAM_TAG;
            }
            return *res;
          });

  cfg.user_may_publish_room = NamedCallback<UserMayPublishRoomCallback>(
      prefix + "user_may_publish_room",
      [legacy_checker](const std::string& userid,
                       const std::string& room_id) -> UserMayRawResult {
        auto res = legacy_checker->user_may_publish_room(userid, room_id);
        if (!res.has_value()) {
          return NOT_SPAM_TAG;
        }
        return *res;
      });

  cfg.check_username_for_spam = NamedCallback<CheckUsernameForSpamCallback>(
      prefix + "check_username_for_spam",
      [legacy_checker](const pcp::types::UserProfile& profile,
                       const std::string& /*requester_id*/) -> bool {
        auto res = legacy_checker->check_username_for_spam(profile);
        return res.value_or(false);
      });

  cfg.check_registration_for_spam =
      NamedCallback<CheckRegistrationForSpamCallback>(
          prefix + "check_registration_for_spam",
          [legacy_checker](
              const std::optional<pcp::Json>& email_threepid,
              const std::optional<std::string>& username,
              const std::vector<std::pair<std::string, std::string>>&
                  request_info,
              const std::optional<std::string>& auth_provider_id)
              -> RegistrationBehaviour {
            auto res = legacy_checker->check_registration_for_spam(
                email_threepid, username, request_info, auth_provider_id);
            return res.value_or(RegistrationBehaviour::ALLOW);
          });

  cfg.check_media_file_for_spam = NamedCallback<CheckMediaFileForSpamCallback>(
      prefix + "check_media_file_for_spam",
      [legacy_checker](const ReadableFileWrapper& file,
                       const FileInfo& file_info)
          -> CheckMediaFileForSpamRawResult {
        auto res = legacy_checker->check_media_file_for_spam(file, file_info);
        if (!res.has_value()) {
          return NOT_SPAM_TAG;
        }
        return *res;
      });

  cfg.check_login_for_spam = NamedCallback<CheckLoginForSpamCallback>(
      prefix + "check_login_for_spam",
      [legacy_checker](
          const std::string& user_id,
          const std::optional<std::string>& device_id,
          const std::optional<std::string>& initial_display_name,
          const std::vector<std::pair<std::optional<std::string>, std::string>>&
              request_info,
          const std::optional<std::string>& auth_provider_id)
          -> UserMayRawResult {
        auto res = legacy_checker->check_login_for_spam(
            user_id, device_id, initial_display_name, request_info,
            auth_provider_id);
        if (!res.has_value()) {
          return NOT_SPAM_TAG;
        }
        return *res;
      });

  register_callbacks(std::move(cfg));
}

SpamCheckResult SpamCheckerModuleApiCallbacks::interpret_user_may_result(
    const UserMayRawResult& raw, std::string_view callback_name) {
  if (std::holds_alternative<NotSpamTag>(raw)) {
    return NOT_SPAM_TAG;
  }
  if (const auto* allowed = std::get_if<bool>(&raw)) {
    if (*allowed) {
      return NOT_SPAM_TAG;
    }
    return SpamErrorPair{ErrorCode::FORBIDDEN, pcp::Json::object()};
  }
  if (const auto* err = std::get_if<ErrorCode>(&raw)) {
    return SpamErrorPair{*err, pcp::Json::object()};
  }
  const auto& pair_val = std::get<SpamErrorPair>(raw);
  if (is_valid_error_dict(pair_val.second)) {
    return pair_val;
  }
  spamchecker_logger()->warning(
      "Spam checker callback '" + std::string(callback_name) +
      "' returned non-object error dict; falling back to FORBIDDEN");
  return SpamErrorPair{ErrorCode::FORBIDDEN, pcp::Json::object()};
}

SpamCheckResult SpamCheckerModuleApiCallbacks::interpret_strict_spam_result(
    const StrictSpamRawResult& raw, std::string_view callback_name) {
  if (std::holds_alternative<NotSpamTag>(raw)) {
    return NOT_SPAM_TAG;
  }
  if (const auto* err = std::get_if<ErrorCode>(&raw)) {
    return SpamErrorPair{*err, pcp::Json::object()};
  }
  const auto& pair_val = std::get<SpamErrorPair>(raw);
  if (is_valid_error_dict(pair_val.second)) {
    return pair_val;
  }
  spamchecker_logger()->warning(
      "Spam checker callback '" + std::string(callback_name) +
      "' returned invalid error dict; falling back to FORBIDDEN");
  return SpamErrorPair{ErrorCode::FORBIDDEN, pcp::Json::object()};
}

SpamCheckEventResult SpamCheckerModuleApiCallbacks::check_event_for_spam(
    const pcp::events::EventPtr& event) const {
  auto span = pcp::logging::start_active_span("check_event_for_spam");

  std::vector<NamedCallback<CheckEventForSpamCallback>> callbacks_snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks_snapshot = check_event_for_spam_callbacks_;
  }

  for (const auto& cb : callbacks_snapshot) {
    const std::string name =
        effective_callback_name(cb, "check_event_for_spam");
    CheckEventForSpamRawResult res = NOT_SPAM_TAG;
    {
      ScopedOptionalMeasure measure(clock_, name, server_name_);
      res = cb.callback(event);
    }

    if (std::holds_alternative<NotSpamTag>(res)) {
      continue;
    }
    if (const auto* is_spam_flag = std::get_if<bool>(&res)) {
      if (!*is_spam_flag) {
        continue;
      }
      return SpamErrorPair{ErrorCode::FORBIDDEN, pcp::Json::object()};
    }
    if (const auto* err = std::get_if<ErrorCode>(&res)) {
      return SpamErrorPair{*err, pcp::Json::object()};
    }
    if (const auto* pair_val = std::get_if<SpamErrorPair>(&res)) {
      if (is_valid_error_dict(pair_val->second)) {
        return *pair_val;
      }
      spamchecker_logger()->warning(
          "check_event_for_spam callback '" + name +
          "' returned non-object error dict; using default rejection message");
      return std::string(DEFAULT_SPAM_REJECTION_MESSAGE);
    }
    if (const auto* str_val = std::get_if<std::string>(&res)) {
      if (*str_val == NOT_SPAM) {
        continue;
      }
      return *str_val;
    }
  }

  return NOT_SPAM_TAG;
}

ShouldDropFederatedEventResult
SpamCheckerModuleApiCallbacks::should_drop_federated_event(
    const pcp::events::EventPtr& event) const {
  std::vector<NamedCallback<ShouldDropFederatedEventCallback>>
      callbacks_snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks_snapshot = should_drop_federated_event_callbacks_;
  }

  for (const auto& cb : callbacks_snapshot) {
    const std::string name =
        effective_callback_name(cb, "should_drop_federated_event");
    ShouldDropFederatedEventResult res = false;
    {
      ScopedOptionalMeasure measure(clock_, name, server_name_);
      res = cb.callback(event);
    }

    if (const auto* flag = std::get_if<bool>(&res)) {
      if (*flag) {
        return true;
      }
    } else if (const auto* reason = std::get_if<std::string>(&res)) {
      if (!reason->empty()) {
        return *reason;
      }
    }
  }

  return false;
}

SpamCheckResult SpamCheckerModuleApiCallbacks::user_may_join_room(
    const std::string& user_id,
    const std::string& room_id,
    bool is_invited) const {
  std::vector<NamedCallback<UserMayJoinRoomCallback>> callbacks_snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks_snapshot = user_may_join_room_callbacks_;
  }

  for (const auto& cb : callbacks_snapshot) {
    const std::string name = effective_callback_name(cb, "user_may_join_room");
    UserMayRawResult raw = NOT_SPAM_TAG;
    {
      ScopedOptionalMeasure measure(clock_, name, server_name_);
      raw = cb.callback(user_id, room_id, is_invited);
    }
    const SpamCheckResult interpreted = interpret_user_may_result(raw, name);
    if (is_spam(interpreted)) {
      return interpreted;
    }
  }
  return NOT_SPAM_TAG;
}

SpamCheckResult SpamCheckerModuleApiCallbacks::user_may_invite(
    const std::string& inviter_userid,
    const std::string& invitee_userid,
    const std::string& room_id) const {
  std::vector<NamedCallback<UserMayInviteCallback>> callbacks_snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks_snapshot = user_may_invite_callbacks_;
  }

  for (const auto& cb : callbacks_snapshot) {
    const std::string name = effective_callback_name(cb, "user_may_invite");
    UserMayRawResult raw = NOT_SPAM_TAG;
    {
      ScopedOptionalMeasure measure(clock_, name, server_name_);
      raw = cb.callback(inviter_userid, invitee_userid, room_id);
    }
    const SpamCheckResult interpreted = interpret_user_may_result(raw, name);
    if (is_spam(interpreted)) {
      return interpreted;
    }
  }
  return NOT_SPAM_TAG;
}

SpamCheckResult SpamCheckerModuleApiCallbacks::federated_user_may_invite(
    const pcp::events::EventPtr& event) const {
  std::vector<NamedCallback<FederatedUserMayInviteCallback>> callbacks_snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks_snapshot = federated_user_may_invite_callbacks_;
  }

  for (const auto& cb : callbacks_snapshot) {
    const std::string name =
        effective_callback_name(cb, "federated_user_may_invite");
    StrictSpamRawResult raw = NOT_SPAM_TAG;
    {
      ScopedOptionalMeasure measure(clock_, name, server_name_);
      raw = cb.callback(event);
    }
    const SpamCheckResult interpreted = interpret_strict_spam_result(raw, name);
    if (is_spam(interpreted)) {
      return interpreted;
    }
  }

  // Если специализированные федеративные колбэки не отклонили приглашение,
  // выполняем общую проверку user_may_invite (как в upstream spamchecker_callbacks.py).
  if (event) {
    return user_may_invite(event->sender(), event->state_key().value_or(""),
                           event->room_id());
  }
  return NOT_SPAM_TAG;
}

SpamCheckResult SpamCheckerModuleApiCallbacks::user_may_send_3pid_invite(
    const std::string& inviter_userid,
    const std::string& medium,
    const std::string& address,
    const std::string& room_id) const {
  std::vector<NamedCallback<UserMaySend3pidInviteCallback>> callbacks_snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks_snapshot = user_may_send_3pid_invite_callbacks_;
  }

  for (const auto& cb : callbacks_snapshot) {
    const std::string name =
        effective_callback_name(cb, "user_may_send_3pid_invite");
    UserMayRawResult raw = NOT_SPAM_TAG;
    {
      ScopedOptionalMeasure measure(clock_, name, server_name_);
      raw = cb.callback(inviter_userid, medium, address, room_id);
    }
    const SpamCheckResult interpreted = interpret_user_may_result(raw, name);
    if (is_spam(interpreted)) {
      return interpreted;
    }
  }
  return NOT_SPAM_TAG;
}

SpamCheckResult SpamCheckerModuleApiCallbacks::user_may_create_room(
    const std::string& userid, const pcp::Json& room_config) const {
  std::vector<NamedCallback<UserMayCreateRoomCallback>> callbacks_snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks_snapshot = user_may_create_room_callbacks_;
  }

  for (const auto& cb : callbacks_snapshot) {
    const std::string name =
        effective_callback_name(cb, "user_may_create_room");
    // Передаём модулю независимую копию конфигурации комнаты.
    const pcp::Json config_copy = room_config;
    UserMayRawResult raw = NOT_SPAM_TAG;
    {
      ScopedOptionalMeasure measure(clock_, name, server_name_);
      raw = cb.callback(userid, config_copy);
    }
    const SpamCheckResult interpreted = interpret_user_may_result(raw, name);
    if (is_spam(interpreted)) {
      return interpreted;
    }
  }
  return NOT_SPAM_TAG;
}

SpamCheckResult SpamCheckerModuleApiCallbacks::user_may_send_state_event(
    const std::string& user_id,
    const std::string& room_id,
    const std::string& event_type,
    const std::string& state_key,
    const pcp::Json& content) const {
  std::vector<NamedCallback<UserMaySendStateEventCallback>> callbacks_snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks_snapshot = user_may_send_state_event_callbacks_;
  }

  for (const auto& cb : callbacks_snapshot) {
    const std::string name =
        effective_callback_name(cb, "user_may_send_state_event");
    // Передаём модулю независимую копию содержимого события.
    const pcp::Json content_copy = content;
    StrictSpamRawResult raw = NOT_SPAM_TAG;
    {
      ScopedOptionalMeasure measure(clock_, name, server_name_);
      raw = cb.callback(user_id, room_id, event_type, state_key, content_copy);
    }
    const SpamCheckResult interpreted = interpret_strict_spam_result(raw, name);
    if (is_spam(interpreted)) {
      return interpreted;
    }
  }
  return NOT_SPAM_TAG;
}

SpamCheckResult SpamCheckerModuleApiCallbacks::user_may_create_room_alias(
    const std::string& userid, const pcp::types::RoomAlias& room_alias) const {
  std::vector<NamedCallback<UserMayCreateRoomAliasCallback>> callbacks_snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks_snapshot = user_may_create_room_alias_callbacks_;
  }

  for (const auto& cb : callbacks_snapshot) {
    const std::string name =
        effective_callback_name(cb, "user_may_create_room_alias");
    UserMayRawResult raw = NOT_SPAM_TAG;
    {
      ScopedOptionalMeasure measure(clock_, name, server_name_);
      raw = cb.callback(userid, room_alias);
    }
    const SpamCheckResult interpreted = interpret_user_may_result(raw, name);
    if (is_spam(interpreted)) {
      return interpreted;
    }
  }
  return NOT_SPAM_TAG;
}

SpamCheckResult SpamCheckerModuleApiCallbacks::user_may_publish_room(
    const std::string& userid, const std::string& room_id) const {
  std::vector<NamedCallback<UserMayPublishRoomCallback>> callbacks_snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks_snapshot = user_may_publish_room_callbacks_;
  }

  for (const auto& cb : callbacks_snapshot) {
    const std::string name =
        effective_callback_name(cb, "user_may_publish_room");
    UserMayRawResult raw = NOT_SPAM_TAG;
    {
      ScopedOptionalMeasure measure(clock_, name, server_name_);
      raw = cb.callback(userid, room_id);
    }
    const SpamCheckResult interpreted = interpret_user_may_result(raw, name);
    if (is_spam(interpreted)) {
      return interpreted;
    }
  }
  return NOT_SPAM_TAG;
}

bool SpamCheckerModuleApiCallbacks::check_username_for_spam(
    const pcp::types::UserProfile& user_profile,
    const std::string& requester_id) const {
  std::vector<NamedCallback<CheckUsernameForSpamCallback>> callbacks_snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks_snapshot = check_username_for_spam_callbacks_;
  }

  for (const auto& cb : callbacks_snapshot) {
    const std::string name =
        effective_callback_name(cb, "check_username_for_spam");
    // Копируем профиль, чтобы модуль не мог изменить исходную структуру.
    const pcp::types::UserProfile profile_copy = user_profile;
    bool is_spam_user = false;
    {
      ScopedOptionalMeasure measure(clock_, name, server_name_);
      is_spam_user = cb.callback(profile_copy, requester_id);
    }
    if (is_spam_user) {
      return true;
    }
  }
  return false;
}

RegistrationBehaviour
SpamCheckerModuleApiCallbacks::check_registration_for_spam(
    const std::optional<pcp::Json>& email_threepid,
    const std::optional<std::string>& username,
    const std::vector<std::pair<std::string, std::string>>& request_info,
    const std::optional<std::string>& auth_provider_id) const {
  std::vector<NamedCallback<CheckRegistrationForSpamCallback>>
      callbacks_snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks_snapshot = check_registration_for_spam_callbacks_;
  }

  for (const auto& cb : callbacks_snapshot) {
    const std::string name =
        effective_callback_name(cb, "check_registration_for_spam");
    RegistrationBehaviour behaviour = RegistrationBehaviour::ALLOW;
    {
      ScopedOptionalMeasure measure(clock_, name, server_name_);
      behaviour = cb.callback(email_threepid, username, request_info,
                              auth_provider_id);
    }
    if (behaviour != RegistrationBehaviour::ALLOW) {
      return behaviour;
    }
  }
  return RegistrationBehaviour::ALLOW;
}

SpamCheckResult SpamCheckerModuleApiCallbacks::check_media_file_for_spam(
    const ReadableFileWrapper& file, const FileInfo& file_info) const {
  auto span = pcp::logging::start_active_span("check_media_file_for_spam");

  std::vector<NamedCallback<CheckMediaFileForSpamCallback>> callbacks_snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks_snapshot = check_media_file_for_spam_callbacks_;
  }

  for (const auto& cb : callbacks_snapshot) {
    const std::string name =
        effective_callback_name(cb, "check_media_file_for_spam");
    CheckMediaFileForSpamRawResult raw = NOT_SPAM_TAG;
    {
      ScopedOptionalMeasure measure(clock_, name, server_name_);
      raw = cb.callback(file, file_info);
    }

    if (std::holds_alternative<NotSpamTag>(raw)) {
      continue;
    }
    if (const auto* is_spam_flag = std::get_if<bool>(&raw)) {
      if (!*is_spam_flag) {
        continue;
      }
      return SpamErrorPair{ErrorCode::FORBIDDEN, pcp::Json::object()};
    }
    if (const auto* err = std::get_if<ErrorCode>(&raw)) {
      return SpamErrorPair{*err, pcp::Json::object()};
    }
    if (const auto* pair_val = std::get_if<SpamErrorPair>(&raw)) {
      if (is_valid_error_dict(pair_val->second)) {
        return *pair_val;
      }
      spamchecker_logger()->warning(
          "check_media_file_for_spam callback '" + name +
          "' returned non-object error dict; falling back to FORBIDDEN");
      return SpamErrorPair{ErrorCode::FORBIDDEN, pcp::Json::object()};
    }
  }

  return NOT_SPAM_TAG;
}

SpamCheckResult SpamCheckerModuleApiCallbacks::check_login_for_spam(
    const std::string& user_id,
    const std::optional<std::string>& device_id,
    const std::optional<std::string>& initial_display_name,
    const std::vector<std::pair<std::optional<std::string>, std::string>>&
        request_info,
    const std::optional<std::string>& auth_provider_id) const {
  std::vector<NamedCallback<CheckLoginForSpamCallback>> callbacks_snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks_snapshot = check_login_for_spam_callbacks_;
  }

  for (const auto& cb : callbacks_snapshot) {
    const std::string name =
        effective_callback_name(cb, "check_login_for_spam");
    UserMayRawResult raw = NOT_SPAM_TAG;
    {
      ScopedOptionalMeasure measure(clock_, name, server_name_);
      raw = cb.callback(user_id, device_id, initial_display_name, request_info,
                        auth_provider_id);
    }
    const SpamCheckResult interpreted = interpret_user_may_result(raw, name);
    if (is_spam(interpreted)) {
      return interpreted;
    }
  }
  return NOT_SPAM_TAG;
}

// ============================================================================
// Часть 4: ThirdPartyEventRulesModuleApiCallbacks / ThirdPartyEventRulesApi
// ============================================================================

ThirdPartyEventRulesModuleApiCallbacks::ThirdPartyEventRulesModuleApiCallbacks(
    std::shared_ptr<pcp::storage::main::DataStore> store,
    std::shared_ptr<pcp::storage::controllers::StorageControllers>
        storage_controllers)
    : store_(std::move(store)),
      storage_controllers_(std::move(storage_controllers)) {}

void ThirdPartyEventRulesModuleApiCallbacks::register_callbacks(
    ThirdPartyEventRulesCallbacksConfig config) {
  std::lock_guard<std::mutex> lock(mutex_);

  if (config.check_event_allowed.has_value() && *config.check_event_allowed) {
    check_event_allowed_callbacks_.push_back(
        std::move(*config.check_event_allowed));
  }
  if (config.on_create_room.has_value() && *config.on_create_room) {
    on_create_room_callbacks_.push_back(std::move(*config.on_create_room));
  }
  if (config.check_threepid_can_be_invited.has_value() &&
      *config.check_threepid_can_be_invited) {
    check_threepid_can_be_invited_callbacks_.push_back(
        std::move(*config.check_threepid_can_be_invited));
  }
  if (config.check_visibility_can_be_modified.has_value() &&
      *config.check_visibility_can_be_modified) {
    check_visibility_can_be_modified_callbacks_.push_back(
        std::move(*config.check_visibility_can_be_modified));
  }
  if (config.on_new_event.has_value() && *config.on_new_event) {
    on_new_event_callbacks_.push_back(std::move(*config.on_new_event));
  }
  if (config.check_can_shutdown_room.has_value() &&
      *config.check_can_shutdown_room) {
    check_can_shutdown_room_callbacks_.push_back(
        std::move(*config.check_can_shutdown_room));
  }
  if (config.check_can_deactivate_user.has_value() &&
      *config.check_can_deactivate_user) {
    check_can_deactivate_user_callbacks_.push_back(
        std::move(*config.check_can_deactivate_user));
  }
  if (config.on_profile_update.has_value() && *config.on_profile_update) {
    on_profile_update_callbacks_.push_back(
        std::move(*config.on_profile_update));
  }
  if (config.on_user_deactivation_status_changed.has_value() &&
      *config.on_user_deactivation_status_changed) {
    on_user_deactivation_status_changed_callbacks_.push_back(
        std::move(*config.on_user_deactivation_status_changed));
  }
  if (config.on_threepid_bind.has_value() && *config.on_threepid_bind) {
    on_threepid_bind_callbacks_.push_back(std::move(*config.on_threepid_bind));
  }
  if (config.on_add_user_third_party_identifier.has_value() &&
      *config.on_add_user_third_party_identifier) {
    on_add_user_third_party_identifier_callbacks_.push_back(
        std::move(*config.on_add_user_third_party_identifier));
  }
  if (config.on_remove_user_third_party_identifier.has_value() &&
      *config.on_remove_user_third_party_identifier) {
    on_remove_user_third_party_identifier_callbacks_.push_back(
        std::move(*config.on_remove_user_third_party_identifier));
  }
}

void ThirdPartyEventRulesModuleApiCallbacks::load_legacy_third_party_rules(
    std::shared_ptr<LegacyThirdPartyEventRulesInterface> legacy_rules) {
  if (!legacy_rules) {
    return;
  }

  ThirdPartyEventRulesCallbacksConfig cfg;

  cfg.check_event_allowed =
      [legacy_rules](
          const pcp::events::EventPtr& event,
          const pcp::types::StateMap<pcp::events::EventPtr>& state_events)
          -> CheckEventAllowedCallbackResult {
    auto res = legacy_rules->check_event_allowed(event, state_events);
    return res.value_or(true);
  };

  cfg.on_create_room = [legacy_rules](const pcp::types::Requester& requester,
                                      pcp::Json& config,
                                      bool is_requester_admin) {
    auto res =
        legacy_rules->on_create_room(requester, config, is_requester_admin);
    if (res.has_value() && !*res) {
      throw SynapseError(pcp::api::HttpStatus::FORBIDDEN,
                         "Room creation forbidden with these parameters",
                         Codes::FORBIDDEN);
    }
  };

  cfg.check_threepid_can_be_invited =
      [legacy_rules](
          const std::string& medium,
          const std::string& address,
          const pcp::types::StateMap<pcp::events::EventPtr>& state_events)
          -> bool {
    auto res = legacy_rules->check_threepid_can_be_invited(medium, address,
                                                           state_events);
    return res.value_or(true);
  };

  cfg.check_visibility_can_be_modified =
      [legacy_rules](
          const std::string& room_id,
          const pcp::types::StateMap<pcp::events::EventPtr>& state_events,
          const std::string& new_visibility) -> bool {
    auto res = legacy_rules->check_visibility_can_be_modified(
        room_id, state_events, new_visibility);
    return res.value_or(true);
  };

  register_callbacks(std::move(cfg));
}

bool ThirdPartyEventRulesModuleApiCallbacks::has_check_event_allowed_callbacks()
    const {
  std::lock_guard<std::mutex> lock(mutex_);
  return !check_event_allowed_callbacks_.empty();
}

bool ThirdPartyEventRulesModuleApiCallbacks::has_on_new_event_callbacks() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return !on_new_event_callbacks_.empty();
}

pcp::types::StateMap<pcp::events::EventPtr>
ThirdPartyEventRulesModuleApiCallbacks::load_state_events_from_ids(
    const pcp::types::StateMap<std::string>& state_ids) const {
  pcp::types::StateMap<pcp::events::EventPtr> state_events;
  if (state_ids.empty() || !store_ || !store_->events_worker) {
    return state_events;
  }

  std::vector<std::string> ids;
  ids.reserve(state_ids.size());
  for (const auto& [key, event_id] : state_ids) {
    ids.push_back(event_id);
  }

  const auto fetched = store_->events_worker->get_events(ids);
  for (const auto& [key, event_id] : state_ids) {
    const auto it = fetched.find(event_id);
    if (it != fetched.end() && it->second) {
      state_events.emplace(key, it->second);
    }
  }
  return state_events;
}

std::pair<bool, std::optional<pcp::Json>>
ThirdPartyEventRulesModuleApiCallbacks::check_event_allowed(
    const pcp::events::EventPtr& event,
    const pcp::types::StateMap<std::string>& prev_state_ids) const {
  return check_event_allowed(event, [&prev_state_ids]() { return prev_state_ids; });
}

std::pair<bool, std::optional<pcp::Json>>
ThirdPartyEventRulesModuleApiCallbacks::check_event_allowed(
    const pcp::events::EventPtr& event,
    const std::function<pcp::types::StateMap<std::string>()>&
        get_prev_state_ids) const {
  std::vector<CheckEventAllowedCallback> callbacks_snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks_snapshot = check_event_allowed_callbacks_;
  }

  // Быстрый выход до чтения состояния из БД, если ни один модуль не зарегистрирован.
  if (callbacks_snapshot.empty()) {
    return {true, std::nullopt};
  }

  const auto prev_state_ids =
      get_prev_state_ids ? get_prev_state_ids()
                         : pcp::types::StateMap<std::string>{};
  const auto state_events = load_state_events_from_ids(prev_state_ids);

  for (const auto& cb : callbacks_snapshot) {
    try {
      const CheckEventAllowedCallbackResult res = cb(event, state_events);
      if (const auto* allowed = std::get_if<bool>(&res)) {
        if (!*allowed) {
          return {false, std::nullopt};
        }
      } else if (const auto* replacement = std::get_if<pcp::Json>(&res)) {
        if (replacement->is_object()) {
          return {true, std::optional<pcp::Json>(*replacement)};
        }
        if (replacement->is_boolean() && !replacement->get<bool>()) {
          return {false, std::nullopt};
        }
      }
    } catch (const pcp::util::CancelledError&) {
      throw;
    } catch (const SynapseError&) {
      throw;
    } catch (const std::exception& e) {
      third_party_logger()->error(
          std::string("Failed to run `check_event_allowed` module API callback: ") +
          e.what());
      throw ModuleFailedException(
          "Failed to run `check_event_allowed` module API callback");
    }
  }

  return {true, std::nullopt};
}

void ThirdPartyEventRulesModuleApiCallbacks::on_create_room(
    const pcp::types::Requester& requester,
    pcp::Json& config,
    bool is_requester_admin) const {
  std::vector<OnCreateRoomCallback> callbacks_snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks_snapshot = on_create_room_callbacks_;
  }

  for (const auto& cb : callbacks_snapshot) {
    try {
      cb(requester, config, is_requester_admin);
    } catch (const SynapseError&) {
      throw;
    } catch (const std::exception& e) {
      third_party_logger()->warning(
          std::string("Failed to run `on_create_room` module API callback: ") +
          e.what());
      throw SynapseError(pcp::api::HttpStatus::FORBIDDEN,
                         "Room creation forbidden with these parameters",
                         Codes::FORBIDDEN);
    }
  }
}

bool ThirdPartyEventRulesModuleApiCallbacks::check_threepid_can_be_invited(
    const std::string& medium,
    const std::string& address,
    const std::string& room_id) const {
  std::vector<CheckThreepidCanBeInvitedCallback> callbacks_snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks_snapshot = check_threepid_can_be_invited_callbacks_;
  }

  if (callbacks_snapshot.empty()) {
    return true;
  }

  pcp::types::StateMap<pcp::events::EventPtr> state_events;
  if (storage_controllers_ && storage_controllers_->state) {
    state_events = storage_controllers_->state->get_current_state(room_id);
  }

  for (const auto& cb : callbacks_snapshot) {
    try {
      if (!cb(medium, address, state_events)) {
        return false;
      }
    } catch (const pcp::util::CancelledError&) {
      throw;
    } catch (const std::exception& e) {
      third_party_logger()->warning(
          std::string("Failed to run `check_threepid_can_be_invited` callback: ") +
          e.what());
    }
  }

  return true;
}

bool ThirdPartyEventRulesModuleApiCallbacks::check_visibility_can_be_modified(
    const std::string& room_id, const std::string& new_visibility) const {
  std::vector<CheckVisibilityCanBeModifiedCallback> callbacks_snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks_snapshot = check_visibility_can_be_modified_callbacks_;
  }

  if (callbacks_snapshot.empty()) {
    return true;
  }

  pcp::types::StateMap<pcp::events::EventPtr> state_events;
  if (storage_controllers_ && storage_controllers_->state) {
    state_events = storage_controllers_->state->get_current_state(room_id);
  }

  for (const auto& cb : callbacks_snapshot) {
    try {
      if (!cb(room_id, state_events, new_visibility)) {
        return false;
      }
    } catch (const pcp::util::CancelledError&) {
      throw;
    } catch (const std::exception& e) {
      third_party_logger()->warning(
          std::string(
              "Failed to run `check_visibility_can_be_modified` callback: ") +
          e.what());
    }
  }

  return true;
}

void ThirdPartyEventRulesModuleApiCallbacks::on_new_event(
    const std::string& event_id) {
  std::vector<OnNewEventCallback> callbacks_snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks_snapshot = on_new_event_callbacks_;
  }

  if (callbacks_snapshot.empty() || !store_ || !store_->events_worker) {
    return;
  }

  pcp::events::EventPtr event = store_->events_worker->get_event(
      event_id, pcp::events::EventRedactBehaviour::redact,
      /*get_prev_content=*/false,
      /*allow_rejected=*/false,
      /*allow_none=*/true);
  if (!event) {
    return;
  }

  // ВАЖНО: передаём await_full_state = false, чтобы избежать взаимной блокировки
  // при получении новых событий во время де-партиализации комнаты.
  pcp::types::StateMap<pcp::events::EventPtr> state_events;
  if (storage_controllers_ && storage_controllers_->state) {
    state_events = storage_controllers_->state->get_current_state(
        event->room_id(), std::nullopt, /*await_full_state=*/false);
  }

  for (const auto& cb : callbacks_snapshot) {
    try {
      cb(event, state_events);
    } catch (const pcp::util::CancelledError&) {
      throw;
    } catch (const std::exception& e) {
      third_party_logger()->warning(
          std::string("Failed to run `on_new_event` callback for ") + event_id +
          ": " + e.what());
    }
  }
}

bool ThirdPartyEventRulesModuleApiCallbacks::check_can_shutdown_room(
    const std::optional<std::string>& user_id,
    const std::string& room_id) const {
  std::vector<CheckCanShutdownRoomCallback> callbacks_snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks_snapshot = check_can_shutdown_room_callbacks_;
  }

  for (const auto& cb : callbacks_snapshot) {
    try {
      if (!cb(user_id, room_id)) {
        return false;
      }
    } catch (const pcp::util::CancelledError&) {
      throw;
    } catch (const std::exception& e) {
      third_party_logger()->warning(
          std::string("Failed to run `check_can_shutdown_room` callback: ") +
          e.what());
    }
  }
  return true;
}

bool ThirdPartyEventRulesModuleApiCallbacks::check_can_deactivate_user(
    const std::string& user_id, bool by_admin) const {
  std::vector<CheckCanDeactivateUserCallback> callbacks_snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks_snapshot = check_can_deactivate_user_callbacks_;
  }

  for (const auto& cb : callbacks_snapshot) {
    try {
      if (!cb(user_id, by_admin)) {
        return false;
      }
    } catch (const pcp::util::CancelledError&) {
      throw;
    } catch (const std::exception& e) {
      third_party_logger()->warning(
          std::string("Failed to run `check_can_deactivate_user` callback: ") +
          e.what());
    }
  }
  return true;
}

void ThirdPartyEventRulesModuleApiCallbacks::on_profile_update(
    const std::string& user_id,
    const pcp::storage::ProfileInfo& new_profile,
    bool by_admin,
    bool deactivation) const {
  std::vector<OnProfileUpdateCallback> callbacks_snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks_snapshot = on_profile_update_callbacks_;
  }

  for (const auto& cb : callbacks_snapshot) {
    try {
      cb(user_id, new_profile, by_admin, deactivation);
    } catch (const pcp::util::CancelledError&) {
      throw;
    } catch (const std::exception& e) {
      third_party_logger()->warning(
          std::string("Failed to run `on_profile_update` callback: ") +
          e.what());
    }
  }
}

void ThirdPartyEventRulesModuleApiCallbacks::on_user_deactivation_status_changed(
    const std::string& user_id, bool deactivated, bool by_admin) const {
  std::vector<OnUserDeactivationStatusChangedCallback> callbacks_snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks_snapshot = on_user_deactivation_status_changed_callbacks_;
  }

  for (const auto& cb : callbacks_snapshot) {
    try {
      cb(user_id, deactivated, by_admin);
    } catch (const pcp::util::CancelledError&) {
      throw;
    } catch (const std::exception& e) {
      third_party_logger()->warning(
          std::string(
              "Failed to run `on_user_deactivation_status_changed` callback: ") +
          e.what());
    }
  }
}

void ThirdPartyEventRulesModuleApiCallbacks::on_threepid_bind(
    const std::string& user_id,
    const std::string& medium,
    const std::string& address) const {
  std::vector<OnThreepidBindCallback> callbacks_snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks_snapshot = on_threepid_bind_callbacks_;
  }

  for (const auto& cb : callbacks_snapshot) {
    try {
      cb(user_id, medium, address);
    } catch (const pcp::util::CancelledError&) {
      throw;
    } catch (const std::exception& e) {
      third_party_logger()->warning(
          std::string("Failed to run `on_threepid_bind` callback: ") +
          e.what());
    }
  }
}

void ThirdPartyEventRulesModuleApiCallbacks::on_add_user_third_party_identifier(
    const std::string& user_id,
    const std::string& medium,
    const std::string& address) const {
  std::vector<OnAddUserThirdPartyIdentifierCallback> callbacks_snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks_snapshot = on_add_user_third_party_identifier_callbacks_;
  }

  for (const auto& cb : callbacks_snapshot) {
    try {
      cb(user_id, medium, address);
    } catch (const pcp::util::CancelledError&) {
      throw;
    } catch (const std::exception& e) {
      third_party_logger()->warning(
          std::string(
              "Failed to run `on_add_user_third_party_identifier` callback: ") +
          e.what());
    }
  }
}

void ThirdPartyEventRulesModuleApiCallbacks::
    on_remove_user_third_party_identifier(const std::string& user_id,
                                          const std::string& medium,
                                          const std::string& address) const {
  std::vector<OnRemoveUserThirdPartyIdentifierCallback> callbacks_snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks_snapshot = on_remove_user_third_party_identifier_callbacks_;
  }

  for (const auto& cb : callbacks_snapshot) {
    try {
      cb(user_id, medium, address);
    } catch (const pcp::util::CancelledError&) {
      throw;
    } catch (const std::exception& e) {
      third_party_logger()->warning(
          std::string("Failed to run `on_remove_user_third_party_identifier` "
                      "callback: ") +
          e.what());
    }
  }
}

// ============================================================================
// Часть 5: AccountValidityModuleApiCallbacks
// ============================================================================

void AccountValidityModuleApiCallbacks::register_callbacks(
    AccountValidityCallbacksConfig config) {
  std::lock_guard<std::mutex> lock(mutex_);

  if (config.is_user_expired.has_value() && *config.is_user_expired) {
    is_user_expired_callbacks_.push_back(std::move(*config.is_user_expired));
  }
  if (config.on_user_registration.has_value() && *config.on_user_registration) {
    on_user_registration_callbacks_.push_back(
        std::move(*config.on_user_registration));
  }
  if (config.on_user_login.has_value() && *config.on_user_login) {
    on_user_login_callbacks_.push_back(std::move(*config.on_user_login));
  }

  if (config.on_legacy_send_mail.has_value() && *config.on_legacy_send_mail) {
    if (on_legacy_send_mail_) {
      throw std::runtime_error(
          "Tried to register account validity `on_legacy_send_mail` callback "
          "twice");
    }
    on_legacy_send_mail_ = std::move(*config.on_legacy_send_mail);
  }
  if (config.on_legacy_renew.has_value() && *config.on_legacy_renew) {
    if (on_legacy_renew_) {
      throw std::runtime_error(
          "Tried to register account validity `on_legacy_renew` callback twice");
    }
    on_legacy_renew_ = std::move(*config.on_legacy_renew);
  }
  if (config.on_legacy_admin_request.has_value() &&
      *config.on_legacy_admin_request) {
    if (on_legacy_admin_request_) {
      throw std::runtime_error(
          "Tried to register account validity `on_legacy_admin_request` "
          "callback twice");
    }
    on_legacy_admin_request_ = std::move(*config.on_legacy_admin_request);
  }
}

std::optional<bool> AccountValidityModuleApiCallbacks::is_user_expired(
    const std::string& user_id) const {
  auto callbacks = is_user_expired_callbacks();
  for (const auto& cb : callbacks) {
    const auto res = cb(user_id);
    if (res.has_value()) {
      return res;
    }
  }
  return std::nullopt;
}

void AccountValidityModuleApiCallbacks::on_user_registration(
    const std::string& user_id) const {
  auto callbacks = on_user_registration_callbacks();
  for (const auto& cb : callbacks) {
    cb(user_id);
  }
}

void AccountValidityModuleApiCallbacks::on_user_login(
    const std::string& user_id,
    const std::optional<std::string>& auth_provider_type,
    const std::optional<std::string>& auth_provider_id) const {
  auto callbacks = on_user_login_callbacks();
  for (const auto& cb : callbacks) {
    cb(user_id, auth_provider_type, auth_provider_id);
  }
}

std::vector<IsUserExpiredCallback>
AccountValidityModuleApiCallbacks::is_user_expired_callbacks() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return is_user_expired_callbacks_;
}

std::vector<OnUserRegistrationCallback>
AccountValidityModuleApiCallbacks::on_user_registration_callbacks() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return on_user_registration_callbacks_;
}

std::vector<OnUserLoginCallback>
AccountValidityModuleApiCallbacks::on_user_login_callbacks() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return on_user_login_callbacks_;
}

OnLegacySendMailCallback
AccountValidityModuleApiCallbacks::on_legacy_send_mail() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return on_legacy_send_mail_;
}

OnLegacyRenewCallback AccountValidityModuleApiCallbacks::on_legacy_renew() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return on_legacy_renew_;
}

OnLegacyAdminRequestCallback
AccountValidityModuleApiCallbacks::on_legacy_admin_request() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return on_legacy_admin_request_;
}

// ============================================================================
// Часть 6: FederationModuleApiCallbacks
// ============================================================================

std::string_view to_string(FederatedEventDeliveryMethod method) noexcept {
  switch (method) {
    case FederatedEventDeliveryMethod::SEND:
      return "/send";
    case FederatedEventDeliveryMethod::BACKFILL:
      return "/backfill";
    case FederatedEventDeliveryMethod::GET_MISSING_EVENTS:
      return "/get_missing_events";
    case FederatedEventDeliveryMethod::EVENT:
      return "/event";
    case FederatedEventDeliveryMethod::EVENT_AUTH:
      return "/event_auth";
    case FederatedEventDeliveryMethod::STATE:
      return "/state";
    case FederatedEventDeliveryMethod::SEND_JOIN:
      return "/send_join";
  }
  return "/send";
}

bool FederationModuleApiCallbacks::interested_in_events_delivered_over_federation()
    const {
  std::lock_guard<std::mutex> lock(mutex_);
  return !on_event_delivered_over_federation_callbacks_.empty();
}

void FederationModuleApiCallbacks::register_callbacks(
    FederationCallbacksConfig config) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (config.on_event_delivered_over_federation.has_value() &&
      *config.on_event_delivered_over_federation) {
    on_event_delivered_over_federation_callbacks_.push_back(
        std::move(*config.on_event_delivered_over_federation));
  }
}

void FederationModuleApiCallbacks::notify_on_event_delivered_over_federation(
    const std::string& server_name,
    const std::vector<pcp::events::EventPtr>& events,
    FederatedEventDeliveryMethod method) const {
  if (events.empty()) {
    return;
  }

  std::vector<OnEventDeliveredOverFederationCallback> callbacks_snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks_snapshot = on_event_delivered_over_federation_callbacks_;
  }

  if (callbacks_snapshot.empty()) {
    return;
  }

  const FederationEventDeliveryEvent delivery_event{server_name, events, method};

  for (const auto& cb : callbacks_snapshot) {
    try {
      cb(delivery_event);
    } catch (const std::exception& e) {
      federation_cb_logger()->error(
          std::string("Failed to run `on_event_delivered_over_federation` "
                      "module API callback: ") +
          e.what());
    }
  }
}

// ============================================================================
// Часть 7: MediaRepositoryModuleApiCallbacks
// ============================================================================

MediaRepositoryModuleApiCallbacks::MediaRepositoryModuleApiCallbacks(
    std::string server_name, pcp::util::Clock* clock)
    : server_name_(std::move(server_name)), clock_(clock) {}

void MediaRepositoryModuleApiCallbacks::register_callbacks(
    MediaRepositoryCallbacksConfig config) {
  std::lock_guard<std::mutex> lock(mutex_);

  if (config.get_media_config_for_user.has_value() &&
      *config.get_media_config_for_user) {
    get_media_config_for_user_callbacks_.push_back(
        std::move(*config.get_media_config_for_user));
  }
  if (config.is_user_allowed_to_upload_media_of_size.has_value() &&
      *config.is_user_allowed_to_upload_media_of_size) {
    is_user_allowed_to_upload_media_of_size_callbacks_.push_back(
        std::move(*config.is_user_allowed_to_upload_media_of_size));
  }
  if (config.get_media_upload_limits_for_user.has_value() &&
      *config.get_media_upload_limits_for_user) {
    get_media_upload_limits_for_user_callbacks_.push_back(
        std::move(*config.get_media_upload_limits_for_user));
  }
  if (config.on_media_upload_limit_exceeded.has_value() &&
      *config.on_media_upload_limit_exceeded) {
    on_media_upload_limit_exceeded_callbacks_.push_back(
        std::move(*config.on_media_upload_limit_exceeded));
  }
}

std::optional<pcp::Json>
MediaRepositoryModuleApiCallbacks::get_media_config_for_user(
    const std::string& user_id) const {
  std::vector<NamedCallback<GetMediaConfigForUserCallback>> callbacks_snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks_snapshot = get_media_config_for_user_callbacks_;
  }

  for (const auto& cb : callbacks_snapshot) {
    const std::string name =
        effective_callback_name(cb, "get_media_config_for_user");
    std::optional<pcp::Json> res;
    {
      ScopedOptionalMeasure measure(clock_, name, server_name_);
      res = cb.callback(user_id);
    }
    if (res.has_value() && res->is_object() && !res->empty()) {
      return res;
    }
  }
  return std::nullopt;
}

bool MediaRepositoryModuleApiCallbacks::is_user_allowed_to_upload_media_of_size(
    const std::string& user_id, std::int64_t size) const {
  std::vector<NamedCallback<IsUserAllowedToUploadMediaOfSizeCallback>>
      callbacks_snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks_snapshot = is_user_allowed_to_upload_media_of_size_callbacks_;
  }

  for (const auto& cb : callbacks_snapshot) {
    const std::string name =
        effective_callback_name(cb, "is_user_allowed_to_upload_media_of_size");
    bool allowed = true;
    {
      ScopedOptionalMeasure measure(clock_, name, server_name_);
      allowed = cb.callback(user_id, size);
    }
    if (!allowed) {
      return false;
    }
  }
  return true;
}

std::optional<std::vector<MediaUploadLimit>>
MediaRepositoryModuleApiCallbacks::get_media_upload_limits_for_user(
    const std::string& user_id) const {
  std::vector<NamedCallback<GetMediaUploadLimitsForUserCallback>>
      callbacks_snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks_snapshot = get_media_upload_limits_for_user_callbacks_;
  }

  for (const auto& cb : callbacks_snapshot) {
    const std::string name =
        effective_callback_name(cb, "get_media_upload_limits_for_user");
    std::optional<std::vector<MediaUploadLimit>> res;
    {
      ScopedOptionalMeasure measure(clock_, name, server_name_);
      res = cb.callback(user_id);
    }
    if (res.has_value()) {
      // Как в upstream media_repository_callbacks.py: сортируем лимиты по убыванию
      // периода времени (time_period_ms), чтобы более длинные периоды проверялись первыми.
      std::sort(res->begin(), res->end(),
                [](const MediaUploadLimit& a, const MediaUploadLimit& b) {
                  return a.time_period_ms > b.time_period_ms;
                });
      return res;
    }
  }
  return std::nullopt;
}

void MediaRepositoryModuleApiCallbacks::on_media_upload_limit_exceeded(
    const std::string& user_id,
    const MediaUploadLimit& limit,
    std::int64_t sent_bytes,
    std::int64_t attempted_bytes) const {
  std::vector<NamedCallback<OnMediaUploadLimitExceededCallback>>
      callbacks_snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks_snapshot = on_media_upload_limit_exceeded_callbacks_;
  }

  for (const auto& cb : callbacks_snapshot) {
    const std::string name =
        effective_callback_name(cb, "on_media_upload_limit_exceeded");
    try {
      ScopedOptionalMeasure measure(clock_, name, server_name_);
      // Передаём копию структуры limit в каждый колбэк.
      cb.callback(user_id, MediaUploadLimit(limit), sent_bytes,
                  attempted_bytes);
    } catch (const std::exception& e) {
      media_cb_logger()->error(
          "Failed to run `on_media_upload_limit_exceeded` callback '" + name +
          "': " + e.what());
    }
  }
}

// ============================================================================
// Часть 8: RatelimitModuleApiCallbacks
// ============================================================================

RatelimitModuleApiCallbacks::RatelimitModuleApiCallbacks(
    std::string server_name, pcp::util::Clock* clock)
    : server_name_(std::move(server_name)), clock_(clock) {}

void RatelimitModuleApiCallbacks::register_callbacks(
    RatelimitCallbacksConfig config) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (config.get_ratelimit_override_for_user.has_value() &&
      *config.get_ratelimit_override_for_user) {
    get_ratelimit_override_for_user_callbacks_.push_back(
        std::move(*config.get_ratelimit_override_for_user));
  }
}

std::optional<RatelimitOverride>
RatelimitModuleApiCallbacks::get_ratelimit_override_for_user_raw(
    const std::string& user_id, const std::string& limiter_name) const {
  std::vector<NamedCallback<GetRatelimitOverrideForUserCallback>>
      callbacks_snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks_snapshot = get_ratelimit_override_for_user_callbacks_;
  }

  for (const auto& cb : callbacks_snapshot) {
    const std::string name =
        effective_callback_name(cb, "get_ratelimit_override_for_user");
    std::optional<RatelimitOverride> res;
    {
      ScopedOptionalMeasure measure(clock_, name, server_name_);
      res = cb.callback(user_id, limiter_name);
    }
    if (res.has_value()) {
      return res;
    }
  }
  return std::nullopt;
}

std::optional<pcp::api::RatelimitSettings>
RatelimitModuleApiCallbacks::get_ratelimit_override_for_user(
    const std::string& user_id, const std::string& limiter_name) {
  const auto override_val =
      get_ratelimit_override_for_user_raw(user_id, limiter_name);
  if (!override_val.has_value()) {
    return std::nullopt;
  }
  pcp::api::RatelimitSettings settings;
  settings.key = limiter_name;
  settings.per_second = override_val->per_second;
  settings.burst_count = override_val->burst_count;
  return settings;
}

// ============================================================================
// Часть 9: ModuleApiCallbacks
// ============================================================================

ModuleApiCallbacks::ModuleApiCallbacks(
    std::string server_name,
    pcp::util::Clock* clock,
    std::shared_ptr<pcp::storage::main::DataStore> store,
    std::shared_ptr<pcp::storage::controllers::StorageControllers>
        storage_controllers)
    : account_validity(),
      federation(),
      media_repository(server_name, clock),
      ratelimit(server_name, clock),
      spam_checker(server_name, clock),
      third_party_event_rules(std::move(store), std::move(storage_controllers)) {
}

// ============================================================================
// Часть 10: check_push_rule_actions, PublicRoomListManager, AccountDataManager
// ============================================================================

void check_push_rule_actions(const pcp::Json& actions) {
  if (!actions.is_array()) {
    throw InvalidRuleException("No actions found");
  }

  for (const auto& action : actions) {
    if (action.is_string()) {
      const auto& s = action.get_ref<const std::string&>();
      if (s == "notify" || s == "dont_notify" || s == "coalesce") {
        continue;
      }
      throw InvalidRuleException("Unknown action string: " + s);
    }
    if (action.is_object()) {
      const auto it = action.find("set_tweak");
      if (it == action.end() || !it->is_string()) {
        throw InvalidRuleException(
            "Action object must contain a string 'set_tweak' key");
      }
      // Допускаются только ключи set_tweak и необязательный value.
      for (auto kv = action.begin(); kv != action.end(); ++kv) {
        if (kv.key() != "set_tweak" && kv.key() != "value") {
          throw InvalidRuleException("Unexpected key in action object: " +
                                     kv.key());
        }
      }
      continue;
    }
    throw InvalidRuleException("Action must be a string or an object");
  }
}

PublicRoomListManager::PublicRoomListManager(
    std::shared_ptr<pcp::storage::main::DataStore> store)
    : store_(std::move(store)) {}

bool PublicRoomListManager::room_is_in_public_room_list(
    const std::string& room_id) const {
  if (!store_ || !store_->room) {
    return false;
  }
  const auto room_info = store_->room->get_room(room_id);
  if (!room_info.has_value()) {
    return false;
  }
  return room_info->first;
}

void PublicRoomListManager::add_room_to_public_room_list(
    const std::string& room_id) const {
  if (!store_ || !store_->room) {
    throw std::runtime_error("RoomStore is not available");
  }
  store_->room->set_room_is_public(room_id, true);
}

void PublicRoomListManager::remove_room_from_public_room_list(
    const std::string& room_id) const {
  if (!store_ || !store_->room) {
    throw std::runtime_error("RoomStore is not available");
  }
  store_->room->set_room_is_public(room_id, false);
}

AccountDataManager::AccountDataManager(
    std::string server_name,
    std::shared_ptr<pcp::storage::main::DataStore> store,
    AddGlobalAccountDataFn add_account_data_fn,
    std::shared_ptr<pcp::Notifier> notifier)
    : server_name_(std::move(server_name)),
      store_(std::move(store)),
      add_account_data_fn_(std::move(add_account_data_fn)),
      notifier_(std::move(notifier)) {}

void AccountDataManager::assert_is_local_user(
    const std::string& user_id) const {
  const auto parsed = pcp::types::UserID::from_string(user_id);
  if (parsed.domain != server_name_) {
    throw std::invalid_argument(
        "Cannot access account data of remote user: " + user_id);
  }
}

std::optional<pcp::Json> AccountDataManager::get_global(
    const std::string& user_id, const std::string& data_type) const {
  assert_is_local_user(user_id);
  if (!store_ || !store_->account_data) {
    return std::nullopt;
  }
  // AccountDataStore возвращает независимую копию pcp::Json, исключая мутацию кэша.
  return store_->account_data->get_global_account_data_by_type_for_user(
      user_id, data_type);
}

void AccountDataManager::put_global(const std::string& user_id,
                                    const std::string& data_type,
                                    const pcp::Json& new_data) const {
  assert_is_local_user(user_id);

  if (!new_data.is_object()) {
    throw std::invalid_argument("Account data must be a JSON object");
  }

  if (!store_ || !store_->registration) {
    throw std::runtime_error("RegistrationStore is not available");
  }

  if (!store_->registration->get_user_by_id(user_id).has_value()) {
    throw std::invalid_argument("Cannot set account data for non-existent user: " +
                                user_id);
  }

  if (add_account_data_fn_) {
    add_account_data_fn_(user_id, data_type, new_data);
    return;
  }

  if (!store_->account_data) {
    throw std::runtime_error("AccountDataStore is not available");
  }

  const std::int64_t max_stream_id =
      store_->account_data->add_account_data_for_user(user_id, data_type,
                                                      new_data);
  if (notifier_) {
    notifier_->on_new_event(pcp::types::StreamKeyType::ACCOUNT_DATA,
                            max_stream_id, std::vector<std::string>{user_id});
  }
}

// ============================================================================
// Часть 12: ModuleApi
// ============================================================================

ModuleApi::ModuleApi(ModuleApiRuntime runtime)
    : config_(runtime.config),
      clock_(runtime.clock),
      server_name_(runtime.config ? runtime.config->server.server_name
                                  : (runtime.store ? runtime.store->server_name()
                                                   : std::string("localhost"))),
      store_(std::move(runtime.store)),
      storage_controllers_(std::move(runtime.storage_controllers)),
      auth_(std::move(runtime.auth)),
      http_client_(std::move(runtime.http_client)),
      event_serializer_(std::move(runtime.event_serializer)),
      send_email_handler_(std::move(runtime.send_email_handler)),
      pusher_pool_(std::move(runtime.pusher_pool)),
      push_http_client_(std::move(runtime.push_http_client)),
      notifier_(std::move(runtime.notifier)),
      callbacks_(std::move(runtime.callbacks)),
      background_updaters_(std::move(runtime.background_updaters)),
      hooks_(std::move(runtime.hooks)),
      public_room_list_manager_(store_),
      account_data_manager_(server_name_,
                            store_,
                            hooks_.add_global_account_data,
                            notifier_) {
  if (!callbacks_) {
    callbacks_ = std::make_shared<ModuleApiCallbacks>(
        server_name_, clock_, store_, storage_controllers_);
  }

  if (background_updaters_.empty() && store_ && store_->background_updater()) {
    background_updaters_.push_back(store_->background_updater());
  }

  // Предварительно формируем адрес отправителя для send_mail (аналог ModuleApi.__init__).
  if (config_ && config_->email.email_notif_from.has_value()) {
    const std::string formatted = pcp::push::format_percent_template(
        *config_->email.email_notif_from,
        {{"app", config_->email.email_app_name}});
    const auto [realname, addr] = pcp::config::parse_email_addr(formatted);
    (void)realname;
    if (!addr.empty()) {
      from_addr_ = formatted;
    }
  }
}

const std::string& ModuleApi::public_baseurl() const noexcept {
  static const std::string kEmpty;
  return config_ ? config_->server.public_baseurl : kEmpty;
}

const std::string& ModuleApi::email_app_name() const noexcept {
  static const std::string kDefault = "Matrix";
  return config_ ? config_->email.email_app_name : kDefault;
}

const std::optional<std::string>& ModuleApi::worker_name() const noexcept {
  static const std::optional<std::string> kNone;
  return config_ ? config_->worker.worker_name : kNone;
}

const std::optional<std::string>& ModuleApi::worker_app() const noexcept {
  static const std::optional<std::string> kNone;
  return config_ ? config_->worker.worker_app : kNone;
}

const std::optional<std::string>& ModuleApi::custom_template_dir()
    const noexcept {
  static const std::optional<std::string> kNone;
  return config_ ? config_->server.custom_template_directory : kNone;
}

// --- Регистрация колбэков модулей и веб-ресурсов ---

void ModuleApi::register_spam_checker_callbacks(
    SpamCheckerCallbacksConfig config) {
  callbacks_->spam_checker.register_callbacks(std::move(config));
}

void ModuleApi::register_third_party_rules_callbacks(
    ThirdPartyEventRulesCallbacksConfig config) {
  callbacks_->third_party_event_rules.register_callbacks(std::move(config));
}

void ModuleApi::register_account_validity_callbacks(
    AccountValidityCallbacksConfig config) {
  callbacks_->account_validity.register_callbacks(std::move(config));
}

void ModuleApi::register_presence_router_callbacks(
    const PresenceRouterCallbacksConfig& config) {
  if (hooks_.register_presence_router_callbacks) {
    hooks_.register_presence_router_callbacks(config);
    return;
  }
  module_api_logger()->warning(
      "PresenceRouter callback registration hook is not wired in ModuleApi");
}

void ModuleApi::register_password_auth_provider_callbacks(
    const PasswordAuthProviderCallbacksConfig& config) {
  if (config_ && config_->mas.enabled) {
    throw ConfigError(
        "Password auth provider modules cannot be used when OAuth2 delegation "
        "(matrix_authentication_service) is enabled");
  }
  if (hooks_.register_password_auth_provider_callbacks) {
    hooks_.register_password_auth_provider_callbacks(config);
    return;
  }
  module_api_logger()->warning(
      "PasswordAuthProvider callback registration hook is not wired in "
      "ModuleApi");
}

void ModuleApi::register_background_update_controller_callbacks(
    const BackgroundUpdateControllerCallbacksConfig& config) {
  for (const auto& updater : background_updaters_) {
    if (updater) {
      updater->register_update_controller_callbacks(
          config.on_update, config.default_batch_size, config.min_batch_size);
    }
  }
}

void ModuleApi::register_media_repository_callbacks(
    MediaRepositoryCallbacksConfig config) {
  callbacks_->media_repository.register_callbacks(std::move(config));
}

void ModuleApi::register_ratelimit_callbacks(RatelimitCallbacksConfig config) {
  callbacks_->ratelimit.register_callbacks(std::move(config));
}

void ModuleApi::register_federation_callbacks(FederationCallbacksConfig config) {
  callbacks_->federation.register_callbacks(std::move(config));
}

void ModuleApi::register_add_extra_fields_to_unsigned_client_event_callbacks(
    pcp::events::AddExtraFieldsToUnsignedClientEventCallback callback) {
  if (!event_serializer_) {
    throw std::runtime_error(
        "EventClientSerializer is not configured in ModuleApi");
  }
  event_serializer_->register_add_extra_fields_to_unsigned_client_event_callback(
      std::move(callback));
}

void ModuleApi::register_web_resource(
    const std::string& path, std::shared_ptr<pcp::http::RestServlet> resource) {
  if (!hooks_.register_web_resource) {
    throw std::runtime_error(
        "Web resource registration hook is not configured in ModuleApi");
  }
  hooks_.register_web_resource(path, std::move(resource));
}

// --- Пользователи, аутентификация, регистрация, устройства и SSO ---

std::optional<pcp::types::UserInfo> ModuleApi::get_userinfo_by_id(
    const std::string& user_id) const {
  if (!store_ || !store_->registration) {
    return std::nullopt;
  }
  return store_->registration->get_user_by_id(user_id);
}

pcp::api::AuthRequester ModuleApi::get_user_by_req(
    pcp::api::AuthHttpRequest& request,
    bool allow_guest,
    bool allow_expired) const {
  if (!auth_) {
    throw std::runtime_error("Auth provider is not configured in ModuleApi");
  }
  return auth_->get_user_by_req(request, allow_guest, allow_expired);
}

bool ModuleApi::is_user_admin(const std::string& user_id) const {
  if (!store_ || !store_->registration) {
    return false;
  }
  return store_->registration->is_server_admin(user_id);
}

void ModuleApi::set_user_admin(const std::string& user_id, bool admin) const {
  if (!store_ || !store_->registration) {
    throw std::runtime_error("RegistrationStore is not configured in ModuleApi");
  }
  const auto parsed = pcp::types::UserID::from_string(user_id);
  store_->registration->set_server_admin(parsed, admin);
}

std::string ModuleApi::get_qualified_user_id(std::string_view username) const {
  if (pcp::types::UserID::is_valid(username)) {
    return std::string(username);
  }
  return pcp::types::UserID(std::string(username), server_name_).to_string();
}

pcp::storage::ProfileInfo ModuleApi::get_profile_for_user(
    const std::string& localpart) const {
  const pcp::types::UserID target_user(localpart, server_name_);
  if (hooks_.get_profile_for_user) {
    return hooks_.get_profile_for_user(target_user);
  }
  if (!store_ || !store_->profile) {
    throw std::runtime_error("ProfileStore is not configured in ModuleApi");
  }
  return store_->profile->get_profileinfo(target_user);
}

std::vector<pcp::Json> ModuleApi::get_threepids_for_user(
    const std::string& user_id) const {
  std::vector<pcp::Json> result;
  if (!store_ || !store_->registration) {
    return result;
  }
  const auto threepids = store_->registration->user_get_threepids(user_id);
  result.reserve(threepids.size());
  for (const auto& t : threepids) {
    result.push_back(pcp::Json{
        {"medium", t.medium},
        {"address", t.address},
        {"validated_at", t.validated_at},
        {"added_at", t.added_at},
    });
  }
  return result;
}

std::optional<std::string> ModuleApi::check_user_exists(
    const std::string& user_id) const {
  if (hooks_.check_user_exists) {
    return hooks_.check_user_exists(user_id);
  }
  if (!store_ || !store_->registration) {
    return std::nullopt;
  }
  const auto users =
      store_->registration->get_users_by_id_case_insensitive(user_id);
  if (users.empty()) {
    return std::nullopt;
  }
  // Если существует точное совпадение, возвращаем его; иначе первый найденный канонический ID.
  if (users.contains(user_id)) {
    return user_id;
  }
  return users.begin()->first;
}

RegisterUserAndDeviceResult ModuleApi::register_user_and_device(
    const std::string& localpart,
    const std::optional<std::string>& displayname,
    const std::vector<pcp::Json>& emails,
    const std::optional<std::string>& password_hash,
    const std::optional<std::string>& user_type,
    bool admin,
    bool approved) const {
  if (hooks_.register_user_and_device) {
    return hooks_.register_user_and_device(
        localpart, displayname, emails, password_hash, user_type, admin,
        approved);
  }

  const std::string user_id =
      register_user(localpart, displayname, emails, password_hash, user_type,
                    admin, approved);
  const auto dev = register_device(user_id);
  return RegisterUserAndDeviceResult{
      user_id,
      dev.access_token,
      dev.access_token_expiration_ms,
      dev.refresh_token,
  };
}

std::string ModuleApi::register_user(
    const std::string& localpart,
    const std::optional<std::string>& displayname,
    const std::vector<pcp::Json>& emails,
    const std::optional<std::string>& password_hash,
    const std::optional<std::string>& user_type,
    bool admin,
    bool approved,
    const std::optional<std::string>& default_display_name,
    bool inhibit_user_in_use_error) const {
  if (hooks_.register_user) {
    return hooks_.register_user(localpart, displayname, emails, password_hash,
                                user_type, admin, approved,
                                default_display_name,
                                inhibit_user_in_use_error);
  }

  if (!store_ || !store_->registration) {
    throw std::runtime_error(
        "RegistrationStore is not configured in ModuleApi");
  }

  check_username(localpart);
  const std::string user_id =
      pcp::types::UserID(localpart, server_name_).to_string();

  const auto existing = check_user_exists(user_id);
  if (existing.has_value()) {
    if (!inhibit_user_in_use_error) {
      throw SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                         "User ID already taken.", Codes::USER_IN_USE);
    }
    return *existing;
  }

  const std::optional<std::string> effective_displayname =
      displayname.has_value() ? displayname : default_display_name;

  store_->registration->register_user(
      user_id, password_hash, /*was_guest=*/false, /*make_guest=*/false,
      /*appservice_id=*/std::nullopt, effective_displayname, admin, user_type,
      /*shadow_banned=*/false, approved);

  const std::int64_t now_ms = get_current_time_msec();
  for (const auto& email_item : emails) {
    if (email_item.is_string()) {
      store_->registration->user_add_threepid(
          user_id, "email", email_item.get<std::string>(), now_ms, now_ms);
    } else if (email_item.is_object() && email_item.contains("address") &&
               email_item["address"].is_string()) {
      const std::string medium = email_item.value("medium", std::string("email"));
      const std::string address = email_item["address"].get<std::string>();
      const std::int64_t validated_at = email_item.value("validated_at", now_ms);
      const std::int64_t added_at = email_item.value("added_at", now_ms);
      store_->registration->user_add_threepid(user_id, medium, address,
                                              validated_at, added_at);
    }
  }

  callbacks_->account_validity.on_user_registration(user_id);
  return user_id;
}

RegisterDeviceResult ModuleApi::register_device(
    const std::string& user_id,
    const std::optional<std::string>& device_id,
    const std::optional<std::string>& initial_display_name,
    bool is_guest,
    bool should_issue_refresh_token) const {
  if (hooks_.register_device) {
    return hooks_.register_device(user_id, device_id, initial_display_name,
                                  is_guest, should_issue_refresh_token);
  }
  throw std::runtime_error(
      "register_device hook is not configured in ModuleApi");
}

void ModuleApi::record_user_external_id(const std::string& auth_provider,
                                        const std::string& external_id,
                                        const std::string& user_id) const {
  if (!store_ || !store_->registration) {
    throw std::runtime_error(
        "RegistrationStore is not configured in ModuleApi");
  }
  store_->registration->record_user_external_id(auth_provider, external_id,
                                                user_id);
}

std::string ModuleApi::create_login_token(
    const std::string& user_id,
    const std::optional<std::string>& auth_provider_id,
    const std::optional<std::string>& auth_provider_session_id,
    std::optional<std::int64_t> duration_ms) const {
  if (hooks_.create_login_token) {
    return hooks_.create_login_token(user_id, auth_provider_id,
                                     auth_provider_session_id, duration_ms);
  }
  throw std::runtime_error(
      "create_login_token hook is not configured in ModuleApi");
}

void ModuleApi::invalidate_access_token(const std::string& access_token) const {
  std::string user_id;
  std::optional<std::string> device_id;

  if (auth_) {
    const auto requester =
        auth_->get_user_by_access_token(access_token, /*allow_expired=*/true);
    user_id = requester.user_id;
    device_id = requester.device_id;
  } else if (store_ && store_->registration) {
    const auto lookup =
        store_->registration->get_user_by_access_token(access_token);
    if (!lookup.has_value()) {
      throw pcp::api::InvalidClientTokenError("Unrecognised access token");
    }
    user_id = lookup->user_id;
    device_id = lookup->device_id;
  } else {
    throw std::runtime_error(
        "Neither auth nor RegistrationStore is configured in ModuleApi");
  }

  if (device_id.has_value()) {
    if (hooks_.delete_devices) {
      hooks_.delete_devices(user_id, {*device_id});
      return;
    }
    if (store_ && store_->registration) {
      (void)store_->registration->user_delete_access_tokens(
          user_id, std::nullopt, device_id);
      return;
    }
  }

  if (hooks_.delete_access_token) {
    hooks_.delete_access_token(access_token);
    return;
  }
  if (store_ && store_->registration) {
    store_->registration->delete_access_token(access_token);
  }
}

void ModuleApi::complete_sso_login_async(
    const std::string& registered_user_id,
    const std::string& auth_provider_id,
    pcp::http::SynapseRequest& request,
    const std::string& client_redirect_url,
    bool new_user,
    const std::optional<std::string>& auth_provider_session_id) const {
  if (!hooks_.complete_sso_login_async) {
    throw std::runtime_error(
        "complete_sso_login_async hook is not configured in ModuleApi");
  }
  hooks_.complete_sso_login_async(registered_user_id, auth_provider_id, request,
                                  client_redirect_url, new_user,
                                  auth_provider_session_id);
}

void ModuleApi::check_username(const std::string& localpart) const {
  if (hooks_.check_username) {
    hooks_.check_username(localpart);
    return;
  }
  // Базовая проверка формата localpart по спецификации Matrix (как в RegistrationHandler.check_username).
  if (localpart.empty()) {
    throw SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                       "User ID cannot be empty", Codes::INVALID_USERNAME);
  }
  if (localpart[0] == '_' &&
      (!config_ || !config_->registration.allow_underscore_prefixed_localpart)) {
    throw SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                       "User ID may not begin with _", Codes::INVALID_USERNAME);
  }
  for (const unsigned char ch : localpart) {
    const bool valid =
        (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '.' ||
        ch == '_' || ch == '=' || ch == '-' || ch == '/' || ch == '+';
    if (!valid) {
      throw SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "User ID can only contain characters a-z, 0-9, or '=_-./+'",
          Codes::INVALID_USERNAME);
    }
  }
  const std::string qualified =
      pcp::types::UserID(localpart, server_name_).to_string();
  if (qualified.size() > pcp::api::MAX_USERID_LENGTH) {
    throw SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                       "User ID may not be longer than 255 characters",
                       Codes::INVALID_USERNAME);
  }
}

void ModuleApi::store_remote_3pid_association(
    const std::string& user_id,
    const std::string& medium,
    const std::string& address,
    const std::string& id_server) const {
  if (hooks_.store_remote_3pid_association) {
    hooks_.store_remote_3pid_association(user_id, medium, address, id_server);
    return;
  }
  if (!store_ || !store_->registration) {
    throw std::runtime_error(
        "RegistrationStore is not configured in ModuleApi");
  }
  store_->registration->add_user_bound_threepid(user_id, medium, address,
                                                id_server);
}

void ModuleApi::set_displayname(
    const pcp::types::UserID& target_user,
    const std::optional<std::string>& new_displayname,
    bool by_admin,
    std::optional<bool> deactivation) const {
  if (deactivation.has_value()) {
    module_api_logger()->error(
        "The 'deactivation' parameter to ModuleApi.set_displayname is "
        "deprecated and should no longer be used");
  }

  if (hooks_.set_displayname) {
    hooks_.set_displayname(target_user, new_displayname, by_admin,
                           deactivation.value_or(false));
    return;
  }

  if (!store_ || !store_->profile) {
    throw std::runtime_error("ProfileStore is not configured in ModuleApi");
  }
  (void)store_->profile->set_profile_displayname(target_user, new_displayname);
  const auto updated = store_->profile->get_profileinfo(target_user);
  callbacks_->third_party_event_rules.on_profile_update(
      target_user.to_string(), updated, by_admin, deactivation.value_or(false));
}

bool ModuleApi::is_mine(std::string_view id) const noexcept {
  if (id.empty()) {
    return false;
  }
  const std::size_t colon = id.find(':');
  if (colon == std::string_view::npos || colon + 1 >= id.size()) {
    return false;
  }
  return id.substr(colon + 1) == server_name_;
}

bool ModuleApi::is_mine(
    const pcp::types::DomainSpecificString& id) const noexcept {
  return id.domain == server_name_;
}

std::vector<UserIpAndAgent> ModuleApi::get_user_ip_and_agents(
    const std::string& user_id, std::int64_t since_ts) const {
  if (!store_ || !store_->client_ips) {
    return {};
  }

  pcp::types::UserID parsed;
  try {
    parsed = pcp::types::UserID::from_string(user_id);
  } catch (const std::exception&) {
    return {};
  }

  if (!is_mine(parsed)) {
    return {};
  }

  const auto rows = store_->client_ips->get_user_ip_and_agents(parsed, since_ts);
  std::vector<UserIpAndAgent> result;
  result.reserve(rows.size());
  for (const auto& row : rows) {
    // Намеренно исключаем access_token из данных, возвращаемых модулям (как в upstream).
    result.push_back(UserIpAndAgent{row.ip, row.user_agent, row.last_seen});
  }
  return result;
}

std::vector<std::pair<std::string, std::string>>
ModuleApi::get_monthly_active_users_by_service(
    std::optional<std::int64_t> start_timestamp,
    std::optional<std::int64_t> end_timestamp) const {
  if (!store_ || !store_->mau) {
    return {};
  }
  return store_->mau->get_monthly_active_users_by_service(start_timestamp,
                                                          end_timestamp);
}

// --- Комнаты, события, состояние и членство ---

std::vector<pcp::events::EventPtr> ModuleApi::get_state_events_in_room(
    const std::string& room_id,
    const std::vector<pcp::types::StateFilter::TypeStateKeyPair>& types) const {
  const auto state_map = get_room_state(room_id, types);
  std::vector<pcp::events::EventPtr> events;
  events.reserve(state_map.size());
  for (const auto& [key, ev] : state_map) {
    if (ev) {
      events.push_back(ev);
    }
  }
  return events;
}

pcp::types::StateMap<pcp::events::EventPtr> ModuleApi::get_room_state(
    const std::string& room_id,
    const std::optional<
        std::vector<pcp::types::StateFilter::TypeStateKeyPair>>& event_filter)
    const {
  if (!storage_controllers_ || !storage_controllers_->state) {
    return {};
  }

  std::optional<pcp::types::StateFilter> filter;
  if (event_filter.has_value()) {
    filter = pcp::types::StateFilter::from_types(*event_filter);
  }
  return storage_controllers_->state->get_current_state(room_id, filter);
}

pcp::events::EventPtr ModuleApi::update_room_membership(
    const std::string& sender,
    const std::string& target,
    const std::string& room_id,
    const std::string& new_membership,
    const std::optional<pcp::Json>& content,
    const std::optional<std::vector<std::string>>& remote_room_hosts,
    bool ratelimit,
    bool require_consent) const {
  if (!is_mine(sender)) {
    throw std::runtime_error(
        "Tried to update room membership for remote sender: " + sender);
  }

  if (!hooks_.update_membership) {
    throw std::runtime_error(
        "update_membership hook is not configured in ModuleApi");
  }

  const auto sender_uid = pcp::types::UserID::from_string(sender);
  const auto target_uid = pcp::types::UserID::from_string(target);
  const auto requester = pcp::types::create_requester(sender_uid);

  pcp::Json effective_content =
      (content.has_value() && content->is_object()) ? *content
                                                    : pcp::Json::object();

  // Если не указаны displayname или avatar_url, подтягиваем профиль цели
  // (с фолбэком {displayname: localpart, avatar_url: null} при SynapseError,
  // логируя ошибку для кодов != 404 — точный перевод module_api/__init__.py).
  const bool has_avatar = effective_content.contains("avatar_url");
  const bool has_displayname = effective_content.contains("displayname");
  if ((!has_avatar || !has_displayname) && is_mine(target_uid)) {
    pcp::storage::ProfileInfo profile;
    try {
      profile = get_profile_for_user(target_uid.localpart);
    } catch (const SynapseError& e) {
      if (e.code != pcp::api::HttpStatus::NOT_FOUND) {
        module_api_logger()->error(
            "Failed to get profile for " + target + " during "
            "update_room_membership: " +
            e.msg);
      }
      profile.display_name = target_uid.localpart;
      profile.avatar_url = std::nullopt;
    }

    if (!has_avatar && profile.avatar_url.has_value()) {
      effective_content["avatar_url"] = *profile.avatar_url;
    }
    if (!has_displayname && profile.display_name.has_value()) {
      effective_content["displayname"] = *profile.display_name;
    }
  }

  const auto [event_id, stream_id] = hooks_.update_membership(
      requester, target_uid, room_id, new_membership,
      /*txn_id=*/std::nullopt, remote_room_hosts, effective_content,
      /*third_party_signed=*/std::nullopt, ratelimit, require_consent);
  (void)stream_id;

  if (!store_ || !store_->events_worker) {
    return nullptr;
  }
  return store_->events_worker->get_event(event_id);
}

pcp::events::EventPtr ModuleApi::create_and_send_event_into_room(
    const pcp::Json& event_dict) const {
  if (!event_dict.is_object() || !event_dict.contains("sender") ||
      !event_dict["sender"].is_string()) {
    throw std::invalid_argument(
        "event_dict must be a JSON object with a string 'sender' field");
  }

  const std::string sender = event_dict["sender"].get<std::string>();
  if (!is_mine(sender)) {
    throw std::runtime_error(
        "Tried to send event into room for remote sender: " + sender);
  }

  if (!hooks_.create_and_send_nonmember_event) {
    throw std::runtime_error(
        "create_and_send_nonmember_event hook is not configured in ModuleApi");
  }

  const auto requester = pcp::types::create_requester(sender);
  const auto [event, stream_id] = hooks_.create_and_send_nonmember_event(
      requester, event_dict, /*txn_id=*/std::nullopt, /*ratelimit=*/false,
      /*ignore_shadow_ban=*/true);
  (void)stream_id;
  return event;
}

std::optional<std::string> ModuleApi::get_canonical_room_alias(
    const std::string& room_id) const {
  if (!storage_controllers_ || !storage_controllers_->state) {
    return std::nullopt;
  }
  return storage_controllers_->state->get_canonical_alias_for_room(room_id);
}

std::pair<pcp::types::RoomID, std::vector<std::string>>
ModuleApi::lookup_room_alias(const pcp::types::RoomAlias& room_alias) const {
  if (hooks_.lookup_room_alias) {
    return hooks_.lookup_room_alias(room_alias);
  }
  if (!store_ || !store_->directory) {
    throw std::runtime_error("DirectoryStore is not configured in ModuleApi");
  }
  const auto mapping =
      store_->directory->get_association_from_room_alias(room_alias);
  if (!mapping.has_value()) {
    throw pcp::api::NotFoundError(
        "Room alias " + room_alias.to_string() + " not found");
  }
  return {pcp::types::RoomID::from_string(mapping->room_id), mapping->servers};
}

std::pair<std::string, std::optional<std::string>> ModuleApi::create_room(
    const std::string& user_id,
    const pcp::Json& config,
    bool ratelimit) const {
  if (!hooks_.create_room) {
    throw std::runtime_error(
        "create_room hook is not configured in ModuleApi");
  }
  const auto requester = pcp::types::create_requester(user_id);
  return hooks_.create_room(requester, config, ratelimit);
}

void ModuleApi::delete_room(
    const std::string& room_id,
    const std::optional<std::string>& new_room_user_id,
    const std::optional<std::string>& new_room_name,
    const std::optional<std::string>& message,
    const std::optional<pcp::types::Requester>& requester,
    bool block,
    bool purge,
    bool force_purge) const {
  if (!hooks_.shutdown_room) {
    throw std::runtime_error(
        "shutdown_room hook is not configured in ModuleApi");
  }
  hooks_.shutdown_room(room_id, new_room_user_id, new_room_name, message,
                       requester, block, purge, force_purge);
}

// --- Присутствие (presence) ---

void ModuleApi::send_local_online_presence_to(
    const std::set<std::string>& users) const {
  if (config_) {
    const auto& writers = config_->worker.writers.presence;
    const std::string& my_instance = config_->worker.instance_name;
    const bool is_presence_writer =
        std::find(writers.begin(), writers.end(), my_instance) != writers.end();
    if (!is_presence_writer) {
      throw std::runtime_error(
          "send_local_online_presence_to may only be called on the presence "
          "writer instance");
    }
  }

  std::set<std::string> local_users;
  std::set<std::string> remote_hosts;
  for (const auto& user_id : users) {
    if (is_mine(user_id)) {
      local_users.insert(user_id);
    } else {
      const auto parsed = pcp::types::UserID::from_string(user_id);
      remote_hosts.insert(parsed.domain);
    }
  }

  if (hooks_.send_local_online_presence_to) {
    hooks_.send_local_online_presence_to(local_users, remote_hosts);
  }
}

void ModuleApi::set_presence_for_users(
    const std::map<std::string, pcp::api::UserPresenceState>& states) const {
  if (!hooks_.set_presence_for_users) {
    throw std::runtime_error(
        "set_presence_for_users hook is not configured in ModuleApi");
  }
  hooks_.set_presence_for_users(states);
}

// --- Push-уведомления, email, шаблоны и push-правила ---

void ModuleApi::send_http_push_notification(const std::string& user_id,
                                            const std::string& app_id,
                                            const std::string& pushkey,
                                            const pcp::Json& content,
                                            const pcp::Json& tweaks) const {
  if (hooks_.send_http_push_notification) {
    hooks_.send_http_push_notification(user_id, app_id, pushkey, content,
                                       tweaks);
    return;
  }

  // Прямая отправка через хранилище pushers и PushHttpClient, если хук не переопределён.
  if (!store_ || !store_->pushers || !push_http_client_) {
    throw std::runtime_error(
        "send_http_push_notification requires either a handler hook or "
        "PusherStore + PushHttpClient");
  }

  const auto pushers =
      store_->pushers->get_pushers_by_app_id_and_pushkey(app_id, pushkey);
  for (const auto& p : pushers) {
    if (p.user_name != user_id || p.kind != "http") {
      continue;
    }
    if (!p.data.has_value() || !p.data->is_object() ||
        !p.data->contains("url") || !(*p.data)["url"].is_string()) {
      continue;
    }
    const std::string url = (*p.data)["url"].get<std::string>();

    pcp::Json notification = content.is_object() ? content : pcp::Json::object();
    pcp::Json device_entry = pcp::Json{
        {"app_id", app_id},
        {"pushkey", pushkey},
        {"pushkey_ts", p.ts / 1000},
        {"tweaks", tweaks.is_object() ? tweaks : pcp::Json::object()},
    };
    pcp::Json data_minus_url = *p.data;
    data_minus_url.erase("url");
    if (!data_minus_url.empty()) {
      device_entry["data"] = std::move(data_minus_url);
    }
    notification["devices"] = pcp::Json::array({std::move(device_entry)});

    const pcp::Json body = pcp::Json{{"notification", std::move(notification)}};
    const pcp::Json resp = push_http_client_->post_json_get_json(url, body);
    if (resp.is_object() && resp.contains("rejected") &&
        resp["rejected"].is_array() && pusher_pool_) {
      for (const auto& rej : resp["rejected"]) {
        if (rej.is_string() && rej.get<std::string>() == pushkey) {
          pusher_pool_->remove_pusher(app_id, pushkey, user_id);
        }
      }
    }
    return;
  }
}

void ModuleApi::send_mail(
    const std::string& recipient,
    const std::string& subject,
    const std::string& html,
    const std::string& text,
    const std::map<std::string, std::string>& additional_headers) const {
  if (!send_email_handler_) {
    throw std::runtime_error(
        "SendEmailHandler is not configured in ModuleApi");
  }
  if (!from_addr_.has_value()) {
    throw std::runtime_error(
        "Email sending is not configured (missing email_notif_from)");
  }
  send_email_handler_->send_email(recipient, subject, email_app_name(), html,
                                  text, additional_headers);
}

std::vector<pcp::config::LoadedTemplate> ModuleApi::read_templates(
    const std::vector<std::string>& filenames,
    const std::optional<std::vector<std::string>>& custom_template_directories)
    const {
  if (!config_) {
    throw std::runtime_error(
        "HomeServerConfig is not configured in ModuleApi");
  }
  return config_->server.read_templates(filenames, custom_template_directories);
}

void ModuleApi::set_push_rule_action(const std::string& user_id,
                                     const std::string& scope,
                                     const std::string& kind,
                                     const std::string& rule_id,
                                     const pcp::Json& actions) const {
  if (config_ && config_->worker.worker_app.has_value()) {
    throw std::runtime_error(
        "set_push_rule_action can only be called on the main process");
  }
  if (scope != "global") {
    throw InvalidRuleException("Unsupported push rule scope: " + scope);
  }
  check_push_rule_actions(actions);

  if (hooks_.set_push_rule_action) {
    hooks_.set_push_rule_action(user_id, scope, kind, rule_id, actions);
    return;
  }
  throw std::runtime_error(
      "set_push_rule_action hook is not configured in ModuleApi");
}

// --- Кэши, фоновые задачи и таймеры ---

void ModuleApi::register_cached_function(
    const std::string& cache_name,
    pcp::storage::CacheInvalidator invalidator) const {
  {
    std::lock_guard<std::mutex> lock(cache_registry_mutex_);
    module_caches_[cache_name] = invalidator;
  }
  if (store_) {
    store_->register_external_cached_function(cache_name,
                                              std::move(invalidator));
  }
}

void ModuleApi::invalidate_cache(
    const std::string& cache_name,
    const std::vector<pcp::storage::SqlValue>& keys) const {
  pcp::storage::CacheInvalidator local_inv;
  {
    std::lock_guard<std::mutex> lock(cache_registry_mutex_);
    const auto it = module_caches_.find(cache_name);
    if (it != module_caches_.end()) {
      local_inv = it->second;
    }
  }

  if (keys.empty()) {
    if (local_inv.invalidate_all) {
      local_inv.invalidate_all();
    }
  } else {
    if (local_inv.invalidate_local) {
      local_inv.invalidate_local(keys);
    }
  }

  if (store_) {
    const std::optional<pcp::storage::CacheKey> opt_key =
        keys.empty() ? std::nullopt
                     : std::optional<pcp::storage::CacheKey>(keys);
    (void)store_->attempt_to_invalidate_cache(cache_name, opt_key);
    (void)store_->attempt_to_invalidate_all_substore_caches(cache_name, opt_key);
    store_->stream_cache_invalidation(cache_name, opt_key);
  }

  if (hooks_.send_cache_invalidation) {
    hooks_.send_cache_invalidation(cache_name, keys);
  }
}

std::shared_ptr<pcp::util::LoopingCall> ModuleApi::looping_background_call(
    std::function<void()> fn,
    std::int64_t msec,
    bool run_on_all_instances) const {
  if (!run_on_all_instances && !should_run_background_tasks()) {
    return nullptr;
  }
  if (!clock_) {
    throw std::runtime_error("Clock is not configured in ModuleApi");
  }
  const double interval_sec = static_cast<double>(msec) / 1000.0;
  std::string srv = server_name_;
  return clock_->looping_call(
      [fn = std::move(fn), srv = std::move(srv)]() {
        pcp::metrics::run_as_background_process("module_looping_call", srv, fn);
      },
      interval_sec);
}

bool ModuleApi::should_run_background_tasks() const noexcept {
  return config_ ? config_->worker.run_background_tasks : true;
}

std::shared_ptr<pcp::util::DelayedCall> ModuleApi::delayed_background_call(
    std::function<void()> fn, std::int64_t msec) const {
  if (!clock_) {
    throw std::runtime_error("Clock is not configured in ModuleApi");
  }
  const double delay_sec = static_cast<double>(msec) / 1000.0;
  std::string srv = server_name_;
  return clock_->call_later(
      delay_sec,
      [fn = std::move(fn), srv = std::move(srv)]() {
        pcp::metrics::run_as_background_process("module_delayed_call", srv, fn);
      });
}

void ModuleApi::sleep(double seconds) const {
  if (!clock_) {
    throw std::runtime_error("Clock is not configured in ModuleApi");
  }
  clock_->sleep(seconds);
}

std::int64_t ModuleApi::get_current_time_msec() const {
  if (!clock_) {
    throw std::runtime_error("Clock is not configured in ModuleApi");
  }
  return clock_->time_msec();
}

}  // namespace pcp::module_api
