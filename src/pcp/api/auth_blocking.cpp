#include "pcp/api/auth_blocking.hpp"

#include "pcp/logging/logger.hpp"

#include <stdexcept>

namespace pcp::api {

namespace {

std::shared_ptr<pcp::logging::Logger> auth_blocking_logger() {
  return pcp::logging::get_logger("synapse.api.auth_blocking");
}

}  // namespace

bool is_threepid_reserved(
    const std::vector<ReservedThreepid>& reserved_threepids,
    const ReservedThreepid& threepid) noexcept {
  for (const auto& tp : reserved_threepids) {
    if (threepid.medium == tp.medium && threepid.address == tp.address) {
      return true;
    }
  }
  return false;
}

bool is_threepid_reserved(
    const std::vector<ReservedThreepid>& reserved_threepids,
    const pcp::Json& threepid) {
  if (!threepid.is_object()) {
    return false;
  }
  const auto medium_it = threepid.find("medium");
  const auto address_it = threepid.find("address");
  if (medium_it == threepid.end() || address_it == threepid.end() ||
      !medium_it->is_string() || !address_it->is_string()) {
    throw std::invalid_argument(
        "threepid object must contain string 'medium' and 'address' fields");
  }
  ReservedThreepid parsed{
      medium_it->get<std::string>(), address_it->get<std::string>()};
  return is_threepid_reserved(reserved_threepids, parsed);
}

AuthBlocking::AuthBlocking(
    AuthBlockingStoreInterface* store,
    AuthBlockingConfig config,
    ServerNoticesBlockingHook server_notices_hook)
    : store_(store),
      config_(std::move(config)),
      server_notices_hook_(std::move(server_notices_hook)) {}

void AuthBlocking::set_server_notices_hook(ServerNoticesBlockingHook hook) {
  server_notices_hook_ = std::move(hook);
}

void AuthBlocking::set_server_notices_mxid(std::optional<std::string> mxid) {
  config_.server_notices_mxid = std::move(mxid);
}

bool AuthBlocking::is_mine_server_name(std::string_view name) const {
  if (config_.is_mine_server_name) {
    return config_.is_mine_server_name(name);
  }
  return !config_.server_name.empty() && name == config_.server_name;
}

void AuthBlocking::notify_server_notices(
    const std::optional<std::string>& user_id,
    std::string_view limit_type) const {
  if (!server_notices_hook_ || !user_id.has_value() || user_id->empty()) {
    return;
  }
  try {
    server_notices_hook_(*user_id, limit_type, config_.admin_contact);
  } catch (const std::exception& e) {
    auth_blocking_logger()->warning(
        std::string("Server notices hook failed during auth blocking: ") +
        e.what());
  }
}

void AuthBlocking::check_auth_blocking(
    const std::optional<std::string>& user_id,
    const std::optional<ReservedThreepid>& threepid,
    const std::optional<std::string>& user_type,
    const std::optional<AuthBlockingRequester>& requester) const {
  if (requester.has_value() && user_id.has_value() && !user_id->empty()) {
    throw std::invalid_argument(
        "Passed in both 'user_id' and 'requester' to 'check_auth_blocking'");
  }

  std::optional<std::string> effective_user_id = user_id;

  if (requester.has_value()) {
    const std::string& auth_entity = requester->authenticated_entity;
    if (!auth_entity.empty() && auth_entity[0] == '@') {
      effective_user_id = auth_entity;
    } else if (is_mine_server_name(auth_entity)) {
      // Никогда не блокируем сам домашний сервер при действиях от имени пользователей.
      return;
    }

    if (requester->app_service_id.has_value() &&
        !requester->app_service_id->empty() &&
        !config_.track_appservice_user_ips) {
      // Сервисы приложений подпадают под лимиты MAU только при включённом
      // track_appservice_user_ips.
      return;
    }
  }

  // Никогда не блокируем пользователя Server Notices или пользователей типа support,
  // иначе сервер не сможет отправлять системные уведомления при блокировке.
  if (effective_user_id.has_value()) {
    if (config_.server_notices_mxid.has_value() &&
        *effective_user_id == *config_.server_notices_mxid) {
      return;
    }
    if (store_ != nullptr && store_->is_support_user(*effective_user_id)) {
      return;
    }
  }

  if (config_.hs_disabled) {
    notify_server_notices(effective_user_id, LimitBlockingTypes::HS_DISABLED);
    throw ResourceLimitError(
        HttpStatus::FORBIDDEN,
        config_.hs_disabled_message,
        Codes::RESOURCE_LIMIT_EXCEEDED,
        config_.admin_contact,
        std::string(LimitBlockingTypes::HS_DISABLED));
  }

  if (config_.limit_usage_by_mau) {
    const bool has_user_id =
        effective_user_id.has_value() && !effective_user_id->empty();
    if (has_user_id && threepid.has_value()) {
      throw std::invalid_argument(
          "user_id and threepid must not both be set in 'check_auth_blocking'");
    }

    if (has_user_id) {
      // Пользователи, уже входящие в текущую когорту MAU или имеющие статус trial, допускаются.
      if (store_ != nullptr) {
        const auto timestamp =
            store_->user_last_seen_monthly_active(*effective_user_id);
        if (timestamp.has_value()) {
          return;
        }
        if (store_->is_trial_user(*effective_user_id)) {
          return;
        }
      }
    } else if (threepid.has_value()) {
      // Если пользователь ещё не создан, но регистрируется с зарезервированным 3PID — пропускаем.
      if (is_threepid_reserved(
              config_.mau_limits_reserved_threepids, *threepid)) {
        return;
      }
    } else if (user_type.has_value() && *user_type == UserTypes::SUPPORT) {
      // Пользователи типа support исключены из проверки MAU при регистрации.
      return;
    }

    const std::int64_t current_mau =
        (store_ != nullptr) ? store_->get_monthly_active_count() : 0;
    if (current_mau >= config_.max_mau_value) {
      notify_server_notices(
          effective_user_id, LimitBlockingTypes::MONTHLY_ACTIVE_USER);
      throw ResourceLimitError(
          HttpStatus::FORBIDDEN,
          "Monthly Active User Limit Exceeded",
          Codes::RESOURCE_LIMIT_EXCEEDED,
          config_.admin_contact,
          std::string(LimitBlockingTypes::MONTHLY_ACTIVE_USER));
    }
  }
}

void AuthBlocking::check_auth_blocking_json(
    const std::optional<std::string>& user_id,
    const std::optional<pcp::Json>& threepid,
    const std::optional<std::string>& user_type,
    const std::optional<AuthBlockingRequester>& requester) const {
  std::optional<ReservedThreepid> parsed_threepid;
  if (threepid.has_value() && !threepid->is_null()) {
    if (!threepid->is_object()) {
      throw std::invalid_argument("threepid must be a JSON object");
    }
    const auto medium_it = threepid->find("medium");
    const auto address_it = threepid->find("address");
    if (medium_it == threepid->end() || address_it == threepid->end() ||
        !medium_it->is_string() || !address_it->is_string()) {
      throw std::invalid_argument(
          "threepid object must contain string 'medium' and 'address' fields");
    }
    parsed_threepid = ReservedThreepid{
        medium_it->get<std::string>(), address_it->get<std::string>()};
  }
  check_auth_blocking(user_id, parsed_threepid, user_type, requester);
}

}  // namespace pcp::api
