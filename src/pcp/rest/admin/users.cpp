// Реализация административных REST-сервлетов управления пользователями,
// устройствами, проверкой доступности имени пользователя, жалобами на пользователей
// и версией сервера PCP Server.
//
// Перевод synapse/rest/admin/{_base.py, __init__.py (VersionServlet), users.py,
// devices.py, username_available.py, user_reports.py} (Matrix Synapse v1.167.1).

#include "pcp/rest/admin/users.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/urls.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/handlers/admin_misc.hpp"
#include "pcp/handlers/auth.hpp"
#include "pcp/handlers/device.hpp"
#include "pcp/handlers/identity_email.hpp"
#include "pcp/handlers/profile_account_data.hpp"
#include "pcp/handlers/register_account.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/module_api/module_api.hpp"
#include "pcp/push/pushers.hpp"
#include "pcp/server.hpp"
#include "pcp/storage/databases/main/account_data.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/end_to_end_keys.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/push_rule_pusher.hpp"
#include "pcp/storage/databases/main/registration.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/storage/databases/main/stats_mau_metrics.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/stringutils.hpp"
#include "pcp/util/task_scheduler.hpp"
#include "pcp/version.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace pcp::rest::admin {

namespace {

using pcp::api::Codes;
using pcp::api::Direction;
using pcp::api::HttpStatus;
using pcp::api::NotFoundError;
using pcp::api::ProfileFields;
using pcp::api::SynapseError;
using pcp::http::CompiledRoutePattern;
using pcp::http::HttpServer;
using pcp::http::JsonResource;
using pcp::http::ServletResult;
using pcp::http::SynapseRequest;
using pcp::http::assert_params_in_dict;
using pcp::http::parse_and_validate_json_object_from_request;
using pcp::http::parse_boolean;
using pcp::http::parse_enum;
using pcp::http::parse_integer;
using pcp::http::parse_integer_required;
using pcp::http::parse_json_object_from_request;
using pcp::http::parse_string;
using pcp::http::parse_string_required;
using pcp::http::parse_strings_from_args;
using pcp::storage::main::UserSortOrder;
using pcp::types::UserID;
using pcp::util::TaskStatus;

[[nodiscard]] std::shared_ptr<pcp::logging::Logger> users_logger() {
  return pcp::logging::get_logger("synapse.rest.admin.users");
}

// Выделенный отладочный логгер регистрации, активный только при явной настройке уровня.
[[nodiscard]] std::shared_ptr<pcp::logging::ExplicitlyConfiguredLogger>
user_registration_sensitive_debug_logger() {
  return pcp::logging::get_explicitly_configured_logger(
      "synapse.rest.admin.users.registration_debug");
}

// Извлекает именованный захват URL из SynapseRequest (пустая строка при отсутствии).
[[nodiscard]] std::string capture_or_empty(const SynapseRequest& request,
                                           const std::string& key) {
  const auto it = request.path_captures.find(key);
  if (it == request.path_captures.end()) {
    return {};
  }
  return it->second;
}

// Проверяет истинность JSON-значения по семантике Python bool(value).
[[nodiscard]] bool json_truthy(const pcp::Json& value) noexcept {
  if (value.is_null()) {
    return false;
  }
  if (value.is_boolean()) {
    return value.get<bool>();
  }
  if (value.is_number_integer()) {
    return value.get<std::int64_t>() != 0;
  }
  if (value.is_number_unsigned()) {
    return value.get<std::uint64_t>() != 0;
  }
  if (value.is_number_float()) {
    return value.get<double>() != 0.0;
  }
  if (value.is_string()) {
    return !value.get_ref<const std::string&>().empty();
  }
  if (value.is_array() || value.is_object()) {
    return !value.empty();
  }
  return false;
}

// Проверяет, является ли JSON-значение строгим целым числом (не bool и не float).
[[nodiscard]] bool is_strict_int(const pcp::Json& value) noexcept {
  return !value.is_boolean() &&
         (value.is_number_integer() || value.is_number_unsigned());
}

// Преобразует бинарный буфер в шестнадцатеричную строку в нижнем регистре.
[[nodiscard]] std::string bytes_to_hex_lower(const std::uint8_t* data,
                                             std::size_t len) {
  static constexpr char kHexDigits[] = "0123456789abcdef";
  std::string out;
  out.resize(len * 2);
  for (std::size_t i = 0; i < len; ++i) {
    out[i * 2] = kHexDigits[(data[i] >> 4) & 0x0F];
    out[i * 2 + 1] = kHexDigits[data[i] & 0x0F];
  }
  return out;
}

// Приводит ASCII-буквы строки к нижнему регистру (для localpart при регистрации).
[[nodiscard]] std::string to_ascii_lower(std::string_view input) {
  std::string out(input);
  for (char& ch : out) {
    if (ch >= 'A' && ch <= 'Z') {
      ch = static_cast<char>(ch - 'A' + 'a');
    }
  }
  return out;
}

// Строго разбирает строковый целочисленный идентификатор жалобы (аналог int(report_id) >= 0).
[[nodiscard]] std::int64_t parse_non_negative_report_id(
    std::string_view raw,
    std::string_view error_message) {
  std::size_t start = 0;
  std::size_t end = raw.size();
  while (start < end &&
         std::isspace(static_cast<unsigned char>(raw[start])) != 0) {
    ++start;
  }
  while (end > start &&
         std::isspace(static_cast<unsigned char>(raw[end - 1])) != 0) {
    --end;
  }
  if (start == end) {
    throw SynapseError(HttpStatus::BAD_REQUEST, error_message,
                       Codes::INVALID_PARAM);
  }
  std::string_view trimmed = raw.substr(start, end - start);
  if (trimmed.front() == '+') {
    trimmed.remove_prefix(1);
    if (trimmed.empty() || trimmed.front() == '-' || trimmed.front() == '+') {
      throw SynapseError(HttpStatus::BAD_REQUEST, error_message,
                         Codes::INVALID_PARAM);
    }
  }

  std::int64_t value = 0;
  const char* const begin_ptr = trimmed.data();
  const char* const end_ptr = trimmed.data() + trimmed.size();
  const auto [ptr, ec] = std::from_chars(begin_ptr, end_ptr, value);
  if (ec != std::errc{} || ptr != end_ptr || value < 0) {
    throw SynapseError(HttpStatus::BAD_REQUEST, error_message,
                       Codes::INVALID_PARAM);
  }
  return value;
}

// Проверяет, что значение входит в перечень допустимых user_type сервера.
[[nodiscard]] bool is_allowed_user_type(
    const std::vector<std::string>& allowed,
    std::string_view user_type) noexcept {
  return std::find(allowed.begin(), allowed.end(), user_type) != allowed.end();
}

}  // namespace

// ============================================================================
// Базовые хелперы Admin API (_base.py)
// ============================================================================

std::vector<CompiledRoutePattern> admin_patterns(std::string_view path_regex,
                                                 std::string_view version) {
  return {CompiledRoutePattern(
      pcp::api::admin_pattern_string(path_regex, version))};
}

pcp::types::Requester to_types_requester(
    const pcp::api::AuthRequester& auth_requester) {
  pcp::types::StrCollection scope_vec(auth_requester.scope.begin(),
                                      auth_requester.scope.end());
  return pcp::types::create_requester(
      auth_requester.user_id, auth_requester.access_token_id,
      auth_requester.is_guest, scope_vec, auth_requester.shadow_banned,
      auth_requester.device_id, auth_requester.app_service_id,
      auth_requester.effective_authenticated_entity());
}

pcp::api::AuthRequester to_auth_requester(
    const pcp::types::Requester& requester) {
  std::unordered_set<std::string> scope_set(requester.scope.begin(),
                                            requester.scope.end());
  return pcp::api::create_auth_requester(
      requester.user_id, requester.access_token_id, requester.is_guest,
      std::move(scope_set), requester.shadow_banned, requester.device_id,
      requester.app_service_id, requester.authenticated_entity);
}

std::pair<pcp::types::Requester, pcp::api::AuthRequester>
authenticate_requester(pcp::api::BaseAuth& auth,
                       SynapseRequest& request,
                       bool allow_guest) {
  auto auth_req = request.to_auth_http_request();
  pcp::api::AuthRequester auth_requester =
      auth.get_user_by_req(auth_req, allow_guest);
  pcp::types::Requester types_requester = to_types_requester(auth_requester);
  if (std::holds_alternative<std::monostate>(request.get_requester())) {
    request.set_requester(types_requester);
  }
  return {std::move(types_requester), std::move(auth_requester)};
}

void assert_user_is_admin(pcp::api::BaseAuth& auth,
                          const pcp::api::AuthRequester& requester) {
  if (!auth.is_server_admin(requester)) {
    throw pcp::api::AuthError(HttpStatus::FORBIDDEN,
                              "You are not a server admin");
  }
}

void assert_user_is_admin(pcp::api::BaseAuth& auth,
                          const pcp::types::Requester& requester) {
  assert_user_is_admin(auth, to_auth_requester(requester));
}

pcp::types::Requester assert_requester_is_admin(pcp::api::BaseAuth& auth,
                                                SynapseRequest& request) {
  auto [types_requester, auth_requester] =
      authenticate_requester(auth, request);
  assert_user_is_admin(auth, auth_requester);
  return types_requester;
}

// ============================================================================
// VersionServlet (__init__.py)
// ============================================================================

VersionServlet::VersionServlet(pcp::HomeServer& /*hs*/)
    : res_(pcp::Json{{"server_version", std::string(pcp::SYNAPSE_VERSION)}}) {
  PATTERN = admin_patterns("/server_version$");
}

ServletResult VersionServlet::on_GET(SynapseRequest& /*request*/) {
  return std::make_pair(HttpStatus::OK, res_);
}

// ============================================================================
// UsersRestServletV2 & UsersRestServletV3 (users.py)
// ============================================================================

UsersRestServletV2::UsersRestServletV2(pcp::HomeServer& hs)
    : store_(hs.get_datastore()),
      auth_(hs.get_auth()),
      admin_handler_(hs.get_admin_handler()),
      msc3866_enabled_(hs.config().experimental.msc3866.enabled),
      auth_delegation_enabled_(hs.config().mas.enabled) {
  PATTERN = admin_patterns("/users$", "v2");
}

std::optional<bool> UsersRestServletV2::parse_parameter_deactivated(
    const SynapseRequest& request) const {
  // В v2: если `deactivated=true` — не фильтровать (nullopt), иначе исключать деактивированных (false).
  const auto val = parse_boolean(request, "deactivated");
  if (val.has_value() && *val) {
    return std::nullopt;
  }
  return false;
}

ServletResult UsersRestServletV2::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::int64_t start = parse_integer(request, "from", 0).value_or(0);
  const std::int64_t limit = parse_integer(request, "limit", 100).value_or(100);

  const auto user_id = parse_string(request, "user_id");
  const auto name = parse_string(request, "name", std::nullopt, false,
                                 std::nullopt, "utf-8");

  const bool guests = parse_boolean(request, "guests", true).value_or(true);
  if (auth_delegation_enabled_ && guests) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "The guests parameter is not supported when delegating to MAS.",
        Codes::INVALID_PARAM);
  }

  const auto deactivated = parse_parameter_deactivated(request);
  const bool locked = parse_boolean(request, "locked", false).value_or(false);
  const auto admins = parse_boolean(request, "admins");

  // При отключённом MSC3866 фильтрация по столбцу `approved` не применяется.
  const bool approved =
      msc3866_enabled_ ? parse_boolean(request, "approved", true).value_or(true)
                       : true;

  static const std::vector<std::string> kAllowedOrderBy = {
      std::string(pcp::storage::main::user_sort_order_to_string(
          UserSortOrder::NAME)),
      std::string(pcp::storage::main::user_sort_order_to_string(
          UserSortOrder::DISPLAYNAME)),
      std::string(pcp::storage::main::user_sort_order_to_string(
          UserSortOrder::GUEST)),
      std::string(pcp::storage::main::user_sort_order_to_string(
          UserSortOrder::ADMIN)),
      std::string(pcp::storage::main::user_sort_order_to_string(
          UserSortOrder::DEACTIVATED)),
      std::string(pcp::storage::main::user_sort_order_to_string(
          UserSortOrder::USER_TYPE)),
      std::string(pcp::storage::main::user_sort_order_to_string(
          UserSortOrder::AVATAR_URL)),
      std::string(pcp::storage::main::user_sort_order_to_string(
          UserSortOrder::SHADOW_BANNED)),
      std::string(pcp::storage::main::user_sort_order_to_string(
          UserSortOrder::CREATION_TS)),
      std::string(pcp::storage::main::user_sort_order_to_string(
          UserSortOrder::LAST_SEEN_TS)),
      std::string(pcp::storage::main::user_sort_order_to_string(
          UserSortOrder::LOCKED)),
  };

  const std::string order_by =
      parse_string(request, "order_by",
                   std::string(pcp::storage::main::user_sort_order_to_string(
                       UserSortOrder::NAME)),
                   false, kAllowedOrderBy)
          .value_or(std::string(pcp::storage::main::user_sort_order_to_string(
              UserSortOrder::NAME)));

  const Direction direction =
      parse_enum<Direction>(request, "dir", Direction::FORWARDS)
          .value_or(Direction::FORWARDS);

  const auto not_user_types =
      parse_strings_from_args(request.query_params, "not_user_type");

  const auto [users, total] = store_->get_users_paginate(
      start, limit, user_id, name, guests, deactivated, admins, order_by,
      direction, approved, not_user_types, locked);

  pcp::Json users_json = pcp::Json::array();
  for (const auto& u : users) {
    pcp::Json item = u.to_json();
    if (!msc3866_enabled_) {
      item.erase("approved");
    }
    users_json.push_back(std::move(item));
  }

  pcp::Json ret = {
      {"users", std::move(users_json)},
      {"total", total},
  };
  if ((start + limit) < total) {
    ret["next_token"] =
        std::to_string(start + static_cast<std::int64_t>(users.size()));
  }

  return std::make_pair(HttpStatus::OK, std::move(ret));
}

UsersRestServletV3::UsersRestServletV3(pcp::HomeServer& hs)
    : UsersRestServletV2(hs) {
  PATTERN = admin_patterns("/users$", "v3");
}

std::optional<bool> UsersRestServletV3::parse_parameter_deactivated(
    const SynapseRequest& request) const {
  return parse_boolean(request, "deactivated");
}

// ============================================================================
// UserRestServletV2Get & UserRestServletV2 (users.py)
// ============================================================================

UserRestServletV2Get::UserRestServletV2Get(pcp::HomeServer& hs)
    : hs_(hs),
      auth_(hs.get_auth()),
      admin_handler_(hs.get_admin_handler()),
      store_(hs.get_datastore()),
      auth_handler_(hs.get_auth_handler()),
      profile_handler_(hs.get_profile_handler()),
      set_password_handler_(hs.get_set_password_handler()),
      deactivate_account_handler_(hs.get_deactivate_account_handler()),
      registration_handler_(hs.get_registration_handler()),
      pusher_pool_(hs.get_pusherpool()),
      msc3866_enabled_(hs.config().experimental.msc3866.enabled),
      all_user_types_(hs.config().user_types.all_user_types),
      auth_delegation_enabled_(hs.config().mas.enabled) {
  PATTERN = admin_patterns("/users/(?P<user_id>[^/]*)$", "v2");
}

ServletResult UserRestServletV2Get::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string user_id = capture_or_empty(request, "user_id");
  const UserID target_user = UserID::from_string(user_id);
  if (!hs_.is_mine(target_user)) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Can only look up local users");
  }

  const auto user_info = admin_handler_->get_user(target_user);
  if (!user_info.has_value()) {
    throw NotFoundError("User not found");
  }

  return std::make_pair(HttpStatus::OK, *user_info);
}

UserRestServletV2::UserRestServletV2(pcp::HomeServer& hs)
    : UserRestServletV2Get(hs) {}

ServletResult UserRestServletV2::on_PUT(SynapseRequest& request) {
  auto [requester, auth_requester] = authenticate_requester(*auth_, request);
  assert_user_is_admin(*auth_, auth_requester);

  const std::string raw_user_id = capture_or_empty(request, "user_id");
  const UserID target_user = UserID::from_string(raw_user_id);
  const pcp::Json body = parse_json_object_from_request(request);

  if (!hs_.is_mine(target_user)) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "This endpoint can only be used with local users");
  }

  auto user = admin_handler_->get_user(target_user);
  std::string user_id = target_user.to_string();

  // Валидация 3PID-записей (если переданы).
  bool has_threepids = false;
  std::set<std::pair<std::string, std::string>> new_threepids;
  if (body.contains("threepids") && !body.at("threepids").is_null()) {
    const auto& threepids = body.at("threepids");
    if (!threepids.is_array()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "'threepids' must be a list", Codes::BAD_JSON);
    }
    has_threepids = true;
    for (const auto& tp : threepids) {
      if (!tp.is_object()) {
        throw SynapseError(HttpStatus::BAD_REQUEST,
                           "Each threepid entry must be an object",
                           Codes::BAD_JSON);
      }
      assert_params_in_dict(tp, {"medium", "address"});
      if (!tp.at("medium").is_string() || !tp.at("address").is_string()) {
        throw SynapseError(HttpStatus::BAD_REQUEST,
                           "Threepid 'medium' and 'address' must be strings",
                           Codes::BAD_JSON);
      }
      new_threepids.emplace(tp.at("medium").get<std::string>(),
                            tp.at("address").get<std::string>());
    }
  }

  // Валидация external_ids (если переданы).
  bool has_external_ids = false;
  std::vector<std::pair<std::string, std::string>> new_external_ids;
  if (body.contains("external_ids") && !body.at("external_ids").is_null()) {
    const auto& external_ids = body.at("external_ids");
    if (!external_ids.is_array()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "'external_ids' must be a list", Codes::BAD_JSON);
    }
    has_external_ids = true;
    new_external_ids.reserve(external_ids.size());
    for (const auto& ext : external_ids) {
      if (!ext.is_object()) {
        throw SynapseError(HttpStatus::BAD_REQUEST,
                           "Each external_id entry must be an object",
                           Codes::BAD_JSON);
      }
      assert_params_in_dict(ext, {"auth_provider", "external_id"});
      if (!ext.at("auth_provider").is_string() ||
          !ext.at("external_id").is_string()) {
        throw SynapseError(
            HttpStatus::BAD_REQUEST,
            "'auth_provider' and 'external_id' must be strings",
            Codes::BAD_JSON);
      }
      new_external_ids.emplace_back(ext.at("auth_provider").get<std::string>(),
                                    ext.at("external_id").get<std::string>());
    }
  }

  // Проверка user_type.
  std::optional<std::string> user_type;
  if (body.contains("user_type") && !body.at("user_type").is_null()) {
    if (!body.at("user_type").is_string() ||
        !is_allowed_user_type(all_user_types_,
                              body.at("user_type").get_ref<const std::string&>())) {
      throw SynapseError(HttpStatus::BAD_REQUEST, "Invalid user type");
    }
    user_type = body.at("user_type").get<std::string>();
  }

  bool set_admin_to = false;
  if (body.contains("admin")) {
    if (!body.at("admin").is_boolean()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "Param 'admin' must be a boolean, if given",
                         Codes::BAD_JSON);
    }
    set_admin_to = body.at("admin").get<bool>();
  }

  std::optional<std::string> password;
  if (body.contains("password") && !body.at("password").is_null()) {
    if (!body.at("password").is_string() ||
        body.at("password").get_ref<const std::string&>().size() > 512) {
      throw SynapseError(HttpStatus::BAD_REQUEST, "Invalid password");
    }
    password = body.at("password").get<std::string>();
  }

  bool logout_devices = true;
  if (body.contains("logout_devices")) {
    if (!body.at("logout_devices").is_boolean()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "'logout_devices' parameter is not of type boolean");
    }
    logout_devices = body.at("logout_devices").get<bool>();
  }

  bool deactivate = false;
  if (body.contains("deactivated")) {
    if (!body.at("deactivated").is_boolean()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "'deactivated' parameter is not of type boolean");
    }
    deactivate = body.at("deactivated").get<bool>();
  }

  bool lock = false;
  if (body.contains("locked")) {
    if (!body.at("locked").is_boolean()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "'locked' parameter is not of type boolean");
    }
    lock = body.at("locked").get<bool>();
  }

  if (deactivate && lock) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "An user can't be deactivated and locked");
  }

  std::optional<bool> approved;
  if (body.contains("approved") && msc3866_enabled_) {
    if (!body.at("approved").is_boolean()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "'approved' parameter is not of type boolean");
    }
    approved = body.at("approved").get<bool>();
  }

  if (user.has_value()) {
    // Изменение существующего пользователя.
    if (body.contains("displayname")) {
      profile_handler_->dispatch_set_profile_field(
          target_user, requester, std::string(ProfileFields::DISPLAYNAME),
          body.at("displayname"), /*by_admin=*/true);
    }

    if (has_threepids) {
      const auto existing_tp = store_->registration->user_get_threepids(user_id);
      std::set<std::pair<std::string, std::string>> cur_threepids;
      for (const auto& tp : existing_tp) {
        cur_threepids.emplace(tp.medium, tp.address);
      }

      // Удаляем отсутствующие в новом списке 3PID.
      for (const auto& [medium, address] : cur_threepids) {
        if (new_threepids.contains({medium, address})) {
          continue;
        }
        try {
          (void)hs_.get_identity_handler()->try_unbind_threepid(
              user_id, pcp::Json{{"medium", medium}, {"address", address}});
        } catch (const std::exception&) {
          users_logger()->exception("Failed to remove threepids");
          throw SynapseError(HttpStatus::INTERNAL_SERVER_ERROR,
                             "Failed to remove threepids");
        }
        auth_handler_->delete_local_threepid(user_id, medium, address);
      }

      // Добавляем новые 3PID.
      const std::int64_t current_time = hs_.get_clock().time_msec();
      for (const auto& [medium, address] : new_threepids) {
        if (cur_threepids.contains({medium, address})) {
          continue;
        }
        auth_handler_->add_threepid(user_id, medium, address, current_time);
      }
    }

    if (has_external_ids) {
      try {
        store_->registration->replace_user_external_id(new_external_ids,
                                                       user_id);
      } catch (const pcp::storage::main::ExternalIDReuseException&) {
        throw SynapseError(HttpStatus::CONFLICT,
                           "External id is already in use.");
      }
    }

    if (body.contains("avatar_url")) {
      profile_handler_->dispatch_set_profile_field(
          target_user, requester, std::string(ProfileFields::AVATAR_URL),
          body.at("avatar_url"), /*by_admin=*/true);
    }

    if (body.contains("admin")) {
      const bool current_admin = user->value("admin", false);
      if (set_admin_to != current_admin) {
        const UserID auth_user = requester.user();
        if (target_user == auth_user && !set_admin_to) {
          throw SynapseError(HttpStatus::BAD_REQUEST,
                             "You may not demote yourself.");
        }
        store_->registration->set_server_admin(target_user, set_admin_to);
      }
    }

    if (password.has_value()) {
      const std::string new_password_hash = auth_handler_->hash(*password);
      set_password_handler_->set_password(target_user.to_string(),
                                          new_password_hash, logout_devices,
                                          requester);
    }

    if (body.contains("deactivated")) {
      const bool current_deactivated = user->value("deactivated", false);
      if (deactivate && !current_deactivated) {
        (void)deactivate_account_handler_->deactivate_account(
            target_user.to_string(), /*erase_data=*/false, requester,
            std::nullopt, /*by_admin=*/true);
      } else if (!deactivate && current_deactivated) {
        deactivate_account_handler_->activate_account(target_user.to_string());
      }
    }

    if (body.contains("locked")) {
      const bool current_locked = user->value("locked", false);
      if (lock && !current_locked) {
        store_->registration->set_user_locked_status(user_id, true);
      } else if (!lock && current_locked) {
        store_->registration->set_user_locked_status(user_id, false);
      }
    }

    if (body.contains("user_type")) {
      store_->registration->set_user_type(target_user, user_type);
    }

    if (approved.has_value()) {
      store_->registration->update_user_approval_status(target_user, *approved);
    }

    const auto updated_user = admin_handler_->get_user(target_user);
    if (!updated_user.has_value()) {
      throw NotFoundError("User not found");
    }

    return std::make_pair(HttpStatus::OK, *updated_user);
  }

  // Создание нового пользователя.
  if (auth_delegation_enabled_) {
    throw SynapseError(
        HttpStatus::FORBIDDEN,
        "User creation via the Admin API is not available when "
        "Synapse is delegating authentication to MAS. Create the "
        "user via MAS instead.",
        Codes::FORBIDDEN);
  }

  std::optional<std::string> displayname;
  if (body.contains("displayname") && !body.at("displayname").is_null()) {
    if (!body.at("displayname").is_string()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "'displayname' must be a string", Codes::BAD_JSON);
    }
    displayname = body.at("displayname").get<std::string>();
  }

  bool new_user_approved = true;
  if (msc3866_enabled_ && approved.has_value()) {
    new_user_approved = *approved;
  }

  // RegistrationHandler::register_user принимает открытый пароль и хеширует его сам.
  pcp::handlers::RegisterUserOptions reg_opts;
  reg_opts.localpart = target_user.localpart;
  reg_opts.password = password;
  reg_opts.admin = set_admin_to;
  reg_opts.default_display_name = displayname;
  reg_opts.user_type = user_type;
  reg_opts.by_admin = true;
  reg_opts.approved = new_user_approved;

  user_id = registration_handler_->register_user(reg_opts);

  if (has_threepids) {
    const std::int64_t current_time = hs_.get_clock().time_msec();
    for (const auto& [medium, address] : new_threepids) {
      auth_handler_->add_threepid(user_id, medium, address, current_time);
      if (hs_.config().email.email_enable_notifs &&
          hs_.config().email.email_notif_for_new_users && medium == "email") {
        (void)pusher_pool_->add_or_update_pusher(
            user_id, "email", "m.email", "Email Notifications", address,
            address, std::nullopt, pcp::Json::object());
      }
    }
  }

  if (has_external_ids) {
    try {
      for (const auto& [auth_provider, external_id] : new_external_ids) {
        store_->registration->record_user_external_id(auth_provider,
                                                      external_id, user_id);
      }
    } catch (const pcp::storage::main::ExternalIDReuseException&) {
      throw SynapseError(HttpStatus::CONFLICT,
                         "External id is already in use.");
    }
  }

  if (body.contains("avatar_url") && body.at("avatar_url").is_string()) {
    profile_handler_->dispatch_set_profile_field(
        target_user, requester, std::string(ProfileFields::AVATAR_URL),
        body.at("avatar_url"), /*by_admin=*/true);
  }

  const auto user_info_dict = admin_handler_->get_user(target_user);
  if (!user_info_dict.has_value()) {
    throw NotFoundError("User not found");
  }

  return std::make_pair(HttpStatus::CREATED, *user_info_dict);
}

// ============================================================================
// UserRegisterServlet (users.py)
// ============================================================================

UserRegisterServlet::UserRegisterServlet(pcp::HomeServer& hs)
    : hs_(hs),
      auth_handler_(hs.get_auth_handler()),
      registration_handler_(hs.get_registration_handler()),
      clock_(hs.get_clock()),
      all_user_types_(hs.config().user_types.all_user_types) {
  PATTERN = admin_patterns("/register$");
}

void UserRegisterServlet::clear_old_nonces_locked(std::int64_t now_sec) {
  for (auto it = nonces_.begin(); it != nonces_.end();) {
    if (now_sec - it->second > NONCE_TIMEOUT) {
      it = nonces_.erase(it);
    } else {
      ++it;
    }
  }
}

pcp::Json UserRegisterServlet::create_registration_details(
    const std::string& user_id,
    const pcp::Json& params,
    bool should_issue_refresh_token) const {
  pcp::Json result = {
      {"user_id", user_id},
      {"home_server", hs_.get_hostname()},
  };

  const bool inhibit_login =
      params.contains("inhibit_login") && json_truthy(params.at("inhibit_login"));
  const bool require_approval =
      hs_.config().experimental.msc3866.enabled &&
      hs_.config().experimental.msc3866.require_approval_for_new_accounts;

  if (!inhibit_login && !require_approval) {
    std::optional<std::string> device_id;
    if (params.contains("device_id") && params.at("device_id").is_string()) {
      device_id = params.at("device_id").get<std::string>();
    }
    std::optional<std::string> initial_display_name;
    if (params.contains("initial_device_display_name") &&
        params.at("initial_device_display_name").is_string()) {
      initial_display_name =
          params.at("initial_device_display_name").get<std::string>();
    }

    const auto dev = registration_handler_->register_device(
        user_id, device_id, initial_display_name, /*is_guest=*/false,
        should_issue_refresh_token);

    result["access_token"] = dev.access_token;
    result["device_id"] = dev.device_id;

    if (dev.access_token_expiration_ms.has_value()) {
      result["expires_in_ms"] =
          *dev.access_token_expiration_ms - clock_.time_msec();
    }
    if (dev.refresh_token.has_value()) {
      result["refresh_token"] = *dev.refresh_token;
    }
  }

  return result;
}

ServletResult UserRegisterServlet::on_GET(SynapseRequest& /*request*/) {
  const std::int64_t now_sec = static_cast<std::int64_t>(clock_.time());
  const auto raw_bytes = pcp::util::random_bytes(64);
  const std::string nonce =
      bytes_to_hex_lower(raw_bytes.data(), raw_bytes.size());

  {
    std::lock_guard<std::mutex> lock(nonces_mutex_);
    clear_old_nonces_locked(now_sec);
    nonces_[nonce] = now_sec;
  }

  return std::make_pair(HttpStatus::OK, pcp::Json{{"nonce", nonce}});
}

ServletResult UserRegisterServlet::on_POST(SynapseRequest& request) {
  const std::int64_t now_sec = static_cast<std::int64_t>(clock_.time());
  {
    std::lock_guard<std::mutex> lock(nonces_mutex_);
    clear_old_nonces_locked(now_sec);
  }

  const auto& shared_secret_opt =
      hs_.config().registration.registration_shared_secret;
  if (!shared_secret_opt.has_value() || shared_secret_opt->empty()) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Shared secret registration is not enabled");
  }
  const std::string& shared_secret = *shared_secret_opt;

  const pcp::Json body = parse_json_object_from_request(request);

  if (!body.contains("nonce")) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "nonce must be specified",
                       Codes::BAD_JSON);
  }
  if (!body.at("nonce").is_string()) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "unrecognised nonce");
  }
  const std::string nonce = body.at("nonce").get<std::string>();

  {
    std::lock_guard<std::mutex> lock(nonces_mutex_);
    const auto it = nonces_.find(nonce);
    if (it == nonces_.end()) {
      throw SynapseError(HttpStatus::BAD_REQUEST, "unrecognised nonce");
    }
    // Одноразовый nonce удаляется сразу, даже если дальнейшая проверка провалится.
    nonces_.erase(it);
  }

  if (!body.contains("username")) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "username must be specified",
                       Codes::BAD_JSON);
  }
  if (!body.at("username").is_string()) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Invalid username");
  }
  const std::string username = body.at("username").get<std::string>();
  if (username.size() > 512 || username.find('\0') != std::string::npos) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Invalid username");
  }

  if (!body.contains("password")) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "password must be specified",
                       Codes::BAD_JSON);
  }
  if (!body.at("password").is_string()) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Invalid password");
  }
  const std::string password = body.at("password").get<std::string>();
  if (password.size() > 512 || password.find('\0') != std::string::npos) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Invalid password");
  }

  const bool admin =
      body.contains("admin") && json_truthy(body.at("admin"));

  std::optional<std::string> user_type;
  if (body.contains("user_type") && !body.at("user_type").is_null()) {
    if (!body.at("user_type").is_string() ||
        !is_allowed_user_type(
            all_user_types_,
            body.at("user_type").get_ref<const std::string&>())) {
      throw SynapseError(HttpStatus::BAD_REQUEST, "Invalid user type");
    }
    user_type = body.at("user_type").get<std::string>();
  }

  std::optional<std::string> displayname;
  if (body.contains("displayname") && !body.at("displayname").is_null()) {
    if (!body.at("displayname").is_string()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "'displayname' must be a string", Codes::BAD_JSON);
    }
    displayname = body.at("displayname").get<std::string>();
  }

  if (!body.contains("mac")) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "mac must be specified",
                       Codes::BAD_JSON);
  }
  if (!body.at("mac").is_string()) {
    throw SynapseError(HttpStatus::FORBIDDEN, "HMAC incorrect");
  }
  const std::string got_mac = body.at("mac").get<std::string>();

  // Вычисляем HMAC-SHA1: nonce\0username\0password\0(admin|notadmin)[\0user_type]
  std::string mac_payload;
  mac_payload.reserve(nonce.size() + username.size() + password.size() + 32);
  mac_payload.append(nonce);
  mac_payload.push_back('\0');
  mac_payload.append(username);
  mac_payload.push_back('\0');
  mac_payload.append(password);
  mac_payload.push_back('\0');
  mac_payload.append(admin ? "admin" : "notadmin");
  if (user_type.has_value() && !user_type->empty()) {
    mac_payload.push_back('\0');
    mac_payload.append(*user_type);
  }

  std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
  unsigned int digest_len = 0;
  HMAC(EVP_sha1(), shared_secret.data(),
       static_cast<int>(shared_secret.size()),
       reinterpret_cast<const unsigned char*>(mac_payload.data()),
       mac_payload.size(), digest.data(), &digest_len);
  const std::string want_mac = bytes_to_hex_lower(digest.data(), digest_len);

  const bool mac_equal =
      pcp::util::is_ascii(got_mac) && got_mac.size() == want_mac.size() &&
      CRYPTO_memcmp(want_mac.data(), got_mac.data(), want_mac.size()) == 0;
  if (!mac_equal) {
    auto sensitive_log = user_registration_sensitive_debug_logger();
    if (sensitive_log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
      sensitive_log->debugf(
          "UserRegisterServlet: Incorrect HMAC digest: actual=%s, expected=%s, "
          "registration_shared_secret=%s, body=%s",
          got_mac.c_str(), want_mac.c_str(), shared_secret.c_str(),
          body.dump().c_str());
    } else {
      users_logger()->debugf(
          "UserRegisterServlet: HMAC incorrect (username=%s): actual=%s, "
          "expected=%s - If you need more information, explicitly enable the "
          "`synapse.rest.admin.users.registration_debug` logger at the `DEBUG` "
          "level to log things like the full request body and "
          "`registration_shared_secret` used to calculate the HMAC.",
          username.c_str(), got_mac.c_str(), want_mac.c_str());
    }
    throw SynapseError(HttpStatus::FORBIDDEN, "HMAC incorrect");
  }

  bool should_issue_refresh_token = false;
  if (body.contains("refresh_token")) {
    if (!body.at("refresh_token").is_boolean()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "refresh_token must be a boolean");
    }
    should_issue_refresh_token = body.at("refresh_token").get<bool>();
  }

  // Вызываем регистрацию (открытый пароль валидируется и хешируется внутри RegistrationHandler).
  pcp::handlers::RegisterUserOptions reg_opts;
  reg_opts.localpart = to_ascii_lower(username);
  reg_opts.password = password;
  reg_opts.admin = admin;
  reg_opts.user_type = user_type;
  reg_opts.default_display_name = displayname;
  reg_opts.by_admin = true;
  reg_opts.approved = true;

  const std::string registered_user_id =
      registration_handler_->register_user(reg_opts);
  pcp::Json result = create_registration_details(
      registered_user_id, body, should_issue_refresh_token);

  return std::make_pair(HttpStatus::OK, std::move(result));
}

// ============================================================================
// WhoisRestServlet (users.py)
// ============================================================================

WhoisRestServlet::WhoisRestServlet(pcp::HomeServer& hs)
    : hs_(hs),
      auth_(hs.get_auth()),
      admin_handler_(hs.get_admin_handler()) {
  static constexpr std::string_view kPathRegex = "/whois/(?P<user_id>[^/]*)$";
  PATTERN = admin_patterns(kPathRegex);
  PATTERN.emplace_back(pcp::api::client_pattern_string(
      std::string("/admin") + std::string(kPathRegex), {"r0", "v3"},
      /*unstable=*/true, /*v1=*/true));
}

ServletResult WhoisRestServlet::on_GET(SynapseRequest& request) {
  const std::string user_id = capture_or_empty(request, "user_id");
  const UserID target_user = UserID::from_string(user_id);

  auto [requester, auth_requester] = authenticate_requester(*auth_, request);
  if (target_user != requester.user()) {
    assert_user_is_admin(*auth_, auth_requester);
  }

  if (!hs_.is_mine(target_user)) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Can only whois a local user");
  }

  pcp::Json ret = admin_handler_->get_whois(target_user);
  return std::make_pair(HttpStatus::OK, std::move(ret));
}

// ============================================================================
// DeactivateAccountRestServlet (users.py)
// ============================================================================

DeactivateAccountRestServlet::DeactivateAccountRestServlet(pcp::HomeServer& hs)
    : hs_(hs),
      deactivate_account_handler_(hs.get_deactivate_account_handler()),
      auth_(hs.get_auth()),
      store_(hs.get_datastore()) {
  PATTERN = admin_patterns("/deactivate/(?P<target_user_id>[^/]*)$");
}

ServletResult DeactivateAccountRestServlet::on_POST(SynapseRequest& request) {
  auto [requester, auth_requester] = authenticate_requester(*auth_, request);
  assert_user_is_admin(*auth_, auth_requester);

  const std::string target_user_id =
      capture_or_empty(request, "target_user_id");
  if (!hs_.is_mine(UserID::from_string(target_user_id))) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Can only deactivate local users");
  }

  if (!store_->registration->get_user_by_id(target_user_id).has_value()) {
    throw NotFoundError("User not found");
  }

  const pcp::Json body =
      parse_json_object_from_request(request, /*allow_empty_body=*/true);
  bool erase = false;
  if (body.contains("erase")) {
    if (!body.at("erase").is_boolean()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "Param 'erase' must be a boolean, if given",
                         Codes::BAD_JSON);
    }
    erase = body.at("erase").get<bool>();
  }

  const std::string id_server_unbind_result =
      deactivate_account_handler_->deactivate_account(
          target_user_id, erase, requester, std::nullopt, /*by_admin=*/true);

  return std::make_pair(
      HttpStatus::OK,
      pcp::Json{{"id_server_unbind_result", id_server_unbind_result}});
}

// ============================================================================
// SuspendAccountRestServlet (users.py)
// ============================================================================

SuspendAccountRestServlet::PutBody
SuspendAccountRestServlet::PutBody::from_json(const pcp::Json& j) {
  if (!j.is_object() || !j.contains("suspend") ||
      !j.at("suspend").is_boolean()) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Field 'suspend' must be a strict boolean",
                       Codes::BAD_JSON);
  }
  PutBody out;
  out.suspend = j.at("suspend").get<bool>();
  return out;
}

SuspendAccountRestServlet::SuspendAccountRestServlet(pcp::HomeServer& hs)
    : hs_(hs), auth_(hs.get_auth()), store_(hs.get_datastore()) {
  PATTERN = admin_patterns("/suspend/(?P<target_user_id>[^/]*)$");
}

ServletResult SuspendAccountRestServlet::on_PUT(SynapseRequest& request) {
  auto [requester, auth_requester] = authenticate_requester(*auth_, request);
  (void)requester;
  assert_user_is_admin(*auth_, auth_requester);

  const std::string target_user_id =
      capture_or_empty(request, "target_user_id");
  if (!hs_.is_mine(UserID::from_string(target_user_id))) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Can only suspend local users");
  }

  if (!store_->registration->get_user_by_id(target_user_id).has_value()) {
    throw NotFoundError("User not found");
  }

  const auto body =
      parse_and_validate_json_object_from_request<PutBody>(request);
  store_->registration->set_user_suspended_status(target_user_id, body.suspend);

  pcp::Json res = pcp::Json::object();
  res["user_" + target_user_id + "_suspended"] = body.suspend;
  return std::make_pair(HttpStatus::OK, std::move(res));
}

// ============================================================================
// AccountValidityRenewServlet (users.py)
// ============================================================================

AccountValidityRenewServlet::AccountValidityRenewServlet(pcp::HomeServer& hs)
    : account_validity_handler_(hs.get_account_validity_handler()),
      account_validity_module_callbacks_(
          &hs.get_module_api_callbacks()->account_validity),
      auth_(hs.get_auth()) {
  PATTERN = admin_patterns("/account_validity/validity$");
}

ServletResult AccountValidityRenewServlet::on_POST(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  if (account_validity_module_callbacks_ != nullptr) {
    if (auto legacy_cb =
            account_validity_module_callbacks_->on_legacy_admin_request();
        legacy_cb) {
      pcp::Json legacy_res = legacy_cb(request);
      if (legacy_res.is_object() && legacy_res.contains("expiration_ts")) {
        return std::make_pair(HttpStatus::OK, std::move(legacy_res));
      }
      return std::make_pair(HttpStatus::OK,
                            pcp::Json{{"expiration_ts", std::move(legacy_res)}});
    }
  }

  const pcp::Json body = parse_json_object_from_request(request);
  if (!body.contains("user_id") || !body.at("user_id").is_string()) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Missing property 'user_id' in the request body");
  }

  std::optional<std::int64_t> expiration_ts;
  if (body.contains("expiration_ts") && !body.at("expiration_ts").is_null()) {
    if (!is_strict_int(body.at("expiration_ts"))) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "'expiration_ts' must be an integer", Codes::BAD_JSON);
    }
    expiration_ts = body.at("expiration_ts").get<std::int64_t>();
  }

  const bool enable_renewal_emails =
      body.contains("enable_renewal_emails")
          ? json_truthy(body.at("enable_renewal_emails"))
          : true;

  const std::int64_t new_expiration_ts =
      account_validity_handler_->renew_account_for_user(
          body.at("user_id").get<std::string>(), expiration_ts,
          /*email_sent=*/!enable_renewal_emails);

  return std::make_pair(HttpStatus::OK,
                        pcp::Json{{"expiration_ts", new_expiration_ts}});
}

// ============================================================================
// ResetPasswordRestServlet (users.py)
// ============================================================================

ResetPasswordRestServlet::ResetPasswordRestServlet(pcp::HomeServer& hs)
    : store_(hs.get_datastore()),
      auth_(hs.get_auth()),
      auth_handler_(hs.get_auth_handler()),
      set_password_handler_(hs.get_set_password_handler()) {
  PATTERN = admin_patterns("/reset_password/(?P<target_user_id>[^/]*)$");
}

ServletResult ResetPasswordRestServlet::on_POST(SynapseRequest& request) {
  auto [requester, auth_requester] = authenticate_requester(*auth_, request);
  assert_user_is_admin(*auth_, auth_requester);

  const std::string target_user_id =
      capture_or_empty(request, "target_user_id");
  (void)UserID::from_string(target_user_id);

  const pcp::Json params = parse_json_object_from_request(request);
  assert_params_in_dict(params, {"new_password"});

  if (!params.at("new_password").is_string()) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "'new_password' must be a string", Codes::BAD_JSON);
  }
  const std::string new_password = params.at("new_password").get<std::string>();

  bool logout_devices = true;
  if (params.contains("logout_devices")) {
    if (!params.at("logout_devices").is_boolean()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "'logout_devices' must be a boolean", Codes::BAD_JSON);
    }
    logout_devices = params.at("logout_devices").get<bool>();
  }

  const std::string new_password_hash = auth_handler_->hash(new_password);
  set_password_handler_->set_password(target_user_id, new_password_hash,
                                      logout_devices, requester);

  return std::make_pair(HttpStatus::OK, pcp::Json::object());
}

// ============================================================================
// SearchUsersRestServlet (users.py)
// ============================================================================

SearchUsersRestServlet::SearchUsersRestServlet(pcp::HomeServer& hs)
    : hs_(hs), store_(hs.get_datastore()), auth_(hs.get_auth()) {
  PATTERN = admin_patterns("/search_users/(?P<target_user_id>[^/]*)$");
}

ServletResult SearchUsersRestServlet::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string target_user_id =
      capture_or_empty(request, "target_user_id");
  const UserID target_user = UserID::from_string(target_user_id);

  if (!hs_.is_mine(target_user)) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Can only users a local user");
  }

  const std::string term = parse_string_required(request, "term");
  users_logger()->infof("term: %s ", term.c_str());

  const auto rows = store_->search_users(term);
  pcp::Json results = pcp::Json::array();
  for (const auto& row : rows) {
    pcp::Json entry = {
        {"name", row.name},
        {"password_hash",
         row.password_hash.has_value() ? pcp::Json(*row.password_hash)
                                       : pcp::Json(nullptr)},
        {"is_guest", row.is_guest},
        {"admin", row.admin},
        {"user_type",
         row.user_type.has_value() ? pcp::Json(*row.user_type)
                                   : pcp::Json(nullptr)},
    };
    results.push_back(std::move(entry));
  }

  return std::make_pair(HttpStatus::OK, std::move(results));
}

// ============================================================================
// UserAdminServlet (users.py)
// ============================================================================

UserAdminServlet::UserAdminServlet(pcp::HomeServer& hs)
    : hs_(hs), store_(hs.get_datastore()), auth_(hs.get_auth()) {
  PATTERN = admin_patterns("/users/(?P<user_id>[^/]*)/admin$");
}

ServletResult UserAdminServlet::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const UserID target_user =
      UserID::from_string(capture_or_empty(request, "user_id"));
  if (!hs_.is_mine(target_user)) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Only local users can be admins of this homeserver");
  }

  const bool is_admin =
      store_->registration->is_server_admin(target_user.to_string());
  return std::make_pair(HttpStatus::OK, pcp::Json{{"admin", is_admin}});
}

ServletResult UserAdminServlet::on_PUT(SynapseRequest& request) {
  auto [requester, auth_requester] = authenticate_requester(*auth_, request);
  assert_user_is_admin(*auth_, auth_requester);
  const UserID auth_user = requester.user();

  const UserID target_user =
      UserID::from_string(capture_or_empty(request, "user_id"));
  const pcp::Json body = parse_json_object_from_request(request);
  assert_params_in_dict(body, {"admin"});

  if (!hs_.is_mine(target_user)) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Only local users can be admins of this homeserver");
  }

  const bool set_admin_to = json_truthy(body.at("admin"));
  if (target_user == auth_user && !set_admin_to) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "You may not demote yourself.");
  }

  store_->registration->set_server_admin(target_user, set_admin_to);
  return std::make_pair(HttpStatus::OK, pcp::Json::object());
}

// ============================================================================
// UserJoinedRoomsRestServlet & UserMembershipsRestServlet (users.py)
// ============================================================================

UserJoinedRoomsRestServlet::UserJoinedRoomsRestServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()), store_(hs.get_datastore()) {
  PATTERN = admin_patterns("/users/(?P<user_id>[^/]*)/joined_rooms$");
}

ServletResult UserJoinedRoomsRestServlet::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string user_id = capture_or_empty(request, "user_id");
  const auto room_ids = store_->roommember->get_rooms_for_user(user_id);

  pcp::Json joined_rooms = pcp::Json::array();
  for (const auto& room_id : room_ids) {
    joined_rooms.push_back(room_id);
  }

  return std::make_pair(
      HttpStatus::OK,
      pcp::Json{
          {"joined_rooms", std::move(joined_rooms)},
          {"total", static_cast<std::int64_t>(room_ids.size())},
      });
}

UserMembershipsRestServlet::UserMembershipsRestServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()), store_(hs.get_datastore()) {
  PATTERN = admin_patterns("/users/(?P<user_id>[^/]*)/memberships$");
}

ServletResult UserMembershipsRestServlet::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string user_id = capture_or_empty(request, "user_id");
  const auto memberships = store_->roommember->get_memberships_for_user(user_id);

  pcp::Json memberships_json = pcp::Json::object();
  for (const auto& [room_id, membership] : memberships) {
    memberships_json[room_id] = membership;
  }

  return std::make_pair(
      HttpStatus::OK, pcp::Json{{"memberships", std::move(memberships_json)}});
}

// ============================================================================
// PushersRestServlet (users.py)
// ============================================================================

PushersRestServlet::PushersRestServlet(pcp::HomeServer& hs)
    : hs_(hs), store_(hs.get_datastore()), auth_(hs.get_auth()) {
  PATTERN = admin_patterns("/users/(?P<user_id>[^/]*)/pushers$");
}

ServletResult PushersRestServlet::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string user_id = capture_or_empty(request, "user_id");
  if (!hs_.is_mine(UserID::from_string(user_id))) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Can only look up local users");
  }

  if (!store_->registration->get_user_by_id(user_id).has_value()) {
    throw NotFoundError("User not found");
  }

  const auto pushers = store_->pushers->get_pushers_by_user_id(user_id);
  pcp::Json filtered_pushers = pcp::Json::array();
  for (const auto& pusher : pushers) {
    filtered_pushers.push_back(pusher.as_dict());
  }

  const auto total = static_cast<std::int64_t>(filtered_pushers.size());
  return std::make_pair(HttpStatus::OK,
                        pcp::Json{
                            {"pushers", std::move(filtered_pushers)},
                            {"total", total},
                        });
}

// ============================================================================
// UserTokenRestServlet (users.py)
// ============================================================================

UserTokenRestServlet::UserTokenRestServlet(pcp::HomeServer& hs)
    : hs_(hs),
      store_(hs.get_datastore()),
      auth_(hs.get_auth()),
      auth_handler_(hs.get_auth_handler()),
      admin_handler_(hs.get_admin_handler()) {
  PATTERN = admin_patterns("/users/(?P<user_id>[^/]*)/login$");
}

ServletResult UserTokenRestServlet::on_POST(SynapseRequest& request) {
  auto [requester, auth_requester] = authenticate_requester(*auth_, request);
  assert_user_is_admin(*auth_, auth_requester);
  const UserID auth_user = requester.user();

  const std::string user_id = capture_or_empty(request, "user_id");
  if (!hs_.is_mine_id(user_id)) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Only local users can be logged in as");
  }

  // Проверяем корректность формата user_id и существование пользователя.
  (void)UserID::from_string(user_id);
  if (!store_->registration->get_user_by_id(user_id).has_value()) {
    throw NotFoundError("User not found");
  }

  const pcp::Json body =
      parse_json_object_from_request(request, /*allow_empty_body=*/true);

  std::optional<std::int64_t> valid_until_ms;
  if (body.contains("valid_until_ms") && !body.at("valid_until_ms").is_null()) {
    if (!is_strict_int(body.at("valid_until_ms"))) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "'valid_until_ms' parameter must be an int");
    }
    valid_until_ms = body.at("valid_until_ms").get<std::int64_t>();
  }

  if (auth_user.to_string() == user_id) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Cannot use admin API to login as self");
  }

  const std::string token = auth_handler_->create_access_token_for_user_id(
      auth_user.to_string(), /*device_id=*/std::nullopt, valid_until_ms,
      /*puppets_user_id=*/user_id);

  return std::make_pair(HttpStatus::OK, pcp::Json{{"access_token", token}});
}

// ============================================================================
// ShadowBanRestServlet (users.py)
// ============================================================================

ShadowBanRestServlet::ShadowBanRestServlet(pcp::HomeServer& hs)
    : hs_(hs), store_(hs.get_datastore()), auth_(hs.get_auth()) {
  PATTERN = admin_patterns("/users/(?P<user_id>[^/]*)/shadow_ban$");
}

ServletResult ShadowBanRestServlet::on_POST(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string user_id = capture_or_empty(request, "user_id");
  if (!hs_.is_mine_id(user_id)) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Only local users can be shadow-banned");
  }

  store_->registration->set_shadow_banned(UserID::from_string(user_id), true);
  return std::make_pair(HttpStatus::OK, pcp::Json::object());
}

ServletResult ShadowBanRestServlet::on_DELETE(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string user_id = capture_or_empty(request, "user_id");
  if (!hs_.is_mine_id(user_id)) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Only local users can be shadow-banned");
  }

  store_->registration->set_shadow_banned(UserID::from_string(user_id), false);
  return std::make_pair(HttpStatus::OK, pcp::Json::object());
}

// ============================================================================
// RateLimitRestServlet (users.py)
// ============================================================================

RateLimitRestServlet::RateLimitRestServlet(pcp::HomeServer& hs)
    : hs_(hs), store_(hs.get_datastore()), auth_(hs.get_auth()) {
  PATTERN = admin_patterns("/users/(?P<user_id>[^/]*)/override_ratelimit$");
}

ServletResult RateLimitRestServlet::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string user_id = capture_or_empty(request, "user_id");
  if (!hs_.is_mine_id(user_id)) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Can only look up local users");
  }

  if (!store_->registration->get_user_by_id(user_id).has_value()) {
    throw NotFoundError("User not found");
  }

  const auto ratelimit = store_->room->get_ratelimit_for_user(user_id);
  pcp::Json ret = pcp::Json::object();
  if (ratelimit.has_value()) {
    // Преобразуем NULL в 0 для единообразия ответа (аналогично upstream).
    ret["messages_per_second"] = ratelimit->messages_per_second.value_or(0);
    ret["burst_count"] = ratelimit->burst_count.value_or(0);
  }

  return std::make_pair(HttpStatus::OK, std::move(ret));
}

ServletResult RateLimitRestServlet::on_POST(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string user_id = capture_or_empty(request, "user_id");
  if (!hs_.is_mine_id(user_id)) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Only local users can be ratelimited");
  }

  if (!store_->registration->get_user_by_id(user_id).has_value()) {
    throw NotFoundError("User not found");
  }

  const pcp::Json body =
      parse_json_object_from_request(request, /*allow_empty_body=*/true);

  std::int64_t messages_per_second = 0;
  if (body.contains("messages_per_second")) {
    const auto& v = body.at("messages_per_second");
    if (!is_strict_int(v) || v.get<std::int64_t>() < 0) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         v.dump() + " parameter must be a positive int",
                         Codes::INVALID_PARAM);
    }
    messages_per_second = v.get<std::int64_t>();
  }

  std::int64_t burst_count = 0;
  if (body.contains("burst_count")) {
    const auto& v = body.at("burst_count");
    if (!is_strict_int(v) || v.get<std::int64_t>() < 0) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         v.dump() + " parameter must be a positive int",
                         Codes::INVALID_PARAM);
    }
    burst_count = v.get<std::int64_t>();
  }

  store_->room->set_ratelimit_for_user(user_id, messages_per_second,
                                       burst_count);
  const auto ratelimit = store_->room->get_ratelimit_for_user(user_id);

  pcp::Json ret = {
      {"messages_per_second",
       (ratelimit.has_value() && ratelimit->messages_per_second.has_value())
           ? pcp::Json(*ratelimit->messages_per_second)
           : pcp::Json(nullptr)},
      {"burst_count",
       (ratelimit.has_value() && ratelimit->burst_count.has_value())
           ? pcp::Json(*ratelimit->burst_count)
           : pcp::Json(nullptr)},
  };

  return std::make_pair(HttpStatus::OK, std::move(ret));
}

ServletResult RateLimitRestServlet::on_DELETE(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string user_id = capture_or_empty(request, "user_id");
  if (!hs_.is_mine_id(user_id)) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Only local users can be ratelimited");
  }

  if (!store_->registration->get_user_by_id(user_id).has_value()) {
    throw NotFoundError("User not found");
  }

  store_->room->delete_ratelimit_for_user(user_id);
  return std::make_pair(HttpStatus::OK, pcp::Json::object());
}

// ============================================================================
// AccountDataRestServlet (users.py)
// ============================================================================

AccountDataRestServlet::AccountDataRestServlet(pcp::HomeServer& hs)
    : hs_(hs), auth_(hs.get_auth()), store_(hs.get_datastore()) {
  PATTERN = admin_patterns("/users/(?P<user_id>[^/]*)/accountdata$");
}

ServletResult AccountDataRestServlet::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string user_id = capture_or_empty(request, "user_id");
  if (!hs_.is_mine_id(user_id)) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Can only look up local users");
  }

  if (!store_->registration->get_user_by_id(user_id).has_value()) {
    throw NotFoundError("User not found");
  }

  const auto global_data =
      store_->account_data->get_global_account_data_for_user(user_id);
  const auto by_room_data =
      store_->account_data->get_room_account_data_for_user(user_id);

  pcp::Json global_json = pcp::Json::object();
  for (const auto& [type, content] : global_data) {
    global_json[type] = content;
  }

  pcp::Json rooms_json = pcp::Json::object();
  for (const auto& [room_id, room_map] : by_room_data) {
    pcp::Json room_obj = pcp::Json::object();
    for (const auto& [type, content] : room_map) {
      room_obj[type] = content;
    }
    rooms_json[room_id] = std::move(room_obj);
  }

  return std::make_pair(
      HttpStatus::OK,
      pcp::Json{
          {"account_data",
           pcp::Json{
               {"global", std::move(global_json)},
               {"rooms", std::move(rooms_json)},
           }},
      });
}

// ============================================================================
// UserReplaceMasterCrossSigningKeyRestServlet (users.py)
// ============================================================================

UserReplaceMasterCrossSigningKeyRestServlet::
    UserReplaceMasterCrossSigningKeyRestServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()), store_(hs.get_datastore()) {
  PATTERN = admin_patterns(
      "/users/(?P<user_id>[^/]*)/_allow_cross_signing_replacement_without_uia$");
}

ServletResult UserReplaceMasterCrossSigningKeyRestServlet::on_POST(
    SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const auto it = request.path_captures.find("user_id");
  if (it == request.path_captures.end()) {
    throw NotFoundError("User not found");
  }
  const std::string& user_id = it->second;

  const auto timestamp =
      store_->e2e_keys->allow_master_cross_signing_key_replacement_without_uia(
          user_id, REPLACEMENT_PERIOD_MS);
  if (!timestamp.has_value()) {
    throw NotFoundError("User has no master cross-signing key");
  }

  return std::make_pair(
      HttpStatus::OK,
      pcp::Json{{"updatable_without_uia_before_ms", *timestamp}});
}

// ============================================================================
// UserByExternalId & UserByThreePid (users.py)
// ============================================================================

UserByExternalId::UserByExternalId(pcp::HomeServer& hs)
    : auth_(hs.get_auth()), store_(hs.get_datastore()) {
  PATTERN = admin_patterns(
      "/auth_providers/(?P<provider>[^/]*)/users/(?P<external_id>[^/]*)$");
}

ServletResult UserByExternalId::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string provider = capture_or_empty(request, "provider");
  const std::string external_id = capture_or_empty(request, "external_id");

  const auto user_id =
      store_->registration->get_user_by_external_id(provider, external_id);
  if (!user_id.has_value()) {
    throw NotFoundError("User not found");
  }

  return std::make_pair(HttpStatus::OK, pcp::Json{{"user_id", *user_id}});
}

UserByThreePid::UserByThreePid(pcp::HomeServer& hs)
    : auth_(hs.get_auth()), store_(hs.get_datastore()) {
  PATTERN =
      admin_patterns("/threepid/(?P<medium>[^/]*)/users/(?P<address>[^/]*)$");
}

ServletResult UserByThreePid::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string medium = capture_or_empty(request, "medium");
  const std::string address = capture_or_empty(request, "address");

  const auto user_id =
      store_->registration->get_user_id_by_threepid(medium, address);
  if (!user_id.has_value()) {
    throw NotFoundError("User not found");
  }

  return std::make_pair(HttpStatus::OK, pcp::Json{{"user_id", *user_id}});
}

// ============================================================================
// RedactUser & RedactUserStatus (users.py)
// ============================================================================

RedactUser::PostBody RedactUser::PostBody::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Content must be a JSON object.", Codes::BAD_JSON);
  }
  if (!j.contains("rooms") || !j.at("rooms").is_array()) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Field 'rooms' must be a list of strings",
                       Codes::BAD_JSON);
  }

  PostBody out;
  out.rooms.reserve(j.at("rooms").size());
  for (const auto& item : j.at("rooms")) {
    if (!item.is_string()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "All elements of 'rooms' must be strings",
                         Codes::BAD_JSON);
    }
    out.rooms.push_back(item.get<std::string>());
  }

  if (j.contains("reason") && !j.at("reason").is_null()) {
    if (!j.at("reason").is_string()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "Field 'reason' must be a string", Codes::BAD_JSON);
    }
    out.reason = j.at("reason").get<std::string>();
  }

  if (j.contains("limit") && !j.at("limit").is_null()) {
    if (!is_strict_int(j.at("limit"))) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "Field 'limit' must be an integer", Codes::BAD_JSON);
    }
    out.limit = j.at("limit").get<std::int64_t>();
  }

  if (j.contains("use_admin") && !j.at("use_admin").is_null()) {
    if (!j.at("use_admin").is_boolean()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "Field 'use_admin' must be a boolean",
                         Codes::BAD_JSON);
    }
    out.use_admin = j.at("use_admin").get<bool>();
  }

  if (j.contains("before_ts") && !j.at("before_ts").is_null()) {
    if (!is_strict_int(j.at("before_ts"))) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "Field 'before_ts' must be an integer",
                         Codes::BAD_JSON);
    }
    out.before_ts = j.at("before_ts").get<std::int64_t>();
  }

  if (j.contains("after_ts") && !j.at("after_ts").is_null()) {
    if (!is_strict_int(j.at("after_ts"))) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "Field 'after_ts' must be an integer",
                         Codes::BAD_JSON);
    }
    out.after_ts = j.at("after_ts").get<std::int64_t>();
  }

  return out;
}

RedactUser::RedactUser(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      store_(hs.get_datastore()),
      admin_handler_(hs.get_admin_handler()) {
  PATTERN = admin_patterns("/user/(?P<user_id>[^/]*)/redact$");
}

ServletResult RedactUser::on_POST(SynapseRequest& request) {
  auto [requester, auth_requester] = authenticate_requester(*auth_, request);
  assert_user_is_admin(*auth_, auth_requester);

  const std::string user_id = capture_or_empty(request, "user_id");
  // Проверяем синтаксическую корректность user_id.
  (void)UserID::from_string(user_id);

  const auto body =
      parse_and_validate_json_object_from_request<PostBody>(request);

  if (body.limit.has_value() && *body.limit <= 0) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "If limit is provided it must be a non-negative integer greater than 0.");
  }

  std::vector<std::string> rooms = body.rooms;
  if (rooms.empty()) {
    const auto current_rooms = store_->roommember->get_rooms_for_user(user_id);
    const auto banned_rooms =
        store_->roommember->get_rooms_user_currently_banned_from(user_id);
    rooms.reserve(current_rooms.size() + banned_rooms.size());
    rooms.insert(rooms.end(), current_rooms.begin(), current_rooms.end());
    rooms.insert(rooms.end(), banned_rooms.begin(), banned_rooms.end());
  }

  const bool use_admin = body.use_admin.value_or(false);

  const std::string redact_id = admin_handler_->start_redact_events(
      user_id, rooms, requester.serialize(), use_admin, body.reason,
      body.before_ts, body.after_ts, body.limit);

  return std::make_pair(HttpStatus::OK, pcp::Json{{"redact_id", redact_id}});
}

RedactUserStatus::RedactUserStatus(pcp::HomeServer& hs)
    : auth_(hs.get_auth()), admin_handler_(hs.get_admin_handler()) {
  PATTERN = admin_patterns("/user/redact_status/(?P<redact_id>[^/]*)$");
}

ServletResult RedactUserStatus::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string redact_id = capture_or_empty(request, "redact_id");
  const auto task = admin_handler_->get_redact_task(redact_id);
  if (!task.has_value()) {
    throw NotFoundError("redact id '" + redact_id + "' not found");
  }

  if (task->status == TaskStatus::ACTIVE) {
    return std::make_pair(
        HttpStatus::OK,
        pcp::Json{
            {"status",
             std::string(pcp::util::task_status_to_string(TaskStatus::ACTIVE))},
        });
  }
  if (task->status == TaskStatus::COMPLETE) {
    pcp::Json failed_redactions = pcp::Json::object();
    if (task->result.has_value() && task->result->is_object() &&
        task->result->contains("failed_redactions") &&
        !task->result->at("failed_redactions").is_null() &&
        !task->result->at("failed_redactions").empty()) {
      failed_redactions = task->result->at("failed_redactions");
    }
    return std::make_pair(
        HttpStatus::OK,
        pcp::Json{
            {"status", std::string(pcp::util::task_status_to_string(
                           TaskStatus::COMPLETE))},
            {"failed_redactions", std::move(failed_redactions)},
        });
  }
  if (task->status == TaskStatus::SCHEDULED) {
    return std::make_pair(
        HttpStatus::OK,
        pcp::Json{
            {"status", std::string(pcp::util::task_status_to_string(
                           TaskStatus::SCHEDULED))},
        });
  }

  const std::string err_msg =
      (task->error.has_value() && !task->error->empty())
          ? *task->error
          : "Unknown error, please check the logs for more information.";
  return std::make_pair(
      HttpStatus::OK,
      pcp::Json{
          {"status",
           std::string(pcp::util::task_status_to_string(TaskStatus::FAILED))},
          {"error", err_msg},
      });
}

// ============================================================================
// UserInvitesCount & UserJoinedRoomCount (users.py)
// ============================================================================

UserInvitesCount::UserInvitesCount(pcp::HomeServer& hs)
    : auth_(hs.get_auth()), store_(hs.get_datastore()) {
  PATTERN = admin_patterns("/users/(?P<user_id>[^/]*)/sent_invite_count$");
}

ServletResult UserInvitesCount::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string user_id = capture_or_empty(request, "user_id");
  const std::int64_t from_ts = parse_integer_required(request, "from_ts");

  const std::int64_t sent_invite_count =
      store_->events_worker->get_sent_invite_count_by_user(user_id, from_ts);
  return std::make_pair(HttpStatus::OK,
                        pcp::Json{{"invite_count", sent_invite_count}});
}

UserJoinedRoomCount::UserJoinedRoomCount(pcp::HomeServer& hs)
    : auth_(hs.get_auth()), store_(hs.get_datastore()) {
  PATTERN = admin_patterns(
      "/users/(?P<user_id>[^/]*)/cumulative_joined_room_count$");
}

ServletResult UserJoinedRoomCount::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string user_id = capture_or_empty(request, "user_id");
  const std::int64_t from_ts = parse_integer_required(request, "from_ts");

  const auto joined_rooms =
      store_->roommember->get_rooms_for_user_by_date(user_id, from_ts);
  return std::make_pair(
      HttpStatus::OK,
      pcp::Json{
          {"cumulative_joined_room_count",
           static_cast<std::int64_t>(joined_rooms.size())},
      });
}

// ============================================================================
// DeviceRestServlet, DevicesRestServlet & DeleteDevicesRestServlet (devices.py)
// ============================================================================

DeviceRestServlet::DeviceRestServlet(pcp::HomeServer& hs)
    : hs_(hs),
      auth_(hs.get_auth()),
      device_handler_(hs.get_device_handler()),
      store_(hs.get_datastore()) {
  PATTERN = admin_patterns(
      "/users/(?P<user_id>[^/]*)/devices/(?P<device_id>[^/]*)$", "v2");
}

ServletResult DeviceRestServlet::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const UserID target_user =
      UserID::from_string(capture_or_empty(request, "user_id"));
  const std::string device_id = capture_or_empty(request, "device_id");
  if (!hs_.is_mine(target_user)) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Can only lookup local users");
  }

  if (!store_->registration->get_user_by_id(target_user.to_string())
           .has_value()) {
    throw NotFoundError("Unknown user");
  }

  pcp::Json device =
      device_handler_->get_device(target_user.to_string(), device_id);
  if (device.is_null()) {
    throw NotFoundError("No device found");
  }

  return std::make_pair(HttpStatus::OK, std::move(device));
}

ServletResult DeviceRestServlet::on_DELETE(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const UserID target_user =
      UserID::from_string(capture_or_empty(request, "user_id"));
  const std::string device_id = capture_or_empty(request, "device_id");
  if (!hs_.is_mine(target_user)) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Can only lookup local users");
  }

  if (!store_->registration->get_user_by_id(target_user.to_string())
           .has_value()) {
    throw NotFoundError("Unknown user");
  }

  device_handler_->delete_devices(target_user.to_string(), {device_id});
  return std::make_pair(HttpStatus::OK, pcp::Json::object());
}

ServletResult DeviceRestServlet::on_PUT(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const UserID target_user =
      UserID::from_string(capture_or_empty(request, "user_id"));
  const std::string device_id = capture_or_empty(request, "device_id");
  if (!hs_.is_mine(target_user)) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Can only lookup local users");
  }

  if (!store_->registration->get_user_by_id(target_user.to_string())
           .has_value()) {
    throw NotFoundError("Unknown user");
  }

  const pcp::Json body =
      parse_json_object_from_request(request, /*allow_empty_body=*/true);
  device_handler_->update_device(target_user.to_string(), device_id, body);
  return std::make_pair(HttpStatus::OK, pcp::Json::object());
}

DevicesRestServlet::DevicesRestServlet(pcp::HomeServer& hs)
    : hs_(hs),
      auth_(hs.get_auth()),
      device_worker_handler_(hs.get_device_handler()),
      store_(hs.get_datastore()) {
  PATTERN = admin_patterns("/users/(?P<user_id>[^/]*)/devices$", "v2");
}

ServletResult DevicesRestServlet::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const UserID target_user =
      UserID::from_string(capture_or_empty(request, "user_id"));
  if (!hs_.is_mine(target_user)) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Can only lookup local users");
  }

  if (!store_->registration->get_user_by_id(target_user.to_string())
           .has_value()) {
    throw NotFoundError("Unknown user");
  }

  auto devices =
      device_worker_handler_->get_devices_by_user(target_user.to_string());

  // Помечаем dehydrated-устройство флагом `dehydrated`, если оно настроено у пользователя.
  const auto dehydrated_info =
      device_worker_handler_->get_dehydrated_device(target_user.to_string());
  if (dehydrated_info.has_value()) {
    const std::string& dehydrated_device_id = dehydrated_info->first;
    for (auto& device : devices) {
      const bool is_dehydrated =
          device.is_object() && device.contains("device_id") &&
          device.at("device_id").is_string() &&
          device.at("device_id").get_ref<const std::string&>() ==
              dehydrated_device_id;
      device["dehydrated"] = is_dehydrated;
    }
  }

  pcp::Json devices_json = pcp::Json::array();
  for (auto& d : devices) {
    devices_json.push_back(std::move(d));
  }
  const auto total = static_cast<std::int64_t>(devices_json.size());

  return std::make_pair(HttpStatus::OK,
                        pcp::Json{
                            {"devices", std::move(devices_json)},
                            {"total", total},
                        });
}

ServletResult DevicesRestServlet::on_POST(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string user_id = capture_or_empty(request, "user_id");
  const UserID target_user = UserID::from_string(user_id);
  if (!hs_.is_mine(target_user)) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Can only create devices for local users");
  }

  if (!store_->registration->get_user_by_id(target_user.to_string())
           .has_value()) {
    throw NotFoundError("Unknown user");
  }

  const pcp::Json body = parse_json_object_from_request(request);
  if (!body.contains("device_id") || body.at("device_id").is_null() ||
      (body.at("device_id").is_string() &&
       body.at("device_id").get_ref<const std::string&>().empty())) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Missing device_id");
  }
  if (!body.at("device_id").is_string()) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "device_id must be a string");
  }

  const std::string device_id = body.at("device_id").get<std::string>();
  (void)device_worker_handler_->check_device_registered(user_id, device_id);

  return std::make_pair(HttpStatus::CREATED, pcp::Json::object());
}

DeleteDevicesRestServlet::DeleteDevicesRestServlet(pcp::HomeServer& hs)
    : hs_(hs),
      auth_(hs.get_auth()),
      device_handler_(hs.get_device_handler()),
      store_(hs.get_datastore()) {
  PATTERN = admin_patterns("/users/(?P<user_id>[^/]*)/delete_devices$", "v2");
}

ServletResult DeleteDevicesRestServlet::on_POST(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const UserID target_user =
      UserID::from_string(capture_or_empty(request, "user_id"));
  if (!hs_.is_mine(target_user)) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Can only lookup local users");
  }

  if (!store_->registration->get_user_by_id(target_user.to_string())
           .has_value()) {
    throw NotFoundError("Unknown user");
  }

  const pcp::Json body =
      parse_json_object_from_request(request, /*allow_empty_body=*/false);
  assert_params_in_dict(body, {"devices"});
  if (!body.at("devices").is_array()) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "'devices' must be a list of strings", Codes::BAD_JSON);
  }

  std::vector<std::string> device_ids;
  device_ids.reserve(body.at("devices").size());
  for (const auto& item : body.at("devices")) {
    if (!item.is_string()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "All elements of 'devices' must be strings",
                         Codes::BAD_JSON);
    }
    device_ids.push_back(item.get<std::string>());
  }

  device_handler_->delete_devices(target_user.to_string(), device_ids);
  return std::make_pair(HttpStatus::OK, pcp::Json::object());
}

// ============================================================================
// UsernameAvailableRestServlet (username_available.py)
// ============================================================================

UsernameAvailableRestServlet::UsernameAvailableRestServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      registration_handler_(hs.get_registration_handler()) {
  PATTERN = admin_patterns("/username_available$");
}

ServletResult UsernameAvailableRestServlet::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string username = parse_string_required(request, "username");
  (void)registration_handler_->check_username(username);

  return std::make_pair(HttpStatus::OK, pcp::Json{{"available", true}});
}

// ============================================================================
// UserReportsRestServlet & UserReportDetailRestServlet (user_reports.py)
// ============================================================================

UserReportsRestServlet::UserReportsRestServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()), store_(hs.get_datastore()) {
  PATTERN = admin_patterns("/user_reports$");
}

ServletResult UserReportsRestServlet::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::int64_t start =
      parse_integer(request, "from", 0, false, /*negative=*/true).value_or(0);
  const std::int64_t limit =
      parse_integer(request, "limit", 100, false, /*negative=*/true)
          .value_or(100);
  const Direction direction =
      parse_enum<Direction>(request, "dir", Direction::BACKWARDS)
          .value_or(Direction::BACKWARDS);
  const auto user_id = parse_string(request, "user_id");
  const auto target_user_id = parse_string(request, "target_user_id");

  if (start < 0) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "The start parameter must be a positive integer.",
                       Codes::INVALID_PARAM);
  }
  if (limit < 0) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "The limit parameter must be a positive integer.",
                       Codes::INVALID_PARAM);
  }

  const auto [user_reports, total] = store_->room->get_user_reports_paginate(
      start, limit, direction, user_id, target_user_id);

  pcp::Json reports_json = pcp::Json::array();
  for (const auto& report : user_reports) {
    reports_json.push_back(report);
  }

  pcp::Json ret = {
      {"user_reports", std::move(reports_json)},
      {"total", total},
  };
  if ((start + limit) < total) {
    ret["next_token"] =
        start + static_cast<std::int64_t>(user_reports.size());
  }

  return std::make_pair(HttpStatus::OK, std::move(ret));
}

UserReportDetailRestServlet::UserReportDetailRestServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()), store_(hs.get_datastore()) {
  PATTERN = admin_patterns("/user_reports/(?P<report_id>[^/]*)$");
}

ServletResult UserReportDetailRestServlet::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  static constexpr std::string_view kErrMsg =
      "The report_id parameter must be a string representing a positive "
      "integer.";
  const std::int64_t resolved_report_id = parse_non_negative_report_id(
      capture_or_empty(request, "report_id"), kErrMsg);

  const auto report = store_->room->get_user_report(resolved_report_id);
  if (!report.has_value()) {
    throw NotFoundError("User report not found");
  }

  pcp::Json response = {
      {"id", report->id},
      {"received_ts", report->received_ts},
      {"target_user_id", report->target_user_id},
      {"user_id", report->user_id},
      {"reason", report->reason.has_value() ? pcp::Json(*report->reason)
                                            : pcp::Json(nullptr)},
  };

  return std::make_pair(HttpStatus::OK, std::move(response));
}

ServletResult UserReportDetailRestServlet::on_DELETE(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  static constexpr std::string_view kErrMsg =
      "The report_id parameter must be a string representing a positive "
      "integer.";
  const std::int64_t resolved_report_id = parse_non_negative_report_id(
      capture_or_empty(request, "report_id"), kErrMsg);

  if (store_->room->delete_user_report(resolved_report_id)) {
    return std::make_pair(HttpStatus::OK, pcp::Json::object());
  }

  throw NotFoundError("User report not found");
}

// ============================================================================
// Регистрация сервлетов подсистемы users/devices/reports
// ============================================================================

void register_users_servlets(pcp::HomeServer& hs, HttpServer& http_server) {
  // На воркерах доступен только read-only просмотр пользователя и клиентские маршруты.
  if (hs.config().worker.worker_app.has_value()) {
    std::make_shared<UserRestServletV2Get>(hs)->register_servlet(http_server);
    return;
  }

  const bool auth_delegated = hs.config().mas.enabled;

  std::make_shared<VersionServlet>(hs)->register_servlet(http_server);
  std::make_shared<WhoisRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<DeactivateAccountRestServlet>(hs)->register_servlet(
      http_server);
  if (!auth_delegated) {
    std::make_shared<ResetPasswordRestServlet>(hs)->register_servlet(
        http_server);
  }
  std::make_shared<SearchUsersRestServlet>(hs)->register_servlet(http_server);
  if (!auth_delegated) {
    std::make_shared<UserRegisterServlet>(hs)->register_servlet(http_server);
    std::make_shared<AccountValidityRenewServlet>(hs)->register_servlet(
        http_server);
    std::make_shared<UserAdminServlet>(hs)->register_servlet(http_server);
    std::make_shared<UserTokenRestServlet>(hs)->register_servlet(http_server);
  }

  std::make_shared<UserJoinedRoomsRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<UserMembershipsRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<UserRestServletV2>(hs)->register_servlet(http_server);
  std::make_shared<UsersRestServletV2>(hs)->register_servlet(http_server);
  std::make_shared<UsersRestServletV3>(hs)->register_servlet(http_server);
  std::make_shared<UserReportsRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<UserReportDetailRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<AccountDataRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<PushersRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<ShadowBanRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<RateLimitRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<UsernameAvailableRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<UserReplaceMasterCrossSigningKeyRestServlet>(hs)
      ->register_servlet(http_server);
  std::make_shared<UserByExternalId>(hs)->register_servlet(http_server);
  std::make_shared<UserByThreePid>(hs)->register_servlet(http_server);
  std::make_shared<RedactUser>(hs)->register_servlet(http_server);
  std::make_shared<RedactUserStatus>(hs)->register_servlet(http_server);
  std::make_shared<UserInvitesCount>(hs)->register_servlet(http_server);
  std::make_shared<UserJoinedRoomCount>(hs)->register_servlet(http_server);
  std::make_shared<DeviceRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<DevicesRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<DeleteDevicesRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<SuspendAccountRestServlet>(hs)->register_servlet(
      http_server);
}

void register_users_servlets(pcp::HomeServer& hs, JsonResource& http_server) {
  register_users_servlets(hs, static_cast<HttpServer&>(http_server));
}

namespace users {

void register_servlets(pcp::HomeServer& hs, HttpServer& http_server) {
  register_users_servlets(hs, http_server);
}

void register_servlets(pcp::HomeServer& hs, JsonResource& http_server) {
  register_users_servlets(hs, http_server);
}

}  // namespace users

}  // namespace pcp::rest::admin
