// Реализация обработчиков регистрации, жизненного цикла учётных записей,
// политики паролей, смены пароля, срока действия учётных записей (account_validity),
// статуса аккаунтов (MSC3720) и проверщиков этапов UIAA.
// Перевод synapse/handlers/{register,deactivate_account,set_password,password_policy,
// account,account_validity}.py и synapse/handlers/ui_auth/{__init__,checkers}.py
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/handlers/register_account.hpp"

#include "pcp/api/auth_blocking.hpp"
#include "pcp/federation/federation_client.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/module_api/module_api.hpp"
#include "pcp/notifier.hpp"
#include "pcp/push/pushers.hpp"
#include "pcp/server_notices/server_notices.hpp"
#include "pcp/storage/databases/main/account_data.hpp"
#include "pcp/storage/databases/main/admin_misc_stores.hpp"
#include "pcp/storage/databases/main/appservice_ips_lock.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/devices.hpp"
#include "pcp/storage/databases/main/deviceinbox.hpp"
#include "pcp/storage/databases/main/directory.hpp"
#include "pcp/storage/databases/main/e2e_room_keys.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/msc_stores.hpp"
#include "pcp/storage/databases/main/profile_filtering_tags.hpp"
#include "pcp/storage/databases/main/registration.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/storage/databases/main/stats_mau_metrics.hpp"
#include "pcp/storage/databases/main/user_directory.hpp"
#include "pcp/util/stringutils.hpp"
#include "pcp/util/threepids.hpp"

#include <algorithm>
#include <cctype>
#include <stdexcept>

namespace pcp::handlers {

namespace {

std::shared_ptr<pcp::logging::Logger> register_logger() {
  static auto logger = pcp::logging::get_logger("synapse.handlers.register");
  return logger;
}

std::shared_ptr<pcp::logging::Logger> account_validity_logger() {
  static auto logger =
      pcp::logging::get_logger("synapse.handlers.account_validity");
  return logger;
}

std::shared_ptr<pcp::logging::Logger> deactivate_logger() {
  static auto logger =
      pcp::logging::get_logger("synapse.handlers.deactivate_account");
  return logger;
}

std::shared_ptr<pcp::logging::Logger> ui_auth_checker_logger() {
  static auto logger =
      pcp::logging::get_logger("synapse.handlers.ui_auth.checkers");
  return logger;
}

// Считает количество кодовых точек UTF-8 в строке (аналог len(str) в Python).
std::size_t utf8_codepoint_count(std::string_view text) noexcept {
  std::size_t count = 0;
  for (const unsigned char ch : text) {
    // Байты продолжения UTF-8 имеют префикс 0b10xxxxxx.
    if ((ch & 0xC0) != 0x80) {
      ++count;
    }
  }
  return count;
}

// Проверяет, содержит ли пароль хотя бы одну ASCII-цифру (regexp [0-9]).
bool contains_ascii_digit(std::string_view text) noexcept {
  for (const unsigned char ch : text) {
    if (ch >= '0' && ch <= '9') {
      return true;
    }
  }
  return false;
}

// Проверяет, содержит ли пароль хотя бы один символ вне [a-zA-Z0-9] (regexp [^a-zA-Z0-9]).
bool contains_symbol(std::string_view text) noexcept {
  for (const unsigned char ch : text) {
    const bool ascii_alnum = (ch >= '0' && ch <= '9') ||
                             (ch >= 'a' && ch <= 'z') ||
                             (ch >= 'A' && ch <= 'Z');
    if (!ascii_alnum) {
      // Любая не-ASCII кодовая точка в Python-регексе [^a-zA-Z0-9] тоже символ.
      return true;
    }
  }
  return false;
}

// Проверяет наличие хотя бы одной ASCII-буквы верхнего регистра (regexp [A-Z]).
bool contains_ascii_uppercase(std::string_view text) noexcept {
  for (const unsigned char ch : text) {
    if (ch >= 'A' && ch <= 'Z') {
      return true;
    }
  }
  return false;
}

// Проверяет наличие хотя бы одной ASCII-буквы нижнего регистра (regexp [a-z]).
bool contains_ascii_lowercase(std::string_view text) noexcept {
  for (const unsigned char ch : text) {
    if (ch >= 'a' && ch <= 'z') {
      return true;
    }
  }
  return false;
}

// Извлекает JSON-строку по ключу либо возвращает nullopt (без исключений).
std::optional<std::string> json_optional_string(const pcp::Json& value,
                                                std::string_view key) {
  if (!value.is_object() || !value.contains(std::string(key))) {
    return std::nullopt;
  }
  const auto& field = value[std::string(key)];
  if (!field.is_string()) {
    return std::nullopt;
  }
  return field.get<std::string>();
}

// Извлекает целочисленное значение по ключу либо возвращает 0.
std::int64_t json_int_or_zero(const pcp::Json& value, std::string_view key) {
  if (!value.is_object() || !value.contains(std::string(key))) {
    return 0;
  }
  const auto& field = value[std::string(key)];
  if (field.is_number_integer()) {
    return field.get<std::int64_t>();
  }
  if (field.is_number_float()) {
    return static_cast<std::int64_t>(field.get<double>());
  }
  return 0;
}

// Возвращает непустое строковое значение поля либо nullopt (аналог проверки truthiness).
std::optional<std::string> json_truthy_string(const pcp::Json& value) {
  if (value.is_string()) {
    const std::string text = value.get<std::string>();
    if (!text.empty()) {
      return text;
    }
  }
  return std::nullopt;
}

}  // namespace

// ============================================================================
// Метрики Prometheus модуля регистрации (synapse/handlers/register.py)
// ============================================================================

pcp::metrics::Counter& registration_counter() {
  static pcp::metrics::Counter counter(
      "synapse_user_registrations_total",
      "Number of new users registered (since restart)",
      pcp::metrics::LabelNames{
          "guest", "shadow_banned", "auth_provider",
          std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& login_counter() {
  static pcp::metrics::Counter counter(
      "synapse_user_logins_total",
      "Number of user logins (since restart)",
      pcp::metrics::LabelNames{
          "guest", "auth_provider",
          std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

void init_registration_counters_for_auth_provider(
    const std::string& auth_provider_type,
    const std::string& auth_provider_id,
    const std::string& server_name) {
  const std::string provider =
      !auth_provider_id.empty() ? auth_provider_id : auth_provider_type;
  for (const bool is_guest : {true, false}) {
    // Инициализируем временной ряд входов нулём, чтобы метрика экспортировалась сразу.
    (void)login_counter().labels(pcp::metrics::LabelMap{
        {"guest", is_guest ? "True" : "False"},
        {"auth_provider", provider},
        {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name},
    });
    for (const bool shadow_banned : {true, false}) {
      (void)registration_counter().labels(pcp::metrics::LabelMap{
          {"guest", is_guest ? "True" : "False"},
          {"shadow_banned", shadow_banned ? "True" : "False"},
          {"auth_provider", provider},
          {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name},
      });
    }
  }
}

// ============================================================================
// 1. PasswordPolicyHandler (synapse/handlers/password_policy.py)
// ============================================================================

PasswordPolicyHandler::PasswordPolicyHandler(
    const pcp::config::HomeServerConfig& config)
    : config_(&config),
      enabled_(config.auth.password_policy_enabled),
      min_length_(config.auth.password_config.policy_minimum_length),
      require_digit_(config.auth.password_config.policy_require_digit),
      require_symbol_(config.auth.password_config.policy_require_symbol),
      require_lowercase_(config.auth.password_config.policy_require_lowercase),
      require_uppercase_(config.auth.password_config.policy_require_uppercase) {
  // Значения плоских полей AuthConfig имеют приоритет, если структурные не заданы.
  if (!min_length_.has_value() && config_->auth.password_policy.is_object() &&
      config_->auth.password_policy.contains("minimum_length") &&
      config_->auth.password_policy["minimum_length"].is_number_integer()) {
    min_length_ =
        config_->auth.password_policy["minimum_length"].get<std::int64_t>();
  }
  if (config_->auth.password_policy.is_object()) {
    const auto& policy = config_->auth.password_policy;
    if (!require_digit_ && policy.contains("require_digit") &&
        policy["require_digit"].is_boolean()) {
      require_digit_ = policy["require_digit"].get<bool>();
    }
    if (!require_symbol_ && policy.contains("require_symbol") &&
        policy["require_symbol"].is_boolean()) {
      require_symbol_ = policy["require_symbol"].get<bool>();
    }
    if (!require_lowercase_ && policy.contains("require_lowercase") &&
        policy["require_lowercase"].is_boolean()) {
      require_lowercase_ = policy["require_lowercase"].get<bool>();
    }
    if (!require_uppercase_ && policy.contains("require_uppercase") &&
        policy["require_uppercase"].is_boolean()) {
      require_uppercase_ = policy["require_uppercase"].get<bool>();
    }
  }
}

void PasswordPolicyHandler::validate_password(const std::string& password) const {
  if (!enabled_) {
    return;
  }

  const std::int64_t minimum_accepted_length = min_length_.value_or(0);
  if (static_cast<std::int64_t>(utf8_codepoint_count(password)) <
      minimum_accepted_length) {
    throw pcp::api::PasswordRefusedError(
        "The password must be at least " +
            std::to_string(minimum_accepted_length) + " characters long",
        pcp::api::ErrorCode::PASSWORD_TOO_SHORT);
  }

  if (require_digit_ && !contains_ascii_digit(password)) {
    throw pcp::api::PasswordRefusedError(
        "The password must include at least one digit",
        pcp::api::ErrorCode::PASSWORD_NO_DIGIT);
  }

  if (require_symbol_ && !contains_symbol(password)) {
    throw pcp::api::PasswordRefusedError(
        "The password must include at least one symbol",
        pcp::api::ErrorCode::PASSWORD_NO_SYMBOL);
  }

  if (require_uppercase_ && !contains_ascii_uppercase(password)) {
    throw pcp::api::PasswordRefusedError(
        "The password must include at least one uppercase letter",
        pcp::api::ErrorCode::PASSWORD_NO_UPPERCASE);
  }

  if (require_lowercase_ && !contains_ascii_lowercase(password)) {
    throw pcp::api::PasswordRefusedError(
        "The password must include at least one lowercase letter",
        pcp::api::ErrorCode::PASSWORD_NO_LOWERCASE);
  }
}

pcp::Json PasswordPolicyHandler::get_policy_dict() const {
  if (!config_) {
    return pcp::Json::object();
  }
  return config_->auth.password_config.to_client_policy_json();
}

// ============================================================================
// 2. SetPasswordHandler (synapse/handlers/set_password.py)
// ============================================================================

SetPasswordHandler::SetPasswordHandler(SetPasswordHandlerDependencies deps)
    : store_(std::move(deps.store)),
      auth_handler_(std::move(deps.auth_handler)),
      hooks_(std::move(deps.hooks)),
      hs_(deps.hs) {
  if (!store_) {
    throw std::invalid_argument("SetPasswordHandler requires a non-null store");
  }
  if (!auth_handler_) {
    throw std::invalid_argument(
        "SetPasswordHandler requires a non-null auth handler");
  }
}

void SetPasswordHandler::set_password(
    const std::string& user_id,
    const std::optional<std::string>& password_hash,
    bool logout_devices,
    const std::optional<pcp::types::Requester>& requester) {
  if (!auth_handler_->can_change_password()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Password change disabled",
        pcp::api::ErrorCode::FORBIDDEN);
  }

  try {
    store_->registration->user_set_password_hash(user_id, password_hash);
  } catch (const pcp::api::StoreError& e) {
    if (e.code == pcp::api::HttpStatus::NOT_FOUND) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::NOT_FOUND,
          "Unknown user",
          pcp::api::ErrorCode::NOT_FOUND);
    }
    throw;
  }

  if (!logout_devices) {
    return;
  }

  // Сначала удаляем все остальные устройства пользователя.
  const std::optional<std::string> except_device_id =
      requester.has_value() ? requester->device_id : std::nullopt;

  if (hooks_.delete_all_devices_for_user) {
    hooks_.delete_all_devices_for_user(user_id, except_device_id);
  } else {
    std::vector<std::string> device_ids;
    const auto devices = store_->devices->get_devices_by_user(user_id);
    for (const auto& entry : devices) {
      if (except_device_id.has_value() && entry.first == *except_device_id) {
        continue;
      }
      device_ids.push_back(entry.first);
    }
    if (!device_ids.empty()) {
      store_->devices->delete_devices(user_id, device_ids);
    }
  }

  // Затем удаляем токены доступа, не привязанные к устройствам (или к текущему устройству).
  const std::optional<std::int64_t> except_access_token_id =
      requester.has_value() ? requester->access_token_id : std::nullopt;
  auth_handler_->delete_access_tokens_for_user(
      user_id, except_access_token_id);
}

// ============================================================================
// 3. AccountValidityHandler (synapse/handlers/account_validity.py)
// ============================================================================

AccountValidityHandler::AccountValidityHandler(
    AccountValidityHandlerDependencies deps)
    : config_(deps.config),
      clock_(deps.clock),
      store_(std::move(deps.store)),
      send_email_handler_(std::move(deps.send_email_handler)),
      module_callbacks_(std::move(deps.module_callbacks)),
      hs_(deps.hs),
      alive_flag_(std::make_shared<std::atomic<bool>>(true)) {
  if (!config_ || !clock_ || !store_) {
    throw std::invalid_argument(
        "AccountValidityHandler requires non-null config, clock, and store");
  }

  account_validity_enabled_ = config_->account_validity.account_validity_enabled;
  renew_by_email_enabled_ =
      config_->account_validity.account_validity_renew_by_email_enabled;

  if (account_validity_enabled_) {
    period_ms_ = config_->account_validity.account_validity_period;
  }

  if (account_validity_enabled_ && renew_by_email_enabled_) {
    renew_at_ms_ = config_->account_validity.account_validity_renew_at;

    // Проверяем письма продления и отправляем их каждые 30 минут.
    if (config_->worker.run_background_tasks && !clock_->is_shutdown()) {
      const auto alive = alive_flag_;
      const std::string server_name = config_->server.server_name;
      send_renewal_emails_loop_ = clock_->looping_call(
          [this, alive, server_name]() {
            if (!alive->load(std::memory_order_acquire)) {
              return;
            }
            pcp::metrics::run_as_background_process(
                "send_renewals", server_name,
                [this]() { this->send_renewal_emails(); });
          },
          static_cast<double>(SEND_RENEWAL_EMAILS_INTERVAL_MS) / 1000.0);
    }
  }
}

AccountValidityHandler::~AccountValidityHandler() { shutdown(); }

void AccountValidityHandler::shutdown() {
  if (alive_flag_) {
    alive_flag_->store(false, std::memory_order_release);
  }
  if (send_renewal_emails_loop_) {
    send_renewal_emails_loop_->stop();
    send_renewal_emails_loop_.reset();
  }
}

bool AccountValidityHandler::is_user_expired(const std::string& user_id) {
  if (module_callbacks_) {
    const std::optional<bool> expired =
        module_callbacks_->is_user_expired(user_id);
    if (expired.has_value()) {
      return *expired;
    }
  }

  if (account_validity_enabled_) {
    // Резервный путь: проверяем срок действия в БД, если модули не дали ответа.
    return store_->registration->is_account_expired(user_id,
                                                    clock_->time_msec());
  }

  return false;
}

void AccountValidityHandler::on_user_registration(const std::string& user_id) {
  if (module_callbacks_) {
    module_callbacks_->on_user_registration(user_id);
  }
}

void AccountValidityHandler::on_user_login(
    const std::string& user_id,
    const std::optional<std::string>& auth_provider_type,
    const std::optional<std::string>& auth_provider_id) {
  if (module_callbacks_) {
    module_callbacks_->on_user_login(user_id, auth_provider_type,
                                     auth_provider_id);
  }
}

void AccountValidityHandler::send_renewal_emails() {
  const std::vector<std::pair<std::string, std::int64_t>> expiring_users =
      store_->registration->get_users_expiring_soon();

  for (const auto& [user_id, expiration_ts_ms] : expiring_users) {
    try {
      send_renewal_email(user_id, expiration_ts_ms);
    } catch (const std::exception& e) {
      account_validity_logger()->warningf(
          "Failed to send renewal email to %s: %s", user_id.c_str(), e.what());
    }
  }
}

void AccountValidityHandler::send_renewal_email_to_user(
    const std::string& user_id) {
  // Если модуль поддерживает отправку письма продления, делегируем ему.
  if (module_callbacks_) {
    const auto legacy_send_mail = module_callbacks_->on_legacy_send_mail();
    if (legacy_send_mail) {
      legacy_send_mail(user_id);
      return;
    }
  }

  if (!renew_by_email_enabled_) {
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Account renewal via email is disabled on this server.",
        pcp::api::ErrorCode::FORBIDDEN);
  }

  const std::optional<std::int64_t> expiration_ts =
      store_->registration->get_expiration_ts_for_user(user_id);

  if (!expiration_ts.has_value()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "User has no expiration time: " + user_id,
        pcp::api::ErrorCode::UNKNOWN);
  }

  send_renewal_email(user_id, *expiration_ts);
}

void AccountValidityHandler::send_renewal_email(const std::string& user_id,
                                                std::int64_t expiration_ts) {
  const std::vector<std::string> addresses = get_email_addresses_for_user(user_id);

  // Если у пользователя нет ни одного email-адреса, письмо отправлять некуда:
  // ему придётся попросить администратора продлить учётную запись вручную.
  if (addresses.empty()) {
    return;
  }

  std::string user_display_name = user_id;
  try {
    const std::optional<std::string> stored_display_name =
        store_->profile->get_profile_displayname(
            pcp::types::UserID::from_string(user_id));
    if (stored_display_name.has_value()) {
      user_display_name = *stored_display_name;
    }
  } catch (const pcp::api::StoreError&) {
    user_display_name = user_id;
  }

  const std::string renewal_token = get_renewal_token(user_id);
  const std::string url =
      config_->server.public_baseurl +
      "_matrix/client/unstable/account_validity/renew?token=" + renewal_token;

  pcp::Json template_vars = pcp::Json::object();
  template_vars["display_name"] = user_display_name;
  template_vars["expiration_ts"] = expiration_ts;
  template_vars["url"] = url;

  std::string html_text;
  std::string plain_text;

  if (config_->email.account_validity_template_html.has_value()) {
    html_text = config_->email.account_validity_template_html->render(
        template_vars);
  } else {
    html_text = "<p>Your account will expire at " +
                std::to_string(expiration_ts) + " ms. Renew it here: <a href=\"" +
                url + "\">" + url + "</a></p>";
  }

  if (config_->email.account_validity_template_text.has_value()) {
    plain_text = config_->email.account_validity_template_text->render(
        template_vars);
  } else {
    plain_text = "Your account will expire at " +
                 std::to_string(expiration_ts) + " ms. Renew it here: " + url;
  }

  if (!send_email_handler_) {
    account_validity_logger()->warning(
        "No send_email_handler configured; skipping renewal email");
    return;
  }

  // Тема письма задаётся шаблоном с подстановкой `%(app)s`.
  const std::string subject = pcp::push::format_percent_template(
      config_->account_validity.account_validity_renew_email_subject,
      {{"app", config_->email.email_app_name}});

  for (const std::string& address : addresses) {
    // Отправляем письмо на «чистый» адрес без отображаемого имени.
    const auto addr_pair = pcp::config::parse_email_addr(address);
    const std::string& addr_spec = addr_pair.second;
    const std::string raw_to = addr_spec.empty() ? address : addr_spec;

    send_email_handler_->send_email(raw_to, subject,
                                    config_->email.email_app_name, html_text,
                                    plain_text);
  }

  store_->registration->set_renewal_mail_status(user_id, true);
}

std::vector<std::string> AccountValidityHandler::get_email_addresses_for_user(
    const std::string& user_id) const {
  const std::vector<pcp::storage::main::ThreepidResult> threepids =
      store_->registration->user_get_threepids(user_id);

  std::vector<std::string> addresses;
  addresses.reserve(threepids.size());
  for (const auto& threepid : threepids) {
    if (threepid.medium == "email") {
      addresses.push_back(threepid.address);
    }
  }
  return addresses;
}

std::string AccountValidityHandler::get_renewal_token(
    const std::string& user_id) {
  for (int attempts = 0; attempts < 5; ++attempts) {
    try {
      const std::string renewal_token =
          pcp::util::random_string(RENEWAL_TOKEN_LENGTH);
      store_->registration->set_renewal_token_for_user(user_id, renewal_token);
      return renewal_token;
    } catch (const pcp::api::StoreError&) {
      continue;
    }
  }
  throw pcp::api::StoreError(
      500, "Couldn't generate a unique string as refresh string.");
}

std::tuple<bool, bool, std::int64_t> AccountValidityHandler::renew_account(
    const std::string& renewal_token) {
  // Если модуль поддерживает продление по токену, делегируем ему.
  if (module_callbacks_) {
    const auto legacy_renew = module_callbacks_->on_legacy_renew();
    if (legacy_renew) {
      return legacy_renew(renewal_token);
    }
  }

  std::string user_id;
  std::int64_t current_expiration_ts = 0;
  std::optional<std::int64_t> token_used_ts;

  try {
    std::tie(user_id, current_expiration_ts, token_used_ts) =
        store_->registration->get_user_from_renewal_token(renewal_token);
  } catch (const pcp::api::StoreError&) {
    return {false, false, 0};
  }

  // Проверяем, не был ли токен уже использован ранее.
  if (token_used_ts.has_value() && *token_used_ts != 0) {
    account_validity_logger()->infof(
        "User '%s' attempted to use previously used token '%s' to renew account",
        user_id.c_str(), renewal_token.c_str());
    return {false, true, current_expiration_ts};
  }

  account_validity_logger()->debugf("Renewing an account for user %s",
                                    user_id.c_str());

  // Передаём токен продления, чтобы он не был очищен: пользователь может
  // повторно кликнуть ссылку в письме, и токен должен остаться валидным.
  const std::int64_t new_expiration_ts = renew_account_for_user(
      user_id, std::nullopt, false, renewal_token);

  return {true, false, new_expiration_ts};
}

std::int64_t AccountValidityHandler::renew_account_for_user(
    const std::string& user_id,
    std::optional<std::int64_t> expiration_ts,
    bool email_sent,
    const std::optional<std::string>& renewal_token,
    std::optional<std::int64_t> token_used_ts) {
  const std::int64_t now = clock_->time_msec();
  if (!expiration_ts.has_value()) {
    expiration_ts = now + period_ms_;
  }

  store_->registration->set_account_validity_for_user(
      user_id, *expiration_ts, email_sent, renewal_token, token_used_ts);

  return *expiration_ts;
}

std::optional<pcp::Json> AccountValidityHandler::on_legacy_admin_request(
    pcp::http::SynapseRequest& request) {
  if (!module_callbacks_) {
    return std::nullopt;
  }
  const auto legacy_admin_request = module_callbacks_->on_legacy_admin_request();
  if (!legacy_admin_request) {
    return std::nullopt;
  }
  return legacy_admin_request(request);
}

// ============================================================================
// 4. AccountHandler (synapse/handlers/account.py, MSC3720)
// ============================================================================

AccountHandler::AccountHandler(AccountHandlerDependencies deps)
    : config_(deps.config),
      store_(std::move(deps.store)),
      federation_client_(std::move(deps.federation_client)),
      account_validity_handler_(std::move(deps.account_validity_handler)),
      is_mine_server_name_(std::move(deps.is_mine_server_name)),
      hs_(deps.hs) {
  if (!config_ || !store_) {
    throw std::invalid_argument(
        "AccountHandler requires non-null config and store");
  }
}

bool AccountHandler::is_mine_server_name(std::string_view server_name) const
    noexcept {
  if (is_mine_server_name_) {
    return is_mine_server_name_(server_name);
  }
  return server_name == config_->server.server_name;
}

std::pair<pcp::Json, std::vector<std::string>> AccountHandler::get_account_statuses(
    const std::vector<std::string>& user_ids,
    bool allow_remote) {
  pcp::Json statuses = pcp::Json::object();
  std::vector<std::string> failures;
  std::vector<pcp::types::UserID> remote_users;

  for (const std::string& raw_user_id : user_ids) {
    pcp::types::UserID user_id;
    try {
      user_id = pcp::types::UserID::from_string(raw_user_id);
    } catch (const pcp::api::SynapseError&) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Not a valid Matrix user ID: " + raw_user_id,
          pcp::api::ErrorCode::INVALID_PARAM);
    }

    if (is_mine_server_name(user_id.domain)) {
      statuses[user_id.to_string()] = get_local_account_status(user_id.to_string());
    } else {
      if (!allow_remote) {
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::BAD_REQUEST,
            "Not a local user: " + raw_user_id,
            pcp::api::ErrorCode::INVALID_PARAM);
      }
      remote_users.push_back(std::move(user_id));
    }
  }

  if (allow_remote && !remote_users.empty()) {
    // Группируем удалённых пользователей по домашнему серверу, чтобы отправить
    // по одному запросу федерации на каждый удалённый сервер.
    std::map<std::string, std::vector<std::string>> by_destination;
    for (const auto& user : remote_users) {
      by_destination[user.domain].push_back(user.to_string());
    }

    for (const auto& [destination, users] : by_destination) {
      auto [remote_statuses, remote_failures] =
          get_remote_account_statuses(destination, users);

      if (remote_statuses.is_object()) {
        statuses.update(remote_statuses);
      }
      failures.insert(failures.end(), remote_failures.begin(),
                      remote_failures.end());
    }
  }

  return {statuses, failures};
}

pcp::Json AccountHandler::get_local_account_status(const std::string& user_id) {
  pcp::Json status = pcp::Json::object();
  status["exists"] = false;

  const std::optional<pcp::types::UserInfo> userinfo =
      store_->registration->get_user_by_id(user_id);

  if (userinfo.has_value()) {
    status = pcp::Json::object();
    status["exists"] = true;
    status["deactivated"] = userinfo->is_deactivated;

    if (config_->server.use_account_validity_in_account_status &&
        account_validity_handler_) {
      status["org.matrix.expired"] =
          account_validity_handler_->is_user_expired(user_id);
    }
  }

  return status;
}

std::pair<pcp::Json, std::vector<std::string>>
AccountHandler::get_remote_account_statuses(
    const std::string& destination,
    const std::vector<std::string>& user_ids) {
  if (!federation_client_) {
    return {pcp::Json::object(), user_ids};
  }

  try {
    return federation_client_->get_account_status(destination, user_ids);
  } catch (const std::exception& e) {
    register_logger()->warningf(
        "Failed to fetch account statuses from %s: %s", destination.c_str(),
        e.what());
    return {pcp::Json::object(), user_ids};
  }
}

// ============================================================================
// 5. DeactivateAccountHandler (synapse/handlers/deactivate_account.py)
// ============================================================================

DeactivateAccountHandler::DeactivateAccountHandler(
    DeactivateAccountHandlerDependencies deps)
    : config_(deps.config),
      clock_(deps.clock),
      store_(std::move(deps.store)),
      auth_handler_(std::move(deps.auth_handler)),
      pusher_pool_(std::move(deps.pusher_pool)),
      third_party_rules_(std::move(deps.third_party_rules)),
      notifier_(std::move(deps.notifier)),
      hooks_(std::move(deps.hooks)),
      hs_(deps.hs),
      alive_flag_(std::make_shared<std::atomic<bool>>(true)) {
  if (!config_ || !clock_ || !store_) {
    throw std::invalid_argument(
        "DeactivateAccountHandler requires non-null config, clock, and store");
  }
  if (!auth_handler_) {
    throw std::invalid_argument(
        "DeactivateAccountHandler requires a non-null auth handler");
  }

  // Запускаем цикл выхода пользователей из комнат, чтобы он мог продолжить
  // работу, прерванную предыдущим завершением процесса.
  if (config_->worker.run_background_tasks && !clock_->is_shutdown()) {
    const auto alive = alive_flag_;
    parter_startup_call_ = clock_->call_later(0.0, [this, alive]() {
      if (!alive->load(std::memory_order_acquire)) {
        return;
      }
      this->start_user_parting();
    });
  }
}

DeactivateAccountHandler::~DeactivateAccountHandler() { shutdown(); }

void DeactivateAccountHandler::shutdown() {
  if (alive_flag_) {
    alive_flag_->store(false, std::memory_order_release);
  }
  // Дожидаемся завершения фонового партера, чтобы он не обращался к этому объекту.
  if (parter_future_.valid()) {
    parter_future_.wait();
  }
  if (parter_startup_call_) {
    try {
      if (parter_startup_call_->active()) {
        parter_startup_call_->cancel();
      }
    } catch (const std::logic_error&) {
      // Вызов уже выполнен или отменён — это нормальная ситуация при остановке.
    }
    parter_startup_call_.reset();
  }
}

std::string DeactivateAccountHandler::deactivate_account(
    const std::string& user_id,
    bool erase_data,
    const pcp::types::Requester& requester,
    const std::optional<std::string>& id_server,
    bool by_admin) {
  // Проверяем, разрешена ли деактивация данного пользователя сторонними правилами.
  if (third_party_rules_ &&
      !third_party_rules_->check_can_deactivate_user(user_id, by_admin)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Deactivation of this user is forbidden",
        pcp::api::ErrorCode::FORBIDDEN);
  }

  deactivate_logger()->infof(
      "%s requested deactivation of %s erase_data=%s id_server=%s",
      requester.user_id.c_str(), user_id.c_str(), erase_data ? "True" : "False",
      id_server.has_value() ? id_server->c_str() : "None");

  // Отменяем отложенные события пользователя (MSC4140) в первую очередь,
  // чтобы ни одно из них не было отправлено во время деактивации.
  if (store_->msc.delayed_events) {
    try {
      (void)store_->msc.delayed_events->cancel_delayed_events_for_user(
          pcp::types::get_localpart_from_id(user_id));
    } catch (const pcp::api::StoreError& e) {
      deactivate_logger()->warningf(
          "Failed to cancel delayed events for %s: %s", user_id.c_str(),
          e.what());
    }
  }

  // Изначально считаем, что сервер идентификации поддерживает отвязку 3PID.
  bool identity_server_supports_unbinding = true;

  // Пытаемся отвязать все известные привязанные 3PID от серверов идентификации.
  const std::vector<pcp::storage::main::ThreepidResult> local_threepids =
      store_->registration->user_get_threepids(user_id);
  const std::vector<std::pair<std::string, std::string>> bound_threepids =
      store_->registration->user_get_bound_threepids(user_id);

  for (const auto& [medium, address] : bound_threepids) {
    if (!auth_handler_->hooks().unbind_threepid_on_identity_server) {
      // Нет подключённого IdentityHandler — отвязка невозможна.
      identity_server_supports_unbinding = false;
      continue;
    }
    try {
      const bool unbound =
          auth_handler_->hooks().unbind_threepid_on_identity_server(
              user_id, medium, address, id_server.value_or(""));
      identity_server_supports_unbinding =
          identity_server_supports_unbinding && unbound;
    } catch (const std::exception& e) {
      deactivate_logger()->errorf(
          "Failed to remove threepid from ID server: %s", e.what());
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Failed to remove threepid from ID server",
          pcp::api::ErrorCode::UNKNOWN);
    }
  }

  // Удаляем локальные ассоциации 3PID данной учётной записи.
  for (const auto& threepid : local_threepids) {
    auth_handler_->delete_local_threepid(user_id, threepid.medium,
                                         threepid.address);
  }

  // Удаляем все устройства пользователя (вместе со связанными токенами доступа).
  if (hooks_.delete_all_devices_for_user) {
    hooks_.delete_all_devices_for_user(user_id);
  } else {
    std::vector<std::string> device_ids;
    const auto devices = store_->devices->get_devices_by_user(user_id);
    for (const auto& entry : devices) {
      device_ids.push_back(entry.first);
    }
    if (!device_ids.empty()) {
      store_->devices->delete_devices(user_id, device_ids);
    }
  }

  // Удаляем оставшиеся токены доступа, не привязанные к устройствам.
  auth_handler_->delete_access_tokens_for_user(user_id);

  // Сбрасываем пароль учётной записи.
  store_->registration->user_set_password_hash(user_id, std::nullopt);

  // Большинство pushers удалено вместе с устройствами, но нужно удалить и те,
  // которые не связаны с устройствами (например, email-pushers).
  if (pusher_pool_) {
    pusher_pool_->delete_all_pushers_for_user(user_id);
  }

  // Добавляем пользователя в очередь на выход из всех комнат.
  store_->registration->add_user_pending_deactivation(user_id);

  // Удаляем пользователя из каталога пользователей.
  if (hooks_.handle_local_user_removed) {
    hooks_.handle_local_user_removed(user_id);
  } else if (store_->user_directory) {
    store_->user_directory->remove_from_user_dir(user_id);
  }

  // Помечаем пользователя стёртым, если запрошено GDPR-стирание данных.
  if (erase_data) {
    const pcp::types::UserID user = pcp::types::UserID::from_string(user_id);

    // Удаляем отображаемое имя, аватар и дополнительные поля профиля.
    // Исторические state-события могут сохраниться как история сообщений.
    if (hooks_.set_displayname) {
      hooks_.set_displayname(user, std::nullopt, by_admin, true);
    }
    if (hooks_.set_avatar_url) {
      hooks_.set_avatar_url(user, std::nullopt, by_admin, true);
    }
    if (!hooks_.set_displayname || !hooks_.set_avatar_url) {
      store_->profile->delete_profile(user);
    }

    if (store_->user_erasure) {
      deactivate_logger()->infof("Marking %s as erased", user_id.c_str());
      store_->user_erasure->mark_user_erased(user_id);
    }
  }

  // Отклоняем все ожидающие приглашения и knocks, чтобы пользователь
  // не отображался в списках участников комнат.
  reject_pending_invites_and_knocks_for_user(user_id);

  // Удаляем всю информацию о пользователе из таблицы account_validity.
  if (config_->account_validity.account_validity_enabled &&
      store_->registration) {
    store_->registration->delete_account_validity_for_user(user_id);
  }

  // Помечаем пользователя деактивированным.
  store_->registration->set_user_deactivated_status(user_id, true);

  // Удаляем account data (включая игнорируемых пользователей и push-правила).
  if (store_->account_data) {
    store_->account_data->purge_account_data_for_user(user_id);
  }

  // Удаляем подписки на треды.
  if (store_->msc.thread_subscriptions) {
    store_->msc.thread_subscriptions->purge_thread_subscription_settings_for_user(
        user_id);
  }

  // Удаляем серверные резервные копии ключей E2EE.
  if (store_->e2e_room_keys) {
    store_->e2e_room_keys->bulk_delete_backup_keys_and_versions_for_user(user_id);
  }

  // Уведомляем модули и запускаем процесс выхода из комнат.
  notify_account_deactivated(user_id, by_admin);

  return identity_server_supports_unbinding ? "success" : "no-support";
}

void DeactivateAccountHandler::notify_account_deactivated(
    const std::string& user_id,
    bool by_admin) {
  // Сообщаем смежным подсистемам/воркерам о факте деактивации через Notifier.
  if (notifier_) {
    notifier_->on_new_replication_data();
  }

  // Запускаем процесс выхода пользователя из комнат (если он ещё не запущен).
  start_user_parting();

  // Сообщаем модулям, что пользователь деактивирован.
  if (third_party_rules_) {
    third_party_rules_->on_user_deactivation_status_changed(user_id, true,
                                                            by_admin);
  }
}

void DeactivateAccountHandler::reject_pending_invites_and_knocks_for_user(
    const std::string& user_id) {
  const pcp::types::UserID user = pcp::types::UserID::from_string(user_id);

  const std::vector<pcp::storage::RoomsForUser> pending_invites =
      store_->roommember->get_invited_rooms_for_local_user(user_id);
  const std::vector<pcp::storage::RoomsForUser> pending_knocks =
      store_->roommember->get_knocked_at_rooms_for_local_user(user_id);

  const pcp::types::Requester requester = pcp::types::create_requester(
      user, std::nullopt, false, {}, false, std::nullopt, std::nullopt,
      config_->server.server_name);

  auto reject_room = [&](const pcp::storage::RoomsForUser& room) {
    try {
      if (hooks_.update_membership) {
        hooks_.update_membership(requester, user, room.room_id,
                                 std::string(pcp::api::Membership::LEAVE),
                                 false, false);
      }
      deactivate_logger()->infof(
          "Rejected %s for deactivated user %s in room %s",
          room.membership.c_str(), user_id.c_str(), room.room_id.c_str());
    } catch (const std::exception& e) {
      deactivate_logger()->errorf(
          "Failed to reject %s for user %s in room %s: ignoring and continuing "
          "(%s)",
          room.membership.c_str(), user_id.c_str(), room.room_id.c_str(),
          e.what());
    }
  };

  for (const auto& room : pending_invites) {
    reject_room(room);
  }
  for (const auto& room : pending_knocks) {
    reject_room(room);
  }
}

void DeactivateAccountHandler::start_user_parting() {
  if (user_parter_running_.exchange(true, std::memory_order_acq_rel)) {
    return;
  }

  // Сохраняем future, чтобы деструктор std::async не блокировал вызывающий поток.
  const std::string server_name = config_->server.server_name;
  parter_future_ = pcp::metrics::run_as_background_process_async(
      "user_parter_loop", server_name, [this]() { this->user_parter_loop(); });
}

void DeactivateAccountHandler::user_parter_loop() {
  user_parter_running_.store(true, std::memory_order_release);
  deactivate_logger()->info("Starting user parter");
  try {
    while (alive_flag_->load(std::memory_order_acquire)) {
      const std::optional<std::string> user_id =
          store_->registration->get_user_pending_deactivation();
      if (!user_id.has_value()) {
        break;
      }
      deactivate_logger()->infof("User parter parting %s", user_id->c_str());
      try {
        part_user(*user_id, false);
      } catch (const std::exception& e) {
        deactivate_logger()->errorf("Failed to part user %s: %s",
                                    user_id->c_str(), e.what());
      }
      store_->registration->del_user_pending_deactivation(*user_id);
      deactivate_logger()->infof("User parter finished parting %s",
                                 user_id->c_str());
    }
    deactivate_logger()->info("User parter finished: stopping");
  } catch (const std::exception& e) {
    deactivate_logger()->errorf("User parter failed: %s", e.what());
    user_parter_running_.store(false, std::memory_order_release);
    throw;
  }
  user_parter_running_.store(false, std::memory_order_release);
}

void DeactivateAccountHandler::part_user(const std::string& user_id,
                                         bool erase_data) {
  const pcp::types::UserID user = pcp::types::UserID::from_string(user_id);
  const std::set<std::string> rooms_for_user =
      store_->roommember->get_rooms_for_user(user_id);

  const pcp::types::Requester requester = pcp::types::create_requester(
      user, std::nullopt, false, {}, false, std::nullopt, std::nullopt,
      config_->server.server_name);

  const bool should_erase =
      erase_data || (store_->user_erasure &&
                     store_->user_erasure->is_user_erased(user_id));

  for (const std::string& room_id : rooms_for_user) {
    deactivate_logger()->infof("User parter parting %s from %s",
                               user_id.c_str(), room_id.c_str());
    try {
      // Перед выходом помечаем исторические события членства истекшими, если нужно.
      if (should_erase && store_->censor) {
        const std::set<std::string> event_ids =
            store_->roommember->get_membership_event_ids_for_user(user_id,
                                                                  room_id);
        for (const std::string& event_id : event_ids) {
          store_->censor->expire_event(event_id);
        }
      }

      if (hooks_.update_membership) {
        hooks_.update_membership(requester, user, room_id,
                                 std::string(pcp::api::Membership::LEAVE),
                                 false, false);
      }

      // Помечаем комнату забытой: пользователь уже не сможет сделать это сам.
      // Это может привести к последующей очистке комнаты.
      store_->roommember->forget(user_id, room_id);
    } catch (const std::exception& e) {
      deactivate_logger()->errorf(
          "Failed to part user %s from room %s: ignoring and continuing (%s)",
          user_id.c_str(), room_id.c_str(), e.what());
    }
  }
}

void DeactivateAccountHandler::activate_account(
    const std::string& user_id,
    const std::optional<std::string>& password_hash,
    bool by_admin) {
  const pcp::types::UserID user = pcp::types::UserID::from_string(user_id);

  // Убеждаемся, что пользователь не помечен стёртым.
  if (store_->user_erasure) {
    store_->user_erasure->mark_user_not_erased(user_id);
  }

  // Строка профиля удаляется при стирании, поэтому создаём её при необходимости.
  store_->profile->create_profile(user);

  // Помечаем пользователя активным.
  store_->registration->set_user_deactivated_status(user_id, false);

  if (password_hash.has_value()) {
    store_->registration->user_set_password_hash(user_id, password_hash);
  }

  if (third_party_rules_) {
    third_party_rules_->on_user_deactivation_status_changed(user_id, false,
                                                            by_admin);
  }

  // Добавляем пользователя в каталог при необходимости. Это нужно делать после
  // реактивации, поскольку деактивированные пользователи исключаются из каталога.
  const pcp::storage::ProfileInfo profile = store_->profile->get_profileinfo(user);
  if (hooks_.handle_local_profile_change) {
    hooks_.handle_local_profile_change(user_id, profile);
  } else if (store_->user_directory) {
    store_->user_directory->update_profile_in_user_dir(
        user_id, profile.display_name, profile.avatar_url);
  }
}

// ============================================================================
// 6. Проверщики этапов UIAA (synapse/handlers/ui_auth/checkers.py)
// ============================================================================

DummyAuthChecker::DummyAuthChecker(const pcp::config::HomeServerConfig& config)
    : config_(&config) {}

bool DummyAuthChecker::is_enabled() const { return true; }

std::optional<pcp::Json> DummyAuthChecker::check_auth(
    const pcp::Json& /*authdict*/,
    const std::optional<std::string>& /*clientip*/) {
  return pcp::Json(true);
}

TermsAuthChecker::TermsAuthChecker(const pcp::config::HomeServerConfig& config)
    : config_(&config) {}

bool TermsAuthChecker::is_enabled() const { return true; }

std::optional<pcp::Json> TermsAuthChecker::check_auth(
    const pcp::Json& /*authdict*/,
    const std::optional<std::string>& /*clientip*/) {
  return pcp::Json(true);
}

RecaptchaAuthChecker::RecaptchaAuthChecker(
    const pcp::config::HomeServerConfig& config,
    std::shared_ptr<pcp::http::SimpleHttpClient> http_client)
    : config_(&config), http_client_(std::move(http_client)) {}

bool RecaptchaAuthChecker::is_enabled() const {
  return config_ && config_->captcha.recaptcha_private_key.has_value() &&
         !config_->captcha.recaptcha_private_key->empty();
}

std::optional<pcp::Json> RecaptchaAuthChecker::check_auth(
    const pcp::Json& authdict,
    const std::optional<std::string>& clientip) {
  if (!authdict.is_object() || !authdict.contains("response") ||
      !authdict["response"].is_string()) {
    // Клиент пытался пройти captcha, но не передал параметр — ошибка запроса.
    throw pcp::api::LoginError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Captcha response is required",
        pcp::api::ErrorCode::CAPTCHA_NEEDED);
  }

  const std::string user_response = authdict["response"].get<std::string>();

  ui_auth_checker_logger()->infof(
      "Submitting recaptcha response %s with remoteip %s",
      user_response.c_str(), clientip.value_or("").c_str());

  if (!is_enabled() || !http_client_) {
    throw pcp::api::LoginError(
        pcp::api::HttpStatus::UNAUTHORIZED,
        "Captcha authentication failed",
        pcp::api::ErrorCode::UNAUTHORIZED);
  }

  pcp::Json resp_body = pcp::Json::object();
  try {
    pcp::http::QueryParams args;
    args["secret"] = {*config_->captcha.recaptcha_private_key};
    args["response"] = {user_response};
    if (clientip.has_value() && !clientip->empty()) {
      args["remoteip"] = {*clientip};
    }
    resp_body = http_client_->post_urlencoded_get_json(
        config_->captcha.recaptcha_siteverify_api, args, std::nullopt);
  } catch (const pcp::api::HttpResponseException& e) {
    // Twisted может вернуть тело ответа вместе с ошибкой — разбираем его.
    const std::string& raw = e.response;
    if (raw.empty()) {
      throw pcp::api::LoginError(
          pcp::api::HttpStatus::UNAUTHORIZED,
          "Captcha authentication failed",
          pcp::api::ErrorCode::UNAUTHORIZED);
    }
    try {
      resp_body = pcp::Json::parse(raw);
    } catch (const std::exception&) {
      throw pcp::api::LoginError(
          pcp::api::HttpStatus::UNAUTHORIZED,
          "Captcha authentication failed",
          pcp::api::ErrorCode::UNAUTHORIZED);
    }
  } catch (const std::exception& e) {
    ui_auth_checker_logger()->warningf("Error fetching recaptcha response: %s",
                                       e.what());
    throw pcp::api::LoginError(
        pcp::api::HttpStatus::UNAUTHORIZED,
        "Captcha authentication failed",
        pcp::api::ErrorCode::UNAUTHORIZED);
  }

  if (resp_body.is_object() && resp_body.contains("success")) {
    // Имя хоста намеренно не проверяется: важно только то, что клиент прошёл CAPTCHA.
    bool success = false;
    if (resp_body["success"].is_boolean()) {
      success = resp_body["success"].get<bool>();
    } else if (resp_body["success"].is_number()) {
      success = resp_body["success"].get<double>() != 0.0;
    }
    ui_auth_checker_logger()->infof(
        "%s reCAPTCHA from hostname %s", success ? "Successful" : "Failed",
        json_optional_string(resp_body, "hostname").value_or("None").c_str());
    if (success) {
      return pcp::Json(true);
    }
  }

  throw pcp::api::LoginError(
      pcp::api::HttpStatus::UNAUTHORIZED,
      "Captcha authentication failed",
      pcp::api::ErrorCode::UNAUTHORIZED);
}

BaseThreepidAuthChecker::BaseThreepidAuthChecker(
    const pcp::config::HomeServerConfig& config,
    std::shared_ptr<pcp::storage::main::DataStore> store,
    std::shared_ptr<PasswordAuthProvider> password_auth_provider,
    RemoteThreepidCheckCallback remote_check_cb)
    : config_(&config),
      store_(std::move(store)),
      password_auth_provider_(std::move(password_auth_provider)),
      remote_check_cb_(std::move(remote_check_cb)) {}

std::optional<pcp::Json> BaseThreepidAuthChecker::check_threepid_creds(
    const pcp::Json& threepid_creds) {
  const std::string medium_str(medium());
  const std::string client_secret =
      json_optional_string(threepid_creds, "client_secret").value_or("");
  const std::string sid =
      json_optional_string(threepid_creds, "sid").value_or("");

  // msisdn всегда проверяется через сервер идентификации/делегат.
  if (medium_str == "msisdn") {
    if (!supports_remote_validation()) {
      throw pcp::api::LoginError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Unable to validate threepid: remote validation is not supported",
          pcp::api::ErrorCode::INVALID_PARAM);
    }
    if (!config_->registration.account_threepid_delegate_msisdn.has_value()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Phone number verification is not enabled on this homeserver",
          pcp::api::ErrorCode::UNKNOWN);
    }
    if (!remote_check_cb_) {
      throw pcp::api::LoginError(
          pcp::api::HttpStatus::UNAUTHORIZED,
          "Unable to get validated threepid",
          pcp::api::ErrorCode::UNAUTHORIZED);
    }
    return remote_check_cb_(medium_str, threepid_creds);
  }

  if (medium_str != "email") {
    // Этого не может произойти: medium задаётся конкретным подклассом.
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
        "Unrecognized threepid medium: " + medium_str,
        pcp::api::ErrorCode::UNKNOWN);
  }

  if (!config_->email.can_verify_email) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Email address verification is not enabled on this homeserver",
        pcp::api::ErrorCode::UNKNOWN);
  }

  const std::optional<pcp::storage::main::ThreepidValidationSession> row =
      store_->registration->get_threepid_validation_session(
          medium_str, client_secret,
          std::nullopt,
          sid.empty() ? std::nullopt : std::optional<std::string>(sid), true);

  if (!row.has_value()) {
    throw pcp::api::LoginError(
        pcp::api::HttpStatus::UNAUTHORIZED,
        "Unable to get validated threepid",
        pcp::api::ErrorCode::UNAUTHORIZED);
  }

  pcp::Json threepid = pcp::Json::object();
  threepid["medium"] = row->medium;
  threepid["address"] = row->address;
  threepid["validated_at"] = row->validated_at.value_or(0);

  // Корректный 3PID получен — удаляем сессию подтверждения из БД.
  if (!sid.empty()) {
    store_->registration->delete_threepid_session(sid);
  } else if (!row->session_id.empty()) {
    store_->registration->delete_threepid_session(row->session_id);
  }

  return threepid;
}

std::optional<pcp::Json> BaseThreepidAuthChecker::check_auth(
    const pcp::Json& authdict,
    const std::optional<std::string>& /*clientip*/) {
  if (!authdict.is_object() || !authdict.contains("threepid_creds")) {
    throw pcp::api::LoginError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Missing threepid_creds",
        pcp::api::ErrorCode::MISSING_PARAM);
  }

  const pcp::Json& threepid_creds = authdict["threepid_creds"];
  if (!threepid_creds.is_object()) {
    throw pcp::api::LoginError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "threepid_creds must be an object",
        pcp::api::ErrorCode::INVALID_PARAM);
  }

  ui_auth_checker_logger()->infof(
      "Getting validated threepid. threepidcreds: %s",
      threepid_creds.dump().c_str());

  const std::optional<pcp::Json> threepid = check_threepid_creds(threepid_creds);

  if (!threepid.has_value()) {
    throw pcp::api::LoginError(
        pcp::api::HttpStatus::UNAUTHORIZED,
        "Unable to get validated threepid",
        pcp::api::ErrorCode::UNAUTHORIZED);
  }

  const std::string expected_medium(medium());
  const std::string actual_medium =
      json_optional_string(*threepid, "medium").value_or("");

  if (actual_medium != expected_medium) {
    throw pcp::api::LoginError(
        pcp::api::HttpStatus::UNAUTHORIZED,
        "Expecting threepid of type '" + expected_medium + "', got '" +
            actual_medium + "'",
        pcp::api::ErrorCode::UNAUTHORIZED);
  }

  // Проверяем ограничения allowed_local_3pids и разрешение от PasswordAuthProvider.
  const std::string address =
      json_optional_string(*threepid, "address").value_or("");
  if (!pcp::util::check_3pid_allowed_constraints(
          expected_medium, address,
          config_->registration.allowed_local_3pids)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Third party identifier is not allowed",
        pcp::api::ErrorCode::THREEPID_DENIED);
  }
  if (password_auth_provider_ &&
      !password_auth_provider_->is_3pid_allowed(expected_medium, address,
                                                true)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Third party identifier is not allowed",
        pcp::api::ErrorCode::THREEPID_DENIED);
  }

  // 3PID не должен быть уже привязан к другой учётной записи.
  const std::optional<std::string> existing_user =
      store_->registration->get_user_id_by_threepid(expected_medium, address);
  if (existing_user.has_value()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Third party identifier is already in use",
        pcp::api::ErrorCode::THREEPID_IN_USE);
  }

  pcp::Json result = *threepid;
  result["threepid_creds"] = threepid_creds;
  return result;
}

bool EmailIdentityAuthChecker::is_enabled() const {
  return config_ && config_->email.can_verify_email;
}

bool MsisdnAuthChecker::is_enabled() const {
  return config_ &&
         config_->registration.account_threepid_delegate_msisdn.has_value();
}

RegistrationTokenAuthChecker::RegistrationTokenAuthChecker(
    const pcp::config::HomeServerConfig& config,
    pcp::util::Clock& clock,
    std::shared_ptr<pcp::storage::main::DataStore> store,
    std::shared_ptr<AuthHandler> auth_handler,
    std::shared_ptr<pcp::module_api::RatelimitModuleApiCallbacks>
        ratelimit_callbacks)
    : config_(&config),
      clock_(&clock),
      store_(std::move(store)),
      auth_handler_(std::move(auth_handler)),
      ratelimit_store_adapter_(
          std::make_unique<AuthRatelimitStoreAdapter>(store_)) {
  ratelimiter_ = std::make_unique<pcp::api::Ratelimiter>(
      ratelimit_store_adapter_.get(), *clock_,
      config_->ratelimiting.rc_registration_token_validity,
      ratelimit_callbacks.get());
}

bool RegistrationTokenAuthChecker::is_enabled() const {
  return config_ &&
         (config_->registration.registration_requires_token ||
          config_->registration.enable_registration_token_3pid_bypass);
}

std::optional<pcp::Json> RegistrationTokenAuthChecker::check_auth(
    const pcp::Json& authdict,
    const std::optional<std::string>& client_ip) {
  if (!authdict.is_object() || !authdict.contains("token")) {
    throw pcp::api::LoginError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Missing registration token",
        pcp::api::ErrorCode::MISSING_PARAM);
  }
  if (!authdict["token"].is_string()) {
    throw pcp::api::LoginError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Registration token must be a string",
        pcp::api::ErrorCode::INVALID_PARAM);
  }
  if (!authdict.contains("session") || !authdict["session"].is_string()) {
    throw pcp::api::LoginError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Missing UIA session",
        pcp::api::ErrorCode::MISSING_PARAM);
  }

  if (!auth_handler_) {
    throw pcp::api::LoginError(
        pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
        "Auth handler is not available",
        pcp::api::ErrorCode::UNKNOWN);
  }

  const std::string session = authdict["session"].get<std::string>();
  const std::string token = authdict["token"].get<std::string>();

  // Если этап m.login.registration_token уже пройден, сразу возвращаемся,
  // чтобы повторно не увеличивать счётчик pending.
  const pcp::Json stored_token = auth_handler_->get_session_data(
      session, std::string(UIAuthSessionDataConstants::REGISTRATION_TOKEN),
      nullptr);
  if (const auto stored = json_truthy_string(stored_token); stored.has_value()) {
    if (token != *stored) {
      throw pcp::api::LoginError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Registration token has changed",
          pcp::api::ErrorCode::INVALID_PARAM);
    }
    return pcp::Json(token);
  }

  // Ограничиваем частоту проверок валидности токенов по clientip.
  if (ratelimiter_) {
    ratelimiter_->ratelimit(client_ip.value_or(session));
  }

  if (store_->registration->registration_token_is_valid(token)) {
    // Увеличиваем счётчик pending, чтобы при ограниченном числе использований
    // токен не был исчерпан другим клиентом в это же время.
    store_->registration->set_registration_token_pending(token);
    // Сохраняем токен в сессии UIAA: по завершении регистрации счётчик completed
    // будет увеличен, а при истечении сессии — уменьшен.
    auth_handler_->set_session_data(
        session, std::string(UIAuthSessionDataConstants::REGISTRATION_TOKEN),
        pcp::Json(token));
    return pcp::Json(token);
  }

  throw pcp::api::LoginError(
      pcp::api::HttpStatus::UNAUTHORIZED,
      "Invalid registration token",
      pcp::api::ErrorCode::UNAUTHORIZED);
}

PasswordAuthChecker::PasswordAuthChecker(
    const pcp::config::HomeServerConfig& config,
    std::shared_ptr<AuthHandler> auth_handler)
    : config_(&config), auth_handler_(std::move(auth_handler)) {}

bool PasswordAuthChecker::is_enabled() const {
  return config_ && config_->auth.password_enabled_for_reauth;
}

std::optional<pcp::Json> PasswordAuthChecker::check_auth(
    const pcp::Json& authdict,
    const std::optional<std::string>& clientip) {
  if (!auth_handler_) {
    throw pcp::api::LoginError(
        pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
        "Auth handler is not available",
        pcp::api::ErrorCode::UNKNOWN);
  }

  // Проверяем пароль в режиме реаутентификации (без учёта rate limit входа).
  pcp::Json submission = authdict;
  submission["type"] = std::string(pcp::api::LoginType::PASSWORD);

  auto [user_id, callback] =
      auth_handler_->validate_login(submission, false, true, clientip);
  (void)callback;
  return pcp::Json(user_id);
}

SsoAuthChecker::SsoAuthChecker(const pcp::config::HomeServerConfig& config,
                               std::shared_ptr<pcp::storage::main::DataStore> store,
                               std::shared_ptr<AuthHandler> auth_handler)
    : config_(&config),
      store_(std::move(store)),
      auth_handler_(std::move(auth_handler)) {}

bool SsoAuthChecker::is_enabled() const {
  if (!config_) {
    return false;
  }
  return config_->saml2.saml2_enabled || config_->cas.cas_enabled ||
         config_->oidc.oidc_enabled();
}

std::optional<pcp::Json> SsoAuthChecker::check_auth(
    const pcp::Json& authdict,
    const std::optional<std::string>& /*clientip*/) {
  if (!auth_handler_) {
    throw pcp::api::LoginError(
        pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
        "Auth handler is not available",
        pcp::api::ErrorCode::UNKNOWN);
  }
  if (!authdict.is_object() || !authdict.contains("session") ||
      !authdict["session"].is_string()) {
    throw pcp::api::LoginError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Missing UIA session",
        pcp::api::ErrorCode::MISSING_PARAM);
  }

  const std::string session = authdict["session"].get<std::string>();

  // SSO всегда завершается внеполосно: проверяем, зафиксирован ли результат
  // этапа m.login.sso в сессии UIAA (через add_oob_auth).
  const std::map<std::string, pcp::Json> completed =
      store_->ui_auth->get_completed_ui_auth_stages(session);
  const auto it = completed.find(std::string(pcp::api::LoginType::SSO));
  if (it != completed.end() && !it->second.is_null() &&
      !(it->second.is_boolean() && !it->second.get<bool>())) {
    return std::optional<pcp::Json>(it->second);
  }

  throw pcp::api::LoginError(
      pcp::api::HttpStatus::UNAUTHORIZED,
      "SSO authentication has not completed",
      pcp::api::ErrorCode::UNAUTHORIZED);
}

// ============================================================================
// Реестр проверщиков UIAA (UIAuthCheckers)
// ============================================================================

UIAuthCheckers UIAuthCheckers::create_all(UIAuthCheckersDependencies deps) {
  if (!deps.config || !deps.clock || !deps.store || !deps.auth_handler) {
    throw std::invalid_argument(
        "UIAuthCheckers::create_all requires non-null config, clock, store, and "
        "auth handler");
  }

  UIAuthCheckers checkers;

  checkers.password =
      std::make_shared<PasswordChecker>(*deps.config, deps.auth_handler);
  checkers.terms = std::make_shared<TermsChecker>(*deps.config);
  checkers.dummy = std::make_shared<DummyChecker>(*deps.config);
  checkers.sso = std::make_shared<SsoChecker>(*deps.config, deps.store,
                                              deps.auth_handler);

  if (deps.http_client) {
    checkers.recaptcha = std::make_shared<RecaptchaChecker>(*deps.config,
                                                            deps.http_client);
  }

  checkers.registration_token = std::make_shared<RegistrationTokenChecker>(
      *deps.config, *deps.clock, deps.store, deps.auth_handler,
      deps.ratelimit_callbacks);

  const std::shared_ptr<PasswordAuthProvider> password_auth_provider =
      deps.auth_handler->password_auth_provider();

  checkers.email_identity = std::make_shared<EmailIdentityChecker>(
      *deps.config, deps.store, password_auth_provider,
      deps.remote_threepid_check_cb);
  checkers.msisdn = std::make_shared<MsisdnChecker>(
      *deps.config, deps.store, password_auth_provider,
      deps.remote_threepid_check_cb);

  return checkers;
}

void UIAuthCheckers::register_all(AuthHandler& auth_handler) const {  for (const auto& checker : all()) {
    auth_handler.register_checker(checker);
  }
}

std::vector<std::shared_ptr<UserInteractiveAuthChecker>> UIAuthCheckers::all()
    const {
  std::vector<std::shared_ptr<UserInteractiveAuthChecker>> out;
  out.reserve(8);
  for (const auto& checker : {std::static_pointer_cast<UserInteractiveAuthChecker>(
                                   password),
                               std::static_pointer_cast<UserInteractiveAuthChecker>(
                                   terms),
                               std::static_pointer_cast<UserInteractiveAuthChecker>(
                                   dummy),
                               std::static_pointer_cast<UserInteractiveAuthChecker>(
                                   sso),
                               std::static_pointer_cast<UserInteractiveAuthChecker>(
                                   recaptcha),
                               std::static_pointer_cast<UserInteractiveAuthChecker>(
                                   registration_token),
                               std::static_pointer_cast<UserInteractiveAuthChecker>(
                                   email_identity),
                               std::static_pointer_cast<UserInteractiveAuthChecker>(
                                   msisdn)}) {
    if (checker) {
      out.push_back(checker);
    }
  }
  return out;
}

// ============================================================================
// 7. RegistrationHandler (synapse/handlers/register.py)
// ============================================================================

RegistrationHandler::RegistrationHandler(RegistrationHandlerDependencies deps)
    : config_(deps.config),
      clock_(deps.clock),
      store_(std::move(deps.store)),
      auth_(deps.auth),
      auth_blocking_(std::move(deps.auth_blocking)),
      auth_handler_(std::move(deps.auth_handler)),
      password_policy_handler_(std::move(deps.password_policy_handler)),
      account_validity_handler_(std::move(deps.account_validity_handler)),
      pusher_pool_(std::move(deps.pusher_pool)),
      server_notices_sender_(std::move(deps.server_notices_sender)),
      spam_checker_(std::move(deps.spam_checker)),
      ratelimit_callbacks_(std::move(deps.ratelimit_callbacks)),
      hooks_(std::move(deps.hooks)),
      hs_(deps.hs),
      register_lock_("register_user", deps.clock) {
  if (!config_ || !clock_ || !store_) {
    throw std::invalid_argument(
        "RegistrationHandler requires non-null config, clock, and store");
  }
  if (!auth_handler_) {
    throw std::invalid_argument(
        "RegistrationHandler requires a non-null auth handler");
  }

  server_notices_mxid_ = config_->servernotices.server_notices_mxid;

  ratelimit_store_adapter_ = std::make_unique<AuthRatelimitStoreAdapter>(store_);
  registration_ratelimiter_ = std::make_unique<pcp::api::Ratelimiter>(
      ratelimit_store_adapter_.get(), *clock_,
      config_->ratelimiting.rc_registration, ratelimit_callbacks_.get());

  // Инициализируем метрики для провайдера по умолчанию (пустой auth_provider).
  init_counters_for_auth_provider("", "");
}

bool RegistrationHandler::is_mine_id(std::string_view user_id) const noexcept {
  if (hooks_.is_mine_id) {
    return hooks_.is_mine_id(user_id);
  }
  const std::size_t colon = user_id.find(':');
  if (colon == std::string_view::npos) {
    return false;
  }
  return is_mine_server_name(user_id.substr(colon + 1));
}

bool RegistrationHandler::is_mine_server_name(
    std::string_view server_name) const noexcept {
  if (hooks_.is_mine_server_name) {
    return hooks_.is_mine_server_name(server_name);
  }
  return server_name == config_->server.server_name;
}

void RegistrationHandler::init_counters_for_auth_provider(
    const std::string& auth_provider_type,
    const std::string& auth_provider_id) const {
  init_registration_counters_for_auth_provider(
      auth_provider_type, auth_provider_id, config_->server.server_name);
}

bool RegistrationHandler::check_username(
    const std::string& localpart,
    const std::optional<std::string>& guest_access_token,
    const std::optional<std::string>& assigned_user_id,
    bool inhibit_user_in_use_error) {
  if (pcp::types::contains_invalid_mxid_characters(localpart)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "User ID can only contain characters a-z, 0-9, or '=_-./+'",
        pcp::api::ErrorCode::INVALID_USERNAME);
  }

  if (localpart.empty()) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "User ID cannot be empty",
                                 pcp::api::ErrorCode::INVALID_USERNAME);
  }

  if (localpart.front() == '_' &&
      !config_->registration.allow_underscore_prefixed_localpart) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "User ID may not begin with _",
                                 pcp::api::ErrorCode::INVALID_USERNAME);
  }

  const pcp::types::UserID user(localpart, config_->server.server_name);
  const std::string user_id = user.to_string();

  if (assigned_user_id.has_value()) {
    if (user_id == *assigned_user_id) {
      return false;
    }
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "A different user ID has already been registered for this session",
        pcp::api::ErrorCode::UNKNOWN);
  }

  check_user_id_not_reserved_by_service(user_id, std::nullopt);

  if (user_id.size() > pcp::api::MAX_USERID_LENGTH) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "User ID may not be longer than " +
            std::to_string(pcp::api::MAX_USERID_LENGTH) + " characters",
        pcp::api::ErrorCode::INVALID_USERNAME);
  }

  bool is_guest_upgrade = false;
  const auto users = store_->registration->get_users_by_id_case_insensitive(
      user_id);
  if (!users.empty()) {
    if (!inhibit_user_in_use_error && !guest_access_token.has_value()) {
      throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                   "User ID already taken.",
                                   pcp::api::ErrorCode::USER_IN_USE);
    }
    if (guest_access_token.has_value()) {
      if (!auth_) {
        throw pcp::api::AuthError(
            pcp::api::HttpStatus::FORBIDDEN,
            "Cannot register taken user ID without valid guest credentials",
            pcp::api::ErrorCode::FORBIDDEN);
      }
      const pcp::api::AuthRequester user_data =
          auth_->get_user_by_access_token(*guest_access_token);
      if (!user_data.is_guest ||
          pcp::types::get_localpart_from_id(user_data.user_id) != localpart) {
        throw pcp::api::AuthError(
            pcp::api::HttpStatus::FORBIDDEN,
            "Cannot register taken user ID without valid guest credentials for "
            "that user.",
            pcp::api::ErrorCode::FORBIDDEN);
      }
      is_guest_upgrade = true;
    }
  }

  if (!guest_access_token.has_value() &&
      pcp::types::is_guest_user_id_localpart(localpart)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Numeric user IDs are reserved for guest users.",
        pcp::api::ErrorCode::INVALID_USERNAME);
  }

  return is_guest_upgrade;
}

void RegistrationHandler::check_user_id_not_reserved_by_service(
    const std::string& user_id,
    const std::optional<std::string>& exempt_appservice_id) const {
  // Не разрешаем регистрировать MXID серверных объявлений.
  if (!config_->serverannouncements.room_management_mxid.empty() &&
      user_id == config_->serverannouncements.room_management_mxid) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "This user ID is reserved.",
                                 pcp::api::ErrorCode::EXCLUSIVE);
  }

  // Не разрешаем регистрировать MXID системных уведомлений сервера.
  if (server_notices_mxid_.has_value() && user_id == *server_notices_mxid_) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "This user ID is reserved.",
                                 pcp::api::ErrorCode::EXCLUSIVE);
  }

  // Валидные MXID не должны пересекаться с пространствами имён сервисов приложений.
  if (!store_->appservice) {
    return;
  }

  for (const auto& service : store_->appservice->get_app_services()) {
    if (!service.is_interested_in_user(user_id)) {
      continue;
    }
    if (exempt_appservice_id.has_value() &&
        service.id == *exempt_appservice_id) {
      continue;
    }
    if (service.is_exclusive_user(user_id)) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "This user ID is reserved by an application service.",
          pcp::api::ErrorCode::EXCLUSIVE);
    }
  }
}

void RegistrationHandler::check_registration_ratelimit(
    const std::optional<std::string>& address) {
  if (!address.has_value() || address->empty()) {
    return;
  }
  if (registration_ratelimiter_) {
    registration_ratelimiter_->ratelimit(*address);
  }
}

void RegistrationHandler::check_user_type_valid(
    const std::optional<std::string>& user_type) const {
  if (!user_type.has_value() || user_type->empty()) {
    return;
  }
  const auto& all_types = config_->user_types.all_user_types;
  if (std::find(all_types.begin(), all_types.end(), *user_type) ==
      all_types.end()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Invalid user type: " + *user_type,
        pcp::api::ErrorCode::INVALID_PARAM);
  }
}

std::string RegistrationHandler::generate_user_id() {
  return store_->registration->generate_user_id();
}

bool RegistrationHandler::is_threepid_mau_reserved(
    const pcp::Json& threepid) const {
  const std::string medium =
      json_optional_string(threepid, "medium").value_or("");
  const std::string address =
      json_optional_string(threepid, "address").value_or("");
  if (medium.empty() || address.empty()) {
    return false;
  }
  for (const pcp::Json& reserved :
       config_->server.mau_limits_reserved_threepids) {
    if (json_optional_string(reserved, "medium").value_or("") == medium &&
        json_optional_string(reserved, "address").value_or("") == address) {
      return true;
    }
  }
  return false;
}

std::string RegistrationHandler::register_user_with_generated_localpart(
    const RegisterUserOptions& options,
    const std::optional<std::string>& password_hash,
    bool shadow_banned) {
  int fail_count = 0;
  const bool generate_display_name = !options.default_display_name.has_value();
  std::optional<std::string> default_display_name =
      options.default_display_name;

  while (true) {
    // После нескольких неудач прекращаем попытки подобрать подходящий ID.
    if (fail_count > 10) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
          "Unable to find a suitable guest user ID",
          pcp::api::ErrorCode::UNKNOWN);
    }

    const std::string generated_localpart = generate_user_id();
    const pcp::types::UserID user(generated_localpart,
                                  config_->server.server_name);
    const std::string user_id = user.to_string();
    check_user_id_not_reserved_by_service(user_id, std::nullopt);
    if (generate_display_name) {
      default_display_name = generated_localpart;
    }

    try {
      register_with_store(user_id,
                          password_hash,
                          /*was_guest=*/false,
                          options.make_guest,
                          std::nullopt,
                          default_display_name,
                          options.admin,
                          std::nullopt,
                          options.address,
                          shadow_banned,
                          options.approved.value_or(false));
      return user_id;
    } catch (const pcp::api::SynapseError&) {
      // Если ID уже занят — генерируем другой.
      ++fail_count;
    }
  }
}

std::string RegistrationHandler::register_user(
    const RegisterUserOptions& options) {
  check_registration_ratelimit(options.address);

  // Проверяем регистрацию на спам перед любыми изменениями в БД.
  pcp::module_api::RegistrationBehaviour behaviour =
      pcp::module_api::RegistrationBehaviour::ALLOW;
  if (spam_checker_) {
    behaviour = spam_checker_->check_registration_for_spam(
        options.threepid, options.localpart, options.user_agent_ips,
        options.auth_provider_id);
  }

  if (behaviour == pcp::module_api::RegistrationBehaviour::DENY) {
    register_logger()->infof("Blocked registration of %s",
                            options.localpart.value_or("None").c_str());
    // Возвращаем 429, чтобы скрыть факт явного отказа в регистрации.
    throw pcp::api::SynapseError(pcp::api::HttpStatus::TOO_MANY_REQUESTS,
                                 "Rate limited",
                                 pcp::api::ErrorCode::UNKNOWN);
  }

  const bool shadow_banned =
      options.shadow_banned ||
      behaviour == pcp::module_api::RegistrationBehaviour::SHADOW_BAN;
  if (shadow_banned) {
    register_logger()->infof("Shadow banning registration of %s",
                            options.localpart.value_or("None").c_str());
  }

  // Не проверяем auth_blocking при вызове через Admin API.
  if (!options.by_admin && auth_blocking_) {
    auth_blocking_->check_auth_blocking_json(std::nullopt, options.threepid);
  }

  // Проверяем политику сложности паролей до хеширования.
  if (options.password.has_value() && password_policy_handler_) {
    password_policy_handler_->validate_password(*options.password);
  }

  check_user_type_valid(options.user_type);

  std::optional<std::string> password_hash;
  if (options.password.has_value()) {
    password_hash = auth_handler_->hash(*options.password);
  }

  std::optional<bool> approved = options.approved;
  if (!approved.has_value()) {
    const bool require_approval =
        config_->experimental.msc3866.enabled &&
        config_->experimental.msc3866.require_approval_for_new_accounts;
    approved = options.by_admin || !require_approval;
  }

  std::string user_id;

  if (options.localpart.has_value()) {
    (void)check_username(*options.localpart, options.guest_access_token,
                         std::nullopt, false);

    const bool was_guest = options.guest_access_token.has_value();
    const pcp::types::UserID user(*options.localpart,
                                 config_->server.server_name);
    user_id = user.to_string();

    std::optional<std::string> default_display_name =
        options.default_display_name;
    if (was_guest) {
      // При обновлении гостя профиль уже существует.
      default_display_name = std::nullopt;
    } else if (!default_display_name.has_value()) {
      default_display_name = *options.localpart;
    }

    std::optional<std::string> user_type = options.user_type;
    if (!user_type.has_value()) {
      user_type = config_->user_types.default_user_type;
    }

    register_with_store(user_id,
                        password_hash,
                        was_guest,
                        options.make_guest,
                        std::nullopt,
                        default_display_name,
                        options.admin,
                        user_type,
                        options.address,
                        shadow_banned,
                        *approved);

    const pcp::storage::ProfileInfo profile =
        store_->profile->get_profileinfo(user);
    if (hooks_.handle_local_profile_change) {
      hooks_.handle_local_profile_change(user_id, profile);
    } else if (store_->user_directory) {
      store_->user_directory->update_profile_in_user_dir(
          user_id, profile.display_name, profile.avatar_url);
    }
  } else {
    user_id =
        register_user_with_generated_localpart(options, password_hash,
                                               shadow_banned);
  }

  // Учитываем метрику регистраций.
  const std::string provider =
      options.auth_provider_id.value_or("");
  registration_counter()
      .labels(pcp::metrics::LabelMap{
          {"guest", options.make_guest ? "True" : "False"},
          {"shadow_banned", shadow_banned ? "True" : "False"},
          {"auth_provider", provider},
          {std::string(pcp::metrics::SERVER_NAME_LABEL),
           config_->server.server_name},
      })
      .inc();

  // Если согласие при регистрации не требуется — сразу входим в auto_join_rooms.
  if (!config_->consent.user_consent_at_registration) {
    if (!config_->registration.auto_join_rooms_for_guests &&
        options.make_guest) {
      register_logger()->infof(
          "Skipping auto-join for %s because auto-join for guests is disabled",
          user_id.c_str());
    } else {
      auto_join_rooms(user_id, options.make_guest);
    }
  } else {
    register_logger()->infof(
        "Skipping auto-join for %s because consent is required at registration",
        user_id.c_str());
  }

  // Привязываем указанные email-адреса к новой учётной записи.
  const std::int64_t current_time = clock_->time_msec();
  for (const std::string& email : options.bind_emails) {
    pcp::Json threepid = pcp::Json::object();
    threepid["medium"] = "email";
    threepid["address"] = email;
    threepid["validated_at"] = current_time;

    register_email_threepid(user_id, threepid, std::nullopt);
  }

  return user_id;
}

std::string RegistrationHandler::register_user(
    const std::optional<std::string>& localpart,
    const std::optional<std::string>& password,
    const std::optional<std::string>& guest_access_token,
    bool make_guest,
    bool admin,
    const std::optional<pcp::Json>& threepid,
    const std::optional<std::string>& user_type,
    const std::optional<std::string>& default_display_name,
    const std::optional<std::string>& address,
    const std::vector<std::string>& bind_emails,
    bool by_admin,
    const std::vector<std::pair<std::string, std::string>>& user_agent_ips,
    const std::optional<std::string>& auth_provider_id,
    std::optional<bool> approved) {
  RegisterUserOptions options;
  options.localpart = localpart;
  options.password = password;
  options.guest_access_token = guest_access_token;
  options.make_guest = make_guest;
  options.admin = admin;
  options.threepid = threepid;
  options.user_type = user_type;
  options.default_display_name = default_display_name;
  options.address = address;
  options.bind_emails = bind_emails;
  options.by_admin = by_admin;
  options.user_agent_ips = user_agent_ips;
  options.auth_provider_id = auth_provider_id;
  options.approved = approved;
  return register_user(options);
}

void RegistrationHandler::register_with_store(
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
    bool approved) {
  (void)address;

  // Блокировка по user_id исключает гонки при параллельной регистрации одного MXID.
  auto guard = register_lock_.queue(user_id);

  store_->registration->register_user(
      user_id, password_hash, was_guest, make_guest, appservice_id,
      create_profile_with_displayname, admin, user_type, shadow_banned, approved);

  if (account_validity_handler_) {
    account_validity_handler_->on_user_registration(user_id);
  }
}

std::string RegistrationHandler::appservice_register(
    const std::string& user_localpart,
    const std::string& as_token,
    const std::optional<std::string>& user_type,
    const std::optional<std::string>& default_display_name) {
  const pcp::types::UserID user(user_localpart, config_->server.server_name);
  const std::string user_id = user.to_string();

  if (!store_->appservice) {
    throw pcp::api::InvalidClientTokenError();
  }

  const std::optional<pcp::config::ApplicationService> service =
      store_->appservice->get_app_service_by_token(as_token);
  if (!service.has_value()) {
    throw pcp::api::InvalidClientTokenError();
  }

  if (!service->is_interested_in_user(user_id)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Invalid user localpart for this application service.",
        pcp::api::ErrorCode::EXCLUSIVE);
  }

  const std::optional<std::string> service_id =
      service->is_exclusive_user(user_id)
          ? std::optional<std::string>(service->id)
          : std::nullopt;

  check_user_id_not_reserved_by_service(user_id, service->id);

  register_with_store(
      user_id, std::string(""), /*was_guest=*/false, /*make_guest=*/false,
      service_id,
      default_display_name.has_value() ? default_display_name
                                       : std::optional<std::string>(
                                             user.localpart),
      /*admin=*/false, user_type, std::nullopt, /*shadow_banned=*/false,
      /*approved=*/true);

  return user_id;
}

DeviceAuthResult RegistrationHandler::register_device(
    const std::string& user_id,
    const std::optional<std::string>& device_id,
    const std::optional<std::string>& initial_display_name,
    bool is_guest,
    bool should_issue_refresh_token,
    const std::optional<std::string>& auth_provider_id,
    const std::optional<std::string>& auth_provider_session_id) {
  DeviceAuthResult res = register_device_inner(
      user_id, device_id, initial_display_name, is_guest,
      should_issue_refresh_token, auth_provider_id,
      auth_provider_session_id);

  login_counter()
      .labels(pcp::metrics::LabelMap{
          {"guest", is_guest ? "True" : "False"},
          {"auth_provider", auth_provider_id.value_or("")},
          {std::string(pcp::metrics::SERVER_NAME_LABEL),
           config_->server.server_name},
      })
      .inc();

  return res;
}

DeviceAuthResult RegistrationHandler::register_device_inner(
    const std::string& user_id,
    const std::optional<std::string>& device_id,
    const std::optional<std::string>& initial_display_name,
    bool is_guest,
    bool should_issue_refresh_token,
    const std::optional<std::string>& auth_provider_id,
    const std::optional<std::string>& auth_provider_session_id) {
  const std::int64_t now_ms = clock_->time_msec();
  std::optional<std::int64_t> access_token_expiry;

  const std::optional<std::int64_t> session_lifetime =
      config_->registration.session_lifetime;
  if (session_lifetime.has_value()) {
    if (is_guest) {
      throw std::runtime_error(
          "session_lifetime is not currently implemented for guest access");
    }
    access_token_expiry = now_ms + *session_lifetime;
  }

  const std::optional<std::int64_t> nonrefreshable_lifetime =
      config_->registration.nonrefreshable_access_token_lifetime;
  if (nonrefreshable_lifetime.has_value()) {
    if (access_token_expiry.has_value()) {
      // Не позволяем необновляемому токену пережить сессию.
      access_token_expiry =
          std::min(now_ms + *nonrefreshable_lifetime, *access_token_expiry);
    } else {
      access_token_expiry = now_ms + *nonrefreshable_lifetime;
    }
  }

  std::optional<std::string> refresh_token;
  std::optional<std::int64_t> refresh_token_id;

  std::string registered_device_id;
  if (!device_id.has_value()) {
    // Генерируем случайный 10-символьный ID устройства в верхнем регистре.
    for (int attempts = 0; attempts < 5; ++attempts) {
      std::string candidate = pcp::util::random_string(10);
      for (char& ch : candidate) {
        ch = static_cast<char>(
            std::toupper(static_cast<unsigned char>(ch)));
      }
      if (store_->devices->store_device(
              user_id, candidate, initial_display_name, auth_provider_id,
              auth_provider_session_id)) {
        registered_device_id = std::move(candidate);
        break;
      }
    }
    if (registered_device_id.empty()) {
      throw pcp::api::StoreError(500, "Couldn't generate a device ID.");
    }
  } else {
    (void)store_->devices->store_device(user_id, *device_id,
                                        initial_display_name,
                                        auth_provider_id,
                                        auth_provider_session_id);
    registered_device_id = *device_id;
  }

  if (hooks_.notify_device_update) {
    hooks_.notify_device_update(user_id, registered_device_id);
  }

  std::string access_token;
  if (is_guest) {
    access_token_expiry = std::nullopt;
    access_token =
        auth_handler_->macaroon_auth_handler()->generate_guest_access_token(
            user_id);
  } else {
    std::optional<std::int64_t> ultimate_session_expiry_ts;

    if (should_issue_refresh_token) {
      // Время жизни обновляемого токена доступа должно быть настроено, если
      // требуется выдача refresh-токена (вызывающая сторона это проверяет).
      const std::optional<std::int64_t> refreshable_lifetime =
          config_->registration.refreshable_access_token_lifetime;
      if (!refreshable_lifetime.has_value()) {
        throw std::runtime_error(
            "refreshable_access_token_lifetime must be configured to issue "
            "refresh tokens");
      }

      access_token_expiry = now_ms + *refreshable_lifetime;

      if (session_lifetime.has_value()) {
        ultimate_session_expiry_ts = now_ms + *session_lifetime;
        // Гарантируем, что выданные токены не переживут сессию.
        access_token_expiry =
            std::min(*access_token_expiry, *ultimate_session_expiry_ts);
      }

      auto [new_refresh_token, new_refresh_token_id] =
          auth_handler_->create_refresh_token_for_user_id(
              user_id, registered_device_id, ultimate_session_expiry_ts);
      refresh_token = std::move(new_refresh_token);
      refresh_token_id = new_refresh_token_id;
    }

    access_token = auth_handler_->create_access_token_for_user_id(
        user_id, registered_device_id, access_token_expiry, std::nullopt,
        refresh_token_id);
  }

  DeviceAuthResult result;
  result.device_id = std::move(registered_device_id);
  result.access_token = std::move(access_token);
  result.access_token_expiration_ms = access_token_expiry;
  result.refresh_token = std::move(refresh_token);
  return result;
}

void RegistrationHandler::post_registration_actions(
    const std::string& user_id,
    const std::map<std::string, pcp::Json>& auth_result,
    const std::optional<std::string>& access_token,
    bool is_guest) {
  (void)is_guest;

  const std::string email_identity(pcp::api::LoginType::EMAIL_IDENTITY);
  const auto email_it = auth_result.find(email_identity);
  if (email_it != auth_result.end() && email_it->second.is_object()) {
    const pcp::Json& threepid = email_it->second;

    // Если 3PID входит в зарезервированные, включаем учётную запись в MAU.
    if (is_threepid_mau_reserved(threepid) && store_->mau) {
      store_->mau->upsert_monthly_active_user(user_id);
    }

    register_email_threepid(user_id, threepid, access_token);
  }

  const std::string msisdn_type(pcp::api::LoginType::MSISDN);
  const auto msisdn_it = auth_result.find(msisdn_type);
  if (msisdn_it != auth_result.end() && msisdn_it->second.is_object()) {
    register_msisdn_threepid(user_id, msisdn_it->second);
  }

  const std::string terms_type(pcp::api::LoginType::TERMS);
  if (auth_result.find(terms_type) != auth_result.end()) {
    // Этап согласия существует только при включённом consent-конфиге.
    if (config_->consent.user_consent_version.has_value()) {
      const std::string consent_version = *config_->consent.user_consent_version;
      register_logger()->infof("%s has consented to the privacy policy",
                              user_id.c_str());
      store_->registration->user_set_consent_version(user_id, consent_version);
      post_consent_actions(user_id);
    }
  }

  // Сообщаем подсистеме системных уведомлений о новом пользователе, чтобы она могла
  // отправить уведомление о согласии с обновлённой политикой конфиденциальности.
  if (server_notices_sender_) {
    server_notices_sender_->on_user_syncing(user_id);
  }
}

void RegistrationHandler::register_email_threepid(
    const std::string& user_id,
    const pcp::Json& threepid,
    const std::optional<std::string>& access_token) {
  if (!threepid.is_object() || !threepid.contains("medium") ||
      !threepid.contains("address") || !threepid.contains("validated_at")) {
    // Такое возможно только при некорректном ответе сервера идентификации.
    register_logger()->info("Can't add incomplete 3pid");
    return;
  }

  const std::string medium =
      json_optional_string(threepid, "medium").value_or("");
  const std::string address =
      json_optional_string(threepid, "address").value_or("");
  const std::int64_t validated_at = json_int_or_zero(threepid, "validated_at");

  auth_handler_->add_threepid(user_id, medium, address, validated_at);

  // Добавляем email-pusher для адреса, но только если email-уведомления включены,
  // чтобы пользователи не начали неожиданно получать письма.
  if (config_->email.email_enable_notifs &&
      config_->email.email_notif_for_new_users && access_token.has_value() &&
      pusher_pool_) {
    const std::optional<pcp::storage::main::TokenLookupResult> user_tuple =
        store_->registration->get_user_by_access_token(*access_token);
    if (!user_tuple.has_value()) {
      // Токен должен существовать; если нет — пропускаем создание pusher.
      return;
    }

    pusher_pool_->add_or_update_pusher(
        user_id, "email", "m.email", "Email Notifications", address, address,
        std::nullopt, pcp::Json::object(), "", true, user_tuple->device_id);
  }
}

void RegistrationHandler::register_msisdn_threepid(const std::string& user_id,
                                                   const pcp::Json& threepid) {
  if (!threepid.is_object() || !threepid.contains("medium") ||
      !threepid.contains("address") || !threepid.contains("validated_at")) {
    // Такое возможно только при некорректном ответе сервера идентификации.
    register_logger()->info("Can't add incomplete 3pid");
    return;
  }

  auth_handler_->add_threepid(
      user_id, json_optional_string(threepid, "medium").value_or(""),
      json_optional_string(threepid, "address").value_or(""),
      json_int_or_zero(threepid, "validated_at"));
}

void RegistrationHandler::post_consent_actions(const std::string& user_id) {
  auto_join_rooms(user_id, false);
}

void RegistrationHandler::auto_join_rooms(const std::string& user_id,
                                          bool is_guest) {
  (void)is_guest;

  // Если нет комнат для автоматического входа — сразу выходим.
  if (config_->registration.auto_join_rooms.empty()) {
    return;
  }

  // Пытаемся создать комнаты, если это первый настоящий пользователь на сервере.
  // Автоматически созданный support/bot пользователь не считается настоящим.
  bool should_auto_create_rooms = false;
  if (config_->registration.autocreate_auto_join_rooms &&
      store_->registration->is_real_user(user_id)) {
    should_auto_create_rooms = store_->registration->count_real_users() == 1;
  }

  if (should_auto_create_rooms) {
    create_and_join_rooms(user_id, is_guest);
  } else {
    join_rooms(user_id);
  }
}

void RegistrationHandler::create_and_join_rooms(const std::string& user_id,
                                               bool is_guest) {
  (void)is_guest;

  if (!hooks_.create_room || !hooks_.update_membership) {
    register_logger()->warning(
        "Cannot auto-create rooms: room creation/join hooks are not wired");
    return;
  }

  // Формируем заготовку конфигурации создаваемых комнат.
  pcp::Json stub_config = pcp::Json::object();
  stub_config["preset"] = config_->registration.autocreate_auto_join_room_preset;

  // Если в конфигурации указан MXID для создания комнат, используем его.
  bool requires_join = false;
  pcp::types::Requester fake_requester;

  if (config_->registration.auto_join_user_id.has_value()) {
    fake_requester = pcp::types::create_requester(
        *config_->registration.auto_join_user_id, std::nullopt, false, {},
        false, std::nullopt, std::nullopt, config_->server.server_name);

    if (config_->registration.auto_join_room_requires_invite) {
      stub_config["invite"] = pcp::Json::array({user_id});
    }

    requires_join = true;
  } else {
    fake_requester = pcp::types::create_requester(
        user_id, std::nullopt, false, {}, false, std::nullopt, std::nullopt,
        config_->server.server_name);
  }

  // Определяем, нужно ли федеративно реплицировать новые комнаты.
  if (!config_->registration.autocreate_auto_join_rooms_federated) {
    stub_config["creation_content"] = pcp::Json{
        {std::string(pcp::api::EventContentFields::FEDERATE), false}};
  }

  for (const std::string& r : config_->registration.auto_join_rooms) {
    register_logger()->infof("Auto-joining %s to %s", user_id.c_str(),
                            r.c_str());

    try {
      const pcp::types::RoomAlias room_alias =
          pcp::types::RoomAlias::from_string(r);

      if (!is_mine_server_name(room_alias.domain)) {
        // Если псевдоним удалённый — пытаемся войти в комнату. Это может не
        // сработать для комнат invite-only, но лучшего варианта у нас нет.
        register_logger()->infof(
            "Cannot automatically create room with alias %s as it isn't local, "
            "trying to join the room instead",
            r.c_str());

        if (!hooks_.resolve_room_alias) {
          continue;
        }
        const auto resolved = hooks_.resolve_room_alias(room_alias);
        if (!resolved.has_value()) {
          continue;
        }

        const pcp::types::Requester requester = pcp::types::create_requester(
            user_id, std::nullopt, false, {}, false, std::nullopt, std::nullopt,
            config_->server.server_name);

        hooks_.update_membership(
            requester, pcp::types::UserID::from_string(user_id),
            resolved->first, std::string(pcp::api::Membership::JOIN),
            resolved->second, false, false);
      } else {
        pcp::Json config = stub_config;
        // create_room ожидает локальную часть псевдонима комнаты.
        config["room_alias_name"] = room_alias.localpart;

        const auto created = hooks_.create_room(fake_requester, config, false);
        const std::string& room_id = created.first;

        // Если комната создана другим пользователем без invite, первый
        // пользователь всё равно должен в неё войти.
        if (requires_join) {
          const pcp::types::Requester requester =
              pcp::types::create_requester(
                  user_id, std::nullopt, false, {}, false, std::nullopt,
                  std::nullopt, config_->server.server_name);

          hooks_.update_membership(
              requester, pcp::types::UserID::from_string(user_id), room_id,
              std::string(pcp::api::Membership::JOIN), {}, false, false);
        }
      }
    } catch (const std::exception& e) {
      register_logger()->errorf("Failed to join new user to %s: %s", r.c_str(),
                                e.what());
    }
  }
}

void RegistrationHandler::join_rooms(const std::string& user_id) {
  if (!hooks_.update_membership) {
    register_logger()->warning(
        "Cannot auto-join rooms: membership hook is not wired");
    return;
  }

  for (const std::string& r : config_->registration.auto_join_rooms) {
    register_logger()->infof("Auto-joining %s to %s", user_id.c_str(),
                            r.c_str());

    try {
      const pcp::types::RoomAlias room_alias =
          pcp::types::RoomAlias::from_string(r);

      std::string room_id;
      std::vector<std::string> remote_room_hosts;

      if (pcp::types::RoomAlias::is_valid(r) && hooks_.resolve_room_alias) {
        const auto resolved = hooks_.resolve_room_alias(room_alias);
        if (!resolved.has_value()) {
          throw pcp::api::SynapseError(
              pcp::api::HttpStatus::BAD_REQUEST,
              r + " was not legal room ID or room alias",
              pcp::api::ErrorCode::UNKNOWN);
        }
        room_id = resolved->first;
        remote_room_hosts = resolved->second;
      } else {
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::BAD_REQUEST,
            r + " was not legal room ID or room alias",
            pcp::api::ErrorCode::UNKNOWN);
      }

      // Определяем, требует ли комната приглашения или можно войти напрямую.
      // По умолчанию комната требует invite, если наш сервер в ней присутствует
      // (если правила входа не говорят обратного). Иначе считаем комнату
      // доступной для входа — риск неудачи принимаем, так как локального
      // пользователя в комнате для отправки приглашения нет.
      bool requires_invite = store_->roommember->is_host_joined(
          room_id, config_->server.server_name);

      if (requires_invite && hooks_.get_join_rule) {
        const std::optional<std::string> join_rule =
            hooks_.get_join_rule(room_id);
        if (join_rule.has_value()) {
          requires_invite = *join_rule != pcp::api::JoinRules::PUBLIC;
        }
      }

      // Отправляем приглашение, если это необходимо.
      if (requires_invite) {
        if (!config_->registration.auto_join_user_id.has_value()) {
          // Приглашение должен отправлять auto_join_user_id, но он не настроен.
          register_logger()->warning(
              "Cannot invite user to auto-join room: auto_join_user_id is not "
              "configured");
          continue;
        }

        const pcp::types::Requester inviter = pcp::types::create_requester(
            *config_->registration.auto_join_user_id, std::nullopt, false, {},
            false, std::nullopt, std::nullopt, config_->server.server_name);

        hooks_.update_membership(inviter,
                                 pcp::types::UserID::from_string(user_id),
                                 room_id,
                                 std::string(pcp::api::Membership::INVITE),
                                 remote_room_hosts, false, false);
      }

      // Отправляем вход.
      const pcp::types::Requester requester = pcp::types::create_requester(
          user_id, std::nullopt, false, {}, false, std::nullopt, std::nullopt,
          config_->server.server_name);

      hooks_.update_membership(requester,
                               pcp::types::UserID::from_string(user_id), room_id,
                               std::string(pcp::api::Membership::JOIN),
                               remote_room_hosts, false, false);
    } catch (const pcp::api::ConsentNotGivenError& e) {
      register_logger()->errorf("Failed to join new user to %s: %s", r.c_str(),
                                e.what());
    } catch (const std::exception& e) {
      register_logger()->errorf("Failed to join new user to %s: %s", r.c_str(),
                                e.what());
    }
  }
}

}  // namespace pcp::handlers
