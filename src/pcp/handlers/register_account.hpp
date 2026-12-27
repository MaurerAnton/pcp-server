#pragma once

// Обработчики регистрации, жизненного цикла учётных записей, политики паролей,
// смены пароля, срока действия учётных записей (account_validity), статуса аккаунтов
// (MSC3720) и проверщиков этапов UIAA PCP Server.
//
// Полный перевод на C++23 модулей Matrix Synapse v1.167.1:
// - synapse/handlers/register.py (1065 строк)
// - synapse/handlers/deactivate_account.py (381 строка)
// - synapse/handlers/set_password.py (71 строка)
// - synapse/handlers/password_policy.py (102 строки)
// - synapse/handlers/account.py (162 строки)
// - synapse/handlers/account_validity.py (362 строки)
// - synapse/handlers/ui_auth/__init__.py (48 строк)
// - synapse/handlers/ui_auth/checkers.py (332 строки)

#include "pcp/pch.hpp"

#include "pcp/api/auth.hpp"
#include "pcp/api/auth_blocking.hpp"
#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/ratelimiting.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/federation/federation_server.hpp"
#include "pcp/handlers/auth.hpp"
#include "pcp/http/client.hpp"
#include "pcp/http/site.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/async_helpers.hpp"
#include "pcp/util/clock.hpp"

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
#include <tuple>
#include <utility>
#include <vector>

// Предварительные объявления смежных подсистем (исключают циклические заголовки).
namespace pcp {
class HomeServer;
class Notifier;
}  // namespace pcp

namespace pcp::federation {
class FederationClient;
}  // namespace pcp::federation

namespace pcp::module_api {
class AccountValidityModuleApiCallbacks;
class RatelimitModuleApiCallbacks;
class SpamCheckerModuleApiCallbacks;
class ThirdPartyEventRulesModuleApiCallbacks;
}  // namespace pcp::module_api

namespace pcp::push {
class PusherPool;
class SendEmailHandler;
}  // namespace pcp::push

namespace pcp::server_notices {
class ServerNoticesSender;
class WorkerServerNoticesSender;
}  // namespace pcp::server_notices

namespace pcp::storage::main {
class DataStore;
}  // namespace pcp::storage::main

namespace pcp::handlers {

// ============================================================================
// Метрики Prometheus модуля регистрации (synapse/handlers/register.py)
// ============================================================================

// Счётчик завершённых регистраций пользователей.
[[nodiscard]] pcp::metrics::Counter& registration_counter();

// Счётчик завершённых входов пользователей.
[[nodiscard]] pcp::metrics::Counter& login_counter();

// Инициализирует временные ряды счётчиков регистраций/входов нулями для пары провайдера.
void init_registration_counters_for_auth_provider(
    const std::string& auth_provider_type,
    const std::string& auth_provider_id,
    const std::string& server_name);

// ============================================================================
// 1. PasswordPolicyHandler (synapse/handlers/password_policy.py)
// ============================================================================

class PasswordPolicyHandler {
 public:
  explicit PasswordPolicyHandler(const pcp::config::HomeServerConfig& config);
  ~PasswordPolicyHandler() = default;

  PasswordPolicyHandler(const PasswordPolicyHandler&) = delete;
  PasswordPolicyHandler& operator=(const PasswordPolicyHandler&) = delete;

  // Возвращает true, если политика сложности паролей включена в конфигурации.
  [[nodiscard]] bool is_enabled() const noexcept { return enabled_; }

  // Проверяет пароль на соответствие политике сервера (длина в кодовых точках UTF-8,
  // цифра, символ, строчная и заглавная буквы). При нарушении выбрасывает
  // pcp::api::PasswordRefusedError с точным Matrix ErrorCode.
  void validate_password(const std::string& password) const;

  // Возвращает клиентское описание политики для `/_matrix/client/v3/password_policy`.
  [[nodiscard]] pcp::Json get_policy_dict() const;

 private:
  const pcp::config::HomeServerConfig* config_ = nullptr;
  bool enabled_ = false;
  std::optional<std::int64_t> min_length_;
  bool require_digit_ = false;
  bool require_symbol_ = false;
  bool require_lowercase_ = false;
  bool require_uppercase_ = false;
};

// ============================================================================
// 2. SetPasswordHandler (synapse/handlers/set_password.py)
// ============================================================================

struct SetPasswordHandlerHooks {
  // Удаляет все устройства пользователя, кроме опционального except_device_id
  // (делегируется DeviceHandler::delete_all_devices_for_user).
  std::function<void(const std::string& user_id,
                     const std::optional<std::string>& except_device_id)>
      delete_all_devices_for_user;
};

struct SetPasswordHandlerDependencies {
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<AuthHandler> auth_handler;
  SetPasswordHandlerHooks hooks;
  pcp::HomeServer* hs = nullptr;
};

class SetPasswordHandler {
 public:
  explicit SetPasswordHandler(SetPasswordHandlerDependencies deps);
  ~SetPasswordHandler() = default;

  SetPasswordHandler(const SetPasswordHandler&) = delete;
  SetPasswordHandler& operator=(const SetPasswordHandler&) = delete;

  void set_hooks(SetPasswordHandlerHooks hooks) { hooks_ = std::move(hooks); }

  // Необязательная невладеющая ссылка на HomeServer (для расширений и модулей).
  [[nodiscard]] pcp::HomeServer* home_server() const noexcept { return hs_; }

  // Устанавливает или сбрасывает хеш пароля пользователя; при logout_devices == true
  // отзывает все остальные устройства и токены доступа (кроме текущей сессии requester).
  void set_password(
      const std::string& user_id,
      const std::optional<std::string>& password_hash,
      bool logout_devices = true,
      const std::optional<pcp::types::Requester>& requester = std::nullopt);

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<AuthHandler> auth_handler_;
  SetPasswordHandlerHooks hooks_;
  pcp::HomeServer* hs_ = nullptr;
};

// ============================================================================
// 3. AccountValidityHandler (synapse/handlers/account_validity.py)
// ============================================================================

struct AccountValidityHandlerDependencies {
  const pcp::config::HomeServerConfig* config = nullptr;
  pcp::util::Clock* clock = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::push::SendEmailHandler> send_email_handler;
  std::shared_ptr<pcp::module_api::AccountValidityModuleApiCallbacks>
      module_callbacks;
  pcp::HomeServer* hs = nullptr;
};

class AccountValidityHandler final : public pcp::api::AccountValidityInterface {
 public:
  // Интервал периодической рассылки писем продления (30 минут в мс).
  static constexpr std::int64_t SEND_RENEWAL_EMAILS_INTERVAL_MS =
      30LL * 60LL * 1000LL;
  static constexpr std::size_t RENEWAL_TOKEN_LENGTH = 32;

  explicit AccountValidityHandler(AccountValidityHandlerDependencies deps);
  ~AccountValidityHandler() override;

  AccountValidityHandler(const AccountValidityHandler&) = delete;
  AccountValidityHandler& operator=(const AccountValidityHandler&) = delete;

  // Корректно останавливает фоновый таймер рассылки писем продления.
  void shutdown();

  // Реализация pcp::api::AccountValidityInterface: проверяет, истёк ли срок действия аккаунта.
  [[nodiscard]] bool is_user_expired(const std::string& user_id) override;

  // Вызывается при регистрации нового пользователя (уведомляет модули и выставляет срок в БД).
  void on_user_registration(const std::string& user_id);

  // Вызывается при входе пользователя (уведомляет модули account_validity).
  void on_user_login(
      const std::string& user_id,
      const std::optional<std::string>& auth_provider_type = std::nullopt,
      const std::optional<std::string>& auth_provider_id = std::nullopt);

  // Рассылает письма продления всем пользователям с приближающимся сроком истечения.
  void send_renewal_emails();

  // Отправляет письмо продления конкретному пользователю (по API-запросу).
  void send_renewal_email_to_user(const std::string& user_id);

  // Отправляет письмо продления с заданной меткой истечения expiration_ts.
  void send_renewal_email(const std::string& user_id,
                          std::int64_t expiration_ts);

  // Возвращает список всех email-адресов 3PID пользователя.
  [[nodiscard]] std::vector<std::string> get_email_addresses_for_user(
      const std::string& user_id) const;

  // Генерирует уникальный токен продления и сохраняет его в БД для user_id.
  [[nodiscard]] std::string get_renewal_token(const std::string& user_id);

  // Продлевает учётную запись по токену из ссылки в письме.
  // Возвращает кортеж (token_valid, token_already_used, expiration_ts).
  [[nodiscard]] std::tuple<bool, bool, std::int64_t> renew_account(
      const std::string& renewal_token);

  // Продлевает учётную запись пользователя на новый срок (или до заданного expiration_ts).
  // Возвращает новую метку времени истечения (ms).
  std::int64_t renew_account_for_user(
      const std::string& user_id,
      std::optional<std::int64_t> expiration_ts = std::nullopt,
      bool email_sent = false,
      const std::optional<std::string>& renewal_token = std::nullopt,
      std::optional<std::int64_t> token_used_ts = std::nullopt);

  // Делегирует административный запрос устаревшему модулю account_validity (если подключён).
  [[nodiscard]] std::optional<pcp::Json> on_legacy_admin_request(
      pcp::http::SynapseRequest& request);

  // Необязательная невладеющая ссылка на HomeServer (для расширений и модулей).
  [[nodiscard]] pcp::HomeServer* home_server() const noexcept { return hs_; }

 private:
  const pcp::config::HomeServerConfig* config_ = nullptr;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::push::SendEmailHandler> send_email_handler_;
  std::shared_ptr<pcp::module_api::AccountValidityModuleApiCallbacks>
      module_callbacks_;
  pcp::HomeServer* hs_ = nullptr;

  bool account_validity_enabled_ = false;
  bool renew_by_email_enabled_ = false;
  std::int64_t period_ms_ = 0;
  std::optional<std::int64_t> renew_at_ms_;

  std::shared_ptr<std::atomic<bool>> alive_flag_;
  std::shared_ptr<pcp::util::LoopingCall> send_renewal_emails_loop_;
};

// ============================================================================
// 4. AccountHandler (synapse/handlers/account.py, MSC3720)
// ============================================================================
struct AccountHandlerDependencies {
  const pcp::config::HomeServerConfig* config = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::federation::FederationClient> federation_client;
  std::shared_ptr<AccountValidityHandler> account_validity_handler;
  std::function<bool(std::string_view)> is_mine_server_name;
  pcp::HomeServer* hs = nullptr;
};

class AccountHandler final : public pcp::federation::AccountHandlerInterface {
 public:
  explicit AccountHandler(AccountHandlerDependencies deps);
  ~AccountHandler() override = default;

  AccountHandler(const AccountHandler&) = delete;
  AccountHandler& operator=(const AccountHandler&) = delete;

  // Возвращает статусы запрошенных учётных записей (локальных и при allow_remote — удалённых)
  // в виде пары (statuses_json_object, failed_user_ids).
  [[nodiscard]] std::pair<pcp::Json, std::vector<std::string>>
  get_account_statuses(const std::vector<std::string>& user_ids,
                       bool allow_remote = true) override;

  // Возвращает JSON-статус одного локального пользователя (exists, deactivated, locked,
  // suspended и опционально expired).
  [[nodiscard]] pcp::Json get_local_account_status(const std::string& user_id);

  // Запрашивает статусы пользователей у удалённого домашнего сервера по федерации.
  [[nodiscard]] std::pair<pcp::Json, std::vector<std::string>>
  get_remote_account_statuses(const std::string& destination,
                              const std::vector<std::string>& user_ids);

  // Необязательная невладеющая ссылка на HomeServer (для расширений и модулей).
  [[nodiscard]] pcp::HomeServer* home_server() const noexcept { return hs_; }

 private:
  [[nodiscard]] bool is_mine_server_name(std::string_view server_name) const noexcept;

  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::federation::FederationClient> federation_client_;
  std::shared_ptr<AccountValidityHandler> account_validity_handler_;
  std::function<bool(std::string_view)> is_mine_server_name_;
  pcp::HomeServer* hs_ = nullptr;
};

// ============================================================================
// 5. DeactivateAccountHandler (synapse/handlers/deactivate_account.py)
// ============================================================================

struct DeactivateAccountHandlerHooks {
  // Удаляет все устройства пользователя через DeviceHandler.
  std::function<void(const std::string& user_id)> delete_all_devices_for_user;

  // Обновляет членство пользователя в комнате (leave для выхода/отклонения приглашений и knock).
  std::function<void(const pcp::types::Requester& requester,
                     const pcp::types::UserID& target,
                     const std::string& room_id,
                     const std::string& action,
                     bool ratelimit,
                     bool require_consent)>
      update_membership;

  // Уведомляет UserDirectoryHandler об удалении или обновлении профиля пользователя.
  std::function<void(const std::string& user_id)> handle_local_user_removed;
  std::function<void(const std::string& user_id,
                     const pcp::storage::ProfileInfo& profile)>
      handle_local_profile_change;

  // Уведомляет смежные подсистемы/репликацию о факте деактивации пользователя.
  std::function<void(const std::string& user_id)> on_account_deactivated;

  // Очищает локальный профиль пользователя через ProfileHandler (если подключён).
  std::function<void(const pcp::types::UserID& target,
                     const std::optional<std::string>& new_displayname,
                     bool by_admin,
                     bool deactivation)>
      set_displayname;
  std::function<void(const pcp::types::UserID& target,
                     const std::optional<std::string>& new_avatar_url,
                     bool by_admin,
                     bool deactivation)>
      set_avatar_url;
};

struct DeactivateAccountHandlerDependencies {
  const pcp::config::HomeServerConfig* config = nullptr;
  pcp::util::Clock* clock = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<AuthHandler> auth_handler;
  std::shared_ptr<pcp::push::PusherPool> pusher_pool;
  std::shared_ptr<pcp::module_api::ThirdPartyEventRulesModuleApiCallbacks>
      third_party_rules;
  std::shared_ptr<pcp::Notifier> notifier;
  DeactivateAccountHandlerHooks hooks;
  pcp::HomeServer* hs = nullptr;
};

class DeactivateAccountHandler {
 public:
  explicit DeactivateAccountHandler(DeactivateAccountHandlerDependencies deps);
  ~DeactivateAccountHandler();

  DeactivateAccountHandler(const DeactivateAccountHandler&) = delete;
  DeactivateAccountHandler& operator=(const DeactivateAccountHandler&) = delete;

  void shutdown();

  void set_hooks(DeactivateAccountHandlerHooks hooks) {
    hooks_ = std::move(hooks);
  }
  [[nodiscard]] DeactivateAccountHandlerHooks& hooks() noexcept { return hooks_; }

  // Необязательная невладеющая ссылка на HomeServer (для расширений и модулей).
  [[nodiscard]] pcp::HomeServer* home_server() const noexcept { return hs_; }

  // Полностью деактивирует учётную запись пользователя: проверяет сторонние правила,
  // отменяет отложенные события и подписки на треды, удаляет 3PID, пароль, pushers,
  // устройства, токены доступа, внешние ID, права администратора, account data,
  // резервные копии E2EE-ключей, удаляет из каталога пользователей, при erase_data
  // стирает профиль и помечает пользователя стёртым, отклоняет приглашения/knocks
  // и ставит выход из комнат в очередь фонового партера.
  // Возвращает статус отвязки от сервера идентификации ("success" или "no-support").
  [[nodiscard]] std::string deactivate_account(
      const std::string& user_id,
      bool erase_data,
      const pcp::types::Requester& requester,
      const std::optional<std::string>& id_server = std::nullopt,
      bool by_admin = false);

  // Активирует ранее деактивированную учётную запись (Admin API).
  void activate_account(
      const std::string& user_id,
      const std::optional<std::string>& password_hash = std::nullopt,
      bool by_admin = true);

  // Уведомляет обработчики/репликацию о деактивации пользователя.
  void notify_account_deactivated(const std::string& user_id,
                                  bool by_admin = false);

  // Отклоняет все входящие приглашения и отзывает все запросы knock пользователя.
  void reject_pending_invites_and_knocks_for_user(const std::string& user_id);

  // Запускает цикл выхода деактивированных пользователей из комнат (если ещё не запущен).
  void start_user_parting();

  // Последовательно обрабатывает всех пользователей из очереди pending_deactivation.
  void user_parter_loop();

  // Выводит пользователя из всех комнат, забывает их и при erase_data помечает
  // исторические события членства пользователя истекшими.
  void part_user(const std::string& user_id, bool erase_data);

 private:
  const pcp::config::HomeServerConfig* config_ = nullptr;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<AuthHandler> auth_handler_;
  std::shared_ptr<pcp::push::PusherPool> pusher_pool_;
  std::shared_ptr<pcp::module_api::ThirdPartyEventRulesModuleApiCallbacks>
      third_party_rules_;
  std::shared_ptr<pcp::Notifier> notifier_;
  DeactivateAccountHandlerHooks hooks_;
  pcp::HomeServer* hs_ = nullptr;

  std::atomic<bool> user_parter_running_{false};
  std::shared_ptr<std::atomic<bool>> alive_flag_;
  std::shared_ptr<pcp::util::DelayedCall> parter_startup_call_;
  // Фоновый поток user_parter_loop; удерживается, чтобы std::async не блокировал.
  std::future<void> parter_future_;
};

// ============================================================================
// 6. Проверщики этапов UIAA (synapse/handlers/ui_auth/checkers.py)
// ============================================================================

// Хук проверки 3PID-сессии на внешнем сервере идентификации или делегате MSISDN.
// При успехе возвращает JSON {"medium", "address", "validated_at"}; иначе std::nullopt или исключение.
using RemoteThreepidCheckCallback = std::function<std::optional<pcp::Json>(
    const std::string& medium,
    const pcp::Json& threepid_creds)>;

// Проверщик этапа m.login.dummy.
class DummyAuthChecker final : public UserInteractiveAuthChecker {
 public:
  explicit DummyAuthChecker(const pcp::config::HomeServerConfig& config);
  ~DummyAuthChecker() override = default;

  [[nodiscard]] std::string_view auth_type() const noexcept override {
    return pcp::api::LoginType::DUMMY;
  }
  [[nodiscard]] bool is_enabled() const override;
  [[nodiscard]] std::optional<pcp::Json> check_auth(
      const pcp::Json& authdict,
      const std::optional<std::string>& clientip) override;

 private:
  const pcp::config::HomeServerConfig* config_ = nullptr;
};

// Проверщик этапа m.login.terms (принятие политики конфиденциальности при регистрации).
class TermsAuthChecker final : public UserInteractiveAuthChecker {
 public:
  explicit TermsAuthChecker(const pcp::config::HomeServerConfig& config);
  ~TermsAuthChecker() override = default;

  [[nodiscard]] std::string_view auth_type() const noexcept override {
    return pcp::api::LoginType::TERMS;
  }
  [[nodiscard]] bool is_enabled() const override;
  [[nodiscard]] std::optional<pcp::Json> check_auth(
      const pcp::Json& authdict,
      const std::optional<std::string>& clientip) override;

 private:
  const pcp::config::HomeServerConfig* config_ = nullptr;
};

// Проверщик этапа m.login.recaptcha (Google reCAPTCHA siteverify).
class RecaptchaAuthChecker final : public UserInteractiveAuthChecker {
 public:
  RecaptchaAuthChecker(
      const pcp::config::HomeServerConfig& config,
      std::shared_ptr<pcp::http::SimpleHttpClient> http_client);
  ~RecaptchaAuthChecker() override = default;

  [[nodiscard]] std::string_view auth_type() const noexcept override {
    return pcp::api::LoginType::RECAPTCHA;
  }
  [[nodiscard]] bool is_enabled() const override;
  [[nodiscard]] std::optional<pcp::Json> check_auth(
      const pcp::Json& authdict,
      const std::optional<std::string>& clientip) override;

 private:
  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::shared_ptr<pcp::http::SimpleHttpClient> http_client_;
};

// Базовый класс проверщиков 3PID-этапов UIAA (m.login.email.identity и m.login.msisdn).
class BaseThreepidAuthChecker : public UserInteractiveAuthChecker {
 public:
  BaseThreepidAuthChecker(
      const pcp::config::HomeServerConfig& config,
      std::shared_ptr<pcp::storage::main::DataStore> store,
      std::shared_ptr<PasswordAuthProvider> password_auth_provider,
      RemoteThreepidCheckCallback remote_check_cb = {});
  ~BaseThreepidAuthChecker() override = default;

  [[nodiscard]] std::optional<pcp::Json> check_auth(
      const pcp::Json& authdict,
      const std::optional<std::string>& clientip) override;

 protected:
  [[nodiscard]] virtual std::string_view medium() const noexcept = 0;

  // Проверяет, разрешена ли делегированная/внешняя верификация данного medium.
  [[nodiscard]] virtual bool supports_remote_validation() const noexcept = 0;

  // Выполняет локальную либо удалённую проверку `threepid_creds`.
  [[nodiscard]] virtual std::optional<pcp::Json> check_threepid_creds(
      const pcp::Json& threepid_creds);

  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<PasswordAuthProvider> password_auth_provider_;
  RemoteThreepidCheckCallback remote_check_cb_;
};

// Проверщик этапа m.login.email.identity.
class EmailIdentityAuthChecker final : public BaseThreepidAuthChecker {
 public:
  using BaseThreepidAuthChecker::BaseThreepidAuthChecker;
  ~EmailIdentityAuthChecker() override = default;

  [[nodiscard]] std::string_view auth_type() const noexcept override {
    return pcp::api::LoginType::EMAIL_IDENTITY;
  }
  [[nodiscard]] bool is_enabled() const override;

 protected:
  [[nodiscard]] std::string_view medium() const noexcept override { return "email"; }
  [[nodiscard]] bool supports_remote_validation() const noexcept override {
    return false;
  }
};

// Проверщик этапа m.login.msisdn.
class MsisdnAuthChecker final : public BaseThreepidAuthChecker {
 public:
  using BaseThreepidAuthChecker::BaseThreepidAuthChecker;
  ~MsisdnAuthChecker() override = default;

  [[nodiscard]] std::string_view auth_type() const noexcept override {
    return pcp::api::LoginType::MSISDN;
  }
  [[nodiscard]] bool is_enabled() const override;

 protected:
  [[nodiscard]] std::string_view medium() const noexcept override { return "msisdn"; }
  [[nodiscard]] bool supports_remote_validation() const noexcept override {
    return true;
  }
};

// Проверщик этапа m.login.registration_token (MSC3231).
class RegistrationTokenAuthChecker final : public UserInteractiveAuthChecker {
 public:
  RegistrationTokenAuthChecker(
      const pcp::config::HomeServerConfig& config,
      pcp::util::Clock& clock,
      std::shared_ptr<pcp::storage::main::DataStore> store,
      std::shared_ptr<AuthHandler> auth_handler,
      std::shared_ptr<pcp::module_api::RatelimitModuleApiCallbacks>
          ratelimit_callbacks = nullptr);
  ~RegistrationTokenAuthChecker() override = default;

  [[nodiscard]] std::string_view auth_type() const noexcept override {
    return pcp::api::LoginType::REGISTRATION_TOKEN;
  }
  [[nodiscard]] bool is_enabled() const override;
  [[nodiscard]] std::optional<pcp::Json> check_auth(
      const pcp::Json& authdict,
      const std::optional<std::string>& clientip) override;

 private:
  const pcp::config::HomeServerConfig* config_ = nullptr;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<AuthHandler> auth_handler_;
  std::unique_ptr<AuthRatelimitStoreAdapter> ratelimit_store_adapter_;
  std::unique_ptr<pcp::api::Ratelimiter> ratelimiter_;
};

// Проверщик этапа m.login.password (для UIAA-реаутентификации).
class PasswordAuthChecker final : public UserInteractiveAuthChecker {
 public:
  PasswordAuthChecker(const pcp::config::HomeServerConfig& config,
                      std::shared_ptr<AuthHandler> auth_handler);
  ~PasswordAuthChecker() override = default;

  [[nodiscard]] std::string_view auth_type() const noexcept override {
    return pcp::api::LoginType::PASSWORD;
  }
  [[nodiscard]] bool is_enabled() const override;
  [[nodiscard]] std::optional<pcp::Json> check_auth(
      const pcp::Json& authdict,
      const std::optional<std::string>& clientip) override;

 private:
  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::shared_ptr<AuthHandler> auth_handler_;
};

// Проверщик этапа m.login.sso (внеполосная SSO-реаутентификация в UIAA).
class SsoAuthChecker final : public UserInteractiveAuthChecker {
 public:
  SsoAuthChecker(const pcp::config::HomeServerConfig& config,
                 std::shared_ptr<pcp::storage::main::DataStore> store,
                 std::shared_ptr<AuthHandler> auth_handler);
  ~SsoAuthChecker() override = default;

  [[nodiscard]] std::string_view auth_type() const noexcept override {
    return pcp::api::LoginType::SSO;
  }
  [[nodiscard]] bool is_enabled() const override;
  [[nodiscard]] std::optional<pcp::Json> check_auth(
      const pcp::Json& authdict,
      const std::optional<std::string>& clientip) override;

 private:
  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<AuthHandler> auth_handler_;
};

// Короткие псевдонимы классов проверщиков UIAA (совместимость с обоими именованиями).
using DummyChecker = DummyAuthChecker;
using TermsChecker = TermsAuthChecker;
using RecaptchaChecker = RecaptchaAuthChecker;
using EmailIdentityChecker = EmailIdentityAuthChecker;
using MsisdnChecker = MsisdnAuthChecker;
using RegistrationTokenChecker = RegistrationTokenAuthChecker;
using PasswordChecker = PasswordAuthChecker;
using SsoChecker = SsoAuthChecker;

// Зависимости фабрики полного набора проверщиков UIAA.
struct UIAuthCheckersDependencies {
  const pcp::config::HomeServerConfig* config = nullptr;
  pcp::util::Clock* clock = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<AuthHandler> auth_handler;
  std::shared_ptr<pcp::http::SimpleHttpClient> http_client;
  std::shared_ptr<pcp::module_api::RatelimitModuleApiCallbacks>
      ratelimit_callbacks;
  RemoteThreepidCheckCallback remote_threepid_check_cb;
};

// Реестр всех 8 стандартных проверщиков UIAA (UIAuthCheckers).
struct UIAuthCheckers {
  std::shared_ptr<PasswordChecker> password;
  std::shared_ptr<RecaptchaChecker> recaptcha;
  std::shared_ptr<TermsChecker> terms;
  std::shared_ptr<RegistrationTokenChecker> registration_token;
  std::shared_ptr<EmailIdentityChecker> email_identity;
  std::shared_ptr<MsisdnChecker> msisdn;
  std::shared_ptr<DummyChecker> dummy;
  std::shared_ptr<SsoChecker> sso;

  // Создаёт полный набор проверщиков UIAA с заданными зависимостями.
  [[nodiscard]] static UIAuthCheckers create_all(UIAuthCheckersDependencies deps);

  // Регистрирует все ненулевые проверщики в указанном AuthHandler.
  void register_all(AuthHandler& auth_handler) const;

  // Возвращает список всех созданных проверщиков.
  [[nodiscard]] std::vector<std::shared_ptr<UserInteractiveAuthChecker>> all() const;
};

// ============================================================================
// 7. RegistrationHandler (synapse/handlers/register.py)
// ============================================================================

// Опциональные параметры вызова RegistrationHandler::register_user.
struct RegisterUserOptions {
  std::optional<std::string> localpart;
  std::optional<std::string> password;
  std::optional<std::string> guest_access_token;
  bool make_guest = false;
  bool admin = false;
  std::optional<pcp::Json> threepid;
  std::optional<std::string> user_type;
  std::optional<std::string> default_display_name;
  std::optional<std::string> address;
  // Список email-адресов, которые нужно привязать к новой учётной записи.
  std::vector<std::string> bind_emails;
  bool by_admin = false;
  // Список пар (user_agent, ip_address) из контекста HTTP-запроса (для спам-чекера).
  std::vector<std::pair<std::string, std::string>> user_agent_ips;
  std::optional<std::string> auth_provider_id;
  // Явный флаг одобрения (MSC3866); если nullopt — вычисляется из конфигурации и by_admin.
  std::optional<bool> approved;
  bool shadow_banned = false;
  // Необязательная версия согласия, принятая при регистрации.
  std::optional<std::string> consent_version;
};

// Хуки взаимодействия RegistrationHandler с соседними обработчиками без циклических зависимостей.
struct RegistrationHandlerHooks {
  // Предикаты принадлежности MXID и домена текущему серверу.
  std::function<bool(std::string_view)> is_mine_id;
  std::function<bool(std::string_view)> is_mine_server_name;

  // Создание комнаты (используется для autocreate_auto_join_rooms).
  // Возвращает (room_id, optional_room_alias).
  std::function<std::pair<std::string, std::optional<std::string>>(
      const pcp::types::Requester& requester,
      const pcp::Json& room_config,
      bool ratelimit)>
      create_room;

  // Вход или приглашение пользователя в комнату (auto_join_rooms).
  std::function<void(const pcp::types::Requester& requester,
                     const pcp::types::UserID& target,
                     const std::string& room_id,
                     const std::string& action,
                     const std::vector<std::string>& remote_room_hosts,
                     bool ratelimit,
                     bool require_consent)>
      update_membership;

  // Разрешение удалённого псевдонима комнаты в (room_id, servers).
  std::function<std::optional<std::pair<std::string, std::vector<std::string>>>(
      const pcp::types::RoomAlias& room_alias)>
      resolve_room_alias;

  // Уведомление DeviceHandler / списка устройств о регистрации нового устройства.
  std::function<void(const std::string& user_id, const std::string& device_id)>
      notify_device_update;

  // Уведомление UserDirectoryHandler о регистрации нового локального пользователя.
  std::function<void(const std::string& user_id,
                     const pcp::storage::ProfileInfo& profile)>
      handle_local_profile_change;

  // Возвращает текущее правило входа (join_rule) комнаты либо std::nullopt,
  // если состояние комнаты недоступно локально.
  std::function<std::optional<std::string>(const std::string& room_id)>
      get_join_rule;
};

struct RegistrationHandlerDependencies {
  const pcp::config::HomeServerConfig* config = nullptr;
  pcp::util::Clock* clock = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  pcp::api::BaseAuth* auth = nullptr;
  std::shared_ptr<pcp::api::AuthBlocking> auth_blocking;
  std::shared_ptr<AuthHandler> auth_handler;
  std::shared_ptr<PasswordPolicyHandler> password_policy_handler;
  std::shared_ptr<AccountValidityHandler> account_validity_handler;
  std::shared_ptr<pcp::push::PusherPool> pusher_pool;
  std::shared_ptr<pcp::server_notices::WorkerServerNoticesSender>
      server_notices_sender;
  std::shared_ptr<pcp::module_api::SpamCheckerModuleApiCallbacks> spam_checker;
  std::shared_ptr<pcp::module_api::RatelimitModuleApiCallbacks>
      ratelimit_callbacks;
  RegistrationHandlerHooks hooks;
  pcp::HomeServer* hs = nullptr;
};

class RegistrationHandler {
 public:
  explicit RegistrationHandler(RegistrationHandlerDependencies deps);
  ~RegistrationHandler() = default;

  RegistrationHandler(const RegistrationHandler&) = delete;
  RegistrationHandler& operator=(const RegistrationHandler&) = delete;

  void set_hooks(RegistrationHandlerHooks hooks) { hooks_ = std::move(hooks); }
  [[nodiscard]] RegistrationHandlerHooks& hooks() noexcept { return hooks_; }

  // Необязательная невладеющая ссылка на HomeServer (для расширений и модулей).
  [[nodiscard]] pcp::HomeServer* home_server() const noexcept { return hs_; }

  // Инициализирует метрики Prometheus для указанного провайдера аутентификации.
  void init_counters_for_auth_provider(const std::string& auth_provider_type,
                                       const std::string& auth_provider_id) const;

  // --- Валидация имени пользователя, ограничение частоты и резервирование AS ---

  // Проверяет корректность и доступность localpart перед регистрацией.
  // Возвращает true, если происходит обновление гостевой учётной записи до полноценной,
  // иначе false. Выбрасывает SynapseError (INVALID_USERNAME, USER_IN_USE, EXCLUSIVE).
  [[nodiscard]] bool check_username(
      const std::string& localpart,
      const std::optional<std::string>& guest_access_token = std::nullopt,
      const std::optional<std::string>& assigned_user_id = std::nullopt,
      bool inhibit_user_in_use_error = false);

  // Проверяет, что user_id не попадает в эксклюзивное пространство имён сервисов приложений.
  // Выбрасывает SynapseError(400, ..., EXCLUSIVE) при пересечении.
  void check_user_id_not_reserved_by_service(
      const std::string& user_id,
      const std::optional<std::string>& exempt_appservice_id = std::nullopt) const;

  // Проверяет ограничитель частоты регистраций (rc_registration) по IP-адресу.
  // Выбрасывает LimitExceededError (HTTP 429) при превышении.
  void check_registration_ratelimit(const std::optional<std::string>& address);

  // Проверяет допустимость user_type по конфигурации сервера (user_types.all_user_types).
  void check_user_type_valid(const std::optional<std::string>& user_type) const;

  // Генерирует уникальный числовой localpart для гостевого или анонимного пользователя.
  [[nodiscard]] std::string generate_user_id();

  // --- Основной процесс регистрации пользователя ---

  // Регистрирует нового пользователя (или обновляет гостевую учётную запись):
  // проверяет auth_blocking, имя, политику паролей, спам-чекер, хеширует пароль,
  // сохраняет учётную запись в БД. Возвращает зарегистрированный канонический MXID.
  [[nodiscard]] std::string register_user(const RegisterUserOptions& options);

  // Перегрузка с прямыми аргументами в точном соответствии с upstream register_user.
  // Перегрузка с незахешированным паролем: проверяет политику паролей сервера
  // (PasswordPolicyHandler) и хеширует пароль перед сохранением в БД.
  [[nodiscard]] std::string register_user(
      const std::optional<std::string>& localpart = std::nullopt,
      const std::optional<std::string>& password = std::nullopt,
      const std::optional<std::string>& guest_access_token = std::nullopt,
      bool make_guest = false,
      bool admin = false,
      const std::optional<pcp::Json>& threepid = std::nullopt,
      const std::optional<std::string>& user_type = std::nullopt,
      const std::optional<std::string>& default_display_name = std::nullopt,
      const std::optional<std::string>& address = std::nullopt,
      const std::vector<std::string>& bind_emails = {},
      bool by_admin = false,
      const std::vector<std::pair<std::string, std::string>>& user_agent_ips = {},
      const std::optional<std::string>& auth_provider_id = std::nullopt,
      std::optional<bool> approved = std::nullopt);

  // Записывает нового пользователя (или обновление гостя) в БД под Linearizer-блокировкой,
  // создаёт профиль, обновляет каталог пользователей и account_validity.
  void register_with_store(
      const std::string& user_id,
      const std::optional<std::string>& password_hash = std::nullopt,
      bool was_guest = false,
      bool make_guest = false,
      const std::optional<std::string>& appservice_id = std::nullopt,
      const std::optional<std::string>& create_profile_with_displayname =
          std::nullopt,
      bool admin = false,
      const std::optional<std::string>& user_type = std::nullopt,
      const std::optional<std::string>& address = std::nullopt,
      bool shadow_banned = false,
      bool approved = true);

  // Регистрирует пользователя от имени сервиса приложений (m.login.application_service).
  // Возвращает зарегистрированный MXID.
  [[nodiscard]] std::string appservice_register(
      const std::string& user_localpart,
      const std::string& as_token,
      const std::optional<std::string>& user_type = std::nullopt,
      const std::optional<std::string>& default_display_name = std::nullopt);

  // --- Регистрация устройств и выпуск токенов ---

  // Регистрирует новое (или обновляет существующее) устройство и выпускает пару
  // access_token / (опционально) refresh_token с учётом всех лимитов времени жизни.
  [[nodiscard]] DeviceAuthResult register_device(
      const std::string& user_id,
      const std::optional<std::string>& device_id = std::nullopt,
      const std::optional<std::string>& initial_display_name = std::nullopt,
      bool is_guest = false,
      bool should_issue_refresh_token = false,
      const std::optional<std::string>& auth_provider_id = std::nullopt,
      const std::optional<std::string>& auth_provider_session_id = std::nullopt);

  // --- Пострегистрационные действия: 3PID, токены, согласие и auto_join_rooms ---

  // Выполняет все пострегистрационные операции после успешного создания аккаунта:
  // привязка подтверждённых 3PID, списание регистрационного токена, фиксация согласия,
  // авто-вход в комнаты (auto_join_rooms) и запуск системных уведомлений.
  void post_registration_actions(
      const std::string& user_id,
      const std::map<std::string, pcp::Json>& auth_result,
      const std::optional<std::string>& access_token = std::nullopt,
      bool is_guest = false);

  // Сохраняет подтверждённый email-3PID и (если задан access_token и включены
  // email-уведомления) добавляет email-pusher для нового адреса.
  void register_email_threepid(
      const std::string& user_id,
      const pcp::Json& threepid,
      const std::optional<std::string>& access_token = std::nullopt);

  // Сохраняет подтверждённый msisdn-3PID.
  void register_msisdn_threepid(const std::string& user_id,
                                const pcp::Json& threepid);

  // Выполняет действия после принятия пользователем политики конфиденциальности
  // (запускает auto_join_rooms, если они откладывались до согласия).
  void post_consent_actions(const std::string& user_id);

  // Присоединяет (и при необходимости создаёт) комнаты из config.registration.auto_join_rooms.
  void auto_join_rooms(const std::string& user_id, bool is_guest = false);

  // Создаёт отсутствующие локальные комнаты из списка auto_join_rooms и присоединяет user_id.
  void create_and_join_rooms(const std::string& user_id,
                             bool is_guest = false);

  // Присоединяет пользователя к комнатам auto_join по их псевдонимам
  // (с приглашением от auto_join_user_id, если комната требует invite).
  void join_rooms(const std::string& user_id);

  // Возвращает MXID отправителя системных уведомлений (если настроен).
  [[nodiscard]] const std::optional<std::string>& server_notices_mxid()
      const noexcept {
    return server_notices_mxid_;
  }

  // Внутренняя реализация регистрации устройства и выпуска токенов.
  [[nodiscard]] DeviceAuthResult register_device_inner(
      const std::string& user_id,
      const std::optional<std::string>& device_id,
      const std::optional<std::string>& initial_display_name,
      bool is_guest,
      bool should_issue_refresh_token,
      const std::optional<std::string>& auth_provider_id,
      const std::optional<std::string>& auth_provider_session_id);

 private:
  [[nodiscard]] bool is_mine_id(std::string_view user_id) const noexcept;
  [[nodiscard]] bool is_mine_server_name(std::string_view server_name) const noexcept;

  // Создаёт новую учётную запись с автоматически сгенерированным числовым localpart.
  [[nodiscard]] std::string register_user_with_generated_localpart(
      const RegisterUserOptions& options,
      const std::optional<std::string>& password_hash,
      bool shadow_banned);

  // Проверяет, соответствует ли 3PID списку зарезервированных MAU-идентификаторов.
  [[nodiscard]] bool is_threepid_mau_reserved(const pcp::Json& threepid) const;

  const pcp::config::HomeServerConfig* config_ = nullptr;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  pcp::api::BaseAuth* auth_ = nullptr;
  std::shared_ptr<pcp::api::AuthBlocking> auth_blocking_;
  std::shared_ptr<AuthHandler> auth_handler_;
  std::shared_ptr<PasswordPolicyHandler> password_policy_handler_;
  std::shared_ptr<AccountValidityHandler> account_validity_handler_;
  std::shared_ptr<pcp::push::PusherPool> pusher_pool_;
  std::shared_ptr<pcp::server_notices::WorkerServerNoticesSender>
      server_notices_sender_;
  std::shared_ptr<pcp::module_api::SpamCheckerModuleApiCallbacks> spam_checker_;
  std::shared_ptr<pcp::module_api::RatelimitModuleApiCallbacks>
      ratelimit_callbacks_;
  RegistrationHandlerHooks hooks_;
  pcp::HomeServer* hs_ = nullptr;
  std::optional<std::string> server_notices_mxid_;

  std::unique_ptr<AuthRatelimitStoreAdapter> ratelimit_store_adapter_;
  std::unique_ptr<pcp::api::Ratelimiter> registration_ratelimiter_;
  // Объявлен последним, чтобы зависеть только от уже созданных полей.
  pcp::util::Linearizer register_lock_;
};

}  // namespace pcp::handlers
