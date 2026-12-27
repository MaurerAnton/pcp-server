#pragma once

// Хранилище регистрации пользователей, токенов доступа/обновления/входа,
// 3PID, SSO external_ids, account_validity, регистрационных токенов и согласий.
// Перевод synapse/storage/databases/main/registration.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/storage/util/id_generators.hpp"
#include "pcp/storage/util/sequence.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/caches/lrucache.hpp"
#include "pcp/util/clock.hpp"

#include <atomic>
#include <cstdint>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

namespace pcp::storage::main {

// ============================================================================
// Исключения модуля регистрации (synapse/storage/databases/main/registration.py)
// ============================================================================

// Выбрасывается при попытке привязать external_id, уже занятый другим пользователем.
class ExternalIDReuseException : public std::runtime_error {
 public:
  explicit ExternalIDReuseException(
      const std::string& msg = "External ID is already assigned to another user")
      : std::runtime_error(msg) {}
};

// Выбрасывается при попытке использовать истёкший login token.
class LoginTokenExpired : public std::runtime_error {
 public:
  explicit LoginTokenExpired(const std::string& msg = "Login token expired")
      : std::runtime_error(msg) {}
};

// Выбрасывается при попытке повторно использовать уже погашенный login token.
class LoginTokenReused : public std::runtime_error {
 public:
  explicit LoginTokenReused(const std::string& msg = "Login token already used")
      : std::runtime_error(msg) {}
};

// ============================================================================
// Структуры результатов запросов (DTO)
// ============================================================================

// Результат поиска токена доступа (TokenLookupResult).
struct TokenLookupResult {
  std::string user_id;
  int64_t token_id = 0;
  bool is_guest = false;
  bool shadow_banned = false;
  std::optional<std::string> device_id;
  std::optional<int64_t> valid_until_ms;
  // Владелец токена (по умолчанию совпадает с user_id; отличается при puppet-входе админа).
  std::string token_owner;
  // Был ли токен использован хотя бы в одном запросе (может отставать из-за кэша).
  bool token_used = false;

  TokenLookupResult() = default;

  TokenLookupResult(std::string user_id_in,
                    int64_t token_id_in,
                    bool is_guest_in = false,
                    bool shadow_banned_in = false,
                    std::optional<std::string> device_id_in = std::nullopt,
                    std::optional<int64_t> valid_until_ms_in = std::nullopt,
                    std::optional<std::string> token_owner_in = std::nullopt,
                    bool token_used_in = false)
      : user_id(std::move(user_id_in)),
        token_id(token_id_in),
        is_guest(is_guest_in),
        shadow_banned(shadow_banned_in),
        device_id(std::move(device_id_in)),
        valid_until_ms(valid_until_ms_in),
        token_owner(token_owner_in.has_value() ? std::move(*token_owner_in) : user_id),
        token_used(token_used_in) {}

  [[nodiscard]] bool operator==(const TokenLookupResult&) const = default;
};

// Результат поиска refresh-токена (RefreshTokenLookupResult).
struct RefreshTokenLookupResult {
  std::string user_id;
  std::string device_id;
  int64_t token_id = 0;
  std::optional<int64_t> next_token_id;
  bool has_next_refresh_token_been_refreshed = false;
  bool has_next_access_token_been_used = false;
  std::optional<int64_t> expiry_ts;
  std::optional<int64_t> ultimate_session_expiry_ts;

  [[nodiscard]] bool operator==(const RefreshTokenLookupResult&) const = default;
};

// Результат погашения login-токена (LoginTokenLookupResult).
struct LoginTokenLookupResult {
  std::string user_id;
  std::optional<std::string> auth_provider_id;
  std::optional<std::string> auth_provider_session_id;

  [[nodiscard]] bool operator==(const LoginTokenLookupResult&) const = default;
};

// Сторонний идентификатор пользователя (ThreepidResult).
struct ThreepidResult {
  std::string medium;
  std::string address;
  int64_t validated_at = 0;
  int64_t added_at = 0;

  [[nodiscard]] bool operator==(const ThreepidResult&) const = default;
};

// Сессия подтверждения 3PID (ThreepidValidationSession).
struct ThreepidValidationSession {
  std::string address;
  std::string medium;
  std::string client_secret;
  std::string session_id;
  int64_t last_send_attempt = 0;
  std::optional<int64_t> validated_at;

  [[nodiscard]] bool operator==(const ThreepidValidationSession&) const = default;
};

// Сведения о регистрационном токене (используется в Admin API и регистрации).
struct RegistrationTokenInfo {
  std::string token;
  std::optional<int64_t> uses_allowed;
  int64_t pending = 0;
  int64_t completed = 0;
  std::optional<int64_t> expiry_time;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] bool operator==(const RegistrationTokenInfo&) const = default;
};

// Сведения об удалённом токене доступа: (token, token_id, device_id).
using DeletedAccessTokenInfo = std::tuple<std::string, int64_t, std::optional<std::string>>;

// Находит максимальный числовой localpart среди сгенерированных учётных записей (@<digits>:...).
[[nodiscard]] int64_t find_max_generated_user_id_localpart(Cursor& cur);

// ============================================================================
// RegistrationWorkerStore (synapse/storage/databases/main/registration.py)
// ============================================================================

class RegistrationWorkerStore : public virtual SQLBaseStore {
 public:
  RegistrationWorkerStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  RegistrationWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~RegistrationWorkerStore() override;

  RegistrationWorkerStore(const RegistrationWorkerStore&) = delete;
  RegistrationWorkerStore& operator=(const RegistrationWorkerStore&) = delete;

  // --- Регистрация и базовая информация о пользователях ---

  void register_user(
      const std::string& user_id,
      const std::optional<std::string>& password_hash = std::nullopt,
      bool was_guest = false,
      bool make_guest = false,
      const std::optional<std::string>& appservice_id = std::nullopt,
      const std::optional<std::string>& create_profile_with_displayname = std::nullopt,
      bool admin = false,
      const std::optional<std::string>& user_type = std::nullopt,
      bool shadow_banned = false,
      bool approved = false);

  void register_user_txn(
      LoggingTransaction& txn,
      const std::string& user_id,
      const std::optional<std::string>& password_hash,
      bool was_guest,
      bool make_guest,
      const std::optional<std::string>& appservice_id,
      const std::optional<std::string>& create_profile_with_displayname,
      bool admin,
      const std::optional<std::string>& user_type,
      bool shadow_banned,
      bool approved);

  [[nodiscard]] std::optional<pcp::types::UserInfo> get_user_by_id(
      const std::string& user_id);

  [[nodiscard]] bool is_trial_user(const std::string& user_id);

  [[nodiscard]] std::optional<TokenLookupResult> get_user_by_access_token(
      const std::string& token);

  // --- Срок действия учётных записей (account_validity) ---

  [[nodiscard]] std::optional<int64_t> get_expiration_ts_for_user(
      const std::string& user_id);

  [[nodiscard]] bool is_account_expired(const std::string& user_id, int64_t current_ts);

  void set_account_validity_for_user(
      const std::string& user_id,
      int64_t expiration_ts,
      bool email_sent,
      const std::optional<std::string>& renewal_token = std::nullopt,
      std::optional<int64_t> token_used_ts = std::nullopt);

  void set_renewal_token_for_user(const std::string& user_id,
                                  const std::string& renewal_token);

  [[nodiscard]] std::tuple<std::string, int64_t, std::optional<int64_t>>
  get_user_from_renewal_token(const std::string& renewal_token);

  [[nodiscard]] std::optional<std::string> get_renewal_token_for_user(
      const std::string& user_id);

  [[nodiscard]] std::vector<std::pair<std::string, int64_t>> get_users_expiring_soon();

  void set_renewal_mail_status(const std::string& user_id, bool email_sent);

  void delete_account_validity_for_user(const std::string& user_id);

  void set_expiration_date_for_user_txn(LoggingTransaction& txn,
                                        const std::string& user_id,
                                        bool use_delta = false);

  void set_expiration_date_when_missing();

  // --- Роли, флаги и типы пользователей ---

  [[nodiscard]] bool is_server_admin(const std::string& user);
  void set_server_admin(const pcp::types::UserID& user, bool admin);
  void set_server_admin(const std::string& user_id, bool admin);

  void set_shadow_banned(const pcp::types::UserID& user, bool shadow_banned);
  void set_shadow_banned(const std::string& user_id, bool shadow_banned);

  void set_user_type(const pcp::types::UserID& user,
                     const std::optional<std::string>& user_type);
  void set_user_type(const std::string& user_id,
                     const std::optional<std::string>& user_type);

  [[nodiscard]] bool is_real_user(const std::string& user_id);
  [[nodiscard]] bool is_real_user_txn(LoggingTransaction& txn,
                                      const std::string& user_id);

  [[nodiscard]] bool is_support_user(const std::string& user_id);
  [[nodiscard]] bool is_support_user_txn(LoggingTransaction& txn,
                                         const std::string& user_id);

  // Регистронезависимый поиск пользователей (возвращает user_id -> password_hash).
  [[nodiscard]] std::unordered_map<std::string, std::optional<std::string>>
  get_users_by_id_case_insensitive(const std::string& user_id);

  // Псевдоним для совместимости.
  [[nodiscard]] std::unordered_map<std::string, std::optional<std::string>>
  get_users_by_id_casefold(const std::string& user_id) {
    return get_users_by_id_case_insensitive(user_id);
  }

  // --- Внешние идентификаторы SSO (user_external_ids) ---

  void record_user_external_id(const std::string& auth_provider,
                               const std::string& external_id,
                               const std::string& user_id);

  void record_user_external_id_txn(LoggingTransaction& txn,
                                   const std::string& auth_provider,
                                   const std::string& external_id,
                                   const std::string& user_id);

  void remove_user_external_id(const std::string& auth_provider,
                               const std::string& external_id,
                               const std::string& user_id);

  void replace_user_external_id(
      const std::vector<std::pair<std::string, std::string>>& record_external_ids,
      const std::string& user_id);

  [[nodiscard]] std::optional<std::string> get_user_by_external_id(
      const std::string& auth_provider,
      const std::string& external_id);

  [[nodiscard]] std::vector<std::pair<std::string, std::string>>
  get_external_ids_by_user(const std::string& mxid);

  // --- Статистика и генерация гостевых ID ---

  [[nodiscard]] int64_t count_all_users();
  [[nodiscard]] std::unordered_map<std::string, int64_t> count_daily_user_type();
  [[nodiscard]] int64_t count_nonbridged_users();
  [[nodiscard]] int64_t count_real_users();
  [[nodiscard]] std::vector<std::pair<std::string, int64_t>> get_user_count_by_service();

  [[nodiscard]] std::string generate_user_id();

  // --- Сторонние идентификаторы (3PID и привязки к identity server) ---

  [[nodiscard]] std::optional<std::string> get_user_id_by_threepid(
      const std::string& medium, const std::string& address);

  [[nodiscard]] std::optional<std::string> get_user_id_by_threepid_txn(
      LoggingTransaction& txn,
      const std::string& medium,
      const std::string& address);

  void user_add_threepid(const std::string& user_id,
                         const std::string& medium,
                         const std::string& address,
                         int64_t validated_at,
                         int64_t added_at);

  [[nodiscard]] std::vector<ThreepidResult> user_get_threepids(
      const std::string& user_id);

  void user_delete_threepid(const std::string& user_id,
                            const std::string& medium,
                            const std::string& address);

  void add_user_bound_threepid(const std::string& user_id,
                               const std::string& medium,
                               const std::string& address,
                               const std::string& id_server);

  [[nodiscard]] std::vector<std::pair<std::string, std::string>>
  user_get_bound_threepids(const std::string& user_id);

  void remove_user_bound_threepid(const std::string& user_id,
                                  const std::string& medium,
                                  const std::string& address,
                                  const std::string& id_server);

  [[nodiscard]] std::vector<std::string> get_id_servers_user_bound(
      const std::string& user_id,
      const std::string& medium,
      const std::string& address);

  // --- Статусы деактивации, блокировки, приостановки, гостя и одобрения ---

  [[nodiscard]] bool get_user_deactivated_status(const std::string& user_id);
  void set_user_deactivated_status(const std::string& user_id, bool deactivated);
  void set_user_deactivated_status_txn(LoggingTransaction& txn,
                                       const std::string& user_id,
                                       bool deactivated);

  [[nodiscard]] bool get_user_locked_status(const std::string& user_id);
  void set_user_locked_status(const std::string& user_id, bool locked);
  void set_user_locked_status_txn(LoggingTransaction& txn,
                                  const std::string& user_id,
                                  bool locked);

  [[nodiscard]] bool get_user_suspended_status(const std::string& user_id);
  void set_user_suspended_status(const std::string& user_id, bool suspended);
  void set_user_suspended_status_txn(LoggingTransaction& txn,
                                     const std::string& user_id,
                                     bool suspended);

  [[nodiscard]] bool is_guest(const std::string& user_id);
  [[nodiscard]] bool is_user_approved(const std::string& user_id);

  void update_user_approval_status(const pcp::types::UserID& user_id, bool approved);
  void update_user_approval_status(const std::string& user_id, bool approved);
  void update_user_approval_status_txn(LoggingTransaction& txn,
                                       const std::string& user_id,
                                       bool approved);

  // Псевдоним для пометки одобрения пользователя (MSC3866).
  void mark_user_approved(const std::string& user_id, bool approved = true) {
    update_user_approval_status(user_id, approved);
  }
  void mark_user_approved(const pcp::types::UserID& user_id, bool approved = true) {
    update_user_approval_status(user_id, approved);
  }

  // --- Сессии подтверждения 3PID ---

  [[nodiscard]] std::optional<ThreepidValidationSession>
  get_threepid_validation_session(
      const std::optional<std::string>& medium,
      const std::string& client_secret,
      const std::optional<std::string>& address = std::nullopt,
      const std::optional<std::string>& sid = std::nullopt,
      std::optional<bool> validated = true);

  void delete_threepid_session(const std::string& session_id);
  void cull_expired_threepid_validation_tokens();

  // --- Очередь деактивации пользователей ---

  [[nodiscard]] std::optional<std::string> get_user_pending_deactivation();
  void del_user_pending_deactivation(const std::string& user_id);
  void add_user_pending_deactivation(const std::string& user_id);

  // --- Валидация и использование токенов доступа ---

  [[nodiscard]] int64_t get_access_token_last_validated(int64_t token_id);
  void update_access_token_last_validated(int64_t token_id);
  void mark_access_token_as_used(int64_t token_id);

  // --- Регистрационные токены (CRUD) ---

  [[nodiscard]] bool registration_token_is_valid(const std::string& token);
  void set_registration_token_pending(const std::string& token);
  void use_registration_token(const std::string& token);

  [[nodiscard]] std::vector<RegistrationTokenInfo> get_registration_tokens(
      std::optional<bool> valid = std::nullopt);

  [[nodiscard]] std::optional<RegistrationTokenInfo> get_one_registration_token(
      const std::string& token);

  [[nodiscard]] std::string generate_registration_token(std::size_t length,
                                                        std::string_view chars);

  [[nodiscard]] bool create_registration_token(
      const std::string& token,
      std::optional<int64_t> uses_allowed,
      std::optional<int64_t> expiry_time);

  [[nodiscard]] std::optional<RegistrationTokenInfo> update_registration_token(
      const std::string& token,
      const std::map<std::string, std::optional<int64_t>>& updatevalues);

  [[nodiscard]] bool delete_registration_token(const std::string& token);

  // --- Refresh-токены и краткоживущие login-токены ---

  [[nodiscard]] std::optional<RefreshTokenLookupResult> lookup_refresh_token(
      const std::string& token);

  void replace_refresh_token(int64_t token_id, int64_t next_token_id);

  void add_login_token_to_user(
      const std::string& user_id,
      const std::string& token,
      int64_t expiry_ts,
      const std::optional<std::string>& auth_provider_id,
      const std::optional<std::string>& auth_provider_session_id);

  [[nodiscard]] LoginTokenLookupResult consume_login_token(const std::string& token);

  void invalidate_login_tokens_by_session_id(
      const std::string& auth_provider_id,
      const std::string& auth_provider_session_id);

  // --- Удаление токенов доступа и смена пароля ---

  [[nodiscard]] std::vector<DeletedAccessTokenInfo> user_delete_access_tokens(
      const std::string& user_id,
      std::optional<int64_t> except_token_id = std::nullopt,
      const std::optional<std::string>& device_id = std::nullopt);

  [[nodiscard]] std::vector<DeletedAccessTokenInfo>
  user_delete_access_tokens_for_devices(
      const std::string& user_id,
      const std::vector<std::string>& device_ids);

  void delete_access_token(const std::string& access_token);

  void user_set_password_hash(const std::string& user_id,
                              const std::optional<std::string>& password_hash);

 protected:
  // Внутренняя кэшируемая запись: UserInfo + исходная строковая колонка appservice_id
  // (для точного сопоставления с config.server.mau_appservice_trial_days).
  struct CachedUserRecord {
    pcp::types::UserInfo info;
    std::optional<std::string> appservice_id_str;

    [[nodiscard]] bool operator==(const CachedUserRecord&) const = default;
  };

  void init_registration_worker(LoggingDatabaseConnection* db_conn);
  void reg_register_caches();

  void reg_invalidate_cache_and_stream_txn(LoggingTransaction& txn,
                                           const std::string& cache_name,
                                           const CacheKey& keys);

  void reg_invalidate_cache_and_stream_bulk_txn(
      LoggingTransaction& txn,
      const std::string& cache_name,
      const std::vector<CacheKey>& keys_list);

  void reg_invalidate_cache_and_stream(const std::string& cache_name,
                                       const CacheKey& keys);

  [[nodiscard]] std::optional<CachedUserRecord> get_user_record_by_id(
      const std::string& user_id);

  [[nodiscard]] std::optional<TokenLookupResult> query_for_auth_txn(
      LoggingTransaction& txn,
      const std::string& token);

  [[nodiscard]] LoginTokenLookupResult consume_login_token_txn(
      LoggingTransaction& txn,
      const std::string& token,
      int64_t ts);

  // Виртуальные хуки статистики (по умолчанию выполняют SQL аналогично StatsStore).
  [[nodiscard]] virtual int64_t reg_get_max_stream_id_in_current_state_deltas_txn(
      LoggingTransaction& txn);

  virtual void reg_update_stats_delta_txn(
      LoggingTransaction& txn,
      int64_t ts,
      std::string_view stats_type,
      const std::string& stats_id,
      const std::map<std::string, int64_t>& fields,
      std::optional<int64_t> complete_with_stream_id = std::nullopt);

  BackgroundUpdater* reg_updates_ = nullptr;
  std::unique_ptr<util::SequenceGenerator> user_id_seq_;

  bool account_validity_enabled_ = false;
  std::optional<int64_t> account_validity_period_;
  std::optional<double> account_validity_startup_job_max_delta_;
  bool require_approval_ = false;

  std::shared_ptr<std::atomic<bool>> reg_alive_flag_;
  std::shared_ptr<pcp::util::DelayedCall> account_validity_startup_call_;
  std::shared_ptr<pcp::util::LoopingCall> cull_threepid_tokens_loop_;

  // Локальные LRU-кэши (зеркалят @cached методы RegistrationWorkerStore).
  pcp::util::caches::LruCache<std::string, std::optional<CachedUserRecord>>
      get_user_by_id_cache_;
  pcp::util::caches::LruCache<std::string, std::optional<TokenLookupResult>>
      get_user_by_access_token_cache_;
  pcp::util::caches::LruCache<std::string, std::optional<int64_t>>
      get_expiration_ts_for_user_cache_;
  pcp::util::caches::LruCache<std::string, bool> is_server_admin_cache_;
  pcp::util::caches::LruCache<std::string, bool> is_real_user_cache_;
  pcp::util::caches::LruCache<std::string, bool> is_support_user_cache_;
  pcp::util::caches::LruCache<std::pair<std::string, std::string>,
                              std::optional<std::string>>
      get_user_by_external_id_cache_;
  pcp::util::caches::LruCache<std::string, bool> get_user_deactivated_status_cache_;
  pcp::util::caches::LruCache<std::string, bool> get_user_locked_status_cache_;
  pcp::util::caches::LruCache<std::string, bool> get_user_suspended_status_cache_;
  pcp::util::caches::LruCache<int64_t, bool> mark_access_token_as_used_cache_;
  pcp::util::caches::LruCache<std::string, bool> is_guest_cache_;
  pcp::util::caches::LruCache<std::string, bool> is_user_approved_cache_;
};

// ============================================================================
// RegistrationBackgroundUpdateStore
// ============================================================================

class RegistrationBackgroundUpdateStore : public RegistrationWorkerStore {
 public:
  RegistrationBackgroundUpdateStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  RegistrationBackgroundUpdateStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~RegistrationBackgroundUpdateStore() override = default;

  // Регистрирует все фоновые обновления индексов и данных на указанном BackgroundUpdater.
  void register_background_updates(BackgroundUpdater& updater);

  // Обработчик фонового обновления `users_set_deactivated_flag`.
  [[nodiscard]] int64_t background_update_set_deactivated_flag(
      const pcp::Json& progress, int64_t batch_size);
};

// ============================================================================
// RegistrationStore
// ============================================================================

class RegistrationStore : public RegistrationBackgroundUpdateStore {
 public:
  RegistrationStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  RegistrationStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~RegistrationStore() override;

  [[nodiscard]] int64_t add_access_token_to_user(
      const std::string& user_id,
      const std::string& token,
      const std::optional<std::string>& device_id,
      std::optional<int64_t> valid_until_ms,
      const std::optional<std::string>& puppets_user_id = std::nullopt,
      std::optional<int64_t> refresh_token_id = std::nullopt);

  [[nodiscard]] int64_t add_refresh_token_to_user(
      const std::string& user_id,
      const std::string& token,
      const std::optional<std::string>& device_id,
      std::optional<int64_t> expiry_ts,
      std::optional<int64_t> ultimate_session_expiry_ts);

  void user_set_consent_version(const std::string& user_id,
                                const std::string& consent_version);

  // Псевдоним для set_user_consent_version.
  void set_user_consent_version(const std::string& user_id,
                                const std::string& consent_version) {
    user_set_consent_version(user_id, consent_version);
  }

  void user_set_consent_server_notice_sent(const std::string& user_id,
                                           const std::string& consent_version);

  [[nodiscard]] std::optional<std::string> validate_threepid_session(
      const std::string& session_id,
      const std::string& client_secret,
      const std::string& token,
      int64_t current_ts);

  void start_or_continue_validation_session(
      const std::string& medium,
      const std::string& address,
      const std::string& session_id,
      const std::string& client_secret,
      int64_t send_attempt,
      const std::optional<std::string>& next_link,
      const std::string& token,
      int64_t token_expires);

  void delete_expired_login_tokens();

 private:
  void init_registration_store(LoggingDatabaseConnection* db_conn);

  bool ignore_unknown_session_error_ = true;
  std::unique_ptr<util::IdGenerator> access_tokens_id_gen_;
  std::unique_ptr<util::IdGenerator> refresh_tokens_id_gen_;
  std::shared_ptr<pcp::util::LoopingCall> delete_expired_login_tokens_loop_;
};

}  // namespace pcp::storage::main
