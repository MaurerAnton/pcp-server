// Реализация хранилища регистрации пользователей, токенов, 3PID, SSO и account_validity.
// Перевод synapse/storage/databases/main/registration.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/storage/databases/main/registration.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/util/iterutils.hpp"
#include "pcp/util/stringutils.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <random>
#include <regex>

namespace pcp::storage::main {

namespace {

std::shared_ptr<pcp::logging::Logger> reg_logger() {
  return pcp::logging::get_logger("synapse.storage.databases.main.registration");
}

// Преобразует std::optional<T> в SqlValue (std::nullopt -> SQL_NULL).
template <typename T>
SqlValue opt_to_sql(const std::optional<T>& opt) {
  if (!opt.has_value()) {
    return SQL_NULL;
  }
  return SqlValue(*opt);
}

// Преобразует std::optional<std::string> appservice_id в std::optional<int64_t> для UserInfo.
std::optional<int64_t> parse_optional_int64(const std::optional<std::string>& raw) {
  if (!raw.has_value() || raw->empty()) {
    return std::nullopt;
  }
  int64_t parsed = 0;
  const char* begin = raw->data();
  const char* end = begin + raw->size();
  const auto [ptr, ec] = std::from_chars(begin, end, parsed);
  if (ec == std::errc{} && ptr == end) {
    return parsed;
  }
  return std::nullopt;
}

// Генерирует криптографически стойкую случайную строку заданной длины из алфавита chars.
std::string random_token_from_chars(std::size_t length, std::string_view chars) {
  if (chars.empty()) {
    throw std::invalid_argument("chars alphabet must not be empty");
  }
  std::string out;
  out.reserve(length);
  const std::size_t alphabet_size = chars.size();
  if (alphabet_size == 1) {
    out.assign(length, chars[0]);
    return out;
  }

  // Rejection sampling поверх CSPRNG для устранения modulo bias.
  const std::size_t limit =
      (std::size_t{256} / alphabet_size) * alphabet_size;
  while (out.size() < length) {
    const std::size_t need = length - out.size();
    const auto bytes = pcp::util::random_bytes(std::max<std::size_t>(need * 2, 16));
    for (uint8_t b : bytes) {
      if (alphabet_size <= 256) {
        if (static_cast<std::size_t>(b) < limit) {
          out.push_back(chars[static_cast<std::size_t>(b) % alphabet_size]);
          if (out.size() == length) {
            break;
          }
        }
      } else {
        // Запасной путь для алфавитов длиннее 256 байт (маловероятно).
        std::random_device rd;
        std::uniform_int_distribution<std::size_t> dist(0, alphabet_size - 1);
        out.push_back(chars[dist(rd)]);
        if (out.size() == length) {
          break;
        }
      }
    }
  }
  return out;
}

// Преобразует вектор строк в SqlParams.
SqlParams strings_to_sql_params(const std::vector<std::string>& items) {
  SqlParams params;
  params.reserve(items.size());
  for (const auto& s : items) {
    params.emplace_back(s);
  }
  return params;
}

// Безопасное извлечение строкового ключа из CacheKey.
std::optional<std::string> cache_key_str(const CacheKey& key, std::size_t idx) {
  if (idx >= key.size() || sql_is_null(key[idx])) {
    return std::nullopt;
  }
  return sql_as_str(key[idx]);
}

}  // namespace

// ============================================================================
// RegistrationTokenInfo::to_json
// ============================================================================

pcp::Json RegistrationTokenInfo::to_json() const {
  pcp::Json j = pcp::Json::object();
  j["token"] = token;
  if (uses_allowed.has_value()) {
    j["uses_allowed"] = *uses_allowed;
  } else {
    j["uses_allowed"] = nullptr;
  }
  j["pending"] = pending;
  j["completed"] = completed;
  if (expiry_time.has_value()) {
    j["expiry_time"] = *expiry_time;
  } else {
    j["expiry_time"] = nullptr;
  }
  return j;
}

// ============================================================================
// find_max_generated_user_id_localpart
// ============================================================================

int64_t find_max_generated_user_id_localpart(Cursor& cur) {
  // Ограничиваем диапазон ['@0', '@a'), чтобы не сканировать всю таблицу users.
  cur.execute("SELECT name FROM users WHERE '@0' <= name AND name < '@a'");

  static const std::regex kNumericUserRegex(R"(^@(\d+):)");
  int64_t max_found = 0;

  for (const auto& row : cur.fetchall()) {
    if (row.empty() || sql_is_null(row[0])) {
      continue;
    }
    const std::string user_id = sql_as_str(row[0]);
    std::smatch match;
    if (std::regex_search(user_id, match, kNumericUserRegex) && match.size() >= 2) {
      const std::string digits = match[1].str();
      int64_t parsed = 0;
      const auto [ptr, ec] =
          std::from_chars(digits.data(), digits.data() + digits.size(), parsed);
      if (ec == std::errc{} && ptr == digits.data() + digits.size()) {
        max_found = std::max(max_found, parsed);
      }
    }
  }
  return max_found;
}

// ============================================================================
// RegistrationWorkerStore — конструкторы, деструктор и инициализация
// ============================================================================

RegistrationWorkerStore::RegistrationWorkerStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      reg_updates_(updates),
      reg_alive_flag_(std::make_shared<std::atomic<bool>>(true)),
      get_user_by_id_cache_(10000, clock, server_name_, "get_user_by_id"),
      get_user_by_access_token_cache_(
          10000, clock, server_name_, "get_user_by_access_token"),
      get_expiration_ts_for_user_cache_(
          10000, clock, server_name_, "get_expiration_ts_for_user"),
      is_server_admin_cache_(100000, clock, server_name_, "is_server_admin"),
      is_real_user_cache_(10000, clock, server_name_, "is_real_user"),
      is_support_user_cache_(10000, clock, server_name_, "is_support_user"),
      get_user_by_external_id_cache_(
          10000, clock, server_name_, "get_user_by_external_id"),
      get_user_deactivated_status_cache_(
          10000, clock, server_name_, "get_user_deactivated_status"),
      get_user_locked_status_cache_(
          10000, clock, server_name_, "get_user_locked_status"),
      get_user_suspended_status_cache_(
          10000, clock, server_name_, "get_user_suspended_status"),
      mark_access_token_as_used_cache_(
          10000, clock, server_name_, "mark_access_token_as_used"),
      is_guest_cache_(10000, clock, server_name_, "is_guest"),
      is_user_approved_cache_(10000, clock, server_name_, "is_user_approved") {
  init_registration_worker(db_conn);
}

RegistrationWorkerStore::RegistrationWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : RegistrationWorkerStore(std::move(database),
                              nullptr,
                              clock,
                              config,
                              updates,
                              std::move(cache_invalidation_stream)) {}

RegistrationWorkerStore::~RegistrationWorkerStore() {
  if (reg_alive_flag_) {
    reg_alive_flag_->store(false, std::memory_order_release);
  }
  if (cull_threepid_tokens_loop_) {
    cull_threepid_tokens_loop_->stop();
  }
  if (account_validity_startup_call_ && account_validity_startup_call_->active()) {
    try {
      account_validity_startup_call_->cancel();
    } catch (...) {
    }
  }
}

void RegistrationWorkerStore::init_registration_worker(
    LoggingDatabaseConnection* db_conn) {
  reg_register_caches();

  // Инициализируем генератор числовых user_id без проверки согласованности,
  // т.к. find_max_generated_user_id_localpart может быть дорогим на больших таблицах.
  if (db_conn != nullptr) {
    user_id_seq_ = util::build_sequence_generator(
        *db_conn,
        database_engine(),
        &find_max_generated_user_id_localpart,
        "user_id_seq",
        std::nullopt,
        std::nullopt);
  } else {
    db_pool_->run_with_connection([&](LoggingDatabaseConnection& conn) {
      user_id_seq_ = util::build_sequence_generator(
          conn,
          database_engine(),
          &find_max_generated_user_id_localpart,
          "user_id_seq",
          std::nullopt,
          std::nullopt);
    });
  }

  const auto& hs_config = config();

  account_validity_enabled_ = hs_config.account_validity.account_validity_enabled;
  if (account_validity_enabled_) {
    account_validity_period_ = hs_config.account_validity.account_validity_period;
    account_validity_startup_job_max_delta_ =
        hs_config.account_validity.account_validity_startup_job_max_delta;

    if (hs_config.worker.run_background_tasks) {
      auto alive = reg_alive_flag_;
      account_validity_startup_call_ = clock_->call_later(0.0, [this, alive]() {
        if (!alive->load(std::memory_order_acquire)) {
          return;
        }
        this->set_expiration_date_when_missing();
      });
    }
  }

  // Если MSC3866 включён и требует одобрения новых учётных записей,
  // новые пользователи создаются с approved = false (если явно не передано approved = true).
  require_approval_ = hs_config.experimental.msc3866.enabled &&
                      hs_config.experimental.msc3866.require_approval_for_new_accounts;

  // Периодическая очистка просроченных токенов валидации 3PID (каждые 30 минут).
  if (hs_config.worker.run_background_tasks) {
    auto alive = reg_alive_flag_;
    cull_threepid_tokens_loop_ = clock_->looping_call(
        [this, alive]() {
          if (!alive->load(std::memory_order_acquire)) {
            return;
          }
          this->cull_expired_threepid_validation_tokens();
        },
        30.0 * 60.0);
  }
}

void RegistrationWorkerStore::reg_register_caches() {
  auto reg_str_cache = [this](const std::string& name, auto& cache) {
    register_cache(
        name,
        CacheInvalidator{
            .invalidate_local =
                [&cache](const CacheKey& key) {
                  if (auto s = cache_key_str(key, 0); s.has_value()) {
                    cache.invalidate(*s);
                  } else {
                    cache.invalidate_all();
                  }
                },
            .invalidate_all = [&cache]() { cache.invalidate_all(); },
        });
  };

  reg_str_cache("get_user_by_id", get_user_by_id_cache_);
  reg_str_cache("get_user_by_access_token", get_user_by_access_token_cache_);
  reg_str_cache("get_expiration_ts_for_user", get_expiration_ts_for_user_cache_);
  reg_str_cache("is_server_admin", is_server_admin_cache_);
  reg_str_cache("is_real_user", is_real_user_cache_);
  reg_str_cache("is_support_user", is_support_user_cache_);
  reg_str_cache("get_user_deactivated_status", get_user_deactivated_status_cache_);
  reg_str_cache("get_user_locked_status", get_user_locked_status_cache_);
  reg_str_cache("get_user_suspended_status", get_user_suspended_status_cache_);
  reg_str_cache("is_guest", is_guest_cache_);
  reg_str_cache("is_user_approved", is_user_approved_cache_);

  register_cache(
      "get_user_by_external_id",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                auto p = cache_key_str(key, 0);
                auto e = cache_key_str(key, 1);
                if (p.has_value() && e.has_value()) {
                  get_user_by_external_id_cache_.invalidate({*p, *e});
                } else {
                  get_user_by_external_id_cache_.invalidate_all();
                }
              },
          .invalidate_all =
              [this]() { get_user_by_external_id_cache_.invalidate_all(); },
      });

  register_cache(
      "mark_access_token_as_used",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty() && !sql_is_null(key[0])) {
                  mark_access_token_as_used_cache_.invalidate(sql_as_int(key[0]));
                } else {
                  mark_access_token_as_used_cache_.invalidate_all();
                }
              },
          .invalidate_all =
              [this]() { mark_access_token_as_used_cache_.invalidate_all(); },
      });
}

void RegistrationWorkerStore::reg_invalidate_cache_and_stream_txn(
    LoggingTransaction& txn,
    const std::string& cache_name,
    const CacheKey& keys) {
  txn.call_after([this, cache_name, keys]() {
    attempt_to_invalidate_cache(cache_name, keys);
    stream_cache_invalidation(cache_name, keys);
  });
}

void RegistrationWorkerStore::reg_invalidate_cache_and_stream_bulk_txn(
    LoggingTransaction& txn,
    const std::string& cache_name,
    const std::vector<CacheKey>& keys_list) {
  if (keys_list.empty()) {
    return;
  }
  txn.call_after([this, cache_name, keys_list]() {
    for (const auto& keys : keys_list) {
      attempt_to_invalidate_cache(cache_name, keys);
      stream_cache_invalidation(cache_name, keys);
    }
  });
}

void RegistrationWorkerStore::reg_invalidate_cache_and_stream(
    const std::string& cache_name,
    const CacheKey& keys) {
  attempt_to_invalidate_cache(cache_name, keys);
  stream_cache_invalidation(cache_name, keys);
}

// ============================================================================
// Регистрация и поиск пользователей
// ============================================================================

void RegistrationWorkerStore::register_user(
    const std::string& user_id,
    const std::optional<std::string>& password_hash,
    bool was_guest,
    bool make_guest,
    const std::optional<std::string>& appservice_id,
    const std::optional<std::string>& create_profile_with_displayname,
    bool admin,
    const std::optional<std::string>& user_type,
    bool shadow_banned,
    bool approved) {
  db_pool_->run_interaction("register_user", [&](LoggingTransaction& txn) {
    register_user_txn(txn,
                      user_id,
                      password_hash,
                      was_guest,
                      make_guest,
                      appservice_id,
                      create_profile_with_displayname,
                      admin,
                      user_type,
                      shadow_banned,
                      approved);
  });
}

void RegistrationWorkerStore::register_user_txn(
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
    bool approved) {
  const auto user_id_obj = pcp::types::UserID::from_string(user_id);
  const int64_t now = static_cast<int64_t>(clock_->time());
  const bool user_approved = approved || !require_approval_;

  try {
    if (was_guest) {
      // Убеждаемся, что обновляемый гостевой пользователь действительно существует.
      static_cast<void>(txn.simple_select_one_txn(
          "users",
          {{"name", user_id}, {"is_guest", int64_t{1}}},
          {"name"},
          /*allow_none=*/false));

      txn.simple_update_one_txn(
          "users",
          {{"name", user_id}, {"is_guest", int64_t{1}}},
          {
              {"password_hash", opt_to_sql(password_hash)},
              {"upgrade_ts", now},
              {"is_guest", int64_t{make_guest ? 1 : 0}},
              {"appservice_id", opt_to_sql(appservice_id)},
              {"admin", int64_t{admin ? 1 : 0}},
              {"user_type", opt_to_sql(user_type)},
              {"shadow_banned", shadow_banned},
              {"approved", user_approved},
          });
    } else {
      txn.simple_insert_txn(
          "users",
          {
              {"name", user_id},
              {"password_hash", opt_to_sql(password_hash)},
              {"creation_ts", now},
              {"is_guest", int64_t{make_guest ? 1 : 0}},
              {"appservice_id", opt_to_sql(appservice_id)},
              {"admin", int64_t{admin ? 1 : 0}},
              {"user_type", opt_to_sql(user_type)},
              {"shadow_banned", shadow_banned},
              {"approved", user_approved},
          });
    }
  } catch (const IntegrityError&) {
    throw pcp::api::StoreError(
        400, "User ID already taken.", pcp::api::Codes::USER_IN_USE);
  }

  if (account_validity_enabled_) {
    set_expiration_date_for_user_txn(txn, user_id);
  }

  if (create_profile_with_displayname.has_value() &&
      !create_profile_with_displayname->empty()) {
    // Таблица profiles хранит localpart в user_id и полный MXID в full_user_id.
    txn.execute(
        "INSERT INTO profiles(full_user_id, user_id, displayname) VALUES (?,?,?)",
        {user_id, user_id_obj.localpart, *create_profile_with_displayname});
  }

  if (config_ != nullptr && config_->stats.stats_enabled) {
    const int64_t current_token =
        reg_get_max_stream_id_in_current_state_deltas_txn(txn);
    reg_update_stats_delta_txn(txn, now, "user", user_id, {}, current_token);
  }

  reg_invalidate_cache_and_stream_txn(txn, "get_user_by_id", {user_id});
}

int64_t RegistrationWorkerStore::reg_get_max_stream_id_in_current_state_deltas_txn(
    LoggingTransaction& txn) {
  txn.execute("SELECT MAX(stream_id) FROM current_state_delta_stream");
  const auto row = txn.fetchone();
  if (!row.has_value() || row->empty() || sql_is_null((*row)[0])) {
    return 0;
  }
  return sql_as_int((*row)[0]);
}

void RegistrationWorkerStore::reg_update_stats_delta_txn(
    LoggingTransaction& txn,
    int64_t ts,
    std::string_view stats_type,
    const std::string& stats_id,
    const std::map<std::string, int64_t>& fields,
    std::optional<int64_t> complete_with_stream_id) {
  // Реализация по умолчанию для статистики пользователя (перевод stats.py:_update_stats_delta_txn).
  if (stats_type != "user") {
    return;
  }

  SqlKeyValues values;
  SqlKeyValues insertion_values;
  if (complete_with_stream_id.has_value()) {
    values["completed_delta_stream_id"] = *complete_with_stream_id;
  }
  const auto it = fields.find("joined_rooms");
  const int64_t joined_rooms = (it != fields.end()) ? it->second : 0;
  insertion_values["joined_rooms"] = joined_rooms;
  if (it != fields.end()) {
    values["joined_rooms"] = joined_rooms;
  }

  static_cast<void>(ts);
  txn.simple_upsert_txn(
      "user_stats_current",
      {{"user_id", stats_id}},
      values,
      insertion_values);
}

std::optional<RegistrationWorkerStore::CachedUserRecord>
RegistrationWorkerStore::get_user_record_by_id(const std::string& user_id) {
  if (auto cached = get_user_by_id_cache_.get(user_id); cached.has_value()) {
    return *cached;
  }

  auto result = db_pool_->run_interaction(
      "get_user_by_id",
      [&](LoggingTransaction& txn) -> std::optional<CachedUserRecord> {
        txn.execute(
            "SELECT"
            " name, is_guest, admin, consent_version, consent_ts,"
            " consent_server_notice_sent, appservice_id, creation_ts, user_type,"
            " deactivated, COALESCE(shadow_banned, FALSE) AS shadow_banned,"
            " COALESCE(approved, TRUE) AS approved,"
            " COALESCE(locked, FALSE) AS locked,"
            " suspended"
            " FROM users"
            " WHERE name = ?",
            {user_id});

        const auto row = txn.fetchone();
        if (!row.has_value()) {
          return std::nullopt;
        }

        const std::string name = sql_as_str((*row)[0]);
        const bool is_guest = sql_as_bool((*row)[1]);
        const bool is_admin = sql_as_bool((*row)[2]);
        const auto consent_version = sql_as_opt_str((*row)[3]);
        const auto consent_ts = sql_as_opt_int((*row)[4]);
        const auto consent_server_notice_sent = sql_as_opt_str((*row)[5]);
        const auto appservice_id_str = sql_as_opt_str((*row)[6]);
        const int64_t creation_ts = sql_as_int((*row)[7]);
        const auto user_type = sql_as_opt_str((*row)[8]);
        const bool is_deactivated = sql_as_bool((*row)[9]);
        const bool is_shadow_banned = sql_as_bool((*row)[10]);
        const bool approved = sql_as_bool((*row)[11], true);
        const bool locked = sql_as_bool((*row)[12]);
        const bool suspended = sql_as_bool((*row)[13]);

        pcp::types::UserInfo info;
        info.user_id = pcp::types::UserID::from_string(name);
        info.appservice_id = parse_optional_int64(appservice_id_str);
        info.consent_server_notice_sent = consent_server_notice_sent;
        info.consent_version = consent_version;
        info.consent_ts = consent_ts;
        info.user_type = user_type;
        info.creation_ts = creation_ts;
        info.is_admin = is_admin;
        info.is_deactivated = is_deactivated;
        info.is_guest = is_guest;
        info.is_shadow_banned = is_shadow_banned;
        info.approved = approved;
        info.locked = locked;
        info.suspended = suspended;

        return CachedUserRecord{
            .info = std::move(info),
            .appservice_id_str = appservice_id_str,
        };
      });

  get_user_by_id_cache_.set(user_id, result);
  return result;
}

std::optional<pcp::types::UserInfo> RegistrationWorkerStore::get_user_by_id(
    const std::string& user_id) {
  auto rec = get_user_record_by_id(user_id);
  if (!rec.has_value()) {
    return std::nullopt;
  }
  return rec->info;
}

bool RegistrationWorkerStore::is_trial_user(const std::string& user_id) {
  const auto rec = get_user_record_by_id(user_id);
  if (!rec.has_value()) {
    return false;
  }

  const int64_t now = clock_->time_msec();
  const auto& server_cfg = config().server;
  int64_t days = server_cfg.mau_trial_days;
  if (rec->appservice_id_str.has_value()) {
    const auto it =
        server_cfg.mau_appservice_trial_days.find(*rec->appservice_id_str);
    if (it != server_cfg.mau_appservice_trial_days.end()) {
      days = it->second;
    }
  }
  const int64_t trial_duration_ms = days * 24LL * 60LL * 60LL * 1000LL;
  return (now - rec->info.creation_ts * 1000LL) < trial_duration_ms;
}

std::optional<TokenLookupResult> RegistrationWorkerStore::get_user_by_access_token(
    const std::string& token) {
  if (auto cached = get_user_by_access_token_cache_.get(token); cached.has_value()) {
    return *cached;
  }

  auto result = db_pool_->run_interaction(
      "get_user_by_access_token",
      [&](LoggingTransaction& txn) { return query_for_auth_txn(txn, token); });

  get_user_by_access_token_cache_.set(token, result);
  return result;
}

std::optional<TokenLookupResult> RegistrationWorkerStore::query_for_auth_txn(
    LoggingTransaction& txn,
    const std::string& token) {
  static constexpr std::string_view kSql =
      "SELECT users.name AS user_id,"
      " users.is_guest,"
      " users.shadow_banned,"
      " access_tokens.id AS token_id,"
      " access_tokens.device_id,"
      " access_tokens.valid_until_ms,"
      " access_tokens.user_id AS token_owner,"
      " access_tokens.used AS token_used"
      " FROM users"
      " INNER JOIN access_tokens"
      "   ON users.name = COALESCE(puppets_user_id, access_tokens.user_id)"
      " WHERE token = ?";

  txn.execute(kSql, {token});
  const auto row = txn.fetchone();
  if (!row.has_value()) {
    return std::nullopt;
  }

  return TokenLookupResult(
      sql_as_str((*row)[0]),
      sql_as_int((*row)[3]),
      sql_as_bool((*row)[1]),
      sql_as_bool((*row)[2]),
      sql_as_opt_str((*row)[4]),
      sql_as_opt_int((*row)[5]),
      sql_as_opt_str((*row)[6]),
      sql_as_bool((*row)[7]));
}

// ============================================================================
// Срок действия учётных записей (account_validity)
// ============================================================================

std::optional<int64_t> RegistrationWorkerStore::get_expiration_ts_for_user(
    const std::string& user_id) {
  if (auto cached = get_expiration_ts_for_user_cache_.get(user_id);
      cached.has_value()) {
    return *cached;
  }

  const auto val = db_pool_->simple_select_one_onecol(
      "account_validity",
      {{"user_id", user_id}},
      "expiration_ts_ms",
      /*allow_none=*/true,
      "get_expiration_ts_for_user");

  std::optional<int64_t> result;
  if (val.has_value() && !sql_is_null(*val)) {
    result = sql_as_int(*val);
  }
  get_expiration_ts_for_user_cache_.set(user_id, result);
  return result;
}

bool RegistrationWorkerStore::is_account_expired(const std::string& user_id,
                                                 int64_t current_ts) {
  const auto expiration_ts = get_expiration_ts_for_user(user_id);
  return expiration_ts.has_value() && current_ts >= *expiration_ts;
}

void RegistrationWorkerStore::set_account_validity_for_user(
    const std::string& user_id,
    int64_t expiration_ts,
    bool email_sent,
    const std::optional<std::string>& renewal_token,
    std::optional<int64_t> token_used_ts) {
  db_pool_->run_interaction(
      "set_account_validity_for_user", [&](LoggingTransaction& txn) {
        txn.simple_update_txn(
            "account_validity",
            {{"user_id", user_id}},
            {
                {"expiration_ts_ms", expiration_ts},
                {"email_sent", email_sent},
                {"renewal_token", opt_to_sql(renewal_token)},
                {"token_used_ts_ms", opt_to_sql(token_used_ts)},
            });
        reg_invalidate_cache_and_stream_txn(
            txn, "get_expiration_ts_for_user", {user_id});
      });
}

void RegistrationWorkerStore::set_renewal_token_for_user(
    const std::string& user_id,
    const std::string& renewal_token) {
  db_pool_->simple_update_one(
      "account_validity",
      {{"user_id", user_id}},
      {{"renewal_token", renewal_token}, {"token_used_ts_ms", SQL_NULL}},
      "set_renewal_token_for_user");
}

std::tuple<std::string, int64_t, std::optional<int64_t>>
RegistrationWorkerStore::get_user_from_renewal_token(
    const std::string& renewal_token) {
  const auto row = db_pool_->simple_select_one(
      "account_validity",
      {{"renewal_token", renewal_token}},
      {"user_id", "expiration_ts_ms", "token_used_ts_ms"},
      /*allow_none=*/false,
      "get_user_from_renewal_token");
  return {
      sql_as_str((*row)[0]),
      sql_as_int((*row)[1]),
      sql_as_opt_int((*row)[2]),
  };
}

std::optional<std::string> RegistrationWorkerStore::get_renewal_token_for_user(
    const std::string& user_id) {
  const auto val = db_pool_->simple_select_one_onecol(
      "account_validity",
      {{"user_id", user_id}},
      "renewal_token",
      /*allow_none=*/false,
      "get_renewal_token_for_user");
  if (!val.has_value()) {
    return std::nullopt;
  }
  return sql_as_opt_str(*val);
}

std::vector<std::pair<std::string, int64_t>>
RegistrationWorkerStore::get_users_expiring_soon() {
  const int64_t now_ms = clock_->time_msec();
  const int64_t renew_at =
      config().account_validity.account_validity_renew_at.value_or(0);

  return db_pool_->run_interaction(
      "get_users_expiring_soon",
      [&](LoggingTransaction& txn) {
        txn.execute(
            "SELECT user_id, expiration_ts_ms FROM account_validity"
            " WHERE email_sent = FALSE AND (expiration_ts_ms - ?) <= ?",
            {now_ms, renew_at});
        std::vector<std::pair<std::string, int64_t>> out;
        for (const auto& row : txn.fetchall()) {
          out.emplace_back(sql_as_str(row[0]), sql_as_int(row[1]));
        }
        return out;
      });
}

void RegistrationWorkerStore::set_renewal_mail_status(const std::string& user_id,
                                                      bool email_sent) {
  db_pool_->simple_update_one(
      "account_validity",
      {{"user_id", user_id}},
      {{"email_sent", email_sent}},
      "set_renewal_mail_status");
}

void RegistrationWorkerStore::delete_account_validity_for_user(
    const std::string& user_id) {
  db_pool_->simple_delete_one(
      "account_validity",
      {{"user_id", user_id}},
      "delete_account_validity_for_user");
}

void RegistrationWorkerStore::set_expiration_date_when_missing() {
  pcp::metrics::run_as_background_process(
      "account_validity_set_expiration_dates", server_name_, [this]() {
        db_pool_->run_interaction(
            "get_users_with_no_expiration_date", [&](LoggingTransaction& txn) {
              txn.execute(
                  "SELECT users.name FROM users"
                  " LEFT JOIN account_validity"
                  "   ON (users.name = account_validity.user_id)"
                  " WHERE account_validity.user_id IS NULL"
                  "   AND users.deactivated = 0");
              for (const auto& row : txn.fetchall()) {
                set_expiration_date_for_user_txn(
                    txn, sql_as_str(row[0]), /*use_delta=*/true);
              }
            });
      });
}

void RegistrationWorkerStore::set_expiration_date_for_user_txn(
    LoggingTransaction& txn,
    const std::string& user_id,
    bool use_delta) {
  if (!account_validity_period_.has_value()) {
    throw std::logic_error("account_validity_period is not configured");
  }
  const int64_t now_ms = clock_->time_msec();
  int64_t expiration_ts = now_ms + *account_validity_period_;

  if (use_delta) {
    if (!account_validity_startup_job_max_delta_.has_value()) {
      throw std::logic_error(
          "account_validity_startup_job_max_delta is not configured");
    }
    const int64_t low = static_cast<int64_t>(
        static_cast<double>(expiration_ts) - *account_validity_startup_job_max_delta_);
    if (low < expiration_ts) {
      std::random_device rd;
      std::mt19937_64 gen(rd());
      std::uniform_int_distribution<int64_t> dist(low, expiration_ts - 1);
      expiration_ts = dist(gen);
    }
  }

  txn.simple_upsert_txn(
      "account_validity",
      {{"user_id", user_id}},
      {{"expiration_ts_ms", expiration_ts}, {"email_sent", false}});
}

// ============================================================================
// Роли, shadow-ban, типы пользователей
// ============================================================================

bool RegistrationWorkerStore::is_server_admin(const std::string& user) {
  if (auto cached = is_server_admin_cache_.get(user); cached.has_value()) {
    return *cached;
  }

  const auto res = db_pool_->simple_select_one_onecol(
      "users",
      {{"name", user}},
      "admin",
      /*allow_none=*/true,
      "is_server_admin");

  const bool result = res.has_value() && sql_as_bool(*res);
  is_server_admin_cache_.set(user, result);
  return result;
}

void RegistrationWorkerStore::set_server_admin(const pcp::types::UserID& user,
                                               bool admin) {
  set_server_admin(user.to_string(), admin);
}

void RegistrationWorkerStore::set_server_admin(const std::string& user_id,
                                               bool admin) {
  db_pool_->run_interaction("set_server_admin", [&](LoggingTransaction& txn) {
    txn.simple_update_one_txn(
        "users", {{"name", user_id}}, {{"admin", int64_t{admin ? 1 : 0}}});
    reg_invalidate_cache_and_stream_txn(txn, "get_user_by_id", {user_id});
    reg_invalidate_cache_and_stream_txn(txn, "is_server_admin", {user_id});
  });
}

void RegistrationWorkerStore::set_shadow_banned(const pcp::types::UserID& user,
                                                bool shadow_banned) {
  set_shadow_banned(user.to_string(), shadow_banned);
}

void RegistrationWorkerStore::set_shadow_banned(const std::string& user_id,
                                                bool shadow_banned) {
  db_pool_->run_interaction("set_shadow_banned", [&](LoggingTransaction& txn) {
    txn.simple_update_one_txn(
        "users", {{"name", user_id}}, {{"shadow_banned", shadow_banned}});
    // Для немедленного применения инвалидируем кэш всех токенов доступа пользователя.
    const auto rows = txn.simple_select_list_txn(
        "access_tokens", {{"user_id", user_id}}, {"token"});
    std::vector<CacheKey> token_keys;
    token_keys.reserve(rows.size());
    for (const auto& row : rows) {
      token_keys.push_back({row[0]});
    }
    reg_invalidate_cache_and_stream_bulk_txn(
        txn, "get_user_by_access_token", token_keys);
    reg_invalidate_cache_and_stream_txn(txn, "get_user_by_id", {user_id});
  });
}

void RegistrationWorkerStore::set_user_type(
    const pcp::types::UserID& user,
    const std::optional<std::string>& user_type) {
  set_user_type(user.to_string(), user_type);
}

void RegistrationWorkerStore::set_user_type(
    const std::string& user_id,
    const std::optional<std::string>& user_type) {
  db_pool_->run_interaction("set_user_type", [&](LoggingTransaction& txn) {
    txn.simple_update_one_txn(
        "users", {{"name", user_id}}, {{"user_type", opt_to_sql(user_type)}});
    reg_invalidate_cache_and_stream_txn(txn, "get_user_by_id", {user_id});
  });
}

bool RegistrationWorkerStore::is_real_user(const std::string& user_id) {
  if (auto cached = is_real_user_cache_.get(user_id); cached.has_value()) {
    return *cached;
  }

  const bool result = db_pool_->run_interaction(
      "is_real_user",
      [&](LoggingTransaction& txn) { return is_real_user_txn(txn, user_id); });
  is_real_user_cache_.set(user_id, result);
  return result;
}

bool RegistrationWorkerStore::is_support_user(const std::string& user_id) {
  if (auto cached = is_support_user_cache_.get(user_id); cached.has_value()) {
    return *cached;
  }

  const bool result = db_pool_->run_interaction(
      "is_support_user",
      [&](LoggingTransaction& txn) { return is_support_user_txn(txn, user_id); });
  is_support_user_cache_.set(user_id, result);
  return result;
}

bool RegistrationWorkerStore::is_real_user_txn(LoggingTransaction& txn,
                                               const std::string& user_id) {
  const auto res = txn.simple_select_one_onecol_txn(
      "users", {{"name", user_id}}, "user_type", /*allow_none=*/true);
  if (!res.has_value() || sql_is_null(*res)) {
    return true;
  }
  const std::string ut = sql_as_str(*res);
  return ut != pcp::api::UserTypes::BOT && ut != pcp::api::UserTypes::SUPPORT;
}

bool RegistrationWorkerStore::is_support_user_txn(LoggingTransaction& txn,
                                                  const std::string& user_id) {
  const auto res = txn.simple_select_one_onecol_txn(
      "users", {{"name", user_id}}, "user_type", /*allow_none=*/true);
  if (!res.has_value() || sql_is_null(*res)) {
    return false;
  }
  return sql_as_str(*res) == pcp::api::UserTypes::SUPPORT;
}

std::unordered_map<std::string, std::optional<std::string>>
RegistrationWorkerStore::get_users_by_id_case_insensitive(
    const std::string& user_id) {
  return db_pool_->run_interaction(
      "get_users_by_id_case_insensitive", [&](LoggingTransaction& txn) {
        txn.execute(
            "SELECT name, password_hash FROM users WHERE lower(name) = lower(?)",
            {user_id});
        std::unordered_map<std::string, std::optional<std::string>> result;
        for (const auto& row : txn.fetchall()) {
          result.emplace(sql_as_str(row[0]), sql_as_opt_str(row[1]));
        }
        return result;
      });
}

// ============================================================================
// Внешние идентификаторы SSO (user_external_ids)
// ============================================================================

void RegistrationWorkerStore::record_user_external_id(
    const std::string& auth_provider,
    const std::string& external_id,
    const std::string& user_id) {
  try {
    db_pool_->run_interaction(
        "record_user_external_id", [&](LoggingTransaction& txn) {
          record_user_external_id_txn(txn, auth_provider, external_id, user_id);
        });
  } catch (const IntegrityError&) {
    throw ExternalIDReuseException();
  }
}

void RegistrationWorkerStore::record_user_external_id_txn(
    LoggingTransaction& txn,
    const std::string& auth_provider,
    const std::string& external_id,
    const std::string& user_id) {
  reg_invalidate_cache_and_stream_txn(
      txn, "get_user_by_external_id", {auth_provider, external_id});

  const bool was_inserted = txn.simple_upsert_txn(
      "user_external_ids",
      {{"auth_provider", auth_provider}, {"external_id", external_id}},
      {},
      {{"user_id", user_id}});

  if (!was_inserted) {
    const auto existing_val = txn.simple_select_one_onecol_txn(
        "user_external_ids",
        {{"auth_provider", auth_provider}, {"user_id", user_id}},
        "external_id",
        /*allow_none=*/true);
    const std::optional<std::string> existing_id =
        existing_val.has_value() ? sql_as_opt_str(*existing_val) : std::nullopt;
    if (!existing_id.has_value() || *existing_id != external_id) {
      throw ExternalIDReuseException(
          "'" + user_id + "' has external id '" +
          existing_id.value_or("<none>") + "' for " + auth_provider +
          " but trying to add '" + external_id + "'");
    }
  }
}

void RegistrationWorkerStore::remove_user_external_id(
    const std::string& auth_provider,
    const std::string& external_id,
    const std::string& user_id) {
  db_pool_->simple_delete(
      "user_external_ids",
      {
          {"auth_provider", auth_provider},
          {"external_id", external_id},
          {"user_id", user_id},
      },
      "remove_user_external_id");
  reg_invalidate_cache_and_stream(
      "get_user_by_external_id", {auth_provider, external_id});
}

void RegistrationWorkerStore::replace_user_external_id(
    const std::vector<std::pair<std::string, std::string>>& record_external_ids,
    const std::string& user_id) {
  try {
    db_pool_->run_interaction(
        "replace_user_external_id", [&](LoggingTransaction& txn) {
          txn.simple_delete_txn("user_external_ids", {{"user_id", user_id}});
          for (const auto& [auth_provider, external_id] : record_external_ids) {
            reg_invalidate_cache_and_stream_txn(
                txn, "get_user_by_external_id", {auth_provider, external_id});
            record_user_external_id_txn(txn, auth_provider, external_id, user_id);
          }
        });
  } catch (const IntegrityError&) {
    throw ExternalIDReuseException();
  }
}

std::optional<std::string> RegistrationWorkerStore::get_user_by_external_id(
    const std::string& auth_provider,
    const std::string& external_id) {
  const std::pair<std::string, std::string> cache_key{auth_provider, external_id};
  if (auto cached = get_user_by_external_id_cache_.get(cache_key);
      cached.has_value()) {
    return *cached;
  }

  const auto val = db_pool_->simple_select_one_onecol(
      "user_external_ids",
      {{"auth_provider", auth_provider}, {"external_id", external_id}},
      "user_id",
      /*allow_none=*/true,
      "get_user_by_external_id");

  std::optional<std::string> result;
  if (val.has_value()) {
    result = sql_as_opt_str(*val);
  }
  get_user_by_external_id_cache_.set(cache_key, result);
  return result;
}

std::vector<std::pair<std::string, std::string>>
RegistrationWorkerStore::get_external_ids_by_user(const std::string& mxid) {
  const auto rows = db_pool_->simple_select_list(
      "user_external_ids",
      {{"user_id", mxid}},
      {"auth_provider", "external_id"},
      "get_external_ids_by_user");
  std::vector<std::pair<std::string, std::string>> out;
  out.reserve(rows.size());
  for (const auto& row : rows) {
    out.emplace_back(sql_as_str(row[0]), sql_as_str(row[1]));
  }
  return out;
}

// ============================================================================
// Статистика пользователей и генерация гостевых ID
// ============================================================================

int64_t RegistrationWorkerStore::count_all_users() {
  return db_pool_->run_interaction("count_users", [](LoggingTransaction& txn) {
    txn.execute("SELECT COUNT(*) FROM users");
    const auto row = txn.fetchone();
    return (row.has_value() && !row->empty()) ? sql_as_int((*row)[0]) : int64_t{0};
  });
}

std::unordered_map<std::string, int64_t>
RegistrationWorkerStore::count_daily_user_type() {
  return db_pool_->run_interaction(
      "count_daily_user_type", [&](LoggingTransaction& txn) {
        const int64_t yesterday = static_cast<int64_t>(clock_->time()) - (60 * 60 * 24);
        static constexpr std::string_view kSql =
            "SELECT user_type, COUNT(*) AS count FROM ("
            "  SELECT"
            "  CASE"
            "    WHEN is_guest = 0 AND appservice_id IS NULL THEN 'native'"
            "    WHEN is_guest = 1 AND appservice_id IS NULL THEN 'guest'"
            "    WHEN is_guest = 0 AND appservice_id IS NOT NULL THEN 'bridged'"
            "  END AS user_type"
            "  FROM users"
            "  WHERE creation_ts > ?"
            ") AS t GROUP BY user_type";

        std::unordered_map<std::string, int64_t> results{
            {"native", 0}, {"guest", 0}, {"bridged", 0}};
        txn.execute(kSql, {yesterday});
        for (const auto& row : txn.fetchall()) {
          if (!sql_is_null(row[0])) {
            results[sql_as_str(row[0])] = sql_as_int(row[1]);
          }
        }
        return results;
      });
}

int64_t RegistrationWorkerStore::count_nonbridged_users() {
  return db_pool_->run_interaction("count_users", [](LoggingTransaction& txn) {
    txn.execute("SELECT COUNT(*) FROM users WHERE appservice_id IS NULL");
    const auto row = txn.fetchone();
    return (row.has_value() && !row->empty()) ? sql_as_int((*row)[0]) : int64_t{0};
  });
}

int64_t RegistrationWorkerStore::count_real_users() {
  return db_pool_->run_interaction(
      "count_real_users", [](LoggingTransaction& txn) {
        txn.execute(
            "SELECT COUNT(*) FROM users"
            " WHERE user_type IS NULL OR user_type NOT IN (?, ?)",
            {std::string(pcp::api::UserTypes::BOT),
             std::string(pcp::api::UserTypes::SUPPORT)});
        const auto row = txn.fetchone();
        return (row.has_value() && !row->empty()) ? sql_as_int((*row)[0]) : int64_t{0};
      });
}

std::vector<std::pair<std::string, int64_t>>
RegistrationWorkerStore::get_user_count_by_service() {
  return db_pool_->run_interaction(
      "get_user_count_by_service", [](LoggingTransaction& txn) {
        static constexpr std::string_view kSql =
            "SELECT COALESCE(NULLIF(appservice_id, ''), 'native') AS app_service,"
            " COUNT(*) AS count"
            " FROM users"
            " WHERE deactivated = 0"
            " GROUP BY COALESCE(NULLIF(appservice_id, ''), 'native')";
        txn.execute(kSql);
        std::vector<std::pair<std::string, int64_t>> out;
        for (const auto& row : txn.fetchall()) {
          out.emplace_back(sql_as_str(row[0]), sql_as_int(row[1]));
        }
        return out;
      });
}

std::string RegistrationWorkerStore::generate_user_id() {
  const int64_t next_id = db_pool_->run_interaction(
      "generate_user_id",
      [&](LoggingTransaction& txn) { return user_id_seq_->get_next_id_txn(txn); });
  return std::to_string(next_id);
}

// ============================================================================
// Сторонние идентификаторы (3PID)
// ============================================================================

std::optional<std::string> RegistrationWorkerStore::get_user_id_by_threepid(
    const std::string& medium, const std::string& address) {
  return db_pool_->run_interaction(
      "get_user_id_by_threepid", [&](LoggingTransaction& txn) {
        return get_user_id_by_threepid_txn(txn, medium, address);
      });
}

std::optional<std::string> RegistrationWorkerStore::get_user_id_by_threepid_txn(
    LoggingTransaction& txn,
    const std::string& medium,
    const std::string& address) {
  const auto val = txn.simple_select_one_onecol_txn(
      "user_threepids",
      {{"medium", medium}, {"address", address}},
      "user_id",
      /*allow_none=*/true);
  if (!val.has_value()) {
    return std::nullopt;
  }
  return sql_as_opt_str(*val);
}

void RegistrationWorkerStore::user_add_threepid(const std::string& user_id,
                                                const std::string& medium,
                                                const std::string& address,
                                                int64_t validated_at,
                                                int64_t added_at) {
  db_pool_->simple_upsert(
      "user_threepids",
      {{"medium", medium}, {"address", address}},
      {
          {"user_id", user_id},
          {"validated_at", validated_at},
          {"added_at", added_at},
      });
}

std::vector<ThreepidResult> RegistrationWorkerStore::user_get_threepids(
    const std::string& user_id) {
  const auto rows = db_pool_->simple_select_list(
      "user_threepids",
      {{"user_id", user_id}},
      {"medium", "address", "validated_at", "added_at"},
      "user_get_threepids");
  std::vector<ThreepidResult> out;
  out.reserve(rows.size());
  for (const auto& r : rows) {
    out.push_back(ThreepidResult{
        .medium = sql_as_str(r[0]),
        .address = sql_as_str(r[1]),
        .validated_at = sql_as_int(r[2]),
        .added_at = sql_as_int(r[3]),
    });
  }
  return out;
}

void RegistrationWorkerStore::user_delete_threepid(const std::string& user_id,
                                                   const std::string& medium,
                                                   const std::string& address) {
  db_pool_->simple_delete(
      "user_threepids",
      {{"user_id", user_id}, {"medium", medium}, {"address", address}},
      "user_delete_threepid");
}

void RegistrationWorkerStore::add_user_bound_threepid(
    const std::string& user_id,
    const std::string& medium,
    const std::string& address,
    const std::string& id_server) {
  db_pool_->simple_upsert(
      "user_threepid_id_server",
      {
          {"user_id", user_id},
          {"medium", medium},
          {"address", address},
          {"id_server", id_server},
      },
      {},
      {},
      "",
      "add_user_bound_threepid");
}

std::vector<std::pair<std::string, std::string>>
RegistrationWorkerStore::user_get_bound_threepids(const std::string& user_id) {
  const auto rows = db_pool_->simple_select_list(
      "user_threepid_id_server",
      {{"user_id", user_id}},
      {"medium", "address"},
      "user_get_bound_threepids");
  std::vector<std::pair<std::string, std::string>> out;
  out.reserve(rows.size());
  for (const auto& row : rows) {
    out.emplace_back(sql_as_str(row[0]), sql_as_str(row[1]));
  }
  return out;
}

void RegistrationWorkerStore::remove_user_bound_threepid(
    const std::string& user_id,
    const std::string& medium,
    const std::string& address,
    const std::string& id_server) {
  db_pool_->simple_delete(
      "user_threepid_id_server",
      {
          {"user_id", user_id},
          {"medium", medium},
          {"address", address},
          {"id_server", id_server},
      },
      "remove_user_bound_threepid");
}

std::vector<std::string> RegistrationWorkerStore::get_id_servers_user_bound(
    const std::string& user_id,
    const std::string& medium,
    const std::string& address) {
  const auto vals = db_pool_->simple_select_onecol(
      "user_threepid_id_server",
      {{"user_id", user_id}, {"medium", medium}, {"address", address}},
      "id_server",
      "get_id_servers_user_bound");
  std::vector<std::string> out;
  out.reserve(vals.size());
  for (const auto& v : vals) {
    out.push_back(sql_as_str(v));
  }
  return out;
}

// ============================================================================
// Статусы деактивации, блокировки, приостановки, гостя и одобрения
// ============================================================================

bool RegistrationWorkerStore::get_user_deactivated_status(
    const std::string& user_id) {
  if (auto cached = get_user_deactivated_status_cache_.get(user_id);
      cached.has_value()) {
    return *cached;
  }

  const auto res = db_pool_->simple_select_one_onecol(
      "users",
      {{"name", user_id}},
      "deactivated",
      /*allow_none=*/false,
      "get_user_deactivated_status");

  const bool result = res.has_value() && sql_as_int(*res) == 1;
  get_user_deactivated_status_cache_.set(user_id, result);
  return result;
}

void RegistrationWorkerStore::set_user_deactivated_status(
    const std::string& user_id, bool deactivated) {
  db_pool_->run_interaction(
      "set_user_deactivated_status", [&](LoggingTransaction& txn) {
        set_user_deactivated_status_txn(txn, user_id, deactivated);
      });
}

void RegistrationWorkerStore::set_user_deactivated_status_txn(
    LoggingTransaction& txn,
    const std::string& user_id,
    bool deactivated) {
  txn.simple_update_one_txn(
      "users",
      {{"name", user_id}},
      {{"deactivated", int64_t{deactivated ? 1 : 0}}});
  reg_invalidate_cache_and_stream_txn(txn, "get_user_deactivated_status", {user_id});
  reg_invalidate_cache_and_stream_txn(txn, "get_user_by_id", {user_id});
  reg_invalidate_cache_and_stream_txn(txn, "is_guest", {user_id});
}

bool RegistrationWorkerStore::get_user_locked_status(const std::string& user_id) {
  if (auto cached = get_user_locked_status_cache_.get(user_id);
      cached.has_value()) {
    return *cached;
  }

  const auto res = db_pool_->simple_select_one_onecol(
      "users",
      {{"name", user_id}},
      "locked",
      /*allow_none=*/false,
      "get_user_locked_status");

  const bool result = res.has_value() && sql_as_bool(*res);
  get_user_locked_status_cache_.set(user_id, result);
  return result;
}

void RegistrationWorkerStore::set_user_locked_status(const std::string& user_id,
                                                     bool locked) {
  db_pool_->run_interaction(
      "set_user_locked_status", [&](LoggingTransaction& txn) {
        set_user_locked_status_txn(txn, user_id, locked);
      });
}

void RegistrationWorkerStore::set_user_locked_status_txn(LoggingTransaction& txn,
                                                         const std::string& user_id,
                                                         bool locked) {
  txn.simple_update_one_txn("users", {{"name", user_id}}, {{"locked", locked}});
  reg_invalidate_cache_and_stream_txn(txn, "get_user_locked_status", {user_id});
  reg_invalidate_cache_and_stream_txn(txn, "get_user_by_id", {user_id});
}

bool RegistrationWorkerStore::get_user_suspended_status(
    const std::string& user_id) {
  if (auto cached = get_user_suspended_status_cache_.get(user_id);
      cached.has_value()) {
    return *cached;
  }

  const auto res = db_pool_->simple_select_one_onecol(
      "users",
      {{"name", user_id}},
      "suspended",
      /*allow_none=*/true,
      "get_user_suspended");

  const bool result = res.has_value() && sql_as_bool(*res);
  get_user_suspended_status_cache_.set(user_id, result);
  return result;
}

void RegistrationWorkerStore::set_user_suspended_status(const std::string& user_id,
                                                        bool suspended) {
  db_pool_->run_interaction(
      "set_user_suspended_status", [&](LoggingTransaction& txn) {
        set_user_suspended_status_txn(txn, user_id, suspended);
      });
}

void RegistrationWorkerStore::set_user_suspended_status_txn(
    LoggingTransaction& txn,
    const std::string& user_id,
    bool suspended) {
  txn.simple_update_one_txn(
      "users", {{"name", user_id}}, {{"suspended", suspended}});
  reg_invalidate_cache_and_stream_txn(txn, "get_user_suspended_status", {user_id});
  reg_invalidate_cache_and_stream_txn(txn, "get_user_by_id", {user_id});
}

bool RegistrationWorkerStore::is_guest(const std::string& user_id) {
  if (auto cached = is_guest_cache_.get(user_id); cached.has_value()) {
    return *cached;
  }

  const auto res = db_pool_->simple_select_one_onecol(
      "users",
      {{"name", user_id}},
      "is_guest",
      /*allow_none=*/true,
      "is_guest");

  const bool result = res.has_value() && sql_as_bool(*res);
  is_guest_cache_.set(user_id, result);
  return result;
}

bool RegistrationWorkerStore::is_user_approved(const std::string& user_id) {
  if (auto cached = is_user_approved_cache_.get(user_id); cached.has_value()) {
    return *cached;
  }

  const bool result = db_pool_->run_interaction(
      "is_user_pending_approval", [&](LoggingTransaction& txn) {
        txn.execute(
            "SELECT COALESCE(approved, TRUE) AS approved FROM users WHERE name = ?",
            {user_id});
        const auto row = txn.fetchone();
        if (!row.has_value()) {
          throw pcp::api::StoreError(
              404, "User not found", pcp::api::Codes::NOT_FOUND);
        }
        return sql_as_bool((*row)[0], true);
      });

  is_user_approved_cache_.set(user_id, result);
  return result;
}

void RegistrationWorkerStore::update_user_approval_status(
    const pcp::types::UserID& user_id, bool approved) {
  update_user_approval_status(user_id.to_string(), approved);
}

void RegistrationWorkerStore::update_user_approval_status(
    const std::string& user_id, bool approved) {
  db_pool_->run_interaction(
      "update_user_approval_status", [&](LoggingTransaction& txn) {
        update_user_approval_status_txn(txn, user_id, approved);
      });
}

void RegistrationWorkerStore::update_user_approval_status_txn(
    LoggingTransaction& txn,
    const std::string& user_id,
    bool approved) {
  txn.simple_update_one_txn(
      "users", {{"name", user_id}}, {{"approved", approved}});
  reg_invalidate_cache_and_stream_txn(txn, "get_user_by_id", {user_id});
  reg_invalidate_cache_and_stream_txn(txn, "is_user_approved", {user_id});
}

// ============================================================================
// Сессии подтверждения 3PID
// ============================================================================

std::optional<ThreepidValidationSession>
RegistrationWorkerStore::get_threepid_validation_session(
    const std::optional<std::string>& medium,
    const std::string& client_secret,
    const std::optional<std::string>& address,
    const std::optional<std::string>& sid,
    std::optional<bool> validated) {
  if (client_secret.empty()) {
    throw pcp::api::SynapseError(
        400, "Missing parameter: client_secret", pcp::api::Codes::MISSING_PARAM);
  }

  const bool has_address = address.has_value() && !address->empty();
  const bool has_sid = sid.has_value() && !sid->empty();
  if (!has_address && !has_sid) {
    throw std::invalid_argument(
        "get_threepid_validation_session requires either address or sid");
  }

  std::vector<std::string> clauses;
  SqlParams params;
  clauses.emplace_back("client_secret = ?");
  params.emplace_back(client_secret);

  if (medium.has_value() && !medium->empty()) {
    clauses.emplace_back("medium = ?");
    params.emplace_back(*medium);
  }
  if (has_address) {
    clauses.emplace_back("address = ?");
    params.emplace_back(*address);
  }
  if (has_sid) {
    clauses.emplace_back("session_id = ?");
    params.emplace_back(*sid);
  }

  std::string sql =
      "SELECT address, session_id, medium, client_secret,"
      " last_send_attempt, validated_at"
      " FROM threepid_validation_session WHERE ";
  for (std::size_t i = 0; i < clauses.size(); ++i) {
    if (i > 0) {
      sql += " AND ";
    }
    sql += clauses[i];
  }
  if (validated.has_value()) {
    sql += *validated ? " AND validated_at IS NOT NULL" : " AND validated_at IS NULL";
  }
  sql += " LIMIT 1";

  return db_pool_->run_interaction(
      "get_threepid_validation_session",
      [&](LoggingTransaction& txn) -> std::optional<ThreepidValidationSession> {
        txn.execute(sql, params);
        const auto row = txn.fetchone();
        if (!row.has_value()) {
          return std::nullopt;
        }
        return ThreepidValidationSession{
            .address = sql_as_str((*row)[0]),
            .medium = sql_as_str((*row)[2]),
            .client_secret = sql_as_str((*row)[3]),
            .session_id = sql_as_str((*row)[1]),
            .last_send_attempt = sql_as_int((*row)[4]),
            .validated_at = sql_as_opt_int((*row)[5]),
        };
      });
}

void RegistrationWorkerStore::delete_threepid_session(
    const std::string& session_id) {
  db_pool_->run_interaction(
      "delete_threepid_session", [&](LoggingTransaction& txn) {
        txn.simple_delete_txn(
            "threepid_validation_token", {{"session_id", session_id}});
        txn.simple_delete_txn(
            "threepid_validation_session", {{"session_id", session_id}});
      });
}

void RegistrationWorkerStore::cull_expired_threepid_validation_tokens() {
  pcp::metrics::run_as_background_process(
      "cull_expired_threepid_validation_tokens", server_name_, [this]() {
        const int64_t ts = clock_->time_msec();
        db_pool_->run_interaction(
            "cull_expired_threepid_validation_tokens",
            [ts](LoggingTransaction& txn) {
              txn.execute(
                  "DELETE FROM threepid_validation_token WHERE expires < ?", {ts});
            });
      });
}

// ============================================================================
// Очередь деактивации и валидация токенов доступа
// ============================================================================

std::optional<std::string>
RegistrationWorkerStore::get_user_pending_deactivation() {
  const auto val = db_pool_->simple_select_one_onecol(
      "users_pending_deactivation",
      {},
      "user_id",
      /*allow_none=*/true,
      "get_users_pending_deactivation");
  if (!val.has_value()) {
    return std::nullopt;
  }
  return sql_as_opt_str(*val);
}

void RegistrationWorkerStore::del_user_pending_deactivation(
    const std::string& user_id) {
  // Используем simple_delete (а не simple_delete_one), т.к. таблица может содержать дубликаты.
  db_pool_->simple_delete(
      "users_pending_deactivation",
      {{"user_id", user_id}},
      "del_user_pending_deactivation");
}

void RegistrationWorkerStore::add_user_pending_deactivation(
    const std::string& user_id) {
  db_pool_->simple_insert(
      "users_pending_deactivation",
      {{"user_id", user_id}},
      "add_user_pending_deactivation");
}

int64_t RegistrationWorkerStore::get_access_token_last_validated(int64_t token_id) {
  const auto val = db_pool_->simple_select_one_onecol(
      "access_tokens",
      {{"id", token_id}},
      "last_validated",
      /*allow_none=*/false,
      "get_access_token_last_validated");
  if (!val.has_value() || sql_is_null(*val)) {
    return 0;
  }
  return sql_as_int(*val);
}

void RegistrationWorkerStore::update_access_token_last_validated(int64_t token_id) {
  const int64_t now = clock_->time_msec();
  db_pool_->simple_update_one(
      "access_tokens",
      {{"id", token_id}},
      {{"last_validated", now}},
      "update_access_token_last_validated");
}

void RegistrationWorkerStore::mark_access_token_as_used(int64_t token_id) {
  if (auto cached = mark_access_token_as_used_cache_.get(token_id);
      cached.has_value() && *cached) {
    return;
  }

  db_pool_->simple_update_one(
      "access_tokens",
      {{"id", token_id}},
      {{"used", true}},
      "mark_access_token_as_used");
  mark_access_token_as_used_cache_.set(token_id, true);
}

// ============================================================================
// Регистрационные токены (CRUD)
// ============================================================================

bool RegistrationWorkerStore::registration_token_is_valid(const std::string& token) {
  const auto res = db_pool_->simple_select_one(
      "registration_tokens",
      {{"token", token}},
      {"uses_allowed", "pending", "completed", "expiry_time"},
      /*allow_none=*/true,
      "registration_token_is_valid");
  if (!res.has_value()) {
    return false;
  }

  const auto uses_allowed = sql_as_opt_int((*res)[0]);
  const int64_t pending = sql_as_int((*res)[1]);
  const int64_t completed = sql_as_int((*res)[2]);
  const auto expiry_time = sql_as_opt_int((*res)[3]);

  const int64_t now = clock_->time_msec();
  if (expiry_time.has_value() && *expiry_time > 0 && *expiry_time < now) {
    return false;
  }
  if (uses_allowed.has_value() && pending + completed >= *uses_allowed) {
    return false;
  }
  return true;
}

void RegistrationWorkerStore::set_registration_token_pending(
    const std::string& token) {
  db_pool_->run_interaction(
      "set_registration_token_pending", [&](LoggingTransaction& txn) {
        const auto pending_val = txn.simple_select_one_onecol_txn(
            "registration_tokens", {{"token", token}}, "pending");
        const int64_t pending = pending_val.has_value() ? sql_as_int(*pending_val) : 0;
        txn.simple_update_one_txn(
            "registration_tokens",
            {{"token", token}},
            {{"pending", pending + 1}});
      });
}

void RegistrationWorkerStore::use_registration_token(const std::string& token) {
  db_pool_->run_interaction(
      "use_registration_token", [&](LoggingTransaction& txn) {
        const auto row = txn.simple_select_one_txn(
            "registration_tokens",
            {{"token", token}},
            {"pending", "completed"});
        const int64_t pending = sql_as_int((*row)[0]);
        const int64_t completed = sql_as_int((*row)[1]);
        txn.simple_update_one_txn(
            "registration_tokens",
            {{"token", token}},
            {{"completed", completed + 1}, {"pending", pending - 1}});
      });
}

std::vector<RegistrationTokenInfo>
RegistrationWorkerStore::get_registration_tokens(std::optional<bool> valid) {
  const int64_t now = clock_->time_msec();
  return db_pool_->run_interaction(
      "select_registration_tokens", [&](LoggingTransaction& txn) {
        if (!valid.has_value()) {
          txn.execute(
              "SELECT token, uses_allowed, pending, completed, expiry_time"
              " FROM registration_tokens");
        } else if (*valid) {
          txn.execute(
              "SELECT token, uses_allowed, pending, completed, expiry_time"
              " FROM registration_tokens"
              " WHERE (uses_allowed > pending + completed OR uses_allowed IS NULL)"
              "   AND (expiry_time > ? OR expiry_time IS NULL)",
              {now});
        } else {
          txn.execute(
              "SELECT token, uses_allowed, pending, completed, expiry_time"
              " FROM registration_tokens"
              " WHERE uses_allowed <= pending + completed OR expiry_time <= ?",
              {now});
        }

        std::vector<RegistrationTokenInfo> out;
        for (const auto& row : txn.fetchall()) {
          out.push_back(RegistrationTokenInfo{
              .token = sql_as_str(row[0]),
              .uses_allowed = sql_as_opt_int(row[1]),
              .pending = sql_as_int(row[2]),
              .completed = sql_as_int(row[3]),
              .expiry_time = sql_as_opt_int(row[4]),
          });
        }
        return out;
      });
}

std::optional<RegistrationTokenInfo>
RegistrationWorkerStore::get_one_registration_token(const std::string& token) {
  const auto row = db_pool_->simple_select_one(
      "registration_tokens",
      {{"token", token}},
      {"token", "uses_allowed", "pending", "completed", "expiry_time"},
      /*allow_none=*/true,
      "get_one_registration_token");
  if (!row.has_value()) {
    return std::nullopt;
  }
  return RegistrationTokenInfo{
      .token = sql_as_str((*row)[0]),
      .uses_allowed = sql_as_opt_int((*row)[1]),
      .pending = sql_as_int((*row)[2]),
      .completed = sql_as_int((*row)[3]),
      .expiry_time = sql_as_opt_int((*row)[4]),
  };
}

std::string RegistrationWorkerStore::generate_registration_token(
    std::size_t length, std::string_view chars) {
  for (int attempt = 0; attempt < 3; ++attempt) {
    const std::string token = random_token_from_chars(length, chars);
    const auto existing = db_pool_->simple_select_one_onecol(
        "registration_tokens",
        {{"token", token}},
        "token",
        /*allow_none=*/true,
        "check_if_registration_token_exists");
    if (!existing.has_value()) {
      return token;
    }
  }

  throw pcp::api::SynapseError(
      500,
      "Unable to generate a unique registration token. Try again with a greater length",
      pcp::api::Codes::UNKNOWN);
}

bool RegistrationWorkerStore::create_registration_token(
    const std::string& token,
    std::optional<int64_t> uses_allowed,
    std::optional<int64_t> expiry_time) {
  return db_pool_->run_interaction(
      "create_registration_token", [&](LoggingTransaction& txn) {
        const auto row = txn.simple_select_one_txn(
            "registration_tokens",
            {{"token", token}},
            {"token"},
            /*allow_none=*/true);
        if (row.has_value()) {
          return false;
        }
        txn.simple_insert_txn(
            "registration_tokens",
            {
                {"token", token},
                {"uses_allowed", opt_to_sql(uses_allowed)},
                {"pending", int64_t{0}},
                {"completed", int64_t{0}},
                {"expiry_time", opt_to_sql(expiry_time)},
            });
        return true;
      });
}

std::optional<RegistrationTokenInfo>
RegistrationWorkerStore::update_registration_token(
    const std::string& token,
    const std::map<std::string, std::optional<int64_t>>& updatevalues) {
  SqlKeyValues sql_updates;
  for (const auto& [col, val] : updatevalues) {
    sql_updates.emplace(col, opt_to_sql(val));
  }

  return db_pool_->run_interaction(
      "update_registration_token",
      [&](LoggingTransaction& txn) -> std::optional<RegistrationTokenInfo> {
        try {
          txn.simple_update_one_txn(
              "registration_tokens", {{"token", token}}, sql_updates);
        } catch (const pcp::api::StoreError&) {
          return std::nullopt;
        }

        const auto row = txn.simple_select_one_txn(
            "registration_tokens",
            {{"token", token}},
            {"token", "uses_allowed", "pending", "completed", "expiry_time"},
            /*allow_none=*/true);
        if (!row.has_value()) {
          return std::nullopt;
        }
        return RegistrationTokenInfo{
            .token = sql_as_str((*row)[0]),
            .uses_allowed = sql_as_opt_int((*row)[1]),
            .pending = sql_as_int((*row)[2]),
            .completed = sql_as_int((*row)[3]),
            .expiry_time = sql_as_opt_int((*row)[4]),
        };
      });
}

bool RegistrationWorkerStore::delete_registration_token(const std::string& token) {
  try {
    db_pool_->simple_delete_one(
        "registration_tokens",
        {{"token", token}},
        "delete_registration_token");
  } catch (const pcp::api::StoreError&) {
    return false;
  }
  return true;
}

// ============================================================================
// Refresh-токены и краткоживущие login-токены
// ============================================================================

std::optional<RefreshTokenLookupResult>
RegistrationWorkerStore::lookup_refresh_token(const std::string& token) {
  return db_pool_->run_interaction(
      "lookup_refresh_token",
      [&](LoggingTransaction& txn) -> std::optional<RefreshTokenLookupResult> {
        static constexpr std::string_view kSql =
            "SELECT"
            "  rt.id token_id,"
            "  rt.user_id,"
            "  rt.device_id,"
            "  rt.next_token_id,"
            "  (nrt.next_token_id IS NOT NULL) AS has_next_refresh_token_been_refreshed,"
            "  at.used AS has_next_access_token_been_used,"
            "  rt.expiry_ts,"
            "  rt.ultimate_session_expiry_ts"
            " FROM refresh_tokens rt"
            " LEFT JOIN refresh_tokens nrt ON rt.next_token_id = nrt.id"
            " LEFT JOIN access_tokens at ON at.refresh_token_id = nrt.id"
            " WHERE rt.token = ?";
        txn.execute(kSql, {token});
        const auto row = txn.fetchone();
        if (!row.has_value()) {
          return std::nullopt;
        }

        return RefreshTokenLookupResult{
            .user_id = sql_as_str((*row)[1]),
            .device_id = sql_as_str((*row)[2]),
            .token_id = sql_as_int((*row)[0]),
            .next_token_id = sql_as_opt_int((*row)[3]),
            .has_next_refresh_token_been_refreshed = sql_as_bool((*row)[4]),
            .has_next_access_token_been_used = sql_as_bool((*row)[5]),
            .expiry_ts = sql_as_opt_int((*row)[6]),
            .ultimate_session_expiry_ts = sql_as_opt_int((*row)[7]),
        };
      });
}

void RegistrationWorkerStore::replace_refresh_token(int64_t token_id,
                                                    int64_t next_token_id) {
  db_pool_->run_interaction(
      "replace_refresh_token", [&](LoggingTransaction& txn) {
        const auto old_next_val = txn.simple_select_one_onecol_txn(
            "refresh_tokens",
            {{"id", token_id}},
            "next_token_id",
            /*allow_none=*/true);
        const std::optional<int64_t> old_next_token_id =
            old_next_val.has_value() ? sql_as_opt_int(*old_next_val) : std::nullopt;

        txn.simple_update_one_txn(
            "refresh_tokens",
            {{"id", token_id}},
            {{"next_token_id", next_token_id}});

        // Удаляем прежний "следующий" токен, если он существовал (каскадно удаляет access_token).
        if (old_next_token_id.has_value()) {
          txn.simple_delete_one_txn(
              "refresh_tokens", {{"id", *old_next_token_id}});
        }

        // Оставляем в БД только 2 последних refresh-токена: удаляем предшественника.
        txn.simple_delete_txn("refresh_tokens", {{"next_token_id", token_id}});
      });
}

void RegistrationWorkerStore::add_login_token_to_user(
    const std::string& user_id,
    const std::string& token,
    int64_t expiry_ts,
    const std::optional<std::string>& auth_provider_id,
    const std::optional<std::string>& auth_provider_session_id) {
  db_pool_->simple_insert(
      "login_tokens",
      {
          {"token", token},
          {"user_id", user_id},
          {"expiry_ts", expiry_ts},
          {"auth_provider_id", opt_to_sql(auth_provider_id)},
          {"auth_provider_session_id", opt_to_sql(auth_provider_session_id)},
      },
      "add_login_token_to_user");
}

LoginTokenLookupResult RegistrationWorkerStore::consume_login_token_txn(
    LoggingTransaction& txn,
    const std::string& token,
    int64_t ts) {
  const auto values = txn.simple_select_one_txn(
      "login_tokens",
      {{"token", token}},
      {
          "user_id",
          "expiry_ts",
          "used_ts",
          "auth_provider_id",
          "auth_provider_session_id",
      },
      /*allow_none=*/true);

  if (!values.has_value()) {
    throw pcp::api::NotFoundError();
  }

  txn.simple_update_one_txn(
      "login_tokens", {{"token", token}}, {{"used_ts", ts}});

  const std::string user_id = sql_as_str((*values)[0]);
  const int64_t expiry_ts = sql_as_int((*values)[1]);
  const auto used_ts = sql_as_opt_int((*values)[2]);
  const auto auth_provider_id = sql_as_opt_str((*values)[3]);
  const auto auth_provider_session_id = sql_as_opt_str((*values)[4]);

  if (used_ts.has_value()) {
    throw LoginTokenReused();
  }
  if (ts > expiry_ts) {
    throw LoginTokenExpired();
  }

  return LoginTokenLookupResult{
      .user_id = user_id,
      .auth_provider_id = auth_provider_id,
      .auth_provider_session_id = auth_provider_session_id,
  };
}

LoginTokenLookupResult RegistrationWorkerStore::consume_login_token(
    const std::string& token) {
  const int64_t ts = clock_->time_msec();
  return db_pool_->run_interaction(
      "consume_login_token",
      [&](LoggingTransaction& txn) { return consume_login_token_txn(txn, token, ts); });
}

void RegistrationWorkerStore::invalidate_login_tokens_by_session_id(
    const std::string& auth_provider_id,
    const std::string& auth_provider_session_id) {
  db_pool_->simple_update(
      "login_tokens",
      {
          {"auth_provider_id", auth_provider_id},
          {"auth_provider_session_id", auth_provider_session_id},
      },
      {{"used_ts", clock_->time_msec()}},
      "invalidate_login_tokens_by_session_id");
}

// ============================================================================
// Удаление токенов доступа и изменение хэша пароля
// ============================================================================

std::vector<DeletedAccessTokenInfo>
RegistrationWorkerStore::user_delete_access_tokens(
    const std::string& user_id,
    std::optional<int64_t> except_token_id,
    const std::optional<std::string>& device_id) {
  return db_pool_->run_interaction(
      "user_delete_access_tokens", [&](LoggingTransaction& txn) {
        std::string where_clause = "user_id = ?";
        SqlParams values;
        values.emplace_back(user_id);

        if (device_id.has_value()) {
          where_clause += " AND device_id = ?";
          values.emplace_back(*device_id);
        }

        const std::string refresh_where_clause = where_clause;
        const SqlParams refresh_values = values;

        if (except_token_id.has_value() && *except_token_id != 0) {
          where_clause += " AND id != ?";
          values.emplace_back(*except_token_id);
        }

        txn.execute(
            "SELECT token, id, device_id FROM access_tokens WHERE " + where_clause,
            values);

        std::vector<DeletedAccessTokenInfo> tokens_and_devices;
        std::vector<CacheKey> token_keys;
        for (const auto& r : txn.fetchall()) {
          const std::string tok = sql_as_str(r[0]);
          const int64_t tok_id = sql_as_int(r[1]);
          const auto dev_id = sql_as_opt_str(r[2]);
          tokens_and_devices.emplace_back(tok, tok_id, dev_id);
          token_keys.push_back({tok});
        }

        reg_invalidate_cache_and_stream_bulk_txn(
            txn, "get_user_by_access_token", token_keys);

        txn.execute("DELETE FROM access_tokens WHERE " + where_clause, values);
        txn.execute("DELETE FROM refresh_tokens WHERE " + refresh_where_clause,
                    refresh_values);

        return tokens_and_devices;
      });
}

std::vector<DeletedAccessTokenInfo>
RegistrationWorkerStore::user_delete_access_tokens_for_devices(
    const std::string& user_id,
    const std::vector<std::string>& device_ids) {
  std::vector<DeletedAccessTokenInfo> results;
  for (const auto& batch_device_ids : pcp::util::batch_iter(device_ids, 1000)) {
    auto batch_res = db_pool_->run_interaction(
        "user_delete_access_tokens_for_devices",
        [&](LoggingTransaction& txn) {
          auto [clause, args] =
              txn.make_in_list_sql_clause("device_id", batch_device_ids);
          args.emplace_back(user_id);

          std::vector<SqlRow> rows;
          if (txn.database_engine().supports_returning()) {
            txn.execute(
                "DELETE FROM access_tokens WHERE " + clause +
                    " AND user_id = ? RETURNING token, id, device_id",
                args);
            rows = txn.fetchall();
          } else {
            txn.execute(
                "SELECT token, id, device_id FROM access_tokens WHERE " + clause +
                    " AND user_id = ?",
                args);
            rows = txn.fetchall();
            txn.execute(
                "DELETE FROM access_tokens WHERE " + clause + " AND user_id = ?",
                args);
          }

          std::vector<DeletedAccessTokenInfo> tokens_and_devices;
          std::vector<CacheKey> token_keys;
          tokens_and_devices.reserve(rows.size());
          token_keys.reserve(rows.size());
          for (const auto& r : rows) {
            const std::string tok = sql_as_str(r[0]);
            tokens_and_devices.emplace_back(
                tok, sql_as_int(r[1]), sql_as_opt_str(r[2]));
            token_keys.push_back({tok});
          }

          reg_invalidate_cache_and_stream_bulk_txn(
              txn, "get_user_by_access_token", token_keys);

          // Удаляем access_tokens до refresh_tokens, чтобы успеть собрать удалённые
          // токены для инвалидации кэша до срабатывания каскадного удаления.
          txn.simple_delete_many_txn(
              "refresh_tokens",
              "device_id",
              strings_to_sql_params(batch_device_ids),
              {{"user_id", user_id}});

          return tokens_and_devices;
        });

    results.insert(results.end(),
                   std::make_move_iterator(batch_res.begin()),
                   std::make_move_iterator(batch_res.end()));
  }
  return results;
}

void RegistrationWorkerStore::delete_access_token(
    const std::string& access_token) {
  db_pool_->run_interaction("delete_access_token", [&](LoggingTransaction& txn) {
    txn.simple_delete_one_txn("access_tokens", {{"token", access_token}});
    reg_invalidate_cache_and_stream_txn(
        txn, "get_user_by_access_token", {access_token});
  });
}

void RegistrationWorkerStore::user_set_password_hash(
    const std::string& user_id,
    const std::optional<std::string>& password_hash) {
  db_pool_->run_interaction(
      "user_set_password_hash", [&](LoggingTransaction& txn) {
        txn.simple_update_one_txn(
            "users",
            {{"name", user_id}},
            {{"password_hash", opt_to_sql(password_hash)}});
        reg_invalidate_cache_and_stream_txn(txn, "get_user_by_id", {user_id});
      });
}

// ============================================================================
// RegistrationBackgroundUpdateStore
// ============================================================================

RegistrationBackgroundUpdateStore::RegistrationBackgroundUpdateStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database,
                   db_conn,
                   clock,
                   config,
                   cache_invalidation_stream),
      RegistrationWorkerStore(std::move(database),
                              db_conn,
                              clock,
                              config,
                              updates,
                              std::move(cache_invalidation_stream)) {
  if (reg_updates_ != nullptr) {
    register_background_updates(*reg_updates_);
  }
}

RegistrationBackgroundUpdateStore::RegistrationBackgroundUpdateStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : RegistrationBackgroundUpdateStore(std::move(database),
                                        nullptr,
                                        clock,
                                        config,
                                        updates,
                                        std::move(cache_invalidation_stream)) {}

void RegistrationBackgroundUpdateStore::register_background_updates(
    BackgroundUpdater& updater) {
  reg_updates_ = &updater;

  updater.register_background_index_update(
      "access_tokens_device_index",
      "access_tokens_device_id",
      "access_tokens",
      {"user_id", "device_id"});

  updater.register_background_index_update(
      "users_creation_ts",
      "users_creation_ts",
      "users",
      {"creation_ts"});

  updater.register_background_index_update(
      "users_lower_name",
      "users_lower_name",
      "users",
      {"lower(name)"});

  updater.register_background_update_handler(
      "users_set_deactivated_flag",
      [this](const pcp::Json& progress, int64_t batch_size) {
        return this->background_update_set_deactivated_flag(progress, batch_size);
      });

  updater.register_background_index_update(
      "user_external_ids_user_id_idx",
      "user_external_ids_user_id_idx",
      "user_external_ids",
      {"user_id"},
      std::nullopt,
      /*unique=*/false);

  updater.register_background_index_update(
      "access_tokens_refresh_token_id_idx",
      "access_tokens_refresh_token_id_idx",
      "access_tokens",
      {"refresh_token_id"});
}

int64_t RegistrationBackgroundUpdateStore::background_update_set_deactivated_flag(
    const pcp::Json& progress, int64_t batch_size) {
  std::string last_user;
  if (progress.is_object() && progress.contains("user_id") &&
      progress["user_id"].is_string()) {
    last_user = progress["user_id"].get<std::string>();
  }

  auto [end, nb_processed] = db_pool_->run_interaction(
      "users_set_deactivated_flag",
      [&](LoggingTransaction& txn) -> std::pair<bool, int64_t> {
        static constexpr std::string_view kSql =
            "SELECT"
            "  users.name,"
            "  COUNT(access_tokens.token) AS count_tokens,"
            "  COUNT(user_threepids.address) AS count_threepids"
            " FROM users"
            " LEFT JOIN access_tokens ON (access_tokens.user_id = users.name)"
            " LEFT JOIN user_threepids ON (user_threepids.user_id = users.name)"
            " WHERE (users.password_hash IS NULL OR users.password_hash = '')"
            "   AND (users.appservice_id IS NULL OR users.appservice_id = '')"
            "   AND users.is_guest = 0"
            "   AND users.name > ?"
            " GROUP BY users.name"
            " ORDER BY users.name ASC"
            " LIMIT ?";

        txn.execute(kSql, {last_user, batch_size});
        const auto rows = txn.fetchall();
        if (rows.empty()) {
          return {true, 0};
        }

        int64_t rows_processed_nb = 0;
        for (const auto& row : rows) {
          const std::string name = sql_as_str(row[0]);
          const int64_t count_tokens = sql_as_int(row[1]);
          const int64_t count_threepids = sql_as_int(row[2]);
          if (count_tokens == 0 && count_threepids == 0) {
            set_user_deactivated_status_txn(txn, name, true);
            ++rows_processed_nb;
          }
        }

        reg_logger()->infof(
            "Marked %lld rows as deactivated",
            static_cast<long long>(rows_processed_nb));

        const std::string last_name = sql_as_str(rows.back()[0]);
        if (reg_updates_ != nullptr) {
          reg_updates_->background_update_progress_txn(
              txn, "users_set_deactivated_flag", pcp::Json{{"user_id", last_name}});
        }

        const int64_t row_count = static_cast<int64_t>(rows.size());
        return {batch_size > row_count, row_count};
      });

  if (end && reg_updates_ != nullptr) {
    reg_updates_->end_background_update("users_set_deactivated_flag");
  }
  return nb_processed;
}

// ============================================================================
// RegistrationStore
// ============================================================================

RegistrationStore::RegistrationStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database,
                   db_conn,
                   clock,
                   config,
                   cache_invalidation_stream),
      RegistrationBackgroundUpdateStore(std::move(database),
                                        db_conn,
                                        clock,
                                        config,
                                        updates,
                                        std::move(cache_invalidation_stream)) {
  init_registration_store(db_conn);
}

RegistrationStore::RegistrationStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : RegistrationStore(std::move(database),
                        nullptr,
                        clock,
                        config,
                        updates,
                        std::move(cache_invalidation_stream)) {}

RegistrationStore::~RegistrationStore() {
  if (reg_alive_flag_) {
    reg_alive_flag_->store(false, std::memory_order_release);
  }
  if (delete_expired_login_tokens_loop_) {
    delete_expired_login_tokens_loop_->stop();
  }
}

void RegistrationStore::init_registration_store(
    LoggingDatabaseConnection* db_conn) {
  const auto& hs_config = config();
  ignore_unknown_session_error_ =
      hs_config.server.request_token_inhibit_3pid_errors;

  if (db_conn != nullptr) {
    access_tokens_id_gen_ =
        std::make_unique<util::IdGenerator>(*db_conn, "access_tokens", "id");
    refresh_tokens_id_gen_ =
        std::make_unique<util::IdGenerator>(*db_conn, "refresh_tokens", "id");
  } else {
    access_tokens_id_gen_ =
        std::make_unique<util::IdGenerator>(db_pool_.get(), "access_tokens", "id");
    refresh_tokens_id_gen_ =
        std::make_unique<util::IdGenerator>(db_pool_.get(), "refresh_tokens", "id");
  }

  // Фоновая задача удаления истёкших login_tokens (каждые 30 минут).
  if (hs_config.worker.run_background_tasks) {
    auto alive = reg_alive_flag_;
    delete_expired_login_tokens_loop_ = clock_->looping_call(
        [this, alive]() {
          if (!alive->load(std::memory_order_acquire)) {
            return;
          }
          this->delete_expired_login_tokens();
        },
        30.0 * 60.0);
  }
}

int64_t RegistrationStore::add_access_token_to_user(
    const std::string& user_id,
    const std::string& token,
    const std::optional<std::string>& device_id,
    std::optional<int64_t> valid_until_ms,
    const std::optional<std::string>& puppets_user_id,
    std::optional<int64_t> refresh_token_id) {
  const int64_t next_id = access_tokens_id_gen_->get_next();
  const int64_t now = clock_->time_msec();

  db_pool_->simple_insert(
      "access_tokens",
      {
          {"id", next_id},
          {"user_id", user_id},
          {"token", token},
          {"device_id", opt_to_sql(device_id)},
          {"valid_until_ms", opt_to_sql(valid_until_ms)},
          {"puppets_user_id", opt_to_sql(puppets_user_id)},
          {"last_validated", now},
          {"refresh_token_id", opt_to_sql(refresh_token_id)},
          {"used", false},
      },
      "add_access_token_to_user");

  return next_id;
}

int64_t RegistrationStore::add_refresh_token_to_user(
    const std::string& user_id,
    const std::string& token,
    const std::optional<std::string>& device_id,
    std::optional<int64_t> expiry_ts,
    std::optional<int64_t> ultimate_session_expiry_ts) {
  const int64_t next_id = refresh_tokens_id_gen_->get_next();

  db_pool_->simple_insert(
      "refresh_tokens",
      {
          {"id", next_id},
          {"user_id", user_id},
          {"device_id", opt_to_sql(device_id)},
          {"token", token},
          {"next_token_id", SQL_NULL},
          {"expiry_ts", opt_to_sql(expiry_ts)},
          {"ultimate_session_expiry_ts", opt_to_sql(ultimate_session_expiry_ts)},
      },
      "add_refresh_token_to_user");

  return next_id;
}

void RegistrationStore::user_set_consent_version(
    const std::string& user_id, const std::string& consent_version) {
  db_pool_->run_interaction(
      "user_set_consent_version", [&](LoggingTransaction& txn) {
        txn.simple_update_one_txn(
            "users",
            {{"name", user_id}},
            {
                {"consent_version", consent_version},
                {"consent_ts", clock_->time_msec()},
            });
        reg_invalidate_cache_and_stream_txn(txn, "get_user_by_id", {user_id});
      });
}

void RegistrationStore::user_set_consent_server_notice_sent(
    const std::string& user_id, const std::string& consent_version) {
  db_pool_->run_interaction(
      "user_set_consent_server_notice_sent", [&](LoggingTransaction& txn) {
        txn.simple_update_one_txn(
            "users",
            {{"name", user_id}},
            {{"consent_server_notice_sent", consent_version}});
        reg_invalidate_cache_and_stream_txn(txn, "get_user_by_id", {user_id});
      });
}

std::optional<std::string> RegistrationStore::validate_threepid_session(
    const std::string& session_id,
    const std::string& client_secret,
    const std::string& token,
    int64_t current_ts) {
  return db_pool_->run_interaction(
      "validate_threepid_session_txn",
      [&](LoggingTransaction& txn) -> std::optional<std::string> {
        const auto session_row = txn.simple_select_one_txn(
            "threepid_validation_session",
            {{"session_id", session_id}},
            {"client_secret", "validated_at"},
            /*allow_none=*/true);

        std::optional<std::string> retrieved_client_secret;
        std::optional<int64_t> validated_at;
        if (!session_row.has_value()) {
          if (!ignore_unknown_session_error_) {
            throw pcp::api::ThreepidValidationError("Unknown session_id");
          }
          // При подавлении ошибок неизвестной сессии оставляем пустые значения-заглушки.
        } else {
          retrieved_client_secret = sql_as_opt_str((*session_row)[0]);
          validated_at = sql_as_opt_int((*session_row)[1]);
        }

        const auto token_row = txn.simple_select_one_txn(
            "threepid_validation_token",
            {{"session_id", session_id}, {"token", token}},
            {"expires", "next_link"},
            /*allow_none=*/true);
        if (!token_row.has_value()) {
          throw pcp::api::ThreepidValidationError(
              "Validation token not found or has expired");
        }

        const int64_t expires = sql_as_int((*token_row)[0]);
        const auto next_link = sql_as_opt_str((*token_row)[1]);

        if (!retrieved_client_secret.has_value() ||
            *retrieved_client_secret != client_secret) {
          throw pcp::api::ThreepidValidationError(
              "This client_secret does not match the provided session_id");
        }

        // Если сессия уже валидирована, повторная валидация не требуется.
        if (validated_at.has_value() && *validated_at != 0) {
          return next_link;
        }

        if (expires <= current_ts) {
          throw pcp::api::ThreepidValidationError(
              "This token has expired. Please request a new one");
        }

        txn.simple_update_txn(
            "threepid_validation_session",
            {{"session_id", session_id}},
            {{"validated_at", clock_->time_msec()}});

        return next_link;
      });
}

void RegistrationStore::start_or_continue_validation_session(
    const std::string& medium,
    const std::string& address,
    const std::string& session_id,
    const std::string& client_secret,
    int64_t send_attempt,
    const std::optional<std::string>& next_link,
    const std::string& token,
    int64_t token_expires) {
  db_pool_->run_interaction(
      "start_or_continue_validation_session", [&](LoggingTransaction& txn) {
        txn.simple_upsert_txn(
            "threepid_validation_session",
            {{"session_id", session_id}},
            {{"last_send_attempt", send_attempt}},
            {
                {"medium", medium},
                {"address", address},
                {"client_secret", client_secret},
            });

        txn.simple_insert_txn(
            "threepid_validation_token",
            {
                {"session_id", session_id},
                {"token", token},
                {"next_link", opt_to_sql(next_link)},
                {"expires", token_expires},
            });
      });
}

void RegistrationStore::delete_expired_login_tokens() {
  pcp::metrics::run_as_background_process(
      "delete_expired_login_tokens", server_name_, [this]() {
        // Храним истёкшие токены ещё 5 минут, чтобы отличать истёкший токен от неизвестного.
        const int64_t cutoff = clock_->time_msec() - (5LL * 60LL * 1000LL);
        db_pool_->run_interaction(
            "delete_expired_login_tokens", [cutoff](LoggingTransaction& txn) {
              txn.execute("DELETE FROM login_tokens WHERE expiry_ts <= ?", {cutoff});
            });
      });
}

}  // namespace pcp::storage::main
