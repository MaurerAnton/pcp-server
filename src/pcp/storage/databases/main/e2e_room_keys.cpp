#include "pcp/storage/databases/main/e2e_room_keys.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/canonical_json.hpp"

#include <cctype>
#include <charconv>

namespace pcp::storage::main {

namespace {

int64_t require_backup_version(std::string_view version) {
  const auto parsed = EndToEndRoomKeyStore::parse_backup_version(version);
  if (!parsed.has_value()) {
    // Все идентификаторы версий — целые числа; нечисловая версия не существует.
    throw pcp::api::StoreError(
        pcp::api::HttpStatus::NOT_FOUND, "No backup with that version exists");
  }
  return *parsed;
}

// Извлекает карту room_id -> [session_id...] из JSON-объекта rooms.
std::map<std::string, std::vector<std::string>> extract_room_session_ids(
    const pcp::Json& rooms_json) {
  std::map<std::string, std::vector<std::string>> out;
  if (!rooms_json.is_object()) {
    return out;
  }
  for (auto room_it = rooms_json.begin(); room_it != rooms_json.end(); ++room_it) {
    if (!room_it.value().is_object()) {
      continue;
    }
    const auto sess_it = room_it.value().find("sessions");
    if (sess_it == room_it.value().end()) {
      continue;
    }
    std::vector<std::string> ids;
    if (sess_it->is_object()) {
      ids.reserve(sess_it->size());
      for (auto s = sess_it->begin(); s != sess_it->end(); ++s) {
        ids.push_back(s.key());
      }
    } else if (sess_it->is_array()) {
      ids.reserve(sess_it->size());
      for (const auto& elem : *sess_it) {
        if (elem.is_string()) {
          ids.push_back(elem.get<std::string>());
        }
      }
    }
    if (!ids.empty()) {
      out.emplace(room_it.key(), std::move(ids));
    }
  }
  return out;
}

}  // namespace

// ============================================================================
// RoomKey, RoomKeyVersionInfo, RoomKeysUpdateResult
// ============================================================================

pcp::Json RoomKey::to_json() const {
  return pcp::Json{
      {"first_message_index", first_message_index},
      {"forwarded_count", forwarded_count},
      {"is_verified", is_verified},
      {"session_data", session_data},
  };
}

RoomKey RoomKey::from_json(const pcp::Json& j,
                           std::string_view room_id,
                           std::string_view session_id) {
  if (!j.is_object()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Room key must be a JSON object",
        pcp::api::Codes::INVALID_PARAM);
  }
  const auto ver_it = j.find("is_verified");
  if (ver_it == j.end() || !ver_it->is_boolean()) {
    std::string msg = "is_verified must be a boolean";
    if (!session_id.empty() || !room_id.empty()) {
      msg = "is_verified must be a boolean in keys for session " +
            std::string(session_id) + " in room " + std::string(room_id);
    }
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST, msg, pcp::api::Codes::INVALID_PARAM);
  }
  const auto fmi_it = j.find("first_message_index");
  if (fmi_it == j.end() || !fmi_it->is_number_integer()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "first_message_index must be an integer",
        pcp::api::Codes::INVALID_PARAM);
  }
  const auto fc_it = j.find("forwarded_count");
  if (fc_it == j.end() || !fc_it->is_number_integer()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "forwarded_count must be an integer",
        pcp::api::Codes::INVALID_PARAM);
  }
  const auto sd_it = j.find("session_data");
  if (sd_it == j.end()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Missing required field 'session_data'",
        pcp::api::Codes::MISSING_PARAM);
  }

  return RoomKey{
      .first_message_index = fmi_it->get<int64_t>(),
      .forwarded_count = fc_it->get<int64_t>(),
      .is_verified = ver_it->get<bool>(),
      .session_data = *sd_it,
  };
}

void to_json(pcp::Json& j, const RoomKey& key) { j = key.to_json(); }

void from_json(const pcp::Json& j, RoomKey& key) { key = RoomKey::from_json(j); }

pcp::Json RoomKeyVersionInfo::to_json() const {
  return pcp::Json{
      {"auth_data", auth_data},
      {"version", version},
      {"algorithm", algorithm},
      {"etag", etag},
  };
}

pcp::Json RoomKeyVersionInfo::to_cs_api_json(int64_t count) const {
  return pcp::Json{
      {"auth_data", auth_data},
      {"version", version},
      {"algorithm", algorithm},
      {"etag", std::to_string(etag)},
      {"count", count},
  };
}

void to_json(pcp::Json& j, const RoomKeyVersionInfo& info) {
  j = info.to_json();
}

pcp::Json RoomKeysUpdateResult::to_json() const {
  return pcp::Json{
      {"etag", etag},
      {"count", count},
  };
}

void to_json(pcp::Json& j, const RoomKeysUpdateResult& result) {
  j = result.to_json();
}

// ============================================================================
// EndToEndRoomKeyBackgroundStore
// ============================================================================

EndToEndRoomKeyBackgroundStore::EndToEndRoomKeyBackgroundStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      room_key_background_updates_(updates) {
  if (room_key_background_updates_ != nullptr) {
    register_e2e_room_key_background_updates(*room_key_background_updates_);
  }
}

EndToEndRoomKeyBackgroundStore::EndToEndRoomKeyBackgroundStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates)
    : SQLBaseStore(std::move(database),
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      room_key_background_updates_(updates) {
  if (room_key_background_updates_ != nullptr) {
    register_e2e_room_key_background_updates(*room_key_background_updates_);
  }
}

EndToEndRoomKeyBackgroundStore::EndToEndRoomKeyBackgroundStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates)
    : SQLBaseStore(std::move(database),
                   clock,
                   std::move(server_name),
                   std::move(cache_invalidation_stream)),
      room_key_background_updates_(updates) {
  if (room_key_background_updates_ != nullptr) {
    register_e2e_room_key_background_updates(*room_key_background_updates_);
  }
}

void EndToEndRoomKeyBackgroundStore::register_e2e_room_key_background_updates(
    BackgroundUpdater& updates) {
  room_key_background_updates_ = &updates;

  updates.register_background_index_update(
      "e2e_room_keys_index_room_id",
      "e2e_room_keys_room_id",
      "e2e_room_keys",
      {"room_id"});

  updates.register_background_update_handler(
      "delete_e2e_backup_keys_for_deactivated_users",
      [this](const pcp::Json& progress, int64_t batch_size) -> int64_t {
        return this->delete_e2e_backup_keys_for_deactivated_users(
            progress, batch_size);
      });
}

void EndToEndRoomKeyBackgroundStore::delete_keys_txn(
    LoggingTransaction& txn, const std::string& user_id) {
  const SqlKeyValues keyvalues = {{"user_id", SqlValue(user_id)}};
  db_pool_->simple_delete_txn(txn, "e2e_room_keys", keyvalues);
  db_pool_->simple_delete_txn(txn, "e2e_room_keys_versions", keyvalues);
}

int64_t EndToEndRoomKeyBackgroundStore::delete_e2e_backup_keys_for_deactivated_users(
    const pcp::Json& progress, int64_t batch_size) {
  std::string last_user;
  if (progress.is_object()) {
    if (const auto it = progress.find("last_user");
        it != progress.end() && it->is_string()) {
      last_user = it->get<std::string>();
    }
  }

  const int64_t number_deleted = db_pool_->run_interaction(
      "_delete_backup_keys_for_deactivated_users",
      [&](LoggingTransaction& txn) -> int64_t {
        constexpr std::string_view kSql = R"sql(
            SELECT name FROM users
            WHERE deactivated = ? and name > ?
            ORDER BY name ASC
            LIMIT ?
        )sql";
        txn.execute(
            kSql, {SqlValue(int64_t{1}), SqlValue(last_user), SqlValue(batch_size)});

        std::vector<std::string> users;
        for (const auto& row : txn.fetchall()) {
          if (!row.empty()) {
            users.push_back(sql_as_str(row[0]));
          }
        }

        for (const auto& user : users) {
          delete_keys_txn(txn, user);
        }

        if (!users.empty() && room_key_background_updates_ != nullptr) {
          room_key_background_updates_->background_update_progress_txn(
              txn,
              "delete_e2e_backup_keys_for_deactivated_users",
              pcp::Json{{"last_user", users.back()}});
        }

        return static_cast<int64_t>(users.size());
      });

  if (number_deleted < batch_size && room_key_background_updates_ != nullptr) {
    room_key_background_updates_->end_background_update(
        "delete_e2e_backup_keys_for_deactivated_users");
  }

  return number_deleted;
}

// ============================================================================
// EndToEndRoomKeyStore — конструкторы и статические хелперы
// ============================================================================

EndToEndRoomKeyStore::EndToEndRoomKeyStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates)
    : SQLBaseStore(database, db_conn, clock, config, cache_invalidation_stream),
      EndToEndRoomKeyBackgroundStore(std::move(database),
                                     db_conn,
                                     clock,
                                     config,
                                     std::move(cache_invalidation_stream),
                                     updates) {}

EndToEndRoomKeyStore::EndToEndRoomKeyStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates)
    : SQLBaseStore(database, clock, config, cache_invalidation_stream),
      EndToEndRoomKeyBackgroundStore(std::move(database),
                                     clock,
                                     config,
                                     std::move(cache_invalidation_stream),
                                     updates) {}

EndToEndRoomKeyStore::EndToEndRoomKeyStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates)
    : SQLBaseStore(database, clock, server_name, cache_invalidation_stream),
      EndToEndRoomKeyBackgroundStore(std::move(database),
                                     clock,
                                     std::move(server_name),
                                     std::move(cache_invalidation_stream),
                                     updates) {}

std::optional<int64_t> EndToEndRoomKeyStore::parse_backup_version(
    std::string_view version) noexcept {
  // Допускаем крайние пробелы по аналогии с Python int(), но отклоняем мусор/пустую строку.
  std::size_t start = 0;
  std::size_t end = version.size();
  while (start < end &&
         std::isspace(static_cast<unsigned char>(version[start])) != 0) {
    ++start;
  }
  while (end > start &&
         std::isspace(static_cast<unsigned char>(version[end - 1])) != 0) {
    --end;
  }
  if (start == end) {
    return std::nullopt;
  }

  std::string_view trimmed = version.substr(start, end - start);
  if (!trimmed.empty() && trimmed.front() == '+') {
    trimmed.remove_prefix(1);
    if (trimmed.empty()) {
      return std::nullopt;
    }
  }

  int64_t parsed = 0;
  const char* begin_ptr = trimmed.data();
  const char* end_ptr = trimmed.data() + trimmed.size();
  const auto [ptr, ec] = std::from_chars(begin_ptr, end_ptr, parsed, 10);
  if (ec != std::errc{} || ptr != end_ptr) {
    return std::nullopt;
  }
  return parsed;
}

bool EndToEndRoomKeyStore::should_replace_room_key(
    const std::optional<RoomKey>& current_room_key,
    const RoomKey& new_room_key) noexcept {
  // Точный перевод E2eRoomKeysHandler._should_replace_room_key (handlers/e2e_room_keys.py).
  if (current_room_key.has_value()) {
    if (new_room_key.is_verified && !current_room_key->is_verified) {
      return true;
    }
    if (new_room_key.first_message_index <
        current_room_key->first_message_index) {
      return true;
    }
    if (new_room_key.forwarded_count < current_room_key->forwarded_count) {
      return true;
    }
    return false;
  }
  return true;
}

int64_t EndToEndRoomKeyStore::get_current_version_txn(
    LoggingTransaction& txn, const std::string& user_id) {
  txn.execute(
      "SELECT MAX(version) FROM e2e_room_keys_versions "
      "WHERE user_id=? AND deleted=0",
      {SqlValue(user_id)});
  // `SELECT MAX(...)` всегда возвращает 1 строку; значение NULL означает отсутствие версий.
  const auto row = txn.fetchone();
  if (!row.has_value() || row->empty() || sql_is_null((*row)[0])) {
    throw pcp::api::StoreError(
        pcp::api::HttpStatus::NOT_FOUND, "No current backup version");
  }
  return sql_as_int((*row)[0]);
}

RoomKeysByRoomMap EndToEndRoomKeyStore::get_e2e_room_keys_multi_txn(
    LoggingTransaction& txn,
    const std::string& user_id,
    int64_t version,
    const std::map<std::string, std::vector<std::string>>& room_sessions) {
  if (room_sessions.empty()) {
    return {};
  }

  std::vector<std::string> where_clauses;
  SqlParams params;
  params.emplace_back(user_id);
  params.emplace_back(version);

  for (const auto& [room_id, sessions] : room_sessions) {
    if (sessions.empty()) {
      continue;
    }
    params.emplace_back(room_id);
    std::string placeholders;
    placeholders.reserve(sessions.size() * 2);
    for (std::size_t i = 0; i < sessions.size(); ++i) {
      if (i > 0) {
        placeholders.push_back(',');
      }
      placeholders.push_back('?');
      params.emplace_back(sessions[i]);
    }
    where_clauses.push_back("(room_id = ? AND session_id IN (" + placeholders +
                            "))");
  }

  if (where_clauses.empty()) {
    return {};
  }

  std::string combined_where;
  for (std::size_t i = 0; i < where_clauses.size(); ++i) {
    if (i > 0) {
      combined_where += " OR ";
    }
    combined_where += where_clauses[i];
  }

  const std::string sql =
      "SELECT room_id, session_id, first_message_index, forwarded_count, "
      "       is_verified, session_data "
      "FROM e2e_room_keys "
      "WHERE user_id = ? AND version = ? AND (" +
      combined_where + ")";

  txn.execute(sql, params);

  RoomKeysByRoomMap ret;
  for (const auto& row : txn.fetchall()) {
    if (row.size() < 6) {
      continue;
    }
    const std::string room_id = sql_as_str(row[0]);
    const std::string session_id = sql_as_str(row[1]);
    ret[room_id][session_id] = RoomKey{
        .first_message_index = sql_as_int(row[2]),
        .forwarded_count = sql_as_int(row[3]),
        .is_verified = sql_as_bool(row[4]),
        .session_data = db_to_json(row[5]),
    };
  }
  return ret;
}

// ============================================================================
// Операции с версиями резервных копий
// ============================================================================

std::string EndToEndRoomKeyStore::create_e2e_room_keys_version(
    const std::string& user_id, const pcp::Json& info) {
  if (!info.is_object() || !info.contains("algorithm") ||
      !info["algorithm"].is_string() || !info.contains("auth_data")) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Backup version info must contain 'algorithm' and 'auth_data'",
        pcp::api::Codes::INVALID_PARAM);
  }
  return create_e2e_room_keys_version(
      user_id, info["algorithm"].get<std::string>(), info["auth_data"]);
}

std::string EndToEndRoomKeyStore::create_e2e_room_keys_version(
    const std::string& user_id,
    const std::string& algorithm,
    const pcp::Json& auth_data) {
  pcp::logging::Scope trace_scope;
  if (pcp::logging::is_tracing_enabled()) {
    trace_scope =
        pcp::logging::start_active_span("create_e2e_room_keys_version");
  }

  return db_pool_->run_interaction(
      "create_e2e_room_keys_version_txn",
      [&](LoggingTransaction& txn) -> std::string {
        txn.execute(
            "SELECT MAX(version) FROM e2e_room_keys_versions WHERE user_id=?",
            {SqlValue(user_id)});
        const auto row = txn.fetchone();
        int64_t current_version = 0;
        if (row.has_value() && !row->empty() && !sql_is_null((*row)[0])) {
          current_version = sql_as_int((*row)[0]);
        }

        const int64_t new_version = current_version + 1;
        db_pool_->simple_insert_txn(
            txn,
            "e2e_room_keys_versions",
            {
                {"user_id", SqlValue(user_id)},
                {"version", SqlValue(new_version)},
                {"algorithm", SqlValue(algorithm)},
                {"auth_data", SqlValue(pcp::util::encode_json(auth_data))},
            });
        return std::to_string(new_version);
      });
}

RoomKeyVersionInfo EndToEndRoomKeyStore::get_e2e_room_keys_version_info(
    const std::string& user_id, const std::optional<std::string>& version) {
  return db_pool_->run_interaction(
      "get_e2e_room_keys_version_info",
      [&](LoggingTransaction& txn) -> RoomKeyVersionInfo {
        const int64_t this_version =
            version.has_value() ? require_backup_version(*version)
                                : get_current_version_txn(txn, user_id);

        const auto row_opt = db_pool_->simple_select_one_txn(
            txn,
            "e2e_room_keys_versions",
            {
                {"user_id", SqlValue(user_id)},
                {"version", SqlValue(this_version)},
                {"deleted", SqlValue(int64_t{0})},
            },
            {"version", "algorithm", "auth_data", "etag"},
            /*allow_none=*/false);

        const SqlRow& row = *row_opt;
        return RoomKeyVersionInfo{
            .version = std::to_string(sql_as_int(row[0])),
            .algorithm = sql_as_str(row[1]),
            .auth_data = db_to_json(row[2]),
            .etag = sql_is_null(row[3]) ? 0 : sql_as_int(row[3]),
        };
      });
}

void EndToEndRoomKeyStore::update_e2e_room_keys_version(
    const std::string& user_id,
    const std::string& version,
    const std::optional<pcp::Json>& info,
    std::optional<int64_t> version_etag) {
  pcp::logging::Scope trace_scope;
  if (pcp::logging::is_tracing_enabled()) {
    trace_scope =
        pcp::logging::start_active_span("update_e2e_room_keys_version");
  }

  SqlKeyValues updatevalues;
  if (info.has_value() && info->is_object() && info->contains("auth_data")) {
    updatevalues.emplace(
        "auth_data", SqlValue(pcp::util::encode_json((*info)["auth_data"])));
  }
  if (version_etag.has_value()) {
    updatevalues.emplace("etag", SqlValue(*version_etag));
  }

  if (updatevalues.empty()) {
    return;
  }

  const int64_t version_int = require_backup_version(version);
  db_pool_->simple_update_one(
      "e2e_room_keys_versions",
      {{"user_id", SqlValue(user_id)}, {"version", SqlValue(version_int)}},
      updatevalues,
      "update_e2e_room_keys_version");
}

void EndToEndRoomKeyStore::delete_e2e_room_keys_version(
    const std::string& user_id, const std::optional<std::string>& version) {
  pcp::logging::Scope trace_scope;
  if (pcp::logging::is_tracing_enabled()) {
    trace_scope =
        pcp::logging::start_active_span("delete_e2e_room_keys_version");
  }

  db_pool_->run_interaction(
      "delete_e2e_room_keys_version",
      [&](LoggingTransaction& txn) {
        const int64_t this_version =
            version.has_value() ? require_backup_version(*version)
                                : get_current_version_txn(txn, user_id);

        const SqlKeyValues keyvalues = {
            {"user_id", SqlValue(user_id)},
            {"version", SqlValue(this_version)},
        };
        db_pool_->simple_delete_txn(txn, "e2e_room_keys", keyvalues);
        db_pool_->simple_update_one_txn(
            txn,
            "e2e_room_keys_versions",
            keyvalues,
            {{"deleted", SqlValue(int64_t{1})}});
      });
}

void EndToEndRoomKeyStore::bulk_delete_backup_keys_and_versions_for_user(
    const std::string& user_id) {
  db_pool_->run_interaction(
      "delete_all_e2e_room_keys_and_versions",
      [&](LoggingTransaction& txn) {
        delete_keys_txn(txn, user_id);
      });
}

// ============================================================================
// Операции с ключами комнат
// ============================================================================

void EndToEndRoomKeyStore::update_e2e_room_key(const std::string& user_id,
                                               const std::string& version,
                                               const std::string& room_id,
                                               const std::string& session_id,
                                               const RoomKey& room_key) {
  const int64_t version_int = require_backup_version(version);

  db_pool_->simple_update_one(
      "e2e_room_keys",
      {
          {"user_id", SqlValue(user_id)},
          {"version", SqlValue(version_int)},
          {"room_id", SqlValue(room_id)},
          {"session_id", SqlValue(session_id)},
      },
      {
          {"first_message_index", SqlValue(room_key.first_message_index)},
          {"forwarded_count", SqlValue(room_key.forwarded_count)},
          {"is_verified", SqlValue(room_key.is_verified)},
          {"session_data",
           SqlValue(pcp::util::encode_json(room_key.session_data))},
      },
      "update_e2e_room_key");
}

void EndToEndRoomKeyStore::add_e2e_room_keys(
    const std::string& user_id,
    const std::string& version,
    const std::vector<RoomKeyEntry>& room_keys) {
  const int64_t version_int = require_backup_version(version);

  std::vector<SqlParams> values;
  values.reserve(room_keys.size());
  const bool tracing = pcp::logging::is_tracing_enabled();
  const std::string room_stream_key(
      pcp::types::stream_key_type_to_string(pcp::types::StreamKeyType::ROOM));

  for (const auto& entry : room_keys) {
    values.push_back({
        SqlValue(user_id),
        SqlValue(version_int),
        SqlValue(entry.room_id),
        SqlValue(entry.session_id),
        SqlValue(entry.room_key.first_message_index),
        SqlValue(entry.room_key.forwarded_count),
        SqlValue(entry.room_key.is_verified),
        SqlValue(pcp::util::encode_json(entry.room_key.session_data)),
    });
    if (tracing) {
      pcp::logging::log_kv({
          {"message", "Set room key"},
          {"room_id", entry.room_id},
          {"session_id", entry.session_id},
          {room_stream_key, entry.room_key.to_json()},
      });
    }
  }

  db_pool_->simple_insert_many(
      "e2e_room_keys",
      {
          "user_id",
          "version",
          "room_id",
          "session_id",
          "first_message_index",
          "forwarded_count",
          "is_verified",
          "session_data",
      },
      values,
      "add_e2e_room_keys");
}

void EndToEndRoomKeyStore::add_e2e_room_keys(
    const std::string& user_id,
    const std::string& version,
    const std::vector<std::tuple<std::string, std::string, RoomKey>>& room_keys) {
  std::vector<RoomKeyEntry> entries;
  entries.reserve(room_keys.size());
  for (const auto& [rid, sid, rk] : room_keys) {
    entries.push_back(RoomKeyEntry{rid, sid, rk});
  }
  add_e2e_room_keys(user_id, version, entries);
}

RoomKeysUpdateResult EndToEndRoomKeyStore::set_e2e_room_keys(
    const std::string& user_id,
    const std::string& version,
    const RoomKeysByRoomMap& room_keys) {
  pcp::logging::Scope trace_scope;
  if (pcp::logging::is_tracing_enabled()) {
    trace_scope = pcp::logging::start_active_span("set_e2e_room_keys");
  }

  const int64_t version_int = require_backup_version(version);

  return db_pool_->run_interaction(
      "set_e2e_room_keys",
      [&](LoggingTransaction& txn) -> RoomKeysUpdateResult {
        // 1. Проверяем, что запрошенная версия является текущей активной версией.
        const int64_t current_version = get_current_version_txn(txn, user_id);
        if (current_version != version_int) {
          // Проверяем, существует ли запрошенная версия среди неудалённых.
          const auto requested_row = db_pool_->simple_select_one_txn(
              txn,
              "e2e_room_keys_versions",
              {
                  {"user_id", SqlValue(user_id)},
                  {"version", SqlValue(version_int)},
                  {"deleted", SqlValue(int64_t{0})},
              },
              {"version"},
              /*allow_none=*/true);
          if (requested_row.has_value()) {
            throw pcp::api::RoomKeysVersionError(std::to_string(current_version));
          }
          throw pcp::api::StoreError(
              pcp::api::HttpStatus::NOT_FOUND,
              "No backup with that version exists");
        }

        const auto version_row = db_pool_->simple_select_one_txn(
            txn,
            "e2e_room_keys_versions",
            {
                {"user_id", SqlValue(user_id)},
                {"version", SqlValue(version_int)},
                {"deleted", SqlValue(int64_t{0})},
            },
            {"etag"},
            /*allow_none=*/false);
        const int64_t current_etag =
            sql_is_null((*version_row)[0]) ? 0 : sql_as_int((*version_row)[0]);

        // 2. Загружаем существующие ключи для всех переданных сессий.
        std::map<std::string, std::vector<std::string>> room_sessions;
        for (const auto& [room_id, sessions_map] : room_keys) {
          if (sessions_map.empty()) {
            continue;
          }
          auto& ids = room_sessions[room_id];
          ids.reserve(sessions_map.size());
          for (const auto& [session_id, _] : sessions_map) {
            ids.push_back(session_id);
          }
        }

        const RoomKeysByRoomMap existing_keys = get_e2e_room_keys_multi_txn(
            txn, user_id, version_int, room_sessions);

        // 3. Применяем правило слияния: обновляем лучшие ключи и пакетно вставляем новые.
        std::vector<SqlParams> to_insert;
        bool changed = false;

        for (const auto& [room_id, sessions_map] : room_keys) {
          const auto existing_room_it = existing_keys.find(room_id);
          for (const auto& [session_id, room_key] : sessions_map) {
            std::optional<RoomKey> current_key;
            if (existing_room_it != existing_keys.end()) {
              if (const auto existing_sess_it =
                      existing_room_it->second.find(session_id);
                  existing_sess_it != existing_room_it->second.end()) {
                current_key = existing_sess_it->second;
              }
            }

            if (current_key.has_value()) {
              if (should_replace_room_key(current_key, room_key)) {
                db_pool_->simple_update_one_txn(
                    txn,
                    "e2e_room_keys",
                    {
                        {"user_id", SqlValue(user_id)},
                        {"version", SqlValue(version_int)},
                        {"room_id", SqlValue(room_id)},
                        {"session_id", SqlValue(session_id)},
                    },
                    {
                        {"first_message_index",
                         SqlValue(room_key.first_message_index)},
                        {"forwarded_count", SqlValue(room_key.forwarded_count)},
                        {"is_verified", SqlValue(room_key.is_verified)},
                        {"session_data",
                         SqlValue(pcp::util::encode_json(room_key.session_data))},
                    });
                changed = true;
              }
            } else {
              to_insert.push_back({
                  SqlValue(user_id),
                  SqlValue(version_int),
                  SqlValue(room_id),
                  SqlValue(session_id),
                  SqlValue(room_key.first_message_index),
                  SqlValue(room_key.forwarded_count),
                  SqlValue(room_key.is_verified),
                  SqlValue(pcp::util::encode_json(room_key.session_data)),
              });
              changed = true;
            }
          }
        }

        if (!to_insert.empty()) {
          db_pool_->simple_insert_many_txn(
              txn,
              "e2e_room_keys",
              {
                  "user_id",
                  "version",
                  "room_id",
                  "session_id",
                  "first_message_index",
                  "forwarded_count",
                  "is_verified",
                  "session_data",
              },
              to_insert);
        }

        // 4. Обновляем etag версии при наличии изменений и считаем итоговое число ключей.
        const int64_t new_etag = compute_next_etag(current_etag, changed);
        if (changed) {
          db_pool_->simple_update_one_txn(
              txn,
              "e2e_room_keys_versions",
              {{"user_id", SqlValue(user_id)}, {"version", SqlValue(version_int)}},
              {{"etag", SqlValue(new_etag)}});
        }

        const auto count_val = db_pool_->simple_select_one_onecol_txn(
            txn,
            "e2e_room_keys",
            {{"user_id", SqlValue(user_id)}, {"version", SqlValue(version_int)}},
            "COUNT(*)",
            /*allow_none=*/false);

        return RoomKeysUpdateResult{
            .etag = std::to_string(new_etag),
            .count = count_val.has_value() ? sql_as_int(*count_val, 0) : 0,
        };
      });
}

RoomKeysUpdateResult EndToEndRoomKeyStore::set_e2e_room_keys(
    const std::string& user_id,
    const std::string& version,
    const pcp::Json& room_keys_json) {
  if (!room_keys_json.is_object() || !room_keys_json.contains("rooms") ||
      !room_keys_json["rooms"].is_object()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "room_keys must be an object containing a 'rooms' object",
        pcp::api::Codes::INVALID_PARAM);
  }

  RoomKeysByRoomMap parsed;
  const pcp::Json& rooms = room_keys_json["rooms"];
  for (auto room_it = rooms.begin(); room_it != rooms.end(); ++room_it) {
    if (!room_it.value().is_object() || !room_it.value().contains("sessions") ||
        !room_it.value()["sessions"].is_object()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Each room entry must contain a 'sessions' object",
          pcp::api::Codes::INVALID_PARAM);
    }
    const pcp::Json& sessions = room_it.value()["sessions"];
    for (auto sess_it = sessions.begin(); sess_it != sessions.end(); ++sess_it) {
      parsed[room_it.key()][sess_it.key()] =
          RoomKey::from_json(sess_it.value(), room_it.key(), sess_it.key());
    }
  }

  return set_e2e_room_keys(user_id, version, parsed);
}

pcp::Json EndToEndRoomKeyStore::get_e2e_room_keys(
    const std::string& user_id,
    const std::string& version,
    const std::optional<std::string>& room_id,
    const std::optional<std::string>& session_id) {
  pcp::logging::Scope trace_scope;
  if (pcp::logging::is_tracing_enabled()) {
    trace_scope = pcp::logging::start_active_span("get_e2e_room_keys");
  }

  const auto version_int = parse_backup_version(version);
  if (!version_int.has_value()) {
    return pcp::Json{{"rooms", pcp::Json::object()}};
  }

  SqlKeyValues keyvalues = {
      {"user_id", SqlValue(user_id)},
      {"version", SqlValue(*version_int)},
  };
  if (room_id.has_value() && !room_id->empty()) {
    keyvalues.emplace("room_id", SqlValue(*room_id));
    if (session_id.has_value() && !session_id->empty()) {
      keyvalues.emplace("session_id", SqlValue(*session_id));
    }
  }

  const auto rows = db_pool_->simple_select_list(
      "e2e_room_keys",
      keyvalues,
      {
          "room_id",
          "session_id",
          "first_message_index",
          "forwarded_count",
          "is_verified",
          "session_data",
      },
      "get_e2e_room_keys");

  pcp::Json sessions = {{"rooms", pcp::Json::object()}};
  pcp::Json& rooms_obj = sessions["rooms"];

  for (const auto& row : rows) {
    if (row.size() < 6) {
      continue;
    }
    const std::string r_id = sql_as_str(row[0]);
    const std::string s_id = sql_as_str(row[1]);

    if (!rooms_obj.contains(r_id)) {
      rooms_obj[r_id] = pcp::Json{{"sessions", pcp::Json::object()}};
    }
    rooms_obj[r_id]["sessions"][s_id] = pcp::Json{
        {"first_message_index", sql_as_int(row[2])},
        {"forwarded_count", sql_as_int(row[3])},
        // is_verified должен возвращаться клиенту строго как JSON boolean.
        {"is_verified", sql_as_bool(row[4])},
        {"session_data", db_to_json(row[5])},
    };
  }

  return sessions;
}

RoomKeysByRoomMap EndToEndRoomKeyStore::get_e2e_room_keys_multi(
    const std::string& user_id,
    const std::string& version,
    const std::map<std::string, std::vector<std::string>>& room_sessions) {
  const auto version_int = parse_backup_version(version);
  if (!version_int.has_value()) {
    return {};
  }

  return db_pool_->run_interaction(
      "get_e2e_room_keys_multi",
      [&](LoggingTransaction& txn) -> RoomKeysByRoomMap {
        return get_e2e_room_keys_multi_txn(
            txn, user_id, *version_int, room_sessions);
      });
}

RoomKeysByRoomMap EndToEndRoomKeyStore::get_e2e_room_keys_multi(
    const std::string& user_id,
    const std::string& version,
    const pcp::Json& rooms_json) {
  return get_e2e_room_keys_multi(
      user_id, version, extract_room_session_ids(rooms_json));
}

int64_t EndToEndRoomKeyStore::count_e2e_room_keys(const std::string& user_id,
                                                  const std::string& version) {
  const auto version_int = parse_backup_version(version);
  if (!version_int.has_value()) {
    return 0;
  }

  const auto count_val = db_pool_->simple_select_one_onecol(
      "e2e_room_keys",
      {{"user_id", SqlValue(user_id)}, {"version", SqlValue(*version_int)}},
      "COUNT(*)",
      /*allow_none=*/false,
      "count_e2e_room_keys");
  return count_val.has_value() ? sql_as_int(*count_val, 0) : 0;
}

void EndToEndRoomKeyStore::delete_e2e_room_keys(
    const std::string& user_id,
    const std::string& version,
    const std::optional<std::string>& room_id,
    const std::optional<std::string>& session_id) {
  pcp::logging::Scope trace_scope;
  if (pcp::logging::is_tracing_enabled()) {
    trace_scope = pcp::logging::start_active_span("delete_e2e_room_keys");
  }

  const auto version_int = parse_backup_version(version);
  if (!version_int.has_value()) {
    return;
  }

  SqlKeyValues keyvalues = {
      {"user_id", SqlValue(user_id)},
      {"version", SqlValue(*version_int)},
  };
  if (room_id.has_value() && !room_id->empty()) {
    keyvalues.emplace("room_id", SqlValue(*room_id));
    if (session_id.has_value() && !session_id->empty()) {
      keyvalues.emplace("session_id", SqlValue(*session_id));
    }
  }

  db_pool_->simple_delete("e2e_room_keys", keyvalues, "delete_e2e_room_keys");
}

RoomKeysUpdateResult EndToEndRoomKeyStore::delete_e2e_room_keys_and_update_etag(
    const std::string& user_id,
    const std::string& version,
    const std::optional<std::string>& room_id,
    const std::optional<std::string>& session_id) {
  pcp::logging::Scope trace_scope;
  if (pcp::logging::is_tracing_enabled()) {
    trace_scope =
        pcp::logging::start_active_span("delete_e2e_room_keys_and_update_etag");
  }

  const int64_t version_int = require_backup_version(version);

  return db_pool_->run_interaction(
      "delete_e2e_room_keys_and_update_etag",
      [&](LoggingTransaction& txn) -> RoomKeysUpdateResult {
        const auto version_row = db_pool_->simple_select_one_txn(
            txn,
            "e2e_room_keys_versions",
            {
                {"user_id", SqlValue(user_id)},
                {"version", SqlValue(version_int)},
                {"deleted", SqlValue(int64_t{0})},
            },
            {"etag"},
            /*allow_none=*/false);
        const int64_t current_etag =
            sql_is_null((*version_row)[0]) ? 0 : sql_as_int((*version_row)[0]);

        SqlKeyValues del_keys = {
            {"user_id", SqlValue(user_id)},
            {"version", SqlValue(version_int)},
        };
        if (room_id.has_value() && !room_id->empty()) {
          del_keys.emplace("room_id", SqlValue(*room_id));
          if (session_id.has_value() && !session_id->empty()) {
            del_keys.emplace("session_id", SqlValue(*session_id));
          }
        }
        db_pool_->simple_delete_txn(txn, "e2e_room_keys", del_keys);

        const int64_t new_etag = compute_next_etag(current_etag, /*changed=*/true);
        db_pool_->simple_update_one_txn(
            txn,
            "e2e_room_keys_versions",
            {{"user_id", SqlValue(user_id)}, {"version", SqlValue(version_int)}},
            {{"etag", SqlValue(new_etag)}});

        const auto count_val = db_pool_->simple_select_one_onecol_txn(
            txn,
            "e2e_room_keys",
            {{"user_id", SqlValue(user_id)}, {"version", SqlValue(version_int)}},
            "COUNT(*)",
            /*allow_none=*/false);

        return RoomKeysUpdateResult{
            .etag = std::to_string(new_etag),
            .count = count_val.has_value() ? sql_as_int(*count_val, 0) : 0,
        };
      });
}

}  // namespace pcp::storage::main
