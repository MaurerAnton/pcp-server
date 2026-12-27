#include "pcp/storage/databases/main/directory.hpp"

#include <utility>

namespace pcp::storage::main {

// ============================================================================
// DirectoryWorkerStore
// ============================================================================

DirectoryWorkerStore::DirectoryWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   clock,
                   config,
                   std::move(cache_invalidation_stream)) {
  init_directory_caches();
}

DirectoryWorkerStore::DirectoryWorkerStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)) {
  init_directory_caches();
}

DirectoryWorkerStore::DirectoryWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   clock,
                   std::move(server_name),
                   std::move(cache_invalidation_stream)) {
  init_directory_caches();
}

void DirectoryWorkerStore::init_directory_caches() {
  // Кэш get_aliases_for_room (аналог @cached(max_entries=5000) в directory.py).
  pcp::util::caches::LruCacheOptions<std::string, std::vector<std::string>> opts;
  opts.max_size = 5000;
  opts.clock = clock_;
  opts.server_name = server_name_;
  opts.cache_name = "get_aliases_for_room";

  get_aliases_for_room_cache_ =
      std::make_unique<pcp::util::caches::LruCache<std::string, std::vector<std::string>>>(
          std::move(opts));

  register_cache(
      "get_aliases_for_room",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (key.empty() || !get_aliases_for_room_cache_) {
                  return;
                }
                const auto room_id = sql_as_opt_str(key[0]);
                if (room_id.has_value()) {
                  get_aliases_for_room_cache_->invalidate(*room_id);
                }
              },
          .invalidate_all =
              [this]() {
                if (get_aliases_for_room_cache_) {
                  get_aliases_for_room_cache_->invalidate_all();
                }
              },
      });
}

void DirectoryWorkerStore::invalidate_cache_and_stream(
    LoggingTransaction& txn,
    const std::string& cache_name,
    const std::optional<CacheKey>& keys) {
  txn.call_after([this, cache_name, keys]() {
    attempt_to_invalidate_cache(cache_name, keys);
    stream_cache_invalidation(cache_name, keys);
  });
}

std::optional<RoomAliasMapping>
DirectoryWorkerStore::get_association_from_room_alias(
    const pcp::types::RoomAlias& room_alias) {
  return get_association_from_room_alias(room_alias.to_string());
}

std::optional<RoomAliasMapping>
DirectoryWorkerStore::get_association_from_room_alias(
    std::string_view room_alias) {
  const std::string alias_str(room_alias);

  const auto room_id_val = db_pool_->simple_select_one_onecol(
      "room_aliases",
      SqlKeyValues{{"room_alias", SqlValue(alias_str)}},
      "room_id",
      /*allow_none=*/true,
      "get_association_from_room_alias");

  if (!room_id_val.has_value() || sql_is_null(*room_id_val)) {
    return std::nullopt;
  }

  const std::string room_id = sql_as_str(*room_id_val);
  if (room_id.empty()) {
    return std::nullopt;
  }

  const auto server_vals = db_pool_->simple_select_onecol(
      "room_alias_servers",
      SqlKeyValues{{"room_alias", SqlValue(alias_str)}},
      "server",
      "get_association_from_room_alias");

  std::vector<std::string> servers;
  servers.reserve(server_vals.size());
  for (const auto& val : server_vals) {
    if (!sql_is_null(val)) {
      servers.push_back(sql_as_str(val));
    }
  }

  if (servers.empty()) {
    return std::nullopt;
  }

  return RoomAliasMapping{
      .room_id = room_id,
      .room_alias = alias_str,
      .servers = std::move(servers),
  };
}

std::optional<std::string> DirectoryWorkerStore::get_room_alias_creator(
    const std::string& room_alias) {
  const auto creator_val = db_pool_->simple_select_one_onecol(
      "room_aliases",
      SqlKeyValues{{"room_alias", SqlValue(room_alias)}},
      "creator",
      /*allow_none=*/false,
      "get_room_alias_creator");

  if (!creator_val.has_value()) {
    return std::nullopt;
  }
  return sql_as_opt_str(*creator_val);
}

std::vector<std::string> DirectoryWorkerStore::get_aliases_for_room(
    const std::string& room_id) {
  if (get_aliases_for_room_cache_) {
    if (auto cached = get_aliases_for_room_cache_->get(room_id);
        cached.has_value()) {
      return *cached;
    }
  }

  const auto alias_vals = db_pool_->simple_select_onecol(
      "room_aliases",
      SqlKeyValues{{"room_id", SqlValue(room_id)}},
      "room_alias",
      "get_aliases_for_room");

  std::vector<std::string> aliases;
  aliases.reserve(alias_vals.size());
  for (const auto& val : alias_vals) {
    if (!sql_is_null(val)) {
      aliases.push_back(sql_as_str(val));
    }
  }

  if (get_aliases_for_room_cache_) {
    get_aliases_for_room_cache_->set(room_id, aliases);
  }
  return aliases;
}

void DirectoryWorkerStore::create_room_alias_association(
    const pcp::types::RoomAlias& room_alias,
    const std::string& room_id,
    const std::vector<std::string>& servers,
    const std::optional<std::string>& creator) {
  const std::string alias_str = room_alias.to_string();

  auto alias_txn = [&](LoggingTransaction& txn) {
    db_pool_->simple_insert_txn(
        txn,
        "room_aliases",
        SqlKeyValues{
            {"room_alias", SqlValue(alias_str)},
            {"room_id", SqlValue(room_id)},
            {"creator",
             creator.has_value() ? SqlValue(*creator) : SqlValue(SQL_NULL)},
        });

    std::vector<SqlParams> server_rows;
    server_rows.reserve(servers.size());
    for (const auto& server : servers) {
      server_rows.push_back(SqlParams{SqlValue(alias_str), SqlValue(server)});
    }
    if (!server_rows.empty()) {
      db_pool_->simple_insert_many_txn(
          txn, "room_alias_servers", {"room_alias", "server"}, server_rows);
    }

    invalidate_cache_and_stream(
        txn, "get_aliases_for_room", CacheKey{SqlValue(room_id)});
  };

  try {
    db_pool_->run_interaction("create_room_alias_association", alias_txn);
  } catch (const IntegrityError&) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::CONFLICT,
        "Room alias " + alias_str + " already exists");
  }
}

std::optional<std::string> DirectoryWorkerStore::delete_room_alias(
    const pcp::types::RoomAlias& room_alias) {
  return db_pool_->run_interaction(
      "delete_room_alias", [&](LoggingTransaction& txn) {
        return delete_room_alias_txn(txn, room_alias);
      });
}

std::optional<std::string> DirectoryWorkerStore::delete_room_alias_txn(
    LoggingTransaction& txn, const pcp::types::RoomAlias& room_alias) {
  const std::string alias_str = room_alias.to_string();

  txn.execute("SELECT room_id FROM room_aliases WHERE room_alias = ?",
              SqlParams{SqlValue(alias_str)});

  const auto res = txn.fetchone();
  if (!res.has_value() || res->empty() || sql_is_null((*res)[0])) {
    return std::nullopt;
  }
  const std::string room_id = sql_as_str((*res)[0]);

  txn.execute("DELETE FROM room_aliases WHERE room_alias = ?",
              SqlParams{SqlValue(alias_str)});

  txn.execute("DELETE FROM room_alias_servers WHERE room_alias = ?",
              SqlParams{SqlValue(alias_str)});

  invalidate_cache_and_stream(
      txn, "get_aliases_for_room", CacheKey{SqlValue(room_id)});

  return room_id;
}

void DirectoryWorkerStore::update_aliases_for_room(
    const std::string& old_room_id,
    const std::string& new_room_id,
    const std::optional<std::string>& creator) {
  auto update_aliases_txn = [&](LoggingTransaction& txn) {
    if (creator.has_value() && !creator->empty()) {
      txn.execute(
          "UPDATE room_aliases SET room_id = ?, creator = ? WHERE room_id = ?",
          SqlParams{SqlValue(new_room_id),
                    SqlValue(*creator),
                    SqlValue(old_room_id)});
    } else {
      txn.execute("UPDATE room_aliases SET room_id = ? WHERE room_id = ?",
                  SqlParams{SqlValue(new_room_id), SqlValue(old_room_id)});
    }

    invalidate_cache_and_stream(
        txn, "get_aliases_for_room", CacheKey{SqlValue(old_room_id)});
    invalidate_cache_and_stream(
        txn, "get_aliases_for_room", CacheKey{SqlValue(new_room_id)});
  };

  db_pool_->run_interaction("_update_aliases_for_room_txn", update_aliases_txn);
}

// ============================================================================
// DirectoryStore
// ============================================================================

DirectoryStore::DirectoryStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database, clock, config, cache_invalidation_stream),
      DirectoryWorkerStore(std::move(database),
                           clock,
                           config,
                           std::move(cache_invalidation_stream)) {}

DirectoryStore::DirectoryStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database, db_conn, clock, config, cache_invalidation_stream),
      DirectoryWorkerStore(std::move(database),
                           db_conn,
                           clock,
                           config,
                           std::move(cache_invalidation_stream)) {}

DirectoryStore::DirectoryStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database, clock, server_name, cache_invalidation_stream),
      DirectoryWorkerStore(std::move(database),
                           clock,
                           std::move(server_name),
                           std::move(cache_invalidation_stream)) {}

// ============================================================================
// RejectionsStore
// ============================================================================

RejectionsStore::RejectionsStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   clock,
                   config,
                   std::move(cache_invalidation_stream)) {}

RejectionsStore::RejectionsStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)) {}

RejectionsStore::RejectionsStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   clock,
                   std::move(server_name),
                   std::move(cache_invalidation_stream)) {}

std::optional<std::string> RejectionsStore::get_rejection_reason(
    const std::string& event_id) {
  const auto val = db_pool_->simple_select_one_onecol(
      "rejections",
      SqlKeyValues{{"event_id", SqlValue(event_id)}},
      "reason",
      /*allow_none=*/true,
      "get_rejection_reason");

  if (!val.has_value()) {
    return std::nullopt;
  }
  return sql_as_opt_str(*val);
}

std::set<std::string> RejectionsStore::has_rejected_event_ids(
    const std::set<std::string>& event_ids) {
  if (event_ids.empty()) {
    return {};
  }

  SqlParams values;
  values.reserve(event_ids.size());
  for (const auto& event_id : event_ids) {
    values.emplace_back(event_id);
  }

  const auto rows = db_pool_->simple_select_many_batch(
      "rejections",
      "event_id",
      values,
      {"event_id"},
      SqlKeyValues{},
      "has_rejected_event_ids");

  std::set<std::string> rejected;
  for (const auto& row : rows) {
    if (!row.empty() && !sql_is_null(row[0])) {
      rejected.insert(sql_as_str(row[0]));
    }
  }
  return rejected;
}

std::set<std::string> RejectionsStore::has_rejected_event_ids(
    const std::vector<std::string>& event_ids) {
  if (event_ids.empty()) {
    return {};
  }

  SqlParams values;
  values.reserve(event_ids.size());
  for (const auto& event_id : event_ids) {
    values.emplace_back(event_id);
  }

  const auto rows = db_pool_->simple_select_many_batch(
      "rejections",
      "event_id",
      values,
      {"event_id"},
      SqlKeyValues{},
      "has_rejected_event_ids");

  std::set<std::string> rejected;
  for (const auto& row : rows) {
    if (!row.empty() && !sql_is_null(row[0])) {
      rejected.insert(sql_as_str(row[0]));
    }
  }
  return rejected;
}

}  // namespace pcp::storage::main
