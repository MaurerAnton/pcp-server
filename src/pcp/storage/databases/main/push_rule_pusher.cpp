#include "pcp/storage/databases/main/push_rule_pusher.hpp"

#include "pcp/api/errors.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/util/canonical_json.hpp"

#include <algorithm>
#include <stdexcept>
#include <tuple>
#include <unordered_map>
#include <unordered_set>

namespace pcp::storage::main {

namespace {

// Извлекает строковое поле из ReplicationRow по JSON-ключу или позиционному индексу.
std::optional<std::string> extract_push_replication_str(
    const ReplicationRow& row,
    std::string_view json_key,
    std::size_t positional_index) {
  if (row.data.is_object()) {
    const auto it = row.data.find(std::string(json_key));
    if (it != row.data.end() && it->is_string()) {
      return it->get<std::string>();
    }
  }
  if (positional_index < row.values.size() &&
      !sql_is_null(row.values[positional_index])) {
    return sql_as_str(row.values[positional_index]);
  }
  return std::nullopt;
}

// Промежуточная строка push_rules для сортировки по (-priority_class, -priority).
struct SortablePushRuleRow {
  std::string user_name;
  std::string rule_id;
  std::int32_t priority_class = 0;
  std::int64_t priority = 0;
  std::string conditions;
  std::string actions;
};

}  // namespace

// ============================================================================
// PusherWorkerStore
// ============================================================================

PusherWorkerStore::PusherWorkerStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      pusher_instance_name_(config.worker.instance_name),
      pusher_updates_(updates) {
  init_pusher_worker_store(db_conn, std::move(notify_replication));
}

PusherWorkerStore::PusherWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : PusherWorkerStore(std::move(database),
                        nullptr,
                        clock,
                        config,
                        updates,
                        std::move(cache_invalidation_stream),
                        std::move(notify_replication)) {}

PusherWorkerStore::PusherWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::string instance_name,
    BackgroundUpdater* updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(std::move(database),
                   clock,
                   std::move(server_name),
                   std::move(cache_invalidation_stream)),
      pusher_instance_name_(std::move(instance_name)),
      pusher_updates_(updates) {
  init_pusher_worker_store(nullptr, std::move(notify_replication));
}

void PusherWorkerStore::init_pusher_worker_store(
    LoggingDatabaseConnection* db_conn,
    util::NotifyReplicationCallback notify_replication) {
  auto init_with_conn = [&](LoggingDatabaseConnection& conn) {
    util::MultiWriterIdGeneratorOptions opts;
    opts.stream_name = "pushers";
    opts.server_name = server_name_;
    opts.instance_name = pusher_instance_name_;
    opts.tables = {
        {"pushers", "instance_name", "id"},
        {"deleted_pushers", "instance_name", "stream_id"},
    };
    opts.sequence_name = "pushers_sequence";
    opts.writers = {"master"};
    opts.positive = true;
    opts.notify_replication = notify_replication;

    pushers_id_gen_ = std::make_unique<util::MultiWriterIdGenerator>(
        conn, db_pool_.get(), std::move(opts));
  };

  if (db_conn != nullptr) {
    init_with_conn(*db_conn);
  } else {
    db_pool_->run_with_connection(init_with_conn);
  }

  user_has_pusher_cache_ =
      std::make_unique<pcp::util::caches::DeferredCache<std::string, bool>>(
          "get_if_user_has_pusher",
          *clock_,
          server_name_,
          /*max_entries=*/15000);

  register_cache(
      "get_if_user_has_pusher",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (key.empty()) {
                  user_has_pusher_cache_->invalidate_all();
                  return;
                }
                user_has_pusher_cache_->invalidate(sql_as_str(key[0]));
              },
          .invalidate_all =
              [this]() { user_has_pusher_cache_->invalidate_all(); },
      });

  if (pusher_updates_ != nullptr) {
    register_pusher_worker_background_updates(*pusher_updates_);
  }
}

void PusherWorkerStore::register_pusher_worker_background_updates(
    BackgroundUpdater& updates) {
  pusher_updates_ = &updates;

  updates.register_background_update_handler(
      "remove_deactivated_pushers",
      [this](const pcp::Json& progress, std::int64_t batch_size) {
        return this->remove_deactivated_pushers(progress, batch_size);
      });

  updates.register_background_update_handler(
      "remove_stale_pushers",
      [this](const pcp::Json& progress, std::int64_t batch_size) {
        return this->remove_stale_pushers(progress, batch_size);
      });

  updates.register_background_update_handler(
      "remove_deleted_email_pushers",
      [this](const pcp::Json& progress, std::int64_t batch_size) {
        return this->remove_deleted_email_pushers(progress, batch_size);
      });
}

std::vector<PusherConfig> PusherWorkerStore::decode_pushers_rows(
    const std::vector<SqlRow>& rows) {
  std::vector<PusherConfig> result;
  result.reserve(rows.size());

  auto logger = pcp::logging::get_logger(
      "synapse.storage.databases.main.pusher");

  for (const auto& row : rows) {
    if (row.size() < 17) {
      continue;
    }

    const std::optional<std::int64_t> id = sql_as_opt_int(row[0]);
    std::optional<pcp::Json> data_json;
    if (!sql_is_null(row[11])) {
      try {
        pcp::Json parsed = db_to_json(row[11]);
        if (!parsed.is_null()) {
          data_json = std::move(parsed);
        }
      } catch (const std::exception& ex) {
        logger->warningf("Invalid JSON in data for pusher %lld: %s, %s",
                         static_cast<long long>(id.value_or(0)),
                         sql_as_str(row[11]).c_str(),
                         ex.what());
        continue;
      }
    }

    PusherConfig cfg;
    cfg.id = id;
    cfg.user_name = sql_as_str(row[1]);
    cfg.access_token = sql_as_opt_int(row[2]);
    cfg.profile_tag = sql_as_str(row[3]);
    cfg.kind = sql_as_str(row[4]);
    cfg.app_id = sql_as_str(row[5]);
    cfg.app_display_name = sql_as_str(row[6]);
    cfg.device_display_name = sql_as_str(row[7]);
    cfg.pushkey = sql_as_str(row[8]);
    cfg.ts = sql_as_int(row[9], 0);
    cfg.lang = sql_as_opt_str(row[10]);
    cfg.data = std::move(data_json);
    cfg.last_stream_ordering = sql_as_int(row[12], 0);
    cfg.last_success = sql_as_opt_int(row[13]);
    cfg.failing_since = sql_as_opt_int(row[14]);
    // В SQLite булевы значения хранятся как целые числа; NULL трактуется как true.
    cfg.enabled = sql_as_bool(row[15], true);
    cfg.device_id = sql_as_opt_str(row[16]);

    result.push_back(std::move(cfg));
  }

  return result;
}

std::int64_t PusherWorkerStore::get_pushers_stream_token() const {
  return pushers_id_gen_->get_current_token();
}

void PusherWorkerStore::process_replication_position(
    std::string_view stream_name,
    std::string_view instance_name,
    std::int64_t token) {
  if (stream_name == PUSHERS_STREAM_NAME) {
    pushers_id_gen_->advance(instance_name, token);
  }
  SQLBaseStore::process_replication_position(stream_name, instance_name, token);
}

std::vector<PusherConfig> PusherWorkerStore::get_pushers_by_app_id_and_pushkey(
    std::string_view app_id, std::string_view pushkey) {
  return get_pushers_by(SqlKeyValues{
      {"app_id", SqlValue(std::string(app_id))},
      {"pushkey", SqlValue(std::string(pushkey))},
  });
}

std::vector<PusherConfig> PusherWorkerStore::get_pushers_by_user_id(
    std::string_view user_id) {
  return get_pushers_by(SqlKeyValues{
      {"user_name", SqlValue(std::string(user_id))},
  });
}

std::vector<PusherConfig> PusherWorkerStore::get_pushers_by(
    const SqlKeyValues& keyvalues) {
  const auto rows = db_pool_->run_interaction(
      "get_pushers_by", [&keyvalues](LoggingTransaction& txn) {
        std::string sql =
            "SELECT"
            " id, user_name, access_token, profile_tag, kind, app_id,"
            " app_display_name, device_display_name, pushkey, ts, lang, data,"
            " last_stream_ordering, last_success, failing_since,"
            " COALESCE(enabled, TRUE) AS enabled, device_id "
            "FROM pushers";

        SqlParams args;
        if (!keyvalues.empty()) {
          sql += " WHERE ";
          bool first = true;
          for (const auto& [col, val] : keyvalues) {
            validate_sql_identifier(col, "column name");
            if (!first) {
              sql += " AND ";
            }
            first = false;
            if (sql_is_null(val)) {
              sql += col + " IS NULL";
            } else {
              sql += col + " = ?";
              args.push_back(val);
            }
          }
        }

        txn.execute(sql, args);
        return txn.fetchall();
      });

  return decode_pushers_rows(rows);
}

std::vector<PusherConfig> PusherWorkerStore::get_enabled_pushers() {
  const auto rows = db_pool_->run_interaction(
      "get_enabled_pushers", [](LoggingTransaction& txn) {
        constexpr std::string_view kSql =
            "SELECT id, user_name, access_token, profile_tag, kind, app_id,"
            " app_display_name, device_display_name, pushkey, ts, lang, data,"
            " last_stream_ordering, last_success, failing_since,"
            " enabled, device_id "
            "FROM pushers WHERE COALESCE(enabled, TRUE)";
        txn.execute(kSql);
        return txn.fetchall();
      });

  return decode_pushers_rows(rows);
}

PusherUpdatesBatch PusherWorkerStore::get_all_updated_pushers_rows(
    std::string_view /*instance_name*/,
    std::int64_t last_id,
    std::int64_t current_id,
    std::int64_t limit) {
  if (last_id == current_id) {
    return PusherUpdatesBatch{
        .updates = {},
        .upper_bound = current_id,
        .limited = false,
    };
  }

  return db_pool_->run_interaction(
      "get_all_updated_pushers_rows",
      [last_id, current_id, limit](LoggingTransaction& txn) {
        std::vector<PusherUpdateRow> updates;

        constexpr std::string_view kActiveSql =
            "SELECT id, user_name, app_id, pushkey "
            "FROM pushers "
            "WHERE ? < id AND id <= ? "
            "ORDER BY id ASC LIMIT ?";
        txn.execute(kActiveSql,
                    SqlParams{SqlValue(last_id),
                              SqlValue(current_id),
                              SqlValue(limit)});
        for (const auto& row : txn.fetchall()) {
          updates.push_back(PusherUpdateRow{
              .stream_id = sql_as_int(row[0], 0),
              .user_id = sql_as_str(row[1]),
              .app_id = sql_as_str(row[2]),
              .pushkey = sql_as_str(row[3]),
              .deleted = false,
          });
        }

        constexpr std::string_view kDeletedSql =
            "SELECT stream_id, user_id, app_id, pushkey "
            "FROM deleted_pushers "
            "WHERE ? < stream_id AND stream_id <= ? "
            "ORDER BY stream_id ASC LIMIT ?";
        txn.execute(kDeletedSql,
                    SqlParams{SqlValue(last_id),
                              SqlValue(current_id),
                              SqlValue(limit)});
        for (const auto& row : txn.fetchall()) {
          updates.push_back(PusherUpdateRow{
              .stream_id = sql_as_int(row[0], 0),
              .user_id = sql_as_str(row[1]),
              .app_id = sql_as_str(row[2]),
              .pushkey = sql_as_str(row[3]),
              .deleted = true,
          });
        }

        // Упорядочиваем объединённый поток по возрастанию stream_id.
        std::sort(updates.begin(),
                  updates.end(),
                  [](const PusherUpdateRow& a, const PusherUpdateRow& b) {
                    return std::tie(
                               a.stream_id, a.user_id, a.app_id, a.pushkey, a.deleted) <
                           std::tie(
                               b.stream_id, b.user_id, b.app_id, b.pushkey, b.deleted);
                  });

        bool limited = false;
        std::int64_t upper_bound = current_id;
        if (limit > 0 && static_cast<std::int64_t>(updates.size()) >= limit) {
          limited = true;
          upper_bound = updates.back().stream_id;
        }

        return PusherUpdatesBatch{
            .updates = std::move(updates),
            .upper_bound = upper_bound,
            .limited = limited,
        };
      });
}

bool PusherWorkerStore::get_if_user_has_pusher(std::string_view user_id) {
  const std::string user_id_str(user_id);
  return user_has_pusher_cache_->get_or_compute(
      user_id_str, [this, &user_id_str]() -> bool {
        return db_pool_->run_interaction(
            "get_if_user_has_pusher",
            [&user_id_str](LoggingTransaction& txn) {
              txn.execute(
                  "SELECT 1 FROM pushers WHERE user_name = ? LIMIT 1",
                  SqlParams{SqlValue(user_id_str)});
              return txn.fetchone().has_value();
            });
      });
}

std::map<std::string, bool> PusherWorkerStore::bulk_get_if_user_has_pusher(
    const std::vector<std::string>& user_ids) {
  if (user_ids.empty()) {
    return {};
  }

  using ListFn = pcp::util::caches::CachedListFunction<std::string, bool>;
  ListFn cached_list(
      *user_has_pusher_cache_,
      [this](const ListFn::KeySet& missing) -> ListFn::ResultMap {
        ListFn::ResultMap loaded;
        loaded.reserve(missing.size());
        SqlParams user_params;
        user_params.reserve(missing.size());
        for (const auto& u : missing) {
          loaded.emplace(u, false);
          user_params.emplace_back(u);
        }

        const auto rows = db_pool_->simple_select_many_batch(
            "pushers",
            "user_name",
            user_params,
            {"user_name"},
            /*keyvalues=*/{},
            "bulk_get_if_user_has_pusher",
            /*batch_size=*/1000);
        for (const auto& row : rows) {
          loaded[sql_as_str(row[0])] = true;
        }
        return loaded;
      },
      /*default_missing_value=*/false);

  auto raw = cached_list(user_ids);
  return std::map<std::string, bool>(raw.begin(), raw.end());
}

void PusherWorkerStore::update_pusher_last_stream_ordering(
    std::string_view app_id,
    std::string_view pushkey,
    std::string_view user_id,
    std::int64_t last_stream_ordering) {
  db_pool_->simple_update_one(
      "pushers",
      SqlKeyValues{
          {"app_id", SqlValue(std::string(app_id))},
          {"pushkey", SqlValue(std::string(pushkey))},
          {"user_name", SqlValue(std::string(user_id))},
      },
      SqlKeyValues{{"last_stream_ordering", SqlValue(last_stream_ordering)}},
      "update_pusher_last_stream_ordering");
}

bool PusherWorkerStore::update_pusher_last_stream_ordering_and_success(
    std::string_view app_id,
    std::string_view pushkey,
    std::string_view user_id,
    std::int64_t last_stream_ordering,
    std::int64_t last_success) {
  const std::int64_t updated = db_pool_->simple_update(
      "pushers",
      SqlKeyValues{
          {"app_id", SqlValue(std::string(app_id))},
          {"pushkey", SqlValue(std::string(pushkey))},
          {"user_name", SqlValue(std::string(user_id))},
      },
      SqlKeyValues{
          {"last_stream_ordering", SqlValue(last_stream_ordering)},
          {"last_success", SqlValue(last_success)},
      },
      "update_pusher_last_stream_ordering_and_success");
  return updated != 0;
}

void PusherWorkerStore::update_pusher_failing_since(
    std::string_view app_id,
    std::string_view pushkey,
    std::string_view user_id,
    std::optional<std::int64_t> failing_since) {
  db_pool_->simple_update(
      "pushers",
      SqlKeyValues{
          {"app_id", SqlValue(std::string(app_id))},
          {"pushkey", SqlValue(std::string(pushkey))},
          {"user_name", SqlValue(std::string(user_id))},
      },
      SqlKeyValues{
          {"failing_since",
           failing_since.has_value() ? SqlValue(*failing_since)
                                     : SqlValue(SQL_NULL)},
      },
      "update_pusher_failing_since");
}

std::map<std::string, ThrottleParams>
PusherWorkerStore::get_throttle_params_by_room(std::int64_t pusher_id) {
  const auto rows = db_pool_->simple_select_list(
      "pusher_throttle",
      SqlKeyValues{{"pusher", SqlValue(pusher_id)}},
      {"room_id", "last_sent_ts", "throttle_ms"},
      "get_throttle_params_by_room");

  std::map<std::string, ThrottleParams> params_by_room;
  for (const auto& row : rows) {
    params_by_room[sql_as_str(row[0])] = ThrottleParams{
        .last_sent_ts = sql_as_int(row[1], 0),
        .throttle_ms = sql_as_int(row[2], 0),
    };
  }
  return params_by_room;
}

void PusherWorkerStore::set_throttle_params(std::int64_t pusher_id,
                                            std::string_view room_id,
                                            const ThrottleParams& params) {
  db_pool_->simple_upsert(
      "pusher_throttle",
      SqlKeyValues{
          {"pusher", SqlValue(pusher_id)},
          {"room_id", SqlValue(std::string(room_id))},
      },
      SqlKeyValues{
          {"last_sent_ts", SqlValue(params.last_sent_ts)},
          {"throttle_ms", SqlValue(params.throttle_ms)},
      },
      /*insertion_values=*/{},
      /*where_clause=*/"",
      "set_throttle_params");
}

void PusherWorkerStore::invalidate_user_has_pusher_cache_and_stream_txn(
    LoggingTransaction& txn, const std::string& user_id) {
  txn.call_after([this, user_id]() {
    user_has_pusher_cache_->invalidate(user_id);
    stream_cache_invalidation(
        "get_if_user_has_pusher", CacheKey{SqlValue(user_id)});
  });
}

std::int64_t PusherWorkerStore::remove_deactivated_pushers(
    const pcp::Json& progress, std::int64_t batch_size) {
  const std::string last_user =
      progress.is_object() && progress.contains("last_user") &&
              progress["last_user"].is_string()
          ? progress["last_user"].get<std::string>()
          : std::string{};

  const std::int64_t number_deleted = db_pool_->run_interaction(
      "_remove_deactivated_pushers",
      [this, &last_user, batch_size](LoggingTransaction& txn) -> std::int64_t {
        constexpr std::string_view kSql =
            "SELECT name FROM users "
            "WHERE deactivated = ? AND name > ? "
            "ORDER BY name ASC "
            "LIMIT ?";
        txn.execute(kSql,
                    SqlParams{SqlValue(static_cast<std::int64_t>(1)),
                              SqlValue(last_user),
                              SqlValue(batch_size)});

        SqlParams users;
        std::string last_processed_user;
        for (const auto& row : txn.fetchall()) {
          last_processed_user = sql_as_str(row[0]);
          users.emplace_back(last_processed_user);
        }

        if (!users.empty()) {
          db_pool_->simple_delete_many_txn(
              txn, "pushers", "user_name", users, SqlKeyValues{});
          if (pusher_updates_ != nullptr) {
            pusher_updates_->background_update_progress_txn(
                txn,
                "remove_deactivated_pushers",
                pcp::Json{{"last_user", last_processed_user}});
          }
        }

        return static_cast<std::int64_t>(users.size());
      });

  if (number_deleted < batch_size && pusher_updates_ != nullptr) {
    pusher_updates_->end_background_update("remove_deactivated_pushers");
  }
  return number_deleted;
}

std::int64_t PusherWorkerStore::remove_stale_pushers(const pcp::Json& progress,
                                                     std::int64_t batch_size) {
  const std::int64_t last_pusher =
      progress.is_object() && progress.contains("last_pusher") &&
              progress["last_pusher"].is_number_integer()
          ? progress["last_pusher"].get<std::int64_t>()
          : 0;

  const std::int64_t number_processed = db_pool_->run_interaction(
      "_remove_stale_pushers",
      [this, last_pusher, batch_size](LoggingTransaction& txn) -> std::int64_t {
        constexpr std::string_view kSql =
            "SELECT p.id, access_token FROM pushers AS p "
            "LEFT JOIN access_tokens AS a ON (p.access_token = a.id) "
            "WHERE p.id > ? "
            "ORDER BY p.id ASC "
            "LIMIT ?";
        txn.execute(kSql, SqlParams{SqlValue(last_pusher), SqlValue(batch_size)});
        const auto rows = txn.fetchall();

        SqlParams to_delete;
        std::int64_t last_id = 0;
        for (const auto& row : rows) {
          const std::int64_t pusher_id = sql_as_int(row[0], 0);
          last_id = pusher_id;
          if (sql_is_null(row[1])) {
            to_delete.emplace_back(pusher_id);
          }
        }

        if (!to_delete.empty()) {
          db_pool_->simple_delete_many_txn(
              txn, "pushers", "id", to_delete, SqlKeyValues{});
        }

        if (!rows.empty() && pusher_updates_ != nullptr) {
          pusher_updates_->background_update_progress_txn(
              txn, "remove_stale_pushers", pcp::Json{{"last_pusher", last_id}});
        }

        return static_cast<std::int64_t>(rows.size());
      });

  if (number_processed < batch_size && pusher_updates_ != nullptr) {
    pusher_updates_->end_background_update("remove_stale_pushers");
  }
  return number_processed;
}

std::int64_t PusherWorkerStore::remove_deleted_email_pushers(
    const pcp::Json& progress, std::int64_t batch_size) {
  const std::int64_t last_pusher =
      progress.is_object() && progress.contains("last_pusher") &&
              progress["last_pusher"].is_number_integer()
          ? progress["last_pusher"].get<std::int64_t>()
          : 0;

  const std::int64_t number_deleted = db_pool_->run_interaction(
      "_remove_deleted_email_pushers",
      [this, last_pusher, batch_size](LoggingTransaction& txn) -> std::int64_t {
        constexpr std::string_view kSql =
            "SELECT p.id, p.user_name, p.app_id, p.pushkey "
            "FROM pushers AS p "
            "LEFT JOIN user_threepids AS t "
            " ON t.user_id = p.user_name"
            " AND t.medium = 'email'"
            " AND t.address = p.pushkey "
            "WHERE t.user_id IS NULL"
            " AND p.app_id = 'm.email'"
            " AND p.id > ? "
            "ORDER BY p.id ASC "
            "LIMIT ?";
        txn.execute(kSql, SqlParams{SqlValue(last_pusher), SqlValue(batch_size)});
        const auto rows = txn.fetchall();

        std::optional<std::int64_t> last;
        std::int64_t num_deleted = 0;
        for (const auto& row : rows) {
          last = sql_as_int(row[0], 0);
          ++num_deleted;
          db_pool_->simple_delete_txn(
              txn,
              "pushers",
              SqlKeyValues{
                  {"user_name", SqlValue(sql_as_str(row[1]))},
                  {"app_id", SqlValue(sql_as_str(row[2]))},
                  {"pushkey", SqlValue(sql_as_str(row[3]))},
              });
        }

        if (last.has_value() && pusher_updates_ != nullptr) {
          pusher_updates_->background_update_progress_txn(
              txn,
              "remove_deleted_email_pushers",
              pcp::Json{{"last_pusher", *last}});
        }

        return num_deleted;
      });

  if (number_deleted < batch_size && pusher_updates_ != nullptr) {
    pusher_updates_->end_background_update("remove_deleted_email_pushers");
  }
  return number_deleted;
}

// ============================================================================
// PusherBackgroundUpdatesStore
// ============================================================================

PusherBackgroundUpdatesStore::PusherBackgroundUpdatesStore(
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
      pusher_bg_updates_(updates) {
  if (pusher_bg_updates_ != nullptr) {
    register_pusher_background_updates(*pusher_bg_updates_);
  }
}

PusherBackgroundUpdatesStore::PusherBackgroundUpdatesStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : PusherBackgroundUpdatesStore(std::move(database),
                                   nullptr,
                                   clock,
                                   config,
                                   updates,
                                   std::move(cache_invalidation_stream)) {}

PusherBackgroundUpdatesStore::PusherBackgroundUpdatesStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    BackgroundUpdater* updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   clock,
                   std::move(server_name),
                   std::move(cache_invalidation_stream)),
      pusher_bg_updates_(updates) {
  if (pusher_bg_updates_ != nullptr) {
    register_pusher_background_updates(*pusher_bg_updates_);
  }
}

void PusherBackgroundUpdatesStore::register_pusher_background_updates(
    BackgroundUpdater& updates) {
  pusher_bg_updates_ = &updates;

  updates.register_background_update_handler(
      "set_device_id_for_pushers",
      [this](const pcp::Json& progress, std::int64_t batch_size) {
        return this->set_device_id_for_pushers(progress, batch_size);
      });
}

std::int64_t PusherBackgroundUpdatesStore::set_device_id_for_pushers(
    const pcp::Json& progress, std::int64_t batch_size) {
  const std::int64_t last_pusher_id =
      progress.is_object() && progress.contains("pusher_id") &&
              progress["pusher_id"].is_number_integer()
          ? progress["pusher_id"].get<std::int64_t>()
          : 0;

  const std::int64_t nb_processed = db_pool_->run_interaction(
      "set_device_id_for_pushers",
      [this, last_pusher_id, batch_size](LoggingTransaction& txn) -> std::int64_t {
        constexpr std::string_view kSql =
            "SELECT"
            " p.id AS pusher_id,"
            " p.device_id AS pusher_device_id,"
            " at.device_id AS token_device_id "
            "FROM pushers AS p "
            "LEFT JOIN access_tokens AS at"
            " ON p.access_token = at.id "
            "WHERE p.access_token IS NOT NULL"
            " AND p.id > ? "
            "ORDER BY p.id "
            "LIMIT ?";
        txn.execute(
            kSql, SqlParams{SqlValue(last_pusher_id), SqlValue(batch_size)});
        const auto rows = txn.fetchall();
        if (rows.empty()) {
          return 0;
        }

        std::vector<SqlParams> key_values;
        std::vector<SqlParams> value_values;
        key_values.reserve(rows.size());
        value_values.reserve(rows.size());

        std::int64_t max_id = 0;
        for (const auto& row : rows) {
          const std::int64_t pusher_id = sql_as_int(row[0], 0);
          max_id = pusher_id;
          const auto pusher_device_id = sql_as_opt_str(row[1]);
          const auto token_device_id = sql_as_opt_str(row[2]);

          // Сохраняем существующий непустой device_id, иначе берём device_id токена,
          // а столбец access_token сбрасываем в NULL.
          SqlValue resolved_device_id(SQL_NULL);
          if (pusher_device_id.has_value() && !pusher_device_id->empty()) {
            resolved_device_id = SqlValue(*pusher_device_id);
          } else if (token_device_id.has_value()) {
            resolved_device_id = SqlValue(*token_device_id);
          }

          key_values.push_back(SqlParams{SqlValue(pusher_id)});
          value_values.push_back(SqlParams{resolved_device_id, SqlValue(SQL_NULL)});
        }

        db_pool_->simple_update_many_txn(
            txn,
            "pushers",
            {"id"},
            key_values,
            {"device_id", "access_token"},
            value_values);

        if (pusher_bg_updates_ != nullptr) {
          pusher_bg_updates_->background_update_progress_txn(
              txn, "set_device_id_for_pushers", pcp::Json{{"pusher_id", max_id}});
        }

        return static_cast<std::int64_t>(rows.size());
      });

  if (nb_processed < batch_size && pusher_bg_updates_ != nullptr) {
    pusher_bg_updates_->end_background_update("set_device_id_for_pushers");
  }

  return nb_processed;
}

// ============================================================================
// PusherStore
// ============================================================================

PusherStore::PusherStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(database, db_conn, clock, config, cache_invalidation_stream),
      PusherWorkerStore(database,
                        db_conn,
                        clock,
                        config,
                        updates,
                        cache_invalidation_stream,
                        std::move(notify_replication)),
      PusherBackgroundUpdatesStore(std::move(database),
                                   db_conn,
                                   clock,
                                   config,
                                   updates,
                                   std::move(cache_invalidation_stream)) {}

PusherStore::PusherStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : PusherStore(std::move(database),
                  nullptr,
                  clock,
                  config,
                  updates,
                  std::move(cache_invalidation_stream),
                  std::move(notify_replication)) {}

PusherStore::PusherStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::string instance_name,
    BackgroundUpdater* updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(database, clock, server_name, cache_invalidation_stream),
      PusherWorkerStore(database,
                        clock,
                        server_name,
                        std::move(instance_name),
                        updates,
                        cache_invalidation_stream,
                        std::move(notify_replication)),
      PusherBackgroundUpdatesStore(std::move(database),
                                   clock,
                                   std::move(server_name),
                                   updates,
                                   std::move(cache_invalidation_stream)) {}

void PusherStore::add_pusher(
    std::string_view user_id,
    std::string_view kind,
    std::string_view app_id,
    std::string_view app_display_name,
    std::string_view device_display_name,
    std::string_view pushkey,
    std::int64_t pushkey_ts,
    const std::optional<std::string>& lang,
    const std::optional<pcp::Json>& data,
    std::int64_t last_stream_ordering,
    std::string_view profile_tag,
    bool enabled,
    const std::optional<std::string>& device_id,
    std::optional<std::int64_t> access_token_id) {
  const std::string user_id_str(user_id);
  const std::string encoded_data =
      data.has_value() ? pcp::util::encode_json(*data) : std::string("null");

  auto stream_id_guard = pushers_id_gen_->get_next();
  const std::int64_t stream_id = stream_id_guard.id();

  db_pool_->simple_upsert(
      "pushers",
      SqlKeyValues{
          {"app_id", SqlValue(std::string(app_id))},
          {"pushkey", SqlValue(std::string(pushkey))},
          {"user_name", SqlValue(user_id_str)},
      },
      SqlKeyValues{
          {"kind", SqlValue(std::string(kind))},
          {"app_display_name", SqlValue(std::string(app_display_name))},
          {"device_display_name", SqlValue(std::string(device_display_name))},
          {"ts", SqlValue(pushkey_ts)},
          {"lang", lang.has_value() ? SqlValue(*lang) : SqlValue(SQL_NULL)},
          {"data", SqlValue(encoded_data)},
          {"last_stream_ordering", SqlValue(last_stream_ordering)},
          {"profile_tag", SqlValue(std::string(profile_tag))},
          {"id", SqlValue(stream_id)},
          {"instance_name", SqlValue(pusher_instance_name_)},
          {"enabled", SqlValue(enabled)},
          {"device_id",
           device_id.has_value() ? SqlValue(*device_id) : SqlValue(SQL_NULL)},
          {"access_token",
           access_token_id.has_value() ? SqlValue(*access_token_id)
                                       : SqlValue(SQL_NULL)},
      },
      /*insertion_values=*/{},
      /*where_clause=*/"",
      "add_pusher");

  const auto user_has_pusher = user_has_pusher_cache_->get_immediate(
      user_id_str, /*update_metrics=*/false);
  if (!user_has_pusher.has_value() || !(*user_has_pusher)) {
    db_pool_->run_interaction(
        "add_pusher", [this, &user_id_str](LoggingTransaction& txn) {
          invalidate_user_has_pusher_cache_and_stream_txn(txn, user_id_str);
        });
  }
}

void PusherStore::add_pusher(const PusherConfig& config) {
  add_pusher(config.user_name,
             config.kind,
             config.app_id,
             config.app_display_name,
             config.device_display_name,
             config.pushkey,
             config.ts,
             config.lang,
             config.data,
             config.last_stream_ordering,
             config.profile_tag,
             config.enabled,
             config.device_id,
             config.access_token);
}

void PusherStore::delete_pusher_by_app_id_pushkey_user_id(
    std::string_view app_id,
    std::string_view pushkey,
    std::string_view user_id) {
  const std::string app_id_str(app_id);
  const std::string pushkey_str(pushkey);
  const std::string user_id_str(user_id);

  auto stream_id_guard = pushers_id_gen_->get_next();
  const std::int64_t stream_id = stream_id_guard.id();

  db_pool_->run_interaction(
      "delete_pusher",
      [this, &app_id_str, &pushkey_str, &user_id_str, stream_id](
          LoggingTransaction& txn) {
        invalidate_user_has_pusher_cache_and_stream_txn(txn, user_id_str);

        db_pool_->simple_delete_txn(
            txn,
            "pushers",
            SqlKeyValues{
                {"app_id", SqlValue(app_id_str)},
                {"pushkey", SqlValue(pushkey_str)},
                {"user_name", SqlValue(user_id_str)},
            });

        db_pool_->simple_insert_txn(
            txn,
            "deleted_pushers",
            SqlKeyValues{
                {"stream_id", SqlValue(stream_id)},
                {"instance_name", SqlValue(pusher_instance_name_)},
                {"app_id", SqlValue(app_id_str)},
                {"pushkey", SqlValue(pushkey_str)},
                {"user_id", SqlValue(user_id_str)},
            });
      });
}

void PusherStore::delete_all_pushers_for_user(std::string_view user_id) {
  const std::string user_id_str(user_id);
  const auto pushers = get_pushers_by_user_id(user_id_str);

  auto stream_ids_guard = pushers_id_gen_->get_next_mult(pushers.size());
  const auto& stream_ids = stream_ids_guard.ids();

  db_pool_->run_interaction(
      "delete_all_pushers_for_user",
      [this, &user_id_str, &pushers, &stream_ids](LoggingTransaction& txn) {
        invalidate_user_has_pusher_cache_and_stream_txn(txn, user_id_str);

        db_pool_->simple_delete_txn(
            txn, "pushers", SqlKeyValues{{"user_name", SqlValue(user_id_str)}});

        if (!pushers.empty()) {
          std::vector<SqlParams> deleted_values;
          deleted_values.reserve(pushers.size());
          for (std::size_t i = 0; i < pushers.size() && i < stream_ids.size();
               ++i) {
            deleted_values.push_back(SqlParams{
                SqlValue(stream_ids[i]),
                SqlValue(pusher_instance_name_),
                SqlValue(pushers[i].app_id),
                SqlValue(pushers[i].pushkey),
                SqlValue(user_id_str),
            });
          }

          db_pool_->simple_insert_many_txn(
              txn,
              "deleted_pushers",
              {"stream_id", "instance_name", "app_id", "pushkey", "user_id"},
              deleted_values);
        }
      });
}

// ============================================================================
// Свободные функции push_rules
// ============================================================================

FilteredPushRules load_rules(
    const std::vector<RawPushRuleRow>& rawrules,
    const std::map<std::string, bool>& enabled_map,
    const config::ExperimentalConfig& experimental_config) {
  std::vector<PushRule> ruleslist;
  ruleslist.reserve(rawrules.size());
  for (const auto& rawrule : rawrules) {
    ruleslist.push_back(PushRule::from_db(
        rawrule.rule_id,
        rawrule.priority_class,
        rawrule.conditions,
        rawrule.actions));
  }
  return filter_push_rules(
      PushRules(std::move(ruleslist)), enabled_map, experimental_config);
}

FilteredPushRules filter_push_rules(
    PushRules push_rules,
    std::map<std::string, bool> enabled_map,
    const config::ExperimentalConfig& experimental_config) {
  return FilteredPushRules(
      std::move(push_rules), std::move(enabled_map), experimental_config);
}

std::size_t push_rule_size_for_limits(
    std::string_view conditions_json, std::string_view actions_json) noexcept {
  return conditions_json.size() + actions_json.size();
}

// ============================================================================
// PushRulesWorkerStore
// ============================================================================

PushRulesWorkerStore::PushRulesWorkerStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    util::AbstractStreamIdGenerator* stream_id_gen,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      push_rules_instance_name_(config.worker.instance_name),
      push_rules_limits_(config.push_rules.limits),
      experimental_config_(config.experimental),
      stream_id_gen_(stream_id_gen) {
  init_push_rules_worker_store(
      db_conn, config.worker.writers.push_rules, std::move(notify_replication));
}

PushRulesWorkerStore::PushRulesWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    util::AbstractStreamIdGenerator* stream_id_gen,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : PushRulesWorkerStore(std::move(database),
                           nullptr,
                           clock,
                           config,
                           stream_id_gen,
                           std::move(cache_invalidation_stream),
                           std::move(notify_replication)) {}

PushRulesWorkerStore::PushRulesWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::string instance_name,
    std::vector<std::string> writers,
    config::PushRulesLimitsConfig push_rules_limits,
    config::ExperimentalConfig experimental_config,
    util::AbstractStreamIdGenerator* stream_id_gen,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(std::move(database),
                   clock,
                   std::move(server_name),
                   std::move(cache_invalidation_stream)),
      push_rules_instance_name_(std::move(instance_name)),
      push_rules_limits_(push_rules_limits),
      experimental_config_(std::move(experimental_config)),
      stream_id_gen_(stream_id_gen) {
  init_push_rules_worker_store(
      nullptr, std::move(writers), std::move(notify_replication));
}

void PushRulesWorkerStore::init_push_rules_worker_store(
    LoggingDatabaseConnection* db_conn,
    std::vector<std::string> writers,
    util::NotifyReplicationCallback notify_replication) {
  is_push_writer_ = std::find(writers.begin(),
                              writers.end(),
                              push_rules_instance_name_) != writers.end();

  auto init_with_conn = [&](LoggingDatabaseConnection& conn) {
    util::MultiWriterIdGeneratorOptions opts;
    opts.stream_name = "push_rules_stream";
    opts.server_name = server_name_;
    opts.instance_name = push_rules_instance_name_;
    opts.tables = {{"push_rules_stream", "instance_name", "stream_id"}};
    opts.sequence_name = "push_rules_stream_sequence";
    opts.writers = writers;
    opts.positive = true;
    opts.notify_replication = notify_replication;

    push_rules_stream_id_gen_ = std::make_unique<util::MultiWriterIdGenerator>(
        conn, db_pool_.get(), std::move(opts));

    auto [prefill, push_rules_id] = db_pool_->get_cache_dict(
        conn,
        "push_rules_stream",
        "user_id",
        "stream_id",
        get_max_push_rules_stream_id());

    push_rules_stream_cache_ =
        std::make_unique<pcp::util::caches::StreamChangeCache>(
            "PushRulesStreamChangeCache",
            server_name_,
            push_rules_id,
            /*max_size=*/10000,
            prefill);

    push_rule_id_gen_ =
        std::make_unique<util::IdGenerator>(conn, "push_rules", "id");
    push_rules_enable_id_gen_ =
        std::make_unique<util::IdGenerator>(conn, "push_rules_enable", "id");
  };

  if (db_conn != nullptr) {
    init_with_conn(*db_conn);
  } else {
    db_pool_->run_with_connection(init_with_conn);
  }

  push_rules_for_user_cache_ = std::make_unique<
      pcp::util::caches::DeferredCache<std::string, FilteredPushRules>>(
      "get_push_rules_for_user",
      *clock_,
      server_name_,
      /*max_entries=*/5000);

  register_cache(
      "get_push_rules_for_user",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (key.empty()) {
                  push_rules_for_user_cache_->invalidate_all();
                  return;
                }
                push_rules_for_user_cache_->invalidate(sql_as_str(key[0]));
              },
          .invalidate_all =
              [this]() { push_rules_for_user_cache_->invalidate_all(); },
      });
}

std::int64_t PushRulesWorkerStore::get_max_push_rules_stream_id() const {
  return push_rules_stream_id_gen_->get_current_token();
}

std::int64_t PushRulesWorkerStore::get_current_event_stream_token() const {
  if (stream_id_gen_ != nullptr) {
    return stream_id_gen_->get_current_token();
  }
  return db_pool_->run_interaction(
      "push_rules_get_current_event_stream_token", [](LoggingTransaction& txn) {
        txn.execute("SELECT COALESCE(MAX(stream_ordering), 0) FROM events");
        const auto row = txn.fetchone();
        if (!row.has_value() || row->empty()) {
          return static_cast<std::int64_t>(0);
        }
        return sql_as_int((*row)[0], 0);
      });
}

void PushRulesWorkerStore::process_replication_rows(
    std::string_view stream_name,
    std::string_view instance_name,
    std::int64_t token,
    const std::vector<ReplicationRow>& rows) {
  if (stream_name == PUSH_RULES_STREAM_NAME) {
    push_rules_stream_id_gen_->advance(instance_name, token);
    for (const auto& row : rows) {
      if (const auto user_id =
              extract_push_replication_str(row, "user_id", 0)) {
        push_rules_for_user_cache_->invalidate(*user_id);
        push_rules_stream_cache_->entity_has_changed(*user_id, token);
      }
    }
  }
  SQLBaseStore::process_replication_rows(stream_name, instance_name, token, rows);
}

void PushRulesWorkerStore::process_replication_position(
    std::string_view stream_name,
    std::string_view instance_name,
    std::int64_t token) {
  if (stream_name == PUSH_RULES_STREAM_NAME) {
    push_rules_stream_id_gen_->advance(instance_name, token);
  }
  SQLBaseStore::process_replication_position(stream_name, instance_name, token);
}

FilteredPushRules PushRulesWorkerStore::get_push_rules_for_user(
    std::string_view user_id) {
  const std::string user_id_str(user_id);
  return push_rules_for_user_cache_->get_or_compute(
      user_id_str, [this, &user_id_str]() -> FilteredPushRules {
        const auto rows = db_pool_->simple_select_list(
            "push_rules",
            SqlKeyValues{{"user_name", SqlValue(user_id_str)}},
            {"rule_id", "priority_class", "priority", "conditions", "actions"},
            "get_push_rules_for_user");

        std::vector<SortablePushRuleRow> sorted_rows;
        sorted_rows.reserve(rows.size());
        for (const auto& row : rows) {
          sorted_rows.push_back(SortablePushRuleRow{
              .user_name = user_id_str,
              .rule_id = sql_as_str(row[0]),
              .priority_class = static_cast<std::int32_t>(sql_as_int(row[1], 0)),
              .priority = sql_as_int(row[2], 0),
              .conditions = sql_as_str(row[3]),
              .actions = sql_as_str(row[4]),
          });
        }

        // Сортируем по убыванию priority_class, затем по убыванию priority.
        std::stable_sort(
            sorted_rows.begin(),
            sorted_rows.end(),
            [](const SortablePushRuleRow& a, const SortablePushRuleRow& b) {
              if (a.priority_class != b.priority_class) {
                return a.priority_class > b.priority_class;
              }
              return a.priority > b.priority;
            });

        std::vector<RawPushRuleRow> rawrules;
        rawrules.reserve(sorted_rows.size());
        for (auto& row : sorted_rows) {
          rawrules.push_back(RawPushRuleRow{
              .rule_id = std::move(row.rule_id),
              .priority_class = row.priority_class,
              .conditions = std::move(row.conditions),
              .actions = std::move(row.actions),
          });
        }

        const auto enabled_map = get_push_rules_enabled_for_user(user_id_str);
        return load_rules(rawrules, enabled_map, experimental_config_);
      });
}

std::map<std::string, bool>
PushRulesWorkerStore::get_push_rules_enabled_for_user(std::string_view user_id) {
  const auto results = db_pool_->simple_select_list(
      "push_rules_enable",
      SqlKeyValues{{"user_name", SqlValue(std::string(user_id))}},
      {"rule_id", "enabled"},
      "get_push_rules_enabled_for_user");

  std::map<std::string, bool> enabled_map;
  for (const auto& row : results) {
    enabled_map[sql_as_str(row[0])] = sql_as_bool(row[1], false);
  }
  return enabled_map;
}

bool PushRulesWorkerStore::have_push_rules_changed_for_user(
    std::string_view user_id, std::int64_t last_id) {
  const std::string user_id_str(user_id);
  if (!push_rules_stream_cache_->has_entity_changed(user_id_str, last_id)) {
    return false;
  }

  return db_pool_->run_interaction(
      "have_push_rules_changed",
      [&user_id_str, last_id](LoggingTransaction& txn) {
        constexpr std::string_view kSql =
            "SELECT COUNT(stream_id) FROM push_rules_stream "
            "WHERE user_id = ? AND ? < stream_id";
        txn.execute(kSql, SqlParams{SqlValue(user_id_str), SqlValue(last_id)});
        const auto row = txn.fetchone();
        return row.has_value() && !row->empty() && sql_as_int((*row)[0], 0) > 0;
      });
}

std::map<std::string, FilteredPushRules>
PushRulesWorkerStore::bulk_get_push_rules(
    const std::vector<std::string>& user_ids) {
  if (user_ids.empty()) {
    return {};
  }

  const FilteredPushRules default_empty =
      load_rules({}, {}, experimental_config_);

  using ListFn =
      pcp::util::caches::CachedListFunction<std::string, FilteredPushRules>;
  ListFn cached_list(
      *push_rules_for_user_cache_,
      [this](const ListFn::KeySet& missing) -> ListFn::ResultMap {
        std::vector<std::string> missing_vec(missing.begin(), missing.end());
        SqlParams user_params;
        user_params.reserve(missing_vec.size());
        std::unordered_map<std::string, std::vector<RawPushRuleRow>> raw_rules;
        raw_rules.reserve(missing_vec.size());
        for (const auto& u : missing_vec) {
          user_params.emplace_back(u);
          raw_rules.try_emplace(u);
        }

        const auto rows = db_pool_->simple_select_many_batch(
            "push_rules",
            "user_name",
            user_params,
            {"user_name",
             "rule_id",
             "priority_class",
             "priority",
             "conditions",
             "actions"},
            /*keyvalues=*/{},
            "bulk_get_push_rules",
            /*batch_size=*/1000);

        const auto enabled_map_by_user =
            bulk_get_push_rules_enabled(missing_vec);

        std::vector<SortablePushRuleRow> sorted_rows;
        sorted_rows.reserve(rows.size());
        for (const auto& row : rows) {
          sorted_rows.push_back(SortablePushRuleRow{
              .user_name = sql_as_str(row[0]),
              .rule_id = sql_as_str(row[1]),
              .priority_class =
                  static_cast<std::int32_t>(sql_as_int(row[2], 0)),
              .priority = sql_as_int(row[3], 0),
              .conditions = sql_as_str(row[4]),
              .actions = sql_as_str(row[5]),
          });
        }

        // Сортируем по убыванию priority_class, затем по убыванию priority.
        std::stable_sort(
            sorted_rows.begin(),
            sorted_rows.end(),
            [](const SortablePushRuleRow& a, const SortablePushRuleRow& b) {
              if (a.priority_class != b.priority_class) {
                return a.priority_class > b.priority_class;
              }
              return a.priority > b.priority;
            });

        for (auto& row : sorted_rows) {
          raw_rules[row.user_name].push_back(RawPushRuleRow{
              .rule_id = std::move(row.rule_id),
              .priority_class = row.priority_class,
              .conditions = std::move(row.conditions),
              .actions = std::move(row.actions),
          });
        }

        static const std::map<std::string, bool> kEmptyEnabled;
        ListFn::ResultMap results;
        results.reserve(raw_rules.size());
        for (const auto& [user_id, rules] : raw_rules) {
          const auto it = enabled_map_by_user.find(user_id);
          const auto& enabled_map = (it != enabled_map_by_user.end())
                                        ? it->second
                                        : kEmptyEnabled;
          results.emplace(
              user_id, load_rules(rules, enabled_map, experimental_config_));
        }
        return results;
      },
      default_empty);

  auto raw = cached_list(user_ids);
  return std::map<std::string, FilteredPushRules>(raw.begin(), raw.end());
}

std::map<std::string, std::map<std::string, bool>>
PushRulesWorkerStore::bulk_get_push_rules_enabled(
    const std::vector<std::string>& user_ids) {
  if (user_ids.empty()) {
    return {};
  }

  std::map<std::string, std::map<std::string, bool>> results;
  SqlParams user_params;
  user_params.reserve(user_ids.size());
  for (const auto& user_id : user_ids) {
    results.try_emplace(user_id);
    user_params.emplace_back(user_id);
  }

  const auto rows = db_pool_->simple_select_many_batch(
      "push_rules_enable",
      "user_name",
      user_params,
      {"user_name", "rule_id", "enabled"},
      /*keyvalues=*/{},
      "bulk_get_push_rules_enabled",
      /*batch_size=*/1000);

  for (const auto& row : rows) {
    results[sql_as_str(row[0])][sql_as_str(row[1])] =
        sql_as_bool(row[2], false);
  }
  return results;
}

PushRuleUpdatesBatch PushRulesWorkerStore::get_all_push_rule_updates(
    std::string_view /*instance_name*/,
    std::int64_t last_id,
    std::int64_t current_id,
    std::int64_t limit) {
  if (last_id == current_id) {
    return PushRuleUpdatesBatch{
        .updates = {},
        .upper_bound = current_id,
        .limited = false,
    };
  }

  return db_pool_->run_interaction(
      "get_all_push_rule_updates",
      [last_id, current_id, limit](LoggingTransaction& txn) {
        constexpr std::string_view kSql =
            "SELECT stream_id, user_id "
            "FROM push_rules_stream "
            "WHERE ? < stream_id AND stream_id <= ? "
            "ORDER BY stream_id ASC "
            "LIMIT ?";
        txn.execute(kSql,
                    SqlParams{SqlValue(last_id),
                              SqlValue(current_id),
                              SqlValue(limit)});

        std::vector<PushRuleUpdateRow> updates;
        for (const auto& row : txn.fetchall()) {
          updates.push_back(PushRuleUpdateRow{
              .stream_id = sql_as_int(row[0], 0),
              .user_id = sql_as_str(row[1]),
          });
        }

        bool limited = false;
        std::int64_t upper_bound = current_id;
        if (limit > 0 && static_cast<std::int64_t>(updates.size()) == limit) {
          limited = true;
          upper_bound = updates.back().stream_id;
        }

        return PushRuleUpdatesBatch{
            .updates = std::move(updates),
            .upper_bound = upper_bound,
            .limited = limited,
        };
      });
}

void PushRulesWorkerStore::add_push_rule(
    std::string_view user_id,
    std::string_view rule_id,
    std::int32_t priority_class,
    const std::vector<pcp::Json>& conditions,
    const std::vector<pcp::Json>& actions,
    const std::optional<std::string>& before,
    const std::optional<std::string>& after) {
  if (!is_push_writer_) {
    throw std::runtime_error("Not a push writer");
  }

  pcp::Json conditions_arr = pcp::Json::array();
  for (const auto& c : conditions) {
    conditions_arr.push_back(c);
  }
  pcp::Json actions_arr = pcp::Json::array();
  for (const auto& a : actions) {
    actions_arr.push_back(a);
  }

  const std::string conditions_json = pcp::util::encode_json(conditions_arr);
  const std::string actions_json = pcp::util::encode_json(actions_arr);

  const std::size_t rule_id_len = rule_id.size();
  if (static_cast<std::int64_t>(rule_id_len) >
      push_rules_limits_.rule_id_length) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::REQUEST_ENTITY_TOO_LARGE,
        "Push rule ID length exceeds server limit (" +
            std::to_string(rule_id_len) + " bytes > " +
            std::to_string(push_rules_limits_.rule_id_length) + " bytes).",
        pcp::api::Codes::UNKNOWN);
  }

  const std::size_t rule_body_size =
      push_rule_size_for_limits(conditions_json, actions_json);
  if (static_cast<std::int64_t>(rule_body_size) >
      push_rules_limits_.rule_size) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::REQUEST_ENTITY_TOO_LARGE,
        "Push rule size exceeds server limit (" +
            std::to_string(rule_body_size) + " bytes > " +
            std::to_string(push_rules_limits_.rule_size) + " bytes).",
        pcp::api::Codes::UNKNOWN);
  }

  const std::string user_id_str(user_id);
  const std::string rule_id_str(rule_id);
  const bool has_relative = (before.has_value() && !before->empty()) ||
                            (after.has_value() && !after->empty());

  auto stream_id_guard = push_rules_stream_id_gen_->get_next();
  const std::int64_t stream_id = stream_id_guard.id();
  const std::int64_t event_stream_ordering = get_current_event_stream_token();

  if (has_relative) {
    db_pool_->run_interaction(
        "_add_push_rule_relative_txn",
        [this,
         stream_id,
         event_stream_ordering,
         &user_id_str,
         &rule_id_str,
         priority_class,
         &conditions_json,
         &actions_json,
         &before,
         &after](LoggingTransaction& txn) {
          add_push_rule_relative_txn(txn,
                                     stream_id,
                                     event_stream_ordering,
                                     user_id_str,
                                     rule_id_str,
                                     priority_class,
                                     conditions_json,
                                     actions_json,
                                     before,
                                     after);
        });
  } else {
    db_pool_->run_interaction(
        "_add_push_rule_highest_priority_txn",
        [this,
         stream_id,
         event_stream_ordering,
         &user_id_str,
         &rule_id_str,
         priority_class,
         &conditions_json,
         &actions_json](LoggingTransaction& txn) {
          add_push_rule_highest_priority_txn(txn,
                                             stream_id,
                                             event_stream_ordering,
                                             user_id_str,
                                             rule_id_str,
                                             priority_class,
                                             conditions_json,
                                             actions_json);
        });
  }
}

void PushRulesWorkerStore::add_push_rule(
    std::string_view user_id,
    std::string_view rule_id,
    std::int32_t priority_class,
    const std::vector<Condition>& conditions,
    const std::vector<Action>& actions,
    const std::optional<std::string>& before,
    const std::optional<std::string>& after) {
  std::vector<pcp::Json> cond_json;
  cond_json.reserve(conditions.size());
  for (const auto& cond : conditions) {
    cond_json.push_back(cond.to_json());
  }
  std::vector<pcp::Json> act_json;
  act_json.reserve(actions.size());
  for (const auto& action : actions) {
    act_json.push_back(action.to_json());
  }
  add_push_rule(
      user_id, rule_id, priority_class, cond_json, act_json, before, after);
}

void PushRulesWorkerStore::add_push_rule_relative_txn(
    LoggingTransaction& txn,
    std::int64_t stream_id,
    std::int64_t event_stream_ordering,
    const std::string& user_id,
    const std::string& rule_id,
    std::int32_t priority_class,
    const std::string& conditions_json,
    const std::string& actions_json,
    const std::optional<std::string>& before,
    const std::optional<std::string>& after) {
  if (!is_push_writer_) {
    throw std::runtime_error("Not a push writer");
  }

  const bool has_before = before.has_value() && !before->empty();
  const std::string relative_to_rule =
      has_before ? *before : after.value_or("");

  std::string sql =
      "SELECT priority, priority_class FROM push_rules "
      "WHERE user_name = ? AND rule_id = ?";

  if (database_engine_->is_postgres()) {
    sql += " FOR UPDATE";
  } else {
    // В SQLite нет построчной блокировки — блокируем таблицу целиком.
    database_engine_->lock_table(txn, "push_rules");
  }

  txn.execute(sql, SqlParams{SqlValue(user_id), SqlValue(relative_to_rule)});
  const auto row = txn.fetchone();

  if (!row.has_value() || row->size() < 2) {
    throw RuleNotFoundException("before/after rule not found: " +
                                relative_to_rule);
  }

  const std::int64_t base_rule_priority = sql_as_int((*row)[0], 0);
  const std::int32_t base_priority_class =
      static_cast<std::int32_t>(sql_as_int((*row)[1], 0));

  if (base_priority_class != priority_class) {
    throw InconsistentRuleException(
        "Given priority class does not match class of relative rule");
  }

  // Более высокий priority выполняется раньше: before -> base + 1, after -> base
  // с последующим сдвигом всех существующих правил с priority >= new_rule_priority.
  const std::int64_t new_rule_priority =
      has_before ? (base_rule_priority + 1) : base_rule_priority;

  txn.execute(
      "UPDATE push_rules SET priority = priority + 1 "
      "WHERE user_name = ? AND priority_class = ? AND priority >= ?",
      SqlParams{SqlValue(user_id),
                SqlValue(static_cast<std::int64_t>(priority_class)),
                SqlValue(new_rule_priority)});

  upsert_push_rule_txn(txn,
                       stream_id,
                       event_stream_ordering,
                       user_id,
                       rule_id,
                       priority_class,
                       new_rule_priority,
                       conditions_json,
                       actions_json);
}

void PushRulesWorkerStore::add_push_rule_highest_priority_txn(
    LoggingTransaction& txn,
    std::int64_t stream_id,
    std::int64_t event_stream_ordering,
    const std::string& user_id,
    const std::string& rule_id,
    std::int32_t priority_class,
    const std::string& conditions_json,
    const std::string& actions_json) {
  if (!is_push_writer_) {
    throw std::runtime_error("Not a push writer");
  }

  if (database_engine_->is_postgres()) {
    // PostgreSQL запрещает FOR UPDATE с агрегатными функциями, поэтому
    // предварительно блокируем строки отдельным SELECT ... FOR UPDATE.
    txn.execute(
        "SELECT * FROM push_rules "
        "WHERE user_name = ? AND priority_class = ? "
        "FOR UPDATE",
        SqlParams{SqlValue(user_id),
                  SqlValue(static_cast<std::int64_t>(priority_class))});
  } else {
    database_engine_->lock_table(txn, "push_rules");
  }

  txn.execute(
      "SELECT COUNT(*), MAX(priority) FROM push_rules "
      "WHERE user_name = ? AND priority_class = ?",
      SqlParams{SqlValue(user_id),
                SqlValue(static_cast<std::int64_t>(priority_class))});
  const auto res = txn.fetchall();

  std::int64_t new_prio = 0;
  if (!res.empty() && res[0].size() >= 2) {
    const std::int64_t how_many = sql_as_int(res[0][0], 0);
    if (how_many > 0) {
      new_prio = sql_as_int(res[0][1], 0) + 1;
    }
  }

  upsert_push_rule_txn(txn,
                       stream_id,
                       event_stream_ordering,
                       user_id,
                       rule_id,
                       priority_class,
                       new_prio,
                       conditions_json,
                       actions_json);
}

void PushRulesWorkerStore::upsert_push_rule_txn(
    LoggingTransaction& txn,
    std::int64_t stream_id,
    std::int64_t event_stream_ordering,
    const std::string& user_id,
    const std::string& rule_id,
    std::int32_t priority_class,
    std::int64_t priority,
    const std::string& conditions_json,
    const std::string& actions_json,
    bool update_stream) {
  if (!is_push_writer_) {
    throw std::runtime_error("Not a push writer");
  }

  txn.execute(
      "UPDATE push_rules "
      "SET priority_class = ?, priority = ?, conditions = ?, actions = ? "
      "WHERE user_name = ? AND rule_id = ?",
      SqlParams{SqlValue(static_cast<std::int64_t>(priority_class)),
                SqlValue(priority),
                SqlValue(conditions_json),
                SqlValue(actions_json),
                SqlValue(user_id),
                SqlValue(rule_id)});

  if (txn.rowcount() == 0) {
    // Добавляем новое правило: проверяем лимит числа правил на учётную запись.
    txn.execute("SELECT COUNT(*) FROM push_rules WHERE user_name = ?",
                SqlParams{SqlValue(user_id)});
    const auto count_row = txn.fetchone();
    const std::int64_t num_push_rules =
        (count_row.has_value() && !count_row->empty())
            ? sql_as_int((*count_row)[0], 0)
            : 0;

    if (num_push_rules >= push_rules_limits_.rule_count) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Creating a push rule would exceed the limit on the number of push "
          "rules associated with your account (" +
              std::to_string(num_push_rules + 1) + " rules > " +
              std::to_string(push_rules_limits_.rule_count) + " rules)",
          pcp::api::Codes::UNKNOWN);
    }

    const std::int64_t push_rule_id = push_rule_id_gen_->get_next();
    db_pool_->simple_insert_txn(
        txn,
        "push_rules",
        SqlKeyValues{
            {"id", SqlValue(push_rule_id)},
            {"user_name", SqlValue(user_id)},
            {"rule_id", SqlValue(rule_id)},
            {"priority_class",
             SqlValue(static_cast<std::int64_t>(priority_class))},
            {"priority", SqlValue(priority)},
            {"conditions", SqlValue(conditions_json)},
            {"actions", SqlValue(actions_json)},
        });
  }

  if (update_stream) {
    insert_push_rules_update_txn(
        txn,
        stream_id,
        event_stream_ordering,
        user_id,
        rule_id,
        "ADD",
        SqlKeyValues{
            {"priority_class",
             SqlValue(static_cast<std::int64_t>(priority_class))},
            {"priority", SqlValue(priority)},
            {"conditions", SqlValue(conditions_json)},
            {"actions", SqlValue(actions_json)},
        });
  }

  // Гарантируем наличие строки в push_rules_enable (по умолчанию enabled = 1).
  std::string_view enable_sql;
  if (database_engine_->is_postgres()) {
    enable_sql =
        "INSERT INTO push_rules_enable (id, user_name, rule_id, enabled) "
        "VALUES (?, ?, ?, 1) "
        "ON CONFLICT DO NOTHING";
  } else if (database_engine_->is_sqlite()) {
    enable_sql =
        "INSERT OR IGNORE INTO push_rules_enable (id, user_name, rule_id, enabled) "
        "VALUES (?, ?, ?, 1)";
  } else {
    throw std::runtime_error("Unknown database engine");
  }

  const std::int64_t new_enable_id = push_rules_enable_id_gen_->get_next();
  txn.execute(enable_sql,
              SqlParams{SqlValue(new_enable_id),
                        SqlValue(user_id),
                        SqlValue(rule_id)});
}

void PushRulesWorkerStore::delete_push_rule(std::string_view user_id,
                                            std::string_view rule_id) {
  if (!is_push_writer_) {
    throw std::runtime_error("Not a push writer");
  }

  const std::string user_id_str(user_id);
  const std::string rule_id_str(rule_id);

  auto stream_id_guard = push_rules_stream_id_gen_->get_next();
  const std::int64_t stream_id = stream_id_guard.id();
  const std::int64_t event_stream_ordering = get_current_event_stream_token();

  db_pool_->run_interaction(
      "delete_push_rule",
      [this, &user_id_str, &rule_id_str, stream_id, event_stream_ordering](
          LoggingTransaction& txn) {
        // Не используем simple_delete_one_txn для push_rules_enable,
        // т.к. строка может отсутствовать.
        db_pool_->simple_delete_txn(
            txn,
            "push_rules_enable",
            SqlKeyValues{
                {"user_name", SqlValue(user_id_str)},
                {"rule_id", SqlValue(rule_id_str)},
            });

        db_pool_->simple_delete_one_txn(
            txn,
            "push_rules",
            SqlKeyValues{
                {"user_name", SqlValue(user_id_str)},
                {"rule_id", SqlValue(rule_id_str)},
            });

        insert_push_rules_update_txn(txn,
                                     stream_id,
                                     event_stream_ordering,
                                     user_id_str,
                                     rule_id_str,
                                     "DELETE");
      });
}

void PushRulesWorkerStore::set_push_rule_enabled(std::string_view user_id,
                                                 std::string_view rule_id,
                                                 bool enabled,
                                                 bool is_default_rule) {
  if (!is_push_writer_) {
    throw std::runtime_error("Not a push writer");
  }

  const std::string user_id_str(user_id);
  const std::string rule_id_str(rule_id);

  auto stream_id_guard = push_rules_stream_id_gen_->get_next();
  const std::int64_t stream_id = stream_id_guard.id();
  const std::int64_t event_stream_ordering = get_current_event_stream_token();

  db_pool_->run_interaction(
      "_set_push_rule_enabled_txn",
      [this,
       stream_id,
       event_stream_ordering,
       &user_id_str,
       &rule_id_str,
       enabled,
       is_default_rule](LoggingTransaction& txn) {
        set_push_rule_enabled_txn(txn,
                                  stream_id,
                                  event_stream_ordering,
                                  user_id_str,
                                  rule_id_str,
                                  enabled,
                                  is_default_rule);
      });
}

void PushRulesWorkerStore::set_push_rule_enabled_txn(
    LoggingTransaction& txn,
    std::int64_t stream_id,
    std::int64_t event_stream_ordering,
    const std::string& user_id,
    const std::string& rule_id,
    bool enabled,
    bool is_default_rule) {
  if (!is_push_writer_) {
    throw std::runtime_error("Not a push writer");
  }

  const std::int64_t new_id = push_rules_enable_id_gen_->get_next();

  if (!is_default_rule) {
    // Проверяем существование правила и на PostgreSQL ставим FOR KEY SHARE,
    // чтобы конкурирующее удаление правила конфликтовало с этой транзакцией.
    std::string sql =
        "SELECT 1 FROM push_rules WHERE user_name = ? AND rule_id = ?";
    if (database_engine_->is_postgres()) {
      sql += " FOR KEY SHARE";
    }
    txn.execute(sql, SqlParams{SqlValue(user_id), SqlValue(rule_id)});
    if (!txn.fetchone().has_value()) {
      throw RuleNotFoundException("Push rule does not exist.");
    }
  }

  db_pool_->simple_upsert_txn(
      txn,
      "push_rules_enable",
      SqlKeyValues{
          {"user_name", SqlValue(user_id)},
          {"rule_id", SqlValue(rule_id)},
      },
      SqlKeyValues{{"enabled", SqlValue(static_cast<std::int64_t>(enabled ? 1 : 0))}},
      SqlKeyValues{{"id", SqlValue(new_id)}});

  insert_push_rules_update_txn(txn,
                               stream_id,
                               event_stream_ordering,
                               user_id,
                               rule_id,
                               enabled ? "ENABLE" : "DISABLE");
}

void PushRulesWorkerStore::set_push_rule_actions(
    std::string_view user_id,
    std::string_view rule_id,
    const std::vector<pcp::Json>& actions,
    bool is_default_rule) {
  if (!is_push_writer_) {
    throw std::runtime_error("Not a push writer");
  }

  pcp::Json actions_arr = pcp::Json::array();
  for (const auto& a : actions) {
    actions_arr.push_back(a);
  }
  const std::string actions_json = pcp::util::encode_json(actions_arr);

  const std::string user_id_str(user_id);
  const std::string rule_id_str(rule_id);

  auto stream_id_guard = push_rules_stream_id_gen_->get_next();
  const std::int64_t stream_id = stream_id_guard.id();
  const std::int64_t event_stream_ordering = get_current_event_stream_token();

  db_pool_->run_interaction(
      "set_push_rule_actions",
      [this,
       stream_id,
       event_stream_ordering,
       &user_id_str,
       &rule_id_str,
       &actions_json,
       is_default_rule](LoggingTransaction& txn) {
        if (is_default_rule) {
          // Вставляем фиктивное правило (priority_class = -1) с действиями пользователя.
          upsert_push_rule_txn(txn,
                               stream_id,
                               event_stream_ordering,
                               user_id_str,
                               rule_id_str,
                               /*priority_class=*/-1,
                               /*priority=*/1,
                               "[]",
                               actions_json,
                               /*update_stream=*/false);
        } else {
          try {
            const auto conditions_val = db_pool_->simple_select_one_onecol_txn(
                txn,
                "push_rules",
                SqlKeyValues{
                    {"user_name", SqlValue(user_id_str)},
                    {"rule_id", SqlValue(rule_id_str)},
                },
                "conditions",
                /*allow_none=*/false);
            const std::string conditions_json = sql_as_str(*conditions_val);

            const std::size_t rule_body_size =
                push_rule_size_for_limits(conditions_json, actions_json);
            if (static_cast<std::int64_t>(rule_body_size) >
                push_rules_limits_.rule_size) {
              throw pcp::api::SynapseError(
                  pcp::api::HttpStatus::REQUEST_ENTITY_TOO_LARGE,
                  "Push rule size exceeds server limit (" +
                      std::to_string(rule_body_size) + " bytes > " +
                      std::to_string(push_rules_limits_.rule_size) + " bytes).",
                  pcp::api::Codes::UNKNOWN);
            }

            db_pool_->simple_update_one_txn(
                txn,
                "push_rules",
                SqlKeyValues{
                    {"user_name", SqlValue(user_id_str)},
                    {"rule_id", SqlValue(rule_id_str)},
                },
                SqlKeyValues{{"actions", SqlValue(actions_json)}});
          } catch (const pcp::api::StoreError& serr) {
            if (serr.code == pcp::api::HttpStatus::NOT_FOUND) {
              throw RuleNotFoundException("Push rule does not exist");
            }
            throw;
          }
        }

        insert_push_rules_update_txn(
            txn,
            stream_id,
            event_stream_ordering,
            user_id_str,
            rule_id_str,
            "ACTIONS",
            SqlKeyValues{{"actions", SqlValue(actions_json)}});
      });
}

void PushRulesWorkerStore::set_push_rule_actions(
    std::string_view user_id,
    std::string_view rule_id,
    const std::vector<Action>& actions,
    bool is_default_rule) {
  std::vector<pcp::Json> act_json;
  act_json.reserve(actions.size());
  for (const auto& action : actions) {
    act_json.push_back(action.to_json());
  }
  set_push_rule_actions(user_id, rule_id, act_json, is_default_rule);
}

void PushRulesWorkerStore::insert_push_rules_update_txn(
    LoggingTransaction& txn,
    std::int64_t stream_id,
    std::int64_t event_stream_ordering,
    const std::string& user_id,
    const std::string& rule_id,
    std::string_view op,
    const SqlKeyValues& extra_data) {
  if (!is_push_writer_) {
    throw std::runtime_error("Not a push writer");
  }

  SqlKeyValues values{
      {"instance_name", SqlValue(push_rules_instance_name_)},
      {"stream_id", SqlValue(stream_id)},
      {"event_stream_ordering", SqlValue(event_stream_ordering)},
      {"user_id", SqlValue(user_id)},
      {"rule_id", SqlValue(rule_id)},
      {"op", SqlValue(std::string(op))},
  };
  for (const auto& [k, v] : extra_data) {
    values[k] = v;
  }

  db_pool_->simple_insert_txn(txn, "push_rules_stream", values);

  txn.call_after([this, user_id, stream_id]() {
    push_rules_for_user_cache_->invalidate(user_id);
    push_rules_stream_cache_->entity_has_changed(user_id, stream_id);
  });
}

void PushRulesWorkerStore::copy_push_rule_from_room_to_room(
    std::string_view new_room_id,
    std::string_view user_id,
    const PushRule& rule) {
  if (!is_push_writer_) {
    throw std::runtime_error("Not a push writer");
  }

  // Формируем новый rule_id, заменяя последний сегмент после '/' на new_room_id.
  const std::size_t last_slash = rule.rule_id.rfind('/');
  const std::string rule_id_scope =
      (last_slash != std::string::npos) ? rule.rule_id.substr(0, last_slash)
                                        : std::string{};
  const std::string new_rule_id =
      rule_id_scope + "/" + std::string(new_room_id);

  std::vector<pcp::Json> new_conditions;
  new_conditions.reserve(rule.conditions.size());
  for (const auto& condition : rule.conditions) {
    pcp::Json cond_json = condition.to_json();
    if (cond_json.is_object()) {
      const auto key_it = cond_json.find("key");
      if (key_it != cond_json.end() && key_it->is_string() &&
          key_it->get_ref<const std::string&>() == "room_id") {
        cond_json["pattern"] = std::string(new_room_id);
      }
    }
    new_conditions.push_back(std::move(cond_json));
  }

  std::vector<pcp::Json> new_actions;
  new_actions.reserve(rule.actions.size());
  for (const auto& action : rule.actions) {
    new_actions.push_back(action.to_json());
  }

  add_push_rule(user_id,
                new_rule_id,
                rule.priority_class,
                new_conditions,
                new_actions);
}

void PushRulesWorkerStore::copy_push_rules_from_room_to_room_for_user(
    std::string_view old_room_id,
    std::string_view new_room_id,
    std::string_view user_id) {
  if (!is_push_writer_) {
    throw std::runtime_error("Not a push writer");
  }

  const FilteredPushRules user_push_rules = get_push_rules_for_user(user_id);

  for (const auto& [rule, enabled] : user_push_rules.rules()) {
    if (!enabled) {
      continue;
    }

    bool matches_old_room = false;
    for (const auto& cond : rule.conditions) {
      const pcp::Json cond_json = cond.to_json();
      if (!cond_json.is_object()) {
        continue;
      }
      const auto key_it = cond_json.find("key");
      const auto pat_it = cond_json.find("pattern");
      if (key_it != cond_json.end() && key_it->is_string() &&
          key_it->get_ref<const std::string&>() == "room_id" &&
          pat_it != cond_json.end() && pat_it->is_string() &&
          pat_it->get_ref<const std::string&>() == old_room_id) {
        matches_old_room = true;
        break;
      }
    }

    if (matches_old_room) {
      copy_push_rule_from_room_to_room(new_room_id, user_id, rule);
    }
  }
}

// ============================================================================
// PushRuleStore
// ============================================================================

PushRuleStore::PushRuleStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    util::AbstractStreamIdGenerator* stream_id_gen,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(database, db_conn, clock, config, cache_invalidation_stream),
      PushRulesWorkerStore(std::move(database),
                           db_conn,
                           clock,
                           config,
                           stream_id_gen,
                           std::move(cache_invalidation_stream),
                           std::move(notify_replication)) {}

PushRuleStore::PushRuleStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    util::AbstractStreamIdGenerator* stream_id_gen,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : PushRuleStore(std::move(database),
                    nullptr,
                    clock,
                    config,
                    stream_id_gen,
                    std::move(cache_invalidation_stream),
                    std::move(notify_replication)) {}

PushRuleStore::PushRuleStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::string instance_name,
    std::vector<std::string> writers,
    config::PushRulesLimitsConfig push_rules_limits,
    config::ExperimentalConfig experimental_config,
    util::AbstractStreamIdGenerator* stream_id_gen,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(database, clock, server_name, cache_invalidation_stream),
      PushRulesWorkerStore(std::move(database),
                           clock,
                           std::move(server_name),
                           std::move(instance_name),
                           std::move(writers),
                           push_rules_limits,
                           std::move(experimental_config),
                           stream_id_gen,
                           std::move(cache_invalidation_stream),
                           std::move(notify_replication)) {}

}  // namespace pcp::storage::main
