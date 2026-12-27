// Реализация хранилища групп состояния (state_groups / state_groups_state /
// state_group_edges): skip-chain дельта-цепочки, кэширование DictionaryCache,
// фоновые обновления и безопасное удаление неиспользуемых групп состояния.
// Перевод synapse/storage/databases/state/{bg_updates.py,deletion.py,store.py}
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/storage/databases/state/store.hpp"

#include <algorithm>
#include <stdexcept>

namespace pcp::storage::state {

namespace {

std::shared_ptr<pcp::logging::Logger> deletion_logger() {
  return pcp::logging::get_logger("synapse.storage.databases.state.deletion");
}

std::shared_ptr<pcp::logging::Logger> state_store_logger() {
  return pcp::logging::get_logger("synapse.storage.databases.state.store");
}

// Преобразует множество или вектор int64_t в SqlParams.
template <typename Range>
SqlParams int_range_to_sql_params(const Range& values) {
  SqlParams params;
  params.reserve(values.size());
  for (const auto v : values) {
    params.emplace_back(static_cast<std::int64_t>(v));
  }
  return params;
}

// Преобразует ключи map<int64_t, V> в отсортированный вектор int64_t.
template <typename V>
std::vector<std::int64_t> map_keys_to_vec(const std::map<std::int64_t, V>& m) {
  std::vector<std::int64_t> out;
  out.reserve(m.size());
  for (const auto& [k, _] : m) {
    out.push_back(k);
  }
  return out;
}

// Фильтрует unordered_map из DictionaryCache по StateFilter и возвращает упорядоченную StateMap.
pcp::types::StateMap<std::string> filter_dictionary_entry(
    const pcp::types::StateFilter& filter,
    const std::unordered_map<
        pcp::types::StateKey,
        std::string,
        pcp::util::caches::CacheKeyHash<pcp::types::StateKey>>& dict_values) {
  pcp::types::StateMap<std::string> out;
  if (filter.is_full()) {
    for (const auto& [k, v] : dict_values) {
      out.emplace(k, v);
    }
    return out;
  }
  for (const auto& [k, v] : dict_values) {
    if (filter.contains(k)) {
      out.emplace(k, v);
    }
  }
  return out;
}

// Конвертирует StateMap<std::string> в карту со значениями optional<string> для NewStateGroup.
std::map<pcp::types::StateKey, std::optional<std::string>> to_nullable_state_rows(
    const pcp::types::StateMap<std::string>& state_map) {
  std::map<pcp::types::StateKey, std::optional<std::string>> rows;
  for (const auto& [k, v] : state_map) {
    rows.emplace(k, v);
  }
  return rows;
}

}  // namespace

// ============================================================================
// Свободные функции и метрики модуля state
// ============================================================================

std::int64_t skip_target(std::int64_t chain_pos) noexcept {
  std::int64_t place = 1;
  for (const std::int64_t size : SKIP_CHAIN_LEVELS) {
    if (chain_pos % (place * size) != 0) {
      break;
    }
    place *= size;
  }
  return chain_pos - place;
}

pcp::metrics::Counter& state_group_full_copies_counter() {
  static pcp::metrics::Counter counter(
      "synapse_state_group_full_copies",
      "Number of state groups written as full copies rather than deltas",
      {"reason", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

// ============================================================================
// StateGroupBackgroundUpdateStore
// ============================================================================

std::int64_t StateGroupBackgroundUpdateStore::_count_state_group_hops_txn(
    LoggingTransaction& txn, std::int64_t state_group) {
  auto scope = pcp::logging::start_active_span("_count_state_group_hops_txn");

  if (database_engine_->is_postgres()) {
    const std::string sql =
        "WITH RECURSIVE state(state_group) AS ("
        "    VALUES(?::bigint) "
        "    UNION ALL "
        "    SELECT prev_state_group FROM state_group_edges e, state s "
        "    WHERE s.state_group = e.state_group"
        ") "
        "SELECT count(*) FROM state";
    txn.execute(sql, {state_group});
    const auto row = txn.fetchone();
    if (row.has_value() && !row->empty() && !sql_is_null((*row)[0])) {
      return sql_as_int((*row)[0]);
    }
    return 0;
  }

  // На SQLite идём итеративно по state_group_edges (как в upstream bg_updates.py).
  std::optional<std::int64_t> next_group = state_group;
  std::int64_t count = 0;

  while (next_group.has_value() && *next_group != 0) {
    auto prev = txn.simple_select_one_onecol_txn(
        "state_group_edges",
        SqlKeyValues{{"state_group", *next_group}},
        "prev_state_group",
        /*allow_none=*/true);
    if (prev.has_value() && !sql_is_null(*prev)) {
      const std::int64_t prev_id = sql_as_int(*prev);
      if (prev_id != 0) {
        ++count;
        next_group = prev_id;
        continue;
      }
    }
    next_group.reset();
  }

  return count;
}

std::map<std::int64_t, pcp::types::StateMap<std::string>>
StateGroupBackgroundUpdateStore::_get_state_groups_from_groups_txn(
    LoggingTransaction& txn,
    const std::vector<std::int64_t>& groups,
    const std::optional<pcp::types::StateFilter>& state_filter_opt) {
  auto scope =
      pcp::logging::start_active_span("_get_state_groups_from_groups_txn");

  const pcp::types::StateFilter state_filter =
      state_filter_opt.has_value() ? *state_filter_opt
                                   : pcp::types::StateFilter::all();

  std::map<std::int64_t, pcp::types::StateMap<std::string>> results;
  for (const std::int64_t group : groups) {
    results.try_emplace(group);
  }
  if (groups.empty() || state_filter.empty()) {
    return results;
  }

  if (database_engine_->is_postgres()) {
    // Временно отключаем seqscan в рамках транзакции (как в upstream bg_updates.py).
    txn.execute("SET LOCAL enable_seqscan=off");

    SqlParams overall_select_query_args;
    std::string overall_select_clause;

    const bool use_condition_optimization =
        !state_filter.include_others() && !state_filter.is_full();
    std::vector<std::pair<std::string, std::optional<std::string>>>
        condition_combos;
    if (use_condition_optimization) {
      for (const auto& [etype, state_keys] : state_filter.types()) {
        if (!state_keys.has_value()) {
          condition_combos.emplace_back(etype, std::nullopt);
        } else {
          for (const auto& skey : *state_keys) {
            condition_combos.emplace_back(etype, skey);
          }
        }
      }
    }

    // Оптимизация с отдельным UNION на каждое условие (при < 10 условиях),
    // позволяющая планировщику PostgreSQL оптимально использовать индекс.
    if (use_condition_optimization && !condition_combos.empty() &&
        condition_combos.size() < 10) {
      std::string union_sql;
      for (std::size_t i = 0; i < condition_combos.size(); ++i) {
        if (i > 0) {
          union_sql += " UNION ";
        }
        const auto& [etype, skey] = condition_combos[i];
        std::string where_clause;
        if (!skey.has_value()) {
          where_clause = "(type = ?)";
          overall_select_query_args.emplace_back(etype);
        } else {
          where_clause = "(type = ? AND state_key = ?)";
          overall_select_query_args.emplace_back(etype);
          overall_select_query_args.emplace_back(*skey);
        }
        union_sql +=
            "(SELECT DISTINCT ON (type, state_key) "
            "    type, state_key, event_id "
            " FROM state_groups_state "
            " INNER JOIN sgs USING (state_group) "
            " WHERE " +
            where_clause +
            " ORDER BY type, state_key, state_group DESC)";
      }
      overall_select_clause = std::move(union_sql);
    } else {
      auto [where_clause, where_args] = state_filter.make_sql_filter_clause();
      std::string filter_suffix;
      if (!where_clause.empty()) {
        filter_suffix = " AND (" + where_clause + ")";
      }
      for (const auto& arg : where_args) {
        overall_select_query_args.emplace_back(arg);
      }
      overall_select_clause =
          "SELECT DISTINCT ON (type, state_key) "
          "    type, state_key, event_id "
          "FROM state_groups_state "
          "WHERE state_group IN (SELECT state_group FROM sgs)" +
          filter_suffix +
          " ORDER BY type, state_key, state_group DESC";
    }

    const std::string full_sql =
        "WITH RECURSIVE sgs(state_group) AS ("
        "    VALUES(?::bigint) "
        "    UNION ALL "
        "    SELECT prev_state_group FROM state_group_edges e, sgs s "
        "    WHERE s.state_group = e.state_group"
        ") " +
        overall_select_clause;

    for (const std::int64_t group : groups) {
      SqlParams args;
      args.reserve(1 + overall_select_query_args.size());
      args.emplace_back(group);
      args.insert(args.end(),
                  overall_select_query_args.begin(),
                  overall_select_query_args.end());

      txn.execute(full_sql, args);
      auto& group_state = results[group];
      for (const auto& row : txn.fetchall()) {
        if (row.size() < 3) {
          continue;
        }
        // NULL event_id — tombstone: скрывает более старые значения данного ключа.
        if (sql_is_null(row[2])) {
          continue;
        }
        group_state.emplace(
            pcp::types::StateKey{sql_as_str(row[0]), sql_as_str(row[1])},
            sql_as_str(row[2]));
      }
    }
  } else {
    // Ветвь SQLite: пошаговый обход state_group_edges с отслеживанием tombstones
    // и ранним выходом при достижении max_entries_returned.
    const auto max_entries_returned = state_filter.max_entries_returned();
    auto [where_clause, where_args] = state_filter.make_sql_filter_clause();
    std::string filter_suffix;
    if (!where_clause.empty()) {
      filter_suffix = " AND (" + where_clause + ")";
    }

    const std::string select_sql =
        "SELECT type, state_key, event_id FROM state_groups_state "
        "WHERE state_group = ?" +
        filter_suffix;

    for (const std::int64_t group : groups) {
      auto& state = results[group];
      std::set<pcp::types::StateKey> tombstoned;
      std::optional<std::int64_t> next_group = group;

      while (next_group.has_value() && *next_group != 0) {
        SqlParams args;
        args.reserve(1 + where_args.size());
        args.emplace_back(*next_group);
        for (const auto& w : where_args) {
          args.emplace_back(w);
        }

        txn.execute(select_sql, args);
        for (const auto& row : txn.fetchall()) {
          if (row.size() < 3) {
            continue;
          }
          pcp::types::StateKey key{sql_as_str(row[0]), sql_as_str(row[1])};
          if (state.contains(key) || tombstoned.contains(key)) {
            continue;
          }
          if (sql_is_null(row[2])) {
            tombstoned.insert(std::move(key));
          } else {
            state.emplace(std::move(key), sql_as_str(row[2]));
          }
        }

        if (max_entries_returned.has_value() &&
            state.size() + tombstoned.size() == *max_entries_returned) {
          break;
        }

        auto prev = txn.simple_select_one_onecol_txn(
            "state_group_edges",
            SqlKeyValues{{"state_group", *next_group}},
            "prev_state_group",
            /*allow_none=*/true);
        if (prev.has_value() && !sql_is_null(*prev)) {
          const std::int64_t prev_id = sql_as_int(*prev);
          if (prev_id != 0) {
            next_group = prev_id;
            continue;
          }
        }
        next_group.reset();
      }
    }
  }

  return results;
}

// ============================================================================
// StateBackgroundUpdateStore
// ============================================================================

StateBackgroundUpdateStore::StateBackgroundUpdateStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* background_updater,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : StateGroupBackgroundUpdateStore(std::move(database),
                                      clock,
                                      config,
                                      std::move(cache_invalidation_stream)),
      background_updater_(background_updater) {
  if (background_updater_ != nullptr) {
    register_background_updates(*background_updater_);
  }
}

StateBackgroundUpdateStore::StateBackgroundUpdateStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* background_updater,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : StateGroupBackgroundUpdateStore(std::move(database),
                                      db_conn,
                                      clock,
                                      config,
                                      std::move(cache_invalidation_stream)),
      background_updater_(background_updater) {
  if (background_updater_ != nullptr) {
    register_background_updates(*background_updater_);
  }
}

void StateBackgroundUpdateStore::register_background_updates(
    BackgroundUpdater& updater) {
  background_updater_ = &updater;

  updater.register_background_update_handler(
      std::string(STATE_GROUP_DEDUPLICATION_UPDATE_NAME),
      [this](const pcp::Json& progress, std::int64_t batch_size) {
        return _background_deduplicate_state(progress, batch_size);
      });

  updater.register_background_update_handler(
      std::string(STATE_GROUP_INDEX_UPDATE_NAME),
      [this](const pcp::Json& progress, std::int64_t batch_size) {
        return _background_index_state(progress, batch_size);
      });

  updater.register_background_index_update(
      std::string(STATE_GROUPS_ROOM_INDEX_UPDATE_NAME),
      "state_groups_room_id_idx",
      "state_groups",
      {"room_id"});

  updater.register_background_index_update(
      std::string(STATE_GROUP_EDGES_UNIQUE_INDEX_UPDATE_NAME),
      "state_group_edges_unique_idx",
      "state_group_edges",
      {"state_group", "prev_state_group"},
      /*where_clause=*/std::nullopt,
      /*unique=*/true,
      /*psql_only=*/false,
      /*replaces_index=*/std::string("state_group_edges_idx"));
}

std::int64_t StateBackgroundUpdateStore::_background_deduplicate_state(
    const pcp::Json& progress, std::int64_t batch_size) {
  std::int64_t last_state_group = 0;
  std::int64_t rows_inserted = 0;
  std::optional<std::int64_t> max_group;

  if (progress.is_object()) {
    if (auto it = progress.find("last_state_group");
        it != progress.end() && it->is_number_integer()) {
      last_state_group = it->get<std::int64_t>();
    }
    if (auto it = progress.find("rows_inserted");
        it != progress.end() && it->is_number_integer()) {
      rows_inserted = it->get<std::int64_t>();
    }
    if (auto it = progress.find("max_group");
        it != progress.end() && it->is_number_integer()) {
      max_group = it->get<std::int64_t>();
    }
  }

  constexpr std::int64_t BATCH_SIZE_SCALE_FACTOR = 100;
  const std::int64_t scaled_batch =
      std::max<std::int64_t>(1, batch_size / BATCH_SIZE_SCALE_FACTOR);

  if (!max_group.has_value()) {
    const auto rows = db_pool_->execute(
        "_background_deduplicate_state",
        "SELECT coalesce(max(id), 0) FROM state_groups");
    max_group = (!rows.empty() && !rows[0].empty()) ? sql_as_int(rows[0][0]) : 0;
  }

  auto [finished, processed_count] = db_pool_->run_interaction(
      std::string(STATE_GROUP_DEDUPLICATION_UPDATE_NAME),
      [&](LoggingTransaction& txn) -> std::pair<bool, std::int64_t> {
        std::int64_t new_last_state_group = last_state_group;
        std::int64_t state_group = last_state_group;

        for (std::int64_t count = 0; count < scaled_batch; ++count) {
          txn.execute(
              "SELECT id, room_id FROM state_groups "
              "WHERE ? < id AND id <= ? "
              "ORDER BY id ASC LIMIT 1",
              {new_last_state_group, *max_group});
          const auto row = txn.fetchone();
          if (!row.has_value() || row->size() < 2) {
            return {true, count};
          }
          state_group = sql_as_int((*row)[0]);
          const std::string room_id = sql_as_str((*row)[1]);
          if (state_group == 0) {
            return {true, count};
          }

          txn.execute(
              "SELECT state_group FROM state_group_edges WHERE state_group = ?",
              {state_group});
          if (!txn.fetchall().empty()) {
            // Дошли до групп, для которых рёбра уже созданы.
            return {true, count};
          }

          txn.execute(
              "SELECT coalesce(max(id), 0) FROM state_groups "
              "WHERE id < ? AND room_id = ?",
              {state_group, room_id});
          const auto prev_row = txn.fetchone();
          const std::int64_t prev_group =
              (prev_row.has_value() && !prev_row->empty())
                  ? sql_as_int((*prev_row)[0])
                  : 0;
          new_last_state_group = state_group;

          if (prev_group != 0) {
            const std::int64_t potential_hops =
                _count_state_group_hops_txn(txn, prev_group);
            if (potential_hops >= MAX_STATE_DELTA_HOPS) {
              continue;
            }

            const auto prev_state_by_group =
                _get_state_groups_from_groups_txn(txn, {prev_group});
            const auto& prev_state = prev_state_by_group.at(prev_group);

            const auto curr_state_by_group =
                _get_state_groups_from_groups_txn(txn, {state_group});
            const auto& curr_state = curr_state_by_group.at(state_group);

            // Дельта допустима только если множество ключей curr_state является
            // надмножеством ключей prev_state.
            bool is_superset = true;
            for (const auto& [k, _] : prev_state) {
              if (!curr_state.contains(k)) {
                is_superset = false;
                break;
              }
            }

            if (is_superset) {
              std::vector<SqlParams> delta_rows;
              for (const auto& [key, value] : curr_state) {
                const auto pit = prev_state.find(key);
                if (pit == prev_state.end() || pit->second != value) {
                  delta_rows.push_back(
                      SqlParams{state_group, room_id, key.first, key.second, value});
                }
              }

              txn.simple_delete_txn(
                  "state_group_edges",
                  SqlKeyValues{{"state_group", state_group}});
              txn.simple_insert_txn(
                  "state_group_edges",
                  SqlKeyValues{
                      {"state_group", state_group},
                      {"prev_state_group", prev_group},
                  });

              txn.simple_delete_txn(
                  "state_groups_state",
                  SqlKeyValues{{"state_group", state_group}});
              txn.simple_insert_many_txn(
                  "state_groups_state",
                  {"state_group", "room_id", "type", "state_key", "event_id"},
                  delta_rows);
            }
          }
        }

        if (background_updater_ != nullptr) {
          background_updater_->background_update_progress_txn(
              txn,
              STATE_GROUP_DEDUPLICATION_UPDATE_NAME,
              pcp::Json{
                  {"last_state_group", state_group},
                  {"rows_inserted", rows_inserted + scaled_batch},
                  {"max_group", *max_group},
              });
        }

        return {false, scaled_batch};
      });

  if (finished && background_updater_ != nullptr) {
    background_updater_->end_background_update(
        STATE_GROUP_DEDUPLICATION_UPDATE_NAME);
  }

  return processed_count * BATCH_SIZE_SCALE_FACTOR;
}

std::int64_t StateBackgroundUpdateStore::_background_index_state(
    const pcp::Json& /*progress*/, std::int64_t /*batch_size*/) {
  db_pool_->run_with_connection([this](LoggingDatabaseConnection& conn) {
    conn.rollback();
    if (database_engine_->is_postgres()) {
      // PostgreSQL требует autocommit для CREATE INDEX CONCURRENTLY.
      conn.engine().attempt_to_set_autocommit(conn.raw_connection(), true);
      try {
        auto txn = conn.cursor();
        txn->execute(
            "CREATE INDEX CONCURRENTLY state_groups_state_type_idx "
            "ON state_groups_state(state_group, type, state_key)");
        txn->execute("DROP INDEX IF EXISTS state_groups_state_id");
      } catch (...) {
        try {
          conn.engine().attempt_to_set_autocommit(conn.raw_connection(), false);
        } catch (...) {
        }
        throw;
      }
      conn.engine().attempt_to_set_autocommit(conn.raw_connection(), false);
    } else {
      auto txn = conn.cursor();
      txn->execute(
          "CREATE INDEX state_groups_state_type_idx "
          "ON state_groups_state(state_group, type, state_key)");
      txn->execute("DROP INDEX IF EXISTS state_groups_state_id");
      conn.commit();
    }
  });

  if (background_updater_ != nullptr) {
    background_updater_->end_background_update(STATE_GROUP_INDEX_UPDATE_NAME);
  }

  return 1;
}

// ============================================================================
// StateGroupDeletionStore::PersistingStateGroupGuard
// ============================================================================

StateGroupDeletionStore::PersistingStateGroupGuard::PersistingStateGroupGuard(
    StateGroupDeletionStore* store,
    std::set<std::int64_t> state_groups) noexcept
    : store_(store),
      state_groups_(std::move(state_groups)),
      active_(store != nullptr && !state_groups_.empty()) {}

StateGroupDeletionStore::PersistingStateGroupGuard::~PersistingStateGroupGuard() noexcept {
  if (active_) {
    finish_with_error();
  }
}

StateGroupDeletionStore::PersistingStateGroupGuard::PersistingStateGroupGuard(
    PersistingStateGroupGuard&& other) noexcept
    : store_(other.store_),
      state_groups_(std::move(other.state_groups_)),
      active_(other.active_) {
  other.store_ = nullptr;
  other.active_ = false;
}

StateGroupDeletionStore::PersistingStateGroupGuard&
StateGroupDeletionStore::PersistingStateGroupGuard::operator=(
    PersistingStateGroupGuard&& other) noexcept {
  if (this != &other) {
    if (active_) {
      finish_with_error();
    }
    store_ = other.store_;
    state_groups_ = std::move(other.state_groups_);
    active_ = other.active_;
    other.store_ = nullptr;
    other.active_ = false;
  }
  return *this;
}

void StateGroupDeletionStore::PersistingStateGroupGuard::commit() {
  if (!active_ || store_ == nullptr) {
    return;
  }
  active_ = false;
  store_->db_pool().run_interaction(
      "finish_persisting",
      [store = store_, groups = state_groups_](LoggingTransaction& txn) {
        store->_finish_persisting_txn(txn, groups, /*error=*/false);
      });
}

void StateGroupDeletionStore::PersistingStateGroupGuard::finish_with_error() noexcept {
  if (!active_ || store_ == nullptr) {
    return;
  }
  active_ = false;
  try {
    store_->db_pool().run_interaction(
        "finish_persisting",
        [store = store_, groups = state_groups_](LoggingTransaction& txn) {
          store->_finish_persisting_txn(txn, groups, /*error=*/true);
        });
  } catch (const std::exception& ex) {
    deletion_logger()->error(
        std::string("Failed to finish persisting state groups on error path: ") +
        ex.what());
  } catch (...) {
    deletion_logger()->error(
        "Unknown error finishing persisting state groups on error path");
  }
}

// ============================================================================
// StateGroupDeletionStore
// ============================================================================

StateGroupDeletionStore::StateGroupDeletionStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      instance_name_(config.worker.instance_name) {
  run_startup_cleanup(nullptr);
}

StateGroupDeletionStore::StateGroupDeletionStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      instance_name_(config.worker.instance_name) {
  run_startup_cleanup(db_conn);
}

void StateGroupDeletionStore::run_startup_cleanup(
    LoggingDatabaseConnection* db_conn) {
  if (db_conn != nullptr) {
    auto txn = db_conn->logging_cursor("_clear_existing_persisting");
    _clear_existing_persisting(*txn);
    db_conn->commit();
  } else {
    db_pool_->run_interaction(
        "_clear_existing_persisting",
        [this](LoggingTransaction& txn) { _clear_existing_persisting(txn); });
  }
}

void StateGroupDeletionStore::_clear_existing_persisting(
    LoggingTransaction& txn) {
  const std::int64_t cutoff =
      clock_->time_msec() - STALE_PERSISTING_DURATION.as_millis();

  std::set<std::int64_t> state_groups;
  if (txn.database_engine().supports_returning()) {
    txn.execute(
        "DELETE FROM state_groups_persisting "
        "WHERE inserted_ts < ? OR (instance_name = ?) "
        "RETURNING state_group",
        {cutoff, instance_name_});
    for (const auto& row : txn.fetchall()) {
      if (!row.empty() && !sql_is_null(row[0])) {
        state_groups.insert(sql_as_int(row[0]));
      }
    }
  } else {
    txn.execute(
        "SELECT state_group FROM state_groups_persisting "
        "WHERE inserted_ts < ? OR (instance_name = ?)",
        {cutoff, instance_name_});
    for (const auto& row : txn.fetchall()) {
      if (!row.empty() && !sql_is_null(row[0])) {
        state_groups.insert(sql_as_int(row[0]));
      }
    }
    if (!state_groups.empty()) {
      txn.execute(
          "DELETE FROM state_groups_persisting "
          "WHERE inserted_ts < ? OR (instance_name = ?)",
          {cutoff, instance_name_});
    }
  }

  if (state_groups.empty()) {
    return;
  }

  deletion_logger()->info(
      "Cleared " + std::to_string(state_groups.size()) +
      " stale state groups from state_groups_persisting: " +
      pcp::util::shortstr(state_groups));
}

std::set<std::int64_t>
StateGroupDeletionStore::check_state_groups_and_bump_deletion(
    const std::set<std::int64_t>& state_groups) {
  if (state_groups.empty()) {
    return {};
  }
  return db_pool_->run_interaction(
      "check_state_groups_and_bump_deletion",
      [this, &state_groups](LoggingTransaction& txn) {
        // Для быстрой проверки блокировка строк не требуется (как в upstream deletion.py).
        return _check_state_groups_and_bump_deletion_txn(
            txn, state_groups, /*lock=*/false);
      });
}

std::set<std::int64_t>
StateGroupDeletionStore::_check_state_groups_and_bump_deletion_txn(
    LoggingTransaction& txn,
    const std::set<std::int64_t>& state_groups,
    bool lock) {
  if (state_groups.empty()) {
    return {};
  }

  const auto existing_state_groups =
      _get_existing_groups_with_lock(txn, state_groups, lock);

  _bump_deletion_txn(txn, existing_state_groups);

  std::set<std::int64_t> missing_state_groups;
  for (const std::int64_t sg : state_groups) {
    if (!existing_state_groups.contains(sg)) {
      missing_state_groups.insert(sg);
    }
  }
  return missing_state_groups;
}

void StateGroupDeletionStore::_bump_deletion_txn(
    LoggingTransaction& txn, const std::set<std::int64_t>& state_groups) {
  if (state_groups.empty()) {
    return;
  }

  const std::int64_t now = clock_->time_msec();
  const SqlParams sg_params = int_range_to_sql_params(state_groups);

  if (database_engine_->is_postgres()) {
    auto [clause, clause_args] =
        txn.make_in_list_sql_clause("state_group", sg_params);
    SqlParams args;
    args.reserve(1 + clause_args.size());
    args.emplace_back(now);
    args.insert(args.end(), clause_args.begin(), clause_args.end());

    const std::string sql =
        "UPDATE state_groups_pending_deletion "
        "SET sequence_number = DEFAULT, insertion_ts = ? "
        "WHERE " +
        clause;
    txn.execute(sql, args);
  } else {
    const auto rows = txn.simple_select_many_txn(
        "state_groups_pending_deletion",
        "state_group",
        sg_params,
        {},
        {"state_group"});
    if (rows.empty()) {
      return;
    }

    SqlParams to_update_params;
    to_update_params.reserve(rows.size());
    std::vector<SqlParams> insert_rows;
    insert_rows.reserve(rows.size());
    for (const auto& row : rows) {
      if (row.empty() || sql_is_null(row[0])) {
        continue;
      }
      const std::int64_t sg = sql_as_int(row[0]);
      to_update_params.emplace_back(sg);
      insert_rows.push_back(SqlParams{sg, now});
    }

    if (to_update_params.empty()) {
      return;
    }

    txn.simple_delete_many_txn(
        "state_groups_pending_deletion", "state_group", to_update_params, {});
    txn.simple_insert_many_txn(
        "state_groups_pending_deletion",
        {"state_group", "insertion_ts"},
        insert_rows);
  }
}

std::set<std::int64_t> StateGroupDeletionStore::_get_existing_groups_with_lock(
    LoggingTransaction& txn,
    const std::set<std::int64_t>& state_groups,
    bool lock) {
  if (state_groups.empty()) {
    return {};
  }

  auto [clause, args] =
      txn.make_in_list_sql_clause("id", int_range_to_sql_params(state_groups));
  std::string sql = "SELECT id FROM state_groups WHERE " + clause;
  if (lock && database_engine_->is_postgres()) {
    // FOR KEY SHARE конфликтует с параллельным DELETE, но не мешает другим чтениям.
    sql += " FOR KEY SHARE";
  }

  txn.execute(sql, args);

  std::set<std::int64_t> existing;
  for (const auto& row : txn.fetchall()) {
    if (!row.empty() && !sql_is_null(row[0])) {
      existing.insert(sql_as_int(row[0]));
    }
  }
  return existing;
}

StateGroupDeletionStore::PersistingStateGroupGuard
StateGroupDeletionStore::persisting_state_group_references(
    const std::vector<std::pair<pcp::events::EventPtr, pcp::state::EventContext>>&
        event_and_contexts) {
  std::set<std::int64_t> referenced_state_groups;
  for (const auto& [event, ctx] : event_and_contexts) {
    if (ctx.rejected.has_value() || event == nullptr ||
        event->internal_metadata().is_outlier()) {
      continue;
    }
    const auto sg = ctx.state_group();
    if (!sg.has_value()) {
      throw std::logic_error(
          "Non-rejected, non-outlier event has no state_group: " +
          event->event_id());
    }
    referenced_state_groups.insert(*sg);
    if (ctx.state_group_before_event.has_value() &&
        *ctx.state_group_before_event != 0) {
      referenced_state_groups.insert(*ctx.state_group_before_event);
    }
  }
  return persisting_state_group_references(std::move(referenced_state_groups));
}

StateGroupDeletionStore::PersistingStateGroupGuard
StateGroupDeletionStore::persisting_state_group_references(
    std::set<std::int64_t> referenced_state_groups) {
  if (referenced_state_groups.empty()) {
    return PersistingStateGroupGuard{};
  }

  db_pool_->run_interaction(
      "mark_state_groups_as_persisting",
      [this, &referenced_state_groups](LoggingTransaction& txn) {
        _mark_state_groups_as_persisting_txn(txn, referenced_state_groups);
      });

  return PersistingStateGroupGuard(this, std::move(referenced_state_groups));
}

void StateGroupDeletionStore::_mark_state_groups_as_persisting_txn(
    LoggingTransaction& txn, const std::set<std::int64_t>& state_groups) {
  const auto existing_state_groups =
      _get_existing_groups_with_lock(txn, state_groups, /*lock=*/true);

  std::set<std::int64_t> missing_state_groups;
  for (const std::int64_t sg : state_groups) {
    if (!existing_state_groups.contains(sg)) {
      missing_state_groups.insert(sg);
    }
  }
  if (!missing_state_groups.empty()) {
    throw std::runtime_error(
        "state groups have been deleted: " +
        pcp::util::shortstr(missing_state_groups));
  }

  const std::int64_t now = clock_->time_msec();
  std::vector<SqlParams> key_values;
  std::vector<SqlParams> value_values;
  key_values.reserve(state_groups.size());
  value_values.reserve(state_groups.size());

  for (const std::int64_t sg : state_groups) {
    key_values.push_back(SqlParams{sg, instance_name_});
    value_values.push_back(SqlParams{now});
  }

  txn.simple_upsert_many_txn(
      "state_groups_persisting",
      {"state_group", "instance_name"},
      key_values,
      {"inserted_ts"},
      value_values);
}

void StateGroupDeletionStore::_finish_persisting_txn(
    LoggingTransaction& txn,
    const std::set<std::int64_t>& state_groups,
    bool error) {
  if (state_groups.empty()) {
    return;
  }

  txn.simple_delete_many_txn(
      "state_groups_persisting",
      "state_group",
      int_range_to_sql_params(state_groups),
      SqlKeyValues{{"instance_name", instance_name_}});

  if (error) {
    // При ошибке сохранения группы могли остаться неиспользуемыми — обновляем
    // sequence_number, чтобы фоновое удаление выполнило повторную проверку.
    _bump_deletion_txn(txn, state_groups);
    return;
  }

  std::vector<SqlParams> delete_rows;
  delete_rows.reserve(state_groups.size());
  for (const std::int64_t sg : state_groups) {
    delete_rows.push_back(SqlParams{sg});
  }
  txn.simple_delete_many_batch_txn(
      "state_groups_pending_deletion", {"state_group"}, delete_rows);
}

void StateGroupDeletionStore::mark_state_groups_as_pending_deletion(
    const std::set<std::int64_t>& state_groups) {
  if (state_groups.empty()) {
    return;
  }
  db_pool_->run_interaction(
      "mark_state_groups_as_pending_deletion",
      [this, &state_groups](LoggingTransaction& txn) {
        _mark_state_groups_as_pending_deletion_txn(txn, state_groups);
      });
}

void StateGroupDeletionStore::_mark_state_groups_as_pending_deletion_txn(
    LoggingTransaction& txn, const std::set<std::int64_t>& state_groups) {
  if (state_groups.empty()) {
    return;
  }

  const std::int64_t now = clock_->time_msec();
  std::vector<SqlParams> rows;
  rows.reserve(state_groups.size());
  for (const std::int64_t sg : state_groups) {
    rows.push_back(SqlParams{sg, now});
  }

  if (txn.database_engine().is_postgres()) {
    txn.execute_values(
        "INSERT INTO state_groups_pending_deletion (state_group, insertion_ts) "
        "VALUES ? "
        "ON CONFLICT (state_group) DO NOTHING",
        rows,
        /*template_str=*/std::nullopt,
        /*fetch=*/false);
  } else {
    txn.execute_batch(
        "INSERT INTO state_groups_pending_deletion (state_group, insertion_ts) "
        "VALUES (?, ?) "
        "ON CONFLICT (state_group) DO NOTHING",
        rows);
  }
}

void StateGroupDeletionStore::mark_state_groups_as_used(
    const std::set<std::int64_t>& state_groups) {
  if (state_groups.empty()) {
    return;
  }
  db_pool_->simple_delete_many(
      "state_groups_pending_deletion",
      "state_group",
      int_range_to_sql_params(state_groups),
      {},
      "mark_state_groups_as_used");
}

std::map<std::int64_t, std::int64_t>
StateGroupDeletionStore::get_pending_deletions(
    const std::set<std::int64_t>& state_groups) {
  if (state_groups.empty()) {
    return {};
  }
  const auto rows = db_pool_->simple_select_many_batch(
      "state_groups_pending_deletion",
      "state_group",
      int_range_to_sql_params(state_groups),
      {"state_group", "sequence_number"},
      {},
      "get_pending_deletions");

  std::map<std::int64_t, std::int64_t> result;
  for (const auto& row : rows) {
    if (row.size() >= 2 && !sql_is_null(row[0]) && !sql_is_null(row[1])) {
      result.emplace(sql_as_int(row[0]), sql_as_int(row[1]));
    }
  }
  return result;
}

std::set<std::int64_t>
StateGroupDeletionStore::get_state_groups_ready_for_potential_deletion_txn(
    LoggingTransaction& txn,
    const std::map<std::int64_t, std::int64_t>&
        state_groups_to_sequence_numbers) {
  if (state_groups_to_sequence_numbers.empty()) {
    return {};
  }

  const auto keys_vec = map_keys_to_vec(state_groups_to_sequence_numbers);
  const SqlParams keys_params = int_range_to_sql_params(keys_vec);

  if (database_engine_->is_postgres()) {
    // Блокируем строки FOR UPDATE как можно раньше для предотвращения гонок.
    auto [id_clause, id_args] = txn.make_in_list_sql_clause("id", keys_params);
    txn.execute("SELECT id FROM state_groups WHERE " + id_clause + " FOR UPDATE",
                id_args);
  }

  auto [sg_clause, sg_args] =
      txn.make_in_list_sql_clause("state_group", keys_params);
  const std::string status_sql =
      "SELECT state_group, insertion_ts, sequence_number FROM ("
      "    SELECT state_group, insertion_ts, sequence_number "
      "    FROM state_groups_pending_deletion "
      "    UNION "
      "    SELECT state_group, null, null FROM state_groups_persisting"
      ") AS s "
      "WHERE " +
      sg_clause;
  txn.execute(status_sql, sg_args);

  std::set<std::int64_t> ready_to_be_deleted;
  std::set<std::int64_t> not_ready_to_be_deleted;
  const std::int64_t now = clock_->time_msec();

  for (const auto& row : txn.fetchall()) {
    if (row.size() < 3 || sql_is_null(row[0])) {
      continue;
    }
    const std::int64_t state_group = sql_as_int(row[0]);
    if (sql_is_null(row[1])) {
      // NULL insertion_ts означает наличие записи в state_groups_persisting.
      not_ready_to_be_deleted.insert(state_group);
      continue;
    }

    const std::int64_t insertion_ts = sql_as_int(row[1]);
    const std::int64_t sequence_number = sql_as_int(row[2]);

    const auto seq_it = state_groups_to_sequence_numbers.find(state_group);
    if (seq_it == state_groups_to_sequence_numbers.end() ||
        seq_it->second != sequence_number) {
      not_ready_to_be_deleted.insert(state_group);
      continue;
    }

    if (now - insertion_ts < DELAY_BEFORE_DELETION_MS) {
      not_ready_to_be_deleted.insert(state_group);
      continue;
    }

    ready_to_be_deleted.insert(state_group);
  }

  std::set<std::int64_t> can_be_deleted;
  for (const std::int64_t sg : ready_to_be_deleted) {
    if (!not_ready_to_be_deleted.contains(sg)) {
      can_be_deleted.insert(sg);
    }
  }

  if (!not_ready_to_be_deleted.empty() && !can_be_deleted.empty()) {
    // Защищаем всех предков групп, которые ещё не готовы к удалению.
    auto [anc_clause, anc_args] =
        txn.make_in_list_sql_clause("state_group", keys_params);
    const std::string anc_sql =
        "WITH RECURSIVE ancestors(state_group) AS ("
        "    SELECT DISTINCT prev_state_group "
        "    FROM state_group_edges WHERE " +
        anc_clause +
        "    UNION "
        "    SELECT prev_state_group "
        "    FROM state_group_edges "
        "    INNER JOIN ancestors USING (state_group)"
        ") "
        "SELECT state_group FROM ancestors";
    txn.execute(anc_sql, anc_args);

    for (const auto& row : txn.fetchall()) {
      if (!row.empty() && !sql_is_null(row[0])) {
        can_be_deleted.erase(sql_as_int(row[0]));
      }
    }
  }

  return can_be_deleted;
}

std::optional<std::pair<std::string, std::map<std::int64_t, std::int64_t>>>
StateGroupDeletionStore::get_next_state_group_collection_to_delete() {
  return db_pool_->run_interaction(
      "get_next_state_group_collection_to_delete",
      [this](LoggingTransaction& txn) {
        return _get_next_state_group_collection_to_delete_txn(txn);
      });
}

std::optional<std::pair<std::string, std::map<std::int64_t, std::int64_t>>>
StateGroupDeletionStore::_get_next_state_group_collection_to_delete_txn(
    LoggingTransaction& txn) {
  const std::int64_t now = clock_->time_msec();

  txn.execute(
      "SELECT room_id, insertion_ts "
      "FROM state_groups_pending_deletion AS sd "
      "INNER JOIN state_groups AS sg ON (id = sd.state_group) "
      "LEFT JOIN state_groups_persisting AS sp USING (state_group) "
      "WHERE insertion_ts < ? AND sp.state_group IS NULL "
      "ORDER BY insertion_ts "
      "LIMIT 1",
      {now - DELAY_BEFORE_DELETION_MS});

  const auto row = txn.fetchone();
  if (!row.has_value() || row->size() < 2) {
    return std::nullopt;
  }

  const std::string room_id = sql_as_str((*row)[0]);
  const std::int64_t insertion_ts = sql_as_int((*row)[1]);

  txn.execute(
      "SELECT state_group, sequence_number "
      "FROM state_groups_pending_deletion AS sd "
      "INNER JOIN state_groups AS sg ON (id = sd.state_group) "
      "LEFT JOIN state_groups_persisting AS sp USING (state_group) "
      "WHERE room_id = ? AND insertion_ts = ? AND sp.state_group IS NULL "
      "ORDER BY insertion_ts",
      {room_id, insertion_ts});

  std::map<std::int64_t, std::int64_t> groups_to_seq;
  for (const auto& r : txn.fetchall()) {
    if (r.size() >= 2 && !sql_is_null(r[0]) && !sql_is_null(r[1])) {
      groups_to_seq.emplace(sql_as_int(r[0]), sql_as_int(r[1]));
    }
  }

  return std::make_pair(room_id, std::move(groups_to_seq));
}

// ============================================================================
// StateGroupWorkerStore
// ============================================================================

StateGroupWorkerStore::StateGroupWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* background_updater,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : StateBackgroundUpdateStore(std::move(database),
                                 clock,
                                 config,
                                 background_updater,
                                 std::move(cache_invalidation_stream)),
      state_group_cache_(
          "*stateGroupCache*", clock, server_name_, /*max_entries=*/50000),
      state_group_members_cache_(
          "*stateGroupMembersCache*", clock, server_name_, /*max_entries=*/500000),
      state_group_delta_cache_(
          pcp::util::caches::LruCacheOptions<std::int64_t, StateGroupDelta>{
              .max_size = 10000,
              .clock = &clock,
              .server_name = server_name_,
              .cache_name = std::string("get_state_group_delta"),
              .size_callback =
                  [](const StateGroupDelta& d) -> std::size_t { return d.size(); },
              .metrics_collection_callback = nullptr,
              .apply_cache_factor_from_config = true,
              .prune_unread_entries = true,
              .extra_index_cb = nullptr,
          }) {
  register_state_group_caches();
}

StateGroupWorkerStore::StateGroupWorkerStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* background_updater,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : StateBackgroundUpdateStore(std::move(database),
                                 db_conn,
                                 clock,
                                 config,
                                 background_updater,
                                 std::move(cache_invalidation_stream)),
      state_group_cache_(
          "*stateGroupCache*", clock, server_name_, /*max_entries=*/50000),
      state_group_members_cache_(
          "*stateGroupMembersCache*", clock, server_name_, /*max_entries=*/500000),
      state_group_delta_cache_(
          pcp::util::caches::LruCacheOptions<std::int64_t, StateGroupDelta>{
              .max_size = 10000,
              .clock = &clock,
              .server_name = server_name_,
              .cache_name = std::string("get_state_group_delta"),
              .size_callback =
                  [](const StateGroupDelta& d) -> std::size_t { return d.size(); },
              .metrics_collection_callback = nullptr,
              .apply_cache_factor_from_config = true,
              .prune_unread_entries = true,
              .extra_index_cb = nullptr,
          }) {
  register_state_group_caches();
}

void StateGroupWorkerStore::register_state_group_caches() {
  register_cache(
      "get_state_group_delta",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty() && !sql_is_null(key[0])) {
                  state_group_delta_cache_.invalidate(sql_as_int(key[0]));
                }
              },
          .invalidate_all =
              [this]() { state_group_delta_cache_.invalidate_all(); },
      });
}

StateGroupDelta StateGroupWorkerStore::get_state_group_delta(
    std::int64_t state_group) {
  if (auto cached = state_group_delta_cache_.get(state_group);
      cached.has_value()) {
    return *cached;
  }

  StateGroupDelta result = db_pool_->run_interaction(
      "get_state_group_delta",
      [state_group](LoggingTransaction& txn) -> StateGroupDelta {
        // Группа, состояние которой дублирует skip-группа (same_state_as), могла
        // быть удалена — возвращаем parent.id только если она всё ещё существует.
        txn.execute(
            "SELECT e.prev_state_group, parent.id "
            "FROM state_group_edges AS e "
            "LEFT JOIN state_groups AS prev ON prev.id = e.prev_state_group "
            "LEFT JOIN state_groups AS parent ON parent.id = prev.same_state_as "
            "WHERE e.state_group = ?",
            {state_group});
        const auto row = txn.fetchone();
        if (!row.has_value() || row->empty() || sql_is_null((*row)[0])) {
          return StateGroupDelta{std::nullopt, std::nullopt};
        }
        const std::int64_t edge_prev = sql_as_int((*row)[0]);
        if (edge_prev == 0) {
          return StateGroupDelta{std::nullopt, std::nullopt};
        }

        std::int64_t prev_group = edge_prev;
        if (row->size() >= 2 && !sql_is_null((*row)[1])) {
          const std::int64_t parent_id = sql_as_int((*row)[1]);
          if (parent_id != 0) {
            prev_group = parent_id;
          }
        }

        const auto delta_rows = txn.simple_select_list_txn(
            "state_groups_state",
            SqlKeyValues{{"state_group", state_group}},
            {"type", "state_key", "event_id"});

        pcp::types::StateMap<std::string> delta;
        for (const auto& drow : delta_rows) {
          if (drow.size() < 3) {
            continue;
          }
          if (sql_is_null(drow[2])) {
            // При наличии tombstone возвращаем {nullopt, nullopt}, как в upstream.
            return StateGroupDelta{std::nullopt, std::nullopt};
          }
          delta.emplace(
              pcp::types::StateKey{sql_as_str(drow[0]), sql_as_str(drow[1])},
              sql_as_str(drow[2]));
        }

        return StateGroupDelta{prev_group, std::move(delta)};
      });

  state_group_delta_cache_.set(state_group, result);
  return result;
}

std::map<std::int64_t, pcp::types::StateMap<std::string>>
StateGroupWorkerStore::_get_state_groups_from_groups(
    const std::vector<std::int64_t>& groups,
    const pcp::types::StateFilter& state_filter) {
  auto scope = pcp::logging::start_active_span("_get_state_groups_from_groups");

  std::map<std::int64_t, pcp::types::StateMap<std::string>> results;
  for (const auto& chunk : pcp::util::batch_iter(groups, 100)) {
    auto res = db_pool_->run_interaction(
        "_get_state_groups_from_groups",
        [this, &chunk, &state_filter](LoggingTransaction& txn) {
          return _get_state_groups_from_groups_txn(txn, chunk, state_filter);
        });
    for (auto& [sg, smap] : res) {
      results.insert_or_assign(sg, std::move(smap));
    }
  }
  return results;
}

std::pair<pcp::types::StateMap<std::string>, bool>
StateGroupWorkerStore::_get_state_for_group_using_cache(
    StateDictionaryCache& cache,
    std::int64_t group,
    const pcp::types::StateFilter& state_filter) {
  auto scope =
      pcp::logging::start_active_span("_get_state_for_group_using_cache");

  std::optional<std::vector<pcp::types::StateKey>> dict_keys;
  if (!state_filter.has_wildcards()) {
    dict_keys = state_filter.concrete_types();
  }

  const auto cache_entry = cache.get(group, dict_keys);
  auto filtered = filter_dictionary_entry(state_filter, cache_entry.value);

  if (cache_entry.full || state_filter.is_full()) {
    return {std::move(filtered), cache_entry.full};
  }

  bool missing_types = false;
  if (state_filter.has_wildcards()) {
    missing_types = true;
  } else {
    for (const auto& key : *dict_keys) {
      if (!cache_entry.value.contains(key) &&
          !cache_entry.known_absent.contains(key)) {
        missing_types = true;
        break;
      }
    }
  }

  return {std::move(filtered), !missing_types};
}

std::map<std::int64_t, pcp::types::StateMap<std::string>>
StateGroupWorkerStore::_get_state_for_groups(
    const std::vector<std::int64_t>& groups,
    const std::optional<pcp::types::StateFilter>& state_filter_opt) {
  auto scope = pcp::logging::start_active_span("_get_state_for_groups");

  if (groups.empty()) {
    return {};
  }

  const pcp::types::StateFilter state_filter =
      state_filter_opt.has_value() ? *state_filter_opt
                                   : pcp::types::StateFilter::all();

  const auto [member_filter, non_member_filter] = state_filter.get_member_split();

  auto [non_member_state, incomplete_groups_nm] =
      _get_state_for_groups_using_cache(
          groups, state_group_cache_, non_member_filter);
  auto [member_state, incomplete_groups_m] =
      _get_state_for_groups_using_cache(
          groups, state_group_members_cache_, member_filter);

  std::map<std::int64_t, pcp::types::StateMap<std::string>> state =
      std::move(non_member_state);
  for (const auto& [group, m_map] : member_state) {
    auto& target = state[group];
    for (const auto& [k, v] : m_map) {
      target.insert_or_assign(k, v);
    }
  }

  std::set<std::int64_t> incomplete_groups = std::move(incomplete_groups_m);
  incomplete_groups.insert(incomplete_groups_nm.begin(),
                           incomplete_groups_nm.end());
  if (incomplete_groups.empty()) {
    return state;
  }

  const std::uint64_t cache_sequence_nm = state_group_cache_.sequence();
  const std::uint64_t cache_sequence_m = state_group_members_cache_.sequence();

  // Расширяем фильтр для повышения процента попаданий в DictionaryCache.
  const pcp::types::StateFilter db_state_filter = state_filter.return_expanded();

  std::vector<std::int64_t> incomplete_vec(incomplete_groups.begin(),
                                           incomplete_groups.end());
  const auto group_to_state_dict =
      _get_state_groups_from_groups(incomplete_vec, db_state_filter);

  _insert_into_cache(
      group_to_state_dict, db_state_filter, cache_sequence_m, cache_sequence_nm);

  for (const auto& [group, group_state_dict] : group_to_state_dict) {
    state[group] = state_filter.filter_state(group_state_dict);
  }

  return state;
}

std::map<std::int64_t, pcp::types::StateMap<std::string>>
StateGroupWorkerStore::_get_state_for_groups(
    const std::set<std::int64_t>& groups,
    const std::optional<pcp::types::StateFilter>& state_filter) {
  std::vector<std::int64_t> vec(groups.begin(), groups.end());
  return _get_state_for_groups(vec, state_filter);
}

std::pair<std::map<std::int64_t, pcp::types::StateMap<std::string>>,
          std::set<std::int64_t>>
StateGroupWorkerStore::_get_state_for_groups_using_cache(
    const std::vector<std::int64_t>& groups,
    StateDictionaryCache& cache,
    const pcp::types::StateFilter& state_filter) {
  auto scope =
      pcp::logging::start_active_span("_get_state_for_groups_using_cache");

  std::set<std::int64_t> unique_groups(groups.begin(), groups.end());
  std::map<std::int64_t, pcp::types::StateMap<std::string>> results;
  std::set<std::int64_t> incomplete_groups;

  for (const std::int64_t group : unique_groups) {
    auto [state_dict_ids, got_all] =
        _get_state_for_group_using_cache(cache, group, state_filter);
    results.emplace(group, std::move(state_dict_ids));
    if (!got_all) {
      incomplete_groups.insert(group);
    }
  }

  return {std::move(results), std::move(incomplete_groups)};
}

void StateGroupWorkerStore::_insert_into_cache(
    const std::map<std::int64_t, pcp::types::StateMap<std::string>>&
        group_to_state_dict,
    const pcp::types::StateFilter& state_filter,
    std::uint64_t cache_seq_num_members,
    std::uint64_t cache_seq_num_non_members) {
  const auto [member_filter, non_member_filter] = state_filter.get_member_split();

  const bool members_full = member_filter.is_full();
  const auto member_types =
      members_full ? std::vector<pcp::types::StateKey>{}
                   : member_filter.concrete_types();

  const bool non_members_full = non_member_filter.is_full();
  const auto non_member_types =
      non_members_full ? std::vector<pcp::types::StateKey>{}
                       : non_member_filter.concrete_types();

  for (const auto& [group, group_state_dict] : group_to_state_dict) {
    StateDictionaryCache::DictMap state_dict_members;
    StateDictionaryCache::DictMap state_dict_non_members;

    for (const auto& [k, v] : group_state_dict) {
      if (k.first == pcp::api::EventTypes::Member) {
        state_dict_members.emplace(k, v);
      } else {
        state_dict_non_members.emplace(k, v);
      }
    }

    if (members_full) {
      state_group_members_cache_.update(
          cache_seq_num_members, group, state_dict_members);
    } else {
      state_group_members_cache_.update(
          cache_seq_num_members, group, state_dict_members, member_types);
    }

    if (non_members_full) {
      state_group_cache_.update(
          cache_seq_num_non_members, group, state_dict_non_members);
    } else {
      state_group_cache_.update(
          cache_seq_num_non_members, group, state_dict_non_members, non_member_types);
    }
  }
}

std::map<std::int64_t, std::int64_t>
StateGroupWorkerStore::get_previous_state_groups(
    const std::vector<std::int64_t>& state_groups) {
  auto scope = pcp::logging::start_active_span("get_previous_state_groups");
  if (state_groups.empty()) {
    return {};
  }

  const auto rows = db_pool_->simple_select_many_batch(
      "state_group_edges",
      "state_group",
      int_range_to_sql_params(state_groups),
      {"state_group", "prev_state_group"},
      {},
      "get_previous_state_groups");

  std::map<std::int64_t, std::int64_t> result;
  for (const auto& row : rows) {
    if (row.size() >= 2 && !sql_is_null(row[0]) && !sql_is_null(row[1])) {
      result.emplace(sql_as_int(row[0]), sql_as_int(row[1]));
    }
  }
  return result;
}

std::map<std::int64_t, std::int64_t>
StateGroupWorkerStore::get_previous_state_groups(
    const std::set<std::int64_t>& state_groups) {
  std::vector<std::int64_t> vec(state_groups.begin(), state_groups.end());
  return get_previous_state_groups(vec);
}

std::map<std::int64_t, std::int64_t>
StateGroupWorkerStore::get_next_state_groups(
    const std::vector<std::int64_t>& state_groups) {
  auto scope = pcp::logging::start_active_span("get_next_state_groups");
  if (state_groups.empty()) {
    return {};
  }

  const auto rows = db_pool_->simple_select_many_batch(
      "state_group_edges",
      "prev_state_group",
      int_range_to_sql_params(state_groups),
      {"state_group", "prev_state_group"},
      {},
      "get_next_state_groups");

  std::map<std::int64_t, std::int64_t> result;
  for (const auto& row : rows) {
    if (row.size() >= 2 && !sql_is_null(row[0]) && !sql_is_null(row[1])) {
      result.emplace(sql_as_int(row[0]), sql_as_int(row[1]));
    }
  }
  return result;
}

std::map<std::int64_t, std::int64_t>
StateGroupWorkerStore::get_next_state_groups(
    const std::set<std::int64_t>& state_groups) {
  std::vector<std::int64_t> vec(state_groups.begin(), state_groups.end());
  return get_next_state_groups(vec);
}

void StateGroupWorkerStore::invalidate_state_group_delta(
    std::int64_t state_group) {
  state_group_delta_cache_.invalidate(state_group);
}

// ============================================================================
// StateGroupStore (StateGroupDataStore)
// ============================================================================

StateGroupStore::StateGroupStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<StateGroupDeletionStore> state_deletion_store,
    BackgroundUpdater* background_updater,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : StateGroupWorkerStore(std::move(database),
                            clock,
                            config,
                            background_updater,
                            std::move(cache_invalidation_stream)),
      state_deletion_store_(std::move(state_deletion_store)) {
  init_state_group_store(nullptr);
}

StateGroupStore::StateGroupStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<StateGroupDeletionStore> state_deletion_store,
    BackgroundUpdater* background_updater,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : StateGroupWorkerStore(std::move(database),
                            db_conn,
                            clock,
                            config,
                            background_updater,
                            std::move(cache_invalidation_stream)),
      state_deletion_store_(std::move(state_deletion_store)) {
  init_state_group_store(db_conn);
}

void StateGroupStore::init_state_group_store(
    LoggingDatabaseConnection* db_conn) {
  // Предварительно регистрируем серии метрик, чтобы Prometheus rate() работал с нуля.
  for (const std::string& reason :
       std::array<std::string, 3>{"hop_limit", "no_prev_group", "purge"}) {
    (void)state_group_full_copies_counter().labels(pcp::metrics::LabelValues{reason, server_name_});
  }

  auto get_max_state_group_txn = [](Cursor& txn) -> std::int64_t {
    txn.execute("SELECT COALESCE(max(id), 0) FROM state_groups");
    const auto row = txn.fetchone();
    if (!row.has_value() || row->empty() || sql_is_null((*row)[0])) {
      return 0;
    }
    return sql_as_int((*row)[0]);
  };

  if (db_conn != nullptr) {
    state_group_seq_gen_ = pcp::storage::util::build_sequence_generator(
        *db_conn,
        *database_engine_,
        get_max_state_group_txn,
        "state_group_id_seq",
        std::string_view("state_groups"),
        std::string_view("id"));
  } else {
    db_pool_->run_with_connection([&](LoggingDatabaseConnection& conn) {
      state_group_seq_gen_ = pcp::storage::util::build_sequence_generator(
          conn,
          *database_engine_,
          get_max_state_group_txn,
          "state_group_id_seq",
          std::string_view("state_groups"),
          std::string_view("id"));
    });
  }
}

void StateGroupStore::_insert_state_groups_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const std::vector<NewStateGroup>& groups) {
  if (groups.empty()) {
    return;
  }

  std::vector<SqlParams> sg_rows;
  std::vector<SqlParams> edge_rows;
  std::vector<SqlParams> state_rows;
  sg_rows.reserve(groups.size());
  edge_rows.reserve(groups.size());

  for (const auto& g : groups) {
    const SqlValue chain_pos_val =
        g.chain_pos.has_value() ? SqlValue{*g.chain_pos} : SqlValue{SQL_NULL};
    const SqlValue same_state_val =
        g.same_state_as.has_value() ? SqlValue{*g.same_state_as}
                                    : SqlValue{SQL_NULL};

    sg_rows.push_back(SqlParams{
        g.state_group, room_id, g.event_id, chain_pos_val, same_state_val});

    if (g.prev_group.has_value()) {
      edge_rows.push_back(SqlParams{g.state_group, *g.prev_group});
    }

    for (const auto& [key, state_id] : g.rows) {
      const SqlValue ev_val =
          state_id.has_value() ? SqlValue{*state_id} : SqlValue{SQL_NULL};
      state_rows.push_back(
          SqlParams{g.state_group, room_id, key.first, key.second, ev_val});
    }
  }

  txn.simple_insert_many_txn(
      "state_groups",
      {"id", "room_id", "event_id", "chain_pos", "same_state_as"},
      sg_rows);

  if (!edge_rows.empty()) {
    txn.simple_insert_many_txn(
        "state_group_edges", {"state_group", "prev_state_group"}, edge_rows);
  }

  if (!state_rows.empty()) {
    txn.simple_insert_many_txn(
        "state_groups_state",
        {"state_group", "room_id", "type", "state_key", "event_id"},
        state_rows);
  }
}

std::optional<DeltaBase> StateGroupStore::_choose_delta_base_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const std::string& event_id,
    std::int64_t prev_group) {
  const auto prev_chain_pos_val = txn.simple_select_one_onecol_txn(
      "state_groups",
      SqlKeyValues{{"id", prev_group}},
      "chain_pos",
      /*allow_none=*/false);

  if (!prev_chain_pos_val.has_value() || sql_is_null(*prev_chain_pos_val)) {
    // prev_group записана без chain_pos (старая линейная цепочка дельт).
    return _choose_delta_base_on_line_txn(txn, room_id, event_id, prev_group);
  }

  const std::int64_t prev_chain_pos = sql_as_int(*prev_chain_pos_val);
  const std::int64_t chain_pos = prev_chain_pos + 1;
  if (chain_pos >= SKIP_CHAIN_LENGTH) {
    // Цепочка skip-chain полностью заполнена — требуется новая полная копия.
    return std::nullopt;
  }

  const std::int64_t target = skip_target(chain_pos);
  if (target == prev_chain_pos) {
    return DeltaBase{prev_group, chain_pos};
  }

  // Позиция кратна 32 — вставляем промежуточную skip-группу, сворачивающую
  // все пройденные дельты от prev_group до target.
  const auto walk = _walk_prev_groups_txn(txn, prev_group, target);
  if (!walk.has_value()) {
    return std::nullopt;
  }

  const auto& [walked_groups, base, base_chain_pos] = *walk;
  (void)base_chain_pos;
  return _insert_skip_group_txn(
      txn, room_id, event_id, prev_group, base, walked_groups, chain_pos);
}

std::optional<DeltaBase> StateGroupStore::_choose_delta_base_on_line_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const std::string& event_id,
    std::int64_t prev_group) {
  auto walk = _walk_prev_groups_txn(txn, prev_group, std::nullopt);
  if (!walk.has_value()) {
    return std::nullopt;
  }

  auto [walked_groups, base, base_chain_pos] = std::move(*walk);
  if (base == prev_group) {
    // prev_group является полной копией без chain_pos — используем как позицию 0.
    return DeltaBase{prev_group, 1};
  }

  const std::int64_t level = SKIP_CHAIN_LEVELS[0];
  std::int64_t chain_pos = 0;

  if (!base_chain_pos.has_value()) {
    // Линейная цепочка заканчивается полной копией без chain_pos:
    // skip-группа занимает позицию 32 на новой skip-chain.
    chain_pos = level;
  } else {
    // Линейная цепочка примыкает к существующей skip-chain:
    // берём ближайшее кратное 32 выше base_chain_pos.
    chain_pos = (*base_chain_pos / level + 1) * level;
    if (chain_pos >= SKIP_CHAIN_LENGTH) {
      return std::nullopt;
    }

    const std::int64_t target = skip_target(chain_pos);
    if (*base_chain_pos > target) {
      auto chain_walk = _walk_prev_groups_txn(txn, base, target);
      if (!chain_walk.has_value()) {
        return std::nullopt;
      }
      auto& [extra_groups, new_base, unused_pos] = *chain_walk;
      (void)unused_pos;
      walked_groups.insert(walked_groups.end(),
                           extra_groups.begin(),
                           extra_groups.end());
      base = new_base;
    }
  }

  return _insert_skip_group_txn(
      txn, room_id, event_id, prev_group, base, walked_groups, chain_pos);
}

DeltaBase StateGroupStore::_insert_skip_group_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const std::string& event_id,
    std::int64_t prev_group,
    std::int64_t base,
    const std::vector<std::int64_t>& walked_groups,
    std::int64_t chain_pos) {
  if (state_deletion_store_ != nullptr) {
    const auto missing =
        state_deletion_store_->_check_state_groups_and_bump_deletion_txn(
            txn, {base});
    if (!missing.empty()) {
      throw std::runtime_error(
          "Trying to persist state with unpersisted base group: " +
          std::to_string(base));
    }
  }

  const std::int64_t skip_group = state_group_seq_gen_->get_next_id_txn(txn);
  auto rows = _fold_rows_txn(txn, walked_groups);
  _insert_state_groups_txn(
      txn,
      room_id,
      {NewStateGroup{
          .state_group = skip_group,
          .event_id = event_id,
          .prev_group = base,
          .rows = std::move(rows),
          .chain_pos = chain_pos,
          .same_state_as = prev_group,
      }});

  return DeltaBase{skip_group, chain_pos + 1};
}

std::optional<
    std::tuple<std::vector<std::int64_t>, std::int64_t, std::optional<std::int64_t>>>
StateGroupStore::_walk_prev_groups_txn(LoggingTransaction& txn,
                                       std::int64_t state_group,
                                       std::optional<std::int64_t> target) {
  std::string keep_walking;
  SqlParams args;
  if (!target.has_value()) {
    keep_walking = "g.chain_pos IS NULL";
    args = SqlParams{state_group, MAX_STATE_DELTA_HOPS + 1};
  } else {
    keep_walking = "g.chain_pos > ?";
    args = SqlParams{state_group, *target, MAX_STATE_DELTA_HOPS + 1};
  }

  const std::string sql =
      "WITH RECURSIVE walk(state_group, depth) AS ("
      "    SELECT CAST(? AS BIGINT), 0 "
      "    UNION ALL "
      "    SELECT e.prev_state_group, w.depth + 1 "
      "    FROM walk AS w "
      "    INNER JOIN state_groups AS g ON g.id = w.state_group "
      "    INNER JOIN state_group_edges AS e ON e.state_group = w.state_group "
      "    WHERE " +
      keep_walking +
      " AND w.depth < ?"
      ") "
      "SELECT w.state_group, g.chain_pos "
      "FROM walk AS w "
      "INNER JOIN state_groups AS g ON g.id = w.state_group "
      "ORDER BY w.depth";

  txn.execute(sql, args);
  const auto walk_rows = txn.fetchall();

  // Если получено больше MAX_STATE_DELTA_HOPS + 1 строк, лимит переходов исчерпан.
  if (walk_rows.empty() ||
      static_cast<std::int64_t>(walk_rows.size()) > MAX_STATE_DELTA_HOPS + 1) {
    return std::nullopt;
  }

  const auto& last_row = walk_rows.back();
  const std::int64_t base = sql_as_int(last_row[0]);
  const std::optional<std::int64_t> base_chain_pos =
      (last_row.size() >= 2) ? sql_as_opt_int(last_row[1]) : std::nullopt;

  std::vector<std::int64_t> walked_groups;
  walked_groups.reserve(walk_rows.size() - 1);
  for (std::size_t i = 0; i + 1 < walk_rows.size(); ++i) {
    walked_groups.push_back(sql_as_int(walk_rows[i][0]));
  }

  return std::make_tuple(std::move(walked_groups), base, base_chain_pos);
}

std::map<pcp::types::StateKey, std::optional<std::string>>
StateGroupStore::_fold_rows_txn(
    LoggingTransaction& txn, const std::vector<std::int64_t>& walked_groups) {
  std::unordered_map<std::int64_t,
                     std::map<pcp::types::StateKey, std::optional<std::string>>>
      rows_by_group;
  rows_by_group.reserve(walked_groups.size());
  for (const std::int64_t g : walked_groups) {
    rows_by_group.try_emplace(g);
  }

  if (!walked_groups.empty()) {
    const auto rows = txn.simple_select_many_txn(
        "state_groups_state",
        "state_group",
        int_range_to_sql_params(walked_groups),
        {},
        {"state_group", "type", "state_key", "event_id"});
    for (const auto& row : rows) {
      if (row.size() < 4 || sql_is_null(row[0])) {
        continue;
      }
      const std::int64_t g = sql_as_int(row[0]);
      rows_by_group[g].insert_or_assign(
          pcp::types::StateKey{sql_as_str(row[1]), sql_as_str(row[2])},
          sql_as_opt_str(row[3]));
    }
  }

  // Применяем от наиболее дальних к ближайшим, чтобы более новые строки (включая tombstones) побеждали.
  std::map<pcp::types::StateKey, std::optional<std::string>> folded;
  for (auto it = walked_groups.rbegin(); it != walked_groups.rend(); ++it) {
    const auto git = rows_by_group.find(*it);
    if (git == rows_by_group.end()) {
      continue;
    }
    for (const auto& [k, v] : git->second) {
      folded.insert_or_assign(k, v);
    }
  }
  return folded;
}

std::vector<std::pair<pcp::events::EventPtr, pcp::state::UnpersistedEventContext>>
StateGroupStore::store_state_deltas_for_batched(
    std::vector<
        std::pair<pcp::events::EventPtr, pcp::state::UnpersistedEventContext>>
        events_and_context,
    const std::string& room_id,
    std::int64_t prev_group) {
  auto scope = pcp::logging::start_active_span("store_state_deltas_for_batched");
  pcp::logging::tag_args({{"room_id", room_id}});

  const std::int64_t full_copies = db_pool_->run_interaction(
      "store_state_deltas_for_batched.insert_deltas_group",
      [&](LoggingTransaction& txn) -> std::int64_t {
        if (state_deletion_store_ != nullptr) {
          const auto missing =
              state_deletion_store_->_check_state_groups_and_bump_deletion_txn(
                  txn, {prev_group});
          if (!missing.empty()) {
            throw std::runtime_error(
                "Trying to persist state with unpersisted prev_group: " +
                std::to_string(prev_group));
          }
        }

        std::size_t num_state_groups = 0;
        for (const auto& [event, _] : events_and_context) {
          if (event != nullptr && event->is_state()) {
            ++num_state_groups;
          }
        }

        std::vector<NewStateGroup> new_groups;
        std::vector<std::int64_t> allocated_ids;
        std::size_t allocated_idx = 0;
        std::optional<std::int64_t> chain_pos;
        std::int64_t local_full_copies = 0;
        std::int64_t sg_before = prev_group;

        for (auto& [event, context] : events_and_context) {
          if (event == nullptr || !event->is_state()) {
            context.state_group_after_event = sg_before;
            context.state_group_before_event = sg_before;
            continue;
          }

          const pcp::types::StateKey sk{event->type(), event->require_state_key()};
          pcp::types::StateMap<std::string> delta{{sk, event->event_id()}};
          std::map<pcp::types::StateKey, std::optional<std::string>> rows{
              {sk, event->event_id()}};

          std::optional<DeltaBase> base;
          if (chain_pos.has_value() &&
              ((*chain_pos + 1) % SKIP_CHAIN_LEVELS[0]) != 0) {
            base = DeltaBase{sg_before, *chain_pos + 1};
          } else {
            _insert_state_groups_txn(txn, room_id, new_groups);
            num_state_groups -= new_groups.size();
            new_groups.clear();

            base = _choose_delta_base_txn(
                txn, room_id, event->event_id(), sg_before);
            if (!base.has_value()) {
              if (!context.state_map_before_event.has_value()) {
                throw std::logic_error(
                    "state_map_before_event is required when falling back to full copy");
              }
              rows = to_nullable_state_rows(*context.state_map_before_event);
              rows.insert_or_assign(sk, event->event_id());
              ++local_full_copies;
            }

            allocated_ids =
                state_group_seq_gen_->get_next_mult_txn(txn, num_state_groups);
            allocated_idx = 0;
          }

          const std::int64_t sg_after = allocated_ids[allocated_idx++];
          chain_pos = base.has_value() ? base->chain_pos : 0;

          new_groups.push_back(NewStateGroup{
              .state_group = sg_after,
              .event_id = event->event_id(),
              .prev_group = base.has_value()
                                ? std::optional<std::int64_t>(base->group)
                                : std::nullopt,
              .rows = std::move(rows),
              .chain_pos = chain_pos,
              .same_state_as = std::nullopt,
          });

          context.state_group_after_event = sg_after;
          context.state_group_before_event = sg_before;
          context.state_delta_due_to_event = std::move(delta);
          sg_before = sg_after;
        }

        _insert_state_groups_txn(txn, room_id, new_groups);
        return local_full_copies;
      });

  if (full_copies > 0) {
    state_group_full_copies_counter()
        .labels(pcp::metrics::LabelValues{"hop_limit", server_name_})
        .inc(static_cast<double>(full_copies));
  }

  return events_and_context;
}

std::int64_t StateGroupStore::store_state_group(
    const std::string& event_id,
    const std::string& room_id,
    std::optional<std::int64_t> prev_group,
    const std::optional<pcp::types::StateMap<std::string>>& delta_ids,
    const std::optional<pcp::types::StateMap<std::string>>& current_state_ids) {
  auto scope = pcp::logging::start_active_span("store_state_group");
  pcp::logging::tag_args({{"event_id", event_id}, {"room_id", room_id}});

  if (!prev_group.has_value() && !current_state_ids.has_value()) {
    throw std::invalid_argument(
        "current_state_ids and prev_group can't both be None");
  }
  if (prev_group.has_value() && !delta_ids.has_value()) {
    throw std::invalid_argument(
        "delta_ids is None when prev_group is not None");
  }

  if (prev_group.has_value()) {
    const auto maybe_state_group = db_pool_->run_interaction(
        "store_state_group.insert_delta_group",
        [&](LoggingTransaction& txn) -> std::optional<std::int64_t> {
          if (state_deletion_store_ != nullptr) {
            const auto missing =
                state_deletion_store_->_check_state_groups_and_bump_deletion_txn(
                    txn, {*prev_group});
            if (!missing.empty()) {
              throw std::runtime_error(
                  "Trying to persist state with unpersisted prev_group: " +
                  std::to_string(*prev_group));
            }
          }

          const auto base =
              _choose_delta_base_txn(txn, room_id, event_id, *prev_group);
          if (!base.has_value()) {
            return std::nullopt;
          }

          const std::int64_t state_group =
              state_group_seq_gen_->get_next_id_txn(txn);
          _insert_state_groups_txn(
              txn,
              room_id,
              {NewStateGroup{
                  .state_group = state_group,
                  .event_id = event_id,
                  .prev_group = base->group,
                  .rows = to_nullable_state_rows(*delta_ids),
                  .chain_pos = base->chain_pos,
                  .same_state_as = std::nullopt,
              }});
          return state_group;
        });

    if (maybe_state_group.has_value()) {
      return *maybe_state_group;
    }
  }

  // Требуется сохранение полной копии состояния: при необходимости материализуем его.
  pcp::types::StateMap<std::string> full_state;
  if (current_state_ids.has_value()) {
    full_state = *current_state_ids;
  } else {
    const auto groups = _get_state_for_groups(std::vector<std::int64_t>{*prev_group});
    const auto it = groups.find(*prev_group);
    if (it != groups.end()) {
      full_state = it->second;
    }
    for (const auto& [k, v] : *delta_ids) {
      full_state.insert_or_assign(k, v);
    }
  }

  const std::int64_t state_group = db_pool_->run_interaction(
      "store_state_group.insert_full_state",
      [&](LoggingTransaction& txn) -> std::int64_t {
        const std::int64_t new_sg = state_group_seq_gen_->get_next_id_txn(txn);
        _insert_state_groups_txn(
            txn,
            room_id,
            {NewStateGroup{
                .state_group = new_sg,
                .event_id = event_id,
                .prev_group = std::nullopt,
                .rows = to_nullable_state_rows(full_state),
                .chain_pos = 0,
                .same_state_as = std::nullopt,
            }});

        // Предзаполняем оба DictionaryCache после фиксации транзакции.
        StateDictionaryCache::DictMap current_member_state_ids;
        StateDictionaryCache::DictMap current_non_member_state_ids;
        for (const auto& [key, ev_id] : full_state) {
          if (key.first == pcp::api::EventTypes::Member) {
            current_member_state_ids.emplace(key, ev_id);
          } else {
            current_non_member_state_ids.emplace(key, ev_id);
          }
        }

        const std::uint64_t members_seq = state_group_members_cache_.sequence();
        const std::uint64_t non_members_seq = state_group_cache_.sequence();

        txn.call_after(
            [this, members_seq, new_sg, m = std::move(current_member_state_ids)]() {
              state_group_members_cache_.update(members_seq, new_sg, m);
            });
        txn.call_after([this,
                        non_members_seq,
                        new_sg,
                        nm = std::move(current_non_member_state_ids)]() {
          state_group_cache_.update(non_members_seq, new_sg, nm);
        });

        return new_sg;
      });

  state_group_full_copies_counter()
      .labels(pcp::metrics::LabelValues{prev_group.has_value() ? std::string("hop_limit")
                                      : std::string("no_prev_group"),
               server_name_})
      .inc();

  return state_group;
}

bool StateGroupStore::purge_unreferenced_state_groups(
    const std::string& room_id,
    const std::map<std::int64_t, std::int64_t>&
        state_groups_to_sequence_numbers) {
  auto [deleted, rewritten] = db_pool_->run_interaction(
      "purge_unreferenced_state_groups",
      [this, &room_id, &state_groups_to_sequence_numbers](
          LoggingTransaction& txn) {
        return _purge_unreferenced_state_groups_txn(
            txn, room_id, state_groups_to_sequence_numbers);
      });

  if (rewritten > 0) {
    state_group_full_copies_counter()
        .labels(pcp::metrics::LabelValues{"purge", server_name_})
        .inc(static_cast<double>(rewritten));
  }
  return deleted;
}

std::pair<bool, std::int64_t>
StateGroupStore::_purge_unreferenced_state_groups_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const std::map<std::int64_t, std::int64_t>&
        state_groups_to_sequence_numbers) {
  std::set<std::int64_t> state_groups_to_delete;
  if (state_deletion_store_ != nullptr) {
    state_groups_to_delete =
        state_deletion_store_->get_state_groups_ready_for_potential_deletion_txn(
            txn, state_groups_to_sequence_numbers);
  } else {
    for (const auto& [sg, _] : state_groups_to_sequence_numbers) {
      state_groups_to_delete.insert(sg);
    }
  }

  if (state_groups_to_delete.empty()) {
    return {false, 0};
  }

  auto log = state_store_logger();
  log->info("[purge] found " + std::to_string(state_groups_to_delete.size()) +
            " state groups to delete");

  const auto rows = txn.simple_select_many_txn(
      "state_group_edges",
      "prev_state_group",
      int_range_to_sql_params(state_groups_to_delete),
      {},
      {"state_group"});

  std::set<std::int64_t> remaining_state_groups;
  for (const auto& row : rows) {
    if (row.empty() || sql_is_null(row[0])) {
      continue;
    }
    const std::int64_t sg = sql_as_int(row[0]);
    if (!state_groups_to_delete.contains(sg)) {
      remaining_state_groups.insert(sg);
    }
  }

  log->info("[purge] de-delta-ing " +
            std::to_string(remaining_state_groups.size()) +
            " remaining state groups");

  // Преобразуем оставшиеся группы, ссылающиеся на удаляемые, в полные копии.
  for (const std::int64_t sg : remaining_state_groups) {
    log->info("[purge] de-delta-ing remaining state group " +
              std::to_string(sg));
    const auto curr_state_by_group =
        _get_state_groups_from_groups_txn(txn, {sg});
    const auto& curr_state = curr_state_by_group.at(sg);

    txn.simple_delete_txn("state_groups_state",
                          SqlKeyValues{{"state_group", sg}});
    txn.simple_delete_txn("state_group_edges",
                          SqlKeyValues{{"state_group", sg}});

    std::vector<SqlParams> insert_rows;
    insert_rows.reserve(curr_state.size());
    for (const auto& [key, state_id] : curr_state) {
      insert_rows.push_back(
          SqlParams{sg, room_id, key.first, key.second, state_id});
    }
    if (!insert_rows.empty()) {
      txn.simple_insert_many_txn(
          "state_groups_state",
          {"state_group", "room_id", "type", "state_key", "event_id"},
          insert_rows);
    }
  }

  log->info("[purge] removing redundant state groups");
  std::vector<SqlParams> delete_params;
  delete_params.reserve(state_groups_to_delete.size());
  for (const std::int64_t sg : state_groups_to_delete) {
    delete_params.push_back(SqlParams{sg});
  }

  txn.execute_batch("DELETE FROM state_groups_state WHERE state_group = ?",
                    delete_params);
  txn.execute_batch("DELETE FROM state_group_edges WHERE state_group = ?",
                    delete_params);
  txn.execute_batch("DELETE FROM state_groups WHERE id = ?", delete_params);
  txn.execute_batch(
      "DELETE FROM state_groups_pending_deletion WHERE state_group = ?",
      delete_params);

  return {true, static_cast<std::int64_t>(remaining_state_groups.size())};
}

void StateGroupStore::purge_room_state(const std::string& room_id) {
  db_pool_->run_interaction(
      "purge_room_state",
      [this, &room_id](LoggingTransaction& txn) {
        _purge_room_state_txn(txn, room_id);
      });
}

void StateGroupStore::_purge_room_state_txn(LoggingTransaction& txn,
                                            const std::string& room_id) {
  auto log = state_store_logger();
  log->info("[purge] removing " + room_id + " from state_group_edges");

  if (database_engine_->is_postgres()) {
    // Отключаем statement_timeout на время очистки комнаты.
    txn.execute("SET LOCAL statement_timeout = 0");
  }

  txn.execute(
      "DELETE FROM state_group_edges AS sge WHERE sge.state_group IN ("
      "    SELECT id FROM state_groups AS sg WHERE sg.room_id = ?"
      ")",
      {room_id});

  log->info("[purge] removing " + room_id + " from state_groups_state");
  txn.execute(
      "DELETE FROM state_groups_state AS sgs WHERE sgs.state_group IN ("
      "    SELECT id FROM state_groups AS sg WHERE sg.room_id = ?"
      ")",
      {room_id});

  log->info("[purge] removing " + room_id + " from state_groups");
  txn.simple_delete_txn("state_groups", SqlKeyValues{{"room_id", room_id}});
}

}  // namespace pcp::storage::state
