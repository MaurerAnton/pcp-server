#include "pcp/storage/databases/main/receipts_presence.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/iterutils.hpp"

#include <algorithm>
#include <set>
#include <stdexcept>
#include <unordered_set>

namespace pcp::storage::main {

namespace {

// Потокобезопасная обёртка get-or-compute для TreeDeferredCache с дедупликацией in-flight.
template <typename V, typename ComputeFn>
V tree_cache_get_or_compute(
    pcp::util::caches::TreeDeferredCache<V, std::string>& cache,
    const std::vector<std::string>& key,
    ComputeFn&& compute_fn) {
  if (auto existing = cache.try_get(key); existing.has_value()) {
    return existing->get();
  }
  auto deferred =
      pcp::util::caches::ObservableDeferred<V>::create(/*consume_errors=*/true);
  auto observer = cache.set(key, deferred);
  try {
    V value = std::invoke(std::forward<ComputeFn>(compute_fn));
    deferred->callback(std::move(value));
  } catch (...) {
    deferred->errback(std::current_exception());
  }
  return observer.get();
}

// Извлекает строковое поле из ReplicationRow по JSON-ключу или позиционному индексу.
std::optional<std::string> extract_replication_str(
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

// Собирает UserPresenceState из строки результата выборки 7 столбцов presence_stream.
pcp::api::UserPresenceState decode_presence_row(const SqlRow& row) {
  pcp::api::UserPresenceState state;
  state.user_id = sql_as_str(row[0]);
  state.state = sql_as_str(row[1], std::string(pcp::api::PresenceState::OFFLINE));
  state.last_active_ts = sql_as_int(row[2], 0);
  state.last_federation_update_ts = sql_as_int(row[3], 0);
  state.last_user_sync_ts = sql_as_int(row[4], 0);
  state.status_msg = sql_as_opt_str(row[5]);
  state.currently_active = sql_as_bool(row[6], false);
  return state;
}

}  // namespace

// ============================================================================
// ReceiptInRoom и ReceiptEventOrdering
// ============================================================================

pcp::Json ReceiptInRoom::merge_to_content(
    const std::vector<ReceiptInRoom>& receipts) {
  // MSC4102: нетредовые квитанции всегда заменяют тредовые при совпадении (user_id, event_id).
  std::set<std::pair<std::string, std::string>> unthreaded_receipts;
  for (const auto& receipt : receipts) {
    if (!receipt.thread_id.has_value()) {
      unthreaded_receipts.emplace(receipt.user_id, receipt.event_id);
    }
  }

  pcp::Json content = pcp::Json::object();
  for (const auto& receipt : receipts) {
    pcp::Json data = receipt.data;
    if (receipt.thread_id.has_value()) {
      if (unthreaded_receipts.contains({receipt.user_id, receipt.event_id})) {
        continue;
      }
      if (!data.is_object()) {
        data = pcp::Json::object();
      }
      data["thread_id"] = *receipt.thread_id;
    }

    auto& event_obj = content[receipt.event_id];
    if (!event_obj.is_object()) {
      event_obj = pcp::Json::object();
    }
    auto& type_obj = event_obj[receipt.receipt_type];
    if (!type_obj.is_object()) {
      type_obj = pcp::Json::object();
    }
    type_obj[receipt.user_id] = std::move(data);
  }

  return content;
}

pcp::Json ReceiptEventOrdering::to_json() const {
  return pcp::Json{
      {"event_id", event_id},
      {"topological_ordering", topological_ordering},
      {"stream_ordering", stream_ordering},
  };
}

// ============================================================================
// ReceiptsWorkerStore
// ============================================================================

ReceiptsWorkerStore::ReceiptsWorkerStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      instance_name_(config.worker.instance_name) {
  init_receipts_worker_store(
      db_conn, config.worker.writers.receipts, std::move(notify_replication));
}

ReceiptsWorkerStore::ReceiptsWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : ReceiptsWorkerStore(std::move(database),
                          nullptr,
                          clock,
                          config,
                          std::move(cache_invalidation_stream),
                          std::move(notify_replication)) {}

ReceiptsWorkerStore::ReceiptsWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::string instance_name,
    std::vector<std::string> writers,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(std::move(database),
                   clock,
                   std::move(server_name),
                   std::move(cache_invalidation_stream)),
      instance_name_(std::move(instance_name)) {
  init_receipts_worker_store(
      nullptr, std::move(writers), std::move(notify_replication));
}

void ReceiptsWorkerStore::init_receipts_worker_store(
    LoggingDatabaseConnection* db_conn,
    std::vector<std::string> writers,
    util::NotifyReplicationCallback notify_replication) {
  can_write_to_receipts_ =
      std::find(writers.begin(), writers.end(), instance_name_) != writers.end();

  auto init_with_conn = [&](LoggingDatabaseConnection& conn) {
    util::MultiWriterIdGeneratorOptions opts;
    opts.stream_name = "receipts";
    opts.server_name = server_name_;
    opts.instance_name = instance_name_;
    opts.tables = {{"receipts_linearized", "instance_name", "stream_id"}};
    opts.sequence_name = "receipts_sequence";
    opts.writers = writers;
    opts.positive = true;
    opts.notify_replication = notify_replication;

    receipts_id_gen_ = std::make_unique<util::MultiWriterIdGenerator>(
        conn, db_pool_.get(), std::move(opts));

    const auto max_receipts_stream_id = get_max_receipt_stream_id();
    auto [prefill, min_receipts_stream_id] = db_pool_->get_cache_dict(
        conn,
        "receipts_linearized",
        "room_id",
        "stream_id",
        max_receipts_stream_id.stream,
        /*limit=*/10000);

    receipts_stream_cache_ =
        std::make_unique<pcp::util::caches::StreamChangeCache>(
            "ReceiptsRoomChangeCache",
            server_name_,
            min_receipts_stream_id,
            /*max_size=*/10000,
            prefill);
  };

  if (db_conn != nullptr) {
    init_with_conn(*db_conn);
  } else {
    db_pool_->run_with_connection(init_with_conn);
  }

  receipts_for_user_with_orderings_cache_ =
      std::make_unique<pcp::util::caches::DeferredCache<
          UserReceiptTypeKey,
          std::map<std::string, ReceiptEventOrdering>>>(
          "_get_receipts_for_user_with_orderings",
          *clock_,
          server_name_,
          /*max_entries=*/1000);

  linearized_receipts_for_room_cache_ =
      std::make_unique<pcp::util::caches::TreeDeferredCache<
          std::vector<pcp::Json>,
          std::string>>(
          pcp::util::caches::DeferredCacheOptions<
              std::vector<std::string>,
              std::vector<pcp::Json>>{
              .name = "_get_linearized_receipts_for_room",
              .clock = clock_,
              .server_name = server_name_,
              .max_entries = 1000,
          });

  linearized_receipts_for_all_rooms_cache_ =
      std::make_unique<pcp::util::caches::DeferredCache<
          AllRoomsCacheKey,
          AllRoomsReceiptsResult>>(
          "get_linearized_receipts_for_all_rooms",
          *clock_,
          server_name_,
          /*max_entries=*/1000);

  // Регистрируем кэши в SQLBaseStore для межмодульной и репликационной инвалидации.
  register_cache(
      "_get_receipts_for_user_with_orderings",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (key.size() >= 2) {
                  receipts_for_user_with_orderings_cache_->invalidate(
                      {sql_as_str(key[0]), sql_as_str(key[1])});
                } else {
                  receipts_for_user_with_orderings_cache_->invalidate_all();
                }
              },
          .invalidate_all =
              [this]() {
                receipts_for_user_with_orderings_cache_->invalidate_all();
              },
      });

  register_cache(
      "_get_linearized_receipts_for_room",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (key.empty()) {
                  linearized_receipts_for_room_cache_->invalidate_all();
                  return;
                }
                std::vector<std::string> tree_key;
                tree_key.reserve(key.size());
                for (const auto& elem : key) {
                  tree_key.push_back(sql_as_str(elem));
                }
                linearized_receipts_for_room_cache_->invalidate(tree_key);
              },
          .invalidate_all =
              [this]() {
                linearized_receipts_for_room_cache_->invalidate_all();
              },
      });

  register_cache(
      "get_linearized_receipts_for_all_rooms",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey&) {
                linearized_receipts_for_all_rooms_cache_->invalidate_all();
              },
          .invalidate_all =
              [this]() {
                linearized_receipts_for_all_rooms_cache_->invalidate_all();
              },
      });
}

std::string ReceiptsWorkerStore::serialize_token_cache_key(
    const pcp::types::MultiWriterStreamToken& token) {
  std::string out = std::to_string(token.stream);
  for (const auto& [inst, pos] : token.instance_map) {
    out.push_back('~');
    out.append(inst);
    out.push_back('=');
    out.append(std::to_string(pos));
  }
  return out;
}

std::string ReceiptsWorkerStore::serialize_opt_token_cache_key(
    const std::optional<pcp::types::MultiWriterStreamToken>& token) {
  if (!token.has_value()) {
    return "<none>";
  }
  return serialize_token_cache_key(*token);
}

pcp::types::MultiWriterStreamToken
ReceiptsWorkerStore::get_max_receipt_stream_id() const {
  return pcp::types::MultiWriterStreamToken::from_generator(*receipts_id_gen_);
}

std::int64_t ReceiptsWorkerStore::get_receipt_stream_id_for_instance(
    std::string_view instance_name) const {
  return receipts_id_gen_->get_current_token_for_writer(instance_name);
}

std::optional<std::pair<std::string, std::int64_t>>
ReceiptsWorkerStore::get_last_unthreaded_receipt_for_user_txn(
    LoggingTransaction& txn,
    std::string_view user_id,
    std::string_view room_id,
    const std::vector<std::string>& receipt_types) const {
  auto [clause, args] = make_in_list_sql_clause(
      *database_engine_, "receipt_type", receipt_types);

  const std::string sql =
      "SELECT event_id, event_stream_ordering "
      "FROM receipts_linearized "
      "WHERE " +
      clause +
      " AND user_id = ? "
      "AND room_id = ? "
      "AND thread_id IS NULL "
      "ORDER BY event_stream_ordering DESC "
      "LIMIT 1";

  args.emplace_back(std::string(user_id));
  args.emplace_back(std::string(room_id));
  txn.execute(sql, args);

  const auto row = txn.fetchone();
  if (!row.has_value() || row->size() < 2) {
    return std::nullopt;
  }
  return std::make_pair(sql_as_str((*row)[0]), sql_as_int((*row)[1], 0));
}

std::map<std::string, std::string> ReceiptsWorkerStore::get_receipts_for_user(
    std::string_view user_id,
    const std::vector<std::string>& receipt_types) {
  const auto results =
      get_receipts_for_user_with_orderings(user_id, receipt_types);
  std::map<std::string, std::string> out;
  for (const auto& [room_id, ordering] : results) {
    out.emplace(room_id, ordering.event_id);
  }
  return out;
}

std::map<std::string, ReceiptEventOrdering>
ReceiptsWorkerStore::get_receipts_for_user_with_orderings(
    std::string_view user_id,
    const std::vector<std::string>& receipt_types) {
  std::map<std::string, ReceiptEventOrdering> results;
  const std::string user_str(user_id);

  for (const auto& receipt_type : receipt_types) {
    const auto partial =
        get_receipts_for_user_with_orderings_by_type(user_str, receipt_type);
    for (const auto& [room_id, room_result] : partial) {
      const auto it = results.find(room_id);
      if (it == results.end() ||
          it->second.stream_ordering < room_result.stream_ordering) {
        results[room_id] = room_result;
      }
    }
  }

  return results;
}

std::map<std::string, ReceiptEventOrdering>
ReceiptsWorkerStore::get_receipts_for_user_with_orderings_by_type(
    const std::string& user_id, const std::string& receipt_type) {
  const UserReceiptTypeKey cache_key{user_id, receipt_type};
  return receipts_for_user_with_orderings_cache_->get_or_compute(
      cache_key, [this, &user_id, &receipt_type]() {
        auto rows = db_pool_->run_interaction(
            "get_receipts_for_user_with_orderings",
            [&](LoggingTransaction& txn) {
              const std::string_view sql =
                  "SELECT rl.room_id, rl.event_id, "
                  "e.topological_ordering, e.stream_ordering "
                  "FROM receipts_linearized AS rl "
                  "INNER JOIN events AS e USING (room_id, event_id) "
                  "WHERE rl.room_id = e.room_id "
                  "AND rl.event_id = e.event_id "
                  "AND user_id = ? "
                  "AND receipt_type = ?";
              txn.execute(sql, {SqlValue(user_id), SqlValue(receipt_type)});
              return txn.fetchall();
            });

        std::map<std::string, ReceiptEventOrdering> result;
        for (const auto& row : rows) {
          if (row.size() < 4) {
            continue;
          }
          result[sql_as_str(row[0])] = ReceiptEventOrdering{
              .event_id = sql_as_str(row[1]),
              .topological_ordering = sql_as_int(row[2], 0),
              .stream_ordering = sql_as_int(row[3], 0),
          };
        }
        return result;
      });
}

std::vector<pcp::Json> ReceiptsWorkerStore::get_linearized_receipts_for_rooms(
    const std::vector<std::string>& room_ids,
    const pcp::types::MultiWriterStreamToken& to_key,
    const std::optional<pcp::types::MultiWriterStreamToken>& from_key) {
  std::vector<std::string> filtered_rooms;
  if (from_key.has_value()) {
    const auto changed =
        receipts_stream_cache_->get_entities_changed(room_ids, from_key->stream);
    filtered_rooms.assign(changed.begin(), changed.end());
  } else {
    std::unordered_set<std::string> unique(room_ids.begin(), room_ids.end());
    filtered_rooms.assign(unique.begin(), unique.end());
  }

  const auto results =
      get_linearized_receipts_for_rooms_cached(filtered_rooms, to_key, from_key);

  std::vector<pcp::Json> flat;
  for (const auto& [_, events] : results) {
    flat.insert(flat.end(), events.begin(), events.end());
  }
  return flat;
}

std::vector<pcp::Json> ReceiptsWorkerStore::get_linearized_receipts_for_room(
    std::string_view room_id,
    const pcp::types::MultiWriterStreamToken& to_key,
    const std::optional<pcp::types::MultiWriterStreamToken>& from_key) {
  const std::string room_str(room_id);
  if (from_key.has_value()) {
    if (!receipts_stream_cache_->has_entity_changed(room_str, from_key->stream)) {
      return {};
    }
  }
  return get_linearized_receipts_for_room_cached(room_str, to_key, from_key);
}

std::vector<pcp::Json>
ReceiptsWorkerStore::get_linearized_receipts_for_room_cached(
    const std::string& room_id,
    const pcp::types::MultiWriterStreamToken& to_key,
    const std::optional<pcp::types::MultiWriterStreamToken>& from_key) {
  const std::vector<std::string> cache_key = {
      room_id,
      serialize_token_cache_key(to_key),
      serialize_opt_token_cache_key(from_key),
  };

  return tree_cache_get_or_compute(
      *linearized_receipts_for_room_cache_,
      cache_key,
      [this, &room_id, &to_key, &from_key]() -> std::vector<pcp::Json> {
        const auto rows = db_pool_->run_interaction(
            "get_linearized_receipts_for_room",
            [&](LoggingTransaction& txn) {
              if (from_key.has_value()) {
                const std::string_view sql =
                    "SELECT stream_id, instance_name, receipt_type, user_id, event_id, data "
                    "FROM receipts_linearized "
                    "WHERE room_id = ? AND stream_id > ? AND stream_id <= ?";
                txn.execute(sql,
                            {
                                SqlValue(room_id),
                                SqlValue(from_key->stream),
                                SqlValue(to_key.get_max_stream_pos()),
                            });
              } else {
                const std::string_view sql =
                    "SELECT stream_id, instance_name, receipt_type, user_id, event_id, data "
                    "FROM receipts_linearized "
                    "WHERE room_id = ? AND stream_id <= ?";
                txn.execute(sql,
                            {
                                SqlValue(room_id),
                                SqlValue(to_key.get_max_stream_pos()),
                            });
              }

              std::vector<SqlRow> filtered;
              const pcp::types::AbstractMultiWriterStreamToken* low_ptr =
                  from_key.has_value() ? &(*from_key) : nullptr;
              for (auto& row : txn.fetchall()) {
                if (row.size() < 6) {
                  continue;
                }
                const std::int64_t stream_id = sql_as_int(row[0], 0);
                const std::optional<std::string> inst = sql_as_opt_str(row[1]);
                if (pcp::types::MultiWriterStreamToken::is_stream_position_in_range(
                        low_ptr, &to_key, inst, stream_id)) {
                  filtered.push_back(std::move(row));
                }
              }
              return filtered;
            });

        if (rows.empty()) {
          return {};
        }

        pcp::Json content = pcp::Json::object();
        for (const auto& row : rows) {
          const std::string receipt_type = sql_as_str(row[2]);
          const std::string user_id = sql_as_str(row[3]);
          const std::string event_id = sql_as_str(row[4]);
          auto& event_obj = content[event_id];
          if (!event_obj.is_object()) {
            event_obj = pcp::Json::object();
          }
          auto& type_obj = event_obj[receipt_type];
          if (!type_obj.is_object()) {
            type_obj = pcp::Json::object();
          }
          type_obj[user_id] = db_to_json(row[5]);
        }

        return {pcp::Json{
            {"type", std::string(pcp::api::EduTypes::RECEIPT)},
            {"room_id", room_id},
            {"content", std::move(content)},
        }};
      });
}

std::map<std::string, std::vector<pcp::Json>>
ReceiptsWorkerStore::get_linearized_receipts_for_rooms_cached(
    const std::vector<std::string>& room_ids,
    const pcp::types::MultiWriterStreamToken& to_key,
    const std::optional<pcp::types::MultiWriterStreamToken>& from_key) {
  std::map<std::string, std::vector<pcp::Json>> results;
  if (room_ids.empty()) {
    return results;
  }

  const std::string to_str = serialize_token_cache_key(to_key);
  const std::string from_str = serialize_opt_token_cache_key(from_key);

  // Сначала извлекаем попадания из древовидного кэша (@cachedList).
  std::vector<std::string> missing_rooms;
  missing_rooms.reserve(room_ids.size());
  for (const auto& room_id : room_ids) {
    const std::vector<std::string> key = {room_id, to_str, from_str};
    if (auto cached = linearized_receipts_for_room_cache_->try_get(key);
        cached.has_value()) {
      results[room_id] = cached->get();
    } else {
      missing_rooms.push_back(room_id);
    }
  }

  if (missing_rooms.empty()) {
    return results;
  }

  const auto txn_results = db_pool_->run_interaction(
      "_get_linearized_receipts_for_rooms",
      [&](LoggingTransaction& txn) {
        auto [clause, clause_args] = make_in_list_sql_clause(
            *database_engine_, "room_id", missing_rooms);

        SqlParams params;
        std::string sql;
        if (from_key.has_value()) {
          sql =
              "SELECT stream_id, instance_name, room_id, receipt_type, "
              "user_id, event_id, thread_id, data "
              "FROM receipts_linearized WHERE "
              "stream_id > ? AND stream_id <= ? AND " +
              clause;
          params.emplace_back(from_key->stream);
          params.emplace_back(to_key.get_max_stream_pos());
        } else {
          sql =
              "SELECT stream_id, instance_name, room_id, receipt_type, "
              "user_id, event_id, thread_id, data "
              "FROM receipts_linearized WHERE "
              "stream_id <= ? AND " +
              clause;
          params.emplace_back(to_key.get_max_stream_pos());
        }
        params.insert(params.end(), clause_args.begin(), clause_args.end());
        txn.execute(sql, params);

        std::map<std::string, std::vector<ReceiptInRoom>> by_room;
        const pcp::types::AbstractMultiWriterStreamToken* low_ptr =
            from_key.has_value() ? &(*from_key) : nullptr;
        for (const auto& row : txn.fetchall()) {
          if (row.size() < 8) {
            continue;
          }
          const std::int64_t stream_id = sql_as_int(row[0], 0);
          const std::optional<std::string> inst = sql_as_opt_str(row[1]);
          if (!pcp::types::MultiWriterStreamToken::is_stream_position_in_range(
                  low_ptr, &to_key, inst, stream_id)) {
            continue;
          }
          const std::string room_id = sql_as_str(row[2]);
          by_room[room_id].push_back(ReceiptInRoom{
              .receipt_type = sql_as_str(row[3]),
              .user_id = sql_as_str(row[4]),
              .event_id = sql_as_str(row[5]),
              .thread_id = sql_as_opt_str(row[6]),
              .data = db_to_json(row[7]),
          });
        }
        return by_room;
      });

  for (const auto& room_id : missing_rooms) {
    std::vector<pcp::Json> room_events;
    if (const auto it = txn_results.find(room_id); it != txn_results.end()) {
      room_events.push_back(pcp::Json{
          {"room_id", room_id},
          {"type", std::string(pcp::api::EduTypes::RECEIPT)},
          {"content", ReceiptInRoom::merge_to_content(it->second)},
      });
    }
    const std::vector<std::string> key = {room_id, to_str, from_str};
    linearized_receipts_for_room_cache_->prefill(key, room_events);
    results[room_id] = std::move(room_events);
  }

  return results;
}

std::map<std::string, std::vector<ReceiptInRoom>>
ReceiptsWorkerStore::get_linearized_receipts_for_events(
    const std::vector<std::pair<std::string, std::string>>& room_and_event_ids) {
  std::map<std::string, std::vector<ReceiptInRoom>> room_to_receipts;
  if (room_and_event_ids.empty()) {
    return room_to_receipts;
  }

  for (const auto& batch : pcp::util::batch_iter(room_and_event_ids, 1000)) {
    std::vector<SqlRow> tuples;
    tuples.reserve(batch.size());
    for (const auto& [room_id, event_id] : batch) {
      tuples.push_back(SqlRow{SqlValue(room_id), SqlValue(event_id)});
    }

    const auto batch_rows = db_pool_->run_interaction(
        "get_linearized_receipts_for_events",
        [&](LoggingTransaction& txn) {
          auto [clause, args] = make_tuple_in_list_sql_clause(
              *database_engine_, {"room_id", "event_id"}, tuples);
          const std::string sql =
              "SELECT room_id, receipt_type, user_id, event_id, thread_id, data "
              "FROM receipts_linearized "
              "WHERE " +
              clause;
          txn.execute(sql, args);
          return txn.fetchall();
        });

    for (const auto& row : batch_rows) {
      if (row.size() < 6) {
        continue;
      }
      const std::string room_id = sql_as_str(row[0]);
      room_to_receipts[room_id].push_back(ReceiptInRoom{
          .receipt_type = sql_as_str(row[1]),
          .user_id = sql_as_str(row[2]),
          .event_id = sql_as_str(row[3]),
          .thread_id = sql_as_opt_str(row[4]),
          .data = db_to_json(row[5]),
      });
    }
  }

  return room_to_receipts;
}

AllRoomsReceiptsResult
ReceiptsWorkerStore::get_linearized_receipts_for_all_rooms(
    const pcp::types::MultiWriterStreamToken& to_key,
    const std::optional<pcp::types::MultiWriterStreamToken>& from_key,
    std::int64_t limit,
    pcp::api::Direction order) {
  const AllRoomsCacheKey cache_key{
      serialize_token_cache_key(to_key),
      serialize_opt_token_cache_key(from_key),
      limit,
      static_cast<int>(order),
  };

  return linearized_receipts_for_all_rooms_cache_->get_or_compute(
      cache_key, [this, &to_key, &from_key, limit, order]() {
        const std::string_view sql_order =
            (order == pcp::api::Direction::BACKWARDS) ? "DESC" : "ASC";

        const pcp::types::MultiWriterStreamToken from_token =
            from_key.has_value() ? *from_key : pcp::types::MultiWriterStreamToken(0);

        auto [bounds_clause, bounds_values] =
            util::make_multiwriter_sharded_token_bounds_sql(
                *database_engine_,
                "stream_id",
                "instance_name",
                from_token,
                to_key);

        const auto txn_results = db_pool_->run_interaction(
            "get_linearized_receipts_for_all_rooms",
            [&](LoggingTransaction& txn) {
              const std::string sql =
                  "SELECT stream_id, room_id, receipt_type, user_id, event_id, data "
                  "FROM receipts_linearized "
                  "WHERE " +
                  bounds_clause +
                  " ORDER BY stream_id " + std::string(sql_order) +
                  " LIMIT ?";
              SqlParams params = bounds_values;
              params.emplace_back(limit);
              txn.execute(sql, params);
              return txn.fetchall();
            });

        pcp::types::MultiWriterStreamToken reached_token = to_key;
        if (order == pcp::api::Direction::FORWARDS &&
            static_cast<std::int64_t>(txn_results.size()) == limit &&
            !txn_results.empty()) {
          const std::int64_t last_stream_id =
              sql_as_int(txn_results.back()[0], 0);
          reached_token = util::advance_multiwriter_sharded_token_after_partial_read(
              from_token, to_key, last_stream_id);
        }

        std::map<std::string, pcp::Json> results;
        for (const auto& row : txn_results) {
          if (row.size() < 6) {
            continue;
          }
          const std::string room_id = sql_as_str(row[1]);
          const std::string receipt_type = sql_as_str(row[2]);
          const std::string user_id = sql_as_str(row[3]);
          const std::string event_id = sql_as_str(row[4]);

          auto [it, inserted] = results.try_emplace(
              room_id,
              pcp::Json{
                  {"type", std::string(pcp::api::EduTypes::RECEIPT)},
                  {"room_id", room_id},
                  {"content", pcp::Json::object()},
              });
          (void)inserted;

          auto& content = it->second["content"];
          auto& event_entry = content[event_id];
          if (!event_entry.is_object()) {
            event_entry = pcp::Json::object();
          }
          auto& receipt_type_dict = event_entry[receipt_type];
          if (!receipt_type_dict.is_object()) {
            receipt_type_dict = pcp::Json::object();
          }
          receipt_type_dict[user_id] = db_to_json(row[5]);
        }

        return AllRoomsReceiptsResult{
            .room_edus = std::move(results),
            .reached_token = std::move(reached_token),
        };
      });
}

std::map<std::string, std::vector<ReceiptInRoom>>
ReceiptsWorkerStore::get_linearized_receipts_for_user_in_rooms(
    std::string_view user_id,
    const std::vector<std::string>& room_ids,
    const pcp::types::MultiWriterStreamToken& to_key,
    const std::optional<pcp::types::MultiWriterStreamToken>& from_key) {
  std::map<std::string, std::vector<ReceiptInRoom>> room_to_receipts;
  if (room_ids.empty()) {
    return room_to_receipts;
  }

  const std::string user_str(user_id);
  const pcp::types::AbstractMultiWriterStreamToken* low_ptr =
      from_key.has_value() ? &(*from_key) : nullptr;

  for (const auto& batch : pcp::util::batch_iter(room_ids, 1000)) {
    const auto batch_rows = db_pool_->run_interaction(
        "get_linearized_receipts_for_user_in_rooms",
        [&](LoggingTransaction& txn) {
          auto [clause, args] =
              make_in_list_sql_clause(*database_engine_, "room_id", batch);
          std::string sql =
              "SELECT instance_name, stream_id, room_id, receipt_type, "
              "user_id, event_id, thread_id, data "
              "FROM receipts_linearized "
              "WHERE " +
              clause + " AND user_id = ? AND stream_id <= ?";
          args.emplace_back(user_str);
          args.emplace_back(to_key.get_max_stream_pos());

          if (from_key.has_value()) {
            sql += " AND stream_id > ?";
            args.emplace_back(from_key->stream);
          }

          txn.execute(sql, args);

          std::vector<SqlRow> filtered;
          for (auto& row : txn.fetchall()) {
            if (row.size() < 8) {
              continue;
            }
            const std::optional<std::string> inst = sql_as_opt_str(row[0]);
            const std::int64_t stream_id = sql_as_int(row[1], 0);
            if (pcp::types::MultiWriterStreamToken::is_stream_position_in_range(
                    low_ptr, &to_key, inst, stream_id)) {
              filtered.push_back(std::move(row));
            }
          }
          return filtered;
        });

    for (const auto& row : batch_rows) {
      const std::string room_id = sql_as_str(row[2]);
      room_to_receipts[room_id].push_back(ReceiptInRoom{
          .receipt_type = sql_as_str(row[3]),
          .user_id = sql_as_str(row[4]),
          .event_id = sql_as_str(row[5]),
          .thread_id = sql_as_opt_str(row[6]),
          .data = db_to_json(row[7]),
      });
    }
  }

  return room_to_receipts;
}

std::vector<std::string> ReceiptsWorkerStore::get_rooms_with_receipts_between(
    const std::vector<std::string>& room_ids,
    const pcp::types::MultiWriterStreamToken& from_key,
    const pcp::types::MultiWriterStreamToken& to_key) {
  const auto changed_set =
      receipts_stream_cache_->get_entities_changed(room_ids, from_key.stream);
  if (changed_set.empty()) {
    return {};
  }

  std::vector<std::string> changed_rooms(changed_set.begin(), changed_set.end());
  std::vector<std::string> results;

  for (const auto& batch : pcp::util::batch_iter(changed_rooms, 1000)) {
    const auto batch_rooms = db_pool_->run_interaction(
        "get_rooms_with_receipts_between",
        [&](LoggingTransaction& txn) {
          auto [clause, args] =
              make_in_list_sql_clause(*database_engine_, "room_id", batch);
          const std::string sql =
              "SELECT DISTINCT room_id FROM receipts_linearized "
              "WHERE " +
              clause + " AND ? < stream_id AND stream_id <= ?";
          args.emplace_back(from_key.stream);
          args.emplace_back(to_key.get_max_stream_pos());

          txn.execute(sql, args);
          std::vector<std::string> rooms;
          for (const auto& row : txn.fetchall()) {
            if (!row.empty()) {
              rooms.push_back(sql_as_str(row[0]));
            }
          }
          return rooms;
        });
    results.insert(results.end(), batch_rooms.begin(), batch_rooms.end());
  }

  return results;
}

std::vector<std::string> ReceiptsWorkerStore::get_users_sent_receipts_between(
    std::int64_t last_id, std::int64_t current_id) {
  if (last_id == current_id) {
    return {};
  }

  return db_pool_->run_interaction(
      "get_users_sent_receipts_between",
      [&](LoggingTransaction& txn) {
        const std::string_view sql =
            "SELECT DISTINCT user_id FROM receipts_linearized "
            "WHERE ? < stream_id AND stream_id <= ?";
        txn.execute(sql, {SqlValue(last_id), SqlValue(current_id)});
        std::vector<std::string> users;
        for (const auto& row : txn.fetchall()) {
          if (!row.empty()) {
            users.push_back(sql_as_str(row[0]));
          }
        }
        return users;
      });
}

ReceiptUpdatesBatch ReceiptsWorkerStore::get_all_updated_receipts(
    std::string_view instance_name,
    std::int64_t last_id,
    std::int64_t current_id,
    std::int64_t limit) {
  if (last_id == current_id) {
    return ReceiptUpdatesBatch{{}, current_id, false};
  }

  const std::string inst_str(instance_name);
  return db_pool_->run_interaction(
      "get_all_updated_receipts",
      [&](LoggingTransaction& txn) {
        const std::string_view sql =
            "SELECT stream_id, room_id, receipt_type, user_id, event_id, thread_id, data "
            "FROM receipts_linearized "
            "WHERE ? < stream_id AND stream_id <= ? "
            "AND instance_name = ? "
            "ORDER BY stream_id ASC "
            "LIMIT ?";
        txn.execute(sql,
                    {
                        SqlValue(last_id),
                        SqlValue(current_id),
                        SqlValue(inst_str),
                        SqlValue(limit),
                    });

        ReceiptUpdatesBatch batch;
        batch.upper_bound = current_id;
        batch.limited = false;

        for (const auto& row : txn.fetchall()) {
          if (row.size() < 7) {
            continue;
          }
          batch.updates.push_back(ReceiptUpdateRow{
              .stream_id = sql_as_int(row[0], 0),
              .room_id = sql_as_str(row[1]),
              .receipt_type = sql_as_str(row[2]),
              .user_id = sql_as_str(row[3]),
              .event_id = sql_as_str(row[4]),
              .thread_id = sql_as_opt_str(row[5]),
              .data = db_to_json(row[6]),
          });
        }

        if (static_cast<std::int64_t>(batch.updates.size()) == limit &&
            !batch.updates.empty()) {
          batch.limited = true;
          batch.upper_bound = batch.updates.back().stream_id;
        }
        return batch;
      });
}

void ReceiptsWorkerStore::invalidate_caches_for_receipt(
    const std::string& room_id,
    const std::string& receipt_type,
    const std::string& user_id) {
  receipts_for_user_with_orderings_cache_->invalidate({user_id, receipt_type});
  linearized_receipts_for_room_cache_->invalidate({room_id});

  // Избегаем циклической зависимости между хранилищами квитанций и push-действий.
  attempt_to_invalidate_cache(
      "get_unread_event_push_actions_by_room_for_user",
      CacheKey{SqlValue(room_id)});
}

void ReceiptsWorkerStore::process_replication_rows(
    std::string_view stream_name,
    std::string_view instance_name,
    std::int64_t token,
    const std::vector<ReplicationRow>& rows) {
  if (stream_name == RECEIPTS_STREAM_NAME) {
    receipts_id_gen_->advance(instance_name, token);
    for (const auto& row : rows) {
      const auto room_id = extract_replication_str(row, "room_id", 0);
      const auto receipt_type = extract_replication_str(row, "receipt_type", 1);
      const auto user_id = extract_replication_str(row, "user_id", 2);
      if (room_id.has_value()) {
        if (receipt_type.has_value() && user_id.has_value()) {
          invalidate_caches_for_receipt(*room_id, *receipt_type, *user_id);
        }
        receipts_stream_cache_->entity_has_changed(*room_id, token);
      }
    }
  }
  SQLBaseStore::process_replication_rows(stream_name, instance_name, token, rows);
}

void ReceiptsWorkerStore::process_replication_position(
    std::string_view stream_name,
    std::string_view instance_name,
    std::int64_t token) {
  if (stream_name == RECEIPTS_STREAM_NAME) {
    receipts_id_gen_->advance(instance_name, token);
  }
  SQLBaseStore::process_replication_position(stream_name, instance_name, token);
}

std::optional<std::int64_t> ReceiptsWorkerStore::insert_linearized_receipt_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const std::string& receipt_type,
    const std::string& user_id,
    const std::string& event_id,
    const std::optional<std::string>& thread_id,
    const pcp::Json& data,
    std::int64_t stream_id) {
  if (!can_write_to_receipts_) {
    throw std::logic_error("Cannot write to receipts on non-writer instance");
  }

  const auto res = db_pool_->simple_select_one_txn(
      txn,
      "events",
      {{"event_id", SqlValue(event_id)}},
      {"stream_ordering", "received_ts"},
      /*allow_none=*/true);

  std::optional<std::int64_t> stream_ordering;
  std::int64_t rx_ts = 0;
  if (res.has_value() && res->size() >= 2) {
    stream_ordering = sql_as_opt_int((*res)[0]);
    rx_ts = sql_as_int((*res)[1], 0);
  }

  // Не перезаписываем квитанции для более новых событий.
  if (stream_ordering.has_value()) {
    std::string thread_clause;
    SqlParams params = {
        SqlValue(room_id),
        SqlValue(receipt_type),
        SqlValue(user_id),
    };
    if (!thread_id.has_value()) {
      thread_clause = "r.thread_id IS NULL";
    } else {
      thread_clause = "r.thread_id = ?";
      params.emplace_back(*thread_id);
    }

    const std::string sql =
        "SELECT r.event_stream_ordering, r.event_id "
        "FROM receipts_linearized AS r "
        "WHERE r.room_id = ? AND r.receipt_type = ? AND r.user_id = ? "
        "AND r.event_stream_ordering IS NOT NULL AND " +
        thread_clause;
    txn.execute(sql, params);

    auto log = pcp::logging::get_logger("synapse.storage.databases.main.receipts");
    for (const auto& row : txn.fetchall()) {
      if (row.size() < 2) {
        continue;
      }
      const std::int64_t existing_so = sql_as_int(row[0], 0);
      if (existing_so >= *stream_ordering) {
        const std::string existing_eid = sql_as_str(row[1]);
        log->debugf(
            "Ignoring new receipt for %s in favour of existing one for later event %s",
            event_id.c_str(),
            existing_eid.c_str());
        return std::nullopt;
      }
    }
  }

  txn.call_after([this, room_id, receipt_type, user_id]() {
    invalidate_caches_for_receipt(room_id, receipt_type, user_id);
  });
  txn.call_after([this, room_id, stream_id]() {
    receipts_stream_cache_->entity_has_changed(room_id, stream_id);
  });

  SqlKeyValues keyvalues = {
      {"room_id", SqlValue(room_id)},
      {"receipt_type", SqlValue(receipt_type)},
      {"user_id", SqlValue(user_id)},
  };
  std::string where_clause;
  if (!thread_id.has_value()) {
    where_clause = "thread_id IS NULL";
  } else {
    keyvalues.emplace("thread_id", SqlValue(*thread_id));
  }

  SqlKeyValues values = {
      {"stream_id", SqlValue(stream_id)},
      {"instance_name", SqlValue(instance_name_)},
      {"event_id", SqlValue(event_id)},
      {"event_stream_ordering",
       stream_ordering.has_value() ? SqlValue(*stream_ordering) : SqlValue(SQL_NULL)},
      {"data", SqlValue(pcp::util::encode_json(data))},
  };

  db_pool_->simple_upsert_txn(
      txn, "receipts_linearized", keyvalues, values, {}, where_clause);

  return rx_ts;
}

std::string ReceiptsWorkerStore::graph_to_linear_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const std::vector<std::string>& event_ids) const {
  auto [clause, args] =
      make_in_list_sql_clause(*database_engine_, "event_id", event_ids);

  const std::string sql =
      "SELECT event_id FROM events WHERE room_id = ? AND stream_ordering IN ("
      "SELECT MAX(stream_ordering) FROM events WHERE " +
      clause + ")";

  SqlParams params;
  params.reserve(1 + args.size());
  params.emplace_back(room_id);
  params.insert(params.end(), args.begin(), args.end());

  txn.execute(sql, params);
  const auto rows = txn.fetchall();
  if (!rows.empty() && !rows[0].empty()) {
    return sql_as_str(rows[0][0]);
  }
  throw std::runtime_error("Unrecognized event_ids in graph_to_linear_txn");
}

std::optional<pcp::types::PersistedPosition> ReceiptsWorkerStore::insert_receipt(
    const std::string& room_id,
    const std::string& receipt_type,
    const std::string& user_id,
    const std::vector<std::string>& event_ids,
    const std::optional<std::string>& thread_id,
    const pcp::Json& data) {
  if (!can_write_to_receipts_) {
    throw std::logic_error("Cannot write to receipts on non-writer instance");
  }
  if (event_ids.empty()) {
    return std::nullopt;
  }

  std::string linearized_event_id;
  if (event_ids.size() == 1) {
    linearized_event_id = event_ids[0];
  } else {
    linearized_event_id = db_pool_->run_interaction(
        "insert_receipt_conv",
        [&](LoggingTransaction& txn) {
          return graph_to_linear_txn(txn, room_id, event_ids);
        });
  }

  std::int64_t allocated_stream_id = 0;
  std::optional<std::int64_t> event_ts;
  {
    auto stream_guard = receipts_id_gen_->get_next();
    allocated_stream_id = stream_guard.id();

    event_ts = db_pool_->run_interaction(
        "insert_linearized_receipt",
        [&](LoggingTransaction& txn) {
          return insert_linearized_receipt_txn(txn,
                                               room_id,
                                               receipt_type,
                                               user_id,
                                               linearized_event_id,
                                               thread_id,
                                               data,
                                               allocated_stream_id);
        },
        /*db_autocommit=*/false,
        IsolationLevel::READ_COMMITTED);
  }

  if (!event_ts.has_value()) {
    return std::nullopt;
  }

  const std::int64_t now = clock_->time_msec();
  pcp::logging::get_logger("synapse.storage.databases.main.receipts")
      ->debugf("Receipt %s for event %s in %s (%lld ms old)",
               receipt_type.c_str(),
               linearized_event_id.c_str(),
               room_id.c_str(),
               static_cast<long long>(now - *event_ts));

  insert_graph_receipt(room_id, receipt_type, user_id, event_ids, thread_id, data);

  return pcp::types::PersistedPosition(instance_name_, allocated_stream_id);
}

void ReceiptsWorkerStore::insert_graph_receipt(
    const std::string& room_id,
    const std::string& receipt_type,
    const std::string& user_id,
    const std::vector<std::string>& event_ids,
    const std::optional<std::string>& thread_id,
    const pcp::Json& data) {
  if (!can_write_to_receipts_) {
    throw std::logic_error("Cannot write to receipts on non-writer instance");
  }

  SqlKeyValues keyvalues = {
      {"room_id", SqlValue(room_id)},
      {"receipt_type", SqlValue(receipt_type)},
      {"user_id", SqlValue(user_id)},
  };
  std::string where_clause;
  if (!thread_id.has_value()) {
    where_clause = "thread_id IS NULL";
  } else {
    keyvalues.emplace("thread_id", SqlValue(*thread_id));
  }

  const SqlKeyValues values = {
      {"event_ids", SqlValue(pcp::util::encode_json(pcp::Json(event_ids)))},
      {"data", SqlValue(pcp::util::encode_json(data))},
  };

  db_pool_->simple_upsert(
      "receipts_graph",
      keyvalues,
      values,
      {},
      where_clause,
      "insert_graph_receipt");

  receipts_for_user_with_orderings_cache_->invalidate({user_id, receipt_type});
  linearized_receipts_for_room_cache_->invalidate({room_id});
}

// ============================================================================
// ReceiptsBackgroundUpdateStore и ReceiptsStore
// ============================================================================

ReceiptsBackgroundUpdateStore::ReceiptsBackgroundUpdateStore(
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
      receipts_updates_(updates) {
  if (receipts_updates_ != nullptr) {
    register_receipts_background_updates(*receipts_updates_);
  }
}

ReceiptsBackgroundUpdateStore::ReceiptsBackgroundUpdateStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : ReceiptsBackgroundUpdateStore(std::move(database),
                                    nullptr,
                                    clock,
                                    config,
                                    updates,
                                    std::move(cache_invalidation_stream)) {}

ReceiptsBackgroundUpdateStore::ReceiptsBackgroundUpdateStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    BackgroundUpdater* updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   clock,
                   std::move(server_name),
                   std::move(cache_invalidation_stream)),
      receipts_updates_(updates) {
  if (receipts_updates_ != nullptr) {
    register_receipts_background_updates(*receipts_updates_);
  }
}

void ReceiptsBackgroundUpdateStore::register_receipts_background_updates(
    BackgroundUpdater& updates) {
  receipts_updates_ = &updates;

  updates.register_background_update_handler(
      std::string(POPULATE_RECEIPT_EVENT_STREAM_ORDERING),
      [this](const pcp::Json& progress, std::int64_t batch_size) {
        return populate_receipt_event_stream_ordering(progress, batch_size);
      });

  updates.register_background_update_handler(
      std::string(RECEIPTS_LINEARIZED_UNIQUE_INDEX_UPDATE_NAME),
      [this](const pcp::Json& progress, std::int64_t batch_size) {
        return background_receipts_linearized_unique_index(progress, batch_size);
      });

  updates.register_background_update_handler(
      std::string(RECEIPTS_GRAPH_UNIQUE_INDEX_UPDATE_NAME),
      [this](const pcp::Json& progress, std::int64_t batch_size) {
        return background_receipts_graph_unique_index(progress, batch_size);
      });

  updates.register_background_index_update(
      "receipts_room_id_event_id_index",
      "receipts_linearized_event_id",
      "receipts_linearized",
      {"room_id", "event_id"});
}

std::int64_t
ReceiptsBackgroundUpdateStore::populate_receipt_event_stream_ordering(
    const pcp::Json& progress, std::int64_t batch_size) {
  const bool finished = db_pool_->run_interaction(
      "populate_receipt_event_stream_ordering",
      [&](LoggingTransaction& txn) -> bool {
        std::int64_t max_stream_id = 0;
        if (progress.is_object() && progress.contains("max_stream_id") &&
            progress["max_stream_id"].is_number_integer()) {
          max_stream_id = progress["max_stream_id"].get<std::int64_t>();
        } else {
          txn.execute("SELECT MAX(stream_id) FROM receipts_linearized");
          const auto res = txn.fetchone();
          if (!res.has_value() || res->empty() || sql_is_null((*res)[0])) {
            return true;
          }
          max_stream_id = sql_as_int((*res)[0], 0);
        }

        const std::int64_t start =
            (progress.is_object() && progress.contains("stream_id") &&
             progress["stream_id"].is_number_integer())
                ? progress["stream_id"].get<std::int64_t>()
                : 0;
        const std::int64_t stop = start + batch_size;

        const std::string_view sql =
            "UPDATE receipts_linearized "
            "SET event_stream_ordering = ("
            "SELECT stream_ordering FROM events "
            "WHERE event_id = receipts_linearized.event_id"
            ") "
            "WHERE stream_id >= ? AND stream_id < ?";
        txn.execute(sql, {SqlValue(start), SqlValue(stop)});

        if (receipts_updates_ != nullptr) {
          receipts_updates_->background_update_progress_txn(
              txn,
              POPULATE_RECEIPT_EVENT_STREAM_ORDERING,
              pcp::Json{{"stream_id", stop}, {"max_stream_id", max_stream_id}});
        }

        return stop > max_stream_id;
      });

  if (finished && receipts_updates_ != nullptr) {
    receipts_updates_->end_background_update(
        POPULATE_RECEIPT_EVENT_STREAM_ORDERING);
  }

  return batch_size;
}

std::int64_t
ReceiptsBackgroundUpdateStore::background_receipts_linearized_unique_index(
    const pcp::Json& /*progress*/, std::int64_t /*batch_size*/) {
  db_pool_->run_interaction(
      std::string(RECEIPTS_LINEARIZED_UNIQUE_INDEX_UPDATE_NAME),
      [&](LoggingTransaction& txn) {
        const std::string row_id_name(database_engine_->row_id_name());
        validate_sql_identifier(row_id_name, "row_id_name");

        txn.execute(
            "SELECT MAX(stream_id), room_id, receipt_type, user_id "
            "FROM receipts_linearized "
            "WHERE thread_id IS NULL "
            "GROUP BY room_id, receipt_type, user_id "
            "HAVING COUNT(*) > 1");
        const auto duplicate_keys = txn.fetchall();

        for (const auto& dup : duplicate_keys) {
          if (dup.size() < 4) {
            continue;
          }
          const std::int64_t stream_id = sql_as_int(dup[0], 0);
          const std::string room_id = sql_as_str(dup[1]);
          const std::string receipt_type = sql_as_str(dup[2]);
          const std::string user_id = sql_as_str(dup[3]);

          const std::string select_sql =
              "SELECT " + row_id_name +
              " FROM receipts_linearized "
              "WHERE room_id = ? AND receipt_type = ? AND user_id = ? "
              "AND thread_id IS NULL AND stream_id = ? LIMIT 1";
          txn.execute(select_sql,
                      {
                          SqlValue(room_id),
                          SqlValue(receipt_type),
                          SqlValue(user_id),
                          SqlValue(stream_id),
                      });
          const auto row_id_res = txn.fetchone();
          if (!row_id_res.has_value() || row_id_res->empty()) {
            continue;
          }

          const std::string delete_sql =
              "DELETE FROM receipts_linearized "
              "WHERE room_id = ? AND receipt_type = ? AND user_id = ? "
              "AND thread_id IS NULL AND " +
              row_id_name + " != ?";
          txn.execute(delete_sql,
                      {
                          SqlValue(room_id),
                          SqlValue(receipt_type),
                          SqlValue(user_id),
                          (*row_id_res)[0],
                      });
        }
      });

  if (receipts_updates_ != nullptr) {
    receipts_updates_->create_index_in_background(
        "receipts_linearized_unique_index",
        "receipts_linearized",
        {"room_id", "receipt_type", "user_id"},
        std::string("thread_id IS NULL"),
        /*unique=*/true);
    receipts_updates_->end_background_update(
        RECEIPTS_LINEARIZED_UNIQUE_INDEX_UPDATE_NAME);
  }

  return 1;
}

std::int64_t
ReceiptsBackgroundUpdateStore::background_receipts_graph_unique_index(
    const pcp::Json& /*progress*/, std::int64_t /*batch_size*/) {
  db_pool_->run_interaction(
      std::string(RECEIPTS_GRAPH_UNIQUE_INDEX_UPDATE_NAME),
      [&](LoggingTransaction& txn) {
        txn.execute(
            "SELECT room_id, receipt_type, user_id FROM receipts_graph "
            "WHERE thread_id IS NULL "
            "GROUP BY room_id, receipt_type, user_id "
            "HAVING COUNT(*) > 1");
        const auto duplicate_keys = txn.fetchall();

        for (const auto& dup : duplicate_keys) {
          if (dup.size() < 3) {
            continue;
          }
          txn.execute(
              "DELETE FROM receipts_graph "
              "WHERE room_id = ? AND receipt_type = ? AND user_id = ? "
              "AND thread_id IS NULL",
              {
                  SqlValue(sql_as_str(dup[0])),
                  SqlValue(sql_as_str(dup[1])),
                  SqlValue(sql_as_str(dup[2])),
              });
        }
      });

  if (receipts_updates_ != nullptr) {
    receipts_updates_->create_index_in_background(
        "receipts_graph_unique_index",
        "receipts_graph",
        {"room_id", "receipt_type", "user_id"},
        std::string("thread_id IS NULL"),
        /*unique=*/true);
    receipts_updates_->end_background_update(
        RECEIPTS_GRAPH_UNIQUE_INDEX_UPDATE_NAME);
  }

  return 1;
}

ReceiptsStore::ReceiptsStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(database, db_conn, clock, config, cache_invalidation_stream),
      ReceiptsWorkerStore(database,
                          db_conn,
                          clock,
                          config,
                          cache_invalidation_stream,
                          std::move(notify_replication)),
      ReceiptsBackgroundUpdateStore(
          std::move(database),
          db_conn,
          clock,
          config,
          updates,
          std::move(cache_invalidation_stream)) {}

ReceiptsStore::ReceiptsStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : ReceiptsStore(std::move(database),
                    nullptr,
                    clock,
                    config,
                    updates,
                    std::move(cache_invalidation_stream),
                    std::move(notify_replication)) {}

ReceiptsStore::ReceiptsStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::string instance_name,
    std::vector<std::string> writers,
    BackgroundUpdater* updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(database, clock, server_name, cache_invalidation_stream),
      ReceiptsWorkerStore(database,
                          clock,
                          server_name,
                          std::move(instance_name),
                          std::move(writers),
                          cache_invalidation_stream,
                          std::move(notify_replication)),
      ReceiptsBackgroundUpdateStore(std::move(database),
                                    clock,
                                    std::move(server_name),
                                    updates,
                                    std::move(cache_invalidation_stream)) {}

// ============================================================================
// PresenceBackgroundUpdateStore и PresenceStore
// ============================================================================

PresenceBackgroundUpdateStore::PresenceBackgroundUpdateStore(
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
      presence_updates_(updates) {
  if (presence_updates_ != nullptr) {
    register_presence_background_updates(*presence_updates_);
  }
}

PresenceBackgroundUpdateStore::PresenceBackgroundUpdateStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : PresenceBackgroundUpdateStore(std::move(database),
                                    nullptr,
                                    clock,
                                    config,
                                    updates,
                                    std::move(cache_invalidation_stream)) {}

PresenceBackgroundUpdateStore::PresenceBackgroundUpdateStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    BackgroundUpdater* updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   clock,
                   std::move(server_name),
                   std::move(cache_invalidation_stream)),
      presence_updates_(updates) {
  if (presence_updates_ != nullptr) {
    register_presence_background_updates(*presence_updates_);
  }
}

void PresenceBackgroundUpdateStore::register_presence_background_updates(
    BackgroundUpdater& updates) {
  presence_updates_ = &updates;

  // Индекс, используемый PresenceStore::get_active_presence().
  updates.register_background_index_update(
      "presence_stream_not_offline_index",
      "presence_stream_state_not_offline_idx",
      "presence_stream",
      {"state"},
      std::string("state != 'offline'"));
}

PresenceStore::PresenceStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(database, db_conn, clock, config, cache_invalidation_stream),
      PresenceBackgroundUpdateStore(
          std::move(database),
          db_conn,
          clock,
          config,
          updates,
          std::move(cache_invalidation_stream)),
      presence_instance_name_(config.worker.instance_name) {
  init_presence_store(
      db_conn, config.worker.writers.presence, std::move(notify_replication));
}

PresenceStore::PresenceStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : PresenceStore(std::move(database),
                    nullptr,
                    clock,
                    config,
                    updates,
                    std::move(cache_invalidation_stream),
                    std::move(notify_replication)) {}

PresenceStore::PresenceStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::string instance_name,
    std::vector<std::string> writers,
    BackgroundUpdater* updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(database, clock, server_name, cache_invalidation_stream),
      PresenceBackgroundUpdateStore(std::move(database),
                                    clock,
                                    std::move(server_name),
                                    updates,
                                    std::move(cache_invalidation_stream)),
      presence_instance_name_(std::move(instance_name)) {
  init_presence_store(nullptr, std::move(writers), std::move(notify_replication));
}

void PresenceStore::init_presence_store(
    LoggingDatabaseConnection* db_conn,
    std::vector<std::string> writers,
    util::NotifyReplicationCallback notify_replication) {
  can_persist_presence_ =
      std::find(writers.begin(), writers.end(), presence_instance_name_) !=
      writers.end();

  auto init_with_conn = [&](LoggingDatabaseConnection& conn) {
    util::MultiWriterIdGeneratorOptions opts;
    opts.stream_name = "presence_stream";
    opts.server_name = server_name_;
    opts.instance_name = presence_instance_name_;
    opts.tables = {{"presence_stream", "instance_name", "stream_id"}};
    opts.sequence_name = "presence_stream_sequence";
    opts.writers = writers;
    opts.positive = true;
    opts.notify_replication = notify_replication;

    presence_id_gen_ = std::make_unique<util::MultiWriterIdGenerator>(
        conn, db_pool_.get(), std::move(opts));

    {
      std::lock_guard<std::mutex> lock(startup_mutex_);
      presence_on_startup_ = get_active_presence(conn);
    }

    auto [prefill, min_presence_val] = db_pool_->get_cache_dict(
        conn,
        "presence_stream",
        "user_id",
        "stream_id",
        presence_id_gen_->get_current_token());

    presence_stream_cache_ =
        std::make_unique<pcp::util::caches::StreamChangeCache>(
            "PresenceStreamChangeCache",
            server_name_,
            min_presence_val,
            /*max_size=*/10000,
            prefill);
  };

  if (db_conn != nullptr) {
    init_with_conn(*db_conn);
  } else {
    db_pool_->run_with_connection(init_with_conn);
  }

  presence_for_user_cache_ =
      std::make_unique<pcp::util::caches::DeferredCache<
          std::string,
          std::optional<pcp::api::UserPresenceState>>>(
          "_get_presence_for_user",
          *clock_,
          server_name_,
          /*max_entries=*/1000);

  full_presence_stream_token_cache_ =
      std::make_unique<pcp::util::caches::DeferredCache<
          std::string,
          std::optional<std::int64_t>>>(
          "_get_full_presence_stream_token_for_user",
          *clock_,
          server_name_,
          /*max_entries=*/1000);

  register_cache(
      "_get_presence_for_user",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty()) {
                  presence_for_user_cache_->invalidate(sql_as_str(key[0]));
                } else {
                  presence_for_user_cache_->invalidate_all();
                }
              },
          .invalidate_all =
              [this]() { presence_for_user_cache_->invalidate_all(); },
      });

  register_cache(
      "_get_full_presence_stream_token_for_user",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty()) {
                  full_presence_stream_token_cache_->invalidate(
                      sql_as_str(key[0]));
                } else {
                  full_presence_stream_token_cache_->invalidate_all();
                }
              },
          .invalidate_all =
              [this]() { full_presence_stream_token_cache_->invalidate_all(); },
      });
}

std::pair<std::int64_t, std::int64_t> PresenceStore::update_presence(
    const std::vector<pcp::api::UserPresenceState>& presence_states) {
  if (!can_persist_presence_) {
    throw std::logic_error("Cannot persist presence on non-writer instance");
  }
  if (presence_states.empty()) {
    const std::int64_t current = presence_id_gen_->get_current_token();
    return {current, current};
  }

  std::int64_t last_stream_id = 0;
  {
    auto stream_guard = presence_id_gen_->get_next_mult(presence_states.size());
    const auto& stream_orderings = stream_guard.ids();
    last_stream_id = stream_orderings.back();

    // Уровень изоляции READ_COMMITTED предотвращает ошибки сериализации при
    // параллельном DELETE устаревших строк presence_stream.
    db_pool_->run_interaction(
        "update_presence",
        [&](LoggingTransaction& txn) {
          update_presence_txn(txn, stream_orderings, presence_states);
        },
        /*db_autocommit=*/false,
        IsolationLevel::READ_COMMITTED);
  }

  return {last_stream_id, presence_id_gen_->get_current_token()};
}

void PresenceStore::update_presence_txn(
    LoggingTransaction& txn,
    const std::vector<std::int64_t>& stream_orderings,
    const std::vector<pcp::api::UserPresenceState>& presence_states) {
  if (stream_orderings.size() != presence_states.size() ||
      presence_states.empty()) {
    return;
  }

  for (std::size_t i = 0; i < presence_states.size(); ++i) {
    const std::int64_t stream_id = stream_orderings[i];
    const std::string user_id = presence_states[i].user_id;
    txn.call_after([this, user_id, stream_id]() {
      presence_stream_cache_->entity_has_changed(user_id, stream_id);
    });
    txn.call_after([this, user_id]() {
      presence_for_user_cache_->invalidate(user_id);
    });
  }

  // Удаляем старые строки presence_stream, чтобы таблица не разрасталась.
  const std::int64_t cutoff_stream_id = stream_orderings.back();
  for (const auto& batch : pcp::util::batch_iter(presence_states, 50)) {
    std::vector<std::string> user_ids;
    user_ids.reserve(batch.size());
    for (const auto& s : batch) {
      user_ids.push_back(s.user_id);
    }

    auto [clause, clause_args] =
        make_in_list_sql_clause(*database_engine_, "user_id", user_ids);
    const std::string sql =
        "DELETE FROM presence_stream WHERE stream_id < ? AND " + clause;
    SqlParams params;
    params.reserve(1 + clause_args.size());
    params.emplace_back(cutoff_stream_id);
    params.insert(params.end(), clause_args.begin(), clause_args.end());
    txn.execute(sql, params);
  }

  // Вставляем новые строки присутствия.
  std::vector<SqlParams> rows;
  rows.reserve(presence_states.size());
  for (std::size_t i = 0; i < presence_states.size(); ++i) {
    const auto& state = presence_states[i];
    rows.push_back(SqlParams{
        SqlValue(stream_orderings[i]),
        SqlValue(state.user_id),
        SqlValue(state.state),
        SqlValue(state.last_active_ts),
        SqlValue(state.last_federation_update_ts),
        SqlValue(state.last_user_sync_ts),
        state.status_msg.has_value() ? SqlValue(*state.status_msg)
                                     : SqlValue(SQL_NULL),
        SqlValue(state.currently_active),
        SqlValue(presence_instance_name_),
    });
  }

  db_pool_->simple_insert_many_txn(
      txn,
      "presence_stream",
      {
          "stream_id",
          "user_id",
          "state",
          "last_active_ts",
          "last_federation_update_ts",
          "last_user_sync_ts",
          "status_msg",
          "currently_active",
          "instance_name",
      },
      rows);
}

PresenceUpdatesBatch PresenceStore::get_all_presence_updates(
    std::string_view /*instance_name*/,
    std::int64_t last_id,
    std::int64_t current_id,
    std::int64_t limit) {
  if (last_id == current_id) {
    return PresenceUpdatesBatch{{}, current_id, false};
  }

  return db_pool_->run_interaction(
      "get_all_presence_updates",
      [&](LoggingTransaction& txn) {
        const std::string_view sql =
            "SELECT stream_id, user_id, state, last_active_ts, "
            "last_federation_update_ts, last_user_sync_ts, "
            "status_msg, currently_active "
            "FROM presence_stream "
            "WHERE ? < stream_id AND stream_id <= ? "
            "ORDER BY stream_id ASC "
            "LIMIT ?";
        txn.execute(sql, {SqlValue(last_id), SqlValue(current_id), SqlValue(limit)});

        PresenceUpdatesBatch batch;
        batch.upper_bound = current_id;
        batch.limited = false;

        for (const auto& row : txn.fetchall()) {
          if (row.size() < 8) {
            continue;
          }
          pcp::api::UserPresenceState st;
          st.user_id = sql_as_str(row[1]);
          st.state = sql_as_str(row[2], std::string(pcp::api::PresenceState::OFFLINE));
          st.last_active_ts = sql_as_int(row[3], 0);
          st.last_federation_update_ts = sql_as_int(row[4], 0);
          st.last_user_sync_ts = sql_as_int(row[5], 0);
          st.status_msg = sql_as_opt_str(row[6]);
          st.currently_active = sql_as_bool(row[7], false);

          batch.updates.push_back(PresenceUpdateRow{
              .stream_id = sql_as_int(row[0], 0),
              .state = std::move(st),
          });
        }

        if (static_cast<std::int64_t>(batch.updates.size()) >= limit &&
            !batch.updates.empty()) {
          batch.upper_bound = batch.updates.back().stream_id;
          batch.limited = true;
        }
        return batch;
      });
}

std::map<std::string, pcp::api::UserPresenceState>
PresenceStore::get_presence_for_users(const std::vector<std::string>& user_ids) {
  std::map<std::string, pcp::api::UserPresenceState> results;
  if (user_ids.empty()) {
    return results;
  }

  // Дедуплицируем и сначала проверяем кэш (@cachedList).
  std::unordered_set<std::string> seen;
  SqlParams missing_users;
  std::vector<std::string> missing_user_strs;
  missing_users.reserve(user_ids.size());
  missing_user_strs.reserve(user_ids.size());

  for (const auto& user_id : user_ids) {
    if (!seen.insert(user_id).second) {
      continue;
    }
    if (auto cached = presence_for_user_cache_->try_get(user_id);
        cached.has_value()) {
      auto opt_state = cached->get();
      if (opt_state.has_value()) {
        results.emplace(user_id, std::move(*opt_state));
      }
    } else {
      missing_users.emplace_back(user_id);
      missing_user_strs.push_back(user_id);
    }
  }

  if (missing_users.empty()) {
    return results;
  }

  const auto rows = db_pool_->simple_select_many_batch(
      "presence_stream",
      "user_id",
      missing_users,
      {
          "user_id",
          "state",
          "last_active_ts",
          "last_federation_update_ts",
          "last_user_sync_ts",
          "status_msg",
          "currently_active",
      },
      {},
      "get_presence_for_users");

  std::unordered_set<std::string> found_users;
  for (const auto& row : rows) {
    if (row.size() < 7) {
      continue;
    }
    auto state = decode_presence_row(row);
    const std::string uid = state.user_id;
    found_users.insert(uid);
    presence_for_user_cache_->prefill(uid, state);
    results[uid] = std::move(state);
  }

  // Кэшируем отсутствие записей, чтобы не переспрашивать БД для неизвестных пользователей.
  for (const auto& uid : missing_user_strs) {
    if (!found_users.contains(uid)) {
      presence_for_user_cache_->prefill(uid, std::nullopt);
    }
  }

  return results;
}

bool PresenceStore::should_user_receive_full_presence_with_token(
    std::string_view user_id, std::int64_t from_token) {
  const auto token =
      get_full_presence_stream_token_for_user(std::string(user_id));
  if (!token.has_value()) {
    return false;
  }
  return from_token <= *token;
}

std::optional<std::int64_t>
PresenceStore::get_full_presence_stream_token_for_user(
    const std::string& user_id) {
  return full_presence_stream_token_cache_->get_or_compute(
      user_id, [this, &user_id]() -> std::optional<std::int64_t> {
        const auto val = db_pool_->simple_select_one_onecol(
            "users_to_send_full_presence_to",
            {{"user_id", SqlValue(user_id)}},
            "presence_stream_id",
            /*allow_none=*/true,
            "_get_full_presence_stream_token_for_user");
        if (!val.has_value() || sql_is_null(*val)) {
          return std::nullopt;
        }
        return sql_as_int(*val, 0);
      });
}

void PresenceStore::add_users_to_send_full_presence_to(
    const std::vector<std::string>& user_ids) {
  if (user_ids.empty()) {
    return;
  }

  const std::int64_t presence_stream_id = presence_id_gen_->get_current_token();

  db_pool_->run_interaction(
      "add_users_to_send_full_presence_to",
      [&](LoggingTransaction& txn) {
        std::vector<SqlParams> key_values;
        std::vector<SqlParams> value_values;
        key_values.reserve(user_ids.size());
        value_values.reserve(user_ids.size());

        for (const auto& uid : user_ids) {
          key_values.push_back(SqlParams{SqlValue(uid)});
          value_values.push_back(SqlParams{SqlValue(presence_stream_id)});
        }

        db_pool_->simple_upsert_many_txn(
            txn,
            "users_to_send_full_presence_to",
            {"user_id"},
            key_values,
            {"presence_stream_id"},
            value_values);

        for (const auto& uid : user_ids) {
          txn.call_after([this, uid]() {
            full_presence_stream_token_cache_->invalidate(uid);
            stream_cache_invalidation(
                "_get_full_presence_stream_token_for_user",
                CacheKey{SqlValue(uid)});
          });
        }
      });
}

std::map<std::string, pcp::api::UserPresenceState>
PresenceStore::get_presence_for_all_users(bool include_offline) {
  std::map<std::string, pcp::api::UserPresenceState> users_to_state;

  SqlKeyValues exclude_keyvalues;
  if (!include_offline) {
    exclude_keyvalues.emplace(
        "state", SqlValue(std::string(pcp::api::PresenceState::OFFLINE)));
  }

  constexpr std::int64_t limit = 100;
  std::int64_t offset = 0;
  const std::vector<std::string> retcols = {
      "user_id",
      "state",
      "last_active_ts",
      "last_federation_update_ts",
      "last_user_sync_ts",
      "status_msg",
      "currently_active",
  };

  while (true) {
    const auto rows = db_pool_->run_interaction(
        "get_presence_for_all_users",
        [&](LoggingTransaction& txn) {
          return db_pool_->simple_select_list_paginate_txn(
              txn,
              "presence_stream",
              "stream_id",
              offset,
              limit,
              retcols,
              /*filters=*/{},
              /*keyvalues=*/{},
              exclude_keyvalues,
              "ASC");
        });

    for (const auto& row : rows) {
      if (row.size() < 7) {
        continue;
      }
      auto state = decode_presence_row(row);
      const std::string uid = state.user_id;
      users_to_state[uid] = std::move(state);
    }

    if (static_cast<std::int64_t>(rows.size()) < limit) {
      break;
    }
    offset += limit;
  }

  return users_to_state;
}

std::int64_t PresenceStore::get_current_presence_token() const {
  return presence_id_gen_->get_current_token();
}

std::vector<pcp::api::UserPresenceState> PresenceStore::get_active_presence(
    Connection& db_conn) const {
  const std::string_view sql =
      "SELECT user_id, state, last_active_ts, last_federation_update_ts, "
      "last_user_sync_ts, status_msg, currently_active FROM presence_stream "
      "WHERE state != ?";

  auto txn = db_conn.cursor();
  txn->execute(
      sql, {SqlValue(std::string(pcp::api::PresenceState::OFFLINE))});
  const auto rows = txn->fetchall();
  txn->close();

  std::vector<pcp::api::UserPresenceState> states;
  states.reserve(rows.size());
  for (const auto& row : rows) {
    if (row.size() < 7) {
      continue;
    }
    states.push_back(decode_presence_row(row));
  }
  return states;
}

std::vector<pcp::api::UserPresenceState>
PresenceStore::take_presence_startup_info() {
  std::lock_guard<std::mutex> lock(startup_mutex_);
  std::vector<pcp::api::UserPresenceState> active_on_startup;
  active_on_startup.swap(presence_on_startup_);
  return active_on_startup;
}

void PresenceStore::process_replication_rows(
    std::string_view stream_name,
    std::string_view instance_name,
    std::int64_t token,
    const std::vector<ReplicationRow>& rows) {
  if (stream_name == PRESENCE_STREAM_NAME) {
    for (const auto& row : rows) {
      if (const auto user_id = extract_replication_str(row, "user_id", 0);
          user_id.has_value()) {
        presence_stream_cache_->entity_has_changed(*user_id, token);
        presence_for_user_cache_->invalidate(*user_id);
      }
    }
  }
  SQLBaseStore::process_replication_rows(stream_name, instance_name, token, rows);
}

void PresenceStore::process_replication_position(
    std::string_view stream_name,
    std::string_view instance_name,
    std::int64_t token) {
  if (stream_name == PRESENCE_STREAM_NAME) {
    presence_id_gen_->advance(instance_name, token);
  }
  SQLBaseStore::process_replication_position(stream_name, instance_name, token);
}

}  // namespace pcp::storage::main
