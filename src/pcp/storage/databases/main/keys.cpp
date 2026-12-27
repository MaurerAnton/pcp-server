#include "pcp/storage/databases/main/keys.hpp"

#include "pcp/events/internal_metadata.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/iterutils.hpp"
#include "pcp/util/stringutils.hpp"

#include <algorithm>
#include <set>
#include <unordered_set>

namespace pcp::storage::main {

namespace {

constexpr std::string_view kCachesStreamName = "caches";
constexpr std::string_view kServerKeysJsonCacheName = "_get_server_keys_json";
constexpr std::string_view kServerKeyJsonForRemoteCacheName =
    "get_server_key_json_for_remote";
constexpr std::string_view kEventRefHashCacheName = "get_event_reference_hash";

std::shared_ptr<pcp::logging::Logger> keys_logger() {
  return pcp::logging::get_logger("synapse.storage.databases.main.keys");
}

// Декодирует пару (server_name, key_id) из CacheKey (поддерживает 2-элементный ключ
// и 1-элементную JSON-строку `["server_name", "key_id"]` из репликации).
std::optional<std::pair<std::string, std::string>> decode_server_key_cache_key(
    const CacheKey& key) {
  if (key.size() == 2) {
    return std::make_pair(sql_as_str(key[0]), sql_as_str(key[1]));
  }
  if (key.size() == 1) {
    const std::string raw = sql_as_str(key[0]);
    try {
      const pcp::Json parsed = pcp::util::decode_json(raw);
      if (parsed.is_array() && parsed.size() == 2 && parsed[0].is_string() &&
          parsed[1].is_string()) {
        return std::make_pair(parsed[0].get<std::string>(),
                              parsed[1].get<std::string>());
      }
    } catch (const std::exception&) {
      keys_logger()->errorf(
          "Failed to deserialise cache key as valid JSON: %s", raw.c_str());
    }
  }
  return std::nullopt;
}

// Выбирает RoomVersion по строке версии комнаты или запасному format_version из event_json.
const pcp::api::RoomVersion& resolve_room_version(
    const std::optional<std::string>& room_version_id,
    std::optional<int64_t> format_version) noexcept {
  if (room_version_id.has_value() && !room_version_id->empty()) {
    if (const auto* rv = pcp::api::RoomVersion::find(*room_version_id)) {
      return *rv;
    }
  }
  if (format_version.has_value()) {
    switch (*format_version) {
      case pcp::api::EventFormatVersions::ROOM_V1_V2:
        return pcp::api::RoomVersion::V1;
      case pcp::api::EventFormatVersions::ROOM_V3:
        return pcp::api::RoomVersion::V3;
      case pcp::api::EventFormatVersions::ROOM_V4_PLUS:
        return pcp::api::RoomVersion::V6;
      case pcp::api::EventFormatVersions::ROOM_V11_HYDRA_PLUS:
        return pcp::api::RoomVersion::V12;
      case pcp::api::EventFormatVersions::ROOM_VMSC4242:
        return pcp::api::RoomVersion::MSC4242V12;
      default:
        break;
    }
  }
  return pcp::api::RoomVersion::V1;
}

}  // namespace

// ============================================================================
// KeyStore (перевод synapse/storage/databases/main/keys.py)
// ============================================================================

KeyStore::KeyStore(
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
      pcp::crypto::KeyStore(),
      server_keys_json_cache_(std::string(kServerKeysJsonCacheName),
                              clock,
                              server_name_,
                              /*max_entries=*/1000,
                              /*iterable=*/false),
      server_key_json_for_remote_cache_(
          std::string(kServerKeyJsonForRemoteCacheName),
          clock,
          server_name_,
          /*max_entries=*/1000,
          /*iterable=*/false) {
  register_key_caches();
}

KeyStore::KeyStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : KeyStore(std::move(database),
               /*db_conn=*/nullptr,
               clock,
               config,
               std::move(cache_invalidation_stream)) {}

KeyStore::KeyStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   clock,
                   std::move(server_name),
                   std::move(cache_invalidation_stream)),
      pcp::crypto::KeyStore(),
      server_keys_json_cache_(std::string(kServerKeysJsonCacheName),
                              clock,
                              server_name_,
                              /*max_entries=*/1000,
                              /*iterable=*/false),
      server_key_json_for_remote_cache_(
          std::string(kServerKeyJsonForRemoteCacheName),
          clock,
          server_name_,
          /*max_entries=*/1000,
          /*iterable=*/false) {
  register_key_caches();
}

void KeyStore::register_key_caches() {
  register_cache(
      std::string(kServerKeysJsonCacheName),
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (auto decoded = decode_server_key_cache_key(key);
                    decoded.has_value()) {
                  server_keys_json_cache_.invalidate(*decoded);
                }
              },
          .invalidate_all =
              [this]() { server_keys_json_cache_.invalidate_all(); },
      });

  register_cache(
      std::string(kServerKeyJsonForRemoteCacheName),
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (auto decoded = decode_server_key_cache_key(key);
                    decoded.has_value()) {
                  server_key_json_for_remote_cache_.invalidate(*decoded);
                }
              },
          .invalidate_all =
              [this]() { server_key_json_for_remote_cache_.invalidate_all(); },
      });
}

void KeyStore::process_replication_rows(
    std::string_view stream_name,
    std::string_view instance_name,
    int64_t token,
    const std::vector<ReplicationRow>& rows) {
  if (stream_name == kCachesStreamName) {
    for (const auto& row : rows) {
      if (!row.data.is_object()) {
        continue;
      }
      const auto fn_it = row.data.find("cache_func");
      if (fn_it == row.data.end() || !fn_it->is_string()) {
        continue;
      }
      const std::string cache_func = fn_it->get<std::string>();
      const auto keys_it = row.data.find("keys");

      if (cache_func == kServerKeysJsonCacheName) {
        if (keys_it == row.data.end() || keys_it->is_null()) {
          server_keys_json_cache_.invalidate_all();
        } else if (keys_it->is_array()) {
          // Поддерживаем как список JSON-строк `["server_name", "key_id"]`
          // (формат репликации Synapse), так и прямую пару `[server_name, key_id]`.
          bool decoded_any = false;
          for (const auto& elem : *keys_it) {
            if (!elem.is_string()) {
              continue;
            }
            CacheKey ck{SqlValue(elem.get<std::string>())};
            if (auto decoded = decode_server_key_cache_key(ck);
                decoded.has_value()) {
              server_keys_json_cache_.invalidate(*decoded);
              decoded_any = true;
            }
          }
          if (!decoded_any && keys_it->size() == 2 && (*keys_it)[0].is_string() &&
              (*keys_it)[1].is_string()) {
            server_keys_json_cache_.invalidate(std::make_pair(
                (*keys_it)[0].get<std::string>(),
                (*keys_it)[1].get<std::string>()));
          }
        }
      } else if (cache_func == kServerKeyJsonForRemoteCacheName) {
        if (keys_it == row.data.end() || keys_it->is_null()) {
          server_key_json_for_remote_cache_.invalidate_all();
        } else if (keys_it->is_array()) {
          CacheKey ck;
          ck.reserve(keys_it->size());
          for (const auto& elem : *keys_it) {
            ck.push_back(sql_from_json(elem));
          }
          if (auto decoded = decode_server_key_cache_key(ck);
              decoded.has_value()) {
            server_key_json_for_remote_cache_.invalidate(*decoded);
          }
        }
      }
    }
  }

  SQLBaseStore::process_replication_rows(stream_name, instance_name, token, rows);
}

void KeyStore::store_server_keys_response(
    const std::string& server_name,
    const std::string& from_server,
    std::int64_t ts_added_ms,
    const pcp::crypto::KeyMap& verify_keys,
    const pcp::Json& response_json) {
  const std::vector<uint8_t> key_json_bytes =
      pcp::util::encode_canonical_json_bytes(
          response_json, pcp::util::CanonicalizationOptions::relaxed());

  db_pool_->run_interaction(
      "store_server_keys_response",
      [&](LoggingTransaction& txn) {
        if (verify_keys.empty()) {
          return;
        }

        std::vector<SqlParams> sig_key_values;
        std::vector<SqlParams> sig_value_values;
        std::vector<SqlParams> json_key_values;
        std::vector<SqlParams> json_value_values;

        sig_key_values.reserve(verify_keys.size());
        sig_value_values.reserve(verify_keys.size());
        json_key_values.reserve(verify_keys.size());
        json_value_values.reserve(verify_keys.size());

        std::vector<std::string> key_ids;
        key_ids.reserve(verify_keys.size());

        for (const auto& [key_id, fetch_result] : verify_keys) {
          key_ids.push_back(key_id);

          const auto& pub = fetch_result.verify_key.public_key;
          std::vector<uint8_t> raw_verify_key(pub.begin(), pub.end());

          sig_key_values.push_back({SqlValue(server_name), SqlValue(key_id)});
          sig_value_values.push_back({
              SqlValue(from_server),
              SqlValue(ts_added_ms),
              SqlValue(fetch_result.valid_until_ts),
              SqlValue(std::move(raw_verify_key)),
          });

          json_key_values.push_back(
              {SqlValue(server_name), SqlValue(key_id), SqlValue(from_server)});
          json_value_values.push_back({
              SqlValue(ts_added_ms),
              SqlValue(fetch_result.valid_until_ts),
              SqlValue(key_json_bytes),
          });
        }

        db_pool_->simple_upsert_many_txn(
            txn,
            "server_signature_keys",
            {"server_name", "key_id"},
            sig_key_values,
            {"from_server", "ts_added_ms", "ts_valid_until_ms", "verify_key"},
            sig_value_values);

        db_pool_->simple_upsert_many_txn(
            txn,
            "server_keys_json",
            {"server_name", "key_id", "from_server"},
            json_key_values,
            {"ts_added_ms", "ts_valid_until_ms", "key_json"},
            json_value_values);

        txn.call_after([this, server_name, key_ids = std::move(key_ids)]() {
          for (const auto& key_id : key_ids) {
            const auto pair_key = std::make_pair(server_name, key_id);
            server_keys_json_cache_.invalidate(pair_key);
            const std::string encoded = pcp::util::encode_json(
                pcp::Json::array({server_name, key_id}));
            stream_cache_invalidation(
                std::string(kServerKeysJsonCacheName),
                CacheKey{SqlValue(encoded)});

            server_key_json_for_remote_cache_.invalidate(pair_key);
            stream_cache_invalidation(
                std::string(kServerKeyJsonForRemoteCacheName),
                CacheKey{SqlValue(server_name), SqlValue(key_id)});
          }
        });
      });
}

std::map<std::pair<std::string, std::string>, pcp::crypto::KeyLookupResult>
KeyStore::get_server_keys_json(
    const std::vector<std::pair<std::string, std::string>>&
        server_name_and_key_ids) {
  if (server_name_and_key_ids.empty()) {
    return {};
  }

  std::vector<std::pair<std::string, std::string>> unique_keys;
  unique_keys.reserve(server_name_and_key_ids.size());
  std::set<std::pair<std::string, std::string>> seen;
  for (const auto& item : server_name_and_key_ids) {
    if (seen.insert(item).second) {
      unique_keys.push_back(item);
    }
  }

  auto bulk = server_keys_json_cache_.get_bulk(unique_keys);

  std::map<std::pair<std::string, std::string>, pcp::crypto::KeyLookupResult> out;
  for (auto& [k, v_opt] : bulk.cached) {
    if (v_opt.has_value()) {
      out.emplace(k, std::move(*v_opt));
    }
  }

  if (!bulk.missing.empty()) {
    auto bulk_entry = server_keys_json_cache_.start_bulk_input(bulk.missing);
    try {
      const auto fetched = db_pool_->run_interaction(
          "get_server_keys_json",
          [&](LoggingTransaction& txn) {
            decltype(server_keys_json_cache_)::ResultMap result_map;
            result_map.reserve(bulk.missing.size());
            for (const auto& pair_key : bulk.missing) {
              result_map.emplace(pair_key, std::nullopt);
            }

            for (const auto& batch : pcp::util::batch_iter(bulk.missing, 50)) {
              std::string where_clause;
              SqlParams params;
              params.reserve(batch.size() * 2);
              for (const auto& [srv, kid] : batch) {
                where_clause += " OR (server_name=? AND key_id=?)";
                params.emplace_back(srv);
                params.emplace_back(kid);
              }

              // Сортируем по ts_valid_until_ms, затем по ts_added_ms: запись,
              // действительная дольше (и при равенстве — наиболее свежая), перезапишет остальные.
              const std::string sql =
                  "SELECT server_name, key_id, key_json, ts_valid_until_ms "
                  "FROM server_keys_json WHERE 1=0" +
                  where_clause + " ORDER BY ts_valid_until_ms, ts_added_ms";

              txn.execute(sql, params);
              for (const auto& row : txn.fetchall()) {
                if (row.size() < 4) {
                  continue;
                }
                const std::string srv = sql_as_str(row[0]);
                const std::string kid = sql_as_str(row[1]);
                const int64_t ts_valid_until_ms =
                    sql_is_null(row[3]) ? 0 : sql_as_int(row[3]);

                const pcp::Json key_json = db_to_json(row[2]);
                const std::string key_base64 =
                    key_json.at("verify_keys").at(kid).at("key").get<std::string>();
                const auto key_bytes = pcp::util::b64decode_unpadded(key_base64);

                result_map[{srv, kid}] = pcp::crypto::FetchKeyResult{
                    .verify_key =
                        pcp::crypto::decode_verify_key_bytes(kid, key_bytes),
                    .valid_until_ts = ts_valid_until_ms,
                };
              }
            }

            return result_map;
          });

      bulk_entry->complete_bulk(server_keys_json_cache_, fetched);
      for (const auto& [k, v_opt] : fetched) {
        if (v_opt.has_value()) {
          out.insert_or_assign(k, *v_opt);
        }
      }
    } catch (...) {
      bulk_entry->error_bulk(
          server_keys_json_cache_, bulk.missing, std::current_exception());
      throw;
    }
  }

  if (bulk.pending.has_value()) {
    auto pending_map = bulk.pending->get();
    for (auto& [k, v_opt] : pending_map) {
      if (v_opt.has_value()) {
        out.insert_or_assign(k, std::move(*v_opt));
      }
    }
  }

  return out;
}

std::map<std::string, std::optional<pcp::crypto::FetchKeyResultForRemote>>
KeyStore::get_server_keys_json_for_remote(
    const std::string& server_name, const std::vector<std::string>& key_ids) {
  if (key_ids.empty()) {
    return {};
  }

  std::vector<std::pair<std::string, std::string>> unique_keys;
  unique_keys.reserve(key_ids.size());
  std::unordered_set<std::string> seen;
  for (const auto& kid : key_ids) {
    if (seen.insert(kid).second) {
      unique_keys.emplace_back(server_name, kid);
    }
  }

  auto bulk = server_key_json_for_remote_cache_.get_bulk(unique_keys);

  std::map<std::string, std::optional<pcp::crypto::FetchKeyResultForRemote>> out;
  for (auto& [pair_key, v_opt] : bulk.cached) {
    out.emplace(pair_key.second, std::move(v_opt));
  }

  if (!bulk.missing.empty()) {
    auto bulk_entry =
        server_key_json_for_remote_cache_.start_bulk_input(bulk.missing);
    try {
      SqlParams missing_key_ids;
      missing_key_ids.reserve(bulk.missing.size());
      for (const auto& [_, kid] : bulk.missing) {
        missing_key_ids.emplace_back(kid);
      }

      auto rows = db_pool_->simple_select_many_batch(
          "server_keys_json",
          "key_id",
          missing_key_ids,
          {"key_id", "from_server", "ts_added_ms", "ts_valid_until_ms", "key_json"},
          {{"server_name", SqlValue(server_name)}},
          "get_server_keys_json_for_remote");

      // Сортируем по ts_added_ms по возрастанию, чтобы наиболее свежая запись
      // перезаписала более старые версии того же key_id.
      std::stable_sort(rows.begin(), rows.end(),
                       [](const SqlRow& a, const SqlRow& b) {
                         const int64_t ta =
                             a.size() > 2 ? sql_as_int(a[2]) : 0;
                         const int64_t tb =
                             b.size() > 2 ? sql_as_int(b[2]) : 0;
                         return ta < tb;
                       });

      decltype(server_key_json_for_remote_cache_)::ResultMap fetched;
      fetched.reserve(bulk.missing.size());
      for (const auto& pair_key : bulk.missing) {
        fetched.emplace(pair_key, std::nullopt);
      }

      for (const auto& row : rows) {
        if (row.size() < 5) {
          continue;
        }
        const std::string kid = sql_as_str(row[0]);
        const int64_t ts_added_ms = sql_as_int(row[2]);
        const int64_t ts_valid_until_ms = sql_as_int(row[3]);
        const std::string key_json = sql_as_str(row[4]);

        fetched[{server_name, kid}] = pcp::crypto::FetchKeyResultForRemote{
            .key_json = key_json,
            .valid_until_ts = ts_valid_until_ms,
            .added_ts = ts_added_ms,
        };
      }

      bulk_entry->complete_bulk(server_key_json_for_remote_cache_, fetched);
      for (auto& [pair_key, v_opt] : fetched) {
        out.insert_or_assign(pair_key.second, std::move(v_opt));
      }
    } catch (...) {
      bulk_entry->error_bulk(
          server_key_json_for_remote_cache_, bulk.missing, std::current_exception());
      throw;
    }
  }

  if (bulk.pending.has_value()) {
    auto pending_map = bulk.pending->get();
    for (auto& [pair_key, v_opt] : pending_map) {
      out.insert_or_assign(pair_key.second, std::move(v_opt));
    }
  }

  return out;
}

std::map<std::string, pcp::crypto::FetchKeyResultForRemote>
KeyStore::get_all_server_keys_json_for_remote(const std::string& server_name) {
  auto rows = db_pool_->simple_select_list(
      "server_keys_json",
      {{"server_name", SqlValue(server_name)}},
      {"key_id", "from_server", "ts_added_ms", "ts_valid_until_ms", "key_json"},
      "get_server_keys_json_for_remote");

  if (rows.empty()) {
    return {};
  }

  // Сортируем по ts_added_ms, чтобы наиболее свежая запись победила.
  std::stable_sort(rows.begin(), rows.end(),
                   [](const SqlRow& a, const SqlRow& b) {
                     const int64_t ta = a.size() > 2 ? sql_as_int(a[2]) : 0;
                     const int64_t tb = b.size() > 2 ? sql_as_int(b[2]) : 0;
                     return ta < tb;
                   });

  std::map<std::string, pcp::crypto::FetchKeyResultForRemote> result;
  for (const auto& row : rows) {
    if (row.size() < 5) {
      continue;
    }
    const std::string kid = sql_as_str(row[0]);
    const int64_t ts_added_ms = sql_as_int(row[2]);
    const int64_t ts_valid_until_ms = sql_as_int(row[3]);
    const std::string key_json = sql_as_str(row[4]);

    result.insert_or_assign(kid,
                            pcp::crypto::FetchKeyResultForRemote{
                                .key_json = key_json,
                                .valid_until_ts = ts_valid_until_ms,
                                .added_ts = ts_added_ms,
                            });
  }
  return result;
}

// ============================================================================
// SignatureWorkerStore и SignatureStore (synapse/storage/databases/main/signatures.py)
// ============================================================================

SignatureWorkerStore::SignatureWorkerStore(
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
      event_ref_hash_cache_(std::string(kEventRefHashCacheName),
                            clock,
                            server_name_,
                            /*max_entries=*/1000,
                            /*iterable=*/false) {
  register_signature_caches();
}

SignatureWorkerStore::SignatureWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SignatureWorkerStore(std::move(database),
                           /*db_conn=*/nullptr,
                           clock,
                           config,
                           std::move(cache_invalidation_stream)) {}

SignatureWorkerStore::SignatureWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   clock,
                   std::move(server_name),
                   std::move(cache_invalidation_stream)),
      event_ref_hash_cache_(std::string(kEventRefHashCacheName),
                            clock,
                            server_name_,
                            /*max_entries=*/1000,
                            /*iterable=*/false) {
  register_signature_caches();
}

void SignatureWorkerStore::register_signature_caches() {
  register_cache(
      std::string(kEventRefHashCacheName),
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty()) {
                  event_ref_hash_cache_.invalidate(sql_as_str(key[0]));
                }
              },
          .invalidate_all =
              [this]() { event_ref_hash_cache_.invalidate_all(); },
      });
}

std::map<std::string, pcp::events::EventPtr>
SignatureWorkerStore::fetch_events_for_reference_hashes(
    const std::vector<std::string>& event_ids) {
  if (event_ids.empty()) {
    return {};
  }
  if (event_fetcher_) {
    return event_fetcher_(event_ids);
  }

  // Читаем события напрямую из таблиц event_json/rooms/events (redact_behaviour=as_is,
  // allow_rejected=True — точный эквивалент вызова self.get_events в signatures.py).
  return db_pool_->run_interaction(
      "get_events_for_reference_hashes",
      [&](LoggingTransaction& txn) -> std::map<std::string, pcp::events::EventPtr> {
        std::map<std::string, pcp::events::EventPtr> events;

        for (const auto& chunk : pcp::util::batch_iter(event_ids, 100)) {
          auto [in_clause, params] = make_in_list_sql_clause(
              txn.database_engine(), "ej.event_id", chunk);
          const std::string sql =
              "SELECT ej.event_id, ej.json, ej.internal_metadata, "
              "       ej.format_version, r.room_version, e.rejection_reason "
              "FROM event_json ej "
              "LEFT JOIN rooms r ON r.room_id = ej.room_id "
              "LEFT JOIN events e ON e.event_id = ej.event_id "
              "WHERE " +
              in_clause;

          txn.execute(sql, params);
          for (const auto& row : txn.fetchall()) {
            if (row.size() < 6) {
              continue;
            }
            const std::string event_id = sql_as_str(row[0]);
            const std::string event_json = sql_as_str(row[1]);
            const std::optional<std::string> meta_raw = sql_as_opt_str(row[2]);
            const std::optional<int64_t> format_version = sql_as_opt_int(row[3]);
            const std::optional<std::string> room_version_str =
                sql_as_opt_str(row[4]);
            const std::optional<std::string> rejection_reason =
                sql_as_opt_str(row[5]);

            const pcp::api::RoomVersion& room_version =
                resolve_room_version(room_version_str, format_version);

            pcp::events::EventInternalMetadata metadata;
            if (meta_raw.has_value() && !meta_raw->empty()) {
              try {
                metadata = pcp::events::EventInternalMetadata::from_dict(
                    db_to_json(*meta_raw));
              } catch (const std::exception&) {
                // Оставляем пустые метаданные при повреждённом internal_metadata.
              }
            }

            auto ev = pcp::events::EventBase::from_json_str(
                event_json, room_version, std::move(metadata), rejection_reason);
            events.emplace(event_id, std::move(ev));
          }
        }

        return events;
      });
}

std::map<std::string, EventReferenceHashMap>
SignatureWorkerStore::get_event_reference_hashes(
    const std::vector<std::string>& event_ids) {
  if (event_ids.empty()) {
    return {};
  }

  std::vector<std::string> unique_ids;
  unique_ids.reserve(event_ids.size());
  std::unordered_set<std::string> seen;
  for (const auto& eid : event_ids) {
    if (seen.insert(eid).second) {
      unique_ids.push_back(eid);
    }
  }

  auto bulk = event_ref_hash_cache_.get_bulk(unique_ids);

  std::map<std::string, EventReferenceHashMap> out;
  for (auto& [eid, hmap] : bulk.cached) {
    out.emplace(eid, std::move(hmap));
  }

  if (!bulk.missing.empty()) {
    auto bulk_entry = event_ref_hash_cache_.start_bulk_input(bulk.missing);
    try {
      const auto events = fetch_events_for_reference_hashes(bulk.missing);

      decltype(event_ref_hash_cache_)::ResultMap fetched;
      fetched.reserve(bulk.missing.size());

      for (const auto& eid : bulk.missing) {
        const auto ev_it = events.find(eid);
        if (ev_it == events.end() || !ev_it->second) {
          fetched.emplace(eid, EventReferenceHashMap{});
        } else {
          auto [ref_alg, ref_hash_bytes] =
              pcp::crypto::compute_event_reference_hash(
                  ev_it->second->room_version(), ev_it->second->get_dict());
          EventReferenceHashMap entry;
          entry.emplace(std::move(ref_alg), std::move(ref_hash_bytes));
          fetched.emplace(eid, std::move(entry));
        }
      }

      bulk_entry->complete_bulk(event_ref_hash_cache_, fetched);
      for (auto& [eid, hmap] : fetched) {
        out.insert_or_assign(eid, std::move(hmap));
      }
    } catch (...) {
      bulk_entry->error_bulk(
          event_ref_hash_cache_, bulk.missing, std::current_exception());
      throw;
    }
  }

  if (bulk.pending.has_value()) {
    auto pending_map = bulk.pending->get();
    for (auto& [eid, hmap] : pending_map) {
      out.insert_or_assign(eid, std::move(hmap));
    }
  }

  return out;
}

std::vector<pcp::events::EventHashReference>
SignatureWorkerStore::add_event_hashes(
    const std::vector<std::string>& event_ids) {
  const auto hashes = get_event_reference_hashes(event_ids);

  std::vector<pcp::events::EventHashReference> result;
  result.reserve(hashes.size());
  for (const auto& [e_id, alg_map] : hashes) {
    std::map<std::string, std::string> encoded;
    for (const auto& [alg, hash_bytes] : alg_map) {
      if (alg == "sha256") {
        encoded.emplace(alg, pcp::util::b64encode_unpadded(hash_bytes));
      }
    }
    result.emplace_back(e_id, std::move(encoded));
  }
  return result;
}

SignatureStore::SignatureStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database, db_conn, clock, config, cache_invalidation_stream),
      SignatureWorkerStore(std::move(database),
                           db_conn,
                           clock,
                           config,
                           std::move(cache_invalidation_stream)) {}

SignatureStore::SignatureStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database, clock, config, cache_invalidation_stream),
      SignatureWorkerStore(std::move(database),
                           clock,
                           config,
                           std::move(cache_invalidation_stream)) {}

SignatureStore::SignatureStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database, clock, server_name, cache_invalidation_stream),
      SignatureWorkerStore(std::move(database),
                           clock,
                           std::move(server_name),
                           std::move(cache_invalidation_stream)) {}

// ============================================================================
// OpenIdStore (перевод synapse/storage/databases/main/openid.py)
// ============================================================================

OpenIdStore::OpenIdStore(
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

OpenIdStore::OpenIdStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   clock,
                   config,
                   std::move(cache_invalidation_stream)) {}

OpenIdStore::OpenIdStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   clock,
                   std::move(server_name),
                   std::move(cache_invalidation_stream)) {}

void OpenIdStore::insert_open_id_token(const std::string& token,
                                       int64_t ts_valid_until_ms,
                                       const std::string& user_id) {
  db_pool_->simple_insert(
      "open_id_tokens",
      {
          {"token", SqlValue(token)},
          {"ts_valid_until_ms", SqlValue(ts_valid_until_ms)},
          {"user_id", SqlValue(user_id)},
      },
      "insert_open_id_token");
}

std::optional<std::string> OpenIdStore::get_user_id_for_open_id_token(
    const std::string& token, int64_t ts_now_ms) {
  return db_pool_->run_interaction(
      "get_user_id_for_token",
      [&](LoggingTransaction& txn) -> std::optional<std::string> {
        constexpr std::string_view kSql =
            "SELECT user_id FROM open_id_tokens"
            " WHERE token = ? AND ? <= ts_valid_until_ms";
        txn.execute(kSql, {SqlValue(token), SqlValue(ts_now_ms)});
        const auto rows = txn.fetchall();
        if (rows.empty() || rows[0].empty() || sql_is_null(rows[0][0])) {
          return std::nullopt;
        }
        return sql_as_str(rows[0][0]);
      });
}

}  // namespace pcp::storage::main
