#include "pcp/storage/databases/main/end_to_end_keys.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/iterutils.hpp"

#include <algorithm>
#include <sstream>
#include <stdexcept>
#include <unordered_set>

namespace pcp::storage::main {

namespace {

constexpr std::string_view kDeviceListsStreamName = "device_lists";
constexpr std::string_view kCachesStreamName = "caches";

constexpr std::string_view kFederationDeviceKeysCacheName =
    "_get_e2e_device_keys_for_federation_query_inner";
constexpr std::string_view kCrossSigningSigsCacheName =
    "_get_e2e_cross_signing_signatures_for_device";
constexpr std::string_view kCountOtkCacheName = "count_e2e_one_time_keys";
constexpr std::string_view kUnusedFallbackKeysCacheName =
    "get_e2e_unused_fallback_key_types";
constexpr std::string_view kBareCrossSigningKeysCacheName =
    "_get_bare_e2e_cross_signing_keys";

std::shared_ptr<pcp::logging::Logger> e2e_logger() {
  return pcp::logging::get_logger("synapse.storage.databases.main.end_to_end_keys");
}

// Форматирует список запросов ключей устройств для тега OpenTracing.
std::string format_query_list_tag(const std::vector<DeviceKeyQuery>& query_list) {
  std::ostringstream oss;
  oss << '[';
  for (std::size_t i = 0; i < query_list.size(); ++i) {
    if (i > 0) {
      oss << ", ";
    }
    oss << "('" << query_list[i].first << "', ";
    if (query_list[i].second.has_value()) {
      oss << '\'' << *query_list[i].second << '\'';
    } else {
      oss << "None";
    }
    oss << ')';
  }
  oss << ']';
  return oss.str();
}

// Извлекает строковые элементы ключа из CacheKey для древовидных кэшей.
std::vector<std::string> cache_key_to_string_vec(const CacheKey& key) {
  std::vector<std::string> out;
  out.reserve(key.size());
  for (const auto& elem : key) {
    out.push_back(sql_as_str(elem));
  }
  return out;
}

// Декодирует пару (user_id, device_id) из CacheKey (поддерживает как 2-элементный ключ,
// так и 1-элементную JSON-строку `["user_id", "device_id"]` из репликации).
std::optional<std::pair<std::string, std::string>> decode_user_device_cache_key(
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
      e2e_logger()->errorf(
          "Failed to deserialise cache key as valid JSON: %s", raw.c_str());
    }
  }
  return std::nullopt;
}

// Выполняет поиск в TreeDeferredCache с дедупликацией параллельных запросов.
template <typename ValueT, typename ComputeFn>
ValueT tree_cache_get_or_compute(
    pcp::util::caches::TreeDeferredCache<ValueT, std::string>& cache,
    const std::vector<std::string>& key,
    ComputeFn&& compute_fn) {
  if (auto hit = cache.try_get(key); hit.has_value()) {
    return hit->get();
  }

  auto deferred =
      pcp::util::caches::ObservableDeferred<ValueT>::create(/*consume_errors=*/true);
  auto observer = cache.set(key, deferred);
  (void)observer;

  try {
    ValueT result = std::invoke(std::forward<ComputeFn>(compute_fn));
    deferred->callback(result);
    return result;
  } catch (...) {
    deferred->errback(std::current_exception());
    throw;
  }
}

}  // namespace

// ============================================================================
// EndToEndKeyBackgroundStore
// ============================================================================

EndToEndKeyBackgroundStore::EndToEndKeyBackgroundStore(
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
      background_updates_(updates) {
  if (background_updates_ != nullptr) {
    register_e2e_background_updates(*background_updates_);
  }
}

EndToEndKeyBackgroundStore::EndToEndKeyBackgroundStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates)
    : SQLBaseStore(std::move(database),
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      background_updates_(updates) {
  if (background_updates_ != nullptr) {
    register_e2e_background_updates(*background_updates_);
  }
}

EndToEndKeyBackgroundStore::EndToEndKeyBackgroundStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates)
    : SQLBaseStore(std::move(database),
                   clock,
                   std::move(server_name),
                   std::move(cache_invalidation_stream)),
      background_updates_(updates) {
  if (background_updates_ != nullptr) {
    register_e2e_background_updates(*background_updates_);
  }
}

void EndToEndKeyBackgroundStore::register_e2e_background_updates(
    BackgroundUpdater& updates) {
  background_updates_ = &updates;

  updates.register_background_index_update(
      "e2e_cross_signing_keys_idx",
      "e2e_cross_signing_keys_stream_idx",
      "e2e_cross_signing_keys",
      {"stream_id"},
      /*where_clause=*/std::nullopt,
      /*unique=*/true);

  updates.register_background_index_update(
      "add_otk_ts_added_index",
      "e2e_one_time_keys_json_user_id_device_id_algorithm_ts_added_idx",
      "e2e_one_time_keys_json",
      {"user_id", "device_id", "algorithm", "ts_added_ms"});

  updates.register_background_update_handler(
      std::string(CROSS_SIGNING_KEYS_REMOVE_DUPLICATES_NAME),
      [this](const pcp::Json& progress, int64_t batch_size) -> int64_t {
        return this->background_cross_signing_signatures_remove_duplicates(
            progress, batch_size);
      });

  updates.register_background_index_update(
      "e2e_cross_signing_signatures_add_key_id_to_index",
      "e2e_cross_signing_signatures_idx3",
      "e2e_cross_signing_signatures",
      {"user_id", "target_user_id", "target_device_id", "key_id"},
      /*where_clause=*/std::nullopt,
      /*unique=*/true,
      /*psql_only=*/false,
      /*replaces_index=*/std::string("e2e_cross_signing_signatures2_idx"));
}

int64_t EndToEndKeyBackgroundStore::
    background_cross_signing_signatures_remove_duplicates(
        const pcp::Json& /*progress*/, int64_t batch_size) {
  const int64_t number_deleted = db_pool_->run_interaction(
      std::string(CROSS_SIGNING_KEYS_REMOVE_DUPLICATES_NAME),
      [batch_size](LoggingTransaction& txn) -> int64_t {
        constexpr std::string_view kSelectSql = R"sql(
            SELECT user_id, key_id, target_user_id, target_device_id, MAX(signature)
            FROM e2e_cross_signing_signatures
            GROUP BY user_id, key_id, target_user_id, target_device_id
            HAVING COUNT(*) > 1
            LIMIT ?
        )sql";
        txn.execute(kSelectSql, {SqlValue(batch_size)});
        const auto duplicate_keys = txn.fetchall();

        constexpr std::string_view kDeleteSql = R"sql(
            DELETE FROM e2e_cross_signing_signatures
            WHERE
                user_id = ? AND
                key_id = ? AND
                target_user_id = ? AND
                target_device_id = ?
        )sql";
        constexpr std::string_view kInsertSql = R"sql(
            INSERT INTO e2e_cross_signing_signatures
                (user_id, key_id, target_user_id, target_device_id, signature)
            VALUES
                (?, ?, ?, ?, ?)
        )sql";

        for (const auto& row : duplicate_keys) {
          if (row.size() < 5) {
            continue;
          }
          const std::string user_id = sql_as_str(row[0]);
          const std::string key_id = sql_as_str(row[1]);
          const std::string target_user_id = sql_as_str(row[2]);
          const std::string target_device_id = sql_as_str(row[3]);
          const std::string signature = sql_as_str(row[4]);

          txn.execute(kDeleteSql,
                      {SqlValue(user_id),
                       SqlValue(key_id),
                       SqlValue(target_user_id),
                       SqlValue(target_device_id)});
          txn.execute(kInsertSql,
                      {SqlValue(user_id),
                       SqlValue(key_id),
                       SqlValue(target_user_id),
                       SqlValue(target_device_id),
                       SqlValue(signature)});
        }

        return static_cast<int64_t>(duplicate_keys.size());
      });

  if (number_deleted < batch_size && background_updates_ != nullptr) {
    background_updates_->end_background_update(
        CROSS_SIGNING_KEYS_REMOVE_DUPLICATES_NAME);
  }

  return number_deleted;
}

// ============================================================================
// EndToEndKeyWorkerStore — конструкторы, инициализация и кэши
// ============================================================================

EndToEndKeyWorkerStore::EndToEndKeyWorkerStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates,
    pcp::storage::util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(database, db_conn, clock, config, cache_invalidation_stream),
      EndToEndKeyBackgroundStore(std::move(database),
                                 db_conn,
                                 clock,
                                 config,
                                 std::move(cache_invalidation_stream),
                                 updates),
      allow_device_name_lookup_over_federation_(
          config.federation.allow_device_name_lookup_over_federation),
      instance_name_(config.worker.instance_name),
      federation_device_keys_cache_(
          std::string(kFederationDeviceKeysCacheName),
          clock,
          server_name_,
          /*max_entries=*/1000,
          /*iterable=*/true),
      cross_signing_sigs_cache_(
          std::string(kCrossSigningSigsCacheName),
          clock,
          server_name_,
          /*max_entries=*/1000,
          /*iterable=*/false),
      count_otk_cache_(pcp::util::caches::DeferredCacheOptions<
                       std::vector<std::string>,
                       std::map<std::string, int64_t>>{
          .name = std::string(kCountOtkCacheName),
          .clock = &clock,
          .server_name = server_name_,
          .max_entries = 10000,
          .iterable = false,
      }),
      unused_fallback_keys_cache_(
          pcp::util::caches::DeferredCacheOptions<
              std::vector<std::string>,
              std::vector<std::string>>{
              .name = std::string(kUnusedFallbackKeysCacheName),
              .clock = &clock,
              .server_name = server_name_,
              .max_entries = 10000,
              .iterable = false,
          }),
      bare_cross_signing_keys_cache_(
          std::string(kBareCrossSigningKeysCacheName),
          clock,
          server_name_,
          /*max_entries=*/1000,
          /*iterable=*/false) {
  init_worker_store(db_conn, std::move(notify_replication));
}

EndToEndKeyWorkerStore::EndToEndKeyWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates,
    pcp::storage::util::NotifyReplicationCallback notify_replication)
    : EndToEndKeyWorkerStore(std::move(database),
                             /*db_conn=*/nullptr,
                             clock,
                             config,
                             std::move(cache_invalidation_stream),
                             updates,
                             std::move(notify_replication)) {}

EndToEndKeyWorkerStore::EndToEndKeyWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::string instance_name,
    bool allow_device_name_lookup_over_federation,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates,
    pcp::storage::util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(database, clock, server_name, cache_invalidation_stream),
      EndToEndKeyBackgroundStore(std::move(database),
                                 clock,
                                 std::move(server_name),
                                 std::move(cache_invalidation_stream),
                                 updates),
      allow_device_name_lookup_over_federation_(
          allow_device_name_lookup_over_federation),
      instance_name_(std::move(instance_name)),
      federation_device_keys_cache_(
          std::string(kFederationDeviceKeysCacheName),
          clock,
          server_name_,
          /*max_entries=*/1000,
          /*iterable=*/true),
      cross_signing_sigs_cache_(
          std::string(kCrossSigningSigsCacheName),
          clock,
          server_name_,
          /*max_entries=*/1000,
          /*iterable=*/false),
      count_otk_cache_(pcp::util::caches::DeferredCacheOptions<
                       std::vector<std::string>,
                       std::map<std::string, int64_t>>{
          .name = std::string(kCountOtkCacheName),
          .clock = &clock,
          .server_name = server_name_,
          .max_entries = 10000,
          .iterable = false,
      }),
      unused_fallback_keys_cache_(
          pcp::util::caches::DeferredCacheOptions<
              std::vector<std::string>,
              std::vector<std::string>>{
              .name = std::string(kUnusedFallbackKeysCacheName),
              .clock = &clock,
              .server_name = server_name_,
              .max_entries = 10000,
              .iterable = false,
          }),
      bare_cross_signing_keys_cache_(
          std::string(kBareCrossSigningKeysCacheName),
          clock,
          server_name_,
          /*max_entries=*/1000,
          /*iterable=*/false) {
  init_worker_store(/*db_conn=*/nullptr, std::move(notify_replication));
}

void EndToEndKeyWorkerStore::init_worker_store(
    LoggingDatabaseConnection* db_conn,
    pcp::storage::util::NotifyReplicationCallback notify_replication) {
  pcp::storage::util::MultiWriterIdGeneratorOptions opts{
      .stream_name = "e2e_cross_signing_keys",
      .server_name = server_name_,
      .instance_name = instance_name_,
      .tables =
          {
              pcp::storage::util::StreamTableSpec{
                  .table = "e2e_cross_signing_keys",
                  .instance_column = "instance_name",
                  .id_column = "stream_id",
              },
          },
      .sequence_name = "e2e_cross_signing_keys_sequence",
      // Позиции потока e2e_cross_signing_keys не читаются, поэтому список писателей пуст.
      .writers = {},
      .positive = true,
      .notify_replication = std::move(notify_replication),
  };

  if (db_conn != nullptr) {
    cross_signing_id_gen_ =
        std::make_unique<pcp::storage::util::MultiWriterIdGenerator>(
            *db_conn, db_pool_.get(), std::move(opts));
  } else {
    db_pool_->run_with_connection([&](LoggingDatabaseConnection& conn) {
      cross_signing_id_gen_ =
          std::make_unique<pcp::storage::util::MultiWriterIdGenerator>(
              conn, db_pool_.get(), std::move(opts));
    });
  }

  register_caches();
}

void EndToEndKeyWorkerStore::register_caches() {
  register_cache(
      std::string(kFederationDeviceKeysCacheName),
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty()) {
                  federation_device_keys_cache_.invalidate(sql_as_str(key[0]));
                }
              },
          .invalidate_all =
              [this]() { federation_device_keys_cache_.invalidate_all(); },
      });

  register_cache(
      std::string(kCrossSigningSigsCacheName),
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (auto decoded = decode_user_device_cache_key(key);
                    decoded.has_value()) {
                  cross_signing_sigs_cache_.invalidate(*decoded);
                }
              },
          .invalidate_all =
              [this]() { cross_signing_sigs_cache_.invalidate_all(); },
      });

  register_cache(
      std::string(kCountOtkCacheName),
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty() && key.size() <= 2) {
                  count_otk_cache_.invalidate(cache_key_to_string_vec(key));
                }
              },
          .invalidate_all = [this]() { count_otk_cache_.invalidate_all(); },
      });

  register_cache(
      std::string(kUnusedFallbackKeysCacheName),
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty() && key.size() <= 2) {
                  unused_fallback_keys_cache_.invalidate(
                      cache_key_to_string_vec(key));
                }
              },
          .invalidate_all =
              [this]() { unused_fallback_keys_cache_.invalidate_all(); },
      });

  register_cache(
      std::string(kBareCrossSigningKeysCacheName),
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty()) {
                  bare_cross_signing_keys_cache_.invalidate(sql_as_str(key[0]));
                }
              },
          .invalidate_all =
              [this]() { bare_cross_signing_keys_cache_.invalidate_all(); },
      });
}

pcp::types::MultiWriterStreamToken
EndToEndKeyWorkerStore::get_device_stream_token() const {
  if (device_stream_token_provider_) {
    return device_stream_token_provider_();
  }

  // Запасной путь при автономной работе без DeviceWorkerStore: читаем максимум stream_id.
  const auto rows = db_pool_->execute(
      "get_device_stream_token_fallback",
      "SELECT COALESCE(MAX(stream_id), 0) FROM device_lists_stream");
  if (!rows.empty() && !rows[0].empty()) {
    return pcp::types::MultiWriterStreamToken(sql_as_int(rows[0][0], 0));
  }
  return pcp::types::MultiWriterStreamToken(0);
}

bool EndToEndKeyWorkerStore::is_mine_id(std::string_view user_id) const {
  if (server_name_.empty()) {
    return false;
  }
  try {
    return pcp::types::get_domain_from_id(user_id) == server_name_;
  } catch (const std::exception&) {
    return false;
  }
}

void EndToEndKeyWorkerStore::process_replication_rows(
    std::string_view stream_name,
    std::string_view instance_name,
    int64_t token,
    const std::vector<ReplicationRow>& rows) {
  if (stream_name == kDeviceListsStreamName) {
    for (const auto& row : rows) {
      bool hosts_calculated = false;
      std::string user_id;

      if (row.data.is_object()) {
        if (const auto hc = row.data.find("hosts_calculated");
            hc != row.data.end() && hc->is_boolean()) {
          hosts_calculated = hc->get<bool>();
        }
        if (const auto uid = row.data.find("user_id");
            uid != row.data.end() && uid->is_string()) {
          user_id = uid->get<std::string>();
        }
      }
      if (user_id.empty() && !row.values.empty()) {
        user_id = sql_as_str(row.values[0]);
      }

      if (!hosts_calculated && !user_id.empty()) {
        federation_device_keys_cache_.invalidate(user_id);
      }
    }
  } else if (stream_name == kCachesStreamName) {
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

      if (cache_func == kCrossSigningSigsCacheName && keys_it != row.data.end() &&
          keys_it->is_array()) {
        // Ключи репликации для _get_e2e_cross_signing_signatures_for_device приходят
        // как JSON-строки вида `["@user:domain", "DEVICEID"]`.
        for (const auto& elem : *keys_it) {
          if (!elem.is_string()) {
            continue;
          }
          CacheKey ck{SqlValue(elem.get<std::string>())};
          if (auto decoded = decode_user_device_cache_key(ck);
              decoded.has_value()) {
            cross_signing_sigs_cache_.invalidate(*decoded);
          }
        }
      } else if (keys_it == row.data.end() || keys_it->is_null()) {
        attempt_to_invalidate_cache(cache_func, std::nullopt);
      } else if (keys_it->is_array()) {
        CacheKey ck;
        ck.reserve(keys_it->size());
        for (const auto& elem : *keys_it) {
          ck.push_back(sql_from_json(elem));
        }
        attempt_to_invalidate_cache(cache_func, ck);
      }
    }
  }

  SQLBaseStore::process_replication_rows(stream_name, instance_name, token, rows);
}

void EndToEndKeyWorkerStore::invalidate_cache_and_stream(
    LoggingTransaction& txn,
    const std::string& cache_name,
    const CacheKey& key) {
  txn.call_after([this, cache_name, key]() {
    attempt_to_invalidate_cache(cache_name, key);
    stream_cache_invalidation(cache_name, key);
  });
}

void EndToEndKeyWorkerStore::invalidate_cache_and_stream_bulk(
    LoggingTransaction& txn,
    const std::string& cache_name,
    const std::vector<CacheKey>& keys) {
  if (keys.empty()) {
    return;
  }
  txn.call_after([this, cache_name, keys]() {
    for (const auto& key : keys) {
      attempt_to_invalidate_cache(cache_name, key);
      stream_cache_invalidation(cache_name, key);
    }
  });
}

void EndToEndKeyWorkerStore::invalidate_cache_and_stream_now(
    const std::string& cache_name, const CacheKey& key) {
  attempt_to_invalidate_cache(cache_name, key);
  stream_cache_invalidation(cache_name, key);
}

// ============================================================================
// Ключи устройств (device keys)
// ============================================================================

std::pair<int64_t, std::vector<pcp::Json>>
EndToEndKeyWorkerStore::get_e2e_device_keys_for_federation_query(
    const std::string& user_id) {
  // Возвращаем целочисленный stream_id для API федерации, проверяя отсутствие
  // более свежих записей в device_lists_stream при попадании в кэш.
  const int64_t now_stream_id = get_device_stream_token().stream;

  auto cached_results = federation_device_keys_cache_.get_immediate(user_id);
  if (cached_results.has_value()) {
    constexpr std::string_view kCheckSql = R"sql(
        SELECT 1
        FROM device_lists_stream
        WHERE stream_id >= ? AND user_id = ?
        LIMIT 1
    )sql";
    const auto rows = db_pool_->execute(
        "get_e2e_device_keys_for_federation_query_check",
        kCheckSql,
        {SqlValue(now_stream_id), SqlValue(user_id)});
    if (rows.empty()) {
      return {now_stream_id, std::move(*cached_results)};
    }

    // Появились новые записи в потоке устройств — инвалидируем кэш и перечитываем.
    federation_device_keys_cache_.invalidate(user_id);
  }

  auto results = get_e2e_device_keys_for_federation_query_inner(user_id);
  return {now_stream_id, std::move(results)};
}

std::vector<pcp::Json>
EndToEndKeyWorkerStore::get_e2e_device_keys_for_federation_query_inner(
    const std::string& user_id) {
  return federation_device_keys_cache_.get_or_compute(
      user_id, [this, &user_id]() -> std::vector<pcp::Json> {
        const auto devices =
            get_e2e_device_keys_and_signatures({{user_id, std::nullopt}});
        const auto user_it = devices.find(user_id);
        if (user_it == devices.end()) {
          return {};
        }

        std::vector<pcp::Json> results;
        results.reserve(user_it->second.size());
        for (const auto& [device_id, device_opt] : user_it->second) {
          if (!device_opt.has_value()) {
            continue;
          }
          pcp::Json result = {{"device_id", device_id}};

          if (device_opt->keys.has_value() && !device_opt->keys->is_null() &&
              !device_opt->keys->empty()) {
            result["keys"] = *device_opt->keys;
          }

          if (allow_device_name_lookup_over_federation_ &&
              device_opt->display_name.has_value() &&
              !device_opt->display_name->empty()) {
            result["device_display_name"] = *device_opt->display_name;
          }

          results.push_back(std::move(result));
        }

        return results;
      });
}

std::map<std::string, std::map<std::string, pcp::Json>>
EndToEndKeyWorkerStore::get_e2e_device_keys_for_cs_api(
    const std::vector<DeviceKeyQuery>& query_list, bool include_displaynames) {
  pcp::logging::Scope trace_scope;
  if (pcp::logging::is_tracing_enabled()) {
    trace_scope = pcp::logging::start_active_span("get_e2e_device_keys_for_cs_api");
    pcp::logging::set_tag("query_list", format_query_list_tag(query_list));
  }

  if (query_list.empty()) {
    return {};
  }

  auto results = get_e2e_device_keys_and_signatures(query_list);

  std::map<std::string, std::map<std::string, pcp::Json>> rv;
  for (auto& [user_id, device_keys] : results) {
    auto& user_map = rv[user_id];
    for (auto& [device_id, device_info_opt] : device_keys) {
      if (!device_info_opt.has_value() || !device_info_opt->keys.has_value()) {
        continue;
      }

      pcp::Json r = std::move(*device_info_opt->keys);
      r["unsigned"] = pcp::Json::object();
      if (include_displaynames && device_info_opt->display_name.has_value()) {
        r["unsigned"]["device_display_name"] = *device_info_opt->display_name;
      }

      user_map.emplace(device_id, std::move(r));
    }
  }

  return rv;
}

std::map<std::string, std::map<std::string, std::optional<DeviceKeyLookupResult>>>
EndToEndKeyWorkerStore::get_e2e_device_keys_and_signatures(
    const std::vector<DeviceKeyQuery>& query_list,
    bool include_all_devices,
    bool include_deleted_devices) {
  pcp::logging::Scope trace_scope;
  if (pcp::logging::is_tracing_enabled()) {
    trace_scope =
        pcp::logging::start_active_span("get_e2e_device_keys_and_signatures");
    pcp::logging::set_tag("include_all_devices", include_all_devices);
    pcp::logging::set_tag("include_deleted_devices", include_deleted_devices);
  }

  auto result = get_e2e_device_keys_raw(
      query_list, include_all_devices, include_deleted_devices);

  // Собираем пары (user_id, device_id) для выборки кросс-подписей владельца.
  std::vector<std::pair<std::string, std::string>> signature_query;
  for (const auto& [user_id, dev_map] : result) {
    for (const auto& [device_id, dev_opt] : dev_map) {
      if (dev_opt.has_value() && dev_opt->keys.has_value()) {
        signature_query.emplace_back(user_id, device_id);
      }
    }
  }

  // Пакет по 1000 устройств (как в upstream Synapse для крупных инсталляций).
  for (const auto& batch : pcp::util::batch_iter(signature_query, 1000)) {
    const auto cross_sigs_result =
        get_e2e_cross_signing_signatures_for_devices(batch);

    for (const auto& [user_device, signature_list] : cross_sigs_result) {
      const auto& [user_id, device_id] = user_device;
      auto& target_device_opt = result[user_id][device_id];
      if (!target_device_opt.has_value() || !target_device_opt->keys.has_value()) {
        continue;
      }

      pcp::Json& keys_obj = *target_device_opt->keys;
      if (!keys_obj.contains("signatures") || !keys_obj["signatures"].is_object()) {
        keys_obj["signatures"] = pcp::Json::object();
      }
      pcp::Json& target_device_signatures = keys_obj["signatures"];
      if (!target_device_signatures.contains(user_id) ||
          !target_device_signatures[user_id].is_object()) {
        target_device_signatures[user_id] = pcp::Json::object();
      }
      pcp::Json& signing_user_signatures = target_device_signatures[user_id];

      for (const auto& [key_id, signature] : signature_list) {
        signing_user_signatures[key_id] = signature;
      }
    }
  }

  return result;
}

std::map<std::string, std::map<std::string, std::optional<DeviceKeyLookupResult>>>
EndToEndKeyWorkerStore::get_e2e_device_keys_raw(
    const std::vector<DeviceKeyQuery>& query_list,
    bool include_all_devices,
    bool include_deleted_devices) {
  if (!include_all_devices) {
    include_deleted_devices = false;
  }

  std::set<DeviceKeyQuery> deleted_devices;
  if (include_deleted_devices) {
    deleted_devices.insert(query_list.begin(), query_list.end());
  }

  // Разделяем запросы по пользователю целиком и по конкретным устройствам.
  std::vector<std::string> user_list;
  std::vector<SqlRow> user_device_list;
  for (const auto& [user_id, device_id] : query_list) {
    if (!device_id.has_value()) {
      user_list.push_back(user_id);
    } else {
      user_device_list.push_back({SqlValue(user_id), SqlValue(*device_id)});
    }
  }

  std::vector<std::pair<std::string, SqlParams>> clauses_and_params;
  if (!user_list.empty()) {
    clauses_and_params.push_back(
        make_in_list_sql_clause(*database_engine_, "user_id", user_list));
  }

  if (!user_device_list.empty()) {
    const std::vector<std::string> tuple_cols = {"user_id", "device_id"};
    for (const auto& batch : pcp::util::batch_iter(user_device_list, 1024)) {
      clauses_and_params.push_back(
          make_tuple_in_list_sql_clause(*database_engine_, tuple_cols, batch));
    }
  }

  std::map<std::string, std::map<std::string, std::optional<DeviceKeyLookupResult>>>
      result;

  for (const auto& [query_clause, query_params] : clauses_and_params) {
    db_pool_->run_interaction(
        "_get_e2e_device_keys",
        [&](LoggingTransaction& txn) {
          std::string sql;
          if (include_all_devices) {
            sql = "SELECT user_id, device_id, d.display_name, k.key_json "
                  "FROM devices d "
                  "LEFT JOIN e2e_device_keys_json k USING (user_id, device_id) "
                  "WHERE " +
                  query_clause + " AND NOT d.hidden";
          } else {
            // Запрашиваем e2e_device_keys_json первой для ускорения на аккаунтах
            // с большим числом не-E2EE устройств (например, ботов).
            sql = "SELECT user_id, device_id, d.display_name, k.key_json "
                  "FROM e2e_device_keys_json k "
                  "INNER JOIN devices d USING (user_id, device_id) "
                  "WHERE " +
                  query_clause + " AND NOT d.hidden";
          }

          txn.execute(sql, query_params);
          for (const auto& row : txn.fetchall()) {
            if (row.size() < 4 || sql_is_null(row[1])) {
              continue;
            }
            const std::string user_id = sql_as_str(row[0]);
            const std::string device_id = sql_as_str(row[1]);
            const std::optional<std::string> display_name = sql_as_opt_str(row[2]);
            std::optional<pcp::Json> key_json;
            if (!sql_is_null(row[3])) {
              const std::string raw = sql_as_str(row[3]);
              if (!raw.empty()) {
                key_json = db_to_json(row[3]);
              }
            }

            if (include_deleted_devices) {
              deleted_devices.erase(
                  DeviceKeyQuery{user_id, std::optional<std::string>(device_id)});
            }

            result[user_id][device_id] = DeviceKeyLookupResult{
                .display_name = display_name,
                .keys = std::move(key_json),
            };
          }
        });
  }

  if (include_deleted_devices) {
    for (const auto& [user_id, device_id] : deleted_devices) {
      if (!device_id.has_value()) {
        continue;
      }
      result[user_id][*device_id] = std::nullopt;
    }
  }

  return result;
}

std::map<std::pair<std::string, std::string>,
         std::vector<std::pair<std::string, std::string>>>
EndToEndKeyWorkerStore::get_e2e_cross_signing_signatures_for_devices(
    const std::vector<std::pair<std::string, std::string>>& device_query) {
  if (device_query.empty()) {
    return {};
  }

  // Дедуплицируем список ключей перед массовым обращением к DeferredCache.
  std::vector<std::pair<std::string, std::string>> unique_keys;
  unique_keys.reserve(device_query.size());
  std::set<std::pair<std::string, std::string>> seen;
  for (const auto& item : device_query) {
    if (seen.insert(item).second) {
      unique_keys.push_back(item);
    }
  }

  auto bulk = cross_signing_sigs_cache_.get_bulk(unique_keys);

  std::map<std::pair<std::string, std::string>,
           std::vector<std::pair<std::string, std::string>>>
      out;
  for (auto& [k, v] : bulk.cached) {
    out.emplace(k, std::move(v));
  }

  if (!bulk.missing.empty()) {
    auto bulk_entry = cross_signing_sigs_cache_.start_bulk_input(bulk.missing);
    try {
      const auto fetched = db_pool_->run_interaction(
          "_get_e2e_cross_signing_signatures_for_devices_txn",
          [&](LoggingTransaction& txn) {
            std::vector<SqlRow> tuples;
            tuples.reserve(bulk.missing.size());
            for (const auto& [user_id, device_id] : bulk.missing) {
              tuples.push_back(
                  {SqlValue(user_id), SqlValue(device_id), SqlValue(user_id)});
            }

            auto [where_sql, where_params] = make_tuple_in_list_sql_clause(
                *database_engine_,
                {"target_user_id", "target_device_id", "user_id"},
                tuples);

            const std::string signature_sql =
                "SELECT user_id, key_id, target_device_id, signature "
                "FROM e2e_cross_signing_signatures WHERE " +
                where_sql;

            txn.execute(signature_sql, where_params);

            // Предварительно заполняем все запрошенные ключи пустыми списками,
            // чтобы устройства без подписей кэшировались корректно.
            decltype(cross_signing_sigs_cache_)::ResultMap devices_and_sigs;
            for (const auto& key : bulk.missing) {
              devices_and_sigs.emplace(
                  key, std::vector<std::pair<std::string, std::string>>{});
            }

            for (const auto& row : txn.fetchall()) {
              if (row.size() < 4) {
                continue;
              }
              const std::string user_id = sql_as_str(row[0]);
              const std::string key_id = sql_as_str(row[1]);
              const std::string target_device_id = sql_as_str(row[2]);
              const std::string signature = sql_as_str(row[3]);
              devices_and_sigs[{user_id, target_device_id}].emplace_back(
                  key_id, signature);
            }

            return devices_and_sigs;
          });

      bulk_entry->complete_bulk(cross_signing_sigs_cache_, fetched);
      for (const auto& [k, v] : fetched) {
        out.insert_or_assign(k, v);
      }
    } catch (...) {
      bulk_entry->error_bulk(
          cross_signing_sigs_cache_, bulk.missing, std::current_exception());
      throw;
    }
  }

  if (bulk.pending.has_value()) {
    auto pending_map = bulk.pending->get();
    for (auto& [k, v] : pending_map) {
      out.insert_or_assign(k, std::move(v));
    }
  }

  return out;
}

bool EndToEndKeyWorkerStore::set_e2e_device_keys(
    const std::string& user_id,
    const std::string& device_id,
    int64_t time_now,
    const pcp::Json& device_keys) {
  return db_pool_->run_interaction(
      "set_e2e_device_keys",
      [&](LoggingTransaction& txn) -> bool {
        return set_e2e_device_keys_txn(
            txn, user_id, device_id, time_now, device_keys);
      });
}

bool EndToEndKeyWorkerStore::set_e2e_device_keys_txn(
    LoggingTransaction& txn,
    const std::string& user_id,
    const std::string& device_id,
    int64_t time_now,
    const pcp::Json& device_keys) {
  if (pcp::logging::is_tracing_enabled()) {
    pcp::logging::set_tag("user_id", user_id);
    pcp::logging::set_tag("device_id", device_id);
    pcp::logging::set_tag("time_now", time_now);
    pcp::logging::set_tag("device_keys", device_keys.dump());
  }

  const auto old_key_val = db_pool_->simple_select_one_onecol_txn(
      txn,
      "e2e_device_keys_json",
      {{"user_id", SqlValue(user_id)}, {"device_id", SqlValue(device_id)}},
      "key_json",
      /*allow_none=*/true);

  const std::string new_key_json = pcp::util::encode_canonical_json(
      device_keys, pcp::util::CanonicalizationOptions::relaxed());

  if (old_key_val.has_value() && !sql_is_null(*old_key_val) &&
      sql_as_str(*old_key_val) == new_key_json) {
    if (pcp::logging::is_tracing_enabled()) {
      pcp::logging::log_kv({{"Message", "Device key already stored."}});
    }
    return false;
  }

  db_pool_->simple_upsert_txn(
      txn,
      "e2e_device_keys_json",
      {{"user_id", SqlValue(user_id)}, {"device_id", SqlValue(device_id)}},
      {{"ts_added_ms", SqlValue(time_now)}, {"key_json", SqlValue(new_key_json)}});

  if (pcp::logging::is_tracing_enabled()) {
    pcp::logging::log_kv({{"message", "Device keys stored."}});
  }
  return true;
}

void EndToEndKeyWorkerStore::delete_e2e_keys_by_device(
    const std::string& user_id, const std::string& device_id) {
  db_pool_->run_interaction(
      "delete_e2e_keys_by_device",
      [&](LoggingTransaction& txn) {
        if (pcp::logging::is_tracing_enabled()) {
          pcp::logging::log_kv({
              {"message", "Deleting keys for device"},
              {"device_id", device_id},
              {"user_id", user_id},
          });
        }
        const SqlKeyValues keyvalues = {
            {"user_id", SqlValue(user_id)},
            {"device_id", SqlValue(device_id)},
        };
        const CacheKey cache_key = {SqlValue(user_id), SqlValue(device_id)};

        db_pool_->simple_delete_txn(txn, "e2e_device_keys_json", keyvalues);
        db_pool_->simple_delete_txn(txn, "e2e_one_time_keys_json", keyvalues);
        invalidate_cache_and_stream(
            txn, std::string(kCountOtkCacheName), cache_key);
        db_pool_->simple_delete_txn(txn, "dehydrated_devices", keyvalues);
        db_pool_->simple_delete_txn(txn, "e2e_fallback_keys_json", keyvalues);
        invalidate_cache_and_stream(
            txn, std::string(kUnusedFallbackKeysCacheName), cache_key);
      });
}

// ============================================================================
// Одноразовые ключи (OTK)
// ============================================================================

std::map<std::pair<std::string, std::string>, std::string>
EndToEndKeyWorkerStore::get_e2e_one_time_keys(
    const std::string& user_id,
    const std::string& device_id,
    const std::vector<std::string>& key_ids) {
  SqlParams key_id_params;
  key_id_params.reserve(key_ids.size());
  for (const auto& kid : key_ids) {
    key_id_params.emplace_back(kid);
  }

  const auto rows = db_pool_->simple_select_many_batch(
      "e2e_one_time_keys_json",
      "key_id",
      key_id_params,
      {"algorithm", "key_id", "key_json"},
      {{"user_id", SqlValue(user_id)}, {"device_id", SqlValue(device_id)}},
      "add_e2e_one_time_keys_check");

  std::map<std::pair<std::string, std::string>, std::string> result;
  for (const auto& row : rows) {
    if (row.size() < 3) {
      continue;
    }
    result.insert_or_assign(
        std::make_pair(sql_as_str(row[0]), sql_as_str(row[1])),
        sql_as_str(row[2]));
  }
  return result;
}

void EndToEndKeyWorkerStore::add_e2e_one_time_keys(
    const std::string& user_id,
    const std::string& device_id,
    int64_t time_now,
    const std::vector<OneTimeKeyEntry>& new_keys) {
  db_pool_->run_interaction(
      "add_e2e_one_time_keys_insert",
      [&](LoggingTransaction& txn) {
        add_e2e_one_time_keys_txn(txn, user_id, device_id, time_now, new_keys);
      });
}

void EndToEndKeyWorkerStore::add_e2e_one_time_keys(
    const std::string& user_id,
    const std::string& device_id,
    int64_t time_now,
    const std::vector<std::tuple<std::string, std::string, std::string>>& new_keys) {
  std::vector<OneTimeKeyEntry> entries;
  entries.reserve(new_keys.size());
  for (const auto& [alg, kid, kj] : new_keys) {
    entries.push_back(OneTimeKeyEntry{alg, kid, kj});
  }
  add_e2e_one_time_keys(user_id, device_id, time_now, entries);
}

void EndToEndKeyWorkerStore::add_e2e_one_time_keys_txn(
    LoggingTransaction& txn,
    const std::string& user_id,
    const std::string& device_id,
    int64_t time_now,
    const std::vector<OneTimeKeyEntry>& new_keys) {
  if (pcp::logging::is_tracing_enabled()) {
    pcp::logging::set_tag("user_id", user_id);
    pcp::logging::set_tag("device_id", device_id);
  }

  std::vector<SqlParams> values;
  values.reserve(new_keys.size());
  for (const auto& entry : new_keys) {
    values.push_back({
        SqlValue(user_id),
        SqlValue(device_id),
        SqlValue(entry.algorithm),
        SqlValue(entry.key_id),
        SqlValue(time_now),
        SqlValue(entry.key_json),
    });
  }

  db_pool_->simple_insert_many_txn(
      txn,
      "e2e_one_time_keys_json",
      {"user_id", "device_id", "algorithm", "key_id", "ts_added_ms", "key_json"},
      values);

  invalidate_cache_and_stream(txn,
                              std::string(kCountOtkCacheName),
                              {SqlValue(user_id), SqlValue(device_id)});
}

std::map<std::string, int64_t> EndToEndKeyWorkerStore::count_e2e_one_time_keys(
    const std::string& user_id, const std::string& device_id) {
  const std::vector<std::string> cache_key = {user_id, device_id};
  return tree_cache_get_or_compute(
      count_otk_cache_, cache_key, [&]() -> std::map<std::string, int64_t> {
        return db_pool_->run_interaction(
            "count_e2e_one_time_keys",
            [&](LoggingTransaction& txn) -> std::map<std::string, int64_t> {
              constexpr std::string_view kSql =
                  "SELECT algorithm, COUNT(key_id) FROM e2e_one_time_keys_json"
                  " WHERE user_id = ? AND device_id = ?"
                  " GROUP BY algorithm";
              txn.execute(kSql, {SqlValue(user_id), SqlValue(device_id)});

              // Всегда включаем signed_curve25519 = 0, чтобы клиент получил счётчик.
              std::map<std::string, int64_t> result = {
                  {std::string(pcp::api::DeviceKeyAlgorithms::SIGNED_CURVE25519),
                   0},
              };

              for (const auto& row : txn.fetchall()) {
                if (row.size() < 2) {
                  continue;
                }
                result[sql_as_str(row[0])] = sql_as_int(row[1]);
              }
              return result;
            });
      });
}

TransactionOneTimeKeysCount
EndToEndKeyWorkerStore::count_bulk_e2e_one_time_keys_for_as(
    const std::vector<std::string>& user_ids) {
  if (user_ids.empty()) {
    return {};
  }

  return db_pool_->run_interaction(
      "count_bulk_e2e_one_time_keys",
      [&](LoggingTransaction& txn) -> TransactionOneTimeKeysCount {
        auto [user_in_clause, user_params] =
            make_in_list_sql_clause(*database_engine_, "user_id", user_ids);
        const std::string sql =
            "SELECT user_id, device_id, algorithm, COUNT(key_id) "
            "FROM devices "
            "LEFT JOIN e2e_one_time_keys_json USING (user_id, device_id) "
            "WHERE " +
            user_in_clause + " GROUP BY user_id, device_id, algorithm";
        txn.execute(sql, user_params);

        TransactionOneTimeKeysCount result;
        for (const auto& row : txn.fetchall()) {
          if (row.size() < 4) {
            continue;
          }
          const std::string user_id = sql_as_str(row[0]);
          const std::string device_id = sql_as_str(row[1]);
          auto& device_count_by_algo = result[user_id][device_id];
          if (!sql_is_null(row[2])) {
            device_count_by_algo[sql_as_str(row[2])] = sql_as_int(row[3]);
          }
        }
        return result;
      });
}

ClaimOneTimeKeysResult EndToEndKeyWorkerStore::claim_e2e_one_time_keys(
    const std::vector<OneTimeKeyClaimQuery>& query_list) {
  ClaimOneTimeKeysResult out;
  if (query_list.empty()) {
    return out;
  }

  if (database_engine_->is_postgres()) {
    // На PostgreSQL используем один пакетный запрос CTE + DELETE ... RETURNING в autocommit.
    std::map<std::tuple<std::string, std::string, std::string>, int64_t>
        unfulfilled_claim_counts;
    for (const auto& q : query_list) {
      unfulfilled_claim_counts[{q.user_id, q.device_id, q.algorithm}] = q.count;
    }

    const auto bulk_claims = db_pool_->run_interaction(
        "claim_e2e_one_time_keys",
        [&](LoggingTransaction& txn) {
          return claim_e2e_one_time_keys_bulk_txn(txn, query_list);
        },
        /*db_autocommit=*/true);

    for (const auto& [user_id, device_id, algorithm, key_id, key_json] :
         bulk_claims) {
      out.results[user_id][device_id][algorithm + ":" + key_id] =
          pcp::util::decode_json(key_json);
      unfulfilled_claim_counts[{user_id, device_id, algorithm}] -= 1;
    }

    for (const auto& [key_tuple, remaining] : unfulfilled_claim_counts) {
      if (remaining > 0) {
        const auto& [user_id, device_id, alg] = key_tuple;
        out.missing.push_back(
            OneTimeKeyClaimQuery{user_id, device_id, alg, remaining});
      }
    }
  } else {
    for (const auto& q : query_list) {
      const auto claim_rows = db_pool_->run_interaction(
          "claim_e2e_one_time_keys",
          [&](LoggingTransaction& txn) {
            return claim_e2e_one_time_key_simple_txn(
                txn, q.user_id, q.device_id, q.algorithm, q.count);
          },
          /*db_autocommit=*/false);

      if (!claim_rows.empty()) {
        auto& device_results = out.results[q.user_id][q.device_id];
        for (const auto& [full_key_id, key_json] : claim_rows) {
          device_results[full_key_id] = pcp::util::decode_json(key_json);
        }
      }

      const int64_t remaining = q.count - static_cast<int64_t>(claim_rows.size());
      if (remaining > 0) {
        out.missing.push_back(OneTimeKeyClaimQuery{
            q.user_id, q.device_id, q.algorithm, remaining});
      }
    }
  }

  return out;
}

std::vector<std::pair<std::string, std::string>>
EndToEndKeyWorkerStore::claim_e2e_one_time_key_simple_txn(
    LoggingTransaction& txn,
    const std::string& user_id,
    const std::string& device_id,
    const std::string& algorithm,
    int64_t count) {
  pcp::logging::Scope trace_scope;
  if (pcp::logging::is_tracing_enabled()) {
    trace_scope =
        pcp::logging::start_active_span("_claim_e2e_one_time_key_simple");
  }

  if (count <= 0) {
    return {};
  }

  // Возвращаем самые старые ключи устройства (по ts_added_ms).
  constexpr std::string_view kSql = R"sql(
      SELECT key_id, key_json FROM e2e_one_time_keys_json
      WHERE user_id = ? AND device_id = ? AND algorithm = ?
      ORDER BY ts_added_ms
      LIMIT ?
  )sql";
  txn.execute(kSql,
              {SqlValue(user_id),
               SqlValue(device_id),
               SqlValue(algorithm),
               SqlValue(count)});
  const auto otk_rows = txn.fetchall();
  if (otk_rows.empty()) {
    return {};
  }

  SqlParams claimed_key_ids;
  claimed_key_ids.reserve(otk_rows.size());
  std::vector<std::pair<std::string, std::string>> result;
  result.reserve(otk_rows.size());
  for (const auto& row : otk_rows) {
    if (row.size() < 2) {
      continue;
    }
    const std::string key_id = sql_as_str(row[0]);
    const std::string key_json = sql_as_str(row[1]);
    claimed_key_ids.emplace_back(key_id);
    result.emplace_back(algorithm + ":" + key_id, key_json);
  }

  db_pool_->simple_delete_many_txn(
      txn,
      "e2e_one_time_keys_json",
      "key_id",
      claimed_key_ids,
      {
          {"user_id", SqlValue(user_id)},
          {"device_id", SqlValue(device_id)},
          {"algorithm", SqlValue(algorithm)},
      });

  invalidate_cache_and_stream(txn,
                              std::string(kCountOtkCacheName),
                              {SqlValue(user_id), SqlValue(device_id)});

  return result;
}

std::vector<
    std::tuple<std::string, std::string, std::string, std::string, std::string>>
EndToEndKeyWorkerStore::claim_e2e_one_time_keys_bulk_txn(
    LoggingTransaction& txn,
    const std::vector<OneTimeKeyClaimQuery>& query_list) {
  pcp::logging::Scope trace_scope;
  if (pcp::logging::is_tracing_enabled()) {
    trace_scope =
        pcp::logging::start_active_span("_claim_e2e_one_time_keys_bulk");
  }

  if (query_list.empty()) {
    return {};
  }

  constexpr std::string_view kSql = R"sql(
      WITH claims(user_id, device_id, algorithm, claim_count) AS (
          VALUES ?
      ), ranked_keys AS (
          SELECT
              user_id, device_id, algorithm, key_id, claim_count,
              ROW_NUMBER() OVER (
                  PARTITION BY (user_id, device_id, algorithm)
                  ORDER BY ts_added_ms
              ) AS r
          FROM e2e_one_time_keys_json
              JOIN claims USING (user_id, device_id, algorithm)
      )
      DELETE FROM e2e_one_time_keys_json k
      WHERE (user_id, device_id, algorithm, key_id) IN (
          SELECT user_id, device_id, algorithm, key_id
          FROM ranked_keys
          WHERE r <= claim_count
      )
      RETURNING user_id, device_id, algorithm, key_id, key_json
  )sql";

  std::vector<SqlParams> values;
  values.reserve(query_list.size());
  for (const auto& q : query_list) {
    values.push_back({SqlValue(q.user_id),
                      SqlValue(q.device_id),
                      SqlValue(q.algorithm),
                      SqlValue(q.count)});
  }

  const auto raw_rows = txn.execute_values(kSql, values, std::nullopt, /*fetch=*/true);

  std::vector<
      std::tuple<std::string, std::string, std::string, std::string, std::string>>
      otk_rows;
  otk_rows.reserve(raw_rows.size());
  std::set<std::pair<std::string, std::string>> seen_user_device;

  for (const auto& row : raw_rows) {
    if (row.size() < 5) {
      continue;
    }
    std::string user_id = sql_as_str(row[0]);
    std::string device_id = sql_as_str(row[1]);
    std::string algorithm = sql_as_str(row[2]);
    std::string key_id = sql_as_str(row[3]);
    std::string key_json = sql_as_str(row[4]);
    seen_user_device.emplace(user_id, device_id);
    otk_rows.emplace_back(std::move(user_id),
                          std::move(device_id),
                          std::move(algorithm),
                          std::move(key_id),
                          std::move(key_json));
  }

  std::vector<CacheKey> invalidation_keys;
  invalidation_keys.reserve(seen_user_device.size());
  for (const auto& [uid, did] : seen_user_device) {
    invalidation_keys.push_back({SqlValue(uid), SqlValue(did)});
  }
  invalidate_cache_and_stream_bulk(
      txn, std::string(kCountOtkCacheName), invalidation_keys);

  return otk_rows;
}

std::pair<std::vector<std::string>, int64_t>
EndToEndKeyWorkerStore::delete_old_otks_for_next_user_batch(
    const std::string& after_user_id, int64_t number_of_users) {
  return db_pool_->run_interaction(
      "delete_old_otks_for_next_user_batch",
      [&](LoggingTransaction& txn) -> std::pair<std::vector<std::string>, int64_t> {
        constexpr std::string_view kSelectUsersSql = R"sql(
            SELECT DISTINCT(user_id) FROM e2e_one_time_keys_json
                WHERE user_id > ?
                ORDER BY user_id
                LIMIT ?
        )sql";
        txn.execute(kSelectUsersSql,
                    {SqlValue(after_user_id), SqlValue(number_of_users)});

        std::vector<std::string> users;
        for (const auto& row : txn.fetchall()) {
          if (!row.empty()) {
            users.push_back(sql_as_str(row[0]));
          }
        }
        if (users.empty()) {
          return {users, 0};
        }

        // Удаляем только 6-символьные key_id (созданные libolm) старше 7 дней.
        auto [clause, args] =
            make_in_list_sql_clause(txn.database_engine(), "user_id", users);
        const std::string delete_sql =
            "DELETE FROM e2e_one_time_keys_json WHERE " + clause +
            " AND ts_added_ms < ? AND length(key_id) = 6";
        constexpr int64_t kSevenDaysMs = 7LL * 24LL * 3600LL * 1000LL;
        args.emplace_back(clock_->time_msec() - kSevenDaysMs);
        txn.execute(delete_sql, args);

        return {std::move(users), txn.rowcount()};
      });
}

// ============================================================================
// Резервные ключи (fallback keys)
// ============================================================================

TransactionUnusedFallbackKeys
EndToEndKeyWorkerStore::get_e2e_bulk_unused_fallback_key_types(
    const std::vector<std::string>& user_ids) {
  if (user_ids.empty()) {
    return {};
  }

  return db_pool_->run_interaction(
      "_get_bulk_e2e_unused_fallback_keys",
      [&](LoggingTransaction& txn) -> TransactionUnusedFallbackKeys {
        auto [user_in_clause, user_params] = make_in_list_sql_clause(
            *database_engine_, "devices.user_id", user_ids);
        // Условие `NOT fallback_keys.used` обязано быть частью ON, чтобы для устройств
        // со всеми использованными ключами создавался пустой список алгоритмов.
        const std::string sql =
            "SELECT devices.user_id, devices.device_id, algorithm "
            "FROM devices "
            "LEFT JOIN e2e_fallback_keys_json AS fallback_keys "
            "    ON devices.user_id = fallback_keys.user_id "
            "    AND devices.device_id = fallback_keys.device_id "
            "    AND NOT fallback_keys.used "
            "WHERE " +
            user_in_clause;
        txn.execute(sql, user_params);

        TransactionUnusedFallbackKeys result;
        for (const auto& row : txn.fetchall()) {
          if (row.size() < 3) {
            continue;
          }
          const std::string user_id = sql_as_str(row[0]);
          const std::string device_id = sql_as_str(row[1]);
          auto& device_unused_keys = result[user_id][device_id];
          if (!sql_is_null(row[2])) {
            device_unused_keys.push_back(sql_as_str(row[2]));
          }
        }
        return result;
      });
}

void EndToEndKeyWorkerStore::set_e2e_fallback_keys(
    const std::string& user_id,
    const std::string& device_id,
    const pcp::Json& fallback_keys) {
  db_pool_->run_interaction(
      "set_e2e_fallback_keys_txn",
      [&](LoggingTransaction& txn) {
        set_e2e_fallback_keys_txn(txn, user_id, device_id, fallback_keys);
      });

  invalidate_cache_and_stream_now(
      std::string(kUnusedFallbackKeysCacheName),
      {SqlValue(user_id), SqlValue(device_id)});
}

void EndToEndKeyWorkerStore::set_e2e_fallback_keys_txn(
    LoggingTransaction& txn,
    const std::string& user_id,
    const std::string& device_id,
    const pcp::Json& fallback_keys) {
  if (!fallback_keys.is_object()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "fallback_keys must be a JSON object",
        pcp::api::Codes::INVALID_PARAM);
  }

  for (auto it = fallback_keys.begin(); it != fallback_keys.end(); ++it) {
    const std::string& full_key_id = it.key();
    const std::size_t colon = full_key_id.find(':');
    if (colon == std::string::npos) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Invalid fallback key ID: " + full_key_id,
          pcp::api::Codes::INVALID_PARAM);
    }
    const std::string algorithm = full_key_id.substr(0, colon);
    const std::string key_id = full_key_id.substr(colon + 1);
    const pcp::Json& fallback_key = it.value();

    const auto old_key_val = db_pool_->simple_select_one_onecol_txn(
        txn,
        "e2e_fallback_keys_json",
        {
            {"user_id", SqlValue(user_id)},
            {"device_id", SqlValue(device_id)},
            {"algorithm", SqlValue(algorithm)},
        },
        "key_json",
        /*allow_none=*/true);

    const std::string new_key_json = pcp::util::encode_canonical_json(
        fallback_key, pcp::util::CanonicalizationOptions::relaxed());

    // Не сбрасываем флаг `used`, если клиент повторно загрузил тот же самый ключ.
    const bool same_key = old_key_val.has_value() &&
                          !sql_is_null(*old_key_val) &&
                          sql_as_str(*old_key_val) == new_key_json;
    if (!same_key) {
      db_pool_->simple_upsert_txn(
          txn,
          "e2e_fallback_keys_json",
          {
              {"user_id", SqlValue(user_id)},
              {"device_id", SqlValue(device_id)},
              {"algorithm", SqlValue(algorithm)},
          },
          {
              {"key_id", SqlValue(key_id)},
              {"key_json", SqlValue(pcp::util::encode_json(fallback_key))},
              {"used", SqlValue(false)},
          });
    }
  }
}

std::vector<std::string>
EndToEndKeyWorkerStore::get_e2e_unused_fallback_key_types(
    const std::string& user_id, const std::string& device_id) {
  const std::vector<std::string> cache_key = {user_id, device_id};
  return tree_cache_get_or_compute(
      unused_fallback_keys_cache_,
      cache_key,
      [&]() -> std::vector<std::string> {
        const auto rows = db_pool_->simple_select_onecol(
            "e2e_fallback_keys_json",
            {
                {"user_id", SqlValue(user_id)},
                {"device_id", SqlValue(device_id)},
                {"used", SqlValue(false)},
            },
            "algorithm",
            "get_e2e_unused_fallback_key_types");

        std::vector<std::string> result;
        result.reserve(rows.size());
        for (const auto& val : rows) {
          result.push_back(sql_as_str(val));
        }
        return result;
      });
}

std::map<std::string, std::map<std::string, std::map<std::string, pcp::Json>>>
EndToEndKeyWorkerStore::claim_e2e_fallback_keys(
    const std::vector<FallbackKeyClaimQuery>& query_list) {
  if (query_list.empty()) {
    return {};
  }

  if (database_engine_->is_postgres()) {
    return db_pool_->run_interaction(
        "_claim_e2e_fallback_keys_bulk",
        [&](LoggingTransaction& txn) {
          return claim_e2e_fallback_keys_bulk_txn(txn, query_list);
        },
        /*db_autocommit=*/true);
  }
  return claim_e2e_fallback_keys_simple(query_list);
}

std::map<std::string, std::map<std::string, std::map<std::string, pcp::Json>>>
EndToEndKeyWorkerStore::claim_e2e_fallback_keys_bulk_txn(
    LoggingTransaction& txn,
    const std::vector<FallbackKeyClaimQuery>& query_list) {
  std::map<std::string, std::map<std::string, std::map<std::string, pcp::Json>>>
      results;
  if (query_list.empty()) {
    return results;
  }

  constexpr std::string_view kSql = R"sql(
      WITH claims(user_id, device_id, algorithm, mark_as_used) AS (
          VALUES ?
      )
      UPDATE e2e_fallback_keys_json k
      SET used = used OR mark_as_used
      FROM claims
      WHERE (k.user_id, k.device_id, k.algorithm) = (claims.user_id, claims.device_id, claims.algorithm)
      RETURNING k.user_id, k.device_id, k.algorithm, k.key_id, k.key_json
  )sql";

  std::vector<SqlParams> values;
  values.reserve(query_list.size());
  for (const auto& q : query_list) {
    values.push_back({SqlValue(q.user_id),
                      SqlValue(q.device_id),
                      SqlValue(q.algorithm),
                      SqlValue(q.mark_as_used)});
  }

  const auto claimed_keys =
      txn.execute_values(kSql, values, std::nullopt, /*fetch=*/true);

  std::set<std::pair<std::string, std::string>> seen_user_device;
  for (const auto& row : claimed_keys) {
    if (row.size() < 5) {
      continue;
    }
    const std::string user_id = sql_as_str(row[0]);
    const std::string device_id = sql_as_str(row[1]);
    const std::string algorithm = sql_as_str(row[2]);
    const std::string key_id = sql_as_str(row[3]);
    const std::string key_json = sql_as_str(row[4]);

    results[user_id][device_id][algorithm + ":" + key_id] =
        pcp::util::decode_json(key_json);
    seen_user_device.emplace(user_id, device_id);
  }

  std::vector<CacheKey> invalidation_keys;
  invalidation_keys.reserve(seen_user_device.size());
  for (const auto& [uid, did] : seen_user_device) {
    invalidation_keys.push_back({SqlValue(uid), SqlValue(did)});
  }
  invalidate_cache_and_stream_bulk(
      txn, std::string(kUnusedFallbackKeysCacheName), invalidation_keys);

  return results;
}

std::map<std::string, std::map<std::string, std::map<std::string, pcp::Json>>>
EndToEndKeyWorkerStore::claim_e2e_fallback_keys_simple(
    const std::vector<FallbackKeyClaimQuery>& query_list) {
  std::map<std::string, std::map<std::string, std::map<std::string, pcp::Json>>>
      results;

  for (const auto& q : query_list) {
    const auto row_opt = db_pool_->simple_select_one(
        "e2e_fallback_keys_json",
        {
            {"user_id", SqlValue(q.user_id)},
            {"device_id", SqlValue(q.device_id)},
            {"algorithm", SqlValue(q.algorithm)},
        },
        {"key_id", "key_json", "used"},
        /*allow_none=*/true,
        "_get_fallback_key");

    if (!row_opt.has_value() || row_opt->size() < 3) {
      continue;
    }

    const std::string key_id = sql_as_str((*row_opt)[0]);
    const std::string key_json = sql_as_str((*row_opt)[1]);
    const bool used = sql_as_bool((*row_opt)[2]);

    if (!used && q.mark_as_used) {
      db_pool_->simple_update_one(
          "e2e_fallback_keys_json",
          {
              {"user_id", SqlValue(q.user_id)},
              {"device_id", SqlValue(q.device_id)},
              {"algorithm", SqlValue(q.algorithm)},
              {"key_id", SqlValue(key_id)},
          },
          {{"used", SqlValue(true)}},
          "_get_fallback_key_set_used");
      invalidate_cache_and_stream_now(
          std::string(kUnusedFallbackKeysCacheName),
          {SqlValue(q.user_id), SqlValue(q.device_id)});
    }

    results[q.user_id][q.device_id][q.algorithm + ":" + key_id] =
        pcp::util::decode_json(key_json);
  }

  return results;
}

// ============================================================================
// Ключи и подписи кросс-подписи (cross-signing)
// ============================================================================

std::optional<pcp::Json> EndToEndKeyWorkerStore::get_e2e_cross_signing_key(
    const std::string& user_id,
    const std::string& key_type,
    const std::optional<std::string>& from_user_id) {
  const auto res = get_e2e_cross_signing_keys_bulk({user_id}, from_user_id);
  const auto user_it = res.find(user_id);
  if (user_it == res.end() || !user_it->second.has_value()) {
    return std::nullopt;
  }
  const auto key_it = user_it->second->find(key_type);
  if (key_it == user_it->second->end()) {
    return std::nullopt;
  }
  return std::optional<pcp::Json>(key_it->second);
}

std::map<std::string, std::optional<std::map<std::string, pcp::Json>>>
EndToEndKeyWorkerStore::get_bare_e2e_cross_signing_keys_bulk(
    const std::vector<std::string>& user_ids) {
  if (user_ids.empty()) {
    return {};
  }

  std::vector<std::string> unique_ids;
  unique_ids.reserve(user_ids.size());
  std::unordered_set<std::string> seen;
  for (const auto& uid : user_ids) {
    if (seen.insert(uid).second) {
      unique_ids.push_back(uid);
    }
  }

  auto bulk = bare_cross_signing_keys_cache_.get_bulk(unique_ids);

  std::map<std::string, std::optional<std::map<std::string, pcp::Json>>> out;
  for (auto& [uid, keys_opt] : bulk.cached) {
    out.emplace(uid, std::move(keys_opt));
  }

  if (!bulk.missing.empty()) {
    auto bulk_entry =
        bare_cross_signing_keys_cache_.start_bulk_input(bulk.missing);
    try {
      const auto db_map = db_pool_->run_interaction(
          "get_bare_e2e_cross_signing_keys_bulk",
          [&](LoggingTransaction& txn) {
            return get_bare_e2e_cross_signing_keys_bulk_txn(txn, bulk.missing);
          });

      decltype(bare_cross_signing_keys_cache_)::ResultMap fetched;
      fetched.reserve(bulk.missing.size());
      for (const auto& uid : bulk.missing) {
        if (const auto it = db_map.find(uid); it != db_map.end()) {
          fetched.emplace(uid, it->second);
        } else {
          fetched.emplace(uid, std::nullopt);
        }
      }

      bulk_entry->complete_bulk(bare_cross_signing_keys_cache_, fetched);
      for (auto& [uid, keys_opt] : fetched) {
        out.insert_or_assign(uid, std::move(keys_opt));
      }
    } catch (...) {
      bulk_entry->error_bulk(
          bare_cross_signing_keys_cache_, bulk.missing, std::current_exception());
      throw;
    }
  }

  if (bulk.pending.has_value()) {
    auto pending_map = bulk.pending->get();
    for (auto& [uid, keys_opt] : pending_map) {
      out.insert_or_assign(uid, std::move(keys_opt));
    }
  }

  return out;
}

std::map<std::string, std::map<std::string, pcp::Json>>
EndToEndKeyWorkerStore::get_bare_e2e_cross_signing_keys_bulk_txn(
    LoggingTransaction& txn, const std::vector<std::string>& user_ids) {
  std::map<std::string, std::map<std::string, pcp::Json>> result;

  for (const auto& user_chunk : pcp::util::batch_iter(user_ids, 100)) {
    auto [clause, params] =
        make_in_list_sql_clause(txn.database_engine(), "user_id", user_chunk);

    // Выбираем последнюю версию каждого типа ключа кросс-подписи для пользователя.
    std::string sql;
    if (txn.database_engine().is_postgres()) {
      sql = "SELECT DISTINCT ON (user_id, keytype) user_id, keytype, keydata, stream_id "
            "FROM e2e_cross_signing_keys "
            "WHERE " +
            clause + " ORDER BY user_id, keytype, stream_id DESC";
    } else {
      sql = "SELECT user_id, keytype, keydata, MAX(stream_id) "
            "FROM e2e_cross_signing_keys "
            "WHERE " +
            clause + " GROUP BY user_id, keytype";
    }

    txn.execute(sql, params);
    for (const auto& row : txn.fetchall()) {
      if (row.size() < 3) {
        continue;
      }
      const std::string user_id = sql_as_str(row[0]);
      const std::string key_type = sql_as_str(row[1]);
      result[user_id][key_type] = db_to_json(row[2]);
    }
  }

  return result;
}

void EndToEndKeyWorkerStore::get_e2e_cross_signing_signatures_txn(
    LoggingTransaction& txn,
    std::map<std::string, std::optional<std::map<std::string, pcp::Json>>>& keys,
    const std::string& from_user_id) {
  // Отображение (user_id, device_id=public_key) -> key_type.
  std::map<std::pair<std::string, std::string>, std::string> devices;
  std::vector<std::pair<std::string, std::string>> device_pairs;

  for (const auto& [user_id, user_keys_opt] : keys) {
    if (!user_keys_opt.has_value()) {
      continue;
    }
    for (const auto& [key_type, key_obj] : *user_keys_opt) {
      if (!key_obj.is_object() || !key_obj.contains("keys") ||
          !key_obj["keys"].is_object()) {
        continue;
      }
      std::optional<std::string> device_id;
      for (auto it = key_obj["keys"].begin(); it != key_obj["keys"].end(); ++it) {
        if (it.value().is_string()) {
          device_id = it.value().get<std::string>();
        }
      }
      if (!device_id.has_value()) {
        throw std::logic_error(
            "Cross-signing key JSON missing string value in 'keys'");
      }
      const auto pair_key = std::make_pair(user_id, *device_id);
      if (devices.emplace(pair_key, key_type).second) {
        device_pairs.push_back(pair_key);
      } else {
        devices[pair_key] = key_type;
      }
    }
  }

  for (const auto& batch : pcp::util::batch_iter(device_pairs, 100)) {
    std::string or_clauses;
    SqlParams query_params;
    query_params.reserve(1 + batch.size() * 2);
    query_params.emplace_back(from_user_id);

    for (std::size_t i = 0; i < batch.size(); ++i) {
      if (i > 0) {
        or_clauses += " OR ";
      }
      or_clauses += "(target_user_id = ? AND target_device_id = ?)";
      query_params.emplace_back(batch[i].first);
      query_params.emplace_back(batch[i].second);
    }

    const std::string sql =
        "SELECT target_user_id, target_device_id, key_id, signature "
        "FROM e2e_cross_signing_signatures "
        "WHERE user_id = ? AND (" +
        or_clauses + ")";

    txn.execute(sql, query_params);
    for (const auto& row : txn.fetchall()) {
      if (row.size() < 4) {
        continue;
      }
      const std::string target_user_id = sql_as_str(row[0]);
      const std::string target_device_id = sql_as_str(row[1]);
      const std::string key_id = sql_as_str(row[2]);
      const std::string signature = sql_as_str(row[3]);

      const auto dev_it = devices.find({target_user_id, target_device_id});
      if (dev_it == devices.end()) {
        continue;
      }
      const std::string& key_type = dev_it->second;

      auto user_it = keys.find(target_user_id);
      if (user_it == keys.end() || !user_it->second.has_value()) {
        continue;
      }
      auto key_it = user_it->second->find(key_type);
      if (key_it == user_it->second->end()) {
        continue;
      }

      pcp::Json& target_user_key = key_it->second;
      if (!target_user_key.contains("signatures") ||
          !target_user_key["signatures"].is_object()) {
        target_user_key["signatures"] = pcp::Json::object();
      }
      pcp::Json& signatures_obj = target_user_key["signatures"];
      if (!signatures_obj.contains(from_user_id) ||
          !signatures_obj[from_user_id].is_object()) {
        signatures_obj[from_user_id] = pcp::Json::object();
      }
      signatures_obj[from_user_id][key_id] = signature;
    }
  }
}

std::map<std::string, std::optional<std::map<std::string, pcp::Json>>>
EndToEndKeyWorkerStore::get_e2e_cross_signing_keys_bulk(
    const std::vector<std::string>& user_ids,
    const std::optional<std::string>& from_user_id) {
  auto result = get_bare_e2e_cross_signing_keys_bulk(user_ids);

  if (from_user_id.has_value() && !from_user_id->empty()) {
    db_pool_->run_interaction(
        "get_e2e_cross_signing_signatures",
        [&](LoggingTransaction& txn) {
          get_e2e_cross_signing_signatures_txn(txn, result, *from_user_id);
        });
  }

  return result;
}

void EndToEndKeyWorkerStore::set_e2e_cross_signing_key_txn(
    LoggingTransaction& txn,
    const std::string& user_id,
    const std::string& key_type,
    const pcp::Json& key,
    int64_t stream_id) {
  if (!key.is_object() || !key.contains("keys") || !key["keys"].is_object() ||
      key["keys"].empty()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Cross-signing key must contain a non-empty 'keys' object",
        pcp::api::Codes::INVALID_PARAM);
  }
  const auto first_it = key["keys"].begin();
  if (!first_it.value().is_string()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Cross-signing key public value must be a string",
        pcp::api::Codes::INVALID_PARAM);
  }
  const std::string pubkey = first_it.value().get<std::string>();

  // Ключи кросс-подписи делят пространство имён с device_id локальных пользователей,
  // поэтому регистрируем скрытую запись в таблице `devices` для предотвращения коллизий.
  if (is_mine_id(user_id)) {
    db_pool_->simple_insert_txn(
        txn,
        "devices",
        {
            {"user_id", SqlValue(user_id)},
            {"device_id", SqlValue(pubkey)},
            {"display_name", SqlValue(key_type + " signing key")},
            {"hidden", SqlValue(true)},
        });
  }

  db_pool_->simple_insert_txn(
      txn,
      "e2e_cross_signing_keys",
      {
          {"user_id", SqlValue(user_id)},
          {"keytype", SqlValue(key_type)},
          {"keydata", SqlValue(pcp::util::encode_json(key))},
          {"stream_id", SqlValue(stream_id)},
          {"instance_name", SqlValue(instance_name_)},
      });

  invalidate_cache_and_stream(
      txn, std::string(kBareCrossSigningKeysCacheName), {SqlValue(user_id)});
}

void EndToEndKeyWorkerStore::set_e2e_cross_signing_key(
    const std::string& user_id,
    const std::string& key_type,
    const pcp::Json& key) {
  auto stream_id_guard = cross_signing_id_gen_->get_next();
  const int64_t stream_id = stream_id_guard.id();

  db_pool_->run_interaction(
      "add_e2e_cross_signing_key",
      [&](LoggingTransaction& txn) {
        set_e2e_cross_signing_key_txn(txn, user_id, key_type, key, stream_id);
      });
}

void EndToEndKeyWorkerStore::store_e2e_cross_signing_signatures(
    const std::string& user_id,
    const std::vector<SignatureListItem>& signatures) {
  db_pool_->run_interaction(
      "add_e2e_signing_key",
      [&](LoggingTransaction& txn) {
        std::vector<SqlParams> key_values;
        std::vector<SqlParams> value_values;
        key_values.reserve(signatures.size());
        value_values.reserve(signatures.size());

        for (const auto& item : signatures) {
          key_values.push_back({
              SqlValue(user_id),
              SqlValue(item.signing_key_id),
              SqlValue(item.target_user_id),
              SqlValue(item.target_device_id),
          });
          value_values.push_back({SqlValue(item.signature)});
        }

        db_pool_->simple_upsert_many_txn(
            txn,
            "e2e_cross_signing_signatures",
            {"user_id", "key_id", "target_user_id", "target_device_id"},
            key_values,
            {"signature"},
            value_values);

        if (!signatures.empty()) {
          std::vector<std::pair<std::string, std::string>> local_keys;
          std::vector<CacheKey> replication_keys;
          local_keys.reserve(signatures.size());
          replication_keys.reserve(signatures.size());

          for (const auto& item : signatures) {
            local_keys.emplace_back(user_id, item.target_device_id);
            // Для репликации кодируем пару [user_id, target_device_id] как JSON-строку,
            // как в upstream Synapse (end_to_end_keys.py:1942-1945).
            const std::string encoded = pcp::util::encode_json(
                pcp::Json::array({user_id, item.target_device_id}));
            replication_keys.push_back({SqlValue(encoded)});
          }

          txn.call_after([this,
                          local_keys = std::move(local_keys),
                          replication_keys = std::move(replication_keys)]() {
            for (const auto& pair_key : local_keys) {
              cross_signing_sigs_cache_.invalidate(pair_key);
            }
            for (const auto& rep_key : replication_keys) {
              stream_cache_invalidation(
                  std::string(kCrossSigningSigsCacheName), rep_key);
            }
          });
        }
      });
}

std::pair<bool, std::optional<int64_t>>
EndToEndKeyWorkerStore::get_master_cross_signing_key_updatable_before(
    const std::string& user_id) {
  return db_pool_->run_interaction(
      "e2e_cross_signing_keys",
      [&](LoggingTransaction& txn) -> std::pair<bool, std::optional<int64_t>> {
        constexpr std::string_view kSql = R"sql(
            SELECT updatable_without_uia_before_ms
            FROM e2e_cross_signing_keys
            WHERE user_id = ? AND keytype = 'master'
            ORDER BY stream_id DESC
            LIMIT 1
        )sql";
        txn.execute(kSql, {SqlValue(user_id)});
        const auto row = txn.fetchone();
        if (!row.has_value() || row->empty()) {
          return {false, std::nullopt};
        }
        return {true, sql_as_opt_int((*row)[0])};
      });
}

std::optional<int64_t>
EndToEndKeyWorkerStore::allow_master_cross_signing_key_replacement_without_uia(
    const std::string& user_id, int64_t duration_ms) {
  const int64_t timestamp = clock_->time_msec() + duration_ms;

  return db_pool_->run_interaction(
      "allow_master_cross_signing_key_replacement_without_uia",
      [&](LoggingTransaction& txn) -> std::optional<int64_t> {
        constexpr std::string_view kSql = R"sql(
            UPDATE e2e_cross_signing_keys
            SET updatable_without_uia_before_ms = ?
            WHERE stream_id = (
                SELECT stream_id
                FROM e2e_cross_signing_keys
                WHERE user_id = ? AND keytype = 'master'
                ORDER BY stream_id DESC
                LIMIT 1
            )
        )sql";
        txn.execute(kSql, {SqlValue(timestamp), SqlValue(user_id)});
        if (txn.rowcount() == 0) {
          return std::nullopt;
        }
        return timestamp;
      });
}

UserSignatureChangesResult
EndToEndKeyWorkerStore::get_all_user_signature_changes_for_remotes(
    const std::string& /*instance_name*/,
    int64_t last_id,
    int64_t current_id,
    int64_t limit) {
  if (last_id == current_id) {
    return UserSignatureChangesResult{
        .updates = {},
        .upto_token = current_id,
        .limited = false,
    };
  }

  return db_pool_->run_interaction(
      "get_all_user_signature_changes_for_remotes",
      [&](LoggingTransaction& txn) -> UserSignatureChangesResult {
        constexpr std::string_view kSql = R"sql(
            SELECT stream_id, from_user_id AS user_id
            FROM user_signature_stream
            WHERE ? < stream_id AND stream_id <= ?
            ORDER BY stream_id ASC
            LIMIT ?
        )sql";
        txn.execute(kSql,
                    {SqlValue(last_id), SqlValue(current_id), SqlValue(limit)});

        UserSignatureChangesResult res;
        res.upto_token = current_id;
        res.limited = false;

        for (const auto& row : txn.fetchall()) {
          if (row.size() < 2) {
            continue;
          }
          res.updates.emplace_back(sql_as_int(row[0]), sql_as_str(row[1]));
        }

        if (limit > 0 && static_cast<int64_t>(res.updates.size()) >= limit) {
          res.upto_token = res.updates.back().first;
          res.limited = true;
        }
        return res;
      });
}

// ============================================================================
// EndToEndKeyStore
// ============================================================================

EndToEndKeyStore::EndToEndKeyStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates,
    pcp::storage::util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(database, db_conn, clock, config, cache_invalidation_stream),
      EndToEndKeyWorkerStore(std::move(database),
                             db_conn,
                             clock,
                             config,
                             std::move(cache_invalidation_stream),
                             updates,
                             std::move(notify_replication)) {}

EndToEndKeyStore::EndToEndKeyStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates,
    pcp::storage::util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(database, clock, config, cache_invalidation_stream),
      EndToEndKeyWorkerStore(std::move(database),
                             clock,
                             config,
                             std::move(cache_invalidation_stream),
                             updates,
                             std::move(notify_replication)) {}

EndToEndKeyStore::EndToEndKeyStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::string instance_name,
    bool allow_device_name_lookup_over_federation,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates,
    pcp::storage::util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(database, clock, server_name, cache_invalidation_stream),
      EndToEndKeyWorkerStore(std::move(database),
                             clock,
                             std::move(server_name),
                             std::move(instance_name),
                             allow_device_name_lookup_over_federation,
                             std::move(cache_invalidation_stream),
                             updates,
                             std::move(notify_replication)) {}

}  // namespace pcp::storage::main
