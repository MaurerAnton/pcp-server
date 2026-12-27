// Реализация хранилища устройств, потоков изменений списков устройств,
// удалённого кэша списков устройств и dehydrated devices.
// Перевод synapse/storage/databases/main/devices.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/storage/databases/main/devices.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/iterutils.hpp"
#include "pcp/util/stringutils.hpp"

#include <algorithm>
#include <sstream>

namespace pcp::storage::main {

namespace {

std::shared_ptr<pcp::logging::Logger> devices_logger() {
  return pcp::logging::get_logger("synapse.storage.databases.main.devices");
}

std::shared_ptr<pcp::logging::Logger> issue_8631_logger() {
  return pcp::logging::get_logger("synapse.8631_debug");
}

template <typename T>
SqlValue opt_to_sql(const std::optional<T>& opt) {
  if (!opt.has_value()) {
    return SQL_NULL;
  }
  return SqlValue(*opt);
}

SqlParams strings_to_sql_params(const std::vector<std::string>& items) {
  SqlParams params;
  params.reserve(items.size());
  for (const auto& s : items) {
    params.emplace_back(s);
  }
  return params;
}

std::vector<std::string> cache_key_to_tree_key(const CacheKey& key) {
  std::vector<std::string> out;
  out.reserve(key.size());
  for (const auto& v : key) {
    if (sql_is_null(v)) {
      break;
    }
    out.push_back(sql_as_str(v));
  }
  return out;
}

std::optional<std::map<std::string, std::string>> json_to_string_map(
    const pcp::Json& j) {
  if (j.is_null() || !j.is_object()) {
    return std::nullopt;
  }
  std::map<std::string, std::string> out;
  for (auto it = j.begin(); it != j.end(); ++it) {
    if (it.value().is_string()) {
      out.emplace(it.key(), it.value().get<std::string>());
    } else if (!it.value().is_null()) {
      out.emplace(it.key(), it.value().dump());
    }
  }
  return out;
}

pcp::Json string_map_to_json(const std::map<std::string, std::string>& m) {
  pcp::Json j = pcp::Json::object();
  for (const auto& [k, v] : m) {
    j[k] = v;
  }
  return j;
}

std::vector<DeviceListsStreamRow> parse_device_lists_replication_rows(
    const std::vector<ReplicationRow>& rows) {
  std::vector<DeviceListsStreamRow> out;
  out.reserve(rows.size());
  for (const auto& r : rows) {
    DeviceListsStreamRow parsed;
    if (r.data.is_object() && r.data.contains("user_id") &&
        r.data["user_id"].is_string()) {
      parsed.user_id = r.data["user_id"].get<std::string>();
      parsed.hosts_calculated = r.data.value("hosts_calculated", false);
      parsed.is_signature = r.data.value("is_signature", false);
      out.push_back(std::move(parsed));
    } else if (!r.values.empty()) {
      parsed.user_id = sql_as_str(r.values[0]);
      if (r.values.size() >= 2) {
        parsed.hosts_calculated = sql_as_bool(r.values[1]);
      }
      if (r.values.size() >= 3) {
        parsed.is_signature = sql_as_bool(r.values[2]);
      }
      out.push_back(std::move(parsed));
    }
  }
  return out;
}

}  // namespace

// ============================================================================
// DeviceRecord::to_json
// ============================================================================

pcp::Json DeviceRecord::to_json() const {
  pcp::Json j = pcp::Json::object();
  j["user_id"] = user_id;
  j["device_id"] = device_id;
  if (display_name.has_value()) {
    j["display_name"] = *display_name;
  } else {
    j["display_name"] = nullptr;
  }
  return j;
}

// ============================================================================
// DeviceWorkerStore — конструкторы, деструктор и инициализация
// ============================================================================

DeviceWorkerStore::DeviceWorkerStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    util::NotifyReplicationCallback notify_replication,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      dev_updates_(updates),
      dev_instance_name_(config.worker.instance_name),
      dev_alive_flag_(std::make_shared<std::atomic<bool>>(true)),
      get_device_cache_(pcp::util::caches::LruCacheOptions<
                        std::vector<std::string>,
                        std::optional<DeviceRecord>>{
          .max_size = 10000,
          .clock = &clock,
          .server_name = server_name_,
          .cache_name = std::string("get_device"),
      }),
      get_cached_user_device_cache_(pcp::util::caches::LruCacheOptions<
                                    std::vector<std::string>,
                                    pcp::Json>{
          .max_size = 10000,
          .clock = &clock,
          .server_name = server_name_,
          .cache_name = std::string("_get_cached_user_device"),
      }),
      get_cached_devices_for_user_cache_(
          10000, clock, server_name_, "get_cached_devices_for_user"),
      get_device_list_last_stream_id_for_remote_cache_(
          10000, clock, server_name_, "get_device_list_last_stream_id_for_remote") {
  init_device_worker(db_conn, std::move(notify_replication));
}

DeviceWorkerStore::DeviceWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    util::NotifyReplicationCallback notify_replication,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : DeviceWorkerStore(std::move(database),
                        nullptr,
                        clock,
                        config,
                        updates,
                        std::move(notify_replication),
                        std::move(cache_invalidation_stream)) {}

DeviceWorkerStore::~DeviceWorkerStore() {
  if (dev_alive_flag_) {
    dev_alive_flag_->store(false, std::memory_order_release);
  }
  if (prune_outbound_pokes_loop_) {
    prune_outbound_pokes_loop_->stop();
  }
  if (prune_changes_in_room_loop_) {
    prune_changes_in_room_loop_->stop();
  }
}

void DeviceWorkerStore::init_device_worker(
    LoggingDatabaseConnection* db_conn,
    util::NotifyReplicationCallback notify_replication) {
  dev_register_caches();

  const auto& hs_config = config();
  const auto& writers = hs_config.worker.writers.device_lists;
  is_device_list_writer_ =
      std::find(writers.begin(), writers.end(), dev_instance_name_) != writers.end();

  auto init_with_conn = [&](LoggingDatabaseConnection& conn) {
    util::MultiWriterIdGeneratorOptions opts{
        .stream_name = "device_lists_stream",
        .server_name = server_name_,
        .instance_name = dev_instance_name_,
        .tables =
            {
                {"device_lists_stream", "instance_name", "stream_id"},
                {"user_signature_stream", "instance_name", "stream_id"},
                {"device_lists_outbound_pokes", "instance_name", "stream_id"},
                {"device_lists_changes_in_room", "instance_name", "stream_id"},
                {"device_lists_remote_pending", "instance_name", "stream_id"},
                {"device_lists_changes_converted_stream_position",
                 "instance_name",
                 "stream_id"},
            },
        .sequence_name = "device_lists_sequence",
        .writers = writers,
        .positive = true,
        .notify_replication = std::move(notify_replication),
    };
    device_list_id_gen_ = std::make_unique<util::MultiWriterIdGenerator>(
        conn, db_pool_.get(), std::move(opts));

    const int64_t device_list_max = device_list_id_gen_->get_current_token();

    {
      auto [prefill, min_id] = get_cache_dict(
          conn,
          "device_lists_stream",
          "user_id",
          "stream_id",
          device_list_max,
          10000);
      device_list_stream_cache_ =
          std::make_unique<pcp::util::caches::StreamChangeCache>(
              "DeviceListStreamChangeCache",
              server_name_,
              min_id,
              10000,
              prefill);
    }

    {
      auto [prefill, min_id] = get_cache_dict(
          conn,
          "device_lists_changes_in_room",
          "room_id",
          "stream_id",
          device_list_max,
          10000);
      device_list_room_stream_cache_ =
          std::make_unique<pcp::util::caches::StreamChangeCache>(
              "DeviceListRoomStreamChangeCache",
              server_name_,
              min_id,
              10000,
              prefill);
    }

    {
      auto [prefill, min_id] = get_cache_dict(
          conn,
          "user_signature_stream",
          "from_user_id",
          "stream_id",
          device_list_max,
          1000);
      user_signature_stream_cache_ =
          std::make_unique<pcp::util::caches::StreamChangeCache>(
              "UserSignatureStreamChangeCache",
              server_name_,
              min_id,
              10000,
              prefill);
    }

    if (hs_config.worker.send_federation) {
      auto [prefill, min_id] = get_cache_dict(
          conn,
          "device_lists_outbound_pokes",
          "destination",
          "stream_id",
          device_list_max,
          10000);
      device_list_federation_stream_cache_ =
          std::make_unique<pcp::util::caches::StreamChangeCache>(
              "DeviceListFederationStreamChangeCache",
              server_name_,
              min_id,
              10000,
              prefill);
    }
  };

  if (db_conn != nullptr) {
    init_with_conn(*db_conn);
  } else {
    db_pool_->run_with_connection(init_with_conn);
  }

  if (hs_config.worker.run_background_tasks) {
    auto alive = dev_alive_flag_;
    prune_outbound_pokes_loop_ = clock_->looping_call(
        [this, alive]() {
          if (!alive->load(std::memory_order_acquire)) {
            return;
          }
          this->prune_old_outbound_device_pokes();
        },
        60.0 * 60.0);

    prune_changes_in_room_loop_ = clock_->looping_call(
        [this, alive]() {
          if (!alive->load(std::memory_order_acquire)) {
            return;
          }
          this->prune_device_lists_changes_in_room();
        },
        60.0 * 60.0);
  }
}

void DeviceWorkerStore::dev_register_caches() {
  register_cache(
      "get_device",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                auto tk = cache_key_to_tree_key(key);
                if (tk.empty()) {
                  get_device_cache_.invalidate_all();
                } else {
                  get_device_cache_.invalidate(tk);
                }
              },
          .invalidate_all = [this]() { get_device_cache_.invalidate_all(); },
      });

  register_cache(
      "_get_cached_user_device",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                auto tk = cache_key_to_tree_key(key);
                if (tk.empty()) {
                  get_cached_user_device_cache_.invalidate_all();
                } else {
                  get_cached_user_device_cache_.invalidate(tk);
                }
              },
          .invalidate_all =
              [this]() { get_cached_user_device_cache_.invalidate_all(); },
      });

  register_cache(
      "get_cached_devices_for_user",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty() && !sql_is_null(key[0])) {
                  get_cached_devices_for_user_cache_.invalidate(sql_as_str(key[0]));
                } else {
                  get_cached_devices_for_user_cache_.invalidate_all();
                }
              },
          .invalidate_all =
              [this]() { get_cached_devices_for_user_cache_.invalidate_all(); },
      });

  register_cache(
      "get_device_list_last_stream_id_for_remote",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty() && !sql_is_null(key[0])) {
                  get_device_list_last_stream_id_for_remote_cache_.invalidate(
                      sql_as_str(key[0]));
                } else {
                  get_device_list_last_stream_id_for_remote_cache_.invalidate_all();
                }
              },
          .invalidate_all =
              [this]() {
                get_device_list_last_stream_id_for_remote_cache_.invalidate_all();
              },
      });
}

bool DeviceWorkerStore::dev_is_mine_id(std::string_view user_id) const noexcept {
  const auto parsed = pcp::types::try_parse_userid(user_id);
  return parsed.has_value() && parsed->domain == server_name_;
}

void DeviceWorkerStore::dev_invalidate_cache_and_stream_txn(
    LoggingTransaction& txn,
    const std::string& cache_name,
    const CacheKey& keys) {
  txn.call_after([this, cache_name, keys]() {
    attempt_to_invalidate_cache(cache_name, keys);
    stream_cache_invalidation(cache_name, keys);
  });
}

void DeviceWorkerStore::dev_invalidate_cache_and_stream(
    const std::string& cache_name,
    const CacheKey& keys) {
  attempt_to_invalidate_cache(cache_name, keys);
  stream_cache_invalidation(cache_name, keys);
}

// ============================================================================
// Репликация и потоковые позиции
// ============================================================================

void DeviceWorkerStore::process_replication_rows(
    std::string_view stream_name,
    std::string_view instance_name,
    int64_t token,
    const std::vector<ReplicationRow>& rows) {
  if (stream_name == DEVICE_LISTS_STREAM_NAME) {
    invalidate_caches_for_devices(token, parse_device_lists_replication_rows(rows));
  }
  SQLBaseStore::process_replication_rows(stream_name, instance_name, token, rows);
}

void DeviceWorkerStore::process_replication_position(
    std::string_view stream_name,
    std::string_view instance_name,
    int64_t token) {
  if (stream_name == DEVICE_LISTS_STREAM_NAME) {
    device_list_id_gen_->advance(instance_name, token);
  }
  SQLBaseStore::process_replication_position(stream_name, instance_name, token);
}

void DeviceWorkerStore::invalidate_caches_for_devices(
    int64_t token, const std::vector<DeviceListsStreamRow>& rows) {
  for (const auto& row : rows) {
    if (row.is_signature) {
      user_signature_stream_cache_->entity_has_changed(row.user_id, token);
      continue;
    }

    if (!row.hosts_calculated) {
      device_list_stream_cache_->entity_has_changed(row.user_id, token);
      get_cached_devices_for_user_cache_.invalidate(row.user_id);
      get_cached_user_device_cache_.invalidate({row.user_id});
      get_device_list_last_stream_id_for_remote_cache_.invalidate(row.user_id);
    }
  }
}

void DeviceWorkerStore::device_lists_outbound_pokes_have_changed(
    const std::vector<std::string>& destinations, int64_t token) {
  if (!device_list_federation_stream_cache_) {
    throw std::logic_error(
        "device_lists_outbound_pokes_have_changed called without federation cache");
  }
  for (const auto& destination : destinations) {
    device_list_federation_stream_cache_->entity_has_changed(destination, token);
  }
}

void DeviceWorkerStore::device_lists_in_rooms_have_changed(
    const std::vector<std::string>& room_ids, int64_t token) {
  for (const auto& room_id : room_ids) {
    device_list_room_stream_cache_->entity_has_changed(room_id, token);
  }
}

pcp::types::MultiWriterStreamToken DeviceWorkerStore::get_device_stream_token() const {
  return pcp::types::MultiWriterStreamToken::from_generator(*device_list_id_gen_);
}

// ============================================================================
// CRUD устройств
// ============================================================================

int64_t DeviceWorkerStore::count_devices_by_users(
    const std::vector<std::string>& user_ids) {
  if (user_ids.empty()) {
    return 0;
  }

  return db_pool_->run_interaction(
      "count_devices_by_users", [&](LoggingTransaction& txn) {
        auto [clause, args] = txn.make_in_list_sql_clause("user_id", user_ids);
        txn.execute(
            "SELECT count(*) FROM devices WHERE hidden = FALSE AND " + clause,
            args);
        const auto row = txn.fetchone();
        return (row.has_value() && !row->empty()) ? sql_as_int((*row)[0]) : int64_t{0};
      });
}

bool DeviceWorkerStore::store_device(
    const std::string& user_id,
    const std::string& device_id,
    const std::optional<std::string>& initial_device_display_name,
    const std::optional<std::string>& auth_provider_id,
    const std::optional<std::string>& auth_provider_session_id) {
  try {
    const bool inserted = db_pool_->simple_upsert(
        "devices",
        {{"user_id", user_id}, {"device_id", device_id}},
        {},
        {
            {"display_name", opt_to_sql(initial_device_display_name)},
            {"hidden", false},
        },
        "",
        "store_device");

    dev_invalidate_cache_and_stream("get_device", {user_id, device_id});

    if (!inserted) {
      // Если устройство уже существует, проверяем, не является ли оно скрытым/зарезервированным.
      const auto hidden_val = db_pool_->simple_select_one_onecol(
          "devices",
          {{"user_id", user_id}, {"device_id", device_id}},
          "hidden");
      if (hidden_val.has_value() && sql_as_bool(*hidden_val)) {
        throw pcp::api::StoreError(
            400, "The device ID is in use", pcp::api::Codes::FORBIDDEN);
      }
    }

    if (auth_provider_id.has_value() && !auth_provider_id->empty() &&
        auth_provider_session_id.has_value() && !auth_provider_session_id->empty()) {
      db_pool_->simple_insert(
          "device_auth_providers",
          {
              {"user_id", user_id},
              {"device_id", device_id},
              {"auth_provider_id", *auth_provider_id},
              {"auth_provider_session_id", *auth_provider_session_id},
          },
          "store_device_auth_provider");
    }

    return inserted;
  } catch (const pcp::api::StoreError&) {
    throw;
  } catch (const std::exception& e) {
    devices_logger()->errorf(
        "store_device with device_id=%s user_id=%s display_name=%s failed: %s",
        device_id.c_str(),
        user_id.c_str(),
        initial_device_display_name.value_or("<null>").c_str(),
        e.what());
    throw pcp::api::StoreError(500, "Problem storing device.");
  }
}

void DeviceWorkerStore::delete_devices(
    const std::string& user_id, const std::vector<std::string>& device_ids) {
  for (const auto& batch : pcp::util::batch_iter(device_ids, 1000)) {
    db_pool_->run_interaction("delete_devices", [&](LoggingTransaction& txn) {
      const SqlParams batch_params = strings_to_sql_params(batch);

      txn.simple_delete_many_txn(
          "devices", "device_id", batch_params, {{"user_id", user_id}, {"hidden", false}});
      txn.simple_delete_many_txn(
          "device_auth_providers", "device_id", batch_params, {{"user_id", user_id}});

      // Удаляем связанные E2EE-ключи и dehydrated device.
      txn.simple_delete_many_txn(
          "e2e_device_keys_json", "device_id", batch_params, {{"user_id", user_id}});
      txn.simple_delete_many_txn(
          "e2e_one_time_keys_json", "device_id", batch_params, {{"user_id", user_id}});
      txn.simple_delete_many_txn(
          "dehydrated_devices", "device_id", batch_params, {{"user_id", user_id}});
      txn.simple_delete_many_txn(
          "e2e_fallback_keys_json", "device_id", batch_params, {{"user_id", user_id}});

      // Инвалидируем кэши сразу для всего пользователя (пакетное удаление).
      dev_invalidate_cache_and_stream_txn(txn, "get_device", {user_id});
      dev_invalidate_cache_and_stream_txn(txn, "count_e2e_one_time_keys", {user_id});
      dev_invalidate_cache_and_stream_txn(
          txn, "get_e2e_unused_fallback_key_types", {user_id});
    });
  }
}

void DeviceWorkerStore::update_device(
    const std::string& user_id,
    const std::string& device_id,
    const std::optional<std::string>& new_display_name) {
  if (!new_display_name.has_value()) {
    return;
  }

  db_pool_->simple_update_one(
      "devices",
      {{"user_id", user_id}, {"device_id", device_id}, {"hidden", false}},
      {{"display_name", *new_display_name}},
      "update_device");
  dev_invalidate_cache_and_stream("get_device", {user_id, device_id});
}

std::optional<DeviceRecord> DeviceWorkerStore::get_device(
    const std::string& user_id, const std::string& device_id) {
  const std::vector<std::string> cache_key{user_id, device_id};
  if (auto cached = get_device_cache_.get(cache_key); cached.has_value()) {
    return *cached;
  }

  const auto row = db_pool_->simple_select_one(
      "devices",
      {{"user_id", user_id}, {"device_id", device_id}, {"hidden", false}},
      {"user_id", "device_id", "display_name"},
      /*allow_none=*/true,
      "get_device");

  std::optional<DeviceRecord> result;
  if (row.has_value()) {
    result = DeviceRecord{
        .user_id = sql_as_str((*row)[0]),
        .device_id = sql_as_str((*row)[1]),
        .display_name = sql_as_opt_str((*row)[2]),
    };
  }
  get_device_cache_.set(cache_key, result);
  return result;
}

std::map<std::string, DeviceRecord> DeviceWorkerStore::get_devices_by_user(
    const std::string& user_id) {
  const auto rows = db_pool_->simple_select_list(
      "devices",
      {{"user_id", user_id}, {"hidden", false}},
      {"user_id", "device_id", "display_name"},
      "get_devices_by_user");

  std::map<std::string, DeviceRecord> out;
  for (const auto& d : rows) {
    DeviceRecord rec{
        .user_id = sql_as_str(d[0]),
        .device_id = sql_as_str(d[1]),
        .display_name = sql_as_opt_str(d[2]),
    };
    const std::string dev_id = rec.device_id;
    out.emplace(dev_id, std::move(rec));
  }
  return out;
}

std::vector<std::pair<std::string, std::string>>
DeviceWorkerStore::get_devices_by_auth_provider_session_id(
    const std::string& auth_provider_id,
    const std::string& auth_provider_session_id) {
  const auto rows = db_pool_->simple_select_list(
      "device_auth_providers",
      {
          {"auth_provider_id", auth_provider_id},
          {"auth_provider_session_id", auth_provider_session_id},
      },
      {"user_id", "device_id"},
      "get_devices_by_auth_provider_session_id");

  std::vector<std::pair<std::string, std::string>> out;
  out.reserve(rows.size());
  for (const auto& row : rows) {
    out.emplace_back(sql_as_str(row[0]), sql_as_str(row[1]));
  }
  return out;
}

// ============================================================================
// Исходящие обновления устройств для федерации
// ============================================================================

std::pair<int64_t, std::vector<DeviceUpdateEdu>>
DeviceWorkerStore::get_device_updates_by_remote(
    const std::string& destination,
    int64_t from_stream_id,
    int64_t limit) {
  auto trace_scope =
      pcp::logging::start_active_span("get_device_updates_by_remote");

  const int64_t now_stream_id = get_device_stream_token().stream;
  if (from_stream_id == now_stream_id) {
    return {now_stream_id, {}};
  }

  if (!device_list_federation_stream_cache_) {
    throw std::logic_error("Func can only be used on federation senders");
  }

  const bool has_changed =
      device_list_federation_stream_cache_->has_entity_changed(
          destination, from_stream_id);
  if (!has_changed) {
    issue_8631_logger()->debugf(
        "%s: no change between %lld and %lld",
        destination.c_str(),
        static_cast<long long>(from_stream_id),
        static_cast<long long>(now_stream_id));
    return {now_stream_id, {}};
  }

  const auto updates = db_pool_->run_interaction(
      "get_device_updates_by_remote", [&](LoggingTransaction& txn) {
        return get_device_updates_by_remote_txn(
            txn, destination, from_stream_id, now_stream_id, limit);
      });

  if (updates.empty()) {
    return {now_stream_id, {}};
  }

  if (issue_8631_logger()->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
    std::ostringstream oss;
    oss << "device updates need to be sent to " << destination << ": {";
    for (std::size_t i = 0; i < updates.size(); ++i) {
      if (i > 0) {
        oss << ", ";
      }
      oss << "(" << updates[i].user_id << ", " << updates[i].device_id
          << "): " << updates[i].stream_id;
    }
    oss << "}";
    issue_8631_logger()->debug(oss.str());
  }

  // Загружаем ключи кросс-подписи, чтобы распознать обновления master/self_signing ключей.
  std::set<std::string> users;
  for (const auto& u : updates) {
    users.insert(u.user_id);
  }

  struct CrossSigningKeyEntry {
    pcp::Json key_info;
    std::string device_id;
  };
  std::unordered_map<std::string, CrossSigningKeyEntry> master_key_by_user;
  std::unordered_map<std::string, CrossSigningKeyEntry> self_signing_key_by_user;

  for (const auto& user : users) {
    if (auto key = dev_get_e2e_cross_signing_key(user, "master"); key.has_value()) {
      auto [key_id, verify_key] =
          pcp::types::get_verify_key_from_cross_signing_key(*key);
      static_cast<void>(key_id);
      master_key_by_user.emplace(
          user,
          CrossSigningKeyEntry{
              .key_info = std::move(*key),
              .device_id = std::move(verify_key.version),
          });
    }

    if (auto key = dev_get_e2e_cross_signing_key(user, "self_signing");
        key.has_value()) {
      auto [key_id, verify_key] =
          pcp::types::get_verify_key_from_cross_signing_key(*key);
      static_cast<void>(key_id);
      self_signing_key_by_user.emplace(
          user,
          CrossSigningKeyEntry{
              .key_info = std::move(*key),
              .device_id = std::move(verify_key.version),
          });
    }
  }

  int64_t last_processed_stream_id = from_stream_id;

  // Эквивалент GROUP BY (user_id, device_id) с выбором наибольшего stream_id и соблюдением лимита.
  std::map<std::pair<std::string, std::string>,
           std::pair<int64_t, std::optional<std::string>>>
      query_map;
  std::map<std::string, pcp::Json> cross_signing_keys_by_user;

  for (const auto& upd : updates) {
    const int64_t used_budget = static_cast<int64_t>(
        query_map.size() + 2 * cross_signing_keys_by_user.size());
    const int64_t remaining_length_budget = limit - used_budget;
    if (remaining_length_budget < 0) {
      break;
    }

    const auto master_it = master_key_by_user.find(upd.user_id);
    const bool is_master_key_update =
        master_it != master_key_by_user.end() &&
        upd.device_id == master_it->second.device_id;

    const auto self_it = self_signing_key_by_user.find(upd.user_id);
    const bool is_self_signing_key_update =
        self_it != self_signing_key_by_user.end() &&
        upd.device_id == self_it->second.device_id;

    const bool is_cross_signing_key_update =
        is_master_key_update || is_self_signing_key_update;

    if (is_cross_signing_key_update &&
        cross_signing_keys_by_user.find(upd.user_id) ==
            cross_signing_keys_by_user.end()) {
      // Каждое обновление кросс-подписи порождает 2 EDU (стабильный + нестабильный).
      if (remaining_length_budget < 2) {
        break;
      }
    }

    if (is_master_key_update) {
      auto& entry = cross_signing_keys_by_user[upd.user_id];
      if (!entry.is_object()) {
        entry = pcp::Json::object();
      }
      entry["master_key"] = master_it->second.key_info;
    } else if (is_self_signing_key_update) {
      auto& entry = cross_signing_keys_by_user[upd.user_id];
      if (!entry.is_object()) {
        entry = pcp::Json::object();
      }
      entry["self_signing_key"] = self_it->second.key_info;
    } else {
      const std::pair<std::string, std::string> key{upd.user_id, upd.device_id};
      const auto existing_it = query_map.find(key);
      if (existing_it == query_map.end() && remaining_length_budget < 1) {
        break;
      }
      const int64_t prev_stream_id =
          (existing_it != query_map.end()) ? existing_it->second.first : 0;
      if (upd.stream_id > prev_stream_id) {
        query_map[key] = {upd.stream_id, upd.opentracing_context};
      }
    }

    last_processed_stream_id = upd.stream_id;
  }

  auto results =
      get_device_update_edus_by_remote(destination, from_stream_id, query_map);

  for (auto& [user_id, entry] : cross_signing_keys_by_user) {
    entry["user_id"] = user_id;
    results.emplace_back(std::string(pcp::api::EduTypes::SIGNING_KEY_UPDATE), entry);
    results.emplace_back(
        std::string(pcp::api::EduTypes::UNSTABLE_SIGNING_KEY_UPDATE), entry);
  }

  if (issue_8631_logger()->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
    for (const auto& [edu_type, edu] : results) {
      issue_8631_logger()->debugf(
          "device update to %s for %s from %lld to %lld: %s",
          destination.c_str(),
          edu_type.c_str(),
          static_cast<long long>(from_stream_id),
          static_cast<long long>(last_processed_stream_id),
          edu.dump().c_str());
    }
  }

  return {last_processed_stream_id, std::move(results)};
}

std::vector<DeviceOutboundPokeRow>
DeviceWorkerStore::get_device_updates_by_remote_txn(
    LoggingTransaction& txn,
    const std::string& destination,
    int64_t from_stream_id,
    int64_t now_stream_id,
    int64_t limit) {
  static constexpr std::string_view kSql =
      "SELECT user_id, device_id, stream_id, opentracing_context"
      " FROM device_lists_outbound_pokes"
      " WHERE destination = ? AND ? < stream_id AND stream_id <= ?"
      " ORDER BY stream_id"
      " LIMIT ?";
  txn.execute(kSql, {destination, from_stream_id, now_stream_id, limit});

  std::vector<DeviceOutboundPokeRow> out;
  for (const auto& row : txn.fetchall()) {
    out.push_back(DeviceOutboundPokeRow{
        .user_id = sql_as_str(row[0]),
        .device_id = sql_as_str(row[1]),
        .stream_id = sql_as_int(row[2]),
        .opentracing_context = sql_as_opt_str(row[3]),
    });
  }
  return out;
}

std::vector<DeviceUpdateEdu> DeviceWorkerStore::get_device_update_edus_by_remote(
    const std::string& destination,
    int64_t from_stream_id,
    const std::map<std::pair<std::string, std::string>,
                   std::pair<int64_t, std::optional<std::string>>>& query_map) {
  std::map<std::string, std::map<std::string, std::optional<DeviceKeyLookupResult>>>
      devices;
  if (!query_map.empty()) {
    std::vector<std::pair<std::string, std::optional<std::string>>> query_list;
    query_list.reserve(query_map.size());
    for (const auto& [ud, _] : query_map) {
      query_list.emplace_back(ud.first, ud.second);
    }
    devices = dev_get_e2e_device_keys_and_signatures(
        query_list,
        /*include_all_devices=*/true,
        /*include_deleted_devices=*/true);
  }

  const bool allow_device_name =
      config_ != nullptr &&
      config_->federation.allow_device_name_lookup_over_federation;

  std::vector<DeviceUpdateEdu> results;
  for (const auto& [user_id, user_devices] : devices) {
    int64_t prev_id = get_last_device_update_for_remote_user(
        destination, user_id, from_stream_id);

    // Сортируем устройства пользователя в порядке возрастания stream_id.
    std::vector<std::string> device_ids;
    device_ids.reserve(user_devices.size());
    for (const auto& [dev_id, _] : user_devices) {
      device_ids.push_back(dev_id);
    }
    std::sort(device_ids.begin(),
              device_ids.end(),
              [&](const std::string& a, const std::string& b) {
                return query_map.at({user_id, a}).first <
                       query_map.at({user_id, b}).first;
              });

    for (const auto& device_id : device_ids) {
      const auto& device_opt = user_devices.at(device_id);
      const auto& [stream_id, opentracing_context] =
          query_map.at({user_id, device_id});

      pcp::Json result = pcp::Json::object();
      result["user_id"] = user_id;
      result["device_id"] = device_id;
      result["prev_id"] =
          (prev_id != 0) ? pcp::Json::array({prev_id}) : pcp::Json::array();
      result["stream_id"] = stream_id;

      if (opentracing_context.has_value() && *opentracing_context != "{}") {
        result["org.matrix.opentracing_context"] = *opentracing_context;
      }

      prev_id = stream_id;

      if (device_opt.has_value()) {
        if (device_opt->keys.has_value() && !device_opt->keys->is_null() &&
            !device_opt->keys->empty()) {
          result["keys"] = *device_opt->keys;
        }
        if (allow_device_name && device_opt->display_name.has_value() &&
            !device_opt->display_name->empty()) {
          result["device_display_name"] = *device_opt->display_name;
        }
      } else {
        result["deleted"] = true;
      }

      results.emplace_back(
          std::string(pcp::api::EduTypes::DEVICE_LIST_UPDATE), std::move(result));
    }
  }

  return results;
}

int64_t DeviceWorkerStore::get_last_device_update_for_remote_user(
    const std::string& destination,
    const std::string& user_id,
    int64_t from_stream_id) {
  return db_pool_->run_interaction(
      "get_last_device_update_for_remote_user", [&](LoggingTransaction& txn) {
        static constexpr std::string_view kSql =
            "SELECT coalesce(max(stream_id), 0) AS stream_id"
            " FROM device_lists_outbound_last_success"
            " WHERE destination = ? AND user_id = ? AND stream_id <= ?";
        txn.execute(kSql, {destination, user_id, from_stream_id});
        const auto row = txn.fetchone();
        return (row.has_value() && !row->empty()) ? sql_as_int((*row)[0]) : int64_t{0};
      });
}

void DeviceWorkerStore::mark_as_sent_devices_by_remote(
    const std::string& destination, int64_t stream_id) {
  db_pool_->run_interaction(
      "mark_as_sent_devices_by_remote", [&](LoggingTransaction& txn) {
        mark_as_sent_devices_by_remote_txn(txn, destination, stream_id);
      });
}

void DeviceWorkerStore::mark_as_sent_devices_by_remote_txn(
    LoggingTransaction& txn,
    const std::string& destination,
    int64_t stream_id) {
  std::vector<SqlRow> deleted_rows;
  if (txn.database_engine().supports_returning()) {
    txn.execute(
        "DELETE FROM device_lists_outbound_pokes"
        " WHERE destination = ? AND stream_id <= ?"
        " RETURNING user_id, stream_id",
        {destination, stream_id});
    deleted_rows = txn.fetchall();
  } else {
    txn.execute(
        "SELECT user_id, stream_id FROM device_lists_outbound_pokes"
        " WHERE destination = ? AND stream_id <= ?",
        {destination, stream_id});
    deleted_rows = txn.fetchall();
    txn.execute(
        "DELETE FROM device_lists_outbound_pokes"
        " WHERE destination = ? AND stream_id <= ?",
        {destination, stream_id});
  }

  std::map<std::string, int64_t> max_stream_id_by_user_id;
  for (const auto& row : deleted_rows) {
    const std::string user_id = sql_as_str(row[0]);
    const int64_t poke_stream_id = sql_as_int(row[1]);
    auto [it, inserted] =
        max_stream_id_by_user_id.emplace(user_id, poke_stream_id);
    if (!inserted) {
      it->second = std::max(it->second, poke_stream_id);
    }
  }

  if (max_stream_id_by_user_id.empty()) {
    return;
  }

  std::vector<SqlParams> key_values;
  std::vector<SqlParams> value_values;
  key_values.reserve(max_stream_id_by_user_id.size());
  value_values.reserve(max_stream_id_by_user_id.size());
  for (const auto& [user_id, user_stream_id] : max_stream_id_by_user_id) {
    key_values.push_back({destination, user_id});
    value_values.push_back({user_stream_id});
  }

  txn.simple_upsert_many_txn(
      "device_lists_outbound_last_success",
      {"destination", "user_id"},
      key_values,
      {"stream_id"},
      value_values);
}

// ============================================================================
// Поток кросс-подписей пользователей
// ============================================================================

int64_t DeviceWorkerStore::add_user_signature_change_to_streams(
    const std::string& from_user_id,
    const std::vector<std::string>& user_ids) {
  if (!is_device_list_writer_) {
    throw std::runtime_error("Can only be called on device list writers");
  }

  auto guard = device_list_id_gen_->get_next();
  const int64_t stream_id = guard.id();
  db_pool_->run_interaction(
      "add_user_sig_change_to_streams", [&](LoggingTransaction& txn) {
        add_user_signature_change_txn(txn, from_user_id, user_ids, stream_id);
      });
  return stream_id;
}

void DeviceWorkerStore::add_user_signature_change_txn(
    LoggingTransaction& txn,
    const std::string& from_user_id,
    const std::vector<std::string>& user_ids,
    int64_t stream_id) {
  txn.call_after([this, from_user_id, stream_id]() {
    user_signature_stream_cache_->entity_has_changed(from_user_id, stream_id);
  });

  pcp::Json user_ids_json = pcp::Json::array();
  for (const auto& uid : user_ids) {
    user_ids_json.push_back(uid);
  }

  txn.simple_insert_txn(
      "user_signature_stream",
      {
          {"stream_id", stream_id},
          {"from_user_id", from_user_id},
          {"user_ids", pcp::util::encode_json(user_ids_json)},
          {"instance_name", dev_instance_name_},
      });
}

// ============================================================================
// Кэш удалённых списков устройств
// ============================================================================

std::pair<std::set<std::string>,
          std::map<std::string, std::map<std::string, pcp::Json>>>
DeviceWorkerStore::get_user_devices_from_cache(
    const std::set<std::string>& user_ids,
    const std::vector<std::pair<std::string, std::string>>& user_and_device_ids) {
  auto trace_scope =
      pcp::logging::start_active_span("get_user_devices_from_cache");

  std::set<std::string> unique_user_ids = user_ids;
  for (const auto& [uid, _] : user_and_device_ids) {
    unique_user_ids.insert(uid);
  }

  const std::vector<std::string> unique_vec(
      unique_user_ids.begin(), unique_user_ids.end());
  const auto user_ids_in_cache = get_users_whose_devices_are_cached(unique_vec);

  std::set<std::string> user_ids_not_in_cache;
  for (const auto& uid : unique_user_ids) {
    if (user_ids_in_cache.find(uid) == user_ids_in_cache.end()) {
      user_ids_not_in_cache.insert(uid);
    }
  }

  std::map<std::string, std::map<std::string, pcp::Json>> results;
  for (const auto& user_id : user_ids) {
    if (user_ids_in_cache.find(user_id) != user_ids_in_cache.end()) {
      results[user_id] = get_cached_devices_for_user(user_id);
    }
  }

  for (const auto& [user_id, device_id] : user_and_device_ids) {
    if (user_ids_in_cache.find(user_id) != user_ids_in_cache.end() &&
        user_ids.find(user_id) == user_ids.end()) {
      results[user_id][device_id] = get_cached_user_device(user_id, device_id);
    }
  }

  if (pcp::logging::is_tracing_enabled()) {
    pcp::logging::set_tag("in_cache", static_cast<int64_t>(results.size()));
    pcp::logging::set_tag(
        "not_in_cache", static_cast<int64_t>(user_ids_not_in_cache.size()));
  }

  return {std::move(user_ids_not_in_cache), std::move(results)};
}

std::set<std::string> DeviceWorkerStore::get_users_whose_devices_are_cached(
    const std::vector<std::string>& user_ids) {
  const auto user_map = get_device_list_last_stream_id_for_remotes(user_ids);
  const auto users_needing_resync =
      get_user_ids_requiring_device_list_resync(user_ids);

  std::set<std::string> in_cache;
  for (const auto& [user_id, stream_id] : user_map) {
    if (stream_id.has_value() && !stream_id->empty() &&
        users_needing_resync.find(user_id) == users_needing_resync.end()) {
      in_cache.insert(user_id);
    }
  }
  return in_cache;
}

pcp::Json DeviceWorkerStore::get_cached_user_device(
    const std::string& user_id, const std::string& device_id) {
  const std::vector<std::string> cache_key{user_id, device_id};
  if (auto cached = get_cached_user_device_cache_.get(cache_key);
      cached.has_value()) {
    return *cached;
  }

  const auto content = db_pool_->simple_select_one_onecol(
      "device_lists_remote_cache",
      {{"user_id", user_id}, {"device_id", device_id}},
      "content",
      /*allow_none=*/false,
      "_get_cached_user_device");
  pcp::Json parsed = content.has_value() ? db_to_json(*content) : pcp::Json::object();
  get_cached_user_device_cache_.set(cache_key, parsed);
  return parsed;
}

std::map<std::string, pcp::Json> DeviceWorkerStore::get_cached_devices_for_user(
    const std::string& user_id) {
  if (auto cached = get_cached_devices_for_user_cache_.get(user_id);
      cached.has_value()) {
    return *cached;
  }

  const auto rows = db_pool_->simple_select_list(
      "device_lists_remote_cache",
      {{"user_id", user_id}},
      {"device_id", "content"},
      "get_cached_devices_for_user");

  std::map<std::string, pcp::Json> out;
  for (const auto& row : rows) {
    out.emplace(sql_as_str(row[0]), db_to_json(row[1]));
  }
  get_cached_devices_for_user_cache_.set(user_id, out);
  return out;
}

// ============================================================================
// Отслеживание изменений устройств и подписей в потоках
// ============================================================================

std::set<std::string> DeviceWorkerStore::get_all_devices_changed(
    const pcp::types::MultiWriterStreamToken& from_key,
    const pcp::types::MultiWriterStreamToken& to_key) {
  const auto result =
      device_list_stream_cache_->get_all_entities_changed(from_key.stream);
  if (result.hit()) {
    if (result.entities().empty()) {
      return {};
    }
    return get_users_whose_devices_changed(from_key, result.entities(), to_key);
  }

  const auto rows = db_pool_->execute(
      "get_all_devices_changed",
      "SELECT user_id, stream_id, instance_name"
      " FROM device_lists_stream"
      " WHERE ? < stream_id AND stream_id <= ?",
      {from_key.stream, to_key.get_max_stream_pos()});

  std::set<std::string> out;
  for (const auto& row : rows) {
    const std::string user_id = sql_as_str(row[0]);
    const int64_t stream_id = sql_as_int(row[1]);
    const auto instance_name = sql_as_opt_str(row[2]);
    if (pcp::types::MultiWriterStreamToken::is_stream_position_in_range(
            &from_key, &to_key, instance_name, stream_id)) {
      out.insert(user_id);
    }
  }
  return out;
}

std::set<std::string> DeviceWorkerStore::get_users_whose_devices_changed(
    const pcp::types::MultiWriterStreamToken& from_key,
    const std::vector<std::string>& user_ids,
    const std::optional<pcp::types::MultiWriterStreamToken>& to_key) {
  const auto changes = get_device_changes_for_users(from_key, user_ids, to_key);
  std::set<std::string> out;
  for (const auto& [user_id, _] : changes) {
    out.insert(user_id);
  }
  return out;
}

std::set<std::pair<std::string, std::string>>
DeviceWorkerStore::get_device_changes_for_users(
    const pcp::types::MultiWriterStreamToken& from_key,
    const std::vector<std::string>& user_ids,
    const std::optional<pcp::types::MultiWriterStreamToken>& to_key) {
  const auto user_ids_to_check =
      device_list_stream_cache_->get_entities_changed(user_ids, from_key.stream);
  if (user_ids_to_check.empty()) {
    return {};
  }

  const pcp::types::MultiWriterStreamToken effective_to_key =
      to_key.has_value() ? *to_key : get_device_stream_token();

  return db_pool_->run_interaction(
      "get_device_changes_for_users", [&](LoggingTransaction& txn) {
        std::set<std::pair<std::string, std::string>> changes;
        const std::vector<std::string> to_check_vec(
            user_ids_to_check.begin(), user_ids_to_check.end());

        for (const auto& chunk : pcp::util::batch_iter(to_check_vec, 100)) {
          auto [clause, clause_args] =
              txn.make_in_list_sql_clause("user_id", chunk);
          SqlParams params;
          params.reserve(2 + clause_args.size());
          params.emplace_back(from_key.stream);
          params.emplace_back(effective_to_key.get_max_stream_pos());
          params.insert(params.end(), clause_args.begin(), clause_args.end());

          txn.execute(
              "SELECT user_id, device_id, stream_id, instance_name"
              " FROM device_lists_stream"
              " WHERE ? < stream_id AND stream_id <= ? AND " +
                  clause,
              params);

          for (const auto& row : txn.fetchall()) {
            const std::string user_id = sql_as_str(row[0]);
            const std::string device_id = sql_as_str(row[1]);
            const int64_t stream_id = sql_as_int(row[2]);
            const auto instance_name = sql_as_opt_str(row[3]);
            if (pcp::types::MultiWriterStreamToken::is_stream_position_in_range(
                    &from_key, &effective_to_key, instance_name, stream_id)) {
              changes.emplace(user_id, device_id);
            }
          }
        }

        return changes;
      });
}

std::set<std::string> DeviceWorkerStore::get_users_whose_signatures_changed(
    const std::string& user_id,
    const pcp::types::MultiWriterStreamToken& from_key) {
  if (!user_signature_stream_cache_->has_entity_changed(
          user_id, from_key.stream)) {
    return {};
  }

  const auto rows = db_pool_->execute(
      "get_users_whose_signatures_changed",
      "SELECT user_ids, stream_id, instance_name"
      " FROM user_signature_stream"
      " WHERE from_user_id = ? AND stream_id > ?",
      {user_id, from_key.stream});

  std::set<std::string> out;
  for (const auto& row : rows) {
    const int64_t stream_id = sql_as_int(row[1]);
    const auto instance_name = sql_as_opt_str(row[2]);
    if (!pcp::types::MultiWriterStreamToken::is_stream_position_in_range(
            &from_key, nullptr, instance_name, stream_id)) {
      continue;
    }
    const auto parsed = db_to_json(row[0]);
    if (parsed.is_array()) {
      for (const auto& item : parsed) {
        if (item.is_string()) {
          out.insert(item.get<std::string>());
        }
      }
    }
  }
  return out;
}

std::tuple<std::vector<std::pair<int64_t, std::pair<std::string, bool>>>,
           int64_t,
           bool>
DeviceWorkerStore::get_all_device_list_changes_for_remotes(
    const std::string& instance_name,
    int64_t last_id,
    int64_t current_id,
    int64_t limit) {
  static_cast<void>(instance_name);
  if (last_id == current_id) {
    return {{}, current_id, false};
  }

  return db_pool_->run_interaction(
      "get_all_device_list_changes_for_remotes", [&](LoggingTransaction& txn) {
        static constexpr std::string_view kSql =
            "SELECT stream_id, user_id, hosts FROM ("
            "  SELECT stream_id, user_id, false AS hosts FROM device_lists_stream"
            "  UNION ALL"
            "  SELECT DISTINCT stream_id, user_id, true AS hosts"
            "  FROM device_lists_outbound_pokes"
            ") AS e"
            " WHERE ? < stream_id AND stream_id <= ?"
            " ORDER BY stream_id ASC"
            " LIMIT ?";
        txn.execute(kSql, {last_id, current_id, limit});

        std::vector<std::pair<int64_t, std::pair<std::string, bool>>> updates;
        for (const auto& row : txn.fetchall()) {
          updates.emplace_back(
              sql_as_int(row[0]),
              std::make_pair(sql_as_str(row[1]), sql_as_bool(row[2])));
        }

        bool limited = false;
        int64_t upto_token = current_id;
        if (static_cast<int64_t>(updates.size()) >= limit && !updates.empty()) {
          upto_token = updates.back().first;
          limited = true;
        }
        return std::make_tuple(std::move(updates), upto_token, limited);
      });
}

// ============================================================================
// Ресинхронизация и отписка удалённых кэшей
// ============================================================================

std::optional<std::string>
DeviceWorkerStore::get_device_list_last_stream_id_for_remote(
    const std::string& user_id) {
  if (auto cached =
          get_device_list_last_stream_id_for_remote_cache_.get(user_id);
      cached.has_value()) {
    return *cached;
  }

  const auto val = db_pool_->simple_select_one_onecol(
      "device_lists_remote_extremeties",
      {{"user_id", user_id}},
      "stream_id",
      /*allow_none=*/true,
      "get_device_list_last_stream_id_for_remote");

  std::optional<std::string> result;
  if (val.has_value()) {
    result = sql_as_opt_str(*val);
  }
  get_device_list_last_stream_id_for_remote_cache_.set(user_id, result);
  return result;
}

std::map<std::string, std::optional<std::string>>
DeviceWorkerStore::get_device_list_last_stream_id_for_remotes(
    const std::vector<std::string>& user_ids) {
  std::map<std::string, std::optional<std::string>> results;
  std::vector<std::string> missing;

  for (const auto& uid : user_ids) {
    if (results.find(uid) != results.end()) {
      continue;
    }
    if (auto cached =
            get_device_list_last_stream_id_for_remote_cache_.get(uid);
        cached.has_value()) {
      results.emplace(uid, *cached);
    } else {
      results.emplace(uid, std::nullopt);
      missing.push_back(uid);
    }
  }

  if (!missing.empty()) {
    const auto rows = db_pool_->simple_select_many_batch(
        "device_lists_remote_extremeties",
        "user_id",
        strings_to_sql_params(missing),
        {"user_id", "stream_id"},
        {},
        "get_device_list_last_stream_id_for_remotes");

    for (const auto& row : rows) {
      results[sql_as_str(row[0])] = sql_as_opt_str(row[1]);
    }
    for (const auto& uid : missing) {
      get_device_list_last_stream_id_for_remote_cache_.set(uid, results[uid]);
    }
  }

  return results;
}

std::set<std::string> DeviceWorkerStore::get_user_ids_requiring_device_list_resync(
    const std::optional<std::vector<std::string>>& user_ids) {
  std::vector<SqlRow> rows;
  if (user_ids.has_value() && !user_ids->empty()) {
    rows = db_pool_->simple_select_many_batch(
        "device_lists_remote_resync",
        "user_id",
        strings_to_sql_params(*user_ids),
        {"user_id"},
        {},
        "get_user_ids_requiring_device_list_resync_with_iterable");
  } else {
    rows = db_pool_->simple_select_list(
        "device_lists_remote_resync",
        {},
        {"user_id"},
        "get_user_ids_requiring_device_list_resync");
  }

  std::set<std::string> out;
  for (const auto& row : rows) {
    out.insert(sql_as_str(row[0]));
  }
  return out;
}

void DeviceWorkerStore::mark_remote_users_device_caches_as_stale(
    const std::vector<std::string>& user_ids) {
  if (user_ids.empty()) {
    return;
  }

  db_pool_->run_interaction(
      "mark_remote_users_device_caches_as_stale", [&](LoggingTransaction& txn) {
        for (const auto& user_id : user_ids) {
          txn.simple_upsert_txn(
              "device_lists_remote_resync",
              {{"user_id", user_id}},
              {},
              {{"added_ts", clock_->time_msec()}});
        }
      });
}

void DeviceWorkerStore::mark_remote_user_device_cache_as_valid(
    const std::string& user_id) {
  db_pool_->simple_delete(
      "device_lists_remote_resync",
      {{"user_id", user_id}},
      "mark_remote_user_device_cache_as_valid");
}

void DeviceWorkerStore::handle_potentially_left_users(
    const std::set<std::string>& user_ids) {
  if (user_ids.empty()) {
    return;
  }

  db_pool_->run_interaction(
      "_handle_potentially_left_users", [&](LoggingTransaction& txn) {
        handle_potentially_left_users_txn(txn, user_ids);
      });
}

void DeviceWorkerStore::handle_potentially_left_users_txn(
    LoggingTransaction& txn, const std::set<std::string>& user_ids) {
  if (user_ids.empty()) {
    return;
  }

  const auto joined_users =
      dev_get_users_server_still_shares_room_with_txn(txn, user_ids);
  for (const auto& user_id : user_ids) {
    if (joined_users.find(user_id) == joined_users.end()) {
      mark_remote_user_device_list_as_unsubscribed_txn(txn, user_id);
    }
  }
}

void DeviceWorkerStore::mark_remote_user_device_list_as_unsubscribed(
    const std::string& user_id) {
  db_pool_->run_interaction(
      "mark_remote_user_device_list_as_unsubscribed",
      [&](LoggingTransaction& txn) {
        mark_remote_user_device_list_as_unsubscribed_txn(txn, user_id);
      });
}

void DeviceWorkerStore::mark_remote_user_device_list_as_unsubscribed_txn(
    LoggingTransaction& txn, const std::string& user_id) {
  txn.simple_delete_txn("device_lists_remote_extremeties", {{"user_id", user_id}});
  dev_invalidate_cache_and_stream_txn(
      txn, "get_device_list_last_stream_id_for_remote", {user_id});
}

// ============================================================================
// Dehydrated devices (MSC3814)
// ============================================================================

std::optional<std::pair<std::string, pcp::Json>>
DeviceWorkerStore::get_dehydrated_device(const std::string& user_id) {
  const auto row = db_pool_->simple_select_one(
      "dehydrated_devices",
      {{"user_id", user_id}},
      {"device_id", "device_data"},
      /*allow_none=*/true,
      "get_dehydrated_device");
  if (!row.has_value()) {
    return std::nullopt;
  }
  return std::make_pair(sql_as_str((*row)[0]), db_to_json((*row)[1]));
}

std::optional<std::string> DeviceWorkerStore::store_dehydrated_device_txn(
    LoggingTransaction& txn,
    const std::string& user_id,
    const std::string& device_id,
    const std::string& device_data,
    int64_t time_now,
    const pcp::Json& keys) {
  if (keys.is_object()) {
    if (keys.contains("device_keys") && !keys["device_keys"].is_null() &&
        !keys["device_keys"].empty()) {
      dev_set_e2e_device_keys_txn(
          txn, user_id, device_id, time_now, keys["device_keys"]);
    }

    if (keys.contains("one_time_keys") && keys["one_time_keys"].is_object() &&
        !keys["one_time_keys"].empty()) {
      std::vector<std::tuple<std::string, std::string, std::string>> key_list;
      const auto& otks = keys["one_time_keys"];
      key_list.reserve(otks.size());
      for (auto it = otks.begin(); it != otks.end(); ++it) {
        const std::string& full_key_id = it.key();
        const auto pos = full_key_id.find(':');
        if (pos == std::string::npos) {
          throw std::invalid_argument(
              "Invalid one-time key ID (missing ':'): " + full_key_id);
        }
        std::string algorithm = full_key_id.substr(0, pos);
        std::string key_id = full_key_id.substr(pos + 1);
        key_list.emplace_back(
            std::move(algorithm),
            std::move(key_id),
            pcp::util::encode_canonical_json(it.value()));
      }
      dev_add_e2e_one_time_keys_txn(txn, user_id, device_id, time_now, key_list);
    }

    if (keys.contains("fallback_keys") && keys["fallback_keys"].is_object() &&
        !keys["fallback_keys"].empty()) {
      dev_set_e2e_fallback_keys_txn(txn, user_id, device_id, keys["fallback_keys"]);
    }
  }

  const auto old_dev_val = txn.simple_select_one_onecol_txn(
      "dehydrated_devices",
      {{"user_id", user_id}},
      "device_id",
      /*allow_none=*/true);
  const std::optional<std::string> old_device_id =
      old_dev_val.has_value() ? sql_as_opt_str(*old_dev_val) : std::nullopt;

  txn.simple_upsert_txn(
      "dehydrated_devices",
      {{"user_id", user_id}},
      {{"device_id", device_id}, {"device_data", device_data}});

  return old_device_id;
}

std::optional<std::string> DeviceWorkerStore::store_dehydrated_device(
    const std::string& user_id,
    const std::string& device_id,
    const pcp::Json& device_data,
    int64_t time_now,
    const pcp::Json& keys) {
  const std::string encoded_data = pcp::util::encode_json(device_data);
  return db_pool_->run_interaction(
      "store_dehydrated_device_txn", [&](LoggingTransaction& txn) {
        return store_dehydrated_device_txn(
            txn, user_id, device_id, encoded_data, time_now, keys);
      });
}

bool DeviceWorkerStore::remove_dehydrated_device(const std::string& user_id,
                                                 const std::string& device_id) {
  const int64_t count = db_pool_->simple_delete(
      "dehydrated_devices",
      {{"user_id", user_id}, {"device_id", device_id}},
      "remove_dehydrated_device");
  return count >= 1;
}

// ============================================================================
// Очистка, устаревшие устройства и изменения по комнатам
// ============================================================================

void DeviceWorkerStore::prune_old_outbound_device_pokes(int64_t prune_age) {
  pcp::metrics::run_as_background_process(
      "prune_old_outbound_device_pokes", server_name_, [this, prune_age]() {
        const int64_t yesterday = clock_->time_msec() - prune_age;

        db_pool_->run_interaction(
            "_prune_old_outbound_device_pokes",
            [yesterday](LoggingTransaction& txn) {
              static constexpr std::string_view kSelectSql =
                  "SELECT"
                  "  dlop1.destination,"
                  "  dlop1.user_id,"
                  "  MAX(dlop1.stream_id) AS stream_id,"
                  "  (SELECT MIN(dlop2.device_id) AS device_id"
                  "   FROM device_lists_outbound_pokes dlop2"
                  "   WHERE dlop2.destination = dlop1.destination"
                  "     AND dlop2.user_id = dlop1.user_id"
                  "     AND dlop2.stream_id = MAX(dlop1.stream_id))"
                  " FROM device_lists_outbound_pokes dlop1"
                  " GROUP BY destination, user_id"
                  " HAVING min(ts) < ? AND count(*) > 1";

              txn.execute(kSelectSql, {yesterday});
              const auto rows = txn.fetchall();
              if (rows.empty()) {
                return;
              }

              std::vector<std::string> pair_labels;
              pair_labels.reserve(rows.size());
              for (const auto& row : rows) {
                pair_labels.push_back(
                    "(" + sql_as_str(row[0]) + ", " + sql_as_str(row[1]) + ")");
              }
              devices_logger()->infof(
                  "Pruning old outbound device list updates for %zu users/destinations: %s",
                  rows.size(),
                  pcp::util::shortstr(pair_labels).c_str());

              static constexpr std::string_view kDeleteSql =
                  "DELETE FROM device_lists_outbound_pokes"
                  " WHERE destination = ? AND user_id = ? AND ("
                  "   stream_id < ? OR"
                  "   (stream_id = ? AND device_id != ?)"
                  " )";

              int64_t count = 0;
              std::vector<SqlParams> last_success_deletes;
              last_success_deletes.reserve(rows.size());
              for (const auto& row : rows) {
                const std::string destination = sql_as_str(row[0]);
                const std::string user_id = sql_as_str(row[1]);
                const int64_t stream_id = sql_as_int(row[2]);
                const std::string device_id = sql_as_str(row[3]);

                txn.execute(
                    kDeleteSql,
                    {destination, user_id, stream_id, stream_id, device_id});
                if (txn.rowcount() > 0) {
                  count += txn.rowcount();
                }
                last_success_deletes.push_back({destination, user_id});
              }

              txn.execute_batch(
                  "DELETE FROM device_lists_outbound_last_success"
                  " WHERE destination = ? AND user_id = ?",
                  last_success_deletes);

              devices_logger()->infof(
                  "Pruned %lld device list outbound pokes",
                  static_cast<long long>(count));
            });
      });
}

std::map<std::string, std::vector<std::string>>
DeviceWorkerStore::get_local_devices_not_accessed_since(int64_t since_ms) {
  const auto rows = db_pool_->run_interaction(
      "get_devices_not_accessed_since", [since_ms](LoggingTransaction& txn) {
        txn.execute(
            "SELECT user_id, device_id"
            " FROM devices WHERE last_seen < ? AND hidden = FALSE",
            {since_ms});
        return txn.fetchall();
      });

  std::map<std::string, std::vector<std::string>> devices;
  for (const auto& row : rows) {
    const std::string user_id = sql_as_str(row[0]);
    const std::string device_id = sql_as_str(row[1]);
    if (dev_is_mine_id(user_id)) {
      devices[user_id].push_back(device_id);
    }
  }
  return devices;
}

int64_t DeviceWorkerStore::get_max_pruned_device_lists_changes_in_room_txn(
    LoggingTransaction& txn) {
  const auto val = txn.simple_select_one_onecol_txn(
      "device_lists_changes_in_room_max_pruned_stream_id",
      {},
      "stream_id",
      /*allow_none=*/false);
  return val.has_value() ? sql_as_int(*val) : int64_t{0};
}

std::optional<std::set<std::string>>
DeviceWorkerStore::get_device_list_changes_in_rooms(
    const std::vector<std::string>& room_ids,
    const pcp::types::MultiWriterStreamToken& from_token,
    const pcp::types::MultiWriterStreamToken& to_token) {
  if (room_ids.empty()) {
    return std::set<std::string>{};
  }

  const auto changed_room_ids =
      device_list_room_stream_cache_->get_entities_changed(
          room_ids, from_token.stream);
  if (changed_room_ids.empty()) {
    return std::set<std::string>{};
  }

  return db_pool_->run_interaction(
      "get_device_list_changes_in_rooms",
      [&](LoggingTransaction& txn) -> std::optional<std::set<std::string>> {
        const int64_t max_pruned_stream_id =
            get_max_pruned_device_lists_changes_in_room_txn(txn);
        if (max_pruned_stream_id > from_token.stream) {
          return std::nullopt;
        }

        std::set<std::string> changes;
        const std::vector<std::string> changed_vec(
            changed_room_ids.begin(), changed_room_ids.end());

        for (const auto& chunk : pcp::util::batch_iter(changed_vec, 1000)) {
          auto [clause, args] = txn.make_in_list_sql_clause("room_id", chunk);
          args.emplace_back(from_token.stream);
          args.emplace_back(to_token.get_max_stream_pos());

          txn.execute(
              "SELECT user_id, stream_id, instance_name"
              " FROM device_lists_changes_in_room"
              " WHERE " +
                  clause + " AND stream_id > ? AND stream_id <= ?",
              args);

          for (const auto& row : txn.fetchall()) {
            const std::string user_id = sql_as_str(row[0]);
            const int64_t stream_id = sql_as_int(row[1]);
            const auto instance_name = sql_as_opt_str(row[2]);
            if (pcp::types::MultiWriterStreamToken::is_stream_position_in_range(
                    &from_token, &to_token, instance_name, stream_id)) {
              changes.insert(user_id);
            }
          }
        }
        return changes;
      });
}

std::set<std::string> DeviceWorkerStore::get_all_device_list_changes(
    int64_t from_id, int64_t to_id) {
  auto room_ids = db_pool_->run_interaction(
      "get_all_device_list_changes",
      [&](LoggingTransaction& txn) -> std::optional<std::set<std::string>> {
        const int64_t max_pruned_stream_id =
            get_max_pruned_device_lists_changes_in_room_txn(txn);
        if (max_pruned_stream_id > from_id) {
          devices_logger()->warningf(
              "Given stream ID is too old %lld < %lld",
              static_cast<long long>(from_id),
              static_cast<long long>(max_pruned_stream_id));
          return std::nullopt;
        }

        txn.execute(
            "SELECT DISTINCT room_id FROM device_lists_changes_in_room"
            " WHERE stream_id > ? AND stream_id <= ?",
            {from_id, to_id});
        std::set<std::string> out;
        for (const auto& row : txn.fetchall()) {
          out.insert(sql_as_str(row[0]));
        }
        return out;
      });

  if (!room_ids.has_value()) {
    throw std::runtime_error(
        "Given stream ID is too old " + std::to_string(from_id));
  }
  return std::move(*room_ids);
}

std::optional<std::vector<std::pair<std::string, std::string>>>
DeviceWorkerStore::get_device_list_changes_in_room(
    const std::string& room_id, int64_t min_stream_id) {
  return db_pool_->run_interaction(
      "get_device_list_changes_in_room",
      [&](LoggingTransaction& txn)
          -> std::optional<std::vector<std::pair<std::string, std::string>>> {
        const int64_t max_pruned_stream_id =
            get_max_pruned_device_lists_changes_in_room_txn(txn);
        if (max_pruned_stream_id > min_stream_id) {
          return std::nullopt;
        }

        txn.execute(
            "SELECT DISTINCT user_id, device_id"
            " FROM device_lists_changes_in_room"
            " WHERE room_id = ? AND stream_id > ?",
            {room_id, min_stream_id});

        std::vector<std::pair<std::string, std::string>> out;
        for (const auto& row : txn.fetchall()) {
          out.emplace_back(sql_as_str(row[0]), sql_as_str(row[1]));
        }
        return out;
      });
}

std::vector<std::string> DeviceWorkerStore::get_destinations_for_device(
    int64_t stream_id) {
  const auto vals = db_pool_->simple_select_onecol(
      "device_lists_outbound_pokes",
      {{"stream_id", stream_id}},
      "destination",
      "get_destinations_for_device");
  std::vector<std::string> out;
  out.reserve(vals.size());
  for (const auto& v : vals) {
    out.push_back(sql_as_str(v));
  }
  return out;
}

// ============================================================================
// Обновление кэша удалённых устройств
// ============================================================================

void DeviceWorkerStore::update_remote_device_list_cache_entry(
    const std::string& user_id,
    const std::string& device_id,
    const pcp::Json& content,
    const std::string& stream_id) {
  db_pool_->run_interaction(
      "update_remote_device_list_cache_entry", [&](LoggingTransaction& txn) {
        update_remote_device_list_cache_entry_txn(
            txn, user_id, device_id, content, stream_id);
      });
}

void DeviceWorkerStore::update_remote_device_list_cache_entry_txn(
    LoggingTransaction& txn,
    const std::string& user_id,
    const std::string& device_id,
    const pcp::Json& content,
    const std::string& stream_id) {
  const bool deleted =
      content.is_object() && content.contains("deleted") &&
      ((content["deleted"].is_boolean() && content["deleted"].get<bool>()) ||
       (content["deleted"].is_number_integer() &&
        content["deleted"].get<int64_t>() != 0));

  if (deleted) {
    txn.simple_delete_txn(
        "device_lists_remote_cache",
        {{"user_id", user_id}, {"device_id", device_id}});
  } else {
    txn.simple_upsert_txn(
        "device_lists_remote_cache",
        {{"user_id", user_id}, {"device_id", device_id}},
        {{"content", pcp::util::encode_json(content)}});
  }

  txn.call_after([this, user_id, device_id]() {
    get_cached_user_device_cache_.invalidate({user_id, device_id});
    get_cached_devices_for_user_cache_.invalidate(user_id);
    get_device_list_last_stream_id_for_remote_cache_.invalidate(user_id);
  });

  txn.simple_upsert_txn(
      "device_lists_remote_extremeties",
      {{"user_id", user_id}},
      {{"stream_id", stream_id}});
}

void DeviceWorkerStore::update_remote_device_list_cache(
    const std::string& user_id,
    const std::vector<pcp::Json>& devices,
    int64_t stream_id) {
  db_pool_->run_interaction(
      "update_remote_device_list_cache", [&](LoggingTransaction& txn) {
        update_remote_device_list_cache_txn(txn, user_id, devices, stream_id);
      });
}

void DeviceWorkerStore::update_remote_device_list_cache_txn(
    LoggingTransaction& txn,
    const std::string& user_id,
    const std::vector<pcp::Json>& devices,
    int64_t stream_id) {
  txn.simple_delete_txn("device_lists_remote_cache", {{"user_id", user_id}});

  if (!devices.empty()) {
    std::vector<SqlParams> rows;
    rows.reserve(devices.size());
    for (const auto& content : devices) {
      rows.push_back({
          user_id,
          content.at("device_id").get<std::string>(),
          pcp::util::encode_json(content),
      });
    }
    txn.simple_insert_many_txn(
        "device_lists_remote_cache",
        {"user_id", "device_id", "content"},
        rows);
  }

  txn.call_after([this, user_id]() {
    get_cached_devices_for_user_cache_.invalidate(user_id);
    get_cached_user_device_cache_.invalidate({user_id});
    get_device_list_last_stream_id_for_remote_cache_.invalidate(user_id);
  });

  // Столбец `stream_id` в `device_lists_remote_extremeties` имеет тип TEXT.
  txn.simple_upsert_txn(
      "device_lists_remote_extremeties",
      {{"user_id", user_id}},
      {{"stream_id", std::to_string(stream_id)}});
}

// ============================================================================
// Запись изменений в потоки и конвертация комнатных pokes
// ============================================================================

std::optional<int64_t> DeviceWorkerStore::add_device_change_to_streams(
    const std::string& user_id,
    const std::vector<std::string>& device_ids,
    const std::vector<std::string>& room_ids) {
  if (!is_device_list_writer_) {
    throw std::runtime_error("Can only be called on device list writers");
  }
  if (device_ids.empty()) {
    return std::nullopt;
  }

  const auto raw_ctx = pcp::logging::get_active_span_text_map();
  std::map<std::string, std::string> context(raw_ctx.begin(), raw_ctx.end());

  std::optional<int64_t> last_stream_id;
  for (const auto& batch_device_ids : pcp::util::batch_iter(device_ids, 1000)) {
    last_stream_id = db_pool_->run_interaction(
        "add_device_change_to_stream", [&](LoggingTransaction& txn) {
          const auto stream_ids = device_list_id_gen_->get_next_mult_txn(
              txn, batch_device_ids.size());

          add_device_change_to_stream_txn(
              txn, user_id, batch_device_ids, stream_ids);
          add_device_outbound_room_poke_txn(
              txn, user_id, batch_device_ids, room_ids, stream_ids, context);

          return stream_ids.back();
        });
  }
  return last_stream_id;
}

void DeviceWorkerStore::add_device_change_to_stream_txn(
    LoggingTransaction& txn,
    const std::string& user_id,
    const std::vector<std::string>& device_ids,
    const std::vector<int64_t>& stream_ids) {
  if (device_ids.empty() || stream_ids.empty()) {
    return;
  }

  const int64_t max_stream_id = stream_ids.back();
  const int64_t min_stream_id = stream_ids.front();

  txn.call_after([this, user_id, max_stream_id]() {
    device_list_stream_cache_->entity_has_changed(user_id, max_stream_id);
    attempt_to_invalidate_cache(
        "_get_e2e_device_keys_for_federation_query_inner", std::vector<SqlValue>{user_id});
  });

  // Удаляем устаревшие записи того же (user_id, device_id), оставляя только последнее изменение.
  auto [device_ids_clause, device_ids_args] =
      txn.make_in_list_sql_clause("device_id", device_ids);
  SqlParams cleanup_params;
  cleanup_params.reserve(2 + device_ids_args.size());
  cleanup_params.emplace_back(user_id);
  cleanup_params.emplace_back(min_stream_id);
  cleanup_params.insert(
      cleanup_params.end(), device_ids_args.begin(), device_ids_args.end());

  txn.execute(
      "DELETE FROM device_lists_stream"
      " WHERE user_id = ? AND stream_id < ? AND " +
          device_ids_clause,
      cleanup_params);

  const std::size_t count = std::min(stream_ids.size(), device_ids.size());
  std::vector<SqlParams> values;
  values.reserve(count);
  for (std::size_t i = 0; i < count; ++i) {
    values.push_back({dev_instance_name_, stream_ids[i], user_id, device_ids[i]});
  }

  txn.simple_insert_many_txn(
      "device_lists_stream",
      {"instance_name", "stream_id", "user_id", "device_id"},
      values);
}

void DeviceWorkerStore::add_device_outbound_poke_to_stream_txn(
    LoggingTransaction& txn,
    const std::string& user_id,
    const std::string& device_id,
    const std::vector<std::string>& hosts,
    int64_t stream_id,
    const std::optional<std::map<std::string, std::string>>& context) {
  if (hosts.empty()) {
    return;
  }

  if (device_list_federation_stream_cache_) {
    txn.call_after([this, hosts, stream_id]() {
      for (const auto& host : hosts) {
        device_list_federation_stream_cache_->entity_has_changed(host, stream_id);
      }
    });
  }

  const int64_t now = clock_->time_msec();
  const std::string encoded_context =
      context.has_value()
          ? pcp::util::encode_json(string_map_to_json(*context))
          : std::string("{}");
  const bool mark_sent = !dev_is_mine_id(user_id);

  std::vector<SqlParams> values;
  values.reserve(hosts.size());
  for (const auto& destination : hosts) {
    const std::string ctx_for_dest =
        pcp::logging::whitelisted_homeserver(destination) ? encoded_context
                                                          : std::string("{}");
    values.push_back({
        destination,
        dev_instance_name_,
        stream_id,
        user_id,
        device_id,
        mark_sent,
        now,
        ctx_for_dest,
    });
  }

  txn.simple_insert_many_txn(
      "device_lists_outbound_pokes",
      {
          "destination",
          "instance_name",
          "stream_id",
          "user_id",
          "device_id",
          "sent",
          "ts",
          "opentracing_context",
      },
      values);

  if (issue_8631_logger()->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
    issue_8631_logger()->debugf(
        "Recorded outbound pokes for %s:%s with device stream id %lld (%zu hosts)",
        user_id.c_str(),
        device_id.c_str(),
        static_cast<long long>(stream_id),
        hosts.size());
  }
}

void DeviceWorkerStore::mark_redundant_device_lists_pokes(
    const std::string& user_id,
    const std::string& device_id,
    const std::string& room_id,
    int64_t converted_upto_stream_id) {
  // Выполняем оптимизацию только если индекс BG_UPDATE_ADD_UNCONVERTED_IDX уже создан.
  if (dev_updates_ != nullptr &&
      !dev_updates_->has_completed_background_update(BG_UPDATE_ADD_UNCONVERTED_IDX)) {
    return;
  }

  db_pool_->run_interaction(
      "mark_redundant_device_lists_pokes", [&](LoggingTransaction& txn) {
        txn.execute(
            "UPDATE device_lists_changes_in_room"
            " SET converted_to_destinations = true"
            " WHERE stream_id > ? AND user_id = ? AND device_id = ?"
            "   AND room_id = ? AND NOT converted_to_destinations",
            {converted_upto_stream_id, user_id, device_id, room_id});
      });
}

void DeviceWorkerStore::add_device_outbound_room_poke_txn(
    LoggingTransaction& txn,
    const std::string& user_id,
    const std::vector<std::string>& device_ids,
    const std::vector<std::string>& room_ids,
    const std::vector<int64_t>& stream_ids,
    const std::map<std::string, std::string>& context) {
  if (room_ids.empty() || device_ids.empty() || stream_ids.empty()) {
    return;
  }

  const std::string encoded_context =
      pcp::util::encode_json(string_map_to_json(context));
  const int64_t now = clock_->time_msec();
  // Исходящие pokes нужно вычислять только для локальных пользователей.
  const bool already_converted = !dev_is_mine_id(user_id);

  const std::size_t dev_count = std::min(device_ids.size(), stream_ids.size());
  std::vector<SqlParams> values;
  values.reserve(room_ids.size() * dev_count);
  for (const auto& room_id : room_ids) {
    for (std::size_t i = 0; i < dev_count; ++i) {
      values.push_back({
          user_id,
          device_ids[i],
          room_id,
          stream_ids[i],
          dev_instance_name_,
          already_converted,
          encoded_context,
          now,
      });
    }
  }

  txn.simple_insert_many_txn(
      "device_lists_changes_in_room",
      {
          "user_id",
          "device_id",
          "room_id",
          "stream_id",
          "instance_name",
          "converted_to_destinations",
          "opentracing_context",
          "inserted_ts",
      },
      values);

  const int64_t max_stream_id =
      *std::max_element(stream_ids.begin(), stream_ids.end());
  txn.call_after([this, room_ids, max_stream_id]() {
    device_lists_in_rooms_have_changed(room_ids, max_stream_id);
  });
}

std::vector<OutboundRoomPoke>
DeviceWorkerStore::get_unconverted_outbound_room_pokes(
    int64_t start_stream_id, const std::string& start_room_id, int64_t limit) {
  return db_pool_->run_interaction(
      "get_uncoverted_outbound_room_pokes", [&](LoggingTransaction& txn) {
        static constexpr std::string_view kSql =
            "SELECT user_id, device_id, room_id, stream_id, opentracing_context"
            " FROM device_lists_changes_in_room"
            " WHERE (stream_id, room_id) > (?, ?)"
            "   AND stream_id <= ?"
            "   AND NOT converted_to_destinations"
            " ORDER BY stream_id ASC, room_id ASC"
            " LIMIT ?";

        txn.execute(
            kSql,
            {
                start_stream_id,
                start_room_id,
                device_list_id_gen_->get_current_token(),
                limit,
            });

        std::vector<OutboundRoomPoke> out;
        for (const auto& row : txn.fetchall()) {
          std::optional<std::map<std::string, std::string>> ctx;
          if (!sql_is_null(row[4])) {
            ctx = json_to_string_map(db_to_json(row[4]));
          }
          out.push_back(OutboundRoomPoke{
              .user_id = sql_as_str(row[0]),
              .device_id = sql_as_str(row[1]),
              .room_id = sql_as_str(row[2]),
              .stream_id = sql_as_int(row[3]),
              .opentracing_context = std::move(ctx),
          });
        }
        return out;
      });
}

void DeviceWorkerStore::add_device_list_outbound_pokes(
    const std::string& user_id,
    const std::string& device_id,
    const std::string& room_id,
    const std::vector<std::string>& hosts,
    const std::optional<std::map<std::string, std::string>>& context) {
  static_cast<void>(room_id);
  if (!is_device_list_writer_) {
    throw std::runtime_error("Can only be called on device list writers");
  }
  if (hosts.empty()) {
    return;
  }

  auto guard = device_list_id_gen_->get_next();
  const int64_t stream_id = guard.id();
  db_pool_->run_interaction(
      "add_device_list_outbound_pokes", [&](LoggingTransaction& txn) {
        add_device_outbound_poke_to_stream_txn(
            txn, user_id, device_id, hosts, stream_id, context);
      });
}

void DeviceWorkerStore::add_remote_device_list_to_pending(
    const std::string& user_id, const std::string& device_id) {
  if (!is_device_list_writer_) {
    throw std::runtime_error("Can only be called on device list writers");
  }

  auto guard = device_list_id_gen_->get_next();
  const int64_t stream_id = guard.id();
  db_pool_->simple_upsert(
      "device_lists_remote_pending",
      {{"user_id", user_id}, {"device_id", device_id}},
      {{"stream_id", stream_id}, {"instance_name", dev_instance_name_}},
      {},
      "",
      "add_remote_device_list_to_pending");
}

std::vector<std::pair<std::string, std::string>>
DeviceWorkerStore::get_pending_remote_device_list_updates_for_room(
    const std::string& room_id) {
  const auto min_val = db_pool_->simple_select_one_onecol(
      "partial_state_rooms",
      {{"room_id", room_id}},
      "device_lists_stream_id",
      /*allow_none=*/false,
      "get_pending_remote_device_list_updates_for_room_device");
  const int64_t min_device_stream_id = min_val.has_value() ? sql_as_int(*min_val) : 0;

  return db_pool_->run_interaction(
      "get_pending_remote_device_list_updates_for_room",
      [&](LoggingTransaction& txn) {
        static constexpr std::string_view kSql =
            "SELECT user_id, device_id FROM device_lists_remote_pending AS d"
            " INNER JOIN current_state_events AS c ON"
            "   type = 'm.room.member'"
            "   AND state_key = user_id"
            "   AND membership = 'join'"
            " WHERE room_id = ? AND stream_id > ?";
        txn.execute(kSql, {room_id, min_device_stream_id});
        std::vector<std::pair<std::string, std::string>> out;
        for (const auto& row : txn.fetchall()) {
          out.emplace_back(sql_as_str(row[0]), sql_as_str(row[1]));
        }
        return out;
      });
}

std::pair<int64_t, std::string>
DeviceWorkerStore::get_device_change_last_converted_pos() {
  return db_pool_->run_interaction(
      "get_device_change_last_converted_pos",
      [this](LoggingTransaction& txn) {
        return get_device_change_last_converted_pos_txn(txn);
      },
      /*db_autocommit=*/true);
}

std::pair<int64_t, std::string>
DeviceWorkerStore::get_device_change_last_converted_pos_txn(
    LoggingTransaction& txn) {
  const auto rows = txn.simple_select_list_txn(
      "device_lists_changes_converted_stream_position",
      {},
      {"stream_id", "room_id"});
  if (rows.empty()) {
    return {0, ""};
  }
  std::pair<int64_t, std::string> best{
      sql_as_int(rows[0][0]), sql_as_str(rows[0][1])};
  for (std::size_t i = 1; i < rows.size(); ++i) {
    std::pair<int64_t, std::string> cur{
        sql_as_int(rows[i][0]), sql_as_str(rows[i][1])};
    if (cur < best) {
      best = std::move(cur);
    }
  }
  return best;
}

std::pair<std::optional<int64_t>, int64_t>
DeviceWorkerStore::get_device_list_conversion_lag() {
  return db_pool_->run_interaction(
      "get_device_list_conversion_lag",
      [this](LoggingTransaction& txn)
          -> std::pair<std::optional<int64_t>, int64_t> {
        const auto [stream_id, room_id] =
            get_device_change_last_converted_pos_txn(txn);

        txn.execute(
            "SELECT inserted_ts FROM device_lists_changes_in_room"
            " WHERE (stream_id, room_id) > (?, ?)"
            "   AND NOT converted_to_destinations"
            " ORDER BY stream_id ASC"
            " LIMIT 1",
            {stream_id, room_id});

        const auto row = txn.fetchone();
        if (!row.has_value()) {
          return {std::nullopt, stream_id};
        }
        return {sql_as_opt_int((*row)[0]), stream_id};
      });
}

void DeviceWorkerStore::set_device_change_last_converted_pos(
    int64_t stream_id, const std::string& room_id) {
  db_pool_->simple_update_one(
      "device_lists_changes_converted_stream_position",
      {},
      {
          {"stream_id", stream_id},
          {"instance_name", dev_instance_name_},
          {"room_id", room_id},
      },
      "set_device_change_last_converted_pos");
}

void DeviceWorkerStore::prune_device_lists_changes_in_room() {
  pcp::metrics::run_as_background_process(
      "prune_device_lists_changes_in_room", server_name_, [this]() {
        if (dev_updates_ != nullptr &&
            !dev_updates_->has_completed_background_update(
                BG_UPDATE_ADD_INSERTED_TS_INDEX)) {
          return;
        }

        const int64_t prune_before_ts =
            clock_->time_msec() - PRUNE_DEVICE_LISTS_CHANGES_IN_ROOM_AGE_MS;

        auto prune_before_stream_id_opt = db_pool_->run_interaction(
            "prune_device_lists_changes_in_room_get_stream_id",
            [prune_before_ts](LoggingTransaction& txn) -> std::optional<int64_t> {
              txn.execute(
                  "SELECT stream_id FROM device_lists_changes_in_room"
                  " WHERE inserted_ts <= ? AND inserted_ts IS NOT NULL"
                  " ORDER BY inserted_ts DESC"
                  " LIMIT 1",
                  {prune_before_ts});
              const auto row = txn.fetchone();
              if (!row.has_value() || sql_is_null((*row)[0])) {
                return std::nullopt;
              }
              return sql_as_int((*row)[0]);
            });

        if (!prune_before_stream_id_opt.has_value()) {
          return;
        }

        int64_t prune_before_stream_id = *prune_before_stream_id_opt;

        // Сохраняем последнюю строку в таблице, чтобы сохранялся MAX(stream_id).
        const auto max_val = db_pool_->simple_select_one_onecol(
            "device_lists_changes_in_room",
            {},
            "MAX(stream_id)",
            /*allow_none=*/true,
            "prune_device_lists_changes_in_room_get_max_stream_id");
        if (!max_val.has_value() || sql_is_null(*max_val)) {
          return;
        }
        const int64_t max_stream_id = sql_as_int(*max_val);
        if (prune_before_stream_id >= max_stream_id) {
          prune_before_stream_id = max_stream_id - 1;
        }

        devices_logger()->debugf(
            "Pruning device_lists_changes_in_room before stream ID %lld (timestamp %lld)",
            static_cast<long long>(prune_before_stream_id),
            static_cast<long long>(prune_before_ts));

        int64_t min_stream_id = 0;
        int64_t progress_num_rows_deleted = 0;

        while (true) {
          auto [batch_deleted, next_min_stream_id] = db_pool_->run_interaction(
              "prune_device_lists_changes_in_room",
              [&](LoggingTransaction& txn) -> std::pair<int64_t, int64_t> {
                int64_t num_deleted = 0;
                int64_t updated_min = min_stream_id;

                if (txn.database_engine().supports_returning()) {
                  txn.execute(
                      "DELETE FROM device_lists_changes_in_room"
                      " WHERE stream_id IN ("
                      "   SELECT stream_id FROM device_lists_changes_in_room"
                      "   WHERE ? < stream_id AND stream_id <= ?"
                      "   ORDER BY stream_id ASC"
                      "   LIMIT ?"
                      " )"
                      " RETURNING stream_id",
                      {min_stream_id,
                       prune_before_stream_id,
                       PRUNE_DEVICE_LISTS_BATCH_SIZE});
                  for (const auto& row : txn.fetchall()) {
                    ++num_deleted;
                    updated_min = std::max(updated_min, sql_as_int(row[0]));
                  }
                } else {
                  txn.execute(
                      "SELECT stream_id FROM device_lists_changes_in_room"
                      " WHERE ? < stream_id AND stream_id <= ?"
                      " ORDER BY stream_id ASC"
                      " LIMIT ?",
                      {min_stream_id,
                       prune_before_stream_id,
                       PRUNE_DEVICE_LISTS_BATCH_SIZE});
                  const auto selected = txn.fetchall();
                  if (!selected.empty()) {
                    SqlParams ids;
                    ids.reserve(selected.size());
                    for (const auto& row : selected) {
                      const int64_t sid = sql_as_int(row[0]);
                      ids.emplace_back(sid);
                      updated_min = std::max(updated_min, sid);
                    }
                    auto [clause, del_args] =
                        txn.make_in_list_sql_clause("stream_id", ids);
                    txn.execute(
                        "DELETE FROM device_lists_changes_in_room WHERE " + clause,
                        del_args);
                    num_deleted = static_cast<int64_t>(selected.size());
                  }
                }

                if (num_deleted > 0) {
                  txn.simple_update_one_txn(
                      "device_lists_changes_in_room_max_pruned_stream_id",
                      {},
                      {{"stream_id", updated_min}});
                }

                return {num_deleted, updated_min};
              });

          min_stream_id = next_min_stream_id;
          const bool finished = batch_deleted < PRUNE_DEVICE_LISTS_BATCH_SIZE;
          progress_num_rows_deleted += batch_deleted;

          if (finished || progress_num_rows_deleted > 10000) {
            devices_logger()->infof(
                "Pruned %lld rows from device_lists_changes_in_room",
                static_cast<long long>(progress_num_rows_deleted));
            progress_num_rows_deleted = 0;
          }

          if (finished) {
            break;
          }

          clock_->sleep(0.1);
        }
      });
}

// ============================================================================
// Виртуальные хелперы взаимодействия с таблицами E2EE и членства комнат
// ============================================================================

std::set<std::string>
DeviceWorkerStore::dev_get_users_server_still_shares_room_with_txn(
    LoggingTransaction& txn, const std::set<std::string>& user_ids) {
  if (user_ids.empty()) {
    return {};
  }

  const std::vector<std::string> ids_vec(user_ids.begin(), user_ids.end());
  auto [clause, args] = txn.make_in_list_sql_clause("state_key", ids_vec);
  txn.execute(
      "SELECT state_key FROM current_state_events"
      " WHERE type = 'm.room.member'"
      "   AND membership = 'join'"
      "   AND " +
          clause + " GROUP BY state_key",
      args);

  std::set<std::string> out;
  for (const auto& row : txn.fetchall()) {
    out.insert(sql_as_str(row[0]));
  }
  return out;
}

std::optional<pcp::Json> DeviceWorkerStore::dev_get_e2e_cross_signing_key(
    const std::string& user_id,
    const std::string& key_type,
    const std::optional<std::string>& from_user_id) {
  return db_pool_->run_interaction(
      "get_e2e_cross_signing_key",
      [&](LoggingTransaction& txn) -> std::optional<pcp::Json> {
        if (txn.database_engine().is_postgres()) {
          txn.execute(
              "SELECT DISTINCT ON (user_id, keytype) keydata, stream_id"
              " FROM e2e_cross_signing_keys"
              " WHERE user_id = ? AND keytype = ?"
              " ORDER BY user_id, keytype, stream_id DESC",
              {user_id, key_type});
        } else {
          txn.execute(
              "SELECT keydata, MAX(stream_id)"
              " FROM e2e_cross_signing_keys"
              " WHERE user_id = ? AND keytype = ?"
              " GROUP BY user_id, keytype",
              {user_id, key_type});
        }

        const auto row = txn.fetchone();
        if (!row.has_value() || sql_is_null((*row)[0])) {
          return std::nullopt;
        }
        pcp::Json key_data = db_to_json((*row)[0]);

        if (from_user_id.has_value() && !from_user_id->empty() &&
            key_data.is_object() && key_data.contains("keys") &&
            key_data["keys"].is_object()) {
          std::string target_device_id;
          for (auto it = key_data["keys"].begin(); it != key_data["keys"].end();
               ++it) {
            if (it.value().is_string()) {
              target_device_id = it.value().get<std::string>();
            }
          }
          if (!target_device_id.empty()) {
            txn.execute(
                "SELECT key_id, signature FROM e2e_cross_signing_signatures"
                " WHERE user_id = ? AND target_user_id = ? AND target_device_id = ?",
                {*from_user_id, user_id, target_device_id});
            for (const auto& sig_row : txn.fetchall()) {
              key_data["signatures"][*from_user_id][sql_as_str(sig_row[0])] =
                  sql_as_str(sig_row[1]);
            }
          }
        }

        return key_data;
      });
}

std::map<std::string, std::map<std::string, std::optional<DeviceKeyLookupResult>>>
DeviceWorkerStore::dev_get_e2e_device_keys_and_signatures(
    const std::vector<std::pair<std::string, std::optional<std::string>>>& query_list,
    bool include_all_devices,
    bool include_deleted_devices) {
  if (!include_all_devices) {
    include_deleted_devices = false;
  }

  std::set<std::pair<std::string, std::string>> deleted_devices;
  std::vector<std::string> user_list;
  std::vector<std::pair<std::string, std::string>> user_device_list;

  for (const auto& [uid, dev_opt] : query_list) {
    if (!dev_opt.has_value()) {
      user_list.push_back(uid);
    } else {
      user_device_list.emplace_back(uid, *dev_opt);
      if (include_deleted_devices) {
        deleted_devices.emplace(uid, *dev_opt);
      }
    }
  }

  std::vector<std::pair<std::string, SqlParams>> queries;
  if (!user_list.empty()) {
    queries.push_back(
        make_in_list_sql_clause(database_engine(), "user_id", user_list));
  }
  for (const auto& batch : pcp::util::batch_iter(user_device_list, 1024)) {
    std::vector<SqlRow> tuples;
    tuples.reserve(batch.size());
    for (const auto& [uid, dev_id] : batch) {
      tuples.push_back({uid, dev_id});
    }
    queries.push_back(make_tuple_in_list_sql_clause(
        database_engine(), {"user_id", "device_id"}, tuples));
  }

  std::map<std::string, std::map<std::string, std::optional<DeviceKeyLookupResult>>>
      result;

  for (const auto& [clause, params] : queries) {
    db_pool_->run_interaction(
        "_get_e2e_device_keys", [&](LoggingTransaction& txn) {
          std::string sql;
          if (include_all_devices) {
            sql =
                "SELECT user_id, device_id, d.display_name, k.key_json"
                " FROM devices d"
                " LEFT JOIN e2e_device_keys_json k USING (user_id, device_id)"
                " WHERE " +
                clause + " AND NOT d.hidden";
          } else {
            sql =
                "SELECT user_id, device_id, d.display_name, k.key_json"
                " FROM e2e_device_keys_json k"
                " INNER JOIN devices d USING (user_id, device_id)"
                " WHERE " +
                clause + " AND NOT d.hidden";
          }

          txn.execute(sql, params);
          for (const auto& row : txn.fetchall()) {
            const std::string uid = sql_as_str(row[0]);
            const std::string dev_id = sql_as_str(row[1]);
            const auto display_name = sql_as_opt_str(row[2]);
            std::optional<pcp::Json> key_json;
            if (!sql_is_null(row[3])) {
              key_json = db_to_json(row[3]);
            }
            if (include_deleted_devices) {
              deleted_devices.erase({uid, dev_id});
            }
            result[uid][dev_id] = DeviceKeyLookupResult{
                .display_name = display_name,
                .keys = std::move(key_json),
            };
          }
        });
  }

  if (include_deleted_devices) {
    for (const auto& [uid, dev_id] : deleted_devices) {
      result[uid][dev_id] = std::nullopt;
    }
  }

  // Добавляем собственные кросс-подписи владельца устройства на ключи.
  std::vector<std::pair<std::string, std::string>> signature_query;
  for (const auto& [uid, dev_map] : result) {
    for (const auto& [dev_id, entry_opt] : dev_map) {
      if (entry_opt.has_value() && entry_opt->keys.has_value()) {
        signature_query.emplace_back(uid, dev_id);
      }
    }
  }

  for (const auto& batch : pcp::util::batch_iter(signature_query, 1000)) {
    db_pool_->run_interaction(
        "_get_e2e_cross_signing_signatures_for_devices_txn",
        [&](LoggingTransaction& txn) {
          std::vector<SqlRow> tuples;
          tuples.reserve(batch.size());
          for (const auto& [uid, dev_id] : batch) {
            tuples.push_back({uid, dev_id, uid});
          }
          auto [where_sql, where_params] = txn.make_tuple_in_list_sql_clause(
              {"target_user_id", "target_device_id", "user_id"}, tuples);

          txn.execute(
              "SELECT user_id, key_id, target_device_id, signature"
              " FROM e2e_cross_signing_signatures WHERE " +
                  where_sql,
              where_params);

          for (const auto& row : txn.fetchall()) {
            const std::string uid = sql_as_str(row[0]);
            const std::string key_id = sql_as_str(row[1]);
            const std::string target_dev_id = sql_as_str(row[2]);
            const std::string signature = sql_as_str(row[3]);
            auto& target_opt = result[uid][target_dev_id];
            if (target_opt.has_value() && target_opt->keys.has_value()) {
              (*target_opt->keys)["signatures"][uid][key_id] = signature;
            }
          }
        });
  }

  return result;
}

bool DeviceWorkerStore::dev_set_e2e_device_keys_txn(
    LoggingTransaction& txn,
    const std::string& user_id,
    const std::string& device_id,
    int64_t time_now,
    const pcp::Json& device_keys) {
  const auto old_val = txn.simple_select_one_onecol_txn(
      "e2e_device_keys_json",
      {{"user_id", user_id}, {"device_id", device_id}},
      "key_json",
      /*allow_none=*/true);
  const std::optional<std::string> old_key_json =
      old_val.has_value() ? sql_as_opt_str(*old_val) : std::nullopt;
  const std::string new_key_json = pcp::util::encode_canonical_json(device_keys);

  if (old_key_json.has_value() && *old_key_json == new_key_json) {
    return false;
  }

  txn.simple_upsert_txn(
      "e2e_device_keys_json",
      {{"user_id", user_id}, {"device_id", device_id}},
      {{"ts_added_ms", time_now}, {"key_json", new_key_json}});
  return true;
}

void DeviceWorkerStore::dev_add_e2e_one_time_keys_txn(
    LoggingTransaction& txn,
    const std::string& user_id,
    const std::string& device_id,
    int64_t time_now,
    const std::vector<std::tuple<std::string, std::string, std::string>>& new_keys) {
  if (new_keys.empty()) {
    return;
  }

  std::vector<SqlParams> values;
  values.reserve(new_keys.size());
  for (const auto& [algorithm, key_id, key_json] : new_keys) {
    values.push_back({user_id, device_id, algorithm, key_id, time_now, key_json});
  }

  txn.simple_insert_many_txn(
      "e2e_one_time_keys_json",
      {"user_id", "device_id", "algorithm", "key_id", "ts_added_ms", "key_json"},
      values);
  dev_invalidate_cache_and_stream_txn(
      txn, "count_e2e_one_time_keys", {user_id, device_id});
}

void DeviceWorkerStore::dev_set_e2e_fallback_keys_txn(
    LoggingTransaction& txn,
    const std::string& user_id,
    const std::string& device_id,
    const pcp::Json& fallback_keys) {
  if (!fallback_keys.is_object()) {
    return;
  }

  for (auto it = fallback_keys.begin(); it != fallback_keys.end(); ++it) {
    const std::string& full_key_id = it.key();
    const auto pos = full_key_id.find(':');
    if (pos == std::string::npos) {
      throw std::invalid_argument(
          "Invalid fallback key ID (missing ':'): " + full_key_id);
    }
    const std::string algorithm = full_key_id.substr(0, pos);
    const std::string key_id = full_key_id.substr(pos + 1);

    const auto old_val = txn.simple_select_one_onecol_txn(
        "e2e_fallback_keys_json",
        {{"user_id", user_id}, {"device_id", device_id}, {"algorithm", algorithm}},
        "key_json",
        /*allow_none=*/true);
    const std::optional<std::string> old_key_json =
        old_val.has_value() ? sql_as_opt_str(*old_val) : std::nullopt;
    const std::string new_key_json = pcp::util::encode_canonical_json(it.value());

    if (!old_key_json.has_value() || *old_key_json != new_key_json) {
      txn.simple_upsert_txn(
          "e2e_fallback_keys_json",
          {{"user_id", user_id}, {"device_id", device_id}, {"algorithm", algorithm}},
          {
              {"key_id", key_id},
              {"key_json", pcp::util::encode_json(it.value())},
              {"used", false},
          });
    }
  }
}

// ============================================================================
// DeviceBackgroundUpdateStore
// ============================================================================

DeviceBackgroundUpdateStore::DeviceBackgroundUpdateStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    util::NotifyReplicationCallback notify_replication,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database,
                   db_conn,
                   clock,
                   config,
                   cache_invalidation_stream),
      DeviceWorkerStore(std::move(database),
                        db_conn,
                        clock,
                        config,
                        updates,
                        std::move(notify_replication),
                        std::move(cache_invalidation_stream)) {
  if (dev_updates_ != nullptr) {
    register_background_updates(*dev_updates_);
  }
}

DeviceBackgroundUpdateStore::DeviceBackgroundUpdateStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    util::NotifyReplicationCallback notify_replication,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : DeviceBackgroundUpdateStore(std::move(database),
                                  nullptr,
                                  clock,
                                  config,
                                  updates,
                                  std::move(notify_replication),
                                  std::move(cache_invalidation_stream)) {}

void DeviceBackgroundUpdateStore::register_background_updates(
    BackgroundUpdater& updater) {
  dev_updates_ = &updater;

  updater.register_background_index_update(
      "device_lists_stream_idx",
      "device_lists_stream_user_id",
      "device_lists_stream",
      {"user_id", "device_id"});

  updater.register_background_index_update(
      "device_lists_remote_cache_unique_idx",
      "device_lists_remote_cache_unique_id",
      "device_lists_remote_cache",
      {"user_id", "device_id"},
      std::nullopt,
      /*unique=*/true);

  updater.register_background_index_update(
      "device_lists_remote_extremeties_unique_idx",
      "device_lists_remote_extremeties_unique_idx",
      "device_lists_remote_extremeties",
      {"user_id"},
      std::nullopt,
      /*unique=*/true);

  updater.register_background_update_handler(
      std::string(DROP_DEVICE_LIST_STREAMS_NON_UNIQUE_INDEXES),
      [this](const pcp::Json& progress, int64_t batch_size) {
        return this->drop_device_list_streams_non_unique_indexes(
            progress, batch_size);
      });

  updater.register_background_update_handler(
      std::string(BG_UPDATE_REMOVE_DUP_OUTBOUND_POKES),
      [this](const pcp::Json& progress, int64_t batch_size) {
        return this->remove_duplicate_outbound_pokes(progress, batch_size);
      });

  updater.register_background_index_update(
      "device_lists_changes_in_room_by_room_index",
      "device_lists_changes_in_room_by_room_idx",
      "device_lists_changes_in_room",
      {"room_id", "stream_id"});

  updater.register_background_index_update(
      std::string(BG_UPDATE_ADD_INSERTED_TS_INDEX),
      "device_lists_changes_in_room_inserted_ts_idx",
      "device_lists_changes_in_room",
      {"inserted_ts"},
      std::string("inserted_ts IS NOT NULL"));

  updater.register_background_index_update(
      std::string(BG_UPDATE_ADD_UNCONVERTED_IDX),
      "device_lists_changes_in_room_unconverted_idx",
      "device_lists_changes_in_room",
      {"user_id", "device_id", "room_id", "stream_id"},
      std::string("NOT converted_to_destinations"));
}

int64_t DeviceBackgroundUpdateStore::drop_device_list_streams_non_unique_indexes(
    const pcp::Json& progress, int64_t batch_size) {
  static_cast<void>(progress);
  static_cast<void>(batch_size);

  db_pool_->run_with_connection([](LoggingDatabaseConnection& conn) {
    auto txn = conn.cursor();
    txn->execute("DROP INDEX IF EXISTS device_lists_remote_cache_id");
    txn->execute("DROP INDEX IF EXISTS device_lists_remote_extremeties_id");
    txn->close();
  });

  if (dev_updates_ != nullptr) {
    dev_updates_->end_background_update(DROP_DEVICE_LIST_STREAMS_NON_UNIQUE_INDEXES);
  }
  return 1;
}

int64_t DeviceBackgroundUpdateStore::remove_duplicate_outbound_pokes(
    const pcp::Json& progress, int64_t batch_size) {
  int64_t last_stream_id = 0;
  std::string last_destination;
  std::string last_user_id;
  std::string last_device_id;

  if (progress.is_object() && progress.contains("last_row") &&
      progress["last_row"].is_object()) {
    const auto& lr = progress["last_row"];
    last_stream_id = lr.value("stream_id", int64_t{0});
    last_destination = lr.value("destination", std::string{});
    last_user_id = lr.value("user_id", std::string{});
    last_device_id = lr.value("device_id", std::string{});
  }

  const int64_t num_rows = db_pool_->run_interaction(
      std::string(BG_UPDATE_REMOVE_DUP_OUTBOUND_POKES),
      [&](LoggingTransaction& txn) -> int64_t {
        auto [clause, args] = make_tuple_comparison_clause({
            {"stream_id", last_stream_id},
            {"destination", last_destination},
            {"user_id", last_user_id},
            {"device_id", last_device_id},
        });
        args.emplace_back(batch_size);

        txn.execute(
            "SELECT stream_id, destination, user_id, device_id, MAX(ts) AS ts"
            " FROM device_lists_outbound_pokes"
            " WHERE " +
                clause +
                " GROUP BY stream_id, destination, user_id, device_id"
                " HAVING count(*) > 1"
                " ORDER BY stream_id, destination, user_id, device_id"
                " LIMIT ?",
            args);
        const auto rows = txn.fetchall();

        int64_t cur_stream_id = 0;
        std::string cur_destination;
        std::string cur_user_id;
        std::string cur_device_id;

        for (const auto& row : rows) {
          cur_stream_id = sql_as_int(row[0]);
          cur_destination = sql_as_str(row[1]);
          cur_user_id = sql_as_str(row[2]);
          cur_device_id = sql_as_str(row[3]);

          txn.simple_delete_txn(
              "device_lists_outbound_pokes",
              {
                  {"stream_id", cur_stream_id},
                  {"destination", cur_destination},
                  {"user_id", cur_user_id},
                  {"device_id", cur_device_id},
              });

          txn.simple_insert_txn(
              "device_lists_outbound_pokes",
              {
                  {"stream_id", cur_stream_id},
                  {"instance_name", dev_instance_name_},
                  {"destination", cur_destination},
                  {"user_id", cur_user_id},
                  {"device_id", cur_device_id},
                  {"sent", false},
              });
        }

        if (!rows.empty() && dev_updates_ != nullptr) {
          dev_updates_->background_update_progress_txn(
              txn,
              BG_UPDATE_REMOVE_DUP_OUTBOUND_POKES,
              pcp::Json{
                  {"last_row",
                   {
                       {"stream_id", cur_stream_id},
                       {"destination", cur_destination},
                       {"user_id", cur_user_id},
                       {"device_id", cur_device_id},
                   }},
              });
        }

        return static_cast<int64_t>(rows.size());
      });

  if (num_rows == 0 && dev_updates_ != nullptr) {
    dev_updates_->end_background_update(BG_UPDATE_REMOVE_DUP_OUTBOUND_POKES);
  }
  return num_rows;
}

// ============================================================================
// DeviceStore
// ============================================================================

DeviceStore::DeviceStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    util::NotifyReplicationCallback notify_replication,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database,
                   db_conn,
                   clock,
                   config,
                   cache_invalidation_stream),
      DeviceBackgroundUpdateStore(std::move(database),
                                  db_conn,
                                  clock,
                                  config,
                                  updates,
                                  std::move(notify_replication),
                                  std::move(cache_invalidation_stream)) {}

DeviceStore::DeviceStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    util::NotifyReplicationCallback notify_replication,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : DeviceStore(std::move(database),
                  nullptr,
                  clock,
                  config,
                  updates,
                  std::move(notify_replication),
                  std::move(cache_invalidation_stream)) {}

}  // namespace pcp::storage::main
