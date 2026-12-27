#include "pcp/storage/databases/main/appservice_ips_lock.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/stringutils.hpp"

#include <algorithm>
#include <stdexcept>
#include <unordered_map>

namespace pcp::storage::main {

namespace {

inline SqlValue to_sql_opt_str(const std::optional<std::string>& value) {
  return value.has_value() ? SqlValue(*value) : SqlValue(SQL_NULL);
}

inline SqlValue to_sql_opt_int(std::optional<int64_t> value) {
  return value.has_value() ? SqlValue(*value) : SqlValue(SQL_NULL);
}

// Проверяет допустимое имя типа потока сервиса приложений и возвращает имя столбца.
std::string validate_appservice_stream_column(std::string_view type) {
  if (type == "read_receipt") {
    return "read_receipt_stream_id";
  }
  if (type == "presence") {
    return "presence_stream_id";
  }
  if (type == "to_device") {
    return "to_device_stream_id";
  }
  if (type == "device_list") {
    return "device_list_stream_id";
  }
  throw std::invalid_argument(
      "Expected type to be a valid application stream id type, got " +
      std::string(type));
}

}  // namespace

// ============================================================================
// Часть 1: ApplicationServiceWorkerStore / ApplicationServiceStore /
//          ApplicationServiceTransactionWorkerStore / ApplicationServiceTransactionStore
// ============================================================================

std::string_view application_service_state_to_string(
    ApplicationServiceState state) noexcept {
  switch (state) {
    case ApplicationServiceState::DOWN:
      return "down";
    case ApplicationServiceState::UP:
      return "up";
  }
  return "down";
}

std::optional<ApplicationServiceState> application_service_state_from_string(
    std::string_view value) noexcept {
  if (value == "down") {
    return ApplicationServiceState::DOWN;
  }
  if (value == "up") {
    return ApplicationServiceState::UP;
  }
  return std::nullopt;
}

std::optional<std::regex> make_exclusive_appservice_user_regex(
    const std::vector<ApplicationService>& services_cache) {
  // Предкомпилируем единое регулярное выражение из всех эксклюзивных шаблонов пользователей.
  std::vector<std::string> exclusive_user_regexes;
  for (const auto& service : services_cache) {
    auto patterns = service.get_exclusive_user_regex_strings();
    exclusive_user_regexes.insert(exclusive_user_regexes.end(),
                                  std::make_move_iterator(patterns.begin()),
                                  std::make_move_iterator(patterns.end()));
  }

  if (exclusive_user_regexes.empty()) {
    // Специальный случай: пустое регулярное выражение совпало бы с любой строкой.
    return std::nullopt;
  }

  std::string combined;
  for (std::size_t i = 0; i < exclusive_user_regexes.size(); ++i) {
    if (i > 0) {
      combined.push_back('|');
    }
    combined.push_back('(');
    combined.append(exclusive_user_regexes[i]);
    combined.push_back(')');
  }
  return std::regex(combined);
}

ApplicationServiceWorkerStore::ApplicationServiceWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    LoggingDatabaseConnection* db_conn,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)) {
  if (config_ != nullptr) {
    services_cache_ = pcp::config::load_appservices(
        server_name_, config_->appservice.app_service_config_files);
    exclusive_user_regex_ =
        make_exclusive_appservice_user_regex(services_cache_);
    // При включённом OAuth (MAS) принудительно активируем MSC4190 для всех AS.
    if (config_->mas.enabled) {
      for (auto& appservice : services_cache_) {
        appservice.msc4190_device_management = true;
      }
    }
  }

  auto get_max_as_txn_id = [](Cursor& txn) -> int64_t {
    pcp::logging::get_logger("synapse.storage.databases.main.appservice")
        ->warning(
            "Falling back to slow query, you should port to postgres");
    txn.execute(
        "SELECT COALESCE(max(txn_id), 0) FROM application_services_txns");
    auto row = txn.fetchone();
    return (row.has_value() && !row->empty()) ? sql_as_int((*row)[0]) : 0;
  };

  if (db_conn != nullptr) {
    as_txn_seq_gen_ = pcp::storage::util::build_sequence_generator(
        *db_conn,
        *database_engine_,
        std::move(get_max_as_txn_id),
        "application_services_txn_id_seq",
        "application_services_txns",
        "txn_id");
  } else {
    db_pool_->run_with_connection([&](LoggingDatabaseConnection& conn) {
      as_txn_seq_gen_ = pcp::storage::util::build_sequence_generator(
          conn,
          *database_engine_,
          std::move(get_max_as_txn_id),
          "application_services_txn_id_seq",
          "application_services_txns",
          "txn_id");
    });
  }

  pcp::util::caches::LruCacheOptions<std::pair<std::string, std::string>,
                                     std::vector<std::string>>
      cache_opts;
  cache_opts.max_size = 1000;
  cache_opts.clock = clock_;
  cache_opts.server_name = server_name_;
  cache_opts.cache_name = "get_app_service_users_in_room";
  cache_opts.size_callback = [](const std::vector<std::string>& v) {
    return std::max<std::size_t>(1, v.size());
  };
  app_service_users_in_room_cache_ = std::make_unique<
      pcp::util::caches::LruCache<std::pair<std::string, std::string>,
                                  std::vector<std::string>>>(
      std::move(cache_opts));

  register_cache(
      "get_app_service_users_in_room",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (key.size() == 2) {
                  app_service_users_in_room_cache_->invalidate(
                      {sql_as_str(key[0]), sql_as_str(key[1])});
                } else {
                  app_service_users_in_room_cache_->invalidate_all();
                }
              },
          .invalidate_all =
              [this]() { app_service_users_in_room_cache_->invalidate_all(); },
      });
}

void ApplicationServiceWorkerStore::set_app_services(
    std::vector<ApplicationService> services) {
  services_cache_ = std::move(services);
  if (config_ != nullptr && config_->mas.enabled) {
    for (auto& appservice : services_cache_) {
      appservice.msc4190_device_management = true;
    }
  }
  exclusive_user_regex_ =
      make_exclusive_appservice_user_regex(services_cache_);
  if (app_service_users_in_room_cache_) {
    app_service_users_in_room_cache_->invalidate_all();
  }
}

bool ApplicationServiceWorkerStore::get_if_app_services_interested_in_user(
    std::string_view user_id) const {
  if (!exclusive_user_regex_.has_value()) {
    return false;
  }
  // match_continuous соответствует Python re.Pattern.match (привязка к началу строки).
  return std::regex_search(user_id.begin(),
                           user_id.end(),
                           *exclusive_user_regex_,
                           std::regex_constants::match_continuous);
}

std::optional<ApplicationService>
ApplicationServiceWorkerStore::get_app_service_by_user_id(
    std::string_view user_id) const {
  for (const auto& service : services_cache_) {
    if (service.sender.to_string() == user_id) {
      return service;
    }
  }
  return std::nullopt;
}

std::optional<ApplicationService>
ApplicationServiceWorkerStore::get_app_service_by_token(
    std::string_view token) const {
  for (const auto& service : services_cache_) {
    if (service.token == token) {
      return service;
    }
  }
  return std::nullopt;
}

std::optional<ApplicationService>
ApplicationServiceWorkerStore::get_app_service_by_id(
    std::string_view as_id) const {
  for (const auto& service : services_cache_) {
    if (service.id == as_id) {
      return service;
    }
  }
  return std::nullopt;
}

std::vector<std::string>
ApplicationServiceWorkerStore::fetch_local_users_in_room_for_appservice(
    const std::string& room_id,
    std::function<void()> on_invalidate) {
  if (local_users_in_room_provider_) {
    return local_users_in_room_provider_(room_id, std::move(on_invalidate));
  }

  auto rows = db_pool_->simple_select_onecol(
      "local_current_membership",
      {
          {"room_id", SqlValue(room_id)},
          {"membership", SqlValue(std::string(pcp::api::Membership::JOIN))},
      },
      "user_id",
      "get_local_users_in_room");

  std::vector<std::string> users;
  users.reserve(rows.size());
  for (const auto& val : rows) {
    users.push_back(sql_as_str(val));
  }
  return users;
}

std::vector<std::string>
ApplicationServiceWorkerStore::get_app_service_users_in_room(
    const std::string& room_id,
    const ApplicationService& app_service) {
  const std::pair<std::string, std::string> cache_key{room_id, app_service.id};
  if (auto cached = app_service_users_in_room_cache_->get(cache_key);
      cached.has_value()) {
    return *cached;
  }

  auto on_invalidate = [this, cache_key]() {
    app_service_users_in_room_cache_->invalidate(cache_key);
  };

  // Сервис приложений может контролировать только локальных пользователей нашего сервера.
  auto local_users =
      fetch_local_users_in_room_for_appservice(room_id, std::move(on_invalidate));

  std::vector<std::string> matched;
  for (const auto& uid : local_users) {
    if (app_service.is_interested_in_user(uid)) {
      matched.push_back(uid);
    }
  }

  app_service_users_in_room_cache_->set(cache_key, matched);
  return matched;
}

void ApplicationServiceWorkerStore::invalidate_app_service_users_in_room(
    const std::optional<std::string>& room_id) {
  if (!room_id.has_value()) {
    app_service_users_in_room_cache_->invalidate_all();
    return;
  }
  for (const auto& service : services_cache_) {
    app_service_users_in_room_cache_->invalidate({*room_id, service.id});
  }
}

ApplicationServiceStore::ApplicationServiceStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    LoggingDatabaseConnection* db_conn,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database, db_conn, clock, config, cache_invalidation_stream),
      ApplicationServiceWorkerStore(std::move(database),
                                    clock,
                                    config,
                                    db_conn,
                                    std::move(cache_invalidation_stream)) {}

ApplicationServiceTransactionWorkerStore::
    ApplicationServiceTransactionWorkerStore(
        std::shared_ptr<DatabasePool> database,
        pcp::util::Clock& clock,
        const config::HomeServerConfig& config,
        LoggingDatabaseConnection* db_conn,
        std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database, db_conn, clock, config, cache_invalidation_stream),
      ApplicationServiceWorkerStore(std::move(database),
                                    clock,
                                    config,
                                    db_conn,
                                    std::move(cache_invalidation_stream)) {}

std::vector<ApplicationService>
ApplicationServiceTransactionWorkerStore::get_appservices_by_state(
    ApplicationServiceState state) {
  auto rows = db_pool_->simple_select_list(
      "application_services_state",
      {{"state", SqlValue(std::string(application_service_state_to_string(state)))}},
      {"as_id"},
      "get_appservices_by_state");

  const auto& as_list = get_app_services();
  std::vector<ApplicationService> services;
  for (const auto& row : rows) {
    const std::string as_id = sql_as_str(row[0]);
    for (const auto& service : as_list) {
      if (service.id == as_id) {
        services.push_back(service);
      }
    }
  }
  return services;
}

std::optional<ApplicationServiceState>
ApplicationServiceTransactionWorkerStore::get_appservice_state(
    const ApplicationService& service) {
  auto result = db_pool_->simple_select_one_onecol(
      "application_services_state",
      {{"as_id", SqlValue(service.id)}},
      "state",
      /*allow_none=*/true,
      "get_appservice_state");
  if (!result.has_value() || sql_is_null(*result)) {
    return std::nullopt;
  }
  const std::string state_str = sql_as_str(*result);
  if (state_str.empty()) {
    return std::nullopt;
  }
  return application_service_state_from_string(state_str);
}

void ApplicationServiceTransactionWorkerStore::set_appservice_state(
    const ApplicationService& service,
    ApplicationServiceState state) {
  db_pool_->simple_upsert(
      "application_services_state",
      {{"as_id", SqlValue(service.id)}},
      {{"state",
        SqlValue(std::string(application_service_state_to_string(state)))}},
      {},
      "",
      "set_appservice_state");
}

AppServiceTransaction
ApplicationServiceTransactionWorkerStore::create_appservice_txn(
    const ApplicationService& service,
    const std::vector<pcp::events::EventPtr>& events,
    std::vector<pcp::Json> ephemeral,
    std::vector<pcp::Json> to_device_messages,
    TransactionOneTimeKeysCount one_time_keys_count,
    TransactionUnusedFallbackKeys unused_fallback_keys,
    pcp::types::DeviceListUpdates device_list_summary) {
  return db_pool_->run_interaction(
      "create_appservice_txn",
      [&](LoggingTransaction& txn) -> AppServiceTransaction {
        const int64_t new_txn_id = as_txn_seq_gen_->get_next_id_txn(txn);

        pcp::Json event_ids_json = pcp::Json::array();
        for (const auto& ev : events) {
          if (ev) {
            event_ids_json.push_back(ev->event_id());
          }
        }
        const std::string encoded_event_ids =
            pcp::util::encode_json(event_ids_json);

        txn.execute(
            "INSERT INTO application_services_txns(as_id, txn_id, event_ids) "
            "VALUES(?, ?, ?)",
            {SqlValue(service.id),
             SqlValue(new_txn_id),
             SqlValue(encoded_event_ids)});

        return AppServiceTransaction{
            .service = service,
            .id = new_txn_id,
            .events = events,
            .ephemeral = std::move(ephemeral),
            .to_device_messages = std::move(to_device_messages),
            .one_time_keys_count = std::move(one_time_keys_count),
            .unused_fallback_keys = std::move(unused_fallback_keys),
            .device_list_summary = std::move(device_list_summary),
        };
      });
}

void ApplicationServiceTransactionWorkerStore::complete_appservice_txn(
    int64_t txn_id,
    const ApplicationService& service) {
  db_pool_->run_interaction(
      "complete_appservice_txn", [&](LoggingTransaction& txn) {
        DatabasePool::simple_delete_txn(
            txn,
            "application_services_txns",
            {
                {"txn_id", SqlValue(txn_id)},
                {"as_id", SqlValue(service.id)},
            });
      });
}

std::vector<pcp::events::EventPtr>
ApplicationServiceTransactionWorkerStore::fetch_events_as_list_for_appservice(
    const std::vector<std::string>& event_ids) {
  if (event_ids.empty()) {
    return {};
  }
  if (events_by_ids_provider_) {
    return events_by_ids_provider_(event_ids);
  }

  return db_pool_->run_interaction(
      "get_events_as_list_for_appservice",
      [&](LoggingTransaction& txn) -> std::vector<pcp::events::EventPtr> {
        auto [in_clause, args] =
            txn.make_in_list_sql_clause("ej.event_id", event_ids);
        const std::string sql =
            "SELECT ej.event_id, ej.json, ej.internal_metadata, "
            "r.room_version, rej.reason "
            "FROM event_json AS ej "
            "LEFT JOIN rooms AS r ON r.room_id = ej.room_id "
            "LEFT JOIN rejections AS rej ON rej.event_id = ej.event_id "
            "WHERE " +
            in_clause;
        txn.execute(sql, args);
        auto rows = txn.fetchall();

        std::unordered_map<std::string, pcp::events::EventPtr> by_id;
        by_id.reserve(rows.size());
        for (const auto& row : rows) {
          const std::string event_id = sql_as_str(row[0]);
          const std::string raw_json = sql_as_str(row[1]);
          const std::optional<std::string> meta_str = sql_as_opt_str(row[2]);
          const std::string room_ver_id = sql_as_str(row[3], "1");
          const std::optional<std::string> rejected_reason =
              sql_as_opt_str(row[4]);

          pcp::events::EventInternalMetadata internal_meta;
          if (meta_str.has_value() && !meta_str->empty()) {
            internal_meta = pcp::events::EventInternalMetadata::from_json(
                db_to_json(*meta_str));
          }
          const auto room_version =
              pcp::api::known_room_versions().get_or(room_ver_id,
                                                     pcp::api::RoomVersions::V1);
          auto ev = pcp::events::make_event_from_json(
              raw_json, room_version, std::move(internal_meta), rejected_reason);
          by_id.emplace(event_id, std::move(ev));
        }

        std::vector<pcp::events::EventPtr> ordered;
        ordered.reserve(by_id.size());
        for (const auto& id : event_ids) {
          if (auto it = by_id.find(id); it != by_id.end()) {
            ordered.push_back(it->second);
          }
        }
        return ordered;
      });
}

std::optional<AppServiceTransaction>
ApplicationServiceTransactionWorkerStore::get_oldest_unsent_txn(
    const ApplicationService& service) {
  auto entry = db_pool_->run_interaction(
      "get_oldest_unsent_appservice_txn",
      [&](LoggingTransaction& txn)
          -> std::optional<std::pair<int64_t, std::string>> {
        // Идентификаторы транзакций монотонно возрастают, поэтому берём минимальный.
        txn.execute(
            "SELECT txn_id, event_ids FROM application_services_txns "
            "WHERE as_id = ? "
            "ORDER BY txn_id ASC LIMIT 1",
            {SqlValue(service.id)});
        auto row = txn.fetchone();
        if (!row.has_value()) {
          return std::nullopt;
        }
        return std::make_pair(sql_as_int((*row)[0]), sql_as_str((*row)[1]));
      });

  if (!entry.has_value()) {
    return std::nullopt;
  }

  const auto& [txn_id, event_ids_str] = *entry;
  const pcp::Json parsed_ids = db_to_json(event_ids_str);
  std::vector<std::string> event_ids;
  if (parsed_ids.is_array()) {
    event_ids.reserve(parsed_ids.size());
    for (const auto& item : parsed_ids) {
      if (item.is_string()) {
        event_ids.push_back(item.get<std::string>());
      }
    }
  }

  auto events = fetch_events_as_list_for_appservice(event_ids);

  return AppServiceTransaction{
      .service = service,
      .id = txn_id,
      .events = std::move(events),
      .ephemeral = {},
      .to_device_messages = {},
      .one_time_keys_count = {},
      .unused_fallback_keys = {},
      .device_list_summary = {},
  };
}

int64_t ApplicationServiceTransactionWorkerStore::get_appservice_last_pos() {
  auto val = db_pool_->simple_select_one_onecol(
      "appservice_stream_position",
      {},
      "stream_ordering",
      /*allow_none=*/false,
      "get_appservice_last_pos");
  return val.has_value() ? sql_as_int(*val) : 0;
}

void ApplicationServiceTransactionWorkerStore::set_appservice_last_pos(
    int64_t pos) {
  db_pool_->simple_update_one(
      "appservice_stream_position",
      {},
      {{"stream_ordering", SqlValue(pos)}},
      "set_appservice_last_pos");
}

int64_t
ApplicationServiceTransactionWorkerStore::get_type_stream_id_for_appservice(
    const ApplicationService& service,
    std::string_view type) {
  const std::string stream_id_col = validate_appservice_stream_column(type);

  return db_pool_->run_interaction(
      "get_type_stream_id_for_appservice",
      [&](LoggingTransaction& txn) -> int64_t {
        const std::string sql =
            "SELECT " + stream_id_col +
            " FROM application_services_state WHERE as_id = ?";
        txn.execute(sql, {SqlValue(service.id)});
        auto row = txn.fetchone();
        if (!row.has_value() || row->empty() || sql_is_null((*row)[0])) {
          // Потоковые токены начинаются с 1, чтобы избежать ложного значения 0.
          return 1;
        }
        return sql_as_int((*row)[0]);
      });
}

void ApplicationServiceTransactionWorkerStore::set_appservice_stream_type_pos(
    const ApplicationService& service,
    std::string_view stream_type,
    std::optional<int64_t> pos) {
  const std::string stream_id_col =
      validate_appservice_stream_column(stream_type);

  db_pool_->simple_upsert(
      "application_services_state",
      {{"as_id", SqlValue(service.id)}},
      {{stream_id_col, to_sql_opt_int(pos)}},
      {},
      "",
      "set_appservice_stream_type_pos");
}

ApplicationServiceTransactionStore::ApplicationServiceTransactionStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    LoggingDatabaseConnection* db_conn,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database, db_conn, clock, config, cache_invalidation_stream),
      ApplicationServiceWorkerStore(database,
                                    clock,
                                    config,
                                    db_conn,
                                    cache_invalidation_stream),
      ApplicationServiceTransactionWorkerStore(
          std::move(database),
          clock,
          config,
          db_conn,
          std::move(cache_invalidation_stream)) {}

// ============================================================================
// Часть 2: ClientIpBackgroundUpdateStore / ClientIpWorkerStore / ClientIpStore
// ============================================================================

ClientIpBackgroundUpdateStore::ClientIpBackgroundUpdateStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<BackgroundUpdater> updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      updates_(std::move(updates)) {
  if (updates_) {
    register_background_updates(*updates_);
  }
}

void ClientIpBackgroundUpdateStore::register_background_updates(
    BackgroundUpdater& updates) {
  updates.register_background_index_update(
      "user_ips_device_index",
      "user_ips_device_id",
      "user_ips",
      {"user_id", "device_id", "last_seen"});

  updates.register_background_index_update(
      "user_ips_last_seen_index",
      "user_ips_last_seen",
      "user_ips",
      {"user_id", "last_seen"});

  updates.register_background_index_update(
      "user_ips_last_seen_only_index",
      "user_ips_last_seen_only",
      "user_ips",
      {"last_seen"});

  updates.register_background_update_handler(
      "user_ips_analyze",
      [this](const pcp::Json& progress, int64_t batch_size) {
        return analyze_user_ip(progress, batch_size);
      });

  updates.register_background_update_handler(
      "user_ips_remove_dupes",
      [this](const pcp::Json& progress, int64_t batch_size) {
        return remove_user_ip_dupes(progress, batch_size);
      });

  updates.register_background_index_update(
      "user_ips_device_unique_index",
      "user_ips_user_token_ip_unique_index",
      "user_ips",
      {"user_id", "access_token", "ip"},
      std::nullopt,
      /*unique=*/true);

  updates.register_background_update_handler(
      "user_ips_drop_nonunique_index",
      [this](const pcp::Json& progress, int64_t batch_size) {
        return remove_user_ip_nonunique(progress, batch_size);
      });

  updates.register_background_update_handler(
      "devices_last_seen",
      [this](const pcp::Json& progress, int64_t batch_size) {
        return devices_last_seen_update(progress, batch_size);
      });
}

void ClientIpBackgroundUpdateStore::end_bg_update(
    std::string_view update_name) {
  if (updates_) {
    updates_->end_background_update(update_name);
  } else {
    db_pool_->simple_delete(
        "background_updates",
        {{"update_name", SqlValue(std::string(update_name))}},
        "end_background_update");
  }
}

void ClientIpBackgroundUpdateStore::update_bg_progress_txn(
    LoggingTransaction& txn,
    std::string_view update_name,
    const pcp::Json& progress) {
  if (updates_) {
    updates_->background_update_progress_txn(txn, update_name, progress);
  } else {
    txn.simple_update_one_txn(
        "background_updates",
        {{"update_name", SqlValue(std::string(update_name))}},
        {{"progress_json", SqlValue(pcp::util::encode_json(progress))}});
  }
}

bool ClientIpBackgroundUpdateStore::has_completed_bg_update(
    std::string_view update_name) {
  if (updates_) {
    return updates_->has_completed_background_update(update_name);
  }
  auto row = db_pool_->simple_select_one_onecol(
      "background_updates",
      {{"update_name", SqlValue(std::string(update_name))}},
      "update_name",
      /*allow_none=*/true,
      "has_completed_background_update");
  return !row.has_value();
}

int64_t ClientIpBackgroundUpdateStore::remove_user_ip_nonunique(
    const pcp::Json& /*progress*/,
    int64_t /*batch_size*/) {
  db_pool_->run_with_connection([](LoggingDatabaseConnection& conn) {
    auto txn = conn.cursor();
    txn->execute("DROP INDEX IF EXISTS user_ips_user_ip");
    txn->close();
    conn.commit();
  });
  end_bg_update("user_ips_drop_nonunique_index");
  return 1;
}

int64_t ClientIpBackgroundUpdateStore::analyze_user_ip(
    const pcp::Json& /*progress*/,
    int64_t /*batch_size*/) {
  db_pool_->run_interaction("user_ips_analyze", [](LoggingTransaction& txn) {
    txn.execute("ANALYZE user_ips");
  });
  end_bg_update("user_ips_analyze");
  return 1;
}

int64_t ClientIpBackgroundUpdateStore::remove_user_ip_dupes(
    const pcp::Json& progress,
    int64_t batch_size) {
  const int64_t begin_last_seen =
      (progress.is_object() && progress.contains("last_seen") &&
       progress["last_seen"].is_number_integer())
          ? progress["last_seen"].get<int64_t>()
          : 0;

  auto end_last_seen = db_pool_->run_interaction(
      "user_ips_dups_get_last_seen",
      [&](LoggingTransaction& txn) -> std::optional<int64_t> {
        txn.execute(
            "SELECT last_seen FROM user_ips "
            "WHERE last_seen > ? "
            "ORDER BY last_seen "
            "LIMIT 1 "
            "OFFSET ?",
            {SqlValue(begin_last_seen), SqlValue(batch_size)});
        auto row = txn.fetchone();
        if (!row.has_value() || row->empty() || sql_is_null((*row)[0])) {
          return std::nullopt;
        }
        return sql_as_int((*row)[0]);
      });

  const bool last = !end_last_seen.has_value();

  pcp::logging::get_logger("synapse.storage.databases.main.client_ips")
      ->infof(
          "Scanning for duplicate 'user_ips' rows in range: %lld <= last_seen < %s",
          static_cast<long long>(begin_last_seen),
          end_last_seen.has_value() ? std::to_string(*end_last_seen).c_str()
                                    : "None");

  db_pool_->run_interaction(
      "user_ips_dups_remove", [&](LoggingTransaction& txn) {
        std::string clause;
        SqlParams args;
        if (last) {
          clause = "? <= last_seen";
          args = {SqlValue(begin_last_seen)};
        } else {
          clause = "? <= last_seen AND last_seen < ?";
          args = {SqlValue(begin_last_seen), SqlValue(*end_last_seen)};
        }

        // DISTINCT во внутреннем запросе предотвращает завышение COUNT(*) при JOIN.
        const std::string sql =
            "SELECT user_id, access_token, ip, "
            "MAX(device_id), MAX(user_agent), MAX(last_seen), COUNT(*) "
            "FROM ("
            "SELECT DISTINCT user_id, access_token, ip "
            "FROM user_ips "
            "WHERE " +
            clause +
            ") c "
            "INNER JOIN user_ips USING (user_id, access_token, ip) "
            "GROUP BY user_id, access_token, ip "
            "HAVING count(*) > 1";
        txn.execute(sql, args);
        auto res = txn.fetchall();

        for (const auto& row : res) {
          const std::string user_id = sql_as_str(row[0]);
          const std::string access_token = sql_as_str(row[1]);
          const std::string ip = sql_as_str(row[2]);
          const std::optional<std::string> device_id = sql_as_opt_str(row[3]);
          const std::string user_agent = sql_as_str(row[4]);
          const int64_t last_seen = sql_as_int(row[5]);
          const int64_t count = sql_as_int(row[6]);

          // Шаг 1: удаляем все дубликаты с last_seen строго меньше максимального.
          txn.execute(
              "DELETE FROM user_ips "
              "WHERE user_id = ? AND access_token = ? AND ip = ? AND last_seen < ?",
              {SqlValue(user_id),
               SqlValue(access_token),
               SqlValue(ip),
               SqlValue(last_seen)});
          if (txn.rowcount() == count - 1) {
            continue;
          }
          if (txn.rowcount() >= count) {
            throw std::runtime_error(
                "We deleted more duplicate rows from 'user_ips' than expected");
          }

          // Шаг 2: осталось несколько строк с одинаковым max(last_seen) — удаляем все и вставляем одну.
          txn.execute(
              "DELETE FROM user_ips "
              "WHERE user_id = ? AND access_token = ? AND ip = ?",
              {SqlValue(user_id), SqlValue(access_token), SqlValue(ip)});
          txn.execute(
              "INSERT INTO user_ips "
              "(user_id, access_token, ip, device_id, user_agent, last_seen) "
              "VALUES (?, ?, ?, ?, ?, ?)",
              {SqlValue(user_id),
               SqlValue(access_token),
               SqlValue(ip),
               to_sql_opt_str(device_id),
               SqlValue(user_agent),
               SqlValue(last_seen)});
        }

        pcp::Json next_progress = pcp::Json::object();
        if (end_last_seen.has_value()) {
          next_progress["last_seen"] = *end_last_seen;
        } else {
          next_progress["last_seen"] = nullptr;
        }
        update_bg_progress_txn(txn, "user_ips_remove_dupes", next_progress);
      });

  if (last) {
    end_bg_update("user_ips_remove_dupes");
  }
  return batch_size;
}

int64_t ClientIpBackgroundUpdateStore::devices_last_seen_update(
    const pcp::Json& progress,
    int64_t batch_size) {
  const std::string last_user_id =
      (progress.is_object() && progress.contains("last_user_id") &&
       progress["last_user_id"].is_string())
          ? progress["last_user_id"].get<std::string>()
          : "";
  const std::string last_device_id =
      (progress.is_object() && progress.contains("last_device_id") &&
       progress["last_device_id"].is_string())
          ? progress["last_device_id"].get<std::string>()
          : "";

  const int64_t updated = db_pool_->run_interaction(
      "_devices_last_seen_update",
      [&](LoggingTransaction& txn) -> int64_t {
        auto [where_clause, where_args] = make_tuple_comparison_clause({
            {"user_id", SqlValue(last_user_id)},
            {"device_id", SqlValue(last_device_id)},
        });
        where_args.emplace_back(batch_size);

        const std::string sql =
            "SELECT last_seen, ip, user_agent, user_id, device_id "
            "FROM ("
            "SELECT user_id, device_id, MAX(u.last_seen) AS last_seen "
            "FROM devices "
            "INNER JOIN user_ips AS u USING (user_id, device_id) "
            "WHERE " +
            where_clause +
            " GROUP BY user_id, device_id "
            "ORDER BY user_id ASC, device_id ASC "
            "LIMIT ?"
            ") c "
            "INNER JOIN user_ips AS u USING (user_id, device_id, last_seen)";

        txn.execute(sql, where_args);
        auto rows = txn.fetchall();
        if (rows.empty()) {
          return 0;
        }

        std::vector<SqlParams> update_rows;
        update_rows.reserve(rows.size());
        for (const auto& row : rows) {
          update_rows.push_back({row[0], row[1], row[2], row[3], row[4]});
        }
        txn.execute_batch(
            "UPDATE devices "
            "SET last_seen = ?, ip = ?, user_agent = ? "
            "WHERE user_id = ? AND device_id = ?",
            update_rows);

        const std::string next_user_id = sql_as_str(rows.back()[3]);
        const std::string next_device_id = sql_as_str(rows.back()[4]);
        update_bg_progress_txn(
            txn,
            "devices_last_seen",
            pcp::Json{
                {"last_user_id", next_user_id},
                {"last_device_id", next_device_id},
            });

        return static_cast<int64_t>(rows.size());
      });

  if (updated == 0) {
    end_bg_update("devices_last_seen");
  }
  return updated;
}

ClientIpWorkerStore::ClientIpWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<BackgroundUpdater> updates,
    bool start_background_loops,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database, clock, config, cache_invalidation_stream),
      ClientIpBackgroundUpdateStore(std::move(database),
                                    clock,
                                    config,
                                    std::move(updates),
                                    std::move(cache_invalidation_stream)),
      alive_(std::make_shared<std::atomic<bool>>(true)) {
  if (config_ != nullptr) {
    if (config_->redis.redis_enabled) {
      update_on_this_worker_ = config_->worker.run_background_tasks;
    } else {
      update_on_this_worker_ =
          (config_->worker.instance_name ==
           config::MAIN_PROCESS_INSTANCE_NAME);
    }
    user_ips_max_age_ = config_->server.user_ips_max_age;
  }

  client_ip_last_seen_ =
      std::make_unique<pcp::util::caches::LruCache<BatchRowKey, int64_t>>(
          50000, *clock_, server_name_, std::string("client_ip_last_seen"));

  if (start_background_loops && clock_ != nullptr) {
    if (config_ != nullptr && config_->worker.run_background_tasks &&
        user_ips_max_age_.has_value() && *user_ips_max_age_ > 0) {
      std::weak_ptr<std::atomic<bool>> weak_alive = alive_;
      prune_loop_ = clock_->looping_call(
          [this, weak_alive]() {
            auto flag = weak_alive.lock();
            if (!flag || !flag->load(std::memory_order_acquire)) {
              return;
            }
            prune_old_user_ips();
          },
          pcp::util::Duration::from_seconds(60).as_secs());
    }

    if (update_on_this_worker_) {
      std::weak_ptr<std::atomic<bool>> weak_alive = alive_;
      batch_loop_ = clock_->looping_call(
          [this, weak_alive]() {
            auto flag = weak_alive.lock();
            if (!flag || !flag->load(std::memory_order_acquire)) {
              return;
            }
            update_client_ips_batch();
          },
          pcp::util::Duration::from_seconds(5).as_secs());

      shutdown_trigger_id_ = clock_->add_system_event_trigger(
          "before", "shutdown", [this, weak_alive]() {
            auto flag = weak_alive.lock();
            if (!flag || !flag->load(std::memory_order_acquire)) {
              return;
            }
            update_client_ips_batch();
          });
    }
  }
}

ClientIpWorkerStore::~ClientIpWorkerStore() {
  try {
    shutdown();
  } catch (...) {
  }
}

void ClientIpWorkerStore::shutdown() {
  const bool was_alive = alive_->exchange(false, std::memory_order_acq_rel);
  if (prune_loop_) {
    prune_loop_->stop();
    prune_loop_.reset();
  }
  if (batch_loop_) {
    batch_loop_->stop();
    batch_loop_.reset();
  }
  if (shutdown_trigger_id_ != 0 && clock_ != nullptr) {
    clock_->remove_system_event_trigger(shutdown_trigger_id_);
    shutdown_trigger_id_ = 0;
  }
  if (was_alive && update_on_this_worker_ && db_pool_ && db_pool_->is_running()) {
    update_client_ips_batch();
  }
}

void ClientIpWorkerStore::prune_old_user_ips() {
  pcp::metrics::run_as_background_process(
      "prune_old_user_ips", server_name_, [this]() {
        if (!user_ips_max_age_.has_value()) {
          return;
        }
        if (!has_completed_bg_update("devices_last_seen")) {
          // Не удаляем user_ips, пока не заполнены last_seen в таблице devices.
          return;
        }

        constexpr std::string_view sql =
            "DELETE FROM user_ips "
            "WHERE last_seen IN ("
            "SELECT last_seen FROM user_ips "
            "WHERE last_seen <= ? "
            "ORDER BY last_seen ASC "
            "LIMIT 5000"
            ")";
        const int64_t timestamp = clock_->time_msec() - *user_ips_max_age_;

        db_pool_->run_interaction(
            "_prune_old_user_ips", [&](LoggingTransaction& txn) {
              txn.execute(sql, {SqlValue(timestamp)});
            });
      });
}

std::map<std::pair<std::string, std::string>, DeviceLastConnectionInfo>
ClientIpWorkerStore::get_last_client_ip_by_device_from_database(
    const std::string& user_id,
    const std::optional<std::string>& device_id) {
  SqlKeyValues keyvalues = {{"user_id", SqlValue(user_id)}};
  if (device_id.has_value()) {
    keyvalues["device_id"] = SqlValue(*device_id);
  }

  auto rows = db_pool_->simple_select_list(
      "devices",
      keyvalues,
      {"user_id", "ip", "user_agent", "device_id", "last_seen"},
      "get_last_client_ip_by_device_from_database");

  std::map<std::pair<std::string, std::string>, DeviceLastConnectionInfo> ret;
  for (const auto& row : rows) {
    const std::string uid = sql_as_str(row[0]);
    const std::string did = sql_as_str(row[3]);
    ret.emplace(
        std::make_pair(uid, did),
        DeviceLastConnectionInfo{
            .user_id = uid,
            .device_id = did,
            .ip = sql_as_opt_str(row[1]),
            .user_agent = sql_as_opt_str(row[2]),
            .last_seen = sql_as_opt_int(row[4]),
        });
  }
  return ret;
}

std::vector<LastConnectionInfo>
ClientIpWorkerStore::get_user_ip_and_agents_from_database(
    const pcp::types::UserID& user,
    int64_t since_ts) {
  const std::string user_id = user.to_string();

  auto rows = db_pool_->run_interaction(
      "get_user_ip_and_agents",
      [&](LoggingTransaction& txn) -> std::vector<SqlRow> {
        txn.execute(
            "SELECT access_token, ip, user_agent, last_seen FROM user_ips "
            "WHERE last_seen >= ? AND user_id = ? "
            "ORDER BY last_seen DESC",
            {SqlValue(since_ts), SqlValue(user_id)});
        return txn.fetchall();
      });

  std::vector<LastConnectionInfo> result;
  result.reserve(rows.size());
  for (const auto& row : rows) {
    result.push_back(LastConnectionInfo{
        .access_token = sql_as_str(row[0]),
        .ip = sql_as_str(row[1]),
        .user_agent = sql_as_str(row[2]),
        .last_seen = sql_as_int(row[3]),
    });
  }
  return result;
}

void ClientIpWorkerStore::populate_monthly_active_users_hook(
    const std::string& user_id) {
  if (populate_mau_callback_) {
    populate_mau_callback_(user_id);
  }
}

void ClientIpWorkerStore::insert_client_ip(
    const std::string& user_id,
    const std::string& access_token,
    const std::string& ip,
    const std::string& user_agent,
    const std::optional<std::string>& device_id,
    std::optional<int64_t> now) {
  // Исключаем sliding-sync proxy, который непрерывно опрашивает /sync без активности пользователя.
  if (user_agent == "sync-v3-proxy-") {
    return;
  }

  const int64_t ts =
      (now.has_value() && *now != 0) ? *now : clock_->time_msec();
  const BatchRowKey key{user_id, access_token, ip};

  auto last_seen = client_ip_last_seen_->get(key);
  if (last_seen.has_value() && (ts - *last_seen) < LAST_SEEN_GRANULARITY) {
    return;
  }

  client_ip_last_seen_->set(key, ts);

  if (update_on_this_worker_) {
    populate_monthly_active_users_hook(user_id);
    std::lock_guard<std::mutex> lock(batch_mutex_);
    batch_row_update_[key] = BatchRowValue{user_agent, device_id, ts};
  } else if (send_user_ip_callback_) {
    send_user_ip_callback_(user_id, access_token, ip, user_agent, device_id, ts);
  }
}

void ClientIpWorkerStore::update_client_ips_batch() {
  pcp::metrics::run_as_background_process(
      "update_client_ips", server_name_, [this]() {
        if (!update_on_this_worker_) {
          throw std::logic_error(
              "This worker is not designated to update client IPs");
        }
        if (!db_pool_->is_running()) {
          return;
        }

        BatchRowMap to_update;
        {
          std::lock_guard<std::mutex> lock(batch_mutex_);
          to_update.swap(batch_row_update_);
        }

        if (!to_update.empty()) {
          db_pool_->run_interaction(
              "_update_client_ips_batch", [&](LoggingTransaction& txn) {
                update_client_ips_batch_txn(txn, to_update);
              });
        }
      });
}

void ClientIpWorkerStore::update_client_ips_batch_txn(
    LoggingTransaction& txn,
    const BatchRowMap& to_update) {
  if (!update_on_this_worker_) {
    throw std::logic_error(
        "This worker is not designated to update client IPs");
  }

  std::vector<SqlParams> user_ips_keys;
  std::vector<SqlParams> user_ips_values;
  std::vector<SqlParams> devices_keys;
  std::vector<SqlParams> devices_values;

  user_ips_keys.reserve(to_update.size());
  user_ips_values.reserve(to_update.size());

  for (const auto& [key, val] : to_update) {
    const auto& [user_id, access_token, ip] = key;
    const auto& [user_agent, device_id, last_seen] = val;

    user_ips_keys.push_back(
        {SqlValue(user_id), SqlValue(access_token), SqlValue(ip)});
    user_ips_values.push_back(
        {SqlValue(user_agent), to_sql_opt_str(device_id), SqlValue(last_seen)});

    if (device_id.has_value() && !device_id->empty()) {
      devices_keys.push_back({SqlValue(user_id), SqlValue(*device_id)});
      devices_values.push_back(
          {SqlValue(user_agent), SqlValue(last_seen), SqlValue(ip)});
    }
  }

  db_pool_->simple_upsert_many_txn(
      txn,
      "user_ips",
      {"user_id", "access_token", "ip"},
      user_ips_keys,
      {"user_agent", "device_id", "last_seen"},
      user_ips_values);

  if (!devices_values.empty()) {
    DatabasePool::simple_update_many_txn(
        txn,
        "devices",
        {"user_id", "device_id"},
        devices_keys,
        {"user_agent", "last_seen", "ip"},
        devices_values);
  }
}

std::map<std::pair<std::string, std::string>, DeviceLastConnectionInfo>
ClientIpWorkerStore::get_last_client_ip_by_device(
    const std::string& user_id,
    const std::optional<std::string>& device_id) {
  auto ret = get_last_client_ip_by_device_from_database(user_id, device_id);
  if (!update_on_this_worker_) {
    return ret;
  }

  std::lock_guard<std::mutex> lock(batch_mutex_);
  for (const auto& [key, val] : batch_row_update_) {
    const auto& [uid, _access_token, ip] = key;
    if (uid != user_id) {
      continue;
    }
    const auto& [user_agent, did, last_seen] = val;
    if (!did.has_value()) {
      continue;
    }
    if (!device_id.has_value() || device_id->empty() || *did == *device_id) {
      ret[{user_id, *did}] = DeviceLastConnectionInfo{
          .user_id = user_id,
          .device_id = *did,
          .ip = ip,
          .user_agent = user_agent,
          .last_seen = last_seen,
      };
    }
  }
  return ret;
}

std::vector<LastConnectionInfo> ClientIpWorkerStore::get_user_ip_and_agents(
    const pcp::types::UserID& user,
    int64_t since_ts) {
  auto rows_from_db = get_user_ip_and_agents_from_database(user, since_ts);
  if (!update_on_this_worker_) {
    return rows_from_db;
  }

  std::map<std::pair<std::string, std::string>, LastConnectionInfo> results;
  for (auto& conn : rows_from_db) {
    const std::pair<std::string, std::string> k{conn.access_token, conn.ip};
    results.insert_or_assign(k, std::move(conn));
  }

  const std::string user_id = user.to_string();
  {
    std::lock_guard<std::mutex> lock(batch_mutex_);
    for (const auto& [key, val] : batch_row_update_) {
      const auto& [uid, access_token, ip] = key;
      if (uid != user_id) {
        continue;
      }
      const auto& [user_agent, _did, last_seen] = val;
      if (last_seen >= since_ts) {
        results[{access_token, ip}] = LastConnectionInfo{
            .access_token = access_token,
            .ip = ip,
            .user_agent = user_agent,
            .last_seen = last_seen,
        };
      }
    }
  }

  std::vector<LastConnectionInfo> out;
  out.reserve(results.size());
  for (auto& [_, info] : results) {
    out.push_back(std::move(info));
  }
  return out;
}

std::optional<int64_t> ClientIpWorkerStore::get_last_seen_for_user_id(
    const std::string& user_id) {
  auto val = db_pool_->simple_select_one_onecol(
      "user_ips",
      {{"user_id", SqlValue(user_id)}},
      "MAX(last_seen)",
      /*allow_none=*/true,
      "get_last_seen_for_user_id");
  if (!val.has_value() || sql_is_null(*val)) {
    return std::nullopt;
  }
  return sql_as_int(*val);
}

ClientIpStore::ClientIpStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<BackgroundUpdater> updates,
    bool start_background_loops,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database, clock, config, cache_invalidation_stream),
      ClientIpWorkerStore(std::move(database),
                          clock,
                          config,
                          std::move(updates),
                          start_background_loops,
                          std::move(cache_invalidation_stream)) {}

// ============================================================================
// Часть 3: Lock, ScopedLock, MultiLockGuard, LockStore
// ============================================================================

Lock::Lock(std::string server_name,
           pcp::util::Clock& clock,
           LockStore& store,
           std::shared_ptr<std::atomic<bool>> store_alive,
           bool read_write,
           std::string lock_name,
           std::string lock_key,
           std::string token)
    : server_name_(std::move(server_name)),
      clock_(&clock),
      store_(&store),
      store_alive_(std::move(store_alive)),
      db_pool_weak_(store.db_pool_ptr()),
      read_write_(read_write),
      lock_name_(std::move(lock_name)),
      lock_key_(std::move(lock_key)),
      token_(std::move(token)),
      table_(read_write ? "worker_read_write_locks" : "worker_locks") {}

Lock::~Lock() {
  std::shared_ptr<pcp::util::LoopingCall> loop_to_stop;
  bool was_dropped = false;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    was_dropped = dropped_;
    loop_to_stop = std::move(looping_call_);
  }

  if (loop_to_stop && loop_to_stop->running()) {
    loop_to_stop->stop();
  }

  if (!was_dropped && store_alive_ &&
      store_alive_->load(std::memory_order_acquire) && clock_ != nullptr &&
      !clock_->is_shutdown()) {
    pcp::logging::get_logger("synapse.storage.databases.main.lock")
        ->errorf("Lock for (%s, %s) dropped without being released",
                 lock_name_.c_str(),
                 lock_key_.c_str());
  }
}

void Lock::start_renewal() {
  std::lock_guard<std::mutex> lock(mutex_);
  if (dropped_ || looping_call_ || clock_ == nullptr || clock_->is_shutdown()) {
    return;
  }
  auto db_weak = db_pool_weak_;
  auto* clk = clock_;
  auto srv = server_name_;
  const bool rw = read_write_;
  auto name = lock_name_;
  auto key = lock_key_;
  auto tok = token_;

  looping_call_ = clock_->looping_call(
      [db_weak, clk, srv, rw, name, key, tok]() {
        Lock::renew_lock(db_weak, clk, srv, rw, name, key, tok);
      },
      LOCK_RENEWAL_INTERVAL.as_secs());
}

void Lock::renew_lock(std::weak_ptr<DatabasePool> db_pool_weak,
                      pcp::util::Clock* clock,
                      std::string server_name,
                      bool read_write,
                      std::string lock_name,
                      std::string lock_key,
                      std::string token) {
  pcp::metrics::run_as_background_process(
      "Lock._renew", server_name, [&]() {
        auto pool = db_pool_weak.lock();
        if (!pool || !pool->is_running() || clock == nullptr) {
          return;
        }
        const std::string_view table =
            read_write ? "worker_read_write_locks" : "worker_locks";
        pool->simple_update(
            table,
            {
                {"lock_name", SqlValue(lock_name)},
                {"lock_key", SqlValue(lock_key)},
                {"token", SqlValue(token)},
            },
            {{"last_renewed_ts", SqlValue(clock->time_msec())}},
            "renew_lock");
      });
}

void Lock::enter() {
  std::lock_guard<std::mutex> lock(mutex_);
  if (dropped_) {
    throw std::logic_error("Cannot reuse a Lock object");
  }
}

bool Lock::is_still_valid() const {
  auto pool = db_pool_weak_.lock();
  if (!pool || clock_ == nullptr) {
    return false;
  }
  auto last_renewed = pool->simple_select_one_onecol(
      table_,
      {
          {"lock_name", SqlValue(lock_name_)},
          {"lock_key", SqlValue(lock_key_)},
          {"token", SqlValue(token_)},
      },
      "last_renewed_ts",
      /*allow_none=*/true,
      "is_lock_still_valid");
  if (!last_renewed.has_value() || sql_is_null(*last_renewed)) {
    return false;
  }
  return (clock_->time_msec() - LOCK_TIMEOUT.as_millis()) <
         sql_as_int(*last_renewed);
}

bool Lock::is_dropped() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return dropped_;
}

void Lock::release() {
  std::shared_ptr<pcp::util::LoopingCall> loop_to_stop;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (dropped_) {
      return;
    }
    dropped_ = true;
    loop_to_stop = std::move(looping_call_);
  }

  if (loop_to_stop && loop_to_stop->running()) {
    loop_to_stop->stop();
  }

  if (auto pool = db_pool_weak_.lock(); pool && pool->is_running()) {
    pool->simple_delete(
        table_,
        {
            {"lock_name", SqlValue(lock_name_)},
            {"lock_key", SqlValue(lock_key_)},
            {"token", SqlValue(token_)},
        },
        "drop_lock");
  }

  if (store_ != nullptr && store_alive_ &&
      store_alive_->load(std::memory_order_acquire)) {
    store_->unregister_live_lock(read_write_, lock_name_, lock_key_, token_);
  }
}

ScopedLock::ScopedLock(std::shared_ptr<Lock> lock) : lock_(std::move(lock)) {
  if (lock_) {
    lock_->enter();
  }
}

ScopedLock::~ScopedLock() noexcept {
  try {
    release();
  } catch (...) {
  }
}

ScopedLock::ScopedLock(ScopedLock&& other) noexcept
    : lock_(std::move(other.lock_)) {}

ScopedLock& ScopedLock::operator=(ScopedLock&& other) noexcept {
  if (this != &other) {
    try {
      release();
    } catch (...) {
    }
    lock_ = std::move(other.lock_);
  }
  return *this;
}

void ScopedLock::release() {
  if (lock_) {
    auto tmp = std::move(lock_);
    tmp->release();
  }
}

MultiLockGuard::MultiLockGuard(std::vector<std::shared_ptr<Lock>> locks)
    : locks_(std::move(locks)) {
  for (const auto& lock : locks_) {
    if (lock) {
      lock->enter();
    }
  }
}

MultiLockGuard::~MultiLockGuard() noexcept {
  try {
    release_all();
  } catch (...) {
  }
}

MultiLockGuard::MultiLockGuard(MultiLockGuard&& other) noexcept
    : locks_(std::move(other.locks_)) {}

MultiLockGuard& MultiLockGuard::operator=(MultiLockGuard&& other) noexcept {
  if (this != &other) {
    try {
      release_all();
    } catch (...) {
    }
    locks_ = std::move(other.locks_);
  }
  return *this;
}

void MultiLockGuard::release_all() {
  auto to_release = std::move(locks_);
  locks_.clear();
  for (auto it = to_release.rbegin(); it != to_release.rend(); ++it) {
    if (*it) {
      (*it)->release();
    }
  }
}

LockStore::LockStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    bool start_background_loops,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      instance_name_(config_ != nullptr
                         ? config_->worker.instance_name
                         : std::string(config::MAIN_PROCESS_INSTANCE_NAME)),
      alive_(std::make_shared<std::atomic<bool>>(true)) {
  if (start_background_loops && clock_ != nullptr) {
    std::weak_ptr<std::atomic<bool>> weak_alive = alive_;
    shutdown_trigger_id_ = clock_->add_system_event_trigger(
        "before", "shutdown", [this, weak_alive]() {
          auto flag = weak_alive.lock();
          if (!flag || !flag->load(std::memory_order_acquire)) {
            return;
          }
          on_shutdown();
        });

    reap_loop_ = clock_->looping_call(
        [this, weak_alive]() {
          auto flag = weak_alive.lock();
          if (!flag || !flag->load(std::memory_order_acquire)) {
            return;
          }
          reap_stale_read_write_locks();
        },
        LOCK_REAP_INTERVAL.as_secs());
  }
}

LockStore::~LockStore() {
  try {
    on_shutdown();
  } catch (...) {
  }
}

void LockStore::on_shutdown() {
  const bool was_alive = alive_->exchange(false, std::memory_order_acq_rel);
  if (reap_loop_) {
    reap_loop_->stop();
    reap_loop_.reset();
  }
  if (shutdown_trigger_id_ != 0 && clock_ != nullptr) {
    clock_->remove_system_event_trigger(shutdown_trigger_id_);
    shutdown_trigger_id_ = 0;
  }
  if (!was_alive) {
    return;
  }

  pcp::metrics::run_as_background_process(
      "LockStore._on_shutdown", server_name_, [this]() {
        auto log = pcp::logging::get_logger("synapse.storage.databases.main.lock");
        log->info("Dropping held locks due to shutdown");

        // Делаем копию живых ссылок, т.к. release() модифицирует словари.
        std::vector<std::shared_ptr<Lock>> locks;
        {
          std::lock_guard<std::mutex> lock(locks_mutex_);
          for (const auto& [_, weak_lock] : live_lock_tokens_) {
            if (auto locked = weak_lock.lock()) {
              locks.push_back(std::move(locked));
            }
          }
          for (const auto& [_, weak_lock] : live_read_write_lock_tokens_) {
            if (auto locked = weak_lock.lock()) {
              locks.push_back(std::move(locked));
            }
          }
          live_lock_tokens_.clear();
          live_read_write_lock_tokens_.clear();
        }

        for (const auto& l : locks) {
          l->release();
        }

        log->info("Dropped locks due to shutdown");
      });
}

void LockStore::unregister_live_lock(bool read_write,
                                     const std::string& lock_name,
                                     const std::string& lock_key,
                                     const std::string& token) {
  std::lock_guard<std::mutex> lock(locks_mutex_);
  if (read_write) {
    live_read_write_lock_tokens_.erase({lock_name, lock_key, token});
  } else {
    live_lock_tokens_.erase({lock_name, lock_key});
  }
}

std::shared_ptr<Lock> LockStore::try_acquire_lock(const std::string& lock_name,
                                                  const std::string& lock_key) {
  const std::pair<std::string, std::string> key{lock_name, lock_key};
  {
    std::lock_guard<std::mutex> lock(locks_mutex_);
    if (!acquiring_locks_.insert(key).second) {
      return nullptr;
    }
  }

  struct AcquiringGuard {
    LockStore* store;
    std::pair<std::string, std::string> key;
    ~AcquiringGuard() noexcept {
      std::lock_guard<std::mutex> lock(store->locks_mutex_);
      store->acquiring_locks_.erase(key);
    }
  } guard{this, key};

  return try_acquire_lock_inner(lock_name, lock_key);
}

std::shared_ptr<Lock> LockStore::try_acquire_lock_inner(
    const std::string& lock_name,
    const std::string& lock_key) {
  std::shared_ptr<Lock> existing;
  {
    std::lock_guard<std::mutex> lock(locks_mutex_);
    auto it = live_lock_tokens_.find({lock_name, lock_key});
    if (it != live_lock_tokens_.end()) {
      existing = it->second.lock();
    }
  }
  if (existing && existing->is_still_valid()) {
    return nullptr;
  }

  const int64_t now = clock_->time_msec();
  const std::string token = pcp::util::random_string(6);

  const bool did_lock = db_pool_->run_interaction(
      "try_acquire_lock",
      [&](LoggingTransaction& txn) -> bool {
        // Захватываем блокировку, если: а) строки ещё нет, б) существующая строка истекла
        // по LOCK_TIMEOUT, или в) строка принадлежит нашему же инстансу (после рестарта).
        constexpr std::string_view sql =
            "INSERT INTO worker_locks "
            "(lock_name, lock_key, instance_name, token, last_renewed_ts) "
            "VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT (lock_name, lock_key) "
            "DO UPDATE "
            "SET token = EXCLUDED.token, "
            "    instance_name = EXCLUDED.instance_name, "
            "    last_renewed_ts = EXCLUDED.last_renewed_ts "
            "WHERE worker_locks.last_renewed_ts < ? "
            "   OR worker_locks.instance_name = EXCLUDED.instance_name";
        txn.execute(sql,
                    {
                        SqlValue(lock_name),
                        SqlValue(lock_key),
                        SqlValue(instance_name_),
                        SqlValue(token),
                        SqlValue(now),
                        SqlValue(now - LOCK_TIMEOUT.as_millis()),
                    });
        return txn.rowcount() > 0;
      },
      /*db_autocommit=*/true);

  if (!did_lock) {
    return nullptr;
  }

  auto lock = std::make_shared<Lock>(server_name_,
                                     *clock_,
                                     *this,
                                     alive_,
                                     /*read_write=*/false,
                                     lock_name,
                                     lock_key,
                                     token);
  lock->start_renewal();

  {
    std::lock_guard<std::mutex> guard(locks_mutex_);
    live_lock_tokens_[{lock_name, lock_key}] = lock;
  }

  return lock;
}

std::shared_ptr<Lock> LockStore::try_acquire_read_write_lock(
    const std::string& lock_name,
    const std::string& lock_key,
    bool write) {
  try {
    return db_pool_->run_interaction(
        "try_acquire_read_write_lock",
        [&](LoggingTransaction& txn) {
          return try_acquire_read_write_lock_txn(
              txn, lock_name, lock_key, write);
        },
        /*db_autocommit=*/true);
  } catch (const IntegrityError&) {
    return nullptr;
  }
}

std::shared_ptr<Lock> LockStore::try_acquire_read_write_lock_txn(
    LoggingTransaction& txn,
    const std::string& lock_name,
    const std::string& lock_key,
    bool write) {
  const int64_t now = clock_->time_msec();
  const std::string token = pcp::util::random_string(6);

  DatabasePool::simple_insert_txn(
      txn,
      "worker_read_write_locks",
      {
          {"lock_name", SqlValue(lock_name)},
          {"lock_key", SqlValue(lock_key)},
          {"write_lock", SqlValue(write)},
          {"instance_name", SqlValue(instance_name_)},
          {"token", SqlValue(token)},
          {"last_renewed_ts", SqlValue(now)},
      });

  auto lock = std::make_shared<Lock>(server_name_,
                                     *clock_,
                                     *this,
                                     alive_,
                                     /*read_write=*/true,
                                     lock_name,
                                     lock_key,
                                     token);

  std::weak_ptr<Lock> weak_lock = lock;
  std::weak_ptr<std::atomic<bool>> weak_alive = alive_;
  txn.call_after([this, lock_name, lock_key, token, weak_lock, weak_alive]() {
    auto flag = weak_alive.lock();
    if (!flag || !flag->load(std::memory_order_acquire)) {
      return;
    }
    if (auto locked = weak_lock.lock()) {
      {
        std::lock_guard<std::mutex> guard(locks_mutex_);
        live_read_write_lock_tokens_[{lock_name, lock_key, token}] = locked;
      }
      locked->start_renewal();
    }
  });

  return lock;
}

std::optional<MultiLockGuard> LockStore::try_acquire_multi_read_write_lock(
    const std::vector<std::pair<std::string, std::string>>& lock_names,
    bool write) {
  try {
    auto locks = db_pool_->run_interaction(
        "try_acquire_multi_read_write_lock",
        [&](LoggingTransaction& txn) {
          return try_acquire_multi_read_write_lock_txn(txn, lock_names, write);
        });
    return MultiLockGuard(std::move(locks));
  } catch (const IntegrityError&) {
    return std::nullopt;
  }
}

std::vector<std::shared_ptr<Lock>>
LockStore::try_acquire_multi_read_write_lock_txn(
    LoggingTransaction& txn,
    const std::vector<std::pair<std::string, std::string>>& lock_names,
    bool write) {
  std::vector<std::shared_ptr<Lock>> locks;
  locks.reserve(lock_names.size());
  for (const auto& [lock_name, lock_key] : lock_names) {
    locks.push_back(
        try_acquire_read_write_lock_txn(txn, lock_name, lock_key, write));
  }
  return locks;
}

void LockStore::reap_stale_read_write_locks() {
  pcp::metrics::run_as_background_process(
      "_reap_stale_read_write_locks", server_name_, [this]() {
        if (!db_pool_->is_running()) {
          return;
        }
        constexpr std::string_view delete_sql =
            "DELETE FROM worker_read_write_locks "
            "WHERE last_renewed_ts < ?";
        db_pool_->run_interaction(
            "_reap_stale_read_write_locks",
            [&](LoggingTransaction& txn) {
              txn.execute(delete_sql,
                          {SqlValue(clock_->time_msec() -
                                    LOCK_TIMEOUT.as_millis())});
              if (txn.rowcount() > 0) {
                pcp::logging::get_logger("synapse.storage.databases.main.lock")
                    ->infof("Reaped %lld stale locks",
                            static_cast<long long>(txn.rowcount()));
              }
            },
            /*db_autocommit=*/true);
      });
}

}  // namespace pcp::storage::main
