#include "pcp/storage/databases/main/profile_filtering_tags.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/util/canonical_json.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <stdexcept>
#include <utility>

namespace pcp::storage::main {

namespace {

// Проверяет, принадлежит ли текущий инстанс списку писателей потока.
bool instance_in_list(const std::string& instance_name,
                      const std::vector<std::string>& writers) {
  return std::find(writers.begin(), writers.end(), instance_name) != writers.end();
}

// Формирует параметры MultiWriterIdGenerator для потока profile_updates.
util::MultiWriterIdGeneratorOptions make_profile_updates_id_gen_options(
    const std::string& server_name,
    const std::string& instance_name,
    const std::vector<std::string>& writers,
    util::NotifyReplicationCallback notify_replication) {
  return util::MultiWriterIdGeneratorOptions{
      .stream_name = std::string(PROFILE_UPDATES_STREAM_NAME),
      .server_name = server_name,
      .instance_name = instance_name,
      .tables =
          {
              util::StreamTableSpec{"profile_updates", "instance_name", "stream_id"},
          },
      .sequence_name = "profile_updates_sequence",
      .writers = writers,
      .positive = true,
      .notify_replication = std::move(notify_replication),
  };
}

// Проверяет допустимость имени поля для формирования JSON-пути $."<field_name>".
void validate_profile_field_path_name(std::string_view field_name) {
  if (field_name.empty() || field_name.find('"') != std::string_view::npos ||
      field_name.find('\\') != std::string_view::npos ||
      field_name.find('\0') != std::string_view::npos) {
    throw pcp::api::StoreError(
        400, "Invalid profile field name", pcp::api::Codes::INVALID_PARAM);
  }
}

// Декодирует JSON-массив имён полей из столбца affected_fields в множество строк.
std::optional<std::set<std::string>> parse_affected_fields(
    const SqlValue& db_val,
    const std::optional<std::set<std::string>>& filter_fields = std::nullopt) {
  if (sql_is_null(db_val)) {
    return std::nullopt;
  }
  const pcp::Json parsed = db_to_json(db_val);
  std::set<std::string> fields;
  if (parsed.is_array()) {
    for (const auto& elem : parsed) {
      if (!elem.is_string()) {
        continue;
      }
      const auto& name = elem.get_ref<const std::string&>();
      if (!filter_fields.has_value() || filter_fields->contains(name)) {
        fields.insert(name);
      }
    }
  }
  return fields;
}

// Строгий разбор filter_id из строки (аналог int(filter_id) в filtering.py).
int64_t parse_filter_id_strict(std::string_view raw) {
  std::size_t start = 0;
  std::size_t end = raw.size();
  while (start < end &&
         std::isspace(static_cast<unsigned char>(raw[start])) != 0) {
    ++start;
  }
  while (end > start &&
         std::isspace(static_cast<unsigned char>(raw[end - 1])) != 0) {
    --end;
  }
  std::string_view trimmed = raw.substr(start, end - start);
  if (trimmed.empty()) {
    throw pcp::api::SynapseError(
        400, "Invalid filter ID", pcp::api::Codes::INVALID_PARAM);
  }
  if (trimmed.front() == '+') {
    trimmed.remove_prefix(1);
    if (trimmed.empty() || trimmed.front() == '-' || trimmed.front() == '+') {
      throw pcp::api::SynapseError(
          400, "Invalid filter ID", pcp::api::Codes::INVALID_PARAM);
    }
  }

  int64_t value = 0;
  const char* begin = trimmed.data();
  const char* stop = trimmed.data() + trimmed.size();
  const auto [ptr, ec] = std::from_chars(begin, stop, value, 10);
  if (ec != std::errc{} || ptr != stop) {
    throw pcp::api::SynapseError(
        400, "Invalid filter ID", pcp::api::Codes::INVALID_PARAM);
  }
  return value;
}

// Сохраняет progress_json фонового обновления через BackgroundUpdater или прямой SQL.
void save_bg_update_progress_txn(LoggingTransaction& txn,
                                 const std::shared_ptr<BackgroundUpdater>& updates,
                                 std::string_view update_name,
                                 const pcp::Json& progress) {
  if (updates) {
    updates->background_update_progress_txn(txn, update_name, progress);
  } else {
    txn.execute(
        "UPDATE background_updates SET progress_json = ? WHERE update_name = ?",
        {SqlValue(pcp::util::encode_json(progress)),
         SqlValue(std::string(update_name))});
  }
}

// Завершает фоновое обновление через BackgroundUpdater или прямой SQL.
void finish_bg_update(DatabasePool& db_pool,
                      const std::shared_ptr<BackgroundUpdater>& updates,
                      std::string_view update_name) {
  if (updates) {
    updates->end_background_update(update_name);
  } else {
    (void)db_pool.simple_delete(
        "background_updates",
        SqlKeyValues{{"update_name", SqlValue(std::string(update_name))}},
        "end_background_update");
  }
}

// Преобразует CacheKey в вектор строк для TreeLruCache.
std::vector<std::string> key_to_strings(const CacheKey& key) {
  std::vector<std::string> out;
  out.reserve(key.size());
  for (const auto& v : key) {
    out.push_back(sql_as_str(v));
  }
  return out;
}

}  // namespace

// ============================================================================
// Часть 1: ProfileWorkerStore и ProfileStore
// ============================================================================

ProfileWorkerStore::ProfileWorkerStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<BackgroundUpdater> updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      instance_name_(config.worker.instance_name),
      include_profile_updates_in_sync_(
          config.server.include_profile_updates_in_sync),
      is_events_writer_(
          instance_in_list(config.worker.instance_name,
                           config.worker.writers.events)),
      updates_(std::move(updates)) {
  auto id_gen_opts = make_profile_updates_id_gen_options(
      server_name_,
      instance_name_,
      config.worker.writers.events,
      std::move(notify_replication));

  if (db_conn != nullptr) {
    profile_updates_id_gen_ = std::make_unique<util::MultiWriterIdGenerator>(
        *db_conn, db_pool_.get(), std::move(id_gen_opts));
  } else {
    db_pool_->run_with_connection([&](LoggingDatabaseConnection& conn) {
      profile_updates_id_gen_ = std::make_unique<util::MultiWriterIdGenerator>(
          conn, db_pool_.get(), std::move(id_gen_opts));
    });
  }

  if (updates_) {
    register_background_updates(*updates_);
  }
}

ProfileWorkerStore::ProfileWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<BackgroundUpdater> updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : ProfileWorkerStore(std::move(database),
                         nullptr,
                         clock,
                         config,
                         std::move(updates),
                         std::move(cache_invalidation_stream),
                         std::move(notify_replication)) {}

void ProfileWorkerStore::register_background_updates(BackgroundUpdater& updates) {
  updates.register_background_index_update(
      "profiles_full_user_id_key_idx",
      "profiles_full_user_id_key",
      "profiles",
      {"full_user_id"},
      std::nullopt,
      /*unique=*/true);

  updates.register_background_update_handler(
      "populate_full_user_id_profiles",
      [this](const pcp::Json& progress, int64_t batch_size) -> int64_t {
        return this->populate_full_user_id_profiles(progress, batch_size);
      });
}

void ProfileWorkerStore::set_background_updater(
    std::shared_ptr<BackgroundUpdater> updates) {
  updates_ = std::move(updates);
  if (updates_) {
    register_background_updates(*updates_);
  }
}

bool ProfileWorkerStore::is_mine_id(std::string_view user_id) const noexcept {
  const std::size_t colon = user_id.find(':');
  if (colon == std::string_view::npos) {
    return false;
  }
  return user_id.substr(colon + 1) == server_name_;
}

int64_t ProfileWorkerStore::populate_full_user_id_profiles(
    pcp::Json progress, int64_t /*batch_size*/) {
  std::string lower_bound_id;
  if (progress.is_object()) {
    const auto it = progress.find("lower_bound_id");
    if (it != progress.end() && it->is_string()) {
      lower_bound_id = it->get<std::string>();
    }
  } else {
    progress = pcp::Json::object();
  }

  const auto upper_bound_id = db_pool_->run_interaction(
      "populate_full_user_id_profiles",
      [&lower_bound_id](LoggingTransaction& txn) -> std::optional<std::string> {
        txn.execute(
            "SELECT user_id FROM profiles "
            "WHERE user_id > ? "
            "ORDER BY user_id "
            "LIMIT 1 OFFSET 1000",
            {SqlValue(lower_bound_id)});
        const auto res = txn.fetchone();
        if (res.has_value() && !res->empty() && !sql_is_null((*res)[0])) {
          return sql_as_str((*res)[0]);
        }
        return std::nullopt;
      });

  const std::string domain_suffix = ":" + server_name_;

  if (!upper_bound_id.has_value()) {
    db_pool_->run_interaction(
        "populate_full_user_id_profiles",
        [this, &domain_suffix, &lower_bound_id](LoggingTransaction& txn) {
          txn.execute(
              "UPDATE profiles "
              "SET full_user_id = '@' || user_id || ? "
              "WHERE ? < user_id AND full_user_id IS NULL",
              {SqlValue(domain_suffix), SqlValue(lower_bound_id)});

          if (database_engine_->is_postgres()) {
            txn.execute(
                "ALTER TABLE profiles VALIDATE CONSTRAINT full_user_id_not_null");
          }
        });

    finish_bg_update(*db_pool_, updates_, "populate_full_user_id_profiles");
    return 1;
  }

  db_pool_->run_interaction(
      "populate_full_user_id_profiles",
      [&domain_suffix, &lower_bound_id, &upper_bound_id](LoggingTransaction& txn) {
        txn.execute(
            "UPDATE profiles "
            "SET full_user_id = '@' || user_id || ? "
            "WHERE ? < user_id AND user_id <= ? AND full_user_id IS NULL",
            {SqlValue(domain_suffix),
             SqlValue(lower_bound_id),
             SqlValue(*upper_bound_id)});
      });

  progress["lower_bound_id"] = *upper_bound_id;

  db_pool_->run_interaction(
      "populate_full_user_id_profiles",
      [this, &progress](LoggingTransaction& txn) {
        save_bg_update_progress_txn(
            txn, updates_, "populate_full_user_id_profiles", progress);
      });

  return 50;
}

void ProfileWorkerStore::process_replication_position(
    std::string_view stream_name,
    std::string_view instance_name,
    int64_t token) {
  if (stream_name == PROFILE_UPDATES_STREAM_NAME) {
    profile_updates_id_gen_->advance(instance_name, token);
  }
  SQLBaseStore::process_replication_position(stream_name, instance_name, token);
}

ProfileInfo ProfileWorkerStore::get_profileinfo(
    const pcp::types::UserID& user_id) {
  const auto profile = db_pool_->simple_select_one(
      "profiles",
      SqlKeyValues{{"full_user_id", SqlValue(user_id.to_string())}},
      {"displayname", "avatar_url"},
      /*allow_none=*/true,
      "get_profileinfo");

  if (!profile.has_value() || profile->size() < 2) {
    return ProfileInfo{std::nullopt, std::nullopt};
  }

  return ProfileInfo{
      .avatar_url = sql_as_opt_str((*profile)[1]),
      .display_name = sql_as_opt_str((*profile)[0]),
  };
}

std::optional<std::string> ProfileWorkerStore::get_profile_displayname(
    const pcp::types::UserID& user_id) {
  const auto val = db_pool_->simple_select_one_onecol(
      "profiles",
      SqlKeyValues{{"full_user_id", SqlValue(user_id.to_string())}},
      "displayname",
      /*allow_none=*/false,
      "get_profile_displayname");
  if (!val.has_value()) {
    return std::nullopt;
  }
  return sql_as_opt_str(*val);
}

std::optional<std::string> ProfileWorkerStore::get_profile_avatar_url(
    const pcp::types::UserID& user_id) {
  const auto val = db_pool_->simple_select_one_onecol(
      "profiles",
      SqlKeyValues{{"full_user_id", SqlValue(user_id.to_string())}},
      "avatar_url",
      /*allow_none=*/false,
      "get_profile_avatar_url");
  if (!val.has_value()) {
    return std::nullopt;
  }
  return sql_as_opt_str(*val);
}

pcp::Json ProfileWorkerStore::get_profile_field(
    const pcp::types::UserID& user_id, const std::string& field_name) {
  validate_profile_field_path_name(field_name);
  const std::string field_path = "$.\"" + field_name + "\"";

  return db_pool_->run_interaction(
      "get_profile_field",
      [this, &user_id, &field_name, &field_path](
          LoggingTransaction& txn) -> pcp::Json {
        if (database_engine_->is_postgres()) {
          txn.execute(
              "SELECT JSONB_PATH_EXISTS(fields, ?), JSONB_EXTRACT_PATH(fields, ?) "
              "FROM profiles "
              "WHERE user_id = ?",
              {SqlValue(field_path),
               SqlValue(field_name),
               SqlValue(user_id.localpart)});

          const auto row = txn.fetchone();
          if (!row.has_value() || row->size() < 2) {
            throw pcp::api::StoreError(404, "No row found");
          }

          // Проверяем exists до чтения value, чтобы отличить отсутствующий ключ от JSON null.
          if (sql_is_null((*row)[0]) || !sql_as_bool((*row)[0])) {
            throw pcp::api::StoreError(404, "No row found");
          }
          return db_to_json((*row)[1]);
        }

        txn.execute(
            "SELECT JSON_TYPE(fields, ?), JSON_EXTRACT(fields, ?) "
            "FROM profiles "
            "WHERE user_id = ?",
            {SqlValue(field_path),
             SqlValue(field_path),
             SqlValue(user_id.localpart)});

        const auto row = txn.fetchone();
        if (!row.has_value() || row->size() < 2) {
          throw pcp::api::StoreError(404, "No row found");
        }

        if (sql_is_null((*row)[0])) {
          throw pcp::api::StoreError(404, "No row found");
        }

        const std::string value_type = sql_as_str((*row)[0]);
        if (value_type.empty()) {
          throw pcp::api::StoreError(404, "No row found");
        }

        if (value_type == "null") {
          return pcp::Json(nullptr);
        }
        if (value_type == "true") {
          return pcp::Json(true);
        }
        if (value_type == "false") {
          return pcp::Json(false);
        }
        if (value_type == "object" || value_type == "array") {
          return db_to_json((*row)[1]);
        }
        if (value_type == "integer") {
          return pcp::Json(sql_as_int((*row)[1]));
        }
        if (value_type == "real") {
          return pcp::Json(sql_as_double((*row)[1]));
        }
        if (value_type == "text") {
          return pcp::Json(sql_as_str((*row)[1]));
        }
        return sql_to_json((*row)[1]);
      });
}

pcp::Json ProfileWorkerStore::get_profile_fields(
    const pcp::types::UserID& user_id) {
  const auto result = db_pool_->simple_select_one_onecol(
      "profiles",
      SqlKeyValues{{"full_user_id", SqlValue(user_id.to_string())}},
      "fields",
      /*allow_none=*/false,
      "get_profile_fields");

  if (!result.has_value() || sql_is_null(*result)) {
    return pcp::Json::object();
  }
  pcp::Json parsed = db_to_json(*result);
  if (!parsed.is_object()) {
    return pcp::Json::object();
  }
  return parsed;
}

int64_t ProfileWorkerStore::get_max_profile_updates_stream_id() const {
  return profile_updates_id_gen_->get_current_token();
}

std::vector<ProfileUpdate> ProfileWorkerStore::get_updated_profile_updates(
    int64_t from_id, int64_t to_id, int64_t limit) {
  if (from_id >= to_id) {
    return {};
  }

  return db_pool_->run_interaction(
      "get_updated_profile_updates",
      [from_id, to_id, limit](LoggingTransaction& txn) {
        txn.execute(
            "SELECT stream_id, user_id, action, affected_fields "
            "FROM profile_updates "
            "WHERE ? < stream_id AND stream_id <= ? "
            "ORDER BY stream_id ASC LIMIT ?",
            {SqlValue(from_id), SqlValue(to_id), SqlValue(limit)});

        std::vector<ProfileUpdate> updates;
        for (const auto& row : txn.fetchall()) {
          if (row.size() >= 4) {
            updates.push_back(ProfileUpdate{
                .stream_id = sql_as_int(row[0]),
                .user_id = sql_as_str(row[1]),
                .action = sql_as_str(row[2]),
                .affected_fields = parse_affected_fields(row[3]),
            });
          }
        }
        return updates;
      });
}

std::vector<ProfileUpdate> ProfileWorkerStore::get_profile_updates_for_fields(
    int64_t from_id,
    int64_t to_id,
    const std::set<std::string>& field_names) {
  if (from_id >= to_id || field_names.empty()) {
    return {};
  }

  const std::vector<std::string> field_vec(field_names.begin(), field_names.end());

  return db_pool_->run_interaction(
      "get_profile_updates_for_fields",
      [from_id, to_id, &field_names, &field_vec](LoggingTransaction& txn) {
        auto [wanted_clause, wanted_args] = make_in_list_sql_clause(
            txn.database_engine(), "field_names.value", field_vec);

        const std::string all_fields_expr =
            txn.database_engine().is_postgres()
                ? "jsonb_array_elements_text(affected_fields) AS field_names(value)"
                : "json_each(affected_fields) AS field_names";

        const std::string sql =
            "SELECT stream_id, user_id, action, affected_fields "
            "FROM profile_updates "
            "WHERE ? < stream_id AND stream_id <= ? "
            "AND ((EXISTS (SELECT 1 FROM " +
            all_fields_expr + " WHERE " + wanted_clause +
            ")) OR action != ?) "
            "ORDER BY stream_id ASC";

        SqlParams params;
        params.reserve(3 + wanted_args.size());
        params.emplace_back(from_id);
        params.emplace_back(to_id);
        params.insert(params.end(), wanted_args.begin(), wanted_args.end());
        params.emplace_back(
            std::string(pcp::api::to_string(pcp::api::ProfileUpdateAction::UPDATE)));

        txn.execute(sql, params);

        std::vector<ProfileUpdate> updates;
        for (const auto& row : txn.fetchall()) {
          if (row.size() >= 4) {
            updates.push_back(ProfileUpdate{
                .stream_id = sql_as_int(row[0]),
                .user_id = sql_as_str(row[1]),
                .action = sql_as_str(row[2]),
                .affected_fields = parse_affected_fields(row[3], field_names),
            });
          }
        }
        return updates;
      });
}

std::vector<ProfileUpdate>
ProfileWorkerStore::get_profile_updates_for_user_and_fields(
    int64_t from_id,
    int64_t to_id,
    const std::string& user_id,
    const std::optional<std::set<std::string>>& field_names,
    const std::optional<std::set<std::string>>& include_users) {
  if (from_id >= to_id) {
    return {};
  }
  if (field_names.has_value() && field_names->empty()) {
    return {};
  }
  if (include_users.has_value() && include_users->empty()) {
    // Все обновления отфильтрованы ленивой загрузкой участников.
    return {};
  }

  return db_pool_->run_interaction(
      "get_profile_updates_for_user_and_fields",
      [from_id, to_id, &user_id, &field_names, &include_users](
          LoggingTransaction& txn) {
        std::string field_clause;
        SqlParams field_args;
        if (!field_names.has_value()) {
          field_clause = "pu.affected_fields IS NOT NULL";
        } else {
          const std::vector<std::string> fvec(
              field_names->begin(), field_names->end());
          auto [in_clause, in_args] = make_in_list_sql_clause(
              txn.database_engine(), "field_names.value", fvec);
          field_args = std::move(in_args);

          const std::string all_fields_expr =
              txn.database_engine().is_postgres()
                  ? "jsonb_array_elements_text(pu.affected_fields) AS field_names(value)"
                  : "json_each(pu.affected_fields) AS field_names";

          field_clause = "(EXISTS (SELECT 1 FROM " + all_fields_expr +
                         " WHERE " + in_clause + "))";
        }

        std::string user_clause;
        SqlParams user_args;
        if (include_users.has_value()) {
          const std::vector<std::string> uvec(
              include_users->begin(), include_users->end());
          auto [u_clause, u_args] = make_in_list_sql_clause(
              txn.database_engine(), "pu.user_id", uvec);
          user_clause = "AND " + u_clause + " ";
          user_args = std::move(u_args);
        }

        const std::string sql =
            "SELECT pu.stream_id, pu.user_id, pu.action, pu.affected_fields "
            "FROM profile_updates AS pu "
            "INNER JOIN profile_updates_per_user AS puf "
            "ON pu.stream_id = puf.stream_id "
            "WHERE ? < pu.stream_id AND pu.stream_id <= ? "
            "AND puf.user_id = ? " +
            user_clause + "AND (" + field_clause +
            " OR pu.action != ?) "
            "ORDER BY pu.stream_id ASC";

        SqlParams params;
        params.reserve(4 + user_args.size() + field_args.size());
        params.emplace_back(from_id);
        params.emplace_back(to_id);
        params.emplace_back(user_id);
        params.insert(params.end(), user_args.begin(), user_args.end());
        params.insert(params.end(), field_args.begin(), field_args.end());
        params.emplace_back(
            std::string(pcp::api::to_string(pcp::api::ProfileUpdateAction::UPDATE)));

        txn.execute(sql, params);

        std::vector<ProfileUpdate> updates;
        for (const auto& row : txn.fetchall()) {
          if (row.size() >= 4) {
            updates.push_back(ProfileUpdate{
                .stream_id = sql_as_int(row[0]),
                .user_id = sql_as_str(row[1]),
                .action = sql_as_str(row[2]),
                .affected_fields = parse_affected_fields(row[3], field_names),
            });
          }
        }
        return updates;
      });
}

std::map<std::string, pcp::Json> ProfileWorkerStore::get_profile_data_for_users(
    const std::set<std::string>& user_ids,
    const std::optional<std::set<std::string>>& field_names) {
  if (user_ids.empty()) {
    return {};
  }

  SqlParams id_params;
  id_params.reserve(user_ids.size());
  for (const auto& uid : user_ids) {
    id_params.emplace_back(uid);
  }

  const auto rows = db_pool_->simple_select_many_batch(
      "profiles",
      "full_user_id",
      id_params,
      {"full_user_id", "displayname", "avatar_url", "fields"},
      {},
      "get_profile_data_for_users");

  std::map<std::string, pcp::Json> results;
  for (const auto& row : rows) {
    if (row.size() < 4) {
      continue;
    }
    const std::string full_user_id = sql_as_str(row[0]);
    const auto displayname = sql_as_opt_str(row[1]);
    const auto avatar_url = sql_as_opt_str(row[2]);

    pcp::Json user_fields = pcp::Json::object();
    if (!sql_is_null(row[3])) {
      pcp::Json parsed = db_to_json(row[3]);
      if (parsed.is_object()) {
        user_fields = std::move(parsed);
      }
    }

    // NULL в displayname и avatar_url трактуется как отсутствие поля (как и для custom fields).
    if (displayname.has_value()) {
      user_fields[std::string(pcp::api::ProfileFields::DISPLAYNAME)] = *displayname;
    }
    if (avatar_url.has_value()) {
      user_fields[std::string(pcp::api::ProfileFields::AVATAR_URL)] = *avatar_url;
    }

    if (field_names.has_value()) {
      pcp::Json filtered = pcp::Json::object();
      for (auto it = user_fields.begin(); it != user_fields.end(); ++it) {
        if (field_names->contains(it.key())) {
          filtered[it.key()] = it.value();
        }
      }
      user_fields = std::move(filtered);
    }

    if (!user_fields.empty()) {
      results.emplace(full_user_id, std::move(user_fields));
    }
  }

  return results;
}

void ProfileWorkerStore::create_profile(const pcp::types::UserID& user_id) {
  (void)db_pool_->simple_upsert(
      "profiles",
      SqlKeyValues{{"full_user_id", SqlValue(user_id.to_string())}},
      SqlKeyValues{},
      SqlKeyValues{{"user_id", SqlValue(user_id.localpart)}},
      "",
      "create_profile");
}

void ProfileWorkerStore::check_profile_size_txn(
    LoggingTransaction& txn,
    const pcp::types::UserID& user_id,
    const std::string& new_field_name,
    const pcp::Json& new_value) {
  // На каждую пару «ключ:значение» приходится 4 кавычки, 1 двоеточие и 1 запятая.
  constexpr int64_t kPerValueExtra = 6;

  if (txn.database_engine().is_postgres()) {
    txn.execute(
        "SELECT OCTET_LENGTH((fields - ?)::text), "
        "OCTET_LENGTH(displayname), OCTET_LENGTH(avatar_url) "
        "FROM profiles "
        "WHERE user_id = ?",
        {SqlValue(new_field_name), SqlValue(user_id.localpart)});
  } else {
    validate_profile_field_path_name(new_field_name);
    const std::string json_path = "$.\"" + new_field_name + "\"";
    txn.execute(
        "SELECT LENGTH(json_remove(fields, ?)), "
        "LENGTH(displayname), LENGTH(avatar_url) "
        "FROM profiles "
        "WHERE user_id = ?",
        {SqlValue(json_path), SqlValue(user_id.localpart)});
  }

  const auto row = txn.fetchone();
  int64_t fields_len = 0;
  int64_t displayname_len = 0;
  int64_t avatar_url_len = 0;
  if (row.has_value() && row->size() >= 3) {
    if (!sql_is_null((*row)[0])) {
      fields_len = sql_as_int((*row)[0]);
    }
    if (!sql_is_null((*row)[1])) {
      displayname_len = sql_as_int((*row)[1]);
    }
    if (!sql_is_null((*row)[2])) {
      avatar_url_len = sql_as_int((*row)[2]);
    }
  }

  // Вычитаем 2 фигурные скобки и прибавляем 1 байт на запятую (-2 + 1 = -1).
  int64_t total_bytes = (fields_len > 0 ? (fields_len - 1) : 0);
  if (new_field_name != pcp::api::ProfileFields::DISPLAYNAME &&
      displayname_len > 0) {
    total_bytes += displayname_len +
                   static_cast<int64_t>(
                       pcp::api::ProfileFields::DISPLAYNAME.size()) +
                   kPerValueExtra;
  }
  if (new_field_name != pcp::api::ProfileFields::AVATAR_URL &&
      avatar_url_len > 0) {
    total_bytes += avatar_url_len +
                   static_cast<int64_t>(
                       pcp::api::ProfileFields::AVATAR_URL.size()) +
                   kPerValueExtra;
  }

  pcp::Json single_entry = pcp::Json::object();
  single_entry[new_field_name] = new_value;
  total_bytes +=
      static_cast<int64_t>(pcp::util::encode_canonical_json(single_entry).size());

  if (total_bytes > static_cast<int64_t>(MAX_PROFILE_SIZE)) {
    throw pcp::api::StoreError(
        400, "Profile too large", pcp::api::Codes::PROFILE_TOO_LARGE);
  }
}

std::optional<int64_t> ProfileWorkerStore::set_profile_field_txn(
    LoggingTransaction& txn,
    const pcp::types::UserID& user_id,
    const std::string& field_name,
    const pcp::Json& new_value) {
  if (include_profile_updates_in_sync_ && !is_events_writer_) {
    throw std::logic_error(
        "This worker is not configured to write to the events/profile_updates stream");
  }

  check_profile_size_txn(txn, user_id, field_name, new_value);

  if (field_name == pcp::api::ProfileFields::DISPLAYNAME ||
      field_name == pcp::api::ProfileFields::AVATAR_URL) {
    SqlValue column_val = SQL_NULL;
    if (!new_value.is_null()) {
      column_val = new_value.is_string()
                       ? SqlValue(new_value.get<std::string>())
                       : SqlValue(pcp::util::encode_json(new_value));
    }
    (void)txn.simple_upsert_txn(
        "profiles",
        SqlKeyValues{{"user_id", SqlValue(user_id.localpart)}},
        SqlKeyValues{
            {field_name, column_val},
            {"full_user_id", SqlValue(user_id.to_string())},
        });
  } else {
    validate_profile_field_path_name(field_name);
    const std::string canonical_value =
        pcp::util::encode_canonical_json(new_value);

    if (database_engine_->is_postgres()) {
      // Оператор || для jsonb нерекурсивно заменяет одноимённые ключи верхнего уровня.
      txn.execute(
          "INSERT INTO profiles "
          "(user_id, full_user_id, fields) VALUES (?, ?, JSONB_BUILD_OBJECT(?, ?::jsonb)) "
          "ON CONFLICT (user_id) "
          "DO UPDATE SET full_user_id = EXCLUDED.full_user_id, "
          "fields = COALESCE(profiles.fields, '{}'::jsonb) || EXCLUDED.fields",
          {SqlValue(user_id.localpart),
           SqlValue(user_id.to_string()),
           SqlValue(field_name),
           SqlValue(canonical_value)});
    } else {
      const std::string json_field_name = "$.\"" + field_name + "\"";
      txn.execute(
          "INSERT INTO profiles (user_id, full_user_id, fields) "
          "VALUES (?, ?, JSON_OBJECT(?, JSON(?))) "
          "ON CONFLICT (user_id) "
          "DO UPDATE SET full_user_id = EXCLUDED.full_user_id, "
          "fields = JSON_SET(COALESCE(profiles.fields, '{}'), ?, JSON(?))",
          {SqlValue(user_id.localpart),
           SqlValue(user_id.to_string()),
           SqlValue(field_name),
           SqlValue(canonical_value),
           SqlValue(json_field_name),
           SqlValue(canonical_value)});
    }
  }

  if (!include_profile_updates_in_sync_) {
    return std::nullopt;
  }

  return record_profile_updates_txn(
      txn,
      std::set<std::string>{user_id.to_string()},
      pcp::api::ProfileUpdateAction::UPDATE,
      std::vector<std::string>{field_name});
}

void ProfileWorkerStore::record_profile_updates_for_user_joined_room_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const std::set<std::string>& joined_users) {
  if (!include_profile_updates_in_sync_) {
    return;
  }
  if (!is_events_writer_) {
    throw std::logic_error(
        "This worker is not configured to write to the events/profile_updates stream");
  }

  // Работаем только с локальными пользователями.
  std::set<std::string> users;
  for (const auto& uid : joined_users) {
    if (is_mine_id(uid)) {
      users.insert(uid);
    }
  }

  const auto rows = txn.simple_select_list_txn(
      "local_current_membership",
      SqlKeyValues{
          {"room_id", SqlValue(room_id)},
          {"membership", SqlValue(std::string(pcp::api::Membership::JOIN))},
      },
      {"user_id"});

  std::set<std::string> target_users;
  for (const auto& row : rows) {
    if (!row.empty()) {
      target_users.insert(sql_as_str(row[0]));
    }
  }

  (void)record_profile_updates_txn(
      txn,
      users,
      pcp::api::ProfileUpdateAction::JOINED_ROOM,
      std::nullopt,
      target_users);
}

std::optional<int64_t> ProfileWorkerStore::record_profile_updates_txn(
    LoggingTransaction& txn,
    const std::set<std::string>& users,
    pcp::api::ProfileUpdateAction action,
    const std::optional<std::vector<std::string>>& field_names,
    const std::optional<std::set<std::string>>& target_users_in,
    const std::optional<std::set<std::string>>& user_rooms_in) {
  if (!include_profile_updates_in_sync_) {
    return std::nullopt;
  }

  if (action == pcp::api::ProfileUpdateAction::UPDATE) {
    if (!field_names.has_value() || field_names->empty()) {
      throw std::invalid_argument(
          "ProfileUpdateAction::UPDATE requires non-empty field_names");
    }
  } else {
    if (field_names.has_value() && !field_names->empty()) {
      throw std::invalid_argument(
          "Non-UPDATE profile actions must not specify field_names");
    }
  }

  std::set<std::string> target_users;
  if (!target_users_in.has_value()) {
    if (users.size() != 1) {
      throw std::invalid_argument(
          "users must contain exactly one user when target_users is not provided");
    }

    std::set<std::string> rooms;
    if (!user_rooms_in.has_value()) {
      const auto room_vals = txn.simple_select_onecol_txn(
          "current_state_events",
          SqlKeyValues{
              {"type", SqlValue(std::string(pcp::api::EventTypes::Member))},
              {"membership", SqlValue(std::string(pcp::api::Membership::JOIN))},
              {"state_key", SqlValue(*users.begin())},
          },
          "room_id");
      for (const auto& rv : room_vals) {
        rooms.insert(sql_as_str(rv));
      }
    } else {
      rooms = *user_rooms_in;
    }

    SqlParams room_params;
    room_params.reserve(rooms.size());
    for (const auto& rid : rooms) {
      room_params.emplace_back(rid);
    }

    const auto member_rows = txn.simple_select_many_txn(
        "local_current_membership",
        "room_id",
        room_params,
        SqlKeyValues{
            {"membership", SqlValue(std::string(pcp::api::Membership::JOIN))},
        },
        {"user_id"});
    for (const auto& row : member_rows) {
      if (!row.empty()) {
        target_users.insert(sql_as_str(row[0]));
      }
    }
  } else {
    target_users = *target_users_in;
  }

  if (action == pcp::api::ProfileUpdateAction::UPDATE) {
    // Всегда включаем самих пользователей, чтобы их другие устройства получили обновление.
    target_users.insert(users.begin(), users.end());
  }

  // Оставляем только локальных пользователей.
  for (auto it = target_users.begin(); it != target_users.end();) {
    if (!is_mine_id(*it)) {
      it = target_users.erase(it);
    } else {
      ++it;
    }
  }

  if (target_users.empty()) {
    return std::nullopt;
  }

  const int64_t inserted_ts = clock_->time_msec();
  SqlValue sorted_field_names = SQL_NULL;
  if (field_names.has_value() && !field_names->empty()) {
    std::vector<std::string> sorted_fields = *field_names;
    std::sort(sorted_fields.begin(), sorted_fields.end());
    pcp::Json arr = pcp::Json::array();
    for (const auto& f : sorted_fields) {
      arr.push_back(f);
    }
    sorted_field_names = SqlValue(pcp::util::encode_json(arr));
  }

  const std::string action_str(pcp::api::to_string(action));
  const bool exclude_self =
      (action == pcp::api::ProfileUpdateAction::JOINED_ROOM ||
       action == pcp::api::ProfileUpdateAction::LEFT_ROOM);

  std::vector<std::string> final_users;
  std::vector<SqlParams> pending_rows;
  for (const auto& uid : users) {
    const std::size_t target_count =
        (exclude_self && target_users.contains(uid))
            ? (target_users.size() - 1)
            : target_users.size();
    if (target_count == 0) {
      // Не создаём бессмысленную запись JOINED_ROOM/LEFT_ROOM самому себе.
      continue;
    }
    final_users.push_back(uid);
    pending_rows.push_back(SqlParams{
        SqlValue(instance_name_),
        SqlValue(uid),
        SqlValue(action_str),
        sorted_field_names,
        SqlValue(inserted_ts),
    });
  }

  if (pending_rows.empty()) {
    return std::nullopt;
  }

  const std::vector<int64_t> stream_ids =
      profile_updates_id_gen_->get_next_mult_txn(txn, pending_rows.size());

  std::vector<SqlParams> profile_updates;
  profile_updates.reserve(stream_ids.size());
  for (std::size_t i = 0; i < stream_ids.size(); ++i) {
    SqlParams full_row;
    full_row.reserve(6);
    full_row.emplace_back(stream_ids[i]);
    full_row.insert(
        full_row.end(), pending_rows[i].begin(), pending_rows[i].end());
    profile_updates.push_back(std::move(full_row));
  }

  txn.simple_insert_many_txn(
      "profile_updates",
      {"stream_id",
       "instance_name",
       "user_id",
       "action",
       "affected_fields",
       "inserted_ts"},
      profile_updates);

  std::vector<SqlParams> per_user_values;
  per_user_values.reserve(stream_ids.size() * target_users.size());
  for (std::size_t i = 0; i < stream_ids.size(); ++i) {
    const int64_t stream_id = stream_ids[i];
    const std::string& source_user = final_users[i];
    for (const auto& target_uid : target_users) {
      if (source_user != target_uid ||
          action == pcp::api::ProfileUpdateAction::UPDATE) {
        per_user_values.push_back(
            SqlParams{SqlValue(stream_id),
                      SqlValue(target_uid),
                      SqlValue(inserted_ts)});
      }
    }
  }

  if (!per_user_values.empty()) {
    txn.simple_insert_many_txn(
        "profile_updates_per_user",
        {"stream_id", "user_id", "inserted_ts"},
        per_user_values);
  }

  return stream_ids.back();
}

std::optional<int64_t> ProfileWorkerStore::set_profile_field(
    const pcp::types::UserID& user_id,
    const std::string& field_name,
    const pcp::Json& new_value) {
  return db_pool_->run_interaction(
      "set_profile_field",
      [this, &user_id, &field_name, &new_value](LoggingTransaction& txn) {
        return set_profile_field_txn(txn, user_id, field_name, new_value);
      });
}

std::optional<int64_t> ProfileWorkerStore::set_profile_displayname(
    const pcp::types::UserID& user_id,
    const std::optional<std::string>& new_displayname) {
  const pcp::Json val =
      new_displayname.has_value() ? pcp::Json(*new_displayname) : pcp::Json(nullptr);
  return set_profile_field(
      user_id, std::string(pcp::api::ProfileFields::DISPLAYNAME), val);
}

std::optional<int64_t> ProfileWorkerStore::set_profile_avatar_url(
    const pcp::types::UserID& user_id,
    const std::optional<std::string>& new_avatar_url) {
  const pcp::Json val =
      new_avatar_url.has_value() ? pcp::Json(*new_avatar_url) : pcp::Json(nullptr);
  return set_profile_field(
      user_id, std::string(pcp::api::ProfileFields::AVATAR_URL), val);
}

std::optional<int64_t> ProfileWorkerStore::delete_profile_field(
    const pcp::types::UserID& user_id, const std::string& field_name) {
  if (include_profile_updates_in_sync_ && !is_events_writer_) {
    throw std::logic_error(
        "This worker is not configured to write to the events/profile_updates stream");
  }
  validate_profile_field_path_name(field_name);

  return db_pool_->run_interaction(
      "delete_profile_field",
      [this, &user_id, &field_name](
          LoggingTransaction& txn) -> std::optional<int64_t> {
        if (database_engine_->is_postgres()) {
          txn.execute(
              "UPDATE profiles SET fields = fields - ? "
              "WHERE user_id = ?",
              {SqlValue(field_name), SqlValue(user_id.localpart)});
        } else {
          const std::string json_path = "$.\"" + field_name + "\"";
          txn.execute(
              "UPDATE profiles SET fields = json_remove(fields, ?) "
              "WHERE user_id = ?",
              {SqlValue(json_path), SqlValue(user_id.localpart)});
        }

        if (!include_profile_updates_in_sync_) {
          return std::nullopt;
        }

        return record_profile_updates_txn(
            txn,
            std::set<std::string>{user_id.to_string()},
            pcp::api::ProfileUpdateAction::UPDATE,
            std::vector<std::string>{field_name});
      });
}

void ProfileWorkerStore::delete_profile(const pcp::types::UserID& user_id) {
  db_pool_->run_interaction(
      "delete_profile", [&user_id](LoggingTransaction& txn) {
        txn.execute(
            "DELETE FROM profiles WHERE full_user_id = ?",
            {SqlValue(user_id.to_string())});
      });
}

ProfileStore::ProfileStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<BackgroundUpdater> updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(database, db_conn, clock, config, cache_invalidation_stream),
      ProfileWorkerStore(std::move(database),
                         db_conn,
                         clock,
                         config,
                         std::move(updates),
                         std::move(cache_invalidation_stream),
                         std::move(notify_replication)) {}

ProfileStore::ProfileStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<BackgroundUpdater> updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : ProfileStore(std::move(database),
                   nullptr,
                   clock,
                   config,
                   std::move(updates),
                   std::move(cache_invalidation_stream),
                   std::move(notify_replication)) {}

// ============================================================================
// Часть 2: FilteringWorkerStore и FilteringStore
// ============================================================================

FilteringWorkerStore::FilteringWorkerStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<BackgroundUpdater> updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      updates_(std::move(updates)),
      user_filter_cache_(
          pcp::util::caches::LruCacheOptions<std::pair<std::string, int64_t>,
                                             pcp::Json>{
              .max_size = 1000,
              .clock = &clock,
              .server_name = server_name_,
              .cache_name = std::string("get_user_filter"),
          }) {
  register_filtering_caches();

  if (updates_) {
    register_background_updates(*updates_);
  }
}

FilteringWorkerStore::FilteringWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<BackgroundUpdater> updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : FilteringWorkerStore(std::move(database),
                           nullptr,
                           clock,
                           config,
                           std::move(updates),
                           std::move(cache_invalidation_stream)) {}

void FilteringWorkerStore::register_filtering_caches() {
  register_cache(
      "get_user_filter",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (key.size() >= 2) {
                  user_filter_cache_.invalidate(
                      {sql_as_str(key[0]), sql_as_int(key[1])});
                }
              },
          .invalidate_all = [this]() { user_filter_cache_.invalidate_all(); },
      });
}

void FilteringWorkerStore::register_background_updates(
    BackgroundUpdater& updates) {
  updates.register_background_index_update(
      "full_users_filters_unique_idx",
      "full_users_unique_idx",
      "user_filters",
      {"full_user_id", "filter_id"},
      std::nullopt,
      /*unique=*/true);

  updates.register_background_update_handler(
      "populate_full_user_id_user_filters",
      [this](const pcp::Json& progress, int64_t batch_size) -> int64_t {
        return this->populate_full_user_id_user_filters(progress, batch_size);
      });
}

void FilteringWorkerStore::set_background_updater(
    std::shared_ptr<BackgroundUpdater> updates) {
  updates_ = std::move(updates);
  if (updates_) {
    register_background_updates(*updates_);
  }
}

int64_t FilteringWorkerStore::populate_full_user_id_user_filters(
    pcp::Json progress, int64_t /*batch_size*/) {
  std::string lower_bound_id;
  if (progress.is_object()) {
    const auto it = progress.find("lower_bound_id");
    if (it != progress.end() && it->is_string()) {
      lower_bound_id = it->get<std::string>();
    }
  } else {
    progress = pcp::Json::object();
  }

  const auto upper_bound_id = db_pool_->run_interaction(
      "populate_full_user_id_user_filters",
      [&lower_bound_id](LoggingTransaction& txn) -> std::optional<std::string> {
        txn.execute(
            "SELECT user_id FROM user_filters "
            "WHERE user_id > ? "
            "ORDER BY user_id "
            "LIMIT 1 OFFSET 1000",
            {SqlValue(lower_bound_id)});
        const auto res = txn.fetchone();
        if (res.has_value() && !res->empty() && !sql_is_null((*res)[0])) {
          return sql_as_str((*res)[0]);
        }
        return std::nullopt;
      });

  const std::string domain_suffix = ":" + server_name_;

  if (!upper_bound_id.has_value()) {
    db_pool_->run_interaction(
        "populate_full_user_id_user_filters",
        [this, &domain_suffix, &lower_bound_id](LoggingTransaction& txn) {
          txn.execute(
              "UPDATE user_filters "
              "SET full_user_id = '@' || user_id || ? "
              "WHERE ? < user_id AND full_user_id IS NULL",
              {SqlValue(domain_suffix), SqlValue(lower_bound_id)});

          if (database_engine_->is_postgres()) {
            txn.execute(
                "ALTER TABLE user_filters VALIDATE CONSTRAINT full_user_id_not_null");
          }
        });

    finish_bg_update(*db_pool_, updates_, "populate_full_user_id_user_filters");
    return 1;
  }

  db_pool_->run_interaction(
      "populate_full_user_id_user_filters",
      [&domain_suffix, &lower_bound_id, &upper_bound_id](LoggingTransaction& txn) {
        txn.execute(
            "UPDATE user_filters "
            "SET full_user_id = '@' || user_id || ? "
            "WHERE ? < user_id AND user_id <= ? AND full_user_id IS NULL",
            {SqlValue(domain_suffix),
             SqlValue(lower_bound_id),
             SqlValue(*upper_bound_id)});
      });

  progress["lower_bound_id"] = *upper_bound_id;

  db_pool_->run_interaction(
      "populate_full_user_id_user_filters",
      [this, &progress](LoggingTransaction& txn) {
        save_bg_update_progress_txn(
            txn, updates_, "populate_full_user_id_user_filters", progress);
      });

  return 50;
}

pcp::Json FilteringWorkerStore::get_user_filter(
    const pcp::types::UserID& user_id, int64_t filter_id) {
  const std::string full_user_id = user_id.to_string();
  const std::pair<std::string, int64_t> cache_key{full_user_id, filter_id};
  if (auto cached = user_filter_cache_.get(cache_key); cached.has_value()) {
    return *cached;
  }

  const auto def_json = db_pool_->simple_select_one_onecol(
      "user_filters",
      SqlKeyValues{
          {"full_user_id", SqlValue(full_user_id)},
          {"filter_id", SqlValue(filter_id)},
      },
      "filter_json",
      /*allow_none=*/false,
      "get_user_filter");

  if (!def_json.has_value()) {
    throw pcp::api::StoreError(404, "No row found (user_filters)");
  }

  pcp::Json parsed = db_to_json(*def_json);
  user_filter_cache_.set(cache_key, parsed);
  return parsed;
}

pcp::Json FilteringWorkerStore::get_user_filter(
    const pcp::types::UserID& user_id, std::string_view filter_id) {
  return get_user_filter(user_id, parse_filter_id_strict(filter_id));
}

pcp::Json FilteringWorkerStore::get_user_filter(const std::string& user_id,
                                                std::string_view filter_id) {
  return get_user_filter(pcp::types::UserID::from_string(user_id), filter_id);
}

int64_t FilteringWorkerStore::add_user_filter(
    const pcp::types::UserID& user_id, const pcp::Json& user_filter) {
  const std::vector<uint8_t> def_json =
      pcp::util::encode_canonical_json_bytes(user_filter);
  const std::string full_user_id = user_id.to_string();

  int attempts = 0;
  while (true) {
    try {
      return db_pool_->run_interaction(
          "add_user_filter",
          [&full_user_id, &user_id, &def_json](LoggingTransaction& txn) -> int64_t {
            txn.execute(
                "SELECT filter_id FROM user_filters "
                "WHERE full_user_id = ? AND filter_json = ?",
                {SqlValue(full_user_id), SqlValue(def_json)});
            const auto existing = txn.fetchone();
            if (existing.has_value() && !existing->empty() &&
                !sql_is_null((*existing)[0])) {
              return sql_as_int((*existing)[0]);
            }

            txn.execute(
                "SELECT MAX(filter_id) FROM user_filters WHERE full_user_id = ?",
                {SqlValue(full_user_id)});
            const auto max_row = txn.fetchone();
            int64_t filter_id = 0;
            if (max_row.has_value() && !max_row->empty() &&
                !sql_is_null((*max_row)[0])) {
              filter_id = sql_as_int((*max_row)[0]) + 1;
            }

            txn.execute(
                "INSERT INTO user_filters "
                "(full_user_id, user_id, filter_id, filter_json) "
                "VALUES(?, ?, ?, ?)",
                {SqlValue(full_user_id),
                 SqlValue(user_id.localpart),
                 SqlValue(filter_id),
                 SqlValue(def_json)});

            return filter_id;
          });
    } catch (const IntegrityError&) {
      // При конкурентном создании двух фильтров одним пользователем повторяем до 5 раз.
      ++attempts;
      if (attempts >= 5) {
        throw pcp::api::StoreError(500, "Couldn't generate a filter ID.");
      }
    }
  }
}

int64_t FilteringWorkerStore::add_user_filter(const std::string& user_id,
                                              const pcp::Json& user_filter) {
  return add_user_filter(pcp::types::UserID::from_string(user_id), user_filter);
}

FilteringStore::FilteringStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<BackgroundUpdater> updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database, db_conn, clock, config, cache_invalidation_stream),
      FilteringWorkerStore(std::move(database),
                           db_conn,
                           clock,
                           config,
                           std::move(updates),
                           std::move(cache_invalidation_stream)) {}

FilteringStore::FilteringStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<BackgroundUpdater> updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : FilteringStore(std::move(database),
                     nullptr,
                     clock,
                     config,
                     std::move(updates),
                     std::move(cache_invalidation_stream)) {}

// ============================================================================
// Часть 3: TagsWorkerStore и TagsStore
// ============================================================================

TagsWorkerStore::TagsWorkerStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<BackgroundUpdater> updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(database, db_conn, clock, config, cache_invalidation_stream),
      AccountDataWorkerStore(std::move(database),
                             db_conn,
                             clock,
                             config,
                             std::move(updates),
                             std::move(cache_invalidation_stream),
                             std::move(notify_replication)),
      tags_for_user_cache_(
          pcp::util::caches::LruCacheOptions<std::string, UserTagsByRoomMap>{
              .max_size = 1000,
              .clock = &clock,
              .server_name = server_name_,
              .cache_name = std::string("get_tags_for_user"),
          }),
      tags_for_room_cache_(
          pcp::util::caches::LruCacheOptions<std::vector<std::string>,
                                             RoomTagsMap>{
              .max_size = 1000,
              .clock = &clock,
              .server_name = server_name_,
              .cache_name = std::string("get_tags_for_room"),
          }) {
  register_tags_caches();
}

TagsWorkerStore::TagsWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<BackgroundUpdater> updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : TagsWorkerStore(std::move(database),
                      nullptr,
                      clock,
                      config,
                      std::move(updates),
                      std::move(cache_invalidation_stream),
                      std::move(notify_replication)) {}

void TagsWorkerStore::register_tags_caches() {
  register_cache(
      "get_tags_for_user",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty()) {
                  tags_for_user_cache_.invalidate(sql_as_str(key[0]));
                }
              },
          .invalidate_all = [this]() { tags_for_user_cache_.invalidate_all(); },
      });

  register_cache(
      "get_tags_for_room",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                auto str_key = key_to_strings(key);
                if (!str_key.empty()) {
                  tags_for_room_cache_.invalidate(str_key);
                }
              },
          .invalidate_all = [this]() { tags_for_room_cache_.invalidate_all(); },
      });
}

UserTagsByRoomMap TagsWorkerStore::get_tags_for_user(const std::string& user_id) {
  if (auto cached = tags_for_user_cache_.get(user_id); cached.has_value()) {
    return *cached;
  }

  const auto rows = db_pool_->simple_select_list(
      "room_tags",
      SqlKeyValues{{"user_id", SqlValue(user_id)}},
      {"room_id", "tag", "content"},
      "get_tags_for_user");

  UserTagsByRoomMap tags_by_room;
  for (const auto& row : rows) {
    if (row.size() >= 3) {
      tags_by_room[sql_as_str(row[0])].emplace(
          sql_as_str(row[1]), db_to_json(row[2]));
    }
  }

  tags_for_user_cache_.set(user_id, tags_by_room);
  return tags_by_room;
}

AllUpdatedTagsResult TagsWorkerStore::get_all_updated_tags(
    const std::string& /*instance_name*/,
    int64_t last_id,
    int64_t current_id,
    int64_t limit) {
  if (last_id == current_id) {
    return AllUpdatedTagsResult{
        .updates = {},
        .upto_token = current_id,
        .limited = false,
    };
  }

  auto tag_ids = db_pool_->run_interaction(
      "get_all_updated_tags",
      [last_id, current_id, limit](LoggingTransaction& txn) {
        txn.execute(
            "SELECT stream_id, user_id, room_id "
            "FROM room_tags_revisions AS r "
            "WHERE ? < stream_id AND stream_id <= ? "
            "ORDER BY stream_id ASC LIMIT ?",
            {SqlValue(last_id), SqlValue(current_id), SqlValue(limit)});

        std::vector<UpdatedTagEntry> out;
        for (const auto& row : txn.fetchall()) {
          if (row.size() >= 3) {
            out.push_back(UpdatedTagEntry{
                .stream_id = sql_as_int(row[0]),
                .user_id = sql_as_str(row[1]),
                .room_id = sql_as_str(row[2]),
            });
          }
        }
        return out;
      });

  bool limited = false;
  int64_t upto_token = current_id;
  if (!tag_ids.empty() && static_cast<int64_t>(tag_ids.size()) >= limit) {
    upto_token = tag_ids.back().stream_id;
    limited = true;
  }

  return AllUpdatedTagsResult{
      .updates = std::move(tag_ids),
      .upto_token = upto_token,
      .limited = limited,
  };
}

UserTagsByRoomMap TagsWorkerStore::get_updated_tags(const std::string& user_id,
                                                    int64_t stream_id) {
  if (!account_data_stream_cache_->has_entity_changed(user_id, stream_id)) {
    return {};
  }

  const auto room_ids = db_pool_->run_interaction(
      "get_updated_tags",
      [&user_id, stream_id](LoggingTransaction& txn) -> std::vector<std::string> {
        txn.execute(
            "SELECT room_id FROM room_tags_revisions "
            "WHERE user_id = ? AND stream_id > ?",
            {SqlValue(user_id), SqlValue(stream_id)});
        std::vector<std::string> ids;
        for (const auto& row : txn.fetchall()) {
          if (!row.empty()) {
            ids.push_back(sql_as_str(row[0]));
          }
        }
        return ids;
      });

  UserTagsByRoomMap results;
  if (!room_ids.empty()) {
    const auto tags_by_room = get_tags_for_user(user_id);
    for (const auto& room_id : room_ids) {
      const auto it = tags_by_room.find(room_id);
      if (it != tags_by_room.end()) {
        results.emplace(room_id, it->second);
      } else {
        results.emplace(room_id, RoomTagsMap{});
      }
    }
  }
  return results;
}

bool TagsWorkerStore::has_tags_changed_for_room(const std::string& user_id,
                                                const std::string& room_id,
                                                int64_t from_stream_id,
                                                int64_t to_stream_id) {
  if (!account_data_stream_cache_->has_entity_changed(user_id, from_stream_id)) {
    return false;
  }

  const auto last_pos = db_pool_->simple_select_one_onecol(
      "room_tags_revisions",
      SqlKeyValues{
          {"user_id", SqlValue(user_id)},
          {"room_id", SqlValue(room_id)},
      },
      "stream_id",
      /*allow_none=*/true,
      "has_tags_changed_for_room");

  if (!last_pos.has_value() || sql_is_null(*last_pos)) {
    return false;
  }

  const int64_t pos = sql_as_int(*last_pos);
  return pos > from_stream_id && pos <= to_stream_id;
}

RoomTagsMap TagsWorkerStore::get_tags_for_room(const std::string& user_id,
                                               const std::string& room_id) {
  const std::vector<std::string> cache_key{user_id, room_id};
  if (auto cached = tags_for_room_cache_.get(cache_key); cached.has_value()) {
    return *cached;
  }

  const auto rows = db_pool_->simple_select_list(
      "room_tags",
      SqlKeyValues{
          {"user_id", SqlValue(user_id)},
          {"room_id", SqlValue(room_id)},
      },
      {"tag", "content"},
      "get_tags_for_room");

  RoomTagsMap tags;
  for (const auto& row : rows) {
    if (row.size() >= 2) {
      tags.emplace(sql_as_str(row[0]), db_to_json(row[1]));
    }
  }

  tags_for_room_cache_.set(cache_key, tags);
  return tags;
}

int64_t TagsWorkerStore::add_tag_to_room(const std::string& user_id,
                                         const std::string& room_id,
                                         const std::string& tag,
                                         const pcp::Json& content) {
  if (!can_write_to_account_data_) {
    throw std::logic_error(
        "This worker is not configured to write to the account_data stream");
  }

  const std::string content_json = pcp::util::encode_json(content);

  {
    auto id_guard = account_data_id_gen_->get_next();
    const int64_t next_id = id_guard.id();

    db_pool_->run_interaction(
        "add_tag",
        [this, &user_id, &room_id, &tag, &content_json, next_id](
            LoggingTransaction& txn) {
          (void)txn.simple_upsert_txn(
              "room_tags",
              SqlKeyValues{
                  {"user_id", SqlValue(user_id)},
                  {"room_id", SqlValue(room_id)},
                  {"tag", SqlValue(tag)},
              },
              SqlKeyValues{{"content", SqlValue(content_json)}});
          update_revision_txn(txn, user_id, room_id, next_id);
        });
  }

  tags_for_user_cache_.invalidate(user_id);
  tags_for_room_cache_.invalidate({user_id, room_id});

  return account_data_id_gen_->get_current_token();
}

int64_t TagsWorkerStore::remove_tag_from_room(const std::string& user_id,
                                              const std::string& room_id,
                                              const std::string& tag) {
  if (!can_write_to_account_data_) {
    throw std::logic_error(
        "This worker is not configured to write to the account_data stream");
  }

  {
    auto id_guard = account_data_id_gen_->get_next();
    const int64_t next_id = id_guard.id();

    db_pool_->run_interaction(
        "remove_tag",
        [this, &user_id, &room_id, &tag, next_id](LoggingTransaction& txn) {
          txn.execute(
              "DELETE FROM room_tags "
              "WHERE user_id = ? AND room_id = ? AND tag = ?",
              {SqlValue(user_id), SqlValue(room_id), SqlValue(tag)});
          update_revision_txn(txn, user_id, room_id, next_id);
        });
  }

  tags_for_user_cache_.invalidate(user_id);
  tags_for_room_cache_.invalidate({user_id, room_id});

  return account_data_id_gen_->get_current_token();
}

void TagsWorkerStore::update_revision_txn(LoggingTransaction& txn,
                                          const std::string& user_id,
                                          const std::string& room_id,
                                          int64_t next_id) {
  if (!can_write_to_account_data_) {
    throw std::logic_error(
        "This worker is not configured to write to the account_data stream");
  }

  txn.call_after([this, user_id, next_id]() {
    account_data_stream_cache_->entity_has_changed(user_id, next_id);
  });

  txn.execute(
      "UPDATE room_tags_revisions "
      "SET stream_id = ? "
      "WHERE user_id = ? AND room_id = ?",
      {SqlValue(next_id), SqlValue(user_id), SqlValue(room_id)});

  if (txn.rowcount() == 0) {
    // Используем ON CONFLICT DO NOTHING (совместимо с SQLite и PostgreSQL без
    // перевода PG-транзакции в состояние aborted) и дополнительно глушим IntegrityError.
    try {
      txn.execute(
          "INSERT INTO room_tags_revisions (user_id, room_id, stream_id) "
          "VALUES (?, ?, ?) "
          "ON CONFLICT (user_id, room_id) DO NOTHING",
          {SqlValue(user_id), SqlValue(room_id), SqlValue(next_id)});
    } catch (const IntegrityError&) {
      // Гонка параллельной вставки безопасна: любая более новая позиция покрывает клиента.
    }
  }
}

void TagsWorkerStore::process_replication_rows(
    std::string_view stream_name,
    std::string_view instance_name,
    int64_t token,
    const std::vector<ReplicationRow>& rows) {
  if (stream_name == ACCOUNT_DATA_STREAM_NAME) {
    for (const auto& raw_row : rows) {
      const auto parsed = parse_account_data_replication_row(raw_row);
      if (!parsed.has_value()) {
        continue;
      }
      if (parsed->data_type == pcp::api::AccountDataTypes::TAG) {
        tags_for_user_cache_.invalidate(parsed->user_id);
        if (!parsed->room_id.empty()) {
          tags_for_room_cache_.invalidate({parsed->user_id, parsed->room_id});
        } else {
          tags_for_room_cache_.invalidate({parsed->user_id});
        }
        account_data_stream_cache_->entity_has_changed(parsed->user_id, token);
      }
    }
  }

  AccountDataWorkerStore::process_replication_rows(
      stream_name, instance_name, token, rows);
}

TagsStore::TagsStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<BackgroundUpdater> updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(database, db_conn, clock, config, cache_invalidation_stream),
      AccountDataWorkerStore(database,
                             db_conn,
                             clock,
                             config,
                             updates,
                             cache_invalidation_stream,
                             notify_replication),
      TagsWorkerStore(std::move(database),
                      db_conn,
                      clock,
                      config,
                      std::move(updates),
                      std::move(cache_invalidation_stream),
                      std::move(notify_replication)) {}

TagsStore::TagsStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<BackgroundUpdater> updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : TagsStore(std::move(database),
                nullptr,
                clock,
                config,
                std::move(updates),
                std::move(cache_invalidation_stream),
                std::move(notify_replication)) {}

}  // namespace pcp::storage::main
