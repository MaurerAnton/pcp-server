#include "pcp/storage/databases/main/account_data.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/util/canonical_json.hpp"

#include <algorithm>
#include <stdexcept>
#include <utility>

namespace pcp::storage::main {

namespace {

// Преобразует CacheKey (vector<SqlValue>) в строковый вектор ключа для TreeLruCache.
std::vector<std::string> cache_key_to_string_vec(const CacheKey& key) {
  std::vector<std::string> out;
  out.reserve(key.size());
  for (const auto& elem : key) {
    out.push_back(sql_as_str(elem));
  }
  return out;
}

// Формирует параметры MultiWriterIdGenerator для потока account_data.
util::MultiWriterIdGeneratorOptions make_account_data_id_gen_options(
    const std::string& server_name,
    const std::string& instance_name,
    const std::vector<std::string>& writers,
    util::NotifyReplicationCallback notify_replication) {
  return util::MultiWriterIdGeneratorOptions{
      .stream_name = std::string(ACCOUNT_DATA_STREAM_NAME),
      .server_name = server_name,
      .instance_name = instance_name,
      .tables =
          {
              util::StreamTableSpec{"room_account_data", "instance_name", "stream_id"},
              util::StreamTableSpec{"room_tags_revisions", "instance_name", "stream_id"},
              util::StreamTableSpec{"account_data", "instance_name", "stream_id"},
          },
      .sequence_name = "account_data_sequence",
      .writers = writers,
      .positive = true,
      .notify_replication = std::move(notify_replication),
  };
}

// Проверяет, принадлежит ли текущий инстанс списку писателей потока.
bool instance_in_writers(const std::string& instance_name,
                         const std::vector<std::string>& writers) {
  return std::find(writers.begin(), writers.end(), instance_name) != writers.end();
}

}  // namespace

// ============================================================================
// AccountDataWorkerStore — инициализация и регистрация кэшей / фоновых задач
// ============================================================================

AccountDataWorkerStore::AccountDataWorkerStore(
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
      can_write_to_account_data_(
          instance_in_writers(config.worker.instance_name,
                              config.worker.writers.account_data)),
      msc3391_enabled_(config.experimental.msc3391_enabled),
      msc4155_enabled_(config.experimental.msc4155_enabled),
      updates_(std::move(updates)),
      global_account_data_cache_(
          pcp::util::caches::LruCacheOptions<std::string, GlobalAccountDataMap>{
              .max_size = 1000,
              .clock = &clock,
              .server_name = server_name_,
              .cache_name = std::string("get_global_account_data_for_user"),
          }),
      room_account_data_cache_(
          pcp::util::caches::LruCacheOptions<std::string, RoomAccountDataMap>{
              .max_size = 1000,
              .clock = &clock,
              .server_name = server_name_,
              .cache_name = std::string("get_room_account_data_for_user"),
          }),
      global_account_data_by_type_cache_(
          pcp::util::caches::LruCacheOptions<std::vector<std::string>,
                                             std::optional<pcp::Json>>{
              .max_size = 5000,
              .clock = &clock,
              .server_name = server_name_,
              .cache_name = std::string("get_global_account_data_by_type_for_user"),
          }),
      account_data_for_room_cache_(
          pcp::util::caches::LruCacheOptions<std::vector<std::string>,
                                             GlobalAccountDataMap>{
              .max_size = 1000,
              .clock = &clock,
              .server_name = server_name_,
              .cache_name = std::string("get_account_data_for_room"),
          }),
      account_data_for_room_and_type_cache_(
          pcp::util::caches::LruCacheOptions<std::vector<std::string>,
                                             std::optional<pcp::Json>>{
              .max_size = 5000,
              .clock = &clock,
              .server_name = server_name_,
              .cache_name = std::string("get_account_data_for_room_and_type"),
          }),
      ignored_by_cache_(
          pcp::util::caches::LruCacheOptions<std::string, std::set<std::string>>{
              .max_size = 5000,
              .clock = &clock,
              .server_name = server_name_,
              .cache_name = std::string("ignored_by"),
              .size_callback =
                  [](const std::set<std::string>& s) -> std::size_t {
                    return std::max<std::size_t>(1, s.size());
                  },
          }),
      ignored_users_cache_(
          pcp::util::caches::LruCacheOptions<std::string, std::set<std::string>>{
              .max_size = 5000,
              .clock = &clock,
              .server_name = server_name_,
              .cache_name = std::string("ignored_users"),
              .size_callback =
                  [](const std::set<std::string>& s) -> std::size_t {
                    return std::max<std::size_t>(1, s.size());
                  },
          }) {
  auto id_gen_opts = make_account_data_id_gen_options(
      server_name_,
      instance_name_,
      config.worker.writers.account_data,
      std::move(notify_replication));

  if (db_conn != nullptr) {
    account_data_id_gen_ = std::make_unique<util::MultiWriterIdGenerator>(
        *db_conn, db_pool_.get(), std::move(id_gen_opts));
  } else {
    db_pool_->run_with_connection([&](LoggingDatabaseConnection& conn) {
      account_data_id_gen_ = std::make_unique<util::MultiWriterIdGenerator>(
          conn, db_pool_.get(), std::move(id_gen_opts));
    });
  }

  const int64_t account_max = get_max_account_data_stream_id();
  account_data_stream_cache_ = std::make_unique<pcp::util::caches::StreamChangeCache>(
      "AccountDataAndTagsChangeCache", server_name_, account_max);

  register_account_data_caches();

  if (updates_) {
    register_background_updates(*updates_);
  }
}

AccountDataWorkerStore::AccountDataWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<BackgroundUpdater> updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : AccountDataWorkerStore(std::move(database),
                             nullptr,
                             clock,
                             config,
                             std::move(updates),
                             std::move(cache_invalidation_stream),
                             std::move(notify_replication)) {}

void AccountDataWorkerStore::register_account_data_caches() {
  register_cache(
      "get_global_account_data_for_user",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty()) {
                  global_account_data_cache_.invalidate(sql_as_str(key[0]));
                }
              },
          .invalidate_all = [this]() { global_account_data_cache_.invalidate_all(); },
      });

  register_cache(
      "get_room_account_data_for_user",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty()) {
                  room_account_data_cache_.invalidate(sql_as_str(key[0]));
                }
              },
          .invalidate_all = [this]() { room_account_data_cache_.invalidate_all(); },
      });

  register_cache(
      "get_global_account_data_by_type_for_user",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                auto str_key = cache_key_to_string_vec(key);
                if (!str_key.empty()) {
                  global_account_data_by_type_cache_.invalidate(str_key);
                }
              },
          .invalidate_all =
              [this]() { global_account_data_by_type_cache_.invalidate_all(); },
      });

  register_cache(
      "get_account_data_for_room",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                auto str_key = cache_key_to_string_vec(key);
                if (!str_key.empty()) {
                  account_data_for_room_cache_.invalidate(str_key);
                }
              },
          .invalidate_all =
              [this]() { account_data_for_room_cache_.invalidate_all(); },
      });

  register_cache(
      "get_account_data_for_room_and_type",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                auto str_key = cache_key_to_string_vec(key);
                if (!str_key.empty()) {
                  account_data_for_room_and_type_cache_.invalidate(str_key);
                }
              },
          .invalidate_all =
              [this]() { account_data_for_room_and_type_cache_.invalidate_all(); },
      });

  register_cache(
      "ignored_by",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty()) {
                  ignored_by_cache_.invalidate(sql_as_str(key[0]));
                }
              },
          .invalidate_all = [this]() { ignored_by_cache_.invalidate_all(); },
      });

  register_cache(
      "ignored_users",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty()) {
                  ignored_users_cache_.invalidate(sql_as_str(key[0]));
                }
              },
          .invalidate_all = [this]() { ignored_users_cache_.invalidate_all(); },
      });
}

void AccountDataWorkerStore::register_background_updates(
    BackgroundUpdater& updates) {
  updates.register_background_index_update(
      "room_account_data_index_room_id",
      "room_account_data_room_id",
      "room_account_data",
      {"room_id"});

  updates.register_background_update_handler(
      "delete_account_data_for_deactivated_users",
      [this](const pcp::Json& progress, int64_t batch_size) -> int64_t {
        return this->delete_account_data_for_deactivated_users(
            progress, batch_size);
      });
}

void AccountDataWorkerStore::set_background_updater(
    std::shared_ptr<BackgroundUpdater> updates) {
  updates_ = std::move(updates);
  if (updates_) {
    register_background_updates(*updates_);
  }
}

// ============================================================================
// Позиция потока и методы чтения account_data
// ============================================================================

int64_t AccountDataWorkerStore::get_max_account_data_stream_id() const {
  return account_data_id_gen_->get_current_token();
}

GlobalAccountDataMap AccountDataWorkerStore::get_global_account_data_for_user(
    const std::string& user_id) {
  if (auto cached = global_account_data_cache_.get(user_id); cached.has_value()) {
    return *cached;
  }

  auto result = db_pool_->run_interaction(
      "get_global_account_data_for_user",
      [this, &user_id](LoggingTransaction& txn) -> GlobalAccountDataMap {
        // Условие `content != '{}'` не позволяет использовать simple_select_list_txn.
        std::string sql =
            "SELECT account_data_type, content FROM account_data "
            "WHERE user_id = ?";
        if (msc3391_enabled_) {
          sql += " AND content != '{}'";
        }
        txn.execute(sql, {SqlValue(user_id)});

        GlobalAccountDataMap out;
        for (const auto& row : txn.fetchall()) {
          if (row.size() >= 2) {
            out.emplace(sql_as_str(row[0]), db_to_json(row[1]));
          }
        }
        return out;
      });

  global_account_data_cache_.set(user_id, result);
  return result;
}

RoomAccountDataMap AccountDataWorkerStore::get_room_account_data_for_user(
    const std::string& user_id) {
  if (auto cached = room_account_data_cache_.get(user_id); cached.has_value()) {
    return *cached;
  }

  auto result = db_pool_->run_interaction(
      "get_room_account_data_for_user_txn",
      [this, &user_id](LoggingTransaction& txn) -> RoomAccountDataMap {
        std::string sql =
            "SELECT room_id, account_data_type, content FROM room_account_data "
            "WHERE user_id = ?";
        if (msc3391_enabled_) {
          sql += " AND content != '{}'";
        }
        txn.execute(sql, {SqlValue(user_id)});

        RoomAccountDataMap by_room;
        for (const auto& row : txn.fetchall()) {
          if (row.size() >= 3) {
            by_room[sql_as_str(row[0])].emplace(
                sql_as_str(row[1]), db_to_json(row[2]));
          }
        }
        return by_room;
      });

  room_account_data_cache_.set(user_id, result);
  return result;
}

std::optional<pcp::Json>
AccountDataWorkerStore::get_global_account_data_by_type_for_user(
    const std::string& user_id, const std::string& data_type) {
  const std::vector<std::string> cache_key{user_id, data_type};
  if (auto cached = global_account_data_by_type_cache_.get(cache_key);
      cached.has_value()) {
    return *cached;
  }

  const auto raw = db_pool_->simple_select_one_onecol(
      "account_data",
      SqlKeyValues{
          {"user_id", SqlValue(user_id)},
          {"account_data_type", SqlValue(data_type)},
      },
      "content",
      /*allow_none=*/true,
      "get_global_account_data_by_type_for_user");

  std::optional<pcp::Json> result;
  if (raw.has_value() && !sql_is_null(*raw)) {
    const std::string content_str = sql_as_str(*raw);
    if (!content_str.empty()) {
      result = db_to_json(content_str);
    }
  }

  global_account_data_by_type_cache_.set(cache_key, result);
  return result;
}

std::optional<int64_t>
AccountDataWorkerStore::get_latest_stream_id_for_global_account_data_by_type_for_user(
    const std::string& user_id, const std::string& data_type) {
  return db_pool_->run_interaction(
      "get_latest_stream_id_for_global_account_data_by_type_for_user",
      [&user_id, &data_type](LoggingTransaction& txn) -> std::optional<int64_t> {
        txn.execute(
            "SELECT stream_id FROM account_data "
            "WHERE user_id = ? AND account_data_type = ? "
            "ORDER BY stream_id DESC "
            "LIMIT 1",
            {SqlValue(user_id), SqlValue(data_type)});

        const auto row = txn.fetchone();
        if (row.has_value() && !row->empty() && !sql_is_null((*row)[0])) {
          return sql_as_int((*row)[0]);
        }
        return std::nullopt;
      });
}

GlobalAccountDataMap AccountDataWorkerStore::get_account_data_for_room(
    const std::string& user_id, const std::string& room_id) {
  const std::vector<std::string> cache_key{user_id, room_id};
  if (auto cached = account_data_for_room_cache_.get(cache_key);
      cached.has_value()) {
    return *cached;
  }

  auto result = db_pool_->run_interaction(
      "get_account_data_for_room",
      [&user_id, &room_id](LoggingTransaction& txn) -> GlobalAccountDataMap {
        const auto rows = txn.simple_select_list_txn(
            "room_account_data",
            SqlKeyValues{
                {"user_id", SqlValue(user_id)},
                {"room_id", SqlValue(room_id)},
            },
            {"account_data_type", "content"});

        GlobalAccountDataMap out;
        for (const auto& row : rows) {
          if (row.size() >= 2) {
            out.emplace(sql_as_str(row[0]), db_to_json(row[1]));
          }
        }
        return out;
      });

  account_data_for_room_cache_.set(cache_key, result);
  return result;
}

std::optional<pcp::Json>
AccountDataWorkerStore::get_account_data_for_room_and_type(
    const std::string& user_id,
    const std::string& room_id,
    const std::string& account_data_type) {
  const std::vector<std::string> cache_key{user_id, room_id, account_data_type};
  if (auto cached = account_data_for_room_and_type_cache_.get(cache_key);
      cached.has_value()) {
    return *cached;
  }

  auto result = db_pool_->run_interaction(
      "get_account_data_for_room_and_type",
      [&user_id, &room_id, &account_data_type](
          LoggingTransaction& txn) -> std::optional<pcp::Json> {
        const auto content_json = txn.simple_select_one_onecol_txn(
            "room_account_data",
            SqlKeyValues{
                {"user_id", SqlValue(user_id)},
                {"room_id", SqlValue(room_id)},
                {"account_data_type", SqlValue(account_data_type)},
            },
            "content",
            /*allow_none=*/true);

        if (content_json.has_value() && !sql_is_null(*content_json)) {
          const std::string content_str = sql_as_str(*content_json);
          if (!content_str.empty()) {
            return db_to_json(content_str);
          }
        }
        return std::nullopt;
      });

  account_data_for_room_and_type_cache_.set(cache_key, result);
  return result;
}

// ============================================================================
// Потоковые выборки изменений account_data
// ============================================================================

std::vector<UpdatedGlobalAccountDataEntry>
AccountDataWorkerStore::get_updated_global_account_data(int64_t last_id,
                                                        int64_t current_id,
                                                        int64_t limit) {
  if (last_id == current_id) {
    return {};
  }

  return db_pool_->run_interaction(
      "get_updated_global_account_data",
      [last_id, current_id, limit](LoggingTransaction& txn) {
        txn.execute(
            "SELECT stream_id, user_id, account_data_type "
            "FROM account_data WHERE ? < stream_id AND stream_id <= ? "
            "ORDER BY stream_id ASC LIMIT ?",
            {SqlValue(last_id), SqlValue(current_id), SqlValue(limit)});

        std::vector<UpdatedGlobalAccountDataEntry> out;
        for (const auto& row : txn.fetchall()) {
          if (row.size() >= 3) {
            out.push_back(UpdatedGlobalAccountDataEntry{
                .stream_id = sql_as_int(row[0]),
                .user_id = sql_as_str(row[1]),
                .account_data_type = sql_as_str(row[2]),
            });
          }
        }
        return out;
      });
}

std::vector<UpdatedRoomAccountDataEntry>
AccountDataWorkerStore::get_updated_room_account_data(int64_t last_id,
                                                      int64_t current_id,
                                                      int64_t limit) {
  if (last_id == current_id) {
    return {};
  }

  return db_pool_->run_interaction(
      "get_updated_room_account_data",
      [last_id, current_id, limit](LoggingTransaction& txn) {
        txn.execute(
            "SELECT stream_id, user_id, room_id, account_data_type "
            "FROM room_account_data WHERE ? < stream_id AND stream_id <= ? "
            "ORDER BY stream_id ASC LIMIT ?",
            {SqlValue(last_id), SqlValue(current_id), SqlValue(limit)});

        std::vector<UpdatedRoomAccountDataEntry> out;
        for (const auto& row : txn.fetchall()) {
          if (row.size() >= 4) {
            out.push_back(UpdatedRoomAccountDataEntry{
                .stream_id = sql_as_int(row[0]),
                .user_id = sql_as_str(row[1]),
                .room_id = sql_as_str(row[2]),
                .account_data_type = sql_as_str(row[3]),
            });
          }
        }
        return out;
      });
}

GlobalAccountDataMap
AccountDataWorkerStore::get_updated_global_account_data_for_user(
    const std::string& user_id, int64_t stream_id) {
  if (!account_data_stream_cache_->has_entity_changed(user_id, stream_id)) {
    return {};
  }

  return db_pool_->run_interaction(
      "get_updated_global_account_data_for_user",
      [&user_id, stream_id](LoggingTransaction& txn) -> GlobalAccountDataMap {
        txn.execute(
            "SELECT account_data_type, content FROM account_data "
            "WHERE user_id = ? AND stream_id > ?",
            {SqlValue(user_id), SqlValue(stream_id)});

        GlobalAccountDataMap out;
        for (const auto& row : txn.fetchall()) {
          if (row.size() >= 2) {
            out.emplace(sql_as_str(row[0]), db_to_json(row[1]));
          }
        }
        return out;
      });
}

RoomAccountDataMap
AccountDataWorkerStore::get_updated_room_account_data_for_user(
    const std::string& user_id, int64_t stream_id) {
  if (!account_data_stream_cache_->has_entity_changed(user_id, stream_id)) {
    return {};
  }

  return db_pool_->run_interaction(
      "get_updated_room_account_data_for_user",
      [&user_id, stream_id](LoggingTransaction& txn) -> RoomAccountDataMap {
        txn.execute(
            "SELECT room_id, account_data_type, content FROM room_account_data "
            "WHERE user_id = ? AND stream_id > ?",
            {SqlValue(user_id), SqlValue(stream_id)});

        RoomAccountDataMap account_data_by_room;
        for (const auto& row : txn.fetchall()) {
          if (row.size() >= 3) {
            account_data_by_room[sql_as_str(row[0])].emplace(
                sql_as_str(row[1]), db_to_json(row[2]));
          }
        }
        return account_data_by_room;
      });
}

UpdatedUserAccountData AccountDataWorkerStore::get_updated_account_data_for_user(
    const std::string& user_id, int64_t stream_id) {
  return UpdatedUserAccountData{
      .global = get_updated_global_account_data_for_user(user_id, stream_id),
      .rooms = get_updated_room_account_data_for_user(user_id, stream_id),
  };
}

GlobalAccountDataMap
AccountDataWorkerStore::get_updated_room_account_data_for_user_for_room(
    const std::string& user_id,
    const std::string& room_id,
    int64_t from_stream_id,
    int64_t to_stream_id) {
  if (!account_data_stream_cache_->has_entity_changed(user_id, from_stream_id)) {
    return {};
  }

  return db_pool_->run_interaction(
      "get_updated_room_account_data_for_user_for_room",
      [&user_id, &room_id, from_stream_id, to_stream_id](
          LoggingTransaction& txn) -> GlobalAccountDataMap {
        txn.execute(
            "SELECT account_data_type, content FROM room_account_data "
            "WHERE user_id = ? AND room_id = ? AND stream_id > ? AND stream_id <= ?",
            {SqlValue(user_id),
             SqlValue(room_id),
             SqlValue(from_stream_id),
             SqlValue(to_stream_id)});

        GlobalAccountDataMap room_account_data;
        for (const auto& row : txn.fetchall()) {
          if (row.size() >= 2) {
            room_account_data.emplace(sql_as_str(row[0]), db_to_json(row[1]));
          }
        }
        return room_account_data;
      });
}

// ============================================================================
// Игнорируемые пользователи, правила приглашений и AdminClientConfig
// ============================================================================

std::set<std::string> AccountDataWorkerStore::ignored_by(
    const std::string& user_id) {
  if (auto cached = ignored_by_cache_.get(user_id); cached.has_value()) {
    return *cached;
  }

  const auto rows = db_pool_->simple_select_onecol(
      "ignored_users",
      SqlKeyValues{{"ignored_user_id", SqlValue(user_id)}},
      "ignorer_user_id",
      "ignored_by");

  std::set<std::string> result;
  for (const auto& val : rows) {
    result.insert(sql_as_str(val));
  }

  ignored_by_cache_.set(user_id, result);
  return result;
}

std::set<std::string> AccountDataWorkerStore::ignored_users(
    const std::string& user_id) {
  if (auto cached = ignored_users_cache_.get(user_id); cached.has_value()) {
    return *cached;
  }

  const auto rows = db_pool_->simple_select_onecol(
      "ignored_users",
      SqlKeyValues{{"ignorer_user_id", SqlValue(user_id)}},
      "ignored_user_id",
      "ignored_users");

  std::set<std::string> result;
  for (const auto& val : rows) {
    result.insert(sql_as_str(val));
  }

  ignored_users_cache_.set(user_id, result);
  return result;
}

std::shared_ptr<const InviteRulesConfig>
AccountDataWorkerStore::get_invite_config_for_user(const std::string& user_id) {
  auto data = get_global_account_data_by_type_for_user(
      user_id, std::string(pcp::api::AccountDataTypes::INVITE_PERMISSION_CONFIG));
  // Если у пользователя задан непустой конфиг MSC4380, отдаём ему приоритет над MSC4155.
  if (data.has_value() && !data->is_null() && !data->empty()) {
    return std::make_shared<MSC4380InviteRulesConfig>(
        MSC4380InviteRulesConfig::from_account_data(*data));
  }

  if (msc4155_enabled_) {
    auto msc4155_data = get_global_account_data_by_type_for_user(
        user_id,
        std::string(pcp::api::AccountDataTypes::MSC4155_INVITE_PERMISSION_CONFIG));
    if (msc4155_data.has_value()) {
      return std::make_shared<MSC4155InviteRulesConfig>(*msc4155_data);
    }
  }

  return std::make_shared<AllowAllInviteRulesConfig>();
}

pcp::AdminClientConfig AccountDataWorkerStore::get_admin_client_config_for_user(
    const std::string& user_id) {
  const auto data = get_global_account_data_by_type_for_user(
      user_id,
      std::string(pcp::api::AccountDataTypes::SYNAPSE_ADMIN_CLIENT_CONFIG));
  return pcp::AdminClientConfig::from_account_data(data);
}

// ============================================================================
// Обработка строк и позиций репликации
// ============================================================================

std::optional<AccountDataStreamRow>
AccountDataWorkerStore::parse_account_data_replication_row(
    const ReplicationRow& row) {
  AccountDataStreamRow parsed;
  if (row.data.is_object() && row.data.contains("user_id")) {
    if (row.data["user_id"].is_string()) {
      parsed.user_id = row.data["user_id"].get<std::string>();
    }
    if (const auto it = row.data.find("room_id");
        it != row.data.end() && it->is_string()) {
      parsed.room_id = it->get<std::string>();
    }
    if (const auto it = row.data.find("data_type");
        it != row.data.end() && it->is_string()) {
      parsed.data_type = it->get<std::string>();
    } else if (const auto it2 = row.data.find("account_data_type");
               it2 != row.data.end() && it2->is_string()) {
      parsed.data_type = it2->get<std::string>();
    }
    if (!parsed.user_id.empty()) {
      return parsed;
    }
  }

  if (row.values.size() >= 3) {
    parsed.user_id = sql_as_str(row.values[0]);
    parsed.room_id = sql_is_null(row.values[1]) ? "" : sql_as_str(row.values[1]);
    parsed.data_type = sql_as_str(row.values[2]);
    if (!parsed.user_id.empty()) {
      return parsed;
    }
  }
  return std::nullopt;
}

void AccountDataWorkerStore::process_account_data_replication_rows(
    int64_t token, const std::vector<AccountDataStreamRow>& rows) {
  for (const auto& row : rows) {
    if (row.room_id.empty()) {
      global_account_data_by_type_cache_.invalidate({row.user_id, row.data_type});
    }
    global_account_data_cache_.invalidate(row.user_id);
    room_account_data_cache_.invalidate(row.user_id);
    account_data_for_room_cache_.invalidate({row.user_id, row.room_id});
    account_data_for_room_and_type_cache_.invalidate(
        {row.user_id, row.room_id, row.data_type});
    account_data_stream_cache_->entity_has_changed(row.user_id, token);
  }
}

void AccountDataWorkerStore::process_replication_rows(
    std::string_view stream_name,
    std::string_view instance_name,
    int64_t token,
    const std::vector<ReplicationRow>& rows) {
  if (stream_name == ACCOUNT_DATA_STREAM_NAME) {
    std::vector<AccountDataStreamRow> parsed_rows;
    parsed_rows.reserve(rows.size());
    for (const auto& row : rows) {
      if (auto parsed = parse_account_data_replication_row(row);
          parsed.has_value()) {
        parsed_rows.push_back(std::move(*parsed));
      }
    }
    process_account_data_replication_rows(token, parsed_rows);
  }

  SQLBaseStore::process_replication_rows(stream_name, instance_name, token, rows);
}

void AccountDataWorkerStore::process_replication_position(
    std::string_view stream_name,
    std::string_view instance_name,
    int64_t token) {
  if (stream_name == ACCOUNT_DATA_STREAM_NAME) {
    account_data_id_gen_->advance(instance_name, token);
  }
  SQLBaseStore::process_replication_position(stream_name, instance_name, token);
}

// ============================================================================
// Запись, удаление и полная очистка данных аккаунта
// ============================================================================

int64_t AccountDataWorkerStore::add_account_data_to_room(
    const std::string& user_id,
    const std::string& room_id,
    const std::string& account_data_type,
    const pcp::Json& content) {
  if (!can_write_to_account_data_) {
    throw std::logic_error(
        "This worker is not configured to write to the account_data stream");
  }

  const std::string content_json = pcp::util::encode_json(content);

  {
    auto id_guard = account_data_id_gen_->get_next();
    const int64_t next_id = id_guard.id();

    (void)db_pool_->simple_upsert(
        "room_account_data",
        SqlKeyValues{
            {"user_id", SqlValue(user_id)},
            {"room_id", SqlValue(room_id)},
            {"account_data_type", SqlValue(account_data_type)},
        },
        SqlKeyValues{
            {"stream_id", SqlValue(next_id)},
            {"content", SqlValue(content_json)},
        },
        {},
        "",
        "add_room_account_data");

    account_data_stream_cache_->entity_has_changed(user_id, next_id);
    room_account_data_cache_.invalidate(user_id);
    account_data_for_room_cache_.invalidate({user_id, room_id});
    account_data_for_room_and_type_cache_.prefill(
        {user_id, room_id, account_data_type},
        std::optional<pcp::Json>(content));
  }

  return account_data_id_gen_->get_current_token();
}

int64_t AccountDataWorkerStore::remove_account_data_for_room(
    const std::string& user_id,
    const std::string& room_id,
    const std::string& account_data_type) {
  if (!can_write_to_account_data_) {
    throw std::logic_error(
        "This worker is not configured to write to the account_data stream");
  }

  {
    auto id_guard = account_data_id_gen_->get_next();
    const int64_t next_id = id_guard.id();

    const bool row_updated = db_pool_->run_interaction(
        "remove_account_data_for_room",
        [next_id, &user_id, &room_id, &account_data_type](
            LoggingTransaction& txn) -> bool {
          // Нельзя использовать simple_update, так как требуется предикат `content != '{}'`.
          txn.execute(
              "UPDATE room_account_data "
              "SET stream_id = ?, content = '{}' "
              "WHERE user_id = ? "
              "AND room_id = ? "
              "AND account_data_type = ? "
              "AND content != '{}'",
              {SqlValue(next_id),
               SqlValue(user_id),
               SqlValue(room_id),
               SqlValue(account_data_type)});
          return txn.rowcount() != 0;
        });

    if (row_updated) {
      account_data_stream_cache_->entity_has_changed(user_id, next_id);
      room_account_data_cache_.invalidate(user_id);
      account_data_for_room_cache_.invalidate({user_id, room_id});
      account_data_for_room_and_type_cache_.prefill(
          {user_id, room_id, account_data_type},
          std::optional<pcp::Json>(pcp::Json::object()));
    }
  }

  return account_data_id_gen_->get_current_token();
}

int64_t AccountDataWorkerStore::add_account_data_for_user(
    const std::string& user_id,
    const std::string& account_data_type,
    const pcp::Json& content) {
  if (!can_write_to_account_data_) {
    throw std::logic_error(
        "This worker is not configured to write to the account_data stream");
  }

  {
    auto id_guard = account_data_id_gen_->get_next();
    const int64_t next_id = id_guard.id();

    db_pool_->run_interaction(
        "add_user_account_data",
        [this, next_id, &user_id, &account_data_type, &content](
            LoggingTransaction& txn) {
          add_account_data_for_user_txn(
              txn, next_id, user_id, account_data_type, content);
        });

    account_data_stream_cache_->entity_has_changed(user_id, next_id);
    global_account_data_cache_.invalidate(user_id);
    global_account_data_by_type_cache_.invalidate({user_id, account_data_type});
  }

  return account_data_id_gen_->get_current_token();
}

void AccountDataWorkerStore::add_account_data_for_user_txn(
    LoggingTransaction& txn,
    int64_t next_id,
    const std::string& user_id,
    const std::string& account_data_type,
    const pcp::Json& content) {
  const std::string content_json = pcp::util::encode_json(content);

  (void)txn.simple_upsert_txn(
      "account_data",
      SqlKeyValues{
          {"user_id", SqlValue(user_id)},
          {"account_data_type", SqlValue(account_data_type)},
      },
      SqlKeyValues{
          {"stream_id", SqlValue(next_id)},
          {"content", SqlValue(content_json)},
      });

  // Список игнорируемых пользователей денормализуется в таблицу ignored_users.
  if (account_data_type != pcp::api::AccountDataTypes::IGNORED_USER_LIST) {
    return;
  }

  const auto prev_rows = txn.simple_select_onecol_txn(
      "ignored_users",
      SqlKeyValues{{"ignorer_user_id", SqlValue(user_id)}},
      "ignored_user_id");

  std::set<std::string> previously_ignored_users;
  for (const auto& val : prev_rows) {
    previously_ignored_users.insert(sql_as_str(val));
  }

  // Если структура ignored_users некорректна (не JSON-объект), считаем список пустым.
  std::set<std::string> currently_ignored_users;
  if (content.is_object()) {
    const auto it = content.find("ignored_users");
    if (it != content.end() && it->is_object()) {
      for (auto elem = it->begin(); elem != it->end(); ++elem) {
        currently_ignored_users.insert(elem.key());
      }
    }
  }

  if (currently_ignored_users.contains(user_id)) {
    throw pcp::api::SynapseError(
        400, "You cannot ignore yourself", pcp::api::Codes::INVALID_PARAM);
  }

  if (previously_ignored_users == currently_ignored_users) {
    return;
  }

  // Удаляем пользователей, которые больше не игнорируются.
  SqlParams to_delete;
  for (const auto& u : previously_ignored_users) {
    if (!currently_ignored_users.contains(u)) {
      to_delete.emplace_back(u);
    }
  }
  if (!to_delete.empty()) {
    (void)txn.simple_delete_many_txn(
        "ignored_users",
        "ignored_user_id",
        to_delete,
        SqlKeyValues{{"ignorer_user_id", SqlValue(user_id)}});
  }

  // Добавляем вновь игнорируемых пользователей.
  std::vector<SqlParams> to_insert;
  for (const auto& u : currently_ignored_users) {
    if (!previously_ignored_users.contains(u)) {
      to_insert.push_back(SqlParams{SqlValue(user_id), SqlValue(u)});
    }
  }
  if (!to_insert.empty()) {
    txn.simple_insert_many_txn(
        "ignored_users", {"ignorer_user_id", "ignored_user_id"}, to_insert);
  }

  // Инвалидируем ignored_by для симметрической разности (добавленных и удалённых).
  std::vector<CacheKey> changed_ignored_keys;
  for (const auto& u : previously_ignored_users) {
    if (!currently_ignored_users.contains(u)) {
      changed_ignored_keys.push_back(CacheKey{SqlValue(u)});
    }
  }
  for (const auto& u : currently_ignored_users) {
    if (!previously_ignored_users.contains(u)) {
      changed_ignored_keys.push_back(CacheKey{SqlValue(u)});
    }
  }
  invalidate_cache_and_stream_bulk_txn(
      txn, "ignored_by", std::move(changed_ignored_keys));
  invalidate_cache_and_stream_txn(
      txn, "ignored_users", CacheKey{SqlValue(user_id)});
}

int64_t AccountDataWorkerStore::remove_account_data_for_user(
    const std::string& user_id, const std::string& account_data_type) {
  if (!can_write_to_account_data_) {
    throw std::logic_error(
        "This worker is not configured to write to the account_data stream");
  }

  {
    auto id_guard = account_data_id_gen_->get_next();
    const int64_t next_id = id_guard.id();

    const bool row_updated = db_pool_->run_interaction(
        "remove_account_data_for_user",
        [this, next_id, &user_id, &account_data_type](
            LoggingTransaction& txn) -> bool {
          txn.execute(
              "UPDATE account_data "
              "SET stream_id = ?, content = '{}' "
              "WHERE user_id = ? "
              "AND account_data_type = ? "
              "AND content != '{}'",
              {SqlValue(next_id),
               SqlValue(user_id),
               SqlValue(account_data_type)});

          if (txn.rowcount() == 0) {
            return false;
          }

          if (account_data_type == pcp::api::AccountDataTypes::IGNORED_USER_LIST) {
            const auto prev_rows = txn.simple_select_onecol_txn(
                "ignored_users",
                SqlKeyValues{{"ignorer_user_id", SqlValue(user_id)}},
                "ignored_user_id");

            std::vector<CacheKey> removed_keys;
            removed_keys.reserve(prev_rows.size());
            for (const auto& val : prev_rows) {
              removed_keys.push_back(CacheKey{SqlValue(sql_as_str(val))});
            }

            (void)txn.simple_delete_txn(
                "ignored_users",
                SqlKeyValues{{"ignorer_user_id", SqlValue(user_id)}});

            invalidate_cache_and_stream_bulk_txn(
                txn, "ignored_by", std::move(removed_keys));
            invalidate_cache_and_stream_txn(
                txn, "ignored_users", CacheKey{SqlValue(user_id)});
          }

          return true;
        });

    if (row_updated) {
      account_data_stream_cache_->entity_has_changed(user_id, next_id);
      global_account_data_cache_.invalidate(user_id);
      global_account_data_by_type_cache_.prefill(
          {user_id, account_data_type},
          std::optional<pcp::Json>(pcp::Json::object()));
    }
  }

  return account_data_id_gen_->get_current_token();
}

void AccountDataWorkerStore::purge_account_data_for_user(
    const std::string& user_id) {
  db_pool_->run_interaction(
      "purge_account_data_for_user_txn",
      [this, &user_id](LoggingTransaction& txn) {
        purge_account_data_for_user_txn(txn, user_id);
      });
}

void AccountDataWorkerStore::purge_account_data_for_user_txn(
    LoggingTransaction& txn, const std::string& user_id) {
  // Очищаем основные таблицы account_data и room_account_data.
  (void)txn.simple_delete_txn(
      "account_data", SqlKeyValues{{"user_id", SqlValue(user_id)}});
  (void)txn.simple_delete_txn(
      "room_account_data", SqlKeyValues{{"user_id", SqlValue(user_id)}});

  // Удаляем только записи, где пользователь выступает ignorer (не трогая чужие списки).
  (void)txn.simple_delete_txn(
      "ignored_users", SqlKeyValues{{"ignorer_user_id", SqlValue(user_id)}});

  // Удаляем push-правила пользователя.
  (void)txn.simple_delete_txn(
      "push_rules", SqlKeyValues{{"user_name", SqlValue(user_id)}});
  (void)txn.simple_delete_txn(
      "push_rules_enable", SqlKeyValues{{"user_name", SqlValue(user_id)}});
  (void)txn.simple_delete_txn(
      "push_rules_stream", SqlKeyValues{{"user_id", SqlValue(user_id)}});

  // Инвалидируем все связанные кэши и публикуем инвалидации в поток репликации.
  const CacheKey user_key{SqlValue(user_id)};
  invalidate_cache_and_stream_txn(
      txn, "get_account_data_for_room_and_type", user_key);
  invalidate_cache_and_stream_txn(
      txn, "get_global_account_data_for_user", user_key);
  invalidate_cache_and_stream_txn(
      txn, "get_room_account_data_for_user", user_key);
  invalidate_cache_and_stream_txn(
      txn, "get_global_account_data_by_type_for_user", user_key);
  invalidate_cache_and_stream_txn(txn, "get_account_data_for_room", user_key);
  invalidate_cache_and_stream_txn(txn, "get_push_rules_for_user", user_key);
  invalidate_cache_and_stream_txn(txn, "ignored_users", user_key);
  // Пользователь мог фигурировать в ignored_by других пользователей — очищаем кэш целиком.
  invalidate_all_cache_and_stream_txn(txn, "ignored_by");
}

int64_t AccountDataWorkerStore::delete_account_data_for_deactivated_users(
    const pcp::Json& progress, int64_t batch_size) {
  std::string last_user;
  if (progress.is_object()) {
    const auto it = progress.find("last_user");
    if (it != progress.end() && it->is_string()) {
      last_user = it->get<std::string>();
    }
  }

  const int64_t number_deleted = db_pool_->run_interaction(
      "_delete_account_data_for_deactivated_users",
      [this, &last_user, batch_size](LoggingTransaction& txn) -> int64_t {
        txn.execute(
            "SELECT name FROM users "
            "WHERE deactivated = ? AND name > ? "
            "ORDER BY name ASC "
            "LIMIT ?",
            {SqlValue(int64_t{1}), SqlValue(last_user), SqlValue(batch_size)});

        std::vector<std::string> users;
        for (const auto& row : txn.fetchall()) {
          if (!row.empty()) {
            users.push_back(sql_as_str(row[0]));
          }
        }

        for (const auto& user : users) {
          purge_account_data_for_user_txn(txn, user);
        }

        if (!users.empty()) {
          const pcp::Json next_progress{{"last_user", users.back()}};
          if (updates_) {
            updates_->background_update_progress_txn(
                txn, "delete_account_data_for_deactivated_users", next_progress);
          } else {
            txn.execute(
                "UPDATE background_updates SET progress_json = ? "
                "WHERE update_name = ?",
                {SqlValue(pcp::util::encode_json(next_progress)),
                 SqlValue(std::string("delete_account_data_for_deactivated_users"))});
          }
        }

        return static_cast<int64_t>(users.size());
      });

  if (number_deleted < batch_size) {
    if (updates_) {
      updates_->end_background_update("delete_account_data_for_deactivated_users");
    } else {
      (void)db_pool_->simple_delete(
          "background_updates",
          SqlKeyValues{
              {"update_name",
               SqlValue(std::string("delete_account_data_for_deactivated_users"))},
          },
          "end_background_update");
    }
  }

  return number_deleted;
}

// ============================================================================
// Внутренние хуки инвалидации кэшей и потоковой публикации
// ============================================================================

void AccountDataWorkerStore::invalidate_cache_and_stream_txn(
    LoggingTransaction& txn, std::string cache_name, CacheKey keys) {
  txn.call_after([this, name = std::move(cache_name), key = std::move(keys)]() {
    attempt_to_invalidate_cache(name, key);
    stream_cache_invalidation(name, key);
  });
}

void AccountDataWorkerStore::invalidate_cache_and_stream_bulk_txn(
    LoggingTransaction& txn,
    std::string cache_name,
    std::vector<CacheKey> key_tuples) {
  if (key_tuples.empty()) {
    return;
  }
  txn.call_after(
      [this, name = std::move(cache_name), keys = std::move(key_tuples)]() {
        for (const auto& key : keys) {
          attempt_to_invalidate_cache(name, key);
          stream_cache_invalidation(name, key);
        }
      });
}

void AccountDataWorkerStore::invalidate_all_cache_and_stream_txn(
    LoggingTransaction& txn, std::string cache_name) {
  txn.call_after([this, name = std::move(cache_name)]() {
    attempt_to_invalidate_cache(name, std::nullopt);
    stream_cache_invalidation(name, std::nullopt);
  });
}

// ============================================================================
// AccountDataStore
// ============================================================================

AccountDataStore::AccountDataStore(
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
                             std::move(notify_replication)) {}

AccountDataStore::AccountDataStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<BackgroundUpdater> updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    util::NotifyReplicationCallback notify_replication)
    : AccountDataStore(std::move(database),
                       nullptr,
                       clock,
                       config,
                       std::move(updates),
                       std::move(cache_invalidation_stream),
                       std::move(notify_replication)) {}

}  // namespace pcp::storage::main
