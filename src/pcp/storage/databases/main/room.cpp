#include "pcp/storage/databases/main/room.hpp"

#include "pcp/logging/logger.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <stdexcept>
#include <utility>

namespace pcp::storage::main {

namespace {

std::shared_ptr<pcp::logging::Logger> room_logger() {
  return pcp::logging::get_logger("synapse.storage.databases.main.room");
}

// Преобразует ASCII-символы строки в нижний регистр (для LIKE-поиска).
std::string to_lower_ascii(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (const char ch : input) {
    out.push_back(
        static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
  }
  return out;
}

// Сопоставляет строку с шаблоном MXC URI `^mxc://([^/]+)/([^/]+)$`
// (аналог MXC_REGEX в synapse/util/stringutils.py).
std::optional<std::pair<std::string, std::string>> match_mxc_uri(
    std::string_view url) {
  constexpr std::string_view kPrefix = "mxc://";
  if (!url.starts_with(kPrefix)) {
    return std::nullopt;
  }
  const std::string_view rest = url.substr(kPrefix.size());
  const std::size_t slash = rest.find('/');
  if (slash == std::string_view::npos || slash == 0 ||
      slash + 1 >= rest.size()) {
    return std::nullopt;
  }
  const std::string_view server = rest.substr(0, slash);
  const std::string_view media_id = rest.substr(slash + 1);
  if (media_id.find('/') != std::string_view::npos) {
    return std::nullopt;
  }
  return std::pair<std::string, std::string>{std::string(server),
                                             std::string(media_id)};
}

// Проверяет версию комнаты в KNOWN_ROOM_VERSIONS (перевод _retrieve_and_check_room_version).
pcp::api::RoomVersion retrieve_and_check_room_version(
    const std::string& room_id, const std::string& room_version_id) {
  const auto version = pcp::api::known_room_versions().get(room_version_id);
  if (!version.has_value()) {
    throw pcp::api::UnsupportedRoomVersionError(
        "Room " + room_id + " uses an unknown room version " + room_version_id);
  }
  return *version;
}

// Вспомогательная конвертация опциональной строки в JSON (строка или null).
pcp::Json opt_str_to_json(const std::optional<std::string>& val) {
  if (val.has_value()) {
    return pcp::Json(*val);
  }
  return pcp::Json(nullptr);
}

// Извлекает строковое поле из JSON-объекта, возвращая default_val при отсутствии/ином типе.
std::string json_get_string(const pcp::Json& obj,
                            std::string_view key,
                            std::string_view default_val = "") {
  if (!obj.is_object()) {
    return std::string(default_val);
  }
  const auto it = obj.find(std::string(key));
  if (it != obj.end() && it->is_string()) {
    return it->get<std::string>();
  }
  return std::string(default_val);
}

bool json_get_bool(const pcp::Json& obj,
                   std::string_view key,
                   bool default_val = false) {
  if (!obj.is_object()) {
    return default_val;
  }
  const auto it = obj.find(std::string(key));
  if (it != obj.end() && it->is_boolean()) {
    return it->get<bool>();
  }
  return default_val;
}

constexpr std::array<std::string_view, 4> kReplaceRoomDepthSqlCommands = {
    "DROP TRIGGER populate_min_depth2_trigger ON room_depth",
    "DROP FUNCTION populate_min_depth2()",
    "ALTER TABLE room_depth DROP COLUMN min_depth",
    "ALTER TABLE room_depth RENAME COLUMN min_depth2 TO min_depth",
};

// Максимальное число участников одного типа членства в get_room_summary (HEROES_MAX_MEMBERS).
constexpr int64_t kRoomSummaryMaxMembers = 6;

}  // namespace

// ============================================================================
// Сериализация структур данных и RoomSortOrder
// ============================================================================

pcp::Json RoomStats::to_json() const {
  return pcp::Json{
      {"room_id", room_id},
      {"name", opt_str_to_json(name)},
      {"canonical_alias", opt_str_to_json(canonical_alias)},
      {"joined_members", joined_members},
      {"joined_local_members", joined_local_members},
      {"version", opt_str_to_json(version)},
      {"creator", opt_str_to_json(creator)},
      {"encryption", opt_str_to_json(encryption)},
      {"federatable", federatable},
      {"public", is_public},
      {"join_rules", opt_str_to_json(join_rules)},
      {"guest_access", opt_str_to_json(guest_access)},
      {"history_visibility", opt_str_to_json(history_visibility)},
      {"state_events", state_events},
      {"avatar", opt_str_to_json(avatar)},
      {"topic", opt_str_to_json(topic)},
      {"room_type", opt_str_to_json(room_type)},
  };
}

pcp::Json UserReport::to_json() const {
  return pcp::Json{
      {"id", id},
      {"received_ts", received_ts},
      {"target_user_id", target_user_id},
      {"user_id", user_id},
      {"reason", opt_str_to_json(reason)},
  };
}

std::optional<RoomSortOrder> room_sort_order_from_string(
    std::string_view value) noexcept {
  if (value == "alphabetical") return RoomSortOrder::ALPHABETICAL;
  if (value == "size") return RoomSortOrder::SIZE;
  if (value == "name") return RoomSortOrder::NAME;
  if (value == "canonical_alias") return RoomSortOrder::CANONICAL_ALIAS;
  if (value == "joined_members") return RoomSortOrder::JOINED_MEMBERS;
  if (value == "joined_local_members") return RoomSortOrder::JOINED_LOCAL_MEMBERS;
  if (value == "version") return RoomSortOrder::VERSION;
  if (value == "creator") return RoomSortOrder::CREATOR;
  if (value == "encryption") return RoomSortOrder::ENCRYPTION;
  if (value == "federatable") return RoomSortOrder::FEDERATABLE;
  if (value == "public") return RoomSortOrder::PUBLIC;
  if (value == "join_rules") return RoomSortOrder::JOIN_RULES;
  if (value == "guest_access") return RoomSortOrder::GUEST_ACCESS;
  if (value == "history_visibility") return RoomSortOrder::HISTORY_VISIBILITY;
  if (value == "state_events") return RoomSortOrder::STATE_EVENTS;
  return std::nullopt;
}

std::string_view room_sort_order_to_string(RoomSortOrder order) noexcept {
  switch (order) {
    case RoomSortOrder::ALPHABETICAL:
      return "alphabetical";
    case RoomSortOrder::SIZE:
      return "size";
    case RoomSortOrder::NAME:
      return "name";
    case RoomSortOrder::CANONICAL_ALIAS:
      return "canonical_alias";
    case RoomSortOrder::JOINED_MEMBERS:
      return "joined_members";
    case RoomSortOrder::JOINED_LOCAL_MEMBERS:
      return "joined_local_members";
    case RoomSortOrder::VERSION:
      return "version";
    case RoomSortOrder::CREATOR:
      return "creator";
    case RoomSortOrder::ENCRYPTION:
      return "encryption";
    case RoomSortOrder::FEDERATABLE:
      return "federatable";
    case RoomSortOrder::PUBLIC:
      return "public";
    case RoomSortOrder::JOIN_RULES:
      return "join_rules";
    case RoomSortOrder::GUEST_ACCESS:
      return "guest_access";
    case RoomSortOrder::HISTORY_VISIBILITY:
      return "history_visibility";
    case RoomSortOrder::STATE_EVENTS:
      return "state_events";
  }
  return "name";
}

// ============================================================================
// RoomWorkerStore — конструкторы и инициализация
// ============================================================================

RoomWorkerStore::RoomWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates,
    pcp::storage::util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(std::move(database),
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      updates_(updates),
      notify_replication_(std::move(notify_replication)) {
  init_room_worker_store(nullptr);
}

RoomWorkerStore::RoomWorkerStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates,
    pcp::storage::util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      updates_(updates),
      notify_replication_(std::move(notify_replication)) {
  init_room_worker_store(db_conn);
}

RoomWorkerStore::RoomWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates,
    pcp::storage::util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(std::move(database),
                   clock,
                   std::move(server_name),
                   std::move(cache_invalidation_stream)),
      updates_(updates),
      notify_replication_(std::move(notify_replication)) {
  init_room_worker_store(nullptr);
}

void RoomWorkerStore::init_room_worker_store(
    LoggingDatabaseConnection* db_conn) {
  if (config_ptr() != nullptr) {
    instance_name_ = config_ptr()->worker.instance_name;
    const auto& writers =
        config_ptr()->worker.writers.quarantined_media_changes;
    can_write_quarantined_media_changes_ =
        std::find(writers.begin(), writers.end(), instance_name_) !=
        writers.end();
  } else {
    instance_name_ = "master";
    can_write_quarantined_media_changes_ = true;
  }

  init_room_caches();

  // Если при запуске передано активное соединение БД, инициализируем
  // многописательские генераторы немедленно (как в upstream __init__).
  if (db_conn != nullptr) {
    ensure_un_partial_stated_rooms_id_gen(db_conn);
    ensure_quarantined_media_id_gen(db_conn);
  }

  if (updates_ != nullptr) {
    updates_->register_background_update_handler(
        std::string(RoomBackgroundUpdates::FLAG_EXISTING_QUARANTINED_MEDIA),
        [this](const pcp::Json& progress, int64_t batch_size) {
          return this->flag_existing_quarantined_media(progress, batch_size);
        });
  }
}

void RoomWorkerStore::register_background_updates(BackgroundUpdater& updates) {
  updates_ = &updates;
  updates.register_background_update_handler(
      std::string(RoomBackgroundUpdates::FLAG_EXISTING_QUARANTINED_MEDIA),
      [this](const pcp::Json& progress, int64_t batch_size) {
        return this->flag_existing_quarantined_media(progress, batch_size);
      });
}

void RoomWorkerStore::register_or_chain_cache(const std::string& cache_name,
                                              CacheInvalidator invalidator) {
  std::lock_guard<std::mutex> lock(caches_mutex_);
  auto it = local_caches_.find(cache_name);
  if (it == local_caches_.end()) {
    local_caches_.emplace(cache_name, std::move(invalidator));
    return;
  }
  CacheInvalidator prev = std::move(it->second);
  CacheInvalidator next = std::move(invalidator);
  it->second = CacheInvalidator{
      .invalidate_local =
          [prev_local = std::move(prev.invalidate_local),
           next_local = std::move(next.invalidate_local)](const CacheKey& key) {
            if (prev_local) {
              prev_local(key);
            }
            if (next_local) {
              next_local(key);
            }
          },
      .invalidate_all =
          [prev_all = std::move(prev.invalidate_all),
           next_all = std::move(next.invalidate_all)]() {
            if (prev_all) {
              prev_all();
            }
            if (next_all) {
              next_all();
            }
          },
  };
}

void RoomWorkerStore::init_room_caches() {
  auto make_string_key_opts = [&](std::size_t max_size, const char* name) {
    pcp::util::caches::LruCacheOptions<std::string, bool> opts;
    opts.max_size = max_size;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name = name;
    return opts;
  };

  is_room_blocked_cache_ =
      std::make_unique<pcp::util::caches::LruCache<std::string, bool>>(
          make_string_key_opts(10000, "is_room_blocked"));
  register_or_chain_cache(
      "is_room_blocked",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty() && is_room_blocked_cache_) {
                  if (const auto room_id = sql_as_opt_str(key[0]);
                      room_id.has_value()) {
                    is_room_blocked_cache_->invalidate(*room_id);
                  }
                }
              },
          .invalidate_all =
              [this]() {
                if (is_room_blocked_cache_) {
                  is_room_blocked_cache_->invalidate_all();
                }
              },
      });

  {
    pcp::util::caches::LruCacheOptions<std::string,
                                       std::optional<RatelimitOverride>>
        opts;
    opts.max_size = 10000;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name = "get_ratelimit_for_user";
    get_ratelimit_for_user_cache_ = std::make_unique<
        pcp::util::caches::LruCache<std::string,
                                    std::optional<RatelimitOverride>>>(
        std::move(opts));
  }
  register_or_chain_cache(
      "get_ratelimit_for_user",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty() && get_ratelimit_for_user_cache_) {
                  if (const auto user_id = sql_as_opt_str(key[0]);
                      user_id.has_value()) {
                    get_ratelimit_for_user_cache_->invalidate(*user_id);
                  }
                }
              },
          .invalidate_all =
              [this]() {
                if (get_ratelimit_for_user_cache_) {
                  get_ratelimit_for_user_cache_->invalidate_all();
                }
              },
      });

  {
    pcp::util::caches::LruCacheOptions<std::string, pcp::types::RetentionPolicy>
        opts;
    opts.max_size = 5000;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name = "get_retention_policy_for_room";
    get_retention_policy_for_room_cache_ = std::make_unique<
        pcp::util::caches::LruCache<std::string, pcp::types::RetentionPolicy>>(
        std::move(opts));
  }
  register_or_chain_cache(
      "get_retention_policy_for_room",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty() && get_retention_policy_for_room_cache_) {
                  if (const auto room_id = sql_as_opt_str(key[0]);
                      room_id.has_value()) {
                    get_retention_policy_for_room_cache_->invalidate(*room_id);
                  }
                }
              },
          .invalidate_all =
              [this]() {
                if (get_retention_policy_for_room_cache_) {
                  get_retention_policy_for_room_cache_->invalidate_all();
                }
              },
      });

  {
    pcp::util::caches::LruCacheOptions<std::string, std::set<std::string>> opts;
    opts.max_size = 5000;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name = "_get_partial_state_servers_at_join";
    opts.size_callback = [](const std::set<std::string>& s) -> std::size_t {
      return std::max<std::size_t>(1, s.size());
    };
    partial_state_servers_at_join_cache_ = std::make_unique<
        pcp::util::caches::LruCache<std::string, std::set<std::string>>>(
        std::move(opts));
  }
  register_or_chain_cache(
      "_get_partial_state_servers_at_join",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty() && partial_state_servers_at_join_cache_) {
                  if (const auto room_id = sql_as_opt_str(key[0]);
                      room_id.has_value()) {
                    partial_state_servers_at_join_cache_->invalidate(*room_id);
                  }
                }
              },
          .invalidate_all =
              [this]() {
                if (partial_state_servers_at_join_cache_) {
                  partial_state_servers_at_join_cache_->invalidate_all();
                }
              },
      });

  is_partial_state_room_cache_ =
      std::make_unique<pcp::util::caches::LruCache<std::string, bool>>(
          make_string_key_opts(10000, "is_partial_state_room"));
  register_or_chain_cache(
      "is_partial_state_room",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty() && is_partial_state_room_cache_) {
                  if (const auto room_id = sql_as_opt_str(key[0]);
                      room_id.has_value()) {
                    is_partial_state_room_cache_->invalidate(*room_id);
                  }
                }
              },
          .invalidate_all =
              [this]() {
                if (is_partial_state_room_cache_) {
                  is_partial_state_room_cache_->invalidate_all();
                }
              },
      });

  register_or_chain_cache(
      "get_partial_rooms",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey&) {
                std::lock_guard<std::mutex> lock(partial_rooms_cache_mutex_);
                partial_rooms_cache_.reset();
              },
          .invalidate_all =
              [this]() {
                std::lock_guard<std::mutex> lock(partial_rooms_cache_mutex_);
                partial_rooms_cache_.reset();
              },
      });

  {
    pcp::util::caches::LruCacheOptions<std::string, std::string> opts;
    opts.max_size = 10000;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name = "get_room_version_id";
    get_room_version_id_cache_ =
        std::make_unique<pcp::util::caches::LruCache<std::string, std::string>>(
            std::move(opts));
  }
  register_or_chain_cache(
      "get_room_version_id",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty() && get_room_version_id_cache_) {
                  if (const auto room_id = sql_as_opt_str(key[0]);
                      room_id.has_value()) {
                    get_room_version_id_cache_->invalidate(*room_id);
                  }
                }
              },
          .invalidate_all =
              [this]() {
                if (get_room_version_id_cache_) {
                  get_room_version_id_cache_->invalidate_all();
                }
              },
      });

  {
    pcp::util::caches::LruCacheOptions<std::string, std::optional<std::string>>
        opts;
    opts.max_size = 10000;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name = "get_room_type";
    get_room_type_cache_ = std::make_unique<
        pcp::util::caches::LruCache<std::string, std::optional<std::string>>>(
        std::move(opts));
  }
  register_or_chain_cache(
      "get_room_type",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty() && get_room_type_cache_) {
                  if (const auto room_id = sql_as_opt_str(key[0]);
                      room_id.has_value()) {
                    get_room_type_cache_->invalidate(*room_id);
                  }
                }
              },
          .invalidate_all =
              [this]() {
                if (get_room_type_cache_) {
                  get_room_type_cache_->invalidate_all();
                }
              },
      });

  {
    pcp::util::caches::LruCacheOptions<std::string, std::set<std::string>> opts;
    opts.max_size = 100000;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name = "room_store_get_rooms_for_user";
    opts.size_callback = [](const std::set<std::string>& s) -> std::size_t {
      return std::max<std::size_t>(1, s.size());
    };
    room_store_rooms_for_user_cache_ = std::make_unique<
        pcp::util::caches::LruCache<std::string, std::set<std::string>>>(
        std::move(opts));
  }
  register_or_chain_cache(
      "get_rooms_for_user",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty() && room_store_rooms_for_user_cache_) {
                  if (const auto user_id = sql_as_opt_str(key[0]);
                      user_id.has_value()) {
                    room_store_rooms_for_user_cache_->invalidate(*user_id);
                  }
                }
              },
          .invalidate_all =
              [this]() {
                if (room_store_rooms_for_user_cache_) {
                  room_store_rooms_for_user_cache_->invalidate_all();
                }
              },
      });

  {
    pcp::util::caches::LruCacheOptions<std::string,
                                       std::map<std::string, MemberSummary>>
        opts;
    opts.max_size = 50000;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name = "room_store_get_room_summary";
    room_store_room_summary_cache_ = std::make_unique<
        pcp::util::caches::LruCache<std::string,
                                    std::map<std::string, MemberSummary>>>(
        std::move(opts));
  }
  register_or_chain_cache(
      "get_room_summary",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty() && room_store_room_summary_cache_) {
                  if (const auto room_id = sql_as_opt_str(key[0]);
                      room_id.has_value()) {
                    room_store_room_summary_cache_->invalidate(*room_id);
                  }
                }
              },
          .invalidate_all =
              [this]() {
                if (room_store_room_summary_cache_) {
                  room_store_room_summary_cache_->invalidate_all();
                }
              },
      });

  {
    pcp::util::caches::LruCacheOptions<std::string, std::set<std::string>> opts;
    opts.max_size = 10000;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name = "room_store_get_forgotten_rooms_for_user";
    opts.size_callback = [](const std::set<std::string>& s) -> std::size_t {
      return std::max<std::size_t>(1, s.size());
    };
    room_store_forgotten_rooms_cache_ = std::make_unique<
        pcp::util::caches::LruCache<std::string, std::set<std::string>>>(
        std::move(opts));
  }
  register_or_chain_cache(
      "get_forgotten_rooms_for_user",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty() && room_store_forgotten_rooms_cache_) {
                  if (const auto user_id = sql_as_opt_str(key[0]);
                      user_id.has_value()) {
                    room_store_forgotten_rooms_cache_->invalidate(*user_id);
                  }
                }
              },
          .invalidate_all =
              [this]() {
                if (room_store_forgotten_rooms_cache_) {
                  room_store_forgotten_rooms_cache_->invalidate_all();
                }
              },
      });
}

void RoomWorkerStore::ensure_un_partial_stated_rooms_id_gen(
    LoggingDatabaseConnection* db_conn) {
  std::lock_guard<std::mutex> lock(id_gen_mutex_);
  if (un_partial_stated_rooms_stream_id_gen_) {
    return;
  }

  auto build = [&](Connection& conn) {
    pcp::storage::util::MultiWriterIdGeneratorOptions opts;
    opts.stream_name = "un_partial_stated_room_stream";
    opts.server_name = server_name_;
    opts.instance_name = instance_name_;
    opts.tables = {{"un_partial_stated_room_stream", "instance_name", "stream_id"}};
    opts.sequence_name = "un_partial_stated_room_stream_sequence";
    opts.writers = {"master"};
    opts.positive = true;
    opts.notify_replication = notify_replication_;
    un_partial_stated_rooms_stream_id_gen_ =
        std::make_unique<pcp::storage::util::MultiWriterIdGenerator>(
            conn, db_pool_.get(), std::move(opts));
  };

  if (db_conn != nullptr) {
    build(*db_conn);
  } else {
    db_pool_->run_with_connection(
        [&](LoggingDatabaseConnection& conn) { build(conn); });
  }
}

void RoomWorkerStore::ensure_quarantined_media_id_gen(
    LoggingDatabaseConnection* db_conn) {
  std::lock_guard<std::mutex> lock(id_gen_mutex_);
  if (quarantined_media_changes_id_gen_) {
    return;
  }

  auto build = [&](Connection& conn) {
    pcp::storage::util::MultiWriterIdGeneratorOptions opts;
    opts.stream_name = std::string(QUARANTINED_MEDIA_STREAM_NAME);
    opts.server_name = server_name_;
    opts.instance_name = instance_name_;
    opts.tables = {{"quarantined_media_changes", "instance_name", "stream_id"}};
    opts.sequence_name = "quarantined_media_id_seq";
    if (config_ptr() != nullptr) {
      opts.writers = config_ptr()->worker.writers.quarantined_media_changes;
    } else {
      opts.writers = {"master"};
    }
    opts.positive = true;
    opts.notify_replication = notify_replication_;
    quarantined_media_changes_id_gen_ =
        std::make_unique<pcp::storage::util::MultiWriterIdGenerator>(
            conn, db_pool_.get(), std::move(opts));
  };

  if (db_conn != nullptr) {
    build(*db_conn);
  } else {
    db_pool_->run_with_connection(
        [&](LoggingDatabaseConnection& conn) { build(conn); });
  }
}

void RoomWorkerStore::invalidate_cache_and_stream(
    LoggingTransaction& txn,
    const std::string& cache_name,
    const std::optional<CacheKey>& keys) {
  txn.call_after([this, cache_name, keys]() {
    attempt_to_invalidate_cache(cache_name, keys);
    stream_cache_invalidation(cache_name, keys);
  });
}

void RoomWorkerStore::invalidate_all_cache_and_stream(
    LoggingTransaction& txn, const std::string& cache_name) {
  invalidate_cache_and_stream(txn, cache_name, std::nullopt);
}

void RoomWorkerStore::report_bg_update_progress_txn(
    LoggingTransaction& txn,
    std::string_view update_name,
    const pcp::Json& progress) {
  if (updates_ != nullptr) {
    updates_->background_update_progress_txn(txn, update_name, progress);
    return;
  }
  txn.execute(
      "UPDATE background_updates SET progress_json = ? WHERE update_name = ?",
      SqlParams{SqlValue(progress.dump()), SqlValue(std::string(update_name))});
}

void RoomWorkerStore::report_bg_update_progress(std::string_view update_name,
                                                const pcp::Json& progress) {
  if (updates_ != nullptr) {
    updates_->background_update_progress(update_name, progress);
    return;
  }
  db_pool_->run_interaction(
      "background_update_progress", [&](LoggingTransaction& txn) {
        report_bg_update_progress_txn(txn, update_name, progress);
      });
}

void RoomWorkerStore::finish_bg_update(std::string_view update_name) {
  if (updates_ != nullptr) {
    updates_->end_background_update(update_name);
    return;
  }
  db_pool_->simple_delete(
      "background_updates",
      SqlKeyValues{{"update_name", SqlValue(std::string(update_name))}},
      "end_background_update");
}

void RoomWorkerStore::process_replication_position(
    std::string_view stream_name,
    std::string_view instance_name,
    int64_t token) {
  if (stream_name == UN_PARTIAL_STATED_ROOM_STREAM_NAME) {
    get_un_partial_stated_rooms_id_generator().advance(instance_name, token);
  } else if (stream_name == QUARANTINED_MEDIA_STREAM_NAME) {
    get_quarantined_media_stream_id_generator().advance(instance_name, token);
  }
  SQLBaseStore::process_replication_position(stream_name, instance_name, token);
}

// ============================================================================
// Фоновое обновление flag_existing_quarantined_media
// ============================================================================

int64_t RoomWorkerStore::flag_existing_quarantined_media(
    const pcp::Json& progress, int64_t batch_size) {
  const std::string last_local_media_id =
      json_get_string(progress, "last_local_media_id", "");
  const std::string last_remote_media_id =
      json_get_string(progress, "last_remote_media_id", "");
  const std::string last_remote_origin =
      json_get_string(progress, "last_remote_origin", "");
  const bool local_done = json_get_bool(progress, "local_done", false);
  const bool remote_done = json_get_bool(progress, "remote_done", false);

  auto flag_quarantined = [&](LoggingTransaction& txn) -> int64_t {
    std::vector<std::pair<std::optional<std::string>, std::string>>
        local_media_result;
    std::vector<std::pair<std::optional<std::string>, std::string>>
        remote_media_result;

    if (!local_done) {
      txn.execute(
          "SELECT NULL AS media_origin, media_id "
          "FROM local_media_repository "
          "WHERE quarantined_by IS NOT NULL "
          "AND media_id > ? "
          "ORDER BY media_id "
          "LIMIT ?",
          SqlParams{SqlValue(last_local_media_id), SqlValue(batch_size)});
      const auto rows = txn.fetchall();
      local_media_result.reserve(rows.size());
      for (const auto& row : rows) {
        if (row.size() >= 2 && !sql_is_null(row[1])) {
          local_media_result.emplace_back(std::nullopt, sql_as_str(row[1]));
        }
      }
      if (!local_media_result.empty()) {
        insert_quarantine_changes_txn(txn, local_media_result, true);
      }
    }

    if (!remote_done) {
      txn.execute(
          "SELECT media_origin, media_id "
          "FROM remote_media_cache "
          "WHERE quarantined_by IS NOT NULL "
          "AND (media_origin, media_id) > (?, ?) "
          "ORDER BY media_origin, media_id "
          "LIMIT ?",
          SqlParams{SqlValue(last_remote_origin),
                    SqlValue(last_remote_media_id),
                    SqlValue(batch_size)});
      const auto rows = txn.fetchall();
      remote_media_result.reserve(rows.size());
      for (const auto& row : rows) {
        if (row.size() >= 2 && !sql_is_null(row[1])) {
          remote_media_result.emplace_back(sql_as_opt_str(row[0]),
                                           sql_as_str(row[1]));
        }
      }
      if (!remote_media_result.empty()) {
        insert_quarantine_changes_txn(txn, remote_media_result, true);
      }
    }

    pcp::Json new_progress = {
        {"last_local_media_id", last_local_media_id},
        {"last_remote_media_id", last_remote_media_id},
        {"last_remote_origin", last_remote_origin},
        {"local_done", local_done},
        {"remote_done", remote_done},
    };
    if (!local_media_result.empty()) {
      new_progress["last_local_media_id"] = local_media_result.back().second;
    } else {
      new_progress["local_done"] = true;
    }
    if (!remote_media_result.empty()) {
      new_progress["last_remote_origin"] =
          opt_str_to_json(remote_media_result.back().first);
      new_progress["last_remote_media_id"] = remote_media_result.back().second;
    } else {
      new_progress["remote_done"] = true;
    }

    report_bg_update_progress_txn(
        txn, RoomBackgroundUpdates::FLAG_EXISTING_QUARANTINED_MEDIA, new_progress);

    return static_cast<int64_t>(local_media_result.size() +
                                remote_media_result.size());
  };

  room_logger()->infof(
      "Flagging existing quarantined media with local offset %s and remote "
      "offset %s/%s",
      last_local_media_id.c_str(),
      last_remote_origin.c_str(),
      last_remote_media_id.c_str());

  const int64_t num_flagged = db_pool_->run_interaction(
      "_flag_existing_quarantined_media.flag_quarantined", flag_quarantined);
  if (num_flagged <= 0) {
    finish_bg_update(RoomBackgroundUpdates::FLAG_EXISTING_QUARANTINED_MEDIA);
  }
  return num_flagged;
}

// ============================================================================
// Базовые операции с комнатами
// ============================================================================

void RoomWorkerStore::store_room(const std::string& room_id,
                                 const std::string& room_creator_user_id,
                                 bool is_public,
                                 const pcp::api::RoomVersion& room_version) {
  try {
    db_pool_->simple_insert(
        "rooms",
        SqlKeyValues{
            {"room_id", SqlValue(room_id)},
            {"creator", SqlValue(room_creator_user_id)},
            {"is_public", SqlValue(is_public)},
            {"room_version", SqlValue(std::string(room_version.identifier))},
            {"has_auth_chain_index", SqlValue(true)},
        },
        "store_room");
    attempt_to_invalidate_cache("get_room_version_id",
                                CacheKey{SqlValue(room_id)});
    stream_cache_invalidation("get_room_version_id",
                              CacheKey{SqlValue(room_id)});
  } catch (const std::exception& e) {
    room_logger()->errorf("store_room with room_id=%s failed: %s",
                          room_id.c_str(),
                          e.what());
    throw pcp::api::StoreError(500, "Problem creating room.");
  }
}

std::optional<std::pair<bool, bool>> RoomWorkerStore::get_room(
    const std::string& room_id) {
  const auto row = db_pool_->simple_select_one(
      "rooms",
      SqlKeyValues{{"room_id", SqlValue(room_id)}},
      {"is_public", "has_auth_chain_index"},
      /*allow_none=*/true,
      "get_room");
  if (!row.has_value() || row->size() < 2) {
    return std::nullopt;
  }
  return std::pair<bool, bool>{sql_as_bool((*row)[0], false),
                               sql_as_bool((*row)[1], false)};
}

std::string RoomWorkerStore::get_room_version_id(const std::string& room_id) {
  if (get_room_version_id_cache_) {
    if (auto cached = get_room_version_id_cache_->get(room_id);
        cached.has_value()) {
      return *cached;
    }
  }

  const std::string version_id = db_pool_->run_interaction(
      "get_room_version_id_txn", [&](LoggingTransaction& txn) {
        return get_room_version_id_txn(txn, room_id);
      });

  if (get_room_version_id_cache_) {
    get_room_version_id_cache_->set(room_id, version_id);
  }
  return version_id;
}

std::string RoomWorkerStore::get_room_version_id_txn(
    LoggingTransaction& txn, const std::string& room_id) {
  const auto room_version = db_pool_->simple_select_one_onecol_txn(
      txn,
      "rooms",
      SqlKeyValues{{"room_id", SqlValue(room_id)}},
      "room_version",
      /*allow_none=*/true);

  if (!room_version.has_value() || sql_is_null(*room_version)) {
    throw pcp::api::NotFoundError("Could not find room_version for " + room_id);
  }
  return sql_as_str(*room_version);
}

pcp::api::RoomVersion RoomWorkerStore::get_room_version(
    const std::string& room_id) {
  const std::string room_version_id = get_room_version_id(room_id);
  return retrieve_and_check_room_version(room_id, room_version_id);
}

pcp::api::RoomVersion RoomWorkerStore::get_room_version_txn(
    LoggingTransaction& txn, const std::string& room_id) {
  const std::string room_version_id = get_room_version_id_txn(txn, room_id);
  return retrieve_and_check_room_version(room_id, room_version_id);
}

std::optional<std::string> RoomWorkerStore::get_room_type(
    const std::string& room_id) {
  if (get_room_type_cache_) {
    if (auto cached = get_room_type_cache_->get(room_id); cached.has_value()) {
      return *cached;
    }
  }

  auto result = db_pool_->run_interaction(
      "get_room_type", [&](LoggingTransaction& txn) -> std::optional<std::string> {
        txn.execute(
            "SELECT ej.json FROM current_state_events cse "
            "INNER JOIN event_json ej USING (room_id, event_id) "
            "WHERE cse.room_id = ? AND cse.type = ? AND cse.state_key = ?",
            SqlParams{SqlValue(room_id),
                      SqlValue(std::string(pcp::api::EventTypes::Create)),
                      SqlValue(std::string(""))});
        const auto row = txn.fetchone();
        if (!row.has_value() || row->empty() || sql_is_null((*row)[0])) {
          return std::nullopt;
        }
        const pcp::Json event_dict = db_to_json((*row)[0]);
        if (!event_dict.is_object()) {
          return std::nullopt;
        }
        const auto content_it = event_dict.find("content");
        if (content_it == event_dict.end() || !content_it->is_object()) {
          return std::nullopt;
        }
        const auto type_it = content_it->find(
            std::string(pcp::api::EventContentFields::ROOM_TYPE));
        if (type_it != content_it->end() && type_it->is_string()) {
          return type_it->get<std::string>();
        }
        return std::nullopt;
      });

  if (get_room_type_cache_) {
    get_room_type_cache_->set(room_id, result);
  }
  return result;
}

std::optional<RoomStats> RoomWorkerStore::get_room_with_stats(
    const std::string& room_id) {
  auto get_room_with_stats_txn =
      [&](LoggingTransaction& txn) -> std::optional<RoomStats> {
    const std::string_view sql =
        "SELECT room_id, state.name, state.canonical_alias, curr.joined_members, "
        "  curr.local_users_in_room AS joined_local_members, rooms.room_version AS version, "
        "  rooms.creator, state.encryption, state.is_federatable AS federatable, "
        "  rooms.is_public AS public, state.join_rules, state.guest_access, "
        "  state.history_visibility, curr.current_state_events AS state_events, "
        "  state.avatar, state.topic, state.room_type "
        "FROM rooms "
        "LEFT JOIN room_stats_state state USING (room_id) "
        "LEFT JOIN room_stats_current curr USING (room_id) "
        "WHERE room_id = ?";
    txn.execute(sql, SqlParams{SqlValue(room_id)});
    const auto row = txn.fetchone();
    if (!row.has_value() || row->size() < 17) {
      return std::nullopt;
    }

    RoomStats stats;
    stats.room_id = sql_as_str((*row)[0]);
    stats.name = sql_as_opt_str((*row)[1]);
    stats.canonical_alias = sql_as_opt_str((*row)[2]);
    stats.joined_members = sql_as_int((*row)[3], 0);
    stats.joined_local_members = sql_as_int((*row)[4], 0);
    stats.version = sql_as_opt_str((*row)[5]);
    stats.creator = sql_as_opt_str((*row)[6]);
    stats.encryption = sql_as_opt_str((*row)[7]);
    stats.federatable = sql_as_bool((*row)[8], false);
    stats.is_public = sql_as_bool((*row)[9], false);
    stats.join_rules = sql_as_opt_str((*row)[10]);
    stats.guest_access = sql_as_opt_str((*row)[11]);
    stats.history_visibility = sql_as_opt_str((*row)[12]);
    stats.state_events = sql_as_int((*row)[13], 0);
    stats.avatar = sql_as_opt_str((*row)[14]);
    stats.topic = sql_as_opt_str((*row)[15]);
    stats.room_type = sql_as_opt_str((*row)[16]);
    return stats;
  };

  return db_pool_->run_interaction("get_room_with_stats",
                                   get_room_with_stats_txn);
}

std::vector<std::string> RoomWorkerStore::get_public_room_ids() {
  const auto vals = db_pool_->simple_select_onecol(
      "rooms",
      SqlKeyValues{{"is_public", SqlValue(true)}},
      "room_id",
      "get_public_room_ids");
  std::vector<std::string> out;
  out.reserve(vals.size());
  for (const auto& v : vals) {
    if (!sql_is_null(v)) {
      out.push_back(sql_as_str(v));
    }
  }
  return out;
}

std::pair<std::optional<std::string>, SqlParams>
RoomWorkerStore::construct_room_type_where_clause(
    const pcp::Json* room_types) const {
  if (room_types == nullptr || !room_types->is_array() || room_types->empty()) {
    return {std::nullopt, {}};
  }

  std::vector<std::string> clauses;
  SqlParams args;
  bool has_null = false;
  std::set<std::string> non_null_types;

  for (const auto& entry : *room_types) {
    if (entry.is_null()) {
      has_null = true;
    } else if (entry.is_string()) {
      non_null_types.insert(entry.get<std::string>());
    }
  }

  if (has_null) {
    clauses.emplace_back("room_type IS NULL");
  }

  if (!non_null_types.empty()) {
    SqlParams type_vals;
    type_vals.reserve(non_null_types.size());
    for (const auto& t : non_null_types) {
      type_vals.emplace_back(t);
    }
    auto [list_clause, list_args] = make_in_list_sql_clause(
        *database_engine_, "room_type", type_vals, /*negative=*/false);
    clauses.push_back(std::move(list_clause));
    for (auto& a : list_args) {
      args.push_back(std::move(a));
    }
  }

  if (clauses.empty()) {
    return {std::nullopt, {}};
  }

  std::string combined = "(";
  for (std::size_t i = 0; i < clauses.size(); ++i) {
    if (i > 0) {
      combined += " OR ";
    }
    combined += clauses[i];
  }
  combined.push_back(')');
  return {std::move(combined), std::move(args)};
}

int64_t RoomWorkerStore::count_public_rooms(
    const std::optional<pcp::types::ThirdPartyInstanceID>& network_tuple,
    bool ignore_non_federatable,
    const std::optional<pcp::Json>& search_filter) {
  auto count_public_rooms_txn = [&](LoggingTransaction& txn) -> int64_t {
    SqlParams query_args;
    std::string published_sql;

    if (network_tuple.has_value()) {
      if (network_tuple->appservice_id.has_value() &&
          !network_tuple->appservice_id->empty()) {
        published_sql =
            "SELECT room_id FROM appservice_room_list "
            "WHERE appservice_id = ? AND network_id = ?";
        query_args.emplace_back(*network_tuple->appservice_id);
        if (!network_tuple->network_id.has_value()) {
          throw std::invalid_argument(
              "network_tuple.network_id must not be null when appservice_id is set");
        }
        query_args.emplace_back(*network_tuple->network_id);
      } else {
        published_sql = "SELECT room_id FROM rooms WHERE is_public = ?";
        query_args.emplace_back(true);
      }
    } else {
      published_sql =
          "SELECT room_id FROM rooms WHERE is_public = ? "
          "UNION SELECT room_id FROM appservice_room_list";
      query_args.emplace_back(true);
    }

    query_args.emplace_back(std::string(pcp::api::JoinRules::PUBLIC));
    query_args.emplace_back(std::string(pcp::api::JoinRules::KNOCK));
    query_args.emplace_back(std::string(pcp::api::JoinRules::KNOCK_RESTRICTED));
    query_args.emplace_back(
        std::string(pcp::api::HistoryVisibility::WORLD_READABLE));

    std::string extra_clauses;
    if (ignore_non_federatable) {
      extra_clauses += " AND is_federatable = ?";
      query_args.emplace_back(true);
    }

    const pcp::Json* room_types_ptr = nullptr;
    if (search_filter.has_value() && search_filter->is_object()) {
      const auto it = search_filter->find(
          std::string(pcp::api::PublicRoomsFilterFields::ROOM_TYPES));
      if (it != search_filter->end() && !it->is_null()) {
        room_types_ptr = &(*it);
      }
    }

    auto [room_type_clause, type_args] =
        construct_room_type_where_clause(room_types_ptr);
    if (room_type_clause.has_value()) {
      extra_clauses += " AND " + *room_type_clause;
      for (auto& a : type_args) {
        query_args.push_back(std::move(a));
      }
    }

    const std::string sql =
        "SELECT COUNT(*) "
        "FROM (" +
        published_sql +
        ") published "
        "INNER JOIN room_stats_state USING (room_id) "
        "INNER JOIN room_stats_current USING (room_id) "
        "WHERE ("
        "  join_rules = ? "
        "  OR join_rules = ? "
        "  OR join_rules = ? "
        "  OR history_visibility = ?"
        ")" +
        extra_clauses + " AND joined_members > 0";

    txn.execute(sql, query_args);
    const auto row = txn.fetchone();
    if (!row.has_value() || row->empty()) {
      return 0;
    }
    return sql_as_int((*row)[0], 0);
  };

  return db_pool_->run_interaction("count_public_rooms", count_public_rooms_txn);
}

int64_t RoomWorkerStore::get_room_count() {
  return db_pool_->run_interaction("get_rooms", [](LoggingTransaction& txn) {
    txn.execute("SELECT count(*) FROM rooms");
    const auto row = txn.fetchone();
    if (!row.has_value() || row->empty()) {
      return int64_t{0};
    }
    return sql_as_int((*row)[0], 0);
  });
}

std::vector<LargestRoomStats> RoomWorkerStore::get_largest_public_rooms(
    const std::optional<pcp::types::ThirdPartyInstanceID>& network_tuple,
    const std::optional<pcp::Json>& search_filter,
    std::optional<int64_t> limit,
    const std::optional<std::pair<int64_t, std::string>>& bounds,
    bool forwards,
    bool ignore_non_federatable) {
  std::vector<std::string> where_clauses;
  SqlParams query_args;
  std::string published_sql;

  if (network_tuple.has_value()) {
    if (network_tuple->appservice_id.has_value() &&
        !network_tuple->appservice_id->empty()) {
      published_sql =
          "SELECT room_id FROM appservice_room_list "
          "WHERE appservice_id = ? AND network_id = ?";
      query_args.emplace_back(*network_tuple->appservice_id);
      if (!network_tuple->network_id.has_value()) {
        throw std::invalid_argument(
            "network_tuple.network_id must not be null when appservice_id is set");
      }
      query_args.emplace_back(*network_tuple->network_id);
    } else {
      published_sql = "SELECT room_id FROM rooms WHERE is_public = ?";
      query_args.emplace_back(true);
    }
  } else {
    published_sql =
        "SELECT room_id FROM rooms WHERE is_public = ? "
        "UNION SELECT room_id FROM appservice_room_list";
    query_args.emplace_back(true);
  }

  // Параметры условия публичности join_rules / history_visibility.
  query_args.emplace_back(std::string(pcp::api::JoinRules::PUBLIC));
  query_args.emplace_back(std::string(pcp::api::JoinRules::KNOCK));
  query_args.emplace_back(std::string(pcp::api::JoinRules::KNOCK_RESTRICTED));
  query_args.emplace_back(
      std::string(pcp::api::HistoryVisibility::WORLD_READABLE));

  if (bounds.has_value()) {
    const auto& [last_joined_members, last_room_id] = *bounds;
    if (forwards) {
      where_clauses.emplace_back(
          "joined_members <= ? AND (joined_members < ? OR room_id < ?)");
    } else {
      where_clauses.emplace_back(
          "joined_members >= ? AND (joined_members > ? OR room_id > ?)");
    }
    query_args.emplace_back(last_joined_members);
    query_args.emplace_back(last_joined_members);
    query_args.emplace_back(last_room_id);
  }

  if (ignore_non_federatable) {
    where_clauses.emplace_back("is_federatable = ?");
    query_args.emplace_back(true);
  }

  if (search_filter.has_value() && search_filter->is_object()) {
    const auto term_it = search_filter->find(
        std::string(pcp::api::PublicRoomsFilterFields::GENERIC_SEARCH_TERM));
    if (term_it != search_filter->end() && term_it->is_string() &&
        !term_it->get_ref<const std::string&>().empty()) {
      const std::string search_term =
          "%" + to_lower_ascii(term_it->get_ref<const std::string&>()) + "%";
      where_clauses.emplace_back(
          "(LOWER(name) LIKE ? OR LOWER(topic) LIKE ? OR LOWER(canonical_alias) LIKE ?)");
      query_args.emplace_back(search_term);
      query_args.emplace_back(search_term);
      query_args.emplace_back(search_term);
    }
  }

  const pcp::Json* room_types_ptr = nullptr;
  if (search_filter.has_value() && search_filter->is_object()) {
    const auto it = search_filter->find(
        std::string(pcp::api::PublicRoomsFilterFields::ROOM_TYPES));
    if (it != search_filter->end() && !it->is_null()) {
      room_types_ptr = &(*it);
    }
  }

  auto [room_type_clause, type_args] =
      construct_room_type_where_clause(room_types_ptr);
  if (room_type_clause.has_value()) {
    where_clauses.push_back(std::move(*room_type_clause));
    for (auto& a : type_args) {
      query_args.push_back(std::move(a));
    }
  }

  std::string where_clause;
  for (const auto& clause : where_clauses) {
    where_clause += " AND " + clause;
  }

  const std::string dir = forwards ? "DESC" : "ASC";
  std::string sql =
      "SELECT "
      "  room_id, name, topic, canonical_alias, joined_members, "
      "  avatar, history_visibility, guest_access, join_rules, room_type "
      "FROM (" +
      published_sql +
      ") published "
      "INNER JOIN room_stats_state USING (room_id) "
      "INNER JOIN room_stats_current USING (room_id) "
      "WHERE ("
      "  join_rules = ? "
      "  OR join_rules = ? "
      "  OR join_rules = ? "
      "  OR history_visibility = ?"
      ") "
      "AND joined_members > 0" +
      where_clause +
      " ORDER BY joined_members " + dir + ", room_id " + dir;

  if (limit.has_value()) {
    sql += " LIMIT ?";
    query_args.emplace_back(*limit);
  }

  auto get_largest_txn =
      [&](LoggingTransaction& txn) -> std::vector<LargestRoomStats> {
    txn.execute(sql, query_args);
    const auto rows = txn.fetchall();
    std::vector<LargestRoomStats> results;
    results.reserve(rows.size());
    for (const auto& r : rows) {
      if (r.size() < 10) {
        continue;
      }
      LargestRoomStats item;
      item.room_id = sql_as_str(r[0]);
      item.name = sql_as_opt_str(r[1]);
      item.topic = sql_as_opt_str(r[2]);
      item.canonical_alias = sql_as_opt_str(r[3]);
      item.joined_members = sql_as_int(r[4], 0);
      item.avatar = sql_as_opt_str(r[5]);
      item.history_visibility = sql_as_opt_str(r[6]);
      item.guest_access = sql_as_opt_str(r[7]);
      item.join_rules = sql_as_opt_str(r[8]);
      item.room_type = sql_as_opt_str(r[9]);
      item.state_events = 0;
      results.push_back(std::move(item));
    }

    if (!forwards) {
      std::reverse(results.begin(), results.end());
    }
    return results;
  };

  return db_pool_->run_interaction("get_largest_public_rooms", get_largest_txn);
}

// ============================================================================
// Блокировка комнат
// ============================================================================

bool RoomWorkerStore::is_room_blocked(const std::string& room_id) {
  if (is_room_blocked_cache_) {
    if (auto cached = is_room_blocked_cache_->get(room_id);
        cached.has_value()) {
      return *cached;
    }
  }

  const auto val = db_pool_->simple_select_one_onecol(
      "blocked_rooms",
      SqlKeyValues{{"room_id", SqlValue(room_id)}},
      "1",
      /*allow_none=*/true,
      "is_room_blocked");

  const bool blocked = val.has_value() && !sql_is_null(*val);
  if (is_room_blocked_cache_) {
    is_room_blocked_cache_->set(room_id, blocked);
  }
  return blocked;
}

std::optional<std::string> RoomWorkerStore::room_is_blocked_by(
    const std::string& room_id) {
  const auto val = db_pool_->simple_select_one_onecol(
      "blocked_rooms",
      SqlKeyValues{{"room_id", SqlValue(room_id)}},
      "user_id",
      /*allow_none=*/true,
      "room_is_blocked_by");
  if (!val.has_value()) {
    return std::nullopt;
  }
  return sql_as_opt_str(*val);
}

void RoomWorkerStore::block_room(const std::string& room_id,
                                 const std::string& user_id) {
  db_pool_->simple_upsert(
      "blocked_rooms",
      SqlKeyValues{{"room_id", SqlValue(room_id)}},
      SqlKeyValues{},
      SqlKeyValues{{"user_id", SqlValue(user_id)}},
      /*where_clause=*/"",
      "block_room");

  db_pool_->run_interaction(
      "block_room_invalidation", [&](LoggingTransaction& txn) {
        invalidate_cache_and_stream(
            txn, "is_room_blocked", CacheKey{SqlValue(room_id)});
      });
}

void RoomWorkerStore::unblock_room(const std::string& room_id) {
  db_pool_->simple_delete(
      "blocked_rooms",
      SqlKeyValues{{"room_id", SqlValue(room_id)}},
      "unblock_room");

  db_pool_->run_interaction(
      "block_room_invalidation", [&](LoggingTransaction& txn) {
        invalidate_cache_and_stream(
            txn, "is_room_blocked", CacheKey{SqlValue(room_id)});
      });
}

// ============================================================================
// Пагинация комнат (get_rooms_paginate)
// ============================================================================

std::pair<std::vector<pcp::Json>, int64_t> RoomWorkerStore::get_rooms_paginate(
    int64_t start,
    int64_t limit,
    std::string_view order_by,
    bool reverse_order,
    const std::optional<std::string>& search_term,
    std::optional<bool> public_rooms,
    std::optional<bool> empty_rooms) {
  const auto parsed = room_sort_order_from_string(order_by);
  if (!parsed.has_value()) {
    throw pcp::api::StoreError(
        500, "Incorrect value for order_by provided: " + std::string(order_by));
  }
  return get_rooms_paginate(
      start, limit, *parsed, reverse_order, search_term, public_rooms, empty_rooms);
}

std::pair<std::vector<pcp::Json>, int64_t> RoomWorkerStore::get_rooms_paginate(
    int64_t start,
    int64_t limit,
    RoomSortOrder order_by,
    bool reverse_order,
    const std::optional<std::string>& search_term,
    std::optional<bool> public_rooms,
    std::optional<bool> empty_rooms) {
  std::vector<std::string> filters;
  SqlParams where_args;

  if (search_term.has_value() && !search_term->empty()) {
    const std::string lower_term = to_lower_ascii(*search_term);
    filters.emplace_back(
        "(LOWER(state.name) LIKE ? OR LOWER(state.canonical_alias) LIKE ? OR state.room_id = ?)");
    where_args.emplace_back("%" + lower_term + "%");
    where_args.emplace_back("#%" + lower_term + "%:%");
    where_args.emplace_back(*search_term);
  }

  if (public_rooms.has_value()) {
    filters.emplace_back("rooms.is_public = ?");
    where_args.emplace_back(*public_rooms);
  }

  if (empty_rooms.has_value()) {
    if (*empty_rooms) {
      filters.emplace_back("curr.joined_members = 0");
    } else {
      filters.emplace_back("curr.joined_members <> 0");
    }
  }

  std::string where_clause;
  if (!filters.empty()) {
    where_clause = "WHERE ";
    for (std::size_t i = 0; i < filters.size(); ++i) {
      if (i > 0) {
        where_clause += " AND ";
      }
      where_clause += filters[i];
    }
  }

  std::string_view order_by_column;
  bool order_by_asc = true;

  switch (order_by) {
    case RoomSortOrder::SIZE:
    case RoomSortOrder::JOINED_MEMBERS:
      order_by_column = "curr.joined_members";
      order_by_asc = false;
      break;
    case RoomSortOrder::ALPHABETICAL:
    case RoomSortOrder::NAME:
      order_by_column = "state.name";
      order_by_asc = true;
      break;
    case RoomSortOrder::CANONICAL_ALIAS:
      order_by_column = "state.canonical_alias";
      order_by_asc = true;
      break;
    case RoomSortOrder::JOINED_LOCAL_MEMBERS:
      order_by_column = "curr.local_users_in_room";
      order_by_asc = false;
      break;
    case RoomSortOrder::VERSION:
      order_by_column = "rooms.room_version";
      order_by_asc = false;
      break;
    case RoomSortOrder::CREATOR:
      order_by_column = "rooms.creator";
      order_by_asc = true;
      break;
    case RoomSortOrder::ENCRYPTION:
      order_by_column = "state.encryption";
      order_by_asc = true;
      break;
    case RoomSortOrder::FEDERATABLE:
      order_by_column = "state.is_federatable";
      order_by_asc = true;
      break;
    case RoomSortOrder::PUBLIC:
      order_by_column = "rooms.is_public";
      order_by_asc = true;
      break;
    case RoomSortOrder::JOIN_RULES:
      order_by_column = "state.join_rules";
      order_by_asc = true;
      break;
    case RoomSortOrder::GUEST_ACCESS:
      order_by_column = "state.guest_access";
      order_by_asc = true;
      break;
    case RoomSortOrder::HISTORY_VISIBILITY:
      order_by_column = "state.history_visibility";
      order_by_asc = true;
      break;
    case RoomSortOrder::STATE_EVENTS:
      order_by_column = "curr.current_state_events";
      order_by_asc = false;
      break;
  }

  if (reverse_order) {
    order_by_asc = !order_by_asc;
  }

  const std::string direction = order_by_asc ? "ASC" : "DESC";

  const std::string info_sql =
      "SELECT state.room_id, state.name, state.canonical_alias, curr.joined_members, "
      "  curr.local_users_in_room, rooms.room_version, rooms.creator, "
      "  state.encryption, state.is_federatable, rooms.is_public, state.join_rules, "
      "  state.guest_access, state.history_visibility, curr.current_state_events, "
      "  state.room_type "
      "FROM room_stats_state state "
      "INNER JOIN room_stats_current curr USING (room_id) "
      "INNER JOIN rooms USING (room_id) " +
      where_clause + " ORDER BY " + std::string(order_by_column) + " " +
      direction + ", state.room_id " + direction + " LIMIT ? OFFSET ?";

  const std::string count_sql =
      "SELECT count(*) FROM ("
      "  SELECT room_id FROM room_stats_state state "
      "  INNER JOIN room_stats_current curr USING (room_id) "
      "  INNER JOIN rooms USING (room_id) " +
      where_clause + ") AS get_room_ids";

  auto paginate_txn =
      [&](LoggingTransaction& txn) -> std::pair<std::vector<pcp::Json>, int64_t> {
    SqlParams info_args = where_args;
    info_args.emplace_back(limit);
    info_args.emplace_back(start);

    txn.execute(info_sql, info_args);
    const auto rows = txn.fetchall();

    std::vector<pcp::Json> rooms;
    rooms.reserve(rows.size());
    for (const auto& room : rows) {
      if (room.size() < 15) {
        continue;
      }
      rooms.push_back(pcp::Json{
          {"room_id", sql_as_str(room[0])},
          {"name", sql_to_json(room[1])},
          {"canonical_alias", sql_to_json(room[2])},
          {"joined_members", sql_as_int(room[3], 0)},
          {"joined_local_members", sql_as_int(room[4], 0)},
          {"version", sql_to_json(room[5])},
          {"creator", sql_to_json(room[6])},
          {"encryption", sql_to_json(room[7])},
          {"federatable", sql_as_bool(room[8], false)},
          {"public", sql_as_bool(room[9], false)},
          {"join_rules", sql_to_json(room[10])},
          {"guest_access", sql_to_json(room[11])},
          {"history_visibility", sql_to_json(room[12])},
          {"state_events", sql_as_int(room[13], 0)},
          {"room_type", sql_to_json(room[14])},
      });
    }

    txn.execute(count_sql, where_args);
    const auto count_row = txn.fetchone();
    const int64_t total_count =
        (count_row.has_value() && !count_row->empty())
            ? sql_as_int((*count_row)[0], 0)
            : 0;
    return {std::move(rooms), total_count};
  };

  return db_pool_->run_interaction("get_rooms_paginate", paginate_txn);
}

// ============================================================================
// Переопределения rate-limiting
// ============================================================================

std::optional<RatelimitOverride> RoomWorkerStore::get_ratelimit_for_user(
    const std::string& user_id) {
  if (get_ratelimit_for_user_cache_) {
    if (auto cached = get_ratelimit_for_user_cache_->get(user_id);
        cached.has_value()) {
      return *cached;
    }
  }

  const auto row = db_pool_->simple_select_one(
      "ratelimit_override",
      SqlKeyValues{{"user_id", SqlValue(user_id)}},
      {"messages_per_second", "burst_count"},
      /*allow_none=*/true,
      "get_ratelimit_for_user");

  std::optional<RatelimitOverride> result;
  if (row.has_value() && row->size() >= 2) {
    result = RatelimitOverride{
        .messages_per_second = sql_as_opt_int((*row)[0]),
        .burst_count = sql_as_opt_int((*row)[1]),
    };
  }

  if (get_ratelimit_for_user_cache_) {
    get_ratelimit_for_user_cache_->set(user_id, result);
  }
  return result;
}

void RoomWorkerStore::set_ratelimit_for_user(
    const std::string& user_id,
    std::optional<int64_t> messages_per_second,
    std::optional<int64_t> burst_count) {
  auto set_ratelimit_txn = [&](LoggingTransaction& txn) {
    db_pool_->simple_upsert_txn(
        txn,
        "ratelimit_override",
        SqlKeyValues{{"user_id", SqlValue(user_id)}},
        SqlKeyValues{
            {"messages_per_second",
             messages_per_second.has_value() ? SqlValue(*messages_per_second)
                                             : SqlValue(SQL_NULL)},
            {"burst_count",
             burst_count.has_value() ? SqlValue(*burst_count)
                                     : SqlValue(SQL_NULL)},
        });

    invalidate_cache_and_stream(
        txn, "get_ratelimit_for_user", CacheKey{SqlValue(user_id)});
  };

  db_pool_->run_interaction("set_ratelimit", set_ratelimit_txn);
}

void RoomWorkerStore::delete_ratelimit_for_user(const std::string& user_id) {
  auto delete_ratelimit_txn = [&](LoggingTransaction& txn) {
    const auto row = db_pool_->simple_select_one_txn(
        txn,
        "ratelimit_override",
        SqlKeyValues{{"user_id", SqlValue(user_id)}},
        {"user_id"},
        /*allow_none=*/true);

    if (!row.has_value()) {
      return;
    }

    db_pool_->simple_delete_one_txn(
        txn, "ratelimit_override", SqlKeyValues{{"user_id", SqlValue(user_id)}});

    invalidate_cache_and_stream(
        txn, "get_ratelimit_for_user", CacheKey{SqlValue(user_id)});
  };

  db_pool_->run_interaction("delete_ratelimit", delete_ratelimit_txn);
}

// ============================================================================
// Политика хранения сообщений (m.room.retention)
// ============================================================================

pcp::types::RetentionPolicy RoomWorkerStore::get_retention_policy_for_room(
    const std::string& room_id) {
  if (get_retention_policy_for_room_cache_) {
    if (auto cached = get_retention_policy_for_room_cache_->get(room_id);
        cached.has_value()) {
      return *cached;
    }
  }

  // Если функция хранения сообщений отключена в конфигурации, возвращаем пустую политику.
  const bool retention_enabled =
      (config_ptr() != nullptr) ? config_ptr()->retention.retention_enabled
                                : true;
  if (!retention_enabled) {
    const pcp::types::RetentionPolicy empty_policy{};
    if (get_retention_policy_for_room_cache_) {
      get_retention_policy_for_room_cache_->set(room_id, empty_policy);
    }
    return empty_policy;
  }

  const auto default_min =
      (config_ptr() != nullptr)
          ? config_ptr()->retention.retention_default_min_lifetime
          : std::nullopt;
  const auto default_max =
      (config_ptr() != nullptr)
          ? config_ptr()->retention.retention_default_max_lifetime
          : std::nullopt;

  auto ret = db_pool_->run_interaction(
      "get_retention_policy_for_room",
      [&](LoggingTransaction& txn)
          -> std::optional<std::pair<std::optional<int64_t>,
                                     std::optional<int64_t>>> {
        txn.execute(
            "SELECT min_lifetime, max_lifetime FROM room_retention "
            "INNER JOIN current_state_events USING (event_id, room_id) "
            "WHERE room_id = ?",
            SqlParams{SqlValue(room_id)});
        const auto row = txn.fetchone();
        if (!row.has_value() || row->size() < 2) {
          return std::nullopt;
        }
        return std::pair<std::optional<int64_t>, std::optional<int64_t>>{
            sql_as_opt_int((*row)[0]), sql_as_opt_int((*row)[1])};
      });

  pcp::types::RetentionPolicy policy;
  if (!ret.has_value()) {
    policy.min_lifetime = default_min;
    policy.max_lifetime = default_max;
  } else {
    policy.min_lifetime =
        ret->first.has_value() ? ret->first : default_min;
    policy.max_lifetime =
        ret->second.has_value() ? ret->second : default_max;
  }

  if (get_retention_policy_for_room_cache_) {
    get_retention_policy_for_room_cache_->set(room_id, policy);
  }
  return policy;
}

std::map<std::string, pcp::types::RetentionPolicy>
RoomWorkerStore::get_rooms_for_retention_period_in_range(
    std::optional<int64_t> min_ms,
    std::optional<int64_t> max_ms,
    bool include_null) {
  auto range_txn = [&](LoggingTransaction& txn)
      -> std::map<std::string, pcp::types::RetentionPolicy> {
    std::vector<std::string> range_conditions;
    SqlParams args;

    if (min_ms.has_value()) {
      range_conditions.emplace_back("max_lifetime > ?");
      args.emplace_back(*min_ms);
    }
    if (max_ms.has_value()) {
      range_conditions.emplace_back("max_lifetime <= ?");
      args.emplace_back(*max_ms);
    }

    std::string sql =
        "SELECT room_id, min_lifetime, max_lifetime FROM room_retention "
        "INNER JOIN current_state_events USING (event_id, room_id)";

    if (!range_conditions.empty()) {
      sql += " WHERE (";
      for (std::size_t i = 0; i < range_conditions.size(); ++i) {
        if (i > 0) {
          sql += " AND ";
        }
        sql += range_conditions[i];
      }
      sql.push_back(')');
      if (include_null) {
        sql += " OR max_lifetime IS NULL";
      }
    }

    txn.execute(sql, args);

    std::map<std::string, pcp::types::RetentionPolicy> rooms_dict;
    for (const auto& row : txn.fetchall()) {
      if (row.size() < 3 || sql_is_null(row[0])) {
        continue;
      }
      rooms_dict.emplace(
          sql_as_str(row[0]),
          pcp::types::RetentionPolicy{
              .min_lifetime = sql_as_opt_int(row[1]),
              .max_lifetime = sql_as_opt_int(row[2]),
          });
    }

    if (include_null) {
      txn.execute("SELECT DISTINCT room_id FROM current_state_events");
      for (const auto& row : txn.fetchall()) {
        if (row.empty() || sql_is_null(row[0])) {
          continue;
        }
        rooms_dict.try_emplace(sql_as_str(row[0]),
                               pcp::types::RetentionPolicy{});
      }
    }

    return rooms_dict;
  };

  return db_pool_->run_interaction("get_rooms_for_retention_period_in_range",
                                   range_txn);
}

// ============================================================================
// Псевдонимы, комнаты пользователя, сводка и забытые комнаты (автономный RoomStore)
// ============================================================================

std::vector<std::string> RoomWorkerStore::get_room_aliases(
    const std::string& room_id) {
  const auto vals = db_pool_->simple_select_onecol(
      "room_aliases",
      SqlKeyValues{{"room_id", SqlValue(room_id)}},
      "room_alias",
      "get_room_aliases");
  std::vector<std::string> aliases;
  aliases.reserve(vals.size());
  for (const auto& v : vals) {
    if (!sql_is_null(v)) {
      aliases.push_back(sql_as_str(v));
    }
  }
  return aliases;
}

std::set<std::string> RoomWorkerStore::get_rooms_for_user(
    const std::string& user_id) {
  if (room_store_rooms_for_user_cache_) {
    if (auto cached = room_store_rooms_for_user_cache_->get(user_id);
        cached.has_value()) {
      return *cached;
    }
  }

  const auto vals = db_pool_->simple_select_onecol(
      "current_state_events",
      SqlKeyValues{
          {"type", SqlValue(std::string(pcp::api::EventTypes::Member))},
          {"membership", SqlValue(std::string(pcp::api::Membership::JOIN))},
          {"state_key", SqlValue(user_id)},
      },
      "room_id",
      "get_rooms_for_user");

  std::set<std::string> rooms;
  for (const auto& v : vals) {
    if (!sql_is_null(v)) {
      rooms.insert(sql_as_str(v));
    }
  }

  if (room_store_rooms_for_user_cache_) {
    room_store_rooms_for_user_cache_->set(user_id, rooms);
  }
  return rooms;
}

std::map<std::string, MemberSummary> RoomWorkerStore::get_room_summary(
    const std::string& room_id) {
  if (room_store_room_summary_cache_) {
    if (auto cached = room_store_room_summary_cache_->get(room_id);
        cached.has_value()) {
      return *cached;
    }
  }

  auto summary = db_pool_->run_interaction(
      "get_room_summary",
      [&](LoggingTransaction& txn) -> std::map<std::string, MemberSummary> {
        txn.execute(
            "SELECT count(*), membership FROM current_state_events "
            "WHERE type = ? AND room_id = ? AND membership IS NOT NULL "
            "GROUP BY membership",
            SqlParams{SqlValue(std::string(pcp::api::EventTypes::Member)),
                      SqlValue(room_id)});

        std::map<std::string, MemberSummary> res;
        for (const auto& row : txn.fetchall()) {
          if (row.size() >= 2 && !sql_is_null(row[1])) {
            res.emplace(sql_as_str(row[1]),
                        MemberSummary{{}, sql_as_int(row[0], 0)});
          }
        }

        // Упорядочивание: join -> invite -> leave -> остальные (ban/knock),
        // затем по event_stream_ordering ASC (как в roommember.py:345-367).
        txn.execute(
            "SELECT state_key, membership, event_id "
            "FROM current_state_events "
            "WHERE type = ? AND room_id = ? AND membership IS NOT NULL "
            "ORDER BY "
            "  CASE membership WHEN ? THEN 1 WHEN ? THEN 2 WHEN ? THEN 3 ELSE 4 END ASC, "
            "  event_stream_ordering ASC "
            "LIMIT ?",
            SqlParams{
                SqlValue(std::string(pcp::api::EventTypes::Member)),
                SqlValue(room_id),
                SqlValue(std::string(pcp::api::Membership::JOIN)),
                SqlValue(std::string(pcp::api::Membership::INVITE)),
                SqlValue(std::string(pcp::api::Membership::LEAVE)),
                SqlValue(kRoomSummaryMaxMembers),
            });

        for (const auto& row : txn.fetchall()) {
          if (row.size() < 3 || sql_is_null(row[0]) || sql_is_null(row[1]) ||
              sql_is_null(row[2])) {
            continue;
          }
          res[sql_as_str(row[1])].members.emplace_back(sql_as_str(row[0]),
                                                       sql_as_str(row[2]));
        }
        return res;
      });

  if (room_store_room_summary_cache_) {
    room_store_room_summary_cache_->set(room_id, summary);
  }
  return summary;
}

std::set<std::string> RoomWorkerStore::get_forgotten_rooms_for_user(
    const std::string& user_id) {
  if (room_store_forgotten_rooms_cache_) {
    if (auto cached = room_store_forgotten_rooms_cache_->get(user_id);
        cached.has_value()) {
      return *cached;
    }
  }

  auto rooms = db_pool_->run_interaction(
      "get_forgotten_rooms_for_user",
      [&](LoggingTransaction& txn) -> std::set<std::string> {
        txn.execute(
            "SELECT room_id, ("
            "  SELECT count(*) FROM room_memberships "
            "  WHERE room_id = m.room_id AND user_id = m.user_id AND forgotten = 0"
            ") AS count "
            "FROM room_memberships AS m "
            "WHERE user_id = ? AND forgotten = 1 "
            "GROUP BY room_id, user_id",
            SqlParams{SqlValue(user_id)});

        std::set<std::string> out;
        for (const auto& row : txn.fetchall()) {
          if (row.size() >= 2 && !sql_is_null(row[0]) &&
              sql_as_int(row[1], 1) == 0) {
            out.insert(sql_as_str(row[0]));
          }
        }
        return out;
      });

  if (room_store_forgotten_rooms_cache_) {
    room_store_forgotten_rooms_cache_->set(user_id, rooms);
  }
  return rooms;
}

// ============================================================================
// Медиафайлы и карантин
// ============================================================================

std::pair<std::vector<std::string>, std::vector<std::string>>
RoomWorkerStore::get_media_mxcs_in_room(const std::string& room_id) {
  auto txn_fn = [&](LoggingTransaction& txn)
      -> std::pair<std::vector<std::string>, std::vector<std::string>> {
    auto [local_mxcs, remote_mxcs] = get_media_mxcs_in_room_txn(txn, room_id);
    std::vector<std::string> local_media_mxcs;
    std::vector<std::string> remote_media_mxcs;
    local_media_mxcs.reserve(local_mxcs.size());
    remote_media_mxcs.reserve(remote_mxcs.size());

    for (const auto& media_id : local_mxcs) {
      local_media_mxcs.push_back("mxc://" + server_name_ + "/" + media_id);
    }
    for (const auto& [hostname, media_id] : remote_mxcs) {
      remote_media_mxcs.push_back("mxc://" + hostname + "/" + media_id);
    }

    return {std::move(local_media_mxcs), std::move(remote_media_mxcs)};
  };

  return db_pool_->run_interaction("get_media_ids_in_room", txn_fn);
}

int64_t RoomWorkerStore::quarantine_media_ids_in_room(
    const std::string& room_id, const std::string& quarantined_by) {
  room_logger()->infof("Quarantining media in room: %s", room_id.c_str());

  return db_pool_->run_interaction(
      "quarantine_media_in_room", [&](LoggingTransaction& txn) -> int64_t {
        auto [local_mxcs, remote_mxcs] =
            get_media_mxcs_in_room_txn(txn, room_id);
        return quarantine_media_txn(txn, local_mxcs, remote_mxcs, quarantined_by);
      });
}

std::pair<std::vector<std::string>,
          std::vector<std::pair<std::string, std::string>>>
RoomWorkerStore::get_media_mxcs_in_room_txn(
    LoggingTransaction& txn, const std::string& room_id) const {
  const std::string_view initial_sql =
      "SELECT stream_ordering, json FROM events "
      "JOIN event_json USING (room_id, event_id) "
      "WHERE room_id = ? "
      "  AND contains_url = ? AND outlier = ? "
      "ORDER BY stream_ordering DESC "
      "LIMIT ?";

  const std::string_view paged_sql =
      "SELECT stream_ordering, json FROM events "
      "JOIN event_json USING (room_id, event_id) "
      "WHERE room_id = ? "
      "  AND stream_ordering < ? "
      "  AND contains_url = ? AND outlier = ? "
      "ORDER BY stream_ordering DESC "
      "LIMIT ?";

  txn.execute(initial_sql,
              SqlParams{SqlValue(room_id),
                        SqlValue(true),
                        SqlValue(false),
                        SqlValue(int64_t{100})});

  std::vector<std::string> local_media_mxcs;
  std::vector<std::pair<std::string, std::string>> remote_media_mxcs;

  while (true) {
    std::optional<int64_t> next_token;
    const auto rows = txn.fetchall();
    for (const auto& row : rows) {
      if (row.size() < 2) {
        continue;
      }
      next_token = sql_as_int(row[0]);
      const pcp::Json event_json = db_to_json(row[1]);
      if (!event_json.is_object()) {
        continue;
      }
      const auto content_it = event_json.find("content");
      if (content_it == event_json.end() || !content_it->is_object()) {
        continue;
      }
      const pcp::Json& content = *content_it;

      std::vector<std::string_view> urls;
      if (const auto url_it = content.find("url");
          url_it != content.end() && url_it->is_string()) {
        urls.push_back(url_it->get_ref<const std::string&>());
      }
      if (const auto info_it = content.find("info");
          info_it != content.end() && info_it->is_object()) {
        if (const auto thumb_it = info_it->find("thumbnail_url");
            thumb_it != info_it->end() && thumb_it->is_string()) {
          urls.push_back(thumb_it->get_ref<const std::string&>());
        }
      }

      for (const std::string_view url : urls) {
        if (url.empty()) {
          continue;
        }
        if (auto matched = match_mxc_uri(url); matched.has_value()) {
          if (matched->first == server_name_) {
            local_media_mxcs.push_back(std::move(matched->second));
          } else {
            remote_media_mxcs.push_back(std::move(*matched));
          }
        }
      }
    }

    if (!next_token.has_value()) {
      break;
    }

    txn.execute(paged_sql,
                SqlParams{SqlValue(room_id),
                          SqlValue(*next_token),
                          SqlValue(true),
                          SqlValue(false),
                          SqlValue(int64_t{100})});
  }

  return {std::move(local_media_mxcs), std::move(remote_media_mxcs)};
}

int64_t RoomWorkerStore::quarantine_media_by_id(
    const std::string& server_name,
    const std::string& media_id,
    const std::optional<std::string>& quarantined_by) {
  room_logger()->infof("Quarantining media: %s/%s",
                       server_name.c_str(),
                       media_id.c_str());
  const bool is_local = (server_name == server_name_);

  return db_pool_->run_interaction(
      "quarantine_media_by_user", [&](LoggingTransaction& txn) -> int64_t {
        std::vector<std::string> local_mxcs;
        std::vector<std::pair<std::string, std::string>> remote_mxcs;
        if (is_local) {
          local_mxcs.push_back(media_id);
        } else {
          remote_mxcs.emplace_back(server_name, media_id);
        }
        return quarantine_media_txn(txn, local_mxcs, remote_mxcs, quarantined_by);
      });
}

int64_t RoomWorkerStore::quarantine_media_ids_by_user(
    const std::string& user_id, const std::string& quarantined_by) {
  return db_pool_->run_interaction(
      "quarantine_media_by_user", [&](LoggingTransaction& txn) -> int64_t {
        const auto local_media_ids = get_media_ids_by_user_txn(txn, user_id);
        return quarantine_media_txn(txn, local_media_ids, {}, quarantined_by);
      });
}

std::vector<std::string> RoomWorkerStore::get_media_ids_by_user_txn(
    LoggingTransaction& txn,
    const std::string& user_id,
    bool filter_quarantined) const {
  std::string sql =
      "SELECT media_id FROM local_media_repository WHERE user_id = ?";
  if (filter_quarantined) {
    sql += " AND quarantined_by IS NULL";
  }
  txn.execute(sql, SqlParams{SqlValue(user_id)});

  std::vector<std::string> local_media_ids;
  for (const auto& row : txn.fetchall()) {
    if (!row.empty() && !sql_is_null(row[0])) {
      local_media_ids.push_back(sql_as_str(row[0]));
    }
  }
  return local_media_ids;
}

pcp::types::MultiWriterStreamToken
RoomWorkerStore::get_quarantined_media_stream_token() {
  return pcp::types::MultiWriterStreamToken::from_generator(
      get_quarantined_media_stream_id_generator());
}

pcp::storage::util::MultiWriterIdGenerator&
RoomWorkerStore::get_quarantined_media_stream_id_generator() {
  ensure_quarantined_media_id_gen();
  return *quarantined_media_changes_id_gen_;
}

int64_t RoomWorkerStore::get_current_quarantined_media_stream_id() {
  return get_quarantined_media_stream_id_generator().get_current_token();
}

int64_t RoomWorkerStore::get_max_allocated_quarantined_media_stream_id() {
  return get_quarantined_media_stream_id_generator().get_max_allocated_token();
}

std::vector<QuarantinedMediaUpdate>
RoomWorkerStore::get_quarantined_media_changes(int64_t from_id,
                                               int64_t to_id,
                                               int64_t limit) {
  if (to_id < from_id) {
    return {};
  }
  return db_pool_->run_interaction(
      "get_quarantined_media_changes", [&](LoggingTransaction& txn) {
        return get_quarantined_media_changes_txn(txn, from_id, to_id, limit);
      });
}

std::vector<QuarantinedMediaUpdate>
RoomWorkerStore::get_quarantined_media_changes_txn(LoggingTransaction& txn,
                                                   int64_t from_id,
                                                   int64_t to_id,
                                                   int64_t limit) const {
  txn.execute(
      "SELECT stream_id, origin, media_id, quarantined "
      "FROM quarantined_media_changes "
      "WHERE ? < stream_id AND stream_id <= ? "
      "ORDER BY stream_id ASC "
      "LIMIT ?",
      SqlParams{SqlValue(from_id), SqlValue(to_id), SqlValue(limit)});

  std::vector<QuarantinedMediaUpdate> updates;
  for (const auto& row : txn.fetchall()) {
    if (row.size() < 4) {
      continue;
    }
    updates.push_back(QuarantinedMediaUpdate{
        .stream_id = sql_as_int(row[0]),
        .origin = sql_as_opt_str(row[1]),
        .media_id = sql_as_str(row[2]),
        .quarantined = sql_as_bool(row[3], false),
    });
  }
  return updates;
}

void RoomWorkerStore::insert_quarantine_changes_txn(
    LoggingTransaction& txn,
    const std::vector<std::pair<std::optional<std::string>, std::string>>&
        origins_and_media_ids,
    bool quarantined) {
  if (!can_write_quarantined_media_changes_) {
    throw std::logic_error(
        "Instance is not configured as a writer for quarantined_media_changes");
  }
  if (origins_and_media_ids.empty()) {
    return;
  }

  const auto stream_ids =
      get_quarantined_media_stream_id_generator().get_next_mult_txn(
          txn, origins_and_media_ids.size());

  std::vector<SqlParams> values;
  values.reserve(origins_and_media_ids.size());
  for (std::size_t i = 0; i < origins_and_media_ids.size(); ++i) {
    const auto& [origin, media_id] = origins_and_media_ids[i];
    values.push_back(SqlParams{
        SqlValue(instance_name_),
        SqlValue(stream_ids[i]),
        origin.has_value() ? SqlValue(*origin) : SqlValue(SQL_NULL),
        SqlValue(media_id),
        SqlValue(quarantined),
    });
  }

  db_pool_->simple_insert_many_txn(
      txn,
      "quarantined_media_changes",
      {"instance_name", "stream_id", "origin", "media_id", "quarantined"},
      values);
}

int64_t RoomWorkerStore::quarantine_local_media_txn(
    LoggingTransaction& txn,
    const std::set<std::string>& hashes,
    const std::set<std::string>& media_ids,
    const std::optional<std::string>& quarantined_by) {
  int64_t total_media_quarantined = 0;
  const SqlValue qby_val =
      quarantined_by.has_value() ? SqlValue(*quarantined_by) : SqlValue(SQL_NULL);

  if (!media_ids.empty()) {
    SqlParams id_params;
    id_params.reserve(media_ids.size());
    for (const auto& id : media_ids) {
      id_params.emplace_back(id);
    }
    auto [clause, clause_args] =
        txn.make_in_list_sql_clause("media_id", id_params);

    std::string sql =
        "UPDATE local_media_repository SET quarantined_by = ? WHERE " + clause;
    SqlParams args;
    args.push_back(qby_val);
    for (auto& a : clause_args) {
      args.push_back(std::move(a));
    }
    if (quarantined_by.has_value()) {
      sql += " AND safe_from_quarantine = ?";
      args.emplace_back(false);
    }
    sql += " RETURNING media_id";

    txn.execute(sql, args);
    const auto rows = txn.fetchall();
    total_media_quarantined += static_cast<int64_t>(rows.size());
    if (!rows.empty()) {
      std::vector<std::pair<std::optional<std::string>, std::string>> changes;
      changes.reserve(rows.size());
      for (const auto& row : rows) {
        if (!row.empty() && !sql_is_null(row[0])) {
          changes.emplace_back(std::nullopt, sql_as_str(row[0]));
        }
      }
      if (!changes.empty()) {
        insert_quarantine_changes_txn(txn, changes, quarantined_by.has_value());
      }
    }
  }

  if (!hashes.empty()) {
    SqlParams hash_params;
    hash_params.reserve(hashes.size());
    for (const auto& h : hashes) {
      hash_params.emplace_back(h);
    }
    auto [clause, clause_args] =
        txn.make_in_list_sql_clause("sha256", hash_params);

    std::string sql =
        "UPDATE local_media_repository SET quarantined_by = ? WHERE " + clause;
    SqlParams args;
    args.push_back(qby_val);
    for (auto& a : clause_args) {
      args.push_back(std::move(a));
    }
    if (quarantined_by.has_value()) {
      sql += " AND safe_from_quarantine = ?";
      args.emplace_back(false);
    }
    sql += " RETURNING media_id";

    txn.execute(sql, args);
    const auto rows = txn.fetchall();
    total_media_quarantined += static_cast<int64_t>(rows.size());
    if (!rows.empty()) {
      std::vector<std::pair<std::optional<std::string>, std::string>> changes;
      changes.reserve(rows.size());
      for (const auto& row : rows) {
        if (!row.empty() && !sql_is_null(row[0])) {
          changes.emplace_back(std::nullopt, sql_as_str(row[0]));
        }
      }
      if (!changes.empty()) {
        insert_quarantine_changes_txn(txn, changes, quarantined_by.has_value());
      }
    }
  }

  return total_media_quarantined;
}

int64_t RoomWorkerStore::quarantine_remote_media_txn(
    LoggingTransaction& txn,
    const std::set<std::string>& hashes,
    const std::set<std::pair<std::string, std::string>>& media,
    const std::optional<std::string>& quarantined_by) {
  int64_t total_media_quarantined = 0;
  const SqlValue qby_val =
      quarantined_by.has_value() ? SqlValue(*quarantined_by) : SqlValue(SQL_NULL);

  if (!media.empty()) {
    std::vector<SqlRow> tuples;
    tuples.reserve(media.size());
    for (const auto& [origin, media_id] : media) {
      tuples.push_back(SqlRow{SqlValue(origin), SqlValue(media_id)});
    }
    auto [clause, clause_args] = txn.make_tuple_in_list_sql_clause(
        {"media_origin", "media_id"}, tuples);

    const std::string sql =
        "UPDATE remote_media_cache SET quarantined_by = ? WHERE " + clause +
        " RETURNING media_origin, media_id";
    SqlParams args;
    args.push_back(qby_val);
    for (auto& a : clause_args) {
      args.push_back(std::move(a));
    }

    txn.execute(sql, args);
    const auto rows = txn.fetchall();
    total_media_quarantined += static_cast<int64_t>(rows.size());
    if (!rows.empty()) {
      std::vector<std::pair<std::optional<std::string>, std::string>> changes;
      changes.reserve(rows.size());
      for (const auto& row : rows) {
        if (row.size() >= 2 && !sql_is_null(row[1])) {
          changes.emplace_back(sql_as_opt_str(row[0]), sql_as_str(row[1]));
        }
      }
      if (!changes.empty()) {
        insert_quarantine_changes_txn(txn, changes, quarantined_by.has_value());
      }
    }
  }

  if (!hashes.empty()) {
    SqlParams hash_params;
    hash_params.reserve(hashes.size());
    for (const auto& h : hashes) {
      hash_params.emplace_back(h);
    }
    auto [clause, clause_args] =
        txn.make_in_list_sql_clause("sha256", hash_params);

    const std::string sql =
        "UPDATE remote_media_cache SET quarantined_by = ? WHERE " + clause +
        " RETURNING media_origin, media_id";
    SqlParams args;
    args.push_back(qby_val);
    for (auto& a : clause_args) {
      args.push_back(std::move(a));
    }

    txn.execute(sql, args);
    const auto rows = txn.fetchall();
    total_media_quarantined += static_cast<int64_t>(rows.size());
    if (!rows.empty()) {
      std::vector<std::pair<std::optional<std::string>, std::string>> changes;
      changes.reserve(rows.size());
      for (const auto& row : rows) {
        if (row.size() >= 2 && !sql_is_null(row[1])) {
          changes.emplace_back(sql_as_opt_str(row[0]), sql_as_str(row[1]));
        }
      }
      if (!changes.empty()) {
        insert_quarantine_changes_txn(txn, changes, quarantined_by.has_value());
      }
    }
  }

  return total_media_quarantined;
}

int64_t RoomWorkerStore::quarantine_media_txn(
    LoggingTransaction& txn,
    const std::vector<std::string>& local_mxcs,
    const std::vector<std::pair<std::string, std::string>>& remote_mxcs,
    const std::optional<std::string>& quarantined_by) {
  std::set<std::string> hashes;
  std::set<std::string> media_ids;
  std::set<std::pair<std::string, std::string>> remote_media;

  if (!local_mxcs.empty()) {
    auto [clause, args] = txn.make_in_list_sql_clause("media_id", local_mxcs);
    std::string hash_sql =
        "SELECT sha256, media_id FROM local_media_repository WHERE " + clause;
    if (quarantined_by.has_value()) {
      hash_sql += " AND safe_from_quarantine = ?";
      args.emplace_back(false);
    }
    txn.execute(hash_sql, args);
    for (const auto& row : txn.fetchall()) {
      if (row.size() < 2) {
        continue;
      }
      const auto sha256 = sql_as_opt_str(row[0]);
      if (sha256.has_value() && !sha256->empty()) {
        hashes.insert(*sha256);
      } else if (!sql_is_null(row[1])) {
        media_ids.insert(sql_as_str(row[1]));
      }
    }
  }

  if (!remote_mxcs.empty()) {
    std::vector<SqlRow> tuples;
    tuples.reserve(remote_mxcs.size());
    for (const auto& [origin, media_id] : remote_mxcs) {
      tuples.push_back(SqlRow{SqlValue(origin), SqlValue(media_id)});
    }
    auto [clause, args] = txn.make_tuple_in_list_sql_clause(
        {"media_origin", "media_id"}, tuples);
    const std::string hash_sql =
        "SELECT sha256, media_origin, media_id FROM remote_media_cache WHERE " +
        clause;
    txn.execute(hash_sql, args);
    for (const auto& row : txn.fetchall()) {
      if (row.size() < 3) {
        continue;
      }
      const auto sha256 = sql_as_opt_str(row[0]);
      if (sha256.has_value() && !sha256->empty()) {
        hashes.insert(*sha256);
      } else if (!sql_is_null(row[1]) && !sql_is_null(row[2])) {
        remote_media.emplace(sql_as_str(row[1]), sql_as_str(row[2]));
      }
    }
  }

  int64_t count =
      quarantine_local_media_txn(txn, hashes, media_ids, quarantined_by);
  count +=
      quarantine_remote_media_txn(txn, hashes, remote_media, quarantined_by);
  return count;
}

// ============================================================================
// Частичное состояние комнат (Partial State Rooms)
// ============================================================================

std::set<std::string>
RoomWorkerStore::get_partial_state_servers_at_join_cached(
    const std::string& room_id) {
  if (partial_state_servers_at_join_cache_) {
    if (auto cached = partial_state_servers_at_join_cache_->get(room_id);
        cached.has_value()) {
      return *cached;
    }
  }

  const auto vals = db_pool_->simple_select_onecol(
      "partial_state_rooms_servers",
      SqlKeyValues{{"room_id", SqlValue(room_id)}},
      "server_name",
      "get_partial_state_servers_at_join");

  std::set<std::string> servers;
  for (const auto& v : vals) {
    if (!sql_is_null(v)) {
      servers.insert(sql_as_str(v));
    }
  }

  if (partial_state_servers_at_join_cache_) {
    partial_state_servers_at_join_cache_->set(room_id, servers);
  }
  return servers;
}

std::optional<std::set<std::string>>
RoomWorkerStore::get_partial_state_servers_at_join(const std::string& room_id) {
  auto servers = get_partial_state_servers_at_join_cached(room_id);
  if (servers.empty()) {
    return std::nullopt;
  }
  return servers;
}

std::map<std::string, PartialStateResyncInfo>
RoomWorkerStore::get_partial_state_room_resync_info() {
  std::map<std::string, PartialStateResyncInfo> room_servers;

  const auto ps_rows = db_pool_->simple_select_list(
      "partial_state_rooms",
      SqlKeyValues{},
      {"room_id", "joined_via"},
      "get_server_which_served_partial_join");

  for (const auto& row : ps_rows) {
    if (row.size() < 2 || sql_is_null(row[0])) {
      continue;
    }
    PartialStateResyncInfo info;
    info.joined_via = sql_as_opt_str(row[1]);
    room_servers.emplace(sql_as_str(row[0]), std::move(info));
  }

  const auto srv_rows = db_pool_->simple_select_list(
      "partial_state_rooms_servers",
      SqlKeyValues{},
      {"room_id", "server_name"},
      "get_partial_state_rooms");

  for (const auto& row : srv_rows) {
    if (row.size() < 2 || sql_is_null(row[0]) || sql_is_null(row[1])) {
      continue;
    }
    const auto it = room_servers.find(sql_as_str(row[0]));
    if (it == room_servers.end()) {
      continue;
    }
    it->second.servers_in_room.insert(sql_as_str(row[1]));
  }

  return room_servers;
}

bool RoomWorkerStore::is_partial_state_room(const std::string& room_id) {
  if (is_partial_state_room_cache_) {
    if (auto cached = is_partial_state_room_cache_->get(room_id);
        cached.has_value()) {
      return *cached;
    }
  }

  const auto entry = db_pool_->simple_select_one_onecol(
      "partial_state_rooms",
      SqlKeyValues{{"room_id", SqlValue(room_id)}},
      "room_id",
      /*allow_none=*/true,
      "is_partial_state_room");

  const bool is_partial = entry.has_value() && !sql_is_null(*entry);
  if (is_partial_state_room_cache_) {
    is_partial_state_room_cache_->set(room_id, is_partial);
  }
  return is_partial;
}

std::map<std::string, bool> RoomWorkerStore::is_partial_state_room_batched(
    const std::vector<std::string>& room_ids) {
  std::map<std::string, bool> result;
  std::vector<std::string> missing;
  missing.reserve(room_ids.size());

  for (const auto& room_id : room_ids) {
    if (is_partial_state_room_cache_) {
      if (auto cached = is_partial_state_room_cache_->get(room_id);
          cached.has_value()) {
        result.emplace(room_id, *cached);
        continue;
      }
    }
    missing.push_back(room_id);
  }

  if (!missing.empty()) {
    SqlParams values;
    values.reserve(missing.size());
    for (const auto& room_id : missing) {
      values.emplace_back(room_id);
    }

    const auto rows = db_pool_->simple_select_many_batch(
        "partial_state_rooms",
        "room_id",
        values,
        {"room_id"},
        SqlKeyValues{},
        "is_partial_state_room_batched");

    std::set<std::string> partial_set;
    for (const auto& row : rows) {
      if (!row.empty() && !sql_is_null(row[0])) {
        partial_set.insert(sql_as_str(row[0]));
      }
    }

    for (const auto& room_id : missing) {
      const bool is_partial = partial_set.contains(room_id);
      if (is_partial_state_room_cache_) {
        is_partial_state_room_cache_->set(room_id, is_partial);
      }
      result.emplace(room_id, is_partial);
    }
  }

  return result;
}

std::set<std::string> RoomWorkerStore::get_partial_rooms() {
  {
    std::lock_guard<std::mutex> lock(partial_rooms_cache_mutex_);
    if (partial_rooms_cache_.has_value()) {
      return *partial_rooms_cache_;
    }
  }

  auto rooms = db_pool_->run_interaction(
      "get_partial_rooms_for_user",
      [](LoggingTransaction& txn) -> std::set<std::string> {
        txn.execute("SELECT room_id FROM partial_state_rooms");
        std::set<std::string> res;
        for (const auto& row : txn.fetchall()) {
          if (!row.empty() && !sql_is_null(row[0])) {
            res.insert(sql_as_str(row[0]));
          }
        }
        return res;
      });

  {
    std::lock_guard<std::mutex> lock(partial_rooms_cache_mutex_);
    partial_rooms_cache_ = rooms;
  }
  return rooms;
}

std::pair<std::optional<std::string>, int64_t>
RoomWorkerStore::get_join_event_id_and_device_lists_stream_id_for_partial_state(
    const std::string& room_id) {
  const auto row = db_pool_->simple_select_one(
      "partial_state_rooms",
      SqlKeyValues{{"room_id", SqlValue(room_id)}},
      {"join_event_id", "device_lists_stream_id"},
      /*allow_none=*/false,
      "get_join_event_id_for_partial_state");

  if (!row.has_value() || row->size() < 2) {
    throw pcp::api::StoreError(
        404, "No partial_state_rooms entry for " + room_id);
  }
  return {sql_as_opt_str((*row)[0]), sql_as_int((*row)[1], 0)};
}

int64_t RoomWorkerStore::get_un_partial_stated_rooms_token(
    std::string_view instance_name) {
  return get_un_partial_stated_rooms_id_generator()
      .get_current_token_for_writer(instance_name);
}

pcp::storage::util::MultiWriterIdGenerator&
RoomWorkerStore::get_un_partial_stated_rooms_id_generator() {
  ensure_un_partial_stated_rooms_id_gen();
  return *un_partial_stated_rooms_stream_id_gen_;
}

std::set<std::string> RoomWorkerStore::get_un_partial_stated_rooms_between(
    int64_t last_id,
    int64_t current_id,
    const std::vector<std::string>& room_ids) {
  if (last_id == current_id || room_ids.empty()) {
    return {};
  }

  return db_pool_->run_interaction(
      "get_un_partial_stated_rooms_between",
      [&](LoggingTransaction& txn) -> std::set<std::string> {
        auto [clause, clause_args] =
            txn.make_in_list_sql_clause("room_id", room_ids);
        const std::string sql =
            "SELECT DISTINCT room_id FROM un_partial_stated_room_stream "
            "WHERE ? < stream_id AND stream_id <= ? AND " +
            clause;
        SqlParams args;
        args.reserve(2 + clause_args.size());
        args.emplace_back(last_id);
        args.emplace_back(current_id);
        for (auto& a : clause_args) {
          args.push_back(std::move(a));
        }
        txn.execute(sql, args);

        std::set<std::string> res;
        for (const auto& row : txn.fetchall()) {
          if (!row.empty() && !sql_is_null(row[0])) {
            res.insert(sql_as_str(row[0]));
          }
        }
        return res;
      });
}

UnPartialStatedRoomStreamResult
RoomWorkerStore::get_un_partial_stated_rooms_from_stream(
    const std::string& instance_name,
    int64_t last_id,
    int64_t current_id,
    int64_t limit) {
  if (last_id == current_id) {
    return UnPartialStatedRoomStreamResult{{}, current_id, false};
  }

  return db_pool_->run_interaction(
      "get_un_partial_stated_rooms_from_stream",
      [&](LoggingTransaction& txn) -> UnPartialStatedRoomStreamResult {
        txn.execute(
            "SELECT stream_id, room_id "
            "FROM un_partial_stated_room_stream "
            "WHERE ? < stream_id AND stream_id <= ? AND instance_name = ? "
            "ORDER BY stream_id ASC "
            "LIMIT ?",
            SqlParams{SqlValue(last_id),
                      SqlValue(current_id),
                      SqlValue(instance_name),
                      SqlValue(limit)});

        UnPartialStatedRoomStreamResult result;
        result.upto_token = current_id;
        result.limited = false;

        for (const auto& row : txn.fetchall()) {
          if (row.size() < 2) {
            continue;
          }
          result.updates.push_back(UnPartialStatedRoomStreamUpdate{
              .stream_id = sql_as_int(row[0]),
              .room_id = sql_as_str(row[1]),
          });
        }

        if (limit >= 0 &&
            static_cast<int64_t>(result.updates.size()) >= limit &&
            !result.updates.empty()) {
          result.upto_token = result.updates.back().stream_id;
          result.limited = true;
        }
        return result;
      });
}

// ============================================================================
// Жалобы на события и пользователей
// ============================================================================

std::optional<pcp::Json> RoomWorkerStore::get_event_report(int64_t report_id) {
  return db_pool_->run_interaction(
      "get_event_report",
      [&](LoggingTransaction& txn) -> std::optional<pcp::Json> {
        const std::string_view sql =
            "SELECT "
            "  er.id, er.received_ts, er.room_id, er.event_id, er.user_id, "
            "  er.content, events.sender, room_stats_state.canonical_alias, "
            "  room_stats_state.name, event_json.json AS event_json "
            "FROM event_reports AS er "
            "LEFT JOIN events ON events.event_id = er.event_id "
            "JOIN event_json ON event_json.event_id = er.event_id "
            "JOIN room_stats_state ON room_stats_state.room_id = er.room_id "
            "WHERE er.id = ?";
        txn.execute(sql, SqlParams{SqlValue(report_id)});
        const auto row = txn.fetchone();
        if (!row.has_value() || row->size() < 10) {
          return std::nullopt;
        }

        const pcp::Json content = db_to_json((*row)[5]);
        pcp::Json score = nullptr;
        pcp::Json reason = nullptr;
        if (content.is_object()) {
          if (const auto it = content.find("score"); it != content.end()) {
            score = *it;
          }
          if (const auto it = content.find("reason"); it != content.end()) {
            reason = *it;
          }
        }

        return pcp::Json{
            {"id", sql_as_int((*row)[0])},
            {"received_ts", sql_as_int((*row)[1])},
            {"room_id", sql_as_str((*row)[2])},
            {"event_id", sql_as_str((*row)[3])},
            {"user_id", sql_as_str((*row)[4])},
            {"score", std::move(score)},
            {"reason", std::move(reason)},
            {"sender", sql_to_json((*row)[6])},
            {"canonical_alias", sql_to_json((*row)[7])},
            {"name", sql_to_json((*row)[8])},
            {"event_json", db_to_json((*row)[9])},
        };
      });
}

std::pair<std::vector<pcp::Json>, int64_t>
RoomWorkerStore::get_event_reports_paginate(
    int64_t start,
    int64_t limit,
    pcp::api::Direction direction,
    const std::optional<std::string>& user_id,
    const std::optional<std::string>& room_id,
    const std::optional<std::string>& event_sender_user_id) {
  auto txn_fn = [&](LoggingTransaction& txn)
      -> std::pair<std::vector<pcp::Json>, int64_t> {
    std::vector<std::string> filters;
    SqlParams args;

    if (user_id.has_value() && !user_id->empty()) {
      filters.emplace_back("er.user_id LIKE ?");
      args.emplace_back("%" + *user_id + "%");
    }
    if (room_id.has_value() && !room_id->empty()) {
      filters.emplace_back("er.room_id LIKE ?");
      args.emplace_back("%" + *room_id + "%");
    }
    if (event_sender_user_id.has_value() && !event_sender_user_id->empty()) {
      filters.emplace_back("events.sender = ?");
      args.emplace_back(*event_sender_user_id);
    }

    const std::string order =
        (direction == pcp::api::Direction::BACKWARDS) ? "DESC" : "ASC";

    std::string where_clause;
    if (!filters.empty()) {
      where_clause = "WHERE ";
      for (std::size_t i = 0; i < filters.size(); ++i) {
        if (i > 0) {
          where_clause += " AND ";
        }
        where_clause += filters[i];
      }
    }

    const std::string count_sql =
        "SELECT COUNT(*) as total_event_reports "
        "FROM event_reports AS er "
        "LEFT JOIN events USING(event_id) "
        "JOIN room_stats_state ON room_stats_state.room_id = er.room_id " +
        where_clause;
    txn.execute(count_sql, args);
    const auto count_row = txn.fetchone();
    const int64_t count = (count_row.has_value() && !count_row->empty())
                              ? sql_as_int((*count_row)[0], 0)
                              : 0;

    const std::string data_sql =
        "SELECT "
        "  er.id, er.received_ts, er.room_id, er.event_id, er.user_id, "
        "  er.content, events.sender, room_stats_state.canonical_alias, "
        "  room_stats_state.name "
        "FROM event_reports AS er "
        "LEFT JOIN events USING(event_id) "
        "JOIN room_stats_state ON room_stats_state.room_id = er.room_id " +
        where_clause + " ORDER BY er.received_ts " + order +
        " LIMIT ? OFFSET ?";

    SqlParams data_args = args;
    data_args.emplace_back(limit);
    data_args.emplace_back(start);
    txn.execute(data_sql, data_args);

    std::vector<pcp::Json> event_reports;
    for (const auto& row : txn.fetchall()) {
      if (row.size() < 9) {
        continue;
      }
      pcp::Json score = nullptr;
      pcp::Json reason = nullptr;
      try {
        const pcp::Json content = db_to_json(row[5]);
        if (content.is_object()) {
          if (const auto it = content.find("score"); it != content.end()) {
            score = *it;
          }
          if (const auto it = content.find("reason"); it != content.end()) {
            reason = *it;
          }
        }
      } catch (const std::exception&) {
        room_logger()->errorf(
            "Unable to parse json from event_reports: %lld",
            static_cast<long long>(sql_as_int(row[0], 0)));
        continue;
      }

      event_reports.push_back(pcp::Json{
          {"id", sql_as_int(row[0])},
          {"received_ts", sql_as_int(row[1])},
          {"room_id", sql_as_str(row[2])},
          {"event_id", sql_as_str(row[3])},
          {"user_id", sql_as_str(row[4])},
          {"score", std::move(score)},
          {"reason", std::move(reason)},
          {"sender", sql_to_json(row[6])},
          {"canonical_alias", sql_to_json(row[7])},
          {"name", sql_to_json(row[8])},
      });
    }

    return {std::move(event_reports), count};
  };

  return db_pool_->run_interaction("get_event_reports_paginate", txn_fn);
}

bool RoomWorkerStore::delete_event_report(int64_t report_id) {
  try {
    db_pool_->simple_delete_one(
        "event_reports",
        SqlKeyValues{{"id", SqlValue(report_id)}},
        "delete_event_report");
  } catch (const pcp::api::StoreError&) {
    return false;
  }
  return true;
}

std::optional<UserReport> RoomWorkerStore::get_user_report(int64_t report_id) {
  const auto row = db_pool_->simple_select_one(
      "user_reports",
      SqlKeyValues{{"id", SqlValue(report_id)}},
      {"id", "received_ts", "target_user_id", "user_id", "reason"},
      /*allow_none=*/true,
      "get_user_report");

  if (!row.has_value() || row->size() < 5) {
    return std::nullopt;
  }
  return UserReport{
      .id = sql_as_int((*row)[0]),
      .received_ts = sql_as_int((*row)[1]),
      .target_user_id = sql_as_str((*row)[2]),
      .user_id = sql_as_str((*row)[3]),
      .reason = sql_as_opt_str((*row)[4]),
  };
}

std::pair<std::vector<pcp::Json>, int64_t>
RoomWorkerStore::get_user_reports_paginate(
    int64_t start,
    int64_t limit,
    pcp::api::Direction direction,
    const std::optional<std::string>& user_id,
    const std::optional<std::string>& target_user_id) {
  auto txn_fn = [&](LoggingTransaction& txn)
      -> std::pair<std::vector<pcp::Json>, int64_t> {
    std::vector<std::string> filters;
    SqlParams args;

    if (user_id.has_value() && !user_id->empty()) {
      filters.emplace_back("user_id LIKE ?");
      args.emplace_back("%" + *user_id + "%");
    }
    if (target_user_id.has_value() && !target_user_id->empty()) {
      filters.emplace_back("target_user_id LIKE ?");
      args.emplace_back("%" + *target_user_id + "%");
    }

    const std::string order =
        (direction == pcp::api::Direction::BACKWARDS) ? "DESC" : "ASC";

    std::string where_clause;
    if (!filters.empty()) {
      where_clause = "WHERE ";
      for (std::size_t i = 0; i < filters.size(); ++i) {
        if (i > 0) {
          where_clause += " AND ";
        }
        where_clause += filters[i];
      }
    }

    txn.execute("SELECT COUNT(*) as total_user_reports FROM user_reports " +
                    where_clause,
                args);
    const auto count_row = txn.fetchone();
    const int64_t count = (count_row.has_value() && !count_row->empty())
                              ? sql_as_int((*count_row)[0], 0)
                              : 0;

    SqlParams data_args = args;
    data_args.emplace_back(limit);
    data_args.emplace_back(start);

    txn.execute(
        "SELECT id, received_ts, target_user_id, user_id, reason "
        "FROM user_reports " +
            where_clause + " ORDER BY received_ts " + order +
            " LIMIT ? OFFSET ?",
        data_args);

    std::vector<pcp::Json> user_reports;
    for (const auto& row : txn.fetchall()) {
      if (row.size() < 5) {
        continue;
      }
      user_reports.push_back(pcp::Json{
          {"id", sql_as_int(row[0])},
          {"received_ts", sql_as_int(row[1])},
          {"target_user_id", sql_as_str(row[2])},
          {"user_id", sql_as_str(row[3])},
          {"reason", sql_to_json(row[4])},
      });
    }
    return {std::move(user_reports), count};
  };

  return db_pool_->run_interaction("get_user_reports_paginate", txn_fn);
}

bool RoomWorkerStore::delete_user_report(int64_t report_id) {
  try {
    db_pool_->simple_delete_one(
        "user_reports",
        SqlKeyValues{{"id", SqlValue(report_id)}},
        "delete_user_report");
  } catch (const pcp::api::StoreError&) {
    return false;
  }
  return true;
}

// ============================================================================
// Публикация комнат и индекс auth chain
// ============================================================================

void RoomWorkerStore::set_room_is_public(const std::string& room_id,
                                         bool is_public) {
  db_pool_->simple_update_one(
      "rooms",
      SqlKeyValues{{"room_id", SqlValue(room_id)}},
      SqlKeyValues{{"is_public", SqlValue(is_public)}},
      "set_room_is_public");
}

void RoomWorkerStore::set_room_is_public_appservice(
    const std::string& room_id,
    const std::string& appservice_id,
    const std::string& network_id,
    bool is_public) {
  const SqlKeyValues keyvalues{
      {"appservice_id", SqlValue(appservice_id)},
      {"network_id", SqlValue(network_id)},
      {"room_id", SqlValue(room_id)},
  };

  if (is_public) {
    db_pool_->simple_upsert(
        "appservice_room_list",
        keyvalues,
        SqlKeyValues{},
        keyvalues,
        /*where_clause=*/"",
        "set_room_is_public_appservice_true");
  } else {
    db_pool_->simple_delete(
        "appservice_room_list",
        keyvalues,
        "set_room_is_public_appservice_false");
  }
}

bool RoomWorkerStore::has_auth_chain_index(const std::string& room_id) {
  const auto has_index = db_pool_->simple_select_one_onecol(
      "rooms",
      SqlKeyValues{{"room_id", SqlValue(room_id)}},
      "has_auth_chain_index",
      /*allow_none=*/true,
      "has_auth_chain_index");

  if (has_index.has_value() && sql_as_bool(*has_index, false)) {
    return true;
  }

  const auto max_ordering = db_pool_->simple_select_one_onecol(
      "events",
      SqlKeyValues{{"room_id", SqlValue(room_id)}},
      "MAX(stream_ordering)",
      /*allow_none=*/true,
      "has_auth_chain_index_fallback");

  return !max_ordering.has_value() || sql_is_null(*max_ordering);
}

void RoomWorkerStore::maybe_store_room_on_outlier_membership(
    const std::string& room_id, const pcp::api::RoomVersion& room_version) {
  const bool has_index = has_auth_chain_index(room_id);

  db_pool_->simple_upsert(
      "rooms",
      SqlKeyValues{{"room_id", SqlValue(room_id)}},
      SqlKeyValues{},
      SqlKeyValues{
          {"room_version", SqlValue(std::string(room_version.identifier))},
          {"is_public", SqlValue(false)},
          {"creator", SqlValue(std::string(""))},
          {"has_auth_chain_index", SqlValue(has_index)},
      },
      /*where_clause=*/"",
      "maybe_store_room_on_outlier_membership");

  attempt_to_invalidate_cache("get_room_version_id",
                              CacheKey{SqlValue(room_id)});
  stream_cache_invalidation("get_room_version_id",
                            CacheKey{SqlValue(room_id)});
}

// ============================================================================
// RoomBackgroundUpdateStore
// ============================================================================

RoomBackgroundUpdateStore::RoomBackgroundUpdateStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates,
    pcp::storage::util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(database, clock, config, cache_invalidation_stream),
      RoomWorkerStore(std::move(database),
                      clock,
                      config,
                      std::move(cache_invalidation_stream),
                      updates,
                      std::move(notify_replication)) {
  if (updates_ != nullptr) {
    register_background_updates(*updates_);
  }
}

RoomBackgroundUpdateStore::RoomBackgroundUpdateStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates,
    pcp::storage::util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(database, db_conn, clock, config, cache_invalidation_stream),
      RoomWorkerStore(std::move(database),
                      db_conn,
                      clock,
                      config,
                      std::move(cache_invalidation_stream),
                      updates,
                      std::move(notify_replication)) {
  if (updates_ != nullptr) {
    register_background_updates(*updates_);
  }
}

RoomBackgroundUpdateStore::RoomBackgroundUpdateStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates,
    pcp::storage::util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(database, clock, server_name, cache_invalidation_stream),
      RoomWorkerStore(std::move(database),
                      clock,
                      std::move(server_name),
                      std::move(cache_invalidation_stream),
                      updates,
                      std::move(notify_replication)) {
  if (updates_ != nullptr) {
    register_background_updates(*updates_);
  }
}

void RoomBackgroundUpdateStore::register_background_updates(
    BackgroundUpdater& updates) {
  RoomWorkerStore::register_background_updates(updates);

  updates.register_background_update_handler(
      std::string(RoomBackgroundUpdates::INSERT_ROOM_RETENTION),
      [this](const pcp::Json& progress, int64_t batch_size) {
        return this->background_insert_retention(progress, batch_size);
      });

  updates.register_background_update_handler(
      std::string(RoomBackgroundUpdates::REMOVE_TOMESTONED_ROOMS_BG_UPDATE),
      [this](const pcp::Json& progress, int64_t batch_size) {
        return this->remove_tombstoned_rooms_from_directory(progress,
                                                            batch_size);
      });

  updates.register_background_update_handler(
      std::string(RoomBackgroundUpdates::ADD_ROOMS_ROOM_VERSION_COLUMN),
      [this](const pcp::Json& progress, int64_t batch_size) {
        return this->background_add_rooms_room_version_column(progress,
                                                              batch_size);
      });

  updates.register_background_update_handler(
      std::string(RoomBackgroundUpdates::ADD_ROOM_TYPE_COLUMN),
      [this](const pcp::Json& progress, int64_t batch_size) {
        return this->background_add_room_type_column(progress, batch_size);
      });

  updates.register_background_update_handler(
      std::string(RoomBackgroundUpdates::POPULATE_ROOM_DEPTH_MIN_DEPTH2),
      [this](const pcp::Json& progress, int64_t batch_size) {
        return this->background_populate_room_depth_min_depth2(progress,
                                                               batch_size);
      });

  updates.register_background_update_handler(
      std::string(RoomBackgroundUpdates::REPLACE_ROOM_DEPTH_MIN_DEPTH),
      [this](const pcp::Json& progress, int64_t batch_size) {
        return this->background_replace_room_depth_min_depth(progress,
                                                             batch_size);
      });

  updates.register_background_update_handler(
      std::string(RoomBackgroundUpdates::POPULATE_ROOMS_CREATOR_COLUMN),
      [this](const pcp::Json& progress, int64_t batch_size) {
        return this->background_populate_rooms_creator_column(progress,
                                                              batch_size);
      });
}

int64_t RoomBackgroundUpdateStore::background_insert_retention(
    const pcp::Json& progress, int64_t batch_size) {
  const std::string last_room = json_get_string(progress, "room_id", "");

  const bool end = db_pool_->run_interaction(
      "insert_room_retention", [&](LoggingTransaction& txn) -> bool {
        txn.execute(
            "SELECT state.room_id, state.event_id, events.json "
            "FROM current_state_events as state "
            "LEFT JOIN event_json AS events ON (state.event_id = events.event_id) "
            "WHERE state.room_id > ? AND state.type = ? "
            "ORDER BY state.room_id ASC "
            "LIMIT ?",
            SqlParams{SqlValue(last_room),
                      SqlValue(std::string(pcp::api::EventTypes::Retention)),
                      SqlValue(batch_size)});

        const auto rows = txn.fetchall();
        if (rows.empty()) {
          return true;
        }

        for (const auto& row : rows) {
          if (row.size() < 3) {
            continue;
          }
          const std::string room_id = sql_as_str(row[0]);
          const std::string event_id = sql_as_str(row[1]);
          SqlValue min_lifetime = SQL_NULL;
          SqlValue max_lifetime = SQL_NULL;

          if (!sql_is_null(row[2])) {
            const pcp::Json ev = db_to_json(row[2]);
            if (ev.is_object()) {
              const auto content_it = ev.find("content");
              if (content_it != ev.end() && content_it->is_object()) {
                if (const auto min_it = content_it->find("min_lifetime");
                    min_it != content_it->end() && min_it->is_number_integer()) {
                  min_lifetime = min_it->get<int64_t>();
                }
                if (const auto max_it = content_it->find("max_lifetime");
                    max_it != content_it->end() && max_it->is_number_integer()) {
                  max_lifetime = max_it->get<int64_t>();
                }
              }
            }
          }

          db_pool_->simple_insert_txn(
              txn,
              "room_retention",
              SqlKeyValues{
                  {"room_id", SqlValue(room_id)},
                  {"event_id", SqlValue(event_id)},
                  {"min_lifetime", min_lifetime},
                  {"max_lifetime", max_lifetime},
              });
        }

        room_logger()->infof("Inserted %zu rows into room_retention",
                             rows.size());

        report_bg_update_progress_txn(
            txn,
            RoomBackgroundUpdates::INSERT_ROOM_RETENTION,
            pcp::Json{{"room_id", sql_as_str(rows.back()[0])}});

        return batch_size > static_cast<int64_t>(rows.size());
      });

  if (end) {
    finish_bg_update(RoomBackgroundUpdates::INSERT_ROOM_RETENTION);
  }
  return batch_size;
}

int64_t RoomBackgroundUpdateStore::background_add_rooms_room_version_column(
    const pcp::Json& progress, int64_t batch_size) {
  const std::string last_room_id = json_get_string(progress, "room_id", "");

  const bool end = db_pool_->run_interaction(
      "_background_add_rooms_room_version_column",
      [&](LoggingTransaction& txn) -> bool {
        txn.execute(
            "SELECT room_id, json FROM current_state_events "
            "INNER JOIN event_json USING (room_id, event_id) "
            "WHERE room_id > ? AND type = ? AND state_key = ? "
            "ORDER BY room_id "
            "LIMIT ?",
            SqlParams{SqlValue(last_room_id),
                      SqlValue(std::string(pcp::api::EventTypes::Create)),
                      SqlValue(std::string("")),
                      SqlValue(batch_size)});

        struct UpdateItem {
          std::string room_id;
          std::optional<std::string> creator;
          std::string room_version_id;
        };

        std::vector<UpdateItem> updates;
        for (const auto& row : txn.fetchall()) {
          if (row.size() < 2) {
            continue;
          }
          const std::string room_id = sql_as_str(row[0]);
          const pcp::Json event_dict = db_to_json(row[1]);

          std::string room_version_id(pcp::api::RoomVersions::V1.identifier);
          std::optional<std::string> creator;

          if (event_dict.is_object()) {
            const auto content_it = event_dict.find("content");
            if (content_it != event_dict.end() && content_it->is_object()) {
              if (const auto ver_it = content_it->find("room_version");
                  ver_it != content_it->end() && ver_it->is_string()) {
                room_version_id = ver_it->get<std::string>();
              }
              if (const auto cr_it = content_it->find("creator");
                  cr_it != content_it->end() && cr_it->is_string()) {
                creator = cr_it->get<std::string>();
              }
            }
          }

          updates.push_back(UpdateItem{
              .room_id = room_id,
              .creator = std::move(creator),
              .room_version_id = std::move(room_version_id),
          });
        }

        if (updates.empty()) {
          return true;
        }

        std::string new_last_room_id;
        for (const auto& item : updates) {
          db_pool_->simple_upsert_txn(
              txn,
              "rooms",
              SqlKeyValues{{"room_id", SqlValue(item.room_id)}},
              SqlKeyValues{{"room_version", SqlValue(item.room_version_id)}},
              SqlKeyValues{
                  {"is_public", SqlValue(false)},
                  {"creator",
                   item.creator.has_value() ? SqlValue(*item.creator)
                                            : SqlValue(SQL_NULL)},
              });
          new_last_room_id = item.room_id;
        }

        report_bg_update_progress_txn(
            txn,
            RoomBackgroundUpdates::ADD_ROOMS_ROOM_VERSION_COLUMN,
            pcp::Json{{"room_id", new_last_room_id}});
        return false;
      });

  if (end) {
    finish_bg_update(RoomBackgroundUpdates::ADD_ROOMS_ROOM_VERSION_COLUMN);
  }
  return batch_size;
}

int64_t RoomBackgroundUpdateStore::remove_tombstoned_rooms_from_directory(
    const pcp::Json& progress, int64_t batch_size) {
  const std::string last_room = json_get_string(progress, "room_id", "");

  const auto rooms = db_pool_->run_interaction(
      "get_tombstoned_directory_rooms",
      [&](LoggingTransaction& txn) -> std::vector<std::string> {
        txn.execute(
            "SELECT room_id "
            "FROM rooms r "
            "INNER JOIN current_state_events cse USING (room_id) "
            "WHERE room_id > ? AND r.is_public = ? "
            "AND cse.type = ? AND cse.state_key = ? "
            "ORDER BY room_id ASC "
            "LIMIT ?",
            SqlParams{SqlValue(last_room),
                      SqlValue(true),
                      SqlValue(std::string(pcp::api::EventTypes::Tombstone)),
                      SqlValue(std::string("")),
                      SqlValue(batch_size)});

        std::vector<std::string> out;
        for (const auto& row : txn.fetchall()) {
          if (!row.empty() && !sql_is_null(row[0])) {
            out.push_back(sql_as_str(row[0]));
          }
        }
        return out;
      });

  if (rooms.empty()) {
    finish_bg_update(RoomBackgroundUpdates::REMOVE_TOMESTONED_ROOMS_BG_UPDATE);
    return 0;
  }

  for (const auto& room_id : rooms) {
    room_logger()->infof("Removing tombstoned room %s from the directory",
                         room_id.c_str());
    set_room_is_public(room_id, false);
  }

  report_bg_update_progress(
      RoomBackgroundUpdates::REMOVE_TOMESTONED_ROOMS_BG_UPDATE,
      pcp::Json{{"room_id", rooms.back()}});
  return static_cast<int64_t>(rooms.size());
}

int64_t RoomBackgroundUpdateStore::background_populate_room_depth_min_depth2(
    const pcp::Json& progress, int64_t batch_size) {
  const int64_t result = db_pool_->run_interaction(
      "_background_populate_min_depth2",
      [&](LoggingTransaction& txn) -> int64_t {
        const std::string last_room =
            json_get_string(progress, "last_room", "");
        txn.execute(
            "UPDATE room_depth SET min_depth2=min_depth "
            "WHERE room_id IN ("
            "  SELECT room_id FROM room_depth WHERE room_id > ? "
            "  ORDER BY room_id LIMIT ?"
            ") "
            "RETURNING room_id",
            SqlParams{SqlValue(last_room), SqlValue(batch_size)});

        std::optional<std::string> max_room;
        const auto rows = txn.fetchall();
        for (const auto& row : rows) {
          if (!row.empty() && !sql_is_null(row[0])) {
            const std::string r = sql_as_str(row[0]);
            if (!max_room.has_value() || r > *max_room) {
              max_room = r;
            }
          }
        }
        if (!max_room.has_value()) {
          return 0;
        }
        const int64_t row_count =
            txn.rowcount() >= 0 ? txn.rowcount()
                                : static_cast<int64_t>(rows.size());
        room_logger()->infof("populated room_depth up to %s",
                             max_room->c_str());

        report_bg_update_progress_txn(
            txn,
            RoomBackgroundUpdates::POPULATE_ROOM_DEPTH_MIN_DEPTH2,
            pcp::Json{{"last_room", *max_room}});
        return row_count;
      });

  if (result != 0) {
    return result;
  }

  finish_bg_update(RoomBackgroundUpdates::POPULATE_ROOM_DEPTH_MIN_DEPTH2);
  return 0;
}

int64_t RoomBackgroundUpdateStore::background_replace_room_depth_min_depth(
    const pcp::Json& /*progress*/, int64_t /*batch_size*/) {
  db_pool_->run_interaction(
      "_background_replace_room_depth", [](LoggingTransaction& txn) {
        for (const std::string_view sql : kReplaceRoomDepthSqlCommands) {
          room_logger()->infof("completing room_depth migration: %.*s",
                               static_cast<int>(sql.size()),
                               sql.data());
          txn.execute(sql);
        }
      });

  finish_bg_update(RoomBackgroundUpdates::REPLACE_ROOM_DEPTH_MIN_DEPTH);
  return 0;
}

int64_t RoomBackgroundUpdateStore::background_populate_rooms_creator_column(
    const pcp::Json& progress, int64_t batch_size) {
  const std::string last_room_id = json_get_string(progress, "room_id", "");

  const bool end = db_pool_->run_interaction(
      "_background_populate_rooms_creator_column",
      [&](LoggingTransaction& txn) -> bool {
        txn.execute(
            "SELECT room_id, json FROM event_json "
            "INNER JOIN rooms AS room USING (room_id) "
            "INNER JOIN current_state_events AS state_event USING (room_id, event_id) "
            "WHERE room_id > ? AND (room.creator IS NULL OR room.creator = ?) "
            "AND state_event.type = ? AND state_event.state_key = ? "
            "ORDER BY room_id "
            "LIMIT ?",
            SqlParams{SqlValue(last_room_id),
                      SqlValue(std::string("")),
                      SqlValue(std::string(pcp::api::EventTypes::Create)),
                      SqlValue(std::string("")),
                      SqlValue(batch_size)});

        const auto rows = txn.fetchall();
        std::string new_last_room_id;

        for (const auto& row : rows) {
          if (row.size() < 2) {
            continue;
          }
          const std::string room_id = sql_as_str(row[0]);
          const pcp::Json event_dict = db_to_json(row[1]);
          SqlValue creator = SQL_NULL;

          if (event_dict.is_object()) {
            const auto content_it = event_dict.find("content");
            if (content_it != event_dict.end() && content_it->is_object()) {
              const auto cr_it = content_it->find(
                  std::string(pcp::api::EventContentFields::ROOM_CREATOR));
              if (cr_it != content_it->end() && cr_it->is_string()) {
                creator = cr_it->get<std::string>();
              }
            }
          }

          db_pool_->simple_update_txn(
              txn,
              "rooms",
              SqlKeyValues{{"room_id", SqlValue(room_id)}},
              SqlKeyValues{{"creator", creator}});
          new_last_room_id = room_id;
        }

        if (new_last_room_id.empty()) {
          return true;
        }

        report_bg_update_progress_txn(
            txn,
            RoomBackgroundUpdates::POPULATE_ROOMS_CREATOR_COLUMN,
            pcp::Json{{"room_id", new_last_room_id}});
        return false;
      });

  if (end) {
    finish_bg_update(RoomBackgroundUpdates::POPULATE_ROOMS_CREATOR_COLUMN);
  }
  return batch_size;
}

int64_t RoomBackgroundUpdateStore::background_add_room_type_column(
    const pcp::Json& progress, int64_t batch_size) {
  const std::string last_room_id = json_get_string(progress, "room_id", "");

  const bool end = db_pool_->run_interaction(
      "_background_add_room_type_column",
      [&](LoggingTransaction& txn) -> bool {
        txn.execute(
            "SELECT state.room_id, json FROM event_json "
            "INNER JOIN current_state_events AS state USING (event_id) "
            "WHERE state.room_id > ? AND type = ? "
            "ORDER BY state.room_id "
            "LIMIT ?",
            SqlParams{SqlValue(last_room_id),
                      SqlValue(std::string(pcp::api::EventTypes::Create)),
                      SqlValue(batch_size)});

        const auto rows = txn.fetchall();
        std::optional<std::string> new_last_room_id;

        for (const auto& row : rows) {
          if (row.size() < 2) {
            continue;
          }
          const std::string room_id = sql_as_str(row[0]);
          const pcp::Json event_dict = db_to_json(row[1]);

          if (event_dict.is_object()) {
            const auto content_it = event_dict.find("content");
            if (content_it != event_dict.end() && content_it->is_object()) {
              const auto type_it = content_it->find(
                  std::string(pcp::api::EventContentFields::ROOM_TYPE));
              if (type_it != content_it->end() && type_it->is_string()) {
                db_pool_->simple_update_txn(
                    txn,
                    "room_stats_state",
                    SqlKeyValues{{"room_id", SqlValue(room_id)}},
                    SqlKeyValues{
                        {"room_type", SqlValue(type_it->get<std::string>())}});
              }
            }
          }
          new_last_room_id = room_id;
        }

        if (!new_last_room_id.has_value()) {
          return true;
        }

        report_bg_update_progress_txn(
            txn,
            RoomBackgroundUpdates::ADD_ROOM_TYPE_COLUMN,
            pcp::Json{{"room_id", *new_last_room_id}});
        return false;
      });

  if (end) {
    finish_bg_update(RoomBackgroundUpdates::ADD_ROOM_TYPE_COLUMN);
  }
  return batch_size;
}

// ============================================================================
// RoomStore
// ============================================================================

RoomStore::RoomStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates,
    pcp::storage::util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(database, clock, config, cache_invalidation_stream),
      RoomBackgroundUpdateStore(std::move(database),
                                clock,
                                config,
                                std::move(cache_invalidation_stream),
                                updates,
                                std::move(notify_replication)) {
  init_report_id_generators(nullptr);
}

RoomStore::RoomStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates,
    pcp::storage::util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(database, db_conn, clock, config, cache_invalidation_stream),
      RoomBackgroundUpdateStore(std::move(database),
                                db_conn,
                                clock,
                                config,
                                std::move(cache_invalidation_stream),
                                updates,
                                std::move(notify_replication)) {
  init_report_id_generators(db_conn);
}

RoomStore::RoomStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates,
    pcp::storage::util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(database, clock, server_name, cache_invalidation_stream),
      RoomBackgroundUpdateStore(std::move(database),
                                clock,
                                std::move(server_name),
                                std::move(cache_invalidation_stream),
                                updates,
                                std::move(notify_replication)) {
  init_report_id_generators(nullptr);
}

void RoomStore::init_report_id_generators(LoggingDatabaseConnection* db_conn) {
  if (db_conn == nullptr) {
    return;
  }
  std::lock_guard<std::mutex> lock(report_id_gen_mutex_);
  event_reports_id_gen_ = std::make_unique<pcp::storage::util::IdGenerator>(
      *db_conn, "event_reports", "id");
  room_reports_id_gen_ = std::make_unique<pcp::storage::util::IdGenerator>(
      *db_conn, "room_reports", "id");
  user_reports_id_gen_ = std::make_unique<pcp::storage::util::IdGenerator>(
      *db_conn, "user_reports", "id");
}

pcp::storage::util::IdGenerator& RoomStore::event_reports_id_gen() {
  std::lock_guard<std::mutex> lock(report_id_gen_mutex_);
  if (!event_reports_id_gen_) {
    event_reports_id_gen_ = std::make_unique<pcp::storage::util::IdGenerator>(
        db_pool_.get(), "event_reports", "id");
  }
  return *event_reports_id_gen_;
}

pcp::storage::util::IdGenerator& RoomStore::room_reports_id_gen() {
  std::lock_guard<std::mutex> lock(report_id_gen_mutex_);
  if (!room_reports_id_gen_) {
    room_reports_id_gen_ = std::make_unique<pcp::storage::util::IdGenerator>(
        db_pool_.get(), "room_reports", "id");
  }
  return *room_reports_id_gen_;
}

pcp::storage::util::IdGenerator& RoomStore::user_reports_id_gen() {
  std::lock_guard<std::mutex> lock(report_id_gen_mutex_);
  if (!user_reports_id_gen_) {
    user_reports_id_gen_ = std::make_unique<pcp::storage::util::IdGenerator>(
        db_pool_.get(), "user_reports", "id");
  }
  return *user_reports_id_gen_;
}

void RoomStore::upsert_room_on_join(
    const std::string& room_id,
    const pcp::api::RoomVersion& room_version,
    const std::vector<pcp::events::EventPtr>& state_events) {
  const bool has_index = has_auth_chain_index(room_id);

  pcp::events::EventPtr create_event;
  for (const auto& ev : state_events) {
    if (ev && ev->type() == pcp::api::EventTypes::Create &&
        ev->state_key().has_value() && ev->state_key()->empty()) {
      create_event = ev;
      break;
    }
  }

  if (!create_event) {
    throw pcp::api::StoreError(400, "No create event in state");
  }

  std::string room_creator;
  if (!room_version.implicit_room_creator) {
    const pcp::Json& content = create_event->content();
    const auto cr_it = content.find(
        std::string(pcp::api::EventContentFields::ROOM_CREATOR));
    if (cr_it == content.end() || !cr_it->is_string()) {
      throw pcp::api::StoreError(400, "No creator defined on the create event");
    }
    room_creator = cr_it->get<std::string>();
  } else {
    room_creator = create_event->sender();
  }

  db_pool_->simple_upsert(
      "rooms",
      SqlKeyValues{{"room_id", SqlValue(room_id)}},
      SqlKeyValues{
          {"room_version", SqlValue(std::string(room_version.identifier))}},
      SqlKeyValues{
          {"is_public", SqlValue(false)},
          {"creator", SqlValue(room_creator)},
          {"has_auth_chain_index", SqlValue(has_index)},
      },
      /*where_clause=*/"",
      "upsert_room_on_join");

  attempt_to_invalidate_cache("get_room_version_id",
                              CacheKey{SqlValue(room_id)});
  stream_cache_invalidation("get_room_version_id",
                            CacheKey{SqlValue(room_id)});
}

void RoomStore::store_partial_state_room(const std::string& room_id,
                                         const std::set<std::string>& servers,
                                         int64_t device_lists_stream_id,
                                         const std::string& joined_via) {
  if (!servers.contains(joined_via)) {
    throw std::invalid_argument(
        "store_partial_state_room requires joined_via to be in servers");
  }

  db_pool_->run_interaction(
      "store_partial_state_room", [&](LoggingTransaction& txn) {
        store_partial_state_room_txn(
            txn, room_id, servers, device_lists_stream_id, joined_via);
      });
}

void RoomStore::store_partial_state_room_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const std::set<std::string>& servers,
    int64_t device_lists_stream_id,
    const std::string& joined_via) {
  DatabasePool::simple_insert_txn(
      txn,
      "partial_state_rooms",
      SqlKeyValues{
          {"room_id", SqlValue(room_id)},
          {"device_lists_stream_id", SqlValue(device_lists_stream_id)},
          {"join_event_id", SqlValue(SQL_NULL)},
          {"joined_via", SqlValue(joined_via)},
      });

  std::vector<SqlParams> server_rows;
  server_rows.reserve(servers.size());
  for (const auto& s : servers) {
    server_rows.push_back(SqlParams{SqlValue(room_id), SqlValue(s)});
  }
  if (!server_rows.empty()) {
    DatabasePool::simple_insert_many_txn(
        txn, "partial_state_rooms_servers", {"room_id", "server_name"}, server_rows);
  }

  invalidate_cache_and_stream(
      txn, "is_partial_state_room", CacheKey{SqlValue(room_id)});
  invalidate_cache_and_stream(
      txn, "_get_partial_state_servers_at_join", CacheKey{SqlValue(room_id)});
  invalidate_all_cache_and_stream(txn, "get_partial_rooms");
}

void RoomStore::write_partial_state_rooms_join_event_id(
    const std::string& room_id, const std::string& join_event_id) {
  db_pool_->run_interaction(
      "write_partial_state_rooms_join_event_id", [&](LoggingTransaction& txn) {
        write_partial_state_rooms_join_event_id_txn(txn, room_id, join_event_id);
      });
}

void RoomStore::write_partial_state_rooms_join_event_id_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const std::string& join_event_id) {
  DatabasePool::simple_update_txn(
      txn,
      "partial_state_rooms",
      SqlKeyValues{{"room_id", SqlValue(room_id)}},
      SqlKeyValues{{"join_event_id", SqlValue(join_event_id)}});
}

int64_t RoomStore::add_event_report(const std::string& room_id,
                                    const std::string& event_id,
                                    const std::string& user_id,
                                    const std::optional<std::string>& reason,
                                    const pcp::Json& content,
                                    int64_t received_ts) {
  const int64_t next_id = event_reports_id_gen().get_next();
  db_pool_->simple_insert(
      "event_reports",
      SqlKeyValues{
          {"id", SqlValue(next_id)},
          {"received_ts", SqlValue(received_ts)},
          {"room_id", SqlValue(room_id)},
          {"event_id", SqlValue(event_id)},
          {"user_id", SqlValue(user_id)},
          {"reason",
           reason.has_value() ? SqlValue(*reason) : SqlValue(SQL_NULL)},
          {"content", SqlValue(content.dump())},
      },
      "add_event_report");
  return next_id;
}

int64_t RoomStore::add_room_report(const std::string& room_id,
                                   const std::string& user_id,
                                   const std::string& reason,
                                   int64_t received_ts) {
  const int64_t next_id = room_reports_id_gen().get_next();
  db_pool_->simple_insert(
      "room_reports",
      SqlKeyValues{
          {"id", SqlValue(next_id)},
          {"received_ts", SqlValue(received_ts)},
          {"room_id", SqlValue(room_id)},
          {"user_id", SqlValue(user_id)},
          {"reason", SqlValue(reason)},
      },
      "add_room_report");
  return next_id;
}

int64_t RoomStore::add_user_report(const std::string& target_user_id,
                                   const std::string& user_id,
                                   const std::string& reason,
                                   int64_t received_ts) {
  const int64_t next_id = user_reports_id_gen().get_next();
  db_pool_->simple_insert(
      "user_reports",
      SqlKeyValues{
          {"id", SqlValue(next_id)},
          {"received_ts", SqlValue(received_ts)},
          {"target_user_id", SqlValue(target_user_id)},
          {"user_id", SqlValue(user_id)},
          {"reason", SqlValue(reason)},
      },
      "add_user_report");
  return next_id;
}

std::optional<int64_t> RoomStore::clear_partial_state_room(
    const std::string& room_id) {
  try {
    auto guard = get_un_partial_stated_rooms_id_generator().get_next();
    const int64_t stream_id = guard.id();
    db_pool_->run_interaction(
        "clear_partial_state_room", [&](LoggingTransaction& txn) {
          clear_partial_state_room_txn(txn, room_id, stream_id);
        });
    guard.commit();
    return stream_id;
  } catch (const IntegrityError& e) {
    // Предполагаем, что IntegrityError вызвана оставшимися событиями с частичным состоянием.
    room_logger()->infof(
        "Exception while clearing lazy partial-state-room %s, retrying: %s",
        room_id.c_str(),
        e.what());
    return std::nullopt;
  }
}

void RoomStore::clear_partial_state_room_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    int64_t un_partial_state_room_stream_id) {
  DatabasePool::simple_delete_txn(
      txn,
      "partial_state_rooms_servers",
      SqlKeyValues{{"room_id", SqlValue(room_id)}});
  DatabasePool::simple_delete_one_txn(
      txn,
      "partial_state_rooms",
      SqlKeyValues{{"room_id", SqlValue(room_id)}});

  invalidate_cache_and_stream(
      txn, "is_partial_state_room", CacheKey{SqlValue(room_id)});
  invalidate_cache_and_stream(
      txn, "_get_partial_state_servers_at_join", CacheKey{SqlValue(room_id)});
  invalidate_all_cache_and_stream(txn, "get_partial_rooms");

  DatabasePool::simple_insert_txn(
      txn,
      "un_partial_stated_room_stream",
      SqlKeyValues{
          {"stream_id", SqlValue(un_partial_state_room_stream_id)},
          {"instance_name", SqlValue(instance_name_)},
          {"room_id", SqlValue(room_id)},
      });

  // Удаляем устаревшие записи из device_lists_remote_pending до минимального
  // device_lists_stream_id среди оставшихся partial_state_rooms.
  const auto device_lists_stream_id =
      DatabasePool::simple_select_one_onecol_txn(
          txn,
          "partial_state_rooms",
          SqlKeyValues{},
          "MIN(device_lists_stream_id)",
          /*allow_none=*/true);

  if (!device_lists_stream_id.has_value() ||
      sql_is_null(*device_lists_stream_id)) {
    txn.execute("DELETE FROM device_lists_remote_pending");
  } else {
    txn.execute("DELETE FROM device_lists_remote_pending WHERE stream_id <= ?",
                SqlParams{*device_lists_stream_id});
  }
}

}  // namespace pcp::storage::main
