#include "pcp/storage/base.hpp"

#include "pcp/logging/logger.hpp"

#include <algorithm>
#include <type_traits>
#include <unordered_set>
#include <variant>

namespace pcp::storage {

// ============================================================================
// Хелперы InviteRule
// ============================================================================

std::string_view invite_rule_to_string(InviteRule rule) noexcept {
  switch (rule) {
    case InviteRule::Allow:
      return "allow";
    case InviteRule::Block:
      return "block";
    case InviteRule::Ignore:
      return "ignore";
  }
  return "allow";
}

std::optional<InviteRule> invite_rule_from_string(
    std::string_view value) noexcept {
  if (value == "allow") {
    return InviteRule::Allow;
  }
  if (value == "block") {
    return InviteRule::Block;
  }
  if (value == "ignore") {
    return InviteRule::Ignore;
  }
  return std::nullopt;
}

// ============================================================================
// db_to_json (перевод synapse/storage/_base.py:223-260)
// ============================================================================

pcp::Json db_to_json(std::string_view db_content) {
  try {
    return pcp::Json::parse(db_content.begin(), db_content.end());
  } catch (const std::exception&) {
    pcp::logging::get_logger("synapse.storage._base")
        ->warningf("Tried to decode '%.*s' as JSON and failed",
                   static_cast<int>(std::min<std::size_t>(db_content.size(), 256)),
                   db_content.empty() ? "" : db_content.data());
    throw;
  }
}

pcp::Json db_to_json(const std::vector<uint8_t>& db_content) {
  const std::string_view sv(reinterpret_cast<const char*>(db_content.data()),
                            db_content.size());
  return db_to_json(sv);
}

pcp::Json db_to_json(const pcp::Json& db_content) {
  if (db_content.is_object() || db_content.is_array()) {
    return db_content;
  }
  if (db_content.is_string()) {
    return db_to_json(std::string_view(db_content.get_ref<const std::string&>()));
  }
  return db_content;
}

pcp::Json db_to_json(const SqlValue& db_content) {
  return std::visit(
      [](const auto& val) -> pcp::Json {
        using T = std::decay_t<decltype(val)>;
        if constexpr (std::is_same_v<T, std::monostate>) {
          return pcp::Json(nullptr);
        } else if constexpr (std::is_same_v<T, std::string>) {
          return db_to_json(std::string_view(val));
        } else if constexpr (std::is_same_v<T, std::vector<uint8_t>>) {
          return db_to_json(val);
        } else if constexpr (std::is_same_v<T, int64_t>) {
          return pcp::Json(val);
        } else if constexpr (std::is_same_v<T, double>) {
          return pcp::Json(val);
        } else {
          static_assert(std::is_same_v<T, bool>);
          return pcp::Json(val);
        }
      },
      db_content);
}

// ============================================================================
// CacheInvalidationStream
// ============================================================================

CacheInvalidationStream::CacheInvalidationStream(std::size_t max_history)
    : max_history_(max_history) {}

CacheInvalidationStream::SubscriptionId CacheInvalidationStream::subscribe(
    Listener listener) {
  std::lock_guard<std::mutex> lock(mutex_);
  const SubscriptionId id = next_subscription_id_++;
  listeners_.emplace(id, std::move(listener));
  return id;
}

void CacheInvalidationStream::unsubscribe(SubscriptionId id) {
  std::lock_guard<std::mutex> lock(mutex_);
  listeners_.erase(id);
}

int64_t CacheInvalidationStream::notify_invalidation(
    std::string cache_name,
    std::optional<CacheKey> keys,
    int64_t invalidation_ts) {
  CacheInvalidationEvent event;
  std::vector<Listener> listeners_copy;

  {
    std::lock_guard<std::mutex> lock(mutex_);
    const int64_t token =
        current_token_.fetch_add(1, std::memory_order_acq_rel) + 1;
    event.stream_id = token;
    event.cache_name = std::move(cache_name);
    event.keys = std::move(keys);
    event.invalidation_ts = invalidation_ts;

    if (max_history_ > 0) {
      history_.push_back(event);
      while (history_.size() > max_history_) {
        history_.pop_front();
      }
    }

    listeners_copy.reserve(listeners_.size());
    for (const auto& [_, fn] : listeners_) {
      if (fn) {
        listeners_copy.push_back(fn);
      }
    }
  }

  for (const auto& fn : listeners_copy) {
    fn(event);
  }
  return event.stream_id;
}

int64_t CacheInvalidationStream::notify_invalidation_all(
    std::string cache_name,
    int64_t invalidation_ts) {
  return notify_invalidation(
      std::move(cache_name), std::nullopt, invalidation_ts);
}

std::vector<CacheInvalidationEvent> CacheInvalidationStream::events_since(
    int64_t since_token) const {
  std::lock_guard<std::mutex> lock(mutex_);
  std::vector<CacheInvalidationEvent> out;
  for (const auto& ev : history_) {
    if (ev.stream_id > since_token) {
      out.push_back(ev);
    }
  }
  return out;
}

// ============================================================================
// SharedCacheRegistry
// ============================================================================

void SharedCacheRegistry::register_local(const void* owner,
                                         const std::string& cache_name,
                                         CacheInvalidator invalidator) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto& vec = local_entries_[cache_name];
  for (auto& entry : vec) {
    if (entry.owner == owner) {
      entry.invalidator = std::move(invalidator);
      return;
    }
  }
  vec.push_back(Entry{owner, std::move(invalidator)});
}

void SharedCacheRegistry::register_external(const void* owner,
                                            const std::string& cache_name,
                                            CacheInvalidator invalidator) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto& vec = external_entries_[cache_name];
  for (auto& entry : vec) {
    if (entry.owner == owner) {
      entry.invalidator = std::move(invalidator);
      return;
    }
  }
  vec.push_back(Entry{owner, std::move(invalidator)});
}

void SharedCacheRegistry::unregister_owner(const void* owner) noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  auto erase_from = [owner](auto& table) {
    for (auto it = table.begin(); it != table.end();) {
      auto& vec = it->second;
      vec.erase(std::remove_if(vec.begin(), vec.end(),
                               [owner](const Entry& e) {
                                 return e.owner == owner;
                               }),
                vec.end());
      if (vec.empty()) {
        it = table.erase(it);
      } else {
        ++it;
      }
    }
  };
  erase_from(local_entries_);
  erase_from(external_entries_);
}

bool SharedCacheRegistry::attempt_invalidate(
    const std::string& cache_name,
    const std::optional<CacheKey>& key) const {
  std::vector<CacheInvalidator> matched;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (const auto it = local_entries_.find(cache_name);
        it != local_entries_.end()) {
      for (const auto& entry : it->second) {
        matched.push_back(entry.invalidator);
      }
    }
    if (const auto ext_it = external_entries_.find(cache_name);
        ext_it != external_entries_.end()) {
      for (const auto& entry : ext_it->second) {
        matched.push_back(entry.invalidator);
      }
    }
  }

  if (matched.empty()) {
    return false;
  }

  for (const auto& invalidator : matched) {
    if (!key.has_value()) {
      if (invalidator.invalidate_all) {
        invalidator.invalidate_all();
      }
    } else {
      if (invalidator.invalidate_local) {
        invalidator.invalidate_local(*key);
      }
    }
  }
  return true;
}

// ============================================================================
// SQLBaseStore (перевод synapse/storage/_base.py)
// ============================================================================

SQLBaseStore::~SQLBaseStore() {
  std::shared_ptr<SharedCacheRegistry> registry;
  {
    std::lock_guard<std::mutex> lock(caches_mutex_);
    registry = std::move(shared_cache_registry_);
  }
  if (registry != nullptr) {
    registry->unregister_owner(this);
  }
}

SQLBaseStore::SQLBaseStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : db_pool_(std::move(database)),
      clock_(&clock),
      config_(&config),
      database_engine_(db_pool_ ? db_pool_->engine_ptr() : nullptr),
      server_name_(config.server.server_name),
      cache_invalidation_stream_(std::move(cache_invalidation_stream)) {
  if (!db_pool_) {
    throw std::invalid_argument("SQLBaseStore requires a non-null DatabasePool");
  }
  if (server_name_.empty()) {
    server_name_ = db_pool_->server_name();
  }
}

SQLBaseStore::SQLBaseStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* /*db_conn*/,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   clock,
                   config,
                   std::move(cache_invalidation_stream)) {}

SQLBaseStore::SQLBaseStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : db_pool_(std::move(database)),
      clock_(&clock),
      config_(nullptr),
      database_engine_(db_pool_ ? db_pool_->engine_ptr() : nullptr),
      server_name_(std::move(server_name)),
      cache_invalidation_stream_(std::move(cache_invalidation_stream)) {
  if (!db_pool_) {
    throw std::invalid_argument("SQLBaseStore requires a non-null DatabasePool");
  }
  if (server_name_.empty()) {
    server_name_ = db_pool_->server_name();
  }
}

const config::HomeServerConfig& SQLBaseStore::config() const {
  if (config_ == nullptr) {
    throw std::logic_error(
        "SQLBaseStore was constructed without HomeServerConfig");
  }
  return *config_;
}

void SQLBaseStore::process_replication_rows(
    std::string_view /*stream_name*/,
    std::string_view /*instance_name*/,
    int64_t /*token*/,
    const std::vector<ReplicationRow>& /*rows*/) {
  // No-op по умолчанию (переопределяется подклассами, как в _base.py:65-75).
}

void SQLBaseStore::process_replication_position(
    std::string_view /*stream_name*/,
    std::string_view /*instance_name*/,
    int64_t /*token*/) {
  // No-op по умолчанию (переопределяется подклассами, как в _base.py:77-87).
}

void SQLBaseStore::register_cache(const std::string& cache_name,
                                  CacheInvalidator invalidator) {
  std::shared_ptr<SharedCacheRegistry> registry;
  CacheInvalidator copy_for_registry = invalidator;
  {
    std::lock_guard<std::mutex> lock(caches_mutex_);
    local_caches_[cache_name] = std::move(invalidator);
    registry = shared_cache_registry_;
  }
  if (registry != nullptr) {
    registry->register_local(this, cache_name, std::move(copy_for_registry));
  }
}

void SQLBaseStore::register_external_cached_function(
    const std::string& cache_name,
    CacheInvalidator invalidator) {
  std::shared_ptr<SharedCacheRegistry> registry;
  CacheInvalidator copy_for_registry = invalidator;
  {
    std::lock_guard<std::mutex> lock(caches_mutex_);
    external_cached_functions_[cache_name] = std::move(invalidator);
    registry = shared_cache_registry_;
  }
  if (registry != nullptr) {
    registry->register_external(this, cache_name, std::move(copy_for_registry));
  }
}

void SQLBaseStore::attach_shared_cache_registry(
    std::shared_ptr<SharedCacheRegistry> registry) {
  std::shared_ptr<SharedCacheRegistry> previous;
  std::unordered_map<std::string, CacheInvalidator> local_copy;
  std::unordered_map<std::string, CacheInvalidator> external_copy;
  {
    std::lock_guard<std::mutex> lock(caches_mutex_);
    if (shared_cache_registry_ == registry) {
      return;
    }
    previous = std::move(shared_cache_registry_);
    shared_cache_registry_ = registry;
    local_copy = local_caches_;
    external_copy = external_cached_functions_;
  }
  if (previous != nullptr) {
    previous->unregister_owner(this);
  }
  if (registry != nullptr) {
    for (auto& [name, inv] : local_copy) {
      registry->register_local(this, name, std::move(inv));
    }
    for (auto& [name, inv] : external_copy) {
      registry->register_external(this, name, std::move(inv));
    }
  }
}

bool SQLBaseStore::attempt_to_invalidate_cache(
    const std::string& cache_name,
    const std::optional<CacheKey>& key) {
  std::shared_ptr<SharedCacheRegistry> registry;
  CacheInvalidator invalidator;
  bool found_local = false;
  {
    std::lock_guard<std::mutex> lock(caches_mutex_);
    registry = shared_cache_registry_;
    if (registry == nullptr) {
      if (const auto it = local_caches_.find(cache_name);
          it != local_caches_.end()) {
        invalidator = it->second;
        found_local = true;
      } else if (const auto ext_it =
                     external_cached_functions_.find(cache_name);
                 ext_it != external_cached_functions_.end()) {
        invalidator = ext_it->second;
        found_local = true;
      }
    }
  }

  if (registry != nullptr) {
    return registry->attempt_invalidate(cache_name, key);
  }

  if (!found_local) {
    return false;
  }

  if (!key.has_value()) {
    if (invalidator.invalidate_all) {
      invalidator.invalidate_all();
    }
  } else {
    if (invalidator.invalidate_local) {
      invalidator.invalidate_local(*key);
    }
  }
  return true;
}

void SQLBaseStore::stream_cache_invalidation(
    const std::string& cache_name,
    const std::optional<CacheKey>& keys) {
  if (!cache_invalidation_stream_) {
    return;
  }
  const int64_t ts = (clock_ != nullptr) ? clock_->time_msec() : 0;
  cache_invalidation_stream_->notify_invalidation(cache_name, keys, ts);
}

std::pair<std::unordered_map<std::string, int64_t>, int64_t>
SQLBaseStore::get_cache_dict(LoggingDatabaseConnection& db_conn,
                             std::string_view table,
                             std::string_view entity_column,
                             std::string_view stream_column,
                             int64_t max_value,
                             int64_t limit) const {
  return db_pool_->get_cache_dict(
      db_conn, table, entity_column, stream_column, max_value, limit);
}

std::pair<std::unordered_map<std::string, int64_t>, int64_t>
SQLBaseStore::get_cache_dict(std::string_view table,
                             std::string_view entity_column,
                             std::string_view stream_column,
                             int64_t max_value,
                             int64_t limit) const {
  return db_pool_->run_with_connection(
      [&](LoggingDatabaseConnection& conn) {
        return db_pool_->get_cache_dict(
            conn, table, entity_column, stream_column, max_value, limit);
      });
}

std::pair<std::map<SqlValue, int64_t>, int64_t>
SQLBaseStore::get_cache_dict_raw(LoggingDatabaseConnection& db_conn,
                                 std::string_view table,
                                 std::string_view entity_column,
                                 std::string_view stream_column,
                                 int64_t max_value,
                                 int64_t limit) const {
  return db_pool_->get_cache_dict_raw(
      db_conn, table, entity_column, stream_column, max_value, limit);
}

void SQLBaseStore::invalidate_state_caches(
    const std::string& room_id,
    const std::vector<std::string>& members_changed) {
  // Собираем уникальные домены изменившихся участников (перевод _base.py:106-108).
  std::unordered_set<std::string> hosts;
  hosts.reserve(members_changed.size());
  for (const auto& user_id : members_changed) {
    try {
      hosts.insert(pcp::types::get_domain_from_id(user_id));
    } catch (const std::exception&) {
      // Игнорируем некорректные user_id без двоеточия.
    }
  }

  for (const auto& host : hosts) {
    const CacheKey room_host_key = {SqlValue(room_id), SqlValue(host)};
    attempt_to_invalidate_cache("is_host_joined", room_host_key);
    attempt_to_invalidate_cache("is_host_invited", room_host_key);
  }

  const CacheKey room_key = {SqlValue(room_id)};
  if (!members_changed.empty()) {
    attempt_to_invalidate_cache("get_users_in_room", room_key);
    attempt_to_invalidate_cache("get_current_hosts_in_room", room_key);
    attempt_to_invalidate_cache("get_users_in_room_with_profiles", room_key);
    attempt_to_invalidate_cache("get_number_joined_users_in_room", room_key);
    attempt_to_invalidate_cache("get_member_counts", room_key);
    attempt_to_invalidate_cache("get_local_users_in_room", room_key);
    attempt_to_invalidate_cache("does_pair_of_users_share_a_room", std::nullopt);
  }

  for (const auto& user_id : members_changed) {
    const CacheKey room_user_key = {SqlValue(room_id), SqlValue(user_id)};
    const CacheKey user_key = {SqlValue(user_id)};
    attempt_to_invalidate_cache("get_user_in_room_with_profile", room_user_key);
    attempt_to_invalidate_cache("get_rooms_for_user", user_key);
    attempt_to_invalidate_cache(
        "_get_rooms_for_local_user_where_membership_is_inner", user_key);
    attempt_to_invalidate_cache(
        "get_sliding_sync_rooms_for_user_from_membership_snapshots", user_key);
  }

  // Инвалидируем прочие кэши состояния комнаты (_base.py:137-145).
  attempt_to_invalidate_cache("get_room_summary", room_key);
  attempt_to_invalidate_cache("get_partial_current_state_ids", room_key);
  attempt_to_invalidate_cache("_get_current_state_event_id", room_key);
  attempt_to_invalidate_cache("get_room_type", room_key);
  attempt_to_invalidate_cache("get_room_encryption", room_key);
  attempt_to_invalidate_cache(
      "get_sliding_sync_rooms_for_user_from_membership_snapshots", std::nullopt);
}

void SQLBaseStore::invalidate_state_caches_all(const std::string& room_id) {
  // Точный перевод _invalidate_state_caches_all (_base.py:147-178).
  const CacheKey room_key = {SqlValue(room_id)};
  attempt_to_invalidate_cache("get_partial_current_state_ids", room_key);
  attempt_to_invalidate_cache("_get_current_state_event_id", room_key);
  attempt_to_invalidate_cache("get_users_in_room", room_key);
  attempt_to_invalidate_cache("is_host_invited", std::nullopt);
  attempt_to_invalidate_cache("is_host_joined", std::nullopt);
  attempt_to_invalidate_cache("get_current_hosts_in_room", room_key);
  attempt_to_invalidate_cache("get_users_in_room_with_profiles", room_key);
  attempt_to_invalidate_cache("get_number_joined_users_in_room", room_key);
  attempt_to_invalidate_cache("get_member_counts", room_key);
  attempt_to_invalidate_cache("get_local_users_in_room", room_key);
  attempt_to_invalidate_cache("does_pair_of_users_share_a_room", std::nullopt);
  attempt_to_invalidate_cache("get_user_in_room_with_profile", std::nullopt);
  attempt_to_invalidate_cache("get_rooms_for_user", std::nullopt);
  attempt_to_invalidate_cache(
      "_get_rooms_for_local_user_where_membership_is_inner", std::nullopt);
  attempt_to_invalidate_cache("get_room_summary", room_key);
  attempt_to_invalidate_cache("get_room_type", room_key);
  attempt_to_invalidate_cache("get_room_encryption", room_key);
  attempt_to_invalidate_cache(
      "get_sliding_sync_rooms_for_user_from_membership_snapshots", std::nullopt);
}

}  // namespace pcp::storage
