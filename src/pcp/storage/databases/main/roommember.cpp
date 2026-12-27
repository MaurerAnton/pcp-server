#include "pcp/storage/databases/main/roommember.hpp"

#include "pcp/logging/opentracing.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/util/iterutils.hpp"
#include "pcp/util/runtime_helpers.hpp"

#include <algorithm>
#include <cstdint>
#include <stdexcept>
#include <utility>

namespace pcp::storage::main {

namespace {

// Формирует канонический строковый ключ для отсортированного множества членств
// (аналог frozenset(membership_list) в качестве второго уровня TreeCache).
std::string make_membership_set_key(const std::set<std::string>& memberships) {
  std::string key;
  for (const auto& m : memberships) {
    if (!key.empty()) {
      key.push_back('\x1f');
    }
    key += m;
  }
  return key;
}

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

std::optional<int64_t> json_get_opt_int(const pcp::Json& obj,
                                        std::string_view key) {
  if (!obj.is_object()) {
    return std::nullopt;
  }
  const auto it = obj.find(std::string(key));
  if (it != obj.end() && it->is_number_integer()) {
    return it->get<int64_t>();
  }
  return std::nullopt;
}

// Проверяет попадание события (instance_name, stream_ordering) в полуинтервал
// (lower_token, upper_token] для live-токенов (перевод _filter_results_by_stream).
bool filter_results_by_stream(
    const pcp::types::RoomStreamToken* lower_token,
    const pcp::types::RoomStreamToken* upper_token,
    const std::optional<std::string>& instance_name,
    int64_t stream_ordering) {
  const std::string_view resolved_instance =
      (instance_name.has_value() && !instance_name->empty())
          ? std::string_view(*instance_name)
          : std::string_view("master");

  if (lower_token != nullptr) {
    if (lower_token->topological.has_value()) {
      throw std::logic_error(
          "filter_results_by_stream requires live lower_token without topological");
    }
    if (stream_ordering <=
        lower_token->get_stream_pos_for_instance(resolved_instance)) {
      return false;
    }
  }

  if (upper_token != nullptr) {
    if (upper_token->topological.has_value()) {
      throw std::logic_error(
          "filter_results_by_stream requires live upper_token without topological");
    }
    if (upper_token->get_stream_pos_for_instance(resolved_instance) <
        stream_ordering) {
      return false;
    }
  }

  return true;
}

}  // namespace

// ============================================================================
// Глобальная метрика и свободные функции
// ============================================================================

pcp::metrics::LaterGauge& federation_known_servers_gauge() {
  static pcp::metrics::LaterGauge gauge(
      "synapse_federation_known_servers",
      "",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

std::vector<std::string> extract_heroes_from_room_summary(
    const std::map<std::string, MemberSummary>& details,
    std::string_view me) {
  auto collect_excluding_me = [&](std::string_view membership) {
    std::vector<std::string> out;
    const auto it = details.find(std::string(membership));
    if (it == details.end()) {
      return out;
    }
    out.reserve(it->second.members.size());
    for (const auto& [user_id, event_id] : it->second.members) {
      (void)event_id;
      if (user_id != me) {
        out.push_back(user_id);
      }
    }
    return out;
  };

  auto joined_user_ids = collect_excluding_me(pcp::api::Membership::JOIN);
  auto invited_user_ids = collect_excluding_me(pcp::api::Membership::INVITE);

  if (!joined_user_ids.empty() || !invited_user_ids.empty()) {
    std::vector<std::string> result;
    result.reserve(std::min<std::size_t>(
        5, joined_user_ids.size() + invited_user_ids.size()));
    for (auto& uid : joined_user_ids) {
      if (result.size() >= 5) {
        break;
      }
      result.push_back(std::move(uid));
    }
    for (auto& uid : invited_user_ids) {
      if (result.size() >= 5) {
        break;
      }
      result.push_back(std::move(uid));
    }
    return result;
  }

  auto left_user_ids = collect_excluding_me(pcp::api::Membership::LEAVE);
  auto banned_user_ids = collect_excluding_me(pcp::api::Membership::BAN);

  std::vector<std::string> result;
  result.reserve(std::min<std::size_t>(
      5, left_user_ids.size() + banned_user_ids.size()));
  for (auto& uid : left_user_ids) {
    if (result.size() >= 5) {
      break;
    }
    result.push_back(std::move(uid));
  }
  for (auto& uid : banned_user_ids) {
    if (result.size() >= 5) {
      break;
    }
    result.push_back(std::move(uid));
  }
  return result;
}

// ============================================================================
// RoomMemberWorkerStore — конструкторы, деструктор и инициализация кэшей
// ============================================================================

RoomMemberWorkerStore::RoomMemberWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    std::string homeserver_instance_id)
    : SQLBaseStore(std::move(database),
                   clock,
                   config,
                   std::move(cache_invalidation_stream)) {
  init_room_member_worker_store(std::move(homeserver_instance_id));
}

RoomMemberWorkerStore::RoomMemberWorkerStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    std::string homeserver_instance_id)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)) {
  init_room_member_worker_store(std::move(homeserver_instance_id));
}

RoomMemberWorkerStore::RoomMemberWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    std::string homeserver_instance_id)
    : SQLBaseStore(std::move(database),
                   clock,
                   std::move(server_name),
                   std::move(cache_invalidation_stream)) {
  init_room_member_worker_store(std::move(homeserver_instance_id));
}

RoomMemberWorkerStore::~RoomMemberWorkerStore() {
  alive_->store(false, std::memory_order_release);

  if (known_servers_loop_) {
    known_servers_loop_->stop();
  }
  if (known_servers_initial_call_ && known_servers_initial_call_->active()) {
    try {
      known_servers_initial_call_->cancel();
    } catch (...) {
    }
  }
  if (!gauge_instance_id_.empty()) {
    federation_known_servers_gauge().unregister_hooks_for_homeserver_instance_id(
        gauge_instance_id_);
  }
}

void RoomMemberWorkerStore::init_room_member_worker_store(
    std::string homeserver_instance_id) {
  if (config_ptr() != nullptr) {
    server_notices_mxid_ = config_ptr()->servernotices.server_notices_mxid;
  }

  init_room_member_caches();

  if (config_ptr() != nullptr && config_ptr()->worker.run_background_tasks &&
      config_ptr()->metrics.metrics_flags.known_servers) {
    known_servers_count_.store(1, std::memory_order_release);

    const std::shared_ptr<std::atomic<bool>> alive_flag = alive_;
    auto run_count_cb = [this, alive_flag]() {
      if (!alive_flag->load(std::memory_order_acquire)) {
        return;
      }
      pcp::metrics::run_as_background_process(
          "_count_known_servers", server_name_, [this, alive_flag]() {
            if (!alive_flag->load(std::memory_order_acquire)) {
              return;
            }
            (void)this->count_known_servers();
          });
    };

    if (clock_ != nullptr) {
      known_servers_loop_ =
          clock_->looping_call(run_count_cb, std::chrono::minutes(1));
      known_servers_initial_call_ =
          clock_->call_later(std::chrono::seconds(1), run_count_cb);
    }

    gauge_instance_id_ =
        homeserver_instance_id.empty()
            ? (server_name_ + ":" +
               std::to_string(reinterpret_cast<std::uintptr_t>(this)))
            : std::move(homeserver_instance_id);

    const std::string srv_name = server_name_;
    federation_known_servers_gauge().register_hook(
        gauge_instance_id_,
        [this, alive_flag, srv_name]() -> pcp::metrics::LaterGauge::HookResult {
          pcp::metrics::LaterGauge::LabeledValues vals;
          if (alive_flag->load(std::memory_order_acquire)) {
            vals[{srv_name}] = static_cast<double>(
                known_servers_count_.load(std::memory_order_acquire));
          }
          return vals;
        });
  }
}

void RoomMemberWorkerStore::register_or_chain_cache(
    const std::string& cache_name, CacheInvalidator invalidator) {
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

void RoomMemberWorkerStore::init_room_member_caches() {
  // 1. get_users_in_room
  {
    pcp::util::caches::LruCacheOptions<std::string, std::vector<std::string>>
        opts;
    opts.max_size = 100000;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name = "get_users_in_room";
    opts.size_callback = [](const std::vector<std::string>& v) -> std::size_t {
      return std::max<std::size_t>(1, v.size());
    };
    get_users_in_room_cache_ = std::make_unique<
        pcp::util::caches::LruCache<std::string, std::vector<std::string>>>(
        std::move(opts));
  }
  register_or_chain_cache(
      "get_users_in_room",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty() && get_users_in_room_cache_) {
                  if (const auto room_id = sql_as_opt_str(key[0]);
                      room_id.has_value()) {
                    get_users_in_room_cache_->invalidate(*room_id);
                  }
                }
              },
          .invalidate_all =
              [this]() {
                if (get_users_in_room_cache_) {
                  get_users_in_room_cache_->invalidate_all();
                }
              },
      });

  // 2. get_user_in_room_with_profile
  {
    pcp::util::caches::LruCacheOptions<std::pair<std::string, std::string>,
                                       std::optional<ProfileInfo>>
        opts;
    opts.max_size = 10000;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name = "get_user_in_room_with_profile";
    get_user_in_room_with_profile_cache_ = std::make_unique<
        pcp::util::caches::LruCache<std::pair<std::string, std::string>,
                                    std::optional<ProfileInfo>>>(
        std::move(opts));
  }
  register_or_chain_cache(
      "get_user_in_room_with_profile",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!get_user_in_room_with_profile_cache_) {
                  return;
                }
                if (key.size() >= 2) {
                  const auto room_id = sql_as_opt_str(key[0]);
                  const auto user_id = sql_as_opt_str(key[1]);
                  if (room_id.has_value() && user_id.has_value()) {
                    get_user_in_room_with_profile_cache_->invalidate(
                        {*room_id, *user_id});
                    return;
                  }
                }
                get_user_in_room_with_profile_cache_->invalidate_all();
              },
          .invalidate_all =
              [this]() {
                if (get_user_in_room_with_profile_cache_) {
                  get_user_in_room_with_profile_cache_->invalidate_all();
                }
              },
      });

  // 3. get_users_in_room_with_profiles
  {
    pcp::util::caches::LruCacheOptions<std::string,
                                       std::map<std::string, ProfileInfo>>
        opts;
    opts.max_size = 100000;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name = "get_users_in_room_with_profiles";
    opts.size_callback =
        [](const std::map<std::string, ProfileInfo>& m) -> std::size_t {
      return std::max<std::size_t>(1, m.size());
    };
    get_users_in_room_with_profiles_cache_ = std::make_unique<
        pcp::util::caches::LruCache<std::string,
                                    std::map<std::string, ProfileInfo>>>(
        std::move(opts));
  }
  register_or_chain_cache(
      "get_users_in_room_with_profiles",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty() && get_users_in_room_with_profiles_cache_) {
                  if (const auto room_id = sql_as_opt_str(key[0]);
                      room_id.has_value()) {
                    get_users_in_room_with_profiles_cache_->invalidate(*room_id);
                  }
                }
              },
          .invalidate_all =
              [this]() {
                if (get_users_in_room_with_profiles_cache_) {
                  get_users_in_room_with_profiles_cache_->invalidate_all();
                }
              },
      });

  // 4. get_room_summary
  {
    pcp::util::caches::LruCacheOptions<std::string,
                                       std::map<std::string, MemberSummary>>
        opts;
    opts.max_size = 100000;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name = "get_room_summary";
    get_room_summary_cache_ = std::make_unique<
        pcp::util::caches::LruCache<std::string,
                                    std::map<std::string, MemberSummary>>>(
        std::move(opts));
  }
  register_or_chain_cache(
      "get_room_summary",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty() && get_room_summary_cache_) {
                  if (const auto room_id = sql_as_opt_str(key[0]);
                      room_id.has_value()) {
                    get_room_summary_cache_->invalidate(*room_id);
                  }
                }
              },
          .invalidate_all =
              [this]() {
                if (get_room_summary_cache_) {
                  get_room_summary_cache_->invalidate_all();
                }
              },
      });

  // 5. get_member_counts
  {
    pcp::util::caches::LruCacheOptions<std::string, std::map<std::string, int64_t>>
        opts;
    opts.max_size = 5000;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name = "get_member_counts";
    get_member_counts_cache_ = std::make_unique<
        pcp::util::caches::LruCache<std::string, std::map<std::string, int64_t>>>(
        std::move(opts));
  }
  register_or_chain_cache(
      "get_member_counts",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty() && get_member_counts_cache_) {
                  if (const auto room_id = sql_as_opt_str(key[0]);
                      room_id.has_value()) {
                    get_member_counts_cache_->invalidate(*room_id);
                  }
                }
              },
          .invalidate_all =
              [this]() {
                if (get_member_counts_cache_) {
                  get_member_counts_cache_->invalidate_all();
                }
              },
      });

  // 6. get_number_joined_users_in_room
  {
    pcp::util::caches::LruCacheOptions<std::string, int64_t> opts;
    opts.max_size = 5000;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name = "get_number_joined_users_in_room";
    get_number_joined_users_in_room_cache_ =
        std::make_unique<pcp::util::caches::LruCache<std::string, int64_t>>(
            std::move(opts));
  }
  register_or_chain_cache(
      "get_number_joined_users_in_room",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty() && get_number_joined_users_in_room_cache_) {
                  if (const auto room_id = sql_as_opt_str(key[0]);
                      room_id.has_value()) {
                    get_number_joined_users_in_room_cache_->invalidate(*room_id);
                  }
                }
              },
          .invalidate_all =
              [this]() {
                if (get_number_joined_users_in_room_cache_) {
                  get_number_joined_users_in_room_cache_->invalidate_all();
                }
              },
      });

  // 7. get_invited_rooms_for_local_user
  {
    pcp::util::caches::LruCacheOptions<std::string, std::vector<RoomsForUser>>
        opts;
    opts.max_size = 5000;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name = "get_invited_rooms_for_local_user";
    get_invited_rooms_for_local_user_cache_ = std::make_unique<
        pcp::util::caches::LruCache<std::string, std::vector<RoomsForUser>>>(
        std::move(opts));
  }
  register_or_chain_cache(
      "get_invited_rooms_for_local_user",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty() && get_invited_rooms_for_local_user_cache_) {
                  if (const auto user_id = sql_as_opt_str(key[0]);
                      user_id.has_value()) {
                    get_invited_rooms_for_local_user_cache_->invalidate(
                        *user_id);
                  }
                }
              },
          .invalidate_all =
              [this]() {
                if (get_invited_rooms_for_local_user_cache_) {
                  get_invited_rooms_for_local_user_cache_->invalidate_all();
                }
              },
      });

  // 8. _get_rooms_for_local_user_where_membership_is_inner (TreeLruCache)
  {
    pcp::util::caches::LruCacheOptions<std::vector<std::string>,
                                       std::vector<RoomsForUser>>
        opts;
    opts.max_size = 1000;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name = "_get_rooms_for_local_user_where_membership_is_inner";
    rooms_for_local_user_where_membership_is_cache_ = std::make_unique<
        pcp::util::caches::TreeLruCache<std::vector<RoomsForUser>, std::string>>(
        std::move(opts));
  }
  register_or_chain_cache(
      "_get_rooms_for_local_user_where_membership_is_inner",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (key.empty() ||
                    !rooms_for_local_user_where_membership_is_cache_) {
                  return;
                }
                const auto user_id = sql_as_opt_str(key[0]);
                if (!user_id.has_value()) {
                  return;
                }
                rooms_for_local_user_where_membership_is_cache_->invalidate(
                    {*user_id});
                if (get_invited_rooms_for_local_user_cache_) {
                  get_invited_rooms_for_local_user_cache_->invalidate(*user_id);
                }
              },
          .invalidate_all =
              [this]() {
                if (rooms_for_local_user_where_membership_is_cache_) {
                  rooms_for_local_user_where_membership_is_cache_
                      ->invalidate_all();
                }
                if (get_invited_rooms_for_local_user_cache_) {
                  get_invited_rooms_for_local_user_cache_->invalidate_all();
                }
              },
      });

  // 9. get_local_users_in_room
  {
    pcp::util::caches::LruCacheOptions<std::string, std::vector<std::string>>
        opts;
    opts.max_size = 5000;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name = "get_local_users_in_room";
    opts.size_callback = [](const std::vector<std::string>& v) -> std::size_t {
      return std::max<std::size_t>(1, v.size());
    };
    get_local_users_in_room_cache_ = std::make_unique<
        pcp::util::caches::LruCache<std::string, std::vector<std::string>>>(
        std::move(opts));
  }
  register_or_chain_cache(
      "get_local_users_in_room",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty() && get_local_users_in_room_cache_) {
                  if (const auto room_id = sql_as_opt_str(key[0]);
                      room_id.has_value()) {
                    get_local_users_in_room_cache_->invalidate(*room_id);
                  }
                }
              },
          .invalidate_all =
              [this]() {
                if (get_local_users_in_room_cache_) {
                  get_local_users_in_room_cache_->invalidate_all();
                }
              },
      });

  // 10. get_mutual_rooms_between_users
  {
    pcp::util::caches::LruCacheOptions<std::vector<std::string>,
                                       std::set<std::string>>
        opts;
    opts.max_size = 5000;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name = "get_mutual_rooms_between_users";
    opts.size_callback = [](const std::set<std::string>& s) -> std::size_t {
      return std::max<std::size_t>(1, s.size());
    };
    get_mutual_rooms_between_users_cache_ = std::make_unique<
        pcp::util::caches::LruCache<std::vector<std::string>,
                                    std::set<std::string>>>(std::move(opts));
  }
  register_or_chain_cache(
      "get_mutual_rooms_between_users",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey&) {
                if (get_mutual_rooms_between_users_cache_) {
                  get_mutual_rooms_between_users_cache_->invalidate_all();
                }
              },
          .invalidate_all =
              [this]() {
                if (get_mutual_rooms_between_users_cache_) {
                  get_mutual_rooms_between_users_cache_->invalidate_all();
                }
              },
      });

  // 11. get_rooms_for_user
  {
    pcp::util::caches::LruCacheOptions<std::string, std::set<std::string>> opts;
    opts.max_size = 500000;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name = "get_rooms_for_user";
    opts.size_callback = [](const std::set<std::string>& s) -> std::size_t {
      return std::max<std::size_t>(1, s.size());
    };
    get_rooms_for_user_cache_ = std::make_unique<
        pcp::util::caches::LruCache<std::string, std::set<std::string>>>(
        std::move(opts));
  }
  register_or_chain_cache(
      "get_rooms_for_user",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty() && get_rooms_for_user_cache_) {
                  if (const auto user_id = sql_as_opt_str(key[0]);
                      user_id.has_value()) {
                    get_rooms_for_user_cache_->invalidate(*user_id);
                  }
                }
              },
          .invalidate_all =
              [this]() {
                if (get_rooms_for_user_cache_) {
                  get_rooms_for_user_cache_->invalidate_all();
                }
              },
      });

  // 12. does_pair_of_users_share_a_room
  {
    pcp::util::caches::LruCacheOptions<
        std::tuple<std::string, std::string, std::optional<std::string>>,
        bool>
        opts;
    opts.max_size = 10000;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name = "does_pair_of_users_share_a_room";
    does_pair_of_users_share_a_room_cache_ = std::make_unique<
        pcp::util::caches::LruCache<
            std::tuple<std::string, std::string, std::optional<std::string>>,
            bool>>(std::move(opts));
  }
  register_or_chain_cache(
      "does_pair_of_users_share_a_room",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey&) {
                if (does_pair_of_users_share_a_room_cache_) {
                  does_pair_of_users_share_a_room_cache_->invalidate_all();
                }
              },
          .invalidate_all =
              [this]() {
                if (does_pair_of_users_share_a_room_cache_) {
                  does_pair_of_users_share_a_room_cache_->invalidate_all();
                }
              },
      });

  // 13. does_pair_of_users_share_a_room_joined_or_invited
  {
    pcp::util::caches::LruCacheOptions<std::pair<std::string, std::string>, bool>
        opts;
    opts.max_size = 10000;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name = "does_pair_of_users_share_a_room_joined_or_invited";
    does_pair_of_users_share_a_room_joined_or_invited_cache_ = std::make_unique<
        pcp::util::caches::LruCache<std::pair<std::string, std::string>, bool>>(
        std::move(opts));
  }
  register_or_chain_cache(
      "does_pair_of_users_share_a_room_joined_or_invited",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!does_pair_of_users_share_a_room_joined_or_invited_cache_) {
                  return;
                }
                if (key.size() >= 2) {
                  const auto u1 = sql_as_opt_str(key[0]);
                  const auto u2 = sql_as_opt_str(key[1]);
                  if (u1.has_value() && u2.has_value()) {
                    does_pair_of_users_share_a_room_joined_or_invited_cache_
                        ->invalidate({*u1, *u2});
                    return;
                  }
                }
                does_pair_of_users_share_a_room_joined_or_invited_cache_
                    ->invalidate_all();
              },
          .invalidate_all =
              [this]() {
                if (does_pair_of_users_share_a_room_joined_or_invited_cache_) {
                  does_pair_of_users_share_a_room_joined_or_invited_cache_
                      ->invalidate_all();
                }
              },
      });

  // 14. _get_joined_profile_from_event_id
  {
    pcp::util::caches::LruCacheOptions<std::string, std::optional<std::string>>
        opts;
    opts.max_size = 10000;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name = "_get_joined_profile_from_event_id";
    get_joined_profile_from_event_id_cache_ = std::make_unique<
        pcp::util::caches::LruCache<std::string, std::optional<std::string>>>(
        std::move(opts));
  }
  register_or_chain_cache(
      "_get_joined_profile_from_event_id",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty() && get_joined_profile_from_event_id_cache_) {
                  if (const auto ev_id = sql_as_opt_str(key[0]);
                      ev_id.has_value()) {
                    get_joined_profile_from_event_id_cache_->invalidate(*ev_id);
                  }
                }
              },
          .invalidate_all =
              [this]() {
                if (get_joined_profile_from_event_id_cache_) {
                  get_joined_profile_from_event_id_cache_->invalidate_all();
                }
              },
      });

  // 15. is_host_joined
  {
    pcp::util::caches::LruCacheOptions<std::pair<std::string, std::string>, bool>
        opts;
    opts.max_size = 10000;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name = "is_host_joined";
    is_host_joined_cache_ = std::make_unique<
        pcp::util::caches::LruCache<std::pair<std::string, std::string>, bool>>(
        std::move(opts));
  }
  register_or_chain_cache(
      "is_host_joined",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!is_host_joined_cache_) {
                  return;
                }
                if (key.size() >= 2) {
                  const auto room_id = sql_as_opt_str(key[0]);
                  const auto host = sql_as_opt_str(key[1]);
                  if (room_id.has_value() && host.has_value()) {
                    is_host_joined_cache_->invalidate({*room_id, *host});
                    return;
                  }
                }
                is_host_joined_cache_->invalidate_all();
              },
          .invalidate_all =
              [this]() {
                if (is_host_joined_cache_) {
                  is_host_joined_cache_->invalidate_all();
                }
              },
      });

  // 16. is_host_invited
  {
    pcp::util::caches::LruCacheOptions<std::pair<std::string, std::string>, bool>
        opts;
    opts.max_size = 10000;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name = "is_host_invited";
    is_host_invited_cache_ = std::make_unique<
        pcp::util::caches::LruCache<std::pair<std::string, std::string>, bool>>(
        std::move(opts));
  }
  register_or_chain_cache(
      "is_host_invited",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!is_host_invited_cache_) {
                  return;
                }
                if (key.size() >= 2) {
                  const auto room_id = sql_as_opt_str(key[0]);
                  const auto host = sql_as_opt_str(key[1]);
                  if (room_id.has_value() && host.has_value()) {
                    is_host_invited_cache_->invalidate({*room_id, *host});
                    return;
                  }
                }
                is_host_invited_cache_->invalidate_all();
              },
          .invalidate_all =
              [this]() {
                if (is_host_invited_cache_) {
                  is_host_invited_cache_->invalidate_all();
                }
              },
      });

  // 17. get_current_hosts_in_room
  {
    pcp::util::caches::LruCacheOptions<std::string, std::set<std::string>> opts;
    opts.max_size = 10000;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name = "get_current_hosts_in_room";
    opts.size_callback = [](const std::set<std::string>& s) -> std::size_t {
      return std::max<std::size_t>(1, s.size());
    };
    get_current_hosts_in_room_cache_ = std::make_unique<
        pcp::util::caches::LruCache<std::string, std::set<std::string>>>(
        std::move(opts));
  }
  register_or_chain_cache(
      "get_current_hosts_in_room",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty()) {
                  if (const auto room_id = sql_as_opt_str(key[0]);
                      room_id.has_value()) {
                    if (get_current_hosts_in_room_cache_) {
                      get_current_hosts_in_room_cache_->invalidate(*room_id);
                    }
                    if (get_current_hosts_in_room_ordered_cache_) {
                      get_current_hosts_in_room_ordered_cache_->invalidate(
                          *room_id);
                    }
                  }
                }
              },
          .invalidate_all =
              [this]() {
                if (get_current_hosts_in_room_cache_) {
                  get_current_hosts_in_room_cache_->invalidate_all();
                }
                if (get_current_hosts_in_room_ordered_cache_) {
                  get_current_hosts_in_room_ordered_cache_->invalidate_all();
                }
              },
      });

  // 18. get_current_hosts_in_room_ordered
  {
    pcp::util::caches::LruCacheOptions<std::string, std::vector<std::string>>
        opts;
    opts.max_size = 10000;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name = "get_current_hosts_in_room_ordered";
    opts.size_callback = [](const std::vector<std::string>& v) -> std::size_t {
      return std::max<std::size_t>(1, v.size());
    };
    get_current_hosts_in_room_ordered_cache_ = std::make_unique<
        pcp::util::caches::LruCache<std::string, std::vector<std::string>>>(
        std::move(opts));
  }
  register_or_chain_cache(
      "get_current_hosts_in_room_ordered",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty() && get_current_hosts_in_room_ordered_cache_) {
                  if (const auto room_id = sql_as_opt_str(key[0]);
                      room_id.has_value()) {
                    get_current_hosts_in_room_ordered_cache_->invalidate(
                        *room_id);
                  }
                }
              },
          .invalidate_all =
              [this]() {
                if (get_current_hosts_in_room_ordered_cache_) {
                  get_current_hosts_in_room_ordered_cache_->invalidate_all();
                }
              },
      });

  // 19. _get_joined_hosts_cache и _get_joined_hosts (по state_group)
  {
    pcp::util::caches::LruCacheOptions<std::string,
                                       std::shared_ptr<JoinedHostsCache>>
        opts;
    opts.max_size = 10000;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name = "_get_joined_hosts_cache";
    joined_hosts_cache_ = std::make_unique<
        pcp::util::caches::LruCache<std::string,
                                    std::shared_ptr<JoinedHostsCache>>>(
        std::move(opts));
  }
  register_or_chain_cache(
      "_get_joined_hosts_cache",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty() && joined_hosts_cache_) {
                  if (const auto room_id = sql_as_opt_str(key[0]);
                      room_id.has_value()) {
                    joined_hosts_cache_->invalidate(*room_id);
                  }
                }
              },
          .invalidate_all =
              [this]() {
                if (joined_hosts_cache_) {
                  joined_hosts_cache_->invalidate_all();
                }
              },
      });

  {
    pcp::util::caches::LruCacheOptions<std::pair<std::string, int64_t>,
                                       std::set<std::string>>
        opts;
    opts.max_size = 10000;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name = "_get_joined_hosts";
    opts.size_callback = [](const std::set<std::string>& s) -> std::size_t {
      return std::max<std::size_t>(1, s.size());
    };
    joined_hosts_by_state_group_cache_ = std::make_unique<
        pcp::util::caches::LruCache<std::pair<std::string, int64_t>,
                                    std::set<std::string>>>(std::move(opts));
  }
  register_or_chain_cache(
      "_get_joined_hosts",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!joined_hosts_by_state_group_cache_) {
                  return;
                }
                if (key.size() >= 2) {
                  const auto room_id = sql_as_opt_str(key[0]);
                  const auto sg = sql_as_opt_int(key[1]);
                  if (room_id.has_value() && sg.has_value()) {
                    joined_hosts_by_state_group_cache_->invalidate(
                        {*room_id, *sg});
                    return;
                  }
                }
                joined_hosts_by_state_group_cache_->invalidate_all();
              },
          .invalidate_all =
              [this]() {
                if (joined_hosts_by_state_group_cache_) {
                  joined_hosts_by_state_group_cache_->invalidate_all();
                }
              },
      });

  // 20. did_forget
  {
    pcp::util::caches::LruCacheOptions<std::pair<std::string, std::string>, bool>
        opts;
    opts.max_size = 5000;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name = "did_forget";
    did_forget_cache_ = std::make_unique<
        pcp::util::caches::LruCache<std::pair<std::string, std::string>, bool>>(
        std::move(opts));
  }
  register_or_chain_cache(
      "did_forget",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!did_forget_cache_) {
                  return;
                }
                if (key.size() >= 2) {
                  const auto user_id = sql_as_opt_str(key[0]);
                  const auto room_id = sql_as_opt_str(key[1]);
                  if (user_id.has_value() && room_id.has_value()) {
                    did_forget_cache_->invalidate({*user_id, *room_id});
                    return;
                  }
                }
                did_forget_cache_->invalidate_all();
              },
          .invalidate_all =
              [this]() {
                if (did_forget_cache_) {
                  did_forget_cache_->invalidate_all();
                }
              },
      });

  // 21. get_forgotten_rooms_for_user
  {
    pcp::util::caches::LruCacheOptions<std::string, std::set<std::string>> opts;
    opts.max_size = 5000;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name = "get_forgotten_rooms_for_user";
    get_forgotten_rooms_for_user_cache_ = std::make_unique<
        pcp::util::caches::LruCache<std::string, std::set<std::string>>>(
        std::move(opts));
  }
  register_or_chain_cache(
      "get_forgotten_rooms_for_user",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty() && get_forgotten_rooms_for_user_cache_) {
                  if (const auto user_id = sql_as_opt_str(key[0]);
                      user_id.has_value()) {
                    get_forgotten_rooms_for_user_cache_->invalidate(*user_id);
                  }
                }
              },
          .invalidate_all =
              [this]() {
                if (get_forgotten_rooms_for_user_cache_) {
                  get_forgotten_rooms_for_user_cache_->invalidate_all();
                }
              },
      });

  // 22. _get_membership_from_event_id
  {
    pcp::util::caches::LruCacheOptions<std::string,
                                       std::optional<EventIdMembership>>
        opts;
    opts.max_size = 5000;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name = "_get_membership_from_event_id";
    get_membership_from_event_id_cache_ = std::make_unique<
        pcp::util::caches::LruCache<std::string,
                                    std::optional<EventIdMembership>>>(
        std::move(opts));
  }
  register_or_chain_cache(
      "_get_membership_from_event_id",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty() && get_membership_from_event_id_cache_) {
                  if (const auto ev_id = sql_as_opt_str(key[0]);
                      ev_id.has_value()) {
                    get_membership_from_event_id_cache_->invalidate(*ev_id);
                  }
                }
              },
          .invalidate_all =
              [this]() {
                if (get_membership_from_event_id_cache_) {
                  get_membership_from_event_id_cache_->invalidate_all();
                }
              },
      });

  // 23. get_sliding_sync_rooms_for_user_from_membership_snapshots
  {
    pcp::util::caches::LruCacheOptions<
        std::string,
        std::map<std::string, RoomsForUserSlidingSync>>
        opts;
    opts.max_size = 10000;
    opts.clock = clock_;
    opts.server_name = server_name_;
    opts.cache_name =
        "get_sliding_sync_rooms_for_user_from_membership_snapshots";
    opts.size_callback =
        [](const std::map<std::string, RoomsForUserSlidingSync>& m)
        -> std::size_t { return std::max<std::size_t>(1, m.size()); };
    sliding_sync_rooms_cache_ = std::make_unique<
        pcp::util::caches::LruCache<
            std::string,
            std::map<std::string, RoomsForUserSlidingSync>>>(std::move(opts));
  }
  register_or_chain_cache(
      "get_sliding_sync_rooms_for_user_from_membership_snapshots",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty() && sliding_sync_rooms_cache_) {
                  if (const auto user_id = sql_as_opt_str(key[0]);
                      user_id.has_value()) {
                    sliding_sync_rooms_cache_->invalidate(*user_id);
                  }
                }
              },
          .invalidate_all =
              [this]() {
                if (sliding_sync_rooms_cache_) {
                  sliding_sync_rooms_cache_->invalidate_all();
                }
              },
      });
}

void RoomMemberWorkerStore::set_local_event_cache_lookup(
    LocalEventCacheLookup lookup) {
  std::lock_guard<std::mutex> lock(local_event_cache_mutex_);
  local_event_cache_lookup_ = std::move(lookup);
}

bool RoomMemberWorkerStore::is_mine_id(
    std::string_view user_id) const noexcept {
  if (user_id.empty() || user_id[0] != '@' || server_name_.empty()) {
    return false;
  }
  const std::size_t colon = user_id.find(':');
  if (colon == std::string_view::npos) {
    return false;
  }
  return user_id.substr(colon + 1) == server_name_;
}

void RoomMemberWorkerStore::invalidate_cache_and_stream(
    LoggingTransaction& txn,
    const std::string& cache_name,
    const std::optional<CacheKey>& keys) {
  txn.call_after([this, cache_name, keys]() {
    attempt_to_invalidate_cache(cache_name, keys);
    stream_cache_invalidation(cache_name, keys);
  });
}

// ============================================================================
// Подсчёт известных серверов федерации (_count_known_servers)
// ============================================================================

int64_t RoomMemberWorkerStore::count_known_servers() {
  const int64_t count = db_pool_->run_interaction(
      "get_known_servers", [&](LoggingTransaction& txn) -> int64_t {
        if (database_engine_->is_sqlite()) {
          txn.execute(
              "SELECT COUNT(DISTINCT substr(out.user_id, pos+1)) "
              "FROM ("
              "  SELECT rm.user_id AS user_id, instr(rm.user_id, ':') AS pos "
              "  FROM room_memberships AS rm "
              "  INNER JOIN current_state_events AS c ON rm.event_id = c.event_id "
              "  WHERE c.type = ?"
              ") AS out",
              SqlParams{SqlValue(std::string(pcp::api::EventTypes::Member))});
        } else {
          txn.execute(
              "SELECT COUNT(DISTINCT split_part(state_key, ':', 2)) "
              "FROM current_state_events "
              "WHERE type = ? AND membership = ?",
              SqlParams{SqlValue(std::string(pcp::api::EventTypes::Member)),
                        SqlValue(std::string(pcp::api::Membership::JOIN))});
        }
        const auto row = txn.fetchone();
        if (!row.has_value() || row->empty()) {
          return 0;
        }
        return sql_as_int((*row)[0], 0);
      });

  // Всегда учитываем как минимум собственный сервер (даже на пустой БД).
  const int64_t clamped = std::max<int64_t>(count, 1);
  known_servers_count_.store(clamped, std::memory_order_release);
  return clamped;
}

// ============================================================================
// Участники комнаты и профили
// ============================================================================

std::vector<std::string> RoomMemberWorkerStore::get_users_in_room(
    const std::string& room_id) {
  if (get_users_in_room_cache_) {
    if (auto cached = get_users_in_room_cache_->get(room_id);
        cached.has_value()) {
      return *cached;
    }
  }

  const auto vals = db_pool_->simple_select_onecol(
      "current_state_events",
      SqlKeyValues{
          {"type", SqlValue(std::string(pcp::api::EventTypes::Member))},
          {"room_id", SqlValue(room_id)},
          {"membership", SqlValue(std::string(pcp::api::Membership::JOIN))},
      },
      "state_key",
      "get_users_in_room");

  std::vector<std::string> users;
  users.reserve(vals.size());
  for (const auto& v : vals) {
    if (!sql_is_null(v)) {
      users.push_back(sql_as_str(v));
    }
  }

  if (get_users_in_room_cache_) {
    get_users_in_room_cache_->set(room_id, users);
  }
  return users;
}

std::vector<std::string> RoomMemberWorkerStore::get_users_in_room_txn(
    LoggingTransaction& txn, const std::string& room_id) {
  const auto vals = db_pool_->simple_select_onecol_txn(
      txn,
      "current_state_events",
      SqlKeyValues{
          {"type", SqlValue(std::string(pcp::api::EventTypes::Member))},
          {"room_id", SqlValue(room_id)},
          {"membership", SqlValue(std::string(pcp::api::Membership::JOIN))},
      },
      "state_key");

  std::vector<std::string> users;
  users.reserve(vals.size());
  for (const auto& v : vals) {
    if (!sql_is_null(v)) {
      users.push_back(sql_as_str(v));
    }
  }
  return users;
}

std::vector<std::string> RoomMemberWorkerStore::get_invited_users_in_room(
    const std::string& room_id) {
  const auto vals = db_pool_->simple_select_onecol(
      "current_state_events",
      SqlKeyValues{
          {"type", SqlValue(std::string(pcp::api::EventTypes::Member))},
          {"room_id", SqlValue(room_id)},
          {"membership", SqlValue(std::string(pcp::api::Membership::INVITE))},
      },
      "state_key",
      "get_invited_users_in_room");

  std::vector<std::string> users;
  users.reserve(vals.size());
  for (const auto& v : vals) {
    if (!sql_is_null(v)) {
      users.push_back(sql_as_str(v));
    }
  }
  return users;
}

std::map<std::string, ProfileInfo>
RoomMemberWorkerStore::get_subset_users_in_room_with_profiles(
    const std::string& room_id, const std::vector<std::string>& user_ids) {
  std::map<std::string, ProfileInfo> result;
  if (user_ids.empty()) {
    return result;
  }

  std::vector<std::string> missing;
  missing.reserve(user_ids.size());

  for (const auto& user_id : user_ids) {
    if (get_user_in_room_with_profile_cache_) {
      if (auto cached =
              get_user_in_room_with_profile_cache_->get({room_id, user_id});
          cached.has_value()) {
        if (cached->has_value()) {
          result.emplace(user_id, **cached);
        }
        continue;
      }
    }
    missing.push_back(user_id);
  }

  if (!missing.empty()) {
    auto fetched = db_pool_->run_interaction(
        "get_subset_users_in_room_with_profiles",
        [&](LoggingTransaction& txn) -> std::map<std::string, ProfileInfo> {
          auto [clause, clause_args] =
              txn.make_in_list_sql_clause("c.state_key", missing);
          const std::string sql =
              "SELECT state_key, display_name, avatar_url "
              "FROM room_memberships AS m "
              "INNER JOIN current_state_events AS c "
              "  ON m.event_id = c.event_id "
              "  AND m.room_id = c.room_id "
              "  AND m.user_id = c.state_key "
              "WHERE c.type = ? AND c.room_id = ? AND m.membership = ? AND " +
              clause;

          SqlParams args;
          args.reserve(3 + clause_args.size());
          args.emplace_back(std::string(pcp::api::EventTypes::Member));
          args.emplace_back(room_id);
          args.emplace_back(std::string(pcp::api::Membership::JOIN));
          for (auto& a : clause_args) {
            args.push_back(std::move(a));
          }

          txn.execute(sql, args);
          std::map<std::string, ProfileInfo> map;
          for (const auto& r : txn.fetchall()) {
            if (r.size() < 3 || sql_is_null(r[0])) {
              continue;
            }
            ProfileInfo profile;
            profile.display_name = sql_as_opt_str(r[1]);
            profile.avatar_url = sql_as_opt_str(r[2]);
            map.emplace(sql_as_str(r[0]), std::move(profile));
          }
          return map;
        });

    for (const auto& uid : missing) {
      const auto it = fetched.find(uid);
      if (it != fetched.end()) {
        if (get_user_in_room_with_profile_cache_) {
          get_user_in_room_with_profile_cache_->set({room_id, uid}, it->second);
        }
        result.emplace(uid, it->second);
      } else if (get_user_in_room_with_profile_cache_) {
        get_user_in_room_with_profile_cache_->set({room_id, uid}, std::nullopt);
      }
    }
  }

  return result;
}

std::map<std::string, ProfileInfo>
RoomMemberWorkerStore::get_users_in_room_with_profiles(
    const std::string& room_id) {
  if (get_users_in_room_with_profiles_cache_) {
    if (auto cached = get_users_in_room_with_profiles_cache_->get(room_id);
        cached.has_value()) {
      return *cached;
    }
  }

  auto result = db_pool_->run_interaction(
      "get_users_in_room_with_profiles",
      [&](LoggingTransaction& txn) -> std::map<std::string, ProfileInfo> {
        const std::string_view sql =
            "SELECT state_key, display_name, avatar_url "
            "FROM room_memberships AS m "
            "INNER JOIN current_state_events AS c "
            "  ON m.event_id = c.event_id "
            "  AND m.room_id = c.room_id "
            "  AND m.user_id = c.state_key "
            "WHERE c.type = ? AND c.room_id = ? AND m.membership = ?";
        txn.execute(sql,
                    SqlParams{SqlValue(std::string(pcp::api::EventTypes::Member)),
                              SqlValue(room_id),
                              SqlValue(std::string(pcp::api::Membership::JOIN))});

        std::map<std::string, ProfileInfo> map;
        for (const auto& r : txn.fetchall()) {
          if (r.size() < 3 || sql_is_null(r[0])) {
            continue;
          }
          ProfileInfo profile;
          profile.display_name = sql_as_opt_str(r[1]);
          profile.avatar_url = sql_as_opt_str(r[2]);
          map.emplace(sql_as_str(r[0]), std::move(profile));
        }
        return map;
      });

  if (get_users_in_room_with_profiles_cache_) {
    get_users_in_room_with_profiles_cache_->set(room_id, result);
  }
  return result;
}

// ============================================================================
// Сводка и счётчики участников комнаты
// ============================================================================

std::map<std::string, MemberSummary> RoomMemberWorkerStore::get_room_summary(
    const std::string& room_id) {
  if (get_room_summary_cache_) {
    if (auto cached = get_room_summary_cache_->get(room_id);
        cached.has_value()) {
      return *cached;
    }
  }

  auto summary = db_pool_->run_interaction(
      "get_room_summary",
      [&](LoggingTransaction& txn) -> std::map<std::string, MemberSummary> {
        const auto counts = get_member_counts_txn(txn, room_id);

        std::map<std::string, MemberSummary> res;
        for (const auto& [membership, count] : counts) {
          res.emplace(membership, MemberSummary{{}, count});
        }

        // Упорядочивание: join -> invite -> leave -> остальные (ban/knock),
        // затем по event_stream_ordering ASC для стабильного набора heroes.
        const std::string_view sql =
            "SELECT state_key, membership, event_id "
            "FROM current_state_events "
            "WHERE type = ? AND room_id = ? AND membership IS NOT NULL "
            "ORDER BY "
            "  CASE membership WHEN ? THEN 1 WHEN ? THEN 2 WHEN ? THEN 3 ELSE 4 END ASC, "
            "  event_stream_ordering ASC "
            "LIMIT ?";

        txn.execute(
            sql,
            SqlParams{
                SqlValue(std::string(pcp::api::EventTypes::Member)),
                SqlValue(room_id),
                SqlValue(std::string(pcp::api::Membership::JOIN)),
                SqlValue(std::string(pcp::api::Membership::INVITE)),
                SqlValue(std::string(pcp::api::Membership::LEAVE)),
                SqlValue(int64_t{6}),
            });

        for (const auto& row : txn.fetchall()) {
          if (row.size() < 3 || sql_is_null(row[0]) || sql_is_null(row[1]) ||
              sql_is_null(row[2])) {
            continue;
          }
          const std::string user_id = sql_as_str(row[0]);
          const std::string membership = sql_as_str(row[1]);
          const std::string event_id = sql_as_str(row[2]);
          res[membership].members.emplace_back(user_id, event_id);
        }

        return res;
      });

  if (get_room_summary_cache_) {
    get_room_summary_cache_->set(room_id, summary);
  }
  return summary;
}

std::map<std::string, int64_t> RoomMemberWorkerStore::get_member_counts(
    const std::string& room_id) {
  if (get_member_counts_cache_) {
    if (auto cached = get_member_counts_cache_->get(room_id);
        cached.has_value()) {
      return *cached;
    }
  }

  auto counts = db_pool_->run_interaction(
      "get_member_counts", [&](LoggingTransaction& txn) {
        return get_member_counts_txn(txn, room_id);
      });

  if (get_member_counts_cache_) {
    get_member_counts_cache_->set(room_id, counts);
  }
  return counts;
}

std::map<std::string, int64_t> RoomMemberWorkerStore::get_member_counts_txn(
    LoggingTransaction& txn, const std::string& room_id) {
  const std::string_view sql =
      "SELECT count(*), membership FROM current_state_events "
      "WHERE type = ? AND room_id = ? AND membership IS NOT NULL "
      "GROUP BY membership";

  txn.execute(sql,
              SqlParams{SqlValue(std::string(pcp::api::EventTypes::Member)),
                        SqlValue(room_id)});

  std::map<std::string, int64_t> counts;
  for (const auto& row : txn.fetchall()) {
    if (row.size() >= 2 && !sql_is_null(row[1])) {
      counts.emplace(sql_as_str(row[1]), sql_as_int(row[0], 0));
    }
  }
  return counts;
}

int64_t RoomMemberWorkerStore::get_number_joined_users_in_room(
    const std::string& room_id) {
  if (get_number_joined_users_in_room_cache_) {
    if (auto cached = get_number_joined_users_in_room_cache_->get(room_id);
        cached.has_value()) {
      return *cached;
    }
  }

  const auto val = db_pool_->simple_select_one_onecol(
      "current_state_events",
      SqlKeyValues{
          {"room_id", SqlValue(room_id)},
          {"membership", SqlValue(std::string(pcp::api::Membership::JOIN))},
      },
      "COUNT(*)",
      /*allow_none=*/false,
      "get_number_joined_users_in_room");

  const int64_t count = val.has_value() ? sql_as_int(*val, 0) : 0;
  if (get_number_joined_users_in_room_cache_) {
    get_number_joined_users_in_room_cache_->set(room_id, count);
  }
  return count;
}

// ============================================================================
// Комнаты локальных пользователей
// ============================================================================

std::vector<RoomsForUser>
RoomMemberWorkerStore::get_invited_rooms_for_local_user(
    const std::string& user_id) {
  if (get_invited_rooms_for_local_user_cache_) {
    if (auto cached = get_invited_rooms_for_local_user_cache_->get(user_id);
        cached.has_value()) {
      return *cached;
    }
  }

  auto rooms = get_rooms_for_local_user_where_membership_is(
      user_id, {std::string(pcp::api::Membership::INVITE)});

  if (get_invited_rooms_for_local_user_cache_) {
    get_invited_rooms_for_local_user_cache_->set(user_id, rooms);
  }
  return rooms;
}

std::vector<RoomsForUser>
RoomMemberWorkerStore::get_knocked_at_rooms_for_local_user(
    const std::string& user_id) {
  return get_rooms_for_local_user_where_membership_is(
      user_id, {std::string(pcp::api::Membership::KNOCK)});
}

std::optional<RoomsForUser>
RoomMemberWorkerStore::get_invite_for_local_user_in_room(
    const std::string& user_id, const std::string& room_id) {
  const auto invites = get_invited_rooms_for_local_user(user_id);
  for (const auto& invite : invites) {
    if (invite.room_id == room_id) {
      return invite;
    }
  }
  return std::nullopt;
}

std::vector<RoomsForUser>
RoomMemberWorkerStore::get_rooms_for_local_user_where_membership_is(
    const std::string& user_id,
    const std::vector<std::string>& membership_list,
    const std::vector<std::string>& excluded_rooms,
    std::function<void()> on_invalidate) {
  pcp::logging::Scope trace_span;
  if (pcp::logging::is_tracing_enabled()) {
    trace_span = pcp::logging::start_active_span(
        "get_rooms_for_local_user_where_membership_is");
  }

  if (membership_list.empty()) {
    return {};
  }

  std::set<std::string> membership_set(membership_list.begin(),
                                       membership_list.end());

  const auto rooms = get_rooms_for_local_user_where_membership_is_inner(
      user_id, membership_set, std::move(on_invalidate));

  std::set<std::string> rooms_to_exclude;

  // Пользователь не может забыть комнату в статусе join или invite.
  bool check_forgotten = false;
  for (const auto& m : membership_set) {
    if (m != pcp::api::Membership::JOIN && m != pcp::api::Membership::INVITE) {
      check_forgotten = true;
      break;
    }
  }
  if (check_forgotten) {
    rooms_to_exclude = get_forgotten_rooms_for_user(user_id);
  }

  for (const auto& room_id : excluded_rooms) {
    rooms_to_exclude.insert(room_id);
  }

  std::vector<RoomsForUser> filtered;
  filtered.reserve(rooms.size());
  for (const auto& room : rooms) {
    if (!rooms_to_exclude.contains(room.room_id)) {
      filtered.push_back(room);
    }
  }
  return filtered;
}

std::vector<RoomsForUser>
RoomMemberWorkerStore::get_rooms_for_local_user_where_membership_is_inner(
    const std::string& user_id,
    const std::set<std::string>& membership_set,
    std::function<void()> on_invalidate) {
  if (membership_set.empty()) {
    return {};
  }

  const std::vector<std::string> cache_key = {
      user_id, make_membership_set_key(membership_set)};
  pcp::util::caches::InvalidationCallback inv_cb;
  if (on_invalidate) {
    inv_cb = pcp::util::caches::InvalidationCallback(std::move(on_invalidate));
  }

  if (rooms_for_local_user_where_membership_is_cache_) {
    if (auto cached = rooms_for_local_user_where_membership_is_cache_->get(
            cache_key, inv_cb);
        cached.has_value()) {
      return *cached;
    }
  }

  const std::vector<std::string> membership_vec(membership_set.begin(),
                                                membership_set.end());
  auto rooms = db_pool_->run_interaction(
      "get_rooms_for_local_user_where_membership_is",
      [&](LoggingTransaction& txn) {
        return get_rooms_for_local_user_where_membership_is_txn(
            txn, user_id, membership_vec);
      });

  if (rooms_for_local_user_where_membership_is_cache_) {
    rooms_for_local_user_where_membership_is_cache_->set(
        cache_key, rooms, inv_cb);
  }
  return rooms;
}

std::vector<RoomsForUser>
RoomMemberWorkerStore::get_rooms_for_local_user_where_membership_is_txn(
    LoggingTransaction& txn,
    const std::string& user_id,
    const std::vector<std::string>& membership_list) const {
  if (!is_mine_id(user_id)) {
    throw std::runtime_error(
        "Cannot call 'get_rooms_for_local_user_where_membership_is' on "
        "non-local user '" +
        user_id + "'");
  }

  auto [clause, clause_args] =
      txn.make_in_list_sql_clause("c.membership", membership_list);

  const std::string sql =
      "SELECT room_id, e.sender, c.membership, event_id, e.instance_name, "
      "  e.stream_ordering, r.room_version "
      "FROM local_current_membership AS c "
      "INNER JOIN events AS e USING (room_id, event_id) "
      "INNER JOIN rooms AS r USING (room_id) "
      "WHERE user_id = ? AND " +
      clause;

  SqlParams args;
  args.reserve(1 + clause_args.size());
  args.emplace_back(user_id);
  for (auto& a : clause_args) {
    args.push_back(std::move(a));
  }

  txn.execute(sql, args);

  std::vector<RoomsForUser> results;
  for (const auto& row : txn.fetchall()) {
    if (row.size() < 7) {
      continue;
    }
    const auto inst_opt = sql_as_opt_str(row[4]);
    const std::string instance =
        (inst_opt.has_value() && !inst_opt->empty()) ? *inst_opt : "master";
    results.push_back(RoomsForUser{
        .room_id = sql_as_str(row[0]),
        .sender = sql_as_str(row[1]),
        .membership = sql_as_str(row[2]),
        .event_id = sql_as_str(row[3]),
        .event_pos = pcp::types::PersistedEventPosition(
            instance, sql_as_int(row[5], 0)),
        .room_version_id = sql_as_str(row[6]),
    });
  }
  return results;
}

std::vector<std::string> RoomMemberWorkerStore::get_local_users_in_room(
    const std::string& room_id) {
  if (get_local_users_in_room_cache_) {
    if (auto cached = get_local_users_in_room_cache_->get(room_id);
        cached.has_value()) {
      return *cached;
    }
  }

  const auto vals = db_pool_->simple_select_onecol(
      "local_current_membership",
      SqlKeyValues{
          {"room_id", SqlValue(room_id)},
          {"membership", SqlValue(std::string(pcp::api::Membership::JOIN))},
      },
      "user_id",
      "get_local_users_in_room");

  std::vector<std::string> users;
  users.reserve(vals.size());
  for (const auto& v : vals) {
    if (!sql_is_null(v)) {
      users.push_back(sql_as_str(v));
    }
  }

  if (get_local_users_in_room_cache_) {
    get_local_users_in_room_cache_->set(room_id, users);
  }
  return users;
}

std::vector<std::pair<std::string, std::string>>
RoomMemberWorkerStore::get_local_users_related_to_room(
    const std::string& room_id) {
  const auto rows = db_pool_->simple_select_list(
      "local_current_membership",
      SqlKeyValues{{"room_id", SqlValue(room_id)}},
      {"user_id", "membership"},
      "get_local_users_in_room");

  std::vector<std::pair<std::string, std::string>> out;
  out.reserve(rows.size());
  for (const auto& row : rows) {
    if (row.size() >= 2 && !sql_is_null(row[0]) && !sql_is_null(row[1])) {
      out.emplace_back(sql_as_str(row[0]), sql_as_str(row[1]));
    }
  }
  return out;
}

bool RoomMemberWorkerStore::check_local_user_in_room(
    const std::string& user_id, const std::string& room_id) {
  if (!is_mine_id(user_id)) {
    throw std::runtime_error(
        "Cannot call 'check_local_user_in_room' on non-local user " + user_id);
  }

  const auto [membership, member_event_id] =
      get_local_current_membership_for_user_in_room(user_id, room_id);
  (void)member_event_id;
  return membership.has_value() && *membership == pcp::api::Membership::JOIN;
}

bool RoomMemberWorkerStore::is_server_notice_room(const std::string& room_id) {
  if (!server_notices_mxid_.has_value()) {
    return false;
  }
  return check_local_user_in_room(*server_notices_mxid_, room_id);
}

std::pair<std::optional<std::string>, std::optional<std::string>>
RoomMemberWorkerStore::get_local_current_membership_for_user_in_room(
    const std::string& user_id, const std::string& room_id) {
  if (!is_mine_id(user_id)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Provided user_id " + user_id + " is a non-local user",
        pcp::api::Codes::BAD_JSON);
  }

  const auto row = db_pool_->simple_select_one(
      "local_current_membership",
      SqlKeyValues{
          {"room_id", SqlValue(room_id)},
          {"user_id", SqlValue(user_id)},
      },
      {"membership", "event_id"},
      /*allow_none=*/true,
      "get_local_current_membership_for_user_in_room");

  if (!row.has_value() || row->size() < 2) {
    return {std::nullopt, std::nullopt};
  }
  return {sql_as_opt_str((*row)[0]), sql_as_opt_str((*row)[1])};
}

// ============================================================================
// Общие комнаты и пересечения пользователей
// ============================================================================

std::set<std::string>
RoomMemberWorkerStore::get_users_server_still_shares_room_with(
    const std::vector<std::string>& user_ids) {
  if (user_ids.empty()) {
    return {};
  }
  return db_pool_->run_interaction(
      "get_users_server_still_shares_room_with", [&](LoggingTransaction& txn) {
        return get_users_server_still_shares_room_with_txn(txn, user_ids);
      });
}

std::set<std::string>
RoomMemberWorkerStore::get_users_server_still_shares_room_with_txn(
    LoggingTransaction& txn, const std::vector<std::string>& user_ids) {
  if (user_ids.empty()) {
    return {};
  }

  auto [clause, clause_args] =
      txn.make_in_list_sql_clause("state_key", user_ids);
  const std::string sql =
      "SELECT state_key FROM current_state_events "
      "WHERE type = ? AND membership = ? AND " +
      clause + " GROUP BY state_key";

  SqlParams args;
  args.reserve(2 + clause_args.size());
  args.emplace_back(std::string(pcp::api::EventTypes::Member));
  args.emplace_back(std::string(pcp::api::Membership::JOIN));
  for (auto& a : clause_args) {
    args.push_back(std::move(a));
  }

  txn.execute(sql, args);

  std::set<std::string> out;
  for (const auto& row : txn.fetchall()) {
    if (!row.empty() && !sql_is_null(row[0])) {
      out.insert(sql_as_str(row[0]));
    }
  }
  return out;
}

std::set<std::string>
RoomMemberWorkerStore::get_rooms_user_currently_banned_from(
    const std::string& user_id) {
  const auto vals = db_pool_->simple_select_onecol(
      "current_state_events",
      SqlKeyValues{
          {"type", SqlValue(std::string(pcp::api::EventTypes::Member))},
          {"membership", SqlValue(std::string(pcp::api::Membership::BAN))},
          {"state_key", SqlValue(user_id)},
      },
      "room_id",
      "get_rooms_user_currently_banned_from");

  std::set<std::string> out;
  for (const auto& v : vals) {
    if (!sql_is_null(v)) {
      out.insert(sql_as_str(v));
    }
  }
  return out;
}

std::map<std::string, std::string>
RoomMemberWorkerStore::get_memberships_for_user(const std::string& user_id) {
  const auto rows = db_pool_->simple_select_list(
      "current_state_events",
      SqlKeyValues{
          {"type", SqlValue(std::string(pcp::api::EventTypes::Member))},
          {"state_key", SqlValue(user_id)},
      },
      {"room_id", "membership"},
      "get_memberships_for_user");

  std::map<std::string, std::string> out;
  for (const auto& row : rows) {
    if (row.size() >= 2 && !sql_is_null(row[0]) && !sql_is_null(row[1])) {
      out.emplace(sql_as_str(row[0]), sql_as_str(row[1]));
    }
  }
  return out;
}

std::set<std::string> RoomMemberWorkerStore::get_rooms_for_user(
    const std::string& user_id, std::function<void()> on_invalidate) {
  pcp::util::caches::InvalidationCallback inv_cb;
  if (on_invalidate) {
    inv_cb = pcp::util::caches::InvalidationCallback(std::move(on_invalidate));
  }

  if (get_rooms_for_user_cache_) {
    if (auto cached = get_rooms_for_user_cache_->get(user_id, inv_cb);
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

  if (get_rooms_for_user_cache_) {
    get_rooms_for_user_cache_->set(user_id, rooms, inv_cb);
  }
  return rooms;
}

std::map<std::string, std::set<std::string>>
RoomMemberWorkerStore::get_rooms_for_users_batch(
    const std::vector<std::string>& user_ids) {
  std::map<std::string, std::set<std::string>> result;
  std::vector<std::string> missing;
  missing.reserve(user_ids.size());

  for (const auto& uid : user_ids) {
    if (get_rooms_for_user_cache_) {
      if (auto cached = get_rooms_for_user_cache_->get(uid);
          cached.has_value()) {
        result.emplace(uid, *cached);
        continue;
      }
    }
    missing.push_back(uid);
  }

  if (!missing.empty()) {
    SqlParams values;
    values.reserve(missing.size());
    for (const auto& uid : missing) {
      values.emplace_back(uid);
    }

    const auto rows = db_pool_->simple_select_many_batch(
        "current_state_events",
        "state_key",
        values,
        {"state_key", "room_id"},
        SqlKeyValues{
            {"type", SqlValue(std::string(pcp::api::EventTypes::Member))},
            {"membership", SqlValue(std::string(pcp::api::Membership::JOIN))},
        },
        "get_rooms_for_users");

    std::map<std::string, std::set<std::string>> user_rooms;
    for (const auto& uid : missing) {
      user_rooms.try_emplace(uid);
    }
    for (const auto& row : rows) {
      if (row.size() >= 2 && !sql_is_null(row[0]) && !sql_is_null(row[1])) {
        user_rooms[sql_as_str(row[0])].insert(sql_as_str(row[1]));
      }
    }

    for (auto& [uid, rooms] : user_rooms) {
      if (get_rooms_for_user_cache_) {
        get_rooms_for_user_cache_->set(uid, rooms);
      }
      result.emplace(uid, std::move(rooms));
    }
  }

  return result;
}

std::map<std::string, std::set<std::string>>
RoomMemberWorkerStore::get_rooms_for_users(
    const std::vector<std::string>& user_ids) {
  std::map<std::string, std::set<std::string>> all_user_rooms;
  if (user_ids.empty()) {
    return all_user_rooms;
  }

  // Пакет по 250 пользователей (как в roommember.py:846).
  for (const auto& batch : pcp::util::batch_iter(user_ids, 250)) {
    auto batch_res = get_rooms_for_users_batch(batch);
    for (auto& [uid, rooms] : batch_res) {
      all_user_rooms.emplace(uid, std::move(rooms));
    }
  }
  return all_user_rooms;
}

std::vector<GetRoomsForUserWithStreamOrdering>
RoomMemberWorkerStore::get_rooms_for_user_with_stream_ordering(
    const std::string& user_id) {
  return db_pool_->run_interaction(
      "get_rooms_for_user_with_stream_ordering",
      [&](LoggingTransaction& txn)
          -> std::vector<GetRoomsForUserWithStreamOrdering> {
        const std::string_view sql =
            "SELECT c.room_id, e.instance_name, e.stream_ordering "
            "FROM current_state_events AS c "
            "INNER JOIN events AS e USING (room_id, event_id) "
            "WHERE c.type = ? AND c.membership = ? AND c.state_key = ?";
        txn.execute(sql,
                    SqlParams{SqlValue(std::string(pcp::api::EventTypes::Member)),
                              SqlValue(std::string(pcp::api::Membership::JOIN)),
                              SqlValue(user_id)});

        std::vector<GetRoomsForUserWithStreamOrdering> out;
        for (const auto& row : txn.fetchall()) {
          if (row.size() < 3 || sql_is_null(row[0])) {
            continue;
          }
          const auto inst_opt = sql_as_opt_str(row[1]);
          const std::string instance =
              (inst_opt.has_value() && !inst_opt->empty()) ? *inst_opt
                                                           : "master";
          out.push_back(GetRoomsForUserWithStreamOrdering{
              .room_id = sql_as_str(row[0]),
              .event_pos = pcp::types::PersistedEventPosition(
                  instance, sql_as_int(row[2], 0)),
          });
        }
        return out;
      });
}

std::map<std::string, bool> RoomMemberWorkerStore::do_users_share_a_room_txn(
    LoggingTransaction& txn,
    const std::string& user_id,
    const std::vector<std::string>& other_user_ids,
    const std::optional<std::string>& exclude_room_id) {
  if (other_user_ids.empty()) {
    return {};
  }

  auto [state_key_clause, state_key_args] =
      txn.make_in_list_sql_clause("state_key", other_user_ids);

  const bool has_exclude =
      exclude_room_id.has_value() && !exclude_room_id->empty();
  const std::string exclude_clause = has_exclude ? " AND room_id != ?" : "";

  const std::string sql =
      "SELECT DISTINCT b.state_key "
      "FROM ("
      "  SELECT room_id FROM current_state_events "
      "  WHERE type = ? AND membership = ? AND state_key = ?" +
      exclude_clause +
      ") AS a "
      "INNER JOIN ("
      "  SELECT room_id, state_key FROM current_state_events "
      "  WHERE type = ? AND membership = ? AND " +
      state_key_clause + exclude_clause + ") AS b USING (room_id)";

  SqlParams args;
  args.emplace_back(std::string(pcp::api::EventTypes::Member));
  args.emplace_back(std::string(pcp::api::Membership::JOIN));
  args.emplace_back(user_id);
  if (has_exclude) {
    args.emplace_back(*exclude_room_id);
  }
  args.emplace_back(std::string(pcp::api::EventTypes::Member));
  args.emplace_back(std::string(pcp::api::Membership::JOIN));
  for (auto& a : state_key_args) {
    args.push_back(std::move(a));
  }
  if (has_exclude) {
    args.emplace_back(*exclude_room_id);
  }

  txn.execute(sql, args);

  std::map<std::string, bool> out;
  for (const auto& row : txn.fetchall()) {
    if (!row.empty() && !sql_is_null(row[0])) {
      out.emplace(sql_as_str(row[0]), true);
    }
  }
  return out;
}

std::map<std::string, bool>
RoomMemberWorkerStore::do_users_share_a_room_cached(
    const std::string& user_id,
    const std::vector<std::string>& other_user_ids,
    const std::optional<std::string>& exclude_room_id) {
  std::map<std::string, bool> result;
  std::vector<std::string> missing;
  missing.reserve(other_user_ids.size());

  for (const auto& other_uid : other_user_ids) {
    if (does_pair_of_users_share_a_room_cache_) {
      const auto key = std::make_tuple(user_id, other_uid, exclude_room_id);
      if (auto cached = does_pair_of_users_share_a_room_cache_->get(key);
          cached.has_value()) {
        if (*cached) {
          result.emplace(other_uid, true);
        }
        continue;
      }
    }
    missing.push_back(other_uid);
  }

  if (!missing.empty()) {
    std::map<std::string, bool> fetched;
    for (const auto& batch : pcp::util::batch_iter(missing, 1000)) {
      auto batch_res = db_pool_->run_interaction(
          "do_users_share_a_room", [&](LoggingTransaction& txn) {
            return do_users_share_a_room_txn(
                txn, user_id, batch, exclude_room_id);
          });
      for (auto& [u, v] : batch_res) {
        fetched.emplace(u, v);
      }
    }

    for (const auto& other_uid : missing) {
      const bool shares = fetched.contains(other_uid);
      if (does_pair_of_users_share_a_room_cache_) {
        does_pair_of_users_share_a_room_cache_->set(
            std::make_tuple(user_id, other_uid, exclude_room_id), shares);
      }
      if (shares) {
        result.emplace(other_uid, true);
      }
    }
  }

  return result;
}

std::set<std::string> RoomMemberWorkerStore::do_users_share_a_room(
    const std::string& user_id,
    const std::vector<std::string>& other_user_ids,
    const std::optional<std::string>& exclude_room_id) {
  if (other_user_ids.empty()) {
    return {};
  }
  const auto map =
      do_users_share_a_room_cached(user_id, other_user_ids, exclude_room_id);
  std::set<std::string> out;
  for (const auto& [u, shares] : map) {
    if (shares) {
      out.insert(u);
    }
  }
  return out;
}

std::map<std::string, bool>
RoomMemberWorkerStore::do_users_share_a_room_joined_or_invited_cached(
    const std::string& user_id,
    const std::vector<std::string>& other_user_ids) {
  std::map<std::string, bool> result;
  std::vector<std::string> missing;
  missing.reserve(other_user_ids.size());

  for (const auto& other_uid : other_user_ids) {
    if (does_pair_of_users_share_a_room_joined_or_invited_cache_) {
      if (auto cached =
              does_pair_of_users_share_a_room_joined_or_invited_cache_->get(
                  {user_id, other_uid});
          cached.has_value()) {
        if (*cached) {
          result.emplace(other_uid, true);
        }
        continue;
      }
    }
    missing.push_back(other_uid);
  }

  if (!missing.empty()) {
    std::map<std::string, bool> fetched;
    for (const auto& batch : pcp::util::batch_iter(missing, 1000)) {
      auto batch_res = db_pool_->run_interaction(
          "do_users_share_a_room_joined_or_invited",
          [&](LoggingTransaction& txn) -> std::map<std::string, bool> {
            auto [clause, clause_args] =
                txn.make_in_list_sql_clause("state_key", batch);
            const std::string sql =
                "SELECT DISTINCT b.state_key "
                "FROM ("
                "  SELECT room_id FROM current_state_events "
                "  WHERE type = ? AND (membership = ? OR membership = ?) "
                "    AND state_key = ?"
                ") AS a "
                "INNER JOIN ("
                "  SELECT room_id, state_key FROM current_state_events "
                "  WHERE type = ? AND (membership = ? OR membership = ?) AND " +
                clause + ") AS b USING (room_id)";

            SqlParams args;
            args.emplace_back(std::string(pcp::api::EventTypes::Member));
            args.emplace_back(std::string(pcp::api::Membership::JOIN));
            args.emplace_back(std::string(pcp::api::Membership::INVITE));
            args.emplace_back(user_id);
            args.emplace_back(std::string(pcp::api::EventTypes::Member));
            args.emplace_back(std::string(pcp::api::Membership::JOIN));
            args.emplace_back(std::string(pcp::api::Membership::INVITE));
            for (auto& a : clause_args) {
              args.push_back(std::move(a));
            }

            txn.execute(sql, args);
            std::map<std::string, bool> res;
            for (const auto& row : txn.fetchall()) {
              if (!row.empty() && !sql_is_null(row[0])) {
                res.emplace(sql_as_str(row[0]), true);
              }
            }
            return res;
          });
      for (auto& [u, v] : batch_res) {
        fetched.emplace(u, v);
      }
    }

    for (const auto& other_uid : missing) {
      const bool shares = fetched.contains(other_uid);
      if (does_pair_of_users_share_a_room_joined_or_invited_cache_) {
        does_pair_of_users_share_a_room_joined_or_invited_cache_->set(
            {user_id, other_uid}, shares);
      }
      if (shares) {
        result.emplace(other_uid, true);
      }
    }
  }

  return result;
}

std::set<std::string>
RoomMemberWorkerStore::do_users_share_a_room_joined_or_invited(
    const std::string& user_id,
    const std::vector<std::string>& other_user_ids) {
  if (other_user_ids.empty()) {
    return {};
  }
  const auto map =
      do_users_share_a_room_joined_or_invited_cached(user_id, other_user_ids);
  std::set<std::string> out;
  for (const auto& [u, shares] : map) {
    if (shares) {
      out.insert(u);
    }
  }
  return out;
}

std::set<std::string>
RoomMemberWorkerStore::get_users_who_share_room_with_user(
    const std::string& user_id, const std::set<std::string>& excluded_rooms) {
  const auto room_ids = get_rooms_for_user(user_id);

  std::set<std::string> users_who_share_room;
  for (const auto& room_id : room_ids) {
    if (excluded_rooms.contains(room_id)) {
      continue;
    }
    const auto user_ids = get_users_in_room(room_id);
    users_who_share_room.insert(user_ids.begin(), user_ids.end());
  }
  return users_who_share_room;
}

std::set<std::string>
RoomMemberWorkerStore::get_local_users_who_share_room_with_user(
    const std::string& user_id,
    const std::optional<std::set<std::string>>& limit_to_rooms) {
  auto room_ids = get_rooms_for_user(user_id);

  std::set<std::string> filtered_rooms;
  if (limit_to_rooms.has_value()) {
    for (const auto& r : room_ids) {
      if (limit_to_rooms->contains(r)) {
        filtered_rooms.insert(r);
      }
    }
  } else {
    filtered_rooms = std::move(room_ids);
  }

  std::set<std::string> users_who_share_room;
  for (const auto& room_id : filtered_rooms) {
    const auto user_ids = get_local_users_in_room(room_id);
    users_who_share_room.insert(user_ids.begin(), user_ids.end());
  }
  return users_who_share_room;
}

std::set<std::string> RoomMemberWorkerStore::get_mutual_rooms_between_users(
    const std::set<std::string>& user_ids) {
  if (user_ids.empty()) {
    return {};
  }

  // std::set уже отсортирован, поэтому вектор даёт канонический ключ кэша.
  const std::vector<std::string> cache_key(user_ids.begin(), user_ids.end());
  if (get_mutual_rooms_between_users_cache_) {
    if (auto cached = get_mutual_rooms_between_users_cache_->get(cache_key);
        cached.has_value()) {
      return *cached;
    }
  }

  // Инвалидируем запись взаимных комнат при изменении комнат любого из участников
  // (аналог cache_context.invalidate в roommember.py:1092).
  const std::shared_ptr<std::atomic<bool>> alive_flag = alive_;
  auto invalidate_mutual = [this, alive_flag, cache_key]() {
    if (!alive_flag->load(std::memory_order_acquire)) {
      return;
    }
    if (get_mutual_rooms_between_users_cache_) {
      get_mutual_rooms_between_users_cache_->invalidate(cache_key);
    }
  };

  std::optional<std::set<std::string>> shared_room_ids;
  for (const auto& user_id : user_ids) {
    const auto room_ids = get_rooms_for_user(user_id, invalidate_mutual);
    if (shared_room_ids.has_value()) {
      std::set<std::string> intersection;
      for (const auto& r : *shared_room_ids) {
        if (room_ids.contains(r)) {
          intersection.insert(r);
        }
      }
      shared_room_ids = std::move(intersection);
    } else {
      shared_room_ids = room_ids;
    }
  }

  std::set<std::string> result =
      shared_room_ids.has_value() ? std::move(*shared_room_ids)
                                  : std::set<std::string>{};

  if (get_mutual_rooms_between_users_cache_) {
    get_mutual_rooms_between_users_cache_->set(cache_key, result);
  }
  return result;
}

// ============================================================================
// Извлечение участников и хостов из состояния / контекста
// ============================================================================

std::map<std::string, std::optional<std::string>>
RoomMemberWorkerStore::get_user_ids_from_membership_event_ids(
    const std::vector<std::string>& event_ids) {
  std::map<std::string, std::optional<std::string>> result;
  if (event_ids.empty()) {
    return result;
  }

  std::vector<std::string> missing;
  missing.reserve(event_ids.size());

  for (const auto& event_id : event_ids) {
    if (get_joined_profile_from_event_id_cache_) {
      if (auto cached = get_joined_profile_from_event_id_cache_->get(event_id);
          cached.has_value()) {
        result.emplace(event_id, *cached);
        continue;
      }
    }
    missing.push_back(event_id);
  }

  if (!missing.empty()) {
    SqlParams values;
    values.reserve(missing.size());
    for (const auto& ev_id : missing) {
      values.emplace_back(ev_id);
    }

    const auto rows = db_pool_->simple_select_many_batch(
        "room_memberships",
        "event_id",
        values,
        {"event_id", "user_id"},
        SqlKeyValues{
            {"membership", SqlValue(std::string(pcp::api::Membership::JOIN))}},
        "_get_user_ids_from_membership_event_ids",
        /*batch_size=*/1000);

    std::unordered_map<std::string, std::string> fetched;
    fetched.reserve(rows.size());
    for (const auto& row : rows) {
      if (row.size() >= 2 && !sql_is_null(row[0]) && !sql_is_null(row[1])) {
        fetched.emplace(sql_as_str(row[0]), sql_as_str(row[1]));
      }
    }

    for (const auto& ev_id : missing) {
      std::optional<std::string> uid;
      if (const auto it = fetched.find(ev_id); it != fetched.end()) {
        uid = it->second;
      }
      if (get_joined_profile_from_event_id_cache_) {
        get_joined_profile_from_event_id_cache_->set(ev_id, uid);
      }
      result.emplace(ev_id, std::move(uid));
    }
  }

  return result;
}

std::set<std::string> RoomMemberWorkerStore::get_joined_user_ids_from_state(
    const std::string& /*room_id*/,
    const pcp::types::StateMap<std::string>& state) {
  std::optional<pcp::util::Measure> measure;
  if (clock_ != nullptr) {
    measure.emplace(*clock_, "get_joined_user_ids_from_state", server_name_);
  }

  std::set<std::string> users_in_room;
  std::vector<std::string> member_event_ids;
  for (const auto& [key, e_id] : state) {
    if (key.first == pcp::api::EventTypes::Member) {
      member_event_ids.push_back(e_id);
    }
  }

  if (member_event_ids.empty()) {
    return users_in_room;
  }

  LocalEventCacheLookup lookup;
  {
    std::lock_guard<std::mutex> lock(local_event_cache_mutex_);
    lookup = local_event_cache_lookup_;
  }

  std::vector<std::string> missing_member_event_ids;
  if (lookup) {
    const auto event_map = lookup(member_event_ids);
    for (const auto& event_id : member_event_ids) {
      const auto it = event_map.find(event_id);
      if (it != event_map.end() && it->second &&
          !it->second->rejected_reason().has_value()) {
        const auto membership = it->second->membership();
        if (membership.has_value() && *membership == pcp::api::Membership::JOIN &&
            it->second->state_key().has_value()) {
          users_in_room.insert(*it->second->state_key());
        }
      } else {
        missing_member_event_ids.push_back(event_id);
      }
    }
  } else {
    missing_member_event_ids = std::move(member_event_ids);
  }

  if (!missing_member_event_ids.empty()) {
    const auto event_to_memberships =
        get_user_ids_from_membership_event_ids(missing_member_event_ids);
    for (const auto& [_, opt_uid] : event_to_memberships) {
      if (opt_uid.has_value() && !opt_uid->empty()) {
        users_in_room.insert(*opt_uid);
      }
    }
  }

  return users_in_room;
}

std::set<std::string> RoomMemberWorkerStore::get_joined_users_from_context(
    const std::string& room_id, const pcp::state::EventContext& context) {
  const auto filter = pcp::types::StateFilter::from_types(
      std::initializer_list<pcp::types::StateFilter::TypeStateKeyPair>{
          {std::string(pcp::api::EventTypes::Member), std::nullopt}});
  const auto state = context.get_current_state_ids(filter);
  return get_joined_user_ids_from_state(room_id, state);
}

bool RoomMemberWorkerStore::is_host_joined(const std::string& room_id,
                                           const std::string& host) {
  const std::pair<std::string, std::string> key{room_id, host};
  if (is_host_joined_cache_) {
    if (auto cached = is_host_joined_cache_->get(key); cached.has_value()) {
      return *cached;
    }
  }

  const bool result =
      check_host_room_membership(room_id, host, pcp::api::Membership::JOIN);
  if (is_host_joined_cache_) {
    is_host_joined_cache_->set(key, result);
  }
  return result;
}

bool RoomMemberWorkerStore::is_host_invited(const std::string& room_id,
                                            const std::string& host) {
  const std::pair<std::string, std::string> key{room_id, host};
  if (is_host_invited_cache_) {
    if (auto cached = is_host_invited_cache_->get(key); cached.has_value()) {
      return *cached;
    }
  }

  const bool result =
      check_host_room_membership(room_id, host, pcp::api::Membership::INVITE);
  if (is_host_invited_cache_) {
    is_host_invited_cache_->set(key, result);
  }
  return result;
}

bool RoomMemberWorkerStore::check_host_room_membership(
    const std::string& room_id,
    const std::string& host,
    std::string_view membership) {
  if (host.find('%') != std::string::npos ||
      host.find('_') != std::string::npos) {
    throw std::invalid_argument("Invalid host name");
  }

  const std::string_view sql =
      "SELECT state_key FROM current_state_events "
      "WHERE membership = ? "
      "  AND type = ? "
      "  AND room_id = ? "
      "  AND state_key LIKE ? "
      "LIMIT 1";

  const std::string like_clause = "%:" + host;
  const auto rows = db_pool_->execute(
      "is_host_joined",
      sql,
      SqlParams{
          SqlValue(std::string(membership)),
          SqlValue(std::string(pcp::api::EventTypes::Member)),
          SqlValue(room_id),
          SqlValue(like_clause),
      });

  if (rows.empty() || rows[0].empty() || sql_is_null(rows[0][0])) {
    return false;
  }

  const std::string user_id = sql_as_str(rows[0][0]);
  if (pcp::types::get_domain_from_id(user_id) != host) {
    throw std::runtime_error("Invalid host name");
  }
  return true;
}

std::set<std::string> RoomMemberWorkerStore::get_current_hosts_in_room(
    const std::string& room_id) {
  if (get_current_hosts_in_room_cache_) {
    if (auto cached = get_current_hosts_in_room_cache_->get(room_id);
        cached.has_value()) {
      return *cached;
    }
  }

  std::set<std::string> hosts;

  // Сначала проверяем кэш get_users_in_room без обновления его метрик
  // (аналог get_immediate(..., update_metrics=False) в roommember.py:1243).
  if (get_users_in_room_cache_) {
    if (auto cached_users = get_users_in_room_cache_->get(
            room_id,
            std::span<const pcp::util::caches::InvalidationCallback>{},
            /*update_metrics=*/false,
            /*update_last_access=*/false);
        cached_users.has_value()) {
      for (const auto& u : *cached_users) {
        hosts.insert(pcp::types::get_domain_from_id(u));
      }
      if (get_current_hosts_in_room_cache_) {
        get_current_hosts_in_room_cache_->set(room_id, hosts);
      }
      return hosts;
    }
  }

  if (database_engine_->is_sqlite()) {
    const auto users = get_users_in_room(room_id);
    for (const auto& u : users) {
      hosts.insert(pcp::types::get_domain_from_id(u));
    }
  } else {
    hosts = db_pool_->run_interaction(
        "get_current_hosts_in_room",
        [&](LoggingTransaction& txn) -> std::set<std::string> {
          txn.execute(
              "SELECT DISTINCT substring(state_key FROM '@[^:]*:(.*)$') "
              "FROM current_state_events "
              "WHERE type = ? AND membership = ? AND room_id = ?",
              SqlParams{SqlValue(std::string(pcp::api::EventTypes::Member)),
                        SqlValue(std::string(pcp::api::Membership::JOIN)),
                        SqlValue(room_id)});
          std::set<std::string> domains;
          for (const auto& row : txn.fetchall()) {
            if (!row.empty() && !sql_is_null(row[0])) {
              domains.insert(sql_as_str(row[0]));
            }
          }
          return domains;
        });
  }

  if (get_current_hosts_in_room_cache_) {
    get_current_hosts_in_room_cache_->set(room_id, hosts);
  }
  return hosts;
}

std::vector<std::string>
RoomMemberWorkerStore::get_current_hosts_in_room_ordered(
    const std::string& room_id) {
  if (get_current_hosts_in_room_ordered_cache_) {
    if (auto cached = get_current_hosts_in_room_ordered_cache_->get(room_id);
        cached.has_value()) {
      return *cached;
    }
  }

  std::vector<std::string> ordered_hosts;
  if (database_engine_->is_sqlite()) {
    const auto domains = get_current_hosts_in_room(room_id);
    ordered_hosts.assign(domains.begin(), domains.end());
  } else {
    ordered_hosts = db_pool_->run_interaction(
        "get_current_hosts_in_room_ordered",
        [&](LoggingTransaction& txn) -> std::vector<std::string> {
          txn.execute(
              "SELECT substring(c.state_key FROM '@[^:]*:(.*)$') AS server_domain "
              "FROM current_state_events c "
              "INNER JOIN events AS e USING (event_id) "
              "WHERE c.type = ? AND c.membership = ? AND c.room_id = ? "
              "GROUP BY server_domain "
              "ORDER BY min(e.depth) ASC",
              SqlParams{SqlValue(std::string(pcp::api::EventTypes::Member)),
                        SqlValue(std::string(pcp::api::Membership::JOIN)),
                        SqlValue(room_id)});
          std::vector<std::string> domains;
          for (const auto& row : txn.fetchall()) {
            if (!row.empty() && !sql_is_null(row[0])) {
              domains.push_back(sql_as_str(row[0]));
            }
          }
          return domains;
        });
  }

  if (get_current_hosts_in_room_ordered_cache_) {
    get_current_hosts_in_room_ordered_cache_->set(room_id, ordered_hosts);
  }
  return ordered_hosts;
}

std::set<std::string> RoomMemberWorkerStore::get_joined_hosts(
    const std::string& room_id) {
  return get_current_hosts_in_room(room_id);
}

std::shared_ptr<std::mutex> RoomMemberWorkerStore::get_joined_host_room_mutex(
    const std::string& room_id) {
  std::lock_guard<std::mutex> lock(joined_host_locks_mutex_);
  auto& mtx = joined_host_room_locks_[room_id];
  if (!mtx) {
    mtx = std::make_shared<std::mutex>();
  }
  return mtx;
}

std::set<std::string> RoomMemberWorkerStore::get_joined_hosts(
    const std::string& room_id,
    const pcp::state::StateCacheEntry& state_entry,
    pcp::state::StateStorageController& state_storage) {
  std::optional<pcp::util::Measure> measure;
  if (clock_ != nullptr) {
    measure.emplace(*clock_, "get_joined_hosts", server_name_);
  }

  const auto entry_sg = state_entry.state_group();
  if (entry_sg.has_value() && joined_hosts_by_state_group_cache_) {
    if (auto cached =
            joined_hosts_by_state_group_cache_->get({room_id, *entry_sg});
        cached.has_value()) {
      return *cached;
    }
  }

  auto cache = get_joined_hosts_cache(room_id);
  auto room_mtx = get_joined_host_room_mutex(room_id);

  std::set<std::string> hosts;
  {
    std::lock_guard<std::mutex> guard(*room_mtx);

    const auto current_entry_sg = state_entry.state_group();
    const auto current_prev_sg = state_entry.prev_group();

    if (current_entry_sg.has_value() && cache->state_group.has_value() &&
        *current_entry_sg == *cache->state_group) {
      // Совпадение state_group — данные уже актуальны.
    } else if (current_prev_sg.has_value() && cache->state_group.has_value() &&
               *current_prev_sg == *cache->state_group) {
      // В кэше предыдущая state_group — применяем дельту m.room.member.
      const auto delta_ids = state_entry.delta_ids();
      if (delta_ids.has_value()) {
        std::vector<std::string> member_event_ids;
        std::vector<std::pair<std::string, std::string>> member_deltas;
        for (const auto& [state_key_pair, event_id] : *delta_ids) {
          if (state_key_pair.first != pcp::api::EventTypes::Member) {
            continue;
          }
          member_event_ids.push_back(event_id);
          member_deltas.emplace_back(state_key_pair.second, event_id);
        }

        const auto memberships = get_membership_from_event_ids(member_event_ids);
        for (const auto& [user_id, event_id] : member_deltas) {
          const std::string host = pcp::util::caches::intern_string(
              pcp::types::get_domain_from_id(user_id));
          auto& known_joins = cache->hosts_to_joined_users[host];
          const auto it = memberships.find(event_id);
          const bool is_join =
              (it != memberships.end() && it->second.has_value() &&
               it->second->membership == pcp::api::Membership::JOIN);
          if (is_join) {
            known_joins.insert(user_id);
          } else {
            known_joins.erase(user_id);
            if (known_joins.empty()) {
              cache->hosts_to_joined_users.erase(host);
            }
          }
        }
      }
    } else {
      // Пересчитываем хосты с нуля с использованием приблизительного текущего состояния.
      const auto current_memberships =
          get_approximate_current_memberships_in_room(room_id);
      pcp::types::StateMap<std::string> unknown_state_events;
      std::vector<std::string> joined_users_in_current_state;

      const auto state = state_entry.get_state(
          state_storage,
          pcp::types::StateFilter::from_types(
              std::initializer_list<pcp::types::StateFilter::TypeStateKeyPair>{
                  {std::string(pcp::api::EventTypes::Member), std::nullopt}}));

      for (const auto& [key, event_id] : state) {
        const auto it = current_memberships.find(event_id);
        if (it == current_memberships.end()) {
          unknown_state_events.emplace(key, event_id);
        } else if (it->second.has_value() &&
                   *it->second == pcp::api::Membership::JOIN) {
          joined_users_in_current_state.push_back(key.second);
        }
      }

      const auto joined_user_ids =
          get_joined_user_ids_from_state(room_id, unknown_state_events);

      cache->hosts_to_joined_users.clear();
      for (const auto& user_id : joined_user_ids) {
        const std::string host = pcp::util::caches::intern_string(
            pcp::types::get_domain_from_id(user_id));
        cache->hosts_to_joined_users[host].insert(user_id);
      }
      for (const auto& user_id : joined_users_in_current_state) {
        const std::string host = pcp::util::caches::intern_string(
            pcp::types::get_domain_from_id(user_id));
        cache->hosts_to_joined_users[host].insert(user_id);
      }
    }

    cache->state_group = current_entry_sg;
    for (const auto& [host, _] : cache->hosts_to_joined_users) {
      hosts.insert(host);
    }
  }

  if (entry_sg.has_value() && joined_hosts_by_state_group_cache_) {
    joined_hosts_by_state_group_cache_->set({room_id, *entry_sg}, hosts);
  }
  return hosts;
}

std::map<std::string, std::set<std::string>>
RoomMemberWorkerStore::get_joined_hosts_for_rooms(
    const std::vector<std::string>& room_ids) {
  std::map<std::string, std::set<std::string>> result;
  if (room_ids.empty()) {
    return result;
  }

  std::vector<std::string> missing;
  missing.reserve(room_ids.size());

  for (const auto& room_id : room_ids) {
    if (get_current_hosts_in_room_cache_) {
      if (auto cached = get_current_hosts_in_room_cache_->get(room_id);
          cached.has_value()) {
        result.emplace(room_id, *cached);
        continue;
      }
    }
    missing.push_back(room_id);
  }

  if (!missing.empty()) {
    for (const auto& room_id : missing) {
      result.emplace(room_id, get_current_hosts_in_room(room_id));
    }
  }
  return result;
}

std::unordered_map<std::string, std::optional<std::string>>
RoomMemberWorkerStore::get_approximate_current_memberships_in_room(
    const std::string& room_id) {
  const auto rows = db_pool_->simple_select_list(
      "current_state_events",
      SqlKeyValues{{"room_id", SqlValue(room_id)}},
      {"event_id", "membership"},
      "get_approximate_current_memberships_in_room");

  std::unordered_map<std::string, std::optional<std::string>> out;
  out.reserve(rows.size());
  for (const auto& row : rows) {
    if (row.size() >= 2 && !sql_is_null(row[0])) {
      out.emplace(sql_as_str(row[0]), sql_as_opt_str(row[1]));
    }
  }
  return out;
}

std::shared_ptr<JoinedHostsCache> RoomMemberWorkerStore::get_joined_hosts_cache(
    const std::string& room_id) {
  if (joined_hosts_cache_) {
    if (auto cached = joined_hosts_cache_->get(room_id);
        cached.has_value() && *cached) {
      return *cached;
    }
  }

  auto entry = std::make_shared<JoinedHostsCache>();
  if (joined_hosts_cache_) {
    joined_hosts_cache_->set(room_id, entry);
  }
  return entry;
}

// ============================================================================
// Забывание комнат и история членства
// ============================================================================

bool RoomMemberWorkerStore::did_forget(const std::string& user_id,
                                       const std::string& room_id) {
  const std::pair<std::string, std::string> key{user_id, room_id};
  if (did_forget_cache_) {
    if (auto cached = did_forget_cache_->get(key); cached.has_value()) {
      return *cached;
    }
  }

  const int64_t count = db_pool_->run_interaction(
      "did_forget_membership", [&](LoggingTransaction& txn) -> int64_t {
        txn.execute(
            "SELECT COUNT(*) FROM room_memberships "
            "WHERE user_id = ? AND room_id = ? AND forgotten = ?",
            SqlParams{SqlValue(user_id),
                      SqlValue(room_id),
                      SqlValue(int64_t{0})});
        const auto row = txn.fetchone();
        if (!row.has_value() || row->empty()) {
          return 0;
        }
        return sql_as_int((*row)[0], 0);
      });

  const bool forgotten = (count == 0);
  if (did_forget_cache_) {
    did_forget_cache_->set(key, forgotten);
  }
  return forgotten;
}

std::set<std::string> RoomMemberWorkerStore::get_forgotten_rooms_for_user(
    const std::string& user_id) {
  if (get_forgotten_rooms_for_user_cache_) {
    if (auto cached = get_forgotten_rooms_for_user_cache_->get(user_id);
        cached.has_value()) {
      return *cached;
    }
  }

  auto rooms = db_pool_->run_interaction(
      "get_forgotten_rooms_for_user",
      [&](LoggingTransaction& txn) -> std::set<std::string> {
        const std::string_view sql =
            "SELECT room_id, ("
            "  SELECT count(*) FROM room_memberships "
            "  WHERE room_id = m.room_id AND user_id = m.user_id AND forgotten = 0"
            ") AS count "
            "FROM room_memberships AS m "
            "WHERE user_id = ? AND forgotten = 1 "
            "GROUP BY room_id, user_id";
        txn.execute(sql, SqlParams{SqlValue(user_id)});

        std::set<std::string> out;
        for (const auto& row : txn.fetchall()) {
          if (row.size() >= 2 && !sql_is_null(row[0]) &&
              sql_as_int(row[1], 1) == 0) {
            out.insert(sql_as_str(row[0]));
          }
        }
        return out;
      });

  if (get_forgotten_rooms_for_user_cache_) {
    get_forgotten_rooms_for_user_cache_->set(user_id, rooms);
  }
  return rooms;
}

bool RoomMemberWorkerStore::is_locally_forgotten_room(
    const std::string& room_id) {
  const std::string_view sql =
      "SELECT count(*) > 0 FROM local_current_membership "
      "INNER JOIN room_memberships USING (room_id, event_id) "
      "WHERE room_id = ? AND forgotten = 0";

  const auto rows =
      db_pool_->execute("is_forgotten_room", sql, SqlParams{SqlValue(room_id)});
  if (rows.empty() || rows[0].empty()) {
    return true;
  }
  return !sql_as_bool(rows[0][0], false);
}

std::set<std::string> RoomMemberWorkerStore::get_rooms_user_has_been_in(
    const std::string& user_id) {
  const auto vals = db_pool_->simple_select_onecol(
      "room_memberships",
      SqlKeyValues{
          {"membership", SqlValue(std::string(pcp::api::Membership::JOIN))},
          {"user_id", SqlValue(user_id)},
      },
      "room_id",
      "get_rooms_user_has_been_in");

  std::set<std::string> out;
  for (const auto& v : vals) {
    if (!sql_is_null(v)) {
      out.insert(sql_as_str(v));
    }
  }
  return out;
}

std::set<std::string> RoomMemberWorkerStore::get_membership_event_ids_for_user(
    const std::string& user_id, const std::string& room_id) {
  const auto vals = db_pool_->simple_select_onecol(
      "room_memberships",
      SqlKeyValues{
          {"user_id", SqlValue(user_id)},
          {"room_id", SqlValue(room_id)},
      },
      "event_id",
      "get_membership_event_ids_for_user");

  std::set<std::string> out;
  for (const auto& v : vals) {
    if (!sql_is_null(v)) {
      out.insert(sql_as_str(v));
    }
  }
  return out;
}

std::map<std::string, std::optional<EventIdMembership>>
RoomMemberWorkerStore::get_membership_from_event_ids(
    const std::vector<std::string>& member_event_ids) {
  std::map<std::string, std::optional<EventIdMembership>> result;
  if (member_event_ids.empty()) {
    return result;
  }

  std::vector<std::string> missing;
  missing.reserve(member_event_ids.size());

  for (const auto& ev_id : member_event_ids) {
    if (get_membership_from_event_id_cache_) {
      if (auto cached = get_membership_from_event_id_cache_->get(ev_id);
          cached.has_value()) {
        result.emplace(ev_id, *cached);
        continue;
      }
    }
    missing.push_back(ev_id);
  }

  if (!missing.empty()) {
    SqlParams values;
    values.reserve(missing.size());
    for (const auto& ev_id : missing) {
      values.emplace_back(ev_id);
    }

    const auto rows = db_pool_->simple_select_many_batch(
        "room_memberships",
        "event_id",
        values,
        {"user_id", "membership", "event_id"},
        SqlKeyValues{},
        "get_membership_from_event_ids",
        /*batch_size=*/500);

    std::unordered_map<std::string, EventIdMembership> fetched;
    fetched.reserve(rows.size());
    for (const auto& row : rows) {
      if (row.size() >= 3 && !sql_is_null(row[0]) && !sql_is_null(row[1]) &&
          !sql_is_null(row[2])) {
        fetched.emplace(sql_as_str(row[2]),
                        EventIdMembership{
                            .user_id = sql_as_str(row[0]),
                            .membership = sql_as_str(row[1]),
                        });
      }
    }

    for (const auto& ev_id : missing) {
      std::optional<EventIdMembership> entry;
      if (const auto it = fetched.find(ev_id); it != fetched.end()) {
        entry = it->second;
      }
      if (get_membership_from_event_id_cache_) {
        get_membership_from_event_id_cache_->set(ev_id, entry);
      }
      result.emplace(ev_id, std::move(entry));
    }
  }

  return result;
}

bool RoomMemberWorkerStore::is_local_host_in_room_ignoring_users(
    const std::string& room_id, const std::vector<std::string>& ignore_users) {
  auto [clause, clause_args] = make_in_list_sql_clause(
      *database_engine_, "user_id", ignore_users, /*negative=*/false);

  const std::string sql =
      "SELECT 1 FROM local_current_membership "
      "WHERE room_id = ? AND membership = ? AND NOT (" +
      clause + ") LIMIT 1";

  SqlParams args;
  args.reserve(2 + clause_args.size());
  args.emplace_back(room_id);
  args.emplace_back(std::string(pcp::api::Membership::JOIN));
  for (auto& a : clause_args) {
    args.push_back(std::move(a));
  }

  return db_pool_->run_interaction(
      "is_local_host_in_room_ignoring_users",
      [&](LoggingTransaction& txn) -> bool {
        txn.execute(sql, args);
        return txn.fetchone().has_value();
      });
}

void RoomMemberWorkerStore::forget(const std::string& user_id,
                                   const std::string& room_id) {
  auto forget_txn = [&](LoggingTransaction& txn) {
    db_pool_->simple_update_txn(
        txn,
        "room_memberships",
        SqlKeyValues{
            {"user_id", SqlValue(user_id)},
            {"room_id", SqlValue(room_id)},
        },
        SqlKeyValues{{"forgotten", SqlValue(int64_t{1})}});

    db_pool_->simple_update_txn(
        txn,
        "sliding_sync_membership_snapshots",
        SqlKeyValues{
            {"user_id", SqlValue(user_id)},
            {"room_id", SqlValue(room_id)},
        },
        SqlKeyValues{{"forgotten", SqlValue(int64_t{1})}});

    invalidate_cache_and_stream(
        txn, "did_forget", CacheKey{SqlValue(user_id), SqlValue(room_id)});
    invalidate_cache_and_stream(
        txn, "get_forgotten_rooms_for_user", CacheKey{SqlValue(user_id)});
    invalidate_cache_and_stream(
        txn,
        "get_sliding_sync_rooms_for_user_from_membership_snapshots",
        CacheKey{SqlValue(user_id)});
  };

  db_pool_->run_interaction("forget_membership", forget_txn);
}

int64_t RoomMemberWorkerStore::get_room_forgetter_stream_pos() {
  const auto val = db_pool_->simple_select_one_onecol(
      "room_forgetter_stream_pos",
      SqlKeyValues{},
      "stream_id",
      /*allow_none=*/false,
      "room_forgetter_stream_pos");
  if (!val.has_value()) {
    throw pcp::api::StoreError(404, "No row in room_forgetter_stream_pos");
  }
  return sql_as_int(*val, 0);
}

void RoomMemberWorkerStore::update_room_forgetter_stream_pos(
    int64_t stream_id) {
  if (config_ptr() != nullptr && !config_ptr()->worker.run_background_tasks) {
    throw std::logic_error(
        "update_room_forgetter_stream_pos must only be called on the worker "
        "running background tasks");
  }

  db_pool_->simple_update_one(
      "room_forgetter_stream_pos",
      SqlKeyValues{},
      SqlKeyValues{{"stream_id", SqlValue(stream_id)}},
      "room_forgetter_stream_pos");
}

// ============================================================================
// Снимки членства Sliding Sync
// ============================================================================

std::map<std::string, RoomsForUserSlidingSync>
RoomMemberWorkerStore::get_sliding_sync_rooms_for_user_from_membership_snapshots(
    const std::string& user_id) {
  if (sliding_sync_rooms_cache_) {
    if (auto cached = sliding_sync_rooms_cache_->get(user_id);
        cached.has_value()) {
      return *cached;
    }
  }

  auto result = db_pool_->run_interaction(
      "get_sliding_sync_rooms_for_user_from_membership_snapshots",
      [&](LoggingTransaction& txn)
          -> std::map<std::string, RoomsForUserSlidingSync> {
        const std::string_view sql =
            "SELECT m.room_id, m.sender, m.membership, m.membership_event_id, "
            "  r.room_version, m.event_instance_name, m.event_stream_ordering, "
            "  m.has_known_state, "
            "  COALESCE(j.room_type, m.room_type), "
            "  COALESCE(j.is_encrypted, m.is_encrypted) "
            "FROM sliding_sync_membership_snapshots AS m "
            "INNER JOIN rooms AS r USING (room_id) "
            "LEFT JOIN sliding_sync_joined_rooms AS j "
            "  ON (j.room_id = m.room_id AND m.membership = ?) "
            "WHERE user_id = ? "
            "  AND m.forgotten = 0 "
            "  AND (m.membership != ? OR m.user_id != m.sender)";

        txn.execute(sql,
                    SqlParams{SqlValue(std::string(pcp::api::Membership::JOIN)),
                              SqlValue(user_id),
                              SqlValue(std::string(pcp::api::Membership::LEAVE))});

        std::map<std::string, RoomsForUserSlidingSync> out;
        const auto& known_versions = pcp::api::known_room_versions();
        for (const auto& row : txn.fetchall()) {
          if (row.size() < 10 || sql_is_null(row[0])) {
            continue;
          }
          const std::string room_version = sql_as_str(row[4]);
          // Отфильтровываем комнаты с неизвестной версией комнаты.
          if (!known_versions.contains(room_version)) {
            continue;
          }
          const auto inst_opt = sql_as_opt_str(row[5]);
          const std::string instance =
              (inst_opt.has_value() && !inst_opt->empty()) ? *inst_opt
                                                           : "master";
          RoomsForUserSlidingSync entry;
          entry.room_id = sql_as_str(row[0]);
          entry.sender = sql_as_opt_str(row[1]);
          entry.membership = sql_as_str(row[2]);
          entry.event_id = sql_as_opt_str(row[3]);
          entry.room_version_id = room_version;
          entry.event_pos = pcp::types::PersistedEventPosition(
              instance, sql_as_int(row[6], 0));
          entry.has_known_state = sql_as_bool(row[7], false);
          entry.room_type = sql_as_opt_str(row[8]);
          entry.is_encrypted = sql_as_bool(row[9], false);
          out.emplace(entry.room_id, std::move(entry));
        }
        return out;
      });

  if (sliding_sync_rooms_cache_) {
    sliding_sync_rooms_cache_->set(user_id, result);
  }
  return result;
}

std::map<std::string, RoomsForUserSlidingSync>
RoomMemberWorkerStore::get_sliding_sync_self_leave_rooms_after_to_token(
    const std::string& user_id, const pcp::types::StreamToken& to_token) {
  return db_pool_->run_interaction(
      "get_sliding_sync_self_leave_rooms_after_to_token",
      [&](LoggingTransaction& txn)
          -> std::map<std::string, RoomsForUserSlidingSync> {
        const std::string_view sql =
            "SELECT m.room_id, m.sender, m.membership, m.membership_event_id, "
            "  r.room_version, m.event_instance_name, m.event_stream_ordering, "
            "  m.has_known_state, m.room_type, m.is_encrypted "
            "FROM sliding_sync_membership_snapshots AS m "
            "INNER JOIN rooms AS r USING (room_id) "
            "WHERE user_id = ? "
            "  AND m.forgotten = 0 "
            "  AND m.membership = ? "
            "  AND m.user_id = m.sender "
            "  AND (m.event_stream_ordering > ?)";

        const int64_t min_to_token_position = to_token.room_key.stream;
        txn.execute(sql,
                    SqlParams{SqlValue(user_id),
                              SqlValue(std::string(pcp::api::Membership::LEAVE)),
                              SqlValue(min_to_token_position)});

        std::map<std::string, RoomsForUserSlidingSync> room_map;
        const auto& known_versions = pcp::api::known_room_versions();
        for (const auto& row : txn.fetchall()) {
          if (row.size() < 10 || sql_is_null(row[0])) {
            continue;
          }
          const std::string room_version = sql_as_str(row[4]);
          if (!known_versions.contains(room_version)) {
            continue;
          }
          const auto inst_opt = sql_as_opt_str(row[5]);
          const std::string instance =
              (inst_opt.has_value() && !inst_opt->empty()) ? *inst_opt
                                                           : "master";
          const int64_t stream_ordering = sql_as_int(row[6], 0);

          // Включаем только self-leave, произошедшие строго после to_token.
          if (filter_results_by_stream(
                  nullptr, &to_token.room_key, instance, stream_ordering)) {
            continue;
          }

          RoomsForUserSlidingSync entry;
          entry.room_id = sql_as_str(row[0]);
          entry.sender = sql_as_opt_str(row[1]);
          entry.membership = sql_as_str(row[2]);
          entry.event_id = sql_as_opt_str(row[3]);
          entry.room_version_id = room_version;
          entry.event_pos =
              pcp::types::PersistedEventPosition(instance, stream_ordering);
          entry.has_known_state = sql_as_bool(row[7], false);
          entry.room_type = sql_as_opt_str(row[8]);
          entry.is_encrypted = sql_as_bool(row[9], false);
          room_map.emplace(entry.room_id, std::move(entry));
        }
        return room_map;
      });
}

std::optional<RoomsForUserSlidingSync>
RoomMemberWorkerStore::get_sliding_sync_room_for_user(
    const std::string& user_id, const std::string& room_id) {
  return db_pool_->run_interaction(
      "get_sliding_sync_room_for_user",
      [&](LoggingTransaction& txn) -> std::optional<RoomsForUserSlidingSync> {
        const std::string_view sql =
            "SELECT m.room_id, m.sender, m.membership, m.membership_event_id, "
            "  r.room_version, m.event_instance_name, m.event_stream_ordering, "
            "  m.has_known_state, "
            "  COALESCE(j.room_type, m.room_type), "
            "  COALESCE(j.is_encrypted, m.is_encrypted) "
            "FROM sliding_sync_membership_snapshots AS m "
            "INNER JOIN rooms AS r USING (room_id) "
            "LEFT JOIN sliding_sync_joined_rooms AS j "
            "  ON (j.room_id = m.room_id AND m.membership = ?) "
            "WHERE user_id = ? AND m.forgotten = 0 AND m.room_id = ?";
        txn.execute(sql,
                    SqlParams{SqlValue(std::string(pcp::api::Membership::JOIN)),
                              SqlValue(user_id),
                              SqlValue(room_id)});
        const auto row = txn.fetchone();
        if (!row.has_value() || row->size() < 10) {
          return std::nullopt;
        }
        const auto inst_opt = sql_as_opt_str((*row)[5]);
        const std::string instance =
            (inst_opt.has_value() && !inst_opt->empty()) ? *inst_opt : "master";
        return RoomsForUserSlidingSync{
            .room_id = sql_as_str((*row)[0]),
            .sender = sql_as_opt_str((*row)[1]),
            .membership = sql_as_str((*row)[2]),
            .event_id = sql_as_opt_str((*row)[3]),
            .event_pos = pcp::types::PersistedEventPosition(
                instance, sql_as_int((*row)[6], 0)),
            .room_version_id = sql_as_str((*row)[4]),
            .has_known_state = sql_as_bool((*row)[7], false),
            .room_type = sql_as_opt_str((*row)[8]),
            .is_encrypted = sql_as_bool((*row)[9], false),
        };
      });
}

std::map<std::string, RoomsForUserSlidingSync>
RoomMemberWorkerStore::get_sliding_sync_room_for_user_batch(
    const std::string& user_id, const std::vector<std::string>& room_ids) {
  if (room_ids.empty()) {
    return {};
  }

  return db_pool_->run_interaction(
      "get_sliding_sync_room_for_user_batch",
      [&](LoggingTransaction& txn)
          -> std::map<std::string, RoomsForUserSlidingSync> {
        auto [clause, clause_args] =
            txn.make_in_list_sql_clause("m.room_id", room_ids);
        const std::string sql =
            "SELECT m.room_id, m.sender, m.membership, m.membership_event_id, "
            "  r.room_version, m.event_instance_name, m.event_stream_ordering, "
            "  m.has_known_state, "
            "  COALESCE(j.room_type, m.room_type), "
            "  COALESCE(j.is_encrypted, m.is_encrypted) "
            "FROM sliding_sync_membership_snapshots AS m "
            "INNER JOIN rooms AS r USING (room_id) "
            "LEFT JOIN sliding_sync_joined_rooms AS j "
            "  ON (j.room_id = m.room_id AND m.membership = ?) "
            "WHERE m.forgotten = 0 AND " +
            clause + " AND user_id = ?";

        SqlParams args;
        args.reserve(2 + clause_args.size());
        args.emplace_back(std::string(pcp::api::Membership::JOIN));
        for (auto& a : clause_args) {
          args.push_back(std::move(a));
        }
        args.emplace_back(user_id);

        txn.execute(sql, args);

        std::map<std::string, RoomsForUserSlidingSync> out;
        for (const auto& row : txn.fetchall()) {
          if (row.size() < 10 || sql_is_null(row[0])) {
            continue;
          }
          const auto inst_opt = sql_as_opt_str(row[5]);
          const std::string instance =
              (inst_opt.has_value() && !inst_opt->empty()) ? *inst_opt
                                                           : "master";
          RoomsForUserSlidingSync entry{
              .room_id = sql_as_str(row[0]),
              .sender = sql_as_opt_str(row[1]),
              .membership = sql_as_str(row[2]),
              .event_id = sql_as_opt_str(row[3]),
              .event_pos = pcp::types::PersistedEventPosition(
                  instance, sql_as_int(row[6], 0)),
              .room_version_id = sql_as_str(row[4]),
              .has_known_state = sql_as_bool(row[7], false),
              .room_type = sql_as_opt_str(row[8]),
              .is_encrypted = sql_as_bool(row[9], false),
          };
          out.emplace(entry.room_id, std::move(entry));
        }
        return out;
      });
}

// ============================================================================
// Дата входа, участие (participation) и баны
// ============================================================================

std::set<std::string> RoomMemberWorkerStore::get_rooms_for_user_by_date(
    const std::string& user_id, int64_t from_ts) {
  return db_pool_->run_interaction(
      "_get_rooms_for_user_by_join_date_txn",
      [&](LoggingTransaction& txn) -> std::set<std::string> {
        txn.execute(
            "SELECT rm.room_id "
            "FROM room_memberships AS rm "
            "INNER JOIN events AS e USING (event_id) "
            "WHERE rm.user_id = ? "
            "  AND rm.membership = ? "
            "  AND e.type = ? "
            "  AND e.received_ts >= ?",
            SqlParams{SqlValue(user_id),
                      SqlValue(std::string(pcp::api::Membership::JOIN)),
                      SqlValue(std::string(pcp::api::EventTypes::Member)),
                      SqlValue(from_ts)});

        std::set<std::string> out;
        for (const auto& row : txn.fetchall()) {
          if (!row.empty() && !sql_is_null(row[0])) {
            out.insert(sql_as_str(row[0]));
          }
        }
        return out;
      });
}

void RoomMemberWorkerStore::set_room_participation(const std::string& user_id,
                                                   const std::string& room_id) {
  db_pool_->run_interaction(
      "_set_room_participation_txn", [&](LoggingTransaction& txn) {
        txn.execute(
            "UPDATE room_memberships "
            "SET participant = ? "
            "WHERE event_id IN ("
            "  SELECT event_id FROM local_current_membership "
            "  WHERE user_id = ? AND room_id = ?"
            ") "
            "AND NOT participant",
            SqlParams{SqlValue(true), SqlValue(user_id), SqlValue(room_id)});
      });
}

bool RoomMemberWorkerStore::get_room_participation(const std::string& user_id,
                                                   const std::string& room_id) {
  return db_pool_->run_interaction(
      "_get_room_participation_txn", [&](LoggingTransaction& txn) -> bool {
        txn.execute(
            "SELECT participant "
            "FROM local_current_membership AS l "
            "INNER JOIN room_memberships AS r USING (event_id) "
            "WHERE l.user_id = ? AND l.room_id = ?",
            SqlParams{SqlValue(user_id), SqlValue(room_id)});
        const auto res = txn.fetchone();
        if (!res.has_value() || res->empty()) {
          return false;
        }
        return sql_as_bool((*res)[0], false);
      });
}

std::vector<std::string> RoomMemberWorkerStore::get_ban_event_ids_in_room(
    const std::string& room_id) {
  const auto vals = db_pool_->simple_select_onecol(
      "current_state_events",
      SqlKeyValues{
          {"room_id", SqlValue(room_id)},
          {"type", SqlValue(std::string(pcp::api::EventTypes::Member))},
          {"membership", SqlValue(std::string(pcp::api::Membership::BAN))},
      },
      "event_id",
      "get_ban_event_ids_in_room");

  std::vector<std::string> out;
  out.reserve(vals.size());
  for (const auto& v : vals) {
    if (!sql_is_null(v)) {
      out.push_back(sql_as_str(v));
    }
  }
  return out;
}

// ============================================================================
// RoomMemberBackgroundUpdateStore
// ============================================================================

RoomMemberBackgroundUpdateStore::RoomMemberBackgroundUpdateStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates)
    : SQLBaseStore(std::move(database),
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      updates_(updates) {
  if (updates_ != nullptr) {
    register_background_updates(*updates_);
  }
}

RoomMemberBackgroundUpdateStore::RoomMemberBackgroundUpdateStore(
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
      updates_(updates) {
  if (updates_ != nullptr) {
    register_background_updates(*updates_);
  }
}

RoomMemberBackgroundUpdateStore::RoomMemberBackgroundUpdateStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates)
    : SQLBaseStore(std::move(database),
                   clock,
                   std::move(server_name),
                   std::move(cache_invalidation_stream)),
      updates_(updates) {
  if (updates_ != nullptr) {
    register_background_updates(*updates_);
  }
}

void RoomMemberBackgroundUpdateStore::register_background_updates(
    BackgroundUpdater& updates) {
  updates_ = &updates;

  updates.register_background_update_handler(
      std::string(MEMBERSHIP_PROFILE_UPDATE_NAME),
      [this](const pcp::Json& progress, int64_t batch_size) {
        return this->background_add_membership_profile(progress, batch_size);
      });

  updates.register_background_update_handler(
      std::string(CURRENT_STATE_MEMBERSHIP_UPDATE_NAME),
      [this](const pcp::Json& progress, int64_t batch_size) {
        return this->background_current_state_membership(progress, batch_size);
      });

  updates.register_background_index_update(
      "room_membership_forgotten_idx",
      "room_memberships_user_room_forgotten",
      "room_memberships",
      {"user_id", "room_id"},
      /*where_clause=*/std::string("forgotten = 1"));

  updates.register_background_index_update(
      "room_membership_user_room_index",
      "room_membership_user_room_idx",
      "room_memberships",
      {"user_id", "room_id"});
}

void RoomMemberBackgroundUpdateStore::report_bg_update_progress_txn(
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

void RoomMemberBackgroundUpdateStore::finish_bg_update(
    std::string_view update_name) {
  if (updates_ != nullptr) {
    updates_->end_background_update(update_name);
    return;
  }
  db_pool_->simple_delete(
      "background_updates",
      SqlKeyValues{{"update_name", SqlValue(std::string(update_name))}},
      "end_background_update");
}

int64_t RoomMemberBackgroundUpdateStore::background_add_membership_profile(
    const pcp::Json& progress, int64_t batch_size) {
  auto target_min_opt =
      json_get_opt_int(progress, "target_min_stream_id_inclusive");
  auto max_stream_opt = json_get_opt_int(progress, "max_stream_id_exclusive");

  if (!target_min_opt.has_value()) {
    if (min_stream_order_on_start_.has_value()) {
      target_min_opt = *min_stream_order_on_start_;
    } else {
      const auto val = db_pool_->simple_select_one_onecol(
          "events",
          SqlKeyValues{},
          "MIN(stream_ordering)",
          /*allow_none=*/true,
          "min_stream_ordering_on_start");
      target_min_opt = (val.has_value() && !sql_is_null(*val))
                           ? sql_as_int(*val, 0)
                           : int64_t{0};
    }
  }
  if (!max_stream_opt.has_value()) {
    if (stream_order_on_start_.has_value()) {
      max_stream_opt = *stream_order_on_start_ + 1;
    } else {
      const auto val = db_pool_->simple_select_one_onecol(
          "events",
          SqlKeyValues{},
          "MAX(stream_ordering)",
          /*allow_none=*/true,
          "max_stream_ordering_on_start");
      max_stream_opt = (val.has_value() && !sql_is_null(*val))
                           ? (sql_as_int(*val, 0) + 1)
                           : int64_t{1};
    }
  }

  const int64_t target_min_stream_id = *target_min_opt;
  const int64_t max_stream_id = *max_stream_opt;

  const int64_t result = db_pool_->run_interaction(
      std::string(MEMBERSHIP_PROFILE_UPDATE_NAME),
      [&](LoggingTransaction& txn) -> int64_t {
        txn.execute(
            "SELECT stream_ordering, event_id, events.room_id, event_json.json "
            "FROM events "
            "INNER JOIN event_json USING (event_id) "
            "WHERE ? <= stream_ordering AND stream_ordering < ? "
            "  AND type = ? "
            "ORDER BY stream_ordering DESC "
            "LIMIT ?",
            SqlParams{SqlValue(target_min_stream_id),
                      SqlValue(max_stream_id),
                      SqlValue(std::string(pcp::api::EventTypes::Member)),
                      SqlValue(batch_size)});

        const auto rows = txn.fetchall();
        if (rows.empty()) {
          return 0;
        }

        const int64_t min_stream_id = sql_as_int(rows.back()[0], 0);
        std::vector<SqlParams> to_update;
        to_update.reserve(rows.size());

        for (const auto& row : rows) {
          if (row.size() < 4 || sql_is_null(row[1]) || sql_is_null(row[2]) ||
              sql_is_null(row[3])) {
            continue;
          }
          pcp::Json event_json;
          try {
            event_json = db_to_json(row[3]);
          } catch (const std::exception&) {
            continue;
          }
          if (!event_json.is_object()) {
            continue;
          }
          const auto content_it = event_json.find("content");
          if (content_it == event_json.end() || !content_it->is_object()) {
            continue;
          }
          const pcp::Json& content = *content_it;

          std::optional<std::string> display_name;
          std::optional<std::string> avatar_url;
          if (const auto it = content.find("displayname");
              it != content.end() && it->is_string() &&
              !it->get_ref<const std::string&>().empty()) {
            display_name = it->get<std::string>();
          }
          if (const auto it = content.find("avatar_url");
              it != content.end() && it->is_string() &&
              !it->get_ref<const std::string&>().empty()) {
            avatar_url = it->get<std::string>();
          }

          if (display_name.has_value() || avatar_url.has_value()) {
            to_update.push_back(SqlParams{
                display_name.has_value() ? SqlValue(*display_name)
                                         : SqlValue(SQL_NULL),
                avatar_url.has_value() ? SqlValue(*avatar_url)
                                       : SqlValue(SQL_NULL),
                SqlValue(sql_as_str(row[1])),
                SqlValue(sql_as_str(row[2])),
            });
          }
        }

        if (!to_update.empty()) {
          txn.execute_batch(
              "UPDATE room_memberships SET display_name = ?, avatar_url = ? "
              "WHERE event_id = ? AND room_id = ?",
              to_update);
        }

        report_bg_update_progress_txn(
            txn,
            MEMBERSHIP_PROFILE_UPDATE_NAME,
            pcp::Json{
                {"target_min_stream_id_inclusive", target_min_stream_id},
                {"max_stream_id_exclusive", min_stream_id},
            });

        return static_cast<int64_t>(rows.size());
      });

  if (result == 0) {
    finish_bg_update(MEMBERSHIP_PROFILE_UPDATE_NAME);
  }
  return result;
}

int64_t RoomMemberBackgroundUpdateStore::background_current_state_membership(
    const pcp::Json& progress, int64_t batch_size) {
  const std::string initial_last_room =
      json_get_string(progress, "last_processed_room", "");

  const auto [row_count, finished] = db_pool_->run_interaction(
      "_background_current_state_membership_update",
      [&](LoggingTransaction& txn) -> std::pair<int64_t, bool> {
        std::string last_processed_room = initial_last_room;
        int64_t processed = 0;

        while (processed < batch_size) {
          txn.execute(
              "SELECT MIN(room_id) FROM current_state_events WHERE room_id > ?",
              SqlParams{SqlValue(last_processed_room)});
          const auto row = txn.fetchone();
          if (!row.has_value() || row->empty() || sql_is_null((*row)[0])) {
            return {processed, true};
          }

          const std::string next_room = sql_as_str((*row)[0]);
          if (next_room.empty()) {
            return {processed, true};
          }

          txn.execute(
              "UPDATE current_state_events "
              "SET membership = ("
              "  SELECT membership FROM room_memberships "
              "  WHERE event_id = current_state_events.event_id"
              ") "
              "WHERE room_id = ?",
              SqlParams{SqlValue(next_room)});
          const int64_t updated = txn.rowcount();
          processed += (updated > 0) ? updated : 1;

          last_processed_room = next_room;
        }

        report_bg_update_progress_txn(
            txn,
            CURRENT_STATE_MEMBERSHIP_UPDATE_NAME,
            pcp::Json{{"last_processed_room", last_processed_room}});

        return {processed, false};
      });

  if (finished) {
    finish_bg_update(CURRENT_STATE_MEMBERSHIP_UPDATE_NAME);
  }
  return row_count;
}

// ============================================================================
// RoomMemberStore
// ============================================================================

RoomMemberStore::RoomMemberStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates,
    std::string homeserver_instance_id)
    : SQLBaseStore(database, clock, config, cache_invalidation_stream),
      RoomMemberWorkerStore(database,
                            clock,
                            config,
                            cache_invalidation_stream,
                            std::move(homeserver_instance_id)),
      RoomMemberBackgroundUpdateStore(std::move(database),
                                      clock,
                                      config,
                                      std::move(cache_invalidation_stream),
                                      updates) {}

RoomMemberStore::RoomMemberStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates,
    std::string homeserver_instance_id)
    : SQLBaseStore(database, db_conn, clock, config, cache_invalidation_stream),
      RoomMemberWorkerStore(database,
                            db_conn,
                            clock,
                            config,
                            cache_invalidation_stream,
                            std::move(homeserver_instance_id)),
      RoomMemberBackgroundUpdateStore(std::move(database),
                                      db_conn,
                                      clock,
                                      config,
                                      std::move(cache_invalidation_stream),
                                      updates) {}

RoomMemberStore::RoomMemberStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates,
    std::string homeserver_instance_id)
    : SQLBaseStore(database, clock, server_name, cache_invalidation_stream),
      RoomMemberWorkerStore(database,
                            clock,
                            server_name,
                            cache_invalidation_stream,
                            std::move(homeserver_instance_id)),
      RoomMemberBackgroundUpdateStore(std::move(database),
                                      clock,
                                      std::move(server_name),
                                      std::move(cache_invalidation_stream),
                                      updates) {}

}  // namespace pcp::storage::main
