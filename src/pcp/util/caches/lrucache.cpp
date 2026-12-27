#include "pcp/util/caches/lrucache.hpp"

#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/metrics/system_metrics.hpp"

#include <cctype>
#include <cmath>
#include <cstdlib>
#include <limits>

extern char** environ;

namespace pcp::util::caches {

namespace {

constexpr std::string_view CACHE_ENV_PREFIX = "SYNAPSE_CACHE_FACTOR";

std::atomic<bool> g_track_memory_usage{false};
std::atomic<bool> g_use_global_lru_list{false};

// Читает коэффициент по умолчанию из SYNAPSE_CACHE_FACTOR (или 0.5).
double read_initial_default_factor() noexcept {
  const char* env_val = std::getenv("SYNAPSE_CACHE_FACTOR");
  if (env_val != nullptr && *env_val != '\0') {
    char* end = nullptr;
    const double parsed = std::strtod(env_val, &end);
    if (end != env_val && std::isfinite(parsed) && parsed >= 0.0) {
      return parsed;
    }
  }
  return DEFAULT_CACHE_FACTOR;
}

}  // namespace

// ============================================================================
// EvictionReason & TRACK_MEMORY_USAGE
// ============================================================================

std::string_view eviction_reason_name(EvictionReason reason) noexcept {
  switch (reason) {
    case EvictionReason::Size:
      return "size";
    case EvictionReason::Time:
      return "time";
    case EvictionReason::Invalidation:
      return "invalidation";
  }
  return "size";
}

bool track_memory_usage() noexcept {
  return g_track_memory_usage.load(std::memory_order_acquire);
}

void set_track_memory_usage(bool enabled) noexcept {
  g_track_memory_usage.store(enabled, std::memory_order_release);
}

// ============================================================================
// Глобальный реестр коэффициентов и динамического изменения размеров кэшей
// ============================================================================

struct ResizableCacheGuard::Slot {
  mutable std::mutex slot_mutex;
  bool alive = true;
  std::function<void(double)> callback;
};

namespace {

struct ResizableCacheRegistryState {
  mutable std::mutex mutex;
  double default_factor = read_initial_default_factor();
  CacheFactorProvider factor_provider;
  std::unordered_map<std::string, std::vector<std::weak_ptr<ResizableCacheGuard::Slot>>>
      callback_caches;
  std::unordered_map<std::string, std::vector<std::weak_ptr<ResizableCache>>> object_caches;
};

ResizableCacheRegistryState& resizable_registry() {
  static ResizableCacheRegistryState state;
  return state;
}

}  // namespace

std::string canonicalise_cache_name(std::string_view cache_name) {
  // Точный перевод `re.sub(r"[^A-Za-z_1-9]", "", cache_name).lower()` из synapse/config/cache.py.
  std::string out;
  out.reserve(cache_name.size());
  for (unsigned char ch : cache_name) {
    if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || ch == '_' ||
        (ch >= '1' && ch <= '9')) {
      out.push_back(static_cast<char>(std::tolower(ch)));
    }
  }
  return out;
}

double get_default_cache_factor() noexcept {
  auto& reg = resizable_registry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  return reg.default_factor;
}

void set_default_cache_factor(double factor) noexcept {
  auto& reg = resizable_registry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  reg.default_factor = factor;
}

void set_cache_factor_provider(CacheFactorProvider provider) {
  auto& reg = resizable_registry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  reg.factor_provider = std::move(provider);
}

std::optional<double> lookup_configured_cache_factor(std::string_view cache_name) {
  CacheFactorProvider provider;
  {
    auto& reg = resizable_registry();
    std::lock_guard<std::mutex> lock(reg.mutex);
    provider = reg.factor_provider;
  }
  if (!provider) {
    return std::nullopt;
  }
  return provider(canonicalise_cache_name(cache_name));
}

std::unordered_map<std::string, double> load_env_cache_factors() {
  std::unordered_map<std::string, double> result;
  if (environ == nullptr) {
    return result;
  }
  const std::string prefix = std::string(CACHE_ENV_PREFIX) + "_";
  for (char** env = environ; *env != nullptr; ++env) {
    std::string_view entry(*env);
    const std::size_t eq = entry.find('=');
    if (eq == std::string_view::npos) {
      continue;
    }
    const std::string_view key = entry.substr(0, eq);
    if (!key.starts_with(prefix)) {
      continue;
    }
    const std::string_view raw_val = entry.substr(eq + 1);
    std::string val_str(raw_val);
    char* end = nullptr;
    const double parsed = std::strtod(val_str.c_str(), &end);
    if (end != val_str.c_str() && *end == '\0' && std::isfinite(parsed)) {
      const std::string canonical = canonicalise_cache_name(key.substr(prefix.size()));
      result[canonical] = parsed;
    }
  }
  return result;
}

ResizableCacheGuard::ResizableCacheGuard(std::shared_ptr<Slot> slot) noexcept
    : slot_(std::move(slot)) {}

ResizableCacheGuard::~ResizableCacheGuard() { reset(); }

ResizableCacheGuard::ResizableCacheGuard(ResizableCacheGuard&& other) noexcept
    : slot_(std::move(other.slot_)) {}

ResizableCacheGuard& ResizableCacheGuard::operator=(ResizableCacheGuard&& other) noexcept {
  if (this != &other) {
    reset();
    slot_ = std::move(other.slot_);
  }
  return *this;
}

void ResizableCacheGuard::reset() noexcept {
  if (!slot_) {
    return;
  }
  {
    std::lock_guard<std::mutex> lock(slot_->slot_mutex);
    slot_->alive = false;
    slot_->callback = nullptr;
  }
  slot_.reset();
}

ResizableCacheGuard register_resizable_cache_callback(
    const std::string& cache_name, std::function<void(double)> callback) {
  const std::string canonical = canonicalise_cache_name(cache_name);
  auto slot = std::make_shared<ResizableCacheGuard::Slot>();
  slot->callback = std::move(callback);

  CacheFactorProvider provider;
  {
    auto& reg = resizable_registry();
    std::lock_guard<std::mutex> lock(reg.mutex);
    auto& entries = reg.callback_caches[canonical];
    std::erase_if(entries, [](const auto& wp) { return wp.expired(); });
    entries.push_back(slot);
    provider = reg.factor_provider;
  }

  // Если конфигурация уже прочитана, сразу применяем целевой коэффициент.
  if (provider) {
    const double factor = provider(canonical);
    std::lock_guard<std::mutex> slot_lock(slot->slot_mutex);
    if (slot->alive && slot->callback) {
      slot->callback(factor);
    }
  }

  return ResizableCacheGuard(std::move(slot));
}

void add_resizable_cache(const std::string& cache_name,
                         std::weak_ptr<ResizableCache> cache) {
  const std::string canonical = canonicalise_cache_name(cache_name);
  CacheFactorProvider provider;
  {
    auto& reg = resizable_registry();
    std::lock_guard<std::mutex> lock(reg.mutex);
    auto& entries = reg.object_caches[canonical];
    std::erase_if(entries, [](const auto& wp) { return wp.expired(); });
    entries.push_back(cache);
    provider = reg.factor_provider;
  }

  if (provider) {
    if (auto locked = cache.lock()) {
      locked->set_cache_factor(provider(canonical));
    }
  }
}

void resize_all_caches(
    double global_factor,
    const std::unordered_map<std::string, double>& per_cache_factors) {
  // Канонизируем индивидуальные факторы, как в CacheConfig.read_config.
  std::unordered_map<std::string, double> canonical_factors;
  canonical_factors.reserve(per_cache_factors.size());
  for (const auto& [name, factor] : per_cache_factors) {
    canonical_factors[canonicalise_cache_name(name)] = factor;
  }

  auto lookup_factor = [canonical_factors, global_factor](
                           const std::string& canonical_name) -> double {
    auto it = canonical_factors.find(canonical_name);
    return (it != canonical_factors.end()) ? it->second : global_factor;
  };

  std::vector<std::pair<std::shared_ptr<ResizableCacheGuard::Slot>, double>> live_slots;
  std::vector<std::pair<std::shared_ptr<ResizableCache>, double>> live_objects;

  {
    auto& reg = resizable_registry();
    std::lock_guard<std::mutex> lock(reg.mutex);
    reg.default_factor = global_factor;
    reg.factor_provider = lookup_factor;

    for (auto it = reg.callback_caches.begin(); it != reg.callback_caches.end();) {
      const double factor = lookup_factor(it->first);
      auto& vec = it->second;
      std::erase_if(vec, [&](const auto& wp) {
        if (auto sp = wp.lock()) {
          live_slots.emplace_back(std::move(sp), factor);
          return false;
        }
        return true;
      });
      if (vec.empty()) {
        it = reg.callback_caches.erase(it);
      } else {
        ++it;
      }
    }

    for (auto it = reg.object_caches.begin(); it != reg.object_caches.end();) {
      const double factor = lookup_factor(it->first);
      auto& vec = it->second;
      std::erase_if(vec, [&](const auto& wp) {
        if (auto sp = wp.lock()) {
          live_objects.emplace_back(std::move(sp), factor);
          return false;
        }
        return true;
      });
      if (vec.empty()) {
        it = reg.object_caches.erase(it);
      } else {
        ++it;
      }
    }
  }

  // Вызываем set_cache_factor вне глобального мьютекса реестра для исключения дедлоков.
  for (auto& [slot, factor] : live_slots) {
    std::lock_guard<std::mutex> slot_lock(slot->slot_mutex);
    if (slot->alive && slot->callback) {
      slot->callback(factor);
    }
  }
  for (auto& [obj, factor] : live_objects) {
    obj->set_cache_factor(factor);
  }
}

void reset_cache_properties_for_testing() {
  auto& reg = resizable_registry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  reg.default_factor = read_initial_default_factor();
  reg.factor_provider = nullptr;
  reg.callback_caches.clear();
  reg.object_caches.clear();
}

// ============================================================================
// DynamicCollectorRegistry & CacheMetric
// ============================================================================

DynamicCollectorRegistry::DynamicCollectorRegistry()
    : cache_size_("synapse_util_caches_cache_size",
                  "",
                  {"name", std::string(pcp::metrics::SERVER_NAME_LABEL)},
                  &inner_registry_),
      cache_hits_("synapse_util_caches_cache_hits",
                  "",
                  {"name", std::string(pcp::metrics::SERVER_NAME_LABEL)},
                  &inner_registry_),
      cache_evicted_("synapse_util_caches_cache_evicted_size",
                     "",
                     {"name", "reason", std::string(pcp::metrics::SERVER_NAME_LABEL)},
                     &inner_registry_),
      cache_total_("synapse_util_caches_cache",
                   "",
                   {"name", std::string(pcp::metrics::SERVER_NAME_LABEL)},
                   &inner_registry_),
      cache_max_size_("synapse_util_caches_cache_max_size",
                      "",
                      {"name", std::string(pcp::metrics::SERVER_NAME_LABEL)},
                      &inner_registry_),
      cache_memory_usage_("synapse_util_caches_cache_size_bytes",
                          "Estimated memory usage of the caches",
                          {"name", std::string(pcp::metrics::SERVER_NAME_LABEL)},
                          &inner_registry_),
      response_cache_size_("synapse_util_caches_response_cache_size",
                           "",
                           {"name", std::string(pcp::metrics::SERVER_NAME_LABEL)},
                           &inner_registry_),
      response_cache_hits_("synapse_util_caches_response_cache_hits",
                           "",
                           {"name", std::string(pcp::metrics::SERVER_NAME_LABEL)},
                           &inner_registry_),
      response_cache_evicted_("synapse_util_caches_response_cache_evicted_size",
                              "",
                              {"name", "reason", std::string(pcp::metrics::SERVER_NAME_LABEL)},
                              &inner_registry_),
      response_cache_total_("synapse_util_caches_response_cache",
                            "",
                            {"name", std::string(pcp::metrics::SERVER_NAME_LABEL)},
                            &inner_registry_) {}

void DynamicCollectorRegistry::register_hook(const std::string& server_name,
                                             const std::string& metric_name,
                                             PreUpdateHook hook) {
  bool duplicate = false;
  {
    std::lock_guard<std::mutex> lock(hooks_mutex_);
    auto& server_hooks = server_name_to_pre_update_hooks_[server_name];
    duplicate = (server_hooks.find(metric_name) != server_hooks.end());
    server_hooks[metric_name] = std::move(hook);
  }
  if (duplicate) {
    pcp::logging::get_logger("synapse.util.metrics")
        ->errorf("Metric named %s already registered for server %s",
                 metric_name.c_str(),
                 server_name.c_str());
  }
}

void DynamicCollectorRegistry::unregister_hook(const std::string& server_name,
                                               const std::string& metric_name) {
  std::lock_guard<std::mutex> lock(hooks_mutex_);
  auto srv_it = server_name_to_pre_update_hooks_.find(server_name);
  if (srv_it == server_name_to_pre_update_hooks_.end()) {
    return;
  }
  srv_it->second.erase(metric_name);
  if (srv_it->second.empty()) {
    server_name_to_pre_update_hooks_.erase(srv_it);
  }
}

void DynamicCollectorRegistry::unregister_hooks_for_homeserver(
    const std::string& server_name) {
  std::lock_guard<std::mutex> lock(hooks_mutex_);
  server_name_to_pre_update_hooks_.erase(server_name);
}

std::vector<pcp::metrics::MetricFamily> DynamicCollectorRegistry::collect() {
  std::vector<PreUpdateHook> hooks_snapshot;
  {
    std::lock_guard<std::mutex> lock(hooks_mutex_);
    for (const auto& srv_entry : server_name_to_pre_update_hooks_) {
      for (const auto& hook_entry : srv_entry.second) {
        if (hook_entry.second) {
          hooks_snapshot.push_back(hook_entry.second);
        }
      }
    }
  }

  for (const auto& hook : hooks_snapshot) {
    hook();
  }

  return inner_registry_.collect();
}

void DynamicCollectorRegistry::clear_for_testing() {
  {
    std::lock_guard<std::mutex> lock(hooks_mutex_);
    server_name_to_pre_update_hooks_.clear();
  }
  cache_size_.clear();
  cache_hits_.clear();
  cache_evicted_.clear();
  cache_total_.clear();
  cache_max_size_.clear();
  cache_memory_usage_.clear();
  response_cache_size_.clear();
  response_cache_hits_.clear();
  response_cache_evicted_.clear();
  response_cache_total_.clear();
}

std::shared_ptr<DynamicCollectorRegistry> cache_metric_registry() {
  static std::shared_ptr<DynamicCollectorRegistry> registry = []() {
    auto reg = std::make_shared<DynamicCollectorRegistry>();
    pcp::metrics::MetricsRegistry::instance().register_collector(reg);
    return reg;
  }();
  return registry;
}

CacheMetric::CacheMetric(std::string cache_type,
                         std::string cache_name,
                         std::string server_name,
                         SizeProvider size_provider,
                         MaxSizeProvider max_size_provider,
                         CollectCallback collect_callback)
    : cache_type_(std::move(cache_type)),
      cache_name_(std::move(cache_name)),
      server_name_(std::move(server_name)),
      metric_key_("cache_" + cache_type_ + "_" + cache_name_ + "_" + server_name_),
      size_provider_(std::move(size_provider)),
      max_size_provider_(std::move(max_size_provider)),
      collect_callback_(std::move(collect_callback)) {
  for (auto& counter : evictions_) {
    counter.store(0, std::memory_order_relaxed);
  }
}

CacheMetric::~CacheMetric() { detach(); }

void CacheMetric::inc_memory_usage(std::int64_t memory) noexcept {
  has_memory_usage_.store(true, std::memory_order_release);
  memory_usage_.fetch_add(memory, std::memory_order_relaxed);
}

void CacheMetric::dec_memory_usage(std::int64_t memory) noexcept {
  memory_usage_.fetch_sub(memory, std::memory_order_relaxed);
}

void CacheMetric::clear_memory_usage() noexcept {
  if (has_memory_usage_.load(std::memory_order_acquire)) {
    memory_usage_.store(0, std::memory_order_relaxed);
  }
}

std::optional<std::int64_t> CacheMetric::memory_usage() const noexcept {
  if (!has_memory_usage_.load(std::memory_order_acquire)) {
    return std::nullopt;
  }
  return memory_usage_.load(std::memory_order_relaxed);
}

void CacheMetric::collect() {
  try {
    std::lock_guard<std::mutex> lock(lifecycle_mutex_);
    if (detached_) {
      return;
    }

    auto reg = cache_metric_registry();
    const double current_size =
        size_provider_ ? static_cast<double>(size_provider_()) : 0.0;
    const std::int64_t cur_hits = hits();
    const std::int64_t cur_misses = misses();
    const pcp::metrics::LabelValues base_labels = {cache_name_, server_name_};

    if (cache_type_ == "response_cache") {
      reg->response_cache_size_gauge().labels(base_labels).set(current_size);
      reg->response_cache_hits_gauge().labels(base_labels).set(static_cast<double>(cur_hits));
      for (EvictionReason reason :
           {EvictionReason::Size, EvictionReason::Time, EvictionReason::Invalidation}) {
        reg->response_cache_evicted_gauge()
            .labels(pcp::metrics::LabelValues{cache_name_, std::string(eviction_reason_name(reason)), server_name_})
            .set(static_cast<double>(evictions(reason)));
      }
      reg->response_cache_total_gauge()
          .labels(base_labels)
          .set(static_cast<double>(cur_hits + cur_misses));
    } else {
      reg->cache_size_gauge().labels(base_labels).set(current_size);
      reg->cache_hits_gauge().labels(base_labels).set(static_cast<double>(cur_hits));
      for (EvictionReason reason :
           {EvictionReason::Size, EvictionReason::Time, EvictionReason::Invalidation}) {
        reg->cache_evicted_gauge()
            .labels(pcp::metrics::LabelValues{cache_name_, std::string(eviction_reason_name(reason)), server_name_})
            .set(static_cast<double>(evictions(reason)));
      }
      reg->cache_total_gauge()
          .labels(base_labels)
          .set(static_cast<double>(cur_hits + cur_misses));

      if (max_size_provider_) {
        const auto max_sz = max_size_provider_();
        if (max_sz.has_value() && *max_sz > 0) {
          reg->cache_max_size_gauge()
              .labels(base_labels)
              .set(static_cast<double>(*max_sz));
        }
      }

      if (track_memory_usage()) {
        const auto mem = memory_usage();
        reg->cache_memory_usage_gauge()
            .labels(base_labels)
            .set(static_cast<double>(mem.value_or(0)));
      }
    }

    if (collect_callback_) {
      collect_callback_();
    }
  } catch (const std::exception& ex) {
    pcp::logging::get_logger("synapse.util.caches")
        ->warningf("Error calculating metrics for %s: %s", cache_name_.c_str(), ex.what());
    throw;
  }
}

void CacheMetric::detach() {
  {
    std::lock_guard<std::mutex> lock(lifecycle_mutex_);
    if (detached_) {
      return;
    }
    detached_ = true;
    size_provider_ = nullptr;
    max_size_provider_ = nullptr;
    collect_callback_ = nullptr;
  }
  cache_metric_registry()->unregister_hook(server_name_, metric_key_);
}

std::shared_ptr<CacheMetric> register_cache(
    const std::string& cache_type,
    const std::string& cache_name,
    const std::string& server_name,
    CacheMetric::SizeProvider size_provider,
    CacheMetric::MaxSizeProvider max_size_provider,
    CacheMetric::CollectCallback collect_callback,
    std::weak_ptr<ResizableCache> resizable_cache) {
  if (!resizable_cache.expired()) {
    add_resizable_cache(cache_name, std::move(resizable_cache));
  }

  auto metric = std::make_shared<CacheMetric>(cache_type,
                                              cache_name,
                                              server_name,
                                              std::move(size_provider),
                                              std::move(max_size_provider),
                                              std::move(collect_callback));
  const std::string metric_name =
      "cache_" + cache_type + "_" + cache_name + "_" + server_name;
  std::weak_ptr<CacheMetric> weak_metric = metric;
  cache_metric_registry()->register_hook(server_name, metric_name, [weak_metric]() {
    if (auto sp = weak_metric.lock()) {
      sp->collect();
    }
  });
  return metric;
}

// ============================================================================
// Интернирование строк и JSON-словарей (intern_string / intern_dict)
// ============================================================================

const std::unordered_set<std::string>& known_event_keys() {
  static const std::unordered_set<std::string> keys = {
      "auth_events",
      "content",
      "depth",
      "event_id",
      "hashes",
      "origin",
      "origin_server_ts",
      "prev_events",
      "room_id",
      "sender",
      "signatures",
      "state_key",
      "type",
      "unsigned",
      "user_id",
  };
  return keys;
}

namespace {

bool is_ascii_string(std::string_view s) noexcept {
  for (unsigned char ch : s) {
    if (ch >= 0x80U) {
      return false;
    }
  }
  return true;
}

struct StringInternPool {
  std::mutex mutex;
  std::unordered_set<std::string> pool;
};

StringInternPool& intern_pool() {
  static StringInternPool pool;
  return pool;
}

bool should_intern_value_for_key(std::string_view key) noexcept {
  return key == "event_id" || key == "room_id" || key == "sender" || key == "user_id" ||
         key == "type" || key == "state_key";
}

}  // namespace

std::string intern_string(const std::string& str) {
  if (!is_ascii_string(str)) {
    return str;
  }
  auto& p = intern_pool();
  std::lock_guard<std::mutex> lock(p.mutex);
  const auto res = p.pool.insert(str);
  return *res.first;
}

std::optional<std::string> intern_string(const std::optional<std::string>& str) {
  if (!str.has_value()) {
    return std::nullopt;
  }
  return intern_string(*str);
}

pcp::Json intern_dict(const pcp::Json& dictionary) {
  if (!dictionary.is_object()) {
    return dictionary;
  }
  const auto& known = known_event_keys();
  pcp::Json result = pcp::Json::object();
  for (auto it = dictionary.begin(); it != dictionary.end(); ++it) {
    auto known_it = known.find(it.key());
    const std::string& out_key = (known_it != known.end()) ? *known_it : it.key();
    if (should_intern_value_for_key(out_key) && it.value().is_string()) {
      result[out_key] = intern_string(it.value().get_ref<const std::string&>());
    } else {
      result[out_key] = it.value();
    }
  }
  return result;
}

// ============================================================================
// Глобальный список LRU-записей и фоновая очистка по TTL / jemalloc
// ============================================================================

bool use_global_lru_list() noexcept {
  return g_use_global_lru_list.load(std::memory_order_acquire);
}

void set_use_global_lru_list(bool enabled) noexcept {
  g_use_global_lru_list.store(enabled, std::memory_order_release);
}

GlobalLruList::GlobalLruList() {
  root_.prev = &root_;
  root_.next = &root_;
}

GlobalLruList& GlobalLruList::instance() {
  static GlobalLruList inst;
  return inst;
}

void GlobalLruList::unlink_locked(GlobalLruNode* node) noexcept {
  if (node == nullptr || !node->is_linked() || node == &root_) {
    return;
  }
  node->prev->next = node->next;
  node->next->prev = node->prev;
  node->prev = nullptr;
  node->next = nullptr;
  if (count_ > 0) {
    --count_;
  }
}

void GlobalLruList::link_after_root_locked(GlobalLruNode* node) noexcept {
  GlobalLruNode* first = root_.next;
  node->prev = &root_;
  node->next = first;
  root_.next = node;
  first->prev = node;
  ++count_;
}

void GlobalLruList::insert_front(GlobalLruNode* node, std::int64_t now_secs) {
  if (node == nullptr) {
    return;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  if (node->is_linked()) {
    unlink_locked(node);
  }
  node->last_access_ts_secs = now_secs;
  link_after_root_locked(node);
}

void GlobalLruList::move_to_front(GlobalLruNode* node, std::int64_t now_secs) {
  if (node == nullptr) {
    return;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  if (!node->is_linked()) {
    return;
  }
  node->last_access_ts_secs = now_secs;
  if (root_.next != node) {
    unlink_locked(node);
    link_after_root_locked(node);
  }
}

void GlobalLruList::remove(GlobalLruNode* node) {
  if (node == nullptr) {
    return;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  unlink_locked(node);
}

std::size_t GlobalLruList::size() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return count_;
}

std::size_t GlobalLruList::expire_old_entries(
    const std::string& server_name,
    pcp::util::Clock& clock,
    double expiry_seconds,
    const std::optional<CacheAutotuneConfig>& autotune_config) {
  auto result = pcp::metrics::run_as_background_process(
      "LruCache._expire_old_entries", server_name, [&]() -> std::size_t {
        auto log = pcp::logging::get_logger("synapse.util.caches.lrucache");

        std::size_t max_cache_memory_usage = 0;
        std::size_t target_cache_memory_usage = 0;
        double min_cache_ttl_secs = 0.0;
        if (autotune_config.has_value()) {
          max_cache_memory_usage = autotune_config->max_cache_memory_usage;
          target_cache_memory_usage = autotune_config->target_cache_memory_usage;
          min_cache_ttl_secs =
              static_cast<double>(autotune_config->min_cache_ttl_ms) / 1000.0;
        }

        const std::int64_t now = static_cast<std::int64_t>(clock.time());
        std::size_t dropped = 0;
        log->debug("Searching for stale caches");

        bool evicting_due_to_memory = false;
        auto jemalloc_interface = pcp::metrics::get_jemalloc_stats();
        if (jemalloc_interface && autotune_config.has_value()) {
          try {
            jemalloc_interface->refresh_stats();
            const std::size_t mem_usage = jemalloc_interface->get_stat("allocated");
            if (mem_usage > max_cache_memory_usage) {
              log->info("Begin memory-based cache eviction.");
              evicting_due_to_memory = true;
            }
          } catch (...) {
            log->warning(
                "Unable to read allocated memory, skipping memory-based cache eviction.");
          }
        }

        while (true) {
          std::function<void()> drop_cb;
          std::int64_t node_last_access = 0;

          {
            std::lock_guard<std::mutex> lock(mutex_);
            GlobalLruNode* node = root_.prev;
            if (node == &root_ || node == nullptr) {
              break;
            }

            node_last_access = node->last_access_ts_secs;

            // Если запись ещё не устарела и нет вытеснения по памяти — завершаем обход.
            if (static_cast<double>(node_last_access) >
                    static_cast<double>(now) - expiry_seconds &&
                !evicting_due_to_memory) {
              break;
            }

            // При вытеснении по памяти не трогаем записи моложе min_cache_ttl.
            if (evicting_due_to_memory &&
                static_cast<double>(now - node_last_access) < min_cache_ttl_secs) {
              break;
            }

            // Отвязываем узел из глобального списка под mutex_ и выполняем drop вне замка,
            // чтобы избежать циклической блокировки с mutex_ конкретного LruCache.
            drop_cb = node->drop_callback;
            unlink_locked(node);
          }

          if (drop_cb) {
            drop_cb();
          }

          // Периодически перепроверяем jemalloc при вытеснении по памяти.
          if (jemalloc_interface && evicting_due_to_memory && ((dropped + 1) % 100 == 0)) {
            try {
              jemalloc_interface->refresh_stats();
              const std::size_t mem_usage = jemalloc_interface->get_stat("allocated");
              if (mem_usage < target_cache_memory_usage) {
                evicting_due_to_memory = false;
                log->info("Stop memory-based cache eviction.");
              }
            } catch (...) {
              log->warning(
                  "Unable to read allocated memory, this may affect memory-based cache "
                  "eviction.");
              evicting_due_to_memory = false;
            }
          }

          // Уступаем управление каждые 10 000 вытесненных записей (как в lrucache.py).
          if ((dropped + 1) % 10000 == 0) {
            log->debug("Waiting during drop");
            if (static_cast<double>(node_last_access) >
                static_cast<double>(now) - expiry_seconds) {
              clock.sleep(0.5);
            } else {
              clock.sleep(0.0);
            }
            log->debug("Waking during drop");
          }

          ++dropped;
        }

        log->infof("Dropped %zu items from caches", dropped);
        return dropped;
      });

  return result.value_or(0);
}

std::size_t expire_old_lru_entries(
    const std::string& server_name,
    pcp::util::Clock& clock,
    double expiry_seconds,
    const std::optional<CacheAutotuneConfig>& autotune_config) {
  return GlobalLruList::instance().expire_old_entries(
      server_name, clock, expiry_seconds, autotune_config);
}

std::shared_ptr<pcp::util::LoopingCall> setup_expire_lru_cache_entries(
    const std::string& server_name,
    pcp::util::Clock& clock,
    std::optional<std::int64_t> expiry_time_msec,
    std::optional<CacheAutotuneConfig> autotune_config) {
  const bool has_expiry = expiry_time_msec.has_value() && *expiry_time_msec > 0;
  if (!has_expiry && !autotune_config.has_value()) {
    return nullptr;
  }

  auto log = pcp::logging::get_logger("synapse.util.caches.lrucache");
  double expiry_time_secs = std::numeric_limits<double>::infinity();
  if (has_expiry) {
    expiry_time_secs = static_cast<double>(*expiry_time_msec) / 1000.0;
    log->infof("Expiring LRU caches after %lld seconds",
               static_cast<long long>(expiry_time_secs));
  }

  set_use_global_lru_list(true);

  return clock.looping_call(
      [server_name, &clock, expiry_time_secs, autotune_config]() {
        expire_old_lru_entries(server_name, clock, expiry_time_secs, autotune_config);
      },
      pcp::util::Duration::from_seconds(30).as_secs());
}

// Явные инстанциации для часто используемых специализаций LruCache.
template class LruCache<std::string, std::string>;
template class LruCache<std::string, pcp::Json>;
template class LruCache<std::string, std::int64_t>;
template class LruCache<std::int64_t, std::string>;

}  // namespace pcp::util::caches
