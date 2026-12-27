#include "pcp/util/caches/deferred_cache.hpp"

#include <algorithm>

namespace pcp::util::caches {

pcp::metrics::Gauge& cache_pending_metric() {
  static pcp::metrics::Gauge gauge(
      "synapse_util_caches_cache_pending",
      "Number of lookups currently pending for this cache",
      {"name", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

namespace detail {

void log_response_cache_miss(const std::string& cache_name, const std::string& key_repr) {
  pcp::logging::get_logger("synapse.util.caches.response_cache")
      ->debugf("[%s]: no cached result for [%s], calculating new one",
               cache_name.c_str(),
               key_repr.c_str());
}

void log_response_cache_hit(const std::string& cache_name,
                            const std::string& key_repr,
                            bool completed) {
  auto log = pcp::logging::get_logger("synapse.util.caches.response_cache");
  if (completed) {
    log->infof("[%s]: using completed cached result for [%s]",
               cache_name.c_str(),
               key_repr.c_str());
  } else {
    log->infof("[%s]: using incomplete cached result for [%s]",
               cache_name.c_str(),
               key_repr.c_str());
  }
}

}  // namespace detail

// ============================================================================
// Валидация параметров дескрипторов кэша (_CacheDescriptorBase / DeferredCacheDescriptor)
// ============================================================================

std::size_t validate_cache_descriptor_config(const CacheDescriptorValidation& cfg) {
  if (cfg.has_kwonly_args) {
    throw std::invalid_argument(
        "_CacheDescriptorBase does not support keyword-only arguments.");
  }

  const bool has_cache_context_param =
      std::find(cfg.param_names.begin(), cfg.param_names.end(), "cache_context") !=
      cfg.param_names.end();

  if (has_cache_context_param && !cfg.cache_context) {
    throw std::invalid_argument(
        "Cannot have a 'cache_context' arg without setting cache_context=True");
  }
  if (!has_cache_context_param && cfg.cache_context) {
    throw std::invalid_argument(
        "Cannot have cache_context=True without having an arg named `cache_context`");
  }

  if (cfg.num_args.has_value() && cfg.uncached_args.has_value()) {
    throw std::invalid_argument("Cannot provide both num_args and uncached_args");
  }

  std::size_t effective_num_args = 0;
  if (cfg.num_args.has_value()) {
    effective_num_args = *cfg.num_args;
  } else {
    // Вычитаем `self` (и `cache_context`, если он включён).
    const std::size_t overhead = cfg.cache_context ? 2 : 1;
    effective_num_args =
        (cfg.param_names.size() >= overhead) ? (cfg.param_names.size() - overhead) : 0;
  }

  if (cfg.param_names.size() < effective_num_args + 1) {
    throw std::invalid_argument(
        "Not enough explicit positional arguments to key off for cached function");
  }

  for (std::size_t i = 1; i < effective_num_args + 1; ++i) {
    if (cfg.param_names[i] == "cache_context") {
      throw std::invalid_argument(
          "cache_context arg cannot be included among the cache keys");
    }
  }

  if (cfg.tree && effective_num_args < 2) {
    throw std::runtime_error(
        "tree=True is nonsensical for cached functions with a single parameter");
  }

  return effective_num_args;
}

// ============================================================================
// CacheContext — глобальный дедуплицируемый реестр слабых ссылок (_CacheContext)
// ============================================================================

namespace {

struct CacheContextKey {
  std::uintptr_t cache_id = 0;
  std::string key_id;

  bool operator==(const CacheContextKey& other) const noexcept = default;
};

struct CacheContextKeyHash {
  std::size_t operator()(const CacheContextKey& k) const noexcept {
    return hash_combine(std::hash<std::uintptr_t>{}(k.cache_id),
                        std::hash<std::string>{}(k.key_id));
  }
};

struct CacheContextRegistry {
  std::mutex mutex;
  std::unordered_map<CacheContextKey, std::weak_ptr<CacheContext>, CacheContextKeyHash>
      entries;
};

CacheContextRegistry& cache_context_registry() {
  static CacheContextRegistry reg;
  return reg;
}

}  // namespace

CacheContext::CacheContext(std::uintptr_t cache_id,
                           std::string key_id,
                           std::function<void()> invalidate_fn)
    : cache_id_(cache_id),
      key_id_(std::move(key_id)),
      invalidate_fn_(std::move(invalidate_fn)) {}

CacheContext::~CacheContext() {
  auto& reg = cache_context_registry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  const CacheContextKey map_key{cache_id_, key_id_};
  auto it = reg.entries.find(map_key);
  if (it != reg.entries.end() && it->second.expired()) {
    reg.entries.erase(it);
  }
}

std::shared_ptr<CacheContext> CacheContext::get_instance(
    std::uintptr_t cache_id,
    const std::string& key_id,
    std::function<void()> invalidate_fn) {
  auto& reg = cache_context_registry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  const CacheContextKey map_key{cache_id, key_id};
  auto it = reg.entries.find(map_key);
  if (it != reg.entries.end()) {
    if (auto existing = it->second.lock()) {
      return existing;
    }
  }

  std::shared_ptr<CacheContext> created(
      new CacheContext(cache_id, key_id, std::move(invalidate_fn)));
  reg.entries[map_key] = created;
  return created;
}

void CacheContext::invalidate() const {
  if (invalidate_fn_) {
    invalidate_fn_();
  }
}

InvalidationCallback CacheContext::as_invalidation_callback() const {
  auto self = shared_from_this();
  return InvalidationCallback(
      [self]() { self->invalidate(); },
      reinterpret_cast<std::uintptr_t>(this));
}

// Явные инстанциации для часто используемых специализаций.
template class ObservableDeferred<std::string>;
template class ObservableDeferred<pcp::Json>;
template class DeferredCache<std::string, std::string>;
template class DeferredCache<std::string, pcp::Json>;
template class ResponseCache<std::string, pcp::Json>;
template class CachedCall<std::string>;
template class RetryOnExceptionCachedCall<std::string>;

}  // namespace pcp::util::caches
