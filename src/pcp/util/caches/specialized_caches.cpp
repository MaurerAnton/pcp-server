#include "pcp/util/caches/specialized_caches.hpp"

namespace pcp::util::caches {

namespace detail {

void validate_expiring_cache_options(bool iterable, bool has_size_callback) {
  if (iterable && has_size_callback) {
    throw std::invalid_argument("`iterable` and `size_callback` are exclusive");
  }
}

void log_expiring_cache_prune(const std::string& cache_name,
                              std::size_t before_len,
                              std::size_t after_len) {
  pcp::logging::get_logger("synapse.util.caches.expiringcache")
      ->debugf("[%s] _prune_cache before: %zu, after len: %zu",
               cache_name.c_str(),
               before_len,
               after_len);
}

void enforce_cache_thread(std::mutex& thread_mutex,
                          std::optional<std::thread::id>& expected_thread) {
  const auto current = std::this_thread::get_id();
  std::lock_guard<std::mutex> lock(thread_mutex);
  if (!expected_thread.has_value()) {
    expected_thread = current;
  } else if (*expected_thread != current) {
    throw std::runtime_error("Cache objects can only be accessed from the main thread");
  }
}

double default_ttl_timer() noexcept { return pcp::metrics::unix_time_seconds(); }

}  // namespace detail

// Явные инстанциации для часто используемых специализированных кэшей.
template class TreeCache<std::string, std::string>;
template class TreeCache<pcp::Json, std::string>;
template class ExpiringCache<std::string, std::string>;
template class ExpiringCache<std::string, pcp::Json>;
template class TtlCache<std::string, std::string>;
template class TtlCache<std::string, pcp::Json>;
template class DictionaryCache<std::string, std::string, std::string>;

}  // namespace pcp::util::caches
