#include "pcp/util/wheel_timer.hpp"

namespace pcp::util {

namespace detail {

void validate_wheel_timer_bucket_size(int64_t bucket_size_ms) {
  if (bucket_size_ms <= 0) {
    throw std::invalid_argument(
        "WheelTimer bucket_size_ms must be strictly positive");
  }
}

void log_wheel_timer_stale_warning(int64_t min_key, int64_t now_key) {
  std::cerr << "[pcp::util::WheelTimer] Inserting into a wheel timer that "
               "hasn't been read from recently (min_key="
            << min_key << ", now_key=" << now_key << ")\n";
}

}  // namespace detail

template class WheelTimer<std::string>;
template class WheelTimer<int64_t>;
template class WheelTimer<uint64_t>;

}  // namespace pcp::util
