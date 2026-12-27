#include "pcp/util/retryutils.hpp"

#include <random>

namespace pcp::util {

namespace {

double random_retry_jitter() {
  thread_local std::mt19937_64 rng{std::random_device{}()};
  std::uniform_real_distribution<double> dist(RETRY_JITTER_MIN,
                                              RETRY_JITTER_MAX);
  return dist(rng);
}

std::string build_not_retrying_message(int64_t retry_last_ts,
                                       int64_t retry_interval,
                                       const std::string& destination) {
  return "Not retrying server " + destination +
         " because we tried it recently retry_last_ts=" +
         std::to_string(retry_last_ts) +
         " and we won't check for another retry_interval=" +
         std::to_string(retry_interval) + "ms.";
}

}  // namespace

// ============================================================================
// DestinationRetryTimings и RetryConfig
// ============================================================================

pcp::Json DestinationRetryTimings::to_json() const {
  return pcp::Json{
      {"failure_ts", failure_ts},
      {"retry_last_ts", retry_last_ts},
      {"retry_interval", retry_interval},
  };
}

DestinationRetryTimings DestinationRetryTimings::from_json(const pcp::Json& j) {
  DestinationRetryTimings timings;
  if (j.contains("failure_ts") && !j["failure_ts"].is_null()) {
    timings.failure_ts = j["failure_ts"].get<int64_t>();
  }
  if (j.contains("retry_last_ts") && !j["retry_last_ts"].is_null()) {
    timings.retry_last_ts = j["retry_last_ts"].get<int64_t>();
  }
  if (j.contains("retry_interval") && !j["retry_interval"].is_null()) {
    timings.retry_interval = j["retry_interval"].get<int64_t>();
  }
  return timings;
}

pcp::Json RetryConfig::to_json() const {
  return pcp::Json{
      {"destination_min_retry_interval_ms", destination_min_retry_interval_ms},
      {"destination_retry_multiplier", destination_retry_multiplier},
      {"destination_max_retry_interval_ms", destination_max_retry_interval_ms},
  };
}

RetryConfig RetryConfig::from_json(const pcp::Json& j) {
  RetryConfig cfg;
  if (j.contains("destination_min_retry_interval_ms") &&
      !j["destination_min_retry_interval_ms"].is_null()) {
    cfg.destination_min_retry_interval_ms =
        j["destination_min_retry_interval_ms"].get<int64_t>();
  }
  if (j.contains("destination_retry_multiplier") &&
      !j["destination_retry_multiplier"].is_null()) {
    cfg.destination_retry_multiplier =
        j["destination_retry_multiplier"].get<double>();
  }
  if (j.contains("destination_max_retry_interval_ms") &&
      !j["destination_max_retry_interval_ms"].is_null()) {
    cfg.destination_max_retry_interval_ms = std::min(
        j["destination_max_retry_interval_ms"].get<int64_t>(),
        MAX_RETRY_INTERVAL_HARD_LIMIT_MS);
  }
  return cfg;
}

// ============================================================================
// Исключения
// ============================================================================

NotRetryingDestination::NotRetryingDestination(int64_t retry_last_ts,
                                               int64_t retry_interval,
                                               std::string destination)
    : std::runtime_error(build_not_retrying_message(
          retry_last_ts, retry_interval, destination)),
      retry_last_ts_(retry_last_ts),
      retry_interval_(retry_interval),
      destination_(std::move(destination)) {}

HttpCodeException::HttpCodeException(int code, std::string message)
    : std::runtime_error(message), code_(code), message_(std::move(message)) {}

// ============================================================================
// RetryTimingsStore и InMemoryRetryTimingsStore
// ============================================================================

std::unordered_map<std::string, std::optional<DestinationRetryTimings>>
RetryTimingsStore::get_destination_retry_timings_batch(
    const std::vector<std::string>& destinations) {
  std::unordered_map<std::string, std::optional<DestinationRetryTimings>>
      result;
  result.reserve(destinations.size());
  for (const auto& dest : destinations) {
    result.emplace(dest, get_destination_retry_timings(dest));
  }
  return result;
}

std::optional<DestinationRetryTimings>
InMemoryRetryTimingsStore::get_destination_retry_timings(
    const std::string& destination) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = rows_.find(destination);
  if (it == rows_.end()) {
    return std::nullopt;
  }
  // Точная семантика _get_destination_retry_timings из transactions.py:
  // возвращаем тайминги только если retry_last_ts != 0.
  if (it->second.retry_last_ts == 0) {
    return std::nullopt;
  }
  return DestinationRetryTimings{
      it->second.failure_ts.value_or(0),
      it->second.retry_last_ts,
      it->second.retry_interval,
  };
}

std::unordered_map<std::string, std::optional<DestinationRetryTimings>>
InMemoryRetryTimingsStore::get_destination_retry_timings_batch(
    const std::vector<std::string>& destinations) {
  std::lock_guard<std::mutex> lock(mutex_);
  std::unordered_map<std::string, std::optional<DestinationRetryTimings>>
      result;
  result.reserve(destinations.size());
  for (const auto& dest : destinations) {
    auto it = rows_.find(dest);
    if (it != rows_.end() && it->second.retry_last_ts != 0) {
      result.emplace(
          dest,
          DestinationRetryTimings{
              it->second.failure_ts.value_or(0),
              it->second.retry_last_ts,
              it->second.retry_interval,
          });
    } else {
      result.emplace(dest, std::nullopt);
    }
  }
  return result;
}

void InMemoryRetryTimingsStore::set_destination_retry_timings(
    const std::string& destination,
    std::optional<int64_t> failure_ts,
    int64_t retry_last_ts,
    int64_t retry_interval) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = rows_.find(destination);
  if (it == rows_.end()) {
    rows_.emplace(destination, Row{failure_ts, retry_last_ts, retry_interval});
    return;
  }

  // Точное условие ON CONFLICT DO UPDATE из _set_destination_retry_timings_txn в transactions.py.
  const bool should_update = (retry_interval == 0) || (retry_last_ts == 0) ||
                             (it->second.retry_interval == 0) ||
                             (it->second.retry_interval < retry_interval) ||
                             (it->second.retry_last_ts < retry_last_ts);
  if (should_update) {
    it->second.failure_ts = failure_ts;
    it->second.retry_last_ts = retry_last_ts;
    it->second.retry_interval = retry_interval;
  }
}

void InMemoryRetryTimingsStore::clear() {
  std::lock_guard<std::mutex> lock(mutex_);
  rows_.clear();
}

size_t InMemoryRetryTimingsStore::size() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return rows_.size();
}

// ============================================================================
// Вспомогательные функции backoff и классификации кодов
// ============================================================================

bool is_valid_error_code(int status_code,
                         bool backoff_on_404,
                         bool backoff_on_all_error_codes) noexcept {
  // Точная логика synapse/util/retryutils.py (строки 254-263).
  if (backoff_on_all_error_codes) {
    return false;
  }
  if (status_code == 404 && backoff_on_404) {
    return false;
  }
  if (status_code == 401 || status_code == 429) {
    return false;
  }
  if (status_code < 500) {
    return true;
  }
  return false;
}

int64_t calculate_next_retry_interval(
    int64_t current_retry_interval_ms,
    const RetryConfig& config,
    std::optional<double> jitter_override) {
  const int64_t effective_max = std::min(config.destination_max_retry_interval_ms,
                                         MAX_RETRY_INTERVAL_HARD_LIMIT_MS);
  if (current_retry_interval_ms <= 0) {
    return std::min(config.destination_min_retry_interval_ms, effective_max);
  }

  const double jitter =
      jitter_override.has_value() ? *jitter_override : random_retry_jitter();
  const double scaled = static_cast<double>(current_retry_interval_ms) *
                        config.destination_retry_multiplier * jitter;

  if (!std::isfinite(scaled) || scaled >= static_cast<double>(effective_max)) {
    return effective_max;
  }
  if (scaled <= 0.0) {
    return 0;
  }
  const int64_t next_interval = static_cast<int64_t>(scaled);
  return std::min(next_interval, effective_max);
}

// ============================================================================
// RetryDestinationLimiter::Scope
// ============================================================================

RetryDestinationLimiter::Scope::Scope(RetryDestinationLimiter& limiter)
    : limiter_(&limiter),
      initial_uncaught_(std::uncaught_exceptions()),
      finished_(false) {}

RetryDestinationLimiter::Scope::~Scope() {
  if (finished_ || limiter_ == nullptr) {
    return;
  }
  try {
    if (std::uncaught_exceptions() > initial_uncaught_) {
      limiter_->record_failure("uncaught exception in RetryLimiter scope");
    } else {
      limiter_->record_success();
    }
  } catch (...) {
  }
}

RetryDestinationLimiter::Scope::Scope(Scope&& other) noexcept
    : limiter_(other.limiter_),
      initial_uncaught_(other.initial_uncaught_),
      finished_(other.finished_) {
  other.limiter_ = nullptr;
  other.finished_ = true;
}

RetryDestinationLimiter::Scope& RetryDestinationLimiter::Scope::operator=(
    Scope&& other) noexcept {
  if (this != &other) {
    if (!finished_ && limiter_ != nullptr) {
      try {
        limiter_->record_success();
      } catch (...) {
      }
    }
    limiter_ = other.limiter_;
    initial_uncaught_ = other.initial_uncaught_;
    finished_ = other.finished_;
    other.limiter_ = nullptr;
    other.finished_ = true;
  }
  return *this;
}

void RetryDestinationLimiter::Scope::finish_success() {
  if (!finished_ && limiter_ != nullptr) {
    finished_ = true;
    limiter_->record_success();
  }
}

void RetryDestinationLimiter::Scope::finish_http_error(
    int status_code, const std::string& error_desc) {
  if (!finished_ && limiter_ != nullptr) {
    finished_ = true;
    limiter_->record_http_error(status_code, error_desc);
  }
}

void RetryDestinationLimiter::Scope::finish_failure(
    const std::string& error_desc) {
  if (!finished_ && limiter_ != nullptr) {
    finished_ = true;
    limiter_->record_failure(error_desc);
  }
}

// ============================================================================
// RetryDestinationLimiter
// ============================================================================

RetryDestinationLimiter::RetryDestinationLimiter(
    std::string destination,
    std::string our_server_name,
    Clock& clock,
    RetryTimingsStore& store,
    std::optional<int64_t> failure_ts,
    int64_t retry_interval,
    RetryConfig config,
    bool backoff_on_404,
    bool backoff_on_failure,
    bool backoff_on_all_error_codes,
    RemoteServerUpCallback on_notify_remote_server_up,
    RemoteServerUpCallback on_replication_remote_server_up,
    BackgroundRunner background_runner,
    ExceptionCodeExtractor exception_code_extractor)
    : destination_(std::move(destination)),
      our_server_name_(std::move(our_server_name)),
      clock_(&clock),
      store_(&store),
      failure_ts_(failure_ts),
      retry_interval_(retry_interval),
      config_(config),
      backoff_on_404_(backoff_on_404),
      backoff_on_failure_(backoff_on_failure),
      backoff_on_all_error_codes_(backoff_on_all_error_codes),
      on_notify_remote_server_up_(std::move(on_notify_remote_server_up)),
      on_replication_remote_server_up_(
          std::move(on_replication_remote_server_up)),
      background_runner_(std::move(background_runner)),
      exception_code_extractor_(std::move(exception_code_extractor)) {
  config_.destination_max_retry_interval_ms =
      std::min(config_.destination_max_retry_interval_ms,
               MAX_RETRY_INTERVAL_HARD_LIMIT_MS);
}

void RetryDestinationLimiter::record_success() {
  finish_request(/*success=*/true, /*valid_err_code=*/true, "");
}

void RetryDestinationLimiter::record_http_error(int status_code,
                                                const std::string& error_desc) {
  const bool valid_err =
      is_valid_error_code(status_code, backoff_on_404_,
                          backoff_on_all_error_codes_);
  finish_request(/*success=*/false, valid_err,
                 error_desc.empty()
                     ? ("HTTP " + std::to_string(status_code))
                     : error_desc);
}

void RetryDestinationLimiter::record_failure(const std::string& error_desc) {
  finish_request(/*success=*/false, /*valid_err_code=*/false, error_desc);
}

void RetryDestinationLimiter::record_exception(std::exception_ptr eptr) {
  if (!eptr) {
    record_success();
    return;
  }

  std::string err_desc;
  std::optional<int> extracted_code;

  if (exception_code_extractor_) {
    extracted_code = exception_code_extractor_(eptr);
  }

  try {
    std::rethrow_exception(eptr);
  } catch (const HttpCodeException& ex) {
    if (!extracted_code.has_value()) {
      extracted_code = ex.code();
    }
    err_desc = ex.what();
  } catch (const std::exception& ex) {
    err_desc = ex.what();
  } catch (...) {
    err_desc = "unknown exception";
  }

  if (extracted_code.has_value()) {
    record_http_error(*extracted_code, err_desc);
  } else {
    record_failure(err_desc);
  }
}

void RetryDestinationLimiter::finish_request(bool success,
                                             bool valid_err_code,
                                             const std::string& error_desc) {
  // Флаг, был ли сервер ранее в состоянии сбоя (эквивалент bool(self.failure_ts)).
  const bool previously_failing =
      failure_ts_.has_value() && (*failure_ts_ != 0);

  int64_t retry_last_ts = 0;

  if (success) {
    // Соединение успешно; если backoff не активен, обновлять хранилище не нужно.
    if (retry_interval_ == 0) {
      return;
    }
    failure_ts_.reset();
    retry_last_ts = 0;
    retry_interval_ = 0;
  } else if (valid_err_code) {
    // Получен допустимый HTTP-код ошибки (<500, кроме 401/429 и опционально 404).
    // Таймеры backoff при этом не сбрасываются и не увеличиваются.
    return;
  } else if (!backoff_on_failure_) {
    return;
  } else {
    // Не удалось установить соединение — вычисляем новый интервал backoff.
    retry_interval_ = calculate_next_retry_interval(retry_interval_, config_);
    retry_last_ts = clock_->time_msec();

    if (!failure_ts_.has_value()) {
      failure_ts_ = retry_last_ts;
    }
    (void)error_desc;
  }

  const bool currently_failing =
      failure_ts_.has_value() && (*failure_ts_ != 0);

  // Снимаем значения по значению для безопасного асинхронного сохранения.
  RetryTimingsStore* store = store_;
  std::string destination = destination_;
  std::optional<int64_t> failure_ts_snapshot = failure_ts_;
  int64_t retry_interval_snapshot = retry_interval_;
  RemoteServerUpCallback notifier_cb = on_notify_remote_server_up_;
  RemoteServerUpCallback replication_cb = on_replication_remote_server_up_;

  auto store_retry_timings =
      [store, destination = std::move(destination), failure_ts_snapshot,
       retry_last_ts, retry_interval_snapshot, previously_failing,
       currently_failing, notifier_cb = std::move(notifier_cb),
       replication_cb = std::move(replication_cb)]() mutable {
        try {
          store->set_destination_retry_timings(destination, failure_ts_snapshot,
                                               retry_last_ts,
                                               retry_interval_snapshot);

          // Если сервер раньше был недоступен, а теперь восстановился — уведомляем подписчиков.
          if (previously_failing && !currently_failing) {
            if (notifier_cb) {
              notifier_cb(destination);
            }
            if (replication_cb) {
              replication_cb(destination);
            }
          }
        } catch (const std::exception& ex) {
          std::cerr << "[pcp::util::RetryDestinationLimiter] Failed to store "
                       "destination_retry_timings: "
                    << ex.what() << "\n";
        } catch (...) {
          std::cerr << "[pcp::util::RetryDestinationLimiter] Failed to store "
                       "destination_retry_timings: unknown error\n";
        }
      };

  if (background_runner_) {
    background_runner_("store_retry_timings", std::move(store_retry_timings));
  } else {
    store_retry_timings();
  }
}

// ============================================================================
// Фабрики и фильтрация
// ============================================================================

RetryDestinationLimiter get_retry_limiter(const RetryLimiterOptions& options) {
  if (options.clock == nullptr) {
    throw std::invalid_argument("get_retry_limiter: clock must not be null");
  }
  if (options.store == nullptr) {
    throw std::invalid_argument("get_retry_limiter: store must not be null");
  }

  std::optional<int64_t> failure_ts;
  int64_t retry_last_ts = 0;
  int64_t retry_interval = 0;

  const auto retry_timings =
      options.store->get_destination_retry_timings(options.destination);
  if (retry_timings.has_value()) {
    failure_ts = retry_timings->failure_ts;
    retry_last_ts = retry_timings->retry_last_ts;
    retry_interval = retry_timings->retry_interval;

    const int64_t now = options.clock->time_msec();
    // Проверка retry_last_ts + retry_interval > now без риска переполнения int64_t.
    if (!options.ignore_backoff && retry_interval > (now - retry_last_ts)) {
      throw NotRetryingDestination(retry_last_ts, retry_interval,
                                   options.destination);
    }
  }

  // Если игнорируем backoff, то не должны увеличивать интервал при новом сбое.
  const bool backoff_on_failure = !options.ignore_backoff;

  return RetryDestinationLimiter(
      options.destination, options.our_server_name, *options.clock,
      *options.store, failure_ts, retry_interval, options.config,
      options.backoff_on_404, backoff_on_failure,
      options.backoff_on_all_error_codes, options.on_notify_remote_server_up,
      options.on_replication_remote_server_up, options.background_runner,
      options.exception_code_extractor);
}

RetryDestinationLimiter get_retry_limiter(
    const std::string& destination,
    const std::string& our_server_name,
    Clock& clock,
    RetryTimingsStore& store,
    bool ignore_backoff,
    const RetryConfig& config,
    bool backoff_on_404,
    bool backoff_on_all_error_codes,
    RemoteServerUpCallback on_notify_remote_server_up,
    RemoteServerUpCallback on_replication_remote_server_up,
    BackgroundRunner background_runner,
    ExceptionCodeExtractor exception_code_extractor) {
  RetryLimiterOptions opts;
  opts.destination = destination;
  opts.our_server_name = our_server_name;
  opts.clock = &clock;
  opts.store = &store;
  opts.config = config;
  opts.ignore_backoff = ignore_backoff;
  opts.backoff_on_404 = backoff_on_404;
  opts.backoff_on_all_error_codes = backoff_on_all_error_codes;
  opts.on_notify_remote_server_up = std::move(on_notify_remote_server_up);
  opts.on_replication_remote_server_up =
      std::move(on_replication_remote_server_up);
  opts.background_runner = std::move(background_runner);
  opts.exception_code_extractor = std::move(exception_code_extractor);
  return get_retry_limiter(opts);
}

std::vector<std::string> filter_destinations_by_retry_limiter(
    const std::vector<std::string>& destinations,
    const Clock& clock,
    RetryTimingsStore& store,
    int64_t retry_due_within_ms) {
  if (destinations.empty()) {
    return {};
  }

  const auto retry_timings =
      store.get_destination_retry_timings_batch(destinations);
  const int64_t now = clock.time_msec();
  const int64_t deadline = now + retry_due_within_ms;

  std::vector<std::string> ready_destinations;
  ready_destinations.reserve(destinations.size());

  for (const auto& dest : destinations) {
    auto it = retry_timings.find(dest);
    if (it == retry_timings.end() || !it->second.has_value()) {
      ready_destinations.push_back(dest);
      continue;
    }
    const auto& timings = *it->second;
    // Эквивалент timings.retry_last_ts + timings.retry_interval <= now + retry_due_within_ms.
    if (timings.retry_interval <= (deadline - timings.retry_last_ts)) {
      ready_destinations.push_back(dest);
    }
  }

  return ready_destinations;
}

}  // namespace pcp::util
