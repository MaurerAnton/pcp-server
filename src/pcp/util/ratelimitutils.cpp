#include "pcp/util/ratelimitutils.hpp"

namespace pcp::util {

namespace detail {

// Состояние ожидания допуска одного запроса.
struct RateLimitWaitEntry {
  mutable std::mutex mutex;
  std::condition_variable cv;
  bool ready = false;
  bool cancelled = false;
  double enter_time_sec = 0.0;
  std::shared_ptr<DelayedCall> sleep_call;
  std::function<void()> ready_callback;

  // Переводит запись в состояние готовности и возвращает зарегистрированный колбэк (если был).
  std::function<void()> mark_ready() {
    std::function<void()> cb;
    {
      std::lock_guard<std::mutex> lock(mutex);
      if (ready || cancelled) {
        return {};
      }
      ready = true;
      sleep_call.reset();
      cb = std::move(ready_callback);
    }
    cv.notify_all();
    return cb;
  }

  // Отменяет ожидание и возвращает активный таймер сна (если он был) для отмены вне блокировки.
  std::shared_ptr<DelayedCall> mark_cancelled() {
    std::shared_ptr<DelayedCall> pending_sleep;
    {
      std::lock_guard<std::mutex> lock(mutex);
      if (cancelled) {
        return nullptr;
      }
      cancelled = true;
      pending_sleep = std::move(sleep_call);
      ready_callback = nullptr;
    }
    cv.notify_all();
    return pending_sleep;
  }
};

// Потокобезопасные метрики экземпляра FederationRateLimiter.
struct RateLimiterMetricsState {
  mutable std::mutex mutex;
  uint64_t sleep_count = 0;
  uint64_t reject_count = 0;
  RateLimitHistogram queue_wait_seconds;

  void record_sleep() {
    std::lock_guard<std::mutex> lock(mutex);
    ++sleep_count;
  }

  void record_reject() {
    std::lock_guard<std::mutex> lock(mutex);
    ++reject_count;
  }

  void observe_wait(double seconds) {
    std::lock_guard<std::mutex> lock(mutex);
    queue_wait_seconds.observe(seconds);
  }
};

}  // namespace detail

namespace {

// Глобальный реестр активных экземпляров FederationRateLimiter
// (аналог WeakSet _rate_limiter_instances в synapse/util/ratelimitutils.py).
std::mutex g_rate_limiter_instances_mutex;
std::unordered_set<FederationRateLimiter*> g_rate_limiter_instances;

void validate_rate_limit_config(const FederationRateLimitConfig& config) {
  if (config.window_size <= 0) {
    throw std::invalid_argument(
        "FederationRateLimitConfig::window_size must be positive");
  }
  if (config.sleep_delay < 0) {
    throw std::invalid_argument(
        "FederationRateLimitConfig::sleep_delay must be non-negative");
  }
  if (config.concurrent == 0) {
    throw std::invalid_argument(
        "FederationRateLimitConfig::concurrent must be at least 1");
  }
}

}  // namespace

// ============================================================================
// FederationRateLimitConfig
// ============================================================================

pcp::Json FederationRateLimitConfig::to_json() const {
  return pcp::Json{
      {"window_size", window_size},
      {"sleep_limit", sleep_limit},
      {"sleep_delay", sleep_delay},
      {"reject_limit", reject_limit},
      {"concurrent", concurrent},
  };
}

FederationRateLimitConfig FederationRateLimitConfig::from_json(
    const pcp::Json& j) {
  FederationRateLimitConfig cfg;
  if (j.contains("window_size") && !j["window_size"].is_null()) {
    cfg.window_size = j["window_size"].get<int64_t>();
  }
  if (j.contains("sleep_limit") && !j["sleep_limit"].is_null()) {
    cfg.sleep_limit = j["sleep_limit"].get<size_t>();
  }
  if (j.contains("sleep_delay") && !j["sleep_delay"].is_null()) {
    cfg.sleep_delay = j["sleep_delay"].get<int64_t>();
  }
  if (j.contains("reject_limit") && !j["reject_limit"].is_null()) {
    cfg.reject_limit = j["reject_limit"].get<size_t>();
  }
  if (j.contains("concurrent") && !j["concurrent"].is_null()) {
    cfg.concurrent = j["concurrent"].get<size_t>();
  }
  return cfg;
}

// ============================================================================
// RateLimitExceededError и метрики
// ============================================================================

RateLimitExceededError::RateLimitExceededError(std::string limiter_name,
                                               int64_t retry_after_ms)
    : std::runtime_error("Too Many Requests (limiter=" + limiter_name +
                         ", retry_after_ms=" + std::to_string(retry_after_ms) +
                         ")"),
      limiter_name_(std::move(limiter_name)),
      retry_after_ms_(retry_after_ms) {}

void RateLimitHistogram::observe(double seconds) noexcept {
  const double clamped = seconds < 0.0 ? 0.0 : seconds;
  ++count;
  sum += clamped;
  for (size_t i = 0; i < BUCKET_BOUNDS.size(); ++i) {
    if (clamped <= BUCKET_BOUNDS[i]) {
      ++bucket_counts[i];
      return;
    }
  }
  ++bucket_counts.back();
}

pcp::Json RateLimitHistogram::to_json() const {
  pcp::Json buckets = pcp::Json::object();
  for (size_t i = 0; i < BUCKET_BOUNDS.size(); ++i) {
    buckets[std::to_string(BUCKET_BOUNDS[i])] = bucket_counts[i];
  }
  buckets["+Inf"] = bucket_counts.back();
  return pcp::Json{
      {"count", count},
      {"sum", sum},
      {"buckets", std::move(buckets)},
  };
}

pcp::Json RateLimiterMetricsSnapshot::to_json() const {
  return pcp::Json{
      {"sleep_count", sleep_count},
      {"reject_count", reject_count},
      {"sleep_affected_hosts", sleep_affected_hosts},
      {"reject_affected_hosts", reject_affected_hosts},
      {"queue_wait_seconds", queue_wait_seconds.to_json()},
  };
}

// ============================================================================
// RateLimitGuard
// ============================================================================

RateLimitGuard::RateLimitGuard(
    std::string host,
    uint64_t request_id,
    std::shared_ptr<detail::RateLimitWaitEntry> wait_entry,
    std::function<void()> on_exit)
    : host_(std::move(host)),
      request_id_(request_id),
      wait_entry_(std::move(wait_entry)),
      on_exit_(std::move(on_exit)),
      released_(false) {}

RateLimitGuard::~RateLimitGuard() noexcept { release(); }

RateLimitGuard::RateLimitGuard(RateLimitGuard&& other) noexcept
    : host_(std::move(other.host_)),
      request_id_(other.request_id_),
      wait_entry_(std::move(other.wait_entry_)),
      on_exit_(std::move(other.on_exit_)),
      released_(other.released_) {
  other.request_id_ = 0;
  other.released_ = true;
}

RateLimitGuard& RateLimitGuard::operator=(RateLimitGuard&& other) noexcept {
  if (this != &other) {
    release();
    host_ = std::move(other.host_);
    request_id_ = other.request_id_;
    wait_entry_ = std::move(other.wait_entry_);
    on_exit_ = std::move(other.on_exit_);
    released_ = other.released_;
    other.request_id_ = 0;
    other.released_ = true;
  }
  return *this;
}

bool RateLimitGuard::is_ready() const {
  if (!wait_entry_) {
    return true;
  }
  std::lock_guard<std::mutex> lock(wait_entry_->mutex);
  return wait_entry_->ready;
}

bool RateLimitGuard::is_cancelled() const {
  if (!wait_entry_) {
    return false;
  }
  std::lock_guard<std::mutex> lock(wait_entry_->mutex);
  return wait_entry_->cancelled;
}

void RateLimitGuard::wait() {
  if (!wait_entry_) {
    return;
  }
  std::unique_lock<std::mutex> lock(wait_entry_->mutex);
  wait_entry_->cv.wait(lock, [&]() {
    return wait_entry_->ready || wait_entry_->cancelled;
  });
  if (wait_entry_->cancelled && !wait_entry_->ready) {
    throw std::runtime_error("Rate limit wait was cancelled");
  }
}

bool RateLimitGuard::wait_for(std::chrono::milliseconds timeout) {
  if (!wait_entry_) {
    return true;
  }
  std::unique_lock<std::mutex> lock(wait_entry_->mutex);
  const bool done = wait_entry_->cv.wait_for(lock, timeout, [&]() {
    return wait_entry_->ready || wait_entry_->cancelled;
  });
  if (!done) {
    return false;
  }
  if (wait_entry_->cancelled && !wait_entry_->ready) {
    throw std::runtime_error("Rate limit wait was cancelled");
  }
  return wait_entry_->ready;
}

void RateLimitGuard::on_ready(std::function<void()> callback) {
  if (!callback) {
    return;
  }
  if (!wait_entry_) {
    callback();
    return;
  }
  bool run_immediately = false;
  {
    std::lock_guard<std::mutex> lock(wait_entry_->mutex);
    if (wait_entry_->ready) {
      run_immediately = true;
    } else if (!wait_entry_->cancelled) {
      wait_entry_->ready_callback = std::move(callback);
    }
  }
  if (run_immediately) {
    callback();
  }
}

void RateLimitGuard::release() noexcept {
  if (released_) {
    return;
  }
  released_ = true;
  auto exit_fn = std::move(on_exit_);
  if (exit_fn) {
    try {
      exit_fn();
    } catch (...) {
    }
  }
}

// ============================================================================
// PerHostRateLimiter
// ============================================================================

struct PerHostRateLimiter::State {
  using ReadyQueue =
      std::list<std::pair<uint64_t, std::shared_ptr<detail::RateLimitWaitEntry>>>;

  std::string host;
  std::string our_server_name;
  Clock* clock = nullptr;
  std::optional<std::string> metrics_name;
  std::shared_ptr<detail::RateLimiterMetricsState> shared_metrics;

  int64_t window_size = 1000;
  size_t sleep_limit = 10;
  double sleep_sec = 0.5;
  size_t reject_limit = 50;
  size_t concurrent_requests = 3;

  mutable std::mutex mutex;
  uint64_t next_request_id = 1;

  // Запросы, находящиеся в фазе принудительного сна.
  std::unordered_map<uint64_t, std::shared_ptr<detail::RateLimitWaitEntry>>
      sleeping_requests;

  // FIFO-очередь готовых к обработке запросов (аналог OrderedDict в Python).
  ReadyQueue ready_request_queue;
  std::unordered_map<uint64_t, ReadyQueue::iterator> ready_queue_index;

  // Запросы, находящиеся непосредственно в обработке.
  std::unordered_set<uint64_t> current_processing;

  // Временные метки (мс) недавних запросов в пределах window_size.
  std::deque<int64_t> request_times;

  bool should_reject_locked() const noexcept {
    const size_t queue_size =
        ready_request_queue.size() + sleeping_requests.size();
    return queue_size > reject_limit;
  }

  bool should_sleep_locked() const noexcept {
    return request_times.size() > sleep_limit;
  }

  void prune_window_locked(int64_t time_now) {
    std::erase_if(request_times, [time_now, this](int64_t ts) {
      return (time_now - ts) >= window_size;
    });
  }
};

PerHostRateLimiter::PerHostRateLimiter(
    std::string host,
    std::string our_server_name,
    Clock& clock,
    const FederationRateLimitConfig& config,
    std::optional<std::string> metrics_name,
    std::shared_ptr<detail::RateLimiterMetricsState> shared_metrics)
    : state_(std::make_shared<State>()) {
  validate_rate_limit_config(config);
  state_->host = std::move(host);
  state_->our_server_name = std::move(our_server_name);
  state_->clock = &clock;
  state_->metrics_name = std::move(metrics_name);
  state_->shared_metrics = std::move(shared_metrics);
  state_->window_size = config.window_size;
  state_->sleep_limit = config.sleep_limit;
  state_->sleep_sec = static_cast<double>(config.sleep_delay) / 1000.0;
  state_->reject_limit = config.reject_limit;
  state_->concurrent_requests = config.concurrent;
}

PerHostRateLimiter::~PerHostRateLimiter() {
  // При уничтожении отменяем все ожидающие записи, чтобы ни один поток не завис в wait().
  std::vector<std::shared_ptr<DelayedCall>> sleep_calls_to_cancel;
  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    for (auto& [id, entry] : state_->sleeping_requests) {
      if (auto sc = entry->mark_cancelled()) {
        sleep_calls_to_cancel.push_back(std::move(sc));
      }
    }
    state_->sleeping_requests.clear();
    for (auto& [id, entry] : state_->ready_request_queue) {
      entry->mark_cancelled();
    }
    state_->ready_request_queue.clear();
    state_->ready_queue_index.clear();
    state_->current_processing.clear();
  }
  for (auto& sc : sleep_calls_to_cancel) {
    if (sc && sc->active()) {
      try {
        sc->cancel();
      } catch (...) {
      }
    }
  }
}

void PerHostRateLimiter::enqueue_or_admit_locked(
    const std::shared_ptr<State>& state,
    uint64_t request_id,
    const std::shared_ptr<detail::RateLimitWaitEntry>& entry,
    std::function<void()>& callback_to_invoke) {
  if (state->current_processing.size() >= state->concurrent_requests) {
    state->ready_request_queue.emplace_back(request_id, entry);
    auto it = std::prev(state->ready_request_queue.end());
    state->ready_queue_index.emplace(request_id, it);
    return;
  }

  state->current_processing.insert(request_id);
  if (state->shared_metrics) {
    const double waited =
        std::max(0.0, state->clock->time() - entry->enter_time_sec);
    state->shared_metrics->observe_wait(waited);
  }
  callback_to_invoke = entry->mark_ready();
}

RateLimitGuard PerHostRateLimiter::ratelimit() {
  auto entry = std::make_shared<detail::RateLimitWaitEntry>();
  uint64_t request_id = 0;
  bool need_sleep = false;
  double sleep_sec = 0.0;
  std::function<void()> immediate_callback;

  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    const int64_t time_now = state_->clock->time_msec();
    entry->enter_time_sec = state_->clock->time();

    // Удаляем записи старше window_size мс.
    state_->prune_window_locked(time_now);

    // Отклоняем запрос, если число спящих и стоящих в очереди уже превысило reject_limit.
    if (state_->should_reject_locked()) {
      if (state_->shared_metrics) {
        state_->shared_metrics->record_reject();
      }
      const int64_t retry_after_ms =
          state_->sleep_limit > 0
              ? (state_->window_size /
                 static_cast<int64_t>(state_->sleep_limit))
              : state_->window_size;
      throw RateLimitExceededError("rc_federation", retry_after_ms);
    }

    request_id = state_->next_request_id++;
    state_->request_times.push_back(time_now);

    if (state_->should_sleep_locked()) {
      need_sleep = true;
      sleep_sec = state_->sleep_sec;
      if (state_->shared_metrics) {
        state_->shared_metrics->record_sleep();
      }
      state_->sleeping_requests.emplace(request_id, entry);
    } else {
      enqueue_or_admit_locked(state_, request_id, entry, immediate_callback);
    }
  }

  if (need_sleep) {
    std::weak_ptr<State> weak_state = state_;
    auto on_wait_finished = [weak_state, request_id, entry]() {
      auto state = weak_state.lock();
      if (!state) {
        return;
      }
      std::function<void()> ready_cb;
      {
        std::lock_guard<std::mutex> lock(state->mutex);
        auto sleep_it = state->sleeping_requests.find(request_id);
        if (sleep_it == state->sleeping_requests.end()) {
          // Запрос был отменён/освобождён до окончания сна.
          return;
        }
        state->sleeping_requests.erase(sleep_it);

        {
          std::lock_guard<std::mutex> entry_lock(entry->mutex);
          if (entry->cancelled) {
            return;
          }
          entry->sleep_call.reset();
        }

        enqueue_or_admit_locked(state, request_id, entry, ready_cb);
      }
      if (ready_cb) {
        ready_cb();
      }
    };

    try {
      auto sleep_call =
          state_->clock->call_later(sleep_sec, std::move(on_wait_finished), true);
      bool cancel_sleep = false;
      {
        std::lock_guard<std::mutex> entry_lock(entry->mutex);
        if (entry->cancelled) {
          cancel_sleep = true;
        } else {
          entry->sleep_call = sleep_call;
        }
      }
      if (cancel_sleep && sleep_call && sleep_call->active()) {
        try {
          sleep_call->cancel();
        } catch (...) {
        }
      }
    } catch (...) {
      // Если часы уже остановлены — подчищаем sleeping_requests и пробрасываем ошибку.
      std::lock_guard<std::mutex> lock(state_->mutex);
      state_->sleeping_requests.erase(request_id);
      entry->mark_cancelled();
      throw;
    }
  } else if (immediate_callback) {
    immediate_callback();
  }

  std::weak_ptr<State> weak_state = state_;
  auto on_exit = [weak_state, request_id]() {
    if (auto state = weak_state.lock()) {
      PerHostRateLimiter::on_exit_request(state, request_id);
    }
  };

  return RateLimitGuard(state_->host, request_id, std::move(entry),
                        std::move(on_exit));
}

void PerHostRateLimiter::on_exit_request(const std::shared_ptr<State>& state,
                                         uint64_t request_id) {
  std::shared_ptr<DelayedCall> sleep_call_to_cancel;
  bool was_processing = false;

  {
    std::lock_guard<std::mutex> lock(state->mutex);

    // Если запрос вышел на этапе сна — удаляем из sleeping_requests и отменяем таймер.
    auto sleep_it = state->sleeping_requests.find(request_id);
    if (sleep_it != state->sleeping_requests.end()) {
      sleep_call_to_cancel = sleep_it->second->mark_cancelled();
      state->sleeping_requests.erase(sleep_it);
      // Продолжаем на всякий случай очистить очередь/обработку, если вдруг присутствовал.
    }

    // Если запрос вышел, стоя в очереди ожидания — удаляем из ready_request_queue.
    auto queue_idx_it = state->ready_queue_index.find(request_id);
    if (queue_idx_it != state->ready_queue_index.end()) {
      queue_idx_it->second->second->mark_cancelled();
      state->ready_request_queue.erase(queue_idx_it->second);
      state->ready_queue_index.erase(queue_idx_it);
    }

    was_processing = state->current_processing.contains(request_id);
  }

  if (sleep_call_to_cancel && sleep_call_to_cancel->active()) {
    try {
      sleep_call_to_cancel->cancel();
    } catch (...) {
    }
  }

  if (!was_processing) {
    return;
  }

  // Чтобы избежать переполнения стека при синхронном завершении большого числа
  // поставленных в очередь запросов, откладываем запуск следующего запроса на
  // следующий тик часов (аналог self.clock.call_later(Duration(seconds=0), start_next_request)).
  std::weak_ptr<State> weak_state = state;
  auto start_next_request = [weak_state, request_id]() {
    auto s = weak_state.lock();
    if (!s) {
      return;
    }
    std::function<void()> next_ready_cb;
    {
      std::lock_guard<std::mutex> lock(s->mutex);
      // Удаляем завершённый запрос только в момент допуска следующего,
      // чтобы не пропустить лишние запросы сверх concurrent_requests.
      s->current_processing.erase(request_id);

      while (!s->ready_request_queue.empty() &&
             s->current_processing.size() < s->concurrent_requests) {
        auto [next_id, next_entry] = std::move(s->ready_request_queue.front());
        s->ready_request_queue.pop_front();
        s->ready_queue_index.erase(next_id);

        {
          std::lock_guard<std::mutex> entry_lock(next_entry->mutex);
          if (next_entry->cancelled) {
            continue;
          }
        }

        s->current_processing.insert(next_id);
        if (s->shared_metrics) {
          const double waited =
              std::max(0.0, s->clock->time() - next_entry->enter_time_sec);
          s->shared_metrics->observe_wait(waited);
        }
        next_ready_cb = next_entry->mark_ready();
        break;
      }
    }
    if (next_ready_cb) {
      next_ready_cb();
    }
  };

  if (state->clock->is_shutdown()) {
    // Часы уже остановлены: освобождаем слот и отменяем ожидающих без планирования таймера.
    std::lock_guard<std::mutex> lock(state->mutex);
    state->current_processing.erase(request_id);
    for (auto& [id, entry] : state->ready_request_queue) {
      entry->mark_cancelled();
    }
    state->ready_request_queue.clear();
    state->ready_queue_index.clear();
    return;
  }

  try {
    state->clock->call_later(0.0, std::move(start_next_request), true);
  } catch (...) {
    std::lock_guard<std::mutex> lock(state->mutex);
    state->current_processing.erase(request_id);
  }
}

bool PerHostRateLimiter::should_reject() const {
  std::lock_guard<std::mutex> lock(state_->mutex);
  return state_->should_reject_locked();
}

bool PerHostRateLimiter::should_sleep() const {
  std::lock_guard<std::mutex> lock(state_->mutex);
  return state_->should_sleep_locked();
}

size_t PerHostRateLimiter::sleeping_count() const {
  std::lock_guard<std::mutex> lock(state_->mutex);
  return state_->sleeping_requests.size();
}

size_t PerHostRateLimiter::queued_count() const {
  std::lock_guard<std::mutex> lock(state_->mutex);
  return state_->ready_request_queue.size();
}

size_t PerHostRateLimiter::processing_count() const {
  std::lock_guard<std::mutex> lock(state_->mutex);
  return state_->current_processing.size();
}

size_t PerHostRateLimiter::recent_request_count() const {
  std::lock_guard<std::mutex> lock(state_->mutex);
  return state_->request_times.size();
}

const std::string& PerHostRateLimiter::host() const noexcept {
  return state_->host;
}

// ============================================================================
// FederationRateLimiter
// ============================================================================

FederationRateLimiter::FederationRateLimiter(
    std::string our_server_name,
    Clock& clock,
    FederationRateLimitConfig config,
    std::optional<std::string> metrics_name)
    : our_server_name_(std::move(our_server_name)),
      clock_(&clock),
      config_(config),
      metrics_name_(std::move(metrics_name)),
      metrics_state_(std::make_shared<detail::RateLimiterMetricsState>()) {
  validate_rate_limit_config(config_);
  std::lock_guard<std::mutex> lock(g_rate_limiter_instances_mutex);
  g_rate_limiter_instances.insert(this);
}

FederationRateLimiter::~FederationRateLimiter() {
  std::lock_guard<std::mutex> lock(g_rate_limiter_instances_mutex);
  g_rate_limiter_instances.erase(this);
}

RateLimitGuard FederationRateLimiter::ratelimit(const std::string& host) {
  std::shared_ptr<PerHostRateLimiter> host_limiter;
  {
    std::lock_guard<std::mutex> lock(hosts_mutex_);
    auto it = ratelimiters_.find(host);
    if (it == ratelimiters_.end()) {
      host_limiter = std::make_shared<PerHostRateLimiter>(
          host, our_server_name_, *clock_, config_, metrics_name_,
          metrics_state_);
      ratelimiters_.emplace(host, host_limiter);
    } else {
      host_limiter = it->second;
    }
  }
  return host_limiter->ratelimit();
}

size_t FederationRateLimiter::sleep_affected_hosts() const {
  std::vector<std::shared_ptr<PerHostRateLimiter>> limiters;
  {
    std::lock_guard<std::mutex> lock(hosts_mutex_);
    limiters.reserve(ratelimiters_.size());
    for (const auto& [host, limiter] : ratelimiters_) {
      limiters.push_back(limiter);
    }
  }
  size_t count = 0;
  for (const auto& limiter : limiters) {
    if (limiter->should_sleep()) {
      ++count;
    }
  }
  return count;
}

size_t FederationRateLimiter::reject_affected_hosts() const {
  std::vector<std::shared_ptr<PerHostRateLimiter>> limiters;
  {
    std::lock_guard<std::mutex> lock(hosts_mutex_);
    limiters.reserve(ratelimiters_.size());
    for (const auto& [host, limiter] : ratelimiters_) {
      limiters.push_back(limiter);
    }
  }
  size_t count = 0;
  for (const auto& limiter : limiters) {
    if (limiter->should_reject()) {
      ++count;
    }
  }
  return count;
}

RateLimiterMetricsSnapshot FederationRateLimiter::metrics() const {
  RateLimiterMetricsSnapshot snap;
  {
    std::lock_guard<std::mutex> lock(metrics_state_->mutex);
    snap.sleep_count = metrics_state_->sleep_count;
    snap.reject_count = metrics_state_->reject_count;
    snap.queue_wait_seconds = metrics_state_->queue_wait_seconds;
  }
  snap.sleep_affected_hosts = sleep_affected_hosts();
  snap.reject_affected_hosts = reject_affected_hosts();
  return snap;
}

std::shared_ptr<PerHostRateLimiter> FederationRateLimiter::get_host_limiter(
    const std::string& host) const {
  std::lock_guard<std::mutex> lock(hosts_mutex_);
  auto it = ratelimiters_.find(host);
  return it != ratelimiters_.end() ? it->second : nullptr;
}

std::map<std::pair<std::string, std::string>, size_t>
FederationRateLimiter::get_all_sleep_affected_hosts() {
  std::lock_guard<std::mutex> lock(g_rate_limiter_instances_mutex);
  std::map<std::pair<std::string, std::string>, size_t> counts;
  for (const auto* instance : g_rate_limiter_instances) {
    if (instance->metrics_name_.has_value() &&
        !instance->metrics_name_->empty()) {
      counts[{*instance->metrics_name_, instance->our_server_name_}] =
          instance->sleep_affected_hosts();
    }
  }
  return counts;
}

std::map<std::pair<std::string, std::string>, size_t>
FederationRateLimiter::get_all_reject_affected_hosts() {
  std::lock_guard<std::mutex> lock(g_rate_limiter_instances_mutex);
  std::map<std::pair<std::string, std::string>, size_t> counts;
  for (const auto* instance : g_rate_limiter_instances) {
    if (instance->metrics_name_.has_value() &&
        !instance->metrics_name_->empty()) {
      counts[{*instance->metrics_name_, instance->our_server_name_}] =
          instance->reject_affected_hosts();
    }
  }
  return counts;
}

}  // namespace pcp::util
