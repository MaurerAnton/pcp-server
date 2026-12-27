#include "pcp/util/async_helpers.hpp"

#include <sstream>

namespace pcp::util {

namespace {

std::string format_timeout_message(double timeout_sec) {
  std::ostringstream oss;
  oss << "Timed out after " << timeout_sec << "s";
  return oss.str();
}

}  // namespace

// ============================================================================
// TimeoutError и DelayCancellation
// ============================================================================

TimeoutError::TimeoutError(const std::string& message)
    : std::runtime_error(message) {}

TimeoutError::TimeoutError(double timeout_sec)
    : std::runtime_error(format_timeout_message(timeout_sec)),
      timeout_sec_(timeout_sec) {}

DelayCancellation::DelayCancellation(CancellationToken token) noexcept
    : token_(std::move(token)) {}

// ============================================================================
// ReadWriteLock
// ============================================================================

struct ReadWriteLock::WaitNode {
  Deferred<void> done_deferred;
};

struct ReadWriteLock::State {
  mutable std::mutex mutex;
  std::unordered_map<std::string, std::unordered_set<std::shared_ptr<WaitNode>>>
      key_to_current_readers;
  std::unordered_map<std::string, std::shared_ptr<WaitNode>>
      key_to_current_writer;
};

ReadWriteLock::ReadGuard::ReadGuard(std::shared_ptr<State> state,
                                    std::string key,
                                    std::shared_ptr<WaitNode> node)
    : state_(std::move(state)),
      key_(std::move(key)),
      node_(std::move(node)),
      held_(true) {}

ReadWriteLock::ReadGuard::~ReadGuard() noexcept { release(); }

ReadWriteLock::ReadGuard::ReadGuard(ReadGuard&& other) noexcept
    : state_(std::move(other.state_)),
      key_(std::move(other.key_)),
      node_(std::move(other.node_)),
      held_(other.held_) {
  other.held_ = false;
}

ReadWriteLock::ReadGuard& ReadWriteLock::ReadGuard::operator=(
    ReadGuard&& other) noexcept {
  if (this != &other) {
    release();
    state_ = std::move(other.state_);
    key_ = std::move(other.key_);
    node_ = std::move(other.node_);
    held_ = other.held_;
    other.held_ = false;
  }
  return *this;
}

void ReadWriteLock::ReadGuard::release() noexcept {
  if (!held_ || !state_) {
    return;
  }
  held_ = false;
  ReadWriteLock::finish_reader(state_, key_, node_);
  node_.reset();
  state_.reset();
}

ReadWriteLock::WriteGuard::WriteGuard(std::shared_ptr<State> state,
                                      std::string key,
                                      std::shared_ptr<WaitNode> node)
    : state_(std::move(state)),
      key_(std::move(key)),
      node_(std::move(node)),
      held_(true) {}

ReadWriteLock::WriteGuard::~WriteGuard() noexcept { release(); }

ReadWriteLock::WriteGuard::WriteGuard(WriteGuard&& other) noexcept
    : state_(std::move(other.state_)),
      key_(std::move(other.key_)),
      node_(std::move(other.node_)),
      held_(other.held_) {
  other.held_ = false;
}

ReadWriteLock::WriteGuard& ReadWriteLock::WriteGuard::operator=(
    WriteGuard&& other) noexcept {
  if (this != &other) {
    release();
    state_ = std::move(other.state_);
    key_ = std::move(other.key_);
    node_ = std::move(other.node_);
    held_ = other.held_;
    other.held_ = false;
  }
  return *this;
}

void ReadWriteLock::WriteGuard::release() noexcept {
  if (!held_ || !state_) {
    return;
  }
  held_ = false;
  ReadWriteLock::finish_writer(state_, key_, node_);
  node_.reset();
  state_.reset();
}

ReadWriteLock::ReadWriteLock() : state_(std::make_shared<State>()) {}

void ReadWriteLock::finish_reader(const std::shared_ptr<State>& state,
                                  const std::string& key,
                                  const std::shared_ptr<WaitNode>& node) noexcept {
  if (!state || !node) {
    return;
  }
  {
    pcp::logging::PreserveLoggingContext preserve;
    node->done_deferred.try_callback();
  }
  std::lock_guard<std::mutex> lock(state->mutex);
  auto it = state->key_to_current_readers.find(key);
  if (it != state->key_to_current_readers.end()) {
    it->second.erase(node);
    if (it->second.empty()) {
      state->key_to_current_readers.erase(it);
    }
  }
}

void ReadWriteLock::finish_writer(const std::shared_ptr<State>& state,
                                  const std::string& key,
                                  const std::shared_ptr<WaitNode>& node) noexcept {
  if (!state || !node) {
    return;
  }
  {
    pcp::logging::PreserveLoggingContext preserve;
    node->done_deferred.try_callback();
  }
  std::lock_guard<std::mutex> lock(state->mutex);
  auto it = state->key_to_current_writer.find(key);
  if (it != state->key_to_current_writer.end() && it->second == node) {
    state->key_to_current_writer.erase(it);
  }
}

ReadWriteLock::ReadGuard ReadWriteLock::read(const std::string& key,
                                             CancellationToken cancel_token) {
  auto new_node = std::make_shared<WaitNode>();
  std::shared_ptr<WaitNode> curr_writer;

  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    state_->key_to_current_readers[key].insert(new_node);
    auto wit = state_->key_to_current_writer.find(key);
    if (wit != state_->key_to_current_writer.end()) {
      curr_writer = wit->second;
    }
  }

  try {
    if (curr_writer) {
      // Отмена читателя не должна отменять чужой Deferred писателя (stop_cancellation).
      Deferred<void> waiter = stop_cancellation(curr_writer->done_deferred);
      auto cancel_guard = cancel_token.on_cancel_scoped(
          [waiter]() mutable { waiter.cancel(); });
      pcp::logging::yield_context_around([&]() { waiter.wait(); });
    } else {
      cancel_token.throw_if_cancelled();
    }
  } catch (...) {
    finish_reader(state_, key, new_node);
    throw;
  }

  return ReadGuard(state_, key, std::move(new_node));
}

ReadWriteLock::WriteGuard ReadWriteLock::write(const std::string& key,
                                               CancellationToken cancel_token) {
  auto new_node = std::make_shared<WaitNode>();
  std::vector<Deferred<void>> to_wait_on;

  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    auto rit = state_->key_to_current_readers.find(key);
    if (rit != state_->key_to_current_readers.end()) {
      to_wait_on.reserve(rit->second.size() + 1);
      for (const auto& reader_node : rit->second) {
        to_wait_on.push_back(reader_node->done_deferred);
      }
      // Очищаем список текущих читателей, поскольку новый писатель уже ждёт их всех.
      state_->key_to_current_readers.erase(rit);
    }

    auto wit = state_->key_to_current_writer.find(key);
    if (wit != state_->key_to_current_writer.end()) {
      to_wait_on.push_back(wit->second->done_deferred);
    }
    state_->key_to_current_writer[key] = new_node;
  }

  try {
    if (!to_wait_on.empty()) {
      // Писатель обязан дождаться освобождения всех предшественников перед тем,
      // как сам освободит очередь при отмене (delay_cancellation).
      Deferred<void> all_prev = delay_cancellation(gather_results(std::move(to_wait_on)));
      auto cancel_guard = cancel_token.on_cancel_scoped(
          [all_prev]() mutable { all_prev.cancel(); });
      pcp::logging::yield_context_around([&]() { all_prev.wait(); });
    } else {
      cancel_token.throw_if_cancelled();
    }
  } catch (...) {
    finish_writer(state_, key, new_node);
    throw;
  }

  return WriteGuard(state_, key, std::move(new_node));
}

Deferred<std::shared_ptr<ReadWriteLock::ReadGuard>> ReadWriteLock::read_deferred(
    const std::string& key) {
  auto new_node = std::make_shared<WaitNode>();
  std::shared_ptr<WaitNode> curr_writer;

  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    state_->key_to_current_readers[key].insert(new_node);
    auto wit = state_->key_to_current_writer.find(key);
    if (wit != state_->key_to_current_writer.end()) {
      curr_writer = wit->second;
    }
  }

  if (!curr_writer) {
    return Deferred<std::shared_ptr<ReadGuard>>::succeed(
        std::make_shared<ReadGuard>(state_, key, std::move(new_node)));
  }

  Deferred<void> waiter = stop_cancellation(curr_writer->done_deferred);
  Deferred<std::shared_ptr<ReadGuard>> out(
      [waiter, state = state_, key, new_node](
          Deferred<std::shared_ptr<ReadGuard>>&) mutable {
        waiter.cancel();
        finish_reader(state, key, new_node);
      });

  waiter.add_callbacks(
      [out, state = state_, key, new_node]() mutable {
        auto guard = std::make_shared<ReadGuard>(state, key, new_node);
        if (!out.try_callback(guard)) {
          guard->release();
        }
      },
      [out, state = state_, key, new_node](std::exception_ptr ex) mutable {
        finish_reader(state, key, new_node);
        out.try_errback(std::move(ex));
      });

  return out;
}

Deferred<std::shared_ptr<ReadWriteLock::WriteGuard>>
ReadWriteLock::write_deferred(const std::string& key) {
  auto new_node = std::make_shared<WaitNode>();
  std::vector<Deferred<void>> to_wait_on;

  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    auto rit = state_->key_to_current_readers.find(key);
    if (rit != state_->key_to_current_readers.end()) {
      to_wait_on.reserve(rit->second.size() + 1);
      for (const auto& reader_node : rit->second) {
        to_wait_on.push_back(reader_node->done_deferred);
      }
      state_->key_to_current_readers.erase(rit);
    }

    auto wit = state_->key_to_current_writer.find(key);
    if (wit != state_->key_to_current_writer.end()) {
      to_wait_on.push_back(wit->second->done_deferred);
    }
    state_->key_to_current_writer[key] = new_node;
  }

  if (to_wait_on.empty()) {
    return Deferred<std::shared_ptr<WriteGuard>>::succeed(
        std::make_shared<WriteGuard>(state_, key, std::move(new_node)));
  }

  Deferred<void> all_prev =
      delay_cancellation(gather_results(std::move(to_wait_on)));
  Deferred<std::shared_ptr<WriteGuard>> out(
      [all_prev](Deferred<std::shared_ptr<WriteGuard>>&) mutable {
        all_prev.cancel();
      });

  all_prev.add_callbacks(
      [out, state = state_, key, new_node]() mutable {
        auto guard = std::make_shared<WriteGuard>(state, key, new_node);
        if (!out.try_callback(guard)) {
          guard->release();
        }
      },
      [out, state = state_, key, new_node](std::exception_ptr ex) mutable {
        finish_writer(state, key, new_node);
        out.try_errback(std::move(ex));
      });

  return out;
}

std::size_t ReadWriteLock::current_reader_count(const std::string& key) const {
  std::lock_guard<std::mutex> lock(state_->mutex);
  auto it = state_->key_to_current_readers.find(key);
  return it == state_->key_to_current_readers.end() ? 0 : it->second.size();
}

bool ReadWriteLock::has_current_writer(const std::string& key) const {
  std::lock_guard<std::mutex> lock(state_->mutex);
  return state_->key_to_current_writer.find(key) !=
         state_->key_to_current_writer.end();
}

// ============================================================================
// AwakenableSleeper (AwakeableSleeper)
// ============================================================================

struct AwakenableSleeper::Waiter {
  mutable std::mutex mutex;
  std::condition_variable cv;
  bool woken = false;
  bool timed_out = false;
  bool cancelled = false;
  std::optional<Deferred<bool>> deferred;
};

struct AwakenableSleeper::State {
  explicit State(Clock* c) : clock(c) {}

  Clock* clock = nullptr;
  mutable std::mutex mutex;
  std::unordered_map<std::string, std::unordered_set<std::shared_ptr<Waiter>>>
      streams;
};

AwakenableSleeper::AwakenableSleeper(Clock* clock)
    : state_(std::make_shared<State>(clock)) {}

AwakenableSleeper::AwakenableSleeper(Clock& clock)
    : AwakenableSleeper(&clock) {}

AwakenableSleeper::~AwakenableSleeper() { wake_all(); }

std::size_t AwakenableSleeper::wake(const std::string& name) {
  std::unordered_set<std::shared_ptr<Waiter>> to_wake;
  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    auto it = state_->streams.find(name);
    if (it == state_->streams.end()) {
      return 0;
    }
    to_wake = std::move(it->second);
    state_->streams.erase(it);
  }

  for (const auto& waiter : to_wake) {
    std::optional<Deferred<bool>> d_opt;
    {
      std::lock_guard<std::mutex> wlock(waiter->mutex);
      waiter->woken = true;
      d_opt = waiter->deferred;
    }
    waiter->cv.notify_all();
    if (d_opt.has_value()) {
      try {
        pcp::logging::PreserveLoggingContext preserve;
        d_opt->try_callback(true);
      } catch (...) {
      }
    }
  }

  return to_wake.size();
}

std::size_t AwakenableSleeper::wake_all() {
  std::vector<std::shared_ptr<Waiter>> to_wake;
  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    for (auto& entry : state_->streams) {
      for (const auto& w : entry.second) {
        to_wake.push_back(w);
      }
    }
    state_->streams.clear();
  }

  for (const auto& waiter : to_wake) {
    std::optional<Deferred<bool>> d_opt;
    {
      std::lock_guard<std::mutex> wlock(waiter->mutex);
      waiter->woken = true;
      d_opt = waiter->deferred;
    }
    waiter->cv.notify_all();
    if (d_opt.has_value()) {
      try {
        pcp::logging::PreserveLoggingContext preserve;
        d_opt->try_callback(true);
      } catch (...) {
      }
    }
  }

  return to_wake.size();
}

bool AwakenableSleeper::sleep(const std::string& name,
                              std::int64_t delay_ms,
                              CancellationToken cancel_token) {
  cancel_token.throw_if_cancelled();
  if (delay_ms <= 0) {
    return false;
  }

  auto waiter = std::make_shared<Waiter>();
  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    state_->streams[name].insert(waiter);
  }

  auto cancel_guard = cancel_token.on_cancel_scoped([waiter]() {
    {
      std::lock_guard<std::mutex> wlock(waiter->mutex);
      waiter->cancelled = true;
    }
    waiter->cv.notify_all();
  });

  std::shared_ptr<DelayedCall> delayed_call;
  if (state_->clock != nullptr) {
    if (state_->clock->is_shutdown()) {
      std::lock_guard<std::mutex> wlock(waiter->mutex);
      waiter->timed_out = true;
    } else {
      delayed_call = state_->clock->call_later(
          static_cast<double>(delay_ms) / 1000.0,
          [waiter]() {
            {
              std::lock_guard<std::mutex> wlock(waiter->mutex);
              waiter->timed_out = true;
            }
            waiter->cv.notify_all();
          },
          true);
    }
  }

  struct Cleanup {
    std::shared_ptr<State> state;
    std::string name;
    std::shared_ptr<Waiter> waiter;
    std::shared_ptr<DelayedCall> delayed_call;

    ~Cleanup() noexcept {
      if (delayed_call && delayed_call->active()) {
        try {
          delayed_call->cancel();
        } catch (...) {
        }
      }
      std::lock_guard<std::mutex> lock(state->mutex);
      auto it = state->streams.find(name);
      if (it != state->streams.end()) {
        it->second.erase(waiter);
        if (it->second.empty()) {
          state->streams.erase(it);
        }
      }
    }
  } cleanup{state_, name, waiter, delayed_call};

  pcp::logging::yield_context_around([&]() {
    std::unique_lock<std::mutex> wlock(waiter->mutex);
    if (state_->clock != nullptr) {
      while (!waiter->woken && !waiter->timed_out && !waiter->cancelled) {
        if (state_->clock->is_shutdown()) {
          waiter->timed_out = true;
          break;
        }
        waiter->cv.wait_for(wlock, std::chrono::milliseconds(50));
      }
    } else {
      waiter->cv.wait_for(wlock, std::chrono::milliseconds(delay_ms), [&] {
        return waiter->woken || waiter->timed_out || waiter->cancelled;
      });
    }
  });

  cancel_guard.reset();

  std::lock_guard<std::mutex> wlock(waiter->mutex);
  if (waiter->woken) {
    return true;
  }
  if (waiter->cancelled) {
    throw CancelledError(cancel_token.reason());
  }
  return false;
}

Deferred<bool> AwakenableSleeper::sleep_deferred(const std::string& name,
                                                 std::int64_t delay_ms) {
  if (delay_ms <= 0) {
    return Deferred<bool>::succeed(false);
  }

  auto waiter = std::make_shared<Waiter>();
  auto delayed_call_holder = std::make_shared<std::shared_ptr<DelayedCall>>();

  auto remove_waiter = [state = state_, name, waiter, delayed_call_holder]() {
    if (*delayed_call_holder && (*delayed_call_holder)->active()) {
      try {
        (*delayed_call_holder)->cancel();
      } catch (...) {
      }
    }
    std::lock_guard<std::mutex> lock(state->mutex);
    auto it = state->streams.find(name);
    if (it != state->streams.end()) {
      it->second.erase(waiter);
      if (it->second.empty()) {
        state->streams.erase(it);
      }
    }
  };

  Deferred<bool> d([remove_waiter](Deferred<bool>&) { remove_waiter(); });
  {
    std::lock_guard<std::mutex> wlock(waiter->mutex);
    waiter->deferred = d;
  }
  d.add_both(remove_waiter);

  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    state_->streams[name].insert(waiter);
  }

  if (state_->clock != nullptr) {
    *delayed_call_holder = state_->clock->call_later(
        static_cast<double>(delay_ms) / 1000.0,
        [d]() mutable {
          pcp::logging::PreserveLoggingContext preserve;
          d.try_callback(false);
        },
        true);
  } else {
    std::thread([d, delay_ms]() mutable {
      std::this_thread::sleep_for(std::chrono::milliseconds(delay_ms));
      pcp::logging::PreserveLoggingContext preserve;
      d.try_callback(false);
    }).detach();
  }

  return d;
}

std::size_t AwakenableSleeper::waiter_count(const std::string& name) const {
  std::lock_guard<std::mutex> lock(state_->mutex);
  auto it = state_->streams.find(name);
  return it == state_->streams.end() ? 0 : it->second.size();
}

std::size_t AwakenableSleeper::total_waiters() const {
  std::lock_guard<std::mutex> lock(state_->mutex);
  std::size_t total = 0;
  for (const auto& entry : state_->streams) {
    total += entry.second.size();
  }
  return total;
}

// ============================================================================
// DeferredEvent
// ============================================================================

struct DeferredEvent::State {
  explicit State(Clock* c) : clock(c) {}

  Clock* clock = nullptr;
  mutable std::mutex mutex;
  std::condition_variable cv;
  bool is_set = false;
  std::uint64_t generation = 0;
  Deferred<void> current_deferred;
};

DeferredEvent::DeferredEvent(Clock* clock)
    : state_(std::make_shared<State>(clock)) {}

DeferredEvent::DeferredEvent(Clock& clock) : DeferredEvent(&clock) {}

DeferredEvent::~DeferredEvent() {
  std::lock_guard<std::mutex> lock(state_->mutex);
  state_->cv.notify_all();
}

void DeferredEvent::set() {
  Deferred<void> to_fire;
  bool should_fire = false;
  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    if (!state_->is_set) {
      state_->is_set = true;
      ++state_->generation;
      to_fire = state_->current_deferred;
      should_fire = true;
      state_->cv.notify_all();
    }
  }
  if (should_fire) {
    pcp::logging::PreserveLoggingContext preserve;
    to_fire.try_callback();
  }
}

void DeferredEvent::clear() {
  std::lock_guard<std::mutex> lock(state_->mutex);
  if (state_->is_set) {
    state_->is_set = false;
    state_->current_deferred = Deferred<void>{};
  }
}

bool DeferredEvent::is_set() const noexcept {
  std::lock_guard<std::mutex> lock(state_->mutex);
  return state_->is_set;
}

bool DeferredEvent::wait(double timeout_seconds,
                         CancellationToken cancel_token) {
  cancel_token.throw_if_cancelled();
  if (is_set()) {
    return true;
  }
  if (timeout_seconds <= 0.0) {
    return is_set();
  }

  auto timed_out = std::make_shared<std::atomic<bool>>(false);
  auto cancelled = std::make_shared<std::atomic<bool>>(false);

  auto cancel_guard = cancel_token.on_cancel_scoped([state = state_, cancelled]() {
    cancelled->store(true, std::memory_order_release);
    std::lock_guard<std::mutex> lock(state->mutex);
    state->cv.notify_all();
  });

  std::shared_ptr<DelayedCall> dc;
  if (state_->clock != nullptr) {
    if (state_->clock->is_shutdown()) {
      timed_out->store(true, std::memory_order_release);
    } else {
      dc = state_->clock->call_later(
          timeout_seconds,
          [state = state_, timed_out]() {
            timed_out->store(true, std::memory_order_release);
            std::lock_guard<std::mutex> lock(state->mutex);
            state->cv.notify_all();
          },
          true);
    }
  }

  struct TimerCleanup {
    std::shared_ptr<DelayedCall> dc;
    ~TimerCleanup() noexcept {
      if (dc && dc->active()) {
        try {
          dc->cancel();
        } catch (...) {
        }
      }
    }
  } timer_cleanup{dc};

  pcp::logging::yield_context_around([&]() {
    std::unique_lock<std::mutex> lock(state_->mutex);
    if (state_->clock != nullptr) {
      while (!state_->is_set &&
             !timed_out->load(std::memory_order_acquire) &&
             !cancelled->load(std::memory_order_acquire)) {
        if (state_->clock->is_shutdown()) {
          break;
        }
        state_->cv.wait_for(lock, std::chrono::milliseconds(50));
      }
    } else {
      const auto dur = std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::duration<double>(timeout_seconds));
      state_->cv.wait_for(lock, dur, [&] {
        return state_->is_set || cancelled->load(std::memory_order_acquire);
      });
    }
  });

  cancel_guard.reset();

  if (cancelled->load(std::memory_order_acquire) && !is_set()) {
    throw CancelledError(cancel_token.reason());
  }
  return is_set();
}

Deferred<bool> DeferredEvent::wait_deferred(double timeout_seconds) {
  Deferred<void> current;
  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    if (state_->is_set) {
      return Deferred<bool>::succeed(true);
    }
    if (timeout_seconds <= 0.0) {
      return Deferred<bool>::succeed(false);
    }
    current = state_->current_deferred;
  }

  Deferred<void> guarded = stop_cancellation(std::move(current));
  Deferred<bool> out;

  if (state_->clock != nullptr) {
    Deferred<void> timed =
        timeout_deferred(std::move(guarded), timeout_seconds, *state_->clock);
    timed.add_callbacks(
        [out]() mutable { out.try_callback(true); },
        [out, state = state_](std::exception_ptr ex) mutable {
          try {
            std::rethrow_exception(ex);
          } catch (const TimeoutError&) {
            bool currently_set = false;
            {
              std::lock_guard<std::mutex> lock(state->mutex);
              currently_set = state->is_set;
            }
            out.try_callback(currently_set);
          } catch (...) {
            out.try_errback(std::move(ex));
          }
        });
  } else {
    std::thread([state = state_, timeout_seconds, out]() mutable {
      const auto dur = std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::duration<double>(timeout_seconds));
      bool currently_set = false;
      {
        std::unique_lock<std::mutex> lock(state->mutex);
        state->cv.wait_for(lock, dur, [&] { return state->is_set; });
        currently_set = state->is_set;
      }
      pcp::logging::PreserveLoggingContext preserve;
      out.try_callback(currently_set);
    }).detach();
  }

  return out;
}

// ============================================================================
// ConcurrentlyExecute
// ============================================================================

ConcurrentlyExecute::ConcurrentlyExecute(std::size_t limit,
                                         bool delay_cancellation_flag)
    : limit_(limit), delay_cancellation_(delay_cancellation_flag) {
  if (limit_ == 0) {
    throw std::invalid_argument("ConcurrentlyExecute limit must be >= 1");
  }
}

// ============================================================================
// Глобальные метрики BatchingQueue
// ============================================================================

pcp::metrics::Gauge& batching_queue_number_queued() {
  static pcp::metrics::Gauge gauge(
      "synapse_util_batching_queue_number_queued",
      "The number of items waiting in the queue across all keys",
      {"name", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

pcp::metrics::Gauge& batching_queue_number_in_flight() {
  static pcp::metrics::Gauge gauge(
      "synapse_util_batching_queue_number_pending",
      "The number of items across all keys either being processed or waiting in a queue",
      {"name", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

pcp::metrics::Gauge& batching_queue_number_of_keys() {
  static pcp::metrics::Gauge gauge(
      "synapse_util_batching_queue_number_of_keys",
      "The number of distinct keys that have items queued",
      {"name", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

}  // namespace pcp::util
