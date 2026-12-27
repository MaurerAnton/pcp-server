#include "pcp/util/clock.hpp"

#include <exception>

namespace pcp::util {

namespace {

// Глобальное виртуальное время процесса для интеграции с тестами (rust/src/clock.rs).
std::mutex g_process_virtual_time_mutex;
std::optional<VirtualTime> g_process_virtual_time;

std::optional<VirtualTime> get_process_virtual_time_copy() {
  std::lock_guard<std::mutex> lock(g_process_virtual_time_mutex);
  return g_process_virtual_time;
}

constexpr double kMaxSteadyDelaySec = 1e9;

double system_wall_time_secs() {
  const auto now = std::chrono::system_clock::now().time_since_epoch();
  return std::chrono::duration<double>(now).count();
}

int64_t system_wall_time_msec() {
  const auto now = std::chrono::system_clock::now().time_since_epoch();
  return std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
}

double current_system_clock_secs() {
  if (auto vt = get_process_virtual_time_copy()) {
    return vt->now_secs();
  }
  return system_wall_time_secs();
}

std::chrono::steady_clock::duration seconds_to_steady_duration(double seconds) {
  const double clamped = std::clamp(seconds, -kMaxSteadyDelaySec,
                                    kMaxSteadyDelaySec);
  return std::chrono::duration_cast<std::chrono::steady_clock::duration>(
      std::chrono::duration<double>(clamped));
}

void validate_system_event_phase(const std::string& phase) {
  if (phase != "before" && phase != "during" && phase != "after") {
    throw std::invalid_argument(
        "Invalid system event phase '" + phase +
        "'; expected 'before', 'during', or 'after'");
  }
}

void log_uncaught_timer_exception(const char* context_label,
                                  std::exception_ptr eptr) noexcept {
  try {
    if (eptr) {
      std::rethrow_exception(eptr);
    }
  } catch (const std::exception& ex) {
    std::cerr << "[pcp::util::Clock] Uncaught exception in " << context_label
              << ": " << ex.what() << "\n";
  } catch (...) {
    std::cerr << "[pcp::util::Clock] Uncaught unknown exception in "
              << context_label << "\n";
  }
}

}  // namespace

// ============================================================================
// VirtualTime
// ============================================================================

VirtualTime::VirtualTime(int64_t initial_millis)
    : state_(std::make_shared<State>()) {
  state_->millis = initial_millis;
}

int64_t VirtualTime::now_millis() const {
  std::lock_guard<std::mutex> lock(state_->mutex);
  return state_->millis;
}

double VirtualTime::now_secs() const {
  return static_cast<double>(now_millis()) / 1000.0;
}

std::chrono::system_clock::time_point VirtualTime::now() const {
  return std::chrono::system_clock::time_point{
      std::chrono::milliseconds{now_millis()}};
}

void VirtualTime::set_millis(int64_t millis) {
  bool modified = false;
  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    if (state_->millis != millis) {
      state_->millis = millis;
      modified = true;
    }
  }
  // Пробуждаем ожидающие потоки только при фактическом изменении времени.
  if (modified) {
    state_->cv.notify_all();
  }
}

void VirtualTime::advance_millis(int64_t delta_millis) {
  if (delta_millis == 0) {
    return;
  }
  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    state_->millis += delta_millis;
  }
  state_->cv.notify_all();
}

void VirtualTime::sleep_millis(int64_t duration_millis) const {
  if (duration_millis <= 0) {
    return;
  }
  std::unique_lock<std::mutex> lock(state_->mutex);
  const int64_t wake_up_time = state_->millis + duration_millis;
  state_->cv.wait(lock, [&]() {
    return state_->stopped || state_->millis >= wake_up_time;
  });
}

void VirtualTime::shutdown() {
  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    state_->stopped = true;
  }
  state_->cv.notify_all();
}

void set_process_virtual_time_msec(int64_t millis) {
  std::optional<VirtualTime> vt;
  {
    std::lock_guard<std::mutex> lock(g_process_virtual_time_mutex);
    if (!g_process_virtual_time.has_value()) {
      g_process_virtual_time.emplace(millis);
      return;
    }
    vt = *g_process_virtual_time;
  }
  vt->set_millis(millis);
}

void clear_process_virtual_time() {
  std::optional<VirtualTime> old_vt;
  {
    std::lock_guard<std::mutex> lock(g_process_virtual_time_mutex);
    old_vt = std::move(g_process_virtual_time);
    g_process_virtual_time.reset();
  }
  if (old_vt.has_value()) {
    old_vt->shutdown();
  }
}

std::optional<int64_t> get_process_virtual_time_msec() {
  auto vt = get_process_virtual_time_copy();
  if (!vt.has_value()) {
    return std::nullopt;
  }
  return vt->now_millis();
}

// ============================================================================
// DelayedCall
// ============================================================================

DelayedCall::DelayedCall(std::shared_ptr<detail::DelayedCallControl> control)
    : control_(std::move(control)) {}

CallId DelayedCall::call_id() const noexcept {
  return control_ ? control_->call_id() : 0;
}

bool DelayedCall::active() const {
  return control_ ? control_->active() : false;
}

double DelayedCall::get_time() const {
  if (!control_) {
    return 0.0;
  }
  return control_->get_time();
}

int64_t DelayedCall::get_time_msec() const {
  return static_cast<int64_t>(std::floor(get_time() * 1000.0));
}

void DelayedCall::cancel() {
  if (!control_) {
    throw std::logic_error("DelayedCall is empty");
  }
  control_->cancel();
}

void DelayedCall::delay(double seconds_later) {
  if (!control_) {
    throw std::logic_error("DelayedCall is empty");
  }
  control_->delay(seconds_later);
}

void DelayedCall::reset(double seconds_from_now) {
  if (!control_) {
    throw std::logic_error("DelayedCall is empty");
  }
  control_->reset(seconds_from_now);
}

// ============================================================================
// LoopingCall
// ============================================================================

LoopingCall::LoopingCall(Clock* clock, TimerCallback callback,
                         double interval_sec, ErrorCallback error_callback)
    : clock_(clock),
      callback_(std::move(callback)),
      error_callback_(std::move(error_callback)),
      interval_sec_(interval_sec) {}

LoopingCall::~LoopingCall() {
  // Безопасная очистка без вызова shared_from_this().
  std::shared_ptr<DelayedCall> pending;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    running_.store(false, std::memory_order_release);
    pending = std::move(current_call_);
    clock_ = nullptr;
  }
  if (pending && pending->active()) {
    try {
      pending->cancel();
    } catch (...) {
    }
  }
}

void LoopingCall::stop() {
  std::shared_ptr<DelayedCall> pending;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    running_.store(false, std::memory_order_release);
    pending = std::move(current_call_);
  }
  if (pending && pending->active()) {
    try {
      pending->cancel();
    } catch (...) {
    }
  }
}

bool LoopingCall::running() const noexcept {
  return running_.load(std::memory_order_acquire);
}

double LoopingCall::interval_sec() const noexcept { return interval_sec_; }

uint64_t LoopingCall::run_count() const noexcept {
  return run_count_.load(std::memory_order_acquire);
}

void LoopingCall::set_error_callback(ErrorCallback error_callback) {
  std::lock_guard<std::mutex> lock(mutex_);
  error_callback_ = std::move(error_callback);
}

void LoopingCall::detach_clock() {
  std::shared_ptr<DelayedCall> pending;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    running_.store(false, std::memory_order_release);
    pending = std::move(current_call_);
    clock_ = nullptr;
  }
  if (pending && pending->active()) {
    try {
      pending->cancel();
    } catch (...) {
    }
  }
}

void LoopingCall::start_internal(bool now) {
  running_.store(true, std::memory_order_release);
  if (now) {
    TimerCallback cb;
    ErrorCallback err_cb;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      cb = callback_;
      err_cb = error_callback_;
    }
    try {
      if (cb) {
        cb();
      }
      run_count_.fetch_add(1, std::memory_order_relaxed);
    } catch (...) {
      running_.store(false, std::memory_order_release);
      auto eptr = std::current_exception();
      if (err_cb) {
        err_cb(eptr);
      } else {
        log_uncaught_timer_exception("looping_call_now", eptr);
      }
      return;
    }
  }
  schedule_next();
}

void LoopingCall::tick() {
  TimerCallback cb;
  ErrorCallback err_cb;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    current_call_.reset();
    if (!running_.load(std::memory_order_acquire) || clock_ == nullptr ||
        clock_->is_shutdown()) {
      running_.store(false, std::memory_order_release);
      return;
    }
    cb = callback_;
    err_cb = error_callback_;
  }

  try {
    if (cb) {
      cb();
    }
    run_count_.fetch_add(1, std::memory_order_relaxed);
  } catch (...) {
    running_.store(false, std::memory_order_release);
    auto eptr = std::current_exception();
    if (err_cb) {
      err_cb(eptr);
    } else {
      log_uncaught_timer_exception("looping_call", eptr);
    }
    return;
  }

  schedule_next();
}

void LoopingCall::schedule_next() {
  Clock* clk = nullptr;
  double delay = 0.0;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!running_.load(std::memory_order_acquire) || clock_ == nullptr) {
      return;
    }
    clk = clock_;
    // Защита от бесконечной синхронной рекурсии при interval_sec_ == 0.
    delay = (interval_sec_ > 0.0)
                ? interval_sec_
                : std::chrono::duration<double>(CLOCK_SCHEDULE_EPSILON).count();
  }

  if (clk->is_shutdown()) {
    running_.store(false, std::memory_order_release);
    return;
  }

  // Планируем следующий тик вне блокировки mutex_, чтобы избежать deadlock с shutdown().
  std::shared_ptr<DelayedCall> scheduled;
  try {
    auto self = shared_from_this();
    scheduled = clk->call_later(
        delay, [self = std::move(self)]() { self->tick(); }, true);
  } catch (...) {
    running_.store(false, std::memory_order_release);
    return;
  }

  bool cancel_immediately = false;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!running_.load(std::memory_order_acquire) || clock_ == nullptr) {
      cancel_immediately = true;
    } else {
      current_call_ = std::move(scheduled);
    }
  }

  if (cancel_immediately && scheduled && scheduled->active()) {
    try {
      scheduled->cancel();
    } catch (...) {
    }
  }
}

// ============================================================================
// Clock (базовый класс)
// ============================================================================

Clock::Clock(std::string server_name)
    : server_name_(std::move(server_name)) {}

Clock::~Clock() {
  // Отсоединяем все ещё живые LoopingCall, чтобы исключить висячий указатель на Clock.
  std::vector<std::shared_ptr<LoopingCall>> active_calls;
  {
    std::lock_guard<std::mutex> lock(clock_meta_mutex_);
    for (const auto& weak_call : looping_calls_) {
      if (auto lc = weak_call.lock()) {
        active_calls.push_back(std::move(lc));
      }
    }
    looping_calls_.clear();
  }
  for (auto& lc : active_calls) {
    lc->detach_clock();
  }
}

std::chrono::system_clock::time_point Clock::now() const {
  return std::chrono::system_clock::time_point{
      std::chrono::milliseconds{time_msec()}};
}

void Clock::cancel_call_later(const std::shared_ptr<DelayedCall>& call,
                              bool ignore_errs) {
  if (!call) {
    if (!ignore_errs) {
      throw std::invalid_argument("Cannot cancel null DelayedCall");
    }
    return;
  }
  try {
    call->cancel();
  } catch (...) {
    if (!ignore_errs) {
      throw;
    }
  }
}

std::shared_ptr<LoopingCall> Clock::looping_call(TimerCallback callback,
                                                 double interval_sec,
                                                 ErrorCallback error_callback) {
  return looping_call_common(std::move(callback), interval_sec, false,
                             std::move(error_callback));
}

std::shared_ptr<LoopingCall> Clock::looping_call_now(
    TimerCallback callback, double interval_sec, ErrorCallback error_callback) {
  return looping_call_common(std::move(callback), interval_sec, true,
                             std::move(error_callback));
}

std::shared_ptr<LoopingCall> Clock::looping_call_common(
    TimerCallback callback, double interval_sec, bool now,
    ErrorCallback error_callback) {
  if (is_shutdown()) {
    throw std::runtime_error(
        "Cannot start looping call. Clock has been shutdown");
  }
  if (!std::isfinite(interval_sec) || interval_sec < 0.0) {
    throw std::invalid_argument(
        "LoopingCall interval must be finite and non-negative");
  }

  auto call = std::make_shared<LoopingCall>(
      this, std::move(callback), interval_sec, std::move(error_callback));
  {
    std::lock_guard<std::mutex> lock(clock_meta_mutex_);
    // Подчищаем истекшие слабые ссылки (аналог WeakSet в synapse/util/clock.py).
    std::erase_if(looping_calls_,
                  [](const std::weak_ptr<LoopingCall>& wp) {
                    return wp.expired();
                  });
    looping_calls_.emplace_back(call);
  }
  call->start_internal(now);
  return call;
}

std::future<void> Clock::sleep_async(double duration_sec) {
  auto promise = std::make_shared<std::promise<void>>();
  auto future = promise->get_future();
  if (duration_sec <= 0.0) {
    promise->set_value();
    return future;
  }

  // Безопасное завершение promise при срабатывании или отмене вызова.
  struct SleepPromiseGuard {
    std::shared_ptr<std::promise<void>> promise;
    std::atomic<bool> completed{false};

    explicit SleepPromiseGuard(std::shared_ptr<std::promise<void>> p)
        : promise(std::move(p)) {}

    void complete() {
      if (!completed.exchange(true, std::memory_order_acq_rel)) {
        promise->set_value();
      }
    }

    ~SleepPromiseGuard() {
      if (!completed.exchange(true, std::memory_order_acq_rel)) {
        try {
          promise->set_exception(
              std::make_exception_ptr(std::runtime_error("Sleep cancelled")));
        } catch (...) {
        }
      }
    }
  };

  auto guard = std::make_shared<SleepPromiseGuard>(std::move(promise));
  call_later(
      duration_sec, [guard = std::move(guard)]() { guard->complete(); }, true);
  return future;
}

void Clock::cancel_all_looping_calls(bool consume_errors) {
  std::vector<std::shared_ptr<LoopingCall>> calls;
  {
    std::lock_guard<std::mutex> lock(clock_meta_mutex_);
    for (const auto& weak_call : looping_calls_) {
      if (auto lc = weak_call.lock()) {
        calls.push_back(std::move(lc));
      }
    }
    looping_calls_.clear();
  }

  for (auto& lc : calls) {
    try {
      lc->stop();
    } catch (...) {
      if (!consume_errors) {
        throw;
      }
    }
  }
}

void Clock::shutdown() {
  if (is_shutdown_.exchange(true, std::memory_order_acq_rel)) {
    return;
  }
  fire_system_event("shutdown");
  cancel_all_looping_calls(true);
  cancel_all_delayed_calls(true);
}

void Clock::call_when_running(TimerCallback callback) {
  if (!callback) {
    return;
  }
  bool run_now = false;
  {
    std::lock_guard<std::mutex> lock(clock_meta_mutex_);
    if (is_running_.load(std::memory_order_acquire)) {
      run_now = true;
    } else {
      when_running_callbacks_.push_back(std::move(callback));
    }
  }
  if (run_now) {
    callback();
  }
}

void Clock::mark_running_and_flush_callbacks() {
  std::vector<TimerCallback> pending;
  {
    std::lock_guard<std::mutex> lock(clock_meta_mutex_);
    is_running_.store(true, std::memory_order_release);
    pending = std::move(when_running_callbacks_);
    when_running_callbacks_.clear();
  }
  for (auto& cb : pending) {
    try {
      cb();
    } catch (...) {
      log_uncaught_timer_exception("call_when_running",
                                   std::current_exception());
    }
  }
}

TriggerId Clock::add_system_event_trigger(const std::string& phase,
                                          const std::string& event_type,
                                          TimerCallback callback) {
  validate_system_event_phase(phase);
  std::lock_guard<std::mutex> lock(clock_meta_mutex_);
  const TriggerId id = next_trigger_id_++;
  system_triggers_.push_back(
      SystemEventTrigger{id, phase, event_type, std::move(callback)});
  return id;
}

bool Clock::remove_system_event_trigger(TriggerId trigger_id) {
  std::lock_guard<std::mutex> lock(clock_meta_mutex_);
  const auto erased = std::erase_if(
      system_triggers_,
      [trigger_id](const SystemEventTrigger& t) { return t.id == trigger_id; });
  return erased > 0;
}

void Clock::fire_system_event(const std::string& event_type) {
  static constexpr std::array<const char*, 3> kPhases = {"before", "during",
                                                         "after"};
  for (const char* phase : kPhases) {
    std::vector<TimerCallback> to_run;
    {
      std::lock_guard<std::mutex> lock(clock_meta_mutex_);
      for (const auto& trigger : system_triggers_) {
        if (trigger.event_type == event_type && trigger.phase == phase) {
          to_run.push_back(trigger.callback);
        }
      }
    }
    for (auto& cb : to_run) {
      if (!cb) {
        continue;
      }
      try {
        cb();
      } catch (...) {
        log_uncaught_timer_exception("system_event", std::current_exception());
      }
    }
  }
}

// ============================================================================
// SystemClock
// ============================================================================

struct SystemClock::SharedState {
  struct TaskNode {
    CallId id = 0;
    uint64_t generation = 0;
    std::chrono::steady_clock::time_point fire_steady{};
    double fire_wall_sec = 0.0;
    bool cancel_on_shutdown = true;
    bool active = true;
    bool called = false;
    bool cancelled = false;
    TimerCallback callback;
  };

  struct QueueEntry {
    std::chrono::steady_clock::time_point fire_steady{};
    CallId id = 0;
    uint64_t generation = 0;
    std::shared_ptr<TaskNode> node;

    // Min-heap по времени срабатывания, затем по порядку регистрации id.
    bool operator>(const QueueEntry& other) const noexcept {
      if (fire_steady != other.fire_steady) {
        return fire_steady > other.fire_steady;
      }
      return id > other.id;
    }
  };

  mutable std::mutex mutex;
  std::condition_variable cv;
  bool stopped = false;
  std::priority_queue<QueueEntry, std::vector<QueueEntry>,
                      std::greater<QueueEntry>>
      queue;
  std::unordered_map<CallId, std::shared_ptr<DelayedCall>> tracked_calls;
  std::unordered_map<CallId, std::shared_ptr<TaskNode>> active_nodes;
};

class SystemClock::SystemDelayedCallControl final
    : public detail::DelayedCallControl {
 public:
  SystemDelayedCallControl(std::weak_ptr<SharedState> state,
                           std::shared_ptr<SharedState::TaskNode> node)
      : state_(std::move(state)), node_(std::move(node)) {}

  CallId call_id() const noexcept override { return node_->id; }

  bool active() const override {
    auto state = state_.lock();
    if (!state) {
      return false;
    }
    std::lock_guard<std::mutex> lock(state->mutex);
    return node_->active;
  }

  double get_time() const override {
    auto state = state_.lock();
    if (!state) {
      return node_->fire_wall_sec;
    }
    std::lock_guard<std::mutex> lock(state->mutex);
    return node_->fire_wall_sec;
  }

  void cancel() override {
    auto state = state_.lock();
    if (!state) {
      throw std::logic_error("Cannot cancel DelayedCall: Clock no longer exists");
    }
    TimerCallback dropped_callback;
    {
      std::lock_guard<std::mutex> lock(state->mutex);
      if (node_->called) {
        throw std::logic_error("Cannot cancel DelayedCall: already called");
      }
      if (node_->cancelled || !node_->active) {
        throw std::logic_error("Cannot cancel DelayedCall: already cancelled");
      }
      node_->active = false;
      node_->cancelled = true;
      ++node_->generation;
      // Немедленно освобождаем замыкание, чтобы не удерживать ссылки (например, LoopingCall).
      dropped_callback = std::move(node_->callback);
      state->active_nodes.erase(node_->id);
      state->tracked_calls.erase(node_->id);
    }
    state->cv.notify_all();
  }

  void delay(double seconds_later) override {
    if (!std::isfinite(seconds_later)) {
      throw std::invalid_argument("Delay must be finite");
    }
    auto state = state_.lock();
    if (!state) {
      throw std::logic_error("Cannot delay DelayedCall: Clock no longer exists");
    }
    {
      std::lock_guard<std::mutex> lock(state->mutex);
      if (node_->called) {
        throw std::logic_error("Cannot delay DelayedCall: already called");
      }
      if (node_->cancelled || !node_->active) {
        throw std::logic_error("Cannot delay DelayedCall: already cancelled");
      }
      const auto delta = seconds_to_steady_duration(seconds_later);
      node_->fire_steady += delta;
      node_->fire_wall_sec += seconds_later;
      ++node_->generation;
      state->queue.push(SharedState::QueueEntry{node_->fire_steady, node_->id,
                                                node_->generation, node_});
    }
    state->cv.notify_all();
  }

  void reset(double seconds_from_now) override {
    if (!std::isfinite(seconds_from_now)) {
      throw std::invalid_argument("Reset delay must be finite");
    }
    auto state = state_.lock();
    if (!state) {
      throw std::logic_error("Cannot reset DelayedCall: Clock no longer exists");
    }
    {
      std::lock_guard<std::mutex> lock(state->mutex);
      if (node_->called) {
        throw std::logic_error("Cannot reset DelayedCall: already called");
      }
      if (node_->cancelled || !node_->active) {
        throw std::logic_error("Cannot reset DelayedCall: already cancelled");
      }
      const double clamped = std::clamp(seconds_from_now, 0.0,
                                        kMaxSteadyDelaySec);
      const auto delta = seconds_to_steady_duration(clamped);
      node_->fire_steady = std::chrono::steady_clock::now() + delta;
      node_->fire_wall_sec = current_system_clock_secs() + clamped;
      ++node_->generation;
      state->queue.push(SharedState::QueueEntry{node_->fire_steady, node_->id,
                                                node_->generation, node_});
    }
    state->cv.notify_all();
  }

 private:
  std::weak_ptr<SharedState> state_;
  std::shared_ptr<SharedState::TaskNode> node_;
};

SystemClock::SystemClock(std::string server_name, bool start_immediately)
    : Clock(std::move(server_name)),
      state_(std::make_shared<SharedState>()) {
  is_running_.store(start_immediately, std::memory_order_release);
  if (start_immediately) {
    start();
  }
}

SystemClock::~SystemClock() {
  shutdown();
  std::thread to_join;
  {
    std::lock_guard<std::mutex> lock(thread_mutex_);
    if (timer_thread_.joinable() &&
        timer_thread_.get_id() != std::this_thread::get_id()) {
      to_join = std::move(timer_thread_);
    }
  }
  if (to_join.joinable()) {
    to_join.join();
  }
}

void SystemClock::start() {
  bool should_flush = false;
  {
    std::lock_guard<std::mutex> lock(thread_mutex_);
    if (thread_started_ || is_shutdown()) {
      return;
    }
    thread_started_ = true;
    timer_thread_ = std::thread([this]() { timer_loop(); });
    should_flush = true;
  }
  if (should_flush) {
    mark_running_and_flush_callbacks();
  }
}

double SystemClock::time() const {
  if (auto vt = get_process_virtual_time_copy()) {
    return vt->now_secs();
  }
  return system_wall_time_secs();
}

int64_t SystemClock::time_msec() const {
  if (auto vt = get_process_virtual_time_copy()) {
    return vt->now_millis();
  }
  return system_wall_time_msec();
}

std::shared_ptr<DelayedCall> SystemClock::call_later(double delay_sec,
                                                     TimerCallback callback,
                                                     bool cancel_on_shutdown) {
  if (is_shutdown()) {
    throw std::runtime_error(
        "Cannot start delayed call. Clock has been shutdown");
  }
  if (!std::isfinite(delay_sec)) {
    throw std::invalid_argument("call_later delay must be finite");
  }

  // Если поток ещё не запущен, запускаем его автоматически.
  start();

  const double clamped_delay = std::clamp(delay_sec, 0.0, kMaxSteadyDelaySec);
  const CallId id = next_call_id();
  const auto delta = seconds_to_steady_duration(clamped_delay);

  auto node = std::make_shared<SharedState::TaskNode>();
  node->id = id;
  node->generation = 0;
  node->fire_steady = std::chrono::steady_clock::now() + delta;
  node->fire_wall_sec = time() + clamped_delay;
  node->cancel_on_shutdown = cancel_on_shutdown;
  node->active = true;
  node->callback = std::move(callback);

  auto control = std::make_shared<SystemDelayedCallControl>(state_, node);
  auto wrapped = std::make_shared<DelayedCall>(std::move(control));

  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    if (state_->stopped) {
      throw std::runtime_error(
          "Cannot start delayed call. Clock has been shutdown");
    }
    state_->active_nodes.emplace(id, node);
    if (cancel_on_shutdown) {
      state_->tracked_calls.emplace(id, wrapped);
    }
    state_->queue.push(SharedState::QueueEntry{node->fire_steady, id,
                                               node->generation, node});
  }
  state_->cv.notify_all();
  return wrapped;
}

void SystemClock::sleep(double duration_sec) {
  if (duration_sec <= 0.0 || !std::isfinite(duration_sec)) {
    return;
  }
  if (auto vt = get_process_virtual_time_copy()) {
    const int64_t millis = static_cast<int64_t>(std::ceil(duration_sec * 1000.0));
    vt->sleep_millis(millis);
    return;
  }
  std::unique_lock<std::mutex> lock(state_->mutex);
  const double clamped = std::min(duration_sec, kMaxSteadyDelaySec);
  state_->cv.wait_for(lock, seconds_to_steady_duration(clamped),
                      [&]() { return state_->stopped; });
}

void SystemClock::cancel_all_delayed_calls(bool ignore_errs) {
  std::vector<std::shared_ptr<DelayedCall>> calls;
  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    calls.reserve(state_->tracked_calls.size());
    for (const auto& [id, call] : state_->tracked_calls) {
      calls.push_back(call);
    }
  }

  for (const auto& call : calls) {
    try {
      call->cancel();
    } catch (...) {
      if (!ignore_errs) {
        throw;
      }
    }
  }

  std::lock_guard<std::mutex> lock(state_->mutex);
  state_->tracked_calls.clear();
}

void SystemClock::shutdown() {
  if (!is_shutdown_.exchange(true, std::memory_order_acq_rel)) {
    fire_system_event("shutdown");
    cancel_all_looping_calls(true);
    cancel_all_delayed_calls(true);

    std::vector<TimerCallback> dropped_callbacks;
    {
      std::lock_guard<std::mutex> lock(state_->mutex);
      state_->stopped = true;
      for (auto& [id, node] : state_->active_nodes) {
        node->active = false;
        node->cancelled = true;
        if (node->callback) {
          dropped_callbacks.push_back(std::move(node->callback));
        }
      }
      state_->active_nodes.clear();
      state_->tracked_calls.clear();
      while (!state_->queue.empty()) {
        state_->queue.pop();
      }
    }
    state_->cv.notify_all();
    // Освобождаем все оставшиеся колбэки вне блокировки state_->mutex.
    dropped_callbacks.clear();
  }

  std::thread to_join;
  {
    std::lock_guard<std::mutex> lock(thread_mutex_);
    if (timer_thread_.joinable() &&
        timer_thread_.get_id() != std::this_thread::get_id()) {
      to_join = std::move(timer_thread_);
    }
  }
  if (to_join.joinable()) {
    to_join.join();
  }
}

size_t SystemClock::pending_calls() const {
  std::lock_guard<std::mutex> lock(state_->mutex);
  return state_->active_nodes.size();
}

void SystemClock::timer_loop() {
  while (true) {
    TimerCallback callback_to_run;
    {
      std::unique_lock<std::mutex> lock(state_->mutex);
      while (!state_->stopped) {
        if (state_->queue.empty()) {
          state_->cv.wait(lock);
          continue;
        }

        const auto& top = state_->queue.top();
        // Пропускаем устаревшие или отменённые записи в куче.
        if (!top.node->active || top.node->generation != top.generation) {
          state_->queue.pop();
          continue;
        }

        const auto now_steady = std::chrono::steady_clock::now();
        if (top.fire_steady > now_steady) {
          state_->cv.wait_until(lock, top.fire_steady);
          continue;
        }

        auto node = top.node;
        state_->queue.pop();
        node->active = false;
        node->called = true;
        callback_to_run = std::move(node->callback);
        state_->active_nodes.erase(node->id);
        if (node->cancel_on_shutdown) {
          state_->tracked_calls.erase(node->id);
        }
        break;
      }

      if (state_->stopped) {
        return;
      }
    }

    // Выполняем колбэк вне блокировки мьютекса, чтобы колбэк мог безопасно
    // вызывать call_later/cancel_call_later/shutdown.
    if (callback_to_run) {
      try {
        callback_to_run();
      } catch (...) {
        log_uncaught_timer_exception("call_later", std::current_exception());
      }
    }
  }
}

// ============================================================================
// TestClock
// ============================================================================

struct TestClock::SharedState {
  struct TaskNode {
    CallId id = 0;
    uint64_t generation = 0;
    double fire_time = 0.0;
    bool cancel_on_shutdown = true;
    bool active = true;
    bool called = false;
    bool cancelled = false;
    TimerCallback callback;
  };

  struct QueueEntry {
    double fire_time = 0.0;
    CallId id = 0;
    uint64_t generation = 0;
    std::shared_ptr<TaskNode> node;

    bool operator>(const QueueEntry& other) const noexcept {
      if (fire_time != other.fire_time) {
        return fire_time > other.fire_time;
      }
      return id > other.id;
    }
  };

  mutable std::mutex mutex;
  mutable std::condition_variable cv;
  double current_time = 0.0;
  bool stopped = false;
  std::priority_queue<QueueEntry, std::vector<QueueEntry>,
                      std::greater<QueueEntry>>
      queue;
  std::unordered_map<CallId, std::shared_ptr<DelayedCall>> tracked_calls;
  std::unordered_map<CallId, std::shared_ptr<TaskNode>> active_nodes;
};

class TestClock::TestDelayedCallControl final
    : public detail::DelayedCallControl {
 public:
  TestDelayedCallControl(std::weak_ptr<SharedState> state,
                         std::shared_ptr<SharedState::TaskNode> node)
      : state_(std::move(state)), node_(std::move(node)) {}

  CallId call_id() const noexcept override { return node_->id; }

  bool active() const override {
    auto state = state_.lock();
    if (!state) {
      return false;
    }
    std::lock_guard<std::mutex> lock(state->mutex);
    return node_->active;
  }

  double get_time() const override {
    auto state = state_.lock();
    if (!state) {
      return node_->fire_time;
    }
    std::lock_guard<std::mutex> lock(state->mutex);
    return node_->fire_time;
  }

  void cancel() override {
    auto state = state_.lock();
    if (!state) {
      throw std::logic_error("Cannot cancel DelayedCall: TestClock no longer exists");
    }
    TimerCallback dropped_callback;
    {
      std::lock_guard<std::mutex> lock(state->mutex);
      if (node_->called) {
        throw std::logic_error("Cannot cancel DelayedCall: already called");
      }
      if (node_->cancelled || !node_->active) {
        throw std::logic_error("Cannot cancel DelayedCall: already cancelled");
      }
      node_->active = false;
      node_->cancelled = true;
      ++node_->generation;
      dropped_callback = std::move(node_->callback);
      state->active_nodes.erase(node_->id);
      state->tracked_calls.erase(node_->id);
    }
  }

  void delay(double seconds_later) override {
    if (!std::isfinite(seconds_later)) {
      throw std::invalid_argument("Delay must be finite");
    }
    auto state = state_.lock();
    if (!state) {
      throw std::logic_error("Cannot delay DelayedCall: TestClock no longer exists");
    }
    std::lock_guard<std::mutex> lock(state->mutex);
    if (node_->called) {
      throw std::logic_error("Cannot delay DelayedCall: already called");
    }
    if (node_->cancelled || !node_->active) {
      throw std::logic_error("Cannot delay DelayedCall: already cancelled");
    }
    node_->fire_time += seconds_later;
    ++node_->generation;
    state->queue.push(SharedState::QueueEntry{node_->fire_time, node_->id,
                                              node_->generation, node_});
  }

  void reset(double seconds_from_now) override {
    if (!std::isfinite(seconds_from_now)) {
      throw std::invalid_argument("Reset delay must be finite");
    }
    auto state = state_.lock();
    if (!state) {
      throw std::logic_error("Cannot reset DelayedCall: TestClock no longer exists");
    }
    std::lock_guard<std::mutex> lock(state->mutex);
    if (node_->called) {
      throw std::logic_error("Cannot reset DelayedCall: already called");
    }
    if (node_->cancelled || !node_->active) {
      throw std::logic_error("Cannot reset DelayedCall: already cancelled");
    }
    node_->fire_time = state->current_time + std::max(0.0, seconds_from_now);
    ++node_->generation;
    state->queue.push(SharedState::QueueEntry{node_->fire_time, node_->id,
                                              node_->generation, node_});
  }

 private:
  std::weak_ptr<SharedState> state_;
  std::shared_ptr<SharedState::TaskNode> node_;
};

TestClock::TestClock(double initial_time_sec, std::string server_name)
    : Clock(std::move(server_name)),
      state_(std::make_shared<SharedState>()) {
  state_->current_time = initial_time_sec;
}

TestClock::~TestClock() { shutdown(); }

TestClock TestClock::from_msec(int64_t initial_time_msec,
                               std::string server_name) {
  return TestClock(static_cast<double>(initial_time_msec) / 1000.0,
                   std::move(server_name));
}

double TestClock::time() const {
  std::lock_guard<std::mutex> lock(state_->mutex);
  return state_->current_time;
}

int64_t TestClock::time_msec() const {
  std::lock_guard<std::mutex> lock(state_->mutex);
  // Небольшой допуск 1e-9 компенсирует погрешность двоичного представления (например, 0.1 + 0.2).
  return static_cast<int64_t>(std::floor(state_->current_time * 1000.0 + 1e-9));
}

std::shared_ptr<DelayedCall> TestClock::call_later(double delay_sec,
                                                   TimerCallback callback,
                                                   bool cancel_on_shutdown) {
  if (is_shutdown()) {
    throw std::runtime_error(
        "Cannot start delayed call. Clock has been shutdown");
  }
  if (!std::isfinite(delay_sec)) {
    throw std::invalid_argument("call_later delay must be finite");
  }

  const CallId id = next_call_id();
  auto node = std::make_shared<SharedState::TaskNode>();
  node->id = id;
  node->generation = 0;
  node->cancel_on_shutdown = cancel_on_shutdown;
  node->active = true;
  node->callback = std::move(callback);

  auto control = std::make_shared<TestDelayedCallControl>(state_, node);
  auto wrapped = std::make_shared<DelayedCall>(std::move(control));

  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    if (state_->stopped) {
      throw std::runtime_error(
          "Cannot start delayed call. Clock has been shutdown");
    }
    node->fire_time = state_->current_time + std::max(0.0, delay_sec);
    state_->active_nodes.emplace(id, node);
    if (cancel_on_shutdown) {
      state_->tracked_calls.emplace(id, wrapped);
    }
    state_->queue.push(SharedState::QueueEntry{node->fire_time, id,
                                               node->generation, node});
  }
  return wrapped;
}

void TestClock::sleep(double duration_sec) {
  if (duration_sec <= 0.0 || !std::isfinite(duration_sec)) {
    return;
  }
  std::unique_lock<std::mutex> lock(state_->mutex);
  const double wake_up_time = state_->current_time + duration_sec;
  state_->cv.wait(lock, [&]() {
    return state_->stopped || state_->current_time >= wake_up_time;
  });
}

void TestClock::cancel_all_delayed_calls(bool ignore_errs) {
  std::vector<std::shared_ptr<DelayedCall>> calls;
  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    calls.reserve(state_->tracked_calls.size());
    for (const auto& [id, call] : state_->tracked_calls) {
      calls.push_back(call);
    }
  }
  for (const auto& call : calls) {
    try {
      call->cancel();
    } catch (...) {
      if (!ignore_errs) {
        throw;
      }
    }
  }
  std::lock_guard<std::mutex> lock(state_->mutex);
  state_->tracked_calls.clear();
}

void TestClock::shutdown() {
  if (is_shutdown_.exchange(true, std::memory_order_acq_rel)) {
    return;
  }
  fire_system_event("shutdown");
  cancel_all_looping_calls(true);
  cancel_all_delayed_calls(true);

  std::vector<TimerCallback> dropped_callbacks;
  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    state_->stopped = true;
    for (auto& [id, node] : state_->active_nodes) {
      node->active = false;
      node->cancelled = true;
      if (node->callback) {
        dropped_callbacks.push_back(std::move(node->callback));
      }
    }
    state_->active_nodes.clear();
    state_->tracked_calls.clear();
    while (!state_->queue.empty()) {
      state_->queue.pop();
    }
  }
  state_->cv.notify_all();
  dropped_callbacks.clear();
}

void TestClock::set_time(double time_sec) {
  if (!std::isfinite(time_sec)) {
    throw std::invalid_argument("TestClock time must be finite");
  }
  bool changed = false;
  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    if (state_->current_time != time_sec) {
      state_->current_time = time_sec;
      changed = true;
    }
  }
  if (changed) {
    state_->cv.notify_all();
  }
}

void TestClock::set_time_msec(int64_t time_msec) {
  set_time(static_cast<double>(time_msec) / 1000.0);
}

size_t TestClock::advance(double seconds) {
  if (!std::isfinite(seconds) || seconds < 0.0) {
    throw std::invalid_argument("TestClock::advance seconds must be >= 0");
  }
  double target = 0.0;
  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    target = state_->current_time + seconds;
  }
  return advance_to(target);
}

size_t TestClock::advance_msec(int64_t milliseconds) {
  if (milliseconds < 0) {
    throw std::invalid_argument("TestClock::advance_msec must be >= 0");
  }
  return advance(static_cast<double>(milliseconds) / 1000.0);
}

size_t TestClock::advance_to(double target_time_sec) {
  if (!std::isfinite(target_time_sec)) {
    throw std::invalid_argument("TestClock::advance_to target must be finite");
  }

  size_t executed = 0;
  while (true) {
    TimerCallback callback_to_run;
    bool found_task = false;
    bool time_updated = false;
    {
      std::lock_guard<std::mutex> lock(state_->mutex);
      if (state_->stopped) {
        break;
      }

      while (!state_->queue.empty()) {
        const auto& top = state_->queue.top();
        if (!top.node->active || top.node->generation != top.generation) {
          state_->queue.pop();
          continue;
        }
        if (top.fire_time > target_time_sec) {
          break;
        }

        auto node = top.node;
        state_->queue.pop();
        // Обновляем текущее время ДО вызова колбэка, чтобы колбэк видел актуальное время.
        if (node->fire_time > state_->current_time) {
          state_->current_time = node->fire_time;
          time_updated = true;
        }
        node->active = false;
        node->called = true;
        callback_to_run = std::move(node->callback);
        found_task = true;
        state_->active_nodes.erase(node->id);
        if (node->cancel_on_shutdown) {
          state_->tracked_calls.erase(node->id);
        }
        break;
      }

      if (!found_task) {
        if (target_time_sec > state_->current_time) {
          state_->current_time = target_time_sec;
          time_updated = true;
        }
      }
    }

    if (time_updated) {
      state_->cv.notify_all();
    }

    if (!found_task) {
      break;
    }

    ++executed;
    if (callback_to_run) {
      try {
        callback_to_run();
      } catch (...) {
        log_uncaught_timer_exception("TestClock::call_later",
                                     std::current_exception());
      }
    }
  }
  return executed;
}

size_t TestClock::pump(double step_sec) { return advance(step_sec); }

size_t TestClock::pending_calls() const {
  std::lock_guard<std::mutex> lock(state_->mutex);
  return state_->active_nodes.size();
}

}  // namespace pcp::util
