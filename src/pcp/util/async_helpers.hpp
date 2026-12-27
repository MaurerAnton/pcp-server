#pragma once

// Асинхронные примитивы синхронизации, управления конкурентностью и фоновые очереди
// (перевод synapse/util/async_helpers.py, synapse/util/background_queue.py и
// synapse/util/batching_queue.py из Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"
#include "pcp/logging/context.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"
#include "pcp/util/system_utils.hpp"

#include <concepts>
#include <coroutine>
#include <exception>
#include <iterator>
#include <type_traits>

namespace pcp::util {

// ============================================================================
// Исключения асинхронных операций (TimeoutError, AlreadyCalledError)
// ============================================================================

// Исключение истечения времени ожидания асинхронной операции (аналог defer.TimeoutError).
class TimeoutError : public std::runtime_error {
 public:
  explicit TimeoutError(const std::string& message = "Timed out");
  explicit TimeoutError(double timeout_sec);

  std::optional<double> timeout_seconds() const noexcept { return timeout_sec_; }

 private:
  std::optional<double> timeout_sec_;
};

// Исключение повторного разрешения уже завершённого Deferred (аналог defer.AlreadyCalledError).
class AlreadyCalledError : public std::logic_error {
 public:
  explicit AlreadyCalledError(const std::string& message = "Deferred already called")
      : std::logic_error(message) {}
};

// ============================================================================
// Deferred<T> — потокобезопасный аналог twisted.internet.defer.Deferred
// с поддержкой колбэков, цепочек, отмены (canceller) и паузы (pause/unpause).
// ============================================================================

template <typename T>
class Deferred;

namespace detail {

inline std::shared_ptr<pcp::logging::Logger> async_helpers_logger() {
  return pcp::logging::get_logger("synapse.util.async_helpers");
}

enum class DeferredResolution : std::uint8_t {
  Pending,
  Succeeded,
  Failed,
};

}  // namespace detail

template <typename T>
class Deferred {
 public:
  using SuccessCallback = std::function<void(const T&)>;
  using ErrorCallback = std::function<void(std::exception_ptr)>;
  using Canceller = std::function<void(Deferred<T>&)>;

  explicit Deferred(Canceller canceller = {})
      : state_(std::make_shared<State>(std::move(canceller))) {}

  static Deferred<T> succeed(T value) {
    Deferred<T> d;
    d.callback(std::move(value));
    return d;
  }

  static Deferred<T> fail(std::exception_ptr ex) {
    Deferred<T> d;
    d.errback(std::move(ex));
    return d;
  }

  template <typename Ex>
  static Deferred<T> fail(const Ex& ex) {
    return fail(std::make_exception_ptr(ex));
  }

  bool called() const noexcept {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->resolution != detail::DeferredResolution::Pending;
  }

  bool is_ready() const noexcept {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->resolution != detail::DeferredResolution::Pending &&
           state_->pause_count == 0;
  }

  bool has_succeeded() const noexcept {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->resolution == detail::DeferredResolution::Succeeded;
  }

  bool has_failed() const noexcept {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->resolution == detail::DeferredResolution::Failed;
  }

  bool is_paused() const noexcept {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->pause_count > 0;
  }

  // Разрешает Deferred значением; бросает AlreadyCalledError, если уже разрешён.
  void callback(T value) {
    if (!try_callback(std::move(value))) {
      throw AlreadyCalledError();
    }
  }

  // Пытается разрешить Deferred значением; возвращает false, если уже разрешён.
  bool try_callback(T value) {
    std::vector<CallbackPair> to_run;
    std::optional<T> val_copy;
    {
      std::lock_guard<std::mutex> lock(state_->mutex);
      if (state_->resolution != detail::DeferredResolution::Pending) {
        return false;
      }
      state_->resolution = detail::DeferredResolution::Succeeded;
      state_->value.emplace(std::move(value));
      state_->canceller = nullptr;
      if (state_->pause_count == 0) {
        to_run.swap(state_->callbacks);
        val_copy = state_->value;
        state_->cv.notify_all();
      }
    }
    if (val_copy.has_value()) {
      for (auto& cb : to_run) {
        if (cb.on_success) {
          cb.on_success(*val_copy);
        }
      }
    }
    return true;
  }

  // Завершает Deferred исключением; бросает AlreadyCalledError, если уже разрешён.
  void errback(std::exception_ptr ex) {
    if (!try_errback(std::move(ex))) {
      throw AlreadyCalledError();
    }
  }

  template <typename Ex,
            typename = std::enable_if_t<
                !std::is_same_v<std::decay_t<Ex>, std::exception_ptr>>>
  void errback(const Ex& ex) {
    errback(std::make_exception_ptr(ex));
  }

  // Пытается завершить Deferred исключением; возвращает false, если уже разрешён.
  bool try_errback(std::exception_ptr ex) {
    if (!ex) {
      ex = std::make_exception_ptr(std::runtime_error("Unknown deferred error"));
    }
    std::vector<CallbackPair> to_run;
    {
      std::lock_guard<std::mutex> lock(state_->mutex);
      if (state_->resolution != detail::DeferredResolution::Pending) {
        return false;
      }
      state_->resolution = detail::DeferredResolution::Failed;
      state_->error = ex;
      state_->canceller = nullptr;
      if (state_->pause_count == 0) {
        to_run.swap(state_->callbacks);
        state_->cv.notify_all();
      }
    }
    for (auto& cb : to_run) {
      if (cb.on_error) {
        cb.on_error(ex);
      }
    }
    return true;
  }

  // Отменяет незавершённый Deferred: вызывает canceller (если задан), затем при необходимости
  // завершает Deferred исключением CancelledError.
  void cancel() {
    Canceller canceller_fn;
    {
      std::lock_guard<std::mutex> lock(state_->mutex);
      if (state_->resolution != detail::DeferredResolution::Pending) {
        return;
      }
      canceller_fn = std::move(state_->canceller);
      state_->canceller = nullptr;
    }

    if (canceller_fn) {
      canceller_fn(*this);
    }

    // Если canceller сам не разрешил Deferred, завершаем его CancelledError.
    try_errback(std::make_exception_ptr(CancelledError("Deferred cancelled")));
  }

  // Приостанавливает доставку результата наблюдателям и ожидающим потокам.
  void pause() {
    std::lock_guard<std::mutex> lock(state_->mutex);
    ++state_->pause_count;
  }

  // Возобновляет доставку результата; при достижении pause_count == 0 доставляет результат.
  void unpause() {
    std::vector<CallbackPair> to_run;
    detail::DeferredResolution res = detail::DeferredResolution::Pending;
    std::optional<T> val_copy;
    std::exception_ptr err_copy;
    {
      std::lock_guard<std::mutex> lock(state_->mutex);
      if (state_->pause_count > 0) {
        --state_->pause_count;
      }
      if (state_->pause_count == 0 &&
          state_->resolution != detail::DeferredResolution::Pending) {
        res = state_->resolution;
        to_run.swap(state_->callbacks);
        if (res == detail::DeferredResolution::Succeeded) {
          val_copy = state_->value;
        } else {
          err_copy = state_->error;
        }
        state_->cv.notify_all();
      }
    }
    if (res == detail::DeferredResolution::Succeeded && val_copy.has_value()) {
      for (auto& cb : to_run) {
        if (cb.on_success) {
          cb.on_success(*val_copy);
        }
      }
    } else if (res == detail::DeferredResolution::Failed) {
      for (auto& cb : to_run) {
        if (cb.on_error) {
          cb.on_error(err_copy);
        }
      }
    }
  }

  void add_callbacks(SuccessCallback on_success, ErrorCallback on_error = {}) {
    detail::DeferredResolution immediate_res = detail::DeferredResolution::Pending;
    std::optional<T> val_copy;
    std::exception_ptr err_copy;
    {
      std::lock_guard<std::mutex> lock(state_->mutex);
      if (state_->resolution != detail::DeferredResolution::Pending &&
          state_->pause_count == 0) {
        immediate_res = state_->resolution;
        if (immediate_res == detail::DeferredResolution::Succeeded) {
          val_copy = state_->value;
        } else {
          err_copy = state_->error;
        }
      } else {
        state_->callbacks.push_back(
            CallbackPair{std::move(on_success), std::move(on_error)});
        return;
      }
    }
    if (immediate_res == detail::DeferredResolution::Succeeded) {
      if (on_success && val_copy.has_value()) {
        on_success(*val_copy);
      }
    } else if (immediate_res == detail::DeferredResolution::Failed) {
      if (on_error) {
        on_error(err_copy);
      }
    }
  }

  void add_callback(SuccessCallback on_success) {
    add_callbacks(std::move(on_success), {});
  }

  void add_errback(ErrorCallback on_error) {
    add_callbacks({}, std::move(on_error));
  }

  void add_both(std::function<void()> on_done) {
    add_callbacks(
        [on_done](const T&) {
          if (on_done) {
            on_done();
          }
        },
        [on_done](std::exception_ptr) {
          if (on_done) {
            on_done();
          }
        });
  }

  // Перенаправляет результат этого Deferred в другой Deferred (аналог chainDeferred).
  void chain_deferred(Deferred<T> other) {
    add_callbacks(
        [other](const T& v) mutable { other.try_callback(v); },
        [other](std::exception_ptr ex) mutable { other.try_errback(std::move(ex)); });
  }

  // Блокирует вызывающий поток до завершения и снятия всех пауз; возвращает T или бросает исключение.
  T wait() const {
    std::unique_lock<std::mutex> lock(state_->mutex);
    state_->cv.wait(lock, [&] {
      return state_->resolution != detail::DeferredResolution::Pending &&
             state_->pause_count == 0;
    });
    if (state_->resolution == detail::DeferredResolution::Failed) {
      std::rethrow_exception(state_->error);
    }
    return *state_->value;
  }

  // Ожидает завершения не дольше timeout; возвращает true, если результат готов.
  template <typename Rep, typename Period>
  bool wait_for(std::chrono::duration<Rep, Period> timeout) const {
    std::unique_lock<std::mutex> lock(state_->mutex);
    return state_->cv.wait_for(lock, timeout, [&] {
      return state_->resolution != detail::DeferredResolution::Pending &&
             state_->pause_count == 0;
    });
  }

  const void* identity() const noexcept { return state_.get(); }

 private:
  struct CallbackPair {
    SuccessCallback on_success;
    ErrorCallback on_error;
  };

  struct State {
    explicit State(Canceller c) : canceller(std::move(c)) {}

    mutable std::mutex mutex;
    mutable std::condition_variable cv;
    detail::DeferredResolution resolution = detail::DeferredResolution::Pending;
    std::optional<T> value;
    std::exception_ptr error;
    int pause_count = 0;
    Canceller canceller;
    std::vector<CallbackPair> callbacks;
  };

  std::shared_ptr<State> state_;
};

// Специализация Deferred<void>.
template <>
class Deferred<void> {
 public:
  using SuccessCallback = std::function<void()>;
  using ErrorCallback = std::function<void(std::exception_ptr)>;
  using Canceller = std::function<void(Deferred<void>&)>;

  explicit Deferred(Canceller canceller = {})
      : state_(std::make_shared<State>(std::move(canceller))) {}

  static Deferred<void> succeed() {
    Deferred<void> d;
    d.callback();
    return d;
  }

  static Deferred<void> fail(std::exception_ptr ex) {
    Deferred<void> d;
    d.errback(std::move(ex));
    return d;
  }

  template <typename Ex>
  static Deferred<void> fail(const Ex& ex) {
    return fail(std::make_exception_ptr(ex));
  }

  bool called() const noexcept {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->resolution != detail::DeferredResolution::Pending;
  }

  bool is_ready() const noexcept {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->resolution != detail::DeferredResolution::Pending &&
           state_->pause_count == 0;
  }

  bool has_succeeded() const noexcept {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->resolution == detail::DeferredResolution::Succeeded;
  }

  bool has_failed() const noexcept {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->resolution == detail::DeferredResolution::Failed;
  }

  bool is_paused() const noexcept {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->pause_count > 0;
  }

  void callback() {
    if (!try_callback()) {
      throw AlreadyCalledError();
    }
  }

  bool try_callback() {
    std::vector<CallbackPair> to_run;
    {
      std::lock_guard<std::mutex> lock(state_->mutex);
      if (state_->resolution != detail::DeferredResolution::Pending) {
        return false;
      }
      state_->resolution = detail::DeferredResolution::Succeeded;
      state_->canceller = nullptr;
      if (state_->pause_count == 0) {
        to_run.swap(state_->callbacks);
        state_->cv.notify_all();
      }
    }
    for (auto& cb : to_run) {
      if (cb.on_success) {
        cb.on_success();
      }
    }
    return true;
  }

  void errback(std::exception_ptr ex) {
    if (!try_errback(std::move(ex))) {
      throw AlreadyCalledError();
    }
  }

  template <typename Ex,
            typename = std::enable_if_t<
                !std::is_same_v<std::decay_t<Ex>, std::exception_ptr>>>
  void errback(const Ex& ex) {
    errback(std::make_exception_ptr(ex));
  }

  bool try_errback(std::exception_ptr ex) {
    if (!ex) {
      ex = std::make_exception_ptr(std::runtime_error("Unknown deferred error"));
    }
    std::vector<CallbackPair> to_run;
    {
      std::lock_guard<std::mutex> lock(state_->mutex);
      if (state_->resolution != detail::DeferredResolution::Pending) {
        return false;
      }
      state_->resolution = detail::DeferredResolution::Failed;
      state_->error = ex;
      state_->canceller = nullptr;
      if (state_->pause_count == 0) {
        to_run.swap(state_->callbacks);
        state_->cv.notify_all();
      }
    }
    for (auto& cb : to_run) {
      if (cb.on_error) {
        cb.on_error(ex);
      }
    }
    return true;
  }

  void cancel() {
    Canceller canceller_fn;
    {
      std::lock_guard<std::mutex> lock(state_->mutex);
      if (state_->resolution != detail::DeferredResolution::Pending) {
        return;
      }
      canceller_fn = std::move(state_->canceller);
      state_->canceller = nullptr;
    }

    if (canceller_fn) {
      canceller_fn(*this);
    }

    try_errback(std::make_exception_ptr(CancelledError("Deferred cancelled")));
  }

  void pause() {
    std::lock_guard<std::mutex> lock(state_->mutex);
    ++state_->pause_count;
  }

  void unpause() {
    std::vector<CallbackPair> to_run;
    detail::DeferredResolution res = detail::DeferredResolution::Pending;
    std::exception_ptr err_copy;
    {
      std::lock_guard<std::mutex> lock(state_->mutex);
      if (state_->pause_count > 0) {
        --state_->pause_count;
      }
      if (state_->pause_count == 0 &&
          state_->resolution != detail::DeferredResolution::Pending) {
        res = state_->resolution;
        to_run.swap(state_->callbacks);
        err_copy = state_->error;
        state_->cv.notify_all();
      }
    }
    if (res == detail::DeferredResolution::Succeeded) {
      for (auto& cb : to_run) {
        if (cb.on_success) {
          cb.on_success();
        }
      }
    } else if (res == detail::DeferredResolution::Failed) {
      for (auto& cb : to_run) {
        if (cb.on_error) {
          cb.on_error(err_copy);
        }
      }
    }
  }

  void add_callbacks(SuccessCallback on_success, ErrorCallback on_error = {}) {
    detail::DeferredResolution immediate_res = detail::DeferredResolution::Pending;
    std::exception_ptr err_copy;
    {
      std::lock_guard<std::mutex> lock(state_->mutex);
      if (state_->resolution != detail::DeferredResolution::Pending &&
          state_->pause_count == 0) {
        immediate_res = state_->resolution;
        err_copy = state_->error;
      } else {
        state_->callbacks.push_back(
            CallbackPair{std::move(on_success), std::move(on_error)});
        return;
      }
    }
    if (immediate_res == detail::DeferredResolution::Succeeded) {
      if (on_success) {
        on_success();
      }
    } else if (immediate_res == detail::DeferredResolution::Failed) {
      if (on_error) {
        on_error(err_copy);
      }
    }
  }

  void add_callback(SuccessCallback on_success) {
    add_callbacks(std::move(on_success), {});
  }

  void add_errback(ErrorCallback on_error) {
    add_callbacks({}, std::move(on_error));
  }

  void add_both(std::function<void()> on_done) {
    add_callbacks(
        [on_done]() {
          if (on_done) {
            on_done();
          }
        },
        [on_done](std::exception_ptr) {
          if (on_done) {
            on_done();
          }
        });
  }

  void chain_deferred(Deferred<void> other) {
    add_callbacks(
        [other]() mutable { other.try_callback(); },
        [other](std::exception_ptr ex) mutable { other.try_errback(std::move(ex)); });
  }

  void wait() const {
    std::unique_lock<std::mutex> lock(state_->mutex);
    state_->cv.wait(lock, [&] {
      return state_->resolution != detail::DeferredResolution::Pending &&
             state_->pause_count == 0;
    });
    if (state_->resolution == detail::DeferredResolution::Failed) {
      std::rethrow_exception(state_->error);
    }
  }

  template <typename Rep, typename Period>
  bool wait_for(std::chrono::duration<Rep, Period> timeout) const {
    std::unique_lock<std::mutex> lock(state_->mutex);
    return state_->cv.wait_for(lock, timeout, [&] {
      return state_->resolution != detail::DeferredResolution::Pending &&
             state_->pause_count == 0;
    });
  }

  const void* identity() const noexcept { return state_.get(); }

 private:
  struct CallbackPair {
    SuccessCallback on_success;
    ErrorCallback on_error;
  };

  struct State {
    explicit State(Canceller c) : canceller(std::move(c)) {}

    mutable std::mutex mutex;
    mutable std::condition_variable cv;
    detail::DeferredResolution resolution = detail::DeferredResolution::Pending;
    std::exception_ptr error;
    int pause_count = 0;
    Canceller canceller;
    std::vector<CallbackPair> callbacks;
  };

  std::shared_ptr<State> state_;
};

// ============================================================================
// AbstractObservableDeferred<T> и ObservableDeferred<T>
// (перевод AbstractObservableDeferred / ObservableDeferred из async_helpers.py)
// ============================================================================

template <typename T>
class AbstractObservableDeferred {
 public:
  virtual ~AbstractObservableDeferred() = default;
  virtual Deferred<T> observe() = 0;
  virtual bool has_observers() const = 0;
};

template <typename T>
class ObservableDeferred : public AbstractObservableDeferred<T> {
 public:
  explicit ObservableDeferred(Deferred<T> deferred, bool consume_errors = false)
      : state_(std::make_shared<State>(std::move(deferred), consume_errors)) {
    std::weak_ptr<State> weak_state = state_;
    state_->deferred.add_callbacks(
        [weak_state](const T& r) {
          auto st = weak_state.lock();
          if (!st) {
            return;
          }
          std::vector<std::pair<std::uint64_t, Deferred<T>>> observers;
          {
            std::lock_guard<std::mutex> lock(st->mutex);
            st->resolution = detail::DeferredResolution::Succeeded;
            st->value.emplace(r);
            observers.swap(st->observers);
          }
          for (auto& entry : observers) {
            try {
              entry.second.callback(r);
            } catch (const CancelledError&) {
              // Игнорируем отмену отдельного наблюдателя.
            } catch (const AlreadyCalledError&) {
              // Наблюдатель мог быть отменён одновременно с доставкой результата.
            } catch (const std::exception&) {
              detail::async_helpers_logger()->exception(
                  "Observer threw an exception on .callback(), ignoring...");
            }
          }
        },
        [weak_state](std::exception_ptr ex) {
          auto st = weak_state.lock();
          if (!st) {
            return;
          }
          std::vector<std::pair<std::uint64_t, Deferred<T>>> observers;
          {
            std::lock_guard<std::mutex> lock(st->mutex);
            st->resolution = detail::DeferredResolution::Failed;
            st->error = ex;
            observers.swap(st->observers);
          }
          for (auto& entry : observers) {
            try {
              entry.second.errback(ex);
            } catch (const CancelledError&) {
            } catch (const AlreadyCalledError&) {
            } catch (const std::exception&) {
              detail::async_helpers_logger()->exception(
                  "Observer threw an exception on .errback(), ignoring...");
            }
          }
        });
  }

  // Создаёт нового независимого наблюдателя; его отмена не затрагивает исходный Deferred.
  Deferred<T> observe() override {
    std::lock_guard<std::mutex> lock(state_->mutex);
    if (state_->resolution == detail::DeferredResolution::Pending) {
      const std::uint64_t observer_id = ++state_->next_observer_id;
      std::weak_ptr<State> weak_state = state_;
      Deferred<T> d([weak_state, observer_id](Deferred<T>&) {
        auto st = weak_state.lock();
        if (!st) {
          return;
        }
        std::lock_guard<std::mutex> inner_lock(st->mutex);
        if (st->resolution != detail::DeferredResolution::Pending) {
          return;
        }
        auto it = std::find_if(
            st->observers.begin(), st->observers.end(),
            [observer_id](const auto& p) { return p.first == observer_id; });
        if (it != st->observers.end()) {
          st->observers.erase(it);
        }
      });
      state_->observers.emplace_back(observer_id, d);
      return d;
    }
    if (state_->resolution == detail::DeferredResolution::Succeeded) {
      return Deferred<T>::succeed(*state_->value);
    }
    return Deferred<T>::fail(state_->error);
  }

  std::vector<Deferred<T>> observers() const {
    std::lock_guard<std::mutex> lock(state_->mutex);
    std::vector<Deferred<T>> out;
    out.reserve(state_->observers.size());
    for (const auto& entry : state_->observers) {
      out.push_back(entry.second);
    }
    return out;
  }

  bool has_observers() const override {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return !state_->observers.empty();
  }

  bool has_called() const noexcept {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->resolution != detail::DeferredResolution::Pending;
  }

  bool has_succeeded() const noexcept {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->resolution == detail::DeferredResolution::Succeeded;
  }

  bool has_failed() const noexcept {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->resolution == detail::DeferredResolution::Failed;
  }

  bool consume_errors() const noexcept { return state_->consume_errors; }

  // Возвращает результат, если Deferred уже разрешён; иначе бросает std::logic_error
  // (или перебрасывает сохранённое исключение при ошибке).
  T get_result() const {
    std::lock_guard<std::mutex> lock(state_->mutex);
    if (state_->resolution == detail::DeferredResolution::Pending) {
      throw std::logic_error("ObservableDeferred has no result yet");
    }
    if (state_->resolution == detail::DeferredResolution::Failed) {
      std::rethrow_exception(state_->error);
    }
    return *state_->value;
  }

  std::exception_ptr get_failure() const noexcept {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->error;
  }

  T wait() { return observe().wait(); }

  const Deferred<T>& underlying() const noexcept { return state_->deferred; }

 private:
  struct State {
    State(Deferred<T> d, bool consume)
        : deferred(std::move(d)), consume_errors(consume) {}

    mutable std::mutex mutex;
    Deferred<T> deferred;
    bool consume_errors = false;
    detail::DeferredResolution resolution = detail::DeferredResolution::Pending;
    std::optional<T> value;
    std::exception_ptr error;
    std::uint64_t next_observer_id = 0;
    std::vector<std::pair<std::uint64_t, Deferred<T>>> observers;
  };

  std::shared_ptr<State> state_;
};

// Специализация ObservableDeferred<void>.
template <>
class ObservableDeferred<void> : public AbstractObservableDeferred<void> {
 public:
  explicit ObservableDeferred(Deferred<void> deferred, bool consume_errors = false)
      : state_(std::make_shared<State>(std::move(deferred), consume_errors)) {
    std::weak_ptr<State> weak_state = state_;
    state_->deferred.add_callbacks(
        [weak_state]() {
          auto st = weak_state.lock();
          if (!st) {
            return;
          }
          std::vector<std::pair<std::uint64_t, Deferred<void>>> observers;
          {
            std::lock_guard<std::mutex> lock(st->mutex);
            st->resolution = detail::DeferredResolution::Succeeded;
            observers.swap(st->observers);
          }
          for (auto& entry : observers) {
            try {
              entry.second.callback();
            } catch (const CancelledError&) {
            } catch (const AlreadyCalledError&) {
            } catch (const std::exception&) {
              detail::async_helpers_logger()->exception(
                  "Observer threw an exception on .callback(), ignoring...");
            }
          }
        },
        [weak_state](std::exception_ptr ex) {
          auto st = weak_state.lock();
          if (!st) {
            return;
          }
          std::vector<std::pair<std::uint64_t, Deferred<void>>> observers;
          {
            std::lock_guard<std::mutex> lock(st->mutex);
            st->resolution = detail::DeferredResolution::Failed;
            st->error = ex;
            observers.swap(st->observers);
          }
          for (auto& entry : observers) {
            try {
              entry.second.errback(ex);
            } catch (const CancelledError&) {
            } catch (const AlreadyCalledError&) {
            } catch (const std::exception&) {
              detail::async_helpers_logger()->exception(
                  "Observer threw an exception on .errback(), ignoring...");
            }
          }
        });
  }

  Deferred<void> observe() override {
    std::lock_guard<std::mutex> lock(state_->mutex);
    if (state_->resolution == detail::DeferredResolution::Pending) {
      const std::uint64_t observer_id = ++state_->next_observer_id;
      std::weak_ptr<State> weak_state = state_;
      Deferred<void> d([weak_state, observer_id](Deferred<void>&) {
        auto st = weak_state.lock();
        if (!st) {
          return;
        }
        std::lock_guard<std::mutex> inner_lock(st->mutex);
        if (st->resolution != detail::DeferredResolution::Pending) {
          return;
        }
        auto it = std::find_if(
            st->observers.begin(), st->observers.end(),
            [observer_id](const auto& p) { return p.first == observer_id; });
        if (it != st->observers.end()) {
          st->observers.erase(it);
        }
      });
      state_->observers.emplace_back(observer_id, d);
      return d;
    }
    if (state_->resolution == detail::DeferredResolution::Succeeded) {
      return Deferred<void>::succeed();
    }
    return Deferred<void>::fail(state_->error);
  }

  std::vector<Deferred<void>> observers() const {
    std::lock_guard<std::mutex> lock(state_->mutex);
    std::vector<Deferred<void>> out;
    out.reserve(state_->observers.size());
    for (const auto& entry : state_->observers) {
      out.push_back(entry.second);
    }
    return out;
  }

  bool has_observers() const override {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return !state_->observers.empty();
  }

  bool has_called() const noexcept {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->resolution != detail::DeferredResolution::Pending;
  }

  bool has_succeeded() const noexcept {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->resolution == detail::DeferredResolution::Succeeded;
  }

  bool has_failed() const noexcept {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->resolution == detail::DeferredResolution::Failed;
  }

  void get_result() const {
    std::lock_guard<std::mutex> lock(state_->mutex);
    if (state_->resolution == detail::DeferredResolution::Pending) {
      throw std::logic_error("ObservableDeferred has no result yet");
    }
    if (state_->resolution == detail::DeferredResolution::Failed) {
      std::rethrow_exception(state_->error);
    }
  }

  std::exception_ptr get_failure() const noexcept {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->error;
  }

  void wait() { observe().wait(); }

  const Deferred<void>& underlying() const noexcept { return state_->deferred; }

 private:
  struct State {
    State(Deferred<void> d, bool consume)
        : deferred(std::move(d)), consume_errors(consume) {}

    mutable std::mutex mutex;
    Deferred<void> deferred;
    bool consume_errors = false;
    detail::DeferredResolution resolution = detail::DeferredResolution::Pending;
    std::exception_ptr error;
    std::uint64_t next_observer_id = 0;
    std::vector<std::pair<std::uint64_t, Deferred<void>>> observers;
  };

  std::shared_ptr<State> state_;
};

// ============================================================================
// DoneAwaitable<R> и maybe_awaitable
// ============================================================================

template <typename R>
class DoneAwaitable {
 public:
  explicit DoneAwaitable(R value) : value_(std::move(value)) {}

  const R& value() const noexcept { return value_; }
  R& value() noexcept { return value_; }
  R get() && { return std::move(value_); }
  const R& get() const& { return value_; }

  // Поддержка co_await в корутинах C++23.
  constexpr bool await_ready() const noexcept { return true; }
  void await_suspend(std::coroutine_handle<>) const noexcept {}
  R await_resume() && { return std::move(value_); }
  const R& await_resume() const& { return value_; }

 private:
  R value_;
};

template <>
class DoneAwaitable<void> {
 public:
  constexpr bool await_ready() const noexcept { return true; }
  void await_suspend(std::coroutine_handle<>) const noexcept {}
  void await_resume() const noexcept {}
  void get() const noexcept {}
};

template <typename T>
Deferred<T> maybe_awaitable(Deferred<T> d) {
  return d;
}

template <typename T>
std::future<T> maybe_awaitable(std::future<T> fut) {
  return fut;
}

template <typename T>
DoneAwaitable<std::decay_t<T>> maybe_awaitable(T&& value) {
  return DoneAwaitable<std::decay_t<T>>(std::forward<T>(value));
}

// ============================================================================
// stop_cancellation, delay_cancellation, DelayCancellation, observe_deferred, timeout_deferred
// ============================================================================

// Защищает исходный Deferred от отмены, оборачивая его в новый Deferred.
template <typename T>
Deferred<T> stop_cancellation(Deferred<T> deferred) {
  Deferred<T> new_deferred;
  deferred.chain_deferred(new_deferred);
  return new_deferred;
}

// Откладывает отмену Deferred до момента завершения исходной операции (аналог delay_cancellation).
template <typename T>
Deferred<T> delay_cancellation(Deferred<T> deferred) {
  Deferred<T> new_deferred([deferred](Deferred<T>& wrapper) mutable {
    // Приостанавливаем обёртку, ставим CancelledError и снимаем паузу лишь после завершения оригинала.
    wrapper.pause();
    {
      pcp::logging::PreserveLoggingContext preserve;
      wrapper.try_errback(
          std::make_exception_ptr(CancelledError("Deferred cancelled")));
    }
    deferred.add_both([wrapper]() mutable { wrapper.unpause(); });
  });
  deferred.chain_deferred(new_deferred);
  return new_deferred;
}

// Класс-обёртка отложенной отмены для синхронных/асинхронных блоков и Deferred.
// Во время выполнения вложенной функции отмена токена не прерывает её досрочно,
// но после завершения функции бросается CancelledError, если токен был отменён.
class DelayCancellation {
 public:
  explicit DelayCancellation(CancellationToken token = CancellationToken::none()) noexcept;
  ~DelayCancellation() noexcept = default;

  DelayCancellation(const DelayCancellation&) = delete;
  DelayCancellation& operator=(const DelayCancellation&) = delete;

  // Оборачивает Deferred с семантикой delay_cancellation.
  template <typename T>
  static Deferred<T> wrap(Deferred<T> deferred) {
    return delay_cancellation(std::move(deferred));
  }

  // Выполняет fn до полного завершения, откладывая проверку отмены токена до выхода из fn.
  template <typename Fn>
  decltype(auto) run(Fn&& fn) const {
    using R = std::invoke_result_t<Fn>;
    if constexpr (std::is_void_v<R>) {
      std::invoke(std::forward<Fn>(fn));
      token_.throw_if_cancelled();
      return;
    } else {
      auto result = std::invoke(std::forward<Fn>(fn));
      token_.throw_if_cancelled();
      return result;
    }
  }

  const CancellationToken& token() const noexcept { return token_; }
  bool is_cancelled() const noexcept { return token_.is_cancelled(); }

 private:
  CancellationToken token_;
};

// Возвращает новый Deferred-наблюдатель, не затрагивающий цепочку исходного Deferred.
template <typename T>
Deferred<T> observe_deferred(Deferred<T> d) {
  Deferred<T> new_deferred;
  if constexpr (std::is_void_v<T>) {
    d.add_callbacks(
        [new_deferred]() mutable { new_deferred.try_callback(); },
        [new_deferred](std::exception_ptr ex) mutable {
          new_deferred.try_errback(std::move(ex));
        });
  } else {
    d.add_callbacks(
        [new_deferred](const T& r) mutable { new_deferred.try_callback(r); },
        [new_deferred](std::exception_ptr ex) mutable {
          new_deferred.try_errback(std::move(ex));
        });
  }
  return new_deferred;
}

// Оборачивает Deferred с таймаутом через Clock, корректно обрабатывая исключения в canceller
// (прямой перевод timeout_deferred из synapse/util/async_helpers.py, Twisted #9534).
template <typename T>
Deferred<T> timeout_deferred(Deferred<T> deferred,
                             double timeout_sec,
                             Clock& clock,
                             bool cancel_on_shutdown = true) {
  struct TimeoutState {
    std::atomic<bool> timed_out{false};
    std::mutex call_mutex;
    std::shared_ptr<DelayedCall> delayed_call;
  };

  auto st = std::make_shared<TimeoutState>();
  Deferred<T> new_d;

  auto time_it_out = [st, deferred, new_d, timeout_sec]() mutable {
    st->timed_out.store(true, std::memory_order_release);
    try {
      pcp::logging::PreserveLoggingContext preserve;
      deferred.cancel();
    } catch (const std::exception&) {
      // Исключение внутри canceller не должно ломать срабатывание таймаута.
      detail::async_helpers_logger()->exception("Canceller failed during timeout");
    } catch (...) {
      detail::async_helpers_logger()->error(
          "Unknown exception in canceller during timeout");
    }

    if (!new_d.called()) {
      pcp::logging::PreserveLoggingContext preserve;
      new_d.try_errback(std::make_exception_ptr(TimeoutError(timeout_sec)));
    }
  };

  {
    std::lock_guard<std::mutex> lock(st->call_mutex);
    st->delayed_call = clock.call_later(timeout_sec, std::move(time_it_out),
                                        cancel_on_shutdown);
  }

  auto cancel_timer = [st]() {
    std::shared_ptr<DelayedCall> dc;
    {
      std::lock_guard<std::mutex> lock(st->call_mutex);
      dc = st->delayed_call;
      st->delayed_call.reset();
    }
    if (dc && dc->active()) {
      try {
        dc->cancel();
      } catch (...) {
      }
    }
  };

  if constexpr (std::is_void_v<T>) {
    deferred.add_callbacks(
        [cancel_timer, new_d]() mutable {
          cancel_timer();
          if (!new_d.called()) {
            pcp::logging::PreserveLoggingContext preserve;
            new_d.try_callback();
          }
        },
        [st, cancel_timer, new_d, timeout_sec](std::exception_ptr ex) mutable {
          cancel_timer();
          std::exception_ptr final_ex = ex;
          if (st->timed_out.load(std::memory_order_acquire)) {
            try {
              std::rethrow_exception(ex);
            } catch (const CancelledError&) {
              final_ex = std::make_exception_ptr(TimeoutError(timeout_sec));
            } catch (...) {
            }
          }
          if (!new_d.called()) {
            pcp::logging::PreserveLoggingContext preserve;
            new_d.try_errback(std::move(final_ex));
          }
        });
  } else {
    deferred.add_callbacks(
        [cancel_timer, new_d](const T& val) mutable {
          cancel_timer();
          if (!new_d.called()) {
            pcp::logging::PreserveLoggingContext preserve;
            new_d.try_callback(val);
          }
        },
        [st, cancel_timer, new_d, timeout_sec](std::exception_ptr ex) mutable {
          cancel_timer();
          std::exception_ptr final_ex = ex;
          if (st->timed_out.load(std::memory_order_acquire)) {
            try {
              std::rethrow_exception(ex);
            } catch (const CancelledError&) {
              final_ex = std::make_exception_ptr(TimeoutError(timeout_sec));
            } catch (...) {
            }
          }
          if (!new_d.called()) {
            pcp::logging::PreserveLoggingContext preserve;
            new_d.try_errback(std::move(final_ex));
          }
        });
  }

  return new_d;
}

template <typename T>
Deferred<T> timeout_deferred(Deferred<T> deferred,
                             Duration timeout,
                             Clock& clock,
                             bool cancel_on_shutdown = true) {
  return timeout_deferred(
      std::move(deferred), timeout.as_secs(), clock, cancel_on_shutdown);
}

// ============================================================================
// gather_results, yieldable_gather_results, gather_optional_coroutines
// ============================================================================

// Объединяет вектор Deferred<T> в один Deferred<std::vector<T>>.
// При первой ошибке немедленно завершается этим исключением (аналог defer.gatherResults).
template <typename T>
Deferred<std::vector<T>> gather_results(std::vector<Deferred<T>> deferreds,
                                        bool consume_errors = false) {
  (void)consume_errors;
  if (deferreds.empty()) {
    return Deferred<std::vector<T>>::succeed({});
  }

  struct GatherState {
    std::mutex mutex;
    std::vector<std::optional<T>> results;
    std::size_t remaining = 0;
    bool failed = false;
    Deferred<std::vector<T>> output;
  };

  auto st = std::make_shared<GatherState>();
  st->results.resize(deferreds.size());
  st->remaining = deferreds.size();

  for (std::size_t i = 0; i < deferreds.size(); ++i) {
    deferreds[i].add_callbacks(
        [st, i](const T& val) {
          std::vector<T> ready;
          bool finish = false;
          {
            std::lock_guard<std::mutex> lock(st->mutex);
            if (st->failed) {
              return;
            }
            st->results[i].emplace(val);
            if (--st->remaining == 0) {
              finish = true;
              ready.reserve(st->results.size());
              for (auto& item : st->results) {
                ready.push_back(std::move(*item));
              }
            }
          }
          if (finish) {
            st->output.try_callback(std::move(ready));
          }
        },
        [st](std::exception_ptr ex) {
          bool should_fail = false;
          {
            std::lock_guard<std::mutex> lock(st->mutex);
            if (!st->failed) {
              st->failed = true;
              should_fail = true;
            }
          }
          if (should_fail) {
            st->output.try_errback(std::move(ex));
          }
        });
  }

  return st->output;
}

inline Deferred<void> gather_results(std::vector<Deferred<void>> deferreds,
                                     bool consume_errors = false) {
  (void)consume_errors;
  if (deferreds.empty()) {
    return Deferred<void>::succeed();
  }

  struct GatherVoidState {
    std::mutex mutex;
    std::size_t remaining = 0;
    bool failed = false;
    Deferred<void> output;
  };

  auto st = std::make_shared<GatherVoidState>();
  st->remaining = deferreds.size();

  for (auto& d : deferreds) {
    d.add_callbacks(
        [st]() {
          bool finish = false;
          {
            std::lock_guard<std::mutex> lock(st->mutex);
            if (st->failed) {
              return;
            }
            if (--st->remaining == 0) {
              finish = true;
            }
          }
          if (finish) {
            st->output.try_callback();
          }
        },
        [st](std::exception_ptr ex) {
          bool should_fail = false;
          {
            std::lock_guard<std::mutex> lock(st->mutex);
            if (!st->failed) {
              st->failed = true;
              should_fail = true;
            }
          }
          if (should_fail) {
            st->output.try_errback(std::move(ex));
          }
        });
  }

  return st->output;
}

// Гетерогенная версия gather_results для кортежа Deferred<Ts...>.
template <typename... Ts>
Deferred<std::tuple<Ts...>> gather_results_tuple(Deferred<Ts>... deferreds) {
  if constexpr (sizeof...(Ts) == 0) {
    return Deferred<std::tuple<>>::succeed(std::tuple<>{});
  } else {
    struct TupleState {
      std::mutex mutex;
      std::tuple<std::optional<Ts>...> values;
      std::size_t remaining = sizeof...(Ts);
      bool failed = false;
      Deferred<std::tuple<Ts...>> output;
    };

    auto st = std::make_shared<TupleState>();
    auto attach = [st]<std::size_t I, typename T>(
                      std::integral_constant<std::size_t, I>, Deferred<T>& d) {
      d.add_callbacks(
          [st](const T& v) {
            bool done = false;
            std::optional<std::tuple<Ts...>> final_tuple;
            {
              std::lock_guard<std::mutex> lock(st->mutex);
              if (st->failed) {
                return;
              }
              std::get<I>(st->values).emplace(v);
              if (--st->remaining == 0) {
                done = true;
                final_tuple.emplace(
                    std::apply([](auto&... opts) {
                      return std::make_tuple(std::move(*opts)...);
                    }, st->values));
              }
            }
            if (done && final_tuple.has_value()) {
              st->output.try_callback(std::move(*final_tuple));
            }
          },
          [st](std::exception_ptr ex) {
            bool should_fail = false;
            {
              std::lock_guard<std::mutex> lock(st->mutex);
              if (!st->failed) {
                st->failed = true;
                should_fail = true;
              }
            }
            if (should_fail) {
              st->output.try_errback(std::move(ex));
            }
          });
    };

    [&]<std::size_t... Is>(std::index_sequence<Is...>) {
      (attach(std::integral_constant<std::size_t, Is>{}, deferreds), ...);
    }(std::index_sequence_for<Ts...>{});

    return st->output;
  }
}

namespace detail {

template <typename R>
struct UnwrapAsyncResult {
  using type = R;
  static R await_val(R&& v) { return std::forward<R>(v); }
};

template <typename U>
struct UnwrapAsyncResult<Deferred<U>> {
  using type = U;
  static U await_val(Deferred<U>&& d) { return d.wait(); }
};

template <>
struct UnwrapAsyncResult<Deferred<void>> {
  using type = void;
  static void await_val(Deferred<void>&& d) { d.wait(); }
};

template <typename U>
struct UnwrapAsyncResult<std::future<U>> {
  using type = U;
  static U await_val(std::future<U>&& f) { return f.get(); }
};

template <>
struct UnwrapAsyncResult<std::future<void>> {
  using type = void;
  static void await_val(std::future<void>&& f) { f.get(); }
};

template <typename U>
struct UnwrapAsyncResult<DoneAwaitable<U>> {
  using type = U;
  static U await_val(DoneAwaitable<U>&& a) { return std::move(a).get(); }
};

template <>
struct UnwrapAsyncResult<DoneAwaitable<void>> {
  using type = void;
  static void await_val(DoneAwaitable<void>&&) {}
};

template <>
struct UnwrapAsyncResult<void> {
  using type = void;
};

template <typename Fn, typename... Args>
auto invoke_and_unwrap(Fn&& fn, Args&&... args) {
  using RawR = std::invoke_result_t<Fn, Args...>;
  if constexpr (std::is_void_v<RawR>) {
    std::invoke(std::forward<Fn>(fn), std::forward<Args>(args)...);
    return;
  } else {
    return UnwrapAsyncResult<std::decay_t<RawR>>::await_val(
        std::invoke(std::forward<Fn>(fn), std::forward<Args>(args)...));
  }
}

}  // namespace detail

// Параллельно выполняет func(item, args...) для каждого элемента iterable с сохранением
// LoggingContext и порядка результатов (перевод yieldable_gather_results).
template <typename Func, typename Range, typename... Args>
auto yieldable_gather_results(Func&& func, const Range& iterable, Args&&... args) {
  using ItemT = std::remove_cvref_t<decltype(*std::begin(iterable))>;
  using RawR = std::invoke_result_t<Func&, const ItemT&, std::decay_t<Args>&...>;
  using ResultT = typename detail::UnwrapAsyncResult<std::decay_t<RawR>>::type;

  std::vector<ItemT> items(std::begin(iterable), std::end(iterable));
  if (items.empty()) {
    if constexpr (std::is_void_v<ResultT>) {
      return;
    } else {
      return std::vector<ResultT>{};
    }
  }

  auto parent_ctx = pcp::logging::current_context();
  const std::string ctx_name = parent_ctx->to_string();
  const std::string server_name = parent_ctx->is_sentinel()
                                      ? std::string(pcp::logging::SENTINEL_SERVER_NAME)
                                      : parent_ctx->server_name;
  auto parent_ptr = parent_ctx->is_sentinel() ? nullptr : parent_ctx;

  auto shared_args = std::make_shared<std::tuple<std::decay_t<Args>...>>(
      std::forward<Args>(args)...);

  return pcp::logging::yield_context_around([&]() {
    std::vector<std::future<ResultT>> futures;
    futures.reserve(items.size());

    for (std::size_t i = 0; i < items.size(); ++i) {
      futures.push_back(std::async(
          std::launch::async,
          [&func, item = std::move(items[i]), shared_args, ctx_name, server_name,
           parent_ptr]() -> ResultT {
            pcp::logging::LoggingContextGuard guard(ctx_name, server_name, parent_ptr);
            return std::apply(
                [&](auto&... unpacked) -> ResultT {
                  return detail::invoke_and_unwrap(func, item, unpacked...);
                },
                *shared_args);
          }));
    }

    std::exception_ptr first_error;
    if constexpr (std::is_void_v<ResultT>) {
      for (auto& fut : futures) {
        try {
          fut.get();
        } catch (...) {
          if (!first_error) {
            first_error = std::current_exception();
          }
        }
      }
      if (first_error) {
        std::rethrow_exception(first_error);
      }
    } else {
      std::vector<ResultT> results;
      results.reserve(futures.size());
      for (auto& fut : futures) {
        try {
          results.push_back(fut.get());
        } catch (...) {
          if (!first_error) {
            first_error = std::current_exception();
          }
        }
      }
      if (first_error) {
        std::rethrow_exception(first_error);
      }
      return results;
    }
  });
}

// Вариант yieldable_gather_results, откладывающий выброс отмены до завершения всех задач
// (перевод yieldable_gather_results_delaying_cancellation).
template <typename Func, typename Range, typename... Args>
auto yieldable_gather_results_delaying_cancellation(
    Func&& func,
    const Range& iterable,
    CancellationToken cancel_token,
    Args&&... args) {
  DelayCancellation dc(std::move(cancel_token));
  return dc.run([&]() {
    return yieldable_gather_results(
        std::forward<Func>(func), iterable, std::forward<Args>(args)...);
  });
}

// Параллельно выполняет набор опциональных задач (std::optional<std::function<Ts()>>),
// сохраняя std::nullopt на соответствующих позициях кортежа (перевод gather_optional_coroutines).
template <typename... Ts>
std::tuple<std::optional<Ts>...> gather_optional_coroutines(
    std::optional<std::function<Ts()>>... tasks) {
  auto parent_ctx = pcp::logging::current_context();
  const std::string ctx_name = parent_ctx->to_string();
  const std::string server_name = parent_ctx->is_sentinel()
                                      ? std::string(pcp::logging::SENTINEL_SERVER_NAME)
                                      : parent_ctx->server_name;
  auto parent_ptr = parent_ctx->is_sentinel() ? nullptr : parent_ctx;

  return pcp::logging::yield_context_around([&]() {
    auto launch_one = [&]<typename T>(std::optional<std::function<T()>>& opt_task)
        -> std::optional<std::future<T>> {
      if (!opt_task.has_value() || !(*opt_task)) {
        return std::nullopt;
      }
      return std::async(
          std::launch::async,
          [fn = std::move(*opt_task), ctx_name, server_name, parent_ptr]() -> T {
            pcp::logging::LoggingContextGuard guard(ctx_name, server_name, parent_ptr);
            return fn();
          });
    };

    auto future_tuple = std::make_tuple(launch_one(tasks)...);
    std::exception_ptr first_error;

    auto collect_one = [&]<typename T>(std::optional<std::future<T>>& opt_fut)
        -> std::optional<T> {
      if (!opt_fut.has_value()) {
        return std::nullopt;
      }
      try {
        return opt_fut->get();
      } catch (...) {
        if (!first_error) {
          first_error = std::current_exception();
        }
        return std::nullopt;
      }
    };

    auto result = std::apply(
        [&](auto&... opt_futs) {
          return std::make_tuple(collect_one(opt_futs)...);
        },
        future_tuple);

    if (first_error) {
      std::rethrow_exception(first_error);
    }
    return result;
  });
}

// ============================================================================
// concurrently_execute и ConcurrentlyExecute
// (перевод concurrently_execute из synapse/util/async_helpers.py)
// ============================================================================

// Выполняет func(item) для каждого элемента args с ограничением числа одновременных
// выполнений не более limit. Возвращаемые значения отбрасываются.
template <typename Func, typename Range>
void concurrently_execute(Func&& func,
                          const Range& args,
                          std::size_t limit,
                          bool delay_cancellation_flag = false,
                          CancellationToken cancel_token = CancellationToken::none()) {
  if (limit == 0) {
    throw std::invalid_argument("concurrently_execute limit must be >= 1");
  }

  using ItemT = std::remove_cvref_t<decltype(*std::begin(args))>;
  std::vector<ItemT> items(std::begin(args), std::end(args));
  if (items.empty()) {
    if (!delay_cancellation_flag) {
      cancel_token.throw_if_cancelled();
    }
    return;
  }

  const std::size_t worker_count = std::min(limit, items.size());

  auto parent_ctx = pcp::logging::current_context();
  const std::string ctx_name = parent_ctx->to_string();
  const std::string server_name = parent_ctx->is_sentinel()
                                      ? std::string(pcp::logging::SENTINEL_SERVER_NAME)
                                      : parent_ctx->server_name;
  auto parent_ptr = parent_ctx->is_sentinel() ? nullptr : parent_ctx;

  std::mutex state_mutex;
  std::size_t next_index = 0;
  std::exception_ptr first_error;
  std::atomic<bool> stop_flag{false};

  auto run_workers = [&]() {
    std::vector<std::thread> workers;
    workers.reserve(worker_count);

    for (std::size_t w = 0; w < worker_count; ++w) {
      workers.emplace_back([&]() {
        pcp::logging::LoggingContextGuard guard(ctx_name, server_name, parent_ptr);
        while (true) {
          if (stop_flag.load(std::memory_order_acquire)) {
            break;
          }
          if (!delay_cancellation_flag && cancel_token.is_cancelled()) {
            std::lock_guard<std::mutex> lock(state_mutex);
            if (!first_error) {
              first_error = std::make_exception_ptr(
                  CancelledError(cancel_token.reason()));
            }
            stop_flag.store(true, std::memory_order_release);
            break;
          }

          std::size_t idx = 0;
          {
            std::lock_guard<std::mutex> lock(state_mutex);
            if (next_index >= items.size()) {
              break;
            }
            idx = next_index++;
          }

          try {
            detail::invoke_and_unwrap(func, items[idx]);
          } catch (...) {
            std::lock_guard<std::mutex> lock(state_mutex);
            if (!first_error) {
              first_error = std::current_exception();
            }
            stop_flag.store(true, std::memory_order_release);
            break;
          }
        }
      });
    }

    for (auto& t : workers) {
      if (t.joinable()) {
        t.join();
      }
    }
  };

  pcp::logging::yield_context_around(run_workers);

  if (first_error) {
    std::rethrow_exception(first_error);
  }
  if (delay_cancellation_flag) {
    cancel_token.throw_if_cancelled();
  }
}

// Класс-исполнитель с ограничением параллелизма (объектная обёртка над concurrently_execute).
class ConcurrentlyExecute {
 public:
  explicit ConcurrentlyExecute(std::size_t limit,
                               bool delay_cancellation_flag = false);

  std::size_t limit() const noexcept { return limit_; }
  bool delay_cancellation_enabled() const noexcept { return delay_cancellation_; }

  template <typename Func, typename Range>
  void execute(Func&& func,
               const Range& args,
               CancellationToken cancel_token = CancellationToken::none()) const {
    concurrently_execute(std::forward<Func>(func),
                         args,
                         limit_,
                         delay_cancellation_,
                         std::move(cancel_token));
  }

  template <typename Func, typename Range>
  void run(Func&& func,
           const Range& args,
           CancellationToken cancel_token = CancellationToken::none()) const {
    execute(std::forward<Func>(func), args, std::move(cancel_token));
  }

  // Параллельно применяет func к каждому элементу с ограничением limit_ и возвращает
  // вектор результатов в исходном порядке входных элементов.
  template <typename Func, typename Range>
  auto map(Func&& func,
           const Range& args,
           CancellationToken cancel_token = CancellationToken::none()) const {
    using ItemT = std::remove_cvref_t<decltype(*std::begin(args))>;
    using RawR = std::invoke_result_t<Func&, const ItemT&>;
    using ResultT = typename detail::UnwrapAsyncResult<std::decay_t<RawR>>::type;

    if constexpr (std::is_void_v<ResultT>) {
      execute(std::forward<Func>(func), args, std::move(cancel_token));
      return;
    } else {
      std::vector<ItemT> items(std::begin(args), std::end(args));
      std::vector<std::optional<ResultT>> slots(items.size());
      std::vector<std::size_t> indices(items.size());
      for (std::size_t i = 0; i < items.size(); ++i) {
        indices[i] = i;
      }

      execute(
          [&](std::size_t idx) {
            slots[idx].emplace(detail::invoke_and_unwrap(func, items[idx]));
          },
          indices,
          std::move(cancel_token));

      std::vector<ResultT> results;
      results.reserve(slots.size());
      for (auto& slot : slots) {
        results.push_back(std::move(*slot));
      }
      return results;
    }
  }

 private:
  std::size_t limit_ = 1;
  bool delay_cancellation_ = false;
};

// ============================================================================
// Linearizer и KeyedLinearizer<Key>
// (перевод Linearizer из synapse/util/async_helpers.py)
// ============================================================================

// Обобщённый поключевой ограничитель конкурентного доступа с max_count и FIFO-очередью ожидания.
template <typename Key,
          typename Hash = std::hash<Key>,
          typename KeyEqual = std::equal_to<Key>>
class KeyedLinearizer {
 private:
  struct State;
  struct Waiter;

 public:
  // RAII-охранник захваченного слота линеаризатора.
  class Guard {
   public:
    Guard() = default;
    Guard(std::shared_ptr<State> state, Key key)
        : state_(std::move(state)), key_(std::move(key)), held_(true) {}

    ~Guard() noexcept { release(); }

    Guard(const Guard&) = delete;
    Guard& operator=(const Guard&) = delete;

    Guard(Guard&& other) noexcept
        : state_(std::move(other.state_)),
          key_(std::move(other.key_)),
          held_(other.held_) {
      other.held_ = false;
    }

    Guard& operator=(Guard&& other) noexcept {
      if (this != &other) {
        release();
        state_ = std::move(other.state_);
        key_ = std::move(other.key_);
        held_ = other.held_;
        other.held_ = false;
      }
      return *this;
    }

    void release() noexcept {
      if (!held_ || !state_) {
        return;
      }
      held_ = false;
      KeyedLinearizer::release_lock(state_, key_);
      state_.reset();
    }

    bool owns_lock() const noexcept { return held_; }
    const Key& key() const noexcept { return key_; }

   private:
    std::shared_ptr<State> state_;
    Key key_{};
    bool held_ = false;
  };

  KeyedLinearizer(std::string name,
                  Clock* clock = nullptr,
                  std::size_t max_count = 1)
      : state_(std::make_shared<State>(std::move(name), clock, max_count)) {
    if (max_count == 0) {
      throw std::invalid_argument("Linearizer max_count must be >= 1");
    }
  }

  KeyedLinearizer(std::string name, Clock& clock, std::size_t max_count = 1)
      : KeyedLinearizer(std::move(name), &clock, max_count) {}

  const std::string& name() const noexcept { return state_->name; }
  std::size_t max_count() const noexcept { return state_->max_count; }

  // Проверяет, есть ли ожидающие в очереди по заданному ключу.
  bool is_queued(const Key& key) const {
    std::lock_guard<std::mutex> lock(state_->mutex);
    auto it = state_->entries.find(key);
    if (it == state_->entries.end()) {
      return false;
    }
    return !it->second.waiters.empty();
  }

  std::size_t active_count(const Key& key) const {
    std::lock_guard<std::mutex> lock(state_->mutex);
    auto it = state_->entries.find(key);
    return it == state_->entries.end() ? 0 : it->second.count;
  }

  std::size_t queued_count(const Key& key) const {
    std::lock_guard<std::mutex> lock(state_->mutex);
    auto it = state_->entries.find(key);
    return it == state_->entries.end() ? 0 : it->second.waiters.size();
  }

  // Синхронно захватывает блокировку по ключу (в порядке FIFO), поддерживая отмену ожидания.
  [[nodiscard]] Guard queue(const Key& key,
                            CancellationToken cancel_token = CancellationToken::none()) {
    cancel_token.throw_if_cancelled();

    std::shared_ptr<Waiter> waiter;
    {
      std::lock_guard<std::mutex> lock(state_->mutex);
      auto& entry = state_->entries[key];
      if (entry.count < state_->max_count && entry.waiters.empty()) {
        ++entry.count;
        return Guard(state_, key);
      }

      waiter = std::make_shared<Waiter>();
      entry.waiters.push_back(waiter);
    }

    auto cancel_guard = cancel_token.on_cancel_scoped([state = state_, key, waiter]() {
      bool removed = false;
      {
        std::lock_guard<std::mutex> lock(state->mutex);
        if (!waiter->granted) {
          waiter->cancelled = true;
          auto it = state->entries.find(key);
          if (it != state->entries.end()) {
            auto& q = it->second.waiters;
            auto wit = std::find(q.begin(), q.end(), waiter);
            if (wit != q.end()) {
              q.erase(wit);
              removed = true;
            }
            if (it->second.count == 0 && it->second.waiters.empty()) {
              state->entries.erase(it);
            }
          }
        }
      }
      (void)removed;
      waiter->cv.notify_all();
    });

    pcp::logging::yield_context_around([&]() {
      std::unique_lock<std::mutex> lock(state_->mutex);
      waiter->cv.wait(lock, [&] { return waiter->granted || waiter->cancelled; });
    });

    cancel_guard.reset();

    if (waiter->cancelled && !waiter->granted) {
      throw CancelledError(cancel_token.reason());
    }

    // Блокировка передана нам напрямую; если токен отменён в этот момент, освобождаем слот.
    if (cancel_token.is_cancelled()) {
      release_lock(state_, key);
      throw CancelledError(cancel_token.reason());
    }

    // Разрываем возможную синхронную рекурсию при конкурентном переходе владения.
    std::this_thread::yield();

    return Guard(state_, key);
  }

  // Неблокирующий захват блокировки через Deferred<std::shared_ptr<Guard>> с поддержкой отмены.
  Deferred<std::shared_ptr<Guard>> queue_deferred(const Key& key) {
    std::shared_ptr<Waiter> waiter;
    {
      std::lock_guard<std::mutex> lock(state_->mutex);
      auto& entry = state_->entries[key];
      if (entry.count < state_->max_count && entry.waiters.empty()) {
        ++entry.count;
        return Deferred<std::shared_ptr<Guard>>::succeed(
            std::make_shared<Guard>(state_, key));
      }
      waiter = std::make_shared<Waiter>();
      entry.waiters.push_back(waiter);
    }

    std::weak_ptr<State> weak_state = state_;
    Deferred<std::shared_ptr<Guard>> d(
        [weak_state, key, waiter](Deferred<std::shared_ptr<Guard>>&) {
          auto st = weak_state.lock();
          if (!st) {
            return;
          }
          bool release_granted = false;
          {
            std::lock_guard<std::mutex> lock(st->mutex);
            if (waiter->granted) {
              release_granted = true;
            } else {
              waiter->cancelled = true;
              auto it = st->entries.find(key);
              if (it != st->entries.end()) {
                auto& q = it->second.waiters;
                auto wit = std::find(q.begin(), q.end(), waiter);
                if (wit != q.end()) {
                  q.erase(wit);
                }
                if (it->second.count == 0 && it->second.waiters.empty()) {
                  st->entries.erase(it);
                }
              }
            }
          }
          if (release_granted) {
            release_lock(st, key);
          }
        });

    bool already_granted = false;
    {
      std::lock_guard<std::mutex> lock(state_->mutex);
      if (waiter->granted) {
        already_granted = true;
      } else {
        waiter->deferred_callback = [d, state = state_, key]() mutable {
          pcp::logging::PreserveLoggingContext preserve;
          auto guard = std::make_shared<Guard>(state, key);
          if (!d.try_callback(guard)) {
            // Deferred был отменён до доставки — немедленно возвращаем слот.
            guard->release();
          }
        };
      }
    }

    if (already_granted) {
      // Слот успел освободиться до привязки колбэка; доставляем вне блокировки mutex.
      auto guard = std::make_shared<Guard>(state_, key);
      if (!d.try_callback(guard)) {
        guard->release();
      }
    }

    return d;
  }

  // Выполняет fn под защитой блокировки по ключу key.
  template <typename Fn>
  decltype(auto) with_lock(const Key& key,
                           Fn&& fn,
                           CancellationToken cancel_token = CancellationToken::none()) {
    auto guard = queue(key, std::move(cancel_token));
    return std::invoke(std::forward<Fn>(fn));
  }

 private:
  struct Waiter {
    std::condition_variable cv;
    bool granted = false;
    bool cancelled = false;
    std::function<void()> deferred_callback;
  };

  struct Entry {
    std::size_t count = 0;
    std::list<std::shared_ptr<Waiter>> waiters;
  };

  struct State {
    State(std::string n, Clock* c, std::size_t max_c)
        : name(std::move(n)), clock(c), max_count(max_c) {}

    std::string name;
    Clock* clock = nullptr;
    std::size_t max_count = 1;
    mutable std::mutex mutex;
    std::unordered_map<Key, Entry, Hash, KeyEqual> entries;
  };

  static void release_lock(const std::shared_ptr<State>& state, const Key& key) noexcept {
    std::shared_ptr<Waiter> next_waiter;
    std::function<void()> deferred_cb;
    {
      std::lock_guard<std::mutex> lock(state->mutex);
      auto it = state->entries.find(key);
      if (it == state->entries.end()) {
        return;
      }

      auto& entry = it->second;
      while (!entry.waiters.empty()) {
        auto candidate = entry.waiters.front();
        entry.waiters.pop_front();
        if (candidate->cancelled) {
          continue;
        }
        // Передаём активный слот напрямую следующему ожидающему без уменьшения count,
        // гарантируя строгий порядок FIFO и отсутствие обгона новыми вызывающими.
        candidate->granted = true;
        deferred_cb = std::move(candidate->deferred_callback);
        next_waiter = std::move(candidate);
        break;
      }

      if (!next_waiter) {
        if (entry.count > 0) {
          --entry.count;
        }
        if (entry.count == 0 && entry.waiters.empty()) {
          state->entries.erase(it);
        }
      }
    }

    if (next_waiter) {
      if (deferred_cb) {
        deferred_cb();
      } else {
        next_waiter->cv.notify_all();
      }
    }
  }

  std::shared_ptr<State> state_;
};

// Конкретный класс Linearizer со строковыми ключами (допускает forward-объявление `class Linearizer;`).
class Linearizer : public KeyedLinearizer<std::string> {
 public:
  using KeyedLinearizer<std::string>::KeyedLinearizer;
};

// ============================================================================
// ReadWriteLock — поключевая справедливая блокировка чтения-записи
// (перевод ReadWriteLock из synapse/util/async_helpers.py)
// ============================================================================

class ReadWriteLock {
 private:
  struct State;
  struct WaitNode;

 public:
  class ReadGuard {
   public:
    ReadGuard() = default;
    ReadGuard(std::shared_ptr<State> state,
              std::string key,
              std::shared_ptr<WaitNode> node);
    ~ReadGuard() noexcept;

    ReadGuard(const ReadGuard&) = delete;
    ReadGuard& operator=(const ReadGuard&) = delete;
    ReadGuard(ReadGuard&& other) noexcept;
    ReadGuard& operator=(ReadGuard&& other) noexcept;

    void release() noexcept;
    bool owns_lock() const noexcept { return held_; }
    const std::string& key() const noexcept { return key_; }

   private:
    std::shared_ptr<State> state_;
    std::string key_;
    std::shared_ptr<WaitNode> node_;
    bool held_ = false;
  };

  class WriteGuard {
   public:
    WriteGuard() = default;
    WriteGuard(std::shared_ptr<State> state,
               std::string key,
               std::shared_ptr<WaitNode> node);
    ~WriteGuard() noexcept;

    WriteGuard(const WriteGuard&) = delete;
    WriteGuard& operator=(const WriteGuard&) = delete;
    WriteGuard(WriteGuard&& other) noexcept;
    WriteGuard& operator=(WriteGuard&& other) noexcept;

    void release() noexcept;
    bool owns_lock() const noexcept { return held_; }
    const std::string& key() const noexcept { return key_; }

   private:
    std::shared_ptr<State> state_;
    std::string key_;
    std::shared_ptr<WaitNode> node_;
    bool held_ = false;
  };

  ReadWriteLock();
  ~ReadWriteLock() = default;

  // Захватывает разделяемую блокировку чтения по ключу (ждёт завершения последнего
  // поставленного в очередь писателя, позволяя параллельную работу читателям).
  [[nodiscard]] ReadGuard read(
      const std::string& key,
      CancellationToken cancel_token = CancellationToken::none());

  // Захватывает эксклюзивную блокировку записи по ключу (ждёт завершения всех
  // текущих читателей и последнего писателя; при отмене откладывает освобождение до захвата).
  [[nodiscard]] WriteGuard write(
      const std::string& key,
      CancellationToken cancel_token = CancellationToken::none());

  Deferred<std::shared_ptr<ReadGuard>> read_deferred(const std::string& key);
  Deferred<std::shared_ptr<WriteGuard>> write_deferred(const std::string& key);

  template <typename Fn>
  decltype(auto) with_read(const std::string& key,
                           Fn&& fn,
                           CancellationToken cancel_token = CancellationToken::none()) {
    auto guard = read(key, std::move(cancel_token));
    return std::invoke(std::forward<Fn>(fn));
  }

  template <typename Fn>
  decltype(auto) with_write(const std::string& key,
                            Fn&& fn,
                            CancellationToken cancel_token = CancellationToken::none()) {
    auto guard = write(key, std::move(cancel_token));
    return std::invoke(std::forward<Fn>(fn));
  }

  std::size_t current_reader_count(const std::string& key) const;
  bool has_current_writer(const std::string& key) const;

 private:
  static void finish_reader(const std::shared_ptr<State>& state,
                            const std::string& key,
                            const std::shared_ptr<WaitNode>& node) noexcept;
  static void finish_writer(const std::shared_ptr<State>& state,
                            const std::string& key,
                            const std::shared_ptr<WaitNode>& node) noexcept;

  std::shared_ptr<State> state_;
};

// ============================================================================
// AwakenableSleeper (псевдоним AwakeableSleeper) — ожидание с пробуждением по ключу
// и таймаутом (используется для /sync long-polling и потоков уведомлений)
// ============================================================================

class AwakenableSleeper {
 public:
  explicit AwakenableSleeper(Clock* clock = nullptr);
  explicit AwakenableSleeper(Clock& clock);
  ~AwakenableSleeper();

  AwakenableSleeper(const AwakenableSleeper&) = delete;
  AwakenableSleeper& operator=(const AwakenableSleeper&) = delete;

  // Будит все потоки/ожидания, спящие по имени name. Возвращает число разбуженных.
  std::size_t wake(const std::string& name);

  // Будит все ожидания по всем ключам (например, при завершении работы сервера).
  std::size_t wake_all();

  // Спит до delay_ms миллисекунд или до явного вызова wake(name).
  // Возвращает true, если пробуждение вызвано через wake(), и false по таймауту.
  // При отмене cancel_token до пробуждения бросает CancelledError.
  bool sleep(const std::string& name,
             std::int64_t delay_ms,
             CancellationToken cancel_token = CancellationToken::none());

  bool sleep(const std::string& name,
             Duration delay,
             CancellationToken cancel_token = CancellationToken::none()) {
    return sleep(name, delay.as_millis(), std::move(cancel_token));
  }

  // Неблокирующая версия sleep, возвращающая Deferred<bool> (true при wake, false при таймауте).
  Deferred<bool> sleep_deferred(const std::string& name, std::int64_t delay_ms);

  std::size_t waiter_count(const std::string& name) const;
  std::size_t total_waiters() const;

 private:
  struct Waiter;
  struct State;

  std::shared_ptr<State> state_;
};

// Псевдоним для совместимости с альтернативным написанием имени класса.
using AwakeableSleeper = AwakenableSleeper;

// ============================================================================
// DeferredEvent — потокобезопасное асинхронное событие с таймаутом
// (перевод DeferredEvent из synapse/util/async_helpers.py)
// ============================================================================

class DeferredEvent {
 public:
  explicit DeferredEvent(Clock* clock = nullptr);
  explicit DeferredEvent(Clock& clock);
  ~DeferredEvent();

  DeferredEvent(const DeferredEvent&) = delete;
  DeferredEvent& operator=(const DeferredEvent&) = delete;

  void set();
  void clear();
  bool is_set() const noexcept;

  // Ожидает установки события не дольше timeout_seconds; возвращает текущее is_set().
  bool wait(double timeout_seconds,
            CancellationToken cancel_token = CancellationToken::none());

  bool wait(Duration timeout,
            CancellationToken cancel_token = CancellationToken::none()) {
    return wait(timeout.as_secs(), std::move(cancel_token));
  }

  Deferred<bool> wait_deferred(double timeout_seconds);

 private:
  struct State;
  std::shared_ptr<State> state_;
};

// ============================================================================
// BackgroundQueue<T> — фоновая очередь обработки элементов с таймаутом простоя
// (перевод synapse/util/background_queue.py)
// ============================================================================

inline constexpr std::size_t ITERATIONS_BEFORE_YIELDING = 500;

template <typename T>
class BackgroundQueue {
 public:
  using Callback = std::function<void(T)>;

  BackgroundQueue(
      Clock& clock,
      std::string name,
      std::string server_name,
      Callback callback,
      std::int64_t timeout_ms = 1000,
      pcp::metrics::BackgroundProcessMetrics* bg_metrics = nullptr)
      : state_(std::make_shared<State>(
            &clock,
            std::move(name),
            std::move(server_name),
            std::move(callback),
            timeout_ms,
            bg_metrics)) {}

  ~BackgroundQueue() { stop(); }

  BackgroundQueue(const BackgroundQueue&) = delete;
  BackgroundQueue& operator=(const BackgroundQueue&) = delete;

  // Добавляет элемент в очередь и запускает фоновый обработчик, если он не активен.
  void add(T item) {
    bool should_spawn = false;
    {
      std::lock_guard<std::mutex> lock(state_->mutex);
      if (state_->stopping) {
        return;
      }
      state_->queue.push_back(std::move(item));
      if (!state_->active) {
        state_->active = true;
        should_spawn = true;
      } else {
        state_->signaled = true;
        state_->cv.notify_all();
      }
    }

    if (should_spawn) {
      std::lock_guard<std::mutex> wlock(worker_mutex_);
      if (worker_.joinable()) {
        worker_.join();
      }
      worker_ = std::thread([state = state_]() { process_queue(state); });
    }
  }

  std::size_t size() const {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->queue.size();
  }

  bool empty() const { return size() == 0; }

  bool is_running() const {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->active;
  }

  // Ожидает опустошения очереди и завершения обработки всех поставленных элементов.
  void flush() {
    std::unique_lock<std::mutex> lock(state_->mutex);
    state_->drain_cv.wait(lock, [&] {
      return state_->queue.empty() && !state_->processing_item;
    });
  }

  // Останавливает фоновую очередь и корректно завершает рабочий поток.
  void stop() {
    {
      std::lock_guard<std::mutex> lock(state_->mutex);
      state_->stopping = true;
      state_->signaled = true;
      state_->cv.notify_all();
    }
    std::lock_guard<std::mutex> wlock(worker_mutex_);
    if (worker_.joinable()) {
      worker_.join();
    }
  }

 private:
  struct State {
    State(Clock* c,
          std::string n,
          std::string srv,
          Callback cb,
          std::int64_t t_ms,
          pcp::metrics::BackgroundProcessMetrics* m)
        : clock(c),
          name(std::move(n)),
          server_name(std::move(srv)),
          callback(std::move(cb)),
          timeout_ms(t_ms),
          bg_metrics(m) {}

    Clock* clock = nullptr;
    std::string name;
    std::string server_name;
    Callback callback;
    std::int64_t timeout_ms = 1000;
    pcp::metrics::BackgroundProcessMetrics* bg_metrics = nullptr;

    mutable std::mutex mutex;
    std::condition_variable cv;
    std::condition_variable drain_cv;
    std::deque<T> queue;
    bool active = false;
    bool signaled = false;
    bool processing_item = false;
    bool stopping = false;
  };

  static void process_queue(const std::shared_ptr<State>& state) {
    pcp::metrics::BackgroundProcessOptions opts;
    opts.metrics = state->bg_metrics;
    pcp::metrics::run_as_background_process(
        state->name, state->server_name, opts, [&]() {
          auto logger = pcp::logging::get_logger("synapse.util.background_queue");
          while (true) {
            std::size_t iterations = 0;
            while (true) {
              std::optional<T> item;
              {
                std::lock_guard<std::mutex> lock(state->mutex);
                state->signaled = false;
                if (state->queue.empty()) {
                  state->processing_item = false;
                  state->drain_cv.notify_all();
                  break;
                }
                item.emplace(std::move(state->queue.front()));
                state->queue.pop_front();
                state->processing_item = true;
              }

              ++iterations;
              if (iterations % ITERATIONS_BEFORE_YIELDING == 0) {
                std::this_thread::yield();
              }

              try {
                if (state->callback) {
                  state->callback(std::move(*item));
                }
              } catch (const CancelledError&) {
                std::lock_guard<std::mutex> lock(state->mutex);
                state->processing_item = false;
                state->active = false;
                state->drain_cv.notify_all();
                throw;
              } catch (const std::exception&) {
                logger->exception("Error processing background queue item");
              } catch (...) {
                logger->error("Unknown error processing background queue item");
              }
            }

            std::unique_lock<std::mutex> lock(state->mutex);
            if (state->stopping) {
              if (state->queue.empty()) {
                state->active = false;
                state->drain_cv.notify_all();
                break;
              }
              continue;
            }
            if (!state->queue.empty() || state->signaled) {
              continue;
            }

            const auto wait_dur = std::chrono::milliseconds(
                std::max<std::int64_t>(0, state->timeout_ms));
            const bool woken = state->cv.wait_for(lock, wait_dur, [&] {
              return state->stopping || state->signaled || !state->queue.empty();
            });
            if (!woken && state->queue.empty()) {
              state->active = false;
              state->drain_cv.notify_all();
              break;
            }
            if (state->stopping && state->queue.empty()) {
              state->active = false;
              state->drain_cv.notify_all();
              break;
            }
          }
        });
  }

  std::shared_ptr<State> state_;
  std::mutex worker_mutex_;
  std::thread worker_;
};

// ============================================================================
// BatchingQueue<V, R, Key> — пакетная обработка однотипных запросов по ключам
// (перевод synapse/util/batching_queue.py)
// ============================================================================

// Глобальные метрики Prometheus для всех экземпляров BatchingQueue.
pcp::metrics::Gauge& batching_queue_number_queued();
pcp::metrics::Gauge& batching_queue_number_in_flight();
pcp::metrics::Gauge& batching_queue_number_of_keys();

template <typename V,
          typename R,
          typename Key = std::string,
          typename Hash = std::hash<Key>,
          typename KeyEqual = std::equal_to<Key>>
class BatchingQueue {
 public:
  using ProcessBatchCallback = std::function<R(std::vector<V>)>;

  BatchingQueue(
      std::string name,
      std::string server_name,
      Clock& clock,
      ProcessBatchCallback process_batch_callback,
      std::int64_t batch_delay_ms = 0,
      pcp::metrics::BackgroundProcessMetrics* bg_metrics = nullptr)
      : state_(std::make_shared<State>(
            std::move(name),
            std::move(server_name),
            &clock,
            std::move(process_batch_callback),
            batch_delay_ms,
            bg_metrics)) {
    std::weak_ptr<State> weak_state = state_;
    const pcp::metrics::LabelMap labels{
        {"name", state_->name},
        {std::string(pcp::metrics::SERVER_NAME_LABEL), state_->server_name},
    };

    batching_queue_number_queued().labels(labels).set_function([weak_state]() -> double {
      auto st = weak_state.lock();
      if (!st) {
        return 0.0;
      }
      std::lock_guard<std::mutex> lock(st->mutex);
      std::size_t total = 0;
      for (const auto& entry : st->next_values) {
        total += entry.second.size();
      }
      return static_cast<double>(total);
    });

    batching_queue_number_of_keys().labels(labels).set_function([weak_state]() -> double {
      auto st = weak_state.lock();
      if (!st) {
        return 0.0;
      }
      std::lock_guard<std::mutex> lock(st->mutex);
      return static_cast<double>(st->next_values.size());
    });

    in_flight_metric_ = &batching_queue_number_in_flight().labels(labels);
  }

  ~BatchingQueue() { shutdown(); }

  BatchingQueue(const BatchingQueue&) = delete;
  BatchingQueue& operator=(const BatchingQueue&) = delete;

  // Освобождает ссылки из метрик Prometheus и дожидается завершения фоновых воркеров.
  void shutdown() {
    bool expected = false;
    if (!shutdown_done_.compare_exchange_strong(expected, true)) {
      return;
    }

    {
      std::lock_guard<std::mutex> lock(state_->mutex);
      state_->stopping = true;
    }

    join_workers();

    const pcp::metrics::LabelValues vals{state_->name, state_->server_name};
    batching_queue_number_queued().remove(vals);
    batching_queue_number_of_keys().remove(vals);
  }

  // Неблокирующее добавление значения в пакетную очередь по ключу key.
  Deferred<R> add_to_queue_deferred(V value, const Key& key = Key{}) {
    Deferred<R> d;
    bool spawn_worker = false;
    {
      std::lock_guard<std::mutex> lock(state_->mutex);
      state_->next_values[key].emplace_back(std::move(value), d);
      if (state_->processing_keys.find(key) == state_->processing_keys.end()) {
        state_->processing_keys.insert(key);
        spawn_worker = true;
      }
    }

    if (spawn_worker) {
      std::lock_guard<std::mutex> wlock(workers_mutex_);
      reap_finished_workers_locked();
      auto done_flag = std::make_shared<std::atomic<bool>>(false);
      std::thread worker([state = state_, key, done_flag]() {
        process_queue(state, key);
        done_flag->store(true, std::memory_order_release);
      });
      workers_.emplace_back(std::move(worker), std::move(done_flag));
    }

    return d;
  }

  // Добавляет значение в очередь и ожидает результат обработки пакета, в который оно попало.
  R add_to_queue(V value, const Key& key = Key{}) {
    auto in_progress_guard = in_flight_metric_->track_inprogress();
    auto d = add_to_queue_deferred(std::move(value), key);
    return pcp::logging::yield_context_around([&]() -> R { return d.wait(); });
  }

  std::size_t queued_count() const {
    std::lock_guard<std::mutex> lock(state_->mutex);
    std::size_t total = 0;
    for (const auto& entry : state_->next_values) {
      total += entry.second.size();
    }
    return total;
  }

  std::size_t key_count() const {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->next_values.size();
  }

  const std::string& name() const noexcept { return state_->name; }
  const std::string& server_name() const noexcept { return state_->server_name; }

 private:
  using PendingItem = std::pair<V, Deferred<R>>;

  struct State {
    State(std::string n,
          std::string srv,
          Clock* c,
          ProcessBatchCallback cb,
          std::int64_t delay_ms,
          pcp::metrics::BackgroundProcessMetrics* m)
        : name(std::move(n)),
          server_name(std::move(srv)),
          clock(c),
          process_batch_callback(std::move(cb)),
          batch_delay_ms(delay_ms),
          bg_metrics(m) {}

    std::string name;
    std::string server_name;
    Clock* clock = nullptr;
    ProcessBatchCallback process_batch_callback;
    std::int64_t batch_delay_ms = 0;
    pcp::metrics::BackgroundProcessMetrics* bg_metrics = nullptr;

    mutable std::mutex mutex;
    std::unordered_set<Key, Hash, KeyEqual> processing_keys;
    std::unordered_map<Key, std::vector<PendingItem>, Hash, KeyEqual> next_values;
    bool stopping = false;
  };

  static void process_queue(const std::shared_ptr<State>& state, const Key& key) {
    pcp::metrics::BackgroundProcessOptions opts;
    opts.metrics = state->bg_metrics;
    pcp::metrics::run_as_background_process(
        state->name, state->server_name, opts, [&]() {
          while (true) {
            // Уступаем тик (или короткую паузу batch_delay_ms), чтобы накопить
            // одновременно поступившие вызовы add_to_queue в один пакет.
            if (state->batch_delay_ms > 0) {
              std::this_thread::sleep_for(
                  std::chrono::milliseconds(state->batch_delay_ms));
            } else {
              std::this_thread::yield();
            }

            std::vector<PendingItem> batch;
            {
              std::lock_guard<std::mutex> lock(state->mutex);
              auto it = state->next_values.find(key);
              if (it == state->next_values.end() || it->second.empty()) {
                if (it != state->next_values.end()) {
                  state->next_values.erase(it);
                }
                state->processing_keys.erase(key);
                break;
              }
              batch = std::move(it->second);
              state->next_values.erase(it);
            }

            try {
              std::vector<V> values;
              values.reserve(batch.size());
              for (auto& entry : batch) {
                values.push_back(std::move(entry.first));
              }

              if constexpr (std::is_void_v<R>) {
                state->process_batch_callback(std::move(values));
                pcp::logging::PreserveLoggingContext preserve;
                for (auto& entry : batch) {
                  entry.second.try_callback();
                }
              } else {
                R results = state->process_batch_callback(std::move(values));
                pcp::logging::PreserveLoggingContext preserve;
                for (auto& entry : batch) {
                  entry.second.try_callback(results);
                }
              }
            } catch (...) {
              auto ex = std::current_exception();
              pcp::logging::PreserveLoggingContext preserve;
              for (auto& entry : batch) {
                if (!entry.second.called()) {
                  entry.second.try_errback(ex);
                }
              }
            }
          }
        });
  }

  void reap_finished_workers_locked() {
    auto it = workers_.begin();
    while (it != workers_.end()) {
      if (it->second->load(std::memory_order_acquire)) {
        if (it->first.joinable()) {
          it->first.join();
        }
        it = workers_.erase(it);
      } else {
        ++it;
      }
    }
  }

  void join_workers() {
    std::vector<std::pair<std::thread, std::shared_ptr<std::atomic<bool>>>> local;
    {
      std::lock_guard<std::mutex> wlock(workers_mutex_);
      local.swap(workers_);
    }
    for (auto& entry : local) {
      if (entry.first.joinable()) {
        entry.first.join();
      }
    }
  }

  std::shared_ptr<State> state_;
  pcp::metrics::GaugeChild* in_flight_metric_ = nullptr;
  std::atomic<bool> shutdown_done_{false};
  std::mutex workers_mutex_;
  std::vector<std::pair<std::thread, std::shared_ptr<std::atomic<bool>>>> workers_;
};

}  // namespace pcp::util
