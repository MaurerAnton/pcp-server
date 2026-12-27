#pragma once

#include "pcp/pch.hpp"

#include <cmath>
#include <exception>
#include <limits>
#include <type_traits>

namespace pcp::util {

// Минимальная ненулевая задержка для планирования задачи «на следующем тике»
// (аналог CLOCK_SCHEDULE_EPSILON = Duration(microseconds=1) в synapse/util/clock.py).
inline constexpr std::chrono::microseconds CLOCK_SCHEDULE_EPSILON{1};

using TimerCallback = std::function<void()>;
using ErrorCallback = std::function<void(std::exception_ptr)>;
using CallId = uint64_t;
using TriggerId = uint64_t;

class Clock;
class LoopingCall;

namespace detail {

// Внутренний интерфейс управления запланированным отложенным вызовом.
// Позволяет DelayedCall безопасно работать как с SystemClock, так и с TestClock.
class DelayedCallControl {
 public:
  virtual ~DelayedCallControl() = default;
  virtual CallId call_id() const noexcept = 0;
  virtual bool active() const = 0;
  virtual double get_time() const = 0;
  virtual void cancel() = 0;
  virtual void delay(double seconds_later) = 0;
  virtual void reset(double seconds_from_now) = 0;
};

}  // namespace detail

// Виртуальные часы, продвигаемые только вручную (перевод VirtualTime из rust/src/clock.rs).
// Копии разделяют одно и то же состояние времени и могут будить спящие потоки.
class VirtualTime {
 public:
  explicit VirtualTime(int64_t initial_millis = 0);

  // Текущее виртуальное время в миллисекундах с начала эпохи Unix.
  int64_t now_millis() const;

  // Текущее виртуальное время в секундах с начала эпохи Unix.
  double now_secs() const;

  // Текущее виртуальное время в виде system_clock::time_point.
  std::chrono::system_clock::time_point now() const;

  // Установить виртуальное время в миллисекундах; спящие потоки пробуждаются
  // только если время действительно изменилось (аналог send_if_modified в clock.rs).
  void set_millis(int64_t millis);

  // Сдвинуть виртуальное время на delta_millis миллисекунд.
  void advance_millis(int64_t delta_millis);

  // Ожидать, пока виртуальное время не сдвинется вперёд на duration_millis (с округлением вверх).
  void sleep_millis(int64_t duration_millis) const;

  // Ожидать, пока виртуальное время не сдвинется вперёд на произвольный std::chrono::duration.
  template <typename Rep, typename Period>
  void sleep(std::chrono::duration<Rep, Period> duration) const {
    const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(duration).count();
    if (ns <= 0) {
      return;
    }
    // Округляем вверх до целых миллисекунд без риска переполнения.
    const int64_t millis = static_cast<int64_t>((ns - 1) / 1'000'000 + 1);
    sleep_millis(millis);
  }

  // Прервать ожидание всех спящих потоков при завершении работы.
  void shutdown();

 private:
  struct State {
    mutable std::mutex mutex;
    mutable std::condition_variable cv;
    int64_t millis = 0;
    bool stopped = false;
  };

  std::shared_ptr<State> state_;
};

// Глобальное виртуальное время процесса (аналог PYTHON_VIRTUAL_TIME / set_virtual_time_msec в clock.rs).
void set_process_virtual_time_msec(int64_t millis);
void clear_process_virtual_time();
std::optional<int64_t> get_process_virtual_time_msec();

// Обёртка над отложенным вызовом (аналог DelayedCallWrapper / IDelayedCall в synapse/util/clock.py).
class DelayedCall {
 public:
  explicit DelayedCall(std::shared_ptr<detail::DelayedCallControl> control);

  CallId call_id() const noexcept;
  bool active() const;
  double get_time() const;
  int64_t get_time_msec() const;

  // Отменяет вызов и удаляет его из таблицы отслеживания часов.
  // Бросает std::logic_error, если вызов уже выполнен или отменён.
  void cancel();

  // Сдвигает время срабатывания на seconds_later секунд позже.
  void delay(double seconds_later);

  // Переносит время срабатывания на now + seconds_from_now.
  void reset(double seconds_from_now);

  template <typename Rep, typename Period>
  void delay(std::chrono::duration<Rep, Period> later) {
    delay(std::chrono::duration<double>(later).count());
  }

  template <typename Rep, typename Period>
  void reset(std::chrono::duration<Rep, Period> from_now) {
    reset(std::chrono::duration<double>(from_now).count());
  }

 private:
  std::shared_ptr<detail::DelayedCallControl> control_;
};

// Периодический вызов с неперекрывающимся выполнением (аналог LoopingCall в synapse/util/clock.py).
// Следующий тик планируется только после завершения предыдущего вызова колбэка.
class LoopingCall : public std::enable_shared_from_this<LoopingCall> {
 public:
  LoopingCall(Clock* clock, TimerCallback callback, double interval_sec,
              ErrorCallback error_callback = {});
  ~LoopingCall();

  LoopingCall(const LoopingCall&) = delete;
  LoopingCall& operator=(const LoopingCall&) = delete;

  // Останавливает периодический вызов и отменяет запланированный таймер.
  void stop();

  bool running() const noexcept;
  double interval_sec() const noexcept;
  uint64_t run_count() const noexcept;

  // Устанавливает обработчик неперехваченных исключений из колбэка.
  void set_error_callback(ErrorCallback error_callback);

 private:
  friend class Clock;

  // Внутренний запуск (вызывается из Clock::looping_call / looping_call_now).
  void start_internal(bool now);
  // Выполняет один тик и планирует следующий при сохранении статуса running_.
  void tick();
  // Планирует следующий вызов через clock_->call_later (без удержания mutex_).
  void schedule_next();
  // Отсоединяет указатель на Clock при shutdown/уничтожении Clock.
  void detach_clock();

  mutable std::mutex mutex_;
  Clock* clock_ = nullptr;
  TimerCallback callback_;
  ErrorCallback error_callback_;
  double interval_sec_ = 0.0;
  std::atomic<bool> running_{false};
  std::atomic<uint64_t> run_count_{0};
  std::shared_ptr<DelayedCall> current_call_;
};

// Базовый интерфейс часов (перевод Clock из synapse/util/clock.py и rust/src/clock.rs).
class Clock {
 public:
  explicit Clock(std::string server_name = "localhost");
  virtual ~Clock();

  Clock(const Clock&) = delete;
  Clock& operator=(const Clock&) = delete;

  const std::string& server_name() const noexcept { return server_name_; }

  // Текущее время в секундах с начала эпохи Unix.
  virtual double time() const = 0;

  // Текущее время в миллисекундах с начала эпохи Unix.
  virtual int64_t time_msec() const {
    return static_cast<int64_t>(std::floor(time() * 1000.0));
  }

  // Текущее время как std::chrono::system_clock::time_point.
  virtual std::chrono::system_clock::time_point now() const;

  // Планирует однократный вызов callback через delay_sec секунд.
  // Если cancel_on_shutdown == true, вызов отслеживается для отмены в shutdown().
  virtual std::shared_ptr<DelayedCall> call_later(
      double delay_sec,
      TimerCallback callback,
      bool cancel_on_shutdown = true) = 0;

  template <typename Rep, typename Period>
  std::shared_ptr<DelayedCall> call_later(
      std::chrono::duration<Rep, Period> delay,
      TimerCallback callback,
      bool cancel_on_shutdown = true) {
    return call_later(
        std::chrono::duration<double>(delay).count(),
        std::move(callback),
        cancel_on_shutdown);
  }

  // Отменяет запланированный отложенный вызов.
  virtual void cancel_call_later(const std::shared_ptr<DelayedCall>& call,
                                 bool ignore_errs = false);

  // Запускает периодический вызов (первое выполнение через interval_sec).
  virtual std::shared_ptr<LoopingCall> looping_call(
      TimerCallback callback,
      double interval_sec,
      ErrorCallback error_callback = {});

  // Запускает периодический вызов немедленно, затем повторяет каждые interval_sec.
  virtual std::shared_ptr<LoopingCall> looping_call_now(
      TimerCallback callback,
      double interval_sec,
      ErrorCallback error_callback = {});

  template <typename Rep, typename Period>
  std::shared_ptr<LoopingCall> looping_call(
      TimerCallback callback,
      std::chrono::duration<Rep, Period> interval,
      ErrorCallback error_callback = {}) {
    return looping_call(
        std::move(callback),
        std::chrono::duration<double>(interval).count(),
        std::move(error_callback));
  }

  template <typename Rep, typename Period>
  std::shared_ptr<LoopingCall> looping_call_now(
      TimerCallback callback,
      std::chrono::duration<Rep, Period> interval,
      ErrorCallback error_callback = {}) {
    return looping_call_now(
        std::move(callback),
        std::chrono::duration<double>(interval).count(),
        std::move(error_callback));
  }

  // Блокирующее ожидание в течение duration_sec секунд (прерывается при shutdown()).
  virtual void sleep(double duration_sec) = 0;

  template <typename Rep, typename Period>
  void sleep(std::chrono::duration<Rep, Period> duration) {
    sleep(std::chrono::duration<double>(duration).count());
  }

  // Неблокирующее ожидание через call_later, возвращающее future.
  virtual std::future<void> sleep_async(double duration_sec);

  template <typename Rep, typename Period>
  std::future<void> sleep_async(std::chrono::duration<Rep, Period> duration) {
    return sleep_async(std::chrono::duration<double>(duration).count());
  }

  // Останавливает все активные периодические вызовы.
  virtual void cancel_all_looping_calls(bool consume_errors = true);

  // Отменяет все отслеживаемые отложенные вызовы.
  virtual void cancel_all_delayed_calls(bool ignore_errs = true) = 0;

  // Завершает работу часов: останавливает периодические и отложенные вызовы.
  virtual void shutdown();

  virtual bool is_shutdown() const noexcept { return is_shutdown_.load(); }

  // Вызывает callback немедленно, если часы уже работают, или после запуска.
  virtual void call_when_running(TimerCallback callback);

  // Регистрирует системный триггер (фазы: "before", "during", "after").
  virtual TriggerId add_system_event_trigger(const std::string& phase,
                                             const std::string& event_type,
                                             TimerCallback callback);

  // Удаляет ранее зарегистрированный системный триггер по ID.
  virtual bool remove_system_event_trigger(TriggerId trigger_id);

  // Выполняет все триггеры для указанного типа события в порядке before -> during -> after.
  virtual void fire_system_event(const std::string& event_type);

 protected:
  struct SystemEventTrigger {
    TriggerId id = 0;
    std::string phase;
    std::string event_type;
    TimerCallback callback;
  };

  std::shared_ptr<LoopingCall> looping_call_common(TimerCallback callback,
                                                   double interval_sec,
                                                   bool now,
                                                   ErrorCallback error_callback);

  CallId next_call_id() noexcept {
    return next_call_id_.fetch_add(1, std::memory_order_relaxed);
  }

  void mark_running_and_flush_callbacks();

  std::string server_name_;
  std::atomic<bool> is_shutdown_{false};
  std::atomic<bool> is_running_{true};
  std::atomic<CallId> next_call_id_{0};

  mutable std::mutex clock_meta_mutex_;
  std::vector<std::weak_ptr<LoopingCall>> looping_calls_;
  std::vector<TimerCallback> when_running_callbacks_;
  TriggerId next_trigger_id_ = 1;
  std::vector<SystemEventTrigger> system_triggers_;
};

// Системные часы реального времени с фоновым потоком таймеров и корректным завершением.
class SystemClock final : public Clock {
 public:
  explicit SystemClock(std::string server_name = "localhost",
                       bool start_immediately = true);
  ~SystemClock() override;

  using Clock::call_later;
  using Clock::looping_call;
  using Clock::looping_call_now;
  using Clock::sleep;
  using Clock::sleep_async;

  double time() const override;
  int64_t time_msec() const override;

  std::shared_ptr<DelayedCall> call_later(
      double delay_sec,
      TimerCallback callback,
      bool cancel_on_shutdown = true) override;

  void sleep(double duration_sec) override;
  void cancel_all_delayed_calls(bool ignore_errs = true) override;
  void shutdown() override;

  // Запускает фоновый поток таймеров, если start_immediately был false.
  void start();

  // Количество активных отложенных вызовов в очереди планировщика.
  size_t pending_calls() const;

 private:
  struct SharedState;
  class SystemDelayedCallControl;

  void timer_loop();

  std::shared_ptr<SharedState> state_;
  std::mutex thread_mutex_;
  std::thread timer_thread_;
  bool thread_started_ = false;
};

// Детерминированные виртуальные часы для модульных тестов (аналог ThreadedMemoryReactorClock).
class TestClock final : public Clock {
 public:
  explicit TestClock(double initial_time_sec = 0.0,
                     std::string server_name = "test");
  ~TestClock() override;

  static TestClock from_msec(int64_t initial_time_msec,
                             std::string server_name = "test");

  using Clock::call_later;
  using Clock::looping_call;
  using Clock::looping_call_now;
  using Clock::sleep;
  using Clock::sleep_async;

  double time() const override;
  int64_t time_msec() const override;

  std::shared_ptr<DelayedCall> call_later(
      double delay_sec,
      TimerCallback callback,
      bool cancel_on_shutdown = true) override;

  void sleep(double duration_sec) override;
  void cancel_all_delayed_calls(bool ignore_errs = true) override;
  void shutdown() override;

  // Устанавливает текущее виртуальное время без запуска таймеров (будит спящие потоки).
  void set_time(double time_sec);
  void set_time_msec(int64_t time_msec);

  // Продвигает виртуальное время на seconds и последовательно выполняет все сработавшие таймеры.
  // Возвращает количество выполненных колбэков.
  size_t advance(double seconds);
  size_t advance_msec(int64_t milliseconds);

  // Продвигает виртуальное время до абсолютной отметки target_time_sec, выполняя сработавшие таймеры.
  size_t advance_to(double target_time_sec);

  // Псевдоним для advance(step_sec), соответствующий self.pump() в тестах Synapse.
  size_t pump(double step_sec = 0.0);

  // Количество активных запланированных отложенных вызовов.
  size_t pending_calls() const;

 private:
  struct SharedState;
  class TestDelayedCallControl;

  std::shared_ptr<SharedState> state_;
};

}  // namespace pcp::util
