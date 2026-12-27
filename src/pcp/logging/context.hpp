#pragma once

#include "pcp/pch.hpp"
#include "pcp/logging/logger.hpp"

namespace pcp::logging {

// Предварительное объявление Scope (определено в pcp/logging/opentracing.hpp).
class Scope;

// Имя opt-in логгера отладки переключений контекста (context.rs / context.py).
inline constexpr std::string_view DEBUG_LOGGER_NAME =
    "synapse.logging.context.debug";
inline constexpr std::string_view SENTINEL_NAME = "sentinel";
inline constexpr std::string_view SENTINEL_SERVER_NAME =
    "unknown_server_from_sentinel_context";
inline constexpr std::string_view NO_LOGCONTEXT_SERVER_NAME =
    "unknown_server_from_no_logcontext";

// Пара (ru_utime, ru_stime) в секундах из getrusage(RUSAGE_THREAD).
using CpuRusage = std::pair<double, double>;

// Быстрая генерация псевдослучайной алфавитно-цифровой строки (для instance_id).
std::string random_string_insecure_fast(std::size_t length);

// Возвращает идентификатор потока (pthread_self, стабильный через fork на Linux).
std::uint64_t get_thread_id() noexcept;

// Возвращает CPU-время текущего потока (ru_utime, ru_stime) в секундах через RUSAGE_THREAD.
std::optional<CpuRusage> get_thread_rusage() noexcept;

// Вычисляет дельту (user, system) CPU-времени, защищаясь от отката часов назад.
CpuRusage cputime_delta(CpuRusage current, CpuRusage start);

// Хук ошибок контекста логирования (можно подменять в тестах).
using LogContextErrorHandler = std::function<void(const std::string&)>;
void logcontext_error(const std::string& msg);
void set_logcontext_error_handler(LogContextErrorHandler handler);
void reset_logcontext_error_handler();

// Возвращает ExplicitlyConfiguredLogger("synapse.logging.context.debug").
std::shared_ptr<ExplicitlyConfiguredLogger> logcontext_debug_logger();

// Набор атрибутов HTTP-запроса для передачи в дочерние LoggingContext (context.py).
struct ContextRequest {
  std::string request_id;
  std::string ip_address;
  std::string site_tag;
  std::optional<std::string> requester;
  std::optional<std::string> authenticated_entity;
  std::string method;
  std::string url;
  std::string protocol;
  std::string user_agent;
};

// Учёт ресурсов, потреблённых контекстом логирования (rust/src/logging/context.rs).
struct ContextResourceUsage {
  // Системное время CPU, в секундах.
  double ru_stime{0.0};
  // Пользовательское время CPU, в секундах.
  double ru_utime{0.0};
  // Количество выполненных транзакций БД.
  std::int64_t db_txn_count{0};
  // Время выполнения транзакций БД (без ожидания соединения), в секундах.
  double db_txn_duration_sec{0.0};
  // Время ожидания соединения из пула БД, в секундах.
  double db_sched_duration_sec{0.0};
  // Количество событий, запрошенных из БД.
  std::int64_t evt_db_fetch_count{0};
  // Количество попаданий и промахов кеша, отнесённых к контексту.
  std::int64_t cache_hits{0};
  std::int64_t cache_misses{0};

  ContextResourceUsage() = default;
  ContextResourceUsage(const ContextResourceUsage&) = default;
  ContextResourceUsage& operator=(const ContextResourceUsage&) = default;

  ContextResourceUsage copy() const noexcept { return *this; }
  void reset() noexcept;
  std::string repr() const;

  ContextResourceUsage& operator+=(const ContextResourceUsage& other) noexcept;
  ContextResourceUsage& operator-=(const ContextResourceUsage& other) noexcept;
  ContextResourceUsage operator+(const ContextResourceUsage& other) const noexcept;
  ContextResourceUsage operator-(const ContextResourceUsage& other) const noexcept;
  bool operator==(const ContextResourceUsage& other) const noexcept = default;
};

// Контекст логирования и учёта ресурсов (synapse/logging/context.py + rust/src/logging/context.rs).
class LoggingContext : public std::enable_shared_from_this<LoggingContext> {
 public:
  // Создаёт обычный (не sentinel) контекст логирования.
  LoggingContext(std::string name,
                 std::string server_name = "unknown",
                 std::shared_ptr<LoggingContext> parent_context = nullptr,
                 std::optional<ContextRequest> request = std::nullopt);
  virtual ~LoggingContext() = default;

  // Глобальный корневой sentinel-контекст (аналог SENTINEL_CONTEXT).
  static std::shared_ptr<LoggingContext> sentinel();

  // Удобная фабрика создания LoggingContext в std::shared_ptr.
  static std::shared_ptr<LoggingContext> create(
      std::string name,
      std::string server_name = "unknown",
      std::shared_ptr<LoggingContext> parent_context = nullptr,
      std::optional<ContextRequest> request = std::nullopt);

  bool is_sentinel() const noexcept { return is_sentinel_; }
  explicit operator bool() const noexcept { return !is_sentinel_; }

  const std::string& to_string() const noexcept { return name; }
  const std::string& str() const noexcept { return name; }
  std::string repr() const;

  // Вход и выход из контекста (аналог __enter__ / __exit__).
  std::shared_ptr<LoggingContext> enter();
  void exit();

  // Внутренние хуки учёта CPU-времени, вызываемые из set_current_context.
  virtual void start(std::optional<CpuRusage> rusage);
  virtual void stop(std::optional<CpuRusage> rusage);

  // Возвращает снимок накопленных ресурсов (включая текущее CPU-время, если контекст активен).
  ContextResourceUsage get_resource_usage() const;

  // Методы накопления метрик с рекурсивным пробросом в parent_context.
  virtual void add_cputime(double utime_delta, double stime_delta);
  virtual void add_database_transaction(double duration_sec);
  virtual void add_database_scheduled(double sched_sec);
  virtual void record_event_fetch(std::int64_t event_count);
  virtual void record_cache_hit(std::int64_t count = 1);
  virtual void record_cache_miss(std::int64_t count = 1);

  // Разрывает внутренние ссылки (аналог __clear__ для сборщика мусора).
  void clear() noexcept;

  // Поля, соответствующие атрибутам LoggingContext в Rust/Python.
  std::string name;
  std::string server_name;
  std::uint64_t main_thread{0};
  bool finished{false};
  std::optional<std::string> tag;
  std::shared_ptr<LoggingContext> previous_context;
  std::shared_ptr<LoggingContext> parent_context;
  std::optional<ContextRequest> request;
  std::shared_ptr<Scope> scope;

 protected:
  struct SentinelTag {};
  explicit LoggingContext(SentinelTag);

  void stop_inner(std::optional<CpuRusage> rusage);

  bool is_sentinel_{false};
  mutable std::mutex usage_mutex_;
  std::optional<CpuRusage> usage_start_;
  ContextResourceUsage resource_usage_;
};

// Возвращает глобальный SENTINEL_CONTEXT.
std::shared_ptr<LoggingContext> sentinel_context();

// Сравнивает два контекста по идентичности (nullptr и sentinel считаются эквивалентными).
bool are_contexts_identical(const std::shared_ptr<LoggingContext>& a,
                            const std::shared_ptr<LoggingContext>& b) noexcept;

// Дескриптор захваченного контекста задачи (аналог LogContextHandle + TASK_LOCAL_CONTEXT в Rust).
class LogContextHandle {
 public:
  LogContextHandle() = default;
  explicit LogContextHandle(std::shared_ptr<LoggingContext> context);

  // Захватывает текущий контекст вызывающего потока.
  static LogContextHandle capture();

  // Возвращает активный task-local дескриптор, если выполнение идёт внутри scope().
  static std::optional<LogContextHandle> task_current();

  // Возвращает захваченный LoggingContext или nullptr для sentinel.
  std::shared_ptr<LoggingContext> logging_context() const noexcept { return context_; }
  bool is_sentinel() const noexcept { return !context_ || context_->is_sentinel(); }

  // RAII-охранник для активации task-local контекста на текущем потоке.
  class TaskScopeGuard {
   public:
    explicit TaskScopeGuard(LogContextHandle handle);
    ~TaskScopeGuard() noexcept;
    TaskScopeGuard(const TaskScopeGuard&) = delete;
    TaskScopeGuard& operator=(const TaskScopeGuard&) = delete;

   private:
    bool active_{true};
  };

  // Выполняет вызываемый объект fn с активным task-local контекстом.
  template <typename F>
  decltype(auto) scope(F&& fn) const {
    TaskScopeGuard guard(*this);
    return std::forward<F>(fn)();
  }

 private:
  std::shared_ptr<LoggingContext> context_;
};

// Возвращает текущий контекст (task-local при наличии, иначе thread-local; никогда не nullptr).
std::shared_ptr<LoggingContext> current_context();

// Устанавливает текущий контекст потока, выполняя учёт CPU-времени (stop/start).
// Бросает std::invalid_argument при передаче nullptr. Возвращает предыдущий контекст.
std::shared_ptr<LoggingContext> set_current_context(
    std::shared_ptr<LoggingContext> context);

// Низкоуровневая замена thread-local контекста без учёта CPU-времени (context.rs).
std::shared_ptr<LoggingContext> swap_current_context(
    std::shared_ptr<LoggingContext> context);

// Выполняет fn в указанном контексте, гарантированно восстанавливая предыдущий контекст.
template <typename F>
decltype(auto) with_logcontext(std::shared_ptr<LoggingContext> context, F&& fn) {
  auto previous = set_current_context(
      context ? std::move(context) : sentinel_context());
  struct RestoreGuard {
    std::shared_ptr<LoggingContext> prev;
    ~RestoreGuard() noexcept {
      try {
        set_current_context(prev ? prev : sentinel_context());
      } catch (...) {
      }
    }
  } guard{std::move(previous)};
  return std::forward<F>(fn)();
}

// RAII-обёртка для автоматического вызова LoggingContext::enter() / exit().
class LoggingContextGuard {
 public:
  explicit LoggingContextGuard(std::shared_ptr<LoggingContext> ctx);
  LoggingContextGuard(std::string name,
                      std::string server_name = "unknown",
                      std::shared_ptr<LoggingContext> parent_context = nullptr,
                      std::optional<ContextRequest> request = std::nullopt);
  ~LoggingContextGuard() noexcept;

  LoggingContextGuard(const LoggingContextGuard&) = delete;
  LoggingContextGuard& operator=(const LoggingContextGuard&) = delete;
  LoggingContextGuard(LoggingContextGuard&& other) noexcept;
  LoggingContextGuard& operator=(LoggingContextGuard&& other) noexcept;

  const std::shared_ptr<LoggingContext>& context() const noexcept { return ctx_; }
  LoggingContext* operator->() const noexcept { return ctx_.get(); }
  void exit();

 private:
  std::shared_ptr<LoggingContext> ctx_;
  bool active_{false};
};

// Фильтр логов, добавляющий атрибуты текущего LoggingContext в LogRecord (context.py).
class LoggingContextFilter : public LogFilter {
 public:
  explicit LoggingContextFilter(std::string default_request = "");
  bool filter(LogRecord& record) override;

 private:
  std::string default_request_;
};

// Однократно регистрирует LoggingContextFilter как глобальный фильтр LogManager.
void install_logging_context_filter();

// RAII-менеджер, временно заменяющий текущий контекст (по умолчанию на SENTINEL_CONTEXT)
// и восстанавливающий предыдущий контекст при выходе (context.py).
class PreserveLoggingContext {
 public:
  explicit PreserveLoggingContext(
      std::shared_ptr<LoggingContext> new_context = sentinel_context(),
      bool auto_enter = true);
  ~PreserveLoggingContext() noexcept;

  PreserveLoggingContext(const PreserveLoggingContext&) = delete;
  PreserveLoggingContext& operator=(const PreserveLoggingContext&) = delete;
  PreserveLoggingContext(PreserveLoggingContext&& other) noexcept;
  PreserveLoggingContext& operator=(PreserveLoggingContext&& other) noexcept;

  void enter();
  void exit();

  const std::string& instance_id() const noexcept { return instance_id_; }

 private:
  std::shared_ptr<LoggingContext> old_context_;
  std::shared_ptr<LoggingContext> new_context_;
  std::string instance_id_;
  bool active_{false};
};

// Создаёт дочерний контекст логирования с именем "<parent>-<suffix>".
std::shared_ptr<LoggingContext> nested_logging_context(const std::string& suffix);

// Выполняет функцию в фоновом режиме с соблюдением правил logcontext Synapse:
// сохраняет контекст вызывающего и сбрасывает контекст в sentinel по завершении задачи.
template <typename F, typename... Args>
auto run_in_background(F&& f, Args&&... args)
    -> std::future<std::invoke_result_t<std::decay_t<F>, std::decay_t<Args>...>> {
  using R = std::invoke_result_t<std::decay_t<F>, std::decay_t<Args>...>;
  const std::string instance_id = random_string_insecure_fast(5);
  auto calling_context = current_context();

  auto dbg = logcontext_debug_logger();
  if (dbg->is_enabled_for(LogLevel::DEBUG)) {
    dbg->debug("run_in_background(" + instance_id +
               "): called with logcontext=" + calling_context->to_string());
  }

  std::promise<R> promise;
  auto future = promise.get_future();

  try {
    if constexpr (std::is_void_v<R>) {
      std::invoke(std::forward<F>(f), std::forward<Args>(args)...);
      promise.set_value();
    } else {
      promise.set_value(
          std::invoke(std::forward<F>(f), std::forward<Args>(args)...));
    }
  } catch (...) {
    promise.set_exception(std::current_exception());
  }

  auto after_context = current_context();
  if (!are_contexts_identical(after_context, calling_context)) {
    logcontext_error(
        "run_in_background(" + instance_id +
        "): call completed but the function did not maintain the calling logcontext " +
        calling_context->to_string() + " (found " + after_context->to_string() + ")");
    set_current_context(calling_context);
  } else if (dbg->is_enabled_for(LogLevel::DEBUG)) {
    dbg->debug("run_in_background(" + instance_id +
               "): call completed (maintained the calling logcontext " +
               calling_context->to_string() + ")");
  }

  return future;
}

// Обёртка функции, аналогичная декоратору preserve_fn из synapse/logging/context.py.
template <typename F>
auto preserve_fn(F&& f) {
  return [func = std::forward<F>(f)](auto&&... args) mutable {
    return run_in_background(func, std::forward<decltype(args)>(args)...);
  };
}

// Выполняет функцию в отдельном потоке в дочернем LoggingContext,
// чтобы метрики CPU и БД атрибутировались текущему контексту (defer_to_thread / defer_to_threadpool).
template <typename F, typename... Args>
auto defer_to_thread(F&& f, Args&&... args)
    -> std::future<std::invoke_result_t<std::decay_t<F>, std::decay_t<Args>...>> {
  using R = std::invoke_result_t<std::decay_t<F>, std::decay_t<Args>...>;
  auto curr_context = current_context();
  std::shared_ptr<LoggingContext> parent_context;
  std::string server_name;
  if (curr_context->is_sentinel()) {
    get_logger("synapse.logging.context")
        ->warning(
            "Calling defer_to_threadpool from sentinel context: metrics will be lost");
    parent_context = nullptr;
    server_name = std::string(SENTINEL_SERVER_NAME);
  } else {
    parent_context = curr_context;
    server_name = parent_context->server_name;
  }
  std::string ctx_name = curr_context->to_string();

  return std::async(
      std::launch::async,
      [ctx_name = std::move(ctx_name),
       server_name = std::move(server_name),
       parent_context = std::move(parent_context),
       func = std::forward<F>(f),
       tup = std::make_tuple(std::forward<Args>(args)...)]() mutable -> R {
        LoggingContextGuard guard(ctx_name, server_name, parent_context);
        return std::apply(std::move(func), std::move(tup));
      });
}

// Сбрасывает текущий контекст в sentinel на время выполнения блокирующей/ожидающей операции
// и восстанавливает его по завершении (аналог make_deferred_yieldable).
template <typename F>
decltype(auto) yield_context_around(F&& wait_fn) {
  const std::string instance_id = random_string_insecure_fast(5);
  auto dbg = logcontext_debug_logger();
  if (dbg->is_enabled_for(LogLevel::DEBUG)) {
    dbg->debug("make_deferred_yieldable(" + instance_id +
               "): resetting logcontext to sentinel");
  }
  auto calling_context = set_current_context(sentinel_context());
  struct Restore {
    std::shared_ptr<LoggingContext> ctx;
    std::string id;
    ~Restore() noexcept {
      try {
        auto d = logcontext_debug_logger();
        if (d->is_enabled_for(LogLevel::DEBUG)) {
          d->debug("make_deferred_yieldable(" + id +
                   "): restoring calling logcontext to " + ctx->to_string());
        }
        set_current_context(ctx ? ctx : sentinel_context());
      } catch (...) {
      }
    }
  } restore{std::move(calling_context), instance_id};
  return std::forward<F>(wait_fn)();
}

}  // namespace pcp::logging
