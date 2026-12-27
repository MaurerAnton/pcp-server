#pragma once

#include "pcp/pch.hpp"
#include "pcp/metrics/metrics.hpp"

#include <type_traits>

namespace pcp::metrics {

// Снимок процессорного времени текущего потока (user + system, в секундах).
struct ThreadCpuTimes {
  double utime_sec = 0.0;
  double stime_sec = 0.0;
};

// Возвращает текущее CPU-время вызывающего потока через getrusage(RUSAGE_THREAD)
// с резервным переходом на clock_gettime(CLOCK_THREAD_CPUTIME_ID) / RUSAGE_SELF.
ThreadCpuTimes get_current_thread_rusage() noexcept;

// Учёт ресурсов, потреблённых фоновым процессом (аналог ContextResourceUsage
// из synapse/logging/context.py и rust/src/logging/context.rs с добавлением wall_time_sec).
struct ProcessResourceUsage {
  double ru_stime = 0.0;
  double ru_utime = 0.0;
  double wall_time_sec = 0.0;
  int64_t db_txn_count = 0;
  double db_txn_duration_sec = 0.0;
  double db_sched_duration_sec = 0.0;
  int64_t evt_db_fetch_count = 0;

  void reset() noexcept;

  ProcessResourceUsage& operator+=(const ProcessResourceUsage& other) noexcept;
  ProcessResourceUsage& operator-=(const ProcessResourceUsage& other) noexcept;
  ProcessResourceUsage operator+(const ProcessResourceUsage& other) const noexcept;
  ProcessResourceUsage operator-(const ProcessResourceUsage& other) const noexcept;

  std::string repr() const;
};

// Сводная статистика по конкретному имени фонового процесса и server_name.
struct BackgroundProcessStats {
  std::string name;
  std::string server_name;
  uint64_t start_count = 0;
  int64_t in_flight_count = 0;
  double wall_time_sec = 0.0;
  double ru_utime_sec = 0.0;
  double ru_stime_sec = 0.0;
  int64_t db_txn_count = 0;
  double db_txn_duration_sec = 0.0;
  double db_sched_duration_sec = 0.0;
};

// Опциональные хуки трассировки (аналог OpenTracing cross-linking в run_as_background_process).
struct BackgroundTracingHooks {
  struct SpanHandle {
    std::string span_id;
    std::function<void()> finish;
  };

  // Возвращает идентификатор текущего активного спана (или пустую строку, если его нет).
  std::function<std::string()> get_active_span_id;

  // Создаёт и активирует спан с опциональной ссылкой FOLLOWS_FROM.
  std::function<SpanHandle(const std::string& operation_name,
                           const std::string& request_id,
                           const std::string& child_of_span_id,
                           const std::string& follows_from_span_id,
                           bool ignore_active_span)>
      start_span;
};

// Обработчик исключений, возникших внутри фоновых процессов.
using BackgroundExceptionHandler =
    std::function<void(const std::string& desc,
                       const std::string& server_name,
                       std::exception_ptr ex)>;

class BackgroundProcessMetrics;

// Контекст одного запуска фонового процесса
// (объединяет _BackgroundProcess и BackgroundProcessLoggingContext из upstream).
class BackgroundProcessContext
    : public std::enable_shared_from_this<BackgroundProcessContext> {
 public:
  BackgroundProcessContext(BackgroundProcessMetrics& owner,
                           std::string desc,
                           std::string server_name,
                           std::optional<std::string> instance_id = std::nullopt);
  ~BackgroundProcessContext();

  BackgroundProcessContext(const BackgroundProcessContext&) = delete;
  BackgroundProcessContext& operator=(const BackgroundProcessContext&) = delete;

  const std::string& desc() const noexcept { return desc_; }
  const std::string& server_name() const noexcept { return server_name_; }
  const std::string& name() const noexcept { return context_name_; }
  bool finished() const noexcept;

  // Начинает (или возобновляет) учёт CPU и помечает процесс активным с последнего сбора.
  void start();
  void start(const ThreadCpuTimes& rusage);

  // Приостанавливает учёт CPU, фиксируя накопленное время потока.
  void stop();
  void stop(const ThreadCpuTimes& rusage);

  // Регистрирует операции с БД и выборки событий в данном фоновом контексте.
  void add_database_transaction(double duration_sec);
  void add_database_scheduled(double sched_sec);
  void record_event_fetch(int64_t event_count);

  // Возвращает суммарное потребление ресурсов (включая текущее время в полёте).
  ProcessResourceUsage get_resource_usage() const;

  // Инкрементально переносит дельту ресурсов с прошлого обновления в счётчики Prometheus.
  void update_metrics();

  // Завершает контекст: удаляет из активного множества, финализирует метрики и
  // уменьшает счётчик in_flight.
  void finish();

 private:
  void mark_active_in_owner();

  BackgroundProcessMetrics* owner_;
  std::string desc_;
  std::string server_name_;
  std::string context_name_;

  mutable std::mutex mutex_;
  std::chrono::steady_clock::time_point wall_start_;
  std::optional<std::chrono::steady_clock::time_point> wall_end_;
  std::optional<ThreadCpuTimes> active_start_rusage_;
  std::thread::id active_thread_id_{};
  ProcessResourceUsage accumulated_;
  std::optional<ProcessResourceUsage> reported_stats_;
  bool active_ = false;
  bool finished_ = false;
};

// Возвращает контекст фонового процесса, активный в текущем потоке (или nullptr).
BackgroundProcessContext* current_background_process_context() noexcept;

// Устанавливает контекст фонового процесса в текущем потоке, возвращая предыдущий.
BackgroundProcessContext* set_current_background_process_context(
    BackgroundProcessContext* ctx) noexcept;

// RAII-обёртка сохранения и восстановления текущего контекста потока
// (аналог PreserveLoggingContext из synapse/logging/context.py).
class PreserveBackgroundProcessContext {
 public:
  PreserveBackgroundProcessContext() noexcept;
  explicit PreserveBackgroundProcessContext(BackgroundProcessContext* new_ctx) noexcept;
  ~PreserveBackgroundProcessContext();

  PreserveBackgroundProcessContext(const PreserveBackgroundProcessContext&) = delete;
  PreserveBackgroundProcessContext& operator=(
      const PreserveBackgroundProcessContext&) = delete;

 private:
  BackgroundProcessContext* previous_ = nullptr;
};

// Удобные функции учёта запросов к БД для текущего активного фонового контекста.
void record_current_bg_db_txn(double duration_sec);
void record_current_bg_db_sched(double sched_sec);
void record_current_bg_event_fetch(int64_t count);

// Центральный менеджер и коллектор метрик фоновых процессов
// (synapse/metrics/background_process_metrics.py).
class BackgroundProcessMetrics {
 public:
  explicit BackgroundProcessMetrics(
      MetricsRegistry* registry = &MetricsRegistry::instance());
  ~BackgroundProcessMetrics();

  BackgroundProcessMetrics(const BackgroundProcessMetrics&) = delete;
  BackgroundProcessMetrics& operator=(const BackgroundProcessMetrics&) = delete;

  // Глобальный экземпляр, зарегистрированный в MetricsRegistry::instance().
  static BackgroundProcessMetrics& instance();

  // Создаёт и запускает новый контекст фонового процесса, инкрементируя
  // start_count и in_flight_count.
  std::shared_ptr<BackgroundProcessContext> start_process(
      const std::string& desc,
      const std::string& server_name);

  // Регистрирует/удаляет контекст в наборе активных процессов с последнего сбора.
  void mark_active(const std::shared_ptr<BackgroundProcessContext>& ctx);
  void unmark_active(const std::shared_ptr<BackgroundProcessContext>& ctx);

  // Вызывается из BackgroundProcessContext для инкрементального обновления счётчиков.
  void record_usage_delta(const std::string& desc,
                          const std::string& server_name,
                          const ProcessResourceUsage& diff);

  // Уменьшает in_flight_count при завершении фонового процесса.
  void record_process_finished(const std::string& desc,
                               const std::string& server_name);

  // Устанавливает опциональные хуки трассировки и обработки исключений.
  void set_tracing_hooks(BackgroundTracingHooks hooks);
  BackgroundTracingHooks tracing_hooks() const;
  void set_exception_handler(BackgroundExceptionHandler handler);
  void handle_exception(const std::string& desc,
                        const std::string& server_name,
                        std::exception_ptr ex) const;

  // Возвращает актуальную сводную статистику по процессу или по всем процессам.
  BackgroundProcessStats get_stats(const std::string& desc,
                                   const std::string& server_name) const;
  std::vector<BackgroundProcessStats> get_all_stats() const;

  // Прямой доступ к базовым метрикам Prometheus.
  Counter& start_count() noexcept { return start_count_; }
  Gauge& in_flight_count() noexcept { return in_flight_count_; }
  Counter& ru_utime() noexcept { return ru_utime_; }
  Counter& ru_stime() noexcept { return ru_stime_; }
  Counter& wall_time() noexcept { return wall_time_; }
  Counter& db_txn_count() noexcept { return db_txn_count_; }
  Counter& db_txn_duration() noexcept { return db_txn_duration_; }
  Counter& db_sched_duration() noexcept { return db_sched_duration_; }

  // Сбрасывает накопленные счётчики и активные записи (полезно в тестах).
  void clear();

 private:
  class CustomCollector;

  std::vector<MetricFamily> collect_custom_metrics();

  Counter start_count_;
  Gauge in_flight_count_;

  // Счётчики с registry=nullptr, собираемые через CustomCollector после сброса
  // дельт со всех активных фоновых процессов.
  Counter ru_utime_;
  Counter ru_stime_;
  Counter wall_time_;
  Counter db_txn_count_;
  Counter db_txn_duration_;
  Counter db_sched_duration_;

  mutable std::mutex lock_;
  std::unordered_map<std::string, uint64_t> process_counts_;
  std::set<std::pair<std::string, std::string>> known_series_;
  std::unordered_set<std::shared_ptr<BackgroundProcessContext>>
      active_since_last_scrape_;

  mutable std::mutex hooks_mutex_;
  BackgroundTracingHooks tracing_hooks_;
  BackgroundExceptionHandler exception_handler_;

  std::shared_ptr<Collector> collector_;
  std::weak_ptr<MetricsRegistry::RegistryState> registry_state_;
  MetricsRegistry::CollectorId collector_id_ = 0;
};

// Опции запуска фонового процесса.
struct BackgroundProcessOptions {
  bool bg_start_span = true;
  BackgroundProcessMetrics* metrics = nullptr;
};

namespace detail {

// RAII-обёртка кросс-связанных спанов трассировки для фонового процесса
// (переводит логику bgproc.<desc> / start_bgproc.<desc> / bgproc_child.<desc>).
class BackgroundTracingScope {
 public:
  BackgroundTracingScope(const BackgroundTracingHooks& hooks,
                         bool enabled,
                         const std::string& desc,
                         const std::string& request_id,
                         const std::string& original_active_span_id);
  ~BackgroundTracingScope();

  BackgroundTracingScope(const BackgroundTracingScope&) = delete;
  BackgroundTracingScope& operator=(const BackgroundTracingScope&) = delete;

 private:
  std::function<void()> finish_child_;
  std::function<void()> finish_root_;
};

// RAII-завершение контекста при выходе из области видимости (аналог with/finally).
class ScopedBackgroundProcessGuard {
 public:
  explicit ScopedBackgroundProcessGuard(
      std::shared_ptr<BackgroundProcessContext> ctx) noexcept;
  ~ScopedBackgroundProcessGuard();

  ScopedBackgroundProcessGuard(const ScopedBackgroundProcessGuard&) = delete;
  ScopedBackgroundProcessGuard& operator=(const ScopedBackgroundProcessGuard&) = delete;

 private:
  std::shared_ptr<BackgroundProcessContext> ctx_;
};

}  // namespace detail

// Запускает функцию в изолированном контексте фонового процесса с полным учётом
// wall time, CPU (user/system), БД-транзакций, активных запусков и трассировки.
// Если func бросает исключение, оно перехватывается и передаётся обработчику,
// а функция возвращает std::nullopt (или завершается без исключения для void).
template <typename Func, typename... Args>
auto run_as_background_process(const std::string& desc,
                               const std::string& server_name,
                               BackgroundProcessOptions options,
                               Func&& func,
                               Args&&... args) {
  using Result = std::invoke_result_t<Func, Args...>;

  BackgroundProcessMetrics& mgr =
      options.metrics ? *options.metrics : BackgroundProcessMetrics::instance();
  const BackgroundTracingHooks hooks = mgr.tracing_hooks();

  // Захватываем активный спан до переключения контекста на фоновый процесс.
  std::string original_span_id;
  if (options.bg_start_span && hooks.get_active_span_id) {
    original_span_id = hooks.get_active_span_id();
  }

  // Сохраняем и восстанавливаем контекст вызывающего потока (аналог PreserveLoggingContext).
  PreserveBackgroundProcessContext preserve_outer(nullptr);

  auto ctx = mgr.start_process(desc, server_name);
  detail::ScopedBackgroundProcessGuard guard(ctx);
  PreserveBackgroundProcessContext activate_ctx(ctx.get());

  try {
    detail::BackgroundTracingScope tracing_scope(
        hooks, options.bg_start_span, desc, ctx->name(), original_span_id);
    if constexpr (std::is_void_v<Result>) {
      std::invoke(std::forward<Func>(func), std::forward<Args>(args)...);
      return;
    } else {
      return std::optional<std::decay_t<Result>>(
          std::invoke(std::forward<Func>(func), std::forward<Args>(args)...));
    }
  } catch (...) {
    mgr.handle_exception(desc, server_name, std::current_exception());
    if constexpr (std::is_void_v<Result>) {
      return;
    } else {
      return std::optional<std::decay_t<Result>>(std::nullopt);
    }
  }
}

// Перегрузка run_as_background_process со стандартными опциями (bg_start_span = true).
template <typename Func,
          typename... Args,
          std::enable_if_t<!std::is_same_v<std::decay_t<Func>, BackgroundProcessOptions>,
                           int> = 0>
auto run_as_background_process(const std::string& desc,
                               const std::string& server_name,
                               Func&& func,
                               Args&&... args) {
  return run_as_background_process(desc,
                                   server_name,
                                   BackgroundProcessOptions{},
                                   std::forward<Func>(func),
                                   std::forward<Args>(args)...);
}

// Асинхронный запуск фонового процесса через std::async, возвращающий std::future.
template <typename Func, typename... Args>
auto run_as_background_process_async(const std::string& desc,
                                     const std::string& server_name,
                                     BackgroundProcessOptions options,
                                     Func&& func,
                                     Args&&... args) {
  BackgroundProcessMetrics& mgr =
      options.metrics ? *options.metrics : BackgroundProcessMetrics::instance();
  const BackgroundTracingHooks hooks = mgr.tracing_hooks();

  // Захватываем активный спан в потоке-инициаторе до старта фонового потока.
  std::string original_span_id;
  if (options.bg_start_span && hooks.get_active_span_id) {
    original_span_id = hooks.get_active_span_id();
  }

  auto fn = std::forward<Func>(func);
  auto arg_tuple = std::make_tuple(std::forward<Args>(args)...);

  return std::async(
      std::launch::async,
      [desc,
       server_name,
       options,
       &mgr,
       hooks,
       original_span_id = std::move(original_span_id),
       fn = std::move(fn),
       arg_tuple = std::move(arg_tuple)]() mutable {
        using Result = std::invoke_result_t<std::decay_t<Func>&, std::decay_t<Args>...>;

        PreserveBackgroundProcessContext preserve_outer(nullptr);
        auto ctx = mgr.start_process(desc, server_name);
        detail::ScopedBackgroundProcessGuard guard(ctx);
        PreserveBackgroundProcessContext activate_ctx(ctx.get());

        try {
          detail::BackgroundTracingScope tracing_scope(
              hooks, options.bg_start_span, desc, ctx->name(), original_span_id);
          if constexpr (std::is_void_v<Result>) {
            std::apply(fn, std::move(arg_tuple));
            return;
          } else {
            return std::optional<std::decay_t<Result>>(
                std::apply(fn, std::move(arg_tuple)));
          }
        } catch (...) {
          mgr.handle_exception(desc, server_name, std::current_exception());
          if constexpr (std::is_void_v<Result>) {
            return;
          } else {
            return std::optional<std::decay_t<Result>>(std::nullopt);
          }
        }
      });
}

template <typename Func,
          typename... Args,
          std::enable_if_t<!std::is_same_v<std::decay_t<Func>, BackgroundProcessOptions>,
                           int> = 0>
auto run_as_background_process_async(const std::string& desc,
                                     const std::string& server_name,
                                     Func&& func,
                                     Args&&... args) {
  return run_as_background_process_async(desc,
                                         server_name,
                                         BackgroundProcessOptions{},
                                         std::forward<Func>(func),
                                         std::forward<Args>(args)...);
}

// Оборачивает произвольную функцию для повторного вызова как фонового процесса
// (аналог декоратора @wrap_as_background_process из synapse/metrics/background_process_metrics.py).
template <typename Func>
auto wrap_as_background_process(std::string desc,
                                std::string server_name,
                                Func&& func,
                                BackgroundProcessOptions options = {}) {
  return [desc = std::move(desc),
          server_name = std::move(server_name),
          options,
          fn = std::forward<Func>(func)](auto&&... args) {
    return run_as_background_process(
        desc, server_name, options, fn, std::forward<decltype(args)>(args)...);
  };
}

}  // namespace pcp::metrics
