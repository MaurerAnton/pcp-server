#pragma once

#include "pcp/pch.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/metrics/metrics.hpp"

namespace pcp::metrics {

// ============================================================================
// Системные часы и снимки ресурсов процесса Linux
// (/proc/self/stat, /proc/self/status, /proc/self/fd, getrusage, clock_gettime)
// ============================================================================

// Время CPU текущего потока в секундах через clock_gettime(CLOCK_THREAD_CPUTIME_ID).
double get_thread_cpu_time_seconds() noexcept;

// Время CPU текущего процесса в секундах через clock_gettime(CLOCK_PROCESS_CPUTIME_ID).
double get_process_cpu_time_seconds() noexcept;

// Монотонное время в секундах через clock_gettime(CLOCK_MONOTONIC).
double get_monotonic_time_seconds() noexcept;

// Нативный идентификатор текущего потока Linux (SYS_gettid).
int64_t current_native_tid() noexcept;

// Снимок /proc/self/stat.
struct ProcessStatSnapshot {
  int64_t pid = 0;
  std::string comm;
  char state = '?';
  uint64_t minflt = 0;
  uint64_t majflt = 0;
  uint64_t utime_ticks = 0;
  uint64_t stime_ticks = 0;
  double utime_sec = 0.0;
  double stime_sec = 0.0;
  int64_t num_threads = 0;
  uint64_t starttime_ticks = 0;
  double start_time_unix_sec = 0.0;
  uint64_t vsize_bytes = 0;
  int64_t rss_pages = 0;
  uint64_t rss_bytes = 0;
};

// Снимок /proc/self/status (размеры памяти в байтах).
struct ProcessStatusSnapshot {
  uint64_t vm_peak_bytes = 0;
  uint64_t vm_size_bytes = 0;
  uint64_t vm_hwm_bytes = 0;
  uint64_t vm_rss_bytes = 0;
  uint64_t rss_anon_bytes = 0;
  uint64_t rss_file_bytes = 0;
  uint64_t rss_shmem_bytes = 0;
  uint64_t vm_data_bytes = 0;
  uint64_t vm_stk_bytes = 0;
  uint64_t threads = 0;
  uint64_t fd_size = 0;
  uint64_t voluntary_ctxt_switches = 0;
  uint64_t nonvoluntary_ctxt_switches = 0;
};

// Снимок getrusage(RUSAGE_SELF).
struct ProcessRusageSnapshot {
  double utime_sec = 0.0;
  double stime_sec = 0.0;
  uint64_t maxrss_bytes = 0;
  uint64_t minflt = 0;
  uint64_t majflt = 0;
  uint64_t inblock = 0;
  uint64_t oublock = 0;
  uint64_t nvcsw = 0;
  uint64_t nivcsw = 0;
};

// Снимок файловых дескрипторов (/proc/self/fd и RLIMIT_NOFILE).
struct ProcessFdSnapshot {
  uint64_t open_fds = 0;
  uint64_t max_fds = 0;
};

std::optional<ProcessStatSnapshot> read_process_stat();
std::optional<ProcessStatusSnapshot> read_process_status();
std::optional<ProcessRusageSnapshot> read_process_rusage();
ProcessFdSnapshot read_process_fds();

// Коллектор системных метрик процесса Linux (CPU, RSS, VSize, FD, page faults,
// context switches, потоки).
class ProcessMetricsCollector : public Collector {
 public:
  ProcessMetricsCollector();
  std::vector<MetricFamily> collect() override;
  std::vector<std::string> describe() const override;

 private:
  long ticks_per_sec_ = 100;
  double boot_time_sec_ = 0.0;
};

// ============================================================================
// Метрики сборки мусора и освобождения памяти (synapse/metrics/_gc.py)
// ============================================================================

// Минимальные интервалы между запусками GC по поколениям 0, 1, 2 (в секундах).
inline constexpr std::array<double, 3> MIN_TIME_BETWEEN_GCS = {1.0, 10.0, 30.0};

Gauge& gc_unreachable();
Histogram& gc_time();

// Снимок памяти аллокатора для совместимости с PyPyGCStats из _gc.py.
struct AllocatorGCStatsSnapshot {
  double total_gc_time_ms = 0.0;
  uint64_t jit_backend_used = 0;
  uint64_t jit_backend_allocated = 0;
  uint64_t total_arena_memory = 0;
  uint64_t peak_arena_memory = 0;
  uint64_t total_rawmalloced_memory = 0;
  uint64_t peak_rawmalloced_memory = 0;
  uint64_t nursery_size = 0;
  uint64_t total_gc_memory = 0;
  uint64_t total_allocated_memory = 0;
  uint64_t peak_memory = 0;
  uint64_t peak_allocated_memory = 0;
};

// Менеджер периодического освобождения памяти / кэшей по поколениям
// (адаптация install_gc_manager и GCCounts из synapse/metrics/_gc.py).
class GCManager {
 public:
  using ReclaimCallback = std::function<uint64_t()>;

  GCManager();
  ~GCManager();

  GCManager(const GCManager&) = delete;
  GCManager& operator=(const GCManager&) = delete;

  static GCManager& instance();

  void set_thresholds(std::array<uint64_t, 3> thresholds);
  std::array<uint64_t, 3> get_thresholds() const;

  void set_min_intervals(std::array<double, 3> min_intervals);
  std::array<double, 3> get_min_intervals() const;

  void set_counts(std::array<uint64_t, 3> counts);
  void record_allocation(std::size_t generation = 0, uint64_t delta = 1);
  std::array<uint64_t, 3> get_counts() const;

  // Устанавливает callback очистки для конкретного поколения (0..2).
  void set_reclaim_callback(std::size_t generation, ReclaimCallback cb);

  // Выполняет проверку порогов и минимальных интервалов в обратном порядке (2 -> 1 -> 0).
  // Возвращает число поколений, для которых был выполнен сбор.
  std::size_t maybe_gc();

  // Запускает/останавливает фоновый таймер с периодом 100 мс (как LoopingCall(0.1)).
  void start_periodic_task(
      std::chrono::milliseconds interval = std::chrono::milliseconds(100));
  void stop_periodic_task();

 private:
  mutable std::mutex mutex_;
  std::array<uint64_t, 3> thresholds_{700, 10, 10};
  std::array<uint64_t, 3> counts_{0, 0, 0};
  std::array<double, 3> min_intervals_{MIN_TIME_BETWEEN_GCS};
  std::array<double, 3> last_gc_{0.0, 0.0, 0.0};
  std::array<ReclaimCallback, 3> reclaim_callbacks_;

  std::mutex timer_mutex_;
  std::condition_variable timer_cv_;
  bool timer_running_ = false;
  std::thread timer_thread_;
};

// Коллектор python_gc_counts (synapse/metrics/_gc.py: GCCounts).
class GCCountsCollector : public Collector {
 public:
  explicit GCCountsCollector(GCManager& manager = GCManager::instance()) noexcept;
  std::vector<MetricFamily> collect() override;
  std::vector<std::string> describe() const override;

 private:
  GCManager* manager_;
};

// Коллектор статистики GC аллокатора (synapse/metrics/_gc.py: PyPyGCStats).
class PyPyGCStatsCollector : public Collector {
 public:
  explicit PyPyGCStatsCollector(
      std::function<AllocatorGCStatsSnapshot()> provider);
  std::vector<MetricFamily> collect() override;
  std::vector<std::string> describe() const override;

 private:
  std::function<AllocatorGCStatsSnapshot()> provider_;
};

// Регистрирует GCCountsCollector и опционально запускает 100мс задачу очистки.
void install_gc_manager(MetricsRegistry* registry = &MetricsRegistry::instance(),
                        bool start_background_timer = false);
void stop_gc_manager();

// ============================================================================
// Метрики цикла событий / реактора (synapse/metrics/_reactor_metrics.py)
// ============================================================================

// Гистограмма времени тика реактора (python_twisted_reactor_tick_time).
Histogram& reactor_tick_time();

// Гистограмма задержки тика реактора сверх ожидаемого интервала.
Histogram& reactor_tick_lag();

// Обёртка вызова poll/epoll_wait, измеряющая время между итерациями реактора
// (аналог CallWrapper из synapse/metrics/_reactor_metrics.py).
class ReactorCallWrapper {
 public:
  ReactorCallWrapper();

  // Вызывается перед блокирующим ожиданием I/O (poll/epoll_wait):
  // фиксирует время работы цикла с момента возврата из предыдущего poll.
  double before_poll();

  // Вызывается сразу после возврата из poll/epoll_wait: обновляет last_polled.
  void after_poll();

  // Фиксирует задержку (lag) тика сверх ожидаемого интервала.
  void observe_tick_lag(double expected_interval_sec, double actual_elapsed_sec);

  // Оборачивает вызов poll/epoll_wait с гарантированным вызовом after_poll().
  template <typename Fn, typename... Args>
  decltype(auto) wrap_poll(Fn&& fn, Args&&... args) {
    before_poll();
    struct AfterGuard {
      ReactorCallWrapper* self;
      ~AfterGuard() { self->after_poll(); }
    } guard{this};
    return std::invoke(std::forward<Fn>(fn), std::forward<Args>(args)...);
  }

  double last_polled_monotonic() const noexcept;
  double seconds_since_last_polled() const noexcept;

 private:
  std::atomic<double> last_polled_monotonic_{0.0};
};

// Коллектор python_twisted_reactor_last_seen (ReactorLastSeenMetric).
class ReactorLastSeenMetric : public Collector {
 public:
  explicit ReactorLastSeenMetric(std::shared_ptr<ReactorCallWrapper> wrapper);
  std::vector<MetricFamily> collect() override;
  std::vector<std::string> describe() const override;

 private:
  std::shared_ptr<ReactorCallWrapper> wrapper_;
};

// Регистрирует ReactorLastSeenMetric в реестре и возвращает общий ReactorCallWrapper.
std::shared_ptr<ReactorCallWrapper> install_reactor_metrics(
    MetricsRegistry* registry = &MetricsRegistry::instance());

// ============================================================================
// Метрики jemalloc (synapse/metrics/jemalloc.py)
// ============================================================================

// Обёртка над динамически обнаруженной функцией mallctl библиотеки jemalloc.
class JemallocStats {
 public:
  using MallctlFn = int (*)(const char*, void*, std::size_t*, void*, std::size_t);

  JemallocStats(void* dl_handle, MallctlFn mallctl_fn, bool owns_handle) noexcept;
  ~JemallocStats();

  JemallocStats(const JemallocStats&) = delete;
  JemallocStats& operator=(const JemallocStats&) = delete;

  // Запрашивает обновление внутренних счётчиков jemalloc (mallctl("epoch", write=1)).
  void refresh_stats();

  // Читает метрику `stats.<name>` (бросает std::runtime_error при ошибке mallctl).
  std::size_t get_stat(const std::string& name) const;

  // Прямой вызов mallctl с чтением и/или записью size_t.
  std::optional<std::size_t> mallctl(
      const std::string& name,
      bool read = true,
      std::optional<std::size_t> write = std::nullopt) const;

 private:
  void* dl_handle_ = nullptr;
  MallctlFn mallctl_fn_ = nullptr;
  bool owns_handle_ = false;
};

// Ищет путь к загруженной libjemalloc в /proc/self/maps (аналог regex из jemalloc.py).
std::optional<std::string> find_loaded_jemalloc_path(
    const std::string& maps_path = "/proc/self/maps");

// Коллектор jemalloc_stats_app_memory_bytes.
class JemallocCollector : public Collector {
 public:
  explicit JemallocCollector(std::shared_ptr<JemallocStats> stats);
  std::vector<MetricFamily> collect() override;
  std::vector<std::string> describe() const override;

 private:
  std::shared_ptr<JemallocStats> stats_;
};

// Возвращает интерфейс jemalloc, если setup_jemalloc_stats() успешно его подключил.
std::shared_ptr<JemallocStats> get_jemalloc_stats();

// Проверяет, загружен ли jemalloc, и регистрирует JemallocCollector (не бросает исключений).
bool setup_jemalloc_stats(MetricsRegistry* registry = &MetricsRegistry::instance());

// ============================================================================
// Метрики CPU по типам потоков (synapse/metrics/thread_cpu.py)
// ============================================================================

// Снимок CPU конкретного потока Linux из /proc/self/task/<tid>/stat.
struct ThreadSample {
  uint64_t start_time = 0;
  uint64_t utime = 0;
  uint64_t stime = 0;
};

// Коллектор synapse_thread_cpu_seconds (synapse/metrics/thread_cpu.py: ThreadCPUMetrics).
class ThreadCPUMetrics : public Collector {
 public:
  ThreadCPUMetrics();

  // Регистрирует пул потоков как тип `threadpool_<name>`.
  // Сохраняет первое имя, под которым был зарегистрирован пул.
  void register_threadpool(const std::string& name,
                           std::function<std::vector<int64_t>()> tids_provider);
  void unregister_threadpool(const std::string& name);

  // Регистрирует отдельный поток по нативному TID под заданным типом.
  void register_thread(const std::string& thread_type, int64_t tid);
  void register_current_thread(const std::string& thread_type);
  void unregister_thread(int64_t tid);

  std::vector<MetricFamily> collect() override;
  std::vector<std::string> describe() const override;

  long ticks_per_sec() const noexcept { return ticks_per_sec_; }

 private:
  std::unordered_map<int64_t, std::string> registered_thread_types_locked() const;
  std::string classify_thread_type(
      int64_t tid,
      const std::unordered_map<int64_t, std::string>& registered_types) const;

  long ticks_per_sec_ = 100;
  mutable std::mutex lock_;
  std::unordered_map<std::string, std::function<std::vector<int64_t>()>> threadpools_;
  std::unordered_map<int64_t, std::string> threads_;
  std::unordered_map<int64_t, ThreadSample> last_seen_;
  std::map<std::pair<std::string, std::string>, uint64_t> totals_;
};

// Глобальный экземпляр ThreadCPUMetrics (автоматически регистрируется в реестре).
std::shared_ptr<ThreadCPUMetrics> thread_cpu_metrics();

// ============================================================================
// Общие метрики использования (synapse/metrics/common_usage_metrics.py)
// ============================================================================

// Gauge synapse_admin_daily_active_users.
Gauge& current_dau_gauge();

struct CommonUsageMetrics {
  int64_t daily_active_users = 0;
};

// Менеджер общих метрик использования (CommonUsageMetricsManager).
class CommonUsageMetricsManager {
 public:
  using CountDailyUsersFn = std::function<int64_t()>;

  CommonUsageMetricsManager(
      std::string server_name,
      CountDailyUsersFn count_daily_users_fn,
      std::chrono::milliseconds refresh_interval = std::chrono::minutes(5),
      BackgroundProcessMetrics* bg_metrics = nullptr);
  ~CommonUsageMetricsManager();

  CommonUsageMetricsManager(const CommonUsageMetricsManager&) = delete;
  CommonUsageMetricsManager& operator=(const CommonUsageMetricsManager&) = delete;

  // Выполняет сбор метрик и возвращает CommonUsageMetrics.
  CommonUsageMetrics get_metrics();

  // Обновляет Prometheus Gauge synapse_admin_daily_active_users внутри фонового процесса.
  void update_gauges();

  // Выполняет первоначальное обновление и запускает периодический опрос каждые 5 минут.
  void setup();

  // Корректно останавливает периодический опрос.
  void stop();

  const std::string& server_name() const noexcept { return server_name_; }

 private:
  CommonUsageMetrics collect_internal();

  std::string server_name_;
  CountDailyUsersFn count_daily_users_fn_;
  std::chrono::milliseconds refresh_interval_;
  BackgroundProcessMetrics* bg_metrics_;

  std::mutex timer_mutex_;
  std::condition_variable timer_cv_;
  bool running_ = false;
  std::thread timer_thread_;
};

// ============================================================================
// Единая инициализация всех системных коллекторов в глобальном реестре
// ============================================================================
void install_all_system_metrics(
    MetricsRegistry* registry = &MetricsRegistry::instance());

}  // namespace pcp::metrics
