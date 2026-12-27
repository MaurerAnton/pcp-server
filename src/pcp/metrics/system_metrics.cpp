#include "pcp/metrics/system_metrics.hpp"

#include <dirent.h>
#include <dlfcn.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifdef __GLIBC__
#include <malloc.h>
#endif

#include <cctype>
#include <cstdio>
#include <cstdlib>

namespace pcp::metrics {

namespace {

double timeval_to_sec(const struct timeval& tv) noexcept {
  return static_cast<double>(tv.tv_sec) + static_cast<double>(tv.tv_usec) * 1e-6;
}

double timespec_to_sec(const struct timespec& ts) noexcept {
  return static_cast<double>(ts.tv_sec) + static_cast<double>(ts.tv_nsec) * 1e-9;
}

// Читает время загрузки системы (btime, Unix epoch seconds) из /proc/stat.
double read_boot_time_seconds() {
  std::ifstream ifs("/proc/stat");
  if (!ifs.is_open()) {
    return 0.0;
  }
  std::string line;
  while (std::getline(ifs, line)) {
    if (line.starts_with("btime ")) {
      try {
        return std::stod(line.substr(6));
      } catch (...) {
        return 0.0;
      }
    }
  }
  return 0.0;
}

// Парсит значение вида "12345 kB" или "12345" из строки /proc/self/status.
bool parse_status_value_bytes(std::string_view value_part, uint64_t& out) {
  std::size_t pos = 0;
  while (pos < value_part.size() &&
         std::isspace(static_cast<unsigned char>(value_part[pos]))) {
    ++pos;
  }
  std::size_t end = pos;
  while (end < value_part.size() &&
         std::isdigit(static_cast<unsigned char>(value_part[end]))) {
    ++end;
  }
  if (end == pos) {
    return false;
  }
  uint64_t val = 0;
  auto [ptr, ec] =
      std::from_chars(value_part.data() + pos, value_part.data() + end, val);
  if (ec != std::errc() || ptr != value_part.data() + end) {
    return false;
  }

  std::string_view rest = value_part.substr(end);
  while (!rest.empty() && std::isspace(static_cast<unsigned char>(rest.front()))) {
    rest.remove_prefix(1);
  }
  if (rest.starts_with("kB") || rest.starts_with("KB")) {
    val *= 1024ULL;
  } else if (rest.starts_with("mB") || rest.starts_with("MB")) {
    val *= 1024ULL * 1024ULL;
  }
  out = val;
  return true;
}

std::string trim_whitespace(std::string s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) {
    s.pop_back();
  }
  std::size_t start = 0;
  while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
    ++start;
  }
  return s.substr(start);
}

std::mutex& jemalloc_global_mutex() {
  static std::mutex m;
  return m;
}

std::shared_ptr<JemallocStats>& jemalloc_global_slot() {
  static std::shared_ptr<JemallocStats> stats;
  return stats;
}

}  // namespace

// ============================================================================
// Системные часы и снимки ресурсов процесса Linux
// ============================================================================

double get_thread_cpu_time_seconds() noexcept {
#ifdef CLOCK_THREAD_CPUTIME_ID
  struct timespec ts {};
  if (::clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts) == 0) {
    return timespec_to_sec(ts);
  }
#endif
  return 0.0;
}

double get_process_cpu_time_seconds() noexcept {
#ifdef CLOCK_PROCESS_CPUTIME_ID
  struct timespec ts {};
  if (::clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts) == 0) {
    return timespec_to_sec(ts);
  }
#endif
  return 0.0;
}

double get_monotonic_time_seconds() noexcept {
  struct timespec ts {};
  if (::clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
    return timespec_to_sec(ts);
  }
  using namespace std::chrono;
  return duration_cast<duration<double>>(steady_clock::now().time_since_epoch()).count();
}

int64_t current_native_tid() noexcept {
#if defined(__linux__) && defined(SYS_gettid)
  return static_cast<int64_t>(::syscall(SYS_gettid));
#else
  return static_cast<int64_t>(::getpid());
#endif
}

std::optional<ProcessStatSnapshot> read_process_stat() {
  std::ifstream ifs("/proc/self/stat");
  if (!ifs.is_open()) {
    return std::nullopt;
  }
  std::string line;
  std::getline(ifs, line);

  const std::size_t lparen = line.find('(');
  const std::size_t rparen = line.rfind(')');
  if (lparen == std::string::npos || rparen == std::string::npos ||
      rparen <= lparen || rparen + 2 >= line.size()) {
    return std::nullopt;
  }

  ProcessStatSnapshot snap;
  try {
    snap.pid = std::stoll(line.substr(0, lparen));
  } catch (...) {
    return std::nullopt;
  }
  snap.comm = line.substr(lparen + 1, rparen - lparen - 1);

  std::istringstream iss(line.substr(rparen + 2));
  std::vector<std::string> fields;
  fields.reserve(32);
  std::string tok;
  while (iss >> tok) {
    fields.push_back(std::move(tok));
    if (fields.size() >= 24) {
      break;
    }
  }
  if (fields.size() <= 21) {
    return std::nullopt;
  }

  const long tps_raw = ::sysconf(_SC_CLK_TCK);
  const double tps = static_cast<double>(tps_raw > 0 ? tps_raw : 100);
  const long ps_raw = ::sysconf(_SC_PAGESIZE);
  const uint64_t page_size = static_cast<uint64_t>(ps_raw > 0 ? ps_raw : 4096);

  try {
    snap.state = fields[0].empty() ? '?' : fields[0][0];
    snap.minflt = std::stoull(fields[7]);
    snap.majflt = std::stoull(fields[9]);
    snap.utime_ticks = std::stoull(fields[11]);
    snap.stime_ticks = std::stoull(fields[12]);
    snap.utime_sec = static_cast<double>(snap.utime_ticks) / tps;
    snap.stime_sec = static_cast<double>(snap.stime_ticks) / tps;
    snap.num_threads = std::stoll(fields[17]);
    snap.starttime_ticks = std::stoull(fields[19]);
    snap.vsize_bytes = std::stoull(fields[20]);
    snap.rss_pages = std::stoll(fields[21]);
    snap.rss_bytes =
        snap.rss_pages > 0 ? static_cast<uint64_t>(snap.rss_pages) * page_size : 0;
    const double btime = read_boot_time_seconds();
    if (btime > 0.0) {
      snap.start_time_unix_sec =
          btime + static_cast<double>(snap.starttime_ticks) / tps;
    }
  } catch (...) {
    return std::nullopt;
  }

  return snap;
}

std::optional<ProcessStatusSnapshot> read_process_status() {
  std::ifstream ifs("/proc/self/status");
  if (!ifs.is_open()) {
    return std::nullopt;
  }

  ProcessStatusSnapshot snap;
  std::string line;
  while (std::getline(ifs, line)) {
    const std::size_t colon = line.find(':');
    if (colon == std::string::npos) {
      continue;
    }
    const std::string_view key(line.data(), colon);
    const std::string_view val(line.data() + colon + 1, line.size() - colon - 1);

    uint64_t parsed = 0;
    if (key == "VmPeak" && parse_status_value_bytes(val, parsed)) {
      snap.vm_peak_bytes = parsed;
    } else if (key == "VmSize" && parse_status_value_bytes(val, parsed)) {
      snap.vm_size_bytes = parsed;
    } else if (key == "VmHWM" && parse_status_value_bytes(val, parsed)) {
      snap.vm_hwm_bytes = parsed;
    } else if (key == "VmRSS" && parse_status_value_bytes(val, parsed)) {
      snap.vm_rss_bytes = parsed;
    } else if (key == "RssAnon" && parse_status_value_bytes(val, parsed)) {
      snap.rss_anon_bytes = parsed;
    } else if (key == "RssFile" && parse_status_value_bytes(val, parsed)) {
      snap.rss_file_bytes = parsed;
    } else if (key == "RssShmem" && parse_status_value_bytes(val, parsed)) {
      snap.rss_shmem_bytes = parsed;
    } else if (key == "VmData" && parse_status_value_bytes(val, parsed)) {
      snap.vm_data_bytes = parsed;
    } else if (key == "VmStk" && parse_status_value_bytes(val, parsed)) {
      snap.vm_stk_bytes = parsed;
    } else if (key == "Threads" && parse_status_value_bytes(val, parsed)) {
      snap.threads = parsed;
    } else if (key == "FDSize" && parse_status_value_bytes(val, parsed)) {
      snap.fd_size = parsed;
    } else if (key == "voluntary_ctxt_switches" &&
               parse_status_value_bytes(val, parsed)) {
      snap.voluntary_ctxt_switches = parsed;
    } else if (key == "nonvoluntary_ctxt_switches" &&
               parse_status_value_bytes(val, parsed)) {
      snap.nonvoluntary_ctxt_switches = parsed;
    }
  }
  return snap;
}

std::optional<ProcessRusageSnapshot> read_process_rusage() {
  struct rusage ru {};
  if (::getrusage(RUSAGE_SELF, &ru) != 0) {
    return std::nullopt;
  }
  ProcessRusageSnapshot snap;
  snap.utime_sec = timeval_to_sec(ru.ru_utime);
  snap.stime_sec = timeval_to_sec(ru.ru_stime);
#if defined(__APPLE__)
  snap.maxrss_bytes = ru.ru_maxrss > 0 ? static_cast<uint64_t>(ru.ru_maxrss) : 0;
#else
  // В Linux ru_maxrss возвращается в килобайтах.
  snap.maxrss_bytes =
      ru.ru_maxrss > 0 ? static_cast<uint64_t>(ru.ru_maxrss) * 1024ULL : 0;
#endif
  snap.minflt = ru.ru_minflt > 0 ? static_cast<uint64_t>(ru.ru_minflt) : 0;
  snap.majflt = ru.ru_majflt > 0 ? static_cast<uint64_t>(ru.ru_majflt) : 0;
  snap.inblock = ru.ru_inblock > 0 ? static_cast<uint64_t>(ru.ru_inblock) : 0;
  snap.oublock = ru.ru_oublock > 0 ? static_cast<uint64_t>(ru.ru_oublock) : 0;
  snap.nvcsw = ru.ru_nvcsw > 0 ? static_cast<uint64_t>(ru.ru_nvcsw) : 0;
  snap.nivcsw = ru.ru_nivcsw > 0 ? static_cast<uint64_t>(ru.ru_nivcsw) : 0;
  return snap;
}

ProcessFdSnapshot read_process_fds() {
  ProcessFdSnapshot snap;

  // Считаем открытые файловые дескрипторы в /proc/self/fd.
  if (DIR* dir = ::opendir("/proc/self/fd")) {
    uint64_t count = 0;
    while (struct dirent* ent = ::readdir(dir)) {
      if (ent->d_name[0] == '.' &&
          (ent->d_name[1] == '\0' ||
           (ent->d_name[1] == '.' && ent->d_name[2] == '\0'))) {
        continue;
      }
      ++count;
    }
    ::closedir(dir);
    // Вычитаем сам дескриптор каталога opendir, если он попал в подсчёт.
    snap.open_fds = count > 0 ? (count - 1) : 0;
  }

  struct rlimit rl {};
  if (::getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY) {
    snap.max_fds = static_cast<uint64_t>(rl.rlim_cur);
  }
  return snap;
}

ProcessMetricsCollector::ProcessMetricsCollector() {
  long tps = ::sysconf(_SC_CLK_TCK);
  ticks_per_sec_ = tps > 0 ? tps : 100;
  boot_time_sec_ = read_boot_time_seconds();
}

std::vector<std::string> ProcessMetricsCollector::describe() const {
  return {
      "process_virtual_memory_bytes",
      "process_resident_memory_bytes",
      "process_resident_memory_peak_bytes",
      "process_virtual_memory_peak_bytes",
      "process_start_time_seconds",
      "process_cpu_seconds_total",
      "process_open_fds",
      "process_max_fds",
      "process_threads",
      "process_rusage_maxrss_bytes",
      "process_page_faults_total",
      "process_context_switches_total",
  };
}

std::vector<MetricFamily> ProcessMetricsCollector::collect() {
  std::vector<MetricFamily> families;
  families.reserve(12);

  const auto stat_opt = read_process_stat();
  const auto status_opt = read_process_status();
  const auto rusage_opt = read_process_rusage();
  const auto fd_snap = read_process_fds();

  if (stat_opt.has_value()) {
    const auto& st = *stat_opt;

    GaugeMetricFamily vsize("process_virtual_memory_bytes",
                            "Virtual memory size in bytes.");
    vsize.add_metric({}, static_cast<double>(st.vsize_bytes));
    families.push_back(std::move(vsize));

    GaugeMetricFamily rss("process_resident_memory_bytes",
                          "Resident memory size in bytes.");
    rss.add_metric({}, static_cast<double>(st.rss_bytes));
    families.push_back(std::move(rss));

    const double start_ts =
        boot_time_sec_ > 0.0
            ? boot_time_sec_ +
                  static_cast<double>(st.starttime_ticks) /
                      static_cast<double>(ticks_per_sec_)
            : st.start_time_unix_sec;
    GaugeMetricFamily start_time(
        "process_start_time_seconds",
        "Start time of the process since unix epoch in seconds.");
    start_time.add_metric({}, start_ts);
    families.push_back(std::move(start_time));

    CounterMetricFamily cpu_total(
        "process_cpu_seconds_total",
        "Total user and system CPU time spent in seconds.");
    cpu_total.add_metric({}, st.utime_sec + st.stime_sec);
    families.push_back(std::move(cpu_total));

    GaugeMetricFamily threads("process_threads",
                              "Number of OS threads in the process.");
    threads.add_metric({}, static_cast<double>(st.num_threads));
    families.push_back(std::move(threads));
  }

  if (status_opt.has_value()) {
    const auto& st = *status_opt;
    GaugeMetricFamily hwm("process_resident_memory_peak_bytes",
                          "Peak resident set size (VmHWM) in bytes.");
    hwm.add_metric({}, static_cast<double>(st.vm_hwm_bytes));
    families.push_back(std::move(hwm));

    GaugeMetricFamily vmpeak("process_virtual_memory_peak_bytes",
                             "Peak virtual memory size (VmPeak) in bytes.");
    vmpeak.add_metric({}, static_cast<double>(st.vm_peak_bytes));
    families.push_back(std::move(vmpeak));
  }

  GaugeMetricFamily open_fds("process_open_fds",
                             "Number of open file descriptors.");
  open_fds.add_metric({}, static_cast<double>(fd_snap.open_fds));
  families.push_back(std::move(open_fds));

  GaugeMetricFamily max_fds("process_max_fds",
                            "Maximum number of open file descriptors.");
  max_fds.add_metric({}, static_cast<double>(fd_snap.max_fds));
  families.push_back(std::move(max_fds));

  if (rusage_opt.has_value()) {
    const auto& ru = *rusage_opt;
    GaugeMetricFamily maxrss("process_rusage_maxrss_bytes",
                             "Maximum resident set size reported by getrusage.");
    maxrss.add_metric({}, static_cast<double>(ru.maxrss_bytes));
    families.push_back(std::move(maxrss));

    CounterMetricFamily faults("process_page_faults_total",
                               "Total page faults reported by getrusage.",
                               {"type"});
    faults.add_metric({"minor"}, static_cast<double>(ru.minflt));
    faults.add_metric({"major"}, static_cast<double>(ru.majflt));
    families.push_back(std::move(faults));

    CounterMetricFamily csw("process_context_switches_total",
                            "Total context switches reported by getrusage.",
                            {"type"});
    csw.add_metric({"voluntary"}, static_cast<double>(ru.nvcsw));
    csw.add_metric({"involuntary"}, static_cast<double>(ru.nivcsw));
    families.push_back(std::move(csw));
  }

  return families;
}

// ============================================================================
// Метрики GC (synapse/metrics/_gc.py)
// ============================================================================

Gauge& gc_unreachable() {
  static Gauge m("python_gc_unreachable_total", "Unreachable GC objects", {"gen"});
  return m;
}

Histogram& gc_time() {
  static Histogram m("python_gc_time",
                     "Time taken to GC (sec)",
                     {"gen"},
                     {0.0025, 0.005, 0.01,  0.025, 0.05,  0.10,  0.25,  0.50,
                      1.00,   2.50,  5.00,  7.50,  15.00, 30.00, 45.00, 60.00});
  return m;
}

GCManager::GCManager() {
#ifdef __GLIBC__
  // Для поколения 2 по умолчанию возвращаем освобождённые страницы кучи ОС.
  reclaim_callbacks_[2] = []() -> uint64_t {
    return ::malloc_trim(0) == 1 ? 1ULL : 0ULL;
  };
#endif
}

GCManager::~GCManager() {
  stop_periodic_task();
}

GCManager& GCManager::instance() {
  static GCManager mgr;
  return mgr;
}

void GCManager::set_thresholds(std::array<uint64_t, 3> thresholds) {
  std::lock_guard<std::mutex> lock(mutex_);
  thresholds_ = thresholds;
}

std::array<uint64_t, 3> GCManager::get_thresholds() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return thresholds_;
}

void GCManager::set_min_intervals(std::array<double, 3> min_intervals) {
  std::lock_guard<std::mutex> lock(mutex_);
  min_intervals_ = min_intervals;
}

std::array<double, 3> GCManager::get_min_intervals() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return min_intervals_;
}

void GCManager::set_counts(std::array<uint64_t, 3> counts) {
  std::lock_guard<std::mutex> lock(mutex_);
  counts_ = counts;
}

void GCManager::record_allocation(std::size_t generation, uint64_t delta) {
  if (generation >= 3) {
    return;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  counts_[generation] += delta;
}

std::array<uint64_t, 3> GCManager::get_counts() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return counts_;
}

void GCManager::set_reclaim_callback(std::size_t generation, ReclaimCallback cb) {
  if (generation >= 3) {
    throw std::out_of_range("GC generation must be 0, 1, or 2");
  }
  std::lock_guard<std::mutex> lock(mutex_);
  reclaim_callbacks_[generation] = std::move(cb);
}

std::size_t GCManager::maybe_gc() {
  // Проверяем поколения в обратном порядке (2, 1, 0), как в synapse/metrics/_gc.py.
  std::size_t collected_gens = 0;
  double end = unix_time_seconds();

  for (int i = 2; i >= 0; --i) {
    const auto gen = static_cast<std::size_t>(i);
    ReclaimCallback cb;
    bool should_collect = false;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      if (thresholds_[gen] < counts_[gen] &&
          min_intervals_[gen] < (end - last_gc_[gen])) {
        should_collect = true;
        cb = reclaim_callbacks_[gen];
      }
    }

    if (!should_collect) {
      continue;
    }

    const double start = unix_time_seconds();
    uint64_t unreachable = 0;
    if (cb) {
      try {
        unreachable = cb();
      } catch (...) {
        unreachable = 0;
      }
    }
    end = unix_time_seconds();

    {
      std::lock_guard<std::mutex> lock(mutex_);
      last_gc_[gen] = end;
      // Сбрасываем счётчики собранного и младших поколений и продвигаем старшее.
      for (std::size_t g = 0; g <= gen; ++g) {
        counts_[g] = 0;
      }
      if (gen + 1 < 3) {
        counts_[gen + 1] += 1;
      }
    }

    const std::string gen_str = std::to_string(i);
    gc_time().labels(pcp::metrics::LabelValues{gen_str}).observe(std::max(end - start, 0.0));
    gc_unreachable().labels(pcp::metrics::LabelValues{gen_str}).set(static_cast<double>(unreachable));
    ++collected_gens;
  }

  return collected_gens;
}

void GCManager::start_periodic_task(std::chrono::milliseconds interval) {
  std::lock_guard<std::mutex> lock(timer_mutex_);
  if (timer_running_) {
    return;
  }
  timer_running_ = true;
  timer_thread_ = std::thread([this, interval]() {
    std::unique_lock<std::mutex> lk(timer_mutex_);
    while (timer_running_) {
      if (timer_cv_.wait_for(lk, interval, [this]() { return !timer_running_; })) {
        break;
      }
      lk.unlock();
      maybe_gc();
      lk.lock();
    }
  });
}

void GCManager::stop_periodic_task() {
  {
    std::lock_guard<std::mutex> lock(timer_mutex_);
    if (!timer_running_) {
      return;
    }
    timer_running_ = false;
  }
  timer_cv_.notify_all();
  if (timer_thread_.joinable()) {
    timer_thread_.join();
  }
}

GCCountsCollector::GCCountsCollector(GCManager& manager) noexcept
    : manager_(&manager) {}

std::vector<std::string> GCCountsCollector::describe() const {
  return {"python_gc_counts"};
}

std::vector<MetricFamily> GCCountsCollector::collect() {
  GaugeMetricFamily cm("python_gc_counts", "GC object counts", {"gen"});
  const auto counts = manager_->get_counts();
  for (std::size_t n = 0; n < counts.size(); ++n) {
    cm.add_metric({std::to_string(n)}, static_cast<double>(counts[n]));
  }
  return {std::move(cm)};
}

PyPyGCStatsCollector::PyPyGCStatsCollector(
    std::function<AllocatorGCStatsSnapshot()> provider)
    : provider_(std::move(provider)) {}

std::vector<std::string> PyPyGCStatsCollector::describe() const {
  return {"pypy_gc_time_seconds_total", "pypy_memory_bytes"};
}

std::vector<MetricFamily> PyPyGCStatsCollector::collect() {
  if (!provider_) {
    return {};
  }
  const AllocatorGCStatsSnapshot s = provider_();

  CounterMetricFamily pypy_gc_time("pypy_gc_time_seconds_total",
                                   "Total time spent in PyPy GC");
  pypy_gc_time.add_metric({}, s.total_gc_time_ms / 1000.0);

  GaugeMetricFamily pypy_mem("pypy_memory_bytes",
                             "Memory tracked by PyPy allocator",
                             {"state", "class", "kind"});
  pypy_mem.add_metric({"used", "", "jit"}, static_cast<double>(s.jit_backend_used));
  pypy_mem.add_metric({"allocated", "", "jit"},
                      static_cast<double>(s.jit_backend_allocated));
  pypy_mem.add_metric({"used", "", "arenas"},
                      static_cast<double>(s.total_arena_memory));
  pypy_mem.add_metric({"allocated", "", "arenas"},
                      static_cast<double>(s.peak_arena_memory));
  pypy_mem.add_metric({"used", "", "rawmalloced"},
                      static_cast<double>(s.total_rawmalloced_memory));
  pypy_mem.add_metric({"allocated", "", "rawmalloced"},
                      static_cast<double>(s.peak_rawmalloced_memory));
  pypy_mem.add_metric({"used", "", "nursery"}, static_cast<double>(s.nursery_size));
  pypy_mem.add_metric({"allocated", "", "nursery"}, static_cast<double>(s.nursery_size));
  pypy_mem.add_metric({"used", "totals", "gc"},
                      static_cast<double>(s.total_gc_memory));
  pypy_mem.add_metric({"allocated", "totals", "gc"},
                      static_cast<double>(s.total_allocated_memory));
  pypy_mem.add_metric({"used", "totals", "gc_peak"},
                      static_cast<double>(s.peak_memory));
  pypy_mem.add_metric({"allocated", "totals", "gc_peak"},
                      static_cast<double>(s.peak_allocated_memory));

  return {std::move(pypy_gc_time), std::move(pypy_mem)};
}

void install_gc_manager(MetricsRegistry* registry, bool start_background_timer) {
  if (registry == &MetricsRegistry::instance()) {
    static std::once_flag once;
    std::call_once(once, [registry]() {
      registry->register_collector(
          std::make_shared<GCCountsCollector>(GCManager::instance()));
      (void)gc_unreachable();
      (void)gc_time();
    });
  } else if (registry != nullptr) {
    registry->register_collector(
        std::make_shared<GCCountsCollector>(GCManager::instance()));
  }

  if (start_background_timer) {
    GCManager::instance().start_periodic_task(std::chrono::milliseconds(100));
  }
}

void stop_gc_manager() {
  GCManager::instance().stop_periodic_task();
}

// ============================================================================
// Метрики цикла событий / реактора (synapse/metrics/_reactor_metrics.py)
// ============================================================================

Histogram& reactor_tick_time() {
  static Histogram m("python_twisted_reactor_tick_time",
                     "Tick time of the Twisted reactor (sec)",
                     {},
                     {0.001, 0.002, 0.005, 0.01, 0.025, 0.05, 0.1, 0.2, 0.5, 1.0, 2.0, 5.0});
  return m;
}

Histogram& reactor_tick_lag() {
  static Histogram m("synapse_reactor_tick_lag_seconds",
                     "Reactor tick lag beyond expected timer interval (sec)",
                     {},
                     {0.001, 0.002, 0.005, 0.01, 0.025, 0.05, 0.1, 0.2, 0.5, 1.0, 2.0, 5.0});
  return m;
}

ReactorCallWrapper::ReactorCallWrapper()
    : last_polled_monotonic_(get_monotonic_time_seconds()) {}

double ReactorCallWrapper::before_poll() {
  const double now = get_monotonic_time_seconds();
  const double prev = last_polled_monotonic_.load(std::memory_order_relaxed);
  const double elapsed = std::max(now - prev, 0.0);
  reactor_tick_time().observe(elapsed);
  return elapsed;
}

void ReactorCallWrapper::after_poll() {
  last_polled_monotonic_.store(get_monotonic_time_seconds(), std::memory_order_relaxed);
}

void ReactorCallWrapper::observe_tick_lag(double expected_interval_sec,
                                          double actual_elapsed_sec) {
  const double lag = std::max(actual_elapsed_sec - expected_interval_sec, 0.0);
  reactor_tick_lag().observe(lag);
}

double ReactorCallWrapper::last_polled_monotonic() const noexcept {
  return last_polled_monotonic_.load(std::memory_order_relaxed);
}

double ReactorCallWrapper::seconds_since_last_polled() const noexcept {
  const double now = get_monotonic_time_seconds();
  const double prev = last_polled_monotonic_.load(std::memory_order_relaxed);
  return std::max(now - prev, 0.0);
}

ReactorLastSeenMetric::ReactorLastSeenMetric(
    std::shared_ptr<ReactorCallWrapper> wrapper)
    : wrapper_(std::move(wrapper)) {}

std::vector<std::string> ReactorLastSeenMetric::describe() const {
  return {"python_twisted_reactor_last_seen"};
}

std::vector<MetricFamily> ReactorLastSeenMetric::collect() {
  GaugeMetricFamily cm("python_twisted_reactor_last_seen",
                       "Seconds since the Twisted reactor was last seen");
  const double elapsed = wrapper_ ? wrapper_->seconds_since_last_polled() : 0.0;
  cm.add_metric({}, elapsed);
  return {std::move(cm)};
}

std::shared_ptr<ReactorCallWrapper> install_reactor_metrics(MetricsRegistry* registry) {
  if (registry == &MetricsRegistry::instance()) {
    static std::shared_ptr<ReactorCallWrapper> global_wrapper = [registry]() {
      auto w = std::make_shared<ReactorCallWrapper>();
      (void)reactor_tick_time();
      registry->register_collector(std::make_shared<ReactorLastSeenMetric>(w));
      return w;
    }();
    return global_wrapper;
  }

  auto w = std::make_shared<ReactorCallWrapper>();
  if (registry != nullptr) {
    registry->register_collector(std::make_shared<ReactorLastSeenMetric>(w));
  }
  return w;
}

// ============================================================================
// Метрики jemalloc (synapse/metrics/jemalloc.py)
// ============================================================================

JemallocStats::JemallocStats(void* dl_handle,
                             MallctlFn mallctl_fn,
                             bool owns_handle) noexcept
    : dl_handle_(dl_handle), mallctl_fn_(mallctl_fn), owns_handle_(owns_handle) {}

JemallocStats::~JemallocStats() {
  if (owns_handle_ && dl_handle_ != nullptr) {
    ::dlclose(dl_handle_);
    dl_handle_ = nullptr;
  }
}

std::optional<std::size_t> JemallocStats::mallctl(
    const std::string& name,
    bool read,
    std::optional<std::size_t> write) const {
  if (!mallctl_fn_) {
    throw std::runtime_error("jemalloc mallctl symbol is not available");
  }

  std::size_t input_var = 0;
  std::size_t input_len = sizeof(input_var);
  void* input_var_ref = read ? static_cast<void*>(&input_var) : nullptr;
  std::size_t* input_len_ref = read ? &input_len : nullptr;

  std::size_t write_var = 0;
  void* write_var_ref = nullptr;
  std::size_t write_len = 0;
  if (write.has_value()) {
    write_var = *write;
    write_var_ref = &write_var;
    write_len = sizeof(write_var);
  }

  const int rc = mallctl_fn_(
      name.c_str(), input_var_ref, input_len_ref, write_var_ref, write_len);
  if (rc != 0) {
    throw std::runtime_error("Failed to call mallctl for '" + name +
                             "', error=" + std::to_string(rc));
  }

  if (!read) {
    return std::nullopt;
  }
  return input_var;
}

void JemallocStats::refresh_stats() {
  try {
    // Обновляем эпоху статистики jemalloc (mallctl("epoch", write=1)).
    if (mallctl_fn_) {
      uint64_t epoch_val = 1;
      const int rc =
          mallctl_fn_("epoch", nullptr, nullptr, &epoch_val, sizeof(epoch_val));
      if (rc != 0) {
        std::fprintf(stderr,
                     "Failed to reload jemalloc stats: mallctl(epoch) returned %d\n",
                     rc);
      }
    }
  } catch (const std::exception& e) {
    std::fprintf(stderr, "Failed to reload jemalloc stats: %s\n", e.what());
  }
}

std::size_t JemallocStats::get_stat(const std::string& name) const {
  auto val = mallctl("stats." + name, /*read=*/true, std::nullopt);
  if (!val.has_value()) {
    throw std::runtime_error("Failed to read jemalloc stat: stats." + name);
  }
  return *val;
}

std::optional<std::string> find_loaded_jemalloc_path(const std::string& maps_path) {
  std::error_code ec;
  if (!std::filesystem::exists(maps_path, ec)) {
    return std::nullopt;
  }

  std::ifstream ifs(maps_path);
  if (!ifs.is_open()) {
    return std::nullopt;
  }

  // Ищем в конце строки путь вида `/.../libjemalloc...` (аналог regex `/\S+/libjemalloc.*$`).
  std::optional<std::string> found;
  std::string line;
  while (std::getline(ifs, line)) {
    std::string trimmed = trim_whitespace(std::move(line));
    const std::size_t slash_pos = trimmed.find('/');
    if (slash_pos == std::string::npos) {
      continue;
    }
    const std::string candidate = trimmed.substr(slash_pos);
    if (candidate.find("/libjemalloc") != std::string::npos) {
      found = candidate;
    }
  }
  return found;
}

JemallocCollector::JemallocCollector(std::shared_ptr<JemallocStats> stats)
    : stats_(std::move(stats)) {}

std::vector<std::string> JemallocCollector::describe() const {
  return {"jemalloc_stats_app_memory_bytes"};
}

std::vector<MetricFamily> JemallocCollector::collect() {
  if (!stats_) {
    return {};
  }
  stats_->refresh_stats();

  GaugeMetricFamily g("jemalloc_stats_app_memory_bytes",
                      "The stats reported by jemalloc",
                      {"type"});

  static constexpr std::array<const char*, 5> kStatNames = {
      "allocated", "active", "resident", "mapped", "metadata"};
  for (const char* stat_name : kStatNames) {
    try {
      const std::size_t value = stats_->get_stat(stat_name);
      g.add_metric({stat_name}, static_cast<double>(value));
    } catch (const std::exception& e) {
      std::fprintf(stderr,
                   "Failed to read jemalloc stats.%s: %s\n",
                   stat_name,
                   e.what());
    }
  }

  return {std::move(g)};
}

std::shared_ptr<JemallocStats> get_jemalloc_stats() {
  std::lock_guard<std::mutex> lock(jemalloc_global_mutex());
  return jemalloc_global_slot();
}

bool setup_jemalloc_stats(MetricsRegistry* registry) {
  try {
    void* handle = nullptr;
    bool owns_handle = false;
    JemallocStats::MallctlFn fn = nullptr;

    // Сначала проверяем уже прилинкованный символ mallctl (например, при статической линковке).
    void* sym = nullptr;
#ifdef RTLD_DEFAULT
    sym = ::dlsym(RTLD_DEFAULT, "mallctl");
#endif
    if (sym != nullptr) {
      static_assert(sizeof(fn) == sizeof(sym));
      std::memcpy(&fn, &sym, sizeof(fn));
    } else {
      // Иначе ищем точный путь к загруженной libjemalloc в /proc/self/maps,
      // чтобы не загрузить несовместимую версию библиотеки.
      auto path = find_loaded_jemalloc_path("/proc/self/maps");
      if (!path.has_value()) {
        return false;
      }
#ifdef RTLD_NOLOAD
      handle = ::dlopen(path->c_str(), RTLD_LAZY | RTLD_NOLOAD);
#endif
      if (handle == nullptr) {
        handle = ::dlopen(path->c_str(), RTLD_LAZY);
      }
      if (handle == nullptr) {
        return false;
      }
      owns_handle = true;
      sym = ::dlsym(handle, "mallctl");
      if (sym == nullptr) {
        ::dlclose(handle);
        return false;
      }
      static_assert(sizeof(fn) == sizeof(sym));
      std::memcpy(&fn, &sym, sizeof(fn));
    }

    auto stats = std::make_shared<JemallocStats>(handle, fn, owns_handle);
    {
      std::lock_guard<std::mutex> lock(jemalloc_global_mutex());
      if (jemalloc_global_slot() != nullptr &&
          registry == &MetricsRegistry::instance()) {
        return true;
      }
      jemalloc_global_slot() = stats;
    }

    if (registry != nullptr) {
      registry->register_collector(std::make_shared<JemallocCollector>(stats));
    }
    return true;
  } catch (const std::exception& e) {
    std::fprintf(stderr,
                 "Failed to setup collector to record jemalloc stats: %s\n",
                 e.what());
    return false;
  } catch (...) {
    return false;
  }
}

// ============================================================================
// Метрики CPU по типам потоков (synapse/metrics/thread_cpu.py)
// ============================================================================

ThreadCPUMetrics::ThreadCPUMetrics() {
  long tps = ::sysconf(_SC_CLK_TCK);
  ticks_per_sec_ = tps > 0 ? tps : 100;
}

void ThreadCPUMetrics::register_threadpool(
    const std::string& name,
    std::function<std::vector<int64_t>()> tids_provider) {
  std::lock_guard<std::mutex> lock(lock_);
  // Сохраняем первую регистрацию с таким именем (аналог setdefault).
  threadpools_.try_emplace(name, std::move(tids_provider));
}

void ThreadCPUMetrics::unregister_threadpool(const std::string& name) {
  std::lock_guard<std::mutex> lock(lock_);
  threadpools_.erase(name);
}

void ThreadCPUMetrics::register_thread(const std::string& thread_type, int64_t tid) {
  std::lock_guard<std::mutex> lock(lock_);
  threads_[tid] = thread_type;
}

void ThreadCPUMetrics::register_current_thread(const std::string& thread_type) {
  register_thread(thread_type, current_native_tid());
}

void ThreadCPUMetrics::unregister_thread(int64_t tid) {
  std::lock_guard<std::mutex> lock(lock_);
  threads_.erase(tid);
}

std::unordered_map<int64_t, std::string>
ThreadCPUMetrics::registered_thread_types_locked() const {
  std::unordered_map<int64_t, std::string> types = threads_;
  for (const auto& [name, provider] : threadpools_) {
    if (!provider) {
      continue;
    }
    try {
      const auto tids = provider();
      const std::string pool_type = "threadpool_" + name;
      for (int64_t tid : tids) {
        if (tid > 0) {
          types[tid] = pool_type;
        }
      }
    } catch (...) {
      // Игнорируем сбой провайдера, чтобы не сорвать сбор остальных потоков.
    }
  }
  return types;
}

std::string ThreadCPUMetrics::classify_thread_type(
    int64_t tid,
    const std::unordered_map<int64_t, std::string>& registered_types) const {
  if (tid == static_cast<int64_t>(::getpid())) {
    return "main";
  }

  auto it = registered_types.find(tid);
  if (it != registered_types.end()) {
    return it->second;
  }

  std::ifstream comm_file("/proc/self/task/" + std::to_string(tid) + "/comm");
  if (!comm_file.is_open()) {
    return "other";
  }
  std::string comm;
  std::getline(comm_file, comm);
  comm = trim_whitespace(std::move(comm));

  if (comm.starts_with("tokio-")) {
    return "tokio";
  }
  return "other";
}

std::vector<std::string> ThreadCPUMetrics::describe() const {
  return {"synapse_thread_cpu_seconds_total"};
}

std::vector<MetricFamily> ThreadCPUMetrics::collect() {
  DIR* dir = ::opendir("/proc/self/task");
  if (!dir) {
    return {};
  }

  std::vector<int64_t> tids;
  while (struct dirent* ent = ::readdir(dir)) {
    if (!std::isdigit(static_cast<unsigned char>(ent->d_name[0]))) {
      continue;
    }
    try {
      tids.push_back(std::stoll(ent->d_name));
    } catch (...) {
      continue;
    }
  }
  ::closedir(dir);

  std::lock_guard<std::mutex> lock(lock_);
  const auto registered_types = registered_thread_types_locked();

  std::unordered_map<int64_t, ThreadSample> next_last_seen;
  next_last_seen.reserve(tids.size());

  for (int64_t tid : tids) {
    std::ifstream stat_file("/proc/self/task/" + std::to_string(tid) + "/stat");
    if (!stat_file.is_open()) {
      // Поток завершился после чтения списка /proc/self/task.
      continue;
    }

    std::string line;
    std::getline(stat_file, line);
    const std::size_t rparen = line.rfind(')');
    if (rparen == std::string::npos || rparen + 2 >= line.size()) {
      continue;
    }

    std::istringstream iss(line.substr(rparen + 2));
    std::vector<std::string> fields;
    fields.reserve(24);
    std::string tok;
    while (iss >> tok) {
      fields.push_back(std::move(tok));
      if (fields.size() > 20) {
        break;
      }
    }
    if (fields.size() <= 19) {
      continue;
    }

    uint64_t utime = 0;
    uint64_t stime = 0;
    uint64_t start_time = 0;
    try {
      utime = std::stoull(fields[11]);
      stime = std::stoull(fields[12]);
      start_time = std::stoull(fields[19]);
    } catch (...) {
      continue;
    }

    uint64_t prev_utime = 0;
    uint64_t prev_stime = 0;
    auto prev_it = last_seen_.find(tid);
    if (prev_it != last_seen_.end() && prev_it->second.start_time == start_time) {
      prev_utime = prev_it->second.utime;
      prev_stime = prev_it->second.stime;

      // Защита от переиспользования TID в пределах одного тика.
      if (utime < prev_utime || stime < prev_stime) {
        prev_utime = 0;
        prev_stime = 0;
      }
    }

    const std::string thread_type = classify_thread_type(tid, registered_types);
    totals_[{thread_type, "user"}] += (utime - prev_utime);
    totals_[{thread_type, "system"}] += (stime - prev_stime);

    next_last_seen[tid] = ThreadSample{
        .start_time = start_time,
        .utime = utime,
        .stime = stime,
    };
  }

  last_seen_ = std::move(next_last_seen);

  CounterMetricFamily cpu("synapse_thread_cpu_seconds",
                          "CPU time used by each type of thread in the process",
                          {"thread_type", "mode"});
  for (const auto& [key, ticks] : totals_) {
    cpu.add_metric({key.first, key.second},
                   static_cast<double>(ticks) / static_cast<double>(ticks_per_sec_));
  }

  return {std::move(cpu)};
}

std::shared_ptr<ThreadCPUMetrics> thread_cpu_metrics() {
  static std::shared_ptr<ThreadCPUMetrics> instance = []() {
    auto collector = std::make_shared<ThreadCPUMetrics>();
    MetricsRegistry::instance().register_collector(collector);
    // Связываем register_threadpool() из metrics.cpp с ThreadCPUMetrics.
    set_threadpool_cpu_hook(
        [weak = std::weak_ptr<ThreadCPUMetrics>(collector)](
            const std::string& name, std::function<std::vector<int64_t>()> tids_fn) {
          if (auto locked = weak.lock()) {
            locked->register_threadpool(name, std::move(tids_fn));
          }
        });
    return collector;
  }();
  return instance;
}

// ============================================================================
// Общие метрики использования (synapse/metrics/common_usage_metrics.py)
// ============================================================================

Gauge& current_dau_gauge() {
  static Gauge m("synapse_admin_daily_active_users",
                 "Current daily active users count",
                 {std::string(SERVER_NAME_LABEL)});
  return m;
}

CommonUsageMetricsManager::CommonUsageMetricsManager(
    std::string server_name,
    CountDailyUsersFn count_daily_users_fn,
    std::chrono::milliseconds refresh_interval,
    BackgroundProcessMetrics* bg_metrics)
    : server_name_(std::move(server_name)),
      count_daily_users_fn_(std::move(count_daily_users_fn)),
      refresh_interval_(refresh_interval),
      bg_metrics_(bg_metrics) {}

CommonUsageMetricsManager::~CommonUsageMetricsManager() {
  stop();
}

CommonUsageMetrics CommonUsageMetricsManager::collect_internal() {
  int64_t dau = 0;
  if (count_daily_users_fn_) {
    dau = count_daily_users_fn_();
  }
  return CommonUsageMetrics{.daily_active_users = dau};
}

CommonUsageMetrics CommonUsageMetricsManager::get_metrics() {
  return collect_internal();
}

void CommonUsageMetricsManager::update_gauges() {
  BackgroundProcessOptions opts;
  opts.metrics = bg_metrics_;
  run_as_background_process(
      "common_usage_metrics_update_gauges",
      server_name_,
      opts,
      [this]() {
        const CommonUsageMetrics metrics = collect_internal();
        current_dau_gauge()
            .labels(pcp::metrics::LabelValues{server_name_})
            .set(static_cast<double>(metrics.daily_active_users));
      });
}

void CommonUsageMetricsManager::setup() {
  update_gauges();

  std::lock_guard<std::mutex> lock(timer_mutex_);
  if (running_) {
    return;
  }
  running_ = true;
  timer_thread_ = std::thread([this]() {
    std::unique_lock<std::mutex> lk(timer_mutex_);
    while (running_) {
      if (timer_cv_.wait_for(
              lk, refresh_interval_, [this]() { return !running_; })) {
        break;
      }
      lk.unlock();
      update_gauges();
      lk.lock();
    }
  });
}

void CommonUsageMetricsManager::stop() {
  {
    std::lock_guard<std::mutex> lock(timer_mutex_);
    if (!running_) {
      return;
    }
    running_ = false;
  }
  timer_cv_.notify_all();
  if (timer_thread_.joinable()) {
    timer_thread_.join();
  }
}

// ============================================================================
// Единая регистрация всех системных коллекторов
// ============================================================================

void install_all_system_metrics(MetricsRegistry* registry) {
  if (registry == nullptr) {
    return;
  }

  if (registry == &MetricsRegistry::instance()) {
    static std::once_flag once;
    std::call_once(once, [registry]() {
      ensure_core_metrics_registered();
      registry->register_collector(std::make_shared<ProcessMetricsCollector>());
      (void)thread_cpu_metrics();
      (void)install_reactor_metrics(registry);
      install_gc_manager(registry, /*start_background_timer=*/false);
      (void)setup_jemalloc_stats(registry);
    });
    return;
  }

  registry->register_collector(std::make_shared<CPUMetrics>());
  registry->register_collector(std::make_shared<ProcessMetricsCollector>());
  registry->register_collector(std::make_shared<ThreadCPUMetrics>());
  (void)install_reactor_metrics(registry);
  install_gc_manager(registry, /*start_background_timer=*/false);
  (void)setup_jemalloc_stats(registry);
}

}  // namespace pcp::metrics
