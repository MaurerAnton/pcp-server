#include "pcp/metrics/background_process_metrics.hpp"

#include <sys/resource.h>
#include <time.h>

#include <cstdio>
#include <locale>

namespace pcp::metrics {

namespace {

thread_local BackgroundProcessContext* tl_current_bg_context = nullptr;

double timeval_to_seconds(const struct timeval& tv) noexcept {
  return static_cast<double>(tv.tv_sec) + static_cast<double>(tv.tv_usec) * 1e-6;
}

double timespec_to_seconds(const struct timespec& ts) noexcept {
  return static_cast<double>(ts.tv_sec) + static_cast<double>(ts.tv_nsec) * 1e-9;
}

}  // namespace

// ============================================================================
// Утилиты CPU потока и ProcessResourceUsage
// ============================================================================

ThreadCpuTimes get_current_thread_rusage() noexcept {
  struct rusage ru {};
#ifdef RUSAGE_THREAD
  if (::getrusage(RUSAGE_THREAD, &ru) == 0) {
    return ThreadCpuTimes{
        .utime_sec = timeval_to_seconds(ru.ru_utime),
        .stime_sec = timeval_to_seconds(ru.ru_stime),
    };
  }
#endif
#ifdef CLOCK_THREAD_CPUTIME_ID
  struct timespec ts {};
  if (::clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts) == 0) {
    return ThreadCpuTimes{
        .utime_sec = timespec_to_seconds(ts),
        .stime_sec = 0.0,
    };
  }
#endif
  if (::getrusage(RUSAGE_SELF, &ru) == 0) {
    return ThreadCpuTimes{
        .utime_sec = timeval_to_seconds(ru.ru_utime),
        .stime_sec = timeval_to_seconds(ru.ru_stime),
    };
  }
  return ThreadCpuTimes{};
}

void ProcessResourceUsage::reset() noexcept {
  *this = ProcessResourceUsage{};
}

ProcessResourceUsage& ProcessResourceUsage::operator+=(
    const ProcessResourceUsage& other) noexcept {
  ru_utime += other.ru_utime;
  ru_stime += other.ru_stime;
  wall_time_sec += other.wall_time_sec;
  db_txn_count += other.db_txn_count;
  db_txn_duration_sec += other.db_txn_duration_sec;
  db_sched_duration_sec += other.db_sched_duration_sec;
  evt_db_fetch_count += other.evt_db_fetch_count;
  return *this;
}

ProcessResourceUsage& ProcessResourceUsage::operator-=(
    const ProcessResourceUsage& other) noexcept {
  ru_utime -= other.ru_utime;
  ru_stime -= other.ru_stime;
  wall_time_sec -= other.wall_time_sec;
  db_txn_count -= other.db_txn_count;
  db_txn_duration_sec -= other.db_txn_duration_sec;
  db_sched_duration_sec -= other.db_sched_duration_sec;
  evt_db_fetch_count -= other.evt_db_fetch_count;
  return *this;
}

ProcessResourceUsage ProcessResourceUsage::operator+(
    const ProcessResourceUsage& other) const noexcept {
  ProcessResourceUsage res = *this;
  res += other;
  return res;
}

ProcessResourceUsage ProcessResourceUsage::operator-(
    const ProcessResourceUsage& other) const noexcept {
  ProcessResourceUsage res = *this;
  res -= other;
  return res;
}

std::string ProcessResourceUsage::repr() const {
  std::ostringstream oss;
  oss.imbue(std::locale::classic());
  oss << "<ContextResourceUsage ru_stime='" << ru_stime << "', ru_utime='"
      << ru_utime << "', wall_time_sec='" << wall_time_sec << "', db_txn_count='"
      << db_txn_count << "', db_txn_duration_sec='" << db_txn_duration_sec
      << "', db_sched_duration_sec='" << db_sched_duration_sec
      << "', evt_db_fetch_count='" << evt_db_fetch_count << "'>";
  return oss.str();
}

// ============================================================================
// Контекст фонового процесса и thread-local управление
// ============================================================================

BackgroundProcessContext::BackgroundProcessContext(
    BackgroundProcessMetrics& owner,
    std::string desc,
    std::string server_name,
    std::optional<std::string> instance_id)
    : owner_(&owner),
      desc_(std::move(desc)),
      server_name_(std::move(server_name)),
      wall_start_(std::chrono::steady_clock::now()) {
  if (instance_id.has_value()) {
    context_name_ = desc_ + "-" + *instance_id;
  } else {
    std::ostringstream oss;
    oss << desc_ << "-" << reinterpret_cast<std::uintptr_t>(this);
    context_name_ = oss.str();
  }
}

BackgroundProcessContext::~BackgroundProcessContext() {
  // На случай если вызывающий код не вызвал finish() явно.
  if (!finished()) {
    finish();
  }
}

bool BackgroundProcessContext::finished() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return finished_;
}

void BackgroundProcessContext::mark_active_in_owner() {
  if (!owner_) {
    return;
  }
  // weak_from_this() гарантирует отсутствие bad_weak_ptr при вызове вне shared_ptr.
  if (auto self = weak_from_this().lock()) {
    owner_->mark_active(self);
  }
}

void BackgroundProcessContext::start() {
  start(get_current_thread_rusage());
}

void BackgroundProcessContext::start(const ThreadCpuTimes& rusage) {
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (finished_) {
      std::fprintf(stderr,
                   "Background process re-entered after finish: %s\n",
                   context_name_.c_str());
      return;
    }
    if (!active_) {
      active_ = true;
      active_start_rusage_ = rusage;
      active_thread_id_ = std::this_thread::get_id();
    }
  }
  mark_active_in_owner();
}

void BackgroundProcessContext::stop() {
  stop(get_current_thread_rusage());
}

void BackgroundProcessContext::stop(const ThreadCpuTimes& rusage) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!active_ || !active_start_rusage_.has_value()) {
    return;
  }
  // Защищаемся от отрицательных дельт rusage (см. upstream комментарий).
  const double du = rusage.utime_sec - active_start_rusage_->utime_sec;
  const double ds = rusage.stime_sec - active_start_rusage_->stime_sec;
  accumulated_.ru_utime += std::max(du, 0.0);
  accumulated_.ru_stime += std::max(ds, 0.0);
  active_start_rusage_.reset();
  active_ = false;
}

void BackgroundProcessContext::add_database_transaction(double duration_sec) {
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (finished_) {
      return;
    }
    ++accumulated_.db_txn_count;
    accumulated_.db_txn_duration_sec += std::max(duration_sec, 0.0);
  }
  mark_active_in_owner();
}

void BackgroundProcessContext::add_database_scheduled(double sched_sec) {
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (finished_) {
      return;
    }
    accumulated_.db_sched_duration_sec += std::max(sched_sec, 0.0);
  }
  mark_active_in_owner();
}

void BackgroundProcessContext::record_event_fetch(int64_t event_count) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (finished_) {
    return;
  }
  accumulated_.evt_db_fetch_count += event_count;
}

ProcessResourceUsage BackgroundProcessContext::get_resource_usage() const {
  std::lock_guard<std::mutex> lock(mutex_);
  ProcessResourceUsage res = accumulated_;

  const auto end_tp =
      wall_end_.has_value() ? *wall_end_ : std::chrono::steady_clock::now();
  const double wall_sec =
      std::chrono::duration_cast<std::chrono::duration<double>>(end_tp - wall_start_)
          .count();
  res.wall_time_sec = std::max(wall_sec, 0.0);

  // Если процесс прямо сейчас выполняется в этом же потоке, добавляем текущую дельту CPU.
  if (active_ && active_start_rusage_.has_value() &&
      active_thread_id_ == std::this_thread::get_id()) {
    const ThreadCpuTimes now_cpu = get_current_thread_rusage();
    res.ru_utime += std::max(now_cpu.utime_sec - active_start_rusage_->utime_sec, 0.0);
    res.ru_stime += std::max(now_cpu.stime_sec - active_start_rusage_->stime_sec, 0.0);
  }

  return res;
}

void BackgroundProcessContext::update_metrics() {
  ProcessResourceUsage diff;
  BackgroundProcessMetrics* owner = nullptr;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!owner_) {
      return;
    }
    owner = owner_;

    ProcessResourceUsage new_stats = accumulated_;
    const auto end_tp =
        wall_end_.has_value() ? *wall_end_ : std::chrono::steady_clock::now();
    const double wall_sec =
        std::chrono::duration_cast<std::chrono::duration<double>>(end_tp - wall_start_)
            .count();
    new_stats.wall_time_sec = std::max(wall_sec, 0.0);

    if (active_ && active_start_rusage_.has_value() &&
        active_thread_id_ == std::this_thread::get_id()) {
      const ThreadCpuTimes now_cpu = get_current_thread_rusage();
      new_stats.ru_utime +=
          std::max(now_cpu.utime_sec - active_start_rusage_->utime_sec, 0.0);
      new_stats.ru_stime +=
          std::max(now_cpu.stime_sec - active_start_rusage_->stime_sec, 0.0);
    }

    if (!reported_stats_.has_value()) {
      diff = new_stats;
    } else {
      diff = new_stats - *reported_stats_;
    }
    reported_stats_ = new_stats;
  }

  owner->record_usage_delta(desc_, server_name_, diff);
}

void BackgroundProcessContext::finish() {
  BackgroundProcessMetrics* owner = nullptr;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (finished_) {
      return;
    }
    if (active_ && active_start_rusage_.has_value() &&
        active_thread_id_ == std::this_thread::get_id()) {
      const ThreadCpuTimes now_cpu = get_current_thread_rusage();
      accumulated_.ru_utime +=
          std::max(now_cpu.utime_sec - active_start_rusage_->utime_sec, 0.0);
      accumulated_.ru_stime +=
          std::max(now_cpu.stime_sec - active_start_rusage_->stime_sec, 0.0);
      active_start_rusage_.reset();
    }
    active_ = false;
    wall_end_ = std::chrono::steady_clock::now();
    finished_ = true;
    owner = owner_;
  }

  // Защищаем thread-local указатель от висячей ссылки, если finish() вызван
  // напрямую при активном текущем контексте.
  if (tl_current_bg_context == this) {
    tl_current_bg_context = nullptr;
  }

  if (owner) {
    // Явно удаляем процесс из активного набора и сбрасываем финальные метрики,
    // чтобы набор не рос неограниченно, если Prometheus не опрашивает метрики.
    if (auto self = weak_from_this().lock()) {
      owner->unmark_active(self);
    }
    update_metrics();
    owner->record_process_finished(desc_, server_name_);

    std::lock_guard<std::mutex> lock(mutex_);
    owner_ = nullptr;
  }
}

BackgroundProcessContext* current_background_process_context() noexcept {
  return tl_current_bg_context;
}

BackgroundProcessContext* set_current_background_process_context(
    BackgroundProcessContext* ctx) noexcept {
  BackgroundProcessContext* prev = tl_current_bg_context;
  if (prev == ctx) {
    return prev;
  }
  const ThreadCpuTimes now_cpu = get_current_thread_rusage();
  if (prev != nullptr) {
    prev->stop(now_cpu);
  }
  tl_current_bg_context = ctx;
  if (ctx != nullptr) {
    ctx->start(now_cpu);
  }
  return prev;
}

PreserveBackgroundProcessContext::PreserveBackgroundProcessContext() noexcept
    : previous_(set_current_background_process_context(nullptr)) {}

PreserveBackgroundProcessContext::PreserveBackgroundProcessContext(
    BackgroundProcessContext* new_ctx) noexcept
    : previous_(set_current_background_process_context(new_ctx)) {}

PreserveBackgroundProcessContext::~PreserveBackgroundProcessContext() {
  set_current_background_process_context(previous_);
}

void record_current_bg_db_txn(double duration_sec) {
  if (auto* ctx = current_background_process_context()) {
    ctx->add_database_transaction(duration_sec);
  }
}

void record_current_bg_db_sched(double sched_sec) {
  if (auto* ctx = current_background_process_context()) {
    ctx->add_database_scheduled(sched_sec);
  }
}

void record_current_bg_event_fetch(int64_t count) {
  if (auto* ctx = current_background_process_context()) {
    ctx->record_event_fetch(count);
  }
}

// ============================================================================
// BackgroundProcessMetrics и CustomCollector
// ============================================================================

class BackgroundProcessMetrics::CustomCollector : public Collector {
 public:
  explicit CustomCollector(BackgroundProcessMetrics* owner) noexcept : owner_(owner) {}

  void detach() noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    owner_ = nullptr;
  }

  std::vector<MetricFamily> collect() override {
    BackgroundProcessMetrics* owner = nullptr;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      owner = owner_;
    }
    if (!owner) {
      return {};
    }
    return owner->collect_custom_metrics();
  }

 private:
  mutable std::mutex mutex_;
  BackgroundProcessMetrics* owner_;
};

BackgroundProcessMetrics::BackgroundProcessMetrics(MetricsRegistry* registry)
    : start_count_("synapse_background_process_start_count",
                   "Number of background processes started",
                   {"name", std::string(SERVER_NAME_LABEL)},
                   registry),
      in_flight_count_("synapse_background_process_in_flight_count",
                       "Number of background processes in flight",
                       {"name", std::string(SERVER_NAME_LABEL)},
                       registry),
      ru_utime_("synapse_background_process_ru_utime_seconds",
                "User CPU time used by background processes, in seconds",
                {"name", std::string(SERVER_NAME_LABEL)},
                /*registry=*/nullptr),
      ru_stime_("synapse_background_process_ru_stime_seconds",
                "System CPU time used by background processes, in seconds",
                {"name", std::string(SERVER_NAME_LABEL)},
                /*registry=*/nullptr),
      wall_time_("synapse_background_process_wall_time_seconds",
                 "Wall clock time used by background processes, in seconds",
                 {"name", std::string(SERVER_NAME_LABEL)},
                 /*registry=*/nullptr),
      db_txn_count_("synapse_background_process_db_txn_count",
                    "Number of database transactions done by background processes",
                    {"name", std::string(SERVER_NAME_LABEL)},
                    /*registry=*/nullptr),
      db_txn_duration_(
          "synapse_background_process_db_txn_duration_seconds",
          "Seconds spent by background processes waiting for database transactions, "
          "excluding scheduling time",
          {"name", std::string(SERVER_NAME_LABEL)},
          /*registry=*/nullptr),
      db_sched_duration_(
          "synapse_background_process_db_sched_duration_seconds",
          "Seconds spent by background processes waiting for database connections",
          {"name", std::string(SERVER_NAME_LABEL)},
          /*registry=*/nullptr) {
  auto custom = std::make_shared<CustomCollector>(this);
  collector_ = custom;
  if (registry != nullptr) {
    registry_state_ = registry->state_handle();
    collector_id_ = registry->register_collector(
        collector_,
        {"synapse_background_process_ru_utime_seconds_total",
         "synapse_background_process_ru_stime_seconds_total",
         "synapse_background_process_wall_time_seconds_total",
         "synapse_background_process_db_txn_count_total",
         "synapse_background_process_db_txn_duration_seconds_total",
         "synapse_background_process_db_sched_duration_seconds_total"});
  }
}

BackgroundProcessMetrics::~BackgroundProcessMetrics() {
  if (auto custom = std::dynamic_pointer_cast<CustomCollector>(collector_)) {
    custom->detach();
  }
  MetricsRegistry::unregister_from_state(registry_state_, collector_id_);
}

BackgroundProcessMetrics& BackgroundProcessMetrics::instance() {
  static BackgroundProcessMetrics mgr(&MetricsRegistry::instance());
  return mgr;
}

std::shared_ptr<BackgroundProcessContext> BackgroundProcessMetrics::start_process(
    const std::string& desc,
    const std::string& server_name) {
  uint64_t count = 0;
  {
    std::lock_guard<std::mutex> lock(lock_);
    count = process_counts_[desc];
    process_counts_[desc] = count + 1;
    known_series_.emplace(desc, server_name);
  }

  const LabelValues lvals{desc, server_name};
  start_count_.labels(lvals).inc(1.0);
  in_flight_count_.labels(lvals).inc(1.0);

  auto ctx = std::make_shared<BackgroundProcessContext>(
      *this, desc, server_name, std::to_string(count));
  return ctx;
}

void BackgroundProcessMetrics::mark_active(
    const std::shared_ptr<BackgroundProcessContext>& ctx) {
  if (!ctx) {
    return;
  }
  std::lock_guard<std::mutex> lock(lock_);
  active_since_last_scrape_.insert(ctx);
}

void BackgroundProcessMetrics::unmark_active(
    const std::shared_ptr<BackgroundProcessContext>& ctx) {
  if (!ctx) {
    return;
  }
  std::lock_guard<std::mutex> lock(lock_);
  active_since_last_scrape_.erase(ctx);
}

void BackgroundProcessMetrics::record_usage_delta(const std::string& desc,
                                                  const std::string& server_name,
                                                  const ProcessResourceUsage& diff) {
  const LabelValues lvals{desc, server_name};
  // Защищаем счётчики от отрицательных приращений (аналог max(diff.ru_utime, 0)).
  ru_utime_.labels(lvals).inc(std::max(diff.ru_utime, 0.0));
  ru_stime_.labels(lvals).inc(std::max(diff.ru_stime, 0.0));
  wall_time_.labels(lvals).inc(std::max(diff.wall_time_sec, 0.0));
  db_txn_count_.labels(lvals).inc(static_cast<double>(std::max<int64_t>(diff.db_txn_count, 0)));
  db_txn_duration_.labels(lvals).inc(std::max(diff.db_txn_duration_sec, 0.0));
  db_sched_duration_.labels(lvals).inc(std::max(diff.db_sched_duration_sec, 0.0));
}

void BackgroundProcessMetrics::record_process_finished(const std::string& desc,
                                                       const std::string& server_name) {
  in_flight_count_.labels(LabelValues{desc, server_name}).dec(1.0);
}

void BackgroundProcessMetrics::set_tracing_hooks(BackgroundTracingHooks hooks) {
  std::lock_guard<std::mutex> lock(hooks_mutex_);
  tracing_hooks_ = std::move(hooks);
}

BackgroundTracingHooks BackgroundProcessMetrics::tracing_hooks() const {
  std::lock_guard<std::mutex> lock(hooks_mutex_);
  return tracing_hooks_;
}

void BackgroundProcessMetrics::set_exception_handler(BackgroundExceptionHandler handler) {
  std::lock_guard<std::mutex> lock(hooks_mutex_);
  exception_handler_ = std::move(handler);
}

void BackgroundProcessMetrics::handle_exception(const std::string& desc,
                                                const std::string& server_name,
                                                std::exception_ptr ex) const {
  BackgroundExceptionHandler handler_copy;
  {
    std::lock_guard<std::mutex> lock(hooks_mutex_);
    handler_copy = exception_handler_;
  }
  if (handler_copy) {
    handler_copy(desc, server_name, ex);
    return;
  }
  try {
    if (ex) {
      std::rethrow_exception(ex);
    }
  } catch (const std::exception& e) {
    std::fprintf(stderr,
                 "Background process '%s' (server_name=%s) threw an exception: %s\n",
                 desc.c_str(),
                 server_name.c_str(),
                 e.what());
  } catch (...) {
    std::fprintf(stderr,
                 "Background process '%s' (server_name=%s) threw an unknown exception\n",
                 desc.c_str(),
                 server_name.c_str());
  }
}

std::vector<MetricFamily> BackgroundProcessMetrics::collect_custom_metrics() {
  // Меняем набор активных процессов на пустой под мьютексом, чтобы итерироваться
  // и обновлять метрики без удержания блокировки (как в _Collector.collect).
  std::unordered_set<std::shared_ptr<BackgroundProcessContext>> active_copy;
  {
    std::lock_guard<std::mutex> lock(lock_);
    active_copy.swap(active_since_last_scrape_);
  }

  for (const auto& proc : active_copy) {
    if (proc) {
      proc->update_metrics();
    }
  }

  std::vector<MetricFamily> families;
  families.reserve(6);
  auto append_from = [&](const Counter& counter) {
    auto collected = counter.collect();
    for (auto& fam : collected) {
      families.push_back(std::move(fam));
    }
  };
  append_from(ru_utime_);
  append_from(ru_stime_);
  append_from(wall_time_);
  append_from(db_txn_count_);
  append_from(db_txn_duration_);
  append_from(db_sched_duration_);

  return families;
}

BackgroundProcessStats BackgroundProcessMetrics::get_stats(
    const std::string& desc,
    const std::string& server_name) const {
  // Проверяем, известен ли этот процесс, чтобы не создавать пустые временные ряды
  // при чтении статистики несуществующего имени.
  std::vector<std::shared_ptr<BackgroundProcessContext>> active_for_target;
  bool known = false;
  {
    std::lock_guard<std::mutex> lock(lock_);
    known = known_series_.contains({desc, server_name});
    if (known) {
      for (const auto& proc : active_since_last_scrape_) {
        if (proc && proc->desc() == desc && proc->server_name() == server_name) {
          active_for_target.push_back(proc);
        }
      }
    }
  }

  BackgroundProcessStats stats;
  stats.name = desc;
  stats.server_name = server_name;
  if (!known) {
    return stats;
  }

  for (const auto& proc : active_for_target) {
    proc->update_metrics();
  }

  const LabelValues lvals{desc, server_name};
  auto& self = const_cast<BackgroundProcessMetrics&>(*this);
  stats.start_count = static_cast<uint64_t>(self.start_count_.labels(lvals).get());
  stats.in_flight_count = static_cast<int64_t>(self.in_flight_count_.labels(lvals).get());
  stats.wall_time_sec = self.wall_time_.labels(lvals).get();
  stats.ru_utime_sec = self.ru_utime_.labels(lvals).get();
  stats.ru_stime_sec = self.ru_stime_.labels(lvals).get();
  stats.db_txn_count = static_cast<int64_t>(self.db_txn_count_.labels(lvals).get());
  stats.db_txn_duration_sec = self.db_txn_duration_.labels(lvals).get();
  stats.db_sched_duration_sec = self.db_sched_duration_.labels(lvals).get();
  return stats;
}

std::vector<BackgroundProcessStats> BackgroundProcessMetrics::get_all_stats() const {
  std::vector<std::pair<std::string, std::string>> series;
  {
    std::lock_guard<std::mutex> lock(lock_);
    series.assign(known_series_.begin(), known_series_.end());
  }
  std::vector<BackgroundProcessStats> result;
  result.reserve(series.size());
  for (const auto& [desc, server_name] : series) {
    result.push_back(get_stats(desc, server_name));
  }
  return result;
}

void BackgroundProcessMetrics::clear() {
  {
    std::lock_guard<std::mutex> lock(lock_);
    process_counts_.clear();
    known_series_.clear();
    active_since_last_scrape_.clear();
  }
  start_count_.clear();
  in_flight_count_.clear();
  ru_utime_.clear();
  ru_stime_.clear();
  wall_time_.clear();
  db_txn_count_.clear();
  db_txn_duration_.clear();
  db_sched_duration_.clear();
}

// ============================================================================
// Вспомогательные RAII-классы для run_as_background_process
// ============================================================================

namespace detail {

BackgroundTracingScope::BackgroundTracingScope(
    const BackgroundTracingHooks& hooks,
    bool enabled,
    const std::string& desc,
    const std::string& request_id,
    const std::string& original_active_span_id) {
  if (!enabled || !hooks.start_span) {
    return;
  }

  if (!original_active_span_id.empty()) {
    // Создаём независимый корневой спан для фонового процесса, затем связующий
    // маркерный спан в исходном запросе и дочерний спан фонового процесса с
    // обратной ссылкой FOLLOWS_FROM на исходный спан.
    auto root = hooks.start_span("bgproc." + desc, request_id, "", "", true);
    finish_root_ = std::move(root.finish);

    auto marker = hooks.start_span(
        "start_bgproc." + desc, "", original_active_span_id, root.span_id, true);
    if (marker.finish) {
      marker.finish();
    }

    auto child = hooks.start_span(
        "bgproc_child." + desc, request_id, root.span_id, original_active_span_id, true);
    finish_child_ = std::move(child.finish);
  } else {
    auto root = hooks.start_span("bgproc." + desc, request_id, "", "", false);
    finish_root_ = std::move(root.finish);
  }
}

BackgroundTracingScope::~BackgroundTracingScope() {
  if (finish_child_) {
    finish_child_();
  }
  if (finish_root_) {
    finish_root_();
  }
}

ScopedBackgroundProcessGuard::ScopedBackgroundProcessGuard(
    std::shared_ptr<BackgroundProcessContext> ctx) noexcept
    : ctx_(std::move(ctx)) {}

ScopedBackgroundProcessGuard::~ScopedBackgroundProcessGuard() {
  if (ctx_) {
    ctx_->finish();
  }
}

}  // namespace detail

}  // namespace pcp::metrics
