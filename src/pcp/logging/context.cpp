#include "pcp/logging/context.hpp"

#include <cstdio>
#include <pthread.h>
#include <random>
#include <sys/resource.h>

namespace pcp::logging {

namespace {

// Потоково-локальный текущий контекст ОС-потока (nullptr означает sentinel).
thread_local std::shared_ptr<LoggingContext> g_thread_local_context;

// Стек task-local контекстов для текущего потока (аналог tokio::task_local! в context.rs).
thread_local std::vector<LogContextHandle> g_task_local_stack;

// Защищённый мьютексом обработчик ошибок logcontext_error.
std::mutex& error_handler_mutex() {
  static std::mutex m;
  return m;
}

LogContextErrorHandler& error_handler_slot() {
  static LogContextErrorHandler handler;
  return handler;
}

// Форматирует double так же чисто, как Python/Rust Debug ({:?}) для repr().
std::string format_debug_double(double v) {
  std::ostringstream oss;
  oss << v;
  std::string s = oss.str();
  if (s.find('.') == std::string::npos && s.find('e') == std::string::npos &&
      s.find('E') == std::string::npos && s != "inf" && s != "-inf" && s != "nan") {
    s += ".0";
  }
  return s;
}

std::string context_repr_str(const std::shared_ptr<LoggingContext>& ctx) {
  if (!ctx || ctx->is_sentinel()) {
    return "None";
  }
  return ctx->repr();
}

}  // namespace

std::string random_string_insecure_fast(std::size_t length) {
  static constexpr std::string_view kAlphabet =
      "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  thread_local std::uint64_t state = []() {
    std::random_device rd;
    std::uint64_t seed =
        (static_cast<std::uint64_t>(rd()) << 32) ^ static_cast<std::uint64_t>(rd());
    if (seed == 0) {
      seed = 0x9e3779b97f4a7c15ULL ^ get_thread_id();
    }
    return seed;
  }();

  std::string result;
  result.reserve(length);
  for (std::size_t i = 0; i < length; ++i) {
    // Быстрый xorshift64*.
    state ^= state >> 12;
    state ^= state << 25;
    state ^= state >> 27;
    const std::uint64_t r = state * 0x2545F4914F6CDD1DULL;
    result.push_back(kAlphabet[static_cast<std::size_t>(r % kAlphabet.size())]);
  }
  return result;
}

std::uint64_t get_thread_id() noexcept {
  return static_cast<std::uint64_t>(pthread_self());
}

std::optional<CpuRusage> get_thread_rusage() noexcept {
#if defined(__linux__)
  struct rusage usage{};
  if (::getrusage(RUSAGE_THREAD, &usage) != 0) {
    return std::nullopt;
  }
  const double utime = static_cast<double>(usage.ru_utime.tv_sec) +
                       static_cast<double>(usage.ru_utime.tv_usec) / 1'000'000.0;
  const double stime = static_cast<double>(usage.ru_stime.tv_sec) +
                       static_cast<double>(usage.ru_stime.tv_usec) / 1'000'000.0;
  return CpuRusage{utime, stime};
#else
  return std::nullopt;
#endif
}

CpuRusage cputime_delta(CpuRusage current, CpuRusage start) {
  double utime_delta = current.first - start.first;
  double stime_delta = current.second - start.second;

  if (utime_delta < 0.0) {
    get_logger("synapse.logging.context")
        ->errorf("utime went backwards! %.6f < %.6f", current.first, start.first);
    utime_delta = 0.0;
  }
  if (stime_delta < 0.0) {
    get_logger("synapse.logging.context")
        ->errorf("stime went backwards! %.6f < %.6f", current.second, start.second);
    stime_delta = 0.0;
  }
  return {utime_delta, stime_delta};
}

void logcontext_error(const std::string& msg) {
  LogContextErrorHandler custom;
  {
    std::lock_guard<std::mutex> lock(error_handler_mutex());
    custom = error_handler_slot();
  }
  if (custom) {
    custom(msg);
  } else {
    get_logger("synapse.logging.context")->warning(msg);
  }
}

void set_logcontext_error_handler(LogContextErrorHandler handler) {
  std::lock_guard<std::mutex> lock(error_handler_mutex());
  error_handler_slot() = std::move(handler);
}

void reset_logcontext_error_handler() {
  std::lock_guard<std::mutex> lock(error_handler_mutex());
  error_handler_slot() = nullptr;
}

std::shared_ptr<ExplicitlyConfiguredLogger> logcontext_debug_logger() {
  return get_explicitly_configured_logger(std::string(DEBUG_LOGGER_NAME));
}

void ContextResourceUsage::reset() noexcept {
  *this = ContextResourceUsage{};
}

std::string ContextResourceUsage::repr() const {
  // Формат совпадает с ContextResourceUsage::__repr__ из rust/src/logging/context.rs.
  std::ostringstream oss;
  oss << "<ContextResourceUsage ru_stime='" << format_debug_double(ru_stime)
      << "', ru_utime='" << format_debug_double(ru_utime)
      << "', db_txn_count='" << db_txn_count
      << "', db_txn_duration_sec='" << format_debug_double(db_txn_duration_sec)
      << "', db_sched_duration_sec='" << format_debug_double(db_sched_duration_sec)
      << "', evt_db_fetch_count='" << evt_db_fetch_count << "'>";
  return oss.str();
}

ContextResourceUsage& ContextResourceUsage::operator+=(
    const ContextResourceUsage& other) noexcept {
  ru_utime += other.ru_utime;
  ru_stime += other.ru_stime;
  db_txn_count += other.db_txn_count;
  db_txn_duration_sec += other.db_txn_duration_sec;
  db_sched_duration_sec += other.db_sched_duration_sec;
  evt_db_fetch_count += other.evt_db_fetch_count;
  cache_hits += other.cache_hits;
  cache_misses += other.cache_misses;
  return *this;
}

ContextResourceUsage& ContextResourceUsage::operator-=(
    const ContextResourceUsage& other) noexcept {
  ru_utime -= other.ru_utime;
  ru_stime -= other.ru_stime;
  db_txn_count -= other.db_txn_count;
  db_txn_duration_sec -= other.db_txn_duration_sec;
  db_sched_duration_sec -= other.db_sched_duration_sec;
  evt_db_fetch_count -= other.evt_db_fetch_count;
  cache_hits -= other.cache_hits;
  cache_misses -= other.cache_misses;
  return *this;
}

ContextResourceUsage ContextResourceUsage::operator+(
    const ContextResourceUsage& other) const noexcept {
  ContextResourceUsage res = *this;
  res += other;
  return res;
}

ContextResourceUsage ContextResourceUsage::operator-(
    const ContextResourceUsage& other) const noexcept {
  ContextResourceUsage res = *this;
  res -= other;
  return res;
}

LoggingContext::LoggingContext(SentinelTag)
    : name(SENTINEL_NAME),
      server_name(SENTINEL_SERVER_NAME),
      main_thread(0),
      finished(false),
      tag(std::nullopt),
      previous_context(nullptr),
      parent_context(nullptr),
      request(std::nullopt),
      scope(nullptr),
      is_sentinel_(true) {}

LoggingContext::LoggingContext(std::string ctx_name,
                               std::string ctx_server_name,
                               std::shared_ptr<LoggingContext> ctx_parent_context,
                               std::optional<ContextRequest> ctx_request)
    : name(std::move(ctx_name)),
      server_name(std::move(ctx_server_name)),
      main_thread(get_thread_id()),
      finished(false),
      tag(std::string()),
      previous_context(current_context()),
      parent_context(nullptr),
      request(std::nullopt),
      scope(nullptr),
      is_sentinel_(false) {
  // Наследуем request и scope от родительского контекста (как в context.rs).
  if (ctx_parent_context && !ctx_parent_context->is_sentinel()) {
    request = ctx_parent_context->request;
    scope = ctx_parent_context->scope;
    parent_context = std::move(ctx_parent_context);
  }
  // Явно переданный параметр request переопределяет родительский.
  if (ctx_request.has_value()) {
    request = std::move(ctx_request);
  }
}

std::shared_ptr<LoggingContext> LoggingContext::sentinel() {
  static std::shared_ptr<LoggingContext> instance(new LoggingContext(SentinelTag{}));
  return instance;
}

std::shared_ptr<LoggingContext> LoggingContext::create(
    std::string name,
    std::string server_name,
    std::shared_ptr<LoggingContext> parent_context,
    std::optional<ContextRequest> request) {
  return std::make_shared<LoggingContext>(
      std::move(name),
      std::move(server_name),
      std::move(parent_context),
      std::move(request));
}

std::string LoggingContext::repr() const {
  if (is_sentinel_) {
    return "sentinel";
  }
  return "<LoggingContext name='" + name + "'>";
}

std::shared_ptr<LoggingContext> LoggingContext::enter() {
  if (is_sentinel_) {
    return shared_from_this();
  }
  auto dbg = logcontext_debug_logger();
  if (dbg->is_enabled_for(LogLevel::DEBUG)) {
    dbg->debug("LoggingContext(" + name + ").__enter__");
  }

  auto previous = previous_context;
  auto old_context = set_current_context(shared_from_this());

  if (!are_contexts_identical(previous, old_context)) {
    logcontext_error("Expected previous context " + context_repr_str(previous) +
                     ", found " + context_repr_str(old_context));
  }
  return shared_from_this();
}

void LoggingContext::exit() {
  if (is_sentinel_) {
    return;
  }
  auto previous = previous_context ? previous_context : sentinel();

  auto dbg = logcontext_debug_logger();
  if (dbg->is_enabled_for(LogLevel::DEBUG)) {
    const std::string previous_str =
        previous->is_sentinel() ? std::string(SENTINEL_NAME) : previous->to_string();
    dbg->debug("LoggingContext(" + name + ").__exit__ --> " + previous_str);
  }

  auto current = set_current_context(previous);
  if (current.get() != this) {
    if (!current || current->is_sentinel()) {
      logcontext_error("Expected logging context " + name + " was lost");
    } else {
      logcontext_error("Expected logging context " + name + " but found " +
                       current->to_string());
    }
  }
  finished = true;
}

void LoggingContext::start(std::optional<CpuRusage> rusage) {
  if (is_sentinel_) {
    return;
  }
  if (get_thread_id() != main_thread) {
    logcontext_error("Started logcontext " + name + " on different thread");
    return;
  }
  if (finished) {
    logcontext_error("Re-starting finished log context " + name);
    return;
  }
  {
    std::lock_guard<std::mutex> lock(usage_mutex_);
    if (usage_start_.has_value()) {
      logcontext_error("Re-starting already-active log context " + name);
      return;
    }
    usage_start_ = rusage;
  }
}

void LoggingContext::stop_inner(std::optional<CpuRusage> rusage) {
  if (get_thread_id() != main_thread) {
    logcontext_error("Stopped logcontext " + name + " on different thread");
    return;
  }
  if (!rusage.has_value()) {
    return;
  }

  std::optional<CpuRusage> start_snapshot;
  {
    std::lock_guard<std::mutex> lock(usage_mutex_);
    start_snapshot = usage_start_;
  }
  if (!start_snapshot.has_value()) {
    logcontext_error("Called stop on logcontext " + name +
                     " without recording a start rusage");
    return;
  }
  const auto [utime_delta, stime_delta] = cputime_delta(*rusage, *start_snapshot);
  add_cputime(utime_delta, stime_delta);
}

void LoggingContext::stop(std::optional<CpuRusage> rusage) {
  if (is_sentinel_) {
    return;
  }
  // Гарантированно очищаем usage_start_ даже при исключении в stop_inner.
  struct ClearStartGuard {
    LoggingContext* self;
    ~ClearStartGuard() noexcept {
      std::lock_guard<std::mutex> lock(self->usage_mutex_);
      self->usage_start_.reset();
    }
  } clear_guard{this};

  stop_inner(rusage);
}

ContextResourceUsage LoggingContext::get_resource_usage() const {
  ContextResourceUsage res;
  std::optional<CpuRusage> start_snapshot;
  {
    std::lock_guard<std::mutex> lock(usage_mutex_);
    res = resource_usage_;
    start_snapshot = usage_start_;
  }
  // Если контекст активен на своём основном потоке, добавляем текущую дельту CPU.
  if (start_snapshot.has_value() && get_thread_id() == main_thread) {
    if (auto current = get_thread_rusage()) {
      const auto [utime_delta, stime_delta] = cputime_delta(*current, *start_snapshot);
      res.ru_utime += utime_delta;
      res.ru_stime += stime_delta;
    }
  }
  return res;
}

void LoggingContext::add_cputime(double utime_delta, double stime_delta) {
  if (is_sentinel_) return;
  {
    std::lock_guard<std::mutex> lock(usage_mutex_);
    resource_usage_.ru_utime += utime_delta;
    resource_usage_.ru_stime += stime_delta;
  }
  if (parent_context && !parent_context->is_sentinel()) {
    parent_context->add_cputime(utime_delta, stime_delta);
  }
}

void LoggingContext::add_database_transaction(double duration_sec) {
  if (is_sentinel_) return;
  if (duration_sec < 0.0) {
    throw std::invalid_argument("DB txn time can only be zero or non-negative");
  }
  {
    std::lock_guard<std::mutex> lock(usage_mutex_);
    resource_usage_.db_txn_count += 1;
    resource_usage_.db_txn_duration_sec += duration_sec;
  }
  if (parent_context && !parent_context->is_sentinel()) {
    parent_context->add_database_transaction(duration_sec);
  }
}

void LoggingContext::add_database_scheduled(double sched_sec) {
  if (is_sentinel_) return;
  if (sched_sec < 0.0) {
    throw std::invalid_argument("DB scheduling time can only be zero or non-negative");
  }
  {
    std::lock_guard<std::mutex> lock(usage_mutex_);
    resource_usage_.db_sched_duration_sec += sched_sec;
  }
  if (parent_context && !parent_context->is_sentinel()) {
    parent_context->add_database_scheduled(sched_sec);
  }
}

void LoggingContext::record_event_fetch(std::int64_t event_count) {
  if (is_sentinel_) return;
  {
    std::lock_guard<std::mutex> lock(usage_mutex_);
    resource_usage_.evt_db_fetch_count += event_count;
  }
  if (parent_context && !parent_context->is_sentinel()) {
    parent_context->record_event_fetch(event_count);
  }
}

void LoggingContext::record_cache_hit(std::int64_t count) {
  if (is_sentinel_) return;
  {
    std::lock_guard<std::mutex> lock(usage_mutex_);
    resource_usage_.cache_hits += count;
  }
  if (parent_context && !parent_context->is_sentinel()) {
    parent_context->record_cache_hit(count);
  }
}

void LoggingContext::record_cache_miss(std::int64_t count) {
  if (is_sentinel_) return;
  {
    std::lock_guard<std::mutex> lock(usage_mutex_);
    resource_usage_.cache_misses += count;
  }
  if (parent_context && !parent_context->is_sentinel()) {
    parent_context->record_cache_miss(count);
  }
}

void LoggingContext::clear() noexcept {
  previous_context.reset();
  parent_context.reset();
  request.reset();
  scope.reset();
}

std::shared_ptr<LoggingContext> sentinel_context() {
  return LoggingContext::sentinel();
}

bool are_contexts_identical(const std::shared_ptr<LoggingContext>& a,
                            const std::shared_ptr<LoggingContext>& b) noexcept {
  const bool a_is_sentinel = (!a || a->is_sentinel());
  const bool b_is_sentinel = (!b || b->is_sentinel());
  if (a_is_sentinel && b_is_sentinel) {
    return true;
  }
  if (a_is_sentinel != b_is_sentinel) {
    return false;
  }
  return a.get() == b.get();
}

LogContextHandle::LogContextHandle(std::shared_ptr<LoggingContext> context)
    : context_(context && !context->is_sentinel() ? std::move(context) : nullptr) {}

LogContextHandle LogContextHandle::capture() {
  return LogContextHandle(current_context());
}

std::optional<LogContextHandle> LogContextHandle::task_current() {
  if (g_task_local_stack.empty()) {
    return std::nullopt;
  }
  return g_task_local_stack.back();
}

LogContextHandle::TaskScopeGuard::TaskScopeGuard(LogContextHandle handle) {
  g_task_local_stack.push_back(std::move(handle));
}

LogContextHandle::TaskScopeGuard::~TaskScopeGuard() noexcept {
  if (active_ && !g_task_local_stack.empty()) {
    g_task_local_stack.pop_back();
    active_ = false;
  }
}

std::shared_ptr<LoggingContext> current_context() {
  // Task-local имеет приоритет над thread-local (аналог context.rs).
  if (!g_task_local_stack.empty()) {
    auto ctx = g_task_local_stack.back().logging_context();
    return ctx ? ctx : sentinel_context();
  }
  return g_thread_local_context ? g_thread_local_context : sentinel_context();
}

std::shared_ptr<LoggingContext> swap_current_context(
    std::shared_ptr<LoggingContext> context) {
  // Запрещаем менять thread-local, пока активен task-local scope (context.rs).
  if (!g_task_local_stack.empty()) {
    get_logger("synapse.logging.context")
        ->error(
            "swap_current_context called during a task-scoped poll; the switch is "
            "invisible to current_context() and will misattribute logs and metrics");
    return sentinel_context();
  }
  std::shared_ptr<LoggingContext> normalized =
      (context && !context->is_sentinel()) ? std::move(context) : nullptr;
  auto previous = std::exchange(g_thread_local_context, std::move(normalized));
  return previous ? previous : sentinel_context();
}

std::shared_ptr<LoggingContext> set_current_context(
    std::shared_ptr<LoggingContext> context) {
  if (!context) {
    throw std::invalid_argument("'context' argument may not be None");
  }
  auto current = current_context();
  if (!are_contexts_identical(current, context)) {
    const auto rusage = get_thread_rusage();
    current->stop(rusage);
    swap_current_context(context);
    context->start(rusage);
  }
  return current;
}

LoggingContextGuard::LoggingContextGuard(std::shared_ptr<LoggingContext> ctx)
    : ctx_(std::move(ctx)), active_(false) {
  if (ctx_) {
    ctx_->enter();
    active_ = true;
  }
}

LoggingContextGuard::LoggingContextGuard(
    std::string name,
    std::string server_name,
    std::shared_ptr<LoggingContext> parent_context,
    std::optional<ContextRequest> request)
    : LoggingContextGuard(std::make_shared<LoggingContext>(
          std::move(name),
          std::move(server_name),
          std::move(parent_context),
          std::move(request))) {}

LoggingContextGuard::~LoggingContextGuard() noexcept {
  try {
    exit();
  } catch (...) {
  }
}

LoggingContextGuard::LoggingContextGuard(LoggingContextGuard&& other) noexcept
    : ctx_(std::move(other.ctx_)), active_(std::exchange(other.active_, false)) {}

LoggingContextGuard& LoggingContextGuard::operator=(
    LoggingContextGuard&& other) noexcept {
  if (this != &other) {
    try {
      exit();
    } catch (...) {
    }
    ctx_ = std::move(other.ctx_);
    active_ = std::exchange(other.active_, false);
  }
  return *this;
}

void LoggingContextGuard::exit() {
  if (active_ && ctx_) {
    active_ = false;
    ctx_->exit();
  }
}

LoggingContextFilter::LoggingContextFilter(std::string default_request)
    : default_request_(std::move(default_request)) {}

bool LoggingContextFilter::filter(LogRecord& record) {
  auto context = current_context();
  if (!context) {
    record.set_extra("request", default_request_);
    if (!record.has_extra("server_name")) {
      record.set_extra("server_name", std::string(NO_LOGCONTEXT_SERVER_NAME));
    }
    return true;
  }

  auto safe_set = [&](const std::string& attr, pcp::Json value) {
    if (!context->is_sentinel() || !record.has_extra(attr)) {
      record.set_extra(attr, std::move(value));
    }
  };

  safe_set("server_name", context->server_name);
  safe_set("request", context->to_string());

  if (!context->request.has_value()) {
    return true;
  }

  const auto& req = *context->request;
  record.set_extra("ip_address", req.ip_address);
  record.set_extra("site_tag", req.site_tag);
  record.set_extra(
      "requester",
      req.requester ? pcp::Json(*req.requester) : pcp::Json(nullptr));
  record.set_extra(
      "authenticated_entity",
      req.authenticated_entity ? pcp::Json(*req.authenticated_entity)
                               : pcp::Json(nullptr));
  record.set_extra("method", req.method);
  record.set_extra("url", req.url);
  record.set_extra("protocol", req.protocol);
  record.set_extra("user_agent", req.user_agent);

  return true;
}

void install_logging_context_filter() {
  static auto filter = std::make_shared<LoggingContextFilter>();
  LogManager::instance().add_global_filter(filter);
}

PreserveLoggingContext::PreserveLoggingContext(
    std::shared_ptr<LoggingContext> new_context,
    bool auto_enter)
    : old_context_(sentinel_context()),
      new_context_(new_context ? std::move(new_context) : sentinel_context()),
      instance_id_(random_string_insecure_fast(5)),
      active_(false) {
  if (auto_enter) {
    enter();
  }
}

PreserveLoggingContext::~PreserveLoggingContext() noexcept {
  try {
    exit();
  } catch (...) {
  }
}

PreserveLoggingContext::PreserveLoggingContext(
    PreserveLoggingContext&& other) noexcept
    : old_context_(std::move(other.old_context_)),
      new_context_(std::move(other.new_context_)),
      instance_id_(std::move(other.instance_id_)),
      active_(std::exchange(other.active_, false)) {}

PreserveLoggingContext& PreserveLoggingContext::operator=(
    PreserveLoggingContext&& other) noexcept {
  if (this != &other) {
    try {
      exit();
    } catch (...) {
    }
    old_context_ = std::move(other.old_context_);
    new_context_ = std::move(other.new_context_);
    instance_id_ = std::move(other.instance_id_);
    active_ = std::exchange(other.active_, false);
  }
  return *this;
}

void PreserveLoggingContext::enter() {
  if (active_) return;
  auto dbg = logcontext_debug_logger();
  if (dbg->is_enabled_for(LogLevel::DEBUG)) {
    dbg->debug("PreserveLoggingContext(" + instance_id_ + ").__enter__ " +
               current_context()->to_string() + " --> " + new_context_->to_string());
  }
  old_context_ = set_current_context(new_context_);
  active_ = true;
}

void PreserveLoggingContext::exit() {
  if (!active_) return;
  active_ = false;
  auto dbg = logcontext_debug_logger();
  if (dbg->is_enabled_for(LogLevel::DEBUG)) {
    dbg->debug("PreserveLoggingContext(" + instance_id_ + ").__exit " +
               current_context()->to_string() + " --> " + old_context_->to_string());
  }
  auto context = set_current_context(old_context_ ? old_context_ : sentinel_context());
  if (!are_contexts_identical(context, new_context_)) {
    if (!context || context->is_sentinel()) {
      logcontext_error("Expected logging context " + new_context_->to_string() +
                       " was lost");
    } else {
      logcontext_error("Expected logging context " + new_context_->to_string() +
                       " but found " + context->to_string());
    }
  }
}

std::shared_ptr<LoggingContext> nested_logging_context(const std::string& suffix) {
  auto curr_context = current_context();
  std::shared_ptr<LoggingContext> parent_context;
  std::string server_name;
  if (curr_context->is_sentinel()) {
    get_logger("synapse.logging.context")
        ->warning(
            "Starting nested logging context from sentinel context: metrics will be lost");
    parent_context = nullptr;
    server_name = std::string(SENTINEL_SERVER_NAME);
  } else {
    parent_context = curr_context;
    server_name = parent_context->server_name;
  }
  const std::string prefix = curr_context->to_string();
  return std::make_shared<LoggingContext>(
      prefix + "-" + suffix, std::move(server_name), std::move(parent_context));
}

}  // namespace pcp::logging
