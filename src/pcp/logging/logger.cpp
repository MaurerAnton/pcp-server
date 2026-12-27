#include "pcp/logging/logger.hpp"

#include <arpa/inet.h>
#include <cctype>
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <cxxabi.h>
#include <execinfo.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <typeinfo>
#include <unistd.h>

namespace pcp::logging {

namespace {

// Текущее время UNIX в секундах с дробной частью.
double current_epoch_seconds() {
  using namespace std::chrono;
  const auto now = system_clock::now().time_since_epoch();
  return duration_cast<duration<double>>(now).count();
}

// Текущий идентификатор потока (совместим с pthread_self / Python threading.get_ident).
std::uint64_t current_thread_ident() noexcept {
  return static_cast<std::uint64_t>(pthread_self());
}

// Возвращает имя текущего потока ОС, если оно задано.
std::string current_thread_name() {
  char buf[32] = {};
#if defined(__linux__)
  if (pthread_getname_np(pthread_self(), buf, sizeof(buf)) == 0 && buf[0] != '\0') {
    return std::string(buf);
  }
#endif
  return "Thread-" + std::to_string(current_thread_ident());
}

// Деманглинг имени C++ типа через __cxa_demangle.
std::string demangle_name(const char* mangled) {
  if (!mangled) {
    return "unknown";
  }
  int status = 0;
  std::unique_ptr<char, decltype(&std::free)> demangled(
      abi::__cxa_demangle(mangled, nullptr, nullptr, &status), &std::free);
  if (status == 0 && demangled) {
    return std::string(demangled.get());
  }
  return std::string(mangled);
}

// Безопасное преобразование времени в struct tm (локальное или UTC).
std::tm to_calendar_time(std::time_t secs, bool use_utc) {
  std::tm tm_val{};
  if (use_utc) {
    gmtime_r(&secs, &tm_val);
  } else {
    localtime_r(&secs, &tm_val);
  }
  return tm_val;
}

// Форматирование printf-подобной строки из va_list.
std::string vformat_string(const char* fmt, va_list args) {
  if (!fmt) {
    return {};
  }
  va_list copy;
  va_copy(copy, args);
  const int needed = std::vsnprintf(nullptr, 0, fmt, copy);
  va_end(copy);
  if (needed <= 0) {
    return {};
  }
  std::string out(static_cast<std::size_t>(needed), '\0');
  std::vsnprintf(out.data(), out.size() + 1, fmt, args);
  return out;
}

// Защита от рекурсивного логирования изнутри обработчиков (аналог threadlocal.active в Synapse).
thread_local bool g_in_logging_dispatch = false;

// Компактная сериализация JSON без лишних пробелов и без принудительного ASCII-экранирования.
std::string dump_compact_json(const pcp::Json& value) {
  return value.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
}

// Проверяет, является ли строка IPv4 или IPv6 литералом.
bool is_ip_literal(const std::string& host, int& out_family) {
  struct in_addr v4{};
  if (inet_pton(AF_INET, host.c_str(), &v4) == 1) {
    out_family = AF_INET;
    return true;
  }
  struct in6_addr v6{};
  if (inet_pton(AF_INET6, host.c_str(), &v6) == 1) {
    out_family = AF_INET6;
    return true;
  }
  return false;
}

// Форматирует JSON-значение в строку для подстановки в текстовый шаблон лога.
std::string json_value_to_string(const pcp::Json& val) {
  if (val.is_null()) {
    return "None";
  }
  if (val.is_string()) {
    return val.get<std::string>();
  }
  if (val.is_boolean()) {
    return val.get<bool>() ? "True" : "False";
  }
  return dump_compact_json(val);
}

}  // namespace

std::string_view level_name(LogLevel level) noexcept {
  switch (level) {
    case LogLevel::NOTSET:
      return "NOTSET";
    case LogLevel::TRACE:
      return "TRACE";
    case LogLevel::DEBUG:
      return "DEBUG";
    case LogLevel::INFO:
      return "INFO";
    case LogLevel::WARNING:
      return "WARNING";
    case LogLevel::ERROR:
      return "ERROR";
    case LogLevel::CRITICAL:
      return "CRITICAL";
  }
  return "UNKNOWN";
}

std::optional<LogLevel> try_parse_level(std::string_view name) noexcept {
  std::string upper;
  upper.reserve(name.size());
  for (unsigned char c : name) {
    if (!std::isspace(c)) {
      upper.push_back(static_cast<char>(std::toupper(c)));
    }
  }
  if (upper == "NOTSET") return LogLevel::NOTSET;
  if (upper == "TRACE") return LogLevel::TRACE;
  if (upper == "DEBUG") return LogLevel::DEBUG;
  if (upper == "INFO") return LogLevel::INFO;
  if (upper == "WARNING" || upper == "WARN") return LogLevel::WARNING;
  if (upper == "ERROR") return LogLevel::ERROR;
  if (upper == "CRITICAL" || upper == "FATAL") return LogLevel::CRITICAL;

  // Поддержка числовых уровней из dictConfig (например, 30 для WARNING).
  if (!upper.empty()) {
    char* end = nullptr;
    long num = std::strtol(upper.c_str(), &end, 10);
    if (end && *end == '\0') {
      if (num <= 0) return LogLevel::NOTSET;
      if (num <= 5) return LogLevel::TRACE;
      if (num <= 10) return LogLevel::DEBUG;
      if (num <= 20) return LogLevel::INFO;
      if (num <= 30) return LogLevel::WARNING;
      if (num <= 40) return LogLevel::ERROR;
      return LogLevel::CRITICAL;
    }
  }
  return std::nullopt;
}

LogLevel parse_level(std::string_view name) {
  if (auto parsed = try_parse_level(name)) {
    return *parsed;
  }
  throw std::invalid_argument("Unknown log level: " + std::string(name));
}

std::string capture_stack_trace(int skip_frames) {
  constexpr int kMaxFrames = 64;
  void* frames[kMaxFrames];
  const int count = backtrace(frames, kMaxFrames);
  if (count <= 0) {
    return {};
  }
  std::unique_ptr<char*, decltype(&std::free)> symbols(
      backtrace_symbols(frames, count), &std::free);
  if (!symbols) {
    return {};
  }

  std::ostringstream oss;
  const int start = std::max(0, skip_frames);
  for (int i = start; i < count; ++i) {
    const char* sym = symbols.get()[i];
    if (!sym) {
      continue;
    }
    std::string line(sym);
    // Пытаемся деманглить символ внутри формата "module(mangled+0xoffset) [addr]".
    const auto lparen = line.find('(');
    const auto plus = (lparen != std::string::npos) ? line.find('+', lparen) : std::string::npos;
    if (lparen != std::string::npos && plus != std::string::npos && plus > lparen + 1) {
      std::string mangled = line.substr(lparen + 1, plus - lparen - 1);
      std::string pretty = demangle_name(mangled.c_str());
      line.replace(lparen + 1, plus - lparen - 1, pretty);
    }
    oss << "  " << line << "\n";
  }
  return oss.str();
}

ExceptionInfo ExceptionInfo::from_exception(const std::exception& ex,
                                            bool include_capture_stack) {
  ExceptionInfo info;
  info.exc_type = demangle_name(typeid(ex).name());
  info.exc_value = ex.what() ? ex.what() : "";
  if (include_capture_stack) {
    info.capture_stack = capture_stack_trace(2);
  }
  return info;
}

ExceptionInfo ExceptionInfo::from_current_exception(bool include_capture_stack) {
  auto ptr = std::current_exception();
  if (!ptr) {
    return {};
  }
  try {
    std::rethrow_exception(ptr);
  } catch (const std::exception& ex) {
    return from_exception(ex, include_capture_stack);
  } catch (...) {
    ExceptionInfo info;
    info.exc_type = "unknown_exception";
    info.exc_value = "Non-std::exception thrown";
    if (include_capture_stack) {
      info.capture_stack = capture_stack_trace(2);
    }
    return info;
  }
}

bool LogRecord::has_extra(std::string_view key) const {
  return extra.is_object() && extra.contains(std::string(key));
}

void LogRecord::set_extra(const std::string& key, pcp::Json value) {
  if (!extra.is_object()) {
    extra = pcp::Json::object();
  }
  extra[key] = std::move(value);
}

std::string LogRecord::get_extra_string(std::string_view key,
                                        std::string_view default_val) const {
  if (!extra.is_object()) {
    return std::string(default_val);
  }
  const auto it = extra.find(std::string(key));
  if (it == extra.end()) {
    return std::string(default_val);
  }
  return json_value_to_string(*it);
}

NameLogFilter::NameLogFilter(std::string name) : name_(std::move(name)) {}

bool NameLogFilter::filter(LogRecord& record) {
  if (name_.empty()) {
    return true;
  }
  if (record.name == name_) {
    return true;
  }
  if (record.name.size() > name_.size() &&
      record.name.compare(0, name_.size(), name_) == 0 &&
      record.name[name_.size()] == '.') {
    return true;
  }
  return false;
}

LogFormatter::LogFormatter(std::string fmt, std::string datefmt, bool use_utc)
    : fmt_(std::move(fmt)), datefmt_(std::move(datefmt)), use_utc_(use_utc) {}

std::string LogFormatter::format_time(const LogRecord& record) const {
  const auto whole_secs = static_cast<std::time_t>(std::floor(record.created));
  const std::tm tm_val = to_calendar_time(whole_secs, use_utc_);
  char buf[128] = {};
  if (!datefmt_.empty()) {
    std::strftime(buf, sizeof(buf), datefmt_.c_str(), &tm_val);
    return std::string(buf);
  }
  std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tm_val);
  const int ms = std::clamp(static_cast<int>(std::floor(record.msecs)), 0, 999);
  char full[144] = {};
  std::snprintf(full, sizeof(full), "%s,%03d", buf, ms);
  return std::string(full);
}

std::string LogFormatter::format_exception(const ExceptionInfo& ei) const {
  std::ostringstream oss;
  // Сначала печатаем стек выше точки перехвата (как в synapse/logging/formatter.py).
  if (!ei.capture_stack.empty()) {
    oss << "Capture point (most recent call last):\n";
    oss << ei.capture_stack;
  }
  if (!ei.traceback.empty()) {
    oss << "Traceback (most recent call last):\n";
    oss << ei.traceback;
  }
  if (!ei.exc_type.empty()) {
    oss << ei.exc_type;
    if (!ei.exc_value.empty()) {
      oss << ": " << ei.exc_value;
    }
  } else if (!ei.exc_value.empty()) {
    oss << ei.exc_value;
  }
  std::string s = oss.str();
  if (!s.empty() && s.back() == '\n') {
    s.pop_back();
  }
  return s;
}

std::string LogFormatter::format(LogRecord& record) {
  std::string out;
  out.reserve(fmt_.size() + record.message.size() + 64);

  std::optional<std::string> cached_asctime;
  auto resolve_field = [&](const std::string& key) -> std::string {
    if (key == "asctime") {
      if (!cached_asctime) {
        cached_asctime = format_time(record);
      }
      return *cached_asctime;
    }
    if (key == "name") return record.name;
    if (key == "levelname") return record.levelname;
    if (key == "levelno") return std::to_string(static_cast<int>(record.level));
    if (key == "message" || key == "msg") return record.message;
    if (key == "lineno") return std::to_string(record.lineno);
    if (key == "filename") return record.filename;
    if (key == "pathname") return record.pathname;
    if (key == "funcName") return record.func_name;
    if (key == "thread") return std::to_string(record.thread_id);
    if (key == "threadName") return record.thread_name;
    if (key == "process") return std::to_string(record.process_id);
    if (key == "created") {
      char num[64];
      std::snprintf(num, sizeof(num), "%.6f", record.created);
      return std::string(num);
    }
    if (key == "msecs") {
      char num[64];
      std::snprintf(num, sizeof(num), "%.3f", record.msecs);
      return std::string(num);
    }
    if (key == "relativeCreated") {
      char num[64];
      std::snprintf(num, sizeof(num), "%.3f", record.relative_created);
      return std::string(num);
    }
    return record.get_extra_string(key, "");
  };

  for (std::size_t i = 0; i < fmt_.size(); ++i) {
    if (fmt_[i] == '%' && i + 1 < fmt_.size()) {
      if (fmt_[i + 1] == '%') {
        out.push_back('%');
        ++i;
        continue;
      }
      if (fmt_[i + 1] == '(') {
        const auto close_paren = fmt_.find(')', i + 2);
        if (close_paren != std::string::npos) {
          const std::string key = fmt_.substr(i + 2, close_paren - (i + 2));
          // Пропускаем флаги ширины/точности и спецификатор типа (s, d, f, i, r и т.п.).
          std::size_t spec_idx = close_paren + 1;
          bool left_align = false;
          bool zero_pad = false;
          int min_width = 0;
          while (spec_idx < fmt_.size() &&
                 (fmt_[spec_idx] == '-' || fmt_[spec_idx] == '+' ||
                  fmt_[spec_idx] == ' ' || fmt_[spec_idx] == '0' ||
                  fmt_[spec_idx] == '#')) {
            if (fmt_[spec_idx] == '-') left_align = true;
            if (fmt_[spec_idx] == '0') zero_pad = true;
            ++spec_idx;
          }
          while (spec_idx < fmt_.size() &&
                 std::isdigit(static_cast<unsigned char>(fmt_[spec_idx]))) {
            min_width = min_width * 10 + (fmt_[spec_idx] - '0');
            ++spec_idx;
          }
          if (spec_idx < fmt_.size() && fmt_[spec_idx] == '.') {
            ++spec_idx;
            while (spec_idx < fmt_.size() &&
                   std::isdigit(static_cast<unsigned char>(fmt_[spec_idx]))) {
              ++spec_idx;
            }
          }
          if (spec_idx < fmt_.size()) {
            std::string val = resolve_field(key);
            if (min_width > 0 && static_cast<int>(val.size()) < min_width) {
              const std::size_t pad = static_cast<std::size_t>(min_width) - val.size();
              if (left_align) {
                val.append(pad, ' ');
              } else {
                val.insert(0, pad, zero_pad ? '0' : ' ');
              }
            }
            out += val;
            i = spec_idx;
            continue;
          }
        }
      }
    }
    out.push_back(fmt_[i]);
  }

  if (record.exc_info && record.exc_text.empty()) {
    record.exc_text = format_exception(*record.exc_info);
  }
  if (!record.exc_text.empty()) {
    if (!out.empty() && out.back() != '\n') {
      out.push_back('\n');
    }
    out += record.exc_text;
  }
  if (!record.stack_info.empty()) {
    if (!out.empty() && out.back() != '\n') {
      out.push_back('\n');
    }
    out += record.stack_info;
    if (!out.empty() && out.back() == '\n') {
      out.pop_back();
    }
  }
  return out;
}

const std::unordered_set<std::string_view>& ignored_log_record_attributes() {
  static const std::unordered_set<std::string_view> kIgnored = {
      "args",      "asctime",         "created",    "exc_info",  "exc_text",
      "filename",  "funcName",        "levelname",  "levelno",   "lineno",
      "message",   "module",          "msecs",      "msg",       "name",
      "pathname",  "process",         "processName",
      "relativeCreated", "stack_info", "taskName",  "thread",    "threadName",
  };
  return kIgnored;
}

std::string JsonFormatter::format(LogRecord& record) {
  pcp::Json event = {
      {"log", record.get_message()},
      {"namespace", record.name},
      {"level", record.levelname},
  };
  return format_event(record, event);
}

std::string JsonFormatter::format_event(const LogRecord& record,
                                        pcp::Json& event) const {
  const auto& ignored = ignored_log_record_attributes();
  if (record.extra.is_object()) {
    for (auto it = record.extra.begin(); it != record.extra.end(); ++it) {
      if (!ignored.contains(std::string_view(it.key()))) {
        event[it.key()] = it.value();
      }
    }
  }
  if (record.exc_info && !record.exc_info->exc_type.empty()) {
    event["exc_type"] = record.exc_info->exc_type;
    event["exc_value"] = record.exc_info->exc_value;
  }
  return dump_compact_json(event);
}

std::string TerseJsonFormatter::format(LogRecord& record) {
  const double rounded_time = std::round(record.created * 100.0) / 100.0;
  pcp::Json event = {
      {"log", record.get_message()},
      {"namespace", record.name},
      {"level", record.levelname},
      {"time", rounded_time},
  };
  return format_event(record, event);
}

std::string GcpJsonFormatter::format(LogRecord& record) {
  std::string msg = record.get_message();
  if (record.exc_info && record.exc_text.empty()) {
    record.exc_text = format_exception(*record.exc_info);
  }
  if (!record.exc_text.empty()) {
    msg += "\n";
    msg += record.exc_text;
  }

  const auto whole_secs = static_cast<std::time_t>(std::floor(record.created));
  const std::tm tm_utc = to_calendar_time(whole_secs, true);
  char date_buf[64] = {};
  std::strftime(date_buf, sizeof(date_buf), "%Y-%m-%dT%H:%M:%S", &tm_utc);
  const int ms = std::clamp(static_cast<int>(std::floor(record.msecs)), 0, 999);
  char ts_buf[80] = {};
  std::snprintf(ts_buf, sizeof(ts_buf), "%s.%03dZ", date_buf, ms);

  pcp::Json event = {
      {"severity", record.levelname},
      {"message", msg},
      {"logger", record.name},
      {"time", std::string(ts_buf)},
  };
  return dump_compact_json(event);
}

LogHandler::LogHandler(LogLevel level)
    : level_(level), formatter_(std::make_shared<LogFormatter>()) {}

void LogHandler::set_level(LogLevel level) {
  level_.store(level, std::memory_order_release);
}

LogLevel LogHandler::level() const {
  return level_.load(std::memory_order_acquire);
}

void LogHandler::set_formatter(std::shared_ptr<LogFormatter> formatter) {
  std::lock_guard<std::mutex> lock(mutex_);
  formatter_ = std::move(formatter);
}

std::shared_ptr<LogFormatter> LogHandler::formatter() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return formatter_;
}

void LogHandler::add_filter(std::shared_ptr<LogFilter> filter) {
  if (!filter) return;
  std::lock_guard<std::mutex> lock(mutex_);
  filters_.push_back(std::move(filter));
}

void LogHandler::remove_filter(const std::shared_ptr<LogFilter>& filter) {
  std::lock_guard<std::mutex> lock(mutex_);
  filters_.erase(std::remove(filters_.begin(), filters_.end(), filter), filters_.end());
}

bool LogHandler::apply_filters(LogRecord& record) const {
  std::vector<std::shared_ptr<LogFilter>> snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    snapshot = filters_;
  }
  for (const auto& f : snapshot) {
    if (f && !f->filter(record)) {
      return false;
    }
  }
  return true;
}

std::string LogHandler::format_record(LogRecord& record) const {
  std::shared_ptr<LogFormatter> fmt;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    fmt = formatter_;
  }
  if (!fmt) {
    LogFormatter fallback;
    return fallback.format(record);
  }
  return fmt->format(record);
}

bool LogHandler::handle(LogRecord& record) {
  if (static_cast<int>(record.level) < static_cast<int>(level())) {
    return false;
  }
  if (!apply_filters(record)) {
    return false;
  }
  emit(record);
  return true;
}

StreamHandler::StreamHandler(std::ostream* stream, LogLevel level)
    : LogHandler(level), stream_(stream ? stream : &std::cerr) {}

void StreamHandler::set_stream(std::ostream* stream) {
  std::lock_guard<std::mutex> lock(mutex_);
  stream_ = stream ? stream : &std::cerr;
}

void StreamHandler::emit(const LogRecord& record) {
  LogRecord mutable_rec = record;
  const std::string line = format_record(mutable_rec);
  std::lock_guard<std::mutex> lock(mutex_);
  if (stream_) {
    (*stream_) << line << '\n';
    stream_->flush();
  }
}

void StreamHandler::flush() {
  std::lock_guard<std::mutex> lock(mutex_);
  if (stream_) {
    stream_->flush();
  }
}

FileHandler::FileHandler(std::filesystem::path filename,
                         bool append,
                         bool delay,
                         LogLevel level)
    : LogHandler(level),
      filename_(std::move(filename)),
      append_(append),
      delay_(delay) {
  if (!delay_) {
    std::lock_guard<std::mutex> lock(mutex_);
    open_stream_locked(!append_);
  }
}

FileHandler::~FileHandler() {
  try {
    close();
  } catch (...) {
  }
}

void FileHandler::open_stream_locked(bool truncate) {
  if (stream_.is_open()) {
    stream_.close();
  }
  if (filename_.has_parent_path()) {
    std::error_code ec;
    std::filesystem::create_directories(filename_.parent_path(), ec);
  }
  const std::ios::openmode mode =
      std::ios::out | (truncate ? std::ios::trunc : std::ios::app);
  stream_.open(filename_, mode);
}

void FileHandler::close_stream_locked() {
  if (stream_.is_open()) {
    stream_.flush();
    stream_.close();
  }
}

void FileHandler::write_line_locked(const std::string& line) {
  if (!stream_.is_open()) {
    open_stream_locked(!append_);
  }
  if (stream_.is_open()) {
    stream_.write(line.data(), static_cast<std::streamsize>(line.size()));
    stream_.put('\n');
    stream_.flush();
  }
}

void FileHandler::emit(const LogRecord& record) {
  LogRecord mutable_rec = record;
  const std::string line = format_record(mutable_rec);
  std::lock_guard<std::mutex> lock(mutex_);
  write_line_locked(line);
}

void FileHandler::flush() {
  std::lock_guard<std::mutex> lock(mutex_);
  if (stream_.is_open()) {
    stream_.flush();
  }
}

void FileHandler::close() {
  std::lock_guard<std::mutex> lock(mutex_);
  close_stream_locked();
}

void FileHandler::reopen() {
  std::lock_guard<std::mutex> lock(mutex_);
  open_stream_locked(false);
}

RotatingFileHandler::RotatingFileHandler(std::filesystem::path filename,
                                         std::size_t max_bytes,
                                         std::size_t backup_count,
                                         bool delay,
                                         LogLevel level)
    : FileHandler(std::move(filename), true, delay, level),
      max_bytes_(max_bytes),
      backup_count_(backup_count) {}

bool RotatingFileHandler::should_rollover_locked(const std::string& formatted) const {
  if (max_bytes_ == 0) {
    return false;
  }
  std::error_code ec;
  const auto current_size = std::filesystem::exists(filename_, ec)
                                ? std::filesystem::file_size(filename_, ec)
                                : 0;
  if (ec) {
    return false;
  }
  return current_size + formatted.size() + 1 >= max_bytes_;
}

void RotatingFileHandler::do_rollover_locked() {
  close_stream_locked();
  std::error_code ec;
  if (backup_count_ > 0) {
    for (std::size_t i = backup_count_ - 1; i >= 1; --i) {
      auto src = std::filesystem::path(filename_.string() + "." + std::to_string(i));
      auto dst = std::filesystem::path(filename_.string() + "." + std::to_string(i + 1));
      if (std::filesystem::exists(src, ec)) {
        std::filesystem::remove(dst, ec);
        std::filesystem::rename(src, dst, ec);
      }
      if (i == 1) break;
    }
    auto first_backup = std::filesystem::path(filename_.string() + ".1");
    if (std::filesystem::exists(filename_, ec)) {
      std::filesystem::remove(first_backup, ec);
      std::filesystem::rename(filename_, first_backup, ec);
    }
  }
  if (!delay_) {
    open_stream_locked(true);
  }
}

void RotatingFileHandler::do_rollover() {
  std::lock_guard<std::mutex> lock(mutex_);
  do_rollover_locked();
}

void RotatingFileHandler::emit(const LogRecord& record) {
  LogRecord mutable_rec = record;
  const std::string line = format_record(mutable_rec);
  std::lock_guard<std::mutex> lock(mutex_);
  if (should_rollover_locked(line)) {
    do_rollover_locked();
  }
  write_line_locked(line);
}

TimedRotatingFileHandler::TimedRotatingFileHandler(std::filesystem::path filename,
                                                   std::string when,
                                                   int interval,
                                                   std::size_t backup_count,
                                                   bool utc,
                                                   bool delay,
                                                   LogLevel level)
    : FileHandler(std::move(filename), true, delay, level),
      when_(std::move(when)),
      interval_(std::max(1, interval)),
      backup_count_(backup_count),
      utc_(utc) {
  for (char& c : when_) {
    c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  }

  if (when_ == "S") {
    interval_seconds_ = 1;
    suffix_format_ = "%Y-%m-%d_%H-%M-%S";
    suffix_regex_ = std::regex(R"(^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}$)");
  } else if (when_ == "M") {
    interval_seconds_ = 60;
    suffix_format_ = "%Y-%m-%d_%H-%M";
    suffix_regex_ = std::regex(R"(^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}$)");
  } else if (when_ == "H") {
    interval_seconds_ = 3600;
    suffix_format_ = "%Y-%m-%d_%H";
    suffix_regex_ = std::regex(R"(^\d{4}-\d{2}-\d{2}_\d{2}$)");
  } else if (when_ == "D" || when_ == "MIDNIGHT") {
    interval_seconds_ = 86400;
    suffix_format_ = "%Y-%m-%d";
    suffix_regex_ = std::regex(R"(^\d{4}-\d{2}-\d{2}$)");
  } else if (when_.size() == 2 && when_[0] == 'W' && when_[1] >= '0' && when_[1] <= '6') {
    interval_seconds_ = 86400 * 7;
    day_of_week_ = when_[1] - '0';
    suffix_format_ = "%Y-%m-%d";
    suffix_regex_ = std::regex(R"(^\d{4}-\d{2}-\d{2}$)");
  } else {
    throw std::invalid_argument("Invalid rollover interval specified: " + when_);
  }
  interval_seconds_ *= static_cast<std::int64_t>(interval_);

  std::int64_t base_time = static_cast<std::int64_t>(std::floor(current_epoch_seconds()));
  std::error_code ec;
  if (std::filesystem::exists(filename_, ec)) {
    const auto ftime = std::filesystem::last_write_time(filename_, ec);
    if (!ec) {
      const auto sys_now = std::chrono::system_clock::now();
      const auto file_now = std::filesystem::file_time_type::clock::now();
      const auto sys_time =
          sys_now +
          std::chrono::duration_cast<std::chrono::system_clock::duration>(
              ftime - file_now);
      base_time = std::chrono::duration_cast<std::chrono::seconds>(
                      sys_time.time_since_epoch())
                      .count();
    }
  }
  rollover_at_ = compute_rollover(base_time);
}

std::int64_t TimedRotatingFileHandler::compute_rollover(
    std::int64_t current_time) const {
  if (when_ == "MIDNIGHT" || day_of_week_ >= 0) {
    const std::tm tm_val = to_calendar_time(static_cast<std::time_t>(current_time), utc_);
    const std::int64_t seconds_since_midnight =
        static_cast<std::int64_t>(tm_val.tm_hour) * 3600 +
        static_cast<std::int64_t>(tm_val.tm_min) * 60 +
        static_cast<std::int64_t>(tm_val.tm_sec);
    std::int64_t next_midnight = current_time + (86400 - seconds_since_midnight);
    if (day_of_week_ >= 0) {
      // В Python W0=понедельник..W6=воскресенье; в struct tm tm_wday: 0=вс, 1=пн..6=сб.
      const int py_wday = (tm_val.tm_wday + 6) % 7;
      int days_to_wait = day_of_week_ - py_wday;
      if (days_to_wait < 0) {
        days_to_wait += 7;
      }
      if (days_to_wait == 0) {
        days_to_wait = 7;
      }
      next_midnight += static_cast<std::int64_t>(days_to_wait - 1) * 86400;
    }
    return next_midnight;
  }
  return current_time + interval_seconds_;
}

std::string TimedRotatingFileHandler::format_rollover_suffix(
    std::int64_t timestamp) const {
  const std::tm tm_val = to_calendar_time(static_cast<std::time_t>(timestamp), utc_);
  char buf[64] = {};
  std::strftime(buf, sizeof(buf), suffix_format_.c_str(), &tm_val);
  return std::string(buf);
}

void TimedRotatingFileHandler::delete_old_backups_locked() const {
  if (backup_count_ == 0) {
    return;
  }
  std::error_code ec;
  const auto dir = filename_.has_parent_path() ? filename_.parent_path()
                                               : std::filesystem::path(".");
  const std::string prefix = filename_.filename().string() + ".";
  std::vector<std::filesystem::path> matches;

  for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
    const std::string fname = entry.path().filename().string();
    if (fname.size() > prefix.size() &&
        fname.compare(0, prefix.size(), prefix) == 0) {
      const std::string suffix = fname.substr(prefix.size());
      if (std::regex_match(suffix, suffix_regex_)) {
        matches.push_back(entry.path());
      }
    }
  }
  std::sort(matches.begin(), matches.end());
  if (matches.size() > backup_count_) {
    const std::size_t to_remove = matches.size() - backup_count_;
    for (std::size_t i = 0; i < to_remove; ++i) {
      std::filesystem::remove(matches[i], ec);
    }
  }
}

void TimedRotatingFileHandler::do_rollover_locked(std::int64_t current_time) {
  close_stream_locked();
  const std::int64_t dst_ts = rollover_at_ - interval_seconds_;
  const auto backup_path = std::filesystem::path(
      filename_.string() + "." + format_rollover_suffix(dst_ts));

  std::error_code ec;
  if (std::filesystem::exists(filename_, ec)) {
    std::filesystem::remove(backup_path, ec);
    std::filesystem::rename(filename_, backup_path, ec);
  }
  delete_old_backups_locked();

  if (!delay_) {
    open_stream_locked(true);
  }
  std::int64_t new_rollover = compute_rollover(current_time);
  while (new_rollover <= current_time) {
    new_rollover += interval_seconds_;
  }
  rollover_at_ = new_rollover;
}

void TimedRotatingFileHandler::do_rollover() {
  std::lock_guard<std::mutex> lock(mutex_);
  do_rollover_locked(static_cast<std::int64_t>(std::floor(current_epoch_seconds())));
}

void TimedRotatingFileHandler::emit(const LogRecord& record) {
  LogRecord mutable_rec = record;
  const std::string line = format_record(mutable_rec);
  const auto now = static_cast<std::int64_t>(std::floor(record.created));
  std::lock_guard<std::mutex> lock(mutex_);
  if (now >= rollover_at_) {
    do_rollover_locked(now);
  }
  write_line_locked(line);
}

MemoryHandler::MemoryHandler(std::size_t capacity,
                             LogLevel flush_level,
                             std::shared_ptr<LogHandler> target,
                             bool flush_on_close,
                             LogLevel level)
    : LogHandler(level),
      capacity_(capacity),
      flush_level_(flush_level),
      target_(std::move(target)),
      flush_on_close_(flush_on_close) {
  buffer_.reserve(capacity_);
}

MemoryHandler::~MemoryHandler() {
  try {
    close();
  } catch (...) {
  }
}

void MemoryHandler::set_target(std::shared_ptr<LogHandler> target) {
  std::lock_guard<std::mutex> lock(mutex_);
  target_ = std::move(target);
}

std::shared_ptr<LogHandler> MemoryHandler::target() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return target_;
}

bool MemoryHandler::should_flush(const LogRecord& record) const {
  return buffer_.size() >= capacity_ ||
         static_cast<int>(record.level) >= static_cast<int>(flush_level_);
}

std::pair<std::shared_ptr<LogHandler>, std::vector<LogRecord>>
MemoryHandler::take_flush_batch_locked() {
  if (!target_ || buffer_.empty()) {
    return {nullptr, {}};
  }
  std::vector<LogRecord> to_flush;
  to_flush.swap(buffer_);
  return {target_, std::move(to_flush)};
}

void MemoryHandler::deliver_batch(const std::shared_ptr<LogHandler>& target,
                                  std::vector<LogRecord>& batch) {
  if (!target) return;
  for (auto& rec : batch) {
    target->handle(rec);
  }
}

void MemoryHandler::emit(const LogRecord& record) {
  std::shared_ptr<LogHandler> target;
  std::vector<LogRecord> batch;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    buffer_.push_back(record);
    if (should_flush(record)) {
      std::tie(target, batch) = take_flush_batch_locked();
    }
  }
  deliver_batch(target, batch);
}

void MemoryHandler::flush() {
  std::shared_ptr<LogHandler> target;
  std::vector<LogRecord> batch;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    std::tie(target, batch) = take_flush_batch_locked();
  }
  deliver_batch(target, batch);
}

void MemoryHandler::close() {
  std::shared_ptr<LogHandler> target;
  std::vector<LogRecord> batch;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (flush_on_close_) {
      std::tie(target, batch) = take_flush_batch_locked();
    }
    buffer_.clear();
    target_.reset();
  }
  deliver_batch(target, batch);
}

std::size_t MemoryHandler::buffered_count() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return buffer_.size();
}

PeriodicallyFlushingMemoryHandler::PeriodicallyFlushingMemoryHandler(
    std::size_t capacity,
    LogLevel flush_level,
    std::shared_ptr<LogHandler> target,
    bool flush_on_close,
    double period_sec,
    bool reactor_started,
    LogLevel level)
    : MemoryHandler(capacity, flush_level, std::move(target), flush_on_close, level),
      flush_period_sec_(period_sec > 0.0 ? period_sec : 5.0),
      active_(true),
      reactor_started_(reactor_started),
      flushing_thread_(&PeriodicallyFlushingMemoryHandler::flush_periodically_loop,
                       this) {}

PeriodicallyFlushingMemoryHandler::~PeriodicallyFlushingMemoryHandler() {
  try {
    close();
  } catch (...) {
  }
}

bool PeriodicallyFlushingMemoryHandler::should_flush(const LogRecord& record) const {
  // До запуска реактора сбрасываем все записи немедленно (synapse/logging/handlers.py).
  if (reactor_started_.load(std::memory_order_acquire)) {
    return MemoryHandler::should_flush(record);
  }
  return true;
}

void PeriodicallyFlushingMemoryHandler::notify_reactor_started(bool started) noexcept {
  reactor_started_.store(started, std::memory_order_release);
}

void PeriodicallyFlushingMemoryHandler::flush_periodically_loop() {
  const auto period = std::chrono::duration<double>(flush_period_sec_);
  while (active_.load(std::memory_order_acquire)) {
    flush();
    std::unique_lock<std::mutex> lock(timer_mutex_);
    timer_cv_.wait_for(lock, period, [this]() {
      return !active_.load(std::memory_order_acquire);
    });
  }
}

void PeriodicallyFlushingMemoryHandler::close() {
  const bool was_active = active_.exchange(false, std::memory_order_acq_rel);
  if (was_active) {
    {
      std::lock_guard<std::mutex> lock(timer_mutex_);
    }
    timer_cv_.notify_all();
    if (flushing_thread_.joinable() &&
        flushing_thread_.get_id() != std::this_thread::get_id()) {
      flushing_thread_.join();
    }
  }
  MemoryHandler::close();
}

LogProducer::LogProducer(std::deque<LogRecord>& buffer,
                         std::mutex& buffer_mutex,
                         FormatCallback format_fn,
                         WriteCallback write_fn,
                         std::function<bool()> is_connected_fn)
    : buffer_(buffer),
      buffer_mutex_(buffer_mutex),
      format_fn_(std::move(format_fn)),
      write_fn_(std::move(write_fn)),
      is_connected_fn_(std::move(is_connected_fn)) {}

void LogProducer::pause_producing() noexcept {
  paused_.store(true, std::memory_order_release);
}

void LogProducer::stop_producing() {
  paused_.store(true, std::memory_order_release);
  std::lock_guard<std::mutex> lock(buffer_mutex_);
  buffer_.clear();
}

void LogProducer::resume_producing() {
  paused_.store(false, std::memory_order_release);

  while (!paused_.load(std::memory_order_acquire) && is_connected_fn_ &&
         is_connected_fn_()) {
    LogRecord record;
    {
      std::lock_guard<std::mutex> lock(buffer_mutex_);
      if (buffer_.empty()) {
        break;
      }
      record = std::move(buffer_.front());
      buffer_.pop_front();
    }

    try {
      std::string payload = format_fn_(record);
      payload.push_back('\n');
      if (!write_fn_(payload.data(), payload.size())) {
        // Возвращаем не отправленную запись в начало очереди при обрыве транспорта.
        std::lock_guard<std::mutex> lock(buffer_mutex_);
        buffer_.push_front(std::move(record));
        break;
      }
    } catch (const std::exception& ex) {
      std::cerr << "LogProducer write error: " << ex.what() << "\n";
      break;
    } catch (...) {
      std::cerr << "LogProducer write error: unknown exception\n";
      break;
    }
  }
}

RemoteHandler::RemoteHandler(std::string host,
                             std::uint16_t port,
                             std::size_t maximum_buffer,
                             LogLevel level,
                             bool auto_connect)
    : LogHandler(level),
      host_(std::move(host)),
      port_(port),
      maximum_buffer_(maximum_buffer),
      auto_connect_(auto_connect) {
  producer_ = std::make_unique<LogProducer>(
      buffer_,
      buffer_mutex_,
      [this](LogRecord& rec) { return format_record(rec); },
      [this](const char* data, std::size_t len) { return send_all(data, len); },
      [this]() { return connected_.load(std::memory_order_acquire); });

  if (auto_connect_) {
    worker_thread_ = std::thread(&RemoteHandler::worker_loop, this);
  }
}

RemoteHandler::~RemoteHandler() {
  try {
    close();
  } catch (...) {
  }
}

std::size_t RemoteHandler::buffer_size() const {
  std::lock_guard<std::mutex> lock(buffer_mutex_);
  return buffer_.size();
}

void RemoteHandler::handle_pressure_locked() {
  // Точная реализация политики сброса нагрузки из synapse/logging/_remote.py:
  // 1) Сбрасываем DEBUG-записи
  // 2) Сбрасываем INFO-записи
  // 3) Вырезаем средние 50% буфера
  if (buffer_.size() <= maximum_buffer_) {
    return;
  }

  {
    std::deque<LogRecord> filtered;
    for (auto& rec : buffer_) {
      if (static_cast<int>(rec.level) > static_cast<int>(LogLevel::DEBUG)) {
        filtered.push_back(std::move(rec));
      }
    }
    buffer_.swap(filtered);
  }

  if (buffer_.size() <= maximum_buffer_) {
    return;
  }

  {
    std::deque<LogRecord> filtered;
    for (auto& rec : buffer_) {
      if (static_cast<int>(rec.level) > static_cast<int>(LogLevel::INFO)) {
        filtered.push_back(std::move(rec));
      }
    }
    buffer_.swap(filtered);
  }

  if (buffer_.size() <= maximum_buffer_) {
    return;
  }

  const std::size_t buffer_split = maximum_buffer_ / 2;
  std::deque<LogRecord> old_buffer;
  old_buffer.swap(buffer_);

  for (std::size_t i = 0; i < buffer_split && !old_buffer.empty(); ++i) {
    buffer_.push_back(std::move(old_buffer.front()));
    old_buffer.pop_front();
  }

  std::vector<LogRecord> end_buffer;
  end_buffer.reserve(buffer_split);
  for (std::size_t i = 0; i < buffer_split && !old_buffer.empty(); ++i) {
    end_buffer.push_back(std::move(old_buffer.back()));
    old_buffer.pop_back();
  }

  for (auto it = end_buffer.rbegin(); it != end_buffer.rend(); ++it) {
    buffer_.push_back(std::move(*it));
  }
}

void RemoteHandler::emit(const LogRecord& record) {
  {
    std::lock_guard<std::mutex> lock(buffer_mutex_);
    buffer_.push_back(record);
    try {
      handle_pressure_locked();
    } catch (...) {
      buffer_.clear();
      std::cerr << "Failed clearing backpressure\n";
    }
  }
  buffer_cv_.notify_one();
}

void RemoteHandler::flush() {
  buffer_cv_.notify_one();
}

void RemoteHandler::close() {
  const bool was_stopping = stopping_.exchange(true, std::memory_order_acq_rel);
  if (!was_stopping) {
    buffer_cv_.notify_all();
    if (worker_thread_.joinable() &&
        worker_thread_.get_id() != std::this_thread::get_id()) {
      worker_thread_.join();
    }
    if (producer_) {
      producer_->stop_producing();
    }
    disconnect_socket();
  }
}

void RemoteHandler::disconnect_socket() {
  connected_.store(false, std::memory_order_release);
  if (sock_fd_ >= 0) {
    ::close(sock_fd_);
    sock_fd_ = -1;
  }
}

bool RemoteHandler::try_connect() {
  disconnect_socket();

  struct addrinfo hints{};
  hints.ai_socktype = SOCK_STREAM;
  int direct_family = AF_UNSPEC;
  if (is_ip_literal(host_, direct_family)) {
    // Прямой IPv4/IPv6 без DNS-запроса (как TCP4ClientEndpoint/TCP6ClientEndpoint в _remote.py).
    hints.ai_family = direct_family;
    hints.ai_flags = AI_NUMERICHOST;
  } else {
    hints.ai_family = AF_UNSPEC;
  }

  const std::string port_str = std::to_string(port_);
  struct addrinfo* res = nullptr;
  const int gai_rc = ::getaddrinfo(host_.c_str(), port_str.c_str(), &hints, &res);
  if (gai_rc != 0 || !res) {
    return false;
  }

  struct AddrGuard {
    struct addrinfo* ptr;
    ~AddrGuard() {
      if (ptr) ::freeaddrinfo(ptr);
    }
  } guard{res};

  for (struct addrinfo* ai = res; ai != nullptr; ai = ai->ai_next) {
    if (stopping_.load(std::memory_order_acquire)) {
      return false;
    }

    int fd = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (fd < 0) {
      continue;
    }

    const int orig_flags = ::fcntl(fd, F_GETFL, 0);
    if (orig_flags >= 0) {
      ::fcntl(fd, F_SETFL, orig_flags | O_NONBLOCK);
    }

    int rc = ::connect(fd, ai->ai_addr, ai->ai_addrlen);
    if (rc != 0 && errno == EINPROGRESS) {
      // Ожидаем подключения короткими интервалами, чтобы быстро реагировать на остановку.
      int waited_ms = 0;
      constexpr int kConnectTimeoutMs = 2000;
      constexpr int kSliceMs = 100;
      bool connected_ok = false;
      while (waited_ms < kConnectTimeoutMs &&
             !stopping_.load(std::memory_order_acquire)) {
        struct pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLOUT;
        const int prc = ::poll(&pfd, 1, kSliceMs);
        if (prc > 0) {
          int so_error = 0;
          socklen_t len = sizeof(so_error);
          if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_error, &len) == 0 &&
              so_error == 0) {
            connected_ok = true;
          }
          break;
        }
        if (prc < 0 && errno != EINTR) {
          break;
        }
        waited_ms += kSliceMs;
      }
      rc = connected_ok ? 0 : -1;
    }

    if (rc == 0) {
      if (orig_flags >= 0) {
        ::fcntl(fd, F_SETFL, orig_flags);
      }
      struct timeval tv{};
      tv.tv_sec = 5;
      tv.tv_usec = 0;
      ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
      sock_fd_ = fd;
      connected_.store(true, std::memory_order_release);
      return true;
    }

    ::close(fd);
  }
  return false;
}

bool RemoteHandler::send_all(const char* data, std::size_t len) {
  if (sock_fd_ < 0 || !connected_.load(std::memory_order_acquire)) {
    return false;
  }
  std::size_t sent_total = 0;
#ifdef MSG_NOSIGNAL
  constexpr int kSendFlags = MSG_NOSIGNAL;
#else
  constexpr int kSendFlags = 0;
#endif
  while (sent_total < len) {
    const ssize_t n = ::send(sock_fd_, data + sent_total, len - sent_total, kSendFlags);
    if (n <= 0) {
      if (n < 0 && errno == EINTR) {
        continue;
      }
      disconnect_socket();
      return false;
    }
    sent_total += static_cast<std::size_t>(n);
  }
  return true;
}

void RemoteHandler::worker_loop() {
  int backoff_ms = 100;
  constexpr int kMaxBackoffMs = 5000;

  while (!stopping_.load(std::memory_order_acquire)) {
    {
      std::unique_lock<std::mutex> lock(buffer_mutex_);
      buffer_cv_.wait_for(lock, std::chrono::milliseconds(200), [this]() {
        return stopping_.load(std::memory_order_acquire) || !buffer_.empty();
      });
    }
    if (stopping_.load(std::memory_order_acquire)) {
      break;
    }

    bool has_data = false;
    {
      std::lock_guard<std::mutex> lock(buffer_mutex_);
      has_data = !buffer_.empty();
    }
    if (!has_data && connected_.load(std::memory_order_acquire)) {
      continue;
    }

    if (!connected_.load(std::memory_order_acquire)) {
      if (!try_connect()) {
        std::unique_lock<std::mutex> lock(buffer_mutex_);
        buffer_cv_.wait_for(lock, std::chrono::milliseconds(backoff_ms), [this]() {
          return stopping_.load(std::memory_order_acquire);
        });
        backoff_ms = std::min(backoff_ms * 2, kMaxBackoffMs);
        continue;
      }
      backoff_ms = 100;
    }

    if (producer_) {
      producer_->resume_producing();
    }
  }
}

Logger::Logger(std::string name, LogLevel level)
    : name_(std::move(name)), level_(level) {}

void Logger::set_level(LogLevel level) {
  level_.store(level, std::memory_order_release);
}

LogLevel Logger::effective_level() const {
  const LogLevel own = level_.load(std::memory_order_acquire);
  if (own != LogLevel::NOTSET) {
    return own;
  }
  auto p = parent();
  while (p) {
    const LogLevel p_lvl = p->level();
    if (p_lvl != LogLevel::NOTSET) {
      return p_lvl;
    }
    p = p->parent();
  }
  return LogLevel::NOTSET;
}

bool Logger::is_enabled_for(LogLevel level) const {
  if (disabled_.load(std::memory_order_acquire)) {
    return false;
  }
  const LogLevel global_disable = LogManager::instance().disable_level();
  if (global_disable != LogLevel::NOTSET &&
      static_cast<int>(level) <= static_cast<int>(global_disable)) {
    return false;
  }
  return static_cast<int>(level) >= static_cast<int>(effective_level());
}

void Logger::set_parent(std::shared_ptr<Logger> parent) {
  std::lock_guard<std::mutex> lock(mutex_);
  parent_ = std::move(parent);
}

std::shared_ptr<Logger> Logger::parent() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return parent_.lock();
}

void Logger::add_handler(std::shared_ptr<LogHandler> handler) {
  if (!handler) return;
  std::lock_guard<std::mutex> lock(mutex_);
  if (std::find(handlers_.begin(), handlers_.end(), handler) == handlers_.end()) {
    handlers_.push_back(std::move(handler));
  }
}

void Logger::remove_handler(const std::shared_ptr<LogHandler>& handler) {
  std::lock_guard<std::mutex> lock(mutex_);
  handlers_.erase(std::remove(handlers_.begin(), handlers_.end(), handler),
                  handlers_.end());
}

void Logger::clear_handlers() {
  std::lock_guard<std::mutex> lock(mutex_);
  handlers_.clear();
}

std::vector<std::shared_ptr<LogHandler>> Logger::handlers() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return handlers_;
}

void Logger::add_filter(std::shared_ptr<LogFilter> filter) {
  if (!filter) return;
  std::lock_guard<std::mutex> lock(mutex_);
  filters_.push_back(std::move(filter));
}

void Logger::remove_filter(const std::shared_ptr<LogFilter>& filter) {
  std::lock_guard<std::mutex> lock(mutex_);
  filters_.erase(std::remove(filters_.begin(), filters_.end(), filter), filters_.end());
}

bool Logger::apply_filters(LogRecord& record) const {
  std::vector<std::shared_ptr<LogFilter>> snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    snapshot = filters_;
  }
  for (const auto& f : snapshot) {
    if (f && !f->filter(record)) {
      return false;
    }
  }
  return true;
}

LogRecord Logger::make_record(LogLevel level,
                              std::string message,
                              pcp::Json extra,
                              std::optional<ExceptionInfo> exc_info,
                              std::string stack_info,
                              std::string_view file,
                              int line,
                              std::string_view func) const {
  LogRecord record;
  record.name = name_;
  record.level = level;
  record.levelname = std::string(level_name(level));
  record.message = std::move(message);
  record.pathname = std::string(file);
  if (!file.empty()) {
    const auto slash = file.find_last_of("/\\");
    record.filename = std::string(slash == std::string_view::npos ? file
                                                                  : file.substr(slash + 1));
  }
  record.func_name = std::string(func);
  record.lineno = line;

  const double now = current_epoch_seconds();
  record.created = now;
  record.msecs = (now - std::floor(now)) * 1000.0;
  record.relative_created =
      (now - LogManager::instance().process_start_time_sec()) * 1000.0;
  record.thread_id = current_thread_ident();
  record.thread_name = current_thread_name();
  record.process_id = static_cast<std::int64_t>(::getpid());
  record.exc_info = std::move(exc_info);
  record.stack_info = std::move(stack_info);
  record.extra = extra.is_object() ? std::move(extra) : pcp::Json::object();

  // Применяем глобальные фильтры в момент создания записи (аналог LogRecordFactory в Synapse).
  LogManager::instance().apply_global_filters(record);
  return record;
}

void Logger::handle(LogRecord& record) {
  if (disabled_.load(std::memory_order_acquire)) {
    return;
  }
  if (!apply_filters(record)) {
    return;
  }
  call_handlers(record);
}

void Logger::call_handlers(LogRecord& record) {
  if (g_in_logging_dispatch) {
    // Предотвращаем бесконечную рекурсию при ошибке внутри обработчика логов.
    std::cerr << "logging during logging: " << record.message << "\n";
    return;
  }

  struct ReentrancyGuard {
    ReentrancyGuard() { g_in_logging_dispatch = true; }
    ~ReentrancyGuard() { g_in_logging_dispatch = false; }
  } guard;

  std::shared_ptr<Logger> cur = shared_from_this();
  int found = 0;
  while (cur) {
    auto cur_handlers = cur->handlers();
    for (const auto& h : cur_handlers) {
      if (h) {
        ++found;
        if (static_cast<int>(record.level) >= static_cast<int>(h->level())) {
          h->handle(record);
        }
      }
    }
    if (!cur->propagate()) {
      break;
    }
    cur = cur->parent();
  }

  // Обработчик последнего шанса (как logging.lastResort в Python).
  if (found == 0 && static_cast<int>(record.level) >= static_cast<int>(LogLevel::WARNING)) {
    LogFormatter fallback;
    std::cerr << fallback.format(record) << "\n";
  }
}

void Logger::log(LogLevel level,
                 std::string message,
                 pcp::Json extra,
                 std::optional<ExceptionInfo> exc_info,
                 std::string stack_info,
                 std::string_view file,
                 int line,
                 std::string_view func) {
  if (!is_enabled_for(level)) {
    return;
  }
  LogRecord record = make_record(level,
                                 std::move(message),
                                 std::move(extra),
                                 std::move(exc_info),
                                 std::move(stack_info),
                                 file,
                                 line,
                                 func);
  handle(record);
}

void Logger::logf(LogLevel level, const char* fmt, ...) {
  if (!is_enabled_for(level)) {
    return;
  }
  va_list args;
  va_start(args, fmt);
  std::string msg = vformat_string(fmt, args);
  va_end(args);
  log(level, std::move(msg));
}

void Logger::trace(std::string message, pcp::Json extra) {
  log(LogLevel::TRACE, std::move(message), std::move(extra));
}

void Logger::debug(std::string message, pcp::Json extra) {
  log(LogLevel::DEBUG, std::move(message), std::move(extra));
}

void Logger::info(std::string message, pcp::Json extra) {
  log(LogLevel::INFO, std::move(message), std::move(extra));
}

void Logger::warning(std::string message, pcp::Json extra) {
  log(LogLevel::WARNING, std::move(message), std::move(extra));
}

void Logger::error(std::string message, pcp::Json extra, bool include_stack_info) {
  if (!is_enabled_for(LogLevel::ERROR)) {
    return;
  }
  std::string stack = include_stack_info ? capture_stack_trace(2) : "";
  log(LogLevel::ERROR,
      std::move(message),
      std::move(extra),
      std::nullopt,
      std::move(stack));
}

void Logger::critical(std::string message, pcp::Json extra) {
  log(LogLevel::CRITICAL, std::move(message), std::move(extra));
}

void Logger::exception(std::string message, pcp::Json extra) {
  if (!is_enabled_for(LogLevel::ERROR)) {
    return;
  }
  auto ei = ExceptionInfo::from_current_exception(true);
  log(LogLevel::ERROR, std::move(message), std::move(extra), std::move(ei));
}

void Logger::tracef(const char* fmt, ...) {
  if (!is_enabled_for(LogLevel::TRACE)) return;
  va_list args;
  va_start(args, fmt);
  std::string msg = vformat_string(fmt, args);
  va_end(args);
  log(LogLevel::TRACE, std::move(msg));
}

void Logger::debugf(const char* fmt, ...) {
  if (!is_enabled_for(LogLevel::DEBUG)) return;
  va_list args;
  va_start(args, fmt);
  std::string msg = vformat_string(fmt, args);
  va_end(args);
  log(LogLevel::DEBUG, std::move(msg));
}

void Logger::infof(const char* fmt, ...) {
  if (!is_enabled_for(LogLevel::INFO)) return;
  va_list args;
  va_start(args, fmt);
  std::string msg = vformat_string(fmt, args);
  va_end(args);
  log(LogLevel::INFO, std::move(msg));
}

void Logger::warningf(const char* fmt, ...) {
  if (!is_enabled_for(LogLevel::WARNING)) return;
  va_list args;
  va_start(args, fmt);
  std::string msg = vformat_string(fmt, args);
  va_end(args);
  log(LogLevel::WARNING, std::move(msg));
}

void Logger::errorf(const char* fmt, ...) {
  if (!is_enabled_for(LogLevel::ERROR)) return;
  va_list args;
  va_start(args, fmt);
  std::string msg = vformat_string(fmt, args);
  va_end(args);
  log(LogLevel::ERROR, std::move(msg));
}

void Logger::criticalf(const char* fmt, ...) {
  if (!is_enabled_for(LogLevel::CRITICAL)) return;
  va_list args;
  va_start(args, fmt);
  std::string msg = vformat_string(fmt, args);
  va_end(args);
  log(LogLevel::CRITICAL, std::move(msg));
}

ExplicitlyConfiguredLogger::ExplicitlyConfiguredLogger(std::string name,
                                                       LogLevel level)
    : Logger(std::move(name), level) {}

bool ExplicitlyConfiguredLogger::is_enabled_for(LogLevel level) const {
  if (disabled_.load(std::memory_order_acquire)) {
    return false;
  }
  // Не наследует уровень от родителя — проверяется только собственный уровень (loggers.py).
  const LogLevel own = level_.load(std::memory_order_acquire);
  if (own == LogLevel::NOTSET) {
    return false;
  }
  const LogLevel global_disable = LogManager::instance().disable_level();
  if (global_disable != LogLevel::NOTSET &&
      static_cast<int>(level) <= static_cast<int>(global_disable)) {
    return false;
  }
  return static_cast<int>(level) >= static_cast<int>(own);
}

LogManager& LogManager::instance() {
  static LogManager mgr;
  return mgr;
}

LogManager::LogManager()
    : root_(std::make_shared<Logger>("", LogLevel::WARNING)),
      process_start_time_sec_(current_epoch_seconds()) {}

LogManager::~LogManager() {
  try {
    shutdown();
  } catch (...) {
  }
}

std::shared_ptr<Logger> LogManager::root_logger() {
  std::lock_guard<std::mutex> lock(mutex_);
  return root_;
}

std::shared_ptr<Logger> LogManager::find_parent_locked(const std::string& name) const {
  std::size_t dot = name.rfind('.');
  while (dot != std::string::npos) {
    const std::string prefix = name.substr(0, dot);
    const auto it = loggers_.find(prefix);
    if (it != loggers_.end()) {
      return it->second;
    }
    if (dot == 0) break;
    dot = name.rfind('.', dot - 1);
  }
  return root_;
}

void LogManager::fixup_parents_locked(const std::shared_ptr<Logger>& logger) {
  logger->set_parent(find_parent_locked(logger->name()));
}

void LogManager::fixup_children_locked(const std::shared_ptr<Logger>& new_parent) {
  const std::string prefix = new_parent->name() + ".";
  for (const auto& [child_name, child_logger] : loggers_) {
    if (child_name.size() > prefix.size() &&
        child_name.compare(0, prefix.size(), prefix) == 0) {
      auto existing_parent = child_logger->parent();
      if (!existing_parent || existing_parent->name().size() < new_parent->name().size()) {
        child_logger->set_parent(new_parent);
      }
    }
  }
}

std::shared_ptr<Logger> LogManager::get_logger(const std::string& name) {
  if (name.empty() || name == "root") {
    return root_logger();
  }
  std::lock_guard<std::mutex> lock(mutex_);
  const auto it = loggers_.find(name);
  if (it != loggers_.end()) {
    return it->second;
  }
  auto logger = std::make_shared<Logger>(name, LogLevel::NOTSET);
  loggers_.emplace(name, logger);
  fixup_parents_locked(logger);
  fixup_children_locked(logger);
  return logger;
}

std::shared_ptr<ExplicitlyConfiguredLogger>
LogManager::get_explicitly_configured_logger(const std::string& name) {
  std::lock_guard<std::mutex> lock(mutex_);
  const auto it = loggers_.find(name);
  if (it != loggers_.end()) {
    if (auto existing =
            std::dynamic_pointer_cast<ExplicitlyConfiguredLogger>(it->second)) {
      return existing;
    }
    // Переносим уровень/обработчики, если логгер уже был создан ранее через конфигурацию.
    auto upgraded =
        std::make_shared<ExplicitlyConfiguredLogger>(name, it->second->level());
    upgraded->set_propagate(it->second->propagate());
    for (const auto& h : it->second->handlers()) {
      upgraded->add_handler(h);
    }
    it->second = upgraded;
    fixup_parents_locked(upgraded);
    fixup_children_locked(upgraded);
    return upgraded;
  }
  auto logger = std::make_shared<ExplicitlyConfiguredLogger>(name, LogLevel::NOTSET);
  loggers_.emplace(name, logger);
  fixup_parents_locked(logger);
  fixup_children_locked(logger);
  return logger;
}

bool LogManager::has_logger(const std::string& name) const {
  if (name.empty() || name == "root") {
    return true;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  return loggers_.contains(name);
}

std::shared_ptr<Logger> LogManager::get_existing_logger(const std::string& name) const {
  std::lock_guard<std::mutex> lock(mutex_);
  if (name.empty() || name == "root") {
    return root_;
  }
  const auto it = loggers_.find(name);
  return it != loggers_.end() ? it->second : nullptr;
}

void LogManager::add_global_filter(std::shared_ptr<LogFilter> filter) {
  if (!filter) return;
  std::lock_guard<std::mutex> lock(mutex_);
  if (std::find(global_filters_.begin(), global_filters_.end(), filter) ==
      global_filters_.end()) {
    global_filters_.push_back(std::move(filter));
  }
}

void LogManager::remove_global_filter(const std::shared_ptr<LogFilter>& filter) {
  std::lock_guard<std::mutex> lock(mutex_);
  global_filters_.erase(
      std::remove(global_filters_.begin(), global_filters_.end(), filter),
      global_filters_.end());
}

void LogManager::clear_global_filters() {
  std::lock_guard<std::mutex> lock(mutex_);
  global_filters_.clear();
}

bool LogManager::apply_global_filters(LogRecord& record) const {
  std::vector<std::shared_ptr<LogFilter>> snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    snapshot = global_filters_;
  }
  for (const auto& f : snapshot) {
    if (f && !f->filter(record)) {
      return false;
    }
  }
  return true;
}

void LogManager::configure_from_json(const pcp::Json& config) {
  if (!config.is_object()) {
    throw std::invalid_argument("Logging config must be a JSON object");
  }

  // 1. Строим форматтеры.
  std::unordered_map<std::string, std::shared_ptr<LogFormatter>> formatters;
  if (config.contains("formatters") && config["formatters"].is_object()) {
    for (auto it = config["formatters"].begin(); it != config["formatters"].end(); ++it) {
      const auto& fcfg = it.value();
      if (!fcfg.is_object()) continue;
      const std::string cls = fcfg.value("class", std::string("synapse.logging.formatter.LogFormatter"));
      const std::string fmt = fcfg.value("format", std::string(LogFormatter::DEFAULT_FORMAT));
      const std::string datefmt = fcfg.value("datefmt", std::string());

      if (cls.find("TerseJsonFormatter") != std::string::npos) {
        formatters[it.key()] = std::make_shared<TerseJsonFormatter>();
      } else if (cls.find("GcpJsonFormatter") != std::string::npos) {
        formatters[it.key()] = std::make_shared<GcpJsonFormatter>();
      } else if (cls.find("JsonFormatter") != std::string::npos) {
        formatters[it.key()] = std::make_shared<JsonFormatter>();
      } else {
        formatters[it.key()] = std::make_shared<LogFormatter>(fmt, datefmt);
      }
    }
  }

  // 2. Строим обработчики (в два прохода, чтобы MemoryHandler мог ссылаться на target).
  std::unordered_map<std::string, std::shared_ptr<LogHandler>> handlers;
  std::vector<std::pair<std::string, pcp::Json>> deferred_memory_handlers;

  auto parse_handler_level = [](const pcp::Json& hcfg) -> LogLevel {
    if (!hcfg.contains("level")) return LogLevel::NOTSET;
    if (hcfg["level"].is_string()) {
      return parse_level(hcfg["level"].get<std::string>());
    }
    if (hcfg["level"].is_number_integer()) {
      return parse_level(std::to_string(hcfg["level"].get<int>()));
    }
    return LogLevel::NOTSET;
  };

  if (config.contains("handlers") && config["handlers"].is_object()) {
    for (auto it = config["handlers"].begin(); it != config["handlers"].end(); ++it) {
      const auto& hcfg = it.value();
      if (!hcfg.is_object()) continue;
      const std::string cls = hcfg.value("class", std::string("logging.StreamHandler"));
      if (cls.find("MemoryHandler") != std::string::npos) {
        deferred_memory_handlers.emplace_back(it.key(), hcfg);
        continue;
      }

      const LogLevel hlevel = parse_handler_level(hcfg);
      std::shared_ptr<LogHandler> handler;
      if (cls.find("TimedRotatingFileHandler") != std::string::npos) {
        handler = std::make_shared<TimedRotatingFileHandler>(
            hcfg.at("filename").get<std::string>(),
            hcfg.value("when", std::string("h")),
            hcfg.value("interval", 1),
            hcfg.value("backupCount", std::size_t{0}),
            hcfg.value("utc", false),
            hcfg.value("delay", false),
            hlevel);
      } else if (cls.find("RotatingFileHandler") != std::string::npos) {
        handler = std::make_shared<RotatingFileHandler>(
            hcfg.at("filename").get<std::string>(),
            hcfg.value("maxBytes", std::size_t{0}),
            hcfg.value("backupCount", std::size_t{0}),
            hcfg.value("delay", false),
            hlevel);
      } else if (cls.find("FileHandler") != std::string::npos) {
        const std::string mode = hcfg.value("mode", std::string("a"));
        handler = std::make_shared<FileHandler>(
            hcfg.at("filename").get<std::string>(),
            mode != "w",
            hcfg.value("delay", false),
            hlevel);
      } else if (cls.find("RemoteHandler") != std::string::npos) {
        handler = std::make_shared<RemoteHandler>(
            hcfg.at("host").get<std::string>(),
            static_cast<std::uint16_t>(hcfg.at("port").get<int>()),
            hcfg.value("maximum_buffer", std::size_t{1000}),
            hlevel);
      } else {
        const std::string stream_name = hcfg.value("stream", std::string("ext://sys.stderr"));
        std::ostream* strm =
            (stream_name.find("stdout") != std::string::npos) ? &std::cout : &std::cerr;
        handler = std::make_shared<StreamHandler>(strm, hlevel);
      }

      if (hcfg.contains("formatter") && hcfg["formatter"].is_string()) {
        const auto fit = formatters.find(hcfg["formatter"].get<std::string>());
        if (fit != formatters.end()) {
          handler->set_formatter(fit->second);
        }
      }
      handlers[it.key()] = std::move(handler);
    }

    for (const auto& [name, hcfg] : deferred_memory_handlers) {
      const std::string cls = hcfg.value("class", std::string());
      const LogLevel hlevel = parse_handler_level(hcfg);
      const std::size_t capacity = hcfg.value("capacity", std::size_t{10});
      LogLevel flush_level = LogLevel::ERROR;
      if (hcfg.contains("flushLevel")) {
        if (hcfg["flushLevel"].is_string()) {
          flush_level = parse_level(hcfg["flushLevel"].get<std::string>());
        } else if (hcfg["flushLevel"].is_number_integer()) {
          flush_level = parse_level(std::to_string(hcfg["flushLevel"].get<int>()));
        }
      }
      std::shared_ptr<LogHandler> target;
      if (hcfg.contains("target") && hcfg["target"].is_string()) {
        const auto tit = handlers.find(hcfg["target"].get<std::string>());
        if (tit != handlers.end()) {
          target = tit->second;
        }
      }
      const bool flush_on_close = hcfg.value("flushOnClose", true);
      std::shared_ptr<LogHandler> handler;
      if (cls.find("PeriodicallyFlushingMemoryHandler") != std::string::npos) {
        handler = std::make_shared<PeriodicallyFlushingMemoryHandler>(
            capacity,
            flush_level,
            std::move(target),
            flush_on_close,
            hcfg.value("period", 5.0),
            false,
            hlevel);
      } else {
        handler = std::make_shared<MemoryHandler>(
            capacity, flush_level, std::move(target), flush_on_close, hlevel);
      }
      handlers[name] = std::move(handler);
    }
  }

  // Сохраняем список управляемых обработчиков для корректного shutdown().
  {
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& kv : handlers) {
      managed_handlers_.push_back(kv.second);
    }
  }

  const bool disable_existing = config.value("disable_existing_loggers", true);
  std::unordered_set<std::string> configured_names;

  auto apply_logger_cfg = [&](const std::shared_ptr<Logger>& lgr, const pcp::Json& lcfg) {
    if (!lcfg.is_object()) return;
    lgr->set_disabled(false);
    if (lcfg.contains("level")) {
      if (lcfg["level"].is_string()) {
        lgr->set_level(parse_level(lcfg["level"].get<std::string>()));
      } else if (lcfg["level"].is_number_integer()) {
        lgr->set_level(parse_level(std::to_string(lcfg["level"].get<int>())));
      }
    }
    if (lcfg.contains("propagate") && lcfg["propagate"].is_boolean()) {
      lgr->set_propagate(lcfg["propagate"].get<bool>());
    }
    if (lcfg.contains("handlers") && lcfg["handlers"].is_array()) {
      lgr->clear_handlers();
      for (const auto& hname : lcfg["handlers"]) {
        if (hname.is_string()) {
          const auto hit = handlers.find(hname.get<std::string>());
          if (hit != handlers.end()) {
            lgr->add_handler(hit->second);
          }
        }
      }
    }
  };

  if (config.contains("loggers") && config["loggers"].is_object()) {
    for (auto it = config["loggers"].begin(); it != config["loggers"].end(); ++it) {
      configured_names.insert(it.key());
      auto lgr = get_logger(it.key());
      apply_logger_cfg(lgr, it.value());
    }
  }

  if (disable_existing) {
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& [lname, lgr] : loggers_) {
      if (!configured_names.contains(lname)) {
        lgr->set_disabled(true);
      }
    }
  }

  if (config.contains("root") && config["root"].is_object()) {
    apply_logger_cfg(root_logger(), config["root"]);
  }
}

void LogManager::shutdown() {
  std::vector<std::shared_ptr<LogHandler>> to_close;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    to_close.swap(managed_handlers_);
    for (const auto& h : root_->handlers()) {
      if (h) to_close.push_back(h);
    }
    for (const auto& kv : loggers_) {
      for (const auto& h : kv.second->handlers()) {
        if (h) to_close.push_back(h);
      }
    }
  }
  std::unordered_set<LogHandler*> closed;
  for (const auto& h : to_close) {
    if (h && closed.insert(h.get()).second) {
      try {
        h->flush();
        h->close();
      } catch (...) {
      }
    }
  }
}

void LogManager::reset_for_testing() {
  shutdown();
  std::lock_guard<std::mutex> lock(mutex_);
  loggers_.clear();
  global_filters_.clear();
  root_ = std::make_shared<Logger>("", LogLevel::WARNING);
  disable_level_.store(LogLevel::NOTSET, std::memory_order_release);
}

std::shared_ptr<Logger> root_logger() { return LogManager::instance().root_logger(); }

std::shared_ptr<Logger> get_logger(const std::string& name) {
  return LogManager::instance().get_logger(name);
}

std::shared_ptr<ExplicitlyConfiguredLogger> get_explicitly_configured_logger(
    const std::string& name) {
  return LogManager::instance().get_explicitly_configured_logger(name);
}

std::shared_ptr<Logger> issue9533_logger() {
  return get_logger("synapse.9533_debug");
}

}  // namespace pcp::logging
