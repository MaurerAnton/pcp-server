#pragma once

#include "pcp/pch.hpp"

namespace pcp::logging {

class Logger;
using LoggerPtr = std::shared_ptr<Logger>;

// Уровни логирования, совместимые с числовыми значениями Python logging + TRACE.
enum class LogLevel : int {
  NOTSET = 0,
  TRACE = 5,
  DEBUG = 10,
  INFO = 20,
  WARNING = 30,
  ERROR = 40,
  CRITICAL = 50,
};

// Возвращает строковое имя уровня логирования (например, "INFO", "WARNING").
std::string_view level_name(LogLevel level) noexcept;

// Парсит строковое или числовое представление уровня; при ошибке бросает std::invalid_argument.
LogLevel parse_level(std::string_view name);

// Безопасно парсит уровень логирования, возвращая std::nullopt при неизвестном значении.
std::optional<LogLevel> try_parse_level(std::string_view name) noexcept;

// Захватывает текущий стек вызовов (Linux/POSIX backtrace + demangle).
std::string capture_stack_trace(int skip_frames = 1);

// Сведения об исключении для форматирования в LogFormatter и JSON-форматтерах.
struct ExceptionInfo {
  std::string exc_type;
  std::string exc_value;
  std::string traceback;
  std::string capture_stack;

  static ExceptionInfo from_exception(const std::exception& ex,
                                      bool include_capture_stack = true);
  static ExceptionInfo from_current_exception(bool include_capture_stack = true);
};

// Структурированная запись лога (аналог logging.LogRecord в Python).
struct LogRecord {
  std::string name;
  LogLevel level{LogLevel::INFO};
  std::string levelname{"INFO"};
  std::string message;
  std::string pathname;
  std::string filename;
  std::string func_name;
  int lineno{0};
  double created{0.0};
  double msecs{0.0};
  double relative_created{0.0};
  std::uint64_t thread_id{0};
  std::string thread_name;
  std::int64_t process_id{0};
  std::optional<ExceptionInfo> exc_info;
  std::string exc_text;
  std::string stack_info;
  pcp::Json extra = pcp::Json::object();

  bool has_extra(std::string_view key) const;
  void set_extra(const std::string& key, pcp::Json value);
  std::string get_extra_string(std::string_view key,
                               std::string_view default_val = "") const;
  const std::string& get_message() const noexcept { return message; }
};

// Базовый интерфейс фильтра записей лога (аналог logging.Filter).
class LogFilter {
 public:
  virtual ~LogFilter() = default;
  // Возвращает true, если запись должна быть пропущена дальше; может обогащать record.
  virtual bool filter(LogRecord& record) = 0;
};

// Фильтр по иерархическому префиксу имени логгера (как стандартный logging.Filter(name)).
class NameLogFilter : public LogFilter {
 public:
  explicit NameLogFilter(std::string name = "");
  bool filter(LogRecord& record) override;
  const std::string& name() const noexcept { return name_; }

 private:
  std::string name_;
};

// Текстовый форматтер с расширенным выводом стека исключений (synapse/logging/formatter.py).
class LogFormatter {
 public:
  inline static constexpr std::string_view DEFAULT_FORMAT =
      "%(asctime)s - %(name)s - %(lineno)d - %(levelname)s - %(request)s - %(message)s";

  explicit LogFormatter(std::string fmt = std::string(DEFAULT_FORMAT),
                        std::string datefmt = "",
                        bool use_utc = false);
  virtual ~LogFormatter() = default;

  virtual std::string format(LogRecord& record);
  virtual std::string format_exception(const ExceptionInfo& ei) const;
  virtual std::string format_time(const LogRecord& record) const;

  const std::string& pattern() const noexcept { return fmt_; }
  const std::string& date_format() const noexcept { return datefmt_; }
  bool use_utc() const noexcept { return use_utc_; }

 protected:
  std::string fmt_;
  std::string datefmt_;
  bool use_utc_{false};
};

// Набор стандартных атрибутов LogRecord, игнорируемых при сериализации JSON (_terse_json.py).
const std::unordered_set<std::string_view>& ignored_log_record_attributes();

// JSON-форматтер для структурированных логов (synapse/logging/_terse_json.py).
class JsonFormatter : public LogFormatter {
 public:
  JsonFormatter() = default;
  std::string format(LogRecord& record) override;

 protected:
  std::string format_event(const LogRecord& record, pcp::Json& event) const;
};

// Компактный JSON-форматтер с полем time (округлённым до 2 знаков после запятой).
class TerseJsonFormatter : public JsonFormatter {
 public:
  TerseJsonFormatter() = default;
  std::string format(LogRecord& record) override;
};

// JSON-форматтер, совместимый с Google Cloud Logging (поле severity и RFC3339 time).
class GcpJsonFormatter : public LogFormatter {
 public:
  GcpJsonFormatter() = default;
  std::string format(LogRecord& record) override;
};

// Базовый класс обработчика логов (аналог logging.Handler).
class LogHandler {
 public:
  explicit LogHandler(LogLevel level = LogLevel::NOTSET);
  virtual ~LogHandler() = default;

  void set_level(LogLevel level);
  LogLevel level() const;

  void set_formatter(std::shared_ptr<LogFormatter> formatter);
  std::shared_ptr<LogFormatter> formatter() const;

  void add_filter(std::shared_ptr<LogFilter> filter);
  void remove_filter(const std::shared_ptr<LogFilter>& filter);
  bool apply_filters(LogRecord& record) const;

  std::string format_record(LogRecord& record) const;

  // Проверяет уровень и фильтры, захватывает мьютекс и вызывает emit().
  virtual bool handle(LogRecord& record);
  virtual void emit(const LogRecord& record) = 0;
  virtual void flush() {}
  virtual void close() {}

 protected:
  mutable std::mutex mutex_;
  std::atomic<LogLevel> level_;
  std::shared_ptr<LogFormatter> formatter_;
  std::vector<std::shared_ptr<LogFilter>> filters_;
};

// Обработчик вывода в поток std::ostream (по умолчанию std::cerr).
class StreamHandler : public LogHandler {
 public:
  explicit StreamHandler(std::ostream* stream = &std::cerr,
                         LogLevel level = LogLevel::NOTSET);
  void emit(const LogRecord& record) override;
  void flush() override;

  void set_stream(std::ostream* stream);

 private:
  std::ostream* stream_;
};

// Обработчик записи логов в файл.
class FileHandler : public LogHandler {
 public:
  explicit FileHandler(std::filesystem::path filename,
                       bool append = true,
                       bool delay = false,
                       LogLevel level = LogLevel::NOTSET);
  ~FileHandler() override;

  void emit(const LogRecord& record) override;
  void flush() override;
  void close() override;
  void reopen();

  const std::filesystem::path& filename() const noexcept { return filename_; }

 protected:
  void open_stream_locked(bool truncate = false);
  void close_stream_locked();
  void write_line_locked(const std::string& line);

  std::filesystem::path filename_;
  bool append_{true};
  bool delay_{false};
  std::ofstream stream_;
};

// Файловый обработчик с ротацией по максимальному размеру файла.
class RotatingFileHandler : public FileHandler {
 public:
  RotatingFileHandler(std::filesystem::path filename,
                      std::size_t max_bytes = 0,
                      std::size_t backup_count = 0,
                      bool delay = false,
                      LogLevel level = LogLevel::NOTSET);

  void emit(const LogRecord& record) override;
  void do_rollover();

 private:
  bool should_rollover_locked(const std::string& formatted) const;
  void do_rollover_locked();

  std::size_t max_bytes_{0};
  std::size_t backup_count_{0};
};

// Файловый обработчик с ротацией по времени (TimedRotatingFileHandler, например when="midnight").
class TimedRotatingFileHandler : public FileHandler {
 public:
  TimedRotatingFileHandler(std::filesystem::path filename,
                           std::string when = "h",
                           int interval = 1,
                           std::size_t backup_count = 0,
                           bool utc = false,
                           bool delay = false,
                           LogLevel level = LogLevel::NOTSET);

  void emit(const LogRecord& record) override;
  void do_rollover();

 private:
  std::int64_t compute_rollover(std::int64_t current_time) const;
  std::string format_rollover_suffix(std::int64_t timestamp) const;
  void delete_old_backups_locked() const;
  void do_rollover_locked(std::int64_t current_time);

  std::string when_;
  int interval_{1};
  std::int64_t interval_seconds_{3600};
  int day_of_week_{-1};
  std::string suffix_format_;
  std::regex suffix_regex_;
  std::size_t backup_count_{0};
  bool utc_{false};
  std::int64_t rollover_at_{0};
};

// Буферизирующий обработчик в памяти, сбрасывающий записи в целевой обработчик.
class MemoryHandler : public LogHandler {
 public:
  explicit MemoryHandler(std::size_t capacity,
                         LogLevel flush_level = LogLevel::ERROR,
                         std::shared_ptr<LogHandler> target = nullptr,
                         bool flush_on_close = true,
                         LogLevel level = LogLevel::NOTSET);
  ~MemoryHandler() override;

  void set_target(std::shared_ptr<LogHandler> target);
  std::shared_ptr<LogHandler> target() const;

  virtual bool should_flush(const LogRecord& record) const;
  void emit(const LogRecord& record) override;
  void flush() override;
  void close() override;

  std::size_t buffered_count() const;

 protected:
  std::pair<std::shared_ptr<LogHandler>, std::vector<LogRecord>>
  take_flush_batch_locked();
  static void deliver_batch(const std::shared_ptr<LogHandler>& target,
                            std::vector<LogRecord>& batch);

  std::size_t capacity_{10};
  LogLevel flush_level_{LogLevel::ERROR};
  std::shared_ptr<LogHandler> target_;
  bool flush_on_close_{true};
  std::vector<LogRecord> buffer_;
};

// Буферизирующий обработчик с фоновым периодическим сбросом (synapse/logging/handlers.py).
// До запуска реактора сбрасывает каждую запись немедленно.
class PeriodicallyFlushingMemoryHandler : public MemoryHandler {
 public:
  explicit PeriodicallyFlushingMemoryHandler(
      std::size_t capacity,
      LogLevel flush_level = LogLevel::ERROR,
      std::shared_ptr<LogHandler> target = nullptr,
      bool flush_on_close = true,
      double period_sec = 5.0,
      bool reactor_started = false,
      LogLevel level = LogLevel::NOTSET);
  ~PeriodicallyFlushingMemoryHandler() override;

  bool should_flush(const LogRecord& record) const override;
  void close() override;

  // Уведомляет обработчик о запуске основного цикла событий (включает буферизацию).
  void notify_reactor_started(bool started = true) noexcept;
  bool is_reactor_started() const noexcept {
    return reactor_started_.load(std::memory_order_acquire);
  }

 private:
  void flush_periodically_loop();

  double flush_period_sec_{5.0};
  std::atomic<bool> active_{true};
  std::atomic<bool> reactor_started_{false};
  std::mutex timer_mutex_;
  std::condition_variable timer_cv_;
  std::thread flushing_thread_;
};

// Push-производитель записей лога по TCP-транспорту (synapse/logging/_remote.py).
class LogProducer {
 public:
  using FormatCallback = std::function<std::string(LogRecord&)>;
  using WriteCallback = std::function<bool(const char*, std::size_t)>;

  LogProducer(std::deque<LogRecord>& buffer,
              std::mutex& buffer_mutex,
              FormatCallback format_fn,
              WriteCallback write_fn,
              std::function<bool()> is_connected_fn);

  void pause_producing() noexcept;
  void stop_producing();
  void resume_producing();
  bool is_paused() const noexcept { return paused_.load(std::memory_order_acquire); }

 private:
  std::deque<LogRecord>& buffer_;
  std::mutex& buffer_mutex_;
  FormatCallback format_fn_;
  WriteCallback write_fn_;
  std::function<bool()> is_connected_fn_;
  std::atomic<bool> paused_{false};
};

// Обработчик отправки структурированных логов на удалённый TCP-сервер (synapse/logging/_remote.py).
// Реализует переподключение и сброс нагрузки при переполнении буфера (DEBUG -> INFO -> 50% середины).
class RemoteHandler : public LogHandler {
 public:
  RemoteHandler(std::string host,
                std::uint16_t port,
                std::size_t maximum_buffer = 1000,
                LogLevel level = LogLevel::NOTSET,
                bool auto_connect = true);
  ~RemoteHandler() override;

  void emit(const LogRecord& record) override;
  void flush() override;
  void close() override;

  const std::string& host() const noexcept { return host_; }
  std::uint16_t port() const noexcept { return port_; }
  std::size_t maximum_buffer() const noexcept { return maximum_buffer_; }
  std::size_t buffer_size() const;
  bool is_connected() const noexcept { return connected_.load(std::memory_order_acquire); }

  // Применяет политику сброса нагрузки (доступно для тестов и внутренних вызовов).
  void handle_pressure_locked();

 private:
  void worker_loop();
  bool try_connect();
  void disconnect_socket();
  bool send_all(const char* data, std::size_t len);

  std::string host_;
  std::uint16_t port_{0};
  std::size_t maximum_buffer_{1000};
  bool auto_connect_{true};

  mutable std::mutex buffer_mutex_;
  std::condition_variable buffer_cv_;
  std::deque<LogRecord> buffer_;

  std::atomic<bool> stopping_{false};
  std::atomic<bool> connected_{false};
  int sock_fd_{-1};
  std::unique_ptr<LogProducer> producer_;
  std::thread worker_thread_;
};

class LogManager;

// Иерархический структурированный логгер (аналог logging.Logger).
class Logger : public std::enable_shared_from_this<Logger> {
 public:
  Logger(std::string name, LogLevel level = LogLevel::NOTSET);
  virtual ~Logger() = default;

  const std::string& name() const noexcept { return name_; }

  void set_level(LogLevel level);
  LogLevel level() const noexcept { return level_.load(std::memory_order_acquire); }
  LogLevel effective_level() const;

  virtual bool is_enabled_for(LogLevel level) const;

  void set_propagate(bool propagate) noexcept {
    propagate_.store(propagate, std::memory_order_release);
  }
  bool propagate() const noexcept { return propagate_.load(std::memory_order_acquire); }

  void set_disabled(bool disabled) noexcept {
    disabled_.store(disabled, std::memory_order_release);
  }
  bool disabled() const noexcept { return disabled_.load(std::memory_order_acquire); }

  void set_parent(std::shared_ptr<Logger> parent);
  std::shared_ptr<Logger> parent() const;

  void add_handler(std::shared_ptr<LogHandler> handler);
  void remove_handler(const std::shared_ptr<LogHandler>& handler);
  void clear_handlers();
  std::vector<std::shared_ptr<LogHandler>> handlers() const;

  void add_filter(std::shared_ptr<LogFilter> filter);
  void remove_filter(const std::shared_ptr<LogFilter>& filter);
  bool apply_filters(LogRecord& record) const;

  void handle(LogRecord& record);
  void call_handlers(LogRecord& record);

  void log(LogLevel level,
           std::string message,
           pcp::Json extra = pcp::Json::object(),
           std::optional<ExceptionInfo> exc_info = std::nullopt,
           std::string stack_info = "",
           std::string_view file = "",
           int line = 0,
           std::string_view func = "");

  void logf(LogLevel level, const char* fmt, ...);

  void trace(std::string message, pcp::Json extra = pcp::Json::object());
  void debug(std::string message, pcp::Json extra = pcp::Json::object());
  void info(std::string message, pcp::Json extra = pcp::Json::object());
  void warning(std::string message, pcp::Json extra = pcp::Json::object());
  void error(std::string message,
             pcp::Json extra = pcp::Json::object(),
             bool include_stack_info = false);
  void critical(std::string message, pcp::Json extra = pcp::Json::object());
  void exception(std::string message, pcp::Json extra = pcp::Json::object());

  void tracef(const char* fmt, ...);
  void debugf(const char* fmt, ...);
  void infof(const char* fmt, ...);
  void warningf(const char* fmt, ...);
  void errorf(const char* fmt, ...);
  void criticalf(const char* fmt, ...);

 protected:
  LogRecord make_record(LogLevel level,
                        std::string message,
                        pcp::Json extra,
                        std::optional<ExceptionInfo> exc_info,
                        std::string stack_info,
                        std::string_view file,
                        int line,
                        std::string_view func) const;

  std::string name_;
  std::atomic<LogLevel> level_;
  std::atomic<bool> propagate_{true};
  std::atomic<bool> disabled_{false};
  mutable std::mutex mutex_;
  std::weak_ptr<Logger> parent_;
  std::vector<std::shared_ptr<LogHandler>> handlers_;
  std::vector<std::shared_ptr<LogFilter>> filters_;
};

// Логгер, который активен ТОЛЬКО при явной настройке собственного уровня (synapse/logging/loggers.py).
// Не наследует уровень логирования от родительского логгера.
class ExplicitlyConfiguredLogger : public Logger {
 public:
  explicit ExplicitlyConfiguredLogger(std::string name,
                                      LogLevel level = LogLevel::NOTSET);
  bool is_enabled_for(LogLevel level) const override;
};

// Глобальный реестр и менеджер конфигурации логгеров (аналог logging.Manager).
class LogManager {
 public:
  static LogManager& instance();

  std::shared_ptr<Logger> root_logger();
  std::shared_ptr<Logger> get_logger(const std::string& name);
  std::shared_ptr<ExplicitlyConfiguredLogger> get_explicitly_configured_logger(
      const std::string& name);

  bool has_logger(const std::string& name) const;
  std::shared_ptr<Logger> get_existing_logger(const std::string& name) const;

  void add_global_filter(std::shared_ptr<LogFilter> filter);
  void remove_global_filter(const std::shared_ptr<LogFilter>& filter);
  void clear_global_filters();
  bool apply_global_filters(LogRecord& record) const;

  void set_disable_level(LogLevel level) noexcept {
    disable_level_.store(level, std::memory_order_release);
  }
  LogLevel disable_level() const noexcept {
    return disable_level_.load(std::memory_order_acquire);
  }

  // Настраивает форматтеры, обработчики и логгеры из JSON-словаря (формат Python dictConfig).
  void configure_from_json(const pcp::Json& config);

  // Сбрасывает буферы и закрывает все зарегистрированные обработчики.
  void shutdown();

  // Сбрасывает состояние реестра для изолированных модульных тестов.
  void reset_for_testing();

  double process_start_time_sec() const noexcept { return process_start_time_sec_; }

 private:
  LogManager();
  ~LogManager();
  LogManager(const LogManager&) = delete;
  LogManager& operator=(const LogManager&) = delete;

  void fixup_parents_locked(const std::shared_ptr<Logger>& logger);
  void fixup_children_locked(const std::shared_ptr<Logger>& new_parent);
  std::shared_ptr<Logger> find_parent_locked(const std::string& name) const;

  mutable std::mutex mutex_;
  std::shared_ptr<Logger> root_;
  std::unordered_map<std::string, std::shared_ptr<Logger>> loggers_;
  std::vector<std::shared_ptr<LogFilter>> global_filters_;
  std::vector<std::shared_ptr<LogHandler>> managed_handlers_;
  std::atomic<LogLevel> disable_level_{LogLevel::NOTSET};
  double process_start_time_sec_{0.0};
};

// Удобные функции верхнего уровня, зеркалящие logging.getLogger и synapse.logging.
std::shared_ptr<Logger> root_logger();
std::shared_ptr<Logger> get_logger(const std::string& name);
std::shared_ptr<ExplicitlyConfiguredLogger> get_explicitly_configured_logger(
    const std::string& name);
std::shared_ptr<Logger> issue9533_logger();

}  // namespace pcp::logging
