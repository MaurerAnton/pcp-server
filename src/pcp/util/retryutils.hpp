#pragma once

#include "pcp/pch.hpp"
#include "pcp/util/clock.hpp"

#include <exception>
#include <type_traits>

namespace pcp::util {

// Значения конфигурации по умолчанию из synapse/config/federation.py.
inline constexpr int64_t DEFAULT_MIN_RETRY_INTERVAL_MS = 10LL * 60 * 1000;
inline constexpr double DEFAULT_RETRY_MULTIPLIER = 2.0;
inline constexpr int64_t DEFAULT_MAX_RETRY_INTERVAL_MS =
    7LL * 24 * 60 * 60 * 1000;
inline constexpr int64_t MAX_RETRY_INTERVAL_HARD_LIMIT_MS = (1LL << 62);

// Диапазон случайного джиттера из synapse/util/retryutils.py.
inline constexpr double RETRY_JITTER_MIN = 0.8;
inline constexpr double RETRY_JITTER_MAX = 1.4;

// Информация о текущих таймингах повторных попыток для удалённого сервера
// (перевод DestinationRetryTimings из synapse/storage/databases/main/transactions.py).
struct DestinationRetryTimings {
  // Время первой неудачной попытки связи с удалённым сервером (мс с эпохи Unix).
  int64_t failure_ts = 0;
  // Время последней неудачной попытки (мс с эпохи Unix).
  int64_t retry_last_ts = 0;
  // Интервал ожидания до следующей попытки (мс).
  int64_t retry_interval = 0;

  bool operator==(const DestinationRetryTimings&) const = default;

  pcp::Json to_json() const;
  static DestinationRetryTimings from_json(const pcp::Json& j);
};

// Конфигурация экспоненциального backoff для федерации.
struct RetryConfig {
  int64_t destination_min_retry_interval_ms = DEFAULT_MIN_RETRY_INTERVAL_MS;
  double destination_retry_multiplier = DEFAULT_RETRY_MULTIPLIER;
  int64_t destination_max_retry_interval_ms = DEFAULT_MAX_RETRY_INTERVAL_MS;

  pcp::Json to_json() const;
  static RetryConfig from_json(const pcp::Json& j);
};

// Исключение: сервер находится в периоде backoff и повторная попытка пока не выполняется
// (перевод NotRetryingDestination из synapse/util/retryutils.py).
class NotRetryingDestination : public std::runtime_error {
 public:
  NotRetryingDestination(int64_t retry_last_ts, int64_t retry_interval,
                         std::string destination);

  int64_t retry_last_ts() const noexcept { return retry_last_ts_; }
  int64_t retry_interval() const noexcept { return retry_interval_; }
  const std::string& destination() const noexcept { return destination_; }

 private:
  int64_t retry_last_ts_ = 0;
  int64_t retry_interval_ = 0;
  std::string destination_;
};

// Автономное исключение с HTTP-кодом статуса (заменяет зависимость от CodeMessageException
// без создания циклической зависимости на pcp/api/errors.hpp).
class HttpCodeException : public std::runtime_error {
 public:
  HttpCodeException(int code, std::string message);

  int code() const noexcept { return code_; }
  const std::string& message() const noexcept { return message_; }

 private:
  int code_ = 500;
  std::string message_;
};

// Абстрактное хранилище таймингов повторных попыток (аналог методов DataStore).
class RetryTimingsStore {
 public:
  virtual ~RetryTimingsStore() = default;

  virtual std::optional<DestinationRetryTimings> get_destination_retry_timings(
      const std::string& destination) = 0;

  virtual std::unordered_map<std::string,
                             std::optional<DestinationRetryTimings>>
  get_destination_retry_timings_batch(
      const std::vector<std::string>& destinations);

  virtual void set_destination_retry_timings(
      const std::string& destination,
      std::optional<int64_t> failure_ts,
      int64_t retry_last_ts,
      int64_t retry_interval) = 0;
};

// Потокобезопасная реализация RetryTimingsStore в памяти с точной семантикой upsert из Synapse.
class InMemoryRetryTimingsStore final : public RetryTimingsStore {
 public:
  std::optional<DestinationRetryTimings> get_destination_retry_timings(
      const std::string& destination) override;

  std::unordered_map<std::string, std::optional<DestinationRetryTimings>>
  get_destination_retry_timings_batch(
      const std::vector<std::string>& destinations) override;

  void set_destination_retry_timings(
      const std::string& destination,
      std::optional<int64_t> failure_ts,
      int64_t retry_last_ts,
      int64_t retry_interval) override;

  void clear();
  size_t size() const;

 private:
  struct Row {
    std::optional<int64_t> failure_ts;
    int64_t retry_last_ts = 0;
    int64_t retry_interval = 0;
  };

  mutable std::mutex mutex_;
  std::unordered_map<std::string, Row> rows_;
};

using RemoteServerUpCallback = std::function<void(const std::string&)>;
using BackgroundRunner =
    std::function<void(const std::string& name, std::function<void()> fn)>;
using ExceptionCodeExtractor =
    std::function<std::optional<int>(std::exception_ptr)>;

// Проверяет, считается ли HTTP-код «допустимой» ошибкой приложения (не требующей backoff).
bool is_valid_error_code(int status_code,
                         bool backoff_on_404 = false,
                         bool backoff_on_all_error_codes = false) noexcept;

// Вычисляет следующий интервал экспоненциального backoff с джиттером [0.8, 1.4].
int64_t calculate_next_retry_interval(
    int64_t current_retry_interval_ms,
    const RetryConfig& config,
    std::optional<double> jitter_override = std::nullopt);

// Параметры создания ограничителя повторных попыток.
struct RetryLimiterOptions {
  std::string destination;
  std::string our_server_name;
  Clock* clock = nullptr;
  RetryTimingsStore* store = nullptr;
  RetryConfig config{};
  bool ignore_backoff = false;
  bool backoff_on_404 = false;
  bool backoff_on_all_error_codes = false;
  RemoteServerUpCallback on_notify_remote_server_up{};
  RemoteServerUpCallback on_replication_remote_server_up{};
  BackgroundRunner background_runner{};
  ExceptionCodeExtractor exception_code_extractor{};
};

// Контекстный ограничитель повторных попыток для удалённого сервера
// (перевод RetryDestinationLimiter из synapse/util/retryutils.py).
class RetryDestinationLimiter {
 public:
  // RAII-охранник области запроса (аналог `with limiter:` в Python).
  class Scope {
   public:
    explicit Scope(RetryDestinationLimiter& limiter);
    ~Scope();

    Scope(const Scope&) = delete;
    Scope& operator=(const Scope&) = delete;
    Scope(Scope&& other) noexcept;
    Scope& operator=(Scope&& other) noexcept;

    void finish_success();
    void finish_http_error(int status_code, const std::string& error_desc = "");
    void finish_failure(const std::string& error_desc = "");

   private:
    RetryDestinationLimiter* limiter_ = nullptr;
    int initial_uncaught_ = 0;
    bool finished_ = false;
  };

  RetryDestinationLimiter(
      std::string destination,
      std::string our_server_name,
      Clock& clock,
      RetryTimingsStore& store,
      std::optional<int64_t> failure_ts,
      int64_t retry_interval,
      RetryConfig config = {},
      bool backoff_on_404 = false,
      bool backoff_on_failure = true,
      bool backoff_on_all_error_codes = false,
      RemoteServerUpCallback on_notify_remote_server_up = {},
      RemoteServerUpCallback on_replication_remote_server_up = {},
      BackgroundRunner background_runner = {},
      ExceptionCodeExtractor exception_code_extractor = {});

  // Выполняет fn и автоматически фиксирует успех, HTTP-ошибку или сбой соединения.
  template <typename Fn>
  decltype(auto) execute(Fn&& fn) {
    try {
      if constexpr (std::is_void_v<std::invoke_result_t<Fn>>) {
        std::invoke(std::forward<Fn>(fn));
        record_success();
        return;
      } else {
        auto result = std::invoke(std::forward<Fn>(fn));
        record_success();
        return result;
      }
    } catch (...) {
      record_exception(std::current_exception());
      throw;
    }
  }

  // Возвращает RAII-охранник области выполнения запроса.
  Scope enter() { return Scope(*this); }

  // Явная фиксация исходов запроса.
  void record_success();
  void record_http_error(int status_code, const std::string& error_desc = "");
  void record_failure(const std::string& error_desc = "");
  void record_exception(std::exception_ptr eptr);

  const std::string& destination() const noexcept { return destination_; }
  const std::string& our_server_name() const noexcept {
    return our_server_name_;
  }
  std::optional<int64_t> failure_ts() const noexcept { return failure_ts_; }
  int64_t retry_interval() const noexcept { return retry_interval_; }
  bool backoff_on_404() const noexcept { return backoff_on_404_; }
  bool backoff_on_failure() const noexcept { return backoff_on_failure_; }
  bool backoff_on_all_error_codes() const noexcept {
    return backoff_on_all_error_codes_;
  }
  const RetryConfig& config() const noexcept { return config_; }

 private:
  void finish_request(bool success, bool valid_err_code,
                      const std::string& error_desc);

  std::string destination_;
  std::string our_server_name_;
  Clock* clock_ = nullptr;
  RetryTimingsStore* store_ = nullptr;
  std::optional<int64_t> failure_ts_;
  int64_t retry_interval_ = 0;
  RetryConfig config_{};
  bool backoff_on_404_ = false;
  bool backoff_on_failure_ = true;
  bool backoff_on_all_error_codes_ = false;
  RemoteServerUpCallback on_notify_remote_server_up_;
  RemoteServerUpCallback on_replication_remote_server_up_;
  BackgroundRunner background_runner_;
  ExceptionCodeExtractor exception_code_extractor_;
};

// Псевдоним класса для удобства интеграции.
using RetryLimiter = RetryDestinationLimiter;

// Проверяет, готов ли destination к повторной попытке; при активном backoff
// бросает NotRetryingDestination, иначе возвращает RetryDestinationLimiter.
RetryDestinationLimiter get_retry_limiter(const RetryLimiterOptions& options);

// Удобная перегрузка для прямого вызова без заполнения структуры RetryLimiterOptions.
RetryDestinationLimiter get_retry_limiter(
    const std::string& destination,
    const std::string& our_server_name,
    Clock& clock,
    RetryTimingsStore& store,
    bool ignore_backoff = false,
    const RetryConfig& config = {},
    bool backoff_on_404 = false,
    bool backoff_on_all_error_codes = false,
    RemoteServerUpCallback on_notify_remote_server_up = {},
    RemoteServerUpCallback on_replication_remote_server_up = {},
    BackgroundRunner background_runner = {},
    ExceptionCodeExtractor exception_code_extractor = {});

// Фильтрует список серверов, оставляя только доступные либо готовые к повтору
// в течение ближайших retry_due_within_ms миллисекунд.
std::vector<std::string> filter_destinations_by_retry_limiter(
    const std::vector<std::string>& destinations,
    const Clock& clock,
    RetryTimingsStore& store,
    int64_t retry_due_within_ms = 0);

}  // namespace pcp::util
