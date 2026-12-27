#pragma once

#include "pcp/pch.hpp"
#include "pcp/util/clock.hpp"

namespace pcp::util {

// Настройки ограничения частоты входящих запросов федерации
// (перевод FederationRatelimitSettings из synapse/config/ratelimiting.py).
struct FederationRateLimitConfig {
  // Размер скользящего окна учёта запросов в миллисекундах.
  int64_t window_size = 1000;
  // Количество запросов в окне, после превышения которого запрос усыпляется.
  size_t sleep_limit = 10;
  // Длительность задержки усыпляемого запроса в миллисекундах.
  int64_t sleep_delay = 500;
  // Максимальное число ожидающих (спящих + в очереди) запросов до отклонения с 429.
  size_t reject_limit = 50;
  // Максимальное количество одновременно обрабатываемых запросов от одного хоста.
  size_t concurrent = 3;

  bool operator==(const FederationRateLimitConfig&) const = default;

  pcp::Json to_json() const;
  static FederationRateLimitConfig from_json(const pcp::Json& j);
};

using FederationRatelimitSettings = FederationRateLimitConfig;

// Автономное исключение превышения лимита запросов (аналог LimitExceededError, HTTP 429).
class RateLimitExceededError : public std::runtime_error {
 public:
  RateLimitExceededError(std::string limiter_name, int64_t retry_after_ms);

  int http_status() const noexcept { return 429; }
  const std::string& errcode() const noexcept { return errcode_; }
  const std::string& limiter_name() const noexcept { return limiter_name_; }
  int64_t retry_after_ms() const noexcept { return retry_after_ms_; }

 private:
  std::string errcode_ = "M_LIMIT_EXCEEDED";
  std::string limiter_name_;
  int64_t retry_after_ms_ = 0;
};

// Гистограмма времени ожидания в очереди (границы бакетов из synapse/util/ratelimitutils.py).
struct RateLimitHistogram {
  static constexpr std::array<double, 13> BUCKET_BOUNDS = {
      0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5,
      0.75,  1.0,  2.5,   5.0,  10.0, 20.0,
  };

  // 13 конечных бакетов + 1 бакет для "+Inf".
  std::array<uint64_t, 14> bucket_counts{};
  uint64_t count = 0;
  double sum = 0.0;

  void observe(double seconds) noexcept;
  pcp::Json to_json() const;
};

// Снимок метрик конкретного экземпляра FederationRateLimiter.
struct RateLimiterMetricsSnapshot {
  uint64_t sleep_count = 0;
  uint64_t reject_count = 0;
  size_t sleep_affected_hosts = 0;
  size_t reject_affected_hosts = 0;
  RateLimitHistogram queue_wait_seconds;

  pcp::Json to_json() const;
};

namespace detail {
struct RateLimitWaitEntry;
struct RateLimiterMetricsState;
}  // namespace detail

// RAII-охранник одного входящего запроса федерации.
// Поддерживает как синхронное ожидание (wait()), так и неблокирующий режим (is_ready()/on_ready()).
class RateLimitGuard {
 public:
  RateLimitGuard() = default;
  RateLimitGuard(std::string host,
                 uint64_t request_id,
                 std::shared_ptr<detail::RateLimitWaitEntry> wait_entry,
                 std::function<void()> on_exit);
  ~RateLimitGuard() noexcept;

  RateLimitGuard(const RateLimitGuard&) = delete;
  RateLimitGuard& operator=(const RateLimitGuard&) = delete;
  RateLimitGuard(RateLimitGuard&& other) noexcept;
  RateLimitGuard& operator=(RateLimitGuard&& other) noexcept;

  // Возвращает true, если запрос допущен к обработке.
  bool is_ready() const;

  // Возвращает true, если ожидание было отменено (например, при досрочном освобождении или shutdown).
  bool is_cancelled() const;

  // Блокирует текущий поток до допуска запроса (немедленно возвращается, если уже is_ready()).
  // Бросает std::runtime_error, если ожидание было отменено.
  void wait();

  // Ожидает допуска запроса не дольше timeout. Возвращает true при допуске.
  bool wait_for(std::chrono::milliseconds timeout);

  // Регистрирует колбэк, вызываемый при допуске запроса (или немедленно, если уже готов).
  void on_ready(std::function<void()> callback);

  // Досрочно освобождает слот обработки (эквивалент выхода из контекстного менеджера).
  void release() noexcept;

  uint64_t request_id() const noexcept { return request_id_; }
  const std::string& host() const noexcept { return host_; }

 private:
  std::string host_;
  uint64_t request_id_ = 0;
  std::shared_ptr<detail::RateLimitWaitEntry> wait_entry_;
  std::function<void()> on_exit_;
  bool released_ = true;
};

// Ограничитель запросов для одного удалённого хоста
// (перевод _PerHostRatelimiter из synapse/util/ratelimitutils.py).
class PerHostRateLimiter {
 public:
  PerHostRateLimiter(
      std::string host,
      std::string our_server_name,
      Clock& clock,
      const FederationRateLimitConfig& config,
      std::optional<std::string> metrics_name = std::nullopt,
      std::shared_ptr<detail::RateLimiterMetricsState> shared_metrics = nullptr);
  ~PerHostRateLimiter();

  PerHostRateLimiter(const PerHostRateLimiter&) = delete;
  PerHostRateLimiter& operator=(const PerHostRateLimiter&) = delete;

  // Регистрирует входящий запрос; при переполнении бросает RateLimitExceededError.
  RateLimitGuard ratelimit();

  // Превышен ли порог reject_limit по числу спящих и стоящих в очереди запросов.
  bool should_reject() const;

  // Превышен ли порог sleep_limit по числу запросов в текущем скользящем окне.
  bool should_sleep() const;

  size_t sleeping_count() const;
  size_t queued_count() const;
  size_t processing_count() const;
  size_t recent_request_count() const;
  const std::string& host() const noexcept;

 private:
  struct State;

  static void enqueue_or_admit_locked(
      const std::shared_ptr<State>& state,
      uint64_t request_id,
      const std::shared_ptr<detail::RateLimitWaitEntry>& entry,
      std::function<void()>& callback_to_invoke);

  static void on_exit_request(const std::shared_ptr<State>& state,
                              uint64_t request_id);

  std::shared_ptr<State> state_;
};

// Ограничитель частоты входящих запросов федерации по хостам-источникам
// (перевод FederationRateLimiter из synapse/util/ratelimitutils.py).
class FederationRateLimiter {
 public:
  FederationRateLimiter(
      std::string our_server_name,
      Clock& clock,
      FederationRateLimitConfig config = {},
      std::optional<std::string> metrics_name = std::nullopt);
  ~FederationRateLimiter();

  FederationRateLimiter(const FederationRateLimiter&) = delete;
  FederationRateLimiter& operator=(const FederationRateLimiter&) = delete;

  // Применяет rate-limiting к входящему запросу от хоста origin.
  // При превышении reject_limit бросает RateLimitExceededError (HTTP 429).
  RateLimitGuard ratelimit(const std::string& host);

  // Количество хостов, у которых сейчас активен режим усыпления/отклонения.
  size_t sleep_affected_hosts() const;
  size_t reject_affected_hosts() const;

  // Возвращает снимок всех счётчиков и гистограммы данного ограничителя.
  RateLimiterMetricsSnapshot metrics() const;

  // Возвращает ограничитель конкретного хоста (или nullptr, если хост ещё не встречался).
  std::shared_ptr<PerHostRateLimiter> get_host_limiter(
      const std::string& host) const;

  const std::string& our_server_name() const noexcept {
    return our_server_name_;
  }
  const std::optional<std::string>& metrics_name() const noexcept {
    return metrics_name_;
  }
  const FederationRateLimitConfig& config() const noexcept { return config_; }

  // Агрегированные метрики по всем живым экземплярам с непустым metrics_name
  // (аналог sleep_affected_hosts_gauge / reject_affected_hosts_gauge в ratelimitutils.py).
  // Ключ отображения: (metrics_name, our_server_name).
  static std::map<std::pair<std::string, std::string>, size_t>
  get_all_sleep_affected_hosts();

  static std::map<std::pair<std::string, std::string>, size_t>
  get_all_reject_affected_hosts();

 private:
  std::string our_server_name_;
  Clock* clock_ = nullptr;
  FederationRateLimitConfig config_{};
  std::optional<std::string> metrics_name_;
  std::shared_ptr<detail::RateLimiterMetricsState> metrics_state_;

  mutable std::mutex hosts_mutex_;
  std::unordered_map<std::string, std::shared_ptr<PerHostRateLimiter>>
      ratelimiters_;
};

}  // namespace pcp::util
