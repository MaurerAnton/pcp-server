#pragma once

// Сбор и периодическая отправка анонимизированной статистики работы сервера
// (phone home stats), а также обновление Prometheus-метрик MAU и числа
// активных (не деактивированных) пользователей.
// Полный перевод synapse/app/phone_stats_home.py (Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include "pcp/metrics/metrics.hpp"

#include <chrono>
#include <cstdint>
#include <optional>
#include <vector>

namespace pcp {
class HomeServer;
}  // namespace pcp

namespace pcp::app {

// ============================================================================
// Интервалы планирования задач статистики (synapse/app/phone_stats_home.py)
// ============================================================================

// Ждём 5 минут перед первой отправкой статистики, т.к. сервер может быть
// нагружен в первые минуты после старта.
inline constexpr auto INITIAL_DELAY_BEFORE_FIRST_PHONE_HOME =
    std::chrono::minutes(5);

// Статистика отправляется каждые 3 часа.
inline constexpr auto PHONE_HOME_INTERVAL = std::chrono::hours(3);

// Пересчитываем synapse_non_deactivated_user_count и MAU каждые 5 минут.
inline constexpr auto COUNT_USERS_INTERVAL = std::chrono::minutes(5);

// ============================================================================
// Снимок потребления ресурсов процесса (замена resource.struct_rusage)
// ============================================================================

struct ProcessUsageSample {
  std::int64_t timestamp_sec = 0;
  double user_time_sec = 0.0;
  double system_time_sec = 0.0;
  std::int64_t max_rss = 0;

  [[nodiscard]] bool operator==(const ProcessUsageSample&) const = default;
};

// Снимает текущее состояние getrusage(RUSAGE_SELF) с заданной меткой времени.
[[nodiscard]] ProcessUsageSample capture_process_usage(
    std::int64_t timestamp_sec);

// ============================================================================
// Prometheus Gauges контроля MAU и числа пользователей
// (синглтоны Мейерса для исключения SIOF)
// ============================================================================

// synapse_admin_mau_current{server_name=...}
[[nodiscard]] pcp::metrics::Gauge& current_mau_gauge();

// synapse_admin_mau_current_mau_by_service{app_service=..., server_name=...}
[[nodiscard]] pcp::metrics::Gauge& current_mau_by_service_gauge();

// synapse_admin_mau_max{server_name=...}
[[nodiscard]] pcp::metrics::Gauge& max_mau_gauge();

// synapse_admin_mau_registered_reserved_users{server_name=...}
[[nodiscard]] pcp::metrics::Gauge& registered_reserved_users_mau_gauge();

// synapse_non_deactivated_user_count{app_service=..., server_name=...}
[[nodiscard]] pcp::metrics::Gauge& user_count_gauge();

// ============================================================================
// Управление временем старта сервера и отправка статистики
// ============================================================================

// Фиксирует момент старта указанного экземпляра HomeServer (в секундах Unix)
// для расчёта поля uptime_seconds (используется при старте и в тестах).
void set_homeserver_start_time(const HomeServer& hs, std::int64_t start_ts_sec);

// Возвращает зафиксированный момент старта HomeServer, если он был задан.
[[nodiscard]] std::optional<std::int64_t> get_homeserver_start_time(
    const HomeServer& hs);

// Собирает статистику производительности, пользователей, комнат, E2EE, кэшей,
// версии БД и уровня логирования в `stats`, после чего отправляет JSON методом
// PUT на `config.metrics.report_stats_endpoint`.
void phone_stats_home(
    HomeServer& hs,
    pcp::Json& stats,
    std::vector<ProcessUsageSample>* stats_process = nullptr);

// Запускает все фоновые задачи сбора и отправки статистики:
// - generate_user_daily_visits (каждые 5 минут);
// - reap_monthly_active_users (сразу и каждый час);
// - generate_monthly_active_users (если включён limit_usage_by_mau или mau_stats_only);
// - generate_non_deactivated_user_count (если включён enable_metrics);
// - phone_stats_home (если включён report_stats).
void start_phone_stats_home(HomeServer& hs);

}  // namespace pcp::app
