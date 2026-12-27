#pragma once

// Базовая инфраструктура запуска приложений и воркеров PCP Server:
// проверка ошибок bind(), реестр SIGHUP-обработчиков, sdnotify, Sentry-хуки,
// перенаправление stdio в логи, управление лимитами ресурсов/GC, команды
// запуска реактора и HTTP/TLS/UNIX/метрик/manhole-слушателей.
// Перевод synapse/app/__init__.py и synapse/app/_base.py (Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/config/base.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/config/ops_observability.hpp"
#include "pcp/config/server.hpp"
#include "pcp/config/workers.hpp"
#include "pcp/http/site.hpp"
#include "pcp/logging/context.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/metrics/system_metrics.hpp"
#include "pcp/util/caches/lrucache.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/system_utils.hpp"
#include "pcp/version.hpp"

#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp {
class HomeServer;
}  // namespace pcp

namespace pcp::app {

// ============================================================================
// Исключение ошибки запуска слушателя (перевод ListenerException из _base.py)
// ============================================================================

class ListenerException : public std::runtime_error {
 public:
  explicit ListenerException(const config::ListenerConfig& listener_config);

  [[nodiscard]] const config::ListenerConfig& listener_config() const noexcept {
    return listener_config_;
  }

 private:
  static std::string build_message(
      const config::ListenerConfig& listener_config);

  config::ListenerConfig listener_config_;
};

// ============================================================================
// Проверка ошибок bind (synapse/app/__init__.py:check_bind_error)
// ============================================================================

// Проверяет исключение, возникшее при попытке bind на address.
// Если address == "0.0.0.0" и в bind_addresses присутствует "::", выводит
// предупреждение и подавляет ошибку; иначе пробрасывает исходное исключение.
void check_bind_error(const std::exception& e,
                      std::string_view address,
                      const std::vector<std::string>& bind_addresses);

// ============================================================================
// Реестр SIGHUP-обработчиков по instance_id хоумсервера
// (перевод _instance_id_to_sighup_callbacks_map, register_sighup, unregister_sighups)
// ============================================================================

// Регистрирует callback, вызываемый по SIGHUP для указанного instance_id.
void register_sighup(std::string instance_id, std::function<void()> callback);

// Регистрирует callback с привязкой к хоумсерверу (в контексте LoggingContext("sighup")).
void register_sighup(HomeServer& hs, std::function<void()> callback);

// Удаляет все SIGHUP-обработчики, связанные с данным instance_id.
void unregister_sighups(const std::string& homeserver_instance_id);

// Возвращает текущее количество зарегистрированных SIGHUP-обработчиков для instance_id.
[[nodiscard]] std::size_t sighup_callback_count(
    const std::string& homeserver_instance_id);

// Немедленно запускает все SIGHUP-обработчики (приоритетно по instance_id).
void dispatch_sighup_callbacks();

// Устанавливает системный обработчик SIGHUP (идемпотентно, с безопасным
// отложенным выполнением через флаг-триггер и опциональным hook-вызовом).
void setup_sighup_handling();

// Сбрасывает флаг инициализации SIGHUP для модульных тестов.
void reset_sighup_handling_for_testing() noexcept;

// SIGHUP-обработчик перезагрузки TLS-сертификата с диска (refresh_certificate).
void refresh_certificate(HomeServer& hs);

// SIGHUP-обработчик перезагрузки секции caches (reload_cache_config).
void reload_cache_config(const config::HomeServerConfig& config);

// ============================================================================
// Команды запуска процесса и реактора
// ============================================================================

// Параметры запуска реактора (аналог аргументов start_reactor в _base.py).
struct StartReactorOptions {
  std::string appname = "synapse-homeserver";
  std::int64_t soft_file_limit = 0;
  std::optional<std::tuple<int, int, int>> gc_thresholds = std::nullopt;
  std::optional<std::tuple<double, double, double>> gc_min_intervals =
      std::nullopt;
  std::optional<std::string> pid_file = std::nullopt;
  bool daemonize = false;
  bool print_pidfile = false;
  std::shared_ptr<pcp::logging::Logger> logger = nullptr;
  // Команда, запускающая блокирующий цикл событий (по умолчанию ожидание
  // до сигнала остановки через run_reactor_until_stopped()).
  std::function<void()> run_command;
};

// Запускает основной процесс реактора: настраивает лимиты, GC, daemonize и
// выполняет run_command внутри PreserveLoggingContext.
void start_reactor(const StartReactorOptions& opts);

// Обёртка запуска реактора для воркера с настройками из секции worker.
void start_worker_reactor(const std::string& appname,
                          const config::HomeServerConfig& config,
                          std::function<void()> run_command = {});

// Запрашивает остановку текущего запущенного цикла реактора.
void request_reactor_stop();

// Сбрасывает флаг остановки реактора (для тестов).
void reset_reactor_stop_for_testing() noexcept;

// ============================================================================
// Диагностика запуска и перенаправление stdio
// ============================================================================

// Выводит сообщение об ошибке в обрамлении из символов '*' в stderr и завершает
// процесс с кодом 1 (перевод quit_with_error из _base.py).
[[noreturn]] void quit_with_error(std::string_view error_string);

// Логирует исключение инициализации и вызывает quit_with_error.
[[noreturn]] void handle_startup_exception(const std::exception& e);

// Перенаправляет stdout/stderr в подсистему логирования.
void redirect_stdio_to_logs();

// ============================================================================
// Отложенные стартовые callback'и (register_start / start)
// ============================================================================

// Регистрирует callback, который будет вызван после запуска реактора.
// При исключении callback'а ошибка логируется/печатается и процесс завершается.
void register_start(HomeServer& hs, std::function<void()> callback);

// Выполняет все зарегистрированные стартовые callback'и.
void run_registered_start_callbacks();

// Очищает список зарегистрированных стартовых callback'и (для тестов).
void clear_registered_start_callbacks_for_testing() noexcept;

// Общий запуск работающего сервера/воркера (перевод _base.start).
// Запускает слушатели, TLS-контекст, OIDC-метаданные, модули, фоновые задачи,
// настраивает Sentry и sdnotify.
void start(HomeServer& hs, bool freeze = true);

// ============================================================================
// Sentry и systemd sdnotify
// ============================================================================

// Инициализирует интеграцию с Sentry, если она включена в конфигурации.
void setup_sentry(HomeServer& hs);

// Отправляет состояние в systemd через NOTIFY_SOCKET (если переменная задана).
void sdnotify(std::string_view state);

// Регистрирует хуки жизненного цикла процесса в systemd (READY=1/MAINPID).
void setup_sdnotify(HomeServer& hs);

// Задаёт путь NOTIFY_SOCKET для изолированных тестов (std::nullopt отключает).
void set_sdnotify_sockaddr_for_testing(
    std::optional<std::string> sockaddr) noexcept;

// ============================================================================
// Лимиты HTTP-запросов
// ============================================================================

// Возвращает максимально допустимый размер тела входящего HTTP-запроса
// (MAX_REQUEST_SIZE или media.max_upload_size, если media repo активен).
[[nodiscard]] std::size_t max_request_body_size(
    const config::HomeServerConfig& config);

// ============================================================================
// Низкоуровневое создание HTTP/TLS/TCP/UNIX/метрик/manhole-слушателей
// ============================================================================

// Запускает HTTP/TLS/UNIX SynapseSite по конфигурации слушателя.
// Выбрасывает ListenerException при ошибке привязки/запуска и останавливает site.
[[nodiscard]] std::shared_ptr<http::SynapseSite> listen_http(
    HomeServer& hs,
    const config::ListenerConfig& listener_config,
    std::shared_ptr<http::HttpResource> root_resource,
    const std::string& version_string,
    std::size_t max_request_body_size,
    std::shared_ptr<crypto::ServerContextFactory> context_factory);

// Запускает TCP-слушатель (вспомогательный интерфейс из _base.listen_tcp).
// Возвращает количество привязанных сокетов (0 при подавленной ошибке 0.0.0.0).
[[nodiscard]] std::size_t listen_tcp(
    const std::vector<std::string>& bind_addresses,
    int port,
    const std::function<void(int)>& on_socket);

// Запускает TLS-over-TCP слушатель (перевод listen_ssl).
[[nodiscard]] std::size_t listen_ssl(
    const std::vector<std::string>& bind_addresses,
    int port,
    const std::function<void(int)>& on_socket);

// Запускает UNIX-сокет слушатель (перевод listen_unix).
[[nodiscard]] std::size_t listen_unix(
    const std::string& path,
    int mode,
    const std::function<void(int)>& on_socket);

// Запускает отдельный сервер метрик Prometheus на указанных адресах/порту.
struct MetricsListenerHandle {
  std::uint16_t port = 0;
  std::function<void()> stop;
};

[[nodiscard]] std::vector<MetricsListenerHandle> listen_metrics(
    const std::vector<std::string>& bind_addresses,
    int port);

// Запускает отладочный manhole-слушатель (перевод listen_manhole).
[[nodiscard]] std::vector<MetricsListenerHandle> listen_manhole(
    const std::vector<std::string>& bind_addresses,
    int port,
    const config::ManholeConfig& manhole_settings,
    std::map<std::string, std::string> manhole_globals = {});

// ============================================================================
// Загрузка зависимостей и проверка окружения (synapse/app/__init__.py)
// ============================================================================

// Проверяет корректность конфигурации зависимостей во время выполнения.
// Возвращает пустой вектор (проблем нет) либо список строк с описанием ошибок.
[[nodiscard]] std::vector<std::string> check_requirements();

}  // namespace pcp::app
