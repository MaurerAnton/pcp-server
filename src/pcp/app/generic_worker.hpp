#pragma once

// Процесс универсального воркера PCP Server (GenericWorkerServer):
// конфигурация и запуск HTTP/manhole/metrics слушателей воркера,
// подключение репликации и точка входа generic_worker_main().
// Полный перевод synapse/app/generic_worker.py (Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include "pcp/app/app_base.hpp"
#include "pcp/config/base.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/config/server.hpp"
#include "pcp/config/workers.hpp"
#include "pcp/http/server.hpp"
#include "pcp/http/site.hpp"
#include "pcp/server.hpp"
#include "pcp/util/clock.hpp"

#include <array>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <ostream>
#include <string>
#include <string_view>
#include <vector>

namespace pcp::app {

// ============================================================================
// Список поддерживаемых значений worker_app (включая устаревшие псевдонимы)
// ============================================================================

inline constexpr std::array<std::string_view, 11> ALLOWED_WORKER_APPS = {
    "synapse.app.appservice",
    "synapse.app.client_reader",
    "synapse.app.event_creator",
    "synapse.app.federation_reader",
    "synapse.app.federation_sender",
    "synapse.app.frontend_proxy",
    "synapse.app.generic_worker",
    "synapse.app.media_repository",
    "synapse.app.pusher",
    "synapse.app.synchrotron",
    "synapse.app.user_dir",
};

// Проверяет, входит ли имя приложения воркера в список поддерживаемых.
[[nodiscard]] bool is_supported_worker_app(std::string_view worker_app) noexcept;

// Преобразует WorkerListenerConfig в унифицированный config::ListenerConfig.
[[nodiscard]] config::ListenerConfig to_listener_config(
    const config::WorkerListenerConfig& worker_listener);

// ============================================================================
// GenericWorkerServer (перевод synapse/app/generic_worker.py:GenericWorkerServer)
// ============================================================================

class GenericWorkerServer final : public pcp::HomeServer {
 public:
  explicit GenericWorkerServer(
      std::shared_ptr<config::HomeServerConfig> config,
      std::shared_ptr<util::Clock> clock = nullptr);

  explicit GenericWorkerServer(
      std::unique_ptr<config::HomeServerConfig> config,
      std::shared_ptr<util::Clock> clock = nullptr);

  ~GenericWorkerServer() = default;

  GenericWorkerServer(const GenericWorkerServer&) = delete;
  GenericWorkerServer& operator=(const GenericWorkerServer&) = delete;

  // Строит карту HTTP-ресурсов для HTTP-слушателя воркера
  // (/health, /_synapse/admin, client, federation, media, openid, keys,
  // metrics, replication и веб-ресурсы модулей).
  [[nodiscard]] std::map<std::string, std::shared_ptr<http::HttpResource>>
  configure_listener_resources(
      const config::WorkerListenerConfig& listener_config);

  [[nodiscard]] std::map<std::string, std::shared_ptr<http::HttpResource>>
  configure_listener_resources(const config::ListenerConfig& listener_config);

  // Создаёт и запускает HTTP-слушатель воркера.
  void listen_http(const config::WorkerListenerConfig& listener_config);
  void listen_http(const config::ListenerConfig& listener_config);

  // Запускает все настроенные worker_listeners (http/manhole/metrics) и
  // инициирует подключение к репликации через ReplicationCommandHandler.
  void start_listening();

 private:
  std::vector<std::function<void()>> listener_stops_;
};

// ============================================================================
// Компонуемые функции жизненного цикла и точка входа воркера
// ============================================================================

// Разбирает CLI-аргументы и загружает конфигурацию воркера (без генерации).
// При ConfigError печатает ошибку в err и завершает процесс с кодом 1.
[[nodiscard]] std::unique_ptr<config::HomeServerConfig> load_worker_config(
    const std::vector<std::string>& argv_options,
    std::ostream& err = std::cerr);

// Создаёт экземпляр GenericWorkerServer; выбрасывает ConfigError при
// отсутствующем или неподдерживаемом worker_app.
[[nodiscard]] std::unique_ptr<GenericWorkerServer> create_generic_worker(
    std::shared_ptr<config::HomeServerConfig> config,
    std::shared_ptr<util::Clock> clock = nullptr);

// Настраивает логирование (use_worker_options=true), трассировщик, вызывает
// hs.setup() и гарантирует запуск replication_streamer.
void setup(GenericWorkerServer& hs);

// Запускает воркер после старта реактора.
void start(GenericWorkerServer& hs, bool freeze = true);

// Главная точка входа процесса generic_worker.
int generic_worker_main(const std::vector<std::string>& argv);
int generic_worker_main(int argc, char* const* argv);

// Пространство имён с точными именами функций из synapse/app/generic_worker.py.
namespace generic_worker {

[[nodiscard]] inline std::unique_ptr<config::HomeServerConfig> load_config(
    const std::vector<std::string>& argv_options,
    std::ostream& err = std::cerr) {
  return load_worker_config(argv_options, err);
}

[[nodiscard]] inline std::unique_ptr<GenericWorkerServer> create_homeserver(
    std::shared_ptr<config::HomeServerConfig> config,
    std::shared_ptr<util::Clock> clock = nullptr) {
  return create_generic_worker(std::move(config), std::move(clock));
}

inline void setup(GenericWorkerServer& hs) { pcp::app::setup(hs); }

inline void start(GenericWorkerServer& hs, bool freeze = true) {
  pcp::app::start(hs, freeze);
}

inline int main(const std::vector<std::string>& argv) {
  return generic_worker_main(argv);
}

inline int main(int argc, char* const* argv) {
  return generic_worker_main(argc, argv);
}

}  // namespace generic_worker

}  // namespace pcp::app
