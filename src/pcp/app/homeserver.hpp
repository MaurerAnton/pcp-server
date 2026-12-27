#pragma once

// Главный процесс домашнего сервера PCP Server (SynapseHomeServer),
// сборка карты HTTP-ресурсов по именам слушателей, запуск слушателей
// (HTTP/manhole/metrics), генерация/загрузка конфигурации и точка входа main().
// Перевод synapse/app/homeserver.py (Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include "pcp/api/urls.hpp"
#include "pcp/app/app_base.hpp"
#include "pcp/config/base.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/config/ops_observability.hpp"
#include "pcp/config/server.hpp"
#include "pcp/http/server.hpp"
#include "pcp/http/site.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/rest/admin/ops.hpp"
#include "pcp/rest/admin/rooms_media.hpp"
#include "pcp/rest/admin/users.hpp"
#include "pcp/rest/client/auth_account.hpp"
#include "pcp/rest/client/e2ee_devices.hpp"
#include "pcp/rest/client/profile_push_misc.hpp"
#include "pcp/rest/client/room.hpp"
#include "pcp/rest/client/room_extras.hpp"
#include "pcp/rest/client/state_ephemeral.hpp"
#include "pcp/rest/client/sync.hpp"
#include "pcp/rest/key/v2/key_resources.hpp"
#include "pcp/rest/synapse_extra.hpp"
#include "pcp/server.hpp"
#include "pcp/util/caches/lrucache.hpp"
#include "pcp/util/runtime_helpers.hpp"
#include "pcp/version.hpp"

#include <cstddef>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <ostream>
#include <string>
#include <string_view>
#include <vector>

namespace pcp::app {

// Обёртка включения gzip-сжатия для HTTP-ресурса (перевод gz_wrap из homeserver.py).
// В C++-реализации сжатие ответов управляется флагом compress_responses у SynapseSite
// и конфигурации ресурса; функция сохраняет стабильный интерфейс и возвращает ресурс.
[[nodiscard]] std::shared_ptr<http::HttpResource> gz_wrap(
    std::shared_ptr<http::HttpResource> resource);

// Главный домашний сервер Synapse с построением полной карты именованных
// ресурсов (client, federation, media, keys, metrics, replication, consent, static).
class SynapseHomeServer final : public pcp::HomeServer {
 public:
  explicit SynapseHomeServer(
      std::shared_ptr<config::HomeServerConfig> config,
      std::shared_ptr<util::Clock> clock = nullptr);

  explicit SynapseHomeServer(
      std::unique_ptr<config::HomeServerConfig> config,
      std::shared_ptr<util::Clock> clock = nullptr);

  ~SynapseHomeServer() override = default;

  SynapseHomeServer(const SynapseHomeServer&) = delete;
  SynapseHomeServer& operator=(const SynapseHomeServer&) = delete;

  // Строит карту HTTP-ресурсов для именованного ресурса слушателя
  // ("client", "consent", "federation", "openid", "static", "media",
  // "keys", "metrics", "replication").
  [[nodiscard]] std::map<std::string, std::shared_ptr<http::HttpResource>>
  configure_named_resource(const std::string& name, bool compress = false);

  // Создаёт и запускает HTTP-слушатель (с обязательным /health, additional_resources
  // из конфигурации и веб-ресурсами модулей).
  void listener_http(const config::ListenerConfig& listener_config);

  // Переопределяет базовый запуск слушателей: обрабатывает listen_http / manhole / metrics
  // и Redis-репликацию.
  void start_listening();

 private:
  std::vector<std::function<void()>> listener_stops_;
};

// Загружает конфигурацию из аргументов командной строки с поддержкой генерации.
// При ошибке ConfigError выводит сообщение в stderr и завершает процесс с кодом 1;
// если конфигурация сгенерирована без запуска — завершает процесс с кодом 0.
[[nodiscard]] std::unique_ptr<config::HomeServerConfig> load_or_generate_config(
    const std::vector<std::string>& argv_options,
    std::ostream& err = std::cerr);

// Создаёт экземпляр SynapseHomeServer по загруженной конфигурации.
// Выбрасывает ConfigError, если задан worker_app.
[[nodiscard]] std::unique_ptr<SynapseHomeServer> create_homeserver(
    std::shared_ptr<config::HomeServerConfig> config,
    std::shared_ptr<util::Clock> clock = nullptr);

// Настраивает логирование, трассировщик и вызывает hs.setup().
void setup(SynapseHomeServer& hs);

// Запускает основной сервер после старта реактора (вызывает _base::start и
// запускает фоновые обновления БД).
void start(SynapseHomeServer& hs, bool freeze = true);

// Настраивает параметры запуска реактора из секции server конфигурации.
void start_reactor(const config::HomeServerConfig& config);

// Главная точка входа процесса homeserver (перевод synapse/app/homeserver.py:main).
int homeserver_main(const std::vector<std::string>& argv);

// Перегрузка для вызова из C main(int argc, char** argv).
int homeserver_main(int argc, char* const* argv);

}  // namespace pcp::app
