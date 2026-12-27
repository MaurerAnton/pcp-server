#pragma once

// Инициализация и агрегация всех физических баз данных, хранилищ и
// контроллеров хранилища PCP Server (`DataStores`).
// Перевод synapse/storage/databases/__init__.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/config/homeserver.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/state/state_handler.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/controllers/controllers.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/state/store.hpp"
#include "pcp/storage/prepare_database.hpp"
#include "pcp/storage/util/id_generators.hpp"
#include "pcp/util/clock.hpp"

#include <atomic>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace pcp::storage {

// ============================================================================
// Глобальная метрика статуса фоновых обновлений баз данных (без SIOF)
// (перевод background_update_status из synapse/storage/databases/__init__.py:44-48)
// ============================================================================

[[nodiscard]] pcp::metrics::LaterGauge& background_update_status_gauge();

// ============================================================================
// DataStores — единая точка запуска и владения всеми БД, хранилищами и контроллерами
// (перевод synapse/storage/databases/__init__.py:Databases)
// ============================================================================

class DataStores {
 public:
  DataStores() = default;
  ~DataStores();

  DataStores(const DataStores&) = delete;
  DataStores& operator=(const DataStores&) = delete;
  DataStores(DataStores&&) = delete;
  DataStores& operator=(DataStores&&) = delete;

  // Создаёт и инициализирует все базы данных, описанные в `config.database.databases`:
  // 1. Для каждой БД создаёт движок (`create_engine`), проверяет сервер БД
  //    (`engine->check_database`), подготавливает/мигрирует схему (`prepare_database`),
  //    создаёт `DatabasePool` (с `adopt_connection` для SQLite `:memory:`).
  // 2. Инициализирует `main::DataStore` (и `PersistEventsStore` на event writer),
  //    `state::StateGroupDeletionStore` и `state::StateGroupStore`, запрещая
  //    дублирование конфигураций `"main"` и `"state"`.
  // 3. Регистрирует хук Prometheus `synapse_background_update_status`.
  // 4. Проверяет обязательное наличие `"main"` и `"state"`.
  // 5. Собирает `controllers::StorageControllers` с кэшируемыми адаптерами
  //    `MainStoreBackend` и `PersistEventsStoreBackend`.
  [[nodiscard]] static std::unique_ptr<DataStores> create(
      const config::HomeServerConfig& config,
      pcp::util::Clock& clock,
      const PrepareDatabaseOptions& prepare_options = {},
      std::string homeserver_instance_id = "",
      util::NotifyReplicationCallback notify_replication = {});

  // Запускает фоновые обновления схемы/данных для всех БД (если разрешено в конфиге).
  void start_background_updates();

  // Останавливает контроллеры, фоновые задачи, хранилища и пулы БД в строгом порядке.
  void shutdown();

  [[nodiscard]] const std::string& homeserver_instance_id() const noexcept {
    return homeserver_instance_id_;
  }

  // --- Пулы физических баз данных ---

  // Пул соединений основной БД ("main").
  std::unique_ptr<DatabasePool> main_db;

  // Отдельный пул соединений БД состояния ("state"), если она разнесена на
  // отдельную физическую БД (nullptr при совмещении с `main_db`).
  std::unique_ptr<DatabasePool> state_db;

  // Дополнительные физические пулы БД (если настроено более двух БД).
  std::vector<std::unique_ptr<DatabasePool>> extra_dbs;

  // Невладеющий список всех настроенных пулов БД в порядке конфигурации
  // (соответствует `Databases.databases` в upstream Synapse).
  std::vector<DatabasePool*> databases;

  // --- Хранилища и контроллеры ---

  // Агрегатор всех хранилищ основной базы данных (`main`).
  std::unique_ptr<main::DataStore> main;

  // Хранилище групп состояния (`state`).
  std::unique_ptr<state::StateGroupStore> state;

  // Хранилище отслеживания и отложенного удаления state groups (`state_deletion`).
  std::shared_ptr<state::StateGroupDeletionStore> state_deletion;

  // Хранилище записи событий (не nullptr только на event writer;
  // разделяет экземпляр с `main->events`).
  std::shared_ptr<main::PersistEventsStore> persist_events;

  // Высокоуровневые контроллеры хранилища (state, persistence, purge_events, stats).
  std::unique_ptr<controllers::StorageControllers> controllers;

  // --- Инфраструктурные компоненты ---

  std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream;
  std::shared_ptr<BackgroundUpdater> main_updates;
  std::shared_ptr<BackgroundUpdater> state_updates;
  std::vector<std::pair<std::string, std::shared_ptr<BackgroundUpdater>>>
      database_updaters;
  std::shared_ptr<pcp::state::StateResolutionHandler> state_resolution_handler;

 private:
  std::string homeserver_instance_id_;
  std::shared_ptr<std::atomic<bool>> alive_flag_ =
      std::make_shared<std::atomic<bool>>(true);
  std::atomic<bool> shutdown_called_{false};
};

}  // namespace pcp::storage
