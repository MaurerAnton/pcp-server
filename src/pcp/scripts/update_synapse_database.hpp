#pragma once

// Утилита обновления схемы базы данных и запуска фоновых обновлений PCP Server.
// Перевод synapse/_scripts/update_synapse_database.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/config/database.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/prepare_database.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/util/clock.hpp"

#include <functional>
#include <iostream>
#include <memory>
#include <ostream>
#include <string>
#include <string_view>
#include <vector>

namespace pcp::scripts {

// ============================================================================
// Параметры CLI утилиты update_synapse_database
// ============================================================================

struct UpdateDatabaseOptions {
  // Включить подробное логирование уровня DEBUG (флаг -v).
  bool verbose = false;
  // Путь к YAML-файлу конфигурации Synapse/PCP с настройками БД (--database-config).
  std::string database_config_path;
  // Запускать ли фоновые обновления после миграции схемы (--run-background-updates).
  bool run_background_updates = false;
  // Флаг вывода справки (-h / --help).
  bool show_help = false;

  [[nodiscard]] bool operator==(const UpdateDatabaseOptions&) const = default;
};

// Колбэк регистрации обработчиков фоновых обновлений для конкретной роли БД
// ("main" или "state"), аналогичный hs.get_storage_controllers() в upstream Synapse.
using BackgroundUpdateRegistrar =
    std::function<void(pcp::storage::BackgroundUpdater&, std::string_view db_role)>;

// ============================================================================
// Хранилище подготовленных подключений к БД (аналог MockHomeserver в скрипте)
// ============================================================================

class UpdateDatabaseHomeserver {
 public:
  // Подготовленный пул и планировщик фоновых обновлений для одной физической БД.
  struct DatabaseHandle {
    pcp::config::DatabaseConnectionConfig db_config;
    std::shared_ptr<pcp::storage::DatabaseEngine> engine;
    std::unique_ptr<pcp::storage::DatabasePool> pool;
    std::unique_ptr<pcp::storage::BackgroundUpdater> updates;

    ~DatabaseHandle();
  };

  // Создаёт облегчённый экземпляр хоумсервера поверх заданной конфигурации.
  // Если clock == nullptr, создаётся внутренний SystemClock.
  explicit UpdateDatabaseHomeserver(
      const pcp::config::HomeServerConfig& config,
      pcp::util::Clock* clock = nullptr,
      pcp::storage::PrepareDatabaseOptions prepare_options = {},
      BackgroundUpdateRegistrar registrar = {});

  ~UpdateDatabaseHomeserver();

  UpdateDatabaseHomeserver(const UpdateDatabaseHomeserver&) = delete;
  UpdateDatabaseHomeserver& operator=(const UpdateDatabaseHomeserver&) = delete;

  // Инициализирует движки БД, проверяет совместимость, применяет миграции схемы
  // через prepare_database() и создаёт пулы соединений и BackgroundUpdater.
  void setup();

  // Регистрирует обработчики фоновых обновлений через переданный регистратор
  // (аналог hs.get_storage_controllers() в update_synapse_database.py).
  void setup_storage_controllers();

  // Корректно останавливает планировщики фоновых обновлений и закрывает пулы БД.
  void shutdown();

  [[nodiscard]] const pcp::config::HomeServerConfig& config() const noexcept {
    return config_;
  }
  [[nodiscard]] const std::string& hostname() const noexcept {
    return config_.server.server_name;
  }
  [[nodiscard]] pcp::util::Clock& clock() noexcept { return *clock_; }

  [[nodiscard]] DatabaseHandle* main_database() noexcept { return main_db_.get(); }
  [[nodiscard]] const DatabaseHandle* main_database() const noexcept {
    return main_db_.get();
  }

  // Возвращает отдельную БД state, если она вынесена в отдельное подключение
  // (иначе nullptr — тогда state хранится в той же физической БД, что и main).
  [[nodiscard]] DatabaseHandle* state_database() noexcept { return state_db_.get(); }
  [[nodiscard]] const DatabaseHandle* state_database() const noexcept {
    return state_db_.get();
  }

  [[nodiscard]] pcp::storage::BackgroundUpdater* main_updater() noexcept {
    return main_db_ ? main_db_->updates.get() : nullptr;
  }
  [[nodiscard]] pcp::storage::BackgroundUpdater* state_updater() noexcept {
    return state_db_ ? state_db_->updates.get() : nullptr;
  }

 private:
  [[nodiscard]] std::unique_ptr<DatabaseHandle> prepare_single_database(
      const pcp::config::DatabaseConnectionConfig& db_config);

  const pcp::config::HomeServerConfig& config_;
  std::unique_ptr<pcp::util::SystemClock> owned_clock_;
  pcp::util::Clock* clock_ = nullptr;
  pcp::storage::PrepareDatabaseOptions prepare_options_;
  BackgroundUpdateRegistrar registrar_;

  std::unique_ptr<DatabaseHandle> main_db_;
  std::unique_ptr<DatabaseHandle> state_db_;
  bool controllers_initialized_ = false;
};

// Псевдоним для совместимости с именем класса в synapse/_scripts/update_synapse_database.py.
using MockUpdateHomeserver = UpdateDatabaseHomeserver;

// ============================================================================
// Основные функции и точки входа CLI
// ============================================================================

// Формирует текст справки по аргументам командной строки.
[[nodiscard]] std::string update_synapse_database_usage();

// Разбирает аргументы командной строки (без имени программы argv[0]).
// Выбрасывает std::invalid_argument при неизвестных или отсутствующих флагах.
[[nodiscard]] UpdateDatabaseOptions parse_update_database_args(
    const std::vector<std::string>& args);

// Последовательно выполняет все незавершённые фоновые обновления (sleep=false)
// на базе main и (при наличии отдельного подключения) на базе state.
void run_background_updates(UpdateDatabaseHomeserver& hs);

// Выполняет обновление схемы БД и (опционально) фоновые обновления по разобранным параметрам.
// Возвращает код выхода процесса (0 при успехе, ненулевой код при ошибке).
[[nodiscard]] int run_update_synapse_database(
    const UpdateDatabaseOptions& options,
    std::ostream& out = std::cout,
    std::ostream& err = std::cerr,
    const pcp::storage::PrepareDatabaseOptions& prepare_options = {},
    BackgroundUpdateRegistrar registrar = {});

// Точка входа CLI (вектор аргументов без argv[0]).
[[nodiscard]] int update_synapse_database_main(
    const std::vector<std::string>& args,
    std::ostream& out = std::cout,
    std::ostream& err = std::cerr);

// Перегрузка точки входа CLI для прямого вызова из main(int argc, char** argv).
[[nodiscard]] int update_synapse_database_main(
    int argc,
    char* const* argv,
    std::ostream& out = std::cout,
    std::ostream& err = std::cerr);

}  // namespace pcp::scripts
