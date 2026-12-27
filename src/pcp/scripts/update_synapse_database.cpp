#include "pcp/scripts/update_synapse_database.hpp"

// Реализация утилиты обновления схемы БД и фоновых обновлений PCP Server
// (перевод synapse/_scripts/update_synapse_database.py Matrix Synapse v1.167.1).

#include "pcp/config/base.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/storage/engines/sqlite.hpp"

#include <yaml-cpp/yaml.h>

#include <algorithm>
#include <stdexcept>
#include <utility>

namespace pcp::scripts {

namespace {

constexpr std::string_view kUpdateDatabaseLogFormat =
    "%(asctime)s - %(name)s - %(lineno)d - %(levelname)s - %(message)s";

// Проверяет, входит ли указанная роль хранилища ("main" / "state") в список БД подключения.
[[nodiscard]] bool database_has_role(
    const pcp::config::DatabaseConnectionConfig& db_config,
    std::string_view role) {
  return std::ranges::find(db_config.databases, role) !=
         db_config.databases.end();
}

// Настраивает корневое логирование скрипта аналогично logging.basicConfig(...).
void configure_script_logging(bool verbose) {
  auto root = pcp::logging::root_logger();
  const auto level =
      verbose ? pcp::logging::LogLevel::DEBUG : pcp::logging::LogLevel::INFO;
  root->set_level(level);
  if (root->handlers().empty()) {
    auto handler = std::make_shared<pcp::logging::StreamHandler>(&std::cerr, level);
    handler->set_formatter(std::make_shared<pcp::logging::LogFormatter>(
        std::string(kUpdateDatabaseLogFormat)));
    root->add_handler(std::move(handler));
  }
}

}  // namespace

// ============================================================================
// UpdateDatabaseHomeserver::DatabaseHandle
// ============================================================================

UpdateDatabaseHomeserver::DatabaseHandle::~DatabaseHandle() {
  if (updates) {
    try {
      updates->shutdown();
    } catch (...) {
    }
  }
  if (pool) {
    try {
      pool->close();
    } catch (...) {
    }
  }
}

// ============================================================================
// UpdateDatabaseHomeserver
// ============================================================================

UpdateDatabaseHomeserver::UpdateDatabaseHomeserver(
    const pcp::config::HomeServerConfig& config,
    pcp::util::Clock* clock,
    pcp::storage::PrepareDatabaseOptions prepare_options,
    BackgroundUpdateRegistrar registrar)
    : config_(config),
      prepare_options_(std::move(prepare_options)),
      registrar_(std::move(registrar)) {
  if (clock != nullptr) {
    clock_ = clock;
  } else {
    owned_clock_ =
        std::make_unique<pcp::util::SystemClock>(config_.server.server_name);
    clock_ = owned_clock_.get();
  }
}

UpdateDatabaseHomeserver::~UpdateDatabaseHomeserver() {
  shutdown();
}

std::unique_ptr<UpdateDatabaseHomeserver::DatabaseHandle>
UpdateDatabaseHomeserver::prepare_single_database(
    const pcp::config::DatabaseConnectionConfig& db_config) {
  auto handle = std::make_unique<DatabaseHandle>();
  handle->db_config = db_config;

  std::unique_ptr<pcp::storage::DatabaseEngine> created_engine =
      pcp::storage::create_engine(db_config);
  handle->engine = std::shared_ptr<pcp::storage::DatabaseEngine>(
      std::move(created_engine));

  // Для SQLite :memory: необходимо сохранить и передать в пул то же самое
  // подготовленное соединение, чтобы схема и данные не потерялись при открытии нового.
  bool is_sqlite_in_memory = false;
  if (handle->engine->is_sqlite()) {
    if (const auto* sqlite_eng =
            dynamic_cast<const pcp::storage::Sqlite3Engine*>(
                handle->engine.get())) {
      is_sqlite_in_memory = sqlite_eng->is_in_memory();
    }
  }

  if (is_sqlite_in_memory) {
    auto raw_conn = handle->engine->open_connection(/*init_connection=*/true);
    handle->engine->check_database(*raw_conn, /*allow_outdated_version=*/false);
    pcp::storage::prepare_database(
        *raw_conn,
        *handle->engine,
        &config_,
        db_config.databases,
        prepare_options_);
    raw_conn->commit();

    handle->pool = std::make_unique<pcp::storage::DatabasePool>(
        config_,
        *clock_,
        db_config,
        handle->engine,
        /*auto_check_safe_to_upsert=*/false);
    handle->pool->adopt_connection(std::move(raw_conn));
  } else {
    auto db_conn = pcp::storage::make_conn(
        db_config,
        *handle->engine,
        "update_database",
        config_.server.server_name);
    handle->engine->check_database(*db_conn, /*allow_outdated_version=*/false);
    pcp::storage::prepare_database(
        *db_conn,
        *handle->engine,
        &config_,
        db_config.databases,
        prepare_options_);
    db_conn->commit();
    db_conn->close();

    handle->pool = std::make_unique<pcp::storage::DatabasePool>(
        config_,
        *clock_,
        db_config,
        handle->engine,
        /*auto_check_safe_to_upsert=*/false);
  }

  handle->updates = std::make_unique<pcp::storage::BackgroundUpdater>(
      *handle->pool,
      clock_,
      config_.server.server_name,
      config_.background_updates);

  return handle;
}

void UpdateDatabaseHomeserver::setup() {
  auto logger = pcp::logging::get_logger("update_database");

  if (config_.database.databases.empty()) {
    throw pcp::config::ConfigError(
        "No database configurations found", {"database"});
  }

  main_db_.reset();
  state_db_.reset();
  controllers_initialized_ = false;

  for (const auto& db_config : config_.database.databases) {
    const bool has_main = database_has_role(db_config, "main");
    const bool has_state = database_has_role(db_config, "state");

    if (!has_main && !has_state) {
      continue;
    }

    logger->info("Preparing database '" + db_config.name + "' (engine: " +
                 db_config.engine + ")");
    auto handle = prepare_single_database(db_config);

    if (has_main) {
      if (main_db_) {
        throw pcp::config::ConfigError(
            "Multiple 'main' databases configured", {"databases"});
      }
      main_db_ = std::move(handle);
    } else if (has_state) {
      if (state_db_) {
        throw pcp::config::ConfigError(
            "Multiple 'state' databases configured", {"databases"});
      }
      state_db_ = std::move(handle);
    }
  }

  if (!main_db_) {
    throw pcp::config::ConfigError(
        "No 'main' database configured", {"database"});
  }
}

void UpdateDatabaseHomeserver::setup_storage_controllers() {
  if (controllers_initialized_) {
    return;
  }
  controllers_initialized_ = true;

  if (!registrar_) {
    return;
  }

  if (main_db_ && main_db_->updates) {
    registrar_(*main_db_->updates, "main");
  }
  if (state_db_ && state_db_->updates) {
    registrar_(*state_db_->updates, "state");
  }
}

void UpdateDatabaseHomeserver::shutdown() {
  state_db_.reset();
  main_db_.reset();
  if (owned_clock_) {
    owned_clock_->shutdown();
  }
}

// ============================================================================
// Парсинг аргументов, запуск фоновых обновлений и CLI main
// ============================================================================

std::string update_synapse_database_usage() {
  return "usage: update_synapse_database [-h] [-v] --database-config CONFIG_FILE "
         "[--run-background-updates]\n"
         "\n"
         "Updates a synapse database to the latest schema and optionally runs "
         "background updates on it.\n"
         "\n"
         "options:\n"
         "  -h, --help                 show this help message and exit\n"
         "  -v                         enable verbose (DEBUG) logging\n"
         "  --database-config FILE     Synapse configuration file, giving the "
         "details of the database to be updated\n"
         "  --run-background-updates   run background updates after upgrading "
         "the database schema\n";
}

UpdateDatabaseOptions parse_update_database_args(
    const std::vector<std::string>& args) {
  UpdateDatabaseOptions opts;

  for (std::size_t i = 0; i < args.size(); ++i) {
    const std::string& arg = args[i];
    if (arg == "-h" || arg == "--help") {
      opts.show_help = true;
      return opts;
    }
    if (arg == "-v") {
      opts.verbose = true;
      continue;
    }
    if (arg == "--run-background-updates") {
      opts.run_background_updates = true;
      continue;
    }
    if (arg == "--database-config") {
      if (i + 1 >= args.size()) {
        throw std::invalid_argument(
            "argument --database-config: expected one argument");
      }
      opts.database_config_path = args[++i];
      continue;
    }
    constexpr std::string_view kDbConfigPrefix = "--database-config=";
    if (arg.starts_with(kDbConfigPrefix)) {
      opts.database_config_path = arg.substr(kDbConfigPrefix.size());
      continue;
    }
    throw std::invalid_argument("unrecognized argument: " + arg);
  }

  if (opts.database_config_path.empty()) {
    throw std::invalid_argument(
        "the following arguments are required: --database-config");
  }

  return opts;
}

void run_background_updates(UpdateDatabaseHomeserver& hs) {
  auto logger = pcp::logging::get_logger("update_database");

  auto* main_updater = hs.main_updater();
  if (main_updater == nullptr) {
    throw std::runtime_error(
        "UpdateDatabaseHomeserver::setup() must be called before "
        "run_background_updates()");
  }

  logger->info("Running background updates on main database");
  main_updater->run_background_updates(/*sleep=*/false);

  if (auto* state_updater = hs.state_updater(); state_updater != nullptr) {
    logger->info("Running background updates on state database");
    state_updater->run_background_updates(/*sleep=*/false);
  }
}

int run_update_synapse_database(
    const UpdateDatabaseOptions& options,
    std::ostream& out,
    std::ostream& err,
    const pcp::storage::PrepareDatabaseOptions& prepare_options,
    BackgroundUpdateRegistrar registrar) {
  if (options.show_help) {
    out << update_synapse_database_usage();
    return 0;
  }

  configure_script_logging(options.verbose);
  auto logger = pcp::logging::get_logger("update_database");

  try {
    // Загружаем, разбираем и проверяем YAML-конфигурацию.
    const YAML::Node hs_config =
        pcp::config::read_yaml_file(options.database_config_path);

    pcp::config::HomeServerConfig config;
    config.parse_config_dict(hs_config, "", "");

    // Создаём и инициализируем облегчённый хоумсервер: setup() обновляет схему БД.
    UpdateDatabaseHomeserver hs(
        config, nullptr, prepare_options, std::move(registrar));
    hs.setup();

    // Регистрируем обработчики фоновых обновлений перед их запуском.
    hs.setup_storage_controllers();

    if (options.run_background_updates) {
      run_background_updates(hs);
    }

    hs.shutdown();
    return 0;
  } catch (const pcp::config::ConfigError& e) {
    logger->error(e.format());
    err << e.format() << '\n';
    return 1;
  } catch (const std::exception& e) {
    logger->error(e.what());
    err << "Error updating database: " << e.what() << '\n';
    return 1;
  }
}

int update_synapse_database_main(
    const std::vector<std::string>& args,
    std::ostream& out,
    std::ostream& err) {
  UpdateDatabaseOptions opts;
  try {
    opts = parse_update_database_args(args);
  } catch (const std::exception& e) {
    err << "error: " << e.what() << '\n' << update_synapse_database_usage();
    return 2;
  }
  return run_update_synapse_database(opts, out, err);
}

int update_synapse_database_main(
    int argc,
    char* const* argv,
    std::ostream& out,
    std::ostream& err) {
  std::vector<std::string> args;
  if (argc > 1 && argv != nullptr) {
    args.reserve(static_cast<std::size_t>(argc - 1));
    for (int i = 1; i < argc; ++i) {
      args.emplace_back(argv[i] != nullptr ? argv[i] : "");
    }
  }
  return update_synapse_database_main(args, out, err);
}

}  // namespace pcp::scripts
