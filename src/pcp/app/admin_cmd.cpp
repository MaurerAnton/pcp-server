#include "pcp/app/admin_cmd.hpp"

#include "pcp/config/base.hpp"
#include "pcp/config/ops_observability.hpp"
#include "pcp/events/event.hpp"
#include "pcp/handlers/auth.hpp"
#include "pcp/handlers/external_auth.hpp"
#include "pcp/logging/context.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/push/pushers.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/util/caches/lrucache.hpp"

#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::app {

namespace {

std::shared_ptr<pcp::logging::Logger> admin_cmd_logger() {
  return pcp::logging::get_logger("synapse.app.admin_cmd");
}

void append_json_to_file(const std::filesystem::path& file_path,
                         const pcp::Json& payload) {
  std::ofstream ofs(file_path, std::ios::out | std::ios::app);
  if (!ofs.is_open()) {
    throw std::runtime_error("Failed to open file for append: " +
                             file_path.string());
  }
  ofs << payload.dump();
  if (!ofs.good()) {
    throw std::runtime_error("I/O error writing to file: " +
                             file_path.string());
  }
}

void write_json_to_file(const std::filesystem::path& file_path,
                        const pcp::Json& payload) {
  std::ofstream ofs(file_path, std::ios::out | std::ios::trunc);
  if (!ofs.is_open()) {
    throw std::runtime_error("Failed to open file for write: " +
                             file_path.string());
  }
  ofs << payload.dump();
  if (!ofs.good()) {
    throw std::runtime_error("I/O error writing to file: " +
                             file_path.string());
  }
}

std::string create_temp_exfiltrate_dir(const std::string& user_id) {
  std::string safe_user = user_id;
  for (char& ch : safe_user) {
    if (ch == '/' || ch == '\\') {
      ch = '_';
    }
  }
  const std::filesystem::path tmpl_path =
      std::filesystem::temp_directory_path() /
      ("synapse-exfiltrate__" + safe_user + "__XXXXXX");
  std::string tmpl = tmpl_path.string();
  std::vector<char> buf(tmpl.begin(), tmpl.end());
  buf.push_back('\0');
  char* created = ::mkdtemp(buf.data());
  if (created == nullptr) {
    throw std::runtime_error("Failed to create temporary directory: " +
                             std::string(std::strerror(errno)));
  }
  return std::string(created);
}

bool option_takes_value(std::string_view flag) noexcept {
  return flag == "-c" || flag == "--config-path" || flag == "--config" ||
         flag == "--config-directory" || flag == "-d" ||
         flag == "--data-directory" || flag == "-H" ||
         flag == "--server-name" || flag == "--pid-file" ||
         flag == "--log-file" || flag == "-f";
}

}  // namespace

// ============================================================================
// AdminCmdServer
// ============================================================================

AdminCmdServer::AdminCmdServer(std::shared_ptr<config::HomeServerConfig> config,
                               std::shared_ptr<util::Clock> clock)
    : HomeServer(std::move(config), std::move(clock)) {}

AdminCmdServer::AdminCmdServer(std::unique_ptr<config::HomeServerConfig> config,
                               std::shared_ptr<util::Clock> clock)
    : HomeServer(std::move(config), std::move(clock)) {}

// ============================================================================
// FileExfiltrationWriter
// ============================================================================

FileExfiltrationWriter::FileExfiltrationWriter(
    std::string user_id,
    std::optional<std::string> directory)
    : user_id_(std::move(user_id)) {
  if (directory.has_value() && !directory->empty()) {
    base_directory_ = *directory;
  } else {
    base_directory_ = create_temp_exfiltrate_dir(user_id_);
  }

  std::filesystem::create_directories(base_directory_);
  if (std::filesystem::directory_iterator(base_directory_) !=
      std::filesystem::directory_iterator{}) {
    throw std::runtime_error("Directory must be empty");
  }
}

void FileExfiltrationWriter::write_events(
    const std::string& room_id,
    const std::vector<pcp::FilteredEvent>& events) {
  const std::filesystem::path room_dir =
      std::filesystem::path(base_directory_) / "rooms" / room_id;
  std::filesystem::create_directories(room_dir);
  const std::filesystem::path events_file = room_dir / "events";

  std::ofstream ofs(events_file, std::ios::out | std::ios::app);
  if (!ofs.is_open()) {
    throw std::runtime_error("Failed to open events file: " +
                             events_file.string());
  }
  for (const auto& filtered_event : events) {
    if (filtered_event.event) {
      ofs << filtered_event.event->get_pdu_json().dump();
    }
  }
  if (!ofs.good()) {
    throw std::runtime_error("I/O error writing events file: " +
                             events_file.string());
  }
}

void FileExfiltrationWriter::write_state(
    const std::string& room_id,
    const std::string& event_id,
    const pcp::types::StateMap<pcp::events::EventPtr>& state) {
  const std::filesystem::path state_dir =
      std::filesystem::path(base_directory_) / "rooms" / room_id / "state";
  std::filesystem::create_directories(state_dir);
  const std::filesystem::path event_file = state_dir / event_id;

  std::ofstream ofs(event_file, std::ios::out | std::ios::app);
  if (!ofs.is_open()) {
    throw std::runtime_error("Failed to open state file: " +
                             event_file.string());
  }
  for (const auto& [key, event] : state) {
    (void)key;
    if (event) {
      ofs << event->get_pdu_json().dump();
    }
  }
  if (!ofs.good()) {
    throw std::runtime_error("I/O error writing state file: " +
                             event_file.string());
  }
}

void FileExfiltrationWriter::write_invite(
    const std::string& room_id,
    const pcp::events::EventPtr& event,
    const std::vector<pcp::Json>& state) {
  if (event) {
    write_events(room_id, {pcp::FilteredEvent::state(event)});
  }

  // Состояние приглашения пишется отдельно, поскольку содержит только
  // урезанное подмножество state-событий (stripped state).
  const std::filesystem::path room_dir =
      std::filesystem::path(base_directory_) / "rooms" / room_id;
  std::filesystem::create_directories(room_dir);
  const std::filesystem::path invite_state_file = room_dir / "invite_state";

  std::ofstream ofs(invite_state_file, std::ios::out | std::ios::app);
  if (!ofs.is_open()) {
    throw std::runtime_error("Failed to open invite_state file: " +
                             invite_state_file.string());
  }
  for (const auto& item : state) {
    ofs << item.dump();
  }
  if (!ofs.good()) {
    throw std::runtime_error("I/O error writing invite_state file: " +
                             invite_state_file.string());
  }
}

void FileExfiltrationWriter::write_knock(
    const std::string& room_id,
    const pcp::events::EventPtr& event,
    const std::vector<pcp::Json>& state) {
  if (event) {
    write_events(room_id, {pcp::FilteredEvent::state(event)});
  }

  const std::filesystem::path room_dir =
      std::filesystem::path(base_directory_) / "rooms" / room_id;
  std::filesystem::create_directories(room_dir);
  const std::filesystem::path knock_state_file = room_dir / "knock_state";

  std::ofstream ofs(knock_state_file, std::ios::out | std::ios::app);
  if (!ofs.is_open()) {
    throw std::runtime_error("Failed to open knock_state file: " +
                             knock_state_file.string());
  }
  for (const auto& item : state) {
    ofs << item.dump();
  }
  if (!ofs.good()) {
    throw std::runtime_error("I/O error writing knock_state file: " +
                             knock_state_file.string());
  }
}

void FileExfiltrationWriter::write_profile(const pcp::Json& profile) {
  const std::filesystem::path user_dir =
      std::filesystem::path(base_directory_) / "user_data";
  std::filesystem::create_directories(user_dir);
  append_json_to_file(user_dir / "profile", profile);
}

void FileExfiltrationWriter::write_devices(
    const std::vector<pcp::Json>& devices) {
  const std::filesystem::path user_dir =
      std::filesystem::path(base_directory_) / "user_data";
  std::filesystem::create_directories(user_dir);
  const std::filesystem::path device_file = user_dir / "devices";
  for (const auto& device : devices) {
    append_json_to_file(device_file, device);
  }
}

void FileExfiltrationWriter::write_connections(
    const std::vector<pcp::Json>& connections) {
  const std::filesystem::path user_dir =
      std::filesystem::path(base_directory_) / "user_data";
  std::filesystem::create_directories(user_dir);
  const std::filesystem::path connection_file = user_dir / "connections";
  for (const auto& connection : connections) {
    append_json_to_file(connection_file, connection);
  }
}

void FileExfiltrationWriter::write_account_data(
    const std::string& file_name,
    const std::map<std::string, pcp::Json>& account_data) {
  const std::filesystem::path account_data_dir =
      std::filesystem::path(base_directory_) / "user_data" / "account_data";
  std::filesystem::create_directories(account_data_dir);

  pcp::Json obj = pcp::Json::object();
  for (const auto& [k, v] : account_data) {
    obj[k] = v;
  }
  append_json_to_file(account_data_dir / file_name, obj);
}

void FileExfiltrationWriter::write_media_id(const std::string& media_id,
                                            const pcp::Json& media_metadata) {
  const std::filesystem::path media_dir =
      std::filesystem::path(base_directory_) / "media_ids";
  std::filesystem::create_directories(media_dir);
  write_json_to_file(media_dir / media_id, media_metadata);
}

pcp::Json FileExfiltrationWriter::finished() {
  return pcp::Json(base_directory_);
}

// ============================================================================
// Разбор CLI и выполнение команд admin_cmd
// ============================================================================

std::pair<std::vector<std::string>, AdminCmdArgs> parse_admin_cmd_cli(
    const std::vector<std::string>& argv_options) {
  std::vector<std::string> config_argv;
  AdminCmdArgs cmd_args;

  std::size_t i = 0;
  // Сначала считываем опции конфигурации до имени подкоманды.
  while (i < argv_options.size()) {
    const std::string& arg = argv_options[i];
    if (arg == "export-data") {
      cmd_args.command = arg;
      ++i;
      break;
    }
    if (arg == "--config") {
      config_argv.emplace_back("-c");
      if (i + 1 < argv_options.size()) {
        config_argv.push_back(argv_options[++i]);
      }
    } else if (arg.rfind("--config=", 0) == 0) {
      config_argv.emplace_back("-c");
      config_argv.push_back(arg.substr(std::strlen("--config=")));
    } else if (option_takes_value(arg)) {
      config_argv.push_back(arg);
      if (i + 1 < argv_options.size()) {
        config_argv.push_back(argv_options[++i]);
      }
    } else if (!arg.empty() && arg[0] == '-') {
      config_argv.push_back(arg);
    } else {
      throw config::ConfigError("Unknown admin command: '" + arg +
                                "'. Supported commands: export-data");
    }
    ++i;
  }

  if (cmd_args.command.empty()) {
    throw config::ConfigError(
        "An admin command is required. Supported commands: export-data");
  }

  // Разбираем аргументы подкоманды `export-data`.
  while (i < argv_options.size()) {
    const std::string& arg = argv_options[i];
    if (arg == "--output-directory") {
      if (i + 1 >= argv_options.size()) {
        throw config::ConfigError("--output-directory requires a directory path");
      }
      cmd_args.output_directory = argv_options[++i];
    } else if (arg.rfind("--output-directory=", 0) == 0) {
      cmd_args.output_directory =
          arg.substr(std::strlen("--output-directory="));
    } else if (arg == "--config") {
      config_argv.emplace_back("-c");
      if (i + 1 < argv_options.size()) {
        config_argv.push_back(argv_options[++i]);
      }
    } else if (arg.rfind("--config=", 0) == 0) {
      config_argv.emplace_back("-c");
      config_argv.push_back(arg.substr(std::strlen("--config=")));
    } else if (option_takes_value(arg)) {
      config_argv.push_back(arg);
      if (i + 1 < argv_options.size()) {
        config_argv.push_back(argv_options[++i]);
      }
    } else if (!arg.empty() && arg[0] == '-') {
      throw config::ConfigError("Unknown option for export-data: '" + arg +
                                "'");
    } else if (cmd_args.user_id.empty()) {
      cmd_args.user_id = arg;
    } else {
      throw config::ConfigError("Unexpected extra argument: '" + arg + "'");
    }
    ++i;
  }

  if (cmd_args.command == "export-data" && cmd_args.user_id.empty()) {
    throw config::ConfigError(
        "export-data requires a <user_id> positional argument");
  }

  return {std::move(config_argv), std::move(cmd_args)};
}

std::pair<std::unique_ptr<config::HomeServerConfig>, AdminCmdArgs>
load_admin_cmd_config(const std::vector<std::string>& argv_options,
                      std::ostream& err) {
  try {
    auto [config_argv, cmd_args] = parse_admin_cmd_cli(argv_options);
    auto cfg = config::HomeServerConfig::load_config("Synapse Admin Command",
                                                     config_argv);
    return {std::move(cfg), std::move(cmd_args)};
  } catch (const config::ConfigError& e) {
    err << "\n" << e.what() << "\n";
    err.flush();
    std::exit(1);
  }
}

std::string export_data_command(HomeServer& hs,
                                const AdminCmdArgs& args,
                                std::ostream& out) {
  FileExfiltrationWriter writer(args.user_id, args.output_directory);
  const pcp::Json res =
      hs.get_admin_handler()->export_user_data(args.user_id, writer);
  const std::string output_dir =
      res.is_string() ? res.get<std::string>() : writer.base_directory();
  out << output_dir << "\n";
  out.flush();
  return output_dir;
}

std::unique_ptr<AdminCmdServer> create_admin_cmd_homeserver(
    std::shared_ptr<config::HomeServerConfig> config,
    std::shared_ptr<util::Clock> clock) {
  if (!config) {
    throw config::ConfigError("HomeServerConfig must not be null.");
  }

  if (config->worker.worker_app.has_value() &&
      *config->worker.worker_app != "synapse.app.admin_cmd") {
    throw config::ConfigError("Expected worker_app to be 'synapse.app.admin_cmd' "
                              "or unset, got '" +
                              *config->worker.worker_app + "'");
  }

  // Переопределяем рабочие параметры, чтобы не требовать полный worker-конфиг
  // и отключить все фоновые задачи / федерацию / пушеры.
  config->worker.worker_app = "synapse.app.admin_cmd";

  if (!config->worker.worker_daemonize &&
      !config->worker.worker_log_config.has_value()) {
    config->logging.no_redirect_stdio = true;
  }

  config->worker.should_update_user_directory = false;
  config->worker.run_background_tasks = false;
  config->worker.start_pushers = false;
  config->worker.pusher_shard_config.instances.clear();
  config->worker.send_federation = false;
  config->worker.federation_shard_config.instances.clear();

  return std::make_unique<AdminCmdServer>(std::move(config), std::move(clock));
}

void setup(AdminCmdServer& hs) {
  const auto& cfg = hs.get_config();

  config::LoggingSetupParams log_params;
  log_params.log_config_path = cfg.logging.log_config;
  log_params.worker_log_config_path = cfg.worker.worker_log_config;
  log_params.server_name = cfg.server.server_name;
  if (!cfg.server.public_baseurl.empty()) {
    log_params.public_baseurl = cfg.server.public_baseurl;
  }
  log_params.instance_name = hs.get_instance_name();
  log_params.use_worker_options = true;
  config::setup_logging(log_params);

  hs.setup();
}

void start(AdminCmdServer& hs, const AdminCmdArgs& args, std::ostream& out) {
  pcp::logging::LoggingContextGuard ctx("start", hs.get_hostname());

  const auto& cfg = hs.get_config();
  auto& clock = hs.get_clock();

  (void)pcp::util::caches::setup_expire_lru_cache_entries(
      hs.get_hostname(), clock, cfg.caches.expiry_time_msec);
  cfg.caches.resize_all_caches();

  if (cfg.oidc.oidc_enabled()) {
    if (auto oidc = hs.get_oidc_handler()) {
      oidc->preload_metadata();
    }
  }

  (void)hs.get_module_api();
  for (const auto& mod : cfg.modules.loaded_modules) {
    if (mod.provider.factory) {
      auto instance = mod.provider.factory(mod.parsed_config);
      admin_cmd_logger()->info("Loaded module " + mod.provider.name);
      (void)instance;
    }
  }

  if (auto p = hs.get_password_auth_provider()) {
    p->load_legacy_password_auth_providers({});
  }

  // AdminCmdServer::start_listening() намеренно ничего не слушает.
  hs.start_listening();

  if (auto ds = hs.get_datastore()) {
    if (auto pool = ds->db_pool_ptr()) {
      pool->start_profiling();
    }
  }

  setup_sentry(hs);

  if (args.command == "export-data") {
    (void)export_data_command(hs, args, out);
  } else {
    throw config::ConfigError("Unsupported admin command: '" + args.command +
                              "'");
  }
}

int admin_cmd_main(const std::vector<std::string>& argv,
                   std::ostream& out,
                   std::ostream& err) {
  auto [owned_cfg, cmd_args] = load_admin_cmd_config(argv, err);
  std::shared_ptr<config::HomeServerConfig> cfg(std::move(owned_cfg));

  pcp::logging::LoggingContextGuard ctx("main", cfg->server.server_name);

  auto hs = create_admin_cmd_homeserver(cfg);
  setup(*hs);

  int exit_code = 0;
  start_worker_reactor(
      "synapse-admin-cmd", hs->get_config(), [&hs, &cmd_args, &out, &err, &exit_code]() {
        try {
          start(*hs, cmd_args, out);
        } catch (const std::exception& e) {
          err << "Admin command failed: " << e.what() << "\n";
          err.flush();
          exit_code = 1;
        }
        hs->shutdown();
      });

  return exit_code;
}

int admin_cmd_main(int argc,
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
  return admin_cmd_main(args, out, err);
}

}  // namespace pcp::app
