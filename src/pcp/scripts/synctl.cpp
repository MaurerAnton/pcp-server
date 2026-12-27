#include "pcp/scripts/synctl.hpp"

// Реализация контроллера процессов synctl PCP Server
// (перевод synapse/_scripts/synctl.py Matrix Synapse v1.167.1).

#include "pcp/config/base.hpp"

#include <yaml-cpp/yaml.h>

#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <limits>
#include <sstream>
#include <thread>
#include <utility>

namespace pcp::scripts {

namespace {

// Возвращает true, если поток является TTY (с учётом необязательного переопределения).
[[nodiscard]] bool stream_is_tty(std::ostream& stream,
                                 std::optional<bool> force_tty) noexcept {
  if (force_tty.has_value()) {
    return *force_tty;
  }
  if (&stream == &std::cout) {
    return ::isatty(STDOUT_FILENO) != 0;
  }
  if (&stream == &std::cerr) {
    return ::isatty(STDERR_FILENO) != 0;
  }
  return false;
}

// Объединяет строки через запятую (для сообщений started/failed).
[[nodiscard]] std::string join_comma(const std::vector<std::string>& items) {
  std::ostringstream oss;
  for (std::size_t i = 0; i < items.size(); ++i) {
    if (i > 0) {
      oss << ',';
    }
    oss << items[i];
  }
  return oss.str();
}

// Переводит ASCII-строку в верхний регистр для имён переменных SYNAPSE_CACHE_FACTOR_*.
[[nodiscard]] std::string ascii_to_upper(std::string_view input) {
  std::string result;
  result.reserve(input.size());
  for (const unsigned char ch : input) {
    result.push_back(static_cast<char>(std::toupper(ch)));
  }
  return result;
}

// Считывает целочисленный PID из pidfile (выбрасывает std::runtime_error при ошибке).
[[nodiscard]] pid_t read_pid_file(const std::string& pidfile) {
  std::ifstream ifs(pidfile);
  if (!ifs.is_open()) {
    throw std::runtime_error("Cannot open pidfile: " + pidfile);
  }
  std::string content;
  std::ostringstream oss;
  oss << ifs.rdbuf();
  content = oss.str();

  // Обрезаем пробельные символы с краёв.
  const std::size_t first = content.find_first_not_of(" \t\r\n");
  if (first == std::string::npos) {
    throw std::runtime_error("Empty pidfile: " + pidfile);
  }
  const std::size_t last = content.find_last_not_of(" \t\r\n");
  const std::string trimmed = content.substr(first, last - first + 1);

  std::size_t idx = 0;
  const long long parsed = std::stoll(trimmed, &idx, 10);
  if (idx != trimmed.size() || parsed <= 0 ||
      parsed > static_cast<long long>(std::numeric_limits<pid_t>::max())) {
    throw std::runtime_error("Invalid PID in pidfile " + pidfile + ": " + trimmed);
  }
  return static_cast<pid_t>(parsed);
}

// Стандартная реализация запуска дочернего процесса через POSIX fork + execvp + waitpid.
[[nodiscard]] int posix_run_command(
    const std::vector<std::string>& args,
    const std::map<std::string, std::string>& env_overrides) {
  if (args.empty()) {
    return 127;
  }

  // Готовим argv до fork(), чтобы не выполнять сложных операций в дочернем процессе.
  std::vector<std::string> arg_storage = args;
  std::vector<char*> argv;
  argv.reserve(arg_storage.size() + 1);
  for (auto& s : arg_storage) {
    argv.push_back(s.data());
  }
  argv.push_back(nullptr);

  std::vector<std::pair<std::string, std::string>> env_pairs(
      env_overrides.begin(), env_overrides.end());

  const pid_t child = ::fork();
  if (child < 0) {
    return 127;
  }

  if (child == 0) {
    for (const auto& [k, v] : env_pairs) {
      ::setenv(k.c_str(), v.c_str(), 1);
    }
    ::execvp(argv[0], argv.data());
    ::_exit(127);
  }

  int status = 0;
  while (::waitpid(child, &status, 0) < 0) {
    if (errno == EINTR) {
      continue;
    }
    return 1;
  }

  if (WIFEXITED(status)) {
    return WEXITSTATUS(status);
  }
  if (WIFSIGNALED(status)) {
    return 128 + WTERMSIG(status);
  }
  return 1;
}

// Извлекает скалярное значение YAML как непустую строку (если оно truthy в стиле Python).
[[nodiscard]] std::optional<std::string> yaml_truthy_scalar(
    const YAML::Node& map_node,
    std::string_view key) {
  if (!map_node.IsDefined() || !map_node.IsMap()) {
    return std::nullopt;
  }
  const YAML::Node val = map_node[std::string(key)];
  if (!val.IsDefined() || val.IsNull()) {
    return std::nullopt;
  }
  if (!val.IsScalar()) {
    return std::nullopt;
  }
  const std::string scalar = val.Scalar();
  if (scalar.empty() || scalar == "0" || scalar == "0.0" ||
      scalar == "false" || scalar == "False" || scalar == "null" ||
      scalar == "~") {
    return std::nullopt;
  }
  return scalar;
}

// Извлекает словарь `synctl_cache_factors` (имя кэша -> строковый коэффициент).
[[nodiscard]] std::map<std::string, std::string> yaml_cache_factors_map(
    const YAML::Node& map_node,
    std::string_view key) {
  std::map<std::string, std::string> result;
  if (!map_node.IsDefined() || !map_node.IsMap()) {
    return result;
  }
  const YAML::Node node = map_node[std::string(key)];
  if (!node.IsDefined() || node.IsNull() || !node.IsMap()) {
    return result;
  }
  for (const auto& kv : node) {
    if (!kv.first.IsScalar() || !kv.second.IsScalar()) {
      continue;
    }
    result.emplace(kv.first.Scalar(), kv.second.Scalar());
  }
  return result;
}

// Проверяет, заполнен ли объект SynctlRuntime значениями по умолчанию.
struct ResolvedRuntime {
  std::string executable;
  std::ostream* out = &std::cout;
  std::ostream* err = &std::cerr;
  std::optional<bool> force_tty;
  const SynctlRuntime* user_rt = nullptr;

  [[nodiscard]] int run_command(
      const std::vector<std::string>& args,
      const std::map<std::string, std::string>& env_overrides) const {
    if (user_rt != nullptr && user_rt->run_command) {
      return user_rt->run_command(args, env_overrides);
    }
    return posix_run_command(args, env_overrides);
  }

  [[nodiscard]] bool is_pid_running(pid_t pid) const {
    if (user_rt != nullptr && user_rt->is_pid_running) {
      return user_rt->is_pid_running(pid);
    }
    return pid_running(pid);
  }

  [[nodiscard]] int send_signal(pid_t pid, int sig) const {
    if (user_rt != nullptr && user_rt->send_signal) {
      return user_rt->send_signal(pid, sig);
    }
    if (::kill(pid, sig) == 0) {
      return 0;
    }
    return -errno;
  }

  void sleep_ms(int ms) const {
    if (user_rt != nullptr && user_rt->sleep_ms) {
      user_rt->sleep_ms(ms);
      return;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(ms));
  }
};

[[nodiscard]] ResolvedRuntime resolve_runtime(const SynctlRuntime& rt) {
  ResolvedRuntime res;
  res.executable =
      rt.executable.empty() ? default_synctl_executable() : rt.executable;
  res.out = (rt.out != nullptr) ? rt.out : &std::cout;
  res.err = (rt.err != nullptr) ? rt.err : &std::cerr;
  res.force_tty = rt.force_tty;
  res.user_rt = &rt;
  return res;
}

}  // namespace

// ============================================================================
// Вспомогательные функции перечисления и процессов
// ============================================================================

std::string_view to_string(SynctlAction action) noexcept {
  switch (action) {
    case SynctlAction::Start:
      return "start";
    case SynctlAction::Stop:
      return "stop";
    case SynctlAction::Restart:
      return "restart";
  }
  return "start";
}

std::optional<SynctlAction> parse_synctl_action(
    std::string_view value) noexcept {
  if (value == "start") {
    return SynctlAction::Start;
  }
  if (value == "stop") {
    return SynctlAction::Stop;
  }
  if (value == "restart") {
    return SynctlAction::Restart;
  }
  return std::nullopt;
}

std::string default_synctl_executable() {
  std::error_code ec;
  const auto exe = std::filesystem::read_symlink("/proc/self/exe", ec);
  if (!ec && !exe.empty()) {
    return exe.string();
  }
  return "pcp-server";
}

bool pid_running(pid_t pid) {
  if (pid <= 0) {
    return false;
  }

  if (::kill(pid, 0) != 0) {
    if (errno != EPERM) {
      return false;
    }
  }

  // В контейнерах осиротевшие zombie-процессы могут сохранять PID; проверяем /proc/<pid>/status.
  try {
    std::ifstream status_file("/proc/" + std::to_string(pid) + "/status");
    if (status_file.is_open()) {
      std::ostringstream oss;
      oss << status_file.rdbuf();
      if (oss.str().find("zombie") != std::string::npos) {
        return false;
      }
    }
  } catch (...) {
    // Если /proc недоступен, считаем процесс работающим.
  }

  return true;
}

void synctl_write(std::string_view message,
                  std::string_view colour,
                  std::ostream& stream,
                  std::optional<bool> force_tty) {
  const bool should_colour = stream_is_tty(stream, force_tty);
  if (!should_colour) {
    stream << message << '\n';
  } else {
    stream << colour << message << ANSI_NORMAL << '\n';
  }
}

[[noreturn]] void synctl_abort(std::string_view message,
                               std::string_view colour,
                               std::ostream& stream,
                               std::optional<bool> force_tty) {
  synctl_write(message, colour, stream, force_tty);
  throw SynctlAbortError(std::string(message));
}

bool synctl_start(
    const std::string& pidfile,
    const std::string& app,
    const std::vector<std::string>& config_files,
    bool daemonize,
    const std::map<std::string, std::string>& env_overrides,
    const SynctlRuntime& runtime) {
  const ResolvedRuntime rt = resolve_runtime(runtime);

  if (std::filesystem::exists(pidfile)) {
    const pid_t existing_pid = read_pid_file(pidfile);
    if (rt.is_pid_running(existing_pid)) {
      *rt.out << app << " already running\n";
      return true;
    }
  }

  std::vector<std::string> args;
  args.reserve(3 + config_files.size() * 2 + (daemonize ? 1 : 0));
  args.push_back(rt.executable);
  args.emplace_back("-m");
  args.push_back(app);
  for (const auto& c : config_files) {
    args.emplace_back("-c");
    args.push_back(c);
  }
  if (daemonize) {
    args.emplace_back("--daemonize");
  }

  const int returncode = rt.run_command(args, env_overrides);
  const std::string joined_configs = join_comma(config_files);

  if (returncode == 0) {
    synctl_write(
        "started " + app + "(" + joined_configs + ")",
        ANSI_GREEN,
        *rt.out,
        rt.force_tty);
    return true;
  }

  std::string err = app + "(" + joined_configs +
                    ") failed to start (exit code: " +
                    std::to_string(returncode) +
                    "). Check the Synapse logfile";
  if (daemonize) {
    err += ", or run synctl with --no-daemonize";
  }
  err += ".";
  synctl_write(err, ANSI_RED, *rt.err, rt.force_tty);
  return false;
}

std::optional<pid_t> synctl_stop(
    const std::string& pidfile,
    const std::string& app,
    const SynctlRuntime& runtime) {
  const ResolvedRuntime rt = resolve_runtime(runtime);

  if (std::filesystem::exists(pidfile)) {
    const pid_t pid = read_pid_file(pidfile);
    const int rc = rt.send_signal(pid, SIGTERM);
    if (rc == 0) {
      synctl_write("stopped " + app, ANSI_GREEN, *rt.out, rt.force_tty);
      return pid;
    }
    const int err_code = (rc < 0) ? -rc : rc;
    if (err_code == ESRCH) {
      synctl_write(app + " not running", ANSI_YELLOW, *rt.out, rt.force_tty);
    } else if (err_code == EPERM) {
      synctl_abort(
          "Cannot stop " + app + ": Operation not permitted",
          ANSI_RED,
          *rt.err,
          rt.force_tty);
    } else {
      synctl_abort(
          "Cannot stop " + app + ": Unknown error",
          ANSI_RED,
          *rt.err,
          rt.force_tty);
    }
  } else {
    synctl_write(
        "No running worker of " + app + " found (from " + pidfile +
            ")\nThe process might be managed by another controller (e.g. systemd)",
        ANSI_YELLOW,
        *rt.out,
        rt.force_tty);
  }

  return std::nullopt;
}

// ============================================================================
// Парсинг аргументов и основной сценарий synctl
// ============================================================================

std::string synctl_usage() {
  return "usage: synctl [-h] [-w WORKERCONFIG] [-a WORKERCONFIGDIR] "
         "[--no-daemonize] {start,stop,restart} [configfile]\n"
         "\n"
         "positional arguments:\n"
         "  {start,stop,restart}  whether to start, stop or restart the synapse\n"
         "  configfile            the homeserver config file. Defaults to "
         "homeserver.yaml. May also be a directory with *.yaml files\n"
         "\n"
         "options:\n"
         "  -h, --help            show this help message and exit\n"
         "  -w WORKERCONFIG, --worker WORKERCONFIG\n"
         "                        start or stop a single worker\n"
         "  -a WORKERCONFIGDIR, --all-processes WORKERCONFIGDIR\n"
         "                        start or stop all the workers in the given "
         "directory and the main synapse process\n"
         "  --no-daemonize        Run synapse in the foreground for debugging. "
         "Will work only if the daemonize option is not set in the config.\n";
}

SynctlOptions parse_synctl_args(const std::vector<std::string>& args) {
  SynctlOptions opts;
  std::vector<std::string> positionals;

  for (std::size_t i = 0; i < args.size(); ++i) {
    const std::string& arg = args[i];
    if (arg == "-h" || arg == "--help") {
      opts.show_help = true;
      return opts;
    }
    if (arg == "-w" || arg == "--worker") {
      if (i + 1 >= args.size()) {
        throw std::invalid_argument(
            "argument -w/--worker: expected one argument");
      }
      opts.worker = args[++i];
      continue;
    }
    constexpr std::string_view kWorkerPrefix = "--worker=";
    if (arg.starts_with(kWorkerPrefix)) {
      opts.worker = arg.substr(kWorkerPrefix.size());
      continue;
    }
    if (arg == "-a" || arg == "--all-processes") {
      if (i + 1 >= args.size()) {
        throw std::invalid_argument(
            "argument -a/--all-processes: expected one argument");
      }
      opts.all_processes = args[++i];
      continue;
    }
    constexpr std::string_view kAllPrefix = "--all-processes=";
    if (arg.starts_with(kAllPrefix)) {
      opts.all_processes = arg.substr(kAllPrefix.size());
      continue;
    }
    if (arg == "--no-daemonize") {
      opts.daemonize = false;
      continue;
    }
    if (!arg.empty() && arg[0] == '-') {
      throw std::invalid_argument("unrecognized argument: " + arg);
    }
    positionals.push_back(arg);
  }

  if (positionals.empty()) {
    throw std::invalid_argument(
        "the following arguments are required: action");
  }
  if (positionals.size() > 2) {
    throw std::invalid_argument(
        "unrecognized positional argument: " + positionals[2]);
  }

  const auto parsed_action = parse_synctl_action(positionals[0]);
  if (!parsed_action.has_value()) {
    throw std::invalid_argument(
        "invalid choice: '" + positionals[0] +
        "' (choose from 'start', 'stop', 'restart')");
  }
  opts.action = *parsed_action;

  if (positionals.size() == 2) {
    opts.configfile = positionals[1];
  }

  return opts;
}

int run_synctl(const SynctlOptions& options, const SynctlRuntime& runtime) {
  const ResolvedRuntime rt = resolve_runtime(runtime);

  if (options.show_help) {
    *rt.out << synctl_usage();
    return 0;
  }

  if (options.worker.has_value() && options.all_processes.has_value()) {
    synctl_write(
        "Cannot use \"--worker\" with \"--all-processes\"",
        ANSI_NORMAL,
        *rt.err,
        rt.force_tty);
    return 1;
  }
  if (!options.daemonize && options.all_processes.has_value()) {
    synctl_write(
        "Cannot use \"--no-daemonize\" with \"--all-processes\"",
        ANSI_NORMAL,
        *rt.err,
        rt.force_tty);
    return 1;
  }

  const std::string& configfile = options.configfile;
  if (!std::filesystem::exists(configfile)) {
    std::ostringstream oss;
    oss << "Config file " << configfile << " does not exist.\n"
        << "To generate a config file, run:\n"
        << "    " << rt.executable << " -m " << MAIN_PROCESS << " -c "
        << configfile
        << " --generate-config --server-name=<server name> "
           "--report-stats=<yes/no>\n";
    synctl_write(oss.str(), ANSI_NORMAL, *rt.err, rt.force_tty);
    return 1;
  }

  try {
    // Собираем и объединяем все YAML-файлы конфигурации (файл или каталог *.yaml).
    const auto config_files = pcp::config::find_config_files({configfile});
    YAML::Node merged_config(YAML::NodeType::Map);
    for (const auto& cfg_file : config_files) {
      const YAML::Node yaml_cfg = pcp::config::read_yaml_file(cfg_file);
      if (yaml_cfg.IsDefined() && yaml_cfg.IsMap()) {
        for (const auto& kv : yaml_cfg) {
          if (kv.first.IsScalar()) {
            merged_config[kv.first.Scalar()] = YAML::Clone(kv.second);
          }
        }
      }
    }

    if (!merged_config["pid_file"].IsDefined() ||
        merged_config["pid_file"].IsNull() ||
        !merged_config["pid_file"].IsScalar()) {
      synctl_write(
          "Missing mandatory 'pid_file' key in config file " + configfile,
          ANSI_RED,
          *rt.err,
          rt.force_tty);
      return 1;
    }

    const std::string pidfile = merged_config["pid_file"].Scalar();
    const auto cache_factor =
        yaml_truthy_scalar(merged_config, "synctl_cache_factor");
    const auto cache_factors =
        yaml_cache_factors_map(merged_config, "synctl_cache_factors");

    bool start_stop_synapse = true;
    std::map<std::string, std::string> base_env;

    if (cache_factor.has_value()) {
      synctl_write(
          SYNCTL_CACHE_FACTOR_WARNING, ANSI_NORMAL, *rt.out, rt.force_tty);
      base_env["SYNAPSE_CACHE_FACTOR"] = *cache_factor;
    }

    for (const auto& [cache_name, factor] : cache_factors) {
      base_env["SYNAPSE_CACHE_FACTOR_" + ascii_to_upper(cache_name)] = factor;
    }

    std::vector<std::string> worker_configfiles;
    if (options.worker.has_value()) {
      start_stop_synapse = false;
      const std::string& worker_configfile = *options.worker;
      if (!std::filesystem::exists(worker_configfile)) {
        synctl_write(
            "No worker config found at '" + worker_configfile + "'",
            ANSI_NORMAL,
            *rt.err,
            rt.force_tty);
        return 1;
      }
      worker_configfiles.push_back(worker_configfile);
    }

    if (options.all_processes.has_value()) {
      // Чтобы запускать главный процесс через -a, в каталоге должен быть файл воркера
      // с worker_app == "synapse.app.homeserver".
      start_stop_synapse = false;
      const std::string& worker_configdir = *options.all_processes;
      if (!std::filesystem::is_directory(worker_configdir)) {
        synctl_write(
            "No worker config directory found at '" + worker_configdir + "'",
            ANSI_NORMAL,
            *rt.err,
            rt.force_tty);
        return 1;
      }

      std::vector<std::string> found_yaml;
      for (const auto& entry :
           std::filesystem::directory_iterator(worker_configdir)) {
        const auto& path = entry.path();
        const std::string fname = path.filename().string();
        if (!fname.empty() && fname[0] != '.' && path.extension() == ".yaml") {
          found_yaml.push_back(path.string());
        }
      }
      std::sort(found_yaml.begin(), found_yaml.end());
      worker_configfiles.insert(
          worker_configfiles.end(), found_yaml.begin(), found_yaml.end());
    }

    std::vector<Worker> workers;
    workers.reserve(worker_configfiles.size());
    for (const auto& worker_configfile : worker_configfiles) {
      const YAML::Node worker_config =
          pcp::config::read_yaml_file(worker_configfile);
      if (!worker_config.IsDefined() || !worker_config.IsMap() ||
          !worker_config["worker_app"].IsDefined() ||
          !worker_config["worker_app"].IsScalar()) {
        synctl_write(
            "Missing mandatory 'worker_app' in worker config " +
                worker_configfile,
            ANSI_RED,
            *rt.err,
            rt.force_tty);
        return 1;
      }

      const std::string worker_app = worker_config["worker_app"].Scalar();
      std::string worker_pidfile;
      std::optional<std::string> worker_cache_factor;
      std::map<std::string, std::string> worker_cache_factors;

      if (worker_app == MAIN_PROCESS) {
        // Главный процесс наследует pid_file и cache_factor из основного конфига,
        // если они не переопределены в файле воркера.
        const auto override_pid = yaml_truthy_scalar(worker_config, "pid_file");
        worker_pidfile = override_pid.has_value() ? *override_pid : pidfile;

        const auto override_cf =
            yaml_truthy_scalar(worker_config, "synctl_cache_factor");
        worker_cache_factor =
            override_cf.has_value() ? override_cf : cache_factor;

        const auto override_cfs =
            yaml_cache_factors_map(worker_config, "synctl_cache_factors");
        worker_cache_factors =
            !override_cfs.empty() ? override_cfs : cache_factors;

        // Главный процесс не поддерживает параметры worker_* (кроме worker_app).
        for (const auto& kv : worker_config) {
          if (!kv.first.IsScalar()) {
            continue;
          }
          const std::string key = kv.first.Scalar();
          if (key == "worker_app") {
            continue;
          }
          if (key.starts_with("worker_")) {
            synctl_abort(
                "Main process cannot use worker_* config",
                ANSI_RED,
                *rt.err,
                rt.force_tty);
          }
        }
      } else {
        if (!worker_config["worker_pid_file"].IsDefined() ||
            !worker_config["worker_pid_file"].IsScalar()) {
          synctl_write(
              "Missing mandatory 'worker_pid_file' in worker config " +
                  worker_configfile,
              ANSI_RED,
              *rt.err,
              rt.force_tty);
          return 1;
        }
        worker_pidfile = worker_config["worker_pid_file"].Scalar();
        worker_cache_factor =
            yaml_truthy_scalar(worker_config, "synctl_cache_factor");
        worker_cache_factors =
            yaml_cache_factors_map(worker_config, "synctl_cache_factors");
      }

      workers.push_back(Worker{
          worker_app,
          worker_configfile,
          std::move(worker_pidfile),
          std::move(worker_cache_factor),
          std::move(worker_cache_factors),
      });
    }

    // Фаза остановки (stop или restart).
    if (options.action == SynctlAction::Stop ||
        options.action == SynctlAction::Restart) {
      std::vector<pid_t> running_pids;
      for (const auto& worker : workers) {
        if (const auto pid = synctl_stop(worker.pidfile, worker.app, runtime);
            pid.has_value()) {
          running_pids.push_back(*pid);
        }
      }

      if (start_stop_synapse) {
        if (const auto pid =
                synctl_stop(pidfile, std::string(MAIN_PROCESS), runtime);
            pid.has_value()) {
          running_pids.push_back(*pid);
        }
      }

      if (!running_pids.empty()) {
        synctl_write(
            "Waiting for processes to exit...",
            ANSI_NORMAL,
            *rt.out,
            rt.force_tty);
        for (const pid_t running_pid : running_pids) {
          while (rt.is_pid_running(running_pid)) {
            rt.sleep_ms(200);
          }
        }
        synctl_write(
            "All processes exited", ANSI_NORMAL, *rt.out, rt.force_tty);
      }
    }

    // Фаза запуска (start или restart).
    if (options.action == SynctlAction::Start ||
        options.action == SynctlAction::Restart) {
      bool error = false;
      if (start_stop_synapse) {
        if (!synctl_start(
                pidfile,
                std::string(MAIN_PROCESS),
                {configfile},
                options.daemonize,
                base_env,
                runtime)) {
          error = true;
        }
      }

      for (const auto& worker : workers) {
        // Копируем базовое окружение для каждого воркера, чтобы переопределения
        // cache_factor не протекали в соседние воркеры.
        std::map<std::string, std::string> worker_env = base_env;
        if (worker.cache_factor.has_value()) {
          worker_env["SYNAPSE_CACHE_FACTOR"] = *worker.cache_factor;
        }
        for (const auto& [cache_name, factor] : worker.cache_factors) {
          worker_env["SYNAPSE_CACHE_FACTOR_" + ascii_to_upper(cache_name)] =
              factor;
        }

        if (!synctl_start(
                worker.pidfile,
                worker.app,
                {configfile, worker.configfile},
                options.daemonize,
                worker_env,
                runtime)) {
          error = true;
        }
      }

      if (error) {
        return 1;
      }
    }

    return 0;
  } catch (const SynctlAbortError&) {
    return 1;
  } catch (const pcp::config::ConfigError& e) {
    synctl_write(e.format(), ANSI_RED, *rt.err, rt.force_tty);
    return 1;
  } catch (const std::exception& e) {
    synctl_write(e.what(), ANSI_RED, *rt.err, rt.force_tty);
    return 1;
  }
}

int synctl_main(const std::vector<std::string>& args,
                std::ostream& out,
                std::ostream& err) {
  SynctlOptions opts;
  try {
    opts = parse_synctl_args(args);
  } catch (const std::exception& e) {
    err << "error: " << e.what() << '\n' << synctl_usage();
    return 2;
  }

  SynctlRuntime rt;
  rt.out = &out;
  rt.err = &err;
  return run_synctl(opts, rt);
}

int synctl_main(int argc,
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
  return synctl_main(args, out, err);
}

}  // namespace pcp::scripts
