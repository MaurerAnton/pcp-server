#include "pcp/app/complement_fork_starter.hpp"

#include "pcp/app/homeserver.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/scripts/update_synapse_database.hpp"
#include "pcp/util/stringutils.hpp"

#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <mutex>
#include <stdexcept>
#include <thread>

namespace pcp::app {

namespace {

// Исходные обработчики сигналов до установки наших (аналог _original_signal_handlers).
std::map<int, struct sigaction> g_original_signal_handlers;
std::mutex g_original_signal_handlers_mutex;

std::vector<pid_t> g_child_pids;
std::mutex g_child_pids_mutex;

// Глобальный прокси-реактор (аналог установленного через installReactor).
std::shared_ptr<ProxiedReactor>& global_proxy_reactor() {
  static std::shared_ptr<ProxiedReactor> instance;
  return instance;
}

// Обработчик SIGINT/SIGTERM родительского процесса: пересылает сигнал детям.
extern "C" void fork_starter_signal_handler(int signum) {
  const char* msg_prefix = "complement_fork_starter: Caught signal ";
  const char* msg_suffix = ". Stopping children.\n";
  const std::string sig_str = std::to_string(signum);
  // Запись через async-signal-safe write().
  (void)!::write(STDERR_FILENO, msg_prefix, std::strlen(msg_prefix));
  (void)!::write(STDERR_FILENO, sig_str.data(), sig_str.size());
  (void)!::write(STDERR_FILENO, msg_suffix, std::strlen(msg_suffix));

  std::lock_guard<std::mutex> lock(g_child_pids_mutex);
  for (const pid_t pid : g_child_pids) {
    if (pid > 0) {
      ::kill(pid, signum);
    }
  }
}

// Регистрирует обработчик сигнала и сохраняет предыдущий (аналог signal.signal).
void install_signal_handler(int sig) {
  struct sigaction prev {};
  struct sigaction sa {};
  sa.sa_handler = fork_starter_signal_handler;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = 0;
  if (::sigaction(sig, &sa, &prev) == 0) {
    std::lock_guard<std::mutex> lock(g_original_signal_handlers_mutex);
    g_original_signal_handlers[sig] = prev;
  }
}

// Запускает дочерний процесс через fork() и выполняет в нём функцию.
// Возвращает PID потомка или -1 при ошибке fork().
pid_t fork_and_run(const std::function<void()>& child_fn) {
  const pid_t pid = ::fork();
  if (pid < 0) {
    return -1;
  }
  if (pid == 0) {
    try {
      child_fn();
    } catch (const std::exception& e) {
      std::cerr << "Forked worker failed: " << e.what() << "\n";
      std::cerr.flush();
      ::_exit(1);
    } catch (...) {
      std::cerr << "Forked worker failed with unknown exception\n";
      std::cerr.flush();
      ::_exit(1);
    }
    ::_exit(0);
  }
  return pid;
}

}  // namespace

void restore_original_signal_handlers() {
  std::lock_guard<std::mutex> lock(g_original_signal_handlers_mutex);
  for (const auto& [sig, action] : g_original_signal_handlers) {
    ::sigaction(sig, &action, nullptr);
  }
}

int run_forked_worker_entrypoint(
    const WorkerMainFunction& func,
    ProxiedReactor& proxy_reactor,
    const std::vector<std::string>& args) {
  // Восстанавливаем стандартные обработчики сигналов, чтобы дочерний процесс
  // начинал с чистого состояния.
  restore_original_signal_handlers();

  // Устанавливаем реальный реактор (в C++-реализации — маркер установки
  // прокси-реактора; выбор asyncio/epoll из env учитывается по аналогии).
  const std::string async_env =
      std::getenv("SYNAPSE_COMPLEMENT_FORKING_LAUNCHER_ASYNC_IO_REACTOR") !=
              nullptr
          ? std::getenv(
                "SYNAPSE_COMPLEMENT_FORKING_LAUNCHER_ASYNC_IO_REACTOR")
          : "0";
  bool use_async = false;
  try {
    use_async = pcp::util::strtobool(async_env);
  } catch (...) {
    use_async = false;
  }
  // Реальный «реактор» в C++ — объект-маркер (в реальной среде исполнения
  // pcp::util::Clock); сохраняем признак режима в прокси-реакторе.
  auto marker = std::make_shared<std::string>(
      use_async ? "asyncio" : "epoll");
  proxy_reactor.install_real_reactor(marker);

  if (!func) {
    throw std::invalid_argument("Worker entrypoint is null");
  }
  return func(args);
}

std::vector<std::vector<std::string>> split_worker_args(
    const std::vector<std::string>& args) {
  std::vector<std::vector<std::string>> result;
  std::vector<std::string> current;
  for (const auto& arg : args) {
    if (arg == "--") {
      if (!current.empty()) {
        result.push_back(std::move(current));
        current.clear();
      }
    } else {
      current.push_back(arg);
    }
  }
  if (!current.empty()) {
    result.push_back(std::move(current));
  }
  return result;
}

std::optional<WorkerMainFunction> resolve_worker_entrypoint(
    const std::string& module_name) {
  // Точки входа, определённые в C++-сборке.
  if (module_name == "synapse.app.homeserver") {
    return [](const std::vector<std::string>& argv) -> int {
      return pcp::app::homeserver_main(argv);
    };
  }
  if (module_name == "synapse._scripts.update_synapse_database") {
    return [](const std::vector<std::string>& argv) -> int {
      return pcp::scripts::update_synapse_database_main(argv);
    };
  }
  return std::nullopt;
}

int complement_fork_starter_main(
    const std::string& db_config,
    const std::vector<std::string>& args) {
  const auto args_by_worker = split_worker_args(args);
  if (args_by_worker.empty()) {
    std::cerr << "complement_fork_starter: no worker argument groups given\n";
    return 2;
  }

  // Устанавливаем глобальный прокси-реактор до разбора воркеров (аналог
  // installReactor(proxy_reactor)).
  auto proxy_reactor = std::make_shared<ProxiedReactor>();
  global_proxy_reactor() = proxy_reactor;

  std::vector<WorkerMainFunction> worker_functions;
  worker_functions.reserve(args_by_worker.size());
  for (const auto& worker_args : args_by_worker) {
    const auto fn = resolve_worker_entrypoint(worker_args.front());
    if (!fn.has_value()) {
      std::cerr << "complement_fork_starter: unknown worker module '"
                << worker_args.front() << "'\n";
      return 1;
    }
    worker_functions.push_back(*fn);
  }

  // Сначала готовим БД отдельным процессом, иначе несколько воркеров
  // одновременно попытаются создать schema_version.
  std::cerr << "===== PREPARING DATABASE =====\n";
  std::cerr.flush();
  const pid_t update_pid = fork_and_run([&db_config, proxy_reactor]() {
    const std::vector<std::string> update_args = {
        "update_synapse_database",
        "--database-config",
        db_config,
        "--run-background-updates",
    };
    (void)run_forked_worker_entrypoint(
        [](const std::vector<std::string>& argv) -> int {
          return pcp::scripts::update_synapse_database_main(argv);
        },
        *proxy_reactor,
        update_args);
  });
  if (update_pid < 0) {
    std::cerr << "complement_fork_starter: fork() failed for database "
                 "preparation: "
              << std::strerror(errno) << "\n";
    return 1;
  }
  int status = 0;
  while (::waitpid(update_pid, &status, 0) < 0 && errno == EINTR) {
  }
  std::cerr << "===== PREPARED DATABASE =====\n";
  std::cerr.flush();

  // Устанавливаем обработчики сигналов для пересылки детям.
  install_signal_handler(SIGINT);
  install_signal_handler(SIGTERM);

  std::vector<pid_t> processes;
  processes.reserve(worker_functions.size());
  for (std::size_t i = 0; i < worker_functions.size(); ++i) {
    const auto fn = worker_functions[i];
    const auto worker_args = args_by_worker[i];
    const pid_t pid = fork_and_run([fn, proxy_reactor, worker_args]() {
      (void)run_forked_worker_entrypoint(fn, *proxy_reactor, worker_args);
    });
    if (pid < 0) {
      std::cerr << "complement_fork_starter: fork() failed for worker '"
                << worker_args.front() << "': " << std::strerror(errno)
                << "\n";
      // Завершаем уже запущенных детей.
      for (const pid_t child : processes) {
        ::kill(child, SIGTERM);
      }
      return 1;
    }
    processes.push_back(pid);
    {
      std::lock_guard<std::mutex> lock(g_child_pids_mutex);
      g_child_pids.push_back(pid);
    }
  }

  // Дожидаемся завершения всех дочерних процессов.
  for (const pid_t pid : processes) {
    int child_status = 0;
    while (::waitpid(pid, &child_status, 0) < 0 && errno == EINTR) {
    }
  }
  {
    std::lock_guard<std::mutex> lock(g_child_pids_mutex);
    g_child_pids.clear();
  }
  return 0;
}

int complement_fork_starter_main(int argc, char* const* argv) {
  if (argc < 2) {
    std::cerr << "usage: complement_fork_starter <db_config> <app> args...\n";
    return 2;
  }
  const std::string db_config = argv[1];
  std::vector<std::string> args;
  for (int i = 2; i < argc; ++i) {
    args.emplace_back(argv[i]);
  }
  return complement_fork_starter_main(db_config, args);
}

}  // namespace pcp::app
