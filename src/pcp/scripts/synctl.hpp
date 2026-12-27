#pragma once

// Контроллер запуска, остановки и перезапуска главного процесса и воркеров PCP Server.
// Перевод synapse/_scripts/synctl.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include <sys/types.h>

#include <functional>
#include <iostream>
#include <map>
#include <optional>
#include <ostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace pcp::scripts {

// ============================================================================
// Константы synctl (synapse/_scripts/synctl.py)
// ============================================================================

inline constexpr std::string_view MAIN_PROCESS = "synapse.app.homeserver";

inline constexpr std::string_view ANSI_GREEN = "\x1b[1;32m";
inline constexpr std::string_view ANSI_YELLOW = "\x1b[1;33m";
inline constexpr std::string_view ANSI_RED = "\x1b[1;31m";
inline constexpr std::string_view ANSI_NORMAL = "\x1b[m";

inline constexpr std::string_view SYNCTL_CACHE_FACTOR_WARNING =
    "Setting 'synctl_cache_factor' in the config is deprecated. Instead, please do\n"
    "one of the following:\n"
    " - Either set the environment variable 'SYNAPSE_CACHE_FACTOR'\n"
    " - or set 'caches.global_factor' in the homeserver config.\n"
    "--------------------------------------------------------------------------------";

// ============================================================================
// Исключение досрочного аварийного завершения synctl (аналог abort() -> sys.exit(1))
// ============================================================================

class SynctlAbortError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// ============================================================================
// Описание процесса-воркера, параметров CLI и системного окружения
// ============================================================================

// Описание отдельного процесса воркера (перевод collections.namedtuple Worker).
struct Worker {
  std::string app;
  std::string configfile;
  std::string pidfile;
  std::optional<std::string> cache_factor;
  std::map<std::string, std::string> cache_factors;

  [[nodiscard]] bool operator==(const Worker&) const = default;
};

// Действие контроллера synctl.
enum class SynctlAction {
  Start,
  Stop,
  Restart,
};

[[nodiscard]] std::string_view to_string(SynctlAction action) noexcept;
[[nodiscard]] std::optional<SynctlAction> parse_synctl_action(
    std::string_view value) noexcept;

// Разобранные параметры командной строки synctl.
struct SynctlOptions {
  SynctlAction action = SynctlAction::Start;
  std::string configfile = "homeserver.yaml";
  std::optional<std::string> worker;
  std::optional<std::string> all_processes;
  bool daemonize = true;
  bool show_help = false;

  [[nodiscard]] bool operator==(const SynctlOptions&) const = default;
};

// Абстракция системных вызовов (по умолчанию использует реальные POSIX fork/exec/kill/sleep;
// допускает подмену колбэков в модульных тестах без порождения реальных демонов).
struct SynctlRuntime {
  // Путь к исполняемому файлу сервера (по умолчанию определяется через /proc/self/exe).
  std::string executable;
  // Запускает дочерний процесс с аргументами и переопределениями переменных окружения;
  // возвращает код возврата процесса (0 при успехе).
  std::function<int(const std::vector<std::string>& args,
                    const std::map<std::string, std::string>& env_overrides)>
      run_command;
  // Проверяет, работает ли процесс с указанным PID (по умолчанию pid_running()).
  std::function<bool(pid_t pid)> is_pid_running;
  // Отправляет POSIX-сигнал процессу; возвращает 0 при успехе или -errno при ошибке.
  std::function<int(pid_t pid, int sig)> send_signal;
  // Ожидает указанное количество миллисекунд (по умолчанию std::this_thread::sleep_for).
  std::function<void(int milliseconds)> sleep_ms;

  std::ostream* out = &std::cout;
  std::ostream* err = &std::cerr;
  // Переопределение признака TTY для ANSI-раскраски (nullopt -> автоопределение isatty).
  std::optional<bool> force_tty = std::nullopt;
};

// ============================================================================
// Операции управления процессами и точки входа CLI
// ============================================================================

// Возвращает путь к текущему исполняемому файлу (/proc/self/exe или "pcp-server").
[[nodiscard]] std::string default_synctl_executable();

// Проверяет, существует ли и не является ли zombie процесс с указанным PID.
[[nodiscard]] bool pid_running(pid_t pid);

// Записывает сообщение в поток с ANSI-раскраской, если поток подключён к TTY.
void synctl_write(std::string_view message,
                  std::string_view colour = ANSI_NORMAL,
                  std::ostream& stream = std::cout,
                  std::optional<bool> force_tty = std::nullopt);

// Выводит сообщение об ошибке в поток и выбрасывает SynctlAbortError (аналог abort()).
[[noreturn]] void synctl_abort(std::string_view message,
                               std::string_view colour = ANSI_RED,
                               std::ostream& stream = std::cerr,
                               std::optional<bool> force_tty = std::nullopt);

// Пытается запустить главный процесс или воркер Synapse/PCP.
// Возвращает true, если процесс успешно запущен или уже работал; false при ошибке запуска.
[[nodiscard]] bool synctl_start(
    const std::string& pidfile,
    const std::string& app,
    const std::vector<std::string>& config_files,
    bool daemonize,
    const std::map<std::string, std::string>& env_overrides = {},
    const SynctlRuntime& runtime = {});

// Отправляет SIGTERM процессу из pidfile.
// Возвращает PID остановленного процесса или std::nullopt, если процесс не был запущен.
// При EPERM или неизвестной системной ошибке выбрасывает SynctlAbortError.
[[nodiscard]] std::optional<pid_t> synctl_stop(
    const std::string& pidfile,
    const std::string& app,
    const SynctlRuntime& runtime = {});

// Формирует текст справки по аргументам командной строки synctl.
[[nodiscard]] std::string synctl_usage();

// Разбирает аргументы командной строки (без argv[0]).
// Выбрасывает std::invalid_argument при ошибках синтаксиса аргументов.
[[nodiscard]] SynctlOptions parse_synctl_args(
    const std::vector<std::string>& args);

// Выполняет сценарий synctl (start / stop / restart) для главного процесса и/или воркеров.
// Возвращает код выхода процесса (0 при успехе, 1 при ошибке).
[[nodiscard]] int run_synctl(const SynctlOptions& options,
                             const SynctlRuntime& runtime = {});

// Точка входа CLI (вектор аргументов без argv[0]).
[[nodiscard]] int synctl_main(const std::vector<std::string>& args,
                              std::ostream& out = std::cout,
                              std::ostream& err = std::cerr);

// Перегрузка точки входа CLI для прямого вызова из main(int argc, char** argv).
[[nodiscard]] int synctl_main(int argc,
                              char* const* argv,
                              std::ostream& out = std::cout,
                              std::ostream& err = std::cerr);

}  // namespace pcp::scripts
