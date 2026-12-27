#pragma once

#include "pcp/pch.hpp"

#include <concepts>
#include <csignal>
#include <sys/types.h>
#include <type_traits>

namespace pcp::util {

// ============================================================================
// Часть 1: Отмена запросов (перевод synapse/util/cancellation.py + CancellationToken)
// ============================================================================

// Исключение, выбрасываемое при отмене операции/запроса (аналог CancelledError).
class CancelledError : public std::runtime_error {
 public:
  explicit CancelledError(const std::string& message = "Operation cancelled")
      : std::runtime_error(message) {}
};

namespace detail {
struct CancellationState;
}  // namespace detail

class CancellationSource;
class CancellationCallbackGuard;

// Потокобезопасный токен отмены, передаваемый по значению в обработчики запросов.
class CancellationToken {
 public:
  // Токен по умолчанию не поддерживает отмену (is_cancelled() == false).
  CancellationToken() = default;

  static CancellationToken none() noexcept { return CancellationToken{}; }

  bool is_cancelled() const noexcept;
  bool can_be_cancelled() const noexcept;
  std::string reason() const;

  // Выбрасывает CancelledError, если токен отменён.
  void throw_if_cancelled() const;

  // Регистрирует колбэк отмены; если токен уже отменён, вызывает callback немедленно.
  // Возвращает ID регистрации (0, если колбэк выполнен сразу или токен не отменяем).
  uint64_t on_cancel(std::function<void()> callback) const;

  // Снимает ранее зарегистрированный колбэк по ID.
  bool unregister_callback(uint64_t registration_id) const;

  // Регистрирует колбэк с автоматическим снятием при выходе из области видимости.
  CancellationCallbackGuard on_cancel_scoped(
      std::function<void()> callback) const;

 private:
  friend class CancellationSource;
  explicit CancellationToken(std::shared_ptr<detail::CancellationState> state);

  std::shared_ptr<detail::CancellationState> state_;
};

// RAII-обёртка над регистрацией колбэка отмены.
class CancellationCallbackGuard {
 public:
  CancellationCallbackGuard() = default;
  CancellationCallbackGuard(CancellationToken token, uint64_t registration_id);
  ~CancellationCallbackGuard();

  CancellationCallbackGuard(const CancellationCallbackGuard&) = delete;
  CancellationCallbackGuard& operator=(const CancellationCallbackGuard&) =
      delete;
  CancellationCallbackGuard(CancellationCallbackGuard&& other) noexcept;
  CancellationCallbackGuard& operator=(
      CancellationCallbackGuard&& other) noexcept;

  void reset();
  void dismiss() noexcept;
  bool active() const noexcept { return registration_id_ != 0; }

 private:
  CancellationToken token_;
  uint64_t registration_id_ = 0;
};

// Источник управления отменой, порождающий один или несколько CancellationToken.
class CancellationSource {
 public:
  CancellationSource();
  ~CancellationSource();

  CancellationSource(const CancellationSource&) = delete;
  CancellationSource& operator=(const CancellationSource&) = delete;
  CancellationSource(CancellationSource&& other) noexcept = default;
  CancellationSource& operator=(CancellationSource&& other) noexcept = default;

  CancellationToken token() const;
  bool is_cancelled() const noexcept;

  // Переводит источник в отменённое состояние и вызывает все зарегистрированные колбэки.
  // Возвращает true, если отмена произошла впервые.
  bool cancel(std::string reason = "Operation cancelled");

  // Создаёт дочерний источник, автоматически отменяемый при отмене родительского токена.
  static CancellationSource create_linked(const CancellationToken& parent);

 private:
  std::shared_ptr<detail::CancellationState> state_;
};

// Обёртка-маркер отменяемого обработчика (аналог декоратора @cancellable в cancellation.py).
template <typename Fn>
struct CancellableWrapper {
  static constexpr bool cancellable = true;
  Fn fn;

  template <typename... Args>
  decltype(auto) operator()(Args&&... args) const {
    return std::invoke(fn, std::forward<Args>(args)...);
  }

  template <typename... Args>
  decltype(auto) operator()(Args&&... args) {
    return std::invoke(fn, std::forward<Args>(args)...);
  }
};

template <typename Fn>
CancellableWrapper<std::decay_t<Fn>> make_cancellable(Fn&& fn) {
  return CancellableWrapper<std::decay_t<Fn>>{std::forward<Fn>(fn)};
}

template <typename T>
struct is_cancellable_callable : std::false_type {};

template <typename Fn>
struct is_cancellable_callable<CancellableWrapper<Fn>> : std::true_type {};

template <typename T>
inline constexpr bool is_cancellable_callable_v =
    is_cancellable_callable<std::decay_t<T>>::value;

// Проверка признака @cancellable на этапе компиляции (аналог is_function_cancellable).
template <typename Fn>
constexpr bool is_function_cancellable(const Fn&) noexcept {
  if constexpr (is_cancellable_callable_v<Fn>) {
    return true;
  } else if constexpr (requires {
                         { std::decay_t<Fn>::cancellable } -> std::convertible_to<bool>;
                       }) {
    return static_cast<bool>(std::decay_t<Fn>::cancellable);
  } else {
    return false;
  }
}

// Потокобезопасный реестр имён отменяемых сервлетов/обработчиков во время выполнения.
class CancellableRegistry {
 public:
  void mark_cancellable(const std::string& handler_name);
  bool is_cancellable(const std::string& handler_name) const;
  void clear();

 private:
  mutable std::mutex mutex_;
  std::unordered_set<std::string> handlers_;
};

// ============================================================================
// Часть 2: Системные лимиты ресурсов (перевод synapse/util/rlimit.py)
// ============================================================================

struct ResourceLimitResult {
  bool nofile_updated = false;
  bool core_updated = false;
  uint64_t applied_nofile_soft = 0;
  uint64_t applied_nofile_hard = 0;
  std::string warning_message;
};

// Изменяет мягкий лимит открытых файловых дескрипторов (RLIMIT_NOFILE) и снимает лимит core dump
// (RLIMIT_CORE = RLIM_INFINITY). При soft_file_no == 0 использует текущий hard-лимит.
// Ошибки не выбрасывают исключение, а возвращаются в warning_message (аналог rlimit.py).
ResourceLimitResult change_resource_limit(int64_t soft_file_no = 0);

// Возвращает текущую пару (soft, hard) для RLIMIT_NOFILE или std::nullopt при ошибке.
std::optional<std::pair<uint64_t, uint64_t>> get_nofile_limit();

// ============================================================================
// Часть 3: PID-файл и демонизация процесса (перевод synapse/util/daemonize.py)
// ============================================================================

// Потокобезопасная RAII-обёртка над PID-файлом с эксклюзивной блокировкой flock().
class PidFile {
 public:
  PidFile() = default;
  ~PidFile();

  PidFile(const PidFile&) = delete;
  PidFile& operator=(const PidFile&) = delete;
  PidFile(PidFile&& other) noexcept;
  PidFile& operator=(PidFile&& other) noexcept;

  // Создаёт/открывает PID-файл и захватывает неблокирующую эксклюзивную блокировку flock.
  // Бросает std::system_error при невозможности открыть файл или получить блокировку.
  static PidFile acquire(const std::string& pid_file_path,
                         bool auto_remove = true);

  // Записывает идентификатор процесса в заблокированный PID-файл (с усечением и сбросом).
  void write_pid(pid_t pid = 0);

  // Читает PID из существующего файла (возвращает std::nullopt, если файла нет или он некорректен).
  static std::optional<pid_t> read_pid(const std::string& pid_file_path);

  // Проверяет, существует ли процесс с данным PID (через kill(pid, 0)).
  static bool is_process_running(pid_t pid) noexcept;

  // Удаляет PID-файл и освобождает блокировку.
  void remove();

  // Освобождает владение дескриптором без удаления файла (например, для передачи дочернему процессу).
  int release_fd() noexcept;

  bool is_locked() const noexcept { return fd_ >= 0; }
  int fd() const noexcept { return fd_; }
  const std::string& path() const noexcept { return path_; }

 private:
  PidFile(int fd, std::string path, bool auto_remove);

  int fd_ = -1;
  std::string path_;
  bool auto_remove_ = false;
};

struct DaemonizeOptions {
  std::string pid_file;
  std::string chdir = "/";
  // Вызывать std::exit(1) при ошибке создания/блокировки pidfile (точное поведение daemonize.py).
  // При false выбрасывает std::system_error / std::runtime_error.
  bool exit_on_error = true;
  // Завершать процесс по SIGTERM немедленно после удаления pidfile (как в daemonize.py).
  bool exit_on_sigterm = false;
  // Хуки до/после fork() (аналог PreserveLoggingContext вокруг os.fork()).
  std::function<void()> pre_fork_hook{};
  std::function<void()> post_fork_hook{};
  // Пользовательский колбэк логирования событий демонизации.
  std::function<void(const std::string&)> log_callback{};
};

// Демонизирует текущий процесс (flock pidfile -> fork -> _exit(0) в родителе ->
// setsid -> перенаправление stdin/stdout/stderr в /dev/null -> terminate handler ->
// umask(0027) -> chdir -> запись PID -> SIGTERM + atexit очистка).
void daemonize_process(const DaemonizeOptions& options);

// Удобная перегрузка, повторяющая сигнатуру daemonize_process(pid_file, chdir) из daemonize.py.
void daemonize_process(
    const std::string& pid_file,
    const std::string& chdir = "/",
    std::function<void(const std::string&)> log_callback = {});

// Флаг получения сигнала SIGTERM демоном (async-signal-safe).
bool daemon_stop_requested() noexcept;
void reset_daemon_stop_requested() noexcept;

}  // namespace pcp::util
