#include "pcp/util/system_utils.hpp"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>

namespace pcp::util {

// ============================================================================
// Часть 1: CancellationToken и CancellationSource
// ============================================================================

namespace detail {

struct CancellationState {
  std::atomic<bool> cancelled{false};
  mutable std::mutex mutex;
  std::string reason;
  uint64_t next_callback_id = 1;
  std::vector<std::pair<uint64_t, std::function<void()>>> callbacks;
  // Хранит регистрацию в родительском токене для автоматической отписки при уничтожении.
  std::vector<std::pair<CancellationToken, uint64_t>> parent_registrations;

  ~CancellationState() {
    for (const auto& [parent_token, reg_id] : parent_registrations) {
      parent_token.unregister_callback(reg_id);
    }
  }
};

}  // namespace detail

CancellationToken::CancellationToken(
    std::shared_ptr<detail::CancellationState> state)
    : state_(std::move(state)) {}

bool CancellationToken::is_cancelled() const noexcept {
  return state_ && state_->cancelled.load(std::memory_order_acquire);
}

bool CancellationToken::can_be_cancelled() const noexcept {
  return static_cast<bool>(state_);
}

std::string CancellationToken::reason() const {
  if (!state_) {
    return {};
  }
  std::lock_guard<std::mutex> lock(state_->mutex);
  return state_->reason;
}

void CancellationToken::throw_if_cancelled() const {
  if (is_cancelled()) {
    const std::string msg = reason();
    throw CancelledError(msg.empty() ? "Operation cancelled" : msg);
  }
}

uint64_t CancellationToken::on_cancel(std::function<void()> callback) const {
  if (!state_ || !callback) {
    return 0;
  }

  bool invoke_now = false;
  uint64_t reg_id = 0;
  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    if (state_->cancelled.load(std::memory_order_acquire)) {
      invoke_now = true;
    } else {
      reg_id = state_->next_callback_id++;
      state_->callbacks.emplace_back(reg_id, std::move(callback));
    }
  }

  if (invoke_now) {
    callback();
    return 0;
  }
  return reg_id;
}

bool CancellationToken::unregister_callback(uint64_t registration_id) const {
  if (!state_ || registration_id == 0) {
    return false;
  }
  std::lock_guard<std::mutex> lock(state_->mutex);
  const auto erased = std::erase_if(
      state_->callbacks, [registration_id](const auto& entry) {
        return entry.first == registration_id;
      });
  return erased > 0;
}

CancellationCallbackGuard CancellationToken::on_cancel_scoped(
    std::function<void()> callback) const {
  const uint64_t id = on_cancel(std::move(callback));
  return CancellationCallbackGuard(*this, id);
}

CancellationCallbackGuard::CancellationCallbackGuard(CancellationToken token,
                                                     uint64_t registration_id)
    : token_(std::move(token)), registration_id_(registration_id) {}

CancellationCallbackGuard::~CancellationCallbackGuard() { reset(); }

CancellationCallbackGuard::CancellationCallbackGuard(
    CancellationCallbackGuard&& other) noexcept
    : token_(std::move(other.token_)),
      registration_id_(other.registration_id_) {
  other.registration_id_ = 0;
}

CancellationCallbackGuard& CancellationCallbackGuard::operator=(
    CancellationCallbackGuard&& other) noexcept {
  if (this != &other) {
    reset();
    token_ = std::move(other.token_);
    registration_id_ = other.registration_id_;
    other.registration_id_ = 0;
  }
  return *this;
}

void CancellationCallbackGuard::reset() {
  if (registration_id_ != 0) {
    token_.unregister_callback(registration_id_);
    registration_id_ = 0;
  }
}

void CancellationCallbackGuard::dismiss() noexcept { registration_id_ = 0; }

CancellationSource::CancellationSource()
    : state_(std::make_shared<detail::CancellationState>()) {}

CancellationSource::~CancellationSource() = default;

CancellationToken CancellationSource::token() const {
  return CancellationToken(state_);
}

bool CancellationSource::is_cancelled() const noexcept {
  return state_ && state_->cancelled.load(std::memory_order_acquire);
}

bool CancellationSource::cancel(std::string reason) {
  if (!state_) {
    return false;
  }

  std::vector<std::pair<uint64_t, std::function<void()>>> callbacks_to_run;
  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    if (state_->cancelled.load(std::memory_order_acquire)) {
      return false;
    }
    state_->reason = std::move(reason);
    state_->cancelled.store(true, std::memory_order_release);
    callbacks_to_run = std::move(state_->callbacks);
    state_->callbacks.clear();
  }

  // Вызываем колбэки вне блокировки мьютекса, гарантируя выполнение всех подписчиков.
  for (auto& [id, cb] : callbacks_to_run) {
    if (!cb) {
      continue;
    }
    try {
      cb();
    } catch (const std::exception& ex) {
      std::cerr << "[pcp::util::CancellationSource] Uncaught exception in "
                   "cancellation callback: "
                << ex.what() << "\n";
    } catch (...) {
      std::cerr << "[pcp::util::CancellationSource] Uncaught unknown exception "
                   "in cancellation callback\n";
    }
  }
  return true;
}

CancellationSource CancellationSource::create_linked(
    const CancellationToken& parent) {
  CancellationSource child;
  if (!parent.can_be_cancelled()) {
    return child;
  }

  if (parent.is_cancelled()) {
    child.cancel(parent.reason());
    return child;
  }

  std::weak_ptr<detail::CancellationState> weak_child = child.state_;
  std::weak_ptr<detail::CancellationState> weak_parent = parent.state_;
  // Захватываем weak_ptr родителя, чтобы не создавать циклическую ссылку через callbacks.
  const uint64_t reg_id = parent.on_cancel([weak_child, weak_parent]() {
    auto child_state = weak_child.lock();
    if (!child_state) {
      return;
    }
    std::string parent_reason;
    if (auto parent_state = weak_parent.lock()) {
      std::lock_guard<std::mutex> plock(parent_state->mutex);
      parent_reason = parent_state->reason;
    }
    std::vector<std::pair<uint64_t, std::function<void()>>> callbacks_to_run;
    {
      std::lock_guard<std::mutex> lock(child_state->mutex);
      if (child_state->cancelled.load(std::memory_order_acquire)) {
        return;
      }
      child_state->reason = std::move(parent_reason);
      child_state->cancelled.store(true, std::memory_order_release);
      callbacks_to_run = std::move(child_state->callbacks);
      child_state->callbacks.clear();
    }
    for (auto& [id, cb] : callbacks_to_run) {
      if (!cb) {
        continue;
      }
      try {
        cb();
      } catch (...) {
      }
    }
  });

  if (reg_id != 0) {
    std::lock_guard<std::mutex> lock(child.state_->mutex);
    child.state_->parent_registrations.emplace_back(parent, reg_id);
  }
  return child;
}

void CancellableRegistry::mark_cancellable(const std::string& handler_name) {
  std::lock_guard<std::mutex> lock(mutex_);
  handlers_.insert(handler_name);
}

bool CancellableRegistry::is_cancellable(
    const std::string& handler_name) const {
  std::lock_guard<std::mutex> lock(mutex_);
  return handlers_.contains(handler_name);
}

void CancellableRegistry::clear() {
  std::lock_guard<std::mutex> lock(mutex_);
  handlers_.clear();
}

// ============================================================================
// Часть 2: Системные лимиты ресурсов (synapse/util/rlimit.py)
// ============================================================================

ResourceLimitResult change_resource_limit(int64_t soft_file_no) {
  ResourceLimitResult result;

  if (soft_file_no < 0) {
    result.warning_message =
        "Failed to set file or core limit: soft_file_no must be non-negative";
    return result;
  }

  struct rlimit nofile_limit {};
  if (::getrlimit(RLIMIT_NOFILE, &nofile_limit) != 0) {
    result.warning_message =
        std::string("Failed to set file or core limit: ") +
        std::strerror(errno);
    return result;
  }

  const rlim_t target_soft =
      (soft_file_no == 0) ? nofile_limit.rlim_max
                          : static_cast<rlim_t>(soft_file_no);

  struct rlimit new_nofile {
    target_soft, nofile_limit.rlim_max
  };
  if (::setrlimit(RLIMIT_NOFILE, &new_nofile) != 0) {
    result.warning_message =
        std::string("Failed to set file or core limit: ") +
        std::strerror(errno);
    return result;
  }

  result.nofile_updated = true;
  result.applied_nofile_soft = static_cast<uint64_t>(new_nofile.rlim_cur);
  result.applied_nofile_hard = static_cast<uint64_t>(new_nofile.rlim_max);

  struct rlimit new_core {
    RLIM_INFINITY, RLIM_INFINITY
  };
  if (::setrlimit(RLIMIT_CORE, &new_core) != 0) {
    result.warning_message =
        std::string("Failed to set file or core limit: ") +
        std::strerror(errno);
    return result;
  }

  result.core_updated = true;
  return result;
}

std::optional<std::pair<uint64_t, uint64_t>> get_nofile_limit() {
  struct rlimit nofile_limit {};
  if (::getrlimit(RLIMIT_NOFILE, &nofile_limit) != 0) {
    return std::nullopt;
  }
  return std::make_pair(static_cast<uint64_t>(nofile_limit.rlim_cur),
                        static_cast<uint64_t>(nofile_limit.rlim_max));
}

// ============================================================================
// Часть 3: PidFile и daemonize_process (synapse/util/daemonize.py)
// ============================================================================

namespace {

constexpr size_t kMaxDaemonPidFilePath = 4096;

volatile sig_atomic_t g_daemon_stop_requested = 0;
volatile sig_atomic_t g_daemon_exit_on_sigterm = 0;
char g_daemon_pidfile_path[kMaxDaemonPidFilePath] = {};
int g_daemon_lock_fd = -1;

void daemon_atexit_cleanup() {
  if (g_daemon_pidfile_path[0] != '\0') {
    ::unlink(g_daemon_pidfile_path);
    g_daemon_pidfile_path[0] = '\0';
  }
  if (g_daemon_lock_fd >= 0) {
    ::close(g_daemon_lock_fd);
    g_daemon_lock_fd = -1;
  }
}

void daemon_terminate_handler() {
  std::exception_ptr eptr = std::current_exception();
  if (eptr) {
    try {
      std::rethrow_exception(eptr);
    } catch (const std::exception& ex) {
      std::cerr << "[pcp::util::daemonize] Unhandled exception: " << ex.what()
                << "\n";
    } catch (...) {
      std::cerr << "[pcp::util::daemonize] Unhandled unknown exception\n";
    }
  }
  std::abort();
}

void write_all_fd(int fd, const char* data, size_t size) {
  size_t written = 0;
  while (written < size) {
    const ssize_t n = ::write(fd, data + written, size - written);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      throw std::system_error(errno, std::generic_category(),
                              "Unable to write pid to the pidfile");
    }
    written += static_cast<size_t>(n);
  }
}

}  // namespace

// Async-signal-safe обработчик SIGTERM с C-связыванием и внутренней видимостью.
extern "C" {
static void daemon_sigterm_handler(int /*signum*/) {
  g_daemon_stop_requested = 1;
  if (g_daemon_exit_on_sigterm != 0) {
    if (g_daemon_pidfile_path[0] != '\0') {
      ::unlink(g_daemon_pidfile_path);
    }
    if (g_daemon_lock_fd >= 0) {
      ::close(g_daemon_lock_fd);
      g_daemon_lock_fd = -1;
    }
    ::_exit(0);
  }
}
}  // extern "C"

PidFile::PidFile(int fd, std::string path, bool auto_remove)
    : fd_(fd), path_(std::move(path)), auto_remove_(auto_remove) {}

PidFile::~PidFile() {
  if (auto_remove_ && !path_.empty()) {
    ::unlink(path_.c_str());
  }
  if (fd_ >= 0) {
    ::close(fd_);
    fd_ = -1;
  }
}

PidFile::PidFile(PidFile&& other) noexcept
    : fd_(other.fd_),
      path_(std::move(other.path_)),
      auto_remove_(other.auto_remove_) {
  other.fd_ = -1;
  other.auto_remove_ = false;
}

PidFile& PidFile::operator=(PidFile&& other) noexcept {
  if (this != &other) {
    if (auto_remove_ && !path_.empty()) {
      ::unlink(path_.c_str());
    }
    if (fd_ >= 0) {
      ::close(fd_);
    }
    fd_ = other.fd_;
    path_ = std::move(other.path_);
    auto_remove_ = other.auto_remove_;
    other.fd_ = -1;
    other.auto_remove_ = false;
  }
  return *this;
}

PidFile PidFile::acquire(const std::string& pid_file_path, bool auto_remove) {
  if (pid_file_path.empty()) {
    throw std::invalid_argument("PID file path must not be empty");
  }

  // Открываем без O_TRUNC до получения flock, чтобы при конфликте не затереть чужой PID
  // (устраняет гонку, отмеченную в XXX-комментарии synapse/util/daemonize.py).
  const int fd = ::open(pid_file_path.c_str(), O_CREAT | O_RDWR | O_CLOEXEC,
                        0644);
  if (fd < 0) {
    throw std::system_error(errno, std::generic_category(),
                            "Unable to create the pidfile");
  }

  if (::flock(fd, LOCK_EX | LOCK_NB) != 0) {
    const int saved_errno = errno;
    ::close(fd);
    throw std::system_error(saved_errno, std::generic_category(),
                            "Unable to lock on the pidfile");
  }

  return PidFile(fd, pid_file_path, auto_remove);
}

void PidFile::write_pid(pid_t pid) {
  if (fd_ < 0) {
    throw std::logic_error("PidFile is not locked");
  }
  if (pid <= 0) {
    pid = ::getpid();
  }
  if (::ftruncate(fd_, 0) != 0) {
    throw std::system_error(errno, std::generic_category(),
                            "Unable to truncate pidfile");
  }
  if (::lseek(fd_, 0, SEEK_SET) < 0) {
    throw std::system_error(errno, std::generic_category(),
                            "Unable to seek pidfile");
  }
  const std::string pid_str = std::to_string(static_cast<long long>(pid));
  write_all_fd(fd_, pid_str.data(), pid_str.size());
}

std::optional<pid_t> PidFile::read_pid(const std::string& pid_file_path) {
  std::ifstream in(pid_file_path);
  if (!in.is_open()) {
    return std::nullopt;
  }
  std::string content;
  in >> content;
  if (content.empty()) {
    return std::nullopt;
  }
  try {
    size_t pos = 0;
    const long long val = std::stoll(content, &pos);
    if (pos != content.size() || val <= 0) {
      return std::nullopt;
    }
    return static_cast<pid_t>(val);
  } catch (...) {
    return std::nullopt;
  }
}

bool PidFile::is_process_running(pid_t pid) noexcept {
  if (pid <= 0) {
    return false;
  }
  if (::kill(pid, 0) == 0) {
    return true;
  }
  return errno == EPERM;
}

void PidFile::remove() {
  if (!path_.empty()) {
    ::unlink(path_.c_str());
    path_.clear();
  }
  if (fd_ >= 0) {
    ::close(fd_);
    fd_ = -1;
  }
  auto_remove_ = false;
}

int PidFile::release_fd() noexcept {
  const int released = fd_;
  fd_ = -1;
  auto_remove_ = false;
  return released;
}

void daemonize_process(const DaemonizeOptions& options) {
  auto log_msg = [&](const std::string& msg) {
    if (options.log_callback) {
      options.log_callback(msg);
    }
  };

  PidFile pid_file;
  try {
    pid_file = PidFile::acquire(options.pid_file, /*auto_remove=*/false);
  } catch (const std::system_error& ex) {
    if (options.exit_on_error) {
      std::cerr << ex.what() << "\n";
      std::exit(1);
    }
    throw;
  }

  // Вызываем pre_fork_hook до fork (аналог выхода из LoggingContext перед os.fork()).
  if (options.pre_fork_hook) {
    options.pre_fork_hook();
  }

  const pid_t child_pid = ::fork();
  if (child_pid < 0) {
    const int saved_errno = errno;
    if (options.post_fork_hook) {
      options.post_fork_hook();
    }
    if (options.exit_on_error) {
      std::cerr << "Unable to fork daemon process: "
                << std::strerror(saved_errno) << "\n";
      std::exit(1);
    }
    throw std::system_error(saved_errno, std::generic_category(),
                            "Unable to fork daemon process");
  }

  if (child_pid != 0) {
    // Родительский процесс немедленно завершается через _exit(0),
    // не запуская atexit-обработчики и не сбрасывая повторно буферы логов.
    pid_file.release_fd();
    ::_exit(0);
  }

  // Продолжает выполнение дочерний процесс.
  if (options.post_fork_hook) {
    options.post_fork_hook();
  }

  // Создаём новую сессию и отключаемся от управляющего терминала.
  if (::setsid() == static_cast<pid_t>(-1)) {
    log_msg("Warning: setsid() failed: " + std::string(std::strerror(errno)));
  }

  // Перенаправляем stdin, stdout, stderr в /dev/null.
  const int devnull_fd = ::open("/dev/null", O_RDWR);
  if (devnull_fd >= 0) {
    if (::dup2(devnull_fd, STDIN_FILENO) < 0 ||
        ::dup2(devnull_fd, STDOUT_FILENO) < 0 ||
        ::dup2(devnull_fd, STDERR_FILENO) < 0) {
      log_msg("Warning: failed to redirect standard streams to /dev/null");
    }
    if (devnull_fd > STDERR_FILENO) {
      ::close(devnull_fd);
    }
  }

  // Устанавливаем глобальный обработчик неперехваченных исключений.
  std::set_terminate(daemon_terminate_handler);

  // Безопасная маска прав 0027 (как os.umask(0o27) в daemonize.py).
  ::umask(0027);

  // Переходим в заданную рабочую директорию (по умолчанию "/").
  const std::string target_dir = options.chdir.empty() ? "/" : options.chdir;
  if (::chdir(target_dir.c_str()) != 0) {
    log_msg("Warning: failed to chdir to '" + target_dir +
            "': " + std::strerror(errno));
  }

  // Записываем PID дочернего процесса в заблокированный PID-файл.
  try {
    pid_file.write_pid(::getpid());
  } catch (const std::exception& ex) {
    log_msg("Unable to write pid to the pidfile: " + std::string(ex.what()));
    if (options.exit_on_error) {
      std::exit(1);
    }
    throw;
  }

  // Сохраняем путь к PID-файлу и удерживаем дескриптор блокировки до выхода процесса.
  g_daemon_stop_requested = 0;
  g_daemon_exit_on_sigterm = options.exit_on_sigterm ? 1 : 0;
  g_daemon_lock_fd = pid_file.release_fd();
  const size_t copy_len =
      std::min(options.pid_file.size(), kMaxDaemonPidFilePath - 1);
  std::memcpy(g_daemon_pidfile_path, options.pid_file.data(), copy_len);
  g_daemon_pidfile_path[copy_len] = '\0';

  struct sigaction sa {};
  sa.sa_handler = daemon_sigterm_handler;
  ::sigemptyset(&sa.sa_mask);
  sa.sa_flags = 0;
  ::sigaction(SIGTERM, &sa, nullptr);

  std::atexit(daemon_atexit_cleanup);

  log_msg("Starting daemon.");
}

void daemonize_process(const std::string& pid_file,
                       const std::string& chdir,
                       std::function<void(const std::string&)> log_callback) {
  DaemonizeOptions opts;
  opts.pid_file = pid_file;
  opts.chdir = chdir;
  opts.exit_on_error = true;
  opts.exit_on_sigterm = false;
  opts.log_callback = std::move(log_callback);
  daemonize_process(opts);
}

bool daemon_stop_requested() noexcept {
  return g_daemon_stop_requested != 0;
}

void reset_daemon_stop_requested() noexcept { g_daemon_stop_requested = 0; }

}  // namespace pcp::util
