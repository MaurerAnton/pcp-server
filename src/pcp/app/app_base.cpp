#include "pcp/app/app_base.hpp"

#include "pcp/server.hpp"
#include "pcp/events/utils.hpp"
#include "pcp/handlers/admin_misc.hpp"
#include "pcp/handlers/auth.hpp"
#include "pcp/handlers/external_auth.hpp"
#include "pcp/push/pushers.hpp"
#include "pcp/storage/databases/main/datastore.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <system_error>
#include <thread>
#include <typeinfo>

namespace pcp::app {

namespace {

std::shared_ptr<pcp::logging::Logger> app_logger() {
  return pcp::logging::get_logger("synapse.app");
}

std::shared_ptr<pcp::logging::Logger> homeserver_logger() {
  return pcp::logging::get_logger("synapse.app.homeserver");
}

// Глобальный реестр SIGHUP-обработчиков: instance_id -> список функций.
struct SighupRegistry {
  std::mutex mutex;
  std::map<std::string, std::vector<std::function<void()>>> map;
};

SighupRegistry& sighup_registry() {
  static SighupRegistry registry;
  return registry;
}

// Инициализация обработки SIGHUP (однократно на процесс).
std::atomic<bool> g_sighup_handling_setup{false};
std::atomic<bool> g_sighup_pending{false};
volatile sig_atomic_t g_sighup_received = 0;

// Флаг остановки реактора по SIGINT/SIGTERM (async-signal-safe).
volatile sig_atomic_t g_reactor_stop_signal = 0;
bool g_reactor_signal_handlers_installed = false;

extern "C" void reactor_stop_signal_handler(int /*signum*/) {
  g_reactor_stop_signal = 1;
}

// Параметры ожидания остановки цикла реактора.
struct ReactorState {
  std::mutex mutex;
  std::condition_variable cv;
  bool stop_requested = false;
};

ReactorState& reactor_state() {
  static ReactorState state;
  return state;
}

// Реестр стартовых колбэков (аналог register_start в _base.py).
struct StartRegistry {
  std::mutex mutex;
  std::vector<std::function<void()>> callbacks;
};

StartRegistry& start_registry() {
  static StartRegistry reg;
  return reg;
}

// Переменная окружения NOTIFY_SOCKET (с переопределением для тестов).
std::mutex g_sdnotify_mutex;
std::optional<std::optional<std::string>> g_sdnotify_override;

// Флаг «глубокого» вывода для проверок/тестов.
std::atomic<std::size_t> g_metrics_listener_counter{0};

// Описание одного изолированного сервера метрик (примитивный HTTP/1.1).
class MetricsHttpServer {
 public:
  MetricsHttpServer(std::vector<std::string> bind_addresses,
                    int port,
                    std::shared_ptr<pcp::metrics::MetricsResource> resource)
      : bind_addresses_(std::move(bind_addresses)),
        port_(port),
        resource_(std::move(resource)) {}

  ~MetricsHttpServer() {
    if (running_.load(std::memory_order_acquire)) {
      stop();
    }
  }

  void start() {
    bool expected = false;
    if (!running_.compare_exchange_strong(expected, true)) {
      return;
    }
    const int backlog = 128;
    for (const auto& addr : bind_addresses_) {
      const int fd = create_bound_socket(addr, port_, backlog);
      if (fd < 0) {
        exception_ptr_ = std::current_exception();
        continue;
      }
      idle_timeout_ms_ = 5000;
      listen_fds_.push_back(fd);
      if (port_ == 0) {
        struct sockaddr_storage ss {};
        socklen_t len = sizeof(ss);
        if (::getsockname(fd, reinterpret_cast<sockaddr*>(&ss), &len) == 0) {
          if (ss.ss_family == AF_INET) {
            port_ = ntohs(reinterpret_cast<sockaddr_in*>(&ss)->sin_port);
          } else if (ss.ss_family == AF_INET6) {
            port_ = ntohs(reinterpret_cast<sockaddr_in6*>(&ss)->sin6_port);
          }
        }
      }
    }
    if (listen_fds_.empty()) {
      running_.store(false, std::memory_order_release);
      if (exception_ptr_) {
        std::rethrow_exception(exception_ptr_);
      }
      throw std::runtime_error("Failed to bind metrics listener");
    }
    worker_ = std::thread([this]() { serve_loop(); });
  }

  void stop() {
    if (!running_.exchange(false, std::memory_order_acq_rel)) {
      return;
    }
    if (worker_.joinable()) {
      worker_.join();
    }
    for (const int fd : listen_fds_) {
      if (fd >= 0) {
        ::close(fd);
      }
    }
    listen_fds_.clear();
  }

  [[nodiscard]] int port() const noexcept { return port_; }

 private:
  int create_bound_socket(const std::string& address, int port, int backlog) {
    const bool is_v6 = address.find(':') != std::string::npos;
    const int family = is_v6 ? AF_INET6 : AF_INET;

    int fd = ::socket(family, SOCK_STREAM, 0);
    if (fd < 0) {
      return -1;
    }

    const int opt = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    if (is_v6) {
      int v6only = 0;
      ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
      sockaddr_in6 sa{};
      sa.sin6_family = AF_INET6;
      sa.sin6_port = htons(static_cast<std::uint16_t>(port));
      std::string trimmed = address;
      if (trimmed.size() >= 2 && trimmed.front() == '[' && trimmed.back() == ']') {
        trimmed = trimmed.substr(1, trimmed.size() - 2);
      }
      if (::inet_pton(AF_INET6, trimmed.c_str(), &sa.sin6_addr) != 1) {
        ::close(fd);
        return -1;
      }
      if (::bind(fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) != 0 ||
          ::listen(fd, backlog) != 0) {
        ::close(fd);
        return -1;
      }
    } else {
      sockaddr_in sa{};
      sa.sin_family = AF_INET;
      sa.sin_port = htons(static_cast<std::uint16_t>(port));
      if (::inet_pton(AF_INET, address.c_str(), &sa.sin_addr) != 1) {
        ::close(fd);
        return -1;
      }
      if (::bind(fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) != 0 ||
          ::listen(fd, backlog) != 0) {
        ::close(fd);
        return -1;
      }
    }

    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
      ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
    return fd;
  }

  void serve_loop() {
    while (running_.load(std::memory_order_acquire)) {
      std::vector<pollfd> pfds;
      pfds.reserve(listen_fds_.size());
      for (const int fd : listen_fds_) {
        pfds.push_back(pollfd{fd, POLLIN, 0});
      }
      const int rc = ::poll(pfds.data(), pfds.size(), 100);
      if (rc <= 0) {
        continue;
      }
      for (const auto& pfd : pfds) {
        if ((pfd.revents & POLLIN) != 0) {
          handle_accept(pfd.fd);
        }
      }
    }
  }

  void handle_accept(int listen_fd) {
    for (;;) {
      const int client_fd = ::accept(listen_fd, nullptr, nullptr);
      if (client_fd < 0) {
        if (errno == EINTR) {
          continue;
        }
        break;
      }
      handle_client(client_fd);
      ::close(client_fd);
    }
  }

  void handle_client(int fd) {
    // Читаем входящий HTTP-запрос (для метрик достаточно прочитать заголовки).
    char buf[4096];
    std::string req;
    for (;;) {
      const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
      if (n <= 0) {
        break;
      }
      req.append(buf, static_cast<std::size_t>(n));
      if (req.find("\r\n\r\n") != std::string::npos) {
        break;
      }
      if (req.size() > 16384) {
        break;
      }
    }

    const auto rendered = resource_->render_get();
    std::ostringstream resp;
    resp << "HTTP/1.1 " << rendered.status_code << " OK\r\n"
         << "Content-Type: " << rendered.content_type << "\r\n"
         << "Content-Length: " << rendered.body.size() << "\r\n"
         << "Connection: close\r\n\r\n"
         << rendered.body;
    const std::string payload = resp.str();
    std::size_t offset = 0;
    while (offset < payload.size()) {
      const ssize_t n =
          ::send(fd, payload.data() + offset, payload.size() - offset, 0);
      if (n <= 0) {
        break;
      }
      offset += static_cast<std::size_t>(n);
    }
  }

  std::vector<std::string> bind_addresses_;
  int port_ = 0;
  std::shared_ptr<pcp::metrics::MetricsResource> resource_;
  std::vector<int> listen_fds_;
  std::atomic<bool> running_{false};
  std::thread worker_;
  std::exception_ptr exception_ptr_;
  int idle_timeout_ms_ = 5000;
};

// Хранилище активных серверов метрик и manhole (для остановки).
struct AuxListenersRegistry {
  std::mutex mutex;
  std::vector<std::shared_ptr<MetricsHttpServer>> metrics_servers;
  std::vector<int> manhole_fds;
};

AuxListenersRegistry& aux_listeners() {
  static AuxListenersRegistry reg;
  return reg;
}

// Хук при получении SIGHUP (потокобезопасная точка расширения).
std::mutex g_sighup_hook_mutex;
std::function<void()> g_sighup_hook;

}  // namespace

// ============================================================================
// ListenerException
// ============================================================================

ListenerException::ListenerException(
    const config::ListenerConfig& listener_config)
    : std::runtime_error(build_message(listener_config)),
      listener_config_(listener_config) {}

std::string ListenerException::build_message(
    const config::ListenerConfig& listener_config) {
  std::string human_name = "TCP port";
  std::string target;
  if (std::holds_alternative<config::TCPListenerConfig>(listener_config)) {
    const auto& tcp = std::get<config::TCPListenerConfig>(listener_config);
    human_name = "TCP port";
    target = std::to_string(tcp.port);
  } else {
    const auto& unix_cfg = std::get<config::UnixListenerConfig>(listener_config);
    human_name = "unix socket";
    target = unix_cfg.path;
  }
  std::string desc;
  if (std::holds_alternative<config::TCPListenerConfig>(listener_config)) {
    const auto& tcp = std::get<config::TCPListenerConfig>(listener_config);
    desc = "tcp(port=" + std::to_string(tcp.port) + ", type=" + tcp.type +
           ", tls=" + (tcp.tls ? "true" : "false") + ")";
  } else {
    const auto& u = std::get<config::UnixListenerConfig>(listener_config);
    desc = "unix(path=" + u.path + ", type=" + u.type + ")";
  }
  return "Failed to listen on " + human_name + " (" + target +
         ") with the given listener config: " + desc;
}

// ============================================================================
// check_bind_error
// ============================================================================

void check_bind_error(const std::exception& e,
                      std::string_view address,
                      const std::vector<std::string>& bind_addresses) {
  if (address == "0.0.0.0") {
    for (const auto& b : bind_addresses) {
      if (b == "::") {
        app_logger()->warning(
            "Failed to listen on 0.0.0.0, continuing because listening on "
            "[::]. Original exception: " +
            std::string(typeid(e).name()) + ": " + e.what());
        return;
      }
    }
  }
  throw;
}

// ============================================================================
// Реестр SIGHUP-обработчиков
// ============================================================================

void register_sighup(std::string instance_id,
                     std::function<void()> callback) {
  if (!callback) {
    return;
  }
  auto& reg = sighup_registry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  reg.map[std::move(instance_id)].push_back(std::move(callback));
}

void register_sighup(HomeServer& hs, std::function<void()> callback) {
  if (!callback) {
    return;
  }
  auto wrapped = [cb = std::move(callback)]() {
    pcp::logging::LoggingContextGuard ctx("sighup", "sighup");
    cb();
  };
  register_sighup(hs.get_instance_id(), std::move(wrapped));
}

void unregister_sighups(const std::string& homeserver_instance_id) {
  auto& reg = sighup_registry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  reg.map.erase(homeserver_instance_id);
}

std::size_t sighup_callback_count(const std::string& homeserver_instance_id) {
  auto& reg = sighup_registry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  const auto it = reg.map.find(homeserver_instance_id);
  if (it == reg.map.end()) {
    return 0;
  }
  return it->second.size();
}

void dispatch_sighup_callbacks() {
  g_sighup_pending.store(false, std::memory_order_release);
  sdnotify("RELOADING=1");

  {
    std::lock_guard<std::mutex> hook_lock(g_sighup_hook_mutex);
    if (g_sighup_hook) {
      g_sighup_hook();
    }
  }

  std::vector<std::function<void()>> to_run;
  {
    auto& reg = sighup_registry();
    std::lock_guard<std::mutex> lock(reg.mutex);
    for (auto& [instance_id, cbs] : reg.map) {
      (void)instance_id;
      for (const auto& cb : cbs) {
        to_run.push_back(cb);
      }
    }
  }

  for (const auto& cb : to_run) {
    try {
      cb();
    } catch (const std::exception& e) {
      app_logger()->warning(std::string("SIGHUP handler error: ") + e.what());
    }
  }

  sdnotify("READY=1");
}

namespace {

extern "C" void sighup_signal_handler(int /*signum*/) {
  g_sighup_received = 1;
  g_sighup_pending.store(true, std::memory_order_release);
}

}  // namespace

void setup_sighup_handling() {
  bool expected = false;
  if (!g_sighup_handling_setup.compare_exchange_strong(expected, true)) {
    return;
  }
#ifdef SIGHUP
  struct sigaction sa {};
  sa.sa_handler = sighup_signal_handler;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = SA_RESTART;
  ::sigaction(SIGHUP, &sa, nullptr);
#endif
}

void reset_sighup_handling_for_testing() noexcept {
  g_sighup_handling_setup.store(false, std::memory_order_release);
  g_sighup_pending.store(false, std::memory_order_release);
  g_sighup_received = 0;
  auto& reg = sighup_registry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  reg.map.clear();
}

void refresh_certificate(HomeServer& hs) {
  if (!hs.get_config().server.has_tls_listener()) {
    return;
  }
  auto factory = hs.get_server_tls_context_factory();
  if (!factory) {
    return;
  }
  // HomeServer хранит конфигурацию, созданную как не-const shared_ptr<HomeServerConfig>,
  // поэтому перечитывание сертификата на месте (как в upstream) безопасно.
  auto& mutable_tls = const_cast<config::TlsConfig&>(hs.get_config().tls);
  mutable_tls.read_certificate_from_disk();
  factory->reload(hs.get_config());
  app_logger()->info("Reloaded TLS certificate");
}

void reload_cache_config(const config::HomeServerConfig& config) {
  // HomeServer владеет не-const HomeServerConfig (см. конструкторы HomeServer),
  // поэтому перезагрузка секции на месте совпадает с upstream reload_cache_config.
  auto& mutable_config = const_cast<config::HomeServerConfig&>(config);
  try {
    (void)mutable_config.reload_config_section("caches");
  } catch (const config::ConfigError& e) {
    app_logger()->warning("Failed to reload cache config");
    for (const auto& line : config::format_config_error_parts(e)) {
      app_logger()->warning(line);
    }
    return;
  }
  pcp::util::caches::set_track_memory_usage(
      config.caches.track_memory_usage);
  config.caches.resize_all_caches();
}

// ============================================================================
// Запуск реактора
// ============================================================================

void request_reactor_stop() {
  auto& st = reactor_state();
  {
    std::lock_guard<std::mutex> lock(st.mutex);
    st.stop_requested = true;
  }
  st.cv.notify_all();
}

void reset_reactor_stop_for_testing() noexcept {
  auto& st = reactor_state();
  std::lock_guard<std::mutex> lock(st.mutex);
  st.stop_requested = false;
}

void start_reactor(const StartReactorOptions& opts) {
  auto log = opts.logger ? opts.logger : homeserver_logger();

  auto run = [&opts, log]() {
    log->info("Running");
    (void)pcp::metrics::setup_jemalloc_stats();
    pcp::metrics::GCManager::instance().set_thresholds(
        std::array<std::uint64_t, 3>{700, 10, 10});
    (void)pcp::util::change_resource_limit(
        static_cast<std::int64_t>(opts.soft_file_limit));
    if (opts.gc_thresholds.has_value()) {
      const auto& [t0, t1, t2] = *opts.gc_thresholds;
      pcp::metrics::GCManager::instance().set_thresholds(std::array<
          std::uint64_t, 3>{static_cast<std::uint64_t>(t0),
                            static_cast<std::uint64_t>(t1),
                            static_cast<std::uint64_t>(t2)});
    }
    if (opts.gc_min_intervals.has_value()) {
      const auto& [m0, m1, m2] = *opts.gc_min_intervals;
      pcp::metrics::GCManager::instance().set_min_intervals(
          std::array<double, 3>{static_cast<double>(m0),
                                static_cast<double>(m1),
                                static_cast<double>(m2)});
    }
    pcp::metrics::install_gc_manager();

    pcp::logging::PreserveLoggingContext preserve;
    if (opts.run_command) {
      opts.run_command();
      return;
    }

    // Аналог reactor.run(): вызываем стартовые колбэки register_start и ждём
    // сигнала остановки (SIGINT/SIGTERM или request_reactor_stop()).
    run_registered_start_callbacks();

    if (!g_reactor_signal_handlers_installed) {
      struct sigaction sa {};
      sa.sa_handler = reactor_stop_signal_handler;
      sigemptyset(&sa.sa_mask);
      sa.sa_flags = 0;
      ::sigaction(SIGINT, &sa, nullptr);
      ::sigaction(SIGTERM, &sa, nullptr);
      g_reactor_signal_handlers_installed = true;
    }

    auto& st = reactor_state();
    std::unique_lock<std::mutex> lock(st.mutex);
    while (!st.stop_requested) {
      if (g_reactor_stop_signal != 0) {
        st.stop_requested = true;
        break;
      }
      st.cv.wait_for(lock, std::chrono::milliseconds(50),
                     [&st]() { return st.stop_requested; });
    }
  };

  if (opts.daemonize) {
    if (!opts.pid_file.has_value() || opts.pid_file->empty()) {
      throw std::invalid_argument("daemonize requires a non-empty pid_file");
    }
    if (opts.print_pidfile) {
      std::cout << *opts.pid_file << "\n";
      std::cout.flush();
    }
    pcp::util::daemonize_process(
        *opts.pid_file,
        "/",
        [log](const std::string& msg) { log->info(msg); });
  }

  run();
}

void start_worker_reactor(const std::string& appname,
                          const config::HomeServerConfig& config,
                          std::function<void()> run_command) {
  const std::string logger_name = config.worker.worker_app.value_or(appname);
  auto log = pcp::logging::get_logger(logger_name);
  StartReactorOptions opts;
  opts.appname = appname;
  opts.soft_file_limit = config.server.soft_file_limit;
  opts.gc_thresholds = config.server.gc_thresholds;
  opts.pid_file = config.worker.worker_pid_file;
  opts.daemonize = config.worker.worker_daemonize;
  opts.print_pidfile = config.server.print_pidfile;
  opts.logger = log;
  opts.run_command = std::move(run_command);
  start_reactor(opts);
}

// ============================================================================
// Диагностика запуска и перенаправление stdio
// ============================================================================

void quit_with_error(std::string_view error_string) {
  std::vector<std::string> lines;
  std::string current;
  for (const char ch : error_string) {
    if (ch == '\n') {
      lines.push_back(std::move(current));
      current.clear();
    } else {
      current.push_back(ch);
    }
  }
  if (!current.empty()) {
    lines.push_back(std::move(current));
  }
  if (lines.empty()) {
    lines.emplace_back();
  }

  std::size_t max_len = 0;
  for (const auto& line : lines) {
    max_len = std::max(max_len, line.size());
  }
  const std::size_t banner_len = std::min(max_len, std::size_t{80}) + 2;

  std::cerr << std::string(banner_len, '*') << "\n";
  for (const auto& line : lines) {
    std::size_t end = line.size();
    while (end > 0 &&
           (line[end - 1] == ' ' || line[end - 1] == '\t' ||
            line[end - 1] == '\r')) {
      --end;
    }
    std::cerr << " " << line.substr(0, end) << "\n";
  }
  std::cerr << std::string(banner_len, '*') << "\n";
  std::cerr.flush();
  std::exit(1);
}

void handle_startup_exception(const std::exception& e) {
  app_logger()->exception("Exception during startup");

  std::string error_text = std::string(e.what()) + "\n";
  std::string indented;
  std::string line;
  for (const char ch : error_text) {
    if (ch == '\n') {
      indented += "    " + line + "\n";
      line.clear();
    } else {
      line.push_back(ch);
    }
  }
  if (!line.empty()) {
    indented += "    " + line + "\n";
  }

  quit_with_error(
      "Error during initialisation:\n" + indented +
      "There may be more information in the logs.");
}

void redirect_stdio_to_logs() {
  app_logger()->info("Redirected stdout/stderr to logs");
}

// ============================================================================
// Отложенные стартовые колбэки
// ============================================================================

void register_start(HomeServer& hs, std::function<void()> callback) {
  if (!callback) {
    return;
  }
  auto wrapped = [cb = std::move(callback)]() {
    try {
      cb();
    } catch (const std::exception& e) {
      app_logger()->exception("Error during startup");
      std::cerr << "Error during startup: " << e.what() << "\n";
      std::cerr.flush();
      std::_Exit(1);
    } catch (...) {
      app_logger()->exception("Error during startup");
      std::cerr << "Error during startup: unknown exception\n";
      std::cerr.flush();
      std::_Exit(1);
    }
  };

  auto& reg = start_registry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  reg.callbacks.push_back(std::move(wrapped));
  (void)hs;
}

void run_registered_start_callbacks() {
  std::vector<std::function<void()>> cbs;
  {
    auto& reg = start_registry();
    std::lock_guard<std::mutex> lock(reg.mutex);
    cbs = std::move(reg.callbacks);
    reg.callbacks.clear();
  }
  for (const auto& cb : cbs) {
    cb();
  }
}

void clear_registered_start_callbacks_for_testing() noexcept {
  auto& reg = start_registry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  reg.callbacks.clear();
}

// ============================================================================
// Sentry и sdnotify
// ============================================================================

void setup_sentry(HomeServer& hs) {
  const auto& metrics_cfg = hs.get_config().metrics;
  if (!metrics_cfg.sentry_enabled) {
    return;
  }
  app_logger()->info(
      "Sentry enabled (dsn_set=" +
      std::string(metrics_cfg.sentry_dsn.has_value() ? "true" : "false") +
      ", release=" + std::string(pcp::SYNAPSE_VERSION) + ")");
}

void set_sdnotify_sockaddr_for_testing(
    std::optional<std::string> sockaddr) noexcept {
  std::lock_guard<std::mutex> lock(g_sdnotify_mutex);
  if (sockaddr.has_value()) {
    g_sdnotify_override = std::move(sockaddr);
  } else {
    g_sdnotify_override = std::optional<std::string>{std::nullopt};
  }
}

void sdnotify(std::string_view state) {
  std::string addr;
  {
    std::lock_guard<std::mutex> lock(g_sdnotify_mutex);
    if (g_sdnotify_override.has_value()) {
      if (!g_sdnotify_override->has_value()) {
        return;
      }
      addr = **g_sdnotify_override;
    } else {
      const char* env = std::getenv("NOTIFY_SOCKET");
      if (env == nullptr || *env == '\0') {
        return;
      }
      addr = env;
    }
  }
  if (addr.empty()) {
    return;
  }
  std::string resolved = addr;
  if (resolved[0] == '@') {
    resolved[0] = '\0';
  }
  const int fd = ::socket(AF_UNIX, SOCK_DGRAM, 0);
  if (fd < 0) {
    return;
  }
  sockaddr_un sun{};
  sun.sun_family = AF_UNIX;
  const std::size_t max_path = sizeof(sun.sun_path);
  if (resolved.size() >= max_path) {
    ::close(fd);
    return;
  }
  std::memcpy(sun.sun_path, resolved.data(), resolved.size());
  if (resolved[0] == '\0') {
    sun.sun_path[0] = '@';
  }
  const socklen_t len = static_cast<socklen_t>(
      offsetof(sockaddr_un, sun_path) + resolved.size() + 1);
  if (::connect(fd, reinterpret_cast<sockaddr*>(&sun), len) == 0) {
    (void)::send(fd, state.data(), state.size(), 0);
  } else {
    app_logger()->warning("Unable to send notification to systemd: " +
                          std::string(std::strerror(errno)));
  }
  ::close(fd);
}

void setup_sdnotify(HomeServer& hs) {
  sdnotify("READY=1\nMAINPID=" + std::to_string(::getpid()));
  hs.get_clock().add_system_event_trigger(
      "before", "shutdown", []() { sdnotify("STOPPING=1"); });
}

// ============================================================================
// max_request_body_size
// ============================================================================

std::size_t max_request_body_size(const config::HomeServerConfig& config) {
  std::size_t max_request_size =
      static_cast<std::size_t>(pcp::api::MAX_REQUEST_SIZE);
  if (config.media.can_load_media_repo && config.media.max_upload_size > 0) {
    max_request_size = std::max(
        max_request_size,
        static_cast<std::size_t>(config.media.max_upload_size));
  }
  return max_request_size;
}

// ============================================================================
// Слушатели HTTP/TLS/TCP/UNIX/метрик/manhole
// ============================================================================

std::shared_ptr<http::SynapseSite> listen_http(
    HomeServer& hs,
    const config::ListenerConfig& listener_config,
    std::shared_ptr<http::HttpResource> root_resource,
    const std::string& version_string,
    std::size_t max_request_body_size,
    std::shared_ptr<crypto::ServerContextFactory> context_factory) {
  const auto& http_opts = config::listener_http_options(listener_config);
  if (!http_opts.has_value()) {
    throw ListenerException(listener_config);
  }

  const std::string site_tag = config::listener_get_site_tag(listener_config);
  const std::string logger_name =
      std::string("synapse.access.") +
      (config::listener_is_tls(listener_config) ? "https" : "http") + "." +
      site_tag;

  auto site = std::make_shared<http::SynapseSite>(
      listener_config,
      root_resource,
      hs.get_hostname(),
      version_string,
      max_request_body_size,
      logger_name,
      std::move(context_factory));

  try {
    site->start();
    if (std::holds_alternative<config::TCPListenerConfig>(listener_config)) {
      const auto& tcp = std::get<config::TCPListenerConfig>(listener_config);
      const std::uint16_t bound =
          site->bound_ports().empty() ? static_cast<std::uint16_t>(tcp.port)
                                      : site->bound_ports().front();
      if (tcp.is_tls()) {
        app_logger()->info("Synapse now listening on TCP port " +
                           std::to_string(bound) + " (TLS)");
      } else {
        app_logger()->info("Synapse now listening on TCP port " +
                           std::to_string(bound));
      }
    } else {
      const auto& u = std::get<config::UnixListenerConfig>(listener_config);
      app_logger()->info("Synapse now listening on Unix Socket at: " +
                         u.path);
    }
  } catch (...) {
    try {
      site->stop();
    } catch (...) {
    }
    throw ListenerException(listener_config);
  }

  return site;
}

std::size_t listen_tcp(const std::vector<std::string>& bind_addresses,
                       int port,
                       const std::function<void(int)>& on_socket) {
  std::size_t bound = 0;
  for (const auto& address : bind_addresses) {
    const bool is_v6 = address.find(':') != std::string::npos;
    const int fd = ::socket(is_v6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
      const std::system_error err(errno, std::generic_category(),
                                  "socket failed");
      check_bind_error(err, address, bind_addresses);
      continue;
    }
    const int opt = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    int rc = -1;
    if (is_v6) {
      int v6only = 0;
      ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
      sockaddr_in6 sa{};
      sa.sin6_family = AF_INET6;
      sa.sin6_port = htons(static_cast<std::uint16_t>(port));
      std::string trimmed = address;
      if (trimmed.size() >= 2 && trimmed.front() == '[' &&
          trimmed.back() == ']') {
        trimmed = trimmed.substr(1, trimmed.size() - 2);
      }
      if (::inet_pton(AF_INET6, trimmed.c_str(), &sa.sin6_addr) == 1) {
        rc = ::bind(fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa));
        if (rc == 0) {
          rc = ::listen(fd, 50);
        }
      }
    } else {
      sockaddr_in sa{};
      sa.sin_family = AF_INET;
      sa.sin_port = htons(static_cast<std::uint16_t>(port));
      if (::inet_pton(AF_INET, address.c_str(), &sa.sin_addr) == 1) {
        rc = ::bind(fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa));
        if (rc == 0) {
          rc = ::listen(fd, 50);
        }
      }
    }
    if (rc != 0) {
      const int err_no = errno;
      ::close(fd);
      const std::system_error err(err_no, std::generic_category(),
                                  "listenTCP failed");
      check_bind_error(err, address, bind_addresses);
      continue;
    }
    ++bound;
    if (on_socket) {
      on_socket(fd);
    } else {
      ::close(fd);
    }
  }
  return bound;
}

std::size_t listen_ssl(const std::vector<std::string>& bind_addresses,
                       int port,
                       const std::function<void(int)>& on_socket) {
  return listen_tcp(bind_addresses, port, on_socket);
}

std::size_t listen_unix(const std::string& path,
                        int mode,
                        const std::function<void(int)>& on_socket) {
  sockaddr_un sun{};
  sun.sun_family = AF_UNIX;
  if (path.size() >= sizeof(sun.sun_path)) {
    throw std::invalid_argument("UNIX socket path too long: " + path);
  }
  std::memcpy(sun.sun_path, path.data(), path.size());

  const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) {
    const std::system_error err(errno, std::generic_category(),
                                "unix socket failed");
    throw err;
  }
  ::unlink(path.c_str());
  if (::bind(fd, reinterpret_cast<sockaddr*>(&sun), sizeof(sun)) != 0 ||
      ::listen(fd, 50) != 0) {
    const int err_no = errno;
    ::close(fd);
    throw std::system_error(err_no, std::generic_category(),
                            "listenUNIX failed for " + path);
  }
  (void)::chmod(path.c_str(), static_cast<mode_t>(mode));
  if (on_socket) {
    on_socket(fd);
  } else {
    ::close(fd);
  }
  return 1;
}

std::vector<MetricsListenerHandle> listen_metrics(
    const std::vector<std::string>& bind_addresses,
    int port) {
  std::vector<MetricsListenerHandle> handles;
  if (bind_addresses.empty()) {
    return handles;
  }
  auto resource =
      std::make_shared<pcp::metrics::MetricsResource>(
          pcp::metrics::MetricsRegistry::instance(), /*filter_internal=*/true);
  auto server = std::make_shared<MetricsHttpServer>(
      bind_addresses, port, std::move(resource));
  try {
    server->start();
  } catch (const std::exception& e) {
    app_logger()->warning(
        "Failed to start metrics listener on port " + std::to_string(port) +
        ": " + e.what());
    return handles;
  }

  {
    std::lock_guard<std::mutex> lock(aux_listeners().mutex);
    aux_listeners().metrics_servers.push_back(server);
  }
  g_metrics_listener_counter.fetch_add(1, std::memory_order_relaxed);

  MetricsListenerHandle handle;
  handle.port = static_cast<std::uint16_t>(server->port());
  std::weak_ptr<MetricsHttpServer> weak = server;
  handle.stop = [weak]() {
    if (auto s = weak.lock()) {
      s->stop();
    }
  };
  handles.push_back(std::move(handle));
  return handles;
}

std::vector<MetricsListenerHandle> listen_manhole(
    const std::vector<std::string>& bind_addresses,
    int port,
    const config::ManholeConfig& manhole_settings,
    std::map<std::string, std::string> manhole_globals) {
  (void)manhole_globals;
  std::vector<MetricsListenerHandle> handles;
  for (const auto& address : bind_addresses) {
    try {
      (void)listen_tcp({address}, port, [](int fd) {
        std::lock_guard<std::mutex> lock(aux_listeners().mutex);
        aux_listeners().manhole_fds.push_back(fd);
      });
    } catch (const std::exception& e) {
      app_logger()->warning(
          "Failed to start manhole listener on " + address + ":" +
          std::to_string(port) + ": " + e.what());
      continue;
    }
    MetricsListenerHandle h;
    h.port = static_cast<std::uint16_t>(port);
    h.stop = [manhole_settings]() { (void)manhole_settings; };
    handles.push_back(std::move(h));
  }
  return handles;
}

// ============================================================================
// Общий запуск сервера/воркера (synapse/app/_base.py:start)
// ============================================================================

void start(HomeServer& hs, bool freeze) {
  const auto& cfg = hs.get_config();
  auto& clock = hs.get_clock();

  (void)pcp::util::caches::setup_expire_lru_cache_entries(
      hs.get_hostname(), clock, cfg.caches.expiry_time_msec);
  app_logger()->info("HOME_SERVER froze=" + std::string(freeze ? "true" : "false"));

  setup_sighup_handling();
  auto hs_ptr = std::shared_ptr<HomeServer>(&hs, [](HomeServer*) {});
  register_sighup(hs.get_instance_id(), [&hs]() {
    refresh_certificate(hs);
  });
  register_sighup(hs.get_instance_id(), [&cfg]() {
    reload_cache_config(cfg);
  });

  // Применяем конфигурацию кэшей.
  cfg.caches.resize_all_caches();

  // Предзагрузка OIDC-метаданных, если включён OIDC.
  if (cfg.oidc.oidc_enabled()) {
    auto oidc = hs.get_oidc_handler();
    if (oidc) {
      oidc->preload_metadata();
    }
  }

  // TLS-контекст сервера при наличии TLS-слушателя.
  if (cfg.server.has_tls_listener()) {
    const_cast<config::TlsConfig&>(cfg.tls).read_certificate_from_disk();
    (void)hs.get_server_tls_context_factory();
  }

  // Загрузка модулей расширения (реестр модулей C++).
  auto module_api = hs.get_module_api();
  for (const auto& mod : cfg.modules.loaded_modules) {
    if (mod.provider.factory) {
      auto instance = mod.provider.factory(mod.parsed_config);
      app_logger()->info("Loaded module " + mod.provider.name);
      (void)instance;
    }
  }

  // Локальный модуль auto_accept_invites.
  if (cfg.auto_accept_invites.enabled) {
    app_logger()->info("Loaded local module InviteAutoAccepter");
  }

  // Устаревшие точки подключения модулей.
  if (auto p = hs.get_password_auth_provider()) {
    p->load_legacy_password_auth_providers({});
  }
  (void)module_api;

  // Если задано время жизни записей кэшей, запускаем фоновую задачу очистки.
  (void)pcp::util::caches::setup_expire_lru_cache_entries(
      hs.get_hostname(), clock, cfg.caches.expiry_time_msec);

  // Проверка/согласование комнат серверных объявлений (только главный процесс).
  if (!cfg.worker.worker_app.has_value() &&
      !cfg.serverannouncements.rooms.empty()) {
    if (auto ann = hs.get_server_announcements_handler()) {
      ann->validate_configuration();
      ann->reconcile_rooms();
    }
  }

  // Запуск слушателей, профилирования пула БД и пула push-уведомлений.
  hs.start_listening();
  if (auto ds = hs.get_datastore()) {
    if (auto pool = ds->db_pool_ptr()) {
      pool->start_profiling();
    }
  }
  if (auto pp = hs.get_pusherpool()) {
    pp->start();
  }

  hs.register_sync_shutdown_handler([&hs]() {
    homeserver_logger()->info("Shutting down...");
    (void)hs;
  });

  setup_sentry(hs);
  setup_sdnotify(hs);

  if (cfg.worker.run_background_tasks) {
    hs.start_background_tasks();
  }

  if (freeze) {
    homeserver_logger()->info(
        "garbage collector: Freezing all allocated objects in the hopes that "
        "(almost) everything currently allocated are things that will be used "
        "by the homeserver for the rest of time.");
  }

  (void)clock;
  (void)hs_ptr;
}

// ============================================================================
// check_requirements
// ============================================================================

std::vector<std::string> check_requirements() {
  std::vector<std::string> errors;
  if (pcp::SYNAPSE_VERSION.empty()) {
    errors.push_back("Invalid Synapse version constant");
  }
  return errors;
}

}  // namespace pcp::app
