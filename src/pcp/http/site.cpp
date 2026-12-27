#include "pcp/http/site.hpp"

#include "pcp/util/stringutils.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <limits>
#include <regex>
#include <sstream>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <zlib.h>

namespace pcp::http {

namespace {

// Константы и вспомогательные функции нижнего уровня.
#ifdef MSG_NOSIGNAL
constexpr int kSendNoSignalFlag = MSG_NOSIGNAL;
#else
constexpr int kSendNoSignalFlag = 0;
#endif

// Однократное отключение SIGPIPE на уровне процесса для защиты OpenSSL SSL_write и send().
void ensure_sigpipe_ignored() noexcept {
#ifdef SIGPIPE
  static std::once_flag once;
  std::call_once(once, []() { ::signal(SIGPIPE, SIG_IGN); });
#endif
}

// Текущее время Unix epoch в секундах (с дробной частью).
double now_epoch_seconds() noexcept {
  const auto now = std::chrono::system_clock::now().time_since_epoch();
  return std::chrono::duration<double>(now).count();
}

// Монотонные миллисекунды для отсчёта таймаутов сокета.
std::int64_t steady_now_ms() noexcept {
  const auto now = std::chrono::steady_clock::now().time_since_epoch();
  return std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
}

char to_lower_ascii(char ch) noexcept {
  if (ch >= 'A' && ch <= 'Z') {
    return static_cast<char>(ch - 'A' + 'a');
  }
  return ch;
}

std::string to_lower_ascii_str(std::string_view sv) {
  std::string out;
  out.reserve(sv.size());
  for (const char ch : sv) {
    out.push_back(to_lower_ascii(ch));
  }
  return out;
}

bool iequals_ascii(std::string_view a, std::string_view b) noexcept {
  if (a.size() != b.size()) {
    return false;
  }
  for (std::size_t i = 0; i < a.size(); ++i) {
    if (to_lower_ascii(a[i]) != to_lower_ascii(b[i])) {
      return false;
    }
  }
  return true;
}

std::string_view trim_ows(std::string_view sv) noexcept {
  while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t')) {
    sv.remove_prefix(1);
  }
  while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t')) {
    sv.remove_suffix(1);
  }
  return sv;
}

std::string_view trim_ascii_whitespace(std::string_view sv) noexcept {
  while (!sv.empty() &&
         std::isspace(static_cast<unsigned char>(sv.front())) != 0) {
    sv.remove_prefix(1);
  }
  while (!sv.empty() &&
         std::isspace(static_cast<unsigned char>(sv.back())) != 0) {
    sv.remove_suffix(1);
  }
  return sv;
}

bool is_http_token_char(unsigned char ch) noexcept {
  if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
      (ch >= '0' && ch <= '9')) {
    return true;
  }
  switch (ch) {
    case '!':
    case '#':
    case '$':
    case '%':
    case '&':
    case '\'':
    case '*':
    case '+':
    case '-':
    case '.':
    case '^':
    case '_':
    case '`':
    case '|':
    case '~':
      return true;
    default:
      return false;
  }
}

bool is_valid_http_token(std::string_view sv) noexcept {
  if (sv.empty()) {
    return false;
  }
  for (const char ch : sv) {
    if (!is_http_token_char(static_cast<unsigned char>(ch))) {
      return false;
    }
  }
  return true;
}

int hex_digit_value(char ch) noexcept {
  if (ch >= '0' && ch <= '9') return ch - '0';
  if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
  if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
  return -1;
}

// Форматирует ошибку OpenSSL в читаемую строку.
std::string last_openssl_error() {
  std::string out;
  unsigned long err = 0;
  while ((err = ERR_get_error()) != 0) {
    char buf[256] = {};
    ERR_error_string_n(err, buf, sizeof(buf));
    if (!out.empty()) {
      out.append("; ");
    }
    out.append(buf);
  }
  return out.empty() ? "unknown OpenSSL error" : out;
}

// Устанавливает флаги O_NONBLOCK и FD_CLOEXEC на файловый дескриптор.
bool set_nonblocking_cloexec(int fd) noexcept {
  const int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
    return false;
  }
  const int fd_flags = ::fcntl(fd, F_GETFD, 0);
  if (fd_flags < 0 || ::fcntl(fd, F_SETFD, fd_flags | FD_CLOEXEC) < 0) {
    return false;
  }
  return true;
}

// Извлекает строковое представление IP и порта из sockaddr_storage.
std::pair<std::string, std::uint16_t> sockaddr_to_ip_port(
    const sockaddr_storage& ss) {
  char ip_buf[INET6_ADDRSTRLEN] = {};
  if (ss.ss_family == AF_INET) {
    const auto* sin = reinterpret_cast<const sockaddr_in*>(&ss);
    ::inet_ntop(AF_INET, &sin->sin_addr, ip_buf, sizeof(ip_buf));
    return {std::string(ip_buf), ntohs(sin->sin_port)};
  }
  if (ss.ss_family == AF_INET6) {
    const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&ss);
    ::inet_ntop(AF_INET6, &sin6->sin6_addr, ip_buf, sizeof(ip_buf));
    std::string ip(ip_buf);
    // Убираем префикс IPv4-mapped IPv6 "::ffff:" для единообразного вида IP в логах.
    constexpr std::string_view kV4MappedPrefix = "::ffff:";
    if (ip.size() > kV4MappedPrefix.size() &&
        ip.compare(0, kV4MappedPrefix.size(), kV4MappedPrefix) == 0 &&
        ip.find('.') != std::string::npos) {
      ip.erase(0, kV4MappedPrefix.size());
    }
    return {std::move(ip), ntohs(sin6->sin6_port)};
  }
  return {"", 0};
}

// Глобальный монотонный счётчик запросов (аналог _next_request_seq в site.py).
std::atomic<std::uint64_t> g_next_request_seq{0};

// Глобальное множество активных RequestMetrics для LaterGauge in_flight_requests.
struct InFlightRegistry {
  std::mutex mutex;
  std::unordered_set<RequestMetrics*> active;
};

InFlightRegistry& in_flight_registry() {
  static InFlightRegistry registry;
  return registry;
}

// Хук для LaterGauge in_flight_requests (перевод _get_in_flight_counts).
pcp::metrics::LaterGauge::HookResult collect_in_flight_counts() {
  std::vector<RequestMetrics*> snapshot;
  {
    auto& reg = in_flight_registry();
    std::lock_guard<std::mutex> lock(reg.mutex);
    snapshot.assign(reg.active.begin(), reg.active.end());
  }

  for (RequestMetrics* metric : snapshot) {
    if (metric != nullptr) {
      metric->update_metrics();
    }
  }

  pcp::metrics::LaterGauge::LabeledValues counts;
  for (const RequestMetrics* metric : snapshot) {
    if (metric == nullptr) {
      continue;
    }
    pcp::metrics::LabelValues key = {
        metric->method,
        metric->name,
        metric->our_server_name,
    };
    counts[std::move(key)] += 1.0;
  }
  return counts;
}

// Общая реализация сжатия zlib (window_bits: 15 + 16 для gzip, 15 для deflate).
std::vector<std::uint8_t> zlib_compress_impl(std::span<const std::uint8_t> data,
                                             int window_bits,
                                             int level) {
  z_stream zs{};
  const int init_rc = ::deflateInit2(&zs, level, Z_DEFLATED, window_bits, 8,
                                     Z_DEFAULT_STRATEGY);
  if (init_rc != Z_OK) {
    throw std::runtime_error("zlib deflateInit2 failed with code " +
                             std::to_string(init_rc));
  }

  struct Guard {
    z_stream* s;
    ~Guard() { ::deflateEnd(s); }
  } guard{&zs};

  std::vector<std::uint8_t> output;
  std::array<std::uint8_t, 16384> chunk{};

  std::size_t offset = 0;
  const std::size_t total = data.size();
  int rc = Z_OK;

  do {
    if (zs.avail_in == 0 && offset < total) {
      const std::size_t step = std::min<std::size_t>(
          total - offset,
          static_cast<std::size_t>(std::numeric_limits<uInt>::max()));
      zs.next_in = const_cast<Bytef*>(
          reinterpret_cast<const Bytef*>(data.data() + offset));
      zs.avail_in = static_cast<uInt>(step);
      offset += step;
    }

    const int flush = (offset >= total) ? Z_FINISH : Z_NO_FLUSH;
    do {
      zs.next_out = chunk.data();
      zs.avail_out = static_cast<uInt>(chunk.size());
      rc = ::deflate(&zs, flush);
      if (rc == Z_STREAM_ERROR) {
        throw std::runtime_error("zlib deflate stream error");
      }
      const std::size_t produced =
          chunk.size() - static_cast<std::size_t>(zs.avail_out);
      if (produced > 0) {
        output.insert(output.end(), chunk.begin(),
                      chunk.begin() + static_cast<std::ptrdiff_t>(produced));
      }
    } while (zs.avail_out == 0);
  } while (rc != Z_STREAM_END);

  return output;
}

// Общая реализация распаковки zlib (window_bits: 15 + 16 для gzip, 15 + 32 авто/deflate).
std::vector<std::uint8_t> zlib_decompress_impl(
    std::span<const std::uint8_t> data,
    int window_bits,
    std::size_t max_output_size) {
  if (data.empty()) {
    return {};
  }

  z_stream zs{};
  const int init_rc = ::inflateInit2(&zs, window_bits);
  if (init_rc != Z_OK) {
    throw std::runtime_error("zlib inflateInit2 failed with code " +
                             std::to_string(init_rc));
  }

  struct Guard {
    z_stream* s;
    ~Guard() { ::inflateEnd(s); }
  } guard{&zs};

  std::vector<std::uint8_t> output;
  std::array<std::uint8_t, 16384> chunk{};

  std::size_t offset = 0;
  const std::size_t total = data.size();
  int rc = Z_OK;

  while (rc != Z_STREAM_END) {
    if (zs.avail_in == 0) {
      if (offset >= total) {
        throw std::runtime_error("zlib inflate: truncated compressed input");
      }
      const std::size_t step = std::min<std::size_t>(
          total - offset,
          static_cast<std::size_t>(std::numeric_limits<uInt>::max()));
      zs.next_in = const_cast<Bytef*>(
          reinterpret_cast<const Bytef*>(data.data() + offset));
      zs.avail_in = static_cast<uInt>(step);
      offset += step;
    }

    do {
      zs.next_out = chunk.data();
      zs.avail_out = static_cast<uInt>(chunk.size());
      rc = ::inflate(&zs, Z_NO_FLUSH);
      if (rc != Z_OK && rc != Z_STREAM_END && rc != Z_BUF_ERROR) {
        throw std::runtime_error("zlib inflate failed with code " +
                                 std::to_string(rc));
      }
      const std::size_t produced =
          chunk.size() - static_cast<std::size_t>(zs.avail_out);
      if (produced > 0) {
        if (max_output_size > 0 && output.size() + produced > max_output_size) {
          throw std::runtime_error(
              "zlib inflate exceeded maximum output size limit");
        }
        output.insert(output.end(), chunk.begin(),
                      chunk.begin() + static_cast<std::ptrdiff_t>(produced));
      }
    } while (zs.avail_out == 0 && rc != Z_STREAM_END);

    if (rc == Z_BUF_ERROR && offset >= total && zs.avail_in == 0) {
      throw std::runtime_error("zlib inflate: unexpected end of stream");
    }
  }

  return output;
}

// Проверяет, содержит ли заголовок Connection (или список токенов через запятую) заданный токен.
bool header_contains_token(const HttpHeaders& headers,
                           std::string_view header_name,
                           std::string_view token) noexcept {
  const auto values = headers.get_all(header_name);
  for (const auto& val : values) {
    std::string_view rest = val;
    while (!rest.empty()) {
      const auto comma = rest.find(',');
      const std::string_view part =
          trim_ows(comma == std::string_view::npos ? rest : rest.substr(0, comma));
      if (iequals_ascii(part, token)) {
        return true;
      }
      if (comma == std::string_view::npos) {
        break;
      }
      rest.remove_prefix(comma + 1);
    }
  }
  return false;
}

// Извлекает q-вес для заданного алгоритма из заголовка Accept-Encoding.
// Возвращает std::nullopt, если кодировка не упомянута (или возвращён вес '*' при наличии).
double parse_accept_encoding_q(std::string_view accept_encoding,
                               std::string_view target_encoding) noexcept {
  double exact_q = -1.0;
  double wildcard_q = -1.0;

  std::string_view rest = accept_encoding;
  while (!rest.empty()) {
    const auto comma = rest.find(',');
    std::string_view item =
        trim_ows(comma == std::string_view::npos ? rest : rest.substr(0, comma));
    if (comma == std::string_view::npos) {
      rest = {};
    } else {
      rest.remove_prefix(comma + 1);
    }
    if (item.empty()) {
      continue;
    }

    const auto semi = item.find(';');
    const std::string_view coding =
        trim_ows(semi == std::string_view::npos ? item : item.substr(0, semi));
    double q = 1.0;

    if (semi != std::string_view::npos) {
      std::string_view params = item.substr(semi + 1);
      while (!params.empty()) {
        const auto next_semi = params.find(';');
        std::string_view param = trim_ows(
            next_semi == std::string_view::npos ? params : params.substr(0, next_semi));
        if (next_semi == std::string_view::npos) {
          params = {};
        } else {
          params.remove_prefix(next_semi + 1);
        }
        const auto eq = param.find('=');
        if (eq != std::string_view::npos) {
          const std::string_view k = trim_ows(param.substr(0, eq));
          const std::string_view v = trim_ows(param.substr(eq + 1));
          if (iequals_ascii(k, "q") && !v.empty()) {
            try {
              q = std::stod(std::string(v));
              if (!std::isfinite(q) || q < 0.0) {
                q = 0.0;
              } else if (q > 1.0) {
                q = 1.0;
              }
            } catch (...) {
              q = 0.0;
            }
          }
        }
      }
    }

    if (iequals_ascii(coding, target_encoding)) {
      exact_q = q;
    } else if (coding == "*") {
      wildcard_q = q;
    }
  }

  if (exact_q >= 0.0) {
    return exact_q;
  }
  return wildcard_q >= 0.0 ? wildcard_q : 0.0;
}

// Абстракция транспорта одного клиентского соединения (обычный TCP/UNIX сокет или OpenSSL TLS).
class ConnectionTransport {
 public:
  ConnectionTransport(int fd, int wakeup_read_fd, const std::atomic<bool>& stopping)
      : fd_(fd), wakeup_read_fd_(wakeup_read_fd), stopping_(stopping) {}

  ~ConnectionTransport() { close(); }

  ConnectionTransport(const ConnectionTransport&) = delete;
  ConnectionTransport& operator=(const ConnectionTransport&) = delete;

  // Выполняет серверное TLS-рукопожатие OpenSSL с учётом таймаута и сигнала остановки.
  bool accept_tls(pcp::crypto::SslUniquePtr ssl, int timeout_ms) {
    ssl_ = std::move(ssl);
    if (!ssl_) {
      return false;
    }
    if (SSL_set_fd(ssl_.get(), fd_) != 1) {
      return false;
    }

    const std::int64_t deadline = steady_now_ms() + timeout_ms;
    while (!stopping_.load(std::memory_order_acquire)) {
      ERR_clear_error();
      const int rc = SSL_accept(ssl_.get());
      if (rc == 1) {
        return true;
      }
      const int ssl_err = SSL_get_error(ssl_.get(), rc);
      if (ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE) {
        const std::int64_t remaining = deadline - steady_now_ms();
        if (remaining <= 0) {
          return false;
        }
        const short events =
            (ssl_err == SSL_ERROR_WANT_READ) ? POLLIN : POLLOUT;
        if (!wait_io(events, static_cast<int>(remaining))) {
          return false;
        }
        continue;
      }
      return false;
    }
    return false;
  }

  // Читает до `buf_len` байт с таймаутом.
  // Возвращает >0 (прочитано байт), 0 (чистое закрытие EOF), -1 (ошибка/таймаут/остановка).
  ssize_t read_some(char* buf, std::size_t buf_len, int timeout_ms) {
    const std::int64_t deadline = steady_now_ms() + timeout_ms;
    while (!stopping_.load(std::memory_order_acquire)) {
      if (ssl_) {
        ERR_clear_error();
        const int rc = SSL_read(
            ssl_.get(), buf,
            static_cast<int>(std::min<std::size_t>(
                buf_len, static_cast<std::size_t>(std::numeric_limits<int>::max()))));
        if (rc > 0) {
          return static_cast<ssize_t>(rc);
        }
        const int ssl_err = SSL_get_error(ssl_.get(), rc);
        if (ssl_err == SSL_ERROR_ZERO_RETURN) {
          return 0;
        }
        if (ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE) {
          const std::int64_t remaining = deadline - steady_now_ms();
          if (remaining <= 0) {
            return -1;
          }
          const short events =
              (ssl_err == SSL_ERROR_WANT_READ) ? POLLIN : POLLOUT;
          if (!wait_io(events, static_cast<int>(remaining))) {
            return -1;
          }
          continue;
        }
        return -1;
      }

      const ssize_t rc = ::recv(fd_, buf, buf_len, 0);
      if (rc > 0) {
        return rc;
      }
      if (rc == 0) {
        return 0;
      }
      if (errno == EINTR) {
        continue;
      }
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        const std::int64_t remaining = deadline - steady_now_ms();
        if (remaining <= 0) {
          return -1;
        }
        if (!wait_io(POLLIN, static_cast<int>(remaining))) {
          return -1;
        }
        continue;
      }
      return -1;
    }
    return -1;
  }

  // Отправляет весь буфер `data` с учётом таймаута и сигнала остановки.
  bool write_all(const std::uint8_t* data, std::size_t len, int timeout_ms) {
    std::size_t sent = 0;
    const std::int64_t deadline = steady_now_ms() + timeout_ms;

    while (sent < len && !stopping_.load(std::memory_order_acquire)) {
      const std::size_t remaining_bytes = len - sent;
      if (ssl_) {
        ERR_clear_error();
        const int chunk = static_cast<int>(std::min<std::size_t>(
            remaining_bytes,
            static_cast<std::size_t>(std::numeric_limits<int>::max())));
        const int rc = SSL_write(ssl_.get(), data + sent, chunk);
        if (rc > 0) {
          sent += static_cast<std::size_t>(rc);
          continue;
        }
        const int ssl_err = SSL_get_error(ssl_.get(), rc);
        if (ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE) {
          const std::int64_t remaining_ms = deadline - steady_now_ms();
          if (remaining_ms <= 0) {
            return false;
          }
          const short events =
              (ssl_err == SSL_ERROR_WANT_READ) ? POLLIN : POLLOUT;
          if (!wait_io(events, static_cast<int>(remaining_ms))) {
            return false;
          }
          continue;
        }
        return false;
      }

      const ssize_t rc =
          ::send(fd_, data + sent, remaining_bytes, kSendNoSignalFlag);
      if (rc > 0) {
        sent += static_cast<std::size_t>(rc);
        continue;
      }
      if (rc < 0 && errno == EINTR) {
        continue;
      }
      if (rc < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
        const std::int64_t remaining_ms = deadline - steady_now_ms();
        if (remaining_ms <= 0) {
          return false;
        }
        if (!wait_io(POLLOUT, static_cast<int>(remaining_ms))) {
          return false;
        }
        continue;
      }
      return false;
    }

    return sent == len;
  }

  void close() noexcept {
    if (ssl_) {
      SSL_shutdown(ssl_.get());
      ssl_.reset();
    }
    if (fd_ >= 0) {
      ::close(fd_);
      fd_ = -1;
    }
  }

 private:
  bool wait_io(short events, int timeout_ms) {
    std::array<pollfd, 2> fds{};
    fds[0].fd = fd_;
    fds[0].events = events;
    fds[0].revents = 0;

    nfds_t nfds = 1;
    if (wakeup_read_fd_ >= 0) {
      fds[1].fd = wakeup_read_fd_;
      fds[1].events = POLLIN;
      fds[1].revents = 0;
      nfds = 2;
    }

    while (!stopping_.load(std::memory_order_acquire)) {
      const int rc = ::poll(fds.data(), nfds, timeout_ms);
      if (rc < 0) {
        if (errno == EINTR) {
          continue;
        }
        return false;
      }
      if (rc == 0) {
        return false;  // Таймаут.
      }
      if (nfds == 2 && (fds[1].revents & POLLIN) != 0) {
        return false;  // Запрошена остановка сервера.
      }
      if ((fds[0].revents & (POLLERR | POLLNVAL)) != 0) {
        return false;
      }
      if ((fds[0].revents & (events | POLLHUP)) != 0) {
        return true;
      }
      return false;
    }
    return false;
  }

  int fd_ = -1;
  int wakeup_read_fd_ = -1;
  const std::atomic<bool>& stopping_;
  pcp::crypto::SslUniquePtr ssl_;
};

// Отправляет немедленный JSON-ответ об ошибке на транспорт перед закрытием соединения.
void send_immediate_error(ConnectionTransport& transport,
                          int status_code,
                          std::string_view message,
                          std::string_view errcode,
                          std::string_view server_version_string,
                          int timeout_ms) {
  auto resp = SynapseResponse::error(status_code, message, errcode,
                                     pcp::Json::object(), true);
  if (!server_version_string.empty()) {
    resp.set_header("Server", std::string(server_version_string));
  }
  const auto bytes = resp.serialize("HTTP/1.1", false, false);
  (void)transport.write_all(bytes.data(), bytes.size(), timeout_ms);
}

// Форматирует значение access-лога по шаблону Synapse (synapse/http/site.py:643).
std::string format_access_log_line(
    const std::string& client_ip,
    const std::string& site_tag,
    const std::string& requester_str,
    double processing_time,
    double response_send_time,
    const pcp::logging::ContextResourceUsage& usage,
    std::size_t sent_length,
    const std::string& code_str,
    const std::string& method,
    const std::string& redacted_uri,
    const std::string& protocol,
    const std::string& user_agent) {
  std::array<char, 256> timings_buf{};
  std::snprintf(
      timings_buf.data(), timings_buf.size(),
      "%.3fsec/%.3fsec ru=(%.3fsec, %.3fsec) db=(%.3fsec/%.3fsec/%lld)",
      processing_time, response_send_time, usage.ru_utime, usage.ru_stime,
      usage.db_sched_duration_sec, usage.db_txn_duration_sec,
      static_cast<long long>(usage.db_txn_count));

  std::ostringstream oss;
  oss << client_ip << " - " << site_tag << " - {" << requester_str
      << "} Processed request: " << timings_buf.data() << ' ' << sent_length
      << "B " << code_str << " \"" << method << ' ' << redacted_uri << ' '
      << protocol << "\" \"" << user_agent << "\" ["
      << usage.evt_db_fetch_count << " dbevts]";
  return oss.str();
}

}  // namespace

// ============================================================================
// URI-утилиты (RequestTimedOutError и redact_uri определены в client.cpp)
// ============================================================================

std::string url_unquote(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (std::size_t i = 0; i < input.size(); ++i) {
    if (input[i] == '%' && i + 2 < input.size()) {
      const int hi = hex_digit_value(input[i + 1]);
      const int lo = hex_digit_value(input[i + 2]);
      if (hi >= 0 && lo >= 0) {
        out.push_back(static_cast<char>((hi << 4) | lo));
        i += 2;
        continue;
      }
    }
    out.push_back(input[i]);
  }
  return out;
}

std::string url_unquote_plus(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (std::size_t i = 0; i < input.size(); ++i) {
    if (input[i] == '+') {
      out.push_back(' ');
    } else if (input[i] == '%' && i + 2 < input.size()) {
      const int hi = hex_digit_value(input[i + 1]);
      const int lo = hex_digit_value(input[i + 2]);
      if (hi >= 0 && lo >= 0) {
        out.push_back(static_cast<char>((hi << 4) | lo));
        i += 2;
        continue;
      }
      out.push_back(input[i]);
    } else {
      out.push_back(input[i]);
    }
  }
  return out;
}

QueryArgsMap parse_query_string(std::string_view query) {
  QueryArgsMap result;
  if (query.empty()) {
    return result;
  }

  std::size_t pos = 0;
  while (pos <= query.size()) {
    const std::size_t amp = query.find('&', pos);
    const std::string_view pair =
        (amp == std::string_view::npos) ? query.substr(pos)
                                        : query.substr(pos, amp - pos);
    if (!pair.empty()) {
      const std::size_t eq = pair.find('=');
      std::string key;
      std::string value;
      if (eq == std::string_view::npos) {
        key = url_unquote_plus(pair);
        value = "";
      } else {
        key = url_unquote_plus(pair.substr(0, eq));
        value = url_unquote_plus(pair.substr(eq + 1));
      }
      result[std::move(key)].push_back(std::move(value));
    }
    if (amp == std::string_view::npos) {
      break;
    }
    pos = amp + 1;
  }

  return result;
}

std::string encode_query_params(const QueryParams& params) {
  return encode_query_args(params);
}

std::string encode_query_params(const QueryParamVariantMap& params) {
  std::vector<std::pair<std::string, std::string>> pairs;
  for (const auto& [key, val] : params) {
    if (std::holds_alternative<std::string>(val)) {
      pairs.emplace_back(key, std::get<std::string>(val));
    } else {
      for (const auto& elem : std::get<std::vector<std::string>>(val)) {
        pairs.emplace_back(key, elem);
      }
    }
  }
  return pcp::api::form_urlencode(pairs);
}

std::string sanitize_ascii(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (const char raw : input) {
    const auto byte = static_cast<unsigned char>(raw);
    if (byte < 0x80u) {
      out.push_back(raw);
    } else {
      // UTF-8 представление U+FFFD (REPLACEMENT CHARACTER), как .decode("ascii", "replace").
      out.append("\xEF\xBF\xBD");
    }
  }
  return out;
}

// ============================================================================
// HttpHeaders
// ============================================================================

bool CaseInsensitiveLess::operator()(std::string_view lhs,
                                     std::string_view rhs) const noexcept {
  const std::size_t min_len = std::min(lhs.size(), rhs.size());
  for (std::size_t i = 0; i < min_len; ++i) {
    const unsigned char lc = static_cast<unsigned char>(to_lower_ascii(lhs[i]));
    const unsigned char rc = static_cast<unsigned char>(to_lower_ascii(rhs[i]));
    if (lc != rc) {
      return lc < rc;
    }
  }
  return lhs.size() < rhs.size();
}

void HttpHeaders::set(std::string name, std::string value) {
  auto it = entries_.find(name);
  if (it != entries_.end()) {
    it->second.name = std::move(name);
    it->second.values.clear();
    it->second.values.push_back(std::move(value));
  } else {
    std::string key = name;
    Entry entry;
    entry.name = std::move(name);
    entry.values.push_back(std::move(value));
    entries_.emplace(std::move(key), std::move(entry));
  }
}

void HttpHeaders::set_raw_headers(std::string name,
                                  std::vector<std::string> values) {
  if (values.empty()) {
    remove(name);
    return;
  }
  auto it = entries_.find(name);
  if (it != entries_.end()) {
    it->second.name = std::move(name);
    it->second.values = std::move(values);
  } else {
    std::string key = name;
    Entry entry;
    entry.name = std::move(name);
    entry.values = std::move(values);
    entries_.emplace(std::move(key), std::move(entry));
  }
}

void HttpHeaders::add(std::string name, std::string value) {
  auto it = entries_.find(name);
  if (it != entries_.end()) {
    it->second.values.push_back(std::move(value));
  } else {
    std::string key = name;
    Entry entry;
    entry.name = std::move(name);
    entry.values.push_back(std::move(value));
    entries_.emplace(std::move(key), std::move(entry));
  }
}

void HttpHeaders::remove(std::string_view name) {
  const auto it = entries_.find(name);
  if (it != entries_.end()) {
    entries_.erase(it);
  }
}

bool HttpHeaders::has(std::string_view name) const noexcept {
  const auto it = entries_.find(name);
  return it != entries_.end() && !it->second.values.empty();
}

std::optional<std::string> HttpHeaders::get(std::string_view name) const {
  const auto it = entries_.find(name);
  if (it == entries_.end() || it->second.values.empty()) {
    return std::nullopt;
  }
  return it->second.values.back();
}

std::optional<std::string> HttpHeaders::get_first(std::string_view name) const {
  const auto it = entries_.find(name);
  if (it == entries_.end() || it->second.values.empty()) {
    return std::nullopt;
  }
  return it->second.values.front();
}

std::vector<std::string> HttpHeaders::get_all(std::string_view name) const {
  const auto it = entries_.find(name);
  if (it == entries_.end()) {
    return {};
  }
  return it->second.values;
}

pcp::logging::RawHeaderDict HttpHeaders::to_raw_header_dict() const {
  pcp::logging::RawHeaderDict out;
  for (const auto& [key, entry] : entries_) {
    (void)key;
    out[entry.name] = entry.values;
  }
  return out;
}

// ============================================================================
// Метрики Prometheus HTTP-сервера и RequestMetrics (request_metrics.py)
// ============================================================================

pcp::metrics::Counter& response_count() {
  static pcp::metrics::Counter metric(
      "synapse_http_server_response_count",
      "",
      {"method", "servlet", "tag",
       std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

pcp::metrics::Counter& requests_counter() {
  static pcp::metrics::Counter metric(
      "synapse_http_server_requests_received",
      "",
      {"method", "servlet", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

pcp::metrics::Counter& outgoing_responses_counter() {
  static pcp::metrics::Counter metric(
      "synapse_http_server_responses",
      "",
      {"method", "code", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

pcp::metrics::Histogram& response_timer() {
  static pcp::metrics::Histogram metric(
      "synapse_http_server_response_time_seconds",
      "sec",
      {"method", "servlet", "tag", "code",
       std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

pcp::metrics::Counter& response_ru_utime() {
  static pcp::metrics::Counter metric(
      "synapse_http_server_response_ru_utime_seconds",
      "sec",
      {"method", "servlet", "tag",
       std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

pcp::metrics::Counter& response_ru_stime() {
  static pcp::metrics::Counter metric(
      "synapse_http_server_response_ru_stime_seconds",
      "sec",
      {"method", "servlet", "tag",
       std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

pcp::metrics::Counter& response_db_txn_count() {
  static pcp::metrics::Counter metric(
      "synapse_http_server_response_db_txn_count",
      "",
      {"method", "servlet", "tag",
       std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

pcp::metrics::Counter& response_db_txn_duration() {
  static pcp::metrics::Counter metric(
      "synapse_http_server_response_db_txn_duration_seconds",
      "",
      {"method", "servlet", "tag",
       std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

pcp::metrics::Counter& response_db_sched_duration() {
  static pcp::metrics::Counter metric(
      "synapse_http_server_response_db_sched_duration_seconds",
      "",
      {"method", "servlet", "tag",
       std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

pcp::metrics::Counter& response_size() {
  static pcp::metrics::Counter metric(
      "synapse_http_server_response_size",
      "",
      {"method", "servlet", "tag",
       std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

pcp::metrics::Counter& in_flight_requests_ru_utime() {
  static pcp::metrics::Counter metric(
      "synapse_http_server_in_flight_requests_ru_utime_seconds",
      "",
      {"method", "servlet", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

pcp::metrics::Counter& in_flight_requests_ru_stime() {
  static pcp::metrics::Counter metric(
      "synapse_http_server_in_flight_requests_ru_stime_seconds",
      "",
      {"method", "servlet", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

pcp::metrics::Counter& in_flight_requests_db_txn_count() {
  static pcp::metrics::Counter metric(
      "synapse_http_server_in_flight_requests_db_txn_count",
      "",
      {"method", "servlet", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

pcp::metrics::Counter& in_flight_requests_db_txn_duration() {
  static pcp::metrics::Counter metric(
      "synapse_http_server_in_flight_requests_db_txn_duration_seconds",
      "",
      {"method", "servlet", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

pcp::metrics::Counter& in_flight_requests_db_sched_duration() {
  static pcp::metrics::Counter metric(
      "synapse_http_server_in_flight_requests_db_sched_duration_seconds",
      "",
      {"method", "servlet", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

pcp::metrics::LaterGauge& in_flight_requests() {
  static pcp::metrics::LaterGauge metric(
      "synapse_http_server_in_flight_requests_count",
      "",
      {"method", "servlet", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

void ensure_http_metrics_registered() {
  static std::once_flag once;
  std::call_once(once, []() {
    (void)response_count();
    (void)requests_counter();
    (void)outgoing_responses_counter();
    (void)response_timer();
    (void)response_ru_utime();
    (void)response_ru_stime();
    (void)response_db_txn_count();
    (void)response_db_txn_duration();
    (void)response_db_sched_duration();
    (void)response_size();
    (void)in_flight_requests_ru_utime();
    (void)in_flight_requests_ru_stime();
    (void)in_flight_requests_db_txn_count();
    (void)in_flight_requests_db_txn_duration();
    (void)in_flight_requests_db_sched_duration();
    in_flight_requests().register_hook(std::nullopt, collect_in_flight_counts);
  });
}

RequestMetrics::RequestMetrics(std::string our_server_name_in)
    : our_server_name(std::move(our_server_name_in)) {}

RequestMetrics::~RequestMetrics() { unregister_in_flight(); }

RequestMetrics::RequestMetrics(RequestMetrics&& other) noexcept {
  other.unregister_in_flight();
  std::lock_guard<std::mutex> lock(other.mutex_);
  our_server_name = std::move(other.our_server_name);
  name = std::move(other.name);
  method = std::move(other.method);
  start_ts = other.start_ts;
  start_context_ = std::move(other.start_context_);
  request_stats_ = other.request_stats_;
  started_ = other.started_;
  registered_in_flight_ = false;
  other.started_ = false;
}

RequestMetrics& RequestMetrics::operator=(RequestMetrics&& other) noexcept {
  if (this != &other) {
    unregister_in_flight();
    other.unregister_in_flight();
    std::scoped_lock lock(mutex_, other.mutex_);
    our_server_name = std::move(other.our_server_name);
    name = std::move(other.name);
    method = std::move(other.method);
    start_ts = other.start_ts;
    start_context_ = std::move(other.start_context_);
    request_stats_ = other.request_stats_;
    started_ = other.started_;
    registered_in_flight_ = false;
    other.started_ = false;
  }
  return *this;
}

void RequestMetrics::unregister_in_flight() noexcept {
  if (registered_in_flight_) {
    auto& reg = in_flight_registry();
    std::lock_guard<std::mutex> lock(reg.mutex);
    reg.active.erase(this);
    registered_in_flight_ = false;
  }
}

void RequestMetrics::start(double time_sec,
                           std::string servlet_name,
                           std::string http_method) {
  ensure_http_metrics_registered();
  {
    std::lock_guard<std::mutex> lock(mutex_);
    start_ts = time_sec;
    start_context_ = pcp::logging::current_context();
    name = std::move(servlet_name);
    method = std::move(http_method);
    started_ = true;

    if (start_context_ && !start_context_->is_sentinel()) {
      request_stats_ = start_context_->get_resource_usage();
    } else {
      pcp::logging::get_logger("synapse.http.request_metrics")
          ->error("Tried to start a RequestMetric from the sentinel context.");
    }
  }

  auto& reg = in_flight_registry();
  std::lock_guard<std::mutex> reg_lock(reg.mutex);
  reg.active.insert(this);
  registered_in_flight_ = true;
}

void RequestMetrics::stop(double time_sec,
                          int response_code,
                          std::size_t sent_bytes) {
  unregister_in_flight();

  auto context = pcp::logging::current_context();
  std::shared_ptr<pcp::logging::LoggingContext> start_ctx;
  std::string servlet_name;
  std::string http_method;
  std::string server_name_copy;
  double start_ts_copy = 0.0;

  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!started_) {
      return;
    }
    started_ = false;
    start_ctx = start_context_;
    servlet_name = name;
    http_method = method;
    server_name_copy = our_server_name;
    start_ts_copy = start_ts;
  }

  if (!context || context->is_sentinel()) {
    pcp::logging::get_logger("synapse.http.request_metrics")
        ->error("Trying to stop RequestMetrics in the sentinel context.");
    return;
  }

  if (!pcp::logging::are_contexts_identical(context, start_ctx)) {
    pcp::logging::get_logger("synapse.http.request_metrics")
        ->errorf("Context have unexpectedly changed %s, %s",
                 context->to_string().c_str(),
                 start_ctx ? start_ctx->to_string().c_str() : "null");
    return;
  }

  const std::string tag = context->tag.value_or("");
  const std::string code_str = std::to_string(response_code);
  const std::string server_label_key(pcp::metrics::SERVER_NAME_LABEL);

  outgoing_responses_counter()
      .labels(pcp::metrics::LabelMap{
          {"method", http_method},
          {"code", code_str},
          {server_label_key, server_name_copy},
      })
      .inc();

  const pcp::metrics::LabelMap base_labels{
      {"method", http_method},
      {"servlet", servlet_name},
      {"tag", tag},
      {server_label_key, server_name_copy},
  };

  response_count().labels(base_labels).inc();

  pcp::metrics::LabelMap timer_labels = base_labels;
  timer_labels["code"] = code_str;
  response_timer()
      .labels(timer_labels)
      .observe(std::max(0.0, time_sec - start_ts_copy));

  const auto resource_usage = context->get_resource_usage();
  response_ru_utime()
      .labels(base_labels)
      .inc(std::max(0.0, resource_usage.ru_utime));
  response_ru_stime()
      .labels(base_labels)
      .inc(std::max(0.0, resource_usage.ru_stime));
  response_db_txn_count()
      .labels(base_labels)
      .inc(static_cast<double>(std::max<std::int64_t>(0, resource_usage.db_txn_count)));
  response_db_txn_duration()
      .labels(base_labels)
      .inc(std::max(0.0, resource_usage.db_txn_duration_sec));
  response_db_sched_duration()
      .labels(base_labels)
      .inc(std::max(0.0, resource_usage.db_sched_duration_sec));
  response_size().labels(base_labels).inc(static_cast<double>(sent_bytes));

  // Финализируем дельты in-flight метрик, даже если /metrics не опрашивался во время запроса.
  update_metrics();
}

void RequestMetrics::update_metrics() {
  std::shared_ptr<pcp::logging::LoggingContext> ctx;
  pcp::logging::ContextResourceUsage diff{};
  std::string http_method;
  std::string servlet_name;
  std::string server_name_copy;

  {
    std::lock_guard<std::mutex> lock(mutex_);
    ctx = start_context_;
    if (!ctx || ctx->is_sentinel()) {
      pcp::logging::get_logger("synapse.http.request_metrics")
          ->error("Tried to update a RequestMetric from the sentinel context.");
      return;
    }
    const auto new_stats = ctx->get_resource_usage();
    diff = new_stats - request_stats_;
    request_stats_ = new_stats;
    http_method = method;
    servlet_name = name;
    server_name_copy = our_server_name;
  }

  const pcp::metrics::LabelMap in_flight_labels{
      {"method", http_method},
      {"servlet", servlet_name},
      {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name_copy},
  };

  in_flight_requests_ru_utime()
      .labels(in_flight_labels)
      .inc(std::max(diff.ru_utime, 0.0));
  in_flight_requests_ru_stime()
      .labels(in_flight_labels)
      .inc(std::max(diff.ru_stime, 0.0));
  in_flight_requests_db_txn_count()
      .labels(in_flight_labels)
      .inc(static_cast<double>(std::max<std::int64_t>(diff.db_txn_count, 0)));
  in_flight_requests_db_txn_duration()
      .labels(in_flight_labels)
      .inc(std::max(diff.db_txn_duration_sec, 0.0));
  in_flight_requests_db_sched_duration()
      .labels(in_flight_labels)
      .inc(std::max(diff.db_sched_duration_sec, 0.0));
}

// ============================================================================
// SynapseResponse
// ============================================================================

SynapseResponse::SynapseResponse(int code, std::vector<std::uint8_t> body_bytes)
    : status_code(code), body(std::move(body_bytes)) {}

SynapseResponse SynapseResponse::json(int code,
                                      const pcp::Json& json_object,
                                      bool canonical_json,
                                      bool send_cors) {
  const std::string encoded = canonical_json
                                  ? pcp::util::encode_canonical_json(json_object)
                                  : pcp::util::encode_json(json_object);
  std::vector<std::uint8_t> bytes(encoded.begin(), encoded.end());
  return json_bytes(code, std::move(bytes), send_cors);
}

SynapseResponse SynapseResponse::json_bytes(int code,
                                            std::vector<std::uint8_t> json_data,
                                            bool send_cors) {
  SynapseResponse resp(code, std::move(json_data));
  resp.set_header("Content-Type", "application/json");
  resp.set_header("Content-Length", std::to_string(resp.body.size()));
  resp.set_header("Cache-Control", "no-cache, no-store, must-revalidate");
  if (send_cors) {
    resp.set_header("Access-Control-Allow-Origin", "*");
    resp.set_header("Access-Control-Allow-Methods",
                    "GET, HEAD, POST, PUT, DELETE, OPTIONS");
    resp.set_header("Access-Control-Allow-Headers",
                    "X-Requested-With, Content-Type, Authorization, Date");
    resp.set_header("Access-Control-Expose-Headers",
                    "Synapse-Trace-Id, Server, Retry-After");
  }
  resp.finished = true;
  return resp;
}

SynapseResponse SynapseResponse::error(
    const pcp::api::SynapseError& err,
    const pcp::api::ErrorFormatOptions& options,
    bool send_cors) {
  const pcp::Json dict = err.error_dict(options);
  SynapseResponse resp;
  try {
    resp = json(err.code, dict, true, send_cors);
  } catch (const pcp::util::CanonicalJsonError&) {
    resp = json(err.code, dict, false, send_cors);
  }
  if (err.headers.has_value()) {
    for (const auto& [k, v] : *err.headers) {
      resp.set_header(k, v);
    }
  }
  return resp;
}

SynapseResponse SynapseResponse::error(int code,
                                       std::string_view message,
                                       std::string_view errcode,
                                       const pcp::Json& additional_fields,
                                       bool send_cors) {
  const pcp::Json body_obj =
      pcp::api::cs_error(message, errcode, additional_fields);
  try {
    return json(code, body_obj, true, send_cors);
  } catch (const pcp::util::CanonicalJsonError&) {
    return json(code, body_obj, false, send_cors);
  }
}

SynapseResponse SynapseResponse::redirect(std::string_view location,
                                          int code,
                                          bool send_cors) {
  SynapseResponse resp(code);
  resp.set_header("Location", std::string(location));
  resp.set_header("Content-Length", "0");
  if (send_cors) {
    resp.set_header("Access-Control-Allow-Origin", "*");
    resp.set_header("Access-Control-Allow-Methods",
                    "GET, HEAD, POST, PUT, DELETE, OPTIONS");
    resp.set_header("Access-Control-Allow-Headers",
                    "X-Requested-With, Content-Type, Authorization, Date");
    resp.set_header("Access-Control-Expose-Headers",
                    "Synapse-Trace-Id, Server, Retry-After");
  }
  resp.finished = true;
  return resp;
}

SynapseResponse SynapseResponse::html(int code,
                                      std::string_view html_body,
                                      bool clickjacking_protection) {
  SynapseResponse resp(
      code, std::vector<std::uint8_t>(html_body.begin(), html_body.end()));
  resp.set_header("Content-Type", "text/html; charset=utf-8");
  resp.set_header("Content-Length", std::to_string(resp.body.size()));
  if (clickjacking_protection) {
    resp.set_header("X-Frame-Options", "DENY");
    resp.set_header("Content-Security-Policy", "frame-ancestors 'none';");
  }
  resp.finished = true;
  return resp;
}

SynapseResponse SynapseResponse::binary(int code,
                                        std::vector<std::uint8_t> data,
                                        std::string_view content_type) {
  SynapseResponse resp(code, std::move(data));
  resp.set_header("Content-Type", std::string(content_type));
  resp.set_header("Content-Length", std::to_string(resp.body.size()));
  resp.finished = true;
  return resp;
}

SynapseResponse SynapseResponse::binary(int code,
                                        std::string_view data,
                                        std::string_view content_type) {
  return binary(code, std::vector<std::uint8_t>(data.begin(), data.end()),
                content_type);
}

SynapseResponse SynapseResponse::no_content(bool send_cors) {
  SynapseResponse resp(pcp::api::HttpStatus::NO_CONTENT);
  resp.set_header("Content-Length", "0");
  if (send_cors) {
    resp.set_header("Access-Control-Allow-Origin", "*");
    resp.set_header("Access-Control-Allow-Methods",
                    "GET, HEAD, POST, PUT, DELETE, OPTIONS");
    resp.set_header("Access-Control-Allow-Headers",
                    "X-Requested-With, Content-Type, Authorization, Date");
    resp.set_header("Access-Control-Expose-Headers",
                    "Synapse-Trace-Id, Server, Retry-After");
  }
  resp.finished = true;
  return resp;
}

void SynapseResponse::set_body(std::vector<std::uint8_t> data) {
  body = std::move(data);
}

void SynapseResponse::set_body(std::string_view data) {
  body.assign(data.begin(), data.end());
}

void SynapseResponse::append_body(std::span<const std::uint8_t> data) {
  started_writing = true;
  body.insert(body.end(), data.begin(), data.end());
}

void SynapseResponse::append_body(std::string_view data) {
  started_writing = true;
  body.insert(body.end(), data.begin(), data.end());
}

std::string SynapseResponse::body_as_string() const {
  return std::string(reinterpret_cast<const char*>(body.data()), body.size());
}

void SynapseResponse::set_header(std::string name, std::string value) {
  headers.set(std::move(name), std::move(value));
}

void SynapseResponse::add_header(std::string name, std::string value) {
  headers.add(std::move(name), std::move(value));
}

std::optional<std::string> SynapseResponse::get_header(
    std::string_view name) const {
  return headers.get(name);
}

bool SynapseResponse::has_header(std::string_view name) const noexcept {
  return headers.has(name);
}

std::vector<std::uint8_t> SynapseResponse::compress_gzip(
    std::span<const std::uint8_t> data, int level) {
  return zlib_compress_impl(data, 15 + 16, level);
}

std::vector<std::uint8_t> SynapseResponse::compress_deflate(
    std::span<const std::uint8_t> data, int level) {
  return zlib_compress_impl(data, 15, level);
}

std::vector<std::uint8_t> SynapseResponse::decompress_gzip(
    std::span<const std::uint8_t> data, std::size_t max_output_size) {
  return zlib_decompress_impl(data, 15 + 16, max_output_size);
}

std::vector<std::uint8_t> SynapseResponse::decompress_deflate(
    std::span<const std::uint8_t> data, std::size_t max_output_size) {
  return zlib_decompress_impl(data, 15, max_output_size);
}

bool SynapseResponse::compress_if_accepted(std::string_view accept_encoding,
                                           std::size_t min_size) {
  if (accept_encoding.empty() || body.size() < min_size) {
    return false;
  }
  if (status_code == pcp::api::HttpStatus::NO_CONTENT ||
      status_code == pcp::api::HttpStatus::NOT_MODIFIED ||
      (status_code >= 100 && status_code < 200)) {
    return false;
  }
  if (headers.has("Content-Encoding")) {
    return false;
  }

  const double gzip_q = parse_accept_encoding_q(accept_encoding, "gzip");
  const double deflate_q = parse_accept_encoding_q(accept_encoding, "deflate");
  if (gzip_q <= 0.0 && deflate_q <= 0.0) {
    return false;
  }

  const bool use_gzip = (gzip_q >= deflate_q && gzip_q > 0.0);
  std::vector<std::uint8_t> compressed =
      use_gzip ? compress_gzip(body) : compress_deflate(body);

  // Не заменяем тело, если сжатие не уменьшило размер.
  if (compressed.size() >= body.size()) {
    return false;
  }

  body = std::move(compressed);
  set_header("Content-Encoding", use_gzip ? "gzip" : "deflate");
  set_header("Content-Length", std::to_string(body.size()));

  if (const auto existing_vary = get_header("Vary")) {
    if (!header_contains_token(headers, "Vary", "Accept-Encoding") &&
        *existing_vary != "*") {
      set_header("Vary", *existing_vary + ", Accept-Encoding");
    }
  } else {
    set_header("Vary", "Accept-Encoding");
  }
  return true;
}

std::vector<std::uint8_t> SynapseResponse::serialize(
    std::string_view http_version,
    bool is_head_request,
    bool keep_alive) const {
  const std::string_view reason =
      reason_phrase.empty() ? pcp::api::http_status_reason(status_code)
                            : std::string_view(reason_phrase);

  const bool no_body_status =
      (status_code >= 100 && status_code < 200) ||
      status_code == pcp::api::HttpStatus::NO_CONTENT ||
      status_code == pcp::api::HttpStatus::NOT_MODIFIED;

  std::string head;
  head.reserve(256 + headers.size() * 48);
  head.append(http_version.empty() ? "HTTP/1.1" : http_version);
  head.push_back(' ');
  head.append(std::to_string(status_code));
  head.push_back(' ');
  head.append(reason);
  head.append("\r\n");

  bool has_content_length = false;
  bool has_transfer_encoding = false;
  bool has_connection = false;

  for (const auto& [key, entry] : headers.entries()) {
    (void)key;
    if (iequals_ascii(entry.name, "Content-Length")) {
      has_content_length = true;
    } else if (iequals_ascii(entry.name, "Transfer-Encoding")) {
      has_transfer_encoding = true;
    } else if (iequals_ascii(entry.name, "Connection")) {
      has_connection = true;
    }
    for (const auto& val : entry.values) {
      head.append(entry.name);
      head.append(": ");
      head.append(val);
      head.append("\r\n");
    }
  }

  for (const auto& cookie : cookies) {
    head.append("Set-Cookie: ");
    head.append(cookie);
    head.append("\r\n");
  }

  if (!has_content_length && !has_transfer_encoding && !no_body_status) {
    head.append("Content-Length: ");
    head.append(std::to_string(body.size()));
    head.append("\r\n");
  }

  if (!has_connection) {
    head.append(keep_alive ? "Connection: keep-alive\r\n"
                           : "Connection: close\r\n");
  }

  head.append("\r\n");

  std::vector<std::uint8_t> wire;
  const bool emit_body = !is_head_request && !no_body_status && !body.empty();
  wire.reserve(head.size() + (emit_body ? body.size() : 0));
  wire.insert(wire.end(), head.begin(), head.end());
  if (emit_body) {
    wire.insert(wire.end(), body.begin(), body.end());
  }
  return wire;
}

// ============================================================================
// SynapseRequest
// ============================================================================

SynapseRequest::ProcessingGuard::ProcessingGuard(SynapseRequest& request)
    : request_(&request) {
  if (request_->is_processing) {
    throw std::runtime_error("Request is already processing");
  }
  request_->is_processing = true;
}

SynapseRequest::ProcessingGuard::~ProcessingGuard() { finish_early(); }

SynapseRequest::ProcessingGuard::ProcessingGuard(
    ProcessingGuard&& other) noexcept
    : request_(std::exchange(other.request_, nullptr)) {}

SynapseRequest::ProcessingGuard& SynapseRequest::ProcessingGuard::operator=(
    ProcessingGuard&& other) noexcept {
  if (this != &other) {
    finish_early();
    request_ = std::exchange(other.request_, nullptr);
  }
  return *this;
}

void SynapseRequest::ProcessingGuard::finish_early() {
  if (request_ == nullptr) {
    return;
  }
  SynapseRequest* req = std::exchange(request_, nullptr);
  req->processing_finished_time = now_epoch_seconds();
  req->is_processing = false;

  if (req->opentracing_span) {
    req->opentracing_span->log_kv({{"event", "finished processing"}});
  }

  if (req->finish_time.has_value()) {
    req->finished_processing();
  }
}

SynapseRequest::SynapseRequest(std::string our_server_name_in,
                               std::size_t max_request_body_size_in,
                               std::optional<std::string> request_id_header_in)
    : request_seq(g_next_request_seq.fetch_add(1, std::memory_order_relaxed)),
      request_id_header(std::move(request_id_header_in)),
      our_server_name(std::move(our_server_name_in)),
      max_request_body_size(max_request_body_size_in),
      request_metrics(our_server_name) {}

std::optional<std::string> SynapseRequest::get_arg(
    std::string_view name) const {
  const auto it = query_params.find(std::string(name));
  if (it == query_params.end() || it->second.empty()) {
    return std::nullopt;
  }
  return it->second.front();
}

std::vector<std::string> SynapseRequest::get_args(std::string_view name) const {
  const auto it = query_params.find(std::string(name));
  if (it == query_params.end()) {
    return {};
  }
  return it->second;
}

bool SynapseRequest::has_arg(std::string_view name) const noexcept {
  const auto it = query_params.find(std::string(name));
  return it != query_params.end() && !it->second.empty();
}

std::optional<std::string> SynapseRequest::get_header(
    std::string_view name) const {
  return headers.get(name);
}

std::vector<std::string> SynapseRequest::get_raw_headers(
    std::string_view name) const {
  return headers.get_all(name);
}

bool SynapseRequest::has_header(std::string_view name) const noexcept {
  return headers.has(name);
}

std::optional<std::string> SynapseRequest::get_access_token() const {
  const auto auth_headers = headers.get_all("Authorization");
  if (!auth_headers.empty()) {
    // Разбираем последний (или единственный) заголовок Authorization: Bearer <token>.
    const std::string_view raw = trim_ows(auth_headers.back());
    constexpr std::string_view kBearerPrefix = "Bearer ";
    if (raw.size() > kBearerPrefix.size() &&
        iequals_ascii(raw.substr(0, kBearerPrefix.size()), kBearerPrefix)) {
      const std::string_view token = trim_ows(raw.substr(kBearerPrefix.size()));
      if (!token.empty()) {
        return std::string(token);
      }
    }
  }
  return get_arg("access_token");
}

bool SynapseRequest::is_secure() const noexcept {
  return tls || (x_forwarded && forwarded_https);
}

std::string SynapseRequest::get_client_ip() const {
  if (x_forwarded && forwarded_for.has_value()) {
    return *forwarded_for;
  }
  return client_ip;
}

std::string SynapseRequest::get_client_ip_if_available() const {
  if (x_forwarded && forwarded_for.has_value()) {
    return *forwarded_for;
  }
  if (is_unix_socket) {
    return server_host;
  }
  return client_ip;
}

std::string SynapseRequest::get_request_id() const {
  if (!request_id.empty()) {
    return request_id;
  }
  std::optional<std::string> id_val;
  if (request_id_header.has_value() && !request_id_header->empty()) {
    id_val = get_header(*request_id_header);
  }
  if (!id_val.has_value() || id_val->empty()) {
    id_val = std::to_string(request_seq);
  }
  return method + "-" + *id_val;
}

std::string SynapseRequest::get_redacted_uri() const {
  return redact_uri(sanitize_ascii(raw_uri));
}

std::string SynapseRequest::get_user_agent(std::string_view default_val) const {
  const auto h = get_header("User-Agent");
  if (!h.has_value() || h->empty()) {
    return std::string(default_val);
  }
  return sanitize_ascii(*h);
}

RequestInfo SynapseRequest::request_info() const {
  const auto h = get_header("User-Agent");
  std::optional<std::string> ua;
  if (h.has_value()) {
    ua = sanitize_ascii(*h);
  }
  return RequestInfo{std::move(ua), get_client_ip_if_available()};
}

std::pair<std::optional<std::string>, std::optional<std::string>>
SynapseRequest::get_authenticated_entity() const {
  if (std::holds_alternative<std::string>(requester)) {
    return {std::get<std::string>(requester), std::nullopt};
  }
  if (std::holds_alternative<pcp::types::Requester>(requester)) {
    const auto& req = std::get<pcp::types::Requester>(requester);
    const std::string& req_user = req.user_id;
    const std::string& auth_entity = req.authenticated_entity;
    if (!auth_entity.empty() && req_user != auth_entity) {
      return {req_user, auth_entity};
    }
    return {req_user, std::nullopt};
  }
  return {std::nullopt, std::nullopt};
}

void SynapseRequest::set_requester(const pcp::types::Requester& req) {
  if (!std::holds_alternative<std::monostate>(requester)) {
    throw std::logic_error("SynapseRequest::requester can only be set once");
  }
  requester = req;
  update_logcontext_requester();
}

void SynapseRequest::set_requester(std::string federation_server_name) {
  if (!std::holds_alternative<std::monostate>(requester)) {
    throw std::logic_error("SynapseRequest::requester can only be set once");
  }
  requester = std::move(federation_server_name);
  update_logcontext_requester();
}

std::optional<pcp::types::Requester> SynapseRequest::get_client_requester()
    const {
  if (std::holds_alternative<pcp::types::Requester>(requester)) {
    return std::get<pcp::types::Requester>(requester);
  }
  return std::nullopt;
}

void SynapseRequest::update_logcontext_requester() {
  if (logcontext && logcontext->request.has_value()) {
    auto [req_str, auth_entity] = get_authenticated_entity();
    logcontext->request->requester = req_str;
    logcontext->request->authenticated_entity =
        auth_entity.has_value() ? auth_entity : req_str;
  }
}

void SynapseRequest::set_opentracing_span(
    std::shared_ptr<pcp::logging::Span> span) {
  opentracing_span = std::move(span);
}

void SynapseRequest::process_forwarded_headers() {
  const auto xff_headers = headers.get_all("x-forwarded-for");
  if (xff_headers.empty()) {
    return;
  }

  // Как в XForwardedForRequest._process_forwarded_headers: берём первый адрес из первого заголовка.
  const std::string_view first_hdr = xff_headers.front();
  const auto comma_pos = first_hdr.find(',');
  const std::string_view first_ip = trim_ascii_whitespace(
      comma_pos == std::string_view::npos ? first_hdr
                                          : first_hdr.substr(0, comma_pos));
  if (!first_ip.empty()) {
    forwarded_for = sanitize_ascii(first_ip);
  }

  const auto proto = headers.get("x-forwarded-proto");
  if (proto.has_value()) {
    forwarded_https = iequals_ascii(trim_ascii_whitespace(*proto), "https");
  } else {
    pcp::logging::get_logger("synapse.http.site")
        ->warning(
            "forwarded request lacks an x-forwarded-proto header: assuming https");
    forwarded_https = true;
  }
}

void SynapseRequest::validate_content_length() const {
  const auto cl_headers = headers.get_all("Content-Length");
  if (cl_headers.empty()) {
    return;
  }

  if (cl_headers.size() != 1) {
    throw ContentLengthError(pcp::api::HttpStatus::BAD_REQUEST,
                             "Multiple Content-Length headers received",
                             pcp::api::Codes::UNKNOWN);
  }

  const std::string_view cl_sv = trim_ascii_whitespace(cl_headers.front());
  std::int64_t parsed_len = -1;
  const auto res = std::from_chars(cl_sv.data(), cl_sv.data() + cl_sv.size(),
                                   parsed_len);
  if (res.ec != std::errc{} || res.ptr != cl_sv.data() + cl_sv.size() ||
      parsed_len < 0) {
    throw ContentLengthError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Content-Length header value is not a valid integer",
        pcp::api::Codes::UNKNOWN);
  }

  const auto content_length = static_cast<std::size_t>(parsed_len);
  if (content_length > max_request_body_size) {
    pcp::logging::get_logger("synapse.http.site")
        ->infof(
            "Rejecting request from %s because Content-Length %zu exceeds "
            "maximum size %zu: %s %s",
            get_client_ip_if_available().c_str(), content_length,
            max_request_body_size, method.c_str(), get_redacted_uri().c_str());
    throw ContentLengthError(
        pcp::api::HttpStatus::REQUEST_ENTITY_TOO_LARGE,
        "Request content is too large (>" +
            std::to_string(max_request_body_size) + ")",
        pcp::api::Codes::TOO_LARGE);
  }

  const std::size_t actual_length = body.size();
  if (content_length != actual_length) {
    const char* comparison =
        (content_length < actual_length) ? "smaller" : "larger";
    pcp::logging::get_logger("synapse.http.site")
        ->infof(
            "Rejecting request from %s because Content-Length %zu is %s than "
            "the request content size %zu: %s %s",
            get_client_ip_if_available().c_str(), content_length, comparison,
            actual_length, method.c_str(), get_redacted_uri().c_str());
    throw ContentLengthError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Rejecting request as the Content-Length header value " +
            std::to_string(content_length) + " is " + comparison +
            " than the actual request content size " +
            std::to_string(actual_length),
        pcp::api::Codes::UNKNOWN);
  }
}

bool SynapseRequest::should_log_request() const noexcept {
  if (path == "/health") {
    return false;
  }
  if (method == "OPTIONS") {
    return false;
  }
  return true;
}

std::string SynapseRequest::body_as_string() const {
  return std::string(reinterpret_cast<const char*>(body.data()), body.size());
}

const pcp::Json& SynapseRequest::get_parsed_json() const {
  if (!parsed_json_cache.has_value()) {
    const std::string text = body_as_string();
    if (!pcp::util::is_valid_utf8(text)) {
      throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                   "Content not JSON.",
                                   pcp::api::Codes::NOT_JSON);
    }
    try {
      parsed_json_cache = pcp::util::decode_json(text);
    } catch (const std::exception&) {
      throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                   "Content not JSON.",
                                   pcp::api::Codes::NOT_JSON);
    }
  }
  return *parsed_json_cache;
}

void SynapseRequest::set_response_code(int code) {
  response.status_code = code;
}

void SynapseRequest::set_response_header(std::string name, std::string value) {
  response.set_header(std::move(name), std::move(value));
}

void SynapseRequest::add_response_header(std::string name, std::string value) {
  response.add_header(std::move(name), std::move(value));
}

void SynapseRequest::write(std::span<const std::uint8_t> data) {
  response.append_body(data);
}

void SynapseRequest::write(std::string_view data) {
  response.append_body(data);
}

void SynapseRequest::finish() {
  if (finished) {
    return;
  }
  finish_time = now_epoch_seconds();
  finished = true;
  response.finished = true;
  sent_length = response.body.size();

  if (opentracing_span) {
    opentracing_span->log_kv({{"event", "response sent"}});
  }

  if (!is_processing) {
    if (logcontext) {
      pcp::logging::PreserveLoggingContext guard(logcontext);
      finished_processing();
    } else {
      finished_processing();
    }
  }
}

pcp::api::AuthHttpRequest SynapseRequest::to_auth_http_request() const {
  pcp::api::AuthHttpRequest auth_req;
  for (const auto& [k, vals] : query_params) {
    auth_req.query_args.emplace(k, vals);
  }
  for (const auto& [k, entry] : headers.entries()) {
    (void)k;
    auth_req.headers.emplace(entry.name, entry.values);
  }
  const std::string ip = get_client_ip_if_available();
  if (!ip.empty()) {
    auth_req.client_ip = ip;
  }
  if (std::holds_alternative<pcp::types::Requester>(requester)) {
    const auto& req = std::get<pcp::types::Requester>(requester);
    pcp::api::AuthRequester ar;
    ar.user_id = req.user_id;
    ar.access_token_id = req.access_token_id;
    ar.is_guest = req.is_guest;
    ar.scope.insert(req.scope.begin(), req.scope.end());
    ar.shadow_banned = req.shadow_banned;
    ar.device_id = req.device_id;
    ar.app_service_id = req.app_service_id;
    ar.authenticated_entity = req.authenticated_entity;
    auth_req.requester = std::move(ar);
  }
  return auth_req;
}

std::string SynapseRequest::repr() const {
  std::ostringstream oss;
  oss << "<SynapseRequest method='" << method << "' uri='"
      << get_redacted_uri() << "' clientproto='" << sanitize_ascii(http_version)
      << "' site='" << site_tag << "'>";
  return oss.str();
}

SynapseRequest::ProcessingGuard SynapseRequest::processing() {
  return ProcessingGuard(*this);
}

void SynapseRequest::started_processing(
    const std::string& servlet_name,
    const std::shared_ptr<pcp::logging::Logger>& logger_override) {
  start_time = now_epoch_seconds();
  request_metrics = RequestMetrics(our_server_name);
  request_metrics.start(start_time, servlet_name, method);

  const auto log = logger_override ? logger_override : access_logger;
  if (log && log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
    log->debugf("%s - %s - Received request: %s %s",
                get_client_ip_if_available().c_str(), site_tag.c_str(),
                method.c_str(), get_redacted_uri().c_str());
  }
}

void SynapseRequest::finished_processing(
    const std::shared_ptr<pcp::logging::Logger>& logger_override) {
  if (finished_logged_) {
    return;
  }
  finished_logged_ = true;

  const double now = now_epoch_seconds();
  if (!finish_time.has_value()) {
    finish_time = now;
  }
  if (!processing_finished_time.has_value()) {
    processing_finished_time = now;
  }

  const pcp::logging::ContextResourceUsage usage =
      logcontext ? logcontext->get_resource_usage()
                 : pcp::logging::ContextResourceUsage{};

  const double processing_time = *processing_finished_time - start_time;
  const double response_send_time = *finish_time - *processing_finished_time;
  const std::string user_agent = get_user_agent("-");

  std::string code_str = std::to_string(response.status_code);
  if (!finished) {
    code_str.push_back('!');
  }

  auto [req_str, auth_entity] = get_authenticated_entity();
  std::string requester_display = "None";
  if (req_str.has_value()) {
    if (auth_entity.has_value()) {
      requester_display = *auth_entity + "|" + *req_str;
    } else {
      requester_display = *req_str;
    }
  }

  const auto log = logger_override ? logger_override : access_logger;
  if (log) {
    const auto level = should_log_request() ? pcp::logging::LogLevel::INFO
                                            : pcp::logging::LogLevel::DEBUG;
    if (log->is_enabled_for(level)) {
      log->log(level, format_access_log_line(
                          get_client_ip_if_available(), site_tag,
                          requester_display, processing_time,
                          response_send_time, usage, sent_length, code_str,
                          method, get_redacted_uri(),
                          sanitize_ascii(http_version), user_agent));
    }
  }

  if (opentracing_span) {
    opentracing_span->finish();
  }

  try {
    request_metrics.stop(*finish_time, response.status_code, sent_length);
  } catch (const std::exception& e) {
    pcp::logging::get_logger("synapse.http.site")
        ->warningf("Failed to stop metrics: %s", e.what());
  }
}

void SynapseRequest::on_connection_lost(std::string_view reason) {
  disconnected = true;
  finish_time = now_epoch_seconds();

  if (!logcontext) {
    pcp::logging::get_logger("synapse.http.site")
        ->infof("Connection from %s lost before request headers were read",
                get_client_ip_if_available().c_str());
    return;
  }

  pcp::logging::PreserveLoggingContext guard(logcontext);
  pcp::logging::get_logger("synapse.http.site")
      ->info("Connection from client lost before response was sent");

  if (opentracing_span) {
    opentracing_span->log_kv({
        {"event", "client connection lost"},
        {"reason", std::string(reason)},
    });
  }

  if (!is_processing) {
    finished_processing();
  }
}

std::string get_request_uri(const SynapseRequest& request) {
  const std::string scheme = request.is_secure() ? "https" : "http";
  std::string host;
  if (const auto host_hdr = request.get_header("host");
      host_hdr.has_value() && !host_hdr->empty()) {
    host = *host_hdr;
  } else {
    host = request.server_host;
    if (!host.empty()) {
      const bool default_https = request.is_secure() && request.server_port == 443;
      const bool default_http = !request.is_secure() && request.server_port == 80;
      if (request.server_port != 0 && !default_https && !default_http) {
        if (host.find(':') != std::string::npos && host.front() != '[') {
          host = "[" + host + "]";
        }
        host += ":" + std::to_string(request.server_port);
      }
    }
  }
  return scheme + "://" + host + request.raw_uri;
}

std::string get_request_user_agent(const SynapseRequest& request,
                                   std::string_view default_val) {
  return request.get_user_agent(default_val);
}

// ============================================================================
// HttpResource
// ============================================================================

void HttpResource::put_child(std::string segment,
                             std::shared_ptr<HttpResource> child) {
  if (!child) {
    children_.erase(segment);
    return;
  }
  children_[std::move(segment)] = std::move(child);
}

std::shared_ptr<HttpResource> HttpResource::get_child(
    std::string_view /*segment*/, SynapseRequest& /*request*/) {
  return nullptr;
}

std::shared_ptr<HttpResource> HttpResource::get_child_with_default(
    std::string_view segment, SynapseRequest& request) {
  const auto it = children_.find(std::string(segment));
  if (it != children_.end()) {
    return it->second;
  }
  return get_child(segment, request);
}

SynapseResponse HttpResource::render(SynapseRequest& request) {
  const pcp::api::UnrecognizedRequestError err("Unrecognized request",
                                               pcp::api::HttpStatus::NOT_FOUND);
  request.response = SynapseResponse::error(err);
  request.finish();
  return request.response;
}

std::shared_ptr<HttpResource> HttpResource::resolve_child_for_request(
    SynapseRequest& request) {
  std::shared_ptr<HttpResource> current = shared_from_this();
  if (current->is_leaf()) {
    return current;
  }

  // Разбираем путь на сегменты, как twisted.web.resource.getChildForRequest.
  std::string_view rest = request.path;
  if (!rest.empty() && rest.front() == '/') {
    rest.remove_prefix(1);
  }

  std::vector<std::string_view> segments;
  if (rest.empty()) {
    segments.emplace_back("");
  } else {
    std::size_t pos = 0;
    while (pos <= rest.size()) {
      const std::size_t slash = rest.find('/', pos);
      if (slash == std::string_view::npos) {
        segments.push_back(rest.substr(pos));
        break;
      }
      segments.push_back(rest.substr(pos, slash - pos));
      pos = slash + 1;
    }
  }

  for (const std::string_view seg : segments) {
    if (current->is_leaf()) {
      break;
    }
    auto next = current->get_child_with_default(seg, request);
    if (!next) {
      return nullptr;
    }
    current = std::move(next);
  }

  return current;
}

// ============================================================================
// Парсер HTTP/1.1 заголовков и Transfer-Encoding: chunked
// ============================================================================

ParsedRequestHead parse_http_request_head(std::string_view raw_head,
                                          SynapseRequest& req,
                                          std::size_t max_header_count) {
  ParsedRequestHead out;
  if (raw_head.empty()) {
    out.status = HttpParseStatus::BadRequest;
    out.error_message = "Empty HTTP request";
    return out;
  }

  // Извлекаем стартовую строку запроса (Request-Line).
  const auto first_nl = raw_head.find('\n');
  std::string_view request_line =
      (first_nl == std::string_view::npos) ? raw_head
                                           : raw_head.substr(0, first_nl);
  if (!request_line.empty() && request_line.back() == '\r') {
    request_line.remove_suffix(1);
  }

  const auto sp1 = request_line.find(' ');
  if (sp1 == std::string_view::npos) {
    out.status = HttpParseStatus::BadRequest;
    out.error_message = "Malformed HTTP request line";
    return out;
  }
  const auto sp2 = request_line.find(' ', sp1 + 1);
  if (sp2 == std::string_view::npos ||
      request_line.find(' ', sp2 + 1) != std::string_view::npos) {
    out.status = HttpParseStatus::BadRequest;
    out.error_message = "Malformed HTTP request line";
    return out;
  }

  const std::string_view method = request_line.substr(0, sp1);
  const std::string_view target = request_line.substr(sp1 + 1, sp2 - sp1 - 1);
  const std::string_view version = request_line.substr(sp2 + 1);

  if (!is_valid_http_token(method) || target.empty()) {
    out.status = HttpParseStatus::BadRequest;
    out.error_message = "Invalid HTTP method or request-target";
    return out;
  }

  if (version != "HTTP/1.1" && version != "HTTP/1.0") {
    if (version.starts_with("HTTP/")) {
      out.status = HttpParseStatus::HttpVersionNotSupported;
      out.error_message = "Unsupported HTTP version";
    } else {
      out.status = HttpParseStatus::BadRequest;
      out.error_message = "Malformed HTTP version";
    }
    return out;
  }

  req.method = std::string(method);
  req.raw_uri = std::string(target);
  req.http_version = std::string(version);

  // Отделяем path и query_string (обрабатываем origin-form, absolute-form и '*').
  std::string_view uri_path_and_query = target;
  if (!target.starts_with("/") && target != "*") {
    // absolute-form: scheme://authority/path?query
    const auto scheme_end = target.find("://");
    if (scheme_end != std::string_view::npos) {
      const auto path_start = target.find('/', scheme_end + 3);
      if (path_start != std::string_view::npos) {
        uri_path_and_query = target.substr(path_start);
      } else {
        const auto q_start = target.find('?', scheme_end + 3);
        uri_path_and_query =
            (q_start != std::string_view::npos) ? target.substr(q_start) : "/";
      }
    }
  }

  const auto q_pos = uri_path_and_query.find('?');
  if (q_pos == std::string_view::npos) {
    req.path = std::string(uri_path_and_query);
    req.query_string.clear();
    req.query_params.clear();
  } else {
    req.path = std::string(uri_path_and_query.substr(0, q_pos));
    if (req.path.empty()) {
      req.path = "/";
    }
    req.query_string = std::string(uri_path_and_query.substr(q_pos + 1));
    req.query_params = parse_query_string(req.query_string);
  }

  req.headers.clear();
  std::size_t header_count = 0;

  if (first_nl != std::string_view::npos) {
    std::size_t pos = first_nl + 1;
    while (pos < raw_head.size()) {
      const auto nl = raw_head.find('\n', pos);
      std::string_view line =
          (nl == std::string_view::npos) ? raw_head.substr(pos)
                                         : raw_head.substr(pos, nl - pos);
      if (!line.empty() && line.back() == '\r') {
        line.remove_suffix(1);
      }
      pos = (nl == std::string_view::npos) ? raw_head.size() : (nl + 1);

      if (line.empty()) {
        continue;
      }

      ++header_count;
      if (header_count > max_header_count) {
        out.status = HttpParseStatus::HeaderFieldsTooLarge;
        out.error_message = "Too many HTTP header fields";
        return out;
      }

      const auto colon = line.find(':');
      if (colon == std::string_view::npos || colon == 0) {
        out.status = HttpParseStatus::BadRequest;
        out.error_message = "Malformed HTTP header line";
        return out;
      }

      const std::string_view hdr_name = line.substr(0, colon);
      // RFC 7230 §3.2.4: пробелы перед двоеточием запрещены (защита от request smuggling).
      if (!is_valid_http_token(hdr_name)) {
        out.status = HttpParseStatus::BadRequest;
        out.error_message = "Invalid HTTP header name";
        return out;
      }

      const std::string_view hdr_val = trim_ows(line.substr(colon + 1));
      req.headers.add(std::string(hdr_name), std::string(hdr_val));
    }
  }

  // RFC 7230 §5.4: заголовок Host обязателен в HTTP/1.1.
  if (req.http_version == "HTTP/1.1") {
    const auto host_headers = req.headers.get_all("Host");
    if (host_headers.size() != 1) {
      out.status = HttpParseStatus::BadRequest;
      out.error_message = host_headers.empty()
                              ? "Missing required Host header in HTTP/1.1"
                              : "Multiple Host headers received";
      return out;
    }
  }

  // Проверка Transfer-Encoding и Content-Length (RFC 7230 §3.3.3).
  const auto te_headers = req.headers.get_all("Transfer-Encoding");
  const auto cl_headers = req.headers.get_all("Content-Length");

  if (!te_headers.empty() && !cl_headers.empty()) {
    out.status = HttpParseStatus::BadRequest;
    out.error_message =
        "Both Transfer-Encoding and Content-Length headers present";
    return out;
  }

  if (!te_headers.empty()) {
    // Собираем список transfer-coding и проверяем, что последний — chunked.
    std::string last_coding;
    for (const auto& te_val : te_headers) {
      std::string_view rest = te_val;
      while (!rest.empty()) {
        const auto comma = rest.find(',');
        const std::string_view tok = trim_ows(
            comma == std::string_view::npos ? rest : rest.substr(0, comma));
        if (!tok.empty()) {
          last_coding = to_lower_ascii_str(tok);
        }
        if (comma == std::string_view::npos) {
          break;
        }
        rest.remove_prefix(comma + 1);
      }
    }
    if (last_coding != "chunked") {
      out.status = HttpParseStatus::NotImplemented;
      out.error_message = "Unsupported Transfer-Encoding";
      return out;
    }
    out.is_chunked = true;
  } else if (!cl_headers.empty()) {
    if (cl_headers.size() != 1) {
      out.status = HttpParseStatus::BadRequest;
      out.error_message = "Multiple Content-Length headers received";
      return out;
    }
    const std::string_view cl_sv = trim_ascii_whitespace(cl_headers.front());
    std::int64_t parsed_len = -1;
    const auto res = std::from_chars(cl_sv.data(), cl_sv.data() + cl_sv.size(),
                                     parsed_len);
    if (res.ec != std::errc{} || res.ptr != cl_sv.data() + cl_sv.size() ||
        parsed_len < 0) {
      out.status = HttpParseStatus::BadRequest;
      out.error_message = "Content-Length header value is not a valid integer";
      return out;
    }
    const auto cl = static_cast<std::size_t>(parsed_len);
    if (cl > req.max_request_body_size) {
      out.status = HttpParseStatus::PayloadTooLarge;
      out.error_message = "Request content is too large (>" +
                          std::to_string(req.max_request_body_size) + ")";
      return out;
    }
    out.content_length = cl;
  }

  // Защита от POST multipart/form-data (GHSA-rfq8-j7rh-8hf2, synapse/http/site.py:279).
  if (req.method == "POST") {
    if (const auto ctype = req.headers.get_first("Content-Type")) {
      if (to_lower_ascii_str(*ctype).find("multipart/form-data") !=
          std::string::npos) {
        out.status = HttpParseStatus::UnsupportedMediaType;
        out.error_message = "content-type: multipart/form-data is unsupported";
        return out;
      }
    }
  }

  // Expect: 100-continue.
  if (const auto expect = req.headers.get("Expect")) {
    if (iequals_ascii(trim_ows(*expect), "100-continue")) {
      out.expect_continue = true;
    }
  }

  // Определение режима HTTP Keep-Alive (RFC 7230 §6.3).
  if (req.http_version == "HTTP/1.1") {
    out.keep_alive = !header_contains_token(req.headers, "Connection", "close");
  } else {
    out.keep_alive =
        header_contains_token(req.headers, "Connection", "keep-alive") &&
        !header_contains_token(req.headers, "Connection", "close");
  }

  out.status = HttpParseStatus::Ok;
  return out;
}

HttpParseStatus decode_chunked_body_incremental(
    std::string& buffer,
    std::vector<std::uint8_t>& body_out,
    std::size_t max_body_size,
    bool& complete,
    std::string& error_message) {
  complete = false;

  while (true) {
    const auto line_end = buffer.find("\r\n");
    if (line_end == std::string::npos) {
      // Защита от неограниченной строки размера чанка.
      if (buffer.size() > 8192) {
        error_message = "Chunk size line too long";
        return HttpParseStatus::BadRequest;
      }
      return HttpParseStatus::NeedMoreData;
    }

    std::string_view size_line(buffer.data(), line_end);
    // Отбрасываем chunk-extensions после ';'.
    if (const auto semi = size_line.find(';'); semi != std::string_view::npos) {
      size_line = size_line.substr(0, semi);
    }
    size_line = trim_ows(size_line);
    if (size_line.empty()) {
      error_message = "Empty chunk size in Transfer-Encoding: chunked";
      return HttpParseStatus::BadRequest;
    }

    std::size_t chunk_size = 0;
    for (const char ch : size_line) {
      const int val = hex_digit_value(ch);
      if (val < 0) {
        error_message = "Invalid hex digit in chunk size";
        return HttpParseStatus::BadRequest;
      }
      if (chunk_size >
          (std::numeric_limits<std::size_t>::max() - static_cast<std::size_t>(val)) /
              16) {
        error_message = "Chunk size overflow";
        return HttpParseStatus::PayloadTooLarge;
      }
      chunk_size = (chunk_size * 16) + static_cast<std::size_t>(val);
    }

    if (chunk_size == 0) {
      // Терминальный чанк: ждём завершающую пустую строку после необязательных trailer-заголовков.
      const std::size_t after_zero = line_end + 2;
      if (buffer.size() < after_zero + 2) {
        return HttpParseStatus::NeedMoreData;
      }
      if (buffer[after_zero] == '\r' && buffer[after_zero + 1] == '\n') {
        buffer.erase(0, after_zero + 2);
        complete = true;
        return HttpParseStatus::Ok;
      }
      // Пропускаем trailer-заголовки до "\r\n\r\n".
      const auto trailer_end = buffer.find("\r\n\r\n", after_zero);
      if (trailer_end == std::string::npos) {
        if (buffer.size() - after_zero > 65536) {
          error_message = "Chunked trailer headers too large";
          return HttpParseStatus::HeaderFieldsTooLarge;
        }
        return HttpParseStatus::NeedMoreData;
      }
      buffer.erase(0, trailer_end + 4);
      complete = true;
      return HttpParseStatus::Ok;
    }

    if (chunk_size > max_body_size ||
        body_out.size() > max_body_size - chunk_size) {
      error_message = "Request content is too large (>" +
                      std::to_string(max_body_size) + ")";
      return HttpParseStatus::PayloadTooLarge;
    }

    const std::size_t data_start = line_end + 2;
    const std::size_t total_needed = data_start + chunk_size + 2;
    if (buffer.size() < total_needed) {
      return HttpParseStatus::NeedMoreData;
    }

    if (buffer[data_start + chunk_size] != '\r' ||
        buffer[data_start + chunk_size + 1] != '\n') {
      error_message = "Missing CRLF after chunk payload";
      return HttpParseStatus::BadRequest;
    }

    const auto* payload_ptr =
        reinterpret_cast<const std::uint8_t*>(buffer.data() + data_start);
    body_out.insert(body_out.end(), payload_ptr, payload_ptr + chunk_size);
    buffer.erase(0, total_needed);
  }
}

// ============================================================================
// SynapseSiteConfig и SynapseSite
// ============================================================================

SynapseSiteConfig SynapseSiteConfig::from_listener_config(
    const pcp::config::ListenerConfig& listener,
    std::string server_name_in,
    std::string server_version_string_in,
    std::size_t max_request_body_size_in,
    std::string logger_name_in,
    std::shared_ptr<pcp::crypto::ServerContextFactory> tls_factory) {
  SynapseSiteConfig cfg;
  cfg.logger_name = std::move(logger_name_in);
  cfg.site_tag = pcp::config::listener_get_site_tag(listener);
  cfg.server_name = std::move(server_name_in);
  cfg.server_version_string = server_version_string_in.empty()
                                  ? ("Synapse/" + pcp::get_version_string())
                                  : std::move(server_version_string_in);
  cfg.max_request_body_size = max_request_body_size_in;
  cfg.tls = pcp::config::listener_is_tls(listener);
  cfg.tls_context_factory = std::move(tls_factory);

  if (const auto& http_opts = pcp::config::listener_http_options(listener);
      http_opts.has_value()) {
    cfg.x_forwarded = http_opts->x_forwarded;
    cfg.request_id_header = http_opts->request_id_header;
    for (const auto& res : http_opts->resources) {
      if (res.compress) {
        cfg.compress_responses = true;
        break;
      }
    }
  }

  if (std::holds_alternative<pcp::config::TCPListenerConfig>(listener)) {
    const auto& tcp = std::get<pcp::config::TCPListenerConfig>(listener);
    cfg.port = static_cast<std::uint16_t>(tcp.port);
    cfg.bind_addresses = tcp.bind_addresses.empty()
                             ? std::vector<std::string>{"0.0.0.0"}
                             : tcp.bind_addresses;
  } else {
    const auto& unix_cfg = std::get<pcp::config::UnixListenerConfig>(listener);
    cfg.unix_socket_path = unix_cfg.path;
    cfg.unix_socket_mode = unix_cfg.mode;
    cfg.bind_addresses.clear();
    cfg.port = 0;
  }

  return cfg;
}

SynapseSite::SynapseSite(SynapseSiteConfig config,
                         std::shared_ptr<HttpResource> resource)
    : config_(std::move(config)),
      resource_(std::move(resource)),
      access_logger_(pcp::logging::get_logger(config_.logger_name)),
      tls_factory_(config_.tls_context_factory) {
  if (config_.server_version_string.empty()) {
    config_.server_version_string = "Synapse/" + pcp::get_version_string();
  }
  ensure_http_metrics_registered();
}

SynapseSite::SynapseSite(
    const pcp::config::ListenerConfig& listener_config,
    std::shared_ptr<HttpResource> resource,
    std::string server_name,
    std::string server_version_string,
    std::size_t max_request_body_size,
    std::string logger_name,
    std::shared_ptr<pcp::crypto::ServerContextFactory> tls_factory)
    : SynapseSite(SynapseSiteConfig::from_listener_config(
                      listener_config,
                      std::move(server_name),
                      std::move(server_version_string),
                      max_request_body_size,
                      std::move(logger_name),
                      std::move(tls_factory)),
                  std::move(resource)) {}

SynapseSite::~SynapseSite() {
  try {
    stop();
  } catch (...) {
  }
}

void SynapseSite::set_resource(std::shared_ptr<HttpResource> resource) {
  std::lock_guard<std::mutex> lock(resource_mutex_);
  resource_ = std::move(resource);
}

std::shared_ptr<HttpResource> SynapseSite::resource() const {
  std::lock_guard<std::mutex> lock(resource_mutex_);
  return resource_;
}

std::uint16_t SynapseSite::bound_port() const {
  for (const auto& sock : listen_sockets_) {
    if (!sock.is_unix && sock.port != 0) {
      return sock.port;
    }
  }
  return config_.port;
}

std::vector<std::uint16_t> SynapseSite::bound_ports() const {
  std::vector<std::uint16_t> ports;
  ports.reserve(listen_sockets_.size());
  for (const auto& sock : listen_sockets_) {
    if (!sock.is_unix) {
      ports.push_back(sock.port);
    }
  }
  return ports;
}

std::size_t SynapseSite::active_connection_count() const {
  std::lock_guard<std::mutex> lock(connections_mutex_);
  return active_connections_.size();
}

void SynapseSite::setup_tls_if_needed() {
  if (!config_.tls) {
    return;
  }
  if (tls_factory_) {
    return;
  }
  if (config_.tls_certificate_path.has_value() &&
      config_.tls_private_key_path.has_value()) {
    tls_factory_ = std::make_shared<pcp::crypto::ServerContextFactory>(
        pcp::crypto::ServerContextFactory::from_files(
            *config_.tls_certificate_path, *config_.tls_private_key_path));
    return;
  }
  throw std::runtime_error(
      "SynapseSite TLS enabled, but neither ServerContextFactory nor "
      "certificate/key paths were configured");
}

void SynapseSite::setup_listening_sockets() {
  if (config_.unix_socket_path.has_value() &&
      !config_.unix_socket_path->empty()) {
    const std::string& path = *config_.unix_socket_path;
    sockaddr_un addr{};
    if (path.size() >= sizeof(addr.sun_path)) {
      throw std::runtime_error("UNIX socket path too long: " + path);
    }

    const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
      throw std::runtime_error("Failed to create AF_UNIX socket: " +
                               std::string(std::strerror(errno)));
    }
    if (!set_nonblocking_cloexec(fd)) {
      const int err = errno;
      ::close(fd);
      throw std::runtime_error("Failed to configure AF_UNIX socket: " +
                               std::string(std::strerror(err)));
    }

    // Удаляем старый файл сокета, если остался после аварийного завершения.
    ::unlink(path.c_str());

    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) < 0) {
      const int err = errno;
      ::close(fd);
      throw std::runtime_error("Failed to bind AF_UNIX socket " + path + ": " +
                               std::string(std::strerror(err)));
    }
    ::chmod(path.c_str(), static_cast<mode_t>(config_.unix_socket_mode));
    if (::listen(fd, config_.listen_backlog) < 0) {
      const int err = errno;
      ::close(fd);
      ::unlink(path.c_str());
      throw std::runtime_error("Failed to listen on AF_UNIX socket " + path +
                               ": " + std::string(std::strerror(err)));
    }

    listen_sockets_.push_back(ListenSocket{fd, path, 0, true});
    return;
  }

  const std::vector<std::string> addresses =
      config_.bind_addresses.empty() ? std::vector<std::string>{"0.0.0.0"}
                                     : config_.bind_addresses;

  const bool has_v4_wildcard =
      std::find(addresses.begin(), addresses.end(), "0.0.0.0") != addresses.end();

  for (const auto& bind_addr : addresses) {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE | AI_NUMERICHOST;

    const std::string port_str = std::to_string(config_.port);
    addrinfo* res = nullptr;
    int gai_rc = ::getaddrinfo(bind_addr.empty() ? nullptr : bind_addr.c_str(),
                               port_str.c_str(), &hints, &res);
    if (gai_rc != 0) {
      // Повторяем без AI_NUMERICHOST, если указано имя хоста (например, "localhost").
      hints.ai_flags = AI_PASSIVE;
      gai_rc = ::getaddrinfo(bind_addr.empty() ? nullptr : bind_addr.c_str(),
                             port_str.c_str(), &hints, &res);
    }
    if (gai_rc != 0 || res == nullptr) {
      throw std::runtime_error("getaddrinfo failed for " + bind_addr + ":" +
                               port_str + ": " + ::gai_strerror(gai_rc));
    }

    struct AddrInfoGuard {
      addrinfo* ptr;
      ~AddrInfoGuard() {
        if (ptr) ::freeaddrinfo(ptr);
      }
    } guard{res};

    int bound_fd = -1;
    std::uint16_t actual_port = config_.port;
    int last_err = 0;

    for (addrinfo* rp = res; rp != nullptr; rp = rp->ai_next) {
      const int fd = ::socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
      if (fd < 0) {
        last_err = errno;
        continue;
      }

      int opt = 1;
      ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

      if (rp->ai_family == AF_INET6 && (has_v4_wildcard || bind_addr == "::")) {
        int v6only = 1;
        ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
      }

      if (!set_nonblocking_cloexec(fd)) {
        last_err = errno;
        ::close(fd);
        continue;
      }

      if (::bind(fd, rp->ai_addr, rp->ai_addrlen) < 0) {
        last_err = errno;
        ::close(fd);
        continue;
      }

      if (::listen(fd, config_.listen_backlog) < 0) {
        last_err = errno;
        ::close(fd);
        continue;
      }

      sockaddr_storage bound_ss{};
      socklen_t bound_len = sizeof(bound_ss);
      if (::getsockname(fd, reinterpret_cast<sockaddr*>(&bound_ss), &bound_len) ==
          0) {
        actual_port = sockaddr_to_ip_port(bound_ss).second;
      }

      bound_fd = fd;
      break;
    }

    if (bound_fd < 0) {
      close_listening_sockets();
      throw std::runtime_error("Failed to bind/listen on " + bind_addr + ":" +
                               port_str + ": " +
                               std::string(std::strerror(last_err)));
    }

    listen_sockets_.push_back(
        ListenSocket{bound_fd, bind_addr, actual_port, false});
  }
}

void SynapseSite::start() {
  if (running_.load(std::memory_order_acquire)) {
    return;
  }

  ensure_sigpipe_ignored();
  stopping_.store(false, std::memory_order_release);

  try {
    setup_tls_if_needed();

    if (::pipe(wakeup_pipe_) != 0) {
      throw std::runtime_error("Failed to create wakeup pipe: " +
                               std::string(std::strerror(errno)));
    }
    if (!set_nonblocking_cloexec(wakeup_pipe_[0]) ||
        !set_nonblocking_cloexec(wakeup_pipe_[1])) {
      throw std::runtime_error("Failed to configure wakeup pipe");
    }

    setup_listening_sockets();

    const std::size_t num_workers =
        config_.worker_threads > 0
            ? config_.worker_threads
            : std::max<std::size_t>(4, std::thread::hardware_concurrency());

    running_.store(true, std::memory_order_release);

    worker_threads_.reserve(num_workers);
    for (std::size_t i = 0; i < num_workers; ++i) {
      worker_threads_.emplace_back(&SynapseSite::worker_loop, this);
    }

    accept_thread_ = std::thread(&SynapseSite::accept_loop, this);
  } catch (...) {
    stopping_.store(true, std::memory_order_release);
    signal_wakeup();
    queue_cv_.notify_all();
    if (accept_thread_.joinable()) {
      accept_thread_.join();
    }
    for (auto& t : worker_threads_) {
      if (t.joinable()) {
        t.join();
      }
    }
    worker_threads_.clear();
    close_listening_sockets();
    close_wakeup_pipe();
    running_.store(false, std::memory_order_release);
    throw;
  }
}

void SynapseSite::stop() {
  const bool was_running = running_.exchange(false, std::memory_order_acq_rel);
  stopping_.store(true, std::memory_order_release);

  if (!was_running && !accept_thread_.joinable() && worker_threads_.empty() &&
      listen_sockets_.empty() && wakeup_pipe_[0] < 0) {
    return;
  }

  signal_wakeup();

  if (accept_thread_.joinable()) {
    accept_thread_.join();
  }

  close_listening_sockets();
  shutdown_all_connections();

  {
    std::lock_guard<std::mutex> lock(queue_mutex_);
    while (!pending_queue_.empty()) {
      const int fd = pending_queue_.front().fd;
      pending_queue_.pop_front();
      if (fd >= 0) {
        unregister_connection(fd);
        ::close(fd);
      }
    }
  }
  queue_cv_.notify_all();

  for (auto& t : worker_threads_) {
    if (t.joinable()) {
      t.join();
    }
  }
  worker_threads_.clear();

  close_wakeup_pipe();

  if (config_.unix_socket_path.has_value() &&
      !config_.unix_socket_path->empty()) {
    ::unlink(config_.unix_socket_path->c_str());
  }
}

void SynapseSite::signal_wakeup() noexcept {
  if (wakeup_pipe_[1] >= 0) {
    const char byte = 1;
    const ssize_t ignored = ::write(wakeup_pipe_[1], &byte, 1);
    (void)ignored;
  }
}

void SynapseSite::close_wakeup_pipe() {
  if (wakeup_pipe_[0] >= 0) {
    ::close(wakeup_pipe_[0]);
    wakeup_pipe_[0] = -1;
  }
  if (wakeup_pipe_[1] >= 0) {
    ::close(wakeup_pipe_[1]);
    wakeup_pipe_[1] = -1;
  }
}

void SynapseSite::close_listening_sockets() {
  for (auto& sock : listen_sockets_) {
    if (sock.fd >= 0) {
      ::close(sock.fd);
      sock.fd = -1;
    }
  }
  listen_sockets_.clear();
}

void SynapseSite::register_connection(int fd) {
  std::lock_guard<std::mutex> lock(connections_mutex_);
  active_connections_.insert(fd);
}

void SynapseSite::unregister_connection(int fd) {
  std::lock_guard<std::mutex> lock(connections_mutex_);
  active_connections_.erase(fd);
}

void SynapseSite::shutdown_all_connections() {
  std::vector<int> fds;
  {
    std::lock_guard<std::mutex> lock(connections_mutex_);
    fds.assign(active_connections_.begin(), active_connections_.end());
  }
  for (const int fd : fds) {
    ::shutdown(fd, SHUT_RDWR);
  }
}

void SynapseSite::accept_loop() {
  std::vector<pollfd> pfds;
  pfds.reserve(listen_sockets_.size() + 1);

  while (!stopping_.load(std::memory_order_acquire)) {
    pfds.clear();
    pfds.push_back(pollfd{wakeup_pipe_[0], POLLIN, 0});
    for (const auto& sock : listen_sockets_) {
      pfds.push_back(pollfd{sock.fd, POLLIN, 0});
    }

    const int rc = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), 1000);
    if (rc < 0) {
      if (errno == EINTR) {
        continue;
      }
      break;
    }
    if (rc == 0) {
      continue;
    }
    if ((pfds[0].revents & POLLIN) != 0) {
      break;
    }

    for (std::size_t i = 0; i < listen_sockets_.size(); ++i) {
      if ((pfds[i + 1].revents & POLLIN) == 0) {
        continue;
      }

      const auto& lsock = listen_sockets_[i];
      while (!stopping_.load(std::memory_order_acquire)) {
        sockaddr_storage peer_ss{};
        socklen_t peer_len = sizeof(peer_ss);
        const int client_fd = ::accept(
            lsock.fd, reinterpret_cast<sockaddr*>(&peer_ss), &peer_len);
        if (client_fd < 0) {
          if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
            break;
          }
          break;
        }

        if (!set_nonblocking_cloexec(client_fd)) {
          ::close(client_fd);
          continue;
        }

        if (!lsock.is_unix) {
          int nodelay = 1;
          ::setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY, &nodelay,
                       sizeof(nodelay));
        }
#ifdef SO_NOSIGPIPE
        int nosig = 1;
        ::setsockopt(client_fd, SOL_SOCKET, SO_NOSIGPIPE, &nosig,
                     sizeof(nosig));
#endif

        {
          std::lock_guard<std::mutex> lock(connections_mutex_);
          if (active_connections_.size() >= config_.max_concurrent_connections) {
            ::close(client_fd);
            continue;
          }
          active_connections_.insert(client_fd);
        }

        PendingConnection pending;
        pending.fd = client_fd;
        pending.is_unix = lsock.is_unix;
        pending.server_host = lsock.bind_address;
        pending.server_port = lsock.port;
        if (!lsock.is_unix) {
          auto [ip, port] = sockaddr_to_ip_port(peer_ss);
          pending.client_ip = std::move(ip);
          pending.client_port = port;

          sockaddr_storage local_ss{};
          socklen_t local_len = sizeof(local_ss);
          if (::getsockname(client_fd, reinterpret_cast<sockaddr*>(&local_ss),
                            &local_len) == 0) {
            auto [lip, lport] = sockaddr_to_ip_port(local_ss);
            pending.server_host = std::move(lip);
            pending.server_port = lport;
          }
        } else {
          pending.client_ip = lsock.bind_address;
        }

        {
          std::lock_guard<std::mutex> lock(queue_mutex_);
          pending_queue_.push_back(std::move(pending));
        }
        queue_cv_.notify_one();
      }
    }
  }
}

void SynapseSite::worker_loop() {
  while (true) {
    PendingConnection conn;
    {
      std::unique_lock<std::mutex> lock(queue_mutex_);
      queue_cv_.wait(lock, [this]() {
        return stopping_.load(std::memory_order_acquire) ||
               !pending_queue_.empty();
      });
      if (stopping_.load(std::memory_order_acquire) && pending_queue_.empty()) {
        return;
      }
      if (pending_queue_.empty()) {
        continue;
      }
      conn = std::move(pending_queue_.front());
      pending_queue_.pop_front();
    }

    handle_connection(std::move(conn));
  }
}

void SynapseSite::handle_connection(PendingConnection conn) {
  const int client_fd = conn.fd;
  // Объявляем transport раньше cleanup, чтобы при раскрутке стека (LIFO)
  // дескриптор сначала удалялся из active_connections_, и лишь затем закрывался.
  ConnectionTransport transport(client_fd, wakeup_pipe_[0], stopping_);

  struct CleanupGuard {
    SynapseSite* site;
    int fd;
    ~CleanupGuard() { site->unregister_connection(fd); }
  } cleanup{this, client_fd};

  // Выполняем TLS-рукопожатие, если слушатель работает по HTTPS.
  if (config_.tls) {
    if (!tls_factory_) {
      return;
    }
    try {
      auto ssl = tls_factory_->create_server_ssl();
      if (!transport.accept_tls(std::move(ssl), config_.read_timeout_ms)) {
        pcp::logging::get_logger("synapse.http.site")
            ->debugf("TLS handshake failed from %s: %s", conn.client_ip.c_str(),
                     last_openssl_error().c_str());
        return;
      }
    } catch (const std::exception& e) {
      pcp::logging::get_logger("synapse.http.site")
          ->warningf("TLS setup error for %s: %s", conn.client_ip.c_str(),
                     e.what());
      return;
    }
  }

  std::string read_buffer;
  read_buffer.reserve(4096);
  std::array<char, 16384> io_buf{};

  for (std::size_t req_count = 0;
       req_count < config_.max_keep_alive_requests &&
       !stopping_.load(std::memory_order_acquire);
       ++req_count) {
    const int header_timeout =
        (req_count == 0) ? config_.read_timeout_ms : config_.keep_alive_timeout_ms;

    // 1. Читаем заголовок HTTP-запроса до "\r\n\r\n".
    std::size_t header_end = std::string::npos;
    std::size_t delimiter_len = 4;
    while (true) {
      header_end = read_buffer.find("\r\n\r\n");
      if (header_end != std::string::npos) {
        delimiter_len = 4;
        break;
      }
      if (read_buffer.size() > config_.max_header_size) {
        send_immediate_error(transport,
                             pcp::api::HttpStatus::REQUEST_HEADER_FIELDS_TOO_LARGE,
                             "Request header fields too large",
                             pcp::api::Codes::TOO_LARGE,
                             config_.server_version_string,
                             config_.read_timeout_ms);
        return;
      }

      const ssize_t n =
          transport.read_some(io_buf.data(), io_buf.size(), header_timeout);
      if (n <= 0) {
        // Клиент закрыл соединение между keep-alive запросами или таймаут.
        return;
      }
      read_buffer.append(io_buf.data(), static_cast<std::size_t>(n));
    }

    if (header_end > config_.max_header_size) {
      send_immediate_error(transport,
                           pcp::api::HttpStatus::REQUEST_HEADER_FIELDS_TOO_LARGE,
                           "Request header fields too large",
                           pcp::api::Codes::TOO_LARGE,
                           config_.server_version_string,
                           config_.read_timeout_ms);
      return;
    }

    // 2. Формируем SynapseRequest и разбираем стартовую строку и заголовки.
    SynapseRequest request(config_.server_name, config_.max_request_body_size,
                           config_.request_id_header);
    request.site_tag = config_.site_tag;
    request.client_ip = conn.client_ip;
    request.client_port = conn.client_port;
    request.server_host = conn.server_host;
    request.server_port = conn.server_port;
    request.is_unix_socket = conn.is_unix;
    request.tls = config_.tls;
    request.x_forwarded = config_.x_forwarded;
    request.access_logger = access_logger_;

    const std::string_view raw_head(read_buffer.data(), header_end);
    const ParsedRequestHead parsed =
        parse_http_request_head(raw_head, request, config_.max_header_count);
    read_buffer.erase(0, header_end + delimiter_len);

    if (parsed.status != HttpParseStatus::Ok) {
      int err_code = pcp::api::HttpStatus::BAD_REQUEST;
      std::string_view matrix_code = pcp::api::Codes::UNKNOWN;
      switch (parsed.status) {
        case HttpParseStatus::PayloadTooLarge:
          err_code = pcp::api::HttpStatus::REQUEST_ENTITY_TOO_LARGE;
          matrix_code = pcp::api::Codes::TOO_LARGE;
          break;
        case HttpParseStatus::HeaderFieldsTooLarge:
          err_code = pcp::api::HttpStatus::REQUEST_HEADER_FIELDS_TOO_LARGE;
          matrix_code = pcp::api::Codes::TOO_LARGE;
          break;
        case HttpParseStatus::UnsupportedMediaType:
          err_code = pcp::api::HttpStatus::UNSUPPORTED_MEDIA_TYPE;
          matrix_code = pcp::api::Codes::UNKNOWN;
          break;
        case HttpParseStatus::HttpVersionNotSupported:
          err_code = pcp::api::HttpStatus::HTTP_VERSION_NOT_SUPPORTED;
          matrix_code = pcp::api::Codes::UNKNOWN;
          break;
        case HttpParseStatus::NotImplemented:
          err_code = pcp::api::HttpStatus::NOT_IMPLEMENTED;
          matrix_code = pcp::api::Codes::UNKNOWN;
          break;
        default:
          err_code = pcp::api::HttpStatus::BAD_REQUEST;
          matrix_code = pcp::api::Codes::UNKNOWN;
          break;
      }
      send_immediate_error(transport, err_code, parsed.error_message,
                           matrix_code, config_.server_version_string,
                           config_.read_timeout_ms);
      return;
    }

    // При наличии Expect: 100-continue отправляем промежуточный ответ 100 Continue.
    if (parsed.expect_continue) {
      constexpr std::string_view kContinue = "HTTP/1.1 100 Continue\r\n\r\n";
      if (!transport.write_all(
              reinterpret_cast<const std::uint8_t*>(kContinue.data()),
              kContinue.size(), config_.read_timeout_ms)) {
        return;
      }
    }

    // 3. Читаем тело запроса (Transfer-Encoding: chunked или Content-Length).
    if (parsed.is_chunked) {
      bool chunk_complete = false;
      std::string chunk_err;
      while (!chunk_complete) {
        const HttpParseStatus st = decode_chunked_body_incremental(
            read_buffer, request.body, config_.max_request_body_size,
            chunk_complete, chunk_err);
        if (st == HttpParseStatus::Ok) {
          break;
        }
        if (st == HttpParseStatus::NeedMoreData) {
          const ssize_t n = transport.read_some(io_buf.data(), io_buf.size(),
                                                config_.read_timeout_ms);
          if (n <= 0) {
            return;
          }
          read_buffer.append(io_buf.data(), static_cast<std::size_t>(n));
          continue;
        }
        const int err_code =
            (st == HttpParseStatus::PayloadTooLarge)
                ? pcp::api::HttpStatus::REQUEST_ENTITY_TOO_LARGE
                : (st == HttpParseStatus::HeaderFieldsTooLarge
                       ? pcp::api::HttpStatus::REQUEST_HEADER_FIELDS_TOO_LARGE
                       : pcp::api::HttpStatus::BAD_REQUEST);
        const std::string_view errcode =
            (st == HttpParseStatus::PayloadTooLarge ||
             st == HttpParseStatus::HeaderFieldsTooLarge)
                ? pcp::api::Codes::TOO_LARGE
                : pcp::api::Codes::UNKNOWN;
        send_immediate_error(transport, err_code, chunk_err, errcode,
                             config_.server_version_string,
                             config_.read_timeout_ms);
        return;
      }
    } else if (parsed.content_length.has_value()) {
      const std::size_t expected = *parsed.content_length;
      request.body.reserve(expected);
      while (request.body.size() < expected) {
        if (!read_buffer.empty()) {
          const std::size_t take =
              std::min(expected - request.body.size(), read_buffer.size());
          const auto* ptr =
              reinterpret_cast<const std::uint8_t*>(read_buffer.data());
          request.body.insert(request.body.end(), ptr, ptr + take);
          read_buffer.erase(0, take);
          continue;
        }
        const ssize_t n = transport.read_some(io_buf.data(), io_buf.size(),
                                              config_.read_timeout_ms);
        if (n <= 0) {
          return;
        }
        read_buffer.append(io_buf.data(), static_cast<std::size_t>(n));
      }
    }

    // 4. Применяем X-Forwarded-For / X-Forwarded-Proto, если включено проксирование.
    if (request.x_forwarded) {
      request.process_forwarded_headers();
    }

    // 5. Передаём запрос в конвейер обработки SynapseSite.
    const SynapseResponse resp = dispatch_request(request);

    if (resp.abort_connection) {
      return;
    }

    const bool keep_alive =
        parsed.keep_alive &&
        !stopping_.load(std::memory_order_acquire) &&
        (req_count + 1 < config_.max_keep_alive_requests) &&
        !header_contains_token(resp.headers, "Connection", "close");

    const bool is_head = (request.method == "HEAD");
    const std::vector<std::uint8_t> wire_bytes =
        resp.serialize(request.http_version, is_head, keep_alive);

    if (!transport.write_all(wire_bytes.data(), wire_bytes.size(),
                             config_.read_timeout_ms)) {
      request.on_connection_lost("write failed");
      return;
    }

    if (!keep_alive) {
      return;
    }
  }
}

SynapseResponse SynapseSite::dispatch_request(SynapseRequest& request) {
  if (request.our_server_name.empty()) {
    request.our_server_name = config_.server_name;
  }
  if (request.site_tag.empty()) {
    request.site_tag = config_.site_tag;
  }
  if (!request.access_logger) {
    request.access_logger = access_logger_;
  }
  if (request.request_id.empty()) {
    request.request_id = request.get_request_id();
  }

  // Создаём LoggingContext с полным ContextRequest (synapse/http/site.py:431).
  pcp::logging::ContextRequest ctx_req;
  ctx_req.request_id = request.request_id;
  ctx_req.ip_address = request.get_client_ip_if_available();
  ctx_req.site_tag = request.site_tag;
  ctx_req.method = request.method;
  ctx_req.url = request.get_redacted_uri();
  ctx_req.protocol = sanitize_ascii(request.http_version);
  ctx_req.user_agent = get_request_user_agent(request);

  request.logcontext = pcp::logging::LoggingContext::create(
      request.request_id, request.our_server_name, nullptr, std::move(ctx_req));

  // Переопределяем заголовок Server версией сервера.
  request.set_response_header("Server", config_.server_version_string);

  pcp::logging::PreserveLoggingContext log_guard(request.logcontext);

  // Валидируем Content-Length на случай прямого вызова dispatch_request без TCP-парсера.
  try {
    request.validate_content_length();
  } catch (const ContentLengthError& e) {
    request.started_processing("SynapseSite", access_logger_);
    request.response = SynapseResponse::error(e);
    request.response.set_header("Server", config_.server_version_string);
    request.finish();
    return request.response;
  }

  std::shared_ptr<HttpResource> root = resource();
  std::shared_ptr<HttpResource> target =
      root ? root->resolve_child_for_request(request) : nullptr;

  const std::string initial_servlet_name =
      target ? target->resource_name() : "UnrecognizedRequest";
  request.started_processing(initial_servlet_name, access_logger_);

  SynapseResponse final_response;
  if (target) {
    try {
      final_response = target->render(request);
      // Синхронизируем request.response, если кастомный ресурс вернул отдельный объект.
      request.response = final_response;
    } catch (const pcp::api::SynapseError& e) {
      request.response = SynapseResponse::error(e);
      final_response = request.response;
    } catch (const RequestCancelledError&) {
      request.response = SynapseResponse::error(
          pcp::api::HttpStatus::REQUEST_CANCELLED, "Request cancelled",
          pcp::api::Codes::UNKNOWN);
      final_response = request.response;
    } catch (const std::exception& e) {
      pcp::logging::get_logger("synapse.http.site")
          ->errorf("Unhandled exception rendering %s: %s",
                   request.repr().c_str(), e.what());
      request.response = SynapseResponse::error(
          pcp::api::HttpStatus::INTERNAL_SERVER_ERROR, "Internal server error",
          pcp::api::Codes::UNKNOWN);
      final_response = request.response;
    }
  } else {
    const pcp::api::UnrecognizedRequestError err(
        "Unrecognized request", pcp::api::HttpStatus::NOT_FOUND);
    request.response = SynapseResponse::error(err);
    final_response = request.response;
  }

  // Сохраняем заголовок Server, если ресурс его не задал.
  if (!request.response.has_header("Server")) {
    request.response.set_header("Server", config_.server_version_string);
  }

  // Сжимаем тело ответа gzip/deflate, если включено сжатие и клиент его принимает.
  if (config_.compress_responses) {
    if (const auto ae = request.get_header("Accept-Encoding")) {
      request.response.compress_if_accepted(*ae);
    }
  }

  // Инкрементируем счётчик входящих запросов ПОСЛЕ диспетчеризации,
  // чтобы servlet_name в request_metrics уже был обновлён сервлетом (site.py:466).
  requests_counter()
      .labels(pcp::metrics::LabelMap{
          {"method", request.method},
          {"servlet", request.request_metrics.name},
          {std::string(pcp::metrics::SERVER_NAME_LABEL),
           request.our_server_name},
      })
      .inc();

  request.sent_length = request.response.body.size();
  if (!request.finished) {
    request.finish();
  } else {
    request.finished_processing(access_logger_);
  }

  return request.response;
}

}  // namespace pcp::http
