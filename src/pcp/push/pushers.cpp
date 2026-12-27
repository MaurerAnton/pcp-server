#include "pcp/push/pushers.hpp"

#include "pcp/api/urls.hpp"
#include "pcp/crypto/context_factory.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/duration.hpp"
#include "pcp/util/stringutils.hpp"
#include "pcp/util/threepids.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <random>
#include <sstream>

namespace pcp::push {

namespace {

std::shared_ptr<pcp::logging::Logger> pusher_logger() {
  return pcp::logging::get_logger("synapse.push.pusher");
}

std::shared_ptr<pcp::logging::Logger> pool_logger() {
  return pcp::logging::get_logger("synapse.push.pusherpool");
}

std::shared_ptr<pcp::logging::Logger> http_pusher_logger() {
  return pcp::logging::get_logger("synapse.push.httppusher");
}

std::shared_ptr<pcp::logging::Logger> email_pusher_logger() {
  return pcp::logging::get_logger("synapse.push.emailpusher");
}

std::shared_ptr<pcp::logging::Logger> mailer_logger() {
  return pcp::logging::get_logger("synapse.push.mailer");
}

std::shared_ptr<pcp::logging::Logger> send_email_logger() {
  return pcp::logging::get_logger("synapse.handlers.send_email");
}

#ifdef MSG_NOSIGNAL
constexpr int kSocketSendFlags = MSG_NOSIGNAL;
#else
constexpr int kSocketSendFlags = 0;
#endif

// Стандартный Base64 с выравниванием '=' (RFC 4648 — требуется для SMTP AUTH и MIME).
std::string base64_encode_padded(std::string_view input) {
  std::string out = pcp::util::b64encode_unpadded(input);
  while (out.size() % 4 != 0) {
    out.push_back('=');
  }
  return out;
}

// Разбивает Base64-строку по строкам длиной 76 символов с CRLF (RFC 2045).
std::string wrap_base64_mime(std::string_view b64) {
  std::string out;
  out.reserve(b64.size() + (b64.size() / 76 + 1) * 2);
  for (std::size_t i = 0; i < b64.size(); i += 76) {
    out.append(b64.substr(i, std::min<std::size_t>(76, b64.size() - i)));
    out.append("\r\n");
  }
  return out;
}

// Кодирует заголовок по RFC 2047 (UTF-8 Base64), если он содержит не-ASCII или CR/LF.
std::string encode_rfc2047_header_value(std::string_view value) {
  bool needs_encoding = false;
  for (const char ch : value) {
    const auto b = static_cast<unsigned char>(ch);
    if (b < 0x20u || b > 0x7Eu) {
      needs_encoding = true;
      break;
    }
  }
  if (!needs_encoding) {
    return std::string(value);
  }
  return "=?utf-8?b?" + base64_encode_padded(value) + "?=";
}

// Форматирует текущую UTC-дату в формате RFC 2822 (аналог email.utils.formatdate()).
std::string format_rfc2822_date() {
  static constexpr std::array<const char*, 7> kDays = {
      "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
  static constexpr std::array<const char*, 12> kMonths = {
      "Jan", "Feb", "Mar", "Apr", "May", "Jun",
      "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};

  const std::time_t now = std::time(nullptr);
  std::tm utc_tm{};
  gmtime_r(&now, &utc_tm);

  char buf[64];
  std::snprintf(
      buf,
      sizeof(buf),
      "%s, %02d %s %04d %02d:%02d:%02d -0000",
      kDays[static_cast<std::size_t>(utc_tm.tm_wday % 7)],
      utc_tm.tm_mday,
      kMonths[static_cast<std::size_t>(utc_tm.tm_mon % 12)],
      utc_tm.tm_year + 1900,
      utc_tm.tm_hour,
      utc_tm.tm_min,
      utc_tm.tm_sec);
  return std::string(buf);
}

// Генерирует уникальный RFC 2822 Message-ID через OpenSSL CSPRNG.
std::string make_rfc2822_msgid(std::string_view domain) {
  std::array<unsigned char, 12> rnd{};
  if (RAND_bytes(rnd.data(), static_cast<int>(rnd.size())) != 1) {
    throw std::runtime_error("OpenSSL RAND_bytes failed generating Message-ID");
  }
  static constexpr char kHex[] = "0123456789abcdef";
  std::string hex;
  hex.reserve(rnd.size() * 2);
  for (const unsigned char b : rnd) {
    hex.push_back(kHex[(b >> 4U) & 0x0Fu]);
    hex.push_back(kHex[b & 0x0Fu]);
  }
  const std::string_view host = domain.empty() ? std::string_view("localhost") : domain;
  return "<" + std::to_string(std::time(nullptr)) + "." + hex + "@" +
         std::string(host) + ">";
}

// Генерирует криптостойкую границу MIME-раздела.
std::string generate_mime_boundary() {
  std::array<unsigned char, 16> rnd{};
  if (RAND_bytes(rnd.data(), static_cast<int>(rnd.size())) != 1) {
    throw std::runtime_error("OpenSSL RAND_bytes failed generating MIME boundary");
  }
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out = "===============pcp_";
  for (const unsigned char b : rnd) {
    out.push_back(kHex[(b >> 4U) & 0x0Fu]);
    out.push_back(kHex[b & 0x0Fu]);
  }
  out.append("==");
  return out;
}

// Санитизация заголовков от CRLF-инъекций.
std::string strip_crlf(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (const char ch : s) {
    if (ch != '\r' && ch != '\n') {
      out.push_back(ch);
    }
  }
  return out;
}

std::string ascii_lower(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (const char ch : s) {
    out.push_back(
        static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
  }
  return out;
}

std::string trim_ascii(std::string_view s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) {
    s.remove_prefix(1);
  }
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) {
    s.remove_suffix(1);
  }
  return std::string(s);
}

// Разбор URL вида http(s)://host[:port][/path[?query]][#frag].
struct ParsedHttpUrl {
  std::string scheme;
  std::string host;
  std::uint16_t port = 0;
  std::string path;
  std::string target;  // path + optional ?query
};

std::optional<ParsedHttpUrl> parse_http_url(std::string_view url) {
  const std::size_t scheme_end = url.find("://");
  if (scheme_end == std::string_view::npos) {
    return std::nullopt;
  }
  ParsedHttpUrl out;
  out.scheme = ascii_lower(url.substr(0, scheme_end));
  if (out.scheme != "http" && out.scheme != "https") {
    return std::nullopt;
  }

  std::string_view rest = url.substr(scheme_end + 3);
  const std::size_t frag_pos = rest.find('#');
  if (frag_pos != std::string_view::npos) {
    rest = rest.substr(0, frag_pos);
  }

  const std::size_t slash_pos = rest.find('/');
  const std::size_t query_pos = rest.find('?');
  const std::size_t auth_end = std::min(slash_pos, query_pos);
  const std::string_view authority =
      (auth_end == std::string_view::npos) ? rest : rest.substr(0, auth_end);
  if (authority.empty()) {
    return std::nullopt;
  }

  // Отбрасываем userinfo@, если присутствует.
  const std::size_t at_pos = authority.rfind('@');
  const std::string_view hostport =
      (at_pos == std::string_view::npos) ? authority : authority.substr(at_pos + 1);

  std::string_view host_part;
  std::string_view port_part;
  if (!hostport.empty() && hostport.front() == '[') {
    const std::size_t rb = hostport.find(']');
    if (rb == std::string_view::npos) {
      return std::nullopt;
    }
    host_part = hostport.substr(1, rb - 1);
    if (rb + 1 < hostport.size()) {
      if (hostport[rb + 1] != ':') {
        return std::nullopt;
      }
      port_part = hostport.substr(rb + 2);
    }
  } else {
    const std::size_t colon = hostport.rfind(':');
    if (colon != std::string_view::npos) {
      host_part = hostport.substr(0, colon);
      port_part = hostport.substr(colon + 1);
    } else {
      host_part = hostport;
    }
  }

  if (host_part.empty()) {
    return std::nullopt;
  }
  out.host = std::string(host_part);

  if (port_part.empty()) {
    out.port = (out.scheme == "https") ? 443 : 80;
  } else {
    unsigned int p = 0;
    const auto res =
        std::from_chars(port_part.data(), port_part.data() + port_part.size(), p);
    if (res.ec != std::errc{} || res.ptr != port_part.data() + port_part.size() ||
        p == 0 || p > 65535) {
      return std::nullopt;
    }
    out.port = static_cast<std::uint16_t>(p);
  }

  if (auth_end == std::string_view::npos) {
    out.path = "";
    out.target = "/";
  } else if (slash_pos != std::string_view::npos && slash_pos == auth_end) {
    const std::string_view path_and_query = rest.substr(slash_pos);
    const std::size_t q = path_and_query.find('?');
    out.path = std::string(
        q == std::string_view::npos ? path_and_query : path_and_query.substr(0, q));
    out.target = std::string(path_and_query);
  } else {
    out.path = "";
    out.target = "/" + std::string(rest.substr(query_pos));
  }

  return out;
}

// Извлекает только путь URL по аналогии с urllib.parse.urlparse(url).path.
std::string extract_url_path(std::string_view url) {
  if (const auto parsed = parse_http_url(url)) {
    return parsed->path;
  }
  // Поддержка прочих схем (на случай не-HTTP URL, проверяемых HttpPusher).
  std::string_view rest = url;
  if (const std::size_t frag = rest.find('#'); frag != std::string_view::npos) {
    rest = rest.substr(0, frag);
  }
  if (const std::size_t q = rest.find('?'); q != std::string_view::npos) {
    rest = rest.substr(0, q);
  }
  if (const std::size_t scheme_end = rest.find("://");
      scheme_end != std::string_view::npos) {
    rest = rest.substr(scheme_end + 3);
    const std::size_t slash = rest.find('/');
    if (slash == std::string_view::npos) {
      return "";
    }
    return std::string(rest.substr(slash));
  }
  return std::string(rest);
}

// RAII-обёртка над POSIX-сокетом и опциональным OpenSSL SSL*.
class TransportConnection {
 public:
  TransportConnection() = default;
  ~TransportConnection() { close_conn(); }

  TransportConnection(const TransportConnection&) = delete;
  TransportConnection& operator=(const TransportConnection&) = delete;

  void connect_tcp(
      const std::vector<pcp::util::ResolvedAddress>& addresses,
      int timeout_sec) {
    if (addresses.empty()) {
      throw std::runtime_error("No resolved addresses to connect to");
    }
    timeout_ms_ = std::max(1, timeout_sec) * 1000;
    std::string last_err = "Connection failed";

    for (const auto& addr : addresses) {
      struct sockaddr_storage ss{};
      socklen_t ss_len = 0;
      int family = AF_INET;
      if (addr.address.is_ipv4()) {
        family = AF_INET;
        auto* sin = reinterpret_cast<struct sockaddr_in*>(&ss);
        sin->sin_family = AF_INET;
        sin->sin_port = htons(addr.port);
        const auto bytes = addr.address.raw_bytes();
        std::memcpy(&sin->sin_addr, bytes.data(), 4);
        ss_len = sizeof(struct sockaddr_in);
      } else {
        family = AF_INET6;
        auto* sin6 = reinterpret_cast<struct sockaddr_in6*>(&ss);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(addr.port);
        sin6->sin6_flowinfo = addr.flowinfo;
        sin6->sin6_scope_id = addr.scope_id;
        const auto bytes = addr.address.raw_bytes();
        std::memcpy(&sin6->sin6_addr, bytes.data(), 16);
        ss_len = sizeof(struct sockaddr_in6);
      }

      const int sock = ::socket(family, SOCK_STREAM, 0);
      if (sock < 0) {
        last_err = std::strerror(errno);
        continue;
      }

#ifdef SO_NOSIGPIPE
      const int one = 1;
      (void)::setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif

      // Неблокирующее подключение с таймаутом через poll().
      const int flags = ::fcntl(sock, F_GETFL, 0);
      if (flags >= 0) {
        (void)::fcntl(sock, F_SETFL, flags | O_NONBLOCK);
      }

      const int rc =
          ::connect(sock, reinterpret_cast<const struct sockaddr*>(&ss), ss_len);
      if (rc == 0) {
        if (flags >= 0) {
          (void)::fcntl(sock, F_SETFL, flags);
        }
        apply_timeouts(sock);
        fd_ = sock;
        return;
      }

      if (errno == EINPROGRESS) {
        struct pollfd pfd{};
        pfd.fd = sock;
        pfd.events = POLLOUT;
        const int prc = ::poll(&pfd, 1, timeout_ms_);
        if (prc > 0) {
          int so_err = 0;
          socklen_t len = sizeof(so_err);
          if (::getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_err, &len) == 0 &&
              so_err == 0) {
            if (flags >= 0) {
              (void)::fcntl(sock, F_SETFL, flags);
            }
            apply_timeouts(sock);
            fd_ = sock;
            return;
          }
          last_err = std::strerror(so_err != 0 ? so_err : ECONNREFUSED);
        } else if (prc == 0) {
          last_err = "Connection timed out";
        } else {
          last_err = std::strerror(errno);
        }
      } else {
        last_err = std::strerror(errno);
      }
      ::close(sock);
    }

    throw std::runtime_error("TCP connect failed: " + last_err);
  }

  void upgrade_tls(
      std::string_view tls_hostname,
      bool use_insecure_ssl_for_testing) {
    pcp::crypto::RegularPolicyForHTTPS policy(use_insecure_ssl_for_testing);
    const auto creator = policy.get_options(tls_hostname);
    auto ssl = creator.create_client_ssl();
    if (!ssl) {
      throw std::runtime_error("Failed to create OpenSSL client SSL object");
    }
    if (SSL_set_fd(ssl.get(), fd_) != 1) {
      throw std::runtime_error("SSL_set_fd failed");
    }
    const int rc = SSL_connect(ssl.get());
    if (rc != 1) {
      const unsigned long err_code = ERR_get_error();
      char err_buf[256] = {0};
      if (err_code != 0) {
        ERR_error_string_n(err_code, err_buf, sizeof(err_buf));
      } else {
        std::snprintf(err_buf, sizeof(err_buf), "SSL_connect error %d",
                      SSL_get_error(ssl.get(), rc));
      }
      throw std::runtime_error(std::string("TLS handshake failed: ") + err_buf);
    }
    std::string verify_err;
    if (!creator.verifier().verify_peer(ssl.get(), &verify_err)) {
      throw std::runtime_error("TLS certificate verification failed: " + verify_err);
    }
    ssl_ = std::move(ssl);
  }

  void write_all(std::string_view data) {
    std::size_t sent = 0;
    while (sent < data.size()) {
      const char* ptr = data.data() + sent;
      const std::size_t rem = data.size() - sent;
      ssize_t n = 0;
      if (ssl_) {
        const int chunk = static_cast<int>(std::min<std::size_t>(rem, 16384));
        n = SSL_write(ssl_.get(), ptr, chunk);
      } else {
        n = ::send(fd_, ptr, rem, kSocketSendFlags);
      }
      if (n <= 0) {
        if (!ssl_ && errno == EINTR) {
          continue;
        }
        throw std::runtime_error("Socket/TLS write failed");
      }
      sent += static_cast<std::size_t>(n);
    }
  }

  ssize_t read_some(char* buf, std::size_t cap) {
    while (true) {
      ssize_t n = 0;
      if (ssl_) {
        const int chunk = static_cast<int>(std::min<std::size_t>(cap, 16384));
        n = SSL_read(ssl_.get(), buf, chunk);
      } else {
        n = ::recv(fd_, buf, cap, 0);
      }
      if (n < 0 && !ssl_ && errno == EINTR) {
        continue;
      }
      return n;
    }
  }

  std::string read_line() {
    while (true) {
      const std::size_t nl = read_buf_.find('\n');
      if (nl != std::string::npos) {
        std::string line = read_buf_.substr(0, nl + 1);
        read_buf_.erase(0, nl + 1);
        return line;
      }
      char tmp[4096];
      const ssize_t n = read_some(tmp, sizeof(tmp));
      if (n <= 0) {
        if (!read_buf_.empty()) {
          std::string line = std::move(read_buf_);
          read_buf_.clear();
          return line;
        }
        throw std::runtime_error("Unexpected EOF while reading line from peer");
      }
      read_buf_.append(tmp, static_cast<std::size_t>(n));
      if (read_buf_.size() > 1024 * 1024) {
        throw std::runtime_error("Line too long from peer");
      }
    }
  }

  std::string read_exact(std::size_t count) {
    while (read_buf_.size() < count) {
      char tmp[4096];
      const ssize_t n = read_some(tmp, sizeof(tmp));
      if (n <= 0) {
        throw std::runtime_error("Unexpected EOF while reading response body");
      }
      read_buf_.append(tmp, static_cast<std::size_t>(n));
    }
    std::string out = read_buf_.substr(0, count);
    read_buf_.erase(0, count);
    return out;
  }

  std::string read_until_eof(std::size_t max_bytes = 16 * 1024 * 1024) {
    std::string out = std::move(read_buf_);
    read_buf_.clear();
    char tmp[4096];
    while (out.size() < max_bytes) {
      const ssize_t n = read_some(tmp, sizeof(tmp));
      if (n <= 0) {
        break;
      }
      out.append(tmp, static_cast<std::size_t>(n));
    }
    return out;
  }

  void close_conn() noexcept {
    if (ssl_) {
      SSL_shutdown(ssl_.get());
      ssl_.reset();
    }
    if (fd_ >= 0) {
      ::close(fd_);
      fd_ = -1;
    }
    read_buf_.clear();
  }

 private:
  void apply_timeouts(int sock) const noexcept {
    struct timeval tv{};
    tv.tv_sec = timeout_ms_ / 1000;
    tv.tv_usec = (timeout_ms_ % 1000) * 1000;
    (void)::setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)::setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  }

  int fd_ = -1;
  int timeout_ms_ = 30000;
  pcp::crypto::SslUniquePtr ssl_;
  std::string read_buf_;
};

// Читает многострочный SMTP-ответ (код + все строки).
struct SmtpReply {
  int code = 0;
  std::vector<std::string> lines;
  std::string full_text;
};

SmtpReply read_smtp_reply(TransportConnection& conn) {
  SmtpReply reply;
  while (true) {
    std::string line = conn.read_line();
    while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) {
      line.pop_back();
    }
    if (line.size() < 3 || !std::isdigit(static_cast<unsigned char>(line[0])) ||
        !std::isdigit(static_cast<unsigned char>(line[1])) ||
        !std::isdigit(static_cast<unsigned char>(line[2]))) {
      throw std::runtime_error("Malformed SMTP reply: " + line);
    }
    const int code = (line[0] - '0') * 100 + (line[1] - '0') * 10 + (line[2] - '0');
    reply.code = code;
    const std::string text = (line.size() > 4) ? line.substr(4) : std::string();
    reply.lines.push_back(text);
    if (!reply.full_text.empty()) {
      reply.full_text.push_back('\n');
    }
    reply.full_text.append(line);

    if (line.size() == 3 || line[3] == ' ') {
      break;
    }
    if (line[3] != '-') {
      throw std::runtime_error("Malformed SMTP multiline separator: " + line);
    }
  }
  return reply;
}

SmtpReply smtp_command(TransportConnection& conn, std::string_view cmd) {
  std::string wire(cmd);
  wire.append("\r\n");
  conn.write_all(wire);
  return read_smtp_reply(conn);
}

// Проверяет безопасность URL-протокола для атрибутов href/src (аналог bleach ALLOWED_PROTOCOLS).
bool is_safe_html_url(std::string_view url) {
  const std::string trimmed = trim_ascii(url);
  if (trimmed.empty()) {
    return true;
  }
  const std::size_t colon = trimmed.find(':');
  if (colon == std::string::npos) {
    return true;
  }
  // Если до ':' встречается '/', '?' или '#', это относительный URL.
  for (std::size_t i = 0; i < colon; ++i) {
    const char ch = trimmed[i];
    if (ch == '/' || ch == '?' || ch == '#') {
      return true;
    }
  }
  const std::string proto = ascii_lower(std::string_view(trimmed).substr(0, colon));
  return proto == "http" || proto == "https" || proto == "mailto";
}

// HTML-экранирование значения атрибута.
std::string escape_html_attr(std::string_view val) {
  return pcp::util::html_escape(val);
}

// Преобразует голые http(s):// URL в тексте в HTML-ссылки <a href="...">...</a>.
std::string linkify_plain_text_segment(std::string_view text) {
  std::string out;
  out.reserve(text.size() + 32);
  std::size_t pos = 0;
  const std::size_t n = text.size();

  while (pos < n) {
    const std::size_t p_http = text.find("http://", pos);
    const std::size_t p_https = text.find("https://", pos);
    const std::size_t found = std::min(p_http, p_https);
    if (found == std::string_view::npos) {
      out.append(text.substr(pos));
      break;
    }

    // Проверяем, что перед URL нет алфавитно-цифрового символа (граница).
    if (found > 0) {
      const unsigned char prev = static_cast<unsigned char>(text[found - 1]);
      if (std::isalnum(prev)) {
        out.append(text.substr(pos, found - pos + 1));
        pos = found + 1;
        continue;
      }
    }

    out.append(text.substr(pos, found - pos));

    std::size_t end = found;
    while (end < n) {
      const unsigned char ch = static_cast<unsigned char>(text[end]);
      if (std::isspace(ch) || ch == '<' || ch == '>' || ch == '"' || ch == '\'') {
        break;
      }
      // Не включаем экранированные HTML-сущности, обозначающие скобки/кавычки (&lt; &gt; &quot;).
      if (ch == '&') {
        const std::string_view tail = text.substr(end);
        if (tail.starts_with("&lt;") || tail.starts_with("&gt;") ||
            tail.starts_with("&quot;")) {
          break;
        }
      }
      ++end;
    }

    // Отсекаем завершающую пунктуацию (.,;:!? и несбалансированные скобки).
    auto count_char = [&](char c) {
      std::size_t cnt = 0;
      for (std::size_t k = found; k < end; ++k) {
        if (text[k] == c) ++cnt;
      }
      return cnt;
    };
    while (end > found) {
      const char last = text[end - 1];
      if (last == '.' || last == ',' || last == ';' || last == ':' ||
          last == '!' || last == '?') {
        --end;
      } else if (last == ')' && count_char(')') > count_char('(')) {
        --end;
      } else if (last == ']' && count_char(']') > count_char('[')) {
        --end;
      } else {
        break;
      }
    }

    const std::size_t scheme_len = text.substr(found).starts_with("https://") ? 8 : 7;
    if (end <= found + scheme_len) {
      out.append(text.substr(found, end - found));
      pos = end;
      continue;
    }

    const std::string_view url_slice = text.substr(found, end - found);
    out.append("<a href=\"");
    out.append(url_slice);
    out.append("\" rel=\"nofollow\">");
    out.append(url_slice);
    out.append("</a>");
    pos = end;
  }

  return out;
}

// Линкифицирует HTML-строку, пропуская содержимое внутри тегов и блоков <a>/<code>/<pre>.
std::string linkify_html(std::string_view html) {
  std::string out;
  out.reserve(html.size() + 32);

  std::size_t i = 0;
  const std::size_t n = html.size();
  int suppress_depth = 0;

  while (i < n) {
    const std::size_t lt = html.find('<', i);
    if (lt == std::string_view::npos) {
      const std::string_view seg = html.substr(i);
      if (suppress_depth == 0) {
        out.append(linkify_plain_text_segment(seg));
      } else {
        out.append(seg);
      }
      break;
    }

    if (lt > i) {
      const std::string_view seg = html.substr(i, lt - i);
      if (suppress_depth == 0) {
        out.append(linkify_plain_text_segment(seg));
      } else {
        out.append(seg);
      }
    }

    const std::size_t gt = html.find('>', lt + 1);
    if (gt == std::string_view::npos) {
      out.append(html.substr(lt));
      break;
    }

    const std::string_view tag_token = html.substr(lt, gt - lt + 1);
    out.append(tag_token);

    // Определяем имя тега для отслеживания вложенности <a>, <code>, <pre>.
    std::string_view inner = html.substr(lt + 1, gt - lt - 1);
    while (!inner.empty() && std::isspace(static_cast<unsigned char>(inner.front()))) {
      inner.remove_prefix(1);
    }
    bool is_closing = false;
    if (!inner.empty() && inner.front() == '/') {
      is_closing = true;
      inner.remove_prefix(1);
    }
    std::size_t name_end = 0;
    while (name_end < inner.size() &&
           (std::isalnum(static_cast<unsigned char>(inner[name_end])) ||
            inner[name_end] == '-')) {
      ++name_end;
    }
    const std::string tag_name = ascii_lower(inner.substr(0, name_end));
    const bool self_closing = !inner.empty() && inner.back() == '/';
    if (tag_name == "a" || tag_name == "code" || tag_name == "pre") {
      if (is_closing) {
        if (suppress_depth > 0) --suppress_depth;
      } else if (!self_closing) {
        ++suppress_depth;
      }
    }

    i = gt + 1;
  }

  return out;
}

// Потоковый санитайзер HTML (аналог bleach.clean(..., tags=ALLOWED_TAGS, attributes=ALLOWED_ATTRS, strip=True)).
std::string sanitize_html(std::string_view raw_html) {
  static const std::unordered_set<std::string> kVoidTags = {"br", "hr", "img"};
  const auto& allowed_tags = mailer_allowed_tags();
  const auto& allowed_attrs = mailer_allowed_attrs();

  std::string out;
  out.reserve(raw_html.size());

  std::vector<std::string> open_stack;
  std::size_t i = 0;
  const std::size_t n = raw_html.size();

  while (i < n) {
    const std::size_t lt = raw_html.find('<', i);
    if (lt == std::string_view::npos) {
      out.append(pcp::util::html_escape(raw_html.substr(i)));
      break;
    }
    if (lt > i) {
      out.append(pcp::util::html_escape(raw_html.substr(i, lt - i)));
    }

    // HTML-комментарий <!-- ... -->.
    if (raw_html.substr(lt).starts_with("<!--")) {
      const std::size_t end_comment = raw_html.find("-->", lt + 4);
      if (end_comment == std::string_view::npos) {
        break;
      }
      i = end_comment + 3;
      continue;
    }

    // Поиск закрывающей '>' с учётом кавычек в атрибутах.
    std::size_t gt = lt + 1;
    char quote = 0;
    while (gt < n) {
      const char ch = raw_html[gt];
      if (quote != 0) {
        if (ch == quote) quote = 0;
      } else if (ch == '"' || ch == '\'') {
        quote = ch;
      } else if (ch == '>') {
        break;
      }
      ++gt;
    }
    if (gt >= n) {
      out.append(pcp::util::html_escape(raw_html.substr(lt)));
      break;
    }

    std::string_view inner = raw_html.substr(lt + 1, gt - lt - 1);
    while (!inner.empty() && std::isspace(static_cast<unsigned char>(inner.front()))) {
      inner.remove_prefix(1);
    }

    // Пропускаем декларации <!DOCTYPE ...> и инструкции обработки <?...?>.
    if (inner.empty() || inner.front() == '!' || inner.front() == '?') {
      i = gt + 1;
      continue;
    }

    bool is_closing = false;
    if (inner.front() == '/') {
      is_closing = true;
      inner.remove_prefix(1);
      while (!inner.empty() &&
             std::isspace(static_cast<unsigned char>(inner.front()))) {
        inner.remove_prefix(1);
      }
    }

    std::size_t name_end = 0;
    while (name_end < inner.size() &&
           (std::isalnum(static_cast<unsigned char>(inner[name_end])) ||
            inner[name_end] == '-')) {
      ++name_end;
    }
    const std::string tag_name = ascii_lower(inner.substr(0, name_end));

    if (tag_name.empty() || !allowed_tags.contains(tag_name)) {
      // Запрещённый тег отбрасывается (strip=True), текстовое содержимое сохраняется.
      i = gt + 1;
      continue;
    }

    if (is_closing) {
      if (kVoidTags.contains(tag_name)) {
        i = gt + 1;
        continue;
      }
      auto it = std::find(open_stack.rbegin(), open_stack.rend(), tag_name);
      if (it != open_stack.rend()) {
        // Закрываем открытые теги вплоть до совпадающего.
        while (!open_stack.empty()) {
          const std::string top = open_stack.back();
          open_stack.pop_back();
          out.append("</").append(top).push_back('>');
          if (top == tag_name) {
            break;
          }
        }
      }
      i = gt + 1;
      continue;
    }

    // Разбираем атрибуты открывающего тега.
    std::string_view attr_part = inner.substr(name_end);
    bool self_closing = false;
    while (!attr_part.empty() &&
           std::isspace(static_cast<unsigned char>(attr_part.back()))) {
      attr_part.remove_suffix(1);
    }
    if (!attr_part.empty() && attr_part.back() == '/') {
      self_closing = true;
      attr_part.remove_suffix(1);
    }

    std::vector<std::pair<std::string, std::string>> kept_attrs;
    const auto allowed_attr_it = allowed_attrs.find(tag_name);
    if (allowed_attr_it != allowed_attrs.end()) {
      const auto& tag_allowed_attrs = allowed_attr_it->second;
      std::size_t ap = 0;
      const std::size_t alen = attr_part.size();
      while (ap < alen) {
        while (ap < alen && std::isspace(static_cast<unsigned char>(attr_part[ap]))) {
          ++ap;
        }
        if (ap >= alen) break;

        const std::size_t a_start = ap;
        while (ap < alen && !std::isspace(static_cast<unsigned char>(attr_part[ap])) &&
               attr_part[ap] != '=' && attr_part[ap] != '/') {
          ++ap;
        }
        const std::string attr_name =
            ascii_lower(attr_part.substr(a_start, ap - a_start));

        while (ap < alen && std::isspace(static_cast<unsigned char>(attr_part[ap]))) {
          ++ap;
        }
        std::string attr_val;
        if (ap < alen && attr_part[ap] == '=') {
          ++ap;
          while (ap < alen &&
                 std::isspace(static_cast<unsigned char>(attr_part[ap]))) {
            ++ap;
          }
          if (ap < alen && (attr_part[ap] == '"' || attr_part[ap] == '\'')) {
            const char q = attr_part[ap++];
            const std::size_t v_start = ap;
            while (ap < alen && attr_part[ap] != q) {
              ++ap;
            }
            attr_val = std::string(attr_part.substr(v_start, ap - v_start));
            if (ap < alen && attr_part[ap] == q) {
              ++ap;
            }
          } else {
            const std::size_t v_start = ap;
            while (ap < alen &&
                   !std::isspace(static_cast<unsigned char>(attr_part[ap]))) {
              ++ap;
            }
            attr_val = std::string(attr_part.substr(v_start, ap - v_start));
          }
        }

        if (!attr_name.empty() && tag_allowed_attrs.contains(attr_name)) {
          if ((attr_name == "href" || attr_name == "src") &&
              !is_safe_html_url(attr_val)) {
            continue;
          }
          kept_attrs.emplace_back(attr_name, std::move(attr_val));
        }
      }
    }

    out.push_back('<');
    out.append(tag_name);
    for (const auto& [k, v] : kept_attrs) {
      out.push_back(' ');
      out.append(k);
      out.append("=\"");
      out.append(escape_html_attr(v));
      out.push_back('"');
    }
    if (kVoidTags.contains(tag_name)) {
      out.push_back('>');
    } else if (self_closing) {
      out.append("/>");
    } else {
      out.push_back('>');
      open_stack.push_back(tag_name);
    }

    i = gt + 1;
  }

  // Закрываем оставшиеся незакрытые разрешённые теги.
  while (!open_stack.empty()) {
    out.append("</").append(open_stack.back()).push_back('>');
    open_stack.pop_back();
  }

  return out;
}

// Запускает задачу через переданный runner либо через run_as_background_process.
void run_bg_task(
    const BackgroundTaskRunner& runner,
    const std::string& desc,
    const std::string& server_name,
    std::function<void()> task) {
  if (runner) {
    runner(desc, std::move(task));
  } else {
    pcp::metrics::run_as_background_process(desc, server_name, std::move(task));
  }
}

bool json_is_truthy(const pcp::Json& val) noexcept {
  if (val.is_null()) return false;
  if (val.is_boolean()) return val.get<bool>();
  if (val.is_number_integer()) return val.get<std::int64_t>() != 0;
  if (val.is_number_unsigned()) return val.get<std::uint64_t>() != 0;
  if (val.is_number_float()) return val.get<double>() != 0.0;
  if (val.is_string()) return !val.get_ref<const std::string&>().empty();
  if (val.is_array() || val.is_object()) return !val.empty();
  return false;
}

}  // namespace

// ============================================================================
// PusherConfig
// ============================================================================

pcp::Json PusherConfig::as_dict() const {
  pcp::Json obj = pcp::Json::object();
  obj["app_display_name"] = app_display_name;
  obj["app_id"] = app_id;
  obj["data"] = data.has_value() ? *data : pcp::Json(nullptr);
  obj["device_display_name"] = device_display_name;
  obj["kind"] = kind;
  obj["lang"] = lang.has_value() ? pcp::Json(*lang) : pcp::Json(nullptr);
  obj["profile_tag"] = profile_tag;
  obj["pushkey"] = pushkey;
  obj["enabled"] = enabled;
  obj["device_id"] =
      device_id.has_value() ? pcp::Json(*device_id) : pcp::Json(nullptr);
  return obj;
}

void to_json(pcp::Json& j, const PusherConfig& cfg) { j = cfg.as_dict(); }

// ============================================================================
// BlocklistedHttpPushClient
// ============================================================================

BlocklistedHttpPushClient::BlocklistedHttpPushClient(
    pcp::util::IpSet ip_blocklist,
    pcp::util::IpSet ip_allowlist,
    int timeout_sec,
    bool use_insecure_ssl_for_testing,
    std::string user_agent)
    : ip_blocklist_(std::move(ip_blocklist)),
      ip_allowlist_(std::move(ip_allowlist)),
      timeout_sec_(timeout_sec),
      use_insecure_ssl_for_testing_(use_insecure_ssl_for_testing),
      user_agent_(std::move(user_agent)) {}

pcp::Json BlocklistedHttpPushClient::post_json_get_json(
    const std::string& url, const pcp::Json& body) {
  const auto parsed = parse_http_url(url);
  if (!parsed.has_value()) {
    throw std::runtime_error("Invalid HTTP push gateway URL: " + url);
  }

  // Разрешаем адреса и фильтруем через ip_range_blocklist / ip_range_allowlist.
  const auto resolved = resolver_.resolve_sync(parsed->host, parsed->port);
  std::vector<pcp::util::ResolvedAddress> allowed;
  allowed.reserve(resolved.size());
  for (const auto& addr : resolved) {
    if (pcp::util::is_ip_allowed(addr.address, ip_blocklist_, ip_allowlist_)) {
      allowed.push_back(addr);
    }
  }
  if (allowed.empty()) {
    throw std::runtime_error(
        "Push gateway host resolved to no allowed IP addresses: " + parsed->host);
  }

  TransportConnection conn;
  conn.connect_tcp(allowed, timeout_sec_);
  if (parsed->scheme == "https") {
    conn.upgrade_tls(parsed->host, use_insecure_ssl_for_testing_);
  }

  const std::string payload = pcp::util::encode_json(body);
  const bool default_port =
      (parsed->scheme == "https" && parsed->port == 443) ||
      (parsed->scheme == "http" && parsed->port == 80);
  std::string host_header =
      parsed->host.find(':') != std::string::npos
          ? ("[" + parsed->host + "]")
          : parsed->host;
  if (!default_port) {
    host_header += ":" + std::to_string(parsed->port);
  }

  std::ostringstream req;
  req << "POST " << parsed->target << " HTTP/1.1\r\n"
      << "Host: " << host_header << "\r\n"
      << "User-Agent: " << user_agent_ << "\r\n"
      << "Content-Type: application/json\r\n"
      << "Accept: application/json\r\n"
      << "Content-Length: " << payload.size() << "\r\n"
      << "Connection: close\r\n\r\n"
      << payload;

  conn.write_all(req.str());

  // Читаем строку статуса HTTP/1.x <code> <reason>.
  std::string status_line = conn.read_line();
  while (!status_line.empty() &&
         (status_line.back() == '\r' || status_line.back() == '\n')) {
    status_line.pop_back();
  }
  const std::size_t sp1 = status_line.find(' ');
  if (sp1 == std::string::npos) {
    throw std::runtime_error("Malformed HTTP response status line: " + status_line);
  }
  const std::size_t sp2 = status_line.find(' ', sp1 + 1);
  const std::string code_str =
      (sp2 == std::string::npos)
          ? status_line.substr(sp1 + 1)
          : status_line.substr(sp1 + 1, sp2 - sp1 - 1);
  const std::string reason =
      (sp2 == std::string::npos) ? "" : status_line.substr(sp2 + 1);

  int status_code = 0;
  const auto res = std::from_chars(
      code_str.data(), code_str.data() + code_str.size(), status_code);
  if (res.ec != std::errc{} || res.ptr != code_str.data() + code_str.size()) {
    throw std::runtime_error("Invalid HTTP status code: " + code_str);
  }

  // Читаем заголовки ответа.
  std::optional<std::size_t> content_length;
  bool chunked = false;
  while (true) {
    std::string hline = conn.read_line();
    while (!hline.empty() && (hline.back() == '\r' || hline.back() == '\n')) {
      hline.pop_back();
    }
    if (hline.empty()) {
      break;
    }
    const std::size_t colon = hline.find(':');
    if (colon == std::string::npos) {
      continue;
    }
    const std::string key = ascii_lower(trim_ascii(std::string_view(hline).substr(0, colon)));
    const std::string val = trim_ascii(std::string_view(hline).substr(colon + 1));
    if (key == "content-length") {
      std::size_t len = 0;
      const auto cl_res = std::from_chars(val.data(), val.data() + val.size(), len);
      if (cl_res.ec == std::errc{} && cl_res.ptr == val.data() + val.size()) {
        content_length = len;
      }
    } else if (key == "transfer-encoding") {
      if (ascii_lower(val).find("chunked") != std::string::npos) {
        chunked = true;
      }
    }
  }

  // Читаем тело ответа.
  std::string response_body;
  if (chunked) {
    while (true) {
      std::string size_line = conn.read_line();
      while (!size_line.empty() &&
             (size_line.back() == '\r' || size_line.back() == '\n')) {
        size_line.pop_back();
      }
      const std::size_t semi = size_line.find(';');
      const std::string hex_str =
          trim_ascii(semi == std::string::npos ? std::string_view(size_line)
                                               : std::string_view(size_line).substr(0, semi));
      std::size_t chunk_size = 0;
      const auto ch_res = std::from_chars(
          hex_str.data(), hex_str.data() + hex_str.size(), chunk_size, 16);
      if (ch_res.ec != std::errc{}) {
        throw std::runtime_error("Malformed chunked HTTP response");
      }
      if (chunk_size == 0) {
        break;
      }
      response_body.append(conn.read_exact(chunk_size));
      (void)conn.read_line();  // Завершающий CRLF после чанка.
    }
  } else if (content_length.has_value()) {
    response_body = conn.read_exact(*content_length);
  } else {
    response_body = conn.read_until_eof();
  }

  if (status_code < 200 || status_code >= 300) {
    throw pcp::api::HttpResponseException(status_code, reason, response_body);
  }

  if (response_body.empty()) {
    return pcp::Json::object();
  }
  return pcp::util::decode_json(response_body);
}

// ============================================================================
// SmtpClient и SendEmailHandler (перевод synapse/handlers/send_email.py)
// ============================================================================

void SmtpClient::sendmail(
    const SmtpConfig& config,
    std::string_view from_addr,
    std::string_view to_addr,
    std::string_view msg_bytes) {
  if (!config.enable_tls && config.require_tls) {
    throw std::runtime_error("TLS is required but SMTP TLS is disabled");
  }

  pcp::util::GaiResolver resolver;
  const auto addrs =
      resolver.resolve_sync(config.host, static_cast<std::uint16_t>(config.port));
  if (addrs.empty()) {
    throw std::runtime_error("Failed to resolve SMTP host: " + config.host);
  }

  const std::string tls_host =
      config.tlsname.has_value() ? *config.tlsname : config.host;

  TransportConnection conn;
  conn.connect_tcp(addrs, config.timeout_sec);

  // Implicit TLS (порт 465 / force_tls).
  if (config.force_tls) {
    conn.upgrade_tls(tls_host, config.use_insecure_ssl_for_testing);
  }

  // Читаем приветствие сервера 220.
  const SmtpReply greeting = read_smtp_reply(conn);
  if (greeting.code != 220) {
    throw std::runtime_error("SMTP greeting failed: " + greeting.full_text);
  }

  const std::string ehlo_host =
      config.ehlo_domain.empty() ? "localhost" : strip_crlf(config.ehlo_domain);

  auto send_ehlo_or_helo = [&]() -> std::set<std::string> {
    std::set<std::string> extensions;
    SmtpReply ehlo = smtp_command(conn, "EHLO " + ehlo_host);
    if (ehlo.code == 250) {
      for (std::size_t idx = 1; idx < ehlo.lines.size(); ++idx) {
        const std::string upper_line = [&] {
          std::string s = ehlo.lines[idx];
          for (char& ch : s) {
            ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
          }
          return s;
        }();
        extensions.insert(upper_line);
      }
      return extensions;
    }
    // heloFallback = True (как в ESMTPSenderFactory в synapse/handlers/send_email.py).
    const SmtpReply helo = smtp_command(conn, "HELO " + ehlo_host);
    if (helo.code != 250) {
      throw std::runtime_error("SMTP HELO failed: " + helo.full_text);
    }
    return extensions;
  };

  auto has_extension = [](const std::set<std::string>& exts,
                          std::string_view prefix) -> bool {
    for (const auto& e : exts) {
      if (e == prefix || e.starts_with(std::string(prefix) + " ")) {
        return true;
      }
    }
    return false;
  };

  auto extensions = send_ehlo_or_helo();

  // STARTTLS, если не используется Implicit TLS и TLS включён.
  if (!config.force_tls && config.enable_tls) {
    if (has_extension(extensions, "STARTTLS")) {
      const SmtpReply stls = smtp_command(conn, "STARTTLS");
      if (stls.code != 220) {
        throw std::runtime_error("SMTP STARTTLS failed: " + stls.full_text);
      }
      conn.upgrade_tls(tls_host, config.use_insecure_ssl_for_testing);
      extensions = send_ehlo_or_helo();
    } else if (config.require_tls) {
      throw std::runtime_error(
          "SMTP server does not advertise STARTTLS and require_transport_security is enabled");
    }
  }

  // Аутентификация ESMTP (AUTH PLAIN / AUTH LOGIN).
  if (config.username.has_value() && config.password.has_value()) {
    std::string auth_line;
    for (const auto& e : extensions) {
      if (e.starts_with("AUTH ") || e.starts_with("AUTH=")) {
        auth_line = e;
        break;
      }
    }
    if (auth_line.empty()) {
      if (config.require_auth) {
        throw std::runtime_error("SMTP server does not advertise AUTH");
      }
    } else if (auth_line.find("PLAIN") != std::string::npos) {
      std::string creds;
      creds.push_back('\0');
      creds.append(*config.username);
      creds.push_back('\0');
      creds.append(*config.password);
      const SmtpReply auth_rep =
          smtp_command(conn, "AUTH PLAIN " + base64_encode_padded(creds));
      if (auth_rep.code != 235) {
        throw std::runtime_error("SMTP AUTH PLAIN failed: " + auth_rep.full_text);
      }
    } else if (auth_line.find("LOGIN") != std::string::npos) {
      const SmtpReply r1 = smtp_command(conn, "AUTH LOGIN");
      if (r1.code != 334) {
        throw std::runtime_error("SMTP AUTH LOGIN rejected: " + r1.full_text);
      }
      const SmtpReply r2 =
          smtp_command(conn, base64_encode_padded(*config.username));
      if (r2.code != 334) {
        throw std::runtime_error("SMTP AUTH LOGIN user rejected: " + r2.full_text);
      }
      const SmtpReply r3 =
          smtp_command(conn, base64_encode_padded(*config.password));
      if (r3.code != 235) {
        throw std::runtime_error("SMTP AUTH LOGIN password rejected: " + r3.full_text);
      }
    } else if (config.require_auth) {
      throw std::runtime_error("SMTP server offered no supported AUTH mechanism: " +
                               auth_line);
    }
  }

  const SmtpReply mail_from =
      smtp_command(conn, "MAIL FROM:<" + strip_crlf(from_addr) + ">");
  if (mail_from.code != 250) {
    throw std::runtime_error("SMTP MAIL FROM failed: " + mail_from.full_text);
  }

  const SmtpReply rcpt_to =
      smtp_command(conn, "RCPT TO:<" + strip_crlf(to_addr) + ">");
  if (rcpt_to.code != 250 && rcpt_to.code != 251) {
    throw std::runtime_error("SMTP RCPT TO failed: " + rcpt_to.full_text);
  }

  const SmtpReply data_start = smtp_command(conn, "DATA");
  if (data_start.code != 354) {
    throw std::runtime_error("SMTP DATA failed: " + data_start.full_text);
  }

  // RFC 5321 Section 4.5.2 dot-stuffing + нормализация окончаний строк в CRLF.
  std::string stuffed;
  stuffed.reserve(msg_bytes.size() + 64);
  bool at_line_start = true;
  for (std::size_t idx = 0; idx < msg_bytes.size(); ++idx) {
    const char ch = msg_bytes[idx];
    if (ch == '\r') {
      if (idx + 1 < msg_bytes.size() && msg_bytes[idx + 1] == '\n') {
        ++idx;
      }
      stuffed.append("\r\n");
      at_line_start = true;
    } else if (ch == '\n') {
      stuffed.append("\r\n");
      at_line_start = true;
    } else {
      if (at_line_start && ch == '.') {
        stuffed.push_back('.');
      }
      stuffed.push_back(ch);
      at_line_start = false;
    }
  }
  if (!at_line_start) {
    stuffed.append("\r\n");
  }
  stuffed.append(".\r\n");

  conn.write_all(stuffed);
  const SmtpReply data_done = read_smtp_reply(conn);
  if (data_done.code != 250) {
    throw std::runtime_error("SMTP message delivery failed: " + data_done.full_text);
  }

  try {
    (void)smtp_command(conn, "QUIT");
  } catch (...) {
  }
}

SendEmailHandler::SendEmailHandler(
    const pcp::config::EmailConfig& email_config,
    std::string server_name,
    SendMailFunc sendmail_fn)
    : from_template_(email_config.email_notif_from.value_or("")),
      server_name_(std::move(server_name)),
      sendmail_(std::move(sendmail_fn)) {
  smtp_config_.host = email_config.email_smtp_host;
  smtp_config_.port = email_config.email_smtp_port;
  smtp_config_.username = email_config.email_smtp_user;
  smtp_config_.password = email_config.email_smtp_pass;
  smtp_config_.require_auth = email_config.email_smtp_user.has_value();
  smtp_config_.require_tls = email_config.require_transport_security;
  smtp_config_.enable_tls = email_config.enable_smtp_tls;
  smtp_config_.force_tls = email_config.force_tls;
  smtp_config_.tlsname = email_config.email_tlsname;
  smtp_config_.ehlo_domain = server_name_.empty() ? "localhost" : server_name_;

  if (!sendmail_) {
    sendmail_ = &SmtpClient::sendmail;
  }
}

SendEmailHandler::SendEmailHandler(
    const pcp::config::HomeServerConfig& config,
    SendMailFunc sendmail_fn)
    : SendEmailHandler(
          config.email, config.server.server_name, std::move(sendmail_fn)) {}

std::string SendEmailHandler::build_mime_message(
    const std::string& from_header,
    const std::string& to_header,
    const std::string& subject,
    const std::string& html,
    const std::string& text,
    const std::map<std::string, std::string>& additional_headers) const {
  const std::string boundary = generate_mime_boundary();

  std::ostringstream msg;
  msg << "Content-Type: multipart/alternative; boundary=\"" << boundary << "\"\r\n"
      << "MIME-Version: 1.0\r\n"
      << "Subject: " << encode_rfc2047_header_value(strip_crlf(subject)) << "\r\n"
      << "From: " << strip_crlf(from_header) << "\r\n"
      << "To: " << strip_crlf(to_header) << "\r\n"
      << "Date: " << format_rfc2822_date() << "\r\n"
      << "Message-ID: " << make_rfc2822_msgid(server_name_) << "\r\n"
      // RFC 3834 и заголовок Exchange для подавления автоответов.
      << "Auto-Submitted: auto-generated\r\n"
      << "X-Auto-Response-Suppress: All\r\n";

  for (const auto& [hkey, hval] : additional_headers) {
    msg << strip_crlf(hkey) << ": " << strip_crlf(hval) << "\r\n";
  }

  msg << "\r\n"
      << "--" << boundary << "\r\n"
      << "Content-Type: text/plain; charset=\"utf-8\"\r\n"
      << "MIME-Version: 1.0\r\n"
      << "Content-Transfer-Encoding: base64\r\n\r\n"
      << wrap_base64_mime(base64_encode_padded(text))
      << "--" << boundary << "\r\n"
      << "Content-Type: text/html; charset=\"utf-8\"\r\n"
      << "MIME-Version: 1.0\r\n"
      << "Content-Transfer-Encoding: base64\r\n\r\n"
      << wrap_base64_mime(base64_encode_padded(html))
      << "--" << boundary << "--\r\n";

  return msg.str();
}

void SendEmailHandler::send_email(
    const std::string& email_address,
    const std::string& subject,
    const std::string& app_name,
    const std::string& html,
    const std::string& text,
    const std::map<std::string, std::string>& additional_headers) {
  std::string from_string = from_template_;
  try {
    from_string = format_percent_template(from_template_, {{"app", app_name}});
  } catch (const std::exception&) {
    from_string = from_template_;
  }

  const std::string raw_from = pcp::config::parse_email_addr(from_string).second;
  const std::string raw_to = pcp::config::parse_email_addr(email_address).second;

  if (raw_to.empty()) {
    throw std::runtime_error("Invalid 'to' address");
  }

  const std::string mime_bytes = build_mime_message(
      from_string, email_address, subject, html, text, additional_headers);

  send_email_logger()->infof("Sending email to %s", email_address.c_str());

  sendmail_(smtp_config_, raw_from, raw_to, mime_bytes);
}

// ============================================================================
// Хелперы Mailer (перевод synapse/push/mailer.py)
// ============================================================================

const std::unordered_set<std::string>& mailer_allowed_tags() {
  static const std::unordered_set<std::string> kTags = {
      "font", "del", "h3", "h4", "h5", "h6", "blockquote", "p", "a", "ul",
      "ol", "nl", "li", "b", "i", "u", "strong", "em", "strike", "code",
      "hr", "br", "div", "table", "thead", "caption", "tbody", "tr", "th",
      "td", "pre",
  };
  return kTags;
}

const std::unordered_map<std::string, std::unordered_set<std::string>>&
mailer_allowed_attrs() {
  static const std::unordered_map<std::string, std::unordered_set<std::string>>
      kAttrs = {
          {"font", {"color"}},
          {"a", {"href", "name", "target"}},
          {"img", {"src"}},
      };
  return kAttrs;
}

pcp::metrics::Counter& emails_sent_counter() {
  static pcp::metrics::Counter counter(
      "synapse_emails_sent_total",
      "Emails sent by type",
      {"type", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

std::string safe_markup(std::string_view raw_html) {
  return linkify_html(sanitize_html(raw_html));
}

std::string safe_text(std::string_view raw_text) {
  return linkify_plain_text_segment(pcp::util::html_escape(raw_text));
}

std::string format_percent_template(
    std::string_view fmt,
    const std::map<std::string, std::string>& vars) {
  std::string out;
  out.reserve(fmt.size() + 32);
  std::size_t i = 0;
  const std::size_t n = fmt.size();

  while (i < n) {
    if (fmt[i] != '%') {
      out.push_back(fmt[i++]);
      continue;
    }
    if (i + 1 < n && fmt[i + 1] == '%') {
      out.push_back('%');
      i += 2;
      continue;
    }
    if (i + 1 < n && fmt[i + 1] == '(') {
      const std::size_t close = fmt.find(')', i + 2);
      if (close != std::string_view::npos && close + 1 < n &&
          fmt[close + 1] == 's') {
        const std::string key(fmt.substr(i + 2, close - (i + 2)));
        const auto it = vars.find(key);
        if (it == vars.end()) {
          throw std::out_of_range("Missing format placeholder key: " + key);
        }
        out.append(it->second);
        i = close + 2;
        continue;
      }
    }
    out.push_back(fmt[i++]);
  }
  return out;
}

std::int64_t string_ordinal_total(std::string_view s) noexcept {
  // Суммируем кодовые точки Unicode UTF-8 (совпадает с sum(ord(c) for c in s) в Python).
  std::int64_t tot = 0;
  const std::size_t n = s.size();
  std::size_t i = 0;
  while (i < n) {
    const auto b0 = static_cast<std::uint8_t>(s[i]);
    if (b0 < 0x80u) {
      tot += b0;
      ++i;
    } else if ((b0 & 0xE0u) == 0xC0u && i + 1 < n) {
      const auto b1 = static_cast<std::uint8_t>(s[i + 1]);
      tot += (static_cast<std::int64_t>(b0 & 0x1Fu) << 6U) | (b1 & 0x3Fu);
      i += 2;
    } else if ((b0 & 0xF0u) == 0xE0u && i + 2 < n) {
      const auto b1 = static_cast<std::uint8_t>(s[i + 1]);
      const auto b2 = static_cast<std::uint8_t>(s[i + 2]);
      tot += (static_cast<std::int64_t>(b0 & 0x0Fu) << 12U) |
             (static_cast<std::int64_t>(b1 & 0x3Fu) << 6U) | (b2 & 0x3Fu);
      i += 3;
    } else if ((b0 & 0xF8u) == 0xF0u && i + 3 < n) {
      const auto b1 = static_cast<std::uint8_t>(s[i + 1]);
      const auto b2 = static_cast<std::uint8_t>(s[i + 2]);
      const auto b3 = static_cast<std::uint8_t>(s[i + 3]);
      tot += (static_cast<std::int64_t>(b0 & 0x07u) << 18U) |
             (static_cast<std::int64_t>(b1 & 0x3Fu) << 12U) |
             (static_cast<std::int64_t>(b2 & 0x3Fu) << 6U) | (b3 & 0x3Fu);
      i += 4;
    } else {
      tot += b0;
      ++i;
    }
  }
  return tot;
}

// ============================================================================
// Mailer
// ============================================================================

MailerConfig MailerConfig::from_homeserver_config(
    const pcp::config::HomeServerConfig& config) {
  return MailerConfig{
      .server_name = config.server.server_name,
      .public_baseurl = config.server.public_baseurl,
      .email_riot_base_url = config.email.email_riot_base_url,
      .email_subjects = config.email.email_subjects,
  };
}

Mailer::Mailer(
    MailerConfig config,
    std::string app_name,
    std::optional<pcp::config::LoadedTemplate> template_html,
    std::optional<pcp::config::LoadedTemplate> template_text,
    std::shared_ptr<PusherStore> store,
    std::shared_ptr<SendEmailHandler> send_email_handler,
    std::shared_ptr<pcp::util::MacaroonGenerator> macaroon_gen)
    : config_(std::move(config)),
      app_name_(std::move(app_name)),
      template_html_(std::move(template_html)),
      template_text_(std::move(template_text)),
      store_(std::move(store)),
      send_email_handler_(std::move(send_email_handler)),
      macaroon_gen_(std::move(macaroon_gen)) {
  mailer_logger()->infof("Created Mailer for app_name %s", app_name_.c_str());
}

Mailer::Mailer(
    const pcp::config::HomeServerConfig& config,
    std::string app_name,
    std::optional<pcp::config::LoadedTemplate> template_html,
    std::optional<pcp::config::LoadedTemplate> template_text,
    std::shared_ptr<PusherStore> store,
    std::shared_ptr<SendEmailHandler> send_email_handler,
    std::shared_ptr<pcp::util::MacaroonGenerator> macaroon_gen)
    : Mailer(
          MailerConfig::from_homeserver_config(config),
          std::move(app_name),
          std::move(template_html),
          std::move(template_text),
          std::move(store),
          std::move(send_email_handler),
          std::move(macaroon_gen)) {}

void Mailer::send_password_reset_mail(
    const std::string& email_address,
    const std::string& token,
    const std::string& client_secret,
    const std::string& sid) {
  const std::string query = pcp::api::url_encode_query({
      {"token", token},
      {"client_secret", client_secret},
      {"sid", sid},
  });
  const std::string link =
      config_.public_baseurl +
      "_synapse/client/password_reset/email/submit_token?" + query;

  TemplateVars template_vars;
  template_vars.link = link;

  emails_sent_counter()
      .labels(pcp::metrics::LabelMap{
          {"type", "password_reset"},
          {std::string(pcp::metrics::SERVER_NAME_LABEL), config_.server_name}})
      .inc();

  send_email(
      email_address,
      format_percent_template(
          config_.email_subjects.password_reset,
          {{"server_name", config_.server_name}, {"app", app_name_}}),
      template_vars);
}

void Mailer::send_registration_mail(
    const std::string& email_address,
    const std::string& token,
    const std::string& client_secret,
    const std::string& sid) {
  const std::string query = pcp::api::url_encode_query({
      {"token", token},
      {"client_secret", client_secret},
      {"sid", sid},
  });
  const std::string link =
      config_.public_baseurl +
      "_matrix/client/unstable/registration/email/submit_token?" + query;

  TemplateVars template_vars;
  template_vars.link = link;

  emails_sent_counter()
      .labels(pcp::metrics::LabelMap{
          {"type", "registration"},
          {std::string(pcp::metrics::SERVER_NAME_LABEL), config_.server_name}})
      .inc();

  send_email(
      email_address,
      format_percent_template(
          config_.email_subjects.email_validation,
          {{"server_name", config_.server_name}, {"app", app_name_}}),
      template_vars);
}

void Mailer::send_already_in_use_mail(const std::string& email_address) {
  emails_sent_counter()
      .labels(pcp::metrics::LabelMap{
          {"type", "already_in_use"},
          {std::string(pcp::metrics::SERVER_NAME_LABEL), config_.server_name}})
      .inc();

  send_email(
      email_address,
      format_percent_template(
          config_.email_subjects.email_already_in_use,
          {{"server_name", config_.server_name}, {"app", app_name_}}),
      TemplateVars{});
}

void Mailer::send_add_threepid_mail(
    const std::string& email_address,
    const std::string& token,
    const std::string& client_secret,
    const std::string& sid) {
  const std::string query = pcp::api::url_encode_query({
      {"token", token},
      {"client_secret", client_secret},
      {"sid", sid},
  });
  const std::string link =
      config_.public_baseurl +
      "_matrix/client/unstable/add_threepid/email/submit_token?" + query;

  TemplateVars template_vars;
  template_vars.link = link;

  emails_sent_counter()
      .labels(pcp::metrics::LabelMap{
          {"type", "add_threepid"},
          {std::string(pcp::metrics::SERVER_NAME_LABEL), config_.server_name}})
      .inc();

  send_email(
      email_address,
      format_percent_template(
          config_.email_subjects.email_validation,
          {{"server_name", config_.server_name}, {"app", app_name_}}),
      template_vars);
}

void Mailer::send_notification_mail(
    const std::string& app_id,
    const std::string& user_id,
    const std::string& email_address,
    const std::vector<EmailPushAction>& push_actions,
    EmailReason reason) {
  std::vector<std::string> raw_room_ids;
  std::vector<std::string> event_ids;
  raw_room_ids.reserve(push_actions.size());
  event_ids.reserve(push_actions.size());
  for (const auto& pa : push_actions) {
    raw_room_ids.push_back(pa.room_id);
    event_ids.push_back(pa.event_id);
  }
  std::vector<std::string> rooms_in_order = deduped_ordered_list(raw_room_ids);

  const auto notif_events = store_->get_events(event_ids);

  std::map<std::string, std::vector<EmailPushAction>> notifs_by_room;
  for (const auto& pa : push_actions) {
    notifs_by_room[pa.room_id].push_back(pa);
  }

  std::string user_display_name = user_id;
  try {
    const auto maybe_name =
        store_->get_profile_displayname(pcp::types::UserID::from_string(user_id));
    if (maybe_name.has_value()) {
      user_display_name = *maybe_name;
    }
  } catch (const pcp::api::StoreError&) {
    user_display_name = user_id;
  }

  std::map<std::string, pcp::types::StateMap<std::string>> state_by_room;
  for (const auto& room_id : rooms_in_order) {
    state_by_room[room_id] = store_->get_current_state_ids(room_id);
  }

  // Сортируем комнаты: самые свежие уведомления первыми.
  std::stable_sort(
      rooms_in_order.begin(),
      rooms_in_order.end(),
      [&](const std::string& a, const std::string& b) {
        const std::int64_t ts_a = notifs_by_room[a].back().received_ts.value_or(0);
        const std::int64_t ts_b = notifs_by_room[b].back().received_ts.value_or(0);
        return ts_a > ts_b;
      });

  std::vector<RoomVars> rooms;
  rooms.reserve(rooms_in_order.size());
  for (const auto& room_id : rooms_in_order) {
    rooms.push_back(get_room_vars(
        room_id, user_id, notifs_by_room[room_id], notif_events, state_by_room[room_id]));
  }

  if (const auto st_it = state_by_room.find(reason.room_id);
      st_it != state_by_room.end()) {
    reason.room_name = calculate_room_name(
        *store_, st_it->second, user_id, /*fallback_to_members=*/true);
  }

  std::string summary_text;
  if (notifs_by_room.size() == 1) {
    const std::string& room_id = notifs_by_room.begin()->first;
    summary_text = make_summary_text_single_room(
        room_id,
        notifs_by_room[room_id],
        state_by_room[room_id],
        notif_events,
        user_id);
  } else {
    summary_text =
        make_summary_text(notifs_by_room, state_by_room, notif_events, reason);
  }

  const std::string unsubscribe_link =
      make_unsubscribe_link(user_id, app_id, email_address);

  TemplateVars template_vars;
  template_vars.user_display_name = user_display_name;
  template_vars.unsubscribe_link = unsubscribe_link;
  template_vars.summary_text = summary_text;
  template_vars.rooms = std::move(rooms);
  template_vars.reason = reason;

  emails_sent_counter()
      .labels(pcp::metrics::LabelMap{
          {"type", "notification"},
          {std::string(pcp::metrics::SERVER_NAME_LABEL), config_.server_name}})
      .inc();

  send_email(email_address, summary_text, template_vars, unsubscribe_link);
}

void Mailer::send_email(
    const std::string& email_address,
    const std::string& subject,
    const TemplateVars& extra_template_vars,
    const std::optional<std::string>& unsubscribe_link) {
  TemplateVars merged = extra_template_vars;
  if (!merged.app_name.has_value()) {
    merged.app_name = app_name_;
  }
  if (!merged.server_name.has_value()) {
    merged.server_name = config_.server_name;
  }

  const pcp::Json context = merged.to_json();
  const std::string html_text = render_html(context);
  const std::string plain_text = render_text(context);

  std::map<std::string, std::string> additional_headers;
  if (unsubscribe_link.has_value() && !unsubscribe_link->empty()) {
    additional_headers["List-Unsubscribe-Post"] = "List-Unsubscribe=One-Click";
    additional_headers["List-Unsubscribe"] = "<" + *unsubscribe_link + ">";
  }

  send_email_handler_->send_email(
      email_address,
      subject,
      app_name_,
      html_text,
      plain_text,
      additional_headers);
}

RoomVars Mailer::get_room_vars(
    const std::string& room_id,
    const std::string& user_id,
    const std::vector<EmailPushAction>& notifs,
    const std::map<std::string, pcp::events::EventPtr>& notif_events,
    const pcp::types::StateMap<std::string>& room_state_ids) {
  bool is_invite = false;
  for (const auto& n : notifs) {
    const auto ev_it = notif_events.find(n.event_id);
    if (ev_it == notif_events.end() || !ev_it->second) {
      continue;
    }
    const auto& ev = *ev_it->second;
    if (ev.type() == pcp::api::EventTypes::Member &&
        ev.state_key().has_value() && *ev.state_key() == user_id &&
        ev.membership() == pcp::api::Membership::INVITE) {
      is_invite = true;
      break;
    }
  }

  RoomVars room_vars;
  room_vars.title = calculate_room_name(*store_, room_state_ids, user_id);
  room_vars.hash = string_ordinal_total(room_id);
  room_vars.invite = is_invite;
  room_vars.link = make_room_link(room_id);
  room_vars.avatar_url = get_room_avatar(room_state_ids);

  if (!is_invite) {
    for (const auto& n : notifs) {
      const auto ev_it = notif_events.find(n.event_id);
      if (ev_it == notif_events.end() || !ev_it->second) {
        continue;
      }
      NotifVars notifvars =
          get_notif_vars(n, user_id, ev_it->second, room_state_ids);

      // Объединяем пересекающиеся контексты уведомлений в хронологическом порядке.
      bool merge = false;
      if (!room_vars.notifs.empty()) {
        auto& prev_messages = room_vars.notifs.back().messages;
        for (const auto& message : notifvars.messages) {
          auto pm_it = std::find_if(
              prev_messages.begin(),
              prev_messages.end(),
              [&](const MessageVars& pm) { return pm.id == message.id; });
          if (pm_it != prev_messages.end()) {
            if (!message.is_historical) {
              pm_it->is_historical = false;
            }
            merge = true;
          } else if (merge) {
            prev_messages.push_back(message);
          }
        }
      }

      if (!merge) {
        room_vars.notifs.push_back(std::move(notifvars));
      }
    }
  }

  return room_vars;
}

std::optional<std::string> Mailer::get_room_avatar(
    const pcp::types::StateMap<std::string>& room_state_ids) {
  const pcp::types::StateKey key{
      std::string(pcp::api::EventTypes::RoomAvatar), ""};
  const auto it = room_state_ids.find(key);
  if (it == room_state_ids.end()) {
    return std::nullopt;
  }
  const auto ev = store_->get_event(it->second, true);
  if (ev && ev->content().is_object()) {
    const auto url_it = ev->content().find("url");
    if (url_it != ev->content().end() && url_it->is_string()) {
      return url_it->get<std::string>();
    }
  }
  return std::nullopt;
}

NotifVars Mailer::get_notif_vars(
    const EmailPushAction& notif,
    const std::string& user_id,
    const pcp::events::EventPtr& notif_event,
    const pcp::types::StateMap<std::string>& room_state_ids) {
  const EventsAroundResult results = store_->get_events_around(
      notif.room_id, notif.event_id, MAILER_CONTEXT_BEFORE, MAILER_CONTEXT_AFTER);

  NotifVars ret;
  ret.link = make_notif_link(notif);
  ret.ts = notif.received_ts;

  std::vector<pcp::events::EventPtr> combined = results.events_before;
  if (notif_event) {
    combined.push_back(notif_event);
  }

  const auto filtered_events = store_->filter_events_for_client(user_id, combined);
  for (const auto& ev : filtered_events) {
    if (!ev) {
      continue;
    }
    auto msg_vars = get_message_vars(notif, *ev, room_state_ids);
    if (msg_vars.has_value()) {
      ret.messages.push_back(std::move(*msg_vars));
    }
  }

  return ret;
}

std::optional<MessageVars> Mailer::get_message_vars(
    const EmailPushAction& notif,
    const pcp::events::EventBase& event,
    const pcp::types::StateMap<std::string>& room_state_ids) {
  if (event.type() != pcp::api::EventTypes::Message &&
      event.type() != pcp::api::EventTypes::Encrypted) {
    return std::nullopt;
  }

  const pcp::types::StateKey type_state_key{
      std::string(pcp::api::EventTypes::Member), event.sender()};
  pcp::events::EventPtr sender_state_event;
  if (const auto it = room_state_ids.find(type_state_key);
      it != room_state_ids.end()) {
    sender_state_event = store_->get_event(it->second, true);
  } else {
    const auto historical_state = store_->get_state_for_event(
        event.event_id(),
        pcp::types::StateFilter::from_types(
            {{type_state_key.first, type_state_key.second}}));
    if (const auto h_it = historical_state.find(type_state_key);
        h_it != historical_state.end()) {
      sender_state_event = h_it->second;
    }
  }

  std::string sender_name = event.sender();
  std::optional<std::string> sender_avatar_url;
  if (sender_state_event) {
    sender_name = name_from_member_event(*sender_state_event);
    if (sender_state_event->content().is_object()) {
      const auto av_it = sender_state_event->content().find("avatar_url");
      if (av_it != sender_state_event->content().end() && av_it->is_string()) {
        sender_avatar_url = av_it->get<std::string>();
      }
    }
  }

  MessageVars ret;
  ret.event_type = event.type();
  ret.is_historical = (event.event_id() != notif.event_id);
  ret.id = event.event_id();
  ret.ts = event.origin_server_ts();
  ret.sender_name = std::move(sender_name);
  ret.sender_avatar_url = std::move(sender_avatar_url);
  ret.sender_hash = string_ordinal_total(event.sender());

  if (event.type() == pcp::api::EventTypes::Encrypted) {
    return ret;
  }

  ret.has_msgtype = true;
  if (event.content().is_object()) {
    if (const auto mt_it = event.content().find("msgtype");
        mt_it != event.content().end() && mt_it->is_string()) {
      ret.msgtype = mt_it->get<std::string>();
    }
  }

  if (ret.msgtype == "m.text") {
    add_text_message_vars(ret, event);
  } else if (ret.msgtype == "m.image") {
    add_image_message_vars(ret, event);
  }

  if (event.content().is_object()) {
    const auto body_it = event.content().find("body");
    if (body_it != event.content().end() && body_it->is_string()) {
      ret.body_text_plain = body_it->get<std::string>();
    }
  }

  return ret;
}

void Mailer::add_text_message_vars(
    MessageVars& messagevars, const pcp::events::EventBase& event) {
  if (!event.content().is_object()) {
    return;
  }
  std::optional<std::string> msgformat;
  if (const auto f_it = event.content().find("format");
      f_it != event.content().end() && f_it->is_string()) {
    msgformat = f_it->get<std::string>();
  }

  std::string formatted_body;
  if (const auto fb_it = event.content().find("formatted_body");
      fb_it != event.content().end() && fb_it->is_string()) {
    formatted_body = fb_it->get<std::string>();
  }

  std::string body;
  if (const auto b_it = event.content().find("body");
      b_it != event.content().end() && b_it->is_string()) {
    body = b_it->get<std::string>();
  }

  if (msgformat == "org.matrix.custom.html" && !formatted_body.empty()) {
    messagevars.body_text_html = safe_markup(formatted_body);
  } else if (!body.empty()) {
    messagevars.body_text_html = safe_text(body);
  }
}

void Mailer::add_image_message_vars(
    MessageVars& messagevars, const pcp::events::EventBase& event) {
  if (event.content().is_object()) {
    const auto url_it = event.content().find("url");
    if (url_it != event.content().end() && url_it->is_string()) {
      messagevars.image_url = url_it->get<std::string>();
    }
  }
}

std::string Mailer::make_summary_text_single_room(
    const std::string& room_id,
    const std::vector<EmailPushAction>& notifs,
    const pcp::types::StateMap<std::string>& room_state_ids,
    const std::map<std::string, pcp::events::EventPtr>& notif_events,
    const std::string& user_id) {
  const auto room_name = calculate_room_name(
      *store_, room_state_ids, user_id, /*fallback_to_members=*/false);

  pcp::events::EventPtr invite_event;
  for (const auto& n : notifs) {
    const auto ev_it = notif_events.find(n.event_id);
    if (ev_it == notif_events.end() || !ev_it->second) {
      continue;
    }
    const auto& ev = *ev_it->second;
    if (ev.type() == pcp::api::EventTypes::Member &&
        ev.state_key().has_value() && *ev.state_key() == user_id &&
        ev.membership() == pcp::api::Membership::INVITE) {
      invite_event = ev_it->second;
      break;
    }
  }

  if (invite_event) {
    std::string inviter_name = invite_event->sender();
    const pcp::types::StateKey inviter_key{
        std::string(pcp::api::EventTypes::Member), invite_event->sender()};
    if (const auto it = room_state_ids.find(inviter_key);
        it != room_state_ids.end()) {
      const auto inviter_ev = store_->get_event(it->second, true);
      if (inviter_ev) {
        inviter_name = name_from_member_event(*inviter_ev);
      }
    }

    if (!room_name.has_value()) {
      return format_percent_template(
          config_.email_subjects.invite_from_person,
          {{"person", inviter_name}, {"app", app_name_}});
    }

    // Если комната является пространством (m.space), используем отдельную тему письма.
    const pcp::types::StateKey create_key{
        std::string(pcp::api::EventTypes::Create), ""};
    if (const auto c_it = room_state_ids.find(create_key);
        c_it != room_state_ids.end()) {
      const auto create_ev = store_->get_event(c_it->second, true);
      if (create_ev && create_ev->content().is_object()) {
        const auto rt_it = create_ev->content().find(
            std::string(pcp::api::EventContentFields::ROOM_TYPE));
        if (rt_it != create_ev->content().end() && rt_it->is_string() &&
            rt_it->get_ref<const std::string&>() == pcp::api::RoomTypes::SPACE) {
          return format_percent_template(
              config_.email_subjects.invite_from_person_to_space,
              {{"person", inviter_name},
               {"space", *room_name},
               {"app", app_name_}});
        }
      }
    }

    return format_percent_template(
        config_.email_subjects.invite_from_person_to_room,
        {{"person", inviter_name}, {"room", *room_name}, {"app", app_name_}});
  }

  if (notifs.size() == 1) {
    std::optional<std::string> sender_name;
    const auto ev_it = notif_events.find(notifs[0].event_id);
    if (ev_it != notif_events.end() && ev_it->second) {
      const pcp::types::StateKey sender_key{
          std::string(pcp::api::EventTypes::Member), ev_it->second->sender()};
      if (const auto st_it = room_state_ids.find(sender_key);
          st_it != room_state_ids.end()) {
        const auto st_ev = store_->get_event(st_it->second, true);
        if (st_ev) {
          sender_name = name_from_member_event(*st_ev);
        }
      }
    }

    if (sender_name.has_value() && room_name.has_value()) {
      return format_percent_template(
          config_.email_subjects.message_from_person_in_room,
          {{"person", *sender_name}, {"room", *room_name}, {"app", app_name_}});
    }
    if (sender_name.has_value()) {
      return format_percent_template(
          config_.email_subjects.message_from_person,
          {{"person", *sender_name}, {"app", app_name_}});
    }
    return format_percent_template(
        config_.email_subjects.messages_in_room,
        {{"room", room_name.value_or(room_id)}, {"app", app_name_}});
  }

  if (room_name.has_value()) {
    return format_percent_template(
        config_.email_subjects.messages_in_room,
        {{"room", *room_name}, {"app", app_name_}});
  }

  return make_summary_text_from_member_events(
      room_id, notifs, room_state_ids, notif_events);
}

std::string Mailer::make_summary_text(
    const std::map<std::string, std::vector<EmailPushAction>>& notifs_by_room,
    const std::map<std::string, pcp::types::StateMap<std::string>>& state_by_room,
    const std::map<std::string, pcp::events::EventPtr>& notif_events,
    const EmailReason& reason) {
  if (reason.room_name.has_value()) {
    return format_percent_template(
        config_.email_subjects.messages_in_room_and_others,
        {{"room", *reason.room_name}, {"app", app_name_}});
  }

  const auto n_it = notifs_by_room.find(reason.room_id);
  const auto s_it = state_by_room.find(reason.room_id);
  if (n_it == notifs_by_room.end() || s_it == state_by_room.end()) {
    return format_percent_template(
        config_.email_subjects.messages_in_room,
        {{"room", reason.room_id}, {"app", app_name_}});
  }

  return make_summary_text_from_member_events(
      reason.room_id, n_it->second, s_it->second, notif_events);
}

std::string Mailer::make_summary_text_from_member_events(
    const std::string& room_id,
    const std::vector<EmailPushAction>& notifs,
    const pcp::types::StateMap<std::string>& room_state_ids,
    const std::map<std::string, pcp::events::EventPtr>& notif_events) {
  // Сохраняем порядок первого появления отправителя (аналог dict в Python 3.7+).
  std::vector<std::pair<std::string, std::string>> ordered_sender_ids;
  std::unordered_set<std::string> seen_senders;
  for (const auto& n : notifs) {
    const auto ev_it = notif_events.find(n.event_id);
    if (ev_it == notif_events.end() || !ev_it->second) {
      continue;
    }
    const std::string& sender = ev_it->second->sender();
    if (seen_senders.insert(sender).second) {
      ordered_sender_ids.emplace_back(sender, n.event_id);
    }
  }

  std::vector<std::string> member_event_ids;
  std::vector<pcp::events::EventPtr> member_events_ordered;
  std::map<std::string, pcp::events::EventPtr> historical_by_sender;

  for (const auto& [sender_id, event_id] : ordered_sender_ids) {
    const pcp::types::StateKey type_state_key{
        std::string(pcp::api::EventTypes::Member), sender_id};
    if (const auto st_it = room_state_ids.find(type_state_key);
        st_it != room_state_ids.end()) {
      member_event_ids.push_back(st_it->second);
    } else {
      const auto historical_state = store_->get_state_for_event(
          event_id,
          pcp::types::StateFilter::from_types(
              {{type_state_key.first, type_state_key.second}}));
      if (const auto h_it = historical_state.find(type_state_key);
          h_it != historical_state.end() && h_it->second) {
        historical_by_sender[sender_id] = h_it->second;
      }
    }
  }

  const auto fetched_members = store_->get_events(member_event_ids);
  for (const auto& entry : ordered_sender_ids) {
    const std::string& sender_id = entry.first;
    const pcp::types::StateKey type_state_key{
        std::string(pcp::api::EventTypes::Member), sender_id};
    if (const auto st_it = room_state_ids.find(type_state_key);
        st_it != room_state_ids.end()) {
      if (const auto fm_it = fetched_members.find(st_it->second);
          fm_it != fetched_members.end() && fm_it->second) {
        member_events_ordered.push_back(fm_it->second);
      }
    } else if (const auto h_it = historical_by_sender.find(sender_id);
               h_it != historical_by_sender.end()) {
      member_events_ordered.push_back(h_it->second);
    }
  }

  if (member_events_ordered.empty()) {
    return format_percent_template(
        config_.email_subjects.messages_in_room,
        {{"room", room_id}, {"app", app_name_}});
  }

  if (member_events_ordered.size() == 1) {
    return format_percent_template(
        config_.email_subjects.messages_from_person,
        {{"person", descriptor_from_member_events(member_events_ordered)},
         {"app", app_name_}});
  }

  std::vector<pcp::events::EventPtr> first_only = {member_events_ordered.front()};
  return format_percent_template(
      config_.email_subjects.messages_from_person_and_others,
      {{"person", descriptor_from_member_events(first_only)},
       {"app", app_name_}});
}

std::string Mailer::make_room_link(std::string_view room_id) const {
  std::string base_url;
  if (config_.email_riot_base_url.has_value() &&
      !config_.email_riot_base_url->empty()) {
    base_url = *config_.email_riot_base_url + "/#/room";
  } else if (app_name_ == "Vector") {
    base_url = "https://vector.im/beta/#/room";
  } else {
    base_url = "https://matrix.to/#";
  }
  return base_url + "/" + std::string(room_id);
}

std::string Mailer::make_notif_link(const EmailPushAction& notif) const {
  if (config_.email_riot_base_url.has_value() &&
      !config_.email_riot_base_url->empty()) {
    return *config_.email_riot_base_url + "/#/room/" + notif.room_id + "/" +
           notif.event_id;
  }
  if (app_name_ == "Vector") {
    return "https://vector.im/beta/#/room/" + notif.room_id + "/" + notif.event_id;
  }
  return "https://matrix.to/#/" + notif.room_id + "/" + notif.event_id;
}

std::string Mailer::make_unsubscribe_link(
    const std::string& user_id,
    const std::string& app_id,
    const std::string& email_address) const {
  std::string token;
  if (macaroon_gen_) {
    token = macaroon_gen_->generate_delete_pusher_token(
        user_id, app_id, email_address);
  }
  const std::string query = pcp::api::url_encode_query({
      {"access_token", token},
      {"app_id", app_id},
      {"pushkey", email_address},
  });
  return config_.public_baseurl + "_synapse/client/unsubscribe?" + query;
}

std::string Mailer::render_html(const pcp::Json& context) const {
  if (template_html_.has_value()) {
    return template_html_->render(context);
  }
  // Встроенный безопасный HTML-рендерер, если внешний шаблон не загружен.
  std::ostringstream oss;
  oss << "<!DOCTYPE html><html><body>";
  if (context.contains("summary_text") && context["summary_text"].is_string()) {
    oss << "<h3>"
        << pcp::util::html_escape(context["summary_text"].get<std::string>())
        << "</h3>";
  }
  if (context.contains("link") && context["link"].is_string()) {
    const std::string link = context["link"].get<std::string>();
    oss << "<p><a href=\"" << pcp::util::html_escape(link) << "\">"
        << pcp::util::html_escape(link) << "</a></p>";
  }
  if (context.contains("rooms") && context["rooms"].is_array()) {
    for (const auto& room : context["rooms"]) {
      if (room.contains("title") && room["title"].is_string()) {
        oss << "<h4>"
            << pcp::util::html_escape(room["title"].get<std::string>())
            << "</h4>";
      }
      if (room.contains("notifs") && room["notifs"].is_array()) {
        for (const auto& notif : room["notifs"]) {
          if (notif.contains("messages") && notif["messages"].is_array()) {
            for (const auto& msg : notif["messages"]) {
              oss << "<p><strong>";
              if (msg.contains("sender_name") && msg["sender_name"].is_string()) {
                oss << pcp::util::html_escape(
                    msg["sender_name"].get<std::string>());
              }
              oss << ":</strong> ";
              if (msg.contains("body_text_html") &&
                  msg["body_text_html"].is_string()) {
                oss << msg["body_text_html"].get<std::string>();
              } else if (msg.contains("body_text_plain") &&
                         msg["body_text_plain"].is_string()) {
                oss << pcp::util::html_escape(
                    msg["body_text_plain"].get<std::string>());
              }
              oss << "</p>";
            }
          }
        }
      }
    }
  }
  if (context.contains("unsubscribe_link") &&
      context["unsubscribe_link"].is_string()) {
    const std::string unsub = context["unsubscribe_link"].get<std::string>();
    oss << "<hr><p><a href=\"" << pcp::util::html_escape(unsub)
        << "\">Unsubscribe</a></p>";
  }
  oss << "</body></html>";
  return oss.str();
}

std::string Mailer::render_text(const pcp::Json& context) const {
  if (template_text_.has_value()) {
    return template_text_->render(context);
  }
  std::ostringstream oss;
  if (context.contains("summary_text") && context["summary_text"].is_string()) {
    oss << context["summary_text"].get<std::string>() << "\n\n";
  }
  if (context.contains("link") && context["link"].is_string()) {
    oss << context["link"].get<std::string>() << "\n";
  }
  if (context.contains("rooms") && context["rooms"].is_array()) {
    for (const auto& room : context["rooms"]) {
      if (room.contains("title") && room["title"].is_string()) {
        oss << "# " << room["title"].get<std::string>() << "\n";
      }
      if (room.contains("notifs") && room["notifs"].is_array()) {
        for (const auto& notif : room["notifs"]) {
          if (notif.contains("messages") && notif["messages"].is_array()) {
            for (const auto& msg : notif["messages"]) {
              if (msg.contains("sender_name") && msg["sender_name"].is_string()) {
                oss << msg["sender_name"].get<std::string>() << ": ";
              }
              if (msg.contains("body_text_plain") &&
                  msg["body_text_plain"].is_string()) {
                oss << msg["body_text_plain"].get<std::string>();
              }
              oss << "\n";
            }
          }
        }
      }
      oss << "\n";
    }
  }
  if (context.contains("unsubscribe_link") &&
      context["unsubscribe_link"].is_string()) {
    oss << "Unsubscribe: " << context["unsubscribe_link"].get<std::string>()
        << "\n";
  }
  return oss.str();
}

// ============================================================================
// Базовый класс Pusher
// ============================================================================

Pusher::Pusher(
    std::shared_ptr<PusherStore> store,
    pcp::util::Clock& clock,
    const PusherConfig& pusher_config)
    : store_(std::move(store)),
      clock_(&clock),
      pusher_id_(pusher_config.id),
      user_id_(pusher_config.user_name),
      app_id_(pusher_config.app_id),
      pushkey_(pusher_config.pushkey),
      last_stream_ordering_(pusher_config.last_stream_ordering),
      max_stream_ordering_(
          store_ ? store_->get_room_max_stream_ordering() : 0) {}

void Pusher::on_new_notifications(const pcp::types::RoomStreamToken& max_token) {
  // Используем только минимальную позицию потока, игнорируя vector clock.
  const std::int64_t new_max = max_token.stream;
  std::int64_t cur = max_stream_ordering_.load(std::memory_order_acquire);
  while (new_max > cur &&
         !max_stream_ordering_.compare_exchange_weak(
             cur, new_max, std::memory_order_acq_rel, std::memory_order_acquire)) {
  }
  start_processing();
}

// ============================================================================
// HttpPusher (перевод synapse/push/httppusher.py)
// ============================================================================

pcp::metrics::Counter& http_push_processed_counter() {
  static pcp::metrics::Counter counter(
      "synapse_http_httppusher_http_pushes_processed",
      "Number of push notifications successfully sent",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& http_push_failed_counter() {
  static pcp::metrics::Counter counter(
      "synapse_http_httppusher_http_pushes_failed",
      "Number of push notifications which failed",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& http_badges_processed_counter() {
  static pcp::metrics::Counter counter(
      "synapse_http_httppusher_badge_updates_processed",
      "Number of badge updates successfully sent",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& http_badges_failed_counter() {
  static pcp::metrics::Counter counter(
      "synapse_http_httppusher_badge_updates_failed",
      "Number of badge updates which failed",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::Json tweaks_for_actions(const std::vector<pcp::Json>& actions) {
  pcp::Json tweaks = pcp::Json::object();
  for (const auto& a : actions) {
    if (!a.is_object()) {
      continue;
    }
    const auto it = a.find("set_tweak");
    if (it != a.end() && it->is_string()) {
      const auto val_it = a.find("value");
      tweaks[it->get<std::string>()] =
          (val_it != a.end()) ? *val_it : pcp::Json(true);
    }
  }
  return tweaks;
}

HttpPusherOptions HttpPusherOptions::from_homeserver_config(
    const pcp::config::HomeServerConfig& config) {
  return HttpPusherOptions{
      .server_name = config.server.server_name,
      .push_include_content = config.push.push_include_content,
      .push_group_unread_count_by_room =
          config.push.push_group_unread_count_by_room,
      .push_jitter_delay_ms = config.push.push_jitter_delay_ms,
      .msc4076_enabled = config.experimental.msc4076_enabled,
  };
}

HttpPusher::HttpPusher(
    HttpPusherOptions options,
    const PusherConfig& pusher_config,
    std::shared_ptr<PusherStore> store,
    pcp::util::Clock& clock,
    std::shared_ptr<PushHttpClient> http_client,
    RemovePusherCallback remove_pusher_cb,
    BackgroundTaskRunner bg_runner)
    : Pusher(std::move(store), clock, pusher_config),
      options_(std::move(options)),
      app_display_name_(pusher_config.app_display_name),
      device_display_name_(pusher_config.device_display_name),
      device_id_(pusher_config.device_id),
      pushkey_ts_(pusher_config.ts),
      http_client_(std::move(http_client)),
      remove_pusher_cb_(std::move(remove_pusher_cb)),
      bg_runner_(std::move(bg_runner)),
      failing_since_(pusher_config.failing_since) {
  if (!pusher_config.data.has_value() || pusher_config.data->is_null()) {
    throw PusherConfigException("'data' key can not be null for HTTP pusher");
  }
  if (!pusher_config.data->is_object()) {
    throw PusherConfigException("'data' must be an object for HTTP pusher");
  }
  data_ = *pusher_config.data;

  // MSC4076: отключение подсчёта badge count для данного push-шлюза.
  if (options_.msc4076_enabled &&
      data_.contains("org.matrix.msc4076.disable_badge_count")) {
    disable_badge_count_ =
        json_is_truthy(data_["org.matrix.msc4076.disable_badge_count"]);
  }

  name_ = pusher_config.user_name + "/" + pusher_config.app_id + "/" +
          pusher_config.pushkey;

  const auto url_it = data_.find("url");
  if (url_it == data_.end()) {
    throw PusherConfigException("'url' required in data for HTTP pusher");
  }
  if (!url_it->is_string()) {
    throw PusherConfigException("'url' must be a string");
  }
  const std::string& url = url_it->get_ref<const std::string&>();
  if (extract_url_path(url) != "/_matrix/push/v1/notify") {
    throw PusherConfigException(
        "'url' must have a path of '/_matrix/push/v1/notify'");
  }

  url_ = url;
  data_minus_url_ = data_;
  data_minus_url_.erase("url");
}

HttpPusher::~HttpPusher() {
  try {
    on_stop();
  } catch (...) {
  }
}

std::int64_t HttpPusher::backoff_delay() const noexcept {
  std::lock_guard<std::mutex> lock(state_mutex_);
  return backoff_delay_;
}

std::optional<std::int64_t> HttpPusher::failing_since() const noexcept {
  std::lock_guard<std::mutex> lock(state_mutex_);
  return failing_since_;
}

void HttpPusher::on_started(bool should_check_for_notifs) {
  if (should_check_for_notifs) {
    start_processing();
  }
}

void HttpPusher::on_new_receipts() {
  std::weak_ptr<Pusher> weak_self = weak_from_this();
  run_bg_task(
      bg_runner_,
      "http_pusher.on_new_receipts",
      options_.server_name,
      [weak_self]() {
        if (auto base = weak_self.lock()) {
          static_cast<HttpPusher*>(base.get())->update_badge();
        }
      });
}

void HttpPusher::update_badge() {
  const std::int64_t badge = get_badge_count(
      *store_, user_id_, options_.push_group_unread_count_by_room);
  bool should_send = false;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (!badge_count_last_call_.has_value() || *badge_count_last_call_ != badge) {
      badge_count_last_call_ = badge;
      should_send = true;
    }
  }
  if (should_send) {
    send_badge(badge);
  }
}

void HttpPusher::on_timer() { start_processing(); }

void HttpPusher::on_stop() {
  std::shared_ptr<pcp::util::DelayedCall> to_cancel;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    to_cancel = std::move(timed_call_);
    timed_call_.reset();
  }
  if (to_cancel) {
    try {
      to_cancel->cancel();
    } catch (const std::logic_error&) {
    }
  }
}

void HttpPusher::start_processing() {
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (is_processing_) {
      return;
    }
    // Если pusher в режиме ретрая после сбоя и таймер активен, ждём срабатывания таймера.
    if (failing_since_.has_value() && timed_call_ && timed_call_->active()) {
      return;
    }
  }

  std::weak_ptr<Pusher> weak_self = weak_from_this();
  run_bg_task(
      bg_runner_, "httppush.process", options_.server_name, [weak_self]() {
        if (auto base = weak_self.lock()) {
          static_cast<HttpPusher*>(base.get())->process();
        }
      });
}

void HttpPusher::process() {
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (is_processing_) {
      return;
    }
    is_processing_ = true;
  }

  struct ResetGuard {
    HttpPusher* self;
    ~ResetGuard() {
      std::lock_guard<std::mutex> lock(self->state_mutex_);
      self->is_processing_ = false;
    }
  } guard{this};

  while (true) {
    const std::int64_t starting_max_ordering = max_stream_ordering();
    try {
      unsafe_process();
    } catch (const std::exception&) {
      http_pusher_logger()->exception("Exception processing notifs");
    }
    if (max_stream_ordering() == starting_max_ordering) {
      break;
    }
  }
}

void HttpPusher::unsafe_process() {
  const std::int64_t cur_last = last_stream_ordering();
  const std::int64_t cur_max = max_stream_ordering();
  const auto unprocessed =
      store_->get_unread_push_actions_for_user_in_range_for_http(
          user_id_, cur_last, cur_max);

  http_pusher_logger()->infof(
      "Processing %zu unprocessed push actions for %s starting at stream_ordering %lld",
      unprocessed.size(),
      name_.c_str(),
      static_cast<long long>(cur_last));

  for (const auto& push_action : unprocessed) {
    bool processed = false;
    {
      auto span = pcp::logging::start_active_span(
          "http-push",
          std::nullopt,
          {},
          std::unordered_map<std::string, pcp::logging::TagValue>{
              {"authenticated_entity", user_id_},
              {"event_id", push_action.event_id},
              {"app_id", app_id_},
              {"app_display_name", app_display_name_},
          });
      processed = process_one(push_action);
    }

    if (processed) {
      http_push_processed_counter()
          .labels(pcp::metrics::LabelMap{
              {std::string(pcp::metrics::SERVER_NAME_LABEL), options_.server_name}})
          .inc();
      {
        std::lock_guard<std::mutex> lock(state_mutex_);
        backoff_delay_ = INITIAL_BACKOFF_SEC;
      }
      last_stream_ordering_.store(
          push_action.stream_ordering, std::memory_order_release);

      const bool pusher_still_exists =
          store_->update_pusher_last_stream_ordering_and_success(
              app_id_,
              pushkey_,
              user_id_,
              push_action.stream_ordering,
              clock_->time_msec());
      if (!pusher_still_exists) {
        on_stop();
        return;
      }

      bool had_failing_since = false;
      {
        std::lock_guard<std::mutex> lock(state_mutex_);
        if (failing_since_.has_value()) {
          failing_since_.reset();
          had_failing_since = true;
        }
      }
      if (had_failing_since) {
        store_->update_pusher_failing_since(
            app_id_, pushkey_, user_id_, std::nullopt);
      }
    } else {
      http_push_failed_counter()
          .labels(pcp::metrics::LabelMap{
              {std::string(pcp::metrics::SERVER_NAME_LABEL), options_.server_name}})
          .inc();

      const std::int64_t now_ms = clock_->time_msec();
      std::optional<std::int64_t> cur_failing_since;
      bool newly_failing = false;
      {
        std::lock_guard<std::mutex> lock(state_mutex_);
        if (!failing_since_.has_value()) {
          failing_since_ = now_ms;
          newly_failing = true;
        }
        cur_failing_since = failing_since_;
      }
      if (newly_failing) {
        store_->update_pusher_failing_since(
            app_id_, pushkey_, user_id_, cur_failing_since);
      }

      if (cur_failing_since.has_value() &&
          *cur_failing_since < now_ms - GIVE_UP_AFTER_MS) {
        http_pusher_logger()->warningf(
            "Giving up on a notification to user %s, pushkey %s",
            user_id_.c_str(),
            pushkey_.c_str());
        {
          std::lock_guard<std::mutex> lock(state_mutex_);
          backoff_delay_ = INITIAL_BACKOFF_SEC;
          failing_since_.reset();
        }
        last_stream_ordering_.store(
            push_action.stream_ordering, std::memory_order_release);
        store_->update_pusher_last_stream_ordering(
            app_id_, pushkey_, user_id_, push_action.stream_ordering);
        store_->update_pusher_failing_since(
            app_id_, pushkey_, user_id_, std::nullopt);
      } else {
        std::int64_t delay_sec = INITIAL_BACKOFF_SEC;
        {
          std::lock_guard<std::mutex> lock(state_mutex_);
          delay_sec = backoff_delay_;
          backoff_delay_ = std::min(backoff_delay_ * 2, MAX_BACKOFF_SEC);
        }
        http_pusher_logger()->infof(
            "Push failed: delaying for %llds", static_cast<long long>(delay_sec));

        std::weak_ptr<Pusher> weak_self = weak_from_this();
        auto call = clock_->call_later(
            pcp::util::Duration::from_seconds(delay_sec).to_chrono(),
            [weak_self]() {
              if (auto base = weak_self.lock()) {
                static_cast<HttpPusher*>(base.get())->on_timer();
              }
            });
        {
          std::lock_guard<std::mutex> lock(state_mutex_);
          timed_call_ = std::move(call);
        }
        break;
      }
    }
  }
}

bool HttpPusher::process_one(const HttpPushAction& push_action) {
  const bool has_notify = std::any_of(
      push_action.actions.begin(),
      push_action.actions.end(),
      [](const pcp::Json& a) {
        return a.is_string() && a.get_ref<const std::string&>() == "notify";
      });
  if (!has_notify) {
    return true;
  }

  const pcp::Json tweaks = tweaks_for_actions(push_action.actions);
  const std::int64_t badge = get_badge_count(
      *store_, user_id_, options_.push_group_unread_count_by_room);

  const auto event = store_->get_event(push_action.event_id, true);
  if (!event) {
    return true;  // Событие было отредактировано/удалено.
  }

  // Случайная задержка (push_jitter_delay_ms) от origin_server_ts события.
  if (options_.push_jitter_delay_ms.has_value() &&
      *options_.push_jitter_delay_ms > 0) {
    thread_local std::mt19937_64 rng(std::random_device{}());
    std::uniform_int_distribution<std::int64_t> dist(
        1, *options_.push_jitter_delay_ms);
    const std::int64_t delay_ms = dist(rng);
    const std::int64_t diff_ms =
        event->origin_server_ts() + delay_ms - clock_->time_msec();
    if (diff_ms > 0) {
      clock_->sleep(std::chrono::milliseconds(diff_ms));
    }
  }

  const auto rejected = dispatch_push_event(*event, tweaks, badge);
  if (!rejected.has_value()) {
    return false;
  }

  for (const auto& pk : *rejected) {
    if (pk != pushkey_) {
      http_pusher_logger()->warningf(
          "Ignoring rejected pushkey %s because we didn't send it", pk.c_str());
    } else {
      http_pusher_logger()->infof("Pushkey %s was rejected: removing", pk.c_str());
      if (remove_pusher_cb_) {
        remove_pusher_cb_(app_id_, pk, user_id_);
      }
    }
  }
  return true;
}

std::optional<std::vector<std::string>> HttpPusher::dispatch_push(
    pcp::Json content,
    const pcp::Json& tweaks,
    const pcp::Json& default_payload) {
  pcp::Json data = data_minus_url_;
  if (default_payload.is_object() && !default_payload.empty()) {
    if (!data.contains("default_payload") || !data["default_payload"].is_object()) {
      data["default_payload"] = pcp::Json::object();
    }
    for (auto it = default_payload.begin(); it != default_payload.end(); ++it) {
      data["default_payload"][it.key()] = it.value();
    }
  }

  pcp::Json device = {
      {"app_id", app_id_},
      {"pushkey", pushkey_},
      {"pushkey_ts", pushkey_ts_ / 1000},
      {"data", std::move(data)},
  };
  if (tweaks.is_object() && !tweaks.empty()) {
    device["tweaks"] = tweaks;
  }

  pcp::Json devices = pcp::Json::array();
  devices.push_back(std::move(device));
  content["devices"] = std::move(devices);

  pcp::Json resp;
  try {
    resp = http_client_->post_json_get_json(
        url_, pcp::Json{{"notification", std::move(content)}});
  } catch (const std::exception& e) {
    http_pusher_logger()->warningf(
        "Failed to push data to %s: %s", name_.c_str(), e.what());
    return std::nullopt;
  }

  std::vector<std::string> rejected;
  if (resp.is_object() && resp.contains("rejected") && resp["rejected"].is_array()) {
    for (const auto& item : resp["rejected"]) {
      if (item.is_string()) {
        rejected.push_back(item.get<std::string>());
      }
    }
  }
  return rejected;
}

std::optional<std::vector<std::string>> HttpPusher::dispatch_push_event(
    const pcp::events::EventBase& event,
    pcp::Json tweaks,
    std::int64_t badge) {
  std::string priority = "low";
  const bool has_highlight =
      tweaks.is_object() && tweaks.contains("highlight") &&
      json_is_truthy(tweaks["highlight"]);
  const bool has_sound =
      tweaks.is_object() && tweaks.contains("sound") &&
      json_is_truthy(tweaks["sound"]);
  if (event.type() == pcp::api::EventTypes::Encrypted || has_highlight ||
      has_sound) {
    priority = "high";
  }

  pcp::Json content = pcp::Json::object();
  const bool event_id_only =
      data_.contains("format") && data_["format"].is_string() &&
      data_["format"].get_ref<const std::string&>() == "event_id_only";

  if (event_id_only) {
    content = {
        {"event_id", event.event_id()},
        {"room_id", event.room_id()},
        {"prio", priority},
    };
    if (!disable_badge_count_) {
      content["counts"] = {{"unread", badge}};
    }
    tweaks = pcp::Json::object();
  } else {
    const auto ctx = get_context_for_event(*store_, event, user_id_);
    content = {
        {"id", event.event_id()},
        {"event_id", event.event_id()},
        {"room_id", event.room_id()},
        {"type", event.type()},
        {"sender", event.sender()},
        {"prio", priority},
    };
    if (!disable_badge_count_) {
      content["counts"] = {{"unread", badge}};
    }
    if (event.type() == pcp::api::EventTypes::Member && event.is_state()) {
      if (const auto m = event.membership()) {
        content["membership"] = *m;
      }
      content["user_is_target"] =
          (event.state_key().has_value() && *event.state_key() == user_id_);
    }
    if (options_.push_include_content && event.content().is_object() &&
        !event.content().empty()) {
      content["content"] = event.content();
    }
    if (const auto it = ctx.find("sender_display_name");
        it != ctx.end() && !it->second.empty()) {
      content["sender_display_name"] = it->second;
    }
    if (const auto it = ctx.find("name");
        it != ctx.end() && !it->second.empty()) {
      content["room_name"] = it->second;
    }
  }

  auto res = dispatch_push(std::move(content), tweaks);
  if (res.has_value() && res->empty()) {
    std::lock_guard<std::mutex> lock(state_mutex_);
    badge_count_last_call_ = badge;
  }
  return res;
}

void HttpPusher::send_badge(std::int64_t badge) {
  http_pusher_logger()->debugf(
      "Sending updated badge count %lld to %s",
      static_cast<long long>(badge),
      name_.c_str());

  const pcp::Json payload = {
      {"notification",
       {
           {"id", ""},
           {"type", nullptr},
           {"sender", ""},
           {"counts", {{"unread", badge}}},
            {"devices",
             pcp::Json::array({pcp::Json{
                 {"app_id", app_id_},
                 {"pushkey", pushkey_},
                 {"pushkey_ts", pushkey_ts_ / 1000},
                 {"data", data_minus_url_},
             }})},
        }},
   };

  try {
    (void)http_client_->post_json_get_json(url_, payload);
    http_badges_processed_counter()
        .labels(pcp::metrics::LabelMap{
            {std::string(pcp::metrics::SERVER_NAME_LABEL), options_.server_name}})
        .inc();
  } catch (const std::exception& e) {
    http_pusher_logger()->warningf(
        "Failed to send badge count to %s: %s", name_.c_str(), e.what());
    http_badges_failed_counter()
        .labels(pcp::metrics::LabelMap{
            {std::string(pcp::metrics::SERVER_NAME_LABEL), options_.server_name}})
        .inc();
  }
}

// ============================================================================
// EmailPusher (перевод synapse/push/emailpusher.py)
// ============================================================================

EmailPusher::EmailPusher(
    std::string server_name,
    std::int64_t delay_before_mail_ms,
    const PusherConfig& pusher_config,
    std::shared_ptr<PusherStore> store,
    pcp::util::Clock& clock,
    std::shared_ptr<Mailer> mailer,
    BackgroundTaskRunner bg_runner)
    : Pusher(std::move(store), clock, pusher_config),
      server_name_(std::move(server_name)),
      delay_before_mail_ms_(delay_before_mail_ms),
      email_(pusher_config.pushkey),
      mailer_(std::move(mailer)),
      bg_runner_(std::move(bg_runner)) {
  try {
    (void)pcp::util::validate_email(email_);
  } catch (const std::invalid_argument&) {
    throw PusherConfigException("Invalid email");
  }
}

EmailPusher::~EmailPusher() {
  try {
    on_stop();
  } catch (...) {
  }
}

void EmailPusher::on_started(bool should_check_for_notifs) {
  if (should_check_for_notifs && mailer_ != nullptr) {
    start_processing();
  }
}

void EmailPusher::on_stop() {
  std::shared_ptr<pcp::util::DelayedCall> to_cancel;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    to_cancel = std::move(timed_call_);
    timed_call_.reset();
  }
  if (to_cancel) {
    try {
      to_cancel->cancel();
    } catch (const std::logic_error&) {
    }
  }
}

void EmailPusher::on_new_receipts() {
  // Квитанции прочтения не сбрасывают таймер (слишком частые события).
}

void EmailPusher::on_timer() {
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    timed_call_.reset();
  }
  start_processing();
}

void EmailPusher::start_processing() {
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (is_processing_) {
      return;
    }
  }

  std::weak_ptr<Pusher> weak_self = weak_from_this();
  run_bg_task(
      bg_runner_, "emailpush.process", server_name_, [weak_self]() {
        if (auto base = weak_self.lock()) {
          static_cast<EmailPusher*>(base.get())->process();
        }
      });
}

void EmailPusher::pause_processing() {
  std::lock_guard<std::mutex> lock(state_mutex_);
  if (is_processing_) {
    throw std::logic_error("EmailPusher is already processing");
  }
  is_processing_ = true;
}

void EmailPusher::resume_processing() {
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (!is_processing_) {
      throw std::logic_error("EmailPusher is not paused");
    }
    is_processing_ = false;
  }
  start_processing();
}

void EmailPusher::process() {
  bool need_init = false;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (is_processing_) {
      return;
    }
    is_processing_ = true;
    need_init = !inited_;
  }

  struct ResetGuard {
    EmailPusher* self;
    ~ResetGuard() {
      std::lock_guard<std::mutex> lock(self->state_mutex_);
      self->is_processing_ = false;
    }
  } guard{this};

  if (need_init) {
    if (pusher_id_.has_value()) {
      auto loaded = store_->get_throttle_params_by_room(*pusher_id_);
      std::lock_guard<std::mutex> lock(state_mutex_);
      throttle_params_ = std::move(loaded);
      inited_ = true;
    } else {
      std::lock_guard<std::mutex> lock(state_mutex_);
      inited_ = true;
    }
  }

  while (true) {
    const std::int64_t starting_max_ordering = max_stream_ordering();
    try {
      unsafe_process();
    } catch (const std::exception&) {
      email_pusher_logger()->exception("Exception processing notifs");
    }
    if (max_stream_ordering() == starting_max_ordering) {
      break;
    }
  }
}

void EmailPusher::unsafe_process() {
  const std::int64_t start =
      INCLUDE_ALL_UNREAD_NOTIFS ? 0 : last_stream_ordering();
  const std::int64_t cur_max = max_stream_ordering();

  const auto unprocessed =
      store_->get_unread_push_actions_for_user_in_range_for_email(
          user_id_, start, cur_max);

  if (unprocessed.empty()) {
    save_last_stream_ordering_and_success(cur_max);
    return;
  }

  std::optional<std::int64_t> soonest_due_at;

  for (const auto& push_action : unprocessed) {
    const std::int64_t received_at = push_action.received_ts.value_or(0);
    const std::int64_t notif_ready_at = received_at + delay_before_mail_ms_;
    const std::int64_t room_ready_at = room_ready_to_notify_at(push_action.room_id);
    const std::int64_t should_notify_at = std::max(notif_ready_at, room_ready_at);

    if (should_notify_at <= clock_->time_msec()) {
      EmailReason reason;
      reason.room_id = push_action.room_id;
      reason.now = clock_->time_msec();
      reason.received_at = received_at;
      reason.delay_before_mail_ms = delay_before_mail_ms_;
      reason.last_sent_ts = get_room_last_sent_ts(push_action.room_id);
      reason.throttle_ms = get_room_throttle_ms(push_action.room_id);

      send_notification(unprocessed, reason);

      std::int64_t max_seen_ordering = unprocessed.front().stream_ordering;
      for (const auto& ea : unprocessed) {
        max_seen_ordering = std::max(max_seen_ordering, ea.stream_ordering);
      }
      save_last_stream_ordering_and_success(max_seen_ordering);

      for (const auto& ea : unprocessed) {
        sent_notif_update_throttle(ea.room_id, ea);
      }
      break;
    }

    if (!soonest_due_at.has_value() || should_notify_at < *soonest_due_at) {
      soonest_due_at = should_notify_at;
    }

    std::shared_ptr<pcp::util::DelayedCall> prev_call;
    {
      std::lock_guard<std::mutex> lock(state_mutex_);
      prev_call = std::move(timed_call_);
      timed_call_.reset();
    }
    if (prev_call) {
      try {
        prev_call->cancel();
      } catch (const std::logic_error&) {
      }
    }
  }

  if (soonest_due_at.has_value()) {
    const double delay = seconds_until(*soonest_due_at);
    std::weak_ptr<Pusher> weak_self = weak_from_this();
    auto call = clock_->call_later(delay, [weak_self]() {
      if (auto base = weak_self.lock()) {
        static_cast<EmailPusher*>(base.get())->on_timer();
      }
    });
    std::lock_guard<std::mutex> lock(state_mutex_);
    timed_call_ = std::move(call);
  }
}

void EmailPusher::save_last_stream_ordering_and_success(
    std::int64_t last_stream_ordering) {
  last_stream_ordering_.store(last_stream_ordering, std::memory_order_release);
  const bool pusher_still_exists =
      store_->update_pusher_last_stream_ordering_and_success(
          app_id_, email_, user_id_, last_stream_ordering, clock_->time_msec());
  if (!pusher_still_exists) {
    on_stop();
  }
}

double EmailPusher::seconds_until(std::int64_t ts_msec) const {
  const double secs =
      static_cast<double>(ts_msec - clock_->time_msec()) / 1000.0;
  return std::max(secs, 0.0);
}

std::int64_t EmailPusher::get_room_throttle_ms(std::string_view room_id) const {
  std::lock_guard<std::mutex> lock(state_mutex_);
  const auto it = throttle_params_.find(std::string(room_id));
  return (it != throttle_params_.end()) ? it->second.throttle_ms : 0;
}

std::int64_t EmailPusher::get_room_last_sent_ts(std::string_view room_id) const {
  std::lock_guard<std::mutex> lock(state_mutex_);
  const auto it = throttle_params_.find(std::string(room_id));
  return (it != throttle_params_.end()) ? it->second.last_sent_ts : 0;
}

std::int64_t EmailPusher::room_ready_to_notify_at(std::string_view room_id) const {
  std::lock_guard<std::mutex> lock(state_mutex_);
  const auto it = throttle_params_.find(std::string(room_id));
  if (it == throttle_params_.end()) {
    return 0;
  }
  return it->second.last_sent_ts + it->second.throttle_ms;
}

void EmailPusher::sent_notif_update_throttle(
    const std::string& room_id, const EmailPushAction& notified_push_action) {
  const auto time_of_previous_notifs =
      store_->get_time_of_last_push_action_before(
          notified_push_action.stream_ordering);
  const auto time_of_this_notifs = notified_push_action.received_ts;

  std::int64_t gap = 0;
  if (time_of_previous_notifs.has_value() && time_of_this_notifs.has_value()) {
    gap = *time_of_this_notifs - *time_of_previous_notifs;
  }

  const std::int64_t current_throttle_ms = get_room_throttle_ms(room_id);
  std::int64_t new_throttle_ms = delay_before_mail_ms_;
  if (gap > THROTTLE_RESET_AFTER_MS) {
    new_throttle_ms = delay_before_mail_ms_;
  } else if (current_throttle_ms == 0) {
    new_throttle_ms = delay_before_mail_ms_;
  } else {
    new_throttle_ms =
        std::min(current_throttle_ms * THROTTLE_MULTIPLIER, THROTTLE_MAX_MS);
  }

  const ThrottleParams updated{clock_->time_msec(), new_throttle_ms};
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    throttle_params_[room_id] = updated;
  }
  if (pusher_id_.has_value()) {
    store_->set_throttle_params(*pusher_id_, room_id, updated);
  }
}

void EmailPusher::send_notification(
    const std::vector<EmailPushAction>& push_actions, EmailReason reason) {
  email_pusher_logger()->infof("Sending notif email for user %s", user_id_.c_str());
  mailer_->send_notification_mail(
      app_id_, user_id_, email_, push_actions, std::move(reason));
}

// ============================================================================
// PusherFactory (перевод synapse/push/pusher.py)
// ============================================================================

pcp::metrics::Gauge& synapse_pushers_gauge() {
  static pcp::metrics::Gauge gauge(
      "synapse_pushers",
      "Number of active synapse pushers",
      {"kind", "app_id", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

PusherFactory::PusherFactory(
    const pcp::config::HomeServerConfig& config,
    std::shared_ptr<PusherStore> store,
    pcp::util::Clock& clock,
    std::shared_ptr<PushHttpClient> http_client,
    std::shared_ptr<SendEmailHandler> send_email_handler,
    std::shared_ptr<pcp::util::MacaroonGenerator> macaroon_gen,
    RemovePusherCallback remove_pusher_cb,
    BackgroundTaskRunner bg_runner)
    : http_options_(HttpPusherOptions::from_homeserver_config(config)),
      mailer_config_(MailerConfig::from_homeserver_config(config)),
      email_enable_notifs_(config.email.email_enable_notifs),
      default_email_app_name_(config.email.email_app_name),
      notif_delay_before_mail_ms_(config.email.notif_delay_before_mail_ms),
      notif_template_html_(config.email.email_notif_template_html),
      notif_template_text_(config.email.email_notif_template_text),
      store_(std::move(store)),
      clock_(&clock),
      http_client_(std::move(http_client)),
      send_email_handler_(std::move(send_email_handler)),
      macaroon_gen_(std::move(macaroon_gen)),
      remove_pusher_cb_(std::move(remove_pusher_cb)),
      bg_runner_(std::move(bg_runner)) {
  if (!http_client_) {
    http_client_ = std::make_shared<BlocklistedHttpPushClient>(
        config.server.ip_range_blocklist, config.server.ip_range_allowlist);
  }
  if (!send_email_handler_) {
    send_email_handler_ = std::make_shared<SendEmailHandler>(config);
  }

  pusher_types_["http"] = [this](const PusherConfig& cfg) -> std::shared_ptr<Pusher> {
    RemovePusherCallback remove_cb;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      remove_cb = remove_pusher_cb_;
    }
    return std::make_shared<HttpPusher>(
        http_options_,
        cfg,
        store_,
        *clock_,
        http_client_,
        std::move(remove_cb),
        bg_runner_);
  };

  pusher_logger()->infof(
      "email enable notifs: %s", email_enable_notifs_ ? "true" : "false");
  if (email_enable_notifs_) {
    pusher_types_["email"] = [this](const PusherConfig& cfg) -> std::shared_ptr<Pusher> {
      return create_email_pusher(cfg);
    };
    pusher_logger()->info("defined email pusher type");
  }
}

std::shared_ptr<Pusher> PusherFactory::create_pusher(
    const PusherConfig& pusher_config) {
  CustomPusherCreator creator;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = pusher_types_.find(pusher_config.kind);
    if (it == pusher_types_.end()) {
      return nullptr;
    }
    creator = it->second;
  }
  pusher_logger()->debugf(
      "creating %s pusher for user=%s app_id=%s",
      pusher_config.kind.c_str(),
      pusher_config.user_name.c_str(),
      pusher_config.app_id.c_str());
  return creator(pusher_config);
}

void PusherFactory::register_pusher_type(
    std::string kind, CustomPusherCreator creator) {
  std::lock_guard<std::mutex> lock(mutex_);
  pusher_types_[std::move(kind)] = std::move(creator);
}

void PusherFactory::set_remove_pusher_callback(RemovePusherCallback cb) {
  std::lock_guard<std::mutex> lock(mutex_);
  remove_pusher_cb_ = std::move(cb);
}

std::string PusherFactory::app_name_from_pusherdict(
    const PusherConfig& pusher_config) const {
  if (pusher_config.data.has_value() && pusher_config.data->is_object()) {
    const auto it = pusher_config.data->find("brand");
    if (it != pusher_config.data->end() && it->is_string()) {
      return it->get<std::string>();
    }
  }
  return default_email_app_name_;
}

std::shared_ptr<EmailPusher> PusherFactory::create_email_pusher(
    const PusherConfig& pusher_config) {
  const std::string app_name = app_name_from_pusherdict(pusher_config);
  std::shared_ptr<Mailer> mailer;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = mailers_.find(app_name);
    if (it != mailers_.end()) {
      mailer = it->second;
    } else {
      mailer = std::make_shared<Mailer>(
          mailer_config_,
          app_name,
          notif_template_html_,
          notif_template_text_,
          store_,
          send_email_handler_,
          macaroon_gen_);
      mailers_[app_name] = mailer;
    }
  }
  return std::make_shared<EmailPusher>(
      mailer_config_.server_name,
      notif_delay_before_mail_ms_,
      pusher_config,
      store_,
      *clock_,
      std::move(mailer),
      bg_runner_);
}

// ============================================================================
// PusherPool (перевод synapse/push/pusherpool.py)
// ============================================================================

PusherPool::PusherPool(
    const pcp::config::HomeServerConfig& config,
    std::shared_ptr<PusherStore> store,
    pcp::util::Clock& clock,
    std::shared_ptr<PushHttpClient> http_client,
    std::shared_ptr<SendEmailHandler> send_email_handler,
    std::shared_ptr<pcp::util::MacaroonGenerator> macaroon_gen,
    PusherPoolReplicationClients replication_clients,
    BackgroundTaskRunner bg_runner)
    : server_name_(config.server.server_name),
      instance_name_(config.worker.instance_name),
      pusher_shard_config_(config.worker.pusher_shard_config),
      store_(std::move(store)),
      clock_(&clock),
      replication_clients_(std::move(replication_clients)),
      bg_runner_(std::move(bg_runner)),
      last_room_stream_id_seen_(
          store_ ? store_->get_room_max_stream_ordering() : 0) {
  should_start_pushers_ =
      std::find(pusher_shard_config_.instances.begin(),
                pusher_shard_config_.instances.end(),
                instance_name_) != pusher_shard_config_.instances.end();

  auto remove_cb = [this](const std::string& app_id,
                          const std::string& pushkey,
                          const std::string& user_id) {
    this->remove_pusher(app_id, pushkey, user_id);
  };

  pusher_factory_ = std::make_unique<PusherFactory>(
      config,
      store_,
      clock,
      std::move(http_client),
      std::move(send_email_handler),
      std::move(macaroon_gen),
      std::move(remove_cb),
      bg_runner_);
}

PusherPool::~PusherPool() {
  try {
    stop_all();
  } catch (...) {
  }
}

void PusherPool::start() {
  if (!should_start_pushers_) {
    pool_logger()->info("Not starting pushers because they are disabled in the config");
    return;
  }
  run_bg_task(bg_runner_, "start_pushers", server_name_, [this]() {
    start_pushers();
  });
}

std::shared_ptr<Pusher> PusherPool::add_or_update_pusher(
    const std::string& user_id,
    const std::string& kind,
    const std::string& app_id,
    const std::string& app_display_name,
    const std::string& device_display_name,
    const std::string& pushkey,
    const std::optional<std::string>& lang,
    const pcp::Json& data,
    const std::string& profile_tag,
    bool enabled,
    std::optional<std::string> device_id) {
  if (kind == "email") {
    std::string canonical;
    try {
      canonical = pcp::util::canonicalise_email(pushkey);
    } catch (const std::invalid_argument&) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Email not found",
          pcp::api::Codes::THREEPID_NOT_FOUND);
    }
    const auto email_owner = store_->get_user_id_by_threepid("email", canonical);
    if (!email_owner.has_value() || *email_owner != user_id) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Email not found",
          pcp::api::Codes::THREEPID_NOT_FOUND);
    }
  }

  const std::int64_t time_now_msec = clock_->time_msec();
  const std::int64_t last_stream_ordering = store_->get_room_max_stream_ordering();

  // Сохраняем device_id и access_token существующего pusher при обновлении.
  std::optional<std::int64_t> access_token_id;
  const auto existing_config =
      get_pusher_config_for_user_by_app_id_and_pushkey(user_id, app_id, pushkey);
  if (existing_config.has_value()) {
    device_id = existing_config->device_id;
    access_token_id = existing_config->access_token;
  }

  PusherConfig candidate;
  candidate.id = std::nullopt;
  candidate.user_name = user_id;
  candidate.profile_tag = profile_tag;
  candidate.kind = kind;
  candidate.app_id = app_id;
  candidate.app_display_name = app_display_name;
  candidate.device_display_name = device_display_name;
  candidate.pushkey = pushkey;
  candidate.ts = time_now_msec;
  candidate.lang = lang;
  candidate.data = data;
  candidate.last_stream_ordering = last_stream_ordering;
  candidate.last_success = std::nullopt;
  candidate.failing_since = std::nullopt;
  candidate.enabled = enabled;
  candidate.device_id = device_id;
  candidate.access_token = access_token_id;

  // Валидируем конфигурацию созданием пробного экземпляра до записи в БД.
  (void)pusher_factory_->create_pusher(candidate);

  store_->add_pusher(candidate);
  return process_pusher_change_by_id(app_id, pushkey, user_id);
}

void PusherPool::remove_pushers_by_app_id_and_pushkey_not_user(
    const std::string& app_id,
    const std::string& pushkey,
    const std::string& not_user_id) {
  const auto to_remove =
      store_->get_pushers_by_app_id_and_pushkey(app_id, pushkey);
  for (const auto& p : to_remove) {
    if (p.user_name != not_user_id) {
      pool_logger()->infof(
          "Removing pusher for app id %s, pushkey %s, user %s",
          app_id.c_str(),
          pushkey.c_str(),
          p.user_name.c_str());
      remove_pusher(p.app_id, p.pushkey, p.user_name);
    }
  }
}

void PusherPool::remove_pushers_by_access_tokens(
    const std::string& user_id,
    const std::vector<std::int64_t>& access_tokens) {
  const std::unordered_set<std::int64_t> tokens(
      access_tokens.begin(), access_tokens.end());
  for (const auto& p : store_->get_pushers_by_user_id(user_id)) {
    if (p.access_token.has_value() && tokens.contains(*p.access_token)) {
      pool_logger()->infof(
          "Removing pusher for app id %s, pushkey %s, user %s",
          p.app_id.c_str(),
          p.pushkey.c_str(),
          p.user_name.c_str());
      remove_pusher(p.app_id, p.pushkey, p.user_name);
    }
  }
}

void PusherPool::remove_pushers_by_devices(
    const std::string& user_id,
    const pcp::types::StrCollection& devices) {
  const std::unordered_set<std::string> device_ids(
      devices.begin(), devices.end());
  for (const auto& p : store_->get_pushers_by_user_id(user_id)) {
    if (p.device_id.has_value() && device_ids.contains(*p.device_id)) {
      pool_logger()->infof(
          "Removing pusher for app id %s, pushkey %s, user %s",
          p.app_id.c_str(),
          p.pushkey.c_str(),
          p.user_name.c_str());
      remove_pusher(p.app_id, p.pushkey, p.user_name);
    }
  }
}

void PusherPool::on_new_notifications(const pcp::types::RoomStreamToken& max_token) {
  {
    std::lock_guard<std::mutex> lock(pushers_mutex_);
    if (pushers_.empty()) {
      return;
    }
  }

  const std::int64_t max_stream_id = max_token.stream;
  if (max_stream_id < last_room_stream_id_seen_.load(std::memory_order_acquire)) {
    return;
  }

  run_bg_task(
      bg_runner_, "on_new_notifications", server_name_, [this, max_token]() {
        on_new_notifications_bg(max_token);
      });
}

void PusherPool::on_new_notifications_bg(
    const pcp::types::RoomStreamToken& max_token) {
  const std::int64_t max_stream_id = max_token.stream;
  const std::int64_t prev_stream_id =
      last_room_stream_id_seen_.exchange(max_stream_id, std::memory_order_acq_rel);

  try {
    const auto users_affected =
        store_->get_push_action_users_in_range(prev_stream_id, max_stream_id);
    for (const auto& u : users_affected) {
      if (store_->is_user_expired(u)) {
        continue;
      }

      std::vector<std::shared_ptr<Pusher>> user_pushers;
      {
        std::lock_guard<std::mutex> lock(pushers_mutex_);
        const auto it = pushers_.find(u);
        if (it != pushers_.end()) {
          user_pushers.reserve(it->second.size());
          for (const auto& entry : it->second) {
            user_pushers.push_back(entry.second);
          }
        }
      }
      for (const auto& p : user_pushers) {
        p->on_new_notifications(max_token);
      }
    }
  } catch (const std::exception&) {
    pool_logger()->exception("Exception in pusher on_new_notifications");
  }
}

void PusherPool::on_new_receipts(const pcp::types::StrCollection& users_affected) {
  {
    std::lock_guard<std::mutex> lock(pushers_mutex_);
    if (pushers_.empty()) {
      return;
    }
  }

  try {
    for (const auto& u : users_affected) {
      if (store_->is_user_expired(u)) {
        continue;
      }
      std::vector<std::shared_ptr<Pusher>> user_pushers;
      {
        std::lock_guard<std::mutex> lock(pushers_mutex_);
        const auto it = pushers_.find(u);
        if (it != pushers_.end()) {
          user_pushers.reserve(it->second.size());
          for (const auto& entry : it->second) {
            user_pushers.push_back(entry.second);
          }
        }
      }
      for (const auto& p : user_pushers) {
        p->on_new_receipts();
      }
    }
  } catch (const std::exception&) {
    pool_logger()->exception("Exception in pusher on_new_receipts");
  }
}

std::optional<PusherConfig>
PusherPool::get_pusher_config_for_user_by_app_id_and_pushkey(
    const std::string& user_id,
    const std::string& app_id,
    const std::string& pushkey) {
  const auto resultlist =
      store_->get_pushers_by_app_id_and_pushkey(app_id, pushkey);
  std::optional<PusherConfig> pusher_config;
  for (const auto& r : resultlist) {
    if (r.user_name == user_id) {
      pusher_config = r;
    }
  }
  return pusher_config;
}

std::shared_ptr<Pusher> PusherPool::process_pusher_change_by_id(
    const std::string& app_id,
    const std::string& pushkey,
    const std::string& user_id) {
  if (!should_start_pushers_) {
    return nullptr;
  }
  if (!pusher_shard_config_.should_handle(instance_name_, user_id)) {
    return nullptr;
  }

  const auto pusher_config =
      get_pusher_config_for_user_by_app_id_and_pushkey(user_id, app_id, pushkey);

  if (pusher_config.has_value() && !pusher_config->enabled) {
    maybe_stop_pusher(app_id, pushkey, user_id);
    return nullptr;
  }

  if (pusher_config.has_value()) {
    return start_pusher(*pusher_config);
  }
  return nullptr;
}

void PusherPool::start_pushers() {
  const auto pushers = store_->get_enabled_pushers();
  for (const auto& cfg : pushers) {
    (void)start_pusher(cfg);
  }
  pool_logger()->info("Started pushers");
}

std::shared_ptr<Pusher> PusherPool::start_pusher(const PusherConfig& pusher_config) {
  if (!pusher_shard_config_.should_handle(
          instance_name_, pusher_config.user_name)) {
    return nullptr;
  }

  std::shared_ptr<Pusher> pusher;
  try {
    pusher = pusher_factory_->create_pusher(pusher_config);
  } catch (const PusherConfigException& e) {
    pool_logger()->warningf(
        "Pusher incorrectly configured id=%lld, user=%s, appid=%s, pushkey=%s: %s",
        static_cast<long long>(pusher_config.id.value_or(-1)),
        pusher_config.user_name.c_str(),
        pusher_config.app_id.c_str(),
        pusher_config.pushkey.c_str(),
        e.what());
    return nullptr;
  } catch (const std::exception&) {
    pool_logger()->exception(
        "Couldn't start pusher id " +
        std::to_string(pusher_config.id.value_or(-1)) + ": caught Exception");
    return nullptr;
  }

  if (!pusher) {
    return nullptr;
  }

  const std::string appid_pushkey = pusher->app_id() + ":" + pusher->pushkey();
  std::shared_ptr<Pusher> previous_pusher;
  {
    std::lock_guard<std::mutex> lock(pushers_mutex_);
    auto& byuser = pushers_[pusher->user_id()];
    if (const auto it = byuser.find(appid_pushkey); it != byuser.end()) {
      previous_pusher = std::move(it->second);
    }
    byuser[appid_pushkey] = pusher;
  }

  if (previous_pusher) {
    previous_pusher->on_stop();
    synapse_pushers_gauge()
        .labels(pcp::metrics::LabelMap{
            {"kind", std::string(previous_pusher->pusher_kind_name())},
            {"app_id", previous_pusher->app_id()},
            {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name_}})
        .dec();
  }

  synapse_pushers_gauge()
      .labels(pcp::metrics::LabelMap{
          {"kind", std::string(pusher->pusher_kind_name())},
          {"app_id", pusher->app_id()},
          {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name_}})
      .inc();

  pool_logger()->infof(
      "Starting pusher %s / %s",
      pusher->user_id().c_str(),
      appid_pushkey.c_str());

  const std::int64_t last_ordering = pusher->last_stream_ordering();
  bool have_notifs = true;
  if (last_ordering != 0) {
    have_notifs = store_->get_if_maybe_push_in_range_for_user(
        pusher->user_id(), last_ordering);
  }
  pusher->on_started(have_notifs);
  return pusher;
}

void PusherPool::remove_pusher(
    const std::string& app_id,
    const std::string& pushkey,
    const std::string& user_id) {
  maybe_stop_pusher(app_id, pushkey, user_id);

  if (replication_clients_.remove_pusher) {
    replication_clients_.remove_pusher(app_id, pushkey, user_id);
  } else {
    store_->delete_pusher_by_app_id_pushkey_user_id(app_id, pushkey, user_id);
  }
}

void PusherPool::delete_all_pushers_for_user(const std::string& user_id) {
  if (replication_clients_.delete_all_pushers_for_user) {
    replication_clients_.delete_all_pushers_for_user(user_id);
  } else {
    store_->delete_all_pushers_for_user(user_id);
  }
}

void PusherPool::maybe_stop_pusher(
    const std::string& app_id,
    const std::string& pushkey,
    const std::string& user_id) {
  const std::string appid_pushkey = app_id + ":" + pushkey;
  std::shared_ptr<Pusher> stopped_pusher;

  {
    std::lock_guard<std::mutex> lock(pushers_mutex_);
    const auto user_it = pushers_.find(user_id);
    if (user_it != pushers_.end()) {
      const auto p_it = user_it->second.find(appid_pushkey);
      if (p_it != user_it->second.end()) {
        stopped_pusher = std::move(p_it->second);
        user_it->second.erase(p_it);
        if (user_it->second.empty()) {
          pushers_.erase(user_it);
        }
      }
    }
  }

  if (stopped_pusher) {
    pool_logger()->infof(
        "Stopping pusher %s / %s", user_id.c_str(), appid_pushkey.c_str());
    stopped_pusher->on_stop();
    synapse_pushers_gauge()
        .labels(pcp::metrics::LabelMap{
            {"kind", std::string(stopped_pusher->pusher_kind_name())},
            {"app_id", stopped_pusher->app_id()},
            {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name_}})
        .dec();
  }
}

void PusherPool::stop_all() {
  std::vector<std::shared_ptr<Pusher>> all_pushers;
  {
    std::lock_guard<std::mutex> lock(pushers_mutex_);
    for (auto& user_entry : pushers_) {
      for (auto& key_entry : user_entry.second) {
        all_pushers.push_back(std::move(key_entry.second));
      }
    }
    pushers_.clear();
  }

  for (const auto& p : all_pushers) {
    p->on_stop();
    synapse_pushers_gauge()
        .labels(pcp::metrics::LabelMap{
            {"kind", std::string(p->pusher_kind_name())},
            {"app_id", p->app_id()},
            {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name_}})
        .dec();
  }
}

std::size_t PusherPool::active_pusher_count() const {
  std::lock_guard<std::mutex> lock(pushers_mutex_);
  std::size_t count = 0;
  for (const auto& user_entry : pushers_) {
    count += user_entry.second.size();
  }
  return count;
}

}  // namespace pcp::push
