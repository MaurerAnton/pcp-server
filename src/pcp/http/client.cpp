#include "pcp/http/client.hpp"

#include "pcp/api/urls.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/stringutils.hpp"
#include "pcp/version.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <random>
#include <regex>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <zlib.h>

#ifdef PCP_HAS_CURL
#include <curl/curl.h>
#endif

namespace pcp::http {

namespace {

inline constexpr std::size_t kMaxHttpHeaderBytes = 64 * 1024;
inline constexpr std::size_t kMaxHttpHeaderLines = 512;
inline constexpr std::size_t kIoBufferSize = 16 * 1024;
inline constexpr std::size_t kMaxZlibDecompressedChunk = 64 * 1024;

std::shared_ptr<pcp::logging::Logger> client_logger() {
  return pcp::logging::get_logger("synapse.http.client");
}

std::shared_ptr<pcp::logging::Logger> proxy_agent_logger() {
  return pcp::logging::get_logger("synapse.http.proxyagent");
}

std::shared_ptr<pcp::logging::Logger> connect_proxy_logger() {
  return pcp::logging::get_logger("synapse.http.connectproxyclient");
}

std::shared_ptr<pcp::logging::Logger> proxy_logger() {
  return pcp::logging::get_logger("synapse.http.proxy");
}

std::shared_ptr<pcp::logging::Logger> appservice_proxy_logger() {
  return pcp::logging::get_logger("synapse.http.appservice_proxy");
}

std::string trim_ascii(std::string_view sv) {
  std::size_t start = 0;
  while (start < sv.size() &&
         (sv[start] == ' ' || sv[start] == '\t' || sv[start] == '\r' || sv[start] == '\n')) {
    ++start;
  }
  std::size_t end = sv.size();
  while (end > start &&
         (sv[end - 1] == ' ' || sv[end - 1] == '\t' || sv[end - 1] == '\r' || sv[end - 1] == '\n')) {
    --end;
  }
  return std::string(sv.substr(start, end - start));
}

std::string to_lower_ascii_str(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s) {
    out.push_back(static_cast<char>(std::tolower(c)));
  }
  return out;
}

std::string to_upper_ascii_str(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s) {
    out.push_back(static_cast<char>(std::toupper(c)));
  }
  return out;
}

std::string base64_encode_standard_padded(std::string_view input) {
  if (input.empty()) {
    return "";
  }
  const std::size_t out_len = 4 * ((input.size() + 2) / 3);
  std::string out(out_len, '\0');
  const int written = EVP_EncodeBlock(
      reinterpret_cast<unsigned char*>(out.data()),
      reinterpret_cast<const unsigned char*>(input.data()),
      static_cast<int>(input.size()));
  if (written < 0) {
    throw std::runtime_error("EVP_EncodeBlock failed");
  }
  out.resize(static_cast<std::size_t>(written));
  return out;
}

int hex_digit_value(char c) noexcept {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return 10 + (c - 'a');
  }
  if (c >= 'A' && c <= 'F') {
    return 10 + (c - 'A');
  }
  return -1;
}

std::string percent_decode_once(std::string_view input) {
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

std::string percent_decode_plus(std::string_view input) {
  std::string replaced;
  replaced.reserve(input.size());
  for (char c : input) {
    replaced.push_back(c == '+' ? ' ' : c);
  }
  return percent_decode_once(replaced);
}

std::string regex_escape_ecmascript(std::string_view text) {
  static constexpr std::string_view kSpecial = R"(\.^$|()[]{}*+?)";
  std::string out;
  out.reserve(text.size() * 2);
  for (char c : text) {
    if (kSpecial.find(c) != std::string_view::npos) {
      out.push_back('\\');
    }
    out.push_back(c);
  }
  return out;
}

std::string openssl_error_string() {
  std::string msg;
  unsigned long err = 0;
  char buf[256];
  while ((err = ERR_get_error()) != 0) {
    ERR_error_string_n(err, buf, sizeof(buf));
    if (!msg.empty()) {
      msg += "; ";
    }
    msg += buf;
  }
  return msg.empty() ? "unknown OpenSSL error" : msg;
}

int remaining_poll_timeout_ms(std::chrono::steady_clock::time_point deadline) {
  const auto now = std::chrono::steady_clock::now();
  if (now >= deadline) {
    return 0;
  }
  const auto ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
  if (ms <= 0) {
    return 1;
  }
  if (ms > std::numeric_limits<int>::max()) {
    return std::numeric_limits<int>::max();
  }
  return static_cast<int>(ms);
}

void set_socket_nonblocking(int fd) {
  const int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags < 0) {
    throw ConnectionFailedError(
        std::string("fcntl(F_GETFL) failed: ") + std::strerror(errno), errno);
  }
  if (::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
    throw ConnectionFailedError(
        std::string("fcntl(F_SETFL, O_NONBLOCK) failed: ") + std::strerror(errno), errno);
  }
}

void disable_sigpipe_on_socket(int fd) noexcept {
#ifdef SO_NOSIGPIPE
  int one = 1;
  ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#else
  (void)fd;
#endif
}

bool wait_for_fd(int fd,
                 short events,
                 std::chrono::steady_clock::time_point deadline) {
  while (true) {
    const int timeout_ms = remaining_poll_timeout_ms(deadline);
    if (timeout_ms == 0) {
      return false;
    }
    ::pollfd pfd{};
    pfd.fd = fd;
    pfd.events = events;
    const int rc = ::poll(&pfd, 1, timeout_ms);
    if (rc > 0) {
      return true;
    }
    if (rc == 0) {
      return false;
    }
    if (errno == EINTR) {
      continue;
    }
    throw ConnectionFailedError(
        std::string("poll() failed: ") + std::strerror(errno), errno);
  }
}

bool constant_time_equals(std::string_view a, std::string_view b) noexcept {
  if (a.size() != b.size()) {
    return false;
  }
  unsigned char diff = 0;
  for (std::size_t i = 0; i < a.size(); ++i) {
    diff |= static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i]);
  }
  return diff == 0;
}

// Проверяет, содержит ли заголовок указанный токен (без учёта регистра, через запятую).
bool header_contains_token(const Headers& headers,
                           std::string_view header_name,
                           std::string_view token_lower) {
  const auto vals = headers.get_raw_headers(header_name);
  if (!vals.has_value()) {
    return false;
  }
  for (const auto& raw : *vals) {
    std::size_t pos = 0;
    while (pos <= raw.size()) {
      const std::size_t comma = raw.find(',', pos);
      const std::size_t len = (comma == std::string::npos) ? (raw.size() - pos) : (comma - pos);
      if (to_lower_ascii_str(trim_ascii(std::string_view(raw).substr(pos, len))) == token_lower) {
        return true;
      }
      if (comma == std::string::npos) {
        break;
      }
      pos = comma + 1;
    }
  }
  return false;
}

// Распаковщик gzip / deflate потоково через zlib.
class ZlibStreamDecompressor {
 public:
  explicit ZlibStreamDecompressor(bool is_gzip) : is_gzip_(is_gzip) {
    init_stream(is_gzip ? (16 + MAX_WBITS) : MAX_WBITS);
  }

  ~ZlibStreamDecompressor() noexcept {
    if (initialized_) {
      inflateEnd(&zs_);
    }
  }

  ZlibStreamDecompressor(const ZlibStreamDecompressor&) = delete;
  ZlibStreamDecompressor& operator=(const ZlibStreamDecompressor&) = delete;

  void feed(std::string_view compressed,
            const std::function<void(std::string_view)>& emit) {
    if (compressed.empty()) {
      return;
    }
    zs_.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(compressed.data()));
    zs_.avail_in = static_cast<uInt>(compressed.size());

    std::array<char, kMaxZlibDecompressedChunk> out_buf{};
    while (zs_.avail_in > 0) {
      zs_.next_out = reinterpret_cast<Bytef*>(out_buf.data());
      zs_.avail_out = static_cast<uInt>(out_buf.size());

      const int rc = inflate(&zs_, Z_NO_FLUSH);
      if (rc == Z_DATA_ERROR && !is_gzip_ && !tried_raw_deflate_ && !produced_any_) {
        // Некоторые HTTP-серверы отправляют raw deflate (RFC 1951) вместо zlib-обёртки (RFC 1950).
        tried_raw_deflate_ = true;
        inflateEnd(&zs_);
        initialized_ = false;
        init_stream(-MAX_WBITS);
        zs_.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(compressed.data()));
        zs_.avail_in = static_cast<uInt>(compressed.size());
        continue;
      }
      if (rc != Z_OK && rc != Z_STREAM_END && rc != Z_BUF_ERROR) {
        throw ResponseFailedError("Failed to decompress HTTP response body (zlib error " +
                                  std::to_string(rc) + ")");
      }
      const std::size_t produced = out_buf.size() - static_cast<std::size_t>(zs_.avail_out);
      if (produced > 0) {
        produced_any_ = true;
        emit(std::string_view(out_buf.data(), produced));
      }
      if (rc == Z_STREAM_END) {
        stream_ended_ = true;
        break;
      }
      if (rc == Z_BUF_ERROR && produced == 0) {
        break;
      }
    }
  }

  void finish(const std::function<void(std::string_view)>& emit) {
    if (stream_ended_) {
      return;
    }
    std::array<char, kMaxZlibDecompressedChunk> out_buf{};
    zs_.next_in = nullptr;
    zs_.avail_in = 0;
    while (true) {
      zs_.next_out = reinterpret_cast<Bytef*>(out_buf.data());
      zs_.avail_out = static_cast<uInt>(out_buf.size());
      const int rc = inflate(&zs_, Z_FINISH);
      const std::size_t produced = out_buf.size() - static_cast<std::size_t>(zs_.avail_out);
      if (produced > 0) {
        emit(std::string_view(out_buf.data(), produced));
      }
      if (rc == Z_STREAM_END || rc == Z_BUF_ERROR || produced == 0) {
        break;
      }
      if (rc != Z_OK) {
        throw ResponseFailedError("Truncated or corrupt compressed HTTP response body");
      }
    }
  }

 private:
  void init_stream(int window_bits) {
    std::memset(&zs_, 0, sizeof(zs_));
    const int rc = inflateInit2(&zs_, window_bits);
    if (rc != Z_OK) {
      throw ResponseFailedError("inflateInit2 failed with code " + std::to_string(rc));
    }
    initialized_ = true;
  }

  z_stream zs_{};
  bool is_gzip_ = true;
  bool initialized_ = false;
  bool tried_raw_deflate_ = false;
  bool produced_any_ = false;
  bool stream_ended_ = false;
};

#ifdef PCP_HAS_CURL
void ensure_curl_global_init() {
  static std::once_flag flag;
  std::call_once(flag, []() { curl_global_init(CURL_GLOBAL_DEFAULT); });
}

struct CurlWriteContext {
  HttpClientResponse* response = nullptr;
  const HttpRequestOptions* options = nullptr;
  std::size_t received_bytes = 0;
  bool headers_delivered = false;
  bool status_line_seen = false;
  std::exception_ptr error;
};

std::size_t curl_header_cb(char* ptr, std::size_t size, std::size_t nmemb, void* userdata) {
  const std::size_t total = size * nmemb;
  auto* ctx = static_cast<CurlWriteContext*>(userdata);
  if (ctx->error) {
    return 0;
  }
  try {
    std::string line(ptr, total);
    while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) {
      line.pop_back();
    }
    if (line.empty()) {
      // Пустая строка завершает блок заголовков; пропускаем 1xx промежуточные статусы.
      if (ctx->response->code >= 100 && ctx->response->code < 200) {
        ctx->response->headers = Headers{};
        ctx->response->code = 0;
        ctx->response->phrase.clear();
        ctx->status_line_seen = false;
        return total;
      }
      if (ctx->status_line_seen && !ctx->headers_delivered) {
        ctx->headers_delivered = true;
        if (auto cl = ctx->response->headers.get_first_header("Content-Length"); cl.has_value()) {
          std::int64_t parsed_len = -1;
          const std::string trimmed = trim_ascii(*cl);
          auto [p, ec] = std::from_chars(trimmed.data(), trimmed.data() + trimmed.size(), parsed_len);
          if (ec == std::errc{} && p == trimmed.data() + trimmed.size() && parsed_len >= 0) {
            ctx->response->length = parsed_len;
          }
        }
        if (ctx->options->max_response_size.has_value() && ctx->response->length.has_value() &&
            *ctx->response->length >= 0 &&
            static_cast<std::size_t>(*ctx->response->length) > *ctx->options->max_response_size) {
          throw BodyExceededMaxSize();
        }
        if (ctx->options->on_headers) {
          ctx->options->on_headers(*ctx->response);
        }
      }
      return total;
    }

    if (line.starts_with("HTTP/")) {
      ctx->response->headers = Headers{};
      ctx->status_line_seen = true;
      const std::size_t sp1 = line.find(' ');
      if (sp1 != std::string::npos) {
        ctx->response->version = line.substr(0, sp1);
        const std::size_t code_start = line.find_first_not_of(' ', sp1);
        if (code_start != std::string::npos) {
          const std::size_t sp2 = line.find(' ', code_start);
          const std::string code_str = (sp2 == std::string::npos)
                                           ? line.substr(code_start)
                                           : line.substr(code_start, sp2 - code_start);
          int code_val = 0;
          auto [p, ec] =
              std::from_chars(code_str.data(), code_str.data() + code_str.size(), code_val);
          if (ec == std::errc{} && p == code_str.data() + code_str.size()) {
            ctx->response->code = code_val;
          }
          if (sp2 != std::string::npos) {
            ctx->response->phrase = trim_ascii(line.substr(sp2 + 1));
          } else {
            ctx->response->phrase = std::string(pcp::api::http_status_reason(code_val));
          }
        }
      }
      return total;
    }

    const std::size_t colon = line.find(':');
    if (colon != std::string::npos) {
      const std::string name = trim_ascii(std::string_view(line).substr(0, colon));
      const std::string val = trim_ascii(std::string_view(line).substr(colon + 1));
      if (!name.empty()) {
        ctx->response->headers.add_raw_header(name, val);
      }
    }
  } catch (...) {
    ctx->error = std::current_exception();
    return 0;
  }
  return total;
}

std::size_t curl_write_cb(char* ptr, std::size_t size, std::size_t nmemb, void* userdata) {
  const std::size_t total = size * nmemb;
  auto* ctx = static_cast<CurlWriteContext*>(userdata);
  if (ctx->error) {
    return 0;
  }
  try {
    const std::string_view chunk(ptr, total);
    if (ctx->options->on_body_chunk) {
      ctx->options->on_body_chunk(chunk);
    } else {
      ctx->response->body.append(chunk.data(), chunk.size());
    }
    ctx->received_bytes += total;
    if (ctx->options->max_response_size.has_value() &&
        ctx->received_bytes >= *ctx->options->max_response_size) {
      throw BodyExceededMaxSize();
    }
  } catch (...) {
    ctx->error = std::current_exception();
    return 0;
  }
  return total;
}

HttpClientResponse execute_curl_request(
    std::string_view method,
    const ParsedUri& parsed_uri,
    std::string_view full_uri,
    const Headers& headers,
    const std::optional<std::string>& body,
    const HttpRequestOptions& options,
    const BlocklistingDnsResolver& resolver,
    const std::optional<ParsedProxy>& proxy,
    bool verify_tls,
    double connect_timeout_sec) {
  ensure_curl_global_init();

  CURL* easy = curl_easy_init();
  if (easy == nullptr) {
    throw ConnectionFailedError("curl_easy_init() failed");
  }
  struct CurlGuard {
    CURL* h = nullptr;
    curl_slist* hdrs = nullptr;
    curl_slist* resolve_list = nullptr;
    ~CurlGuard() {
      if (resolve_list != nullptr) {
        curl_slist_free_all(resolve_list);
      }
      if (hdrs != nullptr) {
        curl_slist_free_all(hdrs);
      }
      if (h != nullptr) {
        curl_easy_cleanup(h);
      }
    }
  } guard{easy, nullptr, nullptr};

  HttpClientResponse response;
  response.request_method = std::string(method);
  response.request_uri = std::string(full_uri);

  CurlWriteContext ctx;
  ctx.response = &response;
  ctx.options = &options;

  const std::string uri_str(full_uri);
  const std::string method_str(method);
  curl_easy_setopt(easy, CURLOPT_URL, uri_str.c_str());
  curl_easy_setopt(easy, CURLOPT_CUSTOMREQUEST, method_str.c_str());
  curl_easy_setopt(easy, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(easy, CURLOPT_FOLLOWLOCATION, 0L);
  curl_easy_setopt(easy, CURLOPT_HEADERFUNCTION, curl_header_cb);
  curl_easy_setopt(easy, CURLOPT_HEADERDATA, &ctx);
  curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, curl_write_cb);
  curl_easy_setopt(easy, CURLOPT_WRITEDATA, &ctx);
  curl_easy_setopt(easy, CURLOPT_SSL_VERIFYPEER, verify_tls ? 1L : 0L);
  curl_easy_setopt(easy, CURLOPT_SSL_VERIFYHOST, verify_tls ? 2L : 0L);

  const long conn_ms = static_cast<long>(std::max(1.0, connect_timeout_sec * 1000.0));
  const long total_ms = static_cast<long>(std::max(1.0, options.timeout_sec * 1000.0));
  curl_easy_setopt(easy, CURLOPT_CONNECTTIMEOUT_MS, conn_ms);
  curl_easy_setopt(easy, CURLOPT_TIMEOUT_MS, total_ms);

  if (options.auto_decompress) {
    curl_easy_setopt(easy, CURLOPT_ACCEPT_ENCODING, "");
  }

  // Если прокси не используется, проверяем IP через BlocklistingDnsResolver и
  // закрепляем разрешённые адреса доменного имени через CURLOPT_RESOLVE для исключения DNS rebinding.
  if (!proxy.has_value()) {
    const auto resolved = resolver.resolve(parsed_uri.host, parsed_uri.effective_port());
    if (resolved.empty()) {
      throw DnsLookupError("No allowed addresses resolved for " + parsed_uri.host);
    }
    if (!pcp::util::IpAddress::parse(parsed_uri.host).has_value()) {
      std::string ip_list;
      for (std::size_t i = 0; i < resolved.size(); ++i) {
        if (i > 0) {
          ip_list.push_back(',');
        }
        if (resolved[i].address.is_ipv6()) {
          ip_list.push_back('[');
          ip_list += resolved[i].address.to_string();
          ip_list.push_back(']');
        } else {
          ip_list += resolved[i].address.to_string();
        }
      }
      const std::string entry = parsed_uri.host + ":" +
                                std::to_string(parsed_uri.effective_port()) + ":" + ip_list;
      guard.resolve_list = curl_slist_append(guard.resolve_list, entry.c_str());
      curl_easy_setopt(easy, CURLOPT_RESOLVE, guard.resolve_list);
    }
  } else {
    const std::string proxy_host_fmt =
        (proxy->host.find(':') != std::string::npos && !proxy->host.empty() &&
         proxy->host.front() != '[')
            ? ("[" + proxy->host + "]")
            : proxy->host;
    const std::string proxy_url =
        proxy->scheme + "://" + proxy_host_fmt + ":" + std::to_string(proxy->port);
    curl_easy_setopt(easy, CURLOPT_PROXY, proxy_url.c_str());
    if (proxy->credentials) {
      const std::string auth_hdr =
          "Proxy-Authorization: " + proxy->credentials->as_proxy_authorization_value();
      guard.hdrs = curl_slist_append(guard.hdrs, auth_hdr.c_str());
    }
  }

  for (const auto& [name, values] : headers.entries()) {
    for (const auto& val : values) {
      const std::string line = name + ": " + val;
      guard.hdrs = curl_slist_append(guard.hdrs, line.c_str());
    }
  }
  if (guard.hdrs != nullptr) {
    curl_easy_setopt(easy, CURLOPT_HTTPHEADER, guard.hdrs);
  }

  if (body.has_value()) {
    curl_easy_setopt(easy, CURLOPT_POSTFIELDS, body->data());
    curl_easy_setopt(easy, CURLOPT_POSTFIELDSIZE_LARGE,
                     static_cast<curl_off_t>(body->size()));
  } else if (method_str == "HEAD") {
    curl_easy_setopt(easy, CURLOPT_NOBODY, 1L);
  }

  const CURLcode rc = curl_easy_perform(easy);
  if (ctx.error) {
    std::rethrow_exception(ctx.error);
  }
  if (rc != CURLE_OK) {
    if (rc == CURLE_OPERATION_TIMEDOUT) {
      throw ConnectionFailedError(
          std::string("Timeout waiting for response from remote server: ") +
              curl_easy_strerror(rc),
          ETIMEDOUT,
          true,
          false);
    }
    if (rc == CURLE_COULDNT_RESOLVE_HOST || rc == CURLE_COULDNT_RESOLVE_PROXY) {
      throw DnsLookupError(std::string("DNS lookup failed: ") + curl_easy_strerror(rc));
    }
    throw ConnectionFailedError(
        std::string("curl_easy_perform failed: ") + curl_easy_strerror(rc),
        0,
        false,
        rc == CURLE_SSL_CONNECT_ERROR || rc == CURLE_PEER_FAILED_VERIFICATION);
  }

  if (response.code == 0) {
    long code_val = 0;
    curl_easy_getinfo(easy, CURLINFO_RESPONSE_CODE, &code_val);
    response.code = static_cast<int>(code_val);
    if (response.phrase.empty()) {
      response.phrase = std::string(pcp::api::http_status_reason(response.code));
    }
  }

  return response;
}
#endif

}  // namespace

// ============================================================================
// Метрики Prometheus
// ============================================================================

pcp::metrics::Counter& outgoing_requests_counter() {
  static pcp::metrics::Counter counter(
      "synapse_http_client_requests",
      "",
      {"method", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& incoming_responses_counter() {
  static pcp::metrics::Counter counter(
      "synapse_http_client_responses",
      "",
      {"method", "code", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

// ============================================================================
// RequestTimedOutError
// ============================================================================

RequestTimedOutError::RequestTimedOutError(std::string_view msg)
    : pcp::api::SynapseError(pcp::api::HttpStatus::GATEWAY_TIMEOUT, msg) {}

// ============================================================================
// Headers
// ============================================================================

Headers::Headers(const RawHeaders& raw_headers) {
  update(raw_headers);
}

Headers::Headers(const std::map<std::string, std::string>& single_headers) {
  update(single_headers);
}

std::string Headers::to_lower_ascii(std::string_view s) {
  return to_lower_ascii_str(s);
}

std::string Headers::canonicalize_name(std::string_view name) {
  std::string out;
  out.reserve(name.size());
  bool capitalize_next = true;
  for (unsigned char c : name) {
    if (c == '-') {
      out.push_back('-');
      capitalize_next = true;
    } else if (capitalize_next) {
      out.push_back(static_cast<char>(std::toupper(c)));
      capitalize_next = false;
    } else {
      out.push_back(static_cast<char>(std::tolower(c)));
    }
  }
  return out;
}

bool Headers::has_header(std::string_view name) const {
  const auto it = headers_.find(to_lower_ascii(name));
  return it != headers_.end() && !it->second.values.empty();
}

std::optional<std::vector<std::string>> Headers::get_raw_headers(
    std::string_view name) const {
  const auto it = headers_.find(to_lower_ascii(name));
  if (it == headers_.end() || it->second.values.empty()) {
    return std::nullopt;
  }
  return it->second.values;
}

std::optional<std::string> Headers::get_first_header(std::string_view name) const {
  const auto it = headers_.find(to_lower_ascii(name));
  if (it == headers_.end() || it->second.values.empty()) {
    return std::nullopt;
  }
  return it->second.values.front();
}

void Headers::add_raw_header(std::string_view name, std::string value) {
  std::string key = to_lower_ascii(name);
  auto it = headers_.find(key);
  if (it == headers_.end()) {
    headers_.emplace(
        std::move(key),
        Entry{canonicalize_name(name), std::vector<std::string>{std::move(value)}});
  } else {
    it->second.values.push_back(std::move(value));
  }
}

void Headers::set_raw_headers(std::string_view name, std::vector<std::string> values) {
  std::string key = to_lower_ascii(name);
  if (values.empty()) {
    headers_.erase(key);
    return;
  }
  headers_[std::move(key)] = Entry{canonicalize_name(name), std::move(values)};
}

void Headers::remove_header(std::string_view name) {
  headers_.erase(to_lower_ascii(name));
}

void Headers::update(const RawHeaders& raw_headers) {
  for (const auto& [name, vals] : raw_headers) {
    set_raw_headers(name, vals);
  }
}

void Headers::update(const std::map<std::string, std::string>& single_headers) {
  for (const auto& [name, val] : single_headers) {
    set_raw_headers(name, {val});
  }
}

void Headers::update(const Headers& other) {
  for (const auto& [lower_key, entry] : other.headers_) {
    headers_[lower_key] = entry;
  }
}

RawHeaders Headers::get_all_raw_headers() const {
  RawHeaders out;
  for (const auto& [lower_key, entry] : headers_) {
    (void)lower_key;
    out.emplace(entry.canonical_name, entry.values);
  }
  return out;
}

std::vector<std::pair<std::string, std::vector<std::string>>> Headers::entries() const {
  std::vector<std::pair<std::string, std::vector<std::string>>> out;
  out.reserve(headers_.size());
  for (const auto& [lower_key, entry] : headers_) {
    (void)lower_key;
    out.emplace_back(entry.canonical_name, entry.values);
  }
  return out;
}

// ============================================================================
// ParsedUri и функции разбора/редактирования URI
// ============================================================================

std::uint16_t ParsedUri::effective_port() const noexcept {
  if (port.has_value()) {
    return *port;
  }
  if (scheme == "https") {
    return 443;
  }
  if (scheme == "matrix-federation") {
    return 8448;
  }
  return 80;
}

std::string ParsedUri::origin_form() const {
  std::string out = path.empty() ? "/" : path;
  if (!query.empty()) {
    out.push_back('?');
    out += query;
  }
  return out;
}

std::string ParsedUri::to_string() const {
  std::string out;
  if (!scheme.empty()) {
    out += scheme;
    out += "://";
  }
  if (!userinfo.empty()) {
    out += userinfo;
    out.push_back('@');
  }
  out += netloc;
  out += path;
  if (!query.empty()) {
    out.push_back('?');
    out += query;
  }
  if (!fragment.empty()) {
    out.push_back('#');
    out += fragment;
  }
  return out;
}

bool is_valid_uri(std::string_view uri) noexcept {
  if (uri.empty()) {
    return false;
  }
  for (unsigned char c : uri) {
    if (c < 0x21U || c > 0x7EU) {
      return false;
    }
  }
  return true;
}

ParsedUri parse_uri(std::string_view raw_uri) {
  const std::string trimmed = trim_ascii(raw_uri);
  std::string_view rest = trimmed;

  ParsedUri out;

  // Извлекаем фрагмент (#...).
  if (const std::size_t hash_pos = rest.find('#'); hash_pos != std::string_view::npos) {
    out.fragment = std::string(rest.substr(hash_pos + 1));
    rest = rest.substr(0, hash_pos);
  }

  // Извлекаем query (?...).
  if (const std::size_t q_pos = rest.find('?'); q_pos != std::string_view::npos) {
    out.query = std::string(rest.substr(q_pos + 1));
    rest = rest.substr(0, q_pos);
  }

  // Извлекаем схему (<scheme>://...).
  const std::size_t scheme_sep = rest.find("://");
  if (scheme_sep != std::string_view::npos) {
    out.scheme = to_lower_ascii_str(rest.substr(0, scheme_sep));
    rest = rest.substr(scheme_sep + 3);

    // Отделяем authority от path.
    const std::size_t slash_pos = rest.find('/');
    std::string_view authority;
    if (slash_pos == std::string_view::npos) {
      authority = rest;
      out.path = "";
    } else {
      authority = rest.substr(0, slash_pos);
      out.path = std::string(rest.substr(slash_pos));
    }

    // Извлекаем userinfo (@) из authority.
    std::string_view hostport = authority;
    if (const std::size_t at_pos = authority.rfind('@'); at_pos != std::string_view::npos) {
      const std::string_view ui = authority.substr(0, at_pos);
      out.userinfo = std::string(ui);
      hostport = authority.substr(at_pos + 1);
      if (const std::size_t colon = ui.find(':'); colon != std::string_view::npos) {
        out.username = percent_decode_once(ui.substr(0, colon));
        out.password = percent_decode_once(ui.substr(colon + 1));
      } else {
        out.username = percent_decode_once(ui);
      }
    }

    out.netloc = std::string(hostport);

    // Разбираем host и port (поддерживаем IPv6 в квадратных скобках).
    if (!hostport.empty() && hostport.front() == '[') {
      const std::size_t close_br = hostport.find(']');
      if (close_br == std::string_view::npos) {
        throw std::invalid_argument("Invalid IPv6 host literal in URI: " + trimmed);
      }
      out.host = std::string(hostport.substr(1, close_br - 1));
      out.host_literal = std::string(hostport.substr(0, close_br + 1));
      const std::string_view after_br = hostport.substr(close_br + 1);
      if (!after_br.empty()) {
        if (after_br.front() != ':' || after_br.size() == 1) {
          throw std::invalid_argument("Invalid port after IPv6 literal in URI: " + trimmed);
        }
        const std::string_view port_sv = after_br.substr(1);
        std::uint32_t port_val = 0;
        auto [p, ec] = std::from_chars(port_sv.data(), port_sv.data() + port_sv.size(), port_val);
        if (ec != std::errc{} || p != port_sv.data() + port_sv.size() || port_val > 65535) {
          throw std::invalid_argument("Invalid port in URI: " + trimmed);
        }
        out.port = static_cast<std::uint16_t>(port_val);
      }
    } else {
      const std::size_t colon = hostport.rfind(':');
      if (colon != std::string_view::npos) {
        out.host = std::string(hostport.substr(0, colon));
        out.host_literal = out.host;
        const std::string_view port_sv = hostport.substr(colon + 1);
        if (!port_sv.empty()) {
          std::uint32_t port_val = 0;
          auto [p, ec] =
              std::from_chars(port_sv.data(), port_sv.data() + port_sv.size(), port_val);
          if (ec != std::errc{} || p != port_sv.data() + port_sv.size() || port_val > 65535) {
            throw std::invalid_argument("Invalid port in URI: " + trimmed);
          }
          out.port = static_cast<std::uint16_t>(port_val);
        }
      } else {
        out.host = std::string(hostport);
        out.host_literal = out.host;
      }
    }
  } else {
    // Относительный URI (только path[?query][#fragment]).
    out.path = std::string(rest);
  }

  return out;
}

std::string redact_uri(std::string_view uri) {
  static const std::regex kAccessTokenRe(R"((\?.*access(_|%5[Ff])token=)[^&]*(.*)$)");
  static const std::regex kClientSecretRe(R"((\?.*client(_|%5[Ff])secret=)[^&]*(.*)$)");
  std::string s(uri);
  s = std::regex_replace(s, kAccessTokenRe, "$1<redacted>$3");
  s = std::regex_replace(s, kClientSecretRe, "$1<redacted>$3");
  return s;
}

std::string encode_query_args(const QueryParams& args) {
  std::vector<std::pair<std::string, std::string>> pairs;
  for (const auto& [k, values] : args) {
    for (const auto& v : values) {
      pairs.emplace_back(k, v);
    }
  }
  return pcp::api::url_encode_query(pairs);
}

std::string encode_query_args(const std::map<std::string, std::string>& args) {
  std::vector<std::pair<std::string, std::string>> pairs;
  pairs.reserve(args.size());
  for (const auto& [k, v] : args) {
    pairs.emplace_back(k, v);
  }
  return pcp::api::url_encode_query(pairs);
}

std::string encode_query_args(
    const std::vector<std::pair<std::string, std::string>>& args) {
  return pcp::api::url_encode_query(args);
}

std::string append_query_args(std::string_view uri, const QueryParams& args) {
  if (args.empty()) {
    return std::string(uri);
  }
  const std::string encoded = encode_query_args(args);
  if (encoded.empty()) {
    return std::string(uri);
  }
  std::string out(uri);
  out.push_back(uri.find('?') == std::string_view::npos ? '?' : '&');
  out += encoded;
  return out;
}

bool is_unknown_endpoint(
    const pcp::api::HttpResponseException& e,
    const std::optional<pcp::api::SynapseError>& synapse_error) {
  const std::string errcode = synapse_error.has_value()
                                  ? synapse_error->errcode
                                  : e.to_synapse_error().errcode;
  return ((e.code == 404 || e.code == 405) &&
          (e.response.empty() || e.response.front() != '{' ||
           errcode == pcp::api::Codes::UNRECOGNIZED)) ||
         (e.code == 400 && errcode == pcp::api::Codes::UNRECOGNIZED);
}

bool is_ip_blocked(
    const pcp::util::IpAddress& ip_address,
    const std::optional<pcp::util::IpSet>& allowlist,
    const pcp::util::IpSet& blocklist) noexcept {
  if (blocklist.contains(ip_address, true)) {
    if (!allowlist.has_value() || !allowlist->contains(ip_address, true)) {
      return true;
    }
  }
  return false;
}

std::set<std::string> parse_connection_header_value(
    std::string_view connection_header_value) {
  std::set<std::string> out;
  if (connection_header_value.empty()) {
    return out;
  }
  std::size_t pos = 0;
  while (pos <= connection_header_value.size()) {
    const std::size_t comma = connection_header_value.find(',', pos);
    const std::size_t len = (comma == std::string_view::npos)
                                ? (connection_header_value.size() - pos)
                                : (comma - pos);
    std::string token = to_lower_ascii_str(
        trim_ascii(connection_header_value.substr(pos, len)));
    if (!token.empty()) {
      out.insert(std::move(token));
    }
    if (comma == std::string_view::npos) {
      break;
    }
    pos = comma + 1;
  }
  return out;
}

bool has_dot_segments(std::string_view path) {
  const std::string decoded = percent_decode_once(path);
  std::size_t pos = 0;
  while (pos <= decoded.size()) {
    const std::size_t slash = decoded.find('/', pos);
    const std::size_t len =
        (slash == std::string::npos) ? (decoded.size() - pos) : (slash - pos);
    const std::string_view seg = std::string_view(decoded).substr(pos, len);
    if (seg == "." || seg == "..") {
      return true;
    }
    if (slash == std::string::npos) {
      break;
    }
    pos = slash + 1;
  }
  return false;
}

std::string strip_access_token_from_uri(std::string_view uri) {
  const std::size_t q_pos = uri.find('?');
  if (q_pos == std::string_view::npos) {
    return std::string(uri);
  }
  const std::string_view path_part = uri.substr(0, q_pos);
  std::string_view query_part = uri.substr(q_pos + 1);
  if (const std::size_t hash_pos = query_part.find('#'); hash_pos != std::string_view::npos) {
    query_part = query_part.substr(0, hash_pos);
  }
  if (query_part.empty()) {
    return std::string(uri);
  }

  std::vector<std::pair<std::string, std::string>> kept;
  std::size_t pos = 0;
  while (pos <= query_part.size()) {
    const std::size_t amp = query_part.find('&', pos);
    const std::size_t len =
        (amp == std::string_view::npos) ? (query_part.size() - pos) : (amp - pos);
    const std::string_view item = query_part.substr(pos, len);
    if (!item.empty()) {
      const std::size_t eq = item.find('=');
      const std::string key =
          percent_decode_plus(eq == std::string_view::npos ? item : item.substr(0, eq));
      const std::string val =
          eq == std::string_view::npos ? std::string{} : percent_decode_plus(item.substr(eq + 1));
      if (to_lower_ascii_str(key) != "access_token") {
        kept.emplace_back(key, val);
      }
    }
    if (amp == std::string_view::npos) {
      break;
    }
    pos = amp + 1;
  }

  if (kept.empty()) {
    return std::string(path_part);
  }
  return std::string(path_part) + "?" + pcp::api::url_encode_query(kept);
}

bool should_bypass_proxy(
    std::string_view host,
    const pcp::config::ProxyConfig& proxy_config) {
  if (!proxy_config.no_proxy_hosts.has_value() || proxy_config.no_proxy_hosts->empty()) {
    return false;
  }

  std::string raw_host = pcp::crypto::strip_ipv6_brackets(host);
  // Убираем возможный порт, если передали host:port (но не IPv6).
  if (raw_host.find(':') != std::string::npos &&
      !pcp::util::IpAddress::parse(raw_host).has_value()) {
    raw_host = raw_host.substr(0, raw_host.rfind(':'));
  }
  const std::string host_lower = to_lower_ascii_str(raw_host);
  const auto host_ip = pcp::util::IpAddress::parse(host_lower);

  for (const auto& entry_raw : *proxy_config.no_proxy_hosts) {
    std::string entry = to_lower_ascii_str(trim_ascii(entry_raw));
    if (entry.empty()) {
      continue;
    }
    if (entry == "*") {
      return true;
    }

    // Проверка CIDR-диапазонов (например, 10.0.0.0/8).
    if (host_ip.has_value() && entry.find('/') != std::string::npos) {
      if (const auto net = pcp::util::IpNetwork::parse(entry);
          net.has_value() && net->contains(*host_ip, true)) {
        return true;
      }
      continue;
    }

    // Снимаем опциональный :port из шаблона no_proxy (если это не голый IPv6).
    if (entry.front() == '[') {
      if (const std::size_t close_br = entry.find(']'); close_br != std::string::npos) {
        entry = entry.substr(1, close_br - 1);
      }
    } else if (entry.find(':') != std::string::npos &&
               !pcp::util::IpAddress::parse(entry).has_value()) {
      entry = entry.substr(0, entry.rfind(':'));
    }

    if (entry.empty()) {
      continue;
    }
    if (host_lower == entry) {
      return true;
    }
    // Сопоставление доменного суффикса (".example.com" или "example.com" -> "sub.example.com").
    if (!host_ip.has_value()) {
      std::string suffix = entry.front() == '.' ? entry : ("." + entry);
      if (host_lower.size() > suffix.size() &&
          host_lower.compare(host_lower.size() - suffix.size(), suffix.size(), suffix) == 0) {
        return true;
      }
      if (entry.front() == '.' && host_lower == entry.substr(1)) {
        return true;
      }
    }
  }
  return false;
}

// ============================================================================
// Учётные данные прокси и разбор URL прокси
// ============================================================================

BasicProxyCredentials::BasicProxyCredentials(std::string username_password)
    : username_password_(std::move(username_password)) {}

BasicProxyCredentials::BasicProxyCredentials(std::string_view username,
                                             std::string_view password)
    : username_password_(std::string(username) + ":" + std::string(password)) {}

std::string BasicProxyCredentials::as_proxy_authorization_value() const {
  return "Basic " + base64_encode_standard_padded(username_password_);
}

BearerProxyCredentials::BearerProxyCredentials(std::string access_token)
    : access_token_(std::move(access_token)) {}

std::string BearerProxyCredentials::as_proxy_authorization_value() const {
  return "Bearer " + access_token_;
}

ParsedProxy parse_proxy(
    std::string_view proxy,
    std::string_view default_scheme,
    std::uint16_t default_port) {
  std::string proxy_str = trim_ascii(proxy);
  if (proxy_str.find("://") == std::string::npos) {
    proxy_str = std::string(default_scheme) + "://" + proxy_str;
  }

  const ParsedUri url = parse_uri(proxy_str);
  if (url.host.empty()) {
    throw std::invalid_argument("Proxy URL did not contain a hostname! Please specify one.");
  }
  if (url.scheme != "http" && url.scheme != "https") {
    throw std::invalid_argument(
        "Unknown proxy scheme " + url.scheme + "; only 'http' and 'https' is supported.");
  }

  ParsedProxy out;
  out.scheme = url.scheme;
  out.host = url.host;
  out.port = url.port.value_or(default_port);
  if (url.username.has_value() && !url.username->empty() &&
      url.password.has_value() && !url.password->empty()) {
    out.credentials = std::make_shared<BasicProxyCredentials>(*url.username, *url.password);
  }
  return out;
}

// ============================================================================
// Потоковое чтение с ограничением размера и парсер MSC3916 multipart/mixed
// ============================================================================

std::size_t read_body_with_max_size(
    const HttpClientResponse& response,
    const std::function<void(std::string_view)>& writer,
    std::optional<std::size_t> max_size) {
  if (max_size.has_value() && response.length.has_value() &&
      *response.length >= 0 && static_cast<std::size_t>(*response.length) > *max_size) {
    throw BodyExceededMaxSize();
  }

  if (max_size.has_value() && response.body.size() >= *max_size) {
    // Повторяем точное условие _ReadBodyWithMaxSizeProtocol.dataReceived (>= max_size).
    throw BodyExceededMaxSize();
  }

  if (!response.body.empty() && writer) {
    writer(response.body);
  }
  return response.body.size();
}

std::size_t read_body_with_max_size(
    const HttpClientResponse& response,
    std::ostream& output_stream,
    std::optional<std::size_t> max_size) {
  return read_body_with_max_size(
      response,
      [&output_stream](std::string_view chunk) {
        output_stream.write(chunk.data(), static_cast<std::streamsize>(chunk.size()));
        if (!output_stream) {
          throw std::runtime_error("Failed writing response body to output stream");
        }
      },
      max_size);
}

MultipartMixedParser::MultipartMixedParser(
    std::string boundary,
    std::function<void(std::string_view)> file_writer,
    std::optional<std::size_t> max_length)
    : boundary_(trim_ascii(boundary)),
      file_writer_(std::move(file_writer)),
      max_length_(max_length) {
  // Снимаем окружающие двойные кавычки у параметра boundary="...", если присутствуют.
  if (boundary_.size() >= 2 && boundary_.front() == '"' && boundary_.back() == '"') {
    boundary_ = boundary_.substr(1, boundary_.size() - 2);
  }
  if (boundary_.empty()) {
    throw std::invalid_argument("Empty multipart boundary");
  }
  delimiter_ = "--" + boundary_;
  crlf_delimiter_ = "\r\n--" + boundary_;
}

MultipartMixedParser::MultipartMixedParser(
    std::string boundary,
    std::ostream& output_stream,
    std::optional<std::size_t> max_length)
    : MultipartMixedParser(
          std::move(boundary),
          [&output_stream](std::string_view chunk) {
            output_stream.write(chunk.data(), static_cast<std::streamsize>(chunk.size()));
            if (!output_stream) {
              throw std::runtime_error("Failed writing multipart file data to stream");
            }
          },
          max_length) {}

void MultipartMixedParser::on_part_begin() {
  ++part_count_;
  part_header_count_ = 0;
}

void MultipartMixedParser::on_header_line(std::string_view line) {
  const std::size_t colon = line.find(':');
  if (colon == std::string_view::npos) {
    throw std::invalid_argument("Malformed multipart header line: missing ':'");
  }
  const std::string field = to_lower_ascii_str(trim_ascii(line.substr(0, colon)));
  const std::string value = trim_ascii(line.substr(colon + 1));
  ++part_header_count_;

  if (part_count_ == 1) {
    if (part_header_count_ == 1 && field != "content-type") {
      throw std::invalid_argument("Expected content-type, got '" + field + "'");
    }
    if (field == "content-type" && value != "application/json") {
      throw std::invalid_argument("Expected application/json, got '" + value + "'");
    }
  } else if (field == "location") {
    has_redirect_ = true;
    response_.url = value;
  } else if (field == "content-type") {
    response_.content_type = value;
  } else if (field == "content-disposition") {
    response_.disposition = value;
  }
}

void MultipartMixedParser::on_part_data(std::string_view data) {
  if (data.empty()) {
    return;
  }
  if (part_count_ == 1) {
    json_buffer_.append(data.data(), data.size());
  } else if (has_redirect_) {
    return;
  } else {
    if (file_writer_) {
      file_writer_(data);
    }
    file_length_ += data.size();
  }
}

void MultipartMixedParser::on_part_end() {
  if (part_count_ == 1 && !json_buffer_.empty()) {
    response_.json = json_buffer_;
  }
}

void MultipartMixedParser::process_buffer() {
  while (state_ != State::Done) {
    if (state_ == State::Preamble) {
      const std::size_t pos = buffer_.find(delimiter_);
      if (pos == std::string::npos) {
        // Сохраняем только хвост, который может быть началом delimiter_.
        if (buffer_.size() > delimiter_.size()) {
          buffer_.erase(0, buffer_.size() - delimiter_.size());
        }
        return;
      }
      const std::size_t after = pos + delimiter_.size();
      if (after + 2 > buffer_.size()) {
        return;  // Ждём завершения строки после границы ("--", "\r\n" или "\n").
      }
      if (buffer_[after] == '-' && buffer_[after + 1] == '-') {
        buffer_.erase(0, after + 2);
        state_ = State::Done;
        return;
      }
      if (buffer_[after] == '\r' && buffer_[after + 1] == '\n') {
        buffer_.erase(0, after + 2);
      } else if (buffer_[after] == '\n') {
        buffer_.erase(0, after + 1);
      } else {
        // Ложное совпадение префикса (например, --boundary_extra); пропускаем.
        buffer_.erase(0, after);
        continue;
      }
      on_part_begin();
      state_ = State::PartHeaders;
    } else if (state_ == State::PartHeaders) {
      const std::size_t nl = buffer_.find('\n');
      if (nl == std::string::npos) {
        return;
      }
      std::string_view line(buffer_.data(), nl);
      if (!line.empty() && line.back() == '\r') {
        line.remove_suffix(1);
      }
      if (line.empty()) {
        buffer_.erase(0, nl + 1);
        state_ = State::PartBody;
      } else {
        on_header_line(line);
        buffer_.erase(0, nl + 1);
      }
    } else if (state_ == State::PartBody) {
      // Ищем "\r\n--boundary" или "\n--boundary" (либо "--boundary" прямо в позиции 0 для пустого тела).
      std::size_t boundary_pos = std::string::npos;
      std::size_t data_end = 0;

      if (buffer_.size() >= delimiter_.size() &&
          std::string_view(buffer_).starts_with(delimiter_)) {
        boundary_pos = 0;
        data_end = 0;
      } else {
        const std::size_t crlf_pos = buffer_.find(crlf_delimiter_);
        const std::string lf_delim = "\n" + delimiter_;
        const std::size_t lf_pos = buffer_.find(lf_delim);
        if (crlf_pos != std::string::npos &&
            (lf_pos == std::string::npos || crlf_pos <= lf_pos)) {
          data_end = crlf_pos;
          boundary_pos = crlf_pos + 2;
        } else if (lf_pos != std::string::npos) {
          data_end = lf_pos;
          boundary_pos = lf_pos + 1;
        }
      }

      if (boundary_pos == std::string::npos) {
        // Граница не найдена: безопасно сбрасываем префикс, оставляя достаточно байт для
        // потенциально разорванной на стыке чанков последовательности "\r\n--boundary".
        const std::size_t keep = crlf_delimiter_.size() + 2;
        if (buffer_.size() > keep) {
          const std::size_t flush_len = buffer_.size() - keep;
          on_part_data(std::string_view(buffer_.data(), flush_len));
          buffer_.erase(0, flush_len);
        }
        return;
      }

      const std::size_t after = boundary_pos + delimiter_.size();
      if (after + 2 > buffer_.size()) {
        return;  // Ждём "--" или "\r\n" после границы.
      }

      const bool is_closing = (buffer_[after] == '-' && buffer_[after + 1] == '-');
      const bool is_crlf = (buffer_[after] == '\r' && buffer_[after + 1] == '\n');
      const bool is_lf = (buffer_[after] == '\n');

      if (!is_closing && !is_crlf && !is_lf) {
        // Не настоящая граница — выдаём данные до конца совпавшего delimiter_.
        on_part_data(std::string_view(buffer_.data(), after));
        buffer_.erase(0, after);
        continue;
      }

      if (data_end > 0) {
        on_part_data(std::string_view(buffer_.data(), data_end));
      }
      on_part_end();

      if (is_closing) {
        buffer_.erase(0, after + 2);
        state_ = State::Done;
        return;
      }
      buffer_.erase(0, after + (is_crlf ? 2 : 1));
      on_part_begin();
      state_ = State::PartHeaders;
    }
  }
}

void MultipartMixedParser::feed(std::string_view chunk) {
  if (finished_ || chunk.empty()) {
    return;
  }
  total_length_ += chunk.size();
  if (max_length_.has_value() && total_length_ >= *max_length_) {
    throw BodyExceededMaxSize();
  }
  buffer_.append(chunk.data(), chunk.size());
  process_buffer();
}

MultipartResponse MultipartMixedParser::finish() {
  if (!finished_) {
    // Обрабатываем случай, когда завершающая граница "--boundary--" была без CRLF в конце.
    if (state_ == State::PartBody && !buffer_.empty()) {
      const std::string closing_crlf = crlf_delimiter_ + "--";
      const std::string closing_lf = "\n" + delimiter_ + "--";
      const std::string closing_bare = delimiter_ + "--";
      if (const std::size_t p = buffer_.find(closing_crlf); p != std::string::npos) {
        on_part_data(std::string_view(buffer_.data(), p));
        on_part_end();
        state_ = State::Done;
        buffer_.clear();
      } else if (const std::size_t p2 = buffer_.find(closing_lf); p2 != std::string::npos) {
        on_part_data(std::string_view(buffer_.data(), p2));
        on_part_end();
        state_ = State::Done;
        buffer_.clear();
      } else if (std::string_view(buffer_).starts_with(closing_bare)) {
        on_part_end();
        state_ = State::Done;
        buffer_.clear();
      }
    }
    response_.length = file_length_;
    finished_ = true;
  }
  return response_;
}

MultipartResponse read_multipart_response(
    const HttpClientResponse& response,
    std::ostream& output_stream,
    std::string_view boundary,
    std::optional<std::size_t> max_length) {
  if (max_length.has_value() && response.length.has_value() &&
      *response.length >= 0 && static_cast<std::size_t>(*response.length) > *max_length) {
    throw BodyExceededMaxSize();
  }
  MultipartMixedParser parser(std::string(boundary), output_stream, max_length);
  parser.feed(response.body);
  return parser.finish();
}

// ============================================================================
// InsecureInterceptableContextFactory
// ============================================================================

InsecureInterceptableContextFactory::InsecureInterceptableContextFactory()
    : inner_(/*use_insecure_ssl_for_testing=*/true,
             pcp::crypto::TlsProtocolVersion::TLSv1_0) {}

pcp::crypto::SSLClientConnectionCreator
InsecureInterceptableContextFactory::get_options(std::string_view hostname) const {
  return inner_.get_options(hostname);
}

bool InsecureInterceptableContextFactory::should_verify_hostname(
    std::string_view hostname) const {
  return inner_.should_verify_hostname(hostname);
}

::ssl_ctx_st* InsecureInterceptableContextFactory::get_context() const noexcept {
  return inner_.context();
}

// ============================================================================
// BlocklistingDnsResolver
// ============================================================================

BlocklistingDnsResolver::BlocklistingDnsResolver(
    std::optional<pcp::util::IpSet> ip_allowlist,
    std::optional<pcp::util::IpSet> ip_blocklist,
    LookupFunc custom_lookup)
    : ip_allowlist_(std::move(ip_allowlist)),
      ip_blocklist_(std::move(ip_blocklist)),
      custom_lookup_(std::move(custom_lookup)) {}

std::vector<pcp::util::ResolvedAddress> BlocklistingDnsResolver::system_lookup(
    const std::string& hostname,
    std::uint16_t port) {
  const std::string bare = pcp::crypto::strip_ipv6_brackets(hostname);
  ::addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;

  const std::string port_str = std::to_string(port);
  ::addrinfo* res = nullptr;
  const int gai_rc = ::getaddrinfo(bare.c_str(), port_str.c_str(), &hints, &res);
  if (gai_rc != 0) {
    throw DnsLookupError(
        "DNS lookup failed for '" + bare + "': " + ::gai_strerror(gai_rc), gai_rc);
  }
  struct AddrInfoGuard {
    ::addrinfo* ptr;
    ~AddrInfoGuard() {
      if (ptr != nullptr) {
        ::freeaddrinfo(ptr);
      }
    }
  } guard{res};

  std::vector<pcp::util::ResolvedAddress> out;
  for (::addrinfo* ai = res; ai != nullptr; ai = ai->ai_next) {
    auto ip = pcp::util::IpAddress::from_sockaddr(ai->ai_addr);
    if (!ip.has_value()) {
      continue;
    }
    pcp::util::ResolvedAddress addr;
    addr.type = ip->is_ipv6() ? pcp::util::AddressType::IPv6 : pcp::util::AddressType::IPv4;
    addr.transport = pcp::util::TransportSemantics::TCP;
    addr.address = *ip;
    addr.port = port;
    addr.scope_id = ip->scope_id();
    out.push_back(addr);
  }
  return out;
}

std::vector<pcp::util::ResolvedAddress> BlocklistingDnsResolver::resolve(
    const std::string& hostname,
    std::uint16_t port) const {
  const std::string bare = pcp::crypto::strip_ipv6_brackets(hostname);
  std::vector<pcp::util::ResolvedAddress> addrs;

  // Если передан IP-литерал напрямую, не вызываем DNS (но всё равно проверяем политику IP).
  if (const auto literal_ip = pcp::util::IpAddress::parse(bare); literal_ip.has_value()) {
    pcp::util::ResolvedAddress r;
    r.type = literal_ip->is_ipv6() ? pcp::util::AddressType::IPv6
                                   : pcp::util::AddressType::IPv4;
    r.transport = pcp::util::TransportSemantics::TCP;
    r.address = *literal_ip;
    r.port = port;
    r.scope_id = literal_ip->scope_id();
    addrs.push_back(r);
  } else if (custom_lookup_) {
    addrs = custom_lookup_(bare, port);
  } else {
    addrs = system_lookup(bare, port);
  }

  if (addrs.empty()) {
    throw DnsLookupError("No DNS records found for '" + bare + "'");
  }

  if (ip_blocklist_.has_value() && !ip_blocklist_->empty()) {
    bool has_bad_ip = false;
    for (const auto& addr : addrs) {
      if (is_ip_blocked(addr.address, ip_allowlist_, *ip_blocklist_)) {
        client_logger()->infof(
            "Blocked %s from DNS resolution to %s",
            addr.address.to_string().c_str(),
            bare.c_str());
        has_bad_ip = true;
      }
    }
    if (has_bad_ip) {
      // Как в _IPBlockingResolver (client.py:224-230) и dns/mod.rs: один заблокированный IP
      // отклоняет всю резолюцию целиком, чтобы исключить обход через множественные A/AAAA записи.
      throw DnsLookupError(
          "DNS resolution for '" + bare + "' returned blocked IP address");
    }
  }

  return addrs;
}

// ============================================================================
// TransportConnection
// ============================================================================

TransportConnection::TransportConnection(int fd,
                                         pcp::crypto::SslUniquePtr ssl,
                                         bool is_tls,
                                         std::string peer_desc) noexcept
    : fd_(fd), ssl_(std::move(ssl)), is_tls_(is_tls), peer_desc_(std::move(peer_desc)) {}

TransportConnection::~TransportConnection() noexcept {
  close();
}

TransportConnection::TransportConnection(TransportConnection&& other) noexcept
    : fd_(other.fd_),
      ssl_(std::move(other.ssl_)),
      is_tls_(other.is_tls_),
      peer_desc_(std::move(other.peer_desc_)) {
  other.fd_ = -1;
  other.is_tls_ = false;
}

TransportConnection& TransportConnection::operator=(TransportConnection&& other) noexcept {
  if (this != &other) {
    close();
    fd_ = other.fd_;
    ssl_ = std::move(other.ssl_);
    is_tls_ = other.is_tls_;
    peer_desc_ = std::move(other.peer_desc_);
    other.fd_ = -1;
    other.is_tls_ = false;
  }
  return *this;
}

void TransportConnection::close() noexcept {
  if (ssl_) {
    // Однонаправленный неблокирующий SSL_shutdown без зависаний.
    SSL_shutdown(ssl_.get());
    ssl_.reset();
  }
  if (fd_ >= 0) {
    ::close(fd_);
    fd_ = -1;
  }
  is_tls_ = false;
}

bool TransportConnection::is_healthy_for_reuse() const noexcept {
  if (fd_ < 0) {
    return false;
  }
  ::pollfd pfd{};
  pfd.fd = fd_;
  pfd.events = POLLIN | POLLERR | POLLHUP;
  const int rc = ::poll(&pfd, 1, 0);
  if (rc < 0) {
    return false;
  }
  if (rc == 0) {
    // Ни ошибок, ни неожиданных данных/FIN.
    return true;
  }
  if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
    return false;
  }
  if ((pfd.revents & POLLIN) != 0) {
    // На простаивающем HTTP/1.1 соединении не должно быть непрочитанных данных или EOF.
    char peek_byte = 0;
    const ssize_t n = ::recv(fd_, &peek_byte, 1, MSG_PEEK | MSG_DONTWAIT);
    if (n <= 0) {
      return false;
    }
    // Неожиданные данные на idle-соединении: считаем соединение непригодным для повторного использования.
    return false;
  }
  return true;
}

void TransportConnection::upgrade_to_tls(
    const pcp::crypto::SSLClientConnectionCreator& tls_creator,
    std::chrono::steady_clock::time_point deadline) {
  if (fd_ < 0) {
    throw ConnectionFailedError("Cannot upgrade closed socket to TLS", 0, false, true);
  }
  pcp::crypto::SslUniquePtr ssl;
  try {
    ssl = tls_creator.create_client_ssl();
  } catch (const std::exception& e) {
    throw ConnectionFailedError(
        std::string("TLS setup failed: ") + e.what(), 0, false, true);
  }

  if (SSL_set_fd(ssl.get(), fd_) != 1) {
    throw ConnectionFailedError(
        "SSL_set_fd failed: " + openssl_error_string(), 0, false, true);
  }

  while (true) {
    ERR_clear_error();
    const int rc = SSL_connect(ssl.get());
    if (rc == 1) {
      break;
    }
    const int ssl_err = SSL_get_error(ssl.get(), rc);
    if (ssl_err == SSL_ERROR_WANT_READ) {
      if (!wait_for_fd(fd_, POLLIN, deadline)) {
        throw ConnectionFailedError(
            "Timeout during TLS handshake with " + peer_desc_, ETIMEDOUT, true, true);
      }
      continue;
    }
    if (ssl_err == SSL_ERROR_WANT_WRITE) {
      if (!wait_for_fd(fd_, POLLOUT, deadline)) {
        throw ConnectionFailedError(
            "Timeout during TLS handshake with " + peer_desc_, ETIMEDOUT, true, true);
      }
      continue;
    }
    if (ssl_err == SSL_ERROR_SYSCALL && errno == EINTR) {
      continue;
    }
    std::string detail = openssl_error_string();
    if (ssl_err == SSL_ERROR_SYSCALL && errno != 0) {
      detail += " (errno: " + std::string(std::strerror(errno)) + ")";
    }
    throw ConnectionFailedError(
        "TLS handshake failed with " + peer_desc_ + ": " + detail, errno, false, true);
  }

  if (tls_creator.should_verify()) {
    std::string verify_err;
    if (!tls_creator.verifier().verify_peer(ssl.get(), &verify_err)) {
      throw ConnectionFailedError(
          "TLS certificate verification failed for " + tls_creator.hostname() + ": " +
              verify_err,
          0,
          false,
          true);
    }
  }

  ssl_ = std::move(ssl);
  is_tls_ = true;
}

void TransportConnection::write_all(
    std::string_view data,
    std::chrono::steady_clock::time_point deadline) {
  std::size_t offset = 0;
  while (offset < data.size()) {
    const char* ptr = data.data() + offset;
    const std::size_t remaining = data.size() - offset;

    if (is_tls_) {
      ERR_clear_error();
      const int chunk_len = static_cast<int>(
          std::min<std::size_t>(remaining, static_cast<std::size_t>(std::numeric_limits<int>::max())));
      const int rc = SSL_write(ssl_.get(), ptr, chunk_len);
      if (rc > 0) {
        offset += static_cast<std::size_t>(rc);
        continue;
      }
      const int ssl_err = SSL_get_error(ssl_.get(), rc);
      if (ssl_err == SSL_ERROR_WANT_READ) {
        if (!wait_for_fd(fd_, POLLIN, deadline)) {
          throw ConnectionFailedError(
              "Timeout writing TLS request to " + peer_desc_, ETIMEDOUT, true, true);
        }
        continue;
      }
      if (ssl_err == SSL_ERROR_WANT_WRITE) {
        if (!wait_for_fd(fd_, POLLOUT, deadline)) {
          throw ConnectionFailedError(
              "Timeout writing TLS request to " + peer_desc_, ETIMEDOUT, true, true);
        }
        continue;
      }
      if (ssl_err == SSL_ERROR_SYSCALL && errno == EINTR) {
        continue;
      }
      throw ConnectionFailedError(
          "TLS write failed to " + peer_desc_ + ": " + openssl_error_string(),
          errno,
          false,
          true);
    } else {
      int send_flags = 0;
#ifdef MSG_NOSIGNAL
      send_flags |= MSG_NOSIGNAL;
#endif
      const ssize_t rc = ::send(fd_, ptr, remaining, send_flags);
      if (rc > 0) {
        offset += static_cast<std::size_t>(rc);
        continue;
      }
      if (rc < 0 && errno == EINTR) {
        continue;
      }
      if (rc < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
        if (!wait_for_fd(fd_, POLLOUT, deadline)) {
          throw ConnectionFailedError(
              "Timeout writing request to " + peer_desc_, ETIMEDOUT, true, false);
        }
        continue;
      }
      throw ConnectionFailedError(
          "Socket write failed to " + peer_desc_ + ": " + std::strerror(errno), errno);
    }
  }
}

std::size_t TransportConnection::read_some(
    char* buffer,
    std::size_t max_len,
    std::chrono::steady_clock::time_point deadline) {
  if (max_len == 0) {
    return 0;
  }
  while (true) {
    if (is_tls_) {
      ERR_clear_error();
      const int chunk_len = static_cast<int>(
          std::min<std::size_t>(max_len, static_cast<std::size_t>(std::numeric_limits<int>::max())));
      const int rc = SSL_read(ssl_.get(), buffer, chunk_len);
      if (rc > 0) {
        return static_cast<std::size_t>(rc);
      }
      const int ssl_err = SSL_get_error(ssl_.get(), rc);
      if (ssl_err == SSL_ERROR_ZERO_RETURN) {
        return 0;
      }
      if (ssl_err == SSL_ERROR_WANT_READ) {
        if (!wait_for_fd(fd_, POLLIN, deadline)) {
          throw ConnectionFailedError(
              "Timeout waiting for response from remote server", ETIMEDOUT, true, true);
        }
        continue;
      }
      if (ssl_err == SSL_ERROR_WANT_WRITE) {
        if (!wait_for_fd(fd_, POLLOUT, deadline)) {
          throw ConnectionFailedError(
              "Timeout waiting for response from remote server", ETIMEDOUT, true, true);
        }
        continue;
      }
      if (ssl_err == SSL_ERROR_SYSCALL) {
        if (errno == EINTR) {
          continue;
        }
        if (errno == 0 && rc == 0) {
          // Удалённая сторона закрыла TCP-соединение без close_notify (EOF).
          return 0;
        }
      }
      throw ResponseFailedError(
          "TLS read failed from " + peer_desc_ + ": " + openssl_error_string());
    } else {
      const ssize_t rc = ::recv(fd_, buffer, max_len, 0);
      if (rc > 0) {
        return static_cast<std::size_t>(rc);
      }
      if (rc == 0) {
        return 0;
      }
      if (errno == EINTR) {
        continue;
      }
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        if (!wait_for_fd(fd_, POLLIN, deadline)) {
          throw ConnectionFailedError(
              "Timeout waiting for response from remote server", ETIMEDOUT, true, false);
        }
        continue;
      }
      throw ResponseFailedError(
          "Socket read failed from " + peer_desc_ + ": " + std::strerror(errno));
    }
  }
}

// ============================================================================
// HttpConnectionPool
// ============================================================================

HttpConnectionPool::HttpConnectionPool(std::size_t max_persistent_per_host_in,
                                       double cached_connection_timeout_sec_in)
    : max_persistent_per_host(max_persistent_per_host_in),
      cached_connection_timeout_sec(cached_connection_timeout_sec_in) {}

HttpConnectionPool::~HttpConnectionPool() {
  close_cached_connections();
}

std::unique_ptr<TransportConnection> HttpConnectionPool::acquire(
    const ConnectionPoolKey& key) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = pool_.find(key);
  if (it == pool_.end()) {
    return nullptr;
  }

  const auto now = std::chrono::steady_clock::now();
  const auto max_age = std::chrono::duration<double>(cached_connection_timeout_sec);
  auto& deque = it->second;

  while (!deque.empty()) {
    // LIFO: наиболее свежее соединение имеет максимальный шанс остаться открытым.
    IdleEntry entry = std::move(deque.back());
    deque.pop_back();
    if (!entry.conn || !entry.conn->is_open()) {
      continue;
    }
    if (now - entry.stored_at > max_age) {
      entry.conn->close();
      continue;
    }
    if (!entry.conn->is_healthy_for_reuse()) {
      entry.conn->close();
      continue;
    }
    if (deque.empty()) {
      pool_.erase(it);
    }
    return std::move(entry.conn);
  }

  pool_.erase(it);
  return nullptr;
}

void HttpConnectionPool::release(const ConnectionPoolKey& key,
                                 std::unique_ptr<TransportConnection> conn) {
  if (!conn || !conn->is_open() || max_persistent_per_host == 0) {
    return;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  auto& deque = pool_[key];
  while (deque.size() >= max_persistent_per_host) {
    if (deque.front().conn) {
      deque.front().conn->close();
    }
    deque.pop_front();
  }
  deque.push_back(IdleEntry{std::move(conn), std::chrono::steady_clock::now()});
}

void HttpConnectionPool::close_cached_connections() {
  std::lock_guard<std::mutex> lock(mutex_);
  for (auto& [key, deque] : pool_) {
    (void)key;
    for (auto& entry : deque) {
      if (entry.conn) {
        entry.conn->close();
      }
    }
  }
  pool_.clear();
}

void HttpConnectionPool::prune_expired() {
  std::lock_guard<std::mutex> lock(mutex_);
  const auto now = std::chrono::steady_clock::now();
  const auto max_age = std::chrono::duration<double>(cached_connection_timeout_sec);
  for (auto it = pool_.begin(); it != pool_.end();) {
    auto& deque = it->second;
    while (!deque.empty() && (now - deque.front().stored_at > max_age)) {
      if (deque.front().conn) {
        deque.front().conn->close();
      }
      deque.pop_front();
    }
    if (deque.empty()) {
      it = pool_.erase(it);
    } else {
      ++it;
    }
  }
}

std::size_t HttpConnectionPool::cached_connection_count() const {
  std::lock_guard<std::mutex> lock(mutex_);
  std::size_t total = 0;
  for (const auto& [key, deque] : pool_) {
    (void)key;
    total += deque.size();
  }
  return total;
}

// ============================================================================
// Низкоуровневый транспорт (TCP / UNIX / HTTP CONNECT / HTTP/1.1)
// ============================================================================

namespace transport {

std::unique_ptr<TransportConnection> connect_tcp_ip(
    const pcp::util::IpAddress& ip,
    std::uint16_t port,
    double connect_timeout_sec,
    const std::optional<std::string>& bind_address) {
  const int family = ip.is_ipv6() ? AF_INET6 : AF_INET;
  const int fd = ::socket(family, SOCK_STREAM, 0);
  if (fd < 0) {
    throw ConnectionFailedError(
        std::string("socket() failed: ") + std::strerror(errno), errno);
  }

  auto conn = std::make_unique<TransportConnection>(
      fd, nullptr, false, ip.to_string() + ":" + std::to_string(port));

  disable_sigpipe_on_socket(fd);
  int one = 1;
  ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
  set_socket_nonblocking(fd);

  // Привязка к локальному адресу, если задана (bindAddress).
  if (bind_address.has_value() && !bind_address->empty()) {
    if (const auto local_ip = pcp::util::IpAddress::parse(*bind_address);
        local_ip.has_value() && local_ip->version() == ip.version()) {
      if (family == AF_INET) {
        ::sockaddr_in local_sa{};
        local_sa.sin_family = AF_INET;
        std::memcpy(&local_sa.sin_addr.s_addr, local_ip->raw_bytes().data(), 4);
        local_sa.sin_port = 0;
        if (::bind(fd, reinterpret_cast<const ::sockaddr*>(&local_sa), sizeof(local_sa)) < 0) {
          throw ConnectionFailedError(
              "bind(" + *bind_address + ") failed: " + std::strerror(errno), errno);
        }
      } else {
        ::sockaddr_in6 local_sa6{};
        local_sa6.sin6_family = AF_INET6;
        std::memcpy(&local_sa6.sin6_addr.s6_addr, local_ip->raw_bytes().data(), 16);
        local_sa6.sin6_port = 0;
        if (::bind(fd, reinterpret_cast<const ::sockaddr*>(&local_sa6), sizeof(local_sa6)) < 0) {
          throw ConnectionFailedError(
              "bind(" + *bind_address + ") failed: " + std::strerror(errno), errno);
        }
      }
    }
  }

  ::sockaddr_storage ss{};
  ::socklen_t ss_len = 0;
  if (family == AF_INET) {
    auto* sa = reinterpret_cast<::sockaddr_in*>(&ss);
    sa->sin_family = AF_INET;
    sa->sin_port = htons(port);
    std::memcpy(&sa->sin_addr.s_addr, ip.raw_bytes().data(), 4);
    ss_len = sizeof(::sockaddr_in);
  } else {
    auto* sa6 = reinterpret_cast<::sockaddr_in6*>(&ss);
    sa6->sin6_family = AF_INET6;
    sa6->sin6_port = htons(port);
    sa6->sin6_scope_id = ip.scope_id();
    std::memcpy(&sa6->sin6_addr.s6_addr, ip.raw_bytes().data(), 16);
    ss_len = sizeof(::sockaddr_in6);
  }

  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                            std::chrono::duration<double>(std::max(0.05, connect_timeout_sec)));

  const int rc = ::connect(fd, reinterpret_cast<const ::sockaddr*>(&ss), ss_len);
  if (rc < 0) {
    if (errno != EINPROGRESS && errno != EINTR) {
      throw ConnectionFailedError(
          "connect(" + conn->peer_desc() + ") failed: " + std::strerror(errno), errno);
    }
    if (!wait_for_fd(fd, POLLOUT, deadline)) {
      throw ConnectionFailedError(
          "Timeout connecting to remote server (" + conn->peer_desc() + ")",
          ETIMEDOUT,
          true,
          false);
    }
    int so_err = 0;
    ::socklen_t err_len = sizeof(so_err);
    if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &err_len) < 0) {
      throw ConnectionFailedError(
          std::string("getsockopt(SO_ERROR) failed: ") + std::strerror(errno), errno);
    }
    if (so_err != 0) {
      throw ConnectionFailedError(
          "connect(" + conn->peer_desc() + ") failed: " + std::strerror(so_err),
          so_err,
          so_err == ETIMEDOUT,
          false);
    }
  }

  return conn;
}

std::unique_ptr<TransportConnection> connect_tcp_host(
    const std::string& host,
    std::uint16_t port,
    const BlocklistingDnsResolver& resolver,
    double connect_timeout_sec,
    const std::optional<std::string>& bind_address) {
  const auto addresses = resolver.resolve(host, port);
  std::exception_ptr first_err;

  for (const auto& addr : addresses) {
    try {
      return connect_tcp_ip(addr.address, port, connect_timeout_sec, bind_address);
    } catch (...) {
      if (!first_err) {
        first_err = std::current_exception();
      }
    }
  }

  if (first_err) {
    std::rethrow_exception(first_err);
  }
  throw DnsLookupError("Failed to resolve and connect to " + host);
}

std::unique_ptr<TransportConnection> connect_unix_socket(
    const std::string& socket_path,
    double connect_timeout_sec) {
  ::sockaddr_un addr{};
  if (socket_path.size() >= sizeof(addr.sun_path)) {
    throw ConnectionFailedError("UNIX socket path too long: " + socket_path);
  }
  addr.sun_family = AF_UNIX;
  std::memcpy(addr.sun_path, socket_path.c_str(), socket_path.size() + 1);

  const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) {
    throw ConnectionFailedError(
        std::string("socket(AF_UNIX) failed: ") + std::strerror(errno), errno);
  }

  auto conn = std::make_unique<TransportConnection>(
      fd, nullptr, false, "unix:" + socket_path);

  disable_sigpipe_on_socket(fd);
  set_socket_nonblocking(fd);

  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                            std::chrono::duration<double>(std::max(0.05, connect_timeout_sec)));

  const int rc = ::connect(fd, reinterpret_cast<const ::sockaddr*>(&addr), sizeof(addr));
  if (rc < 0) {
    if (errno != EINPROGRESS && errno != EINTR && errno != EAGAIN) {
      throw ConnectionFailedError(
          "connect(unix:" + socket_path + ") failed: " + std::strerror(errno), errno);
    }
    if (!wait_for_fd(fd, POLLOUT, deadline)) {
      throw ConnectionFailedError(
          "Timeout connecting to UNIX socket " + socket_path, ETIMEDOUT, true, false);
    }
    int so_err = 0;
    ::socklen_t err_len = sizeof(so_err);
    if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &err_len) < 0) {
      throw ConnectionFailedError(
          std::string("getsockopt(SO_ERROR) failed: ") + std::strerror(errno), errno);
    }
    if (so_err != 0) {
      throw ConnectionFailedError(
          "connect(unix:" + socket_path + ") failed: " + std::strerror(so_err), so_err);
    }
  }

  return conn;
}

void perform_http_connect_tunnel(
    TransportConnection& conn,
    std::string_view target_host,
    std::uint16_t target_port,
    const ProxyCredentials* proxy_creds,
    std::chrono::steady_clock::time_point deadline) {
  connect_proxy_logger()->debug("Connected to proxy, sending CONNECT");

  // IPv6-литералы в authority CONNECT обязаны заключаться в квадратные скобки (RFC 9110 §9.3.6).
  std::string host_formatted(target_host);
  if (host_formatted.find(':') != std::string::npos &&
      !host_formatted.empty() && host_formatted.front() != '[') {
    host_formatted = "[" + host_formatted + "]";
  }
  const std::string authority = host_formatted + ":" + std::to_string(target_port);

  std::string req = "CONNECT " + authority + " HTTP/1.1\r\n";
  req += "Host: " + authority + "\r\n";
  if (proxy_creds != nullptr) {
    req += "Proxy-Authorization: " + proxy_creds->as_proxy_authorization_value() + "\r\n";
  }
  req += "\r\n";

  conn.write_all(req, deadline);

  // Читаем ответ прокси до "\r\n\r\n" побайтово/малым окном, чтобы не поглотить
  // байты последующего TLS-рукопожатия.
  std::string header_buf;
  header_buf.reserve(512);
  while (true) {
    char ch = 0;
    const std::size_t n = conn.read_some(&ch, 1, deadline);
    if (n == 0) {
      throw ProxyConnectError("Proxy closed connection during CONNECT handshake");
    }
    header_buf.push_back(ch);
    if (header_buf.size() > kMaxHttpHeaderBytes) {
      throw ProxyConnectError("Proxy CONNECT response headers exceeded maximum size");
    }
    if (header_buf.size() >= 4 &&
        header_buf.compare(header_buf.size() - 4, 4, "\r\n\r\n") == 0) {
      break;
    }
    if (header_buf.size() >= 2 &&
        header_buf.compare(header_buf.size() - 2, 2, "\n\n") == 0) {
      break;
    }
  }

  const std::size_t line_end = header_buf.find('\n');
  std::string status_line =
      line_end == std::string::npos ? header_buf : header_buf.substr(0, line_end);
  if (!status_line.empty() && status_line.back() == '\r') {
    status_line.pop_back();
  }

  const std::size_t sp1 = status_line.find(' ');
  if (sp1 == std::string::npos || !status_line.starts_with("HTTP/")) {
    throw ProxyConnectError("Malformed proxy CONNECT status line: " + status_line);
  }
  const std::size_t code_start = status_line.find_first_not_of(' ', sp1);
  if (code_start == std::string::npos) {
    throw ProxyConnectError("Missing status code in proxy CONNECT response");
  }
  const std::size_t sp2 = status_line.find(' ', code_start);
  const std::string status_code = (sp2 == std::string::npos)
                                      ? status_line.substr(code_start)
                                      : status_line.substr(code_start, sp2 - code_start);

  connect_proxy_logger()->debugf(
      "Got Status: %s (%s)", status_code.c_str(), status_line.c_str());

  if (status_code != "200") {
    throw ProxyConnectError("Unexpected status on CONNECT: " + status_code);
  }
}

std::pair<HttpClientResponse, bool> execute_http11_exchange(
    TransportConnection& conn,
    std::string_view method,
    std::string_view request_target,
    std::string_view full_uri,
    std::string_view default_host_header,
    const Headers& headers,
    const std::optional<std::string>& body,
    const HttpRequestOptions& options,
    std::chrono::steady_clock::time_point deadline) {
  // 1. Формируем и отправляем HTTP/1.1 запрос.
  std::string raw_req;
  raw_req.reserve(512 + (body.has_value() ? body->size() : 0));
  raw_req.append(method.data(), method.size());
  raw_req.push_back(' ');
  raw_req.append(request_target.data(), request_target.size());
  raw_req.append(" HTTP/1.1\r\n");

  if (!headers.has_header("Host")) {
    raw_req.append("Host: ");
    raw_req.append(default_host_header.data(), default_host_header.size());
    raw_req.append("\r\n");
  }
  if (!headers.has_header("Connection")) {
    raw_req.append(options.use_connection_pool ? "Connection: keep-alive\r\n"
                                               : "Connection: close\r\n");
  }

  const bool send_content_length =
      !headers.has_header("Content-Length") && !headers.has_header("Transfer-Encoding") &&
      (body.has_value() || method == "POST" || method == "PUT" || method == "PATCH");

  if (send_content_length) {
    raw_req.append("Content-Length: ");
    raw_req.append(std::to_string(body.has_value() ? body->size() : 0));
    raw_req.append("\r\n");
  }

  if (options.auto_decompress && !headers.has_header("Accept-Encoding")) {
    raw_req.append("Accept-Encoding: gzip, deflate\r\n");
  }

  for (const auto& [name, values] : headers.entries()) {
    for (const auto& val : values) {
      // Защита от CRLF-инъекции в исходящих заголовках.
      if (name.find('\r') != std::string::npos || name.find('\n') != std::string::npos ||
          val.find('\r') != std::string::npos || val.find('\n') != std::string::npos) {
        throw std::invalid_argument("Invalid CR/LF character in HTTP header '" + name + "'");
      }
      raw_req.append(name);
      raw_req.append(": ");
      raw_req.append(val);
      raw_req.append("\r\n");
    }
  }
  raw_req.append("\r\n");
  if (body.has_value() && !body->empty()) {
    raw_req.append(*body);
  }

  conn.write_all(raw_req, deadline);

  // 2. Буферизованное чтение и разбор заголовков ответа (с пропуском 1xx).
  std::string recv_buf;
  recv_buf.reserve(4096);
  std::array<char, kIoBufferSize> io_tmp{};

  auto read_more = [&]() -> std::size_t {
    const std::size_t n = conn.read_some(io_tmp.data(), io_tmp.size(), deadline);
    if (n > 0) {
      recv_buf.append(io_tmp.data(), n);
    }
    return n;
  };

  HttpClientResponse response;
  response.request_method = std::string(method);
  response.request_uri = std::string(full_uri);

  while (true) {
    // Ищем конец блока заголовков ("\r\n\r\n" или "\n\n").
    std::size_t header_end = std::string::npos;
    std::size_t sep_len = 0;
    while (true) {
      if (const std::size_t crlf = recv_buf.find("\r\n\r\n"); crlf != std::string::npos) {
        header_end = crlf;
        sep_len = 4;
        break;
      }
      if (const std::size_t lf = recv_buf.find("\n\n"); lf != std::string::npos) {
        header_end = lf;
        sep_len = 2;
        break;
      }
      if (recv_buf.size() > kMaxHttpHeaderBytes) {
        throw ResponseFailedError("HTTP response headers exceeded maximum allowed size");
      }
      if (read_more() == 0) {
        throw ResponseFailedError("Remote server closed connection before sending HTTP headers");
      }
    }

    const std::string header_block = recv_buf.substr(0, header_end);
    recv_buf.erase(0, header_end + sep_len);

    response.headers = Headers{};
    response.code = 0;
    response.phrase.clear();
    response.version = "HTTP/1.1";

    // Разбираем статусную строку и строки заголовков.
    std::size_t line_pos = 0;
    bool first_line = true;
    std::size_t header_line_count = 0;
    std::string last_header_name;

    while (line_pos <= header_block.size()) {
      const std::size_t nl = header_block.find('\n', line_pos);
      const std::size_t len =
          (nl == std::string::npos) ? (header_block.size() - line_pos) : (nl - line_pos);
      std::string_view line(header_block.data() + line_pos, len);
      if (!line.empty() && line.back() == '\r') {
        line.remove_suffix(1);
      }

      if (first_line) {
        first_line = false;
        const std::size_t sp1 = line.find(' ');
        if (sp1 == std::string_view::npos || !line.starts_with("HTTP/")) {
          throw ResponseFailedError("Malformed HTTP status line: " + std::string(line));
        }
        response.version = std::string(line.substr(0, sp1));
        const std::size_t code_start = line.find_first_not_of(' ', sp1);
        if (code_start == std::string_view::npos) {
          throw ResponseFailedError("Missing HTTP status code");
        }
        const std::size_t sp2 = line.find(' ', code_start);
        const std::string_view code_sv = (sp2 == std::string_view::npos)
                                             ? line.substr(code_start)
                                             : line.substr(code_start, sp2 - code_start);
        int code_val = 0;
        auto [p, ec] = std::from_chars(code_sv.data(), code_sv.data() + code_sv.size(), code_val);
        if (ec != std::errc{} || p != code_sv.data() + code_sv.size() ||
            code_val < 100 || code_val > 999) {
          throw ResponseFailedError("Invalid HTTP status code: " + std::string(code_sv));
        }
        response.code = code_val;
        if (sp2 != std::string_view::npos) {
          response.phrase = trim_ascii(line.substr(sp2 + 1));
        } else {
          response.phrase = std::string(pcp::api::http_status_reason(code_val));
        }
      } else if (!line.empty()) {
        if (++header_line_count > kMaxHttpHeaderLines) {
          throw ResponseFailedError("Too many HTTP response headers");
        }
        if ((line.front() == ' ' || line.front() == '\t') && !last_header_name.empty()) {
          // Устаревшее сворачивание заголовка (obs-fold).
          auto existing = response.headers.get_raw_headers(last_header_name);
          if (existing.has_value() && !existing->empty()) {
            existing->back() += " " + trim_ascii(line);
            response.headers.set_raw_headers(last_header_name, std::move(*existing));
          }
        } else {
          const std::size_t colon = line.find(':');
          if (colon == std::string_view::npos) {
            throw ResponseFailedError("Malformed HTTP header line: " + std::string(line));
          }
          const std::string name = trim_ascii(line.substr(0, colon));
          const std::string val = trim_ascii(line.substr(colon + 1));
          if (!name.empty()) {
            response.headers.add_raw_header(name, val);
            last_header_name = name;
          }
        }
      }

      if (nl == std::string::npos) {
        break;
      }
      line_pos = nl + 1;
    }

    // Пропускаем промежуточные 1xx ответы (например, 100 Continue).
    if (response.code >= 100 && response.code < 200 && response.code != 101) {
      continue;
    }
    break;
  }

  // 3. Определяем фрейминг тела ответа согласно RFC 9112 §6.3.
  const bool is_chunked = header_contains_token(response.headers, "Transfer-Encoding", "chunked");
  const bool has_no_body =
      (method == "HEAD") || (response.code >= 100 && response.code < 200) ||
      (response.code == 204) || (response.code == 304);

  if (!is_chunked) {
    if (auto cl_headers = response.headers.get_raw_headers("Content-Length");
        cl_headers.has_value() && !cl_headers->empty()) {
      const std::string trimmed = trim_ascii(cl_headers->front());
      std::int64_t parsed_len = -1;
      auto [p, ec] =
          std::from_chars(trimmed.data(), trimmed.data() + trimmed.size(), parsed_len);
      if (ec != std::errc{} || p != trimmed.data() + trimmed.size() || parsed_len < 0) {
        throw ResponseFailedError("Invalid Content-Length header: " + trimmed);
      }
      response.length = parsed_len;
    }
  }

  // Предварительная проверка максимального размера по Content-Length до чтения тела.
  if (!has_no_body && options.max_response_size.has_value() && response.length.has_value() &&
      *response.length >= 0 &&
      static_cast<std::size_t>(*response.length) > *options.max_response_size) {
    conn.close();
    throw BodyExceededMaxSize();
  }

  // Уведомляем вызывающий код о полученных заголовках (может прервать загрузку).
  if (options.on_headers) {
    try {
      options.on_headers(response);
    } catch (...) {
      conn.close();
      throw;
    }
  }

  // Настраиваем распаковку gzip/deflate при необходимости.
  std::unique_ptr<ZlibStreamDecompressor> decompressor;
  if (!has_no_body && options.auto_decompress) {
    if (auto ce = response.headers.get_first_header("Content-Encoding"); ce.has_value()) {
      const std::string enc = to_lower_ascii_str(trim_ascii(*ce));
      if (enc == "gzip" || enc == "x-gzip") {
        decompressor = std::make_unique<ZlibStreamDecompressor>(/*is_gzip=*/true);
      } else if (enc == "deflate") {
        decompressor = std::make_unique<ZlibStreamDecompressor>(/*is_gzip=*/false);
      }
    }
  }

  std::size_t delivered_bytes = 0;
  auto emit_final = [&](std::string_view plain_chunk) {
    if (plain_chunk.empty()) {
      return;
    }
    if (options.on_body_chunk) {
      options.on_body_chunk(plain_chunk);
    } else {
      response.body.append(plain_chunk.data(), plain_chunk.size());
    }
    delivered_bytes += plain_chunk.size();
    if (options.max_response_size.has_value() &&
        delivered_bytes >= *options.max_response_size) {
      conn.close();
      throw BodyExceededMaxSize();
    }
  };

  auto emit_wire = [&](std::string_view wire_chunk) {
    if (wire_chunk.empty()) {
      return;
    }
    if (decompressor) {
      decompressor->feed(wire_chunk, emit_final);
    } else {
      emit_final(wire_chunk);
    }
  };

  bool eof_framed = false;

  if (!has_no_body) {
    if (is_chunked) {
      // Полный декодер Transfer-Encoding: chunked (RFC 9112 §7.1).
      while (true) {
        std::size_t crlf = std::string::npos;
        while ((crlf = recv_buf.find("\r\n")) == std::string::npos) {
          if (recv_buf.size() > 8192) {
            throw ResponseFailedError("Chunk size line too long");
          }
          if (read_more() == 0) {
            throw ResponseFailedError("Unexpected EOF while reading chunk size");
          }
        }

        std::string_view size_line(recv_buf.data(), crlf);
        if (const std::size_t semi = size_line.find(';'); semi != std::string_view::npos) {
          size_line = size_line.substr(0, semi);
        }
        const std::string size_str = trim_ascii(size_line);
        std::size_t chunk_size = 0;
        auto [p, ec] =
            std::from_chars(size_str.data(), size_str.data() + size_str.size(), chunk_size, 16);
        if (ec != std::errc{} || p != size_str.data() + size_str.size()) {
          throw ResponseFailedError("Invalid HTTP chunk size: " + size_str);
        }
        recv_buf.erase(0, crlf + 2);

        if (chunk_size == 0) {
          // Считываем опциональные trailer-заголовки до пустой строки.
          while (true) {
            std::size_t t_crlf = std::string::npos;
            while ((t_crlf = recv_buf.find("\r\n")) == std::string::npos) {
              if (recv_buf.size() > kMaxHttpHeaderBytes) {
                throw ResponseFailedError("Chunked trailer headers too large");
              }
              if (read_more() == 0) {
                throw ResponseFailedError("Unexpected EOF while reading chunk trailers");
              }
            }
            const bool empty_trailer = (t_crlf == 0);
            recv_buf.erase(0, t_crlf + 2);
            if (empty_trailer) {
              break;
            }
          }
          break;
        }

        std::size_t remaining = chunk_size;
        while (remaining > 0) {
          if (recv_buf.empty()) {
            if (read_more() == 0) {
              throw ResponseFailedError("Unexpected EOF in middle of HTTP chunk");
            }
          }
          const std::size_t take = std::min(remaining, recv_buf.size());
          emit_wire(std::string_view(recv_buf.data(), take));
          recv_buf.erase(0, take);
          remaining -= take;
        }

        // Ожидаем завершающий "\r\n" после данных чанка.
        while (recv_buf.size() < 2) {
          if (read_more() == 0) {
            throw ResponseFailedError("Unexpected EOF waiting for chunk terminator CRLF");
          }
        }
        if (recv_buf[0] != '\r' || recv_buf[1] != '\n') {
          throw ResponseFailedError("Malformed chunk terminator (expected CRLF)");
        }
        recv_buf.erase(0, 2);
      }
    } else if (response.length.has_value()) {
      std::size_t remaining = static_cast<std::size_t>(*response.length);
      if (!options.on_body_chunk && !decompressor && remaining <= 16 * 1024 * 1024) {
        response.body.reserve(remaining);
      }
      while (remaining > 0) {
        if (recv_buf.empty()) {
          if (read_more() == 0) {
            throw ResponseFailedError("Unexpected EOF before reading full Content-Length");
          }
        }
        const std::size_t take = std::min(remaining, recv_buf.size());
        emit_wire(std::string_view(recv_buf.data(), take));
        recv_buf.erase(0, take);
        remaining -= take;
      }
    } else {
      // Ответ без Content-Length и без chunked: читаем до закрытия соединения (EOF),
      // допуская PotentialDataLoss аналогично _ReadBodyWithMaxSizeProtocol.
      eof_framed = true;
      if (!recv_buf.empty()) {
        emit_wire(recv_buf);
        recv_buf.clear();
      }
      while (true) {
        const std::size_t n = conn.read_some(io_tmp.data(), io_tmp.size(), deadline);
        if (n == 0) {
          break;
        }
        emit_wire(std::string_view(io_tmp.data(), n));
      }
    }

    if (decompressor) {
      decompressor->finish(emit_final);
    }
  }

  // Определяем, можно ли вернуть соединение в пул для повторного использования.
  const bool server_requests_close =
      header_contains_token(response.headers, "Connection", "close") ||
      (response.version == "HTTP/1.0" &&
       !header_contains_token(response.headers, "Connection", "keep-alive"));
  const bool client_requests_close =
      !options.use_connection_pool || header_contains_token(headers, "Connection", "close");
  const bool reusable = !eof_framed && !server_requests_close && !client_requests_close &&
                        conn.is_open() && recv_buf.empty();

  if (!reusable) {
    conn.close();
  }
  return {std::move(response), reusable};
}

}  // namespace transport

// ============================================================================
// ProxyAgent (synapse/http/proxyagent.py)
// ============================================================================

ProxyAgent::ProxyAgent(Options options)
    : resolver_(options.resolver ? std::move(options.resolver)
                                 : std::make_shared<BlocklistingDnsResolver>()),
      proxy_resolver_(options.proxy_resolver ? std::move(options.proxy_resolver) : resolver_),
      policy_for_https_(options.context_factory
                            ? std::move(options.context_factory)
                            : std::make_shared<pcp::crypto::RegularPolicyForHTTPS>()),
      connect_timeout_sec_(options.connect_timeout_sec),
      bind_address_(std::move(options.bind_address)),
      pool_(options.pool ? std::move(options.pool)
                         : std::make_shared<HttpConnectionPool>(5)),
      proxy_config_(std::move(options.proxy_config)),
      federation_proxy_locations_(std::move(options.federation_proxy_locations)),
      federation_proxy_credentials_(std::move(options.federation_proxy_credentials)) {
  if (proxy_config_.has_value()) {
    proxy_agent_logger()->debugf(
        "Using proxy settings: http_proxy=%s, https_proxy=%s",
        proxy_config_->http_proxy.has_value() ? proxy_config_->http_proxy->c_str() : "none",
        proxy_config_->https_proxy.has_value() ? proxy_config_->https_proxy->c_str() : "none");

    if (proxy_config_->http_proxy.has_value() && !proxy_config_->http_proxy->empty()) {
      http_proxy_ = parse_proxy(*proxy_config_->http_proxy);
      if (http_proxy_->scheme == "https" && !policy_for_https_) {
        throw std::runtime_error(
            "No TLS options for a https connection via proxy " + *proxy_config_->http_proxy);
      }
    }
    if (proxy_config_->https_proxy.has_value() && !proxy_config_->https_proxy->empty()) {
      https_proxy_ = parse_proxy(*proxy_config_->https_proxy);
      if (https_proxy_->scheme == "https" && !policy_for_https_) {
        throw std::runtime_error(
            "No TLS options for a https connection via proxy " + *proxy_config_->https_proxy);
      }
    }
  }

  if (!federation_proxy_locations_.empty() && !federation_proxy_credentials_) {
    throw std::invalid_argument(
        "`federation_proxy_credentials` are required when using `federation_proxy_locations`");
  }
}

std::unique_ptr<TransportConnection> ProxyAgent::connect_to_proxy(
    const ParsedProxy& proxy,
    double connect_timeout_sec) const {
  auto conn = transport::connect_tcp_host(
      proxy.host, proxy.port, *proxy_resolver_, connect_timeout_sec, bind_address_);
  if (proxy.scheme == "https") {
    if (!policy_for_https_) {
      throw std::runtime_error("No TLS options for HTTPS proxy connection");
    }
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                              std::chrono::duration<double>(std::max(0.05, connect_timeout_sec)));
    auto tls_creator = policy_for_https_->creator_for_netloc(proxy.host, proxy.port);
    conn->upgrade_to_tls(tls_creator, deadline);
  }
  return conn;
}

std::unique_ptr<TransportConnection> ProxyAgent::connect_to_federation_proxy(
    double connect_timeout_sec) const {
  // Повторяем _RandomSampleEndpoints: пробуем локации в случайной перестановке.
  std::vector<std::size_t> indices(federation_proxy_locations_.size());
  for (std::size_t i = 0; i < indices.size(); ++i) {
    indices[i] = i;
  }
  thread_local std::mt19937_64 rng{std::random_device{}()};
  std::shuffle(indices.begin(), indices.end(), rng);

  std::exception_ptr last_error;
  for (const std::size_t idx : indices) {
    const auto& loc = federation_proxy_locations_[idx];
    try {
      if (loc.is_tcp()) {
        const auto& tcp = loc.as_tcp();
        auto conn = transport::connect_tcp_host(
            tcp.host,
            static_cast<std::uint16_t>(tcp.port),
            *proxy_resolver_,
            connect_timeout_sec,
            bind_address_);
        if (tcp.tls) {
          if (!policy_for_https_) {
            throw std::runtime_error("No TLS options for federation proxy TLS connection");
          }
          const auto deadline =
              std::chrono::steady_clock::now() +
              std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                  std::chrono::duration<double>(std::max(0.05, connect_timeout_sec)));
          auto tls_creator = policy_for_https_->creator_for_netloc(
              tcp.host, static_cast<std::uint16_t>(tcp.port));
          conn->upgrade_to_tls(tls_creator, deadline);
        }
        return conn;
      }
      if (loc.is_unix()) {
        return transport::connect_unix_socket(loc.as_unix().path, connect_timeout_sec);
      }
      throw SchemeNotSupported("Unknown federation proxy location type");
    } catch (...) {
      last_error = std::current_exception();
    }
  }

  if (last_error) {
    std::rethrow_exception(last_error);
  }
  throw ConnectionFailedError("No federation proxy locations configured");
}

HttpClientResponse ProxyAgent::request(
    std::string_view method,
    std::string_view uri_raw,
    const Headers& headers_in,
    const std::optional<std::string>& body,
    const HttpRequestOptions& options) {
  const std::string uri = trim_ascii(uri_raw);
  if (!is_valid_uri(uri)) {
    throw std::invalid_argument("Invalid URI '" + uri + "'");
  }

  const ParsedUri parsed_uri = parse_uri(uri);
  const std::uint16_t port = parsed_uri.effective_port();

  const bool is_http = (parsed_uri.scheme == "http");
  const bool is_https = (parsed_uri.scheme == "https");
  const bool is_fed_proxied =
      (parsed_uri.scheme == "matrix-federation" && !federation_proxy_locations_.empty());

  if (!is_http && !is_https && !is_fed_proxied) {
    throw SchemeNotSupported("Unsupported scheme: " + parsed_uri.scheme);
  }

  const bool skip_proxy =
      proxy_config_.has_value() && should_bypass_proxy(parsed_uri.host, *proxy_config_);

  Headers req_headers = headers_in.copy();
  ConnectionPoolKey pool_key{parsed_uri.scheme, parsed_uri.host, port};
  std::string request_target = parsed_uri.origin_form();

  const bool use_http_proxy = is_http && http_proxy_.has_value() && !skip_proxy;
  const bool use_https_proxy = is_https && https_proxy_.has_value() && !skip_proxy;

  if (use_http_proxy) {
    if (http_proxy_->credentials) {
      req_headers.add_raw_header(
          "Proxy-Authorization", http_proxy_->credentials->as_proxy_authorization_value());
    }
    pool_key = ConnectionPoolKey{"http-proxy", "", 0};
    request_target = uri;
  } else if (is_fed_proxied) {
    if (!federation_proxy_credentials_) {
      throw std::runtime_error(
          "`federation_proxy_credentials` are required when using `federation_proxy_locations`");
    }
    req_headers.add_raw_header(
        "Proxy-Authorization", federation_proxy_credentials_->as_proxy_authorization_value());
    request_target = uri;
  }

  const double conn_timeout = options.connect_timeout_sec.value_or(connect_timeout_sec_);

#ifdef PCP_HAS_CURL
  if (options.use_curl_if_available && !is_fed_proxied &&
      !options.tls_verify_hostname_override.has_value()) {
    std::optional<ParsedProxy> active_proxy;
    if (use_http_proxy) {
      active_proxy = http_proxy_;
    } else if (use_https_proxy) {
      active_proxy = https_proxy_;
    }
    const bool verify_tls =
        !is_https || !policy_for_https_ || policy_for_https_->should_verify_hostname(parsed_uri.host);
    return execute_curl_request(
        method,
        parsed_uri,
        uri,
        req_headers,
        body,
        options,
        *resolver_,
        active_proxy,
        verify_tls,
        conn_timeout);
  }
#endif

  proxy_agent_logger()->debugf("Requesting %s", redact_uri(uri).c_str());

  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                            std::chrono::duration<double>(std::max(0.05, options.timeout_sec)));

  const std::string default_host =
      (parsed_uri.port.has_value() &&
       !((is_http && *parsed_uri.port == 80) || (is_https && *parsed_uri.port == 443)))
          ? (parsed_uri.host_literal + ":" + std::to_string(*parsed_uri.port))
          : parsed_uri.host_literal;

  // Пробуем переиспользовать постоянное соединение из пула (один автоматический повтор,
  // если кэшированный сокет был тихо закрыт сервером до начала обмена).
  for (int attempt = 0; attempt < 2; ++attempt) {
    bool from_pool = false;
    std::unique_ptr<TransportConnection> conn;

    if (attempt == 0 && options.use_connection_pool && pool_) {
      conn = pool_->acquire(pool_key);
      from_pool = (conn != nullptr);
    }

    if (!conn) {
      if (use_http_proxy) {
        conn = connect_to_proxy(*http_proxy_, conn_timeout);
      } else if (use_https_proxy) {
        conn = connect_to_proxy(*https_proxy_, conn_timeout);
        transport::perform_http_connect_tunnel(
            *conn,
            parsed_uri.host,
            port,
            https_proxy_->credentials.get(),
            deadline);
        const std::string& tls_host =
            options.tls_verify_hostname_override.has_value()
                ? *options.tls_verify_hostname_override
                : parsed_uri.host;
        auto tls_creator = policy_for_https_->creator_for_netloc(tls_host, port);
        conn->upgrade_to_tls(tls_creator, deadline);
      } else if (is_fed_proxied) {
        conn = connect_to_federation_proxy(conn_timeout);
      } else {
        conn = transport::connect_tcp_host(
            parsed_uri.host, port, *resolver_, conn_timeout, bind_address_);
        if (is_https) {
          const std::string& tls_host =
              options.tls_verify_hostname_override.has_value()
                  ? *options.tls_verify_hostname_override
                  : parsed_uri.host;
          auto tls_creator = policy_for_https_->creator_for_netloc(tls_host, port);
          conn->upgrade_to_tls(tls_creator, deadline);
        }
      }
    }

    try {
      auto [response, reusable] = transport::execute_http11_exchange(
          *conn,
          method,
          request_target,
          uri,
          default_host,
          req_headers,
          body,
          options,
          deadline);
      if (reusable && options.use_connection_pool && pool_) {
        pool_->release(pool_key, std::move(conn));
      }
      return response;
    } catch (const ResponseFailedError&) {
      if (from_pool && pool_ && pool_->retry_automatically && attempt == 0 &&
          !options.on_body_chunk) {
        continue;
      }
      throw;
    } catch (const ConnectionFailedError& e) {
      if (from_pool && !e.is_timeout() && pool_ && pool_->retry_automatically &&
          attempt == 0 && !options.on_body_chunk) {
        continue;
      }
      throw;
    }
  }

  throw ConnectionFailedError("Failed to complete HTTP request to " + redact_uri(uri));
}

// ============================================================================
// BlocklistingAgentWrapper / BlacklistingAgent (synapse/http/client.py)
// ============================================================================

BlocklistingAgentWrapper::BlocklistingAgentWrapper(
    std::shared_ptr<HttpAgent> agent,
    pcp::util::IpSet ip_blocklist,
    std::optional<pcp::util::IpSet> ip_allowlist)
    : agent_(std::move(agent)),
      ip_blocklist_(std::move(ip_blocklist)),
      ip_allowlist_(std::move(ip_allowlist)) {
  if (!agent_) {
    throw std::invalid_argument("BlocklistingAgentWrapper requires a non-null inner agent");
  }
}

HttpClientResponse BlocklistingAgentWrapper::request(
    std::string_view method,
    std::string_view uri,
    const Headers& headers,
    const std::optional<std::string>& body,
    const HttpRequestOptions& options) {
  const ParsedUri parsed = parse_uri(uri);
  if (const auto ip = pcp::util::IpAddress::parse(parsed.host); ip.has_value()) {
    if (is_ip_blocked(*ip, ip_allowlist_, ip_blocklist_)) {
      client_logger()->infof("Blocking access to %s", ip->to_string().c_str());
      throw pcp::api::SynapseError(pcp::api::HttpStatus::FORBIDDEN, "IP address blocked");
    }
  }
  return agent_->request(method, uri, headers, body, options);
}

// ============================================================================
// RedirectAgent (SSRF-безопасное следование редиректам)
// ============================================================================

RedirectAgent::RedirectAgent(std::shared_ptr<HttpAgent> agent, std::size_t max_redirects)
    : agent_(std::move(agent)), max_redirects_(max_redirects) {
  if (!agent_) {
    throw std::invalid_argument("RedirectAgent requires a non-null inner agent");
  }
}

HttpClientResponse RedirectAgent::request(
    std::string_view method,
    std::string_view uri,
    const Headers& headers,
    const std::optional<std::string>& body,
    const HttpRequestOptions& options) {
  std::string current_method(method);
  std::string current_uri(uri);
  Headers current_headers = headers.copy();
  std::optional<std::string> current_body = body;

  for (std::size_t redirects = 0; redirects <= max_redirects_; ++redirects) {
    // На шагах редиректа не вызываем пользовательские on_headers/on_body_chunk для 3xx,
    // чтобы файл не загрязнялся HTML-заглушками редиректа.
    HttpRequestOptions hop_opts = options;
    bool is_redirect_status = false;
    hop_opts.on_headers = [&](const HttpClientResponse& resp) {
      is_redirect_status = resp.is_redirect() && resp.headers.has_header("Location");
      if (!is_redirect_status && options.on_headers) {
        options.on_headers(resp);
      }
    };
    if (options.on_body_chunk) {
      hop_opts.on_body_chunk = [&](std::string_view chunk) {
        if (!is_redirect_status) {
          options.on_body_chunk(chunk);
        }
      };
    }

    HttpClientResponse response =
        agent_->request(current_method, current_uri, current_headers, current_body, hop_opts);

    if (!response.is_redirect() || !response.headers.has_header("Location")) {
      return response;
    }

    if (redirects == max_redirects_) {
      throw ResponseFailedError(
          "Too many HTTP redirects (>" + std::to_string(max_redirects_) + ") for " +
          redact_uri(current_uri));
    }

    const std::string location = *response.headers.get_first_header("Location");
    const std::string next_uri = pcp::api::url_join(current_uri, location);
    const ParsedUri prev_parsed = parse_uri(current_uri);
    const ParsedUri next_parsed = parse_uri(next_uri);

    if (next_parsed.scheme != "http" && next_parsed.scheme != "https") {
      throw SchemeNotSupported(
          "Redirect to unsupported scheme '" + next_parsed.scheme + "'");
    }

    // Удаляем чувствительные заголовки при смене origin и заголовок Host.
    current_headers.remove_header("Host");
    if (prev_parsed.scheme != next_parsed.scheme ||
        prev_parsed.host != next_parsed.host ||
        prev_parsed.effective_port() != next_parsed.effective_port()) {
      current_headers.remove_header("Authorization");
      current_headers.remove_header("Cookie");
    }

    // RFC 9110 §15.4: 303 (и 301/302 для POST) меняют метод на GET и сбрасывают тело.
    if (response.code == 303 ||
        ((response.code == 301 || response.code == 302) && current_method == "POST")) {
      current_method = "GET";
      current_body.reset();
      current_headers.remove_header("Content-Type");
      current_headers.remove_header("Content-Length");
    }

    current_uri = next_uri;
  }

  throw ResponseFailedError("Exceeded maximum HTTP redirects");
}

// ============================================================================
// ReplicationEndpointFactory и ReplicationAgent (synapse/http/replicationagent.py)
// ============================================================================

ReplicationEndpointFactory::ReplicationEndpointFactory(
    std::map<std::string, pcp::config::InstanceLocationConfig> instance_map,
    std::shared_ptr<pcp::crypto::ClientTLSOptionsFactory> context_factory,
    double connect_timeout_sec)
    : instance_map_(std::move(instance_map)),
      context_factory_(context_factory
                           ? std::move(context_factory)
                           : std::make_shared<pcp::crypto::RegularPolicyForHTTPS>()),
      connect_timeout_sec_(connect_timeout_sec) {}

const pcp::config::InstanceLocationConfig& ReplicationEndpointFactory::location_for_uri(
    const ParsedUri& uri) const {
  const std::string& worker_name = uri.netloc;
  const auto it = instance_map_.find(worker_name);
  if (it == instance_map_.end()) {
    throw std::out_of_range("Unknown replication worker instance: '" + worker_name + "'");
  }
  return it->second;
}

std::unique_ptr<TransportConnection> ReplicationEndpointFactory::connect_for_uri(
    const ParsedUri& uri,
    double connect_timeout_sec) const {
  const double effective_timeout =
      connect_timeout_sec > 0.0 ? connect_timeout_sec : connect_timeout_sec_;
  const auto& loc = location_for_uri(uri);
  const std::string scheme = loc.scheme();

  if (loc.is_tcp()) {
    const auto& tcp = loc.as_tcp();
    BlocklistingDnsResolver direct_resolver;
    auto conn = transport::connect_tcp_host(
        tcp.host,
        static_cast<std::uint16_t>(tcp.port),
        direct_resolver,
        effective_timeout);
    if (scheme == "https") {
      const auto deadline = std::chrono::steady_clock::now() +
                            std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                                std::chrono::duration<double>(std::max(0.05, effective_timeout)));
      auto tls_creator = context_factory_->creator_for_netloc(
          tcp.host, static_cast<std::uint16_t>(tcp.port));
      conn->upgrade_to_tls(tls_creator, deadline);
    }
    return conn;
  }
  if (loc.is_unix()) {
    return transport::connect_unix_socket(loc.as_unix().path, effective_timeout);
  }
  throw SchemeNotSupported("Unsupported scheme: " + scheme);
}

ReplicationAgent::ReplicationAgent(
    std::map<std::string, pcp::config::InstanceLocationConfig> instance_map,
    std::shared_ptr<pcp::crypto::ClientTLSOptionsFactory> context_factory,
    double connect_timeout_sec,
    std::shared_ptr<HttpConnectionPool> pool)
    : endpoint_factory_(std::move(instance_map), std::move(context_factory), connect_timeout_sec),
      connect_timeout_sec_(connect_timeout_sec),
      pool_(pool ? std::move(pool) : std::make_shared<HttpConnectionPool>(5)) {}

HttpClientResponse ReplicationAgent::request(
    std::string_view method,
    std::string_view uri,
    const Headers& headers,
    const std::optional<std::string>& body,
    const HttpRequestOptions& options) {
  const ParsedUri parsed_uri = parse_uri(uri);
  const auto& location = endpoint_factory_.location_for_uri(parsed_uri);

  // Ключ пула: (scheme, netloc, 0), как в replicationagent.py:188-192.
  const ConnectionPoolKey pool_key{location.scheme(), location.netloc(), 0};
  const double conn_timeout = options.connect_timeout_sec.value_or(connect_timeout_sec_);
  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                            std::chrono::duration<double>(std::max(0.05, options.timeout_sec)));

  const std::string host_header = location.is_tcp() ? location.netloc() : "localhost";

  for (int attempt = 0; attempt < 2; ++attempt) {
    bool from_pool = false;
    std::unique_ptr<TransportConnection> conn;
    if (attempt == 0 && options.use_connection_pool && pool_) {
      conn = pool_->acquire(pool_key);
      from_pool = (conn != nullptr);
    }
    if (!conn) {
      conn = endpoint_factory_.connect_for_uri(parsed_uri, conn_timeout);
    }
    try {
      auto [response, reusable] = transport::execute_http11_exchange(
          *conn,
          method,
          parsed_uri.origin_form(),
          uri,
          host_header,
          headers,
          body,
          options,
          deadline);
      if (reusable && options.use_connection_pool && pool_) {
        pool_->release(pool_key, std::move(conn));
      }
      return response;
    } catch (const ResponseFailedError&) {
      if (from_pool && pool_ && pool_->retry_automatically && attempt == 0 &&
          !options.on_body_chunk) {
        continue;
      }
      throw;
    } catch (const ConnectionFailedError& e) {
      if (from_pool && !e.is_timeout() && pool_ && pool_->retry_automatically &&
          attempt == 0 && !options.on_body_chunk) {
        continue;
      }
      throw;
    }
  }

  throw ConnectionFailedError("Failed to complete replication request to " + std::string(uri));
}

// ============================================================================
// BaseHttpClient, SimpleHttpClient, ReplicationClient (synapse/http/client.py)
// ============================================================================

std::string BaseHttpClient::build_user_agent(
    const pcp::config::HomeServerConfig& config) {
  std::string ua = pcp::get_version_string();
  if (config.server.user_agent_suffix.has_value() &&
      !config.server.user_agent_suffix->empty()) {
    ua += " " + *config.server.user_agent_suffix;
  }
  return ua;
}

BaseHttpClient::BaseHttpClient(std::string server_name,
                               pcp::util::Clock& clock,
                               std::string user_agent,
                               std::shared_ptr<HttpAgent> agent,
                               double default_timeout_sec)
    : server_name_(std::move(server_name)),
      clock_(&clock),
      user_agent_(std::move(user_agent)),
      agent_(std::move(agent)),
      default_timeout_sec_(default_timeout_sec) {}

BaseHttpClient::BaseHttpClient(const pcp::config::HomeServerConfig& config,
                               pcp::util::Clock& clock,
                               std::shared_ptr<HttpAgent> agent)
    : BaseHttpClient(config.server.server_name,
                     clock,
                     build_user_agent(config),
                     std::move(agent),
                     DEFAULT_HTTP_REQUEST_TIMEOUT_SEC) {}

HttpClientResponse BaseHttpClient::request(
    std::string_view method,
    std::string_view uri,
    const std::optional<std::string>& data,
    const std::optional<Headers>& headers_in,
    const HttpRequestOptions& options_in) {
  if (!agent_) {
    throw std::logic_error("BaseHttpClient has no configured HttpAgent");
  }

  const std::string method_str(method);
  const std::string uri_str(uri);
  const std::string redacted = redact_uri(uri_str);

  outgoing_requests_counter()
      .labels(pcp::metrics::LabelValues{method_str, server_name_})
      .inc();
  client_logger()->debugf("Sending request %s %s", method_str.c_str(), redacted.c_str());

  auto span_scope = pcp::logging::start_active_span(
      "outgoing-client-request",
      std::nullopt,
      {},
      {
          {std::string(pcp::logging::tags::SPAN_KIND),
           std::string(pcp::logging::tags::SPAN_KIND_RPC_CLIENT)},
          {std::string(pcp::logging::tags::HTTP_METHOD), method_str},
          {std::string(pcp::logging::tags::HTTP_URL), uri_str},
      },
      std::nullopt,
      false,
      true);

  try {
    Headers headers = headers_in.has_value() ? headers_in->copy() : Headers{};
    if (!headers.has_header("User-Agent")) {
      headers.add_raw_header("User-Agent", user_agent_);
    }

    HttpRequestOptions opts = options_in;
    if (opts.timeout_sec <= 0.0) {
      opts.timeout_sec = default_timeout_sec_;
    }

    HttpClientResponse response;
    try {
      response = agent_->request(method_str, uri_str, headers, data, opts);
    } catch (const ConnectionFailedError& e) {
      if (e.is_timeout()) {
        if (std::string_view(e.what()).find("connecting") != std::string_view::npos) {
          throw RequestTimedOutError("Timeout connecting to remote server");
        }
        throw RequestTimedOutError("Timeout waiting for response from remote server");
      }
      throw;
    }

    incoming_responses_counter()
        .labels(pcp::metrics::LabelValues{method_str, std::to_string(response.code), server_name_})
        .inc();
    client_logger()->infof(
        "Received response to %s %s: %d",
        method_str.c_str(),
        redacted.c_str(),
        response.code);
    return response;
  } catch (const std::exception& e) {
    incoming_responses_counter()
        .labels(pcp::metrics::LabelValues{method_str, "ERR", server_name_})
        .inc();
    client_logger()->infof(
        "Error sending request to  %s %s: %s",
        method_str.c_str(),
        redacted.c_str(),
        e.what());
    pcp::logging::set_tag(std::string(pcp::logging::tags::ERROR), true);
    pcp::logging::set_tag("error_reason", std::string(e.what()));
    throw;
  }
}

pcp::Json BaseHttpClient::post_urlencoded_get_json(
    std::string_view uri,
    const std::optional<QueryParams>& args,
    const std::optional<RawHeaders>& headers) {
  const std::string query_bytes = args.has_value() ? encode_query_args(*args) : std::string{};

  Headers actual_headers;
  actual_headers.set_raw_headers("Content-Type", {"application/x-www-form-urlencoded"});
  actual_headers.set_raw_headers("User-Agent", {user_agent_});
  actual_headers.set_raw_headers("Accept", {"application/json"});
  if (headers.has_value()) {
    actual_headers.update(*headers);
  }

  const HttpClientResponse response = request("POST", uri, query_bytes, actual_headers);
  if (response.is_2xx()) {
    return pcp::util::decode_json(response.body);
  }
  throw pcp::api::HttpResponseException(response.code, response.phrase, response.body);
}

pcp::Json BaseHttpClient::post_json_get_json(
    std::string_view uri,
    const pcp::Json& post_json_body,
    const std::optional<RawHeaders>& headers) {
  const std::string json_str = pcp::util::encode_canonical_json(post_json_body);
  client_logger()->debugf("HTTP POST %s -> %s", json_str.c_str(), redact_uri(uri).c_str());

  Headers actual_headers;
  actual_headers.set_raw_headers("Content-Type", {"application/json"});
  actual_headers.set_raw_headers("User-Agent", {user_agent_});
  actual_headers.set_raw_headers("Accept", {"application/json"});
  if (headers.has_value()) {
    actual_headers.update(*headers);
  }

  const HttpClientResponse response = request("POST", uri, json_str, actual_headers);
  if (response.is_2xx()) {
    return pcp::util::decode_json(response.body);
  }
  throw pcp::api::HttpResponseException(response.code, response.phrase, response.body);
}

pcp::Json BaseHttpClient::post_json(
    std::string_view uri,
    const pcp::Json& json_body,
    const std::optional<QueryParams>& args,
    const std::optional<RawHeaders>& headers) {
  const std::string target_uri =
      args.has_value() ? append_query_args(uri, *args) : std::string(uri);
  return post_json_get_json(target_uri, json_body, headers);
}

pcp::Json BaseHttpClient::get_json(
    std::string_view uri,
    const std::optional<QueryParams>& args,
    const std::optional<RawHeaders>& headers) {
  RawHeaders actual_headers;
  actual_headers["Accept"] = {"application/json"};
  if (headers.has_value()) {
    for (const auto& [k, v] : *headers) {
      actual_headers[k] = v;
    }
  }
  const std::string body = get_raw(uri, args, actual_headers);
  return pcp::util::decode_json(body);
}

pcp::Json BaseHttpClient::put_json(
    std::string_view uri,
    const pcp::Json& json_body,
    const std::optional<QueryParams>& args,
    const std::optional<RawHeaders>& headers) {
  const std::string target_uri =
      args.has_value() ? append_query_args(uri, *args) : std::string(uri);
  const std::string json_str = pcp::util::encode_canonical_json(json_body);

  Headers actual_headers;
  actual_headers.set_raw_headers("Content-Type", {"application/json"});
  actual_headers.set_raw_headers("User-Agent", {user_agent_});
  actual_headers.set_raw_headers("Accept", {"application/json"});
  if (headers.has_value()) {
    actual_headers.update(*headers);
  }

  const HttpClientResponse response = request("PUT", target_uri, json_str, actual_headers);
  if (response.is_2xx()) {
    return pcp::util::decode_json(response.body);
  }
  throw pcp::api::HttpResponseException(response.code, response.phrase, response.body);
}

pcp::Json BaseHttpClient::delete_json(
    std::string_view uri,
    const std::optional<QueryParams>& args,
    const std::optional<RawHeaders>& headers) {
  const std::string target_uri =
      args.has_value() ? append_query_args(uri, *args) : std::string(uri);

  Headers actual_headers;
  actual_headers.set_raw_headers("User-Agent", {user_agent_});
  actual_headers.set_raw_headers("Accept", {"application/json"});
  if (headers.has_value()) {
    actual_headers.update(*headers);
  }

  const HttpClientResponse response = request("DELETE", target_uri, std::nullopt, actual_headers);
  if (response.is_2xx()) {
    return pcp::util::decode_json(response.body);
  }
  throw pcp::api::HttpResponseException(response.code, response.phrase, response.body);
}

std::string BaseHttpClient::get_raw(
    std::string_view uri,
    const std::optional<QueryParams>& args,
    const std::optional<RawHeaders>& headers) {
  const std::string target_uri =
      args.has_value() ? append_query_args(uri, *args) : std::string(uri);

  Headers actual_headers;
  actual_headers.set_raw_headers("User-Agent", {user_agent_});
  if (headers.has_value()) {
    actual_headers.update(*headers);
  }

  const HttpClientResponse response = request("GET", target_uri, std::nullopt, actual_headers);
  if (response.is_2xx()) {
    return response.body;
  }
  throw pcp::api::HttpResponseException(response.code, response.phrase, response.body);
}

GetFileResult BaseHttpClient::get_file(
    std::string_view url,
    std::ostream& output_stream,
    std::optional<std::size_t> max_size,
    const std::optional<RawHeaders>& headers,
    const std::function<bool(const std::string&)>& is_allowed_content_type) {
  Headers actual_headers;
  actual_headers.set_raw_headers("User-Agent", {user_agent_});
  if (headers.has_value()) {
    actual_headers.update(*headers);
  }

  std::size_t total_written = 0;
  bool headers_checked = false;

  HttpRequestOptions opts;
  opts.timeout_sec = DEFAULT_HTTP_REQUEST_TIMEOUT_SEC;
  opts.max_response_size = max_size;

  opts.on_headers = [&](const HttpClientResponse& resp) {
    headers_checked = true;
    if (resp.code > 299) {
      client_logger()->warningf(
          "Got %d when downloading %s", resp.code, redact_uri(url).c_str());
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_GATEWAY,
          "Got error " + std::to_string(resp.code),
          pcp::api::Codes::UNKNOWN);
    }

    if (is_allowed_content_type) {
      if (const auto ct = resp.headers.get_first_header("Content-Type"); ct.has_value()) {
        if (!is_allowed_content_type(*ct)) {
          throw pcp::api::SynapseError(
              pcp::api::HttpStatus::BAD_GATEWAY,
              "Requested file's content type not allowed for this operation: " + *ct);
        }
      }
    }
  };

  opts.on_body_chunk = [&](std::string_view chunk) {
    output_stream.write(chunk.data(), static_cast<std::streamsize>(chunk.size()));
    if (!output_stream) {
      throw std::runtime_error("Failed to write downloaded file chunk to stream");
    }
    total_written += chunk.size();
  };

  try {
    const HttpClientResponse response = request("GET", url, std::nullopt, actual_headers, opts);

    // Если подставленный тестовый HttpAgent проигнорировал on_headers/on_body_chunk,
    // выполняем проверки и запись по буферизованному телу.
    if (!headers_checked) {
      if (response.code > 299) {
        client_logger()->warningf(
            "Got %d when downloading %s", response.code, redact_uri(url).c_str());
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::BAD_GATEWAY,
            "Got error " + std::to_string(response.code),
            pcp::api::Codes::UNKNOWN);
      }
      if (is_allowed_content_type) {
        if (const auto ct = response.headers.get_first_header("Content-Type"); ct.has_value()) {
          if (!is_allowed_content_type(*ct)) {
            throw pcp::api::SynapseError(
                pcp::api::HttpStatus::BAD_GATEWAY,
                "Requested file's content type not allowed for this operation: " + *ct);
          }
        }
      }
      total_written = read_body_with_max_size(response, output_stream, max_size);
    }

    GetFileResult result;
    result.length = total_written;
    result.headers = response.raw_headers();
    result.absolute_uri = response.request_uri;
    result.code = response.code;
    return result;
  } catch (const RequestTimedOutError&) {
    if (headers_checked) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_GATEWAY,
          "Requested file took too long to download",
          pcp::api::Codes::TOO_LARGE);
    }
    throw;
  } catch (const pcp::api::SynapseError&) {
    throw;
  } catch (const BodyExceededMaxSize&) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_GATEWAY,
        "Requested file is too large > " +
            (max_size.has_value() ? std::to_string(*max_size) : std::string("None")) + " bytes",
        pcp::api::Codes::TOO_LARGE);
  } catch (const std::exception& e) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_GATEWAY,
        std::string("Failed to download remote body: ") + e.what());
  }
}

SimpleHttpClient::SimpleHttpClient(
    const pcp::config::HomeServerConfig& config,
    pcp::util::Clock& clock,
    std::optional<pcp::util::IpSet> ip_allowlist,
    std::optional<pcp::util::IpSet> ip_blocklist,
    bool use_proxy,
    std::shared_ptr<pcp::crypto::ClientTLSOptionsFactory> tls_factory,
    bool follow_redirects,
    BlocklistingDnsResolver::LookupFunc custom_dns_lookup)
    : BaseHttpClient(config, clock, nullptr),
      ip_allowlist_(std::move(ip_allowlist)),
      ip_blocklist_(std::move(ip_blocklist)) {
  const std::size_t max_per_host = std::max<std::size_t>(
      static_cast<std::size_t>(100.0 * config.caches.global_factor), 5);
  pool_ = std::make_shared<HttpConnectionPool>(
      max_per_host, DEFAULT_CONNECTION_POOL_IDLE_TIMEOUT_SEC);

  auto proxy_resolver = std::make_shared<BlocklistingDnsResolver>(
      std::nullopt, std::nullopt, custom_dns_lookup);
  auto dest_resolver = (ip_blocklist_.has_value() && !ip_blocklist_->empty())
                           ? std::make_shared<BlocklistingDnsResolver>(
                                 ip_allowlist_, ip_blocklist_, std::move(custom_dns_lookup))
                           : proxy_resolver;

  if (!tls_factory) {
    tls_factory = std::make_shared<pcp::crypto::RegularPolicyForHTTPS>(
        config.tls.use_insecure_ssl_client_just_for_testing_do_not_use);
  }

  ProxyAgent::Options proxy_opts;
  proxy_opts.resolver = std::move(dest_resolver);
  proxy_opts.proxy_resolver = std::move(proxy_resolver);
  proxy_opts.context_factory = std::move(tls_factory);
  proxy_opts.connect_timeout_sec = DEFAULT_HTTP_CONNECT_TIMEOUT_SEC;
  proxy_opts.pool = pool_;
  if (use_proxy) {
    proxy_opts.proxy_config = config.server.proxy_config;
  }

  std::shared_ptr<HttpAgent> built_agent = std::make_shared<ProxyAgent>(std::move(proxy_opts));

  if (ip_blocklist_.has_value() && !ip_blocklist_->empty()) {
    built_agent = std::make_shared<BlocklistingAgentWrapper>(
        std::move(built_agent), *ip_blocklist_, ip_allowlist_);
  }

  if (follow_redirects) {
    built_agent = std::make_shared<RedirectAgent>(std::move(built_agent));
  }

  agent_ = std::move(built_agent);
}

ReplicationClient::ReplicationClient(
    const pcp::config::HomeServerConfig& config,
    pcp::util::Clock& clock,
    std::shared_ptr<pcp::crypto::ClientTLSOptionsFactory> tls_factory)
    : BaseHttpClient(config, clock, nullptr),
      pool_(std::make_shared<HttpConnectionPool>(5, DEFAULT_CONNECTION_POOL_IDLE_TIMEOUT_SEC)) {
  if (!tls_factory) {
    tls_factory = std::make_shared<pcp::crypto::RegularPolicyForHTTPS>(
        config.tls.use_insecure_ssl_client_just_for_testing_do_not_use);
  }
  agent_ = std::make_shared<ReplicationAgent>(
      config.worker.instance_map,
      std::move(tls_factory),
      DEFAULT_HTTP_ENDPOINT_TIMEOUT_SEC,
      pool_);
}

HttpClientResponse ReplicationClient::request(
    std::string_view method,
    std::string_view uri,
    const std::optional<std::string>& data,
    const std::optional<Headers>& headers_in,
    const HttpRequestOptions& options_in) {
  const std::string method_str(method);
  const std::string uri_str(uri);

  outgoing_requests_counter()
      .labels(pcp::metrics::LabelValues{method_str, server_name_})
      .inc();
  client_logger()->debugf("Sending request %s %s", method_str.c_str(), uri_str.c_str());

  auto span_scope = pcp::logging::start_active_span(
      "outgoing-replication-request",
      std::nullopt,
      {},
      {
          {std::string(pcp::logging::tags::SPAN_KIND),
           std::string(pcp::logging::tags::SPAN_KIND_RPC_CLIENT)},
          {std::string(pcp::logging::tags::HTTP_METHOD), method_str},
          {std::string(pcp::logging::tags::HTTP_URL), uri_str},
      },
      std::nullopt,
      false,
      true);

  try {
    Headers headers = headers_in.has_value() ? headers_in->copy() : Headers{};
    HttpRequestOptions opts = options_in;
    if (opts.timeout_sec <= 0.0) {
      opts.timeout_sec = default_timeout_sec_;
    }

    HttpClientResponse response;
    try {
      response = agent_->request(method_str, uri_str, headers, data, opts);
    } catch (const ConnectionFailedError& e) {
      if (e.is_timeout()) {
        throw RequestTimedOutError("Timeout waiting for response from remote server");
      }
      throw;
    }

    incoming_responses_counter()
        .labels(pcp::metrics::LabelValues{method_str, std::to_string(response.code), server_name_})
        .inc();
    client_logger()->infof(
        "Received response to %s %s: %d", method_str.c_str(), uri_str.c_str(), response.code);
    return response;
  } catch (const std::exception& e) {
    incoming_responses_counter()
        .labels(pcp::metrics::LabelValues{method_str, "ERR", server_name_})
        .inc();
    client_logger()->infof(
        "Error sending request to  %s %s: %s",
        method_str.c_str(),
        uri_str.c_str(),
        e.what());
    pcp::logging::set_tag(std::string(pcp::logging::tags::ERROR), true);
    pcp::logging::set_tag("error_reason", std::string(e.what()));
    throw;
  }
}

// ============================================================================
// ProxyResource и ProxySite (synapse/http/proxy.py)
// ============================================================================

ProxyResource::ProxyResource(std::shared_ptr<HttpAgent> federation_agent,
                             std::string proxy_authorization_secret)
    : federation_agent_(std::move(federation_agent)),
      proxy_authorization_secret_(std::move(proxy_authorization_secret)) {
  if (!federation_agent_) {
    throw std::invalid_argument("ProxyResource requires a non-null federation_agent");
  }
  if (proxy_authorization_secret_.empty()) {
    throw std::invalid_argument("ProxyResource requires a non-empty worker_replication_secret");
  }
}

void ProxyResource::check_auth(const InboundProxyRequest& request) const {
  const auto auth_headers = request.headers.get_raw_headers("Proxy-Authorization");
  if (!auth_headers.has_value() || auth_headers->empty()) {
    throw pcp::api::InvalidProxyCredentialsError(
        "Missing Proxy-Authorization header.", pcp::api::Codes::MISSING_TOKEN);
  }
  if (auth_headers->size() > 1) {
    throw pcp::api::InvalidProxyCredentialsError(
        "Too many Proxy-Authorization headers.", pcp::api::Codes::UNAUTHORIZED);
  }

  const std::string& header_val = auth_headers->front();
  const std::size_t space = header_val.find(' ');
  if (space != std::string::npos &&
      header_val.find(' ', space + 1) == std::string::npos &&
      std::string_view(header_val).substr(0, space) == "Bearer") {
    const std::string_view received_secret = std::string_view(header_val).substr(space + 1);
    if (constant_time_equals(proxy_authorization_secret_, received_secret)) {
      return;
    }
  }

  throw pcp::api::InvalidProxyCredentialsError(
      "Invalid Proxy-Authorization header.", pcp::api::Codes::UNAUTHORIZED);
}

Headers ProxyResource::filter_hop_by_hop_headers(const Headers& response_headers) {
  std::set<std::string> strip;
  for (std::string_view h : HOP_BY_HOP_HEADERS_LOWERCASE) {
    strip.emplace(h);
  }
  if (const auto conn_hdr = response_headers.get_first_header("Connection");
      conn_hdr.has_value()) {
    auto extra = parse_connection_header_value(*conn_hdr);
    strip.insert(extra.begin(), extra.end());
  }

  Headers filtered;
  for (const auto& [name, values] : response_headers.entries()) {
    if (strip.contains(Headers::to_lower_ascii(name))) {
      continue;
    }
    filtered.set_raw_headers(name, values);
  }
  return filtered;
}

OutboundProxyResponse ProxyResource::handle_request(
    const InboundProxyRequest& request) const {
  try {
    const ParsedUri parsed = parse_uri(request.uri);
    if (parsed.scheme != "matrix-federation") {
      throw SchemeNotSupported("ProxyResource only handles matrix-federation:// requests");
    }

    check_auth(request);

    Headers outbound_headers;
    for (std::string_view header_name : {"User-Agent", "Authorization", "Content-Type"}) {
      if (const auto val = request.headers.get_first_header(header_name);
          val.has_value() && !val->empty()) {
        outbound_headers.add_raw_header(header_name, *val);
      }
    }

    HttpRequestOptions opts;
    opts.timeout_sec = DEFAULT_PROXY_RESOURCE_TIMEOUT_SEC;

    const std::optional<std::string> body_opt =
        request.body.empty() ? std::nullopt : std::optional<std::string>(request.body);
    const HttpClientResponse upstream = federation_agent_->request(
        request.method, request.uri, outbound_headers, body_opt, opts);

    OutboundProxyResponse out;
    out.code = upstream.code;
    out.headers = filter_hop_by_hop_headers(upstream.headers);
    out.body = upstream.body;
    return out;
  } catch (const pcp::api::InvalidProxyCredentialsError& e) {
    OutboundProxyResponse err_resp;
    err_resp.code = e.code;
    err_resp.headers.set_raw_headers("Content-Type", {"application/json"});
    err_resp.body = pcp::Json{{"errcode", e.errcode}, {"err", e.msg}}.dump();
    return err_resp;
  } catch (const std::exception& e) {
    proxy_logger()->warningf(
        "ProxyResource: Error when proxying request: %s %s -> %s",
        request.method.c_str(),
        request.uri.c_str(),
        e.what());
    OutboundProxyResponse err_resp;
    err_resp.code = pcp::api::HttpStatus::BAD_GATEWAY;
    err_resp.headers.set_raw_headers("Content-Type", {"application/json"});
    err_resp.body = pcp::Json{
        {"errcode", std::string(pcp::api::Codes::UNKNOWN)},
        {"err",
         "ProxyResource: Error when proxying request: " + request.method + " " +
             request.uri + " -> " + e.what()},
    }
                        .dump();
    return err_resp;
  }
}

ProxySite::ProxySite(std::shared_ptr<ProxyResource> proxy_resource,
                     FallbackHandler fallback_handler)
    : proxy_resource_(std::move(proxy_resource)),
      fallback_handler_(std::move(fallback_handler)) {}

bool ProxySite::should_proxy(const InboundProxyRequest& request) const {
  try {
    return parse_uri(request.uri).scheme == "matrix-federation";
  } catch (...) {
    return false;
  }
}

OutboundProxyResponse ProxySite::dispatch(const InboundProxyRequest& request) const {
  if (should_proxy(request) && proxy_resource_) {
    return proxy_resource_->handle_request(request);
  }
  if (fallback_handler_) {
    return fallback_handler_(request);
  }
  OutboundProxyResponse not_found;
  not_found.code = pcp::api::HttpStatus::NOT_FOUND;
  not_found.headers.set_raw_headers("Content-Type", {"application/json"});
  not_found.body = pcp::api::cs_error("Unrecognized request", pcp::api::Codes::UNRECOGNIZED).dump();
  return not_found;
}

// ============================================================================
// Проксирование сервисов приложений (synapse/http/appservice_proxy.py, MSC4512)
// ============================================================================

void check_path_allowed_for_appservice(
    const pcp::config::ApplicationService& appservice,
    std::string_view path) {
  if (has_dot_segments(path)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Path must not contain '.' or '..' segments",
        pcp::api::Codes::AS_FEDPROXY_PATH_NOT_ALLOWED);
  }

  // Запрещаем контрабанду query-параметров или фрагмента в path.
  if (path.find('?') != std::string_view::npos || path.find('#') != std::string_view::npos) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Path must not contain a query string or fragment",
        pcp::api::Codes::AS_FEDPROXY_PATH_NOT_ALLOWED);
  }

  if (!appservice.proxy_prefix.has_value()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Application service does not have a proxy prefix",
        pcp::api::Codes::AS_FEDPROXY_NO_PROXY_PREFIX);
  }

  const std::string escaped_prefix = regex_escape_ecmascript(appservice.proxy_prefix->path_prefix);
  const std::regex pattern(
      "^/_matrix/federation/(?:unstable/[^/]+|v[^/]+)/" + escaped_prefix + "(/.*)?$");
  if (!std::regex_match(path.begin(), path.end(), pattern)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Path must be under /_matrix/federation/<version>/" +
            appservice.proxy_prefix->path_prefix,
        pcp::api::Codes::AS_FEDPROXY_PATH_NOT_ALLOWED);
  }
}

OutboundProxyResponse proxy_request_to_appservice(
    const InboundProxyRequest& request,
    HttpAgent& proxied_http_agent,
    const pcp::config::ApplicationService& appservice,
    const std::map<std::string, std::string>& extra_request_headers) {
  if (!appservice.proxy_url.has_value() || !appservice.hs_token.has_value()) {
    throw std::invalid_argument(
        "ApplicationService must have proxy_url and hs_token set for proxy_request_to_appservice");
  }

  const std::size_t q_pos = request.uri.find('?');
  const std::string_view request_path =
      q_pos == std::string::npos ? std::string_view(request.uri)
                                 : std::string_view(request.uri).substr(0, q_pos);
  if (has_dot_segments(request_path)) {
    OutboundProxyResponse resp;
    resp.code = pcp::api::HttpStatus::BAD_REQUEST;
    resp.headers.set_raw_headers("Content-Type", {"application/json"});
    resp.body =
        pcp::api::cs_error("Request path is not allowed", pcp::api::Codes::INVALID_PARAM).dump();
    return resp;
  }

  const std::string target_uri =
      *appservice.proxy_url + strip_access_token_from_uri(request.uri);

  Headers outbound_headers;
  for (const auto& [name, values] : request.headers.entries()) {
    const std::string lower = Headers::to_lower_ascii(name);
    if (lower == "content-type" || lower == "accept" || lower == "accept-language") {
      outbound_headers.set_raw_headers(name, values);
    }
  }
  outbound_headers.set_raw_headers("Authorization", {"Bearer " + *appservice.hs_token});
  for (const auto& [name, value] : extra_request_headers) {
    outbound_headers.set_raw_headers(name, {value});
  }

  HttpRequestOptions opts;
  opts.timeout_sec = DEFAULT_APPSERVICE_PROXY_TIMEOUT_SEC;

  try {
    const std::optional<std::string> body_opt =
        request.body.empty() ? std::nullopt : std::optional<std::string>(request.body);
    const HttpClientResponse upstream = proxied_http_agent.request(
        request.method, target_uri, outbound_headers, body_opt, opts);

    OutboundProxyResponse out;
    out.code = upstream.code;
    out.headers = ProxyResource::filter_hop_by_hop_headers(upstream.headers);
    // Устанавливаем стандартные CORS-заголовки Synapse (set_cors_headers).
    out.headers.set_raw_headers("Access-Control-Allow-Origin", {"*"});
    out.headers.set_raw_headers(
        "Access-Control-Allow-Methods", {"GET, HEAD, POST, PUT, DELETE, OPTIONS"});
    out.headers.set_raw_headers(
        "Access-Control-Allow-Headers",
        {"X-Requested-With, Content-Type, Authorization, Date"});
    out.body = upstream.body;
    return out;
  } catch (const std::exception& e) {
    appservice_proxy_logger()->warningf(
        "Error proxying request to application service %s at %s: %s",
        appservice.id.c_str(),
        redact_uri(target_uri).c_str(),
        e.what());
    OutboundProxyResponse err_resp;
    err_resp.code = pcp::api::HttpStatus::INTERNAL_SERVER_ERROR;
    err_resp.headers.set_raw_headers("Content-Type", {"application/json"});
    err_resp.body = pcp::api::cs_error("Internal server error", pcp::api::Codes::UNKNOWN).dump();
    return err_resp;
  }
}

std::pair<int, std::optional<pcp::Json>> send_federation_request_from_appservice(
    std::string_view own_server_name,
    const pcp::config::ApplicationService& appservice,
    std::string_view method,
    const std::string& destination,
    const std::string& path,
    const std::optional<pcp::Json>& data,
    const std::optional<QueryParams>& args,
    const DirectFederationRequestFn& send_direct_fn) {
  check_path_allowed_for_appservice(appservice, path);

  if (destination == own_server_name) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Cannot target this homeserver itself",
        pcp::api::Codes::AS_FEDPROXY_DESTINATION_DENIED);
  }

  const std::string method_upper = to_upper_ascii_str(method);
  if (method_upper != "GET" && method_upper != "PUT" &&
      method_upper != "POST" && method_upper != "DELETE") {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Unsupported method " + std::string(method),
        pcp::api::Codes::INVALID_PARAM);
  }

  if (!send_direct_fn) {
    throw std::invalid_argument("send_direct_fn callback must not be null");
  }

  try {
    pcp::Json content = send_direct_fn(method_upper, destination, path, args, data);
    return {pcp::api::HttpStatus::OK, std::move(content)};
  } catch (const pcp::api::HttpResponseException& e) {
    std::optional<pcp::Json> content;
    try {
      content = pcp::util::decode_json(e.response);
    } catch (...) {
      content = std::nullopt;
    }
    return {e.code, std::move(content)};
  } catch (const pcp::api::FederationDeniedError& e) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        e.msg,
        pcp::api::Codes::AS_FEDPROXY_DESTINATION_DENIED);
  } catch (const pcp::api::RequestSendFailed& e) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_GATEWAY,
        e.what(),
        pcp::api::Codes::AS_FEDPROXY_CONNECTION_FAILED);
  }
}

}  // namespace pcp::http
