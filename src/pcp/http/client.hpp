#pragma once

// Исходящий HTTP/HTTPS-клиент, пул соединений, защита от SSRF/DNS-rebinding,
// HTTP/HTTPS/CONNECT-прокси, агент репликации (TCP/TLS/UNIX) и проксирование
// запросов федерации и сервисов приложений (MSC4512).
//
// Полный перевод на C++23 модулей Matrix Synapse v1.167.1:
// - synapse/http/__init__.py (RequestTimedOutError, redact_uri)
// - synapse/http/client.py
// - synapse/http/proxyagent.py
// - synapse/http/connectproxyclient.py
// - synapse/http/proxy.py
// - synapse/http/appservice_proxy.py
// - synapse/http/replicationagent.py

#include "pcp/pch.hpp"

#include "pcp/api/errors.hpp"
#include "pcp/config/experimental_modules.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/config/server.hpp"
#include "pcp/config/workers.hpp"
#include "pcp/crypto/context_factory.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/runtime_helpers.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <istream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <ostream>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

namespace pcp::http {

// ============================================================================
// Константы таймаутов, перенаправлений и hop-by-hop заголовков
// ============================================================================

inline constexpr double DEFAULT_HTTP_REQUEST_TIMEOUT_SEC = 60.0;
inline constexpr double DEFAULT_HTTP_CONNECT_TIMEOUT_SEC = 15.0;
inline constexpr double DEFAULT_HTTP_ENDPOINT_TIMEOUT_SEC = 30.0;
inline constexpr double DEFAULT_HTTP_FILE_DOWNLOAD_TIMEOUT_SEC = 30.0;
inline constexpr double DEFAULT_PROXY_RESOURCE_TIMEOUT_SEC = 90.0;
inline constexpr double DEFAULT_APPSERVICE_PROXY_TIMEOUT_SEC = 30.0;
inline constexpr double DEFAULT_CONNECTION_POOL_IDLE_TIMEOUT_SEC = 120.0;
inline constexpr std::size_t DEFAULT_MAX_REDIRECTS = 20;
inline constexpr std::uint16_t DEFAULT_PROXY_PORT = 1080;

// Заголовки «hop-by-hop» согласно RFC 2616 §13.5.1 и RFC 9110 §7.6.1
// (не пересылаются прокси-серверами дальше непосредственного получателя).
inline constexpr std::array<std::string_view, 8> HOP_BY_HOP_HEADERS_LOWERCASE = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
};

// ============================================================================
// Метрики Prometheus (synapse/http/client.py)
// ============================================================================

pcp::metrics::Counter& outgoing_requests_counter();
pcp::metrics::Counter& incoming_responses_counter();

// ============================================================================
// Исключения HTTP-клиента и транспортного уровня
// ============================================================================

// Исключение истечения таймаута исходящего HTTP-запроса (HTTP 504).
class RequestTimedOutError : public pcp::api::SynapseError {
 public:
  explicit RequestTimedOutError(std::string_view msg = "Timeout waiting for response from remote server");
};

// Исключение превышения максимально допустимого размера тела HTTP-ответа.
class BodyExceededMaxSize : public std::runtime_error {
 public:
  explicit BodyExceededMaxSize(const std::string& msg = "HTTP response body exceeded max size")
      : std::runtime_error(msg) {}
};

// Исключение неподдерживаемой схемы URI (аналог twisted.web.error.SchemeNotSupported).
class SchemeNotSupported : public std::runtime_error {
 public:
  explicit SchemeNotSupported(const std::string& msg) : std::runtime_error(msg) {}
};

// Исключение сбоя установки туннеля HTTP CONNECT через прокси.
class ProxyConnectError : public std::runtime_error {
 public:
  explicit ProxyConnectError(const std::string& msg) : std::runtime_error(msg) {}
};

// Базовая сетевая ошибка установления или ведения TCP/TLS/UNIX-соединения.
class ConnectionFailedError : public std::runtime_error {
 public:
  ConnectionFailedError(const std::string& msg,
                        int os_errno_in = 0,
                        bool is_timeout_in = false,
                        bool is_tls_error_in = false)
      : std::runtime_error(msg),
        os_errno_(os_errno_in),
        is_timeout_(is_timeout_in),
        is_tls_error_(is_tls_error_in) {}

  [[nodiscard]] int os_errno() const noexcept { return os_errno_; }
  [[nodiscard]] bool is_timeout() const noexcept { return is_timeout_; }
  [[nodiscard]] bool is_tls_error() const noexcept { return is_tls_error_; }

 private:
  int os_errno_ = 0;
  bool is_timeout_ = false;
  bool is_tls_error_ = false;
};

// Ошибка DNS-разрешения имени хоста или блокировки всех разрешённых IP-адресов
// (аналог twisted.internet.error.DNSLookupError).
class DnsLookupError : public ConnectionFailedError {
 public:
  explicit DnsLookupError(const std::string& msg, int gai_code_in = 0)
      : ConnectionFailedError(msg, 0, false, false), gai_code_(gai_code_in) {}

  [[nodiscard]] int gai_code() const noexcept { return gai_code_; }

 private:
  int gai_code_ = 0;
};

// Ошибка чтения или разбора HTTP-ответа после отправки запроса (аналог ResponseFailed).
class ResponseFailedError : public std::runtime_error {
 public:
  explicit ResponseFailedError(const std::string& msg) : std::runtime_error(msg) {}
};

// ============================================================================
// Базовые типы заголовков, параметров запроса и разбора URI
// ============================================================================

// Словарь сырых HTTP-заголовков (имя -> список значений).
using RawHeaders = std::map<std::string, std::vector<std::string>>;

// Параметры строки запроса (имя -> список значений).
using QueryParams = std::map<std::string, std::vector<std::string>>;

// Регистронезависимый контейнер HTTP-заголовков, сохраняющий канонический регистр
// (перевод twisted.web.http_headers.Headers).
class Headers {
 public:
  Headers() = default;
  explicit Headers(const RawHeaders& raw_headers);
  explicit Headers(const std::map<std::string, std::string>& single_headers);

  [[nodiscard]] bool has_header(std::string_view name) const;
  [[nodiscard]] std::optional<std::vector<std::string>> get_raw_headers(
      std::string_view name) const;
  [[nodiscard]] std::optional<std::string> get_first_header(
      std::string_view name) const;

  void add_raw_header(std::string_view name, std::string value);
  void set_raw_headers(std::string_view name, std::vector<std::string> values);
  void remove_header(std::string_view name);

  void update(const RawHeaders& raw_headers);
  void update(const std::map<std::string, std::string>& single_headers);
  void update(const Headers& other);

  [[nodiscard]] RawHeaders get_all_raw_headers() const;
  [[nodiscard]] std::vector<std::pair<std::string, std::vector<std::string>>> entries() const;
  [[nodiscard]] Headers copy() const { return *this; }
  [[nodiscard]] bool empty() const noexcept { return headers_.empty(); }
  [[nodiscard]] std::size_t size() const noexcept { return headers_.size(); }

  [[nodiscard]] static std::string canonicalize_name(std::string_view name);
  [[nodiscard]] static std::string to_lower_ascii(std::string_view s);

 private:
  struct Entry {
    std::string canonical_name;
    std::vector<std::string> values;
  };

  // Ключ — имя заголовка в нижнем регистре ASCII.
  std::map<std::string, Entry> headers_;
};

// Разобранный URI по RFC 3986 (аналог twisted.web.client.URI + urllib.parse.urlparse).
struct ParsedUri {
  std::string scheme;
  std::string userinfo;
  std::optional<std::string> username;
  std::optional<std::string> password;
  // Имя хоста без квадратных скобок (для IPv6 — например, "::1").
  std::string host;
  // Имя хоста как записано в URI (для IPv6 — в квадратных скобках "[::1]").
  std::string host_literal;
  // Компонент netloc без userinfo: "<host_literal>[:<port>]".
  std::string netloc;
  std::optional<std::uint16_t> port;
  std::string path;
  std::string query;
  std::string fragment;

  // Возвращает явно заданный порт или порт по умолчанию для схемы (80/443/8448).
  [[nodiscard]] std::uint16_t effective_port() const noexcept;

  // Возвращает origin-form для стартовой строки HTTP-запроса ("/path?query" или "/").
  [[nodiscard]] std::string origin_form() const;

  // Сериализует разобранный URI обратно в строку.
  [[nodiscard]] std::string to_string() const;

  [[nodiscard]] bool operator==(const ParsedUri&) const = default;
};

// Проверяет, что URI состоит исключительно из печатных ASCII без пробелов ([\x21-\x7e]+).
[[nodiscard]] bool is_valid_uri(std::string_view uri) noexcept;

// Разбирает URI по RFC 3986; при некорректном синтаксисе выбрасывает std::invalid_argument.
[[nodiscard]] ParsedUri parse_uri(std::string_view uri);

// Заменяет значения параметров access_token и client_secret в URI на "<redacted>"
// (перевод synapse.http.redact_uri).
[[nodiscard]] std::string redact_uri(std::string_view uri);

// Кодирует параметры запроса в application/x-www-form-urlencoded (encode_query_args).
[[nodiscard]] std::string encode_query_args(const QueryParams& args);
[[nodiscard]] std::string encode_query_args(
    const std::map<std::string, std::string>& args);
[[nodiscard]] std::string encode_query_args(
    const std::vector<std::pair<std::string, std::string>>& args);

// Присоединяет query-параметры к URI (корректно учитывая наличие '?' в исходном URI).
[[nodiscard]] std::string append_query_args(std::string_view uri,
                                            const QueryParams& args);

// Проверяет, означает ли HTTP-ошибка нереализованный эндпоинт Matrix (client.py:1360).
[[nodiscard]] bool is_unknown_endpoint(
    const pcp::api::HttpResponseException& e,
    const std::optional<pcp::api::SynapseError>& synapse_error = std::nullopt);

// Сравнивает IP-адрес с чёрным и белым списками (client.py:_is_ip_blocked).
// Возвращает true, если ip_address входит в blocklist и отсутствует в allowlist.
[[nodiscard]] bool is_ip_blocked(
    const pcp::util::IpAddress& ip_address,
    const std::optional<pcp::util::IpSet>& allowlist,
    const pcp::util::IpSet& blocklist) noexcept;

// Разбирает значение заголовка Connection на множество имён заголовков в нижнем регистре
// (proxy.py:parse_connection_header_value).
[[nodiscard]] std::set<std::string> parse_connection_header_value(
    std::string_view connection_header_value);

// Проверяет наличие сегментов "." или ".." в пути после однократного percent-декодирования
// (appservice_proxy.py:has_dot_segments).
[[nodiscard]] bool has_dot_segments(std::string_view path);

// Удаляет query-параметр access_token (без учёта регистра) из URI
// (appservice_proxy.py:strip_access_token_from_uri).
[[nodiscard]] std::string strip_access_token_from_uri(std::string_view uri);

// Проверяет, должен ли запрос к host идти в обход HTTP/HTTPS-прокси согласно no_proxy_hosts
// (аналог urllib.request.proxy_bypass_environment).
[[nodiscard]] bool should_bypass_proxy(
    std::string_view host,
    const pcp::config::ProxyConfig& proxy_config);

// ============================================================================
// Учётные данные и разбор URL прокси (connectproxyclient.py + proxyagent.py)
// ============================================================================

// Базовый интерфейс учётных данных аутентификации прокси-сервера.
class ProxyCredentials {
 public:
  virtual ~ProxyCredentials() = default;

  // Возвращает значение заголовка Proxy-Authorization (например, "Basic ..." или "Bearer ...").
  [[nodiscard]] virtual std::string as_proxy_authorization_value() const = 0;
};

// Базовая HTTP-аутентификация прокси: "Basic " + standard Base64(username:password).
class BasicProxyCredentials final : public ProxyCredentials {
 public:
  explicit BasicProxyCredentials(std::string username_password);
  BasicProxyCredentials(std::string_view username, std::string_view password);

  [[nodiscard]] std::string as_proxy_authorization_value() const override;
  [[nodiscard]] const std::string& username_password() const noexcept {
    return username_password_;
  }

 private:
  std::string username_password_;
};

// Bearer-аутентификация прокси (используется для проксирования федерации между воркерами).
class BearerProxyCredentials final : public ProxyCredentials {
 public:
  explicit BearerProxyCredentials(std::string access_token);

  [[nodiscard]] std::string as_proxy_authorization_value() const override;
  [[nodiscard]] const std::string& access_token() const noexcept {
    return access_token_;
  }

 private:
  std::string access_token_;
};

// Разобранная строка конфигурации прокси "[scheme://][user:pass@]host[:port]".
struct ParsedProxy {
  std::string scheme;
  std::string host;
  std::uint16_t port = DEFAULT_PROXY_PORT;
  std::shared_ptr<ProxyCredentials> credentials;
};

// Разбирает строку подключения к прокси (перевод proxyagent.py:parse_proxy).
// Выбрасывает std::invalid_argument при отсутствии хоста или неподдерживаемой схеме.
[[nodiscard]] ParsedProxy parse_proxy(
    std::string_view proxy,
    std::string_view default_scheme = "http",
    std::uint16_t default_port = DEFAULT_PROXY_PORT);

// ============================================================================
// Ответ HTTP-клиента, параметры запроса, потоковое чтение и MSC3916 Multipart
// ============================================================================

struct HttpClientResponse;

// Параметры выполнения одного исходящего HTTP-запроса.
struct HttpRequestOptions {
  // Общий таймаут ожидания заголовков/ответа (секунды).
  double timeout_sec = DEFAULT_HTTP_REQUEST_TIMEOUT_SEC;

  // Таймаут установки TCP/TLS-соединения (если не задан — используется таймаут агента).
  std::optional<double> connect_timeout_sec;

  // Необязательный жёсткий лимит размера тела ответа в байтах.
  // При превышении соединение немедленно разрывается с выбросом BodyExceededMaxSize.
  std::optional<std::size_t> max_response_size;

  // Если задан, вызывается сразу после разбора статуса и заголовков ответа (до чтения тела).
  // Выброс исключения из колбэка немедленно прерывает чтение тела.
  std::function<void(const HttpClientResponse&)> on_headers;

  // Если задан, фрагменты тела ответа передаются в этот колбэк потоково и не буферизуются
  // в response.body.
  std::function<void(std::string_view)> on_body_chunk;

  // Автоматическая распаковка Content-Encoding: gzip / deflate через zlib.
  bool auto_decompress = false;

  // Разрешить использование бэкенда libcurl при компиляции с PCP_HAS_CURL.
  bool use_curl_if_available = false;

  // Явное переопределение имени хоста для SNI и проверки сертификата TLS
  // (используется MatrixFederationAgent при подключении к SRV-цели).
  std::optional<std::string> tls_verify_hostname_override;

  // Использовать ли пул постоянных HTTP/1.1-соединений для этого запроса.
  bool use_connection_pool = true;
};

// Представление HTTP-ответа (аналог twisted.web.iweb.IResponse + тело).
struct HttpClientResponse {
  int code = 0;
  std::string phrase;
  std::string version = "HTTP/1.1";
  Headers headers;
  std::string body;
  // Значение заголовка Content-Length, либо std::nullopt (UNKNOWN_LENGTH).
  std::optional<std::int64_t> length;
  std::string request_method;
  std::string request_uri;

  [[nodiscard]] bool is_2xx() const noexcept { return code >= 200 && code < 300; }
  [[nodiscard]] bool is_redirect() const noexcept {
    return code == 301 || code == 302 || code == 303 || code == 307 || code == 308;
  }
  [[nodiscard]] RawHeaders raw_headers() const { return headers.get_all_raw_headers(); }
};

// Записывает тело HTTP-ответа в поток с проверкой максимального размера
// (перевод read_body_with_max_size из synapse/http/client.py).
// Выбрасывает BodyExceededMaxSize при превышении max_size.
[[nodiscard]] std::size_t read_body_with_max_size(
    const HttpClientResponse& response,
    std::ostream& output_stream,
    std::optional<std::size_t> max_size);

// Перегрузка для записи в пользовательский приёмник байтов.
[[nodiscard]] std::size_t read_body_with_max_size(
    const HttpClientResponse& response,
    const std::function<void(std::string_view)>& writer,
    std::optional<std::size_t> max_size);

// Разобранный MSC3916 multipart/mixed ответ загрузки медиа по федерации
// (перевод MultipartResponse из synapse/http/client.py).
struct MultipartResponse {
  std::string json = "{}";
  std::optional<std::size_t> length;
  std::optional<std::string> content_type;
  std::optional<std::string> disposition;
  std::optional<std::string> url;

  [[nodiscard]] bool operator==(const MultipartResponse&) const = default;
};

// Потоковый парсер MSC3916 multipart/mixed ответов (перевод _MultipartParserProtocol).
class MultipartMixedParser {
 public:
  MultipartMixedParser(std::string boundary,
                       std::function<void(std::string_view)> file_writer,
                       std::optional<std::size_t> max_length = std::nullopt);

  MultipartMixedParser(std::string boundary,
                       std::ostream& output_stream,
                       std::optional<std::size_t> max_length = std::nullopt);

  // Подаёт очередной фрагмент сырого тела ответа. Выбрасывает BodyExceededMaxSize
  // при достижении max_length или std::invalid_argument при нарушении формата MSC3916.
  void feed(std::string_view chunk);

  // Завершает разбор и возвращает итоговый MultipartResponse.
  [[nodiscard]] MultipartResponse finish();

 private:
  enum class State : std::uint8_t {
    Preamble,
    PartHeaders,
    PartBody,
    Done,
  };

  void process_buffer();
  void on_part_begin();
  void on_header_line(std::string_view line);
  void on_part_data(std::string_view data);
  void on_part_end();

  std::string boundary_;
  std::string delimiter_;
  std::string crlf_delimiter_;
  std::function<void(std::string_view)> file_writer_;
  std::optional<std::size_t> max_length_;

  State state_ = State::Preamble;
  std::string buffer_;
  MultipartResponse response_;
  bool has_redirect_ = false;
  std::size_t file_length_ = 0;
  std::size_t total_length_ = 0;
  std::size_t part_count_ = 0;
  std::size_t part_header_count_ = 0;
  std::string json_buffer_;
  bool finished_ = false;
};

// Разбирает MSC3916 multipart/mixed HTTP-ответ (перевод read_multipart_response).
[[nodiscard]] MultipartResponse read_multipart_response(
    const HttpClientResponse& response,
    std::ostream& output_stream,
    std::string_view boundary,
    std::optional<std::size_t> max_length);

// ============================================================================
// Небезопасная тестовая фабрика TLS (InsecureInterceptableContextFactory)
// ============================================================================

// Фабрика TLS-контекстов, принимающая любой сертификат для любого домена.
// Использовать ТОЛЬКО в тестах! (перевод InsecureInterceptableContextFactory).
class InsecureInterceptableContextFactory final : public pcp::crypto::ClientTLSOptionsFactory {
 public:
  InsecureInterceptableContextFactory();

  [[nodiscard]] pcp::crypto::SSLClientConnectionCreator get_options(
      std::string_view hostname) const override;

  [[nodiscard]] bool should_verify_hostname(std::string_view hostname) const override;

  [[nodiscard]] ::ssl_ctx_st* get_context() const noexcept;

 private:
  pcp::crypto::RegularPolicyForHTTPS inner_;
};

// ============================================================================
// DNS-резолвер с защитой от DNS-rebinding и низкоуровневый пул соединений
// ============================================================================

// DNS-резолвер, отфильтровывающий заблокированные IP-диапазоны для предотвращения
// атак DNS rebinding (перевод _IPBlockingResolver + BlocklistingReactorWrapper).
class BlocklistingDnsResolver {
 public:
  using LookupFunc = std::function<std::vector<pcp::util::ResolvedAddress>(
      const std::string& host, std::uint16_t port)>;

  BlocklistingDnsResolver(
      std::optional<pcp::util::IpSet> ip_allowlist = std::nullopt,
      std::optional<pcp::util::IpSet> ip_blocklist = std::nullopt,
      LookupFunc custom_lookup = {});

  // Разрешает hostname в список IP-адресов. Если ХОТЯ БЫ ОДИН из полученных адресов
  // попадает под ip_blocklist (и не входит в ip_allowlist), отказывает во всех адресах
  // и выбрасывает DnsLookupError (точное поведение _IPBlockingResolver и dns/mod.rs).
  [[nodiscard]] std::vector<pcp::util::ResolvedAddress> resolve(
      const std::string& hostname,
      std::uint16_t port) const;

  [[nodiscard]] bool has_blocklist() const noexcept {
    return ip_blocklist_.has_value() && !ip_blocklist_->empty();
  }

  [[nodiscard]] const std::optional<pcp::util::IpSet>& ip_allowlist() const noexcept {
    return ip_allowlist_;
  }
  [[nodiscard]] const std::optional<pcp::util::IpSet>& ip_blocklist() const noexcept {
    return ip_blocklist_;
  }

  // Системное разрешение через POSIX getaddrinfo (AF_UNSPEC, SOCK_STREAM).
  [[nodiscard]] static std::vector<pcp::util::ResolvedAddress> system_lookup(
      const std::string& hostname,
      std::uint16_t port);

 private:
  std::optional<pcp::util::IpSet> ip_allowlist_;
  std::optional<pcp::util::IpSet> ip_blocklist_;
  LookupFunc custom_lookup_;
};

// Ключ пула постоянных HTTP/1.1-соединений (scheme, host, port).
struct ConnectionPoolKey {
  std::string scheme;
  std::string host;
  std::uint16_t port = 0;

  [[nodiscard]] bool operator==(const ConnectionPoolKey&) const = default;
  [[nodiscard]] auto operator<=>(const ConnectionPoolKey&) const = default;
};

// Активное TCP / UNIX / TLS соединение с поддержкой HTTP/1.1 keep-alive.
class TransportConnection {
 public:
  TransportConnection() noexcept = default;
  TransportConnection(int fd,
                      pcp::crypto::SslUniquePtr ssl = nullptr,
                      bool is_tls = false,
                      std::string peer_desc = "") noexcept;
  ~TransportConnection() noexcept;

  TransportConnection(const TransportConnection&) = delete;
  TransportConnection& operator=(const TransportConnection&) = delete;
  TransportConnection(TransportConnection&& other) noexcept;
  TransportConnection& operator=(TransportConnection&& other) noexcept;

  [[nodiscard]] bool is_open() const noexcept { return fd_ >= 0; }
  [[nodiscard]] bool is_tls() const noexcept { return is_tls_; }
  [[nodiscard]] int fd() const noexcept { return fd_; }
  [[nodiscard]] ::ssl_st* ssl() const noexcept { return ssl_.get(); }
  [[nodiscard]] const std::string& peer_desc() const noexcept { return peer_desc_; }

  // Поверхностная проверка, что сокет ещё не закрыт удалённой стороной.
  [[nodiscard]] bool is_healthy_for_reuse() const noexcept;

  // Запись всех байтов с соблюдением крайнего срока deadline.
  void write_all(std::string_view data,
                 std::chrono::steady_clock::time_point deadline);

  // Чтение фрагмента данных (возвращает 0 при чистом EOF).
  [[nodiscard]] std::size_t read_some(
      char* buffer,
      std::size_t max_len,
      std::chrono::steady_clock::time_point deadline);

  // Преобразует существующее TCP/CONNECT-соединение в TLS поверх OpenSSL 3.
  void upgrade_to_tls(const pcp::crypto::SSLClientConnectionCreator& tls_creator,
                      std::chrono::steady_clock::time_point deadline);

  void close() noexcept;

 private:
  int fd_ = -1;
  pcp::crypto::SslUniquePtr ssl_;
  bool is_tls_ = false;
  std::string peer_desc_;
};

// Потокобезопасный пул постоянных HTTP/1.1-соединений
// (аналог twisted.web.client.HTTPConnectionPool).
class HttpConnectionPool {
 public:
  explicit HttpConnectionPool(
      std::size_t max_persistent_per_host = 5,
      double cached_connection_timeout_sec = DEFAULT_CONNECTION_POOL_IDLE_TIMEOUT_SEC);
  ~HttpConnectionPool();

  HttpConnectionPool(const HttpConnectionPool&) = delete;
  HttpConnectionPool& operator=(const HttpConnectionPool&) = delete;

  // Извлекает живое соединение из пула для ключа, либо возвращает nullptr.
  [[nodiscard]] std::unique_ptr<TransportConnection> acquire(
      const ConnectionPoolKey& key);

  // Возвращает чистое keep-alive соединение в пул (если не превышен лимит).
  void release(const ConnectionPoolKey& key,
               std::unique_ptr<TransportConnection> conn);

  // Закрывает все кэшированные соединения.
  void close_cached_connections();

  // Удаляет просроченные idle-соединения.
  void prune_expired();

  [[nodiscard]] std::size_t cached_connection_count() const;

  std::size_t max_persistent_per_host = 5;
  double cached_connection_timeout_sec = DEFAULT_CONNECTION_POOL_IDLE_TIMEOUT_SEC;
  bool retry_automatically = true;

 private:
  struct IdleEntry {
    std::unique_ptr<TransportConnection> conn;
    std::chrono::steady_clock::time_point stored_at;
  };

  mutable std::mutex mutex_;
  std::map<ConnectionPoolKey, std::deque<IdleEntry>> pool_;
};

// Низкоуровневые функции сетевого транспорта (используются как ProxyAgent/ReplicationAgent,
// так и MatrixFederationAgent для прямых соединений к SRV-узлам).
namespace transport {

// Устанавливает неблокирующее TCP-соединение к конкретному проверенному IP:port с таймаутом.
[[nodiscard]] std::unique_ptr<TransportConnection> connect_tcp_ip(
    const pcp::util::IpAddress& ip,
    std::uint16_t port,
    double connect_timeout_sec,
    const std::optional<std::string>& bind_address = std::nullopt);

// Разрешает hostname через resolver и подключается к первому доступному IP (с проверкой blocklist).
[[nodiscard]] std::unique_ptr<TransportConnection> connect_tcp_host(
    const std::string& host,
    std::uint16_t port,
    const BlocklistingDnsResolver& resolver,
    double connect_timeout_sec,
    const std::optional<std::string>& bind_address = std::nullopt);

// Устанавливает подключение к UNIX domain socket (AF_UNIX, SOCK_STREAM).
[[nodiscard]] std::unique_ptr<TransportConnection> connect_unix_socket(
    const std::string& socket_path,
    double connect_timeout_sec);

// Выполняет HTTP CONNECT рукопожатие поверх установленного соединения к прокси-серверу
// (перевод connectproxyclient.py: HTTPConnectSetupClient / HTTPConnectProtocol).
void perform_http_connect_tunnel(
    TransportConnection& conn,
    std::string_view target_host,
    std::uint16_t target_port,
    const ProxyCredentials* proxy_creds,
    std::chrono::steady_clock::time_point deadline);

// Выполняет один полный цикл HTTP/1.1 запрос -> ответ поверх TransportConnection
// (поддерживает Content-Length, chunked transfer-encoding, EOF-framed, 1xx interim,
// gzip/deflate, потоковое чтение и немедленный разрыв при BodyExceededMaxSize).
// Возвращает пару (HttpClientResponse, connection_reusable_for_keepalive).
[[nodiscard]] std::pair<HttpClientResponse, bool> execute_http11_exchange(
    TransportConnection& conn,
    std::string_view method,
    std::string_view request_target,
    std::string_view full_uri,
    std::string_view default_host_header,
    const Headers& headers,
    const std::optional<std::string>& body,
    const HttpRequestOptions& options,
    std::chrono::steady_clock::time_point deadline);

}  // namespace transport

// ============================================================================
// Интерфейс HttpAgent и реализации: ProxyAgent, BlacklistingAgent, RedirectAgent,
// ReplicationAgent
// ============================================================================

// Абстрактный агент отправки исходящих HTTP-запросов (аналог twisted.web.iweb.IAgent).
class HttpAgent {
 public:
  virtual ~HttpAgent() = default;

  [[nodiscard]] virtual HttpClientResponse request(
      std::string_view method,
      std::string_view uri,
      const Headers& headers = Headers{},
      const std::optional<std::string>& body = std::nullopt,
      const HttpRequestOptions& options = HttpRequestOptions{}) = 0;
};

// Агент с поддержкой HTTP-прокси, HTTPS CONNECT-прокси (включая TLS до прокси),
// списка исключений no_proxy_hosts и пула прокси-воркеров для matrix-federation://
// (перевод synapse/http/proxyagent.py).
class ProxyAgent : public HttpAgent {
 public:
  struct Options {
    std::shared_ptr<BlocklistingDnsResolver> resolver;
    // Отдельный незаблокированный резолвер для подключения к самому прокси-серверу.
    std::shared_ptr<BlocklistingDnsResolver> proxy_resolver;
    std::shared_ptr<pcp::crypto::ClientTLSOptionsFactory> context_factory;
    double connect_timeout_sec = DEFAULT_HTTP_ENDPOINT_TIMEOUT_SEC;
    std::optional<std::string> bind_address;
    std::shared_ptr<HttpConnectionPool> pool;
    std::optional<pcp::config::ProxyConfig> proxy_config;
    std::vector<pcp::config::InstanceLocationConfig> federation_proxy_locations;
    std::shared_ptr<ProxyCredentials> federation_proxy_credentials;
  };

  explicit ProxyAgent(Options options);
  ~ProxyAgent() override = default;

  [[nodiscard]] HttpClientResponse request(
      std::string_view method,
      std::string_view uri,
      const Headers& headers = Headers{},
      const std::optional<std::string>& body = std::nullopt,
      const HttpRequestOptions& options = HttpRequestOptions{}) override;

  [[nodiscard]] const std::optional<ParsedProxy>& http_proxy() const noexcept {
    return http_proxy_;
  }
  [[nodiscard]] const std::optional<ParsedProxy>& https_proxy() const noexcept {
    return https_proxy_;
  }
  [[nodiscard]] const std::shared_ptr<HttpConnectionPool>& pool() const noexcept {
    return pool_;
  }

 private:
  std::unique_ptr<TransportConnection> connect_to_proxy(
      const ParsedProxy& proxy,
      double connect_timeout_sec) const;

  std::unique_ptr<TransportConnection> connect_to_federation_proxy(
      double connect_timeout_sec) const;

  std::shared_ptr<BlocklistingDnsResolver> resolver_;
  std::shared_ptr<BlocklistingDnsResolver> proxy_resolver_;
  std::shared_ptr<pcp::crypto::ClientTLSOptionsFactory> policy_for_https_;
  double connect_timeout_sec_ = DEFAULT_HTTP_ENDPOINT_TIMEOUT_SEC;
  std::optional<std::string> bind_address_;
  std::shared_ptr<HttpConnectionPool> pool_;
  std::optional<pcp::config::ProxyConfig> proxy_config_;
  std::optional<ParsedProxy> http_proxy_;
  std::optional<ParsedProxy> https_proxy_;
  std::vector<pcp::config::InstanceLocationConfig> federation_proxy_locations_;
  std::shared_ptr<ProxyCredentials> federation_proxy_credentials_;
};

// Обёртка агента, блокирующая прямой доступ к IP-литералам из чёрного списка
// (перевод BlocklistingAgentWrapper из synapse/http/client.py).
class BlocklistingAgentWrapper : public HttpAgent {
 public:
  BlocklistingAgentWrapper(
      std::shared_ptr<HttpAgent> agent,
      pcp::util::IpSet ip_blocklist,
      std::optional<pcp::util::IpSet> ip_allowlist = std::nullopt);

  [[nodiscard]] HttpClientResponse request(
      std::string_view method,
      std::string_view uri,
      const Headers& headers = Headers{},
      const std::optional<std::string>& body = std::nullopt,
      const HttpRequestOptions& options = HttpRequestOptions{}) override;

  [[nodiscard]] const pcp::util::IpSet& ip_blocklist() const noexcept {
    return ip_blocklist_;
  }
  [[nodiscard]] const std::optional<pcp::util::IpSet>& ip_allowlist() const noexcept {
    return ip_allowlist_;
  }

 private:
  std::shared_ptr<HttpAgent> agent_;
  pcp::util::IpSet ip_blocklist_;
  std::optional<pcp::util::IpSet> ip_allowlist_;
};

// Исторический псевдоним имени класса (BlacklistingAgent == BlocklistingAgentWrapper).
using BlacklistingAgent = BlocklistingAgentWrapper;

// Обёртка агента с безопасным следованием HTTP-перенаправлениям (301/302/303/307/308).
// Каждый шаг редиректа повторно проходит через вложенный агент (включая BlacklistingAgent
// и BlocklistingDnsResolver), гарантируя защиту от SSRF через перенаправления.
class RedirectAgent : public HttpAgent {
 public:
  explicit RedirectAgent(std::shared_ptr<HttpAgent> agent,
                         std::size_t max_redirects = DEFAULT_MAX_REDIRECTS);

  [[nodiscard]] HttpClientResponse request(
      std::string_view method,
      std::string_view uri,
      const Headers& headers = Headers{},
      const std::optional<std::string>& body = std::nullopt,
      const HttpRequestOptions& options = HttpRequestOptions{}) override;

 private:
  std::shared_ptr<HttpAgent> agent_;
  std::size_t max_redirects_ = DEFAULT_MAX_REDIRECTS;
};

// Фабрика адресов репликации по таблице instance_map (TCP/HTTPS и UNIX-сокеты)
// (перевод ReplicationEndpointFactory из synapse/http/replicationagent.py).
class ReplicationEndpointFactory {
 public:
  ReplicationEndpointFactory(
      std::map<std::string, pcp::config::InstanceLocationConfig> instance_map,
      std::shared_ptr<pcp::crypto::ClientTLSOptionsFactory> context_factory,
      double connect_timeout_sec = DEFAULT_HTTP_ENDPOINT_TIMEOUT_SEC);

  // Возвращает конфигурацию расположения для имени воркера из netloc URI.
  [[nodiscard]] const pcp::config::InstanceLocationConfig& location_for_uri(
      const ParsedUri& uri) const;

  // Устанавливает TCP/TLS или UNIX-соединение к воркеру.
  [[nodiscard]] std::unique_ptr<TransportConnection> connect_for_uri(
      const ParsedUri& uri,
      double connect_timeout_sec = 0.0) const;

  [[nodiscard]] double connect_timeout_sec() const noexcept {
    return connect_timeout_sec_;
  }

  [[nodiscard]] const std::map<std::string, pcp::config::InstanceLocationConfig>&
  instance_map() const noexcept {
    return instance_map_;
  }

 private:
  std::map<std::string, pcp::config::InstanceLocationConfig> instance_map_;
  std::shared_ptr<pcp::crypto::ClientTLSOptionsFactory> context_factory_;
  double connect_timeout_sec_ = DEFAULT_HTTP_ENDPOINT_TIMEOUT_SEC;
};

// Агент HTTP-репликации между главным процессом и воркерами по TCP/HTTPS/UNIX
// (перевод ReplicationAgent из synapse/http/replicationagent.py).
class ReplicationAgent : public HttpAgent {
 public:
  ReplicationAgent(
      std::map<std::string, pcp::config::InstanceLocationConfig> instance_map,
      std::shared_ptr<pcp::crypto::ClientTLSOptionsFactory> context_factory,
      double connect_timeout_sec = DEFAULT_HTTP_ENDPOINT_TIMEOUT_SEC,
      std::shared_ptr<HttpConnectionPool> pool = nullptr);

  [[nodiscard]] HttpClientResponse request(
      std::string_view method,
      std::string_view uri,
      const Headers& headers = Headers{},
      const std::optional<std::string>& body = std::nullopt,
      const HttpRequestOptions& options = HttpRequestOptions{}) override;

 private:
  ReplicationEndpointFactory endpoint_factory_;
  double connect_timeout_sec_ = DEFAULT_HTTP_ENDPOINT_TIMEOUT_SEC;
  std::shared_ptr<HttpConnectionPool> pool_;
};

// ============================================================================
// Высокоуровневые клиенты: BaseHttpClient, SimpleHttpClient, ReplicationClient
// (перевод synapse/http/client.py)
// ============================================================================

// Результат загрузки файла методом BaseHttpClient::get_file.
struct GetFileResult {
  std::size_t length = 0;
  RawHeaders headers;
  std::string absolute_uri;
  int code = 0;
};

// Базовый HTTP-клиент с метриками, трассировкой, таймаутами и JSON/файловыми методами.
class BaseHttpClient {
 public:
  BaseHttpClient(std::string server_name,
                 pcp::util::Clock& clock,
                 std::string user_agent,
                 std::shared_ptr<HttpAgent> agent = nullptr,
                 double default_timeout_sec = DEFAULT_HTTP_REQUEST_TIMEOUT_SEC);

  BaseHttpClient(const pcp::config::HomeServerConfig& config,
                 pcp::util::Clock& clock,
                 std::shared_ptr<HttpAgent> agent = nullptr);

  virtual ~BaseHttpClient() = default;

  // Отправляет HTTP-запрос с метриками, OpenTracing-спаном и общим таймаутом (60с).
  // При таймауте выбрасывает RequestTimedOutError.
  [[nodiscard]] virtual HttpClientResponse request(
      std::string_view method,
      std::string_view uri,
      const std::optional<std::string>& data = std::nullopt,
      const std::optional<Headers>& headers = std::nullopt,
      const HttpRequestOptions& options = HttpRequestOptions{});

  // POST application/x-www-form-urlencoded -> JSON.
  [[nodiscard]] pcp::Json post_urlencoded_get_json(
      std::string_view uri,
      const std::optional<QueryParams>& args = std::nullopt,
      const std::optional<RawHeaders>& headers = std::nullopt);

  // POST application/json (канонический JSON) -> JSON.
  [[nodiscard]] pcp::Json post_json_get_json(
      std::string_view uri,
      const pcp::Json& post_json,
      const std::optional<RawHeaders>& headers = std::nullopt);

  // Удобный метод POST JSON с необязательными query-параметрами (псевдоним/обёртка).
  [[nodiscard]] pcp::Json post_json(
      std::string_view uri,
      const pcp::Json& json_body,
      const std::optional<QueryParams>& args = std::nullopt,
      const std::optional<RawHeaders>& headers = std::nullopt);

  // GET -> JSON.
  [[nodiscard]] pcp::Json get_json(
      std::string_view uri,
      const std::optional<QueryParams>& args = std::nullopt,
      const std::optional<RawHeaders>& headers = std::nullopt);

  // PUT application/json (канонический JSON) -> JSON.
  [[nodiscard]] pcp::Json put_json(
      std::string_view uri,
      const pcp::Json& json_body,
      const std::optional<QueryParams>& args = std::nullopt,
      const std::optional<RawHeaders>& headers = std::nullopt);

  // DELETE -> JSON.
  [[nodiscard]] pcp::Json delete_json(
      std::string_view uri,
      const std::optional<QueryParams>& args = std::nullopt,
      const std::optional<RawHeaders>& headers = std::nullopt);

  // GET -> сырые байты ответа (выбрасывает HttpResponseException при не-2xx).
  [[nodiscard]] std::string get_raw(
      std::string_view uri,
      const std::optional<QueryParams>& args = std::nullopt,
      const std::optional<RawHeaders>& headers = std::nullopt);

  // Потоковая загрузка файла в output_stream с проверкой статуса, Content-Type,
  // максимального размера и таймаута чтения тела (30с).
  [[nodiscard]] GetFileResult get_file(
      std::string_view url,
      std::ostream& output_stream,
      std::optional<std::size_t> max_size = std::nullopt,
      const std::optional<RawHeaders>& headers = std::nullopt,
      const std::function<bool(const std::string&)>& is_allowed_content_type = nullptr);

  [[nodiscard]] const std::string& server_name() const noexcept { return server_name_; }
  [[nodiscard]] const std::string& user_agent() const noexcept { return user_agent_; }
  [[nodiscard]] pcp::util::Clock& clock() const noexcept { return *clock_; }
  [[nodiscard]] const std::shared_ptr<HttpAgent>& agent() const noexcept { return agent_; }
  void set_agent(std::shared_ptr<HttpAgent> agent) { agent_ = std::move(agent); }

  // Формирует строку User-Agent Synapse + user_agent_suffix.
  [[nodiscard]] static std::string build_user_agent(
      const pcp::config::HomeServerConfig& config);

 protected:
  std::string server_name_;
  pcp::util::Clock* clock_ = nullptr;
  std::string user_agent_;
  std::shared_ptr<HttpAgent> agent_;
  double default_timeout_sec_ = DEFAULT_HTTP_REQUEST_TIMEOUT_SEC;
};

// Полнофункциональный исходящий HTTP-клиент с поддержкой прокси, пула соединений,
// IP blocklist/allowlist (включая DNS rebinding) и безопасных редиректов
// (перевод SimpleHttpClient из synapse/http/client.py).
class SimpleHttpClient : public BaseHttpClient {
 public:
  SimpleHttpClient(
      const pcp::config::HomeServerConfig& config,
      pcp::util::Clock& clock,
      std::optional<pcp::util::IpSet> ip_allowlist = std::nullopt,
      std::optional<pcp::util::IpSet> ip_blocklist = std::nullopt,
      bool use_proxy = true,
      std::shared_ptr<pcp::crypto::ClientTLSOptionsFactory> tls_factory = nullptr,
      bool follow_redirects = true,
      BlocklistingDnsResolver::LookupFunc custom_dns_lookup = {});

  ~SimpleHttpClient() override = default;

  [[nodiscard]] const std::optional<pcp::util::IpSet>& ip_allowlist() const noexcept {
    return ip_allowlist_;
  }
  [[nodiscard]] const std::optional<pcp::util::IpSet>& ip_blocklist() const noexcept {
    return ip_blocklist_;
  }
  [[nodiscard]] const std::shared_ptr<HttpConnectionPool>& connection_pool() const noexcept {
    return pool_;
  }

 private:
  std::optional<pcp::util::IpSet> ip_allowlist_;
  std::optional<pcp::util::IpSet> ip_blocklist_;
  std::shared_ptr<HttpConnectionPool> pool_;
};

// Клиент HTTP/HTTPS/UNIX-репликации между воркерами (перевод ReplicationClient).
class ReplicationClient : public BaseHttpClient {
 public:
  ReplicationClient(
      const pcp::config::HomeServerConfig& config,
      pcp::util::Clock& clock,
      std::shared_ptr<pcp::crypto::ClientTLSOptionsFactory> tls_factory = nullptr);

  ~ReplicationClient() override = default;

  [[nodiscard]] HttpClientResponse request(
      std::string_view method,
      std::string_view uri,
      const std::optional<std::string>& data = std::nullopt,
      const std::optional<Headers>& headers = std::nullopt,
      const HttpRequestOptions& options = HttpRequestOptions{}) override;

  [[nodiscard]] const std::shared_ptr<HttpConnectionPool>& connection_pool() const noexcept {
    return pool_;
  }

 private:
  std::shared_ptr<HttpConnectionPool> pool_;
};

// ============================================================================
// Серверная часть проксирования федерации и сервисов приложений
// (перевод synapse/http/proxy.py и synapse/http/appservice_proxy.py)
// ============================================================================

// Абстрактное представление входящего HTTP-запроса для ProxyResource / appservice_proxy.
struct InboundProxyRequest {
  std::string method;
  std::string uri;
  Headers headers;
  std::string body;
};

// Ответ, формируемый ProxyResource / appservice_proxy для передачи клиенту.
struct OutboundProxyResponse {
  int code = 200;
  Headers headers;
  std::string body;
};

// Ресурс проксирования исходящих запросов схемы matrix-federation:// между воркерами
// (перевод ProxyResource из synapse/http/proxy.py).
class ProxyResource {
 public:
  static constexpr bool is_leaf = true;

  ProxyResource(std::shared_ptr<HttpAgent> federation_agent,
                std::string proxy_authorization_secret);

  // Проверяет заголовок Proxy-Authorization: Bearer <secret>.
  // Выбрасывает pcp::api::InvalidProxyCredentialsError при отсутствии или несовпадении.
  void check_auth(const InboundProxyRequest& request) const;

  // Проксирует запрос через federation_agent и возвращает отфильтрованный ответ
  // (либо JSON-ошибку 401/502 в точном формате ProxyResource._send_error_response).
  [[nodiscard]] OutboundProxyResponse handle_request(
      const InboundProxyRequest& request) const;

  // Копирует заголовки удалённого ответа, удаляя hop-by-hop и указанные в Connection.
  [[nodiscard]] static Headers filter_hop_by_hop_headers(const Headers& response_headers);

 private:
  std::shared_ptr<HttpAgent> federation_agent_;
  std::string proxy_authorization_secret_;
};

// Маршрутизатор HTTP-сайта, перехватывающий запросы со схемой matrix-federation://
// и направляющий их в ProxyResource (перевод ProxySite из synapse/http/proxy.py).
class ProxySite {
 public:
  using FallbackHandler = std::function<OutboundProxyResponse(const InboundProxyRequest&)>;

  ProxySite(std::shared_ptr<ProxyResource> proxy_resource,
            FallbackHandler fallback_handler = {});

  [[nodiscard]] bool should_proxy(const InboundProxyRequest& request) const;

  [[nodiscard]] OutboundProxyResponse dispatch(const InboundProxyRequest& request) const;

  [[nodiscard]] const std::shared_ptr<ProxyResource>& proxy_resource() const noexcept {
    return proxy_resource_;
  }

 private:
  std::shared_ptr<ProxyResource> proxy_resource_;
  FallbackHandler fallback_handler_;
};

// Проверяет, разрешён ли федеративный путь для отправки от имени сервиса приложений (MSC4512)
// (перевод _check_path_allowed_for_appservice из synapse/http/appservice_proxy.py).
void check_path_allowed_for_appservice(
    const pcp::config::ApplicationService& appservice,
    std::string_view path);

// Проксирует входящий запрос на proxy_url сервиса приложений с фильтрацией заголовков,
// удалением access_token из URI, таймаутом 30с и добавлением CORS-заголовков
// (перевод proxy_request_to_appservice из synapse/http/appservice_proxy.py).
[[nodiscard]] OutboundProxyResponse proxy_request_to_appservice(
    const InboundProxyRequest& request,
    HttpAgent& proxied_http_agent,
    const pcp::config::ApplicationService& appservice,
    const std::map<std::string, std::string>& extra_request_headers = {});

// Тип колбэка отправки прямого федеративного запроса (реализуется MatrixFederationHttpClient).
using DirectFederationRequestFn = std::function<pcp::Json(
    std::string_view method,
    const std::string& destination,
    const std::string& path,
    const std::optional<QueryParams>& args,
    const std::optional<pcp::Json>& json_body)>;

// Валидирует и отправляет федеративный запрос от имени сервиса приложений (MSC4512),
// возвращая (http_status, optional<Json>) (перевод send_federation_request_from_appservice).
[[nodiscard]] std::pair<int, std::optional<pcp::Json>>
send_federation_request_from_appservice(
    std::string_view own_server_name,
    const pcp::config::ApplicationService& appservice,
    std::string_view method,
    const std::string& destination,
    const std::string& path,
    const std::optional<pcp::Json>& data,
    const std::optional<QueryParams>& args,
    const DirectFederationRequestFn& send_direct_fn);

}  // namespace pcp::http
