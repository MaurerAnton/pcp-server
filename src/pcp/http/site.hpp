#pragma once

// Входящий HTTP/1.1 + TLS стек PCP Server: SynapseRequest, SynapseResponse,
// RequestMetrics, HttpResource и многопоточный POSIX/OpenSSL сервер SynapseSite.
// Перевод synapse/http/__init__.py, synapse/http/types.py,
// synapse/http/request_metrics.py и synapse/http/site.py (Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include "pcp/api/auth.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/config/server.hpp"
#include "pcp/crypto/context_factory.hpp"
#include "pcp/http/client.hpp"
#include "pcp/logging/context.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/version.hpp"

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <variant>
#include <vector>

namespace pcp::http {

// ============================================================================
// Типы параметров запроса и исключения HTTP (synapse/http/__init__.py, types.py)
// ============================================================================

// Значение query-параметра: одиночная строка или список значений (аналог QueryParamValue).
using QueryParamValue = std::variant<std::string, std::vector<std::string>>;

// Вариантный словарь query-параметров (одиночные строки или списки).
using QueryParamVariantMap = std::map<std::string, QueryParamValue>;

// Разобранные query-параметры входящего запроса: имя -> список значений (совпадает с QueryParams из client.hpp).
using QueryArgsMap = QueryParams;

// Исключение нарушения проверки заголовка Content-Length (synapse/http/site.py).
class ContentLengthError : public pcp::api::SynapseError {
 public:
  using pcp::api::SynapseError::SynapseError;
};

// Исключение отмены обработки запроса при разрыве соединения клиентом (аналог CancelledError).
class RequestCancelledError : public std::runtime_error {
 public:
  explicit RequestCancelledError(std::string_view msg = "Request cancelled")
      : std::runtime_error(std::string(msg)) {}
};

// ============================================================================
// Вспомогательные функции URI, percent-декодирования и ASCII-санитизации
// (redact_uri и RequestTimedOutError определены в pcp/http/client.hpp)
// ============================================================================

// Декодирует percent-последовательности `%XX` (аналог urllib.parse.unquote).
[[nodiscard]] std::string url_unquote(std::string_view input);

// Декодирует percent-последовательности `%XX` и заменяет '+' на пробел (urllib.parse.unquote_plus).
[[nodiscard]] std::string url_unquote_plus(std::string_view input);

// Разбирает query-строку формата `a=1&b=2&a=3` в карту параметров.
[[nodiscard]] QueryArgsMap parse_query_string(std::string_view query);

// Кодирует QueryParams / QueryParamVariantMap в строку application/x-www-form-urlencoded (doseq=True).
[[nodiscard]] std::string encode_query_params(const QueryParams& params);
[[nodiscard]] std::string encode_query_params(
    const QueryParamVariantMap& params);

// Преобразует строку в безопасный ASCII, заменяя не-ASCII байты на U+FFFD (decode("ascii", "replace")).
[[nodiscard]] std::string sanitize_ascii(std::string_view input);

// ============================================================================
// Регистронезависимая карта многозначных HTTP-заголовков
// ============================================================================

struct CaseInsensitiveLess {
  using is_transparent = void;

  [[nodiscard]] bool operator()(std::string_view lhs,
                                std::string_view rhs) const noexcept;
};

// Регистронезависимое хранилище HTTP-заголовков с сохранением исходного регистра имени
// и поддержкой множественных значений (Set-Cookie, X-Forwarded-For, Content-Length и т.д.).
class HttpHeaders {
 public:
  struct Entry {
    std::string name;
    std::vector<std::string> values;
  };

  using StorageMap = std::map<std::string, Entry, CaseInsensitiveLess>;

  HttpHeaders() = default;

  // Заменяет все значения заголовка на одно новое значение.
  void set(std::string name, std::string value);

  // Заменяет все значения заголовка списком значений.
  void set_raw_headers(std::string name, std::vector<std::string> values);

  // Добавляет дополнительное значение заголовка (не удаляя предыдущие).
  void add(std::string name, std::string value);

  // Удаляет заголовок по имени (регистронезависимо).
  void remove(std::string_view name);

  // Проверяет наличие заголовка с непустым списком значений.
  [[nodiscard]] bool has(std::string_view name) const noexcept;
  [[nodiscard]] bool has_header(std::string_view name) const noexcept {
    return has(name);
  }

  // Возвращает последнее значение заголовка (совместимо с Twisted Request.getHeader).
  [[nodiscard]] std::optional<std::string> get(std::string_view name) const;

  // Возвращает первое значение заголовка (если заголовок присутствует).
  [[nodiscard]] std::optional<std::string> get_first(std::string_view name) const;

  // Возвращает все значения заголовка в порядке добавления.
  [[nodiscard]] std::vector<std::string> get_all(std::string_view name) const;
  [[nodiscard]] std::vector<std::string> get_raw_headers(
      std::string_view name) const {
    return get_all(name);
  }

  // Преобразует заголовки в словарь pcp::logging::RawHeaderDict для OpenTracing.
  [[nodiscard]] pcp::logging::RawHeaderDict to_raw_header_dict() const;

  [[nodiscard]] const StorageMap& entries() const noexcept { return entries_; }
  [[nodiscard]] bool empty() const noexcept { return entries_.empty(); }
  [[nodiscard]] std::size_t size() const noexcept { return entries_.size(); }
  void clear() noexcept { entries_.clear(); }

 private:
  StorageMap entries_;
};

// ============================================================================
// Метрики Prometheus HTTP-сервера (synapse/http/request_metrics.py)
// ============================================================================

[[nodiscard]] pcp::metrics::Counter& response_count();
[[nodiscard]] pcp::metrics::Counter& requests_counter();
[[nodiscard]] pcp::metrics::Counter& outgoing_responses_counter();
[[nodiscard]] pcp::metrics::Histogram& response_timer();
[[nodiscard]] pcp::metrics::Counter& response_ru_utime();
[[nodiscard]] pcp::metrics::Counter& response_ru_stime();
[[nodiscard]] pcp::metrics::Counter& response_db_txn_count();
[[nodiscard]] pcp::metrics::Counter& response_db_txn_duration();
[[nodiscard]] pcp::metrics::Counter& response_db_sched_duration();
[[nodiscard]] pcp::metrics::Counter& response_size();

[[nodiscard]] pcp::metrics::Counter& in_flight_requests_ru_utime();
[[nodiscard]] pcp::metrics::Counter& in_flight_requests_ru_stime();
[[nodiscard]] pcp::metrics::Counter& in_flight_requests_db_txn_count();
[[nodiscard]] pcp::metrics::Counter& in_flight_requests_db_txn_duration();
[[nodiscard]] pcp::metrics::Counter& in_flight_requests_db_sched_duration();
[[nodiscard]] pcp::metrics::LaterGauge& in_flight_requests();

// Гарантирует однократную регистрацию всех HTTP-метрик и хука in_flight_requests.
void ensure_http_metrics_registered();

// Трекер метрик одного HTTP-запроса (перевод RequestMetrics из request_metrics.py).
class RequestMetrics {
 public:
  explicit RequestMetrics(std::string our_server_name = "");
  ~RequestMetrics();

  RequestMetrics(const RequestMetrics&) = delete;
  RequestMetrics& operator=(const RequestMetrics&) = delete;
  RequestMetrics(RequestMetrics&& other) noexcept;
  RequestMetrics& operator=(RequestMetrics&& other) noexcept;

  // Начинает учёт запроса и регистрирует его в списке активных in-flight запросов.
  void start(double time_sec, std::string servlet_name, std::string http_method);

  // Завершает учёт запроса, удаляет из in-flight и обновляет итоговые счётчики/гистограммы.
  void stop(double time_sec, int response_code, std::size_t sent_bytes);

  // Обновляет инкрементальные in-flight метрики CPU и БД по дельте с прошлого снимка.
  void update_metrics();

  [[nodiscard]] bool is_started() const noexcept { return started_; }

  std::string our_server_name;
  std::string name;
  std::string method;
  double start_ts = 0.0;

 private:
  void unregister_in_flight() noexcept;

  mutable std::mutex mutex_;
  std::shared_ptr<pcp::logging::LoggingContext> start_context_;
  pcp::logging::ContextResourceUsage request_stats_{};
  bool started_ = false;
  bool registered_in_flight_ = false;
};

// ============================================================================
// RequestInfo и SynapseResponse (с gzip/deflate сжатием на zlib)
// ============================================================================

// Краткая информация о клиенте HTTP-запроса (synapse/http/site.py: RequestInfo).
struct RequestInfo {
  std::optional<std::string> user_agent;
  std::string ip;

  [[nodiscard]] bool operator==(const RequestInfo&) const = default;
};

// Аутентифицированная сущность запроса: отсутствует, клиентский Requester или имя сервера федерации.
using RequesterVariant =
    std::variant<std::monostate, pcp::types::Requester, std::string>;

// HTTP-ответ сервера с поддержкой фабрик JSON/ошибок/редиректов/HTML/binary и zlib-сжатия.
class SynapseResponse {
 public:
  int status_code = pcp::api::HttpStatus::OK;
  std::string reason_phrase;
  HttpHeaders headers;
  std::vector<std::uint8_t> body;
  std::vector<std::string> cookies;
  bool started_writing = false;
  bool finished = false;
  bool abort_connection = false;

  SynapseResponse() = default;
  explicit SynapseResponse(int code, std::vector<std::uint8_t> body_bytes = {});

  // Фабричные методы создания типовых HTTP-ответов.
  [[nodiscard]] static SynapseResponse json(int status_code,
                                            const pcp::Json& json_object,
                                            bool canonical_json = true,
                                            bool send_cors = false);

  [[nodiscard]] static SynapseResponse json_bytes(
      int status_code,
      std::vector<std::uint8_t> json_data,
      bool send_cors = false);

  [[nodiscard]] static SynapseResponse error(
      const pcp::api::SynapseError& err,
      const pcp::api::ErrorFormatOptions& options = {},
      bool send_cors = true);

  [[nodiscard]] static SynapseResponse error(
      int status_code,
      std::string_view message,
      std::string_view errcode = pcp::api::Codes::UNKNOWN,
      const pcp::Json& additional_fields = pcp::Json::object(),
      bool send_cors = true);

  [[nodiscard]] static SynapseResponse redirect(
      std::string_view location,
      int status_code = pcp::api::HttpStatus::FOUND,
      bool send_cors = false);

  [[nodiscard]] static SynapseResponse html(
      int status_code,
      std::string_view html_body,
      bool clickjacking_protection = true);

  [[nodiscard]] static SynapseResponse binary(
      int status_code,
      std::vector<std::uint8_t> data,
      std::string_view content_type = "application/octet-stream");

  [[nodiscard]] static SynapseResponse binary(
      int status_code,
      std::string_view data,
      std::string_view content_type = "application/octet-stream");

  [[nodiscard]] static SynapseResponse no_content(bool send_cors = false);

  // Операции над телом и заголовками ответа.
  void set_body(std::vector<std::uint8_t> data);
  void set_body(std::string_view data);
  void append_body(std::span<const std::uint8_t> data);
  void append_body(std::string_view data);
  [[nodiscard]] std::string body_as_string() const;

  void set_header(std::string name, std::string value);
  void add_header(std::string name, std::string value);
  [[nodiscard]] std::optional<std::string> get_header(
      std::string_view name) const;
  [[nodiscard]] bool has_header(std::string_view name) const noexcept;

  // Сжатие и распаковка gzip / deflate через zlib.
  [[nodiscard]] static std::vector<std::uint8_t> compress_gzip(
      std::span<const std::uint8_t> data, int level = -1);
  [[nodiscard]] static std::vector<std::uint8_t> compress_deflate(
      std::span<const std::uint8_t> data, int level = -1);
  [[nodiscard]] static std::vector<std::uint8_t> decompress_gzip(
      std::span<const std::uint8_t> data, std::size_t max_output_size = 0);
  [[nodiscard]] static std::vector<std::uint8_t> decompress_deflate(
      std::span<const std::uint8_t> data, std::size_t max_output_size = 0);

  // Сжимает тело ответа алгоритмом gzip или deflate согласно Accept-Encoding (с учётом q-весов).
  // Возвращает true, если тело было сжато.
  bool compress_if_accepted(std::string_view accept_encoding,
                            std::size_t min_size = 256);

  // Сериализует HTTP/1.1 ответ в байтовый буфер для отправки по сокету.
  [[nodiscard]] std::vector<std::uint8_t> serialize(
      std::string_view http_version = "HTTP/1.1",
      bool is_head_request = false,
      bool keep_alive = true) const;
};

// ============================================================================
// SynapseRequest (перевод SynapseRequest и XForwardedForRequest из site.py)
// ============================================================================

class SynapseRequest {
 public:
  // RAII-охранник области асинхронной/основной обработки запроса (аналог request.processing()).
  class ProcessingGuard {
   public:
    explicit ProcessingGuard(SynapseRequest& request);
    ~ProcessingGuard();

    ProcessingGuard(const ProcessingGuard&) = delete;
    ProcessingGuard& operator=(const ProcessingGuard&) = delete;
    ProcessingGuard(ProcessingGuard&& other) noexcept;
    ProcessingGuard& operator=(ProcessingGuard&& other) noexcept;

    void finish_early();

   private:
    SynapseRequest* request_ = nullptr;
  };

  explicit SynapseRequest(
      std::string our_server_name = "",
      std::size_t max_request_body_size =
          static_cast<std::size_t>(pcp::config::DEFAULT_MAX_UPLOAD_SIZE),
      std::optional<std::string> request_id_header = std::nullopt);

  // --- Доступ к query-параметрам ---
  [[nodiscard]] std::optional<std::string> get_arg(std::string_view name) const;
  [[nodiscard]] std::vector<std::string> get_args(std::string_view name) const;
  [[nodiscard]] bool has_arg(std::string_view name) const noexcept;

  // --- Доступ к заголовкам (регистронезависимый) ---
  [[nodiscard]] std::optional<std::string> get_header(
      std::string_view name) const;
  [[nodiscard]] std::vector<std::string> get_raw_headers(
      std::string_view name) const;
  [[nodiscard]] bool has_header(std::string_view name) const noexcept;

  // Извлекает access_token из заголовка `Authorization: Bearer <token>` или query `access_token`.
  [[nodiscard]] std::optional<std::string> get_access_token() const;

  // Возвращает true для TLS-соединений либо при X-Forwarded-Proto: https (когда x_forwarded=true).
  [[nodiscard]] bool is_secure() const noexcept;

  // Возвращает IP-адрес клиента с учётом X-Forwarded-For (при включённом x_forwarded).
  [[nodiscard]] std::string get_client_ip() const;

  // Возвращает IP-адрес клиента или путь UNIX-сокета для access-логов.
  [[nodiscard]] std::string get_client_ip_if_available() const;

  // Возвращает уникальный идентификатор запроса `<METHOD>-<id>`.
  [[nodiscard]] std::string get_request_id() const;

  // Возвращает URI с замаскированными access_token и client_secret.
  [[nodiscard]] std::string get_redacted_uri() const;

  [[nodiscard]] const std::string& get_method() const noexcept { return method; }

  // Возвращает User-Agent (санитизированный ASCII) или default_val.
  [[nodiscard]] std::string get_user_agent(
      std::string_view default_val = "") const;

  [[nodiscard]] RequestInfo request_info() const;

  // Возвращает пару (requester, authenticated_entity) для логирования и puppeting.
  [[nodiscard]] std::pair<std::optional<std::string>, std::optional<std::string>>
  get_authenticated_entity() const;

  // Устанавливает инициатора запроса (допускается однократный вызов, как в SynapseRequest).
  void set_requester(const pcp::types::Requester& req);
  void set_requester(std::string federation_server_name);
  [[nodiscard]] const RequesterVariant& get_requester() const noexcept {
    return requester;
  }
  [[nodiscard]] std::optional<pcp::types::Requester> get_client_requester()
      const;

  // Привязывает OpenTracing-спан к жизненному циклу запроса.
  void set_opentracing_span(std::shared_ptr<pcp::logging::Span> span);

  // Обрабатывает заголовки X-Forwarded-For / X-Forwarded-Proto (XForwardedForRequest).
  void process_forwarded_headers();

  // Валидирует Content-Length (запрет дубликатов, лимит размера, совпадение с телом).
  // Выбрасывает ContentLengthError при нарушении.
  void validate_content_length() const;

  // Возвращает false для /health и OPTIONS (логируются на уровне DEBUG вместо INFO).
  [[nodiscard]] bool should_log_request() const noexcept;

  // Преобразование и кэшированный разбор тела запроса.
  [[nodiscard]] std::string body_as_string() const;
  [[nodiscard]] const pcp::Json& get_parsed_json() const;

  // Управление исходящим ответом запроса.
  void set_response_code(int code);
  void set_response_header(std::string name, std::string value);
  void add_response_header(std::string name, std::string value);
  void write(std::span<const std::uint8_t> data);
  void write(std::string_view data);
  void finish();

  // Создаёт адаптер AuthHttpRequest для слоя аутентификации pcp::api::BaseAuth.
  [[nodiscard]] pcp::api::AuthHttpRequest to_auth_http_request() const;

  // Строковое представление запроса с замаскированным URI (аналог __repr__).
  [[nodiscard]] std::string repr() const;

  // Запускает RAII-область обработки запроса (аналог `with request.processing():`).
  [[nodiscard]] ProcessingGuard processing();

  // Фиксирует начало и завершение обработки запроса (метрики, access-лог, OpenTracing).
  void started_processing(
      const std::string& servlet_name,
      const std::shared_ptr<pcp::logging::Logger>& logger_override = nullptr);
  void finished_processing(
      const std::shared_ptr<pcp::logging::Logger>& logger_override = nullptr);
  void on_connection_lost(std::string_view reason = "client disconnected");

  // --- Поля запроса ---
  std::string method = "GET";
  std::string raw_uri = "/";
  std::string path = "/";
  std::string query_string;
  std::string http_version = "HTTP/1.1";
  QueryArgsMap query_params;
  HttpHeaders headers;

  std::string client_ip;
  std::uint16_t client_port = 0;
  std::string server_host;
  std::uint16_t server_port = 0;
  bool is_unix_socket = false;
  bool tls = false;
  bool x_forwarded = false;
  std::optional<std::string> forwarded_for;
  bool forwarded_https = false;

  std::vector<std::uint8_t> body;
  mutable std::optional<pcp::Json> parsed_json_cache;

  std::map<std::string, std::string> path_captures;
  std::vector<std::string> positional_captures;

  std::uint64_t request_seq = 0;
  std::string request_id;
  std::optional<std::string> request_id_header;
  std::string our_server_name;
  std::string site_tag;
  std::size_t max_request_body_size =
      static_cast<std::size_t>(pcp::config::DEFAULT_MAX_UPLOAD_SIZE);

  RequesterVariant requester;

  double start_time = 0.0;
  std::optional<double> processing_finished_time;
  std::optional<double> finish_time;

  std::shared_ptr<pcp::logging::LoggingContext> logcontext;
  std::shared_ptr<pcp::logging::Span> opentracing_span;
  RequestMetrics request_metrics;
  SynapseResponse response;

  bool disconnected = false;
  bool is_render_cancellable = false;
  bool is_processing = false;
  bool finished = false;
  std::size_t sent_length = 0;

  std::shared_ptr<pcp::logging::Logger> access_logger;

 private:
  void update_logcontext_requester();
  bool finished_logged_ = false;
};

// Возвращает полный URI запроса `http(s)://<host><raw_uri>` (synapse/http/__init__.py).
[[nodiscard]] std::string get_request_uri(const SynapseRequest& request);

// Возвращает User-Agent запроса (санитизированный ASCII) или default_val.
[[nodiscard]] std::string get_request_user_agent(
    const SynapseRequest& request, std::string_view default_val = "");

// ============================================================================
// Интерфейс дерева HTTP-ресурсов (аналог twisted.web.resource.IResource/Resource)
// ============================================================================

class HttpResource : public std::enable_shared_from_this<HttpResource> {
 public:
  virtual ~HttpResource() = default;

  // Если true, маршрутизация по сегментам пути останавливается на данном ресурсе.
  [[nodiscard]] virtual bool is_leaf() const noexcept { return false; }

  // Имя класса ресурса для метрик и OpenTracing.
  [[nodiscard]] virtual std::string resource_name() const {
    return "HttpResource";
  }

  // Добавляет статический дочерний ресурс для сегмента пути.
  virtual void put_child(std::string segment,
                         std::shared_ptr<HttpResource> child);

  // Динамическое разрешение дочернего ресурса (по умолчанию возвращает nullptr -> 404).
  [[nodiscard]] virtual std::shared_ptr<HttpResource> get_child(
      std::string_view segment, SynapseRequest& request);

  // Сначала ищет в статических детях, иначе вызывает get_child (аналог getChildWithDefault).
  [[nodiscard]] virtual std::shared_ptr<HttpResource> get_child_with_default(
      std::string_view segment, SynapseRequest& request);

  // Обрабатывает HTTP-запрос и возвращает сформированный SynapseResponse.
  virtual SynapseResponse render(SynapseRequest& request);

  // Спускается по дереву ресурсов согласно request.path (аналог getChildForRequest).
  [[nodiscard]] std::shared_ptr<HttpResource> resolve_child_for_request(
      SynapseRequest& request);

  [[nodiscard]] const std::map<std::string, std::shared_ptr<HttpResource>>&
  children() const noexcept {
    return children_;
  }

 protected:
  std::map<std::string, std::shared_ptr<HttpResource>> children_;
};

// ============================================================================
// Парсер HTTP/1.1 заголовков и Transfer-Encoding: chunked
// ============================================================================

enum class HttpParseStatus {
  Ok,
  NeedMoreData,
  BadRequest,
  PayloadTooLarge,
  HeaderFieldsTooLarge,
  UnsupportedMediaType,
  HttpVersionNotSupported,
  NotImplemented,
};

// Результат разбора стартовой строки и заголовков HTTP/1.1.
struct ParsedRequestHead {
  HttpParseStatus status = HttpParseStatus::Ok;
  std::string error_message;
  bool is_chunked = false;
  std::optional<std::size_t> content_length;
  bool expect_continue = false;
  bool keep_alive = true;
};

// Разбирает стартовую строку и блок заголовков (без завершающего `\r\n\r\n`) в `req`.
[[nodiscard]] ParsedRequestHead parse_http_request_head(
    std::string_view raw_head,
    SynapseRequest& req,
    std::size_t max_header_count = 200);

// Инкрементально декодирует тело `Transfer-Encoding: chunked` из `buffer` в `body_out`.
// Потреблённые байты удаляются из `buffer`. При достижении терминального чанка устанавливает `complete = true`.
[[nodiscard]] HttpParseStatus decode_chunked_body_incremental(
    std::string& buffer,
    std::vector<std::uint8_t>& body_out,
    std::size_t max_body_size,
    bool& complete,
    std::string& error_message);

// ============================================================================
// Конфигурация и многопоточный HTTP/1.1 + TLS сервер SynapseSite
// ============================================================================

struct SynapseSiteConfig {
  std::string logger_name = "synapse.access.http";
  std::string site_tag = "8008";
  std::string server_name = "localhost";
  std::string server_version_string;

  // Сетевые параметры слушателя (TCP или UNIX-сокет).
  std::vector<std::string> bind_addresses = {"0.0.0.0"};
  std::uint16_t port = 8008;
  std::optional<std::string> unix_socket_path;
  int unix_socket_mode = 0666;

  // Настройки TLS (OpenSSL).
  bool tls = false;
  std::shared_ptr<pcp::crypto::ServerContextFactory> tls_context_factory;
  std::optional<std::string> tls_certificate_path;
  std::optional<std::string> tls_private_key_path;

  // HTTP-опции и лимиты безопасности.
  bool x_forwarded = false;
  std::optional<std::string> request_id_header;
  bool compress_responses = false;
  std::size_t max_request_body_size =
      static_cast<std::size_t>(pcp::config::DEFAULT_MAX_UPLOAD_SIZE);
  std::size_t max_header_size = 64ULL * 1024ULL;
  std::size_t max_header_count = 200;
  int read_timeout_ms = 60000;
  int keep_alive_timeout_ms = 60000;
  std::size_t max_keep_alive_requests = 1000;
  std::size_t max_concurrent_connections = 1024;
  std::size_t worker_threads = 0;  // 0 -> автоопределение (min 4).
  int listen_backlog = 128;

  // Создаёт SynapseSiteConfig из конфигурации слушателя Synapse (ListenerConfig).
  [[nodiscard]] static SynapseSiteConfig from_listener_config(
      const pcp::config::ListenerConfig& listener,
      std::string server_name,
      std::string server_version_string = "",
      std::size_t max_request_body_size =
          static_cast<std::size_t>(pcp::config::DEFAULT_MAX_UPLOAD_SIZE),
      std::string logger_name = "synapse.access.http",
      std::shared_ptr<pcp::crypto::ServerContextFactory> tls_factory = nullptr);
};

// Многопоточный POSIX TCP / UNIX + OpenSSL TLS HTTP/1.1 сервер (перевод SynapseSite из site.py).
class SynapseSite {
 public:
  SynapseSite(SynapseSiteConfig config,
              std::shared_ptr<HttpResource> resource);

  SynapseSite(const pcp::config::ListenerConfig& listener_config,
              std::shared_ptr<HttpResource> resource,
              std::string server_name,
              std::string server_version_string = "",
              std::size_t max_request_body_size =
                  static_cast<std::size_t>(pcp::config::DEFAULT_MAX_UPLOAD_SIZE),
              std::string logger_name = "synapse.access.http",
              std::shared_ptr<pcp::crypto::ServerContextFactory> tls_factory =
                  nullptr);

  ~SynapseSite();

  SynapseSite(const SynapseSite&) = delete;
  SynapseSite& operator=(const SynapseSite&) = delete;

  // Открывает сокеты, запускает поток accept (poll) и пул рабочих потоков.
  void start();

  // Выполняет корректную остановку (graceful shutdown): пробуждает poll, закрывает слушатели
  // и активные соединения, дожидается завершения всех рабочих потоков.
  void stop();

  [[nodiscard]] bool is_running() const noexcept {
    return running_.load(std::memory_order_acquire);
  }

  // Возвращает фактически назначенный TCP-порт (полезно при port == 0 в тестах).
  [[nodiscard]] std::uint16_t bound_port() const;
  [[nodiscard]] std::vector<std::uint16_t> bound_ports() const;

  // Возвращает количество активных клиентских соединений.
  [[nodiscard]] std::size_t active_connection_count() const;

  // Управляет корневым ресурсом сайта.
  void set_resource(std::shared_ptr<HttpResource> resource);
  [[nodiscard]] std::shared_ptr<HttpResource> resource() const;

  // Пропускает готовый SynapseRequest через полный конвейер SynapseSite
  // (LoggingContext, Server-заголовок, RequestMetrics, маршрутизация по ресурсам, сжатие, access-лог).
  [[nodiscard]] SynapseResponse dispatch_request(SynapseRequest& request);

  [[nodiscard]] const SynapseSiteConfig& config() const noexcept {
    return config_;
  }
  [[nodiscard]] const std::string& site_tag() const noexcept {
    return config_.site_tag;
  }
  [[nodiscard]] const std::string& server_name() const noexcept {
    return config_.server_name;
  }
  [[nodiscard]] const std::string& server_version_string() const noexcept {
    return config_.server_version_string;
  }
  [[nodiscard]] std::shared_ptr<pcp::logging::Logger> access_logger()
      const noexcept {
    return access_logger_;
  }

 private:
  struct ListenSocket {
    int fd = -1;
    std::string bind_address;
    std::uint16_t port = 0;
    bool is_unix = false;
  };

  struct PendingConnection {
    int fd = -1;
    std::string client_ip;
    std::uint16_t client_port = 0;
    std::string server_host;
    std::uint16_t server_port = 0;
    bool is_unix = false;
  };

  void setup_tls_if_needed();
  void setup_listening_sockets();
  void accept_loop();
  void worker_loop();
  void handle_connection(PendingConnection conn);

  void register_connection(int fd);
  void unregister_connection(int fd);
  void shutdown_all_connections();
  void close_listening_sockets();
  void close_wakeup_pipe();
  void signal_wakeup() noexcept;

  SynapseSiteConfig config_;
  mutable std::mutex resource_mutex_;
  std::shared_ptr<HttpResource> resource_;
  std::shared_ptr<pcp::logging::Logger> access_logger_;
  std::shared_ptr<pcp::crypto::ServerContextFactory> tls_factory_;

  std::vector<ListenSocket> listen_sockets_;
  int wakeup_pipe_[2] = {-1, -1};

  std::atomic<bool> running_{false};
  std::atomic<bool> stopping_{false};

  std::thread accept_thread_;
  std::vector<std::thread> worker_threads_;

  mutable std::mutex queue_mutex_;
  std::condition_variable queue_cv_;
  std::deque<PendingConnection> pending_queue_;

  mutable std::mutex connections_mutex_;
  std::unordered_set<int> active_connections_;
};

}  // namespace pcp::http
