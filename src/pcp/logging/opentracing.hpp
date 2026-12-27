#pragma once

#include "pcp/pch.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/context.hpp"

namespace pcp::logging {

// Стандартные имена тегов OpenTracing (аналог opentracing.tags).
namespace tags {
inline constexpr std::string_view COMPONENT = "component";
inline constexpr std::string_view DATABASE_INSTANCE = "db.instance";
inline constexpr std::string_view DATABASE_STATEMENT = "db.statement";
inline constexpr std::string_view DATABASE_TYPE = "db.type";
inline constexpr std::string_view DATABASE_USER = "db.user";
inline constexpr std::string_view ERROR = "error";
inline constexpr std::string_view HTTP_METHOD = "http.method";
inline constexpr std::string_view HTTP_STATUS_CODE = "http.status_code";
inline constexpr std::string_view HTTP_URL = "http.url";
inline constexpr std::string_view MESSAGE_BUS_DESTINATION = "message_bus.destination";
inline constexpr std::string_view PEER_ADDRESS = "peer.address";
inline constexpr std::string_view PEER_HOSTNAME = "peer.hostname";
inline constexpr std::string_view PEER_HOST_IPV4 = "peer.ipv4";
inline constexpr std::string_view PEER_HOST_IPV6 = "peer.ipv6";
inline constexpr std::string_view PEER_PORT = "peer.port";
inline constexpr std::string_view PEER_SERVICE = "peer.service";
inline constexpr std::string_view SAMPLING_PRIORITY = "sampling.priority";
inline constexpr std::string_view SERVICE = "service";
inline constexpr std::string_view SPAN_KIND = "span.kind";
inline constexpr std::string_view SPAN_KIND_CONSUMER = "consumer";
inline constexpr std::string_view SPAN_KIND_PRODUCER = "producer";
inline constexpr std::string_view SPAN_KIND_RPC_CLIENT = "client";
inline constexpr std::string_view SPAN_KIND_RPC_SERVER = "server";
}  // namespace tags

// Специфичные для Synapse имена тегов трассировки (synapse/logging/opentracing.py).
struct SynapseTags {
  inline static constexpr std::string_view TO_DEVICE_EDU_ID = "to_device.edu_id";
  inline static constexpr std::string_view TO_DEVICE_TYPE = "to_device.type";
  inline static constexpr std::string_view TO_DEVICE_SENDER = "to_device.sender";
  inline static constexpr std::string_view TO_DEVICE_RECIPIENT = "to_device.recipient";
  inline static constexpr std::string_view TO_DEVICE_RECIPIENT_DEVICE =
      "to_device.recipient_device";
  inline static constexpr std::string_view TO_DEVICE_MSGID = "to_device.msgid";

  inline static constexpr std::string_view SYNC_RESULT = "sync.new_data";
  inline static constexpr std::string_view INSTANCE_NAME = "instance_name";
  inline static constexpr std::string_view REQUEST_ID = "request_id";
  inline static constexpr std::string_view REQUEST_TAG = "request_tag";

  inline static constexpr std::string_view DB_TXN_DESC = "db.txn_desc";
  inline static constexpr std::string_view DB_TXN_ID = "db.txn_id";
  inline static constexpr std::string_view CACHE_NAME = "cache.name";
  inline static constexpr std::string_view SEND_JOIN_RESPONSE_IS_PARTIAL_STATE =
      "send_join.partial_state_response";

  inline static constexpr std::string_view FUNC_ARG_PREFIX = "ARG.";
  inline static constexpr std::string_view FUNC_ARGS = "args";
  inline static constexpr std::string_view FUNC_KWARGS = "kwargs";
  inline static constexpr std::string_view RESULT_PREFIX = "RESULT.";
};

// Специфичные для Synapse ключи baggage.
struct SynapseBaggage {
  inline static constexpr std::string_view FORCE_TRACING = "synapse-force-tracing";
};

// Регулярное выражение для удаления числового суффикса имени воркера (client_reader-8 -> client_reader).
inline constexpr std::string_view STRIP_INSTANCE_NUMBER_SUFFIX_PATTERN =
    R"([_-]?\d+$)";
std::string strip_instance_number_suffix(std::string_view instance_name);

// Допустимые типы значений тегов спана (поддерживает string, bool, int, float и JSON без неоднозначностей).
using TagValue = pcp::Json;
pcp::Json tag_value_to_json(const TagValue& value);

// Форматы носителя (carrier) для inject/extract.
enum class Format {
  TEXT_MAP,
  HTTP_HEADERS,
  BINARY,
};

// Типы связей между спанами.
enum class ReferenceType {
  CHILD_OF,
  FOLLOWS_FROM,
};

// Неизменяемый (в пределах передачи) контекст спана с поддержкой 128-bit W3C и 64/128-bit Jaeger.
struct SpanContext {
  std::uint64_t trace_id_high{0};
  std::uint64_t trace_id_low{0};
  std::uint64_t span_id{0};
  std::uint64_t parent_id{0};
  // Бит 0 (0x01): sampled, бит 1 (0x02): debug.
  std::uint8_t flags{0};
  std::string trace_state;
  std::unordered_map<std::string, std::string> baggage;

  bool is_valid() const noexcept {
    return (trace_id_high != 0 || trace_id_low != 0) && span_id != 0;
  }
  bool is_sampled() const noexcept { return (flags & 0x01U) != 0; }
  bool is_debug() const noexcept { return (flags & 0x02U) != 0; }

  std::string trace_id_hex() const;
  std::string trace_id_hex_128() const;
  std::string span_id_hex() const;
  std::string parent_id_hex() const;

  // Сериализация/разбор заголовка Jaeger uber-trace-id ({trace}:{span}:{parent}:{flags}).
  std::string to_jaeger_header() const;
  static std::optional<SpanContext> from_jaeger_header(std::string_view value);

  // Сериализация/разбор заголовка W3C Trace Context traceparent (00-{32hex}-{16hex}-{2hex}).
  std::string to_traceparent() const;
  static std::optional<SpanContext> from_traceparent(std::string_view value);

  bool operator==(const SpanContext& other) const = default;
};

// Ссылка на родительский или предшествующий SpanContext.
struct Reference {
  ReferenceType type{ReferenceType::CHILD_OF};
  SpanContext referenced_context;

  static Reference child_of(SpanContext ctx) {
    return Reference{ReferenceType::CHILD_OF, std::move(ctx)};
  }
  static Reference follows_from(SpanContext ctx) {
    return Reference{ReferenceType::FOLLOWS_FROM, std::move(ctx)};
  }
};

Reference child_of(SpanContext ctx);
Reference follows_from(SpanContext ctx);

// Запись структурированного лога внутри спана (Span::log_kv).
struct SpanLogEntry {
  double timestamp{0.0};
  pcp::Json fields = pcp::Json::object();
};

class Tracer;
class ScopeManager;

// Активный или завершённый спан OpenTracing.
class Span : public std::enable_shared_from_this<Span> {
 public:
  using FinishCallback = std::function<void(const std::shared_ptr<Span>&)>;

  Span(std::string operation_name,
       SpanContext context,
       std::vector<Reference> references,
       std::unordered_map<std::string, TagValue> tags,
       double start_time,
       std::string service_name,
       FinishCallback on_finish);

  SpanContext context() const;
  std::uint64_t trace_id() const noexcept;
  std::string trace_id_hex() const;
  std::uint64_t span_id() const noexcept;

  std::string operation_name() const;
  void set_operation_name(std::string name);

  void set_tag(const std::string& key, TagValue value);
  void log_kv(pcp::Json key_values, std::optional<double> timestamp = std::nullopt);
  void set_baggage_item(const std::string& key, const std::string& value);
  std::optional<std::string> get_baggage_item(const std::string& key) const;

  void finish(std::optional<double> finish_time = std::nullopt);
  bool is_finished() const noexcept { return finished_.load(std::memory_order_acquire); }

  double start_time() const noexcept { return start_time_; }
  std::optional<double> finish_time() const;
  const std::string& service_name() const noexcept { return service_name_; }

  std::unordered_map<std::string, TagValue> tags() const;
  std::vector<SpanLogEntry> logs() const;
  std::vector<Reference> references() const;

  pcp::Json to_json() const;
  std::string to_string() const;

 private:
  mutable std::mutex mutex_;
  std::string operation_name_;
  SpanContext context_;
  std::vector<Reference> references_;
  std::unordered_map<std::string, TagValue> tags_;
  std::vector<SpanLogEntry> logs_;
  double start_time_{0.0};
  std::optional<double> finish_time_;
  std::string service_name_;
  FinishCallback on_finish_;
  std::atomic<bool> finished_{false};
};

// Внутреннее разделяемое состояние Scope (позволяет иметь невладеющие ссылки в LoggingContext::scope).
struct ScopeState {
  ScopeManager* manager{nullptr};
  std::shared_ptr<Span> span;
  std::shared_ptr<LoggingContext> logcontext;
  bool enter_logcontext{false};
  bool finish_on_close{true};
  std::atomic<bool> closed{false};
};

// RAII-область активности спана (аналог opentracing.Scope / _LogContextScope).
// При отключённой трассировке создаётся пустой no-op Scope без аллокаций.
class Scope {
 public:
  Scope() noexcept = default;
  ~Scope() noexcept;

  Scope(const Scope&) = delete;
  Scope& operator=(const Scope&) = delete;
  Scope(Scope&& other) noexcept;
  Scope& operator=(Scope&& other) noexcept;

  void close();

  std::shared_ptr<Span> span() const;
  std::shared_ptr<LoggingContext> logcontext() const;

  bool is_noop() const noexcept { return state_ == nullptr; }
  bool is_closed() const noexcept {
    return !state_ || state_->closed.load(std::memory_order_acquire);
  }
  explicit operator bool() const noexcept { return !is_closed(); }

  bool same_as(const Scope& other) const noexcept { return state_ == other.state_; }
  std::string to_string() const;

  // Фабричные методы для реализаций ScopeManager.
  static Scope make_owning(std::shared_ptr<ScopeState> state) noexcept;
  static std::shared_ptr<Scope> make_non_owning(std::shared_ptr<ScopeState> state);

 private:
  Scope(std::shared_ptr<ScopeState> state, bool auto_close) noexcept;

  std::shared_ptr<ScopeState> state_;
  bool auto_close_{false};
};

// Интерфейс менеджера областей видимости спанов (opentracing.ScopeManager).
class ScopeManager {
 public:
  virtual ~ScopeManager() = default;
  virtual std::shared_ptr<Scope> active() const = 0;
  virtual Scope activate(std::shared_ptr<Span> span, bool finish_on_close = true) = 0;
};

// Менеджер областей видимости, хранящий активный Scope в Synapse LoggingContext
// (synapse/logging/scopecontextmanager.py).
class LogContextScopeManager : public ScopeManager {
 public:
  LogContextScopeManager() = default;
  std::shared_ptr<Scope> active() const override;
  Scope activate(std::shared_ptr<Span> span, bool finish_on_close = true) override;
};

// Базовый интерфейс сэмплера (const / probabilistic / rateLimiting).
class Sampler {
 public:
  virtual ~Sampler() = default;
  virtual std::pair<bool, std::unordered_map<std::string, TagValue>> is_sampled(
      std::uint64_t trace_id_low,
      const std::string& operation_name) = 0;
};

class ConstSampler : public Sampler {
 public:
  explicit ConstSampler(bool decision = true);
  std::pair<bool, std::unordered_map<std::string, TagValue>> is_sampled(
      std::uint64_t trace_id_low,
      const std::string& operation_name) override;

 private:
  bool decision_{true};
};

class ProbabilisticSampler : public Sampler {
 public:
  explicit ProbabilisticSampler(double rate);
  std::pair<bool, std::unordered_map<std::string, TagValue>> is_sampled(
      std::uint64_t trace_id_low,
      const std::string& operation_name) override;

 private:
  double rate_{0.001};
  std::uint64_t boundary_{0};
};

class RateLimitingSampler : public Sampler {
 public:
  explicit RateLimitingSampler(double max_traces_per_second);
  std::pair<bool, std::unordered_map<std::string, TagValue>> is_sampled(
      std::uint64_t trace_id_low,
      const std::string& operation_name) override;

 private:
  mutable std::mutex mutex_;
  double max_traces_per_second_{1.0};
  double balance_{1.0};
  double max_balance_{1.0};
  std::chrono::steady_clock::time_point last_tick_;
};

// Интерфейс репортера завершённых спанов (аналог BaseReporter / _WrappedRustReporter).
class SpanReporter {
 public:
  virtual ~SpanReporter() = default;
  virtual void set_process(const std::string& service_name,
                           const std::unordered_map<std::string, TagValue>& tags) {}
  virtual void report_span(const std::shared_ptr<Span>& span) = 0;
  virtual void close() {}
};

class NoopSpanReporter : public SpanReporter {
 public:
  void report_span(const std::shared_ptr<Span>& span) override {}
};

class LoggingSpanReporter : public SpanReporter {
 public:
  explicit LoggingSpanReporter(std::string logger_name = "synapse.logging.opentracing");
  void report_span(const std::shared_ptr<Span>& span) override;

 private:
  std::string logger_name_;
};

class InMemorySpanReporter : public SpanReporter {
 public:
  explicit InMemorySpanReporter(std::size_t max_spans = 10000);
  void set_process(const std::string& service_name,
                   const std::unordered_map<std::string, TagValue>& tags) override;
  void report_span(const std::shared_ptr<Span>& span) override;
  void clear();

  std::vector<std::shared_ptr<Span>> spans() const;
  std::string process_service_name() const;
  std::unordered_map<std::string, TagValue> process_tags() const;

 private:
  mutable std::mutex mutex_;
  std::size_t max_spans_{10000};
  std::string service_name_;
  std::unordered_map<std::string, TagValue> process_tags_;
  std::vector<std::shared_ptr<Span>> spans_;
};

// Безопасная обёртка над пользовательским колбэком репорта (никогда не бросает исключений).
class CallbackSpanReporter : public SpanReporter {
 public:
  using Callback = std::function<void(const std::shared_ptr<Span>&)>;
  explicit CallbackSpanReporter(Callback cb);
  void report_span(const std::shared_ptr<Span>& span) override;

 private:
  Callback callback_;
};

// Конфигурация трассировщика (соответствует synapse/config/tracer.py).
struct TracerConfig {
  bool enabled{false};
  std::string server_name;
  std::string instance_name{"master"};
  std::vector<std::string> homeserver_whitelist;
  std::unordered_set<std::string> force_tracing_for_users;
  pcp::Json jaeger_config = {
      {"sampler", {{"type", "const"}, {"param", 1}}},
      {"logging", false},
  };
  bool propagate_w3c{true};
  bool propagate_jaeger{true};
};

// OpenTracing-совместимый трассировщик с поддержкой W3C traceparent и Jaeger-заголовков.
class Tracer : public std::enable_shared_from_this<Tracer> {
 public:
  Tracer(std::string service_name,
         std::shared_ptr<ScopeManager> scope_manager = nullptr,
         std::shared_ptr<Sampler> sampler = nullptr,
         std::shared_ptr<SpanReporter> reporter = nullptr,
         std::unordered_map<std::string, TagValue> process_tags = {},
         bool propagate_w3c = true,
         bool propagate_jaeger = true);

  const std::string& service_name() const noexcept { return service_name_; }
  const std::unordered_map<std::string, TagValue>& process_tags() const noexcept {
    return process_tags_;
  }
  std::shared_ptr<ScopeManager> scope_manager() const noexcept { return scope_manager_; }
  std::shared_ptr<SpanReporter> reporter() const noexcept { return reporter_; }

  std::shared_ptr<Span> active_span() const;

  std::shared_ptr<Span> start_span(
      const std::string& operation_name,
      const std::optional<SpanContext>& child_of = std::nullopt,
      std::vector<Reference> references = {},
      std::unordered_map<std::string, TagValue> tags = {},
      std::optional<double> start_time = std::nullopt,
      bool ignore_active_span = false);

  Scope start_active_span(
      const std::string& operation_name,
      const std::optional<SpanContext>& child_of = std::nullopt,
      std::vector<Reference> references = {},
      std::unordered_map<std::string, TagValue> tags = {},
      std::optional<double> start_time = std::nullopt,
      bool ignore_active_span = false,
      bool finish_on_close = true);

  // Внедряет контекст спана в carrier (W3C traceparent/tracestate/baggage и/или Jaeger uber-trace-id/uberctx-*).
  void inject(const SpanContext& span_context,
              Format format,
              std::unordered_map<std::string, std::string>& carrier) const;

  // Извлекает контекст спана из carrier (приоритет: W3C traceparent, затем Jaeger uber-trace-id).
  std::optional<SpanContext> extract(
      Format format,
      const std::unordered_map<std::string, std::string>& carrier) const;

  void close();

 private:
  std::string service_name_;
  std::shared_ptr<ScopeManager> scope_manager_;
  std::shared_ptr<Sampler> sampler_;
  std::shared_ptr<SpanReporter> reporter_;
  std::unordered_map<std::string, TagValue> process_tags_;
  bool propagate_w3c_{true};
  bool propagate_jaeger_{true};
};

// Псевдонимы для словарей HTTP-заголовков.
using RawHeaderDict = std::unordered_map<std::string, std::vector<std::string>>;
using HeaderMap = std::unordered_map<std::string, std::string>;

// Быстрый путь проверки активности трассировки (одно атомарное чтение без блокировок).
bool is_tracing_enabled() noexcept;

// Глобальное управление трассировщиком (аналог init_tracer / opentracing.tracer).
std::shared_ptr<Tracer> global_tracer();
void set_global_tracer(std::shared_ptr<Tracer> tracer);
void init_tracer(const TracerConfig& config,
                 std::shared_ptr<SpanReporter> custom_reporter = nullptr);
void shutdown_tracer();

// Белый список удалённых homeserver-ов для распространения контекста трассировки.
void set_homeserver_whitelist(const std::vector<std::string>& homeserver_whitelist);
void clear_homeserver_whitelist();
bool whitelisted_homeserver(std::string_view destination);

// Запуск активных спанов (при отключённой трассировке возвращают пустой no-op Scope).
Scope start_active_span(
    const std::string& operation_name,
    const std::optional<SpanContext>& child_of = std::nullopt,
    std::vector<Reference> references = {},
    std::unordered_map<std::string, TagValue> tags = {},
    std::optional<double> start_time = std::nullopt,
    bool ignore_active_span = false,
    bool finish_on_close = true,
    Tracer* tracer = nullptr);

Scope start_active_span_follows_from(
    const std::string& operation_name,
    const std::vector<SpanContext>& contexts,
    const std::optional<SpanContext>& child_of = std::nullopt,
    std::unordered_map<std::string, TagValue> tags = {},
    std::optional<double> start_time = std::nullopt,
    bool ignore_active_span = false,
    bool inherit_force_tracing = false,
    Tracer* tracer = nullptr);

Scope start_active_span_from_edu(
    const pcp::Json& edu_content,
    const std::string& operation_name,
    std::vector<Reference> references = {},
    std::unordered_map<std::string, TagValue> tags = {},
    std::optional<double> start_time = std::nullopt,
    bool ignore_active_span = false,
    bool finish_on_close = true);

// Операции над текущим активным спаном.
std::shared_ptr<Span> active_span(Tracer* tracer = nullptr);
void set_tag(const std::string& key, TagValue value);
void log_kv(pcp::Json key_values, std::optional<double> timestamp = std::nullopt);
void set_operation_name(const std::string& operation_name);
void force_tracing(std::shared_ptr<Span> span = nullptr);
bool is_context_forced_tracing(const std::optional<SpanContext>& span_context);

// Внедрение и извлечение контекста трассировки в HTTP-заголовки / TEXT_MAP / JSON-строку.
void inject_header_dict(RawHeaderDict& headers,
                        const std::optional<std::string>& destination = std::nullopt,
                        bool check_destination = true);
void inject_header_dict(HeaderMap& headers,
                        const std::optional<std::string>& destination = std::nullopt,
                        bool check_destination = true);

void inject_response_headers(RawHeaderDict& response_headers);
void inject_response_headers(HeaderMap& response_headers);
void inject_request_headers(HeaderMap& headers);

HeaderMap get_active_span_text_map(
    const std::optional<std::string>& destination = std::nullopt);
std::string active_span_context_as_string();

std::optional<SpanContext> extract_from_headers(const RawHeaderDict& headers);
std::optional<SpanContext> extract_from_headers(const HeaderMap& headers);
std::optional<SpanContext> span_context_from_request(
    const RawHeaderDict& request_headers);
std::optional<SpanContext> span_context_from_string(std::string_view carrier);
std::optional<SpanContext> extract_text_map(const HeaderMap& carrier);

// Тегирование аргументов функции на активном спане (аналог @tag_args).
void tag_args(const std::vector<std::pair<std::string, std::string>>& named_args,
              const std::vector<std::string>& extra_args = {},
              const std::unordered_map<std::string, std::string>& kwargs = {});

// Обёртки для трассировки вызовов функций (аналог @trace / @trace_with_opname).
template <typename F, typename... Args>
decltype(auto) trace_call(const std::string& opname,
                          F&& func,
                          Args&&... args) {
  if (!is_tracing_enabled()) {
    return std::invoke(std::forward<F>(func), std::forward<Args>(args)...);
  }
  auto scope = start_active_span(opname);
  return std::invoke(std::forward<F>(func), std::forward<Args>(args)...);
}

template <typename F>
auto trace_with_opname(std::string opname, F&& func, Tracer* tracer = nullptr) {
  return [op = std::move(opname), fn = std::forward<F>(func), tracer](
             auto&&... args) mutable -> decltype(auto) {
    if (!is_tracing_enabled() && tracer == nullptr) {
      return std::invoke(fn, std::forward<decltype(args)>(args)...);
    }
    auto scope = start_active_span(
        op, std::nullopt, {}, {}, std::nullopt, false, true, tracer);
    return std::invoke(fn, std::forward<decltype(args)>(args)...);
  };
}

// Метаданные HTTP-сервлета для trace_servlet (synapse/logging/opentracing.py).
struct ServletTraceInfo {
  std::string request_id;
  std::string method;
  std::string redacted_uri;
  std::string client_ip;
  std::string request_name;
  RawHeaderDict request_headers;
  RawHeaderDict* response_headers{nullptr};
  std::function<void(std::shared_ptr<Span>)> on_span_created;
  std::function<std::string()> get_final_operation_name;
  std::function<std::string()> get_final_request_tag;
};

// RAII-область трассировки сервлета (выставляет финальные теги и имя операции при выходе).
class ServletTraceScope {
 public:
  ServletTraceScope() noexcept = default;
  ServletTraceScope(ServletTraceInfo info, bool extract_context);
  ~ServletTraceScope() noexcept;

  ServletTraceScope(const ServletTraceScope&) = delete;
  ServletTraceScope& operator=(const ServletTraceScope&) = delete;
  ServletTraceScope(ServletTraceScope&& other) noexcept;
  ServletTraceScope& operator=(ServletTraceScope&& other) noexcept;

  std::shared_ptr<Span> span() const { return scope_.span(); }
  void close();

 private:
  ServletTraceInfo info_;
  Scope scope_;
  bool active_{false};
};

ServletTraceScope trace_servlet(ServletTraceInfo info, bool extract_context = false);

}  // namespace pcp::logging
