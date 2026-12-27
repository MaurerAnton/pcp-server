#include "pcp/logging/opentracing.hpp"

#include <cctype>
#include <cstdio>
#include <limits>
#include <random>

namespace pcp::logging {

namespace {

// Атомарный флаг быстрого no-op пути (проверяется до любых блокировок).
std::atomic<bool> g_tracing_enabled{false};

std::mutex& tracer_mutex() {
  static std::mutex m;
  return m;
}

std::shared_ptr<Tracer>& global_tracer_slot() {
  static std::shared_ptr<Tracer> tracer;
  return tracer;
}

std::mutex& whitelist_mutex() {
  static std::mutex m;
  return m;
}

std::optional<std::regex>& homeserver_whitelist_slot() {
  static std::optional<std::regex> rx;
  return rx;
}

double now_epoch_seconds() {
  using namespace std::chrono;
  return duration_cast<duration<double>>(system_clock::now().time_since_epoch()).count();
}

// Генерация ненулевого 64-битного случайного идентификатора (потокобезопасно).
std::uint64_t next_random_u64() {
  thread_local std::mt19937_64 rng([]() {
    std::random_device rd;
    std::seed_seq seq{rd(), rd(), rd(), rd()};
    return std::mt19937_64(seq);
  }());
  std::uint64_t val = 0;
  do {
    val = rng();
  } while (val == 0);
  return val;
}

std::string to_lower_ascii(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s) {
    out.push_back(static_cast<char>(std::tolower(c)));
  }
  return out;
}

std::string_view trim_ascii(std::string_view s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) {
    s.remove_prefix(1);
  }
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) {
    s.remove_suffix(1);
  }
  return s;
}

int hex_nibble(char c, bool lowercase_only) noexcept {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  if (!lowercase_only && c >= 'A' && c <= 'F') return 10 + (c - 'A');
  return -1;
}

bool parse_hex_u64(std::string_view sv,
                   std::uint64_t& out,
                   bool lowercase_only) noexcept {
  if (sv.empty() || sv.size() > 16) {
    return false;
  }
  std::uint64_t acc = 0;
  for (char c : sv) {
    const int n = hex_nibble(c, lowercase_only);
    if (n < 0) return false;
    acc = (acc << 4) | static_cast<std::uint64_t>(n);
  }
  out = acc;
  return true;
}

std::string url_encode(std::string_view s) {
  static constexpr char kHex[] = "0123456789ABCDEF";
  std::string out;
  out.reserve(s.size() + 8);
  for (unsigned char c : s) {
    if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
      out.push_back(static_cast<char>(c));
    } else {
      out.push_back('%');
      out.push_back(kHex[(c >> 4) & 0x0FU]);
      out.push_back(kHex[c & 0x0FU]);
    }
  }
  return out;
}

std::string url_decode(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (std::size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '%' && i + 2 < s.size()) {
      const int hi = hex_nibble(s[i + 1], false);
      const int lo = hex_nibble(s[i + 2], false);
      if (hi >= 0 && lo >= 0) {
        out.push_back(static_cast<char>((hi << 4) | lo));
        i += 2;
        continue;
      }
    }
    out.push_back(s[i]);
  }
  return out;
}

// Логирует ошибку отсутствия активного спана со стеком (как @ensure_active_span в opentracing.py).
void log_missing_active_span(std::string_view action) {
  get_logger("synapse.logging.opentracing")
      ->error("There was no active span when trying to " + std::string(action) +
                  ". Did you forget to start one or did a context slip?",
              pcp::Json::object(),
              true);
}

std::shared_ptr<Sampler> build_sampler_from_config(const pcp::Json& jaeger_config) {
  if (!jaeger_config.is_object() || !jaeger_config.contains("sampler") ||
      !jaeger_config["sampler"].is_object()) {
    return std::make_shared<ConstSampler>(true);
  }
  const auto& scfg = jaeger_config["sampler"];
  const std::string type = scfg.value("type", std::string("const"));
  double param = 1.0;
  if (scfg.contains("param")) {
    if (scfg["param"].is_number()) {
      param = scfg["param"].get<double>();
    } else if (scfg["param"].is_boolean()) {
      param = scfg["param"].get<bool>() ? 1.0 : 0.0;
    }
  }

  if (type == "const") {
    return std::make_shared<ConstSampler>(param != 0.0);
  }
  if (type == "probabilistic") {
    return std::make_shared<ProbabilisticSampler>(param);
  }
  if (type == "rateLimiting" || type == "ratelimiting") {
    return std::make_shared<RateLimitingSampler>(param);
  }
  return std::make_shared<ConstSampler>(true);
}

}  // namespace

std::string strip_instance_number_suffix(std::string_view instance_name) {
  static const std::regex kRx{std::string(STRIP_INSTANCE_NUMBER_SUFFIX_PATTERN)};
  return std::regex_replace(std::string(instance_name), kRx, "");
}

pcp::Json tag_value_to_json(const TagValue& value) {
  return value;
}

std::string SpanContext::trace_id_hex() const {
  char buf[33] = {};
  if (trace_id_high != 0) {
    std::snprintf(buf,
                  sizeof(buf),
                  "%016llx%016llx",
                  static_cast<unsigned long long>(trace_id_high),
                  static_cast<unsigned long long>(trace_id_low));
  } else {
    std::snprintf(buf,
                  sizeof(buf),
                  "%016llx",
                  static_cast<unsigned long long>(trace_id_low));
  }
  return std::string(buf);
}

std::string SpanContext::trace_id_hex_128() const {
  char buf[33] = {};
  std::snprintf(buf,
                sizeof(buf),
                "%016llx%016llx",
                static_cast<unsigned long long>(trace_id_high),
                static_cast<unsigned long long>(trace_id_low));
  return std::string(buf);
}

std::string SpanContext::span_id_hex() const {
  char buf[17] = {};
  std::snprintf(buf,
                sizeof(buf),
                "%016llx",
                static_cast<unsigned long long>(span_id));
  return std::string(buf);
}

std::string SpanContext::parent_id_hex() const {
  if (parent_id == 0) {
    return "0";
  }
  char buf[17] = {};
  std::snprintf(buf,
                sizeof(buf),
                "%016llx",
                static_cast<unsigned long long>(parent_id));
  return std::string(buf);
}

std::string SpanContext::to_jaeger_header() const {
  char flags_buf[8] = {};
  std::snprintf(flags_buf, sizeof(flags_buf), "%x", static_cast<unsigned int>(flags));
  return trace_id_hex() + ":" + span_id_hex() + ":" + parent_id_hex() + ":" +
         flags_buf;
}

std::optional<SpanContext> SpanContext::from_jaeger_header(std::string_view value) {
  const std::string decoded = url_decode(trim_ascii(value));
  std::vector<std::string_view> parts;
  std::size_t start = 0;
  std::string_view sv(decoded);
  while (true) {
    const auto pos = sv.find(':', start);
    if (pos == std::string_view::npos) {
      parts.push_back(sv.substr(start));
      break;
    }
    parts.push_back(sv.substr(start, pos - start));
    start = pos + 1;
  }
  if (parts.size() != 4) {
    return std::nullopt;
  }

  const std::string_view trace_part = parts[0];
  if (trace_part.empty() || trace_part.size() > 32) {
    return std::nullopt;
  }
  SpanContext ctx;
  if (trace_part.size() <= 16) {
    ctx.trace_id_high = 0;
    if (!parse_hex_u64(trace_part, ctx.trace_id_low, false)) {
      return std::nullopt;
    }
  } else {
    const std::size_t hi_len = trace_part.size() - 16;
    if (!parse_hex_u64(trace_part.substr(0, hi_len), ctx.trace_id_high, false) ||
        !parse_hex_u64(trace_part.substr(hi_len), ctx.trace_id_low, false)) {
      return std::nullopt;
    }
  }

  std::uint64_t flags_val = 0;
  if (!parse_hex_u64(parts[1], ctx.span_id, false) ||
      !parse_hex_u64(parts[2], ctx.parent_id, false) ||
      !parse_hex_u64(parts[3], flags_val, false) || flags_val > 0xFFU) {
    return std::nullopt;
  }
  ctx.flags = static_cast<std::uint8_t>(flags_val);
  if (!ctx.is_valid()) {
    return std::nullopt;
  }
  return ctx;
}

std::string SpanContext::to_traceparent() const {
  char flags_buf[4] = {};
  std::snprintf(flags_buf,
                sizeof(flags_buf),
                "%02x",
                static_cast<unsigned int>(flags & 0x01U));
  return "00-" + trace_id_hex_128() + "-" + span_id_hex() + "-" + flags_buf;
}

std::optional<SpanContext> SpanContext::from_traceparent(std::string_view value) {
  const std::string_view sv = trim_ascii(value);
  // Минимальный формат W3C Trace Context: "VV-TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT-SSSSSSSSSSSSSSSS-FF" (55 байт).
  if (sv.size() < 55 || sv[2] != '-' || sv[35] != '-' || sv[52] != '-') {
    return std::nullopt;
  }

  std::uint64_t version = 0;
  if (!parse_hex_u64(sv.substr(0, 2), version, true) || version == 0xFFU) {
    return std::nullopt;
  }
  if (version == 0x00U && sv.size() != 55) {
    return std::nullopt;
  }
  if (version > 0x00U && sv.size() > 55 && sv[55] != '-') {
    return std::nullopt;
  }

  SpanContext ctx;
  std::uint64_t flags_val = 0;
  if (!parse_hex_u64(sv.substr(3, 16), ctx.trace_id_high, true) ||
      !parse_hex_u64(sv.substr(19, 16), ctx.trace_id_low, true) ||
      !parse_hex_u64(sv.substr(36, 16), ctx.span_id, true) ||
      !parse_hex_u64(sv.substr(53, 2), flags_val, true)) {
    return std::nullopt;
  }
  ctx.parent_id = 0;
  ctx.flags = static_cast<std::uint8_t>(flags_val);
  if (!ctx.is_valid()) {
    return std::nullopt;
  }
  return ctx;
}

Reference child_of(SpanContext ctx) {
  return Reference::child_of(std::move(ctx));
}

Reference follows_from(SpanContext ctx) {
  return Reference::follows_from(std::move(ctx));
}

Span::Span(std::string operation_name,
           SpanContext context,
           std::vector<Reference> references,
           std::unordered_map<std::string, TagValue> tags,
           double start_time,
           std::string service_name,
           FinishCallback on_finish)
    : operation_name_(std::move(operation_name)),
      context_(std::move(context)),
      references_(std::move(references)),
      tags_(std::move(tags)),
      start_time_(start_time),
      service_name_(std::move(service_name)),
      on_finish_(std::move(on_finish)) {}

SpanContext Span::context() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return context_;
}

std::uint64_t Span::trace_id() const noexcept {
  return context_.trace_id_low;
}

std::string Span::trace_id_hex() const {
  return context_.trace_id_hex();
}

std::uint64_t Span::span_id() const noexcept {
  return context_.span_id;
}

std::string Span::operation_name() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return operation_name_;
}

void Span::set_operation_name(std::string name) {
  std::lock_guard<std::mutex> lock(mutex_);
  operation_name_ = std::move(name);
}

void Span::set_tag(const std::string& key, TagValue value) {
  std::lock_guard<std::mutex> lock(mutex_);
  // Поддержка sampling.priority (как в Jaeger): > 0 принудительно включает сэмплирование и debug-флаг.
  if (key == tags::SAMPLING_PRIORITY) {
    bool prioritize = false;
    if (value.is_boolean()) {
      prioritize = value.get<bool>();
    } else if (value.is_number()) {
      prioritize = (value.get<double>() > 0.0);
    }
    if (prioritize) {
      context_.flags |= 0x03U;
    } else {
      context_.flags &= static_cast<std::uint8_t>(~0x01U);
    }
  }
  tags_[key] = std::move(value);
}

void Span::log_kv(pcp::Json key_values, std::optional<double> timestamp) {
  std::lock_guard<std::mutex> lock(mutex_);
  logs_.push_back(SpanLogEntry{
      timestamp.value_or(now_epoch_seconds()),
      std::move(key_values),
  });
}

void Span::set_baggage_item(const std::string& key, const std::string& value) {
  std::lock_guard<std::mutex> lock(mutex_);
  context_.baggage[key] = value;
}

std::optional<std::string> Span::get_baggage_item(const std::string& key) const {
  std::lock_guard<std::mutex> lock(mutex_);
  const auto it = context_.baggage.find(key);
  if (it == context_.baggage.end()) {
    return std::nullopt;
  }
  return it->second;
}

void Span::finish(std::optional<double> finish_time) {
  if (finished_.exchange(true, std::memory_order_acq_rel)) {
    return;
  }
  FinishCallback cb;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    finish_time_ = finish_time.value_or(now_epoch_seconds());
    cb = on_finish_;
  }
  if (cb) {
    cb(shared_from_this());
  }
}

std::optional<double> Span::finish_time() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return finish_time_;
}

std::unordered_map<std::string, TagValue> Span::tags() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return tags_;
}

std::vector<SpanLogEntry> Span::logs() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return logs_;
}

std::vector<Reference> Span::references() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return references_;
}

pcp::Json Span::to_json() const {
  std::lock_guard<std::mutex> lock(mutex_);
  pcp::Json tags_json = pcp::Json::object();
  for (const auto& [k, v] : tags_) {
    tags_json[k] = tag_value_to_json(v);
  }
  pcp::Json logs_json = pcp::Json::array();
  for (const auto& entry : logs_) {
    logs_json.push_back({{"timestamp", entry.timestamp}, {"fields", entry.fields}});
  }
  pcp::Json refs_json = pcp::Json::array();
  for (const auto& ref : references_) {
    refs_json.push_back({
        {"type", ref.type == ReferenceType::CHILD_OF ? "child_of" : "follows_from"},
        {"trace_id", ref.referenced_context.trace_id_hex()},
        {"span_id", ref.referenced_context.span_id_hex()},
    });
  }
  pcp::Json out = {
      {"service_name", service_name_},
      {"operation_name", operation_name_},
      {"trace_id", context_.trace_id_hex()},
      {"span_id", context_.span_id_hex()},
      {"parent_id", context_.parent_id_hex()},
      {"flags", context_.flags},
      {"start_time", start_time_},
      {"tags", std::move(tags_json)},
      {"logs", std::move(logs_json)},
      {"references", std::move(refs_json)},
      {"baggage", context_.baggage},
  };
  if (finish_time_.has_value()) {
    out["finish_time"] = *finish_time_;
    out["duration_sec"] = *finish_time_ - start_time_;
  }
  return out;
}

std::string Span::to_string() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return context_.trace_id_hex() + ":" + context_.span_id_hex() + ":" +
         context_.parent_id_hex() + ":" + std::to_string(context_.flags) + " " +
         service_name_ + "." + operation_name_;
}

Scope::Scope(std::shared_ptr<ScopeState> state, bool auto_close) noexcept
    : state_(std::move(state)), auto_close_(auto_close) {}

Scope::~Scope() noexcept {
  if (auto_close_ && state_) {
    try {
      close();
    } catch (...) {
    }
  }
}

Scope::Scope(Scope&& other) noexcept
    : state_(std::move(other.state_)),
      auto_close_(std::exchange(other.auto_close_, false)) {}

Scope& Scope::operator=(Scope&& other) noexcept {
  if (this != &other) {
    if (auto_close_ && state_) {
      try {
        close();
      } catch (...) {
      }
    }
    state_ = std::move(other.state_);
    auto_close_ = std::exchange(other.auto_close_, false);
  }
  return *this;
}

Scope Scope::make_owning(std::shared_ptr<ScopeState> state) noexcept {
  return Scope(std::move(state), true);
}

std::shared_ptr<Scope> Scope::make_non_owning(std::shared_ptr<ScopeState> state) {
  return std::shared_ptr<Scope>(new Scope(std::move(state), false));
}

void Scope::close() {
  if (!state_) {
    return;
  }
  if (state_->closed.exchange(true, std::memory_order_acq_rel)) {
    return;
  }

  // Точное воспроизведение _LogContextScope.close() из scopecontextmanager.py.
  if (state_->manager != nullptr) {
    auto active_scope = state_->manager->active();
    if (!active_scope || !active_scope->same_as(*this)) {
      get_logger("synapse.logging.scopecontextmanager")
          ->error("Closing scope " + to_string() +
                  " which is not the currently-active one " +
                  (active_scope ? active_scope->to_string() : "None"));
    }
  }

  if (state_->finish_on_close && state_->span) {
    state_->span->finish();
  }

  auto ctx = std::move(state_->logcontext);
  if (ctx) {
    ctx->scope.reset();
    if (state_->enter_logcontext) {
      ctx->exit();
    }
  }
}

std::shared_ptr<Span> Scope::span() const {
  return state_ ? state_->span : nullptr;
}

std::shared_ptr<LoggingContext> Scope::logcontext() const {
  return state_ ? state_->logcontext : nullptr;
}

std::string Scope::to_string() const {
  if (!state_ || !state_->span) {
    return "Scope<None>";
  }
  return "Scope<" + state_->span->to_string() + ">";
}

std::shared_ptr<Scope> LogContextScopeManager::active() const {
  auto ctx = current_context();
  return ctx ? ctx->scope : nullptr;
}

Scope LogContextScopeManager::activate(std::shared_ptr<Span> span,
                                       bool finish_on_close) {
  auto ctx = current_context();

  if (!ctx || ctx->is_sentinel()) {
    get_logger("synapse.logging.scopecontextmanager")
        ->error("Tried to activate scope outside of loggingcontext");
    auto state = std::make_shared<ScopeState>();
    state->manager = nullptr;
    state->span = std::move(span);
    state->logcontext = nullptr;
    state->enter_logcontext = false;
    state->finish_on_close = finish_on_close;
    return Scope::make_owning(std::move(state));
  }

  bool enter_logcontext = false;
  if (ctx->scope != nullptr) {
    // Создаём вложенный контекст, чтобы параллельные спаны в одном logcontext работали корректно.
    ctx = nested_logging_context("");
    enter_logcontext = true;
  }

  auto state = std::make_shared<ScopeState>();
  state->manager = this;
  state->span = std::move(span);
  state->logcontext = ctx;
  state->enter_logcontext = enter_logcontext;
  state->finish_on_close = finish_on_close;

  ctx->scope = Scope::make_non_owning(state);
  if (enter_logcontext) {
    ctx->enter();
  }

  return Scope::make_owning(std::move(state));
}

ConstSampler::ConstSampler(bool decision) : decision_(decision) {}

std::pair<bool, std::unordered_map<std::string, TagValue>>
ConstSampler::is_sampled(std::uint64_t, const std::string&) {
  return {decision_, {{"sampler.type", std::string("const")}, {"sampler.param", decision_}}};
}

ProbabilisticSampler::ProbabilisticSampler(double rate)
    : rate_(std::clamp(rate, 0.0, 1.0)) {
  if (rate_ >= 1.0) {
    boundary_ = std::numeric_limits<std::uint64_t>::max();
  } else if (rate_ <= 0.0) {
    boundary_ = 0;
  } else {
    boundary_ = static_cast<std::uint64_t>(
        rate_ * static_cast<double>(std::numeric_limits<std::uint64_t>::max()));
  }
}

std::pair<bool, std::unordered_map<std::string, TagValue>>
ProbabilisticSampler::is_sampled(std::uint64_t trace_id_low, const std::string&) {
  const bool sampled = (rate_ >= 1.0) || (rate_ > 0.0 && trace_id_low < boundary_);
  return {sampled,
          {{"sampler.type", std::string("probabilistic")}, {"sampler.param", rate_}}};
}

RateLimitingSampler::RateLimitingSampler(double max_traces_per_second)
    : max_traces_per_second_(std::max(0.0, max_traces_per_second)),
      balance_(std::max(1.0, max_traces_per_second_)),
      max_balance_(std::max(1.0, max_traces_per_second_)),
      last_tick_(std::chrono::steady_clock::now()) {}

std::pair<bool, std::unordered_map<std::string, TagValue>>
RateLimitingSampler::is_sampled(std::uint64_t, const std::string&) {
  bool sampled = false;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (max_traces_per_second_ > 0.0) {
      const auto now = std::chrono::steady_clock::now();
      const double elapsed =
          std::chrono::duration<double>(now - last_tick_).count();
      last_tick_ = now;
      balance_ = std::min(max_balance_, balance_ + elapsed * max_traces_per_second_);
      if (balance_ >= 1.0) {
        balance_ -= 1.0;
        sampled = true;
      }
    }
  }
  return {sampled,
          {{"sampler.type", std::string("ratelimiting")},
           {"sampler.param", max_traces_per_second_}}};
}

LoggingSpanReporter::LoggingSpanReporter(std::string logger_name)
    : logger_name_(std::move(logger_name)) {}

void LoggingSpanReporter::report_span(const std::shared_ptr<Span>& span) {
  if (!span) return;
  get_logger(logger_name_)->info("Reporting span " + span->to_string(), span->to_json());
}

InMemorySpanReporter::InMemorySpanReporter(std::size_t max_spans)
    : max_spans_(max_spans) {}

void InMemorySpanReporter::set_process(
    const std::string& service_name,
    const std::unordered_map<std::string, TagValue>& tags) {
  std::lock_guard<std::mutex> lock(mutex_);
  service_name_ = service_name;
  process_tags_ = tags;
}

void InMemorySpanReporter::report_span(const std::shared_ptr<Span>& span) {
  if (!span) return;
  std::lock_guard<std::mutex> lock(mutex_);
  if (spans_.size() >= max_spans_ && max_spans_ > 0) {
    spans_.erase(spans_.begin());
  }
  spans_.push_back(span);
}

void InMemorySpanReporter::clear() {
  std::lock_guard<std::mutex> lock(mutex_);
  spans_.clear();
}

std::vector<std::shared_ptr<Span>> InMemorySpanReporter::spans() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return spans_;
}

std::string InMemorySpanReporter::process_service_name() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return service_name_;
}

std::unordered_map<std::string, TagValue> InMemorySpanReporter::process_tags() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return process_tags_;
}

CallbackSpanReporter::CallbackSpanReporter(Callback cb) : callback_(std::move(cb)) {}

void CallbackSpanReporter::report_span(const std::shared_ptr<Span>& span) {
  if (!callback_ || !span) return;
  try {
    callback_(span);
  } catch (...) {
    get_logger("synapse.logging.opentracing")->exception("Failed to report span");
  }
}

Tracer::Tracer(std::string service_name,
               std::shared_ptr<ScopeManager> scope_manager,
               std::shared_ptr<Sampler> sampler,
               std::shared_ptr<SpanReporter> reporter,
               std::unordered_map<std::string, TagValue> process_tags,
               bool propagate_w3c,
               bool propagate_jaeger)
    : service_name_(std::move(service_name)),
      scope_manager_(scope_manager ? std::move(scope_manager)
                                   : std::make_shared<LogContextScopeManager>()),
      sampler_(sampler ? std::move(sampler) : std::make_shared<ConstSampler>(true)),
      reporter_(reporter ? std::move(reporter) : std::make_shared<NoopSpanReporter>()),
      process_tags_(std::move(process_tags)),
      propagate_w3c_(propagate_w3c),
      propagate_jaeger_(propagate_jaeger) {
  if (reporter_) {
    reporter_->set_process(service_name_, process_tags_);
  }
}

std::shared_ptr<Span> Tracer::active_span() const {
  if (!scope_manager_) {
    return nullptr;
  }
  auto scope = scope_manager_->active();
  return scope ? scope->span() : nullptr;
}

std::shared_ptr<Span> Tracer::start_span(
    const std::string& operation_name,
    const std::optional<SpanContext>& child_of_ctx,
    std::vector<Reference> references,
    std::unordered_map<std::string, TagValue> span_tags,
    std::optional<double> start_time,
    bool ignore_active_span) {
  std::optional<SpanContext> parent;
  if (child_of_ctx.has_value() && child_of_ctx->is_valid()) {
    parent = *child_of_ctx;
    references.insert(references.begin(), Reference::child_of(*child_of_ctx));
  } else {
    for (const auto& ref : references) {
      if (ref.type == ReferenceType::CHILD_OF && ref.referenced_context.is_valid()) {
        parent = ref.referenced_context;
        break;
      }
    }
    if (!parent.has_value() && !ignore_active_span) {
      if (auto active = active_span()) {
        auto act_ctx = active->context();
        if (act_ctx.is_valid()) {
          parent = std::move(act_ctx);
          references.insert(references.begin(), Reference::child_of(*parent));
        }
      }
    }
    // Если нет активного спана, используем первый валидный reference (как в opentracing.py).
    if (!parent.has_value()) {
      for (const auto& ref : references) {
        if (ref.referenced_context.is_valid()) {
          parent = ref.referenced_context;
          break;
        }
      }
    }
  }

  SpanContext ctx;
  if (parent.has_value()) {
    ctx.trace_id_high = parent->trace_id_high;
    ctx.trace_id_low = parent->trace_id_low;
    ctx.span_id = next_random_u64();
    ctx.parent_id = parent->span_id;
    ctx.flags = parent->flags;
    ctx.trace_state = parent->trace_state;
    ctx.baggage = parent->baggage;
  } else {
    ctx.trace_id_high = next_random_u64();
    ctx.trace_id_low = next_random_u64();
    ctx.span_id = next_random_u64();
    ctx.parent_id = 0;
    auto [sampled, sampler_tags] = sampler_->is_sampled(ctx.trace_id_low, operation_name);
    ctx.flags = sampled ? 0x01U : 0x00U;
    if (sampled) {
      for (auto& [k, v] : sampler_tags) {
        span_tags.try_emplace(k, std::move(v));
      }
    }
  }

  // Наследуем baggage также из всех дополнительных ссылок (follows_from и т.п.).
  for (const auto& ref : references) {
    for (const auto& [k, v] : ref.referenced_context.baggage) {
      ctx.baggage.try_emplace(k, v);
    }
  }

  auto rep = reporter_;
  auto on_finish = [rep = std::move(rep)](const std::shared_ptr<Span>& finished_span) {
    if (!rep || !finished_span) return;
    if (!finished_span->context().is_sampled()) {
      return;
    }
    try {
      rep->report_span(finished_span);
    } catch (...) {
      get_logger("synapse.logging.opentracing")->exception("Failed to report span");
    }
  };

  auto span = std::make_shared<Span>(
      operation_name,
      std::move(ctx),
      std::move(references),
      std::unordered_map<std::string, TagValue>{},
      start_time.value_or(now_epoch_seconds()),
      service_name_,
      std::move(on_finish));

  for (auto& [k, v] : span_tags) {
    span->set_tag(k, std::move(v));
  }
  return span;
}

Scope Tracer::start_active_span(
    const std::string& operation_name,
    const std::optional<SpanContext>& child_of_ctx,
    std::vector<Reference> references,
    std::unordered_map<std::string, TagValue> span_tags,
    std::optional<double> start_time,
    bool ignore_active_span,
    bool finish_on_close) {
  auto span = start_span(operation_name,
                         child_of_ctx,
                         std::move(references),
                         std::move(span_tags),
                         start_time,
                         ignore_active_span);
  return scope_manager_->activate(std::move(span), finish_on_close);
}

void Tracer::inject(const SpanContext& span_context,
                    Format format,
                    std::unordered_map<std::string, std::string>& carrier) const {
  if (!span_context.is_valid() || format == Format::BINARY) {
    return;
  }
  const bool encode_http = (format == Format::HTTP_HEADERS);

  if (propagate_w3c_) {
    carrier["traceparent"] = span_context.to_traceparent();
    if (!span_context.trace_state.empty()) {
      carrier["tracestate"] = span_context.trace_state;
    }
  }

  if (propagate_jaeger_) {
    const std::string jaeger_val = span_context.to_jaeger_header();
    carrier["uber-trace-id"] = encode_http ? url_encode(jaeger_val) : jaeger_val;
  }

  if (!span_context.baggage.empty()) {
    std::string w3c_baggage;
    for (const auto& [k, v] : span_context.baggage) {
      if (propagate_jaeger_) {
        carrier["uberctx-" + k] = encode_http ? url_encode(v) : v;
      }
      if (propagate_w3c_) {
        if (!w3c_baggage.empty()) {
          w3c_baggage.push_back(',');
        }
        w3c_baggage += k + "=" + url_encode(v);
      }
    }
    if (propagate_w3c_ && !w3c_baggage.empty()) {
      carrier["baggage"] = std::move(w3c_baggage);
    }
  }
}

std::optional<SpanContext> Tracer::extract(
    Format format,
    const std::unordered_map<std::string, std::string>& carrier) const {
  if (format == Format::BINARY || carrier.empty()) {
    return std::nullopt;
  }
  const bool decode_http = (format == Format::HTTP_HEADERS);

  std::optional<std::string_view> traceparent_val;
  std::optional<std::string_view> tracestate_val;
  std::optional<std::string_view> jaeger_val;
  std::optional<std::string_view> w3c_baggage_val;
  std::unordered_map<std::string, std::string> extracted_baggage;

  for (const auto& [raw_key, raw_val] : carrier) {
    const std::string lower_key = to_lower_ascii(raw_key);
    if (lower_key == "traceparent") {
      traceparent_val = raw_val;
    } else if (lower_key == "tracestate") {
      tracestate_val = raw_val;
    } else if (lower_key == "uber-trace-id") {
      jaeger_val = raw_val;
    } else if (lower_key == "baggage") {
      w3c_baggage_val = raw_val;
    } else if (lower_key.size() > 8 && lower_key.compare(0, 8, "uberctx-") == 0) {
      const std::string bkey = lower_key.substr(8);
      extracted_baggage[bkey] = decode_http ? url_decode(raw_val) : raw_val;
    }
  }

  std::optional<SpanContext> ctx;
  if (traceparent_val.has_value()) {
    ctx = SpanContext::from_traceparent(*traceparent_val);
    if (ctx.has_value() && tracestate_val.has_value()) {
      ctx->trace_state = std::string(trim_ascii(*tracestate_val));
    }
  }
  if (!ctx.has_value() && jaeger_val.has_value()) {
    ctx = SpanContext::from_jaeger_header(*jaeger_val);
  }
  if (!ctx.has_value()) {
    return std::nullopt;
  }

  // Разбираем W3C baggage (key=value,key2=value2).
  if (w3c_baggage_val.has_value()) {
    std::string_view rest = *w3c_baggage_val;
    while (!rest.empty()) {
      const auto comma = rest.find(',');
      std::string_view item =
          (comma == std::string_view::npos) ? rest : rest.substr(0, comma);
      rest = (comma == std::string_view::npos) ? std::string_view{}
                                               : rest.substr(comma + 1);
      item = trim_ascii(item);
      const auto eq = item.find('=');
      if (eq != std::string_view::npos && eq > 0) {
        const std::string k = std::string(trim_ascii(item.substr(0, eq)));
        std::string_view vpart = trim_ascii(item.substr(eq + 1));
        const auto semi = vpart.find(';');
        if (semi != std::string_view::npos) {
          vpart = trim_ascii(vpart.substr(0, semi));
        }
        extracted_baggage.try_emplace(k, url_decode(vpart));
      }
    }
  }

  ctx->baggage = std::move(extracted_baggage);
  return ctx;
}

void Tracer::close() {
  if (reporter_) {
    reporter_->close();
  }
}

bool is_tracing_enabled() noexcept {
  return g_tracing_enabled.load(std::memory_order_acquire);
}

std::shared_ptr<Tracer> global_tracer() {
  if (!is_tracing_enabled()) {
    return nullptr;
  }
  std::lock_guard<std::mutex> lock(tracer_mutex());
  return global_tracer_slot();
}

void set_global_tracer(std::shared_ptr<Tracer> tracer) {
  std::lock_guard<std::mutex> lock(tracer_mutex());
  global_tracer_slot() = std::move(tracer);
  g_tracing_enabled.store(global_tracer_slot() != nullptr,
                          std::memory_order_release);
}

void init_tracer(const TracerConfig& config,
                 std::shared_ptr<SpanReporter> custom_reporter) {
  if (!config.enabled) {
    set_global_tracer(nullptr);
    clear_homeserver_whitelist();
    return;
  }

  const std::string instance_name_by_type =
      strip_instance_number_suffix(config.instance_name);
  const std::string service_name = config.server_name + " " + instance_name_by_type;

  std::unordered_map<std::string, TagValue> process_tags;
  if (config.jaeger_config.is_object() && config.jaeger_config.contains("tags") &&
      config.jaeger_config["tags"].is_object()) {
    for (auto it = config.jaeger_config["tags"].begin();
         it != config.jaeger_config["tags"].end();
         ++it) {
      process_tags[it.key()] = it.value();
    }
  }
  // Добавляем тег имени инстанса Synapse (opentracing.py:481).
  process_tags[std::string(SynapseTags::INSTANCE_NAME)] = config.instance_name;

  auto sampler = build_sampler_from_config(config.jaeger_config);
  std::shared_ptr<SpanReporter> reporter = std::move(custom_reporter);
  if (!reporter) {
    const bool log_spans = config.jaeger_config.is_object() &&
                           config.jaeger_config.value("logging", false);
    if (log_spans) {
      reporter = std::make_shared<LoggingSpanReporter>();
    } else {
      reporter = std::make_shared<NoopSpanReporter>();
    }
  }

  auto tracer = std::make_shared<Tracer>(
      service_name,
      std::make_shared<LogContextScopeManager>(),
      std::move(sampler),
      std::move(reporter),
      std::move(process_tags),
      config.propagate_w3c,
      config.propagate_jaeger);

  set_global_tracer(std::move(tracer));
  set_homeserver_whitelist(config.homeserver_whitelist);
}

void shutdown_tracer() {
  std::shared_ptr<Tracer> old;
  {
    std::lock_guard<std::mutex> lock(tracer_mutex());
    old = std::move(global_tracer_slot());
    g_tracing_enabled.store(false, std::memory_order_release);
  }
  if (old) {
    old->close();
  }
  clear_homeserver_whitelist();
}

void set_homeserver_whitelist(const std::vector<std::string>& homeserver_whitelist) {
  if (!is_tracing_enabled()) {
    return;
  }
  std::lock_guard<std::mutex> lock(whitelist_mutex());
  if (homeserver_whitelist.empty()) {
    homeserver_whitelist_slot().reset();
    return;
  }
  std::string combined = "(";
  for (std::size_t i = 0; i < homeserver_whitelist.size(); ++i) {
    if (i > 0) {
      combined += ")|(";
    }
    combined += homeserver_whitelist[i];
  }
  combined += ")";
  homeserver_whitelist_slot().emplace(combined);
}

void clear_homeserver_whitelist() {
  std::lock_guard<std::mutex> lock(whitelist_mutex());
  homeserver_whitelist_slot().reset();
}

bool whitelisted_homeserver(std::string_view destination) {
  if (!is_tracing_enabled()) {
    return false;
  }
  std::lock_guard<std::mutex> lock(whitelist_mutex());
  const auto& rx = homeserver_whitelist_slot();
  if (!rx.has_value()) {
    return false;
  }
  // match_continuous соответствует Python re.match() — совпадение от начала строки.
  return std::regex_search(destination.begin(),
                           destination.end(),
                           *rx,
                           std::regex_constants::match_continuous);
}

Scope start_active_span(const std::string& operation_name,
                        const std::optional<SpanContext>& child_of_ctx,
                        std::vector<Reference> references,
                        std::unordered_map<std::string, TagValue> span_tags,
                        std::optional<double> start_time,
                        bool ignore_active_span,
                        bool finish_on_close,
                        Tracer* tracer) {
  if (tracer == nullptr) {
    if (!is_tracing_enabled()) {
      return Scope{};
    }
    auto gtracer = global_tracer();
    if (!gtracer) {
      return Scope{};
    }
    return gtracer->start_active_span(operation_name,
                                      child_of_ctx,
                                      std::move(references),
                                      std::move(span_tags),
                                      start_time,
                                      ignore_active_span,
                                      finish_on_close);
  }
  return tracer->start_active_span(operation_name,
                                   child_of_ctx,
                                   std::move(references),
                                   std::move(span_tags),
                                   start_time,
                                   ignore_active_span,
                                   finish_on_close);
}

Scope start_active_span_follows_from(
    const std::string& operation_name,
    const std::vector<SpanContext>& contexts,
    const std::optional<SpanContext>& child_of_ctx,
    std::unordered_map<std::string, TagValue> span_tags,
    std::optional<double> start_time,
    bool ignore_active_span,
    bool inherit_force_tracing,
    Tracer* tracer) {
  if (tracer == nullptr && !is_tracing_enabled()) {
    return Scope{};
  }
  std::vector<Reference> references;
  references.reserve(contexts.size());
  for (const auto& ctx : contexts) {
    references.push_back(Reference::follows_from(ctx));
  }
  auto scope = start_active_span(operation_name,
                                 child_of_ctx,
                                 std::move(references),
                                 std::move(span_tags),
                                 start_time,
                                 ignore_active_span,
                                 true,
                                 tracer);
  if (inherit_force_tracing && scope.span()) {
    const bool any_forced =
        std::any_of(contexts.begin(), contexts.end(), [](const SpanContext& ctx) {
          return is_context_forced_tracing(ctx);
        });
    if (any_forced) {
      force_tracing(scope.span());
    }
  }
  return scope;
}

Scope start_active_span_from_edu(const pcp::Json& edu_content,
                                 const std::string& operation_name,
                                 std::vector<Reference> references,
                                 std::unordered_map<std::string, TagValue> span_tags,
                                 std::optional<double> start_time,
                                 bool ignore_active_span,
                                 bool finish_on_close) {
  if (!is_tracing_enabled()) {
    return Scope{};
  }
  auto gtracer = global_tracer();
  if (!gtracer) {
    return Scope{};
  }

  pcp::Json carrier_json = pcp::Json::object();
  if (edu_content.is_object() && edu_content.contains("context") &&
      edu_content["context"].is_string()) {
    auto parsed = pcp::Json::parse(edu_content["context"].get<std::string>(), nullptr, false);
    if (parsed.is_object() && parsed.contains("opentracing") &&
        parsed["opentracing"].is_object()) {
      carrier_json = std::move(parsed["opentracing"]);
    }
  }

  HeaderMap text_carrier;
  for (auto it = carrier_json.begin(); it != carrier_json.end(); ++it) {
    if (it.value().is_string()) {
      text_carrier[it.key()] = it.value().get<std::string>();
    }
  }

  auto parent_ctx = gtracer->extract(Format::TEXT_MAP, text_carrier);
  pcp::Json refs_tag = pcp::Json::array();
  if (carrier_json.contains("references") && carrier_json["references"].is_array()) {
    refs_tag = carrier_json["references"];
    for (const auto& item : carrier_json["references"]) {
      if (item.is_string()) {
        if (auto ref_ctx = span_context_from_string(item.get<std::string>())) {
          references.push_back(Reference::child_of(std::move(*ref_ctx)));
        }
      }
    }
  }

  auto scope = gtracer->start_active_span(operation_name,
                                          parent_ctx,
                                          std::move(references),
                                          std::move(span_tags),
                                          start_time,
                                          ignore_active_span,
                                          finish_on_close);
  if (auto sp = scope.span()) {
    sp->set_tag("references", std::move(refs_tag));
  }
  return scope;
}

std::shared_ptr<Span> active_span(Tracer* tracer) {
  if (tracer != nullptr) {
    return tracer->active_span();
  }
  if (!is_tracing_enabled()) {
    return nullptr;
  }
  auto gtracer = global_tracer();
  return gtracer ? gtracer->active_span() : nullptr;
}

void set_tag(const std::string& key, TagValue value) {
  if (!is_tracing_enabled()) {
    return;
  }
  auto sp = active_span();
  if (!sp) {
    log_missing_active_span("set a tag");
    return;
  }
  sp->set_tag(key, std::move(value));
}

void log_kv(pcp::Json key_values, std::optional<double> timestamp) {
  if (!is_tracing_enabled()) {
    return;
  }
  auto sp = active_span();
  if (!sp) {
    log_missing_active_span("log");
    return;
  }
  sp->log_kv(std::move(key_values), timestamp);
}

void set_operation_name(const std::string& operation_name) {
  if (!is_tracing_enabled()) {
    return;
  }
  auto sp = active_span();
  if (!sp) {
    log_missing_active_span("set the traces operation name");
    return;
  }
  sp->set_operation_name(operation_name);
}

void force_tracing(std::shared_ptr<Span> span) {
  if (!is_tracing_enabled()) {
    return;
  }
  auto span_to_trace = span ? std::move(span) : active_span();
  if (!span_to_trace) {
    get_logger("synapse.logging.opentracing")->error("No active span in force_tracing");
    return;
  }
  span_to_trace->set_tag(std::string(tags::SAMPLING_PRIORITY), std::int64_t{1});
  span_to_trace->set_baggage_item(std::string(SynapseBaggage::FORCE_TRACING), "1");
}

bool is_context_forced_tracing(const std::optional<SpanContext>& span_context) {
  if (!span_context.has_value()) {
    return false;
  }
  return span_context->baggage.contains(std::string(SynapseBaggage::FORCE_TRACING));
}

void inject_header_dict(RawHeaderDict& headers,
                        const std::optional<std::string>& destination,
                        bool check_destination) {
  if (!is_tracing_enabled()) {
    return;
  }
  auto gtracer = global_tracer();
  auto sp = gtracer ? gtracer->active_span() : nullptr;
  if (!sp) {
    log_missing_active_span("inject the span into a header dict");
    return;
  }

  if (check_destination) {
    if (!destination.has_value()) {
      throw std::invalid_argument(
          "destination must be given unless check_destination is False");
    }
    if (!whitelisted_homeserver(*destination)) {
      return;
    }
  }

  HeaderMap carrier;
  gtracer->inject(sp->context(), Format::HTTP_HEADERS, carrier);
  for (auto& [k, v] : carrier) {
    headers[k] = {std::move(v)};
  }
}

void inject_header_dict(HeaderMap& headers,
                        const std::optional<std::string>& destination,
                        bool check_destination) {
  if (!is_tracing_enabled()) {
    return;
  }
  auto gtracer = global_tracer();
  auto sp = gtracer ? gtracer->active_span() : nullptr;
  if (!sp) {
    log_missing_active_span("inject the span into a header dict");
    return;
  }

  if (check_destination) {
    if (!destination.has_value()) {
      throw std::invalid_argument(
          "destination must be given unless check_destination is False");
    }
    if (!whitelisted_homeserver(*destination)) {
      return;
    }
  }

  gtracer->inject(sp->context(), Format::HTTP_HEADERS, headers);
}

void inject_response_headers(RawHeaderDict& response_headers) {
  if (!is_tracing_enabled()) {
    return;
  }
  auto sp = active_span();
  if (!sp) {
    return;
  }
  const auto ctx = sp->context();
  if (ctx.is_valid()) {
    response_headers["Synapse-Trace-Id"].push_back(ctx.trace_id_hex());
  }
}

void inject_response_headers(HeaderMap& response_headers) {
  if (!is_tracing_enabled()) {
    return;
  }
  auto sp = active_span();
  if (!sp) {
    return;
  }
  const auto ctx = sp->context();
  if (ctx.is_valid()) {
    response_headers["Synapse-Trace-Id"] = ctx.trace_id_hex();
  }
}

void inject_request_headers(HeaderMap& headers) {
  if (!is_tracing_enabled()) {
    return;
  }
  auto gtracer = global_tracer();
  auto sp = gtracer ? gtracer->active_span() : nullptr;
  if (!sp) {
    log_missing_active_span("inject the span into a header dict");
    return;
  }
  gtracer->inject(sp->context(), Format::HTTP_HEADERS, headers);
}

HeaderMap get_active_span_text_map(const std::optional<std::string>& destination) {
  if (!is_tracing_enabled()) {
    return {};
  }
  auto gtracer = global_tracer();
  auto sp = gtracer ? gtracer->active_span() : nullptr;
  if (!sp) {
    log_missing_active_span("get the active span context as a dict");
    return {};
  }
  if (destination.has_value() && !destination->empty() &&
      !whitelisted_homeserver(*destination)) {
    return {};
  }
  HeaderMap carrier;
  gtracer->inject(sp->context(), Format::TEXT_MAP, carrier);
  return carrier;
}

std::string active_span_context_as_string() {
  if (!is_tracing_enabled()) {
    return "{}";
  }
  auto gtracer = global_tracer();
  auto sp = gtracer ? gtracer->active_span() : nullptr;
  if (!sp) {
    log_missing_active_span("get the span context as a string.");
    return "{}";
  }
  HeaderMap carrier;
  gtracer->inject(sp->context(), Format::TEXT_MAP, carrier);
  return pcp::Json(carrier).dump();
}

std::optional<SpanContext> extract_from_headers(const RawHeaderDict& headers) {
  if (!is_tracing_enabled()) {
    return std::nullopt;
  }
  auto gtracer = global_tracer();
  if (!gtracer) {
    return std::nullopt;
  }
  HeaderMap flat;
  flat.reserve(headers.size());
  for (const auto& [k, vals] : headers) {
    if (!vals.empty()) {
      flat.emplace(k, vals.front());
    }
  }
  return gtracer->extract(Format::HTTP_HEADERS, flat);
}

std::optional<SpanContext> extract_from_headers(const HeaderMap& headers) {
  if (!is_tracing_enabled()) {
    return std::nullopt;
  }
  auto gtracer = global_tracer();
  if (!gtracer) {
    return std::nullopt;
  }
  return gtracer->extract(Format::HTTP_HEADERS, headers);
}

std::optional<SpanContext> span_context_from_request(
    const RawHeaderDict& request_headers) {
  return extract_from_headers(request_headers);
}

std::optional<SpanContext> span_context_from_string(std::string_view carrier) {
  if (!is_tracing_enabled()) {
    return std::nullopt;
  }
  auto gtracer = global_tracer();
  if (!gtracer) {
    return std::nullopt;
  }
  auto parsed = pcp::Json::parse(carrier, nullptr, false);
  if (!parsed.is_object()) {
    return std::nullopt;
  }
  HeaderMap payload;
  for (auto it = parsed.begin(); it != parsed.end(); ++it) {
    if (it.value().is_string()) {
      payload[it.key()] = it.value().get<std::string>();
    }
  }
  return gtracer->extract(Format::TEXT_MAP, payload);
}

std::optional<SpanContext> extract_text_map(const HeaderMap& carrier) {
  if (!is_tracing_enabled()) {
    return std::nullopt;
  }
  auto gtracer = global_tracer();
  if (!gtracer) {
    return std::nullopt;
  }
  return gtracer->extract(Format::TEXT_MAP, carrier);
}

void tag_args(const std::vector<std::pair<std::string, std::string>>& named_args,
              const std::vector<std::string>& extra_args,
              const std::unordered_map<std::string, std::string>& kwargs) {
  if (!is_tracing_enabled()) {
    return;
  }
  for (const auto& [name, val] : named_args) {
    if (name == "self" || name == "cls") {
      continue;
    }
    set_tag(std::string(SynapseTags::FUNC_ARG_PREFIX) + name, val);
  }
  set_tag(std::string(SynapseTags::FUNC_ARGS), pcp::Json(extra_args).dump());
  set_tag(std::string(SynapseTags::FUNC_KWARGS), pcp::Json(kwargs).dump());
}

ServletTraceScope::ServletTraceScope(ServletTraceInfo info, bool extract_context)
    : info_(std::move(info)), active_(false) {
  if (!is_tracing_enabled()) {
    return;
  }
  auto parent_ctx =
      extract_context ? span_context_from_request(info_.request_headers) : std::nullopt;
  // finish_on_close=false — как в opentracing.py:1130, спан завершает SynapseRequest после отправки ответа.
  scope_ = start_active_span(
      info_.request_name, parent_ctx, {}, {}, std::nullopt, false, false);
  if (auto sp = scope_.span()) {
    if (info_.on_span_created) {
      info_.on_span_created(sp);
    }
    if (info_.response_headers != nullptr) {
      inject_response_headers(*info_.response_headers);
    }
    active_ = true;
  }
}

ServletTraceScope::~ServletTraceScope() noexcept {
  try {
    close();
  } catch (...) {
  }
}

ServletTraceScope::ServletTraceScope(ServletTraceScope&& other) noexcept
    : info_(std::move(other.info_)),
      scope_(std::move(other.scope_)),
      active_(std::exchange(other.active_, false)) {}

ServletTraceScope& ServletTraceScope::operator=(ServletTraceScope&& other) noexcept {
  if (this != &other) {
    try {
      close();
    } catch (...) {
    }
    info_ = std::move(other.info_);
    scope_ = std::move(other.scope_);
    active_ = std::exchange(other.active_, false);
  }
  return *this;
}

void ServletTraceScope::close() {
  if (!active_) {
    return;
  }
  active_ = false;
  if (auto sp = scope_.span()) {
    if (info_.get_final_operation_name) {
      sp->set_operation_name(info_.get_final_operation_name());
    }
    // Устанавливаем теги ПОСЛЕ завершения сервлета, на случай если он повысил приоритет спана.
    sp->set_tag(std::string(SynapseTags::REQUEST_ID), info_.request_id);
    sp->set_tag(std::string(tags::SPAN_KIND), std::string(tags::SPAN_KIND_RPC_SERVER));
    sp->set_tag(std::string(tags::HTTP_METHOD), info_.method);
    sp->set_tag(std::string(tags::HTTP_URL), info_.redacted_uri);
    sp->set_tag(std::string(tags::PEER_HOST_IPV6), info_.client_ip);
    if (info_.get_final_request_tag) {
      sp->set_tag(std::string(SynapseTags::REQUEST_TAG), info_.get_final_request_tag());
    }
  }
  scope_.close();
}

ServletTraceScope trace_servlet(ServletTraceInfo info, bool extract_context) {
  return ServletTraceScope(std::move(info), extract_context);
}

}  // namespace pcp::logging
