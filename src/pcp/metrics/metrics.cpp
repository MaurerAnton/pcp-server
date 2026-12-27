#include "pcp/metrics/metrics.hpp"

#include <sys/utsname.h>
#include <unistd.h>

#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>

namespace pcp::metrics {

namespace {

std::atomic<bool> g_use_created_metrics{false};

std::mutex& later_gauges_registry_mutex() {
  static std::mutex m;
  return m;
}

std::unordered_map<std::string, std::weak_ptr<Collector>>& all_later_gauges_map() {
  static std::unordered_map<std::string, std::weak_ptr<Collector>> map;
  return map;
}

std::mutex& threadpool_cpu_hook_mutex() {
  static std::mutex m;
  return m;
}

ThreadPoolCpuHook& threadpool_cpu_hook_slot() {
  static ThreadPoolCpuHook hook;
  return hook;
}

// Нормализует базовое имя Counter: добавляет единицу измерения и убирает суффикс _total,
// чтобы при сериализации суффикс _total не дублировался.
std::string normalize_counter_base_name(std::string name, std::string_view unit) {
  if (!unit.empty()) {
    std::string suffix = "_" + std::string(unit);
    if (name.size() < suffix.size() ||
        name.compare(name.size() - suffix.size(), suffix.size(), suffix) != 0) {
      // Если имя уже оканчивается на _total, вставляем unit перед _total.
      constexpr std::string_view kTotal = "_total";
      if (name.size() > kTotal.size() &&
          name.compare(name.size() - kTotal.size(), kTotal.size(), kTotal) == 0) {
        name.erase(name.size() - kTotal.size());
      }
      if (name.size() < suffix.size() ||
          name.compare(name.size() - suffix.size(), suffix.size(), suffix) != 0) {
        name += suffix;
      }
    }
  }
  constexpr std::string_view kTotal = "_total";
  if (name.size() > kTotal.size() &&
      name.compare(name.size() - kTotal.size(), kTotal.size(), kTotal) == 0) {
    name.erase(name.size() - kTotal.size());
  }
  return name;
}

// Добавляет суффикс единицы измерения для не-Counter метрик, если он ещё не указан.
std::string apply_unit_suffix(std::string name, std::string_view unit) {
  if (unit.empty()) {
    return name;
  }
  std::string suffix = "_" + std::string(unit);
  if (name.size() < suffix.size() ||
      name.compare(name.size() - suffix.size(), suffix.size(), suffix) != 0) {
    name += suffix;
  }
  return name;
}

std::vector<double> validate_and_normalize_buckets(std::vector<double> buckets) {
  if (buckets.empty()) {
    throw std::invalid_argument("Histogram buckets cannot be empty");
  }
  for (std::size_t i = 0; i < buckets.size(); ++i) {
    if (std::isnan(buckets[i])) {
      throw std::invalid_argument("Histogram bucket bound cannot be NaN");
    }
    if (i > 0 && buckets[i] < buckets[i - 1]) {
      throw std::invalid_argument("Buckets not in sorted order");
    }
  }
  if (!std::isinf(buckets.back()) || buckets.back() < 0) {
    buckets.push_back(std::numeric_limits<double>::infinity());
  }
  return buckets;
}

}  // namespace

// ============================================================================
// Свободные утилиты валидации и форматирования Prometheus
// ============================================================================

std::string_view metric_type_to_string(MetricType type) noexcept {
  switch (type) {
    case MetricType::Counter:
      return "counter";
    case MetricType::Gauge:
      return "gauge";
    case MetricType::Histogram:
      return "histogram";
    case MetricType::GaugeHistogram:
      return "gaugehistogram";
    case MetricType::Summary:
      return "summary";
    case MetricType::Info:
      return "info";
    case MetricType::Untyped:
      return "untyped";
  }
  return "untyped";
}

void set_use_created_metrics(bool enabled) noexcept {
  g_use_created_metrics.store(enabled, std::memory_order_relaxed);
}

bool use_created_metrics() noexcept {
  return g_use_created_metrics.load(std::memory_order_relaxed);
}

bool have_proc_self_stat() noexcept {
  std::error_code ec;
  return std::filesystem::exists("/proc/self/stat", ec);
}

std::string get_compiler_version() {
#if defined(__clang__)
  return "Clang " + std::to_string(__clang_major__) + "." +
         std::to_string(__clang_minor__) + "." +
         std::to_string(__clang_patchlevel__);
#elif defined(__GNUC__)
  return "GCC " + std::to_string(__GNUC__) + "." +
         std::to_string(__GNUC_MINOR__) + "." +
         std::to_string(__GNUC_PATCHLEVEL__);
#else
  return "C++23";
#endif
}

std::string get_os_version() {
  struct utsname info {};
  if (::uname(&info) == 0) {
    return std::string(info.sysname) + " " + std::string(info.release);
  }
  return "Linux unknown";
}

bool is_valid_metric_name(std::string_view name) noexcept {
  if (name.empty()) {
    return false;
  }
  auto is_start = [](unsigned char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == ':';
  };
  auto is_cont = [&](unsigned char c) noexcept {
    return is_start(c) || (c >= '0' && c <= '9');
  };
  if (!is_start(static_cast<unsigned char>(name[0]))) {
    return false;
  }
  for (std::size_t i = 1; i < name.size(); ++i) {
    if (!is_cont(static_cast<unsigned char>(name[i]))) {
      return false;
    }
  }
  return true;
}

bool is_valid_label_name(std::string_view name) noexcept {
  if (name.empty()) {
    return false;
  }
  // Имена меток, начинающиеся с "__", зарезервированы Prometheus.
  if (name.size() >= 2 && name[0] == '_' && name[1] == '_') {
    return false;
  }
  auto is_start = [](unsigned char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
  };
  auto is_cont = [&](unsigned char c) noexcept {
    return is_start(c) || (c >= '0' && c <= '9');
  };
  if (!is_start(static_cast<unsigned char>(name[0]))) {
    return false;
  }
  for (std::size_t i = 1; i < name.size(); ++i) {
    if (!is_cont(static_cast<unsigned char>(name[i]))) {
      return false;
    }
  }
  return true;
}

void validate_metric_name(std::string_view name) {
  if (!is_valid_metric_name(name)) {
    throw std::invalid_argument("Invalid Prometheus metric name: " + std::string(name));
  }
}

void validate_label_names(const LabelNames& labelnames,
                          std::span<const std::string_view> reserved_labels) {
  std::unordered_set<std::string_view> seen;
  seen.reserve(labelnames.size());
  for (const auto& label : labelnames) {
    if (!is_valid_label_name(label)) {
      throw std::invalid_argument("Invalid Prometheus label name: " + label);
    }
    for (std::string_view reserved : reserved_labels) {
      if (label == reserved) {
        throw std::invalid_argument("Reserved Prometheus label name: " + label);
      }
    }
    if (!seen.insert(label).second) {
      throw std::invalid_argument("Duplicate Prometheus label name: " + label);
    }
  }
}

std::string escape_help_text(std::string_view text) {
  std::string out;
  out.reserve(text.size());
  for (char c : text) {
    if (c == '\\') {
      out += "\\\\";
    } else if (c == '\n') {
      out += "\\n";
    } else {
      out.push_back(c);
    }
  }
  return out;
}

std::string escape_label_value(std::string_view value) {
  std::string out;
  out.reserve(value.size());
  for (char c : value) {
    if (c == '\\') {
      out += "\\\\";
    } else if (c == '\n') {
      out += "\\n";
    } else if (c == '"') {
      out += "\\\"";
    } else {
      out.push_back(c);
    }
  }
  return out;
}

std::string format_prometheus_float(double value) {
  if (std::isnan(value)) {
    return "NaN";
  }
  if (std::isinf(value)) {
    return value > 0 ? "+Inf" : "-Inf";
  }
  if (value == 0.0) {
    return "0";
  }
  char buf[64];
  auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), value);
  if (ec == std::errc()) {
    return std::string(buf, ptr);
  }
  // Запасной путь через C-форматирование при переполнении буфера.
  std::snprintf(buf, sizeof(buf), "%.17g", value);
  return std::string(buf);
}

double unix_time_seconds() noexcept {
  using namespace std::chrono;
  const auto now = system_clock::now().time_since_epoch();
  return duration_cast<duration<double>>(now).count();
}

LabelValues resolve_label_map(const LabelNames& labelnames, const LabelMap& labels) {
  if (labels.size() != labelnames.size()) {
    throw std::invalid_argument(
        "Label count mismatch: expected " + std::to_string(labelnames.size()) +
        ", got " + std::to_string(labels.size()));
  }
  LabelValues result;
  result.reserve(labelnames.size());
  for (const auto& name : labelnames) {
    auto it = labels.find(name);
    if (it == labels.end()) {
      throw std::invalid_argument("Missing required label: " + name);
    }
    result.push_back(it->second);
  }
  return result;
}

// ============================================================================
// MetricFamily и специализированные семейства
// ============================================================================

MetricFamily::MetricFamily(std::string name,
                           std::string documentation,
                           MetricType type,
                           LabelNames labelnames,
                           std::string unit)
    : name_(std::move(name)),
      documentation_(std::move(documentation)),
      type_(type),
      unit_(std::move(unit)),
      labelnames_(std::move(labelnames)) {
  validate_metric_name(name_);
  if (type_ == MetricType::Counter) {
    name_ = normalize_counter_base_name(std::move(name_), unit_);
  } else {
    name_ = apply_unit_suffix(std::move(name_), unit_);
  }
  if (type_ == MetricType::Histogram || type_ == MetricType::GaugeHistogram) {
    static constexpr std::array<std::string_view, 1> kReserved{"le"};
    validate_label_names(labelnames_, kReserved);
  } else if (type_ == MetricType::Summary) {
    static constexpr std::array<std::string_view, 1> kReserved{"quantile"};
    validate_label_names(labelnames_, kReserved);
  } else {
    validate_label_names(labelnames_);
  }
}

LabelPairs MetricFamily::zip_labels(const LabelNames& names, const LabelValues& values) {
  if (names.size() != values.size()) {
    throw std::invalid_argument(
        "The number of label values must match the number of label names");
  }
  LabelPairs pairs;
  pairs.reserve(names.size());
  for (std::size_t i = 0; i < names.size(); ++i) {
    pairs.emplace_back(names[i], values[i]);
  }
  return pairs;
}

void MetricFamily::add_metric(const LabelValues& label_values,
                              double value,
                              std::optional<double> timestamp) {
  std::string sample_name = name_;
  if (type_ == MetricType::Counter) {
    sample_name += "_total";
  } else if (type_ == MetricType::Info) {
    sample_name += "_info";
  }
  samples_.push_back(Sample{
      .name = std::move(sample_name),
      .labels = zip_labels(labelnames_, label_values),
      .value = value,
      .timestamp = timestamp,
  });
}

void MetricFamily::add_sample(std::string sample_name,
                              LabelPairs labels,
                              double value,
                              std::optional<double> timestamp) {
  samples_.push_back(Sample{
      .name = std::move(sample_name),
      .labels = std::move(labels),
      .value = value,
      .timestamp = timestamp,
  });
}

void MetricFamily::add_histogram_metric(
    const LabelValues& label_values,
    const std::vector<std::pair<std::string, double>>& buckets,
    double sum_value,
    bool is_gauge_histogram,
    std::optional<double> timestamp) {
  LabelPairs base_labels = zip_labels(labelnames_, label_values);
  double count_value = 0.0;
  for (const auto& [bound, bucket_val] : buckets) {
    LabelPairs b_labels = base_labels;
    b_labels.emplace_back("le", bound);
    samples_.push_back(Sample{
        .name = name_ + "_bucket",
        .labels = std::move(b_labels),
        .value = bucket_val,
        .timestamp = timestamp,
    });
    count_value = bucket_val;
  }
  samples_.push_back(Sample{
      .name = name_ + (is_gauge_histogram ? "_gcount" : "_count"),
      .labels = base_labels,
      .value = count_value,
      .timestamp = timestamp,
  });
  samples_.push_back(Sample{
      .name = name_ + (is_gauge_histogram ? "_gsum" : "_sum"),
      .labels = std::move(base_labels),
      .value = sum_value,
      .timestamp = timestamp,
  });
}

GaugeMetricFamily::GaugeMetricFamily(std::string name,
                                     std::string documentation,
                                     LabelNames labelnames,
                                     std::string unit)
    : MetricFamily(std::move(name),
                   std::move(documentation),
                   MetricType::Gauge,
                   std::move(labelnames),
                   std::move(unit)) {}

CounterMetricFamily::CounterMetricFamily(std::string name,
                                         std::string documentation,
                                         LabelNames labelnames,
                                         std::string unit)
    : MetricFamily(std::move(name),
                   std::move(documentation),
                   MetricType::Counter,
                   std::move(labelnames),
                   std::move(unit)) {}

GaugeHistogramMetricFamilyWithLabels::GaugeHistogramMetricFamilyWithLabels(
    std::string name,
    std::string documentation,
    double gsum_value,
    std::optional<std::vector<std::pair<std::string, double>>> buckets,
    LabelNames labelnames,
    LabelValues labelvalues,
    std::string unit)
    : MetricFamily(std::move(name),
                   std::move(documentation),
                   MetricType::GaugeHistogram,
                   std::move(labelnames),
                   std::move(unit)) {
  if (labelvalues.size() != labelnames_.size()) {
    throw std::invalid_argument(
        "The number of label values must match the number of label names");
  }
  if (buckets.has_value()) {
    add_histogram_metric(labelvalues, *buckets, gsum_value, /*is_gauge_histogram=*/true);
  }
}

// ============================================================================
// MetricsRegistry и форматирование Prometheus 0.0.4
// ============================================================================

struct MetricsRegistry::RegistryState {
  struct Entry {
    CollectorId id = 0;
    std::shared_ptr<Collector> owned;
    std::weak_ptr<Collector> weak;
    std::vector<std::string> metric_names;
  };

  mutable std::mutex mutex;
  CollectorId next_id = 1;
  std::vector<Entry> entries;
  std::unordered_map<std::string, CollectorId> name_to_id;

  // Удаляет истёкшие weak_ptr коллекторы (вызывается под mutex).
  void prune_expired_locked() {
    auto it = entries.begin();
    while (it != entries.end()) {
      if (!it->owned && it->weak.expired()) {
        for (const auto& mname : it->metric_names) {
          auto nit = name_to_id.find(mname);
          if (nit != name_to_id.end() && nit->second == it->id) {
            name_to_id.erase(nit);
          }
        }
        it = entries.erase(it);
      } else {
        ++it;
      }
    }
  }

  CollectorId add_entry(std::shared_ptr<Collector> owned,
                        std::weak_ptr<Collector> weak,
                        const std::vector<std::string>& metric_names) {
    std::lock_guard<std::mutex> lock(mutex);
    prune_expired_locked();

    for (const auto& mname : metric_names) {
      if (name_to_id.contains(mname)) {
        throw std::invalid_argument(
            "Duplicated timeseries in CollectorRegistry: " + mname);
      }
    }

    const CollectorId id = next_id++;
    for (const auto& mname : metric_names) {
      name_to_id.emplace(mname, id);
    }
    entries.push_back(Entry{
        .id = id,
        .owned = std::move(owned),
        .weak = std::move(weak),
        .metric_names = metric_names,
    });
    return id;
  }

  void remove_by_id(CollectorId id) {
    if (id == 0) {
      return;
    }
    std::lock_guard<std::mutex> lock(mutex);
    for (auto it = entries.begin(); it != entries.end(); ++it) {
      if (it->id == id) {
        for (const auto& mname : it->metric_names) {
          auto nit = name_to_id.find(mname);
          if (nit != name_to_id.end() && nit->second == id) {
            name_to_id.erase(nit);
          }
        }
        entries.erase(it);
        return;
      }
    }
  }
};

MetricsRegistry::MetricsRegistry() : state_(std::make_shared<RegistryState>()) {}

MetricsRegistry::~MetricsRegistry() = default;

MetricsRegistry& MetricsRegistry::instance() {
  static MetricsRegistry registry;
  return registry;
}

MetricsRegistry::CollectorId MetricsRegistry::register_collector(
    std::shared_ptr<Collector> collector,
    const std::vector<std::string>& metric_names) {
  if (!collector) {
    throw std::invalid_argument("Cannot register null collector");
  }
  std::vector<std::string> names = metric_names;
  if (names.empty()) {
    names = collector->describe();
  }
  return state_->add_entry(std::move(collector), {}, names);
}

MetricsRegistry::CollectorId MetricsRegistry::register_weak_collector(
    std::weak_ptr<Collector> collector,
    const std::vector<std::string>& metric_names) {
  auto locked = collector.lock();
  if (!locked) {
    throw std::invalid_argument("Cannot register expired weak collector");
  }
  std::vector<std::string> names = metric_names;
  if (names.empty()) {
    names = locked->describe();
  }
  return state_->add_entry({}, std::move(collector), names);
}

void MetricsRegistry::unregister_collector(CollectorId id) {
  if (state_) {
    state_->remove_by_id(id);
  }
}

void MetricsRegistry::unregister_collector(const std::shared_ptr<Collector>& collector) {
  if (!state_ || !collector) {
    return;
  }
  std::lock_guard<std::mutex> lock(state_->mutex);
  for (auto it = state_->entries.begin(); it != state_->entries.end(); ++it) {
    std::shared_ptr<Collector> cur = it->owned ? it->owned : it->weak.lock();
    if (cur.get() == collector.get()) {
      for (const auto& mname : it->metric_names) {
        auto nit = state_->name_to_id.find(mname);
        if (nit != state_->name_to_id.end() && nit->second == it->id) {
          state_->name_to_id.erase(nit);
        }
      }
      state_->entries.erase(it);
      return;
    }
  }
}

std::vector<MetricFamily> MetricsRegistry::collect() const {
  // Копируем список живых коллекторов под блокировкой, затем вызываем collect()
  // без удержания мьютекса реестра, чтобы исключить взаимоблокировки.
  std::vector<std::shared_ptr<Collector>> snapshot;
  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    state_->prune_expired_locked();
    snapshot.reserve(state_->entries.size());
    for (const auto& entry : state_->entries) {
      if (entry.owned) {
        snapshot.push_back(entry.owned);
      } else if (auto locked = entry.weak.lock()) {
        snapshot.push_back(std::move(locked));
      }
    }
  }

  std::vector<MetricFamily> families;
  for (const auto& collector : snapshot) {
    auto collected = collector->collect();
    for (auto& fam : collected) {
      families.push_back(std::move(fam));
    }
  }
  return families;
}

std::vector<MetricFamily> MetricsRegistry::collect_filtered() const {
  auto all = collect();
  std::vector<MetricFamily> filtered;
  filtered.reserve(all.size());
  for (auto& fam : all) {
    if (!fam.name().starts_with("__")) {
      filtered.push_back(std::move(fam));
    }
  }
  return filtered;
}

std::optional<double> MetricsRegistry::get_sample_value(
    std::string_view sample_name,
    const LabelPairs& labels) const {
  // Сортируем ожидаемые метки для инвариантного сравнения.
  LabelPairs target = labels;
  std::sort(target.begin(), target.end());

  const auto families = collect();
  for (const auto& fam : families) {
    for (const auto& sample : fam.samples()) {
      if (sample.name != sample_name) {
        continue;
      }
      if (sample.labels.size() != target.size()) {
        continue;
      }
      LabelPairs cur = sample.labels;
      std::sort(cur.begin(), cur.end());
      if (cur == target) {
        return sample.value;
      }
    }
  }
  return std::nullopt;
}

std::string MetricsRegistry::render_prometheus() const {
  return format_metric_families_prometheus(collect());
}

std::string MetricsRegistry::render_prometheus_filtered() const {
  return format_metric_families_prometheus(collect_filtered());
}

std::size_t MetricsRegistry::collector_count() const {
  std::lock_guard<std::mutex> lock(state_->mutex);
  state_->prune_expired_locked();
  return state_->entries.size();
}

void MetricsRegistry::clear() {
  std::lock_guard<std::mutex> lock(state_->mutex);
  state_->entries.clear();
  state_->name_to_id.clear();
}

void MetricsRegistry::unregister_from_state(const std::weak_ptr<RegistryState>& state,
                                            CollectorId id) {
  if (id == 0) {
    return;
  }
  if (auto rs = state.lock()) {
    rs->remove_by_id(id);
  }
}

std::vector<MetricFamily> RegistryProxy::collect() {
  return MetricsRegistry::instance().collect_filtered();
}

std::string RegistryProxy::render_prometheus() {
  return MetricsRegistry::instance().render_prometheus_filtered();
}

std::string format_metric_families_prometheus(const std::vector<MetricFamily>& families) {
  std::string output;
  output.reserve(families.size() * 256);

  for (const auto& fam : families) {
    // Преобразование имён и типов для Prometheus text exposition 0.0.4
    // (соответствует prometheus_client.exposition.generate_latest).
    std::string mname = fam.name();
    std::string_view mtype = metric_type_to_string(fam.type());
    if (fam.type() == MetricType::Counter) {
      if (!mname.ends_with("_total")) {
        mname += "_total";
      }
    } else if (fam.type() == MetricType::Info) {
      mtype = "gauge";
      if (!mname.ends_with("_info")) {
        mname += "_info";
      }
    } else if (fam.type() == MetricType::GaugeHistogram) {
      mtype = "histogram";
    }

    output += "# HELP ";
    output += mname;
    output += ' ';
    output += escape_help_text(fam.documentation());
    output += '\n';

    output += "# TYPE ";
    output += mname;
    output += ' ';
    output += mtype;
    output += '\n';

    for (const auto& sample : fam.samples()) {
      // Игнорируем суффикс _created в текстовом формате 0.0.4, если выключено.
      if (!use_created_metrics() && sample.name.ends_with("_created")) {
        continue;
      }

      std::string sname = sample.name;
      if (fam.type() == MetricType::GaugeHistogram) {
        if (sname.ends_with("_gcount")) {
          sname.replace(sname.size() - 7, 7, "_count");
        } else if (sname.ends_with("_gsum")) {
          sname.replace(sname.size() - 5, 5, "_sum");
        }
      }

      output += sname;
      if (!sample.labels.empty()) {
        output += '{';
        for (std::size_t i = 0; i < sample.labels.size(); ++i) {
          if (i > 0) {
            output += ',';
          }
          output += sample.labels[i].first;
          output += "=\"";
          output += escape_label_value(sample.labels[i].second);
          output += '"';
        }
        output += '}';
      }
      output += ' ';
      output += format_prometheus_float(sample.value);
      if (sample.timestamp.has_value()) {
        output += ' ';
        const auto ms = static_cast<int64_t>(*sample.timestamp * 1000.0);
        output += std::to_string(ms);
      }
      output += '\n';
    }
  }

  return output;
}

std::string generate_latest(const MetricsRegistry& registry) {
  return registry.render_prometheus();
}

std::string render_prometheus(const MetricsRegistry& registry) {
  return registry.render_prometheus();
}

// ============================================================================
// MetricTimerGuard
// ============================================================================

MetricTimerGuard::MetricTimerGuard(std::function<void(double)> on_finish)
    : start_(std::chrono::steady_clock::now()),
      on_finish_(std::move(on_finish)),
      active_(true) {}

MetricTimerGuard::~MetricTimerGuard() {
  if (active_ && on_finish_) {
    on_finish_(elapsed_seconds());
  }
}

MetricTimerGuard::MetricTimerGuard(MetricTimerGuard&& other) noexcept
    : start_(other.start_),
      on_finish_(std::move(other.on_finish_)),
      active_(other.active_) {
  other.active_ = false;
}

MetricTimerGuard& MetricTimerGuard::operator=(MetricTimerGuard&& other) noexcept {
  if (this != &other) {
    if (active_ && on_finish_) {
      on_finish_(elapsed_seconds());
    }
    start_ = other.start_;
    on_finish_ = std::move(other.on_finish_);
    active_ = other.active_;
    other.active_ = false;
  }
  return *this;
}

double MetricTimerGuard::elapsed_seconds() const noexcept {
  using namespace std::chrono;
  return duration_cast<duration<double>>(steady_clock::now() - start_).count();
}

double MetricTimerGuard::observe_now() {
  const double elapsed = elapsed_seconds();
  if (active_ && on_finish_) {
    active_ = false;
    on_finish_(elapsed);
  }
  return elapsed;
}

// ============================================================================
// Counter
// ============================================================================

CounterChild::CounterChild() : created_(unix_time_seconds()) {}

void CounterChild::inc(double amount) {
  if (std::isnan(amount) || amount < 0.0) {
    throw std::invalid_argument("Counters can only be incremented by non-negative amounts.");
  }
  atomic_add_double(value_, amount);
}

double CounterChild::get() const noexcept {
  return value_.load(std::memory_order_relaxed);
}

void CounterChild::reset() noexcept {
  value_.store(0.0, std::memory_order_relaxed);
  created_ = unix_time_seconds();
}

struct Counter::State : public Collector {
  std::string name;
  std::string documentation;
  LabelNames labelnames;
  std::string unit;

  std::unique_ptr<CounterChild> unlabeled;
  mutable std::shared_mutex children_mutex;
  std::map<LabelValues, std::unique_ptr<CounterChild>> children;

  State(std::string n, std::string doc, LabelNames ln, std::string u)
      : name(normalize_counter_base_name(std::move(n), u)),
        documentation(std::move(doc)),
        labelnames(std::move(ln)),
        unit(std::move(u)) {
    validate_metric_name(name);
    validate_label_names(labelnames);
    if (labelnames.empty()) {
      unlabeled = std::make_unique<CounterChild>();
    }
  }

  std::vector<std::string> describe() const override {
    return {name + "_total"};
  }

  std::vector<MetricFamily> collect() override {
    CounterMetricFamily fam(name, documentation, labelnames, unit);
    if (labelnames.empty()) {
      fam.add_metric({}, unlabeled->get());
      if (use_created_metrics()) {
        fam.add_sample(name + "_created", {}, unlabeled->created());
      }
    } else {
      std::shared_lock<std::shared_mutex> lock(children_mutex);
      for (const auto& [lvals, child] : children) {
        fam.add_metric(lvals, child->get());
        if (use_created_metrics()) {
          LabelPairs pairs;
          pairs.reserve(labelnames.size());
          for (std::size_t i = 0; i < labelnames.size(); ++i) {
            pairs.emplace_back(labelnames[i], lvals[i]);
          }
          fam.add_sample(name + "_created", std::move(pairs), child->created());
        }
      }
    }
    return {std::move(fam)};
  }
};

Counter::Counter(std::string name,
                 std::string documentation,
                 LabelNames labelnames,
                 MetricsRegistry* registry,
                 std::string unit)
    : state_(std::make_shared<State>(std::move(name),
                                     std::move(documentation),
                                     std::move(labelnames),
                                     std::move(unit))) {
  if (registry != nullptr) {
    registry_state_ = registry->state_handle();
    collector_id_ = registry->register_weak_collector(state_, state_->describe());
  }
}

Counter::~Counter() {
  MetricsRegistry::unregister_from_state(registry_state_, collector_id_);
}

Counter::Counter(Counter&& other) noexcept
    : state_(std::move(other.state_)),
      registry_state_(std::move(other.registry_state_)),
      collector_id_(std::exchange(other.collector_id_, 0)) {}

Counter& Counter::operator=(Counter&& other) noexcept {
  if (this != &other) {
    MetricsRegistry::unregister_from_state(registry_state_, collector_id_);
    state_ = std::move(other.state_);
    registry_state_ = std::move(other.registry_state_);
    collector_id_ = std::exchange(other.collector_id_, 0);
  }
  return *this;
}

CounterChild& Counter::labels(const LabelValues& values) {
  if (state_->labelnames.empty()) {
    throw std::logic_error("Counter has no labels: " + state_->name);
  }
  if (values.size() != state_->labelnames.size()) {
    throw std::invalid_argument("Incorrect label count for Counter " + state_->name);
  }
  {
    std::shared_lock<std::shared_mutex> lock(state_->children_mutex);
    auto it = state_->children.find(values);
    if (it != state_->children.end()) {
      return *it->second;
    }
  }
  std::unique_lock<std::shared_mutex> lock(state_->children_mutex);
  auto [it, inserted] = state_->children.emplace(values, nullptr);
  if (inserted || !it->second) {
    it->second = std::make_unique<CounterChild>();
  }
  return *it->second;
}

CounterChild& Counter::labels(const LabelMap& label_map) {
  return labels(resolve_label_map(state_->labelnames, label_map));
}

void Counter::inc(double amount) {
  if (!state_->unlabeled) {
    throw std::logic_error("Counter requires labels(): " + state_->name);
  }
  state_->unlabeled->inc(amount);
}

double Counter::get() const {
  if (!state_->unlabeled) {
    throw std::logic_error("Counter requires labels(): " + state_->name);
  }
  return state_->unlabeled->get();
}

void Counter::remove(const LabelValues& values) {
  std::unique_lock<std::shared_mutex> lock(state_->children_mutex);
  state_->children.erase(values);
}

void Counter::clear() {
  if (state_->unlabeled) {
    state_->unlabeled->reset();
  } else {
    std::unique_lock<std::shared_mutex> lock(state_->children_mutex);
    state_->children.clear();
  }
}

std::vector<MetricFamily> Counter::collect() const {
  return state_->collect();
}

const std::string& Counter::name() const noexcept { return state_->name; }
const std::string& Counter::documentation() const noexcept { return state_->documentation; }
const LabelNames& Counter::labelnames() const noexcept { return state_->labelnames; }

// ============================================================================
// Gauge
// ============================================================================

GaugeChild::InProgressGuard::InProgressGuard(GaugeChild* gauge) noexcept
    : gauge_(gauge) {
  if (gauge_) {
    gauge_->inc(1.0);
  }
}

GaugeChild::InProgressGuard::~InProgressGuard() {
  if (gauge_) {
    gauge_->dec(1.0);
  }
}

GaugeChild::InProgressGuard::InProgressGuard(InProgressGuard&& other) noexcept
    : gauge_(other.gauge_) {
  other.gauge_ = nullptr;
}

GaugeChild::InProgressGuard& GaugeChild::InProgressGuard::operator=(
    InProgressGuard&& other) noexcept {
  if (this != &other) {
    if (gauge_) {
      gauge_->dec(1.0);
    }
    gauge_ = other.gauge_;
    other.gauge_ = nullptr;
  }
  return *this;
}

void GaugeChild::inc(double amount) {
  atomic_add_double(value_, amount);
}

void GaugeChild::dec(double amount) {
  atomic_add_double(value_, -amount);
}

void GaugeChild::set(double value) {
  value_.store(value, std::memory_order_relaxed);
}

void GaugeChild::set_to_current_time() {
  set(unix_time_seconds());
}

void GaugeChild::set_function(std::function<double()> fn) {
  std::lock_guard<std::mutex> lock(fn_mutex_);
  callback_ = std::move(fn);
}

void GaugeChild::clear_function() {
  std::lock_guard<std::mutex> lock(fn_mutex_);
  callback_ = nullptr;
}

double GaugeChild::get() const {
  std::function<double()> fn_copy;
  {
    std::lock_guard<std::mutex> lock(fn_mutex_);
    fn_copy = callback_;
  }
  if (fn_copy) {
    return fn_copy();
  }
  return value_.load(std::memory_order_relaxed);
}

GaugeChild::InProgressGuard GaugeChild::track_inprogress() {
  return InProgressGuard(this);
}

MetricTimerGuard GaugeChild::time() {
  return MetricTimerGuard([this](double seconds) { set(seconds); });
}

struct Gauge::State : public Collector {
  std::string name;
  std::string documentation;
  LabelNames labelnames;
  std::string unit;

  std::unique_ptr<GaugeChild> unlabeled;
  mutable std::shared_mutex children_mutex;
  std::map<LabelValues, std::shared_ptr<GaugeChild>> children;

  State(std::string n, std::string doc, LabelNames ln, std::string u)
      : name(apply_unit_suffix(std::move(n), u)),
        documentation(std::move(doc)),
        labelnames(std::move(ln)),
        unit(std::move(u)) {
    validate_metric_name(name);
    validate_label_names(labelnames);
    if (labelnames.empty()) {
      unlabeled = std::make_unique<GaugeChild>();
    }
  }

  std::vector<std::string> describe() const override {
    return {name};
  }

  std::vector<MetricFamily> collect() override {
    GaugeMetricFamily fam(name, documentation, labelnames, unit);
    if (labelnames.empty()) {
      fam.add_metric({}, unlabeled->get());
    } else {
      // Копируем shared_ptr на дочерние Gauge под shared_lock, затем вызываем get()
      // без удержания блокировки, чтобы set_function-хуки не могли вызвать deadlock.
      std::vector<std::pair<LabelValues, std::shared_ptr<GaugeChild>>> snapshot;
      {
        std::shared_lock<std::shared_mutex> lock(children_mutex);
        snapshot.reserve(children.size());
        for (const auto& [lvals, child] : children) {
          snapshot.emplace_back(lvals, child);
        }
      }
      for (const auto& [lvals, child] : snapshot) {
        fam.add_metric(lvals, child->get());
      }
    }
    return {std::move(fam)};
  }
};

Gauge::Gauge(std::string name,
             std::string documentation,
             LabelNames labelnames,
             MetricsRegistry* registry,
             std::string unit)
    : state_(std::make_shared<State>(std::move(name),
                                     std::move(documentation),
                                     std::move(labelnames),
                                     std::move(unit))) {
  if (registry != nullptr) {
    registry_state_ = registry->state_handle();
    collector_id_ = registry->register_weak_collector(state_, state_->describe());
  }
}

Gauge::~Gauge() {
  MetricsRegistry::unregister_from_state(registry_state_, collector_id_);
}

Gauge::Gauge(Gauge&& other) noexcept
    : state_(std::move(other.state_)),
      registry_state_(std::move(other.registry_state_)),
      collector_id_(std::exchange(other.collector_id_, 0)) {}

Gauge& Gauge::operator=(Gauge&& other) noexcept {
  if (this != &other) {
    MetricsRegistry::unregister_from_state(registry_state_, collector_id_);
    state_ = std::move(other.state_);
    registry_state_ = std::move(other.registry_state_);
    collector_id_ = std::exchange(other.collector_id_, 0);
  }
  return *this;
}

GaugeChild& Gauge::labels(const LabelValues& values) {
  if (state_->labelnames.empty()) {
    throw std::logic_error("Gauge has no labels: " + state_->name);
  }
  if (values.size() != state_->labelnames.size()) {
    throw std::invalid_argument("Incorrect label count for Gauge " + state_->name);
  }
  {
    std::shared_lock<std::shared_mutex> lock(state_->children_mutex);
    auto it = state_->children.find(values);
    if (it != state_->children.end()) {
      return *it->second;
    }
  }
  std::unique_lock<std::shared_mutex> lock(state_->children_mutex);
  auto [it, inserted] = state_->children.emplace(values, nullptr);
  if (inserted || !it->second) {
    it->second = std::make_shared<GaugeChild>();
  }
  return *it->second;
}

GaugeChild& Gauge::labels(const LabelMap& label_map) {
  return labels(resolve_label_map(state_->labelnames, label_map));
}

void Gauge::inc(double amount) {
  if (!state_->unlabeled) {
    throw std::logic_error("Gauge requires labels(): " + state_->name);
  }
  state_->unlabeled->inc(amount);
}

void Gauge::dec(double amount) {
  if (!state_->unlabeled) {
    throw std::logic_error("Gauge requires labels(): " + state_->name);
  }
  state_->unlabeled->dec(amount);
}

void Gauge::set(double value) {
  if (!state_->unlabeled) {
    throw std::logic_error("Gauge requires labels(): " + state_->name);
  }
  state_->unlabeled->set(value);
}

void Gauge::set_to_current_time() {
  if (!state_->unlabeled) {
    throw std::logic_error("Gauge requires labels(): " + state_->name);
  }
  state_->unlabeled->set_to_current_time();
}

void Gauge::set_function(std::function<double()> fn) {
  if (!state_->unlabeled) {
    throw std::logic_error("Gauge requires labels(): " + state_->name);
  }
  state_->unlabeled->set_function(std::move(fn));
}

double Gauge::get() const {
  if (!state_->unlabeled) {
    throw std::logic_error("Gauge requires labels(): " + state_->name);
  }
  return state_->unlabeled->get();
}

GaugeChild::InProgressGuard Gauge::track_inprogress() {
  if (!state_->unlabeled) {
    throw std::logic_error("Gauge requires labels(): " + state_->name);
  }
  return state_->unlabeled->track_inprogress();
}

MetricTimerGuard Gauge::time() {
  if (!state_->unlabeled) {
    throw std::logic_error("Gauge requires labels(): " + state_->name);
  }
  return state_->unlabeled->time();
}

void Gauge::remove(const LabelValues& values) {
  std::unique_lock<std::shared_mutex> lock(state_->children_mutex);
  state_->children.erase(values);
}

void Gauge::clear() {
  if (state_->unlabeled) {
    state_->unlabeled->set(0.0);
    state_->unlabeled->clear_function();
  } else {
    std::unique_lock<std::shared_mutex> lock(state_->children_mutex);
    state_->children.clear();
  }
}

std::vector<MetricFamily> Gauge::collect() const {
  return state_->collect();
}

const std::string& Gauge::name() const noexcept { return state_->name; }
const std::string& Gauge::documentation() const noexcept { return state_->documentation; }
const LabelNames& Gauge::labelnames() const noexcept { return state_->labelnames; }

// ============================================================================
// Histogram
// ============================================================================

HistogramChild::HistogramChild(std::vector<double> upper_bounds)
    : upper_bounds_(std::move(upper_bounds)),
      bucket_counts_(upper_bounds_.size(), 0),
      created_(unix_time_seconds()) {}

void HistogramChild::observe(double value) {
  std::lock_guard<std::mutex> lock(mutex_);
  sum_ += value;
  ++count_;
  // Инкрементируем первый подходящий бакет; кумулятивность рассчитывается при сборе.
  for (std::size_t i = 0; i < upper_bounds_.size(); ++i) {
    if (value <= upper_bounds_[i]) {
      ++bucket_counts_[i];
      break;
    }
  }
}

double HistogramChild::sum() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return sum_;
}

uint64_t HistogramChild::count() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return count_;
}

void HistogramChild::reset() noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  std::fill(bucket_counts_.begin(), bucket_counts_.end(), 0);
  sum_ = 0.0;
  count_ = 0;
  created_ = unix_time_seconds();
}

std::vector<std::pair<double, uint64_t>> HistogramChild::cumulative_buckets() const {
  std::lock_guard<std::mutex> lock(mutex_);
  std::vector<std::pair<double, uint64_t>> result;
  result.reserve(upper_bounds_.size());
  uint64_t acc = 0;
  for (std::size_t i = 0; i < upper_bounds_.size(); ++i) {
    acc += bucket_counts_[i];
    result.emplace_back(upper_bounds_[i], acc);
  }
  return result;
}

MetricTimerGuard HistogramChild::time() {
  return MetricTimerGuard([this](double seconds) { observe(seconds); });
}

std::vector<double> Histogram::default_buckets() {
  return {0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5,
          0.75,  1.0,  2.5,   5.0,  7.5,   10.0,
          std::numeric_limits<double>::infinity()};
}

struct Histogram::State : public Collector {
  std::string name;
  std::string documentation;
  LabelNames labelnames;
  std::vector<double> upper_bounds;
  std::string unit;

  std::unique_ptr<HistogramChild> unlabeled;
  mutable std::shared_mutex children_mutex;
  std::map<LabelValues, std::unique_ptr<HistogramChild>> children;

  State(std::string n,
        std::string doc,
        LabelNames ln,
        std::vector<double> buckets,
        std::string u)
      : name(apply_unit_suffix(std::move(n), u)),
        documentation(std::move(doc)),
        labelnames(std::move(ln)),
        upper_bounds(validate_and_normalize_buckets(std::move(buckets))),
        unit(std::move(u)) {
    validate_metric_name(name);
    static constexpr std::array<std::string_view, 1> kReserved{"le"};
    validate_label_names(labelnames, kReserved);
    if (labelnames.empty()) {
      unlabeled = std::make_unique<HistogramChild>(upper_bounds);
    }
  }

  std::vector<std::string> describe() const override {
    return {name};
  }

  void append_child_samples(MetricFamily& fam,
                            const LabelValues& lvals,
                            const HistogramChild& child) const {
    const auto c_buckets = child.cumulative_buckets();
    std::vector<std::pair<std::string, double>> formatted;
    formatted.reserve(c_buckets.size());
    for (const auto& [bound, cnt] : c_buckets) {
      formatted.emplace_back(format_prometheus_float(bound), static_cast<double>(cnt));
    }
    fam.add_histogram_metric(lvals, formatted, child.sum(), /*is_gauge_histogram=*/false);
    if (use_created_metrics()) {
      LabelPairs pairs;
      pairs.reserve(labelnames.size());
      for (std::size_t i = 0; i < labelnames.size(); ++i) {
        pairs.emplace_back(labelnames[i], lvals[i]);
      }
      fam.add_sample(name + "_created", std::move(pairs), child.created());
    }
  }

  std::vector<MetricFamily> collect() override {
    MetricFamily fam(name, documentation, MetricType::Histogram, labelnames, unit);
    if (labelnames.empty()) {
      append_child_samples(fam, {}, *unlabeled);
    } else {
      std::shared_lock<std::shared_mutex> lock(children_mutex);
      for (const auto& [lvals, child] : children) {
        append_child_samples(fam, lvals, *child);
      }
    }
    return {std::move(fam)};
  }
};

Histogram::Histogram(std::string name,
                     std::string documentation,
                     LabelNames labelnames,
                     std::vector<double> buckets,
                     MetricsRegistry* registry,
                     std::string unit)
    : state_(std::make_shared<State>(std::move(name),
                                     std::move(documentation),
                                     std::move(labelnames),
                                     std::move(buckets),
                                     std::move(unit))) {
  if (registry != nullptr) {
    registry_state_ = registry->state_handle();
    collector_id_ = registry->register_weak_collector(state_, state_->describe());
  }
}

Histogram::~Histogram() {
  MetricsRegistry::unregister_from_state(registry_state_, collector_id_);
}

Histogram::Histogram(Histogram&& other) noexcept
    : state_(std::move(other.state_)),
      registry_state_(std::move(other.registry_state_)),
      collector_id_(std::exchange(other.collector_id_, 0)) {}

Histogram& Histogram::operator=(Histogram&& other) noexcept {
  if (this != &other) {
    MetricsRegistry::unregister_from_state(registry_state_, collector_id_);
    state_ = std::move(other.state_);
    registry_state_ = std::move(other.registry_state_);
    collector_id_ = std::exchange(other.collector_id_, 0);
  }
  return *this;
}

HistogramChild& Histogram::labels(const LabelValues& values) {
  if (state_->labelnames.empty()) {
    throw std::logic_error("Histogram has no labels: " + state_->name);
  }
  if (values.size() != state_->labelnames.size()) {
    throw std::invalid_argument("Incorrect label count for Histogram " + state_->name);
  }
  {
    std::shared_lock<std::shared_mutex> lock(state_->children_mutex);
    auto it = state_->children.find(values);
    if (it != state_->children.end()) {
      return *it->second;
    }
  }
  std::unique_lock<std::shared_mutex> lock(state_->children_mutex);
  auto [it, inserted] = state_->children.emplace(values, nullptr);
  if (inserted || !it->second) {
    it->second = std::make_unique<HistogramChild>(state_->upper_bounds);
  }
  return *it->second;
}

HistogramChild& Histogram::labels(const LabelMap& label_map) {
  return labels(resolve_label_map(state_->labelnames, label_map));
}

void Histogram::observe(double value) {
  if (!state_->unlabeled) {
    throw std::logic_error("Histogram requires labels(): " + state_->name);
  }
  state_->unlabeled->observe(value);
}

double Histogram::sum() const {
  if (!state_->unlabeled) {
    throw std::logic_error("Histogram requires labels(): " + state_->name);
  }
  return state_->unlabeled->sum();
}

uint64_t Histogram::count() const {
  if (!state_->unlabeled) {
    throw std::logic_error("Histogram requires labels(): " + state_->name);
  }
  return state_->unlabeled->count();
}

MetricTimerGuard Histogram::time() {
  if (!state_->unlabeled) {
    throw std::logic_error("Histogram requires labels(): " + state_->name);
  }
  return state_->unlabeled->time();
}

void Histogram::remove(const LabelValues& values) {
  std::unique_lock<std::shared_mutex> lock(state_->children_mutex);
  state_->children.erase(values);
}

void Histogram::clear() {
  if (state_->unlabeled) {
    state_->unlabeled->reset();
  } else {
    std::unique_lock<std::shared_mutex> lock(state_->children_mutex);
    state_->children.clear();
  }
}

std::vector<MetricFamily> Histogram::collect() const {
  return state_->collect();
}

const std::string& Histogram::name() const noexcept { return state_->name; }
const std::string& Histogram::documentation() const noexcept { return state_->documentation; }
const LabelNames& Histogram::labelnames() const noexcept { return state_->labelnames; }
const std::vector<double>& Histogram::upper_bounds() const noexcept {
  return state_->upper_bounds;
}

// ============================================================================
// Summary
// ============================================================================

SummaryChild::SummaryChild(std::vector<double> quantiles, std::size_t max_window_size)
    : quantiles_(std::move(quantiles)),
      max_window_size_(max_window_size == 0 ? 1 : max_window_size),
      created_(unix_time_seconds()) {
  for (double q : quantiles_) {
    if (std::isnan(q) || q < 0.0 || q > 1.0) {
      throw std::invalid_argument("Summary quantile must be in [0.0, 1.0]");
    }
  }
  std::sort(quantiles_.begin(), quantiles_.end());
}

void SummaryChild::observe(double value) {
  std::lock_guard<std::mutex> lock(mutex_);
  sum_ += value;
  ++count_;
  if (!quantiles_.empty() && !std::isnan(value)) {
    if (window_.size() >= max_window_size_) {
      window_.pop_front();
    }
    window_.push_back(value);
  }
}

double SummaryChild::sum() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return sum_;
}

uint64_t SummaryChild::count() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return count_;
}

void SummaryChild::reset() noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  window_.clear();
  sum_ = 0.0;
  count_ = 0;
  created_ = unix_time_seconds();
}

std::vector<std::pair<double, double>> SummaryChild::compute_quantiles() const {
  if (quantiles_.empty()) {
    return {};
  }
  std::vector<double> sorted_vals;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    sorted_vals.assign(window_.begin(), window_.end());
  }
  std::vector<std::pair<double, double>> out;
  out.reserve(quantiles_.size());
  if (sorted_vals.empty()) {
    for (double q : quantiles_) {
      out.emplace_back(q, std::numeric_limits<double>::quiet_NaN());
    }
    return out;
  }
  std::sort(sorted_vals.begin(), sorted_vals.end());
  const std::size_t n = sorted_vals.size();
  for (double q : quantiles_) {
    const double pos = q * static_cast<double>(n - 1);
    const auto lo = static_cast<std::size_t>(std::floor(pos));
    const auto hi = static_cast<std::size_t>(std::ceil(pos));
    const double frac = pos - static_cast<double>(lo);
    const double val = sorted_vals[lo] + frac * (sorted_vals[hi] - sorted_vals[lo]);
    out.emplace_back(q, val);
  }
  return out;
}

MetricTimerGuard SummaryChild::time() {
  return MetricTimerGuard([this](double seconds) { observe(seconds); });
}

struct Summary::State : public Collector {
  std::string name;
  std::string documentation;
  LabelNames labelnames;
  std::vector<double> quantiles;
  std::size_t max_window_size;
  std::string unit;

  std::unique_ptr<SummaryChild> unlabeled;
  mutable std::shared_mutex children_mutex;
  std::map<LabelValues, std::unique_ptr<SummaryChild>> children;

  State(std::string n,
        std::string doc,
        LabelNames ln,
        std::vector<double> qs,
        std::size_t win,
        std::string u)
      : name(apply_unit_suffix(std::move(n), u)),
        documentation(std::move(doc)),
        labelnames(std::move(ln)),
        quantiles(std::move(qs)),
        max_window_size(win),
        unit(std::move(u)) {
    validate_metric_name(name);
    static constexpr std::array<std::string_view, 1> kReserved{"quantile"};
    validate_label_names(labelnames, kReserved);
    if (labelnames.empty()) {
      unlabeled = std::make_unique<SummaryChild>(quantiles, max_window_size);
    }
  }

  std::vector<std::string> describe() const override {
    return {name};
  }

  void append_child_samples(MetricFamily& fam,
                            const LabelValues& lvals,
                            const SummaryChild& child) const {
    LabelPairs base_labels;
    base_labels.reserve(labelnames.size());
    for (std::size_t i = 0; i < labelnames.size(); ++i) {
      base_labels.emplace_back(labelnames[i], lvals[i]);
    }
    for (const auto& [q, val] : child.compute_quantiles()) {
      LabelPairs q_labels = base_labels;
      q_labels.emplace_back("quantile", format_prometheus_float(q));
      fam.add_sample(name, std::move(q_labels), val);
    }
    fam.add_sample(name + "_count", base_labels, static_cast<double>(child.count()));
    fam.add_sample(name + "_sum", base_labels, child.sum());
    if (use_created_metrics()) {
      fam.add_sample(name + "_created", std::move(base_labels), child.created());
    }
  }

  std::vector<MetricFamily> collect() override {
    MetricFamily fam(name, documentation, MetricType::Summary, labelnames, unit);
    if (labelnames.empty()) {
      append_child_samples(fam, {}, *unlabeled);
    } else {
      std::shared_lock<std::shared_mutex> lock(children_mutex);
      for (const auto& [lvals, child] : children) {
        append_child_samples(fam, lvals, *child);
      }
    }
    return {std::move(fam)};
  }
};

Summary::Summary(std::string name,
                 std::string documentation,
                 LabelNames labelnames,
                 std::vector<double> quantiles,
                 std::size_t max_window_size,
                 MetricsRegistry* registry,
                 std::string unit)
    : state_(std::make_shared<State>(std::move(name),
                                     std::move(documentation),
                                     std::move(labelnames),
                                     std::move(quantiles),
                                     max_window_size,
                                     std::move(unit))) {
  if (registry != nullptr) {
    registry_state_ = registry->state_handle();
    collector_id_ = registry->register_weak_collector(state_, state_->describe());
  }
}

Summary::~Summary() {
  MetricsRegistry::unregister_from_state(registry_state_, collector_id_);
}

Summary::Summary(Summary&& other) noexcept
    : state_(std::move(other.state_)),
      registry_state_(std::move(other.registry_state_)),
      collector_id_(std::exchange(other.collector_id_, 0)) {}

Summary& Summary::operator=(Summary&& other) noexcept {
  if (this != &other) {
    MetricsRegistry::unregister_from_state(registry_state_, collector_id_);
    state_ = std::move(other.state_);
    registry_state_ = std::move(other.registry_state_);
    collector_id_ = std::exchange(other.collector_id_, 0);
  }
  return *this;
}

SummaryChild& Summary::labels(const LabelValues& values) {
  if (state_->labelnames.empty()) {
    throw std::logic_error("Summary has no labels: " + state_->name);
  }
  if (values.size() != state_->labelnames.size()) {
    throw std::invalid_argument("Incorrect label count for Summary " + state_->name);
  }
  {
    std::shared_lock<std::shared_mutex> lock(state_->children_mutex);
    auto it = state_->children.find(values);
    if (it != state_->children.end()) {
      return *it->second;
    }
  }
  std::unique_lock<std::shared_mutex> lock(state_->children_mutex);
  auto [it, inserted] = state_->children.emplace(values, nullptr);
  if (inserted || !it->second) {
    it->second = std::make_unique<SummaryChild>(state_->quantiles, state_->max_window_size);
  }
  return *it->second;
}

SummaryChild& Summary::labels(const LabelMap& label_map) {
  return labels(resolve_label_map(state_->labelnames, label_map));
}

void Summary::observe(double value) {
  if (!state_->unlabeled) {
    throw std::logic_error("Summary requires labels(): " + state_->name);
  }
  state_->unlabeled->observe(value);
}

double Summary::sum() const {
  if (!state_->unlabeled) {
    throw std::logic_error("Summary requires labels(): " + state_->name);
  }
  return state_->unlabeled->sum();
}

uint64_t Summary::count() const {
  if (!state_->unlabeled) {
    throw std::logic_error("Summary requires labels(): " + state_->name);
  }
  return state_->unlabeled->count();
}

MetricTimerGuard Summary::time() {
  if (!state_->unlabeled) {
    throw std::logic_error("Summary requires labels(): " + state_->name);
  }
  return state_->unlabeled->time();
}

void Summary::remove(const LabelValues& values) {
  std::unique_lock<std::shared_mutex> lock(state_->children_mutex);
  state_->children.erase(values);
}

void Summary::clear() {
  if (state_->unlabeled) {
    state_->unlabeled->reset();
  } else {
    std::unique_lock<std::shared_mutex> lock(state_->children_mutex);
    state_->children.clear();
  }
}

std::vector<MetricFamily> Summary::collect() const {
  return state_->collect();
}

const std::string& Summary::name() const noexcept { return state_->name; }
const std::string& Summary::documentation() const noexcept { return state_->documentation; }
const LabelNames& Summary::labelnames() const noexcept { return state_->labelnames; }

// ============================================================================
// LaterGauge (synapse/metrics/__init__.py)
// ============================================================================

struct LaterGauge::State : public Collector {
  std::string name;
  std::string desc;
  LabelNames labelnames;

  mutable std::mutex mutex;
  std::map<std::optional<std::string>, Hook> instance_id_to_hook;

  State(std::string n, std::string d, LabelNames ln)
      : name(std::move(n)), desc(std::move(d)), labelnames(std::move(ln)) {
    validate_metric_name(name);
    validate_label_names(labelnames);
  }

  std::vector<std::string> describe() const override {
    return {name};
  }

  void unregister_for_instance(const std::string& homeserver_instance_id) {
    std::lock_guard<std::mutex> lock(mutex);
    instance_id_to_hook.erase(std::optional<std::string>(homeserver_instance_id));
  }

  std::vector<MetricFamily> collect() override {
    GaugeMetricFamily g(name, desc, labelnames);

    // Копируем карту хуков под мьютексом, чтобы вызывать callback без блокировки.
    std::vector<std::pair<std::optional<std::string>, Hook>> hooks_copy;
    {
      std::lock_guard<std::mutex> lock(mutex);
      hooks_copy.reserve(instance_id_to_hook.size());
      for (const auto& [id, fn] : instance_id_to_hook) {
        hooks_copy.emplace_back(id, fn);
      }
    }

    for (const auto& [instance_id, hook] : hooks_copy) {
      if (!hook) {
        continue;
      }
      try {
        HookResult res = hook();
        if (const auto* scalar = std::get_if<double>(&res)) {
          g.add_metric({}, *scalar);
        } else if (const auto* labeled = std::get_if<LabeledValues>(&res)) {
          for (const auto& [k, v] : *labeled) {
            g.add_metric(k, v);
          }
        }
      } catch (const std::exception& ex) {
        // Продолжаем сбор остальных метрик при ошибке в конкретном хуке.
        std::fprintf(stderr,
                     "Exception running callback for LaterGauge(%s) for "
                     "homeserver_instance_id=%s: %s\n",
                     name.c_str(),
                     instance_id.has_value() ? instance_id->c_str() : "None",
                     ex.what());
      } catch (...) {
        std::fprintf(stderr,
                     "Unknown exception running callback for LaterGauge(%s) for "
                     "homeserver_instance_id=%s\n",
                     name.c_str(),
                     instance_id.has_value() ? instance_id->c_str() : "None");
      }
    }

    return {std::move(g)};
  }
};

LaterGauge::LaterGauge(std::string name,
                       std::string desc,
                       LabelNames labelnames,
                       MetricsRegistry* registry)
    : state_(std::make_shared<State>(std::move(name),
                                     std::move(desc),
                                     std::move(labelnames))) {
  if (registry != nullptr) {
    registry_state_ = registry->state_handle();
    collector_id_ = registry->register_weak_collector(state_, state_->describe());

    if (registry == &MetricsRegistry::instance()) {
      std::lock_guard<std::mutex> lock(later_gauges_registry_mutex());
      auto& map = all_later_gauges_map();
      auto it = map.find(state_->name);
      if (it != map.end() && !it->second.expired()) {
        if (auto rs = registry_state_.lock()) {
          rs->remove_by_id(collector_id_);
        }
        throw std::invalid_argument("LaterGauge(name=" + state_->name + ") already exists.");
      }
      map[state_->name] = state_;
      tracked_globally_ = true;
    }
  }
}

LaterGauge::~LaterGauge() {
  if (tracked_globally_ && state_) {
    std::lock_guard<std::mutex> lock(later_gauges_registry_mutex());
    auto& map = all_later_gauges_map();
    auto it = map.find(state_->name);
    if (it != map.end()) {
      auto locked = it->second.lock();
      if (!locked || locked.get() == state_.get()) {
        map.erase(it);
      }
    }
  }
  MetricsRegistry::unregister_from_state(registry_state_, collector_id_);
}

LaterGauge::LaterGauge(LaterGauge&& other) noexcept
    : state_(std::move(other.state_)),
      registry_state_(std::move(other.registry_state_)),
      collector_id_(std::exchange(other.collector_id_, 0)),
      tracked_globally_(std::exchange(other.tracked_globally_, false)) {}

LaterGauge& LaterGauge::operator=(LaterGauge&& other) noexcept {
  if (this != &other) {
    if (tracked_globally_ && state_) {
      std::lock_guard<std::mutex> lock(later_gauges_registry_mutex());
      auto& map = all_later_gauges_map();
      auto it = map.find(state_->name);
      if (it != map.end()) {
        auto locked = it->second.lock();
        if (!locked || locked.get() == state_.get()) {
          map.erase(it);
        }
      }
    }
    MetricsRegistry::unregister_from_state(registry_state_, collector_id_);
    state_ = std::move(other.state_);
    registry_state_ = std::move(other.registry_state_);
    collector_id_ = std::exchange(other.collector_id_, 0);
    tracked_globally_ = std::exchange(other.tracked_globally_, false);
  }
  return *this;
}

void LaterGauge::register_hook(std::optional<std::string> homeserver_instance_id, Hook hook) {
  std::lock_guard<std::mutex> lock(state_->mutex);
  if (state_->instance_id_to_hook.contains(homeserver_instance_id)) {
    throw std::logic_error(
        "LaterGauge(name=" + state_->name +
        ") hook already registered for homeserver_instance_id=" +
        (homeserver_instance_id.has_value() ? *homeserver_instance_id : "None"));
  }
  state_->instance_id_to_hook.emplace(std::move(homeserver_instance_id), std::move(hook));
}

void LaterGauge::unregister_hooks_for_homeserver_instance_id(
    const std::string& homeserver_instance_id) {
  state_->unregister_for_instance(homeserver_instance_id);
}

void LaterGauge::unregister_global_hook() {
  std::lock_guard<std::mutex> lock(state_->mutex);
  state_->instance_id_to_hook.erase(std::nullopt);
}

std::vector<MetricFamily> LaterGauge::collect() const {
  return state_->collect();
}

const std::string& LaterGauge::name() const noexcept { return state_->name; }
const std::string& LaterGauge::desc() const noexcept { return state_->desc; }
const LabelNames& LaterGauge::labelnames() const noexcept { return state_->labelnames; }

void LaterGauge::cleanup_all_for_homeserver_instance_id(
    const std::string& homeserver_instance_id) {
  std::vector<std::shared_ptr<State>> active_gauges;
  {
    std::lock_guard<std::mutex> lock(later_gauges_registry_mutex());
    auto& map = all_later_gauges_map();
    for (auto it = map.begin(); it != map.end();) {
      if (auto locked = std::static_pointer_cast<State>(it->second.lock())) {
        active_gauges.push_back(std::move(locked));
        ++it;
      } else {
        it = map.erase(it);
      }
    }
  }
  for (const auto& gauge_state : active_gauges) {
    gauge_state->unregister_for_instance(homeserver_instance_id);
  }
}

// ============================================================================
// InFlightGauge (synapse/metrics/__init__.py)
// ============================================================================

InFlightMetricsEntry::InFlightMetricsEntry(const std::vector<std::string>& sub_metrics) {
  values_.reserve(sub_metrics.size());
  for (const auto& sub : sub_metrics) {
    values_.emplace(sub, 0.0);
  }
}

double& InFlightMetricsEntry::operator[](const std::string& sub_metric) {
  return values_[sub_metric];
}

double InFlightMetricsEntry::get(const std::string& sub_metric) const {
  auto it = values_.find(sub_metric);
  return it != values_.end() ? it->second : 0.0;
}

void InFlightMetricsEntry::set(const std::string& sub_metric, double value) {
  values_[sub_metric] = value;
}

void InFlightMetricsEntry::add(const std::string& sub_metric, double delta) {
  values_[sub_metric] += delta;
}

InFlightGauge::ScopedRegistration::ScopedRegistration(
    InFlightGauge* gauge,
    LabelValues key,
    RegistrationHandle handle) noexcept
    : gauge_(gauge), key_(std::move(key)), handle_(handle) {}

InFlightGauge::ScopedRegistration::~ScopedRegistration() {
  release();
}

InFlightGauge::ScopedRegistration::ScopedRegistration(ScopedRegistration&& other) noexcept
    : gauge_(other.gauge_), key_(std::move(other.key_)), handle_(other.handle_) {
  other.gauge_ = nullptr;
  other.handle_ = 0;
}

InFlightGauge::ScopedRegistration& InFlightGauge::ScopedRegistration::operator=(
    ScopedRegistration&& other) noexcept {
  if (this != &other) {
    release();
    gauge_ = other.gauge_;
    key_ = std::move(other.key_);
    handle_ = other.handle_;
    other.gauge_ = nullptr;
    other.handle_ = 0;
  }
  return *this;
}

void InFlightGauge::ScopedRegistration::release() {
  if (gauge_ != nullptr && handle_ != 0) {
    gauge_->unregister_entry(key_, handle_);
    gauge_ = nullptr;
    handle_ = 0;
  }
}

struct InFlightGauge::State : public Collector {
  std::string name;
  std::string desc;
  LabelNames labels;
  std::vector<std::string> sub_metrics;

  mutable std::mutex mutex;
  RegistrationHandle next_handle = 1;
  // Карта (значения меток) -> (handle -> callback).
  std::map<LabelValues, std::unordered_map<RegistrationHandle, Callback>> registrations;
  // Соответствие указателя-тега (аналог Python callback identity) идентификатору handle.
  std::map<std::pair<LabelValues, const void*>, RegistrationHandle> tag_handles;

  State(std::string n, std::string d, LabelNames l, std::vector<std::string> subs)
      : name(std::move(n)),
        desc(std::move(d)),
        labels(std::move(l)),
        sub_metrics(std::move(subs)) {
    validate_metric_name(name + "_total");
    validate_label_names(labels);
    for (const auto& sub : sub_metrics) {
      validate_metric_name(name + "_" + sub);
    }
  }

  std::vector<std::string> describe() const override {
    std::vector<std::string> names;
    names.reserve(1 + sub_metrics.size());
    names.push_back(name + "_total");
    for (const auto& sub : sub_metrics) {
      names.push_back(name + "_" + sub);
    }
    return names;
  }

  std::vector<MetricFamily> collect() override {
    GaugeMetricFamily in_flight(name + "_total", desc, labels);

    std::vector<LabelValues> keys;
    {
      std::lock_guard<std::mutex> lock(mutex);
      keys.reserve(registrations.size());
      for (const auto& reg_entry : registrations) {
        keys.push_back(reg_entry.first);
      }
    }

    std::vector<std::pair<LabelValues, InFlightMetricsEntry>> metrics_by_key;
    metrics_by_key.reserve(keys.size());

    for (const auto& key : keys) {
      std::vector<Callback> callbacks_copy;
      {
        std::lock_guard<std::mutex> lock(mutex);
        auto it = registrations.find(key);
        if (it != registrations.end()) {
          callbacks_copy.reserve(it->second.size());
          for (const auto& cb_entry : it->second) {
            callbacks_copy.push_back(cb_entry.second);
          }
        }
      }

      in_flight.add_metric(key, static_cast<double>(callbacks_copy.size()));

      InFlightMetricsEntry entry(sub_metrics);
      for (const auto& cb : callbacks_copy) {
        if (cb) {
          cb(entry);
        }
      }
      metrics_by_key.emplace_back(key, std::move(entry));
    }

    std::vector<MetricFamily> families;
    families.reserve(1 + sub_metrics.size());
    families.push_back(std::move(in_flight));

    for (const auto& sub : sub_metrics) {
      GaugeMetricFamily sub_gauge(name + "_" + sub, "", labels);
      for (const auto& [key, entry] : metrics_by_key) {
        sub_gauge.add_metric(key, entry.get(sub));
      }
      families.push_back(std::move(sub_gauge));
    }

    return families;
  }
};

InFlightGauge::InFlightGauge(std::string name,
                             std::string desc,
                             LabelNames labels,
                             std::vector<std::string> sub_metrics,
                             MetricsRegistry* registry)
    : state_(std::make_shared<State>(std::move(name),
                                     std::move(desc),
                                     std::move(labels),
                                     std::move(sub_metrics))) {
  if (registry != nullptr) {
    registry_state_ = registry->state_handle();
    collector_id_ = registry->register_weak_collector(state_, state_->describe());
  }
}

InFlightGauge::~InFlightGauge() {
  MetricsRegistry::unregister_from_state(registry_state_, collector_id_);
}

InFlightGauge::InFlightGauge(InFlightGauge&& other) noexcept
    : state_(std::move(other.state_)),
      registry_state_(std::move(other.registry_state_)),
      collector_id_(std::exchange(other.collector_id_, 0)) {}

InFlightGauge& InFlightGauge::operator=(InFlightGauge&& other) noexcept {
  if (this != &other) {
    MetricsRegistry::unregister_from_state(registry_state_, collector_id_);
    state_ = std::move(other.state_);
    registry_state_ = std::move(other.registry_state_);
    collector_id_ = std::exchange(other.collector_id_, 0);
  }
  return *this;
}

InFlightGauge::RegistrationHandle InFlightGauge::register_entry(const LabelValues& key,
                                                                Callback callback) {
  if (key.size() != state_->labels.size()) {
    throw std::invalid_argument(
        "Expected " + std::to_string(state_->labels.size()) +
        " labels in key, got " + std::to_string(key.size()));
  }
  std::lock_guard<std::mutex> lock(state_->mutex);
  const RegistrationHandle handle = state_->next_handle++;
  state_->registrations[key].emplace(handle, std::move(callback));
  return handle;
}

void InFlightGauge::unregister_entry(const LabelValues& key, RegistrationHandle handle) {
  if (key.size() != state_->labels.size()) {
    throw std::invalid_argument(
        "Expected " + std::to_string(state_->labels.size()) +
        " labels in key, got " + std::to_string(key.size()));
  }
  std::lock_guard<std::mutex> lock(state_->mutex);
  auto it = state_->registrations.find(key);
  if (it != state_->registrations.end()) {
    it->second.erase(handle);
  }
}

void InFlightGauge::register_callback(const LabelValues& key,
                                      const void* tag,
                                      Callback callback) {
  if (key.size() != state_->labels.size()) {
    throw std::invalid_argument(
        "Expected " + std::to_string(state_->labels.size()) +
        " labels in key, got " + std::to_string(key.size()));
  }
  std::lock_guard<std::mutex> lock(state_->mutex);
  auto tag_key = std::make_pair(key, tag);
  auto existing = state_->tag_handles.find(tag_key);
  if (existing != state_->tag_handles.end()) {
    state_->registrations[key][existing->second] = std::move(callback);
    return;
  }
  const RegistrationHandle handle = state_->next_handle++;
  state_->tag_handles.emplace(std::move(tag_key), handle);
  state_->registrations[key].emplace(handle, std::move(callback));
}

void InFlightGauge::unregister_callback(const LabelValues& key, const void* tag) {
  if (key.size() != state_->labels.size()) {
    throw std::invalid_argument(
        "Expected " + std::to_string(state_->labels.size()) +
        " labels in key, got " + std::to_string(key.size()));
  }
  std::lock_guard<std::mutex> lock(state_->mutex);
  auto tag_key = std::make_pair(key, tag);
  auto existing = state_->tag_handles.find(tag_key);
  if (existing != state_->tag_handles.end()) {
    auto it = state_->registrations.find(key);
    if (it != state_->registrations.end()) {
      it->second.erase(existing->second);
    }
    state_->tag_handles.erase(existing);
  }
}

InFlightGauge::ScopedRegistration InFlightGauge::track(const LabelValues& key,
                                                       Callback callback) {
  const RegistrationHandle handle = register_entry(key, std::move(callback));
  return ScopedRegistration(this, key, handle);
}

std::vector<MetricFamily> InFlightGauge::collect() const {
  return state_->collect();
}

const std::string& InFlightGauge::name() const noexcept { return state_->name; }
const std::string& InFlightGauge::desc() const noexcept { return state_->desc; }
const LabelNames& InFlightGauge::labels() const noexcept { return state_->labels; }
const std::vector<std::string>& InFlightGauge::sub_metrics() const noexcept {
  return state_->sub_metrics;
}

// ============================================================================
// GaugeBucketCollector (synapse/metrics/__init__.py)
// ============================================================================

struct GaugeBucketCollector::State : public Collector {
  std::string name;
  std::string documentation;
  LabelNames labelnames;
  std::vector<double> bucket_bounds;

  mutable std::mutex mutex;
  std::optional<GaugeHistogramMetricFamilyWithLabels> metric;

  State(std::string n, std::string doc, LabelNames ln, std::vector<double> buckets)
      : name(std::move(n)),
        documentation(std::move(doc)),
        labelnames(std::move(ln)),
        bucket_bounds(validate_and_normalize_buckets(std::move(buckets))) {
    validate_metric_name(name);
    static constexpr std::array<std::string_view, 1> kReserved{"le"};
    validate_label_names(labelnames, kReserved);
  }

  std::vector<std::string> describe() const override {
    return {name};
  }

  std::vector<MetricFamily> collect() override {
    std::lock_guard<std::mutex> lock(mutex);
    if (!metric.has_value()) {
      return {};
    }
    return {*metric};
  }
};

GaugeBucketCollector::GaugeBucketCollector(std::string name,
                                           std::string documentation,
                                           LabelNames labelnames,
                                           std::vector<double> buckets,
                                           MetricsRegistry* registry)
    : state_(std::make_shared<State>(std::move(name),
                                     std::move(documentation),
                                     std::move(labelnames),
                                     std::move(buckets))) {
  if (registry != nullptr) {
    registry_state_ = registry->state_handle();
    collector_id_ = registry->register_weak_collector(state_, state_->describe());
  }
}

GaugeBucketCollector::~GaugeBucketCollector() {
  MetricsRegistry::unregister_from_state(registry_state_, collector_id_);
}

GaugeBucketCollector::GaugeBucketCollector(GaugeBucketCollector&& other) noexcept
    : state_(std::move(other.state_)),
      registry_state_(std::move(other.registry_state_)),
      collector_id_(std::exchange(other.collector_id_, 0)) {}

GaugeBucketCollector& GaugeBucketCollector::operator=(GaugeBucketCollector&& other) noexcept {
  if (this != &other) {
    MetricsRegistry::unregister_from_state(registry_state_, collector_id_);
    state_ = std::move(other.state_);
    registry_state_ = std::move(other.registry_state_);
    collector_id_ = std::exchange(other.collector_id_, 0);
  }
  return *this;
}

void GaugeBucketCollector::update_data(const std::vector<double>& values,
                                       const LabelValues& labels) {
  double total = 0.0;
  std::vector<uint64_t> bucket_values(state_->bucket_bounds.size(), 0);

  for (double v : values) {
    for (std::size_t i = 0; i < state_->bucket_bounds.size(); ++i) {
      if (v <= state_->bucket_bounds[i]) {
        ++bucket_values[i];
        break;
      }
    }
    total += v;
  }

  // Накапливаем кумулятивные значения бакетов (аналог itertools.accumulate).
  std::vector<std::pair<std::string, double>> buckets;
  buckets.reserve(state_->bucket_bounds.size());
  uint64_t acc = 0;
  for (std::size_t i = 0; i < state_->bucket_bounds.size(); ++i) {
    acc += bucket_values[i];
    buckets.emplace_back(format_prometheus_float(state_->bucket_bounds[i]),
                         static_cast<double>(acc));
  }

  GaugeHistogramMetricFamilyWithLabels fam(
      state_->name,
      state_->documentation,
      total,
      std::move(buckets),
      state_->labelnames,
      labels);

  std::lock_guard<std::mutex> lock(state_->mutex);
  state_->metric = std::move(fam);
}

std::vector<MetricFamily> GaugeBucketCollector::collect() const {
  return state_->collect();
}

const std::string& GaugeBucketCollector::name() const noexcept { return state_->name; }
const std::vector<double>& GaugeBucketCollector::bucket_bounds() const noexcept {
  return state_->bucket_bounds;
}

// ============================================================================
// CPUMetrics (synapse/metrics/__init__.py)
// ============================================================================

CPUMetrics::CPUMetrics() {
  long tps = ::sysconf(_SC_CLK_TCK);
  ticks_per_sec_ = (tps > 0) ? tps : 100;
}

std::vector<std::string> CPUMetrics::describe() const {
  return {"process_cpu_user_seconds_total", "process_cpu_system_seconds_total"};
}

std::vector<MetricFamily> CPUMetrics::collect() {
  if (!have_proc_self_stat()) {
    return {};
  }

  std::ifstream ifs("/proc/self/stat");
  if (!ifs.is_open()) {
    return {};
  }

  std::string line;
  std::getline(ifs, line);
  const std::size_t rparen = line.rfind(')');
  if (rparen == std::string::npos || rparen + 2 >= line.size()) {
    return {};
  }

  // Разбираем поля после ") " согласно man 5 proc_pid_stat.
  std::istringstream iss(line.substr(rparen + 2));
  std::vector<std::string> raw_stats;
  raw_stats.reserve(24);
  std::string tok;
  while (iss >> tok) {
    raw_stats.push_back(std::move(tok));
    if (raw_stats.size() > 13) {
      break;
    }
  }
  if (raw_stats.size() <= 12) {
    return {};
  }

  try {
    const double utime = std::stod(raw_stats[11]) / static_cast<double>(ticks_per_sec_);
    const double stime = std::stod(raw_stats[12]) / static_cast<double>(ticks_per_sec_);

    GaugeMetricFamily user("process_cpu_user_seconds_total", "");
    user.add_metric({}, utime);

    GaugeMetricFamily sys("process_cpu_system_seconds_total", "");
    sys.add_metric({}, stime);

    return {std::move(user), std::move(sys)};
  } catch (...) {
    return {};
  }
}

// ============================================================================
// Глобальные метрики Synapse (synapse/metrics/__init__.py)
// ============================================================================

Counter& sent_transactions_counter() {
  static Counter m("synapse_federation_client_sent_transactions",
                   "",
                   {std::string(SERVER_NAME_LABEL)});
  return m;
}

Counter& events_processed_counter() {
  static Counter m("synapse_federation_client_events_processed",
                   "",
                   {std::string(SERVER_NAME_LABEL)});
  return m;
}

Counter& event_processing_loop_counter() {
  static Counter m("synapse_event_processing_loop_count",
                   "Event processing loop iterations",
                   {"name", std::string(SERVER_NAME_LABEL)});
  return m;
}

Counter& event_processing_loop_room_count() {
  static Counter m("synapse_event_processing_loop_room_count",
                   "Rooms seen per event processing loop iteration",
                   {"name", std::string(SERVER_NAME_LABEL)});
  return m;
}

Gauge& event_processing_positions() {
  static Gauge m("synapse_event_processing_positions",
                 "",
                 {"name", std::string(SERVER_NAME_LABEL)});
  return m;
}

Gauge& event_persisted_position() {
  static Gauge m("synapse_event_persisted_position",
                 "",
                 {std::string(SERVER_NAME_LABEL)});
  return m;
}

Gauge& event_processing_last_ts() {
  static Gauge m("synapse_event_processing_last_ts",
                 "",
                 {"name", std::string(SERVER_NAME_LABEL)});
  return m;
}

Gauge& event_processing_lag() {
  static Gauge m("synapse_event_processing_lag",
                 "",
                 {"name", std::string(SERVER_NAME_LABEL)});
  return m;
}

Histogram& event_processing_lag_by_event() {
  static Histogram m(
      "synapse_event_processing_lag_by_event",
      "Time between an event being persisted and it being queued up to be sent to "
      "the relevant remote servers",
      {"name", std::string(SERVER_NAME_LABEL)});
  return m;
}

Gauge& build_info() {
  static Gauge m = []() {
    Gauge g("synapse_build_info",
            "Build information",
            {"pythonversion", "version", "osversion", "rustcversion"});
    g.labels(pcp::metrics::LabelValues{"C++23 " + get_compiler_version(),
              std::string(UPSTREAM_SYNAPSE_VERSION),
              get_os_version(),
              get_compiler_version()})
        .set(1.0);
    return g;
  }();
  return m;
}

Gauge& synapse_server_name_info() {
  static Gauge m("synapse_server_name_info",
                 "Maps Synapse `server_name`s to the `instance`s they're hosted on",
                 {std::string(SERVER_NAME_LABEL)});
  return m;
}

Histogram& threepid_send_requests() {
  static Histogram m(
      "synapse_threepid_send_requests_with_tries",
      "Number of requests for a 3pid token by try count. Note if there is a request "
      "with try count of 4, then there would have been one each for 1, 2 and 3",
      {"type", "reason", std::string(SERVER_NAME_LABEL)},
      {1.0, 2.0, 3.0, 4.0, 5.0, 10.0});
  return m;
}

Gauge& threadpool_total_threads() {
  static Gauge m("synapse_threadpool_total_threads",
                 "Total number of threads currently in the threadpool",
                 {"name", std::string(SERVER_NAME_LABEL)});
  return m;
}

Gauge& threadpool_total_working_threads() {
  static Gauge m("synapse_threadpool_working_threads",
                 "Number of threads currently working in the threadpool",
                 {"name", std::string(SERVER_NAME_LABEL)});
  return m;
}

Gauge& threadpool_total_min_threads() {
  static Gauge m("synapse_threadpool_min_threads",
                 "Minimum number of threads configured in the threadpool",
                 {"name", std::string(SERVER_NAME_LABEL)});
  return m;
}

Gauge& threadpool_total_max_threads() {
  static Gauge m("synapse_threadpool_max_threads",
                 "Maximum number of threads configured in the threadpool",
                 {"name", std::string(SERVER_NAME_LABEL)});
  return m;
}

void set_threadpool_cpu_hook(ThreadPoolCpuHook hook) {
  std::lock_guard<std::mutex> lock(threadpool_cpu_hook_mutex());
  threadpool_cpu_hook_slot() = std::move(hook);
}

void register_threadpool(const std::string& name,
                         const std::string& server_name,
                         const ThreadPoolMetricsProvider& provider) {
  const LabelValues lvals{name, server_name};

  threadpool_total_min_threads().labels(lvals).set(
      static_cast<double>(provider.min_threads));
  threadpool_total_max_threads().labels(lvals).set(
      static_cast<double>(provider.max_threads));

  if (provider.total_threads) {
    auto fn = provider.total_threads;
    threadpool_total_threads().labels(lvals).set_function(
        [fn = std::move(fn)]() { return static_cast<double>(fn()); });
  }
  if (provider.working_threads) {
    auto fn = provider.working_threads;
    threadpool_total_working_threads().labels(lvals).set_function(
        [fn = std::move(fn)]() { return static_cast<double>(fn()); });
  }

  if (provider.thread_ids) {
    ThreadPoolCpuHook hook_copy;
    {
      std::lock_guard<std::mutex> lock(threadpool_cpu_hook_mutex());
      hook_copy = threadpool_cpu_hook_slot();
    }
    if (hook_copy) {
      hook_copy(name, provider.thread_ids);
    }
  }
}

void ensure_core_metrics_registered() {
  static std::once_flag once;
  std::call_once(once, []() {
    // Регистрируем CPUMetrics и инициализируем базовые метрики процесса.
    MetricsRegistry::instance().register_collector(
        std::make_shared<CPUMetrics>(),
        {"process_cpu_user_seconds_total", "process_cpu_system_seconds_total"});
    (void)build_info();
  });
}

// ============================================================================
// MetricsResource (synapse/metrics/__init__.py)
// ============================================================================

MetricsResource::MetricsResource(const MetricsRegistry& registry,
                                 bool filter_internal) noexcept
    : registry_(&registry), filter_internal_(filter_internal) {}

MetricsResource::HttpResponse MetricsResource::render_get() const {
  std::string body = filter_internal_ ? registry_->render_prometheus_filtered()
                                      : registry_->render_prometheus();
  HttpResponse resp;
  resp.status_code = 200;
  resp.content_type = std::string(CONTENT_TYPE_LATEST);
  resp.content_length = body.size();
  resp.body = std::move(body);
  return resp;
}

}  // namespace pcp::metrics
