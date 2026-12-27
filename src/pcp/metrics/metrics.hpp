#pragma once

#include "pcp/pch.hpp"

#include <charconv>
#include <limits>
#include <numeric>
#include <span>

namespace pcp::metrics {

// Префикс HTTP-эндпоинта метрик Prometheus в Synapse.
inline constexpr std::string_view METRICS_PREFIX = "/_synapse/metrics";

// Метка имени домашнего сервера, позволяющая разделять метрики нескольких
// инстансов Synapse в одном процессе (соответствует SERVER_NAME_LABEL).
inline constexpr std::string_view SERVER_NAME_LABEL = "server_name";

// Заголовок Content-Type для текстового формата экспозиции Prometheus 0.0.4.
inline constexpr std::string_view CONTENT_TYPE_LATEST =
    "text/plain; version=0.0.4; charset=utf-8";

// Версия upstream Matrix Synapse, с которой выполнена трансляция.
inline constexpr std::string_view UPSTREAM_SYNAPSE_VERSION = "1.167.1";

// Набор имён и значений меток.
using LabelNames = std::vector<std::string>;
using LabelValues = std::vector<std::string>;
using LabelPairs = std::vector<std::pair<std::string, std::string>>;
using LabelMap = std::map<std::string, std::string>;

// Типы семейств метрик Prometheus / OpenMetrics.
enum class MetricType {
  Counter,
  Gauge,
  Histogram,
  GaugeHistogram,
  Summary,
  Info,
  Untyped,
};

// Возвращает строковое представление типа метрики для # TYPE.
std::string_view metric_type_to_string(MetricType type) noexcept;

// Управление генерацией служебных суффиксов `_created` (по умолчанию false,
// как в synapse/metrics/__init__.py: _set_prometheus_client_use_created_metrics(False)).
void set_use_created_metrics(bool enabled) noexcept;
bool use_created_metrics() noexcept;

// Проверяет наличие /proc/self/stat в системе.
bool have_proc_self_stat() noexcept;

// Возвращает строки версии компилятора C++ и ОС для synapse_build_info.
std::string get_compiler_version();
std::string get_os_version();

// Валидация имён метрик и меток согласно спецификации Prometheus.
bool is_valid_metric_name(std::string_view name) noexcept;
bool is_valid_label_name(std::string_view name) noexcept;
void validate_metric_name(std::string_view name);
void validate_label_names(
    const LabelNames& labelnames,
    std::span<const std::string_view> reserved_labels = {});

// Экранирование строк и форматирование чисел для текстового формата Prometheus 0.0.4.
std::string escape_help_text(std::string_view text);
std::string escape_label_value(std::string_view value);
std::string format_prometheus_float(double value);

// Текущее время в секундах Unix epoch (с дробной частью).
double unix_time_seconds() noexcept;

// Атомарное добавление к std::atomic<double> через цикл CAS.
inline void atomic_add_double(std::atomic<double>& target, double delta) noexcept {
  double current = target.load(std::memory_order_relaxed);
  while (!target.compare_exchange_weak(
      current, current + delta, std::memory_order_relaxed, std::memory_order_relaxed)) {
  }
}

// Один сэмпл временного ряда Prometheus.
struct Sample {
  std::string name;
  LabelPairs labels;
  double value = 0.0;
  std::optional<double> timestamp;
};

// Семейство метрик, возвращаемое коллектором при сборе (аналог prometheus_client.Metric).
class MetricFamily {
 public:
  MetricFamily() = default;
  MetricFamily(std::string name,
               std::string documentation,
               MetricType type,
               LabelNames labelnames = {},
               std::string unit = "");

  virtual ~MetricFamily() = default;

  const std::string& name() const noexcept { return name_; }
  const std::string& documentation() const noexcept { return documentation_; }
  MetricType type() const noexcept { return type_; }
  const std::string& unit() const noexcept { return unit_; }
  const LabelNames& labelnames() const noexcept { return labelnames_; }
  const std::vector<Sample>& samples() const noexcept { return samples_; }
  std::vector<Sample>& samples() noexcept { return samples_; }

  // Добавляет сэмпл с валидацией количества значений меток.
  void add_metric(const LabelValues& label_values,
                  double value,
                  std::optional<double> timestamp = std::nullopt);

  // Добавляет произвольный сэмпл с явным именем и парами меток.
  void add_sample(std::string sample_name,
                  LabelPairs labels,
                  double value,
                  std::optional<double> timestamp = std::nullopt);

  // Добавляет сэмплы гистограммы (или gauge-гистограммы): _bucket, _count/_gcount, _sum/_gsum.
  void add_histogram_metric(const LabelValues& label_values,
                            const std::vector<std::pair<std::string, double>>& buckets,
                            double sum_value,
                            bool is_gauge_histogram = false,
                            std::optional<double> timestamp = std::nullopt);

 protected:
  static LabelPairs zip_labels(const LabelNames& names, const LabelValues& values);

  std::string name_;
  std::string documentation_;
  MetricType type_ = MetricType::Untyped;
  std::string unit_;
  LabelNames labelnames_;
  std::vector<Sample> samples_;
};

// Удобная обёртка для семейства Gauge (аналог GaugeMetricFamily).
class GaugeMetricFamily : public MetricFamily {
 public:
  GaugeMetricFamily(std::string name,
                    std::string documentation,
                    LabelNames labelnames = {},
                    std::string unit = "");
};

// Удобная обёртка для семейства Counter (аналог CounterMetricFamily).
class CounterMetricFamily : public MetricFamily {
 public:
  CounterMetricFamily(std::string name,
                      std::string documentation,
                      LabelNames labelnames = {},
                      std::string unit = "");
};

// Семейство GaugeHistogram с поддержкой меток (аналог GaugeHistogramMetricFamilyWithLabels).
class GaugeHistogramMetricFamilyWithLabels : public MetricFamily {
 public:
  GaugeHistogramMetricFamilyWithLabels(
      std::string name,
      std::string documentation,
      double gsum_value,
      std::optional<std::vector<std::pair<std::string, double>>> buckets = std::nullopt,
      LabelNames labelnames = {},
      LabelValues labelvalues = {},
      std::string unit = "");
};

// Базовый интерфейс коллектора метрик (synapse/metrics/_types.py: Collector).
class Collector {
 public:
  virtual ~Collector() = default;
  virtual std::vector<MetricFamily> collect() = 0;
  virtual std::vector<std::string> describe() const { return {}; }
};

// Реестр коллекторов и метрик Prometheus (аналог CollectorRegistry / REGISTRY).
class MetricsRegistry {
 public:
  using CollectorId = uint64_t;
  struct RegistryState;

  MetricsRegistry();
  ~MetricsRegistry();

  MetricsRegistry(const MetricsRegistry&) = delete;
  MetricsRegistry& operator=(const MetricsRegistry&) = delete;
  MetricsRegistry(MetricsRegistry&&) noexcept = default;
  MetricsRegistry& operator=(MetricsRegistry&&) noexcept = default;

  // Глобальный реестр по умолчанию (без SIOF, через синглтон Мейерса).
  static MetricsRegistry& instance();

  // Регистрирует коллектор по shared_ptr; возвращает идентификатор регистрации.
  CollectorId register_collector(std::shared_ptr<Collector> collector,
                                 const std::vector<std::string>& metric_names = {});

  // Регистрирует коллектор по weak_ptr (используется встроенными классами метрик).
  CollectorId register_weak_collector(std::weak_ptr<Collector> collector,
                                      const std::vector<std::string>& metric_names = {});

  // Удаляет коллектор по идентификатору или указателю.
  void unregister_collector(CollectorId id);
  void unregister_collector(const std::shared_ptr<Collector>& collector);

  // Собирает все семейства метрик из всех зарегистрированных коллекторов.
  std::vector<MetricFamily> collect() const;

  // Собирает семейства, отфильтровывая внутренние метрики с префиксом "__"
  // (аналог _RegistryProxy.collect() в synapse/metrics/__init__.py).
  std::vector<MetricFamily> collect_filtered() const;

  // Ищет значение конкретного сэмпла по имени и меткам (аналог get_sample_value).
  std::optional<double> get_sample_value(
      std::string_view sample_name,
      const LabelPairs& labels = {}) const;

  // Сериализует реестр в текстовый формат экспозиции Prometheus 0.0.4.
  std::string render_prometheus() const;
  std::string render_prometheus_filtered() const;

  std::size_t collector_count() const;
  void clear();

  // Доступ к внутреннему состоянию для безопасной отписки в деструкторах метрик.
  std::shared_ptr<RegistryState> state_handle() const noexcept { return state_; }
  static void unregister_from_state(const std::weak_ptr<RegistryState>& state,
                                    CollectorId id);

 private:
  std::shared_ptr<RegistryState> state_;
};

// Статический прокси-фасад реестра, фильтрующий метрики "__*" (RegistryProxy).
class RegistryProxy {
 public:
  static std::vector<MetricFamily> collect();
  static std::string render_prometheus();
};

// Форматирует произвольный список семейств метрик в текст Prometheus 0.0.4.
std::string format_metric_families_prometheus(const std::vector<MetricFamily>& families);

// Функции экспорта в формате Prometheus (аналог generate_latest).
std::string generate_latest(const MetricsRegistry& registry = MetricsRegistry::instance());
std::string render_prometheus(const MetricsRegistry& registry = MetricsRegistry::instance());

// Преобразует словарь меток в упорядоченный вектор значений согласно labelnames.
LabelValues resolve_label_map(const LabelNames& labelnames, const LabelMap& labels);

// Внутренний RAII-таймер для Gauge/Histogram/Summary.
class MetricTimerGuard {
 public:
  explicit MetricTimerGuard(std::function<void(double)> on_finish);
  ~MetricTimerGuard();

  MetricTimerGuard(const MetricTimerGuard&) = delete;
  MetricTimerGuard& operator=(const MetricTimerGuard&) = delete;
  MetricTimerGuard(MetricTimerGuard&& other) noexcept;
  MetricTimerGuard& operator=(MetricTimerGuard&& other) noexcept;

  // Возвращает прошедшее время в секундах без остановки таймера.
  double elapsed_seconds() const noexcept;

  // Досрочно фиксирует наблюдение и отключает запись в деструкторе.
  double observe_now();

 private:
  std::chrono::steady_clock::time_point start_;
  std::function<void(double)> on_finish_;
  bool active_ = true;
};

// ============================================================================
// Counter (монотонно возрастающий счётчик)
// ============================================================================
class CounterChild {
 public:
  CounterChild();

  // Увеличивает счётчик на amount >= 0 (бросает std::invalid_argument при amount < 0).
  void inc(double amount = 1.0);
  double get() const noexcept;
  double created() const noexcept { return created_; }
  void reset() noexcept;

 private:
  std::atomic<double> value_{0.0};
  double created_;
};

class Counter {
 public:
  Counter(std::string name,
          std::string documentation,
          LabelNames labelnames = {},
          MetricsRegistry* registry = &MetricsRegistry::instance(),
          std::string unit = "");
  ~Counter();

  Counter(const Counter&) = delete;
  Counter& operator=(const Counter&) = delete;
  Counter(Counter&& other) noexcept;
  Counter& operator=(Counter&& other) noexcept;

  CounterChild& labels(const LabelValues& values);
  CounterChild& labels(const LabelMap& label_map);

  // Операции для счётчика без меток.
  void inc(double amount = 1.0);
  double get() const;

  void remove(const LabelValues& values);
  void clear();

  std::vector<MetricFamily> collect() const;
  const std::string& name() const noexcept;
  const std::string& documentation() const noexcept;
  const LabelNames& labelnames() const noexcept;

 private:
  struct State;
  std::shared_ptr<State> state_;
  std::weak_ptr<MetricsRegistry::RegistryState> registry_state_;
  MetricsRegistry::CollectorId collector_id_ = 0;
};

// ============================================================================
// Gauge (произвольно изменяемое измерение, поддержка callback set_function)
// ============================================================================
class GaugeChild {
 public:
  class InProgressGuard {
   public:
    explicit InProgressGuard(GaugeChild* gauge) noexcept;
    ~InProgressGuard();
    InProgressGuard(const InProgressGuard&) = delete;
    InProgressGuard& operator=(const InProgressGuard&) = delete;
    InProgressGuard(InProgressGuard&& other) noexcept;
    InProgressGuard& operator=(InProgressGuard&& other) noexcept;

   private:
    GaugeChild* gauge_;
  };

  GaugeChild() = default;

  void inc(double amount = 1.0);
  void dec(double amount = 1.0);
  void set(double value);
  void set_to_current_time();

  // Устанавливает динамическую функцию вычисления значения при каждом сборе.
  void set_function(std::function<double()> fn);
  void clear_function();

  double get() const;

  InProgressGuard track_inprogress();
  MetricTimerGuard time();

 private:
  std::atomic<double> value_{0.0};
  mutable std::mutex fn_mutex_;
  std::function<double()> callback_;
};

class Gauge {
 public:
  Gauge(std::string name,
        std::string documentation,
        LabelNames labelnames = {},
        MetricsRegistry* registry = &MetricsRegistry::instance(),
        std::string unit = "");
  ~Gauge();

  Gauge(const Gauge&) = delete;
  Gauge& operator=(const Gauge&) = delete;
  Gauge(Gauge&& other) noexcept;
  Gauge& operator=(Gauge&& other) noexcept;

  GaugeChild& labels(const LabelValues& values);
  GaugeChild& labels(const LabelMap& label_map);

  // Операции для Gauge без меток.
  void inc(double amount = 1.0);
  void dec(double amount = 1.0);
  void set(double value);
  void set_to_current_time();
  void set_function(std::function<double()> fn);
  double get() const;
  GaugeChild::InProgressGuard track_inprogress();
  MetricTimerGuard time();

  void remove(const LabelValues& values);
  void clear();

  std::vector<MetricFamily> collect() const;
  const std::string& name() const noexcept;
  const std::string& documentation() const noexcept;
  const LabelNames& labelnames() const noexcept;

 private:
  struct State;
  std::shared_ptr<State> state_;
  std::weak_ptr<MetricsRegistry::RegistryState> registry_state_;
  MetricsRegistry::CollectorId collector_id_ = 0;
};

// ============================================================================
// Histogram (гистограмма с кумулятивными бакетами _bucket, _count, _sum)
// ============================================================================
class HistogramChild {
 public:
  explicit HistogramChild(std::vector<double> upper_bounds);

  void observe(double value);
  double sum() const noexcept;
  uint64_t count() const noexcept;
  double created() const noexcept { return created_; }
  void reset() noexcept;

  // Возвращает пары (верхняя граница, кумулятивный счётчик).
  std::vector<std::pair<double, uint64_t>> cumulative_buckets() const;
  MetricTimerGuard time();

 private:
  std::vector<double> upper_bounds_;
  mutable std::mutex mutex_;
  std::vector<uint64_t> bucket_counts_;
  double sum_ = 0.0;
  uint64_t count_ = 0;
  double created_;
};

class Histogram {
 public:
  // Стандартные бакеты Prometheus (соответствуют prometheus_client.Histogram.DEFAULT_BUCKETS).
  static std::vector<double> default_buckets();

  Histogram(std::string name,
            std::string documentation,
            LabelNames labelnames = {},
            std::vector<double> buckets = default_buckets(),
            MetricsRegistry* registry = &MetricsRegistry::instance(),
            std::string unit = "");
  ~Histogram();

  Histogram(const Histogram&) = delete;
  Histogram& operator=(const Histogram&) = delete;
  Histogram(Histogram&& other) noexcept;
  Histogram& operator=(Histogram&& other) noexcept;

  HistogramChild& labels(const LabelValues& values);
  HistogramChild& labels(const LabelMap& label_map);

  // Операции для гистограммы без меток.
  void observe(double value);
  double sum() const;
  uint64_t count() const;
  MetricTimerGuard time();

  void remove(const LabelValues& values);
  void clear();

  std::vector<MetricFamily> collect() const;
  const std::string& name() const noexcept;
  const std::string& documentation() const noexcept;
  const LabelNames& labelnames() const noexcept;
  const std::vector<double>& upper_bounds() const noexcept;

 private:
  struct State;
  std::shared_ptr<State> state_;
  std::weak_ptr<MetricsRegistry::RegistryState> registry_state_;
  MetricsRegistry::CollectorId collector_id_ = 0;
};

// ============================================================================
// Summary (сумма, количество и опциональные квантили по скользящему окну)
// ============================================================================
class SummaryChild {
 public:
  explicit SummaryChild(std::vector<double> quantiles = {},
                        std::size_t max_window_size = 1024);

  void observe(double value);
  double sum() const noexcept;
  uint64_t count() const noexcept;
  double created() const noexcept { return created_; }
  void reset() noexcept;

  // Вычисляет сконфигурированные квантили по текущему окну наблюдений.
  std::vector<std::pair<double, double>> compute_quantiles() const;
  MetricTimerGuard time();

 private:
  std::vector<double> quantiles_;
  std::size_t max_window_size_;
  mutable std::mutex mutex_;
  std::deque<double> window_;
  double sum_ = 0.0;
  uint64_t count_ = 0;
  double created_;
};

class Summary {
 public:
  Summary(std::string name,
          std::string documentation,
          LabelNames labelnames = {},
          std::vector<double> quantiles = {},
          std::size_t max_window_size = 1024,
          MetricsRegistry* registry = &MetricsRegistry::instance(),
          std::string unit = "");
  ~Summary();

  Summary(const Summary&) = delete;
  Summary& operator=(const Summary&) = delete;
  Summary(Summary&& other) noexcept;
  Summary& operator=(Summary&& other) noexcept;

  SummaryChild& labels(const LabelValues& values);
  SummaryChild& labels(const LabelMap& label_map);

  // Операции для Summary без меток.
  void observe(double value);
  double sum() const;
  uint64_t count() const;
  MetricTimerGuard time();

  void remove(const LabelValues& values);
  void clear();

  std::vector<MetricFamily> collect() const;
  const std::string& name() const noexcept;
  const std::string& documentation() const noexcept;
  const LabelNames& labelnames() const noexcept;

 private:
  struct State;
  std::shared_ptr<State> state_;
  std::weak_ptr<MetricsRegistry::RegistryState> registry_state_;
  MetricsRegistry::CollectorId collector_id_ = 0;
};

// ============================================================================
// LaterGauge (synapse/metrics/__init__.py: LaterGauge)
// Периодически вызывает пользовательские callback-хуки при сборе метрик.
// ============================================================================
class LaterGauge {
 public:
  using LabeledValues = std::map<LabelValues, double>;
  using HookResult = std::variant<double, LabeledValues>;
  using Hook = std::function<HookResult()>;

  LaterGauge(std::string name,
             std::string desc,
             LabelNames labelnames = {},
             MetricsRegistry* registry = &MetricsRegistry::instance());
  ~LaterGauge();

  LaterGauge(const LaterGauge&) = delete;
  LaterGauge& operator=(const LaterGauge&) = delete;
  LaterGauge(LaterGauge&& other) noexcept;
  LaterGauge& operator=(LaterGauge&& other) noexcept;

  // Регистрирует callback для конкретного homeserver_instance_id (или std::nullopt для глобального).
  void register_hook(std::optional<std::string> homeserver_instance_id, Hook hook);

  // Удаляет хук для указанного homeserver_instance_id при остановке сервера.
  void unregister_hooks_for_homeserver_instance_id(
      const std::string& homeserver_instance_id);

  // Удаляет глобальный хук (homeserver_instance_id == std::nullopt).
  void unregister_global_hook();

  std::vector<MetricFamily> collect() const;
  const std::string& name() const noexcept;
  const std::string& desc() const noexcept;
  const LabelNames& labelnames() const noexcept;

  // Очищает хуки данного homeserver_instance_id во всех зарегистрированных LaterGauge.
  static void cleanup_all_for_homeserver_instance_id(
      const std::string& homeserver_instance_id);

 private:
  struct State;
  std::shared_ptr<State> state_;
  std::weak_ptr<MetricsRegistry::RegistryState> registry_state_;
  MetricsRegistry::CollectorId collector_id_ = 0;
  bool tracked_globally_ = false;
};

// ============================================================================
// InFlightGauge (synapse/metrics/__init__.py: InFlightGauge)
// Отслеживает число активных операций (<name>_total) и произвольные субметрики
// (<name>_<sub_metric>), вычисляемые callback-функциями при сборе.
// ============================================================================
class InFlightMetricsEntry {
 public:
  explicit InFlightMetricsEntry(const std::vector<std::string>& sub_metrics);

  double& operator[](const std::string& sub_metric);
  double get(const std::string& sub_metric) const;
  void set(const std::string& sub_metric, double value);
  void add(const std::string& sub_metric, double delta);

 private:
  std::unordered_map<std::string, double> values_;
};

class InFlightGauge {
 public:
  using Callback = std::function<void(InFlightMetricsEntry&)>;
  using RegistrationHandle = uint64_t;

  class ScopedRegistration {
   public:
    ScopedRegistration(InFlightGauge* gauge,
                       LabelValues key,
                       RegistrationHandle handle) noexcept;
    ~ScopedRegistration();
    ScopedRegistration(const ScopedRegistration&) = delete;
    ScopedRegistration& operator=(const ScopedRegistration&) = delete;
    ScopedRegistration(ScopedRegistration&& other) noexcept;
    ScopedRegistration& operator=(ScopedRegistration&& other) noexcept;

    void release();

   private:
    InFlightGauge* gauge_ = nullptr;
    LabelValues key_;
    RegistrationHandle handle_ = 0;
  };

  InFlightGauge(std::string name,
                std::string desc,
                LabelNames labels,
                std::vector<std::string> sub_metrics,
                MetricsRegistry* registry = &MetricsRegistry::instance());
  ~InFlightGauge();

  InFlightGauge(const InFlightGauge&) = delete;
  InFlightGauge& operator=(const InFlightGauge&) = delete;
  InFlightGauge(InFlightGauge&& other) noexcept;
  InFlightGauge& operator=(InFlightGauge&& other) noexcept;

  // Регистрирует активную операцию и возвращает уникальный идентификатор.
  RegistrationHandle register_entry(const LabelValues& key, Callback callback);

  // Удаляет активную операцию по ключу и идентификатору.
  void unregister_entry(const LabelValues& key, RegistrationHandle handle);

  // Вариант регистрации по произвольному указателю-тегу (аналог передачи объекта callback).
  void register_callback(const LabelValues& key, const void* tag, Callback callback);
  void unregister_callback(const LabelValues& key, const void* tag);

  // RAII-регистрация на время жизни области видимости.
  ScopedRegistration track(const LabelValues& key, Callback callback);

  std::vector<MetricFamily> collect() const;
  const std::string& name() const noexcept;
  const std::string& desc() const noexcept;
  const LabelNames& labels() const noexcept;
  const std::vector<std::string>& sub_metrics() const noexcept;

 private:
  struct State;
  std::shared_ptr<State> state_;
  std::weak_ptr<MetricsRegistry::RegistryState> registry_state_;
  MetricsRegistry::CollectorId collector_id_ = 0;
};

// ============================================================================
// GaugeBucketCollector (synapse/metrics/__init__.py: GaugeBucketCollector)
// Атомарно обновляемые бакеты гистограммы на основе GaugeHistogram.
// ============================================================================
class GaugeBucketCollector {
 public:
  GaugeBucketCollector(std::string name,
                       std::string documentation,
                       LabelNames labelnames,
                       std::vector<double> buckets,
                       MetricsRegistry* registry = &MetricsRegistry::instance());
  ~GaugeBucketCollector();

  GaugeBucketCollector(const GaugeBucketCollector&) = delete;
  GaugeBucketCollector& operator=(const GaugeBucketCollector&) = delete;
  GaugeBucketCollector(GaugeBucketCollector&& other) noexcept;
  GaugeBucketCollector& operator=(GaugeBucketCollector&& other) noexcept;

  // Заменяет данные: раскладывает значения по бакетам и вычисляет кумулятивные суммы.
  void update_data(const std::vector<double>& values,
                   const LabelValues& labels = {});

  std::vector<MetricFamily> collect() const;
  const std::string& name() const noexcept;
  const std::vector<double>& bucket_bounds() const noexcept;

 private:
  struct State;
  std::shared_ptr<State> state_;
  std::weak_ptr<MetricsRegistry::RegistryState> registry_state_;
  MetricsRegistry::CollectorId collector_id_ = 0;
};

// ============================================================================
// CPUMetrics (synapse/metrics/__init__.py: CPUMetrics)
// Детальные метрики пользовательского и системного CPU из /proc/self/stat.
// ============================================================================
class CPUMetrics : public Collector {
 public:
  CPUMetrics();
  std::vector<MetricFamily> collect() override;
  std::vector<std::string> describe() const override;

  long ticks_per_sec() const noexcept { return ticks_per_sec_; }

 private:
  long ticks_per_sec_ = 100;
};

// ============================================================================
// Провайдер метрик пула потоков (аналог register_threadpool)
// ============================================================================
struct ThreadPoolMetricsProvider {
  std::size_t min_threads = 0;
  std::size_t max_threads = 0;
  std::function<std::size_t()> total_threads;
  std::function<std::size_t()> working_threads;
  // Опциональный список нативных TID потоков пула для ThreadCPUMetrics.
  std::function<std::vector<int64_t>()> thread_ids;
};

// Регистрирует метрики пула потоков и (если подключён хук) его CPU-трекинг.
void register_threadpool(const std::string& name,
                         const std::string& server_name,
                         const ThreadPoolMetricsProvider& provider);

// Внутренний хук для связывания register_threadpool с ThreadCPUMetrics из system_metrics.
using ThreadPoolCpuHook =
    std::function<void(const std::string& name, std::function<std::vector<int64_t>()> tids_fn)>;
void set_threadpool_cpu_hook(ThreadPoolCpuHook hook);

// ============================================================================
// Стандартные глобальные метрики Synapse из synapse/metrics/__init__.py
// ============================================================================
Counter& sent_transactions_counter();
Counter& events_processed_counter();
Counter& event_processing_loop_counter();
Counter& event_processing_loop_room_count();
Gauge& event_processing_positions();
Gauge& event_persisted_position();
Gauge& event_processing_last_ts();
Gauge& event_processing_lag();
Histogram& event_processing_lag_by_event();
Gauge& build_info();
Gauge& synapse_server_name_info();
Histogram& threepid_send_requests();
Gauge& threadpool_total_threads();
Gauge& threadpool_total_working_threads();
Gauge& threadpool_total_min_threads();
Gauge& threadpool_total_max_threads();

// Гарантирует регистрацию CPUMetrics и инициализацию build_info в глобальном реестре.
void ensure_core_metrics_registered();

// ============================================================================
// MetricsResource (synapse/metrics/__init__.py: MetricsResource)
// HTTP-ресурс для отдачи метрик Prometheus по GET /_synapse/metrics.
// ============================================================================
class MetricsResource {
 public:
  struct HttpResponse {
    int status_code = 200;
    std::string content_type;
    std::size_t content_length = 0;
    std::string body;
  };

  static constexpr bool is_leaf = true;

  explicit MetricsResource(const MetricsRegistry& registry = MetricsRegistry::instance(),
                           bool filter_internal = false) noexcept;

  HttpResponse render_get() const;

 private:
  const MetricsRegistry* registry_;
  bool filter_internal_;
};

}  // namespace pcp::metrics
