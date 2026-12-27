#pragma once

#include "pcp/pch.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"

#include <concepts>
#include <cstdint>
#include <span>
#include <type_traits>

namespace pcp::util::caches {

// ============================================================================
// Хэширование составных ключей кэша (кортежи, пары, векторы, optional, variant)
// ============================================================================

inline constexpr std::size_t hash_combine(std::size_t seed, std::size_t value) noexcept {
  // Стандартное смешивание битов (аналог splitmix/hash_combine без Boost).
  seed ^= value + 0x9e3779b97f4a7c15ULL + (seed << 6U) + (seed >> 2U);
  return seed;
}

template <typename T>
struct CacheKeyHash;

namespace detail {

template <typename Tuple, std::size_t... Is>
std::size_t hash_tuple_impl(const Tuple& tup, std::index_sequence<Is...>) {
  std::size_t seed = 0;
  ((seed = hash_combine(
        seed,
        CacheKeyHash<std::remove_cvref_t<std::tuple_element_t<Is, Tuple>>>{}(
            std::get<Is>(tup)))),
   ...);
  return seed;
}

}  // namespace detail

template <typename T>
struct CacheKeyHash {
  std::size_t operator()(const T& value) const noexcept(noexcept(std::hash<T>{}(value))) {
    return std::hash<T>{}(value);
  }
};

template <>
struct CacheKeyHash<std::monostate> {
  std::size_t operator()(std::monostate) const noexcept { return 0x517cc1b727220a95ULL; }
};

template <typename A, typename B>
struct CacheKeyHash<std::pair<A, B>> {
  std::size_t operator()(const std::pair<A, B>& value) const {
    std::size_t seed = CacheKeyHash<std::remove_cvref_t<A>>{}(value.first);
    return hash_combine(seed, CacheKeyHash<std::remove_cvref_t<B>>{}(value.second));
  }
};

template <typename... Ts>
struct CacheKeyHash<std::tuple<Ts...>> {
  std::size_t operator()(const std::tuple<Ts...>& value) const {
    return detail::hash_tuple_impl(value, std::index_sequence_for<Ts...>{});
  }
};

template <typename T>
struct CacheKeyHash<std::optional<T>> {
  std::size_t operator()(const std::optional<T>& value) const {
    if (!value.has_value()) {
      return 0x9e3779b97f4a7c15ULL;
    }
    return hash_combine(1U, CacheKeyHash<std::remove_cvref_t<T>>{}(*value));
  }
};

template <typename... Ts>
struct CacheKeyHash<std::variant<Ts...>> {
  std::size_t operator()(const std::variant<Ts...>& value) const {
    std::size_t seed = std::hash<std::size_t>{}(value.index());
    std::size_t inner = std::visit(
        [](const auto& alt) -> std::size_t {
          return CacheKeyHash<std::remove_cvref_t<decltype(alt)>>{}(alt);
        },
        value);
    return hash_combine(seed, inner);
  }
};

template <typename T, typename Alloc>
struct CacheKeyHash<std::vector<T, Alloc>> {
  std::size_t operator()(const std::vector<T, Alloc>& values) const {
    std::size_t seed = std::hash<std::size_t>{}(values.size());
    CacheKeyHash<std::remove_cvref_t<T>> elem_hash;
    for (const auto& item : values) {
      seed = hash_combine(seed, elem_hash(item));
    }
    return seed;
  }
};

// ============================================================================
// Рекурсивная проверка поддержки operator== (защита от неограниченного
// std::variant/std::tuple operator== в C++20/23)
// ============================================================================

template <typename T>
struct is_deeply_equality_comparable
    : std::bool_constant<std::equality_comparable<std::remove_cvref_t<T>>> {};

template <typename T>
inline constexpr bool is_deeply_equality_comparable_v =
    is_deeply_equality_comparable<std::remove_cvref_t<T>>::value;

template <typename T>
struct is_deeply_equality_comparable<std::optional<T>>
    : std::bool_constant<is_deeply_equality_comparable_v<T>> {};

template <typename A, typename B>
struct is_deeply_equality_comparable<std::pair<A, B>>
    : std::bool_constant<is_deeply_equality_comparable_v<A> &&
                         is_deeply_equality_comparable_v<B>> {};

template <typename... Ts>
struct is_deeply_equality_comparable<std::tuple<Ts...>>
    : std::bool_constant<(is_deeply_equality_comparable_v<Ts> && ...)> {};

template <typename... Ts>
struct is_deeply_equality_comparable<std::variant<Ts...>>
    : std::bool_constant<(is_deeply_equality_comparable_v<Ts> && ...)> {};

template <typename T, typename Alloc>
struct is_deeply_equality_comparable<std::vector<T, Alloc>>
    : std::bool_constant<is_deeply_equality_comparable_v<T>> {};

template <typename K, typename V, typename H, typename E, typename A>
struct is_deeply_equality_comparable<std::unordered_map<K, V, H, E, A>>
    : std::bool_constant<is_deeply_equality_comparable_v<K> &&
                         is_deeply_equality_comparable_v<V>> {};

template <typename K, typename V, typename C, typename A>
struct is_deeply_equality_comparable<std::map<K, V, C, A>>
    : std::bool_constant<is_deeply_equality_comparable_v<K> &&
                         is_deeply_equality_comparable_v<V>> {};

// ============================================================================
// Оценка объёма памяти объектов кэша (аналог _get_size_of в lrucache.py)
// ============================================================================

template <typename T>
std::size_t estimate_memory_usage(const T& value);

template <typename... Ts>
std::size_t estimate_memory_usage(const std::tuple<Ts...>& value);

template <typename... Ts>
std::size_t estimate_memory_usage(const std::variant<Ts...>& value);

namespace detail {

template <typename Tuple, std::size_t... Is>
std::size_t estimate_tuple_memory(const Tuple& tup, std::index_sequence<Is...>) {
  std::size_t total = 0;
  ((total += estimate_memory_usage(std::get<Is>(tup))), ...);
  return total;
}

template <typename T>
concept HasSizeAndBegin = requires(const T& c) {
  c.size();
  c.begin();
  c.end();
};

}  // namespace detail

template <typename T>
std::size_t estimate_memory_usage(const T& value) {
  using U = std::remove_cvref_t<T>;
  if constexpr (std::is_same_v<U, std::monostate> || std::is_same_v<U, std::nullptr_t>) {
    return 0;
  } else if constexpr (std::is_same_v<U, std::string>) {
    if (value.empty()) {
      return 0;
    }
    return sizeof(std::string) + value.capacity();
  } else if constexpr (std::is_same_v<U, std::string_view>) {
    return value.empty() ? 0 : (sizeof(std::string_view) + value.size());
  } else if constexpr (std::is_same_v<U, pcp::Json>) {
    if (value.is_null()) {
      return 0;
    }
    if (value.is_string()) {
      const auto& s = value.template get_ref<const std::string&>();
      return s.empty() ? 0 : (sizeof(pcp::Json) + s.capacity());
    }
    if (value.is_array()) {
      std::size_t total = sizeof(pcp::Json);
      for (const auto& elem : value) {
        total += estimate_memory_usage(elem);
      }
      return total;
    }
    if (value.is_object()) {
      std::size_t total = sizeof(pcp::Json);
      for (auto it = value.begin(); it != value.end(); ++it) {
        total += sizeof(std::string) + it.key().capacity() + estimate_memory_usage(it.value());
      }
      return total;
    }
    return sizeof(pcp::Json);
  } else if constexpr (std::is_arithmetic_v<U> || std::is_enum_v<U>) {
    return sizeof(U);
  } else if constexpr (requires {
                         value.has_value();
                         *value;
                       }) {
    if (!value.has_value()) {
      return 0;
    }
    return sizeof(U) + estimate_memory_usage(*value);
  } else if constexpr (requires {
                         value.first;
                         value.second;
                       }) {
    return estimate_memory_usage(value.first) + estimate_memory_usage(value.second);
  } else if constexpr (detail::HasSizeAndBegin<U>) {
    std::size_t total = sizeof(U);
    for (const auto& elem : value) {
      total += estimate_memory_usage(elem);
    }
    return total;
  } else {
    return sizeof(U);
  }
}

template <typename... Ts>
std::size_t estimate_memory_usage(const std::tuple<Ts...>& value) {
  if constexpr (sizeof...(Ts) == 0) {
    return 0;
  } else {
    return detail::estimate_tuple_memory(value, std::index_sequence_for<Ts...>{});
  }
}

template <typename... Ts>
std::size_t estimate_memory_usage(const std::variant<Ts...>& value) {
  return sizeof(std::variant<Ts...>) +
         std::visit([](const auto& alt) { return estimate_memory_usage(alt); }, value);
}

// ============================================================================
// Основа подсистемы кэшей (перевод synapse/util/caches/__init__.py и
// глобального изменения размера из synapse/config/cache.py)
// ============================================================================

// Причины вытеснения записей из кэша (synapse.util.caches.EvictionReason).
enum class EvictionReason : std::uint8_t {
  Size = 0,
  Time = 1,
  Invalidation = 2,
};

// Возвращает строковое имя причины вытеснения для метки `reason` в Prometheus.
std::string_view eviction_reason_name(EvictionReason reason) noexcept;

// Включение/отключение оценки потребления памяти LRU-кэшами (TRACK_MEMORY_USAGE).
bool track_memory_usage() noexcept;
void set_track_memory_usage(bool enabled) noexcept;

// Значение коэффициента размера кэшей по умолчанию в Synapse (0.5).
inline constexpr double DEFAULT_CACHE_FACTOR = 0.5;

// Интерфейс кэша, поддерживающего динамическое изменение коэффициента размера
// (аналог synapse.config.cache.ResizableCache).
class ResizableCache {
 public:
  virtual ~ResizableCache() = default;
  virtual void set_cache_factor(double factor) = 0;
};

// Канонизирует имя кэша (удаляет символы кроме [A-Za-z_1-9] и приводит к нижнему регистру).
std::string canonicalise_cache_name(std::string_view cache_name);

// Глобальный коэффициент размера кэшей (инициализируется из SYNAPSE_CACHE_FACTOR или 0.5).
double get_default_cache_factor() noexcept;
void set_default_cache_factor(double factor) noexcept;

// Глобальный провайдер коэффициентов по каноническому имени кэша.
using CacheFactorProvider = std::function<double(const std::string&)>;
void set_cache_factor_provider(CacheFactorProvider provider);
std::optional<double> lookup_configured_cache_factor(std::string_view cache_name);

// Читает переопределения SYNAPSE_CACHE_FACTOR_<NAME> из переменных окружения.
std::unordered_map<std::string, double> load_env_cache_factors();

// RAII-регистрация изменяемого кэша в глобальном реестре (безопасна для stack и heap).
class ResizableCacheGuard {
 public:
  struct Slot;

  ResizableCacheGuard() noexcept = default;
  ~ResizableCacheGuard();

  ResizableCacheGuard(const ResizableCacheGuard&) = delete;
  ResizableCacheGuard& operator=(const ResizableCacheGuard&) = delete;
  ResizableCacheGuard(ResizableCacheGuard&& other) noexcept;
  ResizableCacheGuard& operator=(ResizableCacheGuard&& other) noexcept;

  // Отписывает кэш от глобального реестра до разрушения его внутренних структур.
  void reset() noexcept;
  bool active() const noexcept { return slot_ != nullptr; }

 private:
  friend ResizableCacheGuard register_resizable_cache_callback(
      const std::string& cache_name, std::function<void(double)> callback);

  explicit ResizableCacheGuard(std::shared_ptr<Slot> slot) noexcept;
  std::shared_ptr<Slot> slot_;
};

// Регистрирует callback изменения размера кэша и немедленно применяет текущий фактор,
// если глобальная конфигурация кэшей уже загружена.
ResizableCacheGuard register_resizable_cache_callback(
    const std::string& cache_name, std::function<void(double)> callback);

// Регистрирует слабую ссылку на внешний ResizableCache (аналог add_resizable_cache).
void add_resizable_cache(const std::string& cache_name,
                         std::weak_ptr<ResizableCache> cache);

// Пересчитывает размеры всех зарегистрированных кэшей с новым глобальным и
// индивидуальными коэффициентами (аналог CacheConfig.resize_all_caches).
void resize_all_caches(
    double global_factor,
    const std::unordered_map<std::string, double>& per_cache_factors = {});

// Сбрасывает глобальные настройки и реестр изменяемых кэшей (для модульных тестов).
void reset_cache_properties_for_testing();

// ============================================================================
// Динамический коллектор метрик кэшей (DynamicCollectorRegistry + CacheMetric)
// ============================================================================

class DynamicCollectorRegistry : public pcp::metrics::Collector {
 public:
  using PreUpdateHook = std::function<void()>;

  DynamicCollectorRegistry();
  ~DynamicCollectorRegistry() override = default;

  DynamicCollectorRegistry(const DynamicCollectorRegistry&) = delete;
  DynamicCollectorRegistry& operator=(const DynamicCollectorRegistry&) = delete;

  // Регистрирует hook, вызываемый перед сбором метрик.
  void register_hook(const std::string& server_name,
                     const std::string& metric_name,
                     PreUpdateHook hook);

  // Удаляет конкретный hook или все хуки указанного homeserver.
  void unregister_hook(const std::string& server_name, const std::string& metric_name);
  void unregister_hooks_for_homeserver(const std::string& server_name);

  // Вызывает все зарегистрированные хуки и возвращает семейства метрик.
  std::vector<pcp::metrics::MetricFamily> collect() override;
  std::vector<std::string> describe() const override { return {}; }

  // Доступ к стандартным Prometheus Gauge кэшей.
  pcp::metrics::Gauge& cache_size_gauge() noexcept { return cache_size_; }
  pcp::metrics::Gauge& cache_hits_gauge() noexcept { return cache_hits_; }
  pcp::metrics::Gauge& cache_evicted_gauge() noexcept { return cache_evicted_; }
  pcp::metrics::Gauge& cache_total_gauge() noexcept { return cache_total_; }
  pcp::metrics::Gauge& cache_max_size_gauge() noexcept { return cache_max_size_; }
  pcp::metrics::Gauge& cache_memory_usage_gauge() noexcept { return cache_memory_usage_; }

  pcp::metrics::Gauge& response_cache_size_gauge() noexcept { return response_cache_size_; }
  pcp::metrics::Gauge& response_cache_hits_gauge() noexcept { return response_cache_hits_; }
  pcp::metrics::Gauge& response_cache_evicted_gauge() noexcept {
    return response_cache_evicted_;
  }
  pcp::metrics::Gauge& response_cache_total_gauge() noexcept { return response_cache_total_; }

  // Сброс всех хуков и значений (для тестов).
  void clear_for_testing();

 private:
  pcp::metrics::MetricsRegistry inner_registry_;

  pcp::metrics::Gauge cache_size_;
  pcp::metrics::Gauge cache_hits_;
  pcp::metrics::Gauge cache_evicted_;
  pcp::metrics::Gauge cache_total_;
  pcp::metrics::Gauge cache_max_size_;
  pcp::metrics::Gauge cache_memory_usage_;

  pcp::metrics::Gauge response_cache_size_;
  pcp::metrics::Gauge response_cache_hits_;
  pcp::metrics::Gauge response_cache_evicted_;
  pcp::metrics::Gauge response_cache_total_;

  mutable std::mutex hooks_mutex_;
  std::unordered_map<std::string, std::unordered_map<std::string, PreUpdateHook>>
      server_name_to_pre_update_hooks_;
};

// Глобальный реестр метрик кэшей (CACHE_METRIC_REGISTRY), автоматически
// регистрируемый в pcp::metrics::MetricsRegistry::instance().
std::shared_ptr<DynamicCollectorRegistry> cache_metric_registry();

// Трекер метрик конкретного кэша (synapse.util.caches.CacheMetric).
class CacheMetric : public std::enable_shared_from_this<CacheMetric> {
 public:
  using SizeProvider = std::function<std::size_t()>;
  using MaxSizeProvider = std::function<std::optional<std::size_t>()>;
  using CollectCallback = std::function<void()>;

  CacheMetric(std::string cache_type,
              std::string cache_name,
              std::string server_name,
              SizeProvider size_provider,
              MaxSizeProvider max_size_provider = nullptr,
              CollectCallback collect_callback = nullptr);
  ~CacheMetric();

  CacheMetric(const CacheMetric&) = delete;
  CacheMetric& operator=(const CacheMetric&) = delete;

  void inc_hits(std::int64_t delta = 1) noexcept {
    hits_.fetch_add(delta, std::memory_order_relaxed);
  }
  void inc_misses(std::int64_t delta = 1) noexcept {
    misses_.fetch_add(delta, std::memory_order_relaxed);
  }
  void inc_evictions(EvictionReason reason, std::int64_t size = 1) noexcept {
    evictions_[static_cast<std::size_t>(reason)].fetch_add(size, std::memory_order_relaxed);
  }

  void inc_memory_usage(std::int64_t memory) noexcept;
  void dec_memory_usage(std::int64_t memory) noexcept;
  void clear_memory_usage() noexcept;

  std::int64_t hits() const noexcept { return hits_.load(std::memory_order_relaxed); }
  std::int64_t misses() const noexcept { return misses_.load(std::memory_order_relaxed); }
  std::int64_t evictions(EvictionReason reason) const noexcept {
    return evictions_[static_cast<std::size_t>(reason)].load(std::memory_order_relaxed);
  }
  std::optional<std::int64_t> memory_usage() const noexcept;

  const std::string& cache_type() const noexcept { return cache_type_; }
  const std::string& cache_name() const noexcept { return cache_name_; }
  const std::string& server_name() const noexcept { return server_name_; }

  std::vector<std::string> describe() const { return {}; }

  // Обновляет значения Prometheus Gauge для данного кэша.
  void collect();

  // Отсоединяет провайдеры и снимает регистрацию в CACHE_METRIC_REGISTRY.
  void detach();

 private:
  std::string cache_type_;
  std::string cache_name_;
  std::string server_name_;
  std::string metric_key_;

  mutable std::mutex lifecycle_mutex_;
  bool detached_ = false;
  SizeProvider size_provider_;
  MaxSizeProvider max_size_provider_;
  CollectCallback collect_callback_;

  std::atomic<std::int64_t> hits_{0};
  std::atomic<std::int64_t> misses_{0};
  std::array<std::atomic<std::int64_t>, 3> evictions_{};
  std::atomic<bool> has_memory_usage_{false};
  std::atomic<std::int64_t> memory_usage_{0};
};

// Регистрирует кэш для сбора метрик (и опционального изменения размера).
std::shared_ptr<CacheMetric> register_cache(
    const std::string& cache_type,
    const std::string& cache_name,
    const std::string& server_name,
    CacheMetric::SizeProvider size_provider,
    CacheMetric::MaxSizeProvider max_size_provider = nullptr,
    CacheMetric::CollectCallback collect_callback = nullptr,
    std::weak_ptr<ResizableCache> resizable_cache = {});

// ============================================================================
// Интернирование строк и словарей событий (intern_string / intern_dict)
// ============================================================================

// Набор общеизвестных ключей Matrix-событий (KNOWN_KEYS).
const std::unordered_set<std::string>& known_event_keys();

// Интернирует ASCII-строку в потокобезопасном пуле строк; для не-ASCII возвращает исходную.
std::string intern_string(const std::string& str);
std::optional<std::string> intern_string(const std::optional<std::string>& str);

// Интернирует известные ключи JSON-объекта и строковые значения полей
// event_id, room_id, sender, user_id, type, state_key.
pcp::Json intern_dict(const pcp::Json& dictionary);

// ============================================================================
// Глобальный список LRU-записей и фоновая очистка по TTL / памяти jemalloc
// (перевод _TimedListNode, GLOBAL_ROOT, _expire_old_entries, setup_expire_lru_cache_entries)
// ============================================================================

struct CacheAutotuneConfig {
  std::size_t max_cache_memory_usage = 0;
  std::size_t target_cache_memory_usage = 0;
  std::int64_t min_cache_ttl_ms = 0;
};

// Включение/проверка глобального списка записей для очистки по времени и памяти.
bool use_global_lru_list() noexcept;
void set_use_global_lru_list(bool enabled) noexcept;

// Узел глобального циклического двусвязного списка записей всех LruCache.
struct GlobalLruNode {
  GlobalLruNode* prev = nullptr;
  GlobalLruNode* next = nullptr;
  std::int64_t last_access_ts_secs = 0;
  std::function<void()> drop_callback;

  bool is_linked() const noexcept { return prev != nullptr && next != nullptr; }
};

// Менеджер глобального списка записей (GLOBAL_ROOT).
class GlobalLruList {
 public:
  static GlobalLruList& instance();

  // Вставляет узел сразу после GLOBAL_ROOT с текущей меткой времени.
  void insert_front(GlobalLruNode* node, std::int64_t now_secs);

  // Перемещает узел в голову списка и обновляет время последнего доступа.
  void move_to_front(GlobalLruNode* node, std::int64_t now_secs);

  // Удаляет узел из глобального списка (идемпотентно).
  void remove(GlobalLruNode* node);

  // Возвращает количество записей в глобальном списке.
  std::size_t size() const;

  // Обходит список от самых старых записей и вытесняет устаревшие/избыточные по памяти.
  // Возвращает число вытесненных записей.
  std::size_t expire_old_entries(
      const std::string& server_name,
      pcp::util::Clock& clock,
      double expiry_seconds,
      const std::optional<CacheAutotuneConfig>& autotune_config = std::nullopt);

 private:
  GlobalLruList();
  ~GlobalLruList() = default;

  GlobalLruList(const GlobalLruList&) = delete;
  GlobalLruList& operator=(const GlobalLruList&) = delete;

  void unlink_locked(GlobalLruNode* node) noexcept;
  void link_after_root_locked(GlobalLruNode* node) noexcept;

  mutable std::mutex mutex_;
  GlobalLruNode root_;
  std::size_t count_ = 0;
};

// Однократный запуск фоновой очистки устаревших записей LRU-кэшей.
std::size_t expire_old_lru_entries(
    const std::string& server_name,
    pcp::util::Clock& clock,
    double expiry_seconds,
    const std::optional<CacheAutotuneConfig>& autotune_config = std::nullopt);

// Запускает периодическую задачу (каждые 30 секунд) для вытеснения записей LRU-кэшей
// по expiry_time_msec и/или cache_autotuning. Возвращает LoopingCall или nullptr.
std::shared_ptr<pcp::util::LoopingCall> setup_expire_lru_cache_entries(
    const std::string& server_name,
    pcp::util::Clock& clock,
    std::optional<std::int64_t> expiry_time_msec,
    std::optional<CacheAutotuneConfig> autotune_config = std::nullopt);

// ============================================================================
// Колбэк инвалидации с поддержкой дедупликации (аналог callbacks в _Node)
// ============================================================================

struct InvalidationCallback {
  std::function<void()> fn;
  // Необязательный идентификатор для дедупликации повторяющихся колбэков.
  std::uintptr_t dedup_id = 0;

  InvalidationCallback() = default;

  InvalidationCallback(std::function<void()> callback, std::uintptr_t id = 0)
      : fn(std::move(callback)), dedup_id(id) {}

  template <typename F>
    requires std::invocable<F&> &&
             (!std::same_as<std::remove_cvref_t<F>, InvalidationCallback>) &&
             (!std::same_as<std::remove_cvref_t<F>, std::function<void()>>)
  InvalidationCallback(F&& callback, std::uintptr_t id = 0)
      : fn(std::forward<F>(callback)), dedup_id(id) {}

  explicit operator bool() const noexcept { return static_cast<bool>(fn); }

  void operator()() const {
    if (fn) {
      fn();
    }
  }
};

// ============================================================================
// LruCache<K, V> — потокобезопасный O(1) LRU-кэш на циклическом двусвязном списке
// (перевод synapse/util/caches/lrucache.py)
// ============================================================================

template <typename K, typename V>
struct LruCacheOptions {
  std::size_t max_size = 1000;
  pcp::util::Clock* clock = nullptr;
  std::string server_name;
  std::optional<std::string> cache_name = std::nullopt;
  std::function<std::size_t(const V&)> size_callback = nullptr;
  std::function<void()> metrics_collection_callback = nullptr;
  bool apply_cache_factor_from_config = true;
  bool prune_unread_entries = true;
  std::function<K(const K&, const V&)> extra_index_cb = nullptr;
};

template <typename K,
          typename V,
          typename Hash = CacheKeyHash<K>,
          typename KeyEqual = std::equal_to<K>>
class LruCache {
 public:
  using KeyType = K;
  using ValueType = V;
  using SizeCallback = std::function<std::size_t(const V&)>;
  using ExtraIndexCallback = std::function<K(const K&, const V&)>;

  explicit LruCache(LruCacheOptions<K, V> options)
      : clock_(options.clock),
        server_name_(std::move(options.server_name)),
        cache_name_(std::move(options.cache_name)),
        apply_cache_factor_from_config_(options.apply_cache_factor_from_config),
        prune_unread_entries_(options.prune_unread_entries),
        size_callback_(std::move(options.size_callback)),
        extra_index_cb_(std::move(options.extra_index_cb)),
        original_max_size_(options.max_size),
        cache_size_factor_(options.apply_cache_factor_from_config
                               ? get_default_cache_factor()
                               : 1.0),
        max_size_(options.apply_cache_factor_from_config
                      ? compute_scaled_size(options.max_size, get_default_cache_factor())
                      : options.max_size),
        lifetime_slot_(std::make_shared<LifetimeSlot>()) {
    init_list_root();

    if (cache_name_.has_value() && !server_name_.empty()) {
      metrics_ = register_cache(
          "lru_cache",
          *cache_name_,
          server_name_,
          [this]() -> std::size_t { return this->len(); },
          [this]() -> std::optional<std::size_t> { return this->max_size(); },
          std::move(options.metrics_collection_callback));

      // Регистрируем изменение размера (внутри может сразу вызваться set_cache_factor).
      resize_guard_ = register_resizable_cache_callback(
          *cache_name_, [this](double factor) { this->set_cache_factor(factor); });
    }
  }

  LruCache(std::size_t max_size,
           pcp::util::Clock& clock,
           std::string server_name,
           std::optional<std::string> cache_name = std::nullopt,
           SizeCallback size_callback = nullptr,
           std::function<void()> metrics_collection_callback = nullptr,
           bool apply_cache_factor_from_config = true,
           bool prune_unread_entries = true,
           ExtraIndexCallback extra_index_cb = nullptr)
      : LruCache(LruCacheOptions<K, V>{
            .max_size = max_size,
            .clock = &clock,
            .server_name = std::move(server_name),
            .cache_name = std::move(cache_name),
            .size_callback = std::move(size_callback),
            .metrics_collection_callback = std::move(metrics_collection_callback),
            .apply_cache_factor_from_config = apply_cache_factor_from_config,
            .prune_unread_entries = prune_unread_entries,
            .extra_index_cb = std::move(extra_index_cb),
        }) {}

  ~LruCache() {
    // 1. Сначала отписываемся от глобальных реестров и блокируем глобальное вытеснение,
    //    чтобы исключить обращения к полям кэша во время разрушения.
    resize_guard_.reset();
    if (metrics_) {
      metrics_->detach();
    }
    {
      std::lock_guard<std::mutex> life_lock(lifetime_slot_->mutex);
      lifetime_slot_->alive = false;
    }

    // 2. Очищаем все узлы, удаляем их из глобального списка и вызываем колбэки
    //    (аналог LruCache.__del__ в lrucache.py).
    try {
      clear();
    } catch (...) {
    }
  }

  LruCache(const LruCache&) = delete;
  LruCache& operator=(const LruCache&) = delete;
  LruCache(LruCache&&) = delete;
  LruCache& operator=(LruCache&&) = delete;

  // Поиск значения по ключу. Возвращает std::nullopt при промахе.
  std::optional<V> get(const K& key,
                       std::span<const InvalidationCallback> callbacks = {},
                       bool update_metrics = true,
                       bool update_last_access = true) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = cache_.find(key);
    if (it != cache_.end()) {
      Node* node = it->second.get();
      if (update_last_access) {
        move_node_to_front_locked(node);
      }
      add_callbacks_to_node(node, callbacks);
      if (update_metrics && metrics_) {
        metrics_->inc_hits();
      }
      return node->value;
    }

    if (update_metrics && metrics_) {
      metrics_->inc_misses();
    }
    return std::nullopt;
  }

  // Поиск с одним колбэком инвалидации.
  std::optional<V> get(const K& key,
                       const InvalidationCallback& callback,
                       bool update_metrics = true,
                       bool update_last_access = true) {
    if (callback) {
      std::array<InvalidationCallback, 1> arr{callback};
      return get(key, arr, update_metrics, update_last_access);
    }
    return get(key, std::span<const InvalidationCallback>{}, update_metrics,
               update_last_access);
  }

  // Поиск со значением по умолчанию при промахе.
  V get_or(const K& key,
           const V& default_value,
           std::span<const InvalidationCallback> callbacks = {},
           bool update_metrics = true,
           bool update_last_access = true) {
    auto found = get(key, callbacks, update_metrics, update_last_access);
    if (found.has_value()) {
      return std::move(*found);
    }
    return default_value;
  }

  // Доступ по ключу с выбросом std::out_of_range при отсутствии (аналог __getitem__).
  V at(const K& key) {
    auto found = get(key);
    if (!found.has_value()) {
      throw std::out_of_range("Key not found in LruCache");
    }
    return std::move(*found);
  }

  // Вставляет или обновляет значение по ключу и вытесняет самые старые записи при превышении max_size.
  void set(const K& key,
           V value,
           std::span<const InvalidationCallback> callbacks = {}) {
    std::vector<InvalidationCallback> pending_callbacks;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      auto it = cache_.find(key);
      if (it != cache_.end()) {
        Node* node = it->second.get();

        // Оптимизация из lrucache.py: проверяем неравенство, только если есть колбэки.
        if (!node->callbacks.empty()) {
          bool changed = true;
          if constexpr (is_deeply_equality_comparable_v<V>) {
            changed = !(value == node->value);
          }
          if (changed) {
            extract_callbacks(node, pending_callbacks);
          }
        }

        if (size_callback_) {
          const std::size_t old_sz = size_callback_(node->value);
          const std::size_t new_sz = size_callback_(value);
          cached_cache_len_ = (cached_cache_len_ >= old_sz)
                                  ? (cached_cache_len_ - old_sz + new_sz)
                                  : new_sz;
        }

        if (extra_index_cb_) {
          const K old_idx = extra_index_cb_(node->key, node->value);
          const K new_idx = extra_index_cb_(node->key, value);
          if (!key_equal_(old_idx, new_idx)) {
            remove_from_extra_index_locked(old_idx, node->key);
            extra_index_[new_idx].insert(node->key);
          }
        }

        if (track_memory_usage() && metrics_) {
          const std::size_t old_mem = node->memory;
          node->value = std::move(value);
          node->memory = compute_node_memory_locked(node);
          if (node->memory >= old_mem) {
            metrics_->inc_memory_usage(static_cast<std::int64_t>(node->memory - old_mem));
          } else {
            metrics_->dec_memory_usage(static_cast<std::int64_t>(old_mem - node->memory));
          }
        } else {
          node->value = std::move(value);
        }

        add_callbacks_to_node(node, callbacks);
        move_node_to_front_locked(node);
      } else {
        add_node_locked(key, std::move(value), callbacks);
      }

      evict_locked(pending_callbacks);
    }
    run_callbacks(pending_callbacks);
  }

  void set(const K& key, V value, const InvalidationCallback& callback) {
    if (callback) {
      std::array<InvalidationCallback, 1> arr{callback};
      set(key, std::move(value), arr);
    } else {
      set(key, std::move(value), std::span<const InvalidationCallback>{});
    }
  }

  // Предзаполнение кэша значением (аналог prefill).
  void prefill(const K& key,
               V value,
               std::span<const InvalidationCallback> callbacks = {}) {
    set(key, std::move(value), callbacks);
  }

  void prefill(const K& key, V value, const InvalidationCallback& callback) {
    set(key, std::move(value), callback);
  }

  // Возвращает существующее значение или вставляет и возвращает value (аналог setdefault).
  V setdefault(const K& key, V value) {
    std::vector<InvalidationCallback> pending_callbacks;
    V result = [&]() -> V {
      std::lock_guard<std::mutex> lock(mutex_);
      auto it = cache_.find(key);
      if (it != cache_.end()) {
        return it->second->value;
      }
      V copy = value;
      add_node_locked(key, std::move(value), {});
      evict_locked(pending_callbacks);
      return copy;
    }();
    run_callbacks(pending_callbacks);
    return result;
  }

  V set_default(const K& key, V value) { return setdefault(key, std::move(value)); }

  // Удаляет и возвращает значение по ключу (учитывает причину EvictionReason::Invalidation).
  std::optional<V> pop(const K& key) {
    std::vector<InvalidationCallback> pending_callbacks;
    std::optional<V> result;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      auto it = cache_.find(key);
      if (it != cache_.end()) {
        std::unique_ptr<Node> owned = std::move(it->second);
        cache_.erase(it);
        const std::size_t evicted_len = delete_node_locked(owned.get(), pending_callbacks);
        if (metrics_) {
          metrics_->inc_evictions(EvictionReason::Invalidation,
                                  static_cast<std::int64_t>(evicted_len));
        }
        result = std::move(owned->value);
      }
    }
    run_callbacks(pending_callbacks);
    return result;
  }

  V pop_or(const K& key, const V& default_value) {
    auto removed = pop(key);
    if (removed.has_value()) {
      return std::move(*removed);
    }
    return default_value;
  }

  // Удаляет запись по ключу (для совместимости API с древовидным LruCache).
  void del_multi(const K& key) {
    std::vector<InvalidationCallback> pending_callbacks;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      auto it = cache_.find(key);
      if (it != cache_.end()) {
        std::unique_ptr<Node> owned = std::move(it->second);
        cache_.erase(it);
        delete_node_locked(owned.get(), pending_callbacks);
      }
    }
    run_callbacks(pending_callbacks);
  }

  // Инвалидация по ключу (соответствует self.invalidate = cache_del_multi в lrucache.py).
  void invalidate(const K& key) { del_multi(key); }

  // Полная инвалидация кэша (псевдоним clear()).
  void invalidate_all() { clear(); }

  // Полная очистка кэша с вызовом всех колбэков инвалидации.
  void clear() {
    std::vector<InvalidationCallback> pending_callbacks;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      for (auto& entry : cache_) {
        extract_callbacks(entry.second.get(), pending_callbacks);
        drop_node_from_lists_locked(entry.second.get());
      }
      cache_.clear();
      cached_cache_len_ = 0;
      extra_index_.clear();
      if (track_memory_usage() && metrics_) {
        metrics_->clear_memory_usage();
      }
    }
    run_callbacks(pending_callbacks);
  }

  // Проверяет наличие ключа без обновления LRU-порядка и метрик.
  bool contains(const K& key) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return cache_.find(key) != cache_.end();
  }

  // Инвалидирует все записи, соответствующие вторичному индексу extra_index_cb.
  void invalidate_on_extra_index(const K& index_key) {
    if (!extra_index_cb_) {
      throw std::logic_error(
          "invalidate_on_extra_index called without extra_index_cb configured");
    }

    std::vector<InvalidationCallback> pending_callbacks;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      auto idx_it = extra_index_.find(index_key);
      if (idx_it == extra_index_.end()) {
        return;
      }
      std::unordered_set<K, Hash, KeyEqual> keys = std::move(idx_it->second);
      extra_index_.erase(idx_it);

      for (const auto& key : keys) {
        auto it = cache_.find(key);
        if (it == cache_.end()) {
          continue;
        }
        std::unique_ptr<Node> owned = std::move(it->second);
        cache_.erase(it);
        const std::size_t evicted_len = delete_node_locked(owned.get(), pending_callbacks);
        if (metrics_) {
          metrics_->inc_evictions(EvictionReason::Invalidation,
                                  static_cast<std::int64_t>(evicted_len));
        }
      }
    }
    run_callbacks(pending_callbacks);
  }

  // Изменяет индивидуальный коэффициент размера кэша и вытесняет лишние записи.
  bool set_cache_factor(double factor) {
    if (!apply_cache_factor_from_config_) {
      return false;
    }

    std::vector<InvalidationCallback> pending_callbacks;
    bool changed = false;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      const std::size_t new_size = compute_scaled_size(original_max_size_, factor);
      cache_size_factor_ = factor;
      if (new_size != max_size_) {
        max_size_ = new_size;
        changed = true;
        evict_locked(pending_callbacks);
      }
    }
    run_callbacks(pending_callbacks);
    return changed;
  }

  std::size_t len() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return cache_len_locked();
  }

  std::size_t size() const { return len(); }
  bool empty() const { return len() == 0; }

  std::size_t max_size() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return max_size_;
  }

  std::size_t original_max_size() const noexcept { return original_max_size_; }

  double cache_size_factor() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return cache_size_factor_;
  }

  const std::optional<std::string>& cache_name() const noexcept { return cache_name_; }
  const std::string& server_name() const noexcept { return server_name_; }
  std::shared_ptr<CacheMetric> metrics() const noexcept { return metrics_; }

 private:
  struct LocalLink {
    LocalLink* prev = nullptr;
    LocalLink* next = nullptr;
  };

  struct Node : LocalLink {
    std::uint64_t node_id = 0;
    K key;
    V value;
    std::vector<InvalidationCallback> callbacks;
    std::size_t memory = 0;
    std::unique_ptr<GlobalLruNode> global_node;

    Node(std::uint64_t id, K k, V v)
        : node_id(id), key(std::move(k)), value(std::move(v)) {}
  };

  static std::size_t compute_scaled_size(std::size_t base, double factor) noexcept {
    if (factor <= 0.0) {
      return 0;
    }
    return static_cast<std::size_t>(static_cast<double>(base) * factor);
  }

  std::int64_t current_time_secs() const noexcept {
    if (clock_ != nullptr) {
      return static_cast<std::int64_t>(clock_->time());
    }
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::seconds>(now).count();
  }

  void init_list_root() noexcept {
    list_root_.prev = &list_root_;
    list_root_.next = &list_root_;
  }

  void link_after_root_locked(LocalLink* node) noexcept {
    LocalLink* first = list_root_.next;
    node->prev = &list_root_;
    node->next = first;
    list_root_.next = node;
    first->prev = node;
  }

  void unlink_local_locked(LocalLink* node) noexcept {
    if (node->prev == nullptr || node->next == nullptr) {
      return;
    }
    node->prev->next = node->next;
    node->next->prev = node->prev;
    node->prev = nullptr;
    node->next = nullptr;
  }

  std::size_t cache_len_locked() const noexcept {
    if (size_callback_) {
      return cached_cache_len_;
    }
    return cache_.size();
  }

  static void add_callbacks_to_node(Node* node,
                                    std::span<const InvalidationCallback> callbacks) {
    if (callbacks.empty()) {
      return;
    }
    for (const auto& cb : callbacks) {
      if (!cb) {
        continue;
      }
      if (cb.dedup_id != 0) {
        bool duplicate = false;
        for (const auto& existing : node->callbacks) {
          if (existing.dedup_id == cb.dedup_id) {
            duplicate = true;
            break;
          }
        }
        if (duplicate) {
          continue;
        }
      }
      node->callbacks.push_back(cb);
    }
  }

  static void extract_callbacks(Node* node,
                                std::vector<InvalidationCallback>& out_callbacks) {
    if (node->callbacks.empty()) {
      return;
    }
    out_callbacks.insert(out_callbacks.end(),
                         std::make_move_iterator(node->callbacks.begin()),
                         std::make_move_iterator(node->callbacks.end()));
    node->callbacks.clear();
  }

  static void run_callbacks(const std::vector<InvalidationCallback>& callbacks) {
    for (const auto& cb : callbacks) {
      if (cb) {
        cb();
      }
    }
  }

  std::size_t compute_node_memory_locked(const Node* node) const {
    std::size_t mem = sizeof(Node) + estimate_memory_usage(node->key) +
                      estimate_memory_usage(node->value) +
                      node->callbacks.capacity() * sizeof(InvalidationCallback);
    if (node->global_node) {
      mem += sizeof(GlobalLruNode);
    }
    return mem;
  }

  void drop_node_from_lists_locked(Node* node) {
    unlink_local_locked(node);
    if (node->global_node) {
      GlobalLruList::instance().remove(node->global_node.get());
      node->global_node.reset();
    }
  }

  void move_node_to_front_locked(Node* node) {
    if (list_root_.next != node) {
      unlink_local_locked(node);
      link_after_root_locked(node);
    }
    if (node->global_node) {
      GlobalLruList::instance().move_to_front(node->global_node.get(), current_time_secs());
    }
  }

  void drop_entry_from_global_expiry(const K& key, std::uint64_t expected_node_id) {
    std::vector<InvalidationCallback> pending_callbacks;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      auto it = cache_.find(key);
      if (it == cache_.end() || it->second->node_id != expected_node_id) {
        return;
      }
      std::unique_ptr<Node> owned = std::move(it->second);
      cache_.erase(it);
      const std::size_t evicted_len = delete_node_locked(owned.get(), pending_callbacks);
      if (metrics_) {
        metrics_->inc_evictions(EvictionReason::Time,
                                static_cast<std::int64_t>(evicted_len));
      }
    }
    run_callbacks(pending_callbacks);
  }

  void add_node_locked(const K& key,
                       V value,
                       std::span<const InvalidationCallback> callbacks) {
    const std::uint64_t id = ++next_node_id_;
    auto node = std::make_unique<Node>(id, key, std::move(value));
    Node* raw = node.get();

    link_after_root_locked(raw);
    add_callbacks_to_node(raw, callbacks);

    if (use_global_lru_list() && prune_unread_entries_) {
      raw->global_node = std::make_unique<GlobalLruNode>();
      std::weak_ptr<LifetimeSlot> weak_slot = lifetime_slot_;
      raw->global_node->drop_callback = [this, weak_slot, key_copy = key, id]() {
        if (auto slot = weak_slot.lock()) {
          std::lock_guard<std::mutex> life_lock(slot->mutex);
          if (slot->alive) {
            this->drop_entry_from_global_expiry(key_copy, id);
          }
        }
      };
      GlobalLruList::instance().insert_front(raw->global_node.get(), current_time_secs());
    }

    if (size_callback_) {
      cached_cache_len_ += size_callback_(raw->value);
    }

    if (extra_index_cb_) {
      K index_key = extra_index_cb_(raw->key, raw->value);
      extra_index_[std::move(index_key)].insert(raw->key);
    }

    if (track_memory_usage() && metrics_) {
      raw->memory = compute_node_memory_locked(raw);
      metrics_->inc_memory_usage(static_cast<std::int64_t>(raw->memory));
    }

    cache_.emplace(key, std::move(node));
  }

  void remove_from_extra_index_locked(const K& index_key, const K& entry_key) {
    auto idx_it = extra_index_.find(index_key);
    if (idx_it != extra_index_.end()) {
      idx_it->second.erase(entry_key);
      if (idx_it->second.empty()) {
        extra_index_.erase(idx_it);
      }
    }
  }

  std::size_t delete_node_locked(Node* node,
                                 std::vector<InvalidationCallback>& pending_callbacks) {
    drop_node_from_lists_locked(node);

    std::size_t deleted_len = 1;
    if (size_callback_) {
      deleted_len = size_callback_(node->value);
      cached_cache_len_ =
          (cached_cache_len_ >= deleted_len) ? (cached_cache_len_ - deleted_len) : 0;
    }

    extract_callbacks(node, pending_callbacks);

    if (extra_index_cb_) {
      const K index_key = extra_index_cb_(node->key, node->value);
      remove_from_extra_index_locked(index_key, node->key);
    }

    if (track_memory_usage() && metrics_) {
      metrics_->dec_memory_usage(static_cast<std::int64_t>(node->memory));
    }

    return deleted_len;
  }

  void evict_locked(std::vector<InvalidationCallback>& pending_callbacks) {
    while (cache_len_locked() > max_size_ && list_root_.prev != &list_root_) {
      Node* oldest = static_cast<Node*>(list_root_.prev);
      auto it = cache_.find(oldest->key);
      if (it == cache_.end()) {
        drop_node_from_lists_locked(oldest);
        break;
      }
      std::unique_ptr<Node> owned = std::move(it->second);
      cache_.erase(it);
      const std::size_t evicted_len = delete_node_locked(owned.get(), pending_callbacks);
      if (metrics_) {
        metrics_->inc_evictions(EvictionReason::Size,
                                static_cast<std::int64_t>(evicted_len));
      }
    }
  }

  pcp::util::Clock* clock_ = nullptr;
  std::string server_name_;
  std::optional<std::string> cache_name_;
  bool apply_cache_factor_from_config_ = true;
  bool prune_unread_entries_ = true;
  SizeCallback size_callback_;
  ExtraIndexCallback extra_index_cb_;
  KeyEqual key_equal_{};

  std::size_t original_max_size_ = 0;
  double cache_size_factor_ = 1.0;
  std::size_t max_size_ = 0;
  std::size_t cached_cache_len_ = 0;
  std::uint64_t next_node_id_ = 0;

  mutable std::mutex mutex_;
  LocalLink list_root_;
  std::unordered_map<K, std::unique_ptr<Node>, Hash, KeyEqual> cache_;
  std::unordered_map<K, std::unordered_set<K, Hash, KeyEqual>, Hash, KeyEqual> extra_index_;

  struct LifetimeSlot {
    std::mutex mutex;
    bool alive = true;
  };

  std::shared_ptr<LifetimeSlot> lifetime_slot_;
  std::shared_ptr<CacheMetric> metrics_;
  ResizableCacheGuard resize_guard_;
};

// ============================================================================
// AsyncLruCache<K, V> — асинхронная обёртка с расширяемыми хуками внешнего кэша
// (перевод AsyncLruCache из synapse/util/caches/lrucache.py)
// ============================================================================

template <typename K,
          typename V,
          typename Hash = CacheKeyHash<K>,
          typename KeyEqual = std::equal_to<K>>
class AsyncLruCache {
 public:
  explicit AsyncLruCache(LruCacheOptions<K, V> options)
      : lru_cache_(std::move(options)) {}

  virtual ~AsyncLruCache() = default;

  virtual std::optional<V> get(const K& key, bool update_metrics = true) {
    return lru_cache_.get(key, std::span<const InvalidationCallback>{}, update_metrics);
  }

  virtual std::optional<V> get_external(const K& key, bool update_metrics = true) {
    return std::nullopt;
  }

  std::optional<V> get_local(const K& key, bool update_metrics = true) {
    return lru_cache_.get(key, std::span<const InvalidationCallback>{}, update_metrics);
  }

  virtual void set(const K& key, const V& value) {
    // Сначала локальный кэш, затем внешний (как в lrucache.py).
    set_local(key, value);
    set_external(key, value);
  }

  virtual void set_external(const K& key, const V& value) {}

  void set_local(const K& key, V value) { lru_cache_.set(key, std::move(value)); }

  virtual void invalidate(const K& key) { lru_cache_.invalidate(key); }

  void invalidate_on_extra_index_local(const K& index_key) {
    lru_cache_.invalidate_on_extra_index(index_key);
  }

  void invalidate_local(const K& key) { lru_cache_.invalidate(key); }

  virtual bool contains(const K& key) const { return lru_cache_.contains(key); }

  void clear() { lru_cache_.clear(); }

  LruCache<K, V, Hash, KeyEqual>& local_cache() noexcept { return lru_cache_; }
  const LruCache<K, V, Hash, KeyEqual>& local_cache() const noexcept { return lru_cache_; }

 protected:
  LruCache<K, V, Hash, KeyEqual> lru_cache_;
};

// Предварительные объявления явных инстанциаций для наиболее частых типов Synapse.
extern template class LruCache<std::string, std::string>;
extern template class LruCache<std::string, pcp::Json>;
extern template class LruCache<std::string, std::int64_t>;
extern template class LruCache<std::int64_t, std::string>;

}  // namespace pcp::util::caches
