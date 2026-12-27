#pragma once

#include "pcp/pch.hpp"

#include "pcp/logging/context.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/util/caches/lrucache.hpp"
#include "pcp/util/caches/specialized_caches.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"
#include "pcp/util/system_utils.hpp"
#include "pcp/util/wheel_timer.hpp"

#include <concepts>
#include <exception>
#include <span>
#include <type_traits>

namespace pcp::util::caches {

// Prometheus Gauge `synapse_util_caches_cache_pending` (deferred_cache.py).
pcp::metrics::Gauge& cache_pending_metric();

namespace detail {

// Внутренний тип хранения значения для поддержки void в ObservableDeferred / CachedCall.
template <typename T>
struct DeferredStorage {
  using Type = T;
};

template <>
struct DeferredStorage<void> {
  using Type = std::monostate;
};

template <typename T>
using DeferredStorageT = typename DeferredStorage<T>::Type;

// Логирование событий ResponseCache (response_cache.py).
void log_response_cache_miss(const std::string& cache_name, const std::string& key_repr);
void log_response_cache_hit(const std::string& cache_name,
                            const std::string& key_repr,
                            bool completed);

// Строковое представление ключа для логов и реестра CacheContext.
template <typename K>
std::string format_cache_key(const K& key) {
  if constexpr (std::is_same_v<std::remove_cvref_t<K>, std::string>) {
    return key;
  } else if constexpr (std::is_same_v<std::remove_cvref_t<K>, std::string_view>) {
    return std::string(key);
  } else if constexpr (std::is_arithmetic_v<std::remove_cvref_t<K>>) {
    return std::to_string(key);
  } else if constexpr (requires(std::ostream& os, const K& k) { os << k; }) {
    std::ostringstream oss;
    oss << key;
    return oss.str();
  } else {
    return "#" + std::to_string(CacheKeyHash<std::remove_cvref_t<K>>{}(key));
  }
}

}  // namespace detail

// ============================================================================
// ObservableDeferred<T> & ObserverDeferred<T>
// (точный перевод ObservableDeferred из synapse/util/async_helpers.py)
// ============================================================================

template <typename T>
class ObservableDeferred;

template <typename T>
class ObserverDeferred {
 public:
  using StorageT = detail::DeferredStorageT<T>;

  ObserverDeferred() : state_(std::make_shared<ObserverState>()) {}

  // Создаёт немедленно завершённый успешный ObserverDeferred (аналог defer.succeed).
  static ObserverDeferred<T> succeed(StorageT value)
    requires(!std::is_void_v<T>)
  {
    auto st = std::make_shared<ObserverState>();
    st->resolved = true;
    st->value = std::move(value);
    return ObserverDeferred<T>(std::move(st), {});
  }

  static ObserverDeferred<T> succeed()
    requires(std::is_void_v<T>)
  {
    auto st = std::make_shared<ObserverState>();
    st->resolved = true;
    st->value = std::monostate{};
    return ObserverDeferred<T>(std::move(st), {});
  }

  // Создаёт немедленно завершённый ошибочный ObserverDeferred (аналог defer.fail).
  static ObserverDeferred<T> fail(std::exception_ptr ex) {
    auto st = std::make_shared<ObserverState>();
    st->resolved = true;
    st->error = std::move(ex);
    return ObserverDeferred<T>(std::move(st), {});
  }

  // Проверяет, получен ли уже результат (или произошла отмена).
  bool called() const noexcept {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->resolved || state_->cancelled;
  }

  bool is_ready() const noexcept { return called(); }

  bool is_cancelled() const noexcept {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->cancelled;
  }

  // Отменяет только данного наблюдателя, не отменяя исходный ObservableDeferred.
  void cancel() {
    std::vector<std::function<void(std::exception_ptr)>> errbacks;
    std::function<void()> on_cancel_detach;
    {
      std::lock_guard<std::mutex> lock(state_->mutex);
      if (state_->resolved || state_->cancelled) {
        return;
      }
      state_->cancelled = true;
      state_->error = std::make_exception_ptr(pcp::util::CancelledError());
      errbacks.swap(state_->errbacks);
      state_->callbacks.clear();
      on_cancel_detach = std::move(on_cancel_detach_);
    }
    state_->cv.notify_all();

    if (on_cancel_detach) {
      on_cancel_detach();
    }

    const std::exception_ptr cancel_ex =
        std::make_exception_ptr(pcp::util::CancelledError());
    for (const auto& eb : errbacks) {
      if (eb) {
        try {
          eb(cancel_ex);
        } catch (...) {
        }
      }
    }
  }

  // Регистрирует колбэк успешного завершения.
  void add_callback(std::function<void(const StorageT&)> cb) {
    if (!cb) {
      return;
    }
    std::optional<StorageT> immediate_value;
    {
      std::lock_guard<std::mutex> lock(state_->mutex);
      if (state_->resolved && !state_->error) {
        immediate_value = state_->value;
      } else if (!state_->resolved && !state_->cancelled) {
        state_->callbacks.push_back(std::move(cb));
        return;
      } else {
        return;
      }
    }
    if (immediate_value.has_value()) {
      cb(*immediate_value);
    }
  }

  // Регистрирует обработчик ошибки/отмены.
  void add_errback(std::function<void(std::exception_ptr)> eb) {
    if (!eb) {
      return;
    }
    std::exception_ptr immediate_err;
    {
      std::lock_guard<std::mutex> lock(state_->mutex);
      if ((state_->resolved || state_->cancelled) && state_->error) {
        immediate_err = state_->error;
      } else if (!state_->resolved && !state_->cancelled) {
        state_->errbacks.push_back(std::move(eb));
        return;
      } else {
        return;
      }
    }
    if (immediate_err) {
      eb(immediate_err);
    }
  }

  // Блокирующе ожидает результат с поддержкой CancellationToken и правил logcontext.
  T get(const pcp::util::CancellationToken& cancel_token =
            pcp::util::CancellationToken::none()) {
    if (cancel_token.is_cancelled()) {
      cancel();
      throw pcp::util::CancelledError(cancel_token.reason());
    }

    pcp::util::CancellationCallbackGuard cancel_guard;
    if (cancel_token.can_be_cancelled()) {
      auto st = state_;
      auto detach_fn = on_cancel_detach_;
      cancel_guard = cancel_token.on_cancel_scoped([st, detach_fn]() {
        ObserverDeferred<T> tmp(st, detach_fn);
        tmp.cancel();
      });
    }

    bool need_wait = false;
    {
      std::lock_guard<std::mutex> lock(state_->mutex);
      need_wait = !(state_->resolved || state_->cancelled);
    }

    if (need_wait) {
      pcp::logging::yield_context_around([&]() {
        std::unique_lock<std::mutex> lock(state_->mutex);
        state_->cv.wait(lock, [&]() { return state_->resolved || state_->cancelled; });
      });
    }

    std::lock_guard<std::mutex> lock(state_->mutex);
    if (state_->cancelled) {
      throw pcp::util::CancelledError();
    }
    if (state_->error) {
      std::rethrow_exception(state_->error);
    }
    if constexpr (!std::is_void_v<T>) {
      return *state_->value;
    }
  }

 private:
  friend class ObservableDeferred<T>;

  struct ObserverState {
    mutable std::mutex mutex;
    std::condition_variable cv;
    bool resolved = false;
    bool cancelled = false;
    std::optional<StorageT> value;
    std::exception_ptr error;
    std::vector<std::function<void(const StorageT&)>> callbacks;
    std::vector<std::function<void(std::exception_ptr)>> errbacks;
  };

  ObserverDeferred(std::shared_ptr<ObserverState> state,
                   std::function<void()> on_cancel_detach)
      : state_(std::move(state)), on_cancel_detach_(std::move(on_cancel_detach)) {}

  static void resolve_state_with_value(const std::shared_ptr<ObserverState>& st,
                                       const StorageT& val) {
    std::vector<std::function<void(const StorageT&)>> cbs;
    {
      std::lock_guard<std::mutex> lock(st->mutex);
      if (st->resolved || st->cancelled) {
        return;
      }
      st->resolved = true;
      st->value = val;
      cbs.swap(st->callbacks);
      st->errbacks.clear();
    }
    st->cv.notify_all();
    for (const auto& cb : cbs) {
      if (cb) {
        try {
          cb(val);
        } catch (const pcp::util::CancelledError&) {
        } catch (const std::exception& ex) {
          pcp::logging::get_logger("synapse.util.async_helpers")
              ->warningf("Observer threw an exception on callback, ignoring: %s",
                         ex.what());
        } catch (...) {
        }
      }
    }
  }

  static void resolve_state_with_error(const std::shared_ptr<ObserverState>& st,
                                       std::exception_ptr ex) {
    std::vector<std::function<void(std::exception_ptr)>> ebs;
    {
      std::lock_guard<std::mutex> lock(st->mutex);
      if (st->resolved || st->cancelled) {
        return;
      }
      st->resolved = true;
      st->error = ex;
      ebs.swap(st->errbacks);
      st->callbacks.clear();
    }
    st->cv.notify_all();
    for (const auto& eb : ebs) {
      if (eb) {
        try {
          eb(ex);
        } catch (const pcp::util::CancelledError&) {
        } catch (const std::exception& inner) {
          pcp::logging::get_logger("synapse.util.async_helpers")
              ->warningf("Observer threw an exception on errback, ignoring: %s",
                         inner.what());
        } catch (...) {
        }
      }
    }
  }

  std::shared_ptr<ObserverState> state_;
  std::function<void()> on_cancel_detach_;
};

template <typename T>
class ObservableDeferred : public std::enable_shared_from_this<ObservableDeferred<T>> {
 public:
  using StorageT = detail::DeferredStorageT<T>;
  using ObserverState = typename ObserverDeferred<T>::ObserverState;

  explicit ObservableDeferred(bool consume_errors = false,
                              std::function<void()> canceller = nullptr)
      : consume_errors_(consume_errors), canceller_(std::move(canceller)) {}

  static std::shared_ptr<ObservableDeferred<T>> create(
      bool consume_errors = false, std::function<void()> canceller = nullptr) {
    return std::make_shared<ObservableDeferred<T>>(consume_errors, std::move(canceller));
  }

  static std::shared_ptr<ObservableDeferred<T>> succeed(StorageT value)
    requires(!std::is_void_v<T>)
  {
    auto d = create();
    d->callback(std::move(value));
    return d;
  }

  static std::shared_ptr<ObservableDeferred<T>> succeed()
    requires(std::is_void_v<T>)
  {
    auto d = create();
    d->callback();
    return d;
  }

  static std::shared_ptr<ObservableDeferred<T>> fail(std::exception_ptr ex) {
    auto d = create();
    d->errback(std::move(ex));
    return d;
  }

  // Завершает операцию успешно и оповещает всех наблюдателей и колбэки.
  void callback(StorageT value)
    requires(!std::is_void_v<T>)
  {
    resolve_value_impl(std::move(value));
  }

  void callback()
    requires(std::is_void_v<T>)
  {
    resolve_value_impl(std::monostate{});
  }

  // Завершает операцию с исключением и оповещает всех наблюдателей и errback-и.
  void errback(std::exception_ptr ex) {
    std::vector<std::shared_ptr<ObserverState>> obs;
    std::vector<std::function<void(std::exception_ptr)>> ebs;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      if (status_ != Status::Pending) {
        return;
      }
      status_ = Status::Failed;
      error_ = ex;
      obs.swap(observers_);
      ebs.swap(errbacks_);
      callbacks_.clear();
    }
    cv_.notify_all();

    // Сначала выполняем прямые errback-и (например, удаление pending/response записи
    // из кэша), а затем будим ожидающих наблюдателей.
    for (const auto& eb : ebs) {
      if (eb) {
        try {
          eb(ex);
        } catch (...) {
        }
      }
    }
    for (const auto& o : obs) {
      ObserverDeferred<T>::resolve_state_with_error(o, ex);
    }
  }

  // Создаёт нового независимого наблюдателя (аналог ObservableDeferred.observe).
  ObserverDeferred<T> observe() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (status_ == Status::Succeeded) {
      if constexpr (std::is_void_v<T>) {
        return ObserverDeferred<T>::succeed();
      } else {
        return ObserverDeferred<T>::succeed(*value_);
      }
    }
    if (status_ == Status::Failed) {
      return ObserverDeferred<T>::fail(error_);
    }

    auto obs_state = std::make_shared<ObserverState>();
    observers_.push_back(obs_state);

    std::weak_ptr<ObservableDeferred<T>> weak_self = this->weak_from_this();
    std::weak_ptr<ObserverState> weak_obs = obs_state;
    return ObserverDeferred<T>(obs_state, [weak_self, weak_obs]() {
      if (auto self = weak_self.lock()) {
        if (auto locked_obs = weak_obs.lock()) {
          self->remove_observer(locked_obs);
        }
      }
    });
  }

  // Регистрирует прямой колбэк успешного завершения (выполняется в порядке добавления).
  void add_callback(std::function<void(const StorageT&)> cb) {
    if (!cb) {
      return;
    }
    std::optional<StorageT> immediate_value;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      if (status_ == Status::Pending) {
        callbacks_.push_back(std::move(cb));
        return;
      }
      if (status_ == Status::Succeeded) {
        immediate_value = value_;
      }
    }
    if (immediate_value.has_value()) {
      cb(*immediate_value);
    }
  }

  // Регистрирует прямой обработчик ошибки.
  void add_errback(std::function<void(std::exception_ptr)> eb) {
    if (!eb) {
      return;
    }
    std::exception_ptr immediate_err;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      if (status_ == Status::Pending) {
        errbacks_.push_back(std::move(eb));
        return;
      }
      if (status_ == Status::Failed) {
        immediate_err = error_;
      }
    }
    if (immediate_err) {
      eb(immediate_err);
    }
  }

  // Отменяет базовую операцию (вызывается, например, при pruning в ResponseCache).
  void cancel() {
    std::function<void()> cancel_fn;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      if (status_ != Status::Pending) {
        return;
      }
      cancel_fn = canceller_;
    }
    if (cancel_fn) {
      cancel_fn();
    }
    errback(std::make_exception_ptr(pcp::util::CancelledError()));
  }

  // Ожидает завершения базовой операции БЕЗ регистрации наблюдателя
  // (используется в ResponseCache::wrap при отмене инициатора).
  void wait_without_observing() const {
    bool pending = false;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      pending = (status_ == Status::Pending);
    }
    if (!pending) {
      return;
    }
    pcp::logging::yield_context_around([&]() {
      std::unique_lock<std::mutex> lock(mutex_);
      cv_.wait(lock, [&]() { return status_ != Status::Pending; });
    });
  }

  bool has_observers() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return !observers_.empty();
  }

  std::size_t observer_count() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return observers_.size();
  }

  bool has_called() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return status_ != Status::Pending;
  }

  bool has_succeeded() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return status_ == Status::Succeeded;
  }

  bool consume_errors() const noexcept { return consume_errors_; }

  T get_result() const {
    std::lock_guard<std::mutex> lock(mutex_);
    if (status_ == Status::Pending) {
      throw std::logic_error("ObservableDeferred has no result yet");
    }
    if (status_ == Status::Failed) {
      std::rethrow_exception(error_);
    }
    if constexpr (!std::is_void_v<T>) {
      return *value_;
    }
  }

 private:
  enum class Status : std::uint8_t { Pending, Succeeded, Failed };

  void resolve_value_impl(StorageT value) {
    std::vector<std::shared_ptr<ObserverState>> obs;
    std::vector<std::function<void(const StorageT&)>> cbs;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      if (status_ != Status::Pending) {
        return;
      }
      status_ = Status::Succeeded;
      value_ = std::move(value);
      obs.swap(observers_);
      cbs.swap(callbacks_);
      errbacks_.clear();
    }
    cv_.notify_all();

    // Сначала выполняем прямые callback-и (например, перенос результата в LruCache
    // или постановку таймера в ResponseCache), а затем будим наблюдателей.
    const StorageT& stored = *value_;
    for (const auto& cb : cbs) {
      if (cb) {
        try {
          cb(stored);
        } catch (...) {
        }
      }
    }
    for (const auto& o : obs) {
      ObserverDeferred<T>::resolve_state_with_value(o, stored);
    }
  }

  void remove_observer(const std::shared_ptr<ObserverState>& obs) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (status_ != Status::Pending) {
      return;
    }
    std::erase(observers_, obs);
  }

  bool consume_errors_ = false;
  std::function<void()> canceller_;

  mutable std::mutex mutex_;
  mutable std::condition_variable cv_;
  Status status_ = Status::Pending;
  std::optional<StorageT> value_;
  std::exception_ptr error_;
  std::vector<std::shared_ptr<ObserverState>> observers_;
  std::vector<std::function<void(const StorageT&)>> callbacks_;
  std::vector<std::function<void(std::exception_ptr)>> errbacks_;
};

// ============================================================================
// DeferredCache<K, V> — асинхронный кэш с дедупликацией in-flight запросов,
// инвалидацией по последовательности и поддержкой массовой загрузки (bulk)
// (точный перевод synapse/util/caches/deferred_cache.py)
// ============================================================================

template <typename K, typename V>
class CacheEntry {
 public:
  virtual ~CacheEntry() = default;

  // Возвращает наблюдателя для получения значения по ключу key.
  virtual ObserverDeferred<V> deferred(const K& key) = 0;

  // Регистрирует колбэк, вызываемый при инвалидации записи.
  virtual void add_invalidation_callback(const K& key,
                                         const InvalidationCallback& callback) = 0;

  // Возвращает все зарегистрированные колбэки инвалидации для данного ключа.
  virtual std::vector<InvalidationCallback> get_invalidation_callbacks(
      const K& key) const = 0;
};

template <typename K, typename V>
class CacheEntrySingle : public CacheEntry<K, V> {
 public:
  explicit CacheEntrySingle(std::shared_ptr<ObservableDeferred<V>> deferred)
      : deferred_(std::move(deferred)) {}

  ObserverDeferred<V> deferred(const K& key) override { return deferred_->observe(); }

  void add_invalidation_callback(const K& key,
                                 const InvalidationCallback& callback) override {
    if (!callback) {
      return;
    }
    std::lock_guard<std::mutex> lock(cb_mutex_);
    if (callback.dedup_id != 0) {
      for (const auto& existing : callbacks_) {
        if (existing.dedup_id == callback.dedup_id) {
          return;
        }
      }
    }
    callbacks_.push_back(callback);
  }

  std::vector<InvalidationCallback> get_invalidation_callbacks(
      const K& key) const override {
    std::lock_guard<std::mutex> lock(cb_mutex_);
    return callbacks_;
  }

  const std::shared_ptr<ObservableDeferred<V>>& observable() const noexcept {
    return deferred_;
  }

 private:
  std::shared_ptr<ObservableDeferred<V>> deferred_;
  mutable std::mutex cb_mutex_;
  std::vector<InvalidationCallback> callbacks_;
};

template <typename K,
          typename V,
          typename Hash = CacheKeyHash<K>,
          typename KeyEqual = std::equal_to<K>>
class DeferredCache;

template <typename K,
          typename V,
          typename Hash = CacheKeyHash<K>,
          typename KeyEqual = std::equal_to<K>>
class CacheMultipleEntries
    : public CacheEntry<K, V>,
      public std::enable_shared_from_this<CacheMultipleEntries<K, V, Hash, KeyEqual>> {
 public:
  using ResultMap = std::unordered_map<K, V, Hash, KeyEqual>;

  CacheMultipleEntries() = default;

  ObserverDeferred<V> deferred(const K& key) override {
    std::shared_ptr<ObservableDeferred<ResultMap>> bulk_deferred;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      if (!bulk_deferred_) {
        bulk_deferred_ =
            ObservableDeferred<ResultMap>::create(/*consume_errors=*/true);
      }
      bulk_deferred = bulk_deferred_;
    }

    // Создаём индивидуальный ObservableDeferred<V>, проецирующий res[key].
    auto single = ObservableDeferred<V>::create(/*consume_errors=*/true);
    auto obs = bulk_deferred->observe();
    obs.add_callback([single, key](const ResultMap& res) {
      auto it = res.find(key);
      if (it != res.end()) {
        single->callback(it->second);
      } else {
        single->errback(std::make_exception_ptr(
            std::out_of_range("Bulk result missing expected key")));
      }
    });
    obs.add_errback([single](std::exception_ptr ex) { single->errback(std::move(ex)); });
    return single->observe();
  }

  void add_invalidation_callback(const K& key,
                                 const InvalidationCallback& callback) override {
    if (!callback) {
      return;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    append_dedup(callbacks_[key], callback);
  }

  void add_global_invalidation_callback(const InvalidationCallback& callback) {
    if (!callback) {
      return;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    append_dedup(global_callbacks_, callback);
  }

  std::vector<InvalidationCallback> get_invalidation_callbacks(
      const K& key) const override {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<InvalidationCallback> out = global_callbacks_;
    auto it = callbacks_.find(key);
    if (it != callbacks_.end()) {
      for (const auto& cb : it->second) {
        append_dedup(out, cb);
      }
    }
    return out;
  }

  // Завершает массовую загрузку, наполняя кэш и уведомляя ожидающих наблюдателей.
  void complete_bulk(DeferredCache<K, V, Hash, KeyEqual>& cache,
                     const ResultMap& result) {
    auto self = this->shared_from_this();
    for (const auto& [key, val] : result) {
      cache.completed_callback(val, self.get(), key);
    }

    std::shared_ptr<ObservableDeferred<ResultMap>> bulk_d;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      bulk_d = bulk_deferred_;
    }
    if (bulk_d) {
      pcp::logging::PreserveLoggingContext preserve;
      bulk_d->callback(result);
    }
  }

  // Завершает массовую загрузку с ошибкой, очищая pending-записи и вызывая колбэки.
  template <typename KeyRange>
  void error_bulk(DeferredCache<K, V, Hash, KeyEqual>& cache,
                  const KeyRange& keys,
                  std::exception_ptr ex) {
    auto self = this->shared_from_this();
    for (const auto& key : keys) {
      cache.error_callback(ex, self.get(), key);
    }

    std::shared_ptr<ObservableDeferred<ResultMap>> bulk_d;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      bulk_d = bulk_deferred_;
    }
    if (bulk_d) {
      pcp::logging::PreserveLoggingContext preserve;
      bulk_d->errback(ex);
    }
  }

 private:
  static void append_dedup(std::vector<InvalidationCallback>& target,
                           const InvalidationCallback& cb) {
    if (cb.dedup_id != 0) {
      for (const auto& existing : target) {
        if (existing.dedup_id == cb.dedup_id) {
          return;
        }
      }
    }
    target.push_back(cb);
  }

  mutable std::mutex mutex_;
  std::shared_ptr<ObservableDeferred<ResultMap>> bulk_deferred_;
  std::unordered_map<K, std::vector<InvalidationCallback>, Hash, KeyEqual> callbacks_;
  std::vector<InvalidationCallback> global_callbacks_;
};

template <typename K, typename V>
struct DeferredCacheOptions {
  std::string name;
  pcp::util::Clock* clock = nullptr;
  std::string server_name;
  std::size_t max_entries = 1000;
  bool iterable = false;
  std::function<std::size_t(const V&)> size_callback = nullptr;
  bool apply_cache_factor_from_config = true;
  bool prune_unread_entries = true;
};

template <typename K, typename V, typename Hash, typename KeyEqual>
class DeferredCache {
 public:
  using KeyType = K;
  using ValueType = V;
  using ResultMap = std::unordered_map<K, V, Hash, KeyEqual>;

  struct BulkLookupResult {
    ResultMap cached;
    std::optional<ObserverDeferred<ResultMap>> pending;
    std::vector<K> missing;
  };

  explicit DeferredCache(DeferredCacheOptions<K, V> options)
      : name_(std::move(options.name)),
        server_name_(std::move(options.server_name)),
        lifetime_slot_(std::make_shared<LifetimeSlot>()),
        cache_(build_lru_options(options, name_, server_name_, this)) {}

  DeferredCache(std::string name,
                pcp::util::Clock& clock,
                std::string server_name,
                std::size_t max_entries = 1000,
                bool iterable = false,
                bool apply_cache_factor_from_config = true,
                bool prune_unread_entries = true)
      : DeferredCache(DeferredCacheOptions<K, V>{
            .name = std::move(name),
            .clock = &clock,
            .server_name = std::move(server_name),
            .max_entries = max_entries,
            .iterable = iterable,
            .size_callback = nullptr,
            .apply_cache_factor_from_config = apply_cache_factor_from_config,
            .prune_unread_entries = prune_unread_entries,
        }) {}

  ~DeferredCache() {
    {
      std::lock_guard<std::mutex> life_lock(lifetime_slot_->mutex);
      lifetime_slot_->alive = false;
    }
  }

  DeferredCache(const DeferredCache&) = delete;
  DeferredCache& operator=(const DeferredCache&) = delete;

  std::size_t max_entries() const noexcept { return cache_.max_size(); }
  const std::string& name() const noexcept { return name_; }
  const std::string& server_name() const noexcept { return server_name_; }
  std::uint64_t sequence() const noexcept {
    return sequence_.load(std::memory_order_acquire);
  }

  void set_enforce_single_thread(bool enforce) noexcept {
    enforce_single_thread_.store(enforce, std::memory_order_release);
  }

  void check_thread() {
    detail::enforce_cache_thread(thread_mutex_, expected_thread_);
  }

  // Поиск в pending-кэше и затем в основном LruCache. Возвращает std::nullopt при промахе.
  std::optional<ObserverDeferred<V>> try_get(
      const K& key,
      const InvalidationCallback& callback = {},
      bool update_metrics = true) {
    {
      std::lock_guard<std::mutex> lock(pending_mutex_);
      auto it = pending_deferred_cache_.find(key);
      if (it != pending_deferred_cache_.end()) {
        it->second.entry->add_invalidation_callback(key, callback);
        if (update_metrics) {
          if (auto m = cache_.metrics()) {
            m->inc_hits();
          }
        }
        return it->second.entry->deferred(key);
      }
    }

    auto completed = cache_.get(key, callback, update_metrics);
    if (!completed.has_value()) {
      return std::nullopt;
    }
    return ObserverDeferred<V>::succeed(std::move(*completed));
  }

  // Аналог DeferredCache.get: бросает std::out_of_range (KeyError) при отсутствии ключа.
  ObserverDeferred<V> get(const K& key,
                          const InvalidationCallback& callback = {},
                          bool update_metrics = true) {
    auto found = try_get(key, callback, update_metrics);
    if (!found.has_value()) {
      throw std::out_of_range("Key not found in DeferredCache");
    }
    return std::move(*found);
  }

  // Массовый поиск ключей (аналог DeferredCache.get_bulk).
  template <typename KeyRange>
  BulkLookupResult get_bulk(const KeyRange& keys,
                            const InvalidationCallback& callback = {}) {
    BulkLookupResult out;
    std::vector<std::pair<K, ObserverDeferred<V>>> pending_observers;

    for (const auto& key : keys) {
      // 1. Проверяем завершённый кэш.
      auto immediate = cache_.get(key, callback);
      if (immediate.has_value()) {
        out.cached.emplace(key, std::move(*immediate));
        continue;
      }

      // 2. Проверяем pending-кэш.
      bool found_pending = false;
      {
        std::lock_guard<std::mutex> lock(pending_mutex_);
        auto it = pending_deferred_cache_.find(key);
        if (it != pending_deferred_cache_.end()) {
          it->second.entry->add_invalidation_callback(key, callback);
          pending_observers.emplace_back(key, it->second.entry->deferred(key));
          found_pending = true;
        }
      }
      if (found_pending) {
        continue;
      }

      // 3. Отсутствует в обоих кэшах.
      out.missing.push_back(key);
    }

    // Объединяем все pending-наблюдатели в один ObserverDeferred<ResultMap>.
    if (!pending_observers.empty()) {
      struct GatherState {
        std::mutex mutex;
        ResultMap results;
        std::size_t remaining = 0;
        bool failed = false;
        std::shared_ptr<ObservableDeferred<ResultMap>> combined;
      };
      auto gather = std::make_shared<GatherState>();
      gather->remaining = pending_observers.size();
      gather->combined = ObservableDeferred<ResultMap>::create(/*consume_errors=*/true);

      for (auto& [key, obs] : pending_observers) {
        obs.add_callback([gather, key](const V& val) {
          bool done = false;
          ResultMap final_map;
          {
            std::lock_guard<std::mutex> lock(gather->mutex);
            if (gather->failed) {
              return;
            }
            gather->results.emplace(key, val);
            if (--gather->remaining == 0) {
              done = true;
              final_map = std::move(gather->results);
            }
          }
          if (done) {
            gather->combined->callback(std::move(final_map));
          }
        });
        obs.add_errback([gather](std::exception_ptr ex) {
          bool first_error = false;
          {
            std::lock_guard<std::mutex> lock(gather->mutex);
            if (!gather->failed) {
              gather->failed = true;
              first_error = true;
            }
          }
          if (first_error) {
            gather->combined->errback(std::move(ex));
          }
        });
      }

      out.pending = gather->combined->observe();
    }

    return out;
  }

  // Возвращает только уже завершённое кэшированное значение (аналог get_immediate).
  std::optional<V> get_immediate(const K& key, bool update_metrics = true) {
    return cache_.get(key, std::span<const InvalidationCallback>{}, update_metrics);
  }

  V get_immediate_or(const K& key,
                     const V& default_value,
                     bool update_metrics = true) {
    return cache_.get_or(
        key, default_value, std::span<const InvalidationCallback>{}, update_metrics);
  }

  // Регистрирует асинхронную операцию в pending-кэше и при завершении переносит результат в cache_.
  ObserverDeferred<V> set(const K& key,
                          std::shared_ptr<ObservableDeferred<V>> value,
                          const InvalidationCallback& callback = {}) {
    if (enforce_single_thread_.load(std::memory_order_acquire)) {
      check_thread();
    }

    auto entry = std::make_shared<CacheEntrySingle<K, V>>(value);
    entry->add_invalidation_callback(key, callback);

    const std::uint64_t seq = sequence_.load(std::memory_order_acquire);
    {
      std::lock_guard<std::mutex> lock(pending_mutex_);
      pending_deferred_cache_[key] = PendingSlot{entry, seq};
    }

    // Создаём наблюдатель для вызывающего кода и подписываем кэш на завершение/ошибку.
    auto obs = entry->deferred(key);
    std::weak_ptr<LifetimeSlot> weak_slot = lifetime_slot_;
    CacheEntry<K, V>* raw_entry = entry.get();

    value->add_callback([this, weak_slot, entry, raw_entry, key](const V& val) {
      if (auto slot = weak_slot.lock()) {
        std::lock_guard<std::mutex> life_lock(slot->mutex);
        if (slot->alive) {
          this->completed_callback(val, raw_entry, key);
        }
      }
    });
    value->add_errback([this, weak_slot, entry, raw_entry, key](std::exception_ptr ex) {
      if (auto slot = weak_slot.lock()) {
        std::lock_guard<std::mutex> life_lock(slot->mutex);
        if (slot->alive) {
          this->error_callback(std::move(ex), raw_entry, key);
        }
      }
    });

    return obs;
  }

  // Высокоуровневый потокобезопасный поиск или вычисление с полной дедупликацией in-flight.
  template <typename ComputeFn>
  V get_or_compute(const K& key,
                   ComputeFn&& compute_fn,
                   const InvalidationCallback& callback = {},
                   bool update_metrics = true) {
    // Быстрая атомарная проверка: либо кэш/pending попадание, либо мы — инициатор вычисления.
    std::shared_ptr<ObservableDeferred<V>> our_deferred;
    std::shared_ptr<CacheEntrySingle<K, V>> our_entry;
    std::optional<ObserverDeferred<V>> existing_observer;

    {
      std::lock_guard<std::mutex> lock(pending_mutex_);
      auto pending_it = pending_deferred_cache_.find(key);
      if (pending_it != pending_deferred_cache_.end()) {
        pending_it->second.entry->add_invalidation_callback(key, callback);
        if (update_metrics) {
          if (auto m = cache_.metrics()) {
            m->inc_hits();
          }
        }
        existing_observer = pending_it->second.entry->deferred(key);
      } else {
        auto completed = cache_.get(key, callback, update_metrics);
        if (completed.has_value()) {
          return std::move(*completed);
        }
        // Промах: регистрируем собственную pending-запись ДО вызова compute_fn.
        our_deferred = ObservableDeferred<V>::create(/*consume_errors=*/true);
        our_entry = std::make_shared<CacheEntrySingle<K, V>>(our_deferred);
        our_entry->add_invalidation_callback(key, callback);
        const std::uint64_t seq = sequence_.load(std::memory_order_acquire);
        pending_deferred_cache_[key] = PendingSlot{our_entry, seq};
      }
    }

    if (existing_observer.has_value()) {
      return existing_observer->get();
    }

    try {
      V result = std::invoke(std::forward<ComputeFn>(compute_fn));
      completed_callback(result, our_entry.get(), key);
      our_deferred->callback(result);
      return result;
    } catch (...) {
      std::exception_ptr ex = std::current_exception();
      error_callback(ex, our_entry.get(), key);
      our_deferred->errback(ex);
      std::rethrow_exception(ex);
    }
  }

  // Начинает массовую загрузку ключей из БД (аналог start_bulk_input).
  template <typename KeyRange>
  std::shared_ptr<CacheMultipleEntries<K, V, Hash, KeyEqual>> start_bulk_input(
      const KeyRange& keys, const InvalidationCallback& callback = {}) {
    auto entry = std::make_shared<CacheMultipleEntries<K, V, Hash, KeyEqual>>();
    entry->add_global_invalidation_callback(callback);

    const std::uint64_t seq = sequence_.load(std::memory_order_acquire);
    std::lock_guard<std::mutex> lock(pending_mutex_);
    for (const auto& key : keys) {
      pending_deferred_cache_[key] = PendingSlot{entry, seq};
    }
    return entry;
  }

  // Предзаполняет завершённый кэш и удаляет pending-запись для ключа.
  void prefill(const K& key, V value, const InvalidationCallback& callback = {}) {
    cache_.set(key, std::move(value), callback);
    std::lock_guard<std::mutex> lock(pending_mutex_);
    pending_deferred_cache_.erase(key);
  }

  // Инвалидирует завершённую и pending-записи для ключа и инкрементирует sequence_.
  void invalidate(const K& key) {
    if (enforce_single_thread_.load(std::memory_order_acquire)) {
      check_thread();
    }
    sequence_.fetch_add(1, std::memory_order_acq_rel);
    cache_.del_multi(key);

    std::vector<InvalidationCallback> callbacks;
    {
      std::lock_guard<std::mutex> lock(pending_mutex_);
      auto it = pending_deferred_cache_.find(key);
      if (it != pending_deferred_cache_.end()) {
        callbacks = it->second.entry->get_invalidation_callbacks(key);
        pending_deferred_cache_.erase(it);
      }
    }
    for (const auto& cb : callbacks) {
      if (cb) {
        cb();
      }
    }
  }

  // Полностью очищает кэш и все pending-записи, вызывая их колбэки инвалидации.
  void invalidate_all() {
    if (enforce_single_thread_.load(std::memory_order_acquire)) {
      check_thread();
    }
    sequence_.fetch_add(1, std::memory_order_acq_rel);
    cache_.clear();

    std::vector<InvalidationCallback> all_callbacks;
    {
      std::lock_guard<std::mutex> lock(pending_mutex_);
      for (const auto& [key, slot] : pending_deferred_cache_) {
        auto cbs = slot.entry->get_invalidation_callbacks(key);
        all_callbacks.insert(all_callbacks.end(),
                             std::make_move_iterator(cbs.begin()),
                             std::make_move_iterator(cbs.end()));
      }
      pending_deferred_cache_.clear();
    }
    for (const auto& cb : all_callbacks) {
      if (cb) {
        cb();
      }
    }
  }

  // Внутренние обработчики завершения/ошибки (доступны для CacheMultipleEntries).
  void completed_callback(const V& value,
                          const CacheEntry<K, V>* entry,
                          const K& key) {
    std::vector<InvalidationCallback> callbacks;
    bool still_valid = false;
    {
      std::lock_guard<std::mutex> lock(pending_mutex_);
      auto it = pending_deferred_cache_.find(key);
      if (it != pending_deferred_cache_.end() && it->second.entry.get() == entry) {
        // Запись не была инвалидирована или перезаписана за время вычисления.
        still_valid = true;
        callbacks = it->second.entry->get_invalidation_callbacks(key);
        pending_deferred_cache_.erase(it);
      }
    }
    if (still_valid) {
      cache_.set(key, value, callbacks);
    }
  }

  void error_callback(std::exception_ptr ex,
                      const CacheEntry<K, V>* entry,
                      const K& key) {
    std::vector<InvalidationCallback> callbacks;
    {
      std::lock_guard<std::mutex> lock(pending_mutex_);
      auto it = pending_deferred_cache_.find(key);
      if (it != pending_deferred_cache_.end() && it->second.entry.get() == entry) {
        callbacks = it->second.entry->get_invalidation_callbacks(key);
        pending_deferred_cache_.erase(it);
      }
    }
    for (const auto& cb : callbacks) {
      if (cb) {
        cb();
      }
    }
  }

  std::size_t pending_size() const {
    std::lock_guard<std::mutex> lock(pending_mutex_);
    return pending_deferred_cache_.size();
  }

  LruCache<K, V, Hash, KeyEqual>& cache() noexcept { return cache_; }
  const LruCache<K, V, Hash, KeyEqual>& cache() const noexcept { return cache_; }
  std::shared_ptr<CacheMetric> metrics() const noexcept { return cache_.metrics(); }

 private:
  struct PendingSlot {
    std::shared_ptr<CacheEntry<K, V>> entry;
    std::uint64_t sequence = 0;
  };

  struct LifetimeSlot {
    std::mutex mutex;
    bool alive = true;
  };

  static LruCacheOptions<K, V> build_lru_options(
      const DeferredCacheOptions<K, V>& opts,
      const std::string& cache_name,
      const std::string& srv_name,
      DeferredCache* self) {
    typename LruCache<K, V, Hash, KeyEqual>::SizeCallback size_cb = opts.size_callback;
    if (!size_cb && opts.iterable) {
      if constexpr (requires(const V& v) { v.size(); }) {
        size_cb = [](const V& v) -> std::size_t {
          const std::size_t s = v.size();
          return s > 0 ? s : 1;
        };
      }
    }

    return LruCacheOptions<K, V>{
        .max_size = opts.max_entries,
        .clock = opts.clock,
        .server_name = srv_name,
        .cache_name = cache_name,
        .size_callback = std::move(size_cb),
        .metrics_collection_callback =
            [self, cache_name, srv_name]() {
              cache_pending_metric()
                  .labels(pcp::metrics::LabelValues{cache_name, srv_name})
                  .set(static_cast<double>(self->pending_size()));
            },
        .apply_cache_factor_from_config = opts.apply_cache_factor_from_config,
        .prune_unread_entries = opts.prune_unread_entries,
        .extra_index_cb = nullptr,
    };
  }

  std::string name_;
  std::string server_name_;
  std::atomic<std::uint64_t> sequence_{0};
  std::atomic<bool> enforce_single_thread_{false};
  std::mutex thread_mutex_;
  std::optional<std::thread::id> expected_thread_;

  mutable std::mutex pending_mutex_;
  std::unordered_map<K, PendingSlot, Hash, KeyEqual> pending_deferred_cache_;

  std::shared_ptr<LifetimeSlot> lifetime_slot_;
  LruCache<K, V, Hash, KeyEqual> cache_;
};

// ============================================================================
// TreeDeferredCache<V, KeyElem> — древовидный вариант DeferredCache (tree=True)
// с префиксной инвалидацией поддеревьев как в cache_, так и в pending-кэше.
// ============================================================================

template <typename V,
          typename KeyElem = std::string,
          typename Hash = CacheKeyHash<KeyElem>,
          typename KeyEqual = std::equal_to<KeyElem>>
class TreeDeferredCache {
 public:
  using Key = std::vector<KeyElem>;

  explicit TreeDeferredCache(DeferredCacheOptions<Key, V> options)
      : name_(std::move(options.name)),
        server_name_(std::move(options.server_name)),
        lifetime_slot_(std::make_shared<LifetimeSlot>()),
        cache_(build_tree_lru_options(options, name_, server_name_, this)) {}

  ~TreeDeferredCache() {
    std::lock_guard<std::mutex> life_lock(lifetime_slot_->mutex);
    lifetime_slot_->alive = false;
  }

  TreeDeferredCache(const TreeDeferredCache&) = delete;
  TreeDeferredCache& operator=(const TreeDeferredCache&) = delete;

  std::size_t max_entries() const noexcept { return cache_.max_size(); }
  std::uint64_t sequence() const noexcept {
    return sequence_.load(std::memory_order_acquire);
  }

  std::optional<ObserverDeferred<V>> try_get(
      const Key& key,
      const InvalidationCallback& callback = {},
      bool update_metrics = true) {
    {
      std::lock_guard<std::mutex> lock(pending_mutex_);
      auto* leaf = pending_deferred_cache_.get_leaf(key);
      if (leaf != nullptr) {
        (*leaf)->add_invalidation_callback(key, callback);
        if (update_metrics) {
          if (auto m = cache_.metrics()) {
            m->inc_hits();
          }
        }
        return (*leaf)->deferred(key);
      }
    }
    auto completed = cache_.get(key, callback, update_metrics);
    if (!completed.has_value()) {
      return std::nullopt;
    }
    return ObserverDeferred<V>::succeed(std::move(*completed));
  }

  ObserverDeferred<V> get(const Key& key,
                          const InvalidationCallback& callback = {},
                          bool update_metrics = true) {
    auto found = try_get(key, callback, update_metrics);
    if (!found.has_value()) {
      throw std::out_of_range("Key not found in TreeDeferredCache");
    }
    return std::move(*found);
  }

  ObserverDeferred<V> set(const Key& key,
                          std::shared_ptr<ObservableDeferred<V>> value,
                          const InvalidationCallback& callback = {}) {
    auto entry = std::make_shared<CacheEntrySingle<Key, V>>(value);
    entry->add_invalidation_callback(key, callback);
    {
      std::lock_guard<std::mutex> lock(pending_mutex_);
      pending_deferred_cache_.set(key, entry);
    }

    auto obs = entry->deferred(key);
    std::weak_ptr<LifetimeSlot> weak_slot = lifetime_slot_;
    CacheEntry<Key, V>* raw_entry = entry.get();

    value->add_callback([this, weak_slot, entry, raw_entry, key](const V& val) {
      if (auto slot = weak_slot.lock()) {
        std::lock_guard<std::mutex> life_lock(slot->mutex);
        if (slot->alive) {
          this->completed_callback(val, raw_entry, key);
        }
      }
    });
    value->add_errback([this, weak_slot, entry, raw_entry, key](std::exception_ptr ex) {
      if (auto slot = weak_slot.lock()) {
        std::lock_guard<std::mutex> life_lock(slot->mutex);
        if (slot->alive) {
          this->error_callback(std::move(ex), raw_entry, key);
        }
      }
    });
    return obs;
  }

  void prefill(const Key& key, V value, const InvalidationCallback& callback = {}) {
    cache_.set(key, std::move(value), callback);
    std::lock_guard<std::mutex> lock(pending_mutex_);
    pending_deferred_cache_.pop(key);
  }

  // Инвалидирует лист или всё поддерево по полному либо усечённому префиксному ключу.
  void invalidate(const Key& key_or_prefix) {
    sequence_.fetch_add(1, std::memory_order_acq_rel);
    cache_.del_multi(key_or_prefix);

    std::vector<InvalidationCallback> callbacks;
    {
      std::lock_guard<std::mutex> lock(pending_mutex_);
      auto popped = pending_deferred_cache_.pop(key_or_prefix);
      if (popped.has_value()) {
        PendingTree::for_each_item(
            key_or_prefix,
            *popped,
            [&](const Key& full_key, const std::shared_ptr<CacheEntry<Key, V>>& entry) {
              auto cbs = entry->get_invalidation_callbacks(full_key);
              callbacks.insert(callbacks.end(),
                               std::make_move_iterator(cbs.begin()),
                               std::make_move_iterator(cbs.end()));
            });
      }
    }
    for (const auto& cb : callbacks) {
      if (cb) {
        cb();
      }
    }
  }

  void invalidate_all() {
    sequence_.fetch_add(1, std::memory_order_acq_rel);
    cache_.clear();

    std::vector<InvalidationCallback> callbacks;
    {
      std::lock_guard<std::mutex> lock(pending_mutex_);
      PendingTree::for_each_item_in_node(
          {},
          pending_deferred_cache_.root(),
          [&](const Key& full_key, const std::shared_ptr<CacheEntry<Key, V>>& entry) {
            auto cbs = entry->get_invalidation_callbacks(full_key);
            callbacks.insert(callbacks.end(),
                             std::make_move_iterator(cbs.begin()),
                             std::make_move_iterator(cbs.end()));
          });
      pending_deferred_cache_.clear();
    }
    for (const auto& cb : callbacks) {
      if (cb) {
        cb();
      }
    }
  }

  std::size_t pending_size() const {
    std::lock_guard<std::mutex> lock(pending_mutex_);
    return pending_deferred_cache_.size();
  }

  TreeLruCache<V, KeyElem, Hash, KeyEqual>& cache() noexcept { return cache_; }

 private:
  using PendingTree =
      TreeCache<std::shared_ptr<CacheEntry<Key, V>>, KeyElem, Hash, KeyEqual>;

  struct LifetimeSlot {
    std::mutex mutex;
    bool alive = true;
  };

  void completed_callback(const V& value,
                          const CacheEntry<Key, V>* entry,
                          const Key& key) {
    std::vector<InvalidationCallback> callbacks;
    bool still_valid = false;
    {
      std::lock_guard<std::mutex> lock(pending_mutex_);
      auto* leaf = pending_deferred_cache_.get_leaf(key);
      if (leaf != nullptr && leaf->get() == entry) {
        still_valid = true;
        callbacks = (*leaf)->get_invalidation_callbacks(key);
        pending_deferred_cache_.pop(key);
      }
    }
    if (still_valid) {
      cache_.set(key, value, callbacks);
    }
  }

  void error_callback(std::exception_ptr ex,
                      const CacheEntry<Key, V>* entry,
                      const Key& key) {
    std::vector<InvalidationCallback> callbacks;
    {
      std::lock_guard<std::mutex> lock(pending_mutex_);
      auto* leaf = pending_deferred_cache_.get_leaf(key);
      if (leaf != nullptr && leaf->get() == entry) {
        callbacks = (*leaf)->get_invalidation_callbacks(key);
        pending_deferred_cache_.pop(key);
      }
    }
    for (const auto& cb : callbacks) {
      if (cb) {
        cb();
      }
    }
  }

  static LruCacheOptions<Key, V> build_tree_lru_options(
      const DeferredCacheOptions<Key, V>& opts,
      const std::string& cache_name,
      const std::string& srv_name,
      TreeDeferredCache* self) {
    typename TreeLruCache<V, KeyElem, Hash, KeyEqual>::SizeCallback size_cb =
        opts.size_callback;
    if (!size_cb && opts.iterable) {
      if constexpr (requires(const V& v) { v.size(); }) {
        size_cb = [](const V& v) -> std::size_t {
          const std::size_t s = v.size();
          return s > 0 ? s : 1;
        };
      }
    }
    return LruCacheOptions<Key, V>{
        .max_size = opts.max_entries,
        .clock = opts.clock,
        .server_name = srv_name,
        .cache_name = cache_name,
        .size_callback = std::move(size_cb),
        .metrics_collection_callback =
            [self, cache_name, srv_name]() {
              cache_pending_metric()
                  .labels(pcp::metrics::LabelValues{cache_name, srv_name})
                  .set(static_cast<double>(self->pending_size()));
            },
        .apply_cache_factor_from_config = opts.apply_cache_factor_from_config,
        .prune_unread_entries = opts.prune_unread_entries,
        .extra_index_cb = nullptr,
    };
  }

  std::string name_;
  std::string server_name_;
  std::atomic<std::uint64_t> sequence_{0};
  mutable std::mutex pending_mutex_;
  PendingTree pending_deferred_cache_;
  std::shared_ptr<LifetimeSlot> lifetime_slot_;
  TreeLruCache<V, KeyElem, Hash, KeyEqual> cache_;
};

// ============================================================================
// Дескрипторы кэширования и цепочки инвалидации (synapse/util/caches/descriptors.py)
// ============================================================================

// Проверяет аргументы дескриптора кэша по точным правилам _CacheDescriptorBase / DeferredCacheDescriptor.
struct CacheDescriptorValidation {
  std::vector<std::string> param_names;
  bool has_kwonly_args = false;
  std::optional<std::size_t> num_args = std::nullopt;
  std::optional<std::vector<std::string>> uncached_args = std::nullopt;
  bool cache_context = false;
  bool tree = false;
};

// Возвращает итоговое число ключевых аргументов или бросает std::invalid_argument / std::runtime_error.
std::size_t validate_cache_descriptor_config(const CacheDescriptorValidation& cfg);

// Контекст связанного кэширования (перевод _CacheContext из descriptors.py).
// Дедуплицируется по паре (cache_id, key_id) через глобальный реестр слабых ссылок.
class CacheContext : public std::enable_shared_from_this<CacheContext> {
 public:
  static std::shared_ptr<CacheContext> get_instance(
      std::uintptr_t cache_id,
      const std::string& key_id,
      std::function<void()> invalidate_fn);

  ~CacheContext();

  CacheContext(const CacheContext&) = delete;
  CacheContext& operator=(const CacheContext&) = delete;

  // Инвалидирует запись родительского кэша, с которой связан данный контекст.
  void invalidate() const;

  // Преобразует контекст в дедуплицируемый InvalidationCallback для передачи дочерним кэшам.
  InvalidationCallback as_invalidation_callback() const;

  std::uintptr_t cache_id() const noexcept { return cache_id_; }
  const std::string& key_id() const noexcept { return key_id_; }

 private:
  CacheContext(std::uintptr_t cache_id,
               std::string key_id,
               std::function<void()> invalidate_fn);

  std::uintptr_t cache_id_ = 0;
  std::string key_id_;
  std::function<void()> invalidate_fn_;
};

// Обёртка кэшируемой функции поверх DeferredCache (перевод CachedFunction / @cached).
template <typename K,
          typename V,
          typename Hash = CacheKeyHash<K>,
          typename KeyEqual = std::equal_to<K>>
class CachedFunction {
 public:
  using DirectFn = std::function<V(const K&)>;
  using ContextFn = std::function<V(const K&, std::shared_ptr<CacheContext>)>;

  CachedFunction(std::string name,
                 pcp::util::Clock& clock,
                 std::string server_name,
                 DirectFn fn,
                 std::size_t max_entries = 1000,
                 bool iterable = false,
                 bool prune_unread_entries = true,
                 std::size_t num_args = 1)
      : name_(std::move(name)),
        num_args_(num_args),
        cache_(name_,
               clock,
               std::move(server_name),
               max_entries,
               iterable,
               /*apply_cache_factor_from_config=*/true,
               prune_unread_entries),
        direct_fn_(std::move(fn)) {}

  CachedFunction(std::string name,
                 pcp::util::Clock& clock,
                 std::string server_name,
                 ContextFn fn,
                 std::size_t max_entries = 1000,
                 bool iterable = false,
                 bool prune_unread_entries = true,
                 std::size_t num_args = 1)
      : name_(std::move(name)),
        num_args_(num_args),
        cache_(name_,
               clock,
               std::move(server_name),
               max_entries,
               iterable,
               /*apply_cache_factor_from_config=*/true,
               prune_unread_entries),
        context_fn_(std::move(fn)) {}

  // Вызывает функцию с кэшированием и опциональным колбэком инвалидации (on_invalidate).
  V operator()(const K& key, const InvalidationCallback& on_invalidate = {}) {
    return cache_.get_or_compute(
        key,
        [&]() -> V {
          if (context_fn_) {
            auto ctx = CacheContext::get_instance(
                reinterpret_cast<std::uintptr_t>(&cache_),
                detail::format_cache_key(key),
                [this, key]() { this->invalidate(key); });
            return context_fn_(key, std::move(ctx));
          }
          return direct_fn_(key);
        },
        on_invalidate);
  }

  void invalidate(const K& key) { cache_.invalidate(key); }
  void invalidate_all() { cache_.invalidate_all(); }
  void prefill(const K& key, V value) { cache_.prefill(key, std::move(value)); }

  DeferredCache<K, V, Hash, KeyEqual>& cache() noexcept { return cache_; }
  const DeferredCache<K, V, Hash, KeyEqual>& cache() const noexcept { return cache_; }
  const std::string& name() const noexcept { return name_; }
  std::size_t num_args() const noexcept { return num_args_; }

 private:
  std::string name_;
  std::size_t num_args_ = 1;
  DeferredCache<K, V, Hash, KeyEqual> cache_;
  DirectFn direct_fn_;
  ContextFn context_fn_;
};

// Обёртка пакетной загрузки поверх существующего DeferredCache
// (перевод DeferredCacheListDescriptor / @cachedList из descriptors.py).
template <typename K,
          typename V,
          typename Hash = CacheKeyHash<K>,
          typename KeyEqual = std::equal_to<K>>
class CachedListFunction {
 public:
  using ResultMap = std::unordered_map<K, V, Hash, KeyEqual>;
  using KeySet = std::unordered_set<K, Hash, KeyEqual>;
  using BatchLoaderFn = std::function<ResultMap(const KeySet&)>;

  CachedListFunction(DeferredCache<K, V, Hash, KeyEqual>& cache,
                     BatchLoaderFn batch_loader,
                     V default_missing_value = V{})
      : cache_(cache),
        batch_loader_(std::move(batch_loader)),
        default_missing_value_(std::move(default_missing_value)) {}

  template <typename KeyRange>
  ResultMap operator()(const KeyRange& keys,
                       const InvalidationCallback& on_invalidate = {}) {
    auto bulk = cache_.get_bulk(keys, on_invalidate);
    ResultMap results = std::move(bulk.cached);

    if (!bulk.missing.empty()) {
      KeySet unique_missing(bulk.missing.begin(), bulk.missing.end());
      std::vector<K> dedup_missing(unique_missing.begin(), unique_missing.end());
      auto entry = cache_.start_bulk_input(dedup_missing, on_invalidate);

      try {
        ResultMap loaded = batch_loader_(unique_missing);
        ResultMap missing_results;
        missing_results.reserve(dedup_missing.size());
        for (const auto& key : dedup_missing) {
          auto it = loaded.find(key);
          V val = (it != loaded.end()) ? it->second : default_missing_value_;
          results.emplace(key, val);
          missing_results.emplace(key, std::move(val));
        }
        entry->complete_bulk(cache_, missing_results);
      } catch (...) {
        std::exception_ptr ex = std::current_exception();
        entry->error_bulk(cache_, dedup_missing, ex);
        std::rethrow_exception(ex);
      }
    }

    if (bulk.pending.has_value()) {
      ResultMap pending_map = bulk.pending->get();
      for (auto& [k, v] : pending_map) {
        results.insert_or_assign(k, std::move(v));
      }
    }

    return results;
  }

 private:
  DeferredCache<K, V, Hash, KeyEqual>& cache_;
  BatchLoaderFn batch_loader_;
  V default_missing_value_;
};

// ============================================================================
// ResponseCache<K, V> — кэш асинхронных ответов с дедупликацией, таймаутом,
// отменой и очисткой брошенных in-flight запросов через WheelTimer
// (точный перевод synapse/util/caches/response_cache.py)
// ============================================================================

template <typename K>
struct ResponseCacheContext {
  K cache_key;
  bool should_cache = true;
};

template <typename V>
struct ResponseCacheEntry {
  std::shared_ptr<ObservableDeferred<V>> result;
  std::optional<pcp::logging::SpanContext> opentracing_span_context;
  bool cancellable = false;
  std::optional<std::int64_t> last_observer_removed_time_ms;
};

template <typename K,
          typename V,
          typename Hash = CacheKeyHash<K>,
          typename KeyEqual = std::equal_to<K>>
class ResponseCache {
 public:
  ResponseCache(pcp::util::Clock& clock,
                std::string name,
                std::string server_name,
                std::optional<pcp::util::Duration> timeout = std::nullopt,
                bool enable_logging = true)
      : clock_(&clock),
        name_(std::move(name)),
        server_name_(std::move(server_name)),
        timeout_(timeout),
        enable_logging_(enable_logging),
        lifetime_slot_(std::make_shared<LifetimeSlot>()) {
    metrics_ = register_cache(
        "response_cache",
        name_,
        server_name_,
        [this]() -> std::size_t { return this->size(); });

    if (timeout_.has_value() && timeout_->as_millis() > 0) {
      const std::int64_t bucket_ms = std::max<std::int64_t>(1, timeout_->as_millis() / 10);
      prune_timer_ =
          std::make_unique<pcp::util::WheelTimer<K, Hash, KeyEqual>>(bucket_ms);
      const double interval_sec = static_cast<double>(bucket_ms) / 1000.0;
      std::weak_ptr<LifetimeSlot> weak_slot = lifetime_slot_;
      prune_loop_ = clock_->looping_call(
          [this, weak_slot]() {
            if (auto slot = weak_slot.lock()) {
              std::lock_guard<std::mutex> life_lock(slot->mutex);
              if (slot->alive) {
                this->prune_inflight_entries();
              }
            }
          },
          interval_sec);
    }
  }

  ResponseCache(pcp::util::Clock& clock,
                std::string name,
                std::string server_name,
                std::int64_t timeout_ms,
                bool enable_logging = true)
      : ResponseCache(clock,
                      std::move(name),
                      std::move(server_name),
                      timeout_ms > 0
                          ? std::optional<pcp::util::Duration>(
                                pcp::util::Duration::from_milliseconds(timeout_ms))
                          : std::nullopt,
                      enable_logging) {}

  ~ResponseCache() {
    {
      std::lock_guard<std::mutex> life_lock(lifetime_slot_->mutex);
      lifetime_slot_->alive = false;
    }
    if (prune_loop_) {
      prune_loop_->stop();
    }
    if (metrics_) {
      metrics_->detach();
    }
  }

  ResponseCache(const ResponseCache&) = delete;
  ResponseCache& operator=(const ResponseCache&) = delete;

  std::size_t size() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return result_cache_.size();
  }

  std::size_t len() const { return size(); }

  std::vector<K> keys() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<K> out;
    out.reserve(result_cache_.size());
    for (const auto& entry : result_cache_) {
      out.push_back(entry.first);
    }
    return out;
  }

  // Удаляет запись по ключу и фиксирует причину EvictionReason::Invalidation.
  void unset(const K& key) {
    if (metrics_) {
      metrics_->inc_evictions(EvictionReason::Invalidation);
    }
    std::lock_guard<std::mutex> lock(mutex_);
    result_cache_.erase(key);
  }

  // Основной метод кэширования/дедупликации (аналог ResponseCache.wrap).
  // callback может иметь сигнатуру V(), V(ResponseCacheContext<K>&),
  // V(const CancellationToken&) или V(ResponseCacheContext<K>&, const CancellationToken&).
  template <typename Callback>
  V wrap(const K& key,
         Callback&& callback,
         const pcp::util::CancellationToken& cancel_token =
             pcp::util::CancellationToken::none()) {
    std::shared_ptr<ResponseCacheEntry<V>> entry;
    bool cache_hit = false;

    std::shared_ptr<ResponseCacheContext<K>> context;
    std::shared_ptr<pcp::util::CancellationSource> bg_cancel_source;
    std::optional<ObserverDeferred<V>> initial_observer;
    const bool fn_cancellable = pcp::util::is_function_cancellable(callback);

    {
      std::lock_guard<std::mutex> lock(mutex_);
      auto it = result_cache_.find(key);
      if (it != result_cache_.end()) {
        if (metrics_) {
          metrics_->inc_hits();
        }
        entry = it->second;
        cache_hit = true;
      } else {
        if (metrics_) {
          metrics_->inc_misses();
        }
        context = std::make_shared<ResponseCacheContext<K>>(
            ResponseCacheContext<K>{key, true});
        bg_cancel_source = std::make_shared<pcp::util::CancellationSource>();
        auto observable = ObservableDeferred<V>::create(
            /*consume_errors=*/false,
            [bg_cancel_source]() { bg_cancel_source->cancel("ResponseCache pruned"); });

        entry = std::make_shared<ResponseCacheEntry<V>>();
        entry->result = observable;
        entry->cancellable = fn_cancellable;

        // Ограничение порядка #1 (response_cache.py): добавляем запись в result_cache_
        // ДО регистрации on_succeed / on_fail и запуска вычисления.
        result_cache_[key] = entry;
        attach_completion_handlers(key, entry, context);
        initial_observer = entry->result->observe();
      }
    }

    // ---- Ветка попадания в кэш (завершённый или выполняющийся запрос) ----
    if (cache_hit) {
      auto obs = entry->result->observe();
      if (enable_logging_) {
        detail::log_response_cache_hit(name_, detail::format_cache_key(key), obs.called());
      }

      std::vector<pcp::logging::SpanContext> follow_contexts;
      {
        std::lock_guard<std::mutex> lock(mutex_);
        if (entry->opentracing_span_context.has_value()) {
          follow_contexts.push_back(*entry->opentracing_span_context);
        }
      }
      auto wait_scope = pcp::logging::start_active_span_follows_from(
          "ResponseCache[" + name_ + "].wait", follow_contexts);

      try {
        return obs.get(cancel_token);
      } catch (const pcp::util::CancelledError&) {
        record_observer_removed(key, entry);
        throw;
      }
    }

    // ---- Ветка промаха: вычисляем новый результат ----
    if (enable_logging_) {
      detail::log_response_cache_miss(name_, detail::format_cache_key(key));
    }

    const auto bg_token = bg_cancel_source->token();
    const auto invoke_cb = [&](auto& cb_ref) -> V {
      if constexpr (std::invocable<decltype(cb_ref),
                                   ResponseCacheContext<K>&,
                                   const pcp::util::CancellationToken&>) {
        return std::invoke(cb_ref, *context, bg_token);
      } else if constexpr (std::invocable<decltype(cb_ref), ResponseCacheContext<K>&>) {
        return std::invoke(cb_ref, *context);
      } else if constexpr (std::invocable<decltype(cb_ref),
                                          const pcp::util::CancellationToken&>) {
        return std::invoke(cb_ref, bg_token);
      } else {
        return std::invoke(cb_ref);
      }
    };

    // Если токен отмены может сработать, запускаем вычисление асинхронно, чтобы
    // отмена наблюдателя не прерывала фоновый расчёт (аналог response_cache.py:370-408).
    if (cancel_token.can_be_cancelled()) {
      auto calling_ctx = pcp::logging::current_context();
      auto cb_holder = std::make_shared<std::decay_t<Callback>>(
          std::forward<Callback>(callback));

      auto bg_future = std::async(
          std::launch::async,
          [this, entry, context, bg_token, calling_ctx, cb_holder]() {
            pcp::logging::with_logcontext(calling_ctx, [&]() {
              auto calc_scope = pcp::logging::start_active_span(
                  "ResponseCache[" + name_ + "].calculate");
              if (auto sp = pcp::logging::active_span()) {
                std::lock_guard<std::mutex> lock(mutex_);
                entry->opentracing_span_context = sp->context();
              }
              try {
                auto run_fn = [&]() -> V {
                  if constexpr (std::invocable<std::decay_t<Callback>&,
                                               ResponseCacheContext<K>&,
                                               const pcp::util::CancellationToken&>) {
                    return std::invoke(*cb_holder, *context, bg_token);
                  } else if constexpr (std::invocable<std::decay_t<Callback>&,
                                                      ResponseCacheContext<K>&>) {
                    return std::invoke(*cb_holder, *context);
                  } else if constexpr (std::invocable<std::decay_t<Callback>&,
                                                      const pcp::util::CancellationToken&>) {
                    return std::invoke(*cb_holder, bg_token);
                  } else {
                    return std::invoke(*cb_holder);
                  }
                };
                if constexpr (std::is_void_v<V>) {
                  run_fn();
                  entry->result->callback();
                } else {
                  V val = run_fn();
                  entry->result->callback(std::move(val));
                }
              } catch (...) {
                entry->result->errback(std::current_exception());
              }
            });
          });

      try {
        if constexpr (std::is_void_v<V>) {
          initial_observer->get(cancel_token);
          bg_future.wait();
          return;
        } else {
          V val = initial_observer->get(cancel_token);
          bg_future.wait();
          return val;
        }
      } catch (const pcp::util::CancelledError&) {
        // Фиксируем уход последнего наблюдателя и ждём завершения фоновой задачи
        // без добавления наблюдателя (response_cache.py:392-408).
        record_observer_removed(key, entry);
        try {
          entry->result->wait_without_observing();
          bg_future.wait();
        } catch (...) {
        }
        throw pcp::util::CancelledError();
      }
    }

    // Прямое выполнение в текущем потоке (с полной дедупликацией для других потоков).
    auto calc_scope =
        pcp::logging::start_active_span("ResponseCache[" + name_ + "].calculate");
    if (auto sp = pcp::logging::active_span()) {
      std::lock_guard<std::mutex> lock(mutex_);
      entry->opentracing_span_context = sp->context();
    }

    try {
      if constexpr (std::is_void_v<V>) {
        invoke_cb(callback);
        entry->result->callback();
        return;
      } else {
        V val = invoke_cb(callback);
        entry->result->callback(val);
        return val;
      }
    } catch (...) {
      std::exception_ptr ex = std::current_exception();
      entry->result->errback(ex);
      std::rethrow_exception(ex);
    }
  }

  // Проверяет записи из WheelTimer и отменяет брошенные in-flight запросы без наблюдателей
  // (точный перевод _prune_inflight_entries из response_cache.py).
  void prune_inflight_entries() {
    if (!prune_timer_ || !timeout_.has_value()) {
      return;
    }

    std::vector<std::shared_ptr<ObservableDeferred<V>>> to_cancel;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      const std::int64_t now = clock_->time_msec();
      const auto keys_to_check = prune_timer_->fetch(now);
      const std::int64_t timeout_ms = timeout_->as_millis();

      for (const auto& key : keys_to_check) {
        auto it = result_cache_.find(key);
        if (it == result_cache_.end()) {
          continue;
        }
        const auto& entry = it->second;
        if (!entry->cancellable) {
          continue;
        }
        if (entry->result->has_called()) {
          continue;
        }
        if (entry->result->has_observers()) {
          continue;
        }
        if (!entry->last_observer_removed_time_ms.has_value()) {
          continue;
        }
        if (now - *entry->last_observer_removed_time_ms > timeout_ms) {
          if (metrics_) {
            metrics_->inc_evictions(EvictionReason::Time);
          }
          to_cancel.push_back(entry->result);
          result_cache_.erase(it);
        }
      }
    }

    for (const auto& deferred : to_cancel) {
      try {
        deferred->cancel();
      } catch (...) {
      }
    }
  }

  const std::string& name() const noexcept { return name_; }
  std::optional<pcp::util::Duration> timeout() const noexcept { return timeout_; }
  std::shared_ptr<CacheMetric> metrics() const noexcept { return metrics_; }

 private:
  struct LifetimeSlot {
    std::mutex mutex;
    bool alive = true;
  };

  void attach_completion_handlers(
      const K& key,
      const std::shared_ptr<ResponseCacheEntry<V>>& entry,
      const std::shared_ptr<ResponseCacheContext<K>>& context) {
    std::weak_ptr<LifetimeSlot> weak_slot = lifetime_slot_;
    std::weak_ptr<ResponseCacheEntry<V>> weak_entry = entry;

    // Ограничение порядка #2 (response_cache.py): регистрируем callback ДО errback.
    entry->result->add_callback(
        [this, weak_slot, weak_entry, key, context](
            const detail::DeferredStorageT<V>&) {
          if (auto slot = weak_slot.lock()) {
            std::lock_guard<std::mutex> life_lock(slot->mutex);
            if (!slot->alive) {
              return;
            }
            if (timeout_.has_value() && timeout_->as_millis() > 0 &&
                context->should_cache) {
              clock_->call_later(
                  timeout_->as_secs(),
                  [this, weak_slot, weak_entry, key]() {
                    if (auto s = weak_slot.lock()) {
                      std::lock_guard<std::mutex> l(s->mutex);
                      if (s->alive) {
                        this->entry_timeout(key, weak_entry);
                      }
                    }
                  },
                  /*cancel_on_shutdown=*/false);
            } else {
              this->unset_if_matches(key, weak_entry);
            }
          }
        });

    entry->result->add_errback(
        [this, weak_slot, weak_entry, key](std::exception_ptr) {
          if (auto slot = weak_slot.lock()) {
            std::lock_guard<std::mutex> life_lock(slot->mutex);
            if (slot->alive) {
              this->unset_if_matches(key, weak_entry);
            }
          }
        });
  }

  void unset_if_matches(const K& key,
                        const std::weak_ptr<ResponseCacheEntry<V>>& expected) {
    if (metrics_) {
      metrics_->inc_evictions(EvictionReason::Invalidation);
    }
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = result_cache_.find(key);
    if (it != result_cache_.end()) {
      auto exp = expected.lock();
      if (!exp || it->second == exp) {
        result_cache_.erase(it);
      }
    }
  }

  void entry_timeout(const K& key,
                     const std::weak_ptr<ResponseCacheEntry<V>>& expected) {
    if (metrics_) {
      metrics_->inc_evictions(EvictionReason::Time);
    }
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = result_cache_.find(key);
    if (it != result_cache_.end()) {
      auto exp = expected.lock();
      if (!exp || it->second == exp) {
        result_cache_.erase(it);
      }
    }
  }

  void record_observer_removed(const K& key,
                               const std::shared_ptr<ResponseCacheEntry<V>>& entry) {
    std::lock_guard<std::mutex> lock(mutex_);
    const std::int64_t now = clock_->time_msec();
    entry->last_observer_removed_time_ms = now;
    if (prune_timer_ && timeout_.has_value() && timeout_->as_millis() > 0) {
      prune_timer_->insert(now, key, now + timeout_->as_millis());
    }
  }

  pcp::util::Clock* clock_ = nullptr;
  std::string name_;
  std::string server_name_;
  std::optional<pcp::util::Duration> timeout_;
  bool enable_logging_ = true;

  mutable std::mutex mutex_;
  std::unordered_map<K, std::shared_ptr<ResponseCacheEntry<V>>, Hash, KeyEqual>
      result_cache_;
  std::unique_ptr<pcp::util::WheelTimer<K, Hash, KeyEqual>> prune_timer_;

  std::shared_ptr<LifetimeSlot> lifetime_slot_;
  std::shared_ptr<pcp::util::LoopingCall> prune_loop_;
  std::shared_ptr<CacheMetric> metrics_;
};

// ============================================================================
// CachedCall<V> и RetryOnExceptionCachedCall<V>
// (точный перевод synapse/util/caches/cached_call.py)
// ============================================================================

template <typename V>
class CachedCall {
 public:
  using CallableFn = std::function<V()>;

  explicit CachedCall(CallableFn fn) : callable_(std::move(fn)) {
    if (!callable_) {
      throw std::invalid_argument("CachedCall callable cannot be empty");
    }
  }

  CachedCall(const CachedCall&) = delete;
  CachedCall& operator=(const CachedCall&) = delete;

  // Запускает вычисление при первом вызове и разделяет результат (или исключение)
  // между всеми параллельными и последующими вызывающими потоками.
  V get() {
    CallableFn to_invoke;
    {
      std::unique_lock<std::mutex> lock(mutex_);
      if (state_ == State::NotStarted) {
        state_ = State::InFlight;
        // Сразу освобождаем callable_, чтобы захваченные ресурсы могли быть уничтожены.
        to_invoke = std::move(callable_);
        callable_ = nullptr;
      } else if (state_ == State::InFlight) {
        lock.unlock();
        pcp::logging::yield_context_around([&]() {
          std::unique_lock<std::mutex> wait_lock(mutex_);
          cv_.wait(wait_lock, [&]() {
            return state_ == State::CompletedValue || state_ == State::CompletedException;
          });
        });
        std::lock_guard<std::mutex> done_lock(mutex_);
        return return_completed_locked();
      } else {
        return return_completed_locked();
      }
    }

    try {
      if constexpr (std::is_void_v<V>) {
        to_invoke();
        {
          std::lock_guard<std::mutex> lock(mutex_);
          value_ = std::monostate{};
          state_ = State::CompletedValue;
        }
        cv_.notify_all();
        return;
      } else {
        V result = to_invoke();
        {
          std::lock_guard<std::mutex> lock(mutex_);
          value_ = result;
          state_ = State::CompletedValue;
        }
        cv_.notify_all();
        return result;
      }
    } catch (...) {
      std::exception_ptr ex = std::current_exception();
      {
        std::lock_guard<std::mutex> lock(mutex_);
        error_ = ex;
        state_ = State::CompletedException;
      }
      cv_.notify_all();
      std::rethrow_exception(ex);
    }
  }

  bool is_started() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return state_ != State::NotStarted;
  }

  bool is_completed() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return state_ == State::CompletedValue || state_ == State::CompletedException;
  }

 private:
  enum class State : std::uint8_t {
    NotStarted,
    InFlight,
    CompletedValue,
    CompletedException,
  };

  V return_completed_locked() const {
    if (state_ == State::CompletedException) {
      std::rethrow_exception(error_);
    }
    if constexpr (!std::is_void_v<V>) {
      return *value_;
    }
  }

  mutable std::mutex mutex_;
  mutable std::condition_variable cv_;
  State state_ = State::NotStarted;
  CallableFn callable_;
  std::optional<detail::DeferredStorageT<V>> value_;
  std::exception_ptr error_;
};

// Обёртка над CachedCall, повторяющая попытку при следующем вызове get(),
// если предыдущее вычисление завершилось исключением (RetryOnExceptionCachedCall).
template <typename V>
class RetryOnExceptionCachedCall {
 public:
  using CallableFn = std::function<V()>;

  explicit RetryOnExceptionCachedCall(CallableFn fn) : fn_(std::move(fn)) {
    if (!fn_) {
      throw std::invalid_argument("RetryOnExceptionCachedCall callable cannot be empty");
    }
    current_call_ = make_call();
  }

  RetryOnExceptionCachedCall(const RetryOnExceptionCachedCall&) = delete;
  RetryOnExceptionCachedCall& operator=(const RetryOnExceptionCachedCall&) = delete;

  V get() {
    std::shared_ptr<CachedCall<V>> call;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      call = current_call_;
    }
    return call->get();
  }

 private:
  std::shared_ptr<CachedCall<V>> make_call() {
    return std::make_shared<CachedCall<V>>([this]() -> V {
      try {
        if constexpr (std::is_void_v<V>) {
          fn_();
          return;
        } else {
          return fn_();
        }
      } catch (...) {
        // Вызов бросил исключение: подменяем внутренний CachedCall для следующей попытки.
        {
          std::lock_guard<std::mutex> lock(mutex_);
          current_call_ = make_call();
        }
        throw;
      }
    });
  }

  CallableFn fn_;
  mutable std::mutex mutex_;
  std::shared_ptr<CachedCall<V>> current_call_;
};

// Предварительные объявления явных инстанциаций для частых специализаций.
extern template class ObservableDeferred<std::string>;
extern template class ObservableDeferred<pcp::Json>;
extern template class DeferredCache<std::string, std::string>;
extern template class DeferredCache<std::string, pcp::Json>;
extern template class ResponseCache<std::string, pcp::Json>;
extern template class CachedCall<std::string>;
extern template class RetryOnExceptionCachedCall<std::string>;

}  // namespace pcp::util::caches
