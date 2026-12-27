#pragma once

#include "pcp/pch.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/util/caches/lrucache.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"

#include <cmath>
#include <concepts>
#include <span>

namespace pcp::util::caches {

namespace detail {

// Проверяет взаимоисключаемость флагов iterable и size_callback (expiringcache.py).
void validate_expiring_cache_options(bool iterable, bool has_size_callback);

// Логирует отладочное сообщение после прохода _prune_cache в ExpiringCache.
void log_expiring_cache_prune(const std::string& cache_name,
                              std::size_t before_len,
                              std::size_t after_len);

// Выполняет проверку принадлежности потоку (аналог check_thread в dictionary_cache.py).
void enforce_cache_thread(std::mutex& thread_mutex,
                          std::optional<std::thread::id>& expected_thread);

// Стандартная функция текущего времени (секунды с начала эпохи Unix) для TtlCache.
double default_ttl_timer() noexcept;

}  // namespace detail

// ============================================================================
// TreeCache<V, KeyElem> — древовидное хранилище с O(subtree) удалением поддеревьев
// (точный перевод synapse/util/caches/treecache.py)
// ============================================================================

template <typename V,
          typename KeyElem = std::string,
          typename Hash = CacheKeyHash<KeyElem>,
          typename KeyEqual = std::equal_to<KeyElem>>
class TreeCache {
 public:
  using Key = std::vector<KeyElem>;
  using KeyElementType = KeyElem;
  using ValueType = V;

  struct Node;
  using Entry = std::variant<std::unique_ptr<Node>, V>;

  // Узел дерева, отделяющий промежуточные уровни от хранимых листовых значений
  // (аналог TreeCacheNode из treecache.py).
  struct Node {
    std::unordered_map<KeyElem, Entry, Hash, KeyEqual> children;
  };

  TreeCache() : root_(std::make_unique<Node>()) {}

  TreeCache(const TreeCache&) = delete;
  TreeCache& operator=(const TreeCache&) = delete;
  TreeCache(TreeCache&&) noexcept = default;
  TreeCache& operator=(TreeCache&&) noexcept = default;

  // Вставляет или заменяет листовое значение по полному составному ключу.
  void set(std::span<const KeyElem> key, V value) {
    if (key.empty()) {
      throw std::invalid_argument("TreeCache key cannot be empty");
    }

    Node* node = root_.get();
    for (std::size_t i = 0; i + 1 < key.size(); ++i) {
      auto it = node->children.find(key[i]);
      if (it == node->children.end()) {
        auto next = std::make_unique<Node>();
        Node* raw_next = next.get();
        node->children.emplace(key[i], Entry(std::move(next)));
        node = raw_next;
      } else {
        auto* child_node = std::get_if<std::unique_ptr<Node>>(&it->second);
        if (child_node == nullptr) {
          throw std::invalid_argument("value conflicts with an existing subtree");
        }
        node = child_node->get();
      }
    }

    const KeyElem& leaf_key = key.back();
    auto leaf_it = node->children.find(leaf_key);
    if (leaf_it != node->children.end()) {
      if (std::holds_alternative<std::unique_ptr<Node>>(leaf_it->second)) {
        throw std::invalid_argument("value conflicts with an existing subtree");
      }
      leaf_it->second = Entry(std::move(value));
    } else {
      node->children.emplace(leaf_key, Entry(std::move(value)));
      ++size_;
    }
  }

  void set(const Key& key, V value) {
    set(std::span<const KeyElem>(key), std::move(value));
  }

  void set(std::initializer_list<KeyElem> key, V value) {
    set(std::span<const KeyElem>(key.begin(), key.size()), std::move(value));
  }

  // Возвращает указатель на запись (лист V или промежуточный узел Node) для полного
  // или частичного ключа, либо nullptr при отсутствии.
  Entry* get(std::span<const KeyElem> key) {
    if (key.empty()) {
      return nullptr;
    }
    Node* node = root_.get();
    for (std::size_t i = 0; i + 1 < key.size(); ++i) {
      auto it = node->children.find(key[i]);
      if (it == node->children.end()) {
        return nullptr;
      }
      auto* child_node = std::get_if<std::unique_ptr<Node>>(&it->second);
      if (child_node == nullptr) {
        return nullptr;
      }
      node = child_node->get();
    }
    auto it = node->children.find(key.back());
    if (it == node->children.end()) {
      return nullptr;
    }
    return &it->second;
  }

  const Entry* get(std::span<const KeyElem> key) const {
    if (key.empty()) {
      return nullptr;
    }
    const Node* node = root_.get();
    for (std::size_t i = 0; i + 1 < key.size(); ++i) {
      auto it = node->children.find(key[i]);
      if (it == node->children.end()) {
        return nullptr;
      }
      const auto* child_node = std::get_if<std::unique_ptr<Node>>(&it->second);
      if (child_node == nullptr) {
        return nullptr;
      }
      node = child_node->get();
    }
    auto it = node->children.find(key.back());
    if (it == node->children.end()) {
      return nullptr;
    }
    return &it->second;
  }

  Entry* get(const Key& key) { return get(std::span<const KeyElem>(key)); }
  const Entry* get(const Key& key) const { return get(std::span<const KeyElem>(key)); }
  Entry* get(std::initializer_list<KeyElem> key) {
    return get(std::span<const KeyElem>(key.begin(), key.size()));
  }
  const Entry* get(std::initializer_list<KeyElem> key) const {
    return get(std::span<const KeyElem>(key.begin(), key.size()));
  }

  // Возвращает указатель на листовое значение (nullptr, если ключ отсутствует или является поддеревом).
  V* get_leaf(std::span<const KeyElem> key) {
    Entry* entry = get(key);
    if (entry == nullptr) {
      return nullptr;
    }
    return std::get_if<V>(entry);
  }

  const V* get_leaf(std::span<const KeyElem> key) const {
    const Entry* entry = get(key);
    if (entry == nullptr) {
      return nullptr;
    }
    return std::get_if<V>(entry);
  }

  V* get_leaf(const Key& key) { return get_leaf(std::span<const KeyElem>(key)); }
  const V* get_leaf(const Key& key) const {
    return get_leaf(std::span<const KeyElem>(key));
  }

  bool contains(std::span<const KeyElem> key) const { return get(key) != nullptr; }
  bool contains(const Key& key) const { return contains(std::span<const KeyElem>(key)); }
  bool contains(std::initializer_list<KeyElem> key) const {
    return contains(std::span<const KeyElem>(key.begin(), key.size()));
  }

  // Удаляет лист или целое поддерево по полному либо префиксному ключу,
  // подчищая опустевшие родительские узлы и пересчитывая size_.
  std::optional<Entry> pop(std::span<const KeyElem> key) {
    if (key.empty()) {
      throw std::invalid_argument("TreeCache key cannot be empty");
    }

    // Сохраняем цепочку (родительский узел, ключ дочернего узла) для очистки снизу вверх.
    std::vector<std::pair<Node*, KeyElem>> path;
    path.reserve(key.size());

    Node* node = root_.get();
    for (std::size_t i = 0; i + 1 < key.size(); ++i) {
      auto it = node->children.find(key[i]);
      if (it == node->children.end()) {
        return std::nullopt;
      }
      auto* child_node = std::get_if<std::unique_ptr<Node>>(&it->second);
      if (child_node == nullptr) {
        // Вышли за пределы дерева (попытались спуститься глубже листа).
        throw std::invalid_argument("pop() key too long");
      }
      path.emplace_back(node, key[i]);
      node = child_node->get();
    }

    auto leaf_it = node->children.find(key.back());
    if (leaf_it == node->children.end()) {
      return std::nullopt;
    }

    Entry popped = std::move(leaf_it->second);
    node->children.erase(leaf_it);

    // Поднимаемся вверх по дереву и удаляем все опустевшие узлы.
    Node* current = node;
    for (auto it = path.rbegin(); it != path.rend(); ++it) {
      if (!current->children.empty()) {
        break;
      }
      Node* parent = it->first;
      parent->children.erase(it->second);
      current = parent;
    }

    const std::size_t removed_count = count_leaves(popped);
    size_ = (size_ >= removed_count) ? (size_ - removed_count) : 0;
    return popped;
  }

  std::optional<Entry> pop(const Key& key) { return pop(std::span<const KeyElem>(key)); }
  std::optional<Entry> pop(std::initializer_list<KeyElem> key) {
    return pop(std::span<const KeyElem>(key.begin(), key.size()));
  }

  void clear() {
    size_ = 0;
    root_ = std::make_unique<Node>();
  }

  std::size_t size() const noexcept { return size_; }
  std::size_t len() const noexcept { return size_; }
  bool empty() const noexcept { return size_ == 0; }

  const Node& root() const noexcept { return *root_; }
  Node& root() noexcept { return *root_; }

  // Рекурсивный подсчёт числа листьев в Entry.
  static std::size_t count_leaves(const Entry& entry) noexcept {
    if (const auto* node_ptr = std::get_if<std::unique_ptr<Node>>(&entry)) {
      return count_leaves_in_node(**node_ptr);
    }
    return 1;
  }

  static std::size_t count_leaves_in_node(const Node& node) noexcept {
    std::size_t total = 0;
    for (const auto& child_entry : node.children) {
      total += count_leaves(child_entry.second);
    }
    return total;
  }

  // Аналог iterate_tree_cache_entry: вызывает fn для каждого листа поддерева.
  template <typename Fn>
  static void for_each_leaf(Entry& entry, Fn&& fn) {
    if (auto* node_ptr = std::get_if<std::unique_ptr<Node>>(&entry)) {
      for_each_leaf_in_node(**node_ptr, std::forward<Fn>(fn));
    } else {
      fn(std::get<V>(entry));
    }
  }

  template <typename Fn>
  static void for_each_leaf(const Entry& entry, Fn&& fn) {
    if (const auto* node_ptr = std::get_if<std::unique_ptr<Node>>(&entry)) {
      for_each_leaf_in_node(**node_ptr, std::forward<Fn>(fn));
    } else {
      fn(std::get<V>(entry));
    }
  }

  template <typename Fn>
  static void for_each_leaf_in_node(Node& node, Fn&& fn) {
    for (auto& child_entry : node.children) {
      for_each_leaf(child_entry.second, fn);
    }
  }

  template <typename Fn>
  static void for_each_leaf_in_node(const Node& node, Fn&& fn) {
    for (const auto& child_entry : node.children) {
      for_each_leaf(child_entry.second, fn);
    }
  }

  // Аналог iterate_tree_cache_items: вызывает fn(full_key, leaf_value) для всех листьев.
  template <typename Fn>
  static void for_each_item(const Key& prefix, const Entry& entry, Fn&& fn) {
    Key buffer = prefix;
    for_each_item_impl(buffer, entry, fn);
  }

  template <typename Fn>
  static void for_each_item_in_node(const Key& prefix, const Node& node, Fn&& fn) {
    Key buffer = prefix;
    for_each_item_node_impl(buffer, node, fn);
  }

  // Возвращает копии всех листовых значений дерева (доступно для копируемых V).
  std::vector<V> values() const
    requires std::copy_constructible<V>
  {
    std::vector<V> out;
    out.reserve(size_);
    for_each_leaf_in_node(*root_, [&](const V& v) { out.push_back(v); });
    return out;
  }

  // Возвращает копии всех пар (полный ключ, значение) дерева.
  std::vector<std::pair<Key, V>> items() const
    requires std::copy_constructible<V>
  {
    std::vector<std::pair<Key, V>> out;
    out.reserve(size_);
    for_each_item_in_node({}, *root_, [&](const Key& full_key, const V& v) {
      out.emplace_back(full_key, v);
    });
    return out;
  }

 private:
  template <typename Fn>
  static void for_each_item_impl(Key& current_key, const Entry& entry, Fn& fn) {
    if (const auto* node_ptr = std::get_if<std::unique_ptr<Node>>(&entry)) {
      for_each_item_node_impl(current_key, **node_ptr, fn);
    } else {
      fn(current_key, std::get<V>(entry));
    }
  }

  template <typename Fn>
  static void for_each_item_node_impl(Key& current_key, const Node& node, Fn& fn) {
    for (const auto& [sub_key, sub_entry] : node.children) {
      current_key.push_back(sub_key);
      for_each_item_impl(current_key, sub_entry, fn);
      current_key.pop_back();
    }
  }

  std::size_t size_ = 0;
  std::unique_ptr<Node> root_;
};

// Свободные вспомогательные функции, зеркалящие iterate_tree_cache_entry и iterate_tree_cache_items.
template <typename V,
          typename KeyElem = std::string,
          typename Hash = CacheKeyHash<KeyElem>,
          typename KeyEqual = std::equal_to<KeyElem>>
  requires std::copy_constructible<V>
std::vector<V> iterate_tree_cache_entry(
    const typename TreeCache<V, KeyElem, Hash, KeyEqual>::Entry& entry) {
  std::vector<V> out;
  TreeCache<V, KeyElem, Hash, KeyEqual>::for_each_leaf(
      entry, [&](const V& val) { out.push_back(val); });
  return out;
}

template <typename V,
          typename KeyElem = std::string,
          typename Hash = CacheKeyHash<KeyElem>,
          typename KeyEqual = std::equal_to<KeyElem>>
  requires std::copy_constructible<V>
std::vector<std::pair<std::vector<KeyElem>, V>> iterate_tree_cache_items(
    const std::vector<KeyElem>& prefix,
    const typename TreeCache<V, KeyElem, Hash, KeyEqual>::Entry& entry) {
  std::vector<std::pair<std::vector<KeyElem>, V>> out;
  TreeCache<V, KeyElem, Hash, KeyEqual>::for_each_item(
      prefix, entry, [&](const std::vector<KeyElem>& full_key, const V& val) {
        out.emplace_back(full_key, val);
      });
  return out;
}

// ============================================================================
// TreeLruCache<V, KeyElem> — LruCache на базе TreeCache (cache_type=TreeCache)
// Поддерживает get_multi(prefix) и del_multi(prefix) / invalidate(prefix).
// ============================================================================

template <typename V,
          typename KeyElem = std::string,
          typename Hash = CacheKeyHash<KeyElem>,
          typename KeyEqual = std::equal_to<KeyElem>>
class TreeLruCache {
 public:
  using Key = std::vector<KeyElem>;
  using ValueType = V;
  using SizeCallback = std::function<std::size_t(const V&)>;

  explicit TreeLruCache(LruCacheOptions<Key, V> options)
      : clock_(options.clock),
        server_name_(std::move(options.server_name)),
        cache_name_(std::move(options.cache_name)),
        apply_cache_factor_from_config_(options.apply_cache_factor_from_config),
        prune_unread_entries_(options.prune_unread_entries),
        size_callback_(std::move(options.size_callback)),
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

      resize_guard_ = register_resizable_cache_callback(
          *cache_name_, [this](double factor) { this->set_cache_factor(factor); });
    }
  }

  ~TreeLruCache() {
    resize_guard_.reset();
    if (metrics_) {
      metrics_->detach();
    }
    {
      std::lock_guard<std::mutex> life_lock(lifetime_slot_->mutex);
      lifetime_slot_->alive = false;
    }
    try {
      clear();
    } catch (...) {
    }
  }

  TreeLruCache(const TreeLruCache&) = delete;
  TreeLruCache& operator=(const TreeLruCache&) = delete;

  // Поиск листового значения по полному ключу.
  std::optional<V> get(const Key& key,
                       std::span<const InvalidationCallback> callbacks = {},
                       bool update_metrics = true,
                       bool update_last_access = true) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto* leaf = cache_.get_leaf(key);
    if (leaf != nullptr) {
      Node* node = leaf->get();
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

  std::optional<V> get(const Key& key,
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

  // Возвращает все пары (полный ключ, значение) под заданным префиксным ключом
  // (аналог LruCache.get_multi из lrucache.py).
  std::optional<std::vector<std::pair<Key, V>>> get_multi(
      const Key& prefix_key, bool update_metrics = true) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto* entry = cache_.get(prefix_key);
    if (entry == nullptr) {
      if (update_metrics && metrics_) {
        metrics_->inc_misses();
      }
      return std::nullopt;
    }
    if (update_metrics && metrics_) {
      metrics_->inc_hits();
    }
    std::vector<std::pair<Key, V>> result;
    BackingTree::for_each_item(
        prefix_key, *entry, [&](const Key& full_key, const std::unique_ptr<Node>& node) {
          result.emplace_back(full_key, node->value);
        });
    return result;
  }

  void set(const Key& key,
           V value,
           std::span<const InvalidationCallback> callbacks = {}) {
    std::vector<InvalidationCallback> pending_callbacks;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      auto* leaf = cache_.get_leaf(key);
      if (leaf != nullptr) {
        Node* node = leaf->get();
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

  void set(const Key& key, V value, const InvalidationCallback& callback) {
    if (callback) {
      std::array<InvalidationCallback, 1> arr{callback};
      set(key, std::move(value), arr);
    } else {
      set(key, std::move(value), std::span<const InvalidationCallback>{});
    }
  }

  void prefill(const Key& key,
               V value,
               std::span<const InvalidationCallback> callbacks = {}) {
    set(key, std::move(value), callbacks);
  }

  std::optional<V> pop(const Key& key) {
    std::vector<InvalidationCallback> pending_callbacks;
    std::optional<V> result;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      auto* leaf = cache_.get_leaf(key);
      if (leaf != nullptr) {
        auto popped = cache_.pop(key);
        if (popped.has_value()) {
          auto& node_ptr = std::get<std::unique_ptr<Node>>(*popped);
          const std::size_t evicted_len =
              delete_node_locked(node_ptr.get(), pending_callbacks);
          if (metrics_) {
            metrics_->inc_evictions(EvictionReason::Invalidation,
                                    static_cast<std::int64_t>(evicted_len));
          }
          result = std::move(node_ptr->value);
        }
      }
    }
    run_callbacks(pending_callbacks);
    return result;
  }

  // Удаляет запись или всё поддерево по полному либо усечённому префиксному ключу.
  void del_multi(const Key& key_or_prefix) {
    std::vector<InvalidationCallback> pending_callbacks;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      auto popped = cache_.pop(key_or_prefix);
      if (popped.has_value()) {
        BackingTree::for_each_leaf(
            *popped, [&](std::unique_ptr<Node>& node_ptr) {
              delete_node_locked(node_ptr.get(), pending_callbacks);
            });
      }
    }
    run_callbacks(pending_callbacks);
  }

  void invalidate(const Key& key_or_prefix) { del_multi(key_or_prefix); }
  void invalidate_all() { clear(); }

  void clear() {
    std::vector<InvalidationCallback> pending_callbacks;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      BackingTree::for_each_leaf_in_node(
          cache_.root(), [&](std::unique_ptr<Node>& node_ptr) {
            extract_callbacks(node_ptr.get(), pending_callbacks);
            drop_node_from_lists_locked(node_ptr.get());
          });
      cache_.clear();
      cached_cache_len_ = 0;
      if (track_memory_usage() && metrics_) {
        metrics_->clear_memory_usage();
      }
    }
    run_callbacks(pending_callbacks);
  }

  bool contains(const Key& key) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return cache_.contains(key);
  }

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

  std::shared_ptr<CacheMetric> metrics() const noexcept { return metrics_; }

 private:
  struct LocalLink {
    LocalLink* prev = nullptr;
    LocalLink* next = nullptr;
  };

  struct Node : LocalLink {
    std::uint64_t node_id = 0;
    Key key;
    V value;
    std::vector<InvalidationCallback> callbacks;
    std::size_t memory = 0;
    std::unique_ptr<GlobalLruNode> global_node;

    Node(std::uint64_t id, Key k, V v)
        : node_id(id), key(std::move(k)), value(std::move(v)) {}
  };

  using BackingTree = TreeCache<std::unique_ptr<Node>, KeyElem, Hash, KeyEqual>;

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
    return size_callback_ ? cached_cache_len_ : cache_.size();
  }

  static void add_callbacks_to_node(Node* node,
                                    std::span<const InvalidationCallback> callbacks) {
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

  void drop_entry_from_global_expiry(const Key& key, std::uint64_t expected_node_id) {
    std::vector<InvalidationCallback> pending_callbacks;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      auto* leaf = cache_.get_leaf(key);
      if (leaf == nullptr || (*leaf)->node_id != expected_node_id) {
        return;
      }
      auto popped = cache_.pop(key);
      if (popped.has_value()) {
        auto& node_ptr = std::get<std::unique_ptr<Node>>(*popped);
        const std::size_t evicted_len =
            delete_node_locked(node_ptr.get(), pending_callbacks);
        if (metrics_) {
          metrics_->inc_evictions(EvictionReason::Time,
                                  static_cast<std::int64_t>(evicted_len));
        }
      }
    }
    run_callbacks(pending_callbacks);
  }

  void add_node_locked(const Key& key,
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

    if (track_memory_usage() && metrics_) {
      raw->memory = compute_node_memory_locked(raw);
      metrics_->inc_memory_usage(static_cast<std::int64_t>(raw->memory));
    }

    cache_.set(key, std::move(node));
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
    if (track_memory_usage() && metrics_) {
      metrics_->dec_memory_usage(static_cast<std::int64_t>(node->memory));
    }
    return deleted_len;
  }

  void evict_locked(std::vector<InvalidationCallback>& pending_callbacks) {
    while (cache_len_locked() > max_size_ && list_root_.prev != &list_root_) {
      Node* oldest = static_cast<Node*>(list_root_.prev);
      Key key_copy = oldest->key;
      auto popped = cache_.pop(key_copy);
      if (!popped.has_value()) {
        drop_node_from_lists_locked(oldest);
        break;
      }
      auto& node_ptr = std::get<std::unique_ptr<Node>>(*popped);
      const std::size_t evicted_len =
          delete_node_locked(node_ptr.get(), pending_callbacks);
      if (metrics_) {
        metrics_->inc_evictions(EvictionReason::Size,
                                static_cast<std::int64_t>(evicted_len));
      }
    }
  }

  struct LifetimeSlot {
    std::mutex mutex;
    bool alive = true;
  };

  pcp::util::Clock* clock_ = nullptr;
  std::string server_name_;
  std::optional<std::string> cache_name_;
  bool apply_cache_factor_from_config_ = true;
  bool prune_unread_entries_ = true;
  SizeCallback size_callback_;

  std::size_t original_max_size_ = 0;
  double cache_size_factor_ = 1.0;
  std::size_t max_size_ = 0;
  std::size_t cached_cache_len_ = 0;
  std::uint64_t next_node_id_ = 0;

  mutable std::mutex mutex_;
  LocalLink list_root_;
  BackingTree cache_;

  std::shared_ptr<LifetimeSlot> lifetime_slot_;
  std::shared_ptr<CacheMetric> metrics_;
  ResizableCacheGuard resize_guard_;
};

// ============================================================================
// DictionaryCache<K, DictK, DictV> — кэш полных и частичных словарей
// (точный перевод synapse/util/caches/dictionary_cache.py)
// ============================================================================

template <typename DictK,
          typename DictV,
          typename HashDictK = CacheKeyHash<DictK>,
          typename EqDictK = std::equal_to<DictK>>
struct DictionaryEntry {
  bool full = false;
  std::unordered_set<DictK, HashDictK, EqDictK> known_absent;
  std::unordered_map<DictK, DictV, HashDictK, EqDictK> value;

  std::size_t size() const noexcept { return value.size(); }
  std::size_t len() const noexcept { return value.size(); }
};

template <typename K,
          typename DictK,
          typename DictV,
          typename HashK = CacheKeyHash<K>,
          typename EqK = std::equal_to<K>,
          typename HashDictK = CacheKeyHash<DictK>,
          typename EqDictK = std::equal_to<DictK>>
class DictionaryCache {
 public:
  using EntryType = DictionaryEntry<DictK, DictV, HashDictK, EqDictK>;
  using DictMap = std::unordered_map<DictK, DictV, HashDictK, EqDictK>;

  DictionaryCache(std::string name,
                  pcp::util::Clock& clock,
                  std::string server_name,
                  std::size_t max_entries = 1000)
      : name_(std::move(name)),
        cache_(LruCacheOptions<TreeKey, StoredValue>{
            .max_size = max_entries,
            .clock = &clock,
            .server_name = std::move(server_name),
            .cache_name = name_,
            .size_callback = [](const StoredValue& v) -> std::size_t {
              if (std::holds_alternative<PerKeyValue>(v)) {
                return 1;
              }
              return std::get<DictMap>(v).size();
            },
            .metrics_collection_callback = nullptr,
            .apply_cache_factor_from_config = true,
            .prune_unread_entries = true,
            .extra_index_cb = nullptr,
        }) {}

  void set_enforce_single_thread(bool enforce) noexcept {
    enforce_single_thread_.store(enforce, std::memory_order_release);
  }

  void check_thread() {
    detail::enforce_cache_thread(thread_mutex_, expected_thread_);
  }

  std::uint64_t sequence() const noexcept {
    std::lock_guard<std::mutex> lock(seq_mutex_);
    return sequence_;
  }

  const std::string& name() const noexcept { return name_; }

  // Получает полный словарь для ключа (аналог get(key, dict_keys=None)).
  EntryType get(const K& key) {
    const TreeKey full_key = make_full_key(key);
    auto found = cache_.get(full_key);
    if (found.has_value()) {
      return EntryType{
          .full = true,
          .known_absent = {},
          .value = std::get<DictMap>(std::move(*found)),
      };
    }
    return EntryType{.full = false, .known_absent = {}, .value = {}};
  }

  // Получает запрошенное подмножество ключей словаря (аналог get(key, dict_keys)).
  template <typename Range>
  EntryType get(const K& key, const Range& dict_keys) {
    DictMap values;
    std::unordered_set<DictK, HashDictK, EqDictK> known_absent;
    std::vector<DictK> missing;

    for (const auto& dict_key : dict_keys) {
      auto found = cache_.get(make_item_key(key, dict_key));
      if (!found.has_value()) {
        missing.push_back(dict_key);
        continue;
      }
      const auto& per_key = std::get<PerKeyValue>(*found);
      if (!per_key.value.has_value()) {
        known_absent.insert(dict_key);
      } else {
        values.emplace(dict_key, *per_key.value);
      }
    }

    if (missing.empty()) {
      return EntryType{
          .full = false,
          .known_absent = std::move(known_absent),
          .value = std::move(values),
      };
    }

    // Проверяем наличие полного словаря БЕЗ обновления last_access (как в dictionary_cache.py).
    auto full_entry = cache_.get(make_full_key(key),
                                 std::span<const InvalidationCallback>{},
                                 /*update_metrics=*/true,
                                 /*update_last_access=*/false);
    if (!full_entry.has_value()) {
      return EntryType{
          .full = false,
          .known_absent = std::move(known_absent),
          .value = std::move(values),
      };
    }

    const auto& full_dict = std::get<DictMap>(*full_entry);
    for (const auto& dict_key : missing) {
      auto it = full_dict.find(dict_key);
      if (it != full_dict.end()) {
        cache_.set(make_item_key(key, dict_key),
                   StoredValue(PerKeyValue{it->second}));
        values.emplace(dict_key, it->second);
      } else {
        cache_.set(make_item_key(key, dict_key),
                   StoredValue(PerKeyValue{std::nullopt}));
      }
    }

    // При попадании в полный словарь full == true и known_absent пусто.
    return EntryType{
        .full = true,
        .known_absent = {},
        .value = std::move(values),
    };
  }

  // Перегрузка с std::optional<std::vector<DictK>> для прямого соответствия None | Iterable.
  EntryType get(const K& key, const std::optional<std::vector<DictK>>& dict_keys) {
    if (!dict_keys.has_value()) {
      return get(key);
    }
    return get(key, *dict_keys);
  }

  // Инвалидирует полный словарь и все индивидуальные ключи для заданного key.
  void invalidate(const K& key) {
    if (enforce_single_thread_.load(std::memory_order_acquire)) {
      check_thread();
    }
    std::lock_guard<std::mutex> lock(seq_mutex_);
    // Инкремент sequence предотвращает гонку SELECT с INSERT (SYN-369).
    ++sequence_;
    cache_.del_multi(TreeKey{TreeKeyPart(OuterKey{key})});
  }

  void invalidate_all() {
    if (enforce_single_thread_.load(std::memory_order_acquire)) {
      check_thread();
    }
    std::lock_guard<std::mutex> lock(seq_mutex_);
    ++sequence_;
    cache_.clear();
  }

  // Обновляет полный словарь, только если sequence совпадает с текущей.
  void update(std::uint64_t expected_sequence, const K& key, const DictMap& value) {
    if (enforce_single_thread_.load(std::memory_order_acquire)) {
      check_thread();
    }
    std::lock_guard<std::mutex> lock(seq_mutex_);
    if (sequence_ == expected_sequence) {
      cache_.set(make_full_key(key), StoredValue(value));
    }
  }

  // Обновляет подмножество ключей словаря; отсутствующие в value ключи из fetched_keys
  // помечаются как known_absent (sentinel).
  template <typename Range>
  void update(std::uint64_t expected_sequence,
              const K& key,
              const DictMap& value,
              const Range& fetched_keys) {
    if (enforce_single_thread_.load(std::memory_order_acquire)) {
      check_thread();
    }
    std::lock_guard<std::mutex> lock(seq_mutex_);
    if (sequence_ != expected_sequence) {
      return;
    }

    for (const auto& [dict_key, dict_val] : value) {
      cache_.set(make_item_key(key, dict_key), StoredValue(PerKeyValue{dict_val}));
    }

    for (const auto& dict_key : fetched_keys) {
      if (value.find(dict_key) != value.end()) {
        continue;
      }
      cache_.set(make_item_key(key, dict_key), StoredValue(PerKeyValue{std::nullopt}));
    }
  }

  std::shared_ptr<CacheMetric> metrics() const noexcept { return cache_.metrics(); }
  std::size_t size() const { return cache_.size(); }
  std::size_t len() const { return cache_.len(); }

 private:
  // Две обёртки гарантируют различимость типов в std::variant, даже если K == DictK.
  struct OuterKey {
    K key;
    bool operator==(const OuterKey& other) const { return EqK{}(key, other.key); }
  };

  struct InnerKey {
    // std::nullopt соответствует _FullCacheKey.KEY из dictionary_cache.py.
    std::optional<DictK> dict_key;
    bool operator==(const InnerKey& other) const {
      if (dict_key.has_value() != other.dict_key.has_value()) {
        return false;
      }
      return !dict_key.has_value() || EqDictK{}(*dict_key, *other.dict_key);
    }
  };

  using TreeKeyPart = std::variant<OuterKey, InnerKey>;
  using TreeKey = std::vector<TreeKeyPart>;

  struct TreeKeyPartHash {
    std::size_t operator()(const TreeKeyPart& part) const {
      if (const auto* outer = std::get_if<OuterKey>(&part)) {
        return hash_combine(0U, HashK{}(outer->key));
      }
      const auto& inner = std::get<InnerKey>(part);
      if (!inner.dict_key.has_value()) {
        return 0x517cc1b727220a95ULL;
      }
      return hash_combine(1U, HashDictK{}(*inner.dict_key));
    }
  };

  struct PerKeyValue {
    std::optional<DictV> value;
    bool operator==(const PerKeyValue& other) const = default;
  };

  using StoredValue = std::variant<PerKeyValue, DictMap>;

  static TreeKey make_full_key(const K& key) {
    return TreeKey{TreeKeyPart(OuterKey{key}), TreeKeyPart(InnerKey{std::nullopt})};
  }

  static TreeKey make_item_key(const K& key, const DictK& dict_key) {
    return TreeKey{TreeKeyPart(OuterKey{key}), TreeKeyPart(InnerKey{dict_key})};
  }

  std::string name_;
  TreeLruCache<StoredValue, TreeKeyPart, TreeKeyPartHash> cache_;

  mutable std::mutex seq_mutex_;
  std::uint64_t sequence_ = 0;

  std::atomic<bool> enforce_single_thread_{false};
  std::mutex thread_mutex_;
  std::optional<std::thread::id> expected_thread_;
};

// ============================================================================
// ExpiringCache<K, V> — кэш с ограничением размера и периодическим истечением TTL
// (точный перевод synapse/util/caches/expiringcache.py)
// ============================================================================

template <typename K, typename V>
struct ExpiringCacheOptions {
  std::string cache_name;
  std::string server_name;
  pcp::util::Clock* clock = nullptr;
  std::size_t max_len = 0;
  std::int64_t expiry_ms = 0;
  bool reset_expiry_on_get = false;
  bool iterable = false;
  std::function<std::size_t(const V&)> size_callback = nullptr;
};

template <typename K,
          typename V,
          typename Hash = CacheKeyHash<K>,
          typename KeyEqual = std::equal_to<K>>
class ExpiringCache {
 public:
  using SizeCallback = std::function<std::size_t(const V&)>;

  explicit ExpiringCache(ExpiringCacheOptions<K, V> options)
      : cache_name_(std::move(options.cache_name)),
        server_name_(std::move(options.server_name)),
        clock_(options.clock),
        original_max_size_(options.max_len),
        max_size_(compute_scaled_size(options.max_len, get_default_cache_factor())),
        expiry_ms_(options.expiry_ms),
        reset_expiry_on_get_(options.reset_expiry_on_get),
        size_callback_(std::move(options.size_callback)),
        lifetime_slot_(std::make_shared<LifetimeSlot>()) {
    detail::validate_expiring_cache_options(
        options.iterable, static_cast<bool>(size_callback_));
    if (options.iterable) {
      if constexpr (requires(const V& v) { v.size(); }) {
        size_callback_ = [](const V& v) -> std::size_t { return v.size(); };
      } else {
        throw std::invalid_argument(
            "ExpiringCache: `iterable=true` requires value type with .size()");
      }
    }

    metrics_ = register_cache(
        "expiring",
        cache_name_,
        server_name_,
        [this]() -> std::size_t { return this->len(); },
        [this]() -> std::optional<std::size_t> {
          const std::size_t ms = this->max_size();
          return ms > 0 ? std::optional<std::size_t>(ms) : std::nullopt;
        });

    resize_guard_ = register_resizable_cache_callback(
        cache_name_, [this](double factor) { this->set_cache_factor(factor); });

    if (expiry_ms_ > 0 && clock_ != nullptr) {
      std::weak_ptr<LifetimeSlot> weak_slot = lifetime_slot_;
      const double interval_sec = static_cast<double>(expiry_ms_) / 2000.0;
      prune_loop_ = clock_->looping_call(
          [this, weak_slot]() {
            if (auto slot = weak_slot.lock()) {
              std::lock_guard<std::mutex> life_lock(slot->mutex);
              if (!slot->alive) {
                return;
              }
              pcp::metrics::run_as_background_process(
                  "prune_cache", server_name_, [this]() { this->prune_cache(); });
            }
          },
          interval_sec);
    }
  }

  ExpiringCache(std::string cache_name,
                std::string server_name,
                pcp::util::Clock& clock,
                std::size_t max_len = 0,
                std::int64_t expiry_ms = 0,
                bool reset_expiry_on_get = false,
                bool iterable = false,
                SizeCallback size_callback = nullptr)
      : ExpiringCache(ExpiringCacheOptions<K, V>{
            .cache_name = std::move(cache_name),
            .server_name = std::move(server_name),
            .clock = &clock,
            .max_len = max_len,
            .expiry_ms = expiry_ms,
            .reset_expiry_on_get = reset_expiry_on_get,
            .iterable = iterable,
            .size_callback = std::move(size_callback),
        }) {}

  ~ExpiringCache() {
    {
      std::lock_guard<std::mutex> life_lock(lifetime_slot_->mutex);
      lifetime_slot_->alive = false;
    }
    if (prune_loop_) {
      prune_loop_->stop();
    }
    resize_guard_.reset();
    if (metrics_) {
      metrics_->detach();
    }
  }

  ExpiringCache(const ExpiringCache&) = delete;
  ExpiringCache& operator=(const ExpiringCache&) = delete;

  // Вставляет или обновляет значение с текущей временной меткой (аналог __setitem__).
  void set(const K& key, V value) {
    std::lock_guard<std::mutex> lock(mutex_);
    const std::int64_t now = current_time_msec();
    auto it = index_.find(key);
    if (it != index_.end()) {
      // OrderedDict.__setitem__ обновляет существующий ключ на прежней позиции.
      it->second->time = now;
      it->second->value = std::move(value);
    } else {
      entries_.push_back(CacheEntry{key, now, std::move(value)});
      auto list_it = std::prev(entries_.end());
      index_.emplace(list_it->key, list_it);
    }
    evict_locked();
  }

  // Вытесняет самые старые записи при превышении max_size_.
  void evict() {
    std::lock_guard<std::mutex> lock(mutex_);
    evict_locked();
  }

  // Получает значение по ключу, выбрасывая std::out_of_range при промахе (аналог __getitem__).
  V at(const K& key) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = index_.find(key);
    if (it == index_.end()) {
      if (metrics_) {
        metrics_->inc_misses();
      }
      throw std::out_of_range("Key not found in ExpiringCache");
    }
    if (metrics_) {
      metrics_->inc_hits();
    }
    if (reset_expiry_on_get_) {
      it->second->time = current_time_msec();
    }
    return it->second->value;
  }

  std::optional<V> get(const K& key) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = index_.find(key);
    if (it == index_.end()) {
      if (metrics_) {
        metrics_->inc_misses();
      }
      return std::nullopt;
    }
    if (metrics_) {
      metrics_->inc_hits();
    }
    if (reset_expiry_on_get_) {
      it->second->time = current_time_msec();
    }
    return it->second->value;
  }

  V get_or(const K& key, const V& default_value) {
    auto found = get(key);
    if (found.has_value()) {
      return std::move(*found);
    }
    return default_value;
  }

  // Удаляет и возвращает запись (инкрементирует EvictionReason::Invalidation).
  std::optional<V> pop(const K& key) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = index_.find(key);
    if (it == index_.end()) {
      return std::nullopt;
    }
    V value = std::move(it->second->value);
    const std::size_t sz = size_of_locked(value);
    entries_.erase(it->second);
    index_.erase(it);
    if (metrics_) {
      metrics_->inc_evictions(EvictionReason::Invalidation, static_cast<std::int64_t>(sz));
    }
    return value;
  }

  V pop_or(const K& key, const V& default_value) {
    auto removed = pop(key);
    if (removed.has_value()) {
      return std::move(*removed);
    }
    return default_value;
  }

  V pop_or_throw(const K& key) {
    auto removed = pop(key);
    if (!removed.has_value()) {
      throw std::out_of_range("Key not found in ExpiringCache::pop");
    }
    return std::move(*removed);
  }

  bool contains(const K& key) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return index_.find(key) != index_.end();
  }

  V setdefault(const K& key, V value) {
    auto existing = get(key);
    if (existing.has_value()) {
      return std::move(*existing);
    }
    V copy = value;
    set(key, std::move(value));
    return copy;
  }

  // Удаляет все записи, для которых (now - entry.time > expiry_ms_) (аналог _prune_cache).
  void prune_cache() {
    if (expiry_ms_ <= 0) {
      return;
    }
    std::size_t begin_length = 0;
    std::size_t after_length = 0;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      begin_length = len_locked();
      const std::int64_t now = current_time_msec();

      for (auto it = entries_.begin(); it != entries_.end();) {
        if (now - it->time > expiry_ms_) {
          const std::size_t sz = size_of_locked(it->value);
          index_.erase(it->key);
          it = entries_.erase(it);
          if (metrics_) {
            metrics_->inc_evictions(EvictionReason::Time, static_cast<std::int64_t>(sz));
          }
        } else {
          ++it;
        }
      }
      after_length = len_locked();
    }
    detail::log_expiring_cache_prune(cache_name_, begin_length, after_length);
  }

  std::size_t len() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return len_locked();
  }

  std::size_t size() const { return len(); }
  bool empty() const { return len() == 0; }

  void clear() {
    std::lock_guard<std::mutex> lock(mutex_);
    entries_.clear();
    index_.clear();
  }

  bool set_cache_factor(double factor) {
    std::lock_guard<std::mutex> lock(mutex_);
    const std::size_t new_size = compute_scaled_size(original_max_size_, factor);
    if (new_size != max_size_) {
      max_size_ = new_size;
      evict_locked();
      return true;
    }
    return false;
  }

  std::size_t max_size() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return max_size_;
  }

  std::shared_ptr<CacheMetric> metrics() const noexcept { return metrics_; }

 private:
  struct CacheEntry {
    K key;
    std::int64_t time = 0;
    V value;
  };

  struct LifetimeSlot {
    std::mutex mutex;
    bool alive = true;
  };

  using EntryList = std::list<CacheEntry>;

  static std::size_t compute_scaled_size(std::size_t base, double factor) noexcept {
    if (factor <= 0.0) {
      return 0;
    }
    return static_cast<std::size_t>(static_cast<double>(base) * factor);
  }

  std::int64_t current_time_msec() const noexcept {
    if (clock_ != nullptr) {
      return clock_->time_msec();
    }
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
  }

  std::size_t size_of_locked(const V& value) const {
    if (!size_callback_) {
      return 1;
    }
    return size_callback_(value);
  }

  std::size_t len_locked() const {
    if (!size_callback_) {
      return entries_.size();
    }
    std::size_t total = 0;
    for (const auto& entry : entries_) {
      total += size_callback_(entry.value);
    }
    return total;
  }

  void evict_locked() {
    while (max_size_ > 0 && len_locked() > max_size_ && !entries_.empty()) {
      auto front_it = entries_.begin();
      const std::size_t sz = size_of_locked(front_it->value);
      index_.erase(front_it->key);
      entries_.erase(front_it);
      if (metrics_) {
        metrics_->inc_evictions(EvictionReason::Size, static_cast<std::int64_t>(sz));
      }
    }
  }

  std::string cache_name_;
  std::string server_name_;
  pcp::util::Clock* clock_ = nullptr;
  std::size_t original_max_size_ = 0;
  std::size_t max_size_ = 0;
  std::int64_t expiry_ms_ = 0;
  bool reset_expiry_on_get_ = false;
  SizeCallback size_callback_;

  mutable std::mutex mutex_;
  EntryList entries_;
  std::unordered_map<K, typename EntryList::iterator, Hash, KeyEqual> index_;

  std::shared_ptr<LifetimeSlot> lifetime_slot_;
  std::shared_ptr<pcp::util::LoopingCall> prune_loop_;
  std::shared_ptr<CacheMetric> metrics_;
  ResizableCacheGuard resize_guard_;
};

// ============================================================================
// TtlCache<K, V> — кэш с индивидуальным TTL для каждой записи
// (точный перевод TTLCache из synapse/util/caches/ttlcache.py)
// ============================================================================

template <typename V>
struct TtlValueWithExpiry {
  V value;
  double expiry_time = 0.0;
  double ttl = 0.0;
};

template <typename K,
          typename V,
          typename Hash = CacheKeyHash<K>,
          typename KeyEqual = std::equal_to<K>>
class TtlCache {
 public:
  using TimerFn = std::function<double()>;

  TtlCache(std::string cache_name,
           std::string server_name,
           TimerFn timer = detail::default_ttl_timer)
      : timer_(std::move(timer)) {
    if (!timer_) {
      timer_ = detail::default_ttl_timer;
    }
    metrics_ = register_cache(
        "ttl",
        cache_name,
        server_name,
        [this]() -> std::size_t { return this->len(); });
  }

  TtlCache(std::string cache_name, std::string server_name, pcp::util::Clock& clock)
      : TtlCache(std::move(cache_name), std::move(server_name), [&clock]() -> double {
          return clock.time();
        }) {}

  ~TtlCache() {
    if (metrics_) {
      metrics_->detach();
    }
  }

  TtlCache(const TtlCache&) = delete;
  TtlCache& operator=(const TtlCache&) = delete;

  // Добавляет или обновляет запись с заданным временем жизни ttl (в секундах).
  void set(const K& key, V value, double ttl) {
    std::lock_guard<std::mutex> lock(mutex_);
    const double now = timer_();
    const double expiry = now + ttl;

    expire_locked(now);

    auto existing = data_.find(key);
    if (existing != data_.end()) {
      expiry_list_.erase(existing->second);
      data_.erase(existing);
    }

    const std::uint64_t seq = ++next_seq_;
    auto inserted = expiry_list_.emplace(ExpiryEntry{expiry, seq, ttl, key, std::move(value)});
    data_.emplace(inserted->key, inserted);
  }

  // Возвращает значение по ключу или std::nullopt, если его нет или срок истёк.
  std::optional<V> get(const K& key) {
    std::lock_guard<std::mutex> lock(mutex_);
    expire_locked(timer_());
    auto it = data_.find(key);
    if (it == data_.end()) {
      if (metrics_) {
        metrics_->inc_misses();
      }
      return std::nullopt;
    }
    if (metrics_) {
      metrics_->inc_hits();
    }
    return std::optional<V>(std::in_place, it->second->value);
  }

  V get_or(const K& key, const V& default_value) {
    auto found = get(key);
    if (found.has_value()) {
      return std::move(*found);
    }
    return default_value;
  }

  // Получает значение или бросает std::out_of_range (аналог TTLCache.__getitem__).
  V at(const K& key) {
    auto found = get(key);
    if (!found.has_value()) {
      throw std::out_of_range("Key not found in TtlCache");
    }
    return std::move(*found);
  }

  // Возвращает (value, expiry_time, ttl) или бросает std::out_of_range (аналог get_with_expiry).
  TtlValueWithExpiry<V> get_with_expiry(const K& key) {
    auto found = try_get_with_expiry(key);
    if (!found.has_value()) {
      throw std::out_of_range("Key not found in TtlCache::get_with_expiry");
    }
    return std::move(*found);
  }

  std::optional<TtlValueWithExpiry<V>> try_get_with_expiry(const K& key) {
    std::lock_guard<std::mutex> lock(mutex_);
    expire_locked(timer_());
    auto it = data_.find(key);
    if (it == data_.end()) {
      if (metrics_) {
        metrics_->inc_misses();
      }
      return std::nullopt;
    }
    if (metrics_) {
      metrics_->inc_hits();
    }
    return TtlValueWithExpiry<V>{
        .value = it->second->value,
        .expiry_time = it->second->expiry_time,
        .ttl = it->second->ttl,
    };
  }

  // Удаляет запись и возвращает её значение (если найдена и не истекла).
  std::optional<V> pop(const K& key) {
    std::lock_guard<std::mutex> lock(mutex_);
    expire_locked(timer_());
    auto it = data_.find(key);
    if (it == data_.end()) {
      if (metrics_) {
        metrics_->inc_misses();
      }
      return std::nullopt;
    }
    V val = it->second->value;
    expiry_list_.erase(it->second);
    data_.erase(it);
    if (metrics_) {
      metrics_->inc_hits();
    }
    return val;
  }

  V pop_or(const K& key, const V& default_value) {
    auto removed = pop(key);
    if (removed.has_value()) {
      return std::move(*removed);
    }
    return default_value;
  }

  V pop_or_throw(const K& key) {
    auto removed = pop(key);
    if (!removed.has_value()) {
      throw std::out_of_range("Key not found in TtlCache::pop");
    }
    return std::move(*removed);
  }

  // Проверяет наличие ключа в карте (аналог __contains__ в ttlcache.py).
  bool contains(const K& key) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return data_.find(key) != data_.end();
  }

  // Запускает очистку истёкших записей и возвращает текущее число живых записей.
  std::size_t len() const {
    std::lock_guard<std::mutex> lock(mutex_);
    expire_locked(timer_());
    return data_.size();
  }

  std::size_t size() const { return len(); }
  bool empty() const { return len() == 0; }

  // Удаляет все записи, для которых expiry_time <= now.
  void expire() {
    std::lock_guard<std::mutex> lock(mutex_);
    expire_locked(timer_());
  }

  void clear() {
    std::lock_guard<std::mutex> lock(mutex_);
    data_.clear();
    expiry_list_.clear();
  }

  std::shared_ptr<CacheMetric> metrics() const noexcept { return metrics_; }

 private:
  struct ExpiryEntry {
    double expiry_time = 0.0;
    std::uint64_t seq = 0;
    double ttl = 0.0;
    K key;
    V value;
  };

  struct ExpiryCompare {
    bool operator()(const ExpiryEntry& a, const ExpiryEntry& b) const noexcept {
      if (a.expiry_time != b.expiry_time) {
        return a.expiry_time < b.expiry_time;
      }
      return a.seq < b.seq;
    }
  };

  using ExpirySet = std::multiset<ExpiryEntry, ExpiryCompare>;

  void expire_locked(double now) const {
    while (!expiry_list_.empty()) {
      auto first = expiry_list_.begin();
      if (first->expiry_time - now > 0.0) {
        break;
      }
      data_.erase(first->key);
      expiry_list_.erase(first);
    }
  }

  TimerFn timer_;
  mutable std::mutex mutex_;
  mutable std::uint64_t next_seq_ = 0;
  mutable ExpirySet expiry_list_;
  mutable std::unordered_map<K, typename ExpirySet::iterator, Hash, KeyEqual> data_;
  std::shared_ptr<CacheMetric> metrics_;
};

// Псевдоним в стиле upstream Python (`TTLCache`).
template <typename K,
          typename V,
          typename Hash = CacheKeyHash<K>,
          typename KeyEqual = std::equal_to<K>>
using TTLCache = TtlCache<K, V, Hash, KeyEqual>;

// Предварительные объявления явных инстанциаций для частых специализаций.
extern template class TreeCache<std::string, std::string>;
extern template class TreeCache<pcp::Json, std::string>;
extern template class ExpiringCache<std::string, std::string>;
extern template class ExpiringCache<std::string, pcp::Json>;
extern template class TtlCache<std::string, std::string>;
extern template class TtlCache<std::string, pcp::Json>;
extern template class DictionaryCache<std::string, std::string, std::string>;

}  // namespace pcp::util::caches
