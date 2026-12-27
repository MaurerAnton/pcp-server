#pragma once

#include "pcp/pch.hpp"

#include <algorithm>
#include <cstddef>
#include <functional>
#include <initializer_list>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <queue>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

namespace pcp::util {

// Разбивает диапазон [first, last) на пакеты размером не более size элементов.
// Перевод synapse.util.iterutils.batch_iter.
template <typename InputIt>
auto batch_iter(InputIt first, InputIt last, std::size_t size)
    -> std::vector<std::vector<typename std::iterator_traits<InputIt>::value_type>> {
  if (size == 0) {
    throw std::invalid_argument("batch_iter size must be greater than zero");
  }
  using ValueT = typename std::iterator_traits<InputIt>::value_type;
  std::vector<std::vector<ValueT>> batches;
  std::vector<ValueT> current;
  current.reserve(size);

  for (auto it = first; it != last; ++it) {
    current.push_back(*it);
    if (current.size() == size) {
      batches.push_back(std::move(current));
      current.clear();
      current.reserve(size);
    }
  }
  if (!current.empty()) {
    batches.push_back(std::move(current));
  }
  return batches;
}

template <typename Container>
auto batch_iter(const Container& iterable, std::size_t size)
    -> std::vector<std::vector<std::remove_cvref_t<decltype(*std::begin(iterable))>>> {
  return batch_iter(std::begin(iterable), std::end(iterable), size);
}

// Разбивает последовательность на фрагменты того же типа длиной не более maxlen.
// Перевод synapse.util.iterutils.chunk_seq.
std::vector<std::string_view> chunk_seq(std::string_view seq, std::size_t maxlen);
std::vector<std::string> chunk_seq(const std::string& seq, std::size_t maxlen);
std::vector<std::string> chunk_seq(const char* seq, std::size_t maxlen);

template <typename T>
std::vector<std::vector<T>> chunk_seq(const std::vector<T>& seq, std::size_t maxlen) {
  if (maxlen == 0) {
    throw std::invalid_argument("chunk_seq maxlen must be greater than zero");
  }
  std::vector<std::vector<T>> chunks;
  if (seq.empty()) {
    return chunks;
  }
  chunks.reserve((seq.size() + maxlen - 1) / maxlen);
  for (std::size_t i = 0; i < seq.size(); i += maxlen) {
    const std::size_t end = std::min(i + maxlen, seq.size());
    chunks.emplace_back(
        seq.begin() + static_cast<std::ptrdiff_t>(i),
        seq.begin() + static_cast<std::ptrdiff_t>(end));
  }
  return chunks;
}

// Разделяет элементы коллекции на два вектора по предикату: (true_results, false_results).
// Перевод synapse.util.iterutils.partition.
template <typename Container, typename Predicate>
auto partition(const Container& iterable, Predicate&& predicate)
    -> std::pair<
        std::vector<std::remove_cvref_t<decltype(*std::begin(iterable))>>,
        std::vector<std::remove_cvref_t<decltype(*std::begin(iterable))>>> {
  using T = std::remove_cvref_t<decltype(*std::begin(iterable))>;
  std::vector<T> true_results;
  std::vector<T> false_results;
  for (const auto& item : iterable) {
    if (predicate(item)) {
      true_results.push_back(item);
    } else {
      false_results.push_back(item);
    }
  }
  return {std::move(true_results), std::move(false_results)};
}

// Топологическая сортировка узлов по графу зависимостей (алгоритм Кана с min-heap).
// Например, sorted_topologically({1, 2}, {{1, {2}}}) вернёт {2, 1}.
// Перевод synapse.util.iterutils.sorted_topologically.
template <typename NodeRange, typename GraphMap>
auto sorted_topologically(const NodeRange& nodes, const GraphMap& graph)
    -> std::vector<std::remove_cvref_t<decltype(*std::begin(nodes))>> {
  using T = std::remove_cvref_t<decltype(*std::begin(nodes))>;

  std::map<T, std::size_t> degree_map;
  for (const auto& node : nodes) {
    degree_map.try_emplace(node, 0);
  }

  std::map<T, std::set<T>> reverse_graph;
  for (const auto& [node, edges] : graph) {
    if (degree_map.find(node) == degree_map.end()) {
      continue;
    }

    // Дедуплицируем рёбра, чтобы кратные зависимости не завышали степень узла.
    std::set<T> unique_edges(std::begin(edges), std::end(edges));
    for (const auto& edge : unique_edges) {
      if (degree_map.find(edge) != degree_map.end()) {
        degree_map[node] += 1;
      }
      reverse_graph[edge].insert(node);
    }
    reverse_graph.try_emplace(node);
  }

  std::priority_queue<T, std::vector<T>, std::greater<T>> zero_degree;
  for (const auto& [node, degree] : degree_map) {
    if (degree == 0) {
      zero_degree.push(node);
    }
  }

  std::vector<T> result;
  result.reserve(degree_map.size());

  while (!zero_degree.empty()) {
    T node = zero_degree.top();
    zero_degree.pop();
    result.push_back(node);

    const auto rev_it = reverse_graph.find(node);
    if (rev_it != reverse_graph.end()) {
      for (const auto& dependent : rev_it->second) {
        const auto deg_it = degree_map.find(dependent);
        if (deg_it != degree_map.end()) {
          deg_it->second -= 1;
          if (deg_it->second == 0) {
            zero_degree.push(dependent);
          }
        }
      }
    }
  }

  return result;
}

template <typename T, typename GraphMap>
std::vector<T> sorted_topologically(
    std::initializer_list<T> nodes, const GraphMap& graph) {
  return sorted_topologically(std::vector<T>(nodes), graph);
}

// Послойный топологический обход графа: каждый слой содержит узлы, чьи зависимости уже обработаны.
// Перевод synapse.util.iterutils.sorted_topologically_batched.
template <typename NodeRange, typename GraphMap>
auto sorted_topologically_batched(const NodeRange& nodes, const GraphMap& graph)
    -> std::vector<std::vector<std::remove_cvref_t<decltype(*std::begin(nodes))>>> {
  using T = std::remove_cvref_t<decltype(*std::begin(nodes))>;

  std::map<T, std::size_t> degree_map;
  for (const auto& node : nodes) {
    degree_map.try_emplace(node, 0);
  }

  std::map<T, std::set<T>> reverse_graph;
  for (const auto& [node, edges] : graph) {
    if (degree_map.find(node) == degree_map.end()) {
      continue;
    }

    std::set<T> unique_edges(std::begin(edges), std::end(edges));
    for (const auto& edge : unique_edges) {
      if (degree_map.find(edge) != degree_map.end()) {
        degree_map[node] += 1;
      }
      reverse_graph[edge].insert(node);
    }
    reverse_graph.try_emplace(node);
  }

  std::vector<T> zero_degree;
  for (const auto& [node, degree] : degree_map) {
    if (degree == 0) {
      zero_degree.push_back(node);
    }
  }

  std::vector<std::vector<T>> batches;
  while (!zero_degree.empty()) {
    std::vector<T> next_zero_degree;
    for (const auto& node : zero_degree) {
      const auto rev_it = reverse_graph.find(node);
      if (rev_it != reverse_graph.end()) {
        for (const auto& dependent : rev_it->second) {
          const auto deg_it = degree_map.find(dependent);
          if (deg_it != degree_map.end()) {
            deg_it->second -= 1;
            if (deg_it->second == 0) {
              next_zero_degree.push_back(dependent);
            }
          }
        }
      }
    }
    batches.push_back(std::move(zero_degree));
    zero_degree = std::move(next_zero_degree);
  }

  return batches;
}

template <typename T, typename GraphMap>
std::vector<std::vector<T>> sorted_topologically_batched(
    std::initializer_list<T> nodes, const GraphMap& graph) {
  return sorted_topologically_batched(std::vector<T>(nodes), graph);
}

// Узел циклического двусвязного списка с потокобезопасной модификацией связей.
// Перевод synapse.util.linked_list.ListNode.
template <typename P>
class ListNode {
 public:
  explicit ListNode(std::optional<P> cache_entry = std::nullopt)
      : cache_entry_(std::move(cache_entry)) {}

  ~ListNode() {
    // Безопасно отвязываем не-корневой узел при уничтожении, чтобы не оставлять висячих указателей.
    if (prev_node_ != nullptr && next_node_ != nullptr && prev_node_ != this) {
      std::lock_guard<std::mutex> lock(global_lock());
      refs_remove_node_from_list();
    }
  }

  ListNode(const ListNode&) = delete;
  ListNode& operator=(const ListNode&) = delete;
  ListNode(ListNode&&) = delete;
  ListNode& operator=(ListNode&&) = delete;

  // Создаёт корневой (sentinel) узел нового циклического списка.
  static std::unique_ptr<ListNode<P>> create_root_node() {
    auto root = std::make_unique<ListNode<P>>(std::nullopt);
    root->prev_node_ = root.get();
    root->next_node_ = root.get();
    return root;
  }

  // Создаёт новый узел с записью cache_entry и вставляет его сразу после узла node.
  static std::unique_ptr<ListNode<P>> insert_after(P cache_entry, ListNode<P>* node) {
    if (node == nullptr) {
      throw std::invalid_argument("ListNode::insert_after target node cannot be null");
    }
    auto new_node = std::make_unique<ListNode<P>>(std::move(cache_entry));
    {
      std::lock_guard<std::mutex> lock(global_lock());
      new_node->refs_insert_after(node);
    }
    return new_node;
  }

  // Удаляет текущий узел из списка и освобождает ассоциированную запись кэша.
  void remove_from_list() {
    {
      std::lock_guard<std::mutex> lock(global_lock());
      refs_remove_node_from_list();
    }
    cache_entry_.reset();
  }

  // Перемещает текущий живой узел в позицию сразу после узла node.
  void move_after(ListNode<P>* node) {
    if (node == nullptr) {
      throw std::invalid_argument("ListNode::move_after target node cannot be null");
    }
    std::lock_guard<std::mutex> lock(global_lock());
    if (prev_node_ == nullptr || next_node_ == nullptr) {
      throw std::logic_error("Cannot move a detached ListNode");
    }
    if (node->prev_node_ == nullptr || node->next_node_ == nullptr) {
      throw std::logic_error("Cannot move after a detached ListNode");
    }
    if (this == node) {
      throw std::logic_error("Cannot move a ListNode after itself");
    }
    refs_remove_node_from_list();
    refs_insert_after(node);
  }

  const std::optional<P>& get_cache_entry() const noexcept { return cache_entry_; }
  std::optional<P>& get_cache_entry() noexcept { return cache_entry_; }

  ListNode<P>* prev_node() const noexcept { return prev_node_; }
  ListNode<P>* next_node() const noexcept { return next_node_; }

  bool is_linked() const noexcept { return prev_node_ != nullptr && next_node_ != nullptr; }

 private:
  static std::mutex& global_lock() {
    static std::mutex lock;
    return lock;
  }

  void refs_remove_node_from_list() noexcept {
    if (prev_node_ == nullptr || next_node_ == nullptr) {
      return;
    }
    ListNode<P>* prev = prev_node_;
    ListNode<P>* next = next_node_;
    prev->next_node_ = next;
    next->prev_node_ = prev;
    prev_node_ = nullptr;
    next_node_ = nullptr;
  }

  void refs_insert_after(ListNode<P>* node) {
    if (prev_node_ != nullptr || next_node_ != nullptr) {
      throw std::logic_error("ListNode is already linked in a list");
    }
    if (node->prev_node_ == nullptr || node->next_node_ == nullptr) {
      throw std::logic_error("Target ListNode is not linked in a list");
    }
    ListNode<P>* prev = node;
    ListNode<P>* next = node->next_node_;
    prev_node_ = prev;
    next_node_ = next;
    prev->next_node_ = this;
    next->prev_node_ = this;
  }

  std::optional<P> cache_entry_;
  ListNode<P>* prev_node_ = nullptr;
  ListNode<P>* next_node_ = nullptr;
};

// Владеющий циклический двусвязный список поверх ListNode<P> с O(1) операциями для LRU-кэшей.
template <typename P>
class LinkedList {
 public:
  LinkedList() : root_(ListNode<P>::create_root_node()) {}

  ~LinkedList() { clear(); }

  LinkedList(const LinkedList&) = delete;
  LinkedList& operator=(const LinkedList&) = delete;
  LinkedList(LinkedList&&) noexcept = default;
  LinkedList& operator=(LinkedList&&) noexcept = default;

  ListNode<P>* root() noexcept { return root_.get(); }
  const ListNode<P>* root() const noexcept { return root_.get(); }

  std::size_t size() const noexcept { return owned_nodes_.size(); }
  bool empty() const noexcept { return owned_nodes_.empty(); }

  // Вставляет элемент сразу после указанного узла и возвращает невладеющий дескриптор.
  ListNode<P>* insert_after(P value, ListNode<P>* target) {
    if (target == nullptr) {
      throw std::invalid_argument("LinkedList::insert_after target cannot be null");
    }
    auto node = ListNode<P>::insert_after(std::move(value), target);
    ListNode<P>* raw = node.get();
    owned_nodes_.emplace(raw, std::move(node));
    return raw;
  }

  // Вставляет элемент в начало списка (сразу после root).
  ListNode<P>* push_front(P value) { return insert_after(std::move(value), root_.get()); }

  // Вставляет элемент в конец списка (перед root).
  ListNode<P>* push_back(P value) {
    return insert_after(std::move(value), root_->prev_node());
  }

  // Перемещает существующий узел сразу после target.
  void move_after(ListNode<P>* node, ListNode<P>* target) {
    if (node == nullptr || target == nullptr) {
      throw std::invalid_argument("LinkedList::move_after received null node");
    }
    if (node == target || node->prev_node() == target) {
      return;
    }
    node->move_after(target);
  }

  // Перемещает узел в начало списка (сразу после root).
  void move_to_front(ListNode<P>* node) { move_after(node, root_.get()); }

  // Перемещает узел в конец списка (перед root).
  void move_to_back(ListNode<P>* node) {
    if (node == nullptr || node == root_->prev_node()) {
      return;
    }
    move_after(node, root_->prev_node());
  }

  // Удаляет узел из списка и освобождает его память.
  bool remove(ListNode<P>* node) {
    const auto it = owned_nodes_.find(node);
    if (it == owned_nodes_.end()) {
      return false;
    }
    it->second->remove_from_list();
    owned_nodes_.erase(it);
    return true;
  }

  // Возвращает первый узел списка или nullptr, если список пуст.
  ListNode<P>* front() noexcept {
    return empty() ? nullptr : root_->next_node();
  }

  const ListNode<P>* front() const noexcept {
    return empty() ? nullptr : root_->next_node();
  }

  // Возвращает последний узел списка или nullptr, если список пуст.
  ListNode<P>* back() noexcept {
    return empty() ? nullptr : root_->prev_node();
  }

  const ListNode<P>* back() const noexcept {
    return empty() ? nullptr : root_->prev_node();
  }

  // Извлекает и удаляет первый элемент списка.
  std::optional<P> pop_front() {
    if (empty()) {
      return std::nullopt;
    }
    ListNode<P>* node = root_->next_node();
    std::optional<P> val = std::move(node->get_cache_entry());
    remove(node);
    return val;
  }

  // Извлекает и удаляет последний элемент списка.
  std::optional<P> pop_back() {
    if (empty()) {
      return std::nullopt;
    }
    ListNode<P>* node = root_->prev_node();
    std::optional<P> val = std::move(node->get_cache_entry());
    remove(node);
    return val;
  }

  // Очищает список, корректно отвязывая все узлы до их уничтожения.
  void clear() noexcept {
    for (auto& entry : owned_nodes_) {
      entry.second->remove_from_list();
    }
    owned_nodes_.clear();
  }

  // Собирает копии всех элементов в порядке обхода от головы к хвосту.
  std::vector<P> to_vector() const {
    std::vector<P> out;
    if (root_ == nullptr) {
      return out;
    }
    out.reserve(owned_nodes_.size());
    for (const ListNode<P>* cur = root_->next_node(); cur != root_.get(); cur = cur->next_node()) {
      if (cur->get_cache_entry().has_value()) {
        out.push_back(*cur->get_cache_entry());
      }
    }
    return out;
  }

 private:
  std::unique_ptr<ListNode<P>> root_;
  std::unordered_map<ListNode<P>*, std::unique_ptr<ListNode<P>>> owned_nodes_;
};

// Неизменяемая обёртка над pcp::Json с разделяемым владением (перевод synapse/util/frozenutils.py).
class FrozenJson {
 public:
  FrozenJson();
  explicit FrozenJson(const pcp::Json& value);
  explicit FrozenJson(pcp::Json&& value);

  const pcp::Json& get() const noexcept { return *data_; }
  const pcp::Json& operator*() const noexcept { return *data_; }
  const pcp::Json* operator->() const noexcept { return data_.get(); }

  bool contains(std::string_view key) const;
  const pcp::Json& at(std::string_view key) const;
  std::size_t size() const noexcept;
  bool empty() const noexcept;

  // Создаёт изменяемую глубокую копию внутреннего JSON.
  pcp::Json unfreeze() const;

  bool operator==(const FrozenJson& other) const;
  bool operator==(const pcp::Json& other) const;

 private:
  std::shared_ptr<const pcp::Json> data_;
};

// Замораживает JSON-значение в неизменяемый FrozenJson (аналог synapse.util.frozenutils.freeze).
FrozenJson freeze(const pcp::Json& value);
FrozenJson freeze(pcp::Json&& value);
FrozenJson freeze(const FrozenJson& value) noexcept;

// Возвращает изменяемую копию JSON-значения (аналог synapse.util.frozenutils.unfreeze).
pcp::Json unfreeze(const FrozenJson& value);
pcp::Json unfreeze(const pcp::Json& value);

}  // namespace pcp::util
