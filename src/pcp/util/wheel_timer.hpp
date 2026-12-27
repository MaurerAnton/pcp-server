#pragma once

#include "pcp/pch.hpp"

namespace pcp::util {

namespace detail {

// Проверяет корректность размера корзины таймера колеса.
void validate_wheel_timer_bucket_size(int64_t bucket_size_ms);

// Логирует предупреждение о накоплении более 10 просроченных корзин без вызова fetch().
void log_wheel_timer_stale_warning(int64_t min_key, int64_t now_key);

}  // namespace detail

// Колесо таймеров O(1) с группировкой по временным корзинам
// (точный перевод WheelTimer из synapse/util/wheel_timer.py).
template <typename T, typename Hash = std::hash<T>,
          typename KeyEqual = std::equal_to<T>>
class WheelTimer {
 public:
  // Размер корзины по умолчанию — 5 секунд (5000 мс), как в Synapse.
  static constexpr int64_t DEFAULT_BUCKET_SIZE_MS = 5000;
  // Порог отставания в корзинах, после которого выдаётся предупреждение об утечке памяти.
  static constexpr int64_t STALE_BUCKET_WARNING_THRESHOLD = 10;

  explicit WheelTimer(int64_t bucket_size_ms = DEFAULT_BUCKET_SIZE_MS)
      : bucket_size_ms_(bucket_size_ms) {
    detail::validate_wheel_timer_bucket_size(bucket_size_ms_);
  }

  explicit WheelTimer(std::chrono::milliseconds bucket_size)
      : WheelTimer(bucket_size.count()) {}

  // Вставляет объект obj в таймер; он будет возвращён строго после момента then_ms.
  void insert(int64_t now_ms, const T& obj, int64_t then_ms) {
    auto& bucket = locate_or_extend_bucket(now_ms, then_ms);
    bucket.elements.insert(obj);
  }

  void insert(int64_t now_ms, T&& obj, int64_t then_ms) {
    auto& bucket = locate_or_extend_bucket(now_ms, then_ms);
    bucket.elements.insert(std::move(obj));
  }

  // Извлекает все объекты, срок которых истёк к моменту now_ms.
  std::vector<T> fetch(int64_t now_ms) {
    const int64_t now_key = now_ms / bucket_size_ms_;

    std::vector<T> result;
    while (!entries_.empty() && entries_.front().end_key <= now_key) {
      auto& elems = entries_.front().elements;
      result.reserve(result.size() + elems.size());
      for (const auto& elem : elems) {
        result.push_back(elem);
      }
      entries_.pop_front();
    }
    return result;
  }

  // Общее количество объектов, хранящихся во всех корзинах (аналог __len__).
  size_t size() const noexcept {
    size_t total = 0;
    for (const auto& entry : entries_) {
      total += entry.elements.size();
    }
    return total;
  }

  bool empty() const noexcept { return size() == 0; }

  void clear() noexcept { entries_.clear(); }

  int64_t bucket_size_ms() const noexcept { return bucket_size_ms_; }

  size_t bucket_count() const noexcept { return entries_.size(); }

  size_t stale_warning_count() const noexcept { return stale_warning_count_; }

 private:
  struct Entry {
    int64_t end_key = 0;
    std::unordered_set<T, Hash, KeyEqual> elements;

    explicit Entry(int64_t key) : end_key(key) {}
  };

  Entry& locate_or_extend_bucket(int64_t now_ms, int64_t then_ms) {
    int64_t then_key = (then_ms / bucket_size_ms_) + 1;
    const int64_t now_key = now_ms / bucket_size_ms_;

    if (!entries_.empty()) {
      const int64_t min_key = entries_.front().end_key;
      const int64_t max_key = entries_.back().end_key;

      if (min_key < now_key - STALE_BUCKET_WARNING_THRESHOLD) {
        // Более 10 просроченных корзин без вызова fetch() сигнализируют о возможной утечке.
        ++stale_warning_count_;
        detail::log_wheel_timer_stale_warning(min_key, now_key);
      }

      if (then_key <= max_key) {
        // Ограничиваем снизу min_key для защиты от вставки меток времени из прошлого.
        const size_t idx =
            static_cast<size_t>(std::max(min_key, then_key) - min_key);
        return entries_[idx];
      }
    }

    const int64_t last_key =
        entries_.empty() ? (now_key + 1) : (entries_.back().end_key + 1);

    // Обработка случая, когда then_ms в прошлом, а список корзин пуст.
    then_key = std::max(last_key, then_key);

    // Добавляем пустые корзины между концом текущего списка и целевым ключом без пропусков.
    for (int64_t key = last_key; key <= then_key; ++key) {
      entries_.emplace_back(key);
    }

    return entries_.back();
  }

  int64_t bucket_size_ms_ = DEFAULT_BUCKET_SIZE_MS;
  std::deque<Entry> entries_;
  size_t stale_warning_count_ = 0;
};

// Предварительные объявления явных инстанциаций для наиболее частых типов Synapse.
extern template class WheelTimer<std::string>;
extern template class WheelTimer<int64_t>;
extern template class WheelTimer<uint64_t>;

}  // namespace pcp::util
