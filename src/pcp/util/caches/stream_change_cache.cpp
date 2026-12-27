#include "pcp/util/caches/stream_change_cache.hpp"

#include <cmath>

namespace pcp::util::caches {

StreamChangeCache::StreamChangeCache(
    std::string name,
    std::string server_name,
    std::int64_t current_stream_pos,
    std::size_t max_size,
    const std::unordered_map<EntityType, std::int64_t>& prefilled_cache)
    : name_(std::move(name)),
      original_max_size_(max_size),
      max_size_(max_size),
      earliest_known_stream_pos_(current_stream_pos) {
  register_metrics_and_resize(server_name);

  if (!prefilled_cache.empty()) {
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& [entity, stream_pos] : prefilled_cache) {
      entity_has_changed_locked(entity, stream_pos);
    }
  }
}

StreamChangeCache::StreamChangeCache(
    std::string name,
    std::string server_name,
    std::int64_t current_stream_pos,
    std::size_t max_size,
    const std::map<EntityType, std::int64_t>& prefilled_cache)
    : name_(std::move(name)),
      original_max_size_(max_size),
      max_size_(max_size),
      earliest_known_stream_pos_(current_stream_pos) {
  register_metrics_and_resize(server_name);

  if (!prefilled_cache.empty()) {
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& [entity, stream_pos] : prefilled_cache) {
      entity_has_changed_locked(entity, stream_pos);
    }
  }
}

StreamChangeCache::~StreamChangeCache() {
  resize_guard_.reset();
  if (metrics_) {
    metrics_->detach();
  }
}

void StreamChangeCache::register_metrics_and_resize(const std::string& server_name) {
  metrics_ = register_cache(
      "cache",
      name_,
      server_name,
      [this]() -> std::size_t { return this->size(); },
      [this]() -> std::optional<std::size_t> { return this->max_size(); });

  resize_guard_ = register_resizable_cache_callback(
      name_, [this](double factor) { this->set_cache_factor(factor); });
}

bool StreamChangeCache::set_cache_factor(double factor) {
  std::lock_guard<std::mutex> lock(mutex_);
  const std::size_t new_size =
      (factor <= 0.0)
          ? 0
          : static_cast<std::size_t>(
                std::floor(static_cast<double>(original_max_size_) * factor));
  if (new_size != max_size_) {
    max_size_ = new_size;
    evict_locked();
    return true;
  }
  return false;
}

bool StreamChangeCache::has_entity_changed(const EntityType& entity,
                                           std::int64_t stream_pos) const {
  std::lock_guard<std::mutex> lock(mutex_);

  // Кэш недостоверен до earliest_known_stream_pos_ — считаем, что сущность могла измениться.
  if (stream_pos < earliest_known_stream_pos_) {
    if (metrics_) {
      metrics_->inc_misses();
    }
    return true;
  }

  // Если сущность неизвестна кэшу, она не изменялась после earliest_known_stream_pos_.
  const auto it = entity_to_key_.find(entity);
  if (it == entity_to_key_.end()) {
    if (metrics_) {
      metrics_->inc_hits();
    }
    return false;
  }

  // Сущность известна: проверяем, произошли ли изменения после stream_pos.
  if (stream_pos < it->second) {
    if (metrics_) {
      metrics_->inc_misses();
    }
    return true;
  }

  if (metrics_) {
    metrics_->inc_hits();
  }
  return false;
}

template <typename Container>
std::unordered_set<EntityType> StreamChangeCache::get_entities_changed_impl(
    const Container& entities,
    std::int64_t stream_pos,
    int perf_factor) const {
  std::lock_guard<std::mutex> lock(mutex_);

  if (cache_.empty() || stream_pos < earliest_known_stream_pos_) {
    if (metrics_) {
      metrics_->inc_misses();
    }
    return std::unordered_set<EntityType>(entities.begin(), entities.end());
  }

  // Если изменений в потоке намного больше, чем проверяемых сущностей,
  // быстрее проверить каждую сущность по entity_to_key_ индивидуально.
  const std::int64_t max_stream_pos = cache_.rbegin()->first;
  if (max_stream_pos - stream_pos >
      static_cast<std::int64_t>(perf_factor) * static_cast<std::int64_t>(entities.size())) {
    if (metrics_) {
      metrics_->inc_hits();
    }
    std::unordered_set<EntityType> result;
    for (const auto& entity : entities) {
      const auto it = entity_to_key_.find(entity);
      const std::int64_t latest = (it != entity_to_key_.end()) ? it->second : -1;
      if (latest > stream_pos) {
        result.insert(entity);
      }
    }
    return result;
  }

  const AllEntitiesChangedResult cache_result = get_all_entities_changed_locked(stream_pos);
  if (cache_result.hit()) {
    const auto& changed = cache_result.entities();
    std::unordered_set<EntityType> result;

    // Строим пересечение, индексируя меньшее множество (как в stream_change_cache.py).
    if constexpr (std::is_same_v<Container, std::unordered_set<EntityType>>) {
      for (const auto& entity : changed) {
        if (entities.find(entity) != entities.end()) {
          result.insert(entity);
        }
      }
    } else if (changed.size() < entities.size()) {
      std::unordered_set<EntityType> changed_set(changed.begin(), changed.end());
      for (const auto& entity : entities) {
        if (changed_set.find(entity) != changed_set.end()) {
          result.insert(entity);
        }
      }
    } else {
      std::unordered_set<EntityType> entities_set(entities.begin(), entities.end());
      for (const auto& entity : changed) {
        if (entities_set.find(entity) != entities_set.end()) {
          result.insert(entity);
        }
      }
    }

    if (metrics_) {
      metrics_->inc_hits();
    }
    return result;
  }

  if (metrics_) {
    metrics_->inc_misses();
  }
  return std::unordered_set<EntityType>(entities.begin(), entities.end());
}

std::unordered_set<EntityType> StreamChangeCache::get_entities_changed(
    const std::unordered_set<EntityType>& entities,
    std::int64_t stream_pos,
    int perf_factor) const {
  return get_entities_changed_impl(entities, stream_pos, perf_factor);
}

std::unordered_set<EntityType> StreamChangeCache::get_entities_changed(
    const std::vector<EntityType>& entities,
    std::int64_t stream_pos,
    int perf_factor) const {
  return get_entities_changed_impl(entities, stream_pos, perf_factor);
}

std::unordered_set<EntityType> StreamChangeCache::get_entities_changed(
    const std::set<EntityType>& entities,
    std::int64_t stream_pos,
    int perf_factor) const {
  return get_entities_changed_impl(entities, stream_pos, perf_factor);
}

bool StreamChangeCache::has_any_entity_changed(std::int64_t stream_pos) const {
  std::lock_guard<std::mutex> lock(mutex_);

  if (stream_pos < earliest_known_stream_pos_) {
    if (metrics_) {
      metrics_->inc_misses();
    }
    return true;
  }

  // Если кэш пуст, изменений не было (метрика фиксирует промах, как в upstream).
  if (cache_.empty()) {
    if (metrics_) {
      metrics_->inc_misses();
    }
    return false;
  }

  if (metrics_) {
    metrics_->inc_hits();
  }
  return stream_pos < cache_.rbegin()->first;
}

AllEntitiesChangedResult StreamChangeCache::get_all_entities_changed(
    std::int64_t stream_pos) const {
  std::lock_guard<std::mutex> lock(mutex_);
  return get_all_entities_changed_locked(stream_pos);
}

AllEntitiesChangedResult StreamChangeCache::get_all_entities_changed_locked(
    std::int64_t stream_pos) const {
  if (stream_pos < earliest_known_stream_pos_) {
    return AllEntitiesChangedResult(std::nullopt);
  }

  std::vector<EntityType> changed_entities;
  for (auto it = cache_.upper_bound(stream_pos); it != cache_.end(); ++it) {
    changed_entities.insert(
        changed_entities.end(), it->second.begin(), it->second.end());
  }
  return AllEntitiesChangedResult(std::move(changed_entities));
}

void StreamChangeCache::entity_has_changed(const EntityType& entity,
                                           std::int64_t stream_pos) {
  std::lock_guard<std::mutex> lock(mutex_);
  entity_has_changed_locked(entity, stream_pos);
}

void StreamChangeCache::entity_has_changed_locked(const EntityType& entity,
                                                  std::int64_t stream_pos) {
  // Изменения на позиции <= earliest_known_stream_pos_ игнорируются.
  if (stream_pos <= earliest_known_stream_pos_) {
    return;
  }

  const auto old_it = entity_to_key_.find(entity);
  if (old_it != entity_to_key_.end()) {
    if (old_it->second >= stream_pos) {
      return;
    }
    const auto cache_it = cache_.find(old_it->second);
    if (cache_it != cache_.end()) {
      cache_it->second.erase(entity);
      if (cache_it->second.empty()) {
        cache_.erase(cache_it);
      }
    }
  }

  cache_[stream_pos].insert(entity);
  entity_to_key_[entity] = stream_pos;
  evict_locked();
}

void StreamChangeCache::all_entities_changed(std::int64_t stream_pos) {
  std::lock_guard<std::mutex> lock(mutex_);
  cache_.clear();
  entity_to_key_.clear();
  earliest_known_stream_pos_ = stream_pos;
}

void StreamChangeCache::evict_locked() {
  while (cache_.size() > max_size_) {
    auto it = cache_.begin();
    earliest_known_stream_pos_ = std::max(it->first, earliest_known_stream_pos_);
    for (const auto& entity : it->second) {
      entity_to_key_.erase(entity);
    }
    cache_.erase(it);
  }
}

std::optional<std::int64_t> StreamChangeCache::get_max_pos_of_last_change(
    const EntityType& entity) const {
  std::lock_guard<std::mutex> lock(mutex_);
  const auto it = entity_to_key_.find(entity);
  if (it == entity_to_key_.end()) {
    return std::nullopt;
  }
  return it->second;
}

std::int64_t StreamChangeCache::get_earliest_known_position() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return earliest_known_stream_pos_;
}

std::size_t StreamChangeCache::size() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return cache_.size();
}

std::size_t StreamChangeCache::max_size() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return max_size_;
}

}  // namespace pcp::util::caches
