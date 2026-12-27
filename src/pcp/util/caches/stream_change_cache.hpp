#pragma once

#include "pcp/pch.hpp"

#include "pcp/util/caches/lrucache.hpp"

namespace pcp::util::caches {

// Тип сущности в StreamChangeCache (обычно room_id или user_id).
using EntityType = std::string;

// Результат вызова StreamChangeCache::get_all_entities_changed
// (перевод AllEntitiesChangedResult из synapse/util/caches/stream_change_cache.py).
// Намеренно НЕ реализует operator bool(), чтобы вызывающий код явно проверял hit().
class AllEntitiesChangedResult {
 public:
  explicit AllEntitiesChangedResult(
      std::optional<std::vector<EntityType>> entities = std::nullopt) noexcept
      : entities_(std::move(entities)) {}

  bool hit() const noexcept { return entities_.has_value(); }

  const std::vector<EntityType>& entities() const {
    if (!entities_.has_value()) {
      throw std::logic_error(
          "AllEntitiesChangedResult::entities() called on cache miss");
    }
    return *entities_;
  }

  std::vector<EntityType> take_entities() {
    if (!entities_.has_value()) {
      throw std::logic_error(
          "AllEntitiesChangedResult::take_entities() called on cache miss");
    }
    return std::move(*entities_);
  }

 private:
  std::optional<std::vector<EntityType>> entities_;
};

// Кэш позиций последних изменений сущностей в потоке
// (точный перевод StreamChangeCache из synapse/util/caches/stream_change_cache.py).
class StreamChangeCache {
 public:
  StreamChangeCache(
      std::string name,
      std::string server_name,
      std::int64_t current_stream_pos,
      std::size_t max_size = 10000,
      const std::unordered_map<EntityType, std::int64_t>& prefilled_cache = {});

  StreamChangeCache(
      std::string name,
      std::string server_name,
      std::int64_t current_stream_pos,
      std::size_t max_size,
      const std::map<EntityType, std::int64_t>& prefilled_cache);

  ~StreamChangeCache();

  StreamChangeCache(const StreamChangeCache&) = delete;
  StreamChangeCache& operator=(const StreamChangeCache&) = delete;
  StreamChangeCache(StreamChangeCache&&) = delete;
  StreamChangeCache& operator=(StreamChangeCache&&) = delete;

  // Изменяет коэффициент размера кэша; при уменьшении вытесняет самые старые позиции.
  // Возвращает true, если max_size изменился.
  bool set_cache_factor(double factor);

  // Возвращает true, если сущность могла измениться после stream_pos (или позиция слишком стара).
  bool has_entity_changed(const EntityType& entity, std::int64_t stream_pos) const;

  // Возвращает подмножество сущностей, изменившихся после stream_pos.
  // Если кэш пуст или stream_pos < earliest_known_stream_pos, возвращает все entities.
  std::unordered_set<EntityType> get_entities_changed(
      const std::unordered_set<EntityType>& entities,
      std::int64_t stream_pos,
      int perf_factor = 1) const;

  std::unordered_set<EntityType> get_entities_changed(
      const std::vector<EntityType>& entities,
      std::int64_t stream_pos,
      int perf_factor = 1) const;

  std::unordered_set<EntityType> get_entities_changed(
      const std::set<EntityType>& entities,
      std::int64_t stream_pos,
      int perf_factor = 1) const;

  // Обобщённый вариант get_entities_changed для произвольной коллекции сущностей.
  template <typename Range>
  std::unordered_set<EntityType> get_entities_changed_range(
      const Range& entities,
      std::int64_t stream_pos,
      int perf_factor = 1) const {
    std::vector<EntityType> copied(std::begin(entities), std::end(entities));
    return get_entities_changed(copied, stream_pos, perf_factor);
  }

  // Возвращает true, если какая-либо сущность изменилась после stream_pos
  // или stream_pos < earliest_known_stream_pos.
  bool has_any_entity_changed(std::int64_t stream_pos) const;

  // Возвращает все сущности, изменившиеся после stream_pos, в порядке изменения.
  // При слишком старой позиции возвращает AllEntitiesChangedResult с hit() == false.
  AllEntitiesChangedResult get_all_entities_changed(std::int64_t stream_pos) const;

  // Сообщает кэшу, что сущность изменилась на позиции stream_pos.
  void entity_has_changed(const EntityType& entity, std::int64_t stream_pos);

  // Помечает все сущности как потенциально изменённые (полная очистка с новой базовой позицией).
  void all_entities_changed(std::int64_t stream_pos);

  // Возвращает верхнюю границу позиции последнего изменения сущности (если известна).
  std::optional<std::int64_t> get_max_pos_of_last_change(const EntityType& entity) const;

  // Возвращает самую раннюю известную позицию потока в кэше.
  std::int64_t get_earliest_known_position() const noexcept;
  std::int64_t earliest_known_position() const noexcept {
    return get_earliest_known_position();
  }

  const std::string& name() const noexcept { return name_; }
  std::size_t size() const;
  std::size_t max_size() const noexcept;
  std::shared_ptr<CacheMetric> metrics() const noexcept { return metrics_; }

 private:
  void register_metrics_and_resize(const std::string& server_name);
  void entity_has_changed_locked(const EntityType& entity, std::int64_t stream_pos);
  AllEntitiesChangedResult get_all_entities_changed_locked(std::int64_t stream_pos) const;
  void evict_locked();

  template <typename Container>
  std::unordered_set<EntityType> get_entities_changed_impl(
      const Container& entities,
      std::int64_t stream_pos,
      int perf_factor) const;

  std::string name_;
  std::size_t original_max_size_ = 10000;
  std::size_t max_size_ = 10000;

  mutable std::mutex mutex_;
  // Отсортированная карта: позиция потока -> множество сущностей, изменившихся на ней.
  std::map<std::int64_t, std::unordered_set<EntityType>> cache_;
  // Карта: сущность -> позиция последнего изменения (строго синхронизирована с cache_).
  std::unordered_map<EntityType, std::int64_t> entity_to_key_;
  // Самая ранняя позиция потока, для которой ответы кэша достоверны.
  std::int64_t earliest_known_stream_pos_ = 0;

  std::shared_ptr<CacheMetric> metrics_;
  ResizableCacheGuard resize_guard_;
};

}  // namespace pcp::util::caches
